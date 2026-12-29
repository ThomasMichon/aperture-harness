import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { normalizeResourceKey, openResourceFence } from '../modules/gateway/resource-fence.mjs';
import { buildWorkerCredentialEnv, openWriteBroker } from '../modules/gateway/write-broker.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 7.3 Resource-Boundary Fencing & External/Forge Write Broker', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('resource-boundary fence normalizes aliases, enforces proof-of-stop transfer, awaiting-machine holds, and operator takeover', () => {
    const dir = makeTmp('fence-');
    let clock = Date.parse('2026-12-28T12:00:00.000Z');
    const fence = openResourceFence(join(dir, 'fence.sqlite'), {
      initialIncarnation: 1,
      disconnectGraceMs: 30_000,
      nowMs: () => clock,
    });

    try {
      // Path aliases map to the exact same canonical underlying resource key.
      const k1 = normalizeResourceKey({ kind: 'worktree', machineId: 'Box-A', path: 'Q:\\src\\repo\\' });
      const k2 = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: 'q:/src/./repo' });
      assert.equal(k1, k2);

      const acq = fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'box-a', path: 'Q:\\src\\repo' },
        ownerId: 'worker-1',
        processGroupId: 'pgid-101',
      });
      assert.equal(acq.acquired, true);

      // Dual writer on an alias path MUST be rejected.
      assert.throws(() => fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'BOX-A', path: 'q:/src/repo/' },
        ownerId: 'worker-2',
      }), /already held/iu);

      // Transfer without proofOfStop MUST fail; verified process-tree-exit proof succeeds cleanly.
      assert.throws(() => fence.transferCustody({
        resource: k1,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        proofOfStop: { stopped: false, method: 'process-tree-exit' },
      }), /proofOfStop/iu);

      const xfer = fence.transferCustody({
        resource: k1,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        toProcessGroupId: 'pgid-202',
        proofOfStop: { stopped: true, method: 'process-tree-exit' },
      });
      assert.equal(xfer.custody.ownerId, 'worker-2');

      // SSH disconnect enters grace WITHOUT allowing a second writer; after grace, enters awaiting-machine hold.
      fence.reportMachineDisconnect('box-a');
      assert.equal(fence.canScheduleWork({ resource: k1 }).allowed, false);
      assert.equal(fence.canScheduleWork({ resource: k1 }).state, 'disconnect-grace');

      clock += 35_000;
      const part = fence.evaluatePartitions();
      assert.equal(part.transitionedToAwaitingMachine.length, 1);
      assert.equal(fence.canScheduleWork({ resource: k1 }).state, 'awaiting-machine');

      // Independent work on another healthy host remains schedulable!
      const other = fence.canScheduleWork({ resource: { kind: 'worktree', machineId: 'box-b', path: '/srv/other' } });
      assert.equal(other.allowed, true);

      // Live operator takeover revokes/settles the held writer first, then grants operator custody.
      const op = fence.operatorTakeover({
        resource: k1,
        operatorId: 'operator-1',
        settledProof: { stopped: true, method: 'operator-settled' },
      });
      assert.equal(op.custody.ownerKind, 'operator');
      assert.equal(op.custody.ownerId, 'operator-1');

      // Advancing authorityIncarnation fences prior-incarnation writers immediately.
      fence.advanceIncarnation(2);
      assert.equal(fence.getCustody(k1).state, 'fenced-prior-incarnation');
    } finally {
      fence.close();
    }
  });

  test('external/forge write broker strips worker write tokens, persists intent before send, holds outcome-unknown, and fences incarnations', async () => {
    // Worker shell env strips write-capable tokens and forces read-only credential scope.
    const workerEnv = buildWorkerCredentialEnv({
      PATH: '/usr/bin',
      GITHUB_TOKEN: 'secret-write-token',
      GH_TOKEN: 'secret-gh-token',
      GIT_PUSH_TOKEN: 'secret-push-token',
      SAFE_VAR: 'keep-me',
    }, { readOnlyToken: 'ro-read-only-token' });
    assert.equal(workerEnv.GITHUB_TOKEN, undefined);
    assert.equal(workerEnv.GH_TOKEN, undefined);
    assert.equal(workerEnv.GIT_PUSH_TOKEN, undefined);
    assert.equal(workerEnv.SAFE_VAR, 'keep-me');
    assert.equal(workerEnv.APERTURE_EXTERNAL_CREDENTIAL_SCOPE, 'read-only');

    const dir = makeTmp('broker-');
    const broker = openWriteBroker(join(dir, 'broker.sqlite'), { initialIncarnation: 1 });
    try {
      const grant = broker.issueGrant({
        actor: 'worker-1',
        provider: 'github',
        repo: 'example/repo',
        allowedOperations: ['git.push', 'pr.create'],
      });

      // Missing expectedRevision on git.push fails closed.
      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-missing-rev',
        target: { provider: 'github', repo: 'example/repo', ref: 'refs/heads/feat' },
        operation: 'git.push',
        executeFn: async () => ({ ok: true }),
      }), /expectedRevision/iu);

      // Persist intent BEFORE send: verify pending row already exists during executeFn!
      let sawPendingDuringSend = false;
      const pushRes = await broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-push-1',
        target: { provider: 'github', repo: 'example/repo', ref: 'refs/heads/feat', expectedRevision: 'abc1234' },
        operation: 'git.push',
        payload: { commit: 'def5678' },
        executeFn: async () => {
          sawPendingDuringSend = broker.listIntents({ status: 'pending' }).length === 1;
          return { ok: true, receipt: { remoteSha: 'def5678' } };
        },
      });
      assert.equal(sawPendingDuringSend, true, 'Write intent must be durably persisted BEFORE sending externally');
      assert.equal(pushRes.intent.status, 'committed');

      // Retrying with same idempotencyKey returns cached committed intent without calling executeFn again.
      let calledAgain = false;
      const replay = await broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-push-1',
        target: { provider: 'github', repo: 'example/repo', ref: 'refs/heads/feat', expectedRevision: 'abc1234' },
        operation: 'git.push',
        payload: { commit: 'def5678' },
        executeFn: async () => { calledAgain = true; return { ok: true }; },
      });
      assert.equal(replay.deduplicated, true);
      assert.equal(calledAgain, false);

      // Lost response / network timeout transitions intent to `outcome-unknown` and REFUSES blind retry!
      const lost = await broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-lost-1',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.create',
        payload: { title: 'Test PR' },
        executeFn: async () => { throw new Error('ECONNRESET after request sent'); },
      });
      assert.equal(lost.intent.status, 'outcome-unknown');

      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-lost-1',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.create',
        payload: { title: 'Test PR' },
        executeFn: async () => ({ ok: true }),
      }), /outcome-unknown/iu);

      // Explicit reconciliation resolves `outcome-unknown` cleanly.
      const rec = broker.reconcileUnknownOutcome(lost.intent.intentId, {
        resolvedStatus: 'committed',
        evidence: { prNumber: 42 },
      });
      assert.equal(rec.status, 'committed');

      // Advancing authorityIncarnation immediately revokes prior-incarnation grants.
      broker.advanceIncarnation(2);
      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        authorityIncarnation: 2,
        idempotencyKey: 'idem-post-fence',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.create',
        executeFn: async () => ({ ok: true }),
      }), /revoked/iu);
    } finally {
      broker.close();
    }
  });
});
