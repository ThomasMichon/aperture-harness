import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import {
  assertCanonicalResourceKey, normalizeResourceKey, openResourceFence,
} from '../modules/gateway/resource-fence.mjs';
import { buildWorkerCredentialEnv, openWriteBroker } from '../modules/gateway/write-broker.mjs';
import { buildVenueWorkerEnv } from '../modules/ahp/venue-runtime.mjs';
import { createWorktreeAllocator } from '../modules/ahp/worktree-allocator.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';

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

  test('resource-boundary fence resolves host identities (symlinks, UNC, drive casing), rejects non-canonical string keys, binds stop proofs, and fences stale handles', () => {
    const dir = makeTmp('fence-');
    const realRepo = join(dir, 'repo-real');
    const linkRepo = join(dir, 'repo-link');
    mkdirSync(realRepo, { recursive: true });
    let symlinkCreated = false;
    try {
      symlinkSync(realRepo, linkRepo, process.platform === 'win32' ? 'junction' : 'dir');
      symlinkCreated = true;
    } catch { /* Symlinks/junctions may be restricted on some CI hosts. */ }

    // Unresolved non-existent path without host-resolved resolvedPath MUST be rejected.
    assert.throws(() => normalizeResourceKey({
      kind: 'worktree',
      machineId: 'box-a',
      path: '/definitely-does-not-exist/alias',
    }), /unresolved/iu);

    // Host-resolved Windows drive and UNC casing variants collapse identically.
    const kDrive1 = normalizeResourceKey({ kind: 'worktree', machineId: 'Box-A', resolvedPath: 'Q:\\src\\repo\\' });
    const kDrive2 = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', resolvedPath: 'q:/src/./repo' });
    assert.equal(kDrive1, kDrive2);
    const kUnc1 = normalizeResourceKey({ kind: 'worktree', machineId: 'Box-A', resolvedPath: '\\\\Server\\Share\\Repo\\' });
    const kUnc2 = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', resolvedPath: '//server/share/./repo' });
    assert.equal(kUnc1, kUnc2);
    assert.equal(kUnc1, 'worktree:box-a://server/share/repo');

    // Non-canonical string keys MUST be rejected.
    assert.throws(() => assertCanonicalResourceKey('worktree:box-a:q:/src/./repo'), /non-canonical/iu);
    assert.throws(() => assertCanonicalResourceKey('worktree:Box-A:q:/src/repo'), /non-canonical/iu);

    if (symlinkCreated) {
      const kReal = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: realRepo });
      const kLink = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: linkRepo });
      assert.equal(kReal, kLink, 'Symlink/junction alias must resolve to the same canonical custody key');
    }

    const dbFile = join(dir, 'fence.sqlite');
    let clock = Date.parse('2026-12-28T12:00:00.000Z');
    const fence = openResourceFence(dbFile, {
      initialIncarnation: 1,
      disconnectGraceMs: 30_000,
      nowMs: () => clock,
    });
    let fence2 = null;

    try {
      const acq = fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'Box-A', path: realRepo },
        ownerId: 'worker-1',
        processGroupId: 'pgid-101',
      });
      assert.equal(acq.acquired, true);
      assert.equal(acq.custody.machineId, 'box-a', 'machineId must be stored canonically lowercase');

      // Dual writer on symlink or non-canonical string key MUST be rejected.
      assert.throws(() => fence.acquireWriteCustody({
        resource: 'worktree:box-a:q:/src/./repo',
        ownerId: 'worker-2',
      }), /non-canonical/iu);
      if (symlinkCreated) {
        assert.throws(() => fence.acquireWriteCustody({
          resource: { kind: 'worktree', machineId: 'BOX-A', path: linkRepo },
          ownerId: 'worker-2',
        }), /already held/iu);
      }

      // Transfer with wrong containmentToken or wrong processGroupId MUST fail (prevents replayed stop proofs).
      assert.throws(() => fence.transferCustody({
        resource: acq.custody.resourceKey,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        proofOfStop: {
          stopped: true,
          method: 'process-tree-exit',
          containmentToken: 'ct-stale-replayed',
          authorityIncarnation: 1,
          processGroupId: 'pgid-101',
        },
      }), /containmentToken mismatch/iu);

      const xfer = fence.transferCustody({
        resource: acq.custody.resourceKey,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        toProcessGroupId: 'pgid-202',
        proofOfStop: {
          stopped: true,
          method: 'process-tree-exit',
          containmentToken: acq.custody.containmentToken,
          authorityIncarnation: acq.custody.authorityIncarnation,
          processGroupId: 'pgid-101',
        },
      });
      assert.equal(xfer.custody.ownerId, 'worker-2');

      // Replaying worker-1's old stop proof against worker-2's live custody MUST fail!
      assert.throws(() => fence.releaseCustody({
        resource: acq.custody.resourceKey,
        proofOfStop: {
          stopped: true,
          method: 'process-tree-exit',
          containmentToken: acq.custody.containmentToken,
          authorityIncarnation: 1,
          processGroupId: 'pgid-101',
        },
      }), /containmentToken mismatch/iu);

      // SSH disconnect with mixed-case machineId enters grace, then awaiting-machine after grace window.
      const disc = fence.reportMachineDisconnect('Box-A');
      assert.equal(disc.affectedResources, 1);
      assert.equal(fence.canScheduleWork({ resource: acq.custody.resourceKey }).allowed, false);
      assert.equal(fence.canScheduleWork({ resource: acq.custody.resourceKey }).state, 'disconnect-grace');

      clock += 35_000;
      const part = fence.evaluatePartitions();
      assert.equal(part.transitionedToAwaitingMachine.length, 1);
      assert.equal(fence.canScheduleWork({ resource: acq.custody.resourceKey }).state, 'awaiting-machine');

      // Independent work on another healthy host remains schedulable!
      const other = fence.canScheduleWork({ resource: { kind: 'worktree', machineId: 'box-b', resolvedPath: '/srv/other' } });
      assert.equal(other.allowed, true);

      // Live operator takeover with bound proof settles held writer and grants operator custody.
      const op = fence.operatorTakeover({
        resource: acq.custody.resourceKey,
        operatorId: 'operator-1',
        settledProof: {
          stopped: true,
          method: 'operator-settled',
          containmentToken: xfer.custody.containmentToken,
          authorityIncarnation: xfer.custody.authorityIncarnation,
          processGroupId: 'pgid-202',
        },
      });
      assert.equal(op.custody.ownerKind, 'operator');
      assert.equal(op.custody.ownerId, 'operator-1');

      // Second handle advances shared DB to incarnation 2 -> first handle (incarnation 1) is immediately fenced!
      fence2 = openResourceFence(dbFile, { nowMs: () => clock });
      fence2.advanceIncarnation(2);
      assert.equal(fence2.getCustody(acq.custody.resourceKey).state, 'fenced-prior-incarnation');

      assert.throws(() => fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'box-b', resolvedPath: '/srv/new' },
        ownerId: 'stale-worker',
      }), /stale resource-fence handle/iu);

      // Opening a handle with an explicit stale incarnation < persisted MUST fail monotonically.
      assert.throws(() => openResourceFence(dbFile, { initialIncarnation: 1 }), /stale incarnation/iu);
    } finally {
      if (fence2) fence2.close();
      fence.close();
    }
  });

  test('external/forge write broker enforces allowlisted worker env, persisted incarnation fencing, full replay matching, and abandoned pending recovery', async () => {
    // Allowlisted worker env strips Git config extraHeaders, SSH_AUTH_SOCK, GIT_ASKPASS, and write tokens.
    const workerEnv = buildWorkerCredentialEnv({
      PATH: '/usr/bin',
      GITHUB_TOKEN: 'secret-write-token',
      GH_TOKEN: 'secret-gh-token',
      SSH_AUTH_SOCK: '/tmp/ssh-agent.sock',
      GIT_ASKPASS: '/usr/local/bin/askpass',
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'http.extraHeader',
      GIT_CONFIG_VALUE_0: 'AUTHORIZATION: bearer secret',
      ARBITRARY_SECRET: 'should-not-forward',
      LANG: 'en_US.UTF-8',
    }, { readOnlyToken: 'ro-read-only-token' });
    assert.equal(workerEnv.GITHUB_TOKEN, undefined);
    assert.equal(workerEnv.GH_TOKEN, undefined);
    assert.equal(workerEnv.SSH_AUTH_SOCK, undefined);
    assert.equal(workerEnv.GIT_ASKPASS, undefined);
    assert.equal(workerEnv.GIT_CONFIG_COUNT, '2');
    assert.equal(workerEnv.GIT_CONFIG_KEY_0, 'credential.helper');
    assert.equal(workerEnv.GIT_CONFIG_VALUE_0, '');
    assert.equal(workerEnv.GIT_CONFIG_KEY_1, 'http.extraHeader');
    assert.equal(workerEnv.GIT_CONFIG_VALUE_1, '');
    assert.equal(workerEnv.ARBITRARY_SECRET, undefined);
    assert.equal(workerEnv.LANG, 'en_US.UTF-8');
    assert.equal(workerEnv.GIT_TERMINAL_PROMPT, '0');
    assert.equal(workerEnv.GIT_CONFIG_NOSYSTEM, '1');
    assert.equal(workerEnv.APERTURE_EXTERNAL_CREDENTIAL_SCOPE, 'read-only');

    // Venue worker env helper combines allowlist isolation, isolatedHomeDir, and enriched PATH.
    const venueEnv = buildVenueWorkerEnv({
      env: { PATH: '/usr/bin', GITHUB_TOKEN: 'never', SSH_AUTH_SOCK: '/tmp/sock' },
      isolatedHomeDir: '/tmp/isolated-worker-home',
    });
    assert.equal(venueEnv.GITHUB_TOKEN, undefined);
    assert.equal(venueEnv.SSH_AUTH_SOCK, undefined);
    assert.equal(venueEnv.HOME, '/tmp/isolated-worker-home');
    assert.equal(venueEnv.APERTURE_EXTERNAL_CREDENTIAL_SCOPE, 'read-only');
    assert.ok(venueEnv.PATH.length > 0);

    const dir = makeTmp('broker-');
    const dbFile = join(dir, 'broker.sqlite');
    const broker = openWriteBroker(dbFile, { initialIncarnation: 1, executorId: 'exec-a' });
    let broker2 = null;
    try {
      const grant = broker.issueGrant({
        actor: 'worker-1',
        provider: 'github',
        repo: 'example/repo',
        allowedOperations: ['git.push', 'pr.create'],
      });
      const grantOtherActor = broker.issueGrant({
        actor: 'worker-2',
        provider: 'github',
        repo: 'example/repo',
        allowedOperations: ['git.push'],
      });

      // Persist intent BEFORE send & deduplicate exact replay.
      let sawPendingDuringSend = false;
      const pushRes = await broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-push-1',
        target: { provider: 'github', repo: 'example/repo', ref: 'refs/heads/feat-a', expectedRevision: 'abc1234' },
        operation: 'git.push',
        payload: { commit: 'def5678' },
        executeFn: async () => {
          sawPendingDuringSend = broker.listIntents({ status: 'pending' }).length === 1;
          return { ok: true, receipt: { remoteSha: 'def5678' } };
        },
      });
      assert.equal(sawPendingDuringSend, true);
      assert.equal(pushRes.intent.status, 'committed');

      // Replaying same idempotencyKey with a different ref or different actor MUST fail!
      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-push-1',
        target: { provider: 'github', repo: 'example/repo', ref: 'refs/heads/feat-b', expectedRevision: 'abc1234' },
        operation: 'git.push',
        payload: { commit: 'def5678' },
        executeFn: async () => ({ ok: true }),
      }), /different actor\/target/iu);

      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grantOtherActor.grantId,
        actor: 'worker-2',
        idempotencyKey: 'idem-push-1',
        target: { provider: 'github', repo: 'example/repo', ref: 'refs/heads/feat-a', expectedRevision: 'abc1234' },
        operation: 'git.push',
        payload: { commit: 'def5678' },
        executeFn: async () => ({ ok: true }),
      }), /different actor\/target/iu);

      // Simulate process crash while an intent is `pending`: reopen on a new executor, recover abandoned pending -> outcome-unknown, then reconcile!
      let releaseHung;
      const hungPromise = broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-crashed-pending',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.create',
        payload: { title: 'Crashed in-flight' },
        executeFn: () => new Promise(resolve => { releaseHung = resolve; }),
      });
      // Wait a microtask so the pending row commits before simulated crash recovery.
      await new Promise(r => setImmediate(r));
      assert.equal(broker.listIntents({ status: 'pending' }).length, 1);

      broker2 = openWriteBroker(dbFile, { executorId: 'exec-b' });
      const recovered = broker2.recoverAbandonedIntents({ stoppedExecutorIds: ['exec-a'], reason: 'worker-crashed' });
      assert.equal(recovered.recoveredCount, 1);

      const reconciled = broker2.reconcileUnknownOutcome(recovered.intentIds[0], {
        resolvedStatus: 'not-applied',
        evidence: { checkedPrList: true },
      });
      assert.equal(reconciled.status, 'not-applied');

      // Advance shared DB to incarnation 2 on broker2 -> stale broker handle cannot issue grants or admit writes!
      broker2.advanceIncarnation(2);
      assert.throws(() => broker.issueGrant({
        actor: 'worker-1',
        provider: 'github',
        repo: 'example/repo',
        allowedOperations: ['pr.create'],
      }), /stale write-broker handle/iu);

      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-stale-handle',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.create',
        executeFn: async () => ({ ok: true }),
      }), /stale write-broker handle/iu);

      // Clean up hung promise cleanly.
      releaseHung({ confirmedNotApplied: true, reason: 'stopped' });
      await hungPromise.catch(() => {});
    } finally {
      if (broker2) broker2.close();
      broker.close();
    }
  });

  test('production worktree allocator and Gateway hub enforce custody, stop-proof release, and disconnect grace', async () => {
    const dir = makeTmp('prod-wiring-');
    const staticRepo = join(dir, 'static-repo');
    const wtRoot = join(dir, 'worktrees');
    mkdirSync(staticRepo, { recursive: true });
    mkdirSync(wtRoot, { recursive: true });

    let clock = Date.parse('2026-12-28T15:00:00.000Z');
    const fence = openResourceFence(join(dir, 'hub-fence.sqlite'), {
      disconnectGraceMs: 10_000,
      nowMs: () => clock,
    });
    let resolveDisconnectSignal;
    const disconnectSignaled = new Promise(r => { resolveDisconnectSignal = r; });
    const origReportDisconnect = fence.reportMachineDisconnect;
    const wrappedFence = Object.assign(Object.create(Object.getPrototypeOf(fence)), fence, {
      reportMachineDisconnect(mId, opts) {
        const res = origReportDisconnect(mId, opts);
        if (mId === 'worker-box' && res.affectedResources > 0) resolveDisconnectSignal(res);
        return res;
      },
    });

    const disposedVenues = [];
    const allocator = createWorktreeAllocator({
      machineId: 'worker-box',
      worktreesRoot: wtRoot,
      resourceFence: fence,
      sources: [{ sourceId: 'src-1', repo: 'example/app', kind: 'static-dir', path: staticRepo }],
      launchVenue: async ({ venueId, workspace }) => ({
        tools: ['app_view'],
        status: async () => ({ venueModelRequests: 0, tools: ['app_view'] }),
        dispose: async () => { disposedVenues.push({ venueId, workspace }); },
      }),
    });

    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'worker-box', roles: ['provider'] }),
      resourceFence: wrappedFence,
    });
    const addr = await hub.listen(0, '127.0.0.1');
    const connector = createGatewayConnector({
      machineId: 'worker-box',
      endpoints: [`ws://127.0.0.1:${addr.port}/gw`],
      getAuth: () => ({ scheme: 'bearer', token: 'test-token' }),
    });

    try {
      await connector.start();

      // Provisioning acquires exclusive write custody on the realpath-resolved workspace!
      const p1 = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-1' });
      assert.equal(p1.ok, true);

      // Second provision against the exact same static workspace MUST fail closed with custody conflict!
      const p2 = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-1' });
      assert.equal(p2.ok, false);
      assert.match(p2.message, /already held/iu);

      // Closing the machine connector triggers Gateway Hub disconnect fencing -> await deterministic signal!
      await connector.close();
      await Promise.race([
        disconnectSignaled,
        new Promise((_, rej) => setTimeout(() => rej(new Error('Timed out waiting for Hub reportMachineDisconnect')), 5000)),
      ]);
      const realStatic = realpathSync(staticRepo);
      const afterDisc = fence.getCustody({ kind: 'worktree', machineId: 'worker-box', path: realStatic });
      assert.equal(afterDisc.state, 'disconnect-grace');

      clock += 15_000;
      fence.evaluatePartitions();
      assert.equal(fence.getCustody({ kind: 'worktree', machineId: 'worker-box', path: realStatic }).state, 'awaiting-machine');

      // Destroying the venue disposes runtime first and releases custody with bound stop proof!
      const d1 = await allocator.handleAllocatorRpc({ op: 'venue.destroy', venueId: p1.venueId });
      assert.equal(d1.ok, true);
      assert.equal(disposedVenues.length, 1);
      assert.equal(fence.canScheduleWork({ resource: { kind: 'worktree', machineId: 'worker-box', path: realStatic } }).allowed, true);
    } finally {
      await connector.close().catch(() => {});
      await allocator.disposeAll();
      await hub.close();
      fence.close();
    }
  });
});
