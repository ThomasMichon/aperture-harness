import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { PassThrough } from 'node:stream';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, rmdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { after, describe, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import {
  assertCanonicalResourceKey, normalizeResourceKey, openResourceFence,
} from '../modules/gateway/resource-fence.mjs';
import { buildWorkerCredentialEnv, openWriteBroker } from '../modules/gateway/write-broker.mjs';
import {
  assertWorkspacePathSafe, buildVenueWorkerEnv, createVenueShellActivityFence, createVenueStateDirectories, selectBoundarySafeNativeTools, startVenueRuntime,
} from '../modules/ahp/venue-runtime.mjs';
import { createLinuxVenueProcessBoundary, createVenueProcessBoundary } from '../modules/ahp/process-boundary.mjs';
import { createWorkspaceFileDispatcher, createWorkspaceFileTools, executeWorkspaceFileTool, workspaceFileSegments } from '../modules/ahp/workspace-file-tools.mjs';
import { createHostWorkspaceLockManager, createWorktreeAllocator, defaultGitRunner, defaultVenueCustodyPath, resolveHostFenceDir, workspaceMountRoots } from '../modules/ahp/worktree-allocator.mjs';
import { createStandaloneShutdown, dispatchStandaloneCustody, reserveStandaloneWorkspace, startAllocatorAuthority, waitForShutdown } from '../modules/ahp/cli.mjs';
import { attestCustodyReleases, createCustodyReleaseVerifier } from '../modules/gateway/custody-attestation.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { findAuthorityRecoveryState, restoredAuthorityAdmission } from '../modules/gateway/authority-store-paths.mjs';
import { createHubCloseOnce, gatewayAuthorityStorePaths, gatewayAuthorityWritersReady, promoteGatewayStateWriter } from '../modules/gateway/cli.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { openRelationalGatewayStore } from '../modules/gateway/pg-state-store.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

function stoppedProof(custody, method = 'process-tree-exit') {
  return createVenueProcessBoundary({
    boundaryId: custody.processGroupId, verifyContainmentEmptyFn: () => true,
  }).verifyStopped({ ...custody, method });
}

describe('Phase 7.3 Resource-Boundary Fencing & External/Forge Write Broker', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('resource keys preserve POSIX filename backslashes but normalize Windows drive and UNC separators', () => {
    const key = resolvedPath => normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', resolvedPath });
    const literal = key(String.raw`/srv/repo\one`);
    assert.equal(literal, String.raw`worktree:box-a:/srv/repo\one`);
    assert.equal(assertCanonicalResourceKey(literal).resourceKey, literal);
    assert.notEqual(literal, key('/srv/repo/one'));
    assert.equal(key(String.raw`C:\Repo\One`), 'worktree:box-a:c:/repo/one');
    assert.equal(key(String.raw`\\Server\Share\One`), 'worktree:box-a://server/share/one');
    assert.equal(key('//Server/Share/One'), 'worktree:box-a://server/share/one');
    assert.throws(() => assertCanonicalResourceKey(String.raw`worktree:box-a:c:\repo\one`), /non-canonical/iu);
    assert.throws(() => assertCanonicalResourceKey(String.raw`worktree:box-a:\\server\share\one`), /non-canonical/iu);
  });

  test('[os-boundary] POSIX locks and file tools keep literal backslashes distinct from subdirectories', {
    skip: process.platform === 'win32',
  }, () => {
    const dir = makeTmp('fence-posix-path-');
    const literalName = String.raw`repo\one`;
    const literal = join(dir, literalName);
    const nested = join(dir, 'repo', 'one');
    mkdirSync(literal);
    mkdirSync(nested, { recursive: true });
    const key = path => normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path });
    const locks = createHostWorkspaceLockManager({ hostFenceDir: join(dir, 'locks') });
    try {
      assert.notEqual(locks.acquire(key(literal), 'worker-a', 'ct-a'), locks.acquire(key(nested), 'worker-b', 'ct-b'));
      assert.deepEqual(workspaceFileSegments(dir, literalName), [literalName]);
      assert.deepEqual(workspaceFileSegments(dir, 'repo/one'), ['repo', 'one']);
      assert.equal(assertWorkspacePathSafe(String.raw`\new-file`, dir), join(realpathSync(dir), String.raw`\new-file`));
      locks.release(key(literal), 'ct-a');
      locks.release(key(nested), 'ct-b');
    } finally { locks.close(); }
  });

  test('[os-boundary] resource-boundary fence resolves host identities (symlinks, UNC, drive casing), rejects non-canonical string keys, binds stop proofs, and fences stale handles', () => {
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
      localMachineId: 'box-a',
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

      // Transfer with unverified bare `{ stopped: true }` or wrong containmentToken MUST fail.
      assert.throws(() => fence.transferCustody({
        resource: acq.custody.resourceKey,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        proofOfStop: {
          stopped: true,
          method: 'process-tree-exit',
          containmentToken: acq.custody.containmentToken,
          authorityIncarnation: acq.custody.authorityIncarnation,
          processGroupId: 'pgid-101',
        },
      }), /trusted process-boundary verification/iu);

      // Metadata from callers is not a local boundary proof, even with a valid binding.
      assert.throws(() => fence.transferCustody({
        resource: acq.custody.resourceKey,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        proofOfStop: {
          stopped: true,
          method: 'process-tree-exit',
          containmentToken: acq.custody.containmentToken,
          authorityIncarnation: acq.custody.authorityIncarnation,
          processGroupId: 'pgid-101',
          pids: [],
          verifiedBy: 'os-process-boundary',
          verifiedAt: new Date(clock).toISOString(),
        },
      }), /trusted process-boundary verification/iu);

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
          pids: [],
          verifiedBy: 'os-process-boundary',
          verifiedAt: new Date(clock).toISOString(),
        },
      }), /containmentToken mismatch/iu);

      const xfer = fence.transferCustody({
        resource: acq.custody.resourceKey,
        fromOwnerId: 'worker-1',
        toOwnerId: 'worker-2',
        toProcessGroupId: 'pgid-202',
        proofOfStop: stoppedProof(acq.custody),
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
          pids: [],
          verifiedBy: 'os-process-boundary',
          verifiedAt: new Date(clock).toISOString(),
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

      // Live operator takeover with bound verified proof settles held writer and grants operator custody.
      const op = fence.operatorTakeover({
        resource: acq.custody.resourceKey,
        operatorId: 'operator-1',
        processGroupId: 'operator-boundary',
        settledProof: stoppedProof(xfer.custody, 'operator-settled'),
      });
      assert.equal(op.custody.ownerKind, 'operator');
      assert.equal(op.custody.ownerId, 'operator-1');
      const replay = fence.reconcileHostCustody({ machineId: 'box-a', custodyEntries: [acq.custody, xfer.custody] });
      assert.deepEqual(replay.acceptedKeys, []);
      assert.deepEqual(replay.fencedTargets, [], 'Delayed snapshots for both stopped owners must be consumed');

      // Second handle advances shared DB to incarnation 2 -> first handle (incarnation 1) is immediately fenced
      // on acquire, disconnect reporting, and partition evaluation!
      fence2 = openResourceFence(dbFile, { nowMs: () => clock });
      fence2.advanceIncarnation(2);
      assert.equal(fence2.getCustody(acq.custody.resourceKey).state, 'fenced-prior-incarnation');

      const acqInc2 = fence2.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'box-b', resolvedPath: '/srv/new' },
        ownerId: 'new-inc-worker',
      });
      assert.equal(acqInc2.custody.authorityIncarnation, 2);

      assert.throws(() => fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'box-b', resolvedPath: '/srv/new2' },
        ownerId: 'stale-worker',
      }), /stale resource-fence handle/iu);

      assert.throws(() => fence.reportMachineDisconnect('box-b'), /stale resource-fence handle/iu);
      assert.equal(fence2.getCustody(acqInc2.custody.resourceKey).state, 'active', 'Stale Hub must never disrupt new incarnation custody');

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
        allowedOperations: ['git.push', 'pr.create', 'pr.comment'],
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
      assert.deepEqual(pushRes.intent.payload, { commit: 'def5678' });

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

      // A second handle must not advance or reconcile while the old executor can still send.
      let releaseHung;
      const comment = { number: 42, body: 'Build verified' };
      const hungPromise = broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-crashed-pending',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.comment',
        payload: comment,
        executeFn: () => new Promise(resolve => { releaseHung = resolve; }),
      });
      // Wait a microtask so the pending row commits before simulated crash recovery.
      await new Promise(r => setImmediate(r));
      assert.equal(broker.listIntents({ status: 'pending' }).length, 1);

      broker2 = openWriteBroker(dbFile, { executorId: 'exec-b' });
      const pendingId = broker.listIntents({ status: 'pending' })[0].intentId;
      try {
        assert.deepEqual(broker2.listIntents({ status: 'pending' })[0].payload, comment);
        assert.throws(() => openWriteBroker(dbFile, { initialIncarnation: 2 }), /prior executors are unsettled/iu);
        assert.throws(() => broker2.advanceIncarnation(2), /prior executors are unsettled/iu);
        assert.throws(() => broker2.recoverAbandonedIntents({ stoppedExecutorIds: ['exec-a'] }), /running executor/iu);
        assert.throws(() => broker2.reconcileUnknownOutcome(pendingId, { resolvedStatus: 'not-applied' }), /pending/iu);
      } finally {
        releaseHung({ reason: 'no-provider-response' });
        await hungPromise;
      }
      const reconciled = broker2.reconcileUnknownOutcome(pendingId, {
        resolvedStatus: 'not-applied',
        evidence: { checkedPrList: true },
      });
      assert.equal(reconciled.status, 'not-applied');
      assert.deepEqual(reconciled.payload, comment);

      for (const key of ['access_token', 'client_secret', 'clientSecret', 'auth_token', 'authToken', 'oauth_token', 'oauthToken', 'providerToken', 'pat']) {
        await assert.rejects(broker.submitExternalWrite({
          grantId: grant.grantId, actor: 'worker-1', idempotencyKey: 'reject-secret',
          target: { repo: 'example/repo' }, operation: 'pr.comment',
          payload: { ...comment, options: { [key]: 'not-for-persistence' } },
          executeFn: () => assert.fail('Credential-bearing payload must not be sent'),
        }), /authentication material/u);
      }
      assert.equal(broker.listIntents().some(i => i.idempotencyKey === 'reject-secret'), false);
      for (const url of [
        'ftp://example-user:example-value@example.org/file',
        'git+ssh://example-user:example%2Dvalue@example.org/repo.git',
        'https://forge.example.org/api?format=json&%61ccess_token=example-value',
        'https://forge.example.org/#token=example-value',
        'https://forge.example.org/#/callback?client_secret=example-value',
        'https://forge.example.org/api?auth_token=example-value',
        'https://forge.example.org/#oauthToken=example-value',
      ]) {
        await assert.rejects(broker.submitExternalWrite({
          grantId: grant.grantId, actor: 'worker-1', idempotencyKey: 'reject-url',
          target: { repo: 'example/repo' }, operation: 'pr.comment', payload: { body: `See ${url}` },
          executeFn: () => assert.fail('Credential-bearing URL must not reach the executor'),
        }), /authentication material/u);
      }
      assert.equal(broker.listIntents().some(i => i.idempotencyKey === 'reject-url'), false);

      // Advance shared DB to incarnation 2 on broker2 -> stale broker handle cannot issue grants,
      // recover intents, reconcile outcomes, revoke grants, or admit writes!
      broker2.advanceIncarnation(2);
      assert.throws(() => broker.issueGrant({
        actor: 'worker-1',
        provider: 'github',
        repo: 'example/repo',
        allowedOperations: ['pr.create'],
      }), /stale write-broker handle/iu);

      assert.throws(() => broker.recoverAbandonedIntents({ includeAllPriorExecutors: true }), /stale write-broker handle/iu);
      assert.throws(() => broker.reconcileUnknownOutcome(pendingId, { resolvedStatus: 'committed' }), /stale write-broker handle/iu);
      assert.throws(() => broker.revokeGrant(grant.grantId), /stale write-broker handle/iu);

      await assert.rejects(() => broker.submitExternalWrite({
        grantId: grant.grantId,
        actor: 'worker-1',
        idempotencyKey: 'idem-stale-handle',
        target: { provider: 'github', repo: 'example/repo' },
        operation: 'pr.create',
        executeFn: async () => ({ ok: true }),
      }), /stale write-broker handle/iu);

    } finally {
      if (broker2) broker2.close();
      broker.close();
    }
  });

  test('broker rejects synthetic credentials in operation text before recording or sending the write', async () => {
    const broker = openWriteBroker();
    const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    let executions = 0;
    const submit = payload => broker.submitExternalWrite({
      grantId, actor: 'worker-a', idempotencyKey: 'credential-text', target: { repo: 'example/repo' },
      operation: 'pr.comment', payload,
      executeFn: async () => { executions += 1; return { ok: true }; },
    });
    try {
      for (const prefix of ['ghp', 'gho', 'ghu', 'ghs', 'ghr', 'github_pat']) {
        const example = `${prefix}_${'A1'.repeat(18)}`;
        await assert.rejects(submit({ number: 7, body: `See \`${example}\`.` }), /must not contain authentication material/u);
      }
      for (const payload of [
        { options: { [`${'ghp'}_${'A9'.repeat(18)}`]: 'example-value' } },
        { body: 'ftp://example-token@example.org/file' },
        { options: { 'https://example.org/check?access_token=example-value': 'example-value' } },
        { message: [`Attached:\n${['-----BEGIN', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' ')}\nexample`] },
        { options: { title: `Request failed: Bearer ${'a7B_'.repeat(6)}` } },
        { body: 'Request failed: Authorization: Bearer short-example' },
        { body: 'Request failed: Authorization: token example-value' },
        { title: 'Proxy-Authorization: Negotiate example-value' },
        { options: { body: 'authorization: Digest username="example-user"' } },
      ]) {
        await assert.rejects(submit(payload), /must not contain authentication material/u);
      }
      assert.equal(executions, 0);
      assert.deepEqual(broker.listIntents(), []);

      const text = 'Bearer authentication is enabled. Prefixes ghp_, github_pat_, and ID ghp_short are examples. See ssh://git@example.org/team/repo.';
      const accepted = await submit({ number: 7, body: text });
      assert.equal(accepted.intent.status, 'committed');
      assert.equal(accepted.intent.payload.body, text);
      assert.equal(executions, 1);
    } finally { broker.close(); }
  });

  test('broker rejects credentials in grant and write identifiers before storing them', async () => {
    const dbPath = join(makeTmp('broker-id-credentials-'), 'broker.sqlite');
    const broker = openWriteBroker(dbPath);
    const grantRequest = { actor: 'worker-a', allowedOperations: ['git.push'] };
    const cleanRepo = 'https://example.org/team/repo';
    const target = { repo: cleanRepo, ref: 'refs/heads/main', expectedRevision: 'abc1234' };
    const credentialIds = [
      'https://example-user:example-value@example.org/team/repo',
      'https://example-token@example.org/team/repo',
      'ftp://example-token@example.org/file',
      'ssh://git:example-value@example.org/team/repo',
      'https://example-user:example%2Dvalue@example.org/team/repo',
      ' https://example-token@example.org/team/repo ',
      `refs/heads/${'ghp'}_${'A9'.repeat(18)}`,
    ];
    try {
      const { grantId } = broker.issueGrant({ ...grantRequest, repo: cleanRepo });
      for (const repo of ['ssh://git@example.org/team/repo', 'git@example.org:team/repo']) {
        assert.equal(broker.issueGrant({ ...grantRequest, repo }).repo, repo);
      }
      const request = {
        grantId, actor: grantRequest.actor, operation: 'git.push', idempotencyKey: 'credential-in-id',
        executeFn: () => assert.fail('Credential-bearing identifiers must not reach the executor'),
      };
      for (const value of credentialIds) {
        assert.throws(() => broker.issueGrant({ ...grantRequest, repo: value }), /^Error: Invalid repo:/u);
        for (const key of Object.keys(target)) {
          await assert.rejects(broker.submitExternalWrite({ ...request, target: { ...target, [key]: value } }),
            { message: new RegExp(`^Invalid target\\.${key}:`, 'u') });
        }
      }
      assert.deepEqual(broker.listIntents(), []);
      const db = new DatabaseSync(dbPath, { readOnly: true });
      try { assert.equal(db.prepare('SELECT COUNT(*) AS count FROM grants').get().count, 3); }
      finally { db.close(); }
      const accepted = await broker.submitExternalWrite({
        ...request, target, executeFn: async () => ({ ok: true }),
      });
      assert.equal(accepted.intent.status, 'committed');
      assert.equal(accepted.intent.repo, cleanRepo);
    } finally { broker.close(); }
  });

  test('broker actors retain the complete authenticated principal without relaxing request IDs', async () => {
    const broker = openWriteBroker();
    const actor = 'https://issuer.example.org/tenant#subject';
    const request = { actor, repo: 'example/repo', allowedOperations: ['pr.comment'] };
    try {
      assert.throws(() => broker.issueGrant({ ...request, idempotencyKey: 'request#1' }), /idempotencyKey/u);
      const { grantId } = broker.issueGrant(request);
      const write = {
        grantId, actor, target: { repo: 'example/repo' }, operation: 'pr.comment', idempotencyKey: 'comment-1',
        executeFn: async () => ({ ok: true }),
      };
      await assert.rejects(broker.submitExternalWrite({ ...write, actor: 'https://other.example.org/tenant#subject' }), /bound to/u);
      const result = await broker.submitExternalWrite(write);
      assert.equal(result.intent.status, 'committed');
      assert.equal(result.intent.actor, actor);
    } finally { broker.close(); }
  });

  test('[os-boundary] broker sanitizes every provider diagnostic before storing or returning it', async () => {
    const dbPath = join(makeTmp('broker-diagnostics-'), 'broker.sqlite');
    const broker = openWriteBroker(dbPath);
    const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    const token = `gh${'p'}_${'A9'.repeat(18)}`;
    const credential = 'example-credential-value';
    const pem = `${['-----BEGIN', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' ')}\n${credential}\n`;
    const cases = [
      ['exception', 'outcome-unknown', () => { throw new Error(`Authorization: Bearer ${credential}`); }],
      ['rejection', 'rejected', () => ({ confirmedNotApplied: true, reason: `POST https://example.org/repo?access_token=${credential}` })],
      ['ambiguous', 'outcome-unknown', () => ({ reason: pem })],
      ['truncated-token', 'outcome-unknown', () => ({ reason: `${'x'.repeat(247)} ${token}` })],
      ['clean', 'rejected', () => ({ confirmedNotApplied: true, reason: 'Revision mismatch' })],
    ];
    try {
      for (const [idempotencyKey, status, executeFn] of cases) {
        const reply = await broker.submitExternalWrite({
          grantId, actor: 'worker-a', target: { repo: 'example/repo' }, operation: 'pr.comment',
          idempotencyKey, payload: {}, executeFn,
        });
        const detail = reply.intent.errorDetail;
        assert.equal(reply.intent.status, status);
        assert.ok(detail.length <= 256);
        assert.ok(!detail.includes(credential) && !detail.includes(token.slice(0, 8)));
        if (idempotencyKey === 'clean') assert.equal(detail, 'Revision mismatch');
      }
      const stored = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const details = stored.prepare('SELECT error_detail FROM write_intents').all().map(row => row.error_detail);
        assert.ok(details.every(detail => !detail.includes(credential) && !detail.includes(token.slice(0, 8))));
      } finally { stored.close(); }
    } finally { broker.close(); }
  });

  test('broker strips credentials from provider receipts without changing committed outcomes', async () => {
    const dbPath = join(makeTmp('broker-receipt-'), 'broker.sqlite');
    const broker = openWriteBroker(dbPath);
    const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    const credential = 'example-credential-value';
    const token = `${'ghp'}_${'A9'.repeat(18)}`;
    const receipt = {
      commentId: 7,
      headers: { authorization: `Bearer ${credential}` },
      details: {
        access_token: credential,
        note: token,
        url: `https://example.org/check?access_token=${credential}`,
        attachment: `${['-----BEGIN', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' ')}\n${credential}\n`,
      },
    };
    const submit = (key, receipt) => broker.submitExternalWrite({
      grantId, actor: 'worker-a', target: { repo: 'example/repo' }, operation: 'pr.comment', idempotencyKey: key,
      payload: {}, executeFn: async () => ({ ok: true, receipt }),
    });
    try {
      const { intent } = await submit('sanitized-receipt', receipt);
      assert.equal(intent.status, 'committed');
      const expected = { commentId: 7, details: { note: '[REDACTED]', url: '[REDACTED]', attachment: '[REDACTED]' } };
      assert.deepEqual(intent.providerReceipt, expected);
      const db = new DatabaseSync(dbPath);
      try {
        const read = db.prepare('SELECT provider_receipt_json FROM write_intents WHERE intent_id = ?');
        assert.deepEqual(JSON.parse(read.get(intent.intentId).provider_receipt_json), expected);
        db.prepare('UPDATE write_intents SET provider_receipt_json = ? WHERE intent_id = ?').run(JSON.stringify(receipt), intent.intentId);
        assert.deepEqual(broker.listIntents()[0].providerReceipt, expected, 'legacy receipts are also sanitized on read');
      } finally { db.close(); }
      const unserializable = {};
      unserializable.self = unserializable;
      const second = await submit('unserializable-receipt', unserializable);
      assert.equal(second.intent.status, 'committed');
      assert.deepEqual(second.intent.providerReceipt, { redacted: true });
    } finally { broker.close(); }
  });

  test('broker rejects credential-bearing reconciliation evidence before recording a receipt', async () => {
    const broker = openWriteBroker();
    try {
      const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
      const { intent } = await broker.submitExternalWrite({
        grantId, actor: 'worker-a', idempotencyKey: 'evidence-validation', target: { repo: 'example/repo' },
        operation: 'pr.comment', payload: {}, executeFn: async () => ({ reason: 'No provider response' }),
      });
      for (const evidence of [
        { headers: { authorization: 'example-value' } },
        { details: { access_token: 'example-value' } },
        { note: 'Authorization: Bearer example-value' },
        { note: 'https://example.org/check?access_token=example-value' },
        { details: { [`${'ghp'}_${'A9'.repeat(18)}`]: 'example-value' } },
        { details: { 'https://example.org/check?access_token=example-value': 'example-value' } },
      ]) {
        assert.throws(() => broker.reconcileUnknownOutcome(intent.intentId, { resolvedStatus: 'committed', evidence }), /authentication material/u);
      }
      assert.equal(broker.listIntents()[0].status, 'outcome-unknown');
      assert.equal(broker.listIntents()[0].providerReceipt, null);
      const evidence = { revision: 'example-revision', checked: true };
      broker.reconcileUnknownOutcome(intent.intentId, { resolvedStatus: 'committed', evidence });
      assert.deepEqual(broker.listIntents()[0].providerReceipt, { reconciled: true, evidence });
    } finally { broker.close(); }
  });

  test('broker replays reordered object payloads across reopen but not reordered arrays', async () => {
    const path = join(makeTmp('broker-reordered-replay-'), 'broker.sqlite');
    let broker = openWriteBroker(path);
    const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    let executions = 0;
    const command = {
      grantId, actor: 'worker-a', idempotencyKey: 'same-payload', target: { repo: 'example/repo' }, operation: 'pr.comment',
      executeFn: async () => { executions += 1; return { ok: true }; },
    };
    try {
      const original = await broker.submitExternalWrite({
        ...command, payload: { number: 7, options: { blocks: [{ text: 'one', kind: 'text' }, { text: 'two' }], style: 'plain' } },
      });
      broker.close();
      broker = openWriteBroker(path);
      const replay = await broker.submitExternalWrite({
        ...command, payload: { options: { style: 'plain', blocks: [{ kind: 'text', text: 'one' }, { text: 'two' }] }, number: 7 },
      });
      assert.equal(replay.deduplicated, true);
      assert.equal(replay.intent.intentId, original.intent.intentId);
      assert.equal(replay.intent.payloadSha256, original.intent.payloadSha256);
      await assert.rejects(broker.submitExternalWrite({
        ...command, payload: { number: 7, options: { style: 'plain', blocks: [{ text: 'two' }, { kind: 'text', text: 'one' }] } },
      }), /reused with different/u);
      assert.equal(executions, 1);
    } finally { broker.close(); }
  });

  test('broker upgrades legacy intents without falsely claiming to recover their missing payloads', async () => {
    const dbPath = join(makeTmp('broker-migrate-'), 'broker.sqlite');
    const initial = openWriteBroker(dbPath);
    const { grantId } = initial.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    const submitted = await initial.submitExternalWrite({
      grantId, actor: 'worker-a', idempotencyKey: 'legacy-comment', target: { repo: 'example/repo' },
      operation: 'pr.comment', payload: { number: 7, body: 'Build verified' }, executeFn: async () => ({}),
    });
    initial.close();
    const legacy = new DatabaseSync(dbPath);
    legacy.exec("ALTER TABLE write_intents DROP COLUMN payload_json; ALTER TABLE write_intents DROP COLUMN executor_guarded; UPDATE meta SET value = '1' WHERE key = 'schemaVersion'");
    legacy.close();
    const reopened = openWriteBroker(dbPath);
    try {
      const [intent] = reopened.listIntents({ status: 'outcome-unknown' });
      assert.equal(intent.intentId, submitted.intent.intentId);
      assert.equal(intent.payloadSha256, submitted.intent.payloadSha256);
      assert.equal(intent.payload, null);
      const backup = new DatabaseSync(reopened.migrationBackupPath, { readOnly: true });
      try {
        assert.equal(backup.prepare("SELECT value FROM meta WHERE key = 'schemaVersion'").get().value, '1');
        assert.equal(backup.prepare('SELECT intent_id FROM write_intents').get().intent_id, intent.intentId);
        assert.equal(backup.prepare("SELECT name FROM pragma_table_info('write_intents') WHERE name = 'executor_guarded'").get(), undefined);
      } finally { backup.close(); }
    } finally {
      reopened.close();
    }
  });

  test('schema-2 broker backup retains the committed WAL state and needs no version-3 fields', () => {
    const dbPath = join(makeTmp('broker-wal-backup-'), 'broker.sqlite');
    const fresh = openWriteBroker(dbPath);
    fresh.close();
    const v2 = new DatabaseSync(dbPath);
    try {
      v2.exec("ALTER TABLE write_intents DROP COLUMN executor_guarded; UPDATE meta SET value = '2' WHERE key = 'schemaVersion'; UPDATE meta SET value = '7' WHERE key = 'authorityIncarnation'");
      assert.ok(existsSync(`${dbPath}-wal`));
      const migrated = openWriteBroker(dbPath);
      try {
        const backup = new DatabaseSync(migrated.migrationBackupPath, { readOnly: true });
        try {
          assert.equal(backup.prepare("SELECT value FROM meta WHERE key = 'schemaVersion'").get().value, '2');
          assert.equal(backup.prepare("SELECT value FROM meta WHERE key = 'authorityIncarnation'").get().value, '7');
          assert.equal(backup.prepare("SELECT name FROM pragma_table_info('write_intents') WHERE name = 'executor_guarded'").get(), undefined);
        } finally { backup.close(); }
      } finally { migrated.close(); }
    } finally { v2.close(); }
  });

  test('[os-boundary] abandoned writes recover before Hub activation only after the executor lock is released', async () => {
    const dir = makeTmp('fence-broker-recovery-');
    const dbPath = join(dir, 'broker.sqlite');
    const broker = openWriteBroker(dbPath);
    const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    let releaseExecution;
    const execution = new Promise(resolve => { releaseExecution = resolve; });
    const writing = broker.submitExternalWrite({
      grantId, actor: 'worker-a', idempotencyKey: 'pending-comment', target: { repo: 'example/repo' },
      operation: 'pr.comment', payload: { number: 7, body: 'Build verified' }, executeFn: () => execution,
    });
    const hub = createGatewayHub({
      verifyAuth: async ({ auth }) => auth?.token === 'test-admin'
        ? { ok: true, principal: 'operator-a', roles: ['admin'] }
        : { ok: true, principal: 'worker-a', roles: ['provider'] },
      statePath: join(dir, 'state.json'),
      resourceFencePath: join(dir, 'fence.sqlite'), writeBrokerPath: dbPath, requireAuthorityActivation: true,
    });
    try {
      const { port } = await hub.listen();
      async function rpc(token, op, params = {}) {
        const reply = await fetch(`http://127.0.0.1:${port}/api/v1/rpc`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ op, params }),
        });
        return reply.json();
      }
      assert.throws(() => hub.activateAuthority(), /prior executors are unsettled/u);
      assert.equal((await rpc('test-worker', 'broker.recover')).code, 'forbidden');
      assert.equal((await rpc('test-admin', 'broker.recover')).result.executorActive, true);
      assert.equal(hub.resourceFence.authorityIncarnation, 1);
      releaseExecution({});
      const { intent } = await writing;
      // Recreate the on-disk state left by an abrupt exit before the provider outcome reached SQLite.
      const crashed = new DatabaseSync(dbPath);
      crashed.prepare("UPDATE write_intents SET status = 'pending' WHERE intent_id = ?").run(intent.intentId);
      crashed.close();
      assert.equal(hub.activateAuthority(), 2);
      assert.equal(hub.resourceFence.authorityIncarnation, 2);
      assert.equal((await rpc('test-worker', 'fence.sync', { machineId: 'independent-host' })).result.authorityIncarnation, 2);
      const [recovered] = hub.writeBroker.listIntents({ status: 'outcome-unknown' });
      assert.equal(recovered.intentId, intent.intentId);
      assert.equal(recovered.errorDetail, 'executor-lock-released');
      assert.deepEqual(recovered.payload, { number: 7, body: 'Build verified' });
    } finally {
      releaseExecution({});
      await writing;
      await hub.close();
      broker.close();
    }
  });

  test('grant retries keep the original grant and expiration across reopen and authority changes', async () => {
    const path = join(makeTmp('grant-retry-'), 'broker.sqlite');
    const broker = openWriteBroker(path);
    const request = {
      actor: 'worker-a', repo: 'example/repo', idempotencyKey: 'grant-request-a',
      allowedOperations: ['pr.create', 'pr.comment'], ttlSec: 60,
    };
    const principal = { principal: 'operator-a', roles: ['admin'] };
    let grant;
    try {
      const plane = createControlPlane({ stateStore: {}, getWriteBroker: () => broker });
      const response = await plane.dispatch({ op: 'broker.grant', params: request }, principal);
      assert.equal(response.ok, true);
      grant = response.result;
      broker.advanceIncarnation(2);
    } finally { broker.close(); }
    const reopened = openWriteBroker(path);
    try {
      const plane = createControlPlane({ stateStore: {}, getWriteBroker: () => reopened });
      const replay = await plane.dispatch({ op: 'broker.grant', params: {
        ...request, allowedOperations: [...request.allowedOperations].reverse(),
      } }, principal);
      assert.equal(replay.result.grantId, grant.grantId);
      assert.equal(replay.result.expiresAt, grant.expiresAt);
      assert.equal(replay.result.revoked, true);
      const conflict = await plane.dispatch({ op: 'broker.grant', params: { ...request, ttlSec: 61 } }, principal);
      assert.equal(conflict.ok, false);
      assert.match(conflict.message, /different request/u);
      const independent = await plane.dispatch({ op: 'broker.grant', params: request }, { ...principal, principal: 'operator-b' });
      assert.notEqual(independent.result.grantId, grant.grantId);
    } finally { reopened.close(); }
  });

    test('OCI lock roots must be shared mounts; only custody databases are scoped by Gateway identity', () => {
      const root = makeTmp('fence-mount-');
      assert.throws(() => resolveHostFenceDir({ configured: '', container: true }), /shared host custody mount/iu);
      const mount = { configured: root, container: true, canonicalize: () => '/srv/shared locks' };
      assert.throws(() => resolveHostFenceDir({ ...mount, readMounts: () => '' }), /dedicated shared host mount/iu);
      assert.equal(resolveHostFenceDir({ ...mount, readMounts: () => '31 10 0:44 / /srv/shared\\040locks rw - ext4 none rw' }), '/srv/shared locks');
      assert.notEqual(defaultVenueCustodyPath(root, 'gateway-a'), defaultVenueCustodyPath(root, 'gateway-b'));
    });

  test('workspace lock publication fails without leaving an empty final lock', () => {
    const dir = makeTmp('fence-atomic-acquire-');
    const hostFenceDir = join(dir, 'locks');
    const root = join(dir, 'first');
    const other = join(dir, 'second');
    mkdirSync(root);
    mkdirSync(other);
    const asResource = path => normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path });
    const locks = createHostWorkspaceLockManager({
      hostFenceDir,
      renameLock(staged, final) {
        assert.equal(existsSync(final), false);
        assert.equal(JSON.parse(readFileSync(staged, 'utf8')).containmentToken, 'ct-first');
        throw new Error('Simulated interruption before publish');
      },
    });
    const peer = createHostWorkspaceLockManager({ hostFenceDir });
    try {
      assert.throws(() => locks.acquire(asResource(root), 'first-owner', 'ct-first'), /before publish/u);
      assert.equal(existsSync(locks.hostLockPathFor(asResource(root))), false);
      peer.acquire(asResource(other), 'second-owner', 'ct-second');
      peer.release(asResource(other), 'ct-second');
    } finally {
      locks.close();
      peer.close();
    }
  });

  test('[os-boundary] supervisor guards are reclaimed only after their last lock reference and live owner are gone', () => {
    const dir = makeTmp('fence-guard-reclaim-');
    const workspaces = ['held', 'staged', 'unreferenced', 'trigger'].map(name => {
      const path = join(dir, name);
      mkdirSync(path);
      return normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path });
    });
    const [held, staged, unreferenced, trigger] = workspaces;
    const hostFenceDir = join(dir, 'locks');
    const first = createHostWorkspaceLockManager({ hostFenceDir });
    const next = createHostWorkspaceLockManager({ hostFenceDir });
    const live = createHostWorkspaceLockManager({ hostFenceDir });
    const recovery = createHostWorkspaceLockManager({ hostFenceDir });
    const readLock = path => JSON.parse(readFileSync(path, 'utf8'));
    const guardPath = id => join(hostFenceDir, `.supervisor-${id}.sqlite`);
    try {
      const heldPath = first.acquire(held, 'worker-a', 'ct-held');
      const firstGuard = guardPath(readLock(heldPath).supervisorId);
      const stagedPath = first.acquire(staged, 'worker-a', 'ct-old');
      first.close();
      next.stageTransfer(staged, 'ct-old', 'worker-b', 'ct-new', { scope: 'gateway-a' });
      const nextGuard = guardPath(readLock(stagedPath).pendingTransfer.next.supervisorId);
      next.close();
      recovery.releaseRecovered(held, 'ct-held');
      const livePath = live.acquire(unreferenced, 'worker-c', 'ct-unreferenced');
      const liveGuard = guardPath(readLock(livePath).supervisorId);
      live.release(unreferenced, 'ct-unreferenced');

      // Closing a live guard is not required for crash recovery: another manager can
      // collect an abandoned file after acquiring its SQLite lock under the mutation guard.
      const orphanedGuard = guardPath('12345678-1234-1234-1234-123456789abc');
      const orphan = new DatabaseSync(orphanedGuard);
      try { orphan.exec('BEGIN EXCLUSIVE'); } finally { orphan.close(); }
      const triggerPath = recovery.acquire(trigger, 'worker-d', 'ct-trigger');
      const recoveryGuard = guardPath(readLock(triggerPath).supervisorId);
      assert.equal(existsSync(orphanedGuard), false);
      for (const path of [firstGuard, nextGuard, liveGuard, recoveryGuard]) assert.equal(existsSync(path), true, path);

      recovery.settleTransfer(staged, 'gateway-a', () => ({ containmentToken: 'ct-new' }));
      recovery.releaseRecovered(staged, 'ct-new');
      recovery.release(trigger, 'ct-trigger');
      recovery.close();
      for (const path of [firstGuard, nextGuard, recoveryGuard]) assert.equal(existsSync(path), false, path);
      assert.equal(existsSync(liveGuard), true);
      live.close();
      assert.equal(existsSync(liveGuard), false);
    } finally {
      first.close();
      next.close();
      live.close();
      recovery.close();
    }
  });

  test('[os-boundary] workspace lock updates version legacy records, preserve additive fields, and reject future versions', () => {
    const dir = makeTmp('fence-lock-version-');
    const workspace = join(dir, 'workspace');
    mkdirSync(workspace);
    const resource = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: workspace });
    const locks = createHostWorkspaceLockManager({ hostFenceDir: join(dir, 'locks') });
    const peer = createHostWorkspaceLockManager({ hostFenceDir: join(dir, 'locks') });
    try {
      const reservation = locks.reserve(resource, 'worker-a', 'provision-initial');
      const { lockPath } = reservation;
      const { schemaVersion, ...initial } = JSON.parse(readFileSync(lockPath, 'utf8'));
      assert.equal(schemaVersion, 1);
      const extra = { futureHint: [1, 2] };
      writeFileSync(lockPath, JSON.stringify({ ...initial, extra }));
      locks.updateReservationBoundary(reservation, 'provision-retry');
      const updated = JSON.parse(readFileSync(lockPath, 'utf8'));
      assert.equal(updated.schemaVersion, 1);
      assert.equal(updated.boundaryId, 'provision-retry');
      assert.deepEqual(updated.extra, extra);

      const unsupported = JSON.stringify({ ...updated, schemaVersion: 2 });
      writeFileSync(lockPath, unsupported);
      assert.throws(() => locks.updateReservationBoundary(reservation, 'unsupported'), /unsupported.*schemaVersion/iu);
      assert.throws(() => peer.acquire(resource, 'worker-b', 'ct-peer'), /unsupported.*schemaVersion/iu);
      assert.equal(readFileSync(lockPath, 'utf8'), unsupported);
      writeFileSync(lockPath, JSON.stringify(updated));
      locks.releaseReservation(reservation);

      const heldPath = locks.acquire(resource, 'worker-a', 'ct-old');
      const held = JSON.parse(readFileSync(heldPath, 'utf8'));
      writeFileSync(heldPath, JSON.stringify({ ...held, extra }));
      locks.stageTransfer(resource, 'ct-old', 'worker-b', 'ct-new', { managedLocally: true, scope: 'gateway-a' });
      const pending = JSON.parse(readFileSync(heldPath, 'utf8'));
      assert.equal(pending.schemaVersion, 1);
      locks.settleTransfer(resource, 'gateway-a', () => ({ containmentToken: 'ct-new' }));
      assert.deepEqual(JSON.parse(readFileSync(heldPath, 'utf8')).extra, extra);
      locks.release(resource, 'ct-new');
    } finally {
      locks.close();
      peer.close();
    }
  });

  test('[os-boundary] shared host locks reject overlapping roots in either order, even through aliases', () => {
    const dir = makeTmp('fence-overlap-');
    const parent = join(dir, 'tree');
    const child = join(parent, 'src');
    const sibling = join(dir, 'tree-other');
    const alias = join(dir, 'mounted-child');
    mkdirSync(child, { recursive: true });
    mkdirSync(sibling);
    symlinkSync(child, alias, process.platform === 'win32' ? 'junction' : 'dir');
    const root = join(dir, 'locks');
    const one = createHostWorkspaceLockManager({ hostFenceDir: root, machineId: 'box-a' });
    const two = createHostWorkspaceLockManager({ hostFenceDir: root, machineId: 'box-b' });
    const parentKey = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: parent });
    const aliasKey = `worktree:box-b:${alias.replaceAll('\\', '/').toLowerCase()}`;
    const childKey = process.platform === 'win32' ? aliasKey : `worktree:box-b:${alias}`;
    const siblingKey = normalizeResourceKey({ kind: 'worktree', machineId: 'box-b', path: sibling });
    one.acquire(parentKey, 'holder-a', 'ct-parent');
    assert.throws(() => two.acquire(childKey, 'holder-b', 'ct-child'), /overlaps a workspace/u);
    assert.throws(() => two.stageTransfer(childKey, null, 'holder-b', 'ct-child', { scope: 'gateway-b' }), /overlaps a workspace/u);
    two.acquire(siblingKey, 'holder-b', 'ct-sibling');
    one.release(parentKey, 'ct-parent');
    two.acquire(childKey, 'holder-b', 'ct-child');
    assert.throws(() => one.acquire(parentKey, 'holder-a', 'ct-parent'), /overlaps a workspace/u);

    assert.deepEqual(workspaceMountRoots('/repository', '5 1 8:1 /srv/repo /repository rw - ext4 none rw'), [
      { fs: '8:1', path: '/srv/repo' },
    ]);
    assert.deepEqual(workspaceMountRoots('/isolated', '6 1 8:1 /srv/repo/src /isolated rw - ext4 none rw'), [
      { fs: '8:1', path: '/srv/repo/src' },
    ]);
    one.close();
    two.close();
  });

    test('[os-boundary] resource-only takeover rolls back a staged lock on SQLite failure and recovers a committed stage after restart', async () => {
      const dir = makeTmp('custody-transfer-');
      const workspace = join(dir, 'workspace');
      mkdirSync(workspace);
      const hostFenceDir = join(dir, 'host');
      const fence = openResourceFence(join(dir, 'custody.sqlite'), { localMachineId: 'box' });
      const locks = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box' });
      const createAllocator = () => createWorktreeAllocator({
        machineId: 'box', worktreesRoot: join(dir, 'venues'), launchVenue: async () => assert.fail('No worker launch expected'),
        hostFenceDir, resourceFence: fence, custodyScope: 'gateway-a',
        recoverProcessBoundary: boundaryId => createVenueProcessBoundary({ boundaryId, verifyContainmentEmptyFn: () => true }),
      });
      const allocator = createAllocator();
      try {
        const { custody } = fence.acquireWriteCustody({
          resource: { kind: 'worktree', machineId: 'box', path: workspace },
          ownerId: 'old-worker', processGroupId: 'old-boundary',
        });
        const key = custody.resourceKey;
        const lockPath = locks.acquire(key, custody.ownerId, custody.containmentToken);
        const oldLock = readFileSync(lockPath, 'utf8');
        const stillLive = await allocator.handleAllocatorRpc({ op: 'custody.takeover', resource: key, operatorId: 'operator-a' });
        assert.match(stillLive.message, /supervisor is still active/u);
        locks.close();
        const originalTakeover = fence.operatorTakeover;
        fence.operatorTakeover = opts => originalTakeover({
          ...opts,
          beforeCommitFn(next) { opts.beforeCommitFn(next); throw new Error('simulated SQLite commit failure'); },
        });
        const recovered = await allocator.handleAllocatorRpc({ op: 'custody.takeover', resource: key, operatorId: 'operator-a' });
        assert.match(recovered.message, /simulated SQLite commit failure/iu);
        assert.equal(readFileSync(lockPath, 'utf8'), oldLock);
        assert.equal(fence.getCustody(key).containmentToken, custody.containmentToken);
        fence.operatorTakeover = originalTakeover;
        const takeover = await allocator.handleAllocatorRpc({ op: 'custody.takeover', resource: key, operatorId: 'operator-a' });
        assert.equal(takeover.ok, true, takeover.message);
        assert.equal(JSON.parse(readFileSync(lockPath, 'utf8')).containmentToken, takeover.custody.containmentToken);
        const reviewer = createAllocator();
        const retry = await reviewer.handleAllocatorRpc({ op: 'custody.takeover', resource: key, operatorId: 'operator-a' });
        assert.equal(retry.deduplicated, true);
        assert.deepEqual(retry.custody, takeover.custody);
        assert.equal((await reviewer.handleAllocatorRpc({
          op: 'custody.takeover', resource: key, operatorId: 'operator-b',
        })).ok, false);

        fence.releaseCustody({ resource: key, proofOfStop: stoppedProof(takeover.custody) });
        allocator.closeFence();
        const interrupted = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box' });
        const staged = fence.operatorTakeover({
          resource: key, operatorId: 'operator-b', settledProof: { stopped: true, method: 'operator-settled' },
          processGroupId: 'replacement-operator-boundary',
          beforeCommitFn(next) {
            interrupted.stageTransfer(key, takeover.custody.containmentToken, next.ownerId, next.containmentToken, { scope: 'gateway-a' });
          },
        });
        const restarted = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box' });
        assert.throws(() => restarted.acquire(key, 'unrelated', 'ct-unrelated'), /exclusively held/iu);
        assert.throws(() => fence.withCustodyWriteLock(() => restarted.settleTransfer(key, 'gateway-a', fence.getCustody)), /supervisor is still active/u);
        interrupted.close();
        fence.withCustodyWriteLock(() => restarted.settleTransfer(key, 'gateway-a', fence.getCustody));
        assert.equal(JSON.parse(readFileSync(lockPath, 'utf8')).containmentToken, staged.custody.containmentToken);
        reviewer.closeFence();
        restarted.close();
      } finally {
        locks.close();
        await allocator.disposeAll();
        fence.close();
      }
    });

  test('[os-boundary] operator custody survives restart and incarnation advance until verified release', async () => {
    const dir = makeTmp('fence-operator-lifecycle-');
    const workspace = join(dir, 'workspace');
    mkdirSync(workspace);
    const path = join(dir, 'custody.sqlite');
    const fence = openResourceFence(path, { localMachineId: 'box' });
    const operatorId = 'https://issuer.example.org/tenant#subject';
    let stopped = true;
    let recoveredBoundary;
    const makeAllocator = () => createWorktreeAllocator({
      machineId: 'box', worktreesRoot: join(dir, 'venues'), hostFenceDir: join(dir, 'locks'),
      resourceFence: fence, custodyScope: 'gateway-a',
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'static-dir', path: workspace }],
      launchVenue: async () => ({ async dispose() {} }),
      recoverProcessBoundary(boundaryId) {
        recoveredBoundary = boundaryId;
        return createVenueProcessBoundary({ boundaryId, verifyContainmentEmptyFn: () => stopped });
      },
    });
    const initial = makeAllocator();
    let replacement;
    try {
      assert.equal((await initial.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' })).ok, true);
      const [worker] = fence.listCustody();
      const resource = worker.resourceKey;
      const result = await initial.handleAllocatorRpc({ op: 'custody.takeover', resource, operatorId });
      assert.equal(result.ok, true, result.message);
      assert.equal(result.custody.ownerId, operatorId);
      assert.ok(result.custody.processGroupId);
      assert.notEqual(result.custody.processGroupId, worker.processGroupId);
      const hubFence = openResourceFence();
      try {
        hubFence.reconcileHostCustody({ machineId: 'box', custodyEntries: [result.custody] });
        assert.equal(hubFence.getCustody(resource).ownerId, operatorId);
      } finally { hubFence.close(); }
      await initial.disposeAll();
      fence.advanceIncarnation(2);
      replacement = makeAllocator();
      assert.equal(fence.getCustody(resource).state, 'fenced-prior-incarnation');
      const release = {
        op: 'custody.release', resource, operatorId,
        expectedContainmentToken: result.custody.containmentToken, confirmStopped: true,
      };
      assert.equal((await replacement.handleAllocatorRpc({ ...release, operatorId: 'operator-b' })).code, 'forbidden');
      assert.equal((await replacement.handleAllocatorRpc({ ...release, confirmStopped: false })).code, 'invalid-input');
      stopped = false;
      assert.equal((await replacement.handleAllocatorRpc(release)).ok, false);
      assert.equal(fence.getCustody(resource).state, 'fenced-prior-incarnation');
      stopped = true;
      const released = await replacement.handleAllocatorRpc(release);
      assert.equal(released.ok, true, released.message);
      assert.equal((await replacement.handleAllocatorRpc(release)).deduplicated, true);
      assert.equal(recoveredBoundary, result.custody.processGroupId);
      assert.equal(fence.getCustody(resource).state, 'released');
      assert.ok(fence.listPendingHubReleases().some(r => r.containmentToken === result.custody.containmentToken));
      assert.equal((await replacement.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' })).ok, true);
    } finally {
      await initial.disposeAll();
      await replacement?.disposeAll();
      fence.close();
    }
  });

  test('[os-boundary] rehydration does not automatically release operator custody with a matching Venue ID', async () => {
    const dir = makeTmp('fence-operator-rehydrate-');
    const worktreesRoot = join(dir, 'worktrees');
    const workspace = join(worktreesRoot, 'venue');
    mkdirSync(workspace, { recursive: true });
    const fence = openResourceFence(join(dir, 'custody.sqlite'), { localMachineId: 'box' });
    const makeAllocator = () => createWorktreeAllocator({
      machineId: 'box', worktreesRoot, hostFenceDir: join(dir, 'locks'), resourceFence: fence,
      custodyScope: 'gateway-a',
      launchVenue: async () => ({ async dispose() {} }),
      recoverProcessBoundary: boundaryId => createVenueProcessBoundary({ boundaryId, verifyContainmentEmptyFn: () => true }),
    });
    const initial = makeAllocator();
    const request = { venueId: 'held-venue', workspace };
    let replacement;
    try {
      assert.ok(await initial.rehydrateVenue(request));
      const [worker] = fence.listCustody();
      const takeover = await initial.handleAllocatorRpc({
        op: 'custody.takeover', resource: worker.resourceKey, operatorId: request.venueId,
      });
      assert.equal(takeover.ok, true, takeover.message);
      await initial.disposeAll();
      fence.advanceIncarnation(2);
      replacement = makeAllocator();
      await assert.rejects(replacement.rehydrateVenue(request), /unsettled prior-incarnation custody/u);
      const hold = fence.getCustody(worker.resourceKey);
      assert.equal(hold.ownerKind, 'operator');
      assert.equal(hold.containmentToken, takeover.custody.containmentToken);
      assert.equal(hold.state, 'fenced-prior-incarnation');
    } finally {
      try {
        await initial.disposeAll();
        await replacement?.disposeAll();
      } finally { fence.close(); }
    }
  });

  test('[os-boundary] standalone creation does not modify a held workspace and keeps its reservation until cleanup', () => {
    const dir = makeTmp('standalone-reserve-');
    const root = join(dir, 'workspace');
    mkdirSync(root);
    const parent = join(realpathSync(root), 'missing-parent');
    const child = join(parent, 'unborn');
    const hostFenceDir = join(dir, 'locks');
    const home = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box-a' });
    const peer = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box-b' });
    const parentKey = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: root });
    home.acquire(parentKey, 'held-venue', 'ct-held');
    const owners = [];
    const modes = [];
    const opts = {
      workspace: child, machineId: 'box-b', hostLockManager: peer, venueId: 'standalone', boundaryId: 'test-boundary',
      workerIdentity: { uid: 65534, gid: 65534 }, setOwner: (...args) => owners.push(args), setMode: (...args) => modes.push(args),
    };
    assert.throws(() => reserveStandaloneWorkspace(opts), /overlaps a workspace/u);
    assert.equal(existsSync(child), false);
    home.release(parentKey, 'ct-held');
    const setup = reserveStandaloneWorkspace(opts);
    assert.ok(existsSync(child));
    assert.deepEqual(owners, [[child, 65534, 65534], [parent, 65534, 65534]]);
    assert.deepEqual(modes, [[child, 0o700], [parent, 0o700]]);
    assert.throws(() => home.acquire(parentKey, 'held-venue', 'ct-held'), /overlaps a workspace/u);
    try { rmdirSync(child); rmdirSync(parent); }
    finally { peer.releaseReservation(setup.reservation); }
    home.acquire(parentKey, 'held-venue', 'ct-held');
    home.release(parentKey, 'ct-held');
    home.close();
    peer.close();
  });

  test('[os-boundary] orphan reservation recovery requires supervisor exit and verified boundary shutdown', async () => {
    const dir = makeTmp('orphan-reserve-');
    const root = join(dir, 'workspace');
    mkdirSync(root);
    const hostFenceDir = join(dir, 'locks');
    const parent = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'allocator-a' });
    const replacement = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'allocator-b' });
    const resourceKey = normalizeResourceKey({ kind: 'worktree', machineId: 'allocator-a', path: root });
    const held = parent.reserve(resourceKey, 'pending-venue', 'original-boundary');
    let live = true;
    let stops = 0;
    const recover = boundaryId => ({
      boundaryId,
      async terminateAll() { stops += 1; },
      verifyStopped() {
        assert.equal(boundaryId, 'original-boundary');
        if (live) throw new Error('containment still populated');
        return { stopped: true };
      },
    });
    await replacement.recoverReservations(resourceKey, recover);
    assert.equal(stops, 0, 'a live supervisor still owns the reservation');
    parent.releaseReservation(held, { settled: false });
    await assert.rejects(replacement.recoverReservations(resourceKey, recover), /still populated/u);
    assert.throws(() => replacement.reserve(resourceKey, 'new-venue'), /overlaps a workspace/u);
    live = false;
    await replacement.recoverReservations(resourceKey, recover);
    const renewed = replacement.reserve(resourceKey, 'new-venue');
    replacement.releaseReservation(renewed);
  });

  test('Git timeout waits for the boundary, not for the Git process pipes to close', async () => {
    const child = new EventEmitter();
    Object.assign(child, { pid: 1234, stdout: new PassThrough(), stderr: new PassThrough() });
    let stop;
    let markTerminationStarted;
    const terminationStarted = new Promise(resolve => { markTerminationStarted = resolve; });
    const stopped = new Promise(resolve => { stop = resolve; });
    const boundary = {
      spawnContained: () => child,
      async terminateAll() { markTerminationStarted(); await stopped; },
    };
    const keepAlive = setTimeout(() => {}, 1000);
    try {
      let completed = false;
      const running = defaultGitRunner(['worktree', 'add'], { timeoutMs: 15, processBoundary: boundary }).then(result => {
        completed = true;
        return result;
      });
      await terminationStarted;
      assert.equal(completed, false);
      assert.equal(child.stdout.destroyed, false);
      stop();
      const out = await running;
      assert.deepEqual(out, { status: 1, stdout: '', stderr: '', error: 'git timed out after 15ms', timedOut: true });
      assert.equal(child.stdout.destroyed, true);
      assert.equal(child.stderr.destroyed, true);
    } finally { stop(); clearTimeout(keepAlive); }
  });

  for (const reason of ['fence revocation', 'fence revocation with concurrent SIGTERM']) {
    test(`standalone ${reason} waits for disposal and unregisters before exit`, async () => {
      const processLike = new EventEmitter();
      const events = [];
      processLike.exit = code => events.push(`exit:${code}`);
      let finishDisposal;
      const disposal = new Promise(resolve => { finishDisposal = resolve; });
      const cleanup = createStandaloneShutdown(async () => {
        events.push('disposing');
        await disposal;
        events.push('settled');
      }, { close() { events.push('control'); } }, { async close() { events.push('connector'); } });
      const retire = waitForShutdown(cleanup, processLike);
      const fenced = retire();
      const inProgress = cleanup();
      await Promise.resolve();
      if (reason.includes('SIGTERM')) processLike.emit('SIGTERM');
      try {
        assert.equal(cleanup(), inProgress);
        assert.deepEqual(events, ['disposing']);
      } finally {
        finishDisposal();
        await fenced;
      }
      assert.deepEqual(events, ['disposing', 'settled', 'control', 'connector', 'exit:0']);
    });
  }

  test('initial allocator sync failure closes startup resources and preserves the original error', async () => {
    const events = [];
    const failure = new Error('fence.sync rejected');
    await assert.rejects(startAllocatorAuthority({
      allocator: { async disposeAll() { events.push('allocator'); throw new Error('cleanup failed'); } },
      controlClient: { close() { events.push('control'); } },
      connector: { async close() { events.push('connector'); } },
      async initialize() { throw failure; },
    }), err => err === failure);
    assert.deepEqual(events, ['allocator', 'control', 'connector']);
  });

  test('[os-boundary] a missing worktree recovers its old inode lock only after supervisor and boundary stop', async () => {
    const dir = makeTmp('fence-removed-worktree-');
    const anchor = join(dir, 'anchor');
    const worktreesRoot = join(dir, 'generated');
    const workspace = join(worktreesRoot, 'repo', 'repo-calm-river-1000');
    const hostFenceDir = join(dir, 'locks');
    mkdirSync(anchor);
    mkdirSync(workspace, { recursive: true });
    const fence = openResourceFence(join(dir, 'custody.sqlite'), { localMachineId: 'box' });
    const locks = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box' });
    let boundaryStopped = false;
    let launched = 0;
    const allocator = createWorktreeAllocator({
      machineId: 'box', worktreesRoot, hostFenceDir, resourceFence: fence,
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: anchor }],
      recoverProcessBoundary: boundaryId => createVenueProcessBoundary({
        boundaryId, verifyContainmentEmptyFn: () => boundaryStopped,
      }),
      async gitRunner(args) {
        if (args.includes('add')) mkdirSync(args.at(-2));
        return { status: 0 };
      },
      async launchVenue() { launched += 1; return {}; },
    });
    try {
      const { custody } = fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'box', path: workspace },
        ownerId: 'prior-venue', processGroupId: 'prior-boundary',
      });
      const lockPath = locks.acquire(custody.resourceKey, custody.ownerId, custody.containmentToken);
      rmdirSync(workspace);
      assert.notEqual(locks.hostLockPathFor(custody.resourceKey), lockPath);
      const provision = () => allocator.handleAllocatorRpc({
        op: 'venue.provision', sourceId: 'repo', codename: 'calm-river-1000',
      });
      assert.match((await provision()).message, /supervisor is still active/u);
      locks.close();
      assert.match((await provision()).message, /not empty/u);
      assert.equal(existsSync(lockPath), true);
      assert.equal(launched, 0);
      boundaryStopped = true;
      const reply = await provision();
      assert.equal(reply.ok, true, reply.message);
      assert.equal(existsSync(workspace), true);
      assert.equal(existsSync(lockPath), false);
      assert.notEqual(fence.getCustody(custody.resourceKey).containmentToken, custody.containmentToken);
      assert.equal(launched, 1);
    } finally {
      locks.close();
      try { await allocator.disposeAll(); } finally { fence.close(); }
    }
  });

  test('[os-boundary] provisioning changes ownership only when it creates the repo worktree parent', async () => {
    const dir = makeTmp('fence-base-owner-');
    const worktreesRoot = join(dir, 'venues');
    const owned = join(worktreesRoot, 'existing');
    const fresh = join(worktreesRoot, 'new');
    const sourcePath = join(dir, 'anchor');
    mkdirSync(owned, { recursive: true });
    mkdirSync(sourcePath);
    const ownership = [];
    const allocator = createWorktreeAllocator({
      worktreesRoot, hostFenceDir: join(dir, 'locks'),
      sources: [
        { sourceId: 'existing', repo: 'example/existing', path: sourcePath },
        { sourceId: 'new', repo: 'example/new', path: sourcePath },
      ],
      workerIdentity: { uid: 65534, gid: 65534 },
      chownCreatedDirectory: (...args) => ownership.push(args),
      async gitRunner(args) {
        if (args.includes('add')) mkdirSync(args.at(-2));
        return { status: 0 };
      },
      async launchVenue() { return { async dispose() {} }; },
    });
    try {
      for (const sourceId of ['existing', 'new', 'new']) {
        const result = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId });
        assert.equal(result.ok, true, result.message);
      }
      assert.deepEqual(ownership, [[join(realpathSync(worktreesRoot), 'new'), 65534, 65534]]);
      assert.ok(existsSync(fresh) && existsSync(owned));
    } finally { await allocator.disposeAll(); }
  });

  test('provisioning refuses a held ancestor before creating any directories or running Git', async () => {
    const dir = makeTmp('fence-provision-overlap-');
    const anchor = join(dir, 'anchor');
    const held = join(dir, 'held');
    const worktreesRoot = join(held, 'generated');
    const hostFenceDir = join(dir, 'locks');
    mkdirSync(anchor);
    mkdirSync(held);
    const locks = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box-a' });
    const heldKey = normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: held });
    locks.acquire(heldKey, 'held-venue', 'ct-held');
    const allocator = createWorktreeAllocator({
      worktreesRoot, hostFenceDir, machineId: 'box-b',
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: anchor }],
      async gitRunner() { assert.fail('Overlapping provisioning must not run Git'); },
      async launchVenue() { assert.fail('Overlapping provisioning must not launch a Venue'); },
    });
    try {
      const result = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' });
      assert.equal(result.code, 'custody-conflict', result.message);
      assert.equal(existsSync(worktreesRoot), false);
    } finally {
      try { await allocator.disposeAll(); }
      finally {
        try { locks.release(heldKey, 'ct-held'); }
        finally { locks.close(); }
      }
    }
  });

  test('worktree provisioning keeps its reservation through cleanup when containment cannot be created', async () => {
    const dir = makeTmp('fence-provision-');
    const repo = join(dir, 'repo');
    mkdirSync(repo);
    const hostFenceDir = join(dir, 'locks');
    const peer = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'peer' });
    const removed = [];
    let workspace, branch, rootKey;
    const allocator = createWorktreeAllocator({
      worktreesRoot: join(dir, 'worktrees'), hostFenceDir,
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: repo }],
      async gitRunner(args) {
        assert.ok(args.includes(`core.hooksPath=${process.platform === 'win32' ? 'NUL' : '/dev/null'}`));
        if (args.includes('add')) {
          [branch, workspace] = args.slice(-3);
          rootKey = normalizeResourceKey({ kind: 'worktree', machineId: 'peer', path: join(dir, 'worktrees') });
          assert.throws(() => peer.acquire(rootKey, 'peer-worker', 'ct-peer'), /overlaps a workspace/u);
          mkdirSync(workspace);
        } else if (args.includes('remove')) {
          assert.throws(() => peer.acquire(rootKey, 'peer-worker', 'ct-peer'), /overlaps a workspace/u);
          rmSync(args.at(-1), { recursive: true });
          removed.push('worktree');
        } else if (args.includes('-D')) {
          assert.equal(args.at(-1), branch);
          removed.push('branch');
        }
        return { status: 0 };
      },
      createProcessBoundary() { throw new Error('cgroup delegation unavailable'); },
      launchVenue: async () => assert.fail('Uncontained Venue must not start'),
    });
    try {
      const result = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' });
      assert.equal(result.ok, false);
      assert.match(result.message, /delegation unavailable/u);
      assert.deepEqual(removed, ['worktree', 'branch']);
      assert.equal(existsSync(workspace), false);
      peer.acquire(rootKey, 'peer-worker', 'ct-peer');
      peer.release(rootKey, 'ct-peer');
    } finally {
      try { await allocator.disposeAll(); } finally { peer.close(); }
    }
  });

  for (const failure of ['termination', 'stop verification']) {
    test(`[os-boundary] failed provisioning ${failure} retains the runtime for shutdown`, async () => {
      const dir = makeTmp('fence-provision-finalize-');
      const repo = join(dir, 'repo');
      const worktreesRoot = join(dir, 'worktrees');
      const hostFenceDir = join(dir, 'locks');
      mkdirSync(repo);
      let attempts = 0;
      let disposed = 0;
      let launched;
      const allocator = createWorktreeAllocator({
        worktreesRoot, hostFenceDir,
        sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: repo }],
        async gitRunner(args) {
          if (args.includes('rev-parse')) return { status: 0, stdout: 'refs/heads/main\n' };
          assert.ok(args.includes('add'));
          mkdirSync(args.at(-2));
          return { status: 0 };
        },
        createProvisioningBoundary: () => ({
          boundaryId: 'provision-boundary',
          async terminateAll() {
            attempts += 1;
            if (attempts === 1 && failure === 'termination') throw new Error('provisioning termination failed');
          },
          verifyStopped: () => ({ stopped: failure !== 'stop verification' || attempts > 1 }),
        }),
        async launchVenue(details) {
          launched = details;
          return {
            async dispose() { disposed += 1; },
            async attach() { assert.fail('Unsettled Venue must not admit attachments'); },
          };
        },
      });
      const peer = createHostWorkspaceLockManager({ hostFenceDir });
      try {
        const reply = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' });
        assert.equal(reply.ok, false);
        assert.match(reply.message, /provisioning (?:termination failed|boundary has not been verified stopped)/u);
        assert.ok(allocator.managedVenues.has(launched.venueId));
        assert.equal(allocator.resourceFence.getCustody(launched.custody.resourceKey).state, 'active');
        assert.equal((await allocator.handleVenueRpc({
          op: 'venue.attach', venueId: launched.venueId,
        })).code, 'venue-unsettled');
        assert.throws(() => peer.acquire(launched.custody.resourceKey, 'peer-worker', 'ct-peer'), /overlaps a workspace/u);
        await allocator.disposeAll({
          beforeClose() {
            assert.equal(disposed, 1);
            assert.equal(allocator.resourceFence.getCustody(launched.custody.resourceKey).state, 'released');
          },
        });
        assert.equal(attempts, 2);
        assert.equal(allocator.managedVenues.size, 0);
        peer.acquire(launched.custody.resourceKey, 'peer-worker', 'ct-peer');
        peer.release(launched.custody.resourceKey, 'ct-peer');
      } finally {
        peer.close();
        await allocator.disposeAll();
      }
    });
  }

  test('[os-boundary] failed startup retains a non-admitting Venue and retries runtime and worktree cleanup', async () => {
    const dir = makeTmp('fence-startup-cleanup-');
    const repo = join(dir, 'repo');
    mkdirSync(repo);
    let attempts = 0;
    let branchDeletes = 0;
    let worktreeRemovals = 0;
    let launched;
    const allocator = createWorktreeAllocator({
      worktreesRoot: join(dir, 'worktrees'), hostFenceDir: join(dir, 'locks'),
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: repo }],
      async gitRunner(args) {
        if (args.includes('add')) mkdirSync(args.at(-2));
        if (args.includes('remove')) {
          worktreeRemovals += 1;
          rmdirSync(args.at(-1));
        }
        if (args.includes('-D') && ++branchDeletes === 1) return { status: 1 };
        return { status: 0 };
      },
      async launchVenue(details) {
        launched = details;
        return {
          async status() { throw new Error('startup status failed'); },
          async dispose() {
            if (++attempts === 1) throw new Error('runtime disposal failed');
          },
          async attach() { assert.fail('Unsettled Venue admitted an attachment'); },
        };
      },
    });
    try {
      const reply = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' });
      assert.match(reply.message, /startup status failed/u);
      const { venueId, workspace, custody } = launched;
      assert.equal(allocator.managedVenues.get(venueId).processBoundary, launched.processBoundary);
      assert.equal((await allocator.handleVenueRpc({ op: 'venue.attach', venueId })).code, 'venue-unsettled');
      assert.equal(allocator.resourceFence.getCustody(custody.resourceKey).state, 'active');
      assert.equal(existsSync(workspace), true);
      const firstDestroy = await allocator.handleAllocatorRpc({ op: 'venue.destroy', venueId });
      assert.match(firstDestroy.message, /failed Venue branch/u);
      assert.ok(allocator.managedVenues.has(venueId));
      assert.equal((await allocator.handleAllocatorRpc({ op: 'venue.destroy', venueId })).ok, true);
      assert.equal(allocator.managedVenues.has(venueId), false);
      assert.equal(allocator.resourceFence.getCustody(custody.resourceKey).state, 'released');
      assert.deepEqual([attempts, branchDeletes, worktreeRemovals], [2, 2, 1]);
    } finally { await allocator.disposeAll(); }
  });

  for (const timedOutStep of ['remove', '-D']) {
    test(`[os-boundary] cleanup retries ${timedOutStep} in a fresh recorded boundary after timeout`, async () => {
      const dir = makeTmp('fence-cleanup-rotation-');
      const repo = join(dir, 'repo');
      const hostFenceDir = join(dir, 'locks');
      mkdirSync(repo);
      let created = 0;
      let timedOut = false;
      let denyStopProof = true;
      let removed = 0;
      let verified = false;
      let launched;
      const allocator = createWorktreeAllocator({
        worktreesRoot: join(dir, 'worktrees'), hostFenceDir,
        sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: repo }],
        createProvisioningBoundary() {
          const number = ++created;
          if (number > 1) assert.equal(verified, true, 'replacement requires old boundary verification');
          return {
            boundaryId: `git-boundary-${number}`,
            closed: false,
            async terminateAll() { this.closed = true; },
            verifyStopped() {
              if (number === 1 && denyStopProof) throw new Error('Shutdown has not been proven');
              if (number === 1) verified = true;
              return { stopped: true };
            },
          };
        },
        async gitRunner(args, { processBoundary }) {
          assert.equal(processBoundary.closed, false, 'never dispatch Git to a closed boundary');
          if (args.includes('add')) {
            mkdirSync(args.at(-2));
          } else {
            const reservations = readdirSync(hostFenceDir).filter(name => name.endsWith('.lock'))
              .map(name => JSON.parse(readFileSync(join(hostFenceDir, name), 'utf8')))
              .filter(row => row.reservationToken);
            assert.equal(reservations.length, 1);
            assert.equal(reservations[0].boundaryId, processBoundary.boundaryId, 'persist recovery identity before Git starts');
            if (!timedOut && args.includes(timedOutStep)) {
              timedOut = true;
              await processBoundary.terminateAll();
              return { status: 1, error: 'git timed out' };
            }
            if (args.includes('remove')) {
              removed += 1;
              rmdirSync(args.at(-1));
            }
          }
          return { status: 0 };
        },
        async launchVenue(details) {
          launched = details;
          return { async status() { throw new Error('startup failed'); }, async dispose() {} };
        },
      });
      try {
        assert.equal((await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' })).ok, false);
        assert.equal(timedOut, true);
        const destroy = () => allocator.handleAllocatorRpc({ op: 'venue.destroy', venueId: launched.venueId });
        const blocked = await destroy();
        assert.equal(blocked.ok, false);
        assert.match(blocked.message, /not been proven/u);
        assert.equal(created, 1);
        denyStopProof = false;
        const done = await destroy();
        assert.equal(done.ok, true, done.message);
        assert.equal(created, 2);
        assert.equal(removed, 1);
        assert.equal(allocator.resourceFence.getCustody(launched.custody.resourceKey).state, 'released');
      } finally {
        denyStopProof = false;
        await allocator.disposeAll();
      }
    });
  }

  for (const timedOutStep of ['worktree', 'branch']) {
    test(`[os-boundary] uncertain ${timedOutStep} removal is settled only after Git confirms absence`, async () => {
      const dir = makeTmp('fence-cleanup-verify-');
      const repo = join(dir, 'repo');
      mkdirSync(repo);
      let path, branch, launched;
      let boundaryNumber = 0;
      let registered = true;
      let branchPresent = true;
      let stopVerified = false;
      let failedProbe = false;
      const operations = [];
      const allocator = createWorktreeAllocator({
        worktreesRoot: join(dir, 'worktrees'), hostFenceDir: join(dir, 'locks'),
        sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'worktree-root', path: repo }],
        createProvisioningBoundary() {
          const number = ++boundaryNumber;
          return {
            boundaryId: `git-boundary-${number}`,
            closed: false,
            async terminateAll() { this.closed = true; },
            verifyStopped() {
              if (number === 1) stopVerified = true;
              return { stopped: true };
            },
          };
        },
        async gitRunner(args, { processBoundary: boundary }) {
          if (args.includes('add')) {
            branch = args.at(-3);
            path = args.at(-2);
            mkdirSync(path);
          } else if (args.includes('list')) {
            assert.equal(stopVerified, true);
            operations.push('list');
            if (failedProbe) return { status: 128 };
            return { status: 0, stdout: `worktree ${repo}\0HEAD example\0\0${registered ? `worktree ${path}\0HEAD example\0\0` : ''}` };
          } else if (args.includes('show-ref')) {
            assert.equal(stopVerified, true);
            assert.equal(args.at(-1), `refs/heads/${branch}`);
            operations.push('show-ref');
            if (failedProbe) return { status: 128 };
            return { status: branchPresent ? 0 : 1, stderr: '' };
          } else if (args.includes('remove')) {
            operations.push('remove');
            assert.equal(registered, true, 'do not remove an unregistered worktree again');
            rmdirSync(path);
            registered = false;
            if (timedOutStep === 'worktree') {
              await boundary.terminateAll();
              return { status: 1, timedOut: true };
            }
          } else if (args.includes('-D')) {
            operations.push('delete');
            assert.equal(branchPresent, true, 'do not delete an absent branch again');
            branchPresent = false;
            if (timedOutStep === 'branch') {
              await boundary.terminateAll();
              return { status: 1, timedOut: true };
            }
          }
          return { status: 0 };
        },
        async launchVenue(details) {
          launched = details;
          return { async status() { throw new Error('startup failed'); }, async dispose() {} };
        },
      });
      try {
        assert.equal((await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' })).ok, false);
        const destroy = () => allocator.handleAllocatorRpc({ op: 'venue.destroy', venueId: launched.venueId });
        failedProbe = true;
        const pending = await destroy();
        assert.match(pending.message, /Could not verify/u);
        assert.equal(allocator.resourceFence.getCustody(launched.custody.resourceKey).state, 'active');
        failedProbe = false;
        const released = await destroy();
        assert.equal(released.ok, true, released.message);
        assert.deepEqual(operations, timedOutStep === 'worktree' ? ['remove', 'list', 'list', 'delete'] : ['remove', 'delete', 'show-ref', 'show-ref']);
        assert.equal(allocator.resourceFence.getCustody(launched.custody.resourceKey).state, 'released');
      } finally { await allocator.disposeAll(); }
    });
  }

  test('[os-boundary] failed startup attachment retries once the previous supervisor closes its guard', async () => {
    const dir = makeTmp('fence-peer-retry-');
    const worktreesRoot = join(dir, 'venues');
    const workspace = join(worktreesRoot, 'workspace');
    const hostFenceDir = join(dir, 'locks');
    mkdirSync(workspace, { recursive: true });
    const fence = openResourceFence(join(dir, 'custody.sqlite'), { localMachineId: 'box-a' });
    const old = createHostWorkspaceLockManager({ hostFenceDir, machineId: 'box-a' });
    const { custody } = fence.acquireWriteCustody({
      resource: { kind: 'worktree', machineId: 'box-a', path: workspace },
      ownerId: 'venue-a', processGroupId: 'old-boundary',
    });
    old.acquire(custody.resourceKey, custody.ownerId, custody.containmentToken);
    const attachments = [];
    const allocator = createWorktreeAllocator({
      machineId: 'box-a', worktreesRoot, hostFenceDir, resourceFence: fence,
      recoverProcessBoundary: boundaryId => createVenueProcessBoundary({ boundaryId, verifyContainmentEmptyFn: () => true }),
      async launchVenue(details) {
        assert.notEqual(details.custody.containmentToken, custody.containmentToken);
        return { async attach(req) { attachments.push(req.sessionId); } };
      },
    });
    const logs = [];
    const options = {
      onLog: event => logs.push(event),
      controlClient: { async call() {
        return {
          venues: [{ venueId: 'venue-a', machineId: 'box-a', workspace, prefix: 'unit' }],
          sessions: [{ sessionId: 'session-a', status: 'running' }],
          attachments: [{ venueId: 'venue-a', sessionId: 'session-a', status: 'attached' }],
        };
      } },
    };
    try {
      assert.equal((await allocator.reconcileActiveAttachments(options)).skipped, 1);
      assert.ok(logs.some(e => /supervisor is still active/u.test(e.error ?? '')));
      old.close();
      assert.equal((await allocator.reconcileActiveAttachments({ ...options, recoveredOnly: true })).connected, 1);
      assert.equal((await allocator.reconcileActiveAttachments({ ...options, recoveredOnly: true })).attempted, 0);
      assert.deepEqual(attachments, ['session-a']);
    } finally {
      old.close();
      try { await allocator.disposeAll(); } finally { fence.close(); }
    }
  });

  test('failed rehydration retains custody until allocator shutdown can retry release', async () => {
    const dir = makeTmp('fence-rehydration-cleanup-');
    const worktreesRoot = join(dir, 'worktrees');
    const workspace = join(worktreesRoot, 'venue');
    mkdirSync(workspace, { recursive: true });
    const fence = openResourceFence(join(dir, 'custody.sqlite'));
    const release = fence.releaseCustody;
    let failRelease = true;
    fence.releaseCustody = request => {
      if (failRelease) throw new Error('custody database temporarily unavailable');
      return release(request);
    };
    let disposed = 0;
    let custody;
    const allocator = createWorktreeAllocator({
      machineId: 'allocator', worktreesRoot, hostFenceDir: join(dir, 'locks'), resourceFence: fence,
      async launchVenue(details) {
        custody = details.custody;
        return {
          async status() { return { venueModelRequests: 1 }; },
          async dispose() { disposed += 1; },
        };
      },
    });
    try {
      const request = { venueId: 'rehydrated-venue', workspace };
      await assert.rejects(allocator.rehydrateVenue(request), /venueModelRequests=1/u);
      await assert.rejects(allocator.rehydrateVenue(request), /shutdown cleanup is pending/u);
      assert.equal(fence.getCustody(custody.resourceKey).state, 'active');
      failRelease = false;
      await allocator.disposeAll();
      assert.equal(fence.getCustody(custody.resourceKey).state, 'released');
      assert.equal(allocator.managedVenues.size, 0);
      assert.equal(disposed, 1);
    } finally {
      await allocator.disposeAll();
      fence.close();
    }
  });

  test('allocator rejects executable filters from a bare Git source before running any Git command', async () => {
    const dir = makeTmp('fence-bare-source-');
    const anchor = join(dir, 'bare');
    mkdirSync(join(anchor, 'objects'), { recursive: true });
    writeFileSync(join(anchor, 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(anchor, 'config'), '[core]\n bare = true\n[filter "sample"]\n smudge = example-filter\n');
    const worktreesRoot = join(dir, 'worktrees');
    const allocator = createWorktreeAllocator({
      worktreesRoot, hostFenceDir: join(dir, 'locks'),
      sources: [{ sourceId: 'bare', repo: 'example/repo', kind: 'worktree-root', path: anchor }],
      async gitRunner() { assert.fail('Unsafe Git config must be rejected before Git runs'); },
      async launchVenue() { assert.fail('Unsafe Git config must not launch a Venue'); },
    });
    try {
      const result = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'bare' });
      assert.equal(result.ok, false);
      assert.match(result.message, /executable filter/u);
      assert.equal(existsSync(worktreesRoot), false);
      writeFileSync(join(anchor, 'config'), '[core]\n bare = true\n');
      assert.doesNotThrow(() => buildWorkerCredentialEnv({}, { workspaceDir: anchor }));
    } finally { await allocator.disposeAll(); }
  });

  test('a remote custody key is not resolved through a coincident Gateway symlink', () => {
    const dir = makeTmp('fence-remote-');
    const target = join(dir, 'target');
    const alias = join(dir, 'workspace');
    mkdirSync(target);
    symlinkSync(target, alias, process.platform === 'win32' ? 'junction' : 'dir');
    const fence = openResourceFence(':memory:', { localMachineId: 'gateway-box' });
    const remotePath = { kind: 'worktree', machineId: 'remote-box', resolvedPath: alias };
    const remoteKey = normalizeResourceKey(remotePath);
    try {
      const synced = fence.reconcileHostCustody({
        machineId: 'remote-box',
        custodyEntries: [{
          resourceKey: remoteKey, ownerId: 'remote-venue', ownerKind: 'worker',
          containmentToken: 'ct-remote', processGroupId: 'remote-boundary', authorityIncarnation: 1,
        }],
      });
      assert.deepEqual(synced.acceptedKeys, [remoteKey]);
      assert.equal(fence.getCustody(remoteKey).ownerId, 'remote-venue');
      assert.equal(fence.canScheduleWork({ resource: remoteKey }).allowed, false);
      assert.throws(() => fence.getCustody({ ...remotePath, resolvedPath: undefined, path: alias }), /host-resolved/u);
      const localKey = normalizeResourceKey({ ...remotePath, machineId: 'gateway-box' });
      assert.throws(() => fence.getCustody(localKey), /symlink alias/u);
    } finally { fence.close(); }
  });

  test('Venue state is unique by default and refuses pre-existing state or worker-home links', () => {
    const parent = realpathSync(makeTmp('venue-state-'));
    const first = createVenueStateDirectories({ tempRoot: parent });
    const second = createVenueStateDirectories({ tempRoot: parent });
    assert.notEqual(first.stateDir, second.stateDir);
    assert.ok(existsSync(first.workerHomeDir) && existsSync(second.workerHomeDir));
    const alias = join(parent, 'state-link');
    const unrelated = join(parent, 'unrelated');
    mkdirSync(unrelated);
    symlinkSync(unrelated, alias, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => createVenueStateDirectories({ baseDir: alias }), { code: 'EEXIST' });
    assert.equal(existsSync(join(unrelated, 'worker-home')), false);
    const existing = join(parent, 'existing');
    mkdirSync(existing);
    symlinkSync(unrelated, join(existing, 'worker-home'), process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => createVenueStateDirectories({ baseDir: existing }), { code: 'EEXIST' });
    const replaceable = join(parent, 'replaceable');
    const state = createVenueStateDirectories({ baseDir: replaceable });
    renameSync(replaceable, join(parent, 'moved'));
    mkdirSync(replaceable);
    assert.throws(() => state.remove(), /replaced Venue state directory/u);
    assert.equal(existsSync(replaceable), true);
  });

  test('descriptor file tools reject a credential directory as the workspace root', () => {
    const root = makeTmp('fence-credential-root-');
    for (const segments of [['.ssh'], ['.AWS', 'workspace'], ['.config', 'gh']]) {
      assert.throws(() => createWorkspaceFileTools(join(root, ...segments), {}), /credential boundary/u);
    }
  });

  test('file tool dispatch serializes complete edits to the same normalized path', async () => {
    const root = makeTmp('fence-file-dispatch-');
    const files = new Map([['note.txt', 'left right']]);
    const started = [];
    let releaseFirst;
    const firstCanWrite = new Promise(resolve => { releaseFirst = resolve; });
    const dispatch = createWorkspaceFileDispatcher(root, async (_name, segments, { old_str, new_str }) => {
      const key = segments.join('/');
      started.push(old_str);
      const original = files.get(key) ?? '';
      if (old_str === 'left') await firstCanWrite;
      if (!original.includes(old_str)) throw new Error('Text not found');
      files.set(key, original.replace(old_str, new_str));
    });
    const first = dispatch('edit', { path: './note.txt', old_str: 'left', new_str: 'one' });
    const second = dispatch('edit', { path: join(root, 'note.txt'), old_str: 'right', new_str: 'two' });
    try {
      await assert.rejects(dispatch('edit', { path: 'other.txt', old_str: 'independent', new_str: 'three' }), /not found/u);
      assert.deepEqual(started, ['left', 'independent']);
    } finally { releaseFirst(); }
    await Promise.all([first, second]);
    assert.equal(files.get('note.txt'), 'one two');
    await assert.rejects(dispatch('edit', { path: 'note.txt', old_str: 'missing', new_str: 'three' }), /not found/u);
    await dispatch('edit', { path: 'note.txt', old_str: 'two', new_str: 'three' });
    assert.equal(files.get('note.txt'), 'one three');
  });

  test('workspace root and relative path are checked together for credential stores', () => {
    const root = join(makeTmp('fence-combined-root-'), '.config');
    for (const path of ['gh/hosts.yml', 'GH/hosts.yml', join(root, 'gh', 'hosts.yml'), 'git/credentials', 'custom-xdg/GIT/Credentials']) {
      assert.throws(() => workspaceFileSegments(root, path), /credential boundary/u);
    }
    assert.deepEqual(workspaceFileSegments(root, 'editor/settings.json'), ['editor', 'settings.json']);
    assert.deepEqual(workspaceFileSegments(root, 'git/config'), ['git', 'config']);
  });

  test('descriptor file tools reject traversal and credential paths before touching the filesystem', () => {
    assert.throws(() => executeWorkspaceFileTool(-1, 'view', ['..', 'readme.txt'], {}), /relative file path/u);
    assert.throws(() => executeWorkspaceFileTool(-1, 'view', ['.git', 'config'], {}), /credential boundary/u);
    assert.throws(() => executeWorkspaceFileTool(-1, 'view', ['custom-xdg', 'git', 'credentials'], {}), /credential boundary/u);
    assert.throws(() => executeWorkspaceFileTool(-1, 'create', ['safe', 'folder/name.txt'], {}), /relative file path/u);
  });

  test('worker Git configuration rejects credentials in remote URL parameters and rewrite bases', () => {
    const workspace = makeTmp('fence-git-url-');
    mkdirSync(join(workspace, '.git'));
    const config = join(workspace, '.git', 'config');
    for (const text of [
      '[remote "origin"]\n url = "ftp://example-user:example-value@example.org/repo.git"\n',
      '[url "git+ssh://example-user:example%2Dvalue@example.org/repo.git"]\n insteadOf = repo:\n',
      '[http]\n proxy = "http://example-user:example-value@example.org:8080"\n',
      '[remote "origin"]\n proxy = "https://example.org/proxy?access_token=example-value"\n',
      '[remote "origin"]\n url = "https://forge.example.org/repo.git?%61ccess_token=example-value"\n',
      '[remote "origin"]\n pushurl = https://forge.example.org/repo.git#token=example-value\n',
      '[url "https://forge.example.org/repo.git?sig=example-value"]\n insteadOf = repo:\n',
      '[url "https://forge.example.org/repo.git#callback?client_secret=example-value"]\n pushInsteadOf = repo:\n',
      '[remote "origin"]\n url = "https://forge.example.org/repo.git?auth_token=example-value"\n',
      '[url "https://forge.example.org/repo.git#oauthToken=example-value"]\n insteadOf = repo:\n',
    ]) {
      writeFileSync(config, text);
      assert.throws(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }), /embedded remote credentials/u);
    }
    writeFileSync(config, '[remote "origin"]\n url = "https://forge.example.org/repo.git?format=json"\n');
    assert.doesNotThrow(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }));
    writeFileSync(config, '[remote "origin"]\n url = "ssh://git@example.org/repo.git"\n');
    assert.doesNotThrow(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }));
  });

  test('certifying an empty boundary permanently closes spawn and PID admissions', () => {
    let boundary;
    boundary = createVenueProcessBoundary({
      platform: 'win32',
      verifyContainmentEmptyFn() {
        assert.throws(() => boundary.spawnContained('worker'), /closed\/fenced/u);
        return true;
      },
      spawnFn: () => assert.fail('No worker can start after verification begins'),
    });
    assert.equal(boundary.verifyStopped().stopped, true);
    assert.throws(() => boundary.registerPid(1000), /closed\/fenced/u);
  });

  test('a reconstructed boundary cannot certify shutdown from an empty local PID list', async () => {
    const boundaryId = 'prior-worker';
    const unknown = createVenueProcessBoundary({ boundaryId, requireEnforcedContainment: false, cgroupProcsPath: ' ' });
    await unknown.terminateAll();
    assert.throws(() => unknown.verifyStopped(), /verifiable enforced containment/u);

    let populated = true;
    const recovered = createVenueProcessBoundary({ boundaryId, verifyContainmentEmptyFn: () => !populated });
    assert.throws(() => recovered.verifyStopped(), /not verified empty/u);
    populated = false;
    assert.equal(recovered.verifyStopped().stopped, true);

    const procs = join(makeTmp('fence-recovered-procs-'), 'cgroup.procs');
    const cgroup = createVenueProcessBoundary({
      boundaryId, cgroupProcsPath: procs, isAliveFn: () => false,
    });
    writeFileSync(procs, '1234\n');
    assert.throws(() => cgroup.verifyStopped(), /live PIDs still running/u);
    writeFileSync(procs, '');
    assert.equal(cgroup.verifyStopped().stopped, true);
  });

    test('kernel containment holds custody through failed enrollment and verifies stop only after the cgroup is empty and sealed', async () => {
      const dir = makeTmp('venue-containment-');
      let populated = false;
      let removed = false;
      let killed = false;
      const fs = {
        accessSync() {},
        statSync: () => ({ uid: 0, mode: 0o700, dev: 1, ino: 2 }),
        statfsSync: () => ({ type: 0x63677270 }),
        mkdirSync() {},
        chownSync() {},
        readFileSync: path => path.endsWith('cgroup.events') ? `populated ${Number(populated)}\n` : (populated ? '1234\n' : ''),
        writeFileSync(path, value) {
          assert.match(path, /cgroup\.kill$/u);
          assert.equal(value, '1');
          killed = true;
          populated = false;
        },
        rmdirSync() { assert.equal(populated, false); removed = true; },
      };
      const boundary = createLinuxVenueProcessBoundary({ root: dir, uid: 1000, gid: 1000, fs });
      const runtime = boundary.createSdkConnection({ forSpawnedStdio: options => options }, {
        runtimePath: process.execPath, baseDirectory: dir, env: {},
      });
      assert.match(runtime.args[1], /cgroup|setpriv/u);
      assert.throws(() => boundary.assertSdkEnrolled(), /not enrolled/u);
      populated = true;
      boundary.assertSdkEnrolled();
      assert.throws(() => boundary.verifyStopped(), /still populated/u);
      await boundary.terminateAll();
      const proof = boundary.verifyStopped({ containmentToken: 'ct-test', authorityIncarnation: 1 });
      assert.equal(proof.containmentKind, 'cgroup');
      assert.ok(killed && removed && boundary.closed);

      const workspace = join(dir, 'workspace');
      let stopCalls = 0;
      let launches = 0;
      class FakeSdk {
        async start() { launches += 1; }
        async stop() { stopCalls += 1; }
      }
      const fakeBoundary = {
        createSdkConnection: () => ({}),
        assertSdkEnrolled: () => { throw new Error('SDK not enrolled'); },
        async terminateAll() { stopCalls += 1; },
        verifyStopped() { return { stopped: true }; },
      };
      const opts = {
        venueId: 'test-venue', prefix: 'unit', workspace, baseDir: join(dir, 'state'), containerIsolated: true,
        processBoundary: fakeBoundary, isCustodyValid: () => true,
        loadSdk: async () => ({ CopilotClient: FakeSdk }),
      };
      await assert.rejects(startVenueRuntime(opts), /SDK not enrolled/u);
      assert.equal(stopCalls, 2);
      assert.equal(existsSync(opts.baseDir), false, 'initialization failure removes the confirmed stopped Venue state');
      mkdirSync(join(workspace, '.git'));
      writeFileSync(join(workspace, '.git', 'config'), '[remote "origin"]\nurl = "https://example-user:example-value@example.org/repo.git"\n');
      await assert.rejects(startVenueRuntime(opts), /embedded remote credentials/u);
      writeFileSync(join(workspace, '.git', 'config'), '[http]\nextraHeader = "Authorization: Bearer example-value"\n');
      await assert.rejects(startVenueRuntime(opts), /HTTP extraHeader/u);
      assert.equal(launches, 1, 'Git config is validated before SDK startup');
    });

  test('[os-boundary] shared-account startup projects no shells and terminates its SDK when custody is revoked', async () => {
    const dir = makeTmp('venue-revoke-');
    let held = true;
    let terminated;
    const revocation = new Promise(resolve => { terminated = resolve; });
    const boundary = {
      workerIdentity: { uid: process.getuid?.() ?? 1000, gid: process.getgid?.() ?? 1000 },
      createSdkConnection: () => ({}),
      assertSdkEnrolled() {},
      async terminateAll() { this.closed = true; terminated(); },
      verifyStopped() { return { stopped: this.closed === true }; },
    };
    class FakeSdk {
      rpc = { tools: { list: async () => ({ tools: [{ name: 'view' }, { name: 'bash' }, { name: 'powershell' }] }) } };
      async start() {}
      async stop() {}
      async createSession() { return { rpc: { tools: { async initializeAndValidate() {} } } }; }
    }
    const runtime = await startVenueRuntime({
      venueId: 'shared-worker', prefix: 'unit', workspace: join(dir, 'workspace'), baseDir: join(dir, 'state'),
      containerIsolated: true, processBoundary: boundary, isCustodyValid: () => held,
      loadSdk: async () => ({ CopilotClient: FakeSdk }),
      openWorkspaceFiles: () => ({ close() {} }),
    });
    try {
      assert.deepEqual(runtime.tools, ['unit_view']);
      assert.ok(existsSync(join(dir, 'state', 'worker-home')));
      held = false;
      await revocation;
      await assert.rejects(runtime.attach({ sessionId: 'late-attachment' }), /refusing new attachment/u);
    } finally {
      await runtime.dispose();
    }
    assert.equal(existsSync(join(dir, 'state')), false);
  });

    test('control fence sync rejects conflicting canonical ownership and requires attested stop proof', async () => {
      const key = Buffer.alloc(32, 1);
      const fence = openResourceFence();
      const machines = [{ machineId: 'box-a', principal: 'alice' }, { machineId: 'Box-A', principal: 'bob' }];
      const plane = createControlPlane({
        stateStore: { listMachines: () => machines },
        getResourceFence: () => fence,
        verifyHostRelease: createCustodyReleaseVerifier({ 'box-a': 'test-file' }, () => key),
      });
      const send = params => plane.dispatch({ op: 'fence.sync', params: { machineId: 'BOX-A', ...params } }, {
        principal: 'alice', roles: ['provider'], allowedMachines: ['box-a'],
      });
      try {
        assert.equal((await send({})).code, 'forbidden');
        machines.pop();
        const { custody } = fence.acquireWriteCustody({
          resource: { kind: 'worktree', machineId: 'box-a', resolvedPath: '/srv/test-workspace' },
          ownerId: 'worker-a', processGroupId: 'worker-boundary',
        });
        const release = { resourceKey: custody.resourceKey, proofOfStop: stoppedProof(custody) };
        assert.equal((await send({ releasedKeys: [release] })).ok, false);
        assert.equal(fence.getCustody(custody.resourceKey).state, 'active');
        const releasedKeys = attestCustodyReleases([release], key);
        assert.equal((await send({ releasedKeys })).ok, true);
        assert.equal((await send({ releasedKeys })).ok, true);
        assert.equal(fence.getCustody(custody.resourceKey).state, 'released');
      } finally {
        fence.close();
      }
    });

    test('worker Git configuration rejects includes and scoped credentials in linked worktree overrides', () => {
      const root = makeTmp('fence-config-');
      const workspace = join(root, 'worker');
      const gitdir = join(root, 'git-state', 'worktrees', 'worker');
      mkdirSync(workspace);
      mkdirSync(gitdir, { recursive: true });
      writeFileSync(join(workspace, '.git'), 'gitdir: ../git-state/worktrees/worker\n');
      writeFileSync(join(gitdir, 'commondir'), '../..\n');
      writeFileSync(join(root, 'git-state', 'config'), '[includeIf "gitdir:worker"]\npath = extra.config\n');
      assert.throws(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }), /Git config includes/u);
      writeFileSync(join(root, 'git-state', 'config'), '[extensions]\nworktreeConfig = true\n');
      writeFileSync(join(gitdir, 'config.worktree'), '[credential "https://example.org"]\nhelper = custom\n');
      assert.throws(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }), /local credential helper/u);
      writeFileSync(join(gitdir, 'config.worktree'), '[credential]\nhelper = "!example-helper example-value"\n');
      assert.throws(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }), /local credential helper/u);
      writeFileSync(join(gitdir, 'config.worktree'), '[remote "origin"]\nurl = "https://example.org/repo.git"\n');
      assert.doesNotThrow(() => buildWorkerCredentialEnv({}, { workspaceDir: workspace }));
      assert.ok(!selectBoundarySafeNativeTools({ containerIsolated: true }).nativeCandidates.includes('grep'));
    });

  test('explicit machine co-owners can sync even when a different co-owner registered the machine', async () => {
    const fence = openResourceFence();
    const plane = createControlPlane({
      stateStore: { listMachines: () => [{ machineId: 'Box-A', principal: 'alice' }] },
      statePolicy: { machineOwners: { 'Box-A': ['alice', 'carol'] } },
      getResourceFence: () => fence,
    });
    const sync = principal => plane.dispatch({ op: 'fence.sync', params: { machineId: 'box-a' } }, {
      principal, roles: ['provider'], allowedMachines: ['box-a'],
    });
    try {
      assert.equal((await sync('carol')).ok, true);
      assert.equal((await sync('other')).code, 'forbidden');
    } finally {
      fence.close();
    }
  });

  test('[os-boundary] Hub opens custody streams for matching machine scope regardless of casing', async () => {
    const fence = openResourceFence();
    const { custody } = fence.acquireWriteCustody({
      resource: { kind: 'worktree', machineId: 'box-a', resolvedPath: '/srv/venue' }, ownerId: 'operator-a', ownerKind: 'operator',
    });
    const hub = createGatewayHub({
      resourceFence: fence,
      stateStore: createGatewayStateStore({ statePath: null }),
      closeStateStore: true,
      async verifyAuth({ auth }) {
        return auth.token === 'provider'
          ? { ok: true, principal: 'provider-a', roles: ['provider'] }
          : { ok: true, principal: 'operator-a', roles: ['admin'], allowedMachines: [' box-a ', 'console-a'] };
      },
    });
    const { port } = await hub.listen();
    const endpoints = [`ws://127.0.0.1:${port}/gw`];
    const provider = createGatewayConnector({ machineId: 'Box-A', endpoints, auth: { scheme: 'bearer', token: 'provider' } });
    const consumer = createGatewayConnector({ machineId: 'console-a', endpoints, auth: { scheme: 'bearer', token: 'operator' } });
    const control = createGatewayControlClient({ connector: consumer });
    try {
      await Promise.all([provider.start(), consumer.start()]);
      await provider.registerProvider({
        service: 'venue-allocator', role: 'provider', generation: 1,
        onStream(stream) {
          stream.onData(chunk => {
            const request = JSON.parse(chunk.toString('utf8'));
            assert.equal(request.op, 'custody.release');
            stream.write(Buffer.from('{"ok":true,"released":true}\n'));
          });
          return { ok: true };
        },
      });
      assert.equal((await control.call('custody.release', { resourceKey: custody.resourceKey, confirmStopped: true })).released, true);
    } finally {
      control.close();
      await Promise.allSettled([provider.close(), consumer.close()]);
      await hub.close();
      fence.close();
    }
  });

  test('[os-boundary] custody status filters machine scope for administrators over HTTP and control', async () => {
    const fence = openResourceFence();
    for (const machineId of ['box-a', 'box-b']) {
      fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId, resolvedPath: '/srv/venue' }, ownerId: 'worker-a',
      });
    }
    const hub = createGatewayHub({
      resourceFence: fence,
      stateStore: createGatewayStateStore({ statePath: null }),
      closeStateStore: true,
      async verifyAuth({ auth }) {
        return {
          ok: true, principal: 'operator-a', roles: ['admin'],
          allowedMachines: auth.token === 'scoped' ? ['Box-A'] : ['*'],
        };
      },
    });
    try {
      const { port } = await hub.listen();
      for (const [token, expected] of [['scoped', ['box-a']], ['all-machines', ['box-a', 'box-b']]]) {
        const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
        const url = `http://127.0.0.1:${port}`;
        const http = await fetch(`${url}/api/v1/fence/status`, { headers });
        const control = await fetch(`${url}/api/v1/rpc`, {
          method: 'POST', headers, body: JSON.stringify({ op: 'fence.status' }),
        });
        assert.equal(http.status, 200);
        assert.equal(control.status, 200);
        assert.deepEqual((await http.json()).custody.map(e => e.machineId), expected);
        assert.deepEqual((await control.json()).result.custody.map(e => e.machineId), expected);
      }
    } finally {
      await hub.close();
      fence.close();
    }
  });

  test('[os-boundary] HTTP and control both enforce all matching machine-owner policies', async () => {
    const fence = openResourceFence();
    const hub = createGatewayHub({
      resourceFence: fence,
      stateStore: createGatewayStateStore({ statePath: null }),
      closeStateStore: true,
      statePolicy: {
        machineOwners: { 'Box-A': ['alice', 'carol'], 'box-a': ['bob', 'carol'] },
      },
      verifyAuth: async ({ auth }) => ({ ok: true, principal: auth.token, roles: ['provider'] }),
    });
    try {
      const { port } = await hub.listen();
      for (const [principal, expectedStatus] of [['alice', 403], ['bob', 403], ['carol', 200]]) {
        for (const [path, body] of [
          ['/api/v1/fence/sync', { machineId: 'BOX-A' }],
          ['/api/v1/rpc', { op: 'fence.sync', params: { machineId: 'BOX-A' } }],
        ]) {
          const res = await fetch(`http://127.0.0.1:${port}${path}`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${principal}`, 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          });
          assert.equal(res.status, expectedStatus, `${path}: ${principal}`);
          await res.json();
        }
      }
    } finally {
      await hub.close();
      fence.close();
    }
  });

  test('Gateway routes custody takeover to the owning allocator before and after the owner changes', async () => {
      const fence = openResourceFence();
      const { custody } = fence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: 'box-a', resolvedPath: '/srv/workspace-a' },
        ownerId: 'venue-a', processGroupId: 'boundary-a',
      });
      const calls = [];
      let reportedCustody;
      const venueA = { venueId: 'venue-a', machineId: 'Box-A', workspace: '/srv/workspace-a', sourceId: 'source-a' };
      const venueB = { ...venueA, venueId: 'venue-b', workspace: '/srv/workspace-b' };
      const plane = createControlPlane({
        stateStore: {
          getVenue: id => [venueA, venueB].find(v => v.venueId === id),
          listVenues: () => [venueB, venueA],
          getVenueSource: () => ({ machineId: 'Box-A', metadata: { allocatorService: 'workspace-allocator', allocatorRole: 'custodian' } }),
        },
        listLiveProviders: filter => filter.service === 'workspace-allocator' && filter.role === 'custodian'
          ? [{ machineId: 'Box-B' }, { machineId: 'Box-A' }] : [],
        getResourceFence: () => fence,
        openHubStream: async ({ service, role, machineId }) => {
          let onData;
          return { ok: true, stream: {
            onData(fn) { onData = fn; }, onClose() {}, end() {},
            write(buf) {
              calls.push({ service, role, machineId, request: JSON.parse(buf.toString()) });
              queueMicrotask(() => onData(Buffer.from(`${JSON.stringify({ ok: true, acquired: true, custody: reportedCustody })}\n`)));
            },
          } };
        },
      });
      const admin = { principal: 'operator-a', roles: ['admin'], allowedMachines: ['box-a'] };
      const take = (actor, venueId) => plane.dispatch({
        op: 'custody.takeover', params: { resourceKey: custody.resourceKey, venueId, operatorId: 'other', settledProof: { stopped: true } },
      }, actor);
      try {
        assert.equal((await take({ ...admin, roles: ['provider'] })).code, 'forbidden');
        assert.equal((await take({ ...admin, allowedMachines: ['box-b'] })).code, 'forbidden');
        assert.equal((await take({ ...admin, principal: 'operator with spaces' })).code, 'invalid-input');
        assert.equal((await take(admin, 'venue-b')).code, 'conflict');
        assert.equal(calls.length, 0);
        assert.equal((await take(admin)).code, 'custody-sync-pending');
        const takeover = fence.operatorTakeover({
          resource: custody.resourceKey, operatorId: admin.principal, settledProof: stoppedProof(custody, 'operator-settled'),
          processGroupId: 'operator-boundary',
        });
        reportedCustody = takeover.custody;
        assert.equal((await take(admin)).ok, true);
        assert.deepEqual(calls, [custody, takeover.custody].map(({ containmentToken }) => ({
          service: 'workspace-allocator', role: 'custodian', machineId: 'Box-A',
          request: { op: 'custody.takeover', resource: custody.resourceKey, operatorId: 'operator-a', expectedContainmentToken: containmentToken },
        })));
        const release = (actor, confirmStopped) => plane.dispatch({
          op: 'custody.release', params: { resourceKey: custody.resourceKey, confirmStopped },
        }, actor);
        assert.equal((await release({ ...admin, principal: 'operator-b' }, true)).code, 'forbidden');
        assert.equal((await release(admin, false)).code, 'invalid-input');
        assert.equal((await release(admin, true)).ok, true);
        assert.deepEqual(calls.at(-1), {
          service: 'workspace-allocator', role: 'custodian', machineId: 'Box-A',
          request: {
            op: 'custody.release', resource: custody.resourceKey, operatorId: 'operator-a',
            expectedContainmentToken: takeover.custody.containmentToken, confirmStopped: true,
          },
        });
      } finally { fence.close(); }
  });

  test('[os-boundary] takeover retries the signed Hub synchronization before immediate operator release', async () => {
    const dir = makeTmp('fence-takeover-ack-');
    const workspace = join(dir, 'workspace');
    mkdirSync(workspace);
    const fence = openResourceFence();
    const key = Buffer.alloc(32, 1);
    const verifyRelease = createCustodyReleaseVerifier({ 'box-a': 'test-file' }, () => key);
    let failSync = false;
    let attempts = 0;
    const synchronize = payload => fence.reconcileHostCustody({
      ...payload, releasedKeys: attestCustodyReleases(payload.releasedKeys, key),
    }, verifyRelease);
    const allocator = createWorktreeAllocator({
      machineId: 'box-a', worktreesRoot: join(dir, 'venues'), hostFenceDir: join(dir, 'locks'),
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'static-dir', path: workspace }],
      async launchVenue() { return { async dispose() {} }; },
      async syncOperatorCustody() {
        attempts += 1;
        if (failSync) throw new Error('Gateway sync unavailable');
        return allocator.syncWithHubAuthority({ syncFn: synchronize });
      },
    });
    const plane = createControlPlane({
      stateStore: {},
      listLiveProviders: () => [{ machineId: 'box-a' }],
      getResourceFence: () => fence,
      async openHubStream() {
        let onData;
        return { ok: true, stream: {
          onData(fn) { onData = fn; }, onClose() {}, end() {},
          write(buf) {
            allocator.handleAllocatorRpc(JSON.parse(buf.toString('utf8'))).then(reply => {
              onData(Buffer.from(`${JSON.stringify(reply)}\n`));
            });
          },
        } };
      },
    });
    const admin = { principal: 'operator-a', roles: ['admin'], allowedMachines: ['box-a'] };
    try {
      assert.equal((await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' })).ok, true);
      await allocator.syncWithHubAuthority({ syncFn: synchronize });
      const [worker] = fence.listCustody();
      const dispatch = (op, params = {}) => plane.dispatch({ op, params: { resourceKey: worker.resourceKey, ...params } }, admin);
      failSync = true;
      assert.equal((await dispatch('custody.takeover')).code, 'custody-sync-pending');
      const operator = allocator.resourceFence.getCustody(worker.resourceKey);
      assert.equal(operator.ownerId, admin.principal);
      assert.equal(fence.getCustody(worker.resourceKey).containmentToken, worker.containmentToken);
      assert.ok(allocator.resourceFence.listPendingHubReleases().some(r => r.containmentToken === worker.containmentToken));

      failSync = false;
      const retry = await dispatch('custody.takeover');
      assert.equal(retry.ok, true, retry.message);
      assert.equal(retry.result.deduplicated, true);
      assert.equal(retry.result.custody.containmentToken, operator.containmentToken);
      assert.equal(fence.getCustody(worker.resourceKey).ownerId, admin.principal);
      assert.deepEqual(allocator.resourceFence.listPendingHubReleases(), []);
      assert.equal((await dispatch('custody.release', { confirmStopped: true })).ok, true);
      assert.equal(attempts, 2);
    } finally {
      await allocator.disposeAll();
      fence.close();
    }
  });

  test('[os-boundary] standalone custody uses its registered lifecycle provider for takeover and release', async () => {
    const dir = makeTmp('fence-standalone-control-');
    const workspace = join(dir, 'workspace');
    const machineId = 'box-a';
    const venueId = 'standalone';
    mkdirSync(workspace);
    const local = openResourceFence(join(dir, 'local.sqlite'), { localMachineId: machineId });
    const hub = openResourceFence();
    const key = Buffer.alloc(32, 2);
    const verifyRelease = createCustodyReleaseVerifier({ [machineId]: 'test-file' }, () => key);
    const lockManager = createHostWorkspaceLockManager({ hostFenceDir: join(dir, 'locks'), machineId });
    const boundary = createVenueProcessBoundary({ venueId });
    const resource = { kind: 'worktree', machineId, path: workspace };
    const { custody } = local.acquireWriteCustody({ resource, ownerId: venueId, processGroupId: boundary.boundaryId });
    lockManager.acquire(custody.resourceKey, venueId, custody.containmentToken);
    let disposed = 0;
    const allocator = createWorktreeAllocator({
      machineId, worktreesRoot: dir, workspaceLocks: lockManager, resourceFence: local, custodyScope: 'gateway-a',
      async launchVenue() { assert.fail('Operator custody cannot start a Venue'); },
      async syncOperatorCustody() { return sync(); },
    });
    allocator.managedVenues.set(venueId, {
      venueId, custody, processBoundary: boundary, runtime: { async dispose() { disposed += 1; } },
    });
    const sync = () => allocator.syncWithHubAuthority({ syncFn: ({ releasedKeys, ...payload }) =>
      hub.reconcileHostCustody({ ...payload, releasedKeys: attestCustodyReleases(releasedKeys, key) }, verifyRelease) });
    const routes = [];
    const venue = { venueId, machineId, workspace, kind: 'static', metadata: { service: 'workspace-lifecycle', role: 'custodian' } };
    const plane = createControlPlane({
      stateStore: { getVenue: id => id === venueId ? venue : null, listVenues: () => [venue] },
      getResourceFence: () => hub,
      listLiveProviders: query => query.service === venue.metadata.service && query.role === venue.metadata.role
        ? [{ machineId, metadata: { venueId: 'other-venue' } }, { machineId, metadata: { venueId } }] : [],
      async openHubStream({ service, role, providerVenueId }) {
        routes.push({ service, role, providerVenueId });
        let onData;
        return { ok: true, stream: {
          onData(fn) { onData = fn; }, onClose() {}, end() {},
          write(buf) {
            dispatchStandaloneCustody(allocator, custody.resourceKey, JSON.parse(buf.toString())).then(reply => {
              onData(Buffer.from(`${JSON.stringify(reply)}\n`));
            });
          },
        } };
      },
    });
    const actor = { principal: 'operator-a', roles: ['admin'], allowedMachines: [machineId] };
    try {
      await sync();
      assert.equal((await dispatchStandaloneCustody(allocator, custody.resourceKey, {
        op: 'custody.takeover', resource: 'worktree:box-a:/other',
      })).code, 'forbidden');
      const takeover = await plane.dispatch({ op: 'custody.takeover', params: { resourceKey: custody.resourceKey } }, actor);
      assert.equal(takeover.ok, true, takeover.message);
      assert.equal(disposed, 1);
      assert.equal(hub.getCustody(custody.resourceKey).ownerId, actor.principal);
      const release = await plane.dispatch({
        op: 'custody.release', params: { resourceKey: custody.resourceKey, confirmStopped: true },
      }, actor);
      assert.equal(release.ok, true, release.message);
      await sync();
      assert.equal(hub.getCustody(custody.resourceKey).state, 'released');
      assert.deepEqual(routes, Array(2).fill({ service: 'workspace-lifecycle', role: 'custodian', providerVenueId: venueId }));
    } finally {
      await allocator.disposeAll();
      local.close();
      hub.close();
    }
  });

  test('a missing machine key denies only its release and a restored key can be used without restarting the verifier', () => {
    const dir = makeTmp('fence-key-');
    const aKey = join(dir, 'host-a.key');
    const bKey = join(dir, 'host-b.key');
    const keyA = Buffer.alloc(32, 1);
    const keyB = Buffer.alloc(32, 2);
    const storeKey = (path, key) => writeFileSync(path, key.toString('hex'), { mode: 0o600 });
    storeKey(bKey, keyB);
    const verify = createCustodyReleaseVerifier({ 'box-a': aKey, 'box-b': bKey });
    function signed(machineId, key) {
      const resourceKey = `worktree:${machineId}:/srv/test-workspace`;
      const proofOfStop = stoppedProof({ processGroupId: 'boundary-a', containmentToken: 'ct-test', authorityIncarnation: 1 });
      return attestCustodyReleases([{ resourceKey, proofOfStop }], key)[0];
    }
    const check = (id, release) => verify(id, release.resourceKey, release.proofOfStop);
    assert.equal(check('box-a', signed('box-a', keyA)), false);
    assert.equal(check('box-b', signed('box-b', keyB)), true);
    storeKey(aKey, keyA);
    assert.equal(check('box-a', signed('box-a', keyA)), true);
  });

  test('broker without a Gateway executor declines writes before recording intents', async () => {
    const broker = openWriteBroker();
    const plane = createControlPlane({ stateStore: {}, getWriteBroker: () => broker });
    const { grantId } = broker.issueGrant({ actor: 'worker-a', repo: 'example/repo', allowedOperations: ['pr.comment'] });
    try {
      const result = await plane.dispatch({ op: 'broker.write', params: {
        grantId, idempotencyKey: 'missing-executor', operation: 'pr.comment', target: { repo: 'example/repo' },
        payload: { number: 7, body: 'Build verified' },
      } }, { principal: 'worker-a', roles: ['provider'] });
      assert.equal(result.code, 'unavailable');
      assert.match(result.message, /no configured provider write executor/u);
      assert.deepEqual(broker.listIntents(), []);
    } finally {
      broker.close();
    }
  });

  test('[os-boundary] a suspended authority does not change custody on disconnect or sweep', async t => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    const fence = openResourceFence();
    const { custody } = fence.acquireWriteCustody({
      resource: { kind: 'worktree', machineId: 'box-a', resolvedPath: '/srv/venue' }, ownerId: 'worker-a',
    });
    const disconnects = t.mock.method(fence, 'reportMachineDisconnect');
    const partitions = t.mock.method(fence, 'evaluatePartitions');
    const hub = createGatewayHub({
      resourceFence: fence,
      verifyAuth: async () => ({ ok: true, principal: 'operator-a', roles: ['provider'] }),
    });
    const { port } = await hub.listen();
    const connector = createGatewayConnector({
      machineId: 'box-a', endpoints: [`ws://127.0.0.1:${port}/gw`],
      getAuth: () => ({ scheme: 'bearer', token: 'test-token' }),
    });
    try {
      await connector.start();
      hub.suspendAuthority();
      await connector.close();
      t.mock.timers.tick(31_000);
      assert.equal(disconnects.mock.callCount(), 0);
      assert.equal(partitions.mock.callCount(), 0);
      assert.equal(fence.getCustody(custody.resourceKey).state, 'active');
    } finally {
      t.mock.timers.reset();
      await connector.close();
      await hub.close();
      fence.close();
    }
  });

  test('config reload and retirement share the same pending Gateway drain', async () => {
    let finishDrain;
    let drained = false;
    let calls = 0;
    const pending = new Promise(resolve => { finishDrain = resolve; });
    const activeClose = createHubCloseOnce(async () => {
      calls += 1;
      await pending;
      drained = true;
    });
    const reload = activeClose();
    await Promise.resolve();
    const retirement = activeClose();
    assert.equal(retirement, reload);
    assert.equal(drained, false);
    finishDrain();
    await retirement;
    assert.equal(drained, true);
    assert.equal(calls, 1);
    assert.equal(activeClose(), reload);
  });

  test('[os-boundary] promoting a state writer reconciles stale presence even with no authority databases', async () => {
    const statePath = join(makeTmp('presence-promotion-'), 'gateway.json');
    const oldWriter = createGatewayStateStore({ statePath });
    oldWriter.upsertMachine({ machineId: 'stale-machine', status: 'online' });
    const successor = createGatewayStateStore({ statePath, standby: true });
    const hub = createGatewayHub({ stateStore: successor, verifyAuth: async () => ({ ok: true }) });
    try {
      assert.equal(successor.getMachine('stale-machine').status, 'online');
      oldWriter.close();
      promoteGatewayStateWriter(successor, hub);
      assert.equal(successor.getMachine('stale-machine').status, 'offline');
      assert.equal(hub.resourceFence, null);
      assert.equal(hub.writeBroker, null);
    } finally {
      await hub.close();
      if (!successor.closed) successor.close();
      if (!oldWriter.closed) oldWriter.close();
    }
  });

  test('[os-boundary] Gateway authority paths isolate state files and reject unscoped legacy fences', () => {
    assert.deepEqual(gatewayAuthorityStorePaths(), { resourceFencePath: null, writeBrokerPath: null });
    const dir = makeTmp('relational-fence-paths-');
    const pathsA = gatewayAuthorityStorePaths({ statePath: join(dir, 'hub-a.json') });
    const pathsB = gatewayAuthorityStorePaths({ statePath: join(dir, 'hub-b.json') });
    assert.notEqual(pathsA.resourceFencePath, pathsB.resourceFencePath);
    assert.notEqual(pathsA.writeBrokerPath, pathsB.writeBrokerPath);
    const fenceA = openResourceFence(pathsA.resourceFencePath);
    const fenceB = openResourceFence(pathsB.resourceFencePath);
    try {
      fenceB.advanceIncarnation(2);
      assert.equal(fenceA.authorityIncarnation, 1);
    } finally {
      fenceB.close();
      fenceA.close();
    }
    const legacyFence = join(dir, 'resource-fence.sqlite');
    writeFileSync(legacyFence, '');
    assert.throws(() => gatewayAuthorityStorePaths({ statePath: join(dir, 'hub-c.json') }), /Unscoped resource-fence.sqlite/u);
    assert.equal(gatewayAuthorityStorePaths({
      statePath: join(dir, 'hub-c.json'), cfg: { resourceFencePath: legacyFence },
    }).resourceFencePath, legacyFence);
  });

  test('[os-boundary] relational standby cannot advance authority until promoted to writer', async () => {
    const dir = makeTmp('relational-fence-standby-');
    const sqlitePath = join(dir, 'relational.sqlite');
    const primary = await openRelationalGatewayStore({ sqlitePath, generation: 1, writerId: 'writer-a' });
    const successor = await openRelationalGatewayStore({ sqlitePath, generation: 2, writerId: 'writer-b', standby: true });
    const resourceFencePath = join(dir, 'fence.sqlite');
    const fence = openResourceFence(resourceFencePath);
    const hub = createGatewayHub({ resourceFencePath, requireAuthorityActivation: true, verifyAuth: async () => ({ ok: true }) });
    let standby = true;
    const tryActivate = () => {
      if (gatewayAuthorityWritersReady({ relationalConfigured: true, relationalStore: successor, relationalStandby: standby })) {
        hub.activateAuthority();
      }
    };
    try {
      tryActivate();
      assert.equal(hub.resourceFence, null);
      assert.equal(fence.authorityIncarnation, 1);
      await primary.beginDrain();
      await successor.promoteToWriter();
      standby = false;
      tryActivate();
      assert.equal(fence.authorityIncarnation, 2);
    } finally {
      await hub.close();
      fence.close();
      await successor.close();
      await primary.close();
    }
  });

  test('failed reservation publication removes only unpublished guards and their sidecars', () => {
    const dir = makeTmp('fence-reserve-publish-');
    const hostFenceDir = join(dir, 'locks');
    const workspace = join(dir, 'workspace');
    mkdirSync(workspace);
    const resource = normalizeResourceKey({ kind: 'worktree', machineId: 'box', path: workspace });
    for (const published of [false, true]) {
      let lockPath;
      const locks = createHostWorkspaceLockManager({
        hostFenceDir, machineId: 'box',
        renameLock(next, target) {
          lockPath = target;
          if (published) renameSync(next, target);
          else {
            writeFileSync(`${target}.supervisor.sqlite-wal`, '');
            writeFileSync(`${target}.supervisor.sqlite-shm`, '');
          }
          throw new Error('forced reservation publication failure');
        },
      });
      try {
        assert.throws(() => locks.reserve(resource, 'venue', 'boundary'), /forced reservation publication failure/u);
        assert.ok(lockPath);
        assert.equal(existsSync(lockPath), published);
        assert.equal(existsSync(`${lockPath}.supervisor.sqlite`), published);
        assert.equal(existsSync(`${lockPath}.supervisor.sqlite-wal`), false);
        assert.equal(existsSync(`${lockPath}.supervisor.sqlite-shm`), false);
      } finally { locks.close(); }
    }
  });

  test('unsupported recovery schemas remain discoverable but cannot admit authority writes', () => {
    const dir = makeTmp('authority-recovery-version-');
    const statePath = join(dir, 'gateway-state.json');
    const recoveryPath = join(dir, 'recovery-state.json');
    const doc = {
      tier1Path: 'gateway-state.json',
      authorityStores: { writeBroker: 'write-broker.sqlite' },
      priorGatewayStoppedOrFenced: true,
      priorIncarnationGrantsRevoked: true,
      freshAuthorityIncarnation: 20,
    };
    for (const schemaVersion of [0, 2, '1', null]) {
      writeFileSync(recoveryPath, JSON.stringify({ ...doc, schemaVersion }));
      assert.equal(restoredAuthorityAdmission(recoveryPath).ready, false);
    }
    writeFileSync(recoveryPath, JSON.stringify({ ...doc, schemaVersion: 2, authorityStores: undefined }));
    assert.equal(findAuthorityRecoveryState(statePath), recoveryPath);
    assert.equal(restoredAuthorityAdmission(recoveryPath).ready, false);
    writeFileSync(recoveryPath, JSON.stringify({ ...doc, schemaVersion: 1 }));
    assert.deepEqual(restoredAuthorityAdmission(recoveryPath), { ready: true, floor: 20 });
    writeFileSync(recoveryPath, JSON.stringify(doc));
    assert.deepEqual(restoredAuthorityAdmission(recoveryPath), { ready: true, floor: 20 });
  });

  test('missing configured recovery state blocks authority while an omitted state path does not', () => {
    const dir = makeTmp('authority-recovery-missing-');
    const missing = join(dir, 'recovery-state.json');
    assert.equal(findAuthorityRecoveryState(join(dir, 'gateway-state.json')), null);
    for (const omitted of [null, undefined, '']) {
      assert.deepEqual(restoredAuthorityAdmission(omitted), { ready: true, floor: 1 });
      assert.deepEqual(restoredAuthorityAdmission(omitted, { explicit: true }), { ready: false, floor: 1 });
    }
    assert.deepEqual(restoredAuthorityAdmission(missing), { ready: false, floor: 1 });
    assert.deepEqual(restoredAuthorityAdmission(dir), { ready: false, floor: 1 });
    writeFileSync(missing, 'null');
    assert.deepEqual(restoredAuthorityAdmission(missing), { ready: false, floor: 1 });
  });

  test('legacy recovery without authority snapshots is discovered and requires fencing and revocation', () => {
    const dir = makeTmp('authority-recovery-legacy-');
    const statePath = join(dir, 'state.json');
    const recoveryPath = join(dir, 'recovery-state.json');
    const legacy = { tier1Path: 'state.json', freshAuthorityIncarnation: 20 };
    for (const [fenced, revoked] of [[false, false], [true, false], [false, true], [true, true]]) {
      writeFileSync(recoveryPath, JSON.stringify({
        ...legacy, priorGatewayStoppedOrFenced: fenced, priorIncarnationGrantsRevoked: revoked,
      }));
      assert.deepEqual(restoredAuthorityAdmission(recoveryPath), { ready: fenced && revoked, floor: 20 });
    }
    const discovered = findAuthorityRecoveryState(statePath);
    assert.ok(discovered);
    assert.equal(realpathSync.native(discovered), realpathSync.native(recoveryPath));
    assert.equal(findAuthorityRecoveryState(join(dir, 'another-state.json')), null);
    writeFileSync(join(dir, '.resume-transition.json'), '{}');
    assert.deepEqual(restoredAuthorityAdmission(recoveryPath), { ready: false, floor: 20 });
  });

  async function withServingGateway(configPath, args, check) {
    const child = spawn(process.execPath, ['modules/gateway/cli.mjs', 'serve', '--config', configPath, ...args],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    const closed = once(child, 'close');
    const listening = Promise.withResolvers();
    let stdout = '';
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.stdout.on('data', chunk => {
      stdout += chunk;
      const lines = stdout.split('\n');
      stdout = lines.pop();
      for (const line of lines) {
        try {
          const event = JSON.parse(line);
          if (event.event === 'gateway-hub-listening') listening.resolve(event.port);
        } catch {}
      }
    });
    let timer;
    try {
      const port = await Promise.race([
        listening.promise,
        closed.then(([code]) => { throw new Error(`Gateway exited before listening (${code}): ${stderr}`); }),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Gateway did not start')), 3500); }),
      ]);
      await check(`http://127.0.0.1:${port}`);
    } finally {
      clearTimeout(timer);
      child.kill();
      await closed;
    }
    return stderr;
  }

  test('[os-boundary] Gateway serve diagnoses a missing restored authority database without replacing it', async () => {
    const dir = makeTmp('authority-recovery-database-missing-');
    const relationalPath = join(dir, 'state.sqlite');
    const recoveryStatePath = join(dir, 'recovery-state.json');
    const configPath = join(dir, 'gateway-config.json');
    const defaultPaths = gatewayAuthorityStorePaths({ relationalPath });
    const resourceFencePath = join(dir, 'resource-fence.sqlite');
    const missingBrokerPath = join(dir, 'write-broker.sqlite');
    openResourceFence(resourceFencePath, { initialIncarnation: 15 }).close();
    writeFileSync(recoveryStatePath, JSON.stringify({
      mode: 'safe-start-recovery', unattendedAutonomyPaused: true, tier1Path: basename(relationalPath),
      authorityStores: { resourceFence: basename(resourceFencePath), writeBroker: basename(missingBrokerPath) },
      priorGatewayStoppedOrFenced: true, priorIncarnationGrantsRevoked: true, freshAuthorityIncarnation: 20,
    }));
    writeFileSync(configPath, JSON.stringify({
      port: 0, relationalState: { sqlitePath: relationalPath },
      auth: { scheme: 'static-tokens', tokens: { 'test-admin': { principal: 'operator', roles: ['admin'] } } },
    }));
    const stderr = await withServingGateway(configPath, [], async url => {
      const health = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(1000) });
      assert.equal(health.status, 200);
      assert.equal((await health.json()).recovery?.mode, 'safe-start-recovery');
      for (const [route, body] of [
        ['broker/grants', { actor: 'worker', repo: 'example/repo', allowedOperations: ['pr.comment'], idempotencyKey: 'grant-1' }],
        ['fence/sync', { machineId: 'box-a' }],
      ]) {
        const response = await fetch(`${url}/api/v1/${route}`, {
          method: 'POST', headers: { Authorization: 'Bearer test-admin', 'Content-Type': 'application/json' },
          body: JSON.stringify(body), signal: AbortSignal.timeout(1000),
        });
        assert.equal(response.status, 503, route);
        assert.equal((await response.json()).code, 'authority-unavailable', route);
      }
    });
    const diagnostic = stderr.split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line))
      .find(event => event.event === 'gateway-authority-unavailable');
    assert.equal(diagnostic?.reason, 'authority-path-selection-failed');
    assert.equal(diagnostic?.message, 'Restored authority database is missing: write-broker.sqlite');
    for (const path of [missingBrokerPath, ...Object.values(defaultPaths)]) assert.equal(existsSync(path), false);
    const fence = openResourceFence(resourceFencePath);
    try { assert.equal(fence.authorityIncarnation, 15); } finally { fence.close(); }
  });

  test('[os-boundary] Gateway serve rejects an explicit recovery document for a different Tier 1 state', async () => {
    const dir = makeTmp('authority-recovery-mismatch-');
    const statePath = join(dir, 'gateway-a.json');
    const relationalPath = join(dir, 'gateway-a.sqlite');
    const otherStatePath = join(dir, 'gateway-b.json');
    const recoveryStatePath = join(dir, 'other-recovery.json');
    const configPath = join(dir, 'gateway-config.json');
    const { resourceFencePath, writeBrokerPath } = gatewayAuthorityStorePaths({ statePath: otherStatePath });
    openResourceFence(resourceFencePath, { initialIncarnation: 15 }).close();
    openWriteBroker(writeBrokerPath, { initialIncarnation: 15 }).close();
    writeFileSync(statePath, '{"schemaVersion":1}');
    writeFileSync(otherStatePath, '{"schemaVersion":1}');
    writeFileSync(recoveryStatePath, JSON.stringify({
      tier1Path: basename(otherStatePath),
      authorityStores: { resourceFence: basename(resourceFencePath), writeBroker: basename(writeBrokerPath) },
      priorGatewayStoppedOrFenced: true, priorIncarnationGrantsRevoked: true, freshAuthorityIncarnation: 20,
    }));
    writeFileSync(configPath, JSON.stringify({
      port: 0, relationalState: { sqlitePath: relationalPath },
      auth: { scheme: 'static-tokens', tokens: { 'test-admin': { principal: 'operator', roles: ['admin'] } } },
    }));
    await withServingGateway(configPath, ['--recovery-state', recoveryStatePath], async url => {
      const health = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(1000) });
      assert.equal(health.status, 200);
      assert.equal((await health.json()).ok, true);
      const grant = await fetch(`${url}/api/v1/broker/grants`, {
        method: 'POST', headers: { Authorization: 'Bearer test-admin', 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: 'worker', repo: 'example/repo', allowedOperations: ['pr.comment'], idempotencyKey: 'grant-1' }),
        signal: AbortSignal.timeout(1000),
      });
      assert.equal(grant.status, 503);
      assert.equal((await grant.json()).code, 'authority-unavailable');
    });
    assert.equal(gatewayAuthorityStorePaths({ statePath, recoveryStatePath }), null);
    assert.equal(gatewayAuthorityStorePaths({ relationalPath, recoveryStatePath }), null);
    assert.deepEqual(restoredAuthorityAdmission(recoveryStatePath, { stateIdentity: statePath }), { ready: false, floor: 20 });
    assert.deepEqual(restoredAuthorityAdmission(recoveryStatePath, { stateIdentity: otherStatePath }), { ready: true, floor: 20 });
    const otherPaths = gatewayAuthorityStorePaths({ statePath: otherStatePath, recoveryStatePath });
    assert.equal(realpathSync.native(otherPaths.writeBrokerPath), realpathSync.native(writeBrokerPath));
    for (const [path, open] of [[resourceFencePath, openResourceFence], [writeBrokerPath, openWriteBroker]]) {
      const store = open(path);
      try { assert.equal(store.authorityIncarnation, 15); } finally { store.close(); }
    }
  });

  test('Gateway serve diagnoses damaged recovery without selecting authority history', async (t) => {
    const cases = [
      ['automatic', 'malformed'],
      ['automatic', 'unreadable'],
      ['automatic', 'missing tier1Path'],
      ['automatic', 'invalid tier1Path'],
      ['flag', 'malformed'],
      ['config', 'unreadable'],
      ['flag', 'missing'],
    ];
    for (const [source, problem] of cases) {
      await t.test(`[os-boundary] ${source} ${problem}`, async () => {
        const dir = makeTmp('fence-serve-recovery-');
        const configPath = join(dir, 'gateway.json');
        const relationalPath = join(dir, 'state.sqlite');
        const recoveryPath = join(dir, source === 'automatic' ? 'recovery-state.json' : 'custom-recovery.json');
        const damagedIdentity = problem.endsWith('tier1Path');
        const defaultPaths = gatewayAuthorityStorePaths({ relationalPath });
        const writeBrokerPath = source === 'automatic' ? null : join(dir, 'prior-broker.sqlite');
        if (writeBrokerPath) openWriteBroker(writeBrokerPath, { initialIncarnation: 15 }).close();
        if (problem === 'malformed') writeFileSync(recoveryPath, '{');
        if (problem === 'unreadable') mkdirSync(recoveryPath);
        if (damagedIdentity) {
          const invalidPath = problem === 'invalid tier1Path';
          writeFileSync(recoveryPath, JSON.stringify({
            mode: 'safe-start-recovery', unattendedAutonomyPaused: true, freshAuthorityIncarnation: 20,
            priorGatewayStoppedOrFenced: invalidPath, priorIncarnationGrantsRevoked: invalidPath,
            ...(invalidPath ? { tier1Path: '../state.sqlite' } : {}),
          }));
        }
        writeFileSync(configPath, JSON.stringify({
          port: 0, relationalState: { sqlitePath: relationalPath },
          ...(writeBrokerPath ? { writeBrokerPath } : {}),
          ...(source === 'config' ? { recoveryStatePath: recoveryPath } : {}),
          auth: { scheme: 'static-tokens', tokens: { 'test-admin': { principal: 'operator', roles: ['admin'] } } },
        }));
        const args = source === 'flag' ? ['--recovery-state', recoveryPath] : [];
        await withServingGateway(configPath, args, async (url) => {
          const health = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(1000) });
          assert.equal(health.status, 200);
          const healthBody = await health.json();
          assert.equal(healthBody.ok, true);
          if (problem !== 'missing') {
            assert.equal(healthBody.recovery?.mode, 'safe-start-recovery');
            assert.equal(healthBody.recovery?.unattendedAutonomyPaused, true);
          }
          for (const [route, body] of [
            ['broker/grants', { actor: 'worker', repo: 'example/repo', allowedOperations: ['pr.comment'], idempotencyKey: 'grant-1' }],
            ['broker/writes', { operation: 'pr.comment', idempotencyKey: 'write-1' }],
            ['fence/sync', { machineId: 'box-a' }],
          ]) {
            const response = await fetch(`${url}/api/v1/${route}`, {
              method: 'POST', headers: { Authorization: 'Bearer test-admin', 'Content-Type': 'application/json' },
              body: JSON.stringify(body), signal: AbortSignal.timeout(1000),
            });
            assert.equal(response.status, 503, route);
            assert.equal((await response.json()).code, 'authority-unavailable', route);
          }
        });
        if (source === 'automatic') {
          const discovered = findAuthorityRecoveryState(relationalPath);
          assert.ok(discovered);
          assert.equal(realpathSync.native(discovered), realpathSync.native(recoveryPath));
        }
        assert.deepEqual(restoredAuthorityAdmission(recoveryPath, { explicit: false }), {
          ready: problem === 'missing', floor: damagedIdentity ? 20 : 1,
        });
        assert.equal(gatewayAuthorityStorePaths({ relationalPath, recoveryStatePath: recoveryPath, cfg: { writeBrokerPath } }), null);
        for (const path of Object.values(defaultPaths)) assert.equal(existsSync(path), false);
        if (writeBrokerPath) {
          const broker = openWriteBroker(writeBrokerPath);
          try { assert.equal(broker.authorityIncarnation, 15); } finally { broker.close(); }
        }
      });
    }
  });

  test('HTTP requests disconnected before or during body reads do not pin the Gateway writer', async (t) => {
    for (const endpoint of ['rpc', 'artifacts']) {
      for (const during of ['auth', 'body read']) {
        await t.test(`[os-boundary] ${endpoint} disconnect during ${during}`, () => checkDisconnectedHttpRequest(endpoint, during));
      }
    }

    async function checkDisconnectedHttpRequest(endpoint, during) {
      const statePath = join(makeTmp('fence-disconnected-http-'), 'state.json');
      const stateStore = createGatewayStateStore({ statePath });
      const authStarted = Promise.withResolvers();
      const authResult = Promise.withResolvers();
      const requestClosed = Promise.withResolvers();
      const bodyReading = Promise.withResolvers();
      let artifactsStored = 0;
      const hub = createGatewayHub({
        stateStore, closeStateStore: true,
        artifactStore: { put() { artifactsStored += 1; } },
        async verifyAuth() {
          authStarted.resolve();
          return authResult.promise;
        },
      });
      hub.server.once('request', req => {
        req.once('close', () => requestClosed.resolve(req));
        req.on('newListener', event => { if (event === 'data') bodyReading.resolve(); });
      });
      const { port } = await hub.listen();
      const client = httpRequest({
        hostname: '127.0.0.1', port, path: `/api/v1/${endpoint}`, method: 'POST',
        headers: { Authorization: 'Bearer test-token', 'Content-Length': '32' },
      });
      client.on('error', () => {});
      const allowAuth = () => authResult.resolve({ ok: true, principal: 'operator', roles: ['admin'] });
      let timeout;
      try {
        const run = async () => {
          client.write('{"op":');
          await authStarted.promise;
          if (during === 'body read') {
            allowAuth();
            await bodyReading.promise;
          }
          client.destroy();
          const req = await requestClosed.promise;
          assert.equal(req.aborted, true);
          const closing = hub.close();
          allowAuth();
          await closing;
          assert.equal(req.listenerCount('data'), 0);
          assert.equal(artifactsStored, 0);
          assert.equal(stateStore.closed, true);
          createGatewayStateStore({ statePath }).close();
        };
        const deadline = new Promise((_, reject) => {
          timeout = setTimeout(() => reject(new Error('Gateway did not release its writer after a client disconnected')), 3500);
        });
        await Promise.race([run(), deadline]);
      } finally {
        clearTimeout(timeout);
        client.destroy();
        allowAuth();
        void hub.close();
        if (!stateStore.closed) stateStore.close();
      }
    }
  });

  test('Gateway close drains an admitted artifact upload until its HTTP deadline', async t => {
    for (const stalled of [false, true]) {
      await t.test(`[os-boundary] ${stalled ? 'cancels a stalled upload at the configured deadline' : 'lets an admitted upload finish after one second'}`,
        { timeout: 5000 }, async () => {
          const reading = Promise.withResolvers();
          const reply = Promise.withResolvers();
          let stored = null;
          const hub = createGatewayHub({
            artifactStore: {
              put(body) {
                stored = body.toString();
                return { deduplicated: false };
              },
            },
            verifyAuth: async () => ({ ok: true, principal: 'operator', roles: ['admin'] }),
          });
          hub.server.once('request', req => {
            req.on('newListener', event => { if (event === 'data') reading.resolve(); });
          });
          const { port } = await hub.listen();
          const request = httpRequest({
            hostname: '127.0.0.1', port, path: '/api/v1/artifacts', method: 'POST',
            headers: { Authorization: 'Bearer test-token', 'Content-Length': '8' },
            signal: AbortSignal.timeout(3500),
          }, response => {
            response.resume();
            response.once('end', () => reply.resolve(response.statusCode));
            response.once('error', reply.reject);
          });
          request.on('error', reply.reject);
          let closing;
          try {
            request.write('part');
            await reading.promise;
            if (stalled) {
              closing = hub.close({ httpDrainTimeoutMs: 100 });
              await assert.rejects(reply.promise, { code: 'ECONNRESET' });
              assert.equal(stored, null);
            } else {
              closing = hub.close();
              const finish = new Promise(resolveFinish => setTimeout(resolveFinish, 1150));
              await Promise.race([finish, reply.promise]);
              request.end('done');
              assert.equal(await reply.promise, 201);
              assert.equal(stored, 'partdone');
            }
            await closing;
          } finally {
            request.destroy();
            await (closing || hub.close());
          }
        });
    }
  });

  test('[os-boundary] Hub retirement cancels broker execution and retains state writer ownership until it settles', async () => {
    const dir = makeTmp('broker-retire-');
    const statePath = join(dir, 'state.json');
    const state = createGatewayStateStore({ statePath });
    const broker = openWriteBroker();
    let started;
    const executionStarted = new Promise(resolve => { started = resolve; });
    let releaseExecution;
    const finishExecution = new Promise(resolve => { releaseExecution = resolve; });
    const hub = createGatewayHub({
      stateStore: state, closeStateStore: true, writeBroker: broker,
      verifyAuth: async () => ({ ok: true, principal: 'operator', roles: ['admin'] }),
      async executeBrokerWrite({ signal }) {
        started(signal);
        await finishExecution;
        return { confirmedNotApplied: true, reason: 'stopped' };
      },
    });
    const addr = await hub.listen();
    const { grantId } = broker.issueGrant({ actor: 'operator', repo: 'example/repo', allowedOperations: ['pr.create'] });
    const submit = () => fetch(`http://127.0.0.1:${addr.port}/api/v1/broker/writes`, {
      method: 'POST',
      headers: { Authorization: 'Bearer test-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: { repo: 'example/repo' }, grantId, idempotencyKey: 'retire-write', operation: 'pr.create' }),
    });
    const write = submit().catch(() => null);
    let closing;
    try {
      const signal = await Promise.race([executionStarted, write.then(res => assert.fail(`Write did not reach executor: ${res?.status}`))]);
      closing = hub.close();
      assert.equal(signal.aborted, true);
      assert.throws(() => createGatewayStateStore({ statePath }), /writer/iu);
      const refused = await submit().catch(() => null);
      assert.ok(!refused || refused.status === 503);
    } finally {
      releaseExecution();
      await write;
      await (closing || hub.close());
      broker.close();
    }
    assert.equal(state.closed, true);
  });

    const disposedVenues = [];
  test('[os-boundary] production worktree allocator and Gateway hub enforce custody, stop-proof release, and disconnect grace', async () => {
    const dir = makeTmp('prod-wiring-');
    const staticRepo = join(dir, 'static-repo');
    const wtRoot = join(dir, 'worktrees');
    mkdirSync(staticRepo, { recursive: true });
    mkdirSync(wtRoot, { recursive: true });

    let clock = Date.parse('2026-12-28T15:00:00.000Z');
    const fence = openResourceFence(join(dir, 'hub-fence.sqlite'), {
      localMachineId: 'worker-box',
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
    const allocator = createWorktreeAllocator({
      machineId: 'worker-box',
      worktreesRoot: wtRoot,
      hostFenceDir: join(dir, 'host-locks'),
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
      const held = fence.getCustody({ kind: 'worktree', machineId: 'worker-box', path: staticRepo });
      const badTakeover = await allocator.handleAllocatorRpc({
        op: 'custody.takeover', resource: held.resourceKey, operatorId: 'operator with spaces',
      });
      assert.equal(badTakeover.code, 'invalid-input');
      assert.equal(disposedVenues.length, 0);
      assert.equal(fence.getCustody(held.resourceKey).containmentToken, held.containmentToken);

      // Second provision against the exact same static workspace MUST fail closed with custody conflict!
      const p2 = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-1' });
      assert.equal(p2.ok, false);
      assert.match(p2.message, /already held/iu);

      // Closing the machine connector triggers Gateway Hub disconnect fencing -> await deterministic signal!
      await connector.close();
      let disconnectTimeout;
      try {
        await Promise.race([
          disconnectSignaled,
          new Promise((_, reject) => {
            disconnectTimeout = setTimeout(() => reject(new Error('Timed out waiting for Hub reportMachineDisconnect')), 5000);
          }),
        ]);
      } finally {
        clearTimeout(disconnectTimeout);
      }
      const realStatic = realpathSync(staticRepo);
      const afterDisc = fence.getCustody({ kind: 'worktree', machineId: 'worker-box', path: realStatic });
      assert.equal(afterDisc.state, 'disconnect-grace');

      clock += 15_000;
      fence.evaluatePartitions();
      assert.equal(fence.getCustody({ kind: 'worktree', machineId: 'worker-box', path: realStatic }).state, 'awaiting-machine');

      // Destroying the venue disposes runtime first and releases custody with verified OS boundary stop proof!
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

  test('[os-boundary] static Venue provisioning launches and records the real workspace through a linked ancestor', async () => {
    const dir = makeTmp('fence-static-link-');
    const parent = join(dir, 'source');
    const workspace = join(parent, 'repo');
    const alias = join(dir, 'alias');
    mkdirSync(workspace, { recursive: true });
    symlinkSync(parent, alias, process.platform === 'win32' ? 'junction' : 'dir');
    const canonical = realpathSync(workspace);
    const allocator = createWorktreeAllocator({
      machineId: 'box-a', worktreesRoot: join(dir, 'venues'), hostFenceDir: join(dir, 'locks'),
      sources: [{ sourceId: 'repo', repo: 'example/repo', kind: 'static-dir', path: join(alias, 'repo') }],
      async launchVenue(details) {
        assert.equal(details.workspace, canonical);
        assert.equal(details.custody.resourceKey, normalizeResourceKey({ kind: 'worktree', machineId: 'box-a', path: canonical }));
        return { async dispose() {} };
      },
    });
    try {
      const provisioned = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'repo' });
      assert.equal(provisioned.ok, true, provisioned.message);
      assert.equal(provisioned.workspace, canonical);
      assert.equal(allocator.managedVenues.get(provisioned.venueId).workspace, canonical);
    } finally { await allocator.disposeAll(); }
  });

  test('[os-boundary] allocator closes admissions and disposes pending provision and rehydration before closing custody', async () => {
    const dir = makeTmp('allocator-shutdown-');
    const worktreesRoot = join(dir, 'worktrees');
    const rehydratedPath = join(worktreesRoot, 'previous');
    const sourcePath = join(dir, 'source');
    mkdirSync(rehydratedPath, { recursive: true });
    mkdirSync(sourcePath);
    const releases = new Map();
    const disposed = [];
    let admitted;
    const admittedBoth = new Promise(resolve => { admitted = resolve; });
    const allocator = createWorktreeAllocator({
      worktreesRoot, hostFenceDir: join(dir, 'locks'),
      sources: [{ sourceId: 'source', repo: 'example/repo', kind: 'static-dir', path: sourcePath }],
      async launchVenue({ venueId }) {
        await new Promise(resolve => {
          releases.set(venueId, resolve);
          if (releases.size === 2) admitted();
        });
        return { async dispose() { disposed.push(venueId); } };
      },
    });
    const provision = allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'source' });
    const rehydration = allocator.rehydrateVenue({ venueId: 'old-venue', workspace: rehydratedPath });
    const rehydrationOutcome = rehydration.catch(err => err);
    let close;
    try {
      await Promise.race([admittedBoth, Promise.race([provision, rehydrationOutcome]).then(result => {
        if (releases.size !== 2) assert.fail(`Provision or rehydration did not reach launch: ${result?.message}`);
      })]);
      close = allocator.disposeAll({
        beforeClose() {
          assert.equal(disposed.length, 2);
          assert.equal(allocator.resourceFence.listCustody({ state: 'active' }).length, 0);
        },
      });
      assert.equal((await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'source' })).code, 'allocator-shutting-down');
      await assert.rejects(allocator.rehydrateVenue({ venueId: 'late', workspace: rehydratedPath }), /admissions are closed/u);
      assert.equal(allocator.resourceFence.listCustody({ state: 'active' }).length, 2);
      assert.equal(disposed.length, 0);
    } finally {
      for (const release of releases.values()) release();
      await (close ?? allocator.disposeAll());
    }
    assert.equal((await provision).ok, true);
    assert.equal((await rehydration).venueId, 'old-venue');
    assert.equal(allocator.managedVenues.size, 0);
    assert.throws(() => allocator.resourceFence.listCustody(), /not open/u);
  });

  test('[os-boundary] OS process boundary, credential isolation, standby promotion refresh, Hub-host custody sync, and authenticated broker HTTP routes', async () => {
    const dir = makeTmp('boundary-e2e-');
    const ws = join(dir, 'workspace');
    mkdirSync(ws, { recursive: true });

    // 1. OS credential boundary: same-user native mode excludes raw shell tools & jails file tools inside workspace.
    const nativePolicy = selectBoundarySafeNativeTools({ containerIsolated: false, dedicatedOsAccount: false });
    assert.equal(nativePolicy.credentialBoundary, 'workspace-jailed-native');
    assert.equal(nativePolicy.shellToolsAllowed, false);
    assert.equal(nativePolicy.nativeCandidates.includes('bash'), false);
    assert.equal(nativePolicy.nativeCandidates.includes('powershell'), false);

    const containerPolicy = selectBoundarySafeNativeTools({ containerIsolated: true });
    assert.equal(containerPolicy.credentialBoundary, 'container');
    assert.equal(containerPolicy.shellToolsAllowed, false);

    // Shell tools are enabled ONLY when BOTH container credential isolation AND dedicated OS worker UID are active.
    const fullContainedPolicy = selectBoundarySafeNativeTools({ containerIsolated: true, dedicatedOsAccount: true, platform: 'linux' });
    assert.equal(fullContainedPolicy.credentialBoundary, 'container');
    assert.equal(fullContainedPolicy.shellToolsAllowed, true);
    assert.ok(fullContainedPolicy.nativeCandidates.includes('bash'));
    assert.ok(fullContainedPolicy.nativeCandidates.includes('read_bash'));
    assert.equal(fullContainedPolicy.nativeCandidates.includes('grep'), false);

    // Enforced cgroup v2 shell-activity fence clears after verified cgroup.kill termination.
    const fenceDir = join(dir, 'shell-fence');
    const shellFence = createVenueShellActivityFence(ws, { stateDir: fenceDir });
    assert.equal(shellFence.verifyQuiescent(), true);
    shellFence.beforeToolCall('bash');
    assert.equal(shellFence.verifyQuiescent(), false);
    shellFence.clear();
    assert.equal(shellFence.verifyQuiescent(), true);

    assert.ok(assertWorkspacePathSafe('src/app.js', ws).includes('workspace'));
    assert.throws(() => assertWorkspacePathSafe('../outside-secret.txt', ws), /escapes workspace/iu);
    assert.throws(() => assertWorkspacePathSafe(join(ws, '.ssh', 'id_ed25519'), ws), /credential boundary/iu);
    assert.throws(() => assertWorkspacePathSafe(join(ws, '.git', 'config'), ws), /credential boundary/iu);

    // 2. Boundary verification with a simulated process table; real process tests run in Tier 2.
    const fakeLivePids = new Set();
    const boundary = createVenueProcessBoundary({
      venueId: 'venue-proc-test',
      platform: 'win32',
      verifyContainmentEmptyFn: () => fakeLivePids.size === 0,
      spawnFn: () => {
        const pid = 99001;
        fakeLivePids.add(pid);
        return { pid, once() {} };
      },
      isAliveFn: (pid) => fakeLivePids.has(pid),
      killPidFn: async (pid) => { fakeLivePids.delete(pid); },
    });
    // Default requireEnforcedContainment MUST reject process-group-only stop certification when PIDs were spawned!
    const unenforced = createVenueProcessBoundary({
      venueId: 'venue-proc-unenforced',
      platform: 'win32',
      spawnFn: () => ({ pid: 99002, once() {} }),
      isAliveFn: () => false,
      killPidFn: async () => {},
    });
    unenforced.spawnContained(process.execPath, ['-e', '0']);
    await unenforced.terminateAll({ graceMs: 100 });
    assert.throws(() => unenforced.verifyStopped({
      containmentToken: 'ct-unenforced',
      authorityIncarnation: 1,
      processGroupId: unenforced.boundaryId,
    }), /verifiable enforced containment/iu);

    // URL-scoped http.<url>.extraHeader in workspace .git/config MUST be rejected by buildWorkerCredentialEnv!
    const badGitWs = join(dir, 'bad-git-ws');
    mkdirSync(join(badGitWs, '.git'), { recursive: true });
    writeFileSync(join(badGitWs, '.git', 'config'), '[http "https://github.com/"]\n\textraHeader = AUTHORIZATION: basic secret\n');
    assert.throws(() => buildWorkerCredentialEnv({}, { workspaceDir: badGitWs }), /URL-scoped credential\/extraHeader override/iu);
    const sleeper = boundary.spawnContained(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
    try {
      assert.ok(Number.isInteger(sleeper.pid) && sleeper.pid > 0);
      assert.ok(boundary.getLivePids().includes(sleeper.pid));
      assert.throws(() => boundary.verifyStopped({
        containmentToken: 'ct-1',
        authorityIncarnation: 1,
        processGroupId: boundary.boundaryId,
      }), /live PIDs still running/iu);
      await boundary.terminateAll({ graceMs: 1000 });
      assert.deepEqual(boundary.getLivePids(), []);
      const proof = boundary.verifyStopped({
        containmentToken: 'ct-1',
        authorityIncarnation: 1,
        processGroupId: boundary.boundaryId,
      });
      assert.equal(proof.verifiedBy, 'os-process-boundary');
      assert.ok(proof.pids.includes(sleeper.pid));
    } finally {
      await boundary.terminateAll({ graceMs: 1000 });
    }

    // 3. Shared fence & broker SQLite path MUST be rejected before opening/listening.
    const sharedDb = join(dir, 'shared.sqlite');
    assert.throws(() => createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'admin', roles: ['admin'] }),
      resourceFencePath: sharedDb,
      writeBrokerPath: sharedDb,
    }), /distinct SQLite database paths/iu);

    // 4. Standby promotion refresh: open Hub in standby while another authority advances both DBs,
    //    then promote -> activateAuthority() reopens fresh handles and advances cleanly!
    const hubFenceDb = join(dir, 'hub-fence.sqlite');
    const hubBrokerDb = join(dir, 'hub-broker.sqlite');
    const stateDb = join(dir, 'state.sqlite');
    const primaryStore = createGatewayStateStore({ statePath: stateDb });
    const standbyStore = createGatewayStateStore({ statePath: stateDb, standby: true });
    const extFence = openResourceFence(hubFenceDb);
    const extBroker = openWriteBroker(hubBrokerDb);
    const executedWrites = [];
    const attestationKey = Buffer.alloc(32, 2);

    const hub = createGatewayHub({
      verifyAuth: async ({ auth }) => {
        if (auth?.token === 'admin-tok') return { ok: true, principal: 'op-admin', roles: ['admin'] };
        if (auth?.token === 'worker-tok') return { ok: true, principal: 'worker-1', roles: ['provider'], allowedMachines: ['remote-host'] };
        return { ok: false, reason: 'bad-token' };
      },
      stateStore: standbyStore,
      resourceFencePath: hubFenceDb,
      writeBrokerPath: hubBrokerDb,
      verifyHostRelease: createCustodyReleaseVerifier({ 'remote-host': 'test-file' }, () => attestationKey),
      executeBrokerWrite: async (writeReq) => {
        if (writeReq.target.expectedRevision !== 'rev-100') {
          return { ok: false, confirmedNotApplied: true, reason: 'revision-precondition-mismatch' };
        }
        executedWrites.push(writeReq);
        return { ok: true, receipt: { pushedSha: 'rev-101' } };
      },
    });
    const addr = await hub.listen(0, '127.0.0.1');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // Remote host allocator with its OWN separate local SQLite custody DB!
    const remoteFenceDb = join(dir, 'remote-host-fence.sqlite');
    const remoteWtRoot = join(dir, 'remote-wt');
    mkdirSync(remoteWtRoot, { recursive: true });
    let remoteDisposed = 0;
    let remoteLaunches = 0;
    const attachments = [];
    const syncRemote = () => remoteAllocator.syncWithHubAuthority({ syncFn: syncViaHttp });
    const remoteAllocator = createWorktreeAllocator({
      machineId: 'remote-host',
      worktreesRoot: remoteWtRoot,
      hostFenceDir: join(dir, 'host-locks'),
      resourceFencePath: remoteFenceDb,
      sources: [{ sourceId: 's1', repo: 'example/svc', kind: 'static-dir', path: ws }],
      async launchVenue({ custody }) {
        assert.ok((await syncRemote()).acceptedKeys.includes(custody.resourceKey));
        remoteLaunches += 1;
        return {
          tools: ['svc_view'],
          status: async () => ({ venueModelRequests: 0, tools: ['svc_view'] }),
          dispose: async () => { remoteDisposed += 1; },
          async attach(req) { attachments.push({ sessionId: req.sessionId, token: custody.containmentToken }); },
        };
      },
    });

    async function syncViaHttp(payload, { sign = true, expectedStatus = 200 } = {}) {
      const res = await fetch(`${baseUrl}/api/v1/fence/sync`, {
        method: 'POST',
        headers: { Authorization: 'Bearer worker-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify(sign ? {
          ...payload, releasedKeys: attestCustodyReleases(payload.releasedKeys, attestationKey),
        } : payload),
      });
      const data = await res.json();
      assert.equal(res.status, expectedStatus, `Unexpected response from /api/v1/fence/sync: ${JSON.stringify(data)}`);
      return data;
    }

    try {
      // Another authority advances both DBs to incarnation 3 while our Hub is still in standby!
      extFence.advanceIncarnation(3);
      extBroker.advanceIncarnation(3);
      extFence.close();
      extBroker.close();

      // Release primary writer lock & promote standby Hub -> activateAuthority refreshes handles and advances to 4!
      primaryStore.close();
      standbyStore.promoteToWriter();
      const promotedInc = hub.activateAuthority();
      assert.equal(promotedInc, 4);
      assert.equal(hub.resourceFence.authorityIncarnation, 4);
      assert.equal(hub.writeBroker.authorityIncarnation, 4);

      // 5. Remote host syncs local custody to Hub via authenticated POST /api/v1/fence/sync ->
      //    Hub advances remote host to incarnation 4, then new provision syncs active custody onto Hub!
      const initialSync = await remoteAllocator.syncWithHubAuthority({ syncFn: syncViaHttp });
      assert.equal(initialSync.authorityIncarnation, 4);

      const prov = await remoteAllocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 's1' });
      assert.equal(prov.ok, true);
      const afterProvSync = await remoteAllocator.syncWithHubAuthority({ syncFn: syncViaHttp });
      assert.equal(afterProvSync.acceptedKeys.length, 1);
      const [held] = hub.resourceFence.listCustody({ machineId: 'remote-host', state: 'active' });
      await syncViaHttp({ machineId: 'remote-host', releasedKeys: [{ resourceKey: held.resourceKey, proofOfStop: stoppedProof(held) }] }, {
        sign: false, expectedStatus: 400,
      });
      assert.equal(hub.resourceFence.getCustody(held.resourceKey).state, 'active');

      // Hub now HAS the remote host's custody row -> advancing Hub incarnation to 5 fences the remote Venue on next sync!
      assert.equal(hub.resourceFence.listCustody({ machineId: 'remote-host', state: 'active' }).length, 1);
      hub.advanceAuthorityIncarnation();
      assert.equal(hub.resourceFence.authorityIncarnation, 5);
      const afterFenceSync = await remoteAllocator.syncWithHubAuthority({ syncFn: syncViaHttp });
      assert.equal(afterFenceSync.authorityIncarnation, 5);
      assert.deepEqual(afterFenceSync.terminatedVenues, [prov.venueId]);
      assert.equal(remoteDisposed, 1);
      const recovery = {
        recoveredOnly: true,
        controlClient: { async call(op) {
          assert.equal(op, 'observatory.snapshot');
          return {
            venues: [{ venueId: prov.venueId, sourceId: 's1', workspace: ws, prefix: 'svc', machineId: 'remote-host' }],
            sessions: [{ sessionId: 'desired-session', status: 'running' }, { sessionId: 'detached-session', status: 'running' }],
            attachments: [
              { sessionId: 'desired-session', venueId: prov.venueId, status: 'attached' },
              { sessionId: 'detached-session', venueId: prov.venueId, status: 'detached' },
            ],
          };
        } },
      };
      assert.equal((await remoteAllocator.reconcileActiveAttachments(recovery)).attempted, 0);
      assert.equal(remoteLaunches, 1);
      await syncRemote();
      assert.equal(hub.resourceFence.getCustody(held.resourceKey).state, 'released');
      assert.equal((await remoteAllocator.reconcileActiveAttachments(recovery)).connected, 1);
      const replacement = hub.resourceFence.getCustody(held.resourceKey);
      assert.equal(replacement.authorityIncarnation, 5);
      assert.equal(replacement.state, 'active');
      assert.notEqual(replacement.containmentToken, held.containmentToken);
      assert.deepEqual(attachments, [{ sessionId: 'desired-session', token: replacement.containmentToken }]);
      assert.equal(remoteLaunches, 2);

      // 6. Authenticated broker HTTP routes: worker cannot issue grants (403); admin grants -> worker executes brokered write!
      const forbiddenGrant = await fetch(`${baseUrl}/api/v1/broker/grants`, {
        method: 'POST',
        headers: { Authorization: 'Bearer worker-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: 'worker-1', repo: 'example/svc', allowedOperations: ['git.push'] }),
      });
      assert.equal(forbiddenGrant.status, 403);

      const grantRes = await fetch(`${baseUrl}/api/v1/broker/grants`, {
        method: 'POST',
        headers: { Authorization: 'Bearer admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: 'worker-1', repo: 'example/svc', allowedOperations: ['git.push'], idempotencyKey: 'http-grant-1' }),
      });
      assert.equal(grantRes.status, 200);
      const { grant } = await grantRes.json();
      const retryGrant = await fetch(`${baseUrl}/api/v1/broker/grants`, {
        method: 'POST',
        headers: { Authorization: 'Bearer admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: 'worker-1', repo: 'example/svc', allowedOperations: ['git.push'], idempotencyKey: 'http-grant-1' }),
      });
      assert.equal(retryGrant.status, 200);
      assert.equal((await retryGrant.json()).grant.grantId, grant.grantId);

      const writeRes = await fetch(`${baseUrl}/api/v1/broker/writes`, {
        method: 'POST',
        headers: { Authorization: 'Bearer worker-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: grant.grantId,
          idempotencyKey: 'http-broker-push-1',
          target: { provider: 'github', repo: 'example/svc', ref: 'refs/heads/main', expectedRevision: 'rev-100' },
          operation: 'git.push',
          payload: { commit: 'rev-101' },
        }),
      });
      assert.equal(writeRes.status, 200);
      const writeBody = await writeRes.json();
      assert.equal(writeBody.intent.status, 'committed');
      assert.equal(executedWrites.length, 1);

      // 7. Partial authority incarnation failure MUST keep write admissions closed (503) until re-aligned!
      const origBrokerAdvance = hub.writeBroker.advanceIncarnation.bind(hub.writeBroker);
      let failOnce = true;
      hub.writeBroker.advanceIncarnation = (next) => {
        if (failOnce) {
          failOnce = false;
          throw new Error('simulated broker DB failure');
        }
        return origBrokerAdvance(next);
      };
      assert.throws(() => hub.advanceAuthorityIncarnation(), /simulated broker DB failure/iu);
      const blockedWrite = await fetch(`${baseUrl}/api/v1/broker/writes`, {
        method: 'POST',
        headers: { Authorization: 'Bearer worker-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: grant.grantId,
          idempotencyKey: 'http-broker-blocked-after-partial-inc',
          target: { provider: 'github', repo: 'example/svc', ref: 'refs/heads/main', expectedRevision: 'rev-100' },
          operation: 'git.push',
          payload: { commit: 'rev-102' },
        }),
      });
      assert.equal(blockedWrite.status, 503, 'Broker admissions must stay closed after partial incarnation failure');
      // Re-advancing aligns both components and re-opens admissions.
      const recoveredInc = hub.advanceAuthorityIncarnation();
      assert.equal(hub.resourceFence.authorityIncarnation, recoveredInc);
      assert.equal(hub.writeBroker.authorityIncarnation, recoveredInc);

      // 8. Host workspace lock transfer MUST reject mismatched containmentToken so another allocator
      //    cannot clobber a live workspace lock!
      const sharedHostDir = join(dir, 'shared-host-locks');
      const allocA = createWorktreeAllocator({
        machineId: 'shared-box',
        worktreesRoot: join(dir, 'wt-a'),
        resourceFencePath: join(dir, 'fence-a.sqlite'),
        hostFenceDir: sharedHostDir,
        sources: [{ sourceId: 's-shared', repo: 'example/shared', kind: 'static-dir', path: ws }],
        launchVenue: async () => ({
          tools: ['shared_view'],
          status: async () => ({ venueModelRequests: 0, tools: ['shared_view'] }),
          dispose: async () => {},
        }),
      });
      const allocB = createWorktreeAllocator({
        machineId: 'shared-box',
        worktreesRoot: join(dir, 'wt-b'),
        resourceFencePath: join(dir, 'fence-b.sqlite'),
        hostFenceDir: sharedHostDir,
        sources: [{ sourceId: 's-shared', repo: 'example/shared', kind: 'static-dir', path: ws }],
        launchVenue: async () => ({
          tools: ['shared_view'],
          status: async () => ({ venueModelRequests: 0, tools: ['shared_view'] }),
          dispose: async () => {},
        }),
      });
      try {
        const pa = await allocA.handleAllocatorRpc({ op: 'venue.provision', sourceId: 's-shared' });
        assert.equal(pa.ok, true);
        const realWs = realpathSync(ws);
        const key = normalizeResourceKey({ kind: 'worktree', machineId: 'shared-box', path: realWs });
        // Allocator B (separate custody DB) MUST fail to clobber Allocator A's host lock via takeover!
        const badTakeover = await allocB.handleAllocatorRpc({
          op: 'custody.takeover',
          resource: key,
          operatorId: 'rogue-op',
        });
        assert.equal(badTakeover.ok, false);
        assert.match(badTakeover.message, /containmentToken mismatch/iu);
      } finally {
        await allocA.disposeAll();
        await allocB.disposeAll();
      }
    } finally {
      await remoteAllocator.disposeAll();
      await hub.close();
      if (!primaryStore.closed) primaryStore.close();
      if (!standbyStore.closed) standbyStore.close();
    }
  });
});
