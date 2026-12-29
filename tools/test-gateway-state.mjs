import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { main as gatewayCliMain } from '../modules/gateway/cli.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../modules/gateway/connector.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { GatewayStateClientError, createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { GATEWAY_STATE_SERVICE, dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import {
  GATEWAY_STATE_SCHEMA_VERSION, StateStoreError, canonicalAssetPathKey,
  createGatewayStateStore, deriveAssetId, restoreGatewayStateBackup,
} from '../modules/gateway/state-store.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURES_DIR = join(REPO_ROOT, 'fixtures', 'state-compat');

function httpGetJson(url) {
  return new Promise((resolvePromise, reject) => {
    const req = httpRequest(url, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        try { resolvePromise({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }); }
        catch (err) { reject(err); }
      });
    });
    req.on('error', reject);
    req.end();
  });
}

describe('gateway central state store: schema contracts, backups, and domain invariants', () => {
  let workDir;

  before(() => {
    workDir = mkdtempSync(join(tmpdir(), 'aperture-gw-state-unit-'));
  });

  after(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  test('[os-boundary] N-1 legacy fixture restores and migrates with an automatic pre-migration backup', () => {
    const statePath = join(workDir, 'legacy-state.json');
    const backupDir = join(workDir, 'legacy-backups');
    copyFileSync(join(FIXTURES_DIR, 'n-minus-1-legacy-gateway-state.json'), statePath);

    const store = createGatewayStateStore({ statePath, backupDir });
    assert.equal(store.schemaVersion, GATEWAY_STATE_SCHEMA_VERSION);
    assert.ok(store.lastMigration, 'Expected automatic legacy migration record');
    assert.equal(store.lastMigration.fromVersion, 0);
    assert.equal(store.lastMigration.toVersion, 1);
    assert.ok(existsSync(store.lastMigration.backupPath), 'Expected pre-migration backup snapshot on disk');

    const backupDoc = JSON.parse(readFileSync(store.lastMigration.backupPath, 'utf8'));
    assert.equal(backupDoc.schemaVersion, undefined, 'Backup must preserve exact pre-migration contents');

    const machine = store.getMachine('workstation-a');
    assert.equal(machine.status, 'online');
    assert.equal(machine.revision, 1);
    const asset = store.getAsset('asset-legacy-wt');
    assert.equal(asset.repo, 'example-org/demo-repo');

    const persisted = JSON.parse(readFileSync(statePath, 'utf8'));
    assert.equal(persisted.schemaVersion, 1);
    store.close();

    const restoredPath = join(workDir, 'restored-legacy.json');
    const restored = restoreGatewayStateBackup({ backupPath: store.lastMigration.backupPath, statePath: restoredPath });
    assert.equal(restored.schemaVersion, 0);
    assert.equal(JSON.parse(readFileSync(restoredPath, 'utf8')).schemaVersion, undefined);
    const migrated = createGatewayStateStore({ statePath: restoredPath });
    try {
      assert.equal(migrated.lastMigration.fromVersion, 0);
      assert.equal(migrated.getMachine('workstation-a').status, 'online');
    } finally {
      migrated.close();
    }
  });

  test('N+1 future fixture tolerates and preserves unknown fields at root and across all 5 collections on RMW', () => {
    const statePath = join(workDir, 'future-state.json');
    copyFileSync(join(FIXTURES_DIR, 'n-plus-1-future-gateway-state.json'), statePath);

    const store = createGatewayStateStore({ statePath });
    store.upsertMachine({ machineId: 'workstation-a', status: 'draining' });
    store.updateSessionStatus('sess-future-1', { status: 'idle', activity: 'paused' });
    store.claimTask('task-future-1', { owner: 'operator@example.org', machineId: 'workstation-a', ttlSec: 120 });
    store.claimHandoff('handoff-future-1', { principal: 'operator@example.org', machineId: 'workstation-a' });
    store.upsertAsset({
      assetId: 'asset-future-1',
      machineId: 'workstation-a',
      path: '/srv/worktrees/future-wt',
      branch: 'feat/updated',
    });
    store.close();

    const persisted = JSON.parse(readFileSync(statePath, 'utf8'));
    assert.deepEqual(persisted.futureTopLevelCluster, { region: 'west', replicaEpoch: 7 });
    assert.deepEqual(persisted.machines['workstation-a'].futureMachineMeta, { gpuClass: 'a100', tier: 2 });
    assert.equal(persisted.sessions['sess-future-1'].futureSessionFlag, true);
    assert.equal(persisted.tasks['task-future-1'].futureTaskPriority, 99);
    assert.equal(persisted.handoffs['handoff-future-1'].futureHandoffTag, 'alpha');
    assert.deepEqual(persisted.assets['asset-future-1'].futureAssetChecksums, { tree: 'abc123' });
  });

  test('breaking v2 fixture refuses activation before opening and names affected records and backup path', () => {
    const statePath = join(workDir, 'breaking-v2.json');
    const backupDir = join(workDir, 'v2-backups');
    mkdirSync(backupDir, { recursive: true });
    const fakeBackup = join(backupDir, 'breaking-v2.pre-migrate-v1-to-v2-2026-06-01.json');
    writeFileSync(fakeBackup, '{"schemaVersion":1}\n');
    copyFileSync(join(FIXTURES_DIR, 'breaking-v2-gateway-state.json'), statePath);

    assert.throws(
      () => createGatewayStateStore({ statePath, backupDir }),
      err => {
        assert.ok(err instanceof StateStoreError);
        assert.equal(err.code, 'unsupported-schema-version');
        assert.match(err.message, /schemaVersion 2/u);
        assert.match(err.message, /machines=1/u);
        assert.match(err.message, /assets=1/u);
        assert.match(err.message, /machines\/node-v2-alpha/u);
        assert.match(err.message, /assets\/asset-v2-worktree/u);
        assert.ok(err.message.includes(fakeBackup), 'Refusal must name latest pre-migration backup path');
        return true;
      },
    );
  });

  test('[os-boundary] sessions CAS, tasks lease claim/renew/expiry/reclaim, and handoffs exactly-once consume', () => {
    let clock = Date.parse('2026-07-01T00:00:00.000Z');
    const store = createGatewayStateStore({
      statePath: join(workDir, 'domain-state.json'),
      nowMs: () => clock,
    });

    // Sessions CAS
    const s1 = store.upsertSession({ sessionId: 'sess-1', machineId: 'node-a', owner: 'op@example.org', title: 'Build' });
    assert.equal(s1.revision, 1);
    assert.throws(
      () => store.updateSessionStatus('sess-1', { status: 'idle', expectedRevision: 99 }),
      err => err instanceof StateStoreError && err.code === 'conflict',
    );
    const s2 = store.updateSessionStatus('sess-1', { status: 'idle', expectedRevision: 1 });
    assert.equal(s2.revision, 2);

    // Tasks: idempotent create, atomic claim, double-claim rejection, renew, expiry reclaim, complete
    const tA = store.createTask({ title: 'Run tests', idempotencyKey: 'idem-1', createdBy: 'op@example.org' });
    const tB = store.createTask({ title: 'Run tests', idempotencyKey: 'idem-1', createdBy: 'op@example.org' });
    assert.equal(tA.taskId, tB.taskId);

    const claim1 = store.claimTask(tA.taskId, { owner: 'worker-1', machineId: 'node-a', ttlSec: 30 });
    assert.equal(claim1.task.status, 'claimed');
    assert.throws(
      () => store.claimTask(tA.taskId, { owner: 'worker-2', machineId: 'node-b', ttlSec: 30 }),
      err => err instanceof StateStoreError && err.code === 'lease-conflict',
    );
    const renewed = store.renewTaskLease(tA.taskId, { leaseId: claim1.lease.leaseId, ttlSec: 60, status: 'running' });
    assert.equal(renewed.task.status, 'running');

    // Advance clock past lease expiry -> worker-2 can reclaim atomically
    clock += 61_000;
    const claim2 = store.claimTask(tA.taskId, { owner: 'worker-2', machineId: 'node-b', ttlSec: 60 });
    assert.equal(claim2.lease.owner, 'worker-2');
    assert.notEqual(claim2.lease.leaseId, claim1.lease.leaseId);

    // Stale leaseId cannot complete
    assert.throws(
      () => store.completeTask(tA.taskId, { leaseId: claim1.lease.leaseId, result: { ok: true } }),
      err => err instanceof StateStoreError && err.code === 'lease-conflict',
    );
    const done = store.completeTask(tA.taskId, { leaseId: claim2.lease.leaseId, result: { passed: 10 } });
    assert.equal(done.status, 'completed');
    assert.equal(done.claim, null);

    // Handoffs: exactly-once consume & TTL expiry
    const h = store.createHandoff({
      title: 'Continue step 3',
      sourceMachineId: 'node-a',
      createdBy: 'op@example.org',
      payload: { next: 'build' },
      ttlSec: 120,
    });
    const claimed = store.claimHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-2' });
    assert.equal(claimed.status, 'claimed');
    // Different session/machine cannot steal claimed handoff
    assert.throws(
      () => store.consumeHandoff(h.handoffId, { principal: 'other@example.org', machineId: 'node-c' }),
      err => err instanceof StateStoreError && err.code === 'handoff-claimed',
    );
    const consumed = store.consumeHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-2' });
    assert.equal(consumed.status, 'consumed');
    assert.throws(
      () => store.consumeHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-2' }),
      err => err instanceof StateStoreError && err.code === 'handoff-already-consumed',
    );

    const expH = store.createHandoff({ title: 'Short baton', sourceMachineId: 'node-a', ttlSec: 5 });
    clock += 6_000;
    assert.throws(
      () => store.consumeHandoff(expH.handoffId, { principal: 'op@example.org', machineId: 'node-b' }),
      err => err instanceof StateStoreError && err.code === 'handoff-expired',
    );

    store.close();
    assert.throws(
      () => store.summary(),
      err => err instanceof StateStoreError && err.code === 'store-closed',
    );
  });

  test('machine-resident assets: deterministic IDs, stateless probe reconcile preserving owner/lease, and lease contention', () => {
    let clock = Date.parse('2026-07-02T00:00:00.000Z');
    const store = createGatewayStateStore({
      statePath: join(workDir, 'assets-state.json'),
      nowMs: () => clock,
    });

    assert.equal(deriveAssetId('node-a', 'D:\\src\\repo\\'), deriveAssetId('node-a', 'd:\\src\\repo'));
    assert.equal(canonicalAssetPathKey('D:\\Src\\Repo\\'), 'd:/src/repo');

    // Initial disk probe discovers two worktrees under D:\src\worktrees
    const r1 = store.reconcileAssets({
      machineId: 'node-a',
      scopeKind: 'worktree',
      rootPath: 'D:\\src\\worktrees',
      defaultOwner: 'op@example.org',
      observed: [
        { path: 'D:\\src\\worktrees\\wt-1', repo: 'example-org/app', branch: 'feat/a', headSha: 'aaa111' },
        { path: 'D:\\src\\worktrees\\wt-2', repo: 'example-org/app', branch: 'feat/b', headSha: 'bbb222' },
      ],
    });
    assert.equal(r1.created.length, 2);
    const wt1Id = deriveAssetId('node-a', 'D:\\src\\worktrees\\wt-1');
    const wt2Id = deriveAssetId('node-a', 'D:\\src\\worktrees\\wt-2');

    // Acquire leases on both worktrees; verify contention from another holder
    const lease1 = store.acquireAssetLease(wt1Id, { holder: 'op@example.org', sessionId: 'sess-1', ttlSec: 600 });
    store.acquireAssetLease(wt2Id, { holder: 'op@example.org', sessionId: 'sess-2', ttlSec: 600 });
    assert.throws(
      () => store.acquireAssetLease(wt1Id, { holder: 'other@example.org', sessionId: 'sess-3', ttlSec: 600 }),
      err => err instanceof StateStoreError && err.code === 'lease-conflict',
    );

    // Second disk probe: wt-1 moved to new branch/headSha; wt-2 disappeared from disk!
    const r2 = store.reconcileAssets({
      machineId: 'node-a',
      scopeKind: 'worktree',
      rootPath: 'D:\\src\\worktrees',
      observed: [
        { path: 'D:\\src\\worktrees\\wt-1', repo: 'example-org/app', branch: 'feat/a-v2', headSha: 'ccc333' },
      ],
    });
    assert.deepEqual(r2.updated, [wt1Id]);
    assert.deepEqual(r2.markedMissing, [wt2Id]);
    assert.equal(r2.missingWithActiveLease.length, 1);
    assert.equal(r2.missingWithActiveLease[0].assetId, wt2Id);

    const wt1 = store.getAsset(wt1Id);
    assert.equal(wt1.branch, 'feat/a-v2');
    assert.equal(wt1.owner, 'op@example.org', 'Probe reconcile must preserve Gateway-owned owner');
    assert.equal(wt1.lease.leaseId, lease1.lease.leaseId, 'Probe reconcile must preserve live lease');
    assert.equal(store.getAsset(wt2Id).status, 'missing');

    // Invalid batch (second item outside rootPath) must NOT partially mutate state!
    const revBeforeBad = store.revision;
    assert.throws(
      () => store.reconcileAssets({
        machineId: 'node-a',
        scopeKind: 'worktree',
        rootPath: 'D:\\src\\worktrees',
        observed: [
          { path: 'D:\\src\\worktrees\\wt-3', repo: 'example-org/app', branch: 'feat/c' },
          { path: 'D:\\other\\escape', repo: 'example-org/app', branch: 'main' },
        ],
      }),
      err => err instanceof StateStoreError && err.code === 'invalid-input',
    );
    assert.equal(store.revision, revBeforeBad);
    assert.equal(store.getAsset(deriveAssetId('node-a', 'D:\\src\\worktrees\\wt-3')), null);

    // Release lease & verify expiry takeover
    const released = store.releaseAssetLease(wt1Id, { leaseId: lease1.lease.leaseId });
    assert.equal(released.lease, null);
    clock += 601_000;
    const takeover = store.acquireAssetLease(wt2Id, { holder: 'other@example.org', sessionId: 'sess-9', ttlSec: 120 });
    assert.equal(takeover.lease.holder, 'other@example.org');

    store.close();
  });
  test('[os-boundary] review regressions: v2 migration version stamp, waiting-task reclaim, prototype IDs, canonical paths, and post-expiry consumed handoff', () => {
    let clock = Date.parse('2026-07-03T00:00:00.000Z');

    // 1. Forward migration persists supportedVersion (not hardcoded 1)
    const migPath = join(workDir, 'migrate-v1-to-v2.json');
    const migBackups = join(workDir, 'migrate-v2-backups');
    writeFileSync(migPath, JSON.stringify({ schemaVersion: 1, machines: {}, sessions: {}, tasks: {}, handoffs: {}, assets: {} }));
    const v2Store = createGatewayStateStore({
      statePath: migPath,
      backupDir: migBackups,
      supportedVersion: 2,
      migrations: { 1: d => ({ ...d, migratedToV2: true }) },
      nowMs: () => clock,
    });
    assert.equal(v2Store.schemaVersion, 2);
    assert.equal(v2Store.lastMigration.toVersion, 2);
    v2Store.close();
    const persistedV2 = JSON.parse(readFileSync(migPath, 'utf8'));
    assert.equal(persistedV2.schemaVersion, 2);
    assert.equal(persistedV2.migratedToV2, true);

    // 1b. Backup selection sorts by embedded timestamp, not tag prefix
    const tsState = join(workDir, 'ts-v2.json');
    const tsBackups = join(workDir, 'ts-backups');
    mkdirSync(tsBackups, { recursive: true });
    writeFileSync(join(tsBackups, 'ts-v2.backup-z-2026-01-01T00-00-00-000Z-aaa.json'), '{"schemaVersion":1}\n');
    const newerBackup = join(tsBackups, 'ts-v2.backup-a-2026-07-01T12-00-00-000Z-bbb.json');
    writeFileSync(newerBackup, '{"schemaVersion":1}\n');
    writeFileSync(tsState, JSON.stringify({ schemaVersion: 2, machines: {} }));
    assert.throws(
      () => createGatewayStateStore({ statePath: tsState, backupDir: tsBackups }),
      err => err instanceof StateStoreError && err.code === 'unsupported-schema-version' && err.message.includes(newerBackup),
    );

    const regPath = join(workDir, 'regressions-state.json');
    const store = createGatewayStateStore({
      statePath: regPath,
      nowMs: () => clock,
    });

    // 1c. Exclusive writer lock prevents concurrent Hub generation clobber while readOnly & standby handover succeed
    assert.throws(
      () => createGatewayStateStore({ statePath: regPath, nowMs: () => clock }),
      err => err instanceof StateStoreError && err.code === 'concurrent-writer',
    );
    const roView = createGatewayStateStore({ statePath: regPath, readOnly: true });
    assert.equal(roView.schemaVersion, 1);
    assert.throws(
      () => roView.createTask({ title: 'Should not stage on readOnly' }),
      err => err instanceof StateStoreError && err.code === 'read-only',
    );
    assert.equal(roView.listTasks().length, 0, 'Rejected read-only mutation must leave in-memory collections untouched');
    roView.close();

    // Standby Gen N+1 opens alongside active Gen N, reloads Gen N's final writes on promoteToWriter()
    const standbyStore = createGatewayStateStore({ statePath: regPath, standby: true, nowMs: () => clock });
    assert.equal(standbyStore.standby, true);
    assert.throws(
      () => standbyStore.createTask({ title: 'Blocked in standby' }),
      err => err instanceof StateStoreError && err.code === 'standby-writer',
    );

    // 2. Object.prototype names ("toString", "constructor") do not throw DataCloneError or false conflicts
    assert.equal(store.getMachine('toString'), null);
    const protoTask = store.createTask({ taskId: 'constructor', title: 'Valid ID' });
    assert.equal(protoTask.taskId, 'constructor');

    // 3. Task in "waiting" status is reclaimable after lease expiry; expired lease cannot complete/fail; idempotent claimKey cleared on keyless reclaim
    const wtTask = store.createTask({ title: 'Waiting task' });
    const c1 = store.claimTask(wtTask.taskId, { owner: 'w1', machineId: 'node-a', sessionId: 's-1', ttlSec: 30, claimKey: 'ck-1' });
    const c1Retry = store.claimTask(wtTask.taskId, { owner: 'w1', machineId: 'node-a', sessionId: 's-1', ttlSec: 30, claimKey: 'ck-1' });
    assert.equal(c1Retry.lease.leaseId, c1.lease.leaseId);
    store.renewTaskLease(wtTask.taskId, { leaseId: c1.lease.leaseId, ttlSec: 30, status: 'waiting' });
    clock += 31_000;
    assert.throws(
      () => store.completeTask(wtTask.taskId, { leaseId: c1.lease.leaseId, result: { late: true } }),
      err => err instanceof StateStoreError && err.code === 'lease-expired',
    );
    const c2 = store.claimTask(wtTask.taskId, { owner: 'w1', machineId: 'node-a', sessionId: 's-1', ttlSec: 30 });
    assert.equal(c2.lease.claimKey, null, 'Reclaiming without claimKey must clear expired lease claimKey');
    assert.throws(
      () => store.claimTask(wtTask.taskId, { owner: 'w1', machineId: 'node-a', sessionId: 's-1', ttlSec: 30, claimKey: 'ck-1' }),
      err => err instanceof StateStoreError && err.code === 'lease-conflict',
    );
    assert.equal(store.listTasks({ limit: 1, offset: 1 }).length, 1);

    // 4. Canonical paths collapse // and . segments, block .. traversal, and reject non-string repo/branch before mutating
    assert.equal(deriveAssetId('node-a', '/srv/wt/a'), deriveAssetId('node-a', '/srv/wt//./a/'));
    assert.throws(
      () => store.reconcileAssets({
        machineId: 'node-a',
        scopeKind: 'worktree',
        rootPath: 'D:\\src\\worktrees',
        observed: [{ path: 'D:\\src\\worktrees\\..\\other\\escape' }],
      }),
      err => err instanceof StateStoreError && err.code === 'invalid-input',
    );
    assert.throws(
      () => store.reconcileAssets({
        machineId: 'node-a',
        observed: [
          { path: '/srv/wt/first-valid', repo: 'example-org/ok' },
          { path: '/srv/wt/second-bad', repo: { toString: null } },
        ],
      }),
      err => err instanceof StateStoreError && err.code === 'invalid-input',
    );
    assert.equal(store.getAsset(deriveAssetId('node-a', '/srv/wt/first-valid')), null);

    // 4b. Canonical (machineId, path) identity preserves legacy assetId on probe reconcile and rejects alias IDs
    const legacyRec = store.upsertAsset({ assetId: 'legacy-wt-id', machineId: 'node-a', path: '/srv/wt/legacy', owner: 'op@example.org', branch: 'old' });
    assert.equal(legacyRec.assetId, 'legacy-wt-id');
    const recLegacy = store.reconcileAssets({
      machineId: 'node-a',
      observed: [{ path: '/srv/wt/legacy', branch: 'new' }],
    });
    assert.deepEqual(recLegacy.updated, ['legacy-wt-id']);
    assert.equal(store.getAsset('legacy-wt-id').branch, 'new');
    assert.throws(
      () => store.upsertAsset({ assetId: 'alias-wt-id', machineId: 'node-a', path: '/srv/wt/legacy' }),
      err => err instanceof StateStoreError && err.code === 'conflict',
    );
    assert.throws(
      () => store.upsertAsset({ assetId: 'legacy-wt-id', machineId: 'node-a', path: '/srv/wt/moved-elsewhere' }),
      err => err instanceof StateStoreError && err.code === 'conflict',
    );
    assert.throws(
      () => store.reconcileAssets({
        machineId: 'node-a',
        observed: [
          { assetId: 'dup-a', path: '/srv/wt/dup-path' },
          { assetId: 'dup-b', path: '/srv/wt//dup-path/' },
        ],
      }),
      err => err instanceof StateStoreError && err.code === 'invalid-input',
    );

    // 4c. Live lease reacquire preserves unknown N+1 lease fields
    const l1 = store.acquireAssetLease('legacy-wt-id', { holder: 'op@example.org', sessionId: 's-1', ttlSec: 300 });
    // Inject an N+1 field on the persisted live lease and reload to verify reacquire preserves it
    store.close();
    const rawDoc = JSON.parse(readFileSync(regPath, 'utf8'));
    rawDoc.assets['legacy-wt-id'].lease.futureLeaseTag = 'preserve-me';
    writeFileSync(regPath, JSON.stringify(rawDoc));
    const store2 = createGatewayStateStore({ statePath: regPath, nowMs: () => clock });
    const l2 = store2.acquireAssetLease('legacy-wt-id', { holder: 'op@example.org', sessionId: 's-1', ttlSec: 600 });
    assert.equal(l2.lease.leaseId, l1.lease.leaseId);
    assert.equal(l2.lease.futureLeaseTag, 'preserve-me');

    // 5. Idempotent handoff creation & claim retry, strict session-bound consume, and post-expiry consumed error
    const h = store2.createHandoff({ handoffId: 'ho-idem-1', title: 'Once only', sourceMachineId: 'node-a', ttlSec: 60, payload: { k: 1 } });
    const hRetry = store2.createHandoff({ handoffId: 'ho-idem-1', title: 'Once only', sourceMachineId: 'node-a', ttlSec: 60, payload: { k: 1 } });
    assert.equal(hRetry.handoffId, h.handoffId);
    assert.throws(
      () => store2.createHandoff({ handoffId: 'ho-idem-1', title: 'Different title', sourceMachineId: 'node-a' }),
      err => err instanceof StateStoreError && err.code === 'conflict',
    );
    const hc1 = store2.claimHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-bound' });
    const hcRetry = store2.claimHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-bound' });
    assert.equal(hcRetry.revision, hc1.revision);
    assert.throws(
      () => store2.consumeHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b' }),
      err => err instanceof StateStoreError && err.code === 'handoff-claimed',
    );
    store2.consumeHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-bound' });
    clock += 61_000;
    assert.throws(
      () => store2.consumeHandoff(h.handoffId, { principal: 'op@example.org', machineId: 'node-b', sessionId: 'sess-bound' }),
      err => err instanceof StateStoreError && err.code === 'handoff-already-consumed',
    );

    store2.close();

    // Standby Gen N+1 promotes cleanly after Gen N closes, picking up Gen N's final state
    standbyStore.promoteToWriter();
    assert.equal(standbyStore.standby, false);
    assert.equal(standbyStore.getTask('constructor')?.title, 'Valid ID');
    standbyStore.close();

    // Stale expired lockfile (e.g. crashed PID-1 container) is reclaimed atomically; expired lock fails closed on write & flush
    let lockClock = Date.parse('2026-07-04T00:00:00.000Z');
    const stalePath = join(workDir, 'stale-lock-state.json');
    writeFileSync(stalePath, JSON.stringify({ schemaVersion: 1, machines: {}, sessions: {}, tasks: {}, handoffs: {}, assets: {} }));
    writeFileSync(`${stalePath}.lock`, JSON.stringify({ ownerId: 'dead-container', expiresAtMs: lockClock - 1000 }));
    const recovered = createGatewayStateStore({ statePath: stalePath, flushMode: 'manual', lockTtlMs: 5000, lockNowMs: () => lockClock });
    recovered.createTask({ title: 'Dirty before expiry' });
    lockClock += 6000;
    assert.throws(
      () => recovered.createTask({ title: 'Must reject after lock expiry' }),
      err => err instanceof StateStoreError && err.code === 'concurrent-writer',
    );
    assert.throws(
      () => recovered.flush(),
      err => err instanceof StateStoreError && err.code === 'concurrent-writer',
    );
    try { recovered.close(); } catch { /* close() refuses flushing dirty state after lock expiry. */ }

    // Clean store whose lock expired (e.g. host sleep) can reacquire & reload via promoteToWriter()
    const sleepPath = join(workDir, 'sleep-recover.json');
    const sleepStore = createGatewayStateStore({ statePath: sleepPath, lockTtlMs: 5000, lockNowMs: () => lockClock });
    lockClock += 6000;
    assert.throws(
      () => sleepStore.createTask({ title: 'Fenced until reacquired' }),
      err => err instanceof StateStoreError && err.code === 'concurrent-writer',
    );
    sleepStore.promoteToWriter();
    assert.ok(sleepStore.createTask({ title: 'Recovered after sleep' }).taskId);
    sleepStore.close();

    // Newly-created empty/partial lockfile is treated as busy (not immediately reclaimed as expired)
    const partialPath = join(workDir, 'partial-lock.json');
    writeFileSync(partialPath, JSON.stringify({ schemaVersion: 1, machines: {}, sessions: {}, tasks: {}, handoffs: {}, assets: {} }));
    writeFileSync(`${partialPath}.lock`, '');
    assert.throws(
      () => createGatewayStateStore({ statePath: partialPath, lockTtlMs: 5000 }),
      err => err instanceof StateStoreError && err.code === 'concurrent-writer',
    );

    // 6. Failed disk write rolls back in-memory state & revision so idempotent retries never lie
    let failWrites = false;
    const failPath = join(workDir, 'rollback-state.json');
    const rollbackStore = createGatewayStateStore({
      statePath: failPath,
      writeFileFn: (p, d) => {
        if (failWrites) throw new Error('simulated ENOSPC');
        writeFileSync(p, JSON.stringify(d));
      },
    });
    const revBeforeFail = rollbackStore.revision;
    failWrites = true;
    assert.throws(
      () => rollbackStore.createTask({ title: 'Will fail write', idempotencyKey: 'idem-fail' }),
      /simulated ENOSPC/u,
    );
    assert.equal(rollbackStore.revision, revBeforeFail);
    assert.equal(rollbackStore.listTasks().length, 0);
    failWrites = false;
    const createdAfterRecover = rollbackStore.createTask({ title: 'Will fail write', idempotencyKey: 'idem-fail' });
    assert.equal(rollbackStore.listTasks().length, 1);
    assert.ok(createdAfterRecover.taskId);
    rollbackStore.close();
  });

  test('client lifecycle: close during open prevents leak, per-line NDJSON limit allows coalesced replies, and reply-too-large isolates stale transport', async () => {
    let resolveOpen;
    let streamEnded = false;
    let streamWritten = false;
    const mockConnector = {
      openStream() {
        return new Promise(r => { resolveOpen = r; });
      },
    };
    const closingClient = createGatewayStateClient({ connector: mockConnector });
    const pendingCall = closingClient.summary();
    closingClient.close();
    resolveOpen({
      stream: {
        write() { streamWritten = true; },
        end() { streamEnded = true; },
        onData() {},
        onClose() {},
      },
    });
    await assert.rejects(() => pendingCall, err => err instanceof GatewayStateClientError && err.code === 'client-closed');
    assert.equal(streamEnded, true);
    assert.equal(streamWritten, false);

    // Coalesced valid NDJSON replies in a single chunk > maxReplyBytes succeed when each line <= maxReplyBytes
    const queuedReqs = [];
    let coalescedDataCb = null;
    const coalescedClient = createGatewayStateClient({
      connector: {
        async openStream() {
          return {
            stream: {
              write(buf) {
                queuedReqs.push(JSON.parse(buf.toString('utf8').trim()));
                if (queuedReqs.length === 2) {
                  const line1 = `${JSON.stringify({ id: queuedReqs[0].id, ok: true, result: { n: 1, pad: 'a'.repeat(40) } })}\n`;
                  const line2 = `${JSON.stringify({ id: queuedReqs[1].id, ok: true, result: { n: 2, pad: 'b'.repeat(40) } })}\n`;
                  // Combined chunk is ~200 bytes > maxReplyBytes (140), but each line is ~100 bytes <= 140!
                  coalescedDataCb(Buffer.from(line1 + line2));
                }
              },
              end() {},
              onData(fn) { coalescedDataCb = fn; },
              onClose() {},
            },
          };
        },
      },
      maxReplyBytes: 140,
    });
    const [rA, rB] = await Promise.all([coalescedClient.summary(), coalescedClient.summary()]);
    assert.equal(rA.n, 1);
    assert.equal(rB.n, 2);
    coalescedClient.close();

    // Stale transport close must not clobber replacement stream after reply-too-large
    const streams = [];
    const seqConnector = {
      async openStream() {
        const listeners = { data: null, close: null };
        const s = {
          ended: false,
          write(buf) {
            const req = JSON.parse(buf.toString('utf8').trim());
            if (streams.length === 1) {
              // Oversized reply triggers reply-too-large
              listeners.data(Buffer.from(`${JSON.stringify({ id: req.id, ok: true, result: 'x'.repeat(256) })}\n`));
            } else {
              listeners.data(Buffer.from(`${JSON.stringify({ id: req.id, ok: true, result: { ok: 2 } })}\n`));
            }
          },
          end() { this.ended = true; },
          onData(fn) { listeners.data = fn; },
          onClose(fn) { listeners.close = fn; },
          fireClose() { listeners.close?.(); },
        };
        streams.push(s);
        return { stream: s };
      },
    };
    const boundedClient = createGatewayStateClient({ connector: seqConnector, maxReplyBytes: 120 });
    await assert.rejects(
      () => boundedClient.summary(),
      err => err instanceof GatewayStateClientError && err.code === 'reply-too-large',
    );
    const secondRes = await boundedClient.summary();
    assert.deepEqual(secondRes, { ok: 2 });
    // Delayed close of stream #1 must not kill stream #2
    streams[0].fireClose();
    assert.equal(streams[1].ended, false);
    boundedClient.close();
  });
});

describe('gateway hub built-in gateway-state provider, presence sync, authorization, and CLI', () => {
  let workDir, statePath, hub, wsUrl, pipeA, connA, connB, connReadOnly, connAdmin;

  before(async () => {
    workDir = mkdtempSync(join(tmpdir(), 'aperture-gw-state-e2e-'));
    statePath = join(workDir, 'hub-state.json');
    const verifyAuth = createStaticTokenVerifier({
      'tok-a': { principal: 'operator@example.org', roles: ['gateway-client'] },
      'tok-b': { principal: 'operator@example.org', roles: ['gateway-client'] },
      'tok-other': { principal: 'other@example.org', roles: ['gateway-client'] },
      'tok-ro': { principal: 'viewer@example.org', roles: ['state-reader'] },
      'tok-admin': { principal: 'admin@example.org', roles: ['gateway-client', 'gateway-admin'] },
    });
    hub = createGatewayHub({
      verifyAuth,
      statePath,
      hubMachineId: 'hub-primary',
      hubGeneration: 3,
    });
    const addr = await hub.listen(0, '127.0.0.1');
    wsUrl = `ws://127.0.0.1:${addr.port}/gw`;
    pipeA = defaultConnectorPipe(`gw-state-test-${Date.now()}`);

    connA = createGatewayConnector({
      machineId: 'edge-a',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-a' },
      pipePath: pipeA,
    });
    connB = createGatewayConnector({
      machineId: 'edge-b',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-b' },
    });
    connReadOnly = createGatewayConnector({
      machineId: 'edge-ro',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-ro' },
    });
    connAdmin = createGatewayConnector({
      machineId: 'edge-admin',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-admin' },
    });
    await Promise.all([connA.start(), connB.start(), connReadOnly.start(), connAdmin.start()]);
  });

  after(async () => {
    await Promise.all([
      connA?.close(),
      connB?.close(),
      connReadOnly?.close(),
      connAdmin?.close(),
    ]);
    await hub?.close();
    rmSync(workDir, { recursive: true, force: true });
  });

  test('discover exposes built-in gateway-state authority, blocks hijacking, and /healthz reports state summary', async () => {
    const providers = await connA.discover({ service: GATEWAY_STATE_SERVICE });
    assert.equal(providers.length, 1);
    assert.equal(providers[0].role, 'authority');
    assert.equal(providers[0].machineId, 'hub-primary');
    assert.equal(providers[0].generation, 3);

    await assert.rejects(
      () => connB.registerProvider({
        service: GATEWAY_STATE_SERVICE,
        role: 'authority',
        generation: 99,
        onStream: () => ({ ok: true }),
      }),
      /reserved by the Gateway Hub/u,
    );

    const health = await httpGetJson(wsUrl.replace('ws://', 'http://').replace('/gw', '/healthz'));
    assert.equal(health.status, 200);
    assert.equal(health.body.ok, true);
    assert.equal(health.body.state.schemaVersion, 1);
    assert.ok(health.body.state.counts.onlineMachines >= 4);
  });

  test('live fleet presence tracks peer-switchover without false offline flicker', async () => {
    const client = createGatewayStateClient({ connector: connA });
    try {
      // Simulate Gen N+1 connector for edge-b joining alongside Gen N
      const connBGen2 = createGatewayConnector({
        machineId: 'edge-b',
        endpoints: [wsUrl],
        auth: { scheme: 'bearer', token: 'tok-b' },
      });
      await connBGen2.start();
      await connBGen2.registerProvider({
        service: 'ssh',
        role: 'user',
        generation: 2,
        onStream: () => ({ ok: true }),
      });

      // Gen N disconnects while Gen N+1 stays live -> edge-b MUST stay online!
      await connB.close();
      connB = null;
      const mid = await client.getMachine('edge-b');
      assert.equal(mid.status, 'online');
      assert.equal(mid.generation, 2);
      assert.equal(mid.providers.length, 1);

      // Now Gen N+1 closes -> edge-b transitions cleanly to offline
      await connBGen2.close();
      const afterClose = await client.getMachine('edge-b');
      assert.equal(afterClose.status, 'offline');
      assert.deepEqual(afterClose.providers, []);
    } finally {
      client.close();
    }
  });

  test('[os-boundary] end-to-end Named Pipe client, principal/machine authorization, and persistence across restart', async () => {
    const pipeClient = createGatewayStateClient({ pipePath: pipeA });
    const roClient = createGatewayStateClient({ connector: connReadOnly });
    const adminClient = createGatewayStateClient({ connector: connAdmin });

    try {
      // edge-a reconciles its own worktrees over local Named Pipe; Hub stamps authenticated principal
      const rec = await pipeClient.reconcileAssets({
        machineId: 'edge-a',
        observed: [{ path: '/srv/worktrees/live-wt', kind: 'worktree', repo: 'example-org/hub', branch: 'main' }],
      });
      assert.equal(rec.created.length, 1);
      const asset = await pipeClient.getAsset(rec.created[0]);
      assert.equal(asset.owner, 'operator@example.org');

      // Non-admin edge-a CANNOT forge another machine's disk probe (concrete harm: wrong machine)
      await assert.rejects(
        () => pipeClient.reconcileAssets({
          machineId: 'edge-b',
          observed: [{ path: '/srv/worktrees/forged', kind: 'worktree' }],
        }),
        err => err instanceof GatewayStateClientError && err.code === 'forbidden',
      );

      // Read-only role can read summary/assets, CANNOT mutate
      const roSummary = await roClient.summary();
      assert.ok(roSummary.counts.assets >= 1);
      await assert.rejects(
        () => roClient.createTask({ title: 'Unauthorized write' }),
        err => err instanceof GatewayStateClientError && err.code === 'forbidden',
      );

      // Admin role can create backup and manage cross-machine state without clobbering existing asset owner
      const backup = await adminClient.createBackup('pre-upgrade');
      assert.ok(existsSync(backup.backupPath));
      const updatedByAdmin = await adminClient.upsertAsset({
        assetId: asset.assetId,
        machineId: 'edge-a',
        path: '/srv/worktrees/live-wt',
        branch: 'feat/admin-check',
      });
      assert.equal(updatedByAdmin.owner, 'operator@example.org', 'Partial upsert without owner must preserve existing owner');

      const task = await pipeClient.createTask({ title: 'Check satellite', payload: { target: 'bridge' } });
      assert.equal(task.createdBy, 'operator@example.org');
      const claimed = await pipeClient.claimTask(task.taskId, { sessionId: 'sess-edge-a', ttlSec: 60 });
      assert.equal(claimed.lease.machineId, 'edge-a');
      assert.equal(claimed.lease.owner, 'operator@example.org');

      // Another non-admin principal cannot impersonate edge-a (machine-unauthorized at hello),
      // cannot steal/release/complete edge-a's task or asset lease, cannot hijack edge-a's assetId,
      // and on a shared host cannot mutate another principal's session or assets!
      const leaseOnAsset = await pipeClient.acquireAssetLease(asset.assetId, { sessionId: 'sess-edge-a', ttlSec: 300 });
      await pipeClient.upsertSession({ sessionId: 'sess-shared-check', machineId: 'edge-a', title: 'Operator session' });

      const impersonator = createGatewayConnector({
        machineId: 'edge-a',
        endpoints: [wsUrl],
        auth: { scheme: 'bearer', token: 'tok-other' },
      });
      await assert.rejects(() => impersonator.start(), /machine-unauthorized/u);
      await impersonator.close();

      const verifyOther = createGatewayConnector({
        machineId: 'edge-other',
        endpoints: [wsUrl],
        auth: { scheme: 'bearer', token: 'tok-other' },
      });
      await verifyOther.start();
      const otherClient = createGatewayStateClient({ connector: verifyOther });
      try {
        await assert.rejects(
          () => otherClient.completeTask(task.taskId, { leaseId: claimed.lease.leaseId, result: { stolen: true } }),
          err => err instanceof GatewayStateClientError && err.code === 'forbidden',
        );
        await assert.rejects(
          () => otherClient.releaseAssetLease(asset.assetId, { leaseId: leaseOnAsset.lease.leaseId }),
          err => err instanceof GatewayStateClientError && err.code === 'forbidden',
        );
        await assert.rejects(
          () => otherClient.upsertAsset({ assetId: asset.assetId, machineId: 'edge-other', path: '/pwned' }),
          err => err instanceof GatewayStateClientError && err.code === 'forbidden',
        );
        await assert.rejects(
          () => otherClient.reconcileAssets({ machineId: 'edge-other', observed: [{ assetId: asset.assetId, path: '/pwned2' }] }),
          err => err instanceof GatewayStateClientError && err.code === 'forbidden',
        );
        const ownRec = await otherClient.reconcileAssets({
          machineId: 'edge-other',
          observed: [{ path: '/srv/wt/other-own', owner: 'admin@example.org' }],
        });
        const ownAsset = await otherClient.getAsset(ownRec.created[0]);
        assert.equal(ownAsset.owner, 'other@example.org', 'Non-admin observed[].owner forgery must be stripped');

        // Shared-host authorization checks (when machineOwners allows both principals on a multi-user host)
        const sharedPolicy = { machineOwners: { 'edge-a': ['operator@example.org', 'other@example.org'] } };
        const sharedActor = { principal: 'other@example.org', roles: ['gateway-client'], machineId: 'edge-a' };
        const rSess = dispatchStateRpc(hub.stateStore, { op: 'sessions.updateStatus', params: { sessionId: 'sess-shared-check', status: 'closed' } }, sharedActor, sharedPolicy);
        assert.equal(rSess.ok, false);
        assert.equal(rSess.code, 'forbidden');
        // Direct RPC without machineOwners override still blocks impersonation of edge-a bound to operator@example.org
        const rImp = dispatchStateRpc(hub.stateStore, { op: 'assets.reconcile', params: { machineId: 'edge-a', observed: [] } }, sharedActor, {});
        assert.equal(rImp.ok, false);
        assert.equal(rImp.code, 'forbidden');
        // A state-reader carrying unrelated extra roles (or even an allowed writeRole) remains strictly read-only
        const rViewerExtra = dispatchStateRpc(
          hub.stateStore,
          { op: 'tasks.create', params: { title: 'Blocked viewer write' } },
          { principal: 'viewer@example.org', roles: ['state-reader', 'gateway-client'], machineId: 'edge-ro' },
          { writeRoles: ['gateway-client'] },
        );
        assert.equal(rViewerExtra.ok, false);
        assert.equal(rViewerExtra.code, 'forbidden');
      } finally {
        otherClient.close();
        await verifyOther.close();
      }

      // Invalid CLI --limit must fail BEFORE opening writable store (never leaking writer lock)
      await assert.rejects(
        () => gatewayCliMain(['state', 'task-create', '--state-file', join(workDir, 'cli-flag-check.json'), '--title', 'Bad', '--limit', 'not-a-number']),
        /Invalid integer for --limit/u,
      );
      assert.equal(existsSync(join(workDir, 'cli-flag-check.json.lock')), false);

      // CLI `gateway state` subcommands work live via --pipe and offline via --state-file
      const origLog = console.log;
      const lines = [];
      console.log = s => lines.push(s);
      try {
        await gatewayCliMain(['state', 'summary', '--pipe', pipeA]);
        await gatewayCliMain(['state', 'assets', '--state-file', statePath, '--machine', 'edge-a']);
      } finally {
        console.log = origLog;
      }
      const cliSummary = JSON.parse(lines[0]);
      assert.equal(cliSummary.schemaVersion, 1);
      assert.ok(cliSummary.counts.tasks >= 1);
      const cliAssets = JSON.parse(lines[1]);
      assert.equal(cliAssets.length, 1);
      assert.equal(cliAssets[0].path, '/srv/worktrees/live-wt');
    } finally {
      pipeClient.close();
      roClient.close();
      adminClient.close();
    }

    // Close Hub cleanly (while edge-a is still connected!) and verify presence is reconciled to offline
    await connReadOnly.close();
    await connAdmin.close();
    connReadOnly = connAdmin = null;
    await hub.close();
    await connA.close();
    connA = null;
    assert.equal(hub.stateStore.closed, true);

    const reloaded = createGatewayStateStore({ statePath });
    assert.equal(reloaded.listAssets({ machineId: 'edge-a' }).length, 1);
    assert.equal(reloaded.listTasks().length, 1);
    assert.equal(reloaded.getMachine('edge-a').status, 'offline', 'Clean Hub shutdown must reconcile connected machines to offline');

    // Simulate stale "online" presence from an abrupt crash; new Hub startup must reconcile it to offline
    reloaded.upsertMachine({ machineId: 'ghost-node', status: 'online', providers: [{ service: 'ssh', role: 'user', generation: 1 }] });
    reloaded.close();
    const restartedHub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({ 'tok-x': { principal: 'op@example.org', roles: ['gateway-client'] } }),
      statePath,
    });
    assert.equal(restartedHub.stateStore.getMachine('ghost-node').status, 'offline');
    assert.deepEqual(restartedHub.stateStore.getMachine('ghost-node').providers, []);
    await restartedHub.close();
  });

  test('large (>1 MiB) gateway-state RPC reply chunks cleanly across DATA frames without dropping connection', async () => {
    const memStore = createGatewayStateStore();
    const bigPad = 'z'.repeat(110_000);
    for (let i = 0; i < 11; i++) {
      memStore.createTask({ title: `Big task ${i}`, payload: { pad: bigPad } });
    }
    const bigHub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({ 'tok-big': { principal: 'op@example.org', roles: ['gateway-client'] } }),
      stateStore: memStore,
      closeStateStore: true,
    });
    const addr = await bigHub.listen(0, '127.0.0.1');
    const bigConn = createGatewayConnector({
      machineId: 'edge-big',
      endpoints: [`ws://127.0.0.1:${addr.port}/gw`],
      auth: { scheme: 'bearer', token: 'tok-big' },
    });
    await bigConn.start();
    const sshReg = await bigConn.registerProvider({ service: 'ssh', role: 'user', generation: 1, onStream: () => ({ ok: true }) });
    const bigClient = createGatewayStateClient({ connector: bigConn });
    try {
      const allTasks = await bigClient.listTasks();
      assert.equal(allTasks.length, 11);
      assert.equal((await bigConn.discover({ service: 'ssh', machineId: 'edge-big' })).length, 1);
      const paged = await bigClient.listTasks({ limit: 3, offset: 2 });
      assert.equal(paged.length, 3);
    } finally {
      bigClient.close();
      await sshReg.deregister();
      await bigConn.close();
      await bigHub.close();
    }

    // Presence persistence failure during connection teardown is contained via onStateError without crashing Hub
    let failPresence = false;
    const stateErrors = [];
    let resolveErrSeen;
    const errSeen = new Promise(r => { resolveErrSeen = r; });
    const errStore = createGatewayStateStore({
      statePath: join(workDir, 'presence-err.json'),
      writeFileFn: (p, d) => {
        if (failPresence) throw new Error('disk full');
        writeFileSync(p, JSON.stringify(d));
      },
    });
    const errHub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({
        'tok-e': { principal: 'op@example.org', roles: ['gateway-client'] },
        'tok-e2': { principal: 'other@example.org', roles: ['gateway-client'] },
      }),
      stateStore: errStore,
      closeStateStore: true,
      onStateError: (err, ctx) => {
        stateErrors.push({ message: err.message, ctx });
        resolveErrSeen();
      },
    });
    const errAddr = await errHub.listen(0, '127.0.0.1');
    const errConn = createGatewayConnector({
      machineId: 'edge-err',
      endpoints: [`ws://127.0.0.1:${errAddr.port}/gw`],
      auth: { scheme: 'bearer', token: 'tok-e' },
    });
    await errConn.start();
    // Even if presence persistence fails (or Hub is in standby), another principal cannot hijack a live machineId!
    const hijackLive = createGatewayConnector({
      machineId: 'edge-err',
      endpoints: [`ws://127.0.0.1:${errAddr.port}/gw`],
      auth: { scheme: 'bearer', token: 'tok-e2' },
    });
    await assert.rejects(() => hijackLive.start(), /machine-unauthorized/u);
    await hijackLive.close();
    failPresence = true;
    await errConn.close();
    await errSeen;
    failPresence = false;
    await errHub.close();
    assert.ok(stateErrors.some(e => e.message.includes('disk full')));
  });
});
