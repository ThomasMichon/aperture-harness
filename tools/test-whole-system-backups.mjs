import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { openArtifactStore } from '../modules/gateway/artifact-store.mjs';
import { openAgentQueueStore } from '../modules/gateway/agent-queues.mjs';
import { openComputePoolStore } from '../modules/gateway/compute-pools.mjs';
import { snapshotComputeDatabase } from '../modules/gateway/compute-snapshot.mjs';
import { openWorkingWiki } from '../modules/gateway/working-wiki.mjs';
import { makeSnapshotStagingPrivate, openForumStore } from '../modules/gateway/forum-store.mjs';
import { openForgeStore } from '../modules/gateway/forge-store.mjs';
import { getForgeRequestContext } from '../modules/gateway/forge-adapters.mjs';
import { normalizePrId } from '../modules/gateway/forge-normalize.mjs';
import { openRoutinesAndInboxStore } from '../modules/gateway/routines-and-inbox.mjs';
import { openRoutingIntakeStore } from '../modules/gateway/routing-intake.mjs';
import { openAgendaScheduler } from '../modules/gateway/agenda-scheduler.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore, restoreGatewayStateBackup, resumeGuardPath } from '../modules/gateway/state-store.mjs';
import { fileSource } from '../modules/gateway/backup-stream.mjs';
import { findAuthorityRecoveryState, gatewayAuthorityStorePaths, restoredAuthorityAdmission } from '../modules/gateway/authority-store-paths.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { openRelationalGatewayStore } from '../modules/gateway/pg-state-store.mjs';
import { openResourceFence } from '../modules/gateway/resource-fence.mjs';
import { openWriteBroker } from '../modules/gateway/write-broker.mjs';
import { openSessionLogCatalog } from '../modules/session-logging/catalog.mjs';
import { ingestSessionSourceDelta, isTerminalBoundaryAccounted, loadSourceCursor, markSourceTerminal } from '../modules/session-logging/ingest.mjs';
import { main as runGantry } from '../modules/gantry/cli.mjs';
import { REMOTE_GATEWAY_RECONCILER_PY } from '../modules/gantry/fleet.mjs';
import {
  createWholeSystemBackup,
  decryptBackupEnvelope,
  encryptBackupEnvelope,
  inspectBackupEnvelopeHeader,
  inspectBackupFileHeader,
  reconcileRestoredGateway,
  restoreWholeSystemBackup,
  resumeRestoredAutonomy,
  shipBackupToSinks,
  verifyBackupKeyAccess,
} from '../modules/gateway/backup-archive.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createSampleSessionLogDb(dbPath, { nowMs }) {
  const db = new DatabaseSync(dbPath);
  const recentIso = new Date(nowMs - 3_600_000).toISOString();
  const expiredIso = new Date(nowMs - (120 * 86_400_000)).toISOString();
  try {
    db.exec(`
      CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO meta (key, value) VALUES ('schemaVersion', '1');
      CREATE TABLE sessions (scope_key TEXT NOT NULL, session_id TEXT NOT NULL, PRIMARY KEY (scope_key, session_id));
      CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope_key TEXT NOT NULL,
        session_id TEXT NOT NULL,
        ts TEXT NOT NULL,
        event_type TEXT NOT NULL
      );
      CREATE TABLE tombstones (
        scope_key TEXT NOT NULL,
        session_id TEXT NOT NULL,
        deleted_at TEXT NOT NULL,
        reason TEXT NOT NULL,
        PRIMARY KEY (scope_key, session_id)
      );
      CREATE TABLE retention_watermarks (
        scope_key TEXT PRIMARY KEY,
        expired_before_ts TEXT,
        budget_evicted_through_ts TEXT,
        updated_at TEXT NOT NULL
      );
    `);
    db.prepare('INSERT INTO sessions (scope_key, session_id) VALUES (?, ?)').run('default', 'sess-live');
    db.prepare('INSERT INTO sessions (scope_key, session_id) VALUES (?, ?)').run('default', 'sess-deleted');
    db.prepare('INSERT INTO sessions (scope_key, session_id) VALUES (?, ?)').run('default', 'sess-expired');
    db.prepare('INSERT INTO events (scope_key, session_id, ts, event_type) VALUES (?, ?, ?, ?)').run('default', 'sess-live', recentIso, 'turn.user');
    db.prepare('INSERT INTO events (scope_key, session_id, ts, event_type) VALUES (?, ?, ?, ?)').run('default', 'sess-deleted', recentIso, 'turn.user');
    db.prepare('INSERT INTO events (scope_key, session_id, ts, event_type) VALUES (?, ?, ?, ?)').run('default', 'sess-expired', expiredIso, 'turn.user');
    db.prepare('INSERT INTO tombstones (scope_key, session_id, deleted_at, reason) VALUES (?, ?, ?, ?)').run('default', 'sess-deleted', recentIso, 'operator-delete');
    db.prepare('INSERT INTO retention_watermarks (scope_key, expired_before_ts, budget_evicted_through_ts, updated_at) VALUES (?, ?, NULL, ?)').run('default', expiredIso, recentIso);
  } finally {
    db.close();
  }
}

describe('Phase 7.4 Consistent Whole-System Encrypted Archival Backups & Safe-Start Fresh-Host Restore', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('[os-boundary] creates encrypted 4-tier archive, ships to off-host sinks with retention, verifies independent Vault key access, and runs safe-start fresh-host restore drill', async () => {
    const dir = makeTmp('backup-drill-');
    const backupClockMs = Date.parse('2026-12-28T10:00:00.000Z');
    const restoreClockMs = Date.parse('2026-12-28T12:30:00.000Z'); // 2h 30m RPO gap

    // Vault backup key managed outside the Gateway host & sync sinks!
    const vaultKeys = new Map([['vault-backup-2026', randomBytes(32).toString('hex')]]);
    const resolveBackupKey = async (keyId) => {
      if (!vaultKeys.has(keyId)) throw new Error(`Unknown Vault keyId: ${keyId}`);
      return vaultKeys.get(keyId);
    };
    const keyAccess = await verifyBackupKeyAccess({ keyId: 'vault-backup-2026', resolveBackupKey });
    assert.equal(keyAccess.accessible, true);
    assert.equal(keyAccess.keyBytes, 32);

    // Populate Tier 1 JSON state using REAL ID-keyed object collections (matching state-store.mjs!),
    // including active claims, asset leases, attachments, mutating routine + missed ticks, autopilot tasks, PR refs, and POSIX case-sensitive disk assets.
    const tier1Path = join(dir, 'gateway-state.json');
    writeFileSync(tier1Path, JSON.stringify({
      schemaVersion: 1,
      revision: 42,
      authorityIncarnation: 7,
      attachments: { 'att-1': { attachmentId: 'att-1', venueId: 'v-1', status: 'attached' } },
      venues: { 'v-1': { venueId: 'v-1', lease: { sessionId: 's-1', expiresAt: '2026-12-29T00:00:00.000Z' } } },
      claims: { 'cl-1': { claimId: 'cl-1', status: 'active', lease: { holder: 'old-worker' } } },
      routines: {
        'rt-nightly': {
          routineId: 'rt-nightly',
          name: 'Nightly Dependency Check',
          mutating: true,
          enabled: true,
          scheduledTicks: [
            { occurrenceId: 'rt-nightly:2026-12-28T11:00Z', dueAt: '2026-12-28T11:00:00.000Z', status: 'pending' },
            { occurrenceId: 'rt-nightly:2026-12-28T12:00Z', dueAt: '2026-12-28T12:00:00.000Z', status: 'pending' },
            { occurrenceId: 'rt-nightly:2026-12-28T12:31Z', dueAt: '2026-12-28T12:31:00.000Z', status: 'pending' },
          ],
        },
      },
      tasks: {
        'task-auto-1': {
          taskId: 'task-auto-1',
          title: 'Merged upstream PR',
          kind: 'review',
          status: 'queued',
          repo: 'example/app',
          prNumber: 101,
          expectedHeadSha: 'aaa111',
        },
        'task-auto-2': {
          taskId: 'task-auto-2',
          title: 'Diverged post-backup PR',
          kind: 'task',
          status: 'queued',
          repo: 'example/app',
          prNumber: 102,
          expectedHeadSha: 'bbb222',
        },
      },
      assets: {
        'wt-1': { assetId: 'wt-1', machineId: 'worker-a', path: '/srv/wt/App-1', headSha: 'ccc333', lease: { owner: 'old-worker' } },
      },
    }, null, 2));

    // Populate Tier 2 CAS store with one non-regenerable artifact and one rebuildable cache object.
    const artDir = join(dir, 'artifacts-src');
    const artStore = openArtifactStore(artDir, { nowMs: () => backupClockMs });
    const nonRegPayload = Buffer.from('important-non-regenerable-note-artifact', 'utf8');
    const nonReg = artStore.put(nonRegPayload, {
      scopeKey: 'operator-a',
      mediaType: 'text/plain',
      retentionClass: 'non-regenerable',
    });
    const cacheObj = artStore.put(Buffer.from('rebuildable-cache-payload', 'utf8'), {
      scopeKey: 'operator-a',
      mediaType: 'application/octet-stream',
      retentionClass: 'cache',
    });
    artStore.close();

    // Populate Session Logging catalog with live, tombstoned, and expired records.
    const slDbPath = join(dir, 'session-log-src.sqlite');
    createSampleSessionLogDb(slDbPath, { nowMs: backupClockMs });

    // Create two off-host sinks (sync-root directory with rolling maxArchives=2 + custom object-store uploader).
    const syncSinkDir = join(dir, 'sync-root-sink');
    mkdirSync(syncSinkDir, { recursive: true });
    const fixtureEnvelope = (archiveId, createdAt) => encryptBackupEnvelope({}, {
      archiveId, createdAt, keyId: 'vault-backup-2026', backupKey: vaultKeys.get('vault-backup-2026'),
    }).envelope;
    writeFileSync(join(syncSinkDir, 'zz-old.apbk'), fixtureEnvelope('zz-old', '2026-12-20T01:00:00Z'));
    writeFileSync(join(syncSinkDir, 'aa-recent.apbk'), fixtureEnvelope('aa-recent', '2026-12-21T01:00:00Z'));
    const uploadedReceipts = [];

    const archiveOut = join(dir, 'whole-system.apbk');
    const bk = await createWholeSystemBackup({
      tier1: { backendKind: 'json', statePath: tier1Path },
      artifactStoreDir: artDir,
      sessionLogDbPath: slDbPath,
      sessionLogRetentionDays: 90,
      authorityIncarnation: 7,
      releaseVersion: '1.7.4',
      keyId: 'vault-backup-2026',
      resolveBackupKey,
      outputPath: archiveOut,
      sinks: [
        { kind: 'sync-root', dir: syncSinkDir, maxArchives: 2 },
        {
          kind: 'object-store',
          uploadFn: async (rec) => {
            let bytes = 0;
            for await (const chunk of rec.openStream()) bytes += chunk.length;
            assert.equal(bytes, rec.sizeBytes);
            uploadedReceipts.push({ archiveId: rec.archiveId, sha256: rec.sha256, bytes });
            return { etag: rec.sha256.slice(0, 12) };
          },
        },
      ],
      nowMs: backupClockMs,
    });

    assert.equal(bk.manifest.tier2.pinnedCount, 1, 'Only non-regenerable Tier 2 artifacts are packaged (cache excluded)');
    assert.equal(bk.manifest.tier2.objects[0].sha256, nonReg.sha256);
    assert.equal(uploadedReceipts.length, 1);

    // Off-host sync-root sink retains max 2 archives and never contains plaintext key or artifact payload.
    const sinkFiles = readdirSync(syncSinkDir).filter(f => f.endsWith('.apbk'));
    assert.equal(sinkFiles.length, 2);
    assert.ok(sinkFiles.includes('aa-recent.apbk'));
    const shippedBytes = readFileSync(bk.sinks[0].destination);
    assert.equal(shippedBytes.includes(Buffer.from('important-non-regenerable-note-artifact')), false);
    assert.equal(shippedBytes.includes(Buffer.from(vaultKeys.get('vault-backup-2026'))), false);

    // Header inspection works without decrypting; wrong key or tampered bytes fail closed!
    const { header } = inspectBackupEnvelopeHeader(shippedBytes);
    assert.equal(header.keyId, 'vault-backup-2026');
    await assert.rejects(() => decryptBackupEnvelope(shippedBytes, {
      backupKey: randomBytes(32).toString('hex'),
    }), /decryption failed/iu);

    const tampered = Buffer.from(shippedBytes);
    tampered[tampered.length - 1] ^= 0xff;
    await assert.rejects(() => decryptBackupEnvelope(tampered, { resolveBackupKey }), /checksum mismatch/iu);

    // Path-traversal archiveId MUST be rejected by off-host sink shipping!
    await assert.rejects(() => shipBackupToSinks({
      archiveId: 'x/../../outside',
      envelope: shippedBytes,
      sinks: [{ kind: 'sync-root', dir: syncSinkDir }],
    }), /filename-safe identifier/iu);

    // Invalid keyId MUST be rejected rather than silently coerced!
    await assert.rejects(() => createWholeSystemBackup({
      tier1: { backendKind: 'json', statePath: tier1Path },
      keyId: 'bad key with spaces!',
      resolveBackupKey,
      nowMs: backupClockMs,
    }), /Invalid backup keyId/iu);

    // Shipping an older-named archive into a sink containing 2 newer archives with maxArchives=2 MUST keep exactly 2!
    const olderShipRes = await shipBackupToSinks({
      archiveId: 'zz-retry',
      envelope: fixtureEnvelope('zz-retry', '2026-12-01T00:00:00Z'),
      backupKey: vaultKeys.get('vault-backup-2026'),
      sinks: [{ kind: 'sync-root', dir: syncSinkDir, maxArchives: 2 }],
      nowMs: backupClockMs,
    });
    assert.equal(olderShipRes.length, 1);
    assert.equal(olderShipRes[0].retained, false);
    assert.equal(readdirSync(syncSinkDir).filter(f => f.endsWith('.apbk')).length, 2, 'Shipping older archive must still respect maxArchives=2');

    // Fresh-host Safe-Start Restore Drill into a brand-new host directory with verified gap-covering retention evidence!
    const freshHostDir = join(dir, 'fresh-host-gateway');
    const counterFile = join(dir, 'authority-counter.json');
    const restored = await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: freshHostDir,
      authorityCounterPath: counterFile,
      currentRetentionEvidence: {
        verifiedAt: new Date(restoreClockMs).toISOString(),
        retentionDays: 90,
        authoritative: true,
        complete: true,
        extraTombstones: [],
        watermarks: [],
      },
      resolveBackupKey,
      nowMs: restoreClockMs,
    });

    assert.equal(restored.restored, true);
    assert.equal(restored.recoveryState.filesRestored, true);
    assert.equal(restored.recoveryState.gatewayStarted, false, 'Restore alone must not claim Gateway is started');
    assert.equal(restored.recoveryState.interactiveReady, false);
    assert.equal(restored.recoveryState.unattendedAutonomyPaused, true);
    assert.equal(restored.recoveryState.rpoHuman, '2h 30m');
    assert.ok(restored.recoveryState.freshAuthorityIncarnation >= 1007, 'Fresh incarnation must sit outside restored counter space');
    assert.equal(restored.recoveryState.pausedRoutines.length, 1);
    assert.equal(restored.recoveryState.pausedRoutines[0].skippedMissedTicks.length, 2, 'Missed wall-clock ticks skipped by default');
    assert.equal(restored.recoveryState.pausedAutopilotItems.length, 2);

    // Restoring the exact same archive on an INDEPENDENT fresh host (brand-new counter file) MUST NOT reuse
    // the same incarnation or recoveryEpochId, AND stale backup-timestamp retention evidence MUST quarantine session logs!
    const independentHost = await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: join(dir, 'fresh-host-independent'),
      authorityCounterPath: join(dir, 'independent-authority-counter.json'),
      currentRetentionEvidence: { verifiedAt: new Date(backupClockMs).toISOString(), retentionDays: 90 },
      resolveBackupKey,
      nowMs: restoreClockMs,
    });
    assert.notEqual(independentHost.recoveryState.freshAuthorityIncarnation, restored.recoveryState.freshAuthorityIncarnation);
    assert.notEqual(independentHost.recoveryState.recoveryEpochId, restored.recoveryState.recoveryEpochId);
    assert.equal(independentHost.recoveryState.sessionLogQuarantined, true, 'Evidence covering only backup timestamp must quarantine session logs');
    assert.equal(independentHost.paths.sessionLogDbPath, null);
    assert.ok(existsSync(independentHost.paths.quarantinedSessionLogPath));

    // Sequential restore with the same counter file MUST allocate a strictly higher incarnation!
    const secondRestore = await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: join(dir, 'fresh-host-gateway-2'),
      authorityCounterPath: counterFile,
      resolveBackupKey,
      nowMs: restoreClockMs,
    });
    assert.ok(secondRestore.recoveryState.freshAuthorityIncarnation > restored.recoveryState.freshAuthorityIncarnation);
    assert.equal(secondRestore.recoveryState.sessionLogQuarantined, true);

    // Corrupting an existing CAS blob and restoring with allowOverwrite MUST replace it cleanly and pass verification!
    const corruptTarget = join(dir, 'fresh-host-corrupt-cas');
    await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: corruptTarget,
      resolveBackupKey,
      nowMs: restoreClockMs,
    });
    const corruptBlobPath = join(corruptTarget, 'artifacts', 'blobs', nonReg.sha256.slice(0, 2), nonReg.sha256.slice(2, 4), nonReg.sha256);
    writeFileSync(corruptBlobPath, Buffer.from('CORRUPTED-ON-DISK-BYTES'));
    const overwritten = await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: corruptTarget,
      allowOverwrite: true,
      resolveBackupKey,
      nowMs: restoreClockMs,
    });
    const repairedArt = openArtifactStore(overwritten.paths.artifactStoreDir, { nowMs: () => restoreClockMs });
    try {
      const gotRepaired = repairedArt.get(nonReg.sha256, { scopeKey: 'operator-a', verifyChecksum: true });
      assert.equal(gotRepaired.data.toString('utf8'), 'important-non-regenerable-note-artifact');
    } finally {
      repairedArt.close();
    }

    // Verify Tier 1 stale leases/claims/attachments invalidated & routines/tasks paused (object-backed shape preserved!).
    const restoredTier1 = JSON.parse(readFileSync(restored.paths.tier1Path, 'utf8'));
    assert.equal(restoredTier1.attachments['att-1'].status, 'detached');
    assert.equal(restoredTier1.venues['v-1'].lease, null);
    assert.equal(restoredTier1.claims['cl-1'].status, 'requires-settlement');
    assert.equal(restoredTier1.claims['cl-1'].writerAuthorityRevoked, true);
    assert.equal(restoredTier1.claims['cl-1'].lease, null);
    assert.equal(restoredTier1.assets['wt-1'].lease, null);
    assert.equal(restoredTier1.routines['rt-nightly'].pausedForRecovery, true);
    assert.equal(restoredTier1.tasks['task-auto-1'].status, 'paused-for-recovery');

    // Boot a live Gateway Hub against the ACTUAL restored Tier 1 statePath, Tier 2 artifactStoreDir, and recoveryStatePath!
    const liveHub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'op-admin', roles: ['admin'] }),
      statePath: restored.paths.tier1Path,
      artifactStoreDir: restored.paths.artifactStoreDir,
      recoveryStatePath: restored.paths.recoveryStatePath,
    });
    const hubAddr = await liveHub.listen(0, '127.0.0.1');
    try {
      const hz = await fetch(`http://127.0.0.1:${hubAddr.port}/healthz`).then(r => r.json());
      assert.equal(hz.recovery.interactiveReady, true);
      assert.equal(hz.recovery.unattendedAutonomyPaused, true);
      const recApi = await fetch(`http://127.0.0.1:${hubAddr.port}/api/v1/recovery`, {
        headers: { Authorization: 'Bearer tok' },
      }).then(r => r.json());
      assert.equal(recApi.ok, true);
      assert.equal(recApi.recovery.rpoHuman, '2h 30m');

      // Observatory snapshot & operator UI must expose the Recovery Steering Card!
      const obsSnap = await fetch(`http://127.0.0.1:${hubAddr.port}/api/v1/rpc`, {
        method: 'POST',
        headers: { Authorization: 'Bearer tok', 'Content-Type': 'application/json', 'X-Aperture-CSRF': '1' },
        body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
      }).then(r => r.json());
      assert.equal(obsSnap.ok, true);
      assert.equal(obsSnap.result.recovery.unattendedAutonomyPaused, true);
      assert.equal(obsSnap.result.recovery.rpoHuman, '2h 30m');
      const uiHtml = await fetch(`http://127.0.0.1:${hubAddr.port}/ui`, {
        headers: { Authorization: 'Bearer tok' },
      }).then(r => r.text());
      assert.ok(uiHtml.includes('id="recovery-banner"'));
      assert.ok(uiHtml.includes('id="btn-resume-recovery"'));
    } finally {
      await liveHub.close();
    }

    // Verify Tier 2 restored bytes match checksum & cache object was excluded.
    const restoredArt = openArtifactStore(restored.paths.artifactStoreDir, { nowMs: () => restoreClockMs });
    try {
      const gotNonReg = restoredArt.get(nonReg.sha256, { scopeKey: 'operator-a', verifyChecksum: true });
      assert.equal(gotNonReg.data.toString('utf8'), 'important-non-regenerable-note-artifact');
      assert.equal(restoredArt.stat(cacheObj.sha256, { scopeKey: 'operator-a' }), null);
    } finally {
      restoredArt.close();
    }

    // Verify Session Logging restore NEVER resurrected tombstoned or expired records!
    const restoredSl = new DatabaseSync(restored.paths.sessionLogDbPath, { readOnly: true });
    try {
      const surviving = restoredSl.prepare('SELECT session_id FROM events ORDER BY session_id').all().map(r => r.session_id);
      assert.deepEqual(surviving, ['sess-live']);
    } finally {
      restoredSl.close();
    }

    // Re-restoring into a non-empty target without allowOverwrite MUST fail closed.
    await assert.rejects(() => restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: freshHostDir,
      resolveBackupKey,
    }), /non-empty target directory/iu);

    // Resume MUST fail before prior-Gateway fencing and reconciliation complete.
    await assert.rejects(() => resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
    }), /prior Gateway instance/iu);

    // Verify partial reconciliation (fencing without explicit grantsRevoked: true, or missing disk probe) cannot clear resume gate!
    const partialRec = await reconcileRestoredGateway({
      recoveryStatePath: restored.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true }),
      probeForgeState: async ({ prNumber }) => (prNumber === 101 ? { state: 'unknown', headSha: 'aaa111' } : { headSha: 'bbb222' }),
      nowMs: restoreClockMs + 30_000,
    });
    assert.equal(partialRec.reconciled, false, 'Omitting disk probe must keep reconciliation incomplete');
    assert.equal(partialRec.priorIncarnationGrantsRevoked, false, 'stoppedOrFenced alone must not imply grantsRevoked');
    assert.equal(partialRec.unresolvedDeltas.filter(d => d.kind === 'forge-state-unavailable').length, 2);

    // Disk probe omitting headSha when asset has recorded headSha MUST ALSO produce an unresolved delta!
    const noHeadDiskRec = await reconcileRestoredGateway({
      recoveryStatePath: restored.paths.recoveryStatePath,
      probeHostDisk: async () => ([
        { machineId: 'worker-a', path: '/srv/wt/App-1', dirty: false },
      ]),
      nowMs: restoreClockMs + 45_000,
    });
    assert.ok(noHeadDiskRec.unresolvedDeltas.some(d => d.kind === 'disk-head-unavailable'), 'Disk probe omitting headSha must be flagged as unresolved delta');

    // Run complete live host disk + mock forge PR reconciliation (including POSIX case-sensitive path `/srv/wt/app-1` vs `/srv/wt/App-1`)!
    const rec = await reconcileRestoredGateway({
      recoveryStatePath: restored.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeForgeState: async ({ prNumber }) => {
        if (prNumber === 101) return { state: 'merged', merged: true };
        if (prNumber === 102) return { state: 'open', headSha: 'bbb999-post-backup' };
        return null;
      },
      probeHostDisk: async () => ([
        { machineId: 'worker-a', path: '/srv/wt/App-1', headSha: 'ccc333', dirty: false },
        { machineId: 'worker-a', path: '/srv/wt/app-1', headSha: 'ddd444', dirty: true },
      ]),
      nowMs: restoreClockMs + 60_000,
    });

    const pr101 = rec.recoveryState.externalRefs.find(r => r.prNumber === 101);
    const pr102 = rec.recoveryState.externalRefs.find(r => r.prNumber === 102);
    assert.equal(pr101.status, 'skipped-already-merged', 'Already-merged PR must be skipped, never replayed');
    assert.equal(pr102.status, 'ambiguous-delta', 'Diverged PR must be flagged for triage');
    assert.equal(rec.unresolvedDeltas.length, 2, 'Should flag diverged PR #102 and case-distinct POSIX unknown worktree /srv/wt/app-1');

    // Resume still blocks while unresolved deltas exist; explicit operatorOverrides unblocks, skips ticks due
    // during reconciliation (12:31Z <= 12:32Z resume time), and updates Tier 1 state cleanly!
    await assert.rejects(() => resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
    }), /unresolved post-backup delta/iu);

    const resumed = await resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
      operatorOverrides: rec.unresolvedDeltas.map(d => d.deltaId),
      nowMs: restoreClockMs + 120_000,
    });
    assert.equal(resumed.resumed, true);
    assert.equal(resumed.recoveryState.unattendedAutonomyPaused, false);
    assert.equal(resumed.recoveryState.mode, 'active');
    assert.equal(resumed.unpausedRoutines, 1);
    assert.equal(resumed.unpausedTasks, 1);
    assert.equal(resumed.skippedMergedTasks, 1);
    const postResumeTier1 = JSON.parse(readFileSync(restored.paths.tier1Path, 'utf8'));
    assert.equal(postResumeTier1.routines['rt-nightly'].pausedForRecovery, false);
    assert.equal(
      postResumeTier1.routines['rt-nightly'].scheduledTicks.every(t => t.status === 'skipped-on-recovery'),
      true,
      'Ticks becoming due during reconciliation (12:31Z) must also be skipped on resume',
    );
    // Repeating resumeRestoredAutonomy on an already-active recovery MUST return idempotently without re-checking deltas!
    const repeatResumed = await resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
      nowMs: restoreClockMs + 180_000,
    });
    assert.equal(repeatResumed.resumed, true);
    assert.equal(repeatResumed.alreadyResumed, true);

    // Live Hub POST /api/v1/recovery/resume works while the Hub owns the writer lock!
    const liveResumeDir = join(dir, 'fresh-host-live-resume');
    const liveRes = await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: liveResumeDir,
      resolveBackupKey,
      nowMs: restoreClockMs,
    });
    const liveRec = await reconcileRestoredGateway({
      recoveryStatePath: liveRes.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeForgeState: async ({ prNumber }) => (prNumber === 101 ? { state: 'merged', merged: true } : { state: 'open', headSha: 'bbb222' }),
      probeHostDisk: async () => ([{ machineId: 'worker-a', path: '/srv/wt/App-1', headSha: 'ccc333', dirty: false }]),
      nowMs: restoreClockMs + 60_000,
    });
    assert.equal(liveRec.unresolvedDeltas.length, 0);
    const liveResumeHub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'op-admin', roles: ['admin'] }),
      statePath: liveRes.paths.tier1Path,
      recoveryStatePath: liveRes.paths.recoveryStatePath,
    });
    const liveAddr = await liveResumeHub.listen(0, '127.0.0.1');
    try {
      const apiRes = await fetch(`http://127.0.0.1:${liveAddr.port}/api/v1/recovery/resume`, {
        method: 'POST',
        headers: { Authorization: 'Bearer tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ operatorOverrides: [] }),
      }).then(r => r.json());
      assert.equal(apiRes.ok, true);
      assert.equal(apiRes.resumed, true);
      assert.equal(apiRes.unpausedRoutines, 1);
    } finally {
      await liveResumeHub.close();
    }
  });

  test('[os-boundary] fresh-host whole-system restore preserves intake alongside waiting and returned agent queues', async () => {
    const dir = makeTmp('restore-agent-queues-');
    const sourceDir = join(dir, 'source');
    mkdirSync(sourceDir);
    makeSnapshotStagingPrivate(sourceDir);
    const statePath = join(sourceDir, 'state.json');
    const state = createGatewayStateStore({ statePath });
    const queue = openAgentQueueStore(`${statePath}.agent-queues.sqlite`, { withWriterLease: state.withWriterLease });
    const intake = openRoutingIntakeStore(`${statePath}.intake.sqlite`, { withWriterLease: state.withWriterLease });
    const blockerInfo = { kind: 'awaiting-review', check: 'build' };
    const backupKey = randomBytes(32);
    const archivePath = join(dir, 'queue.apbk');
    let waiting;
    let returned;
    let post;
    try {
      state.upsertSession({ sessionId: 'live', machineId: 'node-a', owner: 'operator', status: 'suspended' });
      post = await intake.submitIntake({ owner: 'operator', message: 'Review the results', idempotencyKey: 'post-a' });
      const add = sessionId => queue.enqueue({
        sessionId, machineId: 'node-a', owner: 'operator', threadId: 'task-a', intakeId: post.intakeId, title: 'Review the results',
      });
      const wait = item => queue.updateStatus({
        queueItemId: item.queueItemId, expectedRevision: item.revision, actor: 'operator', status: 'waiting', blockerInfo,
      });
      waiting = wait(add('live'));
      returned = wait(add('gone'));
      queue.reclaimOrphaned({ sessionId: 'gone', actor: 'operator', reason: 'host-closed' });
    } finally { intake.close(); queue.close(); state.close(); }
    const backup = await createWholeSystemBackup({ backupKey, tier1: { statePath }, outputPath: archivePath });
    assert.equal(backup.manifest.schemaVersion, 3);
    assert.ok(backup.manifest.intake.sizeBytes > 0);
    assert.ok(backup.manifest.agentQueues.sizeBytes > 0);
    const restored = await restoreWholeSystemBackup({ backupKey, archivePath, targetDir: join(dir, 'fresh-host') });
    assert.equal(restored.paths.agentQueueStorePath, `${restored.paths.tier1Path}.agent-queues.sqlite`);
    assert.equal(restored.paths.routingIntakeStorePath, `${restored.paths.tier1Path}.intake.sqlite`);
    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'operator' }),
      statePath: restored.paths.tier1Path, recoveryStatePath: restored.paths.recoveryStatePath,
    });
    try {
      assert.deepEqual(hub.routingIntakeStore.getIntake(post.intakeId), post);
      const restoredQueue = hub.agentQueueStore;
      assert.deepEqual(restoredQueue.get(waiting.queueItemId), waiting);
      const [unassigned] = restoredQueue.listUnassigned({ owner: 'operator' });
      assert.equal(unassigned.queueItemId, returned.queueItemId);
      assert.equal(unassigned.sessionId, null);
      assert.deepEqual(unassigned.blockerInfo, blockerInfo);
      assert.equal(restoredQueue.listEvents(returned.queueItemId)[0].eventType, 'orphaned-returned');
    } finally { await hub.close(); }
  });

  test('[os-boundary] whole-system restore publishes Forum threads and Steering Cards beside Tier 1', async () => {
    const dir = makeTmp('restore-forum-cut-');
    const statePath = join(dir, 'state.json');
    const sourceState = createGatewayStateStore({ statePath });
    try {
      sourceState.upsertHost({ hostId: 'host', machineId: 'host' });
      sourceState.upsertSession({ sessionId: 'worker', machineId: 'host', status: 'active', metadata: { hostId: 'host' } });
      sourceState.markForumBound('worker');
    } finally { sourceState.close(); }
    const routines = openRoutinesAndInboxStore(`${statePath}.routines.sqlite`);
    routines.close();
    const forum = openForumStore(`${statePath}.forum.sqlite`);
    const { threadId } = forum.createThread({ title: 'Retain this decision', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
    let cardId;
    let backup;
    const backupKey = randomBytes(32);
    const outputPath = join(dir, 'forum.apbk');
    try {
      ({ card: { cardId } } = await forum.emitSteeringCard({
        threadId, kind: 'standalone', title: 'Choose an action',
        contextBrief: 'This decision is still open.',
        questions: [{ id: 'confirm', type: 'boolean', prompt: 'Continue?' }],
      }));
      backup = await createWholeSystemBackup({ backupKey, tier1: { statePath }, outputPath });
    } finally { forum.close(); }
    assert.ok(backup.manifest.forum.sizeBytes > 0);
    const restored = await restoreWholeSystemBackup({ backupKey, archivePath: outputPath, targetDir: join(dir, 'restored') });
    assert.equal(restored.paths.forumStorePath, `${restored.paths.tier1Path}.forum.sqlite`);
    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'operator' }),
      statePath: restored.paths.tier1Path, recoveryStatePath: restored.paths.recoveryStatePath,
    });
    try {
      assert.equal(hub.forumStore.getThread(threadId).title, 'Retain this decision');
      assert.equal(hub.forumStore.getSteeringCard(cardId).title, 'Choose an action');
      assert.equal(restored.paths.routinesStorePath, `${restored.paths.tier1Path}.routines.sqlite`);
      assert.equal(hub.routinesStore.getRecoveryStatus().phase, 'paused');
      const control = createControlPlane({ stateStore: hub.stateStore, getForumStore: () => hub.forumStore });
      const check = () => control.dispatch({
        op: 'sessions.checkRestoreAuthority', params: { sessionId: 'worker', hostId: 'host' },
      }, { principal: 'operator', roles: ['admin'] });
      assert.equal((await check()).code, 'recovery-paused');
      const recoveryStatePath = restored.paths.recoveryStatePath;
      await reconcileRestoredGateway({
        recoveryStatePath, verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      });
      assert.equal((await check()).code, 'recovery-paused');
      await resumeRestoredAutonomy({ recoveryStatePath, applyLiveResume: ctx => hub.stateStore.applyRecoveryResume(ctx) });
      assert.equal((await check()).result.allowed, true);
    } finally { await hub.close(); }
  });

  test('[os-boundary] whole-system restore preserves Forge PR claims, events, and retry checkpoints', async () => {
    const dir = makeTmp('restore-forge-cut-');
    makeSnapshotStagingPrivate(dir);
    const statePath = join(dir, 'state.json');
    const state = createGatewayStateStore({ statePath });
    const forgePath = `${statePath}.forges.sqlite`;
    const forge = openForgeStore(forgePath, { allowOfflineSimulation: true });
    forge.bindGatewayState(state);
    const args = { repo: 'github:github.com/example/app', title: 'Feature', headRef: 'feature', headSha: 'archived-head', threadId: 'worker', idempotencyKey: 'same-open' };
    let opened;
    try {
      state.upsertSession({ sessionId: 'worker', machineId: 'example-machine', owner: 'writer' });
      forge.upsertRepo({ repoKey: args.repo });
      forge.upsertProject({ projectId: 'demo' });
      opened = await forge.openPr(args);
    } finally {
      forge.close();
      state.close();
    }
    const backupKey = randomBytes(32);
    const outputPath = join(dir, 'forge.apbk');
    const backup = await createWholeSystemBackup({ backupKey, tier1: { statePath }, outputPath });
    assert.ok(backup.manifest.forge.sizeBytes > 0);
    const restored = await restoreWholeSystemBackup({ backupKey, archivePath: outputPath, targetDir: join(dir, 'restored') });
    assert.equal(restored.paths.forgeStorePath, `${restored.paths.tier1Path}.forges.sqlite`);
    assert.equal(restored.recoveryState.forgeReconciliationCompleted, false);
    assert.deepEqual(restored.recoveryState.externalRefs, [{
      itemId: opened.pr.prId, kind: 'pr', repo: args.repo, prNumber: 1,
      expectedHeadSha: args.headSha, status: 'pending-reconciliation',
    }]);
    const reconcile = headSha => reconcileRestoredGateway({
      recoveryStatePath: restored.paths.recoveryStatePath,
      probeForgeState: async ({ repo, prNumber }) => {
        assert.equal(repo, args.repo);
        assert.equal(prNumber, 1);
        return { state: 'open', headSha };
      },
    });
    const diverged = await reconcile('changed-head');
    assert.equal(diverged.recoveryState.externalRefs[0].status, 'ambiguous-delta');
    const matched = await reconcile(args.headSha);
    assert.equal(matched.recoveryState.forgeReconciliationCompleted, true);
    assert.deepEqual(matched.unresolvedDeltas, []);
    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'writer' }),
      statePath: restored.paths.tier1Path, recoveryStatePath: restored.paths.recoveryStatePath,
      forgeStorePath: restored.paths.forgeStorePath, forgeAllowOfflineSimulation: true,
    });
    try {
      assert.equal(hub.forgeStore.getProject('demo').projectId, 'demo');
      assert.equal((await hub.forgeStore.getPr(opened.pr.prId)).claim.claimId, opened.claim.claimId);
      assert.deepEqual(await hub.forgeStore.openPr(args), opened);
      const { events } = await hub.forgeStore.waitForPrEvents({ prId: opened.pr.prId });
      assert.equal(events[0].cursor, opened.cursor);
      assert.equal(events[0].eventType, 'pr.opened');
    } finally { await hub.close(); }
  });

  test('[os-boundary] Safe-Start inventories unfinished PR creates and requires replay or explicit triage', async () => {
    const dir = makeTmp('restore-forge-create-');
    makeSnapshotStagingPrivate(dir);
    const statePath = join(dir, 'state.json');
    const forgePath = `${statePath}.forges.sqlite`;
    const state = createGatewayStateStore({ statePath });
    const repo = 'github:github.com/example/app';
    const args = { repo, title: 'Feature', headRef: 'feature', idempotencyKey: 'retry-open' };
    const checkpointArgs = { ...args, idempotencyKey: 'retry-record', headRef: 'other' };
    const archivedHead = 'archived-create-head';
    let accepted = 0;
    let openCalls = 0;
    const adapterRegistry = { getAdapter: () => ({
      async openPr(desc, { headRef }) {
        openCalls++;
        const tracker = getForgeRequestContext().writeTracker;
        if (!tracker.uncertain) {
          tracker.begin();
          accepted++;
          if (headRef === 'feature') throw new Error('Create response lost');
        }
        return {
          ...normalizePrId(desc, headRef === 'feature' ? 1 : 2),
          state: 'open',
          headSha: headRef === 'feature' ? 'head-found-after-backup' : archivedHead,
        };
      },
      async getPr(desc, number) {
        return { ...normalizePrId(desc, number), state: 'closed', headSha: 'new-snapshot-head' };
      },
    }) };
    const forge = openForgeStore(forgePath, { adapterRegistry });
    const probe = new DatabaseSync(forgePath);
    try {
      state.upsertSession({ sessionId: 'worker', machineId: 'example-machine' });
      forge.upsertRepo({ repoKey: repo });
      await assert.rejects(forge.openPr(args), /Create response lost/u);
      probe.exec(`CREATE TRIGGER fail_snapshot BEFORE INSERT ON prs
        BEGIN SELECT RAISE(ABORT, 'Snapshot write failed'); END;`);
      await assert.rejects(forge.openPr(checkpointArgs), /Snapshot write failed/u);
      probe.exec('DROP TRIGGER fail_snapshot');
      assert.deepEqual(forge.listPrs(), []);
    } finally {
      probe.close();
      forge.close();
      state.close();
    }
    const backupKey = randomBytes(32);
    const archivePath = join(dir, 'forge.apbk');
    await createWholeSystemBackup({ backupKey, tier1: { statePath }, outputPath: archivePath });
    const { paths, recoveryState } = await restoreWholeSystemBackup({ backupKey, archivePath, targetDir: join(dir, 'restored') });
    const options = { recoveryStatePath: paths.recoveryStatePath };
    assert.equal(recoveryState.forgeReconciliationCompleted, false);
    assert.deepEqual(recoveryState.externalRefs.map(ref => ref.kind), ['pr-create', 'pr-create']);
    assert.equal(JSON.stringify(recoveryState).includes(args.idempotencyKey), false);
    const initial = await reconcileRestoredGateway({
      ...options,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeForgeState: async () => assert.fail('Unfinished creates must not be probed as numbered PRs'),
    });
    assert.equal(initial.unresolvedDeltas.length, 2);
    assert.equal(initial.recoveryState.forgeReconciliationCompleted, false);
    await assert.rejects(resumeRestoredAutonomy({
      ...options, operatorOverrides: [initial.unresolvedDeltas[0].deltaId],
    }), /reconciliation has not completed/u);

    const restoredForge = openForgeStore(paths.forgeStorePath, { adapterRegistry });
    let replayedPr;
    try {
      const { pr: refreshed } = await restoredForge.getPr(normalizePrId(repo, 2).prId, { refresh: true });
      ({ pr: replayedPr } = await restoredForge.openPr(checkpointArgs));
      assert.equal(replayedPr.number, 2);
      assert.deepEqual(replayedPr, refreshed, 'Replay preserves the refreshed PR rather than replacing it with archived state');
      assert.equal(openCalls, 2, 'Replay uses the archived result without contacting the forge');
    } finally { restoredForge.close(); }
    assert.equal(accepted, 2, 'Replay must not resend the accepted create');
    const replayed = await reconcileRestoredGateway(options);
    assert.equal(replayed.recoveryState.forgeReconciliationCompleted, false);
    assert.deepEqual(replayed.recoveryState.externalRefs.find(ref => ref.kind === 'pr'), {
      itemId: replayedPr.prId, kind: 'pr', repo, prNumber: 2, expectedHeadSha: archivedHead,
      expectedState: 'open', status: 'pending-reconciliation',
      archivedCreateBaseline: { headSha: archivedHead, state: 'open' },
    });
    assert.deepEqual(replayed.unresolvedDeltas.map(delta => delta.kind), ['forge-pr-create-unconfirmed']);
    const operatorOverrides = [replayed.unresolvedDeltas[0].deltaId];
    await assert.rejects(resumeRestoredAutonomy({ ...options, operatorOverrides }), /reconciliation has not completed/u);
    const probeLive = live => reconcileRestoredGateway({
      ...options,
      probeForgeState: async identity => {
        assert.deepEqual(identity, { repo, prNumber: 2 });
        return live;
      },
    });
    const divergedHead = await probeLive({ state: 'open', headSha: 'new-snapshot-head' });
    assert.ok(divergedHead.unresolvedDeltas.some(delta => delta.kind === 'forge-head-diverged'));
    const closed = await probeLive({ state: replayedPr.state, headSha: replayedPr.headSha });
    assert.ok(closed.unresolvedDeltas.some(delta => delta.kind === 'forge-state-diverged'));
    await assert.rejects(resumeRestoredAutonomy({ ...options, operatorOverrides }), /unresolved post-backup delta/u);

    const pendingForge = openForgeStore(paths.forgeStorePath, { adapterRegistry });
    let recoveredPr;
    try {
      ({ pr: recoveredPr } = await pendingForge.openPr(args));
      assert.equal(recoveredPr.number, 1, 'Same-key replay finds the PR created before the backup');
      assert.equal(recoveredPr.headSha, 'head-found-after-backup');
      assert.equal(accepted, 2, 'Replay must not resend the unconfirmed create');
    } finally { pendingForge.close(); }
    const probes = [];
    const verified = await reconcileRestoredGateway({
      ...options,
      probeForgeState: async ({ prNumber }) => {
        probes.push(prNumber);
        return prNumber === 1 ? { state: recoveredPr.state, headSha: recoveredPr.headSha } : { state: 'open', headSha: archivedHead };
      },
    });
    assert.deepEqual(verified.unresolvedDeltas.map(delta => delta.kind), ['forge-pr-create-unconfirmed']);
    assert.deepEqual(probes, [2], 'A replay result without an archived baseline is not eligible for automatic reconciliation');
    const unconfirmed = verified.recoveryState.externalRefs.find(ref => ref.kind === 'pr-create');
    assert.equal(unconfirmed.status, 'pending-reconciliation');
    assert.equal(unconfirmed.archivedCreateBaseline, undefined);
    await assert.rejects(resumeRestoredAutonomy(options), /reconciliation has not completed/u);
    const resumed = await resumeRestoredAutonomy({ ...options, operatorOverrides });
    assert.equal(resumed.resumed, true);
    assert.equal(resumed.recoveryState.forgeReconciliationCompleted, true);
    assert.deepEqual(resumed.recoveryState.externalRefs.map(ref => ref.status).sort(), ['operator-overridden', 'reconciled-clean']);
  });

  test('[os-boundary] a Forge-only backup rejects a Forge write during snapshot capture', async t => {
    const dir = makeTmp('backup-forge-drift-');
    const forgeStorePath = join(dir, 'forges.sqlite');
    const forge = openForgeStore(forgeStorePath);
    t.after(() => forge.close());
    const fs = createRequire(import.meta.url)('node:fs');
    const read = fs.readFileSync;
    let changed = false;
    const snapshotRead = t.mock.method(fs, 'readFileSync', (path, ...args) => {
      const data = read(path, ...args);
      if (typeof path === 'string' && path.includes('apbk-forge-') && path.endsWith('snapshot.sqlite') && !changed) {
        changed = true;
        forge.upsertProject({ projectId: 'concurrent' });
      }
      return data;
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(createWholeSystemBackup({ backupKey: randomBytes(32), forgeStorePath }),
        /Forge SQLite changed during snapshot/u);
      assert.equal(changed, true);
    } finally {
      snapshotRead.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] whole-system restore preserves authority holds and does not replay in-flight writes', async () => {
    const dir = makeTmp('restore-authority-');
    const statePath = join(dir, 'state.json');
    createGatewayStateStore({ statePath }).close();
    const paths = gatewayAuthorityStorePaths({ statePath });
    const fence = openResourceFence(paths.resourceFencePath, { localMachineId: 'host' });
    const broker = openWriteBroker(paths.writeBrokerPath);
    const resource = { kind: 'worktree', machineId: 'host', resolvedPath: '/srv/example/worktree' };
    const grantRequest = { actor: 'worker', repo: 'example/repo', allowedOperations: ['pr.comment'] };
    const write = {
      actor: 'worker', target: { repo: 'example/repo' }, operation: 'pr.comment', payload: { body: 'A test comment' },
    };
    const { promise: started, resolve: markStarted } = Promise.withResolvers();
    const { promise: finish, resolve: finishWrite } = Promise.withResolvers();
    const backupKey = randomBytes(32);
    const outputPath = join(dir, 'authority.apbk');
    let custody;
    let pending;
    let committed;
    try {
      fence.advanceIncarnation(7);
      broker.advanceIncarnation(7);
      ({ custody } = fence.acquireWriteCustody({ resource, ownerId: 'worker', processGroupId: 'worker-boundary' }));
      const { grantId } = broker.issueGrant(grantRequest);
      ({ intent: committed } = await broker.submitExternalWrite({
        ...write, grantId, idempotencyKey: 'committed-write', executeFn: async () => ({ ok: true }),
      }));
      pending = broker.submitExternalWrite({
        ...write, grantId, idempotencyKey: 'pending-write',
        executeFn: async () => { markStarted(); return finish; },
      });
      await Promise.race([started, pending]);
      const backup = await createWholeSystemBackup({ backupKey, tier1: { statePath }, outputPath });
      assert.equal(backup.manifest.authorityIncarnation, 7);
      assert.equal(backup.manifest.authorityStores.resourceFence.incarnation, 7);
      assert.equal(backup.manifest.authorityStores.writeBroker.incarnation, 7);
    } finally {
      finishWrite({ ok: true });
      try { await pending; } finally { broker.close(); fence.close(); }
    }

    const restored = await restoreWholeSystemBackup({ backupKey, archivePath: outputPath, targetDir: join(dir, 'fresh') });
    const { recoveryStatePath, tier1Path } = restored.paths;
    assert.equal(realpathSync.native(findAuthorityRecoveryState(tier1Path)), realpathSync.native(recoveryStatePath));
    assert.equal(findAuthorityRecoveryState(join(dir, 'fresh', 'other.json')), null);
    const restoredPaths = gatewayAuthorityStorePaths({ statePath: tier1Path, recoveryStatePath });
    assert.equal(restoredPaths.resourceFencePath, restored.paths.resourceFencePath);
    assert.equal(restoredPaths.writeBrokerPath, restored.paths.writeBrokerPath);
    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'operator' }),
      statePath: tier1Path, recoveryStatePath, requireAuthorityActivation: true, ...restoredPaths,
    });
    try {
      assert.equal(restoredAuthorityAdmission(recoveryStatePath).ready, false);
      assert.equal(hub.writeBroker, null);
      await reconcileRestoredGateway({
        recoveryStatePath, verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      });
      const admission = restoredAuthorityAdmission(recoveryStatePath);
      assert.equal(admission.ready, true);
      assert.equal(hub.activateAuthority({ incarnationFloor: admission.floor }), restored.recoveryState.freshAuthorityIncarnation);
      const hold = hub.resourceFence.getCustody(custody.resourceKey);
      assert.equal(hold.state, 'fenced-prior-incarnation');
      assert.equal(hold.containmentToken, custody.containmentToken);
      const { grantId } = hub.writeBroker.issueGrant(grantRequest);
      const retry = idempotencyKey => hub.writeBroker.submitExternalWrite({
        ...write, grantId, idempotencyKey, executeFn: () => assert.fail('Restored writes must not execute again'),
      });
      assert.equal(hub.writeBroker.listIntents().find(i => i.idempotencyKey === 'pending-write').status, 'outcome-unknown');
      await assert.rejects(retry('pending-write'), /refusing blind retry/iu);
      const replay = await retry('committed-write');
      assert.equal(replay.intent.status, 'committed');
      assert.equal(replay.intent.intentId, committed.intentId);
    } finally { await hub.close(); }
  });

  test('whole-system backup refuses to omit authority history when recovery state is unreadable', async () => {
    const dir = makeTmp('backup-authority-recovery-');
    const statePath = join(dir, 'state.json');
    const outputPath = join(dir, 'backup.apbk');
    createGatewayStateStore({ statePath }).close();
    mkdirSync(join(dir, 'recovery-state.json'));
    await assert.rejects(createWholeSystemBackup({
      backupKey: randomBytes(32), tier1: { statePath }, outputPath,
    }), /Cannot determine authority databases: recovery state is unavailable/u);
    assert.equal(existsSync(outputPath), false);
  });

  test('[os-boundary] authority-only overwrite excludes incumbents and fences startups through publication', async (t) => {
    const dir = makeTmp('restore-authority-overwrite-');
    const statePath = join(dir, 'state.json');
    const paths = gatewayAuthorityStorePaths({ statePath });
    const backupKey = randomBytes(32);
    const fence = openResourceFence(paths.resourceFencePath);
    const broker = openWriteBroker(paths.writeBrokerPath);
    let archiveBuffer;
    const restore = options => restoreWholeSystemBackup({ backupKey, archiveBuffer, targetDir: dir, allowOverwrite: true, ...options });
    try {
      ({ envelope: archiveBuffer } = await createWholeSystemBackup({ backupKey, ...paths }));
      await assert.rejects(restore(), /incumbent Gateway authority handles are open/u);
      fence.advanceIncarnation(7);
      broker.advanceIncarnation(12);
    } finally {
      fence.close();
      broker.close();
    }

    // An open handle from before the restore protocol uses WAL but not the companion guard.
    const legacy = new DatabaseSync(paths.resourceFencePath);
    try {
      legacy.exec('PRAGMA journal_mode = WAL');
      await assert.rejects(restore(), /cannot overwrite open authority database/iu);
    } finally { legacy.close(); }

    const assertStartupExcluded = () => {
      assert.throws(() => openResourceFence(paths.resourceFencePath), /unavailable during restore/u);
      assert.throws(() => openWriteBroker(paths.writeBrokerPath), /unavailable during restore/u);
    };
    let triedDuringPublish = false;
    const fsPromises = createRequire(import.meta.url)('node:fs/promises');
    const originalRename = fsPromises.rename;
    const spy = t.mock.method(fsPromises, 'rename', (...args) => {
      if (args[0].endsWith('.sqlite') && args[1].includes('.restore-prev-')) {
        assertStartupExcluded();
        triedDuringPublish = true;
      }
      return originalRename(...args);
    });
    syncBuiltinESMExports();
    let restored;
    try {
      restored = await restore({
        allocateAuthorityIncarnation({ authorityFloor, minAllowed }) {
          assert.equal(authorityFloor, 12);
          assertStartupExcluded();
          for (const path of Object.values(paths)) {
            const incumbent = new DatabaseSync(path);
            try { assert.throws(() => incumbent.exec('BEGIN IMMEDIATE'), /database is locked/u); }
            finally { incumbent.close(); }
          }
          return minAllowed;
        },
      });
    } finally {
      spy.mock.restore();
      syncBuiltinESMExports();
    }
    assert.equal(triedDuringPublish, true);
    assert.throws(() => fence.advanceIncarnation(13), /closed|not open/iu);
    assert.throws(() => broker.advanceIncarnation(13), /closed|not open/iu);
    const restoredPaths = gatewayAuthorityStorePaths({ statePath, recoveryStatePath: restored.paths.recoveryStatePath });
    assert.equal(restoredPaths, null, 'An authority-only archive does not identify a Tier 1 state');
    for (const key of Object.keys(paths)) {
      assert.equal(realpathSync.native(restored.paths[key]), realpathSync.native(paths[key]));
    }
    assert.ok(restored.recoveryState.freshAuthorityIncarnation > 12);
    openResourceFence(restored.paths.resourceFencePath).close();
    openWriteBroker(restored.paths.writeBrokerPath).close();
  });

  test('[os-boundary] Gateway and encrypted backups restore Agenda alongside compute leases and custody', async () => {
    const dir = makeTmp('compute-backup-');
    makeSnapshotStagingPrivate(dir);
    const statePath = join(dir, 'state.json');
    const state = createGatewayStateStore({ statePath });
    const sourcePath = `${statePath}.compute-pools.sqlite`;
    const pools = openComputePoolStore(sourcePath);
    const agenda = openAgendaScheduler(`${statePath}.agenda.sqlite`);
    try {
      agenda.admitAgendaItem({ itemId: 'preserved-item', threadId: 'source' });
    } finally {
      agenda.close();
    }
    const backupKey = randomBytes(32);
    let backup;
    let pending;
    let active;
    let custody;
    try {
      pools.upsertProfile({ profileId: 'cloud', tier: 'C', estimatedCostUsd: 7, quota: { budgetLimitUsd: 7 } });
      ({ intent: pending } = await pools.provisionCompute({
        profileId: 'cloud', idempotencyKey: 'cloud-create',
        driver: { create: async () => ({ status: 'pending-create' }) },
      }));
      pools.registerInstance({ instanceId: 'leased', workspacePath: '/workspaces/leased' });
      ({ lease: active } = await pools.acquireExclusiveLease({ instanceId: 'leased', ownerId: 'owner' }));
      pools.registerInstance({ instanceId: 'relocated', workspacePath: '/workspaces/relocated' });
      const { lease } = await pools.acquireExclusiveLease({ instanceId: 'relocated', ownerId: 'owner' });
      ({ custodyId: custody } = await pools.releaseLease({ leaseId: lease.leaseId, dirtyState: 'dirty' }));
      await pools.settleSubVenueCustody(custody, {
        verifyCustody: async () => ({ relocated: true, relocationRef: 'retained-worktree-01' }),
      });
      backup = state.createBackup('compute');
    } finally {
      state.close();
    }
    const archivePath = join(dir, 'compute.apbk');
    try {
      assert.ok(existsSync(`${sourcePath}-wal`), 'Both snapshots must include committed WAL data');
      const archive = await createWholeSystemBackup({ backupKey, tier1: { statePath }, outputPath: archivePath });
      assert.ok(archive.manifest.compute.sizeBytes > 0);
      pools.upsertProfile({ profileId: 'cloud', quota: { budgetLimitUsd: 70 } });
    } finally {
      pools.close();
    }
    assert.equal(backup.computeBackupPath, `${backup.backupPath}.compute-pools.sqlite`);
    if (process.platform === 'win32') {
      const sysRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
      const script = `
        $ErrorActionPreference = 'Stop'
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = [IO.File]::GetAccessControl($env:COMPUTE_SNAPSHOT_TEST_PATH)
        $permissions = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if (!$permissions.Count) { throw 'Expected an owner access rule' }
        foreach ($entry in $permissions) {
          if ($entry.IdentityReference -ne $user) {
            throw 'Snapshot has an access rule for another principal'
          }
        }
      `;
      const acl = spawnSync(join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
        ['-NoProfile', '-NonInteractive', '-Command', script], {
          env: { ...process.env, COMPUTE_SNAPSHOT_TEST_PATH: backup.computeBackupPath }, encoding: 'utf8', windowsHide: true,
        });
      assert.equal(acl.status, 0, acl.stderr || acl.error?.message);
    } else {
      assert.equal(statSync(backup.computeBackupPath).mode & 0o777, 0o600);
    }
    const incumbent = join(dir, 'existing.sqlite');
    writeFileSync(incumbent, 'Keep this file');
    assert.throws(() => snapshotComputeDatabase(backup.computeBackupPath, incumbent), { code: 'EEXIST' });
    assert.equal(readFileSync(incumbent, 'utf8'), 'Keep this file');
    assert.equal(readdirSync(dir).some(name => name.startsWith('.compute-')), false);
    const incomplete = join(dir, 'incomplete.json');
    writeFileSync(incomplete, readFileSync(backup.backupPath));
    assert.throws(() => restoreGatewayStateBackup({ backupPath: incomplete, statePath: join(dir, 'incomplete-restore.json') }),
      { code: 'incomplete-backup' });
    const local = restoreGatewayStateBackup({ backupPath: backup.backupPath, statePath: join(dir, 'restored.json') });
    const whole = await restoreWholeSystemBackup({ backupKey, archivePath, targetDir: join(dir, 'restored') });
    assert.equal(whole.paths.computePoolStorePath, `${whole.paths.tier1Path}.compute-pools.sqlite`);
    for (const path of [local.agendaStorePath, whole.paths.agendaStorePath]) {
      const restored = openAgendaScheduler(path);
      try {
        assert.equal(restored.getItem('preserved-item').status, 'queued');
      } finally {
        restored.close();
      }
    }
    for (const path of [local.computePoolStorePath, whole.paths.computePoolStorePath]) {
      const restored = openComputePoolStore(path);
      try {
        assert.equal(restored.getProfile('cloud').quota.budgetLimitUsd, 7);
        assert.deepEqual(restored.listIntents()[0], pending);
        assert.equal(restored.verifyLeaseHandle(active).valid, true);
        assert.equal(restored.getCustody(custody).relocationRef, 'retained-worktree-01');
        const blocked = await restored.provisionCompute({
          profileId: 'cloud', idempotencyKey: 'new-key',
          driver: { create: () => assert.fail('Restored budget must prevent a new create') },
        });
        assert.equal(blocked.reason, 'budget-exhausted');
      } finally {
        restored.close();
      }
    }
  });

  test('[os-boundary] whole-system restore preserves custom Agenda reservations, locks and dispatch receipts under the recovery pause', async () => {
    const dir = makeTmp('restore-agenda-');
    const statePath = join(dir, 'state.json');
    const agendaStorePath = join(dir, 'custom.sqlite');
    const backupKey = randomBytes(32);
    const outputPath = join(dir, 'agenda.apbk');
    const store = createGatewayStateStore({ statePath });
    const agenda = openAgendaScheduler(agendaStorePath);
    const originalDispatch = { availableWorkers: [{ workerId: 'first' }], idempotencyKey: 'first-dispatch' };
    const nextDispatch = { availableWorkers: [{ workerId: 'second' }], idempotencyKey: 'next-dispatch' };
    let running;
    let backup;
    try {
      store.upsertHost({ hostId: 'host', machineId: 'host' });
      store.upsertSession({ sessionId: 'first', machineId: 'host', metadata: { hostId: 'host' } });
      agenda.admitAgendaItem({ itemId: 'running', threadId: 'source', requiredVenueLocks: ['shared'] });
      running = agenda.dispatchNext({
        ...originalDispatch,
        bindWorker: (workerId, assignmentId) => store.updateSessionStatus(workerId, { status: 'active', agendaAssignmentId: assignmentId }),
      }).dispatched;
      agenda.admitAgendaItem({ itemId: 'queued', threadId: 'dependent', requiredVenueLocks: ['shared'] });
      store.close();
      await assert.rejects(createWholeSystemBackup({ backupKey, tier1: { statePath } }), /require a matching Agenda SQLite snapshot/u);
      await assert.rejects(createWholeSystemBackup({
        backupKey, tier1: { statePath }, agendaStorePath, outputPath: agendaStorePath,
      }), /overlaps a configured source/u);
      backup = await createWholeSystemBackup({ backupKey, tier1: { statePath }, agendaStorePath, outputPath });
    } finally {
      agenda.close();
      store.close();
    }
    assert.ok(backup.manifest.agenda.sizeBytes > 0);
    const restored = await restoreWholeSystemBackup({ backupKey, archivePath: outputPath, targetDir: join(dir, 'restored') });
    const { tier1Path, recoveryStatePath } = restored.paths;
    assert.equal(restored.paths.agendaStorePath, `${tier1Path}.agenda.sqlite`);
    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'operator' }),
      statePath: tier1Path, recoveryStatePath,
    });
    try {
      const live = hub.agendaScheduler;
      assert.equal(live.getItem('running').activeReservationId, running.reservationId);
      assert.equal(hub.stateStore.getSession('first').agendaAssignmentId, running.item.assignmentId);
      assert.equal(live.getAccountedSpendUsd('fleet', 'global'), 1);
      assert.throws(() => live.dispatchNext(originalDispatch), { code: 'recovery-paused' });
      const actor = { principal: 'operator', roles: ['admin'] };
      const control = createControlPlane({ stateStore: hub.stateStore, getAgendaScheduler: () => live });
      assert.equal((await control.dispatch({ op: 'agenda.list', params: {} }, actor)).result.length, 2);
      assert.equal((await control.dispatch({ op: 'agenda.dispatchNext', params: {} }, actor)).code, 'recovery-paused');
      assert.equal((await control.dispatch({ op: 'agenda.preempt', params: { itemId: 'queued' } }, actor)).code, 'recovery-paused');
      assert.equal((await control.dispatch({
        op: 'sessions.resume', params: { sessionId: 'first', agendaAction: true },
      }, actor)).code, 'recovery-paused');
      assert.throws(() => live.dispatchNext(nextDispatch), { code: 'recovery-paused' });
      assert.equal(live.getItem('queued').status, 'queued');
      assert.equal(live.getAccountedSpendUsd('fleet', 'global'), 1);
      await reconcileRestoredGateway({
        recoveryStatePath, verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      });
      assert.throws(() => live.dispatchNext(nextDispatch), { code: 'recovery-paused' });
      await resumeRestoredAutonomy({ recoveryStatePath, applyLiveResume: ctx => hub.stateStore.applyRecoveryResume(ctx) });
      assert.equal(live.dispatchNext(originalDispatch).dispatched.item.assignmentId, running.item.assignmentId);
      const result = live.dispatchNext(nextDispatch);
      assert.equal(result.dispatched, null);
      assert.equal(result.skipped[0].reason, 'venue-lock-held');
    } finally { await hub.close(); }
  });

  test('[os-boundary] overwrite restore rejects an archive that omits the incumbent Agenda store', async () => {
    const dir = makeTmp('restore-omit-agenda-');
    const backupKey = randomBytes(32);
    const { envelope: archiveBuffer } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: { schemaVersion: 1 } } });
    const targetDir = join(dir, 'target');
    const { paths } = await restoreWholeSystemBackup({ backupKey, archiveBuffer, targetDir });
    const agendaPath = `${paths.tier1Path}.agenda.sqlite`;
    const live = openAgendaScheduler(agendaPath);
    live.admitAgendaItem({ itemId: 'keep', threadId: 'keep' });
    live.close();
    await assert.rejects(restoreWholeSystemBackup({
      backupKey, archiveBuffer, targetDir, allowOverwrite: true,
    }), /archive omits existing managed tier\(s\) \(Agenda SQLite\)/u);
    const incumbent = openAgendaScheduler(agendaPath);
    try { assert.equal(incumbent.getItem('keep').status, 'queued'); } finally { incumbent.close(); }
    const backup = await createWholeSystemBackup({ backupKey, tier1: { statePath: paths.tier1Path } });
    assert.ok(backup.manifest.agenda.sizeBytes > 0);
  });

  test('[os-boundary] backup refuses an Agenda snapshot from a different assignment ledger', async () => {
    const dir = makeTmp('backup-agenda-mismatch-');
    const agendaStorePath = join(dir, 'unrelated.sqlite');
    openAgendaScheduler(agendaStorePath).close();
    await assert.rejects(createWholeSystemBackup({
      backupKey: randomBytes(32), agendaStorePath,
      tier1: { snapshot: { schemaVersion: 1, sessions: { worker: { sessionId: 'worker', agendaAssignmentId: 'assignment' } } } },
    }), /snapshot does not match the assigned sessions in Tier 1/u);
  });

  describe('Forum and CAS backup coordination', () => {
    let forumStorePath;
    let forum;
    let artifactStoreDir;
    before(() => {
      const dir = makeTmp('backup-forum-drift-');
      forumStorePath = join(dir, 'forum.sqlite');
      forum = openForumStore(forumStorePath);
      artifactStoreDir = join(dir, 'artifacts');
      openArtifactStore(artifactStoreDir).close();
    });
    after(() => forum?.close());
    test('[os-boundary] backup rejects Forum drift between the Forum snapshot and CAS cut', async (t) => {
      const fs = createRequire(import.meta.url)('node:fs');
      const read = fs.readFileSync;
      let changed = false;
      const snapshotRead = t.mock.method(fs, 'readFileSync', (path, ...args) => {
        const data = read(path, ...args);
        if (typeof path === 'string' && path.includes('apbk-forum-') && path.endsWith('snapshot.sqlite') && !changed) {
          changed = true;
          forum.createThread({ title: 'A decision added during capture' });
        }
        return data;
      });
      syncBuiltinESMExports();
      try {
        await assert.rejects(createWholeSystemBackup({
          backupKey: randomBytes(32), artifactStoreDir, forumStorePath,
        }), /Forum SQLite changed during snapshot/iu);
        assert.equal(changed, true);
      } finally {
        snapshotRead.mock.restore();
        syncBuiltinESMExports();
      }
    });
  });

  test('[os-boundary] packages Tier 3 Working Wiki git bundle and restores exact commit into a fresh local-only bare repository', async () => {
    const dir = makeTmp('backup-wiki-');
    const keyHex = randomBytes(32).toString('hex');
    const wikiDir = join(dir, 'wiki-src.git');
    const wiki = openWorkingWiki(wikiDir, { branch: 'refs/heads/briefs' });
    const c1 = wiki.putPage('topics/recovery.md', '# Recovery Runbook\n\nVerified fresh-host restore.\n', {
      message: 'Add recovery dossier',
    });
    const archiveOut = join(dir, 'wiki-only.apbk');
    const bk = await createWholeSystemBackup({
      wikiRepoDir: wikiDir,
      backupKey: keyHex,
      outputPath: archiveOut,
      authorityIncarnation: 3,
    });
    assert.equal(bk.manifest.tier3.headOid, c1.commitOid);

    const freshDir = join(dir, 'fresh-wiki-host');
    const restored = await restoreWholeSystemBackup({
      archivePath: archiveOut,
      targetDir: freshDir,
      backupKey: keyHex,
    });
    const restoredWiki = openWorkingWiki(restored.paths.wikiRepoDir);
    assert.equal(restoredWiki.headOid(), c1.commitOid);
    assert.match(restoredWiki.getPage('topics/recovery.md').content, /Recovery Runbook/u);
  });

  test('[os-boundary] rejects a Wiki head change before Session Logging capture finishes', async () => {
    const dir = makeTmp('backup-wiki-drift-');
    const wikiRepoDir = join(dir, 'wiki.git');
    const sessionLogDbPath = join(dir, 'catalog.sqlite');
    const wiki = openWorkingWiki(wikiRepoDir);
    wiki.putPage('recovery.md', '# Original\n', { message: 'Add original page' });
    createSampleSessionLogDb(sessionLogDbPath, { nowMs: Date.now() });
    const outputPath = join(dir, 'drift.apbk');
    await assert.rejects(createWholeSystemBackup({
      wikiRepoDir, sessionLogDbPath, outputPath, backupKey: randomBytes(32),
      async withConsistentCut(cut) {
        const captured = cut();
        // The cut captures the Wiki synchronously before awaiting the SQLite snapshot.
        wiki.putPage('recovery.md', '# Updated\n', { message: 'Update the page during the cut' });
        await captured;
      },
    }), /Working Wiki HEAD changed/iu);
    assert.equal(existsSync(outputPath), false);
  });

  test('[os-boundary] Gantry rejects invalid archive retention limits before creating or changing a sink', async (t) => {
    const dir = makeTmp('backup-invalid-limit-');
    const keyPath = join(dir, 'backup.key');
    const statePath = join(dir, 'gateway-state.json');
    const sink = join(dir, 'sink');
    const backupKey = randomBytes(32).toString('hex');
    writeFileSync(keyPath, backupKey);
    writeFileSync(statePath, '{"schemaVersion":1}');
    mkdirSync(sink);
    const archive = join(sink, 'existing.apbk');
    writeFileSync(archive, encryptBackupEnvelope({}, { archiveId: 'existing', backupKey }).envelope);
    const before = readFileSync(archive);
    const args = ['gateway', 'backup', '--key-file', keyPath, '--state', statePath];
    for (const invalid of ['--max-archives', '--max-archives=', '--max-archives=0', '--max-archives=-2', '--max-archives=0.5', '--max-archives=9007199254740992']) {
      await assert.rejects(runGantry([...args, invalid, '--sink', sink]), /--max-archives requires a positive whole number/iu);
    }
    assert.deepEqual(readdirSync(sink), ['existing.apbk']);
    assert.deepEqual(readFileSync(archive), before);
    const report = t.mock.method(console, 'log', () => {});
    await runGantry([...args, '--max-archives=2', '--sink', sink]);
    assert.equal(JSON.parse(report.mock.calls[0].arguments[0]).ok, true);
    assert.equal(readdirSync(sink).length, 2);
  });

  test('[os-boundary] malformed deletion inventory cannot activate the restored Session Logging catalog', async () => {
    const dir = makeTmp('restore-deletion-inventory-');
    const sessionLogDbPath = join(dir, 'catalog.sqlite');
    const nowMs = Date.parse('2026-01-20T00:00:00Z');
    const backupKey = randomBytes(32);
    createSampleSessionLogDb(sessionLogDbPath, { nowMs });
    const { envelope } = await createWholeSystemBackup({ sessionLogDbPath, nowMs, backupKey });
    const targetDir = join(dir, 'restore');
    const options = { archiveBuffer: envelope, targetDir, backupKey, nowMs };
    const evidence = { authoritative: true, complete: true, verifiedAt: new Date(nowMs).toISOString(), extraTombstones: [], watermarks: [] };
    for (const [invalid, message] of [
      ...['0.5', 0, -1, NaN, Infinity, null].map(retentionDays => [{ retentionDays }, /invalid Session Logging retentionDays/iu]),
      [{ extraTombstones: [{ session_id: 'sess-live' }] }, /tombstone.*sessionId/iu],
      [{ extraTombstones: [null] }, /tombstone/iu],
      [{ watermarks: [{ scopeKey: 'default', expiredBeforeTs: 'not-a-date' }] }, /watermark.*expiredBeforeTs/iu],
      [{ watermarks: [{ scopeKey: 'default' }] }, /watermark.*no cutoff/iu],
      [{ watermarks: undefined }, /watermarks must be an array/iu],
    ]) {
      await assert.rejects(restoreWholeSystemBackup({ ...options, currentRetentionEvidence: { ...evidence, ...invalid } }), message);
      assert.equal(existsSync(join(targetDir, 'session-logging.sqlite')), false);
    }
    const future = await restoreWholeSystemBackup({
      ...options, targetDir: join(dir, 'future-evidence'),
      currentRetentionEvidence: { ...evidence, verifiedAt: new Date(nowMs + 60_001).toISOString() },
    });
    assert.equal(future.recoveryState.sessionLogPolicyResult.reason, 'current-retention-evidence-unverified');
    assert.equal(future.paths.sessionLogDbPath, null);
    const restored = await restoreWholeSystemBackup({
      ...options,
      currentRetentionEvidence: {
        ...evidence, extraTombstones: [{ sessionId: 'sess-live' }],
        watermarks: [{ scopeKey: 'default', expiredBeforeTs: '2026-01-19T00:00:00Z' }],
      },
    });
    const db = new DatabaseSync(restored.paths.sessionLogDbPath, { readOnly: true });
    try {
      assert.equal(db.prepare("SELECT COUNT(*) AS count FROM events WHERE session_id = 'sess-live'").get().count, 0);
      assert.equal(db.prepare("SELECT expired_before_ts FROM retention_watermarks WHERE scope_key = 'default'").get().expired_before_ts, '2026-01-19T00:00:00.000Z');
    } finally { db.close(); }
  });

  describe('Session Logging overwrite', () => {
    let dir;
    let envelope;
    const backupKey = randomBytes(32);
    const nowMs = Date.parse('2026-01-20T00:00:00Z');
    before(async () => {
      dir = makeTmp('restore-session-journal-');
      const sessionLogDbPath = join(dir, 'source.sqlite');
      createSampleSessionLogDb(sessionLogDbPath, { nowMs });
      ({ envelope } = await createWholeSystemBackup({ backupKey, nowMs, sessionLogDbPath }));
    });
    for (const verified of [true, false]) {
      test(`[os-boundary] retires the rollback journal before ${verified ? 'activation' : 'quarantine'}`, async () => {
        const targetDir = join(dir, verified ? 'activate' : 'quarantine');
        mkdirSync(targetDir);
        const target = join(targetDir, 'session-logging.sqlite');
        const journal = `${target}-journal`;
        writeFileSync(target, 'incumbent catalog');
        writeFileSync(journal, 'incumbent journal');
        const restored = await restoreWholeSystemBackup({
          archiveBuffer: envelope, backupKey, targetDir, nowMs, allowOverwrite: true,
          currentRetentionEvidence: verified ? {
            authoritative: true, complete: true, verifiedAt: new Date(nowMs).toISOString(), extraTombstones: [], watermarks: [],
          } : null,
        });
        assert.equal(existsSync(journal), false);
        assert.equal(restored.recoveryState.sessionLogQuarantined, !verified);
        assert.equal(existsSync(target), verified);
      });
    }
  });

  test('[os-boundary] reconcile-recovery reads BOM-prefixed probes and rejects missing disk evidence', async (t) => {
    const dir = makeTmp('reconcile-bom-probes-');
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: {
      schemaVersion: 1,
      tasks: { task: { taskId: 'task', status: 'queued', repo: 'example/app', prNumber: 1, expectedHeadSha: 'aaa111' } },
      assets: { missing: { assetId: 'missing', status: 'missing', machineId: 'worker-a', path: '/workspace/missing' } },
    } } });
    const { paths } = await restoreWholeSystemBackup({ archiveBuffer: envelope, backupKey, targetDir: join(dir, 'restored') });
    const before = readFileSync(paths.recoveryStatePath, 'utf8');
    for (const value of [null, undefined, {}]) {
      await assert.rejects(reconcileRestoredGateway({
        recoveryStatePath: paths.recoveryStatePath, probeHostDisk: async () => value,
      }), /live disk probe must return an array/iu);
      assert.equal(readFileSync(paths.recoveryStatePath, 'utf8'), before);
    }
    const forgePath = join(dir, 'forge.json');
    const diskPath = join(dir, 'disk.json');
    writeFileSync(forgePath, '\uFEFF[{"repo":"example/app","prNumber":1,"state":"open","headSha":"aaa111"}]');
    writeFileSync(diskPath, '\uFEFFnull');
    const args = ['gateway', 'reconcile-recovery', paths.recoveryStatePath, '--prior-gateway-stopped', '--grants-revoked',
      '--forge-probe-file', forgePath, '--disk-probe-file', diskPath];
    await assert.rejects(runGantry(args), /live disk probe must return an array/iu);
    assert.equal(readFileSync(paths.recoveryStatePath, 'utf8'), before);
    writeFileSync(diskPath, '\uFEFF[]');
    const output = t.mock.method(console, 'log', () => {});
    await runGantry(args);
    const report = JSON.parse(output.mock.calls[0].arguments[0]);
    assert.equal(report.reconciled, true);
    const state = JSON.parse(readFileSync(paths.recoveryStatePath, 'utf8'));
    assert.equal(state.diskReconciliationCompleted, true);
    assert.equal(state.externalRefs[0].status, 'reconciled-clean');
  });

  test('[os-boundary] gantry gateway backup & gantry gateway restore CLI + PostgreSQL Tier 1 custom dump hook', async () => {
    const dir = makeTmp('backup-cli-');
    const keyFile = join(dir, 'vault-backup.key');
    writeFileSync(keyFile, randomBytes(32).toString('hex'), { mode: 0o600 });
    const stateFile = join(dir, 'gateway-state.json');
    writeFileSync(stateFile, JSON.stringify({ schemaVersion: 1, revision: 5, authorityIncarnation: 2 }));
    const archiveFile = join(dir, 'cli-out.apbk');
    const restoreDir = join(dir, 'cli-restored');

    // CLI round-trip: `gantry gateway backup` -> `gantry gateway inspect-backup` -> `gantry gateway restore`
    const gantryCli = join(process.cwd(), 'modules', 'gantry', 'cli.mjs');
    const bkRun = spawnSync(process.execPath, [
      gantryCli, 'gateway', 'backup',
      '--state', stateFile,
      '--key-file', keyFile,
      '--out', archiveFile,
      '--incarnation', '2',
    ], { encoding: 'utf8', windowsHide: true });
    assert.equal(bkRun.status, 0, bkRun.stderr);
    const bkOut = JSON.parse(bkRun.stdout);
    assert.equal(bkOut.ok, true);
    assert.equal(existsSync(archiveFile), true);

    const inspRun = spawnSync(process.execPath, [gantryCli, 'gateway', 'inspect-backup', archiveFile], { encoding: 'utf8', windowsHide: true });
    assert.equal(inspRun.status, 0, inspRun.stderr);
    assert.equal(JSON.parse(inspRun.stdout).header.cipher, 'aes-256-gcm');

    const resRun = spawnSync(process.execPath, [
      gantryCli, 'gateway', 'restore', archiveFile,
      '--target-dir', restoreDir,
      '--key-file', keyFile,
      '--offline',
    ], { encoding: 'utf8', windowsHide: true });
    assert.equal(resRun.status, 0, resRun.stderr);
    const resOut = JSON.parse(resRun.stdout);
    assert.equal(resOut.ok, true);
    assert.equal(resOut.recoveryState.filesRestored, true);
    assert.equal(resOut.recoveryState.gatewayStarted, false);
    assert.ok(resOut.recoveryState.freshAuthorityIncarnation >= 1002);

    // Full CLI recovery completion: `reconcile-recovery` -> `resume-recovery`!
    const recCliRun = spawnSync(process.execPath, [
      gantryCli, 'gateway', 'reconcile-recovery', resOut.paths.recoveryStatePath,
      '--prior-gateway-stopped',
      '--grants-revoked',
    ], { encoding: 'utf8', windowsHide: true });
    assert.equal(recCliRun.status, 0, recCliRun.stderr);
    assert.equal(JSON.parse(recCliRun.stdout).priorIncarnationGrantsRevoked, true);

    const resumeCliRun = spawnSync(process.execPath, [
      gantryCli, 'gateway', 'resume-recovery', resOut.paths.recoveryStatePath,
    ], { encoding: 'utf8', windowsHide: true });
    assert.equal(resumeCliRun.status, 0, resumeCliRun.stderr);
    assert.equal(JSON.parse(resumeCliRun.stdout).resumed, true);

    // CLI rejects unsupported `--backend sqlite` and missing destination (`--out`/`--sink`).
    const sqliteCliRun = spawnSync(process.execPath, [
      gantryCli, 'gateway', 'backup', '--backend', 'sqlite', '--state', stateFile, '--key-file', keyFile, '--out', join(dir, 'bad.apbk'),
    ], { encoding: 'utf8', windowsHide: true });
    assert.notEqual(sqliteCliRun.status, 0);

    const noDestRun = spawnSync(process.execPath, [
      gantryCli, 'gateway', 'backup', '--state', stateFile, '--key-file', keyFile,
    ], { encoding: 'utf8', windowsHide: true });
    assert.notEqual(noDestRun.status, 0);

    // PostgreSQL custom-format dump & restore hook path: missing inventory MUST fail closed, explicit inventory succeeds!
    const pgDumpBytes = Buffer.from('PGDMP-synthetic-custom-format-dump-payload', 'utf8');
    const pgArchive = join(dir, 'pg-backup.apbk');
    await createWholeSystemBackup({
      tier1: { backendKind: 'postgres', schemaVersion: 1, revision: 9, pgDumpFn: async () => pgDumpBytes },
      backupKey: readFileSync(keyFile, 'utf8').trim(),
      outputPath: pgArchive,
      authorityIncarnation: 11,
    });
    await assert.rejects(() => restoreWholeSystemBackup({
      archivePath: pgArchive,
      targetDir: join(dir, 'pg-restored-missing-inv'),
      backupKey: readFileSync(keyFile, 'utf8').trim(),
      pgRestoreFn: async () => undefined,
    }), /explicit safe-start inventory/iu);

    let receivedPgRestore = null;
    const restoredPg = await restoreWholeSystemBackup({
      archivePath: pgArchive,
      targetDir: join(dir, 'pg-restored'),
      backupKey: readFileSync(keyFile, 'utf8').trim(),
      pgRestoreFn: async (buf, meta) => {
        receivedPgRestore = { buf, meta };
        return {
          pausedRoutines: [],
          pausedAutopilotItems: [],
          externalRefs: [],
          diskAssets: [],
          commit: async () => {},
          rollback: async () => {},
        };
      },
    });
    assert.ok(receivedPgRestore);
    assert.equal(receivedPgRestore.buf.equals(pgDumpBytes), true);
    assert.ok(receivedPgRestore.meta.freshAuthorityIncarnation >= 1011);
    const { recoveryStatePath } = restoredPg.paths;
    const floor = restoredPg.recoveryState.freshAuthorityIncarnation;
    assert.deepEqual(restoredAuthorityAdmission(recoveryStatePath, { postgresRecovery: true }), { ready: false, floor });
    await reconcileRestoredGateway({
      recoveryStatePath, verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
    });
    assert.deepEqual(restoredAuthorityAdmission(recoveryStatePath, { postgresRecovery: true }), { ready: true, floor });
    assert.deepEqual(restoredAuthorityAdmission(recoveryStatePath), { ready: false, floor });
    assert.equal(gatewayAuthorityStorePaths({ recoveryStatePath, statePath: stateFile }), null);
    assert.ok(gatewayAuthorityStorePaths({ recoveryStatePath, postgresRecovery: true }));
  });

  test('[os-boundary] review regressions: missing log dirs, incomplete retention evidence, SQLite schema_version > 1 protection, PG rollback, and crash-safe resume pause', async () => {
    const dir = makeTmp('apbk-regressions-');
    const key = randomBytes(32).toString('base64');

    // 1. Explicitly configured missing sessionLogBlobDir or sessionLogSpoolDir MUST fail backup!
    const slPath = join(dir, 'sl.sqlite');
    const slDb = new DatabaseSync(slPath);
    slDb.exec('CREATE TABLE events (session_id TEXT, ts INTEGER)');
    slDb.close();
    await assert.rejects(() => createWholeSystemBackup({
      sessionLogDbPath: slPath,
      sessionLogBlobDir: join(dir, 'does-not-exist-blobs'),
      backupKey: key,
      outputPath: join(dir, 'bad-blobs.apbk'),
    }), /sessionLogBlobDir/iu);
    await assert.rejects(() => createWholeSystemBackup({
      sessionLogDbPath: slPath,
      sessionLogSpoolDir: join(dir, 'does-not-exist-spool'),
      backupKey: key,
      outputPath: join(dir, 'bad-spool.apbk'),
    }), /sessionLogSpoolDir/iu);

    // 2. Bare `{ verifiedAt, retentionDays: 90 }` WITHOUT authoritative complete inventory MUST quarantine!
    const slArchive = join(dir, 'sl-only.apbk');
    const t0 = Date.UTC(2026, 5, 1, 10, 0, 0);
    await createWholeSystemBackup({
      sessionLogDbPath: slPath,
      backupKey: key,
      outputPath: slArchive,
      nowMs: t0,
    });
    const t1 = t0 + 3600_000;
    const bareRes = await restoreWholeSystemBackup({
      archivePath: slArchive,
      targetDir: join(dir, 'bare-ev-target'),
      backupKey: key,
      currentRetentionEvidence: { verifiedAt: new Date(t1).toISOString(), retentionDays: 90 },
      nowMs: t1,
    });
    assert.equal(bareRes.recoveryState.sessionLogQuarantined, true);

    // 3. SQLite Tier 1 records with schema_version > 1 MUST stay untouched & write-blocked on restore AND resume!
    const sqPath = join(dir, 'tier1.sqlite');
    const sq = new DatabaseSync(sqPath);
    sq.exec(`
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT);
      CREATE TABLE gateway_records (collection TEXT, record_id TEXT, status TEXT, payload TEXT, schema_version INTEGER DEFAULT 1, updated_at TEXT, PRIMARY KEY (collection, record_id));
      INSERT INTO gateway_meta VALUES ('authorityIncarnation', '4', '2026-06-01T10:00:00.000Z');
      INSERT INTO gateway_records VALUES ('tasks', 't-v1', 'queued', '{"taskId":"t-v1","autopilot":true,"status":"queued"}', 1, '2026-06-01T10:00:00.000Z');
      INSERT INTO gateway_records VALUES ('tasks', 't-v2', 'paused-for-recovery', '{"taskId":"t-v2","autopilot":true,"status":"paused-for-recovery","schemaVersion":2}', 2, '2026-06-01T10:00:00.000Z');
      INSERT INTO gateway_records VALUES ('tasks', 'column-zero', 'paused-for-recovery', '{"status":"paused-for-recovery"}', 0, '2026-06-01T10:00:00.000Z');
      INSERT INTO gateway_records VALUES ('routines', 'payload-negative', 'enabled', '{"schemaVersion":-1,"pausedForRecovery":true}', 1, '2026-06-01T10:00:00.000Z');
    `);
    sq.close();
    const sqArchive = join(dir, 'sq-v2.apbk');
    await createWholeSystemBackup({
      tier1: { backendKind: 'sqlite', sqlitePath: sqPath, schemaVersion: 1 },
      backupKey: key,
      outputPath: sqArchive,
      nowMs: t0,
    });
    const sqTarget = join(dir, 'sq-restored');
    const sqRestored = await restoreWholeSystemBackup({
      archivePath: sqArchive,
      targetDir: sqTarget,
      backupKey: key,
      nowMs: t1,
    });
    assert.deepEqual(sqRestored.recoveryState.incompatibleRecords.map(record => record.recordId).sort(),
      ['column-zero', 'payload-negative', 't-v2']);
    assert.ok(sqRestored.recoveryState.triageDeltas.some(d => d.kind === 'incompatible-record-schema'));

    // Reconcile & resume with explicit override for the schema delta: t-v1 unpauses, t-v2 MUST remain untouched!
    await reconcileRestoredGateway({
      recoveryStatePath: sqRestored.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      nowMs: t1 + 1000,
    });
    const sqResumed = await resumeRestoredAutonomy({
      recoveryStatePath: sqRestored.paths.recoveryStatePath,
      operatorOverrides: sqRestored.recoveryState.triageDeltas.map(delta => delta.deltaId),
      nowMs: t1 + 2000,
    });
    assert.equal(sqResumed.unpausedTasks, 1);
    assert.equal(sqResumed.skippedIncompatibleRecords.length, 3);
    const sqVerify = new DatabaseSync(sqRestored.paths.tier1Path, { readOnly: true });
    try {
      const r1 = sqVerify.prepare("SELECT status FROM gateway_records WHERE record_id='t-v1'").get();
      const r2 = sqVerify.prepare("SELECT status FROM gateway_records WHERE record_id='t-v2'").get();
      assert.equal(r1.status, 'queued');
      assert.equal(r2.status, 'paused-for-recovery', 'schema_version=2 record must remain write-blocked and untouched');
      assert.equal(sqVerify.prepare("SELECT status FROM gateway_records WHERE record_id='column-zero'").get().status, 'paused-for-recovery');
      assert.equal(JSON.parse(sqVerify.prepare("SELECT payload FROM gateway_records WHERE record_id='payload-negative'").get().payload).pausedForRecovery, true);
    } finally {
      sqVerify.close();
    }

    // 4. PostgreSQL rollback MUST be invoked when final commit fails!
    const pgArc = join(dir, 'pg-rb.apbk');
    await createWholeSystemBackup({
      tier1: { backendKind: 'postgres', schemaVersion: 1, pgDumpFn: async () => Buffer.from('PGDMP', 'utf8') },
      backupKey: key,
      outputPath: pgArc,
      nowMs: t0,
    });
    let rolledBack = false;
    await assert.rejects(() => restoreWholeSystemBackup({
      archivePath: pgArc,
      targetDir: join(dir, 'pg-rb-target'),
      backupKey: key,
      pgRestoreFn: async () => ({
        pausedRoutines: [],
        pausedAutopilotItems: [],
        externalRefs: [],
        diskAssets: [],
        commit: async () => { throw new Error('simulated pg commit failure'); },
        rollback: async () => { rolledBack = true; },
      }),
      nowMs: t1,
    }), /simulated pg commit failure/iu);
    assert.equal(rolledBack, true, 'PostgreSQL rollback callback must run on subsequent failure');
    const pgTarget = join(dir, 'pg-rb-target');
    const pgMarker = join(pgTarget, '.restore-transition.json');
    assert.equal(JSON.parse(readFileSync(pgMarker, 'utf8')).status, 'verifying-postgres-commit');
    await assert.rejects(restoreWholeSystemBackup({
      archivePath: pgArc, backupKey: key, targetDir: pgTarget,
      resolveInterruptedPostgresCommit: async () => false,
      allocateAuthorityIncarnation() { throw new Error('stop after verified rollback'); },
    }), /stop after verified rollback/iu);
    assert.equal(existsSync(pgMarker), false);
  });

  test('[os-boundary] reclaims expired restore and resume locks without losing the BOM-prefixed counter floor', async () => {
    const dir = makeTmp('restore-locks-');
    const targetDir = join(dir, 'target');
    mkdirSync(targetDir);
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { snapshot: { schemaVersion: 1, authorityIncarnation: 7 } },
    });
    const authorityCounterPath = join(dir, 'counter.json');
    writeFileSync(authorityCounterPath, '\uFEFF{"schemaVersion":1,"lastAuthorityIncarnation":4000000000,"extra":"keep"}');
    const expired = JSON.stringify({ ownerId: 'crashed-writer', expiresAtMs: 1 });
    const targetLock = join(targetDir, 'gateway-state.json.lock');
    writeFileSync(targetLock, JSON.stringify({ ownerId: 'live-writer', expiresAtMs: Date.now() + 60_000 }));
    const options = { archiveBuffer: envelope, backupKey, targetDir, authorityCounterPath };
    await assert.rejects(() => restoreWholeSystemBackup(options), /active writer/iu);
    writeFileSync(targetLock, expired);
    writeFileSync(`${authorityCounterPath}.lock`, expired);
    const restored = await restoreWholeSystemBackup({
      ...options,
      allocateAuthorityIncarnation({ minAllowed, persistedCounter }) {
        assert.equal(persistedCounter, 4_000_000_000);
        return minAllowed;
      },
    });
    assert.equal(restored.recoveryState.freshAuthorityIncarnation, 4_000_000_001);
    assert.equal(JSON.parse(readFileSync(authorityCounterPath, 'utf8')).extra, 'keep');
    await reconcileRestoredGateway({
      recoveryStatePath: restored.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
    });
    writeFileSync(`${restored.paths.recoveryStatePath}.lock`, expired);
    writeFileSync(targetLock, expired);
    assert.equal((await resumeRestoredAutonomy({ recoveryStatePath: restored.paths.recoveryStatePath })).resumed, true);
  });

  test('[os-boundary] uses archived creation time for sink age and preserves unreadable archives for inspection', async () => {
    const dir = makeTmp('sink-retention-');
    const backupKey = randomBytes(32);
    writeFileSync(join(dir, 'unreadable.apbk'), 'not an archive');
    const { envelope } = encryptBackupEnvelope({}, { archiveId: 'retry', backupKey, createdAt: '2026-01-01T00:00:00Z' });
    const [result] = await shipBackupToSinks({
      archiveId: 'retry', envelope, backupKey,
      sinks: [{ dir, maxAgeDays: 1 }], nowMs: Date.parse('2026-01-03T00:00:00Z'),
    });
    assert.deepEqual(result.pruned, ['retry.apbk']);
    assert.deepEqual(readdirSync(dir), ['unreadable.apbk']);
  });

  test('[os-boundary] rejects a same-ID sink retry with a bad authentication tag before replacing the valid archive', async () => {
    const dir = makeTmp('sink-retry-');
    const archiveId = 'retry';
    const backupKey = randomBytes(32);
    const { envelope } = encryptBackupEnvelope({}, { archiveId, backupKey });
    const options = { archiveId, sinks: [{ dir }], resolveBackupKey: async () => backupKey };
    const [first] = await shipBackupToSinks({ ...options, envelope });
    const { header } = inspectBackupEnvelopeHeader(envelope);
    const bad = Buffer.from(envelope);
    const start = bad.indexOf(Buffer.from(header.authTagB64));
    bad[start] = bad[start] === 65 ? 66 : 65;
    await assert.rejects(shipBackupToSinks({ ...options, envelope: bad }), /authenticate/iu);
    const unkeyed = { archiveId, sinks: [{ dir }] };
    await assert.rejects(shipBackupToSinks({ ...unkeyed, envelope: bad }), /without archive authentication/iu);
    assert.equal((await shipBackupToSinks({ ...unkeyed, envelope }))[0].destination, first.destination);
    assert.deepEqual(readFileSync(first.destination), envelope);
    assert.deepEqual(readdirSync(dir), ['retry.apbk']);
  });

  test('[os-boundary] custom uploaders receive only the bytes that passed archive verification', async () => {
    const dir = makeTmp('sink-upload-integrity-');
    const archiveId = 'upload';
    const backupKey = randomBytes(32);
    const { envelope, header } = encryptBackupEnvelope({}, { archiveId, backupKey });
    let uploads = 0;
    const uploadFn = async ({ envelope: data, openStream }) => {
      const chunks = [];
      if (openStream) for await (const chunk of openStream()) chunks.push(chunk);
      assert.deepEqual(data || Buffer.concat(chunks), envelope);
      uploads++;
    };
    const objectSink = { kind: 'object-store', uploadFn };
    const customSink = { kind: 'custom', uploadFn };
    const bad = Buffer.from(envelope);
    const start = bad.indexOf(Buffer.from(header.authTagB64));
    bad[start] = bad[start] === 65 ? 66 : 65;
    await assert.rejects(shipBackupToSinks({ archiveId, backupKey, envelope: bad, sinks: [objectSink] }), /authenticate/iu);
    await assert.rejects(shipBackupToSinks({
      archiveId, envelope: envelope.subarray(0, -1), sinks: [customSink],
    }), /checksum mismatch/iu);
    assert.equal(uploads, 0);
    const envelopePath = join(dir, 'source.apbk');
    writeFileSync(envelopePath, envelope);
    await shipBackupToSinks({
      archiveId, envelopePath, sinks: [customSink],
      resolveBackupKey: () => {
        writeFileSync(envelopePath, bad);
        return backupKey;
      },
    });
    await shipBackupToSinks({ archiveId, envelope, sinks: [objectSink], backupKey });
    assert.equal(uploads, 2);
  });

  test('[os-boundary] retention preserves an explicit output inside its sink for later uploads', async () => {
    const dir = makeTmp('sink-output-retention-');
    const backupKey = randomBytes(32);
    const oldTime = Date.parse('2026-01-01T00:00:00Z');
    const newTime = Date.parse('2026-01-02T00:00:00Z');
    const outputPath = join(dir, 'requested.apbk');
    const newer = encryptBackupEnvelope({}, { archiveId: 'newer', backupKey, createdAt: new Date(newTime).toISOString() });
    writeFileSync(join(dir, 'newer.apbk'), newer.envelope);
    const result = await createWholeSystemBackup({
      backupKey, outputPath, nowMs: oldTime, tier1: { snapshot: { schemaVersion: 1 } },
      sinks: [{ dir, maxArchives: 1 }, { kind: 'object-store', async uploadFn({ openStream }) {
        for await (const _ of openStream()) { /* Drain the verified archive. */ }
        return { uploaded: true };
      } }],
    });
    assert.equal(result.outputPath, outputPath);
    assert.deepEqual(readdirSync(dir).sort(), ['newer.apbk', 'requested.apbk']);
    assert.equal(result.sinks[0].prunedIncoming, true);
    assert.deepEqual(result.sinks[1].receipt, { uploaded: true });

    // The same protection applies when the file is already at the final same-ID sink path.
    await shipBackupToSinks({
      archiveId: 'requested', envelopePath: outputPath, backupKey, nowMs: newTime + 86_400_000,
      sinks: [{ dir, maxAgeDays: 1 }],
    });
    assert.equal(existsSync(outputPath), true);
  });

  test('[os-boundary] directory sinks sync publication before pruning previous recovery points', async (t) => {
    const dir = makeTmp('sink-publication-sync-');
    const backupKey = randomBytes(32);
    const fixture = (archiveId, createdAt) => encryptBackupEnvelope({}, { archiveId, createdAt, backupKey }).envelope;
    const old = join(dir, 'old.apbk');
    writeFileSync(old, fixture('old', '2026-01-01T00:00:00Z'));
    const fs = createRequire(import.meta.url)('node:fs');
    const original = { open: fs.openSync, fsync: fs.fsyncSync, close: fs.closeSync };
    let fail = true;
    const mocks = [
      t.mock.method(fs, 'openSync', (path, ...args) => path === dir ? -1 : original.open(path, ...args)),
      t.mock.method(fs, 'closeSync', fd => { if (fd !== -1) original.close(fd); }),
      t.mock.method(fs, 'fsyncSync', fd => {
        if (fd !== -1) return original.fsync(fd);
        assert.deepEqual(readdirSync(dir).sort(), ['new.apbk', 'old.apbk']);
        if (fail) throw Object.assign(new Error('Injected sink directory sync failure'), { code: 'EIO' });
      }),
    ];
    syncBuiltinESMExports();
    try {
      const options = { archiveId: 'new', envelope: fixture('new', '2026-01-02T00:00:00Z'), backupKey, sinks: [{ dir, maxArchives: 1 }] };
      await assert.rejects(shipBackupToSinks(options), { code: 'EIO' });
      assert.equal(existsSync(old), true);
      fail = false;
      assert.deepEqual((await shipBackupToSinks(options))[0].pruned, ['old.apbk']);
    } finally {
      for (const mock of mocks) mock.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] a standalone file backup syncs its published output directory', async (t) => {
    const dir = makeTmp('backup-output-sync-');
    const outputPath = join(dir, 'backup.apbk');
    const fs = createRequire(import.meta.url)('node:fs');
    const original = { open: fs.openSync, fsync: fs.fsyncSync, close: fs.closeSync };
    let synced = false;
    const mocks = [
      t.mock.method(fs, 'openSync', (path, ...args) => path === dir ? -1 : original.open(path, ...args)),
      t.mock.method(fs, 'closeSync', fd => { if (fd !== -1) original.close(fd); }),
      t.mock.method(fs, 'fsyncSync', fd => {
        if (fd !== -1) return original.fsync(fd);
        assert.equal(inspectBackupFileHeader(outputPath).header.formatVersion, 2);
        synced = true;
      }),
    ];
    syncBuiltinESMExports();
    try {
      await createWholeSystemBackup({ backupKey: randomBytes(32), outputPath, tier1: { snapshot: { schemaVersion: 1 } } });
      assert.equal(synced, true);
    } finally {
      for (const mock of mocks) mock.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] corrupt newer archives cannot evict complete backups, and unlimited sinks skip existing archives', async (t) => {
    const dir = makeTmp('sink-integrity-');
    const backupKey = randomBytes(32);
    const fixture = (archiveId, createdAt) => encryptBackupEnvelope({}, { archiveId, createdAt, backupKey }).envelope;
    const newer = fixture('truncated', '2026-01-04T00:00:00Z');
    const truncatedPath = join(dir, 'truncated.apbk');
    writeFileSync(truncatedPath, newer);
    truncateSync(truncatedPath, inspectBackupFileHeader(truncatedPath).headerEnd);
    newer[newer.length - 1] ^= 1;
    writeFileSync(join(dir, 'damaged.apbk'), newer);
    const archiveId = 'complete';
    const envelope = fixture(archiveId, '2026-01-03T00:00:00Z');
    const badTag = fixture('bad-tag', '2026-01-05T00:00:00Z');
    const { header, ciphertext } = inspectBackupEnvelopeHeader(badTag);
    const prefixLength = badTag.length - ciphertext.length - Buffer.byteLength(JSON.stringify(header));
    const index = badTag.indexOf(Buffer.from(header.authTagB64), prefixLength);
    badTag[index] = badTag[index] === 65 ? 66 : 65;
    writeFileSync(join(dir, 'bad-tag.apbk'), badTag);
    writeFileSync(join(dir, 'key-unavailable.apbk'), encryptBackupEnvelope({}, {
      archiveId: 'key-unavailable', keyId: 'rotated-key', createdAt: '2026-01-06T00:00:00Z', backupKey: randomBytes(32),
    }).envelope);
    const [kept] = await shipBackupToSinks({ archiveId, envelope, resolveBackupKey: id => id === header.keyId ? backupKey : null, sinks: [{ dir, maxArchives: 1 }] });
    assert.equal(kept.retained, true);
    assert.deepEqual(readdirSync(dir).sort(), ['bad-tag.apbk', 'complete.apbk', 'damaged.apbk', 'key-unavailable.apbk', 'truncated.apbk']);
    const fs = createRequire(import.meta.url)('node:fs');
    const scan = t.mock.method(fs, 'readdirSync');
    syncBuiltinESMExports();
    try {
      const [unlimited] = await shipBackupToSinks({ archiveId, envelope, sinks: [{ dir }] });
      assert.deepEqual(unlimited.pruned, []);
      assert.equal(scan.mock.calls.filter(({ arguments: [path] }) => path === dir).length, 0);
    } finally {
      scan.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] file-backed archives stream raw payloads across chunk boundaries and reject truncation before restore', async () => {
    const dir = makeTmp('packed-archive-');
    const backupKey = randomBytes(32);
    const sinkDir = join(dir, 'sync');
    mkdirSync(sinkDir);
    const outputPath = join(sinkDir, 'multi-chunk.apbk');
    const artifactStoreDir = join(dir, 'artifacts');
    const data = randomBytes(33 * 1024 * 1024 + 7);
    const store = openArtifactStore(artifactStoreDir, { maxObjectBytes: data.length });
    const { sha256 } = store.put(data, { scopeKey: 'default', retentionClass: 'non-regenerable' });
    store.close();
    const packed = await createWholeSystemBackup({
      backupKey, outputPath, artifactStoreDir,
      async withConsistentCut(cut) {
        await cut();
        assert.deepEqual(readdirSync(sinkDir), [], 'Plaintext staging must not enter the output directory');
      },
    });
    assert.equal(packed.envelope, undefined);
    const { header, headerEnd } = inspectBackupFileHeader(outputPath);
    assert.equal(header.formatVersion, 2);
    assert.ok(header.ciphertextBytes >= data.length && header.ciphertextBytes < data.length + 4096);
    assert.equal(packed.archiveBytes, headerEnd + header.ciphertextBytes);
    const restored = await restoreWholeSystemBackup({ archivePath: outputPath, backupKey, targetDir: join(dir, 'restored') });
    const restoredStore = openArtifactStore(restored.paths.artifactStoreDir);
    try { assert.deepEqual(restoredStore.get(sha256).data, data); }
    finally { restoredStore.close(); }
    await assert.rejects(restoreWholeSystemBackup({
      archivePath: outputPath, backupKey, targetDir: join(dir, 'too-small'),
      artifactStoreLimits: { maxStoreBytes: data.length - 1 },
    }), /configured restore byte limits/iu);
    truncateSync(outputPath, packed.archiveBytes - 1);
    const targetDir = join(dir, 'truncated');
    await assert.rejects(restoreWholeSystemBackup({ archivePath: outputPath, backupKey, targetDir }), /truncated archive/iu);
    assert.equal(existsSync(targetDir), false);
  });

  test('[os-boundary] file-backed CAS capture and import read bounded chunks and reject corrupted payloads', async (t) => {
    const dir = makeTmp('cas-bounded-copy-');
    const backupKey = randomBytes(32);
    const artifactStoreDir = join(dir, 'source');
    const store = openArtifactStore(artifactStoreDir);
    const bytes = randomBytes(2 * 1024 * 1024 + 7);
    const { sha256 } = store.put(bytes);
    store.close();
    const objectPath = join(artifactStoreDir, 'blobs', sha256.slice(0, 2), sha256.slice(2, 4), sha256);
    const expected = { sha256, sizeBytes: bytes.length };
    const outputPath = join(dir, 'streamed.apbk');
    const restoredStore = openArtifactStore(join(dir, 'restored'));
    const fs = createRequire(import.meta.url)('node:fs');
    const original = { open: fs.openSync, read: fs.readSync, readFile: fs.readFileSync, close: fs.closeSync };
    const objectFds = new Set();
    let bytesRead = 0;
    const mocks = [
      t.mock.method(fs, 'openSync', (path, ...args) => {
        const fd = original.open(path, ...args);
        if (path === objectPath) objectFds.add(fd);
        return fd;
      }),
      t.mock.method(fs, 'closeSync', fd => { objectFds.delete(fd); original.close(fd); }),
      t.mock.method(fs, 'readSync', (fd, buffer, offset, length, ...args) => {
        if (objectFds.has(fd)) assert.ok(length <= 1024 * 1024, `Oversized CAS read: ${length}`);
        const count = original.read(fd, buffer, offset, length, ...args);
        if (objectFds.has(fd)) bytesRead += count;
        return count;
      }),
      t.mock.method(fs, 'readFileSync', (path, ...args) => {
        assert.notEqual(path, objectPath, 'CAS reads must not materialize an entire file');
        return original.readFile(path, ...args);
      }),
    ];
    syncBuiltinESMExports();
    try {
      await createWholeSystemBackup({ backupKey, artifactStoreDir, outputPath });
      assert.equal(bytesRead, bytes.length);
      restoredStore.putVerifiedSource(fileSource(objectPath), expected);
      assert.equal(bytesRead, bytes.length * 2);
      const bad = Buffer.from(bytes);
      bad[0] ^= 1;
      writeFileSync(objectPath, bad);
      const wrongHash = createHash('sha256').update('another object').digest('hex');
      assert.throws(() => restoredStore.putVerifiedSource(fileSource(objectPath), { ...expected, sha256: wrongHash }), /checksum mismatch/iu);
      assert.equal(restoredStore.stat(wrongHash), null);
      await assert.rejects(createWholeSystemBackup({
        backupKey, artifactStoreDir, outputPath: join(dir, 'corrupt.apbk'),
      }), /checksum mismatch/iu);
      truncateSync(objectPath, bytes.length - 1);
      await assert.rejects(createWholeSystemBackup({
        backupKey, artifactStoreDir, outputPath: join(dir, 'short.apbk'),
      }), /size mismatch/iu);
    } finally {
      for (const mock of mocks) mock.mock.restore();
      syncBuiltinESMExports();
      restoredStore.close();
    }
  });

  test('[os-boundary] backup rejects output aliases of its source files before capturing data', async () => {
    const dir = makeTmp('backup-output-collision-');
    const statePath = join(dir, 'state.json');
    const alias = join(dir, 'state-alias');
    const sqlitePath = join(dir, 'tier1.sqlite');
    const sessionLogDbPath = join(dir, 'catalog.sqlite');
    const spooled = join(dir, 'spool', 'batches', 'pending.json');
    mkdirSync(join(dir, 'spool', 'batches'), { recursive: true });
    const cases = [
      [statePath, { tier1: { statePath } }],
      [alias, { tier1: { statePath } }],
      ...['', '-wal', '-shm'].map(suffix => [`${sqlitePath}${suffix}`, { tier1: { backendKind: 'sqlite', sqlitePath } }]),
      [sessionLogDbPath, { sessionLogDbPath }],
      [spooled, { sessionLogDbPath }],
    ];
    writeFileSync(statePath, 'source data');
    linkSync(statePath, alias);
    for (const [outputPath, sources] of cases) {
      if (!existsSync(outputPath)) writeFileSync(outputPath, 'source data');
      await assert.rejects(createWholeSystemBackup({
        ...sources, outputPath,
        resolveBackupKey() { assert.fail('Source overlaps must fail before backup starts'); },
      }), /backup output path overlaps a configured source/iu);
      assert.equal(readFileSync(outputPath, 'utf8'), 'source data');
    }
  });

  test('[os-boundary] authority paths expand an existing ancestor alias for missing state files', t => {
    const dir = makeTmp('backup-authority-alias-');
    const canonicalDir = join(dir, 'canonical-state-directory');
    const aliasDir = join(dir, 'state-alias');
    mkdirSync(canonicalDir);
    symlinkSync(canonicalDir, aliasDir, process.platform === 'win32' ? 'junction' : 'dir');
    const recoveryStatePath = join(canonicalDir, 'recovery-state.json');
    writeFileSync(recoveryStatePath, JSON.stringify({
      tier1Path: 'state.json', freshAuthorityIncarnation: 20,
      priorGatewayStoppedOrFenced: true, priorIncarnationGrantsRevoked: true,
    }));
    const fs = createRequire(import.meta.url)('node:fs');
    const original = fs.realpathSync;
    // Simulate the non-native lookup leaving the existing directory alias unexpanded.
    const lookup = t.mock.method(fs, 'realpathSync', (path, ...args) =>
      path === aliasDir ? aliasDir : original(path, ...args));
    fs.realpathSync.native = original.native;
    syncBuiltinESMExports();
    try {
      const aliasState = join(aliasDir, 'state.json');
      const canonicalState = join(canonicalDir, 'state.json');
      const expected = gatewayAuthorityStorePaths({ statePath: canonicalState, recoveryStatePath });
      assert.ok(expected);
      assert.deepEqual(gatewayAuthorityStorePaths({ statePath: aliasState, recoveryStatePath }), expected);
      assert.deepEqual(restoredAuthorityAdmission(recoveryStatePath, { stateIdentity: aliasState }), { ready: true, floor: 20 });
      assert.deepEqual(
        gatewayAuthorityStorePaths({ statePath: join(aliasDir, 'missing', 'nested', 'state.json') }),
        gatewayAuthorityStorePaths({ statePath: join(canonicalDir, 'missing', 'nested', 'state.json') }),
      );
    } finally {
      lookup.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] backup rejects output at the discovered recovery file or a hard link to it', async () => {
    const dir = makeTmp('backup-recovery-output-');
    const statePath = join(dir, 'state.json');
    const recoveryStatePath = join(dir, 'recovery-state.json');
    const alias = join(dir, 'recovery-alias');
    const recovery = JSON.stringify({ tier1Path: 'state.json', freshAuthorityIncarnation: 20 });
    writeFileSync(statePath, '{"schemaVersion":1}');
    writeFileSync(recoveryStatePath, recovery);
    linkSync(recoveryStatePath, alias);
    const backupKey = randomBytes(32);
    for (const outputPath of [recoveryStatePath, alias]) {
      await assert.rejects(createWholeSystemBackup({ tier1: { statePath }, outputPath, backupKey }),
        /backup output path overlaps a configured source/iu);
      assert.equal(readFileSync(outputPath, 'utf8'), recovery);
    }
  });

  test('[os-boundary] Gateway recovery health tracks whether its live state store is writable', async () => {
    const dir = makeTmp('recovery-writer-health-');
    const recoveryStatePath = join(dir, 'recovery-state.json');
    const statePath = join(dir, 'gateway-state.json');
    writeFileSync(recoveryStatePath, JSON.stringify({
      mode: 'safe-start-recovery', recoveryEpochId: 'test-epoch', unattendedAutonomyPaused: true, interactiveReady: true,
    }));
    writeFileSync(statePath, '{"schemaVersion":1}');
    const check = async (stateStore, verify) => {
      const hub = createGatewayHub({
        verifyAuth: async () => ({ ok: true, principal: 'operator' }),
        recoveryStatePath, stateStore, closeStateStore: false,
      });
      try {
        const address = await hub.listen(0, '127.0.0.1');
        const ready = async () => (await (await fetch(`http://127.0.0.1:${address.port}/healthz`)).json()).recovery.interactiveReady;
        await verify(ready);
      } finally { await hub.close(); }
    };
    await check(null, async ready => assert.equal(await ready(), false));
    const readOnly = createGatewayStateStore({ statePath, readOnly: true });
    try { await check(readOnly, async ready => assert.equal(await ready(), false)); }
    finally { readOnly.close(); }
    const standby = createGatewayStateStore({ statePath, standby: true });
    try {
      await check(standby, async ready => {
        assert.equal(await ready(), false);
        standby.promoteToWriter();
        assert.equal(await ready(), true);
        standby.close();
        assert.equal(await ready(), false);
      });
    } finally { standby.close(); }
  });

  test('[os-boundary] offline backup reclaims expired writer locks but rejects a live Hub', async () => {
    const dir = makeTmp('backup-offline-lock-');
    const statePath = join(dir, 'gateway-state.json');
    writeFileSync(statePath, '{"schemaVersion":1}');
    const lockPath = `${statePath}.lock`;
    const options = { backupKey: randomBytes(32), tier1: { statePath } };
    writeFileSync(lockPath, JSON.stringify({ ownerId: 'live', expiresAtMs: Date.now() + 60_000 }));
    await assert.rejects(createWholeSystemBackup(options), /locked by active writer/iu);
    writeFileSync(lockPath, JSON.stringify({ ownerId: 'crashed', expiresAtMs: 1 }));
    assert.equal((await createWholeSystemBackup(options)).manifest.tier1.backendKind, 'json');
    assert.equal(existsSync(lockPath), false);
  });

  test('[os-boundary] Gantry-layout overwrite fences state.json writers and preserves the incumbent authority floor', async () => {
    const dir = makeTmp('restore-gantry-state-');
    const targetDir = join(dir, 'target');
    mkdirSync(targetDir);
    const statePath = join(targetDir, 'state.json');
    const incumbent = JSON.stringify({ schemaVersion: 1, authorityIncarnation: 4_000_000_000 });
    writeFileSync(statePath, incumbent);
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { snapshot: { schemaVersion: 1, authorityIncarnation: 7 } },
    });
    const options = {
      archiveBuffer: envelope, backupKey, targetDir, allowOverwrite: true,
      authorityCounterPath: join(dir, 'new-counter.json'),
      allocateAuthorityIncarnation: ({ minAllowed }) => minAllowed,
    };
    const hubWriter = createGatewayStateStore({ statePath });
    try {
      await assert.rejects(restoreWholeSystemBackup(options), /state\.json is locked by active writer/iu);
      assert.equal(readFileSync(statePath, 'utf8'), incumbent);
      assert.equal(existsSync(options.authorityCounterPath), false);
    } finally { hubWriter.close(); }

    const unknown = join(targetDir, 'custom-state.json');
    writeFileSync(unknown, incumbent);
    await assert.rejects(restoreWholeSystemBackup(options), /unrecognized target layout/iu);
    rmSync(unknown);
    const restored = await restoreWholeSystemBackup(options);
    assert.equal(restored.paths.tier1Path, statePath);
    assert.equal(restored.recoveryState.tier1Path, 'state.json');
    assert.ok(restored.recoveryState.freshAuthorityIncarnation > 4_000_000_000);
    assert.equal(JSON.parse(readFileSync(statePath, 'utf8')).authorityIncarnation, restored.recoveryState.freshAuthorityIncarnation);
    assert.equal(existsSync(join(targetDir, 'gateway-state.json')), false);
  });

  test('[os-boundary] overwrite clears a prior resume marker, but unknown Git cleanliness still needs triage', async () => {
    const dir = makeTmp('restore-prior-resume-');
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: {
      schemaVersion: 1,
      assets: { work: { assetId: 'work', kind: 'worktree', machineId: 'worker-a', path: '/workspace/app', branch: 'dev', headSha: 'abcd1234' } },
      tasks: { repair: { taskId: 'repair', kind: 'maintenance', status: 'queued', payload: { repo: 'example/app', prNumber: 7 } } },
    } } });
    const targetDir = join(dir, 'restored');
    const restoreOpts = { backupKey, archiveBuffer: envelope, targetDir };
    await restoreWholeSystemBackup(restoreOpts);
    const targetStatePath = join(targetDir, 'gateway-state.json');
    const incumbent = JSON.parse(readFileSync(targetStatePath, 'utf8'));
    writeFileSync(targetStatePath, `\uFEFF${JSON.stringify({ ...incumbent, authorityIncarnation: 4_000_000_000 })}`);
    const marker = join(targetDir, '.resume-transition.json');
    writeFileSync(marker, '{"status":"committing"}');
    const { paths, recoveryState } = await restoreWholeSystemBackup({
      ...restoreOpts, allowOverwrite: true, authorityCounterPath: join(dir, 'new-counter.json'),
      allocateAuthorityIncarnation: ({ minAllowed }) => minAllowed,
    });
    assert.ok(recoveryState.freshAuthorityIncarnation > 4_000_000_000);
    assert.equal(existsSync(marker), false);
    const rec = {
      recoveryStatePath: paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeForgeState: async () => ({ state: 'closed' }),
    };
    const probe = { machineId: 'worker-a', path: '/workspace/app', branch: 'dev', headSha: 'abcd1234' };
    const unresolved = await reconcileRestoredGateway({ ...rec, probeHostDisk: async () => [probe] });
    assert.ok(unresolved.recoveryState.triageDeltas.some(d => d.kind === 'disk-cleanliness-unavailable'));
    assert.equal(unresolved.recoveryState.externalRefs[0].status, 'skipped-closed');
    await assert.rejects(resumeRestoredAutonomy(rec), /unresolved post-backup delta/iu);
    await reconcileRestoredGateway({ ...rec, probeHostDisk: async () => [{ ...probe, dirty: false }] });
    const previous = JSON.parse(readFileSync(paths.tier1Path, 'utf8'));
    const future = JSON.stringify({ ...previous, schemaVersion: 2 });
    writeFileSync(paths.tier1Path, future);
    await assert.rejects(resumeRestoredAutonomy(rec), /unsupported Tier 1 JSON schemaVersion 2/iu);
    assert.equal(readFileSync(paths.tier1Path, 'utf8'), future);
    writeFileSync(paths.tier1Path, JSON.stringify(previous));
    assert.equal((await resumeRestoredAutonomy(rec)).resumed, true);
    assert.equal(JSON.parse(readFileSync(paths.tier1Path, 'utf8')).tasks.repair.status, 'skipped-on-recovery');
  });

  test('[os-boundary] replays default Session Logging spool batches under fractional policy before publishing their cursors', async () => {
    const dir = makeTmp('restore-spool-');
    const nowMs = Date.parse('2026-12-29T12:00:00Z');
    const backupKey = randomBytes(32);
    const sessionLogDbPath = join(dir, 'catalog.sqlite');
    const spoolDir = join(dir, 'spool');
    const sourcePath = join(dir, 'source.jsonl');
    const catalog = openSessionLogCatalog(sessionLogDbPath);
    try { catalog.deleteSession('deleted', { nowMs }); }
    finally { catalog.close(); }
    const db = new DatabaseSync(sessionLogDbPath);
    try {
      for (const [name, ageHours] of [['old', 13], ['recent', 1]]) {
        const timestamp = new Date(nowMs - ageHours * 3_600_000).toISOString();
        db.prepare("INSERT INTO gaps (scope_key, source_id, reason, recorded_at) VALUES ('default', ?, 'test-gap', ?)").run(name, timestamp);
        db.prepare("INSERT INTO ingest_batches (batch_id, source_id, scope_key, accepted_at, record_count, uncompressed_bytes, compressed_bytes) VALUES (?, ?, 'default', ?, 0, 0, 0)").run(name, name, timestamp);
      }
    } finally { db.close(); }
    writeFileSync(sourcePath, ['expired', 'deleted', 'live'].map((sessionId, i) => JSON.stringify({
      sessionId, eventId: `event-${i}`, eventType: 'session.start',
      ts: new Date(nowMs - (i === 0 ? 13 : 1) * 3_600_000).toISOString(),
    })).join('\n') + '\n');
    const sealed = ingestSessionSourceDelta({ spoolDir, sourceId: 'source', sourcePath, nowMs });
    assert.equal(sealed.recordCount, 3);
    markSourceTerminal({ spoolDir, sourceId: 'source', sourcePath });
    assert.equal(isTerminalBoundaryAccounted(spoolDir, 'source', 'default', { includePendingSpool: false }), false);
    const options = { backupKey, sessionLogDbPath, nowMs };
    const short = await createWholeSystemBackup({ ...options, sessionLogRetentionDays: 0.5 });
    assert.equal(short.manifest.sessionLogging.retentionDays, 0.5);
    const backup = await createWholeSystemBackup(options);
    assert.equal(backup.manifest.sessionLogging.batches.length, 1);
    assert.equal(backup.manifest.sessionLogging.cursors.length, 1);
    for (const [name, envelope, retentionDays] of [['archive', short.envelope, 90], ['current', backup.envelope, 0.5]]) {
      const restored = await restoreWholeSystemBackup({
        archiveBuffer: envelope, backupKey, targetDir: join(dir, name), nowMs,
        currentRetentionEvidence: { authoritative: true, complete: true, verifiedAt: new Date(nowMs).toISOString(), retentionDays, extraTombstones: [], watermarks: [] },
      });
      const restoredCatalog = new DatabaseSync(restored.paths.sessionLogDbPath, { readOnly: true });
      try {
        assert.deepEqual(restoredCatalog.prepare('SELECT session_id FROM events').all().map(r => r.session_id), ['live']);
        assert.deepEqual(restoredCatalog.prepare("SELECT source_id FROM gaps WHERE reason = 'test-gap'").all().map(r => r.source_id), ['recent']);
        assert.deepEqual(restoredCatalog.prepare("SELECT batch_id FROM ingest_batches WHERE batch_id IN ('old', 'recent')").all().map(r => r.batch_id), ['recent']);
      } finally { restoredCatalog.close(); }
      const cursor = loadSourceCursor(restored.paths.sessionLogSpoolDir, 'source');
      assert.ok(cursor.acknowledgedThroughOffset > 0);
      assert.equal(isTerminalBoundaryAccounted(restored.paths.sessionLogSpoolDir, 'source', 'default', { includePendingSpool: false }), true);
      assert.deepEqual(readdirSync(restored.paths.sessionLogBatchesDir), []);
    }
    const cutting = createWholeSystemBackup(options);
    queueMicrotask(() => {
      mkdirSync(join(dir, 'blobs'), { recursive: true });
      writeFileSync(join(dir, 'blobs', 'changed'), 'changed during cut');
    });
    await assert.rejects(cutting, /Session Logging files or catalog changed concurrently/iu);
  });

  test('[os-boundary] does not activate unmatchable blobs even when the restore purges no events', async () => {
    const dir = makeTmp('restore-blobs-');
    const backupKey = randomBytes(32);
    const nowMs = Date.now();
    const sessionLogDbPath = join(dir, 'catalog.sqlite');
    createSampleSessionLogDb(sessionLogDbPath, { nowMs });
    const db = new DatabaseSync(sessionLogDbPath);
    db.exec("DELETE FROM events WHERE session_id != 'sess-live'");
    db.close();
    mkdirSync(join(dir, 'blobs'));
    writeFileSync(join(dir, 'blobs', 'unmatched.zst'), 'old text');
    const backup = await createWholeSystemBackup({ sessionLogDbPath, backupKey, nowMs });
    const restored = await restoreWholeSystemBackup({
      archiveBuffer: backup.envelope, backupKey, targetDir: join(dir, 'restored'), nowMs,
      currentRetentionEvidence: { authoritative: true, complete: true, verifiedAt: new Date(nowMs).toISOString(), extraTombstones: [], watermarks: [] },
    });
    assert.equal(restored.recoveryState.sessionLogPolicyResult.purgedTombstoned, 0);
    assert.deepEqual(readdirSync(restored.paths.sessionLogBlobDir), []);
  });

  test('[os-boundary] blocks SQLite startup and offline resume under live authority and aborts publication if the restore lease is lost', async (t) => {
    const dir = makeTmp('restore-sqlite-');
    const backupKey = randomBytes(32);
    const sqlitePath = join(dir, 'source.sqlite');
    const source = await openRelationalGatewayStore({ sqlitePath });
    await source.putRecord('tasks', 'queued', { taskId: 'queued', kind: 'maintenance', status: 'paused-for-recovery' });
    await source.putRecord('assets', 'missing', {
      assetId: 'missing', kind: 'worktree', status: 'missing', machineId: 'worker-a', path: '/workspace/missing',
    });
    await source.putRecord('tasks', 'completed', { taskId: 'completed', status: 'completed', payload: { repo: 'example/app', prNumber: 125 } });
    await source.close();
    const targetDir = join(dir, 'restored');
    const sessionLogDbPath = join(dir, 'catalog.sqlite');
    const catalog = openSessionLogCatalog(sessionLogDbPath);
    catalog.close();
    const backup = await createWholeSystemBackup({
      backupKey, sessionLogDbPath, tier1: { backendKind: 'sqlite', sqlitePath, quiesced: true },
    });
    const restoreOpts = { targetDir, backupKey, archiveBuffer: backup.envelope };
    const { paths, recoveryState } = await restoreWholeSystemBackup(restoreOpts);
    assert.deepEqual(recoveryState.externalRefs, []);
    assert.equal(recoveryState.pausedAutopilotItems[0].taskId, 'queued');
    assert.equal(recoveryState.diskAssets[0].status, 'missing');
    await reconcileRestoredGateway({
      recoveryStatePath: paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeHostDisk: async () => [],
    });
    const writer = await openRelationalGatewayStore({ sqlitePath: paths.tier1Path, writerId: 'live-writer' });
    try {
      await assert.rejects(restoreWholeSystemBackup({ ...restoreOpts, allowOverwrite: true }), /active SQLite Tier 1 writer/iu);
      await assert.rejects(resumeRestoredAutonomy({ recoveryStatePath: paths.recoveryStatePath }), /active SQLite Tier 1 writer/iu);
      assert.equal((await writer.getRecord('tasks', 'queued')).status, 'paused-for-recovery');
      await writer.putRecord('machines', 'newer', { machineId: 'newer' });
    } finally { await writer.close(); }

    const standby = await openRelationalGatewayStore({ sqlitePath: paths.tier1Path, standby: true });
    try {
      await assert.rejects(restoreWholeSystemBackup({ ...restoreOpts, allowOverwrite: true }), /Close all SQLite Tier 1 connections/iu);
    } finally { await standby.close(); }

    t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: Date.now() });
    await assert.rejects(restoreWholeSystemBackup({
      ...restoreOpts, allowOverwrite: true,
      async resolveRetentionEvidence() {
        await assert.rejects(openRelationalGatewayStore({ sqlitePath: paths.tier1Path }), /active writer/iu);
        const db = new DatabaseSync(paths.tier1Path);
        try {
          const deadline = db.prepare('SELECT lease_expires_at FROM gateway_writer_lease WHERE slot_id = 1');
          const before = deadline.get().lease_expires_at;
          const gatePaths = ['gateway-state.json.lock', 'gateway-state.sqlite.restore.lock', 'recovery-state.json.lock']
            .map(name => join(targetDir, name));
          const fileLease = path => JSON.parse(readFileSync(path, 'utf8')).expiresAtMs;
          const beforeFiles = gatePaths.map(fileLease);
          for (let i = 0; i < 4; i++) t.mock.timers.tick(5000);
          assert.ok(deadline.get().lease_expires_at > before);
          for (const [index, path] of gatePaths.entries()) assert.ok(fileLease(path) > beforeFiles[index]);
          db.exec("UPDATE gateway_writer_lease SET lease_expires_at = '2000-01-01T00:00:00Z'");
        } finally { db.close(); }
        return null;
      },
    }), /SQLite restore lease expired or lost/iu);
    const reopened = await openRelationalGatewayStore({ sqlitePath: paths.tier1Path });
    try { assert.equal((await reopened.getRecord('machines', 'newer')).payload.machineId, 'newer'); }
    finally { await reopened.close(); }
  });

  test('[os-boundary] offline JSON resume preserves nonpositive record versions even with an override', async () => {
    const dir = makeTmp('restore-json-invalid-schema-');
    const backupKey = randomBytes(32);
    const task = { taskId: 'task', status: 'paused-for-recovery', schemaVersion: 0 };
    const routine = { routineId: 'routine', pausedForRecovery: true, schemaVersion: -1 };
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { snapshot: { schemaVersion: 1, tasks: { task }, routines: { routine } } },
    });
    const { paths, recoveryState } = await restoreWholeSystemBackup({ archiveBuffer: envelope, backupKey, targetDir: join(dir, 'restored') });
    assert.equal(recoveryState.triageDeltas.length, 2);
    await reconcileRestoredGateway({
      recoveryStatePath: paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
    });
    const resumed = await resumeRestoredAutonomy({
      recoveryStatePath: paths.recoveryStatePath, operatorOverrides: recoveryState.triageDeltas.map(delta => delta.deltaId),
    });
    assert.equal(resumed.skippedIncompatibleRecords.length, 2);
    const state = JSON.parse(readFileSync(paths.tier1Path, 'utf8'));
    assert.deepEqual(state.tasks.task, task);
    assert.deepEqual(state.routines.routine, routine);
  });

  test('[os-boundary] retry reclaims abandoned restore staging but leaves unrelated files alone', async () => {
    const dir = makeTmp('restore-abandoned-stage-');
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: { schemaVersion: 1 } } });
    for (const allowOverwrite of [false, true]) {
      const targetDir = join(dir, String(allowOverwrite));
      mkdirSync(targetDir);
      const stage = join(targetDir, '.restore-t1-deadbeef.json');
      const abandoned = join(targetDir, '.restore-artifacts-deadbeef');
      writeFileSync(stage, 'abandoned');
      mkdirSync(abandoned);
      if (allowOverwrite) {
        const foreign = join(targetDir, '.restore-not-ours');
        writeFileSync(foreign, 'leave intact');
        await assert.rejects(restoreWholeSystemBackup({ archiveBuffer: envelope, backupKey, targetDir, allowOverwrite }), /unrecognized target layout/iu);
        assert.equal(readFileSync(foreign, 'utf8'), 'leave intact');
        rmSync(foreign);
      }
      const restored = await restoreWholeSystemBackup({ archiveBuffer: envelope, backupKey, targetDir, allowOverwrite });
      assert.equal(restored.restored, true);
      assert.equal(existsSync(stage), false);
      assert.equal(existsSync(abandoned), false);
    }
  });

  test('[os-boundary] rolls back interrupted mapped publication before attempting a new restore', async () => {
    const dir = makeTmp('restore-journal-');
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: { schemaVersion: 1 } } });
    const marker = join(dir, '.restore-transition.json');
    const statePath = join(dir, 'gateway-state.json');
    const savedPath = join(dir, '.restore-prev-test-0');
    const extraPath = join(dir, 'recovery-state.json');
    writeFileSync(savedPath, '{"schemaVersion":1,"marker":"old"}');
    writeFileSync(statePath, '{"schemaVersion":1,"marker":"new"}');
    writeFileSync(extraPath, '{"marker":"new"}');
    writeFileSync(marker, JSON.stringify({ status: 'committing', mappings: [
      { targetPath: statePath, backupPath: savedPath, stagePath: join(dir, '.restore-test-state'), hadTarget: true },
      { targetPath: extraPath, backupPath: join(dir, '.restore-prev-test-1'), stagePath: join(dir, '.restore-test-recovery'), hadTarget: false },
    ] }));
    assert.throws(() => createGatewayStateStore({ statePath }), /Incomplete restore transition journal/iu);
    await assert.rejects(openRelationalGatewayStore({ sqlitePath: join(dir, 'gateway-state.sqlite') }), /Incomplete restore transition journal/iu);
    await assert.rejects(restoreWholeSystemBackup({
      archiveBuffer: envelope, backupKey, targetDir: dir, allowOverwrite: true,
      allocateAuthorityIncarnation() { throw new Error('stop after rollback'); },
    }), /stop after rollback/iu);
    assert.equal(existsSync(marker), false);
    assert.equal(existsSync(extraPath), false);
    assert.equal(JSON.parse(readFileSync(statePath, 'utf8')).marker, 'old');
  });

  test('[os-boundary] inventories API-created dispatches and requires authenticated authority for a recovery repair claim', async () => {
    const dir = makeTmp('restore-dispatch-');
    const backupKey = randomBytes(32);
    const statePath = join(dir, 'source.json');
    const store = createGatewayStateStore({ statePath });
    store.createTask({
      taskId: 'pull-request', title: 'Review a PR', kind: 'ask',
      payload: { autopilot: true, repo: 'example/app', prNumber: 42 },
      metadata: { expectedHeadSha: 'abcd1234', operatorDirectedRepair: true },
    });
    store.close();
    const backup = await createWholeSystemBackup({ backupKey, tier1: { statePath } });
    const restored = await restoreWholeSystemBackup({ backupKey, archiveBuffer: backup.envelope, targetDir: join(dir, 'restored') });
    assert.equal(restored.recoveryState.externalRefs[0].prNumber, 42);
    assert.equal(restored.recoveryState.externalRefs[0].expectedHeadSha, 'abcd1234');
    const live = createGatewayStateStore({ statePath: restored.paths.tier1Path });
    try {
      assert.equal(live.getTask('pull-request').status, 'paused-for-recovery');
      const request = { op: 'tasks.claim', params: { taskId: 'pull-request', operatorDirectedRepair: true } };
      const actor = { principal: 'operator', machineId: 'worker-a', roles: ['worker'] };
      const denied = dispatchStateRpc(live, request, actor, { writeRoles: ['worker'] });
      assert.equal(denied.code, 'recovery-paused');
      assert.equal(dispatchStateRpc(live, request, { ...actor, roles: ['admin'] }).ok, true);
    } finally { live.close(); }
  });

  test('[os-boundary] open PRs without a saved head SHA block unattended replay until explicitly overridden', async () => {
    const dir = makeTmp('restore-missing-forge-head-');
    const backupKey = randomBytes(32);
    const tasks = Object.fromEntries([1, 2, 3].map(prNumber => [`task-${prNumber}`, {
      taskId: `task-${prNumber}`, kind: 'review', status: 'queued', payload: { repo: 'example/app', prNumber },
    }]));
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: { schemaVersion: 1, tasks } } });
    const { paths } = await restoreWholeSystemBackup({ archiveBuffer: envelope, backupKey, targetDir: join(dir, 'restored') });
    const options = { recoveryStatePath: paths.recoveryStatePath };
    const reconciled = await reconcileRestoredGateway({
      ...options,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeForgeState: async ({ prNumber }) => [
        { state: 'open', headSha: 'aaa111' }, { state: 'open' }, { state: 'merged' },
      ][prNumber - 1],
    });
    assert.deepEqual(reconciled.recoveryState.externalRefs.map(ref => ref.status), [
      'ambiguous-delta', 'ambiguous-delta', 'skipped-already-merged',
    ]);
    assert.deepEqual(reconciled.unresolvedDeltas.map(delta => delta.kind), [
      'forge-head-baseline-missing', 'forge-head-baseline-missing',
    ]);
    await assert.rejects(resumeRestoredAutonomy(options), /unresolved post-backup delta/iu);
    const resumed = await resumeRestoredAutonomy({
      ...options, operatorOverrides: reconciled.unresolvedDeltas.map(delta => delta.deltaId),
    });
    assert.equal(resumed.unpausedTasks, 2);
    assert.equal(resumed.skippedMergedTasks, 1);
  });

  test('[os-boundary] clean Git probes cannot clear recovery without archived worktree and repository heads', async () => {
    const dir = makeTmp('restore-missing-disk-head-');
    const backupKey = randomBytes(32);
    const assets = {
      work: { assetId: 'work', kind: 'worktree', machineId: 'worker-a', path: '/workspace/app' },
      repo: { assetId: 'repo', kind: 'repo', machineId: 'worker-a', path: '/workspace/source' },
      missing: { assetId: 'missing', kind: 'worktree', status: 'missing', machineId: 'worker-a', path: '/workspace/missing' },
    };
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: { schemaVersion: 1, assets } } });
    const { paths } = await restoreWholeSystemBackup({ archiveBuffer: envelope, backupKey, targetDir: join(dir, 'restored') });
    const options = { recoveryStatePath: paths.recoveryStatePath };
    const reconciled = await reconcileRestoredGateway({
      ...options,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeHostDisk: async () => Object.values(assets).filter(asset => asset.status !== 'missing')
        .map(asset => ({ ...asset, headSha: 'aaa111', dirty: false })),
    });
    assert.deepEqual(reconciled.unresolvedDeltas.map(delta => delta.kind), [
      'disk-head-baseline-missing', 'disk-head-baseline-missing',
    ]);
    assert.equal(reconciled.recoveryState.diskAssets.find(asset => asset.assetId === 'missing').status, 'missing');
    await assert.rejects(resumeRestoredAutonomy(options), /unresolved post-backup delta/iu);
    assert.equal((await resumeRestoredAutonomy({
      ...options, operatorOverrides: reconciled.unresolvedDeltas.map(delta => delta.deltaId),
    })).resumed, true);
  });

  test('[os-boundary] rejects a different recovery epoch at the same incarnation and write-blocks restored newer records', async () => {
    const dir = makeTmp('restore-epoch-');
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { snapshot: {
        schemaVersion: 1,
        machines: { 'worker-a': { machineId: 'worker-a', schemaVersion: 2, future: 'preserved' } },
        assets: { 'asset-a': { assetId: 'asset-a', schemaVersion: 2, lease: { leaseId: 'old' } } },
        tasks: { 'task-a': { taskId: 'task-a', schemaVersion: 2, claim: { leaseId: 'old' } } },
        commissioningOps: { 'commission-a': { operationId: 'commission-a', schemaVersion: 2, status: 'pending' } },
      } },
    });
    const restoreIndependent = name => restoreWholeSystemBackup({
      backupKey, archiveBuffer: envelope, targetDir: join(dir, name), authorityCounterPath: join(dir, `${name}-counter.json`),
      allocateAuthorityIncarnation: ({ minAllowed }) => minAllowed,
    });
    const first = await restoreIndependent('first');
    const second = await restoreIndependent('second');
    assert.equal(first.recoveryState.freshAuthorityIncarnation, second.recoveryState.freshAuthorityIncarnation);
    assert.notEqual(first.recoveryState.authorityIdentity, second.recoveryState.authorityIdentity);
    const live = createGatewayStateStore({ statePath: second.paths.tier1Path });
    try {
      assert.throws(() => live.applyRecoveryResume({
        state: { ...first.recoveryState, tier1Path: second.paths.tier1Path },
      }), /Recovery epoch mismatch/iu);
      assert.throws(() => live.upsertMachine({ machineId: 'worker-a', status: 'offline' }), /write-blocked/iu);
      assert.throws(() => live.renewTaskLease('task-a', { leaseId: 'old' }), /write-blocked/iu);
      assert.throws(() => live.renewAssetLease('asset-a', { leaseId: 'old' }), /write-blocked/iu);
      const operation = live.getCommissioningOp('commission-a');
      assert.throws(() => live.upsertCommissioningOp({ operationId: 'commission-a', status: 'ready' }), /write-blocked/iu);
      assert.throws(() => live.deleteCommissioningOp('commission-a'), /write-blocked/iu);
      assert.deepEqual(live.getCommissioningOp('commission-a'), operation);
      assert.equal(live.getMachine('worker-a').future, 'preserved');
      const ask = live.createTask({ taskId: 'ask-a', title: 'Inspect state', kind: 'ask' });
      const { lease } = live.claimTask(ask.taskId, { owner: 'operator', machineId: 'worker-a' });
      assert.ok(lease.leaseId.includes(second.recoveryState.recoveryEpochId));
      const staleLeaseId = lease.leaseId.replace(second.recoveryState.recoveryEpochId, first.recoveryState.recoveryEpochId);
      assert.throws(() => live.renewTaskLease(ask.taskId, { leaseId: staleLeaseId }), /lease/iu);
    } finally { live.close(); }
  });

  test('[os-boundary] Gantry mounts the normalized restore target through OCI and requires matching recovery health', async (t) => {
    const dir = makeTmp('restore-launch-');
    const backupKey = randomBytes(32).toString('hex');
    const archivePath = join(dir, 'source.apbk');
    const keyPath = join(dir, 'key');
    const configPath = join(dir, 'gateway-hub.json');
    writeFileSync(keyPath, backupKey);
    const tokens = { [randomBytes(32).toString('hex')]: { principal: 'operator', roles: ['admin'] } };
    writeFileSync(configPath, JSON.stringify({ port: 8798, auth: { scheme: 'static-tokens', tokens } }));
    const wikiRepoDir = join(dir, 'source-wiki.git');
    openWorkingWiki(wikiRepoDir);
    await createWholeSystemBackup({ backupKey, outputPath: archivePath, wikiRepoDir, tier1: { snapshot: { schemaVersion: 1 } } });
    const targetDir = join(dir, 'restored');
    const args = ['gateway', 'restore', archivePath, '--key-file', keyPath, '--target-dir', ` ${targetDir} `,
      '--gateway-config', configPath, '--engine', 'podman'];
    let healthy = false;
    const driver = {
      id: 'local', ensure: () => ({ event: 'ready' }),
      exec(_machine, { stdinText, pythonScript }) {
        const deployment = JSON.parse(stdinText);
        assert.match(pythonScript, /payload\.get\("restoredStateDir"\)/u);
        assert.equal(deployment.restoredStateDir, targetDir);
        assert.equal(deployment.engine, 'podman');
        const config = JSON.parse(deployment.hubConfigJson);
        assert.equal(config.state.path, '/var/lib/aperture-gateway/gateway-state.json');
        assert.equal(config.recoveryStatePath, '/var/lib/aperture-gateway/recovery-state.json');
        assert.equal(config.workingWikiDir, '/var/lib/aperture-gateway/working-wiki.git');
        assert.ok(existsSync(join(targetDir, 'working-wiki.git', 'HEAD')));
        assert.equal(config.artifactStoreDir, undefined);
        const saved = JSON.parse(readFileSync(join(targetDir, 'recovery-state.json'), 'utf8'));
        assert.equal(saved.recoveryEpochId, deployment.recoveryEpochId);
        assert.equal(saved.tier1Path, 'gateway-state.json');
        const recovery = { recoveryEpochId: healthy ? saved.recoveryEpochId : 'wrong', interactiveReady: true };
        return { status: 0, stdout: JSON.stringify({ healthz: { recovery } }) };
      },
    };
    const output = t.mock.method(console, 'log', () => {});
    const opts = { drivers: new Map([['local', driver]]), platform: 'linux' };
    await assert.rejects(runGantry(args, opts), /health check did not confirm/iu);
    assert.equal(output.mock.callCount(), 0);
    healthy = true;
    await runGantry([...args, '--allow-overwrite'], opts);
    const ready = JSON.parse(output.mock.calls[0].arguments[0]);
    assert.equal(ready.recoveryState.gatewayStarted, true);
    assert.equal(ready.recoveryState.interactiveReady, true);
  });

  test('[os-boundary] OCI adoption preserves the Hub on a healthy retry and rolls back a failed binding sync', (t) => {
    const dir = makeTmp('restore-adoption-retry-');
    const driverHarness = String.raw`
import contextlib, errno, io, json, os, shutil, subprocess, sys, types, urllib.request

fixture = json.load(sys.stdin)
root = fixture["dir"]
source = os.path.join(root, "restored")
os.mkdir(source)
for name, data in [("state.json", {}), ("recovery-state.json", {"recoveryEpochId": "epoch-a"})]:
    with open(os.path.join(source, name), "w", encoding="utf-8") as f:
        json.dump(data, f)
os.environ["HOME"] = os.environ["USERPROFILE"] = root
os.getuid = lambda: 1000
os.getgid = lambda: 1000
shutil.which = lambda name: name
commands = []
existing = None

class Health:
    status = 200
    def __enter__(self): return self
    def __exit__(self, *_): pass
    def read(self): return json.dumps({"ok": True, "protocol": "aperture-gw/1", "recovery": {"interactiveReady": True, "recoveryEpochId": "epoch-a"}}).encode()

def oci(args, **kwargs):
    global existing
    verb = args[1]
    commands.append(verb)
    status, out, err = 0, "", ""
    if verb == "inspect":
        if existing: out = json.dumps([existing])
        else: status, err = 1, "not found"
    elif verb == "image": out = "image-a"
    elif verb == "create":
        labels = dict(arg.split("=", 1) for i, arg in enumerate(args) if args[i-1] == "--label")
        existing = {"Id": "hub-a", "Config": {"Labels": labels}, "State": {"Running": True},
                    "Mounts": [{"Source": source, "Destination": "/var/lib/aperture-gateway"}]}
        out = "hub-a"
    return types.SimpleNamespace(returncode=status, stdout=out, stderr=err)

subprocess.run = oci
urllib.request.urlopen = lambda *a, **kw: Health()
payload = {"action": "deploy", "namespace": "default", "roleId": "gateway", "containerName": "aperture-gateway",
           "port": 8797, "configHash": "desired-a", "files": {"Containerfile": ""}, "stateMount": True,
           "restoredStateDir": source, "recoveryEpochId": "epoch-a",
           "hubConfigJson": json.dumps({"workingWikiDir": "/var/lib/aperture-gateway/working-wiki.git",
                                        "state": {"path": "/var/lib/aperture-gateway/state.json"}})}
script = compile(fixture["script"], "<reconciler>", "exec")
def deploy(overrides):
    sys.stdin = io.StringIO(json.dumps({**payload, **overrides}))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try: exec(script, {})
        except SystemExit as e: assert e.code == 0
    return json.loads(out.getvalue())

assert deploy({})["event"] == "deployed"
binding = os.path.join(root, ".aperture", "gantry", "namespaces", "default", "roles", "gateway", "restored-state.json")
os.unlink(binding)
commands.clear()
syncs = []
original_open, original_fsync, original_close = os.open, os.fsync, os.close
role_dir = os.path.dirname(binding)
os.open = lambda path, *args: -1 if os.path.normpath(path) == os.path.normpath(role_dir) else original_open(path, *args)
def sync(fd):
    if fd != -1: return original_fsync(fd)
    with open(binding, encoding="utf-8") as f: syncs.append(json.load(f)["epoch"])
os.fsync = sync
os.close = lambda fd: None if fd == -1 else original_close(fd)
assert deploy({})["event"] == "unchanged"
assert commands == ["inspect"], commands
assert syncs == ["epoch-a"], syncs
with open(binding, encoding="utf-8") as f:
    saved = json.load(f)
    assert saved["stateDir"] == source
    assert saved["tier1File"] == "state.json"
    assert saved["workingWikiDir"] == "/var/lib/aperture-gateway/working-wiki.git"
commands.clear()
assert deploy({"replace": True})["event"] == "redeployed"
assert "build" in commands and "stop" in commands, commands

replacement = os.path.join(root, "replacement")
shutil.copytree(source, replacement)
with open(binding, "rb") as f: previous = f.read()
for had_binding in (True, False):
    if not had_binding:
        os.unlink(binding)
    commands.clear()
    directory_syncs = []
    def fail_first_directory_sync(fd):
        if fd != -1: return original_fsync(fd)
        directory_syncs.append(os.path.exists(binding))
        if len(directory_syncs) == 1:
            with open(binding, encoding="utf-8") as f: assert json.load(f)["stateDir"] == replacement
            raise OSError(errno.EIO, "injected binding directory sync failure")
    os.fsync = fail_first_directory_sync
    try:
        deploy({"replace": True, "restoredStateDir": replacement})
        raise AssertionError("deployment should fail")
    except OSError as err:
        assert err.errno == errno.EIO
    assert directory_syncs == [True, had_binding], directory_syncs
    assert commands[-3:] == ["rm", "rename", "start"], commands
    if had_binding:
        with open(binding, "rb") as f: assert f.read() == previous
    else:
        assert not os.path.exists(binding)
`;
    const python = spawnSync('uv', ['run', '--no-project', '--no-python-downloads', '--managed-python', 'python', '-c', driverHarness], {
      input: JSON.stringify({ dir, script: REMOTE_GATEWAY_RECONCILER_PY }),
      encoding: 'utf8',
      env: { ...process.env, UV_CACHE_DIR: join(dir, 'uv-cache'), TMP: dir, TEMP: dir },
      timeout: 15_000,
    });
    if (python.error?.code === 'ENOENT' || /No (compatible |installed |managed )?Python (installation|interpreter)/iu.test(python.stderr || '')) {
      t.skip('Requires uv with an installed managed Python runtime');
      return;
    }
    assert.equal(python.status, 0, python.error?.message || python.stderr);
  });

  test('[os-boundary] resume durably orders the marker and state writes across both directories', async (t) => {
    const dir = makeTmp('resume-directory-sync-');
    const targetDir = join(dir, 'recovery');
    const tier1Dir = join(dir, 'tier1');
    mkdirSync(tier1Dir);
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { snapshot: { schemaVersion: 1, tasks: {
        queued: { taskId: 'queued', kind: 'task', status: 'queued' },
      } } },
    });
    const { paths } = await restoreWholeSystemBackup({ backupKey, archiveBuffer: envelope, targetDir });
    const tier1Path = join(tier1Dir, 'gateway-state.json');
    writeFileSync(tier1Path, readFileSync(paths.tier1Path));
    const readJson = path => JSON.parse(readFileSync(path, 'utf8'));
    writeFileSync(paths.recoveryStatePath, JSON.stringify({ ...readJson(paths.recoveryStatePath), tier1Path }));
    await reconcileRestoredGateway({
      recoveryStatePath: paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
    });

    const fs = createRequire(import.meta.url)('node:fs');
    const original = { open: fs.openSync, fsync: fs.fsyncSync, close: fs.closeSync };
    const marker = join(targetDir, '.resume-transition.json');
    const guard = resumeGuardPath(tier1Path);
    const dirs = new Map([[targetDir, -1], [tier1Dir, -2]]);
    const syncs = [];
    const mocks = [
      t.mock.method(fs, 'openSync', (path, ...args) => dirs.get(path) ?? original.open(path, ...args)),
      t.mock.method(fs, 'closeSync', fd => { if (fd >= 0) original.close(fd); }),
      t.mock.method(fs, 'fsyncSync', fd => {
        if (fd >= 0) return original.fsync(fd);
        const mode = readJson(paths.recoveryStatePath).mode;
        syncs.push([fd, existsSync(marker), existsSync(guard), mode, readJson(tier1Path).tasks.queued.status]);
        if (fd === -2 && mode === 'active' && existsSync(marker)) {
          const offline = createGatewayStateStore({ statePath: tier1Path });
          try {
            assert.throws(() => offline.claimTask('queued', { owner: 'worker', machineId: 'worker-a' }), { code: 'recovery-paused' });
          } finally { offline.close(); }
        }
      }),
    ];
    syncBuiltinESMExports();
    try {
      assert.equal((await resumeRestoredAutonomy({ recoveryStatePath: paths.recoveryStatePath })).resumed, true);
      assert.deepEqual(syncs, [
        [-1, true, false, 'safe-start-recovery', 'paused-for-recovery'],
        [-2, true, true, 'safe-start-recovery', 'paused-for-recovery'],
        [-2, true, true, 'active', 'queued'],
        [-1, true, true, 'active', 'queued'],
        [-1, false, true, 'active', 'queued'],
        [-2, false, false, 'active', 'queued'],
      ]);
    } finally {
      for (const mock of mocks) mock.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] regular file sync failures prevent publication of counters and transition journals', async (t) => {
    const dir = makeTmp('restore-file-sync-');
    const targetDir = join(dir, 'restored');
    const authorityCounterPath = join(dir, 'authority.json');
    const counterBytes = '{"schemaVersion":1,"lastAuthorityIncarnation":7}';
    writeFileSync(authorityCounterPath, counterBytes);
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { snapshot: { schemaVersion: 1, tasks: {
        queued: { taskId: 'queued', kind: 'task', status: 'queued' },
      } } },
    });
    const options = { archiveBuffer: envelope, backupKey, targetDir, authorityCounterPath };
    const fs = createRequire(import.meta.url)('node:fs');
    const originalWrite = fs.writeFileSync;
    const originalSync = fs.fsyncSync;
    const originalOpen = fs.openSync;
    const originalClose = fs.closeSync;
    let failWrite;
    let pending;
    let counterSynced;
    const open = t.mock.method(fs, 'openSync', (path, ...args) => path === dir ? -1 : originalOpen(path, ...args));
    const close = t.mock.method(fs, 'closeSync', fd => { if (fd !== -1) originalClose(fd); });
    const write = t.mock.method(fs, 'writeFileSync', (file, contents, ...args) => {
      if (typeof file === 'number' && typeof contents === 'string' && contents.includes(failWrite?.marker)) pending = file;
      return originalWrite(file, contents, ...args);
    });
    const sync = t.mock.method(fs, 'fsyncSync', fd => {
      if (fd === -1) {
        counterSynced = JSON.parse(readFileSync(authorityCounterPath, 'utf8')).lastAuthorityIncarnation;
        assert.equal(existsSync(join(targetDir, 'gateway-state.json')), false);
        return;
      }
      if (fd !== pending) return originalSync(fd);
      pending = undefined;
      throw Object.assign(new Error('Injected file sync failure'), { code: failWrite.code });
    });
    syncBuiltinESMExports();
    try {
      failWrite = { marker: '"lastAuthorityIncarnation"', code: 'ENOSPC' };
      await assert.rejects(restoreWholeSystemBackup(options), { code: 'ENOSPC' });
      assert.equal(readFileSync(authorityCounterPath, 'utf8'), counterBytes);
      assert.deepEqual(readdirSync(targetDir), []);
      assert.ok(readdirSync(dir).every(name => !name.startsWith('.tmp-')));

      failWrite = { marker: '"mappings"', code: 'EIO' };
      await assert.rejects(restoreWholeSystemBackup(options), { code: 'EIO' });
      assert.deepEqual(readdirSync(targetDir), []);

      failWrite = undefined;
      const { paths, recoveryState } = await restoreWholeSystemBackup(options);
      assert.equal(counterSynced, recoveryState.freshAuthorityIncarnation);
      const rec = { recoveryStatePath: paths.recoveryStatePath };
      await reconcileRestoredGateway({
        ...rec, verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      });
      const before = readFileSync(paths.recoveryStatePath, 'utf8');
      const files = readdirSync(targetDir).sort();
      failWrite = { marker: '"targetRevision"', code: 'EIO' };
      await assert.rejects(resumeRestoredAutonomy(rec), { code: 'EIO' });
      assert.equal(readFileSync(paths.recoveryStatePath, 'utf8'), before);
      assert.deepEqual(readdirSync(targetDir).sort(), files);
      const live = createGatewayStateStore({ statePath: paths.tier1Path, flushMode: 'manual' });
      try {
        const liveResume = { ...rec, applyLiveResume: ctx => live.applyRecoveryResume(ctx) };
        const beforeTier1 = readFileSync(paths.tier1Path, 'utf8');
        failWrite = { marker: '"recoveryAutonomyPaused": false', code: 'EIO' };
        await assert.rejects(resumeRestoredAutonomy(liveResume), { code: 'EIO' });
        assert.equal(readFileSync(paths.recoveryStatePath, 'utf8'), before);
        assert.equal(readFileSync(paths.tier1Path, 'utf8'), beforeTier1);
        assert.equal(live.getTask('queued').status, 'paused-for-recovery');
        failWrite = undefined;
        assert.equal((await resumeRestoredAutonomy(liveResume)).unpausedTasks, 1);
      } finally { live.close(); }
    } finally {
      write.mock.restore();
      sync.mock.restore();
      open.mock.restore();
      close.mock.restore();
      syncBuiltinESMExports();
    }
  });

  test('[os-boundary] restore rejects authority counters inside the target before allocating or creating files', async () => {
    const dir = makeTmp('restore-counter-placement-');
    const targetDir = join(dir, 'target');
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { snapshot: { schemaVersion: 1 } } });
    const options = {
      archiveBuffer: envelope, backupKey, targetDir,
      allocateAuthorityIncarnation() { assert.fail('An unsafe counter path must be rejected before allocation'); },
    };
    const nested = join(targetDir, 'artifacts', 'counter.json');
    await assert.rejects(restoreWholeSystemBackup({ ...options, authorityCounterPath: nested }), /authority counter path must be outside/iu);
    assert.equal(existsSync(targetDir), false);

    // An alias outside the target can still resolve into it.
    mkdirSync(targetDir);
    const alias = join(dir, 'target-alias');
    symlinkSync(targetDir, alias, process.platform === 'win32' ? 'junction' : 'dir');
    await assert.rejects(restoreWholeSystemBackup({
      ...options, authorityCounterPath: join(alias, 'artifacts', 'counter.json'),
    }), /authority counter path must be outside/iu);
    assert.deepEqual(readdirSync(targetDir), []);
  });

  test('[os-boundary] SQLite overwrite seeds a missing lease table and retires an orphaned rollback journal', async () => {
    const dir = makeTmp('restore-sqlite-standby-');
    const sqlitePath = join(dir, 'standby.sqlite');
    const db = new DatabaseSync(sqlitePath);
    try {
      db.exec('CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)');
    } finally { db.close(); }
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { backendKind: 'sqlite', sqlitePath } });
    const targetDir = join(dir, 'restored');
    mkdirSync(targetDir);
    const journal = join(targetDir, 'gateway-state.sqlite-journal');
    writeFileSync(journal, 'incumbent rollback journal');
    const restored = await restoreWholeSystemBackup({
      archiveBuffer: envelope, backupKey, targetDir, allowOverwrite: true,
      allocateAuthorityIncarnation: ({ minAllowed }) => minAllowed,
    });
    assert.equal(existsSync(journal), false);
    const writer = new DatabaseSync(restored.paths.tier1Path, { readOnly: true });
    try {
      const lease = writer.prepare('SELECT state, authority_incarnation FROM gateway_writer_lease WHERE slot_id = 1').get();
      assert.equal(lease.state, 'drained');
      assert.equal(lease.authority_incarnation, restored.recoveryState.freshAuthorityIncarnation);
    } finally { writer.close(); }
  });

  test('[os-boundary] overwrite refuses linked SQLite targets before opening another Gateway database', async () => {
    const dir = makeTmp('restore-linked-sqlite-');
    const targetDir = join(dir, 'restore');
    mkdirSync(targetDir);
    const sqlitePath = join(dir, 'external.sqlite');
    const source = await openRelationalGatewayStore({ sqlitePath });
    await source.close();
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({
      backupKey, tier1: { backendKind: 'sqlite', sqlitePath },
    });
    const target = join(targetDir, 'gateway-state.sqlite');
    const before = readFileSync(sqlitePath);
    let linked = false;
    try {
      symlinkSync(sqlitePath, target, 'file');
      linked = true;
    } catch (err) {
      if (process.platform !== 'win32' || !['EPERM', 'EACCES'].includes(err.code)) throw err;
    }
    const check = async () => {
      await assert.rejects(restoreWholeSystemBackup({
        backupKey, archiveBuffer: envelope, targetDir, allowOverwrite: true,
      }), /unsafe SQLite restore target/iu);
      assert.deepEqual(readFileSync(sqlitePath), before);
    };
    if (linked) {
      await check();
      rmSync(target);
    }
    linkSync(sqlitePath, target);
    await check();
  });

  test('[os-boundary] SQLite overwrite honors the incumbent metadata incarnation even without a writer lease table', async () => {
    const dir = makeTmp('restore-sqlite-authority-');
    const sqlitePath = join(dir, 'source.sqlite');
    const source = await openRelationalGatewayStore({ sqlitePath });
    await source.close();
    const backupKey = randomBytes(32);
    const { envelope } = await createWholeSystemBackup({ backupKey, tier1: { backendKind: 'sqlite', sqlitePath } });
    for (const variant of ['lease', 'metadata-only']) {
      const targetDir = join(dir, variant);
      mkdirSync(targetDir);
      const targetPath = join(targetDir, 'gateway-state.sqlite');
      writeFileSync(targetPath, readFileSync(sqlitePath));
      const db = new DatabaseSync(targetPath);
      try {
        db.prepare("INSERT INTO gateway_meta (key, value, updated_at) VALUES ('authorityIncarnation', ?, ?)").run('4000000000', new Date().toISOString());
        if (variant === 'metadata-only') db.exec('DROP TABLE gateway_writer_lease');
      } finally { db.close(); }
      const restored = await restoreWholeSystemBackup({
        archiveBuffer: envelope, backupKey, targetDir, allowOverwrite: true,
        authorityCounterPath: join(dir, `${variant}-counter.json`),
        allocateAuthorityIncarnation: ({ minAllowed }) => minAllowed,
      });
      assert.ok(restored.recoveryState.freshAuthorityIncarnation > 4_000_000_000);
      const restoredDb = new DatabaseSync(targetPath, { readOnly: true });
      try {
        assert.equal(Number(restoredDb.prepare("SELECT value FROM gateway_meta WHERE key = 'authorityIncarnation'").get().value), restored.recoveryState.freshAuthorityIncarnation);
      } finally { restoredDb.close(); }
    }
  });
});
