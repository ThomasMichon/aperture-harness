import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { openArtifactStore } from '../modules/gateway/artifact-store.mjs';
import { openWorkingWiki } from '../modules/gateway/working-wiki.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import {
  createWholeSystemBackup,
  decryptBackupEnvelope,
  inspectBackupEnvelopeHeader,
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
          autopilot: true,
          status: 'queued',
          repo: 'example/app',
          prNumber: 101,
          expectedHeadSha: 'aaa111',
        },
        'task-auto-2': {
          taskId: 'task-auto-2',
          title: 'Diverged post-backup PR',
          autopilot: true,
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
    writeFileSync(join(syncSinkDir, 'bk-20261220010000-old1.apbk'), Buffer.from('old-archive-1'));
    writeFileSync(join(syncSinkDir, 'bk-20261221010000-old2.apbk'), Buffer.from('old-archive-2'));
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
            uploadedReceipts.push({ archiveId: rec.archiveId, sha256: rec.sha256, bytes: rec.envelope.length });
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
      archiveId: 'bk-20261201000000-older',
      envelope: shippedBytes,
      sinks: [{ kind: 'sync-root', dir: syncSinkDir, maxArchives: 2 }],
      nowMs: backupClockMs,
    });
    assert.equal(olderShipRes.length, 1);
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
      probeForgeState: async ({ prNumber }) => (prNumber === 101 ? { state: 'merged', merged: true } : { state: 'open' }),
      nowMs: restoreClockMs + 30_000,
    });
    assert.equal(partialRec.reconciled, false, 'Omitting disk probe must keep reconciliation incomplete');
    assert.equal(partialRec.priorIncarnationGrantsRevoked, false, 'stoppedOrFenced alone must not imply grantsRevoked');
    assert.ok(partialRec.unresolvedDeltas.some(d => d.kind === 'forge-head-unavailable'), 'Open PR omitting headSha must be flagged as unresolved delta');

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

  test('[os-boundary] packages Tier 3 Working Wiki git bundle and restores exact commit into a fresh local-only bare repository', async () => {
    const dir = makeTmp('backup-wiki-');
    const keyHex = randomBytes(32).toString('hex');
    const wikiDir = join(dir, 'wiki-src.git');
    const wiki = openWorkingWiki(wikiDir);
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
    await restoreWholeSystemBackup({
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
    assert.equal(sqRestored.recoveryState.incompatibleRecords.length, 1);
    assert.equal(sqRestored.recoveryState.incompatibleRecords[0].recordId, 't-v2');
    assert.ok(sqRestored.recoveryState.triageDeltas.some(d => d.kind === 'incompatible-record-schema'));

    // Reconcile & resume with explicit override for the schema delta: t-v1 unpauses, t-v2 MUST remain untouched!
    await reconcileRestoredGateway({
      recoveryStatePath: sqRestored.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      nowMs: t1 + 1000,
    });
    const sqResumed = await resumeRestoredAutonomy({
      recoveryStatePath: sqRestored.paths.recoveryStatePath,
      operatorOverrides: ['schema:tasks:t-v2'],
      nowMs: t1 + 2000,
    });
    assert.equal(sqResumed.unpausedTasks, 1);
    assert.equal(sqResumed.skippedIncompatibleRecords.length, 1);
    const sqVerify = new DatabaseSync(sqRestored.paths.tier1Path, { readOnly: true });
    try {
      const r1 = sqVerify.prepare("SELECT status FROM gateway_records WHERE record_id='t-v1'").get();
      const r2 = sqVerify.prepare("SELECT status FROM gateway_records WHERE record_id='t-v2'").get();
      assert.equal(r1.status, 'queued');
      assert.equal(r2.status, 'paused-for-recovery', 'schema_version=2 record must remain write-blocked and untouched');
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
  });
});
