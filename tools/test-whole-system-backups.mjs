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
import {
  createWholeSystemBackup,
  decryptBackupEnvelope,
  inspectBackupEnvelopeHeader,
  reconcileRestoredGateway,
  restoreWholeSystemBackup,
  resumeRestoredAutonomy,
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

    // Populate Tier 1 JSON state (with active attachment, mutating routine + missed ticks, autopilot task, PR ref, disk asset).
    const tier1Path = join(dir, 'gateway-state.json');
    writeFileSync(tier1Path, JSON.stringify({
      schemaVersion: 1,
      revision: 42,
      authorityIncarnation: 7,
      attachments: [{ attachmentId: 'att-1', venueId: 'v-1', status: 'attached' }],
      venues: [{ venueId: 'v-1', lease: { sessionId: 's-1', expiresAt: '2026-12-29T00:00:00.000Z' } }],
      routines: [{
        routineId: 'rt-nightly',
        name: 'Nightly Dependency Check',
        mutating: true,
        enabled: true,
        scheduledTicks: [
          { occurrenceId: 'rt-nightly:2026-12-28T11:00Z', dueAt: '2026-12-28T11:00:00.000Z', status: 'pending' },
          { occurrenceId: 'rt-nightly:2026-12-28T12:00Z', dueAt: '2026-12-28T12:00:00.000Z', status: 'pending' },
        ],
      }],
      tasks: [
        {
          taskId: 'task-auto-1',
          title: 'Merged upstream PR',
          autopilot: true,
          status: 'queued',
          repo: 'example/app',
          prNumber: 101,
          expectedHeadSha: 'aaa111',
        },
        {
          taskId: 'task-auto-2',
          title: 'Diverged post-backup PR',
          autopilot: true,
          status: 'queued',
          repo: 'example/app',
          prNumber: 102,
          expectedHeadSha: 'bbb222',
        },
      ],
      assets: [
        { assetId: 'wt-1', machineId: 'worker-a', path: '/srv/wt/app-1', headSha: 'ccc333' },
      ],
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

    // Fresh-host Safe-Start Restore Drill into a brand-new host directory!
    const freshHostDir = join(dir, 'fresh-host-gateway');
    const restored = await restoreWholeSystemBackup({
      archivePath: bk.sinks[0].destination,
      targetDir: freshHostDir,
      resolveBackupKey,
      nowMs: restoreClockMs,
    });

    assert.equal(restored.restored, true);
    assert.equal(restored.recoveryState.interactiveReady, true);
    assert.equal(restored.recoveryState.unattendedAutonomyPaused, true);
    assert.equal(restored.recoveryState.rpoHuman, '2h 30m');
    assert.ok(restored.recoveryState.freshAuthorityIncarnation >= 1007, 'Fresh incarnation must sit outside restored counter space');
    assert.equal(restored.recoveryState.pausedRoutines.length, 1);
    assert.equal(restored.recoveryState.pausedRoutines[0].skippedMissedTicks.length, 2, 'Missed wall-clock ticks skipped by default');
    assert.equal(restored.recoveryState.pausedAutopilotItems.length, 2);

    // Verify Tier 1 stale leases/attachments invalidated & routines/tasks paused.
    const restoredTier1 = JSON.parse(readFileSync(restored.paths.tier1Path, 'utf8'));
    assert.equal(restoredTier1.attachments[0].status, 'detached');
    assert.equal(restoredTier1.venues[0].lease, null);
    assert.equal(restoredTier1.routines[0].pausedForRecovery, true);
    assert.equal(restoredTier1.tasks[0].status, 'paused-for-recovery');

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
    assert.throws(() => resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
    }), /prior Gateway instance/iu);

    // Run live host disk + mock forge PR reconciliation against deltas!
    const rec = await reconcileRestoredGateway({
      recoveryStatePath: restored.paths.recoveryStatePath,
      verifyPriorGatewayFenced: async () => ({ stoppedOrFenced: true, grantsRevoked: true }),
      probeForgeState: async ({ prNumber }) => {
        if (prNumber === 101) return { state: 'merged', merged: true };
        if (prNumber === 102) return { state: 'open', headSha: 'bbb999-post-backup' };
        return null;
      },
      probeHostDisk: async () => ([
        { machineId: 'worker-a', path: '/srv/wt/app-1', headSha: 'ccc333', dirty: false },
        { machineId: 'worker-a', path: '/srv/wt/unknown-post-backup', headSha: 'ddd444', dirty: true },
      ]),
      nowMs: restoreClockMs + 60_000,
    });

    const pr101 = rec.recoveryState.externalRefs.find(r => r.prNumber === 101);
    const pr102 = rec.recoveryState.externalRefs.find(r => r.prNumber === 102);
    assert.equal(pr101.status, 'skipped-already-merged', 'Already-merged PR must be skipped, never replayed');
    assert.equal(pr102.status, 'ambiguous-delta', 'Diverged PR must be flagged for triage');
    assert.equal(rec.unresolvedDeltas.length, 2, 'Should flag diverged PR #102 and unknown post-backup worktree');

    // Resume still blocks while unresolved deltas exist; explicit operatorOverrides unblocks cleanly!
    assert.throws(() => resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
    }), /unresolved post-backup delta/iu);

    const resumed = resumeRestoredAutonomy({
      recoveryStatePath: restored.paths.recoveryStatePath,
      operatorOverrides: rec.unresolvedDeltas.map(d => d.deltaId),
      nowMs: restoreClockMs + 120_000,
    });
    assert.equal(resumed.resumed, true);
    assert.equal(resumed.recoveryState.unattendedAutonomyPaused, false);
    assert.equal(resumed.recoveryState.mode, 'active');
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
    assert.equal(resOut.recoveryState.interactiveReady, true);
    assert.ok(resOut.recoveryState.freshAuthorityIncarnation >= 1002);

    // PostgreSQL custom-format dump & restore hook path.
    const pgDumpBytes = Buffer.from('PGDMP-synthetic-custom-format-dump-payload', 'utf8');
    const pgArchive = join(dir, 'pg-backup.apbk');
    await createWholeSystemBackup({
      tier1: { backendKind: 'postgres', schemaVersion: 1, revision: 9, pgDumpFn: async () => pgDumpBytes },
      backupKey: readFileSync(keyFile, 'utf8').trim(),
      outputPath: pgArchive,
      authorityIncarnation: 11,
    });
    let receivedPgRestore = null;
    await restoreWholeSystemBackup({
      archivePath: pgArchive,
      targetDir: join(dir, 'pg-restored'),
      backupKey: readFileSync(keyFile, 'utf8').trim(),
      pgRestoreFn: async (buf, meta) => { receivedPgRestore = { buf, meta }; },
    });
    assert.ok(receivedPgRestore);
    assert.equal(receivedPgRestore.buf.equals(pgDumpBytes), true);
    assert.ok(receivedPgRestore.meta.freshAuthorityIncarnation >= 1011);
  });
});
