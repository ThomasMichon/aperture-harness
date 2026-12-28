import assert from 'node:assert/strict';
import {
  appendFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import {
  pruneOwnedArchiveStream, queryArchiveTelemetry, sealTelemetryArchive, writerStreamDir,
} from '../modules/telemetry/archive.mjs';
import { runTelemetryCli } from '../modules/telemetry/cli.mjs';
import {
  ensureWriterIdentity, loadTelemetryConfig, pruneLocalJournal, queryLocalTelemetry,
  recordLocalTelemetry, updateTelemetryConfig,
} from '../modules/telemetry/journal.mjs';
import { admitTelemetryRecord, parseStoredTelemetryRecord } from '../modules/telemetry/schema.mjs';
import { createZipBuffer, readZipBuffer } from '../modules/telemetry/zip.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 6.1 local-first telemetry & portable sync-root ZIP archives', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('allowlist admission enforces zero secrets, zero user paths, and low-cardinality metric labels', () => {
    const okEvent = admitTelemetryRecord({
      kind: 'event',
      component: 'gateway',
      eventType: 'update.health',
      severity: 'info',
      phase: 'ready',
      outcome: 'ok',
      durationMs: 42.5,
      release: { suite: 'aperture-harness', track: 'current', revision: 'abc1234', generation: 5 },
      attrs: { threadId: 'thr-1', sessionId: 'ses-9', rollbackReady: true },
    }, { defaultInstallationId: 'inst-1' });
    assert.equal(okEvent.schemaVersion, 1);
    assert.equal(okEvent.attrs.threadId, 'thr-1');
    assert.equal(okEvent.release.generation, 5);

    const okMetric = admitTelemetryRecord({
      kind: 'metric',
      component: 'gantry',
      metricName: 'queue_dwell_ms',
      metricType: 'histogram',
      value: 120,
      labels: { track: 'current', role: 'gateway' },
    }, { defaultInstallationId: 'inst-1' });
    assert.equal(okMetric.metricType, 'histogram');
    assert.equal(okMetric.labels.track, 'current');

    // High-cardinality orchestration/container IDs are forbidden as metric labels.
    for (const badLabel of ['threadId', 'sessionId', 'runId', 'venueId', 'evalId', 'containerId', 'generation']) {
      assert.throws(() => admitTelemetryRecord({
        kind: 'metric',
        component: 'gateway',
        metricName: 'active_runs',
        value: 1,
        labels: { [badLabel]: 'x-1' },
      }), /High-cardinality label/u);
    }

    // Unallowlisted event attributes (prompts, transcripts, headers) are rejected.
    assert.throws(() => admitTelemetryRecord({
      kind: 'event',
      component: 'ahp',
      eventType: 'turn.complete',
      attrs: { prompt: 'secret user prompt' },
    }), /not on the telemetry allowlist/u);

    // Secrets and user-home paths are rejected even inside allowlisted string fields.
    const fakeBearer = ['Bear', 'er ', 'tok_', '1234567890abcdef'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event',
      component: 'vault',
      eventType: 'auth.fail',
      attrs: { reason: fakeBearer },
    }), /Rejected unsafe value/u);

    const fakeWinPath = ['C:', '\\', 'Users', '\\', 'alice', '\\', 'secret.txt'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event',
      component: 'gantry',
      eventType: 'config.read',
      attrs: { reason: fakeWinPath },
    }), /Rejected unsafe value/u);

    const fakePosixPath = ['/', 'home', '/', 'alice', '/', '.ssh', '/', 'id_ed25519'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event',
      component: 'gantry',
      eventType: 'config.read',
      attrs: { reason: fakePosixPath },
    }), /Rejected unsafe value/u);
  });

  test('cross-release state contract: N-1 read, N+1 unknown-field preservation, and breaking v2 gap', () => {
    const legacyLine = JSON.stringify({
      recordId: 'rec-n-minus-1',
      kind: 'event',
      ts: '2026-12-28T00:00:00.000Z',
      component: 'switchframe',
      eventType: 'slot.select',
      outcome: 'ok',
    });
    const parsedLegacy = parseStoredTelemetryRecord(legacyLine);
    assert.equal(parsedLegacy.ok, true);
    assert.equal(parsedLegacy.record.schemaVersion, 1);

    const futureLine = JSON.stringify({
      schemaVersion: 1,
      recordId: 'rec-n-plus-1',
      kind: 'event',
      ts: '2026-12-28T00:01:00.000Z',
      component: 'gateway',
      eventType: 'health.sample',
      futureRootField: { nested: 'keep-me' },
      attrs: { reason: 'ok', futureAttr: 'preserved' },
    });
    const parsedFuture = parseStoredTelemetryRecord(futureLine);
    assert.equal(parsedFuture.ok, true);
    assert.deepEqual(parsedFuture.record.futureRootField, { nested: 'keep-me' });
    assert.equal(parsedFuture.record.attrs.futureAttr, 'preserved');

    const breakingLine = JSON.stringify({
      schemaVersion: 2,
      recordId: 'rec-v2',
      kind: 'event',
      ts: '2026-12-28T00:02:00.000Z',
      component: 'gateway',
      eventType: 'health.sample',
    });
    const parsedBreaking = parseStoredTelemetryRecord(breakingLine);
    assert.equal(parsedBreaking.ok, false);
    assert.equal(parsedBreaking.reason, 'unsupported-schema-version');

    // Config RMW preserves N+1 unknown fields and refuses breaking v2.
    const stateDir = makeTmp('tel-cfg-');
    writeFileSync(join(stateDir, 'config.json'), JSON.stringify({
      schemaVersion: 1,
      enabled: true,
      futurePolicyFlag: 'kept',
    }));
    const updated = updateTelemetryConfig(stateDir, { syncRoot: '/tmp/sync-example' });
    assert.equal(updated.futurePolicyFlag, 'kept');
    assert.equal(updated.syncRoot, '/tmp/sync-example');

    writeFileSync(join(stateDir, 'config.json'), JSON.stringify({ schemaVersion: 2, enabled: true }));
    assert.throws(() => loadTelemetryConfig(stateDir), /Unsupported schemaVersion 2/u);
  });

  test('pure-JS ZIP enforces CRC-32 integrity, path-traversal safety, and decompression bounds', () => {
    const payload = 'alpha-line\n'.repeat(200);
    const zip = createZipBuffer([
      { name: 'manifest.json', data: '{"schemaVersion":1}\n' },
      { name: 'records.ndjson', data: payload },
    ]);
    assert.ok(zip.length < Buffer.byteLength(payload), 'DEFLATE should compress repetitive NDJSON');
    const entries = readZipBuffer(zip);
    assert.equal(entries.get('records.ndjson').toString('utf8'), payload);

    // Flip one byte inside compressed data -> CRC-32 or inflate must fail.
    const tampered = Buffer.from(zip);
    tampered[60] ^= 0xff;
    assert.throws(() => readZipBuffer(tampered));

    // Path traversal entries are rejected on write.
    assert.throws(() => createZipBuffer([{ name: '../escape.txt', data: 'nope' }]), /Unsafe traversal/u);
    assert.throws(() => createZipBuffer([{ name: '/abs.txt', data: 'nope' }]), /Unsafe absolute/u);

    // Uncompressed size bound rejects oversized archives cleanly.
    assert.throws(() => readZipBuffer(zip, { maxTotalUncompressedBytes: 64 }), /exceeds bound/u);
  });

  test('local NDJSON journal enforces opt-out, writer identity persistence, gap reporting, and recordId deduplication', () => {
    const stateDir = makeTmp('tel-journal-');
    const id1 = ensureWriterIdentity(stateDir);
    const id2 = ensureWriterIdentity(stateDir);
    assert.equal(id1.writerId, id2.writerId, 'Writer identity must persist across restarts');

    const r1 = recordLocalTelemetry({
      recordId: 'dup-1',
      kind: 'event',
      ts: '2026-12-28T10:00:00.000Z',
      component: 'switchframe',
      eventType: 'update.applied',
      release: { suite: 'aperture-harness', track: 'current', revision: 'rev-a' },
    }, { stateDir });
    assert.equal(r1.recorded, true);
    recordLocalTelemetry({
      recordId: 'dup-1',
      kind: 'event',
      ts: '2026-12-28T10:00:00.000Z',
      component: 'switchframe',
      eventType: 'update.applied',
      release: { suite: 'aperture-harness', track: 'current', revision: 'rev-a' },
    }, { stateDir });
    recordLocalTelemetry({
      recordId: 'err-1',
      kind: 'event',
      ts: '2026-12-28T10:05:00.000Z',
      component: 'gateway',
      severity: 'error',
      outcome: 'failed',
      failureCode: 'bind-failed',
      eventType: 'startup.failed',
      release: { suite: 'aperture-harness', track: 'current', revision: 'rev-b' },
    }, { stateDir });

    const segs = readdirSync(join(stateDir, 'segments'));
    appendFileSync(join(stateDir, 'segments', segs[0]), `${JSON.stringify({ schemaVersion: 2, kind: 'event', ts: '2026-12-28T10:06:00.000Z', component: 'x', eventType: 'y' })}\n`);

    const all = queryLocalTelemetry({}, { stateDir });
    assert.equal(all.records.length, 2, 'Duplicate recordId must be deduplicated on query');
    assert.equal(all.gaps.length, 1);
    assert.equal(all.gaps[0].reason, 'unsupported-schema-version');

    const onlyErr = queryLocalTelemetry({ severity: 'error', release: 'rev-b' }, { stateDir });
    assert.equal(onlyErr.records.length, 1);
    assert.equal(onlyErr.records[0].failureCode, 'bind-failed');

    updateTelemetryConfig(stateDir, { enabled: false });
    const disabled = recordLocalTelemetry({ kind: 'event', component: 'gantry', eventType: 'noop' }, { stateDir });
    assert.equal(disabled.recorded, false);
    assert.equal(disabled.reason, 'telemetry-disabled');
  });

  test('local NDJSON journal enforces age expiry, byte budget eviction, and failure-headroom preservation', () => {
    const budgetDir = makeTmp('tel-budget-');
    updateTelemetryConfig(budgetDir, { localBudgetBytes: 4096, segmentMaxBytes: 1024, localRetentionDays: 7 });
    const oldMs = Date.parse('2026-12-01T00:00:00.000Z');
    const nowMs = Date.parse('2026-12-28T12:00:00.000Z');
    recordLocalTelemetry({
      kind: 'event',
      ts: '2026-12-01T00:00:00.000Z',
      component: 'gantry',
      eventType: 'old.sample',
    }, { stateDir: budgetDir, nowMs: oldMs });
    const oldSeg = join(budgetDir, 'segments', readdirSync(join(budgetDir, 'segments'))[0]);
    utimesSync(oldSeg, new Date(oldMs), new Date(oldMs));
    const pruned = pruneLocalJournal(budgetDir, { nowMs });
    assert.equal(pruned.evictedCount, 1);

    for (let i = 0; i < 8; i++) {
      recordLocalTelemetry({
        kind: 'event',
        ts: new Date(nowMs + i * 1000).toISOString(),
        component: 'gateway',
        severity: 'info',
        eventType: 'routine.heartbeat',
        attrs: { reason: 'x'.repeat(200) },
      }, { stateDir: budgetDir, nowMs: nowMs + i * 1000 });
    }
    const failWrite = recordLocalTelemetry({
      kind: 'event',
      ts: new Date(nowMs + 20_000).toISOString(),
      component: 'gateway',
      severity: 'fatal',
      outcome: 'failed',
      failureCode: 'crash-loop',
      eventType: 'rollout.failed',
    }, { stateDir: budgetDir, nowMs: nowMs + 20_000 });
    assert.equal(failWrite.recorded, true, 'Failure headroom must preserve critical failure signals');
    const qBudget = queryLocalTelemetry({ failureCode: 'crash-loop' }, { stateDir: budgetDir });
    assert.equal(qBudget.records.length, 1);
  });

  test('portable sync-root ZIP sealing is single-writer, idempotent, owner-pruned, and queryable offline', () => {
    const stateDirA = makeTmp('tel-a-');
    const stateDirB = makeTmp('tel-b-');
    const syncRoot = makeTmp('tel-sync-');
    const nowMs = Date.parse('2026-12-28T15:00:00.000Z');

    recordLocalTelemetry({
      recordId: 'a-1',
      kind: 'event',
      ts: '2026-12-28T14:55:00.000Z',
      component: 'switchframe',
      eventType: 'update.verified',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-111' },
    }, { stateDir: stateDirA, nowMs });
    recordLocalTelemetry({
      recordId: 'b-1',
      kind: 'metric',
      ts: '2026-12-28T14:56:00.000Z',
      component: 'gateway',
      metricName: 'connector_rss_mib',
      value: 48.2,
      labels: { track: 'current' },
    }, { stateDir: stateDirB, nowMs });

    const s1 = sealTelemetryArchive({ stateDir: stateDirA, syncRoot, machineId: 'box-a', nowMs });
    assert.equal(s1.sealed, true);
    assert.equal(s1.recordCount, 1);

    // Repeat seal with no new records is a safe no-op.
    const s1Again = sealTelemetryArchive({ stateDir: stateDirA, syncRoot, machineId: 'box-a', nowMs: nowMs + 1000 });
    assert.equal(s1Again.sealed, false);
    assert.equal(s1Again.reason, 'nothing-new');

    const s2 = sealTelemetryArchive({ stateDir: stateDirB, syncRoot, machineId: 'box-b', nowMs });
    assert.equal(s2.sealed, true);

    // Drop an incomplete .tmp file and a corrupt .zip file; reader must ignore/report gaps without modifying archives.
    const idA = ensureWriterIdentity(stateDirA);
    const streamA = writerStreamDir(syncRoot, 'box-a', idA.writerId);
    writeFileSync(join(streamA, '.partial.zip.tmp'), 'half-written');
    writeFileSync(join(streamA, '20261228T150001Z-000099-corrupt.zip'), 'not-a-zip');

    const qAll = queryArchiveTelemetry({}, { syncRoot });
    assert.equal(qAll.verifiedCount, 2);
    assert.equal(qAll.records.length, 2);
    assert.ok(qAll.gaps.some(g => g.reason === 'incomplete-temp-file'));
    assert.ok(qAll.gaps.some(g => g.reason === 'corrupt-zip'));

    // Owner-only pruning touches box-a/writerA only, leaving box-b completely untouched.
    const idB = ensureWriterIdentity(stateDirB);
    const streamB = writerStreamDir(syncRoot, 'box-b', idB.writerId);
    const oldArchive = s1.archivePath;
    utimesSync(oldArchive, new Date('2026-01-01T00:00:00.000Z'), new Date('2026-01-01T00:00:00.000Z'));
    const pruneA = pruneOwnedArchiveStream({
      syncRoot,
      machineId: 'box-a',
      writerId: idA.writerId,
      retentionDays: 90,
      budgetBytes: 512 * 1024 * 1024,
      nowMs,
    });
    assert.equal(pruneA.removed, 1);
    assert.equal(readdirSync(streamB).filter(n => n.endsWith('.zip')).length, 1, 'Other writer stream must remain untouched');
  });

  test('telemetry CLI supports status, record, seal, query (local/archive/all), and config toggles', () => {
    const stateDir = makeTmp('tel-cli-');
    const syncRoot = makeTmp('tel-cli-sync-');
    const run = (args) => {
      let out = '';
      let err = '';
      const code = runTelemetryCli(args, {
        stdout: { write: s => { out += s; } },
        stderr: { write: s => { err += s; } },
      });
      return { code, out, err, json: out.trim().startsWith('{') ? JSON.parse(out) : null };
    };

    const st0 = run(['status', '--state-dir', stateDir, '--sync-root', syncRoot]);
    assert.equal(st0.code, 0);
    assert.equal(st0.json.enabled, true);

    const rec = run([
      'record', '--state-dir', stateDir, '--kind', 'event', '--component', 'gantry',
      '--event-type', 'maintain.complete', '--outcome', 'ok', '--track', 'current', '--revision', 'rev-cli',
    ]);
    assert.equal(rec.code, 0);
    assert.equal(rec.json.recorded, true);

    const sealed = run(['seal', '--state-dir', stateDir, '--sync-root', syncRoot, '--machine-id', 'cli-box']);
    assert.equal(sealed.code, 0);
    assert.equal(sealed.json.sealed, true);

    const qAll = run(['query', '--source', 'all', '--state-dir', stateDir, '--sync-root', syncRoot, '--release', 'rev-cli']);
    assert.equal(qAll.code, 0);
    assert.equal(qAll.json.records.length, 1, 'Merged local + archive query must deduplicate by recordId');

    const off = run(['config', '--state-dir', stateDir, '--disable']);
    assert.equal(off.code, 0);
    assert.equal(off.json.config.enabled, false);
    const on = run(['config', '--state-dir', stateDir, '--enable']);
    assert.equal(on.code, 0);
    assert.equal(on.json.config.enabled, true);
  });
});
