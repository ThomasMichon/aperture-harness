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
  ensureWriterIdentity, loadTelemetryConfig, pruneLocalJournal, pushBoundedRecordWindow,
  queryLocalTelemetry, recordLocalTelemetry, updateTelemetryConfig,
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

    // High-cardinality and unallowlisted metric labels are rejected by the strict low-cardinality allowlist.
    for (const badLabel of ['threadId', 'sessionId', 'runId', 'venueId', 'evalId', 'containerId', 'generation', 'requestId']) {
      assert.throws(() => admitTelemetryRecord({
        kind: 'metric',
        component: 'gateway',
        metricName: 'active_runs',
        value: 1,
        labels: { [badLabel]: 'x-1' },
      }), /not on the bounded low-cardinality metric label allowlist/u);
    }

    // Short credentials (e.g. Basic YTpi) and secret-shaped metric label keys are rejected.
    const shortBasic = ['Bas', 'ic ', 'YTpi'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'vault', eventType: 'auth.fail', attrs: { reason: shortBasic },
    }), /Rejected unsafe value/u);

    const tokenKey = ['ghp', '_', 'A'.repeat(24)].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'metric', component: 'gateway', metricName: 'active_runs', value: 1, labels: { [tokenKey]: '1' },
    }), /Rejected unsafe metric label key/u);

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

    // Regression: URL fragment secrets, forward-slash Windows paths, trailing-slash-free POSIX paths,
    // and separator-variant high-cardinality metric labels must all be rejected.
    const fakeFrag = ['https://example.invalid/#', 'access_', 'token=secret123'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gateway', eventType: 'auth.check', attrs: { reason: fakeFrag },
    }), /Rejected unsafe value/u);

    const fakeSlashWin = ['C:/', 'Users', '/alice/secret.txt'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gantry', eventType: 'config.read', attrs: { reason: fakeSlashWin },
    }), /Rejected unsafe value/u);

    const fakeBarePosix = ['/', 'home', '/alice'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gantry', eventType: 'config.read', attrs: { reason: fakeBarePosix },
    }), /Rejected unsafe value/u);

    // Multi-scheme userinfo, percent-encoded URL secret keys, and dynamic values on allowed metric label keys are rejected.
    const pgCred = ['postgres', 'ql://u:p@example.invalid/db'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gateway', eventType: 'db.connect', attrs: { reason: pgCred },
    }), /Rejected unsafe value/u);
    const encParam = ['https://example.invalid/?access', '%5Ftoken=abc'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gateway', eventType: 'auth.check', attrs: { reason: encParam },
    }), /Rejected unsafe value/u);
    assert.throws(() => admitTelemetryRecord({
      kind: 'metric', component: 'gateway', metricName: 'active_runs', value: 1,
      labels: { source: '550e8400-e29b-41d4-a716-446655440000' },
    }), /outside its bounded domain/u);
    // File URLs and standalone credential assignments must be rejected too.
    const fileUrlPath = ['file:///', 'home', '/alice/.ssh/id_ed25519'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gantry', eventType: 'config.read', attrs: { reason: fileUrlPath },
    }), /Rejected unsafe value/u);
    const bareCred = ['pass', 'word=abc123'].join('');
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'vault', eventType: 'auth.fail', attrs: { reason: bareCred },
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
      release: { suite: 'aperture-harness', futureReleaseField: 'keep-release' },
      futureRootField: { nested: 'keep-me' },
      attrs: { reason: 'ok', futureAttr: 'preserved' },
    });
    const parsedFuture = parseStoredTelemetryRecord(futureLine);
    assert.equal(parsedFuture.ok, true);
    assert.deepEqual(parsedFuture.record.futureRootField, { nested: 'keep-me' });
    assert.equal(parsedFuture.record.release.futureReleaseField, 'keep-release');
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

    // Stored records missing persisted recordId/ts or carrying malformed non-object attrs must fail as gaps.
    assert.equal(parseStoredTelemetryRecord(JSON.stringify({ schemaVersion: 1, kind: 'event', ts: '2026-12-28T00:00:00.000Z', component: 'x', eventType: 'y' })).reason, 'missing-record-id');
    assert.equal(parseStoredTelemetryRecord(JSON.stringify({ schemaVersion: 1, recordId: 'r-no-ts', kind: 'event', component: 'x', eventType: 'y' })).reason, 'missing-or-invalid-timestamp');
    assert.equal(parseStoredTelemetryRecord(JSON.stringify({ schemaVersion: 1, recordId: 'r-bad-attrs', kind: 'event', ts: '2026-12-28T00:00:00.000Z', component: 'x', eventType: 'y', attrs: 'not-an-object' })).reason, 'invalid-attrs-shape');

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

    // Local-header filename tampered to mismatch central-directory filename must be rejected.
    const badLocal = Buffer.from(zip);
    const namePos = badLocal.indexOf(Buffer.from('manifest.json', 'utf8'));
    assert.ok(namePos > 0);
    badLocal.write('../escape.txt', namePos, 'utf8');
    assert.throws(() => readZipBuffer(badLocal), /Unsafe traversal|mismatch/u);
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
    const r1Dup = recordLocalTelemetry({
      recordId: 'dup-1',
      kind: 'event',
      ts: '2026-12-28T10:00:00.000Z',
      component: 'switchframe',
      eventType: 'update.applied',
      release: { suite: 'aperture-harness', track: 'current', revision: 'rev-a' },
    }, { stateDir });
    assert.equal(r1Dup.recorded, false);
    assert.equal(r1Dup.duplicate, true);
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

    // Regression: CLI forwards --record-id, normalizes invalid --limit 0, and preserves truncated flag on --source all.
    const dupA = run(['record', '--state-dir', stateDir, '--record-id', 'cli-dedup-1', '--component', 'gantry', '--event-type', 'retry.op']);
    const dupB = run(['record', '--state-dir', stateDir, '--record-id', 'cli-dedup-1', '--component', 'gantry', '--event-type', 'retry.op']);
    assert.equal(dupA.json.recordId, 'cli-dedup-1');
    assert.equal(dupB.json.recordId, 'cli-dedup-1');
    const qZeroLimit = run(['query', '--source', 'all', '--state-dir', stateDir, '--sync-root', syncRoot, '--limit', '0']);
    assert.equal(qZeroLimit.code, 0);
    assert.ok(qZeroLimit.json.records.length >= 2, 'Invalid --limit 0 must fall back to default page size');
    const qTrunc = run(['query', '--source', 'all', '--state-dir', stateDir, '--sync-root', syncRoot, '--limit', '1']);
    assert.equal(qTrunc.json.records.length, 1);
    assert.equal(qTrunc.json.truncated, true);
  });

  test('regression: failure-segment protection, independent age expiry, and monotonic segment IDs', () => {
    const stateDir = makeTmp('tel-reg-journal-');
    updateTelemetryConfig(stateDir, { localBudgetBytes: 4096, segmentMaxBytes: 2048, localRetentionDays: 7 });
    const t0 = Date.parse('2026-12-28T12:00:00.000Z');
    const fWrite = recordLocalTelemetry({
      recordId: 'protected-failure',
      kind: 'event',
      ts: new Date(t0).toISOString(),
      component: 'gateway',
      severity: 'error',
      outcome: 'failed',
      failureCode: 'oom',
      eventType: 'rollout.failed',
      attrs: { reason: 'f'.repeat(200) },
    }, { stateDir, nowMs: t0 });
    assert.equal(fWrite.recorded, true);
    const firstSegName = fWrite.segment;

    // 7 routine records (~460 B each) exceed routineCap (3276 B) while keeping segment rotations minimal.
    let sawDropOrEvict = false;
    for (let i = 0; i < 7; i++) {
      const res = recordLocalTelemetry({
        kind: 'event',
        ts: new Date(t0 + (i + 1) * 1000).toISOString(),
        component: 'gateway',
        severity: 'info',
        eventType: 'routine.tick',
        attrs: { reason: 'r'.repeat(220) },
      }, { stateDir, nowMs: t0 + (i + 1) * 1000 });
      if (!res.recorded) sawDropOrEvict = true;
    }
    const qAfterFlood = queryLocalTelemetry({ failureCode: 'oom' }, { stateDir, nowMs: t0 + 20_000 });
    assert.equal(qAfterFlood.records.length, 1, 'Routine traffic must never evict failure segments');
    assert.ok(sawDropOrEvict || qAfterFlood.evictedSegments > 0 || qAfterFlood.droppedCount > 0);

    const futureMs = t0 + 30 * 86_400_000;
    for (const name of readdirSync(join(stateDir, 'segments'))) {
      utimesSync(join(stateDir, 'segments', name), new Date(t0), new Date(t0));
    }
    const qExpired = queryLocalTelemetry({}, { stateDir, nowMs: futureMs });
    assert.equal(qExpired.records.length, 0, 'Idle query must enforce age retention independently of byte pressure');
    const freshWrite = recordLocalTelemetry({
      recordId: 'post-expiry',
      kind: 'event',
      ts: new Date(futureMs).toISOString(),
      component: 'gateway',
      severity: 'error',
      outcome: 'failed',
      failureCode: 'post-exp',
      eventType: 'check',
    }, { stateDir, nowMs: futureMs });
    assert.notEqual(freshWrite.segment, firstSegName, 'Monotonic segment IDs must never be reused after eviction');
  });

  test('[os-boundary] regression: destination-scoped chunked sealing across multiple sync roots', () => {
    const stateDir = makeTmp('tel-reg-chunk-');
    const syncA = makeTmp('tel-sync-a-');
    const syncB = makeTmp('tel-sync-b-');
    const baseMs = Date.parse('2026-12-28T18:00:00.000Z');
    for (let i = 0; i < 10; i++) {
      recordLocalTelemetry({
        kind: 'event',
        ts: new Date(baseMs + i * 1000).toISOString(),
        component: 'gantry',
        eventType: 'bulk.sample',
        attrs: { reason: 'm'.repeat(240) },
      }, { stateDir, nowMs: baseMs + i * 1000 });
    }
    const sealA = sealTelemetryArchive({ stateDir, syncRoot: syncA, machineId: 'box-1', nowMs: baseMs + 60_000, maxChunkBytes: 4096 });
    assert.equal(sealA.sealed, true);
    assert.ok(sealA.chunkCount >= 2, 'Backlog exceeding maxChunkBytes must seal into multiple bounded ZIP chunks');
    assert.equal(sealA.recordCount, 10);

    const sealB = sealTelemetryArchive({ stateDir, syncRoot: syncB, machineId: 'box-1', nowMs: baseMs + 61_000, maxChunkBytes: 4096 });
    assert.equal(sealB.sealed, true);
    assert.equal(sealB.recordCount, 10);
    assert.equal(queryArchiveTelemetry({}, { syncRoot: syncA }).records.length, 10);
  });

  test('regression: gap-only archives, null-manifest safety, and dead-owner staging reclamation', () => {
    const stateDir = makeTmp('tel-reg-gaps-');
    const syncA = makeTmp('tel-sync-gaps-');
    const baseMs = Date.parse('2026-12-28T19:00:00.000Z');
    recordLocalTelemetry({
      kind: 'event',
      ts: new Date(baseMs).toISOString(),
      component: 'gantry',
      eventType: 'seed.ok',
    }, { stateDir, nowMs: baseMs });
    sealTelemetryArchive({ stateDir, syncRoot: syncA, machineId: 'box-1', nowMs: baseMs + 1000 });

    const segs = readdirSync(join(stateDir, 'segments')).sort();
    const badV2 = `${JSON.stringify({ schemaVersion: 2, kind: 'event', ts: new Date(baseMs + 5000).toISOString(), component: 'x', eventType: 'y' })}\n`;
    appendFileSync(join(stateDir, 'segments', segs[segs.length - 1]), `${badV2}!\n!\n!\n`);
    const gapSeal = sealTelemetryArchive({ stateDir, syncRoot: syncA, machineId: 'box-1', nowMs: baseMs + 6000 });
    assert.equal(gapSeal.sealed, true);
    assert.equal(gapSeal.manifest.gapOnly, true);
    const invalidJsonGap = gapSeal.manifest.gaps.find(g => g.reason === 'invalid-json');
    assert.equal(invalidJsonGap.count, 3, 'Repeated invalid-line gaps must coalesce with a count');

    const id = ensureWriterIdentity(stateDir);
    const dirA = writerStreamDir(syncA, 'box-1', id.writerId);
    const nullManifestZip = createZipBuffer([
      { name: 'manifest.json', data: 'null\n' },
      { name: 'records.ndjson', data: '' },
    ]);
    writeFileSync(join(dirA, '20261228T230000Z-000999-nullman.zip'), nullManifestZip);
    const abandonedStaging = join(dirA, `.staging.${id.writerId}.99999999.deadbeef.tmp`);
    writeFileSync(abandonedStaging, 'abandoned-partial');

    const qSyncA = queryArchiveTelemetry({}, { syncRoot: syncA });
    assert.equal(qSyncA.records.length, 1);
    assert.ok(qSyncA.gaps.some(g => g.reason === 'invalid-manifest-shape'), 'JSON null manifest must be reported as a gap, not throw');
    assert.ok(qSyncA.gaps.some(g => g.reason === 'unsupported-schema-version'), 'Seal-time manifest gaps must surface in offline queries');

    const postSeal = sealTelemetryArchive({ stateDir, syncRoot: syncA, machineId: 'box-1', nowMs: baseMs + 10_000 });
    assert.equal(postSeal.sealed, false);
    assert.equal(postSeal.pruned.reclaimedStaging, 1);
  });

  test('regression: oversized record pre-check, deep/credential preserved fields, replay cap, and min-heap window', () => {
    // 1. Unknown preserved fields beyond depth 8 or with credential-named keys are rejected as gaps.
    let deep = { secret: 'Bearer leak' };
    for (let i = 0; i < 9; i++) deep = { nested: deep };
    const baseRec = {
      schemaVersion: 1,
      recordId: 'pres-1',
      ts: '2026-12-28T20:00:00.000Z',
      kind: 'event',
      component: 'gateway',
      eventType: 'probe.ok',
    };
    const resDeep = parseStoredTelemetryRecord(JSON.stringify({ ...baseRec, futureDeep: deep }));
    assert.equal(resDeep.ok, false);
    assert.equal(resDeep.reason, 'unsafe-preserved-field');

    const resCredKey = parseStoredTelemetryRecord(JSON.stringify({
      ...baseRec,
      futureObj: { password: 'example-not-a-real-credential' },
    }));
    assert.equal(resCredKey.ok, false);
    assert.equal(resCredKey.reason, 'unsafe-preserved-field');

    // 2. Oversized record (> 4096 B budget) must drop BEFORE pruning retained evidence.
    const stateDir = makeTmp('tel-reg-oversize-');
    updateTelemetryConfig(stateDir, { localBudgetBytes: 4096, segmentMaxBytes: 2048 });
    const t0 = Date.parse('2026-12-28T20:00:00.000Z');
    const kept = recordLocalTelemetry({
      recordId: 'must-keep',
      kind: 'event',
      ts: new Date(t0).toISOString(),
      component: 'gateway',
      severity: 'error',
      outcome: 'failed',
      failureCode: 'kept',
      eventType: 'failure.kept',
    }, { stateDir, nowMs: t0 });
    assert.equal(kept.recorded, true);

    const bigAttrs = {};
    for (const k of [
      'threadId', 'runId', 'sessionId', 'venueId', 'evalId', 'containerId',
      'generation', 'machineRole', 'platform', 'arch', 'reason', 'slotId',
      'previousSlotId', 'verdict', 'squawking', 'rollbackReady',
    ]) {
      bigAttrs[k] = 'x'.repeat(250);
    }
    const oversizedFail = recordLocalTelemetry({
      recordId: 'too-big-fail',
      kind: 'event',
      ts: new Date(t0 + 1000).toISOString(),
      component: 'gateway',
      severity: 'error',
      outcome: 'failed',
      failureCode: 'huge',
      eventType: 'failure.huge',
      attrs: bigAttrs,
    }, { stateDir, nowMs: t0 + 1000 });
    assert.equal(oversizedFail.recorded, false);
    const qKept = queryLocalTelemetry({ failureCode: 'kept' }, { stateDir, nowMs: t0 + 2000 });
    assert.equal(qKept.records.length, 1, 'Oversized record must not evict retained evidence before failing budget check');

    // 3. Replay-dedup cap explicitly flags scanIncomplete + gap in both local and archive queries.
    const capDir = makeTmp('tel-reg-cap-');
    const capSync = makeTmp('tel-reg-cap-sync-');
    for (let i = 0; i < 5; i++) {
      recordLocalTelemetry({
        recordId: `cap-${i}`,
        kind: 'event',
        ts: new Date(t0 + i * 1000).toISOString(),
        component: 'gantry',
        eventType: 'cap.tick',
      }, { stateDir: capDir, nowMs: t0 + i * 1000 });
    }
    sealTelemetryArchive({ stateDir: capDir, syncRoot: capSync, machineId: 'cap-box', nowMs: t0 + 10_000 });
    const qLocalCap = queryLocalTelemetry({}, { stateDir: capDir, nowMs: t0 + 10_000, maxSeenIds: 3 });
    assert.equal(qLocalCap.scanIncomplete, true);
    assert.equal(qLocalCap.truncated, true);
    assert.equal(qLocalCap.matchedCount, 3);
    assert.ok(qLocalCap.gaps.some(g => g.reason === 'replay-dedup-cap-reached'));

    const qArchCap = queryArchiveTelemetry({}, { syncRoot: capSync, maxSeenIds: 3 });
    assert.equal(qArchCap.scanIncomplete, true);
    assert.equal(qArchCap.truncated, true);
    assert.equal(qArchCap.matchedCount, 3);
    assert.ok(qArchCap.gaps.some(g => g.reason === 'replay-dedup-cap-reached'));

    // 4. Min-heap window keeps exact newest `limit` records on chronological and shuffled inputs.
    const heap = [];
    for (let i = 0; i < 200; i++) {
      pushBoundedRecordWindow(heap, { ts: new Date(t0 + i * 1000).toISOString(), id: i }, 5);
    }
    heap.sort((a, b) => a.ts.localeCompare(b.ts));
    assert.deepEqual(heap.map(r => r.id), [195, 196, 197, 198, 199]);

    // 5. Home-relative ~/ and /root paths are rejected; untrusted manifest gap fields are stripped.
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gantry', eventType: 'err', attrs: { reason: 'failed at ~/secret.key' },
    }), /unsafe/iu);
    assert.throws(() => admitTelemetryRecord({
      kind: 'event', component: 'gantry', eventType: 'err', attrs: { reason: 'failed at /root/.ssh/id' },
    }), /unsafe/iu);

    const dirtySync = makeTmp('tel-reg-gap-allowlist-');
    const dirtyStream = writerStreamDir(dirtySync, 'box-x', 'w-real');
    mkdirSync(dirtyStream, { recursive: true });
    const emptySha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const dirtyManifest = {
      schemaVersion: 1,
      recordsSha256: emptySha,
      gaps: [{
        reason: 'invalid-json',
        writerId: 'spoofed-writer',
        archive: 'spoofed.zip',
        leakedSecret: 'Bearer leaked_token_12345',
        line: 4,
      }],
    };
    const dirtyZip = createZipBuffer([
      { name: 'manifest.json', data: JSON.stringify(dirtyManifest) },
      { name: 'records.ndjson', data: '' },
    ]);
    writeFileSync(join(dirtyStream, '20261228T235959Z-000001-dirty.zip'), dirtyZip);
    const qDirty = queryArchiveTelemetry({}, { syncRoot: dirtySync });
    assert.equal(qDirty.gaps.length, 1);
    assert.equal(qDirty.gaps[0].writerId, 'w-real');
    assert.equal(qDirty.gaps[0].leakedSecret, undefined);
    assert.equal(qDirty.gaps[0].line, 4);
  });
});
