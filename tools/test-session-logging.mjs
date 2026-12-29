import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { openSessionLogCatalog } from '../modules/session-logging/catalog.mjs';
import { runSessionLogCli } from '../modules/session-logging/cli.mjs';
import { compressPayload, decompressPayload, hasNativeZstd } from '../modules/session-logging/codec.mjs';
import {
  acknowledgeBatchReceipt, ingestSessionSourceDelta, isTerminalBoundaryAccounted,
  listPendingBatches, markSourceTerminal, sanitizeSessionEvent,
} from '../modules/session-logging/ingest.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 6.3 incremental compressed session logging (Zstd + SQLite/FTS5)', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('producer sanitization enforces metadata-only default, omits tool payloads, and scrubs policy excerpts', () => {
    const fakeBearer = ['Bear', 'er ', 'tok_secret_1234567890'].join('');
    const fakePath = ['C:', '\\', 'Users', '\\', 'alice', '\\', 'repo'].join('');
    const raw = {
      sessionId: 'ses-1',
      eventId: 'ev-1',
      ts: '2026-12-28T10:00:00.000Z',
      eventType: 'turn.assistant',
      model: 'gpt-5',
      durationMs: 250,
      inputTokens: 1200,
      outputTokens: 300,
      toolArguments: { command: 'rm -rf /' },
      toolOutput: 'raw stdout secret',
      attachments: [{ path: fakePath }],
      excerpt: `Completed check using ${fakeBearer} inside ${fakePath}`,
    };

    const metaOnly = sanitizeSessionEvent(raw, { sourceId: 'host-a', allowTextExcerpts: false });
    assert.equal(metaOnly.ok, true);
    assert.equal(metaOnly.event.excerpt, null);
    assert.equal(metaOnly.event.toolArguments, undefined);
    assert.equal(metaOnly.event.toolOutput, undefined);
    assert.equal(metaOnly.event.attachments, undefined);

    const withExcerpt = sanitizeSessionEvent(raw, { sourceId: 'host-a', allowTextExcerpts: true });
    assert.equal(withExcerpt.ok, true);
    assert.equal(withExcerpt.event.redacted, true);
    assert.ok(!withExcerpt.event.excerpt.includes('tok_secret_1234567890'));
    assert.ok(!withExcerpt.event.excerpt.includes('alice'));
    assert.ok(withExcerpt.event.excerpt.includes('[REDACTED]'));
  });

  test('Zstd payload compression achieves >= 3:1 ratio on representative text-heavy session fixture and bounds decompression', () => {
    const lines = [];
    for (let i = 0; i < 60; i++) {
      lines.push(JSON.stringify({
        schemaVersion: 1,
        sourceId: 'ahp-host-1',
        machineId: 'box-1',
        sessionId: 'ses-fixture-1',
        eventId: `ev-${i}`,
        ts: new Date(Date.parse('2026-12-28T12:00:00.000Z') + i * 1000).toISOString(),
        eventType: i % 2 === 0 ? 'turn.user' : 'turn.assistant',
        outcome: 'ok',
        model: 'gpt-5',
        durationMs: 180 + i,
        inputTokens: 800,
        outputTokens: 200,
        excerpt: `Reviewed Gateway control plane schema compatibility and session log batch ${i} cleanly.`,
      }));
    }
    const raw = Buffer.from(`${lines.join('\n')}\n`, 'utf8');
    const packed = compressPayload(raw);
    if (hasNativeZstd()) assert.equal(packed.codec, 'zstd');
    const ratio = packed.uncompressedBytes / packed.compressedBytes;
    assert.ok(ratio >= 3, `Expected >= 3:1 compression ratio, got ${ratio.toFixed(2)}:1`);

    const restored = decompressPayload(packed.compressed, { codec: packed.codec, expectedSha256: packed.sha256 });
    assert.deepEqual(restored, raw);
    assert.throws(() => decompressPayload(packed.compressed, { codec: packed.codec, maxOutputBytes: 64 }), /larger than|maxOutputLength|exceeds bound|length/iu);
  });

  test('incremental cursor waits for partial lines, detects truncation/rotation, and tracks terminal retirement boundary', () => {
    const dir = makeTmp('sl-ingest-');
    const spoolDir = join(dir, 'spool');
    const srcPath = join(dir, 'events.jsonl');

    const ev1 = JSON.stringify({ sessionId: 'ses-a', eventId: 'e1', ts: '2026-12-28T10:00:00.000Z', eventType: 'session.start' });
    const partialEv2 = '{"sessionId":"ses-a","eventId":"e2","ts":"2026-12-28T10:01:00.000Z","eventType":"turn.user"';
    writeFileSync(srcPath, `${ev1}\n${partialEv2}`);

    const d1 = ingestSessionSourceDelta({ spoolDir, sourceId: 'host-1', sourcePath: srcPath });
    assert.equal(d1.sealed, true);
    assert.equal(d1.recordCount, 1, 'Unterminated partial line must not be ingested prematurely');

    // Complete line 2 and mark source terminal (simulating AHP worker quiescence before `/state` cleanup).
    appendFileSync(srcPath, '}\n');
    markSourceTerminal({ spoolDir, sourceId: 'host-1', sourcePath: srcPath });
    assert.equal(isTerminalBoundaryAccounted(spoolDir, 'host-1'), false, 'Terminal boundary is not accounted until final delta is sealed');

    const d2 = ingestSessionSourceDelta({ spoolDir, sourceId: 'host-1', sourcePath: srcPath });
    assert.equal(d2.sealed, true);
    assert.equal(d2.recordCount, 1);
    assert.equal(isTerminalBoundaryAccounted(spoolDir, 'host-1'), true, 'Terminal boundary is accounted once sealed durably');

    // Source truncation/rotation bumps generation cleanly and records a gap.
    writeFileSync(srcPath, `${JSON.stringify({ sessionId: 'ses-b', eventId: 'e3', ts: '2026-12-28T11:00:00.000Z', eventType: 'session.start' })}\n`);
    const d3 = ingestSessionSourceDelta({ spoolDir, sourceId: 'host-1', sourcePath: srcPath });
    assert.equal(d3.sealed, true);
    assert.equal(d3.cursor.sourceGeneration, 2);
    assert.ok(d3.batch.gaps.some(g => g.reason === 'source-truncated-or-rotated'));
  });

  test('SQLite/FTS5 catalog enforces replay dedup, scope-bound blob dedup, FTS search, honest analytics, retention, and tombstones', () => {
    const dir = makeTmp('sl-cat-');
    const spoolDir = join(dir, 'spool');
    const srcPath = join(dir, 'events.jsonl');
    const dbPath = join(dir, 'catalog.sqlite');

    const sameExcerpt = 'Investigated Gateway single-writer drain and verified rollback compatibility.';
    const rows = [
      { sessionId: 'ses-1', eventId: 'e1', ts: '2026-12-28T10:00:00.000Z', eventType: 'turn.user', model: 'gpt-5', durationMs: 120, inputTokens: 500, outputTokens: 100, providerCostUsd: 0.02, pricingBasis: 'provider-reported', excerpt: sameExcerpt },
      { sessionId: 'ses-1', eventId: 'e2', ts: '2026-12-28T10:01:00.000Z', eventType: 'model.request', model: 'gpt-5', durationMs: 300, inputTokens: 1000, outputTokens: 200, estimatedCostUsd: 0.04, pricingBasis: 'list-estimate', excerpt: sameExcerpt },
      { sessionId: 'ses-1', eventId: 'e3', ts: '2026-12-28T10:02:00.000Z', eventType: 'model.request', model: 'unknown-model', durationMs: 500 },
      { sessionId: 'ses-old', eventId: 'e-old', ts: '2026-01-01T00:00:00.000Z', eventType: 'turn.assistant', model: 'gpt-5', excerpt: 'Ancient expired record.' },
    ];
    writeFileSync(srcPath, `${rows.map(r => JSON.stringify(r)).join('\n')}\n`);

    const ingested = ingestSessionSourceDelta({ spoolDir, sourceId: 'host-1', sourcePath: srcPath, allowTextExcerpts: true });
    assert.equal(ingested.sealed, true);

    const catalog = openSessionLogCatalog(dbPath);
    try {
      const c1 = catalog.compactBatch(ingested.batch);
      assert.equal(c1.accepted, true);
      assert.equal(c1.insertedCount, 4);

      // Replaying the exact same batch is idempotent (retry is never another event).
      const c1Replay = catalog.compactBatch(ingested.batch);
      assert.equal(c1Replay.accepted, true);
      assert.equal(c1Replay.duplicateBatch, true);

      // Two events sharing identical excerpt deduplicate to 1 Zstd blob in the same scope (plus 1 for ses-old = 2 blobs total).
      assert.equal(catalog.stats().blobs, 2);

      // FTS5 search finds approved excerpts cleanly.
      const ftsRes = catalog.query({ ftsQuery: 'rollback compatibility', includeExcerpts: true });
      assert.equal(ftsRes.events.length, 2);
      assert.equal(ftsRes.events[0].excerpt, sameExcerpt);

      // Honest analytics: keeps providerCostUsd vs estimatedCostUsd separate and reports missing usage/pricing as null (never 0).
      const stats = catalog.analytics();
      assert.equal(stats.turnCount, 2);
      assert.equal(stats.requestCount, 2);
      const gpt5 = stats.byModel.find(m => m.model === 'gpt-5');
      assert.equal(gpt5.providerCostUsd, 0.02);
      assert.equal(gpt5.estimatedCostUsd, 0.04);
      const unk = stats.byModel.find(m => m.model === 'unknown-model');
      assert.equal(unk.inputTokens, null);
      assert.equal(unk.providerCostUsd, null);
      assert.equal(unk.estimatedCostUsd, null);
      assert.equal(stats.omissions.missingUsageEvents, 1);
      assert.equal(stats.omissions.missingPricingEvents, 1);

      // Prune removes expired 90-day rows, FTS5 entries, and unreferenced Zstd blobs atomically.
      const pruned = catalog.prune({ retentionDays: 90, nowMs: Date.parse('2026-12-28T12:00:00.000Z') });
      assert.equal(pruned.expiredEvents, 1);
      assert.equal(catalog.stats().blobs, 1);
      assert.equal(catalog.query({ ftsQuery: 'Ancient' }).events.length, 0);

      // Delete records a tombstone so replaying a new batch for `ses-1` cannot resurrect it.
      const del = catalog.deleteSession('ses-1');
      assert.equal(del.deleted, true);
      assert.equal(catalog.stats().blobs, 0);

      const lateBatch = { ...ingested.batch, batchId: 'slb-late-replay' };
      const lateRes = catalog.compactBatch(lateBatch);
      assert.equal(lateRes.skippedTombstoned, 3);
      assert.equal(catalog.query({ sessionId: 'ses-1' }).events.length, 0);
    } finally {
      catalog.close();
    }
  });

  test('session-log CLI supports ingest, compact (commit-before-reclaim), query, analytics, export, and delete', () => {
    const dir = makeTmp('sl-cli-');
    const stateDir = join(dir, 'state');
    const srcPath = join(dir, 'src.jsonl');
    writeFileSync(srcPath, `${JSON.stringify({ sessionId: 'cli-ses', eventId: 'ce-1', ts: '2026-12-28T14:00:00.000Z', eventType: 'turn.assistant', model: 'gpt-5', durationMs: 90, excerpt: 'CLI end-to-end session logging verification' })}\n`);

    const run = (args) => {
      let out = '';
      let err = '';
      const code = runSessionLogCli(args, {
        stdout: { write: s => { out += s; } },
        stderr: { write: s => { err += s; } },
      });
      return { code, out, err, json: out.trim().startsWith('{') ? JSON.parse(out) : null };
    };

    const ing = run(['ingest', '--state-dir', stateDir, '--source-id', 'cli-host', '--source-path', srcPath, '--allow-excerpts', '--mark-terminal']);
    assert.equal(ing.code, 0);
    assert.equal(ing.json.sealed, true);
    assert.equal(listPendingBatches(join(stateDir, 'spool')).length, 1);

    const cmp = run(['compact', '--state-dir', stateDir]);
    assert.equal(cmp.code, 0);
    assert.equal(cmp.json.processedBatches, 1);
    assert.equal(listPendingBatches(join(stateDir, 'spool')).length, 0, 'Spool batch must be reclaimed after SQLite commit');

    const q = run(['query', '--state-dir', stateDir, '--fts', 'verification', '--include-excerpts']);
    assert.equal(q.code, 0);
    assert.equal(q.json.events.length, 1);

    const exp = run(['export', '--state-dir', stateDir, '--session-id', 'cli-ses']);
    assert.equal(exp.code, 0);
    assert.equal(JSON.parse(exp.out.trim()).eventId, 'ce-1');

    const del = run(['delete', '--state-dir', stateDir, '--session-id', 'cli-ses']);
    assert.equal(del.code, 0);
    assert.equal(del.json.deleted, true);
  });
});
