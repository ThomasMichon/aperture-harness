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
  listPendingBatches, markSourceTerminal, pruneProducerSpool, sanitizeSessionEvent,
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

  test('[os-boundary] incremental cursor waits for partial lines, detects truncation/rotation, and tracks terminal retirement boundary', () => {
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

  test('[os-boundary] SQLite/FTS5 catalog enforces replay dedup, scope-bound blob dedup, FTS search, honest analytics, retention, and tombstones', () => {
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

    const fixtureNowMs = Date.parse('2026-12-28T12:00:00.000Z');
    const catalog = openSessionLogCatalog(dbPath, { retentionDays: 400 });
    try {
      const c1 = catalog.compactBatch(ingested.batch, { nowMs: fixtureNowMs });
      assert.equal(c1.accepted, true);
      assert.equal(c1.insertedCount, 4);

      // Replaying the exact same batch is idempotent (retry is never another event).
      const c1Replay = catalog.compactBatch(ingested.batch, { nowMs: fixtureNowMs });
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

  test('[os-boundary] session-log CLI supports ingest, compact (commit-before-reclaim), query, analytics, export, and delete', () => {
    const dir = makeTmp('sl-cli-');
    const stateDir = join(dir, 'state');
    const srcPath = join(dir, 'src.jsonl');
    const recentTs = new Date(Date.now() - 60_000).toISOString();
    writeFileSync(srcPath, `${JSON.stringify({ sessionId: 'cli-ses', eventId: 'ce-1', ts: recentTs, eventType: 'turn.assistant', model: 'gpt-5', durationMs: 90, excerpt: 'CLI end-to-end session logging verification' })}\n`);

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

  test('[os-boundary] regression: long private keys, redaction preservation, cursor collisions, equal-size rotation, oversized lines, gap-only batches, and spool eviction retirement safety', () => {
    // 1. Long private key exceeding MAX_EXCERPT_CHARS never leaks key body bytes.
    const keyHeader = ['-----BEGIN', ' RSA PRIVATE KEY-----'].join('');
    const keyFooter = ['-----END', ' RSA PRIVATE KEY-----'].join('');
    const longKey = `${keyHeader}\n${'SECRETKEYBODY999'.repeat(120)}\n${keyFooter}`;
    const scrubbedLong = sanitizeSessionEvent({
      sessionId: 's-key', eventId: 'e-key', ts: '2026-12-28T15:00:00.000Z', eventType: 'turn.user',
      excerpt: `prefix ${longKey}`,
    }, { sourceId: 'h1', allowTextExcerpts: true });
    assert.equal(scrubbedLong.event.redacted, true);
    assert.ok(!scrubbedLong.event.excerpt.includes('SECRETKEYBODY999'));

    // Unterminated private key near end of excerpt also redacts entire remainder.
    const unterminated = `${'a'.repeat(900)} ${keyHeader}\nLEAKED_TAIL_BYTES`;
    const scrubbedUnterm = sanitizeSessionEvent({
      sessionId: 's-key2', eventId: 'e-key2', ts: '2026-12-28T15:00:01.000Z', eventType: 'turn.user',
      excerpt: unterminated,
    }, { sourceId: 'h1', allowTextExcerpts: true });
    assert.ok(!scrubbedUnterm.event.excerpt.includes('LEAKED_TAIL_BYTES'));

    // 2. Re-sanitizing an already-redacted event preserves redacted: true (even when excerpts are denied).
    const reSanitized = sanitizeSessionEvent(scrubbedLong.event, { sourceId: 'h1', allowTextExcerpts: false });
    assert.equal(reSanitized.event.redacted, true);

    // 3. Collision-resistant cursors keep host/a, host:a, and host_a completely isolated.
    const dir = makeTmp('sl-reg-');
    const spoolDir = join(dir, 'spool');
    const srcA = join(dir, 'a.jsonl');
    const srcB = join(dir, 'b.jsonl');
    writeFileSync(srcA, `${JSON.stringify({ sessionId: 'sa', eventId: 'ea1', ts: '2026-12-28T15:00:00.000Z', eventType: 'session.start' })}\n`);
    writeFileSync(srcB, `${JSON.stringify({ sessionId: 'sb', eventId: 'eb1', ts: '2026-12-28T15:00:00.000Z', eventType: 'session.start' })}\n`);
    const rA = ingestSessionSourceDelta({ spoolDir, sourceId: 'host/a', sourcePath: srcA });
    const rB = ingestSessionSourceDelta({ spoolDir, sourceId: 'host:a', sourcePath: srcB });
    assert.equal(rA.sealed, true);
    assert.equal(rB.sealed, true, 'host:a must not inherit cursor state from host/a');

    // 4. Equal-size file replacement is detected as rotation via head hash/inode.
    writeFileSync(srcA, `${JSON.stringify({ sessionId: 'sa', eventId: 'ea9', ts: '2026-12-28T15:05:00.000Z', eventType: 'session.start' })}\n`);
    const rRot = ingestSessionSourceDelta({ spoolDir, sourceId: 'host/a', sourcePath: srcA });
    assert.equal(rRot.sealed, true);
    assert.equal(rRot.cursor.sourceGeneration, 2);
    assert.ok(rRot.batch.gaps.some(g => g.reason === 'source-truncated-or-rotated'));

    // 5. Oversized JSONL record > maxBatchBytes is omitted with a gap-only batch without blocking later lines.
    const srcBig = join(dir, 'big.jsonl');
    const bigLine = JSON.stringify({ sessionId: 'sb', eventId: 'big1', ts: '2026-12-28T15:00:00.000Z', eventType: 'tool.result', toolOutput: 'Z'.repeat(4000) });
    const afterBig = JSON.stringify({ sessionId: 'sb', eventId: 'ok2', ts: '2026-12-28T15:00:05.000Z', eventType: 'turn.assistant' });
    writeFileSync(srcBig, `${bigLine}\n${afterBig}\n`);
    const rBig1 = ingestSessionSourceDelta({ spoolDir, sourceId: 'big-src', sourcePath: srcBig, maxBatchBytes: 512 });
    assert.equal(rBig1.sealed, true);
    assert.equal(rBig1.gapOnly, true);
    assert.ok(rBig1.batch.gaps.some(g => g.reason === 'oversized-source-record-omitted'));
    const rBig2 = ingestSessionSourceDelta({ spoolDir, sourceId: 'big-src', sourcePath: srcBig, maxBatchBytes: 512 });
    assert.equal(rBig2.sealed, true);
    assert.equal(rBig2.recordCount, 1, 'Records after an oversized line must ingest cleanly');

    // 6. Malformed-only delta seals a gap-only batch so the catalog records the omission.
    const srcBad = join(dir, 'bad.jsonl');
    writeFileSync(srcBad, '{not-valid-json\n');
    const rBad = ingestSessionSourceDelta({ spoolDir, sourceId: 'bad-src', sourcePath: srcBad });
    assert.equal(rBad.sealed, true);
    assert.equal(rBad.gapOnly, true);
    assert.ok(rBad.batch.gaps.some(g => g.reason === 'invalid-source-json'));

    // 7. Pruning an unacknowledged terminal batch blocks retirement until the eviction gap batch is acknowledged.
    const evSpool = join(dir, 'ev-spool');
    const evSrc = join(dir, 'ev.jsonl');
    writeFileSync(evSrc, `${JSON.stringify({ sessionId: 'sev', eventId: 'e1', ts: '2026-12-28T15:00:00.000Z', eventType: 'turn.user' })}\n`);
    const evBatch = ingestSessionSourceDelta({ spoolDir: evSpool, sourceId: 'ev-src', sourcePath: evSrc });
    assert.equal(evBatch.sealed, true);
    markSourceTerminal({ spoolDir: evSpool, sourceId: 'ev-src', sourcePath: evSrc });
    assert.equal(isTerminalBoundaryAccounted(evSpool, 'ev-src'), true);

    // Force-evict the unacknowledged batch via zero byte budget.
    const prunedSpool = pruneProducerSpool(evSpool, { maxBytes: 0 });
    assert.equal(prunedSpool.expiredCount, 1);
    assert.equal(isTerminalBoundaryAccounted(evSpool, 'ev-src'), false, 'Retirement must NOT succeed after unacknowledged batch eviction');

    // Re-ingest seals a gap-only batch carrying the eviction omission; acknowledging it settles the omission.
    const gapBatch = ingestSessionSourceDelta({ spoolDir: evSpool, sourceId: 'ev-src', sourcePath: evSrc });
    assert.equal(gapBatch.sealed, true);
    assert.equal(gapBatch.gapOnly, true);
    assert.ok(gapBatch.batch.gaps.some(g => g.reason === 'spool-batch-evicted-unacknowledged'));
    acknowledgeBatchReceipt(evSpool, gapBatch.batchId);
    assert.equal(isTerminalBoundaryAccounted(evSpool, 'ev-src'), true, 'Retirement succeeds once eviction omission is durably acknowledged');
  });

  test('[os-boundary] regression: scope-isolated gaps & deletion, partial token omissions, expiry replay watermark, and catalog budget enforcement', () => {
    const dir = makeTmp('sl-cat-reg-');
    const spoolDir = join(dir, 'spool');
    const dbPath = join(dir, 'cat.sqlite');
    const srcA = join(dir, 'fa.jsonl');
    const srcB = join(dir, 'fb.jsonl');

    writeFileSync(srcA, `${[
      JSON.stringify({ sessionId: 'shared-ses', eventId: 'a1', ts: '2026-12-28T10:00:00.000Z', eventType: 'model.request', model: 'gpt-5', inputTokens: 400 }),
      JSON.stringify({ sessionId: 'shared-ses', eventId: 'a2', ts: '2026-12-28T10:01:00.000Z', eventType: 'model.request', model: 'gpt-5', cacheReadTokens: 150 }),
      '{bad-json-scope-a',
    ].join('\n')}\n`);
    writeFileSync(srcB, `${JSON.stringify({ sessionId: 'shared-ses', eventId: 'b1', ts: '2026-12-28T10:00:00.000Z', eventType: 'turn.user', model: 'gpt-5', excerpt: 'Fleet B private excerpt' })}\n`);

    const batchA = ingestSessionSourceDelta({ spoolDir, sourceId: 'src-a', sourcePath: srcA, scopeKey: 'fleet-a', allowTextExcerpts: true });
    const batchB = ingestSessionSourceDelta({ spoolDir, sourceId: 'src-b', sourcePath: srcB, scopeKey: 'fleet-b', allowTextExcerpts: true });

    const cat = openSessionLogCatalog(dbPath);
    try {
      cat.compactBatch(batchA.batch);
      cat.compactBatch(batchB.batch);

      // Gaps are strictly scope-bound (fleet-b must not see fleet-a's invalid-source-json gap).
      assert.equal(cat.query({ scopeKey: 'fleet-a' }).gaps.length, 1);
      assert.equal(cat.query({ scopeKey: 'fleet-b' }).gaps.length, 0);

      // Partial token usage: inputTokens=400, outputTokens=null (NOT 0), cacheReadTokens=150 (NOT ignored), missingUsageEvents=2.
      const anA = cat.analytics({ scopeKey: 'fleet-a' });
      const m = anA.byModel.find(x => x.model === 'gpt-5');
      assert.equal(m.inputTokens, 400);
      assert.equal(m.outputTokens, null, 'Missing outputTokens must remain null, never 0');
      assert.equal(m.cacheReadTokens, 150, 'Cache-only usage must not be ignored');
      assert.equal(anA.omissions.missingUsageEvents, 2);

      // Deleting `shared-ses` in fleet-a must NOT delete or tombstone `shared-ses` in fleet-b.
      cat.deleteSession('shared-ses', { scopeKey: 'fleet-a' });
      assert.equal(cat.query({ scopeKey: 'fleet-a' }).events.length, 0);
      assert.equal(cat.query({ scopeKey: 'fleet-b', ftsQuery: 'Fleet' }).events.length, 1);

      // Pruning sets an expiry watermark so replaying expired events under a new batchId cannot resurrect them.
      const pr = cat.prune({ retentionDays: 1, scopeKey: 'fleet-b', nowMs: Date.parse('2027-01-05T00:00:00.000Z') });
      assert.equal(pr.expiredEvents, 1);
      const replayExpired = cat.compactBatch({ ...batchB.batch, batchId: 'slb-replay-expired' });
      assert.equal(replayExpired.skippedExpired, 1);
      assert.equal(cat.query({ scopeKey: 'fleet-b' }).events.length, 0);
    } finally {
      cat.close();
    }

    // Catalog storage budget defers acceptance when incoming batch cannot fit.
    const tinyCat = openSessionLogCatalog(':memory:', { maxBudgetBytes: 4096 });
    try {
      const bigSrc = join(dir, 'budget.jsonl');
      const many = [];
      for (let i = 0; i < 30; i++) {
        many.push(JSON.stringify({ sessionId: 'sb', eventId: `eb-${i}`, ts: new Date(Date.parse('2026-12-28T10:00:00.000Z') + i * 1000).toISOString(), eventType: 'turn.user' }));
      }
      const fixtureNowMs = Date.parse('2026-12-28T20:00:00.000Z');
      writeFileSync(bigSrc, `${many.join('\n')}\n`);
      const bigBatch = ingestSessionSourceDelta({ spoolDir, sourceId: 'budget-src', sourcePath: bigSrc, nowMs: fixtureNowMs });
      const res = tinyCat.compactBatch(bigBatch.batch, { nowMs: fixtureNowMs });
      assert.equal(res.accepted, false);
      assert.equal(res.reason, 'catalog-budget-exceeded');
    } finally {
      tinyCat.close();
    }

    // Additional regressions: api_key/api-key scrubbing, scrub-before-truncate, malformed numbers,
    // traversal batchId rejection, structured gap metadata, and non-destructive replay.
    const apiKeyEv = sanitizeSessionEvent({
      sessionId: 's-api', eventId: 'e-api', ts: '2026-12-28T16:00:00.000Z', eventType: 'model.request',
      inputTokens: '', outputTokens: ' ', cacheReadTokens: false, providerCostUsd: [],
      excerpt: `${'x'.repeat(1000)} ${['https://', 'demo:', 'pw_across_boundary', '@example.com/?api_key=k1&api-key=k2'].join('')}`,
    }, { sourceId: 'h-api', allowTextExcerpts: true });
    assert.equal(apiKeyEv.event.inputTokens, null);
    assert.equal(apiKeyEv.event.outputTokens, null);
    assert.equal(apiKeyEv.event.cacheReadTokens, null);
    assert.equal(apiKeyEv.event.providerCostUsd, null);
    assert.ok(!apiKeyEv.event.excerpt.includes('pw_across_boundary'));
    assert.ok(!apiKeyEv.event.excerpt.includes('k1'));
    assert.ok(!apiKeyEv.event.excerpt.includes('k2'));

    assert.throws(() => acknowledgeBatchReceipt(spoolDir, 'a/../../victim'), /Invalid batchId/u);

    // Structured gap metadata survives compaction and replay under a new batchId is non-destructive.
    const gCat = openSessionLogCatalog(':memory:', { maxBudgetBytes: 6144 });
    try {
      const gNowMs = Date.parse('2026-12-28T20:00:00.000Z');
      const gSrc = join(dir, 'gapmeta.jsonl');
      writeFileSync(gSrc, `${JSON.stringify({ sessionId: 'sg', eventId: 'g1', ts: '2026-12-28T16:00:00.000Z', eventType: 'turn.user' })}\n{bad-json\n`);
      const gBatch = ingestSessionSourceDelta({ spoolDir, sourceId: 'gap-src', sourcePath: gSrc, scopeKey: 's-meta', nowMs: gNowMs });
      const r1 = gCat.compactBatch(gBatch.batch, { nowMs: gNowMs });
      assert.equal(r1.accepted, true);
      const qg = gCat.query({ scopeKey: 's-meta' });
      assert.equal(qg.gaps[0].sourceGeneration, 1);
      assert.ok(Number.isInteger(qg.gaps[0].startOffset));
      assert.ok(Number.isInteger(qg.gaps[0].endOffset));

      // Replay exact same events under a fresh batchId: must NOT evict the existing event!
      const r2 = gCat.compactBatch({ ...gBatch.batch, batchId: 'slb-replay-nondestructive', gaps: [] }, { nowMs: gNowMs });
      assert.equal(r2.accepted, true);
      assert.equal(r2.budgetEvicted, 0);
      assert.equal(r2.skippedDuplicates, 1);
      assert.equal(gCat.query({ scopeKey: 's-meta' }).events.length, 1);
    } finally {
      gCat.close();
    }

    // Unicode-escaped secrets, multiline PEM inside headers, and Bearer/Basic KV assignments must never leak!
    const uniEv = sanitizeSessionEvent({
      sessionId: 's-uni', eventId: 'e-uni', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user',
      excerpt: '{"pass\\u0077ord":"super_secret_val"} \\u002d\\u002d\\u002d\\u002d\\u002dBEGIN PRIVATE KEY\\u002d\\u002d\\u002d\\u002d\\u002d body',
    }, { sourceId: 'h-uni', allowTextExcerpts: true });
    assert.equal(uniEv.ok, true);
    assert.ok(!uniEv.event.excerpt.includes('super_secret_val'));
    assert.ok(!uniEv.event.excerpt.includes('BEGIN PRIVATE KEY'));

    const pemBegin = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
    const pemEnd = ['-----END', 'PRIVATE', 'KEY-----'].join(' ');
    const pemHdrEv = sanitizeSessionEvent({
      sessionId: 's-pemhdr', eventId: 'e-pemhdr', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user',
      excerpt: `Authorization: ${pemBegin}\nMIIE_SECRET_PEM_BODY\n${pemEnd}\nok`,
    }, { sourceId: 'h-pemhdr', allowTextExcerpts: true });
    assert.equal(pemHdrEv.ok, true);
    assert.ok(!pemHdrEv.event.excerpt.includes('MIIE_SECRET_PEM_BODY'));

    const authKvEv = sanitizeSessionEvent({
      sessionId: 's-authkv', eventId: 'e-authkv', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user',
      excerpt: 'authorization=Bearer opaque-bearer-val; proxy=Basic opaque-basic-val',
    }, { sourceId: 'h-authkv', allowTextExcerpts: true });
    assert.equal(authKvEv.ok, true);
    assert.ok(!authKvEv.event.excerpt.includes('opaque-bearer-val'));
    assert.ok(!authKvEv.event.excerpt.includes('opaque-basic-val'));

    // YAML doubled single quotes and Python raw-string credential assignments must never leak!
    const yamlDoubledEv = sanitizeSessionEvent({
      sessionId: 's-yamlq', eventId: 'e-yamlq', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user',
      excerpt: "password: 'prefix''credential-tail'",
    }, { sourceId: 'h-yamlq', allowTextExcerpts: true });
    assert.equal(yamlDoubledEv.ok, true);
    assert.equal(yamlDoubledEv.event.redacted, true);
    assert.ok(!yamlDoubledEv.event.excerpt.includes('prefix'));
    assert.ok(!yamlDoubledEv.event.excerpt.includes('credential-tail'));

    const pyRawEv = sanitizeSessionEvent({
      sessionId: 's-pyraw', eventId: 'e-pyraw', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user',
      excerpt: 'password = r"RAW_PREFIX_CREDENTIAL"',
    }, { sourceId: 'h-pyraw', allowTextExcerpts: true });
    assert.equal(pyRawEv.ok, true);
    assert.equal(pyRawEv.event.redacted, true);
    assert.ok(!pyRawEv.event.excerpt.includes('RAW_PREFIX_CREDENTIAL'));

    const credMeta = sanitizeSessionEvent({
      sessionId: 's-cred', eventId: 'e-cred', ts: '2026-12-28T17:00:00.000Z', eventType: 'model.request',
      model: ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_'),
    }, { sourceId: 'h-cred', allowTextExcerpts: false });
    assert.equal(credMeta.ok, false);

    // Envelope machineId is projected identically to sanitized events (never persisting raw credentials).
    const mSrc = join(dir, 'mach.jsonl');
    writeFileSync(mSrc, `${JSON.stringify({ sessionId: 'sm', eventId: 'em1', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user' })}\n`);
    const mBatch = ingestSessionSourceDelta({ spoolDir, sourceId: 'mach-src', sourcePath: mSrc, machineId: 'Bearer secret-tok' });
    assert.equal(mBatch.batch.machineId, 'unknown');

    // Out-of-order older batch under tight budget must preserve newer existing history and drop older staged events.
    const oooCat = openSessionLogCatalog(':memory:', { maxBudgetBytes: 4096 });
    try {
      const newerSrc = join(dir, 'ooo-new.jsonl');
      const newerLines = [];
      for (let i = 0; i < 6; i++) {
        newerLines.push(JSON.stringify({ sessionId: 's-new', eventId: `e-new-${i}`, ts: `2026-12-28T18:00:0${i}.000Z`, eventType: 'turn.user' }));
      }
      writeFileSync(newerSrc, `${newerLines.join('\n')}\n`);
      const olderSrc = join(dir, 'ooo-old.jsonl');
      writeFileSync(olderSrc, [
        JSON.stringify({ sessionId: 's-old', eventId: 'e-old-0', ts: '2026-12-28T17:00:00.000Z', eventType: 'turn.user' }),
        JSON.stringify({ sessionId: 's-old', eventId: 'e-old-1', ts: '2026-12-28T17:00:01.000Z', eventType: 'turn.user' }),
      ].join('\n') + '\n');
      const oooNowMs = Date.parse('2026-12-28T20:00:00.000Z');
      const bNew = ingestSessionSourceDelta({ spoolDir, sourceId: 'ooo-new', sourcePath: newerSrc, scopeKey: 'ooo', nowMs: oooNowMs });
      const bOld = ingestSessionSourceDelta({ spoolDir, sourceId: 'ooo-old', sourcePath: olderSrc, scopeKey: 'ooo', nowMs: oooNowMs });
      assert.equal(oooCat.compactBatch(bNew.batch, { nowMs: oooNowMs }).accepted, true);
      const rOld = oooCat.compactBatch(bOld.batch, { nowMs: oooNowMs });
      assert.equal(rOld.accepted, true);
      assert.equal(rOld.budgetEvicted, 0, 'Older out-of-order batch must not evict newer existing event');
      const remainingIds = oooCat.query({ scopeKey: 'ooo' }).events.map(e => e.eventId);
      assert.deepEqual(remainingIds, ['e-new-0', 'e-new-1', 'e-new-2', 'e-new-3', 'e-new-4', 'e-new-5']);
    } finally {
      oooCat.close();
    }
  });
});
