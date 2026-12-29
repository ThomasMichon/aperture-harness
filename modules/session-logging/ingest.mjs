import { randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync,
  readSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { mergeVersionedState, readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { compressPayload, SESSION_LOG_SCHEMA_VERSION, sha256Hex } from './codec.mjs';

export const DEFAULT_PRODUCER_RETENTION_HOURS = 72;
export const DEFAULT_PRODUCER_BUDGET_BYTES = 64 * 1024 * 1024; // 64 MiB per device
export const DEFAULT_BATCH_MAX_BYTES = 512 * 1024; // 512 KiB uncompressed per sealed batch
const MAX_EXCERPT_CHARS = 1024;

const ALLOWED_EVENT_TYPES = new Set([
  'session.start', 'session.end', 'turn.user', 'turn.assistant', 'model.request',
  'tool.call', 'tool.result', 'checkpoint', 'error', 'compaction',
]);
const ALLOWED_OUTCOMES = new Set(['ok', 'failed', 'cancelled', 'degraded', 'unknown']);
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;

// Source-side secret and user-path scrubbers (applied strictly in memory before anything persists).
const COMPLETE_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gu;
const SCRUB_PATTERNS = [
  /\b(?:bearer|basic)\s+\S+/giu,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/gu,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/gu,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gu,
  COMPLETE_PRIVATE_KEY_RE,
  // Consume the entire remainder of an unmatched/truncated private-key block so key material never leaks.
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*/gu,
  /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/\s@]+@/gu,
  /([?&#](?:[^=&#\s]*(?:token|secret|password|passwd|pwd|apikey|auth|credential|sig|signature|cookie))=)[^&#\s]+/giu,
  /[A-Za-z]:[\\/]Users[\\/][^\s"'`]+/giu,
  /(?:^|[\s"'`=:(\/])\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/[^\s"'`]*)?/gu,
];

function ensurePrivateDir(dirPath) {
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (!existed && process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

export function scrubSessionExcerpt(rawText) {
  if (typeof rawText !== 'string' || rawText.length === 0) return { text: null, redacted: false };
  // Strip complete private-key blocks on a bounded prefix before excerpt truncation so long keys cannot leak.
  let redacted = rawText.length > 65_536;
  const bounded = rawText.slice(0, 65_536);
  COMPLETE_PRIVATE_KEY_RE.lastIndex = 0;
  const preScrubbed = bounded.replace(COMPLETE_PRIVATE_KEY_RE, () => {
    redacted = true;
    return '[REDACTED]';
  });
  let out = preScrubbed.slice(0, MAX_EXCERPT_CHARS);
  if (out.length < preScrubbed.length) redacted = true;
  for (const re of SCRUB_PATTERNS) {
    re.lastIndex = 0;
    const next = out.replace(re, (match, prefix) => {
      redacted = true;
      return typeof prefix === 'string' && prefix.length > 0 ? `${prefix}[REDACTED]` : '[REDACTED]';
    });
    out = next;
  }
  return { text: out, redacted };
}

function asSafeOptionalNumber(val) {
  if (val === undefined || val === null) return null;
  const n = Number(val);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}: expected safe identifier`);
  }
  return val;
}

/**
 * Projects a single raw source session event strictly into the sanitized allowlisted metadata shape.
 * OMITS raw tool arguments, tool output, attachments, environment snapshots, and binary fields.
 * Includes scrubbed text excerpts ONLY when `allowTextExcerpts === true`.
 */
export function sanitizeSessionEvent(raw, {
  sourceId,
  machineId = 'unknown',
  allowTextExcerpts = false,
} = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'invalid-shape' };
  }
  const eventType = typeof raw.eventType === 'string' ? raw.eventType : (typeof raw.type === 'string' ? raw.type : null);
  if (!eventType || !ALLOWED_EVENT_TYPES.has(eventType)) {
    return { ok: false, reason: 'unallowlisted-event-type' };
  }
  const sessionId = typeof raw.sessionId === 'string' && SAFE_ID_RE.test(raw.sessionId) ? raw.sessionId : null;
  const eventId = typeof raw.eventId === 'string' && SAFE_ID_RE.test(raw.eventId)
    ? raw.eventId
    : (typeof raw.id === 'string' && SAFE_ID_RE.test(raw.id) ? raw.id : null);
  const tsMs = typeof raw.ts === 'string' ? Date.parse(raw.ts) : (typeof raw.timestamp === 'string' ? Date.parse(raw.timestamp) : NaN);
  if (!sessionId || !eventId || !Number.isFinite(tsMs)) {
    return { ok: false, reason: 'missing-identity-or-timestamp' };
  }

  const outcome = typeof raw.outcome === 'string' && ALLOWED_OUTCOMES.has(raw.outcome) ? raw.outcome : 'ok';
  const model = typeof raw.model === 'string' && SAFE_ID_RE.test(raw.model) ? raw.model : null;
  const pricingBasis = typeof raw.pricingBasis === 'string' && SAFE_ID_RE.test(raw.pricingBasis) ? raw.pricingBasis : null;

  const event = {
    schemaVersion: SESSION_LOG_SCHEMA_VERSION,
    sourceId: assertSafeId(sourceId, 'sourceId'),
    machineId: typeof machineId === 'string' && SAFE_ID_RE.test(machineId) ? machineId : 'unknown',
    sessionId,
    eventId,
    ts: new Date(tsMs).toISOString(),
    eventType,
    outcome,
    model,
    durationMs: asSafeOptionalNumber(raw.durationMs),
    inputTokens: asSafeOptionalNumber(raw.inputTokens ?? raw.usage?.inputTokens),
    outputTokens: asSafeOptionalNumber(raw.outputTokens ?? raw.usage?.outputTokens),
    cacheReadTokens: asSafeOptionalNumber(raw.cacheReadTokens ?? raw.usage?.cacheReadTokens),
    // Keep provider-reported charges strictly distinct from estimates; missing values stay null (never 0).
    providerCostUsd: asSafeOptionalNumber(raw.providerCostUsd),
    estimatedCostUsd: asSafeOptionalNumber(raw.estimatedCostUsd),
    pricingBasis,
    sampled: Boolean(raw.sampled),
    // Preserve incoming redaction flags (e.g. when re-sanitizing on Gateway or when excerpts are denied).
    redacted: Boolean(raw.redacted),
    excerpt: null,
  };

  if (allowTextExcerpts && typeof raw.excerpt === 'string' && raw.excerpt.trim().length > 0) {
    const scrubbed = scrubSessionExcerpt(raw.excerpt);
    event.excerpt = scrubbed.text;
    event.redacted = event.redacted || scrubbed.redacted;
  }

  return { ok: true, event };
}

function cursorPath(spoolDir, sourceId) {
  const safeId = assertSafeId(sourceId, 'sourceId');
  const digest = sha256Hex(Buffer.from(safeId, 'utf8')).slice(0, 32);
  return join(spoolDir, 'cursors', `cur-${digest}.json`);
}

function batchesDir(spoolDir) {
  return join(spoolDir, 'batches');
}

function mergeIntervals(intervals) {
  const valid = intervals
    .filter(iv => Number.isFinite(iv.start) && Number.isFinite(iv.end) && iv.end >= iv.start)
    .sort((a, b) => a.start - b.start || a.end - b.end);
  if (valid.length === 0) return [];
  const merged = [{ start: valid[0].start, end: valid[0].end }];
  for (let i = 1; i < valid.length; i++) {
    const last = merged[merged.length - 1];
    if (valid[i].start <= last.end) {
      if (valid[i].end > last.end) last.end = valid[i].end;
    } else {
      merged.push({ start: valid[i].start, end: valid[i].end });
    }
  }
  return merged;
}

function readSourceFileIdentity(sourcePath, prefixLen = 256) {
  const st = statSync(sourcePath, { bigint: true });
  const size = Number(st.size);
  const ino = st.ino ? String(st.ino) : null;
  let headHash = null;
  let headBytes = 0;
  if (size > 0) {
    const toRead = Math.min(prefixLen > 0 ? prefixLen : 256, size);
    const fd = openSync(sourcePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(toRead);
      headBytes = readSync(fd, buf, 0, toRead, 0);
      if (headBytes > 0) headHash = sha256Hex(buf.subarray(0, headBytes)).slice(0, 32);
    } finally {
      closeSync(fd);
    }
  }
  return { size, ino, headHash, headBytes };
}

export function loadSourceCursor(spoolDir, sourceId) {
  const p = cursorPath(spoolDir, sourceId);
  if (!existsSync(p)) {
    return {
      schemaVersion: SESSION_LOG_SCHEMA_VERSION,
      sourceId: assertSafeId(sourceId, 'sourceId'),
      sourceGeneration: 1,
      byteOffset: 0,
      sourceIno: null,
      headHash: null,
      headBytes: 0,
      terminalPosition: null,
      terminalGeneration: null,
      acknowledgedThroughOffset: 0,
      acknowledgedRanges: [],
      evictedRanges: [],
      pendingGaps: [],
      gaps: [],
    };
  }
  return readVersionedState(p, { supportedVersion: SESSION_LOG_SCHEMA_VERSION, label: 'session-log cursor' });
}

function saveSourceCursor(spoolDir, sourceId, patch) {
  ensurePrivateDir(join(spoolDir, 'cursors'));
  const p = cursorPath(spoolDir, sourceId);
  const existing = loadSourceCursor(spoolDir, sourceId);
  const merged = mergeVersionedState(existing, patch, {
    supportedVersion: SESSION_LOG_SCHEMA_VERSION,
    label: 'session-log cursor',
  });
  writeVersionedStateAtomic(p, merged, {
    supportedVersion: SESSION_LOG_SCHEMA_VERSION,
    label: 'session-log cursor',
  });
  return merged;
}

/**
 * Records the terminal source position once an AHP session writer is quiescent so host `/state`
 * cleanup knows the exact boundary that must be accounted for before reclaiming files.
 */
export function markSourceTerminal({ spoolDir, sourceId, sourcePath, sourceGeneration = null } = {}) {
  const cur = loadSourceCursor(spoolDir, sourceId);
  const st = statSync(sourcePath);
  return saveSourceCursor(spoolDir, sourceId, {
    terminalPosition: st.size,
    terminalGeneration: sourceGeneration ?? cur.sourceGeneration,
  });
}

/**
 * Returns true ONLY once the terminal boundary for `terminalGeneration` is continuously covered
 * from offset 0 through `terminalPosition` by Gateway-acknowledged ranges, surviving un-evicted
 * spool batches, or durably acknowledged omission gaps (never permitting retirement after silent loss).
 */
export function isTerminalBoundaryAccounted(spoolDir, sourceId) {
  const cur = loadSourceCursor(spoolDir, sourceId);
  if (cur.terminalPosition === null || cur.terminalPosition === undefined) return false;
  if (cur.sourceGeneration !== cur.terminalGeneration) return false;
  if (cur.byteOffset < cur.terminalPosition) return false;
  if (cur.terminalPosition === 0) return (cur.pendingGaps || []).length === 0;

  const gen = cur.terminalGeneration;
  // Unforwarded eviction gaps mean lost data has not yet been durably accounted for.
  if ((cur.pendingGaps || []).some(g => (g.sourceGeneration ?? gen) === gen)) {
    return false;
  }

  const covered = [];
  if ((cur.acknowledgedThroughOffset || 0) > 0 && cur.sourceGeneration === gen) {
    covered.push({ start: 0, end: cur.acknowledgedThroughOffset });
  }
  for (const r of (cur.acknowledgedRanges || [])) {
    if (r && r.generation === gen) covered.push({ start: r.startOffset, end: r.endOffset });
  }
  for (const r of (cur.evictedRanges || [])) {
    if (r && r.generation === gen && r.acknowledged === true) {
      covered.push({ start: r.startOffset, end: r.endOffset });
    }
  }
  for (const item of listPendingBatches(spoolDir)) {
    try {
      const env = readVersionedState(item.fullPath, {
        supportedVersion: SESSION_LOG_SCHEMA_VERSION,
        label: 'session-log batch',
      });
      if (env.sourceId === cur.sourceId && env.sourceGeneration === gen && env.endOffset > env.startOffset) {
        covered.push({ start: env.startOffset, end: env.endOffset });
      }
    } catch { /* Ignore unreadable batch when computing coverage. */ }
  }

  const merged = mergeIntervals(covered);
  return merged.some(iv => iv.start <= 0 && iv.end >= cur.terminalPosition);
}

export function listPendingBatches(spoolDir) {
  const dir = batchesDir(spoolDir);
  if (!existsSync(dir)) return [];
  const items = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.json')) continue;
    const fullPath = join(dir, name);
    try {
      const st = statSync(fullPath);
      if (!st.isFile()) continue;
      items.push({ name, fullPath, size: st.size, mtimeMs: st.mtimeMs });
    } catch { /* Ignore vanished batch. */ }
  }
  items.sort((a, b) => a.mtimeMs - b.mtimeMs || a.name.localeCompare(b.name));
  return items;
}

function recordEvictedBatchGap(spoolDir, item) {
  let env = null;
  try {
    env = readVersionedState(item.fullPath, {
      supportedVersion: SESSION_LOG_SCHEMA_VERSION,
      label: 'session-log batch',
    });
  } catch { /* Best-effort metadata read before deletion. */ }
  rmSync(item.fullPath, { force: true });
  if (env && typeof env.sourceId === 'string' && SAFE_ID_RE.test(env.sourceId)) {
    const cur = loadSourceCursor(spoolDir, env.sourceId);
    const gap = {
      reason: 'spool-batch-evicted-unacknowledged',
      batchId: env.batchId,
      sourceGeneration: env.sourceGeneration ?? cur.sourceGeneration,
      startOffset: env.startOffset ?? 0,
      endOffset: env.endOffset ?? 0,
    };
    const evictedEntry = {
      batchId: env.batchId,
      generation: env.sourceGeneration ?? cur.sourceGeneration,
      startOffset: env.startOffset ?? 0,
      endOffset: env.endOffset ?? 0,
      acknowledged: false,
    };
    saveSourceCursor(spoolDir, env.sourceId, {
      pendingGaps: [...(cur.pendingGaps || []), gap].slice(-200),
      evictedRanges: [...(cur.evictedRanges || []), evictedEntry].slice(-200),
      gaps: [...(cur.gaps || []), gap].slice(-200),
    });
    return gap;
  }
  return null;
}

export function pruneProducerSpool(spoolDir, {
  nowMs = Date.now(),
  maxAgeHours = DEFAULT_PRODUCER_RETENTION_HOURS,
  maxBytes = DEFAULT_PRODUCER_BUDGET_BYTES,
  reserveBytes = 0,
} = {}) {
  const cutoffMs = nowMs - maxAgeHours * 3_600_000;
  const items = listPendingBatches(spoolDir);
  let totalBytes = items.reduce((s, i) => s + i.size, 0);
  const expiredBatchIds = [];
  const evictionGaps = [];
  const remaining = [];

  for (const item of items) {
    if (item.mtimeMs < cutoffMs) {
      try {
        const gap = recordEvictedBatchGap(spoolDir, item);
        if (gap) evictionGaps.push(gap);
        totalBytes -= item.size;
        expiredBatchIds.push(item.name.replace(/\.json$/u, ''));
      } catch {
        remaining.push(item);
      }
    } else {
      remaining.push(item);
    }
  }

  const targetMax = Math.max(0, maxBytes - reserveBytes);
  let idx = 0;
  while (totalBytes > targetMax && idx < remaining.length) {
    const item = remaining[idx++];
    try {
      const gap = recordEvictedBatchGap(spoolDir, item);
      if (gap) evictionGaps.push(gap);
      totalBytes -= item.size;
      expiredBatchIds.push(item.name.replace(/\.json$/u, ''));
    } catch { /* Continue checking older batches. */ }
  }

  return { expiredCount: expiredBatchIds.length, expiredBatchIds, evictionGaps, totalBytes };
}

function scanForLineTerminator(fd, fromOffset, fileSize) {
  const chunkSize = 64 * 1024;
  const buf = Buffer.allocUnsafe(chunkSize);
  let pos = fromOffset;
  while (pos < fileSize) {
    const toRead = Math.min(chunkSize, fileSize - pos);
    const n = readSync(fd, buf, 0, toRead, pos);
    if (n <= 0) break;
    const nl = buf.subarray(0, n).indexOf(0x0a);
    if (nl !== -1) return pos + nl;
    pos += n;
  }
  return -1;
}

/**
 * Incrementally reads new complete NDJSON records from an enrolled session source file,
 * scrubs them strictly in memory, seals one bounded Zstd delta batch in `spoolDir/batches/`,
 * and advances the crash-safe source cursor ONLY after the batch is durably persisted.
 * Also seals gap-only batches for malformed-only deltas, oversized omitted records, and
 * prior unacknowledged spool evictions so the catalog never silently misses lost ranges.
 */
export function ingestSessionSourceDelta({
  spoolDir,
  sourceId,
  sourcePath,
  machineId = 'unknown',
  scopeKey = 'default',
  sourceGeneration = null,
  allowTextExcerpts = false,
  maxBatchBytes = DEFAULT_BATCH_MAX_BYTES,
  maxSpoolBytes = DEFAULT_PRODUCER_BUDGET_BYTES,
  nowMs = Date.now(),
} = {}) {
  ensurePrivateDir(batchesDir(spoolDir));
  const cur = loadSourceCursor(spoolDir, sourceId);
  const ident = readSourceFileIdentity(sourcePath, cur.headBytes || 256);

  let effectiveGen = sourceGeneration ?? cur.sourceGeneration;
  let startOff = cur.byteOffset;
  const gaps = [...(cur.pendingGaps || [])];

  // Detect file rotation/replacement via explicit generation, size shrink, inode change, or head-prefix hash change.
  if (sourceGeneration !== null && sourceGeneration !== cur.sourceGeneration) {
    startOff = 0;
  } else if (cur.byteOffset > 0) {
    const inoChanged = Boolean(cur.sourceIno && ident.ino && ident.ino !== cur.sourceIno);
    const headChanged = Boolean(
      cur.headHash && ident.headHash && cur.headBytes > 0 && ident.size >= cur.headBytes && ident.headHash !== cur.headHash,
    );
    if (ident.size < cur.byteOffset || inoChanged || headChanged) {
      effectiveGen = (cur.sourceGeneration || 1) + 1;
      startOff = 0;
      gaps.push({
        reason: 'source-truncated-or-rotated',
        previousGeneration: cur.sourceGeneration,
        previousOffset: cur.byteOffset,
        newSize: ident.size,
      });
    }
  }

  let events = [];
  let omittedCount = 0;
  let nextOffset = startOff;
  let hasNewBytes = false;

  if (startOff < ident.size) {
    hasNewBytes = true;
    const fd = openSync(sourcePath, 'r');
    let completeChunk = null;
    try {
      const remainingBytes = ident.size - startOff;
      const toRead = Math.min(maxBatchBytes, remainingBytes);
      const buf = Buffer.allocUnsafe(toRead);
      const bytesRead = readSync(fd, buf, 0, toRead, startOff);
      const slice = buf.subarray(0, bytesRead);
      const lastNl = slice.lastIndexOf(0x0a);
      if (lastNl === -1) {
        if (bytesRead >= maxBatchBytes && startOff + bytesRead < ident.size) {
          // Single JSONL record exceeds maxBatchBytes: scan forward for its terminator and record an explicit omission.
          const termPos = scanForLineTerminator(fd, startOff + bytesRead, ident.size);
          if (termPos === -1) {
            return { sealed: false, reason: 'partial-record-pending', cursor: cur, gaps };
          }
          nextOffset = termPos + 1;
          omittedCount++;
          gaps.push({
            reason: 'oversized-source-record-omitted',
            sourceGeneration: effectiveGen,
            startOffset: startOff,
            endOffset: nextOffset,
            bytes: nextOffset - startOff,
          });
        } else {
          // Wait for partial record at EOF to complete; never advance cursor past an unterminated line.
          return { sealed: false, reason: 'partial-record-pending', cursor: cur, gaps };
        }
      } else {
        completeChunk = slice.subarray(0, lastNl + 1);
        nextOffset = startOff + completeChunk.length;
      }
    } finally {
      closeSync(fd);
    }

    if (completeChunk) {
      const lines = completeChunk.toString('utf8').split(/\r?\n/u);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let raw;
        try {
          raw = JSON.parse(trimmed);
        } catch {
          gaps.push({ reason: 'invalid-source-json' });
          continue;
        }
        const sanitized = sanitizeSessionEvent(raw, { sourceId, machineId, allowTextExcerpts });
        if (!sanitized.ok) {
          omittedCount++;
          continue;
        }
        events.push(sanitized.event);
      }
    }
  }

  // Nothing new AND no pending gaps to report.
  if (!hasNewBytes && gaps.length === 0) {
    return { sealed: false, reason: 'nothing-new', cursor: cur, gaps };
  }

  // Capture current identity for future rotation checks (re-read up to 256 bytes if starting fresh).
  const nextIdent = startOff === 0 ? readSourceFileIdentity(sourcePath, 256) : ident;
  const cursorIdentPatch = {
    sourceIno: nextIdent.ino ?? cur.sourceIno,
    headHash: nextIdent.headHash ?? cur.headHash,
    headBytes: nextIdent.headBytes || cur.headBytes || 0,
  };

  // Only skip sealing when there are zero valid events AND zero gaps to communicate to the catalog.
  if (events.length === 0 && gaps.length === 0) {
    const updatedCursor = saveSourceCursor(spoolDir, sourceId, {
      sourceGeneration: effectiveGen,
      byteOffset: nextOffset,
      ...cursorIdentPatch,
    });
    return { sealed: false, reason: 'all-omitted', omittedCount, gaps, cursor: updatedCursor };
  }

  const ndjson = events.length > 0
    ? Buffer.from(`${events.map(e => JSON.stringify(e)).join('\n')}\n`, 'utf8')
    : Buffer.alloc(0);
  const packed = compressPayload(ndjson);
  const batchId = `slb-${randomUUID()}`;
  const acknowledgedEvictionBatchIds = gaps
    .filter(g => g.reason === 'spool-batch-evicted-unacknowledged' && typeof g.batchId === 'string')
    .map(g => g.batchId);

  const batchEnvelope = {
    schemaVersion: SESSION_LOG_SCHEMA_VERSION,
    batchId,
    sourceId: assertSafeId(sourceId, 'sourceId'),
    sourceGeneration: effectiveGen,
    machineId,
    scopeKey: assertSafeId(scopeKey, 'scopeKey'),
    startOffset: startOff,
    endOffset: nextOffset,
    createdAt: new Date(nowMs).toISOString(),
    recordCount: events.length,
    omittedCount,
    gapOnly: events.length === 0,
    codec: packed.codec,
    uncompressedBytes: packed.uncompressedBytes,
    compressedBytes: packed.compressedBytes,
    payloadSha256: packed.sha256,
    gaps,
    acknowledgedEvictionBatchIds,
    payloadB64: packed.compressed.toString('base64'),
  };

  const batchPath = join(batchesDir(spoolDir), `${batchId}.json`);
  const approxBytes = Buffer.byteLength(JSON.stringify(batchEnvelope), 'utf8');
  const pruneRes = pruneProducerSpool(spoolDir, { nowMs, maxBytes: maxSpoolBytes, reserveBytes: approxBytes });

  // Persist sealed batch BEFORE advancing cursor (crash-safe progress).
  writeVersionedStateAtomic(batchPath, batchEnvelope, {
    supportedVersion: SESSION_LOG_SCHEMA_VERSION,
    label: 'session-log batch',
  });

  // Reload cursor after pruneProducerSpool so any brand-new eviction gaps created during prune are preserved in pendingGaps!
  const postPruneCur = loadSourceCursor(spoolDir, sourceId);
  const newEvictionGaps = (postPruneCur.pendingGaps || []).filter(g => !gaps.some(sent => sent.batchId && sent.batchId === g.batchId));
  const updatedCursor = saveSourceCursor(spoolDir, sourceId, {
    sourceGeneration: effectiveGen,
    byteOffset: nextOffset,
    ...cursorIdentPatch,
    pendingGaps: newEvictionGaps,
    gaps: [...(postPruneCur.gaps || []), ...gaps].slice(-200),
  });

  return {
    sealed: true,
    gapOnly: events.length === 0,
    batchId,
    batchPath,
    recordCount: events.length,
    omittedCount,
    codec: packed.codec,
    uncompressedBytes: packed.uncompressedBytes,
    compressedBytes: packed.compressedBytes,
    compressionRatio: packed.compressedBytes > 0 ? packed.uncompressedBytes / packed.compressedBytes : 1,
    evictedSpoolBatches: pruneRes.expiredCount,
    cursor: updatedCursor,
    batch: batchEnvelope,
  };
}

export function acknowledgeBatchReceipt(spoolDir, batchId) {
  const safeId = assertSafeId(batchId, 'batchId');
  const p = join(batchesDir(spoolDir), `${safeId}.json`);
  if (!existsSync(p)) return { reclaimed: false, reason: 'already-reclaimed' };
  const batch = readVersionedState(p, { supportedVersion: SESSION_LOG_SCHEMA_VERSION, label: 'session-log batch' });
  rmSync(p, { force: true });
  const cur = loadSourceCursor(spoolDir, batch.sourceId);
  const gen = batch.sourceGeneration ?? cur.sourceGeneration;
  const patch = {};

  if (batch.endOffset > batch.startOffset) {
    const existingRanges = (cur.acknowledgedRanges || []).filter(r => r && r.generation === gen);
    const otherRanges = (cur.acknowledgedRanges || []).filter(r => r && r.generation !== gen);
    const mergedGen = mergeIntervals([
      ...existingRanges.map(r => ({ start: r.startOffset, end: r.endOffset })),
      { start: batch.startOffset, end: batch.endOffset },
    ]).map(iv => ({ generation: gen, startOffset: iv.start, endOffset: iv.end }));
    patch.acknowledgedRanges = [...otherRanges, ...mergedGen].slice(-200);
    if (gen === cur.sourceGeneration) {
      const zeroCovered = mergedGen.find(r => r.startOffset <= 0);
      if (zeroCovered && zeroCovered.endOffset > (cur.acknowledgedThroughOffset || 0)) {
        patch.acknowledgedThroughOffset = zeroCovered.endOffset;
      }
    }
  }

  if (Array.isArray(batch.acknowledgedEvictionBatchIds) && batch.acknowledgedEvictionBatchIds.length > 0) {
    const ackSet = new Set(batch.acknowledgedEvictionBatchIds);
    patch.evictedRanges = (cur.evictedRanges || []).map(r => (
      r && ackSet.has(r.batchId) ? { ...r, acknowledged: true } : r
    ));
  }

  if (Object.keys(patch).length > 0) {
    saveSourceCursor(spoolDir, batch.sourceId, patch);
  }
  return { reclaimed: true, batchId: safeId };
}
