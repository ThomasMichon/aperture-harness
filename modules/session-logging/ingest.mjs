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
const SCRUB_PATTERNS = [
  /\b(?:bearer|basic)\s+\S+/giu,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/gu,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/gu,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gu,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gu,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/gu,
  /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/\s@]+@/gu,
  /([?&#](?:[^=&#\s]*(?:token|secret|password|passwd|pwd|apikey|auth|credential|sig|signature|cookie))=)[^&#\s]+/giu,
  /[A-Za-z]:[\\/]Users[\\/][^\s"'`]+/giu,
  /(?:^|[\s"'`=:(\/])\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/[^\s"'`]*)?/gu,
];

function ensurePrivateDir(dirPath) {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

export function scrubSessionExcerpt(rawText) {
  if (typeof rawText !== 'string' || rawText.length === 0) return { text: null, redacted: false };
  let out = rawText.slice(0, MAX_EXCERPT_CHARS);
  let redacted = out.length < rawText.length;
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
    redacted: false,
    excerpt: null,
  };

  if (allowTextExcerpts && typeof raw.excerpt === 'string' && raw.excerpt.trim().length > 0) {
    const scrubbed = scrubSessionExcerpt(raw.excerpt);
    event.excerpt = scrubbed.text;
    event.redacted = scrubbed.redacted;
  }

  return { ok: true, event };
}

function cursorPath(spoolDir, sourceId) {
  return join(spoolDir, 'cursors', `${assertSafeId(sourceId, 'sourceId').replaceAll(/[^A-Za-z0-9._-]/gu, '_')}.json`);
}

function batchesDir(spoolDir) {
  return join(spoolDir, 'batches');
}

export function loadSourceCursor(spoolDir, sourceId) {
  const p = cursorPath(spoolDir, sourceId);
  if (!existsSync(p)) {
    return {
      schemaVersion: SESSION_LOG_SCHEMA_VERSION,
      sourceId: assertSafeId(sourceId, 'sourceId'),
      sourceGeneration: 1,
      byteOffset: 0,
      terminalPosition: null,
      terminalGeneration: null,
      acknowledgedThroughOffset: 0,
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
 * Returns true ONLY once the terminal boundary is covered by a durable surviving sanitized batch
 * or Gateway acknowledgement (never allowing premature `/state` reclamation).
 */
export function isTerminalBoundaryAccounted(spoolDir, sourceId) {
  const cur = loadSourceCursor(spoolDir, sourceId);
  if (cur.terminalPosition === null || cur.terminalPosition === undefined) return false;
  if (cur.sourceGeneration !== cur.terminalGeneration) return false;
  return cur.byteOffset >= cur.terminalPosition;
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
  const remaining = [];

  for (const item of items) {
    if (item.mtimeMs < cutoffMs) {
      try {
        rmSync(item.fullPath, { force: true });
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
      rmSync(item.fullPath, { force: true });
      totalBytes -= item.size;
      expiredBatchIds.push(item.name.replace(/\.json$/u, ''));
    } catch { /* Continue checking older batches. */ }
  }

  return { expiredCount: expiredBatchIds.length, expiredBatchIds, totalBytes };
}

/**
 * Incrementally reads new complete NDJSON records from an enrolled session source file,
 * scrubs them strictly in memory, seals one bounded Zstd delta batch in `spoolDir/batches/`,
 * and advances the crash-safe source cursor ONLY after the batch is durably persisted.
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
  nowMs = Date.now(),
} = {}) {
  ensurePrivateDir(batchesDir(spoolDir));
  const cur = loadSourceCursor(spoolDir, sourceId);
  const st = statSync(sourcePath);

  let effectiveGen = sourceGeneration ?? cur.sourceGeneration;
  let startOff = cur.byteOffset;
  const gaps = [];

  // Detect file rotation or truncation cleanly without reusing stale byte offsets.
  if (sourceGeneration !== null && sourceGeneration !== cur.sourceGeneration) {
    startOff = 0;
  } else if (st.size < cur.byteOffset) {
    effectiveGen = (cur.sourceGeneration || 1) + 1;
    startOff = 0;
    gaps.push({ reason: 'source-truncated-or-rotated', previousOffset: cur.byteOffset, newSize: st.size });
  }

  if (startOff >= st.size) {
    return { sealed: false, reason: 'nothing-new', cursor: cur, gaps };
  }

  const fd = openSync(sourcePath, 'r');
  let completeChunk;
  try {
    const toRead = Math.min(maxBatchBytes, st.size - startOff);
    const buf = Buffer.allocUnsafe(toRead);
    const bytesRead = readSync(fd, buf, 0, toRead, startOff);
    const slice = buf.subarray(0, bytesRead);
    const lastNl = slice.lastIndexOf(0x0a);
    if (lastNl === -1) {
      // Wait for partial record to complete; never advance cursor past an unterminated line.
      return { sealed: false, reason: 'partial-record-pending', cursor: cur, gaps };
    }
    completeChunk = slice.subarray(0, lastNl + 1);
  } finally {
    closeSync(fd);
  }

  const lines = completeChunk.toString('utf8').split(/\r?\n/u);
  const events = [];
  let omittedCount = 0;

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

  const nextOffset = startOff + completeChunk.length;
  if (events.length === 0) {
    const updatedCursor = saveSourceCursor(spoolDir, sourceId, {
      sourceGeneration: effectiveGen,
      byteOffset: nextOffset,
      gaps: [...(cur.gaps || []), ...gaps].slice(-100),
    });
    return { sealed: false, reason: 'all-omitted', omittedCount, gaps, cursor: updatedCursor };
  }

  const ndjson = Buffer.from(`${events.map(e => JSON.stringify(e)).join('\n')}\n`, 'utf8');
  const packed = compressPayload(ndjson);
  const batchId = `slb-${randomUUID()}`;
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
    codec: packed.codec,
    uncompressedBytes: packed.uncompressedBytes,
    compressedBytes: packed.compressedBytes,
    payloadSha256: packed.sha256,
    gaps,
    payloadB64: packed.compressed.toString('base64'),
  };

  const batchPath = join(batchesDir(spoolDir), `${batchId}.json`);
  const approxBytes = Buffer.byteLength(JSON.stringify(batchEnvelope), 'utf8');
  pruneProducerSpool(spoolDir, { nowMs, reserveBytes: approxBytes });

  // Persist sealed batch BEFORE advancing cursor (crash-safe progress).
  writeVersionedStateAtomic(batchPath, batchEnvelope, {
    supportedVersion: SESSION_LOG_SCHEMA_VERSION,
    label: 'session-log batch',
  });

  const updatedCursor = saveSourceCursor(spoolDir, sourceId, {
    sourceGeneration: effectiveGen,
    byteOffset: nextOffset,
    gaps: [...(cur.gaps || []), ...gaps].slice(-100),
  });

  return {
    sealed: true,
    batchId,
    batchPath,
    recordCount: events.length,
    omittedCount,
    codec: packed.codec,
    uncompressedBytes: packed.uncompressedBytes,
    compressedBytes: packed.compressedBytes,
    compressionRatio: packed.compressedBytes > 0 ? packed.uncompressedBytes / packed.compressedBytes : 1,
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
  if (batch.sourceGeneration === cur.sourceGeneration && batch.endOffset > (cur.acknowledgedThroughOffset || 0)) {
    saveSourceCursor(spoolDir, batch.sourceId, { acknowledgedThroughOffset: batch.endOffset });
  }
  return { reclaimed: true, batchId: safeId };
}
