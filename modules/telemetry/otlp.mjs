import { randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import {
  defaultTelemetryStateDir, ensureWriterIdentity, listLocalSegments, loadJournalState,
  loadTelemetryConfig, pruneLocalJournal,
} from './journal.mjs';
import {
  ALLOWED_EVENT_ATTR_KEYS, ALLOWED_METRIC_LABEL_KEYS, isPriorityFailureRecord,
  normalizeMetricLabels, parseStoredTelemetryRecord, TELEMETRY_SCHEMA_VERSION,
} from './schema.mjs';

// Phase 6.2: VictoriaMetrics JSONL + VictoriaLogs JSONL + OTLP/HTTP JSON encoders,
// crash-safe Gateway Connector backfill shipping with persisted loss/gap accounting,
// and candidate-bound `stable-squawk` telemetry health verdicts.

export const DEFAULT_SHIP_MAX_RECORDS = 500;
export const DEFAULT_SHIP_MAX_BYTES = 256 * 1024;
const MAX_ACK_RESPONSE_BYTES = 256 * 1024;
const MAX_SHIP_GAPS = 100;
const SHIPPER_STATE_FILE = 'otlp-shipper-state.json';
const SHIP_PROCESS_QUEUES = new Map();

// Serialize read/scan/push/commit telemetry shipping per `stateDir` across BOTH overlapping
// async calls in one process and concurrent CLI processes via an exclusive lockfile.
async function withTelemetryShipLock(stateDir, fn, { timeoutMs = 30_000 } = {}) {
  const absDir = resolve(stateDir);
  const prev = SHIP_PROCESS_QUEUES.get(absDir) || Promise.resolve();
  const run = prev.then(async () => {
    const existed = existsSync(absDir);
    mkdirSync(absDir, { recursive: true, mode: 0o700 });
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(absDir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    const lockPath = join(absDir, '.shipper.lock');
    const reclaimPath = join(absDir, '.shipper.lock.reclaim');
    const lockToken = randomUUID();
    const deadline = Date.now() + timeoutMs;
    const isPidAlive = (pid) => {
      if (!Number.isInteger(pid) || pid <= 0) return false;
      try { process.kill(pid, 0); return true; } catch (e) { return e?.code === 'EPERM'; }
    };
    let acquired = false;
    while (!acquired) {
      try {
        const fd = openSync(lockPath, 'wx', 0o600);
        try {
          writeFileSync(fd, JSON.stringify({ pid: process.pid, token: lockToken, acquiredAt: new Date().toISOString() }), 'utf8');
        } finally {
          closeSync(fd);
        }
        acquired = true;
      } catch (err) {
        if (err?.code !== 'EEXIST') throw err;
        // Serialize stale-lock reclamation with an exclusive `.shipper.lock.reclaim` guard so two
        // racing CLI processes can NEVER unlink a newly acquired live replacement lock!
        let reclaimFd = null;
        try {
          reclaimFd = openSync(reclaimPath, 'wx', 0o600);
          try {
            const info = JSON.parse(readFileSync(lockPath, 'utf8'));
            if (!isPidAlive(info?.pid)) {
              rmSync(lockPath, { force: true });
            }
          } catch {
            try {
              const st = statSync(lockPath);
              if (Date.now() - st.mtimeMs > 10_000) rmSync(lockPath, { force: true });
            } catch { /* Vanished. */ }
          }
        } catch (recErr) {
          if (recErr?.code === 'EEXIST') {
            try {
              const rst = statSync(reclaimPath);
              if (Date.now() - rst.mtimeMs > 10_000) rmSync(reclaimPath, { force: true });
            } catch {}
          }
        } finally {
          if (reclaimFd !== null) {
            try { closeSync(reclaimFd); } catch {}
            try { rmSync(reclaimPath, { force: true }); } catch {}
          }
        }
        if (Date.now() >= deadline) {
          throw new Error(`Timed out acquiring telemetry shipper lock "${lockPath}"`);
        }
        await new Promise(r => setTimeout(r, 15));
      }
    }
    try {
      return await fn();
    } finally {
      try {
        const cur = JSON.parse(readFileSync(lockPath, 'utf8'));
        if (cur?.token === lockToken) rmSync(lockPath, { force: true });
      } catch {}
    }
  });
  const nextTail = run.catch(() => {});
  SHIP_PROCESS_QUEUES.set(absDir, nextTail);
  nextTail.then(() => {
    if (SHIP_PROCESS_QUEUES.get(absDir) === nextTail) {
      SHIP_PROCESS_QUEUES.delete(absDir);
    }
  });
  return run;
}
const AFFIRMATIVE_READINESS_EVENTS = new Set([
  'update.verified', 'service.ready', 'health.ok', 'maintain.complete', 'pilot.ready',
]);

function toUnixNanoString(isoTs) {
  const ms = Date.parse(isoTs);
  if (!Number.isFinite(ms)) return '0';
  return (BigInt(Math.trunc(ms)) * 1_000_000n).toString();
}

function toOtlpAnyValue(val) {
  if (typeof val === 'boolean') return { boolValue: val };
  if (typeof val === 'number') {
    return Number.isInteger(val) ? { intValue: String(val) } : { doubleValue: val };
  }
  return { stringValue: String(val) };
}

function toOtlpAttributes(obj) {
  if (!obj || typeof obj !== 'object') return [];
  const attrs = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null) continue;
    attrs.push({ key: k, value: toOtlpAnyValue(v) });
  }
  return attrs;
}

const SEVERITY_NUMBERS = Object.freeze({
  debug: 5,
  info: 9,
  warn: 13,
  error: 17,
  fatal: 21,
});

function buildValidatedMetricLabels(rec) {
  const raw = {};
  if (rec.labels && typeof rec.labels === 'object') {
    for (const [k, v] of Object.entries(rec.labels)) {
      if (ALLOWED_METRIC_LABEL_KEYS.has(k) && v !== undefined && v !== null) {
        raw[k] = v;
      }
    }
  }
  // Validate explicit labels first via the schema's strict low-cardinality normalizer.
  const safeLabels = normalizeMetricLabels(raw);
  // Validate implicit `component` and `release.track` through the exact same normalizer without overwriting explicit labels.
  if (rec.component && safeLabels.component === undefined) {
    try {
      Object.assign(safeLabels, normalizeMetricLabels({ component: rec.component }));
    } catch { /* Drop invalid implicit component label rather than creating unbounded series. */ }
  }
  if (rec.release?.track && safeLabels.track === undefined) {
    try {
      Object.assign(safeLabels, normalizeMetricLabels({ track: rec.release.track }));
    } catch { /* Drop invalid implicit track label rather than creating unbounded series. */ }
  }
  return safeLabels;
}

/**
 * Encodes allowlisted Phase 6.1 `metric` records into an OTLP/HTTP JSON ExportMetricsServiceRequest.
 * Strictly validates explicit and implicit labels through `normalizeMetricLabels` so high-cardinality
 * IDs can never enter VictoriaMetrics label series.
 */
export function encodeOtlpMetricsBatch(records, {
  machineId = 'unknown',
  writerId = 'unknown',
  serviceName = 'aperture-harness',
} = {}) {
  const metrics = [];
  for (const rec of records) {
    if (!rec || rec.kind !== 'metric') continue;
    const safeLabels = buildValidatedMetricLabels(rec);

    const point = {
      timeUnixNano: toUnixNanoString(rec.ts),
      attributes: toOtlpAttributes(safeLabels),
      asDouble: Number(rec.value),
    };

    if (rec.metricType === 'counter') {
      metrics.push({
        name: rec.metricName,
        sum: {
          dataPoints: [point],
          aggregationTemporality: 1, // DELTA
          isMonotonic: true,
        },
      });
    } else if (rec.metricType === 'histogram') {
      metrics.push({
        name: rec.metricName,
        histogram: {
          dataPoints: [{
            timeUnixNano: point.timeUnixNano,
            attributes: point.attributes,
            count: '1',
            sum: Number(rec.value),
            explicitBounds: [],
            bucketCounts: ['1'],
          }],
          aggregationTemporality: 1, // DELTA
        },
      });
    } else {
      metrics.push({
        name: rec.metricName,
        gauge: { dataPoints: [point] },
      });
    }
  }

  return {
    resourceMetrics: metrics.length > 0
      ? [{
        resource: {
          attributes: toOtlpAttributes({
            'service.name': serviceName,
            'host.id': machineId,
            'aperture.writer.id': writerId,
          }),
        },
        scopeMetrics: [{
          scope: { name: 'aperture.telemetry', version: String(TELEMETRY_SCHEMA_VERSION) },
          metrics,
        }],
      }]
      : [],
  };
}

/**
 * Encodes allowlisted Phase 6.1 `metric` records into VictoriaMetrics native JSONL import format
 * (`/api/v1/import`, avoiding protobuf requirements while preserving strict low-cardinality labels).
 */
export function encodeVictoriaMetricsJsonl(records, {
  machineId = 'unknown',
  writerId = 'unknown',
  serviceName = 'aperture-harness',
} = {}) {
  const lines = [];
  for (const rec of records) {
    if (!rec || rec.kind !== 'metric') continue;
    const tsMs = Date.parse(rec.ts);
    if (!Number.isFinite(tsMs)) continue;
    const safeLabels = buildValidatedMetricLabels(rec);
    const metric = {
      __name__: rec.metricName,
      service: serviceName,
      host_id: machineId,
      writer_id: writerId,
      ...safeLabels,
    };
    lines.push(JSON.stringify({ metric, values: [Number(rec.value)], timestamps: [Math.trunc(tsMs)] }));
  }
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

function buildFlatLogAttrs(rec) {
  const flatAttrs = {
    recordId: rec.recordId,
    component: rec.component,
    producer: rec.producer,
    eventType: rec.eventType,
    ...(rec.installationId ? { installationId: rec.installationId } : {}),
    ...(rec.outcome ? { outcome: rec.outcome } : {}),
    ...(rec.failureCode ? { failureCode: rec.failureCode } : {}),
    ...(rec.durationMs !== undefined ? { durationMs: rec.durationMs } : {}),
    ...(rec.release?.suite ? { 'release.suite': rec.release.suite } : {}),
    ...(rec.release?.track ? { 'release.track': rec.release.track } : {}),
    ...(rec.release?.revision ? { 'release.revision': rec.release.revision } : {}),
    ...(rec.release?.digest ? { 'release.digest': rec.release.digest } : {}),
    ...(rec.release?.generation !== undefined ? { 'release.generation': rec.release.generation } : {}),
  };
  if (rec.attrs && typeof rec.attrs === 'object') {
    for (const [k, v] of Object.entries(rec.attrs)) {
      if (ALLOWED_EVENT_ATTR_KEYS.has(k) && v !== undefined && v !== null) {
        flatAttrs[`attr.${k}`] = v;
      }
    }
  }
  return flatAttrs;
}

/**
 * Encodes allowlisted Phase 6.1 `event` records into VictoriaLogs native JSON-line format
 * (`/insert/jsonline`), avoiding protobuf requirements on VictoriaLogs v1.0.0 while retaining
 * full release identity (`suite`, `track`, `revision`, `digest`, `generation`) and structured attrs.
 */
export function encodeVictoriaLogsJsonl(records, {
  machineId = 'unknown',
  writerId = 'unknown',
  serviceName = 'aperture-harness',
} = {}) {
  const lines = [];
  for (const rec of records) {
    if (!rec || rec.kind !== 'event') continue;
    const flatAttrs = buildFlatLogAttrs(rec);
    lines.push(JSON.stringify({
      _time: rec.ts,
      _msg: `${rec.component}:${rec.eventType}`,
      severity: String(rec.severity || 'info'),
      'service.name': serviceName,
      'host.id': machineId,
      'aperture.writer.id': writerId,
      ...flatAttrs,
    }));
  }
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

/**
 * Encodes allowlisted Phase 6.1 `event` records into an OTLP/HTTP JSON ExportLogsServiceRequest
 * for an OTLP-JSON-capable collector. Strictly filters attributes through `ALLOWED_EVENT_ATTR_KEYS`
 * and exports full release identity (`suite`, `track`, `revision`, `digest`, `generation`).
 */
export function encodeOtlpLogsBatch(records, {
  machineId = 'unknown',
  writerId = 'unknown',
  serviceName = 'aperture-harness',
} = {}) {
  const logRecords = [];
  for (const rec of records) {
    if (!rec || rec.kind !== 'event') continue;
    const flatAttrs = buildFlatLogAttrs(rec);
    logRecords.push({
      timeUnixNano: toUnixNanoString(rec.ts),
      severityNumber: SEVERITY_NUMBERS[rec.severity] || 9,
      severityText: String(rec.severity || 'info').toUpperCase(),
      body: { stringValue: `${rec.component}:${rec.eventType}` },
      attributes: toOtlpAttributes(flatAttrs),
    });
  }

  return {
    resourceLogs: logRecords.length > 0
      ? [{
        resource: {
          attributes: toOtlpAttributes({
            'service.name': serviceName,
            'host.id': machineId,
            'aperture.writer.id': writerId,
          }),
        },
        scopeLogs: [{
          scope: { name: 'aperture.telemetry', version: String(TELEMETRY_SCHEMA_VERSION) },
          logRecords,
        }],
      }]
      : [],
  };
}

function loadShipperState(stateDir) {
  const p = join(stateDir, SHIPPER_STATE_FILE);
  if (!existsSync(p)) {
    return {
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      destinations: {},
    };
  }
  return readVersionedState(p, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'otlp-shipper-state' });
}

function saveShipperState(stateDir, doc) {
  const p = join(stateDir, SHIPPER_STATE_FILE);
  writeVersionedStateAtomic(p, doc, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'otlp-shipper-state',
  });
}

const SECRET_URL_PARAM_RE = /(?:token|secret|key|pass|auth|sig|cred|pwd|session|cookie)/iu;

function assertSafeTelemetryEndpointUrl(rawUrl, label) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new Error(`${label} is required for telemetry shipping`);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label} must use http: or https: scheme`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials in URL; pass authHeader instead`);
  }
  if (parsed.hash) {
    throw new Error(`${label} must not include a URL fragment`);
  }
  for (const key of parsed.searchParams.keys()) {
    if (SECRET_URL_PARAM_RE.test(key)) {
      throw new Error(`${label} must not pass secret query parameter "${key}"; use authHeader instead`);
    }
  }
  const sortedParams = [...parsed.searchParams.entries()].sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  const canonicalQuery = sortedParams.length > 0
    ? `?${sortedParams.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&')}`
    : '';
  return `${parsed.origin}${parsed.pathname}${canonicalQuery}`;
}

async function readBoundedResponseText(res, kind, maxBytes = MAX_ACK_RESPONSE_BYTES) {
  const clHeader = typeof res.headers?.get === 'function' ? res.headers.get('content-length') : null;
  if (clHeader !== null && clHeader !== undefined && clHeader !== '') {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error(`Telemetry ${kind} acknowledgement body exceeded ${maxBytes} bytes (Content-Length: ${declared})`);
    }
  }
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += buf.length;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`Telemetry ${kind} acknowledgement body exceeded ${maxBytes} bytes`);
        }
        chunks.push(buf);
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    return Buffer.concat(chunks, total).toString('utf8');
  }
  const text = typeof res.text === 'function' ? await res.text() : '';
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`Telemetry ${kind} acknowledgement body exceeded ${maxBytes} bytes`);
  }
  return text;
}

async function inspectOtlpPartialSuccess(res, kind) {
  // Stream acknowledgement with an explicit byte cap so oversized 2xx responses can never breach
  // the host memory budget and remain retryable on overflow/disconnect.
  const text = await readBoundedResponseText(res, kind, MAX_ACK_RESPONSE_BYTES);
  const trimmed = text.trim();
  if (!trimmed) return null;
  const contentType = typeof res.headers?.get === 'function' ? String(res.headers.get('content-type') || '').toLowerCase() : '';
  const expectsJson = contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[');
  if (!expectsJson) return null;
  let body;
  try {
    body = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`Malformed JSON in ${kind} telemetry acknowledgement: ${err?.message || 'parse error'}`);
  }
  if (!body || typeof body !== 'object') return null;
  const ps = body.partialSuccess;
  if (!ps || typeof ps !== 'object') return null;
  const rejected = Number(kind === 'metric' ? ps.rejectedDataPoints : ps.rejectedLogRecords) || 0;
  if (rejected > 0) {
    // Keep strictly classified rejection reason and count (never persist untrusted collector free text).
    return {
      reason: `otlp-partial-rejection-${kind}`,
      rejectedCount: rejected,
    };
  }
  return null;
}

function mergeBoundedGaps(existing, added) {
  const out = Array.isArray(existing) ? [...existing] : [];
  for (const g of (added || [])) {
    if (out.length >= MAX_SHIP_GAPS) break;
    out.push(g);
  }
  return out;
}

async function postWithDeadline({ fetchImpl, url, headers, body, kind, timeoutMs }) {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error(`Telemetry ${kind} push timed out after ${timeoutMs} ms`));
  }, timeoutMs);
  timer.unref();
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body,
      redirect: 'error',
      signal: controller.signal,
    });
    if (!res.ok) {
      try { await res.body?.cancel?.(); } catch {}
      controller.abort();
      throw new Error(`${kind} push failed with HTTP ${res.status}`);
    }
    const psGap = await Promise.race([
      inspectOtlpPartialSuccess(res, kind),
      new Promise((_resolve, reject) => {
        if (controller.signal.aborted) {
          reject(controller.signal.reason || new Error(`Telemetry ${kind} response read timed out`));
        } else {
          controller.signal.addEventListener(
            'abort',
            () => reject(controller.signal.reason || new Error(`Telemetry ${kind} response read timed out`)),
            { once: true },
          );
        }
      }),
    ]);
    return { psGap };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Ships bounded local NDJSON journal batches + backfill over authenticated Gateway Connector
 * HTTP endpoints (`metricsFormat: 'vm-jsonl'` -> VictoriaMetrics `/api/v1/import`,
 * `logsFormat: 'vl-jsonl'` -> VictoriaLogs `/insert/jsonline`; OTLP JSON optional for collectors).
 * - Honors telemetry opt-out and enforces `cfg.localRetentionDays` (segment + per-record) before exporting.
 * - Reports evidence gaps only for genuine unshipped losses (dropped records, unread gaps, missing unshipped
 *   segments, abandoned unterminated tails, invalid records) and persists gaps + N+1 loss fields atomically.
 * - Applies an abortable deadline across both HTTP requests and response-body reads.
 */
export async function shipJournalBackfill(opts = {}) {
  const stateDir = opts.stateDir || defaultTelemetryStateDir();
  return withTelemetryShipLock(stateDir, () => shipJournalBackfillLocked({ ...opts, stateDir }));
}

async function shipJournalBackfillLocked({
  stateDir = defaultTelemetryStateDir(),
  machineId = 'unknown',
  metricsEndpoint,
  logsEndpoint,
  metricsFormat = 'vm-jsonl',
  logsFormat = 'vl-jsonl',
  authHeader = null,
  maxRecords = DEFAULT_SHIP_MAX_RECORDS,
  maxBytes = DEFAULT_SHIP_MAX_BYTES,
  timeoutMs = 30_000,
  clearObservationGaps = false,
  fetchImpl = globalThis.fetch,
  nowMs = Date.now(),
} = {}) {
  // Strictly honor operator telemetry opt-out before reading local segments or contacting any endpoint.
  const cfg = loadTelemetryConfig(stateDir);
  if (cfg.enabled === false) {
    return {
      shipped: false,
      reason: 'telemetry-disabled',
      metricCount: 0,
      logCount: 0,
      gaps: [],
    };
  }
  if (!metricsEndpoint || !logsEndpoint) {
    throw new Error('Both metricsEndpoint and logsEndpoint are required for telemetry shipping');
  }
  const safeMetricsKey = assertSafeTelemetryEndpointUrl(metricsEndpoint, 'metricsEndpoint');
  const safeLogsKey = assertSafeTelemetryEndpointUrl(logsEndpoint, 'logsEndpoint');
  if (!Number.isInteger(maxRecords) || maxRecords < 1) {
    throw new Error(`Invalid maxRecords budget: expected positive integer (got ${String(maxRecords)})`);
  }
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error(`Invalid maxBytes budget: expected positive integer (got ${String(maxBytes)})`);
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch implementation is required for telemetry shipping');
  }

  const safeTimeoutMs = Number.isFinite(timeoutMs) && timeoutMs >= 100 ? Math.floor(timeoutMs) : 30_000;
  const retentionCutoffMs = nowMs - ((cfg.localRetentionDays || 7) * 86_400_000);

  // Enforce local age retention policy (`localRetentionDays`) before scanning segments so expired records are never exported.
  pruneLocalJournal(stateDir, { nowMs, ageOnly: true });

  const identity = ensureWriterIdentity(stateDir);
  const journalState = loadJournalState(stateDir);
  const destKey = `${safeMetricsKey}|${safeLogsKey}`;
  const state = loadShipperState(stateDir);
  const destState = state.destinations?.[destKey] || {
    shippedOffsets: {},
    metricOffsets: null,
    logOffsets: null,
    knownSegmentSizes: {},
    shippedRecords: 0,
    lastShippedAt: null,
    checkpointedLoss: { droppedCount: 0, evictedSegments: 0, unreadGapCount: 0 },
    pendingGaps: [],
  };
  const legacyOffsets = { ...(destState.shippedOffsets || {}) };
  const prevMetricOffsets = destState.metricOffsets && typeof destState.metricOffsets === 'object'
    ? { ...destState.metricOffsets }
    : { ...legacyOffsets };
  const prevLogOffsets = destState.logOffsets && typeof destState.logOffsets === 'object'
    ? { ...destState.logOffsets }
    : { ...legacyOffsets };
  const prevKnownSizes = { ...(destState.knownSegmentSizes || {}) };
  const prevKnownDays = { ...(destState.knownSegmentDays || {}) };
  const prevLoss = destState.checkpointedLoss || { droppedCount: 0, evictedSegments: 0, unreadGapCount: 0 };

  const segments = listLocalSegments(stateDir);
  const survivingNames = new Set(segments.map(s => s.name));
  const newestSegName = segments.length > 0 ? segments[segments.length - 1].name : null;
  const todayUtc = new Date(nowMs).toISOString().slice(0, 10).replaceAll('-', '');

  const newGaps = [];
  const curDropped = journalState.droppedCount || 0;
  const curEvicted = journalState.evictedSegments || 0;
  const curUnread = journalState.unreadGapCount || 0;

  if (curDropped > (prevLoss.droppedCount || 0)) {
    newGaps.push({ reason: 'journal-dropped-records', delta: curDropped - (prevLoss.droppedCount || 0) });
  }
  if (curUnread > (prevLoss.unreadGapCount || 0)) {
    newGaps.push({ reason: 'journal-unread-gaps', delta: curUnread - (prevLoss.unreadGapCount || 0) });
  }
  // Because local segments remain appendable for backdated records, conservatively report any
  // vanished tracked segment as potentially unshipped unless the writer recorded a sealed final size
  // proving both streams acknowledged every byte prior to eviction.
  const closedFinalSizes = journalState.closedSegmentFinalSizes && typeof journalState.closedSegmentFinalSizes === 'object'
    ? journalState.closedSegmentFinalSizes
    : {};
  const allTrackedNames = new Set([...Object.keys(prevMetricOffsets), ...Object.keys(prevLogOffsets)]);
  let vanishedFullyShipped = 0;
  let vanishedUnshipped = 0;
  for (const prevName of allTrackedNames) {
    if (!survivingNames.has(prevName)) {
      const mOff = prevMetricOffsets[prevName] ?? 0;
      const lOff = prevLogOffsets[prevName] ?? 0;
      const sealedSize = closedFinalSizes[prevName];
      const verifiedFullyShipped = Number.isInteger(sealedSize) && sealedSize >= 0 && mOff >= sealedSize && lOff >= sealedSize;
      if (!verifiedFullyShipped) {
        vanishedUnshipped++;
        newGaps.push({ segment: prevName, reason: 'missing-unshipped-segment' });
      } else {
        vanishedFullyShipped++;
      }
    }
  }
  const evictedDelta = curEvicted - (prevLoss.evictedSegments || 0);
  if (evictedDelta > vanishedFullyShipped + vanishedUnshipped) {
    newGaps.push({ reason: 'journal-evicted-unseen-segments', delta: evictedDelta - vanishedFullyShipped - vanishedUnshipped });
  }

  const metricRecords = [];
  const logRecords = [];
  const nextMetricOffsets = {};
  const nextLogOffsets = {};
  const nextKnownSizes = {};
  const nextKnownDays = {};
  let totalScannedBytes = 0;
  let totalRecords = 0;
  let oversizedSegment = null;

  for (const seg of segments) {
    nextKnownSizes[seg.name] = seg.size;
    if (seg.day) nextKnownDays[seg.name] = seg.day;
    const prevM = Number.isInteger(prevMetricOffsets[seg.name]) && prevMetricOffsets[seg.name] >= 0 ? prevMetricOffsets[seg.name] : 0;
    const prevL = Number.isInteger(prevLogOffsets[seg.name]) && prevLogOffsets[seg.name] >= 0 ? prevLogOffsets[seg.name] : 0;
    const startOff = Math.min(prevM, prevL);
    if (startOff >= seg.size) {
      nextMetricOffsets[seg.name] = Math.max(prevM, seg.size);
      nextLogOffsets[seg.name] = Math.max(prevL, seg.size);
      continue;
    }
    if (totalRecords >= maxRecords || totalScannedBytes >= maxBytes) {
      nextMetricOffsets[seg.name] = prevM;
      nextLogOffsets[seg.name] = prevL;
      continue;
    }

    // Read ONLY a bounded byte window from `startOff` (never loading multi-MiB segments into memory).
    const remainingBudget = Math.max(0, maxBytes - totalScannedBytes);
    const toRead = Math.min(remainingBudget, seg.size - startOff);
    let slice;
    let fd = null;
    try {
      fd = openSync(seg.fullPath, 'r');
      const buf = Buffer.allocUnsafe(toRead);
      const n = readSync(fd, buf, 0, toRead, startOff);
      slice = buf.subarray(0, n);
    } catch {
      newGaps.push({ segment: seg.name, reason: 'read-error' });
      nextMetricOffsets[seg.name] = prevM;
      nextLogOffsets[seg.name] = prevL;
      continue;
    } finally {
      if (fd !== null) { try { closeSync(fd); } catch { /* Best-effort close. */ } }
    }

    let pos = 0;
    let consumed = 0;
    while (pos < slice.length && totalRecords < maxRecords && totalScannedBytes < maxBytes) {
      const nl = slice.indexOf(0x0a, pos);
      if (nl === -1) {
        const unscanned = slice.length - pos;
        totalScannedBytes += unscanned;
        const reachedSegmentEof = startOff + slice.length >= seg.size;
        if (pos === 0 && totalRecords === 0 && toRead >= maxBytes && !reachedSegmentEof) {
          oversizedSegment = seg.name;
        } else if (reachedSegmentEof && unscanned > 0 && (seg.name !== newestSegName || (seg.mtimeMs && seg.mtimeMs < nowMs - 60_000))) {
          newGaps.push({ segment: seg.name, reason: 'unterminated-journal-tail', bytes: unscanned });
          // Advance consumed past the classified abandoned tail so it is not re-reported on every run!
          consumed = slice.length;
        }
        break;
      }
      const lineStartAbs = startOff + pos;
      const lineBuf = slice.subarray(pos, nl);
      const lineLen = (nl - pos) + 1;
      totalScannedBytes += lineLen;
      consumed = nl + 1;
      pos = nl + 1;

      const trimmed = lineBuf.toString('utf8').trim();
      if (!trimmed) continue;
      const parsed = parseStoredTelemetryRecord(trimmed);
      if (!parsed.ok) {
        if (lineStartAbs >= Math.max(prevM, prevL)) {
          newGaps.push({ segment: seg.name, reason: parsed.reason });
        }
        continue;
      }
      const recTsMs = Date.parse(parsed.record.ts);
      if (Number.isFinite(recTsMs) && recTsMs < retentionCutoffMs) {
        const unshippedForStream = (parsed.record.kind === 'metric' && lineStartAbs >= prevM)
          || (parsed.record.kind === 'event' && lineStartAbs >= prevL);
        if (unshippedForStream) {
          newGaps.push({ segment: seg.name, reason: 'expired-before-ship' });
        }
        continue;
      }
      // Enqueue each stream ONLY for offsets not yet acknowledged by that stream's own cursor!
      if (parsed.record.kind === 'metric' && lineStartAbs >= prevM) {
        metricRecords.push(parsed.record);
        totalRecords++;
      } else if (parsed.record.kind === 'event' && lineStartAbs >= prevL) {
        logRecords.push(parsed.record);
        totalRecords++;
      }
    }
    const endAbs = startOff + consumed;
    nextMetricOffsets[seg.name] = Math.max(prevM, endAbs);
    nextLogOffsets[seg.name] = Math.max(prevL, endAbs);
  }

  const nextOffsets = {};
  for (const seg of segments) {
    nextOffsets[seg.name] = Math.min(nextMetricOffsets[seg.name] ?? 0, nextLogOffsets[seg.name] ?? 0);
  }

  // Preserve unknown compatible N+1 fields inside checkpointedLoss.
  const nextCheckpointedLoss = {
    ...prevLoss,
    droppedCount: curDropped,
    evictedSegments: curEvicted,
    unreadGapCount: curUnread,
  };
  const persistedGaps = clearObservationGaps
    ? mergeBoundedGaps([], newGaps)
    : mergeBoundedGaps(destState.pendingGaps || [], newGaps);

  if (oversizedSegment && metricRecords.length === 0 && logRecords.length === 0) {
    return {
      shipped: false,
      reason: 'record-exceeds-max-bytes',
      segment: oversizedSegment,
      maxBytes,
      metricCount: 0,
      logCount: 0,
      gaps: persistedGaps,
    };
  }

  const baseHeaders = {
    ...(authHeader ? { authorization: authHeader } : {}),
  };

  if (metricRecords.length === 0 && logRecords.length === 0) {
    const stateChanged = JSON.stringify(prevMetricOffsets) !== JSON.stringify(nextMetricOffsets)
      || JSON.stringify(prevLogOffsets) !== JSON.stringify(nextLogOffsets)
      || JSON.stringify(prevLoss) !== JSON.stringify(nextCheckpointedLoss)
      || JSON.stringify(destState.pendingGaps || []) !== JSON.stringify(persistedGaps);
    if (stateChanged) {
      saveShipperState(stateDir, {
        ...state,
        schemaVersion: TELEMETRY_SCHEMA_VERSION,
        destinations: {
          ...(state.destinations || {}),
          [destKey]: {
            ...destState,
            shippedOffsets: nextOffsets,
            metricOffsets: nextMetricOffsets,
            logOffsets: nextLogOffsets,
            knownSegmentSizes: nextKnownSizes,
            knownSegmentDays: nextKnownDays,
            checkpointedLoss: nextCheckpointedLoss,
            pendingGaps: persistedGaps,
          },
        },
      });
    }
    return {
      shipped: false,
      reason: 'nothing-new',
      metricCount: 0,
      logCount: 0,
      gaps: persistedGaps,
    };
  }

  let rejectedMetrics = 0;
  let rejectedLogs = 0;
  let runningGaps = persistedGaps;
  let runningShipped = destState.shippedRecords || 0;
  let runningRejected = destState.rejectedRecords || 0;

  if (metricRecords.length > 0) {
    const isVmJsonl = metricsFormat === 'vm-jsonl';
    const body = isVmJsonl
      ? encodeVictoriaMetricsJsonl(metricRecords, { machineId, writerId: identity.writerId })
      : JSON.stringify(encodeOtlpMetricsBatch(metricRecords, { machineId, writerId: identity.writerId }));
    const { psGap } = await postWithDeadline({
      fetchImpl,
      url: metricsEndpoint,
      headers: { ...baseHeaders, 'content-type': isVmJsonl ? 'application/x-ndjson' : 'application/json' },
      body,
      kind: 'metric',
      timeoutMs: safeTimeoutMs,
    });
    if (psGap) {
      rejectedMetrics = psGap.rejectedCount;
      runningGaps = mergeBoundedGaps(runningGaps, [psGap]);
    }
    const acceptedM = Math.max(0, metricRecords.length - rejectedMetrics);
    runningShipped += acceptedM;
    runningRejected += rejectedMetrics;

    // Immediately persist metricOffsets + partial rejection gaps/counts after metrics 2xx ACK
    // so a subsequent logs failure NEVER resends acknowledged metric samples or drops rejection evidence!
    saveShipperState(stateDir, {
      ...state,
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      destinations: {
        ...(state.destinations || {}),
        [destKey]: {
          ...destState,
          shippedOffsets: legacyOffsets,
          metricOffsets: nextMetricOffsets,
          logOffsets: prevLogOffsets,
          knownSegmentSizes: nextKnownSizes,
          knownSegmentDays: nextKnownDays,
          checkpointedLoss: nextCheckpointedLoss,
          pendingGaps: runningGaps,
          shippedRecords: runningShipped,
          rejectedRecords: runningRejected,
          lastShippedAt: new Date(nowMs).toISOString(),
        },
      },
    });
  }

  if (logRecords.length > 0) {
    const isVlJsonl = logsFormat === 'vl-jsonl';
    const body = isVlJsonl
      ? encodeVictoriaLogsJsonl(logRecords, { machineId, writerId: identity.writerId })
      : JSON.stringify(encodeOtlpLogsBatch(logRecords, { machineId, writerId: identity.writerId }));
    const { psGap } = await postWithDeadline({
      fetchImpl,
      url: logsEndpoint,
      headers: { ...baseHeaders, 'content-type': isVlJsonl ? 'application/stream+json' : 'application/json' },
      body,
      kind: 'log',
      timeoutMs: safeTimeoutMs,
    });
    if (psGap) {
      rejectedLogs = psGap.rejectedCount;
      runningGaps = mergeBoundedGaps(runningGaps, [psGap]);
    }
    const acceptedL = Math.max(0, logRecords.length - rejectedLogs);
    runningShipped += acceptedL;
    runningRejected += rejectedLogs;
  }

  const acceptedMetrics = Math.max(0, metricRecords.length - rejectedMetrics);
  const acceptedLogs = Math.max(0, logRecords.length - rejectedLogs);

  // Commit final unified shipper cursors + persisted gaps atomically after all active streams ACKed 2xx.
  saveShipperState(stateDir, {
    ...state,
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    destinations: {
      ...(state.destinations || {}),
      [destKey]: {
        ...destState,
        shippedOffsets: nextOffsets,
        metricOffsets: nextMetricOffsets,
        logOffsets: nextLogOffsets,
        knownSegmentSizes: nextKnownSizes,
        knownSegmentDays: nextKnownDays,
        checkpointedLoss: nextCheckpointedLoss,
        pendingGaps: runningGaps,
        shippedRecords: runningShipped,
        rejectedRecords: runningRejected,
        lastShippedAt: new Date(nowMs).toISOString(),
      },
    },
  });

  return {
    shipped: true,
    metricCount: acceptedMetrics,
    logCount: acceptedLogs,
    rejectedMetrics,
    rejectedLogs,
    bytesShipped: totalScannedBytes,
    gaps: runningGaps,
  };
}

/**
 * Evaluates candidate-bound pilot health from authenticated live Gateway telemetry observations
 * and emits a Gantry-compatible `squawk` verdict for automated `stable-squawk` promotion gating.
 * - Matches exact artifact identity (`candidateRevision`, `track`, and when supplied `candidateSuite` / `candidateDigest`).
 * - Applies observation-window bounds (`sinceMs` / `maxAgeMs`) consistently to BOTH failures and readiness.
 * - Authenticates the telemetry sender strictly from trusted transport metadata (`resolvePilotId` or
 *   `rec._authenticatedSender` / `rec.authenticatedSender` checked against `trustedPilots`), NEVER trusting
 *   producer-supplied payload `installationId` / `machineId` fields alone.
 * - Excludes archive-only or unknown provenance from authorizing promotion (`visions/telemetry.md`).
 */
export function evaluateCandidateTelemetryHealth(records, {
  candidateRevision,
  candidateSuite = null,
  candidateDigest = null,
  track = 'current',
  minPilots = 1,
  gaps = [],
  trustedPilots = null,
  resolvePilotId = null,
  nowMs = Date.now(),
  maxAgeMs = 24 * 3_600_000,
  sinceMs = null,
} = {}) {
  if (typeof candidateRevision !== 'string' || candidateRevision.trim().length === 0) {
    throw new Error('candidateRevision is required to evaluate candidate telemetry health');
  }
  if (typeof maxAgeMs !== 'number' || !Number.isFinite(maxAgeMs) || maxAgeMs <= 0) {
    throw new Error(`Invalid maxAgeMs freshness limit: expected positive finite number (got ${String(maxAgeMs)})`);
  }
  const effectiveTrack = typeof track === 'string' && track.trim().length > 0 ? track.trim() : 'current';
  const normCandidateRev = candidateRevision.trim().toLowerCase();
  if (typeof minPilots !== 'number' || !Number.isInteger(minPilots) || minPilots < 1) {
    throw new Error(`Invalid minPilots cohort size: expected positive integer (got ${String(minPilots)})`);
  }
  const safeMinPilots = minPilots;
  const failureWindowStartMs = Number.isFinite(sinceMs) ? sinceMs : (nowMs - maxAgeMs);
  // Enforce the freshness cutoff (`maxAgeMs`) independently of `sinceMs` when counting readiness,
  // while keeping the full declared observation window (`sinceMs`) for failure detection.
  const readinessCutoffMs = Math.max(nowMs - maxAgeMs, Number.isFinite(sinceMs) ? sinceMs : -Infinity);

  const trustedSet = trustedPilots instanceof Set || Array.isArray(trustedPilots)
    ? new Set([...trustedPilots].filter(v => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()))
    : null;

  const matching = [];
  const readyPilots = new Set();
  const blockingReasons = [];
  const schemaGapReasons = [];

  for (const rec of (records || [])) {
    if (!rec || typeof rec !== 'object') continue;
    const recRev = typeof rec.release?.revision === 'string' ? rec.release.revision.trim().toLowerCase() : null;
    if (recRev !== normCandidateRev) continue;
    // Require exact requested track, suite, and artifact digest matches when specified.
    if (rec.release?.track !== effectiveTrack) continue;
    if (candidateSuite && rec.release?.suite !== candidateSuite) continue;
    if (candidateDigest && rec.release?.digest !== candidateDigest) continue;

    const isRollbackOrFailure = rec.eventType === 'update.rollback'
      || isPriorityFailureRecord(rec)
      || rec.attrs?.squawking === true;

    // Apply observation-window bounds to failure detection; classify missing/invalid failure timestamps
    // as evidence gaps instead of silently discarding them!
    const tsMs = typeof rec.ts === 'string' ? Date.parse(rec.ts) : NaN;
    if (!Number.isFinite(tsMs)) {
      if (isRollbackOrFailure) {
        schemaGapReasons.push({
          reason: 'invalid-failure-timestamp',
          component: rec.component || 'telemetry',
        });
      }
      continue;
    }
    const isInFailureWindow = tsMs >= failureWindowStartMs && tsMs <= nowMs + 300_000;
    if (!isInFailureWindow) continue;

    // Reject unsupported or invalid schemaVersion records as evidence gaps (preserving unversioned records).
    if (rec.schemaVersion !== undefined) {
      if (!Number.isInteger(rec.schemaVersion) || rec.schemaVersion < 1 || rec.schemaVersion > TELEMETRY_SCHEMA_VERSION) {
        schemaGapReasons.push({
          reason: 'unsupported-telemetry-schema-version',
          schemaVersion: rec.schemaVersion,
        });
        continue;
      }
    }

    matching.push(rec);

    // Failures and update.rollback events inside the observation window from any source always block promotion!
    if (isRollbackOrFailure) {
      blockingReasons.push({
        severity: 'block',
        code: rec.failureCode || rec.eventType || 'telemetry-failure',
        component: rec.component || 'telemetry',
        detail: `Candidate ${normCandidateRev} reported ${rec.outcome || rec.severity || 'failure'} (${rec.eventType || rec.metricName || 'event'})`,
      });
      continue;
    }

    // Readiness MUST be fresh within `maxAgeMs` even when `sinceMs` starts earlier!
    if (tsMs < readinessCutoffMs) {
      continue;
    }

    // Archive-only or unknown provenance can NEVER authorize promotion (live Gateway provenance required).
    const provenance = rec._provenance || rec.provenance || null;
    if (provenance !== 'gateway-live' && provenance !== 'live') {
      continue;
    }

    // Resolve pilot identity ONLY from authenticated transport binding, never producer-supplied payload IDs,
    // and ALWAYS enforce the declared `trustedPilots` cohort when supplied (even alongside `resolvePilotId`)!
    let pilotIdentity = null;
    if (typeof resolvePilotId === 'function') {
      const resolved = resolvePilotId(rec);
      if (typeof resolved === 'string' && resolved.trim().length > 0) {
        const trimmed = resolved.trim();
        if (!trustedSet || trustedSet.has(trimmed)) {
          pilotIdentity = trimmed;
        }
      }
    } else if (trustedSet) {
      const rawSender = rec._authenticatedSender || rec.authenticatedSender || null;
      const authSender = typeof rawSender === 'string' ? rawSender.trim() : null;
      if (authSender && trustedSet.has(authSender)) {
        pilotIdentity = authSender;
      }
    }

    const isAffirmative = rec.kind === 'event'
      && rec.outcome === 'ok'
      && AFFIRMATIVE_READINESS_EVENTS.has(rec.eventType);
    if (isAffirmative && pilotIdentity) {
      readyPilots.add(pilotIdentity);
    }
  }

  const gapList = [...(Array.isArray(gaps) ? gaps : []), ...schemaGapReasons];
  if (blockingReasons.length > 0) {
    return {
      candidateRevision,
      track,
      verdict: 'squawking',
      eligibleForStable: false,
      pilotCount: readyPilots.size,
      observedRecords: matching.length,
      gapCount: gapList.length,
      squawk: {
        squawking: true,
        severity: 'block',
        reasons: blockingReasons.slice(0, 64),
      },
    };
  }

  if (gapList.length > 0) {
    return {
      candidateRevision,
      track,
      verdict: 'insufficient-evidence',
      eligibleForStable: false,
      pilotCount: readyPilots.size,
      observedRecords: matching.length,
      gapCount: gapList.length,
      squawk: {
        squawking: true,
        severity: 'block',
        reasons: [{
          severity: 'block',
          code: 'telemetry-evidence-gaps',
          component: 'telemetry',
          detail: `${gapList.length} telemetry evidence gap(s) invalidate candidate ${candidateRevision} observation window`,
        }],
      },
    };
  }

  if (readyPilots.size < safeMinPilots) {
    return {
      candidateRevision,
      track,
      verdict: 'insufficient-evidence',
      eligibleForStable: false,
      pilotCount: readyPilots.size,
      observedRecords: matching.length,
      gapCount: 0,
      squawk: {
        squawking: true,
        severity: 'block',
        reasons: [{
          severity: 'block',
          code: 'insufficient-pilot-telemetry',
          component: 'telemetry',
          detail: `Observed ${readyPilots.size}/${safeMinPilots} fresh authenticated pilot readiness report(s) for candidate ${candidateRevision}`,
        }],
      },
    };
  }

  return {
    candidateRevision,
    track,
    verdict: 'healthy',
    eligibleForStable: true,
    pilotCount: readyPilots.size,
    observedRecords: matching.length,
    gapCount: 0,
    squawk: {
      squawking: false,
      severity: 'none',
      reasons: [],
    },
  };
}
