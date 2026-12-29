import { closeSync, existsSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';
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
const MAX_SHIP_GAPS = 100;
const SHIPPER_STATE_FILE = 'otlp-shipper-state.json';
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

async function inspectOtlpPartialSuccess(res, kind) {
  try {
    const text = typeof res.text === 'function' ? await res.text() : '';
    if (!text || !text.trim().startsWith('{')) return null;
    const body = JSON.parse(text);
    const ps = body?.partialSuccess;
    if (!ps || typeof ps !== 'object') return null;
    const rejected = Number(kind === 'metric' ? ps.rejectedDataPoints : ps.rejectedLogRecords) || 0;
    if (rejected > 0) {
      return {
        reason: `otlp-partial-rejection-${kind}`,
        rejectedCount: rejected,
        errorMessage: typeof ps.errorMessage === 'string' ? ps.errorMessage.slice(0, 128) : null,
      };
    }
  } catch { /* Non-JSON 2xx responses (e.g., VictoriaMetrics/VictoriaLogs JSONL 204) carry no partialSuccess object. */ }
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

/**
 * Ships bounded local NDJSON journal batches + backfill over authenticated Gateway Connector
 * HTTP endpoints (`metricsFormat: 'vm-jsonl'` -> VictoriaMetrics `/api/v1/import`,
 * `logsFormat: 'vl-jsonl'` -> VictoriaLogs `/insert/jsonline`; OTLP JSON optional for collectors).
 * - Honors telemetry opt-out and enforces `cfg.localRetentionDays` before exporting.
 * - Captures checkpointed journal loss counters (`droppedCount`, `evictedSegments`, `unreadGapCount`)
 *   and missing unshipped segments, persisting bounded gaps atomically alongside the shipper cursor.
 * - Reads strictly bounded byte windows from `startOff`, charging every scanned byte to `maxBytes`,
 *   and reports an explicit error if the first complete record exceeds `maxBytes`.
 */
export async function shipJournalBackfill({
  stateDir = defaultTelemetryStateDir(),
  machineId = 'unknown',
  metricsEndpoint,
  logsEndpoint,
  metricsFormat = 'vm-jsonl',
  logsFormat = 'vl-jsonl',
  authHeader = null,
  maxRecords = DEFAULT_SHIP_MAX_RECORDS,
  maxBytes = DEFAULT_SHIP_MAX_BYTES,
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
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch implementation is required for telemetry shipping');
  }

  // Enforce local age retention policy (`localRetentionDays`) before scanning segments so expired records are never exported.
  pruneLocalJournal(stateDir, { nowMs, ageOnly: true });

  const identity = ensureWriterIdentity(stateDir);
  const journalState = loadJournalState(stateDir);
  const destKey = `${metricsEndpoint}|${logsEndpoint}`;
  const state = loadShipperState(stateDir);
  const destState = state.destinations?.[destKey] || {
    shippedOffsets: {},
    knownSegmentSizes: {},
    shippedRecords: 0,
    lastShippedAt: null,
    checkpointedLoss: { droppedCount: 0, evictedSegments: 0, unreadGapCount: 0 },
    pendingGaps: [],
  };
  const prevOffsets = { ...(destState.shippedOffsets || {}) };
  const prevKnownSizes = { ...(destState.knownSegmentSizes || {}) };
  const prevLoss = destState.checkpointedLoss || { droppedCount: 0, evictedSegments: 0, unreadGapCount: 0 };

  const segments = listLocalSegments(stateDir);
  const survivingNames = new Set(segments.map(s => s.name));

  const newGaps = [];
  const curDropped = journalState.droppedCount || 0;
  const curEvicted = journalState.evictedSegments || 0;
  const curUnread = journalState.unreadGapCount || 0;

  if (curDropped > (prevLoss.droppedCount || 0)) {
    newGaps.push({ reason: 'journal-dropped-records', delta: curDropped - (prevLoss.droppedCount || 0) });
  }
  if (curEvicted > (prevLoss.evictedSegments || 0)) {
    newGaps.push({ reason: 'journal-evicted-segments', delta: curEvicted - (prevLoss.evictedSegments || 0) });
  }
  if (curUnread > (prevLoss.unreadGapCount || 0)) {
    newGaps.push({ reason: 'journal-unread-gaps', delta: curUnread - (prevLoss.unreadGapCount || 0) });
  }
  for (const [prevName, prevOff] of Object.entries(prevOffsets)) {
    if (!survivingNames.has(prevName)) {
      const knownSz = prevKnownSizes[prevName];
      if (!Number.isInteger(knownSz) || prevOff < knownSz) {
        newGaps.push({ segment: prevName, reason: 'missing-unshipped-segment' });
      }
    }
  }

  const metricRecords = [];
  const logRecords = [];
  const nextOffsets = {};
  const nextKnownSizes = {};
  let totalScannedBytes = 0;
  let totalRecords = 0;
  let oversizedSegment = null;

  for (const seg of segments) {
    nextKnownSizes[seg.name] = seg.size;
    const startOff = Number.isInteger(prevOffsets[seg.name]) && prevOffsets[seg.name] >= 0 ? prevOffsets[seg.name] : 0;
    if (startOff >= seg.size) {
      nextOffsets[seg.name] = seg.size;
      continue;
    }
    if (totalRecords >= maxRecords || totalScannedBytes >= maxBytes) {
      nextOffsets[seg.name] = startOff;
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
      nextOffsets[seg.name] = startOff;
      continue;
    } finally {
      if (fd !== null) { try { closeSync(fd); } catch { /* Best-effort close. */ } }
    }

    let pos = 0;
    let consumed = 0;
    while (pos < slice.length && totalRecords < maxRecords && totalScannedBytes < maxBytes) {
      const nl = slice.indexOf(0x0a, pos);
      if (nl === -1) {
        // Charge scanned bytes even when no newline is present so corrupted files cannot spin unboundedly.
        const unscanned = slice.length - pos;
        totalScannedBytes += unscanned;
        // If we started with a full budget window and still could not find the end of the first line,
        // the complete record exceeds maxBytes -> surface an explicit budget error rather than returning nothing-new!
        if (pos === 0 && totalRecords === 0 && toRead >= maxBytes && startOff + slice.length < seg.size) {
          oversizedSegment = seg.name;
        }
        break;
      }
      const lineBuf = slice.subarray(pos, nl);
      const lineLen = (nl - pos) + 1;
      totalScannedBytes += lineLen;
      consumed = nl + 1;
      pos = nl + 1;

      const trimmed = lineBuf.toString('utf8').trim();
      if (!trimmed) continue;
      const parsed = parseStoredTelemetryRecord(trimmed);
      if (!parsed.ok) {
        newGaps.push({ segment: seg.name, reason: parsed.reason });
        continue;
      }
      if (parsed.record.kind === 'metric') metricRecords.push(parsed.record);
      else if (parsed.record.kind === 'event') logRecords.push(parsed.record);
      totalRecords++;
    }
    nextOffsets[seg.name] = startOff + consumed;
  }

  const nextCheckpointedLoss = {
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
    const stateChanged = JSON.stringify(prevOffsets) !== JSON.stringify(nextOffsets)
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
            knownSegmentSizes: nextKnownSizes,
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
  const endpointGaps = [];

  if (metricRecords.length > 0) {
    const isVmJsonl = metricsFormat === 'vm-jsonl';
    const body = isVmJsonl
      ? encodeVictoriaMetricsJsonl(metricRecords, { machineId, writerId: identity.writerId })
      : JSON.stringify(encodeOtlpMetricsBatch(metricRecords, { machineId, writerId: identity.writerId }));
    const res = await fetchImpl(metricsEndpoint, {
      method: 'POST',
      headers: { ...baseHeaders, 'content-type': isVmJsonl ? 'application/x-ndjson' : 'application/json' },
      body,
    });
    if (!res.ok) {
      throw new Error(`Metrics push failed with HTTP ${res.status}`);
    }
    const psGap = await inspectOtlpPartialSuccess(res, 'metric');
    if (psGap) {
      rejectedMetrics = psGap.rejectedCount;
      endpointGaps.push(psGap);
    }
  }

  if (logRecords.length > 0) {
    const isVlJsonl = logsFormat === 'vl-jsonl';
    const body = isVlJsonl
      ? encodeVictoriaLogsJsonl(logRecords, { machineId, writerId: identity.writerId })
      : JSON.stringify(encodeOtlpLogsBatch(logRecords, { machineId, writerId: identity.writerId }));
    const res = await fetchImpl(logsEndpoint, {
      method: 'POST',
      headers: { ...baseHeaders, 'content-type': isVlJsonl ? 'application/stream+json' : 'application/json' },
      body,
    });
    if (!res.ok) {
      throw new Error(`Logs push failed with HTTP ${res.status}`);
    }
    const psGap = await inspectOtlpPartialSuccess(res, 'log');
    if (psGap) {
      rejectedLogs = psGap.rejectedCount;
      endpointGaps.push(psGap);
    }
  }

  const finalGaps = mergeBoundedGaps(persistedGaps, endpointGaps);
  const acceptedMetrics = Math.max(0, metricRecords.length - rejectedMetrics);
  const acceptedLogs = Math.max(0, logRecords.length - rejectedLogs);

  // Commit shipper cursor + persisted gaps atomically ONLY after endpoints acknowledged 2xx,
  // preserving unknown N+1 destination fields.
  saveShipperState(stateDir, {
    ...state,
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    destinations: {
      ...(state.destinations || {}),
      [destKey]: {
        ...destState,
        shippedOffsets: nextOffsets,
        knownSegmentSizes: nextKnownSizes,
        checkpointedLoss: nextCheckpointedLoss,
        pendingGaps: finalGaps,
        shippedRecords: (destState.shippedRecords || 0) + acceptedMetrics + acceptedLogs,
        rejectedRecords: (destState.rejectedRecords || 0) + rejectedMetrics + rejectedLogs,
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
    gaps: finalGaps,
  };
}

/**
 * Evaluates candidate-bound pilot health from live Gateway telemetry observations and emits a
 * Gantry-compatible `squawk` verdict for automated `stable-squawk` promotion gating.
 * - Requires an EXACT requested `release.track` match (rejecting records with missing track).
 * - Resolves canonical pilot identity strictly from trusted Gateway/cohort metadata (`resolvePilotId`
 *   or `trustedPilots` matching `installationId`), NEVER trusting arbitrary payload machineId/writerId.
 * - Excludes archive-only or unknown provenance from authorizing promotion (`visions/telemetry.md`).
 * - Fails closed on any evidence gaps or any candidate failure observation.
 */
export function evaluateCandidateTelemetryHealth(records, {
  candidateRevision,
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
  const safeMinPilots = Number.isInteger(minPilots) && minPilots >= 1 ? minPilots : 1;
  const windowStartMs = Number.isFinite(sinceMs) ? sinceMs : (nowMs - maxAgeMs);

  const trustedSet = trustedPilots instanceof Set
    ? trustedPilots
    : (Array.isArray(trustedPilots) ? new Set(trustedPilots) : null);

  const matching = [];
  const readyPilots = new Set();
  const blockingReasons = [];

  for (const rec of (records || [])) {
    if (!rec || typeof rec !== 'object') continue;
    if (rec.release?.revision !== candidateRevision) continue;
    // Require exact requested track match — records missing `release.track` MUST NOT satisfy track-scoped gating.
    if (track && rec.release?.track !== track) continue;
    matching.push(rec);

    // Failures from ANY source (live, local, or archive) still block promotion!
    if (isPriorityFailureRecord(rec) || rec.attrs?.squawking === true) {
      blockingReasons.push({
        severity: 'block',
        code: rec.failureCode || rec.eventType || 'telemetry-failure',
        component: rec.component || 'telemetry',
        detail: `Candidate ${candidateRevision} reported ${rec.outcome || rec.severity || 'failure'} (${rec.eventType || rec.metricName || 'event'})`,
      });
      continue;
    }

    // Archive-only or unknown provenance can NEVER authorize promotion (live Gateway provenance required).
    const provenance = rec._provenance || rec.provenance || null;
    if (provenance !== 'gateway-live' && provenance !== 'live') {
      continue;
    }

    // Resolve canonical pilot identity strictly from trusted cohort/Gateway metadata, never untrusted payload fields.
    let pilotIdentity = null;
    if (typeof resolvePilotId === 'function') {
      const resolved = resolvePilotId(rec);
      if (typeof resolved === 'string' && resolved.trim().length > 0) pilotIdentity = resolved.trim();
    } else if (trustedSet && typeof rec.installationId === 'string' && trustedSet.has(rec.installationId)) {
      pilotIdentity = rec.installationId;
    }

    const tsMs = typeof rec.ts === 'string' ? Date.parse(rec.ts) : NaN;
    const isFresh = Number.isFinite(tsMs) && tsMs >= windowStartMs && tsMs <= nowMs + 300_000;
    const isAffirmative = rec.kind === 'event'
      && rec.outcome === 'ok'
      && AFFIRMATIVE_READINESS_EVENTS.has(rec.eventType);
    if (isFresh && isAffirmative && pilotIdentity) {
      readyPilots.add(pilotIdentity);
    }
  }

  const gapList = Array.isArray(gaps) ? gaps : [];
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
