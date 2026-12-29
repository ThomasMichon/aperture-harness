import { closeSync, existsSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import {
  defaultTelemetryStateDir, ensureWriterIdentity, listLocalSegments, loadTelemetryConfig,
} from './journal.mjs';
import {
  ALLOWED_EVENT_ATTR_KEYS, ALLOWED_METRIC_LABEL_KEYS, isPriorityFailureRecord,
  parseStoredTelemetryRecord, TELEMETRY_SCHEMA_VERSION,
} from './schema.mjs';

// Phase 6.2: VictoriaMetrics JSONL + OTLP/HTTP JSON encoders, crash-safe Gateway Connector
// backfill shipping, and candidate-bound `stable-squawk` telemetry health verdicts.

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

/**
 * Encodes allowlisted Phase 6.1 `metric` records into an OTLP/HTTP JSON ExportMetricsServiceRequest.
 * Strictly strips any key outside `ALLOWED_METRIC_LABEL_KEYS` so high-cardinality IDs can never
 * enter VictoriaMetrics label series.
 */
export function encodeOtlpMetricsBatch(records, {
  machineId = 'unknown',
  writerId = 'unknown',
  serviceName = 'aperture-harness',
} = {}) {
  const metrics = [];
  for (const rec of records) {
    if (!rec || rec.kind !== 'metric') continue;
    const safeLabels = {};
    if (rec.labels && typeof rec.labels === 'object') {
      for (const [k, v] of Object.entries(rec.labels)) {
        if (ALLOWED_METRIC_LABEL_KEYS.has(k) && v !== undefined && v !== null) {
          safeLabels[k] = String(v);
        }
      }
    }
    if (rec.component) safeLabels.component = rec.component;
    if (rec.release?.track) safeLabels.track = rec.release.track;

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
    const metric = {
      __name__: rec.metricName,
      service: serviceName,
      host_id: machineId,
      writer_id: writerId,
    };
    if (rec.labels && typeof rec.labels === 'object') {
      for (const [k, v] of Object.entries(rec.labels)) {
        if (ALLOWED_METRIC_LABEL_KEYS.has(k) && v !== undefined && v !== null) {
          metric[k] = String(v);
        }
      }
    }
    if (rec.component) metric.component = rec.component;
    if (rec.release?.track) metric.track = rec.release.track;
    lines.push(JSON.stringify({ metric, values: [Number(rec.value)], timestamps: [Math.trunc(tsMs)] }));
  }
  return lines.length > 0 ? `${lines.join('\n')}\n` : '';
}

/**
 * Encodes allowlisted Phase 6.1 `event` records into an OTLP/HTTP JSON ExportLogsServiceRequest
 * for VictoriaLogs. Strictly filters attributes through `ALLOWED_EVENT_ATTR_KEYS` so preserved
 * unknown N+1 local fields never leak into live ingest.
 */
export function encodeOtlpLogsBatch(records, {
  machineId = 'unknown',
  writerId = 'unknown',
  serviceName = 'aperture-harness',
} = {}) {
  const logRecords = [];
  for (const rec of records) {
    if (!rec || rec.kind !== 'event') continue;
    const flatAttrs = {
      recordId: rec.recordId,
      component: rec.component,
      producer: rec.producer,
      eventType: rec.eventType,
      ...(rec.outcome ? { outcome: rec.outcome } : {}),
      ...(rec.failureCode ? { failureCode: rec.failureCode } : {}),
      ...(rec.durationMs !== undefined ? { durationMs: rec.durationMs } : {}),
      ...(rec.release?.suite ? { 'release.suite': rec.release.suite } : {}),
      ...(rec.release?.track ? { 'release.track': rec.release.track } : {}),
      ...(rec.release?.revision ? { 'release.revision': rec.release.revision } : {}),
    };
    if (rec.attrs && typeof rec.attrs === 'object') {
      for (const [k, v] of Object.entries(rec.attrs)) {
        if (ALLOWED_EVENT_ATTR_KEYS.has(k) && v !== undefined && v !== null) {
          flatAttrs[`attr.${k}`] = v;
        }
      }
    }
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
  } catch { /* Non-JSON 2xx responses (e.g., VictoriaMetrics /api/v1/import 204) carry no partialSuccess object. */ }
  return null;
}

/**
 * Ships bounded local NDJSON journal batches + backfill over the authenticated Gateway Connector
 * HTTP endpoints (`metricsFormat: 'vm-jsonl'` -> VictoriaMetrics `/api/v1/import`, or `'otlp-json'`
 * for an OTLP-translating collector; logs -> VictoriaLogs `/insert/opentelemetry/v1/logs`).
 * Honors telemetry opt-out, bounds segment reads in memory, inspects OTLP `partialSuccess` gaps,
 * preserves unknown N+1 destination state fields, and commits the cursor ONLY after 2xx ACK.
 */
export async function shipJournalBackfill({
  stateDir = defaultTelemetryStateDir(),
  machineId = 'unknown',
  metricsEndpoint,
  logsEndpoint,
  metricsFormat = 'vm-jsonl',
  authHeader = null,
  maxRecords = DEFAULT_SHIP_MAX_RECORDS,
  maxBytes = DEFAULT_SHIP_MAX_BYTES,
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
    throw new Error('Both metricsEndpoint and logsEndpoint are required for OTLP shipping');
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch implementation is required for OTLP shipping');
  }

  const identity = ensureWriterIdentity(stateDir);
  const destKey = `${metricsEndpoint}|${logsEndpoint}`;
  const state = loadShipperState(stateDir);
  const destState = state.destinations?.[destKey] || { shippedOffsets: {}, shippedRecords: 0, lastShippedAt: null };
  const prevOffsets = { ...(destState.shippedOffsets || {}) };

  const segments = listLocalSegments(stateDir);
  const metricRecords = [];
  const logRecords = [];
  const nextOffsets = {};
  const gaps = [];
  let totalScannedBytes = 0;
  let totalRecords = 0;

  for (const seg of segments) {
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
      if (gaps.length < MAX_SHIP_GAPS) gaps.push({ segment: seg.name, reason: 'read-error' });
      nextOffsets[seg.name] = startOff;
      continue;
    } finally {
      if (fd !== null) { try { closeSync(fd); } catch { /* Best-effort close. */ } }
    }

    let pos = 0;
    let consumed = 0;
    while (pos < slice.length && totalRecords < maxRecords && totalScannedBytes < maxBytes) {
      const nl = slice.indexOf(0x0a, pos);
      if (nl === -1) break; // Never advance past an incomplete trailing line.
      const lineBuf = slice.subarray(pos, nl);
      const lineLen = (nl - pos) + 1;
      totalScannedBytes += lineLen;
      consumed = nl + 1;
      pos = nl + 1;

      const trimmed = lineBuf.toString('utf8').trim();
      if (!trimmed) continue;
      const parsed = parseStoredTelemetryRecord(trimmed);
      if (!parsed.ok) {
        if (gaps.length < MAX_SHIP_GAPS) gaps.push({ segment: seg.name, reason: parsed.reason });
        continue;
      }
      if (parsed.record.kind === 'metric') metricRecords.push(parsed.record);
      else if (parsed.record.kind === 'event') logRecords.push(parsed.record);
      totalRecords++;
    }
    nextOffsets[seg.name] = startOff + consumed;
  }

  const baseHeaders = {
    ...(authHeader ? { authorization: authHeader } : {}),
  };

  if (metricRecords.length === 0 && logRecords.length === 0) {
    const changed = JSON.stringify(prevOffsets) !== JSON.stringify(nextOffsets);
    if (changed) {
      saveShipperState(stateDir, {
        ...state,
        schemaVersion: TELEMETRY_SCHEMA_VERSION,
        destinations: {
          ...(state.destinations || {}),
          [destKey]: { ...destState, shippedOffsets: nextOffsets },
        },
      });
    }
    return {
      shipped: false,
      reason: 'nothing-new',
      metricCount: 0,
      logCount: 0,
      gaps,
    };
  }

  let rejectedMetrics = 0;
  let rejectedLogs = 0;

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
      if (gaps.length < MAX_SHIP_GAPS) gaps.push(psGap);
    }
  }

  if (logRecords.length > 0) {
    const body = JSON.stringify(encodeOtlpLogsBatch(logRecords, { machineId, writerId: identity.writerId }));
    const res = await fetchImpl(logsEndpoint, {
      method: 'POST',
      headers: { ...baseHeaders, 'content-type': 'application/json' },
      body,
    });
    if (!res.ok) {
      throw new Error(`OTLP logs push failed with HTTP ${res.status}`);
    }
    const psGap = await inspectOtlpPartialSuccess(res, 'log');
    if (psGap) {
      rejectedLogs = psGap.rejectedCount;
      if (gaps.length < MAX_SHIP_GAPS) gaps.push(psGap);
    }
  }

  const acceptedMetrics = Math.max(0, metricRecords.length - rejectedMetrics);
  const acceptedLogs = Math.max(0, logRecords.length - rejectedLogs);

  // Commit shipper cursor ONLY after endpoints acknowledged 2xx, preserving unknown N+1 destination fields.
  saveShipperState(stateDir, {
    ...state,
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    destinations: {
      ...(state.destinations || {}),
      [destKey]: {
        ...destState,
        shippedOffsets: nextOffsets,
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
    gaps,
  };
}

/**
 * Evaluates candidate-bound pilot health from Gateway/archive/local telemetry records and
 * emits a Gantry-compatible `squawk` verdict for automated `stable-squawk` promotion gating.
 * - Counts ONLY fresh affirmative readiness/health observations (`outcome: 'ok'` + readiness eventType)
 *   within the declared observation window (`sinceMs` / `maxAgeMs`) toward pilot coverage.
 * - Counts distinct authenticated installation identities (`machineId` / `writerId`), never producer roles.
 * - Fails closed when any evidence gaps invalidate the observation window or any candidate failure occurs.
 */
export function evaluateCandidateTelemetryHealth(records, {
  candidateRevision,
  track = 'current',
  minPilots = 1,
  gaps = [],
  nowMs = Date.now(),
  maxAgeMs = 24 * 3_600_000,
  sinceMs = null,
} = {}) {
  if (typeof candidateRevision !== 'string' || candidateRevision.trim().length === 0) {
    throw new Error('candidateRevision is required to evaluate candidate telemetry health');
  }
  const safeMinPilots = Number.isInteger(minPilots) && minPilots >= 1 ? minPilots : 1;
  const windowStartMs = Number.isFinite(sinceMs) ? sinceMs : (nowMs - maxAgeMs);

  const matching = [];
  const readyPilots = new Set();
  const blockingReasons = [];

  for (const rec of (records || [])) {
    if (!rec || typeof rec !== 'object') continue;
    if (rec.release?.revision !== candidateRevision) continue;
    if (track && rec.release?.track && rec.release.track !== track) continue;
    matching.push(rec);

    if (isPriorityFailureRecord(rec) || rec.attrs?.squawking === true) {
      blockingReasons.push({
        severity: 'block',
        code: rec.failureCode || rec.eventType || 'telemetry-failure',
        component: rec.component || 'telemetry',
        detail: `Candidate ${candidateRevision} reported ${rec.outcome || rec.severity || 'failure'} (${rec.eventType || rec.metricName || 'event'})`,
      });
      continue;
    }

    // Count only fresh affirmative startup/readiness evidence from authenticated installation identities.
    const tsMs = typeof rec.ts === 'string' ? Date.parse(rec.ts) : NaN;
    const isFresh = Number.isFinite(tsMs) && tsMs >= windowStartMs && tsMs <= nowMs + 300_000;
    const isAffirmative = rec.kind === 'event'
      && rec.outcome === 'ok'
      && AFFIRMATIVE_READINESS_EVENTS.has(rec.eventType);
    const pilotIdentity = rec.machineId || rec.writerId || null;
    if (isFresh && isAffirmative && typeof pilotIdentity === 'string' && pilotIdentity.trim().length > 0) {
      readyPilots.add(pilotIdentity.trim());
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
