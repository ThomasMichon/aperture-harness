import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import {
  defaultTelemetryStateDir, ensureWriterIdentity, listLocalSegments,
} from './journal.mjs';
import {
  ALLOWED_METRIC_LABEL_KEYS, isPriorityFailureRecord, parseStoredTelemetryRecord,
  TELEMETRY_SCHEMA_VERSION,
} from './schema.mjs';

// Phase 6.2: OTLP/HTTP JSON encoding, crash-safe Gateway Connector backfill shipping,
// and candidate-bound `stable-squawk` telemetry health verdicts.

export const DEFAULT_SHIP_MAX_RECORDS = 500;
export const DEFAULT_SHIP_MAX_BYTES = 256 * 1024;
const SHIPPER_STATE_FILE = 'otlp-shipper-state.json';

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
 * Encodes allowlisted Phase 6.1 `event` records into an OTLP/HTTP JSON ExportLogsServiceRequest
 * for VictoriaLogs. High-cardinality orchestration IDs (`threadId`, `runId`, `sessionId`,
 * `containerId`) live exclusively here as structured log attributes, never in metric labels.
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
        if (v !== undefined && v !== null) flatAttrs[`attr.${k}`] = v;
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

/**
 * Ships bounded local NDJSON journal batches + backfill over the authenticated Gateway Connector
 * OTLP/HTTP endpoints (`/v1/metrics` -> VictoriaMetrics, `/v1/logs` -> VictoriaLogs).
 * Advances the shipper cursor ONLY after HTTP 2xx acknowledgement (zero fifth daemon; crash-safe).
 */
export async function shipJournalBackfill({
  stateDir = defaultTelemetryStateDir(),
  machineId = 'unknown',
  metricsEndpoint,
  logsEndpoint,
  authHeader = null,
  maxRecords = DEFAULT_SHIP_MAX_RECORDS,
  maxBytes = DEFAULT_SHIP_MAX_BYTES,
  fetchImpl = globalThis.fetch,
  nowMs = Date.now(),
} = {}) {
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
  let totalReadBytes = 0;
  let totalRecords = 0;

  for (const seg of segments) {
    const startOff = Number.isInteger(prevOffsets[seg.name]) && prevOffsets[seg.name] >= 0 ? prevOffsets[seg.name] : 0;
    if (startOff >= seg.size) {
      nextOffsets[seg.name] = seg.size;
      continue;
    }
    if (totalRecords >= maxRecords || totalReadBytes >= maxBytes) {
      nextOffsets[seg.name] = startOff;
      continue;
    }

    let buf;
    try {
      buf = readFileSync(seg.fullPath);
    } catch {
      gaps.push({ segment: seg.name, reason: 'read-error' });
      nextOffsets[seg.name] = startOff;
      continue;
    }

    let pos = startOff;
    let consumed = startOff;
    while (pos < buf.length && totalRecords < maxRecords && totalReadBytes < maxBytes) {
      const nl = buf.indexOf(0x0a, pos);
      if (nl === -1) break; // Never advance past an incomplete trailing line.
      const lineBuf = buf.subarray(pos, nl);
      const lineEnd = nl + 1;
      const trimmed = lineBuf.toString('utf8').trim();
      if (!trimmed) {
        consumed = lineEnd;
        pos = lineEnd;
        continue;
      }
      const parsed = parseStoredTelemetryRecord(trimmed);
      if (!parsed.ok) {
        gaps.push({ segment: seg.name, reason: parsed.reason });
        consumed = lineEnd;
        pos = lineEnd;
        continue;
      }
      if (parsed.record.kind === 'metric') metricRecords.push(parsed.record);
      else if (parsed.record.kind === 'event') logRecords.push(parsed.record);
      totalRecords++;
      totalReadBytes += lineBuf.length + 1;
      consumed = lineEnd;
      pos = lineEnd;
    }
    nextOffsets[seg.name] = consumed;
  }

  // Prune evicted segment keys from offsets so shipper state stays bounded.
  const headers = {
    'content-type': 'application/json',
    ...(authHeader ? { authorization: authHeader } : {}),
  };

  if (metricRecords.length === 0 && logRecords.length === 0) {
    // Still persist pruned/advanced offsets if whitespace/gaps were consumed cleanly.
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

  if (metricRecords.length > 0) {
    const body = JSON.stringify(encodeOtlpMetricsBatch(metricRecords, { machineId, writerId: identity.writerId }));
    const res = await fetchImpl(metricsEndpoint, { method: 'POST', headers, body });
    if (!res.ok) {
      throw new Error(`OTLP metrics push failed with HTTP ${res.status}`);
    }
  }

  if (logRecords.length > 0) {
    const body = JSON.stringify(encodeOtlpLogsBatch(logRecords, { machineId, writerId: identity.writerId }));
    const res = await fetchImpl(logsEndpoint, { method: 'POST', headers, body });
    if (!res.ok) {
      throw new Error(`OTLP logs push failed with HTTP ${res.status}`);
    }
  }

  // Commit shipper cursor ONLY after BOTH OTLP endpoints acknowledged 2xx.
  saveShipperState(stateDir, {
    ...state,
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    destinations: {
      ...(state.destinations || {}),
      [destKey]: {
        shippedOffsets: nextOffsets,
        shippedRecords: (destState.shippedRecords || 0) + metricRecords.length + logRecords.length,
        lastShippedAt: new Date(nowMs).toISOString(),
      },
    },
  });

  return {
    shipped: true,
    metricCount: metricRecords.length,
    logCount: logRecords.length,
    bytesShipped: totalReadBytes,
    gaps,
  };
}

/**
 * Evaluates candidate-bound pilot health from Gateway/archive/local telemetry records and
 * emits a Gantry-compatible `squawk` verdict for automated `stable-squawk` promotion gating.
 * Fails closed (`insufficient-evidence` / blocking squawk) when zero pilot observations exist
 * for the candidate revision or when blocking failures/rollbacks are observed.
 */
export function evaluateCandidateTelemetryHealth(records, {
  candidateRevision,
  track = 'current',
  minPilots = 1,
  gaps = [],
} = {}) {
  if (typeof candidateRevision !== 'string' || candidateRevision.trim().length === 0) {
    throw new Error('candidateRevision is required to evaluate candidate telemetry health');
  }
  const safeMinPilots = Number.isInteger(minPilots) && minPilots >= 1 ? minPilots : 1;

  const matching = [];
  const pilots = new Set();
  const blockingReasons = [];

  for (const rec of (records || [])) {
    if (!rec || typeof rec !== 'object') continue;
    if (rec.release?.revision !== candidateRevision) continue;
    if (track && rec.release?.track && rec.release.track !== track) continue;
    matching.push(rec);
    const pilotKey = rec.attrs?.machineRole || rec.producer || rec.component || 'pilot';
    pilots.add(`${pilotKey}:${rec.release?.suite || 'default'}`);

    if (isPriorityFailureRecord(rec) || rec.attrs?.squawking === true) {
      blockingReasons.push({
        severity: 'block',
        code: rec.failureCode || rec.eventType || 'telemetry-failure',
        component: rec.component || 'telemetry',
        detail: `Candidate ${candidateRevision} reported ${rec.outcome || rec.severity || 'failure'} (${rec.eventType || rec.metricName || 'event'})`,
      });
    }
  }

  if (pilots.size < safeMinPilots) {
    const reason = {
      severity: 'block',
      code: 'insufficient-pilot-telemetry',
      component: 'telemetry',
      detail: `Observed ${pilots.size}/${safeMinPilots} pilot reporter(s) for candidate ${candidateRevision}`,
    };
    return {
      candidateRevision,
      track,
      verdict: 'insufficient-evidence',
      eligibleForStable: false,
      pilotCount: pilots.size,
      observedRecords: matching.length,
      gapCount: Array.isArray(gaps) ? gaps.length : 0,
      squawk: {
        squawking: true,
        severity: 'block',
        reasons: [reason, ...blockingReasons].slice(0, 64),
      },
    };
  }

  if (blockingReasons.length > 0) {
    return {
      candidateRevision,
      track,
      verdict: 'squawking',
      eligibleForStable: false,
      pilotCount: pilots.size,
      observedRecords: matching.length,
      gapCount: Array.isArray(gaps) ? gaps.length : 0,
      squawk: {
        squawking: true,
        severity: 'block',
        reasons: blockingReasons.slice(0, 64),
      },
    };
  }

  return {
    candidateRevision,
    track,
    verdict: 'healthy',
    eligibleForStable: true,
    pilotCount: pilots.size,
    observedRecords: matching.length,
    gapCount: Array.isArray(gaps) ? gaps.length : 0,
    squawk: {
      squawking: false,
      severity: 'none',
      reasons: [],
    },
  };
}
