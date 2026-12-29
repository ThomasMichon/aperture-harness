import { randomUUID } from 'node:crypto';

export const TELEMETRY_SCHEMA_VERSION = 1;

export const ALLOWED_KINDS = new Set(['event', 'metric']);
export const ALLOWED_SEVERITIES = new Set(['debug', 'info', 'warn', 'error', 'fatal']);
export const ALLOWED_METRIC_TYPES = new Set(['counter', 'gauge', 'histogram']);
export const ALLOWED_OUTCOMES = new Set(['ok', 'degraded', 'failed', 'skipped', 'rolled-back', 'unknown']);

// Strictly bounded low-cardinality metric label allowlist with explicit value domains
// (prevents dynamic IDs/UUIDs from ever creating unbounded metric series).
const SHORT_SLUG_RE = /^[a-z][a-z0-9._-]{0,31}$/u;
const DYNAMIC_ID_VALUE_RE = /(?:^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[0-9a-f]{12,}$|\d{6,})/iu;

export const METRIC_LABEL_DOMAINS = Object.freeze({
  track: new Set(['dev', 'current', 'stable', 'local']),
  severity: ALLOWED_SEVERITIES,
  outcome: ALLOWED_OUTCOMES,
  platform: new Set(['win32', 'linux', 'darwin']),
  arch: new Set(['x64', 'arm64', 'ia32']),
  engine: new Set(['podman', 'nerdctl', 'docker', 'none']),
  source: new Set(['local', 'gateway', 'archive']),
  role: new Set([
    'gateway', 'bridge', 'chamber', 'search', 'chronicle', 'ahp-host', 'venue',
    'vault', 'gantry', 'switchframe', 'cli', 'worker', 'moderator', 'router', 'authority', 'provider',
  ]),
  // Bounded low-cardinality slugs (short kebab/dot names only; dynamic hex/UUID/numeric IDs rejected).
  suite: null,
  component: null,
  phase: null,
  failureCode: null,
});

export const ALLOWED_METRIC_LABEL_KEYS = new Set(Object.keys(METRIC_LABEL_DOMAINS));

// Allowlisted primitive event attribute keys (never prompts, transcripts, raw output, headers, or paths).
export const ALLOWED_EVENT_ATTR_KEYS = new Set([
  'threadId', 'runId', 'sessionId', 'venueId', 'evalId', 'containerId',
  'generation', 'machineRole', 'platform', 'arch', 'reason', 'slotId',
  'previousSlotId', 'exitCode', 'retryCount', 'droppedCount', 'gapCount',
  'queueDepth', 'bytes', 'recordCount', 'verdict', 'squawking', 'rollbackReady',
]);

const SAFE_IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const SAFE_LABEL_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$/u;
const MAX_METRIC_LABELS = 8;
const MAX_STRING_LEN = 256;
const MAX_EVENT_ATTRS = 16;

// Zero-secret and zero-user-path admission guard.
const UNSAFE_VALUE_PATTERNS = [
  { id: 'bearer-or-basic-auth', re: /\b(?:bearer|basic)\s+\S+/iu },
  { id: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/u },
  { id: 'github-pat', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/u },
  { id: 'jwt-token', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/u },
  { id: 'private-key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/u },
  { id: 'url-userinfo', re: /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/\s@]+@/u },
  { id: 'windows-user-path', re: /[A-Za-z]:[\\/]Users[\\/][^\s"'`]+/iu },
  { id: 'posix-user-path', re: /(?:^|[\s"'`=:(\/])(?:\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/|\b)|\/root(?:\/|\b)|~\/)/u },
];

const URL_PARAM_ASSIGN_RE = /[?&#]([^=&#\s]+)=[^&#\s]+/gu;
const KV_SECRET_ASSIGN_RE = /(?:^|[\s,;{])["']?([A-Za-z0-9._%-]+)["']?\s*(?:=(?!=)|:(?!\/\/))\s*["']?[^,\s;}"']+/gu;
const SECRET_PARAM_KEY_RE = /(?:token|secret|password|passwd|pwd|apikey|auth|authorization|credential|sig|signature|privatekey|accesskey|sessionkey|cookie)$/u;

function safeDecodeUriComponent(str) {
  try { return decodeURIComponent(str); } catch { return str; }
}

export function detectUnsafeTelemetryValue(value) {
  if (typeof value !== 'string') return null;
  for (const rule of UNSAFE_VALUE_PATTERNS) {
    if (rule.re.test(value)) return rule.id;
  }
  for (const re of [URL_PARAM_ASSIGN_RE, KV_SECRET_ASSIGN_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(value)) !== null) {
      const decoded = safeDecodeUriComponent(m[1]).toLowerCase().replace(/[^a-z0-9]/gu, '');
      if (SECRET_PARAM_KEY_RE.test(decoded)) {
        return 'secret-assignment';
      }
    }
  }
  return null;
}

function assertSafeString(val, label, { maxLen = MAX_STRING_LEN, pattern = null } = {}) {
  if (typeof val !== 'string' || val.length === 0 || val.length > maxLen) {
    throw new Error(`Invalid ${label}: expected non-empty string (<= ${maxLen} chars)`);
  }
  const unsafe = detectUnsafeTelemetryValue(val);
  if (unsafe) {
    throw new Error(`Rejected unsafe value in ${label} (${unsafe})`);
  }
  if (pattern && !pattern.test(val)) {
    throw new Error(`Invalid ${label} format`);
  }
  return val;
}

function normalizeIsoTimestamp(raw) {
  const value = raw === undefined || raw === null ? new Date().toISOString() : raw;
  if (typeof value !== 'string') throw new Error('Invalid ts: expected ISO-8601 string');
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new Error(`Invalid ts: ${value}`);
  return new Date(ms).toISOString();
}

function normalizeRelease(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid release: expected object');
  }
  const out = {};
  for (const key of ['suite', 'track', 'revision', 'digest']) {
    if (raw[key] !== undefined && raw[key] !== null) {
      out[key] = assertSafeString(String(raw[key]), `release.${key}`, { maxLen: 128, pattern: SAFE_IDENT_RE });
    }
  }
  if (raw.generation !== undefined && raw.generation !== null) {
    const gen = Number(raw.generation);
    if (!Number.isInteger(gen) || gen < 0) throw new Error('Invalid release.generation: expected non-negative integer');
    out.generation = gen;
  }
  return Object.keys(out).length ? out : undefined;
}

export function normalizeMetricLabels(raw) {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid metric labels: expected plain object');
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_METRIC_LABELS) {
    throw new Error(`Metric labels exceed max cardinality bound (${MAX_METRIC_LABELS} keys)`);
  }
  const out = {};
  for (const [k, v] of entries) {
    const unsafeKey = detectUnsafeTelemetryValue(k);
    if (unsafeKey) {
      throw new Error(`Rejected unsafe metric label key (${unsafeKey})`);
    }
    if (!SAFE_LABEL_KEY_RE.test(k)) {
      throw new Error('Invalid metric label key format');
    }
    if (!ALLOWED_METRIC_LABEL_KEYS.has(k)) {
      throw new Error(`Metric label '${k}' is not on the bounded low-cardinality metric label allowlist`);
    }
    if (v === undefined || v === null) continue;
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
      throw new Error(`Invalid metric label value type for '${k}'`);
    }
    const str = assertSafeString(String(v), `labels.${k}`, { maxLen: 64, pattern: SAFE_IDENT_RE });
    const domain = METRIC_LABEL_DOMAINS[k];
    if (domain instanceof Set) {
      if (!domain.has(str)) {
        throw new Error(`Metric label '${k}' value '${str}' is outside its bounded domain`);
      }
    } else if (!SHORT_SLUG_RE.test(str) || DYNAMIC_ID_VALUE_RE.test(str)) {
      throw new Error(`Metric label '${k}' value must be a short low-cardinality slug (dynamic IDs belong in events)`);
    }
    out[k] = str;
  }
  return out;
}

function normalizeEventAttrs(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid event attrs: expected plain object');
  }
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (!ALLOWED_EVENT_ATTR_KEYS.has(k)) {
      throw new Error(`Event attribute '${k}' is not on the telemetry allowlist`);
    }
    if (v === undefined || v === null) continue;
    if (count >= MAX_EVENT_ATTRS) {
      throw new Error(`Event attrs exceed max count (${MAX_EVENT_ATTRS})`);
    }
    if (typeof v === 'string') {
      out[k] = assertSafeString(v, `attrs.${k}`, { maxLen: MAX_STRING_LEN });
    } else if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new Error(`Invalid non-finite number in attrs.${k}`);
      out[k] = v;
    } else if (typeof v === 'boolean') {
      out[k] = v;
    } else {
      throw new Error(`Event attribute '${k}' must be a primitive string, number, or boolean`);
    }
    count++;
  }
  return count > 0 ? out : undefined;
}

/**
 * Live admission: strictly projects and validates only allowlisted typed fields,
 * rejecting secrets, user paths, unallowlisted fields, and high-cardinality metric labels.
 */
export function admitTelemetryRecord(raw, { defaultInstallationId = null } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Telemetry record must be a JSON object');
  }
  const schemaVersion = raw.schemaVersion ?? TELEMETRY_SCHEMA_VERSION;
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1 || schemaVersion > TELEMETRY_SCHEMA_VERSION) {
    throw new Error(`Unsupported telemetry schemaVersion: ${String(schemaVersion)}`);
  }

  const kind = raw.kind;
  if (!ALLOWED_KINDS.has(kind)) {
    throw new Error(`Invalid telemetry kind: ${String(kind)}`);
  }

  const recordId = raw.recordId
    ? assertSafeString(raw.recordId, 'recordId', { maxLen: 128, pattern: SAFE_IDENT_RE })
    : randomUUID();
  const ts = normalizeIsoTimestamp(raw.ts);
  const component = assertSafeString(raw.component, 'component', { maxLen: 64, pattern: SAFE_IDENT_RE });
  const producer = raw.producer
    ? assertSafeString(raw.producer, 'producer', { maxLen: 64, pattern: SAFE_IDENT_RE })
    : component;
  const instRaw = raw.installationId ?? defaultInstallationId;
  const installationId = instRaw
    ? assertSafeString(instRaw, 'installationId', { maxLen: 128, pattern: SAFE_IDENT_RE })
    : 'unknown';

  const severity = raw.severity ?? 'info';
  if (!ALLOWED_SEVERITIES.has(severity)) {
    throw new Error(`Invalid severity: ${String(severity)}`);
  }

  const record = {
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    recordId,
    kind,
    ts,
    component,
    producer,
    installationId,
    severity,
  };

  const release = normalizeRelease(raw.release);
  if (release) record.release = release;

  if (raw.phase !== undefined && raw.phase !== null) {
    record.phase = assertSafeString(raw.phase, 'phase', { maxLen: 64, pattern: SAFE_IDENT_RE });
  }
  if (raw.outcome !== undefined && raw.outcome !== null) {
    if (!ALLOWED_OUTCOMES.has(raw.outcome)) throw new Error(`Invalid outcome: ${String(raw.outcome)}`);
    record.outcome = raw.outcome;
  }
  if (raw.failureCode !== undefined && raw.failureCode !== null) {
    record.failureCode = assertSafeString(raw.failureCode, 'failureCode', { maxLen: 64, pattern: SAFE_IDENT_RE });
  }
  if (raw.durationMs !== undefined && raw.durationMs !== null) {
    const dur = Number(raw.durationMs);
    if (!Number.isFinite(dur) || dur < 0) throw new Error('Invalid durationMs: expected non-negative finite number');
    record.durationMs = dur;
  }

  if (kind === 'event') {
    record.eventType = assertSafeString(raw.eventType, 'eventType', { maxLen: 96, pattern: SAFE_IDENT_RE });
    const attrs = normalizeEventAttrs(raw.attrs);
    if (attrs) record.attrs = attrs;
  } else {
    record.metricName = assertSafeString(raw.metricName, 'metricName', { maxLen: 96, pattern: SAFE_IDENT_RE });
    const metricType = raw.metricType ?? 'gauge';
    if (!ALLOWED_METRIC_TYPES.has(metricType)) {
      throw new Error(`Invalid metricType: ${String(metricType)}`);
    }
    record.metricType = metricType;
    const val = Number(raw.value);
    if (!Number.isFinite(val)) throw new Error('Invalid metric value: expected finite number');
    record.value = val;
    const labels = normalizeMetricLabels(raw.labels);
    if (Object.keys(labels).length > 0) record.labels = labels;
  }

  return record;
}

const PROHIBITED_PAYLOAD_FIELD_RE = /^(?:prompts?|transcripts?|messages?|content|body|stdout|stderr|output|tooloutputs?|toolarguments?|toolargs|attachments?|raw|env|environment|headers?|cookies?|userinput|assistantoutput|completions?|conversations?)$/u;

function isSecretFieldName(key) {
  if (typeof key !== 'string' || key.length === 0) return false;
  const decoded = safeDecodeUriComponent(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
  return SECRET_PARAM_KEY_RE.test(decoded);
}

function isProhibitedPayloadFieldName(key) {
  if (typeof key !== 'string' || key.length === 0) return false;
  const decoded = safeDecodeUriComponent(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
  return PROHIBITED_PAYLOAD_FIELD_RE.test(decoded);
}

function scanPreservedForUnsafe(val, depth = 0) {
  if (depth > 8) return 'max-depth-exceeded';
  if (val === null || val === undefined) return null;
  if (typeof val === 'string') return detectUnsafeTelemetryValue(val);
  if (Array.isArray(val)) {
    for (const item of val) {
      const hit = scanPreservedForUnsafe(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof val === 'object') {
    for (const [k, v] of Object.entries(val)) {
      if (isSecretFieldName(k)) return 'secret-field-name';
      if (isProhibitedPayloadFieldName(k)) return 'prohibited-payload-field';
      const kHit = detectUnsafeTelemetryValue(k);
      if (kHit) return kHit;
      const vHit = scanPreservedForUnsafe(v, depth + 1);
      if (vHit) return vHit;
    }
  }
  return null;
}

/**
 * Cross-release reader for already-admitted records (from local NDJSON or ZIP archives):
 * - Tolerates N-1 (unversioned -> schemaVersion 1) and N+1 (preserves unknown fields without authority).
 * - Rejects breaking schemaVersion > TELEMETRY_SCHEMA_VERSION as an unreadable gap (never silently healthy).
 * - Emits only fixed, classified diagnostics so rejected values/credentials are never echoed into gaps.
 */
export function parseStoredTelemetryRecord(line) {
  let doc;
  try {
    doc = JSON.parse(line);
  } catch {
    return { ok: false, reason: 'invalid-json', error: 'Invalid JSON telemetry record' };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, reason: 'invalid-shape', error: 'Expected JSON object' };
  }
  const rawVer = doc.schemaVersion;
  if (rawVer !== undefined && rawVer !== null) {
    if (!Number.isInteger(rawVer) || rawVer < 1) {
      return { ok: false, reason: 'invalid-schema-version', error: 'Invalid telemetry schemaVersion' };
    }
    if (rawVer > TELEMETRY_SCHEMA_VERSION) {
      return {
        ok: false,
        reason: 'unsupported-schema-version',
        schemaVersion: rawVer,
        error: `Unsupported telemetry schemaVersion ${rawVer} (supports <= ${TELEMETRY_SCHEMA_VERSION})`,
      };
    }
  }

  if (typeof doc.recordId !== 'string' || doc.recordId.length === 0) {
    return { ok: false, reason: 'missing-record-id', error: 'Stored telemetry record requires persisted recordId' };
  }
  if (typeof doc.ts !== 'string' || !Number.isFinite(Date.parse(doc.ts))) {
    return { ok: false, reason: 'missing-or-invalid-timestamp', error: 'Stored telemetry record requires persisted ISO-8601 ts' };
  }

  if (doc.release !== undefined && doc.release !== null && (typeof doc.release !== 'object' || Array.isArray(doc.release))) {
    return { ok: false, reason: 'invalid-release-shape', error: 'Stored release field must be a plain object' };
  }
  if (doc.labels !== undefined && doc.labels !== null && (typeof doc.labels !== 'object' || Array.isArray(doc.labels))) {
    return { ok: false, reason: 'invalid-labels-shape', error: 'Stored labels field must be a plain object' };
  }
  if (doc.attrs !== undefined && doc.attrs !== null && (typeof doc.attrs !== 'object' || Array.isArray(doc.attrs))) {
    return { ok: false, reason: 'invalid-attrs-shape', error: 'Stored attrs field must be a plain object' };
  }

  // Validate known fields while preserving permitted unknown N+1 fields without granting authority.
  try {
    const validated = admitTelemetryRecord({
      ...doc,
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      labels: doc.labels
        ? Object.fromEntries(Object.entries(doc.labels).filter(([k]) => ALLOWED_METRIC_LABEL_KEYS.has(k)))
        : undefined,
      attrs: doc.attrs
        ? Object.fromEntries(Object.entries(doc.attrs).filter(([k]) => ALLOWED_EVENT_ATTR_KEYS.has(k)))
        : undefined,
    });
    const preserved = { ...doc, ...validated, schemaVersion: TELEMETRY_SCHEMA_VERSION };
    // Never allow persisted/archived JSON payloads to carry transport-only authority claims
    // (live provenance and authenticated sender MUST be bound strictly by Gateway transport metadata).
    delete preserved._authenticatedSender;
    delete preserved.authenticatedSender;
    delete preserved._provenance;
    delete preserved.provenance;
    if (doc.release) preserved.release = { ...doc.release, ...(validated.release || {}) };
    if (doc.labels) preserved.labels = { ...doc.labels, ...(validated.labels || {}) };
    if (doc.attrs) preserved.attrs = { ...doc.attrs, ...(validated.attrs || {}) };
    const unsafeUnknown = scanPreservedForUnsafe(preserved);
    if (unsafeUnknown) {
      return { ok: false, reason: 'unsafe-preserved-field', error: `Rejected unsafe value in preserved field (${unsafeUnknown})` };
    }
    return { ok: true, record: preserved };
  } catch {
    return { ok: false, reason: 'validation-failed', error: 'Stored telemetry record failed schema validation' };
  }
}

export function isPriorityFailureRecord(record) {
  if (!record || typeof record !== 'object') return false;
  if (record.severity === 'error' || record.severity === 'fatal') return true;
  if (record.outcome === 'failed' || record.outcome === 'rolled-back') return true;
  if (typeof record.failureCode === 'string' && record.failureCode.length > 0) return true;
  return false;
}
