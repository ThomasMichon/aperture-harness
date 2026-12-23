import { assertValidName } from '../gateway/protocol.mjs';
import { readVersionedState } from '../state-contract.mjs';

export const CHRONICLE_SERVICE = 'chronicle';
export const CHRONICLE_PROTOCOL = 'aperture-chronicle/1';
export const CHRONICLE_SCHEMA_VERSION = 1;
export const MAX_CHRONICLE_MESSAGE_BYTES = 512 * 1024;
export const MAX_CHRONICLE_REPLY_BYTES = 8 * 1024 * 1024;
export const DEFAULT_DRAIN_GRACE_MS = 15_000;
export const DEFAULT_MAX_DIGEST_BYTES = 64 * 1024;
export const DEFAULT_MAX_RAMPUP_BYTES = 24 * 1024;
export const DEFAULT_MAX_EVENTS_PER_SESSION = 500;
export const DEFAULT_MAX_SESSIONS_PER_LOG = 50;

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const VALID_QUOTA_KINDS = new Set(['static', 'file', 'http']);

export class ChronicleError extends Error {
  constructor(code, message, detail = undefined) {
    super(message);
    this.name = 'ChronicleError';
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function assertValidChronicleId(value, label = 'id') {
  if (typeof value !== 'string' || !SAFE_ID_RE.test(value)) {
    throw new ChronicleError('invalid-input', `Invalid ${label}: "${String(value)}"`);
  }
  return value;
}

function validatePositiveInt(val, label, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new ChronicleError('invalid-config', `${label} must be an integer between ${min} and ${max} (got ${String(val)})`);
  }
  return val;
}

function validateSessionRoot(root, idx) {
  if (!isPlainObject(root)) {
    throw new ChronicleError('invalid-config', `sessionRoots[${idx}] must be an object`);
  }
  const id = root.id ? assertValidChronicleId(root.id, `sessionRoots[${idx}].id`) : `sessions-${idx + 1}`;
  if (typeof root.containerPath !== 'string' || !root.containerPath.trim() || /[\r\n\0]/u.test(root.containerPath)) {
    throw new ChronicleError('invalid-config', `sessionRoots[${idx}].containerPath must be a valid non-empty path`);
  }
  return {
    ...root,
    id,
    containerPath: root.containerPath.trim(),
    hostPath: typeof root.hostPath === 'string' && root.hostPath.trim() ? root.hostPath.trim() : null,
    readOnly: true,
  };
}

function validateQuotaProvider(prov, idx) {
  if (!isPlainObject(prov)) {
    throw new ChronicleError('invalid-config', `quota.providers[${idx}] must be an object`);
  }
  const id = assertValidChronicleId(prov.id || `quota-${idx + 1}`, `quota.providers[${idx}].id`);
  const kind = prov.kind || 'static';
  if (!VALID_QUOTA_KINDS.has(kind)) {
    throw new ChronicleError('invalid-config', `Unsupported quota.providers[${idx}].kind "${String(kind)}" (expected: static | file | http)`);
  }
  let endpoint = null;
  if (kind === 'http') {
    if (typeof prov.endpoint !== 'string' || !prov.endpoint.trim()) {
      throw new ChronicleError('invalid-config', `quota.providers[${idx}].endpoint is required for kind "http"`);
    }
    let parsed;
    try { parsed = new URL(prov.endpoint.trim()); }
    catch { throw new ChronicleError('invalid-config', `Invalid quota.providers[${idx}].endpoint URL: "${prov.endpoint}"`); }
    if (parsed.protocol !== 'https:') {
      throw new ChronicleError('invalid-config', `quota.providers[${idx}].endpoint must use https:// (got "${parsed.origin}")`);
    }
    endpoint = parsed.toString();
  }
  if (kind === 'file') {
    if (typeof prov.path !== 'string' || !prov.path.trim() || /[\r\n\0]/u.test(prov.path)) {
      throw new ChronicleError('invalid-config', `quota.providers[${idx}].path is required for kind "file"`);
    }
  }
  const timeoutMs = prov.timeoutMs === undefined
    ? 10_000
    : validatePositiveInt(prov.timeoutMs, `quota.providers[${idx}].timeoutMs`, { min: 500, max: 60_000 });

  return {
    ...prov,
    id,
    kind,
    endpoint,
    path: kind === 'file' ? prov.path.trim() : null,
    unit: typeof prov.unit === 'string' && prov.unit.trim() ? prov.unit.trim() : 'requests',
    vaultBindingId: typeof prov.vaultBindingId === 'string' && prov.vaultBindingId.trim() ? prov.vaultBindingId.trim() : null,
    timeoutMs,
  };
}

function validateGatewaySection(gw) {
  if (!isPlainObject(gw)) {
    throw new ChronicleError('invalid-config', 'Chronicle config requires a "gateway" object');
  }
  const hasEndpoints = Array.isArray(gw.endpoints) && gw.endpoints.length > 0;
  const hasCarrier = Array.isArray(gw.carrierCommand) && gw.carrierCommand.length > 0;
  if (!hasEndpoints && !hasCarrier) {
    throw new ChronicleError('invalid-config', 'gateway requires non-empty endpoints[] or carrierCommand[]');
  }
  if (!isPlainObject(gw.auth)) {
    throw new ChronicleError('invalid-config', 'gateway.auth is required');
  }
  const hasAuthSource = Boolean(
    gw.auth.kind === 'vault'
    || gw.auth.kind === 'token-file'
    || gw.auth.kind === 'command'
    || gw.auth.tokenFile
    || (typeof gw.auth.token === 'string' && gw.auth.token.trim()),
  );
  if (!hasAuthSource) {
    throw new ChronicleError('invalid-config', 'gateway.auth must specify kind ("vault" | "token-file" | "command") or tokenFile/token');
  }
  return gw;
}

export function validateChronicleConfig(raw) {
  if (!isPlainObject(raw)) {
    throw new ChronicleError('invalid-config', 'Chronicle config must be a JSON object');
  }
  const schemaVersion = raw.schemaVersion === undefined || raw.schemaVersion === null ? 1 : raw.schemaVersion;
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1 || schemaVersion > CHRONICLE_SCHEMA_VERSION) {
    throw new ChronicleError('unsupported-schema', `Unsupported Chronicle config schemaVersion ${String(schemaVersion)} (supports <= ${CHRONICLE_SCHEMA_VERSION})`);
  }

  const machineId = assertValidName(raw.machineId, 'machineId');
  const generation = raw.generation === undefined
    ? 1
    : validatePositiveInt(raw.generation, 'generation', { min: 1, max: 1_000_000 });
  const gateway = validateGatewaySection(raw.gateway);
  const drainGraceMs = raw.drainGraceMs === undefined
    ? DEFAULT_DRAIN_GRACE_MS
    : validatePositiveInt(raw.drainGraceMs, 'drainGraceMs', { min: 100, max: 300_000 });

  const sessionRoots = [];
  const seenRoots = new Set();
  if (raw.sessionRoots !== undefined) {
    if (!Array.isArray(raw.sessionRoots)) {
      throw new ChronicleError('invalid-config', 'sessionRoots must be an array');
    }
    for (let i = 0; i < raw.sessionRoots.length; i++) {
      const r = validateSessionRoot(raw.sessionRoots[i], i);
      if (seenRoots.has(r.id)) {
        throw new ChronicleError('invalid-config', `Duplicate sessionRoot id "${r.id}"`);
      }
      seenRoots.add(r.id);
      sessionRoots.push(r);
    }
  }

  const quotaRaw = isPlainObject(raw.quota) ? raw.quota : {};
  const quotaProviders = [];
  const seenProviders = new Set();
  if (quotaRaw.providers !== undefined) {
    if (!Array.isArray(quotaRaw.providers)) {
      throw new ChronicleError('invalid-config', 'quota.providers must be an array');
    }
    for (let i = 0; i < quotaRaw.providers.length; i++) {
      const p = validateQuotaProvider(quotaRaw.providers[i], i);
      if (seenProviders.has(p.id)) {
        throw new ChronicleError('invalid-config', `Duplicate quota provider id "${p.id}"`);
      }
      seenProviders.add(p.id);
      quotaProviders.push(p);
    }
  }

  const limRaw = isPlainObject(raw.limits) ? raw.limits : {};
  const maxDigestBytes = limRaw.maxDigestBytes === undefined
    ? DEFAULT_MAX_DIGEST_BYTES
    : validatePositiveInt(limRaw.maxDigestBytes, 'limits.maxDigestBytes', { min: 1024, max: 1024 * 1024 });
  const maxRampUpBytes = limRaw.maxRampUpBytes === undefined
    ? DEFAULT_MAX_RAMPUP_BYTES
    : validatePositiveInt(limRaw.maxRampUpBytes, 'limits.maxRampUpBytes', { min: 1024, max: 512 * 1024 });
  const maxEventsPerSession = limRaw.maxEventsPerSession === undefined
    ? DEFAULT_MAX_EVENTS_PER_SESSION
    : validatePositiveInt(limRaw.maxEventsPerSession, 'limits.maxEventsPerSession', { min: 10, max: 10_000 });
  const maxSessionsPerLog = limRaw.maxSessionsPerLog === undefined
    ? DEFAULT_MAX_SESSIONS_PER_LOG
    : validatePositiveInt(limRaw.maxSessionsPerLog, 'limits.maxSessionsPerLog', { min: 1, max: 500 });

  if (raw.policy !== undefined && raw.policy !== null && !isPlainObject(raw.policy)) {
    throw new ChronicleError('invalid-config', 'policy must be an object');
  }
  const policy = isPlainObject(raw.policy) ? { ...raw.policy } : {};
  for (const listKey of ['allowedPrincipals', 'adminPrincipals', 'adminRoles', 'sessionLogAllowedPrincipals']) {
    if (policy[listKey] !== undefined && policy[listKey] !== null) {
      if (!Array.isArray(policy[listKey]) || policy[listKey].some(v => typeof v !== 'string' || !v || v !== v.trim())) {
        throw new ChronicleError('invalid-config', `policy.${listKey} must be an array of exact non-empty strings without surrounding whitespace`);
      }
      policy[listKey] = [...new Set(policy[listKey])];
    }
  }
  const redactSecrets = policy.redactSecrets !== false;

  return {
    ...raw,
    schemaVersion,
    machineId,
    generation,
    gateway,
    drainGraceMs,
    sessionRoots,
    quota: {
      ...quotaRaw,
      providers: quotaProviders,
    },
    limits: {
      ...limRaw,
      maxDigestBytes,
      maxRampUpBytes,
      maxEventsPerSession,
      maxSessionsPerLog,
    },
    policy: {
      ...policy,
      redactSecrets,
    },
  };
}

export function loadChronicleConfig(cfgPath) {
  const doc = readVersionedState(cfgPath, {
    supportedVersion: CHRONICLE_SCHEMA_VERSION,
    label: cfgPath,
  });
  return validateChronicleConfig(doc);
}

/**
 * Builds a hardened, stateless rootless OCI container spec for Aperture Chronicle.
 * - Read-only rootfs + bounded `/tmp` tmpfs (zero durable local state)
 * - Strictly `:ro` mounts for config, optional token/vault runtime, and optional session log roots
 */
export function buildChronicleContainerSpec({
  name = 'aperture-chronicle',
  image = 'aperture-chronicle:local',
  hostConfigDir,
  configFileName = 'chronicle.json',
  containerConfigDir = '/etc/aperture-chronicle',
  hostVaultRuntimeDir = null,
  hostTokenDir = null,
  sessionRoots = [],
  network = null,
  restart = 'unless-stopped',
  containerId = null,
} = {}) {
  if (!hostConfigDir || typeof hostConfigDir !== 'string') {
    throw new ChronicleError('invalid-config', 'buildChronicleContainerSpec requires hostConfigDir');
  }
  const mounts = [
    { source: hostConfigDir, target: containerConfigDir, readOnly: true },
  ];
  if (hostTokenDir) {
    mounts.push({ source: hostTokenDir, target: '/run/aperture-chronicle-auth', readOnly: true });
  }
  if (hostVaultRuntimeDir) {
    mounts.push({ source: hostVaultRuntimeDir, target: '/run/aperture-vault', readOnly: true });
  }
  for (const r of sessionRoots) {
    if (!r?.source || !r?.target) {
      throw new ChronicleError('invalid-config', 'Each sessionRoot mount requires { source, target }');
    }
    mounts.push({ source: r.source, target: r.target, readOnly: true });
  }

  const args = ['serve', '--config', `${containerConfigDir}/${configFileName}`];
  if (containerId) args.push('--container-id', String(containerId));

  return {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    name,
    image,
    readOnly: true,
    tmpfs: ['/tmp:rw,noexec,nosuid,size=64m'],
    userns: 'keep-id',
    restart,
    ...(network ? { network } : {}),
    mounts,
    args,
    labels: {
      'aperture.managed': 'true',
      'aperture.satellite': CHRONICLE_SERVICE,
      'aperture.stateless': 'true',
    },
  };
}
