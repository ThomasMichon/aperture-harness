import { assertValidName } from '../gateway/protocol.mjs';
import { readVersionedState } from '../state-contract.mjs';

export const BRIDGE_SERVICE = 'bridge';
export const BRIDGE_PROTOCOL = 'aperture-bridge/1';
export const BRIDGE_SCHEMA_VERSION = 1;
export const MAX_BRIDGE_MESSAGE_BYTES = 512 * 1024;
export const MAX_BRIDGE_REPLY_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_SESSIONS = 32;
export const DEFAULT_MAX_TRANSCRIPT_EVENTS = 500;
export const DEFAULT_MAX_OUTPUT_CHARS = 256 * 1024;
export const DEFAULT_TURN_TIMEOUT_MS = 120_000;
export const DEFAULT_DRAIN_GRACE_MS = 15_000;

const VALID_BACKEND_KINDS = new Set(['stdio-ndjson', 'command']);
const SAFE_BACKEND_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;

export class BridgeError extends Error {
  constructor(code, message, detail = undefined) {
    super(message);
    this.name = 'BridgeError';
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function assertValidBridgeId(value, label = 'id') {
  if (typeof value !== 'string' || !SAFE_ID_RE.test(value)) {
    throw new BridgeError('invalid-input', `Invalid ${label}: "${String(value)}"`);
  }
  return value;
}

export function assertValidBackendName(name) {
  if (typeof name !== 'string' || !SAFE_BACKEND_NAME_RE.test(name)) {
    throw new BridgeError('invalid-input', `Invalid backend name: "${String(name)}"`);
  }
  return name;
}

function validatePositiveInt(val, label, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new BridgeError('invalid-config', `${label} must be an integer between ${min} and ${max} (got ${String(val)})`);
  }
  return val;
}

export function validateBackendSpec(name, spec) {
  assertValidBackendName(name);
  if (!isPlainObject(spec)) {
    throw new BridgeError('invalid-config', `Backend "${name}" specification must be a JSON object`);
  }
  const kind = spec.kind || 'stdio-ndjson';
  if (!VALID_BACKEND_KINDS.has(kind)) {
    throw new BridgeError('invalid-config', `Backend "${name}" has unsupported kind "${String(kind)}" (expected: stdio-ndjson | command)`);
  }
  if (typeof spec.command !== 'string' || !spec.command.trim()) {
    throw new BridgeError('invalid-config', `Backend "${name}" requires a non-empty string "command"`);
  }
  if (spec.args !== undefined && (!Array.isArray(spec.args) || !spec.args.every(a => typeof a === 'string'))) {
    throw new BridgeError('invalid-config', `Backend "${name}" "args" must be an array of strings`);
  }
  if (spec.cwd !== undefined && spec.cwd !== null && (typeof spec.cwd !== 'string' || !spec.cwd.trim())) {
    throw new BridgeError('invalid-config', `Backend "${name}" "cwd" must be a non-empty string when provided`);
  }
  if (spec.envAllowlist !== undefined && (!Array.isArray(spec.envAllowlist) || !spec.envAllowlist.every(k => typeof k === 'string' && k.trim()))) {
    throw new BridgeError('invalid-config', `Backend "${name}" "envAllowlist" must be an array of non-empty strings`);
  }
  if (spec.timeoutMs !== undefined) {
    validatePositiveInt(spec.timeoutMs, `backends.${name}.timeoutMs`, { min: 100, max: 3_600_000 });
  }
  return {
    ...spec,
    kind,
    command: spec.command.trim(),
    args: spec.args ? [...spec.args] : [],
  };
}

/**
 * Validates an Aperture Bridge satellite configuration record while preserving
 * all unknown N+1 fields (cross-release state contract).
 */
export function validateBridgeConfig(cfg) {
  if (!isPlainObject(cfg)) {
    throw new BridgeError('invalid-config', 'Bridge config must be a JSON object');
  }
  const rawVer = cfg.schemaVersion ?? 1;
  if (!Number.isInteger(rawVer) || rawVer < 1 || rawVer > BRIDGE_SCHEMA_VERSION) {
    throw new BridgeError(
      'unsupported-schema',
      `Unsupported Bridge config schemaVersion ${String(rawVer)} (reader supports <= ${BRIDGE_SCHEMA_VERSION})`,
    );
  }
  if (typeof cfg.machineId !== 'string' || !cfg.machineId.trim()) {
    throw new BridgeError('invalid-config', 'Bridge config requires a valid "machineId"');
  }
  try {
    assertValidName(cfg.machineId, 'machineId');
  } catch (err) {
    throw new BridgeError('invalid-config', err.message);
  }

  const generation = cfg.generation === undefined ? 1 : validatePositiveInt(cfg.generation, 'generation', { min: 1, max: 1_000_000 });

  if (!isPlainObject(cfg.gateway)) {
    throw new BridgeError('invalid-config', 'Bridge config requires a "gateway" object');
  }
  const hasEndpoints = Array.isArray(cfg.gateway.endpoints) && cfg.gateway.endpoints.length > 0 && cfg.gateway.endpoints.every(e => typeof e === 'string' && e.trim());
  const hasCarrierCmd = Array.isArray(cfg.gateway.carrierCommand) && cfg.gateway.carrierCommand.length > 0 && cfg.gateway.carrierCommand.every(e => typeof e === 'string');
  if (!hasEndpoints && !hasCarrierCmd) {
    throw new BridgeError('invalid-config', 'Bridge config "gateway" requires non-empty "endpoints" or "carrierCommand"');
  }
  if (cfg.gateway.hubMachineId !== undefined && cfg.gateway.hubMachineId !== null) {
    try { assertValidName(cfg.gateway.hubMachineId, 'gateway.hubMachineId'); }
    catch (err) { throw new BridgeError('invalid-config', err.message); }
  }

  const normalizedBackends = {};
  if (cfg.backends !== undefined) {
    if (!isPlainObject(cfg.backends)) {
      throw new BridgeError('invalid-config', 'Bridge config "backends" must be an object mapping backend names to specifications');
    }
    for (const [name, spec] of Object.entries(cfg.backends)) {
      normalizedBackends[name] = validateBackendSpec(name, spec);
    }
  }

  if (cfg.defaultBackend !== undefined && cfg.defaultBackend !== null) {
    assertValidBackendName(cfg.defaultBackend);
    if (Object.keys(normalizedBackends).length > 0 && !Object.hasOwn(normalizedBackends, cfg.defaultBackend)) {
      throw new BridgeError('invalid-config', `defaultBackend "${cfg.defaultBackend}" is not defined in backends`);
    }
  }

  if (cfg.dispatch !== undefined) {
    if (!isPlainObject(cfg.dispatch)) throw new BridgeError('invalid-config', 'Bridge config "dispatch" must be an object');
    if (cfg.dispatch.pollIntervalMs !== undefined) {
      validatePositiveInt(cfg.dispatch.pollIntervalMs, 'dispatch.pollIntervalMs', { min: 100, max: 3_600_000 });
    }
    if (cfg.dispatch.leaseTtlSec !== undefined) {
      validatePositiveInt(cfg.dispatch.leaseTtlSec, 'dispatch.leaseTtlSec', { min: 5, max: 86_400 });
    }
    if (cfg.dispatch.maxConcurrentTasks !== undefined) {
      validatePositiveInt(cfg.dispatch.maxConcurrentTasks, 'dispatch.maxConcurrentTasks', { min: 1, max: 256 });
    }
    if (cfg.dispatch.capabilities !== undefined && (!Array.isArray(cfg.dispatch.capabilities) || !cfg.dispatch.capabilities.every(c => typeof c === 'string'))) {
      throw new BridgeError('invalid-config', 'dispatch.capabilities must be an array of strings');
    }
  }

  if (cfg.policy !== undefined) {
    if (!isPlainObject(cfg.policy)) throw new BridgeError('invalid-config', 'Bridge config "policy" must be an object');
    if (cfg.policy.maxSessions !== undefined) {
      validatePositiveInt(cfg.policy.maxSessions, 'policy.maxSessions', { min: 1, max: 1024 });
    }
    if (cfg.policy.maxTurnTimeoutMs !== undefined) {
      validatePositiveInt(cfg.policy.maxTurnTimeoutMs, 'policy.maxTurnTimeoutMs', { min: 100, max: 3_600_000 });
    }
    if (cfg.policy.maxTranscriptEvents !== undefined) {
      validatePositiveInt(cfg.policy.maxTranscriptEvents, 'policy.maxTranscriptEvents', { min: 1, max: 10_000 });
    }
    if (cfg.policy.allowedPrincipals !== undefined && (!Array.isArray(cfg.policy.allowedPrincipals) || !cfg.policy.allowedPrincipals.every(p => typeof p === 'string'))) {
      throw new BridgeError('invalid-config', 'policy.allowedPrincipals must be an array of strings');
    }
    if (cfg.policy.adminRoles !== undefined && (!Array.isArray(cfg.policy.adminRoles) || !cfg.policy.adminRoles.every(r => typeof r === 'string'))) {
      throw new BridgeError('invalid-config', 'policy.adminRoles must be an array of strings');
    }
    if (cfg.policy.adminPrincipals !== undefined && (!Array.isArray(cfg.policy.adminPrincipals) || !cfg.policy.adminPrincipals.every(p => typeof p === 'string'))) {
      throw new BridgeError('invalid-config', 'policy.adminPrincipals must be an array of strings');
    }
    if (cfg.policy.trustedPeerPrincipals !== undefined && (!Array.isArray(cfg.policy.trustedPeerPrincipals) || !cfg.policy.trustedPeerPrincipals.every(p => typeof p === 'string'))) {
      throw new BridgeError('invalid-config', 'policy.trustedPeerPrincipals must be an array of strings');
    }
  }

  if (cfg.drainGraceMs !== undefined) {
    validatePositiveInt(cfg.drainGraceMs, 'drainGraceMs', { min: 100, max: 600_000 });
  }

  // Return normalized view while preserving every unknown N+1 top-level and nested field.
  return {
    ...cfg,
    schemaVersion: rawVer,
    machineId: cfg.machineId,
    generation,
    backends: normalizedBackends,
    drainGraceMs: cfg.drainGraceMs ?? DEFAULT_DRAIN_GRACE_MS,
  };
}

export function loadBridgeConfig(filePath) {
  const doc = readVersionedState(filePath, {
    supportedVersion: BRIDGE_SCHEMA_VERSION,
    label: filePath,
  });
  return validateBridgeConfig(doc);
}

/**
 * Builds a stateless, replaceable rootless Podman OCI container deployment spec
 * (compatible with `modules/containers/manager.mjs`) for an Aperture Bridge satellite:
 * - Read-only root filesystem (`readOnly: true`) and zero local database volumes (all
 *   durable state lives in Gateway's central `gateway-state` store).
 * - Preserves host UID via `keepId: true` so read-only mounted Vault / token files keep
 *   strict `0600` ownership without loosening permissions.
 * - Zero secrets baked into layers or command-line args; pulls short-lived credentials
 *   on demand from Vault or a read-only mounted token file.
 */
export function buildBridgeContainerSpec({
  name = 'aperture-bridge',
  image = 'aperture-bridge:local',
  hostConfigDir = null,
  configFileName = 'bridge.json',
  containerConfigDir = '/etc/aperture-bridge',
  hostVaultRuntimeDir = null,
  containerVaultRuntimeDir = '/run/aperture-vault',
  hostTokenDir = null,
  containerTokenDir = '/run/aperture-bridge-auth',
  workspaces = [],
  network = null,
  restart = 'unless-stopped',
  containerId = null,
} = {}) {
  if (!hostConfigDir || typeof hostConfigDir !== 'string') {
    throw new BridgeError('invalid-input', 'hostConfigDir is required to mount a dedicated read-only config directory (supports atomic config replacement)');
  }
  if (!containerConfigDir || !containerConfigDir.startsWith('/')) {
    throw new BridgeError('invalid-input', 'containerConfigDir must be an absolute container path');
  }
  if (!configFileName || typeof configFileName !== 'string' || /[/\\\0]/u.test(configFileName) || configFileName === '.' || configFileName === '..') {
    throw new BridgeError('invalid-input', `Invalid configFileName: "${String(configFileName)}"`);
  }

  const normalizedConfigDir = containerConfigDir.endsWith('/') && containerConfigDir.length > 1
    ? containerConfigDir.slice(0, -1)
    : containerConfigDir;
  const containerConfigFile = `${normalizedConfigDir}/${configFileName}`;

  const mounts = [
    { source: hostConfigDir, target: normalizedConfigDir, readOnly: true },
  ];
  if (hostVaultRuntimeDir) {
    mounts.push({ source: String(hostVaultRuntimeDir), target: containerVaultRuntimeDir, readOnly: true });
  }
  if (hostTokenDir) {
    mounts.push({ source: String(hostTokenDir), target: containerTokenDir, readOnly: true });
  }
  for (const ws of workspaces || []) {
    if (!ws || typeof ws.source !== 'string' || typeof ws.target !== 'string' || !ws.target.startsWith('/')) {
      throw new BridgeError('invalid-input', 'Each workspace mount must provide string "source" and absolute container "target"');
    }
    mounts.push({ source: ws.source, target: ws.target, readOnly: ws.readOnly === true });
  }

  const args = ['serve', '--config', containerConfigFile];
  if (containerId) args.push('--container-id', String(containerId));

  return {
    name,
    image,
    keepId: true,
    readOnly: true,
    restart,
    ...(network ? { network: String(network) } : {}),
    mounts,
    ports: [],
    args,
  };
}
