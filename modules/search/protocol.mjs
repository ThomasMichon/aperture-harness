import { assertValidName } from '../gateway/protocol.mjs';
import { readVersionedState } from '../state-contract.mjs';

export const SEARCH_SERVICE = 'search';
export const SEARCH_PROTOCOL = 'aperture-search/1';
export const SEARCH_SCHEMA_VERSION = 1;
export const MAX_SEARCH_MESSAGE_BYTES = 512 * 1024;
export const MAX_SEARCH_REPLY_BYTES = 16 * 1024 * 1024;
export const DEFAULT_DRAIN_GRACE_MS = 15_000;
export const DEFAULT_CHUNK_LINES = 60;
export const DEFAULT_CHUNK_OVERLAP_LINES = 10;
export const DEFAULT_MAX_FILE_BYTES = 256 * 1024;
export const DEFAULT_MAX_FILES_PER_CORPUS = 2000;
export const DEFAULT_MAX_DOCS = 20_000;
export const DEFAULT_MAX_CHUNK_CHARS = 8192;
export const DEFAULT_EMBEDDING_DIMENSIONS = 128;

export const RESERVED_GATEWAY_CORPUS_ID = 'gateway-state';
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const VALID_EMBEDDING_MODES = new Set(['none', 'hash-ngram', 'http']);

export class SearchError extends Error {
  constructor(code, message, detail = undefined) {
    super(message);
    this.name = 'SearchError';
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function assertValidSearchId(value, label = 'id') {
  if (typeof value !== 'string' || !SAFE_ID_RE.test(value)) {
    throw new SearchError('invalid-input', `Invalid ${label}: "${String(value)}"`);
  }
  return value;
}

function validatePositiveInt(val, label, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new SearchError('invalid-config', `${label} must be an integer between ${min} and ${max} (got ${String(val)})`);
  }
  return val;
}

function validateCorpusSpec(corpus, idx) {
  if (!isPlainObject(corpus)) {
    throw new SearchError('invalid-config', `corpora[${idx}] must be an object`);
  }
  const id = corpus.id ? assertValidSearchId(corpus.id, `corpora[${idx}].id`) : `corpus-${idx + 1}`;
  if (id === RESERVED_GATEWAY_CORPUS_ID) {
    throw new SearchError('invalid-config', `corpora[${idx}].id "${RESERVED_GATEWAY_CORPUS_ID}" is reserved for Gateway central state`);
  }
  if (typeof corpus.containerPath !== 'string' || !corpus.containerPath.trim() || /[\r\n\0]/u.test(corpus.containerPath)) {
    throw new SearchError('invalid-config', `corpora[${idx}].containerPath must be a valid non-empty path`);
  }
  if (corpus.hostPath !== undefined && corpus.hostPath !== null) {
    if (typeof corpus.hostPath !== 'string' || !corpus.hostPath.trim() || /[\r\n\0]/u.test(corpus.hostPath)) {
      throw new SearchError('invalid-config', `corpora[${idx}].hostPath must be a valid non-empty path`);
    }
  }
  const extensions = Array.isArray(corpus.extensions)
    ? [...new Set(corpus.extensions.map(e => String(e || '').trim().toLowerCase()).filter(Boolean).map(e => (e.startsWith('.') ? e : `.${e}`)))]
    : [];
  const excludeDirs = Array.isArray(corpus.excludeDirs)
    ? [...new Set(corpus.excludeDirs.map(d => String(d || '').trim()).filter(Boolean))]
    : ['.git', 'node_modules', 'dist', 'build', '.venv', '__pycache__'];
  const maxFileBytes = corpus.maxFileBytes === undefined
    ? DEFAULT_MAX_FILE_BYTES
    : validatePositiveInt(corpus.maxFileBytes, `corpora[${idx}].maxFileBytes`, { min: 256, max: 16 * 1024 * 1024 });
  const maxFiles = corpus.maxFiles === undefined
    ? DEFAULT_MAX_FILES_PER_CORPUS
    : validatePositiveInt(corpus.maxFiles, `corpora[${idx}].maxFiles`, { min: 1, max: 50_000 });

  return {
    ...corpus,
    id,
    containerPath: corpus.containerPath.trim(),
    hostPath: corpus.hostPath ? corpus.hostPath.trim() : null,
    extensions,
    excludeDirs,
    maxFileBytes,
    maxFiles,
    readOnly: true,
  };
}

function validateEmbeddingsConfig(raw) {
  if (raw === undefined || raw === null) {
    return { mode: 'hash-ngram', dimensions: DEFAULT_EMBEDDING_DIMENSIONS };
  }
  if (!isPlainObject(raw)) {
    throw new SearchError('invalid-config', 'embeddings must be an object');
  }
  const mode = raw.mode || 'hash-ngram';
  if (!VALID_EMBEDDING_MODES.has(mode)) {
    throw new SearchError('invalid-config', `Unsupported embeddings.mode "${String(mode)}" (expected: none | hash-ngram | http)`);
  }
  const dimensions = (raw.dimensions === undefined || (raw.dimensions === null && mode === 'http'))
    ? (mode === 'http' ? null : DEFAULT_EMBEDDING_DIMENSIONS)
    : validatePositiveInt(raw.dimensions, 'embeddings.dimensions', { min: 16, max: 4096 });
  const timeoutMs = raw.timeoutMs === undefined
    ? 15_000
    : validatePositiveInt(raw.timeoutMs, 'embeddings.timeoutMs', { min: 500, max: 120_000 });

  let endpoint = null;
  if (mode === 'http') {
    if (typeof raw.endpoint !== 'string' || !raw.endpoint.trim()) {
      throw new SearchError('invalid-config', 'embeddings.endpoint is required when embeddings.mode is "http"');
    }
    let parsed;
    try { parsed = new URL(raw.endpoint.trim()); }
    catch { throw new SearchError('invalid-config', `Invalid embeddings.endpoint URL: "${raw.endpoint}"`); }
    if (parsed.protocol !== 'https:') {
      throw new SearchError('invalid-config', `embeddings.endpoint must use https:// (got "${parsed.origin}")`);
    }
    endpoint = parsed.toString();
  }

  return {
    ...raw,
    mode,
    dimensions,
    timeoutMs,
    endpoint,
    model: typeof raw.model === 'string' && raw.model.trim() ? raw.model.trim() : null,
    vaultBindingId: typeof raw.vaultBindingId === 'string' && raw.vaultBindingId.trim() ? raw.vaultBindingId.trim() : null,
    allowRemoteGatewayState: raw.allowRemoteGatewayState === true,
  };
}

function validateGatewaySection(gw) {
  if (!isPlainObject(gw)) {
    throw new SearchError('invalid-config', 'Search config requires a "gateway" object');
  }
  const hasEndpoints = Array.isArray(gw.endpoints) && gw.endpoints.length > 0;
  const hasCarrier = Array.isArray(gw.carrierCommand) && gw.carrierCommand.length > 0;
  if (!hasEndpoints && !hasCarrier) {
    throw new SearchError('invalid-config', 'gateway requires non-empty endpoints[] or carrierCommand[]');
  }
  if (!isPlainObject(gw.auth)) {
    throw new SearchError('invalid-config', 'gateway.auth is required');
  }
  const hasAuthSource = Boolean(
    gw.auth.kind === 'vault'
    || gw.auth.kind === 'token-file'
    || gw.auth.kind === 'command'
    || gw.auth.tokenFile
    || (typeof gw.auth.token === 'string' && gw.auth.token.trim()),
  );
  if (!hasAuthSource) {
    throw new SearchError('invalid-config', 'gateway.auth must specify kind ("vault" | "token-file" | "command") or tokenFile/token');
  }
  return gw;
}

export function validateSearchConfig(raw) {
  if (!isPlainObject(raw)) {
    throw new SearchError('invalid-config', 'Search config must be a JSON object');
  }
  const schemaVersion = raw.schemaVersion === undefined || raw.schemaVersion === null ? 1 : raw.schemaVersion;
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1 || schemaVersion > SEARCH_SCHEMA_VERSION) {
    throw new SearchError('unsupported-schema', `Unsupported Search config schemaVersion ${String(schemaVersion)} (supports <= ${SEARCH_SCHEMA_VERSION})`);
  }

  const machineId = assertValidName(raw.machineId, 'machineId');
  const generation = raw.generation === undefined
    ? 1
    : validatePositiveInt(raw.generation, 'generation', { min: 1, max: 1_000_000 });
  const gateway = validateGatewaySection(raw.gateway);
  const drainGraceMs = raw.drainGraceMs === undefined
    ? DEFAULT_DRAIN_GRACE_MS
    : validatePositiveInt(raw.drainGraceMs, 'drainGraceMs', { min: 100, max: 300_000 });

  const corpora = [];
  const seenIds = new Set();
  if (raw.corpora !== undefined) {
    if (!Array.isArray(raw.corpora)) {
      throw new SearchError('invalid-config', 'corpora must be an array');
    }
    for (let i = 0; i < raw.corpora.length; i++) {
      const c = validateCorpusSpec(raw.corpora[i], i);
      if (seenIds.has(c.id)) {
        throw new SearchError('invalid-config', `Duplicate corpus id "${c.id}"`);
      }
      seenIds.add(c.id);
      corpora.push(c);
    }
  }

  const idxRaw = isPlainObject(raw.index) ? raw.index : {};
  const chunkLines = idxRaw.chunkLines === undefined
    ? DEFAULT_CHUNK_LINES
    : validatePositiveInt(idxRaw.chunkLines, 'index.chunkLines', { min: 5, max: 1000 });
  const chunkOverlapLines = idxRaw.chunkOverlapLines === undefined
    ? Math.min(DEFAULT_CHUNK_OVERLAP_LINES, Math.floor(chunkLines / 2))
    : validatePositiveInt(idxRaw.chunkOverlapLines, 'index.chunkOverlapLines', { min: 0, max: Math.max(0, chunkLines - 1) });
  const maxDocs = idxRaw.maxDocs === undefined
    ? DEFAULT_MAX_DOCS
    : validatePositiveInt(idxRaw.maxDocs, 'index.maxDocs', { min: 1, max: 200_000 });
  const maxChunkChars = idxRaw.maxChunkChars === undefined
    ? DEFAULT_MAX_CHUNK_CHARS
    : validatePositiveInt(idxRaw.maxChunkChars, 'index.maxChunkChars', { min: 256, max: 65_536 });

  const embeddings = validateEmbeddingsConfig(raw.embeddings);
  if (raw.policy !== undefined && raw.policy !== null && !isPlainObject(raw.policy)) {
    throw new SearchError('invalid-config', 'policy must be an object');
  }
  const policy = isPlainObject(raw.policy) ? { ...raw.policy } : {};
  for (const listKey of ['allowedPrincipals', 'adminPrincipals', 'adminRoles', 'gatewayStateAllowedPrincipals', 'stateAllowedPrincipals']) {
    if (policy[listKey] !== undefined && policy[listKey] !== null) {
      if (!Array.isArray(policy[listKey]) || policy[listKey].some(v => typeof v !== 'string' || !v || v !== v.trim())) {
        throw new SearchError('invalid-config', `policy.${listKey} must be an array of exact non-empty strings without surrounding whitespace`);
      }
      policy[listKey] = [...new Set(policy[listKey])];
    }
  }

  return {
    ...raw,
    schemaVersion,
    machineId,
    generation,
    gateway,
    drainGraceMs,
    includeGatewayState: raw.includeGatewayState !== false,
    corpora,
    index: {
      ...idxRaw,
      chunkLines,
      chunkOverlapLines,
      maxDocs,
      maxChunkChars,
    },
    embeddings,
    policy,
  };
}

export function loadSearchConfig(cfgPath) {
  const doc = readVersionedState(cfgPath, {
    supportedVersion: SEARCH_SCHEMA_VERSION,
    label: cfgPath,
  });
  return validateSearchConfig(doc);
}

/**
 * Builds a hardened, stateless rootless OCI container spec for Aperture Search.
 * - Read-only rootfs (`readOnly: true`) + bounded `/tmp` tmpfs (zero durable local state)
 * - Dedicated `:ro` config dir, optional `:ro` token/vault dirs, and strictly `:ro` corpus mounts
 */
export function buildSearchContainerSpec({
  name = 'aperture-search',
  image = 'aperture-search:local',
  hostConfigDir,
  configFileName = 'search.json',
  containerConfigDir = '/etc/aperture-search',
  hostVaultRuntimeDir = null,
  hostTokenDir = null,
  corpora = [],
  network = null,
  restart = 'unless-stopped',
  containerId = null,
} = {}) {
  if (!hostConfigDir || typeof hostConfigDir !== 'string') {
    throw new SearchError('invalid-config', 'buildSearchContainerSpec requires hostConfigDir');
  }
  const mounts = [
    { source: hostConfigDir, target: containerConfigDir, readOnly: true },
  ];
  if (hostTokenDir) {
    mounts.push({ source: hostTokenDir, target: '/run/aperture-search-auth', readOnly: true });
  }
  if (hostVaultRuntimeDir) {
    mounts.push({ source: hostVaultRuntimeDir, target: '/run/aperture-vault', readOnly: true });
  }
  for (const c of corpora) {
    if (!c?.source || !c?.target) {
      throw new SearchError('invalid-config', 'Each corpus mount requires { source, target }');
    }
    mounts.push({ source: c.source, target: c.target, readOnly: true });
  }

  const args = ['serve', '--config', `${containerConfigDir}/${configFileName}`];
  if (containerId) args.push('--container-id', String(containerId));

  return {
    schemaVersion: SEARCH_SCHEMA_VERSION,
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
      'aperture.satellite': SEARCH_SERVICE,
      'aperture.stateless': 'true',
    },
  };
}
