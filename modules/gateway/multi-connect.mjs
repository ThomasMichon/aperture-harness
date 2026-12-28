import { createHash } from 'node:crypto';
import { existsSync, readdirSync } from 'node:fs';
import { createConnection } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, join, resolve } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { readVersionedState } from '../state-contract.mjs';
import { normalizeUpgradeHeaders } from './carriers.mjs';
import { assertValidName } from './protocol.mjs';
import { openPipeStream } from './ssh-bridge.mjs';
import { assertValidNamespace } from './ssh-config.mjs';

const MAX_VAULT_STREAM_REQ_BYTES = 64 * 1024;
const MAX_VAULT_STREAM_PENDING = 8;
const MAX_VAULT_REPLY_BYTES = 128 * 1024;

function makeVaultRefusal(code, error, extra = {}) {
  return { ok: false, code, error, ...extra };
}

function defaultLocalVaultRuntimeDir() {
  if (process.platform === 'win32') {
    return join(process.env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local'), 'aperture-harness', 'runtime');
  }
  return join(homedir(), '.local', 'share', 'aperture-harness', 'runtime');
}

function resolveLocalVaultPipePath({ pipePath = null, runtimeDir = null, scopeKey = 'default' } = {}) {
  if (typeof pipePath === 'string' && pipePath.trim()) return pipePath.trim();
  const safeScope = String(scopeKey || 'default').trim() || 'default';
  const rt = runtimeDir || defaultLocalVaultRuntimeDir();
  const ptr = join(rt, safeScope === 'default' ? 'active-vault.json' : `active-vault-${safeScope}.json`);
  if (existsSync(ptr)) {
    try {
      const info = readVersionedState(ptr, { label: ptr });
      const ptrScope = typeof info?.scope === 'string' && info.scope.trim() ? info.scope.trim() : 'default';
      if (ptrScope === safeScope) {
        if (process.platform !== 'win32'
          && typeof info?.socketName === 'string'
          && /^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(info.socketName.trim())) {
          return join(rt, info.socketName.trim());
        }
        if (typeof info?.pipePath === 'string' && info.pipePath.trim()) return info.pipePath.trim();
      }
    } catch {}
  }
  if (process.platform === 'win32') {
    const userKey = String(process.env.USERNAME || process.env.USER || homedir()).toLowerCase();
    const hash = createHash('sha256')
      .update(JSON.stringify([userKey, rt.toLowerCase(), safeScope]))
      .digest('hex')
      .slice(0, 16);
    return `\\\\.\\pipe\\aperture-vault-${hash}`;
  }
  const hash = createHash('sha256').update(safeScope).digest('hex').slice(0, 16);
  const baseDir = rt || process.env.XDG_RUNTIME_DIR || join(tmpdir(), `aperture-vault-${process.getuid?.() ?? 'u'}`);
  return join(baseDir, `aperture-vault-${hash}.sock`);
}

function sendLocalVaultIpc(req, opts = {}) {
  const targetPipe = resolveLocalVaultPipePath(opts);
  const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : 20_000;
  return new Promise(resolvePromise => {
    let settled = false;
    let buf = '';
    const finish = val => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolvePromise(val);
    };
    const sock = createConnection(targetPipe);
    sock.setEncoding('utf8');
    const timer = setTimeout(() => finish(makeVaultRefusal('provider_unavailable', `Local Vault relay timed out (${timeoutMs} ms)`, { retryable: true })), timeoutMs);
    timer.unref();
    sock.on('connect', () => {
      try { sock.write(`${JSON.stringify(req)}\n`); }
      catch (err) { finish(makeVaultRefusal('provider_unavailable', `Local Vault write error: ${err.message}`, { retryable: true })); }
    });
    sock.on('data', chunk => {
      buf += chunk;
      if (Buffer.byteLength(buf, 'utf8') > MAX_VAULT_REPLY_BYTES) {
        finish(makeVaultRefusal('provider_unavailable', 'Local Vault response exceeded size limit'));
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        try { finish(JSON.parse(buf.slice(0, nl).trim())); }
        catch { finish(makeVaultRefusal('provider_unavailable', 'Local Vault returned malformed JSON')); }
      }
    });
    sock.on('error', err => finish(makeVaultRefusal('provider_unavailable', `Local Vault unreachable at ${targetPipe} (${err.code || err.message})`, { retryable: true })));
    sock.on('close', () => { if (!settled) finish(makeVaultRefusal('provider_unavailable', 'Local Vault closed without reply', { retryable: true })); });
  });
}

// Normalizes a single connector entry (from single-namespace `gateway-connector.json`,
// multi-namespace `connectors[]` / `namespaces{}` config, or a `gateway-connectors.d/*.json` drop-in).
function validateSingleConnectorEntry(raw, {
  sourcePath,
  forcedNamespace = null,
  requireNamespace = false,
} = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid connector entry in ${sourcePath}: expected an object`);
  }
  assertValidName(raw.machineId, 'machineId');
  const rawNs = forcedNamespace ?? raw.namespace ?? null;
  const namespace = rawNs ? assertValidNamespace(String(rawNs).trim()) : null;
  if (requireNamespace && !namespace) {
    throw new Error(`Multi-namespace connector entry in ${sourcePath} requires a valid "namespace"`);
  }
  const hasEndpoints = Array.isArray(raw.endpoints) && raw.endpoints.length > 0;
  if (raw.carrier !== undefined && raw.carrier !== null) {
    if (typeof raw.carrier !== 'object' || raw.carrier.type !== 'stdio-cmd' || typeof raw.carrier.command !== 'string' || !raw.carrier.command.trim()) {
      throw new Error(`Invalid carrier in ${sourcePath}: expected { type: "stdio-cmd", command: "<exe>", args?: [...] }`);
    }
  }
  if (!hasEndpoints && !raw.carrier) {
    throw new Error(`Connector entry (${namespace || raw.machineId}) in ${sourcePath} requires endpoints or a stdio-cmd carrier`);
  }
  if (raw.vaultRelay !== undefined && raw.vaultRelay !== null) {
    if (typeof raw.vaultRelay !== 'object' || Array.isArray(raw.vaultRelay)) {
      throw new Error(`Invalid vaultRelay config in ${sourcePath}: expected an object`);
    }
    if (raw.vaultRelay.enabled !== false) {
      const principals = Array.isArray(raw.vaultRelay.allowedPrincipals)
        ? raw.vaultRelay.allowedPrincipals.map(p => String(p || '').trim()).filter(Boolean)
        : [];
      if (principals.length === 0) {
        throw new Error(`vaultRelay in ${sourcePath} (${namespace || raw.machineId}) requires a non-empty allowedPrincipals allowlist`);
      }
    }
  }
  if (raw.wsHeaders !== undefined && raw.wsHeaders !== null) {
    if (typeof raw.wsHeaders !== 'object' || Array.isArray(raw.wsHeaders)) {
      throw new Error(`Invalid wsHeaders config in ${sourcePath}: expected an object`);
    }
    const hasHeadersFile = typeof raw.wsHeaders.headersFile === 'string' && raw.wsHeaders.headersFile.trim().length > 0;
    const hasCommand = typeof raw.wsHeaders.command === 'string' && raw.wsHeaders.command.trim().length > 0;
    if (raw.wsHeaders.headersFile !== undefined && raw.wsHeaders.headersFile !== null && !hasHeadersFile) {
      throw new Error(`Invalid wsHeaders.headersFile in ${sourcePath}: expected a non-empty path string`);
    }
    if (raw.wsHeaders.command !== undefined && raw.wsHeaders.command !== null && !hasCommand) {
      throw new Error(`Invalid wsHeaders.command in ${sourcePath}: expected a non-empty command string`);
    }
    if (hasHeadersFile && hasCommand) {
      throw new Error(`Invalid wsHeaders in ${sourcePath}: cannot specify both headersFile and command`);
    }
    if (raw.wsHeaders.args !== undefined && !Array.isArray(raw.wsHeaders.args)) {
      throw new Error(`Invalid wsHeaders.args in ${sourcePath}: expected an array`);
    }
    const hasStatic = raw.wsHeaders.headers !== undefined && raw.wsHeaders.headers !== null;
    const staticNormalized = hasStatic ? normalizeUpgradeHeaders(raw.wsHeaders.headers, `wsHeaders.headers in ${sourcePath}`) : {};
    if (!hasHeadersFile && !hasCommand && Object.keys(staticNormalized).length === 0) {
      throw new Error(`Invalid wsHeaders in ${sourcePath}: must provide headersFile, command, or non-empty headers`);
    }
  }
  const extraWatchFiles = [];
  if (typeof raw.wsHeaders?.headersFile === 'string' && raw.wsHeaders.headersFile.trim()) {
    extraWatchFiles.push(raw.wsHeaders.headersFile.trim());
  }
  return {
    ...raw,
    namespace,
    sourcePath,
    watchFiles: [...(Array.isArray(raw.watchFiles) ? raw.watchFiles.map(String) : []), ...extraWatchFiles],
  };
}

/**
 * Loads one or more isolated Gateway Connector configurations from:
 * 1. `cfgPath` (`gateway-connector.json`):
 *    - Legacy single-namespace object (`{ machineId, namespace?, endpoints, carrier?, auth, ssh? }`), OR
 *    - Multi-namespace container (`{ schemaVersion: 1, connectors: [...], connectorsDir? }` or
 *      `{ schemaVersion: 1, namespaces: { <ns>: { ... } }, connectorsDir? }`).
 * 2. Optional drop-in directory (`connectorsDir`, defaulting to sibling `gateway-connectors.d/`
 *    when present) so each knowledge repo / consuming suite supplies its own isolated `<ns>.json`
 *    file without conflicting edits to a single JSON file.
 *
 * Fails closed on duplicate namespaces across sources.
 */
export function loadGatewayConnectorEntries({
  cfgPath = null,
  connectorsDir = null,
  defaultNamespace = null,
} = {}) {
  const absCfgPath = cfgPath ? resolve(cfgPath) : null;
  let mainDoc = null;
  const watchPaths = [];
  const watchDirs = [];
  const errors = [];

  // Always watch cfgPath even if currently absent so creating it triggers live reload.
  if (absCfgPath) watchPaths.push(absCfgPath);

  if (absCfgPath && existsSync(absCfgPath)) {
    try {
      const parsed = readVersionedState(absCfgPath, { label: absCfgPath });
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        errors.push({ sourcePath: absCfgPath, error: 'gateway-connector.json must be an object' });
      } else {
        mainDoc = parsed;
      }
    } catch (err) {
      errors.push({ sourcePath: absCfgPath, error: err.message });
    }
  }

  // Always retain the prospective drop-in directory (explicit or sibling `gateway-connectors.d/`)
  // so creating the directory later and adding `<ns>.json` triggers live discovery.
  let resolvedDropInDir = null;
  if (typeof connectorsDir === 'string' && connectorsDir.trim()) {
    resolvedDropInDir = resolve(connectorsDir.trim());
  } else if (mainDoc && typeof mainDoc.connectorsDir === 'string' && mainDoc.connectorsDir.trim()) {
    resolvedDropInDir = absCfgPath
      ? resolve(dirname(absCfgPath), mainDoc.connectorsDir.trim())
      : resolve(mainDoc.connectorsDir.trim());
  } else if (absCfgPath) {
    resolvedDropInDir = join(dirname(absCfgPath), 'gateway-connectors.d');
  }

  const dropInFiles = [];
  if (resolvedDropInDir) {
    watchDirs.push(resolvedDropInDir);
    if (existsSync(resolvedDropInDir)) {
      for (const entry of readdirSync(resolvedDropInDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
        if (!entry.isFile() || !entry.name.toLowerCase().endsWith('.json')) continue;
        dropInFiles.push(join(resolvedDropInDir, entry.name));
      }
    }
  }

  const rawEntries = [];
  const isMainMulti = Boolean(
    mainDoc && (Array.isArray(mainDoc.connectors) || (mainDoc.namespaces && typeof mainDoc.namespaces === 'object' && !Array.isArray(mainDoc.namespaces))),
  );
  const hasInlineSingle = Boolean(
    mainDoc && !isMainMulti && (mainDoc.machineId || Array.isArray(mainDoc.endpoints) || mainDoc.carrier),
  );

  if (isMainMulti) {
    if (Array.isArray(mainDoc.connectors)) {
      for (const item of mainDoc.connectors) {
        if (item?.enabled === false) continue;
        rawEntries.push({ raw: item, sourcePath: absCfgPath, forcedNamespace: null });
      }
    }
    if (mainDoc.namespaces && typeof mainDoc.namespaces === 'object' && !Array.isArray(mainDoc.namespaces)) {
      for (const [nsKey, item] of Object.entries(mainDoc.namespaces)) {
        if (!item || typeof item !== 'object' || item.enabled === false) continue;
        rawEntries.push({ raw: item, sourcePath: absCfgPath, forcedNamespace: nsKey });
      }
    }
  } else if (hasInlineSingle) {
    rawEntries.push({ raw: mainDoc, sourcePath: absCfgPath, forcedNamespace: defaultNamespace || null });
  }

  for (const filePath of dropInFiles) {
    watchPaths.push(filePath);
    try {
      const doc = readVersionedState(filePath, { label: filePath });
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
        errors.push({ sourcePath: filePath, error: `Connector drop-in ${filePath} must be a JSON object` });
        continue;
      }
      if (doc.enabled === false) continue;
      const stem = basename(filePath, extname(filePath)).toLowerCase();
      rawEntries.push({ raw: doc, sourcePath: filePath, forcedNamespace: doc.namespace || stem });
    } catch (err) {
      errors.push({ sourcePath: filePath, error: err.message });
    }
  }

  if (rawEntries.length === 0) {
    const errSuffix = errors.length ? `: ${errors.map(e => `${e.sourcePath}: ${e.error}`).join('; ')}` : '';
    throw new Error(
      absCfgPath
        ? `No active Gateway connector configuration found in ${absCfgPath}${resolvedDropInDir ? ` or ${resolvedDropInDir}` : ''}${errSuffix}`
        : `No Gateway connector configuration found${errSuffix}`,
    );
  }

  // Validate drop-ins FIRST so invalid/quarantined drop-ins never force a valid unnamed legacy
  // single-namespace config to require a namespace.
  const entries = [];
  const seenNamespaces = new Map();
  const dropInItems = rawEntries.filter(item => item.sourcePath !== absCfgPath);
  const mainItems = rawEntries.filter(item => item.sourcePath === absCfgPath);

  const validDropIns = [];
  for (const item of dropInItems) {
    try {
      const normalized = validateSingleConnectorEntry(item.raw, {
        sourcePath: item.sourcePath,
        forcedNamespace: item.forcedNamespace,
        requireNamespace: true,
      });
      validDropIns.push(normalized);
    } catch (err) {
      errors.push({ sourcePath: item.sourcePath, error: err.message });
    }
  }

  // Preserve an unnamed legacy single-namespace main config (`namespace: null`, key `__default__`)
  // even when named drop-ins exist so adding a drop-in never disconnects an existing legacy fleet;
  // multi-entry containers (`connectors[]` / `namespaces{}`) still require explicit namespaces.
  const requireMainNamespace = isMainMulti;
  const validatedAll = [];
  for (const item of mainItems) {
    try {
      validatedAll.push(validateSingleConnectorEntry(item.raw, {
        sourcePath: item.sourcePath,
        forcedNamespace: item.forcedNamespace,
        requireNamespace: requireMainNamespace,
      }));
    } catch (err) {
      errors.push({ sourcePath: item.sourcePath, error: err.message });
    }
  }
  validatedAll.push(...validDropIns);

  for (const normalized of validatedAll) {
    const key = normalized.namespace || '__default__';
    if (seenNamespaces.has(key)) {
      throw new Error(
        `Duplicate Gateway connector namespace "${normalized.namespace || '(default)'}" declared in ${seenNamespaces.get(key)} and ${normalized.sourcePath}`,
      );
    }
    seenNamespaces.set(key, normalized.sourcePath);
    entries.push(normalized);
    for (const wf of normalized.watchFiles) watchPaths.push(wf);
  }

  if (entries.length === 0) {
    throw new Error(`All Gateway connector entries failed validation: ${errors.map(e => `${e.sourcePath}: ${e.error}`).join('; ')}`);
  }

  return {
    entries,
    errors,
    multiNamespace: entries.length > 1 || isMainMulti || validDropIns.length > 0,
    connectorsDir: resolvedDropInDir,
    watchPaths: [...new Set(watchPaths.map(p => resolve(p)))],
    watchDirs: [...new Set(watchDirs.map(d => resolve(d)))],
  };
}

/**
 * Re-reads an entry's latest `auth` block from its source JSON file on demand (supporting
 * single-namespace files, `namespaces[ns]`, and `connectors[]`), falling back to `entry.auth`.
 */
export function resolveConnectorEntryAuthSpec(entry) {
  let authSpec = entry?.auth || null;
  if (entry?.sourcePath && existsSync(entry.sourcePath)) {
    try {
      const latest = readVersionedState(entry.sourcePath, { label: entry.sourcePath });
      if (latest && typeof latest === 'object') {
        if (entry.namespace && latest.namespaces && typeof latest.namespaces === 'object' && latest.namespaces[entry.namespace]?.auth) {
          authSpec = latest.namespaces[entry.namespace].auth;
        } else if (entry.namespace && Array.isArray(latest.connectors)) {
          const hit = latest.connectors.find(c => c && c.namespace === entry.namespace);
          if (hit?.auth) authSpec = hit.auth;
        } else if (latest.auth && typeof latest.auth === 'object') {
          authSpec = latest.auth;
        }
      }
    } catch (err) {
      if (/Unsupported schemaVersion/u.test(err?.message || '')) throw err;
    }
  }
  return authSpec;
}

/**
 * Re-reads an entry's latest `wsHeaders` block from its source JSON file on demand (supporting
 * single-namespace files, `namespaces[ns]`, and `connectors[]`), falling back to `entry.wsHeaders`.
 */
export function resolveConnectorEntryWsHeadersSpec(entry) {
  let headersSpec = entry?.wsHeaders || null;
  if (entry?.sourcePath && existsSync(entry.sourcePath)) {
    try {
      const latest = readVersionedState(entry.sourcePath, { label: entry.sourcePath });
      if (latest && typeof latest === 'object') {
        if (entry.namespace && latest.namespaces && typeof latest.namespaces === 'object' && Object.hasOwn(latest.namespaces, entry.namespace)) {
          headersSpec = latest.namespaces[entry.namespace]?.wsHeaders || null;
        } else if (entry.namespace && Array.isArray(latest.connectors)) {
          const hit = latest.connectors.find(c => c && c.namespace === entry.namespace);
          if (hit) headersSpec = hit.wsHeaders || null;
        } else if (!latest.namespaces && !Array.isArray(latest.connectors)) {
          headersSpec = latest.wsHeaders || null;
        }
      }
    } catch (err) {
      if (/Unsupported schemaVersion/u.test(err?.message || '')) throw err;
    }
  }
  return headersSpec;
}

const NON_FALLBACK_AUTH_RE = /(?:unauthorized|forbidden|grant|denied|signature|expired|replay|nonce|auth rejected|auth refused|auth-invalid|auth-missing|jwt-)/iu;
const EXPLICIT_UNREACHABLE_RE = /^(?:provider-not-found:|Gateway open stream timed out\b|Gateway carrier closed\b|Gateway connector is offline$|Gateway pipe (?:handshake timeout|closed before handshake))/iu;

export function isGatewayUnreachableError(err) {
  const msg = String(err?.message || err || '').trim();
  const code = String(err?.code || '');
  // Match explicit transport/provider-missing error prefixes first so target machine names
  // like `auth-server` or `admin-laptop` inside provider-not-found details still fall back cleanly.
  if (EXPLICIT_UNREACHABLE_RE.test(msg)) return true;
  if (NON_FALLBACK_AUTH_RE.test(msg) || NON_FALLBACK_AUTH_RE.test(code)) return false;
  if (['ENOENT', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'EHOSTUNREACH', 'ENETUNREACH'].includes(code)) {
    return true;
  }
  return /(?:offline|not-connected|no-provider|provider-not-found|no live provider|unreachable|timeout|timed out|carrier closed|closed before|ENOENT|ECONNREFUSED)/iu.test(msg);
}

export function openDirectTcpSocket({ host, port = 22, connectTimeoutMs = 10_000 }) {
  return new Promise((resolvePromise, reject) => {
    const sock = createConnection({ host, port });
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(new Error(`Direct LAN fallback connect timeout (${connectTimeoutMs}ms) to ${host}:${port}`));
    }, connectTimeoutMs);
    timer.unref();

    sock.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({ socket: sock, initialData: null });
    });
    sock.once('error', err => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

/**
 * 3-tier SSH transport opener for `gateway proxy-ssh`:
 * 1. Primary: Gateway stream over local connector pipe (which itself uses ordered Tier 1
 *    internal-to-LAN Gateway -> Tier 2 cloud Gateway endpoints).
 * 2. Tier 3 fallback: Optional direct-LAN TCP connection (`fallbackHost:fallbackPort`) when
 *    the Gateway pipe/provider is unreachable—strictly limited to `role === 'user'` so
 *    admin elevation grants can never be bypassed by a fallback.
 */
export async function openSshTransportWithFallback({
  pipePath,
  machineId,
  role = 'user',
  grant = null,
  fallbackHost = null,
  fallbackPort = 22,
  connectTimeoutMs = 10_000,
  openGatewayStreamFn = openPipeStream,
  openDirectTcpFn = openDirectTcpSocket,
}) {
  if (fallbackHost && role !== 'user') {
    throw new Error('Direct LAN fallback (--fallback-host) is forbidden for role "admin"; admin SSH requires a verified Gateway elevation grant');
  }
  try {
    const gw = await openGatewayStreamFn(pipePath, { service: 'ssh', role, machineId, grant });
    return { ...gw, via: 'gateway' };
  } catch (gwErr) {
    if (!fallbackHost || role !== 'user' || !isGatewayUnreachableError(gwErr)) {
      throw gwErr;
    }
    const direct = await openDirectTcpFn({ host: fallbackHost, port: fallbackPort, connectTimeoutMs });
    return { ...direct, via: 'direct-lan-fallback', gatewayError: gwErr?.message || String(gwErr) };
  }
}

/**
 * Registers a central-relay-first `vault` provider on an Aperture Gateway Connector that forwards
 * authorized newline-delimited JSON requests directly to the host's local `vault-relay` pipe.
 * Enforces an explicit non-empty `allowedPrincipals` allowlist (and optional `allowedMachines`).
 */
export function registerLocalVaultForwarder(connector, vaultRelayCfg, {
  generation = 1,
  requestVaultFn = sendLocalVaultIpc,
} = {}) {
  const principalAllow = new Set(
    (Array.isArray(vaultRelayCfg?.allowedPrincipals) ? vaultRelayCfg.allowedPrincipals : [])
      .map(p => String(p || '').trim())
      .filter(Boolean),
  );
  if (principalAllow.size === 0) {
    throw new Error('vaultRelay requires a non-empty allowedPrincipals allowlist');
  }
  const machineAllow = Array.isArray(vaultRelayCfg?.allowedMachines) && vaultRelayCfg.allowedMachines.length > 0
    ? new Set(vaultRelayCfg.allowedMachines.map(m => String(m || '').trim()).filter(Boolean))
    : null;
  const service = typeof vaultRelayCfg.service === 'string' && vaultRelayCfg.service.trim()
    ? vaultRelayCfg.service.trim()
    : 'vault';
  const role = typeof vaultRelayCfg.role === 'string' && vaultRelayCfg.role.trim()
    ? vaultRelayCfg.role.trim()
    : 'user';
  const vaultClientOpts = {
    ...(vaultRelayCfg.pipePath ? { pipePath: vaultRelayCfg.pipePath } : {}),
    ...(vaultRelayCfg.runtimeDir ? { runtimeDir: vaultRelayCfg.runtimeDir } : {}),
    ...(vaultRelayCfg.scopeKey ? { scopeKey: vaultRelayCfg.scopeKey } : {}),
  };

  return connector.registerProvider({
    service,
    role,
    generation,
    capabilities: ['authorize', 'token', 'providers', 'status', 'evict'],
    onStream(stream, meta = {}) {
      const consumerPrincipal = typeof meta?.consumerPrincipal === 'string' ? meta.consumerPrincipal.trim() : '';
      const consumerMachineId = typeof meta?.consumerMachineId === 'string' ? meta.consumerMachineId.trim() : '';
      if (!consumerPrincipal || !principalAllow.has(consumerPrincipal)) {
        return {
          ok: false,
          code: 'unauthorized-principal',
          message: `Gateway principal "${consumerPrincipal || '(unknown)'}" is not authorized for central Vault relay`,
        };
      }
      if (machineAllow && (!consumerMachineId || !machineAllow.has(consumerMachineId))) {
        return {
          ok: false,
          code: 'unauthorized-machine',
          message: `Gateway machine "${consumerMachineId || '(unknown)'}" is not authorized for central Vault relay`,
        };
      }

      const decoder = new StringDecoder('utf8');
      let buf = '';
      let pending = 0;
      let streamClosed = false;
      let chain = Promise.resolve();
      stream.onClose(() => { streamClosed = true; });
      stream.onData(chunk => {
        if (streamClosed) return;
        buf += decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        if (Buffer.byteLength(buf, 'utf8') > MAX_VAULT_STREAM_REQ_BYTES) {
          try { stream.write(Buffer.from(`${JSON.stringify(makeVaultRefusal('invalid_request', 'Vault request exceeded 64 KiB limit'))}\n`, 'utf8')); } catch {}
          stream.end(1009, 'request-too-large');
          return;
        }
        let idx;
        while ((idx = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          if (pending >= MAX_VAULT_STREAM_PENDING) {
            try { stream.write(Buffer.from(`${JSON.stringify(makeVaultRefusal('invalid_request', 'Too many queued Vault requests on one stream'))}\n`, 'utf8')); } catch {}
            stream.end(1008, 'too-many-requests');
            return;
          }
          pending++;
          chain = chain.then(async () => {
            pending = Math.max(0, pending - 1);
            if (streamClosed) return;
            let parsed;
            try { parsed = JSON.parse(line); }
            catch {
              try { stream.write(Buffer.from(`${JSON.stringify(makeVaultRefusal('invalid_request', 'Malformed JSON Vault request'))}\n`, 'utf8')); } catch {}
              return;
            }
            let reply;
            try { reply = await requestVaultFn(parsed, vaultClientOpts); }
            catch (err) { reply = makeVaultRefusal('provider_unavailable', `Central Vault forwarder error: ${err.message}`); }
            if (!streamClosed) {
              try { stream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')); } catch {}
            }
          });
        }
      });
      return { ok: true };
    },
  });
}
