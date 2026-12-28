import { existsSync, readdirSync } from 'node:fs';
import { createConnection } from 'node:net';
import { join } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { readVersionedState } from '../state-contract.mjs';
import { assertValidVaultId, defaultVaultPipe, defaultVaultRuntimeDir, vaultRefusal } from './policy.mjs';

const DEFAULT_CLIENT_TIMEOUT_MS = 20_000;
const MAX_RESPONSE_BYTES = 128 * 1024;
const GW_NAMESPACE_RE = /^[a-z0-9][a-z0-9-]{0,31}$/u;

function openGatewayPipeStreamDirect(pipePath, { service, role = null, machineId = null, timeoutMs = 15_000 }) {
  return new Promise((resolvePromise, reject) => {
    const sock = createConnection(pipePath);
    let headerBuf = Buffer.alloc(0);
    let settled = false;
    const finish = (ok, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (ok) resolvePromise(val); else reject(val);
    };
    const timer = setTimeout(() => { sock.destroy(); finish(false, new Error('Gateway pipe open-stream timeout')); }, timeoutMs);
    timer.unref();
    const onData = chunk => {
      headerBuf = headerBuf.length ? Buffer.concat([headerBuf, chunk]) : chunk;
      const nl = headerBuf.indexOf(0x0a);
      if (nl === -1) {
        if (headerBuf.length > 64 * 1024) {
          sock.destroy();
          finish(false, new Error('Gateway pipe handshake exceeded limit'));
        }
        return;
      }
      sock.off('data', onData);
      const rest = headerBuf.subarray(nl + 1);
      let resp;
      try { resp = JSON.parse(headerBuf.subarray(0, nl).toString('utf8')); }
      catch (err) { sock.destroy(); finish(false, err); return; }
      if (!resp.ok) {
        sock.destroy();
        finish(false, new Error(resp.message || resp.error || resp.code || 'Gateway stream refused'));
        return;
      }
      finish(true, { socket: sock, initialData: rest.length ? rest : null });
    };
    sock.on('connect', () => {
      sock.write(`${JSON.stringify({ cmd: 'open', service, role, machineId })}\n`);
    });
    sock.on('data', onData);
    sock.on('error', err => finish(false, err));
    sock.on('close', () => { if (!settled) finish(false, new Error('Gateway pipe closed before handshake')); });
  });
}

export function activeVaultPointerPath(runtimeDir, scopeKey = 'default') {
  const safeScope = assertValidVaultId(scopeKey || 'default', 'scope');
  return join(runtimeDir, safeScope === 'default' ? 'active-vault.json' : `active-vault-${safeScope}.json`);
}

export function resolveVaultPipePath({ pipePath = null, runtimeDir = null, scopeKey = 'default' } = {}) {
  if (typeof pipePath === 'string' && pipePath.trim()) return pipePath.trim();
  const safeScope = assertValidVaultId(scopeKey || 'default', 'scope');
  const rt = runtimeDir || defaultVaultRuntimeDir();
  if (rt) {
    const ptr = activeVaultPointerPath(rt, safeScope);
    if (existsSync(ptr)) {
      try {
        const info = readVersionedState(ptr, { label: ptr });
        const ptrScope = typeof info.scope === 'string' && info.scope.trim() ? info.scope.trim() : 'default';
        if (ptrScope === safeScope) {
          // On POSIX, prefer runtime-relative `socketName` so containerized clients mounting the
          // host runtime directory at `/run/aperture-vault` resolve the active generation socket
          // inside their own mount path rather than the host's absolute path.
          if (process.platform !== 'win32'
            && typeof info.socketName === 'string'
            && /^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(info.socketName.trim())) {
            return join(rt, info.socketName.trim());
          }
          if (typeof info.pipePath === 'string' && info.pipePath.trim()) {
            return info.pipePath.trim();
          }
        }
      } catch { /* Fall through to deterministic pipe name. */ }
    }
  }
  return defaultVaultPipe(safeScope, rt);
}

/**
 * Sends a single newline-delimited JSON request to a local host Vault relay over its
 * per-user Named Pipe (Windows) or 0600 Unix domain socket (POSIX).
 */
export function requestVaultRelay(req, { pipePath = null, runtimeDir = null, scopeKey = 'default', timeoutMs = DEFAULT_CLIENT_TIMEOUT_MS } = {}) {
  const targetPipe = resolveVaultPipePath({ pipePath, runtimeDir, scopeKey });
  return new Promise(resolvePromise => {
    let settled = false;
    let buf = '';
    const finish = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolvePromise(result);
    };

    const sock = createConnection(targetPipe);
    sock.setEncoding('utf8');
    const timer = setTimeout(() => {
      finish(vaultRefusal('provider_unavailable', `Vault relay timed out after ${timeoutMs} ms`, {
        hint: 'Check `vault status` or ensure the Switchframe vault-relay service is running',
        retryable: true,
      }));
    }, timeoutMs);
    timer.unref();

    sock.on('connect', () => {
      try { sock.write(`${JSON.stringify(req)}\n`); }
      catch (err) {
        finish(vaultRefusal('provider_unavailable', `Failed to write to Vault relay: ${err.message}`, { retryable: true }));
      }
    });

    sock.on('data', chunk => {
      buf += chunk;
      if (Buffer.byteLength(buf, 'utf8') > MAX_RESPONSE_BYTES) {
        finish(vaultRefusal('provider_unavailable', 'Vault relay response exceeded size limit'));
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        const line = buf.slice(0, nl).trim();
        try { finish(JSON.parse(line)); }
        catch { finish(vaultRefusal('provider_unavailable', 'Vault relay returned malformed JSON')); }
      }
    });

    sock.on('error', err => {
      finish(vaultRefusal('provider_unavailable', `Vault relay unreachable at ${targetPipe} (${err.code || err.message})`, {
        hint: 'Start the host Vault relay (`vault serve`) or verify Switchframe `vault-relay` service status',
        retryable: true,
      }));
    });

    sock.on('close', () => {
      if (!settled) {
        finish(vaultRefusal('provider_unavailable', 'Vault relay closed connection without a response', { retryable: true }));
      }
    });
  });
}

/**
 * Sends a single Vault RPC over an open Aperture Gateway stream handle (`stream.write` / `stream.onData`).
 */
export function requestVaultOverGatewayStream(stream, req, { timeoutMs = DEFAULT_CLIENT_TIMEOUT_MS } = {}) {
  return new Promise(resolvePromise => {
    let settled = false;
    let buf = '';
    const decoder = new StringDecoder('utf8');
    const finish = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { stream.end(0, 'done'); } catch {}
      resolvePromise(result);
    };
    const timer = setTimeout(() => {
      finish(vaultRefusal('provider_unavailable', `Gateway Vault stream timed out after ${timeoutMs} ms`, { retryable: true }));
    }, timeoutMs);
    timer.unref();

    stream.onData(chunk => {
      buf += decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      if (Buffer.byteLength(buf, 'utf8') > MAX_RESPONSE_BYTES) {
        finish(vaultRefusal('provider_unavailable', 'Gateway Vault response exceeded size limit'));
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        try { finish(JSON.parse(buf.slice(0, nl).trim())); }
        catch { finish(vaultRefusal('provider_unavailable', 'Gateway Vault returned malformed JSON')); }
      }
    });
    stream.onClose(() => {
      buf += decoder.end();
      const nl = buf.indexOf('\n');
      if (!settled && nl !== -1) {
        try { finish(JSON.parse(buf.slice(0, nl).trim())); return; } catch {}
      }
      if (!settled) finish(vaultRefusal('provider_unavailable', 'Gateway Vault stream closed before reply', { retryable: true }));
    });
    try { stream.write(Buffer.from(`${JSON.stringify(req)}\n`, 'utf8')); }
    catch (err) {
      finish(vaultRefusal('provider_unavailable', `Failed writing Gateway Vault stream: ${err.message}`, { retryable: true }));
    }
  });
}

/**
 * Sends a single Vault RPC through a local Aperture Gateway Connector pipe to a central
 * Vault relay provider (`service: "vault"`, `role: "user"`) registered on Gateway.
 */
export async function requestVaultOverGatewayPipe(req, {
  gatewayPipePath = null,
  gatewayRuntimeDir = null,
  gatewayNamespace = null,
  gatewayMachine = null,
  gatewayRole = 'user',
  gatewayService = 'vault',
  timeoutMs = DEFAULT_CLIENT_TIMEOUT_MS,
} = {}) {
  let targetPipe = typeof gatewayPipePath === 'string' && gatewayPipePath.trim() ? gatewayPipePath.trim() : null;
  if (!targetPipe) {
    let ns = null;
    if (gatewayNamespace) {
      ns = String(gatewayNamespace).trim();
      if (!GW_NAMESPACE_RE.test(ns)) {
        return vaultRefusal('invalid_request', `Invalid gateway namespace: "${gatewayNamespace}"`);
      }
    }
    const rt = gatewayRuntimeDir || process.env.SWITCHFRAME_RUNTIME_DIR || defaultVaultRuntimeDir();
    const resolvePtrPipe = info => {
      if (process.platform !== 'win32'
        && rt
        && typeof info?.socketName === 'string'
        && /^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(info.socketName.trim())) {
        return join(rt, info.socketName.trim());
      }
      if (typeof info?.pipePath === 'string' && info.pipePath.trim()) return info.pipePath.trim();
      return null;
    };
    const ptrPath = rt ? join(rt, ns ? `active-connector-${ns}.json` : 'active-connector.json') : null;
    if (rt && existsSync(rt)) {
      const genRe = ns
        ? new RegExp(`^active-connector-${ns.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}-g([0-9]+)\\.json$`, 'iu')
        : /^active-connector-g([0-9]+)\.json$/iu;
      let bestGen = -1;
      try {
        for (const file of readdirSync(rt)) {
          const m = genRe.exec(file);
          if (!m) continue;
          try {
            const info = readVersionedState(join(rt, file), { label: file });
            if (ns && info?.namespace !== ns) continue;
            const pipe = resolvePtrPipe(info);
            const gen = Number(info?.generation ?? m[1]);
            if (pipe && Number.isSafeInteger(gen) && gen > bestGen) {
              bestGen = gen;
              targetPipe = pipe;
            }
          } catch {}
        }
      } catch {}
    }
    if (!targetPipe && ptrPath && existsSync(ptrPath)) {
      try {
        const info = readVersionedState(ptrPath, { label: ptrPath });
        if (!ns || info?.namespace === ns) {
          targetPipe = resolvePtrPipe(info);
        }
      } catch { /* Handled below as missing discovery pointer. */ }
    }
    if (!targetPipe) {
      return vaultRefusal(
        'provider_unavailable',
        `No active Gateway connector discovery pointer found for namespace "${ns || 'default'}" (checked ${ptrPath || 'runtime dir'})`,
        {
          hint: 'Pass --gateway-pipe <pipe> or --gateway-runtime-dir <dir> pointing at a running Gateway Connector',
          retryable: true,
        },
      );
    }
  }

  let opened;
  try {
    opened = await openGatewayPipeStreamDirect(targetPipe, {
      service: gatewayService,
      role: gatewayRole,
      machineId: gatewayMachine || null,
      timeoutMs,
    });
  } catch (err) {
    return vaultRefusal('provider_unavailable', `Central Gateway Vault relay unreachable (${err.message})`, {
      hint: 'Verify the Gateway Connector and central Vault relay provider are connected',
      retryable: true,
    });
  }

  const { socket, initialData } = opened;
  return new Promise(resolvePromise => {
    let settled = false;
    let buf = '';
    const decoder = new StringDecoder('utf8');
    const finish = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch {}
      resolvePromise(result);
    };
    const timer = setTimeout(() => {
      finish(vaultRefusal('provider_unavailable', `Central Gateway Vault request timed out after ${timeoutMs} ms`, { retryable: true }));
    }, timeoutMs);
    timer.unref();

    const processChunk = chunk => {
      if (settled || !chunk?.length) return;
      buf += decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      if (Buffer.byteLength(buf, 'utf8') > MAX_RESPONSE_BYTES) {
        finish(vaultRefusal('provider_unavailable', 'Central Gateway Vault response exceeded size limit'));
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        try { finish(JSON.parse(buf.slice(0, nl).trim())); }
        catch { finish(vaultRefusal('provider_unavailable', 'Central Gateway Vault returned malformed JSON')); }
      }
    };

    socket.on('data', processChunk);
    socket.on('error', err => {
      finish(vaultRefusal('provider_unavailable', `Central Gateway Vault stream error: ${err.message}`, { retryable: true }));
    });
    socket.on('close', () => {
      buf += decoder.end();
      const nl = buf.indexOf('\n');
      if (!settled && nl !== -1) {
        try { finish(JSON.parse(buf.slice(0, nl).trim())); return; } catch {}
      }
      if (!settled) {
        finish(vaultRefusal('provider_unavailable', 'Central Gateway Vault stream closed before reply', { retryable: true }));
      }
    });

    if (initialData?.length) processChunk(initialData);
    if (!settled) {
      try { socket.write(`${JSON.stringify(req)}\n`); }
      catch (err) {
        finish(vaultRefusal('provider_unavailable', `Failed writing Central Gateway Vault request: ${err.message}`, { retryable: true }));
      }
    }
  });
}

export function isGatewayTransportRequested(opts = {}) {
  return Boolean(
    opts?.gatewayPipePath
    || opts?.gatewayNamespace
    || opts?.gatewayMachine
    || opts?.gatewayRuntimeDir
    || opts?.gatewayRole
    || opts?.gatewayService,
  );
}

function dispatchVaultRequest(req, opts = {}) {
  if (isGatewayTransportRequested(opts)) {
    return requestVaultOverGatewayPipe(req, opts);
  }
  return requestVaultRelay(req, opts);
}

export function getVaultStatus(opts = {}) {
  return dispatchVaultRequest({ op: 'status' }, opts);
}

export function listVaultProviders(opts = {}) {
  return dispatchVaultRequest({ op: 'providers' }, opts);
}

export function authorizeTarget({ bindingId = null, targetUrl = null, audience = null, scopes = [], account = null, noCache = false } = {}, opts = {}) {
  return dispatchVaultRequest({
    op: 'authorize',
    headerOnly: true,
    ...(bindingId ? { bindingId } : {}),
    ...(targetUrl ? { targetUrl } : {}),
    ...(audience ? { audience } : {}),
    ...(scopes?.length ? { scopes } : {}),
    ...(account ? { account } : {}),
    ...(noCache ? { noCache: true } : {}),
  }, opts);
}

export function requestVaultToken({ bindingId = null, targetUrl = null, audience = null, scopes = [], account = null, noCache = false } = {}, opts = {}) {
  return dispatchVaultRequest({
    op: 'token',
    ...(bindingId ? { bindingId } : {}),
    ...(targetUrl ? { targetUrl } : {}),
    ...(audience ? { audience } : {}),
    ...(scopes?.length ? { scopes } : {}),
    ...(account ? { account } : {}),
    ...(noCache ? { noCache: true } : {}),
  }, opts);
}

export function evictVaultCache({ bindingId = null } = {}, opts = {}) {
  return dispatchVaultRequest({
    op: 'evict',
    ...(bindingId ? { bindingId } : {}),
  }, opts);
}
