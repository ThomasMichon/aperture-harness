import { existsSync } from 'node:fs';
import { createConnection } from 'node:net';
import { join } from 'node:path';
import { readVersionedState } from '../state-contract.mjs';
import { defaultVaultPipe, defaultVaultRuntimeDir, vaultRefusal } from './policy.mjs';

const DEFAULT_CLIENT_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 128 * 1024;

export function resolveVaultPipePath({ pipePath = null, runtimeDir = null, scopeKey = 'default' } = {}) {
  if (typeof pipePath === 'string' && pipePath.trim()) return pipePath.trim();
  const rt = runtimeDir || defaultVaultRuntimeDir();
  if (rt) {
    const ptr = join(rt, 'active-vault.json');
    if (existsSync(ptr)) {
      try {
        const info = readVersionedState(ptr, { label: ptr });
        if (typeof info.pipePath === 'string' && info.pipePath.trim()) return info.pipePath.trim();
      } catch { /* Fall through to deterministic pipe name. */ }
    }
  }
  return defaultVaultPipe(scopeKey, rt);
}

/**
 * Sends a single newline-delimited JSON request to a local host Vault relay over its
 * per-user Named Pipe (Windows) or 0600 Unix domain socket (POSIX).
 */
export function requestVaultRelay(req, { pipePath = null, runtimeDir = null, timeoutMs = DEFAULT_CLIENT_TIMEOUT_MS } = {}) {
  const targetPipe = resolveVaultPipePath({ pipePath, runtimeDir });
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
      buf += chunk.toString('utf8');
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
      buf += chunk.toString('utf8');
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
      if (!settled) finish(vaultRefusal('provider_unavailable', 'Gateway Vault stream closed before reply', { retryable: true }));
    });
    try { stream.write(Buffer.from(`${JSON.stringify(req)}\n`, 'utf8')); }
    catch (err) {
      finish(vaultRefusal('provider_unavailable', `Failed writing Gateway Vault stream: ${err.message}`, { retryable: true }));
    }
  });
}

export function getVaultStatus(opts = {}) {
  return requestVaultRelay({ op: 'status' }, opts);
}

export function listVaultProviders(opts = {}) {
  return requestVaultRelay({ op: 'providers' }, opts);
}

export function authorizeTarget({ bindingId = null, targetUrl = null, audience = null, scopes = [], account = null, noCache = false } = {}, opts = {}) {
  return requestVaultRelay({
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
  return requestVaultRelay({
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
  return requestVaultRelay({
    op: 'evict',
    ...(bindingId ? { bindingId } : {}),
  }, opts);
}
