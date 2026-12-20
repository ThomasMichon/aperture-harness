import { chmodSync, mkdirSync, rmSync, statSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { dirname } from 'node:path';
import {
  DEFAULT_MAX_TTL_SEC, VAULT_SCHEMA_VERSION, defaultVaultConfigPath, defaultVaultPipe,
  evaluateAccessPolicy, formatAuthorizationHeader, loadVaultConfig, vaultRefusal,
} from './policy.mjs';
import { buildVaultProviderRegistry } from './providers.mjs';

const MAX_IPC_REQUEST_BYTES = 64 * 1024;
const MAX_CACHE_ENTRIES = 256;
const EXPIRY_SKEW_MS = 15_000;
const IDLE_SOCKET_TIMEOUT_MS = 15_000;

/**
 * Thin zero-dependency host Aperture Vault relay.
 * - Listens ONLY on a per-user Named Pipe (Windows) or 0600 Unix domain socket (POSIX).
 * - Starts cleanly even if vault.json is missing or providers are locked/signed out.
 * - Issues short-lived, scope- and URL/audience-bound tokens or Authorization headers on demand.
 * - Caches short-lived tokens strictly in memory (never written to disk, never logged).
 */
export function createVaultRelay({
  configPath = defaultVaultConfigPath(),
  config = null,
  pipePath = defaultVaultPipe('default'),
  generation = 1,
  providerRegistry = null,
  externalProvidersConfigPath = null,
  switchframeConfigPath = null,
  nowFn = () => Date.now(),
} = {}) {
  let server = null;
  let ownedSocketIno = null;
  let closed = false;
  let startedAt = null;
  const activeSockets = new Set();
  const tokenCache = new Map(); // cacheKey -> { token, headerName, scheme, authorization, account, expiresAtMs, provider, bindingId }

  let cachedConfig = config ? { ...config } : null;
  let cachedProviders = providerRegistry ? { ...providerRegistry } : null;

  function getConfig() {
    if (cachedConfig) return cachedConfig;
    return loadVaultConfig(configPath);
  }

  function getProviders() {
    if (cachedProviders) return cachedProviders;
    return buildVaultProviderRegistry({
      externalConfigPath: externalProvidersConfigPath,
      switchframeConfigPath,
    });
  }

  function makeCacheKey(evalRes) {
    return JSON.stringify([
      evalRes.binding.id,
      evalRes.normalizedHost || '',
      evalRes.audience || '',
      evalRes.scopes,
      evalRes.account || '',
    ]);
  }

  function pruneCache(now) {
    for (const [k, v] of tokenCache.entries()) {
      if (v.expiresAtMs - EXPIRY_SKEW_MS <= now) tokenCache.delete(k);
    }
    while (tokenCache.size > MAX_CACHE_ENTRIES) {
      const oldestKey = tokenCache.keys().next().value;
      tokenCache.delete(oldestKey);
    }
  }

  function handleRequest(req) {
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      return vaultRefusal('invalid_request', 'Request must be a JSON object');
    }
    const op = String(req.op || '').trim();
    const now = nowFn();
    pruneCache(now);

    if (op === 'ping' || op === 'status') {
      let cfg;
      try { cfg = getConfig(); }
      catch (err) {
        return {
          ok: true,
          schemaVersion: VAULT_SCHEMA_VERSION,
          standby: true,
          configError: err.message,
          generation,
          pipePath,
          startedAt,
          bindingIds: [],
          cacheEntries: tokenCache.size,
        };
      }
      const provs = getProviders();
      return {
        ok: true,
        schemaVersion: VAULT_SCHEMA_VERSION,
        standby: Boolean(cfg._missing),
        generation,
        pipePath,
        startedAt,
        bindingIds: Object.keys(cfg.bindings || {}).sort(),
        providers: Object.keys(provs).sort(),
        cacheEntries: tokenCache.size,
      };
    }

    if (op === 'providers') {
      const provs = getProviders();
      const list = [];
      for (const id of Object.keys(provs).sort()) {
        const p = provs[id];
        let st;
        try { st = p.status ? p.status() : { state: 'ready', detail: 'ok' }; }
        catch (err) { st = { state: 'unavailable', detail: err.message }; }
        list.push({
          id,
          kind: p.kind || 'custom',
          sourceSuite: p.sourceSuite || 'aperture-harness',
          description: p.description || '',
          ...st,
        });
      }
      return { ok: true, schemaVersion: VAULT_SCHEMA_VERSION, providers: list };
    }

    if (op === 'evict') {
      const targetBinding = typeof req.bindingId === 'string' && req.bindingId.trim() ? req.bindingId.trim() : null;
      let removed = 0;
      for (const [k, v] of tokenCache.entries()) {
        if (!targetBinding || v.bindingId === targetBinding) {
          tokenCache.delete(k);
          removed++;
        }
      }
      return { ok: true, removed, remaining: tokenCache.size };
    }

    if (op === 'token' || op === 'authorize') {
      let cfg;
      try { cfg = getConfig(); }
      catch (err) {
        return vaultRefusal('provider_unavailable', `Vault configuration error: ${err.message}`);
      }
      const evalRes = evaluateAccessPolicy(cfg, req);
      if (!evalRes.ok) return evalRes;

      const cacheKey = makeCacheKey(evalRes);
      const bypassCache = Boolean(req.noCache);
      if (!bypassCache) {
        const hit = tokenCache.get(cacheKey);
        if (hit && hit.expiresAtMs - EXPIRY_SKEW_MS > now) {
          return {
            ok: true,
            bindingId: hit.bindingId,
            provider: hit.provider,
            headerName: hit.headerName,
            scheme: hit.scheme,
            authorization: hit.authorization,
            ...(op === 'token' && !req.headerOnly ? { token: hit.token } : {}),
            account: hit.account,
            expiresAt: new Date(hit.expiresAtMs).toISOString(),
            cached: true,
          };
        }
      }

      const provs = getProviders();
      const provider = provs[evalRes.binding.provider];
      if (!provider) {
        return vaultRefusal('provider_unavailable', `Vault provider "${evalRes.binding.provider}" is not registered`, {
          provider: evalRes.binding.provider,
          bindingId: evalRes.binding.id,
          hint: 'Install the suite supplying this provider or run `vault providers` to see available providers',
        });
      }

      let issued;
      try { issued = provider.getToken(evalRes); }
      catch (err) {
        return vaultRefusal('provider_unavailable', `Provider "${evalRes.binding.provider}" threw: ${err.message}`, {
          provider: evalRes.binding.provider,
          bindingId: evalRes.binding.id,
        });
      }
      if (!issued || !issued.ok) {
        return issued && typeof issued === 'object'
          ? issued
          : vaultRefusal('provider_unavailable', `Provider "${evalRes.binding.provider}" failed`, {
              provider: evalRes.binding.provider,
              bindingId: evalRes.binding.id,
            });
      }

      // Never silently switch accounts when a binding pins an account!
      const issuedAccount = issued.account || evalRes.account || null;
      if (evalRes.binding.account && issued.account && issued.account.toLowerCase() !== evalRes.binding.account.toLowerCase()) {
        return vaultRefusal(
          'account_mismatch',
          `Provider "${evalRes.binding.provider}" returned account "${issued.account}" instead of pinned "${evalRes.binding.account}"`,
          {
            provider: evalRes.binding.provider,
            bindingId: evalRes.binding.id,
            hint: `Sign in to "${evalRes.binding.account}" in ${evalRes.binding.provider} without switching accounts`,
          },
        );
      }

      const scheme = issued.scheme || evalRes.binding.scheme || 'Bearer';
      let authorization;
      try { authorization = formatAuthorizationHeader(issued.token, scheme); }
      catch (err) {
        return vaultRefusal('provider_unavailable', err.message, {
          provider: evalRes.binding.provider,
          bindingId: evalRes.binding.id,
        });
      }

      const maxTtlMs = (evalRes.binding.maxTtlSec || DEFAULT_MAX_TTL_SEC) * 1000;
      let expiresAtMs = now + maxTtlMs;
      if (issued.expiresAt) {
        const parsedExp = Date.parse(issued.expiresAt);
        if (Number.isFinite(parsedExp)) expiresAtMs = Math.min(expiresAtMs, parsedExp);
      } else if (Number.isSafeInteger(issued.ttlSec) && issued.ttlSec > 0) {
        expiresAtMs = Math.min(expiresAtMs, now + issued.ttlSec * 1000);
      }

      if (expiresAtMs <= now) {
        return vaultRefusal('sign_in_required', `Provider "${evalRes.binding.provider}" returned an already-expired credential`, {
          provider: evalRes.binding.provider,
          bindingId: evalRes.binding.id,
          retryable: true,
        });
      }

      const entry = {
        bindingId: evalRes.binding.id,
        provider: evalRes.binding.provider,
        headerName: evalRes.binding.headerName || 'Authorization',
        scheme,
        token: issued.token,
        authorization,
        account: issuedAccount,
        expiresAtMs,
      };
      if (expiresAtMs - EXPIRY_SKEW_MS > now) {
        tokenCache.set(cacheKey, entry);
      }

      return {
        ok: true,
        bindingId: entry.bindingId,
        provider: entry.provider,
        headerName: entry.headerName,
        scheme: entry.scheme,
        authorization: entry.authorization,
        ...(op === 'token' && !req.headerOnly ? { token: entry.token } : {}),
        account: entry.account,
        expiresAt: new Date(entry.expiresAtMs).toISOString(),
        cached: false,
      };
    }

    return vaultRefusal('invalid_request', `Unsupported vault operation: "${op}"`);
  }

  function wireStreamProtocol(stream) {
    let buf = '';
    const onData = chunk => {
      buf += chunk.toString('utf8');
      if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_REQUEST_BYTES) {
        try { stream.write(`${JSON.stringify(vaultRefusal('invalid_request', 'Vault IPC request exceeded 64 KiB limit'))}\n`); } catch {}
        stream.end();
        return;
      }
      let idx;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        let reply;
        try { reply = handleRequest(JSON.parse(line)); }
        catch { reply = vaultRefusal('invalid_request', 'Malformed JSON request'); }
        try { stream.write(`${JSON.stringify(reply)}\n`); } catch {}
      }
    };
    return onData;
  }

  return {
    pipePath,
    handleRequest,
    reload({ config: nextConfig = null, providerRegistry: nextProviders = null } = {}) {
      cachedConfig = nextConfig ? { ...nextConfig } : null;
      cachedProviders = nextProviders ? { ...nextProviders } : null;
      tokenCache.clear();
    },
    async listen() {
      if (closed) throw new Error('Vault relay is closed');
      if (server) return pipePath;
      if (process.platform !== 'win32') {
        mkdirSync(dirname(pipePath), { recursive: true, mode: 0o700 });
        try { rmSync(pipePath, { force: true }); } catch {}
      }
      server = createNetServer(sock => {
        activeSockets.add(sock);
        sock.setTimeout(IDLE_SOCKET_TIMEOUT_MS, () => { try { sock.destroy(); } catch {} });
        const onData = wireStreamProtocol(sock);
        sock.on('data', onData);
        sock.on('error', () => {});
        sock.on('close', () => activeSockets.delete(sock));
      });
      await new Promise((resolveListen, rejectListen) => {
        server.once('error', rejectListen);
        server.listen(pipePath, () => {
          server.removeListener('error', rejectListen);
          resolveListen();
        });
      });
      if (process.platform !== 'win32') {
        try { chmodSync(pipePath, 0o600); } catch {}
        try { ownedSocketIno = statSync(pipePath).ino; } catch {}
      }
      startedAt = new Date(nowFn()).toISOString();
      return pipePath;
    },
    async close() {
      closed = true;
      tokenCache.clear();
      for (const s of activeSockets) { try { s.destroy(); } catch {} }
      activeSockets.clear();
      const srv = server;
      server = null;
      if (srv) {
        await new Promise(resolveClose => {
          try { srv.close(() => resolveClose()); }
          catch { resolveClose(); }
        });
      }
      if (process.platform !== 'win32' && ownedSocketIno !== null) {
        try {
          if (statSync(pipePath).ino === ownedSocketIno) rmSync(pipePath, { force: true });
        } catch {}
        ownedSocketIno = null;
      }
    },
    /**
     * Optionally registers this Vault relay as a scoped `vault` provider on an Aperture Gateway Connector
     * so remote/containerized satellites can pull short-lived tokens over the encrypted Gateway tunnel.
     */
    registerOnGateway(connector, { role = 'user', service = 'vault', capabilities = ['authorize', 'token', 'providers', 'status'] } = {}) {
      return connector.registerProvider({
        service,
        role,
        generation,
        capabilities,
        onStream(stream) {
          let buf = '';
          stream.onData(chunk => {
            buf += chunk.toString('utf8');
            if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_REQUEST_BYTES) {
              try { stream.write(Buffer.from(`${JSON.stringify(vaultRefusal('invalid_request', 'Vault request exceeded 64 KiB limit'))}\n`, 'utf8')); } catch {}
              stream.end(1009, 'request-too-large');
              return;
            }
            let idx;
            while ((idx = buf.indexOf('\n')) !== -1) {
              const line = buf.slice(0, idx).trim();
              buf = buf.slice(idx + 1);
              if (!line) continue;
              let reply;
              try { reply = handleRequest(JSON.parse(line)); }
              catch { reply = vaultRefusal('invalid_request', 'Malformed JSON request'); }
              try { stream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')); } catch {}
            }
          });
        },
      });
    },
  };
}
