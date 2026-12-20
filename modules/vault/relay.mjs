import { createHash } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, rmSync, statSync } from 'node:fs';
import { createConnection, createServer as createNetServer } from 'node:net';
import { dirname } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import {
  DEFAULT_MAX_TTL_SEC, VAULT_SCHEMA_VERSION, defaultVaultConfigPath, defaultVaultPipe,
  evaluateAccessPolicy, formatAuthorizationHeader, loadVaultConfig, vaultRefusal,
} from './policy.mjs';
import { buildVaultProviderRegistry } from './providers.mjs';

const MAX_IPC_REQUEST_BYTES = 64 * 1024;
const MAX_CACHE_ENTRIES = 256;
const EXPIRY_SKEW_MS = 15_000;
const IDLE_SOCKET_TIMEOUT_MS = 25_000;

function probeUnixSocketAlive(socketPath, timeoutMs = 500) {
  return new Promise(resolveProbe => {
    let settled = false;
    const done = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolveProbe(result);
    };
    const sock = createConnection(socketPath);
    const timer = setTimeout(() => done({ alive: true, reason: 'probe-timeout' }), timeoutMs);
    timer.unref();
    sock.once('connect', () => done({ alive: true, reason: 'connected' }));
    sock.once('error', err => {
      if (err && (err.code === 'ECONNREFUSED' || err.code === 'ENOENT')) {
        done({ alive: false, code: err.code });
      } else {
        done({ alive: true, code: err?.code || 'error' });
      }
    });
  });
}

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
  pipePath = null,
  runtimeDir = null,
  scopeKey = 'default',
  generation = 1,
  providerRegistry = null,
  externalProvidersConfigPath = null,
  switchframeConfigPath = null,
  nowFn = () => Date.now(),
} = {}) {
  const resolvedPipePath = pipePath || defaultVaultPipe(scopeKey, runtimeDir, generation);
  let server = null;
  let ownedSocketIno = null;
  let closed = false;
  let startedAt = null;
  const activeSockets = new Set();
  const tokenCache = new Map();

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
    const bindingHash = createHash('sha256')
      .update(JSON.stringify({
        provider: evalRes.binding.provider,
        headerName: evalRes.binding.headerName,
        scheme: evalRes.binding.scheme,
        maxTtlSec: evalRes.binding.maxTtlSec,
        account: evalRes.binding.account,
        allowReusableHeader: evalRes.binding.allowReusableHeader,
        params: evalRes.binding.params,
      }))
      .digest('hex')
      .slice(0, 16);
    return JSON.stringify([
      evalRes.binding.id,
      bindingHash,
      evalRes.targetUrl || '',
      evalRes.audience || '',
      evalRes.scopes,
      evalRes.account || '',
    ]);
  }

  function pruneCache(now) {
    for (const [k, v] of tokenCache.entries()) {
      if (v.cacheUntilMs <= now) tokenCache.delete(k);
    }
    while (tokenCache.size > MAX_CACHE_ENTRIES) {
      const oldestKey = tokenCache.keys().next().value;
      tokenCache.delete(oldestKey);
    }
  }

  async function handleRequest(req, { transport = 'local' } = {}) {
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
          scope: scopeKey,
          generation,
          pipePath: resolvedPipePath,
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
        scope: scopeKey,
        generation,
        pipePath: resolvedPipePath,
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
        try { st = p.status ? await p.status() : { state: 'ready', detail: 'ok' }; }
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
        if (hit && hit.cacheUntilMs > now) {
          if (hit.reusable && !(transport === 'local' && op === 'authorize' && req.headerOnly && evalRes.binding.allowReusableHeader)) {
            return vaultRefusal(
              'policy_denied',
              `Binding "${evalRes.binding.id}" resolves to a reusable host credential and cannot be exported as a short-lived token`,
              { provider: hit.provider, bindingId: hit.bindingId },
            );
          }
          return {
            ok: true,
            bindingId: hit.bindingId,
            provider: hit.provider,
            headerName: hit.headerName,
            scheme: hit.scheme,
            authorization: hit.authorization,
            ...(op === 'token' && !req.headerOnly ? { token: hit.token } : {}),
            account: hit.account,
            expiresAt: hit.expiresAtMs ? new Date(hit.expiresAtMs).toISOString() : null,
            reusable: Boolean(hit.reusable),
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
      try { issued = await provider.getToken(evalRes); }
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

      // Never silently switch accounts — or release an unidentified account — when a binding pins an account!
      const issuedAccount = issued.account || null;
      if (evalRes.binding.account && (!issuedAccount || issuedAccount.toLowerCase() !== evalRes.binding.account.toLowerCase())) {
        return vaultRefusal(
          'account_mismatch',
          issuedAccount
            ? `Provider "${evalRes.binding.provider}" returned account "${issuedAccount}" instead of pinned "${evalRes.binding.account}"`
            : `Provider "${evalRes.binding.provider}" did not confirm an account to satisfy pinned "${evalRes.binding.account}"`,
          {
            provider: evalRes.binding.provider,
            bindingId: evalRes.binding.id,
            hint: `Sign in to "${evalRes.binding.account}" in ${evalRes.binding.provider} without switching accounts`,
          },
        );
      }

      // Enforce visions/vault.md short-lived credential contract:
      // Reusable secrets (no provider expiry or marked reusable) must never be exported as raw tokens,
      // over Gateway, or disguised with a fabricated short expiresAt. Host-local URL-bound header
      // injection is permitted only when the binding explicitly sets `allowReusableHeader: true`.
      const hasExplicitExpiry = Boolean(issued.expiresAt) || (Number.isSafeInteger(issued.ttlSec) && issued.ttlSec > 0);
      const isReusable = Boolean(issued.reusable) || !hasExplicitExpiry;
      if (isReusable) {
        const allowedLocalHeader = transport === 'local'
          && op === 'authorize'
          && Boolean(req.headerOnly)
          && Boolean(evalRes.binding.allowReusableHeader);
        if (!allowedLocalHeader) {
          return vaultRefusal(
            'policy_denied',
            `Provider "${evalRes.binding.provider}" returned a reusable/non-expiring credential; Aperture Vault only issues genuinely short-lived credentials`,
            {
              provider: evalRes.binding.provider,
              bindingId: evalRes.binding.id,
              hint: 'Use a short-lived token provider (e.g. Entra/OIDC broker or expiring token helper), or set allowReusableHeader: true for host-local URL-bound header injection only',
            },
          );
        }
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
      let expiresAtMs = null;
      let cacheUntilMs;
      if (isReusable) {
        // Never fabricate a fake expiresAt for a reusable credential; bound in-memory cache only.
        cacheUntilMs = now + Math.min(maxTtlMs, 60_000);
      } else {
        let providerExpMs = null;
        if (issued.expiresAt) {
          const parsedExp = Date.parse(issued.expiresAt);
          if (Number.isFinite(parsedExp)) providerExpMs = parsedExp;
        } else if (Number.isSafeInteger(issued.ttlSec) && issued.ttlSec > 0) {
          providerExpMs = now + issued.ttlSec * 1000;
        }
        if (providerExpMs === null || providerExpMs <= now) {
          return vaultRefusal('sign_in_required', `Provider "${evalRes.binding.provider}" returned an already-expired credential`, {
            provider: evalRes.binding.provider,
            bindingId: evalRes.binding.id,
            retryable: true,
          });
        }
        expiresAtMs = providerExpMs;
        cacheUntilMs = Math.min(providerExpMs - EXPIRY_SKEW_MS, now + maxTtlMs);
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
        cacheUntilMs,
        reusable: isReusable,
      };
      if (cacheUntilMs > now) {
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
        expiresAt: entry.expiresAtMs ? new Date(entry.expiresAtMs).toISOString() : null,
        reusable: isReusable,
        cached: false,
      };
    }

    return vaultRefusal('invalid_request', `Unsupported vault operation: "${op}"`);
  }

  function wireLocalSocket(sock) {
    sock.setEncoding('utf8');
    let buf = '';
    let chain = Promise.resolve();
    sock.on('data', chunk => {
      buf += chunk;
      if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_REQUEST_BYTES) {
        try { sock.write(`${JSON.stringify(vaultRefusal('invalid_request', 'Vault IPC request exceeded 64 KiB limit'))}\n`); } catch {}
        sock.end();
        return;
      }
      let idx;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        chain = chain.then(async () => {
          let reply;
          try { reply = await handleRequest(JSON.parse(line), { transport: 'local' }); }
          catch { reply = vaultRefusal('invalid_request', 'Malformed JSON request'); }
          try { sock.write(`${JSON.stringify(reply)}\n`); } catch {}
        });
      }
    });
  }

  return {
    pipePath: resolvedPipePath,
    scopeKey,
    handleRequest,
    reload({ config: nextConfig = null, providerRegistry: nextProviders = null } = {}) {
      cachedConfig = nextConfig ? { ...nextConfig } : null;
      cachedProviders = nextProviders ? { ...nextProviders } : null;
      tokenCache.clear();
    },
    async listen() {
      if (closed) throw new Error('Vault relay is closed');
      if (server) return resolvedPipePath;
      if (process.platform !== 'win32') {
        mkdirSync(dirname(resolvedPipePath), { recursive: true, mode: 0o700 });
        const existingSt = lstatSync(resolvedPipePath, { throwIfNoEntry: false });
        if (existingSt) {
          if (!existingSt.isSocket()) {
            throw new Error(`Refusing to overwrite non-socket path: ${resolvedPipePath}`);
          }
          if (typeof process.getuid === 'function' && existingSt.uid !== process.getuid()) {
            throw new Error(`Refusing to remove unowned socket path: ${resolvedPipePath}`);
          }
          const probe = await probeUnixSocketAlive(resolvedPipePath);
          if (probe.alive) {
            throw new Error(`Vault relay is already listening at ${resolvedPipePath}`);
          }
          rmSync(resolvedPipePath, { force: true });
        }
      }
      server = createNetServer(sock => {
        activeSockets.add(sock);
        sock.setTimeout(IDLE_SOCKET_TIMEOUT_MS, () => { try { sock.destroy(); } catch {} });
        wireLocalSocket(sock);
        sock.on('error', () => {});
        sock.on('close', () => activeSockets.delete(sock));
      });
      await new Promise((resolveListen, rejectListen) => {
        server.once('error', rejectListen);
        server.listen(resolvedPipePath, () => {
          server.removeListener('error', rejectListen);
          resolveListen();
        });
      });
      if (process.platform !== 'win32') {
        try { chmodSync(resolvedPipePath, 0o600); } catch {}
        try { ownedSocketIno = statSync(resolvedPipePath).ino; } catch {}
      }
      startedAt = new Date(nowFn()).toISOString();
      return resolvedPipePath;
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
          if (statSync(resolvedPipePath).ino === ownedSocketIno) rmSync(resolvedPipePath, { force: true });
        } catch {}
        ownedSocketIno = null;
      }
    },
    /**
     * Optionally registers this Vault relay as a scoped `vault` provider on an Aperture Gateway Connector.
     * Requires an explicit non-empty `allowedPrincipals` allowlist (and optional `allowedMachines`) so
     * other authenticated Gateway principals can never access this host user's Vault bindings.
     */
    registerOnGateway(connector, {
      role = 'user',
      service = 'vault',
      allowedPrincipals = [],
      allowedMachines = null,
      capabilities = ['authorize', 'token', 'providers', 'status'],
    } = {}) {
      const principalAllow = new Set(
        (Array.isArray(allowedPrincipals) ? allowedPrincipals : [])
          .map(p => String(p || '').trim())
          .filter(Boolean),
      );
      if (principalAllow.size === 0) {
        throw new Error('registerOnGateway requires a non-empty allowedPrincipals allowlist');
      }
      const machineAllow = Array.isArray(allowedMachines) && allowedMachines.length > 0
        ? new Set(allowedMachines.map(m => String(m || '').trim()).filter(Boolean))
        : null;

      return connector.registerProvider({
        service,
        role,
        generation,
        capabilities,
        onStream(stream, meta = {}) {
          const consumerPrincipal = typeof meta?.consumerPrincipal === 'string' ? meta.consumerPrincipal.trim() : '';
          const consumerMachineId = typeof meta?.consumerMachineId === 'string' ? meta.consumerMachineId.trim() : '';
          if (!consumerPrincipal || !principalAllow.has(consumerPrincipal)) {
            return {
              ok: false,
              code: 'unauthorized-principal',
              message: `Gateway principal "${consumerPrincipal || '(unknown)'}" is not authorized for host Vault`,
            };
          }
          if (machineAllow && (!consumerMachineId || !machineAllow.has(consumerMachineId))) {
            return {
              ok: false,
              code: 'unauthorized-machine',
              message: `Gateway machine "${consumerMachineId || '(unknown)'}" is not authorized for host Vault`,
            };
          }

          const decoder = new StringDecoder('utf8');
          let buf = '';
          let chain = Promise.resolve();
          stream.onData(chunk => {
            buf += decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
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
              chain = chain.then(async () => {
                let reply;
                try { reply = await handleRequest(JSON.parse(line), { transport: 'gateway' }); }
                catch { reply = vaultRefusal('invalid_request', 'Malformed JSON request'); }
                try { stream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')); } catch {}
              });
            }
          });
          stream.onClose(() => { try { decoder.end(); } catch {} });
          return { ok: true };
        },
      });
    },
  };
}
