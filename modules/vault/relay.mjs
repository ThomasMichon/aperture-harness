import { createHash } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, rmSync, statSync } from 'node:fs';
import { createConnection, createServer as createNetServer } from 'node:net';
import { dirname } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import {
  DEFAULT_MAX_TTL_SEC, VAULT_SCHEMA_VERSION, defaultVaultConfigPath, defaultVaultPipe,
  evaluateAccessPolicy, formatAuthorizationHeader, loadVaultConfig, vaultRefusal,
} from './policy.mjs';
import { buildVaultProviderRegistryWithDiagnostics } from './providers.mjs';

const MAX_IPC_REQUEST_BYTES = 64 * 1024;
const MAX_PENDING_REQUESTS_PER_CONN = 8;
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
  let draining = false;
  let startedAt = null;
  const activeSockets = new Set();
  const inFlightRequests = new Set();
  const tokenCache = new Map();

  let cachedConfig = config ? { ...config } : null;
  let cachedProviders = providerRegistry ? { ...providerRegistry } : null;

  function getConfig() {
    if (cachedConfig) return cachedConfig;
    return loadVaultConfig(configPath);
  }

  function getProvidersWithDiagnostics() {
    if (cachedProviders) return { providers: cachedProviders, overlayErrors: [] };
    return buildVaultProviderRegistryWithDiagnostics({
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
        allowReusable: evalRes.binding.allowReusable === true,
        account: evalRes.binding.account,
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

  async function handleRequest(req) {
    if (draining || closed) {
      return vaultRefusal('provider_unavailable', 'Vault relay is retiring', { retryable: true });
    }
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      return vaultRefusal('invalid_request', 'Request must be a JSON object');
    }
    const op = String(req.op || '').trim();
    const now = nowFn();
    pruneCache(now);

    if (op === 'ping' || op === 'status') {
      const { providers: provs, overlayErrors } = getProvidersWithDiagnostics();
      let cfg;
      try { cfg = getConfig(); }
      catch (err) {
        return {
          ok: true,
          schemaVersion: VAULT_SCHEMA_VERSION,
          standby: true,
          configError: err.message,
          ...(overlayErrors.length ? { overlayErrors } : {}),
          scope: scopeKey,
          generation,
          pipePath: resolvedPipePath,
          startedAt,
          bindingIds: [],
          providers: Object.keys(provs).sort(),
          cacheEntries: tokenCache.size,
        };
      }
      return {
        ok: true,
        schemaVersion: VAULT_SCHEMA_VERSION,
        standby: Boolean(cfg._missing),
        ...(overlayErrors.length ? { overlayErrors } : {}),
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
      const { providers: provs, overlayErrors } = getProvidersWithDiagnostics();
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
      return {
        ok: true,
        schemaVersion: VAULT_SCHEMA_VERSION,
        providers: list,
        ...(overlayErrors.length ? { overlayErrors } : {}),
      };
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

      const { providers: provs, overlayErrors } = getProvidersWithDiagnostics();
      const provider = provs[evalRes.binding.provider];
      if (!provider) {
        const overlayHint = overlayErrors.length
          ? `Provider overlay error: ${overlayErrors.map(e => `${e.path}: ${e.error}`).join('; ')}`
          : 'Install the suite supplying this provider or run `vault providers` to see available providers';
        return vaultRefusal('provider_unavailable', `Vault provider "${evalRes.binding.provider}" is not registered`, {
          provider: evalRes.binding.provider,
          bindingId: evalRes.binding.id,
          hint: overlayHint,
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

      // Enforce BOTH binding-pinned account AND caller-requested account (`evalRes.account`).
      // Never silently switch accounts or release an unidentified account when an account was requested!
      const issuedAccount = issued.account || null;
      if (evalRes.account && (!issuedAccount || issuedAccount.toLowerCase() !== evalRes.account.toLowerCase())) {
        return vaultRefusal(
          'account_mismatch',
          issuedAccount
            ? `Provider "${evalRes.binding.provider}" returned account "${issuedAccount}" instead of requested "${evalRes.account}"`
            : `Provider "${evalRes.binding.provider}" did not confirm an account to satisfy requested "${evalRes.account}"`,
          {
            provider: evalRes.binding.provider,
            bindingId: evalRes.binding.id,
            hint: `Sign in to "${evalRes.account}" in ${evalRes.binding.provider} without switching accounts`,
          },
        );
      }

      // Enforce short-lived credential policy by default; permit non-expiring/reusable credentials
      // only when the operator explicitly opts in (`allowReusable: true`) on a binding whose
      // upstream token cannot be rotated automatically, bounding relay cache lifetime to maxTtlSec.
      const hasExplicitExpiry = Boolean(issued.expiresAt) || (Number.isSafeInteger(issued.ttlSec) && issued.ttlSec > 0);
      const isReusable = Boolean(issued.reusable) || !hasExplicitExpiry;
      const allowReusable = evalRes.binding.allowReusable === true;
      if (isReusable && !allowReusable) {
        return vaultRefusal(
          'policy_denied',
          `Provider "${evalRes.binding.provider}" returned a reusable/non-expiring credential; Aperture Vault requires short-lived credentials unless the binding explicitly sets allowReusable: true`,
          {
            provider: evalRes.binding.provider,
            bindingId: evalRes.binding.id,
            hint: 'Use a short-lived token provider or set allowReusable: true on this binding if the credential cannot be automatically rotated',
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

      const issuedAt = nowFn();
      const maxTtlMs = (evalRes.binding.maxTtlSec || DEFAULT_MAX_TTL_SEC) * 1000;
      let providerExpMs = null;
      if (issued.expiresAt !== undefined && issued.expiresAt !== null) {
        const parsedExp = Date.parse(issued.expiresAt);
        if (Number.isFinite(parsedExp)) providerExpMs = parsedExp;
      } else if (issued.ttlSec !== undefined && issued.ttlSec !== null) {
        const ttlNum = Number(issued.ttlSec);
        if (Number.isFinite(ttlNum)) providerExpMs = issuedAt + ttlNum * 1000;
      } else if (allowReusable) {
        providerExpMs = issuedAt + maxTtlMs;
      }
      if (providerExpMs === null || providerExpMs <= issuedAt) {
        return vaultRefusal('sign_in_required', `Provider "${evalRes.binding.provider}" returned an already-expired credential`, {
          provider: evalRes.binding.provider,
          bindingId: evalRes.binding.id,
          retryable: true,
        });
      }
      if (providerExpMs - issuedAt > maxTtlMs) {
        if (allowReusable) {
          providerExpMs = issuedAt + maxTtlMs;
        } else {
          return vaultRefusal(
            'policy_denied',
            `Provider "${evalRes.binding.provider}" issued a credential valid for ${Math.ceil((providerExpMs - issuedAt) / 1000)}s, exceeding binding maxTtlSec (${evalRes.binding.maxTtlSec}s)`,
            {
              provider: evalRes.binding.provider,
              bindingId: evalRes.binding.id,
              hint: 'Configure the provider to issue shorter-lived tokens or raise the binding maxTtlSec within the allowed ceiling',
            },
          );
        }
      }

      const cacheUntilMs = providerExpMs - EXPIRY_SKEW_MS;
      const entry = {
        bindingId: evalRes.binding.id,
        provider: evalRes.binding.provider,
        headerName: evalRes.binding.headerName || 'Authorization',
        scheme,
        token: issued.token,
        authorization,
        account: issuedAccount,
        expiresAtMs: providerExpMs,
        cacheUntilMs,
      };
      if (cacheUntilMs > issuedAt) {
        tokenCache.set(cacheKey, entry);
        pruneCache(issuedAt);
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

  function trackInFlight(promise) {
    inFlightRequests.add(promise);
    promise.finally(() => inFlightRequests.delete(promise));
    return promise;
  }

  function wireLocalSocket(sock) {
    sock.setEncoding('utf8');
    let buf = '';
    let pending = 0;
    let connClosed = false;
    let chain = Promise.resolve();
    sock.on('close', () => { connClosed = true; });
    sock.on('data', chunk => {
      if (connClosed) return;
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
        if (pending >= MAX_PENDING_REQUESTS_PER_CONN) {
          try { sock.write(`${JSON.stringify(vaultRefusal('invalid_request', 'Too many queued Vault IPC requests on one connection'))}\n`); } catch {}
          sock.end();
          return;
        }
        pending++;
        chain = trackInFlight(chain.then(async () => {
          pending = Math.max(0, pending - 1);
          if (connClosed || sock.destroyed) return;
          let parsed;
          try { parsed = JSON.parse(line); }
          catch {
            if (!connClosed && !sock.destroyed) {
              try { sock.write(`${JSON.stringify(vaultRefusal('invalid_request', 'Malformed JSON request'))}\n`); } catch {}
            }
            return;
          }
          let reply;
          try { reply = await handleRequest(parsed); }
          catch (err) { reply = vaultRefusal('provider_unavailable', `Internal Vault relay error: ${err.message}`); }
          if (!connClosed && !sock.destroyed) {
            try { sock.write(`${JSON.stringify(reply)}\n`); } catch {}
          }
        }));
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
    async close({ drainGraceMs = 10_000 } = {}) {
      draining = true;
      const srv = server;
      server = null;
      const serverClosed = srv
        ? new Promise(resolveClose => {
            try { srv.close(() => resolveClose()); }
            catch { resolveClose(); }
          })
        : Promise.resolve();

      // Wait for in-flight authorization requests to finish within the drain grace deadline!
      if (inFlightRequests.size > 0 && drainGraceMs > 0) {
        let timer;
        await Promise.race([
          Promise.allSettled([...inFlightRequests]),
          new Promise(r => { timer = setTimeout(r, drainGraceMs); timer.unref(); }),
        ]);
        if (timer) clearTimeout(timer);
      }

      closed = true;
      tokenCache.clear();
      for (const s of activeSockets) { try { s.destroy(); } catch {} }
      activeSockets.clear();
      await serverClosed;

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
          let pending = 0;
          let streamClosed = false;
          let chain = Promise.resolve();
          stream.onData(chunk => {
            if (streamClosed) return;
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
              if (pending >= MAX_PENDING_REQUESTS_PER_CONN) {
                try { stream.write(Buffer.from(`${JSON.stringify(vaultRefusal('invalid_request', 'Too many queued Gateway Vault requests'))}\n`, 'utf8')); } catch {}
                stream.end(1008, 'too-many-requests');
                return;
              }
              pending++;
              chain = trackInFlight(chain.then(async () => {
                pending = Math.max(0, pending - 1);
                if (streamClosed) return;
                let parsed;
                try { parsed = JSON.parse(line); }
                catch {
                  if (!streamClosed) {
                    try { stream.write(Buffer.from(`${JSON.stringify(vaultRefusal('invalid_request', 'Malformed JSON request'))}\n`, 'utf8')); } catch {}
                  }
                  return;
                }
                let reply;
                try { reply = await handleRequest(parsed); }
                catch (err) { reply = vaultRefusal('provider_unavailable', `Internal Vault relay error: ${err.message}`); }
                if (!streamClosed) {
                  try { stream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')); } catch {}
                }
              }));
            }
          });
          stream.onClose(() => { streamClosed = true; try { decoder.end(); } catch {} });
          return { ok: true };
        },
      });
    },
  };
}
