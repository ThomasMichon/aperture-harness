import { timingSafeEqual } from 'node:crypto';
import { chmodSync } from 'node:fs';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { authorizeTarget } from './client.mjs';
import { parseTargetUrl } from './policy.mjs';

const MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;
const LOOPBACK_BIND_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

const HOP_BY_HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailers', 'transfer-encoding', 'upgrade', 'host', 'content-length',
]);

function constantTimeTokenEquals(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function statusForRefusalCode(code) {
  if (code === 'sign_in_required') return 401;
  if (code === 'policy_denied' || code === 'account_mismatch') return 403;
  if (code === 'invalid_request') return 400;
  return 503; // locked / provider_unavailable
}

/**
 * Replaceable authenticated HTTP MCP proxy backed by the host Aperture Vault relay.
 * - Never stores static credentials in container images, env vars, or disk.
 * - Authenticates callers on TCP listeners via `ingressToken` (or listens on a per-user 0600 socket)
 *   before ever requesting Vault credentials.
 * - Pulls a fresh short-lived URL/audience-bound Authorization header from Vault per request.
 * - Strips caller-supplied Authorization and proxy-auth headers before forwarding.
 */
export function createVaultMcpProxy({
  upstreamUrl,
  bindingId = null,
  audience = null,
  scopes = [],
  account = null,
  pipePath = null,
  runtimeDir = null,
  scopeKey = 'default',
  ingressToken = null,
  allowUnauthenticatedLoopback = false,
  allowInsecureLoopback = false,
  upstreamTimeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS,
  authorizeFn = null,
} = {}) {
  const parsedUpstream = parseTargetUrl(upstreamUrl, { allowInsecureLoopback });
  if (!parsedUpstream.ok) {
    throw new Error(`Invalid MCP proxy upstreamUrl: ${parsedUpstream.error}`);
  }
  const baseUrl = parsedUpstream.url;
  const doAuthorize = authorizeFn || (req => authorizeTarget(req, { pipePath, runtimeDir, scopeKey }));
  const requiredIngressToken = typeof ingressToken === 'string' && ingressToken.trim() ? ingressToken.trim() : null;

  function buildTargetUrl(reqUrlPath) {
    const rawPath = String(reqUrlPath || '/');
    const rel = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
    const reqParsed = new URL(rel, 'http://placeholder.invalid');
    const basePath = baseUrl.pathname.endsWith('/') ? baseUrl.pathname.slice(0, -1) : baseUrl.pathname;
    const joined = new URL(`${baseUrl.origin}${basePath}${reqParsed.pathname}`);
    // Guard against path traversal escaping the pinned upstream origin.
    if (joined.origin !== baseUrl.origin) {
      throw new Error('Request path attempted to escape pinned upstream origin');
    }
    // Preserve pinned upstream query parameters first; append non-colliding caller query params.
    const pinnedKeys = new Set();
    for (const [k, v] of baseUrl.searchParams.entries()) {
      pinnedKeys.add(k);
      joined.searchParams.append(k, v);
    }
    for (const [k, v] of reqParsed.searchParams.entries()) {
      if (!pinnedKeys.has(k)) joined.searchParams.append(k, v);
    }
    return joined;
  }

  function readRequestBody(req) {
    return new Promise((resolveBody, rejectBody) => {
      const chunks = [];
      let total = 0;
      let tooLarge = false;
      req.on('data', chunk => {
        if (tooLarge) return;
        total += chunk.length;
        if (total > MAX_REQUEST_BODY_BYTES) {
          tooLarge = true;
          chunks.length = 0;
          // Do NOT destroy `req` here so the handler can cleanly transmit HTTP 413!
          rejectBody(Object.assign(new Error('Request body exceeded 10 MiB proxy limit'), { code: 'PAYLOAD_TOO_LARGE' }));
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (!tooLarge) resolveBody(Buffer.concat(chunks));
      });
      req.on('error', err => {
        if (!tooLarge) rejectBody(err);
      });
    });
  }

  function checkCallerIngressAuth(req) {
    if (!requiredIngressToken) return true;
    const hdrToken = typeof req.headers?.['x-aperture-proxy-token'] === 'string'
      ? req.headers['x-aperture-proxy-token'].trim()
      : '';
    if (hdrToken && constantTimeTokenEquals(hdrToken, requiredIngressToken)) return true;
    const authHdr = typeof req.headers?.authorization === 'string' ? req.headers.authorization.trim() : '';
    if (authHdr.toLowerCase().startsWith('bearer ')) {
      const bearer = authHdr.slice(7).trim();
      if (bearer && constantTimeTokenEquals(bearer, requiredIngressToken)) return true;
    }
    return false;
  }

  const server = createHttpServer(async (req, res) => {
    if (req.url === '/_aperture/health' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'vault-mcp-proxy', upstreamOrigin: baseUrl.origin, bindingId }));
      return;
    }

    if (!checkCallerIngressAuth(req)) {
      res.writeHead(401, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({
        ok: false,
        code: 'unauthorized_caller',
        error: 'Missing or invalid MCP proxy ingress token',
        hint: 'Supply X-Aperture-Proxy-Token (or Authorization: Bearer <ingress-token>)',
      }));
      return;
    }

    let clientClosed = false;
    let activeUpstream = null;
    const markClosed = () => {
      if (clientClosed) return;
      clientClosed = true;
      if (activeUpstream) {
        try { activeUpstream.destroy(); } catch {}
        activeUpstream = null;
      }
    };
    req.on('aborted', markClosed);
    res.on('close', () => {
      if (!res.writableEnded) markClosed();
    });

    let target;
    try { target = buildTargetUrl(req.url); }
    catch (err) {
      if (!clientClosed) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'invalid_request', error: err.message }));
      }
      return;
    }

    let body;
    try { body = await readRequestBody(req); }
    catch (err) {
      if (!clientClosed && !res.headersSent) {
        res.writeHead(413, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ ok: false, code: 'payload_too_large', error: err.message }));
      }
      return;
    }
    if (clientClosed) return;

    let authRes;
    try {
      authRes = await doAuthorize({
        bindingId,
        targetUrl: target.toString(),
        audience,
        scopes,
        account,
      });
    } catch (err) {
      authRes = { ok: false, code: 'provider_unavailable', error: `Vault authorization failed: ${err?.message || String(err)}`, retryable: true };
    }
    if (clientClosed) return;
    if (!authRes || !authRes.ok || !authRes.authorization) {
      const code = authRes?.code || 'provider_unavailable';
      res.writeHead(statusForRefusalCode(code), { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        ok: false,
        code,
        error: authRes?.error || 'Vault refused credential request',
        ...(authRes?.provider ? { provider: authRes.provider } : {}),
        ...(authRes?.bindingId ? { bindingId: authRes.bindingId } : {}),
        ...(authRes?.hint ? { hint: authRes.hint } : {}),
        retryable: Boolean(authRes?.retryable),
      }));
      return;
    }

    const headerName = String(authRes.headerName || 'Authorization');
    const headerNameLower = headerName.toLowerCase();
    const outHeaders = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
      const lower = k.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower) || lower === 'authorization' || lower === 'x-aperture-proxy-token' || lower === headerNameLower) continue;
      if (v !== undefined) outHeaders[k] = v;
    }
    outHeaders[headerName] = authRes.authorization;
    if (body.length > 0) outHeaders['content-length'] = String(body.length);

    const requestFn = target.protocol === 'https:' ? httpsRequest : httpRequest;
    let upstreamReq;
    try {
      upstreamReq = requestFn(target, {
        method: req.method || 'GET',
        headers: outHeaders,
        timeout: upstreamTimeoutMs,
      }, upstreamRes => {
        if (clientClosed) {
          upstreamRes.resume();
          return;
        }
        const respHeaders = {};
        for (const [k, v] of Object.entries(upstreamRes.headers || {})) {
          if (!HOP_BY_HOP_HEADERS.has(k.toLowerCase()) && v !== undefined) respHeaders[k] = v;
        }
        upstreamRes.on('error', err => {
          if (!res.destroyed) res.destroy(err);
        });
        res.writeHead(upstreamRes.statusCode || 502, respHeaders);
        upstreamRes.pipe(res);
      });
    } catch (err) {
      if (!clientClosed && !res.headersSent) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'upstream_error', error: `Failed to construct upstream request: ${err.message}` }));
      }
      return;
    }
    activeUpstream = upstreamReq;

    upstreamReq.on('timeout', () => {
      upstreamReq.destroy(new Error(`Upstream MCP request timed out after ${upstreamTimeoutMs} ms`));
    });
    upstreamReq.on('error', err => {
      if (clientClosed) return;
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'upstream_error', error: err.message }));
      } else {
        try { res.end(); } catch {}
      }
    });
    upstreamReq.on('close', () => {
      if (activeUpstream === upstreamReq) activeUpstream = null;
    });

    if (body.length > 0) upstreamReq.write(body);
    upstreamReq.end();
  });

  return {
    server,
    async listen(portOrSocket = 0, host = '127.0.0.1') {
      const isSocketPath = typeof portOrSocket === 'string';
      const isLoopbackBind = !isSocketPath && LOOPBACK_BIND_HOSTS.has(String(host || '').trim().toLowerCase());
      if (!isSocketPath && !requiredIngressToken && !(allowUnauthenticatedLoopback === true && isLoopbackBind)) {
        throw new Error('TCP MCP proxy listener requires ingressToken (or listen on a per-user 0600 socket; allowUnauthenticatedLoopback is restricted to loopback hosts only)');
      }
      await new Promise((resolveListen, rejectListen) => {
        server.once('error', rejectListen);
        const onReady = () => {
          server.removeListener('error', rejectListen);
          resolveListen();
        };
        if (isSocketPath) server.listen(portOrSocket, onReady);
        else server.listen(portOrSocket, host, onReady);
      });
      if (isSocketPath && process.platform !== 'win32') {
        try { chmodSync(portOrSocket, 0o600); } catch {}
      }
      return server.address();
    },
    async close() {
      await new Promise(resolveClose => server.close(() => resolveClose()));
    },
  };
}

/**
 * Builds a rootless Podman container deployment specification (for `modules/containers/manager.mjs`)
 * that:
 * - Preserves the host UID via `keepId: true` (`--userns=keep-id` + `--user <uid>:<gid>`) so the
 *   container matches the host UID owning the `0600` Vault socket without loosening permissions.
 * - Mounts the Vault runtime directory (not a single socket inode) so generation handovers resolve
 *   dynamically via `active-vault*.json`.
 * - Enforces a read-only root filesystem (`readOnly: true`) and authenticated TCP ingress via a
 *   read-only mounted ingress token file.
 */
export function buildVaultMcpProxyContainerSpec({
  name = 'aperture-vault-mcp-proxy',
  image = 'aperture-vault-mcp-proxy:local',
  upstreamUrl,
  bindingId = null,
  audience = null,
  scopes = [],
  hostRuntimeDir,
  containerRuntimeDir = '/run/aperture-vault',
  scopeKey = 'default',
  ingressTokenFile,
  containerIngressTokenFile = '/run/aperture-vault-ingress/token',
  listenPort = 8798,
  hostListenPort = null,
} = {}) {
  const parsed = parseTargetUrl(upstreamUrl);
  if (!parsed.ok) throw new Error(`Invalid upstreamUrl: ${parsed.error}`);
  if (!hostRuntimeDir || typeof hostRuntimeDir !== 'string') {
    throw new Error('hostRuntimeDir is required so the container follows Vault relay socket generations');
  }
  if (!ingressTokenFile || typeof ingressTokenFile !== 'string') {
    throw new Error('ingressTokenFile is required to authenticate callers to the containerized MCP proxy');
  }
  const args = [
    '--upstream', parsed.url.toString(),
    '--runtime-dir', containerRuntimeDir,
    '--relay-scope', String(scopeKey || 'default'),
    '--ingress-token-file', containerIngressTokenFile,
    '--listen', `0.0.0.0:${Number(listenPort)}`,
  ];
  if (bindingId) args.push('--binding', String(bindingId));
  if (audience) args.push('--audience', String(audience));
  for (const sc of scopes || []) args.push('--scope', String(sc));

  return {
    name,
    image,
    keepId: true,
    readOnly: true,
    mounts: [
      { source: hostRuntimeDir, target: containerRuntimeDir, readOnly: true },
      { source: ingressTokenFile, target: containerIngressTokenFile, readOnly: true },
    ],
    ports: hostListenPort
      ? [`127.0.0.1:${Number(hostListenPort)}:${Number(listenPort)}`]
      : [],
    args,
  };
}
