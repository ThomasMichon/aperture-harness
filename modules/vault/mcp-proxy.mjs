import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { authorizeTarget } from './client.mjs';
import { parseTargetUrl } from './policy.mjs';

const MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;

const HOP_BY_HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailers', 'transfer-encoding', 'upgrade', 'host', 'content-length',
]);

function statusForRefusalCode(code) {
  if (code === 'sign_in_required') return 401;
  if (code === 'policy_denied' || code === 'account_mismatch') return 403;
  if (code === 'invalid_request') return 400;
  return 503; // locked / provider_unavailable
}

/**
 * Replaceable authenticated HTTP MCP proxy backed by the host Aperture Vault relay.
 * - Never stores static credentials in container images, env vars, or disk.
 * - Pulls a fresh short-lived URL/audience-bound Authorization header from Vault per request.
 * - Strips any caller-supplied Authorization header (and binding headerName) before forwarding.
 * - Refuses redirects (`redirect` responses are returned raw without following to unapproved hosts).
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
      req.on('data', chunk => {
        total += chunk.length;
        if (total > MAX_REQUEST_BODY_BYTES) {
          rejectBody(new Error('Request body exceeded 10 MiB proxy limit'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolveBody(Buffer.concat(chunks)));
      req.on('error', rejectBody);
    });
  }

  const server = createHttpServer(async (req, res) => {
    if (req.url === '/_aperture/health' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'vault-mcp-proxy', upstreamOrigin: baseUrl.origin, bindingId }));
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
        res.writeHead(413, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'payload_too_large', error: err.message }));
      }
      return;
    }
    if (clientClosed) return;

    const authRes = await doAuthorize({
      bindingId,
      targetUrl: target.toString(),
      audience,
      scopes,
      account,
    });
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
      if (HOP_BY_HOP_HEADERS.has(lower) || lower === 'authorization' || lower === headerNameLower) continue;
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
    async listen(port = 0, host = '127.0.0.1') {
      await new Promise((resolveListen, rejectListen) => {
        server.once('error', rejectListen);
        server.listen(port, host, () => {
          server.removeListener('error', rejectListen);
          resolveListen();
        });
      });
      return server.address();
    },
    async close() {
      await new Promise(resolveClose => server.close(() => resolveClose()));
    },
  };
}

/**
 * Builds a rootless Podman container deployment specification (for `modules/containers/manager.mjs`)
 * that preserves the host UID via `keepId: true` (`--userns=keep-id`) so the unprivileged container
 * can access the bind-mounted `0600` host Vault Unix socket without loosening socket permissions.
 */
export function buildVaultMcpProxyContainerSpec({
  name = 'aperture-vault-mcp-proxy',
  image = 'aperture-vault-mcp-proxy:local',
  upstreamUrl,
  bindingId = null,
  audience = null,
  scopes = [],
  hostSocketPath,
  containerSocketPath = '/run/aperture-vault/vault.sock',
  listenPort = 8798,
  hostListenPort = null,
} = {}) {
  const parsed = parseTargetUrl(upstreamUrl);
  if (!parsed.ok) throw new Error(`Invalid upstreamUrl: ${parsed.error}`);
  if (!hostSocketPath || typeof hostSocketPath !== 'string') {
    throw new Error('hostSocketPath is required to mount the 0600 host Vault socket');
  }
  const args = [
    '--upstream', parsed.url.toString(),
    '--pipe', containerSocketPath,
    '--listen', `0.0.0.0:${Number(listenPort)}`,
  ];
  if (bindingId) args.push('--binding', String(bindingId));
  if (audience) args.push('--audience', String(audience));
  for (const sc of scopes || []) args.push('--scope', String(sc));

  const uid = typeof process.getuid === 'function' ? process.getuid() : 1000;
  const gid = typeof process.getgid === 'function' ? process.getgid() : 1000;

  return {
    name,
    image,
    keepId: true,
    user: `${uid}:${gid}`,
    readOnly: true,
    mounts: [
      { source: hostSocketPath, target: containerSocketPath, readOnly: false },
    ],
    ports: hostListenPort
      ? [{ hostIp: '127.0.0.1', hostPort: Number(hostListenPort), containerPort: Number(listenPort) }]
      : [],
    args,
  };
}
