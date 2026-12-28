import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createAutheliaVerifier } from './auth.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const MAX_OIDC_HTTP_BYTES = 256 * 1024;
const DEFAULT_SESSION_TTL_SEC = 8 * 3600;
const TX_TTL_SEC = 300;
const SESSION_COOKIE_BASE = 'aperture_ui_session';
const TX_COOKIE_BASE = 'aperture_oidc_tx';

function assertHttpsUrl(rawUrl, label, { allowInsecureHttp = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error(`${label} requires a valid https:// URL`);
  }
  let parsed;
  try { parsed = new URL(rawUrl.trim()); }
  catch { throw new Error(`${label} is not a valid URL`); }
  if (parsed.protocol === 'https:') return parsed.href;
  if (parsed.protocol === 'http:' && allowInsecureHttp && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return parsed.href;
  }
  throw new Error(`${label} must use https://`);
}

function safeEqualText(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length === 0 || ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

export function parseCookies(headerValue) {
  const out = Object.create(null);
  if (typeof headerValue !== 'string' || !headerValue) return out;
  for (const part of headerValue.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (!name || Object.hasOwn(out, name)) continue;
    try { out[name] = decodeURIComponent(val); }
    catch { out[name] = val; }
  }
  return out;
}

function isRequestHttps(req, publicOriginUrl = null, trustProxy = false) {
  if (publicOriginUrl?.protocol === 'https:') return true;
  if (req?.socket?.encrypted) return true;
  if (!trustProxy) return false;
  const xfProto = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return xfProto === 'https';
}

function expectedOriginForRequest(req, publicOriginUrl = null, trustProxy = false) {
  if (publicOriginUrl) return publicOriginUrl.origin;
  const host = String(req?.headers?.host || '').trim();
  if (!host) return null;
  const proto = isRequestHttps(req, null, trustProxy) ? 'https' : 'http';
  try { return new URL(`${proto}://${host}`).origin; }
  catch { return null; }
}

function isSameOriginRequest(req, publicOriginUrl = null, trustProxy = false) {
  const originHeader = typeof req?.headers?.origin === 'string' ? req.headers.origin.trim() : '';
  if (!originHeader || originHeader === 'null') return false;
  const expected = expectedOriginForRequest(req, publicOriginUrl, trustProxy);
  if (!expected) return false;
  try {
    return new URL(originHeader).origin === expected;
  } catch {
    return false;
  }
}

function signCookiePayload(obj, secretBuf) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  const sig = createHmac('sha256', secretBuf).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyCookiePayload(token, secretBuf) {
  if (typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot <= 0 || dot !== token.lastIndexOf('.')) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = createHmac('sha256', secretBuf).update(body).digest('base64url');
  if (!safeEqualText(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    if (typeof parsed.exp !== 'number' || Math.floor(Date.now() / 1000) >= parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function formatSetCookie(name, value, { maxAge, secure, sameSite = 'Lax', path = '/' }) {
  const attrs = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, 'HttpOnly', `SameSite=${sameSite}`];
  if (Number.isSafeInteger(maxAge)) attrs.push(`Max-Age=${maxAge}`);
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

function loadSecretString({ inlineValue = null, filePath = null, label = 'secret' }) {
  if (typeof filePath === 'string' && filePath.trim()) {
    const abs = resolve(filePath.trim());
    if (!existsSync(abs)) throw new Error(`${label} file not found: ${abs}`);
    const val = readFileSync(abs, 'utf8').replace(/^\uFEFF/u, '').trim();
    if (!val) throw new Error(`${label} file is empty: ${abs}`);
    return val;
  }
  if (typeof inlineValue === 'string' && inlineValue.trim()) {
    return inlineValue.trim();
  }
  return null;
}

function normalizeAllowedPrincipals(list, { caseInsensitive = false } = {}) {
  if (!Array.isArray(list) || list.length === 0) return null;
  const cleaned = list.map(v => String(v || '').trim()).filter(Boolean);
  if (cleaned.length === 0) return null;
  return {
    caseInsensitive,
    set: new Set(caseInsensitive ? cleaned.map(v => v.toLowerCase()) : cleaned),
  };
}

function isPrincipalAllowed(principal, allowRule) {
  if (!allowRule) return true;
  if (typeof principal !== 'string' || !principal.trim()) return false;
  const key = allowRule.caseInsensitive ? principal.trim().toLowerCase() : principal.trim();
  return allowRule.set.has(key);
}

function sanitizeReturnTo(raw) {
  if (typeof raw !== 'string') return '/ui/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/ui') || trimmed.startsWith('//') || /[\r\n\\]/u.test(trimmed)) {
    return '/ui/';
  }
  return trimmed;
}

async function readBoundedResponseText(res, maxBytes = MAX_OIDC_HTTP_BYTES) {
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = value instanceof Uint8Array ? value : Buffer.from(value);
        total += buf.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`OIDC response exceeded ${maxBytes} bytes`);
        }
        chunks.push(buf);
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    return Buffer.concat(chunks, total).toString('utf8');
  }
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`OIDC response exceeded ${maxBytes} bytes`);
  }
  return text;
}

/**
 * Creates a zero-dependency browser SSO handler for Aperture Gateway `/ui` and `/api/v1/*`.
 * Supports:
 * - `edgeJwt`: Cryptographically verifies edge-injected identity JWTs (e.g., Cloudflare Access
 *   `Cf-Access-Jwt-Assertion` header or `CF_Authorization` cookie) via HTTPS JWKS + `aud` + allowlist.
 * - `oidc`: Standard OIDC Authorization Code + PKCE (S256) flow (e.g., Authelia OIDC, Entra ID,
 *   Keycloak) with JWKS ID-token verification, nonce binding, and HMAC-signed HttpOnly session cookies.
 *
 * Enforces `Origin` and `X-Aperture-CSRF: 1` guards on state-changing requests and WebSocket upgrades
 * whenever a request authenticates via ambient browser credentials (cookie or edge JWT).
 */
export function createBrowserAuthHandler(config = null) {
  if (!config) return null;
  if (typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('browserAuth config must be an object');
  }
  const requireAuthForUi = config.requireAuthForUi !== false;
  const allowInsecureHttp = Boolean(config.allowInsecureHttp);
  const trustProxy = Boolean(config.trustProxy);
  const publicOriginUrl = typeof config.publicOrigin === 'string' && config.publicOrigin.trim()
    ? new URL(assertHttpsUrl(config.publicOrigin, 'browserAuth.publicOrigin', { allowInsecureHttp }))
    : null;

  const hasEdgeJwt = Boolean(config.edgeJwt);
  const hasOidc = Boolean(config.oidc);
  if (!hasEdgeJwt && !hasOidc) {
    throw new Error('browserAuth requires at least one of "edgeJwt" or "oidc"');
  }

  // --- Edge Identity JWT (e.g. Cloudflare Access Cf-Access-Jwt-Assertion) ---
  let edgeJwtCfg = null;
  if (hasEdgeJwt) {
    const e = config.edgeJwt;
    if (!e || typeof e !== 'object' || Array.isArray(e)) {
      throw new Error('browserAuth.edgeJwt must be an object');
    }
    const subjectClaim = typeof e.subjectClaim === 'string' && e.subjectClaim.trim() ? e.subjectClaim.trim() : 'email';
    const allowRule = normalizeAllowedPrincipals(e.allowedPrincipals, { caseInsensitive: subjectClaim === 'email' });
    const requiredGroup = typeof e.requiredGroup === 'string' && e.requiredGroup.trim() ? e.requiredGroup.trim() : null;
    if (!allowRule && !requiredGroup) {
      throw new Error('browserAuth.edgeJwt requires non-empty allowedPrincipals or requiredGroup');
    }
    const verifier = createAutheliaVerifier({
      issuer: e.issuer,
      audience: e.audience,
      jwksUri: e.jwksUri || null,
      publicKeyPem: e.publicKeyPem || null,
      requiredGroup,
      groupsClaim: e.groupsClaim || 'groups',
      subjectClaim,
      clockSkewSec: e.clockSkewSec ?? 30,
      jwksCacheTtlMs: e.jwksCacheTtlMs ?? 300_000,
      jwksStaleGraceMs: e.jwksStaleGraceMs ?? 86_400_000,
      fetchImpl: e.fetchImpl || null,
      allowInsecureHttp: Boolean(e.allowInsecureHttp ?? allowInsecureHttp),
    });
    const headerName = String(e.headerName || 'cf-access-jwt-assertion').trim().toLowerCase();
    const cookieName = e.cookieName === null ? null : String(e.cookieName || 'CF_Authorization').trim();
    const defaultRoles = Array.isArray(e.roles) && e.roles.length > 0
      ? e.roles.map(r => String(r).trim()).filter(Boolean)
      : ['user', 'admin'];
    edgeJwtCfg = { verifier, allowRule, headerName, cookieName, defaultRoles };
  }

  // --- OIDC Authorization Code + PKCE (e.g. Authelia OIDC) ---
  let oidcCfg = null;
  if (hasOidc) {
    const o = config.oidc;
    if (!o || typeof o !== 'object' || Array.isArray(o)) {
      throw new Error('browserAuth.oidc must be an object');
    }
    const oidcAllowInsecure = Boolean(o.allowInsecureHttp ?? allowInsecureHttp);
    const issuer = assertHttpsUrl(o.issuer, 'browserAuth.oidc.issuer', { allowInsecureHttp: oidcAllowInsecure }).replace(/\/+$/u, '');
    const clientId = typeof o.clientId === 'string' && o.clientId.trim() ? o.clientId.trim() : '';
    if (!clientId) throw new Error('browserAuth.oidc requires a non-empty clientId');
    const redirectUri = assertHttpsUrl(o.redirectUri, 'browserAuth.oidc.redirectUri', { allowInsecureHttp: oidcAllowInsecure });
    const subjectClaim = typeof o.subjectClaim === 'string' && o.subjectClaim.trim() ? o.subjectClaim.trim() : 'preferred_username';
    const allowRule = normalizeAllowedPrincipals(o.allowedPrincipals, { caseInsensitive: subjectClaim === 'email' });
    const requiredGroup = typeof o.requiredGroup === 'string' && o.requiredGroup.trim() ? o.requiredGroup.trim() : null;
    if (!allowRule && !requiredGroup) {
      throw new Error('browserAuth.oidc requires non-empty allowedPrincipals or requiredGroup');
    }
    const clientSecret = loadSecretString({
      inlineValue: o.clientSecret,
      filePath: o.clientSecretFile,
      label: 'browserAuth.oidc.clientSecret',
    });
    const sessionSecretStr = loadSecretString({
      inlineValue: o.sessionSecret,
      filePath: o.sessionSecretFile,
      label: 'browserAuth.oidc.sessionSecret',
    });
    const sessionSecret = sessionSecretStr
      ? createHash('sha256').update(sessionSecretStr, 'utf8').digest()
      : randomBytes(32);
    const sessionTtlSec = Number.isSafeInteger(o.sessionTtlSec) && o.sessionTtlSec >= 60 && o.sessionTtlSec <= 7 * 86400
      ? o.sessionTtlSec
      : DEFAULT_SESSION_TTL_SEC;
    const authorizationEndpoint = o.authorizationEndpoint
      ? assertHttpsUrl(o.authorizationEndpoint, 'browserAuth.oidc.authorizationEndpoint', { allowInsecureHttp: oidcAllowInsecure })
      : null;
    const tokenEndpoint = o.tokenEndpoint
      ? assertHttpsUrl(o.tokenEndpoint, 'browserAuth.oidc.tokenEndpoint', { allowInsecureHttp: oidcAllowInsecure })
      : null;
    const jwksUri = o.jwksUri
      ? assertHttpsUrl(o.jwksUri, 'browserAuth.oidc.jwksUri', { allowInsecureHttp: oidcAllowInsecure })
      : null;
    const doFetch = o.fetchImpl || globalThis.fetch;
    if (typeof doFetch !== 'function') {
      throw new Error('browserAuth.oidc requires Node 22+ fetch or a custom fetchImpl');
    }
    const idTokenVerifier = createAutheliaVerifier({
      issuer,
      audience: clientId,
      jwksUri,
      publicKeyPem: o.publicKeyPem || null,
      requiredGroup,
      groupsClaim: o.groupsClaim || 'groups',
      subjectClaim,
      clockSkewSec: o.clockSkewSec ?? 30,
      jwksCacheTtlMs: o.jwksCacheTtlMs ?? 300_000,
      jwksStaleGraceMs: o.jwksStaleGraceMs ?? 86_400_000,
      fetchImpl: doFetch,
      allowInsecureHttp: oidcAllowInsecure,
    });
    const defaultRoles = Array.isArray(o.roles) && o.roles.length > 0
      ? o.roles.map(r => String(r).trim()).filter(Boolean)
      : ['user', 'admin'];
    let discoveredMeta = null;
    let discoveredAt = 0;

    async function getEndpoints() {
      if (authorizationEndpoint && tokenEndpoint) {
        return { authorizationEndpoint, tokenEndpoint };
      }
      if (discoveredMeta && Date.now() - discoveredAt < 300_000) {
        return discoveredMeta;
      }
      const res = await doFetch(`${issuer}/.well-known/openid-configuration`, {
        method: 'GET',
        headers: { accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
      if (!res || !res.ok) {
        throw new Error(`OIDC discovery failed (HTTP ${res?.status ?? 'unknown'})`);
      }
      const meta = JSON.parse(await readBoundedResponseText(res));
      const authEp = authorizationEndpoint || assertHttpsUrl(meta.authorization_endpoint, 'OIDC authorization_endpoint', { allowInsecureHttp: oidcAllowInsecure });
      const tokEp = tokenEndpoint || assertHttpsUrl(meta.token_endpoint, 'OIDC token_endpoint', { allowInsecureHttp: oidcAllowInsecure });
      discoveredMeta = { authorizationEndpoint: authEp, tokenEndpoint: tokEp };
      discoveredAt = Date.now();
      return discoveredMeta;
    }

    oidcCfg = {
      issuer,
      clientId,
      clientSecret,
      redirectUri,
      scopes: typeof o.scopes === 'string' && o.scopes.trim() ? o.scopes.trim() : 'openid profile email groups',
      allowRule,
      sessionSecret,
      sessionTtlSec,
      doFetch,
      idTokenVerifier,
      defaultRoles,
      getEndpoints,
    };
  }

  function sessionCookieName(secure) {
    return secure ? `__Host-${SESSION_COOKIE_BASE}` : SESSION_COOKIE_BASE;
  }

  function txCookieName(secure) {
    return secure ? `__Host-${TX_COOKIE_BASE}` : TX_COOKIE_BASE;
  }

  async function authenticateRequest(req, { requireCsrf = false, requireSameOrigin = false } = {}) {
    const cookies = parseCookies(req?.headers?.cookie || '');
    const secure = isRequestHttps(req, publicOriginUrl, trustProxy);
    let actor = null;
    let method = null;

    // 1. Check OIDC session cookie first (fast local HMAC verification, zero network round-trip).
    // On HTTPS, strictly accept the __Host- cookie only (prevents sibling-subdomain cookie tossing).
    if (oidcCfg) {
      const rawSession = cookies[sessionCookieName(secure)];
      const session = verifyCookiePayload(rawSession, oidcCfg.sessionSecret);
      if (session && typeof session.principal === 'string' && session.principal && isPrincipalAllowed(session.principal, oidcCfg.allowRule)) {
        actor = {
          principal: session.principal,
          roles: Array.isArray(session.roles) ? session.roles : oidcCfg.defaultRoles,
          allowedMachines: null,
          machineId: null,
        };
        method = 'oidc-session';
      }
    }

    // 2. Check cryptographically verified edge identity JWT (e.g. Cloudflare Access Cf-Access-Jwt-Assertion).
    if (!actor && edgeJwtCfg) {
      const headerTok = typeof req?.headers?.[edgeJwtCfg.headerName] === 'string'
        ? req.headers[edgeJwtCfg.headerName].trim()
        : '';
      const cookieTok = !headerTok && edgeJwtCfg.cookieName && typeof cookies[edgeJwtCfg.cookieName] === 'string'
        ? cookies[edgeJwtCfg.cookieName].trim()
        : '';
      const jwtTok = headerTok || cookieTok;
      if (jwtTok) {
        const verdict = await edgeJwtCfg.verifier({
          auth: { scheme: 'jwt', token: jwtTok },
          machineId: 'browser-sso',
          instanceId: 'edge-jwt',
        });
        if (verdict?.ok && isPrincipalAllowed(verdict.principal, edgeJwtCfg.allowRule)) {
          const roles = Array.isArray(verdict.roles) && verdict.roles.length > 0
            ? [...new Set([...verdict.roles, ...edgeJwtCfg.defaultRoles])]
            : [...edgeJwtCfg.defaultRoles];
          actor = {
            principal: verdict.principal,
            roles,
            allowedMachines: null,
            machineId: null,
          };
          method = 'edge-jwt';
        }
      }
    }

    if (!actor) {
      return { ok: false, status: 401, message: 'Browser authentication required' };
    }

    if (requireSameOrigin && !isSameOriginRequest(req, publicOriginUrl, trustProxy)) {
      return { ok: false, status: 403, message: 'Cross-origin browser request denied' };
    }
    if (requireCsrf && req?.headers?.['x-aperture-csrf'] !== '1') {
      return { ok: false, status: 403, message: 'Missing X-Aperture-CSRF header' };
    }

    return { ok: true, method, actor };
  }

  async function handleOidcLogin(req, res) {
    if (!oidcCfg) {
      res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'OIDC login is not enabled' }));
      return;
    }
    const reqUrl = new URL(req.url || '/auth/login', 'http://localhost');
    const returnTo = sanitizeReturnTo(reqUrl.searchParams.get('next') || '/ui/');
    const { authorizationEndpoint } = await oidcCfg.getEndpoints();
    const state = randomBytes(32).toString('base64url');
    const nonce = randomBytes(32).toString('base64url');
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
    const secure = isRequestHttps(req, publicOriginUrl, trustProxy);
    const txToken = signCookiePayload(
      { state, nonce, codeVerifier, returnTo, exp: Math.floor(Date.now() / 1000) + TX_TTL_SEC },
      oidcCfg.sessionSecret,
    );
    const authUrl = new URL(authorizationEndpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', oidcCfg.clientId);
    authUrl.searchParams.set('redirect_uri', oidcCfg.redirectUri);
    authUrl.searchParams.set('scope', oidcCfg.scopes);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    res.writeHead(302, {
      Location: authUrl.href,
      'Cache-Control': 'no-store',
      'Set-Cookie': formatSetCookie(txCookieName(secure), txToken, { maxAge: TX_TTL_SEC, secure, sameSite: 'Lax' }),
    });
    res.end();
  }

  async function handleOidcCallback(req, res) {
    if (!oidcCfg) {
      res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'OIDC login is not enabled' }));
      return;
    }
    const secure = isRequestHttps(req, publicOriginUrl, trustProxy);
    const clearTx = formatSetCookie(txCookieName(secure), '', { maxAge: 0, secure, sameSite: 'Lax' });
    const reqUrl = new URL(req.url || '/auth/callback', 'http://localhost');
    const oauthErr = reqUrl.searchParams.get('error');
    if (oauthErr) {
      const safeErr = /^[A-Za-z0-9._-]{1,64}$/u.test(oauthErr) ? oauthErr : 'access_denied';
      res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-denied', message: `OIDC login failed: ${safeErr}` }));
      return;
    }
    const code = reqUrl.searchParams.get('code') || '';
    const state = reqUrl.searchParams.get('state') || '';
    const cookies = parseCookies(req?.headers?.cookie || '');
    const txRaw = cookies[txCookieName(secure)];
    const tx = verifyCookiePayload(txRaw, oidcCfg.sessionSecret);
    if (!code || !state || !tx || !safeEqualText(state, tx.state)) {
      res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-state-invalid', message: 'Invalid or expired OIDC login state' }));
      return;
    }

    const { tokenEndpoint } = await oidcCfg.getEndpoints();
    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: oidcCfg.redirectUri,
      client_id: oidcCfg.clientId,
      code_verifier: tx.codeVerifier,
    });
    const tokHeaders = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    };
    if (oidcCfg.clientSecret) {
      const basicCreds = Buffer.from(`${oidcCfg.clientId}:${oidcCfg.clientSecret}`, 'utf8').toString('base64');
      tokHeaders.Authorization = ['Basic', basicCreds].join(' ');
    }
    const tokRes = await oidcCfg.doFetch(tokenEndpoint, {
      method: 'POST',
      headers: tokHeaders,
      body: form.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (!tokRes || !tokRes.ok) {
      try { await tokRes?.body?.cancel?.(); } catch {}
      res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-token-exchange-failed', message: 'OIDC token exchange failed' }));
      return;
    }
    let tokDoc;
    try {
      tokDoc = JSON.parse(await readBoundedResponseText(tokRes));
    } catch {
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-invalid-token-response', message: 'OIDC provider returned invalid JSON' }));
      return;
    }
    const idToken = typeof tokDoc?.id_token === 'string' ? tokDoc.id_token.trim() : '';
    if (!idToken) {
      res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-id-token-missing', message: 'OIDC provider did not return an id_token' }));
      return;
    }
    // Verify cryptographic signature, issuer, audience (clientId), exp, nbf, and requiredGroup via JWKS.
    const verdict = await oidcCfg.idTokenVerifier({
      auth: { scheme: 'jwt', token: idToken },
      machineId: 'browser-sso',
      instanceId: 'oidc',
    });
    if (!verdict?.ok || !isPrincipalAllowed(verdict.principal, oidcCfg.allowRule)) {
      res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-unauthorized', message: 'Authenticated identity is not authorized for this Gateway' }));
      return;
    }
    // Bind nonce strictly to the PKCE transaction cookie to defeat ID-token replay/injection.
    let idClaims = null;
    try { idClaims = JSON.parse(Buffer.from(idToken.split('.')[1], 'base64url').toString('utf8')); } catch {}
    if (!idClaims || typeof idClaims.nonce !== 'string' || !safeEqualText(idClaims.nonce, tx.nonce)) {
      res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-nonce-mismatch', message: 'OIDC ID token nonce mismatch' }));
      return;
    }

    const roles = Array.isArray(verdict.roles) && verdict.roles.length > 0
      ? [...new Set([...verdict.roles, ...oidcCfg.defaultRoles])]
      : [...oidcCfg.defaultRoles];
    const sessionVal = signCookiePayload(
      {
        principal: verdict.principal,
        roles,
        exp: Math.floor(Date.now() / 1000) + oidcCfg.sessionTtlSec,
      },
      oidcCfg.sessionSecret,
    );
    const setSession = formatSetCookie(sessionCookieName(secure), sessionVal, {
      maxAge: oidcCfg.sessionTtlSec,
      secure,
      sameSite: 'Lax',
    });
    res.writeHead(302, {
      Location: sanitizeReturnTo(tx.returnTo),
      'Cache-Control': 'no-store',
      'Set-Cookie': [clearTx, setSession],
    });
    res.end();
  }

  function handleOidcLogout(req, res) {
    if (!isSameOriginRequest(req, publicOriginUrl, trustProxy) || req?.headers?.['x-aperture-csrf'] !== '1') {
      res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Invalid logout CSRF/Origin' }));
      return;
    }
    const secure = isRequestHttps(req, publicOriginUrl, trustProxy);
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'Set-Cookie': [
        formatSetCookie(sessionCookieName(secure), '', { maxAge: 0, secure, sameSite: 'Lax' }),
        formatSetCookie(txCookieName(secure), '', { maxAge: 0, secure, sameSite: 'Lax' }),
      ],
    });
    res.end(JSON.stringify({ ok: true }));
  }

  return {
    hasEdgeJwt,
    hasOidc,
    requireAuthForUi,
    authenticateRequest,
    handleOidcLogin,
    handleOidcCallback,
    handleOidcLogout,
  };
}
