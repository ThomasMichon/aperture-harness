import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, watch } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createAutheliaVerifier } from './auth.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const LOOPBACK_REMOTE_ADDRS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const MAX_OIDC_HTTP_BYTES = 256 * 1024;
const DEFAULT_SESSION_TTL_SEC = 8 * 3600;
const TX_TTL_SEC = 300;
const SESSION_COOKIE_BASE = 'aperture_ui_session';
const TX_COOKIE_BASE = 'aperture_oidc_tx';

function assertHttpsUrl(rawUrl, label, { allowInsecureHttp = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error(`${label} requires a valid https:// URL`);
  }
  const trimmed = rawUrl.trim();
  let parsed;
  try { parsed = new URL(trimmed); }
  catch { throw new Error(`${label} is not a valid URL`); }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded userinfo`);
  }
  if (parsed.protocol === 'https:') return trimmed;
  if (parsed.protocol === 'http:' && allowInsecureHttp && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return trimmed;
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

function encodeFormBasicPart(value) {
  return encodeURIComponent(String(value))
    .replaceAll(/%20/gu, '+')
    .replaceAll(/[!'()*]/gu, ch => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`);
}

function decodeJwtClaims(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return claims && typeof claims === 'object' && !Array.isArray(claims) ? claims : null;
  } catch {
    return null;
  }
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

function isLoopbackRequest(req) {
  const remoteAddr = String(req?.socket?.remoteAddress || '');
  if (!LOOPBACK_REMOTE_ADDRS.has(remoteAddr)) return false;
  const host = String(req?.headers?.host || '').trim();
  if (!host) return false;
  try {
    const parsed = new URL(`http://${host}`);
    return LOOPBACK_HOSTS.has(parsed.hostname);
  } catch {
    return false;
  }
}

function normalizeIpAddr(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  if (s.startsWith('::ffff:')) return s.slice(7);
  return s;
}

function parseIpv4Int(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u.exec(ip);
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i++) {
    const oct = Number(m[i]);
    if (!Number.isInteger(oct) || oct < 0 || oct > 255) return null;
    n = ((n << 8) | oct) >>> 0;
  }
  return n;
}

function buildTrustedProxyMatcher(trustedProxyIps) {
  if (trustedProxyIps === undefined || trustedProxyIps === null) return null;
  if (!Array.isArray(trustedProxyIps) || trustedProxyIps.length === 0) {
    throw new Error('browserAuth.trustedProxyIps must be a non-empty array of IP addresses or IPv4 CIDRs');
  }
  const exact = new Set();
  const ipv4Cidrs = [];
  for (const entry of trustedProxyIps) {
    if (typeof entry !== 'string' || !entry.trim()) {
      throw new Error('browserAuth.trustedProxyIps entries must be non-empty strings');
    }
    const raw = entry.trim().toLowerCase();
    const slash = raw.indexOf('/');
    if (slash !== -1) {
      const baseInt = parseIpv4Int(raw.slice(0, slash));
      const prefixStr = raw.slice(slash + 1);
      const prefix = /^\d{1,2}$/u.test(prefixStr) ? Number(prefixStr) : -1;
      if (baseInt === null || prefix < 0 || prefix > 32) {
        throw new Error(`Invalid IPv4 CIDR in browserAuth.trustedProxyIps: "${entry}"`);
      }
      const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
      ipv4Cidrs.push({ net: (baseInt & mask) >>> 0, mask });
    } else {
      exact.add(normalizeIpAddr(raw));
    }
  }
  return remoteAddr => {
    const norm = normalizeIpAddr(remoteAddr);
    if (!norm) return false;
    if (exact.has(norm)) return true;
    const v4 = parseIpv4Int(norm);
    if (v4 !== null) {
      for (const c of ipv4Cidrs) {
        if (((v4 & c.mask) >>> 0) === c.net) return true;
      }
    }
    return false;
  };
}

function isRequestHttps(req, isTrustedProxy = null) {
  if (req?.socket?.encrypted) return true;
  if (!isTrustedProxy || !isTrustedProxy(req?.socket?.remoteAddress)) return false;
  // Require a single unambiguous forwarded protocol value (reject multi-hop appended lists).
  const raw = req?.headers?.['x-forwarded-proto'];
  if (typeof raw !== 'string') return false;
  return raw.trim().toLowerCase() === 'https';
}

function expectedOriginForRequest(req, publicOriginUrl = null, isTrustedProxy = null) {
  if (publicOriginUrl) return publicOriginUrl.origin;
  const host = String(req?.headers?.host || '').trim();
  if (!host) return null;
  const proto = isRequestHttps(req, isTrustedProxy) ? 'https' : 'http';
  try { return new URL(`${proto}://${host}`).origin; }
  catch { return null; }
}

function isSameOriginRequest(req, publicOriginUrl = null, isTrustedProxy = null) {
  const originHeader = typeof req?.headers?.origin === 'string' ? req.headers.origin.trim() : '';
  if (!originHeader || originHeader === 'null') return false;
  const expected = expectedOriginForRequest(req, publicOriginUrl, isTrustedProxy);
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

function loadSecretString({ inlineValue = null, filePath = null, label = 'secret', minLength = 1 }) {
  if (typeof filePath === 'string' && filePath.trim()) {
    const abs = resolve(filePath.trim());
    if (!existsSync(abs)) throw new Error(`${label} file not found: ${abs}`);
    const val = readFileSync(abs, 'utf8').replace(/^\uFEFF/u, '').trim();
    if (val.length < minLength) throw new Error(`${label} must be at least ${minLength} characters`);
    return val;
  }
  if (inlineValue !== undefined && inlineValue !== null) {
    if (typeof inlineValue !== 'string' || inlineValue.trim().length < minLength) {
      throw new Error(`${label} must be a string of at least ${minLength} characters`);
    }
    return inlineValue.trim();
  }
  return null;
}

function parseOptionalStrictBool(val, label, fallback = false) {
  if (val === undefined) return fallback;
  if (typeof val !== 'boolean') {
    throw new Error(`${label} must be a boolean`);
  }
  return val;
}

function hasValidJwtTimestamps(claims) {
  if (!claims || typeof claims !== 'object') return false;
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) return false;
  if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf))) return false;
  return true;
}

function decodeSessionKeyMaterial(raw, label) {
  if (typeof raw !== 'string') {
    throw new Error(`${label} must be a hex or base64url encoded string of at least 32 random bytes`);
  }
  const val = raw.replace(/^\uFEFF/u, '').trim();
  let buf = null;
  if (/^[0-9a-f]+$/iu.test(val) && val.length % 2 === 0 && val.length >= 64) {
    buf = Buffer.from(val, 'hex');
  } else if (/^[A-Za-z0-9_-]{43,}={0,2}$/u.test(val)) {
    buf = Buffer.from(val, 'base64url');
  } else if (/^[A-Za-z0-9+/]{43,}={0,2}$/u.test(val)) {
    buf = Buffer.from(val, 'base64');
  }
  if (!buf || buf.length < 32 || new Set(buf).size < 8) {
    throw new Error(`${label} must encode at least 32 random bytes (hex or base64/base64url)`);
  }
  return buf;
}

function createReloadableSecret({ inlineValue = null, filePath = null, label = 'secret', fallbackBytes = null, decodeKey = false, onRotate = null }) {
  if (filePath !== undefined && filePath !== null) {
    if (typeof filePath !== 'string' || !filePath.trim()) {
      throw new Error(`${label} file path must be a non-empty string`);
    }
    const abs = resolve(filePath.trim());
    // Defer first read to OIDC handlers so a temporarily missing secret file fails OIDC closed
    // without putting unrelated Gateway Hub tunnel/Bearer routes into standby.
    let lastSig = '';
    let lastRaw = null;
    let lastKeyBuf = null;
    let dirWatcher = null;
    let closed = false;
    function ensureWatcher() {
      if (closed || dirWatcher || typeof onRotate !== 'function') return;
      try {
        const dir = dirname(abs);
        if (existsSync(dir)) {
          dirWatcher = watch(dir, { persistent: false }, () => {
            refreshIfChanged().catch(() => {});
          });
          dirWatcher.on('error', () => {});
        }
      } catch {}
    }
    async function refreshIfChanged() {
      if (closed) return;
      ensureWatcher();
      const st = await stat(abs);
      const sig = `${st.dev}:${st.ino}:${st.ctimeMs}:${st.mtimeMs}:${st.size}`;
      if (sig === lastSig && lastRaw !== null) return;
      const cur = (await readFile(abs, 'utf8')).replace(/^\uFEFF/u, '').trim();
      if (!cur) throw new Error(`${label} file is empty`);
      const nextKey = decodeKey ? decodeSessionKeyMaterial(cur, label) : createHash('sha256').update(cur, 'utf8').digest();
      lastSig = sig;
      const rotated = lastRaw !== null && cur !== lastRaw;
      if (cur !== lastRaw) {
        lastRaw = cur;
        lastKeyBuf = nextKey;
      }
      if (rotated && typeof onRotate === 'function') {
        try { onRotate(); } catch {}
      }
    }
    return {
      async getString() {
        await refreshIfChanged();
        return lastRaw;
      },
      async getKeyBuffer() {
        await refreshIfChanged();
        return lastKeyBuf;
      },
      checkRotation() {
        return refreshIfChanged().catch(() => {});
      },
      close() {
        closed = true;
        if (dirWatcher) {
          try { dirWatcher.close(); } catch {}
          dirWatcher = null;
        }
      },
    };
  }
  if (decodeKey) {
    if (inlineValue === undefined || inlineValue === null) {
      return { getString: async () => null, getKeyBuffer: async () => fallbackBytes, checkRotation: () => Promise.resolve(), close: () => {} };
    }
    const keyBuf = decodeSessionKeyMaterial(inlineValue, label);
    return { getString: async () => inlineValue.trim(), getKeyBuffer: async () => keyBuf, checkRotation: () => Promise.resolve(), close: () => {} };
  }
  const fixed = loadSecretString({ inlineValue, label });
  const keyBuf = fixed ? createHash('sha256').update(fixed, 'utf8').digest() : fallbackBytes;
  return {
    getString: async () => fixed,
    getKeyBuffer: async () => keyBuf,
    checkRotation: () => Promise.resolve(),
    close: () => {},
  };
}

function parseOptionalRequiredGroup(raw, label) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`${label} must be a non-empty string when provided`);
  }
  return raw.trim();
}

function parseOptionalRoles(raw, label) {
  if (raw === undefined || raw === null) return ['user'];
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error(`${label} must be a non-empty array of strings when provided`);
  }
  const out = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new Error(`${label} entries must be non-empty strings`);
    }
    out.push(item.trim());
  }
  return [...new Set(out)];
}

function parseClockSkewSec(raw, label) {
  const val = raw === undefined || raw === null ? 30 : raw;
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0 || val > 300) {
    throw new Error(`${label} must be a finite number between 0 and 300`);
  }
  return val;
}

function normalizeAllowedPrincipals(list, { caseInsensitive = false, exactRaw = false, label = 'allowedPrincipals' } = {}) {
  if (list === undefined || list === null) return null;
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error(`${label} must be a non-empty array of strings when provided`);
  }
  const cleaned = [];
  for (const item of list) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new Error(`${label} entries must be non-empty strings`);
    }
    cleaned.push(exactRaw ? item : item.trim());
  }
  return {
    caseInsensitive,
    exactRaw,
    sorted: [...new Set(caseInsensitive ? cleaned.map(v => v.toLowerCase()) : cleaned)].sort(),
    set: new Set(caseInsensitive ? cleaned.map(v => v.toLowerCase()) : cleaned),
  };
}

function isPrincipalAllowed(principal, allowRule) {
  if (!allowRule) return true;
  if (typeof principal !== 'string' || !principal.trim()) return false;
  const val = allowRule.exactRaw ? principal : principal.trim();
  const key = allowRule.caseInsensitive ? val.toLowerCase() : val;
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
 * - `edgeJwt`: Cryptographically verifies edge-injected identity JWTs (e.g., Zero Trust Access
 *   assertion headers or cookies) via HTTPS JWKS + `aud` + explicit `subjectClaim` allowlist.
 * - `oidc`: Standard OIDC Authorization Code + PKCE (S256) flow with exact discovery `issuer`
 *   validation, strict ID-token claim checks (`sub`, `iat`, `aud`, `azp`, `nonce`), policy-bound
 *   HMAC-signed HttpOnly session cookies (`__Host-` on HTTPS), and HTTPS enforcement (with an
 *   explicit loopback-only `allowInsecureHttp` option for local tests).
 *
 * Per-route browser request policy when authenticating via ambient browser credentials:
 * - `GET /ui`, `GET /ui/`: always gated before serving the SPA shell (302 to `/auth/login` for OIDC, 401 otherwise).
 * - `POST /api/v1/rpc`, `POST /auth/logout`: enforce both same-origin `Origin` and `X-Aperture-CSRF: 1`.
 * - WebSocket `/api/v1/hosts/:hostId/ahp`: enforces same-origin `Origin` (blocks cross-site WebSocket hijacking).
 * - Read-only `GET /api/v1/observatory`, `GET /api/v1/events`: authenticate via verified session cookie or edge JWT.
 */
export function createBrowserAuthHandler(config = null) {
  if (config === null || config === undefined) return null;
  if (typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('browserAuth config must be an object');
  }
  const allowInsecureHttp = parseOptionalStrictBool(config.allowInsecureHttp, 'browserAuth.allowInsecureHttp', false);
  if (config.trustProxy !== undefined) {
    throw new Error('browserAuth.trustProxy is not supported; configure browserAuth.trustedProxyIps with explicit proxy IP/CIDR entries');
  }
  const isTrustedProxy = buildTrustedProxyMatcher(config.trustedProxyIps);
  const publicOriginUrl = typeof config.publicOrigin === 'string' && config.publicOrigin.trim()
    ? new URL(assertHttpsUrl(config.publicOrigin, 'browserAuth.publicOrigin', { allowInsecureHttp }))
    : null;

  const hasEdgeJwt = config.edgeJwt !== undefined && config.edgeJwt !== null;
  const hasOidc = config.oidc !== undefined && config.oidc !== null;
  if (!hasEdgeJwt && !hasOidc) {
    throw new Error('browserAuth requires at least one of "edgeJwt" or "oidc"');
  }

  const revokedSessions = new Map(); // sid -> expMs
  const revokeListeners = new Set();

  function pruneRevokedSessions(nowMs = Date.now()) {
    for (const [sid, expMs] of revokedSessions.entries()) {
      if (expMs <= nowMs) revokedSessions.delete(sid);
    }
  }

  function revokeSessionId(sid, expMs) {
    if (typeof sid !== 'string' || !sid) return;
    if (sid !== '*') {
      pruneRevokedSessions();
      revokedSessions.set(sid, Number.isFinite(expMs) ? expMs : Date.now() + DEFAULT_SESSION_TTL_SEC * 1000);
    }
    for (const fn of revokeListeners) {
      try { fn(sid); } catch {}
    }
  }

  function onSessionRevoked(fn) {
    if (typeof fn !== 'function') return () => {};
    revokeListeners.add(fn);
    return () => revokeListeners.delete(fn);
  }

  // --- Edge Identity JWT (e.g. Cloudflare Access Cf-Access-Jwt-Assertion) ---
  let edgeJwtCfg = null;
  if (hasEdgeJwt) {
    const e = config.edgeJwt;
    if (!e || typeof e !== 'object' || Array.isArray(e)) {
      throw new Error('browserAuth.edgeJwt must be an object');
    }
    const edgeAllowInsecure = parseOptionalStrictBool(e.allowInsecureHttp, 'browserAuth.edgeJwt.allowInsecureHttp', allowInsecureHttp);
    const exactEdgeIssuer = assertHttpsUrl(e.issuer, 'browserAuth.edgeJwt.issuer', { allowInsecureHttp: edgeAllowInsecure });
    const validatedEdgeJwksUri = e.jwksUri
      ? assertHttpsUrl(e.jwksUri, 'browserAuth.edgeJwt.jwksUri', { allowInsecureHttp: edgeAllowInsecure })
      : null;
    const subjectClaim = typeof e.subjectClaim === 'string' && e.subjectClaim.trim() ? e.subjectClaim.trim() : 'email';
    const allowRule = normalizeAllowedPrincipals(e.allowedPrincipals, {
      caseInsensitive: subjectClaim === 'email',
      exactRaw: subjectClaim !== 'email',
      label: 'browserAuth.edgeJwt.allowedPrincipals',
    });
    const requiredGroup = parseOptionalRequiredGroup(e.requiredGroup, 'browserAuth.edgeJwt.requiredGroup');
    if (!allowRule && !requiredGroup) {
      throw new Error('browserAuth.edgeJwt requires non-empty allowedPrincipals or requiredGroup');
    }
    const clockSkewSec = parseClockSkewSec(e.clockSkewSec, 'browserAuth.edgeJwt.clockSkewSec');
    const verifier = createAutheliaVerifier({
      issuer: exactEdgeIssuer,
      audience: e.audience,
      jwksUri: validatedEdgeJwksUri,
      publicKeyPem: e.publicKeyPem || null,
      requiredGroup,
      groupsClaim: e.groupsClaim || 'groups',
      subjectClaim,
      clockSkewSec,
      jwksCacheTtlMs: e.jwksCacheTtlMs ?? 300_000,
      jwksStaleGraceMs: e.jwksStaleGraceMs ?? 86_400_000,
      fetchImpl: e.fetchImpl || null,
      allowInsecureHttp: edgeAllowInsecure,
    });
    const headerName = String(e.headerName || 'cf-access-jwt-assertion').trim().toLowerCase();
    const cookieName = e.cookieName === null ? null : String(e.cookieName || 'CF_Authorization').trim();
    const assignedRoles = parseOptionalRoles(e.roles, 'browserAuth.edgeJwt.roles');
    edgeJwtCfg = { issuer: exactEdgeIssuer, verifier, subjectClaim, allowRule, headerName, cookieName, assignedRoles };
  }

  // --- OIDC Authorization Code + PKCE (e.g. Authelia OIDC) ---
  let oidcCfg = null;
  if (hasOidc) {
    const o = config.oidc;
    if (!o || typeof o !== 'object' || Array.isArray(o)) {
      throw new Error('browserAuth.oidc must be an object');
    }
    const oidcAllowInsecure = parseOptionalStrictBool(o.allowInsecureHttp, 'browserAuth.oidc.allowInsecureHttp', allowInsecureHttp);
    const exactIssuer = assertHttpsUrl(o.issuer, 'browserAuth.oidc.issuer', { allowInsecureHttp: oidcAllowInsecure });
    const discoveryBase = exactIssuer.replace(/\/+$/u, '');
    const clientId = typeof o.clientId === 'string' && o.clientId.trim() ? o.clientId.trim() : '';
    if (!clientId) throw new Error('browserAuth.oidc requires a non-empty clientId');
    const redirectUri = assertHttpsUrl(o.redirectUri, 'browserAuth.oidc.redirectUri', { allowInsecureHttp: oidcAllowInsecure });
    const subjectClaim = typeof o.subjectClaim === 'string' && o.subjectClaim.trim() ? o.subjectClaim.trim() : 'sub';
    const allowRule = normalizeAllowedPrincipals(o.allowedPrincipals, {
      caseInsensitive: subjectClaim === 'email',
      exactRaw: subjectClaim === 'sub',
      label: 'browserAuth.oidc.allowedPrincipals',
    });
    const requiredGroup = parseOptionalRequiredGroup(o.requiredGroup, 'browserAuth.oidc.requiredGroup');
    if (!allowRule && !requiredGroup) {
      throw new Error('browserAuth.oidc requires non-empty allowedPrincipals or requiredGroup');
    }
    const clockSkewSec = parseClockSkewSec(o.clockSkewSec, 'browserAuth.oidc.clockSkewSec');
    const groupsClaim = typeof o.groupsClaim === 'string' && o.groupsClaim.trim() ? o.groupsClaim.trim() : 'groups';
    const trustedAudiences = new Set([
      clientId,
      ...(Array.isArray(o.trustedAudiences) ? o.trustedAudiences.map(a => String(a || '').trim()).filter(Boolean) : []),
    ]);
    const clientSecretHolder = createReloadableSecret({
      inlineValue: o.clientSecret,
      filePath: o.clientSecretFile,
      label: 'browserAuth.oidc.clientSecret',
    });
    const sessionSecretHolder = createReloadableSecret({
      inlineValue: o.sessionSecret,
      filePath: o.sessionSecretFile,
      label: 'browserAuth.oidc.sessionSecret',
      fallbackBytes: randomBytes(32),
      decodeKey: true,
      onRotate: () => revokeSessionId('*', null),
    });
    const sessionTtlSec = Number.isSafeInteger(o.sessionTtlSec) && o.sessionTtlSec >= 60 && o.sessionTtlSec <= 7 * 86400
      ? o.sessionTtlSec
      : DEFAULT_SESSION_TTL_SEC;
    const explicitAuthEp = o.authorizationEndpoint
      ? assertHttpsUrl(o.authorizationEndpoint, 'browserAuth.oidc.authorizationEndpoint', { allowInsecureHttp: oidcAllowInsecure })
      : null;
    const explicitTokEp = o.tokenEndpoint
      ? assertHttpsUrl(o.tokenEndpoint, 'browserAuth.oidc.tokenEndpoint', { allowInsecureHttp: oidcAllowInsecure })
      : null;
    const explicitJwksUri = o.jwksUri
      ? assertHttpsUrl(o.jwksUri, 'browserAuth.oidc.jwksUri', { allowInsecureHttp: oidcAllowInsecure })
      : null;
    const doFetch = o.fetchImpl || globalThis.fetch;
    if (typeof doFetch !== 'function') {
      throw new Error('browserAuth.oidc requires Node 22+ fetch or a custom fetchImpl');
    }
    const assignedRoles = parseOptionalRoles(o.roles, 'browserAuth.oidc.roles');
    const verificationSource = o.publicKeyPem
      ? `pem:${createHash('sha256').update(String(o.publicKeyPem), 'utf8').digest('hex').slice(0, 32)}`
      : (explicitJwksUri ? `jwks:${explicitJwksUri}` : 'discovery');
    const policyHash = createHash('sha256').update(JSON.stringify({
      issuer: exactIssuer,
      clientId,
      publicOrigin: publicOriginUrl?.origin || null,
      redirectUri,
      verificationSource,
      trustedAudiences: [...trustedAudiences].sort(),
      requiredGroup,
      groupsClaim,
      subjectClaim,
      allowedPrincipals: allowRule?.sorted || null,
      assignedRoles: [...assignedRoles].sort(),
    })).digest('hex').slice(0, 32);

    let discoveredMeta = null;
    let discoveredAt = 0;
    let cachedVerifierJwksUri = explicitJwksUri;
    let idTokenVerifier = (explicitJwksUri || o.publicKeyPem)
      ? createAutheliaVerifier({
          issuer: exactIssuer,
          audience: clientId,
          jwksUri: explicitJwksUri,
          publicKeyPem: o.publicKeyPem || null,
          requiredGroup,
          groupsClaim,
          subjectClaim,
          clockSkewSec,
          jwksCacheTtlMs: o.jwksCacheTtlMs ?? 300_000,
          jwksStaleGraceMs: o.jwksStaleGraceMs ?? 86_400_000,
          fetchImpl: doFetch,
          allowInsecureHttp: oidcAllowInsecure,
        })
      : null;

    async function getValidatedDiscovery() {
      if (explicitAuthEp && explicitTokEp && (explicitJwksUri || o.publicKeyPem)) {
        return { authorizationEndpoint: explicitAuthEp, tokenEndpoint: explicitTokEp, jwksUri: explicitJwksUri };
      }
      if (discoveredMeta && Date.now() - discoveredAt < 300_000) {
        return discoveredMeta;
      }
      const res = await doFetch(`${discoveryBase}/.well-known/openid-configuration`, {
        method: 'GET',
        headers: { accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
      if (!res || !res.ok) {
        try { await res?.body?.cancel?.(); } catch {}
        throw new Error(`OIDC discovery failed (HTTP ${res?.status ?? 'unknown'})`);
      }
      let meta;
      try {
        meta = JSON.parse(await readBoundedResponseText(res));
      } catch {
        throw new Error('OIDC discovery returned invalid JSON');
      }
      if (!meta || typeof meta !== 'object' || meta.issuer !== exactIssuer) {
        throw new Error('OIDC discovery issuer does not match configured issuer');
      }
      const authEp = explicitAuthEp || assertHttpsUrl(meta.authorization_endpoint, 'OIDC authorization_endpoint', { allowInsecureHttp: oidcAllowInsecure });
      const tokEp = explicitTokEp || assertHttpsUrl(meta.token_endpoint, 'OIDC token_endpoint', { allowInsecureHttp: oidcAllowInsecure });
      const jwksEp = explicitJwksUri || (o.publicKeyPem ? null : assertHttpsUrl(meta.jwks_uri, 'OIDC jwks_uri', { allowInsecureHttp: oidcAllowInsecure }));
      discoveredMeta = { authorizationEndpoint: authEp, tokenEndpoint: tokEp, jwksUri: jwksEp };
      discoveredAt = Date.now();
      return discoveredMeta;
    }

    async function getIdTokenVerifier(jwksUriFromDiscovery) {
      const targetJwks = explicitJwksUri || jwksUriFromDiscovery || null;
      if (!idTokenVerifier || (!o.publicKeyPem && targetJwks && targetJwks !== cachedVerifierJwksUri)) {
        cachedVerifierJwksUri = targetJwks;
        idTokenVerifier = createAutheliaVerifier({
          issuer: exactIssuer,
          audience: clientId,
          jwksUri: targetJwks,
          publicKeyPem: o.publicKeyPem || null,
          requiredGroup,
          groupsClaim,
          subjectClaim,
          clockSkewSec,
          jwksCacheTtlMs: o.jwksCacheTtlMs ?? 300_000,
          jwksStaleGraceMs: o.jwksStaleGraceMs ?? 86_400_000,
          fetchImpl: doFetch,
          allowInsecureHttp: oidcAllowInsecure,
        });
      }
      return idTokenVerifier;
    }

    oidcCfg = {
      issuer: exactIssuer,
      clientId,
      clientSecretHolder,
      redirectUri,
      scopes: typeof o.scopes === 'string' && o.scopes.trim() ? o.scopes.trim() : 'openid profile email',
      subjectClaim,
      allowRule,
      trustedAudiences,
      sessionSecretHolder,
      sessionTtlSec,
      doFetch,
      assignedRoles,
      policyHash,
      getValidatedDiscovery,
      getIdTokenVerifier,
    };
  }

  const gatewayCookieTag = createHash('sha256')
    .update(publicOriginUrl?.origin || oidcCfg?.redirectUri || oidcCfg?.clientId || edgeJwtCfg?.issuer || 'default')
    .digest('hex')
    .slice(0, 8);

  function resolveTransportSecurity(req) {
    const https = isRequestHttps(req, isTrustedProxy);
    if (https) return { ok: true, secure: true };
    if (allowInsecureHttp && isLoopbackRequest(req)) return { ok: true, secure: false };
    return { ok: false, secure: false };
  }

  function sessionCookieName(secure) {
    const base = `${SESSION_COOKIE_BASE}_${gatewayCookieTag}`;
    return secure ? `__Host-${base}` : base;
  }

  function txCookieName(secure, stateToken) {
    const suffix = createHash('sha256').update(String(stateToken || ''), 'utf8').digest('hex').slice(0, 12);
    const base = `${TX_COOKIE_BASE}_${gatewayCookieTag}_${suffix}`;
    return secure ? `__Host-${base}` : base;
  }

  async function authenticateRequest(req, { requireCsrf = false, requireSameOrigin = false } = {}) {
    const transport = resolveTransportSecurity(req);
    if (!transport.ok) {
      return { ok: false, status: 400, message: 'HTTPS is required for browser authentication' };
    }
    const cookies = parseCookies(req?.headers?.cookie || '');
    const secure = transport.secure;
    let actor = null;
    let method = null;
    let sessionId = null;
    let expiresAtMs = null;

    // 1. Check OIDC session cookie first (defer reading session secret until an OIDC cookie is actually present).
    if (oidcCfg) {
      const rawSession = cookies[sessionCookieName(secure)];
      if (rawSession) {
        let session = null;
        try {
          const keyBuf = await oidcCfg.sessionSecretHolder.getKeyBuffer();
          session = verifyCookiePayload(rawSession, keyBuf);
        } catch {
          session = null;
        }
        pruneRevokedSessions();
        if (
          session
          && typeof session.sid === 'string'
          && session.sid
          && !revokedSessions.has(session.sid)
          && typeof session.principal === 'string'
          && session.principal
          && typeof session.claimVal === 'string'
          && session.claimVal
          && typeof session.pol === 'string'
          && safeEqualText(session.pol, oidcCfg.policyHash)
          && isPrincipalAllowed(session.claimVal, oidcCfg.allowRule)
        ) {
          actor = {
            principal: session.principal,
            roles: [...oidcCfg.assignedRoles],
            allowedMachines: null,
            machineId: null,
          };
          method = 'oidc-session';
          sessionId = session.sid;
          expiresAtMs = session.exp * 1000;
        }
      }
    }

    // 2. Check cryptographically verified edge identity JWT (e.g. Zero Trust Access assertion).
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
        const claims = verdict?.ok ? decodeJwtClaims(jwtTok) : null;
        const rawClaimVal = claims && typeof claims[edgeJwtCfg.subjectClaim] === 'string'
          ? claims[edgeJwtCfg.subjectClaim]
          : '';
        const edgeMatchVal = edgeJwtCfg.subjectClaim === 'email' ? rawClaimVal.trim() : rawClaimVal;
        const immutableSub = claims && typeof claims.sub === 'string' && claims.sub.trim() ? claims.sub : '';
        if (verdict?.ok && hasValidJwtTimestamps(claims) && immutableSub && edgeMatchVal && edgeMatchVal.trim() && isPrincipalAllowed(edgeMatchVal, edgeJwtCfg.allowRule)) {
          // Key Gateway resource ownership by immutable issuer + sub (matching OIDC) rather than a mutable email claim.
          actor = {
            principal: `${edgeJwtCfg.issuer}#${immutableSub}`,
            roles: [...edgeJwtCfg.assignedRoles],
            allowedMachines: null,
            machineId: null,
          };
          method = 'edge-jwt';
          expiresAtMs = claims.exp * 1000;
        }
      }
    }

    if (!actor) {
      return { ok: false, status: 401, message: 'Browser authentication required' };
    }

    if (requireSameOrigin && !isSameOriginRequest(req, publicOriginUrl, isTrustedProxy)) {
      return { ok: false, status: 403, message: 'Cross-origin browser request denied' };
    }
    if (requireCsrf && req?.headers?.['x-aperture-csrf'] !== '1') {
      return { ok: false, status: 403, message: 'Missing X-Aperture-CSRF header' };
    }

    return { ok: true, method, actor, sessionId, expiresAtMs };
  }

  async function handleOidcLogin(req, res) {
    if (!oidcCfg) {
      res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'OIDC login is not enabled' }));
      return;
    }
    const transport = resolveTransportSecurity(req);
    if (!transport.ok) {
      res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'https-required', message: 'HTTPS is required for browser authentication' }));
      return;
    }
    const reqUrl = new URL(req.url || '/auth/login', 'http://localhost');
    const returnTo = sanitizeReturnTo(reqUrl.searchParams.get('next') || '/ui/');
    let authorizationEndpoint;
    let sessionKeyBuf;
    try {
      ({ authorizationEndpoint } = await oidcCfg.getValidatedDiscovery());
      sessionKeyBuf = await oidcCfg.sessionSecretHolder.getKeyBuffer();
    } catch {
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'oidc-provider-error', message: 'Unable to initiate OIDC login' }));
      return;
    }
    const state = randomBytes(32).toString('base64url');
    const nonce = randomBytes(32).toString('base64url');
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
    const secure = transport.secure;
    // Bind transaction cookie to current issuer, clientId, and redirectUri; isolate per-tab cookie name by state hash.
    const txToken = signCookiePayload(
      {
        iss: oidcCfg.issuer,
        cid: oidcCfg.clientId,
        red: oidcCfg.redirectUri,
        state,
        nonce,
        codeVerifier,
        returnTo,
        exp: Math.floor(Date.now() / 1000) + TX_TTL_SEC,
      },
      sessionKeyBuf,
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
    // Append empty `#` fragment so browsers clear any local URL fragment (e.g. `#bearer=...`) before navigating to the IdP.
    res.writeHead(302, {
      Location: `${authUrl.href}#`,
      'Cache-Control': 'no-store',
      'Set-Cookie': formatSetCookie(txCookieName(secure, state), txToken, { maxAge: TX_TTL_SEC, secure, sameSite: 'Lax' }),
    });
    res.end();
  }

  async function handleOidcCallback(req, res) {
    if (!oidcCfg) {
      res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'OIDC login is not enabled' }));
      return;
    }
    const transport = resolveTransportSecurity(req);
    if (!transport.ok) {
      res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'https-required', message: 'HTTPS is required for browser authentication' }));
      return;
    }
    const secure = transport.secure;
    const reqUrl = new URL(req.url || '/auth/callback', 'http://localhost');
    const state = reqUrl.searchParams.get('state') || '';
    const thisTxCookieName = txCookieName(secure, state);
    const clearTx = formatSetCookie(thisTxCookieName, '', { maxAge: 0, secure, sameSite: 'Lax' });
    const cookies = parseCookies(req?.headers?.cookie || '');
    const txRaw = state ? cookies[thisTxCookieName] : undefined;
    let sessionKeyBuf;
    try {
      sessionKeyBuf = await oidcCfg.sessionSecretHolder.getKeyBuffer();
    } catch {
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'oidc-provider-error', message: 'Unable to complete OIDC login' }));
      return;
    }
    const tx = verifyCookiePayload(txRaw, sessionKeyBuf);
    const stateMatchesTx = Boolean(
      tx
      && state
      && safeEqualText(state, tx.state)
      && safeEqualText(tx.iss, oidcCfg.issuer)
      && safeEqualText(tx.cid, oidcCfg.clientId)
      && safeEqualText(tx.red, oidcCfg.redirectUri),
    );
    const oauthErr = reqUrl.searchParams.get('error');
    if (oauthErr) {
      const safeErr = /^[A-Za-z0-9._-]{1,64}$/u.test(oauthErr) ? oauthErr : 'access_denied';
      // Only clear the active transaction cookie when the error callback matches this tab's state.
      res.writeHead(401, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        ...(stateMatchesTx ? { 'Set-Cookie': clearTx } : {}),
      });
      res.end(JSON.stringify({ ok: false, code: 'oidc-denied', message: `OIDC login failed: ${safeErr}` }));
      return;
    }
    const code = reqUrl.searchParams.get('code') || '';
    if (!code || !stateMatchesTx) {
      // Preserve active transaction cookie on mismatched/stale callbacks from other tabs.
      res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'oidc-state-invalid', message: 'Invalid or expired OIDC login state' }));
      return;
    }

    let tokenEndpoint;
    let jwksUri;
    let currentClientSecret;
    let tokRes;
    try {
      ({ tokenEndpoint, jwksUri } = await oidcCfg.getValidatedDiscovery());
      currentClientSecret = await oidcCfg.clientSecretHolder.getString();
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
      if (currentClientSecret) {
        const basicCreds = Buffer.from(
          `${encodeFormBasicPart(oidcCfg.clientId)}:${encodeFormBasicPart(currentClientSecret)}`,
          'utf8',
        ).toString('base64');
        tokHeaders.Authorization = ['Basic', basicCreds].join(' ');
      }
      tokRes = await oidcCfg.doFetch(tokenEndpoint, {
        method: 'POST',
        headers: tokHeaders,
        body: form.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-provider-error', message: 'OIDC identity provider error' }));
      return;
    }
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
    // Verify cryptographic signature, exact issuer, audience (clientId), finite exp/nbf, and requiredGroup via validated JWKS.
    let verdict;
    try {
      const verifier = await oidcCfg.getIdTokenVerifier(jwksUri);
      verdict = await verifier({
        auth: { scheme: 'jwt', token: idToken },
        machineId: 'browser-sso',
        instanceId: 'oidc',
      });
    } catch {
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-provider-error', message: 'OIDC identity provider error' }));
      return;
    }
    const idClaims = verdict?.ok ? decodeJwtClaims(idToken) : null;
    if (!verdict?.ok || !idClaims || !hasValidJwtTimestamps(idClaims)) {
      res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-unauthorized', message: 'Authenticated identity is not authorized for this Gateway' }));
      return;
    }
    // Enforce OIDC Core required claims (`sub`, `iat`), trusted `aud` list, `azp`, `nonce`, and exact `subjectClaim`.
    const audList = Array.isArray(idClaims.aud) ? idClaims.aud : (typeof idClaims.aud === 'string' ? [idClaims.aud] : []);
    const audTrusted = audList.length > 0 && audList.every(a => typeof a === 'string' && oidcCfg.trustedAudiences.has(a));
    const azpOk = (idClaims.azp === undefined && audList.length === 1)
      || (typeof idClaims.azp === 'string' && idClaims.azp === oidcCfg.clientId);
    if (
      typeof idClaims.sub !== 'string' || !idClaims.sub.trim()
      || typeof idClaims.iat !== 'number' || !Number.isFinite(idClaims.iat)
      || !audTrusted
      || !azpOk
    ) {
      res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-claims-invalid', message: 'OIDC ID token failed required claim validation' }));
      return;
    }
    if (typeof idClaims.nonce !== 'string' || !safeEqualText(idClaims.nonce, tx.nonce)) {
      res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-nonce-mismatch', message: 'OIDC ID token nonce mismatch' }));
      return;
    }
    if (oidcCfg.subjectClaim === 'email' && idClaims.email_verified !== true) {
      res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-email-unverified', message: 'OIDC email claim must be verified (email_verified: true)' }));
      return;
    }
    const rawSubjectVal = typeof idClaims[oidcCfg.subjectClaim] === 'string'
      ? idClaims[oidcCfg.subjectClaim]
      : '';
    const admissionClaimVal = oidcCfg.subjectClaim === 'sub' ? rawSubjectVal : rawSubjectVal.trim();
    if (!admissionClaimVal || !admissionClaimVal.trim() || !isPrincipalAllowed(admissionClaimVal, oidcCfg.allowRule)) {
      res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': clearTx });
      res.end(JSON.stringify({ ok: false, code: 'oidc-unauthorized', message: 'Authenticated identity is not authorized for this Gateway' }));
      return;
    }

    // Always key Gateway resource ownership by issuer + immutable OIDC `sub` (never a mutable email/username).
    const scopedPrincipal = `${oidcCfg.issuer}#${idClaims.sub}`;
    const sid = randomBytes(16).toString('base64url');
    const sessionVal = signCookiePayload(
      {
        sid,
        principal: scopedPrincipal,
        claimVal: admissionClaimVal,
        pol: oidcCfg.policyHash,
        exp: Math.floor(Date.now() / 1000) + oidcCfg.sessionTtlSec,
      },
      sessionKeyBuf,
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

  async function handleOidcLogout(req, res) {
    const transport = resolveTransportSecurity(req);
    if (!transport.ok) {
      res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'https-required', message: 'HTTPS is required for browser authentication' }));
      return;
    }
    if (!isSameOriginRequest(req, publicOriginUrl, isTrustedProxy) || req?.headers?.['x-aperture-csrf'] !== '1') {
      res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Invalid logout CSRF/Origin' }));
      return;
    }
    const secure = transport.secure;
    if (oidcCfg) {
      const cookies = parseCookies(req?.headers?.cookie || '');
      const rawSession = cookies[sessionCookieName(secure)];
      if (rawSession) {
        try {
          const keyBuf = await oidcCfg.sessionSecretHolder.getKeyBuffer();
          const session = verifyCookiePayload(rawSession, keyBuf);
          if (session?.sid) revokeSessionId(session.sid, session.exp * 1000);
        } catch {}
      }
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'Set-Cookie': formatSetCookie(sessionCookieName(secure), '', { maxAge: 0, secure, sameSite: 'Lax' }),
    });
    res.end(JSON.stringify({ ok: true }));
  }

  function checkSecretRotation() {
    if (!oidcCfg) return Promise.resolve();
    return oidcCfg.sessionSecretHolder.checkRotation();
  }

  function close() {
    if (oidcCfg) {
      oidcCfg.sessionSecretHolder.close();
      oidcCfg.clientSecretHolder.close();
    }
    revokeListeners.clear();
  }

  return {
    hasEdgeJwt,
    hasOidc,
    authenticateRequest,
    handleOidcLogin,
    handleOidcCallback,
    handleOidcLogout,
    onSessionRevoked,
    checkSecretRotation,
    close,
  };
}
