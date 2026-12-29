import {
  createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes,
  sign as cryptoSign, timingSafeEqual, verify as cryptoVerify,
} from 'node:crypto';

// Pluggable authentication verifiers for Aperture Gateway.
// Public core ships org-neutral verifiers (shared-token, oidc-jwt hook, custom callback);
// enterprise and personal identity integrations (OIDC, Cloudflare Access, Authelia, GitHub)
// plug in via configuration without hardcoding org assumptions.

function safeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

export function createStaticTokenVerifier(tokensMap) {
  // tokensMap: { [tokenString]: { principal, roles?: string[] } }
  const entries = Object.entries(tokensMap || {});
  if (!entries.length) throw new Error('Static token verifier requires at least one token entry');
  return async ({ auth }) => {
    if (!auth || auth.scheme !== 'bearer' || typeof auth.token !== 'string') {
      return { ok: false, code: 'auth-missing', message: 'Expected bearer token' };
    }
    for (const [expected, identity] of entries) {
      if (safeEqualString(auth.token, expected)) {
        return {
          ok: true,
          principal: identity.principal,
          roles: Array.isArray(identity.roles) ? [...identity.roles] : ['gateway-client'],
          ...(Array.isArray(identity.allowedMachines) ? { allowedMachines: [...identity.allowedMachines] } : {}),
        };
      }
    }
    return { ok: false, code: 'auth-invalid', message: 'Invalid gateway token' };
  };
}

function parseJwt(token) {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some(p => !p)) {
    return { ok: false, code: 'jwt-malformed', message: 'Malformed JWT' };
  }
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (!header || typeof header !== 'object' || Array.isArray(header) || !claims || typeof claims !== 'object' || Array.isArray(claims)) {
      return { ok: false, code: 'jwt-malformed', message: 'Malformed JWT JSON structure' };
    }
    const sig = Buffer.from(parts[2], 'base64url');
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
    return { ok: true, header, claims, sig, signingInput };
  } catch (err) {
    return { ok: false, code: 'jwt-invalid', message: err.message };
  }
}

function verifyParsedJwt({
  header,
  claims,
  sig,
  signingInput,
  keyObj,
  expectedKeyAlg = null,
  issuer,
  audience,
  requiredRole = null,
  rolesClaim = 'roles',
  subjectClaim = 'sub',
  clockSkewSec = 30,
}) {
  if (expectedKeyAlg && expectedKeyAlg !== header.alg) {
    return { ok: false, code: 'jwt-key-mismatch', message: `JWK alg "${expectedKeyAlg}" does not match JWT alg "${header.alg}"` };
  }
  let alg = null;
  if (header.alg === 'RS256') {
    if (keyObj.asymmetricKeyType !== 'rsa') {
      return { ok: false, code: 'jwt-key-mismatch', message: 'RS256 requires an RSA public key' };
    }
    alg = 'sha256';
  } else if (header.alg === 'EdDSA') {
    if (!['ed25519', 'ed448'].includes(keyObj.asymmetricKeyType)) {
      return { ok: false, code: 'jwt-key-mismatch', message: 'EdDSA requires an Ed25519/Ed448 public key' };
    }
    alg = null;
  } else {
    return { ok: false, code: 'jwt-alg-unsupported', message: `Unsupported JWT alg: ${header.alg}` };
  }

  const validSig = cryptoVerify(alg, signingInput, keyObj, sig);
  if (!validSig) return { ok: false, code: 'jwt-signature-invalid', message: 'JWT signature invalid' };

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || nowSec > claims.exp + clockSkewSec) {
    return { ok: false, code: 'jwt-expired', message: 'JWT expired' };
  }
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf) || nowSec + clockSkewSec < claims.nbf) {
      return { ok: false, code: 'jwt-not-yet-valid', message: 'JWT not yet valid' };
    }
  }
  if (issuer && claims.iss !== issuer) {
    return { ok: false, code: 'jwt-issuer-mismatch', message: 'JWT issuer mismatch' };
  }
  if (audience) {
    const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audList.includes(audience)) {
      return { ok: false, code: 'jwt-audience-mismatch', message: 'JWT audience mismatch' };
    }
  }
  const roles = Array.isArray(claims[rolesClaim]) ? claims[rolesClaim] : [];
  if (requiredRole && !roles.includes(requiredRole)) {
    return { ok: false, code: 'jwt-role-missing', message: `Missing required role: ${requiredRole}` };
  }
  const principal = claims[subjectClaim] || claims.preferred_username || claims.email;
  if (typeof principal !== 'string' || !principal) {
    return { ok: false, code: 'jwt-subject-missing', message: 'JWT subject missing' };
  }
  return { ok: true, principal, roles };
}

// Generic RS256/EdDSA JWT verifier factory for OIDC providers (Authelia, Cloudflare Access,
// GitHub OIDC, enterprise OIDC). Accepts caller-supplied public key PEM + issuer/audience/role claim rules.
export function createJwtVerifier({
  publicKeyPem,
  issuer,
  audience,
  requiredRole = null,
  rolesClaim = 'roles',
  subjectClaim = 'sub',
  clockSkewSec = 30,
}) {
  const keyObj = createPublicKey(publicKeyPem);
  return async ({ auth }) => {
    if (!auth || auth.scheme !== 'jwt' || typeof auth.token !== 'string') {
      return { ok: false, code: 'auth-missing', message: 'Expected JWT auth' };
    }
    const parsed = parseJwt(auth.token);
    if (!parsed.ok) return parsed;
    try {
      return verifyParsedJwt({
        ...parsed,
        keyObj,
        issuer,
        audience,
        requiredRole,
        rolesClaim,
        subjectClaim,
        clockSkewSec,
      });
    } catch (err) {
      return { ok: false, code: 'jwt-invalid', message: err.message };
    }
  };
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const MAX_JWKS_BYTES = 1024 * 1024;

function assertAllowedAuthUrl(rawUrl, label, { allowInsecureHttp = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error(`${label} requires a valid https:// URL`);
  }
  let parsed;
  try { parsed = new URL(rawUrl.trim()); }
  catch { throw new Error(`${label} is not a valid URL: "${rawUrl}"`); }
  if (parsed.protocol === 'https:') return parsed.href;
  if (parsed.protocol === 'http:' && allowInsecureHttp && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return parsed.href;
  }
  throw new Error(`${label} must use https:// (got "${rawUrl}")`);
}

function keyMatchesJwtAlg(keyObj, jwtAlg) {
  if (jwtAlg === 'RS256') return keyObj.asymmetricKeyType === 'rsa';
  if (jwtAlg === 'EdDSA') return keyObj.asymmetricKeyType === 'ed25519' || keyObj.asymmetricKeyType === 'ed448';
  return false;
}

function parseJwksDocument(doc) {
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.keys)) {
    throw new Error('JWKS response must contain a "keys" array');
  }
  const entries = [];
  for (const jwk of doc.keys) {
    if (!jwk || typeof jwk !== 'object') continue;
    if (jwk.use && jwk.use !== 'sig') continue;
    if (jwk.kty !== 'RSA' && jwk.kty !== 'OKP') continue;
    try {
      const keyObj = createPublicKey({ key: jwk, format: 'jwk' });
      if (!['rsa', 'ed25519', 'ed448'].includes(keyObj.asymmetricKeyType)) continue;
      entries.push({
        kid: typeof jwk.kid === 'string' && jwk.kid ? jwk.kid : null,
        alg: typeof jwk.alg === 'string' && jwk.alg ? jwk.alg : null,
        keyObj,
      });
    } catch {
      /* Ignore unsupported or malformed individual JWK entries. */
    }
  }
  if (!entries.length) {
    throw new Error('JWKS endpoint returned no usable RS256/EdDSA signing keys');
  }
  return entries;
}

// Live Authelia / OIDC JWT verifier with HTTPS JWKS fetching, TTL caching, OIDC discovery fallback,
// and automatic `kid`-miss key-rotation refresh (zero external dependencies).
// When a static `publicKeyPem` is supplied, delegates immediately to `createJwtVerifier`.
export function createAutheliaVerifier({
  issuer,
  audience,
  jwksUri = null,
  publicKeyPem = null,
  requiredGroup = null,
  groupsClaim = 'groups',
  subjectClaim = 'preferred_username',
  clockSkewSec = 30,
  jwksCacheTtlMs = 300_000,
  jwksStaleGraceMs = 86_400_000,
  jwksRefreshCooldownMs = 10_000,
  fetchTimeoutMs = 10_000,
  fetchImpl = null,
  allowInsecureHttp = false,
} = {}) {
  const expectedIssuer = typeof issuer === 'string' ? issuer.trim() : '';
  assertAllowedAuthUrl(expectedIssuer, 'Authelia verifier issuer', { allowInsecureHttp });
  const expectedAudience = typeof audience === 'string' ? audience.trim() : '';
  if (!expectedAudience) {
    throw new Error('Authelia verifier requires a non-empty audience');
  }
  const issuerBaseUrl = expectedIssuer.replace(/\/+$/u, '');
  const normalizedJwksUri = jwksUri
    ? assertAllowedAuthUrl(jwksUri, 'Authelia verifier jwksUri', { allowInsecureHttp })
    : null;
  if (!Number.isFinite(jwksCacheTtlMs) || jwksCacheTtlMs <= 0) {
    throw new Error('jwksCacheTtlMs must be a positive finite number');
  }
  if (!Number.isFinite(jwksStaleGraceMs) || jwksStaleGraceMs < 0) {
    throw new Error('jwksStaleGraceMs must be a non-negative finite number');
  }
  if (!Number.isFinite(jwksRefreshCooldownMs) || jwksRefreshCooldownMs < 0) {
    throw new Error('jwksRefreshCooldownMs must be a non-negative finite number');
  }
  if (!Number.isFinite(fetchTimeoutMs) || fetchTimeoutMs <= 0) {
    throw new Error('fetchTimeoutMs must be a positive finite number');
  }

  if (publicKeyPem) {
    return createJwtVerifier({
      publicKeyPem,
      issuer: expectedIssuer,
      audience: expectedAudience,
      requiredRole: requiredGroup,
      rolesClaim: groupsClaim,
      subjectClaim,
      clockSkewSec,
    });
  }

  const doFetch = fetchImpl || globalThis.fetch;
  if (typeof doFetch !== 'function') {
    throw new Error('Authelia live JWKS verifier requires Node 22+ fetch or a custom fetchImpl');
  }

  let discoveredJwksUri = normalizedJwksUri;
  let cachedKeys = null;
  let cachedAtMs = 0;
  let cacheExpiresAt = 0;
  let lastForcedRefreshMs = 0;
  let inFlight = null;

  async function readBoundedText(res) {
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = value instanceof Uint8Array ? value : Buffer.from(value);
          total += chunk.byteLength;
          if (total > MAX_JWKS_BYTES) {
            try { await reader.cancel(); } catch {}
            const sizeErr = new Error(`JWKS response exceeded maximum size (${MAX_JWKS_BYTES} bytes)`);
            sizeErr.nonTransient = true;
            throw sizeErr;
          }
          chunks.push(chunk);
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      return Buffer.concat(chunks, total).toString('utf8');
    }
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_JWKS_BYTES) {
      const sizeErr = new Error(`JWKS response exceeded maximum size (${MAX_JWKS_BYTES} bytes)`);
      sizeErr.nonTransient = true;
      throw sizeErr;
    }
    return text;
  }

  async function fetchJson(url) {
    const signal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(fetchTimeoutMs)
      : undefined;
    const res = await doFetch(url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'error',
      ...(signal ? { signal } : {}),
    });
    if (!res || !res.ok) {
      const status = res?.status ?? 'unknown';
      try { await res?.body?.cancel?.(); } catch {}
      const err = new Error(`HTTP ${status} fetching ${url}`);
      err.httpStatus = status;
      throw err;
    }
    const text = await readBoundedText(res);
    return JSON.parse(text);
  }

  async function resolveJwksUrl() {
    if (discoveredJwksUri) return { url: discoveredJwksUri, cacheable: true };
    const discoveryUrl = `${issuerBaseUrl}/.well-known/openid-configuration`;
    try {
      const meta = await fetchJson(discoveryUrl);
      if (meta && typeof meta === 'object') {
        if (meta.issuer !== expectedIssuer) {
          const mismatchErr = new Error('OIDC discovery issuer does not match configured issuer');
          mismatchErr.nonTransient = true;
          throw mismatchErr;
        }
        if (typeof meta.jwks_uri === 'string' && meta.jwks_uri.trim()) {
          const verified = assertAllowedAuthUrl(meta.jwks_uri, 'Discovered jwks_uri', { allowInsecureHttp });
          return { url: verified, cacheable: true };
        }
      }
      return { url: `${issuerBaseUrl}/jwks.json`, cacheable: false };
    } catch (err) {
      // Only fall back to `/jwks.json` when OIDC discovery is explicitly absent (404/405).
      // Transient 5xx / timeout / network errors fail closed so discovery recovers on next attempt.
      if (err && (err.httpStatus === 404 || err.httpStatus === 405)) {
        return { url: `${issuerBaseUrl}/jwks.json`, cacheable: false };
      }
      throw err;
    }
  }

  async function loadJwks({ forceRefresh = false } = {}) {
    const now = Date.now();
    if (!forceRefresh && cachedKeys && now < cacheExpiresAt) {
      return cachedKeys;
    }
    if (inFlight) return inFlight;
    if (forceRefresh) lastForcedRefreshMs = now;
    inFlight = (async () => {
      let url;
      let cacheable;
      let doc;
      try {
        ({ url, cacheable } = await resolveJwksUrl());
        doc = await fetchJson(url);
      } catch (err) {
        // Resilient stale-key fallback ONLY on transient transport/server fetch errors
        // (network errors, timeouts, 429, or 5xx — NEVER permanent HTTP 4xx or malformed HTTP 200 JSON).
        const isPermanentHttp = Number.isInteger(err?.httpStatus) && err.httpStatus >= 400 && err.httpStatus < 500 && err.httpStatus !== 429;
        const isParseError = err instanceof SyntaxError;
        if (err?.nonTransient || isPermanentHttp || isParseError) {
          cachedKeys = null;
          cachedAtMs = 0;
          cacheExpiresAt = 0;
          throw err;
        }
        const nowMs = Date.now();
        if (!forceRefresh && cachedKeys && jwksStaleGraceMs > 0 && (nowMs - cachedAtMs) <= jwksStaleGraceMs) {
          // Throttle retries during an IdP outage using jwksRefreshCooldownMs (default 10s)
          // without extending the original `cachedAtMs + jwksStaleGraceMs` cutoff.
          if (jwksRefreshCooldownMs > 0) {
            cacheExpiresAt = Math.min(cachedAtMs + jwksStaleGraceMs, nowMs + jwksRefreshCooldownMs);
          }
          return cachedKeys;
        }
        throw err;
      }
      // A successfully fetched HTTP 200 response that removes or invalidates signing keys
      // (e.g. `{"keys":[]}`) MUST fail closed and evict cached keys immediately.
      let entries;
      try {
        entries = parseJwksDocument(doc);
      } catch (err) {
        cachedKeys = null;
        cachedAtMs = 0;
        cacheExpiresAt = 0;
        throw err;
      }
      if (cacheable) discoveredJwksUri = url;
      cachedKeys = entries;
      cachedAtMs = Date.now();
      cacheExpiresAt = cachedAtMs + jwksCacheTtlMs;
      return entries;
    })();
    try {
      return await inFlight;
    } finally {
      inFlight = null;
    }
  }

  function pickKey(entries, kid, jwtAlg) {
    if (typeof kid === 'string' && kid) {
      const exact = entries.find(e => e.kid === kid);
      return exact ? { status: 'found', entry: exact } : { status: 'not-found' };
    }
    const compatible = entries.filter(e => keyMatchesJwtAlg(e.keyObj, jwtAlg) && (!e.alg || e.alg === jwtAlg));
    if (compatible.length === 1) return { status: 'found', entry: compatible[0] };
    if (compatible.length > 1) return { status: 'ambiguous' };
    return { status: 'not-found' };
  }

  return async ({ auth }) => {
    if (!auth || auth.scheme !== 'jwt' || typeof auth.token !== 'string') {
      return { ok: false, code: 'auth-missing', message: 'Expected JWT auth' };
    }
    const parsed = parseJwt(auth.token);
    if (!parsed.ok) return parsed;
    if (parsed.header.alg !== 'RS256' && parsed.header.alg !== 'EdDSA') {
      return { ok: false, code: 'jwt-alg-unsupported', message: `Unsupported JWT alg: ${parsed.header.alg}` };
    }

    let entries;
    try {
      entries = await loadJwks({ forceRefresh: false });
    } catch (err) {
      return { ok: false, code: 'jwks-fetch-failed', message: err.message };
    }

    let picked = pickKey(entries, parsed.header.kid, parsed.header.alg);
    if (picked.status === 'not-found' && typeof parsed.header.kid === 'string' && parsed.header.kid) {
      if (inFlight) {
        // Join an already-running refresh cleanly before consulting the cooldown window.
        try {
          entries = await inFlight;
          picked = pickKey(entries, parsed.header.kid, parsed.header.alg);
        } catch (err) {
          return { ok: false, code: 'jwks-fetch-failed', message: err.message };
        }
      }
      if (picked.status === 'not-found' && Date.now() - lastForcedRefreshMs >= jwksRefreshCooldownMs) {
        try {
          entries = await loadJwks({ forceRefresh: true });
          picked = pickKey(entries, parsed.header.kid, parsed.header.alg);
        } catch (err) {
          return { ok: false, code: 'jwks-fetch-failed', message: err.message };
        }
      }
    }

    if (picked.status === 'ambiguous') {
      return { ok: false, code: 'jwt-kid-missing', message: 'JWT missing kid header with multiple matching JWKS keys' };
    }
    if (picked.status !== 'found') {
      return { ok: false, code: 'jwt-unknown-kid', message: `Unknown JWKS signing key: ${parsed.header.kid || '(none)'}` };
    }

    try {
      return verifyParsedJwt({
        ...parsed,
        keyObj: picked.entry.keyObj,
        expectedKeyAlg: picked.entry.alg,
        issuer: expectedIssuer,
        audience: expectedAudience,
        requiredRole: requiredGroup,
        rolesClaim: groupsClaim,
        subjectClaim,
        clockSkewSec,
      });
    } catch (err) {
      return { ok: false, code: 'jwt-invalid', message: err.message };
    }
  };
}

// Composite verifier trying an ordered list of verifiers (e.g. local Ed25519/RS256 JWT +
// Authelia OIDC/JWKS) so a Gateway Hub remains resilient across identity-provider outages.
// Fails closed if every verifier rejects the credentials.
export function createMultiVerifier(verifiers) {
  if (!Array.isArray(verifiers) || verifiers.length === 0 || verifiers.some(v => typeof v !== 'function')) {
    throw new Error('createMultiVerifier requires a non-empty array of verifier functions');
  }
  return async ctx => {
    let lastFailure = { ok: false, code: 'auth-invalid', message: 'Authentication failed' };
    for (let i = 0; i < verifiers.length; i++) {
      let res;
      try {
        res = await verifiers[i](ctx);
      } catch (err) {
        lastFailure = { ok: false, code: 'auth-error', message: err?.message || String(err) };
        continue;
      }
      if (res && res.ok) {
        return { ...res, verifierIndex: i };
      }
      if (res && typeof res === 'object') {
        lastFailure = res;
      }
    }
    return lastFailure;
  };
}

// --- Dual-tier Admin SSH Ed25519 Elevation Assertions ---
// Private signing keys live under local OS Administrator ACLs on the operator's workstation;
// Gateway never possesses admin private keys. Target hosts independently verify each grant.

export function canonicalJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) {
    return `[${obj.map(v => (v === undefined ? 'null' : canonicalJson(v))).join(',')}]`;
  }
  const keys = Object.keys(obj).filter(k => obj[k] !== undefined).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export function generateAdminKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

export function signAdminGrant({
  privateKeyPem,
  keyId = 'default',
  principal,
  targetMachine,
  scope = 'single',
  ttlSec = 300,
  nowMs = Date.now(),
}) {
  if (!['single', 'session'].includes(scope)) throw new Error(`Invalid admin grant scope: ${scope}`);
  if (!Number.isSafeInteger(ttlSec) || ttlSec < 10 || ttlSec > 3600) {
    throw new Error('Admin grant ttlSec must be between 10 and 3600 seconds');
  }
  const payload = {
    version: 1,
    kind: 'admin-ssh-grant',
    principal,
    targetMachine,
    scope,
    issuedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlSec * 1000).toISOString(),
    nonce: randomBytes(16).toString('hex'),
  };
  const keyObj = createPrivateKey(privateKeyPem);
  const signature = cryptoSign(null, Buffer.from(canonicalJson(payload), 'utf8'), keyObj);
  return { payload, signatureB64: signature.toString('base64'), keyId };
}

export function createAdminGrantVerifier({
  trustedPublicKeys,
  localMachineId,
  maxSessionTtlSec = 3600,
  allowWildcardTarget = false,
  maxReplayEntries = 10_000,
}) {
  // trustedPublicKeys: { [keyId]: publicKeyPem }
  const keyObjs = new Map();
  for (const [id, pem] of Object.entries(trustedPublicKeys || {})) {
    keyObjs.set(id, createPublicKey(pem));
  }
  const consumedNonces = new Map(); // nonce -> expiresAtMs
  let lastSweepMs = 0;

  function sweepExpired(nowMs, force = false) {
    if (!force && nowMs - lastSweepMs < 10_000 && consumedNonces.size < maxReplayEntries) return;
    lastSweepMs = nowMs;
    for (const [nonce, exp] of consumedNonces.entries()) {
      if (exp <= nowMs) consumedNonces.delete(nonce);
    }
  }

  return function verifyAdminGrant(grant, { expectedPrincipal = null, nowMs = Date.now() } = {}) {
    if (!grant || typeof grant !== 'object' || !grant.payload || typeof grant.signatureB64 !== 'string') {
      return { ok: false, code: 'grant-missing', message: 'Admin elevation grant required' };
    }
    const { payload, signatureB64, keyId = 'default' } = grant;
    const keyObj = keyObjs.get(keyId);
    if (!keyObj) return { ok: false, code: 'grant-unknown-key', message: `Untrusted admin keyId: ${keyId}` };
    if (payload.version !== 1 || payload.kind !== 'admin-ssh-grant') {
      return { ok: false, code: 'grant-invalid-kind', message: 'Invalid admin grant format' };
    }
    if (expectedPrincipal && payload.principal !== expectedPrincipal) {
      return { ok: false, code: 'grant-principal-mismatch', message: 'Grant principal does not match authenticated caller' };
    }
    const targetMatches = payload.targetMachine === localMachineId || (allowWildcardTarget && payload.targetMachine === '*');
    if (!targetMatches) {
      return { ok: false, code: 'grant-target-mismatch', message: `Grant target "${payload.targetMachine}" does not match "${localMachineId}"` };
    }
    const issuedMs = Date.parse(payload.issuedAt);
    const expiresMs = Date.parse(payload.expiresAt);
    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs || expiresMs <= nowMs) {
      return { ok: false, code: 'grant-expired', message: 'Admin elevation grant expired or invalid window' };
    }
    if (issuedMs > nowMs + 30_000) {
      return { ok: false, code: 'grant-future', message: 'Admin grant issuedAt is in the future' };
    }
    if ((expiresMs - issuedMs) / 1000 > maxSessionTtlSec) {
      return { ok: false, code: 'grant-ttl-exceeded', message: 'Admin grant exceeds maximum allowed duration' };
    }
    if (typeof payload.nonce !== 'string' || payload.nonce.length < 16) {
      return { ok: false, code: 'grant-bad-nonce', message: 'Invalid grant nonce' };
    }
    const sig = Buffer.from(signatureB64, 'base64');
    const valid = cryptoVerify(null, Buffer.from(canonicalJson(payload), 'utf8'), keyObj, sig);
    if (!valid) return { ok: false, code: 'grant-bad-signature', message: 'Admin grant signature invalid' };

    if (payload.scope === 'single') {
      sweepExpired(nowMs, consumedNonces.size >= maxReplayEntries);
      if (consumedNonces.has(payload.nonce)) {
        return { ok: false, code: 'grant-replayed', message: 'Single-use admin grant already consumed' };
      }
      if (consumedNonces.size >= maxReplayEntries) {
        return { ok: false, code: 'grant-replay-capacity', message: 'Admin replay cache saturated; retry shortly' };
      }
      consumedNonces.set(payload.nonce, expiresMs);
    } else if (payload.scope !== 'session') {
      return { ok: false, code: 'grant-bad-scope', message: `Unknown scope: ${payload.scope}` };
    }
    return { ok: true, principal: payload.principal, scope: payload.scope, expiresAt: payload.expiresAt };
  };
}
