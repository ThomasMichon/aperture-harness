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
        };
      }
    }
    return { ok: false, code: 'auth-invalid', message: 'Invalid gateway token' };
  };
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
    const parts = auth.token.split('.');
    if (parts.length !== 3) return { ok: false, code: 'jwt-malformed', message: 'Malformed JWT' };
    try {
      const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      const sig = Buffer.from(parts[2], 'base64url');
      const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');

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
      if (typeof claims.exp !== 'number' || nowSec > claims.exp + clockSkewSec) {
        return { ok: false, code: 'jwt-expired', message: 'JWT expired' };
      }
      if (typeof claims.nbf === 'number' && nowSec + clockSkewSec < claims.nbf) {
        return { ok: false, code: 'jwt-not-yet-valid', message: 'JWT not yet valid' };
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
    } catch (err) {
      return { ok: false, code: 'jwt-invalid', message: err.message };
    }
  };
}

// Pluggable Authelia verifier hook.
// When a static OIDC signing key (`publicKeyPem`) is supplied, delegates immediately to `createJwtVerifier`
// with Authelia defaults (`rolesClaim: 'groups'`). Live JWKS discovery / forward-auth introspection
// remains an explicit stub so fleet configs can declare `scheme: "authelia"` cleanly today.
export function createAutheliaVerifier({
  issuer,
  audience,
  jwksUri = null,
  publicKeyPem = null,
  requiredGroup = null,
  groupsClaim = 'groups',
  subjectClaim = 'preferred_username',
} = {}) {
  if (typeof issuer !== 'string' || !issuer.startsWith('https://')) {
    throw new Error('Authelia verifier requires an https:// issuer URL');
  }
  if (publicKeyPem) {
    return createJwtVerifier({
      publicKeyPem,
      issuer,
      audience,
      requiredRole: requiredGroup,
      rolesClaim: groupsClaim,
      subjectClaim,
    });
  }
  return async () => ({
    ok: false,
    code: 'authelia-jwks-stub',
    message: `Authelia live JWKS verifier is a stub (issuer=${issuer}, jwksUri=${jwksUri || 'unset'}); supply publicKeyPem or complete JWKS wiring.`,
  });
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
