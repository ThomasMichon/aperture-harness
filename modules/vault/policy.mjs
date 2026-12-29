import { createHash } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  SUPPORTED_STATE_SCHEMA_VERSION, mergeVersionedState, readVersionedState, writeVersionedStateAtomic,
} from '../state-contract.mjs';

export const VAULT_SCHEMA_VERSION = SUPPORTED_STATE_SCHEMA_VERSION;
export const DEFAULT_MAX_TTL_SEC = 3600;
// Legacy schemaVersion 1 ceiling enforced by N-1 releases during loadVaultConfig().
// Bindings opting into >3600s persist maxTtlSec=3600 alongside extendedMaxTtlSec so rollback stays valid.
export const LEGACY_MAX_TTL_SEC = 3600;
// Allows explicit opt-in up to 2h for standard OIDC/Entra 60-90m access tokens while keeping credentials strictly short-lived.
export const HARD_MAX_TTL_SEC = 7200;
export const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;

const PRIVATE_KEY_RE = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/u;
const INLINE_SECRET_PARAM_RE = /(?:^|[_-])(secret|password|passphrase|privatekey|refresh_?token|client_?secret|api_?key|raw_?token|access_?token|token|authorization)$/iu;

const ALLOWED_HEADER_NAME_RE = /^[A-Za-z0-9-]{1,64}$/u;
const ALLOWED_SCHEME_RE = /^(?:Bearer|Basic|Token|raw|[A-Za-z][A-Za-z0-9._-]{0,31})$/u;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

export function defaultVaultConfigPath({ homeDir = homedir() } = {}) {
  return join(homeDir, '.aperture', 'vault.json');
}

export function defaultVaultRuntimeDir({ localAppData = process.env.LOCALAPPDATA, homeDir = homedir(), platform = process.platform } = {}) {
  if (platform === 'win32') {
    return join(localAppData || join(homeDir, 'AppData', 'Local'), 'aperture-harness', 'runtime');
  }
  return join(homeDir, '.local', 'share', 'aperture-harness', 'runtime');
}

export function defaultVaultPipe(scopeKey = 'default', runtimeDir = null, generation = null) {
  const resolvedRuntime = runtimeDir || defaultVaultRuntimeDir();
  const genSuffix = Number.isSafeInteger(generation) && generation > 0 ? `-g${generation}` : '';
  if (process.platform === 'win32') {
    const userKey = String(process.env.USERNAME || process.env.USER || homedir()).toLowerCase();
    const hash = createHash('sha256')
      .update(JSON.stringify([userKey, resolvedRuntime.toLowerCase(), String(scopeKey)]))
      .digest('hex')
      .slice(0, 16);
    return `\\\\.\\pipe\\aperture-vault-${hash}${genSuffix}`;
  }
  const hash = createHash('sha256').update(String(scopeKey)).digest('hex').slice(0, 16);
  const baseDir = runtimeDir || defaultVaultRuntimeDir() || process.env.XDG_RUNTIME_DIR || join(tmpdir(), `aperture-vault-${process.getuid?.() ?? 'u'}`);
  return join(baseDir, `aperture-vault-${hash}${genSuffix}.sock`);
}

export function assertValidVaultId(value, label = 'id') {
  const s = typeof value === 'string' ? value.trim() : '';
  if (!SAFE_ID_RE.test(s)) {
    throw new Error(`Invalid ${label} "${String(value)}": must match ${SAFE_ID_RE}`);
  }
  return s;
}

export function vaultRefusal(code, message, { provider = null, bindingId = null, hint = null, retryable = false } = {}) {
  return {
    ok: false,
    code: String(code || 'provider_unavailable'),
    error: String(message || 'Credential request refused'),
    ...(provider ? { provider } : {}),
    ...(bindingId ? { bindingId } : {}),
    ...(hint ? { hint } : {}),
    retryable: Boolean(retryable),
  };
}

export function assertNoInlineSecrets(value, label = 'vault config', path = '') {
  if (value === null || value === undefined) return;
  if (typeof value === 'string') {
    if (PRIVATE_KEY_RE.test(value)) {
      throw new Error(`Refusing inline private key material in ${label}${path ? ` (${path})` : ''}`);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoInlineSecrets(value[i], label, `${path}[${i}]`);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      const nextPath = path ? `${path}.${k}` : k;
      if (INLINE_SECRET_PARAM_RE.test(k) && typeof v === 'string' && v.trim()) {
        throw new Error(`Refusing inline secret field "${nextPath}" in ${label}; reference a provider entry or protected file instead`);
      }
      assertNoInlineSecrets(v, label, nextPath);
    }
  }
}

export function normalizeHostPattern(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) throw new Error('Host pattern must be non-empty');
  if (s === '*' || s === '*.*') {
    throw new Error(`Refusing overly broad wildcard host pattern "${raw}"`);
  }
  if (s.startsWith('*.')) {
    const suffix = s.slice(2);
    if (!suffix || !suffix.includes('.') || /[^a-z0-9.-]/u.test(suffix)) {
      throw new Error(`Invalid wildcard host pattern "${raw}"`);
    }
    return s;
  }
  if (/[^a-z0-9.:\[\]-]/u.test(s)) {
    throw new Error(`Invalid host pattern "${raw}"`);
  }
  return s;
}

export function hostMatchesPattern(hostname, pattern) {
  const host = String(hostname || '').trim().toLowerCase();
  const pat = String(pattern || '').trim().toLowerCase();
  if (!host || !pat) return false;
  if (pat.startsWith('*.')) {
    const suffix = pat.slice(1); // includes leading '.'
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === pat;
}

export function validateVaultBinding(raw, { label = 'vault binding' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected JSON object`);
  }
  const id = assertValidVaultId(raw.id, 'binding id');
  const provider = assertValidVaultId(raw.provider, 'provider');

  const allowedHosts = Array.isArray(raw.allowedHosts)
    ? [...new Set(raw.allowedHosts.map(normalizeHostPattern))]
    : [];
  const allowedAudiences = Array.isArray(raw.allowedAudiences)
    ? [...new Set(raw.allowedAudiences.map(a => String(a || '').trim()).filter(Boolean))]
    : [];
  if (allowedHosts.length === 0 && allowedAudiences.length === 0) {
    throw new Error(`Vault binding "${id}" must declare at least one allowedHosts or allowedAudiences entry`);
  }

  const allowedPathPrefixes = Array.isArray(raw.allowedPathPrefixes)
    ? [...new Set(raw.allowedPathPrefixes.map(p => {
        const s = String(p || '').trim();
        if (!s.startsWith('/')) throw new Error(`Binding "${id}" allowedPathPrefixes entry must start with "/": "${p}"`);
        return s;
      }))]
    : [];

  const allowedScopes = Array.isArray(raw.allowedScopes)
    ? [...new Set(raw.allowedScopes.map(s => String(s || '').trim()).filter(Boolean))]
    : [];

  const headerName = raw.headerName === undefined ? 'Authorization' : String(raw.headerName).trim();
  if (!ALLOWED_HEADER_NAME_RE.test(headerName)) {
    throw new Error(`Binding "${id}" has invalid headerName "${headerName}"`);
  }
  const scheme = raw.scheme === undefined ? 'Bearer' : String(raw.scheme).trim();
  if (!ALLOWED_SCHEME_RE.test(scheme)) {
    throw new Error(`Binding "${id}" has invalid scheme "${scheme}"`);
  }
  const rawMaxTtlSec = raw.maxTtlSec === undefined ? DEFAULT_MAX_TTL_SEC : Number(raw.maxTtlSec);
  if (!Number.isSafeInteger(rawMaxTtlSec) || rawMaxTtlSec < 1 || rawMaxTtlSec > HARD_MAX_TTL_SEC) {
    throw new Error(`Binding "${id}" maxTtlSec must be between 1 and ${HARD_MAX_TTL_SEC} (got ${raw.maxTtlSec})`);
  }
  let extendedMaxTtlSec = null;
  if (raw.extendedMaxTtlSec !== undefined && raw.extendedMaxTtlSec !== null) {
    extendedMaxTtlSec = Number(raw.extendedMaxTtlSec);
    if (!Number.isSafeInteger(extendedMaxTtlSec) || extendedMaxTtlSec < 1 || extendedMaxTtlSec > HARD_MAX_TTL_SEC) {
      throw new Error(`Binding "${id}" extendedMaxTtlSec must be between 1 and ${HARD_MAX_TTL_SEC} (got ${raw.extendedMaxTtlSec})`);
    }
  }
  // Honor rollback-safe extendedMaxTtlSec when maxTtlSec is at the legacy 3600s ceiling (or omitted),
  // while respecting any explicit tightening below 3600s (e.g. edited under an N-1 release).
  const maxTtlSec = rawMaxTtlSec > LEGACY_MAX_TTL_SEC
    ? rawMaxTtlSec
    : (extendedMaxTtlSec !== null && extendedMaxTtlSec > LEGACY_MAX_TTL_SEC && (raw.maxTtlSec === undefined || rawMaxTtlSec === LEGACY_MAX_TTL_SEC)
      ? extendedMaxTtlSec
      : rawMaxTtlSec);
  const account = raw.account === undefined || raw.account === null
    ? null
    : String(raw.account).trim() || null;
  if (raw.allowInsecureLoopback !== undefined && raw.allowInsecureLoopback !== null && typeof raw.allowInsecureLoopback !== 'boolean') {
    throw new Error(`Binding "${id}" allowInsecureLoopback must be a boolean`);
  }
  const allowInsecureLoopback = raw.allowInsecureLoopback === true;
  if (raw.allowReusable !== undefined && raw.allowReusable !== null && typeof raw.allowReusable !== 'boolean') {
    throw new Error(`Binding "${id}" allowReusable must be a boolean`);
  }
  const allowReusable = raw.allowReusable === true;
  const params = raw.params && typeof raw.params === 'object' && !Array.isArray(raw.params)
    ? { ...raw.params }
    : {};

  // Validate the entire binding object (not just params) so top-level secret fields can never persist!
  assertNoInlineSecrets(raw, `binding "${id}"`);

  const normalized = {
    ...raw,
    id,
    provider,
    allowedHosts,
    allowedPathPrefixes,
    allowedAudiences,
    allowedScopes,
    headerName,
    scheme,
    maxTtlSec,
    account,
    allowInsecureLoopback,
    allowReusable,
    params,
  };
  // Keep extendedMaxTtlSec strictly storage-only so read/modify/write callers can lower maxTtlSec to <=3600 cleanly.
  delete normalized.extendedMaxTtlSec;
  return normalized;
}

function serializeBindingForStorage(validatedBinding) {
  const out = { ...validatedBinding };
  if (validatedBinding.maxTtlSec > LEGACY_MAX_TTL_SEC) {
    out.maxTtlSec = LEGACY_MAX_TTL_SEC;
    out.extendedMaxTtlSec = validatedBinding.maxTtlSec;
  } else {
    delete out.extendedMaxTtlSec;
  }
  return out;
}

function normalizeBindingsMap(rawBindings, { label = 'vault config', validate = false } = {}) {
  const out = {};
  if (Array.isArray(rawBindings)) {
    for (const entry of rawBindings) {
      if (!entry || typeof entry !== 'object') continue;
      const item = validate ? validateVaultBinding(entry, { label: `${label} binding` }) : entry;
      const key = item.id;
      if (typeof key === 'string' && key.trim()) out[key.trim()] = item;
    }
  } else if (rawBindings && typeof rawBindings === 'object') {
    for (const [key, entry] of Object.entries(rawBindings)) {
      if (!entry || typeof entry !== 'object') continue;
      const merged = { id: entry.id || key, ...entry };
      const item = validate ? validateVaultBinding(merged, { label: `${label} binding "${key}"` }) : merged;
      out[item.id || key] = item;
    }
  }
  return out;
}

export function loadVaultConfig(configPath = defaultVaultConfigPath()) {
  if (!configPath || !existsSync(configPath)) {
    return {
      schemaVersion: VAULT_SCHEMA_VERSION,
      bindings: {},
      providers: {},
      _missing: true,
    };
  }
  const raw = readVersionedState(configPath, { supportedVersion: VAULT_SCHEMA_VERSION, label: configPath });
  assertNoInlineSecrets(raw, configPath);

  const bindingsOut = normalizeBindingsMap(raw.bindings, { label: configPath, validate: true });

  return {
    ...raw,
    schemaVersion: raw.schemaVersion ?? VAULT_SCHEMA_VERSION,
    bindings: bindingsOut,
    providers: raw.providers && typeof raw.providers === 'object' && !Array.isArray(raw.providers) ? raw.providers : {},
    _missing: false,
  };
}

export function saveVaultConfig(configPath, configObj) {
  assertNoInlineSecrets(configObj, configPath);
  const dir = dirname(configPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const toPersist = { ...configObj };
  delete toPersist._missing;

  const validatedBindings = normalizeBindingsMap(toPersist.bindings, { label: configPath, validate: true });
  const serializedBindings = {};
  for (const [id, b] of Object.entries(validatedBindings)) {
    serializedBindings[id] = serializeBindingForStorage(b);
  }
  toPersist.bindings = serializedBindings;

  let finalDoc = { schemaVersion: VAULT_SCHEMA_VERSION, ...toPersist };
  if (existsSync(configPath)) {
    const existing = readVersionedState(configPath, { supportedVersion: VAULT_SCHEMA_VERSION, label: configPath });
    const normalizedExisting = { ...existing, bindings: normalizeBindingsMap(existing.bindings, { label: configPath }) };
    finalDoc = mergeVersionedState(normalizedExisting, finalDoc, { supportedVersion: VAULT_SCHEMA_VERSION, label: configPath });
    for (const [id, b] of Object.entries(validatedBindings)) {
      if (b.maxTtlSec <= LEGACY_MAX_TTL_SEC && finalDoc.bindings?.[id]) {
        delete finalDoc.bindings[id].extendedMaxTtlSec;
      }
    }
  }
  writeVersionedStateAtomic(configPath, finalDoc, {
    supportedVersion: VAULT_SCHEMA_VERSION,
    label: configPath,
    mode: 0o600,
  });
  return finalDoc;
}

export function upsertVaultBinding(configPath, rawBinding) {
  const binding = validateVaultBinding(rawBinding);
  const storedBinding = serializeBindingForStorage(binding);
  const existing = existsSync(configPath)
    ? readVersionedState(configPath, { supportedVersion: VAULT_SCHEMA_VERSION, label: configPath })
    : { schemaVersion: VAULT_SCHEMA_VERSION, bindings: {} };
  const currentBindings = normalizeBindingsMap(existing.bindings, { label: configPath });
  // Merge the new binding onto any existing entry so unknown N+1 nested fields are preserved on rebind!
  const merged = mergeVersionedState(
    { ...existing, bindings: currentBindings },
    { bindings: { [binding.id]: storedBinding } },
    { supportedVersion: VAULT_SCHEMA_VERSION, label: configPath },
  );
  if (binding.maxTtlSec <= LEGACY_MAX_TTL_SEC && merged.bindings?.[binding.id]) {
    delete merged.bindings[binding.id].extendedMaxTtlSec;
  }
  const dir = dirname(configPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeVersionedStateAtomic(configPath, merged, {
    supportedVersion: VAULT_SCHEMA_VERSION,
    label: configPath,
    mode: 0o600,
  });
  return validateVaultBinding(merged.bindings[binding.id]);
}

export function removeVaultBinding(configPath, bindingId) {
  const id = assertValidVaultId(bindingId, 'binding id');
  if (!existsSync(configPath)) return { removed: false, id };
  const existing = readVersionedState(configPath, { supportedVersion: VAULT_SCHEMA_VERSION, label: configPath });
  const currentBindings = normalizeBindingsMap(existing.bindings, { label: configPath });
  if (!Object.prototype.hasOwnProperty.call(currentBindings, id)) return { removed: false, id };
  delete currentBindings[id];
  const updated = { ...existing, bindings: currentBindings, schemaVersion: VAULT_SCHEMA_VERSION };
  writeVersionedStateAtomic(configPath, updated, {
    supportedVersion: VAULT_SCHEMA_VERSION,
    label: configPath,
    mode: 0o600,
  });
  return { removed: true, id };
}

export function parseTargetUrl(targetUrl, { allowInsecureLoopback = false } = {}) {
  let u;
  try { u = new URL(String(targetUrl)); }
  catch { return { ok: false, error: `Invalid targetUrl: "${String(targetUrl)}"` }; }
  const host = u.hostname.toLowerCase();
  if (u.protocol === 'https:') {
    return { ok: true, url: u, host, pathname: u.pathname || '/' };
  }
  if (u.protocol === 'http:' && allowInsecureLoopback && LOOPBACK_HOSTS.has(host)) {
    return { ok: true, url: u, host, pathname: u.pathname || '/' };
  }
  return {
    ok: false,
    error: `Refusing non-HTTPS targetUrl "${u.origin}" (scheme "${u.protocol}" is disallowed; enable allowInsecureLoopback only for local loopback tests)`,
  };
}

/**
 * Evaluates a token/authorization request against configured Vault bindings.
 * Enforces explicit binding match, HTTPS-only URL checks, host/path/audience/scope allowlists,
 * and pinned account identity (never silently switching accounts or widening scope).
 */
export function evaluateAccessPolicy(config, request = {}) {
  const bindings = config?.bindings && typeof config.bindings === 'object' ? config.bindings : {};
  const reqBindingId = typeof request.bindingId === 'string' && request.bindingId.trim() ? request.bindingId.trim() : null;
  const reqUrl = typeof request.targetUrl === 'string' && request.targetUrl.trim() ? request.targetUrl.trim() : null;
  const reqAudience = typeof request.audience === 'string' && request.audience.trim() ? request.audience.trim() : null;
  const reqScopes = Array.isArray(request.scopes)
    ? [...new Set(request.scopes.map(s => String(s || '').trim()).filter(Boolean))]
    : [];
  const reqAccount = typeof request.account === 'string' && request.account.trim() ? request.account.trim() : null;

  if (!reqBindingId && !reqUrl && !reqAudience) {
    return vaultRefusal('invalid_request', 'Request must specify at least one of bindingId, targetUrl, or audience', {
      hint: 'Pass --binding <id>, --url <https://...>, or --audience <resource>',
    });
  }

  let binding = null;
  if (reqBindingId) {
    binding = bindings[reqBindingId] || null;
    if (!binding) {
      return vaultRefusal('policy_denied', `Unknown vault binding "${reqBindingId}"`, {
        bindingId: reqBindingId,
        hint: `Configure it with: vault bind --id ${reqBindingId} --provider <provider> --host <host>`,
      });
    }
  } else {
    const candidates = Object.values(bindings).filter(b => {
      if (reqUrl) {
        const parsed = parseTargetUrl(reqUrl, { allowInsecureLoopback: b.allowInsecureLoopback });
        if (!parsed.ok) return false;
        if (!b.allowedHosts.some(p => hostMatchesPattern(parsed.host, p))) return false;
        if (b.allowedPathPrefixes.length > 0 && !b.allowedPathPrefixes.some(pre => parsed.pathname.startsWith(pre))) {
          return false;
        }
      }
      if (reqAudience) {
        if (b.allowedAudiences.length > 0 && !b.allowedAudiences.includes(reqAudience)) return false;
        if (!reqUrl && b.allowedAudiences.length === 0) return false;
      }
      return true;
    });
    if (candidates.length === 0) {
      return vaultRefusal('policy_denied', `No vault binding matches ${reqUrl || reqAudience}`, {
        hint: 'Add an explicit binding via `vault bind` before requesting credentials for this target',
      });
    }
    if (candidates.length > 1) {
      return vaultRefusal(
        'policy_denied',
        `Ambiguous target matched multiple bindings (${candidates.map(c => c.id).join(', ')}); pass an explicit bindingId`,
        { hint: `Re-run with --binding ${candidates[0].id}` },
      );
    }
    binding = candidates[0];
  }

  // Enforce URL binding strictly:
  // - If targetUrl is supplied, the binding MUST declare allowedHosts and match it (audience-only
  //   bindings cannot authorize arbitrary target URLs).
  // - If the binding declares allowedHosts or allowedPathPrefixes, targetUrl is ALWAYS required
  //   (adding allowedAudiences never bypasses URL restrictions).
  let normalizedHost = null;
  const hasUrlRestrictions = binding.allowedHosts.length > 0 || binding.allowedPathPrefixes.length > 0;
  if (reqUrl) {
    if (binding.allowedHosts.length === 0) {
      return vaultRefusal(
        'policy_denied',
        `Audience-only binding "${binding.id}" declares no allowedHosts and cannot authorize targetUrl "${reqUrl}"`,
        { provider: binding.provider, bindingId: binding.id },
      );
    }
    const parsed = parseTargetUrl(reqUrl, { allowInsecureLoopback: binding.allowInsecureLoopback });
    if (!parsed.ok) {
      return vaultRefusal('policy_denied', parsed.error, { provider: binding.provider, bindingId: binding.id });
    }
    if (!binding.allowedHosts.some(p => hostMatchesPattern(parsed.host, p))) {
      return vaultRefusal(
        'policy_denied',
        `Host "${parsed.host}" is outside allowedHosts for binding "${binding.id}"`,
        { provider: binding.provider, bindingId: binding.id },
      );
    }
    if (binding.allowedPathPrefixes.length > 0 && !binding.allowedPathPrefixes.some(pre => parsed.pathname.startsWith(pre))) {
      return vaultRefusal(
        'policy_denied',
        `Path "${parsed.pathname}" is outside allowedPathPrefixes for binding "${binding.id}"`,
        { provider: binding.provider, bindingId: binding.id },
      );
    }
    normalizedHost = parsed.host;
  } else if (hasUrlRestrictions) {
    return vaultRefusal(
      'policy_denied',
      `URL-restricted vault binding "${binding.id}" requires an explicit targetUrl`,
      { provider: binding.provider, bindingId: binding.id, hint: 'Pass --url https://<allowed-host>/...' },
    );
  }

  // Enforce audience binding (fail closed whenever a caller supplies an audience not explicitly allowlisted).
  let effectiveAudience = reqAudience;
  if (effectiveAudience) {
    if (!binding.allowedAudiences.includes(effectiveAudience)) {
      return vaultRefusal(
        'policy_denied',
        `Audience "${effectiveAudience}" is not permitted for binding "${binding.id}"`,
        { provider: binding.provider, bindingId: binding.id },
      );
    }
  } else if (binding.allowedAudiences.length === 1) {
    effectiveAudience = binding.allowedAudiences[0];
  } else if (binding.allowedAudiences.length > 1) {
    return vaultRefusal(
      'policy_denied',
      `Binding "${binding.id}" allows multiple audiences; specify --audience explicitly`,
      { provider: binding.provider, bindingId: binding.id },
    );
  }

  // Enforce scope allowlist strictly (even when allowedScopes is empty, caller-selected scopes are refused).
  const effectiveScopes = reqScopes.length > 0 ? reqScopes : [...binding.allowedScopes];
  if (effectiveScopes.length > 0) {
    const allowed = new Set(binding.allowedScopes);
    const forbidden = effectiveScopes.filter(s => !allowed.has(s));
    if (forbidden.length > 0) {
      return vaultRefusal(
        'policy_denied',
        `Requested scope(s) [${forbidden.join(', ')}] exceed allowedScopes for binding "${binding.id}"`,
        { provider: binding.provider, bindingId: binding.id },
      );
    }
  }

  // Enforce pinned account (never silently switch accounts!).
  if (binding.account && reqAccount && reqAccount.toLowerCase() !== binding.account.toLowerCase()) {
    return vaultRefusal(
      'account_mismatch',
      `Requested account "${reqAccount}" does not match pinned account "${binding.account}" on binding "${binding.id}"`,
      { provider: binding.provider, bindingId: binding.id },
    );
  }

  return {
    ok: true,
    binding,
    normalizedHost,
    targetUrl: reqUrl,
    audience: effectiveAudience,
    scopes: effectiveScopes.sort(),
    account: reqAccount || binding.account || null,
  };
}

export function formatAuthorizationHeader(token, scheme = 'Bearer') {
  const cleanScheme = String(scheme || 'Bearer').trim();
  if (!ALLOWED_SCHEME_RE.test(cleanScheme)) {
    throw new Error(`Invalid authorization scheme "${cleanScheme}"`);
  }
  const cleanToken = String(token || '').trim();
  if (!cleanToken) throw new Error('Provider returned an empty token');
  if (/[^\x21-\x7E]/u.test(cleanToken)) {
    throw new Error('Provider returned a token with invalid HTTP header characters');
  }
  if (cleanScheme === 'raw') return cleanToken;
  return `${cleanScheme} ${cleanToken}`;
}

export function redactVaultObject(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(redactVaultObject);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (/^(?:token|authorization|password|passphrase|secret|access_?token|refresh_?token)$/iu.test(k)) {
      out[k] = '[REDACTED]';
    } else if (v && typeof v === 'object') {
      out[k] = redactVaultObject(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}
