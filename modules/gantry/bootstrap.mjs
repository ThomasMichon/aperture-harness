import { createHash } from 'node:crypto';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync,
  renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { mergeVersionedState, readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { defaultSwitchframeConfigPath } from './fleet.mjs';
import {
  assertValidMachineId, defaultConnectorConfigPath, resolveContainedPath, sha256Hex,
} from './maintenance.mjs';

// Portable, Idempotent, Secret-Free Sync-Root Bootstrap Script Generator (`gantry bootstrap-scripts`).
//
// Realizes `visions/maintenance.md`:
// - Derives a portable bootstrap spec from the local machine's live Switchframe `config.json`
//   and `gateway-connector.json` (excluding host-only dev suites unless opted in and stripping any
//   raw tokens or user-specific absolute paths).
// - Emits pure-ASCII, idempotent, secret-free `<SyncRoot>/scripts/bootstrap-windows.ps1` and
//   `<SyncRoot>/scripts/bootstrap-posix.sh` plus `<SyncRoot>/scripts/bootstrap-manifest.json`
//   with SHA-256 digests and N-1/N+1/v2 state-contract preservation.
// - Reads non-secret `<SyncRoot>/state/<machineId>/bootstrap.json` public-key receipts published
//   by newly bootstrapped hosts using the versioned state reader.

export const BOOTSTRAP_MANIFEST_SCHEMA_VERSION = 1;
export const BOOTSTRAP_RECEIPT_SCHEMA_VERSION = 1;

const PORTABLE_SUITE_MODES = new Set(['git-main', 'git-pin']);
const SAFE_SUITE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const SAFE_NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_TOKEN_FILE_RE = /^[a-z0-9][a-z0-9._-]{0,95}$/iu;
const SAFE_PUBKEY_RE = /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{16,}(?:\s+[^\r\n]{1,256})?$/u;
const FORBIDDEN_SECRET_KEYS = new Set(['token', 'authtoken', 'password', 'secret', 'privatekey', 'apikey', 'clientsecret']);

const SECRET_RULES = [
  { id: 'private-key-literal', re: /-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?PRIVATE KEY-----/u },
  { id: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/u },
  { id: 'bearer-token-literal', re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}\b/iu },
  { id: 'embedded-token-assignment', re: /"(?:token|authToken|password|secret|privateKey|apiKey|clientSecret)"\s*:\s*"[^"\r\n]+"/iu },
];

export function assertBootstrapScriptSafe(content, label = 'bootstrap script') {
  if (typeof content !== 'string' || !content.trim()) {
    throw new Error(`Refusing empty ${label}`);
  }
  for (const rule of SECRET_RULES) {
    if (rule.re.test(content)) {
      throw new Error(`Refusing to emit ${label}: detected forbidden secret pattern (${rule.id})`);
    }
  }
  return true;
}

const SECRET_QUERY_KEY_RE = /^(?:.*(?:token|secret|password|passwd|pwd|apikey|api_key|auth|sig|signature|credential|sas).*|key)$/iu;

function assertUrlStringHasNoSecrets(str, path) {
  if (!str.includes('://')) return;
  const matches = str.match(/[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>]+/giu) || [];
  for (const rawUrl of matches) {
    let parsed;
    try { parsed = new URL(rawUrl); } catch { continue; }
    if (parsed.username || parsed.password) {
      throw new Error(`Refusing URL with embedded credentials at "${path}"`);
    }
    for (const [k, v] of parsed.searchParams.entries()) {
      if (v && SECRET_QUERY_KEY_RE.test(k)) {
        throw new Error(`Refusing URL with secret-bearing query parameter "${k}" at "${path}"`);
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      const hashParams = new URLSearchParams(parsed.hash.slice(1));
      for (const [k, v] of hashParams.entries()) {
        if (v && SECRET_QUERY_KEY_RE.test(k)) {
          throw new Error(`Refusing URL with secret-bearing fragment parameter "${k}" at "${path}"`);
        }
      }
    }
  }
}

export function assertObjectHasNoLiteralSecrets(value, path = 'spec') {
  if (value === null || value === undefined) return;
  if (typeof value === 'string') {
    assertUrlStringHasNoSecrets(value, path);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) assertObjectHasNoLiteralSecrets(value[i], `${path}[${i}]`);
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_SECRET_KEYS.has(k.toLowerCase()) && typeof v === 'string' && v.trim().length > 0) {
        throw new Error(`Refusing literal secret field "${path}.${k}" in bootstrap spec`);
      }
      assertObjectHasNoLiteralSecrets(v, `${path}.${k}`);
    }
  }
}

function assertNotSymlink(targetPath) {
  const st = lstatSync(targetPath, { throwIfNoEntry: false });
  if (st && st.isSymbolicLink()) {
    throw new Error(`Refusing symlink path in bootstrap-scripts flow: ${targetPath}`);
  }
}

function atomicWriteText(targetPath, text, { mode = null } = {}) {
  assertNotSymlink(targetPath);
  const parent = dirname(targetPath);
  mkdirSync(parent, { recursive: true });
  const tmp = `${targetPath}.tmp-${process.pid}-${createHash('sha256').update(text).digest('hex').slice(0, 8)}`;
  writeFileSync(tmp, text, 'utf8');
  if (mode !== null && process.platform !== 'win32') {
    try { chmodSync(tmp, mode); } catch { /* Best-effort chmod on POSIX. */ }
  }
  renameSync(tmp, targetPath);
}

function normalizeCarrierCommand(cmd) {
  if (typeof cmd !== 'string' || !cmd.trim()) return '{NODE_EXE}';
  const lower = cmd.replaceAll('\\', '/').toLowerCase();
  if (lower.endsWith('/node.exe') || lower.endsWith('/node') || lower === 'node' || lower === 'node.exe') {
    return '{NODE_EXE}';
  }
  return cmd;
}

function normalizeCarrierArg(arg) {
  if (typeof arg !== 'string') return String(arg);
  const slash = arg.replaceAll('\\', '/');
  if (/\.aperture\/switchframe\/bin\/dispatch\.mjs$/iu.test(slash)) {
    return '{DISPATCH_PATH}';
  }
  return arg;
}

function normalizeWatchFiles(watchFiles, knownSuiteIds) {
  if (!Array.isArray(watchFiles)) return [];
  const out = [];
  for (const raw of watchFiles) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const slash = raw.replaceAll('\\', '/');
    const m = slash.match(/\/([a-z0-9][a-z0-9_-]{0,63})\/current\.json$/iu);
    if (m && knownSuiteIds.has(m[1])) {
      out.push(`{SUITE_ROOT:${m[1]}}/current.json`);
    }
  }
  return [...new Set(out)];
}

export function defaultBootstrapOverrideConfigPath({ homeDir = homedir() } = {}) {
  return join(homeDir, '.aperture', 'bootstrap.json');
}

function sanitizeTokenFetch(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (typeof raw.suite !== 'string' || !SAFE_SUITE_ID_RE.test(raw.suite)) {
    throw new Error(`Invalid tokenFetch.suite: "${raw.suite}"`);
  }
  if (typeof raw.app !== 'string' || !SAFE_SUITE_ID_RE.test(raw.app)) {
    throw new Error(`Invalid tokenFetch.app: "${raw.app}"`);
  }
  if (!Array.isArray(raw.args) || raw.args.length === 0 || !raw.args.every(a => typeof a === 'string')) {
    throw new Error('tokenFetch.args must be a non-empty array of strings');
  }
  assertBootstrapScriptSafe(JSON.stringify(raw), 'tokenFetch descriptor');
  return {
    kind: 'suite-app',
    suite: raw.suite,
    app: raw.app,
    args: [...raw.args],
  };
}

function sanitizeSuitePolicyEntry(policy, { includeLocalSuites = false } = {}) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return null;
  if (!includeLocalSuites && !PORTABLE_SUITE_MODES.has(policy.mode)) return null;
  const clean = { mode: policy.mode };
  if (policy.repo) clean.repo = policy.repo;
  if (policy.branch) clean.branch = policy.branch;
  if (policy.pin && typeof policy.pin === 'object') clean.pin = { ...policy.pin };
  if (includeLocalSuites) {
    if (policy.folder) clean.folder = policy.folder;
    if (policy.lane) clean.lane = policy.lane;
    if (policy.pinCheckout) clean.pinCheckout = policy.pinCheckout;
    if (policy.pinBranch) clean.pinBranch = policy.pinBranch;
    if (policy.pinFile) clean.pinFile = policy.pinFile;
    if (policy.readWorkingTree !== undefined) clean.readWorkingTree = Boolean(policy.readWorkingTree);
  }
  return clean;
}

export function deriveBootstrapSpecFromHost({
  switchframeConfigPath = null,
  connectorConfigPath = null,
  overrideConfigPath = null,
  includeLocalSuites = false,
  tokenFetch = null,
} = {}) {
  const sfPath = switchframeConfigPath ? resolve(switchframeConfigPath) : defaultSwitchframeConfigPath();
  if (!existsSync(sfPath)) {
    throw new Error(`Switchframe config.json not found at ${sfPath}`);
  }
  const sfCfg = readVersionedState(sfPath, { label: 'switchframe config.json' });
  if (!sfCfg || typeof sfCfg !== 'object' || !sfCfg.suites || typeof sfCfg.suites !== 'object') {
    throw new Error(`Invalid Switchframe config.json at ${sfPath}`);
  }

  const portableSuites = {};
  for (const [id, policy] of Object.entries(sfCfg.suites)) {
    if (!SAFE_SUITE_ID_RE.test(id)) continue;
    const clean = sanitizeSuitePolicyEntry(policy, { includeLocalSuites });
    if (clean) portableSuites[id] = clean;
  }
  if (Object.keys(portableSuites).length === 0) {
    throw new Error('No portable remote suites found in Switchframe config.json (expected git-main or git-pin suites)');
  }

  const product = sfCfg.product && PORTABLE_SUITE_MODES.has(sfCfg.product.mode)
    ? {
        mode: sfCfg.product.mode,
        repo: sfCfg.product.repo,
        branch: sfCfg.product.branch || 'main',
        ...(sfCfg.product.pin ? { pin: { ...sfCfg.product.pin } } : {}),
      }
    : {
        mode: 'git-main',
        repo: 'https://github.com/ThomasMichon/aperture-switchframe',
        branch: 'main',
      };

  let loadout = null;
  if (sfCfg.loadout?.source && PORTABLE_SUITE_MODES.has(sfCfg.loadout.source.mode)) {
    const allowedSuites = {};
    if (sfCfg.loadout.allowedSuites && typeof sfCfg.loadout.allowedSuites === 'object') {
      for (const [id, policy] of Object.entries(sfCfg.loadout.allowedSuites)) {
        if (!SAFE_SUITE_ID_RE.test(id) || Object.prototype.hasOwnProperty.call(portableSuites, id)) continue;
        const clean = sanitizeSuitePolicyEntry(policy, { includeLocalSuites });
        if (clean) allowedSuites[id] = clean;
      }
    }
    loadout = {
      source: {
        mode: sfCfg.loadout.source.mode,
        repo: sfCfg.loadout.source.repo,
        branch: sfCfg.loadout.source.branch || 'main',
        file: sfCfg.loadout.source.file || 'config/aperture/loadout.json',
      },
      allowedSuites,
    };
  }

  let effectiveTokenFetch = tokenFetch ? sanitizeTokenFetch(tokenFetch) : null;
  const ovPath = overrideConfigPath ? resolve(overrideConfigPath) : defaultBootstrapOverrideConfigPath();
  if (!effectiveTokenFetch && existsSync(ovPath)) {
    try {
      const ov = readVersionedState(ovPath, { label: 'bootstrap.json' });
      if (ov?.tokenFetch) effectiveTokenFetch = sanitizeTokenFetch(ov.tokenFetch);
    } catch { /* Ignore unreadable optional override file. */ }
  }

  let gateway = null;
  const connPath = connectorConfigPath ? resolve(connectorConfigPath) : defaultConnectorConfigPath();
  if (existsSync(connPath)) {
    const conn = readVersionedState(connPath, { label: 'gateway-connector.json' });
    const namespace = typeof conn.namespace === 'string' && SAFE_NAMESPACE_RE.test(conn.namespace)
      ? conn.namespace
      : 'default';
    const trustedAdminKeys = {};
    if (conn.ssh?.trustedAdminKeys && typeof conn.ssh.trustedAdminKeys === 'object') {
      for (const [k, v] of Object.entries(conn.ssh.trustedAdminKeys)) {
        if (typeof v === 'string' && v.includes('BEGIN PUBLIC KEY')) {
          assertBootstrapScriptSafe(v, `trustedAdminKeys.${k}`);
          trustedAdminKeys[k] = v;
        }
      }
    }
    const tokenFileName = `${namespace}-gateway.token`;
    if (!SAFE_TOKEN_FILE_RE.test(tokenFileName)) {
      throw new Error(`Derived invalid token filename: "${tokenFileName}"`);
    }
    const carrier = conn.carrier && typeof conn.carrier === 'object'
      ? {
          type: conn.carrier.type || 'stdio-cmd',
          ...(conn.carrier.command ? { command: normalizeCarrierCommand(conn.carrier.command) } : {}),
          ...(Array.isArray(conn.carrier.args) ? { args: conn.carrier.args.map(normalizeCarrierArg) } : {}),
          ...(conn.carrier.url ? { url: conn.carrier.url } : {}),
        }
      : null;
    const endpoints = Array.isArray(conn.endpoints) && conn.endpoints.length > 0
      ? conn.endpoints.map(ep => {
          if (typeof ep === 'string') return ep;
          if (ep && typeof ep === 'object' && !Array.isArray(ep)) {
            const copy = { ...ep };
            for (const k of Object.keys(copy)) {
              if (FORBIDDEN_SECRET_KEYS.has(k.toLowerCase())) delete copy[k];
            }
            return copy;
          }
          return null;
        }).filter(Boolean)
      : null;

    const allKnownSuites = new Set([
      ...Object.keys(portableSuites),
      ...Object.keys(loadout?.allowedSuites || {}),
    ]);

    gateway = {
      namespace,
      ...(carrier ? { carrier } : {}),
      ...(endpoints ? { endpoints } : {}),
      auth: {
        scheme: conn.auth?.scheme || 'bearer',
        tokenFileName,
      },
      watchFiles: normalizeWatchFiles(conn.watchFiles, allKnownSuites),
      ssh: {
        userPort: Number.isSafeInteger(conn.ssh?.userPort) ? conn.ssh.userPort : 2223,
        ...(Object.keys(trustedAdminKeys).length > 0 ? { trustedAdminKeys } : {}),
      },
      ...(effectiveTokenFetch ? { tokenFetch: effectiveTokenFetch } : {}),
    };
  }

  return {
    schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION,
    product,
    suites: portableSuites,
    ...(loadout ? { loadout } : {}),
    harnessOverlays: sfCfg.harnessOverlays && typeof sfCfg.harnessOverlays === 'object' ? { ...sfCfg.harnessOverlays } : {},
    cadenceMinutes: Number.isSafeInteger(sfCfg.cadenceMinutes) ? sfCfg.cadenceMinutes : 60,
    configPollMinutes: Number.isSafeInteger(sfCfg.configPollMinutes) ? sfCfg.configPollMinutes : 30,
    taskName: typeof sfCfg.taskName === 'string' && sfCfg.taskName ? sfCfg.taskName : 'Aperture-Switchframe-Supervisor',
    taskMode: sfCfg.taskMode === 'reconcile' ? 'reconcile' : 'supervisor',
    ...(gateway ? { gateway } : {}),
  };
}

function validateSpecForRender(spec) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    throw new Error('Bootstrap spec must be a JSON object');
  }
  if (!spec.suites || typeof spec.suites !== 'object' || Array.isArray(spec.suites) || Object.keys(spec.suites).length === 0) {
    throw new Error('Bootstrap spec must declare at least one suite');
  }
  for (const sid of Object.keys(spec.suites)) {
    if (!SAFE_SUITE_ID_RE.test(sid)) {
      throw new Error(`Invalid suite ID in bootstrap spec: "${sid}"`);
    }
  }
  if (spec.loadout?.allowedSuites && typeof spec.loadout.allowedSuites === 'object') {
    for (const sid of Object.keys(spec.loadout.allowedSuites)) {
      if (!SAFE_SUITE_ID_RE.test(sid)) {
        throw new Error(`Invalid allowedSuites ID in bootstrap spec: "${sid}"`);
      }
    }
  }
  if (!spec.product || typeof spec.product.repo !== 'string') {
    throw new Error('Bootstrap spec must declare product.repo');
  }
  assertObjectHasNoLiteralSecrets(spec, 'spec');
  assertBootstrapScriptSafe(JSON.stringify(spec), 'bootstrap spec');
}

// Encodes spec as base64 JSON so shell/PowerShell scripts never struggle with quoting or escaping,
// and keeps generated scripts 100% pure ASCII (safe on both Windows PowerShell 5.1 and 7+).
function encodeSpecBase64(spec) {
  return Buffer.from(JSON.stringify(spec), 'utf8').toString('base64');
}

// Shared pure-Node state helper embedded into both Windows and POSIX bootstrap scripts.
// Enforces N-1/N+1/v2 schema compatibility, cross-fleet namespace-conflict refusal,
// existing-connector machineId precedence, recursive preserving merges, and atomic replacement.
export const BOOTSTRAP_HELPER_CJS = String.raw`'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const SAFE_PUBKEY_RE = /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{16,}(?:\s+[^\r\n]{1,256})?$/;
const FORBIDDEN_SECRET_KEYS = new Set(['token', 'authtoken', 'password', 'secret', 'privatekey', 'apikey', 'clientsecret']);
const SECRET_PATTERNS = [
  /-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?PRIVATE KEY-----/,
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/-]{20,}\b/i,
];
const MAX_SCHEMA_VERSION = 1;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function assertReceiptSafe(obj, p = 'receipt') {
  if (obj === null || obj === undefined) return;
  if (typeof obj === 'string') {
    for (const re of SECRET_PATTERNS) {
      if (re.test(obj)) throw new Error('Refusing secret pattern in ' + p);
    }
    return;
  }
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) assertReceiptSafe(obj[i], p + '[' + i + ']');
    return;
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      if (FORBIDDEN_SECRET_KEYS.has(k.toLowerCase()) && typeof v === 'string' && v.trim().length > 0) {
        throw new Error('Refusing secret field "' + p + '.' + k + '" in synced receipt');
      }
      assertReceiptSafe(v, p + '.' + k);
    }
  }
}

function readExistingVersioned(filePath, label, { allowFormatField = false } = {}) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  const parsed = JSON.parse(raw);
  if (!isPlainObject(parsed)) throw new Error('Invalid JSON object in ' + label + ': ' + filePath);
  if (parsed.schemaVersion !== undefined) {
    if (!Number.isSafeInteger(parsed.schemaVersion) || parsed.schemaVersion < 1 || parsed.schemaVersion > MAX_SCHEMA_VERSION) {
      throw new Error('Unsupported schemaVersion ' + parsed.schemaVersion + ' in ' + label + ' (max supported: ' + MAX_SCHEMA_VERSION + ')');
    }
  }
  if (allowFormatField && parsed.format !== undefined) {
    if (!Number.isSafeInteger(parsed.format) || parsed.format < 1 || parsed.format > MAX_SCHEMA_VERSION) {
      throw new Error('Unsupported format ' + parsed.format + ' in ' + label + ' (max supported: ' + MAX_SCHEMA_VERSION + ')');
    }
  }
  return parsed;
}

function deepMergePreserving(base, patch) {
  if (!isPlainObject(base)) return patch;
  if (!isPlainObject(patch)) return patch;
  const out = { ...base };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) continue;
    out[k] = isPlainObject(out[k]) && isPlainObject(v) ? deepMergePreserving(out[k], v) : v;
  }
  return out;
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function atomicWriteJson(targetPath, obj, { mode = 0o600 } = {}) {
  const parent = path.dirname(targetPath);
  fs.mkdirSync(parent, { recursive: true });
  const text = JSON.stringify(obj, null, 2) + '\n';
  const tmp = targetPath + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  fs.writeFileSync(tmp, text, { encoding: 'utf8', mode });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(tmp, mode); } catch {}
  }
  let lastErr = null;
  for (let i = 0; i < 6; i++) {
    try {
      fs.renameSync(tmp, targetPath);
      return;
    } catch (err) {
      lastErr = err;
      if (err && (err.code === 'EPERM' || err.code === 'EBUSY') && i < 5) {
        sleepSync(25 * (i + 1));
        continue;
      }
      break;
    }
  }
  try { fs.rmSync(tmp, { force: true }); } catch {}
  throw lastErr;
}

function decodeSpec(b64) {
  return JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
}

function materializeSuiteMap(suitesObj, suiteRootBase) {
  const out = {};
  for (const [sid, pol] of Object.entries(suitesObj || {})) {
    if (!isPlainObject(pol)) continue;
    const entry = { ...pol, installRoot: typeof pol.installRoot === 'string' && pol.installRoot.trim() ? pol.installRoot : path.join(suiteRootBase, sid) };
    out[sid] = entry;
  }
  return out;
}

const cmd = process.argv[2];

if (cmd === 'preflight') {
  const [, , , specB64, sfCfgPath, connCfgPath, maintCfgPath, expectedSyncRoot] = process.argv;
  const spec = decodeSpec(specB64);
  readExistingVersioned(sfCfgPath, 'switchframe config.json', { allowFormatField: true });
  const conn = readExistingVersioned(connCfgPath, 'gateway-connector.json');
  if (spec.gateway && conn && typeof conn.namespace === 'string' && conn.namespace && conn.namespace !== spec.gateway.namespace) {
    throw new Error('Refusing cross-fleet bootstrap: host gateway-connector.json belongs to namespace "' + conn.namespace + '", not "' + spec.gateway.namespace + '"');
  }
  if (maintCfgPath) {
    const maint = readExistingVersioned(maintCfgPath, 'maintenance.json');
    if (expectedSyncRoot && maint && typeof maint.syncRoot === 'string' && maint.syncRoot.trim()) {
      const normExisting = path.resolve(maint.syncRoot.trim());
      const normTarget = path.resolve(expectedSyncRoot);
      const same = process.platform === 'win32'
        ? normExisting.toLowerCase() === normTarget.toLowerCase()
        : normExisting === normTarget;
      if (!same) {
        throw new Error('Refusing conflicting maintenance.json syncRoot: existing "' + normExisting + '" differs from "' + normTarget + '"');
      }
    }
  }
} else if (cmd === 'resolve-machine-id') {
  const [, , , sfCfgPath, connCfgPath, maintCfgPath] = process.argv;
  const conn = readExistingVersioned(connCfgPath, 'gateway-connector.json');
  if (conn && typeof conn.machineId === 'string' && SAFE_ID_RE.test(conn.machineId)) {
    process.stdout.write(conn.machineId);
    process.exit(0);
  }
  const sf = readExistingVersioned(sfCfgPath, 'switchframe config.json', { allowFormatField: true });
  if (sf && sf.loadout && typeof sf.loadout.machineId === 'string' && SAFE_ID_RE.test(sf.loadout.machineId)) {
    process.stdout.write(sf.loadout.machineId);
    process.exit(0);
  }
  const maint = readExistingVersioned(maintCfgPath, 'maintenance.json');
  if (maint && typeof maint.machineId === 'string' && SAFE_ID_RE.test(maint.machineId)) {
    process.stdout.write(maint.machineId);
    process.exit(0);
  }
} else if (cmd === 'product-field') {
  const [, , , specB64, field] = process.argv;
  const spec = decodeSpec(specB64);
  const val = field === 'branch' ? (spec.product.branch || 'main') : spec.product[field];
  process.stdout.write(String(val || ''));
} else if (cmd === 'write-sf-config') {
  const [, , , specB64, machineId, existingCfgPath, outCfgPath, suiteRootBase] = process.argv;
  const spec = decodeSpec(specB64);
  const existing = readExistingVersioned(existingCfgPath, 'switchframe config.json', { allowFormatField: true }) || {};
  const nextSuites = materializeSuiteMap(spec.suites, suiteRootBase);
  const patch = {
    format: 1,
    product: spec.product,
    suites: nextSuites,
    harnessOverlays: isPlainObject(spec.harnessOverlays) ? spec.harnessOverlays : {},
    cadenceMinutes: Number.isSafeInteger(spec.cadenceMinutes) ? spec.cadenceMinutes : 60,
    configPollMinutes: Number.isSafeInteger(spec.configPollMinutes) ? spec.configPollMinutes : 30,
    taskName: spec.taskName || 'Aperture-Switchframe-Supervisor',
    taskMode: spec.taskMode === 'reconcile' ? 'reconcile' : 'supervisor',
    cache: deepMergePreserving(isPlainObject(existing.cache) ? existing.cache : {}, { autoGc: true }),
  };
  if (spec.loadout && spec.loadout.source) {
    const allowedSuites = materializeSuiteMap(spec.loadout.allowedSuites || {}, suiteRootBase);
    patch.loadout = deepMergePreserving(isPlainObject(existing.loadout) ? existing.loadout : {}, {
      machineId,
      source: spec.loadout.source,
      allowedSuites,
    });
  }
  const merged = deepMergePreserving(existing, patch);
  // Keep merged per-suite unknown fields for retained suites while filtering out suites removed from spec.
  const filteredSuites = {};
  for (const sid of Object.keys(nextSuites)) {
    filteredSuites[sid] = merged.suites && isPlainObject(merged.suites[sid]) ? merged.suites[sid] : nextSuites[sid];
  }
  merged.suites = filteredSuites;
  if (spec.loadout && spec.loadout.source && isPlainObject(merged.loadout)) {
    const desiredAllowed = materializeSuiteMap(spec.loadout.allowedSuites || {}, suiteRootBase);
    const filteredAllowed = {};
    for (const sid of Object.keys(desiredAllowed)) {
      filteredAllowed[sid] = merged.loadout.allowedSuites && isPlainObject(merged.loadout.allowedSuites[sid])
        ? merged.loadout.allowedSuites[sid]
        : desiredAllowed[sid];
    }
    merged.loadout.allowedSuites = filteredAllowed;
  } else if (isPlainObject(merged.loadout)) {
    // Reconcile retained loadout when spec omits loadout: keep machineId synchronized and prune
    // any allowedSuites entries promoted to baseline suites so Switchframe never rejects overlap.
    merged.loadout.machineId = machineId;
    if (isPlainObject(merged.loadout.allowedSuites)) {
      for (const sid of Object.keys(merged.suites)) {
        delete merged.loadout.allowedSuites[sid];
      }
    }
  }
  atomicWriteJson(outCfgPath, merged);
} else if (cmd === 'write-connector') {
  const [, , , specB64, machineId, nodeExe, dispatchPath, tokFile, connCfgPath, suiteRootBase] = process.argv;
  const spec = decodeSpec(specB64);
  const gw = spec.gateway;
  if (!gw) process.exit(0);
  const existing = readExistingVersioned(connCfgPath, 'gateway-connector.json');
  if (existing && typeof existing.namespace === 'string' && existing.namespace && existing.namespace !== gw.namespace) {
    throw new Error('Refusing cross-fleet bootstrap: host gateway-connector.json belongs to namespace "' + existing.namespace + '", not "' + gw.namespace + '"');
  }
  const authObj = isPlainObject(gw.auth) && !tokFile && gw.auth.preserveExisting && isPlainObject(existing && existing.auth)
    ? existing.auth
    : (isPlainObject(gw.auth) && !tokFile && !gw.auth.tokenFileName
      ? { ...gw.auth }
      : { scheme: (gw.auth && gw.auth.scheme) || 'bearer', tokenFile: tokFile });
  const patch = {
    schemaVersion: 1,
    machineId,
    namespace: gw.namespace,
    auth: authObj,
    watchFiles: (gw.watchFiles || []).map(w => {
      const s = String(w || '');
      const m = s.match(/^\{SUITE_ROOT:([a-z0-9][a-z0-9_-]{0,63})\}\/(.+)$/);
      if (m) {
        const suitePol = (spec.suites && spec.suites[m[1]]) || (spec.loadout && spec.loadout.allowedSuites && spec.loadout.allowedSuites[m[1]]) || null;
        const customRoot = suitePol && typeof suitePol.installRoot === 'string' && suitePol.installRoot.trim()
          ? suitePol.installRoot
          : path.join(suiteRootBase, m[1]);
        return path.join(customRoot, ...m[2].split('/'));
      }
      return path.isAbsolute(s) ? s : null;
    }).filter(Boolean),
    ssh: deepMergePreserving(isPlainObject(existing && existing.ssh) ? existing.ssh : {}, {
      userPort: gw.ssh.userPort,
      ...(isPlainObject(gw.ssh.trustedAdminKeys) ? { trustedAdminKeys: gw.ssh.trustedAdminKeys } : {}),
    }),
  };
  if (isPlainObject(gw.carrier)) {
    const carrier = { type: gw.carrier.type };
    if (gw.carrier.command) carrier.command = gw.carrier.command === '{NODE_EXE}' ? nodeExe : gw.carrier.command;
    if (Array.isArray(gw.carrier.args)) carrier.args = gw.carrier.args.map(a => a === '{DISPATCH_PATH}' ? dispatchPath : a);
    if (gw.carrier.url) carrier.url = gw.carrier.url;
    patch.carrier = carrier;
  }
  if (Array.isArray(gw.endpoints) && gw.endpoints.length > 0) {
    patch.endpoints = gw.endpoints;
  }
  const merged = deepMergePreserving(existing || {}, patch);
  // Reconcile ssh.trustedAdminKeys as the exact desired key map so revoked signing keys are removed.
  if (isPlainObject(merged.ssh)) {
    if (isPlainObject(gw.ssh.trustedAdminKeys) && Object.keys(gw.ssh.trustedAdminKeys).length > 0) {
      merged.ssh.trustedAdminKeys = { ...gw.ssh.trustedAdminKeys };
    } else {
      delete merged.ssh.trustedAdminKeys;
    }
  }
  if (!isPlainObject(gw.carrier)) delete merged.carrier;
  if (!Array.isArray(gw.endpoints) || gw.endpoints.length === 0) delete merged.endpoints;
  atomicWriteJson(connCfgPath, merged, { mode: 0o600 });
} else if (cmd === 'write-receipt') {
  const [, , , receiptPath, machineId, pubKey] = process.argv;
  const cleanPub = String(pubKey || '').trim();
  if (!SAFE_PUBKEY_RE.test(cleanPub)) {
    throw new Error('Refusing invalid SSH public key in bootstrap receipt');
  }
  const existing = readExistingVersioned(receiptPath, 'bootstrap.json') || {};
  const merged = deepMergePreserving(existing, {
    schemaVersion: 1,
    machineId,
    computerName: os.hostname(),
    platform: process.platform,
    sshPublicKey: cleanPub,
    bootstrappedAt: new Date().toISOString(),
  });
  assertReceiptSafe(merged, 'bootstrap receipt');
  atomicWriteJson(receiptPath, merged);
} else if (cmd === 'write-maintenance-sync-root') {
  const [, , , maintCfgPath, syncRoot, machineIdArg] = process.argv;
  const normTarget = path.resolve(String(syncRoot || ''));
  const existing = readExistingVersioned(maintCfgPath, 'maintenance.json') || {};
  if (typeof existing.syncRoot === 'string' && existing.syncRoot.trim()) {
    const normExisting = path.resolve(existing.syncRoot.trim());
    const same = process.platform === 'win32'
      ? normExisting.toLowerCase() === normTarget.toLowerCase()
      : normExisting === normTarget;
    if (!same) {
      throw new Error('Refusing conflicting maintenance.json syncRoot: existing "' + normExisting + '" differs from "' + normTarget + '"');
    }
  }
  const patch = { schemaVersion: 1, syncRoot: normTarget };
  if (typeof machineIdArg === 'string' && SAFE_ID_RE.test(machineIdArg.trim())) {
    patch.machineId = machineIdArg.trim().toLowerCase();
  }
  const merged = deepMergePreserving(existing, patch);
  atomicWriteJson(maintCfgPath, merged);
} else if (cmd === 'write-maintenance-identity') {
  const [, , , maintCfgPath, machineIdArg] = process.argv;
  const cleanId = String(machineIdArg || '').trim().toLowerCase();
  if (!SAFE_ID_RE.test(cleanId)) throw new Error('Invalid machineId: ' + machineIdArg);
  const existing = readExistingVersioned(maintCfgPath, 'maintenance.json') || {};
  const merged = deepMergePreserving(existing, { schemaVersion: 1, machineId: cleanId });
  atomicWriteJson(maintCfgPath, merged);
} else {
  throw new Error('Unknown bootstrap helper command: ' + cmd);
}
`;

function encodeHelperBase64() {
  return Buffer.from(BOOTSTRAP_HELPER_CJS, 'utf8').toString('base64');
}

export function renderWindowsBootstrapScript(spec) {
  validateSpecForRender(spec);
  const specB64 = encodeSpecBase64(spec);
  const helperB64 = encodeHelperBase64();
  const suiteList = Object.keys(spec.suites).join(', ');
  const lines = [
    '<#',
    '.SYNOPSIS',
    `  Idempotent, secret-free Windows bootstrap for Switchframe + ${suiteList}.`,
    '.DESCRIPTION',
    '  Generated by `aperture gantry bootstrap-scripts emit`.',
    '  Installs or reconciles Switchframe, enrolls declared suites and optional loadout,',
    '  configures the Gateway connector using an on-demand local token (zero secrets in sync root),',
    '  ensures a local Ed25519 SSH client key, publishes a non-secret state/<machineId>/bootstrap.json',
    '  receipt, and starts the Switchframe Supervisor.',
    '  After bootstrap completes, run `aperture maintain` to drain queued elevated tasks in one UAC prompt.',
    '#>',
    '[CmdletBinding()]',
    'param(',
    '  [string]$MachineId = \'\',',
    '  [switch]$AllowUac',
    ')',
    '',
    'Set-StrictMode -Version Latest',
    '$ErrorActionPreference = \'Stop\'',
    '',
    `$SpecBase64 = '${specB64}'`,
    `$HelperBase64 = '${helperB64}'`,
    '$Spec = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($SpecBase64)) | ConvertFrom-Json',
    '',
    'function Resolve-Exe([string]$Name, [string[]]$ExtraPaths = @()) {',
    '  $cmd = Get-Command $Name -ErrorAction SilentlyContinue',
    '  if ($cmd) { return $cmd.Source }',
    '  foreach ($p in $ExtraPaths) {',
    '    if ($p -and (Test-Path $p)) { return $p }',
    '  }',
    '  return $null',
    '}',
    '',
    '$nodeExe = Resolve-Exe \'node\' @(',
    '  "$env:ProgramFiles\\nodejs\\node.exe",',
    '  "${env:ProgramFiles(x86)}\\nodejs\\node.exe"',
    ')',
    'if (-not $nodeExe) { throw \'Node.js (v22+) is required on PATH before running bootstrap-windows.ps1.\' }',
    '',
    '$gitExe = Resolve-Exe \'git\' @(',
    '  "$env:ProgramFiles\\Git\\cmd\\git.exe",',
    '  "$env:LOCALAPPDATA\\Programs\\Git\\cmd\\git.exe"',
    ')',
    'if (-not $gitExe) { throw \'Git is required on PATH before running bootstrap-windows.ps1.\' }',
    '',
    '$sfRoot = Join-Path $env:LOCALAPPDATA \'.aperture\\switchframe\'',
    '$sfBinDir = Join-Path $env:LOCALAPPDATA \'.aperture\\bin\'',
    '$existingCfgPath = Join-Path $sfRoot \'config.json\'',
    '$dispatchPath = Join-Path $sfRoot \'bin\\dispatch.mjs\'',
    '$apDataDir = Join-Path $env:LOCALAPPDATA \'aperture-harness\\data\'',
    '$apConnDir = Join-Path $env:LOCALAPPDATA \'aperture-harness\\state\\gateway-connector\'',
    '$connCfgPath = Join-Path $apConnDir \'gateway-connector.json\'',
    '',
    '$tmpDir = Join-Path $env:TEMP ("aperture-sf-bootstrap-" + [guid]::NewGuid().ToString(\'N\').Substring(0, 8))',
    'New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null',
    'try {',
    '  $helperPath = Join-Path $tmpDir \'helper.cjs\'',
    '  [System.IO.File]::WriteAllText($helperPath, [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($HelperBase64)), [System.Text.UTF8Encoding]::new($false))',
    '',
    '  # Preflight: validate existing state schemas and refuse cross-fleet namespace conflicts before mutating anything.',
    '  & $nodeExe $helperPath preflight $SpecBase64 $existingCfgPath $connCfgPath',
    '  if ($LASTEXITCODE -ne 0) { throw \'Bootstrap preflight check failed.\' }',
    '',
    '  $maintCfgPath = Join-Path $HOME \'.aperture\\maintenance.json\'',
    '  if (-not $MachineId) {',
    '    $detectedId = (& $nodeExe $helperPath resolve-machine-id $existingCfgPath $connCfgPath $maintCfgPath | Out-String).Trim()',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to resolve existing machineId.\' }',
    '    if ($detectedId) { $MachineId = $detectedId }',
    '  }',
    '  if (-not $MachineId) {',
    '    $cn = ($env:COMPUTERNAME -as [string]).Trim().ToLowerInvariant()',
    '    if ($cn -match \'^cpc-\') {',
    '      $entered = (Read-Host "Enter canonical Aperture machineId for this host ($env:COMPUTERNAME)").Trim().ToLowerInvariant()',
    '      if (-not $entered) { throw \'A canonical machineId is required.\' }',
    '      $MachineId = $entered',
    '    } else {',
    '      $MachineId = $cn',
    '    }',
    '  }',
    '  if ($MachineId -notmatch \'^[a-z0-9][a-z0-9._-]{0,63}$\') {',
    '    throw "Invalid MachineId \'$MachineId\'."',
    '  }',
    '',
    '  Write-Host "==> Bootstrapping Switchframe & Aperture suites for \'$MachineId\' ($env:COMPUTERNAME)..." -ForegroundColor Cyan',
    '',
    '  # 1. Merge portable Switchframe config.json for this host and bootstrap or reconcile.',
    '  $prodRepo = [string]$Spec.product.repo',
    '  $prodBranch = if ($Spec.product.PSObject.Properties.Name -contains \'branch\' -and $Spec.product.branch) { [string]$Spec.product.branch } else { \'main\' }',
    '  if (-not (Test-Path $dispatchPath)) {',
    '    Write-Host \'  [1/5] Fetching Switchframe manager and running bootstrap...\'',
    '    $tmpCfg = Join-Path $tmpDir \'config.json\'',
    '    & $nodeExe $helperPath write-sf-config $SpecBase64 $MachineId $existingCfgPath $tmpCfg $env:LOCALAPPDATA',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to generate Switchframe config.json.\' }',
    '    $sfClone = Join-Path $tmpDir \'switchframe\'',
    '    & $gitExe clone --depth 1 --branch $prodBranch $prodRepo $sfClone',
    '    if ($LASTEXITCODE -ne 0) { throw \'git clone of aperture-switchframe failed.\' }',
    '    $bootArgs = @((Join-Path $sfClone \'runtime\\cli.mjs\'), \'bootstrap\', $tmpCfg, \'--root\', $sfRoot)',
    '    if (-not $AllowUac) { $bootArgs += \'--no-uac\' }',
    '    & $nodeExe @bootArgs',
    '    if ($LASTEXITCODE -ne 0) { throw \'Switchframe bootstrap failed.\' }',
    '  } else {',
    '    Write-Host \'  [1/5] Switchframe already installed; merging config atomically and reconciling suites...\'',
    '    & $nodeExe $helperPath write-sf-config $SpecBase64 $MachineId $existingCfgPath $existingCfgPath $env:LOCALAPPDATA',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to merge Switchframe config.json.\' }',
    '    & $nodeExe $dispatchPath reconcile --root $sfRoot',
    '    if ($LASTEXITCODE -ne 0) { throw \'Switchframe reconcile failed.\' }',
    '  }',
    '',
    '  if ($env:PATH -notlike "*$sfBinDir*") { $env:PATH = "$sfBinDir;$env:PATH" }',
    '',
    '  # 2 & 3. Configure local Gateway connector (if declared in spec; zero secrets stored in sync root).',
    '  if ($Spec.PSObject.Properties.Name -contains \'gateway\' -and $Spec.gateway) {',
    '    $gw = $Spec.gateway',
    '    $ns = [string]$gw.namespace',
    '    New-Item -ItemType Directory -Path $apDataDir, $apConnDir -Force | Out-Null',
    '    $tokFile = Join-Path $apDataDir ([string]$gw.auth.tokenFileName)',
    '    if (-not (Test-Path $tokFile) -or -not (Get-Content $tokFile -Raw -ErrorAction SilentlyContinue).Trim()) {',
    '      $fetched = \'\'',
    '      if ($gw.PSObject.Properties.Name -contains \'tokenFetch\' -and $gw.tokenFetch -and $gw.tokenFetch.kind -eq \'suite-app\') {',
    '        Write-Host "  [2/5] Fetching Gateway bearer token via $($gw.tokenFetch.suite)/$($gw.tokenFetch.app)..."',
    '        try {',
    '          $fetchArgs = @($dispatchPath, \'run-app\', \'--suite\', [string]$gw.tokenFetch.suite, \'--app\', [string]$gw.tokenFetch.app, \'--\') + @($gw.tokenFetch.args)',
    '          $rawOut = & $nodeExe @fetchArgs 2>$null',
    '          if ($LASTEXITCODE -eq 0 -and $rawOut) {',
    '            $fetched = (($rawOut | Select-Object -Last 1) -as [string]).Trim()',
    '          }',
    '        } catch {}',
    '      }',
    '      if (-not $fetched) {',
    '        Write-Host "  [2/5] Prompting for Gateway bearer token for namespace \'$ns\' (input masked)..."',
    '        $sec = Read-Host "Paste the Gateway bearer token for \'$ns\' (masked)" -AsSecureString',
    '        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)',
    '        try { $fetched = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim() }',
    '        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }',
    '      }',
    '      if (-not $fetched) { throw \'Gateway bearer token is required to configure gateway-connector.json.\' }',
    '      [System.IO.File]::WriteAllText($tokFile, $fetched, [System.Text.Encoding]::ASCII)',
    '    } else {',
    '      Write-Host "  [2/5] Preserving existing local Gateway token at $tokFile."',
    '    }',
    '',
    '    Write-Host "  [3/5] Merging gateway-connector.json for \'$MachineId\' (namespace \'$ns\')..."',
    '    & $nodeExe $helperPath write-connector $SpecBase64 $MachineId $nodeExe $dispatchPath $tokFile $connCfgPath $env:LOCALAPPDATA',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to write gateway-connector.json.\' }',
    '  } else {',
    '    Write-Host \'  [2-3/5] No Gateway connector declared in bootstrap spec; skipping.\'',
    '  }',
    '',
    '  # 4. Ensure local SSH client Ed25519 keypair exists (handling missing/orphaned key files) and publish non-secret receipt.',
    '  Write-Host \'  [4/5] Ensuring local SSH client keypair and publishing non-secret bootstrap receipt...\'',
    '  $keyDir = Join-Path $HOME \'.gateway-ssh-mesh\\config\'',
    '  $keyPath = Join-Path $keyDir \'client_ed25519\'',
    '  $pubPath = "$keyPath.pub"',
    '  $hasPriv = Test-Path $keyPath',
    '  $hasPub = Test-Path $pubPath',
    '  if ($hasPub -and -not $hasPriv) {',
    '    throw "Orphaned SSH public key at $pubPath without matching private key at $keyPath. Remove or restore the keypair before re-running bootstrap."',
    '  }',
    '  if (-not $hasPriv -or -not $hasPub) {',
    '    New-Item -ItemType Directory -Path $keyDir -Force | Out-Null',
    '    $sshKeygen = Resolve-Exe \'ssh-keygen\' @("$env:SystemRoot\\System32\\OpenSSH\\ssh-keygen.exe")',
    '    if (-not $sshKeygen) { throw \'OpenSSH ssh-keygen is required to manage the local client SSH keypair.\' }',
    '    if ($hasPriv -and -not $hasPub) {',
    '      $derivedPub = (& $sshKeygen -y -f $keyPath | Out-String).Trim()',
    '      if ($LASTEXITCODE -ne 0 -or -not $derivedPub) { throw "ssh-keygen -y failed to derive public key from $keyPath." }',
    '      [System.IO.File]::WriteAllText($pubPath, "$derivedPub`n", [System.Text.Encoding]::ASCII)',
    '    } else {',
    '      & $sshKeygen -t ed25519 -N \'""\' -f $keyPath -C "$env:USERNAME@$env:COMPUTERNAME" | Out-Null',
    '      if ($LASTEXITCODE -ne 0) { throw "ssh-keygen failed with exit code $LASTEXITCODE." }',
    '    }',
    '  }',
    '  $pubKey = if (Test-Path $pubPath) { (Get-Content $pubPath -Raw).Trim() } else { \'\' }',
    '  if (-not $pubKey) { throw "Expected non-empty SSH public key at $pubPath." }',
    '',
    '  $syncRoot = $null',
    '  if ($env:APERTURE_SYNC_ROOT -and (Test-Path $env:APERTURE_SYNC_ROOT)) {',
    '    $syncRoot = $env:APERTURE_SYNC_ROOT',
    '  }',
    '  if (-not $syncRoot -and $PSScriptRoot -and (Split-Path $PSScriptRoot -Leaf) -eq \'scripts\') {',
    '    $syncRoot = Split-Path $PSScriptRoot -Parent',
    '  }',
    '  if (-not $syncRoot) {',
    '    foreach ($k in @(\'OneDriveCommercial\', \'OneDrive\', \'OneDriveConsumer\')) {',
    '      $v = [Environment]::GetEnvironmentVariable($k)',
    '      if ($v -and (Test-Path (Join-Path $v \'Apps\\Aperture\'))) { $syncRoot = Join-Path $v \'Apps\\Aperture\'; break }',
    '    }',
    '  }',
    '  if ($syncRoot) {',
    '    & $nodeExe $helperPath write-maintenance-sync-root $maintCfgPath $syncRoot $MachineId',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to persist syncRoot in maintenance.json.\' }',
    '    $receiptPath = Join-Path $syncRoot "state\\$MachineId\\bootstrap.json"',
    '    & $nodeExe $helperPath write-receipt $receiptPath $MachineId $pubKey',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to write bootstrap receipt.\' }',
    '  } else {',
    '    & $nodeExe $helperPath write-maintenance-identity $maintCfgPath $MachineId',
    '    if ($LASTEXITCODE -ne 0) { throw \'Failed to persist machineId in maintenance.json.\' }',
    '  }',
    '',
    '  # 5. Start Switchframe Supervisor and verify exit code.',
    '  Write-Host \'  [5/5] Starting Switchframe Supervisor...\'',
    '  & $nodeExe $dispatchPath start-supervisor --root $sfRoot | Out-Null',
    '  if ($LASTEXITCODE -ne 0) { throw "Switchframe start-supervisor failed with exit code $LASTEXITCODE." }',
    '} finally {',
    '  Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue',
    '}',
    '',
    'Write-Host \'\'',
    'Write-Host "==> Bootstrap complete for \'$MachineId\'!" -ForegroundColor Green',
    'Write-Host \'Next step: run aperture maintain in a normal shell to drain queued elevated tasks in a single UAC prompt.\' -ForegroundColor Yellow',
    '',
  ];
  const script = lines.join('\r\n');
  assertBootstrapScriptSafe(script, 'bootstrap-windows.ps1');
  return script;
}

export function renderPosixBootstrapScript(spec) {
  validateSpecForRender(spec);
  const specB64 = encodeSpecBase64(spec);
  const helperB64 = encodeHelperBase64();
  const suiteList = Object.keys(spec.suites).join(', ');
  const lines = [
    '#!/usr/bin/env bash',
    '# Idempotent, secret-free macOS/Linux bootstrap for Switchframe + ' + suiteList,
    '# Generated by `aperture gantry bootstrap-scripts emit`.',
    'set -euo pipefail',
    '',
    'MACHINE_ID=""',
    'while [[ $# -gt 0 ]]; do',
    '  case "$1" in',
    '    --machine) MACHINE_ID="${2:-}"; shift 2 ;;',
    '    *) echo "Usage: bootstrap-posix.sh [--machine <machineId>]" >&2; exit 2 ;;',
    '  esac',
    'done',
    '',
    `SPEC_B64='${specB64}'`,
    `HELPER_B64='${helperB64}'`,
    'NODE_EXE="$(command -v node || true)"',
    'GIT_EXE="$(command -v git || true)"',
    'if [[ -z "$NODE_EXE" ]]; then echo "Node.js (v22+) is required on PATH." >&2; exit 1; fi',
    'if [[ -z "$GIT_EXE" ]]; then echo "Git is required on PATH." >&2; exit 1; fi',
    '',
    'SF_ROOT="$HOME/.aperture/switchframe"',
    'SF_BIN_DIR="$HOME/.aperture/bin"',
    'SUITE_ROOT_BASE="$HOME/.local/share"',
    'EXISTING_CFG="$SF_ROOT/config.json"',
    'DISPATCH_PATH="$SF_ROOT/bin/dispatch.mjs"',
    'AP_DATA="$SUITE_ROOT_BASE/aperture-harness/data"',
    'AP_CONN="$SUITE_ROOT_BASE/aperture-harness/state/gateway-connector"',
    'CONN_CFG="$AP_CONN/gateway-connector.json"',
    '',
    'TMP_DIR="$(mktemp -d)"',
    'trap \'rm -rf "$TMP_DIR"\' EXIT',
    'HELPER_PATH="$TMP_DIR/helper.cjs"',
    '"$NODE_EXE" -e \'const fs=require("fs");fs.writeFileSync(process.argv[1],Buffer.from(process.argv[2],"base64"));\' "$HELPER_PATH" "$HELPER_B64"',
    '',
    '# Preflight: validate existing state schemas and refuse cross-fleet namespace conflicts before mutating anything.',
    '"$NODE_EXE" "$HELPER_PATH" preflight "$SPEC_B64" "$EXISTING_CFG" "$CONN_CFG"',
    '',
    'MAINT_CFG="$HOME/.aperture/maintenance.json"',
    'if [[ -z "$MACHINE_ID" ]]; then',
    '  MACHINE_ID="$("$NODE_EXE" "$HELPER_PATH" resolve-machine-id "$EXISTING_CFG" "$CONN_CFG" "$MAINT_CFG")"',
    'fi',
    'if [[ -z "$MACHINE_ID" ]]; then',
    '  RAW_HOST="$(hostname -s 2>/dev/null || hostname)"',
    '  MACHINE_ID="$(printf \'%s\' "$RAW_HOST" | tr \'[:upper:]\' \'[:lower:]\' | sed -E \'s/[^a-z0-9._-]+/-/g; s/^-+//; s/-+$//\')"',
    'fi',
    'if [[ ! "$MACHINE_ID" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]]; then',
    '  echo "Invalid machineId: $MACHINE_ID" >&2; exit 1',
    'fi',
    '',
    'echo "==> Bootstrapping Switchframe & Aperture suites for \'$MACHINE_ID\'..."',
    'PROD_REPO="$("$NODE_EXE" "$HELPER_PATH" product-field "$SPEC_B64" repo)"',
    'PROD_BRANCH="$("$NODE_EXE" "$HELPER_PATH" product-field "$SPEC_B64" branch)"',
    '',
    'if [[ ! -f "$DISPATCH_PATH" ]]; then',
    '  echo "  [1/5] Fetching Switchframe manager and running bootstrap..."',
    '  TMP_CFG="$TMP_DIR/config.json"',
    '  "$NODE_EXE" "$HELPER_PATH" write-sf-config "$SPEC_B64" "$MACHINE_ID" "$EXISTING_CFG" "$TMP_CFG" "$SUITE_ROOT_BASE"',
    '  "$GIT_EXE" clone --depth 1 --branch "$PROD_BRANCH" "$PROD_REPO" "$TMP_DIR/switchframe"',
    '  "$NODE_EXE" "$TMP_DIR/switchframe/runtime/cli.mjs" bootstrap "$TMP_CFG" --root "$SF_ROOT"',
    'else',
    '  echo "  [1/5] Switchframe already installed; merging config atomically and reconciling suites..."',
    '  "$NODE_EXE" "$HELPER_PATH" write-sf-config "$SPEC_B64" "$MACHINE_ID" "$EXISTING_CFG" "$EXISTING_CFG" "$SUITE_ROOT_BASE"',
    '  "$NODE_EXE" "$DISPATCH_PATH" reconcile --root "$SF_ROOT"',
    'fi',
    '',
    'export PATH="$SF_BIN_DIR:$PATH"',
    '',
    'HAS_GW="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway?"1":"0");\' "$SPEC_B64")"',
    'if [[ "$HAS_GW" == "1" ]]; then',
    '  mkdir -p "$AP_DATA" "$AP_CONN"',
    '  GW_NS="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway.namespace);\' "$SPEC_B64")"',
    '  TOK_NAME="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway.auth.tokenFileName);\' "$SPEC_B64")"',
    '  TOK_FILE="$AP_DATA/$TOK_NAME"',
    '  if [[ ! -s "$TOK_FILE" ]]; then',
    '    FETCHED=""',
    '    TF_SUITE="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway.tokenFetch?.suite||"");\' "$SPEC_B64")"',
    '    if [[ -n "$TF_SUITE" ]]; then',
    '      echo "  [2/5] Fetching Gateway bearer token via suite helper..."',
    '      FETCHED="$("$NODE_EXE" -e \'const cp=require("child_process");const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));const tf=s.gateway.tokenFetch;const r=cp.spawnSync(process.execPath,[process.argv[2],"run-app","--suite",tf.suite,"--app",tf.app,"--",...(tf.args||[])],{encoding:"utf8"});if(r.status===0&&r.stdout){const lines=r.stdout.trim().split(/\\r?\\n/);console.log(lines[lines.length-1].trim());}\' "$SPEC_B64" "$DISPATCH_PATH" || true)"',
    '    fi',
    '    if [[ -z "$FETCHED" ]]; then',
    '      read -r -s -p "Paste Gateway bearer token for \'$GW_NS\' (masked): " FETCHED',
    '      echo ""',
    '    fi',
    '    if [[ -z "$FETCHED" ]]; then echo "Gateway bearer token is required." >&2; exit 1; fi',
    '    ( umask 077; printf \'%s\' "$FETCHED" > "$TOK_FILE" )',
    '  else',
    '    echo "  [2/5] Preserving existing local Gateway token at $TOK_FILE."',
    '  fi',
    '  echo "  [3/5] Merging gateway-connector.json for \'$MACHINE_ID\' (namespace \'$GW_NS\')..."',
    '  "$NODE_EXE" "$HELPER_PATH" write-connector "$SPEC_B64" "$MACHINE_ID" "$NODE_EXE" "$DISPATCH_PATH" "$TOK_FILE" "$CONN_CFG" "$SUITE_ROOT_BASE"',
    'else',
    '  echo "  [2-3/5] No Gateway connector declared in bootstrap spec; skipping."',
    'fi',
    '',
    'echo "  [4/5] Ensuring local SSH client keypair and publishing non-secret bootstrap receipt..."',
    'KEY_DIR="$HOME/.gateway-ssh-mesh/config"',
    'KEY_PATH="$KEY_DIR/client_ed25519"',
    'if [[ -f "$KEY_PATH.pub" && ! -f "$KEY_PATH" ]]; then',
    '  echo "Orphaned SSH public key at $KEY_PATH.pub without matching private key at $KEY_PATH." >&2',
    '  exit 1',
    'fi',
    'if [[ ! -f "$KEY_PATH" || ! -f "$KEY_PATH.pub" ]]; then',
    '  mkdir -p "$KEY_DIR"',
    '  if ! command -v ssh-keygen >/dev/null 2>&1; then',
    '    echo "OpenSSH ssh-keygen is required to manage the local client SSH keypair." >&2',
    '    exit 1',
    '  fi',
    '  if [[ -f "$KEY_PATH" && ! -f "$KEY_PATH.pub" ]]; then',
    '    ssh-keygen -y -f "$KEY_PATH" > "$KEY_PATH.pub"',
    '  else',
    '    ssh-keygen -t ed25519 -N "" -f "$KEY_PATH" -C "${USER:-user}@$(hostname)" >/dev/null',
    '  fi',
    'fi',
    'PUB_KEY="$(tr -d \'\\r\\n\' < "$KEY_PATH.pub")"',
    'if [[ -z "$PUB_KEY" ]]; then echo "Expected non-empty SSH public key at $KEY_PATH.pub." >&2; exit 1; fi',
    'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
    'SYNC_ROOT=""',
    'if [[ -n "${APERTURE_SYNC_ROOT:-}" && -d "${APERTURE_SYNC_ROOT}" ]]; then SYNC_ROOT="$APERTURE_SYNC_ROOT"; fi',
    'if [[ -z "$SYNC_ROOT" && "$(basename "$SCRIPT_DIR")" == "scripts" ]]; then SYNC_ROOT="$(dirname "$SCRIPT_DIR")"; fi',
    'if [[ -n "$SYNC_ROOT" ]]; then',
    '  "$NODE_EXE" "$HELPER_PATH" write-maintenance-sync-root "$MAINT_CFG" "$SYNC_ROOT" "$MACHINE_ID"',
    '  "$NODE_EXE" "$HELPER_PATH" write-receipt "$SYNC_ROOT/state/$MACHINE_ID/bootstrap.json" "$MACHINE_ID" "$PUB_KEY"',
    'else',
    '  "$NODE_EXE" "$HELPER_PATH" write-maintenance-identity "$MAINT_CFG" "$MACHINE_ID"',
    'fi',
    '',
    'echo "  [5/5] Starting Switchframe Supervisor..."',
    '"$NODE_EXE" "$DISPATCH_PATH" start-supervisor --root "$SF_ROOT" >/dev/null',
    'echo ""',
    'echo "==> Bootstrap complete for \'$MACHINE_ID\'!"',
    'echo \'Next step: run aperture maintain in a normal shell to drain queued elevated tasks with at most one sudo prompt.\'',
    '',
  ];
  const script = lines.join('\n');
  assertBootstrapScriptSafe(script, 'bootstrap-posix.sh');
  return script;
}

const MANAGED_BOOTSTRAP_SCRIPTS = Object.freeze(['bootstrap-windows.ps1', 'bootstrap-posix.sh']);

export function emitBootstrapScripts({
  syncRoot,
  spec,
  platforms = ['win32', 'posix'],
  dryRun = false,
} = {}) {
  if (!syncRoot || typeof syncRoot !== 'string') {
    throw new Error('A valid syncRoot directory is required to emit bootstrap scripts');
  }
  const SUPPORTED_PLATFORMS = new Set(['win32', 'posix']);
  if (!Array.isArray(platforms) || platforms.length === 0) {
    throw new Error('platforms must be a non-empty array containing win32 and/or posix');
  }
  const normalizedPlatforms = [...new Set(platforms)];
  for (const p of normalizedPlatforms) {
    if (!SUPPORTED_PLATFORMS.has(p)) {
      throw new Error(`Unsupported bootstrap script platform: "${p}" (supported: win32, posix)`);
    }
  }
  validateSpecForRender(spec);
  const resolvedRoot = resolve(syncRoot);
  const scriptsDir = resolveContainedPath(resolvedRoot, 'scripts');
  const manifestPath = resolveContainedPath(scriptsDir, 'bootstrap-manifest.json');

  // Validate existing manifest BEFORE mutating any script files so breaking schemaVersion > 1 fails closed
  // and compatible N+1 extension fields are preserved across re-emits.
  let existingManifest = null;
  if (existsSync(manifestPath)) {
    assertNotSymlink(manifestPath);
    existingManifest = readVersionedState(manifestPath, { label: 'bootstrap-manifest.json' });
  }

  const rendered = {};
  if (normalizedPlatforms.includes('win32')) {
    rendered['bootstrap-windows.ps1'] = { content: renderWindowsBootstrapScript(spec), mode: null };
  }
  if (normalizedPlatforms.includes('posix')) {
    rendered['bootstrap-posix.sh'] = { content: renderPosixBootstrapScript(spec), mode: 0o755 };
  }

  const fileEntries = {};
  for (const [name, item] of Object.entries(rendered)) {
    const buf = Buffer.from(item.content, 'utf8');
    fileEntries[name] = {
      sha256: sha256Hex(buf),
      bytes: buf.length,
    };
  }

  const nextManifest = {
    schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    specSummary: {
      productRepo: spec.product.repo,
      productBranch: spec.product.branch || 'main',
      suites: Object.keys(spec.suites).sort(),
      loadoutRepo: spec.loadout?.source?.repo || null,
      gatewayNamespace: spec.gateway?.namespace || null,
      hasTokenFetch: Boolean(spec.gateway?.tokenFetch),
    },
    files: fileEntries,
  };
  const manifest = existingManifest
    ? mergeVersionedState(existingManifest, nextManifest, { schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION })
    : nextManifest;
  // Keep manifest.files exact to the newly emitted scripts while preserving top-level unknown fields.
  manifest.files = fileEntries;

  if (!dryRun) {
    assertNotSymlink(resolvedRoot);
    mkdirSync(scriptsDir, { recursive: true });
    assertNotSymlink(scriptsDir);
    for (const [name, item] of Object.entries(rendered)) {
      const dest = resolveContainedPath(scriptsDir, name);
      atomicWriteText(dest, item.content, { mode: item.mode });
    }
    // Remove any previously emitted managed platform script omitted from this emit so stale specs never linger.
    for (const managedName of MANAGED_BOOTSTRAP_SCRIPTS) {
      if (Object.prototype.hasOwnProperty.call(rendered, managedName)) continue;
      const stalePath = resolveContainedPath(scriptsDir, managedName);
      if (existsSync(stalePath)) {
        assertNotSymlink(stalePath);
        rmSync(stalePath, { force: true });
      }
    }
    writeVersionedStateAtomic(manifestPath, manifest, { schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION });
  }

  return {
    event: dryRun ? 'bootstrap-scripts-dry-run' : 'bootstrap-scripts-emitted',
    ok: true,
    syncRoot: resolvedRoot,
    scriptsDir,
    manifestPath,
    manifest,
  };
}

export function readBootstrapScriptsStatus(syncRoot) {
  if (!syncRoot || typeof syncRoot !== 'string') {
    return { ok: false, syncRoot: null, emitted: false, reason: 'sync-root-unavailable', files: {} };
  }
  const resolvedRoot = resolve(syncRoot);
  const scriptsDir = join(resolvedRoot, 'scripts');
  const manifestPath = join(scriptsDir, 'bootstrap-manifest.json');
  if (!existsSync(manifestPath)) {
    return { ok: true, syncRoot: resolvedRoot, emitted: false, manifestPath, files: {} };
  }
  const manifest = readVersionedState(manifestPath, { label: 'bootstrap-manifest.json' });
  const files = {};
  let allMatch = true;
  for (const [name, meta] of Object.entries(manifest.files || {})) {
    const full = resolveContainedPath(scriptsDir, name);
    if (!existsSync(full)) {
      files[name] = { exists: false, matchesManifest: false, expectedSha256: meta.sha256, actualSha256: null };
      allMatch = false;
      continue;
    }
    assertNotSymlink(full);
    const actualSha256 = sha256Hex(readFileSync(full));
    const matches = actualSha256 === meta.sha256;
    if (!matches) allMatch = false;
    files[name] = { exists: true, matchesManifest: matches, expectedSha256: meta.sha256, actualSha256 };
  }
  // Flag any managed bootstrap script lingering on disk outside manifest.files as out-of-sync!
  for (const managedName of MANAGED_BOOTSTRAP_SCRIPTS) {
    if (Object.prototype.hasOwnProperty.call(files, managedName)) continue;
    const lingering = resolveContainedPath(scriptsDir, managedName);
    if (existsSync(lingering)) {
      assertNotSymlink(lingering);
      allMatch = false;
      files[managedName] = { exists: true, matchesManifest: false, untracked: true, expectedSha256: null, actualSha256: sha256Hex(readFileSync(lingering)) };
    }
  }
  return {
    ok: allMatch,
    syncRoot: resolvedRoot,
    emitted: true,
    inSync: allMatch,
    generatedAt: manifest.generatedAt || null,
    specSummary: manifest.specSummary || null,
    manifestPath,
    files,
  };
}

export function readBootstrapReceipts(syncRoot) {
  if (!syncRoot || typeof syncRoot !== 'string') {
    return { ok: false, syncRoot: null, receipts: [] };
  }
  const resolvedRoot = resolve(syncRoot);
  const stateDir = join(resolvedRoot, 'state');
  if (!existsSync(stateDir)) {
    return { ok: true, syncRoot: resolvedRoot, receipts: [] };
  }
  const receipts = [];
  for (const entry of readdirSync(stateDir).sort()) {
    let validId;
    try { validId = assertValidMachineId(entry); } catch { continue; }
    const hostDir = join(stateDir, validId);
    const dirSt = lstatSync(hostDir, { throwIfNoEntry: false });
    if (!dirSt || !dirSt.isDirectory() || dirSt.isSymbolicLink()) continue;
    const receiptPath = join(hostDir, 'bootstrap.json');
    const fileSt = lstatSync(receiptPath, { throwIfNoEntry: false });
    if (!fileSt || !fileSt.isFile() || fileSt.isSymbolicLink()) continue;
    try {
      const raw = readFileSync(receiptPath, 'utf8');
      assertBootstrapScriptSafe(raw, `bootstrap receipt (${validId})`);
      const parsed = readVersionedState(receiptPath, { label: `bootstrap receipt (${validId})` });
      // Re-validate AFTER JSON decoding so Unicode-escaped secrets or private keys cannot bypass the raw guard.
      assertObjectHasNoLiteralSecrets(parsed, `bootstrap receipt (${validId})`);
      assertBootstrapScriptSafe(JSON.stringify(parsed), `bootstrap receipt (${validId})`);
      const sshPublicKey = typeof parsed.sshPublicKey === 'string' ? parsed.sshPublicKey.trim() : '';
      if (sshPublicKey && !SAFE_PUBKEY_RE.test(sshPublicKey)) {
        throw new Error(`Invalid sshPublicKey format in bootstrap receipt (${validId})`);
      }
      receipts.push({
        machineId: typeof parsed.machineId === 'string' ? parsed.machineId : validId,
        computerName: typeof parsed.computerName === 'string' ? parsed.computerName : null,
        platform: typeof parsed.platform === 'string' ? parsed.platform : null,
        sshPublicKey,
        bootstrappedAt: typeof parsed.bootstrappedAt === 'string' ? parsed.bootstrappedAt : null,
        path: receiptPath,
      });
    } catch (err) {
      receipts.push({ machineId: validId, error: err.message, path: receiptPath });
    }
  }
  return { ok: receipts.every(r => !r.error), syncRoot: resolvedRoot, receipts };
}
