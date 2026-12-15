import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, randomBytes, verify as cryptoVerify } from 'node:crypto';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync,
  renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson, generateAdminKeyPair, signAdminGrant } from './auth.mjs';
import { assertValidName } from './protocol.mjs';

// Local-Desktop UAC / Elevation Admin Grant Broker for Aperture Gateway.
//
// Security model:
// - The Ed25519 admin signing private key lives inside an Administrator-owned,
//   Administrator-only NTFS directory (%ProgramData%\Aperture\Gateway\admin-keys\private\)
//   on Windows (or /etc/aperture-gateway/admin-keys/private/ mode 0700 root on POSIX).
// - Ownership & ACLs are locked BEFORE the private key bytes are ever written, so a
//   standard user never receives CREATOR OWNER WRITE_DAC rights.
// - Elevated UAC workers communicate through a cryptographically random JSON request/result
//   pair in a private user-only state directory with strict Win32 CommandLineToArgvW quoting
//   (preventing PowerShell 5.1 Start-Process space-splitting & argument injection).

const SAFE_OS_ENV_KEYS = [
  'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE',
  'ProgramData', 'ProgramFiles', 'ProgramFiles(x86)', 'TEMP', 'TMP',
  'USERNAME', 'USERDOMAIN', 'COMPUTERNAME', 'HOME', 'XDG_RUNTIME_DIR',
];
const PRINCIPAL_RE = /^[^\s\u0000-\u001f\u007f]{1,256}$/u;
const TARGET_RE = /^(?:\*|[a-z0-9][a-z0-9._-]{0,63})$/iu;

function minimalEnv(extraPath = []) {
  const env = {};
  for (const k of SAFE_OS_ENV_KEYS) {
    if (typeof process.env[k] === 'string' && process.env[k]) env[k] = process.env[k];
  }
  const sysPath = process.platform === 'win32'
    ? [join(env.SYSTEMROOT || 'C:\\Windows', 'System32'), env.SYSTEMROOT || 'C:\\Windows', join(env.SYSTEMROOT || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0')]
    : ['/usr/local/bin', '/usr/bin', '/bin'];
  env.PATH = [...extraPath.filter(Boolean), ...sysPath].join(process.platform === 'win32' ? ';' : ':');
  return env;
}

export function assertValidPrincipal(principal) {
  if (typeof principal !== 'string' || !PRINCIPAL_RE.test(principal)) {
    throw new Error(`Invalid principal (must be non-empty with no whitespace/control chars): "${principal}"`);
  }
  return principal;
}

export function assertValidAdminTarget(targetMachine) {
  if (typeof targetMachine !== 'string' || !TARGET_RE.test(targetMachine)) {
    throw new Error(`Invalid admin target machine: "${targetMachine}"`);
  }
  return targetMachine;
}

export function win32QuoteArg(arg) {
  const s = String(arg);
  if (s.length > 0 && !/[\s"]/u.test(s)) return s;
  return `"${s.replace(/(\\*)"/gu, '$1$1\\"').replace(/(\\+)$/gu, '$1$1')}"`;
}

export function isWindowsAdmin() {
  if (process.platform !== 'win32') return process.getuid?.() === 0;
  const r = spawnSync('powershell.exe', [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
    '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)',
  ], { env: minimalEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 10_000 });
  return !r.error && r.status === 0 && r.stdout.trim().toLowerCase() === 'true';
}

export function defaultAdminKeyDir() {
  if (process.platform === 'win32') {
    return join(process.env.ProgramData || 'C:\\ProgramData', 'Aperture', 'Gateway', 'admin-keys');
  }
  return '/etc/aperture-gateway/admin-keys';
}

export function defaultGrantCacheDir(runtimeDir = null) {
  if (runtimeDir) return join(resolve(runtimeDir), 'admin-grants');
  if (process.platform === 'win32') {
    const base = process.env.LOCALAPPDATA || homedir();
    return join(base, '.aperture', 'gateway', 'admin-grants');
  }
  const base = process.env.XDG_RUNTIME_DIR || join(homedir(), '.local', 'state');
  return join(base, 'aperture-gateway', 'admin-grants');
}

function defaultPrivateUacExchangeDir() {
  if (process.platform === 'win32') {
    const base = process.env.LOCALAPPDATA || homedir();
    return join(base, '.aperture', 'gateway', 'uac-ipc');
  }
  const base = process.env.XDG_RUNTIME_DIR || join(homedir(), '.local', 'state');
  return join(base, 'aperture-gateway', 'uac-ipc');
}

export function adminKeyPaths(keyDir, keyId = 'default') {
  assertValidName(keyId, 'keyId');
  const dir = resolve(keyDir);
  const privateDir = join(dir, 'private');
  return {
    dir,
    privateDir,
    privatePath: join(privateDir, `${keyId}.pem`),
    publicPath: join(dir, `${keyId}.pub.pem`),
  };
}

function grantCacheKey({ namespace = 'default', keyId = 'default', principal, targetMachine }) {
  return createHash('sha256')
    .update(JSON.stringify({ namespace, keyId, principal, targetMachine }))
    .digest('hex')
    .slice(0, 24);
}

function assertNotSymlink(path) {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (st && st.isSymbolicLink()) {
    throw new Error(`Refusing to operate on symlink/reparse point: ${path}`);
  }
}

function atomicWriteJson(targetPath, value, mode = 0o600) {
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertNotSymlink(dir);
  assertNotSymlink(targetPath);
  const tmp = `${targetPath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
  try {
    writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode, flag: 'wx' });
    renameSync(tmp, targetPath);
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

export function lockWindowsAdminDirectoryAcl(targetDir) {
  if (process.platform !== 'win32') return { locked: false, reason: 'non-windows' };
  mkdirSync(targetDir, { recursive: true });
  const own = spawnSync('icacls.exe', [targetDir, '/setowner', '*S-1-5-32-544'], {
    env: minimalEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 15_000,
  });
  if (own.error || own.status !== 0) {
    throw new Error(`Failed to set Administrators owner on ${targetDir}: ${(own.stderr || own.stdout || own.error?.message || '').trim()}`);
  }
  const acl = spawnSync('icacls.exe', [
    targetDir,
    '/inheritance:r',
    '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)',
    '/grant:r', '*S-1-5-18:(OI)(CI)(F)',
  ], { env: minimalEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 15_000 });
  if (acl.error || acl.status !== 0) {
    throw new Error(`Failed to lock NTFS ACL on ${targetDir}: ${(acl.stderr || acl.stdout || acl.error?.message || '').trim()}`);
  }
  return { locked: true, owner: 'BUILTIN\\Administrators', principals: ['BUILTIN\\Administrators', 'NT AUTHORITY\\SYSTEM'] };
}

export function initAdminKeyDirect({ keyDir = defaultAdminKeyDir(), keyId = 'default', force = false, lockAcl = false } = {}) {
  const paths = adminKeyPaths(keyDir, keyId);
  if (!force && existsSync(paths.privatePath)) {
    throw new Error(`Admin key "${keyId}" already exists at ${paths.privatePath} (pass --force to rotate)`);
  }
  mkdirSync(paths.dir, { recursive: true });
  mkdirSync(paths.privateDir, { recursive: true, mode: 0o700 });

  // Lock directory ownership & ACLs BEFORE writing the private key bytes (zero TOCTOU exposure)!
  let acl;
  if (lockAcl && process.platform === 'win32') {
    acl = lockWindowsAdminDirectoryAcl(paths.privateDir);
  } else {
    if (process.platform !== 'win32') {
      try { chmodSync(paths.privateDir, 0o700); } catch {}
    }
    acl = { locked: process.platform !== 'win32', mode: lockAcl ? 'posix-0700' : 'unprivileged-dir' };
  }

  const pair = generateAdminKeyPair();
  try {
    writeFileSync(paths.privatePath, pair.privateKeyPem, { mode: 0o600 });
    if (process.platform !== 'win32') {
      try { chmodSync(paths.privatePath, 0o600); } catch {}
    }
    writeFileSync(paths.publicPath, pair.publicKeyPem, { mode: 0o644 });
  } catch (err) {
    try { rmSync(paths.privatePath, { force: true }); } catch {}
    throw err;
  }

  const fingerprint = createHash('sha256').update(pair.publicKeyPem).digest('hex').slice(0, 16);
  return {
    event: 'admin-key-initialized',
    keyId,
    keyDir: paths.dir,
    publicPath: paths.publicPath,
    fingerprint,
    publicKeyPem: pair.publicKeyPem,
    acl,
  };
}

function runWindowsUacWorker(commandName, requestPayload) {
  if (process.platform !== 'win32') {
    throw new Error('Windows UAC elevation is only available on Windows');
  }
  const exchangeDir = defaultPrivateUacExchangeDir();
  mkdirSync(exchangeDir, { recursive: true, mode: 0o700 });
  assertNotSymlink(exchangeDir);

  const nonce = randomBytes(16).toString('hex');
  const reqFile = join(exchangeDir, `req-${nonce}.json`);
  const resFile = join(exchangeDir, `res-${nonce}.json`);

  atomicWriteJson(reqFile, requestPayload, 0o600);
  try {
    const cliPath = resolve(dirname(fileURLToPath(import.meta.url)), 'cli.mjs');
    const nodeExe = process.execPath;
    const rawCmdLine = [cliPath, commandName, '--uac-request', reqFile, '--uac-result', resFile]
      .map(win32QuoteArg)
      .join(' ');
    const psQuote = s => `'${String(s).replaceAll("'", "''")}'`;
    const script = `
      $ErrorActionPreference = 'Stop'
      $p = Start-Process -FilePath ${psQuote(nodeExe)} -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList ${psQuote(rawCmdLine)}
      [pscustomobject]@{ exitCode = [int]$p.ExitCode } | ConvertTo-Json -Compress
    `;
    const enc = Buffer.from(script, 'utf16le').toString('base64');
    const r = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', enc], {
      env: minimalEnv([dirname(nodeExe)]),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: 120_000,
    });
    if (r.error || r.status !== 0) {
      const detail = (r.stderr || r.error?.message || '').trim();
      const canceled = /canceled by the user|1223/iu.test(detail);
      throw new Error(canceled ? 'Local-desktop UAC elevation was canceled by the operator' : `UAC elevation failed: ${detail}`);
    }
    const meta = JSON.parse(r.stdout.trim());
    if (meta.exitCode !== 0 || !existsSync(resFile)) {
      throw new Error(`Elevated helper failed (exit ${meta.exitCode}) without producing a verified result`);
    }
    assertNotSymlink(resFile);
    return JSON.parse(readFileSync(resFile, 'utf8'));
  } finally {
    try { rmSync(reqFile, { force: true }); } catch {}
    try { rmSync(resFile, { force: true }); } catch {}
  }
}

export function initAdminKey({
  keyDir = defaultAdminKeyDir(),
  keyId = 'default',
  force = false,
  allowUac = true,
  lockAcl = null,
} = {}) {
  assertValidName(keyId, 'keyId');
  const isSystemDir = resolve(keyDir).toLowerCase() === resolve(defaultAdminKeyDir()).toLowerCase();
  const shouldLockAcl = lockAcl !== null ? Boolean(lockAcl) : isSystemDir;

  // On Windows, NEVER create system-dir private keys unprivileged (would give standard user CREATOR OWNER WRITE_DAC!).
  if (process.platform === 'win32' && (isSystemDir || shouldLockAcl) && !isWindowsAdmin()) {
    if (!allowUac) {
      throw new Error('Initializing an ACL-locked system admin key requires Administrator elevation (UAC disabled)');
    }
    return runWindowsUacWorker('_elevated-init-admin-key', {
      keyDir: resolve(keyDir),
      keyId,
      force: Boolean(force),
    });
  }
  return initAdminKeyDirect({ keyDir, keyId, force, lockAcl: shouldLockAcl });
}

export function readCachedAdminGrant({
  cacheDir = defaultGrantCacheDir(),
  namespace = 'default',
  keyId = null,
  principal = null,
  targetMachine,
  publicKeyPem = null,
  keyDir = null,
  allowWildcard = true,
  minRemainingSec = 15,
  nowMs = Date.now(),
}) {
  if (!existsSync(cacheDir)) return null;
  const candidateIds = [];
  if (principal && keyId) {
    candidateIds.push(grantCacheKey({ namespace, keyId, principal, targetMachine }));
    if (allowWildcard && targetMachine !== '*') candidateIds.push(grantCacheKey({ namespace, keyId, principal, targetMachine: '*' }));
  } else {
    for (const entry of readdirSync(cacheDir).sort()) {
      if (entry.endsWith('.json')) candidateIds.push(entry.slice(0, -5));
    }
  }

  let exactMatch = null;
  let wildcardMatch = null;

  for (const id of candidateIds) {
    const full = join(cacheDir, `${id}.json`);
    if (!existsSync(full)) continue;
    try {
      const record = JSON.parse(readFileSync(full, 'utf8'));
      const grant = record.grant || record;
      const p = grant?.payload;
      if (!p || p.kind !== 'admin-ssh-grant' || p.scope !== 'session' || typeof grant.signatureB64 !== 'string') continue;
      // Filter scope (namespace, keyId, principal, targetMachine) BEFORE any eviction or signature check!
      if ((record.namespace || 'default') !== namespace) continue;
      const grantKeyId = grant.keyId || 'default';
      if (keyId && grantKeyId !== keyId) continue;
      if (principal && p.principal !== principal) continue;
      const targetOk = p.targetMachine === targetMachine || (allowWildcard && p.targetMachine === '*');
      if (!targetOk) continue;

      const expMs = Date.parse(p.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs + minRemainingSec * 1000) {
        rmSync(full, { force: true });
        continue;
      }

      let verifyPem = publicKeyPem;
      if (!verifyPem && keyDir) {
        try {
          const pubPath = adminKeyPaths(keyDir, grantKeyId).publicPath;
          if (existsSync(pubPath)) verifyPem = readFileSync(pubPath, 'utf8');
        } catch { /* Ignore invalid keyId. */ }
      }
      if (verifyPem) {
        const valid = cryptoVerify(null, Buffer.from(canonicalJson(p), 'utf8'), createPublicKey(verifyPem), Buffer.from(grant.signatureB64, 'base64'));
        if (!valid) {
          rmSync(full, { force: true });
          continue;
        }
      }

      const hit = { path: full, grant, remainingSec: Math.floor((expMs - nowMs) / 1000) };
      if (p.targetMachine === targetMachine) {
        exactMatch = hit;
        break;
      }
      if (!wildcardMatch) wildcardMatch = hit;
    } catch {
      rmSync(full, { force: true });
    }
  }
  return exactMatch || wildcardMatch;
}

export function storeCachedAdminGrant({ cacheDir = defaultGrantCacheDir(), namespace = 'default', grant }) {
  if (!grant?.payload || grant.payload.scope !== 'session') return null;
  const id = grantCacheKey({
    namespace,
    keyId: grant.keyId || 'default',
    principal: grant.payload.principal,
    targetMachine: grant.payload.targetMachine,
  });
  const full = join(cacheDir, `${id}.json`);
  atomicWriteJson(full, {
    format: 1,
    namespace,
    storedAt: new Date().toISOString(),
    grant,
  }, 0o600);
  return full;
}

export function revokeCachedAdminGrants({ cacheDir = defaultGrantCacheDir(), namespace = null, targetMachine = null } = {}) {
  const removed = [];
  if (!existsSync(cacheDir)) return { event: 'admin-grants-revoked', removedCount: 0, removed };
  for (const entry of readdirSync(cacheDir)) {
    if (!entry.endsWith('.json')) continue;
    const full = join(cacheDir, entry);
    let matches = true;
    if (namespace || targetMachine) {
      try {
        const rec = JSON.parse(readFileSync(full, 'utf8'));
        const p = rec.grant?.payload || rec.payload;
        if (namespace && (rec.namespace || 'default') !== namespace) matches = false;
        if (targetMachine && p?.targetMachine !== targetMachine) matches = false;
      } catch { /* Remove unreadable cache entry too. */ }
    }
    if (matches) {
      rmSync(full, { force: true });
      removed.push(entry);
    }
  }
  return { event: 'admin-grants-revoked', removedCount: removed.length, removed };
}

export function requestAdminGrant({
  keyDir = defaultAdminKeyDir(),
  keyId = 'default',
  cacheDir = defaultGrantCacheDir(),
  namespace = 'default',
  principal,
  targetMachine,
  scope = 'single',
  ttlSec = 300,
  fresh = false,
  allowUac = true,
}) {
  assertValidName(keyId, 'keyId');
  assertValidPrincipal(principal);
  assertValidAdminTarget(targetMachine);
  const paths = adminKeyPaths(keyDir, keyId);
  const publicKeyPem = existsSync(paths.publicPath) ? readFileSync(paths.publicPath, 'utf8') : null;

  if (scope === 'session' && !fresh) {
    // Require exact targetMachine cache match when explicitly requesting a target-scoped grant.
    const hit = readCachedAdminGrant({ cacheDir, namespace, keyId, principal, targetMachine, publicKeyPem, allowWildcard: targetMachine === '*' });
    if (hit) {
      return { event: 'admin-grant-ready', cached: true, uacUsed: false, remainingSec: hit.remainingSec, cachePath: hit.path, grant: hit.grant };
    }
  }

  let grant = null;
  let uacUsed = false;
  try {
    const privateKeyPem = readFileSync(paths.privatePath, 'utf8');
    grant = signAdminGrant({ privateKeyPem, keyId, principal, targetMachine, scope, ttlSec });
  } catch (err) {
    const isPerm = err.code === 'EACCES' || err.code === 'EPERM';
    if (!isPerm) {
      if (err.code === 'ENOENT') throw new Error(`Admin signing key "${keyId}" not found at ${paths.privatePath}; run "gateway admin-init" first`);
      throw err;
    }
    if (!allowUac || process.platform !== 'win32') {
      throw new Error(`Admin signing key "${keyId}" requires elevation (UAC disabled or non-Windows host)`);
    }
    const signed = runWindowsUacWorker('_elevated-sign-grant', {
      keyDir: paths.dir,
      keyId,
      principal,
      targetMachine,
      scope,
      ttlSec,
    });
    grant = signed.grant;
    uacUsed = true;
  }

  let cachePath = null;
  if (scope === 'session') {
    cachePath = storeCachedAdminGrant({ cacheDir, namespace, grant });
  }
  return { event: 'admin-grant-ready', cached: false, uacUsed, cachePath, grant };
}
