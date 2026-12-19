import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync,
  realpathSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { homedir, hostname, tmpdir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildCleanEnv, findOciExecutable } from '../containers/manager.mjs';
import {
  defaultAdminKeyDir, initAdminKeyDirect, isWindowsAdmin, win32QuoteArg,
} from '../gateway/admin-broker.mjs';
import { emitSshConfigFragments } from '../gateway/ssh-config.mjs';
import {
  mergeVersionedState, readVersionedState, writeVersionedStateAtomic,
} from '../state-contract.mjs';
import { defaultSwitchframeConfigPath } from './fleet.mjs';

// Unified Sync-Backed Machine Setup & Maintenance Engine (`gantry maintain`).
//
// Realizes `visions/maintenance.md`:
// - Assumes a trusted operator file-sync root (OneDrive `<OneDrive>/Apps/Aperture` on Windows by
//   default, or an equivalent configured sync folder) with zero custom sync daemon.
// - Single-writer file layout prevents sync-conflict copies:
//     queues/_all/<taskId>.json          (enqueuer-written immutable task intents)
//     queues/<machineId>/<taskId>.json   (enqueuer-written per-machine intents)
//     scripts/<name>                     (trusted operator bootstrap/recovery scripts)
//     receipts/<machineId>/<taskId>.json (written exclusively by <machineId>)
//     state/<machineId>/status.json      (written exclusively by <machineId>)
// - Two-tier task model: strictly declarative idempotent handlers for standard setup/maintenance,
//   plus explicit hash-verified bootstrap/recovery scripts inside the trusted sync folder.
// - Two-lane execution: safe non-admin declarative tasks auto-drain hands-off in the background;
//   elevated/disruptive tasks and Switchframe sequenced gates accumulate and drain via one local
//   non-admin `gantry maintain` command with at most ONE batched UAC (Windows) or sudo (POSIX) prompt.

export const MAINTENANCE_SCHEMA_VERSION = 1;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_TASK_ID_RE = /^[a-z0-9][a-z0-9._-]{0,95}$/iu;
const SAFE_SHA256_RE = /^[a-f0-9]{64}$/u;
const SAFE_PUBKEY_RE = /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{16,}(?:\s+[^\r\n]{1,256})?$/u;
const PRIVATE_KEY_SENTINEL_RE = /-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?PRIVATE KEY-----/u;

export function assertValidMachineId(id) {
  if (typeof id !== 'string' || !SAFE_ID_RE.test(id)) {
    throw new Error(`Invalid machineId: "${id}"`);
  }
  return id;
}

export function assertValidTarget(target) {
  if (target === '_all') return '_all';
  return assertValidMachineId(target);
}

export function assertValidTaskId(id) {
  if (typeof id !== 'string' || !SAFE_TASK_ID_RE.test(id)) {
    throw new Error(`Invalid maintenance taskId: "${id}"`);
  }
  return id;
}

export function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

function assertNotSymlink(targetPath) {
  const st = lstatSync(targetPath, { throwIfNoEntry: false });
  if (st && st.isSymbolicLink()) {
    throw new Error(`Refusing symlink path in maintenance flow: ${targetPath}`);
  }
}

export function resolveContainedPath(baseDir, relPath) {
  if (typeof relPath !== 'string' || !relPath.trim() || /[\r\n\0]/u.test(relPath) || isAbsolute(relPath)) {
    throw new Error(`Invalid relative path: "${relPath}"`);
  }
  const normBase = resolve(baseDir);
  const full = resolve(normBase, relPath);
  const rel = relative(normBase, full);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Path escapes trusted root "${normBase}": "${relPath}"`);
  }
  return full;
}

function assertNoPrivateKeySecrets(value, label = 'maintenance task') {
  const raw = typeof value === 'string' ? value : JSON.stringify(value);
  if (PRIVATE_KEY_SENTINEL_RE.test(raw)) {
    throw new Error(`Refusing to write private key material into synced ${label}; keep private keys locked locally on-box`);
  }
}

export function defaultMaintenanceConfigPath({ homeDir = homedir() } = {}) {
  return join(homeDir, '.aperture', 'maintenance.json');
}

function listChildDirs(parentDir) {
  if (!existsSync(parentDir)) return [];
  const out = [];
  for (const name of readdirSync(parentDir)) {
    try {
      const st = lstatSync(join(parentDir, name));
      if (st.isDirectory() && !st.isSymbolicLink()) out.push(name);
    } catch { /* Skip inaccessible entries. */ }
  }
  return out;
}

function listChildFiles(parentDir) {
  if (!existsSync(parentDir)) return [];
  const out = [];
  for (const name of readdirSync(parentDir)) {
    try {
      const st = lstatSync(join(parentDir, name));
      if (st.isFile() && !st.isSymbolicLink()) out.push(name);
    } catch { /* Skip inaccessible entries. */ }
  }
  return out;
}

// Auto-discovers the operator's trusted sync root (`<OneDrive>/Apps/Aperture` on Windows by default)
// without spawning subprocesses, working cleanly even inside Switchframe's minimal job environment.
export function resolveSyncRoot({
  explicitRoot = null,
  env = process.env,
  homeDir = homedir(),
  platform = process.platform,
  configPath = null,
} = {}) {
  if (typeof explicitRoot === 'string' && explicitRoot.trim()) {
    return resolve(explicitRoot.trim());
  }
  const cfgPath = configPath || defaultMaintenanceConfigPath({ homeDir });
  if (existsSync(cfgPath)) {
    try {
      const cfg = readVersionedState(cfgPath, { label: 'maintenance.json' });
      if (typeof cfg.syncRoot === 'string' && cfg.syncRoot.trim()) {
        return resolve(cfg.syncRoot.trim());
      }
    } catch { /* Fall through to standard sync-root discovery. */ }
  }
  if (typeof env.APERTURE_SYNC_ROOT === 'string' && env.APERTURE_SYNC_ROOT.trim()) {
    return resolve(env.APERTURE_SYNC_ROOT.trim());
  }

  const candidates = [];
  for (const key of ['OneDriveCommercial', 'OneDrive', 'OneDriveConsumer']) {
    if (typeof env[key] === 'string' && env[key].trim()) {
      const p = resolve(env[key].trim());
      if (!candidates.includes(p)) candidates.push(p);
    }
  }
  if (platform === 'win32' && existsSync(homeDir)) {
    try {
      // Use lstatSync via listChildDirs because Windows OneDrive Cloud Files reparse points
      // report Dirent.isDirectory() === false in readdirSync({ withFileTypes: true }).
      const entries = listChildDirs(homeDir)
        .filter(name => /^OneDrive\s+-/iu.test(name) || /^OneDrive$/iu.test(name))
        .sort((a, b) => {
          const aBiz = /^OneDrive\s+-/iu.test(a) ? 0 : 1;
          const bBiz = /^OneDrive\s+-/iu.test(b) ? 0 : 1;
          return aBiz - bBiz || a.localeCompare(b);
        });
      for (const name of entries) {
        const p = join(homeDir, name);
        if (!candidates.includes(p)) candidates.push(p);
      }
    } catch { /* Ignore unreadable home directory. */ }
  } else if (platform === 'darwin' && existsSync(homeDir)) {
    const cloudStorage = join(homeDir, 'Library', 'CloudStorage');
    if (existsSync(cloudStorage)) {
      try {
        for (const name of listChildDirs(cloudStorage)) {
          if (/^OneDrive/iu.test(name)) candidates.push(join(cloudStorage, name));
        }
      } catch {}
    }
  }

  // Prefer a candidate that already contains `Apps/Aperture`, otherwise the first existing OneDrive root.
  for (const base of candidates) {
    const appDir = join(base, 'Apps', 'Aperture');
    if (existsSync(appDir)) return appDir;
  }
  for (const base of candidates) {
    if (existsSync(base)) return join(base, 'Apps', 'Aperture');
  }
  return null;
}

export function defaultConnectorConfigPath({ localAppData = process.env.LOCALAPPDATA, homeDir = homedir(), platform = process.platform } = {}) {
  if (platform === 'win32') {
    return join(localAppData || join(homeDir, 'AppData', 'Local'), 'aperture-harness', 'state', 'gateway-connector', 'gateway-connector.json');
  }
  return join(homeDir, '.local', 'share', 'aperture-harness', 'state', 'gateway-connector', 'gateway-connector.json');
}

export function resolveLocalMachineId({
  explicitMachineId = null,
  connectorConfigPath = null,
  switchframeConfigPath = null,
  osHostname = hostname(),
} = {}) {
  if (typeof explicitMachineId === 'string' && explicitMachineId.trim()) {
    return assertValidMachineId(explicitMachineId.trim());
  }
  const connPath = connectorConfigPath || defaultConnectorConfigPath();
  if (existsSync(connPath)) {
    try {
      const cfg = readVersionedState(connPath, { label: 'gateway-connector.json' });
      if (typeof cfg.machineId === 'string' && SAFE_ID_RE.test(cfg.machineId)) return cfg.machineId;
    } catch {}
  }
  const sfPath = switchframeConfigPath || defaultSwitchframeConfigPath();
  if (existsSync(sfPath)) {
    try {
      const cfg = readVersionedState(sfPath, { label: 'switchframe config.json' });
      if (typeof cfg.loadout?.machineId === 'string' && SAFE_ID_RE.test(cfg.loadout.machineId)) {
        return cfg.loadout.machineId;
      }
    } catch {}
  }
  const fallback = String(osHostname || 'local').toLowerCase().replace(/[^a-z0-9._-]/gu, '-').slice(0, 64);
  return assertValidMachineId(fallback || 'local');
}

export function computeTaskFingerprint(task) {
  const canonical = {
    schemaVersion: task.schemaVersion ?? 1,
    taskId: task.taskId,
    revision: task.revision ?? 1,
    target: task.target,
    kind: task.kind,
    handler: task.handler || null,
    elevated: Boolean(task.elevated),
    disruptive: Boolean(task.disruptive),
    platforms: Array.isArray(task.platforms) ? [...task.platforms].sort() : null,
    dependsOn: Array.isArray(task.dependsOn) ? [...task.dependsOn].sort() : [],
    params: task.params ?? null,
    scriptRelPath: task.scriptRelPath || null,
    scriptSha256: task.scriptSha256 || null,
    args: Array.isArray(task.args) ? task.args.map(String) : [],
  };
  return sha256Hex(JSON.stringify(canonical));
}

export function validateMaintenanceTask(raw, { defaultTarget = null, label = 'maintenance task' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected JSON object`);
  }
  const taskId = assertValidTaskId(raw.taskId);
  const revision = raw.revision === undefined ? 1 : Number(raw.revision);
  if (!Number.isSafeInteger(revision) || revision < 1) {
    throw new Error(`Invalid ${label} revision for "${taskId}": expected positive integer`);
  }
  const target = assertValidTarget(raw.target || defaultTarget);
  const kind = raw.kind || (raw.handler ? 'declarative' : (raw.scriptRelPath ? 'script' : null));
  if (kind !== 'declarative' && kind !== 'script') {
    throw new Error(`Invalid ${label} kind for "${taskId}": expected "declarative" or "script"`);
  }
  const title = typeof raw.title === 'string' && raw.title.trim()
    ? raw.title.trim()
    : (kind === 'declarative' ? `Run handler ${raw.handler}` : `Run script ${raw.scriptRelPath}`);
  const platforms = raw.platforms === undefined || raw.platforms === null
    ? null
    : (Array.isArray(raw.platforms) ? raw.platforms.map(String) : (() => { throw new Error(`Invalid platforms for "${taskId}"`); })());
  const dependsOn = raw.dependsOn === undefined || raw.dependsOn === null
    ? []
    : (Array.isArray(raw.dependsOn) ? raw.dependsOn.map(assertValidTaskId) : (() => { throw new Error(`Invalid dependsOn for "${taskId}"`); })());

  const out = {
    ...raw,
    schemaVersion: raw.schemaVersion ?? MAINTENANCE_SCHEMA_VERSION,
    taskId,
    revision,
    target,
    kind,
    title,
    elevated: Boolean(raw.elevated),
    disruptive: Boolean(raw.disruptive),
    platforms,
    dependsOn,
  };

  if (kind === 'declarative') {
    if (typeof raw.handler !== 'string' || !SAFE_ID_RE.test(raw.handler)) {
      throw new Error(`Invalid declarative handler name in "${taskId}": "${raw.handler}"`);
    }
    out.handler = raw.handler;
    out.params = raw.params && typeof raw.params === 'object' && !Array.isArray(raw.params) ? raw.params : {};
  } else {
    if (typeof raw.scriptRelPath !== 'string' || !raw.scriptRelPath.trim()) {
      throw new Error(`Script task "${taskId}" requires scriptRelPath`);
    }
    const normRel = raw.scriptRelPath.replaceAll('\\', '/').trim();
    if (!normRel.startsWith('scripts/') || normRel.includes('..')) {
      throw new Error(`Script task "${taskId}" scriptRelPath must live under "scripts/": "${raw.scriptRelPath}"`);
    }
    if (typeof raw.scriptSha256 !== 'string' || !SAFE_SHA256_RE.test(raw.scriptSha256.toLowerCase())) {
      throw new Error(`Script task "${taskId}" requires a 64-hex scriptSha256 digest`);
    }
    out.scriptRelPath = normRel;
    out.scriptSha256 = raw.scriptSha256.toLowerCase();
    out.args = Array.isArray(raw.args) ? raw.args.map(String) : [];
  }

  assertNoPrivateKeySecrets(out, label);
  return out;
}

export function enqueueMaintenanceTask({
  syncRoot,
  target,
  taskId,
  revision = 1,
  kind = 'declarative',
  handler = null,
  params = {},
  scriptSourcePath = null,
  scriptName = null,
  args = [],
  title = null,
  elevated = false,
  disruptive = false,
  platforms = null,
  dependsOn = [],
}) {
  if (!syncRoot) throw new Error('No sync root resolved; pass --sync-root or configure OneDrive');
  const root = resolve(syncRoot);
  const validTarget = assertValidTarget(target);
  const validTaskId = assertValidTaskId(taskId);
  let scriptRelPath = null;
  let scriptSha256 = null;

  if (kind === 'script') {
    if (!scriptSourcePath || !existsSync(scriptSourcePath)) {
      throw new Error(`Script source file not found: ${scriptSourcePath || '(unset)'}`);
    }
    const srcAbs = resolve(scriptSourcePath);
    const bytes = readFileSync(srcAbs);
    assertNoPrivateKeySecrets(bytes.toString('utf8'), `script ${srcAbs}`);
    scriptSha256 = sha256Hex(bytes);
    const destName = scriptName || basename(srcAbs);
    if (!/^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(destName)) {
      throw new Error(`Invalid synced script filename: "${destName}"`);
    }
    const scriptsDir = join(root, 'scripts');
    mkdirSync(scriptsDir, { recursive: true });
    const destPath = resolveContainedPath(scriptsDir, destName);
    assertNotSymlink(destPath);
    if (resolve(srcAbs) !== resolve(destPath)) {
      copyFileSync(srcAbs, destPath);
    }
    scriptRelPath = `scripts/${destName}`;
  }

  const record = validateMaintenanceTask({
    schemaVersion: MAINTENANCE_SCHEMA_VERSION,
    taskId: validTaskId,
    revision,
    target: validTarget,
    kind,
    ...(kind === 'declarative' ? { handler, params } : { scriptRelPath, scriptSha256, args }),
    title: title || undefined,
    elevated: Boolean(elevated),
    disruptive: Boolean(disruptive),
    ...(platforms ? { platforms } : {}),
    ...(dependsOn?.length ? { dependsOn } : {}),
    createdAt: new Date().toISOString(),
  }, { defaultTarget: validTarget });

  const queueDir = join(root, 'queues', validTarget);
  mkdirSync(queueDir, { recursive: true });
  const taskPath = join(queueDir, `${validTaskId}.json`);
  let finalRecord = record;
  if (existsSync(taskPath)) {
    // Refuse overwriting a newer breaking schemaVersion record; preserve unknown fields on compatible updates.
    const existing = readVersionedState(taskPath, { label: taskPath });
    finalRecord = mergeVersionedState(existing, record, { label: taskPath });
  }
  writeVersionedStateAtomic(taskPath, finalRecord, { label: `queue task ${validTaskId}`, mode: 0o644 });
  return {
    event: 'enqueued',
    syncRoot: root,
    target: validTarget,
    taskId: validTaskId,
    revision: finalRecord.revision,
    taskSha256: computeTaskFingerprint(finalRecord),
    taskPath,
    ...(scriptRelPath ? { scriptRelPath, scriptSha256 } : {}),
  };
}

function readQueueDir(dir, defaultTarget) {
  if (!existsSync(dir)) return [];
  const tasks = [];
  for (const name of listChildFiles(dir)) {
    if (!name.endsWith('.json')) continue;
    const full = join(dir, name);
    const raw = readVersionedState(full, { label: full });
    const task = validateMaintenanceTask(raw, { defaultTarget, label: full });
    tasks.push({ task, filePath: full, taskSha256: computeTaskFingerprint(task) });
  }
  return tasks;
}

export function loadMachineReceipts(syncRoot, machineId) {
  const receiptsDir = join(resolve(syncRoot), 'receipts', assertValidMachineId(machineId));
  const map = new Map();
  if (!existsSync(receiptsDir)) return map;
  for (const name of listChildFiles(receiptsDir)) {
    if (!name.endsWith('.json')) continue;
    const full = join(receiptsDir, name);
    try {
      const rec = readVersionedState(full, { label: full });
      if (typeof rec.taskId === 'string') map.set(rec.taskId, rec);
    } catch { /* Ignore corrupt individual receipt so task re-evaluates cleanly. */ }
  }
  return map;
}

function readExistingCompatibleState(filePath) {
  if (!existsSync(filePath)) return null;
  try {
    return readVersionedState(filePath, { label: filePath });
  } catch (err) {
    if (/Unsupported schemaVersion/u.test(err?.message || '')) throw err;
    return null;
  }
}

export function writeMachineReceipt(syncRoot, machineId, receipt) {
  const dir = join(resolve(syncRoot), 'receipts', assertValidMachineId(machineId));
  mkdirSync(dir, { recursive: true });
  const filePath = join(dir, `${assertValidTaskId(receipt.taskId)}.json`);
  const existing = readExistingCompatibleState(filePath);
  const merged = existing
    ? mergeVersionedState(existing, { schemaVersion: MAINTENANCE_SCHEMA_VERSION, ...receipt }, { label: filePath })
    : { schemaVersion: MAINTENANCE_SCHEMA_VERSION, ...receipt };
  writeVersionedStateAtomic(filePath, merged, { label: filePath, mode: 0o644 });
  return filePath;
}

export function writeMachineStatus(syncRoot, machineId, statusObj) {
  const dir = join(resolve(syncRoot), 'state', assertValidMachineId(machineId));
  mkdirSync(dir, { recursive: true });
  const filePath = join(dir, 'status.json');
  const existing = readExistingCompatibleState(filePath);
  const merged = existing
    ? mergeVersionedState(existing, { schemaVersion: MAINTENANCE_SCHEMA_VERSION, ...statusObj }, { label: filePath })
    : { schemaVersion: MAINTENANCE_SCHEMA_VERSION, ...statusObj };
  writeVersionedStateAtomic(filePath, merged, { label: filePath, mode: 0o644 });
  return filePath;
}

function topologicalOrderTasks(items) {
  const byId = new Map(items.map(it => [it.task.taskId, it]));
  const visiting = new Set();
  const visited = new Set();
  const ordered = [];

  function visit(id) {
    if (visited.has(id)) return;
    if (visiting.has(id)) throw new Error(`Cyclic dependsOn detected in maintenance queue at task "${id}"`);
    const item = byId.get(id);
    if (!item) return;
    visiting.add(id);
    for (const dep of item.task.dependsOn || []) {
      if (byId.has(dep)) visit(dep);
    }
    visiting.delete(id);
    visited.add(id);
    ordered.push(item);
  }

  for (const id of [...byId.keys()].sort()) visit(id);
  return ordered;
}

function windowsPowerShellExe() {
  return join(process.env.SYSTEMROOT || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

function runPowerShell(script, { timeoutMs = 120_000 } = {}) {
  const enc = Buffer.from(script, 'utf16le').toString('base64');
  const psExe = windowsPowerShellExe();
  const r = spawnSync(psExe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', enc], {
    env: buildCleanEnv([dirname(psExe)]),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: timeoutMs,
  });
  if (r.error) throw r.error;
  return { status: r.status ?? 1, stdout: (r.stdout || '').trim(), stderr: (r.stderr || '').trim() };
}

function shallowSubsetMatches(actual, expected) {
  if (expected === null || typeof expected !== 'object') return actual === expected;
  if (!actual || typeof actual !== 'object') return false;
  if (Array.isArray(expected)) {
    return Array.isArray(actual)
      && actual.length === expected.length
      && expected.every((v, i) => shallowSubsetMatches(actual[i], v));
  }
  for (const [k, v] of Object.entries(expected)) {
    if (!shallowSubsetMatches(actual[k], v)) return false;
  }
  return true;
}

function validatePublicKeysList(keys) {
  if (!Array.isArray(keys) || !keys.length) {
    throw new Error('sync-admin-authorized-keys requires a non-empty "publicKeys" array');
  }
  return keys.map(k => {
    if (typeof k !== 'string') throw new Error('SSH public key entry must be a string');
    const clean = k.trim();
    assertNoPrivateKeySecrets(clean, 'SSH authorized key');
    if (!SAFE_PUBKEY_RE.test(clean)) {
      throw new Error(`Invalid SSH public key format: "${clean.slice(0, 40)}"`);
    }
    return clean;
  });
}

const SAFE_LISTEN_ADDR_RE = /^(?:127\.0\.0\.1|::1|0\.0\.0\.0|::|[0-9]{1,3}(?:\.[0-9]{1,3}){3})$/u;

// Reconciles OpenSSH `sshd_config` so `ListenAddress` (default strictly loopback `127.0.0.1`)
// and `Port` are declared globally BEFORE any `Match` block, preventing unintended LAN/VNet
// port-22 exposure when SSH is carried over Aperture Gateway tunnels.
export function reconcileSshdConfigLoopback(rawText, { listenAddress = '127.0.0.1', port = 22 } = {}) {
  if (typeof listenAddress !== 'string' || !SAFE_LISTEN_ADDR_RE.test(listenAddress.trim())) {
    throw new Error(`Invalid sshd listenAddress: "${listenAddress}"`);
  }
  const addr = listenAddress.trim();
  const p = Number(port);
  if (!Number.isSafeInteger(p) || p < 1 || p > 65535) {
    throw new Error(`Invalid sshd port: ${port}`);
  }
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawText.split(/\r?\n/u);
  const kept = [];
  let inMatch = false;
  const activeListenAddrs = [];
  const activePorts = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^Match\s+/iu.test(trimmed)) inMatch = true;
    if (!inMatch && /^ListenAddress\s+/iu.test(trimmed)) {
      const val = trimmed.replace(/^ListenAddress\s+/iu, '').trim();
      activeListenAddrs.push(val);
      continue;
    }
    if (!inMatch && /^Port\s+/iu.test(trimmed)) {
      const val = trimmed.replace(/^Port\s+/iu, '').trim();
      activePorts.push(val);
      continue;
    }
    if (!inMatch && /^#\s*managed-by:\s*aperture-maintain-sshd\b/iu.test(trimmed)) {
      continue;
    }
    kept.push(line);
  }

  const alreadyExact = activeListenAddrs.length === 1
    && activeListenAddrs[0] === addr
    && (activePorts.length === 0 ? p === 22 : (activePorts.length === 1 && activePorts[0] === String(p)));

  const header = [
    '# managed-by: aperture-maintain-sshd (tunnel-only loopback binding)',
    `ListenAddress ${addr}`,
    `Port ${p}`,
  ];
  const body = kept.join(eol).replace(/^(?:\r?\n)+/u, '');
  const content = `${header.join(eol)}${eol}${body}${body.endsWith(eol) || !body ? '' : eol}`;
  return { changed: !alreadyExact, content, listenAddress: addr, port: p };
}

// Built-in declarative maintenance handlers (idempotent check + apply).
export function createBuiltinMaintenanceHandlers() {
  return {
    'ensure-system-sshd': {
      elevated: true,
      check(params, ctx) {
        if (ctx.platform !== 'win32') {
          return { satisfied: true, detail: 'Non-Windows host; system sshd check skipped' };
        }
        const listenAddress = typeof params?.listenAddress === 'string' && params.listenAddress.trim()
          ? params.listenAddress.trim()
          : '127.0.0.1';
        const port = params?.port !== undefined ? Number(params.port) : 22;
        const allowFirewall = Boolean(params?.allowFirewall);
        reconcileSshdConfigLoopback('', { listenAddress, port });
        const sshdCfgPath = join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'sshd_config');

        const r = runPowerShell(`
          $s = Get-Service sshd -ErrorAction SilentlyContinue
          if (-not $s) { Write-Output 'MISSING'; exit 0 }
          $st = (Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue).StartMode
          $fwOpen = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -like '*OpenSSH*' -or $_.DisplayName -like '*OpenSSH*') -and
            $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True'
          }).Count
          $nonLoop = @(Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue | Where-Object {
            $_.LocalAddress -notin @('127.0.0.1', '::1')
          }).Count
          Write-Output ($s.Status.ToString() + '|' + $st + '|FW=' + $fwOpen + '|NONLOOP=' + $nonLoop)
        `, { timeoutMs: 15_000 });
        if (r.status !== 0 || !r.stdout.startsWith('Running|Auto|')) {
          return { satisfied: false, detail: `sshd state is "${r.stdout || 'unknown'}" (desired Running|Auto)` };
        }
        if (!allowFirewall && !r.stdout.includes('|FW=0|')) {
          return { satisfied: false, detail: `Inbound OpenSSH Windows Firewall rule is enabled (${r.stdout}); must stay disabled for tunnel-only SSH` };
        }
        if ((listenAddress === '127.0.0.1' || listenAddress === '::1') && !r.stdout.endsWith('|NONLOOP=0')) {
          return { satisfied: false, detail: `sshd is listening on a non-loopback interface (${r.stdout}); desired ListenAddress ${listenAddress}` };
        }
        if (!existsSync(sshdCfgPath)) {
          return { satisfied: false, detail: `Missing ${sshdCfgPath}` };
        }
        const cfgCheck = reconcileSshdConfigLoopback(readFileSync(sshdCfgPath, 'utf8'), { listenAddress, port });
        if (cfgCheck.changed) {
          return { satisfied: false, detail: `${sshdCfgPath} does not pin ListenAddress ${listenAddress} Port ${port}` };
        }
        return { satisfied: true, detail: `Windows OpenSSH Server (sshd) is Running/Auto on ${listenAddress}:${port} with inbound firewall closed` };
      },
      apply(params, ctx) {
        if (ctx.platform !== 'win32') return { detail: 'No-op on non-Windows host' };
        const listenAddress = typeof params?.listenAddress === 'string' && params.listenAddress.trim()
          ? params.listenAddress.trim()
          : '127.0.0.1';
        const port = params?.port !== undefined ? Number(params.port) : 22;
        const allowFirewall = Boolean(params?.allowFirewall);
        // Validate params before invoking elevation commands.
        reconcileSshdConfigLoopback('', { listenAddress, port });
        const sshdCfgPath = join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'sshd_config');

        // 1. Install capability if absent and IMMEDIATELY disable inbound firewall rules BEFORE starting sshd!
        const prep = runPowerShell(`
          $ErrorActionPreference = 'Stop'
          if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
            Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
          }
          if (-not $${allowFirewall ? 'true' : 'false'}) {
            Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
              ($_.Name -like '*OpenSSH*' -or $_.DisplayName -like '*OpenSSH*') -and
              $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True'
            } | Disable-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
          }
          Set-Service -Name sshd -StartupType Automatic
          Write-Output 'PREP_OK'
        `, { timeoutMs: 300_000 });
        if (prep.status !== 0) throw new Error(`ensure-system-sshd prep failed: ${prep.stderr || prep.stdout}`);

        // 2. Pin ListenAddress (default 127.0.0.1) in sshd_config before starting/restarting sshd!
        mkdirSync(dirname(sshdCfgPath), { recursive: true });
        assertNotSymlink(sshdCfgPath);
        const existingCfg = existsSync(sshdCfgPath) ? readFileSync(sshdCfgPath, 'utf8') : '';
        const reconciled = reconcileSshdConfigLoopback(existingCfg, { listenAddress, port });
        if (reconciled.changed || !existsSync(sshdCfgPath)) {
          writeFileSync(sshdCfgPath, reconciled.content, { encoding: 'utf8' });
        }

        // 3. Restart/start sshd so loopback binding takes effect, then verify zero non-loopback listeners & firewall disabled!
        const finish = runPowerShell(`
          $ErrorActionPreference = 'Stop'
          if ((Get-Service sshd).Status -eq 'Running') { Restart-Service -Name sshd -Force } else { Start-Service -Name sshd }
          Start-Sleep -Seconds 1
          $s = Get-Service sshd
          if ($s.Status -ne 'Running') { throw "sshd failed to start (status: $($s.Status))" }
          if (-not $${allowFirewall ? 'true' : 'false'}) {
            Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
              ($_.Name -like '*OpenSSH*' -or $_.DisplayName -like '*OpenSSH*') -and
              $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True'
            } | Disable-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
          }
          if ('${listenAddress}' -in @('127.0.0.1', '::1')) {
            $nonLoop = @(Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue | Where-Object {
              $_.LocalAddress -notin @('127.0.0.1', '::1')
            })
            if ($nonLoop.Count -gt 0) {
              throw ("sshd bound non-loopback address: " + (($nonLoop | Select-Object -ExpandProperty LocalAddress) -join ','))
            }
          }
          Write-Output 'SSHD_LOOPBACK_VERIFIED'
        `, { timeoutMs: 60_000 });
        if (finish.status !== 0) throw new Error(`ensure-system-sshd verify failed: ${finish.stderr || finish.stdout}`);
        return { detail: `Configured Windows OpenSSH Server (sshd) on ${listenAddress}:${port} (Running/Auto, inbound firewall ${allowFirewall ? 'allowed' : 'disabled'})` };
      },
    },

    'sync-admin-authorized-keys': {
      elevated: true,
      check(params, ctx) {
        const keys = validatePublicKeysList(params.publicKeys);
        const mode = params.mode === 'exact' ? 'exact' : 'merge';
        const targetFile = params.targetPath
          ? resolve(params.targetPath)
          : (ctx.platform === 'win32'
              ? join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'administrators_authorized_keys')
              : '/root/.ssh/authorized_keys');
        if (!existsSync(targetFile)) {
          return { satisfied: false, detail: `Missing ${targetFile}` };
        }
        let existing;
        try {
          existing = readFileSync(targetFile, 'utf8').split(/\r?\n/u).map(l => l.trim()).filter(Boolean);
        } catch {
          // On Windows, standard users intentionally cannot read Administrators-only administrators_authorized_keys!
          return { satisfied: false, detail: `Requires elevation to inspect and reconcile ${targetFile}` };
        }
        if (ctx.platform === 'win32') {
          const aclCheck = runPowerShell(`
            $acl = Get-Acl -LiteralPath '${targetFile.replaceAll("'", "''")}'
            $okOwner = $acl.Owner -match '^(?:BUILTIN\\\\Administrators|NT AUTHORITY\\\\SYSTEM)$'
            $badRules = @($acl.Access | Where-Object { $_.IdentityReference.Value -notmatch '^(?:BUILTIN\\\\Administrators|NT AUTHORITY\\\\SYSTEM)$' })
            if ($okOwner -and $acl.AreAccessRulesProtected -and $badRules.Count -eq 0) { Write-Output 'ACL_OK' } else { Write-Output ('ACL_DRIFT:' + $acl.Owner + ':' + $badRules.Count) }
          `, { timeoutMs: 15_000 });
          if (aclCheck.status !== 0 || aclCheck.stdout !== 'ACL_OK') {
            return { satisfied: false, detail: `ACL/owner mismatch on ${targetFile} (${aclCheck.stdout || aclCheck.stderr})` };
          }
        }
        const existingSet = new Set(existing);
        const missing = keys.filter(k => !existingSet.has(k));
        if (missing.length > 0) {
          return { satisfied: false, detail: `${missing.length} public key(s) missing from ${targetFile}` };
        }
        if (mode === 'exact' && existing.length !== keys.length) {
          return { satisfied: false, detail: `${targetFile} has ${existing.length} keys (exact mode expects ${keys.length})` };
        }
        return { satisfied: true, detail: `All ${keys.length} admin SSH public key(s) present in ${targetFile} with verified ACL` };
      },
      apply(params, ctx) {
        const keys = validatePublicKeysList(params.publicKeys);
        const mode = params.mode === 'exact' ? 'exact' : 'merge';
        const targetFile = params.targetPath
          ? resolve(params.targetPath)
          : (ctx.platform === 'win32'
              ? join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'administrators_authorized_keys')
              : '/root/.ssh/authorized_keys');
        mkdirSync(dirname(targetFile), { recursive: true });
        assertNotSymlink(targetFile);
        const existing = existsSync(targetFile)
          ? readFileSync(targetFile, 'utf8').split(/\r?\n/u).map(l => l.trim()).filter(Boolean)
          : [];
        const finalKeys = mode === 'exact'
          ? [...new Set(keys)]
          : [...new Set([...existing, ...keys])];
        // Write to a fresh temp file, lock owner + exact DACL before moving into place (zero stale ACEs).
        const tmpFile = `${targetFile}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
        try {
          writeFileSync(tmpFile, `${finalKeys.join('\n')}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
          if (ctx.platform === 'win32') {
            const own = spawnSync('icacls.exe', [tmpFile, '/setowner', '*S-1-5-32-544'], {
              env: buildCleanEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 15_000,
            });
            if (own.error || own.status !== 0) {
              throw new Error(`Failed setting Administrators owner on ${tmpFile}: ${own.stderr || own.stdout || own.error?.message}`);
            }
            const acl = spawnSync('icacls.exe', [
              tmpFile, '/inheritance:r',
              '/grant:r', '*S-1-5-32-544:(F)',
              '/grant:r', '*S-1-5-18:(F)',
            ], { env: buildCleanEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 15_000 });
            if (acl.error || acl.status !== 0) {
              throw new Error(`Failed locking ACL on ${tmpFile}: ${acl.stderr || acl.stdout || acl.error?.message}`);
            }
          }
          renameSync(tmpFile, targetFile);
        } catch (err) {
          try { rmSync(tmpFile, { force: true }); } catch {}
          throw err;
        }
        return { detail: `Synced ${finalKeys.length} key(s) into ${targetFile} with Administrators/SYSTEM-only ACL` };
      },
    },

    'init-admin-signing-key': {
      elevated: true,
      check(params) {
        const keyDir = params.keyDir ? resolve(params.keyDir) : defaultAdminKeyDir();
        const keyId = typeof params.keyId === 'string' && params.keyId.trim() ? params.keyId.trim() : 'default';
        const pubPath = join(keyDir, `${keyId}.pub.pem`);
        if (existsSync(pubPath) && !params.force) {
          return { satisfied: true, detail: `Admin signing key "${keyId}" already initialized (${pubPath})` };
        }
        return { satisfied: false, detail: `Admin signing key "${keyId}" not initialized at ${keyDir}` };
      },
      apply(params, ctx) {
        const keyDir = params.keyDir ? resolve(params.keyDir) : defaultAdminKeyDir();
        const keyId = typeof params.keyId === 'string' && params.keyId.trim() ? params.keyId.trim() : 'default';
        const res = initAdminKeyDirect({ keyDir, keyId, force: Boolean(params.force), lockAcl: true });
        if (params.exportPublicKeyToSyncRoot && ctx.syncRoot) {
          const pubDir = join(ctx.syncRoot, 'public-keys');
          mkdirSync(pubDir, { recursive: true });
          const outPub = join(pubDir, `admin-${ctx.machineId}-${keyId}.pub.pem`);
          writeFileSync(outPub, res.publicKeyPem, { encoding: 'utf8', mode: 0o644 });
        }
        return {
          detail: `Initialized Administrator-locked Ed25519 key "${keyId}" (fingerprint ${res.fingerprint})`,
          artifacts: { keyId, fingerprint: res.fingerprint, publicPath: res.publicPath },
        };
      },
    },

    'ensure-oci-runtime': {
      elevated: true,
      check(params, ctx) {
        const allowed = Array.isArray(params.allowedEngines) && params.allowedEngines.length ? params.allowedEngines : undefined;
        const found = findOciExecutable({ engine: 'auto', allowedEngines: allowed, platform: ctx.platform });
        if (found) {
          return { satisfied: true, detail: `Allowed OCI runtime "${found.engine}" already installed (${found.path})` };
        }
        return { satisfied: false, detail: `No allowed OCI runtime found (allowed: ${(allowed || ['podman', 'nerdctl', 'docker']).join(', ')})` };
      },
      apply(params, ctx) {
        const allowed = Array.isArray(params.allowedEngines) && params.allowedEngines.length
          ? params.allowedEngines
          : ['podman', 'nerdctl', 'docker'];
        if (!allowed.includes('podman')) {
          throw new Error(`Automated OCI runtime installation supports podman, which is not in allowedEngines (${allowed.join(', ')})`);
        }
        if (ctx.platform === 'win32') {
          const r = spawnSync('winget.exe', [
            'install', '--id', 'RedHat.Podman', '-e',
            '--accept-source-agreements', '--accept-package-agreements', '--silent',
          ], { env: buildCleanEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 300_000 });
          if (r.error || r.status !== 0) {
            throw new Error(`winget RedHat.Podman install failed (${r.status}): ${r.stderr || r.stdout || r.error?.message}`);
          }
        } else {
          const r = spawnSync('sh', ['-c', 'command -v apt-get >/dev/null && apt-get update -qq && apt-get install -y podman || (command -v dnf >/dev/null && dnf install -y podman)'], {
            env: buildCleanEnv(), windowsHide: true, shell: false, encoding: 'utf8', timeout: 300_000,
          });
          if (r.error || r.status !== 0) throw new Error(`Podman install failed: ${r.stderr || r.stdout}`);
        }
        const verified = findOciExecutable({ engine: 'auto', allowedEngines: allowed, platform: ctx.platform });
        if (!verified) {
          throw new Error(`Podman installation completed but no allowed OCI runtime resolved on host (allowed: ${allowed.join(', ')})`);
        }
        return { detail: `Installed and verified "${verified.engine}" (${verified.path})` };
      },
    },

    'reconcile-gateway-connector': {
      elevated: false,
      check(params, ctx) {
        const connPath = params.configPath ? resolve(params.configPath) : (ctx.connectorConfigPath || defaultConnectorConfigPath({ platform: ctx.platform }));
        if (!existsSync(connPath)) return { satisfied: false, detail: `Connector config missing: ${connPath}` };
        const patch = params.patch && typeof params.patch === 'object' ? params.patch : {};
        const cur = readVersionedState(connPath, { label: connPath });
        if (shallowSubsetMatches(cur, patch)) {
          return { satisfied: true, detail: `Gateway connector config already matches desired fields (${connPath})` };
        }
        return { satisfied: false, detail: `Gateway connector config requires update (${connPath})` };
      },
      apply(params, ctx) {
        const connPath = params.configPath ? resolve(params.configPath) : (ctx.connectorConfigPath || defaultConnectorConfigPath({ platform: ctx.platform }));
        const patch = params.patch && typeof params.patch === 'object' ? params.patch : {};
        assertNoPrivateKeySecrets(patch, 'reconcile-gateway-connector patch');
        const cur = existsSync(connPath)
          ? readVersionedState(connPath, { label: connPath })
          : { schemaVersion: 1, machineId: ctx.machineId };
        const next = mergeVersionedState(cur, patch, { label: connPath });
        writeVersionedStateAtomic(connPath, next, { label: connPath, mode: 0o600 });
        return { detail: `Reconciled Gateway connector config at ${connPath}` };
      },
    },

    'reconcile-ssh-config': {
      elevated: false,
      check(params, ctx) {
        if (!params.fleetManifest || typeof params.fleetManifest !== 'object') {
          throw new Error('reconcile-ssh-config requires a "fleetManifest" object');
        }
        const sshDir = ctx.sshDir || join(ctx.homeDir || homedir(), '.ssh');
        // Always derive gatewayStubPath from trusted local installation (never from synced task params).
        const localGatewayStub = ctx.gatewayStubPath
          || (ctx.platform === 'win32'
              ? join(ctx.localAppData || process.env.LOCALAPPDATA || homedir(), 'aperture-harness', 'bin', 'gateway.cmd')
              : join(ctx.homeDir || homedir(), '.local', 'share', 'aperture-harness', 'bin', 'gateway'));
        const res = emitSshConfigFragments({
          manifests: [params.fleetManifest],
          sshDir,
          gatewayStubPath: localGatewayStub,
          grantCacheDir: ctx.grantCacheDir || null,
          policy: params.policy || 'fail',
          apply: false,
          ensureInclude: params.ensureInclude !== false,
        });
        if (!res.ok) return { satisfied: false, detail: `SSH config audit found conflicts: ${JSON.stringify(res.conflicts)}` };
        const ns = params.fleetManifest.namespace || 'default';
        const targetConf = res.plannedFiles?.[ns]?.path;
        if (!targetConf || !existsSync(targetConf)) {
          return { satisfied: false, detail: `SSH config fragment not yet written (${targetConf || ns})` };
        }
        if (res.plannedFiles?.[ns]?.content && readFileSync(targetConf, 'utf8') === res.plannedFiles[ns].content) {
          return { satisfied: true, detail: `SSH config fragment ${targetConf} already up to date` };
        }
        return { satisfied: false, detail: `SSH config fragment ${targetConf} requires refresh` };
      },
      apply(params, ctx) {
        const sshDir = ctx.sshDir || join(ctx.homeDir || homedir(), '.ssh');
        const ns = params.fleetManifest.namespace || 'default';
        const localGatewayStub = ctx.gatewayStubPath
          || (ctx.platform === 'win32'
              ? join(ctx.localAppData || process.env.LOCALAPPDATA || homedir(), 'aperture-harness', 'bin', 'gateway.cmd')
              : join(ctx.homeDir || homedir(), '.local', 'share', 'aperture-harness', 'bin', 'gateway'));
        const res = emitSshConfigFragments({
          manifests: [params.fleetManifest],
          sshDir,
          gatewayStubPath: localGatewayStub,
          grantCacheDir: ctx.grantCacheDir || null,
          policy: params.policy || 'fail',
          apply: true,
          ensureInclude: params.ensureInclude !== false,
        });
        if (!res.ok) throw new Error(`reconcile-ssh-config failed conflict policy: ${JSON.stringify(res.conflicts)}`);
        return { detail: `Applied SSH config fragment for namespace "${ns}" (${res.written.join(', ')})` };
      },
    },

    'sync-switchframe-config': {
      elevated: false,
      check(params, ctx) {
        const sfPath = params.configPath ? resolve(params.configPath) : (ctx.switchframeConfigPath || defaultSwitchframeConfigPath());
        if (!existsSync(sfPath)) return { satisfied: false, detail: `Switchframe config missing: ${sfPath}` };
        const patch = params.patch && typeof params.patch === 'object' ? params.patch : {};
        const cur = readVersionedState(sfPath, { label: sfPath });
        if (shallowSubsetMatches(cur, patch)) {
          return { satisfied: true, detail: `Switchframe config already matches desired fields (${sfPath})` };
        }
        return { satisfied: false, detail: `Switchframe config requires update (${sfPath})` };
      },
      apply(params, ctx) {
        const sfPath = params.configPath ? resolve(params.configPath) : (ctx.switchframeConfigPath || defaultSwitchframeConfigPath());
        const patch = params.patch && typeof params.patch === 'object' ? params.patch : {};
        const cur = readVersionedState(sfPath, { label: sfPath });
        const next = mergeVersionedState(cur, patch, { label: sfPath });
        writeVersionedStateAtomic(sfPath, next, { label: sfPath, mode: 0o644 });
        return { detail: `Updated Switchframe config at ${sfPath}` };
      },
    },
  };
}

function executeTrustedScript(task, { syncRoot, platform = process.platform }) {
  const fullPath = resolveContainedPath(syncRoot, task.scriptRelPath);
  assertNotSymlink(fullPath);
  const realRoot = realpathSync(syncRoot);
  const realScript = realpathSync(fullPath);
  const rel = relative(realRoot, realScript);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Trusted script resolves outside syncRoot: ${task.scriptRelPath}`);
  }
  const bytes = readFileSync(realScript);
  const actualSha = sha256Hex(bytes);
  if (actualSha !== task.scriptSha256) {
    throw new Error(`Trusted script SHA-256 mismatch for "${task.scriptRelPath}": expected ${task.scriptSha256}, got ${actualSha}`);
  }
  const ext = extname(realScript).toLowerCase();
  const extraArgs = Array.isArray(task.args) ? task.args.map(String) : [];

  // Stage the exact verified bytes into a private temp directory so the interpreter never reopens
  // a mutable path under the sync folder after hashing.
  const stageDir = mkdtempSync(join(tmpdir(), 'aperture-maintain-script-'));
  const stagedPath = join(stageDir, basename(realScript));
  try {
    writeFileSync(stagedPath, bytes, { mode: 0o600 });
    let cmd;
    let argv;
    if (ext === '.mjs' || ext === '.js') {
      cmd = process.execPath;
      argv = [stagedPath, ...extraArgs];
    } else if (ext === '.ps1' && platform === 'win32') {
      cmd = windowsPowerShellExe();
      argv = ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', stagedPath, ...extraArgs];
    } else if (ext === '.sh' && platform !== 'win32') {
      cmd = '/bin/sh';
      argv = [stagedPath, ...extraArgs];
    } else {
      throw new Error(`Unsupported script extension "${ext}" on platform "${platform}" for "${task.scriptRelPath}"`);
    }
    const r = spawnSync(cmd, argv, {
      env: buildCleanEnv(),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: 300_000,
      maxBuffer: 8 * 1024 * 1024,
    });
    if (r.error) throw r.error;
    if (r.status !== 0) {
      throw new Error(`Script "${task.scriptRelPath}" failed (exit ${r.status}): ${(r.stderr || r.stdout || '').trim().slice(0, 400)}`);
    }
    return { detail: `Executed verified script ${task.scriptRelPath} (${actualSha.slice(0, 12)})`, stdout: (r.stdout || '').trim().slice(0, 1000) };
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
  }
}

export function parseSwitchframeGateList(parsed) {
  if (!parsed || typeof parsed !== 'object') return [];
  const gates = [];
  const pendingMap = (parsed.pending && typeof parsed.pending === 'object')
    ? parsed.pending
    : (parsed.pendingGates && typeof parsed.pendingGates === 'object' ? parsed.pendingGates : null);
  if (pendingMap) {
    for (const [suiteId, rec] of Object.entries(pendingMap)) {
      if (Array.isArray(rec) && rec.length > 0) {
        gates.push({ kind: 'suite-gate', suiteId, revision: null, count: rec.length, gates: rec });
      } else if (rec && typeof rec === 'object') {
        const list = Array.isArray(rec.gates) ? rec.gates : [];
        if (list.length > 0 || rec.revision) {
          gates.push({
            kind: 'suite-gate',
            suiteId,
            revision: typeof rec.revision === 'string' ? rec.revision : null,
            count: list.length || 1,
            gates: list,
          });
        }
      }
    }
  }
  if (parsed.pendingLoadout && typeof parsed.pendingLoadout === 'object') {
    gates.push({
      kind: 'loadout-gate',
      revision: typeof parsed.pendingLoadout.revision === 'string' ? parsed.pendingLoadout.revision : null,
      detail: parsed.pendingLoadout,
    });
  }
  return gates;
}

export function buildSwitchframeGateReleaseArgs(gate) {
  if (gate.kind === 'loadout-gate') {
    if (!gate.revision) throw new Error('Switchframe loadout gate release requires an exact revision digest');
    return ['gate', 'release', '--loadout', '--revision', gate.revision];
  }
  return [
    'gate', 'release', '--suite', gate.suiteId,
    ...(gate.revision ? ['--revision', gate.revision] : []),
  ];
}

export function discoverPendingSwitchframeGates({ switchframeBin = null, platform = process.platform } = {}) {
  const sfBin = switchframeBin || (platform === 'win32'
    ? join(process.env.LOCALAPPDATA || homedir(), '.aperture', 'switchframe', 'bin', 'switchframe.cmd')
    : join(homedir(), '.local', 'share', 'aperture', 'switchframe', 'bin', 'switchframe'));
  if (!existsSync(sfBin)) return [];
  const isWinCmd = platform === 'win32' && /\.(?:cmd|bat)$/iu.test(sfBin);
  const cmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : sfBin;
  const args = isWinCmd ? ['/d', '/c', sfBin, 'gate', 'list'] : ['gate', 'list'];
  const r = spawnSync(cmd, args, {
    env: buildCleanEnv([dirname(sfBin)]),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: 15_000,
  });
  if (r.error || r.status !== 0 || !r.stdout) return [];
  try {
    return parseSwitchframeGateList(JSON.parse(r.stdout.trim()));
  } catch {
    return [];
  }
}

export function releaseSwitchframeGates(gates, { switchframeBin = null, platform = process.platform } = {}) {
  if (!gates?.length) return [];
  const sfBin = switchframeBin || (platform === 'win32'
    ? join(process.env.LOCALAPPDATA || homedir(), '.aperture', 'switchframe', 'bin', 'switchframe.cmd')
    : join(homedir(), '.local', 'share', 'aperture', 'switchframe', 'bin', 'switchframe'));
  const isWinCmd = platform === 'win32' && /\.(?:cmd|bat)$/iu.test(sfBin);
  const results = [];
  for (const g of gates) {
    let sub;
    try {
      sub = buildSwitchframeGateReleaseArgs(g);
    } catch (err) {
      results.push({ ...g, status: 'failed', error: err.message });
      continue;
    }
    const cmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : sfBin;
    const args = isWinCmd ? ['/d', '/c', sfBin, ...sub] : sub;
    const r = spawnSync(cmd, args, {
      env: buildCleanEnv([dirname(sfBin)]),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: 120_000,
    });
    if (r.error || r.status !== 0) {
      results.push({ ...g, status: 'failed', error: (r.stderr || r.stdout || r.error?.message || 'gate release failed').trim() });
    } else {
      results.push({ ...g, status: 'released' });
    }
  }
  return results;
}

export function planMachineMaintenance({
  syncRoot,
  machineId,
  platform = process.platform,
  handlerRegistry = null,
  switchframeGatesFn = null,
  connectorConfigPath = null,
  switchframeConfigPath = null,
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
} = {}) {
  const validMachine = assertValidMachineId(machineId);
  if (!syncRoot || !existsSync(syncRoot)) {
    return {
      schemaVersion: MAINTENANCE_SCHEMA_VERSION,
      syncRoot: syncRoot || null,
      syncRootPresent: false,
      machineId: validMachine,
      platform,
      pendingNonAdmin: [],
      pendingElevated: [],
      alreadySatisfied: [],
      completedByReceipt: [],
      skippedPlatform: [],
      switchframeGates: [],
    };
  }
  const root = resolve(syncRoot);
  const handlers = handlerRegistry || createBuiltinMaintenanceHandlers();
  const receipts = loadMachineReceipts(root, validMachine);

  // Merge `_all` broadcast queue and `<machineId>` queue (machine-specific wins on identical taskId).
  const allItems = readQueueDir(join(root, 'queues', '_all'), '_all');
  const hostItems = readQueueDir(join(root, 'queues', validMachine), validMachine);
  const mergedMap = new Map();
  for (const it of allItems) mergedMap.set(it.task.taskId, it);
  for (const it of hostItems) mergedMap.set(it.task.taskId, it);
  const ordered = topologicalOrderTasks([...mergedMap.values()]);

  const ctx = {
    syncRoot: root,
    machineId: validMachine,
    platform,
    connectorConfigPath,
    switchframeConfigPath,
    homeDir,
    localAppData,
  };

  const pendingNonAdmin = [];
  const pendingElevated = [];
  const alreadySatisfied = [];
  const completedByReceipt = [];
  const skippedPlatform = [];
  const blocked = [];

  const satisfiedIds = new Set();
  const nonAdminIds = new Set();
  const elevatedIds = new Set();
  const blockedIds = new Map();

  for (const item of ordered) {
    const { task, taskSha256 } = item;
    if (Array.isArray(task.platforms) && task.platforms.length > 0 && !task.platforms.includes(platform)) {
      skippedPlatform.push({ taskId: task.taskId, title: task.title, platforms: task.platforms });
      satisfiedIds.add(task.taskId);
      continue;
    }
    const prevReceipt = receipts.get(task.taskId);
    if (
      prevReceipt
      && (prevReceipt.status === 'applied' || prevReceipt.status === 'already-satisfied')
      && prevReceipt.revision === task.revision
      && prevReceipt.taskSha256 === taskSha256
    ) {
      completedByReceipt.push({ taskId: task.taskId, revision: task.revision, status: prevReceipt.status, completedAt: prevReceipt.completedAt });
      satisfiedIds.add(task.taskId);
      continue;
    }

    // Check prerequisite state across lanes and against unsynced/blocked dependencies!
    let depBlockedReason = null;
    let depRequiresElevatedLane = false;
    for (const dep of task.dependsOn || []) {
      if (satisfiedIds.has(dep) || nonAdminIds.has(dep)) continue;
      if (elevatedIds.has(dep)) {
        depRequiresElevatedLane = true;
        continue;
      }
      if (blockedIds.has(dep)) {
        depBlockedReason = `Blocked by prerequisite "${dep}": ${blockedIds.get(dep)}`;
        break;
      }
      // Dependency is not present in the synced queue and has no completion receipt yet.
      const depReceipt = receipts.get(dep);
      if (depReceipt && (depReceipt.status === 'applied' || depReceipt.status === 'already-satisfied')) {
        satisfiedIds.add(dep);
        continue;
      }
      depBlockedReason = `Waiting for unsynced prerequisite task "${dep}"`;
      break;
    }
    if (depBlockedReason) {
      blockedIds.set(task.taskId, depBlockedReason);
      blocked.push({ taskId: task.taskId, title: task.title, reason: depBlockedReason });
      continue;
    }

    if (task.kind === 'declarative') {
      const h = handlers[task.handler];
      if (!h) {
        const reason = `Unknown handler "${task.handler}" (requires suite update)`;
        blockedIds.set(task.taskId, reason);
        blocked.push({ taskId: task.taskId, title: task.title, reason });
        continue;
      }
      const needsElevation = Boolean(task.elevated || h.elevated);
      let chk;
      try {
        chk = h.check(task.params, ctx);
      } catch (err) {
        chk = { satisfied: false, detail: `Check failed: ${err.message}` };
      }
      if (chk?.satisfied) {
        alreadySatisfied.push({ ...item, elevated: needsElevation, checkDetail: chk.detail });
        satisfiedIds.add(task.taskId);
        continue;
      }
      const entry = { ...item, elevated: needsElevation, checkDetail: chk?.detail || 'Pending' };
      if (needsElevation || task.disruptive || depRequiresElevatedLane) {
        pendingElevated.push(entry);
        elevatedIds.add(task.taskId);
      } else {
        pendingNonAdmin.push(entry);
        nonAdminIds.add(task.taskId);
      }
    } else {
      // Trusted script task: verify file presence & SHA-256 without aborting unrelated declarative tasks.
      let fullPath;
      try {
        fullPath = resolveContainedPath(root, task.scriptRelPath);
      } catch (err) {
        blockedIds.set(task.taskId, err.message);
        blocked.push({ taskId: task.taskId, title: task.title, reason: err.message });
        continue;
      }
      if (!existsSync(fullPath)) {
        const reason = `Queued script not yet synced: ${task.scriptRelPath}`;
        blockedIds.set(task.taskId, reason);
        blocked.push({ taskId: task.taskId, title: task.title, reason });
        continue;
      }
      try {
        assertNotSymlink(fullPath);
        const actualSha = sha256Hex(readFileSync(fullPath));
        if (actualSha !== task.scriptSha256) {
          const reason = `Queued script SHA-256 mismatch for "${task.scriptRelPath}": expected ${task.scriptSha256}, got ${actualSha}`;
          blockedIds.set(task.taskId, reason);
          blocked.push({ taskId: task.taskId, title: task.title, reason });
          continue;
        }
        const entry = { ...item, elevated: Boolean(task.elevated), checkDetail: `Verified script ${task.scriptRelPath} (${actualSha.slice(0, 12)})` };
        if (entry.elevated || task.disruptive || depRequiresElevatedLane) {
          pendingElevated.push(entry);
          elevatedIds.add(task.taskId);
        } else {
          pendingNonAdmin.push(entry);
          nonAdminIds.add(task.taskId);
        }
      } catch (err) {
        blockedIds.set(task.taskId, err.message);
        blocked.push({ taskId: task.taskId, title: task.title, reason: err.message });
      }
    }
  }

  const switchframeGates = typeof switchframeGatesFn === 'function'
    ? switchframeGatesFn()
    : discoverPendingSwitchframeGates({ platform });

  return {
    schemaVersion: MAINTENANCE_SCHEMA_VERSION,
    syncRoot: root,
    syncRootPresent: true,
    machineId: validMachine,
    platform,
    pendingNonAdmin,
    pendingElevated,
    alreadySatisfied,
    completedByReceipt,
    skippedPlatform,
    blocked,
    switchframeGates,
    satisfiedIds: [...satisfiedIds],
  };
}

function defaultPrivateBatchIpcDir({ localAppData = process.env.LOCALAPPDATA, homeDir = homedir(), platform = process.platform } = {}) {
  if (platform === 'win32') {
    return join(localAppData || join(homeDir, 'AppData', 'Local'), '.aperture', 'gantry', 'maintain-ipc');
  }
  const base = process.env.XDG_RUNTIME_DIR || join(homeDir, '.local', 'state');
  return join(base, 'aperture-gantry', 'maintain-ipc');
}

export function executeMaintenanceBatchPayload(payload, {
  handlerRegistry = null,
  releaseGatesFn = null,
} = {}) {
  const handlers = handlerRegistry || createBuiltinMaintenanceHandlers();
  const ctx = {
    syncRoot: payload.syncRoot,
    machineId: payload.machineId,
    platform: payload.platform || process.platform,
    connectorConfigPath: payload.connectorConfigPath || null,
    switchframeConfigPath: payload.switchframeConfigPath || null,
    homeDir: payload.homeDir || homedir(),
    localAppData: payload.localAppData || process.env.LOCALAPPDATA,
  };
  const results = [];
  let failed = false;

  for (const item of payload.tasks || []) {
    const { task, taskSha256 } = item;
    if (failed) {
      results.push({
        taskId: task.taskId,
        revision: task.revision,
        taskSha256,
        status: 'skipped',
        detail: 'Skipped due to earlier failure in elevated batch',
        completedAt: new Date().toISOString(),
      });
      continue;
    }
    try {
      if (task.kind === 'declarative') {
        const h = handlers[task.handler];
        if (!h) throw new Error(`Unknown maintenance handler: "${task.handler}"`);
        const chk = h.check(task.params, ctx);
        if (chk?.satisfied) {
          results.push({
            taskId: task.taskId,
            revision: task.revision,
            taskSha256,
            status: 'already-satisfied',
            detail: chk.detail,
            completedAt: new Date().toISOString(),
          });
          continue;
        }
        const applied = h.apply(task.params, ctx);
        results.push({
          taskId: task.taskId,
          revision: task.revision,
          taskSha256,
          status: 'applied',
          detail: applied?.detail || 'Applied',
          ...(applied?.artifacts ? { artifacts: applied.artifacts } : {}),
          completedAt: new Date().toISOString(),
        });
      } else {
        const ran = executeTrustedScript(task, { syncRoot: ctx.syncRoot, platform: ctx.platform });
        results.push({
          taskId: task.taskId,
          revision: task.revision,
          taskSha256,
          status: 'applied',
          detail: ran.detail,
          completedAt: new Date().toISOString(),
        });
      }
    } catch (err) {
      failed = true;
      results.push({
        taskId: task.taskId,
        revision: task.revision,
        taskSha256,
        status: 'failed',
        detail: err?.message || String(err),
        completedAt: new Date().toISOString(),
      });
    }
  }

  const gateResults = !failed && payload.switchframeGates?.length
    ? (typeof releaseGatesFn === 'function'
        ? releaseGatesFn(payload.switchframeGates)
        : releaseSwitchframeGates(payload.switchframeGates, { platform: ctx.platform }))
    : [];

  return {
    schemaVersion: MAINTENANCE_SCHEMA_VERSION,
    ok: !failed && gateResults.every(g => g.status === 'released'),
    results,
    gateResults,
  };
}

export function runElevatedBatchWorkerFromFile({ reqFile, resFile, expectedSha256, handlerRegistry = null, releaseGatesFn = null }) {
  assertNotSymlink(reqFile);
  if (resFile !== '-') assertNotSymlink(resFile);
  if (!expectedSha256 || !SAFE_SHA256_RE.test(expectedSha256)) {
    throw new Error('Elevated maintenance worker requires a valid 64-hex --expected-sha256');
  }
  const rawBytes = readFileSync(reqFile);
  const actualSha = sha256Hex(rawBytes);
  if (actualSha !== expectedSha256) {
    throw new Error(`Elevated batch payload SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha}`);
  }
  const payload = JSON.parse(rawBytes.toString('utf8'));
  const output = executeMaintenanceBatchPayload(payload, { handlerRegistry, releaseGatesFn });
  const serialized = `${JSON.stringify(output, null, 2)}\n`;
  if (resFile === '-') {
    process.stdout.write(serialized);
  } else {
    writeFileSync(resFile, serialized, { mode: 0o600 });
  }
  return output;
}

export function defaultRunElevatedBatch(payload, { platform = process.platform, ipcDir = null } = {}) {
  if (isWindowsAdmin()) {
    return executeMaintenanceBatchPayload(payload);
  }
  const exchangeDir = ipcDir ? resolve(ipcDir) : defaultPrivateBatchIpcDir({ platform });
  mkdirSync(exchangeDir, { recursive: true, mode: 0o700 });
  assertNotSymlink(exchangeDir);

  const nonce = randomBytes(16).toString('hex');
  const reqFile = join(exchangeDir, `batch-req-${nonce}.json`);
  const resFile = join(exchangeDir, `batch-res-${nonce}.json`);
  const reqText = `${JSON.stringify(payload, null, 2)}\n`;
  const expectedSha256 = sha256Hex(Buffer.from(reqText, 'utf8'));
  writeFileSync(reqFile, reqText, { mode: 0o600, flag: 'wx' });

  try {
    const cliPath = resolve(dirname(fileURLToPath(import.meta.url)), 'cli.mjs');
    const nodeExe = process.execPath;
    if (platform === 'win32') {
      const rawCmdLine = [
        cliPath, 'maintain',
        '--elevated-batch', reqFile,
        '--elevated-result', resFile,
        '--expected-sha256', expectedSha256,
      ].map(win32QuoteArg).join(' ');
      const psQuote = s => `'${String(s).replaceAll("'", "''")}'`;
      const ps = `
        $ErrorActionPreference = 'Stop'
        $p = Start-Process -FilePath ${psQuote(nodeExe)} -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList ${psQuote(rawCmdLine)}
        [pscustomobject]@{ exitCode = [int]$p.ExitCode } | ConvertTo-Json -Compress
      `;
      const enc = Buffer.from(ps, 'utf16le').toString('base64');
      const psExe = windowsPowerShellExe();
      const r = spawnSync(psExe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', enc], {
        env: buildCleanEnv([dirname(nodeExe), dirname(psExe)]),
        windowsHide: true,
        shell: false,
        encoding: 'utf8',
        timeout: 600_000,
      });
      if (r.error || r.status !== 0) {
        const detail = (r.stderr || r.error?.message || '').trim();
        const canceled = /canceled by the user|1223/iu.test(detail);
        return {
          schemaVersion: MAINTENANCE_SCHEMA_VERSION,
          ok: false,
          canceled,
          error: canceled ? 'UAC elevation canceled by operator; pending elevated tasks preserved in queue' : `UAC elevation failed: ${detail}`,
          results: [],
          gateResults: [],
        };
      }
      const meta = JSON.parse(r.stdout.trim());
      if (!existsSync(resFile)) {
        return {
          schemaVersion: MAINTENANCE_SCHEMA_VERSION,
          ok: false,
          canceled: false,
          error: `Elevated maintenance worker exited (${meta.exitCode}) without writing a result`,
          results: [],
          gateResults: [],
        };
      }
      assertNotSymlink(resFile);
      return JSON.parse(readFileSync(resFile, 'utf8'));
    }

    // On POSIX, pass `--elevated-result -` so the root worker streams JSON over stdout instead
    // of writing a root-owned 0600 file that the non-admin caller cannot read (`EACCES`).
    const r = spawnSync('sudo', [
      nodeExe, cliPath, 'maintain',
      '--elevated-batch', reqFile,
      '--elevated-result', '-',
      '--expected-sha256', expectedSha256,
    ], {
      env: buildCleanEnv([dirname(nodeExe)]),
      stdio: ['inherit', 'pipe', 'inherit'],
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      timeout: 600_000,
    });
    const out = (r.stdout || '').trim();
    if (r.error || !out) {
      return {
        schemaVersion: MAINTENANCE_SCHEMA_VERSION,
        ok: false,
        canceled: r.status === 1,
        error: r.error?.message || `sudo maintenance worker exited (${r.status})`,
        results: [],
        gateResults: [],
      };
    }
    return JSON.parse(out);
  } finally {
    try { rmSync(reqFile, { force: true }); } catch {}
    try { rmSync(resFile, { force: true }); } catch {}
  }
}

export function runMachineMaintenance({
  syncRoot,
  machineId,
  platform = process.platform,
  dryRun = false,
  autoNonAdmin = false,
  handlerRegistry = null,
  switchframeGatesFn = null,
  releaseGatesFn = null,
  elevateBatchFn = null,
  connectorConfigPath = null,
  switchframeConfigPath = null,
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
} = {}) {
  const plan = planMachineMaintenance({
    syncRoot,
    machineId,
    platform,
    handlerRegistry,
    switchframeGatesFn,
    connectorConfigPath,
    switchframeConfigPath,
    homeDir,
    localAppData,
  });

  if (!plan.syncRootPresent) {
    return {
      schemaVersion: MAINTENANCE_SCHEMA_VERSION,
      event: 'no-sync-root',
      machineId: plan.machineId,
      syncRoot: plan.syncRoot,
      ok: true,
      applied: [],
      alreadySatisfied: [],
      failed: [],
      pendingElevatedCount: 0,
      pendingSwitchframeGatesCount: 0,
    };
  }

  if (dryRun) {
    return {
      schemaVersion: MAINTENANCE_SCHEMA_VERSION,
      event: 'dry-run',
      ok: true,
      machineId: plan.machineId,
      syncRoot: plan.syncRoot,
      pendingNonAdmin: plan.pendingNonAdmin.map(i => ({ taskId: i.task.taskId, revision: i.task.revision, kind: i.task.kind, title: i.task.title, detail: i.checkDetail })),
      pendingElevated: plan.pendingElevated.map(i => ({ taskId: i.task.taskId, revision: i.task.revision, kind: i.task.kind, title: i.task.title, detail: i.checkDetail, ...(i.task.scriptSha256 ? { scriptSha256: i.task.scriptSha256 } : {}) })),
      alreadySatisfied: plan.alreadySatisfied.map(i => ({ taskId: i.task.taskId, title: i.task.title, detail: i.checkDetail })),
      completedByReceipt: plan.completedByReceipt,
      blocked: plan.blocked || [],
      switchframeGates: plan.switchframeGates,
    };
  }

  const now = new Date().toISOString();
  const applied = [];
  const alreadySatisfied = [];
  const failed = [];
  let gateResults = [];
  let elevationUsed = false;
  let elevationCanceled = false;
  let elevationError = null;

  // 1. Record already-satisfied items cleanly so future runs skip them in O(1).
  for (const item of plan.alreadySatisfied) {
    const rec = {
      taskId: item.task.taskId,
      revision: item.task.revision,
      taskSha256: item.taskSha256,
      machineId: plan.machineId,
      status: 'already-satisfied',
      detail: item.checkDetail,
      completedAt: now,
    };
    writeMachineReceipt(plan.syncRoot, plan.machineId, rec);
    alreadySatisfied.push(rec);
  }

  // 2. Run safe non-admin items (in --auto-non-admin mode, strictly declarative non-disruptive tasks ONLY!).
  const nonAdminToRun = autoNonAdmin
    ? plan.pendingNonAdmin.filter(i => i.task.kind === 'declarative' && !i.task.disruptive && !i.elevated && !i.unknownHandler)
    : plan.pendingNonAdmin;

  if (nonAdminToRun.length > 0) {
    const nonAdminOutcome = executeMaintenanceBatchPayload({
      syncRoot: plan.syncRoot,
      machineId: plan.machineId,
      platform,
      connectorConfigPath,
      switchframeConfigPath,
      homeDir,
      localAppData,
      tasks: nonAdminToRun,
      switchframeGates: [],
    }, { handlerRegistry, releaseGatesFn });

    for (const r of nonAdminOutcome.results) {
      if (r.status === 'skipped') continue;
      writeMachineReceipt(plan.syncRoot, plan.machineId, { ...r, machineId: plan.machineId });
      if (r.status === 'applied') applied.push(r);
      else if (r.status === 'already-satisfied') alreadySatisfied.push(r);
      else failed.push(r);
    }
  }

  // 3. In interactive `gantry maintain` mode, run ALL elevated tasks + Switchframe gates in ONE single elevation batch!
  let remainingElevatedCount = plan.pendingElevated.length;
  let remainingGatesCount = plan.switchframeGates.length;

  if (!autoNonAdmin && failed.length === 0 && (plan.pendingElevated.length > 0 || plan.switchframeGates.length > 0)) {
    elevationUsed = true;
    const batchPayload = {
      schemaVersion: MAINTENANCE_SCHEMA_VERSION,
      syncRoot: plan.syncRoot,
      machineId: plan.machineId,
      platform,
      connectorConfigPath,
      switchframeConfigPath,
      homeDir,
      localAppData,
      tasks: plan.pendingElevated,
      switchframeGates: plan.switchframeGates,
    };
    const runner = typeof elevateBatchFn === 'function' ? elevateBatchFn : defaultRunElevatedBatch;
    const elevOutcome = runner(batchPayload, { platform });
    if (elevOutcome.canceled) {
      elevationCanceled = true;
      elevationError = elevOutcome.error || 'Elevation canceled by operator';
    } else if (elevOutcome.error && (!elevOutcome.results || elevOutcome.results.length === 0)) {
      elevationError = elevOutcome.error;
    } else {
      for (const r of elevOutcome.results || []) {
        if (r.status === 'skipped') continue;
        writeMachineReceipt(plan.syncRoot, plan.machineId, { ...r, machineId: plan.machineId });
        if (r.status === 'applied') { applied.push(r); remainingElevatedCount = Math.max(0, remainingElevatedCount - 1); }
        else if (r.status === 'already-satisfied') { alreadySatisfied.push(r); remainingElevatedCount = Math.max(0, remainingElevatedCount - 1); }
        else failed.push(r);
      }
      gateResults = elevOutcome.gateResults || [];
      remainingGatesCount = gateResults.filter(g => g.status !== 'released').length;
      if (gateResults.length === 0 && plan.switchframeGates.length > 0 && failed.length > 0) {
        remainingGatesCount = plan.switchframeGates.length;
      }
    }
  }

  const remainingNonAdminCount = autoNonAdmin
    ? plan.pendingNonAdmin.length - nonAdminToRun.length + failed.filter(f => nonAdminToRun.some(n => n.task.taskId === f.taskId)).length
    : failed.filter(f => nonAdminToRun.some(n => n.task.taskId === f.taskId)).length;

  const statusRecord = {
    machineId: plan.machineId,
    hostname: hostname(),
    platform,
    arch: process.arch,
    observedAt: new Date().toISOString(),
    mode: autoNonAdmin ? 'auto-non-admin' : 'attended',
    pendingNonAdminCount: remainingNonAdminCount,
    pendingElevatedCount: remainingElevatedCount,
    pendingSwitchframeGatesCount: remainingGatesCount,
    blockedCount: (plan.blocked || []).length,
    completedCount: plan.completedByReceipt.length + applied.length + alreadySatisfied.length,
    failedCount: failed.length,
    needsOperatorRun: remainingElevatedCount > 0 || remainingGatesCount > 0,
  };
  writeMachineStatus(plan.syncRoot, plan.machineId, statusRecord);

  const ok = failed.length === 0 && !elevationCanceled && !elevationError && gateResults.every(g => g.status === 'released');
  return {
    schemaVersion: MAINTENANCE_SCHEMA_VERSION,
    event: autoNonAdmin ? 'auto-non-admin-complete' : (elevationCanceled ? 'elevation-canceled' : (ok ? 'maintain-complete' : 'maintain-partial-failure')),
    ok,
    machineId: plan.machineId,
    syncRoot: plan.syncRoot,
    elevationUsed,
    elevationCanceled,
    ...(elevationError ? { elevationError } : {}),
    applied,
    alreadySatisfied,
    failed,
    blocked: plan.blocked || [],
    gateResults,
    status: statusRecord,
  };
}

export function readFleetMaintenanceStatus({ syncRoot, machineId = null } = {}) {
  if (!syncRoot || !existsSync(syncRoot)) {
    return { schemaVersion: MAINTENANCE_SCHEMA_VERSION, syncRoot: syncRoot || null, syncRootPresent: false, machines: {} };
  }
  const root = resolve(syncRoot);
  const stateDir = join(root, 'state');
  const queuesDir = join(root, 'queues');
  const machineSet = new Set();
  if (machineId) {
    machineSet.add(assertValidMachineId(machineId));
  } else {
    for (const name of listChildDirs(stateDir)) {
      if (SAFE_ID_RE.test(name)) machineSet.add(name);
    }
    for (const name of listChildDirs(queuesDir)) {
      if (name !== '_all' && SAFE_ID_RE.test(name)) machineSet.add(name);
    }
  }
  const machines = {};
  for (const m of [...machineSet].sort()) {
    const statusPath = join(stateDir, m, 'status.json');
    const st = existsSync(statusPath)
      ? (() => { try { return readVersionedState(statusPath, { label: statusPath }); } catch { return null; } })()
      : null;
    const receipts = [...loadMachineReceipts(root, m).values()];
    const queuedHost = readQueueDir(join(queuesDir, m), m).length;
    machines[m] = {
      status: st,
      hostQueueCount: queuedHost,
      receiptCount: receipts.length,
      failedReceipts: receipts.filter(r => r.status === 'failed').map(r => ({ taskId: r.taskId, detail: r.detail })),
    };
  }
  return {
    schemaVersion: MAINTENANCE_SCHEMA_VERSION,
    syncRoot: root,
    syncRootPresent: true,
    broadcastQueueCount: readQueueDir(join(queuesDir, '_all'), '_all').length,
    machines,
  };
}
