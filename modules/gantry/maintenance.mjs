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
  defaultAdminKeyDir, defaultGrantCacheDir, initAdminKeyDirect, isWindowsAdmin, win32QuoteArg,
} from '../gateway/admin-broker.mjs';
import { emitSshConfigFragments } from '../gateway/ssh-config.mjs';
import {
  mergeVersionedState, readVersionedState, writeVersionedStateAtomic,
} from '../state-contract.mjs';
import { evaluateCandidateTelemetryHealth } from '../telemetry/otlp.mjs';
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
  maintenanceConfigPath = null,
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
  const maintPath = maintenanceConfigPath || defaultMaintenanceConfigPath();
  if (existsSync(maintPath)) {
    try {
      const cfg = readVersionedState(maintPath, { label: 'maintenance.json' });
      if (typeof cfg.machineId === 'string' && SAFE_ID_RE.test(cfg.machineId)) {
        return cfg.machineId;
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
  // Prune removed Switchframe suites from the already-recursively-merged updateHealth.suites map
  // so nested unknown fields on retained suites are preserved intact.
  if (statusObj?.updateHealth && typeof statusObj.updateHealth === 'object' && statusObj.updateHealth.suites && typeof statusObj.updateHealth.suites === 'object') {
    const keepIds = new Set(Object.keys(statusObj.updateHealth.suites));
    const mergedSuites = merged.updateHealth?.suites && typeof merged.updateHealth.suites === 'object' ? merged.updateHealth.suites : {};
    const prunedSuites = {};
    for (const sid of Object.keys(mergedSuites)) {
      if (keepIds.has(sid)) prunedSuites[sid] = mergedSuites[sid];
    }
    merged.updateHealth = { ...merged.updateHealth, suites: prunedSuites };
  }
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

export function resolveWingetExecutable({
  localAppData = process.env.LOCALAPPDATA,
  programFiles = process.env.ProgramFiles || 'C:\\Program Files',
  homeDir = homedir(),
  platform = process.platform,
} = {}) {
  if (platform !== 'win32') return null;
  const local = localAppData || join(homeDir, 'AppData', 'Local');
  const candidates = [
    join(local, 'Microsoft', 'WindowsApps', 'winget.exe'),
    join(homeDir, 'AppData', 'Local', 'Microsoft', 'WindowsApps', 'winget.exe'),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  const winApps = join(programFiles, 'WindowsApps');
  if (existsSync(winApps)) {
    try {
      const dirs = listChildDirs(winApps)
        .filter(n => /^Microsoft\.DesktopAppInstaller_/iu.test(n))
        .sort()
        .reverse();
      for (const d of dirs) {
        const exe = join(winApps, d, 'winget.exe');
        if (existsSync(exe)) return exe;
      }
    } catch { /* WindowsApps may be ACL-restricted for non-admin reads. */ }
  }
  return null;
}

export function findGitExecutable({ platform = process.platform, env = process.env } = {}) {
  const candidates = platform === 'win32'
    ? [
        join(env.ProgramFiles || 'C:\\Program Files', 'Git', 'cmd', 'git.exe'),
        join(env.ProgramFiles || 'C:\\Program Files', 'Git', 'mingw64', 'bin', 'git.exe'),
        join(env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Git', 'cmd', 'git.exe'),
        join(env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local'), 'Programs', 'Git', 'cmd', 'git.exe'),
      ]
    : ['/usr/bin/git', '/usr/local/bin/git', '/opt/homebrew/bin/git'];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  const pathSep = platform === 'win32' ? ';' : ':';
  const exeName = platform === 'win32' ? 'git.exe' : 'git';
  for (const dir of String(env.PATH || '').split(pathSep)) {
    if (!dir) continue;
    const c = join(dir, exeName);
    if (existsSync(c)) return c;
  }
  return null;
}

function runPowerShell(script, { timeoutMs = 120_000, extraPath = [] } = {}) {
  const enc = Buffer.from(script, 'utf16le').toString('base64');
  const psExe = windowsPowerShellExe();
  const r = spawnSync(psExe, ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', enc], {
    env: buildCleanEnv([dirname(psExe), ...extraPath]),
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

export function reconcileManagedAuthorizedKeys(existingText, keys, { mode = 'merge', sectionId = null } = {}) {
  const uniqueKeys = [...new Set(keys)];
  const rawLines = existingText ? existingText.split(/\r?\n/u).map(l => l.trim()).filter(Boolean) : [];
  if (mode === 'exact') {
    const nextText = `${uniqueKeys.join('\n')}\n`;
    const changed = rawLines.length !== uniqueKeys.length || rawLines.some((l, i) => l !== uniqueKeys[i]);
    return { changed, content: nextText, count: uniqueKeys.length };
  }
  if (mode === 'managed-section' && sectionId) {
    const startMarker = `# aperture-managed:${sectionId}:start`;
    const endMarker = `# aperture-managed:${sectionId}:end`;
    const outside = [];
    let inSection = false;
    let foundSection = false;
    const prevSectionKeys = [];
    for (const line of rawLines) {
      if (line === startMarker) { inSection = true; foundSection = true; continue; }
      if (line === endMarker) { inSection = false; continue; }
      if (inSection) prevSectionKeys.push(line);
      else outside.push(line);
    }
    const desiredSet = new Set(uniqueKeys);
    // Keep unrelated operator keys outside the managed section, removing duplicates now owned by the section.
    const preservedOutside = outside.filter(l => !desiredSet.has(l));
    const managedBlock = [startMarker, ...uniqueKeys, endMarker];
    const finalLines = [...preservedOutside, ...managedBlock];
    const changed = !foundSection
      || prevSectionKeys.length !== uniqueKeys.length
      || prevSectionKeys.some((k, i) => k !== uniqueKeys[i])
      || preservedOutside.length !== outside.length;
    return { changed, content: `${finalLines.join('\n')}\n`, count: uniqueKeys.length };
  }
  const existingSet = new Set(rawLines);
  const finalLines = [...rawLines, ...uniqueKeys.filter(k => !existingSet.has(k))];
  const changed = finalLines.length !== rawLines.length;
  return { changed, content: `${finalLines.join('\n')}\n`, count: finalLines.length };
}

export function win32OpenSshMsiAssetPattern(arch = process.arch) {
  return arch === 'arm64' ? '^OpenSSH-ARM64-v.*\\.msi$' : '^OpenSSH-Win64-v.*\\.msi$';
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
        const allowInboxOpenSsh = Boolean(params?.allowInboxOpenSsh);
        reconcileSshdConfigLoopback('', { listenAddress, port });
        const sshdCfgPath = join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'sshd_config');

        const r = runPowerShell(`
          $s = Get-Service sshd -ErrorAction SilentlyContinue
          if (-not $s) { Write-Output 'MISSING'; exit 0 }
          $cim = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
          $st = if ($cim) { $cim.StartMode } else { 'Unknown' }
          $bin = if ($cim) { [string]$cim.PathName } else { '' }
          $isWin32Gh = $bin -match 'Program Files\\\\OpenSSH\\\\sshd\\.exe'
          $fwOpen = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -like '*OpenSSH*' -or $_.DisplayName -like '*OpenSSH*') -and
            $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True'
          }).Count
          $nonLoop = @(Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue | Where-Object {
            $_.LocalAddress -notin @('127.0.0.1', '::1')
          }).Count
          Write-Output ($s.Status.ToString() + '|' + $st + '|GH=' + $isWin32Gh + '|FW=' + $fwOpen + '|NONLOOP=' + $nonLoop)
        `, { timeoutMs: 15_000 });
        if (r.status !== 0 || !r.stdout.startsWith('Running|Auto|')) {
          return { satisfied: false, detail: `sshd state is "${r.stdout || 'unknown'}" (desired Running|Auto)` };
        }
        if (!allowInboxOpenSsh && !r.stdout.includes('|GH=True|')) {
          return { satisfied: false, detail: `sshd is not running Microsoft GitHub Win32-OpenSSH (${r.stdout}); will install PowerShell/Win32-OpenSSH` };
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
        return { satisfied: true, detail: `GitHub Win32-OpenSSH Server (sshd) is Running/Auto on ${listenAddress}:${port} with inbound firewall closed` };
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
        const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
        const ghSshdDir = join(programFiles, 'OpenSSH');
        const ghSshdExe = join(ghSshdDir, 'sshd.exe');
        const wingetExe = resolveWingetExecutable({ localAppData: ctx.localAppData, homeDir: ctx.homeDir, platform: ctx.platform });
        const extraPath = wingetExe ? [dirname(wingetExe)] : [];

        // 1. Install Microsoft's GitHub Win32-OpenSSH (PowerShell/Win32-OpenSSH via winget
        //    Microsoft.OpenSSH.Preview MSI, falling back directly to the official GitHub Releases MSI)
        //    rather than the slower inbox Windows optional capability.
        const psQuote = s => `'${String(s).replaceAll("'", "''")}'`;
        const prep = runPowerShell(`
          $ErrorActionPreference = 'Stop'
          $ProgressPreference = 'SilentlyContinue'
          $ghDir = ${psQuote(ghSshdDir)}
          $ghExe = ${psQuote(ghSshdExe)}
          $winget = ${wingetExe ? psQuote(wingetExe) : '$null'}

          if (-not (Test-Path -LiteralPath $ghExe)) {
            $installed = $false
            if ($winget -and (Test-Path -LiteralPath $winget)) {
              try {
                & $winget install --id Microsoft.OpenSSH.Preview -e --silent --accept-source-agreements --accept-package-agreements --override '/qn /norestart ADDLOCAL=Client,Server' 2>$null | Out-Null
              } catch {}
              if (Test-Path -LiteralPath $ghExe) { $installed = $true }
            }
            if (-not $installed) {
              [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
              $archPat = ${psQuote(win32OpenSshMsiAssetPattern(process.arch))}
              $rels = @(Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases?per_page=10' -Headers @{ 'User-Agent' = 'aperture-harness' } -TimeoutSec 30)
              $asset = $null
              foreach ($rel in $rels) {
                $hit = @($rel.assets | Where-Object { $_.name -match $archPat })[0]
                if ($hit) { $asset = $hit; break }
              }
              if (-not $asset) { throw "No matching Win32-OpenSSH MSI asset found for pattern $archPat" }
              $msiPath = Join-Path $env:TEMP ("win32-openssh-" + [Guid]::NewGuid().ToString('N') + ".msi")
              try {
                Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $msiPath -UseBasicParsing -TimeoutSec 120
                $msiQuoted = '"' + $msiPath + '"'
                $p = Start-Process -FilePath (Join-Path $env:SYSTEMROOT 'System32\\msiexec.exe') -ArgumentList @('/i', $msiQuoted, '/qn', '/norestart', 'ADDLOCAL=Client,Server') -Wait -PassThru -WindowStyle Hidden
                if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
                  throw "Win32-OpenSSH MSI install failed (exit $($p.ExitCode))"
                }
              } finally {
                Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
              }
            }
            if (-not (Test-Path -LiteralPath $ghExe)) {
              throw "Win32-OpenSSH install finished but $ghExe was not found"
            }
          }

          # Ensure the sshd service points to GitHub Win32-OpenSSH (C:\\Program Files\\OpenSSH\\sshd.exe) rather than inbox System32.
          $cim = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
          if (-not $cim -or ($cim.PathName -notmatch 'Program Files\\\\OpenSSH\\\\sshd\\.exe')) {
            if ($cim -and $cim.State -eq 'Running') {
              Stop-Service -Name sshd -Force -ErrorAction SilentlyContinue
            }
            $installScript = Join-Path $ghDir 'install-sshd.ps1'
            if (Test-Path -LiteralPath $installScript) {
              & $installScript | Out-Null
            } elseif ($cim) {
              & (Join-Path $env:SYSTEMROOT 'System32\\sc.exe') config sshd binPath= ('"' + $ghExe + '"') | Out-Null
            } else {
              throw "Missing $installScript and sshd service is not registered"
            }
          }

          # Wait briefly for SCM to expose sshd after MSI/install-sshd registration.
          for ($i = 0; $i -lt 15; $i++) {
            if (Get-Service sshd -ErrorAction SilentlyContinue) { break }
            Start-Sleep -Seconds 1
          }
          if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
            throw 'sshd service was not registered after Win32-OpenSSH installation'
          }

          # Immediately disable inbound OpenSSH firewall rules BEFORE starting sshd!
          if (-not $${allowFirewall ? 'true' : 'false'}) {
            Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
              ($_.Name -like '*OpenSSH*' -or $_.DisplayName -like '*OpenSSH*') -and
              $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True'
            } | Disable-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
          }
          Set-Service -Name sshd -StartupType Automatic
          Write-Output 'PREP_OK'
        `, { timeoutMs: 300_000, extraPath });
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
        return { detail: `Configured GitHub Win32-OpenSSH Server (sshd) on ${listenAddress}:${port} (Running/Auto, inbound firewall ${allowFirewall ? 'allowed' : 'disabled'})` };
      },
    },

    'sync-admin-authorized-keys': {
      elevated: true,
      check(params, ctx) {
        const keys = validatePublicKeysList(params.publicKeys);
        const mode = params.mode === 'exact' ? 'exact' : (params.mode === 'managed-section' ? 'managed-section' : 'merge');
        const sectionId = typeof params.sectionId === 'string' && SAFE_ID_RE.test(params.sectionId) ? params.sectionId : null;
        const targetFile = params.targetPath
          ? resolve(params.targetPath)
          : (ctx.platform === 'win32'
              ? join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'administrators_authorized_keys')
              : '/root/.ssh/authorized_keys');
        if (!existsSync(targetFile)) {
          return { satisfied: false, detail: `Missing ${targetFile}` };
        }
        let rawText;
        try {
          rawText = readFileSync(targetFile, 'utf8');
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
        const rec = reconcileManagedAuthorizedKeys(rawText, keys, { mode, sectionId });
        if (rec.changed) {
          return { satisfied: false, detail: `${targetFile} requires authorized-keys reconciliation (${mode})` };
        }
        return { satisfied: true, detail: `All ${keys.length} admin SSH public key(s) reconciled in ${targetFile} with verified ACL` };
      },
      apply(params, ctx) {
        const keys = validatePublicKeysList(params.publicKeys);
        const mode = params.mode === 'exact' ? 'exact' : (params.mode === 'managed-section' ? 'managed-section' : 'merge');
        const sectionId = typeof params.sectionId === 'string' && SAFE_ID_RE.test(params.sectionId) ? params.sectionId : null;
        const targetFile = params.targetPath
          ? resolve(params.targetPath)
          : (ctx.platform === 'win32'
              ? join(process.env.ProgramData || 'C:\\ProgramData', 'ssh', 'administrators_authorized_keys')
              : '/root/.ssh/authorized_keys');
        mkdirSync(dirname(targetFile), { recursive: true });
        assertNotSymlink(targetFile);
        const existingText = existsSync(targetFile) ? readFileSync(targetFile, 'utf8') : '';
        const rec = reconcileManagedAuthorizedKeys(existingText, keys, { mode, sectionId });
        // Write to a fresh temp file, lock owner + exact DACL before moving into place (zero stale ACEs).
        const tmpFile = `${targetFile}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
        try {
          writeFileSync(tmpFile, rec.content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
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
        return { detail: `Synced ${rec.count} key(s) into ${targetFile} (${mode}) with Administrators/SYSTEM-only ACL` };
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
          const wingetExe = resolveWingetExecutable({ localAppData: ctx.localAppData, homeDir: ctx.homeDir, platform: ctx.platform }) || 'winget.exe';
          const r = spawnSync(wingetExe, [
            'install', '--id', 'RedHat.Podman', '-e',
            '--accept-source-agreements', '--accept-package-agreements', '--silent',
          ], { env: buildCleanEnv(wingetExe.includes('\\') ? [dirname(wingetExe)] : []), windowsHide: true, shell: false, encoding: 'utf8', timeout: 300_000 });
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
        if (res.includeMissing) {
          return { satisfied: false, detail: `SSH config ~/.ssh/config is missing Aperture Include directive for ${targetConf}` };
        }
        if (res.plannedFiles?.[ns]?.contentSha256 && sha256Hex(readFileSync(targetConf, 'utf8')) === res.plannedFiles[ns].contentSha256) {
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
        if (cur.loadout && typeof cur.loadout === 'object' && !cur.loadout.machineId) {
          return { satisfied: false, detail: `Switchframe config loadout is missing machineId (${sfPath})` };
        }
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
        // Switchframe requires `loadout.machineId` whenever `loadout` is non-null; populate from local machineId if absent.
        if (next.loadout && typeof next.loadout === 'object' && !Array.isArray(next.loadout)) {
          if (typeof next.loadout.machineId !== 'string' || !next.loadout.machineId.trim()) {
            next.loadout = {
              machineId: ctx.machineId || resolveLocalMachineId({ switchframeConfigPath: sfPath }),
              ...next.loadout,
            };
          }
          if (next.loadout.allowedSuites === undefined) {
            next.loadout = { ...next.loadout, allowedSuites: {} };
          }
        }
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

export function parseSwitchframeGateExport(exported) {
  if (!exported || typeof exported !== 'object' || !Array.isArray(exported.items)) return null;
  const planHash = typeof exported.planHash === 'string' && /^[0-9a-f]{64}$/iu.test(exported.planHash)
    ? exported.planHash.toLowerCase()
    : null;
  if (!planHash) return null;
  const gates = [];
  for (const item of exported.items) {
    if (!item || typeof item !== 'object') return null;
    if (item.kind === 'loadout-gate') {
      gates.push({
        kind: 'loadout-gate',
        gateId: item.gateId || 'loadout-membership',
        title: item.title || 'Loadout membership change',
        requiresElevation: Boolean(item.requiresElevation),
        revision: typeof item.revision === 'string' ? item.revision : null,
        planHash,
        detail: item,
      });
    } else if (item.kind === 'suite-gate' && typeof item.suiteId === 'string' && item.suiteId.trim()) {
      gates.push({
        kind: 'suite-gate',
        suiteId: item.suiteId.trim(),
        gateId: typeof item.gateId === 'string' ? item.gateId : null,
        gateKind: typeof item.gateKind === 'string' ? item.gateKind : 'disruptive',
        title: item.title || `${item.suiteId.trim()}: ${item.gateId || 'gate'}`,
        requiresElevation: Boolean(item.requiresElevation),
        revision: typeof item.revision === 'string' ? item.revision : null,
        planHash,
        count: 1,
        gates: [item],
      });
    } else {
      // Never omit unrepresentable items while keeping the full planHash; fail closed instead.
      return null;
    }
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
    ...(gate.gateId ? ['--gate', gate.gateId] : []),
    ...(gate.revision ? ['--revision', gate.revision] : []),
  ];
}

export function buildSwitchframeGateDrainArgs(gates, { dedupeKey = null } = {}) {
  if (!Array.isArray(gates) || gates.length === 0) return null;
  const planHashes = [...new Set(gates.map(g => g?.planHash).filter(h => typeof h === 'string' && /^[0-9a-f]{64}$/iu.test(h)))];
  if (planHashes.length !== 1 || !gates.every(g => g?.planHash === planHashes[0])) return null;
  const includeLoadout = gates.some(g => g.kind === 'loadout-gate');
  return [
    'gate', 'drain', '--plan-hash', planHashes[0],
    ...(includeLoadout ? ['--include-loadout'] : []),
    ...(dedupeKey ? ['--dedupe-key', String(dedupeKey)] : []),
    '--by', 'maintain',
  ];
}

function isUnsupportedGateExportResult(res) {
  if (!res || res.error || res.status === 0) return false;
  const combined = `${res.stderr || ''}\n${res.stdout || ''}`.trim();
  if (!combined) return false;
  // N-1 Switchframe prints `Usage: gate <list|release> ...` (without `export`).
  if (/Usage:\s*gate\s*<[^>]*\blist\b[^>]*>/iu.test(combined) && !/\bexport\b/iu.test(combined)) {
    return true;
  }
  return /\b(?:unknown|unsupported|unrecognized)\b[^\n]*\b(?:sub)?command\b/iu.test(combined)
    || /\bunknown\b[^\n]*\bexport\b/iu.test(combined);
}

function resolveSwitchframeTargetFromConfig({ switchframeBin = null, switchframeRoot = null, switchframeConfigPath = null, platform = process.platform } = {}) {
  const sfRoot = switchframeRoot
    ? resolve(switchframeRoot)
    : (switchframeConfigPath ? dirname(resolve(switchframeConfigPath)) : null);
  const sfBin = switchframeBin
    || (sfRoot
      ? join(sfRoot, 'bin', platform === 'win32' ? 'switchframe.cmd' : 'switchframe')
      : (platform === 'win32'
        ? join(process.env.LOCALAPPDATA || homedir(), '.aperture', 'switchframe', 'bin', 'switchframe.cmd')
        : join(homedir(), '.local', 'share', 'aperture', 'switchframe', 'bin', 'switchframe')));
  return { sfBin, sfRoot };
}

export function discoverPendingSwitchframeGates({
  switchframeBin = null,
  switchframeRoot = null,
  switchframeConfigPath = null,
  platform = process.platform,
  runner = null,
} = {}) {
  const { sfBin, sfRoot } = resolveSwitchframeTargetFromConfig({ switchframeBin, switchframeRoot, switchframeConfigPath, platform });
  if (!runner && !existsSync(sfBin)) return [];
  const isWinCmd = platform === 'win32' && /\.(?:cmd|bat)$/iu.test(sfBin);
  const rootArgs = sfRoot ? ['--root', sfRoot] : [];
  const runSf = subArgs => {
    const fullArgs = [...subArgs, ...rootArgs];
    if (runner) return runner(sfBin, fullArgs);
    const cmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : sfBin;
    const args = isWinCmd ? ['/d', '/c', sfBin, ...fullArgs] : fullArgs;
    return spawnSync(cmd, args, {
      env: buildCleanEnv([dirname(sfBin)]),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: 15_000,
    });
  };

  // Prefer Switchframe's canonical SHA-256 planHash-bound `gate export` contract.
  // Only fall back to N-1 `gate list` when Switchframe explicitly reports `gate export` unsupported;
  // surface execution errors or invalid/missing planHash payloads instead of silently dropping drift checks.
  const exp = runSf(['gate', 'export']);
  if (!exp.error && exp.status === 0) {
    let rawExport;
    try {
      rawExport = JSON.parse(String(exp.stdout || '').trim());
    } catch (err) {
      throw new Error(`Invalid JSON from Switchframe "gate export": ${err.message}`);
    }
    const parsed = parseSwitchframeGateExport(rawExport);
    if (!parsed) {
      throw new Error('Invalid Switchframe "gate export" response: missing valid SHA-256 planHash or items array');
    }
    return parsed;
  }

  if (!isUnsupportedGateExportResult(exp)) {
    const detail = (exp.stderr || exp.stdout || exp.error?.message || `exit ${exp.status}`).trim();
    throw new Error(`Switchframe "gate export" failed: ${detail}`);
  }

  const r = runSf(['gate', 'list']);
  if (r.error || r.status !== 0 || !r.stdout) {
    const detail = (r.stderr || r.stdout || r.error?.message || `exit ${r.status}`).trim();
    throw new Error(`Switchframe N-1 "gate list" fallback failed: ${detail}`);
  }
  try {
    return parseSwitchframeGateList(JSON.parse(r.stdout.trim()));
  } catch (err) {
    throw new Error(`Invalid JSON from Switchframe "gate list": ${err.message}`);
  }
}

export function releaseSwitchframeGates(gates, {
  switchframeBin = null,
  switchframeRoot = null,
  switchframeConfigPath = null,
  platform = process.platform,
  dedupeKey = null,
  runner = null,
} = {}) {
  if (!gates?.length) return [];
  const { sfBin, sfRoot } = resolveSwitchframeTargetFromConfig({ switchframeBin, switchframeRoot, switchframeConfigPath, platform });
  const isWinCmd = platform === 'win32' && /\.(?:cmd|bat)$/iu.test(sfBin);
  const rootArgs = sfRoot ? ['--root', sfRoot] : [];
  const runSf = subArgs => {
    const fullArgs = [...subArgs, ...rootArgs];
    if (runner) return runner(sfBin, fullArgs);
    const cmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : sfBin;
    const args = isWinCmd ? ['/d', '/c', sfBin, ...fullArgs] : fullArgs;
    return spawnSync(cmd, args, {
      env: buildCleanEnv([dirname(sfBin)]),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: 120_000,
    });
  };

  // Atomic planHash-bound drain when gates came from Switchframe's `gate export` contract!
  const drainArgs = buildSwitchframeGateDrainArgs(gates, { dedupeKey });
  if (drainArgs) {
    const r = runSf(drainArgs);
    if (!r.error && r.status === 0) {
      return gates.map(g => ({ ...g, status: 'released', via: 'gate-drain' }));
    }
    const errMsg = (r.stderr || r.stdout || r.error?.message || 'gate drain failed').trim();
    return gates.map(g => ({ ...g, status: 'failed', via: 'gate-drain', error: errMsg }));
  }

  // N-1 Switchframe fallback: release each gate sequentially.
  const results = [];
  for (const g of gates) {
    let sub;
    try {
      sub = buildSwitchframeGateReleaseArgs(g);
    } catch (err) {
      results.push({ ...g, status: 'failed', error: err.message });
      continue;
    }
    const r = runSf(sub);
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
  queueOverlay = null,
  handlerRegistry = null,
  switchframeGatesFn = null,
  switchframeRoot = null,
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

  // Merge `_all` broadcast queue and `<machineId>` queue (machine-specific wins on identical taskId),
  // applying any in-memory dry-run overlay (proposed additions/updates and retirements).
  const allItems = readQueueDir(join(root, 'queues', '_all'), '_all');
  const hostItems = readQueueDir(join(root, 'queues', validMachine), validMachine);
  const mergedMap = new Map();
  for (const it of allItems) mergedMap.set(it.task.taskId, it);
  for (const it of hostItems) mergedMap.set(it.task.taskId, it);
  if (queueOverlay) {
    if (Array.isArray(queueOverlay.removeTaskIds)) {
      for (const id of queueOverlay.removeTaskIds) mergedMap.delete(id);
    }
    if (Array.isArray(queueOverlay.addOrReplace)) {
      for (const it of queueOverlay.addOrReplace) mergedMap.set(it.task.taskId, it);
    }
  }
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
    : discoverPendingSwitchframeGates({
      platform,
      switchframeConfigPath: switchframeConfigPath || ctx.switchframeConfigPath || null,
      switchframeRoot: switchframeRoot || ctx.switchframeRoot || null,
    });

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
        : releaseSwitchframeGates(payload.switchframeGates, {
          platform: ctx.platform,
          switchframeConfigPath: payload.switchframeConfigPath || null,
          switchframeRoot: payload.switchframeRoot || null,
        }))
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
        timeout: 1_200_000,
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

export function expandLeadingTilde(value, homeDir = homedir()) {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed) return '';
  if (trimmed === '~') return homeDir;
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return join(homeDir, trimmed.slice(2));
  }
  return trimmed;
}

const SAFE_NAMESPACE_RE = /^[a-z0-9][a-z0-9-]{0,31}$/u;

function normalizeSingleFleet(raw, { homeDir = homedir(), label = 'fleet.json' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected fleet JSON object`);
  }
  const ver = raw.schemaVersion === undefined ? 1 : raw.schemaVersion;
  if (!Number.isInteger(ver) || ver < 1 || ver > MAINTENANCE_SCHEMA_VERSION) {
    throw new Error(`Unsupported schemaVersion ${String(ver)} in ${label} (supports <= ${MAINTENANCE_SCHEMA_VERSION})`);
  }
  assertNoPrivateKeySecrets(raw, label);

  const namespace = typeof raw.namespace === 'string' && SAFE_NAMESPACE_RE.test(raw.namespace)
    ? raw.namespace
    : (() => { throw new Error(`Invalid namespace in ${label}: "${raw.namespace}"`); })();
  const harnessId = typeof raw.harnessId === 'string' && SAFE_ID_RE.test(raw.harnessId)
    ? raw.harnessId
    : namespace;
  if (!raw.machines || typeof raw.machines !== 'object' || Array.isArray(raw.machines)) {
    throw new Error(`Invalid ${label}: expected "machines" object`);
  }

  const defaults = raw.defaults && typeof raw.defaults === 'object' && !Array.isArray(raw.defaults) ? raw.defaults : {};
  const sshdDef = defaults.sshd && typeof defaults.sshd === 'object' ? defaults.sshd : {};
  const defaultSshd = {
    listenAddress: typeof sshdDef.listenAddress === 'string' && sshdDef.listenAddress.trim() ? sshdDef.listenAddress.trim() : '127.0.0.1',
    port: sshdDef.port !== undefined ? Number(sshdDef.port) : 22,
    allowFirewall: Boolean(sshdDef.allowFirewall),
  };
  reconcileSshdConfigLoopback('', { listenAddress: defaultSshd.listenAddress, port: defaultSshd.port });

  const keySet = new Set();
  const addKey = k => {
    if (typeof k !== 'string' || !k.trim()) return;
    const clean = k.trim();
    assertNoPrivateKeySecrets(clean, `${label} SSH public key`);
    if (!SAFE_PUBKEY_RE.test(clean)) {
      throw new Error(`Invalid SSH public key in ${label}: "${clean.slice(0, 40)}"`);
    }
    keySet.add(clean);
  };
  if (Array.isArray(raw.authorizedPublicKeys)) {
    for (const k of raw.authorizedPublicKeys) addKey(k);
  }

  const machines = {};
  for (const [mId, mRaw] of Object.entries(raw.machines)) {
    assertValidMachineId(mId);
    if (!mRaw || typeof mRaw !== 'object' || Array.isArray(mRaw)) {
      throw new Error(`Invalid machine spec "${mId}" in ${label}`);
    }
    const user = typeof mRaw.user === 'string' && mRaw.user.trim()
      ? mRaw.user.trim()
      : (typeof defaults.user === 'string' && defaults.user.trim() ? defaults.user.trim() : null);
    if (!user) throw new Error(`Machine "${mId}" in ${label} requires "user" (or defaults.user)`);
    const adminUser = typeof mRaw.adminUser === 'string' && mRaw.adminUser.trim()
      ? mRaw.adminUser.trim()
      : (typeof defaults.adminUser === 'string' && defaults.adminUser.trim() ? defaults.adminUser.trim() : user);
    const rolesSrc = Array.isArray(mRaw.roles) && mRaw.roles.length
      ? mRaw.roles
      : (Array.isArray(defaults.roles) && defaults.roles.length ? defaults.roles : ['user']);
    const roles = [...new Set(rolesSrc.map(r => {
      if (r !== 'user' && r !== 'admin') throw new Error(`Unsupported SSH role "${r}" for "${mId}" in ${label}`);
      return r;
    }))];
    const platSrc = Array.isArray(mRaw.platforms) && mRaw.platforms.length
      ? mRaw.platforms.map(String)
      : (typeof mRaw.platform === 'string' && mRaw.platform.trim()
          ? [mRaw.platform.trim()]
          : (typeof defaults.platform === 'string' && defaults.platform.trim() ? [defaults.platform.trim()] : null));
    const idFileRaw = typeof mRaw.identityFile === 'string' && mRaw.identityFile.trim()
      ? mRaw.identityFile.trim()
      : (typeof defaults.identityFile === 'string' && defaults.identityFile.trim() ? defaults.identityFile.trim() : '');
    const identityFile = idFileRaw ? expandLeadingTilde(idFileRaw, homeDir) : null;
    const mSshdRaw = mRaw.sshd && typeof mRaw.sshd === 'object' ? mRaw.sshd : {};
    const mSshd = {
      listenAddress: typeof mSshdRaw.listenAddress === 'string' && mSshdRaw.listenAddress.trim()
        ? mSshdRaw.listenAddress.trim()
        : defaultSshd.listenAddress,
      port: mSshdRaw.port !== undefined
        ? Number(mSshdRaw.port)
        : (mRaw.adminPort !== undefined ? Number(mRaw.adminPort) : defaultSshd.port),
      allowFirewall: mSshdRaw.allowFirewall !== undefined ? Boolean(mSshdRaw.allowFirewall) : defaultSshd.allowFirewall,
    };
    reconcileSshdConfigLoopback('', { listenAddress: mSshd.listenAddress, port: mSshd.port });

    if (typeof mRaw.sshPublicKey === 'string') addKey(mRaw.sshPublicKey);
    if (Array.isArray(mRaw.sshPublicKeys)) {
      for (const k of mRaw.sshPublicKeys) addKey(k);
    }

    machines[mId] = {
      machineId: mId,
      user,
      adminUser,
      roles,
      platforms: platSrc,
      identityFile,
      shortAlias: mRaw.shortAlias !== undefined ? Boolean(mRaw.shortAlias) : (defaults.shortAlias !== false),
      aliases: Array.isArray(mRaw.aliases) ? mRaw.aliases.map(String) : [],
      management: mRaw.management === 'consumer' ? 'consumer' : (defaults.management === 'consumer' ? 'consumer' : 'owner'),
      hostFingerprint: typeof mRaw.hostFingerprint === 'string' && mRaw.hostFingerprint.trim() ? mRaw.hostFingerprint.trim() : null,
      trustedAdminKeys: mRaw.trustedAdminKeys && typeof mRaw.trustedAdminKeys === 'object'
        ? mRaw.trustedAdminKeys
        : (defaults.trustedAdminKeys && typeof defaults.trustedAdminKeys === 'object' ? defaults.trustedAdminKeys : {}),
      sshd: mSshd,
      ...(mRaw.gateway ? { gateway: mRaw.gateway } : {}),
    };
  }

  return {
    ...raw,
    schemaVersion: ver,
    harnessId,
    namespace,
    policy: typeof raw.policy === 'string' ? raw.policy : (typeof defaults.policy === 'string' ? defaults.policy : 'namespace-only'),
    eagerAdminAliases: Boolean(raw.eagerAdminAliases),
    authorizedPublicKeys: [...keySet].sort(),
    machines,
  };
}

export function normalizeFleetIntent(raw, { homeDir = homedir(), label = 'fleet.json' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected JSON object`);
  }
  const ver = raw.schemaVersion === undefined ? 1 : raw.schemaVersion;
  if (!Number.isInteger(ver) || ver < 1 || ver > MAINTENANCE_SCHEMA_VERSION) {
    throw new Error(`Unsupported schemaVersion ${String(ver)} in ${label} (supports <= ${MAINTENANCE_SCHEMA_VERSION})`);
  }
  assertNoPrivateKeySecrets(raw, label);
  if (Array.isArray(raw.fleets)) {
    return raw.fleets.map((f, idx) => normalizeSingleFleet({ schemaVersion: f?.schemaVersion ?? ver, ...f }, { homeDir, label: `${label}#fleets[${idx}]` }));
  }
  return [normalizeSingleFleet(raw, { homeDir, label })];
}

function defaultFleetRelPathFromLoadoutFile(loadoutFile) {
  const clean = String(loadoutFile || 'config/aperture/loadout.json').replaceAll('\\', '/').replace(/^\/+/u, '');
  const idx = clean.lastIndexOf('/');
  return idx === -1 ? 'fleet.json' : `${clean.slice(0, idx)}/fleet.json`;
}

// Generic, org-neutral discovery of declarative fleet SSH intent (`fleet.json`) from:
//   1. Explicit `--fleet-spec <path>`
//   2. `~/.aperture/maintenance.json` (`fleetSpecPath` or `knowledgeRepoPath` + `fleetSpecRelPath`)
//   3. Switchframe's bound knowledge-repo mirror (`loadout.source` local-path or git-main mirror)
export function resolveFleetIntent({
  explicitSpecPath = null,
  maintenanceConfigPath = null,
  switchframeConfigPath = null,
  switchframeRoot = null,
  homeDir = homedir(),
  platform = process.platform,
  gitRunner = null,
} = {}) {
  if (typeof explicitSpecPath === 'string' && explicitSpecPath.trim()) {
    const abs = resolve(explicitSpecPath.trim());
    if (!existsSync(abs)) throw new Error(`Fleet spec file not found: ${abs}`);
    const raw = readVersionedState(abs, { label: abs });
    return { found: true, source: 'explicit', specPath: abs, fleets: normalizeFleetIntent(raw, { homeDir, label: abs }) };
  }

  const maintCfgPath = maintenanceConfigPath || defaultMaintenanceConfigPath({ homeDir });
  if (existsSync(maintCfgPath)) {
    const cfg = readVersionedState(maintCfgPath, { label: maintCfgPath });
    if (typeof cfg.fleetSpecPath === 'string' && cfg.fleetSpecPath.trim()) {
      const abs = resolve(expandLeadingTilde(cfg.fleetSpecPath.trim(), homeDir));
      if (existsSync(abs)) {
        const raw = readVersionedState(abs, { label: abs });
        return { found: true, source: 'maintenance-config', specPath: abs, fleets: normalizeFleetIntent(raw, { homeDir, label: abs }) };
      }
    }
    if (typeof cfg.knowledgeRepoPath === 'string' && cfg.knowledgeRepoPath.trim()) {
      const repoDir = resolve(expandLeadingTilde(cfg.knowledgeRepoPath.trim(), homeDir));
      const rel = typeof cfg.fleetSpecRelPath === 'string' && cfg.fleetSpecRelPath.trim()
        ? cfg.fleetSpecRelPath.trim()
        : 'config/aperture/fleet.json';
      const candidate = resolveContainedPath(repoDir, rel);
      if (existsSync(candidate)) {
        const raw = readVersionedState(candidate, { label: candidate });
        return { found: true, source: 'knowledge-repo-path', specPath: candidate, fleets: normalizeFleetIntent(raw, { homeDir, label: candidate }) };
      }
    }
  }

  const sfCfgPath = switchframeConfigPath || defaultSwitchframeConfigPath();
  if (existsSync(sfCfgPath)) {
    let sfCfg;
    try { sfCfg = JSON.parse(readFileSync(sfCfgPath, 'utf8').replace(/^\uFEFF/u, '')); } catch { sfCfg = null; }
    const src = sfCfg?.loadout?.source;
    if (src && typeof src === 'object') {
      const fleetRel = typeof src.fleetFile === 'string' && src.fleetFile.trim()
        ? src.fleetFile.trim().replaceAll('\\', '/').replace(/^\/+/u, '')
        : defaultFleetRelPathFromLoadoutFile(src.file);

      // Local-folder / local-path loadout source (Switchframe uses `folder`; also accept `path`).
      const localDir = typeof src.folder === 'string' && src.folder.trim()
        ? src.folder.trim()
        : (typeof src.path === 'string' && src.path.trim()
            ? src.path.trim()
            : ((src.mode === 'local-folder' || src.mode === 'local-path') && typeof src.repo === 'string' && existsSync(src.repo) ? src.repo : null));
      if (localDir && existsSync(localDir)) {
        const candidate = resolveContainedPath(localDir, fleetRel);
        if (existsSync(candidate)) {
          const raw = readVersionedState(candidate, { label: candidate });
          return { found: true, source: 'switchframe-local-loadout', specPath: candidate, fleets: normalizeFleetIntent(raw, { homeDir, label: candidate }) };
        }
      }

      // Git-backed Switchframe loadout mirror (`<switchframeRoot>/sources/loadout` at `refs/switchframe/<branch>`).
      const sfRoot = switchframeRoot ? resolve(switchframeRoot) : dirname(sfCfgPath);
      const mirrorDir = join(sfRoot, 'sources', 'loadout');
      const branch = typeof src.branch === 'string' && src.branch.trim() ? src.branch.trim() : 'main';
      if (existsSync(mirrorDir)) {
        const refSpec = `refs/switchframe/${branch}:${fleetRel}`;
        let outText = null;
        if (typeof gitRunner === 'function') {
          const r = gitRunner(mirrorDir, ['show', refSpec]);
          if (r && r.status === 0 && r.stdout) outText = r.stdout;
        } else {
          const gitExe = findGitExecutable({ platform });
          if (gitExe) {
            const r = spawnSync(gitExe, ['-C', mirrorDir, 'show', refSpec], {
              env: buildCleanEnv([dirname(gitExe)]),
              windowsHide: true,
              shell: false,
              encoding: 'utf8',
              timeout: 10_000,
            });
            if (!r.error && r.status === 0 && r.stdout) outText = r.stdout;
          }
        }
        if (outText) {
          const parsed = JSON.parse(outText);
          return {
            found: true,
            source: 'switchframe-git-loadout',
            specPath: `${mirrorDir}#${refSpec}`,
            fleets: normalizeFleetIntent(parsed, { homeDir, label: refSpec }),
          };
        }
      }
    }
  }

  return { found: false, source: null, specPath: null, fleets: [] };
}

export function deriveFleetMaintenanceTasks(fleet, { machineId = null, targetAllMachines = false } = {}) {
  const ns = fleet.namespace;
  const prefix = `fleet-${ns}`;
  const targets = targetAllMachines
    ? Object.keys(fleet.machines).sort()
    : (machineId && fleet.machines[machineId] ? [machineId] : []);
  const out = [];

  for (const mId of targets) {
    const spec = fleet.machines[mId];
    if (!spec.roles.includes('admin')) continue;
    const isWin = !spec.platforms || spec.platforms.includes('win32');
    const sshdTaskId = `${prefix}-01-ensure-system-sshd`;
    const keysTaskId = `${prefix}-02-sync-admin-authorized-keys`;
    const portTaskId = `${prefix}-03-enable-connector-admin-port`;

    if (isWin) {
      out.push({
        target: mId,
        taskId: sshdTaskId,
        handler: 'ensure-system-sshd',
        elevated: true,
        disruptive: false,
        platforms: ['win32'],
        dependsOn: [],
        title: `Ensure GitHub Win32-OpenSSH Server (${spec.sshd.listenAddress}:${spec.sshd.port}, firewall ${spec.sshd.allowFirewall ? 'allowed' : 'closed'})`,
        params: {
          listenAddress: spec.sshd.listenAddress,
          port: spec.sshd.port,
          allowFirewall: spec.sshd.allowFirewall,
        },
      });
    }

    const keysDeps = isWin ? [sshdTaskId] : [];
    const hasKeys = Array.isArray(fleet.authorizedPublicKeys) && fleet.authorizedPublicKeys.length > 0;
    if (hasKeys) {
      out.push({
        target: mId,
        taskId: keysTaskId,
        handler: 'sync-admin-authorized-keys',
        elevated: true,
        disruptive: false,
        platforms: spec.platforms || null,
        dependsOn: keysDeps,
        title: `Sync ${fleet.authorizedPublicKeys.length} fleet SSH public key(s) into admin authorized_keys`,
        params: {
          mode: 'managed-section',
          sectionId: `fleet-${ns}`,
          publicKeys: fleet.authorizedPublicKeys,
        },
      });
    }

    out.push({
      target: mId,
      taskId: portTaskId,
      handler: 'reconcile-gateway-connector',
      elevated: false,
      disruptive: false,
      platforms: spec.platforms || null,
      dependsOn: hasKeys ? [keysTaskId] : keysDeps,
      title: `Enable ssh.adminPort=${spec.sshd.port} in local Gateway connector config`,
      params: {
        patch: { ssh: { adminPort: spec.sshd.port } },
      },
    });
  }
  return out;
}

function sameSortedStrings(a, b) {
  const sa = Array.isArray(a) ? [...a].map(String).sort() : null;
  const sb = Array.isArray(b) ? [...b].map(String).sort() : null;
  if (sa === null && sb === null) return true;
  if (sa === null || sb === null || sa.length !== sb.length) return false;
  return sa.every((v, i) => v === sb[i]);
}

// Compares understood desired fields against an existing task while tolerating unknown N+1 fields
// inside `existing` and `existing.params` so compatible cross-release records never spin revisions.
function derivedTaskMatchesExisting(existing, desired) {
  if (!existing || existing.kind !== 'declarative') return false;
  if (existing.handler !== desired.handler) return false;
  if (Boolean(existing.elevated) !== Boolean(desired.elevated)) return false;
  if (Boolean(existing.disruptive) !== Boolean(desired.disruptive)) return false;
  if (!sameSortedStrings(existing.platforms ?? null, desired.platforms ?? null)) return false;
  if (!sameSortedStrings(existing.dependsOn ?? [], desired.dependsOn ?? [])) return false;
  return shallowSubsetMatches(existing.params ?? {}, desired.params ?? {});
}

export function reconcileFleetIntentQueues({
  syncRoot,
  machineId,
  fleets,
  targetAllMachines = false,
  dryRun = false,
} = {}) {
  if (!syncRoot || !Array.isArray(fleets) || fleets.length === 0) {
    return { created: [], updated: [], unchanged: [], retired: [], migratedReceipts: [], queueOverlay: { addOrReplace: [], removeTaskIds: [] } };
  }
  const root = resolve(syncRoot);
  const created = [];
  const updated = [];
  const unchanged = [];
  const retired = [];
  const migratedReceipts = [];
  const overlayAdd = [];
  const overlayRemove = [];

  // Index any completed `_all` tasks on this machine so migrating from earlier ad-hoc
  // broadcast tasks with identical handler+params avoids redundant UAC prompts!
  const localReceipts = machineId ? loadMachineReceipts(root, machineId) : new Map();
  const broadcastTasks = readQueueDir(join(root, 'queues', '_all'), '_all');
  const completedBroadcastBySig = new Map();
  if (machineId) {
    for (const item of broadcastTasks) {
      const rec = localReceipts.get(item.task.taskId);
      if (
        rec
        && (rec.status === 'applied' || rec.status === 'already-satisfied')
        && rec.revision === item.task.revision
        && rec.taskSha256 === item.taskSha256
        && item.task.kind === 'declarative'
        // Never carry over inbox ensure-system-sshd or merge-only keys blindly; let managed-section reconcile!
        && item.task.handler !== 'ensure-system-sshd'
      ) {
        const sig = JSON.stringify({ handler: item.task.handler, params: item.task.params ?? {} });
        completedBroadcastBySig.set(sig, item.task.taskId);
      }
    }
  }

  const desiredByTarget = new Map();
  const managedPrefixes = new Set(fleets.map(f => `fleet-${f.namespace}-`));
  const targetsToAudit = new Set();
  if (machineId) targetsToAudit.add(machineId);

  for (const fleet of fleets) {
    if (targetAllMachines) {
      for (const mId of Object.keys(fleet.machines)) targetsToAudit.add(mId);
    }
    const desiredList = deriveFleetMaintenanceTasks(fleet, { machineId, targetAllMachines });
    for (const desired of desiredList) {
      targetsToAudit.add(desired.target);
      if (!desiredByTarget.has(desired.target)) desiredByTarget.set(desired.target, new Set());
      desiredByTarget.get(desired.target).add(desired.taskId);

      const qPath = join(root, 'queues', desired.target, `${desired.taskId}.json`);
      let existing = null;
      if (existsSync(qPath)) {
        existing = readVersionedState(qPath, { label: qPath });
      }
      if (existing && derivedTaskMatchesExisting(existing, desired)) {
        unchanged.push({ target: desired.target, taskId: desired.taskId, revision: existing.revision });
        continue;
      }
      const nextRev = existing ? Number(existing.revision || 1) + 1 : 1;
      if (dryRun) {
        const previewTask = validateMaintenanceTask({
          ...(existing || {}),
          schemaVersion: MAINTENANCE_SCHEMA_VERSION,
          taskId: desired.taskId,
          revision: nextRev,
          target: desired.target,
          kind: 'declarative',
          handler: desired.handler,
          params: existing?.params ? { ...existing.params, ...desired.params } : desired.params,
          title: desired.title,
          elevated: desired.elevated,
          disruptive: desired.disruptive,
          platforms: desired.platforms,
          dependsOn: desired.dependsOn,
          derivedBy: 'fleet-intent',
        }, { defaultTarget: desired.target });
        if (desired.target === machineId) {
          overlayAdd.push({ task: previewTask, filePath: qPath, taskSha256: computeTaskFingerprint(previewTask) });
        }
        (existing ? updated : created).push({ target: desired.target, taskId: desired.taskId, revision: nextRev });
        continue;
      }
      const enq = enqueueMaintenanceTask({
        syncRoot: root,
        target: desired.target,
        taskId: desired.taskId,
        revision: nextRev,
        kind: 'declarative',
        handler: desired.handler,
        params: desired.params,
        title: desired.title,
        elevated: desired.elevated,
        disruptive: desired.disruptive,
        platforms: desired.platforms,
        dependsOn: desired.dependsOn,
      });
      (existing ? updated : created).push({ target: desired.target, taskId: desired.taskId, revision: enq.revision });

      // If this machine already completed an identical broadcast task with the exact same handler+params,
      // record an honest `already-satisfied` receipt so the operator is not prompted for duplicate UAC.
      if (desired.target === machineId) {
        const curRec = localReceipts.get(desired.taskId);
        const alreadyDone = curRec && curRec.revision === enq.revision && curRec.taskSha256 === enq.taskSha256;
        const sig = JSON.stringify({ handler: desired.handler, params: desired.params ?? {} });
        const priorTaskId = completedBroadcastBySig.get(sig);
        if (!alreadyDone && priorTaskId) {
          const rec = {
            taskId: desired.taskId,
            revision: enq.revision,
            taskSha256: enq.taskSha256,
            machineId,
            status: 'already-satisfied',
            detail: `Satisfied by completed task "${priorTaskId}" with identical handler and params`,
            completedAt: new Date().toISOString(),
          };
          writeMachineReceipt(root, machineId, rec);
          localReceipts.set(desired.taskId, rec);
          migratedReceipts.push({ taskId: desired.taskId, priorTaskId });
        }
      }
    }
  }

  // Retire stale fleet-derived tasks (`fleet-<ns>-*`) for audited targets when a host is removed
  // from fleet.json or no longer requests the `admin` role, preserving unrelated queued work.
  for (const tgt of targetsToAudit) {
    const qDir = join(root, 'queues', tgt);
    if (!existsSync(qDir)) continue;
    const keepIds = desiredByTarget.get(tgt) || new Set();
    for (const item of readQueueDir(qDir, tgt)) {
      const id = item.task.taskId;
      const isOwnedDerived = [...managedPrefixes].some(p => id.startsWith(p));
      if (!isOwnedDerived || keepIds.has(id)) continue;
      if (dryRun) {
        if (tgt === machineId) overlayRemove.push(id);
      } else {
        rmSync(item.filePath, { force: true });
      }
      retired.push({ target: tgt, taskId: id });
    }
  }

  return {
    created,
    updated,
    unchanged,
    retired,
    migratedReceipts,
    queueOverlay: { addOrReplace: overlayAdd, removeTaskIds: overlayRemove },
  };
}

// Determines from synced per-machine receipts whether `<machineId>` has converged ALL currently
// desired admin-SSH prerequisites so peer machines can automatically emit its `.admin` SSH profile.
export function isMachineAdminReadyFromReceipts(syncRoot, machineId, fleet) {
  if (!syncRoot || !existsSync(syncRoot)) return false;
  const root = resolve(syncRoot);
  const spec = fleet?.machines?.[machineId];
  if (!spec || !spec.roles.includes('admin')) return false;
  const receipts = loadMachineReceipts(root, machineId);
  if (receipts.size === 0) return false;

  const desiredTasks = deriveFleetMaintenanceTasks(fleet, { machineId });
  if (desiredTasks.length === 0) return false;

  const hostItems = readQueueDir(join(root, 'queues', machineId), machineId);
  const hostById = new Map(hostItems.map(it => [it.task.taskId, it]));
  const broadcastItems = readQueueDir(join(root, 'queues', '_all'), '_all');

  for (const desired of desiredTasks) {
    let satisfied = false;
    const hostItem = hostById.get(desired.taskId);
    if (hostItem && derivedTaskMatchesExisting(hostItem.task, desired)) {
      const rec = receipts.get(desired.taskId);
      if (
        rec
        && (rec.status === 'applied' || rec.status === 'already-satisfied')
        && rec.revision === hostItem.task.revision
        && rec.taskSha256 === hostItem.taskSha256
      ) {
        satisfied = true;
      }
    }
    if (!satisfied) {
      // Accept an active broadcast `_all` receipt ONLY when handler, desired params, revision,
      // and taskSha256 all match the current desired prerequisite (allowing merge-mode keys with identical publicKeys during rolling upgrade).
      for (const bItem of broadcastItems) {
        if (bItem.task.kind !== 'declarative' || bItem.task.handler !== desired.handler) continue;
        const bRec = receipts.get(bItem.task.taskId);
        if (
          !bRec
          || (bRec.status !== 'applied' && bRec.status !== 'already-satisfied')
          || bRec.revision !== bItem.task.revision
          || bRec.taskSha256 !== bItem.taskSha256
        ) {
          continue;
        }
        const paramsOk = desired.handler === 'sync-admin-authorized-keys'
          ? sameSortedStrings(bItem.task.params?.publicKeys, desired.params?.publicKeys)
          : shallowSubsetMatches(bItem.task.params ?? {}, desired.params ?? {});
        if (paramsOk) {
          satisfied = true;
          break;
        }
      }
    }
    if (!satisfied) return false;
  }
  return true;
}

export function reconcileFleetSshConfigs({
  syncRoot,
  fleets,
  sshDir = null,
  gatewayStubPath = null,
  grantCacheDir = null,
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  platform = process.platform,
  dryRun = false,
} = {}) {
  if (!Array.isArray(fleets) || fleets.length === 0) return [];
  const targetSshDir = sshDir || join(homeDir, '.ssh');
  const localGatewayStub = gatewayStubPath || (platform === 'win32'
    ? join(localAppData || join(homeDir, 'AppData', 'Local'), 'aperture-harness', 'bin', 'gateway.cmd')
    : join(homeDir, '.local', 'share', 'aperture-harness', 'bin', 'gateway'));
  const localGrantCache = grantCacheDir !== undefined && grantCacheDir !== null
    ? grantCacheDir
    : defaultGrantCacheDir();

  // Build all fleet manifests first so `emitSshConfigFragments` runs full cross-fleet conflict
  // detection (duplicate namespaces, alias collisions, management ownership, admin-key clashes).
  const built = [];
  for (const fleet of fleets) {
    const filteredMachines = {};
    const adminReadyMachines = [];
    const userOnlyMachines = [];

    for (const [mId, spec] of Object.entries(fleet.machines)) {
      const wantsAdmin = spec.roles.includes('admin');
      const adminReady = wantsAdmin && (fleet.eagerAdminAliases || isMachineAdminReadyFromReceipts(syncRoot, mId, fleet));
      const activeRoles = spec.roles.filter(r => r !== 'admin' || adminReady);
      if (activeRoles.length === 0) continue;
      if (adminReady) adminReadyMachines.push(mId);
      else userOnlyMachines.push(mId);
      filteredMachines[mId] = {
        user: spec.user,
        adminUser: spec.adminUser,
        roles: activeRoles,
        management: spec.management,
        ...(spec.hostFingerprint ? { hostFingerprint: spec.hostFingerprint } : {}),
        ...(spec.identityFile ? { identityFile: spec.identityFile } : {}),
        shortAlias: spec.shortAlias,
        ...(spec.aliases?.length ? { aliases: spec.aliases } : {}),
        ...(spec.trustedAdminKeys && Object.keys(spec.trustedAdminKeys).length ? { trustedAdminKeys: spec.trustedAdminKeys } : {}),
        ...(spec.gateway ? { gateway: spec.gateway } : {}),
      };
    }

    built.push({
      fleet,
      adminReadyMachines,
      userOnlyMachines,
      manifest: {
        schemaVersion: 1,
        harnessId: fleet.harnessId,
        namespace: fleet.namespace,
        ...(fleet.gateway ? { gateway: fleet.gateway } : {}),
        machines: filteredMachines,
      },
    });
  }

  // Strictest conflictPolicy across fleets wins (`fail` > `priority` > `namespace-only`).
  const policies = fleets.map(f => f.policy || 'namespace-only');
  const effectivePolicy = policies.includes('fail')
    ? 'fail'
    : (policies.includes('priority') ? 'priority' : 'namespace-only');

  const preview = emitSshConfigFragments({
    manifests: built.map(b => b.manifest),
    sshDir: targetSshDir,
    gatewayStubPath: localGatewayStub,
    grantCacheDir: localGrantCache,
    policy: { conflictPolicy: effectivePolicy },
    apply: false,
    ensureInclude: true,
  });

  let anyNeedsApply = Boolean(preview.ok && preview.includeMissing);
  const perFleetState = built.map(b => {
    const planned = preview.plannedFiles?.[b.fleet.namespace];
    const targetConf = planned?.path || null;
    const fileUpToDate = Boolean(
      preview.ok
      && targetConf
      && existsSync(targetConf)
      && planned?.contentSha256
      && sha256Hex(readFileSync(targetConf, 'utf8')) === planned.contentSha256,
    );
    const upToDate = fileUpToDate && !preview.includeMissing;
    if (preview.ok && !upToDate) anyNeedsApply = true;
    return { ...b, targetConf, upToDate, fileUpToDate };
  });

  if (preview.ok && anyNeedsApply && !dryRun) {
    emitSshConfigFragments({
      manifests: built.map(b => b.manifest),
      sshDir: targetSshDir,
      gatewayStubPath: localGatewayStub,
      grantCacheDir: localGrantCache,
      policy: { conflictPolicy: effectivePolicy },
      apply: true,
      ensureInclude: true,
    });
  }

  return perFleetState.map(s => ({
    namespace: s.fleet.namespace,
    ok: preview.ok,
    changed: Boolean(preview.ok && !s.upToDate && !dryRun),
    upToDate: s.upToDate,
    includeMissing: Boolean(preview.includeMissing),
    path: s.targetConf,
    adminReadyMachines: s.adminReadyMachines,
    userOnlyMachines: s.userOnlyMachines,
    ...(preview.ok ? {} : { conflicts: preview.conflicts }),
  }));
}

export function runMachineMaintenance({
  syncRoot,
  machineId,
  platform = process.platform,
  dryRun = false,
  autoNonAdmin = false,
  reconcileFleet = true,
  fleetSpecPath = null,
  fleetIntent = null,
  maintenanceConfigPath = null,
  switchframeRoot = null,
  sshDir = null,
  gatewayStubPath = null,
  grantCacheDir = null,
  gitRunner = null,
  handlerRegistry = null,
  switchframeGatesFn = null,
  releaseGatesFn = null,
  elevateBatchFn = null,
  collectUpdateHealthFn = null,
  connectorConfigPath = null,
  switchframeConfigPath = null,
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
} = {}) {
  const validMachine = assertValidMachineId(machineId);
  let fleetDiscovery = { found: false, source: null, specPath: null, fleets: [] };
  let fleetQueueSync = null;
  let fleetReconcileError = null;

  // Step 0: Before planning, discover declarative fleet SSH intent (`fleet.json`) from the
  // operator's bound knowledge repo and derive any missing/updated per-machine prerequisite tasks
  // into this machine's own single-writer queue (`queues/<machineId>/`).
  if (reconcileFleet && syncRoot && existsSync(syncRoot)) {
    try {
      fleetDiscovery = fleetIntent
        ? { found: true, source: 'injected', specPath: null, fleets: normalizeFleetIntent(fleetIntent, { homeDir }) }
        : resolveFleetIntent({
            explicitSpecPath: fleetSpecPath,
            maintenanceConfigPath,
            switchframeConfigPath,
            switchframeRoot,
            homeDir,
            platform,
            gitRunner,
          });
      if (fleetDiscovery.found && fleetDiscovery.fleets.length > 0) {
        fleetQueueSync = reconcileFleetIntentQueues({
          syncRoot,
          machineId: validMachine,
          fleets: fleetDiscovery.fleets,
          targetAllMachines: false,
          dryRun,
        });
      }
    } catch (err) {
      fleetReconcileError = err?.message || String(err);
    }
  }

  const plan = planMachineMaintenance({
    syncRoot,
    machineId: validMachine,
    platform,
    queueOverlay: dryRun ? fleetQueueSync?.queueOverlay || null : null,
    handlerRegistry,
    switchframeGatesFn,
    switchframeRoot,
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
    let previewSshConfigs = [];
    if (reconcileFleet && fleetDiscovery.found && fleetDiscovery.fleets.length > 0) {
      try {
        previewSshConfigs = reconcileFleetSshConfigs({
          syncRoot: plan.syncRoot,
          fleets: fleetDiscovery.fleets,
          sshDir,
          gatewayStubPath,
          grantCacheDir,
          homeDir,
          localAppData,
          platform,
          dryRun: true,
        });
      } catch (err) {
        fleetReconcileError = fleetReconcileError || (err?.message || String(err));
      }
    }
    const dryRunOk = !fleetReconcileError && previewSshConfigs.every(c => c.ok);
    return {
      schemaVersion: MAINTENANCE_SCHEMA_VERSION,
      event: 'dry-run',
      ok: dryRunOk,
      machineId: plan.machineId,
      syncRoot: plan.syncRoot,
      pendingNonAdmin: plan.pendingNonAdmin.map(i => ({ taskId: i.task.taskId, revision: i.task.revision, kind: i.task.kind, title: i.task.title, detail: i.checkDetail })),
      pendingElevated: plan.pendingElevated.map(i => ({ taskId: i.task.taskId, revision: i.task.revision, kind: i.task.kind, title: i.task.title, detail: i.checkDetail, ...(i.task.scriptSha256 ? { scriptSha256: i.task.scriptSha256 } : {}) })),
      alreadySatisfied: plan.alreadySatisfied.map(i => ({ taskId: i.task.taskId, title: i.task.title, detail: i.checkDetail })),
      completedByReceipt: plan.completedByReceipt,
      blocked: plan.blocked || [],
      switchframeGates: plan.switchframeGates,
      ...(fleetDiscovery.found || fleetReconcileError ? {
        fleetReconcile: {
          found: fleetDiscovery.found,
          source: fleetDiscovery.source,
          specPath: fleetDiscovery.specPath,
          queues: fleetQueueSync,
          sshConfigs: previewSshConfigs,
          ...(fleetReconcileError ? { error: fleetReconcileError } : {}),
        },
      } : {}),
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
      switchframeRoot,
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

  let updateHealth = null;
  if (collectUpdateHealthFn !== false) {
    try {
      updateHealth = typeof collectUpdateHealthFn === 'function'
        ? collectUpdateHealthFn({ switchframeConfigPath, switchframeRoot })
        : collectSwitchframeUpdateHealth({
          switchframeConfigPath: switchframeConfigPath || (switchframeRoot ? join(resolve(switchframeRoot), 'config.json') : null),
        });
    } catch {
      updateHealth = null;
    }
  }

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
    ...(collectUpdateHealthFn !== false ? { updateHealth: updateHealth ?? null } : {}),
  };
  writeMachineStatus(plan.syncRoot, plan.machineId, statusRecord);

  // 4. Reconcile local `~/.ssh/config.d/60-aperture-gw-<ns>.conf` automatically from fleet.json
  //    plus synced fleet receipts so every machine picks up newly admin-ready peers hands-off!
  let fleetSshConfigs = [];
  if (reconcileFleet && fleetDiscovery.found && fleetDiscovery.fleets.length > 0) {
    try {
      fleetSshConfigs = reconcileFleetSshConfigs({
        syncRoot: plan.syncRoot,
        fleets: fleetDiscovery.fleets,
        sshDir,
        gatewayStubPath,
        grantCacheDir,
        homeDir,
        localAppData,
        platform,
        dryRun: false,
      });
    } catch (err) {
      fleetReconcileError = fleetReconcileError || (err?.message || String(err));
    }
  }

  const ok = failed.length === 0
    && !elevationCanceled
    && !elevationError
    && !fleetReconcileError
    && fleetSshConfigs.every(c => c.ok)
    && gateResults.every(g => g.status === 'released');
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
    ...(fleetDiscovery.found || fleetReconcileError ? {
      fleetReconcile: {
        found: fleetDiscovery.found,
        source: fleetDiscovery.source,
        specPath: fleetDiscovery.specPath,
        queues: fleetQueueSync,
        sshConfigs: fleetSshConfigs,
        ...(fleetReconcileError ? { error: fleetReconcileError } : {}),
      },
    } : {}),
    status: statusRecord,
  };
}

export function readFleetMaintenanceStatus({ syncRoot, machineId = null, nowMs = Date.now() } = {}) {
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
  const healthyMachines = [];
  const degradedMachines = [];
  const failingMachines = [];
  const staleMachines = [];
  const squawkingMachines = [];
  const blockingSquawkMachines = [];
  const activeSquawks = [];
  const trackCounts = {};
  let reportingMachines = 0;

  for (const m of [...machineSet].sort()) {
    const statusPath = join(stateDir, m, 'status.json');
    const st = existsSync(statusPath)
      ? (() => { try { return readVersionedState(statusPath, { label: statusPath }); } catch { return null; } })()
      : null;
    const receipts = [...loadMachineReceipts(root, m).values()];
    const queuedHost = readQueueDir(join(queuesDir, m), m).length;
    const uh = st?.updateHealth && typeof st.updateHealth === 'object' ? st.updateHealth : null;
    if (uh) {
      reportingMachines++;
      // Recompute staleness against current time so offline machines cannot stay healthy indefinitely.
      const staleAfterMinutes = Number.isFinite(uh.staleAfterMinutes) && uh.staleAfterMinutes > 0
        ? uh.staleAfterMinutes
        : 90;
      const refIso = uh.lastSuccessAt || st?.observedAt || null;
      const computedAgeMin = refIso && Number.isFinite(Date.parse(refIso))
        ? Math.max(0, Math.round((nowMs - Date.parse(refIso)) / 60_000))
        : null;
      const effectiveStale = Boolean(uh.reconcileStale) || (computedAgeMin !== null && computedAgeMin > staleAfterMinutes);
      let effectiveOverall = uh.overall === 'failing'
        ? 'failing'
        : (uh.overall === 'degraded' || effectiveStale ? 'degraded' : 'healthy');
      if (effectiveOverall === 'failing') failingMachines.push(m);
      else if (effectiveOverall === 'degraded') degradedMachines.push(m);
      else healthyMachines.push(m);
      if (effectiveStale) staleMachines.push(m);
      const track = typeof uh.managerTrack === 'string' && uh.managerTrack ? uh.managerTrack : 'unknown';
      trackCounts[track] = (trackCounts[track] || 0) + 1;
      if (uh.squawk?.squawking && Array.isArray(uh.squawk.reasons) && uh.squawk.reasons.length > 0) {
        squawkingMachines.push(m);
        if (uh.squawk.severity === 'block') blockingSquawkMachines.push(m);
        for (const r of uh.squawk.reasons) {
          activeSquawks.push({ machineId: m, ...r });
        }
      } else if (uh.overall === 'failing') {
        // Legacy failing snapshots without an explicit squawk block still squawk as unscoped blockers!
        squawkingMachines.push(m);
        blockingSquawkMachines.push(m);
        activeSquawks.push({
          machineId: m,
          severity: 'block',
          code: 'legacy-overall-failing',
          component: 'switchframe',
          detail: 'Legacy machine status reports updateHealth.overall=failing',
        });
      }
    }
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
    updateHealthSummary: {
      reportingMachines,
      healthyMachines,
      degradedMachines,
      failingMachines,
      staleMachines,
      trackCounts,
    },
    squawkSummary: {
      squawkingMachines,
      blockingMachines: blockingSquawkMachines,
      activeCount: activeSquawks.length,
      activeSquawks,
    },
    machines,
  };
}

export function evaluateFleetPromotionGate({
  syncRoot,
  candidateCommit = null,
  telemetryEvidence = null,
  nowMs = Date.now(),
} = {}) {
  const fleet = readFleetMaintenanceStatus({ syncRoot, nowMs });
  const candLower = typeof candidateCommit === 'string' && candidateCommit.trim() ? candidateCommit.trim().toLowerCase() : null;
  if (!fleet.syncRootPresent) {
    return {
      schemaVersion: MAINTENANCE_SCHEMA_VERSION,
      ok: false,
      candidateCommit: candLower,
      blockingCount: 1,
      warningCount: 0,
      blocking: [{ severity: 'block', code: 'sync-root-missing', detail: `Fleet sync root is missing or unavailable: ${syncRoot || '(unset)'}` }],
      warnings: [],
      updateHealthSummary: null,
      telemetryHealth: null,
    };
  }
  const blocking = [];
  const warnings = [];
  for (const sq of fleet.squawkSummary?.activeSquawks || []) {
    const sqCommit = typeof sq.commit === 'string' ? sq.commit.toLowerCase() : null;
    const sqVersion = typeof sq.version === 'string' ? sq.version.toLowerCase() : null;
    const sqBlocked = typeof sq.blockedVersion === 'string' ? sq.blockedVersion.toLowerCase() : null;
    const hasScope = Boolean(sqCommit || sqVersion || sqBlocked);
    const shortCand = candLower ? candLower.slice(0, 12) : null;
    const matchesCandidate = !candLower
      || !hasScope
      || (sqCommit && (candLower.startsWith(sqCommit) || sqCommit.startsWith(candLower)))
      || (sqVersion && shortCand && sqVersion.includes(shortCand))
      || (sqBlocked && shortCand && sqBlocked.includes(shortCand));
    if (!matchesCandidate) continue;
    if (sq.severity === 'block') blocking.push(sq);
    else warnings.push(sq);
  }
  let telemetryHealth = null;
  if (telemetryEvidence && typeof telemetryEvidence === 'object') {
    const candSuite = typeof telemetryEvidence.candidateSuite === 'string' && telemetryEvidence.candidateSuite.trim()
      ? telemetryEvidence.candidateSuite.trim()
      : null;
    const candDigest = typeof telemetryEvidence.candidateDigest === 'string' && telemetryEvidence.candidateDigest.trim()
      ? telemetryEvidence.candidateDigest.trim()
      : null;
    if (!candLower || !candSuite || !candDigest) {
      blocking.push({
        severity: 'block',
        code: 'missing-candidate-artifact-identity',
        component: 'telemetry',
        detail: 'telemetryEvidence requires non-empty candidateCommit, candidateSuite, and candidateDigest for exact-artifact promotion gating',
      });
    } else {
      const candTrack = typeof telemetryEvidence.track === 'string' && telemetryEvidence.track.trim()
        ? telemetryEvidence.track.trim()
        : 'current';
      telemetryHealth = evaluateCandidateTelemetryHealth(telemetryEvidence.records || [], {
        candidateRevision: candLower,
        candidateSuite: candSuite,
        candidateDigest: candDigest,
        track: candTrack,
        minPilots: telemetryEvidence.minPilots ?? 1,
        gaps: telemetryEvidence.gaps || [],
        trustedPilots: telemetryEvidence.trustedPilots ?? null,
        resolvePilotId: telemetryEvidence.resolvePilotId ?? null,
        nowMs,
        ...(telemetryEvidence.maxAgeMs !== undefined ? { maxAgeMs: telemetryEvidence.maxAgeMs } : {}),
        ...(telemetryEvidence.sinceMs !== undefined ? { sinceMs: telemetryEvidence.sinceMs } : {}),
      });
      if (telemetryHealth.squawk?.squawking) {
        for (const r of telemetryHealth.squawk.reasons || []) {
          blocking.push(r);
        }
      }
    }
  }
  return {
    schemaVersion: MAINTENANCE_SCHEMA_VERSION,
    ok: blocking.length === 0,
    candidateCommit: candLower,
    blockingCount: blocking.length,
    warningCount: warnings.length,
    blocking,
    warnings,
    updateHealthSummary: fleet.updateHealthSummary || null,
    telemetryHealth,
  };
}

// --- Switchframe Long-Term Update-Track Health Telemetry ---

export function summarizeSwitchframeStatusForHealth(parsedStatus, { nowMs = Date.now() } = {}) {
  if (!parsedStatus || typeof parsedStatus !== 'object') return null;
  const h = parsedStatus.health && typeof parsedStatus.health === 'object' ? parsedStatus.health : null;
  const cadenceMinutes = Number.isFinite(parsedStatus.cadenceMinutes) ? parsedStatus.cadenceMinutes : 30;
  const staleAfterMinutes = Number.isFinite(h?.reconcile?.staleAfterMinutes)
    ? h.reconcile.staleAfterMinutes
    : Math.max(cadenceMinutes * 3, 60);

  const lastSuccessAt = h?.reconcile?.lastSuccessAt
    ?? (parsedStatus.manager?.lastReconcile?.event !== 'rejected' ? (parsedStatus.manager?.lastReconcile?.checkedAt ?? null) : null);
  const ageMinutes = Number.isFinite(h?.reconcile?.ageMinutes)
    ? h.reconcile.ageMinutes
    : (lastSuccessAt && Number.isFinite(Date.parse(lastSuccessAt))
      ? Math.max(0, Math.round((nowMs - Date.parse(lastSuccessAt)) / 60_000))
      : null);
  const reconcileStale = typeof h?.reconcile?.stale === 'boolean'
    ? h.reconcile.stale
    : (ageMinutes !== null && ageMinutes > staleAfterMinutes);

  const managerConsecutiveFailures = Number.isSafeInteger(h?.manager?.consecutiveFailures)
    ? h.manager.consecutiveFailures
    : (parsedStatus.manager?.lastReconcile?.event === 'rejected' ? 1 : 0);

  const suites = {};
  let maxFailures = managerConsecutiveFailures;
  let totalPendingGates = parsedStatus.pendingLoadout ? 1 : 0;

  const suiteEntries = h?.suites && typeof h.suites === 'object'
    ? Object.entries(h.suites)
    : Object.entries(parsedStatus.suites || {}).map(([id, s]) => [id, {
      // Legacy Switchframe status reports source mode (`git-main`) rather than branch/track; never mislabel stable as current.
      track: s?.policy === 'git-pin' ? 'pin' : (s?.policy === 'local-folder' ? 'local-folder' : 'unknown'),
      generation: s?.installed?.generation ?? null,
      revision: s?.installed?.revision ?? null,
      consecutiveFailures: s?.lastReconcile?.event === 'rejected' ? 1 : 0,
      rollbackReady: null,
      pendingGatesCount: parsedStatus.pendingGates?.[id]?.gates?.length ?? 0,
    }]);

  for (const [id, sh] of suiteEntries) {
    const failures = Number.isSafeInteger(sh?.consecutiveFailures) ? sh.consecutiveFailures : 0;
    if (failures > maxFailures) maxFailures = failures;
    const pendingGatesCount = Number.isSafeInteger(sh?.pendingGatesCount) ? sh.pendingGatesCount : 0;
    totalPendingGates += pendingGatesCount;
    suites[id] = {
      track: typeof sh?.track === 'string' ? sh.track : 'unknown',
      generation: sh?.generation ?? null,
      revision: sh?.revision ?? null,
      consecutiveFailures: failures,
      rollbackReady: typeof sh?.rollbackReady === 'boolean' ? sh.rollbackReady : null,
      pendingGatesCount,
    };
  }

  let overall = typeof h?.overall === 'string' ? h.overall : null;
  if (!overall) {
    if (maxFailures >= 3) overall = 'failing';
    else if (maxFailures >= 1 || reconcileStale || totalPendingGates > 0) overall = 'degraded';
    else overall = 'healthy';
  }

  const squawk = h?.squawk && typeof h.squawk === 'object'
    ? (() => {
        const rawReasons = Array.isArray(h.squawk.reasons) ? h.squawk.reasons : [];
        const blockers = rawReasons.filter(r => r?.severity === 'block');
        const warnings = rawReasons.filter(r => r?.severity !== 'block').slice(0, 32);
        // Never silently truncate blockers before candidate filtering; if capped above 256, add an unscoped overflow blocker.
        const keptBlockers = blockers.length > 256
          ? [...blockers.slice(0, 255), { severity: 'block', code: 'blockers-overflow', component: 'switchframe', detail: `${blockers.length} blocking squawks reported (truncated)` }]
          : blockers;
        return {
          squawking: Boolean(h.squawk.squawking),
          severity: typeof h.squawk.severity === 'string' ? h.squawk.severity : 'none',
          reasons: [...keptBlockers, ...warnings],
        };
      })()
    : {
        squawking: overall === 'failing',
        severity: overall === 'failing' ? 'block' : 'none',
        reasons: overall === 'failing' ? [{ severity: 'block', code: 'overall-failing', component: 'switchframe', detail: 'Switchframe overall health is failing' }] : [],
      };

  return {
    schemaVersion: 1,
    overall,
    managerTrack: typeof h?.manager?.track === 'string' ? h.manager.track : 'unknown',
    managerVersion: h?.manager?.activeVersion ?? parsedStatus.manager?.activeVersion ?? null,
    managerConsecutiveFailures,
    managerRollbackReady: typeof h?.manager?.rollbackReady === 'boolean' ? h.manager.rollbackReady : null,
    reconcileStale,
    reconcileAgeMinutes: ageMinutes,
    staleAfterMinutes,
    lastSuccessAt,
    squawk,
    suites,
  };
}

export function collectSwitchframeUpdateHealth({
  switchframeConfigPath = null,
  switchframeDispatchPath = null,
  spawnSyncFn = spawnSync,
  timeoutMs = 5_000,
} = {}) {
  const cfgPath = switchframeConfigPath || defaultSwitchframeConfigPath();
  if (!cfgPath || !existsSync(cfgPath)) return null;
  const sfRoot = dirname(resolve(cfgPath));
  const dispatchPath = switchframeDispatchPath || join(sfRoot, 'bin', 'dispatch.mjs');
  if (!existsSync(dispatchPath)) return null;
  try {
    const res = spawnSyncFn(process.execPath, [dispatchPath, 'status', '--root', sfRoot], {
      cwd: sfRoot,
      env: buildCleanEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
      windowsHide: true,
      shell: false,
      timeout: timeoutMs,
    });
    if (res.error || res.status !== 0) return null;
    const parsed = JSON.parse((res.stdout || '').trim());
    return summarizeSwitchframeStatusForHealth(parsed);
  } catch {
    return null;
  }
}
