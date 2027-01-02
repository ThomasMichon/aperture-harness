import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  findAuthorityRecoveryState, gatewayAuthorityStorePaths, readRecoveryState, resolveAgentQueueConfigPath,
  restoredAuthorityAdmission, UNREADABLE_RECOVERY_STATE,
} from './authority-store-paths.mjs';
export { gatewayAuthorityStorePaths } from './authority-store-paths.mjs';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, watch, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  adminKeyPaths, assertValidAdminTarget, assertValidPrincipal, defaultAdminKeyDir,
  defaultGrantCacheDir, initAdminKey, initAdminKeyDirect, readCachedAdminGrant,
  requestAdminGrant, revokeCachedAdminGrants,
} from './admin-broker.mjs';
import {
  createAutheliaVerifier, createJwtVerifier, createMultiVerifier, createStaticTokenVerifier, generateAdminKeyPair, signAdminGrant,
} from './auth.mjs';
import { createBrowserAuthHandler } from './browser-auth.mjs';
import { mergeUpgradeHeaders, normalizeUpgradeHeaders, openStdioCommandCarrier } from './carriers.mjs';
import { readVersionedState } from '../state-contract.mjs';
import { createGatewayConnector, defaultConnectorPipe } from './connector.mjs';
import {
  loadGatewayConnectorEntries, openSshTransportWithFallback, registerLocalVaultForwarder,
  resolveConnectorEntryAuthSpec, resolveConnectorEntryWsHeadersSpec,
} from './multi-connect.mjs';
import { assertValidName } from './protocol.mjs';
import { createGatewayHub } from './server.mjs';
import { createCustodyReleaseVerifier, readCustodyKeyFile } from './custody-attestation.mjs';
import { openPipeStream, registerDualTierSshProviders, sendLocalGatewayIpc } from './ssh-bridge.mjs';
import { assertValidNamespace, emitSshConfigFragments, scanExternalSshAliases } from './ssh-config.mjs';

export function defaultSwitchframeRootCandidates({
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  xdgDataHome = process.env.XDG_DATA_HOME,
  platform = process.platform,
} = {}) {
  if (platform === 'win32') {
    return [join(localAppData || join(homeDir, 'AppData', 'Local'), '.aperture', 'switchframe')];
  }
  const out = [
    join(homeDir, '.aperture', 'switchframe'),
    join(xdgDataHome || join(homeDir, '.local', 'share'), '.aperture', 'switchframe'),
    join(homeDir, '.local', 'share', '.aperture', 'switchframe'),
    join(xdgDataHome || join(homeDir, '.local', 'share'), 'aperture', 'switchframe'),
    join(homeDir, '.local', 'share', 'aperture', 'switchframe'),
  ];
  return [...new Set(out)];
}

export function resolveSwitchframeRootFromFlags(flags = {}) {
  if (typeof flags['switchframe-root'] === 'string' && flags['switchframe-root'].trim()) {
    return resolve(flags['switchframe-root'].trim());
  }
  if (typeof flags['loadout-file'] === 'string' && flags['loadout-file'].trim()) {
    const loDir = dirname(resolve(flags['loadout-file'].trim()));
    if (basename(loDir).toLowerCase() === 'loadout') {
      return dirname(loDir);
    }
  }
  return null;
}

export function formatReconcileNudgeOutcome(msg, res) {
  return {
    event: res?.ok ? 'gateway-connector-reconcile-nudge-delivered' : 'gateway-connector-reconcile-nudge-skipped',
    suiteId: typeof msg?.suiteId === 'string' ? msg.suiteId : null,
    branch: typeof msg?.branch === 'string' ? msg.branch : null,
    revision: typeof msg?.revision === 'string' ? msg.revision.slice(0, 12) : null,
    source: typeof msg?.source === 'string' ? msg.source : null,
    ok: Boolean(res?.ok),
    ...(res?.ok ? {} : { reason: typeof res?.reason === 'string' ? res.reason : 'unknown' }),
  };
}

export async function nudgeLocalSwitchframeSupervisor({
  suiteId = null,
  reason = 'gateway-nudge',
  switchframeRoot = null,
  timeoutMs = 2500,
} = {}) {
  const candidateRoots = switchframeRoot
    ? [resolve(switchframeRoot)]
    : defaultSwitchframeRootCandidates();
  let pipePath = null;
  let matchedRoot = candidateRoots[0] || null;
  const relCandidates = [
    join('runtime', 'supervisor.json'),
    'supervisor.json',
    'daemon.json',
  ];
  for (const sfRoot of candidateRoots) {
    for (const rel of relCandidates) {
      const p = join(sfRoot, rel);
      if (!existsSync(p)) continue;
      try {
        const doc = JSON.parse(readFileSync(p, 'utf8'));
        if (typeof doc?.pipe === 'string' && doc.pipe.trim()) {
          pipePath = doc.pipe.trim();
          matchedRoot = sfRoot;
          break;
        }
      } catch { /* Try next candidate. */ }
    }
    if (pipePath) break;
  }
  if (!pipePath) {
    return { ok: false, skipped: true, reason: 'supervisor-pipe-not-found', switchframeRoot: matchedRoot };
  }
  const payload = {
    cmd: 'reconcile',
    ...(typeof suiteId === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/u.test(suiteId.trim()) ? { suiteId: suiteId.trim() } : {}),
    ...(typeof reason === 'string' && reason.trim() ? { reason: reason.trim().slice(0, 128) } : {}),
  };
  return await new Promise(resolvePromise => {
    let settled = false;
    let buf = '';
    const finish = out => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolvePromise(out);
    };
    const sock = createConnection(pipePath);
    const timer = setTimeout(() => finish({ ok: false, skipped: true, reason: 'supervisor-ipc-timeout' }), timeoutMs);
    timer.unref();
    sock.setEncoding('utf8');
    sock.once('error', err => finish({ ok: false, skipped: true, reason: err?.code || err?.message || 'supervisor-ipc-error' }));
    sock.once('connect', () => {
      sock.write(`${JSON.stringify(payload)}\n`);
    });
    sock.on('data', chunk => {
      buf += chunk;
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      try {
        finish(JSON.parse(buf.slice(0, nl)));
      } catch (err) {
        finish({ ok: false, skipped: true, reason: `invalid-supervisor-reply: ${err.message}` });
      }
    });
    sock.once('close', () => finish({ ok: false, skipped: true, reason: 'supervisor-ipc-closed' }));
  });
}

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      if (eq !== -1) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) flags[body] = true;
        else { flags[body] = next; i++; }
      }
    } else {
      positional.push(t);
    }
  }
  return { positional, flags };
}

export function gatewayAuthorityWritersReady({ stateStore, relationalConfigured, relationalStore, relationalStandby } = {}) {
  return (!stateStore || (!stateStore.closed && !stateStore.standby && !stateStore.readOnly))
    && (!relationalConfigured || Boolean(relationalStore && !relationalStandby && !relationalStore.safeStartMode));
}

export function promoteGatewayStateWriter(stateStore, hub) {
  stateStore.promoteToWriter();
  hub.initializeForumStore?.();
  hub.reconcileLivePresence();
}

export function createHubCloseOnce(closeHub) {
  let drain;
  return () => drain ??= Promise.resolve().then(closeHub);
}

function readJsonFile(filePath) {
  return readVersionedState(filePath, { label: filePath });
}

function parseOptionalBool(val, flagName) {
  if (val === undefined) return null;
  if (val === true) return true;
  if (val === false) return false;
  const s = String(val).trim().toLowerCase();
  if (['1', 'true', 'yes'].includes(s)) return true;
  if (['0', 'false', 'no'].includes(s)) return false;
  throw new Error(`Invalid boolean value for --${flagName}: "${val}"`);
}

function atomicWriteJson(targetPath, obj, mode = 0o600) {
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirSt = lstatSync(dir, { throwIfNoEntry: false });
  if (dirSt?.isSymbolicLink()) throw new Error(`Refusing symlink directory: ${dir}`);
  const tgtSt = lstatSync(targetPath, { throwIfNoEntry: false });
  if (tgtSt?.isSymbolicLink()) throw new Error(`Refusing symlink target: ${targetPath}`);
  const tmp = `${targetPath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
  try {
    writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode, flag: 'wx' });
    let lastErr;
    for (let i = 0; i < 8; i++) {
      try { renameSync(tmp, targetPath); return; }
      catch (err) { lastErr = err; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); }
    }
    throw lastErr;
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

function writePeerHeartbeat(runtimeDir, appId, generation, status, extra = {}) {
  if (!runtimeDir) return;
  const peerPath = join(runtimeDir, 'peers', `${appId}-gen${generation}.json`);
  atomicWriteJson(peerPath, {
    appId,
    generation,
    pid: process.pid,
    status,
    observedAt: new Date().toISOString(),
    ...extra,
  });
}

// Switchframe peer-restart lifecycle watcher:
// - Keeps polling even if selectionFile doesn't exist yet at initial Gen 1 boot.
// - Never prematurely retires Gen N+1 while selectionFile still reports Gen N!
// - Retires only when a newer generation (> generation) is selected, OR after seeing
//   itself active and then observing a rollback/switch to a different generation.
export function watchSwitchframeGeneration(selectionFile, generation, onRetired, { intervalMs = 500 } = {}) {
  if (!selectionFile) return null;
  let seenSelfActive = false;
  let fired = false;
  const check = () => {
    if (fired || !existsSync(selectionFile)) return;
    try {
      const cur = readJsonFile(selectionFile);
      const curGen = Number(cur.generation);
      if (!Number.isSafeInteger(curGen)) return;
      if (curGen === generation) {
        seenSelfActive = true;
        return;
      }
      if (curGen > generation || (seenSelfActive && curGen !== generation)) {
        fired = true;
        clearInterval(timer);
        onRetired();
      }
    } catch { /* Retry next tick. */ }
  };
  const timer = setInterval(check, intervalMs);
  timer.unref();
  return timer;
}

// Opportunistic live config watcher for long-running services (`gateway connect`, `gateway serve`).
// Combines OS `fs.watch` on each parent directory with a lightweight backup hash poll so atomic
// rename writes and consuming-harness Switchframe cutovers (`current.json`) are picked up promptly.
export function watchConfigFiles(filePaths, onChanged, { backupIntervalMs = 30_000 } = {}) {
  const targets = filePaths.filter(p => typeof p === 'string' && p.length > 0).map(p => resolve(p));
  if (!targets.length) return () => {};
  const hashFile = p => {
    try { return existsSync(p) ? createHash('sha256').update(readFileSync(p)).digest('hex') : 'missing'; }
    catch { return 'unreadable'; }
  };
  const initial = new Map(targets.map(p => [p, hashFile(p)]));
  let fired = false;
  const watchers = [];

  const check = () => {
    if (fired) return;
    for (const p of targets) {
      const cur = hashFile(p);
      if (cur !== 'unreadable' && cur !== initial.get(p)) {
        fired = true;
        cleanup();
        onChanged(p);
        return;
      }
    }
  };

  const dirs = new Set(targets.map(p => dirname(p)));
  for (const dir of dirs) {
    if (!existsSync(dir)) continue;
    try {
      const w = watch(dir, { persistent: false }, () => check());
      w.on('error', () => {});
      watchers.push(w);
    } catch { /* Backup interval poll still covers platforms without directory watch. */ }
  }
  const timer = setInterval(check, backupIntervalMs);
  timer.unref();

  const cleanup = () => {
    clearInterval(timer);
    for (const w of watchers) { try { w.close(); } catch {} }
  };
  return cleanup;
}

// Service startup invariant: services ALWAYS start cleanly even when config is missing or invalid.
// Reports standby (`awaiting-config`) via heartbeat and waits via `fs.watch` + backup poll until
// a valid config file appears, while still honoring Switchframe generation retirement.
export function waitForValidConfig({
  cfgPath,
  validate,
  runtimeDir = null,
  appId = 'service',
  generation = 1,
  selectionFile = null,
  backupIntervalMs = 15_000,
  onRetired = null,
}) {
  const tryLoad = () => {
    if (!cfgPath || !existsSync(cfgPath)) return { ok: false, reason: 'missing', detail: `Config not found: ${cfgPath}` };
    let parsed;
    try { parsed = readJsonFile(cfgPath); }
    catch (err) { return { ok: false, reason: 'invalid-json', detail: err.message }; }
    try {
      validate(parsed);
      return { ok: true, config: parsed };
    } catch (err) {
      return { ok: false, reason: 'invalid-config', detail: err.message };
    }
  };

  const immediate = tryLoad();
  if (immediate.ok) return Promise.resolve(immediate.config);

  writePeerHeartbeat(runtimeDir, appId, generation, 'ready', { standby: true, reason: immediate.reason, detail: immediate.detail });
  console.log(JSON.stringify({ event: 'service-awaiting-config', appId, cfgPath, reason: immediate.reason, detail: immediate.detail }));

  return new Promise((resolvePromise, reject) => {
    let settled = false;
    let lastDetail = immediate.detail;
    const watchers = [];
    let genTimer = null;

    const cleanup = () => {
      clearInterval(pollTimer);
      if (genTimer) clearInterval(genTimer);
      for (const w of watchers) { try { w.close(); } catch {} }
    };

    const attempt = () => {
      if (settled) return;
      const res = tryLoad();
      if (res.ok) {
        settled = true;
        cleanup();
        resolvePromise(res.config);
      } else if (res.detail !== lastDetail) {
        lastDetail = res.detail;
        writePeerHeartbeat(runtimeDir, appId, generation, 'ready', { standby: true, reason: res.reason, detail: res.detail });
      }
    };

    const dir = dirname(resolve(cfgPath));
    if (existsSync(dir)) {
      try {
        const w = watch(dir, { persistent: false }, () => attempt());
        w.on('error', () => {});
        watchers.push(w);
      } catch { /* Backup interval handles watching. */ }
    }
    // Keep pollTimer ref'd while in standby so the service stays alive waiting for valid config;
    // cleanup() clears it immediately once valid config loads or Switchframe retires this generation.
    const pollTimer = setInterval(attempt, backupIntervalMs);

    genTimer = watchSwitchframeGeneration(selectionFile, generation, () => {
      if (settled) return;
      settled = true;
      cleanup();
      writePeerHeartbeat(runtimeDir, appId, generation, 'retired', { standby: true });
      if (onRetired) onRetired();
      else process.exit(0);
    });
    process.once('SIGTERM', () => { if (!settled) { settled = true; cleanup(); reject(new Error('SIGTERM while awaiting config')); } });
    process.once('SIGINT', () => { if (!settled) { settled = true; cleanup(); reject(new Error('SIGINT while awaiting config')); } });
  });
}

export function buildAuthCmdCleanEnv(extraPath = []) {
  const env = {};
  for (const k of ['SYSTEMROOT', 'WINDIR', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData', 'SystemDrive', 'TEMP', 'TMP', 'HOME', 'XDG_RUNTIME_DIR', 'AZURE_CONFIG_DIR', 'AZURE_EXTENSION_DIR', 'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'SSH_AUTH_SOCK']) {
    if (typeof process.env[k] === 'string' && process.env[k]) env[k] = process.env[k];
  }
  const sysPath = process.platform === 'win32'
    ? [join(env.SYSTEMROOT || 'C:\\Windows', 'System32'), env.SYSTEMROOT || 'C:\\Windows']
    : ['/usr/local/bin', '/usr/bin', '/bin'];
  env.PATH = [...extraPath.filter(Boolean), ...sysPath].join(process.platform === 'win32' ? ';' : ':');
  return env;
}

// Helper: evaluates an authSpec directly without re-reading disk (shared by single- and multi-namespace connectors).
function resolveAuthSpec(authSpec) {
  if (!authSpec || typeof authSpec !== 'object') {
    throw new Error('No gateway auth configuration available yet');
  }
  const scheme = authSpec.scheme || 'bearer';
  if (typeof authSpec.tokenFile === 'string' && authSpec.tokenFile.trim()) {
    const filePath = resolve(authSpec.tokenFile);
    if (!existsSync(filePath)) throw new Error(`Auth tokenFile not found: ${filePath}`);
    const token = readFileSync(filePath, 'utf8').trim();
    if (!token) throw new Error(`Auth tokenFile is empty: ${filePath}`);
    return { scheme, token };
  }
  if (typeof authSpec.command === 'string' && authSpec.command.trim()) {
    const cmd = authSpec.command;
    const args = Array.isArray(authSpec.args) ? authSpec.args.map(String) : [];
    const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(cmd);
    const r = spawnSync(cmd, args, {
      env: buildAuthCmdCleanEnv([dirname(cmd)]),
      windowsHide: true,
      shell: isWinCmd,
      encoding: 'utf8',
      timeout: 30_000,
    });
    if (r.error) throw r.error;
    if (r.status !== 0) throw new Error(`Auth command failed (${r.status}): ${(r.stderr || r.stdout || '').trim()}`);
    const token = (r.stdout || '').trim();
    if (!token) throw new Error('Auth command returned an empty token');
    return { scheme, token };
  }
  if (typeof authSpec.token === 'string' && authSpec.token.trim()) {
    return { scheme, token: authSpec.token.trim() };
  }
  throw new Error('Auth config must provide tokenFile, command, or token');
}

// Async on-demand auth resolver for multi-namespace `gateway connect`: avoids blocking the
// shared event loop with `spawnSync` when one namespace runs a slow command-based auth refresh.
// Tracks active child processes in `activeChildren` so shutdown terminates them cleanly.
function resolveAuthSpecAsync(authSpec, activeChildren = null) {
  if (!authSpec || typeof authSpec !== 'object') {
    return Promise.reject(new Error('No gateway auth configuration available yet'));
  }
  const scheme = authSpec.scheme || 'bearer';
  if (typeof authSpec.tokenFile === 'string' && authSpec.tokenFile.trim()) {
    try { return Promise.resolve(resolveAuthSpec(authSpec)); }
    catch (err) { return Promise.reject(err); }
  }
  if (typeof authSpec.command === 'string' && authSpec.command.trim()) {
    const cmd = authSpec.command;
    const args = Array.isArray(authSpec.args) ? authSpec.args.map(String) : [];
    const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(cmd);
    return new Promise((resolvePromise, rejectPromise) => {
      const child = spawn(cmd, args, {
        env: buildAuthCmdCleanEnv([dirname(cmd)]),
        windowsHide: true,
        shell: isWinCmd,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      activeChildren?.add(child);
      let stdout = '';
      let stderr = '';
      let settled = false;
      const finish = (ok, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        activeChildren?.delete(child);
        if (ok) resolvePromise(val); else rejectPromise(val);
      };
      const timer = setTimeout(() => {
        try { child.kill(); } catch {}
        finish(false, new Error(`Auth command timed out after 30000ms: ${cmd}`));
      }, 30_000);
      timer.unref();
      child.stdout.on('data', c => { if (stdout.length < 64 * 1024) stdout += c.toString('utf8'); });
      child.stderr.on('data', c => { if (stderr.length < 16 * 1024) stderr += c.toString('utf8'); });
      child.on('error', err => finish(false, err));
      child.on('close', code => {
        if (code !== 0) {
          finish(false, new Error(`Auth command failed (${code}): ${(stderr || stdout).trim()}`));
          return;
        }
        const token = stdout.trim();
        if (!token) {
          finish(false, new Error('Auth command returned an empty token'));
          return;
        }
        finish(true, { scheme, token });
      });
    });
  }
  if (typeof authSpec.token === 'string' && authSpec.token.trim()) {
    return Promise.resolve({ scheme, token: authSpec.token.trim() });
  }
  return Promise.reject(new Error('Auth config must provide tokenFile, command, or token'));
}

const UNSAFE_WIN_BATCH_RE = /[\r\n\0"&|<>^%!]/u;

// Async on-demand WebSocket upgrade headers resolver (e.g., for Cloudflare Access Service Tokens
// or reverse-proxy edge auth headers) without embedding static secrets in gateway-connector.json.
export async function resolveWsHeadersSpecAsync(wsHeadersSpec, activeChildren = null) {
  if (wsHeadersSpec === null || wsHeadersSpec === undefined) return {};
  if (typeof wsHeadersSpec !== 'object' || Array.isArray(wsHeadersSpec)) {
    throw new Error('wsHeaders config must be an object');
  }
  const hasHeadersFile = typeof wsHeadersSpec.headersFile === 'string' && wsHeadersSpec.headersFile.trim().length > 0;
  const hasCommand = typeof wsHeadersSpec.command === 'string' && wsHeadersSpec.command.trim().length > 0;
  if (hasHeadersFile && hasCommand) {
    throw new Error('wsHeaders config cannot specify both headersFile and command');
  }
  const base = wsHeadersSpec.headers !== undefined && wsHeadersSpec.headers !== null
    ? normalizeUpgradeHeaders(wsHeadersSpec.headers, 'wsHeaders.headers')
    : {};

  if (hasHeadersFile) {
    const filePath = resolve(wsHeadersSpec.headersFile.trim());
    if (!existsSync(filePath)) throw new Error(`wsHeaders headersFile not found: ${filePath}`);
    let parsed;
    try {
      const rawText = readFileSync(filePath, 'utf8').replace(/^\uFEFF/u, '');
      parsed = JSON.parse(rawText);
    } catch {
      throw new Error(`Failed to parse wsHeaders headersFile ${filePath}: invalid JSON`);
    }
    return mergeUpgradeHeaders(base, normalizeUpgradeHeaders(parsed, 'wsHeaders.headersFile'));
  }

  if (hasCommand) {
    const cmd = wsHeadersSpec.command.trim();
    const args = Array.isArray(wsHeadersSpec.args) ? wsHeadersSpec.args.map(String) : [];
    const env = buildAuthCmdCleanEnv([dirname(cmd)]);
    const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(cmd);
    let spawnExe = cmd;
    let spawnArgs = args;
    let spawnExtra = {};
    if (isWinCmd) {
      if (UNSAFE_WIN_BATCH_RE.test(cmd)) {
        throw new Error(`Unsafe Windows batch wsHeaders command path: "${cmd}"`);
      }
      for (const a of args) {
        if (UNSAFE_WIN_BATCH_RE.test(a)) {
          throw new Error('Unsafe argument for Windows batch wsHeaders command');
        }
      }
      const quoteCmd = s => (s === '' || /[\s,;=]/u.test(s) ? `"${s.replace(/\\+$/u, m => m + m)}"` : s);
      const sysRoot = env.SYSTEMROOT || env.WINDIR || 'C:\\Windows';
      spawnExe = join(sysRoot, 'System32', 'cmd.exe');
      spawnArgs = ['/d', '/s', '/c', `"${[quoteCmd(cmd), ...args.map(quoteCmd)].join(' ')}"`];
      spawnExtra = { windowsVerbatimArguments: true };
    }
    const rawOut = await new Promise((resolvePromise, rejectPromise) => {
      const child = spawn(spawnExe, spawnArgs, {
        env,
        windowsHide: true,
        shell: false,
        stdio: ['ignore', 'pipe', 'ignore'],
        ...spawnExtra,
      });
      let terminatingChild = false;
      const terminateChildTree = () => {
        if (terminatingChild) return;
        terminatingChild = true;
        try { child.stdout?.destroy(); } catch {}
        if (isWinCmd && child.pid && child.exitCode === null) {
          try {
            const sysRoot = env.SYSTEMROOT || env.WINDIR || 'C:\\Windows';
            const killer = spawn(join(sysRoot, 'System32', 'taskkill.exe'), ['/PID', String(child.pid), '/T', '/F'], {
              env,
              windowsHide: true,
              shell: false,
              stdio: 'ignore',
            });
            const kt = setTimeout(() => {
              try { killer.kill(); } catch {}
              if (child.exitCode === null) { try { child.kill(); } catch {} }
            }, 3000);
            kt.unref();
            killer.once('exit', () => {
              clearTimeout(kt);
              if (child.exitCode === null) { try { child.kill(); } catch {} }
            });
            killer.once('error', () => {
              clearTimeout(kt);
              if (child.exitCode === null) { try { child.kill(); } catch {} }
            });
            return;
          } catch {}
        }
        if (child.exitCode === null) { try { child.kill(); } catch {} }
      };
      const trackedHandle = {
        get exitCode() { return child.exitCode; },
        kill: terminateChildTree,
      };
      activeChildren?.add(trackedHandle);
      const untrack = () => activeChildren?.delete(trackedHandle);
      let stdoutBytes = 0;
      const stdoutChunks = [];
      let settled = false;
      const finish = (ok, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (ok) resolvePromise(val); else rejectPromise(val);
      };
      const timer = setTimeout(() => {
        terminateChildTree();
        finish(false, new Error(`wsHeaders command timed out after 30000ms: ${cmd}`));
      }, 30_000);
      timer.unref();
      child.stdout.on('data', c => {
        const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
        stdoutBytes += buf.length;
        if (stdoutBytes > 64 * 1024) {
          terminateChildTree();
          finish(false, new Error('wsHeaders command output exceeded 64 KiB limit'));
          return;
        }
        stdoutChunks.push(buf);
      });
      child.on('error', err => {
        untrack();
        finish(false, err);
      });
      child.on('close', code => {
        untrack();
        if (code !== 0) {
          finish(false, new Error(`wsHeaders command failed with exit code ${code}`));
          return;
        }
        const trimmed = Buffer.concat(stdoutChunks).toString('utf8').replace(/^\uFEFF/u, '').trim();
        if (!trimmed) {
          finish(false, new Error('wsHeaders command returned empty output'));
          return;
        }
        finish(true, trimmed);
      });
    });
    let parsed;
    try {
      parsed = JSON.parse(rawOut);
    } catch {
      throw new Error('wsHeaders command did not return a valid JSON object');
    }
    return mergeUpgradeHeaders(base, normalizeUpgradeHeaders(parsed, 'wsHeaders.command'));
  }

  return base;
}

// On-demand auth resolver for Gateway connectors: never freezes credentials at startup and never
// reads ambient env vars. Re-reads `tokenFile`, invokes an explicit `command`, or re-reads `cfgPath`
// fresh on every connection attempt.
export function resolveConnectorAuthOnDemand(cfgPath, fallbackAuth = null) {
  let authSpec = fallbackAuth;
  if (cfgPath && existsSync(cfgPath)) {
    try {
      const latest = readJsonFile(cfgPath);
      if (latest && typeof latest.auth === 'object' && latest.auth) authSpec = latest.auth;
    } catch (err) {
      if (/Unsupported schemaVersion/u.test(err?.message || '')) throw err;
      /* Keep fallbackAuth if config is mid-edit. */
    }
  }
  return resolveAuthSpec(authSpec);
}

function isPidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (err) { return err?.code === 'EPERM'; }
}

function extractPipeFromPointer(info, runtimeDir) {
  if (!info || typeof info !== 'object') return null;
  if (process.platform !== 'win32'
    && runtimeDir
    && typeof info.socketName === 'string'
    && /^[a-z0-9][a-z0-9._-]{0,127}$/iu.test(info.socketName.trim())) {
    return join(runtimeDir, info.socketName.trim());
  }
  if (typeof info.pipePath === 'string' && info.pipePath.trim()) {
    return info.pipePath.trim();
  }
  return null;
}

function readGenerationPointerEntries(runtimeDir, isAliveFn) {
  const results = [];
  if (!runtimeDir) return results;
  const genRoot = join(runtimeDir, 'active-connectors');
  if (!existsSync(genRoot)) return results;
  try {
    for (const genDir of readdirSync(genRoot, { withFileTypes: true })) {
      if (!genDir.isDirectory()) continue;
      const gm = /^g([0-9]+)$/u.exec(genDir.name);
      if (!gm) continue;
      const dirGen = Number(gm[1]);
      const fullGenDir = join(genRoot, genDir.name);
      for (const f of readdirSync(fullGenDir, { withFileTypes: true })) {
        if (!f.isFile() || !f.name.endsWith('.json')) continue;
        try {
          const info = readJsonFile(join(fullGenDir, f.name));
          const pipe = extractPipeFromPointer(info, runtimeDir);
          const gen = Number(info?.generation ?? dirGen);
          if (!pipe || !Number.isSafeInteger(gen)) continue;
          const isDefault = f.name === '_default.json';
          const ns = isDefault ? null : (typeof info?.namespace === 'string' && info.namespace ? info.namespace : f.name.slice(0, -5));
          if (isDefault && info?.namespace) continue;
          results.push({
            namespace: ns,
            isDefault,
            pipePath: pipe,
            gen,
            alive: isAliveFn(info?.pid),
            info,
          });
        } catch {}
      }
    }
  } catch {}
  return results;
}

function readBestGenerationPointer(runtimeDir, ns, isAliveFn) {
  const entries = readGenerationPointerEntries(runtimeDir, isAliveFn).filter(e => (ns ? e.namespace === ns : e.isDefault));
  let best = null;
  for (const e of entries) {
    if (!best || (e.alive && !best.alive) || (e.alive === best.alive && e.gen > best.gen)) {
      best = e;
    }
  }
  return best;
}

function isLegacyPointerSupersededByGenDir(runtimeDir, info, ns) {
  if (!runtimeDir || !info || !Number.isSafeInteger(Number(info.generation))) return false;
  const genDir = join(runtimeDir, 'active-connectors', `g${Number(info.generation)}`);
  if (!existsSync(genDir)) return false;
  const expected = join(genDir, ns ? `${ns}.json` : '_default.json');
  return !existsSync(expected);
}

export function resolveClientPipe(flags, runtimeDir, { isAliveFn = isPidAlive } = {}) {
  if (flags.pipe) return flags.pipe;
  const ns = flags.namespace ? assertValidNamespace(flags.namespace) : null;
  if (runtimeDir) {
    // Prefer disjoint generation-scoped pointer records (`active-connectors/g<gen>/<ns>.json` or `_default.json`)
    // so namespace names like `g1` or `home-g1` never collide with generation files and retiring generations
    // never touch a successor's pointer.
    const bestGen = readBestGenerationPointer(runtimeDir, ns, isAliveFn);
    if (bestGen?.pipePath) return bestGen.pipePath;

    // Strict namespace isolation: when --namespace is supplied, NEVER fall back to another
    // namespace's active-connector.json (prevents cross-harness SSH/grant leakage!).
    const activePtr = ns
      ? join(runtimeDir, `active-connector-${ns}.json`)
      : join(runtimeDir, 'active-connector.json');
    if (existsSync(activePtr)) {
      try {
        const info = readJsonFile(activePtr);
        if (ns && info.namespace !== ns) {
          throw new Error(`Namespace mismatch in ${activePtr}`);
        }
        if (!ns && info.namespace) {
          throw new Error(`Unexpected namespace in default pointer ${activePtr}`);
        }
        if (!isLegacyPointerSupersededByGenDir(runtimeDir, info, ns)) {
          const pipe = extractPipeFromPointer(info, runtimeDir);
          if (pipe) return pipe;
        }
      } catch { /* Fall through to deterministic namespaced pipe name. */ }
    }
    // When --namespace is omitted and no un-namespaced default connector exists, auto-discover
    // a single live namespaced connector pipe (failing closed if multiple namespaces are live).
    if (!ns && existsSync(runtimeDir)) {
      const liveByNs = new Map();
      for (const e of readGenerationPointerEntries(runtimeDir, isAliveFn)) {
        if (!e.namespace || !e.alive) continue;
        const prev = liveByNs.get(e.namespace);
        if (!prev || e.gen >= prev.gen) {
          liveByNs.set(e.namespace, { namespace: e.namespace, pipePath: e.pipePath, gen: e.gen });
        }
      }
      try {
        for (const file of readdirSync(runtimeDir)) {
          const m = /^active-connector-([a-z0-9._-]+)\.json$/iu.exec(file);
          if (!m) continue;
          try {
            const info = readJsonFile(join(runtimeDir, file));
            const foundNs = info?.namespace || m[1];
            if (isLegacyPointerSupersededByGenDir(runtimeDir, info, foundNs)) continue;
            const pipe = extractPipeFromPointer(info, runtimeDir);
            const gen = Number(info?.generation ?? 0);
            if (info && pipe && isAliveFn(info.pid)) {
              const prev = liveByNs.get(foundNs);
              if (!prev || gen >= prev.gen) {
                liveByNs.set(foundNs, { namespace: foundNs, pipePath: pipe, gen });
              }
            }
          } catch {}
        }
      } catch {}
      const liveNamespaced = [...liveByNs.values()];
      if (liveNamespaced.length === 1) return liveNamespaced[0].pipePath;
      if (liveNamespaced.length > 1) {
        const list = liveNamespaced.map(x => x.namespace).sort().join(', ');
        throw new Error(`Multiple live Gateway namespaces detected (${list}); pass --namespace <ns> to select one.`);
      }
    }
  }
  const baseScope = flags['local-machine'] || 'local';
  return defaultConnectorPipe(ns ? `${ns}:${baseScope}` : baseScope, runtimeDir);
}

function buildVerifierFromConfig(authCfg) {
  if (!authCfg || authCfg.scheme === 'static-tokens') {
    return createStaticTokenVerifier(authCfg?.tokens || {});
  }
  if (authCfg.scheme === 'jwt') {
    const pem = authCfg.publicKeyPem || readFileSync(authCfg.publicKeyPath, 'utf8');
    return createJwtVerifier({ ...authCfg, publicKeyPem: pem });
  }
  if (authCfg.scheme === 'authelia') {
    const pem = authCfg.publicKeyPem || (authCfg.publicKeyPath ? readFileSync(authCfg.publicKeyPath, 'utf8') : null);
    return createAutheliaVerifier({ ...authCfg, publicKeyPem: pem });
  }
  if (authCfg.scheme === 'multi') {
    if (!Array.isArray(authCfg.verifiers) || authCfg.verifiers.length === 0) {
      throw new Error('Auth scheme "multi" requires a non-empty "verifiers" array');
    }
    return createMultiVerifier(authCfg.verifiers.map(v => buildVerifierFromConfig(v)));
  }
  throw new Error(`Unsupported auth scheme: ${authCfg.scheme}`);
}

export function resolveForumStorePath(override, configured) {
  const path = override ?? configured;
  if (path === undefined) return null;
  if (typeof path !== 'string' || !path.trim()) {
    throw new Error('Forum store path (--forum-store or forumStorePath) must be a non-empty string');
  }
  return resolve(path);
}

export function resolveRoutinesStorePath(override, configured) {
  const path = override === undefined ? configured : override;
  if (path === undefined) return null;
  if (typeof path !== 'string' || !path.trim() || path.includes('\0') || path.trim() === ':memory:') {
    throw new Error('Routines store path (--routines-store-path or routinesStorePath) must be a non-empty file path');
  }
  return resolve(path);
}

function resolveIntakeStorePath(path) {
  if (path === undefined) return null;
  if (typeof path !== 'string' || !path.trim() || path.includes('\0') || path.trim() === ':memory:') {
    throw new Error('Routing intake store path (--intake-store-path or routingIntakeStorePath) must be a non-empty file path');
  }
  return resolve(path);
}

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const dataDir = flags['data-dir'] || null;
  const runtimeDir = flags['runtime-dir'] || null;
  const selectionFile = flags['selection-file'] || null;
  const generation = flags.generation !== undefined ? Number(flags.generation) : 1;
  if (!Number.isSafeInteger(generation) || generation < 1) {
    throw new Error(`Invalid --generation value: ${flags.generation}`);
  }

  if (command === 'serve') {
    const cfgPath = flags.config || (dataDir ? join(dataDir, 'gateway-hub.json') : null);
    if (!cfgPath) throw new Error('Usage: gateway serve --config <gateway-hub.json>');
    if (flags['forum-store'] !== undefined) resolveForumStorePath(flags['forum-store']);
    resolveAgentQueueConfigPath(flags['agent-queue-store-path']);
    if (flags['routines-store-path'] !== undefined) resolveRoutinesStorePath(flags['routines-store-path']);
    if (flags['intake-store-path'] !== undefined) resolveIntakeStorePath(flags['intake-store-path']);
    if (flags['healthz-mode'] !== undefined) {
      const cliHealthzMode = String(flags['healthz-mode']);
      if (cliHealthzMode !== 'full' && cliHealthzMode !== 'minimal') {
        throw new Error(`Invalid --healthz-mode value: "${cliHealthzMode}" (expected "full" or "minimal")`);
      }
    }

    let terminating = false;
    let activeClose = null;
    const shutdown = (reason = 'retired') => {
      if (terminating) return;
      terminating = true;
      writePeerHeartbeat(runtimeDir, 'gateway-hub', generation, 'retired', { reason });
      Promise.resolve(activeClose?.()).finally(() => process.exit(0));
    };
    const genTimer = watchSwitchframeGeneration(selectionFile, generation, () => shutdown('generation-retired'));
    process.on('SIGTERM', () => shutdown('sigterm'));
    process.on('SIGINT', () => shutdown('sigint'));

    // In-process reload loop: config edits cleanly restart or enter standby without exiting!
    while (!terminating) {
      const cfg = await waitForValidConfig({
        cfgPath,
        runtimeDir,
        appId: 'gateway-hub',
        generation,
        selectionFile,
        onRetired: () => shutdown('generation-retired'),
        validate(c) {
          if (!c || typeof c !== 'object') throw new Error('gateway-hub.json must be an object');
          resolveForumStorePath(flags['forum-store'], c.forumStorePath);
          resolveAgentQueueConfigPath(flags['agent-queue-store-path'], c.agentQueueStorePath);
          resolveRoutinesStorePath(flags['routines-store-path'], c.routinesStorePath);
          resolveIntakeStorePath(flags['intake-store-path'] ?? c.routingIntakeStorePath);
          if (c.port !== undefined) {
            const p = Number(c.port);
            if (!Number.isSafeInteger(p) || p < 0 || p > 65535) throw new Error(`Invalid gateway-hub port: ${c.port}`);
          }
          if (c.path !== undefined && (typeof c.path !== 'string' || !c.path.startsWith('/'))) {
            throw new Error(`Invalid gateway-hub path: ${c.path}`);
          }
          if (c.healthzMode !== undefined && c.healthzMode !== 'full' && c.healthzMode !== 'minimal') {
            throw new Error(`Invalid gateway-hub healthzMode: ${c.healthzMode} (expected "full" or "minimal")`);
          }
          if (c.browserAuth !== undefined && c.browserAuth !== null) {
            const hasState = Boolean(flags['state-file'] || (typeof c.state === 'string' && c.state.trim()) || (c.state && typeof c.state === 'object' && typeof c.state.path === 'string' && c.state.path.trim()));
            if (!hasState) {
              throw new Error('gateway-hub browserAuth requires state (or --state-file) to enable /ui and /api/v1/*');
            }
            createBrowserAuthHandler(c.browserAuth);
          }
          if (c.state !== undefined && c.state !== null) {
            if (typeof c.state !== 'string' && typeof c.state !== 'object') {
              throw new Error('gateway-hub state must be a file path string or object { path, backupDir?, autoMigrate?, policy?, machineId? }');
            }
            if (typeof c.state === 'object' && c.state.path !== undefined && (typeof c.state.path !== 'string' || !c.state.path.trim())) {
              throw new Error('gateway-hub state.path must be a non-empty string');
            }
          }
          if (c.relationalState !== undefined && c.relationalState !== null) {
            if (typeof c.relationalState !== 'object' || Array.isArray(c.relationalState)) {
              throw new Error('gateway-hub relationalState must be an object { pg?, sqlitePath?, leaseTtlMs?, drainTimeoutMs? }');
            }
            if (c.relationalState.sqlitePath !== undefined && c.relationalState.sqlitePath !== null) {
              if (typeof c.relationalState.sqlitePath !== 'string' || !c.relationalState.sqlitePath.trim()) {
                throw new Error('gateway-hub relationalState.sqlitePath must be a non-empty string');
              }
            }
            if (c.relationalState.pg !== undefined && c.relationalState.pg !== null) {
              if (typeof c.relationalState.pg !== 'string' && (typeof c.relationalState.pg !== 'object' || Array.isArray(c.relationalState.pg))) {
                throw new Error('gateway-hub relationalState.pg must be a DSN string or connection options object');
              }
            }
          }
          if (c.artifactStoreDir !== undefined && c.artifactStoreDir !== null) {
            if (typeof c.artifactStoreDir !== 'string' || !c.artifactStoreDir.trim()) {
              throw new Error('gateway-hub artifactStoreDir must be a non-empty string');
            }
          }
          if (c.forges !== undefined && c.forges !== null) {
            if (typeof c.forges !== 'object' || Array.isArray(c.forges)) {
              throw new Error('gateway-hub forges must be an object { enabled?, storePath?, accountBindings?, vaultService?, vaultRole?, vaultMachineId? }');
            }
            if (c.forges.storePath !== undefined && c.forges.storePath !== null && (typeof c.forges.storePath !== 'string' || !c.forges.storePath.trim())) {
              throw new Error('gateway-hub forges.storePath must be a non-empty string');
            }
            if (c.forges.accountBindings !== undefined && c.forges.accountBindings !== null && (typeof c.forges.accountBindings !== 'object' || Array.isArray(c.forges.accountBindings))) {
              throw new Error('gateway-hub forges.accountBindings must be an object mapping repo rules to Vault binding IDs');
            }
          }
          if (c.computePoolStorePath !== undefined && c.computePoolStorePath !== null) {
            if (typeof c.computePoolStorePath !== 'string' || !c.computePoolStorePath.trim()) {
              throw new Error('gateway-hub computePoolStorePath must be a non-empty string');
            }
          }
          if (c.recoveryStatePath !== undefined && c.recoveryStatePath !== null) {
            if (typeof c.recoveryStatePath !== 'string' || !c.recoveryStatePath.trim()) {
              throw new Error('gateway-hub recoveryStatePath must be a non-empty string');
            }
          }
          const wikiPath = flags['working-wiki-path'] ?? c.workingWikiDir;
          if (wikiPath != null && (typeof wikiPath !== 'string' || !wikiPath.trim())) {
            throw new Error('Gateway Working Wiki path must be a non-empty string');
          }
          buildVerifierFromConfig(c.auth);
        },
      });
      if (terminating) break;

      const configuredRecoveryPath = flags['recovery-state']
        ? resolve(flags['recovery-state'])
        : (cfg.recoveryStatePath ? resolve(cfg.recoveryStatePath) : null);
      const wikiPath = flags['working-wiki-path'] ?? cfg.workingWikiDir;
      const workingWikiDir = wikiPath ? resolve(wikiPath.trim()) : null;
      const forumStorePath = resolveForumStorePath(flags['forum-store'], cfg.forumStorePath);
      const agentQueueStorePath = resolveAgentQueueConfigPath(flags['agent-queue-store-path'], cfg.agentQueueStorePath);
      const routinesStorePath = resolveRoutinesStorePath(flags['routines-store-path'], cfg.routinesStorePath);
      const routingIntakeStorePath = resolveIntakeStorePath(flags['intake-store-path'] ?? cfg.routingIntakeStorePath);
      const agendaPath = flags['agenda-store-path'] ?? process.env.APERTURE_AGENDA_STORE_PATH ?? cfg.agendaStorePath;
      const agendaStorePath = agendaPath ? resolve(agendaPath) : null;
      const isCliRecoveryPaused = () => {
        if (!recoveryStatePath) return false;
        const transitionMarker = join(dirname(recoveryStatePath), '.resume-transition.json');
        if (existsSync(transitionMarker)) return true;
        const doc = readRecoveryState(recoveryStatePath);
        return doc === UNREADABLE_RECOVERY_STATE || Boolean(doc?.unattendedAutonomyPaused);
      };

      const stateCfg = typeof cfg.state === 'string'
        ? { path: cfg.state }
        : (cfg.state && typeof cfg.state === 'object' ? cfg.state : null);
      const statePath = flags['state-file'] || stateCfg?.path || null;
      const forgeCfg = cfg.forges || null;
      const forgeStorePath = flags['forge-store-file']
        ? resolve(flags['forge-store-file'])
        : (forgeCfg?.enabled === false ? null : forgeCfg?.storePath
          ? resolve(forgeCfg.storePath) : statePath ? `${resolve(statePath)}.forges.sqlite` : null);
      const stateBackupDir = flags['backup-dir'] || stateCfg?.backupDir || null;
      const artifactStoreDir = flags['artifact-store-dir']
        ? resolve(flags['artifact-store-dir'])
        : (cfg.artifactStoreDir ? resolve(cfg.artifactStoreDir) : null);
      const computePoolStorePath = flags['compute-pool-db']
        ? resolve(flags['compute-pool-db'])
        : (cfg.computePoolStorePath
          ? resolve(cfg.computePoolStorePath)
          : (statePath ? `${resolve(statePath)}.compute-pools.sqlite` : null));
      const relCfg = cfg.relationalState && typeof cfg.relationalState === 'object' ? cfg.relationalState : null;
      const relSqlitePath = flags['relational-state-sqlite'] || relCfg?.sqlitePath || null;
      const relPg = flags['relational-state-pg-url'] || relCfg?.pg || null;
      const stateIdentity = statePath || relSqlitePath;
      const recoveryStatePath = configuredRecoveryPath ?? findAuthorityRecoveryState(stateIdentity);
      const postgresRecovery = Boolean(configuredRecoveryPath && relPg && !stateIdentity);
      const { assertNoInterruptedRestore } = await import('./state-store.mjs');
      assertNoInterruptedRestore(statePath, relSqlitePath, recoveryStatePath, artifactStoreDir, workingWikiDir,
        forumStorePath, routinesStorePath, routingIntakeStorePath, agendaStorePath, forgeStorePath, computePoolStorePath);
      let authorityPaths = null;
      try {
        authorityPaths = gatewayAuthorityStorePaths({
          statePath, relationalPath: relSqlitePath, runtimeDir, configPath: cfgPath, recoveryStatePath, postgresRecovery, cfg, flags,
        });
        if (!authorityPaths) {
          console.error(JSON.stringify({ event: 'gateway-authority-unavailable', reason: 'recovery-state-unavailable' }));
        }
      } catch (err) {
        console.error(JSON.stringify({
          event: 'gateway-authority-unavailable', reason: 'authority-path-selection-failed',
          code: err?.code || 'error', message: err?.message || String(err),
        }));
      }
      const { resourceFencePath = null, writeBrokerPath = null } = authorityPaths ?? {};
      assertNoInterruptedRestore(resourceFencePath, writeBrokerPath);
      if (process.platform === 'win32') {
        // Secure the SQLite state directory before other stores create their files.
        for (const dbPath of [computePoolStorePath, forgeStorePath].filter(Boolean)) {
          try {
            const { assertSafeDatabasePaths, secureWindowsDatabasePaths } = await import('./forum-store.mjs');
            const dir = dirname(dbPath);
            if (!existsSync(dir)) {
              if (!statePath || dirname(resolve(statePath)) !== dir) continue;
              assertSafeDatabasePaths(dbPath);
              mkdirSync(dir, { recursive: true, mode: 0o700 });
            }
            secureWindowsDatabasePaths(dbPath, undefined, { directoryOnly: true });
          } catch {
            // The Hub reports an unavailable store if its storage cannot be secured.
          }
        }
      }
      let stateStore = null;
      if (statePath) {
        const { createGatewayStateStore } = await import('./state-store.mjs');
        const storeOpts = {
          statePath: resolve(statePath),
          backupDir: stateBackupDir ? resolve(stateBackupDir) : null,
          autoMigrate: stateCfg?.autoMigrate !== false,
          isAutonomyPaused: isCliRecoveryPaused,
        };
        try {
          stateStore = createGatewayStateStore(storeOpts);
        } catch (err) {
          // During Switchframe peer-restart handover, Gen N+1 opens in standby until Gen N retires and releases the writer lock.
          if (err?.code === 'concurrent-writer' && selectionFile) {
            stateStore = createGatewayStateStore({ ...storeOpts, standby: true });
          } else {
            throw err;
          }
        }
      }

      const relLeaseTtlMs = Number.isFinite(relCfg?.leaseTtlMs) && relCfg.leaseTtlMs >= 1000 ? relCfg.leaseTtlMs : 15_000;
      let relationalStore = null;
      let relationalStandby = false;
      if (relSqlitePath || relPg) {
        const { openRelationalGatewayStore } = await import('./pg-state-store.mjs');
        const pgOpt = typeof relPg === 'string' ? { dsn: relPg } : relPg;
        const relOpts = {
          ...(pgOpt ? { pg: pgOpt } : { sqlitePath: resolve(relSqlitePath) }),
          generation,
          writerId: `gw-gen${generation}-${process.pid}`,
          leaseTtlMs: relLeaseTtlMs,
          ...(relCfg?.drainTimeoutMs ? { drainTimeoutMs: relCfg.drainTimeoutMs } : {}),
        };
        try {
          try {
            relationalStore = await openRelationalGatewayStore(relOpts);
          } catch (err) {
            if (err?.code === 'concurrent-writer' && selectionFile) {
              relationalStore = await openRelationalGatewayStore({ ...relOpts, standby: true });
              relationalStandby = true;
            } else {
              throw err;
            }
          }
        } catch (err) {
          // Keep the Gateway Hub operational even if the PostgreSQL sibling is temporarily unavailable
          // (whether initial open or standby fallback fails).
          console.error(JSON.stringify({
            event: 'gateway-relational-store-unavailable',
            code: err?.code || 'error',
            message: err?.message || String(err),
          }));
          relationalStore = null;
          relationalStandby = false;
        }
      }

      const healthzMode = flags['healthz-mode'] !== undefined ? String(flags['healthz-mode']) : (cfg.healthzMode || 'full');
      if (healthzMode !== 'full' && healthzMode !== 'minimal') {
        throw new Error(`Invalid --healthz-mode value: "${healthzMode}" (expected "full" or "minimal")`);
      }

      const hub = createGatewayHub({
        verifyAuth: buildVerifierFromConfig(cfg.auth),
        browserAuth: cfg.browserAuth === undefined ? null : cfg.browserAuth,
        heartbeatTimeoutMs: cfg.heartbeatTimeoutMs ?? 90_000,
        path: cfg.path || '/gw',
        healthzMode,
        stateStore,
        agendaStorePath,
        artifactStoreDir,
        forgeStorePath,
        forgeAccountBindings: forgeCfg?.accountBindings || {},
        forgeVaultService: forgeCfg?.vaultService || 'vault',
        forgeVaultRole: forgeCfg?.vaultRole || null,
        forgeVaultMachineId: forgeCfg?.vaultMachineId || null,
        computePoolStorePath,
        recoveryStatePath,
        workingWikiDir,
        forumStorePath,
        agentQueueStorePath,
        routinesStorePath,
        routingIntakeStorePath,
        statePolicy: stateCfg?.policy || {},
        providerPolicy: cfg.providerPolicy || {},
        hubMachineId: stateCfg?.machineId || 'gateway-hub',
        hubGeneration: generation,
        closeStateStore: true,
        resourceFencePath: resourceFencePath ? resolve(resourceFencePath) : null,
        writeBrokerPath: writeBrokerPath ? resolve(writeBrokerPath) : null,
        requireAuthorityActivation: !authorityPaths || Boolean(resourceFencePath || writeBrokerPath),
        verifyHostRelease: createCustodyReleaseVerifier(cfg.custodyAttestationKeyFiles, file =>
          readCustodyKeyFile(resolve(dirname(cfgPath), file))),
        onStateError(err, ctx) {
          console.error(JSON.stringify({ event: 'gateway-state-error', ...ctx, code: err?.code || 'error', message: err?.message || String(err) }));
        },
      });
      let addr;
      try {
        addr = await hub.listen(cfg.port ?? 0, cfg.host || '127.0.0.1');
      } catch (err) {
        await relationalStore?.close();
        await hub.close();
        throw err;
      }
      let authorityActivationPending = Boolean(resourceFencePath || writeBrokerPath || hub.resourceFence || hub.writeBroker);
      const relationalConfigured = Boolean(relSqlitePath || relPg);
      const writersReady = () => gatewayAuthorityWritersReady({
        stateStore, relationalConfigured, relationalStore, relationalStandby,
      });
      let reportedBrokerBackup = null;
      const tryActivateAuthority = () => {
        if (!authorityActivationPending || !writersReady()) return;
        try {
          const admission = restoredAuthorityAdmission(recoveryStatePath, { stateIdentity, postgresRecovery });
          if (!admission.ready) return;
          hub.activateAuthority({ incarnationFloor: admission.floor });
          authorityActivationPending = false;
          hub.reconcileLivePresence();
        } catch (err) {
          console.error(JSON.stringify({ event: 'gateway-authority-activate-error', code: err?.code || 'error', message: err?.message || String(err) }));
        } finally {
          const backupPath = hub.writeBroker?.migrationBackupPath;
          if (backupPath && backupPath !== reportedBrokerBackup) {
            reportedBrokerBackup = backupPath;
            console.log(JSON.stringify({ event: 'gateway-write-broker-migration-backup', backupPath }));
          }
        }
      };
      tryActivateAuthority();
      if (writeBrokerPath) console.log(JSON.stringify({ event: 'gateway-broker-execution-unavailable', reason: 'no-provider-executor-configured' }));
      let promoteTimer = null;
      let leaseRenewTimer = null;
      let relReconnectTimer = null;
      let cycleClosed = false;
      const scheduleRelationalReconnect = () => {
        if (relReconnectTimer || cycleClosed || terminating || relationalStore || !(relSqlitePath || relPg)) return;
        const pgOpt = typeof relPg === 'string' ? { dsn: relPg } : relPg;
        const retryOpts = {
          ...(pgOpt ? { pg: pgOpt } : { sqlitePath: resolve(relSqlitePath) }),
          generation,
          writerId: `gw-gen${generation}-${process.pid}`,
          leaseTtlMs: relLeaseTtlMs,
          ...(relCfg?.drainTimeoutMs ? { drainTimeoutMs: relCfg.drainTimeoutMs } : {}),
        };
        let reconnecting = false;
        relReconnectTimer = setInterval(async () => {
          if (terminating || cycleClosed || relationalStore || reconnecting) {
            if (terminating || cycleClosed || relationalStore) {
              clearInterval(relReconnectTimer);
              relReconnectTimer = null;
            }
            return;
          }
          reconnecting = true;
          try {
            const { openRelationalGatewayStore } = await import('./pg-state-store.mjs');
            let candidate = null;
            let candidateStandby = false;
            try {
              candidate = await openRelationalGatewayStore(retryOpts);
              candidateStandby = false;
            } catch (err) {
              if (err?.code === 'concurrent-writer' && selectionFile) {
                candidate = await openRelationalGatewayStore({ ...retryOpts, standby: true });
                candidateStandby = true;
              } else {
                throw err;
              }
            }
            if (cycleClosed || terminating) {
              try { await candidate.beginDrain(); } catch {}
              try { await candidate.close(); } catch {}
              clearInterval(relReconnectTimer);
              relReconnectTimer = null;
              return;
            }
            relationalStore = candidate;
            relationalStandby = candidateStandby;
            if (!relationalStandby) {
              startRelationalLeaseRenewal();
              tryActivateAuthority();
              if (authorityActivationPending) ensurePromoteTimer();
            } else {
              ensurePromoteTimer();
            }
            clearInterval(relReconnectTimer);
            relReconnectTimer = null;
            console.log(JSON.stringify({ event: 'gateway-relational-store-connected', generation, dialect: relationalStore.dialect, standby: relationalStandby }));
          } catch (err) {
            console.error(JSON.stringify({ event: 'gateway-relational-reconnect-error', code: err?.code || 'error', message: err?.message || String(err) }));
          } finally {
            reconnecting = false;
          }
        }, 15_000);
        relReconnectTimer.unref();
      };
      const resetRelationalConnectionAndReconnect = async (reason, err) => {
        console.error(JSON.stringify({ event: reason, code: err?.code || 'error', message: err?.message || String(err) }));
        if (leaseRenewTimer) { clearInterval(leaseRenewTimer); leaseRenewTimer = null; }
        const failed = relationalStore;
        relationalStore = null;
        relationalStandby = false;
        if (resourceFencePath || writeBrokerPath) {
          authorityActivationPending = true;
          hub.suspendAuthority();
        }
        if (failed) {
          try { await failed.close(); } catch {}
        }
        scheduleRelationalReconnect();
      };
      const startRelationalLeaseRenewal = () => {
        if (!relationalStore || leaseRenewTimer) return;
        const renewIntervalMs = Math.max(200, Math.floor(relLeaseTtlMs / 3));
        let renewingLease = false;
        leaseRenewTimer = setInterval(async () => {
          if (renewingLease || !relationalStore || relationalStandby) return;
          renewingLease = true;
          try {
            const renewed = await relationalStore.renewLease();
            if (!renewed) {
              await resetRelationalConnectionAndReconnect(
                'gateway-relational-lease-lost',
                new Error(`Relational writer lease lost for writer ${relationalStore?.writerId || 'unknown'}`),
              );
            }
          } catch (err) {
            await resetRelationalConnectionAndReconnect('gateway-relational-renew-error', err);
          } finally {
            renewingLease = false;
          }
        }, renewIntervalMs);
        leaseRenewTimer.unref();
      };
      const ensurePromoteTimer = () => {
        if (promoteTimer || cycleClosed || terminating) return;
        promoteTimer = setInterval(async () => {
          if (terminating || cycleClosed) {
            clearInterval(promoteTimer);
            promoteTimer = null;
            return;
          }
          if (stateStore && !stateStore.closed && stateStore.standby) {
            try {
              promoteGatewayStateWriter(stateStore, hub);
              console.log(JSON.stringify({ event: 'gateway-state-writer-promoted', generation, revision: stateStore.revision }));
            } catch (err) {
              if (err?.code !== 'concurrent-writer') {
                console.error(JSON.stringify({ event: 'gateway-state-promote-error', code: err?.code || 'error', message: err?.message || String(err) }));
              }
            }
          }
          if (relationalStore && relationalStandby) {
            try {
              const promoted = await relationalStore.promoteToWriter();
              if (cycleClosed || terminating) {
                try { await relationalStore.beginDrain(); } catch {}
                try { await relationalStore.close(); } catch {}
                relationalStore = null;
                return;
              }
              relationalStandby = false;
              startRelationalLeaseRenewal();
              console.log(JSON.stringify({ event: 'gateway-relational-writer-promoted', generation, incarnation: promoted.incarnation }));
            } catch (err) {
              if (err?.code !== 'concurrent-writer') {
                await resetRelationalConnectionAndReconnect('gateway-relational-promote-error', err);
              }
            }
          }
          tryActivateAuthority();
          if (writersReady() && !authorityActivationPending) {
            clearInterval(promoteTimer);
            promoteTimer = null;
          }
        }, 500);
        promoteTimer.unref();
      };
      if (relationalStore && !relationalStandby) {
        startRelationalLeaseRenewal();
      } else if (!relationalStore && (relSqlitePath || relPg)) {
        scheduleRelationalReconnect();
      }
      if (stateStore?.standby || relationalStandby || authorityActivationPending) {
        ensurePromoteTimer();
      }
      writePeerHeartbeat(runtimeDir, 'gateway-hub', generation, 'ready', {
        host: addr.address,
        port: addr.port,
        ...(stateStore ? { statePath: stateStore.statePath, stateSchemaVersion: stateStore.schemaVersion, stateStandby: stateStore.standby } : {}),
        ...(relationalStore ? { relationalDialect: relationalStore.dialect, relationalIncarnation: relationalStore.authorityIncarnation, relationalStandby } : {}),
      });
      console.log(JSON.stringify({
        event: 'gateway-hub-listening',
        host: addr.address,
        port: addr.port,
        path: cfg.path || '/gw',
        healthzMode,
        ...(stateStore ? { statePath: stateStore.statePath, stateRevision: stateStore.revision, stateStandby: stateStore.standby } : {}),
        ...(relationalStore ? { relationalDialect: relationalStore.dialect, relationalIncarnation: relationalStore.authorityIncarnation, relationalStandby } : {}),
      }));

      await new Promise((resolveReload, rejectReload) => {
        const closeHub = createHubCloseOnce(async () => {
          cycleClosed = true;
          if (promoteTimer) { clearInterval(promoteTimer); promoteTimer = null; }
          if (relReconnectTimer) { clearInterval(relReconnectTimer); relReconnectTimer = null; }
          stopConfigWatch();
          try {
            await hub.close();
          } finally {
            if (leaseRenewTimer) { clearInterval(leaseRenewTimer); leaseRenewTimer = null; }
            if (relationalStore) {
              try { await relationalStore.beginDrain(); } catch {}
              try { await relationalStore.close(); } catch {}
            }
          }
          resolveReload();
        });
        activeClose = closeHub;
        const stopConfigWatch = watchConfigFiles([cfgPath], changedPath => {
          console.log(JSON.stringify({ event: 'gateway-hub-config-changed', path: changedPath }));
          closeHub().catch(rejectReload);
        });
      });
      activeClose = null;
    }
    if (genTimer) clearInterval(genTimer);
    return;
  }

  if (command === 'connect') {
    const cfgPath = flags.config || (dataDir ? join(dataDir, 'gateway-connector.json') : null);
    const connectorsDirFlag = typeof flags['connectors-dir'] === 'string' ? flags['connectors-dir'] : null;
    if (!cfgPath && !connectorsDirFlag) {
      throw new Error('Usage: gateway connect --config <gateway-connector.json> [--connectors-dir <dir>]');
    }

    let terminating = false;
    let activeDrain = null;
    let hasPublishedReady = false;
    const activeAuthChildren = new Set();
    const liveByNs = new Map(); // nsKey -> { configSig, entry, ns, pipePath, drainGraceMs, connector, genPtrFile }
    const startingConnectors = new Set(); // in-flight connectors not yet promoted into liveByNs
    const activeDrainingPromises = new Set(); // reload drains that shutdown must also await
    const retryTimers = new Set();

    const terminateAuthChildren = () => {
      for (const child of [...activeAuthChildren]) {
        try { if (child.exitCode === null) child.kill(); } catch {}
        activeAuthChildren.delete(child);
      }
    };

    const isStillSelectedGeneration = () => {
      if (!selectionFile || !existsSync(selectionFile)) return true;
      try {
        const cur = readJsonFile(selectionFile);
        const curGen = Number(cur.generation);
        if (Number.isSafeInteger(curGen) && curGen > generation) return false;
      } catch {}
      return true;
    };

    // Only unlink THIS generation's own generation-specific pointer (`active-connectors/g<gen>/<ns>.json`).
    // Because each generation owns a disjoint filename, pruning never races with or deletes a successor's pointer!
    const ownedGenPointerFiles = new Set();
    const pruneEmptySupersededGenDirs = () => {
      if (!runtimeDir) return;
      const genRoot = join(runtimeDir, 'active-connectors');
      try {
        const rootSt = lstatSync(genRoot, { throwIfNoEntry: false });
        if (!rootSt || !rootSt.isDirectory() || rootSt.isSymbolicLink()) return;
        for (const entry of readdirSync(genRoot, { withFileTypes: true })) {
          if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
          const m = /^g(\d+)$/u.exec(entry.name);
          if (!m) continue;
          const oldGen = Number(m[1]);
          if (!Number.isSafeInteger(oldGen) || oldGen >= generation) continue;
          // rmdirSync only succeeds when the superseded generation directory is completely empty.
          try { rmdirSync(join(genRoot, entry.name)); } catch {}
        }
      } catch {}
    };
    pruneEmptySupersededGenDirs();
    const pruneOwnedGenPointersExcept = keepSet => {
      for (const oldPtr of [...ownedGenPointerFiles]) {
        if (!keepSet.has(oldPtr)) {
          try { rmSync(oldPtr, { force: true }); } catch {}
          ownedGenPointerFiles.delete(oldPtr);
        }
      }
      if (keepSet.size === 0 && runtimeDir) {
        try { rmdirSync(join(runtimeDir, 'active-connectors', `g${generation}`)); } catch {}
      }
      pruneEmptySupersededGenDirs();
    };

    const hashOptionalFile = p => {
      if (typeof p !== 'string' || !p.trim()) return null;
      const abs = resolve(p.trim());
      try { return existsSync(abs) ? createHash('sha256').update(readFileSync(abs)).digest('hex') : 'missing'; }
      catch { return 'unreadable'; }
    };

    const entryConfigSignature = (entry, pipePath) => {
      const watchSet = new Set(Array.isArray(entry.watchFiles) ? entry.watchFiles : []);
      if (typeof entry.auth?.tokenFile === 'string' && entry.auth.tokenFile.trim()) {
        watchSet.add(entry.auth.tokenFile.trim());
      }
      if (typeof entry.wsHeaders?.headersFile === 'string' && entry.wsHeaders.headersFile.trim()) {
        watchSet.add(entry.wsHeaders.headersFile.trim());
      }
      const watchHashes = [...watchSet].sort().map(p => [p, hashOptionalFile(p)]);
      return JSON.stringify({
        sourcePath: entry.sourcePath || null,
        machineId: entry.machineId,
        namespace: entry.namespace || null,
        endpoints: entry.endpoints || null,
        carrier: entry.carrier || null,
        wsHeaders: entry.wsHeaders || null,
        auth: entry.auth || null,
        ssh: entry.ssh || null,
        vaultRelay: entry.vaultRelay || null,
        pipePath,
        drainGraceSec: entry.drainGraceSec ?? 15,
        watchHashes,
      });
    };

    const buildHeartbeatExtra = () => {
      const sessions = [...liveByNs.values()];
      const totalActiveWork = sessions.reduce((sum, s) => sum + s.connector.activeStreamCount, 0);
      if (sessions.length === 1) {
        const s = sessions[0];
        return {
          pipePath: s.pipePath,
          machineId: s.entry.machineId,
          namespace: s.ns,
          activeWork: totalActiveWork,
        };
      }
      const namespaces = {};
      for (const s of sessions) {
        namespaces[s.ns ?? '__default__'] = {
          pipePath: s.pipePath,
          machineId: s.entry.machineId,
          endpoint: s.connector.endpoint,
          activeWork: s.connector.activeStreamCount,
        };
      }
      return {
        multiNamespace: true,
        namespaces,
        activeWork: totalActiveWork,
      };
    };

    let shutdownDrainPromise = null;
    const drainAllForShutdown = (reason = 'retired') => {
      if (shutdownDrainPromise) return shutdownDrainPromise;
      shutdownDrainPromise = (async () => {
        for (const t of retryTimers) clearTimeout(t);
        retryTimers.clear();
        terminateAuthChildren();
        const heartbeatSnapshot = buildHeartbeatExtra();
        const sessions = [...liveByNs.values()];
        const inFlight = [...startingConnectors];
        liveByNs.clear();
        startingConnectors.clear();
        const totalActive = sessions.reduce((sum, s) => sum + s.connector.activeStreamCount, 0);
        writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'draining', {
          ...heartbeatSnapshot,
          activeStreams: totalActive,
          reason,
        });
        await Promise.allSettled([
          ...activeDrainingPromises,
          ...sessions.map(s => s.connector.drain({ graceMs: s.drainGraceMs })),
          ...inFlight.map(c => c.close()),
        ]);
      })();
      return shutdownDrainPromise;
    };

    const shutdown = (reason = 'retired') => {
      if (terminating) return;
      terminating = true;
      Promise.resolve(activeDrain?.(reason)).then(() => drainAllForShutdown(reason)).finally(() => {
        pruneOwnedGenPointersExcept(new Set());
        writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'retired', { reason });
        process.exit(0);
      });
    };
    const genTimer = watchSwitchframeGeneration(selectionFile, generation, () => shutdown('generation-retired'));
    process.on('SIGTERM', () => shutdown('sigterm'));
    process.on('SIGINT', () => shutdown('sigint'));

    const drainSignalFile = runtimeDir ? join(runtimeDir, 'peers', `gateway-connector-gen${generation}.drain`) : null;
    const drainSignalPoll = drainSignalFile
      ? setInterval(() => {
          if (terminating) return;
          if (hasPublishedReady && liveByNs.size > 0) {
            writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'ready', buildHeartbeatExtra());
          }
          if (existsSync(drainSignalFile)) {
            shutdown('supervisor-drain-signal');
          }
        }, 2000)
      : null;
    if (drainSignalPoll) drainSignalPoll.unref();

    const loadCurrentEntries = () => {
      const loaded = loadGatewayConnectorEntries({
        cfgPath,
        connectorsDir: connectorsDirFlag,
        defaultNamespace: typeof flags.namespace === 'string' ? flags.namespace : null,
      });
      // Reject duplicate effective pipePaths before starting any connector so one namespace
      // can never unlink or hijack another namespace's socket on POSIX.
      const seenPipes = new Map();
      for (const entry of loaded.entries) {
        const ns = entry.namespace || null;
        const pipeScope = ns ? `${ns}:${entry.machineId}` : entry.machineId;
        const effectivePipe = entry.pipePath || defaultConnectorPipe(pipeScope, runtimeDir, generation);
        const normPipe = process.platform === 'win32' ? effectivePipe.toLowerCase() : resolve(effectivePipe);
        if (seenPipes.has(normPipe)) {
          throw new Error(
            `Duplicate Gateway connector pipePath "${effectivePipe}" shared by namespaces "${seenPipes.get(normPipe)}" and "${ns || 'default'}"`,
          );
        }
        seenPipes.set(normPipe, ns || 'default');
      }
      return loaded;
    };

    const waitForEntries = async () => {
      try { return loadCurrentEntries(); }
      catch (err) {
        // Drain any previously live namespaces and prune our generation pointers before empty-config standby.
        if (liveByNs.size > 0) {
          const toStop = [...liveByNs.values()];
          liveByNs.clear();
          await Promise.allSettled(toStop.map(s => s.connector.drain({ graceMs: s.drainGraceMs })));
        }
        pruneOwnedGenPointersExcept(new Set());
        writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'ready', { standby: true, reason: 'invalid-config', detail: err.message });
        console.log(JSON.stringify({ event: 'service-awaiting-config', appId: 'gateway-connector', cfgPath, connectorsDir: connectorsDirFlag, detail: err.message }));
      }
      return new Promise((resolvePromise, reject) => {
        let settled = false;
        const watchers = [];
        const cleanup = () => {
          clearInterval(pollTimer);
          for (const w of watchers) { try { w.close(); } catch {} }
        };
        const attempt = () => {
          if (settled || terminating) return;
          try {
            const loaded = loadCurrentEntries();
            settled = true;
            cleanup();
            resolvePromise(loaded);
          } catch {}
        };
        const dirsToWatch = new Set([
          ...(cfgPath ? [dirname(resolve(cfgPath))] : []),
          ...(connectorsDirFlag ? [resolve(connectorsDirFlag), dirname(resolve(connectorsDirFlag))] : []),
          ...(cfgPath ? [join(dirname(resolve(cfgPath)), 'gateway-connectors.d')] : []),
        ]);
        for (const d of dirsToWatch) {
          if (!existsSync(d)) continue;
          try {
            const w = watch(d, { persistent: false }, () => attempt());
            w.on('error', () => {});
            watchers.push(w);
          } catch {}
        }
        const pollTimer = setInterval(attempt, 15_000);
        process.once('SIGTERM', () => { if (!settled) { settled = true; cleanup(); reject(new Error('SIGTERM while awaiting config')); } });
        process.once('SIGINT', () => { if (!settled) { settled = true; cleanup(); reject(new Error('SIGINT while awaiting config')); } });
      });
    };

    // Per-namespace reconciliation loop: unchanged namespaces stay connected without dropping active
    // SSH/Vault streams while added, modified, or removed namespaces reconcile cleanly in place!
    while (!terminating) {
      const loaded = await waitForEntries();
      if (terminating) break;
      for (const loadErr of (loaded.errors || [])) {
        console.error(JSON.stringify({ event: 'gateway-connector-config-warning', sourcePath: loadErr.sourcePath, error: loadErr.error }));
      }

      let stopConfigWatch = () => {};
      const dirWatchers = [];
      let dirMembershipPoll = null;
      let cycleEnded = false;
      let resolveReloadFn = null;
      const reloadPromise = new Promise(r => { resolveReloadFn = r; });

      const stopCycleWatchers = () => {
        if (cycleEnded) return;
        cycleEnded = true;
        if (dirMembershipPoll) clearInterval(dirMembershipPoll);
        stopConfigWatch();
        for (const w of dirWatchers) { try { w.close(); } catch {} }
        for (const t of retryTimers) clearTimeout(t);
        retryTimers.clear();
        resolveReloadFn?.();
      };

      activeDrain = reason => {
        stopCycleWatchers();
        return drainAllForShutdown(reason);
      };

      // Capture config & drop-in baselines and arm watchers BEFORE async reconciliation so
      // edits/drop-ins arriving during startup trigger an immediate follow-up cycle.
      stopConfigWatch = watchConfigFiles(loaded.watchPaths, changedPath => {
        console.log(JSON.stringify({ event: 'gateway-connector-config-changed', path: changedPath }));
        stopCycleWatchers();
      });

      const snapshotDropInDirs = () => loaded.watchDirs.map(d => {
        if (!existsSync(d)) return `${d}:missing`;
        try {
          const files = readdirSync(d).filter(f => f.toLowerCase().endsWith('.json')).sort();
          return `${d}:${files.join(',')}`;
        } catch {
          return `${d}:unreadable`;
        }
      }).join('|');
      const initialDirSnapshot = snapshotDropInDirs();

      const checkDirMembership = () => {
        if (cycleEnded || terminating) return;
        const cur = snapshotDropInDirs();
        if (cur !== initialDirSnapshot) {
          console.log(JSON.stringify({ event: 'gateway-connector-dir-changed', snapshot: cur }));
          stopCycleWatchers();
        }
      };

      const watchedDirTargets = new Set();
      for (const dir of loaded.watchDirs) {
        watchedDirTargets.add(existsSync(dir) ? dir : dirname(dir));
      }
      for (const targetDir of watchedDirTargets) {
        if (!existsSync(targetDir)) continue;
        try {
          const w = watch(targetDir, { persistent: false }, () => checkDirMembership());
          w.on('error', () => {});
          dirWatchers.push(w);
        } catch {}
      }

      // Compute desired map and diff against currently live namespaces (preserving unchanged streams!).
      const desiredByKey = new Map();
      for (const entry of loaded.entries) {
        const ns = entry.namespace || null;
        const nsKey = ns || '__default__';
        const pipeScope = ns ? `${ns}:${entry.machineId}` : entry.machineId;
        const pipePath = entry.pipePath || defaultConnectorPipe(pipeScope, runtimeDir, generation);
        const configSig = entryConfigSignature(entry, pipePath);
        desiredByKey.set(nsKey, { entry, ns, nsKey, pipePath, configSig });
      }

      const toDrain = [];
      for (const [nsKey, existing] of [...liveByNs.entries()]) {
        const want = desiredByKey.get(nsKey);
        if (!want || want.configSig !== existing.configSig) {
          liveByNs.delete(nsKey);
          toDrain.push(existing);
        }
      }
      if (toDrain.length > 0) {
        const dp = Promise.allSettled(toDrain.map(s => s.connector.drain({ graceMs: s.drainGraceMs })));
        activeDrainingPromises.add(dp);
        dp.finally(() => activeDrainingPromises.delete(dp));
        await dp;
      }

      const toStart = [];
      for (const [nsKey, want] of desiredByKey.entries()) {
        if (!liveByNs.has(nsKey)) toStart.push(want);
      }

      // Emit `starting` (NOT `ready`) before any pointer exists so Switchframe never retires
      // a predecessor generation before discovery pointers are actually published!
      if (liveByNs.size === 0 && toStart.length > 0) {
        writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'starting', {
          expectedNamespaces: loaded.entries.map(e => e.namespace || 'default'),
          activeWork: 0,
        });
      }

      const startNamespaceEntry = async (want, attempt = 0) => {
        if (terminating || cycleEnded) return;
        const { entry, ns, nsKey, pipePath, configSig } = want;
        const drainGraceMs = Number.isSafeInteger(entry.drainGraceSec) ? entry.drainGraceSec * 1000 : 15_000;
        let openCarrier = null;
        if (entry.carrier) {
          const cmd = entry.carrier.command;
          const cmdArgs = Array.isArray(entry.carrier.args) ? entry.carrier.args.map(String) : [];
          openCarrier = async () => {
            const c = openStdioCommandCarrier(cmd, cmdArgs, { env: buildAuthCmdCleanEnv([dirname(cmd)]) });
            await c.ready;
            return c;
          };
        }
        const switchframeRoot = resolveSwitchframeRootFromFlags(flags);
        const connector = createGatewayConnector({
          machineId: entry.machineId,
          endpoints: entry.endpoints,
          openCarrier,
          getHeaders: entry.wsHeaders
            ? () => resolveWsHeadersSpecAsync(resolveConnectorEntryWsHeadersSpec(entry), activeAuthChildren)
            : null,
          getAuth: () => resolveAuthSpecAsync(resolveConnectorEntryAuthSpec(entry), activeAuthChildren),
          pipePath,
          allowOfflineStart: true,
          onReconcileNudge: msg => {
            void nudgeLocalSwitchframeSupervisor({
              suiteId: msg?.suiteId || null,
              reason: msg?.source || 'gateway-nudge',
              switchframeRoot,
            }).then(res => {
              console.error(JSON.stringify(formatReconcileNudgeOutcome(msg, res)));
            }).catch(err => {
              console.error(JSON.stringify(formatReconcileNudgeOutcome(msg, { ok: false, reason: err?.message || String(err) })));
            });
          },
        });
        startingConnectors.add(connector);
        const sessionObj = { configSig, entry, ns, pipePath, drainGraceMs, connector, genPtrFile: null };
        try {
          await connector.start();
          if (terminating || cycleEnded) {
            startingConnectors.delete(connector);
            await connector.close().catch(() => {});
            return;
          }
          if (entry.ssh) {
            await registerDualTierSshProviders(connector, {
              machineId: entry.machineId,
              generation,
              userTarget: entry.ssh.userPort ? { port: entry.ssh.userPort } : null,
              adminTarget: entry.ssh.adminPort ? { port: entry.ssh.adminPort } : null,
              trustedAdminKeys: entry.ssh.trustedAdminKeys || {},
              allowWildcardTarget: Boolean(entry.ssh.allowWildcardTarget),
            });
          }
          if (entry.vaultRelay && entry.vaultRelay.enabled !== false) {
            await registerLocalVaultForwarder(connector, entry.vaultRelay, { generation });
          }
          if (terminating || cycleEnded) {
            startingConnectors.delete(connector);
            await connector.close().catch(() => {});
            return;
          }
          if (runtimeDir && isStillSelectedGeneration()) {
            const genPtrDir = join(runtimeDir, 'active-connectors', `g${generation}`);
            mkdirSync(genPtrDir, { recursive: true, mode: 0o700 });
            const genPtrFile = join(genPtrDir, ns ? `${ns}.json` : '_default.json');
            const legacyPtrFile = ns
              ? join(runtimeDir, `active-connector-${ns}.json`)
              : join(runtimeDir, 'active-connector.json');
            const socketName = process.platform !== 'win32' && dirname(resolve(pipePath)) === resolve(runtimeDir)
              ? basename(pipePath)
              : null;
            const ptrPayload = {
              machineId: entry.machineId,
              namespace: ns,
              generation,
              pid: process.pid,
              pipePath,
              ...(socketName ? { socketName } : {}),
              updatedAt: new Date().toISOString(),
            };
            atomicWriteJson(genPtrFile, ptrPayload);
            atomicWriteJson(legacyPtrFile, ptrPayload);
            sessionObj.genPtrFile = genPtrFile;
            ownedGenPointerFiles.add(genPtrFile);
          }
          startingConnectors.delete(connector);
          liveByNs.set(nsKey, sessionObj);
          if (!hasPublishedReady && liveByNs.size === desiredByKey.size) {
            hasPublishedReady = true;
          }
          if (hasPublishedReady) {
            writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'ready', buildHeartbeatExtra());
          }
          console.log(JSON.stringify({ event: 'gateway-connector-ready', machineId: entry.machineId, namespace: ns, generation, pipePath, endpoint: connector.endpoint }));
        } catch (err) {
          startingConnectors.delete(connector);
          await connector.close().catch(() => {});
          console.error(JSON.stringify({ event: 'gateway-connector-namespace-error', machineId: entry.machineId, namespace: ns, attempt, error: err?.message || String(err) }));
          if (!terminating && !cycleEnded) {
            const delayMs = Math.min(30_000, 1000 * (2 ** Math.min(attempt, 5)));
            const t = setTimeout(() => {
              retryTimers.delete(t);
              startNamespaceEntry(want, attempt + 1).catch(() => {});
            }, delayMs);
            t.unref();
            retryTimers.add(t);
          }
        }
      };

      await Promise.allSettled(toStart.map(want => startNamespaceEntry(want, 0)));

      if (terminating) {
        await drainAllForShutdown('retired');
        break;
      }
      if (cycleEnded) {
        continue;
      }

      // Prune only THIS generation's own generation-scoped pointers for removed namespaces.
      const keepGenPtrs = new Set([...liveByNs.values()].map(s => s.genPtrFile).filter(Boolean));
      pruneOwnedGenPointersExcept(keepGenPtrs);

      // Gate `ready` heartbeat until EVERY desired namespace finishes initial startup + pointer publication!
      if (liveByNs.size > 0 && liveByNs.size === desiredByKey.size) {
        hasPublishedReady = true;
        writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'ready', buildHeartbeatExtra());
      }

      // Keep dirMembershipPoll referenced when no live session survived startup so Node stays
      // alive awaiting a config fix or retry instead of exiting silently!
      dirMembershipPoll = setInterval(checkDirMembership, 15_000);
      if (liveByNs.size > 0) dirMembershipPoll.unref();

      await reloadPromise;
    }
    if (drainSignalPoll) clearInterval(drainSignalPoll);
    if (genTimer) clearInterval(genTimer);
    return;
  }

  if (command === 'status' && flags.all) {
    const rtDir = runtimeDir;
    const results = {};
    if (rtDir && existsSync(rtDir)) {
      const bestByNs = new Map();
      for (const e of readGenerationPointerEntries(rtDir, isPidAlive)) {
        const key = e.namespace ?? '__default__';
        const prev = bestByNs.get(key);
        if (!prev || (e.alive && !prev.alive) || (e.alive === prev.alive && e.gen >= prev.gen)) {
          bestByNs.set(key, { pipePath: e.pipePath, gen: e.gen, alive: e.alive });
        }
      }
      for (const file of readdirSync(rtDir).sort()) {
        const m = /^active-connector(?:-([a-z0-9._-]+))?\.json$/iu.exec(file);
        if (!m) continue;
        try {
          const info = readJsonFile(join(rtDir, file));
          const key = info.namespace ?? m[1] ?? '__default__';
          const nsKey = info.namespace ?? m[1] ?? null;
          if (isLegacyPointerSupersededByGenDir(rtDir, info, nsKey)) continue;
          const pipePath = extractPipeFromPointer(info, rtDir);
          const gen = Number(info?.generation ?? 0);
          if (!pipePath) continue;
          const alive = isPidAlive(info?.pid);
          const prev = bestByNs.get(key);
          if (!prev || (alive && !prev.alive) || (alive === prev.alive && gen >= prev.gen)) {
            bestByNs.set(key, { pipePath, gen, alive });
          }
        } catch {}
      }
      for (const [key, entry] of [...bestByNs.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        try { results[key] = await sendLocalGatewayIpc(entry.pipePath, { cmd: 'status' }); }
        catch (err) { results[key] = { ok: false, pipePath: entry.pipePath, error: err.message }; }
      }
    }
    console.log(JSON.stringify({ schemaVersion: 1, namespaces: results }, null, 2));
    return;
  }

  if (command === 'status' || command === 'discover') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const req = command === 'status'
      ? { cmd: 'status' }
      : { cmd: 'discover', filter: { ...(flags.service ? { service: flags.service } : {}), ...(flags.role ? { role: flags.role } : {}), ...(flags.machine ? { machineId: flags.machine } : {}) } };
    console.log(JSON.stringify(await sendLocalGatewayIpc(pipePath, req)));
    return;
  }

  if (command === 'state') {
    const { runGatewayStateCli } = await import('./state-cli.mjs');
    await runGatewayStateCli(positional.slice(1), flags, {
      resolvePipe: () => resolveClientPipe(flags, runtimeDir),
    });
    return;
  }

  if (command === 'proxy-ssh') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const targetMachine = flags.machine || positional[1];
    const role = flags.role || 'user';
    const ns = flags.namespace ? assertValidNamespace(flags.namespace) : 'default';
    const fallbackHost = typeof flags['fallback-host'] === 'string' && flags['fallback-host'].trim()
      ? flags['fallback-host'].trim()
      : null;
    const fallbackPort = flags['fallback-port'] !== undefined ? Number(flags['fallback-port']) : 22;
    if (fallbackHost && (!Number.isSafeInteger(fallbackPort) || fallbackPort < 1 || fallbackPort > 65535)) {
      throw new Error(`Invalid --fallback-port value: ${flags['fallback-port']}`);
    }
    if (!targetMachine) throw new Error('Usage: gateway proxy-ssh --machine <id> [--namespace <ns>] [--role user|admin] [--grant-file <path>] [--grant-cache <dir>] [--pipe <pipe>] [--fallback-host <host> [--fallback-port <port>]]');
    let grant = flags['grant-file'] ? readJsonFile(flags['grant-file']) : null;
    if (role === 'admin' && !grant) {
      const cacheDir = flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir);
      const keyDir = flags['key-dir'] || defaultAdminKeyDir();
      // Pass null when --key-id is omitted so namespace-specific keyIds match the cached session grant!
      const requestedKeyId = typeof flags['key-id'] === 'string' ? flags['key-id'] : null;
      const hit = readCachedAdminGrant({
        cacheDir,
        namespace: ns,
        keyId: requestedKeyId,
        principal: flags.principal || null,
        targetMachine,
        keyDir,
      });
      if (hit) {
        grant = hit.grant;
      } else if (flags['interactive-uac'] && flags.principal) {
        const res = requestAdminGrant({
          keyDir,
          keyId: requestedKeyId || 'default',
          cacheDir,
          namespace: ns,
          principal: flags.principal,
          targetMachine,
          scope: flags.scope || 'session',
          ttlSec: flags.ttl ? Number(flags.ttl) : 600,
          allowUac: !flags['no-uac'],
        });
        grant = res.grant;
      } else {
        throw new Error(`No cached admin SSH grant for "${targetMachine}" (namespace "${ns}"). Run "gateway admin-grant --target ${targetMachine} --namespace ${ns} --principal <id> --scope session" first.`);
      }
    }
    const { socket, initialData } = await openSshTransportWithFallback({
      pipePath,
      machineId: targetMachine,
      role,
      grant,
      fallbackHost,
      fallbackPort,
    });
    if (initialData?.length) process.stdout.write(initialData);
    socket.pipe(process.stdout);
    process.stdin.pipe(socket);
    await new Promise(resolvePromise => socket.once('close', resolvePromise));
    return;
  }

  if (command === 'ssh-config') {
    const sshDir = flags['ssh-dir'] ? resolve(flags['ssh-dir']) : join(homedir(), '.ssh');
    if (flags.audit && !flags.harnesses && !flags.registry) {
      const ext = scanExternalSshAliases(sshDir);
      console.log(JSON.stringify({
        event: 'ssh-config-audit',
        sshDir,
        externalAliasCount: ext.size,
        externalAliases: [...ext.values()],
      }));
      return;
    }
    let manifests = [];
    if (typeof flags.harnesses === 'string') {
      manifests = flags.harnesses.split(',').map(s => s.trim()).filter(Boolean).map(p => readJsonFile(resolve(p)));
    } else if (typeof flags.registry === 'string') {
      const reg = readJsonFile(resolve(flags.registry));
      manifests = Array.isArray(reg.harnesses) ? reg.harnesses : [reg];
    } else {
      throw new Error('Usage: gateway ssh-config --harnesses <a.json,b.json> [--gateway-bin <stub>] [--ssh-dir <dir>] [--policy fail|namespace-only|priority] [--policy-file <json>] [--apply] [--ensure-include] [--prune]');
    }
    const policyFromFile = typeof flags['policy-file'] === 'string' ? readJsonFile(resolve(flags['policy-file'])) : {};
    const policy = {
      ...policyFromFile,
      ...(typeof flags.policy === 'string' ? { conflictPolicy: flags.policy } : {}),
      ...(typeof flags.priority === 'string' ? { namespacePriority: flags.priority.split(',').map(s => s.trim()).filter(Boolean) } : {}),
    };
    const defaultStub = process.platform === 'win32'
      ? join(process.env.LOCALAPPDATA || homedir(), 'aperture-harness', 'bin', 'gateway.cmd')
      : join(homedir(), '.local', 'share', 'aperture-harness', 'bin', 'gateway');
    const gatewayStubPath = flags['gateway-bin'] || defaultStub;
    const grantCacheDir = flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir);
    const result = emitSshConfigFragments({
      manifests,
      sshDir,
      gatewayStubPath,
      grantCacheDir,
      policy,
      apply: Boolean(flags.apply),
      ensureInclude: Boolean(flags['ensure-include']),
      pruneRemovedNamespaces: Boolean(flags.prune),
    });
    console.log(JSON.stringify(result));
    if (!result.ok) process.exitCode = 2;
    return;
  }

  if (command === 'admin-init') {
    const res = initAdminKey({
      keyDir: flags['key-dir'] || defaultAdminKeyDir(),
      keyId: flags['key-id'] || 'default',
      force: Boolean(flags.force),
      allowUac: !flags['no-uac'],
      lockAcl: parseOptionalBool(flags['lock-acl'], 'lock-acl'),
    });
    console.log(JSON.stringify(res));
    return;
  }

  if (command === 'admin-grant') {
    const targetMachine = flags.target || flags.machine || positional[1];
    if (!targetMachine || !flags.principal) {
      throw new Error('Usage: gateway admin-grant --target <machine|*> --principal <id> [--namespace <ns>] [--scope single|session] [--ttl 300] [--key-id default] [--key-dir <dir>] [--grant-cache <dir>] [--fresh] [--no-uac] [--out <file>]');
    }
    const res = requestAdminGrant({
      keyDir: flags['key-dir'] || defaultAdminKeyDir(),
      keyId: flags['key-id'] || 'default',
      cacheDir: flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir),
      namespace: flags.namespace ? assertValidNamespace(flags.namespace) : 'default',
      principal: flags.principal,
      targetMachine,
      scope: flags.scope || 'session',
      ttlSec: flags.ttl ? Number(flags.ttl) : 600,
      fresh: Boolean(flags.fresh),
      allowUac: !flags['no-uac'],
    });
    if (flags.out) {
      atomicWriteJson(resolve(flags.out), res.grant, 0o600);
    }
    console.log(JSON.stringify(res));
    return;
  }

  if (command === 'admin-revoke') {
    const res = revokeCachedAdminGrants({
      cacheDir: flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir),
      namespace: flags.namespace ? assertValidNamespace(flags.namespace) : null,
      targetMachine: flags.target || flags.machine || null,
    });
    console.log(JSON.stringify(res));
    return;
  }

  // Internal bounded one-shot UAC worker commands invoked ONLY by admin-broker.mjs on Windows.
  // Reads all inputs from a private JSON request file (no CLI argument-splitting surface).
  if (command === '_elevated-init-admin-key') {
    if (!flags['uac-request'] || !flags['uac-result']) throw new Error('Missing elevated init arguments');
    const req = readJsonFile(resolve(flags['uac-request']));
    assertValidName(req.keyId || 'default', 'keyId');
    const res = initAdminKeyDirect({
      keyDir: req.keyDir,
      keyId: req.keyId || 'default',
      force: Boolean(req.force),
      lockAcl: true,
    });
    atomicWriteJson(resolve(flags['uac-result']), res, 0o600);
    return;
  }

  if (command === '_elevated-sign-grant') {
    if (!flags['uac-request'] || !flags['uac-result']) throw new Error('Missing elevated sign arguments');
    const req = readJsonFile(resolve(flags['uac-request']));
    const keyId = assertValidName(req.keyId || 'default', 'keyId');
    const principal = assertValidPrincipal(req.principal);
    const targetMachine = assertValidAdminTarget(req.targetMachine);
    const paths = adminKeyPaths(req.keyDir, keyId);
    const privateKeyPem = readFileSync(paths.privatePath, 'utf8');
    const grant = signAdminGrant({
      privateKeyPem,
      keyId,
      principal,
      targetMachine,
      scope: req.scope || 'single',
      ttlSec: Number(req.ttlSec ?? 300),
    });
    atomicWriteJson(resolve(flags['uac-result']), { ok: true, grant }, 0o600);
    return;
  }

  if (command === 'keygen-admin') {
    const outDir = flags['out-dir'];
    const pair = generateAdminKeyPair();
    if (outDir) {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'admin-private.pem'), pair.privateKeyPem, { mode: 0o600 });
      writeFileSync(join(outDir, 'admin-public.pem'), pair.publicKeyPem, { mode: 0o644 });
      console.log(JSON.stringify({ event: 'keygen-complete', outDir }));
    } else {
      console.log(JSON.stringify(pair));
    }
    return;
  }

  if (command === 'sign-admin-grant') {
    const keyFile = flags['key-file'];
    if (!keyFile || !flags.principal || !flags.target) {
      throw new Error('Usage: gateway sign-admin-grant --key-file <pem> --principal <id> --target <machine> [--scope single|session] [--ttl 300] [--out <file>]');
    }
    const grant = signAdminGrant({
      privateKeyPem: readFileSync(keyFile, 'utf8'),
      keyId: flags['key-id'] || 'default',
      principal: flags.principal,
      targetMachine: flags.target,
      scope: flags.scope || 'single',
      ttlSec: flags.ttl ? Number(flags.ttl) : 300,
    });
    if (flags.out) {
      mkdirSync(dirname(flags.out), { recursive: true });
      writeFileSync(flags.out, `${JSON.stringify(grant, null, 2)}\n`, { mode: 0o600 });
      console.log(JSON.stringify({ event: 'admin-grant-signed', out: flags.out, expiresAt: grant.payload.expiresAt }));
    } else {
      console.log(JSON.stringify(grant));
    }
    return;
  }

  if (command === 'api') {
    const op = positional[1];
    if (!op) {
      const { CONTROL_OPERATIONS } = await import('./control-api.mjs');
      console.log(JSON.stringify({ operations: CONTROL_OPERATIONS.map(o => ({ op: o.op, mcpName: o.mcpName, mutating: o.mutating, description: o.description })) }, null, 2));
      return;
    }
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const params = typeof flags.params === 'string' ? JSON.parse(flags.params) : {};
    const rpcTimeoutMs = flags['timeout-ms'] !== undefined ? Number(flags['timeout-ms']) : undefined;
    const { createGatewayControlClient } = await import('./control-api.mjs');
    const client = createGatewayControlClient({ pipePath });
    try {
      const result = await client.call(op, params, Number.isFinite(rpcTimeoutMs) && rpcTimeoutMs > 0 ? { timeoutMs: rpcTimeoutMs } : undefined);
      console.log(JSON.stringify({ ok: true, op, result }, null, 2));
    } finally {
      client.close();
    }
    return;
  }

  if (command === 'observatory') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const { createGatewayControlClient } = await import('./control-api.mjs');
    const client = createGatewayControlClient({ pipePath });
    try {
      const snap = await client.observatory(flags.machine ? { machineId: flags.machine } : {});
      if (flags.format === 'table') {
        const lines = [
          `Aperture Observatory (${snap.observedAt}) — rev ${snap.summary?.revision ?? 0}`,
          `  Machines: ${snap.machines.length} (${snap.summary?.counts?.onlineMachines ?? 0} online) | Live Roles: ${snap.roles.length}`,
          `  AHP Hosts: ${snap.hosts.length} | Venues: ${snap.venues.length} (Sources: ${snap.venueSources.length})`,
          `  Repos: ${snap.repos.length} | Worktrees: ${snap.worktrees.length} | Sessions: ${snap.sessions.length}`,
        ];
        const guidance = record => record.guidanceStatus === 'stale'
          ? ` · stale guidance (${record.guidanceSeverity || 'routine'} reload)` : '';
        for (const h of snap.hosts) {
          lines.push(`  [host] ${h.hostId} @ ${h.machineId} (${h.harnessMode}, live=${h.liveProvider})${guidance(h)}`);
        }
        for (const v of snap.venues) {
          lines.push(`  [venue] ${v.venueId} @ ${v.machineId} prefix=${v.prefix} state=${v.state} tools=${(v.tools || []).length}`);
        }
        for (const s of snap.sessions) {
          const att = (s.attachments || []).map(a => `${a.venueId}:${a.prefix}`).join(', ') || 'none';
          lines.push(`  [session] ${s.sessionId} @ ${s.metadata?.hostId || s.machineId} status=${s.status} venues=${att}${guidance(s)}`);
        }
        console.log(lines.join('\n'));
      } else {
        console.log(JSON.stringify(snap, null, 2));
      }
    } finally {
      client.close();
    }
    return;
  }

  if (command === 'chat') {
    const sessionId = positional[1];
    const message = positional[2];
    if (!sessionId || typeof message !== 'string') {
      throw new Error('Usage: gateway chat <sessionId> <message> [--wait] [--timeout <ms>]');
    }
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const { createGatewayControlClient } = await import('./control-api.mjs');
    const client = createGatewayControlClient({ pipePath });
    try {
      const params = { sessionId, text: message, wait: parseOptionalBool(flags.wait, 'wait') === true };
      if (flags.timeout !== undefined) params.timeoutMs = Number(flags.timeout);
      const result = await client.call('sessions.send', params);
      console.log(JSON.stringify({ ok: true, op: 'sessions.send', result }, null, 2));
    } finally {
      client.close();
    }
    return;
  }

  if (command === 'transcript') {
    const sessionId = positional[1];
    if (!sessionId) throw new Error('Usage: gateway transcript <sessionId> [--limit <n>]');
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const { createGatewayControlClient } = await import('./control-api.mjs');
    const client = createGatewayControlClient({ pipePath });
    try {
      const params = { sessionId };
      if (flags.limit !== undefined) params.limit = Number(flags.limit);
      const result = await client.call('sessions.transcript', params);
      console.log(JSON.stringify({ ok: true, op: 'sessions.transcript', result }, null, 2));
    } finally {
      client.close();
    }
    return;
  }

  if (command === 'rollout') {
    const sub = positional[1];
    if (sub !== 'pause' && sub !== 'resume') {
      throw new Error('Usage: gateway rollout <pause|resume> [--host <hostId>] [--machine <machineId>] [--wait-ms <ms>] [--reason <text>]');
    }
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const { createGatewayControlClient } = await import('./control-api.mjs');
    const client = createGatewayControlClient({ pipePath });
    try {
      const params = {
        ...(flags.host ? { hostId: String(flags.host) } : {}),
        ...(flags.machine ? { machineId: String(flags.machine) } : {}),
        ...(flags['wait-ms'] !== undefined ? { waitIdleMs: Number(flags['wait-ms']) } : {}),
        ...(flags.reason ? { reason: String(flags.reason) } : {}),
      };
      const op = sub === 'pause' ? 'rollout.pause' : 'rollout.resume';
      const result = await client.call(op, params);
      console.log(JSON.stringify({ ok: true, op, result }, null, 2));
    } finally {
      client.close();
    }
    return;
  }

  if (command === 'mcp') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const { runControlMcpStdio } = await import('./control-mcp.mjs');
    await runControlMcpStdio({ pipePath });
    return;
  }

  if (command === 'ui') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const { startLocalUiProxy } = await import('./web-ui.mjs');
    const port = flags.port !== undefined ? Number(flags.port) : 0;
    const namespace = typeof flags.namespace === 'string' ? flags.namespace : '';
    const proxy = await startLocalUiProxy({ pipePath, port, namespace });
    console.log(JSON.stringify({
      event: 'gateway-ui-ready',
      baseUrl: proxy.baseUrl,
      launchUrl: proxy.launchUrl,
      port: proxy.port,
    }));
    await new Promise(resolveExit => {
      const stop = () => { proxy.close().finally(resolveExit); };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    return;
  }

  if (command === 'attach') {
    const sessionId = positional[1] || flags.session;
    const pipePath = resolveClientPipe(flags, runtimeDir);
    let service = flags.service || null;
    let role = flags.role || null;
    let targetMachine = flags.machine || null;

    // Resolve the session's owning Host from gateway-control and reject conflicting overrides!
    if (sessionId) {
      const { createGatewayControlClient } = await import('./control-api.mjs');
      const ctrl = createGatewayControlClient({ pipePath });
      try {
        const sessions = await ctrl.call('sessions.list', {});
        const matched = sessions.find(s => s.sessionId === sessionId);
        if (!matched) {
          throw new Error(`Session "${sessionId}" not found in gateway-control`);
        }
        const resolvedMachine = matched.machineId;
        const resolvedService = matched.metadata?.hostService || 'ahp-host';
        const resolvedRole = matched.metadata?.hostRole || 'provider';
        if (targetMachine && targetMachine !== resolvedMachine) {
          throw new Error(`Conflicting --machine "${targetMachine}" for session "${sessionId}" (owned by "${resolvedMachine}")`);
        }
        if (service && service !== resolvedService) {
          throw new Error(`Conflicting --service "${service}" for session "${sessionId}" (owned by "${resolvedService}")`);
        }
        if (role && role !== resolvedRole) {
          throw new Error(`Conflicting --role "${role}" for session "${sessionId}" (owned by "${resolvedRole}")`);
        }
        targetMachine = resolvedMachine;
        service = resolvedService;
        role = resolvedRole;
      } finally {
        ctrl.close();
      }
    } else {
      service = service || 'ahp-host';
      role = role || 'provider';
    }

    const { createServer: createHttpServer } = await import('node:http');
    const { timingSafeEqual } = await import('node:crypto');
    const launchSecret = randomBytes(24).toString('hex');
    const listenPort = flags.port !== undefined ? Number(flags.port) : 0;
    let boundPort = listenPort;
    const activePairs = new Set();

    const relaySrv = createHttpServer((_req, res) => {
      res.writeHead(426, { 'Content-Type': 'text/plain' });
      res.end('WebSocket Upgrade Required');
    });
    relaySrv.on('upgrade', async (req, socket, head) => {
      let closed = false;
      let gwSock = null;
      const pair = {
        close() {
          if (closed) return;
          closed = true;
          activePairs.delete(pair);
          if (gwSock && !gwSock.destroyed) { try { gwSock.destroy(); } catch {} }
          if (!socket.destroyed) { try { socket.destroy(); } catch {} }
        },
      };
      activePairs.add(pair);
      socket.on('error', () => pair.close());
      socket.on('close', () => pair.close());

      const expectedPath = `/${launchSecret}`;
      const providedPath = (req.url || '/').split('?')[0];
      const hostOk = req.headers.host === `127.0.0.1:${boundPort}` || req.headers.host === `localhost:${boundPort}`;
      const originOk = req.headers.origin === undefined
        || req.headers.origin === `http://127.0.0.1:${boundPort}`
        || req.headers.origin === `http://localhost:${boundPort}`;
      const a = Buffer.from(providedPath, 'utf8');
      const b = Buffer.from(expectedPath, 'utf8');
      const secretOk = a.length === b.length && timingSafeEqual(a, b);
      if (!hostOk || !originOk || !secretOk) {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        pair.close();
        return;
      }
      try {
        const opened = await openPipeStream(pipePath, { service, role, machineId: targetMachine });
        if (closed || socket.destroyed) { opened.socket.destroy(); return; }
        gwSock = opened.socket;
        gwSock.on('error', () => pair.close());
        gwSock.on('close', () => pair.close());
        const upgradeReq = `GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: ${req.headers['sec-websocket-version'] || '13'}\r\nSec-WebSocket-Key: ${req.headers['sec-websocket-key'] || ''}\r\n\r\n`;
        gwSock.write(Buffer.from(upgradeReq, 'utf8'));
        if (head?.length) gwSock.write(head);
        if (opened.initialData?.length) socket.write(opened.initialData);
        socket.pipe(gwSock);
        gwSock.pipe(socket);
      } catch {
        if (!socket.destroyed) { try { socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {} }
        pair.close();
      }
    });

    const closeAllRelays = () => new Promise(resolveClose => {
      for (const p of [...activePairs]) p.close();
      relaySrv.close(() => resolveClose());
    });

    await new Promise((res, rej) => {
      relaySrv.once('error', rej);
      relaySrv.listen(listenPort, '127.0.0.1', () => { relaySrv.removeListener('error', rej); res(); });
    });
    boundPort = relaySrv.address().port;
    const ahpUrl = `ws://127.0.0.1:${boundPort}/${launchSecret}`;
    const copilotArgs = ['--ahp', ahpUrl, ...(sessionId ? ['--resume', sessionId] : [])];
    console.log(JSON.stringify({
      event: 'gateway-attach-ready',
      ahpUrl,
      service,
      role,
      machineId: targetMachine,
      sessionId: sessionId || null,
      copilotCommand: `copilot ${copilotArgs.join(' ')}`,
    }));
    if (flags['launch-copilot']) {
      // Spawn asynchronously so the event loop stays free to serve relaySrv WebSocket upgrades,
      // and always close the relay in `finally` even if spawning fails (e.g. copilot not installed)!
      try {
        const copilotExe = resolveCopilotExecutable({
          explicitBin: typeof flags['copilot-bin'] === 'string' ? flags['copilot-bin'] : null,
        });
        const extraDirs = copilotExe !== 'copilot' ? [dirname(copilotExe)] : [];
        const copilotEnv = buildAuthCmdCleanEnv(extraDirs);
        for (const k of [
          'TERM', 'COLORTERM', 'NO_COLOR', 'LANG', 'LC_ALL',
          'WT_SESSION', 'WT_PROFILE_ID', 'COPILOT_HOME',
          'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME',
        ]) {
          if (typeof process.env[k] === 'string' && process.env[k]) copilotEnv[k] = process.env[k];
        }
        const isWinBatch = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(copilotExe);
        if (isWinBatch) {
          for (const arg of copilotArgs) {
            if (/[&|<>^%!"\r\n]/u.test(String(arg))) {
              throw new Error(`Refusing unsafe Windows batch argument for copilot launcher: ${arg}`);
            }
          }
        }
        const spawnExe = isWinBatch ? (process.env.COMSPEC || 'cmd.exe') : copilotExe;
        const spawnArgs = isWinBatch ? ['/d', '/s', '/c', copilotExe, ...copilotArgs] : copilotArgs;
        const exitCode = await new Promise((resolveExit, rejectExit) => {
          const child = spawn(spawnExe, spawnArgs, { stdio: 'inherit', env: copilotEnv });
          const onSig = () => { try { child.kill('SIGTERM'); } catch {} };
          process.once('SIGINT', onSig);
          process.once('SIGTERM', onSig);
          child.once('error', err => {
            process.removeListener('SIGINT', onSig);
            process.removeListener('SIGTERM', onSig);
            rejectExit(err);
          });
          child.once('exit', code => {
            process.removeListener('SIGINT', onSig);
            process.removeListener('SIGTERM', onSig);
            resolveExit(code ?? 0);
          });
        });
        process.exitCode = exitCode;
      } finally {
        await closeAllRelays();
      }
      return;
    }
    await new Promise(resolveExit => {
      const stop = () => { closeAllRelays().finally(resolveExit); };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    return;
  }

  throw new Error('Commands: serve | connect | status | discover | state | api | observatory | mcp | ui | attach | proxy-ssh | ssh-config | admin-init | admin-grant | admin-revoke | keygen-admin | sign-admin-grant');
}

// Resolves the Copilot CLI binary even when invoked under a sanitized Switchframe `suite-cmd` PATH.
export function resolveCopilotExecutable({
  explicitBin = null,
  env = process.env,
  platform = process.platform,
  homeDir = homedir(),
  fileExists = existsSync,
} = {}) {
  if (typeof explicitBin === 'string' && explicitBin.trim()) {
    return resolve(explicitBin.trim());
  }
  const pathSep = platform === 'win32' ? ';' : ':';
  const candidates = platform === 'win32'
    ? ['copilot.exe', 'copilot.cmd', 'copilot.bat', 'copilot']
    : ['copilot'];

  const searchDirs = [];
  for (const dir of String(env.PATH || env.Path || '').split(pathSep)) {
    const clean = dir.trim().replace(/^"|"$/gu, '');
    if (clean) searchDirs.push(clean);
  }
  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA || join(homeDir, 'AppData', 'Local');
    const appData = env.APPDATA || join(homeDir, 'AppData', 'Roaming');
    const progFiles = env.ProgramFiles || env.PROGRAMFILES || join(env.SystemDrive || 'C:', 'Program Files');
    searchDirs.push(
      join(localAppData, 'Microsoft', 'WinGet', 'Links'),
      join(progFiles, 'Microsoft VS Code', 'bin', 'copilot-shim'),
      join(localAppData, 'Programs', 'Microsoft VS Code', 'bin', 'copilot-shim'),
      join(progFiles, 'Microsoft VS Code Insiders', 'bin', 'copilot-shim'),
      join(localAppData, 'Programs', 'Microsoft VS Code Insiders', 'bin', 'copilot-shim'),
      join(appData, 'npm'),
      join(homeDir, '.local', 'bin'),
    );
  } else {
    searchDirs.push(
      join(homeDir, '.local', 'bin'),
      '/usr/local/bin',
      '/opt/homebrew/bin',
      '/usr/bin',
    );
  }

  const seen = new Set();
  for (const dir of searchDirs) {
    const norm = platform === 'win32' ? dir.toLowerCase() : dir;
    if (seen.has(norm)) continue;
    seen.add(norm);
    const hit = candidates.map(c => join(dir, c)).find(p => fileExists(p));
    if (hit) return hit;
  }
  return 'copilot';
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(process.argv[1]);
    return process.platform === 'win32'
      ? selfPath.toLowerCase() === entryPath.toLowerCase()
      : selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isInvokedDirectly()) {
  main(process.argv.slice(2)).catch(err => {
    console.error(err.message);
    process.exitCode = 1;
  });
}

