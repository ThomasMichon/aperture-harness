import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertContainerName,
  assertImageRef,
  buildCleanEnv,
  findOciExecutable,
  validateMount,
} from '../containers/manager.mjs';
import { mergeVersionedState, readVersionedState, SUPPORTED_STATE_SCHEMA_VERSION, writeVersionedStateAtomic } from '../state-contract.mjs';
import { defaultSwitchframeConfigPath, discoverSwitchframeSuiteOverlays, loadExternalContainerEngineConfig } from './fleet.mjs';

const BUILTIN_OCI_ENGINES = new Set(['podman', 'docker', 'nerdctl']);
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_RESTART_RE = /^(?:no|always|unless-stopped|on-failure(?::[0-9]{1,3})?)$/u;
const SAFE_LOG_DRIVER_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/u;
const SAFE_SECURITY_OPT_RE = /^[A-Za-z0-9._:=/-]{1,128}$/u;
const SAFE_USERNS_RE = /^[A-Za-z0-9._:=,-]{1,64}$/u;
const SAFE_USER_RE = /^[0-9]{1,10}(?::[0-9]{1,10})?$/u;
const SAFE_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/u;

export function defaultManagedContainersConfigPath(homeDir = homedir()) {
  return join(homeDir, '.aperture', 'managed-containers.json');
}

export function defaultRolloutStatusPath({
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  platform = process.platform,
} = {}) {
  const suiteRoot = platform === 'win32'
    ? join(localAppData || join(homeDir, 'AppData', 'Local'), 'aperture-harness')
    : join(homeDir, '.local', 'share', 'aperture-harness');
  return join(suiteRoot, 'state', 'container-rollout-status.json');
}

function expandTilde(raw, homeDir = homedir()) {
  if (typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (trimmed === '~') return homeDir;
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return join(homeDir, trimmed.slice(2));
  }
  return trimmed;
}

export function resolveActiveSuiteSlot({
  slotDir = null,
  suiteRoot = null,
  switchframeConfigPath = null,
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  platform = process.platform,
} = {}) {
  const sfCandidates = switchframeConfigPath
    ? [switchframeConfigPath]
    : [
        defaultSwitchframeConfigPath(),
        platform === 'win32'
          ? join(localAppData || join(homeDir, 'AppData', 'Local'), '.aperture', 'switchframe', 'config.json')
          : join(homeDir, '.local', 'share', '.aperture', 'switchframe', 'config.json'),
      ];
  const effectiveSfCfg = sfCandidates.find(p => p && existsSync(p)) || null;

  let registeredRoot = null;
  if (!suiteRoot && effectiveSfCfg && existsSync(effectiveSfCfg)) {
    try {
      const sfCfg = JSON.parse(readFileSync(effectiveSfCfg, 'utf8'));
      const entry = Array.isArray(sfCfg?.suites)
        ? sfCfg.suites.find(s => (s?.suiteId || s?.id) === 'aperture-harness')
        : sfCfg?.suites?.['aperture-harness'];
      if (entry && typeof (entry.installRoot || entry.rootDir) === 'string') {
        registeredRoot = resolve(entry.installRoot || entry.rootDir);
      }
    } catch { /* Fall back to default install root. */ }
  }
  const effectiveRoot = suiteRoot
    ? resolve(suiteRoot)
    : (registeredRoot || (platform === 'win32'
        ? join(localAppData || join(homeDir, 'AppData', 'Local'), 'aperture-harness')
        : join(homeDir, '.local', 'share', 'aperture-harness')));

  const explicitSlot = slotDir ? resolve(slotDir) : null;
  const curPath = join(effectiveRoot, 'current.json');
  if (existsSync(curPath)) {
    try {
      const cur = JSON.parse(readFileSync(curPath, 'utf8'));
      const activeSlot = cur.slotDir
        ? resolve(cur.slotDir)
        : (cur.slotId ? resolve(join(effectiveRoot, cur.slotLayout || 'v', cur.slotId)) : null);
      // Only reuse current.json metadata when no conflicting --slot-dir override was supplied.
      if (activeSlot && existsSync(activeSlot) && (!explicitSlot || explicitSlot === activeSlot)) {
        return {
          suiteRoot: effectiveRoot,
          slotDir: activeSlot,
          slotId: typeof cur.slotId === 'string' ? cur.slotId : null,
          slotRevision: typeof cur.revision === 'string' && cur.revision.trim() ? cur.revision.trim() : (cur.commit || cur.slotId || 'unknown'),
          slotCommit: typeof cur.commit === 'string' && cur.commit.trim() ? cur.commit.trim() : null,
          generation: Number.isInteger(cur.generation) ? cur.generation : null,
        };
      }
    } catch { /* Fall through to directory-derived metadata. */ }
  }
  const fallbackSlot = explicitSlot
    || resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
  const h = createHash('sha256').update(fallbackSlot);
  const suiteJsonPath = join(fallbackSlot, 'suite.json');
  if (existsSync(suiteJsonPath)) {
    try { h.update(readFileSync(suiteJsonPath)); } catch {}
  }
  const revHash = h.digest('hex').slice(0, 16);
  return {
    suiteRoot: effectiveRoot,
    slotDir: fallbackSlot,
    slotId: revHash,
    slotRevision: revHash,
    slotCommit: null,
    generation: null,
  };
}

export function normalizeManagedContainersConfig(raw, { homeDir = homedir(), label = 'managed-containers.json' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected JSON object`);
  }
  const ver = raw.schemaVersion === undefined ? 1 : raw.schemaVersion;
  if (!Number.isInteger(ver) || ver < 1 || ver > SUPPORTED_STATE_SCHEMA_VERSION) {
    throw new Error(`Unsupported schemaVersion ${String(ver)} in ${label} (supports <= ${SUPPORTED_STATE_SCHEMA_VERSION})`);
  }
  const defaultNamespace = typeof raw.namespace === 'string' && raw.namespace.trim() ? raw.namespace.trim() : null;
  const list = Array.isArray(raw.containers) ? raw.containers : [];
  const containers = [];
  const seenIds = new Set();

  for (const item of list) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`Invalid container entry in ${label}`);
    }
    const id = typeof item.id === 'string' && SAFE_ID_RE.test(item.id.trim()) ? item.id.trim() : null;
    if (!id) throw new Error(`Invalid container id in ${label}: "${String(item.id)}"`);
    if (seenIds.has(id)) throw new Error(`Duplicate container id "${id}" in ${label}`);
    seenIds.add(id);

    const engine = typeof item.engine === 'string' && SAFE_ID_RE.test(item.engine.trim())
      ? item.engine.trim().toLowerCase()
      : 'podman';
    const isBuiltin = BUILTIN_OCI_ENGINES.has(engine);
    const enabled = item.enabled !== false;
    const role = typeof item.role === 'string' && item.role.trim() ? item.role.trim() : 'service';
    const namespace = typeof item.namespace === 'string' && item.namespace.trim()
      ? item.namespace.trim()
      : defaultNamespace;

    if (isBuiltin) {
      const name = assertContainerName(item.name || id);
      const baseImage = assertImageRef(item.baseImage || item.image || '');
      const slotMode = item.slotMode === 'none' ? 'none' : 'baked-image';
      const restart = typeof item.restart === 'string' && SAFE_RESTART_RE.test(item.restart)
        ? item.restart
        : 'unless-stopped';
      const logDriver = typeof item.logDriver === 'string' && item.logDriver.trim()
        ? (SAFE_LOG_DRIVER_RE.test(item.logDriver.trim()) ? item.logDriver.trim() : (() => { throw new Error(`Invalid logDriver "${item.logDriver}" for "${id}"`); })())
        : null;
      const userns = typeof item.userns === 'string' && item.userns.trim()
        ? (SAFE_USERNS_RE.test(item.userns.trim()) ? item.userns.trim() : (() => { throw new Error(`Invalid userns "${item.userns}" for "${id}"`); })())
        : null;
      const cgroupns = typeof item.cgroupns === 'string' && item.cgroupns.trim()
        ? (['host', 'private'].includes(item.cgroupns.trim()) ? item.cgroupns.trim() : (() => { throw new Error(`Invalid cgroupns "${item.cgroupns}" for "${id}" (expected "host" or "private")`); })())
        : null;
      const user = typeof item.user === 'string' && item.user.trim()
        ? (SAFE_USER_RE.test(item.user.trim()) ? item.user.trim() : (() => { throw new Error(`Invalid user "${item.user}" for "${id}"`); })())
        : null;
      const securityOpt = Array.isArray(item.securityOpt)
        ? item.securityOpt.map(s => {
            const v = String(s).trim();
            if (!SAFE_SECURITY_OPT_RE.test(v)) throw new Error(`Invalid securityOpt "${v}" for "${id}"`);
            return v;
          })
        : [];
      const mounts = Array.isArray(item.mounts)
        ? item.mounts.map(m => validateMount({
            source: expandTilde(m?.source, homeDir),
            target: m?.target,
            readOnly: m?.readOnly === true,
          }))
        : [];
      const args = Array.isArray(item.args) ? item.args.map(String) : [];
      const env = {};
      if (item.env && typeof item.env === 'object' && !Array.isArray(item.env)) {
        for (const [k, v] of Object.entries(item.env)) {
          if (!SAFE_ENV_KEY_RE.test(k)) throw new Error(`Invalid env var key "${k}" for "${id}"`);
          env[k] = String(v);
        }
      }
      const waitIdleMs = Number.isInteger(item.waitIdleMs) ? Math.max(100, Math.min(120_000, item.waitIdleMs)) : 15_000;
      const hostId = typeof item.hostId === 'string' && item.hostId.trim() ? item.hostId.trim() : null;
      const machineId = typeof item.machineId === 'string' && item.machineId.trim() ? item.machineId.trim() : null;
      const pauseGateway = item.pauseGateway !== false && (role === 'ahp-host' || role === 'ahp-allocator');
      if (pauseGateway && role === 'ahp-allocator' && !machineId) {
        throw new Error(`Container "${id}" (role "ahp-allocator") has pauseGateway enabled and requires machineId`);
      }
      if (pauseGateway && !hostId && !machineId) {
        throw new Error(`Container "${id}" (role "${role}") has pauseGateway enabled but neither hostId nor machineId is configured`);
      }
      containers.push({
        id,
        enabled,
        engine,
        kind: 'oci',
        name,
        role,
        namespace,
        hostId,
        machineId,
        baseImage,
        slotMode,
        restart,
        logDriver,
        userns,
        cgroupns,
        user,
        securityOpt,
        mounts,
        args,
        env,
        waitIdleMs,
        deferIfBusy: item.deferIfBusy !== false,
        pauseGateway,
        requireGatewayPause: item.requireGatewayPause === true,
        connection: typeof item.connection === 'string' && SAFE_ID_RE.test(item.connection.trim()) ? item.connection.trim() : null,
        verifyDelayMs: Number.isInteger(item.verifyDelayMs) ? Math.max(0, Math.min(30_000, item.verifyDelayMs)) : 3000,
        retainImages: Number.isInteger(item.retainImages) ? Math.max(1, Math.min(5, item.retainImages)) : 2,
      });
    } else {
      containers.push({
        id,
        enabled,
        engine,
        kind: 'custom',
        name: typeof item.name === 'string' && item.name.trim() ? item.name.trim() : id,
        role,
        namespace,
        target: typeof item.target === 'string' && item.target.trim() ? item.target.trim() : id,
        config: item.config && typeof item.config === 'object' && !Array.isArray(item.config) ? item.config : {},
        waitIdleMs: Number.isInteger(item.waitIdleMs) ? Math.max(100, Math.min(120_000, item.waitIdleMs)) : 15_000,
        deferIfBusy: item.deferIfBusy !== false,
      });
    }
  }

  return {
    schemaVersion: ver,
    namespace: defaultNamespace,
    containers,
  };
}

export function loadManagedContainersConfig(configPath = null, { homeDir = homedir() } = {}) {
  const path = configPath ? resolve(configPath) : defaultManagedContainersConfigPath(homeDir);
  if (!existsSync(path)) return null;
  const raw = readVersionedState(path, { label: path });
  return { path, config: normalizeManagedContainersConfig(raw, { homeDir, label: path }) };
}

export function computeRolloutConfigHash({ spec, slotRevision, baseImageId }) {
  const h = createHash('sha256');
  h.update(JSON.stringify({
    id: spec.id,
    name: spec.name,
    role: spec.role,
    slotMode: spec.slotMode,
    slotRevision: spec.slotMode === 'baked-image' ? slotRevision : null,
    baseImage: spec.baseImage,
    baseImageId,
    restart: spec.restart,
    logDriver: spec.logDriver,
    userns: spec.userns,
    cgroupns: spec.cgroupns || null,
    user: spec.user,
    securityOpt: spec.securityOpt,
    mounts: spec.mounts,
    args: spec.args,
    env: Object.keys(spec.env || {}).sort().map(k => [k, spec.env[k]]),
  }));
  return h.digest('hex').slice(0, 24);
}

function defaultSpawnOci(engine, args, { timeoutMs = 120_000, connection = null } = {}) {
  const resolved = findOciExecutable({ engine });
  if (!resolved?.path) {
    throw new Error(`OCI runtime executable "${engine}" was not found on this host`);
  }
  const effectiveConn = engine === 'podman' && process.platform !== 'linux'
    ? (connection || 'aperture-vm')
    : (engine === 'podman' && connection ? connection : null);
  const fullArgs = effectiveConn ? ['--connection', effectiveConn, ...args] : args;
  const extraPath = [dirname(resolved.path)];
  if (process.platform !== 'win32') {
    extraPath.push('/usr/local/bin', '/usr/bin', '/bin', join(homedir(), '.local', 'bin'));
  }
  const r = spawnSync(resolved.path, fullArgs, {
    env: buildCleanEnv(extraPath),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  return { status: r.status ?? 1, stdout: (r.stdout || '').trim(), stderr: (r.stderr || '').trim() };
}

function defaultInvokeGatewayControl({
  op,
  params,
  namespace = null,
  slotDir = null,
  suiteRoot = null,
  runtimeDir = null,
  timeoutMs = 45_000,
}) {
  const cliPath = slotDir
    ? join(slotDir, 'modules', 'gateway', 'cli.mjs')
    : resolve(dirname(fileURLToPath(import.meta.url)), '..', 'gateway', 'cli.mjs');
  const candidateRuntime = runtimeDir
    || process.env.APERTURE_RUNTIME_DIR
    || process.env.SWITCHFRAME_RUNTIME_DIR
    || (suiteRoot && existsSync(join(suiteRoot, 'runtime')) ? join(suiteRoot, 'runtime') : null);
  const rpcTimeoutMs = Math.max(5000, Math.floor(timeoutMs - 2000));
  const args = [
    cliPath, 'api',
    ...(candidateRuntime ? ['--runtime-dir', candidateRuntime] : []),
    ...(namespace ? ['--namespace', namespace] : []),
    '--timeout-ms', String(rpcTimeoutMs),
    op,
    '--params', JSON.stringify(params || {}),
  ];
  const r = spawnSync(process.execPath, args, {
    env: buildCleanEnv([dirname(process.execPath)]),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 4 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  const out = (r.stdout || '').trim();
  if (r.status !== 0) {
    throw new Error(`gateway api ${op} failed (exit ${r.status}): ${(r.stderr || out).slice(0, 400)}`);
  }
  const parsed = JSON.parse(out);
  return parsed?.result !== undefined ? parsed.result : parsed;
}

export function invokeCustomContainerEngine(engineSpec, payload, { spawnSyncFn = spawnSync, timeoutMs = 300_000 } = {}) {
  if (!engineSpec || typeof engineSpec.command !== 'string' || !engineSpec.command.trim()) {
    throw new Error('Custom container engine requires a valid command');
  }
  const command = engineSpec.command;
  const prefixArgs = Array.isArray(engineSpec.prefixArgs) ? engineSpec.prefixArgs.map(String) : [];
  const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(command);
  const execCmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : command;
  const execArgs = isWinCmd ? ['/d', '/c', command, ...prefixArgs] : prefixArgs;
  const extraPath = [dirname(command)];
  if (process.platform !== 'win32') extraPath.push('/usr/local/bin', '/usr/bin', '/bin', join(homedir(), '.local', 'bin'));
  const r = spawnSyncFn(execCmd, execArgs, {
    input: JSON.stringify(payload),
    env: buildCleanEnv(extraPath),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  const out = (r.stdout || '').trim();
  if (r.status !== 0) {
    throw new Error(`Custom container engine "${command}" failed (exit ${r.status}): ${(r.stderr || out).slice(0, 500)}`);
  }
  try {
    return JSON.parse(out);
  } catch (err) {
    throw new Error(`Custom container engine "${command}" returned non-JSON output: ${err.message}`);
  }
}

function inspectOciContainer(engine, name, execOci) {
  const res = execOci(engine, ['inspect', '--type', 'container', '--format', 'json', name], { timeoutMs: 20_000 });
  if (res.status !== 0) {
    const low = `${res.stderr}\n${res.stdout}`.toLowerCase();
    // Only treat object-specific container-absence errors as missing; daemon/socket errors must throw!
    if (
      low.includes('no such container')
      || low.includes('no such object')
      || low.includes('no container with name')
      || low.includes('no container found')
      || /container\b[^\n]*\b(?:not found|does not exist)/u.test(low)
    ) {
      return null;
    }
    throw new Error(`Failed inspecting container "${name}": ${res.stderr || res.stdout}`);
  }
  const parsed = JSON.parse(res.stdout || '[]');
  const first = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!first || typeof first !== 'object') return null;
  const labels = first.Config?.Labels || {};
  const running = Boolean(first.State?.Running);
  return {
    id: first.Id || null,
    running,
    status: first.State?.Status || 'unknown',
    exitCode: Number.isInteger(first.State?.ExitCode) ? first.State.ExitCode : null,
    imageId: first.Image || null,
    labels,
  };
}

function buildBakedSlotImage({ engine, spec, slotInfo, baseImageId, configHash, execOci, timeoutMs = 180_000 }) {
  const effectiveNs = spec.namespace || 'default';
  const tag = `localhost/aperture-rollout-${effectiveNs.toLowerCase()}-${spec.id.toLowerCase()}:${configHash.slice(0, 12)}`;
  const tmpDir = mkdtempSync(join(tmpdir(), 'aperture-rollout-cf-'));
  try {
    const cfPath = join(tmpDir, 'Containerfile');
    writeFileSync(cfPath, `FROM ${baseImageId}\nCOPY . /app\n`, { encoding: 'utf8', mode: 0o600 });
    const buildRes = execOci(engine, [
      'build',
      '-f', cfPath,
      '-t', tag,
      '--label', 'aperture.managed=true',
      '--label', `aperture.namespace=${effectiveNs}`,
      '--label', `aperture.rolloutId=${spec.id}`,
      '--label', `aperture.role=${spec.role}`,
      '--label', `aperture.slotRevision=${slotInfo.slotRevision}`,
      '--label', `aperture.configHash=${configHash}`,
      slotInfo.slotDir,
    ], { timeoutMs: Math.max(15_000, timeoutMs) });
    if (buildRes.status !== 0) {
      throw new Error(`Failed building baked slot image "${tag}": ${buildRes.stderr || buildRes.stdout}`);
    }
    const idRes = execOci(engine, ['image', 'inspect', '--format', '{{.Id}}', tag], { timeoutMs: 20_000 });
    if (idRes.status !== 0 || !idRes.stdout) {
      throw new Error(`Failed inspecting built image "${tag}": ${idRes.stderr || idRes.stdout}`);
    }
    return { imageTag: tag, imageId: idRes.stdout.split(/\r?\n/u)[0].trim() };
  } finally {
    try { rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  }
}

function pruneSupersededRolloutImages({
  engine,
  namespace,
  rolloutId,
  keepImageIds = [],
  retainImages = 2,
  execOci,
  deadlineMs = null,
  nowMs = () => Date.now(),
}) {
  const effectiveNs = namespace || 'default';
  const remainingMs = () => (Number.isFinite(deadlineMs) ? (deadlineMs - nowMs()) : Infinity);
  if (remainingMs() < 8000) return [];
  const ls = execOci(engine, [
    'images',
    '--filter', 'label=aperture.managed=true',
    '--filter', `label=aperture.namespace=${effectiveNs}`,
    '--filter', `label=aperture.rolloutId=${rolloutId}`,
    '--format', '{{.ID}}',
  ], { timeoutMs: Math.min(20_000, Math.max(5000, remainingMs() - 3000)) });
  if (ls.status !== 0 || !ls.stdout) return [];
  const ids = [...new Set(ls.stdout.split(/\r?\n/u).map(s => s.trim()).filter(Boolean))];
  const normKeeps = keepImageIds.filter(Boolean).map(k => String(k).replace(/^sha256:/u, ''));
  const isProtected = id => {
    const clean = id.replace(/^sha256:/u, '');
    return normKeeps.some(nk => nk.startsWith(clean) || clean.startsWith(nk));
  };
  const protectedIds = ids.filter(isProtected);
  const otherIds = ids.filter(id => !isProtected(id));
  const ordered = [...protectedIds, ...otherIds];
  const keepCount = Math.max(protectedIds.length, Math.max(1, retainImages));
  const toRemove = ordered.slice(keepCount);
  const removed = [];
  for (const id of toRemove) {
    if (remainingMs() < 8000) break;
    const rm = execOci(engine, ['rmi', id], { timeoutMs: Math.min(20_000, Math.max(5000, remainingMs() - 3000)) });
    if (rm.status === 0) removed.push(id);
  }
  return removed;
}

function sleepSync(ms) {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function rolloutGatewayScope(spec) {
  if (spec.hostId && spec.role !== 'ahp-allocator') {
    return { hostId: spec.hostId };
  }
  return {
    ...(spec.hostId ? { hostId: spec.hostId } : {}),
    ...(spec.machineId ? { machineId: spec.machineId } : {}),
  };
}

function attemptGatewayResume({
  spec,
  slotInfo,
  gatewayControlFn,
  timeoutMs = 30_000,
  maxAttempts = 1,
  retryDelayMs = 3000,
  sleepFn = sleepSync,
  nowMs = () => Date.now(),
}) {
  const resumeParams = rolloutGatewayScope(spec);
  if (!resumeParams.hostId && !resumeParams.machineId) {
    return { ok: true, resumeErrors: [] };
  }
  const attempts = Math.max(1, Math.trunc(maxAttempts));
  const deadline = nowMs() + Math.max(5000, timeoutMs);
  let lastOutcome = { ok: false, error: 'rollout.resume did not run', resumeErrors: [] };
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const remaining = deadline - nowMs();
    if (attempt > 1 && remaining <= 5000) break;
    try {
      const res = gatewayControlFn({
        op: 'rollout.resume',
        params: resumeParams,
        namespace: spec.namespace,
        slotDir: slotInfo.slotDir,
        suiteRoot: slotInfo.suiteRoot || null,
        timeoutMs: Math.max(5000, Math.min(30_000, remaining)),
      });
      const resumeErrors = Array.isArray(res?.resumeErrors) ? res.resumeErrors : [];
      if (res?.ok !== false && resumeErrors.length === 0) {
        return { ok: true, resumeErrors: [] };
      }
      lastOutcome = res?.ok === false
        ? { ok: false, error: res.message || res.error || 'rollout.resume returned ok=false', resumeErrors }
        : { ok: false, error: `rollout.resume reported ${resumeErrors.length} incomplete session resume(s)`, resumeErrors };
    } catch (err) {
      lastOutcome = { ok: false, error: err?.message || String(err), resumeErrors: [] };
    }
    if (attempt < attempts && (deadline - nowMs()) > retryDelayMs + 5000) {
      sleepFn(retryDelayMs);
    }
  }
  return lastOutcome;
}

function assertManagedContainerOwnership(existing, spec) {
  if (!existing) return;
  const labels = existing.labels || {};
  if (labels['aperture.managed'] !== 'true') {
    throw new Error(
      `Refusing to modify unmanaged container "${spec.name}" (missing label aperture.managed=true)`,
    );
  }
  const effectiveNs = spec.namespace || 'default';
  if (labels['aperture.namespace'] && labels['aperture.namespace'] !== effectiveNs) {
    throw new Error(
      `Refusing to modify container "${spec.name}" owned by namespace "${labels['aperture.namespace']}" (expected "${effectiveNs}")`,
    );
  }
  if (labels['aperture.rolloutId'] && labels['aperture.rolloutId'] !== spec.id) {
    throw new Error(
      `Refusing to modify container "${spec.name}" owned by rolloutId "${labels['aperture.rolloutId']}" (expected "${spec.id}")`,
    );
  }
}

function resolveEngineUserArgs(spec, execOci) {
  const args = [];
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const gid = typeof process.getgid === 'function' ? process.getgid() : null;
  if (spec.user) {
    if (spec.engine === 'podman' && spec.userns) args.push(`--userns=${spec.userns}`);
    args.push('--user', spec.user);
    return args;
  }
  if (spec.engine === 'podman') {
    args.push(`--userns=${spec.userns || 'keep-id'}`);
    if (uid !== null && gid !== null) args.push('--user', `${uid}:${gid}`);
    return args;
  }
  // Rootless Docker/nerdctl maps the invoking host UID to container UID 0; rootful daemons use host UID:GID.
  if (uid !== null && gid !== null) {
    let isRootless = false;
    try {
      const info = execOci(spec.engine, ['info', '--format', '{{json .SecurityOptions}}'], { timeoutMs: 10_000 });
      isRootless = info.status === 0 && (info.stdout || '').toLowerCase().includes('rootless');
    } catch { isRootless = false; }
    args.push('--user', isRootless ? '0:0' : `${uid}:${gid}`);
  }
  return args;
}

function recoverStrandedBackupContainer(spec, effectiveNs, execOci, existingCanonical = null) {
  try {
    const ps = execOci(spec.engine, [
      'ps', '-a',
      '--filter', 'label=aperture.managed=true',
      '--filter', `label=aperture.namespace=${effectiveNs}`,
      '--filter', `label=aperture.rolloutId=${spec.id}`,
      '--format', '{{.Names}}',
    ], { timeoutMs: 15_000 });
    if (ps.status !== 0 || !ps.stdout) return existingCanonical;
    const prefix = `${spec.name}.prev-`;
    const candidates = ps.stdout
      .split(/\r?\n/u)
      .map(s => s.trim())
      .filter(n => n.startsWith(prefix))
      .sort()
      .reverse();
    if (candidates.length === 0) return existingCanonical;
    const backup = candidates[0];
    // If an interrupted prior cutover left a stopped managed partial replacement at spec.name,
    // remove that partial replacement first so the verified backup becomes the rollback baseline!
    if (existingCanonical) {
      if (existingCanonical.running) return existingCanonical;
      assertManagedContainerOwnership(existingCanonical, spec);
      const rmPartial = execOci(spec.engine, ['rm', '-f', spec.name], { timeoutMs: 20_000 });
      if (rmPartial.status !== 0) return existingCanonical;
    }
    const ren = execOci(spec.engine, ['rename', backup, spec.name], { timeoutMs: 20_000 });
    if (ren.status !== 0) return existingCanonical;
    execOci(spec.engine, ['start', spec.name], { timeoutMs: 30_000 });
    return inspectOciContainer(spec.engine, spec.name, execOci) || existingCanonical;
  } catch {
    return existingCanonical;
  }
}

export function rolloutOciContainer({
  spec,
  slotInfo,
  dryRun = false,
  force = false,
  deferIfBusy = null,
  pendingResume = false,
  deadlineMs = null,
  onPersistPendingResume = null,
  execOci = defaultSpawnOci,
  gatewayControlFn = defaultInvokeGatewayControl,
  sleepFn = sleepSync,
  nowMs = () => Date.now(),
} = {}) {
  const effectiveNs = spec.namespace || 'default';
  const remainingMs = () => (Number.isFinite(deadlineMs) ? (deadlineMs - nowMs()) : Infinity);
  const rawExecOci = execOci;
  const runOci = (eng, args, opts = {}) => rawExecOci(eng, args, { ...opts, ...(spec.connection ? { connection: spec.connection } : {}) });
  // Ensure every OCI helper below uses the connection-bound runner on non-Linux Podman hosts.
  execOci = runOci;
  if (spec.pauseGateway && !spec.hostId && !spec.machineId) {
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'failed',
      pendingResume: Boolean(pendingResume),
      error: `Container "${spec.id}" has pauseGateway enabled but neither hostId nor machineId is configured`,
    };
  }

  let existing = inspectOciContainer(spec.engine, spec.name, runOci);
  if (existing) {
    try {
      assertManagedContainerOwnership(existing, spec);
    } catch (err) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'failed',
        pendingResume: Boolean(pendingResume),
        error: err.message,
      };
    }
  }
  if (!dryRun && (!existing || !existing.running)) {
    existing = recoverStrandedBackupContainer(spec, effectiveNs, runOci, existing);
  }

  // Always retry persisted pendingResume recovery BEFORE resolving any replacement base image so
  // a missing replacement image never leaves sessions suspended on a healthy running container!
  let effectivePendingResume = Boolean(pendingResume);
  let resumedFromPending = false;
  if (effectivePendingResume && existing && existing.running && spec.pauseGateway && !dryRun) {
    const resumed = attemptGatewayResume({
      spec,
      slotInfo,
      gatewayControlFn,
      timeoutMs: Number.isFinite(deadlineMs) ? Math.min(30_000, Math.max(5000, remainingMs() - 5000)) : 30_000,
    });
    if (!resumed.ok) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'resume-pending',
        pendingResume: true,
        resumeError: resumed.error,
        resumeErrors: resumed.resumeErrors,
        slotRevision: slotInfo.slotRevision,
      };
    }
    effectivePendingResume = false;
    pendingResume = false;
    resumedFromPending = true;
    if (typeof onPersistPendingResume === 'function') {
      try { onPersistPendingResume(spec.id, false); } catch {}
    }
  }

  const baseInspect = runOci(spec.engine, ['image', 'inspect', '--format', '{{.Id}}', spec.baseImage], { timeoutMs: 20_000 });
  if (baseInspect.status !== 0 || !baseInspect.stdout) {
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'failed',
      pendingResume: effectivePendingResume,
      error: `Base image "${spec.baseImage}" not found locally: ${baseInspect.stderr || baseInspect.stdout}`,
    };
  }
  const baseImageId = assertImageRef(baseInspect.stdout.split(/\r?\n/u)[0].trim());
  const configHash = computeRolloutConfigHash({
    spec,
    slotRevision: slotInfo.slotRevision,
    baseImageId,
  });

  const cleanupSupersededBackups = () => {
    const removedBackups = [];
    if (remainingMs() < 15_000) return removedBackups;
    try {
      const ps = runOci(spec.engine, [
        'ps', '-a',
        '--filter', 'label=aperture.managed=true',
        '--filter', `label=aperture.namespace=${effectiveNs}`,
        '--filter', `label=aperture.rolloutId=${spec.id}`,
        '--format', '{{.Names}}',
      ], { timeoutMs: Math.min(15_000, Math.max(5000, remainingMs() - 5000)) });
      if (ps.status !== 0 || !ps.stdout) return removedBackups;
      const prefix = `${spec.name}.prev-`;
      const backups = ps.stdout.split(/\r?\n/u).map(s => s.trim()).filter(n => n.startsWith(prefix));
      for (const b of backups) {
        if (remainingMs() < 10_000) break;
        const bInfo = inspectOciContainer(spec.engine, b, runOci);
        if (!bInfo || bInfo.running) continue;
        try { assertManagedContainerOwnership(bInfo, spec); } catch { continue; }
        const rm = runOci(spec.engine, ['rm', '-f', b], { timeoutMs: Math.min(15_000, Math.max(5000, remainingMs() - 5000)) });
        if (rm.status === 0) removedBackups.push(b);
      }
    } catch { /* Non-fatal background cleanup retry. */ }
    return removedBackups;
  };

  if (existing && existing.running && existing.labels['aperture.configHash'] === configHash && !force) {
    let cleanedBackups = [];
    let prunedImages = [];
    let pruneWarning = null;
    if (!dryRun && remainingMs() >= 15_000) {
      cleanedBackups = cleanupSupersededBackups();
      if (cleanedBackups.length > 0 && spec.slotMode === 'baked-image' && remainingMs() >= 15_000) {
        try {
          prunedImages = pruneSupersededRolloutImages({
            engine: spec.engine,
            namespace: effectiveNs,
            rolloutId: spec.id,
            keepImageIds: [existing.imageId],
            retainImages: spec.retainImages,
            execOci: runOci,
            deadlineMs,
            nowMs,
          });
        } catch (pruneErr) {
          pruneWarning = pruneErr?.message || String(pruneErr);
        }
      }
    }
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: resumedFromPending ? 'resumed' : 'unchanged',
      pendingResume: effectivePendingResume,
      slotRevision: slotInfo.slotRevision,
      configHash,
      ...(cleanedBackups.length > 0 ? { cleanedBackups } : {}),
      ...(prunedImages.length > 0 ? { prunedImages } : {}),
      ...(pruneWarning ? { pruneWarning } : {}),
    };
  }

  if (dryRun) {
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'would-update',
      pendingResume: Boolean(pendingResume),
      previousConfigHash: existing?.labels?.['aperture.configHash'] || null,
      previousSlotRevision: existing?.labels?.['aperture.slotRevision'] || null,
      slotRevision: slotInfo.slotRevision,
      configHash,
    };
  }

  const pruneNonFatal = keepIds => {
    if (spec.slotMode !== 'baked-image') return { prunedImages: [], pruneWarning: null };
    try {
      return {
        prunedImages: pruneSupersededRolloutImages({
          engine: spec.engine,
          namespace: effectiveNs,
          rolloutId: spec.id,
          keepImageIds: keepIds,
          retainImages: spec.retainImages,
          execOci,
          deadlineMs,
          nowMs,
        }),
        pruneWarning: null,
      };
    } catch (pruneErr) {
      return { prunedImages: [], pruneWarning: pruneErr?.message || String(pruneErr) };
    }
  };

  // Enforce shared deadline with a full 90-second recovery reserve (rename + restart + inspect +
  // Gateway resume) BEFORE building or touching any running container so Switchframe never kills
  // the maintenance job mid-cutover!
  const RECOVERY_RESERVE_MS = 90_000;
  const MIN_CUTOVER_BUDGET_MS = RECOVERY_RESERVE_MS + 30_000;
  if (remainingMs() < MIN_CUTOVER_BUDGET_MS) {
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'deferred',
      pendingResume: Boolean(pendingResume),
      reason: 'insufficient-budget-for-cutover',
      slotRevision: slotInfo.slotRevision,
      configHash,
    };
  }

  // 1. Build-before-teardown: produce immutable slot-baked image BEFORE touching any running container.
  const buildBudgetMs = Number.isFinite(deadlineMs) ? Math.min(180_000, Math.max(15_000, remainingMs() - MIN_CUTOVER_BUDGET_MS)) : 180_000;
  const targetImage = spec.slotMode === 'baked-image'
    ? buildBakedSlotImage({ engine: spec.engine, spec, slotInfo, baseImageId, configHash, execOci, timeoutMs: buildBudgetMs })
    : { imageTag: spec.baseImage, imageId: baseImageId };

  if (remainingMs() < MIN_CUTOVER_BUDGET_MS) {
    const prune = pruneNonFatal([targetImage.imageId, existing?.imageId]);
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'deferred',
      pendingResume: Boolean(pendingResume),
      reason: 'insufficient-budget-for-cutover',
      slotRevision: slotInfo.slotRevision,
      configHash,
      prebuiltImageTag: targetImage.imageTag,
      prunedImages: prune.prunedImages,
      ...(prune.pruneWarning ? { pruneWarning: prune.pruneWarning } : {}),
    };
  }

  // 2. Coordinated between-turn checkpoint-safe pause via Gateway Control Plane for AHP Host / Allocator roles.
  //    With deferIfBusy: true (default), Gateway runs Phase 1 host.quiesce across target and Venue-attached
  //    remote Hosts + allocator.drain so active sessions pause cleanly between turns (and mid-turn sessions
  //    defer without interruption).
  let gatewayPaused = false;
  const effectiveDeferIfBusy = typeof deferIfBusy === 'boolean' ? deferIfBusy : (spec.deferIfBusy !== false);
  const pauseParams = {
    ...rolloutGatewayScope(spec),
    waitIdleMs: spec.waitIdleMs,
    deferIfBusy: effectiveDeferIfBusy,
    reason: `suite-container-rollout:${slotInfo.slotRevision.slice(0, 12)}`,
  };
  if (spec.pauseGateway && existing && existing.running) {
    // Persist pendingResume intent BEFORE pausing/disrupting sessions so an unexpected crash or
    // lost pause reply never strands sessions suspended!
    if (typeof onPersistPendingResume === 'function') {
      try {
        onPersistPendingResume(spec.id, true);
      } catch (persistErr) {
        const prune = pruneNonFatal([targetImage.imageId, existing?.imageId]);
        return {
          id: spec.id,
          name: spec.name,
          engine: spec.engine,
          status: 'deferred',
          pendingResume: Boolean(pendingResume),
          reason: `pending-resume-persistence-failed: ${persistErr?.message || String(persistErr)}`,
          slotRevision: slotInfo.slotRevision,
          configHash,
          prunedImages: prune.prunedImages,
        };
      }
    }
    const desiredPauseTimeout = Math.max(60_000, spec.waitIdleMs * 3 + 15_000);
    const pauseTimeoutMs = Number.isFinite(deadlineMs)
      ? Math.min(desiredPauseTimeout, Math.max(15_000, remainingMs() - 45_000))
      : desiredPauseTimeout;
    try {
      const pauseOp = effectiveDeferIfBusy ? 'rollout.pauseCheckpoint' : 'rollout.pause';
      const pauseRes = gatewayControlFn({
        op: pauseOp,
        params: pauseParams,
        namespace: spec.namespace,
        slotDir: slotInfo.slotDir,
        suiteRoot: slotInfo.suiteRoot || null,
        timeoutMs: pauseTimeoutMs,
      });
      if (pauseRes?.ok === false) {
        throw new Error(pauseRes.message || pauseRes.error || 'rollout.pause returned ok=false');
      }
      if (pauseRes?.deferred === true) {
        const hasReleaseErrors = Array.isArray(pauseRes.releaseErrors) && pauseRes.releaseErrors.length > 0;
        const stillPending = Boolean(pendingResume || hasReleaseErrors);
        if (!stillPending && typeof onPersistPendingResume === 'function') {
          try { onPersistPendingResume(spec.id, false); } catch {}
        }
        const prune = pruneNonFatal([targetImage.imageId, existing?.imageId]);
        return {
          id: spec.id,
          name: spec.name,
          engine: spec.engine,
          status: 'deferred',
          pendingResume: stillPending,
          ...(hasReleaseErrors ? { releaseErrors: pauseRes.releaseErrors } : {}),
          reason: pauseRes.reason || 'active-turns-in-progress',
          busyHostIds: pauseRes.busyHostIds || [],
          slotRevision: slotInfo.slotRevision,
          configHash,
          prebuiltImageTag: targetImage.imageTag,
          prunedImages: prune.prunedImages,
          ...(prune.pruneWarning ? { pruneWarning: prune.pruneWarning } : {}),
        };
      }
      if (Array.isArray(pauseRes?.pauseErrors) && pauseRes.pauseErrors.length > 0) {
        throw new Error(`rollout.pause reported ${pauseRes.pauseErrors.length} session pause error(s)`);
      }
      if (pauseRes?.paused !== true) {
        throw new Error('rollout.pause did not confirm paused=true');
      }
      gatewayPaused = true;
    } catch (err) {
      // Uncertain pause outcome (e.g., timeout after Gateway began pausing): attempt immediate
      // recovery resume before reporting deferral, and retain pendingResume if recovery fails!
      const recovery = attemptGatewayResume({ spec, slotInfo, gatewayControlFn });
      const stillPending = Boolean(pendingResume || !recovery.ok);
      if (!stillPending && typeof onPersistPendingResume === 'function') {
        try { onPersistPendingResume(spec.id, false); } catch {}
      }
      const prune = pruneNonFatal([targetImage.imageId, existing?.imageId]);
      // Never proceed to stop a pauseGateway container when rollout.pause errored or failed to confirm!
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'deferred',
        pendingResume: stillPending,
        ...(recovery.ok ? {} : { resumeError: recovery.error, resumeErrors: recovery.resumeErrors }),
        reason: `gateway-pause-unavailable: ${err.message}`,
        slotRevision: slotInfo.slotRevision,
        configHash,
        prunedImages: prune.prunedImages,
      };
    }
  }

  // Recheck shared deadline AFTER Gateway pause and BEFORE stopping the healthy container so
  // the full 90-second rollback + resume reserve remains inside the maintenance job timeout!
  if (remainingMs() < MIN_CUTOVER_BUDGET_MS) {
    const recovery = gatewayPaused
      ? attemptGatewayResume({ spec, slotInfo, gatewayControlFn, timeoutMs: Math.min(30_000, Math.max(5000, remainingMs() - 5000)) })
      : { ok: true, resumeErrors: [] };
    const stillPending = Boolean(pendingResume || !recovery.ok);
    if (!stillPending && typeof onPersistPendingResume === 'function') {
      try { onPersistPendingResume(spec.id, false); } catch {}
    }
    const prune = pruneNonFatal([targetImage.imageId, existing?.imageId]);
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'deferred',
      pendingResume: stillPending,
      ...(recovery.ok ? {} : { resumeError: recovery.error, resumeErrors: recovery.resumeErrors }),
      reason: 'insufficient-budget-after-pause',
      slotRevision: slotInfo.slotRevision,
      configHash,
      prebuiltImageTag: targetImage.imageTag,
      prunedImages: prune.prunedImages,
    };
  }

  // 3. Atomic rename-aside swap with separated create/start and verified rollback on startup failure.
  const backupName = existing ? `${spec.name}.prev-${Math.floor(nowMs() / 1000)}` : null;
  let renamedExisting = false;
  let createdId = null;

  const userArgs = resolveEngineUserArgs(spec, execOci);

  const createArgs = [
    'create',
    '--name', spec.name,
    '--restart', spec.restart,
    '--label', 'aperture.managed=true',
    '--label', `aperture.namespace=${effectiveNs}`,
    '--label', `aperture.rolloutId=${spec.id}`,
    '--label', `aperture.role=${spec.role}`,
    '--label', `aperture.slotRevision=${slotInfo.slotRevision}`,
    '--label', `aperture.configHash=${configHash}`,
  ];
  if (spec.logDriver) createArgs.push('--log-driver', spec.logDriver);
  if (spec.cgroupns) createArgs.push(`--cgroupns=${spec.cgroupns}`);
  createArgs.push(...userArgs);
  for (const opt of spec.securityOpt || []) createArgs.push('--security-opt', opt);
  for (const m of spec.mounts || []) {
    createArgs.push('-v', `${m.source}:${m.target}:${m.readOnly ? 'ro' : 'rw'}`);
  }
  for (const [k, v] of Object.entries(spec.env || {})) {
    createArgs.push('-e', `${k}=${v}`);
  }
  createArgs.push(targetImage.imageId, ...spec.args);

  let cutoverCompleted = false;
  const boundedOpTimeout = (maxMs, reserveMs = RECOVERY_RESERVE_MS) => (
    Number.isFinite(deadlineMs) ? Math.max(5000, Math.min(maxMs, remainingMs() - reserveMs)) : maxMs
  );
  const boundedRecoveryTimeout = (maxMs, reserveMs = 5000) => (
    Number.isFinite(deadlineMs) ? Math.max(5000, Math.min(maxMs, remainingMs() - reserveMs)) : maxMs
  );
  try {
    if (existing) {
      if (existing.running) {
        const stopRes = execOci(spec.engine, ['stop', '-t', '10', spec.name], { timeoutMs: boundedOpTimeout(25_000) });
        if (stopRes.status !== 0) {
          throw new Error(`Failed stopping existing container "${spec.name}": ${stopRes.stderr || stopRes.stdout}`);
        }
      }
      const renRes = execOci(spec.engine, ['rename', spec.name, backupName], { timeoutMs: boundedOpTimeout(15_000) });
      if (renRes.status !== 0) {
        throw new Error(`Failed renaming existing container "${spec.name}" -> "${backupName}": ${renRes.stderr || renRes.stdout}`);
      }
      renamedExisting = true;
    }

    const createRes = execOci(spec.engine, createArgs, { timeoutMs: boundedOpTimeout(30_000) });
    if (createRes.status !== 0) {
      throw new Error(`Failed creating replacement container "${spec.name}": ${createRes.stderr || createRes.stdout}`);
    }
    createdId = (createRes.stdout || '').split(/\r?\n/u)[0].trim() || spec.name;

    const startRes = execOci(spec.engine, ['start', createdId], { timeoutMs: boundedOpTimeout(30_000) });
    if (startRes.status !== 0) {
      throw new Error(`Failed starting replacement container "${spec.name}": ${startRes.stderr || startRes.stdout}`);
    }

    sleepFn(Math.min(spec.verifyDelayMs, boundedOpTimeout(spec.verifyDelayMs, RECOVERY_RESERVE_MS)));
    const live = inspectOciContainer(spec.engine, spec.name, execOci);
    if (!live || !live.running) {
      const logs = execOci(spec.engine, ['logs', '--tail', '20', spec.name], { timeoutMs: boundedRecoveryTimeout(10_000) });
      throw new Error(`Replacement container "${spec.name}" exited during startup (status=${live?.status || 'missing'}): ${(logs.stderr || logs.stdout).slice(-400)}`);
    }

    cutoverCompleted = true;
  } catch (err) {
    // Only remove a partial replacement when we actually created one OR after the original has
    // already been renamed aside (never delete the untouched original during --force!).
    if (createdId) {
      try { execOci(spec.engine, ['rm', '-f', createdId], { timeoutMs: boundedRecoveryTimeout(15_000, 30_000) }); } catch {}
    } else if (!existing || renamedExisting) {
      let partial = null;
      try { partial = inspectOciContainer(spec.engine, spec.name, execOci); } catch {}
      if (partial && partial.labels?.['aperture.configHash'] === configHash) {
        try { execOci(spec.engine, ['rm', '-f', spec.name], { timeoutMs: boundedRecoveryTimeout(15_000, 30_000) }); } catch {}
      }
    }
    let rolledBack = false;
    if (existing) {
      try {
        let nameRestored = !renamedExisting;
        if (renamedExisting) {
          const renBack = execOci(spec.engine, ['rename', backupName, spec.name], { timeoutMs: boundedRecoveryTimeout(15_000, 25_000) });
          nameRestored = renBack.status === 0;
        }
        if (nameRestored) {
          if (existing.running) {
            const rst = execOci(spec.engine, ['start', spec.name], { timeoutMs: boundedRecoveryTimeout(25_000, 15_000) });
            const restoredLive = rst.status === 0 ? inspectOciContainer(spec.engine, spec.name, execOci) : null;
            rolledBack = Boolean(restoredLive && restoredLive.running);
          } else {
            rolledBack = true;
          }
        }
      } catch {
        rolledBack = false;
      }
    }
    const resumeOutcome = (gatewayPaused || pendingResume)
      ? attemptGatewayResume({ spec, slotInfo, gatewayControlFn, timeoutMs: boundedRecoveryTimeout(25_000, 5000) })
      : { ok: true, resumeErrors: [] };
    if (resumeOutcome.ok && typeof onPersistPendingResume === 'function') {
      try { onPersistPendingResume(spec.id, false); } catch {}
    }
    const prune = pruneNonFatal([existing?.imageId, targetImage.imageId]);
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: rolledBack ? 'rolled-back' : 'failed',
      slotRevision: slotInfo.slotRevision,
      configHash,
      rolledBack,
      pendingResume: !resumeOutcome.ok,
      ...(resumeOutcome.ok ? {} : { resumeError: resumeOutcome.error, resumeErrors: resumeOutcome.resumeErrors }),
      prunedImages: prune.prunedImages,
      ...(prune.pruneWarning ? { pruneWarning: prune.pruneWarning } : {}),
      error: err?.message || String(err),
    };
  }

  // Post-cutover cleanup and resumption run strictly OUTSIDE the rollback catch block so
  // non-fatal backup removal, image pruning, or transient resume errors never tear down a healthy replacement!
  let backupCleanupWarning = null;
  if (backupName) {
    try {
      const rmBak = execOci(spec.engine, ['rm', '-f', backupName], { timeoutMs: 20_000 });
      if (rmBak.status !== 0) backupCleanupWarning = rmBak.stderr || rmBak.stdout || `rm ${backupName} exited ${rmBak.status}`;
    } catch (rmErr) {
      backupCleanupWarning = rmErr?.message || String(rmErr);
    }
  }

  const resumeOutcome = (cutoverCompleted && (gatewayPaused || pendingResume))
    ? attemptGatewayResume({
        spec,
        slotInfo,
        gatewayControlFn,
        timeoutMs: Number.isFinite(deadlineMs) ? Math.min(45_000, Math.max(10_000, remainingMs() - 5000)) : 45_000,
        maxAttempts: spec.verifyDelayMs > 0 ? 5 : 1,
        retryDelayMs: 3000,
        sleepFn,
        nowMs,
      })
    : { ok: true, resumeErrors: [] };
  if (resumeOutcome.ok && typeof onPersistPendingResume === 'function') {
    try { onPersistPendingResume(spec.id, false); } catch {}
  }

  const prune = pruneNonFatal([targetImage.imageId]);
  return {
    id: spec.id,
    name: spec.name,
    engine: spec.engine,
    status: resumeOutcome.ok ? (existing ? 'updated' : 'created') : 'resume-pending',
    slotRevision: slotInfo.slotRevision,
    configHash,
    imageTag: targetImage.imageTag,
    imageId: targetImage.imageId,
    gatewayPaused,
    pendingResume: !resumeOutcome.ok,
    ...(resumeOutcome.ok ? {} : { resumeError: resumeOutcome.error, resumeErrors: resumeOutcome.resumeErrors }),
    prunedImages: prune.prunedImages,
    ...(backupCleanupWarning ? { backupCleanupWarning } : {}),
    ...(prune.pruneWarning ? { pruneWarning: prune.pruneWarning } : {}),
  };
}

function computeCustomEngineConfigHash(spec) {
  const h = createHash('sha256');
  const sortObj = v => {
    if (!v || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map(sortObj);
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = sortObj(v[k]);
    return out;
  };
  h.update(JSON.stringify({
    id: spec.id,
    target: spec.target,
    name: spec.name,
    role: spec.role,
    namespace: spec.namespace || 'default',
    config: sortObj(spec.config || {}),
  }));
  return h.digest('hex').slice(0, 24);
}

export function rolloutCustomEngineContainer({
  spec,
  engineSpec,
  slotInfo,
  dryRun = false,
  force = false,
  deadlineMs = null,
  invokeEngineFn = invokeCustomContainerEngine,
  nowMs = () => Date.now(),
} = {}) {
  const remainingMs = () => (Number.isFinite(deadlineMs) ? (deadlineMs - nowMs()) : Infinity);
  if (!engineSpec) {
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'failed',
      error: `Custom container engine "${spec.engine}" is not registered in Switchframe overlays or ~/.aperture/container-engines.json`,
    };
  }
  const desiredRevision = slotInfo.slotCommit || slotInfo.slotRevision;
  const desiredConfigHash = computeCustomEngineConfigHash(spec);
  const hasExplicitConfig = Object.keys(spec.config || {}).length > 0;
  const basePayload = {
    target: spec.target,
    id: spec.id,
    name: spec.name,
    role: spec.role,
    namespace: spec.namespace,
    config: spec.config,
    desiredRevision,
    desiredConfigHash,
    slotRevision: slotInfo.slotRevision,
    slotCommit: slotInfo.slotCommit,
    slotDir: slotInfo.slotDir,
    dryRun,
  };

  try {
    const inspectTimeout = Number.isFinite(deadlineMs) ? Math.min(30_000, Math.max(5000, remainingMs() - 10_000)) : 30_000;
    const inspected = invokeEngineFn(engineSpec, { ...basePayload, op: 'inspect' }, { timeoutMs: inspectTimeout });
    if (!inspected || typeof inspected !== 'object' || inspected.ok !== true) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'failed',
        error: inspected?.error || inspected?.message || `Custom engine "${spec.engine}" inspect failed`,
      };
    }
    const configMatches = inspected.configMatches === false
      ? false
      : (inspected.configHash !== undefined
          ? inspected.configHash === desiredConfigHash
          : (!hasExplicitConfig || inspected.configMatches === true));
    if (inspected.running !== false && inspected.currentRevision === desiredRevision && configMatches && !force) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'unchanged',
        currentRevision: inspected.currentRevision,
        desiredRevision,
        desiredConfigHash,
      };
    }

    const readyTimeout = Number.isFinite(deadlineMs) ? Math.min(30_000, Math.max(5000, remainingMs() - 10_000)) : 30_000;
    const readiness = invokeEngineFn(engineSpec, { ...basePayload, op: 'check-ready' }, { timeoutMs: readyTimeout });
    if (!readiness || typeof readiness !== 'object' || readiness.ok !== true || typeof readiness.ready !== 'boolean') {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'failed',
        error: readiness?.error || readiness?.message || `Custom engine "${spec.engine}" returned invalid or failed check-ready response`,
        currentRevision: inspected.currentRevision || null,
        desiredRevision,
      };
    }
    if (readiness.ready === false) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'deferred',
        reason: readiness.busyReason || readiness.reason || 'engine-busy',
        currentRevision: inspected.currentRevision || null,
        desiredRevision,
      };
    }

    if (dryRun) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'would-update',
        currentRevision: inspected.currentRevision || null,
        desiredRevision,
        desiredConfigHash,
      };
    }

    if (remainingMs() < 30_000) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'deferred',
        reason: 'insufficient-budget-for-apply',
        currentRevision: inspected.currentRevision || null,
        desiredRevision,
      };
    }

    const applyTimeout = Number.isFinite(deadlineMs) ? Math.min(300_000, Math.max(15_000, remainingMs() - 5000)) : 300_000;
    const applied = invokeEngineFn(engineSpec, { ...basePayload, op: 'apply' }, { timeoutMs: applyTimeout });
    if (!applied || typeof applied !== 'object' || applied.ok !== true) {
      return {
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'failed',
        error: applied?.error || applied?.message || `Custom engine "${spec.engine}" apply failed`,
      };
    }
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: applied.deferred ? 'deferred' : (applied.changed === false ? 'unchanged' : 'updated'),
      ...(applied.reason ? { reason: applied.reason } : {}),
      currentRevision: applied.appliedRevision || desiredRevision,
      desiredRevision,
      desiredConfigHash,
      ...(applied.detail ? { detail: applied.detail } : {}),
    };
  } catch (err) {
    return {
      id: spec.id,
      name: spec.name,
      engine: spec.engine,
      status: 'failed',
      error: err?.message || String(err),
    };
  }
}

export function reconcileManagedContainers({
  configPath = null,
  enginesConfigPath = null,
  switchframeConfigPath = null,
  statusPath = null,
  slotDir = null,
  suiteRoot = null,
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  platform = process.platform,
  dryRun = false,
  force = false,
  deferIfBusy = null,
  budgetMs = null,
  execOci = defaultSpawnOci,
  gatewayControlFn = defaultInvokeGatewayControl,
  invokeEngineFn = invokeCustomContainerEngine,
  sleepFn = sleepSync,
  nowMs = () => Date.now(),
} = {}) {
  const startedAtMs = nowMs();
  const hasBudget = budgetMs !== null && budgetMs !== undefined && Number.isFinite(Number(budgetMs));
  const sharedDeadlineMs = hasBudget ? (startedAtMs + Math.max(0, Number(budgetMs))) : null;
  const loaded = loadManagedContainersConfig(configPath, { homeDir });
  if (!loaded) {
    return {
      schemaVersion: SUPPORTED_STATE_SCHEMA_VERSION,
      event: 'no-managed-containers',
      ok: true,
      configPath: configPath ? resolve(configPath) : defaultManagedContainersConfigPath(homeDir),
      results: [],
    };
  }

  const slotInfo = resolveActiveSuiteSlot({ slotDir, suiteRoot, switchframeConfigPath, homeDir, localAppData, platform });
  const overlays = discoverSwitchframeSuiteOverlays({ switchframeConfigPath });
  const allowedOci = Array.isArray(overlays.containerPolicy?.allowedEngines)
    ? new Set(overlays.containerPolicy.allowedEngines.map(e => String(e).toLowerCase()))
    : null;
  const customEngines = loadExternalContainerEngineConfig(enginesConfigPath, { switchframeConfigPath });

  const outPath = statusPath
    ? resolve(statusPath)
    : defaultRolloutStatusPath({ homeDir, localAppData, platform });

  const isPidAlive = pid => {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try { process.kill(pid, 0); return true; }
    catch (err) { return err?.code === 'EPERM'; }
  };

  // Single-flight reconciliation lock per status file / rollout scope acquired BEFORE reading
  // prior recovery state so overlapping Host + allocator rollouts and status writes never race!
  // Stale-lock reclamation is protected by an exclusive `.reclaim` sub-lock with PID re-verification.
  const acquireReconcileLock = () => {
    if (dryRun) return { acquired: true, release() {} };
    const lockDir = dirname(outPath);
    mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    const lockKey = createHash('sha256').update(outPath).digest('hex').slice(0, 20);
    const lockPath = join(lockDir, `.reconcile-${lockKey}.lock`);
    const reclaimPath = join(lockDir, `.reconcile-${lockKey}.reclaim`);
    const payload = JSON.stringify({ pid: process.pid, statusPath: outPath, acquiredAt: new Date(nowMs()).toISOString() });
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        writeFileSync(lockPath, payload, { flag: 'wx', mode: 0o600 });
        return {
          acquired: true,
          release() {
            try { rmSync(lockPath, { force: true }); } catch {}
          },
        };
      } catch (err) {
        if (err?.code !== 'EEXIST') throw err;
        let reclaimed = false;
        try {
          // Recover stale .reclaim lock left by a crashed reclaimer (dead PID) before acquiring it.
          if (existsSync(reclaimPath)) {
            try {
              const reclaimPid = Number(readFileSync(reclaimPath, 'utf8').trim());
              if (!isPidAlive(reclaimPid)) {
                rmSync(reclaimPath, { force: true });
              }
            } catch {}
          }
          writeFileSync(reclaimPath, String(process.pid), { flag: 'wx', mode: 0o600 });
          try {
            const existingLock = existsSync(lockPath) ? JSON.parse(readFileSync(lockPath, 'utf8')) : null;
            if (existingLock?.pid && existingLock.pid !== process.pid && isPidAlive(existingLock.pid)) {
              return { acquired: false, ownerPid: existingLock.pid, release() {} };
            }
            if (existsSync(lockPath)) rmSync(lockPath, { force: true });
            reclaimed = true;
          } finally {
            try { rmSync(reclaimPath, { force: true }); } catch {}
          }
        } catch {
          return { acquired: false, ownerPid: null, release() {} };
        }
        if (!reclaimed) return { acquired: false, ownerPid: null, release() {} };
      }
    }
    return { acquired: false, ownerPid: null, release() {} };
  };

  const reconcileLock = acquireReconcileLock();
  if (!reconcileLock.acquired) {
    return {
      schemaVersion: SUPPORTED_STATE_SCHEMA_VERSION,
      event: 'container-rollout-deferred',
      ok: true,
      observedAt: new Date(nowMs()).toISOString(),
      configPath: loaded.path,
      statusPath: outPath,
      reason: reconcileLock.ownerPid ? `rollout-locked-by-pid-${reconcileLock.ownerPid}` : 'rollout-locked-by-another-process',
      results: [],
    };
  }

  try {
  const pendingResumeMap = {};
  if (existsSync(outPath)) {
    try {
      const priorStatus = readVersionedState(outPath, { label: outPath });
      if (priorStatus?.pendingResumes && typeof priorStatus.pendingResumes === 'object' && !Array.isArray(priorStatus.pendingResumes)) {
        for (const [k, v] of Object.entries(priorStatus.pendingResumes)) {
          if (v) pendingResumeMap[k] = v;
        }
      }
      if (Array.isArray(priorStatus?.results)) {
        for (const r of priorStatus.results) {
          if (r && typeof r.id === 'string' && (r.pendingResume === true || r.status === 'resume-pending')) {
            pendingResumeMap[r.id] = pendingResumeMap[r.id] || { since: priorStatus.observedAt || new Date(nowMs()).toISOString() };
          }
        }
      }
    } catch (statusErr) {
      // Abort before mutating any container or engine if prior recovery state cannot be safely read!
      return {
        schemaVersion: SUPPORTED_STATE_SCHEMA_VERSION,
        event: 'container-rollout-aborted',
        ok: false,
        observedAt: new Date(nowMs()).toISOString(),
        configPath: loaded.path,
        statusPath: outPath,
        error: `Refusing container reconciliation because prior status "${outPath}" is unreadable or unsupported: ${statusErr?.message || String(statusErr)}`,
        results: [],
      };
    }
  }

  const pendingResumeKeyFor = spec => `${spec.namespace || 'default'}:${spec.id}`;
  const touchedKeys = new Set();

  const writeStatusFile = docPatch => {
    mkdirSync(dirname(outPath), { recursive: true, mode: 0o700 });
    const existing = existsSync(outPath)
      ? readVersionedState(outPath, { label: outPath })
      : {};
    const mergedPending = {
      ...(existing?.pendingResumes && typeof existing.pendingResumes === 'object' && !Array.isArray(existing.pendingResumes)
        ? existing.pendingResumes
        : {}),
    };
    for (const k of touchedKeys) {
      if (pendingResumeMap[k]) mergedPending[k] = pendingResumeMap[k];
      else delete mergedPending[k];
    }
    const merged = mergeVersionedState(existing, docPatch, { label: outPath });
    merged.pendingResumes = mergedPending;
    writeVersionedStateAtomic(outPath, merged, { label: outPath, mode: 0o600 });
  };

  const makePersistPendingResume = spec => {
    const scopedKey = pendingResumeKeyFor(spec);
    return (_id, pending) => {
      touchedKeys.add(scopedKey);
      touchedKeys.add(spec.id);
      if (pending) {
        pendingResumeMap[scopedKey] = pendingResumeMap[scopedKey] || { since: new Date(nowMs()).toISOString() };
      } else {
        delete pendingResumeMap[scopedKey];
        delete pendingResumeMap[spec.id];
      }
      if (!dryRun) {
        writeStatusFile({
          schemaVersion: SUPPORTED_STATE_SCHEMA_VERSION,
          observedAt: new Date(nowMs()).toISOString(),
        });
      }
    };
  };

  const results = [];
  for (const spec of loaded.config.containers) {
    const scopedKey = pendingResumeKeyFor(spec);
    const hadPendingResume = Boolean(pendingResumeMap[scopedKey] || pendingResumeMap[spec.id]);
    if (!spec.enabled) {
      results.push({ id: spec.id, name: spec.name, engine: spec.engine, status: 'disabled', pendingResume: hadPendingResume });
      continue;
    }
    if (hasBudget && nowMs() >= sharedDeadlineMs) {
      results.push({
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'deferred',
        reason: 'rollout-budget-exhausted',
        pendingResume: hadPendingResume,
      });
      continue;
    }
    try {
      let itemResult;
      if (spec.kind === 'oci') {
        if (allowedOci && !allowedOci.has(spec.engine)) {
          itemResult = {
            id: spec.id,
            name: spec.name,
            engine: spec.engine,
            status: 'failed',
            pendingResume: hadPendingResume,
            error: `OCI engine "${spec.engine}" is disallowed by suite containerPolicy (${[...allowedOci].join(', ')})`,
          };
        } else {
          itemResult = rolloutOciContainer({
            spec,
            slotInfo,
            dryRun,
            force,
            deferIfBusy,
            pendingResume: hadPendingResume,
            deadlineMs: sharedDeadlineMs,
            onPersistPendingResume: makePersistPendingResume(spec),
            execOci,
            gatewayControlFn,
            sleepFn,
            nowMs,
          });
        }
      } else {
        itemResult = rolloutCustomEngineContainer({
          spec,
          engineSpec: customEngines[spec.engine] || null,
          slotInfo,
          dryRun,
          force,
          deadlineMs: sharedDeadlineMs,
          invokeEngineFn,
          nowMs,
        });
      }
      if (itemResult.pendingResume === true) {
        touchedKeys.add(scopedKey);
        pendingResumeMap[scopedKey] = pendingResumeMap[scopedKey] || { since: new Date(nowMs()).toISOString() };
      } else if (itemResult.pendingResume === false) {
        touchedKeys.add(scopedKey);
        touchedKeys.add(spec.id);
        delete pendingResumeMap[scopedKey];
        delete pendingResumeMap[spec.id];
      }
      results.push(itemResult);
    } catch (err) {
      // Isolate per-container errors so subsequent containers still reconcile and prior
      // pendingResume markers are strictly preserved!
      results.push({
        id: spec.id,
        name: spec.name,
        engine: spec.engine,
        status: 'failed',
        pendingResume: hadPendingResume,
        error: err?.message || String(err),
      });
    }
  }

  const ok = results.every(r => r.status !== 'failed' && r.status !== 'rolled-back' && r.status !== 'resume-pending');
  const summary = {
    schemaVersion: SUPPORTED_STATE_SCHEMA_VERSION,
    event: dryRun ? 'container-rollout-dry-run' : 'container-rollout-complete',
    ok,
    observedAt: new Date(nowMs()).toISOString(),
    configPath: loaded.path,
    slotId: slotInfo.slotId,
    slotRevision: slotInfo.slotRevision,
    slotCommit: slotInfo.slotCommit,
    pendingResumes: { ...pendingResumeMap },
    results,
  };

  if (!dryRun) {
    try {
      writeStatusFile(summary);
    } catch { /* Non-fatal status receipt write failure (also preserves incompatible future schemaVersion files). */ }
  }

  return summary;
  } finally {
    reconcileLock.release();
  }
}
