import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

// Thin, zero-dependency Podman / rootless OCI Container Manager for Aperture Harness.
// - Prefers Podman (native Linux, Windows Hyper-V preferred / WSL supported, macOS AppleHV)
//   so Windows-mode Docker stays completely unencumbered.
// - Repeat-safe, idempotent operations with deterministic configHash (including envFile bytes
//   and resolved image ID) & caller-supplied dedupeKey.
// - Strict minimal environment on every subprocess launch and scoped `aperture.managed=true` ownership.

const SAFE_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_IMAGE_RE = /^[a-z0-9][a-z0-9._/:@-]{0,255}$/iu;
const SAFE_PORT_RE = /^(?:(?:127\.0\.0\.1|::1):)?[0-9]{1,5}:[0-9]{1,5}(?:\/(?:tcp|udp))?$/u;
const SAFE_OS_ENV = [
  'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE',
  'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData', 'SystemDrive', 'TEMP', 'TMP',
  'USERNAME', 'USERDOMAIN', 'COMPUTERNAME', 'HOME', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
];

export function defaultProviderForPlatform(platform = process.platform) {
  if (platform === 'win32') return 'hyperv';
  if (platform === 'darwin') return 'applehv';
  return null;
}

export function buildCleanEnv(extraPath = [], extraEnv = {}) {
  const env = {};
  for (const k of SAFE_OS_ENV) {
    if (typeof process.env[k] === 'string' && process.env[k]) env[k] = process.env[k];
  }
  const sysPath = process.platform === 'win32'
    ? [join(env.SYSTEMROOT || 'C:\\Windows', 'System32'), env.SYSTEMROOT || 'C:\\Windows']
    : ['/usr/local/bin', '/usr/bin', '/bin'];
  env.PATH = [...extraPath.filter(Boolean), ...sysPath].join(process.platform === 'win32' ? ';' : ':');
  for (const [k, v] of Object.entries(extraEnv)) {
    if (v !== undefined && v !== null) env[k] = String(v);
  }
  return env;
}

export function assertContainerName(name) {
  if (typeof name !== 'string' || !SAFE_NAME_RE.test(name)) {
    throw new Error(`Invalid container service name: "${name}"`);
  }
  return name;
}

export function assertImageRef(image) {
  if (typeof image !== 'string' || !SAFE_IMAGE_RE.test(image) || image.startsWith('-')) {
    throw new Error(`Invalid OCI image reference: "${image}"`);
  }
  return image;
}

export function validateMount(mount) {
  if (!mount || typeof mount !== 'object' || typeof mount.source !== 'string' || typeof mount.target !== 'string') {
    throw new Error('Mount must specify string "source" and "target"');
  }
  if (/[\r\n\0]/u.test(mount.source) || /[\r\n\0]/u.test(mount.target) || !mount.target.startsWith('/')) {
    throw new Error(`Invalid mount specification: ${mount.source} -> ${mount.target}`);
  }
  const ro = mount.readOnly === true;
  return { source: mount.source, target: mount.target, readOnly: ro };
}

export function computeServiceConfigHash({
  name,
  image,
  imageId = null,
  mounts = [],
  envFile = null,
  envFileContentHash = null,
  ports = [],
  network = null,
  args = [],
  restart = 'unless-stopped',
  configSalt = null,
  keepId = false,
  readOnly = false,
}) {
  let envHash = envFileContentHash;
  if (envFile && !envHash) {
    if (!existsSync(envFile)) throw new Error(`Container envFile not found: ${envFile}`);
    envHash = createHash('sha256').update(readFileSync(envFile)).digest('hex');
  }
  const normalized = {
    name,
    image,
    imageId: imageId || null,
    mounts: mounts.map(validateMount).sort((a, b) => a.target.localeCompare(b.target)),
    envFile: envFile || null,
    envFileSha256: envHash || null,
    ports: [...ports].map(String).sort(),
    network: network || null,
    args: args.map(String),
    restart,
    ...(configSalt ? { configSalt: String(configSalt) } : {}),
    ...(keepId ? { keepId: true } : {}),
    ...(readOnly ? { readOnly: true } : {}),
  };
  return createHash('sha256').update(JSON.stringify(normalized)).digest('hex').slice(0, 16);
}

function findOnPath(exeNames) {
  const raw = process.env.PATH || process.env.Path || '';
  const sep = process.platform === 'win32' ? ';' : ':';
  for (const dir of raw.split(sep)) {
    const clean = dir.trim().replace(/^"|"$/gu, '');
    if (!clean) continue;
    for (const exe of exeNames) {
      const full = join(clean, exe);
      if (existsSync(full)) return full;
    }
  }
  return null;
}

export function findPodmanExecutable() {
  if (process.platform === 'win32') {
    const pf = process.env.ProgramW6432 || process.env.ProgramFiles || 'C:\\Program Files';
    const localAppData = process.env.LOCALAPPDATA || '';
    for (const c of [
      join(pf, 'RedHat', 'Podman', 'podman.exe'),
      join(localAppData, 'Microsoft', 'WinGet', 'Links', 'podman.exe'),
    ]) {
      if (c && existsSync(c)) return c;
    }
    return findOnPath(['podman.exe']);
  }
  for (const c of ['/usr/bin/podman', '/usr/local/bin/podman', '/opt/homebrew/bin/podman']) {
    if (existsSync(c)) return c;
  }
  return findOnPath(['podman']);
}

export function findNerdctlExecutable() {
  if (process.platform === 'win32') return null;
  for (const c of ['/usr/bin/nerdctl', '/usr/local/bin/nerdctl']) {
    if (existsSync(c)) return c;
  }
  return findOnPath(['nerdctl']);
}

export function findDockerExecutable() {
  if (process.platform === 'win32') return findOnPath(['docker.exe']);
  for (const c of ['/usr/bin/docker', '/usr/local/bin/docker']) {
    if (existsSync(c)) return c;
  }
  return findOnPath(['docker']);
}

export const SUPPORTED_OCI_ENGINES = ['podman', 'nerdctl', 'docker'];

// Configurable OCI runtime discovery: supports Podman (default preferred), nerdctl, and Docker.
// Consuming harnesses (such as enterprise fleets without Docker licensing) can restrict engines
// cleanly via `allowedEngines` (e.g. `['podman', 'nerdctl']`) without imposing that upstream.
export function findOciExecutable({
  engine = 'auto',
  allowedEngines = SUPPORTED_OCI_ENGINES,
  platform = process.platform,
} = {}) {
  const allowed = Array.isArray(allowedEngines) && allowedEngines.length
    ? allowedEngines.filter(e => SUPPORTED_OCI_ENGINES.includes(e))
    : SUPPORTED_OCI_ENGINES;
  if (!allowed.length) {
    throw new Error(`No supported OCI engines in allowedEngines policy (supported: ${SUPPORTED_OCI_ENGINES.join(', ')})`);
  }
  const lookup = name => {
    if (name === 'podman') return findPodmanExecutable();
    if (name === 'nerdctl') return findNerdctlExecutable();
    if (name === 'docker') return findDockerExecutable();
    return null;
  };
  if (engine !== 'auto') {
    if (!SUPPORTED_OCI_ENGINES.includes(engine)) {
      throw new Error(`Unsupported OCI engine "${engine}" (supported: ${SUPPORTED_OCI_ENGINES.join(', ')})`);
    }
    if (!allowed.includes(engine)) {
      throw new Error(`OCI engine "${engine}" is disallowed by configuration policy (allowed: ${allowed.join(', ')})`);
    }
    const p = lookup(engine);
    return p ? { engine, path: p } : null;
  }
  for (const cand of allowed) {
    if (cand !== 'podman' && platform !== 'linux') continue;
    const p = lookup(cand);
    if (p) return { engine: cand, path: p };
  }
  return null;
}

export function createDefaultRunner({ podmanPath = null, provider = null, engine = 'auto', allowedEngines = SUPPORTED_OCI_ENGINES } = {}) {
  return (args, { timeoutMs = 120_000, providerOverride = null } = {}) => {
    const resolved = podmanPath
      ? {
          engine: /docker(?:\.exe)?$/iu.test(podmanPath) ? 'docker' : (/nerdctl$/iu.test(podmanPath) ? 'nerdctl' : 'podman'),
          path: podmanPath,
        }
      : findOciExecutable({ engine, allowedEngines });
    if (!resolved) {
      throw new Error(`No allowed OCI runtime found (allowed: ${allowedEngines.join(', ')}; Windows: winget install --id RedHat.Podman -e; Linux: sudo apt-get install -y podman)`);
    }
    if (!allowedEngines.includes(resolved.engine)) {
      throw new Error(`OCI engine "${resolved.engine}" is disallowed by configuration policy (allowed: ${allowedEngines.join(', ')})`);
    }
    const exe = resolved.path;
    const extraEnv = {};
    const effectiveProvider = providerOverride || provider;
    if (resolved.engine === 'podman' && effectiveProvider && process.platform !== 'linux') {
      extraEnv.CONTAINERS_MACHINE_PROVIDER = effectiveProvider;
    }
    const r = spawnSync(exe, args, {
      env: buildCleanEnv([dirname(exe)], extraEnv),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 8 * 1024 * 1024,
    });
    if (r.error) throw r.error;
    return { status: r.status ?? 1, stdout: (r.stdout || '').trim(), stderr: (r.stderr || '').trim() };
  };
}

function parseJsonRows(raw) {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    const arr = JSON.parse(trimmed);
    return Array.isArray(arr) ? arr : [];
  }
  // Docker CLI `--format json` emits one JSON object per line (NDJSON).
  return trimmed.split(/\r?\n/u).map(l => l.trim()).filter(Boolean).map(l => JSON.parse(l));
}

function parseLabels(rawLabels) {
  if (!rawLabels) return {};
  if (typeof rawLabels === 'object' && !Array.isArray(rawLabels)) return rawLabels;
  if (typeof rawLabels === 'string') {
    const out = {};
    for (const part of rawLabels.split(',')) {
      const idx = part.indexOf('=');
      if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
    return out;
  }
  return {};
}

function isMissingObjectError(stderr, stdout) {
  return /(?:no such (?:container|object|image)|unable to find|not found|image not known)/iu.test(`${stderr}\n${stdout}`);
}

export function createContainerManager({
  runner = null,
  podmanPath = null,
  engine = 'auto',
  allowedEngines = SUPPORTED_OCI_ENGINES,
  platform = process.platform,
  preferredProvider = undefined,
  machineName = undefined,
} = {}) {
  const effectiveProvider = preferredProvider !== undefined ? preferredProvider : defaultProviderForPlatform(platform);
  const exec = runner || createDefaultRunner({ podmanPath, provider: effectiveProvider, engine, allowedEngines });
  function resolveActiveEngineName() {
    if (podmanPath) {
      if (/docker(?:\.exe)?$/iu.test(podmanPath)) return 'docker';
      if (/nerdctl$/iu.test(podmanPath)) return 'nerdctl';
      return 'podman';
    }
    if (engine !== 'auto') return engine;
    if (runner) {
      return Array.isArray(allowedEngines) && allowedEngines.length ? allowedEngines[0] : 'podman';
    }
    return findOciExecutable({ engine, allowedEngines, platform })?.engine || null;
  }
  const defaultMachine = platform === 'linux' ? null : 'aperture-vm';
  const resolvedMachine = machineName !== undefined ? machineName : defaultMachine;
  let activeConnection = resolvedMachine ? assertContainerName(resolvedMachine) : null;

  // Bind engine operations to the selected Podman machine connection on non-Linux without
  // mutating the user's global default Podman connection.
  function withConnection(args) {
    if (platform !== 'linux' && activeConnection) {
      return ['--connection', activeConnection, ...args];
    }
    return args;
  }

  function execEngine(args, opts) {
    return exec(withConnection(args), opts);
  }

  function execEngineOrThrow(args, opts) {
    const r = execEngine(args, opts);
    if (r.status !== 0) {
      throw new Error(`podman ${args[0]} failed (${r.status}): ${r.stderr || r.stdout}`);
    }
    return r.stdout;
  }

  function execHostOrThrow(args, opts) {
    const r = exec(args, opts);
    if (r.status !== 0) {
      throw new Error(`podman ${args[0]} failed (${r.status}): ${r.stderr || r.stdout}`);
    }
    return r.stdout;
  }

  function inspectContainer(name) {
    assertContainerName(name);
    const r = execEngine(['inspect', '--type', 'container', '--format', 'json', name], { timeoutMs: 15_000 });
    if (r.status !== 0) {
      if (isMissingObjectError(r.stderr, r.stdout)) return null;
      throw new Error(`podman inspect failed (${r.status}): ${r.stderr || r.stdout}`);
    }
    if (!r.stdout) throw new Error(`podman inspect returned empty output for "${name}"`);
    let parsed;
    try { parsed = JSON.parse(r.stdout); }
    catch (err) { throw new Error(`Malformed podman inspect JSON for "${name}": ${err.message}`); }
    const item = Array.isArray(parsed) ? parsed[0] : parsed;
    if (!item || typeof item !== 'object') return null;
    const labels = item.Config?.Labels || {};
    return {
      id: item.Id || null,
      name: (item.Name || name).replace(/^\//u, ''),
      image: item.Config?.Image || item.ImageName || null,
      imageId: item.Image || null,
      running: Boolean(item.State?.Running),
      status: item.State?.Status || 'unknown',
      startedAt: item.State?.StartedAt || null,
      managed: labels['aperture.managed'] === 'true',
      configHash: labels['aperture.configHash'] || null,
      dedupeKey: labels['aperture.dedupeKey'] || null,
      labels,
    };
  }

  // Ensures the target image exists locally (pulling if absent) and returns its immutable image ID.
  function ensureAndResolveImage(image, { pull = 'missing' } = {}) {
    assertImageRef(image);
    const inspectId = () => {
      const r = execEngine(['image', 'inspect', '--format', '{{.Id}}', image], { timeoutMs: 15_000 });
      if (r.status === 0 && r.stdout) return r.stdout.split(/\r?\n/u)[0].trim();
      if (isMissingObjectError(r.stderr, r.stdout)) return null;
      throw new Error(`podman image inspect failed (${r.status}): ${r.stderr || r.stdout}`);
    };
    let imageId = pull === 'always' ? null : inspectId();
    if (!imageId) {
      execEngineOrThrow(['pull', image], { timeoutMs: 300_000 });
      imageId = inspectId();
      if (!imageId) throw new Error(`Unable to resolve image ID after pulling "${image}"`);
    }
    return imageId;
  }

  return {
    get connection() { return activeConnection; },

    status() {
      const ver = exec(['--version'], { timeoutMs: 10_000 });
      if (ver.status !== 0) {
        return { available: false, platform, preferredProvider: effectiveProvider, error: ver.stderr || ver.stdout };
      }
      if (platform === 'linux') {
        return { available: true, platform, mode: 'native-rootless', version: ver.stdout };
      }
      const list = exec(['machine', 'list', '--format', 'json'], { timeoutMs: 15_000 });
      let machines = [];
      if (list.status === 0 && list.stdout) {
        try { machines = JSON.parse(list.stdout); } catch { machines = []; }
      }
      return {
        available: true,
        platform,
        preferredProvider: effectiveProvider,
        connection: activeConnection,
        mode: 'podman-machine',
        version: ver.stdout,
        machines: machines.map(m => ({
          name: m.Name,
          running: Boolean(m.Running),
          vmType: m.VMType || null,
          default: Boolean(m.Default),
        })),
      };
    },

    ensureMachine({ machineName: targetVm = activeConnection || 'aperture-vm', provider = effectiveProvider, cpus = 4, memoryMb = 4096, diskGb = 40 } = {}) {
      assertContainerName(targetVm);
      if (platform === 'linux') {
        return { event: 'native-linux', running: true };
      }
      if (!['hyperv', 'wsl', 'applehv', 'libkrun'].includes(provider)) {
        throw new Error(`Unsupported Podman machine provider: ${provider}`);
      }
      if (!Number.isSafeInteger(cpus) || cpus < 1 || !Number.isSafeInteger(memoryMb) || memoryMb < 512 || !Number.isSafeInteger(diskGb) || diskGb < 10) {
        throw new Error('Invalid Podman VM resource parameters (cpus >= 1, memoryMb >= 512, diskGb >= 10)');
      }
      const st = this.status();
      if (!st.available) throw new Error(st.error || 'Podman is not available');
      const existing = st.machines.find(m => m.name === targetVm || m.name === `${targetVm}*`);
      activeConnection = targetVm;
      if (existing && existing.running) {
        return { event: 'already-running', machineName: targetVm, connection: activeConnection, provider: existing.vmType || provider };
      }
      if (!existing) {
        execHostOrThrow([
          'machine', 'init',
          '--cpus', String(cpus),
          '--memory', String(memoryMb),
          '--disk-size', String(diskGb),
          targetVm,
        ], { timeoutMs: 300_000, providerOverride: provider });
      }
      execHostOrThrow(['machine', 'start', targetVm], { timeoutMs: 180_000, providerOverride: provider });
      return { event: existing ? 'started' : 'initialized-and-started', machineName: targetVm, connection: activeConnection, provider };
    },

    buildImage({ tag, contextDir, containerfile = 'Containerfile', service = null }) {
      assertImageRef(tag);
      if (typeof contextDir !== 'string' || !contextDir.trim()) throw new Error('buildImage requires contextDir');
      const derivedService = service || tag.split('/').pop().split('@')[0].split(':')[0];
      const serviceName = assertContainerName(derivedService);
      const buildArgs = [
        'build', '-t', tag,
        '--label', 'aperture.managed=true',
        '--label', `aperture.service=${serviceName}`,
        '-f', containerfile,
        contextDir,
      ];
      execEngineOrThrow(buildArgs, { timeoutMs: 300_000 });
      return { event: 'image-built', tag, service: serviceName, contextDir, containerfile };
    },

    deployService({
      name,
      image,
      mounts = [],
      envFile = null,
      ports = [],
      network = null,
      args = [],
      restart = 'unless-stopped',
      dedupeKey = null,
      configSalt = null,
      keepId = false,
      readOnly = false,
      readinessCheck = null,
      replace = false,
      pull = 'missing',
      stopTimeoutSec = 10,
    }) {
      assertContainerName(name);
      assertImageRef(image);
      const validMounts = mounts.map(validateMount);
      for (const p of ports) {
        if (typeof p !== 'string' || !SAFE_PORT_RE.test(p)) {
          throw new Error(`Invalid port mapping "${p}": bind loopback (127.0.0.1:host:container) or explicit host:container`);
        }
      }
      if (network !== null && (typeof network !== 'string' || !SAFE_NAME_RE.test(network))) {
        throw new Error(`Invalid container network name: "${network}"`);
      }
      if (dedupeKey !== null && (typeof dedupeKey !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/u.test(dedupeKey))) {
        throw new Error(`Invalid dedupeKey: "${dedupeKey}"`);
      }

      // 1. Acquire & resolve immutable image ID BEFORE touching any healthy running container!
      const resolvedImageId = ensureAndResolveImage(image, { pull });
      const configHash = computeServiceConfigHash({
        name,
        image,
        imageId: resolvedImageId,
        mounts: validMounts,
        envFile,
        ports,
        network,
        args,
        restart,
        configSalt,
        keepId,
        readOnly,
      });

      const existing = inspectContainer(name);
      if (existing) {
        if (!existing.managed) {
          throw new Error(`Refusing to modify unmanaged container "${name}" (missing label aperture.managed=true)`);
        }
        const imageMatches = !existing.imageId || existing.imageId === resolvedImageId;
        const sameConfig = existing.running && existing.configHash === configHash && imageMatches;
        const sameDedupe = dedupeKey && existing.running && existing.dedupeKey === dedupeKey;
        if (!replace && (sameConfig || sameDedupe)) {
          return {
            event: 'unchanged',
            name,
            containerId: existing.id,
            image: existing.image,
            imageId: existing.imageId || resolvedImageId,
            configHash: existing.configHash,
            dedupeKey: existing.dedupeKey,
            matchedBy: sameDedupe ? 'dedupeKey' : 'configHash',
          };
        }
      }

      // 2. Rename-aside replacement: stop & move existing container aside, create+start the
      // resolved immutable image ID, run optional readinessCheck, and restore backup on failure.
      const backupName = existing ? `${name}.prev-${Date.now()}` : null;
      const createArgs = [
        'create',
        '--name', name,
        '--restart', restart,
        '--label', 'aperture.managed=true',
        '--label', `aperture.service=${name}`,
        '--label', `aperture.configHash=${configHash}`,
      ];
      if (dedupeKey) createArgs.push('--label', `aperture.dedupeKey=${dedupeKey}`);
      if (readOnly) createArgs.push('--read-only');
      if (keepId && platform === 'linux') {
        const activeEngine = resolveActiveEngineName();
        if (activeEngine === 'podman') {
          createArgs.push('--userns=keep-id');
        }
        if (typeof process.getuid === 'function' && typeof process.getgid === 'function') {
          createArgs.push('--user', `${process.getuid()}:${process.getgid()}`);
        }
      }
      if (network) createArgs.push('--network', network);
      if (envFile) createArgs.push('--env-file', envFile);
      for (const m of validMounts) {
        createArgs.push('-v', `${m.source}:${m.target}${m.readOnly ? ':ro' : ''}`);
      }
      for (const p of ports) createArgs.push('-p', p);
      createArgs.push(resolvedImageId, ...args.map(String));

      let stoppedExisting = false;
      let renamedExisting = false;
      let createdId = null;
      try {
        if (existing) {
          if (existing.running) {
            execEngineOrThrow(['stop', '-t', String(stopTimeoutSec), name], { timeoutMs: (stopTimeoutSec + 15) * 1000 });
            stoppedExisting = true;
          }
          execEngineOrThrow(['rename', name, backupName], { timeoutMs: 15_000 });
          renamedExisting = true;
        }
        createdId = execEngineOrThrow(createArgs, { timeoutMs: 60_000 }).split(/\r?\n/u)[0].trim();
        execEngineOrThrow(['start', createdId], { timeoutMs: 60_000 });
        if (typeof readinessCheck === 'function') {
          readinessCheck({ containerId: createdId, name, inspectContainer, execEngine });
        }
      } catch (err) {
        if (createdId) {
          try { execEngine(['rm', '-f', createdId], { timeoutMs: 15_000 }); } catch {}
        }
        if (existing) {
          try {
            let restored = !renamedExisting;
            if (renamedExisting) {
              const rn = execEngine(['rename', backupName, name], { timeoutMs: 15_000 });
              restored = rn.status === 0;
            }
            if (stoppedExisting && restored) execEngine(['start', name], { timeoutMs: 30_000 });
          } catch { /* Preserve original deployment error. */ }
        }
        throw err;
      }

      if (backupName) {
        execEngine(['rm', '-f', backupName], { timeoutMs: 30_000 });
      }
      return {
        event: existing ? 'redeployed' : 'deployed',
        name,
        containerId: createdId,
        image,
        imageId: resolvedImageId,
        configHash,
        dedupeKey,
      };
    },

    listManaged() {
      const raw = execEngineOrThrow(['ps', '-a', '--filter', 'label=aperture.managed=true', '--format', 'json'], { timeoutMs: 15_000 });
      if (!raw) return [];
      const rows = parseJsonRows(raw);
      return rows.map(r => {
        const labels = parseLabels(r.Labels);
        return {
          id: r.Id || r.ID || null,
          name: Array.isArray(r.Names) ? r.Names[0] : (r.Names || null),
          image: r.Image || null,
          imageId: r.ImageID || null,
          state: r.State || null,
          status: r.Status || null,
          configHash: labels['aperture.configHash'] || null,
          dedupeKey: labels['aperture.dedupeKey'] || null,
        };
      });
    },

    stopService({ name, stopTimeoutSec = 10 }) {
      const existing = inspectContainer(name);
      if (!existing) return { event: 'not-found', name };
      if (!existing.managed) throw new Error(`Refusing to stop unmanaged container "${name}"`);
      if (!existing.running) return { event: 'already-stopped', name, containerId: existing.id };
      execEngineOrThrow(['stop', '-t', String(stopTimeoutSec), name], { timeoutMs: (stopTimeoutSec + 15) * 1000 });
      return { event: 'stopped', name, containerId: existing.id };
    },

    removeService({ name, stopTimeoutSec = 10 }) {
      const existing = inspectContainer(name);
      if (!existing) return { event: 'not-found', name };
      if (!existing.managed) throw new Error(`Refusing to remove unmanaged container "${name}"`);
      if (existing.running) {
        execEngine(['stop', '-t', String(stopTimeoutSec), name], { timeoutMs: (stopTimeoutSec + 15) * 1000 });
      }
      execEngineOrThrow(['rm', '-f', name], { timeoutMs: 30_000 });
      return { event: 'removed', name, containerId: existing.id };
    },

    // Bounded disk hygiene scoped strictly to Aperture-managed resources:
    // 1. Removes exited Aperture-managed containers.
    // 2. Removes superseded unused `aperture.managed=true` images (keeping active + newest `keepImagesPerService`).
    // 3. Preserves retained rollback images (including untagged/dangling ones) and never touches unrelated user images.
    pruneUnused({ keepImagesPerService = 2 } = {}) {
      if (!Number.isSafeInteger(keepImagesPerService) || keepImagesPerService < 1) {
        throw new Error(`Invalid keepImagesPerService: expected positive integer, got ${keepImagesPerService}`);
      }
      const cOut = execEngineOrThrow(['container', 'prune', '-f', '--filter', 'label=aperture.managed=true'], { timeoutMs: 30_000 });
      const activeContainers = this.listManaged();
      const inUseImageIds = new Set(activeContainers.map(c => c.imageId).filter(Boolean));
      const inUseImageRefs = new Set(activeContainers.map(c => c.image).filter(Boolean));

      const removedImages = [];
      const imgListRaw = execEngineOrThrow(['images', '--filter', 'label=aperture.managed=true', '--format', 'json'], { timeoutMs: 15_000 });
      if (imgListRaw) {
        const imgs = parseJsonRows(imgListRaw);
        const byService = new Map();
        for (const img of imgs) {
          const labels = parseLabels(img.Labels);
          const svc = labels['aperture.service'] || '_default';
          if (!byService.has(svc)) byService.set(svc, []);
          const id = img.Id || img.ID;
          const names = Array.isArray(img.Names)
            ? img.Names
            : (img.Repository && img.Tag ? [`${img.Repository}:${img.Tag}`] : []);
          const created = typeof img.Created === 'number'
            ? img.Created
            : (img.CreatedAt ? Date.parse(img.CreatedAt) || 0 : Number(img.Created || 0));
          byService.get(svc).push({ id, names, created });
        }
        for (const group of byService.values()) {
          group.sort((a, b) => b.created - a.created);
          const keepIds = new Set(group.slice(0, keepImagesPerService).map(g => g.id));
          for (const g of group) {
            if (keepIds.has(g.id) || inUseImageIds.has(g.id) || g.names.some(n => inUseImageRefs.has(n))) continue;
            const r = execEngine(['rmi', g.id], { timeoutMs: 30_000 });
            if (r.status === 0) removedImages.push(g.id);
          }
        }
      }
      return { event: 'pruned', containersOutput: cOut, removedImages };
    },
  };
}

