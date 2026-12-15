import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';

// Thin, zero-dependency Podman / rootless OCI Container Manager for Aperture Harness.
// - Prefers Podman (native Linux, Windows Hyper-V preferred / WSL supported, macOS)
//   so Windows-mode Docker stays completely unencumbered.
// - Repeat-safe, idempotent operations with deterministic configHash & caller-supplied dedupeKey.
// - Strict minimal environment on every subprocess launch and scoped `aperture.managed=true` ownership.

const SAFE_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_IMAGE_RE = /^[a-z0-9][a-z0-9._/:@-]{0,255}$/iu;
const SAFE_PORT_RE = /^(?:(?:127\.0\.0\.1|::1):)?[0-9]{1,5}:[0-9]{1,5}(?:\/(?:tcp|udp))?$/u;
const SAFE_OS_ENV = [
  'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE',
  'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'TEMP', 'TMP',
  'USERNAME', 'USERDOMAIN', 'COMPUTERNAME', 'HOME', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
];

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

export function computeServiceConfigHash({ name, image, mounts = [], envFile = null, ports = [], network = null, args = [], restart = 'unless-stopped' }) {
  const normalized = {
    name,
    image,
    mounts: mounts.map(validateMount).sort((a, b) => a.target.localeCompare(b.target)),
    envFile: envFile || null,
    ports: [...ports].map(String).sort(),
    network: network || null,
    args: args.map(String),
    restart,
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

export function createDefaultRunner({ podmanPath = null, provider = null } = {}) {
  return (args, { timeoutMs = 120_000, providerOverride = null } = {}) => {
    const exe = podmanPath || findPodmanExecutable();
    if (!exe) {
      throw new Error('Podman executable not found (Windows: winget install --id RedHat.Podman -e; Linux: install podman)');
    }
    const extraEnv = {};
    const effectiveProvider = providerOverride || provider;
    if (effectiveProvider && process.platform !== 'linux') {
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

export function createContainerManager({
  runner = null,
  podmanPath = null,
  platform = process.platform,
  preferredProvider = 'hyperv',
} = {}) {
  const exec = runner || createDefaultRunner({ podmanPath, provider: platform === 'win32' ? preferredProvider : null });

  function execOrThrow(args, opts) {
    const r = exec(args, opts);
    if (r.status !== 0) {
      throw new Error(`podman ${args[0]} failed (${r.status}): ${r.stderr || r.stdout}`);
    }
    return r.stdout;
  }

  function inspectContainer(name) {
    assertContainerName(name);
    const r = exec(['inspect', '--type', 'container', '--format', 'json', name], { timeoutMs: 15_000 });
    if (r.status !== 0 || !r.stdout) return null;
    try {
      const parsed = JSON.parse(r.stdout);
      const item = Array.isArray(parsed) ? parsed[0] : parsed;
      if (!item || typeof item !== 'object') return null;
      const labels = item.Config?.Labels || {};
      return {
        id: item.Id || null,
        name: (item.Name || name).replace(/^\//u, ''),
        image: item.Config?.Image || item.ImageName || null,
        running: Boolean(item.State?.Running),
        status: item.State?.Status || 'unknown',
        startedAt: item.State?.StartedAt || null,
        managed: labels['aperture.managed'] === 'true',
        configHash: labels['aperture.configHash'] || null,
        dedupeKey: labels['aperture.dedupeKey'] || null,
        labels,
      };
    } catch {
      return null;
    }
  }

  return {
    status() {
      const ver = exec(['--version'], { timeoutMs: 10_000 });
      if (ver.status !== 0) {
        return { available: false, platform, preferredProvider, error: ver.stderr || ver.stdout };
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
        preferredProvider,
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

    ensureMachine({ machineName = 'aperture-vm', provider = preferredProvider, cpus = 4, memoryMb = 4096, diskGb = 40 } = {}) {
      assertContainerName(machineName);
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
      const existing = st.machines.find(m => m.name === machineName || m.name === `${machineName}*`);
      if (existing && existing.running) {
        return { event: 'already-running', machineName, provider: existing.vmType || provider };
      }
      if (!existing) {
        execOrThrow([
          'machine', 'init',
          '--cpus', String(cpus),
          '--memory', String(memoryMb),
          '--disk-size', String(diskGb),
          machineName,
        ], { timeoutMs: 300_000, providerOverride: provider });
      }
      execOrThrow(['machine', 'start', machineName], { timeoutMs: 180_000, providerOverride: provider });
      return { event: existing ? 'started' : 'initialized-and-started', machineName, provider };
    },

    buildImage({ tag, contextDir, containerfile = 'Containerfile' }) {
      assertImageRef(tag);
      if (typeof contextDir !== 'string' || !contextDir.trim()) throw new Error('buildImage requires contextDir');
      execOrThrow(['build', '-t', tag, '-f', containerfile, contextDir], { timeoutMs: 300_000 });
      return { event: 'image-built', tag, contextDir, containerfile };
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
      replace = false,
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

      const configHash = computeServiceConfigHash({ name, image, mounts: validMounts, envFile, ports, network, args, restart });
      const existing = inspectContainer(name);
      if (existing) {
        if (!existing.managed) {
          throw new Error(`Refusing to modify unmanaged container "${name}" (missing label aperture.managed=true)`);
        }
        const sameConfig = existing.running && existing.configHash === configHash;
        const sameDedupe = dedupeKey && existing.running && existing.dedupeKey === dedupeKey;
        if (!replace && (sameConfig || sameDedupe)) {
          return {
            event: 'unchanged',
            name,
            containerId: existing.id,
            image: existing.image,
            configHash: existing.configHash,
            dedupeKey: existing.dedupeKey,
            matchedBy: sameDedupe ? 'dedupeKey' : 'configHash',
          };
        }
        if (existing.running) {
          exec(['stop', '-t', String(stopTimeoutSec), name], { timeoutMs: (stopTimeoutSec + 15) * 1000 });
        }
        execOrThrow(['rm', '-f', name], { timeoutMs: 30_000 });
      }

      const runArgs = [
        'run', '-d',
        '--name', name,
        '--restart', restart,
        '--label', 'aperture.managed=true',
        '--label', `aperture.service=${name}`,
        '--label', `aperture.configHash=${configHash}`,
      ];
      if (dedupeKey) runArgs.push('--label', `aperture.dedupeKey=${dedupeKey}`);
      if (network) runArgs.push('--network', network);
      if (envFile) runArgs.push('--env-file', envFile);
      for (const m of validMounts) {
        runArgs.push('-v', `${m.source}:${m.target}${m.readOnly ? ':ro' : ''}`);
      }
      for (const p of ports) runArgs.push('-p', p);
      runArgs.push(image, ...args.map(String));

      const containerId = execOrThrow(runArgs, { timeoutMs: 60_000 }).split(/\r?\n/u)[0].trim();
      return {
        event: existing ? 'redeployed' : 'deployed',
        name,
        containerId,
        image,
        configHash,
        dedupeKey,
      };
    },

    listManaged() {
      const raw = execOrThrow(['ps', '-a', '--filter', 'label=aperture.managed=true', '--format', 'json'], { timeoutMs: 15_000 });
      if (!raw) return [];
      const rows = JSON.parse(raw);
      return (Array.isArray(rows) ? rows : []).map(r => ({
        id: r.Id || null,
        name: Array.isArray(r.Names) ? r.Names[0] : (r.Names || null),
        image: r.Image || null,
        state: r.State || null,
        status: r.Status || null,
        configHash: r.Labels?.['aperture.configHash'] || null,
        dedupeKey: r.Labels?.['aperture.dedupeKey'] || null,
      }));
    },

    stopService({ name, stopTimeoutSec = 10 }) {
      const existing = inspectContainer(name);
      if (!existing) return { event: 'not-found', name };
      if (!existing.managed) throw new Error(`Refusing to stop unmanaged container "${name}"`);
      if (!existing.running) return { event: 'already-stopped', name, containerId: existing.id };
      execOrThrow(['stop', '-t', String(stopTimeoutSec), name], { timeoutMs: (stopTimeoutSec + 15) * 1000 });
      return { event: 'stopped', name, containerId: existing.id };
    },

    removeService({ name, stopTimeoutSec = 10 }) {
      const existing = inspectContainer(name);
      if (!existing) return { event: 'not-found', name };
      if (!existing.managed) throw new Error(`Refusing to remove unmanaged container "${name}"`);
      if (existing.running) {
        exec(['stop', '-t', String(stopTimeoutSec), name], { timeoutMs: (stopTimeoutSec + 15) * 1000 });
      }
      execOrThrow(['rm', '-f', name], { timeoutMs: 30_000 });
      return { event: 'removed', name, containerId: existing.id };
    },

    pruneUnused() {
      const cOut = execOrThrow(['container', 'prune', '-f', '--filter', 'label=aperture.managed=true'], { timeoutMs: 30_000 });
      const iOut = execOrThrow(['image', 'prune', '-f'], { timeoutMs: 60_000 });
      return { event: 'pruned', containersOutput: cOut, imagesOutput: iOut };
    },
  };
}
