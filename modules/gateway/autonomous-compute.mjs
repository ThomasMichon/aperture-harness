import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { ComputeCreateNotSentError } from './compute-pools.mjs';
import { StateStoreError } from './state-store.mjs';

export const AUTONOMOUS_OCI_ENGINES = ['podman', 'docker', 'nerdctl'];
const exec = promisify(execFile);
const immutableImage = /^(?:[a-z0-9][a-z0-9._:/-]*@)?sha256:[a-f0-9]{64}$/u;
const correlationPattern = /^corr-[a-f0-9]{8}-[a-f0-9]{3}$/u;
const engineEnvironment = new Set(['PATH', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'HOME', 'USERPROFILE', 'XDG_RUNTIME_DIR', 'TEMP', 'TMP', 'TMPDIR']);

export function computeWorktreeBranch(correlationId) {
  if (!correlationPattern.test(correlationId)) throw new StateStoreError('invalid-input', 'Invalid compute correlation ID');
  return `aperture/compute/${correlationId}`;
}

export function createLocalOciDriver({ engine, machineId, assertWritable, podmanConnection = null, platform = process.platform, run = exec }) {
  if (!AUTONOMOUS_OCI_ENGINES.includes(engine)) throw new StateStoreError('invalid-input', 'Unsupported autonomous OCI engine');
  if (engine === 'podman') {
    if (podmanConnection !== null && (typeof podmanConnection !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,62}$/iu.test(podmanConnection))) {
      throw new StateStoreError('invalid-input', 'Invalid local Podman connection name');
    }
    if (platform !== 'linux' && !podmanConnection) {
      throw new StateStoreError('engine-unavailable', 'Local Podman requires an explicitly configured connection on this platform');
    }
  }
  async function command(args, { launch = false } = {}) {
    try {
      assertWritable();
    } catch (err) {
      throw launch ? new ComputeCreateNotSentError(err) : err;
    }
    try {
      const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => engineEnvironment.has(key.toUpperCase())));
      if (engine === 'docker') {
        const rootless = env.XDG_RUNTIME_DIR && join(env.XDG_RUNTIME_DIR, 'docker.sock');
        env.DOCKER_HOST = platform === 'win32' ? 'npipe:////./pipe/docker_engine'
          : `unix://${rootless && existsSync(rootless) ? rootless : '/var/run/docker.sock'}`;
      }
      const engineArgs = engine === 'podman'
        ? (podmanConnection ? ['--connection', podmanConnection, ...args] : ['--remote=false', ...args])
        : args;
      return await run(engine, engineArgs, { env, timeout: 30_000, windowsHide: true, maxBuffer: 256 * 1024 });
    } catch (err) {
      if (err?.code === 'ENOENT') {
        throw new StateStoreError('engine-unavailable', `The ${engine} executable is unavailable on the Gateway host`);
      }
      throw err;
    }
  }
  function nameFor(correlationId) {
    if (!correlationPattern.test(correlationId)) throw new StateStoreError('invalid-input', 'Invalid compute correlation ID');
    return `aperture-compute-${correlationId}`;
  }
  async function lookupByCorrelation({ correlationId }) {
    const name = nameFor(correlationId);
    let stdout;
    try {
      ({ stdout } = await command(['inspect', '--type', 'container', name]));
    } catch (err) {
      if (err instanceof StateStoreError) throw err;
      if (/\b(?:no such (?:container|object)|no container with name or id)\b/iu.test(err.stderr || '')) return { exists: false };
      throw new StateStoreError('engine-unavailable', `The ${engine} runtime could not inspect the compute container`);
    }
    let item;
    try { [item] = JSON.parse(stdout); } catch {
      throw new StateStoreError('driver-failed', `The ${engine} runtime returned invalid compute inspection data`);
    }
    if (item?.Config?.Labels?.['aperture.compute.correlation'] !== correlationId) {
      throw new StateStoreError('conflict', 'Compute container name is held by another resource');
    }
    return {
      exists: true, state: item.State?.Running ? 'running' : 'stopped',
      instanceId: name, providerHandle: name, containerId: item.Id,
      workspacePath: '/',
      hasNoMounts: Array.isArray(item.Mounts) && item.Mounts.length === 0,
      ...(immutableImage.test(item.Config?.Image || '') ? { imageDigest: item.Config.Image } : {}),
    };
  }
  function validateCreate(profile) {
    const image = profile.imageDigest ?? profile.image;
    if (typeof image !== 'string' || !immutableImage.test(image)) {
      throw new ComputeCreateNotSentError(new StateStoreError('invalid-input',
        'Autonomous OCI compute requires a locally available image pinned by SHA-256 digest'));
    }
    return image;
  }
  return {
    driverRole: `builtin-oci-${engine}${engine === 'podman' && podmanConnection ? `:${podmanConnection}` : ''}`,
    providerMachineId: machineId,
    lookupByCorrelation,
    validateCreate,
    async verifyCustody({ correlationId, instanceId, workspacePath, leaseId, fenceToken }) {
      if (workspacePath !== '/' || instanceId !== nameFor(correlationId) || !leaseId || !fenceToken) {
        return { workspaceClean: false };
      }
      const current = await lookupByCorrelation({ correlationId });
      if (!current.exists || !current.hasNoMounts || !/^[a-f0-9]{64}$/u.test(current.containerId || '')) {
        return { workspaceClean: false };
      }
      const { stdout } = await command(['diff', current.containerId]);
      return { workspaceClean: typeof stdout === 'string' && !stdout.trim() };
    },
    async stopAttributablePids({ correlationId, instanceId, leaseId, fenceToken, pids }) {
      if (instanceId !== nameFor(correlationId) || !leaseId || !fenceToken
        || !Array.isArray(pids) || !pids.every(pid => Number.isSafeInteger(pid) && pid > 0)) {
        throw new StateStoreError('invalid-input', 'OCI PID verification requires an identified lease and container-local PIDs');
      }
      const current = await lookupByCorrelation({ correlationId });
      if (current.state !== 'running') return;
      if (!/^[a-f0-9]{64}$/u.test(current.containerId || '')) {
        throw new StateStoreError('processes-running', 'Unable to verify OCI processes against a stable container ID');
      }
      try {
        // PID reports alone do not authorize signals. Check the container PID namespace, never the host.
        await command(['exec', current.containerId, 'sh', '-c',
          'test -r /proc/1/stat || exit 73; for pid do test ! -d "/proc/$pid" || exit 72; done',
          'aperture-lease-check', ...pids.map(String)]);
      } catch (err) {
        if (err instanceof StateStoreError) throw err;
        if ((await lookupByCorrelation({ correlationId })).state !== 'running') return;
        throw new StateStoreError('processes-running', err.code === 72
          ? 'A reported OCI process is still present; stop it in the container and retry release'
          : 'Unable to verify that reported OCI processes have exited');
      }
    },
    async create({ profile, correlationId }) {
      const image = validateCreate(profile);
      let name;
      let existing;
      try {
        name = nameFor(correlationId);
        existing = await lookupByCorrelation({ correlationId });
        if (!existing.exists) {
          try {
            await command(['image', 'inspect', image]);
          } catch (err) {
            if (err instanceof StateStoreError) throw err;
            if (/\b(?:no such (?:image|object)|image not known|image not found)\b/iu.test(err.stderr || '')) {
              throw new StateStoreError('image-unavailable', 'Preload the pinned compute image before provisioning');
            }
            throw new StateStoreError('driver-failed', `The ${engine} runtime could not verify the pinned compute image`);
          }
        }
      } catch (err) {
        throw new ComputeCreateNotSentError(err);
      }
      if (existing.state === 'running') return { ...existing, imageDigest: image };
      try {
        if (existing.exists) {
          await command(['start', name], { launch: true });
        } else {
          await command(['run', '--detach', '--pull=never', '--network=none', '--name', name,
            '--label', `aperture.compute.correlation=${correlationId}`, image], { launch: true });
        }
      } catch (err) {
        if (err instanceof StateStoreError) throw err;
        const concurrent = await lookupByCorrelation({ correlationId });
        if (concurrent.state === 'running') return { ...concurrent, imageDigest: image };
        throw new StateStoreError('driver-failed', `The ${engine} runtime could not start the declared compute image`);
      }
      const ready = await lookupByCorrelation({ correlationId });
      if (ready.state !== 'running') throw new StateStoreError('driver-failed', 'The compute container did not stay running');
      return { ...ready, imageDigest: image };
    },
  };
}
