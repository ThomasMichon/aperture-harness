import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { accessSync, chownSync, constants, existsSync, mkdirSync, readFileSync, rmdirSync, statSync, statfsSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { sealLocalBoundaryStopProof } from '../gateway/custody-attestation.mjs';

const CGROUP2_MAGIC = 0x63677270;

export function linuxVenueContainmentOptions(env = process.env) {
  if (process.platform !== 'linux') throw new Error('Writable Venues require Linux cgroup v2 containment');
  const root = env.APERTURE_VENUE_CGROUP_ROOT;
  const uid = Number(env.APERTURE_VENUE_WORKER_UID);
  const gid = Number(env.APERTURE_VENUE_WORKER_GID ?? uid);
  if (!root || !isAbsolute(root) || !Number.isSafeInteger(uid) || uid <= 0 || !Number.isSafeInteger(gid) || gid <= 0) {
    throw new Error('Venue containment requires an absolute APERTURE_VENUE_CGROUP_ROOT and non-root APERTURE_VENUE_WORKER_UID/GID');
  }
  return { root: resolve(root), uid, gid };
}

export function createLinuxVenueProcessBoundary({ root, uid, gid, boundaryId = null, fs = {
  accessSync, chownSync, mkdirSync, readFileSync, rmdirSync, statSync, statfsSync, writeFileSync,
} } = {}) {
  const rootStat = fs.statSync(root);
  if (fs.statfsSync(root).type !== CGROUP2_MAGIC || rootStat.uid === uid || (rootStat.mode & 0o077) !== 0) {
    throw new Error('Venue containment root must be a private delegated cgroup v2 directory inaccessible to the worker UID');
  }
  const rootId = createHash('sha256').update(`${rootStat.dev}:${rootStat.ino}`).digest('hex').slice(0, 16);
  const id = boundaryId ?? `cg-${rootId}-${randomUUID()}`;
  if (!/^cg-[a-f0-9]{16}-[a-f0-9-]{36}$/u.test(id) || !id.startsWith(`cg-${rootId}-`)) {
    throw new Error(`Venue boundary "${id}" does not belong to this delegated cgroup root`);
  }
  const group = join(root, id);
  const procsPath = join(group, 'cgroup.procs');
  const eventsPath = join(group, 'cgroup.events');
  const killPath = join(group, 'cgroup.kill');
  if (!boundaryId) fs.mkdirSync(group);
  let closed = Boolean(boundaryId);
  let removed = false;
  const populated = () => {
    if (removed) return false;
    let raw;
    try { raw = fs.readFileSync(eventsPath, 'utf8'); } catch (err) {
      if (boundaryId && err.code === 'ENOENT') {
        const currentRoot = fs.statSync(root);
        if (currentRoot.dev === rootStat.dev && currentRoot.ino === rootStat.ino) {
          try { fs.statSync(group); } catch (groupError) {
            if (groupError.code === 'ENOENT') {
              removed = true;
              return false;
            }
            throw groupError;
          }
        }
      }
      throw err;
    }
    const m = /^populated ([01])$/mu.exec(raw);
    if (!m) throw new Error(`Cannot read populated status for Venue cgroup "${id}"`);
    return m[1] === '1';
  };
  const getLivePids = () => removed ? [] : fs.readFileSync(procsPath, 'utf8').trim().split(/\s+/u).filter(Boolean).map(Number);
  // Check these interfaces before spawning anything. cgroup.kill also stops writers
  // that fork or start a new process group during shutdown.
  try {
    populated();
    if (!removed) fs.accessSync(killPath, constants.W_OK);
  } catch (err) {
    if (!boundaryId) {
      try { fs.rmdirSync(group); } catch {}
    }
    throw err;
  }
  function containedArgs(command, args) {
    if (closed) throw new Error(`Venue cgroup "${id}" is closed`);
    return ['-ec', 'printf "%s\\n" "$$" > "$1"; uid=$2 gid=$3; shift 3; exec /usr/bin/setpriv --no-new-privs --reuid "$uid" --regid "$gid" --clear-groups --inh-caps=-all --ambient-caps=-all --bounding-set=-all -- "$@"', 'aperture-venue', procsPath, String(uid), String(gid), command, ...args];
  }
  return {
    get boundaryId() { return id; },
    get closed() { return closed; },
    containmentKind: 'cgroup',
    workerIdentity: { uid, gid },
    prepareWorkerDirectory(path) { fs.chownSync(path, uid, gid); },
    getLivePids,
    spawnContained(command, args, opts) {
      return spawn('/bin/sh', containedArgs(command, args), opts);
    },
    createSdkConnection(RuntimeConnection, { runtimePath, baseDirectory, env }) {
      if (closed || !runtimePath || !isAbsolute(runtimePath)) {
        throw new Error('A contained Venue requires an absolute Copilot runtime executable (--runtime-executable)');
      }
      return RuntimeConnection.forSpawnedStdio({
        path: '/bin/sh',
        args: containedArgs(runtimePath, []),
        env,
        baseDirectory,
      });
    },
    assertSdkEnrolled() {
      if (closed || getLivePids().length === 0 || !populated()) {
        throw new Error(`SDK runtime was not enrolled in Venue cgroup "${id}"`);
      }
    },
    async terminateAll({ graceMs = 3000 } = {}) {
      closed = true;
      if (populated()) fs.writeFileSync(killPath, '1');
      if (!await waitForExit(populated, graceMs)) throw new Error(`Venue cgroup "${id}" is still populated`);
    },
    verifyStopped({ containmentToken, authorityIncarnation, processGroupId = id, method = 'process-tree-exit' } = {}) {
      closed = true;
      if (populated()) throw new Error(`Cannot certify stop proof: Venue cgroup "${id}" is still populated`);
      // Removing the empty group also prevents a delayed launcher from joining after verification.
      if (!removed) {
        fs.rmdirSync(group);
        removed = true;
      }
      return sealLocalBoundaryStopProof({
        stopped: true, method, boundaryId: id, containmentToken, authorityIncarnation, processGroupId,
        containmentKind: 'cgroup', pids: [], verifiedBy: 'os-process-boundary', verifiedAt: new Date().toISOString(),
      });
    },
  };
}

/**
 * Probes whether a local OS PID (or POSIX process group when `asProcessGroup: true`) is still alive.
 * Returns `false` strictly when the OS reports `ESRCH` (no such process/group).
 */
export function isOsProcessAlive(pid, { asProcessGroup = false, platform = process.platform } = {}) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  // On POSIX, check BOTH the process group (-pid) AND the direct PID so a live tracked process
  // that is not a group leader can NEVER be falsely certified as stopped!
  const targets = asProcessGroup && platform !== 'win32' ? [-pid, pid] : [pid];
  for (const target of targets) {
    try {
      process.kill(target, 0);
      return true;
    } catch (err) {
      if (err?.code !== 'ESRCH') return true;
    }
  }
  return false;
}

function killWindowsProcessTree(pid, timeoutMs = 3000) {
  return new Promise((resolveKill) => {
    const sysRoot = process.env.SYSTEMROOT || process.env.WINDIR || 'C:\\Windows';
    const taskkill = join(sysRoot, 'System32', 'taskkill.exe');
    let settled = false;
    let timer;
    const finish = (ok, detail = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveKill({ ok, detail });
    };
    let killer;
    try {
      killer = spawn(taskkill, ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        shell: false,
        stdio: 'ignore',
      });
    } catch (err) {
      finish(false, err?.message || String(err));
      return;
    }
    timer = setTimeout(() => {
      try { killer.kill(); } catch {}
      finish(false, `taskkill timed out for PID ${pid}`);
    }, timeoutMs);
    timer.unref();
    killer.once('error', err => finish(false, err?.message || String(err)));
    killer.once('close', code => finish(code === 0, `exit=${code}`));
  });
}

async function waitForExit(checkAlive, maxWaitMs) {
  const deadline = Date.now() + Math.max(50, maxWaitMs);
  while (Date.now() < deadline) {
    if (!checkAlive()) return true;
    await new Promise(r => setTimeout(r, 25));
  }
  return !checkAlive();
}

/**
 * Establishes a real per-Venue OS process containment boundary:
 * - On POSIX, launches each workspace child with `detached: true` so it owns its own OS process
 *   group (`pgid = child.pid`), enabling whole-group termination (`kill(-pgid, SIGTERM/SIGKILL)`)
 *   and whole-group liveness verification (`kill(-pgid, 0)`).
 * - On Windows, tracks every launched child PID and terminates the entire process tree via
 *   `taskkill /PID <pid> /T /F`, verifying `ESRCH` before issuing stop proof.
 * - Never fabricates a stop proof if any member process or descendant group remains alive.
 */
export function createVenueProcessBoundary({
  venueId,
  boundaryId = null,
  platform = process.platform,
  containmentKind = null,
  cgroupProcsPath = null,
  verifyContainmentEmptyFn = null,
  requireEnforcedContainment = true,
  spawnFn = spawn,
  isAliveFn = null,
  killPidFn = null,
} = {}) {
  const safeVenueId = typeof venueId === 'string' && venueId.trim() ? venueId.trim() : 'venue';
  const id = boundaryId || `pb-${safeVenueId}-${randomUUID().slice(0, 8)}`;
  const entries = new Map(); // pid -> { pid, asProcessGroup, child, exited }
  const hasCgroupProcs = typeof cgroupProcsPath === 'string' && cgroupProcsPath.trim().length > 0;
  let closed = false;
  let verifiedTerminated = false;
  let lastTerminationError = null;
  const checkPidAlive = (pid, opts = {}) => (
    typeof isAliveFn === 'function'
      ? Boolean(isAliveFn(pid, opts))
      : isOsProcessAlive(pid, opts)
  );

  function readCgroupLivePids() {
    if (!hasCgroupProcs) return [];
    if (!existsSync(cgroupProcsPath)) {
      throw new Error(`Configured cgroupProcsPath "${cgroupProcsPath}" is missing; cannot verify containment is empty`);
    }
    const raw = readFileSync(cgroupProcsPath, 'utf8');
    const pids = raw.trim().split(/\s+/u).filter(Boolean).map(Number);
    if (pids.some(pid => !Number.isSafeInteger(pid) || pid <= 0)) {
      throw new Error('Cannot verify cgroup containment: invalid PID in cgroup.procs');
    }
    return pids;
  }

  function isProcessGroupLeader(pid) {
    if (platform === 'win32') return false;
    if (typeof isAliveFn === 'function') return Boolean(isAliveFn(pid, { asProcessGroup: true, platform }));
    try {
      process.kill(-pid, 0);
      return true;
    } catch (err) {
      return err?.code !== 'ESRCH';
    }
  }

  let containmentUnverifiedReason = null;

  function markContainmentUnverified(reason) {
    containmentUnverifiedReason = String(reason || 'containment-unverified');
  }

  function registerPid(pid, { asProcessGroup = platform !== 'win32', child = null } = {}) {
    if (closed) throw new Error(`Process boundary "${id}" is closed/fenced; refusing to register a process`);
    if (!Number.isInteger(pid) || pid <= 0) {
      throw new Error(`Invalid PID for process boundary "${id}": ${String(pid)}`);
    }
    const wantGroup = Boolean(asProcessGroup && platform !== 'win32');
    // On POSIX, refuse registering a non-group-leader PID as a process-group boundary so
    // whole-tree termination can NEVER falsely certify stopped while descendants survive!
    if (wantGroup && !isProcessGroupLeader(pid)) {
      throw new Error(
        `Cannot register PID ${pid} as a POSIX process-group boundary "${id}": process is not a process-group leader (launch detached via spawnContained)`,
      );
    }
    const rec = { pid, asProcessGroup: wantGroup, child, exited: false };
    entries.set(pid, rec);
    verifiedTerminated = false;
    if (child && typeof child.once === 'function') {
      child.once('exit', () => { rec.exited = true; });
    }
    return rec;
  }

  function spawnContained(command, args = [], opts = {}) {
    if (closed) {
      throw new Error(`Process boundary "${id}" is closed/fenced; refusing to spawn "${command}"`);
    }
    const spawnOpts = {
      ...opts,
      windowsHide: true,
      ...(platform !== 'win32' ? { detached: true } : {}),
    };
    const child = spawnFn(command, args, spawnOpts);
    if (Number.isInteger(child.pid) && child.pid > 0) {
      registerPid(child.pid, { asProcessGroup: platform !== 'win32', child });
    }
    return child;
  }

  function getLivePids() {
    const live = new Set();
    for (const rec of entries.values()) {
      if (checkPidAlive(rec.pid, { asProcessGroup: rec.asProcessGroup, platform })) {
        live.add(rec.pid);
      }
    }
    for (const cgPid of readCgroupLivePids()) live.add(cgPid);
    return [...live];
  }

  async function terminateAll({ graceMs = 1500 } = {}) {
    closed = true;
    // Reuse verified shutdown state on idempotent repeat calls (e.g. dispose() followed by releaseWorkspaceCustody())
    // so Windows taskkill is not re-invoked against already-exited PIDs!
    if (verifiedTerminated && !lastTerminationError) {
      if (typeof verifyContainmentEmptyFn === 'function') {
        const empty = Boolean(await verifyContainmentEmptyFn());
        if (!empty) {
          lastTerminationError = `Enforced containment boundary "${id}" is no longer empty`;
          verifiedTerminated = false;
          throw new Error(lastTerminationError);
        }
      }
      const stillLive = getLivePids();
      if (stillLive.length === 0) {
        return { stopped: true, boundaryId: id, pids: [...entries.keys()], livePids: [] };
      }
      verifiedTerminated = false;
    }
    lastTerminationError = null;
    const errors = [];

    for (const rec of [...entries.values()]) {
      if (typeof killPidFn === 'function') {
        await killPidFn(rec.pid, { asProcessGroup: rec.asProcessGroup, platform, graceMs });
        const dead = await waitForExit(() => checkPidAlive(rec.pid, { asProcessGroup: rec.asProcessGroup, platform }), graceMs);
        if (!dead) errors.push(`PID ${rec.pid} remained alive after process-boundary termination`);
      } else if (platform === 'win32') {
        // Always invoke taskkill /T /F on Windows even if the root PID already exited so surviving descendants
        // are killed, and NEVER mask a non-zero taskkill failure merely because the root PID exited!
        const res = await killWindowsProcessTree(rec.pid, Math.max(1000, graceMs));
        if (!res.ok) {
          if (checkPidAlive(rec.pid, { asProcessGroup: false, platform })) {
            try { process.kill(rec.pid, 'SIGKILL'); } catch {}
          }
          // Only treat non-zero taskkill as benign when an enforced containment boundary (Job Object / container)
          // independently verifies zero surviving descendants.
          const containmentConfirmed = typeof verifyContainmentEmptyFn === 'function'
            ? Boolean(await verifyContainmentEmptyFn())
            : false;
          if (!containmentConfirmed) {
            errors.push(`Windows process-tree termination failed for PID ${rec.pid} (${res.detail || 'unknown error'}) without verified empty containment`);
          }
        }
        const dead = await waitForExit(() => checkPidAlive(rec.pid, { asProcessGroup: false, platform }), graceMs);
        if (!dead) errors.push(`PID ${rec.pid} remained alive after Windows process-tree termination`);
      } else {
        const targets = new Set(rec.asProcessGroup ? [-rec.pid, rec.pid] : [rec.pid]);
        for (const cgPid of readCgroupLivePids()) targets.add(cgPid);
        const anyAlive = [...targets].some(t => (
          t < 0
            ? checkPidAlive(-t, { asProcessGroup: true, platform })
            : checkPidAlive(t, { asProcessGroup: false, platform })
        ));
        if (!anyAlive) continue;
        for (const target of targets) {
          try { process.kill(target, 'SIGTERM'); } catch (err) {
            if (err?.code !== 'ESRCH') errors.push(`SIGTERM(${target}) failed: ${err?.message || err}`);
          }
        }
        const exitedGracefully = await waitForExit(
          () => checkPidAlive(rec.pid, { asProcessGroup: rec.asProcessGroup, platform }) || readCgroupLivePids().length > 0,
          graceMs,
        );
        if (!exitedGracefully) {
          for (const cgPid of readCgroupLivePids()) targets.add(cgPid);
          for (const target of targets) {
            try { process.kill(target, 'SIGKILL'); } catch (err) {
              if (err?.code !== 'ESRCH') errors.push(`SIGKILL(${target}) failed: ${err?.message || err}`);
            }
          }
          const killed = await waitForExit(
            () => checkPidAlive(rec.pid, { asProcessGroup: rec.asProcessGroup, platform }) || readCgroupLivePids().length > 0,
            Math.max(500, Math.floor(graceMs / 2)),
          );
          if (!killed) errors.push(`Process boundary member ${rec.pid} remained alive after SIGKILL`);
        }
      }
    }

    if (typeof verifyContainmentEmptyFn === 'function') {
      const empty = Boolean(await verifyContainmentEmptyFn());
      if (!empty) {
        errors.push(`Enforced containment boundary "${id}" is not empty after termination`);
      }
    }

    const stillAlive = getLivePids();
    if (stillAlive.length > 0 || errors.length > 0) {
      const msg = errors.length > 0
        ? errors.join('; ')
        : `Process boundary "${id}" still has live PIDs: ${stillAlive.join(', ')}`;
      lastTerminationError = msg;
      verifiedTerminated = false;
      throw new Error(msg);
    }
    verifiedTerminated = true;
    return {
      stopped: true,
      boundaryId: id,
      pids: [...entries.keys()],
      livePids: [],
    };
  }

  function verifyStopped({
    containmentToken,
    authorityIncarnation,
    processGroupId = id,
    method = 'process-tree-exit',
  } = {}) {
    closed = true;
    if (containmentUnverifiedReason) {
      throw new Error(`Cannot certify stop proof for "${id}": ${containmentUnverifiedReason}`);
    }
    if (lastTerminationError) {
      throw new Error(`Cannot certify stop proof for "${id}": ${lastTerminationError}`);
    }
    const enforcedBoundary = Boolean(
      hasCgroupProcs
      || typeof verifyContainmentEmptyFn === 'function',
    );
    if ((boundaryId || (requireEnforcedContainment && entries.size > 0)) && !enforcedBoundary) {
      throw new Error(`Cannot certify stop proof for "${id}": verifiable enforced containment (cgroupProcsPath or verifyContainmentEmptyFn) is required to rule out detached descendants`);
    }
    const live = getLivePids();
    if (live.length > 0) {
      throw new Error(`Cannot certify stop proof for "${id}": live PIDs still running (${live.join(', ')})`);
    }
    if (typeof verifyContainmentEmptyFn === 'function') {
      const empty = verifyContainmentEmptyFn();
      if (empty !== true) {
        throw new Error(`Cannot certify stop proof for "${id}": enforced containment boundary is not verified empty`);
      }
    }
    return sealLocalBoundaryStopProof({
      stopped: true,
      method,
      boundaryId: id,
      containmentToken,
      authorityIncarnation,
      processGroupId,
      containmentKind: containmentKind || (hasCgroupProcs ? 'cgroup' : 'process-group'),
      pids: [...entries.keys()],
      verifiedBy: 'os-process-boundary',
      verifiedAt: new Date().toISOString(),
    });
  }

  return {
    get boundaryId() { return id; },
    get closed() { return closed; },
    markContainmentUnverified,
    registerPid,
    spawnContained,
    getLivePids,
    terminateAll,
    verifyStopped,
  };
}
