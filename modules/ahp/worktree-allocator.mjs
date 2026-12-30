import { createHash, randomUUID } from 'node:crypto';
import { venueProjectionOptions } from './venue-tool-muxer.mjs';
import {
  chownSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { homedir, hostname, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { computeWorktreeBranch } from '../gateway/autonomous-compute.mjs';
import { buildCleanGitEnv } from '../gateway/git-env.mjs';
import { assertValidVenuePrefix } from '../gateway/state-ahp.mjs';
import { assertCustodyOperatorId, normalizeResourceKey, openResourceFence } from '../gateway/resource-fence.mjs';
import { createNdjsonLineParser, StateStoreError } from '../gateway/state-store.mjs';
import { MAX_VENUE_FILE_REQUEST_BYTES } from '../gateway/venue-file-contract.mjs';
import { assertWorkspaceGitConfigSafe } from '../gateway/write-broker.mjs';
import { disposeCleanWorktree, verifyWorktreeTrueClean } from '../gateway/worktree-clean-disposal.mjs';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { generateApertureCodename, isApertureCodename } from './codenames.mjs';
import { createVenueProcessBoundary } from './process-boundary.mjs';

const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/u;
const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/u;
const HOST_WORKSPACE_LOCK_SCHEMA_VERSION = 1;
const HOST_WORKSPACE_LOCK_FILENAME = /^[a-f0-9]{32}\.lock$/u;
const SUPERVISOR_GUARD_FILENAME = /^\.supervisor-([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.sqlite$/u;

export { buildCleanGitEnv };

// Resolves the `git` binary even when invoked under Switchframe's sanitized `suite-cmd` PATH.
export function resolveGitExecutable({
  env = process.env,
  platform = process.platform,
  homeDir = homedir(),
  fileExists = existsSync,
} = {}) {
  const pathSep = platform === 'win32' ? ';' : ':';
  const exeName = platform === 'win32' ? 'git.exe' : 'git';
  const searchDirs = [];
  for (const dir of String(env.PATH || env.Path || '').split(pathSep)) {
    const clean = dir.trim().replace(/^"|"$/gu, '');
    if (clean) searchDirs.push(clean);
  }
  if (platform === 'win32') {
    const progFiles = env.ProgramFiles || env.PROGRAMFILES || join(env.SystemDrive || 'C:', 'Program Files');
    const progFiles86 = env['ProgramFiles(x86)'] || join(env.SystemDrive || 'C:', 'Program Files (x86)');
    const localAppData = env.LOCALAPPDATA || join(homeDir, 'AppData', 'Local');
    searchDirs.push(
      join(progFiles, 'Git', 'cmd'),
      join(progFiles, 'Git', 'bin'),
      join(progFiles86, 'Git', 'cmd'),
      join(localAppData, 'Programs', 'Git', 'cmd'),
    );
  } else {
    searchDirs.push('/usr/bin', '/usr/local/bin', '/opt/homebrew/bin');
  }
  const seen = new Set();
  for (const dir of searchDirs) {
    const norm = platform === 'win32' ? dir.toLowerCase() : dir;
    if (seen.has(norm)) continue;
    seen.add(norm);
    const candidate = join(dir, exeName);
    if (fileExists(candidate)) return candidate;
  }
  return 'git';
}

export function sanitizeSlug(input, fallback = 'repo') {
  const raw = String(input || '').trim().toLowerCase().replace(/[^a-z0-9]+/gu, '-').replace(/^-+|-+$/gu, '');
  const trimmed = raw.slice(0, 40) || fallback;
  return SAFE_SLUG_RE.test(trimmed) ? trimmed : fallback;
}

export function deriveVenuePrefix(input, fallback = 'venue') {
  const base = String(input || '').trim().toLowerCase().split('/').pop() || fallback;
  let candidate = base.replace(/[^a-z0-9]+/gu, '_').replace(/^_+|_+$/gu, '');
  if (!candidate || !/^[a-z]/u.test(candidate)) candidate = `v_${candidate || fallback}`;
  candidate = candidate.slice(0, 32).replace(/_+$/gu, '');
  if (candidate.length < 2) candidate = `${candidate}_wt`;
  return assertValidVenuePrefix(candidate, StateStoreError);
}

export function assertValidGitBranch(branch) {
  if (typeof branch !== 'string' || !SAFE_BRANCH_RE.test(branch) || branch.includes('..') || branch.endsWith('/') || branch.endsWith('.lock')) {
    throw new StateStoreError('invalid-input', `Invalid Git branch name: "${String(branch)}"`);
  }
  return branch;
}

export function assertContainedPath(rootDir, targetPath) {
  const absRoot = resolve(rootDir);
  const absTarget = resolve(targetPath);
  const rel = relative(absRoot, absTarget);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new StateStoreError('invalid-input', `Worktree destination "${absTarget}" escapes configured root "${absRoot}"`);
  }
  return absTarget;
}

export function defaultGitRunner(args, { cwd = null, timeoutMs = 30_000, workerIdentity = null, processBoundary = null } = {}) {
  const gitExe = resolveGitExecutable();
  const extraPath = gitExe !== 'git' ? [dirname(gitExe)] : [];
  return new Promise(resolveGit => {
    const boundary = processBoundary || createVenueProcessBoundary({ venueId: 'allocator-git' });
    const child = boundary.spawnContained(gitExe, args, {
      ...(cwd ? { cwd } : {}),
      ...(!processBoundary && workerIdentity ? workerIdentity : {}),
      env: buildCleanGitEnv(process.env, { extraPath }),
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const outChunks = [];
    const errChunks = [];
    let settled = false;
    let timedOut = false;
    const finish = val => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveGit(val);
    };
    const capture = (status, error) => ({
      status, stdout: Buffer.concat(outChunks).toString('utf8'), stderr: Buffer.concat(errChunks).toString('utf8'), error,
    });
    const timer = setTimeout(async () => {
      timedOut = true;
      let stopError;
      try { await boundary.terminateAll(); } catch (err) { stopError = err; }
      // Pipes can remain open even when the tracked process has exited.
      child.stdout.destroy();
      child.stderr.destroy();
      const reason = `git timed out after ${timeoutMs}ms`;
      if (stopError) {
        finish({ ...capture(1, `${reason}; process termination failed: ${stopError.message}`), timedOut: true, terminationUnverified: true });
      } else {
        finish({ ...capture(1, reason), timedOut: true });
      }
    }, timeoutMs);
    timer.unref();
    child.stdout.on('data', chunk => outChunks.push(chunk));
    child.stderr.on('data', chunk => errChunks.push(chunk));
    child.once('error', err => {
      if (!timedOut && !child.pid) finish({ status: 1, stdout: '', stderr: '', error: err.message });
    });
    child.once('close', code => {
      if (!timedOut) finish(capture(code ?? 1, null));
    });
  });
}

export function isRunningInOciContainer() {
  return ['podman', 'oci', 'docker'].includes(process.env.container)
    || existsSync('/run/.containerenv') || existsSync('/.dockerenv');
}

export function resolveHostFenceDir({
  configured = process.env.APERTURE_HOST_FENCE_DIR,
  container = isRunningInOciContainer(),
  readMounts = () => readFileSync('/proc/self/mountinfo', 'utf8'),
  canonicalize = realpathSync,
} = {}) {
  if (!configured?.trim()) {
    if (container) throw new Error('OCI Venue requires a shared host custody mount (--host-fence-dir or APERTURE_HOST_FENCE_DIR)');
    return join(homedir(), '.aperture', 'host-custody-locks');
  }
  const dir = resolve(configured.trim());
  if (!container) return dir;
  const canonical = canonicalize(dir);
  const mounts = readMounts().split('\n').map(line =>
    line.split(' ')[4]?.replace(/\\([0-7]{3})/gu, (_, octal) => String.fromCharCode(Number.parseInt(octal, 8))));
  if (!mounts.includes(canonical)) throw new Error('OCI host custody directory must be a dedicated shared host mount');
  return canonical;
}

export function defaultVenueCustodyPath(hostFenceDir, authorityId) {
  if (typeof authorityId !== 'string' || !authorityId.trim()) {
    throw new Error('Venue custody requires a stable Gateway authority identity');
  }
  const scope = createHash('sha256').update(authorityId).digest('hex').slice(0, 32);
  return join(hostFenceDir, `custody-${scope}.sqlite`);
}

function hostLockTarget(resourceKey) {
  const raw = String(resourceKey || '');
  const c1 = raw.indexOf(':');
  const c2 = c1 !== -1 ? raw.indexOf(':', c1 + 1) : -1;
  if (c1 !== -1 && c2 !== -1) {
    return { kind: raw.slice(0, c1).toLowerCase(), target: raw.slice(c2 + 1) };
  }
  return { kind: 'workspace', target: raw };
}

function physicalDirectoryId(path) {
  const st = statSync(path, { bigint: true });
  if (!st.isDirectory() || st.ino === 0n) throw new Error('Workspace identity requires a directory with a file ID');
  return `${st.dev}:${st.ino}`;
}

function deriveHostPhysicalLockKey(resourceKey) {
  const { kind, target } = hostLockTarget(resourceKey);
  if (target && existsSync(target)) {
    try {
      return `${kind}:fs:${physicalDirectoryId(target)}`;
    } catch {}
  }
  return `${kind}:${process.platform === 'win32' ? target.toLowerCase() : target}`;
}

function containsFsPath(parent, child) {
  return parent === child || child.startsWith(parent.endsWith('/') ? parent : `${parent}/`);
}

function decodeMountPath(path) {
  return path.replace(/\\([0-7]{3})/gu, (_, octal) => String.fromCharCode(Number.parseInt(octal, 8)));
}

export function workspaceMountRoots(realPath, mountInfo) {
  const mounts = mountInfo.trim().split('\n').map(line => {
    const [, , fs, root, location] = line.split(' ');
    return { fs, root: root && decodeMountPath(root), location: location && decodeMountPath(location) };
  }).filter(m => m.location && m.root && m.fs);
  const covering = mounts.filter(m => containsFsPath(m.location, realPath))
    .sort((a, b) => a.location.length - b.location.length).at(-1);
  if (!covering) throw new Error('Workspace has no known mount identity');
  const suffix = realPath.slice(covering.location.length).replace(/^\/+/u, '');
  return [
    { fs: covering.fs, path: `${covering.root.replace(/\/$/u, '')}/${suffix}`.replace(/\/$/u, '') || '/' },
    ...mounts.filter(m => m.location !== realPath && containsFsPath(realPath, m.location))
      .map(m => ({ fs: m.fs, path: m.root })),
  ];
}

export function resolveWorkspaceLocation(path) {
  try { return { path: realpathSync(path), existing: true }; }
  catch (err) {
    if (err.code !== 'ENOENT' || dirname(path) === path) throw err;
    // An unresolved link is not a directory that the allocator may create through.
    if (lstatSync(path, { throwIfNoEntry: false })) throw err;
    const parent = resolveWorkspaceLocation(dirname(path));
    return { path: join(parent.path, basename(path)), existing: false };
  }
}

function workspaceLockFootprint(resourceKey, { allowMissing = false } = {}) {
  const target = hostLockTarget(resourceKey).target;
  const location = allowMissing ? resolveWorkspaceLocation(target) : { path: realpathSync(target), existing: true };
  const realPath = location.path;
  const dirs = [];
  for (let path = realPath; ; path = dirname(path)) {
    if (location.existing || existsSync(path)) dirs.push(physicalDirectoryId(path));
    if (dirname(path) === path) break;
  }
  const mountRoots = process.platform === 'linux' ? workspaceMountRoots(realPath, readFileSync('/proc/self/mountinfo', 'utf8')) : [];
  return {
    dirId: location.existing ? dirs[0] : null,
    ancestorIds: location.existing ? dirs.slice(1) : dirs,
    mountRoots,
    ...(process.platform !== 'linux' ? {
      resolvedPath: process.platform === 'win32' ? realPath.replaceAll('\\', '/').toLowerCase() : realPath,
    } : {}),
  };
}

function workspaceLocksOverlap(a, b) {
  return (a.dirId && a.dirId === b.dirId) || a.ancestorIds.includes(b.dirId) || b.ancestorIds.includes(a.dirId)
    || (a.resolvedPath && b.resolvedPath
      && (containsFsPath(a.resolvedPath, b.resolvedPath) || containsFsPath(b.resolvedPath, a.resolvedPath)))
    || a.mountRoots.some(x => b.mountRoots.some(y => x.fs === y.fs
      && (containsFsPath(x.path, y.path) || containsFsPath(y.path, x.path))));
}

/**
 * Shared host-wide exclusive workspace lock manager used by BOTH `createWorktreeAllocator()`
 * and standalone `aperture ahp venue` so separate custody DBs on the same host can never
 * launch concurrent writers against the same canonical workspace!
 */
export function createHostWorkspaceLockManager({
  hostFenceDir = null,
  machineId = hostname(),
  renameLock = renameSync,
} = {}) {
  const resolvedHostFenceDir = resolve(hostFenceDir || resolveHostFenceDir());
  const heldHostLocks = new Map(); // resourceKey -> { lockPath, ownerId, containmentToken }
  const reservationGuards = new Map();
  const supervisorId = randomUUID();
  let supervisorGuard = null;
  let supervisorClosed = false;

  function supervisorPath(id) {
    return join(resolvedHostFenceDir, `.supervisor-${id}.sqlite`);
  }

  function ownSupervisorGuard() {
    if (supervisorClosed) throw new Error('Workspace supervisor ownership is closed');
    if (!supervisorGuard) {
      reclaimStoppedSupervisorGuards();
      supervisorGuard = tryFileGuard(supervisorPath(supervisorId));
    }
    if (!supervisorGuard) throw new Error('Unable to acquire workspace supervisor ownership');
  }

  function assertSupervisorStopped(id, { managedLocally = false } = {}) {
    if (managedLocally && id === supervisorId && supervisorGuard) return;
    if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/u.test(id) || !existsSync(supervisorPath(id))) {
      throw new StateStoreError('custody-conflict', 'Workspace lock has no verifiable supervisor ownership guard');
    }
    const probe = tryFileGuard(supervisorPath(id));
    if (!probe) throw new StateStoreError('custody-conflict', 'Workspace lock supervisor is still active');
    probe.close();
  }

  function close() {
    if (supervisorClosed) return;
    supervisorClosed = true;
    supervisorGuard?.close();
    supervisorGuard = null;
    for (const guard of reservationGuards.values()) guard.close();
    reservationGuards.clear();
    if (existsSync(resolvedHostFenceDir)) {
      // A subsequent supervisor can retry housekeeping if the directory is unavailable.
      try { withLockMutationGuard(reclaimStoppedSupervisorGuards); } catch {}
    }
  }

  function hostLockPathFor(resourceKey) {
    const physicalKey = deriveHostPhysicalLockKey(resourceKey);
    const hash = createHash('sha256').update(physicalKey, 'utf8').digest('hex').slice(0, 32);
    return join(resolvedHostFenceDir, `${hash}.lock`);
  }

  function readHostLock(lockPath) {
    if (!existsSync(lockPath)) return { exists: false, holder: null };
    let holder;
    try {
      holder = JSON.parse(readFileSync(lockPath, 'utf8'));
    } catch {
      return { exists: true, holder: null };
    }
    if (!holder || typeof holder !== 'object' || Array.isArray(holder)) return { exists: true, holder: null };
    for (const record of [holder, holder.pendingTransfer?.previous, holder.pendingTransfer?.next]) {
      // Unversioned records from earlier supervisors use the v1 layout.
      if (record && Object.hasOwn(record, 'schemaVersion') && record.schemaVersion !== HOST_WORKSPACE_LOCK_SCHEMA_VERSION) {
        throw new StateStoreError('custody-conflict', `Unsupported host workspace lock schemaVersion in "${basename(lockPath)}"`);
      }
    }
    return { exists: true, holder };
  }

  // All supervisor guard creation and probing use the same mutation lock as reclamation.
  function reclaimStoppedSupervisorGuards() {
    const files = readdirSync(resolvedHostFenceDir, { withFileTypes: true });
    const candidates = files.filter(file => file.isFile() && SUPERVISOR_GUARD_FILENAME.test(file.name));
    if (!candidates.length) return;
    const referenced = new Set();
    for (const file of files) {
      if (!HOST_WORKSPACE_LOCK_FILENAME.test(file.name)) continue;
      if (!file.isFile()) return;
      let holder;
      try { ({ holder } = readHostLock(join(resolvedHostFenceDir, file.name))); }
      catch { return; }
      if (!holder) return;
      for (const record of [holder, holder.pendingTransfer?.previous, holder.pendingTransfer?.next]) {
        if (record?.supervisorId) referenced.add(record.supervisorId);
      }
    }
    for (const { name } of candidates) {
      if (referenced.has(SUPERVISOR_GUARD_FILENAME.exec(name)[1])) continue;
      const path = join(resolvedHostFenceDir, name);
      try {
        const probe = tryFileGuard(path);
        if (!probe) continue;
        probe.close();
        rmSync(path, { force: true });
      } catch { /* Keep guards that cannot be positively checked and removed. */ }
    }
  }

  function findRecordedHostLock(resourceKey, matches) {
    const currentPath = hostLockPathFor(resourceKey);
    const found = readHostLock(currentPath);
    if (matches(found.holder)) return { ...found, lockPath: currentPath };
    // Cleanup may remove the workspace before the supervisor releases the lock.
    // In that case we cannot recompute the original device/inode-based name.
    if (existsSync(resolvedHostFenceDir)) {
      for (const filename of readdirSync(resolvedHostFenceDir)) {
        if (!HOST_WORKSPACE_LOCK_FILENAME.test(filename)) continue;
        const lockPath = join(resolvedHostFenceDir, filename);
        if (lockPath === currentPath) continue;
        const original = readHostLock(lockPath);
        if (matches(original.holder)) return { ...original, lockPath };
      }
    }
    return { ...found, lockPath: currentPath };
  }

  function withLockMutationGuard(fn) {
    mkdirSync(resolvedHostFenceDir, { recursive: true, mode: 0o700 });
    // An OS-backed SQLite writer lock is released on process exit, even if the lockfile
    // mutation was interrupted.
    const guard = new DatabaseSync(join(resolvedHostFenceDir, '.lock-mutations.sqlite'));
    try {
      guard.exec('PRAGMA busy_timeout = 5000; BEGIN EXCLUSIVE');
      const result = fn();
      guard.exec('COMMIT');
      return result;
    } finally {
      guard.close();
    }
  }

  function writeLock(lockPath, holder) {
    const next = `${lockPath}.${randomUUID()}.new`;
    try {
      writeFileSync(next, JSON.stringify({ ...holder, schemaVersion: HOST_WORKSPACE_LOCK_SCHEMA_VERSION }), { flag: 'wx', mode: 0o600, flush: true });
      renameLock(next, lockPath);
    } finally {
      rmSync(next, { force: true });
    }
  }

  // Both acquisition and takeover run this scan under the same cross-process SQLite guard.
  function assertNoOverlap(lockPath, resourceKey, { replacing = false, reservationPath = null, allowMissing = false } = {}) {
    const footprint = workspaceLockFootprint(resourceKey, { allowMissing });
    for (const filename of readdirSync(resolvedHostFenceDir)) {
      if (!HOST_WORKSPACE_LOCK_FILENAME.test(filename)) continue;
      const path = join(resolvedHostFenceDir, filename);
      if (path === reservationPath) continue;
      if (replacing && path === lockPath) continue;
      const { holder } = readHostLock(path);
      const candidates = holder?.pendingTransfer ? [holder.pendingTransfer.previous, holder.pendingTransfer.next].filter(Boolean) : [holder];
      for (const entry of candidates) {
        let other = entry?.footprint;
        if (!other && entry?.resourceKey && hostLockPathFor(entry.resourceKey) === path) {
          // Upgrade a legacy lock only when its stored path resolves to its original identity here.
          try { other = workspaceLockFootprint(entry.resourceKey); } catch {}
        }
        if (path === lockPath || !other || workspaceLocksOverlap(footprint, other)) {
          throw new StateStoreError('custody-conflict', `Workspace "${resourceKey}" overlaps a workspace already exclusively held on this host by "${entry?.ownerId ?? 'unsettled'}"`);
        }
      }
    }
    return footprint;
  }

  function tryFileGuard(path) {
    const guard = new DatabaseSync(path);
    try {
      guard.exec('PRAGMA busy_timeout = 0; BEGIN EXCLUSIVE');
      return guard;
    } catch (err) {
      guard.close();
      if (err.errcode === 5 || err.errcode === 6) return null;
      throw err;
    }
  }

  function reserve(resourceKey, ownerId, boundaryId = null, { heldCustodyToken = null } = {}) {
    const token = randomUUID();
    const lockPath = join(resolvedHostFenceDir, `${token.replaceAll('-', '')}.lock`);
    return withLockMutationGuard(() => {
      let heldPath = null;
      if (heldCustodyToken) {
        const held = heldHostLocks.get(resourceKey);
        if (!held || held.ownerId !== ownerId || held.containmentToken !== heldCustodyToken
            || readHostLock(held.lockPath).holder?.containmentToken !== heldCustodyToken) {
          throw new StateStoreError('custody-conflict', 'Cannot reserve disposal without the matching workspace custody');
        }
        heldPath = held.lockPath;
      }
      const footprint = assertNoOverlap(lockPath, resourceKey, { allowMissing: true, reservationPath: heldPath });
      const guardPath = `${lockPath}.supervisor.sqlite`;
      const guard = tryFileGuard(guardPath);
      if (!guard) throw new StateStoreError('custody-conflict', 'Workspace reservation supervisor lock is held');
      try {
        writeLock(lockPath, { resourceKey, ownerId, footprint, reservationToken: token, boundaryId });
        reservationGuards.set(token, guard);
      } catch (err) {
        guard.close();
        if (!lstatSync(lockPath, { throwIfNoEntry: false })) {
          for (const suffix of ['', '-wal', '-shm', '-journal']) rmSync(`${guardPath}${suffix}`, { force: true });
        }
        throw err;
      }
      return { resourceKey, lockPath, token };
    });
  }

  function updateReservationBoundary(reservation, boundaryId) {
    return withLockMutationGuard(() => {
      const { holder } = readHostLock(reservation.lockPath);
      if (!reservationGuards.has(reservation.token) || holder?.reservationToken !== reservation.token) {
        throw new StateStoreError('custody-conflict', 'Cannot update the boundary for a reservation no longer held');
      }
      writeLock(reservation.lockPath, { ...holder, boundaryId });
    });
  }

  function releaseReservation(reservation, { settled = true } = {}) {
    if (!reservation) return;
    const guard = reservationGuards.get(reservation.token);
    if (!guard) return;
    withLockMutationGuard(() => {
      try {
        if (settled && readHostLock(reservation.lockPath).holder?.reservationToken === reservation.token) {
          rmSync(reservation.lockPath, { force: true });
        } else {
          settled = false;
        }
      } finally {
        guard.close();
        reservationGuards.delete(reservation.token);
      }
      if (settled) rmSync(`${reservation.lockPath}.supervisor.sqlite`, { force: true });
    });
  }

  async function recoverReservations(resourceKey, recoverBoundary) {
    if (!recoverBoundary) return;
    const footprint = workspaceLockFootprint(resourceKey, { allowMissing: true });
    const candidates = withLockMutationGuard(() => readdirSync(resolvedHostFenceDir)
      .filter(name => HOST_WORKSPACE_LOCK_FILENAME.test(name))
      .map(name => join(resolvedHostFenceDir, name))
      .filter(path => {
        const record = readHostLock(path).holder;
        return record?.reservationToken && record.boundaryId && record.footprint
          && workspaceLocksOverlap(footprint, record.footprint);
      }));
    for (const path of candidates) {
      const claim = withLockMutationGuard(() => {
        const record = readHostLock(path).holder;
        if (!record?.reservationToken || !record.boundaryId || reservationGuards.has(record.reservationToken)
            || !existsSync(`${path}.supervisor.sqlite`)) return null;
        const guard = tryFileGuard(`${path}.supervisor.sqlite`);
        return guard ? { record, guard } : null;
      });
      if (!claim) continue;
      let stopped = false;
      try {
        const boundary = recoverBoundary(claim.record.boundaryId);
        if (boundary.boundaryId !== claim.record.boundaryId) throw new Error('Reservation containment identity does not match');
        await boundary.terminateAll();
        stopped = boundary.verifyStopped().stopped === true;
      } finally {
        withLockMutationGuard(() => {
          try {
            if (stopped && readHostLock(path).holder?.reservationToken === claim.record.reservationToken) rmSync(path, { force: true });
            else stopped = false;
          } finally { claim.guard.close(); }
          if (stopped) rmSync(`${path}.supervisor.sqlite`, { force: true });
        });
      }
    }
  }

  function acquire(resourceKey, ownerId, containmentToken, { reservation = null } = {}) {
    mkdirSync(resolvedHostFenceDir, { recursive: true, mode: 0o700 });
    const lockPath = hostLockPathFor(resourceKey);
    return withLockMutationGuard(() => {
      if (reservation && (reservation.resourceKey !== resourceKey
          || readHostLock(reservation.lockPath).holder?.reservationToken !== reservation.token)) {
        throw new StateStoreError('custody-conflict', 'Workspace no longer matches its provisioning reservation');
      }
      const footprint = assertNoOverlap(lockPath, resourceKey, { reservationPath: reservation?.lockPath });
      ownSupervisorGuard();
      writeLock(lockPath, {
        supervisorId,
        machineId,
        resourceKey,
        ownerId,
        containmentToken,
        footprint,
        acquiredAt: new Date().toISOString(),
      });
      heldHostLocks.set(resourceKey, { lockPath, ownerId, containmentToken });
      return lockPath;
    });
  }

  function assertTransferAllowedUnderGuard(resourceKey, oldToken, { managedLocally = false, inspectOnly = false } = {}) {
    const { exists, holder, lockPath } = findRecordedHostLock(resourceKey,
      row => row?.resourceKey === resourceKey && row.containmentToken === oldToken);
    if (!exists) return { exists: false, lockPath, holder: null };
    if (!holder || typeof holder.containmentToken !== 'string' || !holder.containmentToken) {
      throw new StateStoreError(
        'custody-conflict',
        `Cannot transfer host workspace lock for "${resourceKey}": existing lockfile is unreadable or unsettled`,
      );
    }
    if (!oldToken || holder.containmentToken !== oldToken) {
      throw new StateStoreError(
        'custody-conflict',
        `Cannot transfer host workspace lock for "${resourceKey}": containmentToken mismatch with active host lock holder "${holder.ownerId ?? 'unknown'}"`,
      );
    }
    if (!inspectOnly) assertSupervisorStopped(holder.supervisorId, { managedLocally });
    return { exists: true, lockPath, holder };
  }

  function assertTransferAllowed(resourceKey, oldToken, opts = {}) {
    const inspect = () => assertTransferAllowedUnderGuard(resourceKey, oldToken, opts);
    return opts.inspectOnly ? inspect() : withLockMutationGuard(inspect);
  }

  function stageTransfer(resourceKey, oldToken, newOwnerId, newToken, { managedLocally = false, scope } = {}) {
    if (!scope) throw new StateStoreError('custody-conflict', 'Host lock transfer requires a durable custody store identity');
    mkdirSync(resolvedHostFenceDir, { recursive: true, mode: 0o700 });
    const lockPath = hostLockPathFor(resourceKey);
    return withLockMutationGuard(() => {
      const { holder } = assertTransferAllowedUnderGuard(resourceKey, oldToken, { managedLocally });
      const footprint = assertNoOverlap(lockPath, resourceKey, { replacing: Boolean(holder) });
      ownSupervisorGuard();
      const next = {
        ...holder,
        schemaVersion: HOST_WORKSPACE_LOCK_SCHEMA_VERSION,
        supervisorId,
        machineId,
        resourceKey,
        ownerId: newOwnerId,
        containmentToken: newToken,
        footprint,
        transferredFrom: oldToken || null,
        acquiredAt: new Date().toISOString(),
      };
      writeLock(lockPath, { pendingTransfer: { scope, previous: holder, next } });
    });
  }

  function settleTransfer(resourceKey, scope, readCustody) {
    return withLockMutationGuard(() => {
      const { holder: stored, lockPath } = findRecordedHostLock(resourceKey,
        row => row?.pendingTransfer?.next?.resourceKey === resourceKey);
      const pending = stored?.pendingTransfer;
      if (!pending) return;
      if (!scope || pending.scope !== scope || pending.next?.resourceKey !== resourceKey) {
        throw new StateStoreError('custody-conflict', `Workspace "${resourceKey}" has an unsettled transfer in a different custody store`);
      }
      assertSupervisorStopped(pending.next.supervisorId, { managedLocally: true });
      const current = readCustody(resourceKey);
      const commit = current?.containmentToken === pending.next.containmentToken;
      if (!commit && pending.previous && current?.containmentToken !== pending.previous.containmentToken) {
        throw new StateStoreError('custody-conflict', `Cannot match staged workspace transfer for "${resourceKey}" to persisted custody`);
      }
      const holder = commit ? pending.next : pending.previous;
      if (holder) writeLock(lockPath, holder);
      else rmSync(lockPath, { force: true });
      if (commit) heldHostLocks.set(resourceKey, { lockPath, ownerId: holder.ownerId, containmentToken: holder.containmentToken });
    });
  }

  function release(resourceKey, containmentToken = null) {
    const held = heldHostLocks.get(resourceKey);
    if (!held) return;
    if (containmentToken && held.containmentToken !== containmentToken) return;
    withLockMutationGuard(() => {
      const { exists, holder } = readHostLock(held.lockPath);
      if (exists && holder?.containmentToken === held.containmentToken) {
        rmSync(held.lockPath, { force: true });
      }
    });
    // Forget the in-memory handle ONLY after disk cleanup succeeded so retries can release on failure!
    heldHostLocks.delete(resourceKey);
  }

  function releaseRecovered(resourceKey, containmentToken) {
    withLockMutationGuard(() => {
      const { holder, lockPath } = findRecordedHostLock(resourceKey,
        row => row?.resourceKey === resourceKey && row.containmentToken === containmentToken);
      if (holder?.resourceKey === resourceKey && holder.containmentToken === containmentToken) {
        assertSupervisorStopped(holder.supervisorId, { managedLocally: true });
        rmSync(lockPath, { force: true });
        heldHostLocks.delete(resourceKey);
      }
    });
  }

  return {
    dir: resolvedHostFenceDir,
    hostLockPathFor,
    acquire,
    reserve,
    updateReservationBoundary,
    recoverReservations,
    releaseReservation,
    assertTransferAllowed,
    stageTransfer,
    settleTransfer,
    release,
    releaseRecovered,
    close,
  };
}

/**
 * Pure-Node dynamic Git worktree allocator and managed Venue registry.
 * - Creates durable Git worktrees under a confined `worktreesRoot` using async argv-only `git`
 *   spawns with a stripped minimal environment and realpath symlink confinement.
 * - Launches zero-inference Venue adapters via injectable `launchVenue` (real SDK in production,
 *   lightweight fake in Tier 1 unit tests).
 * - Exposes two Gateway providers (`venue-allocator` for provisioning and `venue` for lifecycle
 *   `status` / `venue.attach` / `venue.detach` routing by `venueId`), both gated to Hub control mediation.
 */
export function createWorktreeAllocator({
  machineId = hostname(),
  worktreesRoot,
  sources = [],
  launchVenue,
  gitRunner = defaultGitRunner,
  venueService = 'venue',
  venueRole = 'provider',
  platform = process.platform === 'win32' ? 'windows' : (process.platform === 'darwin' ? 'macos' : 'linux'),
  resourceFence = null,
  resourceFencePath = null,
  hostFenceDir = null,
  custodyScope = null,
  workspaceLocks = null,
  createProcessBoundary = createVenueProcessBoundary,
  createProvisioningBoundary = null,
  recoverProcessBoundary = null,
  workerIdentity = null,
  chownCreatedDirectory = chownSync,
  syncOperatorCustody = null,
} = {}) {
  if (!worktreesRoot || typeof worktreesRoot !== 'string') {
    throw new Error('createWorktreeAllocator requires worktreesRoot');
  }
  if (typeof launchVenue !== 'function') {
    throw new Error('createWorktreeAllocator requires launchVenue');
  }
  const absRoot = resolve(worktreesRoot);
  const canonicalRoot = resolveWorkspaceLocation(absRoot).path;
  const hostLockManager = workspaceLocks || createHostWorkspaceLockManager({ hostFenceDir, machineId });

  const ownsResourceFence = !resourceFence;
  const dbPath = resourceFencePath || defaultVenueCustodyPath(hostLockManager.dir, JSON.stringify([machineId, canonicalRoot]));
  const activeFence = resourceFence || openResourceFence(dbPath, { localMachineId: machineId });
  const transferScope = custodyScope || (resourceFence ? null : resolve(dbPath));
  const pendingHubReleases = []; // fallback when custom mock fence lacks durable release queue
  const queueHubRelease = (resourceKey, proofOfStop) => {
    if (typeof activeFence.recordPendingHubRelease === 'function') {
      activeFence.recordPendingHubRelease(resourceKey, proofOfStop);
    } else {
      pendingHubReleases.push({ resourceKey, proofOfStop });
    }
  };
  const readQueuedHubReleases = () => (
    typeof activeFence.listPendingHubReleases === 'function'
      ? activeFence.listPendingHubReleases()
      : [...pendingHubReleases]
  );
  const ackQueuedHubReleases = (entries) => {
    if (typeof activeFence.clearPendingHubReleases === 'function') {
      activeFence.clearPendingHubReleases(entries);
    } else {
      pendingHubReleases.splice(0, entries.length);
    }
  };
  function settleHostTransfer(resourceKey) {
    const settle = () => hostLockManager.settleTransfer(resourceKey, transferScope, activeFence.getCustody);
    return typeof activeFence.withCustodyWriteLock === 'function' ? activeFence.withCustodyWriteLock(settle) : settle();
  }

  async function acknowledgeOperatorTakeover(result) {
    if (!syncOperatorCustody) return result;
    let synced;
    try { synced = await syncOperatorCustody(); }
    catch {
      throw new StateStoreError('custody-sync-pending', 'Operator custody is held locally; retry takeover after Gateway synchronization');
    }
    const { resourceKey, containmentToken } = result.custody;
    const current = activeFence.getCustody(resourceKey);
    if (!synced?.acceptedKeys?.includes(resourceKey) || current?.containmentToken !== containmentToken
        || current.state !== 'active' || current.authorityIncarnation !== activeFence.authorityIncarnation) {
      throw new StateStoreError('custody-sync-pending', 'Gateway has not accepted the operator custody transfer');
    }
    return { ...result, custody: current };
  }

  function releaseHostWorkspaceLock(resourceKey, containmentToken = null) {
    return hostLockManager.release(resourceKey, containmentToken);
  }

  async function recoverStoppedCustody(custody, method) {
    if (!recoverProcessBoundary || !custody.processGroupId) {
      throw new StateStoreError('custody-conflict', 'Unsettled custody: no recoverable process boundary');
    }
    const prior = recoverProcessBoundary(custody.processGroupId);
    await prior.terminateAll();
    return prior.verifyStopped({ ...custody, method });
  }

  async function settleRemovedWorkspaceCustody(resourceKey) {
    settleHostTransfer(resourceKey);
    const previous = activeFence.getCustody(resourceKey);
    if (!previous) return;
    if (previous.state !== 'released') {
      if (previous.ownerKind !== 'worker') {
        throw new StateStoreError('custody-conflict', 'Current operator must settle and release custody');
      }
      hostLockManager.assertTransferAllowed(resourceKey, previous.containmentToken);
      const proof = await recoverStoppedCustody(previous, 'process-tree-exit');
      queueHubRelease(resourceKey, proof);
      activeFence.releaseCustody({ resource: resourceKey, ownerId: previous.ownerId, proofOfStop: proof });
    }
    hostLockManager.releaseRecovered(resourceKey, previous.containmentToken);
  }

  async function acquireWorkspaceCustody(venueId, workspacePath, processBoundary, { rehydrate = false, reservation = null } = {}) {
    const resolvedWs = existsSync(workspacePath) ? realpathSync(workspacePath) : resolve(workspacePath);
    const resource = { kind: 'worktree', machineId, path: resolvedWs, resolvedPath: resolvedWs };
    if (rehydrate && recoverProcessBoundary) await hostLockManager.recoverReservations(normalizeResourceKey(resource), recoverProcessBoundary);
    settleHostTransfer(normalizeResourceKey(resource));
    const previous = activeFence.getCustody(resource);
    if (previous) {
      if (previous.state === 'released') {
        hostLockManager.releaseRecovered(previous.resourceKey, previous.containmentToken);
      } else if (rehydrate && previous.ownerKind === 'worker' && previous.ownerId === venueId && recoverProcessBoundary) {
        hostLockManager.assertTransferAllowed(previous.resourceKey, previous.containmentToken);
        const proof = await recoverStoppedCustody(previous, 'process-tree-exit');
        queueHubRelease(previous.resourceKey, proof);
        activeFence.releaseCustody({ resource, ownerId: venueId, proofOfStop: proof });
        hostLockManager.releaseRecovered(previous.resourceKey, previous.containmentToken);
      }
    }
    const res = activeFence.acquireWriteCustody({
      resource,
      ownerId: venueId,
      ownerKind: 'worker',
      processGroupId: processBoundary.boundaryId,
    });
    try {
      hostLockManager.acquire(res.custody.resourceKey, venueId, res.custody.containmentToken, { reservation });
    } catch (lockErr) {
      // Roll back local DB custody immediately using an allowed stop method so no orphaned custody remains!
      try {
        const proof = processBoundary.verifyStopped({
          containmentToken: res.custody.containmentToken,
          authorityIncarnation: res.custody.authorityIncarnation,
          processGroupId: res.custody.processGroupId,
          method: 'process-tree-exit',
        });
        activeFence.releaseCustody({ resource: res.custody.resourceKey, ownerId: venueId, proofOfStop: proof });
      } catch {}
      throw lockErr;
    }
    return res.custody;
  }

  function makeCustodyValidator(custody) {
    return () => {
      if (!custody) return false;
      try {
        const cur = activeFence.getCustody(custody.resourceKey);
        if (
          !cur
          || cur.state !== 'active'
          || cur.ownerId !== custody.ownerId
          || cur.containmentToken !== custody.containmentToken
          || cur.authorityIncarnation !== activeFence.authorityIncarnation
        ) {
          return false;
        }
        // Enforce bounded local mutation lease expiry so a partitioned host whose Hub sync fails
        // cannot continue mutating indefinitely after its lease expires!
        const expMs = Date.parse(cur.leaseExpiresAt);
        if (!Number.isFinite(expMs) || Date.now() >= expMs) {
          return false;
        }
        return true;
      } catch {
        return false;
      }
    };
  }

  async function releaseWorkspaceCustody(custody, processBoundary, method = 'process-tree-exit', beforeRelease = null) {
    if (!processBoundary) {
      throw new Error(`Cannot release custody for "${custody?.resourceKey}": missing OS process boundary`);
    }
    await processBoundary.terminateAll();
    if (!custody) {
      if (processBoundary.verifyStopped().stopped !== true) throw new Error('Venue process boundary has not been verified stopped');
      if (beforeRelease) await beforeRelease();
      return null;
    }
    const proofOfStop = processBoundary.verifyStopped({
      containmentToken: custody.containmentToken,
      authorityIncarnation: custody.authorityIncarnation,
      processGroupId: custody.processGroupId,
      method,
    });
    if (proofOfStop.stopped !== true) throw new Error('Venue process boundary has not been verified stopped');
    if (beforeRelease) await beforeRelease();
    // Persist verified stop-proof outbox BEFORE committing local release so a crash never drops Hub delivery!
    queueHubRelease(custody.resourceKey, proofOfStop);
    activeFence.releaseCustody({
      resource: custody.resourceKey,
      ownerId: custody.ownerId,
      proofOfStop,
    });
    releaseHostWorkspaceLock(custody.resourceKey, custody.containmentToken);
    return proofOfStop;
  }

  let activeVenueService = venueService;
  let activeVenueRole = venueRole;

  const sourceMap = new Map();
  const localConfiguredSources = new Map();
  for (const s of sources) {
    if (!s || typeof s.sourceId !== 'string' || !s.sourceId.trim()) continue;
    const sid = s.sourceId.trim();
    sourceMap.set(sid, { ...s, sourceId: sid });
    localConfiguredSources.set(sid, {
      path: typeof s.path === 'string' && s.path.trim() ? s.path.trim() : null,
      defaultPrefix: typeof s.defaultPrefix === 'string' && s.defaultPrefix.trim() ? s.defaultPrefix.trim() : null,
      repoKey: typeof s.repoKey === 'string' && s.repoKey.trim()
        ? s.repoKey.trim()
        : (typeof s.metadata?.repoKey === 'string' && s.metadata.repoKey.trim() ? s.metadata.repoKey.trim() : null),
    });
  }

  const managedVenues = new Map(); // venueId -> { venueId, sourceId, prefix, workspace, branch, repo, codename, runtime }
  const recoveringVenues = new Map(); // venueId -> previous custody, or null for a failed attachment reconciliation
  const operatorBoundaries = new Map(); // containmentToken -> recoverable boundary
  const inFlightRehydrations = new Map(); // venueId -> Promise<record>
  const venueDetachGen = new Map(); // venueId -> monotonic detach generation to cancel stale startup reconciliations
  const disposingVenues = new Set();
  const disposalDir = join(canonicalRoot, '.disposal-outcomes');
  const completedIdempotency = new Map(); // `${owner}\0${key}` -> { fingerprint, response }
  const inFlightIdempotency = new Map(); // `${owner}\0${key}` -> { fingerprint, promise }
  const inFlightAllocations = new Set();
  let allocatorDraining = false;
  let shuttingDown = false;
  let disposing = null;
  let closing = null;
  const pendingWork = new Set();

  function trackWork(work) {
    if (shuttingDown) return Promise.reject(new StateStoreError('allocator-shutting-down', 'Allocator admissions are closed for shutdown'));
    const pending = Promise.resolve().then(work);
    pendingWork.add(pending);
    const settled = () => pendingWork.delete(pending);
    pending.then(settled, settled);
    return pending;
  }

  function stopAdmissions() {
    shuttingDown = true;
  }

  const rehydrateVenue = (req, gatewaySource) => trackWork(() => rehydrateVenueImpl(req, gatewaySource));
  const provision = req => trackWork(() => provisionImpl(req));
  const reconcileActiveAttachments = opts => trackWork(() => reconcileActiveAttachmentsImpl(opts));
  let drainEpoch = 0;

  const drainingReply = () => ({
    ok: false, code: 'allocator-draining', notStarted: true,
    message: `Allocator on ${machineId} is briefly paused for upgrade; retry shortly`,
  });

  async function trackAllocation(run) {
    const pending = Promise.resolve().then(run);
    inFlightAllocations.add(pending);
    try { return await pending; } finally { inFlightAllocations.delete(pending); }
  }

  async function awaitLaunches(waitIdleMs) {
    const pending = [...inFlightAllocations, ...inFlightRehydrations.values()];
    if (!pending.length) return true;
    let timer;
    try {
      return await Promise.race([
        Promise.allSettled(pending).then(() => true),
        new Promise(resolveWait => { timer = setTimeout(() => resolveWait(false), waitIdleMs); }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  function bumpVenueDetachGen(venueId) {
    const next = (venueDetachGen.get(venueId) || 0) + 1;
    venueDetachGen.set(venueId, next);
    return next;
  }

  function disposalOutcomePath(venueId) {
    const digest = createHash('sha256').update(venueId).digest('hex');
    return join(disposalDir, `${digest}.json`);
  }

  function readDisposalOutcome(venueId) {
    if (typeof venueId !== 'string' || !venueId || !existsSync(disposalDir)) return null;
    if (relative(disposalDir, realpathSync(disposalDir))) throw new Error('Disposal outcomes directory must not be a symbolic link');
    const path = disposalOutcomePath(venueId);
    const stat = lstatSync(path, { throwIfNoEntry: false });
    if (!stat) return null;
    if (!stat.isFile()) throw new Error('Disposal outcome must be a regular file');
    const record = readVersionedState(path, { label: 'worktree disposal outcome' });
    if (record.venueId !== venueId) throw new Error('Disposal outcome does not match the requested Venue');
    return record;
  }

  function saveDisposalOutcome(record) {
    mkdirSync(disposalDir, { mode: 0o700, recursive: true });
    if (relative(disposalDir, realpathSync(disposalDir))) throw new Error('Disposal outcomes directory must not be a symbolic link');
    writeVersionedStateAtomic(disposalOutcomePath(record.venueId), record);
  }

  function isAllowedRehydrationWorkspace(rawWorkspace, source = null) {
    if (typeof rawWorkspace !== 'string' || !rawWorkspace.trim() || !existsSync(rawWorkspace)) return null;
    let realWs;
    try { realWs = realpathSync(rawWorkspace); } catch { return null; }
    // Allow any directory strictly inside the confined canonical worktreesRoot.
    try {
      return assertContainedPath(canonicalRoot, realWs);
    } catch {}
    // Also allow exact declared static-dir or singleton-repo paths (never worktree-root canonical anchors!).
    const candidates = source ? [source] : [...sourceMap.values()];
    for (const s of candidates) {
      if (!s?.path || !existsSync(s.path)) continue;
      const sKind = s.kind || 'worktree-root';
      if (sKind !== 'static-dir' && sKind !== 'singleton-repo') continue;
      try {
        const realSrc = realpathSync(s.path);
        const match = process.platform === 'win32'
          ? realWs.toLowerCase() === realSrc.toLowerCase()
          : realWs === realSrc;
        if (match) return realWs;
      } catch {}
    }
    return null;
  }

  async function rehydrateVenueImpl(req, gatewaySource = null) {
    const venueId = typeof req?.venueId === 'string' ? req.venueId.trim() : '';
    if (!venueId || disposingVenues.has(venueId) || readDisposalOutcome(venueId)?.reply) return null;
    const managed = managedVenues.get(venueId);
    const previousRecovery = recoveringVenues.get(venueId);
    if (previousRecovery && readQueuedHubReleases().some(r =>
      (r.containmentToken ?? r.proofOfStop?.containmentToken) === previousRecovery.containmentToken)) {
      throw new StateStoreError('venue-unsettled', 'Previous Venue custody release has not been acknowledged');
    }
    if (managed?.cleanupPending) {
      throw new StateStoreError('venue-unsettled', 'Venue shutdown cleanup is pending');
    }
    if (managed) return managed;
    if (inFlightRehydrations.has(venueId)) return inFlightRehydrations.get(venueId);
    if (allocatorDraining) throw new StateStoreError('allocator-draining', 'New Venue launches are paused for upgrade');

    const declared = rehydrationSource(req, gatewaySource);
    const safeWorkspace = isAllowedRehydrationWorkspace(req.workspace, declared);
    if (!safeWorkspace) return null;

    const p = (async () => {
      const repoLabel = req.repo || declared?.repo || basename(safeWorkspace);
      const prefix = req.prefix
        ? assertValidVenuePrefix(String(req.prefix).trim(), StateStoreError)
        : deriveVenuePrefix(declared?.defaultPrefix || repoLabel);
      const branch = typeof req.branch === 'string' && req.branch.trim() ? req.branch.trim() : null;
      const processBoundary = createProcessBoundary({ venueId });
      const record = {
        venueId, sourceId: req.sourceId || declared?.sourceId || null, prefix, workspace: safeWorkspace,
        repo: repoLabel, branch, codename: typeof req.codename === 'string' ? req.codename : null,
        kind: declared?.kind === 'static-dir' || declared?.kind === 'singleton-repo' ? declared.kind : 'worktree',
        source: declared,
        intendedUpstreamRef: req.intendedUpstreamRef ?? null,
        platform, processBoundary, custody: null, runtime: null, tools: [],
      };
      try {
        record.custody = await acquireWorkspaceCustody(venueId, safeWorkspace, processBoundary, { rehydrate: true });
        record.runtime = await launchVenue({
          venueId,
          sourceId: req.sourceId || declared?.sourceId || null,
          prefix,
          workspace: safeWorkspace,
          repo: repoLabel,
          branch,
          platform,
          source: declared || null,
          custody: record.custody,
          processBoundary,
          isCustodyValid: makeCustodyValidator(record.custody),
        });
        const status = typeof record.runtime.status === 'function' ? await record.runtime.status() : {};
        const venueModelRequests = status.venueModelRequests ?? 0;
        if (venueModelRequests !== 0) {
          throw new StateStoreError('zero-inference-violation', `Rehydrated venue "${venueId}" reported venueModelRequests=${venueModelRequests}`);
        }
        record.tools = Array.isArray(status.tools) ? status.tools : (Array.isArray(record.runtime.tools) ? record.runtime.tools : []);
      } catch (err) {
        await cleanupFailedStartup(record);
        throw err;
      }
      managedVenues.set(venueId, record);
      return record;
    })();

    inFlightRehydrations.set(venueId, p);
    try { return await p; }
    finally { inFlightRehydrations.delete(venueId); }
  }

  function rehydrationSource(req, gatewaySource = null) {
    const configured = req.sourceId ? sourceMap.get(req.sourceId) : resolveSource({ repo: req.repo });
    const declared = configured || gatewaySource ? { ...configured, ...gatewaySource, path: gatewaySource?.path ?? configured?.path } : null;
    const anchor = typeof req.repoAnchor === 'string' && isAbsolute(req.repoAnchor) ? req.repoAnchor : null;
    if (anchor && req.sourceId && (!declared?.kind || declared.kind === 'worktree-root')) {
      return { ...declared, sourceId: req.sourceId, repo: req.repo || declared?.repo, kind: 'worktree-root', path: anchor };
    }
    return declared || null;
  }

  function resolveSource({ sourceId = null, repo = null, repoKey = null } = {}) {
    if (sourceId && sourceMap.has(sourceId)) {
      const s = sourceMap.get(sourceId);
      const sKey = s.repoKey || s.metadata?.repoKey || null;
      if (repoKey && sKey && sKey !== repoKey) return null;
      return s;
    }
    if (repoKey) {
      for (const s of sourceMap.values()) {
        const sKey = s.repoKey || s.metadata?.repoKey || null;
        if (sKey && sKey === repoKey) return s;
      }
      // When a canonical repoKey was explicitly requested, never fall through to cross-instance slug matching!
      return null;
    }
    if (repo) {
      const needle = String(repo).trim().toLowerCase();
      for (const s of sourceMap.values()) {
        const sRepo = typeof s.repo === 'string' ? s.repo.toLowerCase() : '';
        if (sRepo === needle || s.sourceId.toLowerCase() === needle || (sRepo && sRepo.endsWith(`/${needle}`))) {
          return s;
        }
      }
    }
    return null;
  }

  function resolveDefaultBaseRef(requestedBaseRef) {
    if (typeof requestedBaseRef === 'string' && requestedBaseRef.trim()) {
      const ref = requestedBaseRef.trim();
      if (ref.startsWith('-') || /\s/u.test(ref)) {
        throw new StateStoreError('invalid-input', `Invalid baseRef: "${ref}"`);
      }
      return ref;
    }
    return 'HEAD';
  }

  function runAllocatorGit(repoPath, args, processBoundary, { timeoutMs } = {}) {
    const nullDevice = process.platform === 'win32' ? 'NUL' : '/dev/null';
    const trustedAnchor = realpathSync(repoPath);
    const trust = workerIdentity ? ['-c', `safe.directory=${trustedAnchor}`] : [];
    if (workerIdentity && /[/\\]\*$/u.test(trustedAnchor)) throw new Error('Cannot authorize a wildcard Git source anchor');
    return gitRunner([...trust, '-c', `core.hooksPath=${nullDevice}`, '-c', 'core.fsmonitor=false', '-C', trustedAnchor, ...args], { workerIdentity, processBoundary, timeoutMs });
  }

  function resolveProvisionSource(req) {
    const reqRepoKey = typeof req.repoKey === 'string' && req.repoKey.trim()
      ? req.repoKey.trim()
      : (typeof req.sourceMetadata?.repoKey === 'string' && req.sourceMetadata.repoKey.trim() ? req.sourceMetadata.repoKey.trim() : null);
    let declared = resolveSource({ sourceId: req.sourceId, repo: req.repo, repoKey: reqRepoKey });
    // Consume AND refresh Blueprint-managed source declarations mediated by the Gateway Hub on EVERY
    // request: distinguish omitted fields (preserve allocator-local configured anchor) from explicit
    // `clearFields` while still clearing any stale prior Blueprint-supplied override!
    if (req.sourceMetadata?.blueprintManaged === true && typeof req.sourceId === 'string' && req.sourceId.trim()) {
      const sid = req.sourceId.trim();
      const clearFields = new Set(Array.isArray(req.clearFields) ? req.clearFields : []);
      const localCfg = localConfiguredSources.get(sid) || null;
      const hasExplicitReqPath = typeof req.path === 'string' && req.path.trim().length > 0;
      if (!clearFields.has('path') && !hasExplicitReqPath && localCfg?.path && reqRepoKey && localCfg.repoKey !== reqRepoKey) {
        throw new StateStoreError(
          'conflict',
          `Blueprint repoKey "${reqRepoKey}" does not match allocator-local anchor repoKey "${localCfg.repoKey || '(unverified legacy source)'}" for source "${sid}"; supply an explicit replacement path`,
        );
      }
      const nextPath = clearFields.has('path')
        ? null
        : (hasExplicitReqPath ? req.path.trim() : (localCfg?.path ?? null));
      const nextDefaultPrefix = clearFields.has('defaultPrefix')
        ? null
        : (typeof req.defaultPrefix === 'string' && req.defaultPrefix.trim() ? req.defaultPrefix.trim() : (localCfg?.defaultPrefix ?? null));
      declared = {
        ...(declared || {}),
        sourceId: sid,
        repo: typeof req.repo === 'string' && req.repo.trim() ? req.repo.trim() : (declared?.repo || sid),
        repoKey: reqRepoKey ?? declared?.repoKey ?? null,
        path: nextPath,
        kind: typeof req.kind === 'string' && req.kind.trim() ? req.kind.trim() : (declared?.kind || 'worktree-root'),
        defaultPrefix: nextDefaultPrefix,
        ...(typeof req.sourceMetadata.defaultBranch === 'string' ? { baseRef: req.sourceMetadata.defaultBranch } : {}),
        metadata: req.sourceMetadata,
      };
      sourceMap.set(sid, declared);
    }
    const repoPath = declared?.path || (typeof req.path === 'string' && req.path.trim() ? req.path.trim() : null);
    if (!declared) {
      throw new StateStoreError('not-found', `Allocator has no declared source matching "${req.sourceId || req.repo || ''}"`);
    }
    if (req.worktreeOnly === true && (declared.kind || 'worktree-root') !== 'worktree-root') {
      throw new StateStoreError('invalid-input', 'Autonomous worktree compute requires a declared worktree source');
    }
    if (!repoPath || !existsSync(repoPath)) {
      throw new StateStoreError('not-found', `Declared source path does not exist on ${machineId}: ${repoPath || '(missing)'}`);
    }
    return { declared, repoPath };
  }

  async function provisionImpl(req) {
    const { declared, repoPath } = resolveProvisionSource(req);
    const ownerScope = typeof req.owner === 'string' && req.owner.trim() ? req.owner.trim() : 'anonymous';
    const rawIdemKey = typeof req.idempotencyKey === 'string' && req.idempotencyKey.trim() ? req.idempotencyKey.trim() : null;
    const scopedIdemKey = rawIdemKey ? `${ownerScope}\0${rawIdemKey}` : null;
    const fingerprint = JSON.stringify({
      sourceId: declared.sourceId,
      repoKey: declared.repoKey || null,
      repoPath,
      branch: req.branch || null,
      baseRef: req.baseRef || declared.baseRef || 'HEAD',
      intendedUpstreamRef: req.intendedUpstreamRef,
      prefix: req.prefix || null,
      kind: declared.kind || req.kind || 'worktree-root',
    });

    if (scopedIdemKey) {
      const done = completedIdempotency.get(scopedIdemKey);
      if (done) {
        if (done.fingerprint !== fingerprint) {
          throw new StateStoreError('conflict', `Idempotency key "${rawIdemKey}" was already used with different provisioning parameters`);
        }
        return { ...done.response, deduplicated: true };
      }
      const inflight = inFlightIdempotency.get(scopedIdemKey);
      if (inflight) {
        if (inflight.fingerprint !== fingerprint) {
          throw new StateStoreError('conflict', `Concurrent idempotency key "${rawIdemKey}" used with different parameters`);
        }
        return { ...(await inflight.promise), deduplicated: true };
      }
    }

    const runProvision = async () => {
      const repoLabel = declared.repo || req.repo || basename(repoPath);
      const repoSlug = sanitizeSlug(repoLabel.split('/').pop() || declared.sourceId);
      const existingCodenames = new Set([...managedVenues.values()].map(v => v.codename).filter(Boolean));
      const codename = typeof req.codename === 'string' && isApertureCodename(req.codename)
        ? req.codename.trim()
        : generateApertureCodename({ existing: existingCodenames });
      const prefix = req.prefix
        ? assertValidVenuePrefix(String(req.prefix).trim(), StateStoreError)
        : deriveVenuePrefix(declared.defaultPrefix || repoSlug);
      const branch = req.branch
        ? assertValidGitBranch(String(req.branch).trim())
        : assertValidGitBranch(`aperture/${repoSlug}-${codename}`);
      const baseRef = resolveDefaultBaseRef(req.baseRef || declared.baseRef);
      const selectedUpstream = req.intendedUpstreamRef === undefined ? baseRef : req.intendedUpstreamRef;
      let intendedUpstreamRef = selectedUpstream === null || selectedUpstream === 'HEAD' ? null : resolveDefaultBaseRef(selectedUpstream);

      const sourceKind = declared.kind || req.kind || 'worktree-root';
      const venueId = `venue-${repoSlug}-${codename}`;
      let workspace = resolve(repoPath);
      let createdWorktree = false;
      let reservation = null;
      let provisioningBoundary = null;
      let processBoundary = null;
      let unverifiedFallback = false;
      let custody = null;
      let runtime = null;
      let status = {};
      const runProvisioningGit = async args => {
        if (unverifiedFallback) throw new Error('Git process termination could not be verified; workspace remains reserved');
        const result = await runAllocatorGit(repoPath, args, provisioningBoundary);
        if (result.terminationUnverified && !provisioningBoundary) unverifiedFallback = true;
        return result;
      };
      const verifyProvisioningStopped = async () => {
        if (unverifiedFallback) throw new Error('Git process termination could not be verified; workspace remains reserved');
        if (provisioningBoundary) {
          await provisioningBoundary.terminateAll();
          if (provisioningBoundary.verifyStopped().stopped !== true) {
            throw new Error('Venue provisioning boundary has not been verified stopped');
          }
        }
      };
      const finishProvisioning = async () => {
        await verifyProvisioningStopped();
        hostLockManager.releaseReservation(reservation);
      };
      const ensureCleanupBoundary = async () => {
        if (!provisioningBoundary?.closed) return;
        await verifyProvisioningStopped();
        const next = createProvisioningBoundary({ venueId });
        try {
          hostLockManager.updateReservationBoundary(reservation, next.boundaryId);
        } catch (err) {
          await next.terminateAll();
          next.verifyStopped();
          throw err;
        }
        provisioningBoundary = next;
      };
      let worktreeRemoved = false;
      let branchRemoved = false;
      let verifyWorktreeRemoval = false;
      let verifyBranchRemoval = false;
      const pathIdentity = path => platform === 'windows' ? resolve(path).toLowerCase() : resolve(path);
      const worktreeAlreadyRemoved = async () => {
        if (lstatSync(workspace, { throwIfNoEntry: false })) return false;
        const listing = await runProvisioningGit(['worktree', 'list', '--porcelain', '-z']);
        if (listing.status !== 0 || typeof listing.stdout !== 'string' || !listing.stdout.endsWith('\0\0')) {
          throw new Error('Could not verify registration of the failed Venue worktree');
        }
        const records = listing.stdout.slice(0, -2).split('\0\0');
        const roots = records.map(r => /^worktree ([^\0]+)/u.exec(r)?.[1]);
        if (roots.some(root => !root || !isAbsolute(root))) throw new Error('Git returned an invalid worktree listing');
        return roots.every(root => pathIdentity(root) !== pathIdentity(workspace));
      };
      const branchAlreadyRemoved = async () => {
        const check = await runProvisioningGit(['show-ref', '--verify', '--quiet', `refs/heads/${branch}`]);
        if (check.status === 0) return false;
        if (check.status === 1 && !check.timedOut && !check.error && !check.stderr) return true;
        throw new Error('Could not verify the failed Venue branch');
      };
      const cleanupProvisioning = async () => {
        if (createdWorktree) {
          if (!worktreeRemoved) {
            await ensureCleanupBoundary();
            if (!verifyWorktreeRemoval || !await worktreeAlreadyRemoved()) {
              const result = await runProvisioningGit(['worktree', 'remove', '--force', workspace]);
              if (result.status !== 0) {
                verifyWorktreeRemoval = Boolean(result.timedOut || provisioningBoundary?.closed);
                throw new Error('Could not remove the failed Venue worktree');
              }
            }
            worktreeRemoved = true;
          }
          if (!branchRemoved) {
            await ensureCleanupBoundary();
            if (!verifyBranchRemoval || !await branchAlreadyRemoved()) {
              const result = await runProvisioningGit(['branch', '-D', branch]);
              if (result.status !== 0) {
                verifyBranchRemoval = Boolean(result.timedOut || provisioningBoundary?.closed);
                throw new Error('Could not remove the failed Venue branch');
              }
            }
            branchRemoved = true;
          }
        }
        await finishProvisioning();
      };
      const buildRecord = () => ({
        venueId, sourceId: declared.sourceId, prefix, workspace, repo: repoLabel,
        branch: createdWorktree ? branch : null, codename,
        kind: createdWorktree ? 'worktree' : sourceKind, source: declared, intendedUpstreamRef, platform, custody, processBoundary,
        tools: Array.isArray(status.tools) ? status.tools : (Array.isArray(runtime?.tools) ? runtime.tools : []),
        runtime,
      });
      try {
        if (sourceKind === 'worktree-root') {
          assertWorkspaceGitConfigSafe(repoPath);
          const requestedBase = assertContainedPath(canonicalRoot, join(canonicalRoot, repoSlug));
          const repoWorktreeBase = assertContainedPath(canonicalRoot, resolveWorkspaceLocation(requestedBase).path);
          workspace = assertContainedPath(repoWorktreeBase, join(repoWorktreeBase, `${repoSlug}-${codename}`));
          const resourceKey = normalizeResourceKey({ kind: 'worktree', machineId, resolvedPath: workspace });
          if (recoverProcessBoundary) await hostLockManager.recoverReservations(resourceKey, recoverProcessBoundary);
          if (lstatSync(workspace, { throwIfNoEntry: false })) {
            throw new StateStoreError('invalid-input', `Refusing pre-existing worktree destination: ${workspace}`);
          }
          await settleRemovedWorkspaceCustody(resourceKey);
          provisioningBoundary = createProvisioningBoundary?.({ venueId });
          reservation = hostLockManager.reserve(resourceKey, venueId, provisioningBoundary?.boundaryId);
          if (lstatSync(workspace, { throwIfNoEntry: false })) {
            throw new StateStoreError('invalid-input', `Refusing pre-existing worktree destination: ${workspace}`);
          }
          mkdirSync(dirname(repoWorktreeBase), { recursive: true });
          let createdBase = false;
          try {
            mkdirSync(repoWorktreeBase);
            createdBase = true;
          } catch (err) {
            if (err.code !== 'EEXIST' || !lstatSync(repoWorktreeBase).isDirectory()) throw err;
          }
          if (realpathSync(repoWorktreeBase) !== repoWorktreeBase) {
            throw new StateStoreError('invalid-input', 'Worktree base changed during provisioning');
          }
          if (createdBase && workerIdentity) chownCreatedDirectory(repoWorktreeBase, workerIdentity.uid, workerIdentity.gid);
          if (selectedUpstream !== null) {
            const resolvedRef = await runProvisioningGit(['rev-parse', '--symbolic-full-name', '--verify', resolveDefaultBaseRef(selectedUpstream)]);
            const namedRef = resolvedRef.status === 0 ? resolvedRef.stdout?.trim() : '';
            if (namedRef?.startsWith('refs/')) intendedUpstreamRef = namedRef;
          }
          const addRes = await runProvisioningGit(['worktree', 'add', '-b', branch, workspace, baseRef]);
          if (addRes.status !== 0) {
            throw new StateStoreError(
              'git-worktree-failed',
              `git worktree add failed for "${repoLabel}" (${addRes.status}): ${(addRes.error || addRes.stderr || addRes.stdout || '').trim()}`,
            );
          }
          createdWorktree = true;
        } else if (existsSync(workspace)) {
          workspace = realpathSync(workspace);
        }
        processBoundary = createProcessBoundary({ venueId });
        custody = await acquireWorkspaceCustody(venueId, workspace, processBoundary, { reservation });
        runtime = await launchVenue({
          venueId,
          sourceId: declared.sourceId,
          prefix,
          workspace,
          repo: repoLabel,
          branch: createdWorktree ? branch : null,
          platform,
          source: declared,
          custody,
          processBoundary,
          isCustodyValid: makeCustodyValidator(custody),
        });
        status = typeof runtime.status === 'function' ? await runtime.status() : {};
        const venueModelRequests = status.venueModelRequests ?? 0;
        if (venueModelRequests !== 0) {
          throw new StateStoreError('zero-inference-violation', `Venue "${venueId}" reported venueModelRequests=${venueModelRequests}`);
        }
      } catch (err) {
        await cleanupFailedStartup({ ...buildRecord(), finishProvisioning: cleanupProvisioning });
        throw err;
      }

      const record = buildRecord();
      try {
        await finishProvisioning();
      } catch (err) {
        // The runtime has started, but neither custody nor the reservation may be released yet.
        record.finishProvisioning = finishProvisioning;
        record.cleanupPending = true;
        managedVenues.set(venueId, record);
        throw err;
      }
      managedVenues.set(venueId, record);

      const response = {
        ok: true,
        venueId,
        codename,
        sourceId: declared.sourceId,
        prefix,
        workspace,
        repo: repoLabel,
        repoKey: declared.repoKey || null,
        branch: record.branch,
        kind: record.kind,
        platform,
        tools: record.tools,
        venueModelRequests: 0,
        service: activeVenueService,
        role: activeVenueRole,
        worktreeAssetId: createdWorktree ? `wt-${repoSlug}-${codename}` : null,
        metadata: {
          allocatedBy: machineId,
          repoAnchor: repoPath,
          intendedUpstreamRef,
          codename,
        },
      };
      if (scopedIdemKey) {
        completedIdempotency.set(scopedIdemKey, { fingerprint, response });
      }
      return response;
    };

    if (scopedIdemKey) {
      const promise = runProvision();
      inFlightIdempotency.set(scopedIdemKey, { fingerprint, promise });
      try { return await promise; }
      finally { inFlightIdempotency.delete(scopedIdemKey); }
    }
    return runProvision();
  }

  function setVenueRouting({ service, role }) {
    if (typeof service === 'string' && service.trim()) activeVenueService = service.trim();
    if (typeof role === 'string' && role.trim()) activeVenueRole = role.trim();
  }

  async function disposeRuntime(entry, { requireWriterStop = false } = {}) {
    if (entry.runtimeDisposed) return;
    if (typeof entry.runtime?.dispose === 'function') {
      const result = await entry.runtime.dispose({ requireWriterStop });
      if (requireWriterStop && (result === false || result?.stopped === false)) {
        throw new Error('Venue runtime did not confirm writer shutdown');
      }
    }
    entry.runtimeDisposed = true;
  }

  async function finishManagedProvisioning(entry) {
    if (entry.finishProvisioning) {
      await entry.finishProvisioning();
      entry.finishProvisioning = null;
    }
  }

  function cleanupManagedVenue(entry, { requireWriterStop = false, beforeRelease = null } = {}) {
    entry.cleanupPending = true;
    if (entry.cleanupInFlight) return entry.cleanupInFlight;
    const cleanup = (async () => {
      await disposeRuntime(entry, { requireWriterStop });
      if (entry.processBoundary || entry.custody) {
        await releaseWorkspaceCustody(entry.custody, entry.processBoundary, 'process-tree-exit', async () => {
          await finishManagedProvisioning(entry);
          await beforeRelease?.();
        });
      } else {
        await finishManagedProvisioning(entry);
      }
      if (managedVenues.get(entry.venueId) === entry) managedVenues.delete(entry.venueId);
    })();
    entry.cleanupInFlight = cleanup;
    const settled = () => { entry.cleanupInFlight = null; };
    cleanup.then(settled, settled);
    return cleanup;
  }

  async function cleanupFailedStartup(record) {
    try { await cleanupManagedVenue(record); }
    catch { managedVenues.set(record.venueId, record); }
  }

  async function findComputeWorktree(req) {
    const branch = computeWorktreeBranch(req.idempotencyKey);
    const { declared, repoPath } = resolveProvisionSource({ ...req, worktreeOnly: true });
    const repo = declared.repo || req.repo || basename(repoPath);
    const repoSlug = sanitizeSlug(repo.split('/').pop() || declared.sourceId);
    const repoBase = join(canonicalRoot, repoSlug);
    if (!existsSync(repoBase)) return null;
    const safeRepoBase = assertContainedPath(canonicalRoot, realpathSync(repoBase));
    assertWorkspaceGitConfigSafe(repoPath);
    const common = await runAllocatorGit(repoPath, ['rev-parse', '--path-format=absolute', '--git-common-dir']);
    if (common.status !== 0 || !common.stdout.trim()) return null;
    const canonicalCommonDir = realpathSync(common.stdout.trim());
    let workspace;
    let codename;
    // Let Git resolve the linked repository and checked-out branch, without parsing worktree listing paths or backlinks.
    for (const entry of readdirSync(safeRepoBase, { withFileTypes: true })) {
      if (!entry.isDirectory() || !entry.name.startsWith(`${repoSlug}-`)) continue;
      const candidateCodename = entry.name.slice(repoSlug.length + 1);
      if (!isApertureCodename(candidateCodename)) continue;
      const candidate = join(safeRepoBase, entry.name);
      try {
        if (!lstatSync(join(candidate, '.git')).isFile()) continue;
        assertWorkspaceGitConfigSafe(candidate);
        const resolved = await runAllocatorGit(candidate, ['rev-parse', '--path-format=absolute', '--git-common-dir', '--symbolic-full-name', 'HEAD']);
        const [commonDir, ref] = resolved.stdout.trim().split(/\r?\n/u);
        if (resolved.status !== 0 || ref !== `refs/heads/${branch}`
          || relative(canonicalCommonDir, realpathSync(commonDir)) !== '') continue;
        workspace = candidate;
        codename = candidateCodename;
        break;
      } catch {
        // Missing or incomplete Git metadata is not proof of absence.
      }
    }
    if (!workspace) return null;
    const prefix = deriveVenuePrefix(declared.defaultPrefix || repoSlug);
    const venueId = `venue-${repoSlug}-${codename}`;
    return { declared, repoPath, repoSlug, branch, workspace, repo, prefix, codename, venueId };
  }

  async function recoverComputeWorktree(req) {
    const found = await findComputeWorktree(req);
    if (!found) return null;
    const { declared, repoPath, repoSlug, branch, workspace, repo, prefix, codename, venueId } = found;
    const entry = await rehydrateVenue({ venueId, sourceId: declared.sourceId, prefix, workspace, repo, branch, codename });
    if (!entry) return null;
    return {
      ok: true, exists: true, state: 'running',
      venueId, sourceId: declared.sourceId, workspace: entry.workspace, prefix, repo, branch, codename,
      kind: 'worktree', platform, tools: entry.tools, venueModelRequests: 0,
      service: activeVenueService, role: activeVenueRole, worktreeAssetId: `wt-${repoSlug}-${codename}`,
      metadata: { allocatedBy: machineId, repoAnchor: repoPath, codename },
    };
  }

  async function verifyComputeWorkspace(req) {
    const found = await findComputeWorktree(req);
    if (!found || req.venueId !== found.venueId || req.branch !== found.branch || !req.leaseId || !req.fenceToken
      || !Number.isSafeInteger(req.incarnation) || typeof req.workspacePath !== 'string' || !existsSync(req.workspacePath)
      || relative(realpathSync(found.workspace), realpathSync(req.workspacePath)) !== '') {
      return { ok: true, workspaceClean: false };
    }
    const status = await runAllocatorGit(found.workspace, [
      '--no-optional-locks', 'status',
      '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching', '--ignore-submodules=none',
    ]);
    if (status.status !== 0 || status.stdout.length) return { ok: true, workspaceClean: false };
    const branch = await runAllocatorGit(found.workspace, ['symbolic-ref', 'HEAD']);
    if (branch.status !== 0 || branch.stdout.trim() !== `refs/heads/${found.branch}`) return { ok: true, workspaceClean: false };
    // The worktree branch itself is not evidence that its commits survive removal.
    const unique = await runAllocatorGit(found.workspace, [
      'rev-list', '--count', 'HEAD', '--not', `--exclude=${found.branch}`, '--branches', '--remotes',
    ]);
    return { ok: true, workspaceClean: unique.status === 0 && unique.stdout.trim() === '0' };
  }

  async function handleAllocatorRpc(req) {
    if (!req || typeof req !== 'object') return { ok: false, message: 'Request must be a JSON object' };
    try { return await trackWork(() => dispatchAllocatorRpc(req)); }
    catch (err) { return { ok: false, code: err.code || 'allocator-error', message: err.message }; }
  }

  async function dispatchAllocatorRpc(req) {
    try {
      if (req.op === 'status') {
        return {
          ok: true,
          machineId,
          platform,
          worktreesRoot: canonicalRoot,
          sources: [...sourceMap.values()].map(s => ({
            sourceId: s.sourceId,
            repo: s.repo || null,
            kind: s.kind || 'worktree-root',
            defaultPrefix: s.defaultPrefix || null,
          })),
          activeVenues: [...managedVenues.keys()],
        };
      }
      if (req.op === 'venue.provision') {
        if (allocatorDraining) return drainingReply();
        return await trackAllocation(() => provision(req));
      }
      if (req.op === 'venue.verifyWorkspace') {
        return await verifyComputeWorkspace(req);
      }
      if (req.op === 'venue.lookupProvisioned') {
        if (req.owner !== 'gateway-compute') {
          throw new StateStoreError('invalid-input', 'Expected a Gateway compute worktree lookup');
        }
        const key = `${req.owner}\0${req.idempotencyKey}`;
        const completed = completedIdempotency.get(key)?.response;
        if (completed && managedVenues.has(completed.venueId)) {
          return { ...completed, exists: true, state: 'running' };
        }
        if (inFlightIdempotency.has(key)) return { ok: true, exists: true, state: 'starting' };
        if (allocatorDraining) return drainingReply();
        return await trackAllocation(() => recoverComputeWorktree(req)) || { ok: true }; // A miss is not proof of absence.
      }
      if (req.op === 'allocator.drain') {
        allocatorDraining = true;
        const epoch = drainEpoch;
        const waitIdleMs = Number.isFinite(Number(req.waitIdleMs)) ? Math.max(100, Number(req.waitIdleMs)) : 30_000;
        const deadline = performance.now() + waitIdleMs;
        const launchesDrained = await awaitLaunches(waitIdleMs);
        if (epoch !== drainEpoch) {
          return { ok: true, machineId, draining: allocatorDraining, drained: false, drainedVenues: [] };
        }
        const drainedVenues = await Promise.all([...managedVenues.values()].map(entry => {
          if (typeof entry.runtime?.drainInFlight === 'function') {
            // Still close admission when launches consumed the budget; zero permits no further wait.
            const remainingMs = launchesDrained ? Math.max(0, Math.floor(deadline - performance.now())) : 0;
            return entry.runtime.drainInFlight({ waitIdleMs: remainingMs });
          }
          return { ok: true, venueId: entry.venueId, drained: true, inFlightAtStart: 0, timedOut: false };
        }));
        return {
          ok: true,
          machineId,
          draining: allocatorDraining,
          drained: launchesDrained && epoch === drainEpoch && drainedVenues.every(v => v.drained),
          drainedVenues,
        };
      }
      if (req.op === 'allocator.undrain') {
        drainEpoch += 1;
        allocatorDraining = false;
        for (const entry of managedVenues.values()) {
          if (!entry.cleanupPending && typeof entry.runtime?.resumeAdmission === 'function') entry.runtime.resumeAdmission();
        }
        return { ok: true, machineId, draining: false };
      }
      if (req.op === 'venue.destroy') {
        const entry = managedVenues.get(req.venueId);
        if (!entry) return { ok: false, code: 'not-found', message: `Managed venue not found: ${req.venueId}` };
        // Require verified runtime disposal AND whole-boundary OS process termination before releasing custody!
        await cleanupManagedVenue(entry);
        return { ok: true, venueId: req.venueId, disposed: true };
      }
      if (req.op === 'custody.list') {
        return { ok: true, custody: activeFence.listCustody({ state: req.state || null, machineId: req.machineId || null }) };
      }
      if (req.op === 'custody.disconnect') {
        return { ok: true, ...activeFence.reportMachineDisconnect(req.machineId || machineId, req.graceMs !== undefined ? { graceMs: req.graceMs } : {}) };
      }
      if (req.op === 'custody.release') {
        const operatorId = assertCustodyOperatorId(req.operatorId);
        if (req.confirmStopped !== true) throw new StateStoreError('invalid-input', 'Confirm all operator workspace writers have stopped');
        const custody = activeFence.getCustody(req.resource);
        if (!custody || custody.ownerKind !== 'operator' || custody.ownerId !== operatorId) {
          throw new StateStoreError('forbidden', 'Only the current operator can settle this workspace');
        }
        if (req.expectedContainmentToken !== custody.containmentToken) {
          throw new StateStoreError('custody-conflict', 'Workspace custody changed since release was requested');
        }
        settleHostTransfer(custody.resourceKey);
        if (custody.state === 'released') {
          hostLockManager.releaseRecovered(custody.resourceKey, custody.containmentToken);
          operatorBoundaries.delete(custody.containmentToken);
          return { ok: true, released: true, deduplicated: true };
        }
        hostLockManager.assertTransferAllowed(custody.resourceKey, custody.containmentToken, { managedLocally: true });
        const localBoundary = operatorBoundaries.get(custody.containmentToken);
        let proof;
        if (localBoundary) {
          await localBoundary.terminateAll();
          proof = localBoundary.verifyStopped({ ...custody, method: 'operator-settled' });
        } else {
          proof = await recoverStoppedCustody(custody, 'operator-settled');
        }
        queueHubRelease(custody.resourceKey, proof);
        activeFence.releaseCustody({ resource: custody.resourceKey, ownerId: operatorId, proofOfStop: proof });
        hostLockManager.releaseRecovered(custody.resourceKey, custody.containmentToken);
        operatorBoundaries.delete(custody.containmentToken);
        return { ok: true, released: true };
      }
      if (req.op === 'custody.takeover') {
        // Validate takeover inputs BEFORE disposing any live managed Venue or mutating custody!
        let operatorId;
        try { operatorId = assertCustodyOperatorId(req.operatorId); }
        catch (err) { throw new StateStoreError('invalid-input', err.message); }
        if (req.ttlMs !== undefined && (!Number.isFinite(Number(req.ttlMs)) || Number(req.ttlMs) < 1000)) {
          throw new StateStoreError('invalid-input', `Invalid custody.takeover ttlMs: "${String(req.ttlMs)}"`);
        }
        const namedEntry = req.venueId ? managedVenues.get(req.venueId) : null;
        const targetResource = namedEntry?.custody?.resourceKey || req.resource;
        if (namedEntry && req.resource && req.resource !== targetResource) {
          throw new StateStoreError('custody-conflict', 'Venue does not own the requested workspace');
        }
        const existingCur = activeFence.getCustody(targetResource);
        const entry = namedEntry || [...managedVenues.values()].find(v => v.custody?.resourceKey === existingCur?.resourceKey);
        const expectedOldToken = existingCur?.containmentToken || null;
        let settledProof;
        // Verify host-wide workspace lock ownership/token and holder shutdown BEFORE mutating DB custody
        // so an allocator with a separate custody DB can NEVER clobber another live allocator's host lock!
        const canonicalTargetKey = existingCur?.resourceKey
          || (typeof targetResource === 'string' ? targetResource : null);
        if (canonicalTargetKey) {
          if (recoverProcessBoundary) await hostLockManager.recoverReservations(canonicalTargetKey, recoverProcessBoundary);
          settleHostTransfer(canonicalTargetKey);
          if (existingCur?.state === 'active' && existingCur.ownerKind === 'operator'
              && existingCur.ownerId === operatorId
              && existingCur.authorityIncarnation === activeFence.authorityIncarnation) {
            const lock = hostLockManager.assertTransferAllowed(canonicalTargetKey, expectedOldToken, { inspectOnly: true });
            if (!lock.exists) {
              throw new StateStoreError('custody-conflict', 'Operator custody has no matching host workspace lock');
            }
            if (req.expectedContainmentToken && req.expectedContainmentToken !== expectedOldToken
                && req.expectedContainmentToken !== lock.holder.transferredFrom) {
              throw new StateStoreError('custody-conflict', 'Workspace custody changed since takeover was requested');
            }
            return await acknowledgeOperatorTakeover({ ok: true, acquired: true, renewed: false, deduplicated: true, custody: existingCur });
          }
          if (existingCur?.ownerKind === 'operator' && existingCur.state !== 'released') {
            throw new StateStoreError('custody-conflict', 'Current operator must settle and release custody before another takeover');
          }
          if (req.expectedContainmentToken && req.expectedContainmentToken !== expectedOldToken) {
            throw new StateStoreError('custody-conflict', 'Workspace custody changed since takeover was requested');
          }
          hostLockManager.assertTransferAllowed(canonicalTargetKey, expectedOldToken, { managedLocally: Boolean(entry) });
        }
        if (entry) {
          if (entry.cleanupPending) throw new StateStoreError('venue-unsettled', 'Finish Venue shutdown cleanup before takeover');
          await disposeRuntime(entry);
          await entry.processBoundary.terminateAll();
          settledProof = entry.processBoundary.verifyStopped({
            containmentToken: entry.custody.containmentToken,
            authorityIncarnation: entry.custody.authorityIncarnation,
            processGroupId: entry.custody.processGroupId,
            method: 'operator-settled',
          });
        } else if (existingCur && existingCur.state !== 'released') {
          settledProof = await recoverStoppedCustody(existingCur, 'operator-settled');
        } else {
          settledProof = { stopped: true, method: 'operator-settled' };
        }
        if (entry && (entry.cleanupPending || disposingVenues.has(entry.venueId))) {
          throw new StateStoreError('venue-unsettled', 'Finish Venue shutdown cleanup before takeover');
        }
        let stagedKey = null;
        let res;
        const operatorBoundary = createProcessBoundary({ venueId: 'operator' });
        try {
          res = activeFence.operatorTakeover({
            resource: targetResource,
            operatorId,
            processGroupId: operatorBoundary.boundaryId,
            settledProof,
            recordReleaseOutbox: true,
            ...(req.ttlMs !== undefined ? { ttlMs: Number(req.ttlMs) } : {}),
            beforeCommitFn: (nextCustody) => {
              stagedKey = nextCustody.resourceKey;
              hostLockManager.stageTransfer(
                nextCustody.resourceKey,
                expectedOldToken,
                nextCustody.ownerId,
                nextCustody.containmentToken,
                { managedLocally: Boolean(entry), scope: transferScope },
              );
            },
          });
        } catch (err) {
          await operatorBoundary.terminateAll();
          operatorBoundary.verifyStopped();
          throw err;
        } finally {
          if (stagedKey) settleHostTransfer(stagedKey);
        }
        operatorBoundaries.set(res.custody.containmentToken, operatorBoundary);
        // Forget the managed Venue ONLY AFTER custody takeover and host-lock transfer have both succeeded!
        if (entry) {
          managedVenues.delete(entry.venueId);
        }
        return await acknowledgeOperatorTakeover({ ok: true, ...res });
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported allocator op: ${req.op}` };
    } catch (err) {
      return { ok: false, code: err.code || 'allocator-error', message: err.message || String(err) };
    }
  }

  async function handleVenueRpc(req) {
    if (!req || typeof req !== 'object') return { ok: false, message: 'Request must be a JSON object' };
    try { return await trackWork(() => dispatchVenueRpc(req)); }
    catch (err) { return { ok: false, code: err.code || 'venue-error', message: err.message }; }
  }

  async function dispatchVenueRpc(req) {
    try {
      if (req.op === 'venue.detach' && req.venueId) {
        if (disposingVenues.has(req.venueId)) {
          return { ok: false, code: 'venue-draining', message: 'Venue is checking worktree disposal; retry shortly' };
        }
        // Invalidate any stale in-flight startup reconciliation before awaiting any concurrent rehydration.
        if (req.historicalLease !== true) bumpVenueDetachGen(req.venueId);
        if (inFlightRehydrations.has(req.venueId)) {
          try { await inFlightRehydrations.get(req.venueId); } catch {}
        }
        const prior = readDisposalOutcome(req.venueId);
        if (prior && prior.leaseId === (req.leaseId ?? null) && prior.sessionId === (req.sessionId ?? null)) {
          if (prior.reply) return prior.reply;
          if (!existsSync(prior.workspace) || req.disposeIfClean !== true) {
            return { ok: false, code: 'disposal-unresolved', message: 'Worktree disposal was interrupted and could not be confirmed' };
          }
        }
      }
      let entry = managedVenues.get(req.venueId);
      if (!entry && (req.op === 'venue.attach' || req.op === 'status') && req.workspace) {
        entry = await rehydrateVenue(req);
      }
      if (!entry && req.op === 'venue.detach' && req.disposeIfClean === true && req.workspace) {
        entry = await rehydrateVenue(req);
      }
      if (!entry) {
        // Detaching an already-unloaded venue after an allocator restart (with no in-flight launch) is a clean no-op.
        if (req.op === 'venue.detach') {
          if (req.disposeIfClean === true || (req.workspace && !existsSync(req.workspace))) {
            return { ok: false, code: 'disposal-unresolved', message: 'Worktree could not be loaded and there is no confirmed disposal outcome' };
          }
          return { ok: true, venueId: req.venueId, sessionId: req.sessionId, detached: true, alreadyUnloaded: true };
        }
        return { ok: false, code: 'not-found', message: `Managed venue not found on ${machineId}: ${req.venueId}` };
      }
      if (entry.cleanupPending) {
        if (req.op === 'venue.detach') return { ok: true, venueId: req.venueId, sessionId: req.sessionId, detached: true };
        return { ok: false, code: 'venue-unsettled', message: 'Venue shutdown cleanup is pending' };
      }
      if (req.op === 'status') {
        const st = typeof entry.runtime?.status === 'function' ? await entry.runtime.status() : {};
        return {
          ok: true,
          venueId: entry.venueId,
          prefix: entry.prefix,
          workspace: entry.workspace,
          platform: entry.platform,
          tools: st.tools || entry.tools,
          venueModelRequests: st.venueModelRequests ?? 0,
          attachedSessions: st.attachedSessions || [],
        };
      }
      if (req.op === 'venue.attach') {
        if (disposingVenues.has(entry.venueId)) {
          return { ok: false, code: 'venue-draining', message: 'Venue is checking worktree disposal; retry shortly' };
        }
        if (typeof entry.runtime?.attach !== 'function') {
          return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, prefix: req.prefix || entry.prefix };
        }
        const res = await entry.runtime.attach(req);
        return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, ...res };
      }
      if (req.op === 'venue.executeMuxed') {
        if (disposingVenues.has(entry.venueId) || typeof entry.runtime?.executeMuxed !== 'function') {
          return { ok: false, code: 'venue-unavailable', message: 'Venue is not accepting muxed tool calls' };
        }
        return { ok: true, result: await entry.runtime.executeMuxed(req) };
      }
      if (req.op === 'venue.readCustomizationResource') {
        if (disposingVenues.has(entry.venueId) || typeof entry.runtime?.readCustomizationResource !== 'function') {
          return { ok: false, code: 'venue-unavailable', message: 'Venue is not accepting customization requests' };
        }
        return { ok: true, result: await entry.runtime.readCustomizationResource(req) };
      }
      if (req.op === 'venue.verifyQuiescent') {
        const quiescent = typeof entry.runtime?.verifyQuiescent === 'function'
          && await entry.runtime.verifyQuiescent() === true;
        return { ok: true, venueId: entry.venueId, quiescent };
      }
      if (req.op === 'venue.detach') {
        if (disposingVenues.has(entry.venueId)) {
          return { ok: false, code: 'venue-draining', message: 'Venue is checking worktree disposal; retry shortly' };
        }
        const reply = { ok: true, venueId: entry.venueId, sessionId: req.sessionId, detached: true };
        const checkDisposal = req.disposeIfClean === true && entry.kind === 'worktree';
        if (checkDisposal) disposingVenues.add(entry.venueId);
        try {
          if (typeof entry.runtime?.detach === 'function') await entry.runtime.detach(req);
          if (checkDisposal) {
            const source = entry.source?.path && existsSync(entry.source.path)
              ? entry.source : rehydrationSource({ ...req, sourceId: entry.sourceId });
            reply.disposal = await checkAndDisposeWorktree(entry, source, req, reply);
          }
          return reply;
        } finally {
          if (checkDisposal) disposingVenues.delete(entry.venueId);
        }
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported venue op: ${req.op}` };
    } catch (err) {
      return { ok: false, code: err.code || 'venue-error', message: err.message || String(err) };
    }
  }

  async function checkAndDisposeWorktree(entry, source, req, reply) {
    const retain = (reasons, dirtyState = 'unknown') => ({ disposed: false, dirtyState, reasons });
    try {
      if (!source?.path || (source.kind || 'worktree-root') !== 'worktree-root' || !existsSync(source.path)) {
        return retain(['disposal-unconfirmed:source-anchor-unavailable']);
      }
      assertContainedPath(canonicalRoot, realpathSync(entry.workspace));
      if (typeof entry.runtime?.status !== 'function' || typeof entry.runtime?.dispose !== 'function') {
        return retain(['writers-not-stopped']);
      }
      const status = await entry.runtime.status();
      if (status.attachedSessions?.length || Object.keys(status.connectivity || {}).length) {
        return retain(['venue-still-in-use']);
      }
      const allowTerminatedShellBoundary = entry.processBoundary?.containmentKind === 'cgroup';
      if (typeof entry.runtime.verifyQuiescent === 'function' && await entry.runtime.verifyQuiescent({ allowTerminatedShellBoundary }) !== true) {
        return retain(['writers-not-stopped']);
      }
      if (entry.cleanupPending || !makeCustodyValidator(entry.custody)()) return retain(['custody-unavailable']);
      let disposal = retain(['custody-unavailable']);
      await cleanupManagedVenue(entry, {
        requireWriterStop: true,
        async beforeRelease() {
          if (!makeCustodyValidator(entry.custody)()) return;
          assertWorkspaceGitConfigSafe(entry.workspace);
          assertWorkspaceGitConfigSafe(source.path);
          const boundary = createProvisioningBoundary?.({ venueId: entry.venueId })
            || createVenueProcessBoundary({ venueId: 'allocator-disposal' });
          let reservation = null;
          // Keep the host reservation recoverable through the Git process, not just the stopped Venue.
          entry.finishProvisioning = async () => {
            await boundary.terminateAll();
            if (boundary.verifyStopped().stopped !== true) throw new Error('Worktree disposal boundary has not been verified stopped');
            hostLockManager.releaseReservation(reservation);
          };
          try {
            reservation = hostLockManager.reserve(entry.custody.resourceKey, entry.venueId, boundary.boundaryId,
              { heldCustodyToken: entry.custody.containmentToken });
            const runGit = async ([, cwd, ...args]) => {
              if (!makeCustodyValidator(entry.custody)()) throw new Error('Workspace custody was lost during disposal');
              const result = await runAllocatorGit(cwd, args, boundary, { timeoutMs: 1200 });
              if (result.status !== 0) throw new Error((result.stderr || result.error || 'Git failed').trim());
              return result;
            };
            const verification = await verifyWorktreeTrueClean({
              workspaceDir: entry.workspace, intendedUpstreamRef: entry.intendedUpstreamRef, gitRunner: runGit,
            });
            if (!verification.clean) {
              disposal = retain(verification.reasons, verification.dirtyState);
              return;
            }
            const outcome = {
              venueId: entry.venueId, workspace: entry.workspace,
              leaseId: req.leaseId ?? null, sessionId: req.sessionId ?? null,
            };
            saveDisposalOutcome(outcome);
            disposal = await disposeCleanWorktree({
              repoPath: source.path, workspaceDir: entry.workspace, verification, gitRunner: runGit,
            });
            await finishManagedProvisioning(entry);
            saveDisposalOutcome({ ...outcome, reply: { ...reply, disposal } });
          } finally {
            await finishManagedProvisioning(entry);
          }
        },
      });
      return disposal;
    } catch (err) {
      if (!existsSync(entry.workspace)) {
        throw new StateStoreError('disposal-unresolved', 'Worktree has disappeared without a durable disposal acknowledgment');
      }
      if (readDisposalOutcome(entry.venueId) && existsSync(entry.workspace)) {
        rmSync(disposalOutcomePath(entry.venueId), { force: true });
      }
      return retain([`disposal-unconfirmed:${err.message}`]);
    }
  }

  /**
   * Reconciles active Venue attachments belonging to this machine from Gateway's authoritative
   * state store across Switchframe version updates or allocator restarts: rehydrates on-disk
   * worktree Venues and reconnects them to their live Host sessions automatically.
   */
  async function reconcileActiveAttachmentsImpl({ controlClient, onLog = null, recoveredOnly = false } = {}) {
    const readyRecoveries = new Set();
    if (recoveringVenues.size) {
      const unacknowledged = new Set(readQueuedHubReleases().map(r => r.containmentToken ?? r.proofOfStop?.containmentToken));
      for (const [venueId, custody] of recoveringVenues) {
        if (!managedVenues.get(venueId)?.cleanupPending && (!custody || !unacknowledged.has(custody.containmentToken))) {
          readyRecoveries.add(venueId);
        }
      }
    }
    if (!controlClient || typeof controlClient.call !== 'function') {
      return { attempted: 0, connected: 0, reconnecting: 0, skipped: 0 };
    }
    if (recoveredOnly && !readyRecoveries.size) return { attempted: 0, connected: 0, reconnecting: 0, skipped: 0 };
    const log = ev => { if (typeof onLog === 'function') onLog(ev); };
    const snap = await controlClient.call('observatory.snapshot', {});
    const venuesById = new Map((snap.venues || []).map(v => [v.venueId, v]));
    const sourcesById = new Map((snap.venueSources || []).filter(s => s.machineId === machineId).map(s => [s.sourceId, s]));
    const sessionsById = new Map((snap.sessions || []).map(s => [s.sessionId, s]));
    const hostsById = new Map((snap.hosts || []).map(h => [h.hostId, h]));

    const activeAtts = (snap.attachments || []).filter(a => {
      if (a.status !== 'attached' && a.status !== 'pending') return false;
      if (recoveredOnly && !readyRecoveries.has(a.venueId)) return false;
      if (recoveringVenues.has(a.venueId) && !readyRecoveries.has(a.venueId)) return false;
      const v = venuesById.get(a.venueId);
      if (!v || v.machineId?.trim().toLowerCase() !== machineId.trim().toLowerCase() || v.state === 'draining' || !v.workspace) return false;
      const s = sessionsById.get(a.sessionId);
      if (!s || s.status === 'closed' || s.status === 'suspended' || s.status === 'draining') return false;
      return true;
    });

    let connected = 0;
    let reconnecting = 0;
    let skipped = 0;
    const pendingRecoveries = new Set();

    for (const att of activeAtts) {
      const v = venuesById.get(att.venueId);
      const s = sessionsById.get(att.sessionId);
      const hostId = att.hostId || s?.metadata?.hostId || s?.machineId || null;
      const hostRec = hostId ? hostsById.get(hostId) : null;
      const startDetachGen = venueDetachGen.get(v.venueId) || 0;
      try {
        const attachmentPrefix = assertValidVenuePrefix(att.prefix || v.prefix, StateStoreError, { host: hostRec });
        const entry = await rehydrateVenue({
          venueId: v.venueId,
          sourceId: v.sourceId,
          prefix: v.prefix,
          workspace: v.workspace,
          repo: v.metadata?.repo || null,
          repoAnchor: v.metadata?.repoAnchor || null,
          branch: v.metadata?.branch || null,
          intendedUpstreamRef: v.metadata?.intendedUpstreamRef || null,
          codename: v.metadata?.codename || null,
        }, sourcesById.get(v.sourceId));
        if (!entry) {
          skipped += 1;
          pendingRecoveries.add(v.venueId);
          log({ event: 'venue-reconcile-skipped', venueId: v.venueId, reason: 'workspace-missing-or-unconfined', workspace: v.workspace });
          continue;
        }
        // Abort if an explicit venue.detach arrived while this venue was still launching.
        if (disposingVenues.has(v.venueId) || readDisposalOutcome(v.venueId)?.reply
            || (venueDetachGen.get(v.venueId) || 0) !== startDetachGen) {
          skipped += 1;
          log({ event: 'venue-reconcile-cancelled-by-detach', venueId: v.venueId, sessionId: att.sessionId });
          continue;
        }
        const attachReq = {
          op: 'venue.attach',
          sessionId: att.sessionId,
          ...venueProjectionOptions(hostRec),
          venueId: v.venueId,
          prefix: attachmentPrefix,
          leaseId: att.leaseId,
          expiresAt: att.leaseExpiresAt,
          hostId,
          hostService: hostRec?.service || s?.metadata?.hostService || 'ahp-host',
          hostRole: hostRec?.role || s?.metadata?.hostRole || 'provider',
          hostMachineId: hostRec?.machineId || s?.machineId || null,
          sessionUri: s?.metadata?.sessionUri || `ahp-session:/${att.sessionId}`,
        };
        let isConnected = false;
        if (typeof entry.runtime?.reconcileAttachment === 'function') {
          const out = await entry.runtime.reconcileAttachment(attachReq);
          if (out?.connected) { connected += 1; isConnected = true; }
          else reconnecting += 1;
        } else if (typeof entry.runtime?.attach === 'function') {
          await entry.runtime.attach(attachReq);
          connected += 1;
          isConnected = true;
        } else {
          connected += 1;
          isConnected = true;
        }
        // Complete Gateway confirmation for attachments that were still `pending` while this provider was offline.
        if (isConnected && att.status === 'pending') {
          await controlClient.call('venues.attach', {
            sessionId: att.sessionId,
            venueId: v.venueId,
            prefix: attachReq.prefix,
            ...(att.idempotencyKey ? { idempotencyKey: att.idempotencyKey } : {}),
          }).catch(err => {
            log({ event: 'venue-reconcile-confirm-error', venueId: v.venueId, sessionId: att.sessionId, error: err?.message || String(err) });
          });
        }
        log({ event: 'venue-reconciled', venueId: v.venueId, sessionId: att.sessionId, prefix: attachReq.prefix });
      } catch (err) {
        pendingRecoveries.add(v.venueId);
        skipped += 1;
        log({ event: 'venue-reconcile-failed', venueId: v.venueId, sessionId: att.sessionId, error: err?.message || String(err) });
      }
    }

    for (const id of pendingRecoveries) {
      if (!recoveringVenues.has(id)) recoveringVenues.set(id, null);
    }
    for (const id of readyRecoveries) {
      if (!pendingRecoveries.has(id)) recoveringVenues.delete(id);
    }
    const summary = { attempted: activeAtts.length, connected, reconnecting, skipped };
    if (activeAtts.length > 0) log({ event: 'venue-allocator-reconcile-complete', machineId, ...summary });
    return summary;
  }

  /**
   * Synchronizes this host's local custody table with Gateway Hub's authoritative fence over an
   * authenticated control channel (`syncFn` -> Hub `fence.sync`):
   * - Publishes active local custody grants and verified releases to the Hub so Hub disconnect
   *   handling always holds remote resources in `disconnect-grace` -> `awaiting-machine`.
   * - Advances local authority incarnation and immediately fences/terminates any managed Venue
   *   whose custody was superseded or fenced on the Gateway Hub!
   */
  async function syncWithHubAuthority({ syncFn } = {}) {
    if (typeof syncFn !== 'function') {
      throw new Error('syncWithHubAuthority requires a syncFn callback');
    }
    const canonicalMach = String(machineId || '').trim().toLowerCase();
    const activeEntries = activeFence.listCustody({ state: 'active', machineId });
    const sentTokensByResource = new Map(activeEntries.map(e => [e.resourceKey, e.containmentToken]));
    const releasesToSend = readQueuedHubReleases()
      .filter(r => String(r.resourceKey || '').split(':')[1]?.toLowerCase() === canonicalMach);
    const reply = await syncFn({
      machineId,
      custodyEntries: activeEntries,
      releasedKeys: releasesToSend.map(r => ({ resourceKey: r.resourceKey, proofOfStop: r.proofOfStop })),
    });
    const authInc = Number(reply?.authorityIncarnation);
    const fencedKeys = Array.isArray(reply?.fencedResourceKeys) ? reply.fencedResourceKeys : [];
    const fencedTargets = Array.isArray(reply?.fencedTargets) ? reply.fencedTargets : [];
    let syncOut = { authorityIncarnation: activeFence.authorityIncarnation, fencedResourceKeys: [] };
    if (Number.isInteger(authInc) && authInc >= 1) {
      syncOut = activeFence.syncFromAuthority({
        authorityIncarnation: authInc,
        fencedResourceKeys: fencedKeys,
        fencedTargets,
        expectedTokensByResource: sentTokensByResource,
      });
    }
    // Clear persisted pending stop-proof releases ONLY after Hub acknowledged and authority sync succeeded!
    if (releasesToSend.length > 0) {
      ackQueuedHubReleases(releasesToSend);
    }
    const fencedSet = new Set([...syncOut.fencedResourceKeys]);
    const terminatedVenues = [];
    const failedTerminations = [];
    for (const entry of [...managedVenues.values()]) {
      const stillValid = makeCustodyValidator(entry.custody)();
      // Check per-custody validity (token-bound!) rather than raw resourceKey so a delayed sync reply
      // for a previous owner on the same workspace never terminates a newly acquired replacement Venue!
      if (!stillValid || entry.cleanupPending) {
        if (!stillValid && !entry.cleanupPending) recoveringVenues.set(entry.venueId, entry.custody);
        try {
          await cleanupManagedVenue(entry);
          terminatedVenues.push(entry.venueId);
        } catch (err) {
          // Retain the managed Venue & held custody when shutdown cannot be verified!
          failedTerminations.push({ venueId: entry.venueId, error: err?.message || String(err) });
        }
      } else if (
        Array.isArray(reply?.acceptedKeys)
        && reply.acceptedKeys.includes(entry.custody?.resourceKey)
        && sentTokensByResource.get(entry.custody?.resourceKey) === entry.custody?.containmentToken
      ) {
        // Renew bounded local mutation lease strictly after Hub acknowledges this exact custody grant!
        try {
          activeFence.acquireWriteCustody({
            resource: entry.custody.resourceKey,
            ownerId: entry.custody.ownerId,
            ownerKind: entry.custody.ownerKind,
            processGroupId: entry.custody.processGroupId,
          });
        } catch {}
      }
    }
    return {
      authorityIncarnation: syncOut.authorityIncarnation,
      acceptedKeys: Array.isArray(reply?.acceptedKeys) ? reply.acceptedKeys : [],
      fencedResourceKeys: [...fencedSet],
      terminatedVenues,
      failedTerminations,
    };
  }

  function disposeVenues() {
    stopAdmissions();
    return disposing ??= disposeAdmittedVenues();
  }

  async function disposeAdmittedVenues() {
    await Promise.allSettled([...pendingWork]);
    for (const entry of [...managedVenues.values()]) {
      try { await cleanupManagedVenue(entry); } catch {}
    }
  }

  function closeFence() {
    stopAdmissions();
    if (pendingWork.size) throw new Error('Cannot close custody while allocator work is pending');
    hostLockManager.close();
    if (ownsResourceFence) {
      try { activeFence.close(); } catch {}
    }
  }

  function disposeAll({ beforeClose = null } = {}) {
    stopAdmissions();
    return closing ??= (async () => {
      await disposeVenues();
      try { if (beforeClose) await beforeClose(); }
      finally { closeFence(); }
    })();
  }

  return {
    machineId,
    worktreesRoot: canonicalRoot,
    sources: [...sourceMap.values()],
    managedVenues,
    resourceFence: activeFence,
    provision,
    rehydrateVenue,
    reconcileActiveAttachments,
    syncWithHubAuthority,
    setVenueRouting,
    handleAllocatorRpc,
    handleVenueRpc,
    stopAdmissions,
    disposeVenues,
    closeFence,
    disposeAll,
  };
}

export function createInternalAhpRpcStreamHandler(handler) {
  return async function onStream(gwStream, streamMeta) {
    if (streamMeta?.metadata?.via !== 'hub-control') {
      return { ok: false, code: 'forbidden', message: 'Internal AHP control provider requires Hub gateway-control/1 mediation' };
    }
    let chain = Promise.resolve();
    const reply = result => gwStream.write(Buffer.from(`${JSON.stringify(result)}\n`, 'utf8'));
    const parser = createNdjsonLineParser({
      maxLineBytes: MAX_VENUE_FILE_REQUEST_BYTES,
      onOversized() {
        reply({ ok: false, code: 'frame-too-large', message: 'AHP control request exceeds the encoded size limit' });
      },
      onLine(bytes) {
        const line = bytes.toString('utf8').trim();
        if (!line) return;
        chain = chain.then(async () => {
          let req;
          try { req = JSON.parse(line); }
          catch (err) {
            reply({ ok: false, code: 'invalid-json', message: err.message });
            return;
          }
          reply(await handler(req));
        }).catch(() => {});
      },
    });
    gwStream.onData(parser.push);
    gwStream.onClose?.(parser.halt);
    return { ok: true };
  };
}

/**
 * Registers the worktree allocator (`venue-allocator`) and dynamic Venue router (`venue`)
 * on an active Gateway connector, and optionally publishes declared `venueSources` into
 * `gateway-control/1`.
 */
export async function registerWorktreeAllocatorOnGateway({
  connector,
  allocator,
  controlClient = null,
  registerSources = true,
  allocatorService = 'venue-allocator',
  allocatorRole = 'provider',
  venueService = 'venue',
  venueRole = 'provider',
  generation = 1,
} = {}) {
  if (typeof allocator.setVenueRouting === 'function') {
    allocator.setVenueRouting({ service: venueService, role: venueRole });
  }
  const allocReg = await connector.registerProvider({
    service: allocatorService,
    role: allocatorRole,
    generation,
    capabilities: ['venue-allocator/1', 'git-worktree', 'zero-inference', 'venue-allocator.compute-worktree/1'],
    metadata: { worktreesRoot: allocator.worktreesRoot, sourceCount: allocator.sources.length },
    onStream: createInternalAhpRpcStreamHandler(req => allocator.handleAllocatorRpc(req)),
  });

  const venueReg = await connector.registerProvider({
    service: venueService,
    role: venueRole,
    generation,
    capabilities: ['tools-only', 'ahp/1.0', 'zero-inference'],
    metadata: { dynamicRouter: true },
    onStream: createInternalAhpRpcStreamHandler(req => allocator.handleVenueRpc(req)),
  });

  const registeredSources = [];
  if (registerSources && controlClient) {
    for (const s of allocator.sources) {
      const upserted = await controlClient.call('venueSources.upsert', {
        sourceId: s.sourceId,
        machineId: allocator.machineId,
        kind: s.kind || 'worktree-root',
        path: s.path,
        repo: s.repo || s.sourceId,
        defaultPrefix: s.defaultPrefix || deriveVenuePrefix(s.repo || s.sourceId),
        platform: s.platform || (process.platform === 'win32' ? 'windows' : (process.platform === 'darwin' ? 'macos' : 'linux')),
        capabilities: ['git-worktree', 'zero-inference', 'ahp-tools'],
        metadata: {
          allocatorService,
          allocatorRole,
          venueService,
          venueRole,
          ...(s.baseRef ? { baseRef: s.baseRef } : {}),
        },
      });
      registeredSources.push(upserted);
    }
  }

  return { allocReg, venueReg, registeredSources };
}
