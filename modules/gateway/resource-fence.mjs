import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, realpathSync } from 'node:fs';
import { dirname, posix as posixPath } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isLocalBoundaryStopProof } from './custody-attestation.mjs';
import { assertPrincipal } from './principal.mjs';
import { withAuthorityDatabase } from './authority-restore-guard.mjs';

// Phase 7.3: Resource-Boundary Fencing & Custody Manager for Aperture Gateway.
// Separates execution lease, resource custody, and mutation permission keyed strictly to the
// host-resolved canonical underlying resource (never an alias):
// - Enforces exclusive write custody with stop proof bound to the current containment token,
//   process group, and authority incarnation before release, transfer, or takeover.
// - Handles SSH/host disconnects via bounded grace without permitting dual writers,
//   visibly holding unreachable host resources in `awaiting-machine` while allowing
//   independent work on other healthy hosts.
// - Validates persisted authority incarnation inside custody transactions so stale handles
//   cannot admit custody or regress authority after another handle advances incarnation.

export const RESOURCE_FENCE_SCHEMA_VERSION = 1;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const SAFE_KIND_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const SAFE_MACHINE_RE = /^[a-z0-9][a-z0-9._:@/-]{0,127}$/u;
const DEFAULT_DISCONNECT_GRACE_MS = 30_000;
const ALLOWED_STOP_METHODS = new Set([
  'process-tree-exit', 'container-stopped', 'host-reconciled', 'operator-settled',
]);
const ALLOWED_STOP_VERIFIERS = new Set([
  'os-process-boundary', 'container-runtime', 'host-reconciler', 'operator-attestation',
]);

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}: expected safe identifier`);
  }
  return val;
}

export function assertCustodyOperatorId(value) {
  return assertPrincipal(value, 'operatorId');
}

/**
 * Verifies whether a local OS process / process group ID has exited (`ESRCH`).
 * Useful as a host-side stop-evidence check before releasing or transferring custody.
 */
export function isLocalProcessStopped(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err?.code === 'ESRCH';
  }
}

function canonicalizePathString(rawPath, label = 'resource.path') {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0 || rawPath.includes('\0')) {
    throw new Error(`${label} is required`);
  }
  // Paths can come from another OS. Recognize Windows roots from their spelling,
  // not from the Gateway's OS; a backslash beneath a POSIX root is a filename character.
  const windowsPath = /^[A-Za-z]:[/\\]/u.test(rawPath) || /^(?:\\\\|\/\/)[^/\\]+[/\\][^/\\]+(?:[/\\]|$)/u.test(rawPath);
  const slashed = windowsPath ? rawPath.replaceAll('\\', '/') : rawPath;

  // Windows UNC path: //server/share[/rest] -> case-insensitive normalized //server/share[/rest]
  const unc = windowsPath && slashed.match(/^\/\/([^/]+)\/([^/]+)(\/.*)?$/u);
  if (unc) {
    const server = unc[1].toLowerCase();
    const share = unc[2].toLowerCase();
    if (server === '.' || server === '..' || share === '.' || share === '..') {
      throw new Error(`Invalid UNC resource path: ${rawPath}`);
    }
    const rawRest = unc[3] || '';
    if (/(?:^|\/)\.\.(?:\/|$)/u.test(rawRest)) {
      throw new Error(`Refusing relative traversal resource path: ${rawPath}`);
    }
    const normRest = rawRest ? (posixPath.normalize(rawRest).replace(/\/+$/u, '') || '') : '';
    if (normRest === '/..' || normRest.startsWith('/../') || normRest === '..') {
      throw new Error(`Refusing relative traversal resource path: ${rawPath}`);
    }
    return `//${server}/${share}${normRest === '/' ? '' : normRest.toLowerCase()}`;
  }

  // Windows drive-letter path: C:/foo/bar -> lowercase drive & path
  const winDrive = slashed.match(/^([A-Za-z]):(\/.*)$/u);
  if (winDrive) {
    if (/(?:^|\/)\.\.(?:\/|$)/u.test(winDrive[2])) {
      throw new Error(`Refusing relative traversal resource path: ${rawPath}`);
    }
    const normRest = posixPath.normalize(winDrive[2]).replace(/\/+$/u, '') || '/';
    return `${winDrive[1].toLowerCase()}:${normRest.toLowerCase()}`;
  }

  // POSIX absolute path: must start with /
  if (!slashed.startsWith('/')) {
    throw new Error(`Resource path must be absolute: ${rawPath}`);
  }
  if (/(?:^|\/)\.\.(?:\/|$)/u.test(slashed)) {
    throw new Error(`Refusing relative traversal resource path: ${rawPath}`);
  }
  return posixPath.normalize(slashed).replace(/\/+$/u, '') || '/';
}

/**
 * Validates that a string resource key is already strictly canonical and refuses any alias,
 * traversal, unnormalized spelling, or uppercase machine/drive/UNC variant.
 */
export function assertCanonicalResourceKey(resourceKey) {
  if (typeof resourceKey !== 'string' || resourceKey.length === 0) {
    throw new Error('Resource key must be a non-empty string');
  }
  const firstColon = resourceKey.indexOf(':');
  const secondColon = firstColon > 0 ? resourceKey.indexOf(':', firstColon + 1) : -1;
  if (firstColon <= 0 || secondColon <= firstColon + 1 || secondColon === resourceKey.length - 1) {
    throw new Error(`Invalid resource key format: "${resourceKey}"`);
  }
  const kind = resourceKey.slice(0, firstColon);
  const machineId = resourceKey.slice(firstColon + 1, secondColon);
  const rest = resourceKey.slice(secondColon + 1);
  if (!SAFE_KIND_RE.test(kind)) {
    throw new Error(`Non-canonical resource kind in key: "${resourceKey}"`);
  }
  if (!SAFE_MACHINE_RE.test(machineId)) {
    throw new Error(`Non-canonical machineId in key: "${resourceKey}"`);
  }
  if (kind === 'container') {
    const parts = rest.split(':');
    if (parts.length !== 2 || !SAFE_KIND_RE.test(parts[0]) || !SAFE_MACHINE_RE.test(parts[1])) {
      throw new Error(`Non-canonical container resource key: "${resourceKey}"`);
    }
    return { resourceKey, kind, machineId };
  }
  const canonicalRest = canonicalizePathString(rest, 'resourceKey.path');
  const expected = `${kind}:${machineId}:${canonicalRest}`;
  if (resourceKey !== expected) {
    throw new Error(`Non-canonical resource key "${resourceKey}" (expected "${expected}")`);
  }
  return { resourceKey, kind, machineId };
}

/**
 * Normalizes an underlying resource descriptor into a canonical resource key using a
 * host-resolved identity (never trusting an unresolved path alias or symlink spelling).
 */
export function normalizeResourceKey(resource, { resolvePath = null } = {}) {
  if (!resource || typeof resource !== 'object') {
    throw new Error('Resource descriptor must be an object');
  }
  const kind = assertSafeId(resource.kind || 'worktree', 'resource.kind').toLowerCase();
  const machineId = assertSafeId(resource.machineId, 'resource.machineId').toLowerCase();
  if (kind === 'container') {
    const engine = assertSafeId(resource.engine || 'podman', 'resource.engine').toLowerCase();
    const containerId = assertSafeId(resource.containerId, 'resource.containerId').toLowerCase();
    return `container:${machineId}:${engine}:${containerId}`;
  }

  let resolved = null;
  if (typeof resolvePath === 'function') {
    resolved = resolvePath(resource);
    if (typeof resolved !== 'string' || resolved.trim().length === 0) {
      throw new Error(`Host path resolver could not resolve resource path: ${String(resource.path || '')}`);
    }
  } else if (typeof resource.resolvedPath === 'string' && resource.resolvedPath.trim().length > 0) {
    resolved = resource.resolvedPath;
  } else if (typeof resource.path === 'string' && resource.path.trim().length > 0) {
    const raw = resource.path;
    if (!existsSync(raw)) {
      throw new Error(
        `Unresolved resource path "${raw}": supply a host-resolved resolvedPath, an existing local path, or a resolvePath hook`,
      );
    }
    resolved = realpathSync(raw);
  } else {
    throw new Error('Resource path or host-resolved resolvedPath is required');
  }

  const canonical = canonicalizePathString(resolved, 'resource.resolvedPath');
  return `${kind}:${machineId}:${canonical}`;
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

export function openResourceFence(dbPath = ':memory:', opts = {}) {
  return withAuthorityDatabase(dbPath, release => openGuardedResourceFence(dbPath, opts, release));
}

function openGuardedResourceFence(dbPath, {
  initialIncarnation = undefined,
  disconnectGraceMs = DEFAULT_DISCONNECT_GRACE_MS,
  nowMs = () => Date.now(),
  localMachineId = null,
  resolvePath = null,
  verifyStopProof = null,
}, releaseRestoreGuard) {
  const localMachine = localMachineId === null ? null : assertSafeId(localMachineId, 'localMachineId').toLowerCase();
  if (initialIncarnation !== undefined && (!Number.isInteger(initialIncarnation) || initialIncarnation < 1)) {
    throw new Error('initialIncarnation must be a positive integer');
  }

  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    const existed = existsSync(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    if (existsSync(dbPath)) {
      const ro = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const hasMeta = ro.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
        if (hasMeta) {
          const row = ro.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
          if (row && Number(row.value) > RESOURCE_FENCE_SCHEMA_VERSION) {
            throw new Error(`Unsupported resource-fence schemaVersion ${row.value}`);
          }
        }
      } finally {
        ro.close();
      }
      tightenPrivateFile(dbPath);
    } else if (process.platform !== 'win32') {
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch { /* Proceed if created concurrently. */ }
    }
  }

  const db = new DatabaseSync(dbPath);
  const currentIso = () => new Date(nowMs()).toISOString();
  let handleIncarnation = 1;

  try {
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS resource_custody (
        resource_key TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        owner_kind TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        authority_incarnation INTEGER NOT NULL,
        process_group_id TEXT,
        containment_token TEXT NOT NULL,
        state TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        lease_expires_at TEXT NOT NULL,
        disconnected_at TEXT,
        grace_until TEXT,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS consumed_releases (
        resource_key TEXT NOT NULL,
        containment_token TEXT NOT NULL,
        released_at TEXT NOT NULL,
        PRIMARY KEY (resource_key, containment_token)
      );
      CREATE TABLE IF NOT EXISTS pending_hub_releases (
        resource_key TEXT NOT NULL,
        containment_token TEXT NOT NULL,
        proof_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (resource_key, containment_token)
      );
      CREATE INDEX IF NOT EXISTS idx_custody_machine ON resource_custody(machine_id, state);
    `);

    if (dbPath !== ':memory:') {
      tightenPrivateFile(dbPath);
      tightenPrivateFile(`${dbPath}-wal`);
      tightenPrivateFile(`${dbPath}-shm`);
    }

    // Initialize metadata and authorityIncarnation atomically and monotonically.
    db.exec('BEGIN IMMEDIATE');
    try {
      const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
      if (!existingVer) {
        db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(RESOURCE_FENCE_SCHEMA_VERSION));
      }
      const existingInc = db.prepare('SELECT value FROM meta WHERE key = ?').get('authorityIncarnation');
      const persisted = existingInc ? Number(existingInc.value) : null;
      if (persisted !== null && (!Number.isInteger(persisted) || persisted < 1)) {
        throw new Error(`Corrupt persisted authorityIncarnation: ${String(existingInc.value)}`);
      }
      if (initialIncarnation !== undefined) {
        if (persisted !== null && initialIncarnation < persisted) {
          throw new Error(`Cannot initialize resource-fence at stale incarnation ${initialIncarnation} (persisted: ${persisted})`);
        }
        handleIncarnation = initialIncarnation;
      } else {
        handleIncarnation = persisted ?? 1;
      }
      if (persisted === null || handleIncarnation > persisted) {
        db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .run('authorityIncarnation', String(handleIncarnation));
        if (persisted !== null && handleIncarnation > persisted) {
          db.prepare(`
            UPDATE resource_custody
            SET state = 'fenced-prior-incarnation', updated_at = ?
            WHERE authority_incarnation < ? AND state IN ('active', 'disconnect-grace')
          `).run(currentIso(), handleIncarnation);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  } catch (initErr) {
    try { db.close(); } catch { /* Best-effort close on failed init. */ }
    throw initErr;
  }

  function readPersistedIncarnation() {
    const row = db.prepare('SELECT value FROM meta WHERE key = ?').get('authorityIncarnation');
    const n = row ? Number(row.value) : NaN;
    if (!Number.isInteger(n) || n < 1) {
      throw new Error(`Corrupt persisted authorityIncarnation: ${String(row?.value)}`);
    }
    return n;
  }

  function assertHandleCurrent(persisted, requestedIncarnation = handleIncarnation) {
    if (handleIncarnation !== persisted) {
      throw new Error(`Stale resource-fence handle: handle incarnation ${handleIncarnation} != persisted ${persisted}`);
    }
    if (requestedIncarnation !== persisted) {
      throw new Error(`Stale authorityIncarnation ${requestedIncarnation} (persisted: ${persisted})`);
    }
  }

  function resolveKeyAndMachine(resource, { forAcquire = false } = {}) {
    if (typeof resource === 'string') {
      const parsed = assertCanonicalResourceKey(resource);
      if (parsed.kind !== 'container') {
        const prefix = `${parsed.kind}:${parsed.machineId}:`;
        const pathPart = parsed.resourceKey.slice(prefix.length);
        if (typeof resolvePath === 'function') {
          const resolved = resolvePath({ kind: parsed.kind, machineId: parsed.machineId, path: pathPart });
          const canon = `${prefix}${canonicalizePathString(resolved, 'resourceKey.resolvedPath')}`;
          if (canon !== parsed.resourceKey) {
            throw new Error(`String resource key "${parsed.resourceKey}" is an alias of "${canon}"`);
          }
        } else if (parsed.machineId === localMachine && existsSync(pathPart)) {
          const real = canonicalizePathString(realpathSync(pathPart), 'resourceKey.realpath');
          const canon = `${prefix}${real}`;
          if (canon !== parsed.resourceKey) {
            throw new Error(`String resource key "${parsed.resourceKey}" is a symlink alias of "${canon}"`);
          }
        } else if (forAcquire) {
          const existing = db.prepare('SELECT 1 FROM resource_custody WHERE resource_key = ?').get(parsed.resourceKey);
          if (!existing) {
            throw new Error(`Cannot acquire custody on unverified string resource key "${parsed.resourceKey}"; supply a host-resolved descriptor`);
          }
        }
      }
      return { resourceKey: parsed.resourceKey, machineId: parsed.machineId };
    }
    if (resource && typeof resource === 'object' && typeof resolvePath !== 'function'
        && String(resource.kind || 'worktree').toLowerCase() !== 'container'
        && String(resource.machineId || '').toLowerCase() !== localMachine
        && !(typeof resource.resolvedPath === 'string' && resource.resolvedPath.trim())) {
      throw new Error('Remote workspace requires a host-resolved resolvedPath');
    }
    const resourceKey = normalizeResourceKey(resource, { resolvePath });
    const parsed = assertCanonicalResourceKey(resourceKey);
    return { resourceKey: parsed.resourceKey, machineId: parsed.machineId };
  }

  function formatRow(r) {
    if (!r) return null;
    return {
      resourceKey: r.resource_key,
      ownerId: r.owner_id,
      ownerKind: r.owner_kind,
      machineId: r.machine_id,
      authorityIncarnation: r.authority_incarnation,
      processGroupId: r.process_group_id,
      containmentToken: r.containment_token,
      state: r.state,
      acquiredAt: r.acquired_at,
      leaseExpiresAt: r.lease_expires_at,
      disconnectedAt: r.disconnected_at,
      graceUntil: r.grace_until,
      updatedAt: r.updated_at,
    };
  }

  function assertValidStopProof(existing, proof, { remoteHostVerified = false } = {}) {
    if (!proof || typeof proof !== 'object' || proof.stopped !== true) {
      throw new Error('Custody transfer/release requires verified proofOfStop ({ stopped: true, method, containmentToken, authorityIncarnation, verifiedBy, verifiedAt })');
    }
    if (!ALLOWED_STOP_METHODS.has(proof.method)) {
      throw new Error(`Invalid proofOfStop method: ${String(proof.method)}`);
    }
    if (existing) {
      if (proof.containmentToken !== existing.containment_token) {
        throw new Error(
          `proofOfStop containmentToken mismatch for "${existing.resource_key}": evidence is not bound to current custody`,
        );
      }
      if (proof.authorityIncarnation !== existing.authority_incarnation) {
        throw new Error(
          `proofOfStop authorityIncarnation (${String(proof.authorityIncarnation)}) does not match held custody (${existing.authority_incarnation})`,
        );
      }
      if (existing.process_group_id !== null && proof.processGroupId !== existing.process_group_id) {
        throw new Error(
          `proofOfStop processGroupId (${String(proof.processGroupId)}) does not match held process group (${existing.process_group_id})`,
        );
      }

      // Require trusted host/container verification metadata and live OS termination checks
      // (never allow a bare `{ stopped: true }` object to release custody while a writer is alive).
      if (typeof verifyStopProof === 'function') {
        const res = verifyStopProof(formatRow(existing), proof);
        const verified = res === true || (res && typeof res === 'object' && res.verified === true);
        if (!verified) {
          throw new Error(`Host/container stop verifier rejected proofOfStop for "${existing.resource_key}"`);
        }
      } else {
        if (!remoteHostVerified && (!isLocalBoundaryStopProof(proof)
            || (existing.process_group_id !== null && proof.boundaryId !== existing.process_group_id))) {
          throw new Error(`proofOfStop for "${existing.resource_key}" requires trusted process-boundary verification`);
        }
        if (typeof proof.verifiedBy !== 'string' || !ALLOWED_STOP_VERIFIERS.has(proof.verifiedBy)) {
          throw new Error(
            `proofOfStop for "${existing.resource_key}" requires trusted verifiedBy (${[...ALLOWED_STOP_VERIFIERS].join('|')}) or a configured verifyStopProof hook`,
          );
        }
        if (typeof proof.verifiedAt !== 'string' || Number.isNaN(Date.parse(proof.verifiedAt))) {
          throw new Error(`proofOfStop for "${existing.resource_key}" requires a valid ISO verifiedAt timestamp`);
        }
        if (proof.method === 'process-tree-exit') {
          if (!Array.isArray(proof.pids)) {
            throw new Error(`process-tree-exit proofOfStop for "${existing.resource_key}" must include verified pids array from OS process boundary`);
          }
          for (const pid of proof.pids) {
            if (!Number.isInteger(pid) || pid <= 0) {
              throw new Error(`Invalid PID in proofOfStop.pids: ${String(pid)}`);
            }
            // Only probe local OS PIDs for local-host custody; remote machine PIDs live in another OS namespace
            // and are verified at the authenticated host boundary before synchronization!
            if (!remoteHostVerified && !isLocalProcessStopped(pid)) {
              throw new Error(`Host process verifier rejected proofOfStop for "${existing.resource_key}": PID ${pid} is still running`);
            }
          }
        }
        if (proof.method === 'container-stopped') {
          if (proof.verifiedBy !== 'container-runtime' || typeof proof.containerId !== 'string' || !proof.containerId.trim()) {
            throw new Error(`container-stopped proofOfStop for "${existing.resource_key}" requires container-runtime verification and containerId`);
          }
        }
      }
    }
  }

  function advanceIncarnation(nextIncarnation) {
    if (!Number.isInteger(nextIncarnation) || nextIncarnation < 1) {
      throw new Error(`nextIncarnation (${String(nextIncarnation)}) must be a positive integer`);
    }
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      if (handleIncarnation !== persisted) {
        throw new Error(`Stale resource-fence handle (${handleIncarnation}) cannot advance persisted incarnation (${persisted})`);
      }
      if (nextIncarnation <= persisted) {
        throw new Error(`nextIncarnation (${nextIncarnation}) must exceed persisted (${persisted})`);
      }
      db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(nextIncarnation), 'authorityIncarnation');
      // Fence every active automated custody from prior incarnations (cannot mutate until settled/re-acquired).
      db.prepare(`
        UPDATE resource_custody
        SET state = 'fenced-prior-incarnation', updated_at = ?
        WHERE authority_incarnation < ? AND state IN ('active', 'disconnect-grace')
      `).run(nowIso, nextIncarnation);
      db.exec('COMMIT');
      handleIncarnation = nextIncarnation;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { authorityIncarnation: handleIncarnation };
  }

  function acquireWriteCustody({
    resource,
    ownerId,
    ownerKind = 'worker',
    authorityIncarnation = handleIncarnation,
    processGroupId = null,
    ttlMs = 300_000,
  } = {}) {
    const { resourceKey, machineId: safeMachine } = resolveKeyAndMachine(resource, { forAcquire: true });
    const safeOwner = ownerKind === 'operator' ? assertCustodyOperatorId(ownerId) : assertSafeId(ownerId, 'ownerId');
    if (ownerKind !== 'worker' && ownerKind !== 'operator') {
      throw new Error(`Invalid ownerKind: ${String(ownerKind)}`);
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 1000) throw new Error('ttlMs must be >= 1000');

    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expIso = new Date(now + Math.floor(ttlMs)).toISOString();
    const containmentToken = `ct-${randomUUID()}`;

    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, authorityIncarnation);

      const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      if (existing) {
        if (existing.state === 'awaiting-machine') {
          throw new Error(`Resource "${resourceKey}" is held in awaiting-machine custody; cannot schedule dual writer`);
        }
        if (existing.state === 'active' || existing.state === 'disconnect-grace') {
          const sameProcessBoundary = (existing.process_group_id ?? null) === (processGroupId ?? null);
          if (
            existing.owner_id === safeOwner
            && existing.owner_kind === ownerKind
            && sameProcessBoundary
            && existing.authority_incarnation === persisted
            && existing.state === 'active'
          ) {
            db.prepare('UPDATE resource_custody SET lease_expires_at = ?, updated_at = ? WHERE resource_key = ?')
              .run(expIso, nowIso, resourceKey);
            const updated = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
            db.exec('COMMIT');
            return { acquired: true, renewed: true, custody: formatRow(updated) };
          }
          throw new Error(`Resource "${resourceKey}" write custody already held by "${existing.owner_id}" (state=${existing.state})`);
        }
        if (existing.state === 'fenced-prior-incarnation') {
          throw new Error(`Resource "${resourceKey}" holds unsettled prior-incarnation custody; verify process-tree stop before re-acquiring`);
        }
      }

      db.prepare(`
        INSERT INTO resource_custody (
          resource_key, owner_id, owner_kind, machine_id, authority_incarnation,
          process_group_id, containment_token, state, acquired_at, lease_expires_at,
          disconnected_at, grace_until, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL, NULL, ?)
        ON CONFLICT(resource_key) DO UPDATE SET
          owner_id = excluded.owner_id,
          owner_kind = excluded.owner_kind,
          machine_id = excluded.machine_id,
          authority_incarnation = excluded.authority_incarnation,
          process_group_id = excluded.process_group_id,
          containment_token = excluded.containment_token,
          state = 'active',
          acquired_at = excluded.acquired_at,
          lease_expires_at = excluded.lease_expires_at,
          disconnected_at = NULL,
          grace_until = NULL,
          updated_at = excluded.updated_at
      `).run(resourceKey, safeOwner, ownerKind, safeMachine, persisted, processGroupId, containmentToken, nowIso, expIso, nowIso);

      const saved = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      db.exec('COMMIT');
      return { acquired: true, renewed: false, custody: formatRow(saved) };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function releaseCustody({ resource, ownerId, proofOfStop } = {}) {
    const { resourceKey } = resolveKeyAndMachine(resource);
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      if (!existing || existing.state === 'released') {
        assertValidStopProof(null, proofOfStop);
        db.exec('COMMIT');
        return { released: false, reason: 'not-held' };
      }
      if (ownerId && existing.owner_id !== ownerId) {
        throw new Error(`Cannot release "${resourceKey}": owned by "${existing.owner_id}", not "${ownerId}"`);
      }
      assertValidStopProof(existing, proofOfStop);
      db.prepare("UPDATE resource_custody SET state = 'released', updated_at = ? WHERE resource_key = ?").run(nowIso, resourceKey);
      db.prepare(
        'INSERT OR IGNORE INTO consumed_releases (resource_key, containment_token, released_at) VALUES (?, ?, ?)',
      ).run(resourceKey, existing.containment_token, nowIso);
      db.exec('COMMIT');
      return { released: true, resourceKey, previousOwner: existing.owner_id };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function transferCustody({
    resource,
    fromOwnerId,
    toOwnerId,
    toOwnerKind = 'worker',
    toProcessGroupId = null,
    proofOfStop,
    ttlMs = 300_000,
  } = {}) {
    const { resourceKey, machineId: safeMachine } = resolveKeyAndMachine(resource);
    const safeToOwner = toOwnerKind === 'operator' ? assertCustodyOperatorId(toOwnerId) : assertSafeId(toOwnerId, 'toOwnerId');
    if (toOwnerKind !== 'worker' && toOwnerKind !== 'operator') {
      throw new Error(`Invalid toOwnerKind: ${String(toOwnerKind)}`);
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 1000) throw new Error('ttlMs must be >= 1000');

    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expIso = new Date(now + Math.floor(ttlMs)).toISOString();
    const containmentToken = `ct-${randomUUID()}`;

    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);

      const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      if (!existing || existing.state === 'released') {
        throw new Error(`Cannot transfer "${resourceKey}": no active custody held`);
      }
      if (fromOwnerId && existing.owner_id !== fromOwnerId) {
        throw new Error(`Cannot transfer "${resourceKey}": owned by "${existing.owner_id}", not "${fromOwnerId}"`);
      }
      assertValidStopProof(existing, proofOfStop);
      db.prepare('INSERT OR IGNORE INTO consumed_releases (resource_key, containment_token, released_at) VALUES (?, ?, ?)')
        .run(resourceKey, existing.containment_token, nowIso);

      db.prepare(`
        UPDATE resource_custody
        SET owner_id = ?, owner_kind = ?, machine_id = ?, authority_incarnation = ?,
            process_group_id = ?, containment_token = ?, state = 'active',
            acquired_at = ?, lease_expires_at = ?, disconnected_at = NULL, grace_until = NULL, updated_at = ?
        WHERE resource_key = ?
      `).run(safeToOwner, toOwnerKind, safeMachine, persisted, toProcessGroupId, containmentToken, nowIso, expIso, nowIso, resourceKey);

      const saved = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      db.exec('COMMIT');
      return { acquired: true, renewed: false, previousOwner: existing.owner_id, custody: formatRow(saved) };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Marks all active custody held on a disconnected host into bounded `disconnect-grace`
   * WITHOUT extending authorization or allowing dual writers.
   * Validates the reporting handle's persisted incarnation inside the transaction and restricts
   * updates strictly to the current authority incarnation.
   */
  function reportMachineDisconnect(machineId, { graceMs = disconnectGraceMs } = {}) {
    const safeMachine = assertSafeId(machineId, 'machineId').toLowerCase();
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const graceUntil = new Date(now + Math.max(0, Math.floor(graceMs))).toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      const res = db.prepare(`
        UPDATE resource_custody
        SET state = 'disconnect-grace', disconnected_at = ?, grace_until = ?, updated_at = ?
        WHERE machine_id = ? AND state = 'active' AND authority_incarnation = ?
      `).run(nowIso, graceUntil, nowIso, safeMachine, persisted);
      db.exec('COMMIT');
      return { machineId: safeMachine, affectedResources: Number(res.changes), graceUntil };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Transitions disconnected resources past their grace window visibly into `awaiting-machine`
   * custody holds ("last seen clean" is never proof of quiescence).
   */
  function evaluatePartitions() {
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      const rows = db.prepare(`
        SELECT resource_key, machine_id, owner_id FROM resource_custody
        WHERE state = 'disconnect-grace' AND authority_incarnation = ? AND grace_until IS NOT NULL AND grace_until <= ?
      `).all(persisted, nowIso);
      if (rows.length > 0) {
        db.prepare(`
          UPDATE resource_custody
          SET state = 'awaiting-machine', updated_at = ?
          WHERE state = 'disconnect-grace' AND authority_incarnation = ? AND grace_until IS NOT NULL AND grace_until <= ?
        `).run(nowIso, persisted, nowIso);
      }
      db.exec('COMMIT');
      return {
        transitionedToAwaitingMachine: rows.map(r => ({
          resourceKey: r.resource_key,
          machineId: r.machine_id,
          ownerId: r.owner_id,
        })),
      };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Synchronizes a host-side fence forward to a newer authoritative Gateway incarnation and/or
   * explicitly fenced resource keys received over an authenticated Hub control message.
   */
  function syncFromAuthority({
    authorityIncarnation,
    fencedResourceKeys = [],
    fencedTargets = [],
    expectedTokensByResource = null,
  } = {}) {
    if (!Number.isInteger(authorityIncarnation) || authorityIncarnation < 1) {
      throw new Error(`Invalid authoritative authorityIncarnation: ${String(authorityIncarnation)}`);
    }
    const nowIso = currentIso();
    const fencedKeys = [];
    const expectedMap = expectedTokensByResource instanceof Map
      ? expectedTokensByResource
      : (expectedTokensByResource && typeof expectedTokensByResource === 'object'
        ? new Map(Object.entries(expectedTokensByResource))
        : null);
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      // Reject stale out-of-order authority replies BEFORE applying any fencedResourceKeys!
      if (authorityIncarnation < persisted) {
        throw new Error(`Stale authority sync reply: incarnation ${authorityIncarnation} < local persisted ${persisted}`);
      }
      if (authorityIncarnation > persisted) {
        db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(authorityIncarnation), 'authorityIncarnation');
        const rows = db.prepare(`
          SELECT resource_key FROM resource_custody
          WHERE authority_incarnation < ? AND state IN ('active', 'disconnect-grace')
        `).all(authorityIncarnation);
        for (const r of rows) fencedKeys.push(r.resource_key);
        db.prepare(`
          UPDATE resource_custody
          SET state = 'fenced-prior-incarnation', updated_at = ?
          WHERE authority_incarnation < ? AND state IN ('active', 'disconnect-grace')
        `).run(nowIso, authorityIncarnation);
        handleIncarnation = authorityIncarnation;
      } else {
        handleIncarnation = persisted;
      }
      // Bind explicit fences to ALL reported containmentTokens per resourceKey so when
      // `reconcileHostCustody` reports multiple tokens for one resource (e.g. rejected token B
      // plus held token A), a later target NEVER overwrites an earlier rejected token!
      const tokenBoundTargets = new Map(); // resourceKey -> Set<string> | null (null = wildcard)
      if (Array.isArray(fencedTargets)) {
        for (const t of fencedTargets) {
          if (!t || typeof t.resourceKey !== 'string' || !t.resourceKey) continue;
          if (typeof t.containmentToken === 'string' && t.containmentToken) {
            if (!tokenBoundTargets.has(t.resourceKey)) tokenBoundTargets.set(t.resourceKey, new Set());
            const existingSet = tokenBoundTargets.get(t.resourceKey);
            if (existingSet) existingSet.add(t.containmentToken);
          } else {
            tokenBoundTargets.set(t.resourceKey, null);
          }
        }
      }
      if (Array.isArray(fencedResourceKeys)) {
        for (const rk of fencedResourceKeys) {
          if (typeof rk !== 'string' || !rk) continue;
          let targetTokens = null;
          if (tokenBoundTargets.has(rk)) {
            targetTokens = tokenBoundTargets.get(rk);
          } else if (expectedMap && expectedMap.get(rk)) {
            targetTokens = new Set([expectedMap.get(rk)]);
          }
          let changed = 0;
          if (targetTokens instanceof Set && targetTokens.size > 0) {
            for (const tok of targetTokens) {
              const res = db.prepare(`
                UPDATE resource_custody
                SET state = 'fenced-prior-incarnation', updated_at = ?
                WHERE resource_key = ? AND containment_token = ? AND state IN ('active', 'disconnect-grace')
              `).run(nowIso, rk, tok);
              changed += Number(res.changes || 0);
            }
          } else {
            const res = db.prepare(`
              UPDATE resource_custody
              SET state = 'fenced-prior-incarnation', updated_at = ?
              WHERE resource_key = ? AND state IN ('active', 'disconnect-grace')
            `).run(nowIso, rk);
            changed += Number(res.changes || 0);
          }
          if (changed > 0 && !fencedKeys.includes(rk)) fencedKeys.push(rk);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { authorityIncarnation: handleIncarnation, fencedResourceKeys: fencedKeys };
  }

  function reconcileHostCustody({ machineId, custodyEntries = [], releasedKeys = [] } = {}, verifyHostRelease = null) {
    const safeMachine = assertSafeId(machineId, 'machineId').toLowerCase();
    const nowIso = currentIso();
    const fencedResourceKeys = [];
    const fencedTargets = [];
    const acceptedKeys = [];
    const pushFenced = (resourceKey, containmentToken = null) => {
      if (!fencedResourceKeys.includes(resourceKey)) fencedResourceKeys.push(resourceKey);
      fencedTargets.push({ resourceKey, containmentToken: typeof containmentToken === 'string' ? containmentToken : null });
    };
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);

      // Process explicitly verified host releases with containment-token deduplication so replayed
      // releases after a lost response never fail against or release a newly acquired owner!
      if (Array.isArray(releasedKeys)) {
        for (const rel of releasedKeys) {
          if (!rel || typeof rel !== 'object' || typeof rel.resourceKey !== 'string') continue;
          const parsed = assertCanonicalResourceKey(rel.resourceKey);
          if (parsed.machineId !== safeMachine) continue;
          if (verifyHostRelease?.(safeMachine, parsed.resourceKey, rel.proofOfStop) !== true) {
            throw new Error(`Trusted host stop verifier rejected release for "${parsed.resourceKey}"`);
          }
          const proofToken = typeof rel.proofOfStop?.containmentToken === 'string' ? rel.proofOfStop.containmentToken : null;
          if (proofToken) {
            const alreadyConsumed = db.prepare(
              'SELECT 1 FROM consumed_releases WHERE resource_key = ? AND containment_token = ?',
            ).get(parsed.resourceKey, proofToken);
            if (alreadyConsumed) continue;
          }
          const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(parsed.resourceKey);
          if (!existing || existing.state === 'released') {
            // Validate the stop proof BEFORE recording an unseen token as consumed so an invalid
            // release lacking `stopped: true` / valid `method` can never poison a live writer's token!
            assertValidStopProof(null, rel.proofOfStop);
            if (proofToken) {
              db.prepare(
                'INSERT OR IGNORE INTO consumed_releases (resource_key, containment_token, released_at) VALUES (?, ?, ?)',
              ).run(parsed.resourceKey, proofToken, nowIso);
            }
            continue;
          }
          assertValidStopProof(existing, rel.proofOfStop, { remoteHostVerified: true });
          db.prepare("UPDATE resource_custody SET state = 'released', updated_at = ? WHERE resource_key = ?").run(nowIso, parsed.resourceKey);
          if (proofToken) {
            db.prepare(
              'INSERT OR IGNORE INTO consumed_releases (resource_key, containment_token, released_at) VALUES (?, ?, ?)',
            ).run(parsed.resourceKey, proofToken, nowIso);
          }
        }
      }

      if (Array.isArray(custodyEntries)) {
        for (const entry of custodyEntries) {
          if (!entry || typeof entry !== 'object' || typeof entry.resourceKey !== 'string') continue;
          const parsed = assertCanonicalResourceKey(entry.resourceKey);
          if (parsed.machineId !== safeMachine) {
            throw new Error(`Host "${safeMachine}" cannot report custody for foreign machine "${parsed.machineId}"`);
          }
          // Ignore delayed custody snapshots whose containment token was already consumed by a verified release!
          if (typeof entry.containmentToken === 'string' && entry.containmentToken) {
            const alreadyReleased = db.prepare(
              'SELECT 1 FROM consumed_releases WHERE resource_key = ? AND containment_token = ?',
            ).get(parsed.resourceKey, entry.containmentToken);
            if (alreadyReleased) continue;
          }
          const entryInc = Number(entry.authorityIncarnation);
          // Admit host custody ONLY when reported incarnation EXACTLY matches Hub's authoritative incarnation!
          if (!Number.isInteger(entryInc) || entryInc !== persisted) {
            pushFenced(parsed.resourceKey, entry.containmentToken);
            continue;
          }
          const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(parsed.resourceKey);
          if (existing && existing.state !== 'released') {
            // Check expired disconnect-grace deadline RIGHT INSIDE this transaction so a late reconnect
            // can NEVER clear grace_until and bypass awaiting-machine settlement before the sweeper runs!
            if (existing.state === 'disconnect-grace' && existing.grace_until && existing.grace_until <= nowIso) {
              db.prepare(
                "UPDATE resource_custody SET state = 'awaiting-machine', updated_at = ? WHERE resource_key = ?",
              ).run(nowIso, parsed.resourceKey);
              pushFenced(parsed.resourceKey, entry.containmentToken);
              continue;
            }
            if (existing.state === 'fenced-prior-incarnation' || existing.state === 'awaiting-machine') {
              pushFenced(parsed.resourceKey, entry.containmentToken);
              continue;
            }
            if (existing.owner_id !== entry.ownerId || existing.containment_token !== entry.containmentToken) {
              pushFenced(parsed.resourceKey, entry.containmentToken);
              continue;
            }
            // Same active owner reconnecting during grace -> restore active state within current incarnation.
            db.prepare(`
              UPDATE resource_custody
              SET state = 'active', lease_expires_at = ?, disconnected_at = NULL, grace_until = NULL, updated_at = ?
              WHERE resource_key = ?
            `).run(String(entry.leaseExpiresAt || nowIso), nowIso, parsed.resourceKey);
            acceptedKeys.push(parsed.resourceKey);
            continue;
          }

          db.prepare(`
            INSERT INTO resource_custody (
              resource_key, owner_id, owner_kind, machine_id, authority_incarnation,
              process_group_id, containment_token, state, acquired_at, lease_expires_at,
              disconnected_at, grace_until, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL, NULL, ?)
            ON CONFLICT(resource_key) DO UPDATE SET
              owner_id = excluded.owner_id,
              owner_kind = excluded.owner_kind,
              machine_id = excluded.machine_id,
              authority_incarnation = excluded.authority_incarnation,
              process_group_id = excluded.process_group_id,
              containment_token = excluded.containment_token,
              state = 'active',
              acquired_at = excluded.acquired_at,
              lease_expires_at = excluded.lease_expires_at,
              disconnected_at = NULL,
              grace_until = NULL,
              updated_at = excluded.updated_at
          `).run(
            parsed.resourceKey,
            entry.ownerKind === 'operator' ? assertCustodyOperatorId(entry.ownerId) : assertSafeId(entry.ownerId, 'entry.ownerId'),
            entry.ownerKind === 'operator' ? 'operator' : 'worker',
            safeMachine,
            persisted,
            entry.processGroupId ?? null,
            assertSafeId(entry.containmentToken, 'entry.containmentToken'),
            String(entry.acquiredAt || nowIso),
            String(entry.leaseExpiresAt || nowIso),
            nowIso,
          );
          acceptedKeys.push(parsed.resourceKey);
        }
      }

      const holds = db.prepare(`
        SELECT resource_key, state, owner_id, containment_token FROM resource_custody
        WHERE machine_id = ? AND state IN ('awaiting-machine', 'fenced-prior-incarnation')
      `).all(safeMachine).map(r => ({ resourceKey: r.resource_key, state: r.state, ownerId: r.owner_id, containmentToken: r.containment_token }));
      for (const h of holds) {
        pushFenced(h.resourceKey, h.containmentToken);
      }
      db.exec('COMMIT');
      return {
        authorityIncarnation: persisted,
        acceptedKeys,
        fencedResourceKeys,
        fencedTargets,
        holds,
      };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function canScheduleWork({ resource } = {}) {
    if (handleIncarnation === readPersistedIncarnation()) {
      evaluatePartitions();
    }
    const { resourceKey } = resolveKeyAndMachine(resource);
    const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
    if (!existing || existing.state === 'released') {
      return { allowed: true, resourceKey, state: 'free' };
    }
    return {
      allowed: false,
      resourceKey,
      state: existing.state,
      ownerId: existing.owner_id,
      machineId: existing.machine_id,
    };
  }

  function operatorTakeover({ resource, operatorId, processGroupId, settledProof, ttlMs = 300_000, recordReleaseOutbox = false, beforeCommitFn = null } = {}) {
    const { resourceKey, machineId: safeMachine } = resolveKeyAndMachine(resource);
    const safeOp = assertCustodyOperatorId(operatorId);
    const safeBoundary = assertSafeId(processGroupId, 'operator processGroupId');
    if (!Number.isFinite(ttlMs) || ttlMs < 1000) throw new Error('ttlMs must be >= 1000');

    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expIso = new Date(now + Math.floor(ttlMs)).toISOString();
    const containmentToken = `ct-${randomUUID()}`;

    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);

      const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      if (existing && existing.state !== 'released') {
        assertValidStopProof(existing, settledProof);
        db.prepare('INSERT OR IGNORE INTO consumed_releases (resource_key, containment_token, released_at) VALUES (?, ?, ?)')
          .run(resourceKey, existing.containment_token, nowIso);
        // Atomically enqueue the validated old-owner stop proof inside the SAME transaction as custody replacement!
        if (recordReleaseOutbox && settledProof && typeof settledProof.containmentToken === 'string' && settledProof.containmentToken) {
          db.prepare(`
            INSERT OR REPLACE INTO pending_hub_releases (resource_key, containment_token, proof_json, created_at)
            VALUES (?, ?, ?, ?)
          `).run(resourceKey, settledProof.containmentToken, JSON.stringify(settledProof), nowIso);
        }
      } else {
        assertValidStopProof(null, settledProof);
      }

      db.prepare(`
        INSERT INTO resource_custody (
          resource_key, owner_id, owner_kind, machine_id, authority_incarnation,
          process_group_id, containment_token, state, acquired_at, lease_expires_at,
          disconnected_at, grace_until, updated_at
        ) VALUES (?, ?, 'operator', ?, ?, ?, ?, 'active', ?, ?, NULL, NULL, ?)
        ON CONFLICT(resource_key) DO UPDATE SET
          owner_id = excluded.owner_id,
          owner_kind = 'operator',
          machine_id = excluded.machine_id,
          authority_incarnation = excluded.authority_incarnation,
          process_group_id = excluded.process_group_id,
          containment_token = excluded.containment_token,
          state = 'active',
          acquired_at = excluded.acquired_at,
          lease_expires_at = excluded.lease_expires_at,
          disconnected_at = NULL,
          grace_until = NULL,
          updated_at = excluded.updated_at
      `).run(resourceKey, safeOp, safeMachine, persisted, safeBoundary, containmentToken, nowIso, expIso, nowIso);

      const saved = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      const formatted = formatRow(saved);
      if (typeof beforeCommitFn === 'function') {
        beforeCommitFn(formatted);
      }
      db.exec('COMMIT');
      return { acquired: true, renewed: false, previousOwner: existing?.owner_id ?? null, custody: formatted };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function getCustody(resource) {
    const { resourceKey } = resolveKeyAndMachine(resource);
    return formatRow(db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey));
  }

  function withCustodyWriteLock(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function listCustody({ state = null, machineId = null } = {}) {
    const where = [];
    const params = [];
    if (state) { where.push('state = ?'); params.push(String(state)); }
    if (machineId) { where.push('machine_id = ?'); params.push(assertSafeId(machineId, 'machineId').toLowerCase()); }
    const sql = where.length
      ? `SELECT * FROM resource_custody WHERE ${where.join(' AND ')} ORDER BY resource_key ASC`
      : 'SELECT * FROM resource_custody ORDER BY resource_key ASC';
    return db.prepare(sql).all(...params).map(formatRow);
  }

  function recordPendingHubRelease(resourceKey, proofOfStop) {
    const parsed = assertCanonicalResourceKey(resourceKey);
    const token = typeof proofOfStop?.containmentToken === 'string' && proofOfStop.containmentToken.trim()
      ? proofOfStop.containmentToken.trim()
      : null;
    if (!token) throw new Error('recordPendingHubRelease requires proofOfStop.containmentToken');
    db.prepare(`
      INSERT OR REPLACE INTO pending_hub_releases (resource_key, containment_token, proof_json, created_at)
      VALUES (?, ?, ?, ?)
    `).run(parsed.resourceKey, token, JSON.stringify(proofOfStop), currentIso());
  }

  function listPendingHubReleases() {
    const rows = db.prepare('SELECT resource_key, containment_token, proof_json FROM pending_hub_releases ORDER BY created_at ASC').all();
    return rows.map(r => ({
      resourceKey: r.resource_key,
      containmentToken: r.containment_token,
      proofOfStop: JSON.parse(String(r.proof_json)),
    }));
  }

  function clearPendingHubReleases(entries = []) {
    if (!Array.isArray(entries) || entries.length === 0) return;
    db.exec('BEGIN IMMEDIATE');
    try {
      const stmt = db.prepare('DELETE FROM pending_hub_releases WHERE resource_key = ? AND containment_token = ?');
      for (const e of entries) {
        const rk = typeof e?.resourceKey === 'string' ? e.resourceKey : null;
        const tok = typeof e?.containmentToken === 'string'
          ? e.containmentToken
          : (typeof e?.proofOfStop?.containmentToken === 'string' ? e.proofOfStop.containmentToken : null);
        if (rk && tok) stmt.run(rk, tok);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function close() {
    db.close();
    releaseRestoreGuard();
  }

  return {
    get authorityIncarnation() { return readPersistedIncarnation(); },
    get handleIncarnation() { return handleIncarnation; },
    advanceIncarnation,
    recordPendingHubRelease,
    listPendingHubReleases,
    clearPendingHubReleases,
    acquireWriteCustody,
    releaseCustody,
    transferCustody,
    reportMachineDisconnect,
    evaluatePartitions,
    syncFromAuthority,
    reconcileHostCustody,
    canScheduleWork,
    operatorTakeover,
    getCustody,
    withCustodyWriteLock,
    listCustody,
    close,
  };
}
