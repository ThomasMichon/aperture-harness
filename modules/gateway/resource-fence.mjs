import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, realpathSync } from 'node:fs';
import { dirname, posix as posixPath } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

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

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}: expected safe identifier`);
  }
  return val;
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
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new Error(`${label} is required`);
  }
  const trimmed = rawPath.trim();
  const slashed = trimmed.replaceAll('\\', '/');

  // Windows UNC path: //server/share[/rest] -> case-insensitive normalized //server/share[/rest]
  const unc = slashed.match(/^\/\/([^/]+)\/([^/]+)(\/.*)?$/u);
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
  if (rest.includes('\\')) {
    throw new Error(`Non-canonical resource key (contains backslash): "${resourceKey}"`);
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
    resolved = resource.resolvedPath.trim();
  } else if (typeof resource.path === 'string' && resource.path.trim().length > 0) {
    const raw = resource.path.trim();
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

export function openResourceFence(dbPath = ':memory:', {
  initialIncarnation = undefined,
  disconnectGraceMs = DEFAULT_DISCONNECT_GRACE_MS,
  nowMs = () => Date.now(),
  resolvePath = null,
  verifyStopProof = null,
} = {}) {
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
        } else if (existsSync(pathPart)) {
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

  function assertValidStopProof(existing, proof) {
    if (!proof || typeof proof !== 'object' || proof.stopped !== true) {
      throw new Error('Custody transfer/release requires verified proofOfStop ({ stopped: true, method, containmentToken, authorityIncarnation })');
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
      if (typeof verifyStopProof === 'function') {
        const res = verifyStopProof(formatRow(existing), proof);
        const verified = res === true || (res && typeof res === 'object' && res.verified === true);
        if (!verified) {
          throw new Error(`Host/container stop verifier rejected proofOfStop for "${existing.resource_key}"`);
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
    const safeOwner = assertSafeId(ownerId, 'ownerId');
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
    const safeToOwner = assertSafeId(toOwnerId, 'toOwnerId');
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
   */
  function reportMachineDisconnect(machineId, { graceMs = disconnectGraceMs } = {}) {
    const safeMachine = assertSafeId(machineId, 'machineId').toLowerCase();
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const graceUntil = new Date(now + Math.max(0, Math.floor(graceMs))).toISOString();
    const res = db.prepare(`
      UPDATE resource_custody
      SET state = 'disconnect-grace', disconnected_at = ?, grace_until = ?, updated_at = ?
      WHERE machine_id = ? AND state = 'active'
    `).run(nowIso, graceUntil, nowIso, safeMachine);
    return { machineId: safeMachine, affectedResources: Number(res.changes), graceUntil };
  }

  /**
   * Transitions disconnected resources past their grace window visibly into `awaiting-machine`
   * custody holds ("last seen clean" is never proof of quiescence).
   */
  function evaluatePartitions() {
    const nowIso = currentIso();
    const rows = db.prepare(`
      SELECT resource_key, machine_id, owner_id FROM resource_custody
      WHERE state = 'disconnect-grace' AND grace_until IS NOT NULL AND grace_until <= ?
    `).all(nowIso);
    if (rows.length > 0) {
      db.prepare(`
        UPDATE resource_custody
        SET state = 'awaiting-machine', updated_at = ?
        WHERE state = 'disconnect-grace' AND grace_until IS NOT NULL AND grace_until <= ?
      `).run(nowIso, nowIso);
    }
    return {
      transitionedToAwaitingMachine: rows.map(r => ({
        resourceKey: r.resource_key,
        machineId: r.machine_id,
        ownerId: r.owner_id,
      })),
    };
  }

  function canScheduleWork({ resource } = {}) {
    evaluatePartitions();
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

  function operatorTakeover({ resource, operatorId, settledProof, ttlMs = 300_000 } = {}) {
    const { resourceKey, machineId: safeMachine } = resolveKeyAndMachine(resource);
    const safeOp = assertSafeId(operatorId, 'operatorId');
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
      } else {
        assertValidStopProof(null, settledProof);
      }

      db.prepare(`
        INSERT INTO resource_custody (
          resource_key, owner_id, owner_kind, machine_id, authority_incarnation,
          process_group_id, containment_token, state, acquired_at, lease_expires_at,
          disconnected_at, grace_until, updated_at
        ) VALUES (?, ?, 'operator', ?, ?, NULL, ?, 'active', ?, ?, NULL, NULL, ?)
        ON CONFLICT(resource_key) DO UPDATE SET
          owner_id = excluded.owner_id,
          owner_kind = 'operator',
          machine_id = excluded.machine_id,
          authority_incarnation = excluded.authority_incarnation,
          process_group_id = NULL,
          containment_token = excluded.containment_token,
          state = 'active',
          acquired_at = excluded.acquired_at,
          lease_expires_at = excluded.lease_expires_at,
          disconnected_at = NULL,
          grace_until = NULL,
          updated_at = excluded.updated_at
      `).run(resourceKey, safeOp, safeMachine, persisted, containmentToken, nowIso, expIso, nowIso);

      const saved = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      db.exec('COMMIT');
      return { acquired: true, renewed: false, previousOwner: existing?.owner_id ?? null, custody: formatRow(saved) };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function getCustody(resource) {
    const { resourceKey } = resolveKeyAndMachine(resource);
    return formatRow(db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey));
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

  function close() {
    db.close();
  }

  return {
    get authorityIncarnation() { return readPersistedIncarnation(); },
    get handleIncarnation() { return handleIncarnation; },
    advanceIncarnation,
    acquireWriteCustody,
    releaseCustody,
    transferCustody,
    reportMachineDisconnect,
    evaluatePartitions,
    canScheduleWork,
    operatorTakeover,
    getCustody,
    listCustody,
    close,
  };
}
