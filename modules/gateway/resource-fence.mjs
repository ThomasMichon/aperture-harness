import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname, posix as posixPath, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 7.3: Resource-Boundary Fencing & Custody Manager for Aperture Gateway.
// Separates execution lease, resource custody, and mutation permission keyed strictly to the
// canonical underlying resource (never an alias):
// - Enforces exclusive write custody with process-tree containment proof before transfer.
// - Handles SSH/host disconnects via bounded grace without permitting dual writers,
//   visibly holding unreachable host resources in `awaiting-machine` while allowing
//   independent work on other healthy hosts.
// - Supports live operator takeover (revoking/settling active automated writers first)
//   and immediate cross-resource incarnation fencing.

export const RESOURCE_FENCE_SCHEMA_VERSION = 1;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const DEFAULT_DISCONNECT_GRACE_MS = 30_000;

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}: expected safe identifier`);
  }
  return val;
}

/**
 * Normalizes an underlying resource descriptor into a canonical resource key so path aliases,
 * casing variants (Windows), trailing slashes, or relative segments always map to the same lock.
 */
export function normalizeResourceKey(resource) {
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
  if (typeof resource.path !== 'string' || resource.path.trim().length === 0) {
    throw new Error('Resource path is required');
  }
  let p = resource.path.trim().replaceAll('\\', '/');
  // Normalize Windows drive-letter paths case-insensitively and collapse redundant segments.
  const winDrive = p.match(/^([A-Za-z]):(\/.*)$/u);
  if (winDrive) {
    const normRest = posixPath.normalize(winDrive[2]).replace(/\/+$/u, '') || '/';
    p = `${winDrive[1].toLowerCase()}:${normRest.toLowerCase()}`;
  } else {
    p = posixPath.normalize(p).replace(/\/+$/u, '') || '/';
  }
  if (p.includes('/../') || p === '..' || p.startsWith('../')) {
    throw new Error(`Refusing relative traversal resource path: ${resource.path}`);
  }
  return `${kind}:${machineId}:${p}`;
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

export function openResourceFence(dbPath = ':memory:', {
  initialIncarnation = 1,
  disconnectGraceMs = DEFAULT_DISCONNECT_GRACE_MS,
  nowMs = () => Date.now(),
} = {}) {
  if (!Number.isInteger(initialIncarnation) || initialIncarnation < 1) {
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

  const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
  if (!existingVer) {
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(RESOURCE_FENCE_SCHEMA_VERSION));
  }
  const existingInc = db.prepare('SELECT value FROM meta WHERE key = ?').get('authorityIncarnation');
  let currentIncarnation = existingInc ? Math.max(Number(existingInc.value), initialIncarnation) : initialIncarnation;
  db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run('authorityIncarnation', String(currentIncarnation));

  const currentIso = () => new Date(nowMs()).toISOString();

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

  function advanceIncarnation(nextIncarnation) {
    if (!Number.isInteger(nextIncarnation) || nextIncarnation <= currentIncarnation) {
      throw new Error(`nextIncarnation (${String(nextIncarnation)}) must exceed current (${currentIncarnation})`);
    }
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      currentIncarnation = nextIncarnation;
      db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(currentIncarnation), 'authorityIncarnation');
      // Fence every active automated custody from prior incarnations (cannot mutate until settled/re-acquired).
      db.prepare(`
        UPDATE resource_custody
        SET state = 'fenced-prior-incarnation', updated_at = ?
        WHERE authority_incarnation < ? AND state IN ('active', 'disconnect-grace')
      `).run(nowIso, currentIncarnation);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { authorityIncarnation: currentIncarnation };
  }

  function acquireWriteCustody({
    resource,
    ownerId,
    ownerKind = 'worker',
    authorityIncarnation = currentIncarnation,
    processGroupId = null,
    ttlMs = 300_000,
  } = {}) {
    const resourceKey = typeof resource === 'string' ? resource : normalizeResourceKey(resource);
    const safeOwner = assertSafeId(ownerId, 'ownerId');
    const safeMachine = assertSafeId(resource?.machineId || resourceKey.split(':')[1], 'machineId');
    if (ownerKind !== 'worker' && ownerKind !== 'operator') {
      throw new Error(`Invalid ownerKind: ${String(ownerKind)}`);
    }
    if (authorityIncarnation !== currentIncarnation) {
      throw new Error(`Stale authorityIncarnation ${authorityIncarnation} (current: ${currentIncarnation})`);
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 1000) throw new Error('ttlMs must be >= 1000');

    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expIso = new Date(now + Math.floor(ttlMs)).toISOString();
    const containmentToken = `ct-${randomUUID()}`;

    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      if (existing) {
        if (existing.state === 'awaiting-machine') {
          throw new Error(`Resource "${resourceKey}" is held in awaiting-machine custody; cannot schedule dual writer`);
        }
        if (existing.state === 'active' || existing.state === 'disconnect-grace') {
          if (existing.owner_id === safeOwner && existing.authority_incarnation === currentIncarnation && existing.state === 'active') {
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
      `).run(resourceKey, safeOwner, ownerKind, safeMachine, authorityIncarnation, processGroupId, containmentToken, nowIso, expIso, nowIso);

      const saved = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      db.exec('COMMIT');
      return { acquired: true, renewed: false, custody: formatRow(saved) };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function assertValidStopProof(proof) {
    if (!proof || typeof proof !== 'object' || proof.stopped !== true) {
      throw new Error('Custody transfer/release requires verified proofOfStop ({ stopped: true, method })');
    }
    const allowed = new Set(['process-tree-exit', 'container-stopped', 'host-reconciled', 'operator-settled']);
    if (!allowed.has(proof.method)) {
      throw new Error(`Invalid proofOfStop method: ${String(proof.method)}`);
    }
  }

  function releaseCustody({ resource, ownerId, proofOfStop } = {}) {
    const resourceKey = typeof resource === 'string' ? resource : normalizeResourceKey(resource);
    assertValidStopProof(proofOfStop);
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT * FROM resource_custody WHERE resource_key = ?').get(resourceKey);
      if (!existing) {
        db.exec('COMMIT');
        return { released: false, reason: 'not-held' };
      }
      if (ownerId && existing.owner_id !== ownerId) {
        throw new Error(`Cannot release "${resourceKey}": owned by "${existing.owner_id}", not "${ownerId}"`);
      }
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
    const resourceKey = typeof resource === 'string' ? resource : normalizeResourceKey(resource);
    assertValidStopProof(proofOfStop);
    releaseCustody({ resource: resourceKey, ownerId: fromOwnerId, proofOfStop });
    return acquireWriteCustody({
      resource: resourceKey,
      ownerId: toOwnerId,
      ownerKind: toOwnerKind,
      processGroupId: toProcessGroupId,
      ttlMs,
    });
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
    const resourceKey = typeof resource === 'string' ? resource : normalizeResourceKey(resource);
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
    const resourceKey = typeof resource === 'string' ? resource : normalizeResourceKey(resource);
    assertValidStopProof(settledProof);
    releaseCustody({ resource: resourceKey, proofOfStop: settledProof });
    return acquireWriteCustody({
      resource: resourceKey,
      ownerId: operatorId,
      ownerKind: 'operator',
      ttlMs,
    });
  }

  function getCustody(resource) {
    const resourceKey = typeof resource === 'string' ? resource : normalizeResourceKey(resource);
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
    get authorityIncarnation() { return currentIncarnation; },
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
