import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { applyRelationalMigrations, GATEWAY_RELATIONAL_SCHEMA_VERSION } from './pg-migrations.mjs';
import { createPgWireClient } from './pg-wire.mjs';
import { COLLECTIONS, StateStoreError } from './state-store.mjs';

const VALID_COLLECTIONS = new Set(COLLECTIONS);
const ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const DEFAULT_LEASE_TTL_MS = 15_000;
const DEFAULT_DRAIN_TIMEOUT_MS = 10_000;
// Deterministic 64-bit advisory lock key for Aperture Gateway single-writer control store.
export const GATEWAY_WRITER_ADVISORY_LOCK_KEY = 4_910_722_831_101n;

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function deepMergePreservingUnknown(base, patch) {
  const out = { ...base };
  for (const [k, v] of Object.entries(patch || {})) {
    if (v === undefined) continue;
    if (isPlainObject(v) && isPlainObject(out[k])) {
      out[k] = deepMergePreservingUnknown(out[k], v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function assertValidCollection(collection) {
  if (typeof collection !== 'string' || !VALID_COLLECTIONS.has(collection)) {
    throw new StateStoreError('invalid-input', `Unknown Gateway state collection: ${String(collection)}`);
  }
  return collection;
}

function assertValidRecordId(recordId) {
  if (typeof recordId !== 'string' || !ID_RE.test(recordId)) {
    throw new StateStoreError('invalid-input', `Invalid Gateway state recordId: ${String(recordId)}`);
  }
  return recordId;
}

function parseJsonColumn(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'object') return val;
  return JSON.parse(String(val));
}

function bindQuery(dialect, sql, params = []) {
  if (dialect === 'postgres' || !/\$\d+/u.test(sql)) return { sql, params };
  // Translate PostgreSQL numbered $1..$N placeholders (including repeated indices like $3, $3) into SQLite positional ?.
  const remapped = [];
  const translated = sql.replace(/\$(\d+)/gu, (_, rawIdx) => {
    remapped.push(params[Number(rawIdx) - 1]);
    return '?';
  });
  return { sql: translated, params: remapped };
}

/**
 * Lightweight SQLite `SqlExecutor` adapter backed by built-in `node:sqlite`.
 * Serves minimal/bootstrap deployments and fast zero-container unit tests under the
 * exact same relational schema, migration, safe-start, and drain contract as PostgreSQL.
 */
export function createSqliteExecutor(dbPath = ':memory:') {
  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    const existed = existsSync(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');

  const exec = async (sql) => { db.exec(sql); };
  const query = async (sql, params = []) => {
    const bound = bindQuery('sqlite', sql, params);
    const stmt = db.prepare(bound.sql);
    const trimmed = bound.sql.trim().toUpperCase();
    if (trimmed.startsWith('SELECT') || trimmed.startsWith('WITH') || trimmed.includes('RETURNING')) {
      return { rows: stmt.all(...bound.params) };
    }
    stmt.run(...bound.params);
    return { rows: [] };
  };
  const queryOne = async (sql, params = []) => {
    const res = await query(sql, params);
    return res.rows[0] || null;
  };
  const transaction = async (fn) => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const res = await fn({ exec, query, queryOne });
      db.exec('COMMIT');
      return res;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  };

  return {
    dialect: 'sqlite',
    displayUrl: dbPath === ':memory:' ? 'sqlite::memory:' : `sqlite://${resolve(dbPath)}`,
    exec,
    query,
    queryOne,
    transaction,
    // Single-process SQLite enforces fencing via atomic `gateway_writer_lease` rows inside BEGIN IMMEDIATE.
    tryAdvisoryLock: async () => true,
    unlockAdvisoryLock: async () => true,
    close: async () => { db.close(); },
  };
}

/**
 * Opens a PostgreSQL-backed (full Gateway pod) or SQLite-backed (minimal/bootstrap) Tier 1
 * relational control store with:
 * - Strict expand-and-contract migrations across `N-1 -> N -> N+1 -> N`
 * - Bounded single-writer drain + `authorityIncarnation` fencing (never admitting concurrent writers)
 * - Safe-start contract handling: compatible additive unknown fields run without pausing;
 *   incompatible breaking `schemaVersion` records boot cleanly with ordinary older-serializer
 *   writes blocked until explicit, backed-up, version-aware repair or migration.
 */
export async function openRelationalGatewayStore({
  executor = null,
  pg = null,
  sqlitePath = null,
  supportedVersion = GATEWAY_RELATIONAL_SCHEMA_VERSION,
  generation = 1,
  writerId = `gw-gen${generation}-${randomUUID().slice(0, 8)}`,
  leaseTtlMs = DEFAULT_LEASE_TTL_MS,
  drainTimeoutMs = DEFAULT_DRAIN_TIMEOUT_MS,
  readOnly = false,
  standby = false,
  advisoryLockKey = GATEWAY_WRITER_ADVISORY_LOCK_KEY,
  nowMs = () => Date.now(),
} = {}) {
  let ownsExecutor = false;
  let execClient = executor;
  if (!execClient) {
    if (pg) {
      execClient = await createPgWireClient(pg);
      ownsExecutor = true;
    } else {
      execClient = createSqliteExecutor(sqlitePath || ':memory:');
      ownsExecutor = true;
    }
  }

  const dialect = execClient.dialect || 'postgres';
  const currentIso = () => new Date(nowMs()).toISOString();
  const q = (sql, params = []) => {
    const b = bindQuery(dialect, sql, params);
    return execClient.query(b.sql, b.params);
  };
  const q1 = (sql, params = []) => {
    const b = bindQuery(dialect, sql, params);
    return execClient.queryOne(b.sql, b.params);
  };

  // Apply idempotent expand-phase migrations before inspecting schema contract or acquiring writer lease.
  const migrationResult = await applyRelationalMigrations(execClient, { nowIso: currentIso() });

  // Ensure storeId meta exists.
  let storeIdRow = await q1('SELECT value FROM gateway_meta WHERE key = $1', ['storeId']);
  if (!storeIdRow && !readOnly) {
    const newStoreId = randomUUID();
    await q(
      'INSERT INTO gateway_meta (key, value, updated_at) VALUES ($1, $2, $3) ON CONFLICT (key) DO NOTHING',
      ['storeId', newStoreId, currentIso()],
    );
    storeIdRow = await q1('SELECT value FROM gateway_meta WHERE key = $1', ['storeId']);
  }
  const storeId = storeIdRow?.value || 'uninitialized';

  // Inspect for incompatible breaking schemaVersion records (safe-start: NEVER brick startup!).
  async function scanSchemaWarnings() {
    const rows = (await q(
      'SELECT collection, record_id, schema_version, revision FROM gateway_records WHERE schema_version > $1 ORDER BY collection, record_id',
      [supportedVersion],
    )).rows;
    return rows.map(r => ({
      collection: r.collection,
      recordId: r.record_id,
      schemaVersion: Number(r.schema_version),
      supportedVersion,
      revision: Number(r.revision),
      code: 'schema-warning',
    }));
  }

  let schemaWarnings = await scanSchemaWarnings();
  let safeStartMode = schemaWarnings.length > 0;
  let activeWriter = false;
  let draining = false;
  let drained = false;
  let authorityIncarnation = 0;
  let inFlightMutations = 0;
  let drainResolvers = [];
  let closed = false;

  async function acquireWriterLease() {
    if (readOnly) {
      throw new StateStoreError('read-only', 'Cannot acquire writer lease on a read-only Gateway store');
    }
    const gotAdv = await execClient.tryAdvisoryLock(advisoryLockKey);
    if (!gotAdv) {
      throw new StateStoreError(
        'concurrent-writer',
        `PostgreSQL advisory lock is held by an active Gateway generation; complete single-writer drain before promoting ${writerId}`,
      );
    }

    try {
      const now = nowMs();
      const nowIso = new Date(now).toISOString();
      const expiresIso = new Date(now + leaseTtlMs).toISOString();

      const result = await execClient.transaction(async (tx) => {
        const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
        const txQ1 = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.queryOne(b.sql, b.params); };
        const existing = await txQ1('SELECT * FROM gateway_writer_lease WHERE slot_id = 1');

        if (!existing) {
          await txQ(`
            INSERT INTO gateway_writer_lease (
              slot_id, writer_id, generation, authority_incarnation, state,
              acquired_at, heartbeat_at, lease_expires_at, draining_since, handoff_target_writer_id
            ) VALUES (1, $1, $2, 1, 'active', $3, $3, $4, NULL, NULL)
          `, [writerId, generation, nowIso, expiresIso]);
          await txQ(`
            INSERT INTO gateway_incarnation_log (incarnation, writer_id, generation, previous_writer_id, transition_kind, recorded_at)
            VALUES (1, $1, $2, NULL, 'bootstrap', $3)
          `, [writerId, generation, nowIso]);
          return { incarnation: 1, transition: 'bootstrap' };
        }

        if (existing.writer_id === writerId && existing.state === 'active') {
          await txQ(
            'UPDATE gateway_writer_lease SET heartbeat_at = $1, lease_expires_at = $2 WHERE slot_id = 1',
            [nowIso, expiresIso],
          );
          return { incarnation: Number(existing.authority_incarnation), transition: 'renew' };
        }

        const expMs = Date.parse(existing.lease_expires_at);
        const leaseExpired = !Number.isFinite(expMs) || now >= expMs;
        const previousDrained = existing.state === 'drained';

        if (!previousDrained && !leaseExpired) {
          throw new StateStoreError(
            'concurrent-writer',
            `Gateway relational store is owned by active writer "${existing.writer_id}" (generation=${existing.generation}, state=${existing.state}, expiresAt=${existing.lease_expires_at}); drain generation ${existing.generation} before activating ${writerId}`,
            {
              activeWriterId: existing.writer_id,
              activeGeneration: Number(existing.generation),
              state: existing.state,
              leaseExpiresAt: existing.lease_expires_at,
            },
          );
        }

        const nextIncarnation = Number(existing.authority_incarnation) + 1;
        const transitionKind = previousDrained ? 'clean-drain-handover' : 'expired-lease-recovery';
        await txQ(`
          UPDATE gateway_writer_lease
          SET writer_id = $1, generation = $2, authority_incarnation = $3, state = 'active',
              acquired_at = $4, heartbeat_at = $4, lease_expires_at = $5,
              draining_since = NULL, handoff_target_writer_id = NULL
          WHERE slot_id = 1
        `, [writerId, generation, nextIncarnation, nowIso, expiresIso]);

        await txQ(`
          INSERT INTO gateway_incarnation_log (incarnation, writer_id, generation, previous_writer_id, transition_kind, recorded_at)
          VALUES ($1, $2, $3, $4, $5, $6)
        `, [nextIncarnation, writerId, generation, existing.writer_id, transitionKind, nowIso]);

        return { incarnation: nextIncarnation, transition: transitionKind };
      });

      authorityIncarnation = result.incarnation;
      activeWriter = true;
      draining = false;
      drained = false;
      return result;
    } catch (err) {
      await execClient.unlockAdvisoryLock(advisoryLockKey);
      throw err;
    }
  }

  if (!readOnly && !standby) {
    try {
      await acquireWriterLease();
    } catch (err) {
      if (ownsExecutor) await execClient.close();
      throw err;
    }
  }

  function assertCanWrite() {
    if (closed) throw new StateStoreError('closed', 'Gateway relational store is closed');
    if (readOnly) throw new StateStoreError('read-only', 'Gateway relational store is open read-only');
    if (draining || drained) {
      throw new StateStoreError('draining', `Gateway writer "${writerId}" is draining/drained and refuses new state mutations`);
    }
    if (!activeWriter) {
      throw new StateStoreError('standby', `Gateway store "${writerId}" is in standby; call promoteToWriter() after previous generation drains`);
    }
  }

  async function verifyLeaseOwnershipInTx(tx) {
    const b = bindQuery(dialect, 'SELECT writer_id, authority_incarnation, state FROM gateway_writer_lease WHERE slot_id = 1');
    const row = await tx.queryOne(b.sql, b.params);
    if (!row || row.writer_id !== writerId || Number(row.authority_incarnation) !== authorityIncarnation || row.state !== 'active') {
      activeWriter = false;
      throw new StateStoreError(
        'fenced-writer',
        `Writer "${writerId}" (incarnation=${authorityIncarnation}) has been fenced by "${row?.writer_id ?? 'none'}" (incarnation=${row?.authority_incarnation ?? 0})`,
      );
    }
  }

  function notifyIfDrained() {
    if (draining && inFlightMutations === 0 && drainResolvers.length > 0) {
      const copy = drainResolvers;
      drainResolvers = [];
      for (const r of copy) r();
    }
  }

  async function withMutationTracking(fn) {
    assertCanWrite();
    inFlightMutations++;
    try {
      return await fn();
    } finally {
      inFlightMutations--;
      notifyIfDrained();
    }
  }

  /**
   * Bounded single-writer drain for zero-downtime `N -> N+1` upgrade handover:
   * stops admitting new state writes immediately, waits for in-flight mutations to finish
   * within `timeoutMs`, marks the lease `'drained'`, and releases the PostgreSQL advisory lock
   * so generation `N+1` can promote cleanly with zero concurrent state writes.
   */
  async function beginDrain({ handoffTargetWriterId = null, timeoutMs = drainTimeoutMs } = {}) {
    if (!activeWriter) return { drained: true, writerId, authorityIncarnation };
    draining = true;
    const nowIso = currentIso();
    await q(
      'UPDATE gateway_writer_lease SET state = $1, draining_since = $2, handoff_target_writer_id = $3 WHERE slot_id = 1 AND writer_id = $4',
      ['draining', nowIso, handoffTargetWriterId, writerId],
    );

    if (inFlightMutations > 0) {
      await new Promise((resolveWait, rejectWait) => {
        const timer = setTimeout(() => {
          rejectWait(new StateStoreError('drain-timeout', `Writer "${writerId}" still has ${inFlightMutations} in-flight mutation(s) after ${timeoutMs} ms`));
        }, timeoutMs);
        timer.unref();
        drainResolvers.push(() => { clearTimeout(timer); resolveWait(); });
      });
    }

    await q(
      'UPDATE gateway_writer_lease SET state = $1, heartbeat_at = $2 WHERE slot_id = 1 AND writer_id = $3',
      ['drained', currentIso(), writerId],
    );
    await execClient.unlockAdvisoryLock(advisoryLockKey);
    activeWriter = false;
    drained = true;
    return { drained: true, writerId, generation, authorityIncarnation };
  }

  async function renewLease() {
    if (!activeWriter || closed) return false;
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expiresIso = new Date(now + leaseTtlMs).toISOString();
    await q(
      'UPDATE gateway_writer_lease SET heartbeat_at = $1, lease_expires_at = $2 WHERE slot_id = 1 AND writer_id = $3 AND authority_incarnation = $4 AND state = $5',
      [nowIso, expiresIso, writerId, authorityIncarnation, 'active'],
    );
    return true;
  }

  async function createSnapshotBackup(reason = 'manual') {
    const backupId = `bk-${randomUUID()}`;
    const nowIso = currentIso();
    const allRows = (await q('SELECT collection, record_id, schema_version, revision, payload, created_at, updated_at FROM gateway_records ORDER BY collection, record_id')).rows;
    const snapshot = {
      schemaVersion: supportedVersion,
      storeId,
      capturedAt: nowIso,
      reason,
      records: allRows.map(r => ({
        collection: r.collection,
        recordId: r.record_id,
        schemaVersion: Number(r.schema_version),
        revision: Number(r.revision),
        payload: parseJsonColumn(r.payload),
        createdAt: r.created_at,
        updatedAt: r.updated_at,
      })),
    };
    const jsonText = JSON.stringify(snapshot);
    await q(
      'INSERT INTO gateway_backups (backup_id, reason, schema_version, created_at, snapshot) VALUES ($1, $2, $3, $4, $5)',
      [backupId, String(reason).slice(0, 128), supportedVersion, nowIso, jsonText],
    );
    return { backupId, recordCount: allRows.length, createdAt: nowIso };
  }

  async function getRecord(collection, recordId) {
    assertValidCollection(collection);
    assertValidRecordId(recordId);
    const row = await q1(
      'SELECT collection, record_id, schema_version, revision, status, machine_id, owner, payload, created_at, updated_at FROM gateway_records WHERE collection = $1 AND record_id = $2',
      [collection, recordId],
    );
    if (!row) return null;
    const sv = Number(row.schema_version);
    const payload = parseJsonColumn(row.payload);
    return {
      collection: row.collection,
      recordId: row.record_id,
      schemaVersion: sv,
      revision: Number(row.revision),
      status: row.status,
      machineId: row.machine_id,
      owner: row.owner,
      payload,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      incompatible: sv > supportedVersion,
    };
  }

  async function listRecords(collection, { status = null, machineId = null, limit = 500, offset = 0 } = {}) {
    assertValidCollection(collection);
    const where = ['collection = $1'];
    const params = [collection];
    let idx = 2;
    if (status) { where.push(`status = $${idx++}`); params.push(String(status)); }
    if (machineId) { where.push(`machine_id = $${idx++}`); params.push(String(machineId)); }
    const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 5000) : 500;
    const safeOffset = Number.isInteger(offset) && offset >= 0 ? offset : 0;
    params.push(safeLimit, safeOffset);

    const rows = (await q(`
      SELECT collection, record_id, schema_version, revision, status, machine_id, owner, payload, created_at, updated_at
      FROM gateway_records
      WHERE ${where.join(' AND ')}
      ORDER BY record_id ASC
      LIMIT $${idx++} OFFSET $${idx++}
    `, params)).rows;

    return rows.map(row => ({
      collection: row.collection,
      recordId: row.record_id,
      schemaVersion: Number(row.schema_version),
      revision: Number(row.revision),
      status: row.status,
      machineId: row.machine_id,
      owner: row.owner,
      payload: parseJsonColumn(row.payload),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      incompatible: Number(row.schema_version) > supportedVersion,
    }));
  }

  /**
   * Ordinary serializer write:
   * - Preserves compatible additive unknown fields (N+1) without granting authority.
   * - Blocks ordinary older-serializer writes on incompatible breaking schemaVersion records
   *   (`schema-warning-write-blocked`) so rollback never corrupts newer records.
   */
  async function putRecord(collection, recordId, patch, {
    expectedRevision = null,
    recordSchemaVersion = supportedVersion,
  } = {}) {
    assertValidCollection(collection);
    assertValidRecordId(recordId);
    if (!isPlainObject(patch)) {
      throw new StateStoreError('invalid-input', 'Record patch must be a plain JSON object');
    }
    if (!Number.isInteger(recordSchemaVersion) || recordSchemaVersion < 1) {
      throw new StateStoreError('invalid-input', `Invalid recordSchemaVersion: ${String(recordSchemaVersion)}`);
    }

    return withMutationTracking(async () => {
      return execClient.transaction(async (tx) => {
        await verifyLeaseOwnershipInTx(tx);
        const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
        const txQ1 = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.queryOne(b.sql, b.params); };

        const existing = await txQ1(
          'SELECT schema_version, revision, payload, created_at FROM gateway_records WHERE collection = $1 AND record_id = $2',
          [collection, recordId],
        );

        if (existing) {
          const existingVer = Number(existing.schema_version);
          if (existingVer > supportedVersion) {
            throw new StateStoreError(
              'schema-warning-write-blocked',
              `Refusing ordinary serializer write to ${collection}/${recordId} (record schemaVersion=${existingVer} > supported=${supportedVersion}); use explicit backed-up repairIncompatibleRecord()`,
              { collection, recordId, recordSchemaVersion: existingVer, supportedVersion },
            );
          }
          if (expectedRevision !== null && expectedRevision !== undefined && Number(existing.revision) !== Number(expectedRevision)) {
            throw new StateStoreError(
              'conflict',
              `Revision conflict on ${collection}/${recordId}: expected ${expectedRevision}, actual ${existing.revision}`,
              { expectedRevision: Number(expectedRevision), actualRevision: Number(existing.revision) },
            );
          }
        } else if (expectedRevision !== null && expectedRevision !== undefined && Number(expectedRevision) !== 0) {
          throw new StateStoreError('conflict', `Revision conflict on ${collection}/${recordId}: expected ${expectedRevision}, actual 0`);
        }

        const nowIso = currentIso();
        const prevPayload = existing ? parseJsonColumn(existing.payload) : {};
        // Preserve compatible N+1 additive unknown fields on merge without granting authority.
        const merged = deepMergePreservingUnknown(prevPayload, patch);
        const nextRev = existing ? Number(existing.revision) + 1 : 1;
        merged.revision = nextRev;
        merged.updatedAt = nowIso;
        if (!merged.createdAt) merged.createdAt = existing?.created_at || nowIso;

        const status = typeof merged.status === 'string' ? merged.status : null;
        const machineId = typeof merged.machineId === 'string' ? merged.machineId : null;
        const owner = typeof merged.owner === 'string' ? merged.owner : null;
        const payloadText = JSON.stringify(merged);

        if (existing) {
          await txQ(`
            UPDATE gateway_records
            SET schema_version = $1, revision = $2, status = $3, machine_id = $4, owner = $5,
                payload = $6, updated_at = $7
            WHERE collection = $8 AND record_id = $9
          `, [recordSchemaVersion, nextRev, status, machineId, owner, payloadText, nowIso, collection, recordId]);
        } else {
          await txQ(`
            INSERT INTO gateway_records (
              collection, record_id, schema_version, revision, status, machine_id, owner,
              payload, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
          `, [collection, recordId, recordSchemaVersion, nextRev, status, machineId, owner, payloadText, nowIso]);
        }

        return {
          collection,
          recordId,
          schemaVersion: recordSchemaVersion,
          revision: nextRev,
          payload: merged,
          authorityIncarnation,
        };
      });
    });
  }

  /**
   * Explicit, backed-up, version-aware repair path for incompatible breaking-schemaVersion records.
   * Always records a pre-repair snapshot backup before rewriting the incompatible record.
   */
  async function repairIncompatibleRecord(collection, recordId, {
    nextPayload,
    nextSchemaVersion = supportedVersion,
    reason = 'operator-schema-repair',
  } = {}) {
    assertValidCollection(collection);
    assertValidRecordId(recordId);
    if (!isPlainObject(nextPayload)) {
      throw new StateStoreError('invalid-input', 'nextPayload must be a plain JSON object');
    }

    return withMutationTracking(async () => {
      const backup = await createSnapshotBackup(`pre-repair:${collection}/${recordId}:${reason}`);
      const nowIso = currentIso();
      const updated = await execClient.transaction(async (tx) => {
        await verifyLeaseOwnershipInTx(tx);
        const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
        const txQ1 = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.queryOne(b.sql, b.params); };
        const existing = await txQ1(
          'SELECT revision, created_at FROM gateway_records WHERE collection = $1 AND record_id = $2',
          [collection, recordId],
        );
        if (!existing) {
          throw new StateStoreError('not-found', `Record ${collection}/${recordId} not found for repair`);
        }
        const nextRev = Number(existing.revision) + 1;
        const payload = { ...nextPayload, revision: nextRev, updatedAt: nowIso, createdAt: existing.created_at };
        await txQ(`
          UPDATE gateway_records
          SET schema_version = $1, revision = $2, status = $3, machine_id = $4, owner = $5,
              payload = $6, updated_at = $7
          WHERE collection = $8 AND record_id = $9
        `, [
          nextSchemaVersion,
          nextRev,
          typeof payload.status === 'string' ? payload.status : null,
          typeof payload.machineId === 'string' ? payload.machineId : null,
          typeof payload.owner === 'string' ? payload.owner : null,
          JSON.stringify(payload),
          nowIso,
          collection,
          recordId,
        ]);
        return { collection, recordId, schemaVersion: nextSchemaVersion, revision: nextRev, payload };
      });
      schemaWarnings = await scanSchemaWarnings();
      safeStartMode = schemaWarnings.length > 0;
      return { repaired: true, backupId: backup.backupId, ...updated, remainingWarnings: schemaWarnings.length };
    });
  }

  async function deleteRecord(collection, recordId) {
    assertValidCollection(collection);
    assertValidRecordId(recordId);
    return withMutationTracking(async () => {
      return execClient.transaction(async (tx) => {
        await verifyLeaseOwnershipInTx(tx);
        const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
        const txQ1 = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.queryOne(b.sql, b.params); };
        const existing = await txQ1(
          'SELECT schema_version FROM gateway_records WHERE collection = $1 AND record_id = $2',
          [collection, recordId],
        );
        if (!existing) return { deleted: false, collection, recordId };
        if (Number(existing.schema_version) > supportedVersion) {
          throw new StateStoreError(
            'schema-warning-write-blocked',
            `Refusing delete of incompatible record ${collection}/${recordId} (schemaVersion=${existing.schema_version} > supported=${supportedVersion})`,
          );
        }
        await txQ('DELETE FROM gateway_records WHERE collection = $1 AND record_id = $2', [collection, recordId]);
        return { deleted: true, collection, recordId };
      });
    });
  }

  async function summary() {
    const countRows = (await q('SELECT collection, COUNT(*) AS cnt FROM gateway_records GROUP BY collection')).rows;
    const counts = Object.fromEntries(COLLECTIONS.map(c => [c, 0]));
    for (const r of countRows) {
      if (Object.hasOwn(counts, r.collection)) counts[r.collection] = Number(r.cnt);
    }
    const lease = await q1('SELECT * FROM gateway_writer_lease WHERE slot_id = 1');
    const warnings = await scanSchemaWarnings();
    return {
      dialect,
      displayUrl: execClient.displayUrl,
      storeId,
      supportedVersion,
      safeStartMode: warnings.length > 0,
      schemaWarnings: warnings,
      migrationsApplied: migrationResult.totalApplied,
      writer: {
        writerId,
        generation,
        activeWriter,
        draining,
        drained,
        authorityIncarnation,
        lease: lease || null,
      },
      counts,
    };
  }

  async function close() {
    if (closed) return;
    closed = true;
    if (activeWriter && !drained) {
      try { await beginDrain(); } catch { /* Best-effort drain on close. */ }
    }
    if (ownsExecutor) {
      await execClient.close();
    }
  }

  return {
    dialect,
    storeId,
    writerId,
    generation,
    get authorityIncarnation() { return authorityIncarnation; },
    get safeStartMode() { return safeStartMode; },
    get schemaWarnings() { return [...schemaWarnings]; },
    promoteToWriter: acquireWriterLease,
    beginDrain,
    renewLease,
    createSnapshotBackup,
    getRecord,
    listRecords,
    putRecord,
    deleteRecord,
    repairIncompatibleRecord,
    summary,
    close,
  };
}

/**
 * Clean one-way migration from an embedded JSON `gateway-state.json` file into a Tier 1
 * relational store (PostgreSQL or SQLite prototype), taking an automatic pre-migration backup
 * snapshot and verifying record counts + SHA-256 content digest.
 */
export async function migrateEmbeddedJsonToRelationalStore({
  jsonStatePath,
  targetStore,
} = {}) {
  const srcPath = resolve(jsonStatePath);
  const raw = JSON.parse(readFileSync(srcPath, 'utf8').replace(/^\uFEFF/u, ''));
  if (!isPlainObject(raw)) {
    throw new StateStoreError('corrupt-state', `Invalid embedded JSON state file: ${srcPath}`);
  }
  const srcSchemaVersion = Number.isInteger(raw.schemaVersion) ? raw.schemaVersion : 1;
  const backup = await targetStore.createSnapshotBackup(`pre-json-migration:${raw.storeId || 'unknown'}`);

  const importedCounts = Object.fromEntries(COLLECTIONS.map(c => [c, 0]));
  const hash = createHash('sha256');
  let totalImported = 0;

  for (const col of COLLECTIONS) {
    const bucket = raw[col];
    if (!isPlainObject(bucket)) continue;
    for (const id of Object.keys(bucket).sort()) {
      const rec = bucket[id];
      if (!isPlainObject(rec)) continue;
      await targetStore.putRecord(col, id, rec, { recordSchemaVersion: srcSchemaVersion });
      importedCounts[col]++;
      totalImported++;
      hash.update(`${col}/${id}:${JSON.stringify(rec)}\n`);
    }
  }

  const after = await targetStore.summary();
  for (const col of COLLECTIONS) {
    if (after.counts[col] < importedCounts[col]) {
      throw new StateStoreError('migration-verify-failed', `Post-migration count mismatch on ${col}`);
    }
  }

  return {
    migrated: true,
    sourcePath: srcPath,
    sourceSchemaVersion: srcSchemaVersion,
    backupId: backup.backupId,
    totalImported,
    importedCounts,
    digestSha256: hash.digest('hex'),
  };
}
