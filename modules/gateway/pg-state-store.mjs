import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { applyRelationalMigrations, GATEWAY_RELATIONAL_SCHEMA_VERSION } from './pg-migrations.mjs';
import { createPgWireClient } from './pg-wire.mjs';
import { acquireGatewayFileLock, assertNoInterruptedRestore, COLLECTIONS, StateStoreError } from './state-store.mjs';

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

function incompatibleRecordSchema(row, supportedVersion) {
  const versions = [Number(row.schema_version), Number(parseJsonColumn(row.payload)?.schemaVersion ?? 1)];
  return versions.some(version => !Number.isInteger(version) || version < 1 || version > supportedVersion);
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

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

function canonicalizeForDigest(val) {
  if (val === null || val === undefined || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(canonicalizeForDigest).join(',')}]`;
  const keys = Object.keys(val).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalizeForDigest(val[k])}`).join(',')}}`;
}

// Process-wide per-file FIFO queue so multiple SQLite handles opening the same file serialize
// transactions asynchronously without starving the Node.js event loop or throwing SQLITE_BUSY.
const SQLITE_FILE_QUEUES = new Map();

/**
 * Lightweight SQLite `SqlExecutor` adapter backed by built-in `node:sqlite`.
 * Serves minimal/bootstrap deployments and fast zero-container unit tests under the
 * exact same relational schema, migration, safe-start, and drain contract as PostgreSQL.
 * Serializes all queries and complete transactions through one per-file FIFO queue so concurrent
 * async callers and multiple local handles can never interleave statements or trigger SQLITE_BUSY.
 */
export function createSqliteExecutor(dbPath = ':memory:') {
  const fileKey = dbPath === ':memory:' ? null : resolve(dbPath);
  assertNoInterruptedRestore(fileKey);
  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    const existed = existsSync(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    if (!existsSync(dbPath) && process.platform !== 'win32') {
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch { /* Proceed if created concurrently. */ }
    }
  }
  const db = new DatabaseSync(dbPath);
  const openedFile = fileKey ? statSync(fileKey, { bigint: true }) : null;
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  if (dbPath !== ':memory:') {
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  let localTail = Promise.resolve();
  function enqueue(fn) {
    if (!fileKey) {
      const run = localTail.then(fn, fn);
      localTail = run.catch(() => {});
      return run;
    }
    const prev = SQLITE_FILE_QUEUES.get(fileKey) || Promise.resolve();
    const run = prev.then(fn, fn);
    const nextTail = run.catch(() => {});
    SQLITE_FILE_QUEUES.set(fileKey, nextTail);
    nextTail.then(() => {
      if (SQLITE_FILE_QUEUES.get(fileKey) === nextTail) {
        SQLITE_FILE_QUEUES.delete(fileKey);
      }
    });
    return run;
  }

  const execUnlocked = async (sql) => { db.exec(sql); };
  const queryUnlocked = async (sql, params = []) => {
    const bound = bindQuery('sqlite', sql, params);
    const stmt = db.prepare(bound.sql);
    const trimmed = bound.sql.trim().toUpperCase();
    if (trimmed.startsWith('SELECT') || trimmed.startsWith('WITH') || trimmed.includes('RETURNING')) {
      return { rows: stmt.all(...bound.params) };
    }
    stmt.run(...bound.params);
    return { rows: [] };
  };
  const queryOneUnlocked = async (sql, params = []) => {
    const res = await queryUnlocked(sql, params);
    return res.rows[0] || null;
  };

  function assertCurrentFile() {
    if (!fileKey) return;
    assertNoInterruptedRestore(fileKey);
    const current = statSync(fileKey, { bigint: true, throwIfNoEntry: false });
    if (!current || current.dev !== openedFile.dev || current.ino !== openedFile.ino) {
      throw new StateStoreError('writer-fenced', 'SQLite database was replaced; reopen the Gateway store');
    }
  }
  const exec = (sql) => enqueue(() => { assertCurrentFile(); return execUnlocked(sql); });
  const query = (sql, params = []) => enqueue(() => { assertCurrentFile(); return queryUnlocked(sql, params); });
  const queryOne = (sql, params = []) => enqueue(() => { assertCurrentFile(); return queryOneUnlocked(sql, params); });
  const transaction = (fn) => enqueue(async () => {
    assertCurrentFile();
    db.exec('BEGIN IMMEDIATE');
    let txActive = true;
    const assertTxActive = () => {
      if (!txActive) throw new Error('SQLite transaction handle cannot be used after COMMIT or ROLLBACK');
    };
    const tx = {
      exec: async (sql) => { assertTxActive(); return execUnlocked(sql); },
      query: async (sql, params = []) => { assertTxActive(); return queryUnlocked(sql, params); },
      queryOne: async (sql, params = []) => { assertTxActive(); return queryOneUnlocked(sql, params); },
    };
    try {
      const res = await fn(tx);
      txActive = false;
      db.exec('COMMIT');
      if (dbPath !== ':memory:') {
        tightenPrivateFile(`${dbPath}-wal`);
        tightenPrivateFile(`${dbPath}-shm`);
      }
      return res;
    } catch (err) {
      txActive = false;
      db.exec('ROLLBACK');
      throw err;
    }
  });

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
    close: async () => enqueue(async () => { db.close(); }),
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
  const gatePath = !executor && !pg && sqlitePath && sqlitePath !== ':memory:' ? `${resolve(sqlitePath)}.restore` : null;
  const acquireSqliteGate = () => {
    assertNoInterruptedRestore(sqlitePath);
    return acquireGatewayFileLock(gatePath, { purpose: 'sqlite-writer-open' });
  };
  let openingGate = gatePath ? acquireSqliteGate() : null;
  if (!execClient) {
    if (pg) {
      execClient = await createPgWireClient(pg);
      ownsExecutor = true;
    } else {
      try {
        execClient = createSqliteExecutor(sqlitePath || ':memory:');
      } catch (err) {
        openingGate?.release();
        throw err;
      }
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

  let storeId = 'uninitialized';
  let schemaWarnings = [];
  let safeStartMode = false;
  let activeWriter = false;
  let advisoryLockHeld = false;
  let promoteInFlight = null;
  let draining = false;
  let drained = false;
  let authorityIncarnation = 0;
  let inFlightMutations = 0;
  let drainResolvers = [];
  let closed = false;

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

  async function acquireWriterLeaseInner() {
    if (closed) throw new StateStoreError('closed', 'Gateway relational store is closed');
    if (readOnly) {
      throw new StateStoreError('read-only', 'Cannot acquire writer lease on a read-only Gateway store');
    }
    // Idempotent promotion: ONLY an already-active local handle renews without acquiring a fresh incarnation.
    if (activeWriter && !draining && !drained) {
      const stillOwned = await renewLease();
      if (stillOwned) {
        return { incarnation: authorityIncarnation, transition: 'renew' };
      }
    }

    // Attempt PostgreSQL session advisory lock as mutual-exclusion fast path, but STILL inspect
    // `gateway_writer_lease` inside a fenced transaction so an expired lease from a crashed/stalled
    // session can recover cleanly via monotonic `authority_incarnation` fencing.
    let gotAdv = false;
    if (!advisoryLockHeld) {
      gotAdv = await execClient.tryAdvisoryLock(advisoryLockKey);
    }

    try {
      const now = nowMs();
      const nowIso = new Date(now).toISOString();
      const expiresIso = new Date(now + leaseTtlMs).toISOString();

      const result = await execClient.transaction(async (tx) => {
        const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
        const txQ1 = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.queryOne(b.sql, b.params); };
        if (dialect === 'postgres') {
          await txQ('SELECT pg_advisory_xact_lock($1)', [advisoryLockKey + 1n]);
        }
        const leaseSelectSql = dialect === 'postgres'
          ? 'SELECT * FROM gateway_writer_lease WHERE slot_id = 1 FOR UPDATE'
          : 'SELECT * FROM gateway_writer_lease WHERE slot_id = 1';
        const existing = await txQ1(leaseSelectSql);

        if (!existing) {
          if (!gotAdv && !advisoryLockHeld) {
            throw new StateStoreError(
              'concurrent-writer',
              `PostgreSQL advisory lock is held by another Gateway writer during bootstrap; retry after drain`,
            );
          }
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

      if (gotAdv) advisoryLockHeld = true;
      authorityIncarnation = result.incarnation;
      activeWriter = true;
      draining = false;
      drained = false;
      return result;
    } catch (err) {
      if (gotAdv) await execClient.unlockAdvisoryLock(advisoryLockKey);
      throw err;
    }
  }

  function acquireWriterLease() {
    if (promoteInFlight) return promoteInFlight;
    const p = (async () => {
      const promotionGate = gatePath && !openingGate ? acquireSqliteGate() : null;
      try { return await acquireWriterLeaseInner(); }
      finally { promotionGate?.release(); }
    })().finally(() => { promoteInFlight = null; });
    promoteInFlight = p;
    return p;
  }

  // Close internally created executors on ANY initialization failure (migrations, metadata, schema scan, or lease).
  let migrationResult;
  try {
    if (readOnly) {
      // Never mutate schema or apply pending DDL when opened read-only; inspect schema non-mutatingly instead!
      const checkSql = dialect === 'postgres'
        ? "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('gateway_meta', 'gateway_records')"
        : "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('gateway_meta', 'gateway_records')";
      const tables = new Set((await q(checkSql)).rows.map(r => r.name));
      if (!tables.has('gateway_meta') || !tables.has('gateway_records')) {
        throw new StateStoreError('schema-missing', 'Relational Gateway store schema has not been initialized (cannot migrate in readOnly mode)');
      }
      migrationResult = { dialect, newlyApplied: [], totalApplied: 0, readOnlySkipped: true };
    } else {
      migrationResult = await applyRelationalMigrations(execClient, { nowIso: currentIso() });
    }

    let storeIdRow = await q1('SELECT value FROM gateway_meta WHERE key = $1', ['storeId']);
    if (!storeIdRow && !readOnly) {
      const newStoreId = randomUUID();
      await q(
        'INSERT INTO gateway_meta (key, value, updated_at) VALUES ($1, $2, $3) ON CONFLICT (key) DO NOTHING',
        ['storeId', newStoreId, currentIso()],
      );
      storeIdRow = await q1('SELECT value FROM gateway_meta WHERE key = $1', ['storeId']);
    }
    storeId = storeIdRow?.value || 'uninitialized';

    schemaWarnings = await scanSchemaWarnings();
    safeStartMode = schemaWarnings.length > 0;

    if (!readOnly && !standby) {
      await acquireWriterLease();
    }
  } catch (initErr) {
    if (ownsExecutor) {
      try { await execClient.close(); } catch { /* Best-effort close on failed init. */ }
    }
    throw initErr;
  } finally {
    openingGate?.release();
    openingGate = null;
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
    // Lock the single-writer lease row FOR UPDATE through commit on PostgreSQL so no expired-lease
    // takeover can interleave between ownership verification and the mutation commit.
    const sql = dialect === 'postgres'
      ? 'SELECT writer_id, authority_incarnation, state FROM gateway_writer_lease WHERE slot_id = 1 FOR UPDATE'
      : 'SELECT writer_id, authority_incarnation, state FROM gateway_writer_lease WHERE slot_id = 1';
    const b = bindQuery(dialect, sql);
    const row = await tx.queryOne(b.sql, b.params);
    // Allow already-admitted in-flight mutations to finish while the same writer/incarnation is in 'draining' state.
    const stateOk = row && (row.state === 'active' || (draining && row.state === 'draining'));
    if (!row || row.writer_id !== writerId || Number(row.authority_incarnation) !== authorityIncarnation || !stateOk) {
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

  function raceDeadline(promise, deadlineMs, label) {
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      return Promise.reject(new StateStoreError('drain-timeout', `${label} exceeded drain deadline`));
    }
    return new Promise((res, rej) => {
      const timer = setTimeout(() => {
        rej(new StateStoreError('drain-timeout', `${label} exceeded drain deadline`));
      }, remaining);
      timer.unref();
      promise.then(
        (v) => { clearTimeout(timer); res(v); },
        (e) => { clearTimeout(timer); rej(e); },
      );
    });
  }

  /**
   * Bounded single-writer drain for zero-downtime `N -> N+1` upgrade handover:
   * applies ONE deadline across the entire drain operation, stops admitting new state writes
   * immediately, lets already-admitted mutations finish, marks the lease `'drained'`, and
   * releases the PostgreSQL advisory lock so generation `N+1` promotes cleanly with zero dual writers.
   */
  async function beginDrain({ handoffTargetWriterId = null, timeoutMs = drainTimeoutMs } = {}) {
    if (!activeWriter) return { drained: true, writerId, authorityIncarnation };
    const deadlineMs = Date.now() + Math.max(1, Number(timeoutMs) || drainTimeoutMs);
    draining = true;
    const nowIso = currentIso();

    await raceDeadline(
      q(
        'UPDATE gateway_writer_lease SET state = $1, draining_since = $2, handoff_target_writer_id = $3 WHERE slot_id = 1 AND writer_id = $4 AND authority_incarnation = $5',
        ['draining', nowIso, handoffTargetWriterId, writerId, authorityIncarnation],
      ),
      deadlineMs,
      `Writer "${writerId}" draining-state update`,
    );

    if (inFlightMutations > 0) {
      await raceDeadline(
        new Promise((resolveWait) => { drainResolvers.push(resolveWait); }),
        deadlineMs,
        `Writer "${writerId}" waiting for ${inFlightMutations} in-flight mutation(s)`,
      );
    }

    await raceDeadline(
      q(
        'UPDATE gateway_writer_lease SET state = $1, heartbeat_at = $2 WHERE slot_id = 1 AND writer_id = $3 AND authority_incarnation = $4',
        ['drained', currentIso(), writerId, authorityIncarnation],
      ),
      deadlineMs,
      `Writer "${writerId}" final drained commit`,
    );
    if (advisoryLockHeld) {
      await raceDeadline(
        execClient.unlockAdvisoryLock(advisoryLockKey),
        deadlineMs,
        `Writer "${writerId}" advisory-lock release`,
      );
      advisoryLockHeld = false;
    }
    activeWriter = false;
    drained = true;
    return { drained: true, writerId, generation, authorityIncarnation };
  }

  async function renewLease() {
    if (!activeWriter || closed) return false;
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expiresIso = new Date(now + leaseTtlMs).toISOString();
    const row = await q1(
      'UPDATE gateway_writer_lease SET heartbeat_at = $1, lease_expires_at = $2 WHERE slot_id = 1 AND writer_id = $3 AND authority_incarnation = $4 AND state = $5 RETURNING writer_id',
      [nowIso, expiresIso, writerId, authorityIncarnation, 'active'],
    );
    if (!row) {
      activeWriter = false;
      return false;
    }
    return true;
  }

  async function createSnapshotBackupInTx(tx, reason = 'manual') {
    const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
    const backupId = `bk-${randomUUID()}`;
    const nowIso = currentIso();
    const allRows = (await txQ(
      'SELECT collection, record_id, schema_version, revision, payload, created_at, updated_at FROM gateway_records ORDER BY collection, record_id',
    )).rows;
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
    await txQ(
      'INSERT INTO gateway_backups (backup_id, reason, schema_version, created_at, snapshot) VALUES ($1, $2, $3, $4, $5)',
      [backupId, String(reason).slice(0, 128), supportedVersion, nowIso, JSON.stringify(snapshot)],
    );
    return { backupId, recordCount: allRows.length, createdAt: nowIso };
  }

  async function createSnapshotBackup(reason = 'manual') {
    return withMutationTracking(async () => {
      return execClient.transaction(async (tx) => {
        await verifyLeaseOwnershipInTx(tx);
        return createSnapshotBackupInTx(tx, reason);
      });
    });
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
          if (incompatibleRecordSchema(existing, supportedVersion)) {
            throw new StateStoreError(
              'schema-warning-write-blocked',
              `Refusing ordinary serializer write to ${collection}/${recordId} with an unsupported schema; use explicit backed-up repairIncompatibleRecord()`,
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
          // Record-scoped atomic pre-migration backup before bumping an existing record's schema version
          // (avoids quadratic full-store snapshots when updating many records individually).
          if (Number(existing.schema_version) !== recordSchemaVersion) {
            const bkId = `bk-${randomUUID()}`;
            await txQ(`
              INSERT INTO gateway_backups (backup_id, reason, schema_version, created_at, snapshot)
              VALUES ($1, $2, $3, $4, $5)
            `, [
              bkId,
              `pre-schema-bump:${collection}/${recordId}:v${existing.schema_version}->v${recordSchemaVersion}`,
              Number(existing.schema_version),
              nowIso,
              JSON.stringify({
                scope: 'record',
                collection,
                recordId,
                schemaVersion: Number(existing.schema_version),
                revision: Number(existing.revision),
                payload: prevPayload,
                backedUpAt: nowIso,
              }),
            ]);
          }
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
    }).then(async (res) => {
      if (recordSchemaVersion > supportedVersion || schemaWarnings.length > 0) {
        schemaWarnings = await scanSchemaWarnings();
        safeStartMode = schemaWarnings.length > 0;
      }
      return res;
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
    if (!Number.isInteger(nextSchemaVersion) || nextSchemaVersion < 1) {
      throw new StateStoreError('invalid-input', `Invalid nextSchemaVersion: ${String(nextSchemaVersion)}`);
    }

    return withMutationTracking(async () => {
      const nowIso = currentIso();
      const updated = await execClient.transaction(async (tx) => {
        await verifyLeaseOwnershipInTx(tx);
        const backup = await createSnapshotBackupInTx(tx, `pre-repair:${collection}/${recordId}:${reason}`);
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
        return { backupId: backup.backupId, collection, recordId, schemaVersion: nextSchemaVersion, revision: nextRev, payload };
      });
      schemaWarnings = await scanSchemaWarnings();
      safeStartMode = schemaWarnings.length > 0;
      return { repaired: true, ...updated, remainingWarnings: schemaWarnings.length };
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
          'SELECT schema_version, payload FROM gateway_records WHERE collection = $1 AND record_id = $2',
          [collection, recordId],
        );
        if (!existing) return { deleted: false, collection, recordId };
        if (incompatibleRecordSchema(existing, supportedVersion)) {
          throw new StateStoreError(
            'schema-warning-write-blocked',
            `Refusing delete of incompatible record ${collection}/${recordId}`,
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
    // Wait for any in-flight standby promotion to settle before draining/closing so a late promotion
    // can never leave an active lease orphaned after close().
    if (promoteInFlight) {
      try { await promoteInFlight; } catch { /* Ignore failed in-flight promotion during shutdown. */ }
    }
    if (activeWriter && !drained) {
      try { await beginDrain(); } catch { /* Best-effort drain on close. */ }
    }
    if (ownsExecutor) {
      await execClient.close();
    }
  }

  /**
   * Atomically imports a batch of embedded JSON records in ONE fenced transaction:
   * - Idempotent on repeated identical imports (tracked by `sourceDigest` in `gateway_meta`).
   * - Refuses conflicting pre-existing records so a stale snapshot can never overwrite advanced state.
   * - Takes a pre-migration backup snapshot inside the transaction and verifies canonical read-back
   *   SHA-256 digests against the expected destination payloads before committing.
   */
  async function importRecordsAtomically(entries, {
    sourceStoreId = 'unknown',
    sourceSchemaVersion = supportedVersion,
    sourceDigest,
    extraTopLevel = null,
  } = {}) {
    if (typeof sourceDigest !== 'string' || sourceDigest.trim().length === 0) {
      throw new StateStoreError('invalid-input', 'importRecordsAtomically requires a non-empty sourceDigest');
    }
    return withMutationTracking(async () => {
      return execClient.transaction(async (tx) => {
        await verifyLeaseOwnershipInTx(tx);
        const txQ = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.query(b.sql, b.params); };
        const txQ1 = (sql, params = []) => { const b = bindQuery(dialect, sql, params); return tx.queryOne(b.sql, b.params); };

        const markerKey = `imported_json_digest:${sourceDigest}`;
        const existingMarker = await txQ1('SELECT value FROM gateway_meta WHERE key = $1', [markerKey]);
        if (existingMarker) {
          const prev = JSON.parse(existingMarker.value);
          return {
            migrated: true,
            alreadyImported: true,
            backupId: prev.backupId,
            totalImported: prev.totalImported,
            importedCounts: prev.importedCounts,
            digestSha256: prev.verifiedDigestSha256,
            verifiedDigestSha256: prev.verifiedDigestSha256,
          };
        }

        // Validate every entry and refuse conflicting pre-existing records before writing anything.
        for (const entry of entries) {
          assertValidCollection(entry.collection);
          assertValidRecordId(entry.recordId);
          if (!isPlainObject(entry.payload)) {
            throw new StateStoreError('invalid-input', `Invalid record payload for ${entry.collection}/${entry.recordId}`);
          }
          const existing = await txQ1(
            'SELECT revision FROM gateway_records WHERE collection = $1 AND record_id = $2',
            [entry.collection, entry.recordId],
          );
          if (existing) {
            throw new StateStoreError(
              'migration-conflict',
              `Refusing JSON import overwrite of existing record ${entry.collection}/${entry.recordId} (revision=${existing.revision})`,
              { collection: entry.collection, recordId: entry.recordId, existingRevision: Number(existing.revision) },
            );
          }
        }

        const backup = await createSnapshotBackupInTx(tx, `pre-json-migration:${sourceStoreId}`);
        const nowIso = currentIso();
        const importedCounts = Object.fromEntries(COLLECTIONS.map(c => [c, 0]));
        const expectedHash = createHash('sha256');
        const readbackHash = createHash('sha256');

        for (const entry of entries) {
          const rev = Number.isInteger(entry.payload.revision) && entry.payload.revision >= 1 ? entry.payload.revision : 1;
          const createdAt = typeof entry.payload.createdAt === 'string' ? entry.payload.createdAt : nowIso;
          const updatedAt = typeof entry.payload.updatedAt === 'string' ? entry.payload.updatedAt : nowIso;
          const normalized = { ...entry.payload, revision: rev, createdAt, updatedAt };
          const status = typeof normalized.status === 'string' ? normalized.status : null;
          const machineId = typeof normalized.machineId === 'string' ? normalized.machineId : null;
          const owner = typeof normalized.owner === 'string' ? normalized.owner : null;

          await txQ(`
            INSERT INTO gateway_records (
              collection, record_id, schema_version, revision, status, machine_id, owner,
              payload, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
          `, [
            entry.collection,
            entry.recordId,
            sourceSchemaVersion,
            rev,
            status,
            machineId,
            owner,
            JSON.stringify(normalized),
            createdAt,
            updatedAt,
          ]);
          importedCounts[entry.collection]++;
          expectedHash.update(`${entry.collection}/${entry.recordId}:${canonicalizeForDigest(normalized)}\n`);
        }

        // Read back every imported row from the destination table and verify canonical SHA-256 digest equality.
        for (const entry of entries) {
          const row = await txQ1(
            'SELECT payload FROM gateway_records WHERE collection = $1 AND record_id = $2',
            [entry.collection, entry.recordId],
          );
          if (!row) {
            throw new StateStoreError('migration-verify-failed', `Missing read-back record ${entry.collection}/${entry.recordId}`);
          }
          const destPayload = parseJsonColumn(row.payload);
          readbackHash.update(`${entry.collection}/${entry.recordId}:${canonicalizeForDigest(destPayload)}\n`);
        }

        const expectedDigest = expectedHash.digest('hex');
        const actualDigest = readbackHash.digest('hex');
        if (expectedDigest !== actualDigest) {
          throw new StateStoreError(
            'migration-verify-failed',
            `Post-migration read-back digest mismatch (expected ${expectedDigest}, got ${actualDigest})`,
          );
        }

        if (extraTopLevel && isPlainObject(extraTopLevel) && Object.keys(extraTopLevel).length > 0) {
          await txQ(
            'INSERT INTO gateway_meta (key, value, updated_at) VALUES ($1, $2, $3) ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
            ['embedded_top_level_extra', JSON.stringify(extraTopLevel), nowIso],
          );
        }

        const markerVal = JSON.stringify({
          backupId: backup.backupId,
          totalImported: entries.length,
          importedCounts,
          verifiedDigestSha256: actualDigest,
        });
        await txQ(
          'INSERT INTO gateway_meta (key, value, updated_at) VALUES ($1, $2, $3)',
          [markerKey, markerVal, nowIso],
        );

        return {
          migrated: true,
          alreadyImported: false,
          backupId: backup.backupId,
          totalImported: entries.length,
          importedCounts,
          digestSha256: expectedDigest,
          verifiedDigestSha256: actualDigest,
        };
      });
    }).then(async (res) => {
      if (sourceSchemaVersion > supportedVersion || schemaWarnings.length > 0) {
        schemaWarnings = await scanSchemaWarnings();
        safeStartMode = schemaWarnings.length > 0;
      }
      return res;
    });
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
    importRecordsAtomically,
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
 * relational store (PostgreSQL or SQLite prototype): executes atomically inside ONE fenced
 * transaction, prevents overwriting advanced records, is repeat-safe on identical re-runs,
 * and verifies destination read-back SHA-256 payload digests before committing.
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
  let srcSchemaVersion;
  if (raw.schemaVersion === undefined || raw.schemaVersion === null) {
    srcSchemaVersion = 1;
  } else if (Number.isInteger(raw.schemaVersion) && raw.schemaVersion >= 1) {
    srcSchemaVersion = raw.schemaVersion;
  } else {
    throw new StateStoreError(
      'corrupt-state',
      `Invalid embedded JSON schemaVersion: ${JSON.stringify(raw.schemaVersion)} (expected positive integer)`,
    );
  }
  const collectionSet = new Set(COLLECTIONS);
  const extraTopLevel = {};
  for (const key of Object.keys(raw).sort()) {
    if (key === 'schemaVersion' || key === 'storeId' || collectionSet.has(key)) continue;
    extraTopLevel[key] = raw[key];
  }

  const entries = [];
  const srcDigestHash = createHash('sha256');
  srcDigestHash.update(`schemaVersion:${srcSchemaVersion}\n`);
  if (Object.keys(extraTopLevel).length > 0) {
    srcDigestHash.update(`extraTopLevel:${canonicalizeForDigest(extraTopLevel)}\n`);
  }
  for (const col of COLLECTIONS) {
    const bucket = raw[col];
    if (bucket === undefined || bucket === null) continue;
    if (!isPlainObject(bucket)) {
      throw new StateStoreError('corrupt-state', `Malformed collection "${col}" in embedded JSON state: expected object`);
    }
    for (const id of Object.keys(bucket).sort()) {
      const rec = bucket[id];
      if (!isPlainObject(rec)) {
        throw new StateStoreError('corrupt-state', `Malformed record "${col}/${id}" in embedded JSON state: expected object`);
      }
      entries.push({ collection: col, recordId: id, payload: rec });
      srcDigestHash.update(`${col}/${id}:${canonicalizeForDigest(rec)}\n`);
    }
  }
  const sourceDigest = srcDigestHash.digest('hex');

  const res = await targetStore.importRecordsAtomically(entries, {
    sourceStoreId: raw.storeId || 'unknown',
    sourceSchemaVersion: srcSchemaVersion,
    sourceDigest,
    extraTopLevel: Object.keys(extraTopLevel).length > 0 ? extraTopLevel : null,
  });

  return {
    ...res,
    sourcePath: srcPath,
    sourceSchemaVersion: srcSchemaVersion,
  };
}
