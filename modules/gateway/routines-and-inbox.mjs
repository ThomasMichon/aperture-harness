import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assertSafeDatabasePaths, makeSnapshotStagingPrivate } from './forum-store.mjs';
import { withExistingCompanionReader } from './sqlite-companion-reader.mjs';

let cachedDatabaseSync = null;
function loadDatabaseSync() {
  if (cachedDatabaseSync) return cachedDatabaseSync;
  const req = createRequire(import.meta.url);
  const mod = req('node:sqlite');
  cachedDatabaseSync = mod.DatabaseSync;
  return cachedDatabaseSync;
}

// Phase 9.4: Gateway-Owned Automated Routines, Deterministic 4-State Programmatic Evaluators
// & Cheap Paginated Slow-Chat Inbox Projection (Forum Lenses).
// Architectural invariants from `visions/forum-and-agenda.md` (§§6, 8):
//   1. Automated Routines: typed state machines (`idle | running | awaiting-eval | paused | completed | escalated`),
//      stable logical occurrence IDs (independent of Gateway recovery incarnation), idempotency keys,
//      dedicated fresh AHP session per occurrence by default, and graceful Forum-to-Routine graduation.
//   2. Four-State Programmatic Evaluators (`pass | fail | not-yet | cannot-verify`):
//      - Bound strictly to `(executionRevision, artifactRevision)` and run ONLY on NEW evidence
//        (verified by evidence digest/cursor — never re-triggering merely because a prior check ran!).
//      - `pass`: satisfies exit criteria cleanly.
//      - `fail`: dispatches remediation ONLY within bounded `(maxAttempts, backoffMs)` policy!
//      - `not-yet`: waits for external event / bounded fallback timer — NEVER redispatches a worker!
//      - `cannot-verify`: backs off cleanly and escalates ONE actionable exception to Operator Inbox!
//   3. Forum Lenses & Cheap Paginated Inbox Projection:
//      - Lenses: `Operator Inbox` (default: operator threads, pending Steering Cards, escalated exceptions),
//        `Automated / Routines`, `Global Agenda`, `Fleet Topology`.
//      - Cheap keyset-paginated SQLite Inbox projection with snapshot revision token and consistent
//        snapshot reload signal on cursor gap (`reloadRequired: true`), zero runtime dependency on Grafana!

export const ROUTINES_SCHEMA_VERSION = 1;
export const MAX_ROUTINE_EXIT_CRITERIA = 20;

function validateExitCriteria(exitCriteria) {
  if (exitCriteria === undefined) return;
  if (!Array.isArray(exitCriteria) || exitCriteria.length > MAX_ROUTINE_EXIT_CRITERIA) {
    throw makeError('invalid-input', `exitCriteria must be an array of at most ${MAX_ROUTINE_EXIT_CRITERIA} checks`);
  }
  const seen = new Set();
  for (const [index, criterion] of exitCriteria.entries()) {
    if (!isPlainObject(criterion) || ['id', 'kind'].some(key => Object.hasOwn(criterion, key)
      && (typeof criterion[key] !== 'string' || !criterion[key].trim()))) {
      throw makeError('invalid-input', `exitCriteria[${index}] must be an object with a non-empty string id or kind`);
    }
    const identity = checkIdentity(criterion);
    if (!identity) throw makeError('invalid-input', `exitCriteria[${index}] requires an id or kind`);
    if (seen.has(identity)) throw makeError('invalid-input', `Duplicate exitCriteria check identity at index ${index}`);
    seen.add(identity);
  }
}

function checkIdentity(criterion) {
  return (criterion.id || criterion.kind)?.trim();
}

export const ROUTINE_STATES = Object.freeze(new Set([
  'idle', 'starting', 'start-failed', 'running', 'awaiting-eval', 'paused', 'completed', 'escalated', 'recovery-skipped',
]));

export const EVALUATOR_VERDICTS = Object.freeze(new Set([
  'pass', 'fail', 'not-yet', 'cannot-verify',
]));

export const FORUM_LENSES = Object.freeze(new Set([
  'operator-inbox', 'automated-routines', 'global-agenda', 'fleet-topology',
]));

export function queryEmptyInbox({ lens = 'operator-inbox', cursor = null } = {}) {
  if (!FORUM_LENSES.has(lens)) throw makeError('invalid-input', `Invalid Forum lens "${lens}"`);
  return {
    lens, snapshotRev: 0, items: [], nextCursor: null, reloadRequired: Boolean(cursor),
    ...(cursor ? { reason: 'snapshot-drift-cursor-gap' } : {}),
  };
}

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{0,127}$/iu;
const ROUTINE_WORK_BATCH = 4;
const MAX_REMEDIATION_DELIVERY_FAILURES = 3;
const ACTIVE_OCCURRENCE = `state IN ('starting', 'running', 'awaiting-eval', 'escalated', 'paused')
  OR (state = 'completed' AND session_id <> '' AND json_extract(doc_json, '$.sessionRetiredAt') IS NULL)`;
const RECOVERY_META_KEY = 'routineRecovery';
const RECOVERY_INBOX_ITEM = 'routine-recovery';

function makeError(code, message, detail = null) {
  const err = new Error(message);
  err.name = 'RoutinesStoreError';
  err.code = code;
  if (detail) err.detail = detail;
  return err;
}

async function finishJobs(jobs) {
  const results = await Promise.allSettled(jobs);
  const failure = results.find(result => result.status === 'rejected');
  if (failure) throw failure.reason;
  return results.map(result => result.value);
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function mergeFields(old, updates) {
  const merged = isPlainObject(old) ? { ...old } : {};
  for (const [key, value] of Object.entries(updates)) {
    if (['__proto__', 'constructor', 'prototype'].includes(key)) continue;
    merged[key] = isPlainObject(value) ? mergeFields(Object.hasOwn(merged, key) ? merged[key] : {}, value) : value;
  }
  return merged;
}

function digest(value) {
  return createHash('sha256').update(canonicalJson(value ?? null)).digest('hex');
}

function canonicalJson(value) {
  return JSON.stringify(value, (_, v) => {
    if (!isPlainObject(v)) return v;
    return Object.fromEntries(Object.keys(v).sort().map(key => [key, v[key]]));
  });
}

function checkSchema(db) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'routines_meta'").get()) return;
  const row = db.prepare("SELECT value FROM routines_meta WHERE key = 'schemaVersion'").get();
  if (!row) return;
  const version = Number(row.value);
  if (!Number.isInteger(version) || version < 1 || version > ROUTINES_SCHEMA_VERSION) {
    throw makeError('unsupported-schema', `Unsupported routines schemaVersion ${row.value}`);
  }
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !val.trim() || !SAFE_ID_RE.test(val.trim())) {
    throw makeError('invalid-input', `Invalid ${label}: "${String(val)}"`);
  }
  return val.trim();
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch {}
}

/**
 * Computes a stable logical occurrence ID from `(routineId, scheduleSlotKey)` that is 100%
 * independent of Gateway restart / recovery incarnation!
 */
export function deriveLogicalOccurrenceId(routineId, scheduleSlotKey) {
  const safeRoutine = assertSafeId(routineId, 'routineId');
  const slot = String(scheduleSlotKey || '').trim();
  if (!slot) throw makeError('invalid-input', 'scheduleSlotKey must be non-empty');
  const digest = createHash('sha256').update(`${safeRoutine}\0${slot}`, 'utf8').digest('hex').slice(0, 16);
  return `occ-${safeRoutine.slice(0, 32)}-${digest}`;
}

function parseSchedule(cron) {
  const fields = cron.trim().split(/\s+/u);
  const bounds = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
  const invalid = () => makeError('invalid-input', 'scheduleCron must be a five-field numeric UTC cron expression');
  if (fields.length !== bounds.length) throw invalid();
  return fields.map((field, i) => {
    const [min, max] = bounds[i];
    const values = new Set();
    for (const term of field.split(',')) {
      const match = /^(\*|\d+)(?:-(\d+))?(?:\/(\d+))?$/u.exec(term);
      if (!match || (match[1] === '*' && match[2])) throw invalid();
      const start = match[1] === '*' ? min : Number(match[1]);
      const end = match[2] ? Number(match[2]) : (match[1] === '*' || match[3]) ? max : start;
      const step = Number(match[3] ?? 1);
      if (start < min || end > max || start > end || step < 1 || !Number.isSafeInteger(step)) throw invalid();
      for (let n = start; n <= end; n += step) values.add(i === 4 && n === 7 ? 0 : n);
    }
    return { values, wildcard: field.startsWith('*') };
  });
}

function matchesSchedule(cron, slot) {
  const [minute, hour, day, month, weekday] = parseSchedule(cron);
  const byDay = day.values.has(slot.getUTCDate());
  const byWeekday = weekday.values.has(slot.getUTCDay());
  return minute.values.has(slot.getUTCMinutes()) && hour.values.has(slot.getUTCHours())
    && month.values.has(slot.getUTCMonth() + 1) && (day.wildcard || weekday.wildcard ? byDay && byWeekday : byDay || byWeekday);
}

export function evaluateRoutineEvidence({ occurrence, evidence }) {
  const criteria = occurrence.exitCriteria ?? [];
  try { validateExitCriteria(criteria); }
  catch (err) { return { verdict: 'cannot-verify', detail: err.message }; }
  if (!criteria.length) return { verdict: 'cannot-verify', detail: 'No exit criteria are configured' };
  const results = criteria.map(criterion => {
    const key = checkIdentity(criterion);
    const status = typeof key === 'string' && isPlainObject(evidence?.checks) && Object.hasOwn(evidence.checks, key)
      ? evidence.checks[key] : null;
    if (status === 'passed') return 'pass';
    if (status === 'failed') return 'fail';
    return status === 'pending' ? 'not-yet' : 'cannot-verify';
  });
  if (results.includes('fail')) return 'fail';
  if (results.includes('cannot-verify')) return 'cannot-verify';
  if (results.includes('not-yet')) return 'not-yet';
  return 'pass';
}

function writeSqliteSnapshot(db, destination) {
  destination = resolve(destination);
  assertSafeDatabasePaths(destination, makeError);
  if (existsSync(destination)) throw makeError('EEXIST', 'Routines snapshot destination already exists');
  const dir = dirname(destination);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const staging = mkdtempSync(join(dir, '.routines-'));
  try {
    makeSnapshotStagingPrivate(staging, makeError);
    const temporary = join(staging, 'snapshot');
    db.prepare('VACUUM INTO ?').run(temporary);
    const copy = new (loadDatabaseSync())(temporary);
    try {
      copy.prepare('INSERT OR REPLACE INTO routines_meta (key, value) VALUES (?, ?)').run(RECOVERY_META_KEY, JSON.stringify({
        recoveryId: randomUUID(), phase: 'paused', backedUpAt: new Date().toISOString(),
      }));
    } finally {
      copy.close();
    }
    tightenPrivateFile(temporary);
    linkSync(temporary, destination);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

function openReadOnlyDatabase(path) {
  assertSafeDatabasePaths(path, makeError);
  const wal = existsSync(`${path}-wal`);
  const shm = existsSync(`${path}-shm`);
  if (wal !== shm) throw makeError('store-unavailable', 'SQLite WAL is not ready for a read-only connection');
  // A normal WAL reader can create missing sidecars. Use the checkpointed file alone
  // when there is no live WAL.
  const source = wal ? path : `${pathToFileURL(path)}?mode=ro&immutable=1`;
  return new (loadDatabaseSync())(source, { readOnly: true });
}

export function snapshotRoutinesDatabase(source, destination) {
  if (!source) return false;
  source = resolve(source);
  assertSafeDatabasePaths(source, makeError);
  if (!existsSync(source)) return false;
  const db = openReadOnlyDatabase(source);
  try {
    writeSqliteSnapshot(db, destination);
    return true;
  } finally {
    db.close();
  }
}

function* stewardOccurrences(db, { sessionId } = {}) {
  for (const row of db.prepare(`SELECT o.occurrence_id, o.state, o.session_id, o.doc_json AS occurrence_json,
    o.created_at, o.updated_at, r.doc_json AS routine_json, i.item_id AS exception_id
    FROM routine_occurrences o JOIN routines r USING (routine_id)
    LEFT JOIN inbox_items i ON i.item_id = 'esc:' || o.occurrence_id AND i.escalated = 1
    WHERE (o.state IN ('running', 'awaiting-eval', 'escalated') OR i.item_id IS NOT NULL)
      ${sessionId === undefined ? '' : 'AND o.session_id = ?'}
    ORDER BY o.created_at, o.occurrence_id`).iterate(...(sessionId === undefined ? [] : [sessionId]))) {
    const occurrence = JSON.parse(row.occurrence_json);
    const routine = JSON.parse(row.routine_json);
    yield { occurrenceId: row.occurrence_id, status: row.state, sessionId: row.session_id || null, hostId: occurrence.hostId,
      threadId: routine.sourceThreadId, owner: routine.owner, machineScope: routine.machineScope, title: routine.title,
      requirements: { dedicatedAgent: true, exitCriteria: routine.exitCriteria },
      exception: Boolean(row.exception_id), createdAt: row.created_at, updatedAt: row.updated_at };
  }
}

export function withStewardRoutineReader(path, read) {
  return withExistingCompanionReader(path, db => {
    if (db) checkSchema(db);
    return read(db && { stewardOccurrences: options => stewardOccurrences(db, options) });
  }, makeError, 'routines-store-unavailable');
}

export function openRoutinesAndInboxStore(dbPath, {
  nowMs = () => Date.now(),
  onEvent = null,
  readOnly = false,
  writerAuthority = {},
} = {}) {
  const DatabaseSync = loadDatabaseSync();
  const isMemory = dbPath === ':memory:';
  if (!isMemory) dbPath = resolve(dbPath);
  if (readOnly) {
    if (isMemory) throw makeError('invalid-input', 'Read-only Inbox requires an existing database');
    let closed = false;
    const read = action => {
      if (closed) throw makeError('store-unavailable', 'Read-only Inbox is closed');
      const reader = openReadOnlyDatabase(dbPath);
      try {
        return transaction(() => {
          checkSchema(reader);
          return action(reader);
        }, 'DEFERRED', reader);
      } finally {
        reader.close();
      }
    };
    read(reader => reader.prepare('SELECT 1 FROM inbox_items LIMIT 1').get());
    return {
      dbPath, queryInbox: opts => read(reader => readInbox(opts, reader)),
      hasForumCardProjection: cardId => read(reader => hasForumCardProjection(cardId, reader)),
      getRecoveryStatus: () => read(reader => recoveryStatus(reader)), close() { closed = true; },
    };
  }
  const db = withWriterFence(() => {
    if (!isMemory) {
      assertSafeDatabasePaths(dbPath, makeError);
      if (existsSync(dbPath)) {
        // The admitted writer may recover SQLite's WAL after a crash, including missing lock sidecars.
        const probe = new DatabaseSync(dbPath, { readOnly: true });
        try { checkSchema(probe); } finally { probe.close(); }
      }
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    }
    return new DatabaseSync(dbPath);
  });
  try {
    initializeDatabase();
  } catch (err) {
    try { db.close(); } catch {}
    throw err;
  }

  function initializeDatabase() {
    if (!isMemory) {
      withWriterFence(() => {
        db.exec('PRAGMA busy_timeout = 500; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
        tightenPrivateFile(dbPath);
      });
    }
    transaction(() => {
      db.exec(`
    CREATE TABLE IF NOT EXISTS routines_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS routines (
      routine_id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      source_thread_id TEXT,
      state TEXT NOT NULL,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS routine_occurrences (
      occurrence_id TEXT PRIMARY KEY,
      routine_id TEXT NOT NULL,
      idempotency_key TEXT UNIQUE,
      session_id TEXT NOT NULL,
      state TEXT NOT NULL,
      execution_revision INTEGER NOT NULL DEFAULT 1,
      artifact_revision INTEGER NOT NULL DEFAULT 1,
      remediation_attempts INTEGER NOT NULL DEFAULT 0,
      last_evidence_digest TEXT,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_occ_routine ON routine_occurrences(routine_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_occ_active ON routine_occurrences(routine_id) WHERE ${ACTIVE_OCCURRENCE};
    CREATE TABLE IF NOT EXISTS occurrence_evidence (
      occurrence_id TEXT NOT NULL,
      execution_revision INTEGER NOT NULL,
      artifact_revision INTEGER NOT NULL,
      digest TEXT NOT NULL,
      PRIMARY KEY (occurrence_id, execution_revision, artifact_revision, digest)
    );
    CREATE TABLE IF NOT EXISTS routine_remediation (
      occurrence_id TEXT NOT NULL,
      attempt INTEGER NOT NULL,
      due_at INTEGER NOT NULL,
      dispatched INTEGER NOT NULL DEFAULT 0,
      doc_json TEXT NOT NULL,
      PRIMARY KEY (occurrence_id, attempt)
    );
    CREATE INDEX IF NOT EXISTS idx_remediation_due ON routine_remediation(dispatched, due_at);
    CREATE TABLE IF NOT EXISTS routine_graduations (
      source_thread_id TEXT NOT NULL,
      proposal_key TEXT NOT NULL,
      routine_id TEXT NOT NULL,
      PRIMARY KEY (source_thread_id, proposal_key)
    );
    CREATE TABLE IF NOT EXISTS routine_registrations (
      idempotency_key TEXT PRIMARY KEY,
      routine_id TEXT NOT NULL,
      request_digest TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS steering_responses (
      card_id TEXT PRIMARY KEY,
      doc_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS inbox_items (
      item_id TEXT PRIMARY KEY,
      seq INTEGER NOT NULL,
      lens TEXT NOT NULL,
      kind TEXT NOT NULL,
      priority INTEGER NOT NULL DEFAULT 50,
      escalated INTEGER NOT NULL DEFAULT 0,
      title TEXT NOT NULL,
      status_chip TEXT NOT NULL,
      thread_id TEXT,
      routine_id TEXT,
      card_id TEXT,
      doc_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_inbox_lens_rank ON inbox_items(lens, priority DESC, seq DESC);
      `);
      db.prepare('INSERT OR IGNORE INTO routines_meta (key, value) VALUES (?, ?)').run('schemaVersion', String(ROUTINES_SCHEMA_VERSION));
      db.prepare('INSERT OR IGNORE INTO routines_meta (key, value) VALUES (?, ?)').run('inboxSnapshotRev', '1');
      db.prepare('INSERT OR IGNORE INTO routines_meta (key, value) VALUES (?, ?)').run('inboxSeq', '0');
      db.exec(`UPDATE routines SET doc_json = json_set(doc_json, '$.state', state, '$.updatedAt', updated_at)
        WHERE json_extract(doc_json, '$.state') IS NOT state OR json_extract(doc_json, '$.updatedAt') IS NOT updated_at`);
      const migration = db.prepare("INSERT OR IGNORE INTO routines_meta VALUES ('evidenceHistoryReady', '1')").run();
      if (migration.changes) {
        db.exec(`INSERT OR IGNORE INTO occurrence_evidence
          SELECT occurrence_id, execution_revision, artifact_revision, last_evidence_digest
          FROM routine_occurrences WHERE last_evidence_digest IS NOT NULL`);
      }
      const aggregateMigration = db.prepare("INSERT OR IGNORE INTO routines_meta VALUES ('routineAggregateReady', '1')").run();
      if (aggregateMigration.changes) {
        for (const row of db.prepare('SELECT * FROM routines').all()) {
          const routine = routineDocument(row);
          updateRoutineState(routine, routine.updatedAt, routine.state === 'start-failed' ? 'start-failed' : 'idle');
        }
      }
      const recovery = readRecovery(db);
      if (recovery && recovery.phase !== 'resumed') projectRecovery(recovery, recovery.backedUpAt);
    });
  }

  const currentIso = () => new Date(nowMs()).toISOString();
  const occurrenceWork = new Map();
  function withWriterFence(fn) {
    writerAuthority.assertWritable?.();
    return writerAuthority.withWriterFence ? writerAuthority.withWriterFence(fn) : fn();
  }

  function transaction(fn, mode = 'IMMEDIATE', connection = db) {
    const writing = mode === 'IMMEDIATE';
    const run = () => {
      connection.exec(`BEGIN ${mode}`);
      try {
        if (writing) writerAuthority.assertWritable?.();
        const result = fn();
        if (writing) writerAuthority.assertWritable?.();
        connection.exec('COMMIT');
        return result;
      } catch (err) {
        connection.exec('ROLLBACK');
        throw err;
      }
    };
    return writing ? withWriterFence(run) : run();
  }

  function serializeOccurrence(id, fn) {
    const work = (occurrenceWork.get(id) ?? Promise.resolve()).catch(() => {}).then(fn);
    occurrenceWork.set(id, work);
    return work.finally(() => {
      if (occurrenceWork.get(id) === work) occurrenceWork.delete(id);
    });
  }
  const emit = (type, detail = {}) => {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  };

  function getInboxSnapshotRev(connection = db) {
    return Number(connection.prepare('SELECT value FROM routines_meta WHERE key = ?').get('inboxSnapshotRev')?.value || 1);
  }

  function nextInboxSeq() {
    const cur = Number(db.prepare('SELECT value FROM routines_meta WHERE key = ?').get('inboxSeq')?.value || 0);
    const next = cur + 1;
    db.prepare('UPDATE routines_meta SET value = ? WHERE key = ?').run(String(next), 'inboxSeq');
    return next;
  }

  function bumpInboxSnapshotRev() {
    const next = getInboxSnapshotRev() + 1;
    db.prepare('UPDATE routines_meta SET value = ? WHERE key = ?').run(String(next), 'inboxSnapshotRev');
    return next;
  }

  function readRecovery(connection) {
    const row = connection.prepare('SELECT value FROM routines_meta WHERE key = ?').get(RECOVERY_META_KEY);
    return row ? JSON.parse(row.value) : null;
  }

  function unreconciledOccurrences(connection) {
    return connection.prepare(`SELECT doc_json FROM routine_occurrences
      WHERE (${ACTIVE_OCCURRENCE}) OR state = 'start-failed'
        OR occurrence_id IN (SELECT occurrence_id FROM routine_remediation WHERE dispatched = 0)
      ORDER BY occurrence_id`).all().map(row => JSON.parse(row.doc_json));
  }

  function recoveryStatus(connection = db) {
    const recovery = readRecovery(connection);
    if (!recovery) return { paused: false, phase: 'not-required', occurrences: [] };
    const paused = recovery.phase !== 'resumed';
    return { ...recovery, paused, occurrences: recovery.phase === 'paused' ? unreconciledOccurrences(connection).map(occ => ({
      occurrenceId: occ.occurrenceId, routineId: occ.routineId, sessionId: occ.sessionId,
      scheduleSlotKey: occ.scheduleSlotKey, hostId: occ.hostId, state: occ.state, lastVerdict: occ.lastVerdict,
    })) : [] };
  }

  function getRecoveryStatus() {
    return transaction(() => recoveryStatus(), 'DEFERRED');
  }

  function recoveryPaused() {
    const recovery = readRecovery(db);
    return recovery !== null && recovery.phase !== 'resumed';
  }

  function projectRecovery(recovery, nowIso) {
    upsertInboxItemInternal({
      itemId: RECOVERY_INBOX_ITEM, kind: 'routine-exception', priority: 100, escalated: true,
      title: 'Restored routine work is paused',
      statusChip: recovery.phase === 'reconciled' ? 'Operator resume required' : 'Reconciliation required',
      doc: { recoveryId: recovery.recoveryId, detail: recovery.phase === 'reconciled'
        ? 'Run routines.recovery.resume to resume unattended work.'
        : 'Fence the previous Gateway and reconcile restored work against the live Hosts and forges. Use routines.recovery.status to inspect the work.' },
      nowIso,
    });
  }

  function reconcileRecovery({ recoveryId, priorGatewayFenced, hostAndForgeReconciled, settledOccurrenceIds, evidence, operator }) {
    if (priorGatewayFenced !== true || hostAndForgeReconciled !== true || typeof evidence !== 'string'
      || !evidence.trim() || evidence.length > 4000 || !Array.isArray(settledOccurrenceIds)) {
      throw makeError('invalid-input', 'Confirm prior Gateway fencing and live Host/forge reconciliation, then supply evidence and settled occurrence IDs');
    }
    return transaction(() => {
      const recovery = readRecovery(db);
      if (!recovery || recovery.recoveryId !== recoveryId) throw makeError('conflict', 'Recovery ID does not match the restored snapshot');
      if (recovery.phase === 'reconciled') return recoveryStatus();
      if (recovery.phase !== 'paused') throw makeError('conflict', 'Routine recovery is not paused');
      const unsettled = unreconciledOccurrences(db);
      const ids = new Set(settledOccurrenceIds.map(id => assertSafeId(id, 'settledOccurrenceId')));
      if (ids.size !== settledOccurrenceIds.length || ids.size !== unsettled.length || unsettled.some(occ => !ids.has(occ.occurrenceId))) {
        throw makeError('conflict', 'Settle every occurrence listed in the current recovery status before resuming');
      }
      const now = currentIso();
      for (const occ of unsettled) {
        db.prepare('DELETE FROM routine_remediation WHERE occurrence_id = ? AND dispatched = 0').run(occ.occurrenceId);
        if (occ.state !== 'completed') occ.state = 'recovery-skipped';
        else occ.sessionRetiredAt ??= now;
        Object.assign(occ, { updatedAt: now, recoveryId, startRetryAt: null, startUnconfirmed: false,
          retireRetryAt: null, retireError: null, retireErrorDetail: null, custodyIssue: null, escalatedToInbox: false });
        const routine = getRoutine(occ.routineId);
        updateOccurrence(occ);
        updateRoutineState(routine, now);
        projectOccurrence(occ, routine);
      }
      Object.assign(recovery, { phase: 'reconciled', reconciledAt: now, reconciledBy: operator, evidence: evidence.trim() });
      db.prepare('UPDATE routines_meta SET value = ? WHERE key = ?').run(JSON.stringify(recovery), RECOVERY_META_KEY);
      projectRecovery(recovery, now);
      return recoveryStatus();
    });
  }

  function resumeRecovery({ recoveryId, operator }) {
    return transaction(() => {
      const recovery = readRecovery(db);
      if (!recovery || recovery.recoveryId !== recoveryId || !['reconciled', 'resumed'].includes(recovery.phase)) {
        throw makeError('conflict', 'Reconcile this restored snapshot before resuming routine work');
      }
      if (recovery.phase !== 'resumed') {
        Object.assign(recovery, { phase: 'resumed', resumedAt: currentIso(), resumedBy: operator });
        db.prepare('UPDATE routines_meta SET value = ? WHERE key = ?').run(JSON.stringify(recovery), RECOVERY_META_KEY);
        if (db.prepare('DELETE FROM inbox_items WHERE item_id = ?').run(RECOVERY_INBOX_ITEM).changes) bumpInboxSnapshotRev();
      }
      return recoveryStatus();
    });
  }

  // --- Automated Routines & Graduation ---

  function writeRoutine({
    routineId, title, sourceThreadId, triggerKind, scheduleCron, exitCriteria, instructions, maxConcurrentOccurrences,
    maxRemediationAttempts, remediationBackoffMs, cannotVerifyBackoffMs, owner, metadata, machineScope,
  }) {
    const id = routineId ? assertSafeId(routineId, 'routineId') : `rtn-${randomUUID().slice(0, 12)}`;
    const existing = getRoutine(id);
    const capacity = maxConcurrentOccurrences ?? existing?.maxConcurrentOccurrences ?? 1;
    if (!Number.isInteger(capacity) || capacity < 1 || capacity > 20) {
      throw makeError('invalid-input', 'maxConcurrentOccurrences must be an integer from 1 to 20');
    }
    title ??= existing?.title;
    if (typeof title !== 'string' || !title.trim()) throw makeError('invalid-input', 'Routine title must be non-empty');
    const nowIso = currentIso();
    const policy = existing?.remediationPolicy ?? {};
    const integer = (value, fallback, min, max = Number.MAX_SAFE_INTEGER) => {
      const number = Number(value ?? fallback);
      if (!Number.isSafeInteger(number)) throw makeError('invalid-input', 'Remediation policy values must be integers');
      return Math.max(min, Math.min(max, number));
    };
    const doc = {
      ...existing,
      schemaVersion: ROUTINES_SCHEMA_VERSION,
      routineId: id,
      title: title.trim().slice(0, 256),
      sourceThreadId: sourceThreadId === undefined ? existing?.sourceThreadId ?? null
        : sourceThreadId ? assertSafeId(sourceThreadId, 'sourceThreadId') : null,
      triggerKind: String(triggerKind ?? existing?.triggerKind ?? 'schedule'),
      scheduleCron: scheduleCron === undefined ? existing?.scheduleCron ?? null : typeof scheduleCron === 'string' ? scheduleCron.trim() || null : null,
      exitCriteria: exitCriteria ?? existing?.exitCriteria ?? [],
      instructions: typeof instructions === 'string' ? instructions.trim().slice(0, 32_000) : existing?.instructions ?? '',
      maxConcurrentOccurrences: capacity,
      remediationPolicy: {
        ...policy,
        maxAttempts: integer(maxRemediationAttempts, policy.maxAttempts ?? 2, 0, 20),
        backoffMs: integer(remediationBackoffMs, policy.backoffMs ?? 60_000, 1000, 86_400_000),
        cannotVerifyBackoffMs: integer(cannotVerifyBackoffMs, policy.cannotVerifyBackoffMs ?? 300_000, 1000, 86_400_000),
      },
      state: existing?.state ?? 'idle',
      owner: existing?.owner ?? String(owner || 'operator'),
      machineScope: existing ? existing.machineScope ?? null : machineScope ?? null,
      metadata: mergeFields(existing?.metadata ?? {}, isPlainObject(metadata) ? metadata : {}),
      createdAt: existing?.createdAt ?? nowIso,
      updatedAt: nowIso,
    };
    if (doc.triggerKind === 'schedule' && doc.scheduleCron) parseSchedule(doc.scheduleCron);
    db.prepare(`
      INSERT INTO routines (routine_id, title, source_thread_id, state, doc_json, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(routine_id) DO UPDATE SET
        title = excluded.title,
        source_thread_id = excluded.source_thread_id,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(id, doc.title, doc.sourceThreadId, doc.state, JSON.stringify(doc), doc.createdAt, nowIso);
    return doc;
  }

  function registerRoutine(params = {}) {
    const { routineId, idempotencyKey, title, sourceThreadId, triggerKind, scheduleCron, exitCriteria, instructions,
      maxConcurrentOccurrences, maxRemediationAttempts, remediationBackoffMs, cannotVerifyBackoffMs, owner, metadata, machineScope } = params;
    validateExitCriteria(exitCriteria);
    const id = routineId == null ? null : assertSafeId(routineId, 'routineId');
    const key = idempotencyKey == null ? null : assertSafeId(idempotencyKey, 'idempotencyKey');
    if (!id && !key) throw makeError('invalid-input', 'routines.register requires routineId or idempotencyKey');
    const registration = {
      routineId: id, title, sourceThreadId, triggerKind, scheduleCron, exitCriteria, instructions,
      maxConcurrentOccurrences, maxRemediationAttempts, remediationBackoffMs, cannotVerifyBackoffMs, owner, metadata, machineScope,
    };
    const requestDigest = key ? digest(registration) : null;
    const { doc, replay } = transaction(() => {
      if (key) {
        const prior = db.prepare('SELECT routine_id, request_digest FROM routine_registrations WHERE idempotency_key = ?').get(key);
        if (prior) {
          const routine = getRoutine(prior.routine_id);
          const storedScope = routine?.machineScope;
          const sameLegacyScope = Array.isArray(storedScope) && Array.isArray(machineScope)
            && canonicalJson([...new Set(storedScope)].sort()) === canonicalJson([...new Set(machineScope)].sort());
          const legacyMatch = sameLegacyScope && prior.request_digest === digest({ ...registration, machineScope: storedScope });
          if (prior.request_digest !== requestDigest && !legacyMatch) {
            throw makeError('conflict', 'Routine registration idempotency key was already used with different inputs');
          }
          return { doc: routine, replay: true };
        }
      }
      const doc = writeRoutine(registration);
      if (key) db.prepare('INSERT INTO routine_registrations VALUES (?, ?, ?)').run(key, doc.routineId, requestDigest);
      return { doc, replay: false };
    });
    if (!replay) emit('routine.registered', { routineId: doc.routineId, sourceThreadId: doc.sourceThreadId });
    return doc;
  }

  function graduateThreadToRoutine({ threadId, title, idempotencyKey, scheduleCron, exitCriteria, instructions, approvedBy = 'operator', maxRemediationAttempts, maxConcurrentOccurrences, machineScope }) {
    validateExitCriteria(exitCriteria);
    const safeThread = assertSafeId(threadId, 'threadId');
    if (typeof title !== 'string' || !title.trim()) throw makeError('invalid-input', 'Routine title must be non-empty');
    const key = idempotencyKey == null ? `title:${title.trim()}` : `key:${assertSafeId(idempotencyKey, 'idempotencyKey')}`;
    const { routine, created } = transaction(() => {
      const prior = db.prepare('SELECT routine_id FROM routine_graduations WHERE source_thread_id = ? AND proposal_key = ?').get(safeThread, key);
      if (prior) return { routine: getRoutine(prior.routine_id), created: false };
      const routine = writeRoutine({
        title, sourceThreadId: safeThread, triggerKind: 'schedule', scheduleCron, exitCriteria, instructions, maxRemediationAttempts, maxConcurrentOccurrences,
        owner: approvedBy, machineScope, metadata: { graduatedFromThreadId: safeThread, graduatedAt: currentIso() },
      });
      db.prepare('INSERT INTO routine_graduations VALUES (?, ?, ?)').run(safeThread, key, routine.routineId);
      return { routine, created: true };
    });
    if (created) emit('routine.registered', { routineId: routine.routineId, sourceThreadId: safeThread });
    return routine;
  }

  function routineDocument(row) {
    return { ...JSON.parse(row.doc_json), state: row.state, createdAt: row.created_at, updatedAt: row.updated_at };
  }

  function getRoutine(routineId) {
    const row = db.prepare('SELECT * FROM routines WHERE routine_id = ?').get(assertSafeId(routineId, 'routineId'));
    return row ? routineDocument(row) : null;
  }

  function updateRoutineState(routine, updatedAt, fallback = 'idle') {
    if (routine.state === 'paused') return;
    const active = db.prepare(`SELECT state FROM routine_occurrences WHERE routine_id = ?
      AND (${ACTIVE_OCCURRENCE}) AND state <> 'completed'
      ORDER BY CASE state WHEN 'escalated' THEN 1 WHEN 'running' THEN 2 WHEN 'starting' THEN 3
        WHEN 'awaiting-eval' THEN 4 ELSE 5 END
      LIMIT 1`).get(routine.routineId);
    const state = active?.state ?? fallback;
    if (routine.state === state && routine.updatedAt === updatedAt) return;
    const doc = { ...routine, state, updatedAt };
    db.prepare('UPDATE routines SET state = ?, doc_json = ?, updated_at = ? WHERE routine_id = ?')
      .run(state, JSON.stringify(doc), updatedAt, routine.routineId);
  }

  function getOccurrence(occurrenceId) {
    const row = db.prepare('SELECT * FROM routine_occurrences WHERE occurrence_id = ?').get(assertSafeId(occurrenceId, 'occurrenceId'));
    return row ? {
      ...JSON.parse(row.doc_json), state: row.state, executionRevision: row.execution_revision,
      artifactRevision: row.artifact_revision, remediationAttempts: row.remediation_attempts,
      lastEvidenceDigest: row.last_evidence_digest,
    } : null;
  }

  function updateOccurrence(occ) {
    db.prepare(`UPDATE routine_occurrences SET session_id = ?, state = ?, remediation_attempts = ?,
      last_evidence_digest = ?, doc_json = ?, updated_at = ? WHERE occurrence_id = ?`)
      .run(occ.sessionId ?? '', occ.state, occ.remediationAttempts, occ.lastEvidenceDigest,
        JSON.stringify(occ), occ.updatedAt, occ.occurrenceId);
  }

  function upsertOccurrenceProjection({ itemId, doc, ...item }) {
    const previous = db.prepare('SELECT doc_json FROM inbox_items WHERE item_id = ?').get(itemId);
    const existingDoc = previous ? JSON.parse(previous.doc_json) : {};
    upsertInboxItemInternal({ ...item, itemId, doc: { ...existingDoc, ...doc } });
  }

  function projectOccurrence(occ, routine) {
    const status = {
      starting: 'Starting', 'start-failed': 'Could not start',
      running: 'Running · fresh session', 'awaiting-eval': 'Awaiting evidence',
      completed: 'Completed', escalated: 'Escalated', 'recovery-skipped': 'Skipped after restore',
    };
    const custodyUnresolved = occ.state === 'completed' && Boolean(occ.custodyIssue);
    const deliveryFailed = occ.state === 'escalated' && Boolean(occ.remediationDeliveryError);
    const retirementFailed = occ.state === 'completed' && !occ.sessionRetiredAt && Boolean(occ.retireError);
    const retirementDetail = retirementFailed
      ? [...new Set([occ.custodyIssue, occ.retireErrorDetail || `Session closure failed (${occ.retireError}).`].filter(Boolean))].join('\n')
      : undefined;
    const retirementFields = {
      custodyIssue: custodyUnresolved ? occ.custodyIssue : undefined,
      retireError: retirementFailed ? occ.retireError : undefined,
      remediationDeliveryError: deliveryFailed ? occ.remediationDeliveryError : undefined,
    };
    upsertOccurrenceProjection({
      itemId: `occ:${occ.occurrenceId}`, lens: 'automated-routines',
      kind: 'routine-occurrence', priority: 30, title: `${routine.title} (${occ.scheduleSlotKey})`,
      statusChip: custodyUnresolved ? 'Deliverable verified · custody unresolved'
        : retirementFailed ? 'Deliverable verified · session close failed'
          : occ.startUnconfirmed ? 'Start not confirmed' : status[occ.state] ?? occ.state,
      threadId: routine.sourceThreadId, routineId: occ.routineId,
      doc: { occurrenceId: occ.occurrenceId, sessionId: occ.sessionId, state: occ.state, verdict: occ.lastVerdict,
        detail: retirementDetail ?? occ.lastVerdictDetail, ...retirementFields },
      nowIso: occ.updatedAt,
    });
    const itemId = `esc:${occ.occurrenceId}`;
    if (occ.state !== 'escalated' && !retirementFailed && !custodyUnresolved) {
      if (db.prepare('DELETE FROM inbox_items WHERE item_id = ?').run(itemId).changes) bumpInboxSnapshotRev();
      return;
    }
    upsertOccurrenceProjection({
      itemId, lens: 'operator-inbox', kind: 'routine-exception', priority: 90, escalated: true,
      title: custodyUnresolved ? `Routine custody needs settlement: ${routine.title} (${occ.scheduleSlotKey})`
        : retirementFailed ? `Routine session could not close: ${routine.title} (${occ.scheduleSlotKey})`
          : deliveryFailed ? `Routine remediation could not be delivered: ${routine.title}`
          : `Routine exception (${occ.lastVerdict}): ${routine.title}`,
      statusChip: custodyUnresolved ? 'Settle or transfer ownership claims'
        : retirementFailed ? 'Session closure will retry' : deliveryFailed ? 'Host delivery requires attention'
          : `${occ.lastVerdict} · ${occ.lastVerdictDetail || 'action required'}`.slice(0, 120),
      threadId: routine.sourceThreadId, routineId: occ.routineId,
      doc: { occurrenceId: occ.occurrenceId, sessionId: occ.sessionId, state: occ.state, verdict: occ.lastVerdict,
        detail: deliveryFailed
          ? `${occ.remediationDeliveryError}\nRestore Host connectivity, then use routines.retryRemediationDelivery for this occurrence.`
          : retirementDetail ?? occ.custodyIssue ?? occ.lastVerdictDetail, nextBackoffAt: occ.nextBackoffAt, ...retirementFields },
      nowIso: occ.updatedAt,
    });
  }

  function claimStart({
    routineId,
    scheduleSlotKey,
    idempotencyKey = null,
    spawnFreshSessionFn = null,
    selectHost = null,
    authorizeStart = null,
    recoverStart = false,
  }, queueOnly = false) {
    const occurrenceId = deriveLogicalOccurrenceId(routineId, scheduleSlotKey);
    const idemKey = idempotencyKey == null ? occurrenceId : assertSafeId(idempotencyKey, 'idempotencyKey');
    return transaction(() => {
      if (recoveryPaused()) throw makeError('recovery-paused', 'Reconcile and resume restored routine work before starting occurrences');
      const routine = getRoutine(routineId);
      if (!routine) throw makeError('not-found', `Routine not found: ${routineId}`);
      const existing = getOccurrence(occurrenceId);
      if (idempotencyKey != null || !existing) {
        const bound = db.prepare('SELECT occurrence_id FROM routine_occurrences WHERE idempotency_key = ?').get(idemKey);
        if (bound && bound.occurrence_id !== occurrenceId) {
          throw makeError('conflict', 'Occurrence idempotency key already belongs to a different occurrence');
        }
      }
      const now = nowMs();
      if (existing) {
        authorizeStart?.(existing, routine);
        if (idempotencyKey != null && existing.idempotencyKey !== idemKey) {
          throw makeError('conflict', 'Occurrence already has a different idempotency key');
        }
        const retryable = existing.state === 'start-failed' || (recoverStart && existing.state === 'starting');
        if (queueOnly || !retryable || (existing.startRetryAt ?? 0) > now) return { existing };
      }
      if (routine.state === 'paused') throw makeError('conflict', `Routine "${routine.routineId}" is paused`);
      if (existing?.state !== 'starting') {
        const capacity = routine.maxConcurrentOccurrences ?? 1;
        const active = db.prepare(`SELECT 1 FROM routine_occurrences WHERE routine_id = ? AND (${ACTIVE_OCCURRENCE})
          LIMIT 1 OFFSET ?`).get(routine.routineId, capacity - 1);
        if (active) throw makeError('routine-capacity', 'Routine has reached its concurrent occurrence limit', { maxConcurrentOccurrences: capacity });
      }
      if (typeof spawnFreshSessionFn !== 'function') throw makeError('host-unreachable', 'No AHP session creation callback is configured');
      const nowIso = currentIso();
      const occ = existing ?? {
        schemaVersion: ROUTINES_SCHEMA_VERSION, occurrenceId, routineId: routine.routineId,
        scheduleSlotKey: String(scheduleSlotKey).trim(), idempotencyKey: idemKey, sessionId: null, freshSession: false,
        executionRevision: 1, artifactRevision: 1, remediationAttempts: 0, lastEvidenceDigest: null,
        lastVerdict: null, escalatedToInbox: false, createdAt: nowIso,
        exitCriteria: routine.exitCriteria, instructions: routine.instructions, assignmentTitle: routine.title,
      };
      occ.hostId = existing?.hostId ?? selectHost?.(routine) ?? null;
      occ.startUnconfirmed = existing?.state === 'starting' && !existing.startQueued;
      occ.state = 'starting';
      occ.startQueued = queueOnly;
      occ.startToken = queueOnly ? null : randomUUID();
      occ.startRetryAt = queueOnly ? now : now + 30_000;
      occ.updatedAt = nowIso;
      if (existing) updateOccurrence(occ);
      else db.prepare(`INSERT INTO routine_occurrences
        (occurrence_id, routine_id, idempotency_key, session_id, state, doc_json, created_at, updated_at)
        VALUES (?, ?, ?, '', 'starting', ?, ?, ?)`)
        .run(occurrenceId, routine.routineId, idemKey, JSON.stringify(occ), nowIso, nowIso);
      updateRoutineState(routine, nowIso);
      projectOccurrence(occ, routine);
      return { occ, routine };
    });
  }

  async function startOccurrence(options = {}) {
    const { spawnFreshSessionFn, dispatchAssignmentFn } = options;
    const claim = claimStart(options);
    if (claim.existing) return { occurrence: claim.existing, deduplicated: true, freshSessionSpawned: false };
    const { occ, routine } = claim;
    let spawned = null;
    try {
      if (!occ.sessionId) {
        spawned = await spawnFreshSessionFn({ ...occ, routine, idempotencyKey: occ.occurrenceId });
        const sessionId = assertSafeId(spawned?.sessionId, 'acknowledged sessionId');
        if (!updateStart(occ, { sessionId, freshSession: true })) return deduplicatedStart(occ.occurrenceId);
      }
      if (dispatchAssignmentFn) {
        const ack = await dispatchAssignmentFn({ ...occ, routine, idempotencyKey: `${occ.occurrenceId}:assignment` });
        if (ack === false || ack?.ok === false) throw makeError('dispatch-rejected', 'The initial assignment was not acknowledged');
      }
    } catch (err) {
      const uncertain = Boolean(occ.sessionId) || occ.startUnconfirmed || err?.beforeSessionCreate !== true;
      updateStart(occ, { state: uncertain ? 'starting' : 'start-failed', startUnconfirmed: uncertain,
        startRetryAt: nowMs() + 5_000, startToken: null });
      throw err;
    }
    if (!updateStart(occ, { state: 'running', startUnconfirmed: false, startToken: null, startRetryAt: null })) {
      return deduplicatedStart(occ.occurrenceId);
    }
    emit('routine.occurrence.started', { routineId: occ.routineId, occurrenceId: occ.occurrenceId, sessionId: occ.sessionId });
    return { occurrence: occ, deduplicated: !spawned || Boolean(spawned.deduplicated), freshSessionSpawned: Boolean(spawned && !spawned.deduplicated) };
  }

  function deduplicatedStart(occurrenceId) {
    return { occurrence: getOccurrence(occurrenceId), deduplicated: true, freshSessionSpawned: false };
  }

  function updateStart(attempt, patch) {
    return transaction(() => {
      const occ = getOccurrence(attempt.occurrenceId);
      if (occ?.state !== 'starting' || occ.startToken !== attempt.startToken) return false;
      const routine = getRoutine(occ.routineId);
      Object.assign(occ, patch, { updatedAt: currentIso() });
      updateOccurrence(occ);
      updateRoutineState(routine, occ.updatedAt, occ.state === 'start-failed' ? 'start-failed' : 'idle');
      projectOccurrence(occ, routine);
      Object.assign(attempt, occ);
      return true;
    });
  }

  async function evaluateOccurrence({
    occurrenceId,
    executionRevision,
    artifactRevision,
    evidence,
    authorizeOccurrence = null,
    evaluateFn,
    dispatchRemediationFn = null,
    retireSessionFn = null,
  } = {}) {
    if (typeof evaluateFn !== 'function') {
      throw makeError('invalid-input', 'evaluateOccurrence requires evaluateFn({ occurrence, evidence })');
    }
    const id = assertSafeId(occurrenceId, 'occurrenceId');
    const evidenceDigest = digest(evidence);
    const legacyDigest = createHash('sha256').update(JSON.stringify(evidence ?? null)).digest('hex');
    const evidenceKey = [id, Number(executionRevision), Number(artifactRevision), evidenceDigest];
    const seenEvidence = db.prepare(`SELECT 1 FROM occurrence_evidence WHERE occurrence_id = ?
      AND execution_revision = ? AND artifact_revision = ? AND digest IN (?, ?)`);
    const hasPendingRemediation = db.prepare('SELECT 1 FROM routine_remediation WHERE occurrence_id = ? AND dispatched = 0');
    const noChange = (reason, occurrence) => ({ evaluated: false, reason, occurrence, remediationDispatched: false });
    function check(occ) {
      if (!occ) throw makeError('not-found', `Routine occurrence not found: ${id}`);
      authorizeOccurrence?.(occ);
      if (evidenceKey[1] !== occ.executionRevision || evidenceKey[2] !== occ.artifactRevision) return 'stale-revision';
      if (occ.state === 'completed') return 'completed';
      if (!['running', 'awaiting-eval', 'escalated'].includes(occ.state)) return 'not-running';
      if (seenEvidence.get(...evidenceKey, legacyDigest)) {
        return 'no-new-evidence';
      }
      // A pending send must not prevent newer evidence from making it unnecessary.
      if (occ.nextBackoffAt && nowMs() < Date.parse(occ.nextBackoffAt) && !hasPendingRemediation.get(id)) return 'backoff';
      return null;
    }

    return serializeOccurrence(id, async () => {
      const before = getOccurrence(id);
      const reason = check(before);
      if (reason) {
        const reply = noChange(reason, before);
        if (reason === 'no-new-evidence') {
          Object.assign(reply, await dispatchPending(id, dispatchRemediationFn));
        }
        if (reason === 'completed') {
          await retireCompletedSession(id, retireSessionFn);
          reply.occurrence = getOccurrence(id);
        }
        return reply;
      }
      const beforeSnapshot = JSON.stringify(before);
      const rawVerdict = await evaluateFn({ occurrence: before, evidence });
      const verdict = typeof rawVerdict === 'string' ? rawVerdict : rawVerdict?.verdict;
      const detail = typeof rawVerdict?.detail === 'string' ? rawVerdict.detail.slice(0, 1000) : '';
      if (!EVALUATOR_VERDICTS.has(verdict)) throw makeError('invalid-verdict', 'Evaluator must return pass, fail, not-yet, or cannot-verify');

      const result = transaction(() => {
        const occ = getOccurrence(id);
        const reason = check(occ);
        if (reason) return noChange(reason, occ);
        if (beforeSnapshot !== JSON.stringify(occ)) return noChange('superseded', occ);
        const routine = getRoutine(occ.routineId);
        const { maxAttempts, backoffMs, cannotVerifyBackoffMs } = routine.remediationPolicy;
        const now = nowMs();
        const pending = Boolean(hasPendingRemediation.get(id));
        const enqueue = verdict === 'fail' && !pending && occ.remediationAttempts < maxAttempts;
        const deliveryError = verdict === 'fail' && pending ? occ.remediationDeliveryError : null;
        const state = verdict === 'pass' ? 'completed' : verdict === 'not-yet' ? 'awaiting-eval'
          : verdict === 'fail' && (enqueue || pending) && !deliveryError ? 'running' : 'escalated';
        const attempt = occ.remediationAttempts + (enqueue ? 1 : 0);
        const delay = enqueue ? backoffMs * attempt : verdict === 'cannot-verify' ? cannotVerifyBackoffMs : 0;
        const nextBackoffAt = delay ? new Date(now + delay).toISOString()
          : pending && verdict === 'fail' ? occ.nextBackoffAt : null;
        const escalatedToInbox = state === 'escalated' && !occ.escalatedToInbox;
        const updated = {
          ...occ, state, remediationAttempts: attempt, lastEvidenceDigest: evidenceDigest,
          lastVerdict: verdict, lastVerdictDetail: detail, nextBackoffAt,
          remediationDeliveryError: deliveryError,
          escalatedToInbox: state === 'escalated', updatedAt: new Date(now).toISOString(),
        };
        db.prepare('INSERT INTO occurrence_evidence VALUES (?, ?, ?, ?)').run(...evidenceKey);
        if (verdict !== 'fail') {
          db.prepare('DELETE FROM routine_remediation WHERE occurrence_id = ? AND dispatched = 0').run(id);
        } else if (enqueue) {
          const dispatch = {
            routineId: occ.routineId, occurrenceId: id, hostId: occ.hostId,
            executionRevision: occ.executionRevision, artifactRevision: occ.artifactRevision,
            attempt, idempotencyKey: `${id}:remediation:${attempt}`, detail, backoffMs: delay, backoffUntil: nextBackoffAt,
          };
          db.prepare('INSERT INTO routine_remediation (occurrence_id, attempt, due_at, doc_json) VALUES (?, ?, ?, ?)')
            .run(id, attempt, now, JSON.stringify(dispatch));
        }
        updateOccurrence(updated);
        updateRoutineState(routine, updated.updatedAt);
        projectOccurrence(updated, routine);
        return { evaluated: true, verdict, occurrence: updated, remediationDispatched: false,
          remediationPending: verdict === 'fail' && (pending || enqueue), escalatedToInbox, nextBackoffAt };
      });
      if (result.evaluated) {
        if (result.verdict === 'fail') Object.assign(result, await dispatchPending(id, dispatchRemediationFn));
        if (result.verdict === 'pass') await retireCompletedSession(id, retireSessionFn);
        result.occurrence = getOccurrence(id);
        if (result.remediationDeliveryExhausted) result.escalatedToInbox = true;
        result.nextBackoffAt = result.occurrence.nextBackoffAt;
        emit('routine.occurrence.evaluated', { occurrenceId: id, verdict, nextState: result.occurrence.state,
          remediationDispatched: result.remediationDispatched, escalated: result.escalatedToInbox });
      }
      return result;
    });
  }

  async function dispatchPending(id, dispatch) {
    const row = transaction(() => {
      if (recoveryPaused()) return null;
      const pending = db.prepare('SELECT * FROM routine_remediation WHERE occurrence_id = ? AND dispatched = 0 ORDER BY attempt LIMIT 1').get(id);
      if (!pending) return null;
      const occ = getOccurrence(id);
      const job = JSON.parse(pending.doc_json);
      if (!occ || !['running', 'escalated'].includes(occ.state) || occ.lastVerdict !== 'fail'
        || occ.executionRevision !== job.executionRevision || occ.artifactRevision !== job.artifactRevision) {
        db.prepare('DELETE FROM routine_remediation WHERE occurrence_id = ? AND attempt = ? AND dispatched = 0').run(id, pending.attempt);
        return null;
      }
      if (job.deliveryExhausted) return { ...pending, deliveryExhausted: true };
      if (pending.due_at > nowMs() || typeof dispatch !== 'function') return pending;
      // A lost process leaves an expiring claim, not an acknowledged dispatch.
      const lease = nowMs() + 30_000;
      db.prepare('UPDATE routine_remediation SET due_at = ? WHERE occurrence_id = ? AND attempt = ?').run(lease, id, pending.attempt);
      return { ...pending, lease };
    });
    if (!row) return { remediationPending: false };
    if (row.deliveryExhausted) return { remediationPending: true, remediationDeliveryExhausted: true };
    if (!row.lease) return { remediationPending: true };
    const job = JSON.parse(row.doc_json);
    try {
      const ack = await dispatch(job);
      if (ack === false || ack?.ok === false) throw makeError('dispatch-rejected', 'Remediation was not acknowledged');
    } catch (err) {
      const deliveryFailures = (job.deliveryFailures ?? 0) + 1;
      const exhausted = deliveryFailures >= MAX_REMEDIATION_DELIVERY_FAILURES;
      const retry = transaction(() => {
        const changed = db.prepare(`UPDATE routine_remediation SET due_at = ?, doc_json = ?
          WHERE occurrence_id = ? AND attempt = ? AND dispatched = 0 AND due_at = ?`)
          .run(nowMs() + job.backoffMs, JSON.stringify({ ...job, deliveryFailures, deliveryExhausted: exhausted }), id, row.attempt, row.lease).changes;
        if (changed && exhausted) {
          const occ = getOccurrence(id);
          const routine = getRoutine(occ.routineId);
          Object.assign(occ, { state: 'escalated', escalatedToInbox: true, updatedAt: currentIso(),
            remediationDeliveryError: `Host did not acknowledge remediation after ${deliveryFailures} deliveries: ${String(err?.message || err).slice(0, 1500)}` });
          updateOccurrence(occ);
          updateRoutineState(routine, occ.updatedAt);
          projectOccurrence(occ, routine);
        }
        return changed;
      });
      if (retry) emit(exhausted ? 'routine.remediation.exhausted' : 'routine.remediation.pending',
        { occurrenceId: id, attempt: row.attempt, code: err?.code || 'dispatch-failed' });
      return { remediationPending: Boolean(retry || pendingRemediation(id)), remediationDispatched: false,
        remediationDeliveryExhausted: Boolean(retry && exhausted) };
    }
    const acknowledged = transaction(() => {
      if (!db.prepare('UPDATE routine_remediation SET dispatched = 1 WHERE occurrence_id = ? AND attempt = ? AND dispatched = 0')
        .run(id, row.attempt).changes) return false;
      const occ = getOccurrence(id);
      occ.nextBackoffAt = new Date(nowMs() + job.backoffMs).toISOString();
      updateOccurrence(occ);
      return true;
    });
    return { remediationPending: !acknowledged && pendingRemediation(id), remediationDispatched: acknowledged };
  }

  function pendingRemediation(id) {
    return Boolean(db.prepare('SELECT 1 FROM routine_remediation WHERE occurrence_id = ? AND dispatched = 0').get(id));
  }

  function retryRemediationDelivery(occurrenceId, authorizeOccurrence) {
    const id = assertSafeId(occurrenceId, 'occurrenceId');
    return serializeOccurrence(id, () => transaction(() => {
      if (recoveryPaused()) throw makeError('recovery-paused', 'Resume restored routines before retrying remediation');
      const occ = getOccurrence(id);
      if (!occ) throw makeError('not-found', 'Routine occurrence not found');
      authorizeOccurrence?.(occ);
      const row = db.prepare('SELECT attempt, doc_json FROM routine_remediation WHERE occurrence_id = ? AND dispatched = 0 ORDER BY attempt LIMIT 1').get(id);
      if (!row || occ.lastVerdict !== 'fail') throw makeError('conflict', 'No exhausted remediation is available for retry');
      const job = JSON.parse(row.doc_json);
      if (job.executionRevision !== occ.executionRevision || job.artifactRevision !== occ.artifactRevision) {
        throw makeError('stale-revision', 'The remediation no longer matches this occurrence');
      }
      if (!job.deliveryExhausted) {
        if (job.deliveryRearmed || (job.deliveryExhausted === false && job.deliveryFailures === 0)) {
          return { occurrence: occ, idempotencyKey: job.idempotencyKey };
        }
        throw makeError('conflict', 'No exhausted remediation is available for retry');
      }
      db.prepare('UPDATE routine_remediation SET due_at = ?, doc_json = ? WHERE occurrence_id = ? AND attempt = ?')
        .run(nowMs(), JSON.stringify({ ...job, deliveryExhausted: false, deliveryFailures: 0, deliveryRearmed: true }), id, row.attempt);
      const routine = getRoutine(occ.routineId);
      Object.assign(occ, { state: 'running', escalatedToInbox: false, remediationDeliveryError: null, updatedAt: currentIso() });
      updateOccurrence(occ);
      updateRoutineState(routine, occ.updatedAt);
      projectOccurrence(occ, routine);
      return { occurrence: occ, idempotencyKey: job.idempotencyKey };
    }));
  }

  async function retireCompletedSession(id, retire) {
    if (!retire) return;
    const claim = transaction(() => {
      if (recoveryPaused()) return null;
      const occ = getOccurrence(id);
      if (occ?.state !== 'completed' || !occ.sessionId || occ.sessionRetiredAt || (occ.retireRetryAt ?? 0) > nowMs()) return null;
      occ.retireRetryAt = nowMs() + 30_000;
      updateOccurrence(occ);
      return occ;
    });
    if (!claim) return;
    let failure = null;
    let failureDetail = null;
    let custodyIssue;
    try {
      const ack = await retire(claim);
      if (ack === false || ack?.ok === false) {
        throw makeError(ack?.code || 'host-close-unconfirmed', ack?.message || 'Closure was not acknowledged');
      }
    } catch (err) {
      failure = err?.code || 'session-close-failed';
      failureDetail = String(err?.message || err || 'Closure failed').slice(0, 2000);
      if (failure === 'requires-settlement') custodyIssue = failureDetail;
    }
    transaction(() => {
      const occ = getOccurrence(id);
      if (occ.retireRetryAt !== claim.retireRetryAt) return;
      occ.retireRetryAt = failure ? nowMs() + 30_000 : null;
      occ.retireError = failure;
      occ.retireErrorDetail = failureDetail;
      occ.custodyIssue = failure ? custodyIssue ?? occ.custodyIssue ?? null : null;
      if (!failure) occ.sessionRetiredAt = currentIso();
      occ.updatedAt = currentIso();
      updateOccurrence(occ);
      projectOccurrence(occ, getRoutine(occ.routineId));
    });
  }

  function admitScheduledOccurrences(options = {}) {
    const slot = new Date(Math.floor(nowMs() / 60_000) * 60_000);
    const scheduleSlotKey = slot.toISOString();
    const errors = [];
    const skipped = [];
    const recovery = readRecovery(db);
    if (recovery && recovery.phase !== 'resumed') return { errors, skipped, paused: true };
    if (recovery && slot.getTime() < Date.parse(recovery.resumedAt)) return { errors, skipped };
    for (const row of db.prepare("SELECT * FROM routines WHERE state <> 'paused'").all()) {
      const routine = routineDocument(row);
      try {
        if (routine.triggerKind !== 'schedule' || !routine.scheduleCron || !matchesSchedule(routine.scheduleCron, slot)) continue;
        claimStart({ ...options, routineId: routine.routineId, scheduleSlotKey }, true);
      } catch (err) {
        if (err.code === 'routine-capacity') skipped.push({ routineId: routine.routineId, scheduleSlotKey, reason: err.code });
        else errors.push({ routineId: routine.routineId, scheduleSlotKey, code: err.code || 'start-failed', message: err.message });
      }
    }
    return { errors, skipped };
  }

  async function runPendingStarts(options, queued) {
    const started = [];
    const errors = [];
    const skipped = [];
    if (!options.spawnFreshSessionFn || recoveryPaused()) return { started, errors, skipped };
    const rows = db.prepare(`SELECT o.doc_json FROM routine_occurrences o JOIN routines r USING (routine_id)
      WHERE o.state IN ('starting', 'start-failed') AND r.state <> 'paused'
        AND coalesce(json_extract(o.doc_json, '$.startQueued'), 0) = ?
        AND coalesce(json_extract(o.doc_json, '$.startRetryAt'), 0) <= ?
        AND (o.state = 'starting' OR (
          SELECT count(*) FROM routine_occurrences AS active
          WHERE active.routine_id = o.routine_id AND (${ACTIVE_OCCURRENCE})
        ) < coalesce(json_extract(r.doc_json, '$.maxConcurrentOccurrences'), 1))
      ORDER BY coalesce(json_extract(o.doc_json, '$.startRetryAt'), 0), o.created_at LIMIT ?`)
      .all(Number(queued), nowMs(), ROUTINE_WORK_BATCH);
    await finishJobs(rows.map(async row => {
      const { routineId, scheduleSlotKey, idempotencyKey } = JSON.parse(row.doc_json);
      try {
        const result = await startOccurrence({ ...options, routineId, scheduleSlotKey, idempotencyKey, recoverStart: true });
        if (result.occurrence.state === 'running') started.push(result.occurrence.occurrenceId);
      } catch (err) {
        if (err.code === 'routine-capacity') skipped.push({ routineId, scheduleSlotKey, reason: err.code });
        else errors.push({ routineId, scheduleSlotKey, code: err.code || 'start-failed', message: err.message });
      }
    }));
    return { started, errors, skipped };
  }

  async function retryPendingWork(options = {}) {
    if (recoveryPaused()) return { started: [], errors: [], skipped: [], remediationsDispatched: 0, paused: true };
    const { dispatchRemediationFn, retireSessionFn } = options;
    const due = dispatchRemediationFn ? db.prepare(`SELECT occurrence_id FROM routine_remediation
      WHERE dispatched = 0 AND due_at <= ? AND coalesce(json_extract(doc_json, '$.deliveryExhausted'), 0) = 0
      ORDER BY due_at LIMIT ?`).all(nowMs(), ROUTINE_WORK_BATCH) : [];
    const completed = retireSessionFn ? db.prepare(`SELECT occurrence_id FROM routine_occurrences WHERE state = 'completed'
      AND json_extract(doc_json, '$.sessionRetiredAt') IS NULL
      AND coalesce(json_extract(doc_json, '$.retireRetryAt'), 0) <= ?
      ORDER BY coalesce(json_extract(doc_json, '$.retireRetryAt'), 0), updated_at LIMIT ?`).all(nowMs(), ROUTINE_WORK_BATCH) : [];
    const [recovery, remediations] = await finishJobs([
      runPendingStarts(options, false),
      finishJobs(due.map(({ occurrence_id: id }) => serializeOccurrence(id, () => dispatchPending(id, dispatchRemediationFn)))),
      finishJobs(completed.map(({ occurrence_id: id }) => serializeOccurrence(id, () => retireCompletedSession(id, retireSessionFn)))),
    ]);
    return { ...recovery, remediationsDispatched: remediations.filter(result => result.remediationDispatched).length };
  }

  async function tick(options = {}) {
    const admission = admitScheduledOccurrences(options);
    if (admission.paused) return { ...admission, started: [], remediationsDispatched: 0 };
    const [fresh, retries] = await finishJobs([runPendingStarts(options, true), retryPendingWork(options)]);
    return {
      started: [...fresh.started, ...retries.started],
      errors: [...admission.errors, ...fresh.errors, ...retries.errors],
      skipped: [...admission.skipped, ...fresh.skipped, ...retries.skipped],
      remediationsDispatched: retries.remediationsDispatched,
    };
  }

  // --- Cheap Paginated Inbox Projection & Forum Lenses ---

  function upsertInboxItemInternal({
    itemId,
    lens = 'operator-inbox',
    kind = 'thread',
    priority = 50,
    escalated = false,
    title,
    statusChip = 'Open',
    threadId = null,
    routineId = null,
    cardId = null,
    doc = {},
    nowIso = currentIso(),
  }, previous) {
    if (!FORUM_LENSES.has(lens)) throw makeError('invalid-input', `Invalid Forum lens "${lens}"`);
    const safeId = assertSafeId(itemId, 'itemId');
    const content = {
      lens, kind: String(kind), priority: Number(priority), escalated: escalated ? 1 : 0,
      title: String(title || safeId).slice(0, 256), status_chip: String(statusChip || 'Open').slice(0, 160),
      thread_id: threadId || null, routine_id: routineId || null, card_id: cardId || null, doc_json: canonicalJson(doc),
    };
    if (previous === undefined) previous = db.prepare('SELECT * FROM inbox_items WHERE item_id = ?').get(safeId);
    if (content.kind === 'steering-card' && content.card_id
      && db.prepare('SELECT 1 FROM steering_responses WHERE card_id = ?').get(content.card_id)) {
      return previous ? Number(previous.seq) : null;
    }
    if (previous && Object.entries(content).every(([key, value]) => key === 'doc_json'
      ? value === canonicalJson(JSON.parse(previous.doc_json)) : value === previous[key])) return Number(previous.seq);
    const seq = nextInboxSeq();
    db.prepare(`
      INSERT INTO inbox_items (
        item_id, seq, lens, kind, priority, escalated, title, status_chip, thread_id, routine_id, card_id, doc_json, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(item_id) DO UPDATE SET
        seq = excluded.seq,
        lens = excluded.lens,
        kind = excluded.kind,
        priority = excluded.priority,
        escalated = excluded.escalated,
        title = excluded.title,
        status_chip = excluded.status_chip,
        thread_id = excluded.thread_id,
        routine_id = excluded.routine_id,
        card_id = excluded.card_id,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(safeId, seq, ...Object.values(content), nowIso);
    bumpInboxSnapshotRev();
    return seq;
  }

  function upsertInboxItem(opts = {}) {
    const itemId = assertSafeId(opts.itemId, 'itemId');
    if (opts.doc !== undefined && !isPlainObject(opts.doc)) throw makeError('invalid-input', 'Inbox doc must be an object');
    return transaction(() => {
      const previous = db.prepare('SELECT * FROM inbox_items WHERE item_id = ?').get(itemId);
      const retained = previous ? {
        lens: previous.lens, kind: previous.kind, priority: previous.priority, escalated: Boolean(previous.escalated),
        title: previous.title, statusChip: previous.status_chip,
        threadId: previous.thread_id, routineId: previous.routine_id, cardId: previous.card_id,
      } : {};
      const existingDoc = previous ? JSON.parse(previous.doc_json) : {};
      const doc = opts.doc === undefined ? existingDoc : mergeFields(existingDoc, opts.doc);
      const seq = upsertInboxItemInternal({ ...retained, ...opts, itemId, doc }, previous ?? null);
      return { itemId, seq, snapshotRev: getInboxSnapshotRev() };
    });
  }

  function reconcileForumInbox({ threads, cards }) {
    return transaction(() => {
      const live = new Set();
      for (const thread of threads) {
        const itemId = `forum-thread:${digest(thread.threadId)}`;
        live.add(itemId);
        upsertOccurrenceProjection({ itemId, kind: 'thread', lens: 'operator-inbox', threadId: thread.threadId,
          title: thread.title, priority: thread.conversationStatus === 'awaiting-operator' ? 75 : 50,
          statusChip: thread.statusChip || thread.conversationStatus, nowIso: thread.updatedAt,
          doc: { mode: thread.mode, conversationStatus: thread.conversationStatus, executionStatus: thread.executionStatus } });
      }
      for (const card of cards) {
        const itemId = `forum-card:${digest(card.cardId)}`;
        live.add(itemId);
        upsertOccurrenceProjection({ itemId, kind: 'steering-card', lens: 'operator-inbox',
          threadId: card.threadId, cardId: card.cardId, title: card.title, priority: 95, nowIso: card.updatedAt,
          statusChip: card.handoffPending ? 'Answer saved · retry application' : 'Needs answer',
          doc: { forumQuestions: card.questions, prompt: card.contextBrief, forumAnswer: card.handoffPending === true } });
      }
      let removed = false;
      for (const { item_id: id } of db.prepare(`SELECT item_id FROM inbox_items
        WHERE item_id GLOB 'forum-thread:*' OR item_id GLOB 'forum-card:*'`).all()) {
        if (!live.has(id)) removed = Boolean(db.prepare('DELETE FROM inbox_items WHERE item_id = ?').run(id).changes) || removed;
      }
      if (removed) bumpInboxSnapshotRev();
    });
  }

  function hasForumCardProjection(cardId, connection = db) {
    return Boolean(connection.prepare('SELECT 1 FROM inbox_items WHERE item_id = ?').get(`forum-card:${digest(assertSafeId(cardId, 'cardId'))}`));
  }

  /**
   * Cheap keyset-paginated Inbox query by Forum Lens:
   * - Zero runtime dependency on Grafana/telemetry!
   * - Detects cursor gaps / snapshot drift (`cursor` encodes `{ snapshotRev, priority, seq }`)
   *   and returns `{ reloadRequired: true, snapshotRev, items: [] }` so clients reload a consistent
   *   snapshot rather than duplicating or skipping Inbox items!
   */
  function queryInbox(opts) {
    return transaction(() => readInbox(opts), 'DEFERRED');
  }

  function readInbox({
    lens = 'operator-inbox',
    limit = 25,
    cursor = null,
    onlySteeringCards = false,
  } = {}, connection = db) {
    if (!FORUM_LENSES.has(lens)) throw makeError('invalid-input', `Invalid Forum lens "${lens}"`);
    const safeLim = Math.max(1, Math.min(200, Number(limit || 25)));
    const currentSnapshotRev = getInboxSnapshotRev(connection);

    let afterPriority = null;
    let afterSeq = null;
    if (cursor) {
      let parsed;
      try {
        parsed = JSON.parse(Buffer.from(String(cursor), 'base64url').toString('utf8'));
      } catch {
        return { lens, snapshotRev: currentSnapshotRev, reloadRequired: true, reason: 'invalid-cursor', items: [], nextCursor: null };
      }
      // Consistent snapshot reload on cursor gap / snapshot revision drift!
      if (!parsed || parsed.lens !== lens || parsed.onlySteeringCards !== Boolean(onlySteeringCards)
        || Number(parsed.snapshotRev) !== currentSnapshotRev || !Number.isFinite(Number(parsed.priority)) || !Number.isInteger(Number(parsed.seq))) {
        return {
          lens,
          snapshotRev: currentSnapshotRev,
          reloadRequired: true,
          reason: 'snapshot-drift-cursor-gap',
          items: [],
          nextCursor: null,
        };
      }
      afterPriority = Number(parsed.priority);
      afterSeq = Number(parsed.seq);
    }

    const clauses = ['lens = ?'];
    const params = [lens];
    if (onlySteeringCards) {
      clauses.push("kind = 'steering-card'");
    }
    if (afterPriority !== null && afterSeq !== null) {
      clauses.push('(priority < ? OR (priority = ? AND seq < ?))');
      params.push(afterPriority, afterPriority, afterSeq);
    }

    const hasResponses = connection.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'steering_responses'").get();
    const answeredExpr = hasResponses
      ? "kind = 'steering-card' AND EXISTS (SELECT 1 FROM steering_responses AS s WHERE s.card_id = inbox_items.card_id)"
      : '0';
    const rows = connection.prepare(`
      SELECT *, (${answeredExpr}) AS steering_answered FROM inbox_items
      WHERE ${clauses.join(' AND ')}
      ORDER BY priority DESC, seq DESC
      LIMIT ?
    `).all(...params, safeLim + 1);

    const hasMore = rows.length > safeLim;
    const pageRows = hasMore ? rows.slice(0, safeLim) : rows;
    const items = pageRows.map(r => ({
      itemId: r.item_id,
      seq: Number(r.seq),
      lens: r.lens,
      kind: r.kind,
      priority: Number(r.priority),
      escalated: Boolean(r.escalated),
      title: r.title,
      statusChip: r.status_chip,
      threadId: r.thread_id,
      routineId: r.routine_id,
      cardId: r.card_id,
      ...(r.kind === 'steering-card' ? { answered: Boolean(r.steering_answered) } : {}),
      doc: JSON.parse(String(r.doc_json)),
      updatedAt: r.updated_at,
    }));

    const last = items[items.length - 1];
    const nextCursor = hasMore && last
      ? Buffer.from(JSON.stringify({
        lens, onlySteeringCards: Boolean(onlySteeringCards), snapshotRev: currentSnapshotRev, priority: last.priority, seq: last.seq,
      }), 'utf8').toString('base64url')
      : null;

    return {
      lens,
      snapshotRev: currentSnapshotRev,
      reloadRequired: false,
      items,
      nextCursor,
    };
  }

  function answerSteeringCard({ cardId, actionId, text, answeredBy = 'operator' } = {}) {
    const id = assertSafeId(cardId, 'cardId');
    const answer = {
      cardId: id, actionId: actionId == null ? null : assertSafeId(actionId, 'actionId'),
      text: typeof text === 'string' ? text.trim() : '', answeredBy,
    };
    if (answer.text.length > 4000 || (!answer.actionId && !answer.text)) {
      throw makeError('invalid-input', 'Choose an action or enter a response of at most 4000 characters');
    }
    return transaction(() => {
      const prior = db.prepare('SELECT doc_json FROM steering_responses WHERE card_id = ?').get(id);
      if (prior) {
        const persisted = JSON.parse(prior.doc_json);
        if (persisted.actionId !== answer.actionId || persisted.text !== answer.text) {
          throw makeError('conflict', 'Steering Card already has a different response');
        }
        return persisted;
      }
      const row = db.prepare("SELECT * FROM inbox_items WHERE card_id = ? AND lens = 'operator-inbox' AND kind = 'steering-card'").get(id);
      if (!row) throw makeError('not-found', 'Pending Steering Card not found');
      const doc = JSON.parse(row.doc_json);
      const actions = Array.isArray(doc.actions) ? doc.actions : [];
      const action = actions.find(candidate => candidate?.id === answer.actionId);
      if (actions.length ? !action : answer.actionId !== null) throw makeError('invalid-input', 'Choose an action offered by this Steering Card');
      if (action?.requiresText && !answer.text) throw makeError('invalid-input', 'This action requires a written response');
      const response = { ...answer, threadId: row.thread_id, answeredAt: currentIso() };
      db.prepare('INSERT INTO steering_responses VALUES (?, ?)').run(id, JSON.stringify(response));
      bumpInboxSnapshotRev();
      return response;
    });
  }

  function advanceSteeringCardTriage(answeredCardId) {
    const safeCard = assertSafeId(answeredCardId, 'answeredCardId');
    return transaction(() => {
      if (!db.prepare('SELECT 1 FROM steering_responses WHERE card_id = ?').get(safeCard)) {
        throw makeError('conflict', 'Submit a Steering Card response before advancing triage');
      }
      if (db.prepare("DELETE FROM inbox_items WHERE card_id = ? AND lens = 'operator-inbox' AND kind = 'steering-card'").run(safeCard).changes) {
        bumpInboxSnapshotRev();
      }
      const nextPage = readInbox({ lens: 'operator-inbox', onlySteeringCards: true, limit: 1 });
      return { answeredCardId: safeCard, nextCard: nextPage.items[0] || null, snapshotRev: nextPage.snapshotRev };
    });
  }

  function close() {
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    getRecoveryStatus,
    recoveryPaused,
    reconcileRecovery,
    resumeRecovery,
    bindWriterAuthority(authority) { writerAuthority = authority; },
    snapshot: destination => {
      if (!isMemory) assertSafeDatabasePaths(dbPath, makeError);
      writeSqliteSnapshot(db, destination);
    },
    registerRoutine,
    stewardOccurrences: options => stewardOccurrences(db, options),
    graduateThreadToRoutine,
    getRoutine,
    getOccurrence,
    startOccurrence,
    evaluateOccurrence,
    retryRemediationDelivery,
    tick,
    admitScheduledOccurrences,
    dispatchScheduledStarts: options => runPendingStarts(options, true),
    retryPendingWork,
    upsertInboxItem,
    reconcileForumInbox,
    hasForumCardProjection,
    answerSteeringCard,
    queryInbox,
    advanceSteeringCardTriage,
    getInboxSnapshotRev,
    close,
  };
}
