import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isSafeMetadataDisplayName } from '../excerpt-scrubber.mjs';
import { assertSafeDatabasePaths, makeSnapshotStagingPrivate, secureWindowsDatabasePaths, writeDatabaseSnapshot } from './forum-store.mjs';
import { isGatewayStateId } from './gateway-state-id.mjs';
import { NAME_RE } from './protocol.mjs';
import { withExistingCompanionReader } from './sqlite-companion-reader.mjs';

const require = createRequire(import.meta.url);
export const AGENT_QUEUE_SCHEMA_VERSION = 1;
export const QUEUE_ITEM_STATUSES = Object.freeze(new Set(['queued', 'active', 'waiting', 'done', 'reassigned', 'returned']));
export const NONTERMINAL_QUEUE_STATUSES = Object.freeze(new Set(['queued', 'active', 'waiting']));
export const ASSIGNMENT_MODES = Object.freeze(new Set(['dedicated', 'queued']));

const LIVE_SQL = "removed = 0 AND status IN ('queued', 'active', 'waiting')";
const QUEUE_ORDER = 'priority DESC, position, queue_item_id';
const AUDIT_LIMIT = 100;
const MAX_LIMIT = 1000;
const RECEIPT_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_REPLAY_RESULTS = 256;
const MAX_RETURNED_ITEM_IDS = 200;
const TRANSITIONS = {
  queued: ['active', 'waiting', 'done', 'returned'],
  active: ['waiting', 'done', 'returned'],
  waiting: ['queued', 'active', 'done', 'returned'],
};

export class AgentQueueError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AgentQueueError';
    this.code = code;
  }
}

const error = (code, message) => new AgentQueueError(code, message);
const invalid = message => error('invalid-input', message);
const object = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const decode = value => value === null ? null : JSON.parse(value);

function id(value, label) {
  if (!isGatewayStateId(value) || (label === 'machineId' && !NAME_RE.test(value))) {
    throw invalid(`${label} must be a Gateway identifier`);
  }
  return value;
}

function text(value, label, max) {
  if (typeof value !== 'string' || !value.trim() || value.length > max) {
    throw invalid(`${label} must contain between 1 and ${max} characters`);
  }
  return value.trim();
}

function integer(value, label, min, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < min || value > max) throw invalid(`Invalid ${label}`);
  return value;
}

function jsonObject(value, label) {
  if (!object(value)) throw invalid(`${label} must be an object`);
  const json = JSON.stringify(value);
  if (Buffer.byteLength(json) > 16 * 1024) throw invalid(`${label} exceeds 16 KiB`);
  return json;
}

function queueRequirements(requirements) {
  const json = jsonObject(requirements, 'requirements');
  if (requirements.dedicatedAgent !== undefined && typeof requirements.dedicatedAgent !== 'boolean') {
    throw invalid('requirements.dedicatedAgent must be a boolean');
  }
  if (requirements.requiredSpecialty !== undefined && (!Array.isArray(requirements.requiredSpecialty)
    || requirements.requiredSpecialty.length > 32 || requirements.requiredSpecialty.some(value => !isSafeMetadataDisplayName(value)))) {
    throw invalid('requirements.requiredSpecialty must be an array of up to 32 safe specialty names');
  }
  if (requirements.exitCriteria !== undefined && !Array.isArray(requirements.exitCriteria)) {
    throw invalid('requirements.exitCriteria must be an array');
  }
  if (requirements.priority !== undefined) integer(requirements.priority, 'requirements.priority', 0, 100);
  return json;
}

export function checkAgentQueueSchema(db, { required = false } = {}) {
  const hasMeta = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'agent_queue_meta'").get();
  if (!hasMeta && db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' LIMIT 1").get()) {
    throw error('unsupported-schema', 'Existing SQLite database is not an agent queue store');
  }
  const version = hasMeta && db.prepare("SELECT value FROM agent_queue_meta WHERE key = 'schemaVersion'").get();
  if (version ? version.value !== String(AGENT_QUEUE_SCHEMA_VERSION) : required || hasMeta) {
    const label = /^\d{1,16}$/u.test(version?.value || '') ? version.value : '(invalid)';
    throw error('unsupported-schema', `Unsupported agent queue schemaVersion ${label}`);
  }
}

function withProbe(DatabaseSync, path, inspect) {
  const hasWal = Boolean(lstatSync(`${path}-wal`, { throwIfNoEntry: false })?.size);
  const hasJournal = existsSync(`${path}-journal`);
  // SQLite can otherwise create WAL sidecars even with readOnly enabled.
  if (hasJournal || (hasWal && !existsSync(`${path}-shm`))) {
    const staging = mkdtempSync(join(dirname(path), '.agent-queues-probe-'));
    try {
      makeSnapshotStagingPrivate(staging, error);
      const copy = join(staging, 'queue.sqlite');
      copyFileSync(path, copy);
      if (hasWal) copyFileSync(`${path}-wal`, `${copy}-wal`);
      if (hasJournal) copyFileSync(`${path}-journal`, `${copy}-journal`);
      const db = new DatabaseSync(copy);
      try { return inspect(db); } finally { db.close(); }
    } finally { rmSync(staging, { recursive: true, force: true }); }
  }
  const uri = pathToFileURL(path);
  if (!hasWal) uri.searchParams.set('immutable', '1');
  const db = new DatabaseSync(uri, { readOnly: true });
  try { return inspect(db); } finally { db.close(); }
}

function assertStorageFiles(path) {
  assertSafeDatabasePaths(path, error);
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const stat = lstatSync(path + suffix, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1)) {
      throw error('unsafe-path', 'SQLite requires regular, unlinked storage files');
    }
  }
}

function snapshot(db, destination, prepareSnapshot) {
  return writeDatabaseSnapshot(db, destination, { error, stagingPrefix: '.agent-queues-', prepareSnapshot });
}

export function snapshotAgentQueueDatabase(source, destination, { forRestore = false } = {}) {
  const { DatabaseSync } = require('node:sqlite');
  const path = resolve(source);
  assertStorageFiles(path);
  withProbe(DatabaseSync, path, db => checkAgentQueueSchema(db, { required: true }));
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    checkAgentQueueSchema(db, { required: true });
    return snapshot(db, destination, forRestore ? prepareRestoredAgentQueueDatabase : undefined);
  } finally { db.close(); }
}

export function clearArchivedQueueReservations(db) {
  checkAgentQueueSchema(db, { required: true });
  const columns = new Set(db.prepare('PRAGMA table_info(agent_queue_next_requests)').all().map(row => row.name));
  const hasHostClaimId = columns.has('host_claim_id');
  const hasClaims = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'agent_queue_host_claims'").get();
  if (!hasClaims && !hasHostClaimId) return;
  db.exec('BEGIN IMMEDIATE');
  try {
    if (hasClaims) {
      const expiryColumn = columns.has('expires_at') ? ', expires_at' : '';
      const expiryValue = expiryColumn ? ", '1970-01-01T00:00:00.000Z'" : '';
      db.exec(`INSERT OR IGNORE INTO agent_queue_next_requests
        (session_id, actor, idempotency_key, fingerprint, result_json${expiryColumn})
        SELECT source_session_id, actor, idempotency_key, '', ''${expiryValue}
        FROM agent_queue_host_claims;
        UPDATE agent_queue_next_requests SET result_json = ''${hasHostClaimId ? ', host_claim_id = NULL' : ''}
          WHERE ${hasHostClaimId ? 'host_claim_id IS NOT NULL OR ' : ''}EXISTS (SELECT 1 FROM agent_queue_host_claims c
            WHERE c.source_session_id = agent_queue_next_requests.session_id AND c.actor = agent_queue_next_requests.actor
            AND c.idempotency_key = agent_queue_next_requests.idempotency_key);
        DELETE FROM agent_queue_host_claims;`);
    } else {
      db.exec("UPDATE agent_queue_next_requests SET result_json = '', host_claim_id = NULL WHERE host_claim_id IS NOT NULL");
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function prepareRestoredAgentQueueDatabase(path) {
  assertStorageFiles(path);
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path);
  try {
    checkAgentQueueSchema(db, { required: true });
    db.exec('PRAGMA journal_mode = DELETE');
    clearArchivedQueueReservations(db);
  }
  finally { db.close(); }
}

export function withAgentQueueReader(source, read) {
  return withExistingCompanionReader(source, db => {
    if (db) checkAgentQueueSchema(db, { required: true });
    return read(db && { list: options => listQueueItems(db, options) });
  }, error, 'agent-queue-unavailable');
}

function fingerprint(payload) {
  return createHash('sha256').update(JSON.stringify(payload, (_key, value) => object(value)
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]))
    : value)).digest('hex');
}

function project(row) {
  if (!row) return null;
  return {
    queueItemId: row.queue_item_id, owner: row.owner, agentKey: row.agent_key, sessionId: row.session_id,
    machineId: row.machine_id, threadId: row.thread_id, intakeId: row.intake_id, title: row.title,
    sessionCreatedAt: row.session_created_at ?? null,
    priority: row.priority, position: row.position, status: row.status, assignmentMode: row.assignment_mode,
    activeExecutionRevision: row.active_execution_revision ?? null,
    requirements: decode(row.requirements_json), blockerInfo: decode(row.blocker_json), enqueuedBy: row.enqueued_by,
    reason: row.reason, idempotencyKey: row.idempotency_key, revision: row.revision, extra: decode(row.extra_json),
    createdAt: row.created_at, updatedAt: row.updated_at,
  };
}

function listQueueItems(db, { owner, sessionId, agentKey, threadId, status, includeTerminal = false, limit = 100, cursor, allow } = {}) {
  integer(limit, 'limit', 1, MAX_LIMIT);
  if (typeof includeTerminal !== 'boolean') throw invalid('includeTerminal must be a boolean');
  const clauses = ['removed = 0'];
  const args = [];
  for (const [column, value] of Object.entries({
    owner: owner === undefined ? undefined : text(owner, 'owner', 1024),
    session_id: sessionId == null ? sessionId : id(sessionId, 'sessionId'),
    agent_key: agentKey === undefined ? undefined : id(agentKey, 'agentKey'),
    thread_id: threadId === undefined ? undefined : id(threadId, 'threadId'),
    status,
  })) {
    if (value === undefined) continue;
    if (column === 'status' && !QUEUE_ITEM_STATUSES.has(value)) throw invalid('Invalid queue status');
    clauses.push(`${column} IS ?`);
    args.push(value);
  }
  if (status === undefined && !includeTerminal) clauses.push(LIVE_SQL);
  if (cursor !== undefined) {
    const row = db.prepare('SELECT * FROM agent_queue_items WHERE queue_item_id = ? AND removed = 0').get(id(cursor, 'cursor'));
    if (!row || (allow && !allow(project(row)))) throw invalid('Invalid queue cursor');
    clauses.push('(-priority, position, queue_item_id) > (?, ?, ?)');
    args.push(-row.priority, row.position, row.queue_item_id);
  }
  const stmt = db.prepare(`SELECT * FROM agent_queue_items WHERE ${clauses.join(' AND ')} ORDER BY ${QUEUE_ORDER}${allow ? '' : ' LIMIT ?'}`);
  if (!allow) return stmt.all(...args, limit).map(project);
  const items = [];
  for (const row of stmt.iterate(...args)) {
    const item = project(row);
    if (allow(item)) items.push(item);
    if (items.length >= limit) break;
  }
  return items;
}

function fencedTransaction(db, assertWriterFence, write) {
  db.exec('BEGIN IMMEDIATE');
  try {
    assertWriterFence();
    const result = write();
    assertWriterFence();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function openAgentQueueStore(dbPath, { now = Date.now, withWriterLease: writerLease } = {}) {
  const unguardedTransaction = fn => fn(() => {});
  let withWriterLease = unguardedTransaction;
  function bindWriterLease(guard) {
    if (typeof guard !== 'function') throw new TypeError('Agent queue writer lease guard must be a function');
    if (withWriterLease !== unguardedTransaction && withWriterLease !== guard) {
      throw new TypeError('Agent queue store is already bound to another writer lease');
    }
    withWriterLease = guard;
  }
  if (writerLease !== undefined) bindWriterLease(writerLease);
  const { DatabaseSync } = require('node:sqlite');
  const memory = dbPath === ':memory:';
  if (!memory) dbPath = resolve(dbPath);
  const db = withWriterLease(assertWriterFence => {
    if (!memory) {
      assertStorageFiles(dbPath);
      if (existsSync(dbPath)) withProbe(DatabaseSync, dbPath, checkAgentQueueSchema);
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
      assertStorageFiles(dbPath);
      if (process.platform === 'win32') {
        secureWindowsDatabasePaths(dbPath, error);
      } else {
        if (!existsSync(dbPath)) closeSync(openSync(dbPath, 'wx', 0o600));
        for (const suffix of ['', '-wal', '-shm', '-journal']) {
          if (existsSync(dbPath + suffix)) chmodSync(dbPath + suffix, 0o600);
        }
      }
    }
    const opened = new DatabaseSync(dbPath);
    try {
      checkAgentQueueSchema(opened);
      assertWriterFence();
      opened.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
      fencedTransaction(opened, assertWriterFence, () => {
        const hasIncarnationStarts = opened.prepare(`SELECT 1 FROM sqlite_schema
          WHERE type = 'table' AND name = 'agent_queue_session_incarnation_starts'`).get();
        opened.exec(`
        CREATE TABLE IF NOT EXISTS agent_queue_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_queue_items (
          queue_item_id TEXT PRIMARY KEY,
          owner TEXT NOT NULL, agent_key TEXT NOT NULL, session_id TEXT, machine_id TEXT, session_created_at TEXT,
          thread_id TEXT NOT NULL, intake_id TEXT, title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 300),
          priority INTEGER NOT NULL DEFAULT 50 CHECK(priority BETWEEN 0 AND 100),
          position INTEGER NOT NULL CHECK(position >= 0),
          status TEXT NOT NULL CHECK(status IN ('queued', 'active', 'waiting', 'done', 'reassigned', 'returned')),
          active_execution_revision INTEGER,
          assignment_mode TEXT NOT NULL CHECK(assignment_mode IN ('dedicated', 'queued')),
          requirements_json TEXT NOT NULL, blocker_json TEXT,
          enqueued_by TEXT NOT NULL, reason TEXT CHECK(length(reason) <= 500), idempotency_key TEXT,
          revision INTEGER NOT NULL DEFAULT 1, extra_json TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          removed INTEGER NOT NULL DEFAULT 0, enqueue_fingerprint TEXT,
          CHECK(status != 'returned' OR session_id IS NULL),
          UNIQUE(owner, idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS agent_queue_session ON agent_queue_items(session_id, status, position);
        CREATE INDEX IF NOT EXISTS agent_queue_owner ON agent_queue_items(owner, status);
        CREATE TABLE IF NOT EXISTS agent_queue_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          queue_item_id TEXT NOT NULL REFERENCES agent_queue_items(queue_item_id),
          event_type TEXT NOT NULL, from_session_id TEXT, to_session_id TEXT,
          actor TEXT NOT NULL, detail_json TEXT, created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS agent_queue_event_item ON agent_queue_events(queue_item_id, event_id);
        CREATE TABLE IF NOT EXISTS agent_queue_next_requests (
          session_id TEXT NOT NULL, actor TEXT NOT NULL, idempotency_key TEXT NOT NULL,
          fingerprint TEXT NOT NULL, result_json TEXT NOT NULL,
          expires_at TEXT, host_claim_id TEXT,
          PRIMARY KEY (session_id, actor, idempotency_key)
        );
        CREATE TABLE IF NOT EXISTS agent_queue_handoff_requests (
          session_id TEXT NOT NULL, actor TEXT NOT NULL, idempotency_key TEXT NOT NULL,
          fingerprint TEXT NOT NULL, result_json TEXT NOT NULL, expires_at TEXT NOT NULL,
          PRIMARY KEY (session_id, actor, idempotency_key)
        );
        CREATE TABLE IF NOT EXISTS agent_queue_reassign_requests (
          actor TEXT NOT NULL, idempotency_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
          source_json TEXT NOT NULL,
          PRIMARY KEY (actor, idempotency_key)
        );
        CREATE TABLE IF NOT EXISTS agent_queue_session_starts (session_id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS agent_queue_session_incarnation_starts (
          session_id TEXT NOT NULL, session_created_at TEXT NOT NULL,
          PRIMARY KEY (session_id, session_created_at)
        );
        CREATE TABLE IF NOT EXISTS agent_queue_host_claims (
          claim_id TEXT PRIMARY KEY, source_session_id TEXT NOT NULL, actor TEXT NOT NULL, idempotency_key TEXT NOT NULL,
          successor_session_id TEXT NOT NULL, route_json TEXT NOT NULL, committed INTEGER NOT NULL DEFAULT 0,
          retry_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          UNIQUE(source_session_id, actor, idempotency_key)
        );
        INSERT OR IGNORE INTO agent_queue_meta VALUES ('schemaVersion', '${AGENT_QUEUE_SCHEMA_VERSION}');
        `);
        const requestColumns = new Set(opened.prepare('PRAGMA table_info(agent_queue_next_requests)').all().map(column => column.name));
        if (!requestColumns.has('expires_at')) {
          opened.exec('ALTER TABLE agent_queue_next_requests ADD COLUMN expires_at TEXT');
        }
        if (!requestColumns.has('host_claim_id')) {
          opened.exec('ALTER TABLE agent_queue_next_requests ADD COLUMN host_claim_id TEXT');
        }
        const itemColumns = new Set(opened.prepare('PRAGMA table_info(agent_queue_items)').all().map(column => column.name));
        if (!itemColumns.has('active_execution_revision')) {
          opened.exec('ALTER TABLE agent_queue_items ADD COLUMN active_execution_revision INTEGER');
        }
        if (!itemColumns.has('session_created_at')) {
          opened.exec('ALTER TABLE agent_queue_items ADD COLUMN session_created_at TEXT');
        }
        if (!hasIncarnationStarts) {
          // Backfill only receipts and items that still identify the exact incarnation.
          opened.exec(`INSERT OR IGNORE INTO agent_queue_session_incarnation_starts
            SELECT session_id, session_created_at FROM agent_queue_items
            WHERE status = 'active' AND session_id IS NOT NULL AND session_created_at IS NOT NULL
            UNION ALL
            SELECT json_extract(receipt, '$.sessionId'), json_extract(receipt, '$.sessionCreatedAt')
            FROM (SELECT CASE WHEN json_valid(result_json) THEN result_json END AS receipt FROM agent_queue_next_requests)
            WHERE json_type(receipt, '$.sessionId') = 'text' AND json_type(receipt, '$.sessionCreatedAt') = 'text'`);
        }
        opened.exec(`CREATE INDEX IF NOT EXISTS agent_queue_host_claim_receipt
          ON agent_queue_next_requests(host_claim_id) WHERE host_claim_id IS NOT NULL`);
        for (const table of ['agent_queue_next_requests', 'agent_queue_handoff_requests']) {
          opened.exec(`CREATE INDEX IF NOT EXISTS ${table}_expiry ON ${table}(expires_at) WHERE result_json != ''`);
        }
        opened.prepare(`UPDATE agent_queue_next_requests SET expires_at = ? WHERE expires_at IS NULL`)
          .run(new Date(new Date(now()).getTime() + RECEIPT_TTL_MS).toISOString());
      });
      return opened;
    } catch (err) {
      opened.close();
      throw err;
    }
  });
  const getRow = db.prepare('SELECT * FROM agent_queue_items WHERE queue_item_id = ? AND removed = 0');
  const byKey = db.prepare('SELECT * FROM agent_queue_items WHERE owner = ? AND idempotency_key = ?');
  const liveRows = db.prepare(`SELECT * FROM agent_queue_items WHERE session_id = ? AND ${LIVE_SQL} ORDER BY position, queue_item_id`);
  const eventInsert = db.prepare(`INSERT INTO agent_queue_events
    (queue_item_id, event_type, from_session_id, to_session_id, actor, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`);
  const eventPrune = db.prepare(`DELETE FROM agent_queue_events WHERE queue_item_id = ? AND event_id <=
    (SELECT event_id FROM agent_queue_events WHERE queue_item_id = ? ORDER BY event_id DESC LIMIT 1 OFFSET ?)`);
  const at = () => new Date(now()).toISOString();
  const audit = (row, type, actor, time, toSessionId = row.session_id, detail = null) => {
    eventInsert.run(row.queue_item_id, type, row.session_id, toSessionId, actor, detail && JSON.stringify(detail), time);
    eventPrune.run(row.queue_item_id, row.queue_item_id, AUDIT_LIMIT);
  };
  function transaction(fn) {
    return withWriterLease(assertWriterFence => fencedTransaction(db, assertWriterFence, fn));
  }
  const get = queueItemId => project(getRow.get(id(queueItemId, 'queueItemId')));
  const rowsForSession = sessionId => liveRows.all(id(sessionId, 'sessionId'));
  function checkedRow(queueItemId, expectedRevision, authorize) {
    const row = getRow.get(id(queueItemId, 'queueItemId'));
    if (!row) throw error('not-found', 'Queue item not found');
    authorize?.(project(row));
    checkRevision(row, expectedRevision);
    return row;
  }
  function checkRevision(row, expectedRevision) {
    integer(expectedRevision, 'expectedRevision', 1);
    if (row.revision !== expectedRevision) throw error('stale-revision', 'Queue item revision changed');
  }
  function requireLive(row) {
    if (!NONTERMINAL_QUEUE_STATUSES.has(row.status)) throw error('invalid-state', 'Queue item is terminal');
  }
  function checkAssignment({ sessionId, threadId, assignmentMode, requirements, operatorOverride, queueItemId }) {
    if (!ASSIGNMENT_MODES.has(assignmentMode)) throw invalid('Invalid assignmentMode');
    if (typeof operatorOverride !== 'boolean') throw invalid('operatorOverride must be a boolean');
    if (operatorOverride) return;
    const dedicated = requirements.dedicatedAgent === true;
    if ((dedicated && assignmentMode === 'queued') || rowsForSession(sessionId).some(row =>
      row.queue_item_id !== queueItemId && row.thread_id !== threadId
      && (dedicated || assignmentMode === 'dedicated' || row.assignment_mode === 'dedicated'))) {
      throw error('dedicated-agent-required', 'This assignment requires an exclusive agent session');
    }
  }
  function nextPosition(sessionId) {
    return db.prepare(`SELECT COALESCE(MAX(position) + 1, 0) AS position
      FROM agent_queue_items WHERE session_id = ? AND ${LIVE_SQL}`).get(sessionId).position;
  }
  function enqueue({
    owner, sessionId, agentKey = sessionId, machineId = null, threadId, intakeId = null, title,
    requirements = {}, priority, assignmentMode = 'queued',
    enqueuedBy = owner, actor = enqueuedBy, reason = null, idempotencyKey = null, extra = null,
    operatorOverride = false, authorize, verifyNew, resolveRequirements, onReplay, requestMachineId = machineId, sessionCreatedAt = null,
  }) {
    const payload = {
      owner: text(owner, 'owner', 1024), sessionId: id(sessionId, 'sessionId'), agentKey: id(agentKey, 'agentKey'),
      threadId: id(threadId, 'threadId'), machineId: requestMachineId, intakeId: intakeId === null ? null : id(intakeId, 'intakeId'),
      title: text(title, 'title', 300), priority: integer(priority === undefined ? requirements?.priority ?? 50 : priority, 'priority', 0, 100),
      assignmentMode, requirements: JSON.parse(queueRequirements(requirements)),
      enqueuedBy: text(actor, 'actor', 1024), reason: reason === null ? null : text(reason, 'reason', 500),
      operatorOverride, extra: extra === null ? null : JSON.parse(jsonObject(extra, 'extra')),
    };
    if (machineId !== null) id(machineId, 'machineId');
    if (idempotencyKey !== null) idempotencyKey = text(idempotencyKey, 'idempotencyKey', 256);
    const enqueueFingerprint = idempotencyKey === null ? null : fingerprint(
      priority === undefined ? payload : { ...payload, requestedPriority: priority },
    );
    return transaction(() => {
      const replay = idempotencyKey !== null && byKey.get(payload.owner, idempotencyKey);
      if (replay) {
        authorize?.(project(replay));
        if (enqueueFingerprint !== replay.enqueue_fingerprint) {
          throw error('idempotency-conflict', 'This key was already used with a different enqueue payload');
        }
        onReplay?.();
        return project(replay);
      }
      const resolved = resolveRequirements?.(payload.requirements) ?? payload.requirements;
      const effectiveRequirements = priority !== undefined && payload.requirements.priority === undefined && resolved.priority !== undefined
        ? { ...resolved, priority } : resolved;
      const requirementsJson = queueRequirements(effectiveRequirements);
      const effectivePriority = priority ?? effectiveRequirements.priority ?? 50;
      verifyNew?.(effectiveRequirements);
      checkAssignment({ ...payload, requirements: effectiveRequirements });
      const queueItemId = randomUUID();
      const time = at();
      db.prepare(`INSERT INTO agent_queue_items
        (queue_item_id, owner, agent_key, session_id, machine_id, session_created_at, thread_id, intake_id, title, priority, position,
         status, assignment_mode, requirements_json, enqueued_by, reason, idempotency_key, extra_json, enqueue_fingerprint, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(queueItemId, payload.owner, agentKey, sessionId, machineId, sessionCreatedAt, threadId, intakeId, payload.title, effectivePriority,
          nextPosition(sessionId), assignmentMode, requirementsJson, payload.enqueuedBy,
          payload.reason, idempotencyKey, extra === null ? null : JSON.stringify(payload.extra),
          enqueueFingerprint, time, time);
      audit({ queue_item_id: queueItemId, session_id: null }, 'enqueued', payload.enqueuedBy, time, sessionId,
        { assignmentMode, operatorOverride, reason: payload.reason });
      return get(queueItemId);
    });
  }
  const list = options => listQueueItems(db, options);
  function reorder({ sessionId, orderedItemIds, expectedRevisions, actor, authorize }) {
    actor = text(actor, 'actor', 1024);
    if (!Array.isArray(orderedItemIds) || !object(expectedRevisions)) {
      throw invalid('orderedItemIds and expectedRevisions are required');
    }
    return transaction(() => {
      const rows = new Map(rowsForSession(sessionId).map(row => [row.queue_item_id, row]));
      for (const row of rows.values()) authorize?.(project(row));
      if (orderedItemIds.length !== rows.size || new Set(orderedItemIds).size !== rows.size
        || orderedItemIds.some(id => !rows.has(id))) {
        throw error('queue-order-mismatch', 'Provide each nonterminal item in the session exactly once');
      }
      for (const [id, row] of rows) {
        checkRevision(row, Object.hasOwn(expectedRevisions, id) ? expectedRevisions[id] : undefined);
      }
      const time = at();
      const update = db.prepare('UPDATE agent_queue_items SET position = ?, revision = revision + 1, updated_at = ? WHERE queue_item_id = ?');
      const items = orderedItemIds.map((id, position) => {
        const row = rows.get(id);
        if (row.position === position) return { queueItemId: id, position, revision: row.revision };
        update.run(position, time, id);
        audit(row, 'reordered', actor, time, sessionId, { fromPosition: row.position, position });
        return { queueItemId: id, position, revision: row.revision + 1 };
      });
      return { sessionId, items };
    });
  }
  function reassign({ queueItemId, toSessionId, toAgentKey = toSessionId, machineId = null, assignmentMode,
    operatorOverride = false, expectedRevision, actor, reason = null, authorize, resolveRequirements, sessionCreatedAt = null,
    idempotencyKey = null, onReplay }) {
    id(toSessionId, 'toSessionId');
    id(toAgentKey, 'toAgentKey');
    if (machineId !== null) id(machineId, 'machineId');
    actor = text(actor, 'actor', 1024);
    if (reason !== null) reason = text(reason, 'reason', 500);
    if (idempotencyKey !== null) idempotencyKey = text(idempotencyKey, 'idempotencyKey', 256);
    const request = idempotencyKey === null ? null : fingerprint({ queueItemId, toSessionId, toAgentKey, machineId,
      sessionCreatedAt, assignmentMode, operatorOverride, expectedRevision, reason });
    return transaction(() => {
      if (request) {
        const replay = db.prepare('SELECT * FROM agent_queue_reassign_requests WHERE actor = ? AND idempotency_key = ?')
          .get(actor, idempotencyKey);
        if (replay) {
          if (request !== replay.fingerprint) throw error('idempotency-conflict', 'This key was already used with a different reassignment payload');
          const current = get(queueItemId);
          if (!current) throw error('not-found', 'Queue item not found');
          authorize?.(current);
          authorize?.(decode(replay.source_json));
          onReplay?.();
          return current;
        }
      }
      const row = checkedRow(queueItemId, expectedRevision, authorize);
      if (row.status === 'active') {
        throw error('invalid-state', 'Use handoffToSuccessor for active work, or stop and park or return it before reassignment');
      }
      if (row.status !== 'returned') requireLive(row);
      const mode = assignmentMode === undefined ? row.assignment_mode : assignmentMode;
      const requirements = resolveRequirements?.(project(row), mode) ?? decode(row.requirements_json);
      checkAssignment({ sessionId: toSessionId, threadId: row.thread_id, assignmentMode: mode,
        requirements, operatorOverride, queueItemId });
      const time = at();
      db.prepare(`UPDATE agent_queue_items SET session_id = ?, agent_key = ?, machine_id = ?, session_created_at = ?, assignment_mode = ?,
        position = ?, status = 'queued', active_execution_revision = NULL, requirements_json = ?, reason = ?,
        revision = revision + 1, updated_at = ? WHERE queue_item_id = ?`)
        .run(toSessionId, toAgentKey, machineId, sessionCreatedAt, mode, nextPosition(toSessionId),
          queueRequirements(requirements), reason ?? row.reason, time, queueItemId);
      audit(row, 'reassigned', actor, time, toSessionId, { assignmentMode: mode, operatorOverride, reason });
      if (request) {
        const { sessionId, machineId, sessionCreatedAt, owner, threadId, intakeId } = project(row);
        db.prepare('INSERT INTO agent_queue_reassign_requests (actor, idempotency_key, fingerprint, source_json) VALUES (?, ?, ?, ?)')
          .run(actor, idempotencyKey, request, JSON.stringify({ queueItemId, sessionId, machineId, sessionCreatedAt, owner, threadId, intakeId }));
      }
      return get(queueItemId);
    });
  }
  function updateStatus({ queueItemId, status, blockerInfo, expectedRevision, actor, reason = null, authorize,
    resolveMachineId, verifyActiveQuiescence }) {
    if (!QUEUE_ITEM_STATUSES.has(status) || status === 'reassigned') throw invalid('Invalid queue status transition');
    actor = text(actor, 'actor', 1024);
    if (reason !== null) reason = text(reason, 'reason', 500);
    if (blockerInfo != null && status !== 'waiting') throw invalid('blockerInfo is only accepted for waiting status');
    return transaction(() => {
      const row = checkedRow(queueItemId, expectedRevision, authorize);
      requireLive(row);
      if (row.status !== status && !TRANSITIONS[row.status].includes(status)) {
        throw error('invalid-state', 'Invalid queue status transition');
      }
      if (verifyActiveQuiescence && row.status === 'active' && (status === 'waiting' || status === 'returned')) {
        verifyActiveQuiescence(project(row));
        checkRevision(getRow.get(queueItemId) ?? {}, expectedRevision);
      }
      const blocker = status === 'returned' ? row.blocker_json
        : status === 'waiting' ? (blockerInfo === undefined ? row.blocker_json
          : blockerInfo === null ? null : jsonObject(blockerInfo, 'blockerInfo')) : null;
      const time = at();
      const sessionId = status === 'returned' ? null : row.session_id;
      const machineId = status === 'returned' ? resolveMachineId?.(project(row)) ?? row.machine_id : row.machine_id;
      db.prepare(`UPDATE agent_queue_items SET status = ?, session_id = ?, machine_id = ?, blocker_json = ?, reason = ?,
        session_created_at = ?, active_execution_revision = ?, revision = revision + 1, updated_at = ? WHERE queue_item_id = ?`)
        .run(status, sessionId, machineId, blocker, reason ?? row.reason,
          sessionId === null ? null : row.session_created_at,
          status === 'active' && row.status === 'active' ? row.active_execution_revision : null, time, queueItemId);
      if (status === 'active' && row.status !== 'active') recordSessionStart(sessionId, row.session_created_at);
      audit(row, 'status-updated', actor, time, sessionId, { fromStatus: row.status, status, reason });
      return get(queueItemId);
    });
  }
  function transfer(rows, toSessionId, { machineId, actor, reason, activeId, activeExecutionRevision,
    sessionCreatedAt = null, fresh = false, operatorOverride = false }) {
    if (!rows.length) return;
    const destination = rowsForSession(toSessionId);
    if (fresh && destination.length) throw error('task-switch-isolation-required', 'The successor session must have an empty queue');
    if (rows.filter(row => row.status === 'active').length + destination.filter(row => row.status === 'active').length > 1) {
      throw error('queue-handoff-conflict', 'A successor queue cannot hold more than one active follow-up');
    }
    if (!operatorOverride && rows.some(row => destination.some(target => target.thread_id !== row.thread_id
      && (target.assignment_mode === 'dedicated' || row.assignment_mode === 'dedicated')))) {
      throw error('queue-handoff-conflict', 'The successor queue conflicts with the incoming queue');
    }
    const time = at();
    let position = destination.length ? destination.at(-1).position + 1 : null;
    const write = db.prepare(`UPDATE agent_queue_items SET session_id = ?, machine_id = ?, session_created_at = ?, position = ?, status = ?, blocker_json = ?,
      active_execution_revision = ?, revision = revision + 1, updated_at = ? WHERE queue_item_id = ?`);
    for (const row of rows) {
      const activate = row.queue_item_id === activeId;
      write.run(toSessionId, machineId ?? null, sessionCreatedAt, position === null ? row.position : position++, activate ? 'active' : row.status,
        activate ? null : row.blocker_json, activate ? activeExecutionRevision : row.active_execution_revision, time, row.queue_item_id);
      audit(row, 'successor-handoff', actor, time, toSessionId, { reason, activated: activate, ...(operatorOverride ? { operatorOverride } : {}) });
    }
  }
  function receipt(kind, sessionId, actor, key, payload) {
    if (key === null) return { lookup: () => null, remember: result => result };
    const table = kind === 'next' ? 'agent_queue_next_requests' : 'agent_queue_handoff_requests';
    const keyArgs = [sessionId, actor, text(key, 'idempotencyKey', 256)];
    const digest = fingerprint(payload);
    const claimColumn = kind === 'next' ? 'host_claim_id' : 'NULL';
    return {
      lookup() {
        const prior = db.prepare(`SELECT fingerprint, result_json, expires_at, ${claimColumn} AS host_claim_id FROM ${table}
          WHERE session_id = ? AND actor = ? AND idempotency_key = ?`).get(...keyArgs);
        if (!prior) return null;
        if (!prior.result_json || prior.expires_at <= at()) {
          throw error('idempotency-expired', 'This queue request receipt has expired; the key cannot be reused');
        }
        if (prior.fingerprint !== digest) {
          throw error('idempotency-conflict', 'This key was already used with a different queue request');
        }
        return { result: JSON.parse(prior.result_json), hostClaimId: prior.host_claim_id };
      },
      remember(result) {
        // Keep only a compact key tombstone after the replay window; an old retry must never run again.
        const time = at();
        db.prepare(`UPDATE ${table} SET result_json = '' WHERE expires_at <= ? AND result_json != ''`).run(time);
        db.prepare(`INSERT INTO ${table} (session_id, actor, idempotency_key, fingerprint, result_json, expires_at)
          VALUES (?, ?, ?, ?, ?, ?)`).run(...keyArgs, digest, JSON.stringify(result),
          new Date(Date.parse(time) + RECEIPT_TTL_MS).toISOString());
        db.prepare(`UPDATE ${table} SET result_json = '' WHERE rowid IN (
          SELECT rowid FROM ${table} WHERE session_id = ? AND actor = ? AND result_json != ''
          ORDER BY rowid DESC LIMIT -1 OFFSET ?
        )`).run(sessionId, actor, MAX_REPLAY_RESULTS);
        return result;
      },
    };
  }
  function projectHostClaim(row) {
    return row ? {
      claimId: row.claim_id, sourceSessionId: row.source_session_id, successorSessionId: row.successor_session_id,
      actor: row.actor, route: decode(row.route_json), committed: Boolean(row.committed),
    } : null;
  }
  function recordHostClaim({ claimId, sourceSessionId, actor, idempotencyKey, successorSessionId, route }) {
    return transaction(() => {
      const result = db.prepare(`INSERT INTO agent_queue_host_claims
        (claim_id, source_session_id, actor, idempotency_key, successor_session_id, route_json, retry_at)
        VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(source_session_id, actor, idempotency_key) DO NOTHING`)
        .run(claimId, sourceSessionId, actor, idempotencyKey, successorSessionId, jsonObject(route, 'Host route'), at());
      if (!result.changes) throw error('queue-admission-pending', 'A previous Host reservation has not settled');
      return getHostClaim(claimId);
    });
  }
  function getHostClaim(claimId) {
    return projectHostClaim(db.prepare('SELECT * FROM agent_queue_host_claims WHERE claim_id = ?').get(claimId));
  }
  function deferHostClaim(claimId) {
    return transaction(() => {
      const row = db.prepare('SELECT attempts FROM agent_queue_host_claims WHERE claim_id = ?').get(claimId);
      if (!row) return;
      const delay = Math.min(250 * 2 ** Math.min(row.attempts, 7), 30_000);
      db.prepare('UPDATE agent_queue_host_claims SET retry_at = ?, attempts = attempts + 1 WHERE claim_id = ?')
        .run(new Date(new Date(now()).getTime() + delay).toISOString(), claimId);
    });
  }
  function acknowledgeHostClaim(claimId) {
    return transaction(() => {
      db.prepare('UPDATE agent_queue_next_requests SET host_claim_id = NULL WHERE host_claim_id = ?').run(claimId);
      db.prepare('DELETE FROM agent_queue_host_claims WHERE claim_id = ?').run(claimId);
    });
  }
  const incarnationStarted = db.prepare('SELECT 1 FROM agent_queue_session_incarnation_starts WHERE session_id = ? AND session_created_at = ?');
  const legacyStarted = db.prepare('SELECT 1 FROM agent_queue_session_starts WHERE session_id = ?');
  const recordIncarnationStart = db.prepare('INSERT OR IGNORE INTO agent_queue_session_incarnation_starts VALUES (?, ?)');
  const recordLegacyStart = db.prepare('INSERT OR IGNORE INTO agent_queue_session_starts VALUES (?)');
  function recordSessionStart(sessionId, createdAt) {
    recordIncarnationStart.run(sessionId, createdAt ?? '');
    // Older writers still use the ID-only history. Keep their conservative freshness check intact.
    recordLegacyStart.run(sessionId);
  }
  function assertUnusedSuccessor(sessionId, createdAt) {
    if (createdAt ? incarnationStarted.get(sessionId, createdAt) : legacyStarted.get(sessionId)) {
      throw error('task-switch-isolation-required', 'The successor has already activated queue work');
    }
  }

  function next({ sessionId, currentThreadId, taskSwitchVerified, successorSessionId, machineId, actor, authorize,
    authorizeSuccessor, verifyCurrent, authorizeReplay, idempotencyKey = null, hostClaimId = null,
    sessionCreatedAt = null, readSuccessorIncarnation }) {
    id(sessionId, 'sessionId');
    id(currentThreadId, 'currentThreadId');
    actor = text(actor, 'actor', 1024);
    if (machineId != null) id(machineId, 'machineId');
    const replayReceipt = receipt('next', sessionId, actor, idempotencyKey, { currentThreadId, taskSwitchVerified, successorSessionId, machineId });
    return transaction(() => {
      const prior = replayReceipt.lookup();
      if (prior) {
        const replay = prior.result;
        if (replay) {
          authorizeReplay?.(replay, prior.hostClaimId);
          const current = get(replay.queueItemId);
          if (current) authorize?.(current);
        }
        return replay;
      }
      const remember = item => {
        recordSessionStart(item.sessionId, item.sessionCreatedAt);
        return replayReceipt.remember(item);
      };
      const row = db.prepare(`SELECT * FROM agent_queue_items WHERE session_id = ? AND status = 'queued' AND removed = 0
        ORDER BY ${QUEUE_ORDER} LIMIT 1`).get(sessionId);
      if (row) authorize?.(project(row));
      const currentRevision = verifyCurrent?.(row && project(row));
      if (!row) return null;
      const rows = rowsForSession(sessionId);
      if (rows.some(item => item.status === 'active' && item.thread_id !== currentThreadId)) {
        throw error('task-switch-isolation-required', 'The reported current Task does not match active queue work');
      }
      if (row.thread_id === currentThreadId) {
        if (rows.some(item => item.status === 'active')) {
          throw error('queue-work-active', 'Finish, park, or return the active follow-up before activating another');
        }
        const time = at();
        const activeExecutionRevision = currentRevision == null ? null : integer(currentRevision, 'activeExecutionRevision', 1);
        db.prepare(`UPDATE agent_queue_items SET status = 'active', blocker_json = NULL, active_execution_revision = ?,
          session_created_at = COALESCE(?, session_created_at), revision = revision + 1, updated_at = ? WHERE queue_item_id = ?`)
          .run(activeExecutionRevision, sessionCreatedAt, time, row.queue_item_id);
        audit(row, 'status-updated', actor, time, sessionId, { fromStatus: 'queued', status: 'active' });
        return remember(get(row.queue_item_id));
      }
      if (!successorSessionId || successorSessionId === sessionId || !object(taskSwitchVerified)
        || !['venuesDetached', 'grantsRevoked', 'freshAdmissionAuthorized'].every(key => taskSwitchVerified[key] === true)) {
        throw error('task-switch-isolation-required', 'Switching Tasks requires verified isolation and a distinct successor session');
      }
      id(successorSessionId, 'successorSessionId');
      if (rows.some(item => item.status === 'active')) {
        throw error('task-switch-isolation-required', 'Finish, park, or return active work before switching Tasks');
      }
      const successorCreatedAt = readSuccessorIncarnation?.(successorSessionId);
      if (readSuccessorIncarnation) assertUnusedSuccessor(successorSessionId, successorCreatedAt);
      for (const item of rows) authorize?.(project(item));
      const successor = authorizeSuccessor?.(successorSessionId, project(row), rows.map(project));
      const targetCreatedAt = successor?.sessionCreatedAt ?? successorCreatedAt ?? null;
      if (!readSuccessorIncarnation || targetCreatedAt !== (successorCreatedAt ?? null)) {
        assertUnusedSuccessor(successorSessionId, targetCreatedAt);
      }
      const activeExecutionRevision = successor == null ? null : integer(successor.executionRevision, 'activeExecutionRevision', 1);
      transfer(rows, successorSessionId, {
        machineId: successor?.machineId ?? machineId, sessionCreatedAt: targetCreatedAt,
        actor, reason: 'task-switch', activeId: row.queue_item_id, activeExecutionRevision, fresh: true,
      });
      const activation = remember(get(row.queue_item_id));
      if (hostClaimId) {
        const claim = db.prepare(`UPDATE agent_queue_host_claims SET committed = 1
          WHERE claim_id = ? AND source_session_id = ? AND successor_session_id = ?
            AND actor = ? AND idempotency_key = ? AND committed = 0`)
          .run(hostClaimId, sessionId, successorSessionId, actor, idempotencyKey);
        const saved = db.prepare(`UPDATE agent_queue_next_requests SET host_claim_id = ?
          WHERE session_id = ? AND actor = ? AND idempotency_key = ?`)
          .run(hostClaimId, sessionId, actor, idempotencyKey);
        if (!claim.changes || !saved.changes) throw error('queue-admission-pending', 'The Host reservation could not be committed');
      }
      return activation;
    });
  }
  function handoffToSuccessor({ fromSessionId, toSessionId, machineId, actor, reason = null, authorize, verifyHandoff,
    authorizeReplay, idempotencyKey = null, sessionCreatedAt = null, operatorOverride = false }) {
    id(fromSessionId, 'fromSessionId');
    id(toSessionId, 'toSessionId');
    if (fromSessionId === toSessionId) throw invalid('A handoff requires a distinct successor session');
    if (machineId != null) id(machineId, 'machineId');
    actor = text(actor, 'actor', 1024);
    if (reason !== null) reason = text(reason, 'reason', 500);
    if (typeof operatorOverride !== 'boolean') throw invalid('operatorOverride must be a boolean');
    const replayReceipt = receipt('handoff', fromSessionId, actor, idempotencyKey,
      { toSessionId, reason, ...(operatorOverride ? { operatorOverride } : {}) });
    const summarize = (count, activeItemId = null) => ({
      fromSessionId, toSessionId, transferredCount: count, activeItemId, idempotencyKey,
    });
    return transaction(() => {
      const prior = replayReceipt.lookup();
      if (prior) {
        const oldItems = prior.result.items;
        const result = Array.isArray(oldItems)
          ? summarize(oldItems.length, oldItems.find(item => item.status === 'active')?.queueItemId)
          : prior.result;
        authorizeReplay?.(result);
        return result;
      }
      const rows = rowsForSession(fromSessionId);
      for (const row of rows) authorize?.(project(row));
      verifyHandoff?.(rows.map(project));
      if (!operatorOverride && rows.some(row => row.assignment_mode === 'dedicated'
        && rows.some(other => other.thread_id !== row.thread_id))) {
        throw error('dedicated-agent-required', 'The incoming queue contains work for an exclusive agent session');
      }
      transfer(rows, toSessionId, { machineId, sessionCreatedAt, actor, reason, operatorOverride });
      const activeId = rows.find(row => row.status === 'active')?.queue_item_id;
      if (activeId) {
        recordSessionStart(toSessionId, sessionCreatedAt);
      }
      return replayReceipt.remember(summarize(rows.length, activeId));
    });
  }
  function reclaimOrphaned({ sessionId, actor, reason = null, machineId, authorize, onReturnedScopes,
    sessionCreatedAt = null, staleOnly = false }) {
    actor = text(actor, 'actor', 1024);
    if (reason !== null) reason = text(reason, 'reason', 500);
    if (machineId != null) id(machineId, 'machineId');
    const scopes = new Map();
    const result = transaction(() => {
      const stale = row => sessionCreatedAt !== null && row.session_created_at !== null
        && row.session_created_at !== sessionCreatedAt;
      const rows = rowsForSession(sessionId).filter(row => !staleOnly || stale(row));
      for (const row of rows) authorize?.(project(row));
      const time = at();
      const write = db.prepare(`UPDATE agent_queue_items SET status = 'returned', session_id = NULL,
        machine_id = COALESCE(?, machine_id), reason = ?, active_execution_revision = NULL, session_created_at = NULL,
        revision = revision + 1, updated_at = ? WHERE queue_item_id = ?`);
      for (const row of rows) {
        const returnMachine = stale(row) ? row.machine_id : machineId ?? row.machine_id;
        write.run(returnMachine, reason ?? row.reason, time, row.queue_item_id);
        audit(row, 'orphaned-returned', actor, time, null, { fromStatus: row.status, reason });
        if (onReturnedScopes) {
          const scope = { owner: row.owner, machineId: returnMachine };
          scopes.set(JSON.stringify([scope.owner, scope.machineId]), scope);
        }
      }
      return { sessionId, reclaimedCount: rows.length, returnedItemIds: rows.slice(0, MAX_RETURNED_ITEM_IDS).map(row => row.queue_item_id),
        returnedItemIdsTruncated: rows.length > MAX_RETURNED_ITEM_IDS };
    });
    onReturnedScopes?.([...scopes.values()]);
    return result;
  }
  function remove({ queueItemId, expectedRevision, actor, reason = null, authorize }) {
    actor = text(actor, 'actor', 1024);
    if (reason !== null) reason = text(reason, 'reason', 500);
    return transaction(() => {
      const row = checkedRow(queueItemId, expectedRevision, authorize);
      if (row.status === 'active') throw error('invalid-state', 'Park, return, or complete active work before removing it');
      const time = at();
      db.prepare(`UPDATE agent_queue_items SET removed = 1, active_execution_revision = NULL, revision = revision + 1, updated_at = ?
        WHERE queue_item_id = ?`).run(time, queueItemId);
      audit(row, 'removed', actor, time, null, { reason });
      return { queueItemId, removed: true, revision: row.revision + 1 };
    });
  }
  function listEvents(queueItemId, { limit = AUDIT_LIMIT } = {}) {
    return db.prepare('SELECT * FROM agent_queue_events WHERE queue_item_id = ? ORDER BY event_id DESC LIMIT ?')
      .all(id(queueItemId, 'queueItemId'), integer(limit, 'limit', 1, AUDIT_LIMIT)).map(row => ({
        eventId: row.event_id, queueItemId: row.queue_item_id, eventType: row.event_type,
        fromSessionId: row.from_session_id, toSessionId: row.to_session_id, actor: row.actor,
        detail: decode(row.detail_json), createdAt: row.created_at,
      }));
  }
  return {
    bindWriterLease,
    dbPath, enqueue, get, list, listUnassigned: ({ owner, limit } = {}) => list({ owner, status: 'returned', limit }),
    hasNonterminalItems: sessionId => Boolean(db.prepare(`SELECT 1 FROM agent_queue_items WHERE session_id = ? AND ${LIVE_SQL} LIMIT 1`)
      .get(id(sessionId, 'sessionId'))),
    hasStaleBindings: (sessionId, createdAt) => Boolean(db.prepare(`SELECT 1 FROM agent_queue_items
      WHERE session_id = ? AND ${LIVE_SQL} AND session_created_at <> ? LIMIT 1`).get(id(sessionId, 'sessionId'), createdAt)),
    listBoundSessionIds: () => db.prepare(`SELECT DISTINCT session_id FROM agent_queue_items WHERE ${LIVE_SQL}
      AND session_id IS NOT NULL ORDER BY session_id`).all().map(row => row.session_id),
    recordHostClaim, getHostClaim, deferHostClaim, acknowledgeHostClaim,
    listDueHostClaims: () => db.prepare(`SELECT * FROM agent_queue_host_claims WHERE retry_at <= ?
      ORDER BY retry_at, claim_id LIMIT 8`).all(at()).map(projectHostClaim),
    reorder, reassign, updateStatus, remove, next, handoffToSuccessor, reclaimOrphaned, listEvents,
    snapshot: destination => snapshot(db, destination),
    close: () => db.close(),
  };
}
