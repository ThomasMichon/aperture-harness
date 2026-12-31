import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, copyFileSync, lstatSync, mkdirSync, mkdtempSync, openSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { isSafeMetadataIdentifier, scrubSessionExcerpt } from '../excerpt-scrubber.mjs';
import { assertSafeDatabasePaths, FORUM_MODES, makeSnapshotStagingPrivate, secureWindowsDatabasePaths, writeDatabaseSnapshot } from './forum-store.mjs';
import { withExistingCompanionReader } from './sqlite-companion-reader.mjs';

export const ROUTING_INTAKE_SCHEMA_VERSION = 1;
export const ROUTE_KINDS = Object.freeze(new Set(['instant_answer', 'new_task', 'continue_task']));
export const INTAKE_STATUSES = Object.freeze(new Set([
  'submitted', 'routing', 'awaiting_approval', 'approved', 'overridden', 'auto_routed', 'dispatched', 'answered', 'dismissed',
]));
export const SOURCE_KINDS = Object.freeze(new Set(['operator', 'routine', 'monitor', 'webhook']));
export const ASSIGNMENT_MODES = Object.freeze(new Set(['dedicated', 'queued']));
export const DECISION_VERDICTS = Object.freeze(new Set(['approved', 'overridden', 'dismissed']));
export const APPROVAL_MODES = Object.freeze(new Set(['require_approval', 'auto_route']));

export class RoutingIntakeError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const makeError = (code, message) => new RoutingIntakeError(code, message);
const invalid = message => makeError('invalid-input', message);
const SAFE_ID = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const MAX_MESSAGE = 16_000;
const MAX_PAGE = 500;
const MAX_ITEM_PAGE = 40;
const MAX_EXPORT = 2000;
const READY = new Set(['approved', 'overridden', 'auto_routed']);
const INPUT_TYPES = new Set(['reply', 'steer']);
const STOP_WORDS = new Set('a an and are as at be can do does for from how i in is it of on or please should that the this to was what when where which who why will with would you'.split(' '));
const BUILD = /\b(?:implement|build|fix|refactor|create|deploy|add)\b/iu;
const PLAN = /\b(?:design|spec|specification|architecture|plan)\b/iu;
const STEER = /\b(?:change|instead|stop|pivot|override)\b/iu;
const QUESTION = /^(?:what|why|how|where|when|is|does|can)\b/iu;

const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const probability = value => Number.isFinite(value) && value >= 0 && value <= 1;
const redactPaths = text => text
  .replace(/(^|[\s"'`(=\[{,;]|(?<!\bhttps?):)(?:\\+[^\\/\s"']+\\+|\/+[^/\s"']+\/)(?:(?![ \t]https?:\/\/)[^\r\n"'`{}[\],;])+/giu, '$1[REDACTED_PATH]')
  .replace(/\b[a-z]:[\\/](?:(?![ \t]https?:\/\/)[^\r\n"'`{}[\],;])+/giu, '[REDACTED_PATH]');
function scrub(value, limit) {
  const clean = scrubSessionExcerpt(value, 65_536, { redactEmail: true }).text;
  return clean == null ? null : redactPaths(clean).replace(/\p{Cc}/gu, ' ').slice(0, limit);
}
const datasetId = value => isSafeMetadataIdentifier(value) && !/[\/@]/u.test(value) ? value : null;
const json = value => value == null ? null : JSON.stringify(value);
const parse = value => value == null ? null : JSON.parse(value);
const fingerprint = value => createHash('sha256').update(JSON.stringify(value, (_key, item) => isObject(item)
  ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item)).digest('hex');

export function isIntakeRouterDecision(decision, candidates) {
  return isObject(decision) && ROUTE_KINDS.has(decision.routeKind) && probability(decision.confidence)
    && typeof decision.rationale === 'string' && Boolean(decision.rationale.trim()) && decision.rationale.length <= 1000
    && (decision.proposedMode == null || FORUM_MODES.has(decision.proposedMode))
    && (decision.proposedAssignmentMode == null || ASSIGNMENT_MODES.has(decision.proposedAssignmentMode))
    && (decision.routeKind === 'continue_task' ? candidates.some(candidate => candidate.threadId === decision.targetThreadId)
      : decision.targetThreadId == null);
}

function boundedText(value, label, max, optional = false) {
  if (value == null && optional) return null;
  if (typeof value !== 'string' || value.length > max || (!value.trim() && !optional) || value.includes('\0')) {
    throw invalid(`${label} must be ${optional ? 'a string' : 'a non-empty string'} of at most ${max} characters`);
  }
  return value.trim() || null;
}

function id(value, label) {
  const clean = boundedText(value, label, 128);
  if (!SAFE_ID.test(clean)) throw invalid(`${label} must be an identifier`);
  return clean;
}

function enumValue(set, value, label) {
  if (!set.has(value)) throw invalid(`Invalid ${label}`);
  return value;
}

function normalizeRequirements(input) {
  if (!isObject(input) || JSON.stringify(input).length > MAX_MESSAGE) throw invalid('requirements must be a bounded object');
  const requirements = { ...input };
  for (const field of ['dedicatedAgent', 'requireApproval']) {
    if (Object.hasOwn(requirements, field) && typeof requirements[field] !== 'boolean') throw invalid(`${field} must be boolean`);
  }
  if (Object.hasOwn(requirements, 'requiredSpecialty')) {
    if (!Array.isArray(requirements.requiredSpecialty) || requirements.requiredSpecialty.length > 32) {
      throw invalid('requiredSpecialty must be an array of up to 32 names');
    }
    requirements.requiredSpecialty = [...new Set(requirements.requiredSpecialty.map(name => boundedText(name, 'specialty', 128)))].sort();
  }
  if (Object.hasOwn(requirements, 'exitCriteria') && (!Array.isArray(requirements.exitCriteria) || requirements.exitCriteria.length > 32)) {
    throw invalid('exitCriteria must be an array of up to 32 criteria');
  }
  if (Object.hasOwn(requirements, 'targetThreadId')) requirements.targetThreadId = id(requirements.targetThreadId, 'targetThreadId');
  if (Object.hasOwn(requirements, 'mode')) enumValue(FORUM_MODES, requirements.mode, 'mode');
  if (Object.hasOwn(requirements, 'priority') && !Number.isFinite(requirements.priority)) throw invalid('priority must be a finite number');
  return requirements;
}

function hasWorkRequirements(requirements) {
  return Boolean(requirements.dedicatedAgent || requirements.exitCriteria?.length || requirements.mode
    || requirements.requiredSpecialty?.length || requirements.priority != null || requirements.targetThreadId);
}

function tokens(text) {
  return new Set((text.toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).filter(word => !STOP_WORDS.has(word)));
}

function overlap(query, thread) {
  const context = tokens([thread.title, thread.recentSummary ?? thread.summary ?? thread.metadata?.summary,
    ...(Array.isArray(thread.tags ?? thread.metadata?.tags) ? (thread.tags ?? thread.metadata.tags) : [])].join(' ').slice(0, MAX_MESSAGE));
  if (!query.size || !context.size) return 0;
  let matches = 0;
  for (const token of query) if (context.has(token)) matches++;
  return matches / Math.sqrt(query.size * context.size);
}

const namedThreadId = message => /\bthread:([a-z0-9][a-z0-9._:-]{0,127})(?![a-z0-9._:-])/iu.exec(message)?.[1].replace(/[.:]+$/u, '') ?? null;
export const referencedIntakeThreadId = message => typeof message === 'string'
  ? namedThreadId(message) ?? (SAFE_ID.test(message.trim()) ? message.trim() : null) : null;

export function proposeRoute({ message, title = null, sourceKind = 'operator', requirements = {}, openThreads = [], router } = {}) {
  message = boundedText(message, 'message', MAX_MESSAGE);
  title = boundedText(title, 'title', 256, true);
  enumValue(SOURCE_KINDS, sourceKind, 'sourceKind');
  requirements = normalizeRequirements(requirements);
  const intent = `${title ?? ''} ${message}`.trim();
  const query = tokens(intent);
  const explicitId = referencedIntakeThreadId(message);
  const threads = openThreads.filter(thread => thread && SAFE_ID.test(thread.threadId ?? ''));
  const explicit = threads.find(thread => thread.threadId === explicitId);
  const candidates = threads.filter(thread => thread === explicit || !['archived', 'resolved'].includes(thread.conversationStatus ?? thread.status))
    .map(thread => ({ threadId: thread.threadId, title: scrub(thread.title, 256) ?? '', score: overlap(query, thread) }))
    .filter(candidate => candidate.score > 0 || candidate.threadId === explicit?.threadId)
    .sort((a, b) => b.score - a.score || (a.threadId < b.threadId ? -1 : Number(a.threadId > b.threadId)))
    .slice(0, 5);
  const top = candidates[0];
  const features = {
    messageLength: message.length, hasQuestionMark: message.includes('?'), candidateCount: candidates.length,
    topLexicalOverlap: top?.score ?? 0, sourceKind,
    explicitRequirements: {
      dedicatedAgent: requirements.dedicatedAgent === true, requiredSpecialtyCount: requirements.requiredSpecialty?.length ?? 0,
      exitCriteriaCount: requirements.exitCriteria?.length ?? 0, requireApproval: requirements.requireApproval === true,
      hasTargetThread: Boolean(requirements.targetThreadId), mode: requirements.mode ?? null, priority: requirements.priority ?? null,
    },
  };
  const threadMode = target => threads.find(thread => thread.threadId === target)?.mode;
  function route(routeKind, confidence, rationale, {
    targetThreadId = null, mode, assignmentMode, engineVersion = 'deterministic-v1',
  } = {}) {
    const newTask = routeKind === 'new_task';
    const proposedMode = newTask
      ? requirements.mode ?? mode ?? (BUILD.test(intent) ? 'Autopilot' : PLAN.test(intent) ? 'Plan' : 'Discuss')
      : routeKind === 'continue_task' ? threadMode(targetThreadId) ?? mode ?? null : null;
    return {
      routeKind, confidence, rationale, engineVersion, proposedMode, proposedPriority: requirements.priority ?? null,
      proposedAssignmentMode: newTask
        ? requirements.dedicatedAgent || proposedMode === 'Autopilot' || message.length > 1000 ? 'dedicated' : assignmentMode ?? 'queued'
        : assignmentMode ?? null,
      proposedSessionId: null, targetThreadId,
      inputType: routeKind === 'continue_task' ? STEER.test(intent) ? 'steer' : 'reply' : null,
      candidates, features,
    };
  }
  const automated = sourceKind !== 'operator';
  if (requirements.targetThreadId) {
    return route('continue_task', 0.98, 'The source specified a target thread.', { targetThreadId: requirements.targetThreadId });
  }
  if (automated && (requirements.exitCriteria?.length || requirements.dedicatedAgent)) {
    return route('new_task', 0.95, 'The source specified work requirements.', { mode: 'Autopilot', assignmentMode: 'dedicated' });
  }
  if (explicit || namedThreadId(message)) {
    return route('continue_task', 0.95, 'The message names a target thread.', { targetThreadId: explicitId });
  }

  function fallback() {
    if (top?.score >= 0.45) {
      return route('continue_task', 0.75 + 0.2 * top.score, 'The message overlaps with an existing thread.', { targetThreadId: top.threadId });
    }
    if (message.length <= 240 && (features.hasQuestionMark || QUESTION.test(message)) && !BUILD.test(intent)
      && !hasWorkRequirements(requirements)) {
      return route('instant_answer', 0.78, 'The message is a short question with no work requirements.');
    }
    return route('new_task', BUILD.test(intent) ? 0.9 : 0.7, 'The message does not match an existing thread or a direct question.');
  }

  function fromRouter(decision) {
    if (!isIntakeRouterDecision(decision, candidates)
      || (decision.routeKind === 'instant_answer' && hasWorkRequirements(requirements))) return fallback();
    return route(decision.routeKind, decision.confidence, scrub(decision.rationale, 1000), {
      targetThreadId: decision.targetThreadId, mode: decision.proposedMode, assignmentMode: decision.proposedAssignmentMode,
      engineVersion: 'router-v1',
    });
  }

  if (typeof router?.route !== 'function') return fallback();
  try {
    const decision = router.route({
      message: scrub(message, 6000), title: scrub(title, 256), sourceKind,
      requirements: features.explicitRequirements, candidates, stateless: true, transcript: [],
    });
    return typeof decision?.then === 'function' ? Promise.resolve(decision).then(fromRouter, fallback) : fromRouter(decision);
  } catch {
    return fallback();
  }
}

function snapshot(db, destination) {
  return writeDatabaseSnapshot(db, destination, { error: makeError, stagingPrefix: '.intake-' });
}

export function snapshotRoutingIntakeDatabase(source, destination) {
  const path = resolve(source);
  assertSafeDatabasePaths(path, makeError);
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    checkSchema(db, { required: true });
    return snapshot(db, destination);
  } finally {
    db.close();
  }
}

function checkSchema(db, { required = false } = {}) {
  const hasMeta = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'intake_meta'").get();
  const version = hasMeta && db.prepare("SELECT value FROM intake_meta WHERE key = 'schemaVersion'").get();
  if ((required || version) && version?.value !== String(ROUTING_INTAKE_SCHEMA_VERSION)) {
    const label = /^\d{1,16}$/u.test(version?.value) ? version.value : '(invalid)';
    throw makeError('unsupported-schema', `Unsupported routing intake schemaVersion ${label}`);
  }
}

function inspectOnDiskSchema(path) {
  const uri = pathToFileURL(path);
  uri.searchParams.set('immutable', '1');
  const reader = new DatabaseSync(uri, { readOnly: true });
  try { checkSchema(reader); } finally { reader.close(); }
  if (!statSync(`${path}-wal`, { throwIfNoEntry: false })?.size) return;

  // An immutable reader ignores the WAL. Inspect a private copy if it holds
  // commits, so SQLite cannot create a missing SHM or modify the original.
  const staging = mkdtempSync(join(dirname(path), '.intake-schema-'));
  try {
    makeSnapshotStagingPrivate(staging, makeError);
    const staged = join(staging, 'intake.sqlite');
    copyFileSync(path, staged);
    copyFileSync(`${path}-wal`, `${staged}-wal`);
    const reader = new DatabaseSync(staged, { readOnly: true });
    try { checkSchema(reader); } finally { reader.close(); }
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

function prepareDatabasePath(path) {
  assertSafeDatabasePaths(path, makeError);
  const files = ['', '-wal', '-shm', '-journal'].map(suffix => `${path}${suffix}`);
  for (const file of files) {
    const stat = lstatSync(file, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1)) throw makeError('unsafe-path', 'Intake SQLite requires regular, unlinked storage files');
  }
  if (statSync(path, { throwIfNoEntry: false })) inspectOnDiskSchema(path);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  assertSafeDatabasePaths(path, makeError);
  secureWindowsDatabasePaths(path, makeError);
  if (process.platform !== 'win32') {
    if (!statSync(path, { throwIfNoEntry: false })) closeSync(openSync(path, 'ax', 0o600));
    for (const file of files) if (statSync(file, { throwIfNoEntry: false })) chmodSync(file, 0o600);
  }
}

const itemFromRow = row => row ? {
  intakeId: row.intake_id, owner: row.owner, sourceKind: row.source_kind, message: row.message, title: row.title,
  machineId: row.machine_id, machineScope: parse(row.machine_scope_json) ?? [],
  requirements: parse(row.requirements_json), status: row.status,
  proposedRoute: parse(row.proposed_route_json), finalRoute: parse(row.final_route_json), resultRef: parse(row.result_ref_json),
  idempotencyKey: row.idempotency_key, revision: row.revision, extra: parse(row.extra_json),
  autoRouted: row.auto_routed === 1, createdAt: row.created_at, updatedAt: row.updated_at,
} : null;

const decisionFromRow = row => ({
  decisionId: row.decision_id, intakeId: row.intake_id, owner: row.owner, sourceKind: row.source_kind,
  engineVersion: row.engine_version, messageExcerpt: row.message_excerpt, features: parse(row.features_json),
  proposedRouteKind: row.proposed_route_kind, proposedTargetThreadId: row.proposed_target_thread_id,
  proposedAssignmentMode: row.proposed_assignment_mode, proposedConfidence: row.proposed_confidence, verdict: row.verdict,
  chosenRouteKind: row.chosen_route_kind, chosenTargetThreadId: row.chosen_target_thread_id,
  chosenAssignmentMode: row.chosen_assignment_mode, feedback: row.feedback, autoRouted: row.auto_routed === 1, createdAt: row.created_at,
});

const policyFromRow = row => ({
  routeKind: row.route_kind, approvalMode: row.approval_mode, minConfidence: row.min_confidence,
  updatedBy: row.updated_by, updatedAt: row.updated_at, revision: row.revision,
});

function boundedLimit(value, fallback, max) {
  if (value == null) return fallback;
  if (!Number.isSafeInteger(value) || value < 1) throw invalid('limit must be a positive integer');
  return Math.min(value, max);
}

function cursorRow(cursor) {
  if (cursor == null) return null;
  if (typeof cursor !== 'string' || !/^[1-9]\d{0,14}$/u.test(cursor)) throw invalid('Invalid intake pagination cursor');
  return Number(cursor);
}

function itemScope({ owner, authorizeItem }, conditions, args) {
  if (owner != null) { conditions.push('i.owner = ?'); args.push(owner); }
  if (authorizeItem) {
    conditions.push(`intake_can_read(i.owner, i.machine_id, i.machine_scope_json,
      i.requirements_json, i.proposed_route_json, i.final_route_json, i.result_ref_json) = 1`);
  }
}

function decisionFilters(options) {
  const conditions = [];
  const args = [];
  itemScope(options, conditions, args);
  if (options.routeKind != null) {
    conditions.push('d.proposed_route_kind = ?');
    args.push(enumValue(ROUTE_KINDS, options.routeKind, 'routeKind'));
  }
  if (options.verdict != null) {
    conditions.push('d.verdict = ?');
    args.push(enumValue(DECISION_VERDICTS, options.verdict, 'verdict'));
  }
  return { conditions, args };
}

function where(conditions) {
  return conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
}

const DECISION_ROWS = 'FROM routing_decisions d JOIN intake_items i ON i.intake_id = d.intake_id';

function listIntakeRows(options, readRows) {
  const conditions = [];
  const args = [];
  itemScope(options, conditions, args);
  if (options.status != null) { conditions.push('i.status = ?'); args.push(enumValue(INTAKE_STATUSES, options.status, 'status')); }
  if (options.sourceKind != null) { conditions.push('i.source_kind = ?'); args.push(enumValue(SOURCE_KINDS, options.sourceKind, 'sourceKind')); }
  const cursor = cursorRow(options.cursor);
  if (cursor) { conditions.push('i.rowid < ?'); args.push(cursor); }
  const limit = boundedLimit(options.limit, 25, MAX_ITEM_PAGE);
  const rows = readRows(options, `SELECT i.rowid AS cursor, i.* FROM intake_items i ${where(conditions)} ORDER BY i.rowid DESC LIMIT ?`, [...args, limit + 1]);
  return { items: rows.slice(0, limit).map(itemFromRow), nextCursor: rows.length > limit ? String(rows[limit - 1].cursor) : null };
}

export function withRoutingIntakeReader(source, read) {
  return withExistingCompanionReader(source, db => {
    if (db) checkSchema(db, { required: true });
    return read(db && {
      listIntake: ({ cursor, limit } = {}) => listIntakeRows({ cursor, limit }, (_options, sql, args) => db.prepare(sql).all(...args)),
    });
  }, makeError, 'intake-unavailable');
}

export function openRoutingIntakeStore(dbPath = ':memory:', {
  now = () => Date.now(),
  withWriterLease: writerLease,
} = {}) {
  const unguardedTransaction = fn => fn(() => {});
  let withWriterLease = unguardedTransaction;
  function bindWriterLease(guard) {
    if (typeof guard !== 'function') throw new TypeError('Routing intake writer lease guard must be a function');
    if (withWriterLease !== unguardedTransaction && withWriterLease !== guard) {
      throw makeError('conflict', 'Routing intake store is already bound to another Gateway writer lease');
    }
    withWriterLease = guard;
  }
  if (writerLease !== undefined) bindWriterLease(writerLease);

  if (dbPath !== ':memory:') {
    dbPath = resolve(dbPath);
    prepareDatabasePath(dbPath);
  }
  const db = new DatabaseSync(dbPath);
  const nowIso = () => new Date(now()).toISOString();
  try {
    checkSchema(db);
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      BEGIN IMMEDIATE;
      CREATE TABLE IF NOT EXISTS intake_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS intake_items (
        intake_id TEXT PRIMARY KEY, owner TEXT NOT NULL, source_kind TEXT NOT NULL, message TEXT NOT NULL,
        title TEXT, machine_id TEXT, machine_scope_json TEXT NOT NULL DEFAULT '[]', requirements_json TEXT NOT NULL, status TEXT NOT NULL,
        proposed_route_json TEXT, final_route_json TEXT, result_ref_json TEXT, idempotency_key TEXT,
        revision INTEGER NOT NULL DEFAULT 1, extra_json TEXT, auto_routed INTEGER NOT NULL DEFAULT 0, submission_hash TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE UNIQUE INDEX IF NOT EXISTS intake_owner_key ON intake_items (owner, idempotency_key) WHERE idempotency_key IS NOT NULL;
      CREATE INDEX IF NOT EXISTS intake_owner_status ON intake_items (owner, status);
      CREATE INDEX IF NOT EXISTS intake_created_task ON intake_items (json_extract(result_ref_json, '$.threadId'))
        WHERE json_extract(final_route_json, '$.routeKind') = 'new_task';
      CREATE TABLE IF NOT EXISTS routing_decisions (
        decision_id TEXT PRIMARY KEY, intake_id TEXT NOT NULL REFERENCES intake_items(intake_id),
        owner TEXT NOT NULL, source_kind TEXT NOT NULL, engine_version TEXT NOT NULL, message_excerpt TEXT NOT NULL,
        features_json TEXT NOT NULL, proposed_route_kind TEXT NOT NULL, proposed_target_thread_id TEXT,
        proposed_assignment_mode TEXT, proposed_confidence REAL NOT NULL, verdict TEXT NOT NULL,
        chosen_route_kind TEXT, chosen_target_thread_id TEXT, chosen_assignment_mode TEXT,
        feedback TEXT, created_at TEXT NOT NULL, auto_routed INTEGER NOT NULL DEFAULT 0,
        replay_key TEXT, request_hash TEXT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS intake_decision_key ON routing_decisions (intake_id, replay_key) WHERE replay_key IS NOT NULL;
      CREATE TABLE IF NOT EXISTS intake_answer_replays (
        intake_id TEXT PRIMARY KEY REFERENCES intake_items(intake_id), replay_key TEXT NOT NULL, request_hash TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS routing_policy (
        route_kind TEXT PRIMARY KEY, approval_mode TEXT NOT NULL, min_confidence REAL NOT NULL DEFAULT 0.9,
        updated_by TEXT, updated_at TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1
      );
    `);
    if (!db.prepare("SELECT 1 FROM pragma_table_info('intake_items') WHERE name = 'machine_scope_json'").get()) {
      db.exec("ALTER TABLE intake_items ADD COLUMN machine_scope_json TEXT NOT NULL DEFAULT '[]'");
    }
    db.prepare("INSERT OR IGNORE INTO intake_meta VALUES ('schemaVersion', ?)").run(String(ROUTING_INTAKE_SCHEMA_VERSION));
    const insertPolicy = db.prepare("INSERT OR IGNORE INTO routing_policy (route_kind, approval_mode, updated_at) VALUES (?, 'require_approval', ?)");
    for (const routeKind of ROUTE_KINDS) insertPolicy.run(routeKind, nowIso());
    db.exec('COMMIT');
  } catch (error) {
    db.close();
    throw error;
  }

  let canReadItem;
  db.function('intake_can_read', { directOnly: true }, (owner, machineId, machineScope, requirements, proposal, final, result) =>
    Number(Boolean(canReadItem?.({ owner, machineId, machineScope: parse(machineScope), requirements: parse(requirements),
      proposedRoute: parse(proposal), finalRoute: parse(final), resultRef: parse(result) }))));

  // Authorize in SQL, before pagination or aggregation can expose another scope.
  function readRows(options, sql, args) {
    const previous = canReadItem;
    canReadItem = options.authorizeItem;
    try { return db.prepare(sql).all(...args); }
    finally { canReadItem = previous; }
  }

  function machineBinding(item, binding) {
    const primary = item.machineId ?? binding?.machineId ?? null;
    const machineId = primary === null ? null : id(primary, 'machineId').toLowerCase();
    const machineScope = [...new Set([...(item.machineScope ?? []), ...(binding?.machineScope ?? []), machineId]
      .filter(Boolean).map(machine => id(machine, 'machineId').toLowerCase()))].sort();
    return [machineId, json(machineScope)];
  }

  function transaction(write) {
    return withWriterLease(assertWritable => {
      db.exec('BEGIN IMMEDIATE');
      try {
        assertWritable();
        const result = write();
        assertWritable();
        db.exec('COMMIT');
        return result;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    });
  }

  function getIntake(intakeId) {
    return itemFromRow(db.prepare('SELECT * FROM intake_items WHERE intake_id = ?').get(id(intakeId, 'intakeId')));
  }

  function taskIntakes(threadId) {
    return db.prepare(`SELECT * FROM intake_items
      WHERE json_extract(result_ref_json, '$.threadId') = ?
        AND json_extract(final_route_json, '$.routeKind') = 'new_task'
      ORDER BY (COALESCE(json_extract(requirements_json, '$.dedicatedAgent'), 0) = 1
        OR json_extract(final_route_json, '$.proposedAssignmentMode') = 'dedicated') DESC, created_at, intake_id`).iterate(id(threadId, 'threadId'));
  }

  function getTaskIntake(threadId) {
    for (const row of taskIntakes(threadId)) return itemFromRow(row);
    return null;
  }

  function listTaskIntakes(threadId) {
    return Array.from(taskIntakes(threadId), itemFromRow);
  }

  function requireItem(intakeId) {
    const item = getIntake(intakeId);
    if (!item) throw makeError('not-found', 'Intake item not found');
    return item;
  }

  function checkRevision(current, expected) {
    if (!Number.isSafeInteger(expected) || expected < 1) throw invalid('expectedRevision must be a positive integer');
    if (current.revision !== expected) throw makeError('revision-conflict', `Expected revision ${expected}, found ${current.revision}`);
  }

  function recordDecision(item, { verdict, chosen, feedback = null, replayKey = null,
    requestHash = null, autoRouted = false, createdAt }) {
    const proposed = item.proposedRoute;
    db.prepare(`
      INSERT INTO routing_decisions (decision_id, intake_id, owner, source_kind, engine_version, message_excerpt, features_json,
        proposed_route_kind, proposed_target_thread_id, proposed_assignment_mode, proposed_confidence, verdict, chosen_route_kind,
        chosen_target_thread_id, chosen_assignment_mode, feedback, created_at, auto_routed, replay_key, request_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(`decision-${randomUUID()}`, item.intakeId, datasetId(item.owner) ?? '[REDACTED]', item.sourceKind,
      proposed.engineVersion, scrub(item.message, 500) ?? '', json(proposed.features), proposed.routeKind,
      datasetId(proposed.targetThreadId), proposed.proposedAssignmentMode, proposed.confidence, verdict, chosen?.routeKind ?? null,
      datasetId(chosen?.targetThreadId), chosen?.proposedAssignmentMode ?? null, scrub(feedback, 1000), createdAt,
      Number(autoRouted), replayKey, requestHash);
  }

  async function submitIntake({ owner, sourceKind = 'operator', message, title, machineId, requirements = {},
    openThreads, router, idempotencyKey, extra, answerText, beforeCommit, authorizeReplay } = {}) {
    owner = boundedText(owner, 'owner', 256);
    enumValue(SOURCE_KINDS, sourceKind, 'sourceKind');
    message = boundedText(message, 'message', MAX_MESSAGE);
    title = boundedText(title, 'title', 256, true);
    machineId = machineId == null ? null : id(machineId, 'machineId').toLowerCase();
    requirements = normalizeRequirements(requirements);
    extra = extra ?? null;
    if (extra !== null && (!isObject(extra) || JSON.stringify(extra).length > MAX_MESSAGE)) throw invalid('extra must be a bounded object');
    answerText = boundedText(answerText, 'answerText', MAX_MESSAGE, true);
    idempotencyKey = idempotencyKey == null ? null : boundedText(idempotencyKey, 'idempotencyKey', 256);
    const submissionHash = idempotencyKey && fingerprint({ sourceKind, message, title, machineId, requirements, extra, answerText });
    function replay() {
      if (!idempotencyKey) return null;
      const prior = db.prepare('SELECT * FROM intake_items WHERE owner = ? AND idempotency_key = ?').get(owner, idempotencyKey);
      if (!prior) return null;
      const item = itemFromRow(prior);
      authorizeReplay?.(item);
      if (prior.submission_hash !== submissionHash) {
        throw makeError('idempotency-conflict', 'This submission key already belongs to a different request');
      }
      return item;
    }
    const prior = replay();
    if (prior) return prior;
    const proposedRoute = await proposeRoute({ message, title, sourceKind, requirements, openThreads, router });
    return transaction(() => {
      const existing = replay();
      if (existing) return existing;
      const pending = { owner, machineId, requirements, proposedRoute };
      const [boundMachine, machineScope] = machineBinding(pending, beforeCommit?.(proposedRoute, pending));
      const policy = db.prepare('SELECT * FROM routing_policy WHERE route_kind = ?').get(proposedRoute.routeKind);
      const autoRouted = policy.approval_mode === 'auto_route' && proposedRoute.confidence >= policy.min_confidence && !requirements.requireApproval;
      if (answerText && !(autoRouted && proposedRoute.routeKind === 'instant_answer')) {
        throw invalid('Submission answerText requires an automatic instant answer route');
      }
      const resultRef = autoRouted && proposedRoute.routeKind === 'instant_answer' ? { staysOutsideTasks: true, answerText } : null;
      const intakeId = `intake-${randomUUID()}`;
      const createdAt = nowIso();
      const status = autoRouted ? 'auto_routed' : 'awaiting_approval';
      db.prepare(`
        INSERT INTO intake_items (intake_id, owner, source_kind, message, title, machine_id, machine_scope_json, requirements_json, status,
          proposed_route_json, final_route_json, result_ref_json, idempotency_key, extra_json, auto_routed, submission_hash, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(intakeId, owner, sourceKind, message, title, boundMachine, machineScope, json(requirements), status, json(proposedRoute),
        autoRouted ? json(proposedRoute) : null, json(resultRef), idempotencyKey, json(extra), Number(autoRouted), submissionHash, createdAt, createdAt);
      const item = getIntake(intakeId);
      if (autoRouted) recordDecision(item, { verdict: 'approved', chosen: proposedRoute, autoRouted, createdAt });
      return item;
    });
  }

  function listIntake(options = {}) {
    return listIntakeRows(options, readRows);
  }

  function decideIntake({ intakeId, actorPrincipal, expectedRevision, verdict, overrideRoute = null, feedback, answerText,
    idempotencyKey, beforeCommit } = {}) {
    actorPrincipal = boundedText(actorPrincipal, 'actorPrincipal', 256);
    enumValue(DECISION_VERDICTS, verdict, 'verdict');
    if (verdict === 'overridden' ? !isObject(overrideRoute) : overrideRoute !== null) throw invalid('Provide overrideRoute only for an override');
    feedback = boundedText(feedback, 'feedback', 1000, true);
    answerText = boundedText(answerText, 'answerText', MAX_MESSAGE, true);
    idempotencyKey = idempotencyKey == null ? null : boundedText(idempotencyKey, 'idempotencyKey', 256);
    const replayKey = idempotencyKey && fingerprint([actorPrincipal, idempotencyKey]);
    const requestHash = replayKey && fingerprint({ expectedRevision, verdict, overrideRoute, feedback, answerText });
    return transaction(() => {
      const item = requireItem(intakeId);
      if (replayKey) {
        const prior = db.prepare('SELECT request_hash FROM routing_decisions WHERE intake_id = ? AND replay_key = ?').get(item.intakeId, replayKey);
        if (prior) {
          if (prior.request_hash !== requestHash) throw makeError('idempotency-conflict', 'This decision key already belongs to a different request');
          return item;
        }
      }
      checkRevision(item, expectedRevision);
      if (item.status !== 'awaiting_approval') throw makeError('invalid-status', 'Only items awaiting approval can be decided');
      const chosen = verdict === 'dismissed' ? null : verdict === 'approved' ? item.proposedRoute : overrideProposal(item, overrideRoute);
      if (answerText && chosen?.routeKind !== 'instant_answer') throw invalid('answerText requires an instant answer route');
      const [boundMachine, machineScope] = machineBinding(item, beforeCommit?.(chosen, item));
      const createdAt = nowIso();
      const resultRef = chosen?.routeKind === 'instant_answer' ? { staysOutsideTasks: true, answerText } : null;
      db.prepare(`UPDATE intake_items SET status = ?, final_route_json = ?, result_ref_json = ?, machine_id = ?,
        machine_scope_json = ?, revision = revision + 1, updated_at = ? WHERE intake_id = ?`)
        .run(answerText ? 'answered' : verdict, json(chosen), json(resultRef), boundMachine, machineScope, createdAt, item.intakeId);
      recordDecision(item, { verdict, chosen, feedback, replayKey, requestHash, createdAt });
      return getIntake(item.intakeId);
    });
  }

  function getDeliveryRetry({ intakeId, expectedRevision } = {}) {
    const item = requireItem(intakeId);
    const delivered = item.status === 'dispatched' && Boolean(item.resultRef?.threadId);
    // A retry can itself lose the response to the single dispatch revision.
    if (delivered && expectedRevision === item.revision - 1) return item;
    checkRevision(item, expectedRevision);
    if (!delivered && (!READY.has(item.status) || !item.finalRoute || item.finalRoute.routeKind === 'instant_answer'
      || item.resultRef?.threadId)) {
      throw makeError('invalid-status', 'The item has no committed Task route to deliver');
    }
    return item;
  }

  function markDispatched({ intakeId, expectedRevision, status, resultRef, binding } = {}) {
    if (!['dispatched', 'answered'].includes(status) || !isObject(resultRef)) throw invalid('Provide a dispatch status and resultRef');
    return transaction(() => {
      const item = requireItem(intakeId);
      if (item.status === status && fingerprint(item.resultRef) === fingerprint(resultRef)) return item;
      checkRevision(item, expectedRevision);
      if (!READY.has(item.status) || (status === 'answered') !== (item.finalRoute?.routeKind === 'instant_answer')) {
        throw makeError('invalid-status', 'The item has no committed route for this result');
      }
      const [boundMachine, machineScope] = machineBinding(item, binding);
      db.prepare(`UPDATE intake_items SET status = ?, result_ref_json = ?, machine_id = ?, machine_scope_json = ?,
        revision = revision + 1, updated_at = ? WHERE intake_id = ?`)
        .run(status, json(resultRef), boundMachine, machineScope, nowIso(), item.intakeId);
      return getIntake(item.intakeId);
    });
  }

  function completeInstantAnswer({ intakeId, expectedRevision, answerText, actorPrincipal, idempotencyKey, binding } = {}) {
    actorPrincipal = boundedText(actorPrincipal, 'actorPrincipal', 256);
    answerText = boundedText(answerText, 'answerText', MAX_MESSAGE);
    idempotencyKey = idempotencyKey == null ? null : boundedText(idempotencyKey, 'idempotencyKey', 256);
    const replayKey = idempotencyKey && fingerprint([actorPrincipal, idempotencyKey]);
    const requestHash = replayKey && fingerprint({ expectedRevision, answerText });
    return transaction(() => {
      const item = requireItem(intakeId);
      if (replayKey) {
        const prior = db.prepare('SELECT request_hash FROM intake_answer_replays WHERE intake_id = ? AND replay_key = ?')
          .get(item.intakeId, replayKey);
        if (prior) {
          if (prior.request_hash !== requestHash) throw makeError('idempotency-conflict', 'This answer key already belongs to a different request');
          return item;
        }
      }
      checkRevision(item, expectedRevision);
      if (!READY.has(item.status) || item.finalRoute?.routeKind !== 'instant_answer') {
        throw makeError('invalid-status', 'Only a committed instant answer can be completed');
      }
      const [boundMachine, machineScope] = machineBinding(item, binding);
      db.prepare(`UPDATE intake_items SET status = 'answered', result_ref_json = ?, machine_id = ?,
        machine_scope_json = ?, revision = revision + 1, updated_at = ? WHERE intake_id = ?`)
        .run(json({ staysOutsideTasks: true, answerText }), boundMachine, machineScope, nowIso(), item.intakeId);
      if (replayKey) db.prepare('INSERT INTO intake_answer_replays VALUES (?, ?, ?)').run(item.intakeId, replayKey, requestHash);
      return getIntake(item.intakeId);
    });
  }

  function listRoutingDecisions(options = {}) {
    const { conditions, args } = decisionFilters(options);
    const cursor = cursorRow(options.cursor);
    if (cursor) { conditions.push('d.rowid < ?'); args.push(cursor); }
    const limit = boundedLimit(options.limit, 50, MAX_PAGE);
    const rows = readRows(options, `SELECT d.rowid AS cursor, d.* ${DECISION_ROWS} ${where(conditions)} ORDER BY d.rowid DESC LIMIT ?`, [...args, limit + 1]);
    return { decisions: rows.slice(0, limit).map(decisionFromRow), nextCursor: rows.length > limit ? String(rows[limit - 1].cursor) : null };
  }

  function getTuningSummary(options = {}) {
    const { conditions, args } = decisionFilters(options);
    const counts = () => ({ totalDecisions: 0, approved: 0, overridden: 0, dismissed: 0, autoRouted: 0 });
    const summary = counts();
    const byProposedRoute = Object.fromEntries([...ROUTE_KINDS].map(kind => [kind, counts()]));
    const confusionMatrix = Object.fromEntries([...ROUTE_KINDS].map(kind => [kind, Object.fromEntries([...ROUTE_KINDS].map(chosen => [chosen, 0]))]));
    const engineVersions = {};
    for (const row of readRows(options, `SELECT d.proposed_route_kind AS proposed, d.chosen_route_kind AS chosen, d.verdict,
      d.engine_version AS engine, COUNT(*) AS count, SUM(d.auto_routed) AS automated ${DECISION_ROWS} ${where(conditions)}
      GROUP BY proposed, chosen, d.verdict, engine`, args)) {
      for (const group of [summary, byProposedRoute[row.proposed]]) {
        group.totalDecisions += row.count;
        group[row.verdict] += row.count;
        group.autoRouted += row.automated;
      }
      if (row.chosen) confusionMatrix[row.proposed][row.chosen] += row.count;
      engineVersions[row.engine] = (engineVersions[row.engine] ?? 0) + row.count;
    }
    const rates = counts => ({
      approvalRate: counts.totalDecisions ? counts.approved / counts.totalDecisions : 0,
      overrideRate: counts.totalDecisions ? counts.overridden / counts.totalDecisions : 0,
    });
    for (const group of Object.values(byProposedRoute)) Object.assign(group, rates(group));
    return { ...summary, ...rates(summary), byProposedRoute, confusionMatrix, engineVersions };
  }

  function exportTuningDataset(options = {}) {
    const { conditions, args } = decisionFilters(options);
    const limit = boundedLimit(options.limit, 1000, MAX_EXPORT);
    const decisions = readRows(options, `SELECT d.* ${DECISION_ROWS} ${where(conditions)} ORDER BY d.rowid DESC LIMIT ?`, [...args, limit]).map(decisionFromRow);
    return { schemaVersion: ROUTING_INTAKE_SCHEMA_VERSION, exportedAt: nowIso(), count: decisions.length, decisions };
  }

  function getPolicy() {
    return db.prepare('SELECT * FROM routing_policy ORDER BY route_kind').all().map(policyFromRow);
  }

  function setPolicy({ routeKind, approvalMode, minConfidence, actorPrincipal, expectedRevision } = {}) {
    enumValue(ROUTE_KINDS, routeKind, 'routeKind');
    enumValue(APPROVAL_MODES, approvalMode, 'approvalMode');
    if (minConfidence !== undefined && !probability(minConfidence)) throw invalid('minConfidence must be in [0, 1]');
    actorPrincipal = boundedText(actorPrincipal, 'actorPrincipal', 256);
    const select = db.prepare('SELECT * FROM routing_policy WHERE route_kind = ?');
    return transaction(() => {
      const current = select.get(routeKind);
      checkRevision(current, expectedRevision);
      db.prepare(`UPDATE routing_policy SET approval_mode = ?, min_confidence = ?, updated_by = ?, updated_at = ?, revision = revision + 1
        WHERE route_kind = ?`).run(approvalMode, minConfidence ?? current.min_confidence, actorPrincipal, nowIso(), routeKind);
      return policyFromRow(select.get(routeKind));
    });
  }

  return { dbPath, bindWriterLease, submitIntake, getIntake, getTaskIntake,
  listTaskIntakes, listIntake, decideIntake, getDeliveryRetry, markDispatched, completeInstantAnswer, listRoutingDecisions,
    getTuningSummary, exportTuningDataset, getPolicy, setPolicy, snapshot: destination => snapshot(db, destination),
    close: () => db.close() };
}

function overrideProposal(item, override) {
  const proposal = item.proposedRoute;
  const routeKind = enumValue(ROUTE_KINDS, override.routeKind, 'routeKind');
  const sameKind = routeKind === proposal.routeKind;
  const mode = override.proposedMode ?? override.mode ?? (sameKind ? proposal.proposedMode : null);
  const assignment = override.proposedAssignmentMode ?? override.assignmentMode ?? (sameKind ? proposal.proposedAssignmentMode : null);
  if (mode != null) enumValue(FORUM_MODES, mode, 'mode');
  if (assignment != null) enumValue(ASSIGNMENT_MODES, assignment, 'assignmentMode');
  if (assignment === 'queued' && item.requirements.dedicatedAgent && override.operatorOverride !== true) {
    throw makeError('requirements-conflict', 'A dedicated agent is required; set operatorOverride to use queued assignment');
  }
  const target = override.targetThreadId ?? (sameKind ? proposal.targetThreadId : null);
  if (routeKind !== 'continue_task' && target != null) throw invalid('Only continue_task accepts a targetThreadId');
  const targetThreadId = routeKind === 'continue_task' ? id(target, 'targetThreadId') : null;
  const inputType = override.inputType ?? (sameKind ? proposal.inputType : null);
  if (inputType != null && (routeKind !== 'continue_task' || !INPUT_TYPES.has(inputType))) throw invalid('Invalid inputType for the route');
  const priority = override.proposedPriority ?? override.priority ?? proposal.proposedPriority;
  if (priority != null && !Number.isFinite(priority)) throw invalid('priority must be a finite number');
  const proposedMode = routeKind === 'new_task' ? mode ?? item.requirements.mode ?? 'Discuss' : routeKind === 'continue_task' ? mode : null;
  return {
    ...proposal, routeKind, proposedMode, proposedPriority: priority,
    proposedAssignmentMode: routeKind === 'new_task'
      ? assignment ?? (item.requirements.dedicatedAgent || proposedMode === 'Autopilot' ? 'dedicated' : 'queued') : assignment,
    proposedSessionId: null, targetThreadId,
    inputType: routeKind === 'continue_task' ? inputType ?? (STEER.test(item.message) ? 'steer' : 'reply') : null,
    operatorOverride: override.operatorOverride === true,
  };
}
