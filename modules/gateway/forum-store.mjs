import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';

// Self-contained source-side excerpt scrubber aligned with Session Logging redaction rules
// (kept local inside modules/gateway/ so OCI Gateway/Bridge container images preserve full ESM import closure).
const EXCERPT_REDACT_PATTERNS = [
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/giu,
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat|sk|pk|xox[baprs])_[A-Za-z0-9_-]{8,}\b/gu,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gu,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gu,
  /(?:[A-Za-z]:\\(?:Users|home)\\[^\s"'`<>|]+|\/(?:Users|home)\/[^\s"'`<>|]+)/giu,
];

function scrubAttachmentExcerpt(rawText) {
  let text = String(rawText || '');
  let redacted = false;
  for (const re of EXCERPT_REDACT_PATTERNS) {
    const next = text.replace(re, '[REDACTED]');
    if (next !== text) {
      redacted = true;
      text = next;
    }
  }
  return { text, redacted };
}

let cachedDatabaseSync = null;
function loadDatabaseSync() {
  if (cachedDatabaseSync) return cachedDatabaseSync;
  const req = createRequire(import.meta.url);
  const mod = req('node:sqlite');
  cachedDatabaseSync = mod.DatabaseSync;
  return cachedDatabaseSync;
}

// Phase 9.1: Forum Threads, Typed Inputs, Versioned Execution Contracts, Mode Fencing,
// Source-Side Sanitized Execution Attachments (Tier 2 CAS), and First-Class Steering Cards.
// Designed behind a clean relational store interface (SQLite via node:sqlite for local/prototype
// stores; PostgreSQL parity on dedicated Gateway DB service).

export const FORUM_STORE_SCHEMA_VERSION = 1;

export const FORUM_MODES = Object.freeze(new Set(['Discuss', 'Plan', 'Autopilot']));
export const CONVERSATION_STATUSES = Object.freeze(new Set(['open', 'triaged', 'awaiting-operator', 'resolved', 'archived']));
export const EXECUTION_STATUSES = Object.freeze(new Set([
  'unadmitted', 'queued', 'running', 'blocked-on-steer', 'blocked-on-dep',
  'awaiting-eval', 'verified', 'canceled', 'parked',
]));
export const INPUT_TYPES = Object.freeze(new Set(['reply', 'steer', 'approval', 'external-evidence']));
export const STEERING_CARD_KINDS = Object.freeze(new Set(['worker-blocking', 'standalone']));
export const STEERING_CARD_STATUSES = Object.freeze(new Set(['pending', 'answered', 'superseded', 'stale']));
export const QUESTION_TYPES = Object.freeze(new Set(['single-select', 'multi-select', 'boolean', 'text']));

const MODE_RANK = Object.freeze({ Discuss: 0, Plan: 1, Autopilot: 2 });
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;

// Excluded raw fields that MUST NEVER enter Gateway storage, search indexes, or backups
// (matching Session Logging content exclusions in visions/session-logging.md & visions/forum-and-agenda.md).
const FORBIDDEN_ATTACHMENT_KEYS = new Set([
  'toolArguments', 'tool_arguments', 'toolOutput', 'tool_output', 'rawOutput', 'rawStdout', 'rawStderr',
  'rawAttachments', 'attachments', 'env', 'environment', 'credentials', 'secret', 'secrets',
  'token', 'tokens', 'authorization', 'rawTranscript', 'transcript', 'privatePaths',
]);

function makeError(code, message, detail = null) {
  const err = new Error(message);
  err.code = code;
  if (detail) err.detail = detail;
  return err;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !val.trim() || !SAFE_ID_RE.test(val.trim())) {
    throw makeError('invalid-input', `Invalid ${label}: "${String(val)}"`);
  }
  return val.trim();
}

function assertBoundedText(val, label, maxLen = 8000, { allowEmpty = false } = {}) {
  if (typeof val !== 'string') throw makeError('invalid-input', `${label} must be a string`);
  const trimmed = val.trim();
  if (!allowEmpty && !trimmed) throw makeError('invalid-input', `${label} must be non-empty`);
  return trimmed.slice(0, maxLen);
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch {}
}

/**
 * Source-side policy-authorized sanitization for Execution Attachments BEFORE entering Tier 2 CAS
 * or Tier 1 metadata. Strips raw tool arguments/output, env/credentials, raw transcripts, and
 * scrubs all text excerpts/notes via Session Logging's canonical `scrubSessionExcerpt`.
 */
export function sanitizeExecutionAttachment(raw = {}) {
  if (!isPlainObject(raw)) {
    throw makeError('invalid-input', 'Execution attachment payload must be an object');
  }
  let redacted = false;
  const strippedFields = [];
  for (const k of Object.keys(raw)) {
    if (FORBIDDEN_ATTACHMENT_KEYS.has(k)) {
      strippedFields.push(k);
      redacted = true;
    }
  }

  const scrubText = (s, maxLen = 4000) => {
    if (typeof s !== 'string') return '';
    const trimmed = s.trim().slice(0, maxLen);
    if (!trimmed) return '';
    const res = scrubAttachmentExcerpt(trimmed);
    const text = typeof res === 'string' ? res : String(res?.text ?? trimmed);
    if (text !== trimmed || res?.redacted === true) redacted = true;
    return text;
  };

  const summary = scrubText(raw.summary || '', 2000);
  const notes = Array.isArray(raw.notes)
    ? raw.notes.slice(0, 50).map(n => scrubText(String(n || ''), 1000)).filter(Boolean)
    : [];
  const artifactRefs = Array.isArray(raw.artifactRefs)
    ? raw.artifactRefs.slice(0, 50).map(r => scrubText(String(r || ''), 512)).filter(Boolean)
    : [];
  const decisions = Array.isArray(raw.decisions)
    ? raw.decisions.slice(0, 50).map(d => scrubText(String(d || ''), 1000)).filter(Boolean)
    : [];

  const sanitized = {
    schemaVersion: FORUM_STORE_SCHEMA_VERSION,
    summary,
    model: typeof raw.model === 'string' ? raw.model.trim().slice(0, 128) : null,
    turnCount: Number.isInteger(raw.turnCount) && raw.turnCount >= 0 ? raw.turnCount : 0,
    toolCallCount: Number.isInteger(raw.toolCallCount) && raw.toolCallCount >= 0 ? raw.toolCallCount : 0,
    durationMs: Number.isFinite(Number(raw.durationMs)) && Number(raw.durationMs) >= 0 ? Number(raw.durationMs) : 0,
    decisions,
    notes,
    artifactRefs,
    redacted,
    strippedFields,
  };
  return sanitized;
}

function normalizeQuestions(rawQuestions) {
  if (!Array.isArray(rawQuestions) || rawQuestions.length === 0 || rawQuestions.length > 20) {
    throw makeError('invalid-input', 'Steering Card requires between 1 and 20 structured questions');
  }
  const seen = new Set();
  return rawQuestions.map((q, idx) => {
    if (!isPlainObject(q)) throw makeError('invalid-input', `Question[${idx}] must be an object`);
    const id = assertSafeId(q.id || `q${idx + 1}`, `questions[${idx}].id`);
    if (seen.has(id)) throw makeError('invalid-input', `Duplicate question id "${id}"`);
    seen.add(id);
    const type = String(q.type || 'single-select').trim().toLowerCase();
    if (!QUESTION_TYPES.has(type)) {
      throw makeError('invalid-input', `Invalid question type "${type}" for "${id}"`);
    }
    const prompt = assertBoundedText(q.prompt, `questions[${idx}].prompt`, 1000);
    const options = (type === 'single-select' || type === 'multi-select')
      ? (Array.isArray(q.options) && q.options.length > 0
        ? q.options.slice(0, 20).map((opt, oi) => {
          if (typeof opt === 'string') return { value: opt.trim(), label: opt.trim(), rationale: null };
          if (!isPlainObject(opt) || typeof opt.value !== 'string' || !opt.value.trim()) {
            throw makeError('invalid-input', `questions[${idx}].options[${oi}] requires value`);
          }
          return {
            value: opt.value.trim(),
            label: typeof opt.label === 'string' && opt.label.trim() ? opt.label.trim() : opt.value.trim(),
            rationale: typeof opt.rationale === 'string' ? opt.rationale.trim().slice(0, 500) : null,
          };
        })
        : (() => { throw makeError('invalid-input', `Question "${id}" (${type}) requires non-empty options`); })())
      : [];
    return {
      id,
      type,
      prompt,
      options,
      recommendedDefault: q.recommendedDefault !== undefined ? q.recommendedDefault : null,
      rationale: typeof q.rationale === 'string' ? q.rationale.trim().slice(0, 1000) : null,
      allowFreeText: q.allowFreeText !== false,
      required: q.required !== false,
    };
  });
}

function validateCardAnswers(questions, answers) {
  if (!isPlainObject(answers)) {
    throw makeError('invalid-input', 'Steering Card answers must be an object');
  }
  const normalized = {};
  for (const q of questions) {
    const val = answers[q.id];
    const freeText = typeof answers[`${q.id}_note`] === 'string' ? answers[`${q.id}_note`].trim().slice(0, 2000) : null;
    if (val === undefined || val === null || val === '') {
      if (q.required && !freeText) {
        throw makeError('invalid-input', `Missing required answer for question "${q.id}"`);
      }
      normalized[q.id] = { value: null, ...(freeText ? { note: freeText } : {}) };
      continue;
    }
    if (q.type === 'boolean') {
      if (typeof val !== 'boolean') throw makeError('invalid-input', `Answer for "${q.id}" must be boolean`);
      normalized[q.id] = { value: val, ...(freeText ? { note: freeText } : {}) };
    } else if (q.type === 'text') {
      if (typeof val !== 'string') throw makeError('invalid-input', `Answer for "${q.id}" must be string`);
      normalized[q.id] = { value: val.trim().slice(0, 4000) };
    } else if (q.type === 'single-select') {
      if (typeof val !== 'string' || !val.trim()) throw makeError('invalid-input', `Answer for "${q.id}" must be a string`);
      const allowed = new Set(q.options.map(o => o.value));
      if (!allowed.has(val.trim()) && !q.allowFreeText) {
        throw makeError('invalid-input', `Answer "${val}" is not an allowed option for "${q.id}"`);
      }
      normalized[q.id] = { value: val.trim(), ...(freeText ? { note: freeText } : {}) };
    } else if (q.type === 'multi-select') {
      if (!Array.isArray(val)) throw makeError('invalid-input', `Answer for "${q.id}" must be an array`);
      const allowed = new Set(q.options.map(o => o.value));
      const clean = val.map(v => String(v).trim()).filter(Boolean);
      if (!q.allowFreeText && clean.some(v => !allowed.has(v))) {
        throw makeError('invalid-input', `Answer for "${q.id}" contains an unsupported option`);
      }
      normalized[q.id] = { value: clean, ...(freeText ? { note: freeText } : {}) };
    }
  }
  const cardNote = typeof answers._note === 'string' ? answers._note.trim().slice(0, 4000) : null;
  return { answers: normalized, ...(cardNote ? { note: cardNote } : {}) };
}

export function openForumStore(dbPath, {
  nowMs = () => Date.now(),
  onEvent = null,
} = {}) {
  const DatabaseSync = loadDatabaseSync();
  const isMemory = dbPath === ':memory:';
  if (!isMemory) {
    const absPath = resolve(dbPath);
    mkdirSync(dirname(absPath), { recursive: true, mode: 0o700 });
    dbPath = absPath;
  }
  const db = new DatabaseSync(dbPath);
  if (!isMemory) {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;');
    tightenPrivateFile(dbPath);
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS forum_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS forum_threads (
      thread_id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      mode TEXT NOT NULL,
      conversation_status TEXT NOT NULL,
      execution_status TEXT NOT NULL,
      execution_revision INTEGER NOT NULL DEFAULT 1,
      artifact_revision INTEGER NOT NULL DEFAULT 1,
      parent_thread_id TEXT,
      owner TEXT,
      active_session_id TEXT,
      status_chip TEXT NOT NULL,
      pending_wakeup_count INTEGER NOT NULL DEFAULT 0,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS forum_inputs (
      input_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      input_type TEXT NOT NULL,
      actor TEXT NOT NULL,
      execution_revision INTEGER NOT NULL,
      artifact_revision INTEGER NOT NULL,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_forum_inputs_thread ON forum_inputs(thread_id, seq);
    CREATE TABLE IF NOT EXISTS forum_attachments (
      attachment_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      execution_revision INTEGER NOT NULL,
      artifact_revision INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_forum_attachments_thread ON forum_attachments(thread_id, created_at);
    CREATE TABLE IF NOT EXISTS forum_steering_cards (
      card_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      status TEXT NOT NULL,
      execution_revision INTEGER,
      artifact_revision INTEGER,
      proposal_revision INTEGER,
      session_id TEXT,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_forum_cards_thread ON forum_steering_cards(thread_id, status);
  `);

  const curVer = db.prepare('SELECT value FROM forum_meta WHERE key = ?').get('schemaVersion');
  if (!curVer) {
    db.prepare('INSERT INTO forum_meta (key, value) VALUES (?, ?)').run('schemaVersion', String(FORUM_STORE_SCHEMA_VERSION));
  } else if (Number(curVer.value) > FORUM_STORE_SCHEMA_VERSION) {
    db.close();
    throw makeError('unsupported-schema', `Unsupported forum schemaVersion ${curVer.value}`);
  }

  const currentIso = () => new Date(nowMs()).toISOString();
  const emit = (type, detail = {}) => {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  };

  function getThread(threadId) {
    const row = db.prepare('SELECT doc_json FROM forum_threads WHERE thread_id = ?').get(assertSafeId(threadId, 'threadId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function saveThread(doc) {
    db.prepare(`
      INSERT INTO forum_threads (
        thread_id, title, mode, conversation_status, execution_status,
        execution_revision, artifact_revision, parent_thread_id, owner,
        active_session_id, status_chip, pending_wakeup_count, doc_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(thread_id) DO UPDATE SET
        title = excluded.title,
        mode = excluded.mode,
        conversation_status = excluded.conversation_status,
        execution_status = excluded.execution_status,
        execution_revision = excluded.execution_revision,
        artifact_revision = excluded.artifact_revision,
        parent_thread_id = excluded.parent_thread_id,
        owner = excluded.owner,
        active_session_id = excluded.active_session_id,
        status_chip = excluded.status_chip,
        pending_wakeup_count = excluded.pending_wakeup_count,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(
      doc.threadId,
      doc.title,
      doc.mode,
      doc.conversationStatus,
      doc.executionStatus,
      doc.executionRevision,
      doc.artifactRevision,
      doc.parentThreadId || null,
      doc.owner || null,
      doc.activeSessionId || null,
      doc.statusChip,
      doc.pendingWakeupCount || 0,
      JSON.stringify(doc),
      doc.createdAt,
      doc.updatedAt,
    );
    return doc;
  }

  function createThread({
    threadId = null,
    title,
    mode = 'Discuss',
    parentThreadId = null,
    owner = 'operator',
    initialBody = null,
    externalOrigin = null,
    metadata = {},
  } = {}) {
    const id = threadId ? assertSafeId(threadId, 'threadId') : `fthr-${randomUUID().slice(0, 12)}`;
    if (getThread(id)) throw makeError('conflict', `Forum thread already exists: ${id}`);
    const cleanTitle = assertBoundedText(title, 'title', 256);
    if (!FORUM_MODES.has(mode)) throw makeError('invalid-input', `Invalid thread mode "${mode}" (expected Discuss|Plan|Autopilot)`);
    if (parentThreadId) {
      assertSafeId(parentThreadId, 'parentThreadId');
      if (!getThread(parentThreadId)) throw makeError('not-found', `Parent thread not found: ${parentThreadId}`);
    }
    const nowIso = currentIso();
    const doc = {
      schemaVersion: FORUM_STORE_SCHEMA_VERSION,
      threadId: id,
      title: cleanTitle,
      mode,
      conversationStatus: 'open',
      executionStatus: 'unadmitted',
      executionRevision: 1,
      artifactRevision: 1,
      parentThreadId: parentThreadId || null,
      owner: String(owner || 'operator'),
      activeSessionId: null,
      statusChip: `Seen · ${mode}`,
      pendingWakeupCount: 0,
      contract: null,
      quiescenceState: 'quiescent',
      custodyRetained: false,
      deliverableVerified: false,
      custodyUnresolved: false,
      externalOrigin: isPlainObject(externalOrigin) ? externalOrigin : null,
      metadata: isPlainObject(metadata) ? metadata : {},
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    db.exec('BEGIN IMMEDIATE');
    try {
      saveThread(doc);
      if (typeof initialBody === 'string' && initialBody.trim()) {
        insertInputRow({
          threadId: id,
          inputType: 'reply',
          actor: doc.owner,
          body: initialBody.trim().slice(0, 16_000),
          executionRevision: 1,
          artifactRevision: 1,
          nowIso,
        });
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    emit('forum.thread.created', { threadId: id, mode });
    return doc;
  }

  function insertInputRow({ threadId, inputType, actor, body, payload = null, executionRevision, artifactRevision, nowIso }) {
    const maxSeq = db.prepare('SELECT COALESCE(MAX(seq), 0) AS m FROM forum_inputs WHERE thread_id = ?').get(threadId)?.m || 0;
    const seq = Number(maxSeq) + 1;
    const inputId = `fin-${randomUUID().slice(0, 12)}`;
    const record = {
      inputId,
      threadId,
      seq,
      inputType,
      actor: String(actor || 'operator'),
      body: typeof body === 'string' ? body.trim().slice(0, 16_000) : '',
      ...(payload !== null ? { payload } : {}),
      executionRevision,
      artifactRevision,
      createdAt: nowIso,
    };
    db.prepare(`
      INSERT INTO forum_inputs (input_id, thread_id, seq, input_type, actor, execution_revision, artifact_revision, doc_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(inputId, threadId, seq, inputType, record.actor, executionRevision, artifactRevision, JSON.stringify(record), nowIso);
    return record;
  }

  function listThreads({ mode = null, conversationStatus = null, executionStatus = null, owner = null, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (mode) { clauses.push('mode = ?'); params.push(mode); }
    if (conversationStatus) { clauses.push('conversation_status = ?'); params.push(conversationStatus); }
    if (executionStatus) { clauses.push('execution_status = ?'); params.push(executionStatus); }
    if (owner) { clauses.push('owner = ?'); params.push(owner); }
    const lim = Math.max(1, Math.min(500, Number(limit || 100)));
    const sql = `SELECT doc_json FROM forum_threads${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY updated_at DESC LIMIT ?`;
    return db.prepare(sql).all(...params, lim).map(r => JSON.parse(String(r.doc_json)));
  }

  function listInputs(threadId) {
    return db.prepare('SELECT doc_json FROM forum_inputs WHERE thread_id = ? ORDER BY seq ASC')
      .all(assertSafeId(threadId, 'threadId'))
      .map(r => JSON.parse(String(r.doc_json)));
  }

  function listAttachments(threadId) {
    return db.prepare('SELECT doc_json FROM forum_attachments WHERE thread_id = ? ORDER BY created_at ASC')
      .all(assertSafeId(threadId, 'threadId'))
      .map(r => JSON.parse(String(r.doc_json)));
  }

  function listSteeringCards({ threadId = null, status = null } = {}) {
    const clauses = [];
    const params = [];
    if (threadId) { clauses.push('thread_id = ?'); params.push(assertSafeId(threadId, 'threadId')); }
    if (status) { clauses.push('status = ?'); params.push(status); }
    const sql = `SELECT doc_json FROM forum_steering_cards${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY created_at ASC`;
    return db.prepare(sql).all(...params).map(r => JSON.parse(String(r.doc_json)));
  }

  function getSteeringCard(cardId) {
    const row = db.prepare('SELECT doc_json FROM forum_steering_cards WHERE card_id = ?').get(assertSafeId(cardId, 'cardId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  /**
   * Records a typed input (`reply`, `steer`, `approval`, `external-evidence`) durably on a Thread:
   * - `reply`: conversation only; NEVER grants authority, promotes execution mode, or reopens completed execution!
   * - `external-evidence`: durable signal; NEVER promotes execution mode or grants operator authority!
   * - `steer`: actionable guidance; increments `executionRevision` when an execution contract is active
   *   (superseding stale worker-blocking Steering Cards) and coalesces wakeups without dropping inputs!
   * - `approval`: explicit operator grant bound to `(executionRevision, artifactRevision)`!
   */
  function postInput({
    threadId,
    inputType = 'reply',
    actor = 'operator',
    isOperator = false,
    body = '',
    payload = null,
    expectedExecutionRevision = undefined,
    expectedArtifactRevision = undefined,
  } = {}) {
    if (!INPUT_TYPES.has(inputType)) {
      throw makeError('invalid-input', `Invalid inputType "${inputType}" (expected reply|steer|approval|external-evidence)`);
    }
    if (inputType === 'approval' && !isOperator) {
      throw makeError('forbidden', 'Only an authorized operator/admin principal can post an approval input');
    }
    if (inputType === 'external-evidence' && isPlainObject(payload) && payload.promoteMode) {
      throw makeError('forbidden', 'External evidence cannot promote a Thread execution mode');
    }
    const cleanBody = assertBoundedText(body, 'body', 16_000, { allowEmpty: inputType === 'external-evidence' || inputType === 'approval' });

    const nowIso = currentIso();
    let inputRec;
    let updatedThread;
    let supersededCards = [];

    db.exec('BEGIN IMMEDIATE');
    try {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);

      if (expectedExecutionRevision !== undefined && Number(expectedExecutionRevision) !== thr.executionRevision) {
        throw makeError('stale-revision', `Input targets executionRevision ${expectedExecutionRevision}, but thread "${thr.threadId}" is at ${thr.executionRevision}`);
      }
      if (expectedArtifactRevision !== undefined && Number(expectedArtifactRevision) !== thr.artifactRevision) {
        throw makeError('stale-revision', `Input targets artifactRevision ${expectedArtifactRevision}, but thread "${thr.threadId}" is at ${thr.artifactRevision}`);
      }

      let nextExecRev = thr.executionRevision;
      let nextConvStatus = thr.conversationStatus;
      let nextExecStatus = thr.executionStatus;
      let nextWakeups = Number(thr.pendingWakeupCount || 0) + 1;

      if (inputType === 'reply') {
        // Plain reply can reopen archived conversation for discussion, but NEVER reopens verified/canceled execution or promotes mode!
        if (nextConvStatus === 'archived' || nextConvStatus === 'resolved') {
          nextConvStatus = 'open';
        }
      } else if (inputType === 'steer') {
        if (thr.executionStatus === 'running' || thr.executionStatus === 'queued' || thr.executionStatus === 'blocked-on-steer' || thr.executionStatus === 'awaiting-eval') {
          nextExecRev += 1;
          supersededCards = supersedeWorkerBlockingCards(thr.threadId, thr.executionRevision, 'superseded-by-steer', nowIso);
          if (nextExecStatus === 'blocked-on-steer') nextExecStatus = 'queued';
        }
      } else if (inputType === 'approval') {
        // Explicit operator approval binds to current (executionRevision, artifactRevision).
        if (nextConvStatus === 'awaiting-operator') nextConvStatus = 'triaged';
      }

      updatedThread = {
        ...thr,
        conversationStatus: nextConvStatus,
        executionStatus: nextExecStatus,
        executionRevision: nextExecRev,
        pendingWakeupCount: nextWakeups,
        updatedAt: nowIso,
      };
      saveThread(updatedThread);
      inputRec = insertInputRow({
        threadId: thr.threadId,
        inputType,
        actor,
        body: cleanBody,
        payload,
        executionRevision: nextExecRev,
        artifactRevision: thr.artifactRevision,
        nowIso,
      });
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    emit('forum.input.posted', { threadId: updatedThread.threadId, inputId: inputRec.inputId, inputType });
    return { thread: updatedThread, input: inputRec, supersededCardIds: supersededCards };
  }

  function supersedeWorkerBlockingCards(threadId, oldExecRev, reason, nowIso) {
    const rows = db.prepare(
      "SELECT card_id, doc_json FROM forum_steering_cards WHERE thread_id = ? AND kind = 'worker-blocking' AND status = 'pending' AND execution_revision <= ?",
    ).all(threadId, oldExecRev);
    const ids = [];
    for (const r of rows) {
      const card = JSON.parse(String(r.doc_json));
      const next = { ...card, status: 'superseded', supersededReason: reason, updatedAt: nowIso };
      db.prepare('UPDATE forum_steering_cards SET status = ?, doc_json = ?, updated_at = ? WHERE card_id = ?')
        .run('superseded', JSON.stringify(next), nowIso, card.cardId);
      ids.push(card.cardId);
    }
    return ids;
  }

  /**
   * Admits a versioned Execution Contract on a Thread (entering Global Agenda DAG only when admitted):
   * - Strictly rejected while `mode === 'Discuss'` (Discuss permits zero execution items, worktrees, or PRs!).
   */
  function admitExecutionContract({
    threadId,
    exitCriteria = [],
    venuePolicy = {},
    dependsOn = [],
    childSuccessPredicate = null,
    budgetUsd = null,
    activeSessionId = null,
    actor = 'moderator',
  } = {}) {
    const nowIso = currentIso();
    let updated;
    db.exec('BEGIN IMMEDIATE');
    try {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      if (thr.mode === 'Discuss') {
        throw makeError('forbidden', `Cannot admit an execution contract on Thread "${thr.threadId}" while in Discuss mode (promote to Plan or Autopilot first)`);
      }
      if (budgetUsd !== null && (!Number.isFinite(Number(budgetUsd)) || Number(budgetUsd) < 0)) {
        throw makeError('invalid-input', 'budgetUsd must be a finite non-negative number');
      }
      const nextExecRev = thr.executionStatus === 'unadmitted' ? thr.executionRevision : thr.executionRevision + 1;
      const contract = {
        executionRevision: nextExecRev,
        mode: thr.mode,
        exitCriteria: Array.isArray(exitCriteria) ? exitCriteria.slice(0, 50) : [],
        venuePolicy: isPlainObject(venuePolicy) ? venuePolicy : {},
        dependsOn: Array.isArray(dependsOn) ? dependsOn.map(d => assertSafeId(d, 'dependsOn')) : [],
        childSuccessPredicate: typeof childSuccessPredicate === 'string' ? childSuccessPredicate.trim().slice(0, 500) : null,
        budgetUsd: budgetUsd !== null ? Number(budgetUsd) : null,
        admittedBy: String(actor || 'moderator'),
        admittedAt: nowIso,
      };
      updated = {
        ...thr,
        conversationStatus: thr.conversationStatus === 'open' ? 'triaged' : thr.conversationStatus,
        executionStatus: activeSessionId ? 'running' : 'queued',
        executionRevision: nextExecRev,
        activeSessionId: activeSessionId ? assertSafeId(activeSessionId, 'activeSessionId') : thr.activeSessionId,
        statusChip: activeSessionId ? `Active: worker running (${thr.mode})` : `Queued · ${thr.mode}`,
        contract,
        quiescenceState: 'active',
        updatedAt: nowIso,
      };
      saveThread(updated);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    emit('forum.contract.admitted', { threadId: updated.threadId, executionRevision: updated.executionRevision, mode: updated.mode });
    return updated;
  }

  /**
   * Changes Thread execution mode (`Discuss` <-> `Plan` <-> `Autopilot`):
   * - On mode downgrade (`Autopilot -> Plan|Discuss` or `Plan -> Discuss`), immediately increments
   *   `executionRevision`, supersedes pending worker-blocking Steering Cards, revokes mutation grants,
   *   and stops/isolates active writers via `stopActiveWritersFn` — retaining resource custody until
   *   quiescence is confirmed (even when a Venue host is temporarily unreachable)!
   */
  async function setThreadMode({
    threadId,
    mode,
    actor = 'operator',
    reason = null,
    stopActiveWritersFn = null,
  } = {}) {
    if (!FORUM_MODES.has(mode)) {
      throw makeError('invalid-input', `Invalid thread mode "${mode}" (expected Discuss|Plan|Autopilot)`);
    }
    const before = getThread(threadId);
    if (!before) throw makeError('not-found', `Forum thread not found: ${threadId}`);
    if (before.mode === mode) {
      return { thread: before, downgraded: false, supersededCardIds: [], writersStopped: true };
    }

    const downgraded = MODE_RANK[mode] < MODE_RANK[before.mode];
    const nowIso = currentIso();
    let updated;
    let supersededCardIds = [];
    let writersStopped = true;
    let quiescenceDetail = null;

    // 1. Immediately increment revision, revoke mutation grants, and supersede pending cards BEFORE stopping writers
    //    so zero in-flight worker answers or late Steering Card replies can act under the old authority!
    db.exec('BEGIN IMMEDIATE');
    try {
      const fresh = getThread(threadId);
      if (!fresh) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      const nextExecRev = downgraded ? fresh.executionRevision + 1 : fresh.executionRevision;
      if (downgraded) {
        supersededCardIds = supersedeWorkerBlockingCards(fresh.threadId, fresh.executionRevision, `mode-downgrade:${fresh.mode}->${mode}`, nowIso);
      }
      const nextExecStatus = downgraded
        ? (mode === 'Discuss' ? 'parked' : (fresh.executionStatus === 'running' || fresh.executionStatus === 'blocked-on-steer' ? 'parked' : fresh.executionStatus))
        : fresh.executionStatus;
      updated = {
        ...fresh,
        mode,
        executionRevision: nextExecRev,
        executionStatus: nextExecStatus,
        statusChip: downgraded ? `Downgraded to ${mode} · awaiting quiescence` : `Mode: ${mode}`,
        ...(downgraded ? {
          mutationGrantsRevokedAt: nowIso,
          quiescenceState: fresh.activeSessionId ? 'pending-quiescence' : 'quiescent',
          custodyRetained: Boolean(fresh.activeSessionId || fresh.custodyRetained),
        } : {}),
        updatedAt: nowIso,
      };
      saveThread(updated);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    // 2. On downgrade, stop/isolate any active writers; if host unreachable, retain custody & pending-quiescence!
    if (downgraded && before.activeSessionId && typeof stopActiveWritersFn === 'function') {
      try {
        const stopRes = await stopActiveWritersFn({
          threadId: before.threadId,
          sessionId: before.activeSessionId,
          previousMode: before.mode,
          nextMode: mode,
          reason: reason || `mode-downgrade:${before.mode}->${mode}`,
        });
        writersStopped = !(stopRes === false || stopRes?.stopped === false);
        quiescenceDetail = stopRes?.detail || null;
      } catch (err) {
        writersStopped = false;
        quiescenceDetail = err?.message || String(err);
      }
      const postIso = currentIso();
      db.exec('BEGIN IMMEDIATE');
      try {
        const latest = getThread(threadId);
        if (latest) {
          updated = {
            ...latest,
            activeSessionId: writersStopped ? null : latest.activeSessionId,
            quiescenceState: writersStopped ? 'quiescent' : 'pending-quiescence',
            custodyRetained: true, // Always retain resource custody until explicitly settled!
            statusChip: writersStopped ? `Mode: ${mode} (quiescent)` : `Mode: ${mode} (pending writer quiescence)`,
            ...(quiescenceDetail ? { quiescenceDetail } : {}),
            updatedAt: postIso,
          };
          saveThread(updated);
        }
        db.exec('COMMIT');
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    } else if (downgraded && !before.activeSessionId) {
      const postIso = currentIso();
      updated = saveThread({ ...updated, statusChip: `Mode: ${mode}`, quiescenceState: 'quiescent', updatedAt: postIso });
    }

    emit('forum.thread.mode_changed', {
      threadId: updated.threadId,
      fromMode: before.mode,
      toMode: mode,
      downgraded,
      actor,
      writersStopped,
    });
    return { thread: updated, downgraded, supersededCardIds, writersStopped, quiescenceDetail };
  }

  /**
   * Marks deliverable verified separately from custody settlement:
   * If `openCustodyCount > 0`, reports `deliverableVerified: true, custodyUnresolved: true`
   * ("deliverable verified; custody unresolved") rather than closing clean!
   */
  function recordDeliverableVerification({ threadId, executionRevision, openCustodyCount = 0 } = {}) {
    const nowIso = currentIso();
    let updated;
    db.exec('BEGIN IMMEDIATE');
    try {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      if (executionRevision !== undefined && Number(executionRevision) !== thr.executionRevision) {
        throw makeError('stale-revision', `Verification targets executionRevision ${executionRevision}, current is ${thr.executionRevision}`);
      }
      const hasCustody = Number(openCustodyCount || 0) > 0;
      updated = {
        ...thr,
        executionStatus: 'verified',
        deliverableVerified: true,
        custodyUnresolved: hasCustody,
        conversationStatus: hasCustody ? 'awaiting-operator' : 'resolved',
        statusChip: hasCustody ? 'Deliverable verified · custody unresolved' : 'Verified · settled',
        updatedAt: nowIso,
      };
      saveThread(updated);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return updated;
  }

  /**
   * Stores a source-side sanitized Execution Attachment in Tier 2 CAS Object Store (when provided)
   * and records its immutable SHA-256 pointer on the Thread without streaming chat spam!
   */
  function attachSanitizedExecutionArtifact({
    threadId,
    payload,
    artifactStore = null,
    bumpArtifactRevision = false,
    statusChip = null,
  } = {}) {
    const sanitized = sanitizeExecutionAttachment(payload);
    const bytes = Buffer.from(`${JSON.stringify(sanitized)}\n`, 'utf8');
    let sha256 = createHash('sha256').update(bytes).digest('hex');
    let sizeBytes = bytes.length;
    let storedInTier2 = false;

    const thrCheck = getThread(threadId);
    if (!thrCheck) throw makeError('not-found', `Forum thread not found: ${threadId}`);

    if (artifactStore && typeof artifactStore.put === 'function') {
      const putRes = artifactStore.put(bytes, {
        scopeKey: `forum/${thrCheck.threadId}`,
        mediaType: 'application/json',
        retentionClass: 'non-regenerable',
      });
      sha256 = putRes.sha256;
      sizeBytes = putRes.sizeBytes ?? bytes.length;
      storedInTier2 = true;
    }

    const nowIso = currentIso();
    let attachmentRec;
    let updatedThread;
    db.exec('BEGIN IMMEDIATE');
    try {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      const nextArtRev = bumpArtifactRevision ? thr.artifactRevision + 1 : thr.artifactRevision;
      const attachmentId = `fatt-${randomUUID().slice(0, 12)}`;
      attachmentRec = {
        attachmentId,
        threadId: thr.threadId,
        executionRevision: thr.executionRevision,
        artifactRevision: nextArtRev,
        sha256,
        sizeBytes,
        storedInTier2,
        sanitized,
        createdAt: nowIso,
      };
      db.prepare(`
        INSERT INTO forum_attachments (attachment_id, thread_id, execution_revision, artifact_revision, sha256, size_bytes, doc_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(attachmentId, thr.threadId, thr.executionRevision, nextArtRev, sha256, sizeBytes, JSON.stringify(attachmentRec), nowIso);

      updatedThread = {
        ...thr,
        artifactRevision: nextArtRev,
        ...(typeof statusChip === 'string' && statusChip.trim() ? { statusChip: statusChip.trim().slice(0, 160) } : {}),
        updatedAt: nowIso,
      };
      saveThread(updatedThread);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    emit('forum.attachment.added', { threadId: updatedThread.threadId, attachmentId: attachmentRec.attachmentId, sha256 });
    return { thread: updatedThread, attachment: attachmentRec };
  }

  /**
   * Emits a first-class Steering Card (`forum_emit_steering_card`):
   * - `worker-blocking`: binds to `(executionRevision, artifactRevision)` & `sessionId`, marks execution
   *   `blocked-on-steer`, and suspends the worker via `suspendWorkerFn` (`sessions.stop`) to free compute!
   * - `standalone`: binds to `(proposalRevision, targetRevisions)` for sweeps, Routine graduation, or
   *   Knowledge promotion with zero session suspend/resume lifecycle changes!
   */
  async function emitSteeringCard({
    threadId,
    kind = 'worker-blocking',
    title,
    contextBrief,
    evidenceLinks = [],
    questions,
    sessionId = null,
    bindArtifactRevision = true,
    proposalRevision = 1,
    targetRevisions = {},
    proposalAction = null,
    suspendWorkerFn = null,
  } = {}) {
    if (!STEERING_CARD_KINDS.has(kind)) {
      throw makeError('invalid-input', `Invalid Steering Card kind "${kind}" (expected worker-blocking|standalone)`);
    }
    const cleanTitle = assertBoundedText(title, 'title', 256);
    const cleanBrief = assertBoundedText(contextBrief, 'contextBrief', 8000);
    const normQuestions = normalizeQuestions(questions);
    const cleanLinks = Array.isArray(evidenceLinks)
      ? evidenceLinks.slice(0, 20).map(l => String(l).trim().slice(0, 1000)).filter(Boolean)
      : [];

    const nowIso = currentIso();
    let cardDoc;
    let updatedThread;
    let workerSuspended = false;

    db.exec('BEGIN IMMEDIATE');
    try {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      const cardId = `scard-${randomUUID().slice(0, 12)}`;
      if (kind === 'worker-blocking') {
        const effSession = sessionId ? assertSafeId(sessionId, 'sessionId') : thr.activeSessionId;
        cardDoc = {
          schemaVersion: FORUM_STORE_SCHEMA_VERSION,
          cardId,
          threadId: thr.threadId,
          kind: 'worker-blocking',
          status: 'pending',
          title: cleanTitle,
          contextBrief: cleanBrief,
          evidenceLinks: cleanLinks,
          questions: normQuestions,
          executionRevision: thr.executionRevision,
          artifactRevision: bindArtifactRevision ? thr.artifactRevision : null,
          proposalRevision: null,
          targetRevisions: null,
          sessionId: effSession || null,
          answer: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        updatedThread = {
          ...thr,
          conversationStatus: 'awaiting-operator',
          executionStatus: 'blocked-on-steer',
          statusChip: 'Awaiting operator steering',
          updatedAt: nowIso,
        };
      } else {
        const propRev = Number(proposalRevision);
        if (!Number.isInteger(propRev) || propRev < 1) {
          throw makeError('invalid-input', 'Standalone Steering Card requires positive integer proposalRevision');
        }
        cardDoc = {
          schemaVersion: FORUM_STORE_SCHEMA_VERSION,
          cardId,
          threadId: thr.threadId,
          kind: 'standalone',
          status: 'pending',
          title: cleanTitle,
          contextBrief: cleanBrief,
          evidenceLinks: cleanLinks,
          questions: normQuestions,
          executionRevision: null,
          artifactRevision: null,
          proposalRevision: propRev,
          targetRevisions: isPlainObject(targetRevisions) ? targetRevisions : {},
          proposalAction: typeof proposalAction === 'string' ? proposalAction.trim().slice(0, 128) : null,
          sessionId: null,
          answer: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        updatedThread = {
          ...thr,
          conversationStatus: 'awaiting-operator',
          updatedAt: nowIso,
        };
      }

      db.prepare(`
        INSERT INTO forum_steering_cards (
          card_id, thread_id, kind, status, execution_revision, artifact_revision,
          proposal_revision, session_id, doc_json, created_at, updated_at
        ) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)
      `).run(
        cardDoc.cardId, cardDoc.threadId, cardDoc.kind,
        cardDoc.executionRevision, cardDoc.artifactRevision, cardDoc.proposalRevision,
        cardDoc.sessionId, JSON.stringify(cardDoc), nowIso, nowIso,
      );
      saveThread(updatedThread);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    // Worker-blocking cards suspend the worker (`sessions.stop`) to return compute slot immediately!
    if (kind === 'worker-blocking' && cardDoc.sessionId && typeof suspendWorkerFn === 'function') {
      await suspendWorkerFn({
        sessionId: cardDoc.sessionId,
        threadId: cardDoc.threadId,
        cardId: cardDoc.cardId,
        reason: `steering-card:${cardDoc.cardId}`,
      });
      workerSuspended = true;
    }

    emit('forum.steering_card.emitted', { cardId: cardDoc.cardId, threadId: cardDoc.threadId, kind });
    return { card: cardDoc, thread: updatedThread, workerSuspended };
  }

  /**
   * Answers a Steering Card with strict revision gating:
   * - Always preserves the operator's answer visibly in Thread history (even if stale!).
   * - Worker-blocking: resumes work via `queueResumeFn` ONLY if `executionRevision`, bound
   *   `artifactRevision`, and `blocked-on-steer` state are all still current!
   * - Standalone: commits proposal decision via `commitDecisionFn` ONLY if `proposalRevision` and
   *   `targetRevisions` still match `currentProposalRevision` / `currentTargetRevisions`!
   */
  async function answerSteeringCard({
    cardId,
    answers,
    actor = 'operator',
    queueResumeFn = null,
    currentProposalRevision = undefined,
    currentTargetRevisions = undefined,
    commitDecisionFn = null,
  } = {}) {
    const existingCard = getSteeringCard(cardId);
    if (!existingCard) throw makeError('not-found', `Steering Card not found: ${cardId}`);
    if (existingCard.status === 'answered') {
      return {
        card: existingCard,
        thread: getThread(existingCard.threadId),
        deduplicated: true,
        resumed: false,
        committed: false,
      };
    }
    const validated = validateCardAnswers(existingCard.questions, answers);
    const nowIso = currentIso();

    let updatedCard;
    let updatedThread;
    let staleReason = null;
    let shouldResume = false;
    let shouldCommitStandalone = false;

    db.exec('BEGIN IMMEDIATE');
    try {
      const card = getSteeringCard(cardId);
      if (!card) throw makeError('not-found', `Steering Card not found: ${cardId}`);
      const thr = getThread(card.threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${card.threadId}`);

      if (card.status === 'superseded' || card.status === 'stale') {
        staleReason = card.supersededReason || `card-already-${card.status}`;
      } else if (card.kind === 'worker-blocking') {
        if (thr.executionRevision !== card.executionRevision) {
          staleReason = `executionRevision-mismatch:${card.executionRevision}!=${thr.executionRevision}`;
        } else if (card.artifactRevision !== null && thr.artifactRevision !== card.artifactRevision) {
          staleReason = `artifactRevision-mismatch:${card.artifactRevision}!=${thr.artifactRevision}`;
        } else if (thr.executionStatus !== 'blocked-on-steer') {
          staleReason = `execution-no-longer-blocked-on-steer:${thr.executionStatus}`;
        }
      } else {
        if (currentProposalRevision !== undefined && Number(currentProposalRevision) !== card.proposalRevision) {
          staleReason = `proposalRevision-mismatch:${card.proposalRevision}!=${currentProposalRevision}`;
        } else if (isPlainObject(currentTargetRevisions) && isPlainObject(card.targetRevisions)) {
          for (const [k, expectedRev] of Object.entries(card.targetRevisions)) {
            if (currentTargetRevisions[k] !== expectedRev) {
              staleReason = `targetRevision-mismatch:${k}:${expectedRev}!=${currentTargetRevisions[k]}`;
              break;
            }
          }
        }
      }

      const answerRecord = {
        ...validated,
        answeredBy: String(actor || 'operator'),
        answeredAt: nowIso,
        applied: !staleReason,
        ...(staleReason ? { staleReason } : {}),
      };

      // Always record the operator's answer visibly in Thread history!
      insertInputRow({
        threadId: thr.threadId,
        inputType: 'approval',
        actor,
        body: `Answered Steering Card "${card.title}"${staleReason ? ` (recorded only — stale: ${staleReason})` : ''}`,
        payload: { cardId: card.cardId, kind: card.kind, ...answerRecord },
        executionRevision: thr.executionRevision,
        artifactRevision: thr.artifactRevision,
        nowIso,
      });

      const nextCardStatus = staleReason ? 'stale' : 'answered';
      updatedCard = {
        ...card,
        status: nextCardStatus,
        answer: answerRecord,
        ...(staleReason ? { staleReason } : {}),
        updatedAt: nowIso,
      };
      db.prepare('UPDATE forum_steering_cards SET status = ?, doc_json = ?, updated_at = ? WHERE card_id = ?')
        .run(nextCardStatus, JSON.stringify(updatedCard), nowIso, card.cardId);

      if (!staleReason && card.kind === 'worker-blocking') {
        shouldResume = true;
        updatedThread = {
          ...thr,
          conversationStatus: 'triaged',
          executionStatus: 'queued',
          statusChip: 'Steer answered · queued for worker resume',
          updatedAt: nowIso,
        };
        saveThread(updatedThread);
      } else if (!staleReason && card.kind === 'standalone') {
        shouldCommitStandalone = true;
        updatedThread = {
          ...thr,
          conversationStatus: 'triaged',
          updatedAt: nowIso,
        };
        saveThread(updatedThread);
      } else {
        updatedThread = thr;
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    let resumeQueued = false;
    let standaloneCommitted = false;
    let commitResult = null;
    if (shouldResume && typeof queueResumeFn === 'function') {
      await queueResumeFn({
        threadId: updatedCard.threadId,
        sessionId: updatedCard.sessionId,
        cardId: updatedCard.cardId,
        executionRevision: updatedCard.executionRevision,
        artifactRevision: updatedCard.artifactRevision,
        answers: updatedCard.answer,
      });
      resumeQueued = true;
    }
    if (shouldCommitStandalone && typeof commitDecisionFn === 'function') {
      commitResult = await commitDecisionFn({
        threadId: updatedCard.threadId,
        cardId: updatedCard.cardId,
        proposalAction: updatedCard.proposalAction,
        proposalRevision: updatedCard.proposalRevision,
        targetRevisions: updatedCard.targetRevisions,
        answers: updatedCard.answer,
      });
      standaloneCommitted = true;
    }

    emit('forum.steering_card.answered', {
      cardId: updatedCard.cardId,
      threadId: updatedCard.threadId,
      applied: !staleReason,
      staleReason,
    });
    return {
      card: updatedCard,
      thread: updatedThread,
      applied: !staleReason,
      staleReason,
      resumed: resumeQueued,
      committed: standaloneCommitted,
      commitResult,
    };
  }

  function close() {
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    createThread,
    getThread,
    listThreads,
    listInputs,
    listAttachments,
    postInput,
    admitExecutionContract,
    setThreadMode,
    recordDeliverableVerification,
    attachSanitizedExecutionArtifact,
    emitSteeringCard,
    getSteeringCard,
    listSteeringCards,
    answerSteeringCard,
    close,
  };
}
