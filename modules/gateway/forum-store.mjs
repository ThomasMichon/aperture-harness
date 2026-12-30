import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { isSafeMetadataIdentifier, scrubSessionExcerpt } from '../excerpt-scrubber.mjs';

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
const MAX_HISTORY_BYTES_PER_KIND = 2 * 1024 * 1024;

export function forumArtifactScope(threadId) {
  const scope = `forum/${threadId}`;
  return scope.length <= 128 ? scope : `forum/sha256/${createHash('sha256').update(threadId).digest('hex')}`;
}

// Excluded raw fields that MUST NEVER enter Gateway storage, search indexes, or backups
// (matching Session Logging content exclusions in visions/session-logging.md & visions/forum-and-agenda.md).
const FORBIDDEN_ATTACHMENT_KEYS = new Set([
  'toolArguments', 'tool_arguments', 'toolOutput', 'tool_output', 'rawOutput', 'rawStdout', 'rawStderr',
  'rawAttachments', 'attachments', 'env', 'environment', 'credentials', 'secret', 'secrets',
  'token', 'tokens', 'authorization', 'rawTranscript', 'transcript', 'privatePaths',
]);

export class ForumStoreError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const makeError = (code, message) => new ForumStoreError(code, message);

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

function assertCurrentRevisions(thread, executionRevision, artifactRevision) {
  if (!Number.isSafeInteger(executionRevision) || !Number.isSafeInteger(artifactRevision)) {
    throw makeError('invalid-input', 'executionRevision and artifactRevision are required integers');
  }
  if (executionRevision !== thread.executionRevision || artifactRevision !== thread.artifactRevision) {
    throw makeError('stale-revision', `Thread "${thread.threadId}" is at (${thread.executionRevision}, ${thread.artifactRevision}), not (${executionRevision}, ${artifactRevision})`);
  }
}

function confirmedStop(result) {
  return result === true || (result?.hostSuspended !== false && (result?.stopped === true || result?.hostSuspended === true));
}

function fingerprint(value) {
  return createHash('sha256').update(JSON.stringify(value, (_key, item) => isPlainObject(item)
    ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]))
    : item)).digest('hex');
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch {}
}

export function assertSafeDatabasePaths(path, error = makeError) {
  let absolute = resolve(path);
  if (process.platform === 'darwin') {
    // Resolve only the OS-owned aliases, never a caller-controlled temp or storage root.
    for (const alias of ['/var', '/tmp']) {
      if (absolute.startsWith(`${alias}/`) && lstatSync(alias, { throwIfNoEntry: false })?.isSymbolicLink()
        && realpathSync.native(alias) === `/private${alias}`) {
        absolute = `/private${absolute}`;
        break;
      }
    }
  }
  const directories = [];
  for (let dir = dirname(absolute); ; dir = dirname(dir)) {
    directories.push(dir);
    if (dir === dirname(dir)) break;
  }
  for (const file of [...directories.reverse(), absolute, `${absolute}-wal`, `${absolute}-shm`, `${absolute}-journal`]) {
    if (lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw error('unsafe-path', 'SQLite files and their directory must not be symbolic links');
    }
  }
}

export function makeSnapshotStagingPrivate(path, error = makeError) {
  if (process.platform !== 'win32') {
    chmodSync(path, 0o700);
    return;
  }
  const script = `
    $ErrorActionPreference = 'Stop'
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
    [IO.Directory]::SetAccessControl($env:APERTURE_SNAPSHOT_STAGING, $acl)
  `.trim();
  runWindowsAclScript(script, { APERTURE_SNAPSHOT_STAGING: path }, error, 'Could not restrict snapshot staging to its owner');
}

function runWindowsAclScript(script, variables, error, message) {
  const root = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const secured = spawnSync(join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
      env: { ...process.env, ...variables }, windowsHide: true, timeout: 5000, encoding: 'utf8',
    });
  if (secured.error || secured.status !== 0) {
    throw error('unsafe-path', message);
  }
}

export function secureWindowsDatabasePaths(path, error = makeError, { directoryOnly = false } = {}) {
  if (process.platform !== 'win32') return;
  path = resolve(path);
  assertSafeDatabasePaths(path, error);
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const stat = lstatSync(`${path}${suffix}`, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1)) throw error('unsafe-path', 'SQLite requires regular, unlinked storage files');
  }
  const script = `
    $ErrorActionPreference = 'Stop'
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $path = $env:APERTURE_DATABASE_PATH
    $dir = [IO.Path]::GetDirectoryName($path)
    $allowedPaths = @($path, "$path-wal", "$path-shm", "$path-journal")
    $acl = [IO.Directory]::GetAccessControl($dir)
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $ownerOnly = $rules.Count -eq 1 -and $acl.AreAccessRulesProtected -and
      $rules[0].IdentityReference -eq $user -and
      $rules[0].AccessControlType -eq 'Allow' -and
      $rules[0].FileSystemRights -eq 'FullControl' -and
      $rules[0].InheritanceFlags.HasFlag([Security.AccessControl.InheritanceFlags]::ObjectInherit) -and
      $rules[0].PropagationFlags -eq 'None'
    if (!$ownerOnly) {
      # Changing inheritable directory permissions can rewrite child ACLs. Do not do that in a shared directory.
      foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
        if ($allowedPaths -notcontains $entry) { throw 'Shared database directory is not already owner-only' }
      }
      $privateDir = [Security.AccessControl.DirectorySecurity]::new()
      $privateDir.SetAccessRuleProtection($true, $false)
      $privateDir.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
      [IO.Directory]::SetAccessControl($dir, $privateDir)
    }
    if ($env:APERTURE_DATABASE_DIRECTORY_ONLY -eq '1') { return }
    foreach ($file in $allowedPaths) {
      if (![IO.File]::Exists($file)) { continue }
      $privateFile = [Security.AccessControl.FileSecurity]::new()
      $privateFile.SetAccessRuleProtection($true, $false)
      $privateFile.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user, 'FullControl', 'Allow'))
      [IO.File]::SetAccessControl($file, $privateFile)
    }
  `.trim();
  runWindowsAclScript(script, { APERTURE_DATABASE_PATH: path, APERTURE_DATABASE_DIRECTORY_ONLY: directoryOnly ? '1' : '0' }, error,
    'SQLite requires owner-only storage; use a dedicated private directory or secure the existing directory');
}

export function writeDatabaseSnapshot(db, destination, { error = makeError, stagingPrefix = '.forum-' } = {}) {
  const path = resolve(destination);
  const dir = dirname(path);
  assertSafeDatabasePaths(path, error);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertSafeDatabasePaths(path, error);
  const staging = mkdtempSync(join(dir, stagingPrefix));
  const temporary = join(staging, 'snapshot');
  try {
    makeSnapshotStagingPrivate(staging, error);
    db.prepare('VACUUM INTO ?').run(temporary);
    if (process.platform !== 'win32') chmodSync(temporary, 0o600);
    linkSync(temporary, path);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
  return path;
}

export function snapshotSqliteDatabase(source, destination) {
  const DatabaseSync = loadDatabaseSync();
  const path = resolve(source);
  assertSafeDatabasePaths(path);
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return writeDatabaseSnapshot(db, destination);
  } finally {
    db.close();
  }
}

export const snapshotForumDatabase = snapshotSqliteDatabase;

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
    const res = scrubSessionExcerpt(s, maxLen, { redactEmail: true });
    redacted ||= res.redacted;
    return res.text?.trim() || '';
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

  const model = isSafeMetadataIdentifier(raw.model) && /^(?:[\w.-]+\/)?[\w.-]+(?::[\w.-]+)?$/u.test(raw.model) ? raw.model : null;
  if (raw.model != null && model === null) redacted = true;
  const sanitized = {
    schemaVersion: FORUM_STORE_SCHEMA_VERSION,
    summary,
    model,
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
    const value = typeof val === 'string' ? val.trim()
      : q.type === 'multi-select' && Array.isArray(val) && val.every(v => typeof v === 'string') ? val.map(v => v.trim()).filter(Boolean)
      : val;
    if (value === undefined || value === null || value === '' || (q.type === 'multi-select' && Array.isArray(value) && !value.length)) {
      if (q.required) {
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
      normalized[q.id] = { value: value.slice(0, 4000) };
    } else if (q.type === 'single-select') {
      if (typeof val !== 'string' || !val.trim()) throw makeError('invalid-input', `Answer for "${q.id}" must be a string`);
      const allowed = new Set(q.options.map(o => o.value));
      if (!allowed.has(value) && !q.allowFreeText) {
        throw makeError('invalid-input', `Answer "${val}" is not an allowed option for "${q.id}"`);
      }
      normalized[q.id] = { value, ...(freeText ? { note: freeText } : {}) };
    } else if (q.type === 'multi-select') {
      if (!Array.isArray(value) || value.some(v => typeof v !== 'string')) throw makeError('invalid-input', `Answer for "${q.id}" must be an array of strings`);
      const allowed = new Set(q.options.map(o => o.value));
      if (!q.allowFreeText && value.some(v => !allowed.has(v))) {
        throw makeError('invalid-input', `Answer for "${q.id}" contains an unsupported option`);
      }
      normalized[q.id] = { value, ...(freeText ? { note: freeText } : {}) };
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
    assertSafeDatabasePaths(absPath);
    mkdirSync(dirname(absPath), { recursive: true, mode: 0o700 });
    assertSafeDatabasePaths(absPath);
    dbPath = absPath;
  }
  const db = new DatabaseSync(dbPath);
  try {
    const hasMeta = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'forum_meta'").get();
    const version = hasMeta && db.prepare("SELECT value FROM forum_meta WHERE key = 'schemaVersion'").get();
    if (version && version.value !== String(FORUM_STORE_SCHEMA_VERSION)) {
      const label = /^\d{1,16}$/u.test(version.value) ? version.value : '(invalid)';
      throw makeError('unsupported-schema', `Unsupported forum schemaVersion ${label}`);
    }
    if (!isMemory) {
      assertSafeDatabasePaths(dbPath);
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
    CREATE INDEX IF NOT EXISTS idx_forum_active_session ON forum_threads(active_session_id) WHERE active_session_id IS NOT NULL;
    CREATE TABLE IF NOT EXISTS forum_worker_bindings (
      session_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      execution_revision INTEGER NOT NULL,
      mode TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS forum_agenda_completions (
      session_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      execution_revision INTEGER NOT NULL,
      artifact_revision INTEGER,
      outcome TEXT NOT NULL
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
    CREATE INDEX IF NOT EXISTS idx_forum_attachment_history ON forum_attachments(thread_id);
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
    CREATE INDEX IF NOT EXISTS idx_forum_card_history ON forum_steering_cards(thread_id);
    CREATE TABLE IF NOT EXISTS forum_idempotency (
      operation TEXT NOT NULL,
      actor TEXT NOT NULL,
      request_key TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      result_json TEXT NOT NULL,
      PRIMARY KEY (operation, actor, request_key)
    );
    CREATE TABLE IF NOT EXISTS forum_steering_resumes (
      card_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL UNIQUE,
      doc_json TEXT NOT NULL
    );
    `);
    db.prepare('INSERT OR IGNORE INTO forum_meta (key, value) VALUES (?, ?)').run('schemaVersion', String(FORUM_STORE_SCHEMA_VERSION));
  } catch (err) {
    db.close();
    throw err;
  }

  const currentIso = () => new Date(nowMs()).toISOString();
  const emit = (type, detail = {}) => {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  };

  const unguardedTransaction = fn => fn(() => {});
  let withWriterLease = unguardedTransaction;
  function bindWriterLease(guard) {
    if (typeof guard !== 'function') throw new TypeError('Forum writer lease guard must be a function');
    if (withWriterLease !== unguardedTransaction && withWriterLease !== guard) {
      throw makeError('conflict', 'Forum store is already bound to another Gateway writer lease');
    }
    withWriterLease = guard;
  }

  const assertWriterLease = () => withWriterLease(check => check());
  let inboxWriteRevision = 0;

  function transaction(fn) {
    return withWriterLease(assertWritable => {
      db.exec('BEGIN IMMEDIATE');
      try {
        assertWritable();
        const result = fn();
        assertWritable();
        db.exec('COMMIT');
        inboxWriteRevision++;
        return result;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    });
  }

  function mutate(operation, actor, key, request, fn) {
    if (key === undefined) return { result: transaction(fn), replayed: false };
    if (typeof key !== 'string' || !key.trim() || key.length > 256) {
      throw makeError('invalid-input', 'idempotencyKey must be a non-empty string of at most 256 characters');
    }
    key = key.trim();
    const hash = fingerprint(request);
    return transaction(() => {
      const prior = db.prepare('SELECT fingerprint, result_json FROM forum_idempotency WHERE operation = ? AND actor = ? AND request_key = ?')
        .get(operation, actor, key);
      if (prior) {
        if (prior.fingerprint !== hash) throw makeError('conflict', 'idempotencyKey was already used with a different request');
        return { result: JSON.parse(prior.result_json), replayed: true };
      }
      const result = fn();
      db.prepare('INSERT INTO forum_idempotency VALUES (?, ?, ?, ?, ?)').run(operation, actor, key, hash, JSON.stringify(result));
      return { result, replayed: false };
    });
  }

  function getThread(threadId) {
    const row = db.prepare('SELECT doc_json FROM forum_threads WHERE thread_id = ?').get(assertSafeId(threadId, 'threadId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function getWorkerBinding(sessionId) {
    const sid = assertSafeId(sessionId, 'sessionId');
    const binding = db.prepare('SELECT thread_id AS threadId, execution_revision AS executionRevision, mode FROM forum_worker_bindings WHERE session_id = ?')
      .get(sid);
    if (binding) return { ...binding };
    const threads = db.prepare('SELECT doc_json FROM forum_threads WHERE active_session_id = ? LIMIT 2').all(sid);
    if (threads.length > 1) throw makeError('conflict', 'Session has multiple Forum Thread bindings');
    if (!threads.length) return null;
    const thread = JSON.parse(threads[0].doc_json);
    return { threadId: thread.threadId, executionRevision: thread.contract?.executionRevision, mode: thread.contract?.mode };
  }

  function rememberWorkerBinding(thread) {
    if (thread.activeSessionId && thread.contract) {
      db.prepare('INSERT OR IGNORE INTO forum_worker_bindings VALUES (?, ?, ?, ?)')
        .run(thread.activeSessionId, thread.threadId, thread.contract.executionRevision, thread.contract.mode);
    }
  }

  function bindDispatchedWorker(threadId, executionRevision, sessionId) {
    const sid = assertSafeId(sessionId, 'sessionId');
    return transaction(() => {
      const thread = getThread(threadId);
      if (thread?.mode !== 'Autopilot' || thread.executionRevision !== executionRevision
        || thread.contract?.executionRevision !== executionRevision || thread.contract.mode !== thread.mode
        || !['queued', 'running'].includes(thread.executionStatus) || thread.quiescenceState === 'pending-quiescence') {
        throw makeError('stale-revision', 'Forum execution changed before Agenda could bind its worker');
      }
      const binding = getWorkerBinding(sid);
      if (thread.activeSessionId === sid && binding?.threadId === threadId && binding.executionRevision === executionRevision) {
        return thread;
      }
      if (binding || thread.activeSessionId || thread.executionStatus !== 'queued') {
        throw makeError('conflict', 'Forum execution or Session already has a different worker binding');
      }
      const updated = saveThread({
        ...thread, activeSessionId: sid, executionStatus: 'running', quiescenceState: 'active',
        statusChip: 'Active: worker running (Autopilot)', updatedAt: currentIso(),
      });
      rememberWorkerBinding(updated);
      return updated;
    });
  }

  function hasAgendaCompletion(threadId, executionRevision, sessionId, outcome, artifactRevision) {
    return Boolean(db.prepare(`
      SELECT 1 FROM forum_agenda_completions
      WHERE session_id = ? AND thread_id = ? AND execution_revision = ? AND outcome = ? AND artifact_revision IS ?
    `).get(sessionId, threadId, executionRevision, outcome, artifactRevision ?? null));
  }

  function finishAgendaExecution(threadId, executionRevision, sessionId, outcome, artifactRevision) {
    return transaction(() => {
      if (hasAgendaCompletion(threadId, executionRevision, sessionId, outcome, artifactRevision)) return true;
      const thread = getThread(threadId);
      const binding = getWorkerBinding(sessionId);
      if (thread?.executionRevision !== executionRevision || thread.activeSessionId !== sessionId
        || binding?.executionRevision !== executionRevision || binding.threadId !== threadId) return false;
      if (outcome === 'verified') assertCurrentRevisions(thread, executionRevision, artifactRevision);
      const now = currentIso();
      supersedeWorkerBlockingCards(threadId, executionRevision, 'agenda-execution-finished', now);
      const status = outcome === 'verified' ? 'verified' : ['canceled', 'superseded'].includes(outcome) ? 'canceled' : 'parked';
      saveThread({
        ...thread, activeSessionId: null, executionStatus: status, quiescenceState: 'quiescent',
        deliverableVerified: status === 'verified', custodyUnresolved: false, custodyRetained: false,
        statusChip: `Agenda · ${status}`, updatedAt: now,
      });
      db.prepare('INSERT INTO forum_agenda_completions VALUES (?, ?, ?, ?, ?)')
        .run(sessionId, threadId, executionRevision, artifactRevision ?? null, outcome);
      return true;
    });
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
    actor = owner,
    idempotencyKey,
  } = {}) {
    const { result, replayed } = mutate('createThread', actor, idempotencyKey, {
      threadId, title, mode, parentThreadId, owner, initialBody, externalOrigin, metadata,
    }, () => {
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
      return doc;
    });
    if (!replayed) emit('forum.thread.created', { threadId: result.threadId, mode });
    return result;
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

  function inboxProjectionRevision() {
    return `${inboxWriteRevision}:${db.prepare('PRAGMA data_version').get().data_version}`;
  }

  function listInboxSources() {
    const documents = rows => rows.map(row => JSON.parse(row.doc_json));
    return {
      threads: documents(db.prepare(`SELECT doc_json FROM forum_threads
        WHERE conversation_status NOT IN ('resolved', 'archived') ORDER BY thread_id`).all()),
      cards: documents(db.prepare(`SELECT c.doc_json FROM forum_steering_cards AS c JOIN forum_threads AS t USING (thread_id)
        WHERE t.conversation_status NOT IN ('resolved', 'archived')
          AND (c.status = 'pending' OR (c.status = 'answered' AND json_extract(c.doc_json, '$.handoffPending') = 1))
        ORDER BY c.card_id`).all()),
    };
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

  function getAttachment(threadId, attachmentId) {
    const row = db.prepare('SELECT doc_json FROM forum_attachments WHERE thread_id = ? AND attachment_id = ?')
      .get(assertSafeId(threadId, 'threadId'), assertSafeId(attachmentId, 'attachmentId'));
    return row ? JSON.parse(row.doc_json) : null;
  }

  function pageThreadHistory(threadId, { limit = 20, cursors = {} } = {}) {
    threadId = assertSafeId(threadId, 'threadId');
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !isPlainObject(cursors)) {
      throw makeError('invalid-input', 'History limit must be an integer from 1 to 100; cursors must be an object');
    }
    const nextCursors = {};
    const page = { nextCursors };
    for (const [kind, table, column] of [
      ['inputs', 'forum_inputs', 'seq'],
      ['attachments', 'forum_attachments', 'rowid'],
      ['steeringCards', 'forum_steering_cards', 'rowid'],
    ]) {
      const after = Object.hasOwn(cursors, kind) ? cursors[kind] : 0;
      const entries = page[kind] = [];
      nextCursors[kind] = null;
      if (after === null) continue;
      if (!Number.isSafeInteger(after) || after < 0) throw makeError('invalid-input', `Invalid ${kind} cursor`);
      const rows = db.prepare(`SELECT ${column} AS cursor, doc_json FROM ${table}
        WHERE thread_id = ? AND ${column} > ? ORDER BY ${column} LIMIT ?`).iterate(threadId, after, limit + 1);
      let used = 0;
      let cursor = after;
      for (const row of rows) {
        const bytes = Buffer.byteLength(row.doc_json) + 1;
        if (entries.length >= limit || (entries.length && used + bytes > MAX_HISTORY_BYTES_PER_KIND)) {
          nextCursors[kind] = cursor;
          break;
        }
        if (bytes > MAX_HISTORY_BYTES_PER_KIND) throw makeError('history-entry-too-large', `Stored ${kind} entry exceeds the history response budget`);
        const record = JSON.parse(row.doc_json);
        if (kind === 'attachments') delete record.sanitized;
        entries.push(record);
        used += bytes;
        cursor = row.cursor;
      }
    }
    return page;
  }

  function listSteeringCards({ threadId = null, status = null, limit = 20, cursor = 0 } = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !Number.isSafeInteger(cursor) || cursor < 0) {
      throw makeError('invalid-input', 'Steering Card history needs a limit from 1 to 100 and a non-negative integer cursor');
    }
    const clauses = ['rowid > ?'];
    const params = [cursor];
    if (threadId) { clauses.push('thread_id = ?'); params.push(assertSafeId(threadId, 'threadId')); }
    if (status) {
      if (!STEERING_CARD_STATUSES.has(status)) throw makeError('invalid-input', 'Invalid Steering Card status');
      clauses.push('status = ?');
      params.push(status);
    }
    const rows = db.prepare(`SELECT rowid AS cursor, doc_json FROM forum_steering_cards
      WHERE ${clauses.join(' AND ')} ORDER BY rowid LIMIT ?`).iterate(...params, limit + 1);
    const cards = [];
    let used = 0;
    let last = cursor;
    for (const row of rows) {
      const bytes = Buffer.byteLength(row.doc_json) + 1;
      if (cards.length >= limit || (cards.length && used + bytes > MAX_HISTORY_BYTES_PER_KIND)) {
        return { cards, nextCursor: last };
      }
      if (bytes > MAX_HISTORY_BYTES_PER_KIND) throw makeError('history-entry-too-large', 'Stored card exceeds the history response budget');
      cards.push(JSON.parse(row.doc_json));
      used += bytes;
      last = row.cursor;
    }
    return { cards, nextCursor: null };
  }

  function getSteeringCard(cardId) {
    const row = db.prepare('SELECT doc_json FROM forum_steering_cards WHERE card_id = ?').get(assertSafeId(cardId, 'cardId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function hasOutstandingCards(threadId) {
    return Boolean(db.prepare(`
      SELECT 1 FROM forum_steering_cards WHERE thread_id = ? AND
        (status = 'pending' OR (status = 'answered' AND json_extract(doc_json, '$.handoffPending') = 1))
      LIMIT 1
    `).get(threadId));
  }

  /**
   * Records a typed input (`reply`, `steer`, `approval`, `external-evidence`) durably on a Thread:
   * - `reply`: conversation only; NEVER grants authority, promotes execution mode, or reopens completed execution!
   * - `external-evidence`: durable signal; NEVER promotes execution mode or grants operator authority!
   * - `steer`: actionable guidance; increments `executionRevision` when an execution contract is active
   *   (superseding stale worker-blocking Steering Cards) and coalesces wakeups without dropping inputs!
   * - `approval`: explicit operator grant bound to `(executionRevision, artifactRevision)`!
   */
  async function postInput({
    threadId,
    inputType = 'reply',
    actor = 'operator',
    isOperator = false,
    body = '',
    payload = null,
    expectedExecutionRevision = undefined,
    expectedArtifactRevision = undefined,
    stopActiveWritersFn = null,
    idempotencyKey,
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

    const { result, replayed } = mutate('postInput', actor, idempotencyKey, {
      threadId, inputType, body, payload, expectedExecutionRevision, expectedArtifactRevision,
    }, () => {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      const nowIso = currentIso();

      if (inputType === 'approval') {
        assertCurrentRevisions(thr, expectedExecutionRevision, expectedArtifactRevision);
      } else {
        if (expectedExecutionRevision !== undefined && Number(expectedExecutionRevision) !== thr.executionRevision) {
          throw makeError('stale-revision', `Input targets executionRevision ${expectedExecutionRevision}, but thread "${thr.threadId}" is at ${thr.executionRevision}`);
        }
        if (expectedArtifactRevision !== undefined && Number(expectedArtifactRevision) !== thr.artifactRevision) {
          throw makeError('stale-revision', `Input targets artifactRevision ${expectedArtifactRevision}, but thread "${thr.threadId}" is at ${thr.artifactRevision}`);
        }
      }

      let nextExecRev = thr.executionRevision;
      let nextConvStatus = thr.conversationStatus;
      let nextExecStatus = thr.executionStatus;
      let supersededCardIds = [];
      let fence = {};

      if (inputType === 'reply') {
        // Plain reply can reopen archived conversation for discussion, but NEVER reopens verified/canceled execution or promotes mode!
        if (nextConvStatus === 'archived' || nextConvStatus === 'resolved') {
          nextConvStatus = 'open';
        }
      } else if (inputType === 'steer') {
        if (thr.mode !== 'Discuss' && thr.contract && (['running', 'queued', 'blocked-on-steer', 'blocked-on-dep', 'awaiting-eval'].includes(thr.executionStatus) || thr.writerFence?.runnableAfterStop)) {
          nextExecRev += 1;
          supersededCardIds = supersedeWorkerBlockingCards(thr.threadId, thr.executionRevision, 'superseded-by-steer', nowIso);
          fence = revokeWriters(thr, nowIso, { reason: 'superseded-by-steer', previousMode: thr.mode, runnableAfterStop: true });
          nextExecStatus = thr.activeSessionId ? 'parked' : 'queued';
          nextConvStatus = hasOutstandingCards(thr.threadId) ? 'awaiting-operator' : 'triaged';
        }
      } else if (inputType === 'approval') {
        // Explicit operator approval binds to current (executionRevision, artifactRevision).
        if (nextConvStatus === 'awaiting-operator' && !hasOutstandingCards(thr.threadId)) nextConvStatus = 'triaged';
      }

      const thread = {
        ...thr,
        ...fence,
        conversationStatus: nextConvStatus,
        executionStatus: nextExecStatus,
        executionRevision: nextExecRev,
        deliverableVerified: nextExecRev === thr.executionRevision && thr.deliverableVerified,
        pendingWakeupCount: Number(thr.pendingWakeupCount || 0) + 1,
        updatedAt: nowIso,
      };
      saveThread(thread);
      const input = insertInputRow({
        threadId: thr.threadId,
        inputType,
        actor,
        body: cleanBody,
        payload,
        executionRevision: nextExecRev,
        artifactRevision: thr.artifactRevision,
        nowIso,
      });
      return { thread, input, supersededCardIds };
    });

    if (!replayed) emit('forum.input.posted', { threadId, inputId: result.input.inputId, inputType });
    return inputType === 'steer' && result.thread.quiescenceState === 'pending-quiescence'
      ? { ...result, ...await finishWriterFence(result.thread, stopActiveWritersFn) }
      : result;
  }

  function supersedeWorkerBlockingCards(threadId, oldExecRev, reason, nowIso) {
    db.prepare('DELETE FROM forum_steering_resumes WHERE thread_id = ?').run(threadId);
    const rows = db.prepare(`
      SELECT doc_json FROM forum_steering_cards
      WHERE thread_id = ? AND kind = 'worker-blocking' AND execution_revision <= ?
        AND (status = 'pending' OR (status = 'answered' AND json_extract(doc_json, '$.handoffPending') = 1))
    `).all(threadId, oldExecRev);
    const ids = [];
    for (const r of rows) {
      const card = JSON.parse(String(r.doc_json));
      const answer = card.answer ? { ...card.answer, applied: false, staleReason: reason } : null;
      saveCard({
        ...card, status: 'superseded', supersededReason: reason, handoffPending: false,
        ...(answer ? { answer, staleReason: reason } : {}), updatedAt: nowIso,
      });
      if (answer) updateCardAnswerHistory(card, answer, reason);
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
    idempotencyKey,
    validateActiveSessionFn = null,
  } = {}) {
    const { result, replayed } = mutate('admitContract', actor, idempotencyKey, {
      threadId, exitCriteria, venuePolicy, dependsOn, childSuccessPredicate, budgetUsd, activeSessionId,
    }, () => {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      const nowIso = currentIso();
      if (thr.mode === 'Discuss') {
        throw makeError('forbidden', `Cannot admit an execution contract on Thread "${thr.threadId}" while in Discuss mode (promote to Plan or Autopilot first)`);
      }
      if (budgetUsd !== null && (!Number.isFinite(Number(budgetUsd)) || Number(budgetUsd) < 0)) {
        throw makeError('invalid-input', 'budgetUsd must be a finite non-negative number');
      }
      if (thr.quiescenceState === 'pending-quiescence' || thr.activeSessionId) {
        throw makeError('conflict', 'Cannot admit a new contract while an existing worker is bound; fence it first');
      }
      const worker = activeSessionId ? assertSafeId(activeSessionId, 'activeSessionId') : null;
      // Active Host sessions use approve-all permissions; a Session metadata flag is not isolation.
      if (thr.mode === 'Plan' && (worker || venuePolicy?.readOnly === false)) {
        throw makeError('forbidden', 'Plan requires a read-only worker; this Host cannot run Plan on an active Session or grant writable Venues');
      }
      if (worker) {
        validateActiveSessionFn?.(worker);
        const existing = db.prepare('SELECT thread_id FROM forum_threads WHERE active_session_id = ? AND thread_id <> ? LIMIT 1')
          .get(worker, thr.threadId);
        if (existing) throw makeError('conflict', 'Session is already bound to another Forum Thread');
        if (getWorkerBinding(worker)) throw makeError('conflict', 'Forum worker Sessions cannot be reused for another execution revision');
      }
      const nextExecRev = thr.executionStatus === 'unadmitted' ? thr.executionRevision : thr.executionRevision + 1;
      supersedeWorkerBlockingCards(thr.threadId, thr.executionRevision, 'superseded-by-contract', nowIso);
      const contract = {
        executionRevision: nextExecRev,
        mode: thr.mode,
        readOnly: thr.mode === 'Plan',
        exitCriteria: Array.isArray(exitCriteria) ? exitCriteria.slice(0, 50) : [],
        venuePolicy: { ...(isPlainObject(venuePolicy) ? venuePolicy : {}), ...(thr.mode === 'Plan' ? { readOnly: true } : {}) },
        dependsOn: Array.isArray(dependsOn) ? dependsOn.map(d => assertSafeId(d, 'dependsOn')) : [],
        childSuccessPredicate: typeof childSuccessPredicate === 'string' ? childSuccessPredicate.trim().slice(0, 500) : null,
        budgetUsd: budgetUsd !== null ? Number(budgetUsd) : null,
        admittedBy: String(actor || 'moderator'),
        admittedAt: nowIso,
      };
      const admitted = saveThread({
        ...thr,
        conversationStatus: hasOutstandingCards(thr.threadId) ? 'awaiting-operator' : 'triaged',
        executionStatus: activeSessionId ? 'running' : 'queued',
        executionRevision: nextExecRev,
        activeSessionId: worker,
        statusChip: activeSessionId ? `Active: worker running (${thr.mode})` : `Queued · ${thr.mode}`,
        contract,
        quiescenceState: activeSessionId ? 'active' : 'quiescent',
        deliverableVerified: false,
        custodyUnresolved: Boolean(thr.custodyRetained || thr.custodyUnresolved),
        updatedAt: nowIso,
      });
      rememberWorkerBinding(admitted);
      return admitted;
    });
    if (!replayed) emit('forum.contract.admitted', { threadId, executionRevision: result.executionRevision, mode: result.mode });
    return result;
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
    idempotencyKey,
  } = {}) {
    if (!FORUM_MODES.has(mode)) {
      throw makeError('invalid-input', `Invalid thread mode "${mode}" (expected Discuss|Plan|Autopilot)`);
    }
    const { result, replayed } = mutate('setMode', actor, idempotencyKey, { threadId, mode, reason }, () => {
      const fresh = getThread(threadId);
      if (!fresh) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      if (fresh.mode === mode) return { thread: fresh, downgraded: false, supersededCardIds: [] };
      const downgraded = MODE_RANK[mode] < MODE_RANK[fresh.mode];
      const nowIso = currentIso();
      const nextExecRev = downgraded ? fresh.executionRevision + 1 : fresh.executionRevision;
      let supersededCardIds = [];
      if (downgraded) {
        supersededCardIds = supersedeWorkerBlockingCards(fresh.threadId, fresh.executionRevision, `mode-downgrade:${fresh.mode}->${mode}`, nowIso);
      }
      const parkExecution = downgraded && (
        mode === 'Discuss' || fresh.activeSessionId || fresh.deliverableVerified
        || ['queued', 'running', 'blocked-on-steer', 'blocked-on-dep', 'awaiting-eval'].includes(fresh.executionStatus)
      );
      const thread = saveThread({
        ...fresh,
        ...(downgraded ? revokeWriters(fresh, nowIso, {
          reason: reason || `mode-downgrade:${fresh.mode}->${mode}`,
          previousMode: fresh.mode,
          runnableAfterStop: false,
        }) : {}),
        mode,
        executionRevision: nextExecRev,
        ...(downgraded ? {
          executionStatus: parkExecution ? 'parked' : fresh.executionStatus,
          deliverableVerified: false,
        } : {}),
        statusChip: downgraded && fresh.activeSessionId ? `Downgraded to ${mode} · awaiting quiescence`
          : parkExecution ? `Parked · ${mode}` : `Mode: ${mode}`,
        updatedAt: nowIso,
      });
      return { thread, downgraded, supersededCardIds };
    });
    const completed = result.thread.quiescenceState === 'pending-quiescence'
      ? await finishWriterFence(result.thread, stopActiveWritersFn)
      : { writersStopped: !result.thread.activeSessionId, quiescenceDetail: null };
    if (!replayed) emit('forum.thread.mode_changed', { threadId, toMode: mode, downgraded: result.downgraded, actor, writersStopped: completed.writersStopped });
    return { ...result, ...completed };
  }

  function revokeWriters(thread, nowIso, writerFence) {
    rememberWorkerBinding(thread);
    return {
      mutationGrantsRevokedAt: nowIso,
      quiescenceState: thread.activeSessionId ? 'pending-quiescence' : 'quiescent',
      writerFence: thread.activeSessionId ? writerFence : null,
      quiescenceDetail: null,
      custodyRetained: Boolean(thread.activeSessionId || thread.custodyRetained),
      custodyUnresolved: Boolean(thread.activeSessionId || thread.custodyRetained || thread.custodyUnresolved),
    };
  }

  const writerStops = new Map();

  function getRetirableWorkerLease(sessionId) {
    const binding = getWorkerBinding(sessionId);
    const thread = binding?.threadId ? getThread(binding.threadId) : null;
    if (!thread || thread.activeSessionId !== sessionId || !Number.isSafeInteger(binding.executionRevision)) return null;
    const fenced = thread.quiescenceState === 'pending-quiescence' && thread.writerFence
      && binding.executionRevision < thread.executionRevision && binding.executionRevision === thread.contract?.executionRevision;
    if (binding.executionRevision !== thread.executionRevision && !fenced) return null;
    return { threadId: thread.threadId, executionRevision: thread.executionRevision, workerExecutionRevision: binding.executionRevision };
  }

  function retireWorkerLease({ threadId, sessionId, executionRevision, workerExecutionRevision = executionRevision, hasOpenCustody = false }) {
    return transaction(() => {
      const lease = getRetirableWorkerLease(sessionId);
      if (!lease || lease.threadId !== threadId || lease.executionRevision !== executionRevision
        || lease.workerExecutionRevision !== workerExecutionRevision) return false;
      const thread = getThread(threadId);
      const runnable = thread.executionStatus === 'running' || (thread.writerFence?.runnableAfterStop
        && thread.mode !== 'Discuss' && thread.executionStatus === 'parked');
      saveThread({
        ...thread,
        activeSessionId: null,
        quiescenceState: 'quiescent',
        writerFence: null,
        quiescenceDetail: null,
        ...(runnable ? { executionStatus: 'queued', statusChip: `Queued · ${thread.mode}` }
          : thread.writerFence && !thread.deliverableVerified ? { statusChip: `Mode: ${thread.mode} (quiescent)` } : {}),
        custodyRetained: thread.custodyRetained || hasOpenCustody,
        custodyUnresolved: thread.custodyUnresolved || hasOpenCustody,
        updatedAt: currentIso(),
      });
      return true;
    });
  }

  async function finishWriterFence(captured, stopActiveWritersFn) {
    const { threadId, activeSessionId: sessionId, executionRevision, mode, writerFence } = captured;
    const matchesFence = latest => latest?.executionRevision === executionRevision && latest.mode === mode
      && latest.activeSessionId === sessionId && latest.quiescenceState === 'pending-quiescence';
    const resultFor = latest => ({
      thread: latest,
      writersStopped: latest?.quiescenceState === 'quiescent' && !latest.activeSessionId,
      quiescenceDetail: latest?.quiescenceDetail ?? null,
    });
    const before = getThread(threadId);
    if (!matchesFence(before) || !sessionId || typeof stopActiveWritersFn !== 'function') return resultFor(before);
    const lockKey = `${threadId}\0${executionRevision}\0${mode}\0${sessionId}`;
    return singleFlight(writerStops, lockKey, async () => {
      if (!matchesFence(getThread(threadId))) return resultFor(getThread(threadId));
      assertWriterLease();
      let stopped = false;
      let detail = 'Worker suspension not confirmed';
      try {
        const stopRes = await stopActiveWritersFn({
          threadId,
          sessionId,
          previousMode: writerFence?.previousMode,
          nextMode: mode,
          reason: writerFence?.reason || 'pending writer quiescence',
        });
        stopped = confirmedStop(stopRes);
        detail = stopped ? null : (stopRes?.detail || detail);
      } catch (err) {
        detail = err?.message || String(err);
      }

      return transaction(() => {
        const latest = getThread(threadId);
        if (!matchesFence(latest)) return resultFor(latest);
        const runnable = stopped && writerFence?.runnableAfterStop && mode !== 'Discuss' && latest.executionStatus === 'parked';
        return resultFor(saveThread({
          ...latest,
          activeSessionId: stopped ? null : sessionId,
          quiescenceState: stopped ? 'quiescent' : 'pending-quiescence',
          writerFence: stopped ? null : writerFence,
          ...(runnable ? { executionStatus: 'queued' } : {}),
          statusChip: latest.deliverableVerified ? latest.statusChip : runnable ? `Queued · ${mode}`
            : stopped ? `Mode: ${mode} (quiescent)` : `Mode: ${mode} (pending writer quiescence)`,
          quiescenceDetail: detail,
          updatedAt: currentIso(),
        }));
      });
    });
  }

  /**
   * Marks deliverable verified separately from custody settlement:
   * If `openCustodyCount > 0`, reports `deliverableVerified: true, custodyUnresolved: true`
   * ("deliverable verified; custody unresolved") rather than closing clean!
   */
  function recordDeliverableVerification({ threadId, executionRevision, artifactRevision, openCustodyCount, actor = 'evaluator', idempotencyKey } = {}) {
    return mutate('verifyDeliverable', actor, idempotencyKey, { threadId, executionRevision, artifactRevision, openCustodyCount }, () => {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      assertCurrentRevisions(thr, executionRevision, artifactRevision);
      if (openCustodyCount !== undefined && (!Number.isSafeInteger(openCustodyCount) || openCustodyCount < 0)) {
        throw makeError('invalid-input', 'openCustodyCount must be a non-negative integer');
      }
      const hasCustody = openCustodyCount !== 0 || Boolean(thr.activeSessionId) || thr.quiescenceState !== 'quiescent';
      db.prepare('DELETE FROM forum_steering_resumes WHERE thread_id = ?').run(thr.threadId);
      return saveThread({
        ...thr,
        executionStatus: 'verified',
        deliverableVerified: true,
        custodyUnresolved: hasCustody,
        custodyRetained: hasCustody && thr.custodyRetained,
        conversationStatus: hasCustody || hasOutstandingCards(thr.threadId) ? 'awaiting-operator' : 'resolved',
        statusChip: hasCustody ? 'Deliverable verified · custody unresolved' : 'Verified · settled',
        updatedAt: currentIso(),
      });
    }).result;
  }

  /**
   * Stores a source-side sanitized Execution Attachment in Tier 2 CAS Object Store (when provided)
   * and records its immutable SHA-256 pointer on the Thread without streaming chat spam!
   */
  function attachSanitizedExecutionArtifact({
    threadId,
    payload,
    executionRevision,
    artifactRevision,
    artifactStore = null,
    bumpArtifactRevision = false,
    statusChip = null,
    actor = 'worker',
    idempotencyKey,
  } = {}) {
    const sanitized = sanitizeExecutionAttachment(payload);
    const cleanStatus = scrubSessionExcerpt(statusChip, 160, { redactEmail: true }).text?.trim();
    const { result, replayed } = mutate('attachArtifact', actor, idempotencyKey, {
      threadId, sanitized, executionRevision, artifactRevision, bumpArtifactRevision, statusChip: cleanStatus,
    }, () => {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      assertCurrentRevisions(thr, executionRevision, artifactRevision);
      if (thr.quiescenceState === 'pending-quiescence') {
        throw makeError('conflict', 'Cannot attach an artifact while the worker is being fenced');
      }
      const bytes = Buffer.from(`${JSON.stringify(sanitized)}\n`, 'utf8');
      const put = typeof artifactStore?.put === 'function' ? artifactStore.put(bytes, {
        scopeKey: forumArtifactScope(thr.threadId),
        mediaType: 'application/json',
        retentionClass: 'non-regenerable',
      }) : null;
      const sha256 = put?.sha256 ?? createHash('sha256').update(bytes).digest('hex');
      const sizeBytes = put?.sizeBytes ?? bytes.length;
      const nowIso = currentIso();
      const nextArtRev = artifactRevision + (bumpArtifactRevision ? 1 : 0);
      const attachmentId = `fatt-${randomUUID().slice(0, 12)}`;
      const attachment = {
        attachmentId,
        threadId: thr.threadId,
        executionRevision,
        artifactRevision,
        ...(bumpArtifactRevision ? { resultingArtifactRevision: nextArtRev } : {}),
        sha256,
        sizeBytes,
        storedInTier2: Boolean(put),
        sanitized,
        createdAt: nowIso,
      };
      db.prepare(`
        INSERT INTO forum_attachments (attachment_id, thread_id, execution_revision, artifact_revision, sha256, size_bytes, doc_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(attachmentId, thr.threadId, executionRevision, artifactRevision, sha256, sizeBytes, JSON.stringify(attachment), nowIso);

      const invalidatedVerification = bumpArtifactRevision && thr.deliverableVerified;
      const resume = bumpArtifactRevision && db.prepare('SELECT doc_json FROM forum_steering_resumes WHERE thread_id = ?').get(thr.threadId);
      const invalidatedResume = resume && JSON.parse(resume.doc_json).artifactRevision !== null;
      if (invalidatedResume) db.prepare('DELETE FROM forum_steering_resumes WHERE thread_id = ?').run(thr.threadId);
      const invalidatedCards = bumpArtifactRevision && invalidateArtifactBoundCards(thr, nowIso);
      const fenceWorker = invalidatedResume || invalidatedCards;
      const thread = saveThread({
        ...thr,
        artifactRevision: nextArtRev,
        ...(invalidatedVerification ? {
          deliverableVerified: false,
          executionStatus: 'awaiting-eval',
          conversationStatus: 'triaged',
          statusChip: 'Artifact changed · awaiting evaluation',
        } : {}),
        ...(cleanStatus ? { statusChip: cleanStatus } : {}),
        ...(fenceWorker ? {
          ...revokeWriters(thr, nowIso, { reason: 'artifact-changed-after-steering', previousMode: thr.mode, runnableAfterStop: true }),
          executionStatus: 'parked',
          ...(thr.conversationStatus === 'awaiting-operator' && !hasOutstandingCards(thr.threadId) ? { conversationStatus: 'triaged' } : {}),
          statusChip: 'Artifact changed · confirm worker suspension to requeue',
        } : {}),
        updatedAt: nowIso,
      });
      return { thread, attachment };
    });
    if (!replayed) emit('forum.attachment.added', { threadId, attachmentId: result.attachment.attachmentId, sha256: result.attachment.sha256 });
    return result;
  }

  function invalidateArtifactBoundCards(thread, nowIso) {
    if (!thread.activeSessionId || !['blocked-on-steer', 'queued'].includes(thread.executionStatus)) return false;
    const rows = db.prepare(`
      SELECT doc_json FROM forum_steering_cards WHERE thread_id = ? AND kind = 'worker-blocking'
        AND execution_revision = ? AND artifact_revision <= ? AND session_id = ?
        AND (status = 'pending' OR status = 'answered')
    `).all(thread.threadId, thread.executionRevision, thread.artifactRevision, thread.activeSessionId);
    let invalidated = false;
    const staleReason = 'artifactRevision-mismatch';
    for (const row of rows) {
      const card = JSON.parse(row.doc_json);
      if (card.status === 'answered' && !card.handoffPending) {
        // A remote resume queue can also have an accepted answer without a local outbox row.
        if (thread.executionStatus === 'queued' && card.artifactRevision === thread.artifactRevision && card.answer?.applied) invalidated = true;
        continue;
      }
      invalidated = true;
      const answer = card.answer ? { ...card.answer, applied: false, staleReason } : null;
      saveCard({ ...card, status: 'stale', staleReason, answer, handoffPending: false, updatedAt: nowIso });
      if (answer) updateCardAnswerHistory(card, answer, staleReason);
    }
    return invalidated;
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
    expectedExecutionRevision,
    expectedArtifactRevision,
    bindArtifactRevision = true,
    proposalRevision = 1,
    targetRevisions = {},
    proposalAction = null,
    suspendWorkerFn = null,
    isActiveWorkerFn = null,
    isSuspensionCurrentFn = null,
    actor = 'worker',
    idempotencyKey,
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

    const { result, replayed } = mutate('emitSteeringCard', actor, idempotencyKey, {
      threadId, kind, title, contextBrief, evidenceLinks, questions, sessionId, expectedExecutionRevision, expectedArtifactRevision,
      bindArtifactRevision, proposalRevision, targetRevisions, proposalAction,
    }, () => {
      const thr = getThread(threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${threadId}`);
      const nowIso = currentIso();
      const cardId = `scard-${randomUUID().slice(0, 12)}`;
      let cardDoc;
      let updatedThread;
      if (kind === 'worker-blocking') {
        const effSession = assertSafeId(sessionId, 'sessionId');
        assertCurrentRevisions(thr, expectedExecutionRevision, expectedArtifactRevision);
        if (effSession && thr.executionStatus === 'blocked-on-steer') {
          const existing = db.prepare(`
            SELECT doc_json FROM forum_steering_cards
            WHERE thread_id = ? AND kind = 'worker-blocking' AND status IN ('pending', 'answered') AND execution_revision = ? AND session_id = ?
            ORDER BY rowid DESC LIMIT 1
          `).get(thr.threadId, thr.executionRevision, effSession);
          const card = existing && JSON.parse(existing.doc_json);
          if (card && (card.status === 'pending' || card.handoffPending)
            && !workerCardStaleReason(card, thr)) return { card, thread: thr, recovered: true };
        }
        if (thr.mode === 'Discuss' || !thr.contract || thr.executionStatus !== 'running'
          || thr.quiescenceState !== 'active' || !effSession || effSession !== thr.activeSessionId
          || (isActiveWorkerFn && !isActiveWorkerFn(effSession))) {
          throw makeError('conflict', 'A worker-blocking Steering Card requires a running admitted execution and its matching active worker');
        }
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
          sessionId: effSession,
          workerSuspended: false,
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
      return { card: cardDoc, thread: updatedThread, workerSuspended: false };
    });
    if (!replayed && !result.recovered) emit('forum.steering_card.emitted', { cardId: result.card.cardId, threadId, kind });
    if (kind !== 'worker-blocking') return result;
    const thread = getThread(threadId);
    assertCurrentRevisions(thread, expectedExecutionRevision, expectedArtifactRevision);
    if (thread.activeSessionId !== sessionId.trim()) throw makeError('stale-revision', 'Steering Card worker is no longer bound');
    return finishCardSuspension(result.card.cardId, suspendWorkerFn, isSuspensionCurrentFn);
  }

  function saveCard(card) {
    db.prepare('UPDATE forum_steering_cards SET status = ?, doc_json = ?, updated_at = ? WHERE card_id = ?')
      .run(card.status, JSON.stringify(card), card.updatedAt, card.cardId);
    return card;
  }

  function workerCardStaleReason(card, thread, executionStatus = 'blocked-on-steer') {
    if (thread.executionRevision !== card.executionRevision) return 'executionRevision-mismatch';
    if (card.artifactRevision !== null && thread.artifactRevision !== card.artifactRevision) return 'artifactRevision-mismatch';
    if (!card.sessionId || thread.activeSessionId !== card.sessionId || thread.quiescenceState !== 'active'
      || thread.mode === 'Discuss' || thread.executionStatus !== executionStatus) return 'worker-no-longer-current';
    return null;
  }

  const cardSuspensions = new Map();
  function confirmedCardSuspension(card, isSuspensionCurrentFn) {
    return card.workerSuspended === true && (!isSuspensionCurrentFn || isSuspensionCurrentFn(card));
  }

  function finishCardSuspension(cardId, suspendWorkerFn, isSuspensionCurrentFn) {
    return singleFlight(cardSuspensions, cardId, async () => {
      let card = getSteeringCard(cardId);
      let thread = getThread(card.threadId);
      let suspensionDetail = card.suspensionDetail ?? null;
      if ((card.status === 'pending' || card.handoffPending) && !confirmedCardSuspension(card, isSuspensionCurrentFn) && !workerCardStaleReason(card, thread)
        && typeof suspendWorkerFn === 'function') {
        assertWriterLease();
        let stopped = false;
        let suspensionBinding = null;
        try {
          const res = await suspendWorkerFn({
            sessionId: card.sessionId,
            threadId: card.threadId,
            cardId,
            reason: `steering-card:${cardId}`,
          });
          stopped = confirmedStop(res);
          suspensionBinding = stopped ? res?.suspensionBinding ?? null : null;
          suspensionDetail = stopped ? null : (res?.detail || 'Worker suspension not confirmed');
        } catch (err) {
          suspensionDetail = err?.message || String(err);
        }
        transaction(() => {
          card = getSteeringCard(cardId);
          thread = getThread(card.threadId);
          if ((card.status === 'pending' || card.handoffPending) && !workerCardStaleReason(card, thread)) {
            card = saveCard({ ...card, workerSuspended: stopped, suspensionBinding, suspensionDetail, updatedAt: currentIso() });
          }
        });
      }
      return { card, thread, workerSuspended: confirmedCardSuspension(card, isSuspensionCurrentFn), suspensionDetail };
    });
  }

  async function singleFlight(pending, id, fn) {
    if (pending.has(id)) return pending.get(id);
    const promise = Promise.resolve().then(fn);
    pending.set(id, promise);
    try {
      return await promise;
    } finally {
      pending.delete(id);
    }
  }

  const cardHandoffs = new Map();
  async function answerSteeringCard({
    cardId,
    answers,
    actor = 'operator',
    queueResumeFn = null,
    isSuspensionCurrentFn = null,
    resolveDecisionRevisionsFn = null,
    commitDecisionFn = null,
    idempotencyKey,
  } = {}) {
    cardId = assertSafeId(cardId, 'cardId');
    function assertSuspended(card) {
      if (!confirmedCardSuspension(card, isSuspensionCurrentFn)) {
        throw makeError('suspend-unconfirmed', 'Confirm worker suspension again before answering this Steering Card');
      }
    }
    const { result: alreadyAnswered, replayed } = mutate('answerSteeringCard', actor, idempotencyKey, { cardId, answers }, () => {
      const card = getSteeringCard(cardId);
      if (!card) throw makeError('not-found', `Steering Card not found: ${cardId}`);
      if (card.answer) return true;
      const thr = getThread(card.threadId);
      if (!thr) throw makeError('not-found', `Forum thread not found: ${card.threadId}`);

      const staleReason = card.status === 'superseded' || card.status === 'stale'
        ? card.supersededReason || `card-already-${card.status}`
        : card.kind === 'worker-blocking' ? workerCardStaleReason(card, thr) : null;
      if (!staleReason) {
        if (card.kind === 'standalone' && typeof commitDecisionFn !== 'function') {
          throw makeError('unsupported-action', 'No trusted decision handler is registered for this Steering Card');
        }
        if (card.kind === 'worker-blocking') assertSuspended(card);
        if (card.kind === 'worker-blocking' && typeof queueResumeFn !== 'function') {
          throw makeError('resume-unavailable', 'No durable worker resume queue is configured');
        }
      }

      const nowIso = currentIso();
      const answerRecord = {
        ...validateCardAnswers(card.questions, answers),
        answeredBy: String(actor || 'operator'),
        answeredAt: nowIso,
        applied: false,
        ...(staleReason ? { staleReason } : {}),
      };
      const input = insertInputRow({
        threadId: thr.threadId,
        inputType: 'approval',
        actor,
        body: cardAnswerBody(card, staleReason),
        payload: { cardId: card.cardId, kind: card.kind, ...answerRecord },
        executionRevision: thr.executionRevision,
        artifactRevision: thr.artifactRevision,
        nowIso,
      });
      saveCard({
        ...card,
        status: staleReason ? 'stale' : 'answered',
        answer: answerRecord,
        answerInputId: input.inputId,
        handoffPending: !staleReason,
        ...(staleReason ? { staleReason } : {}),
        updatedAt: nowIso,
      });
      return false;
    });
    const result = await singleFlight(cardHandoffs, cardId, async () => {
      const card = getSteeringCard(cardId);
      if (!card.handoffPending) return cardAnswerResult(card);
      assertWriterLease();
      const request = {
        threadId: card.threadId,
        cardId,
        idempotencyKey: cardId,
        answers: { answers: card.answer.answers, ...(card.answer.note ? { note: card.answer.note } : {}) },
      };
      let staleReason = null;
      let commitResult = null;
      let resumeRequest = null;
      const localQueue = queueResumeFn === queueSteeringResume;
      if (card.kind === 'worker-blocking') {
        staleReason = workerCardStaleReason(card, getThread(card.threadId));
        if (!staleReason) {
          assertSuspended(card);
          if (typeof queueResumeFn !== 'function') throw makeError('resume-unavailable', 'No durable worker resume queue is configured');
          resumeRequest = { ...request, sessionId: card.sessionId, executionRevision: card.executionRevision, artifactRevision: card.artifactRevision };
          if (!localQueue) {
            const accepted = await queueResumeFn(resumeRequest);
            if (accepted === false || accepted?.accepted === false) throw makeError('resume-unavailable', 'Worker resume queue did not accept the handoff');
          }
        }
      } else {
        if (typeof commitDecisionFn !== 'function') throw makeError('unsupported-action', 'No trusted decision handler is registered for this Steering Card');
        const current = await resolveDecisionRevisionsFn?.(card);
        if (!Number.isSafeInteger(current?.proposalRevision) || !isPlainObject(current?.targetRevisions)) {
          staleReason = 'authoritative-revisions-unavailable';
        } else if (card.proposalRevision !== current.proposalRevision) {
          staleReason = 'proposalRevision-mismatch';
        } else if (Object.keys(card.targetRevisions).length !== Object.keys(current.targetRevisions).length
          || Object.entries(card.targetRevisions).some(([key, rev]) =>
          !Object.hasOwn(current.targetRevisions, key) || current.targetRevisions[key] !== rev)) {
          staleReason = 'targetRevision-mismatch';
        } else {
          // Handlers must compare the expected revisions at commit time and deduplicate by card ID.
          assertWriterLease();
          commitResult = await commitDecisionFn({ ...request, proposalAction: card.proposalAction, proposalRevision: card.proposalRevision, targetRevisions: card.targetRevisions });
          if (commitResult?.stale === true) staleReason = 'authoritative-revisions-changed';
          else if (commitResult === false || commitResult?.accepted === false) throw makeError('decision-unavailable', 'Decision handler did not accept the handoff');
        }
      }
      const finished = transaction(() => {
        const latest = getSteeringCard(cardId);
        if (!latest.handoffPending) return latest;
        const thr = getThread(latest.threadId);
        if (latest.kind === 'worker-blocking') {
          staleReason ||= workerCardStaleReason(latest, thr);
          if (!staleReason) assertSuspended(latest);
        }
        // The Hub's local outbox and the applied answer become visible together.
        if (!staleReason && resumeRequest && localQueue) enqueueSteeringResume(resumeRequest);
        const nowIso = currentIso();
        const answer = { ...latest.answer, applied: !staleReason, ...(staleReason ? { staleReason } : {}) };
        const updated = saveCard({
          ...latest,
          status: staleReason ? 'stale' : 'answered',
          answer,
          handoffPending: false,
          ...(staleReason ? { staleReason } : {}),
          ...(commitResult != null && !staleReason ? { commitResult } : {}),
          updatedAt: nowIso,
        });
        updateCardAnswerHistory(latest, answer, staleReason);
        const clearAwaiting = thr.conversationStatus === 'awaiting-operator' && !hasOutstandingCards(thr.threadId);
        const queuedWorker = !staleReason && latest.kind === 'worker-blocking';
        if (queuedWorker || (clearAwaiting && (!staleReason || latest.kind === 'standalone'))) {
          saveThread({
            ...thr,
            conversationStatus: clearAwaiting ? 'triaged' : thr.conversationStatus,
            ...(queuedWorker ? {
              executionStatus: 'queued',
              statusChip: 'Steer answered · queued for worker resume',
            } : {}),
            updatedAt: nowIso,
          });
        }
        return updated;
      });
      emit('forum.steering_card.answered', { cardId, threadId: card.threadId, applied: finished.answer.applied, staleReason: finished.staleReason ?? staleReason });
      return cardAnswerResult(finished);
    });
    return { ...result, deduplicated: replayed || alreadyAnswered };
  }

  function cardAnswerBody(card, staleReason) {
    return `Answered Steering Card "${card.title}"${staleReason ? ` (recorded only — stale: ${staleReason})` : ''}`;
  }

  function updateCardAnswerHistory(card, answer, staleReason) {
    const record = db.prepare('SELECT doc_json FROM forum_inputs WHERE input_id = ?').get(card.answerInputId);
    if (!record) return;
    const input = {
      ...JSON.parse(record.doc_json),
      body: cardAnswerBody(card, staleReason),
      payload: { cardId: card.cardId, kind: card.kind, ...answer },
    };
    db.prepare('UPDATE forum_inputs SET doc_json = ? WHERE input_id = ?').run(JSON.stringify(input), card.answerInputId);
  }

  function cardAnswerResult(card) {
    return {
      card,
      thread: getThread(card.threadId),
      applied: card.answer.applied,
      staleReason: card.staleReason ?? null,
      resumed: card.answer.applied && card.kind === 'worker-blocking',
      committed: card.answer.applied && card.kind === 'standalone',
      commitResult: card.commitResult ?? null,
    };
  }

  function queueSteeringResume(request) {
    return transaction(() => enqueueSteeringResume(request));
  }

  function enqueueSteeringResume(request) {
    const card = getSteeringCard(request.cardId);
    const thread = card && getThread(card.threadId);
    if (!card?.handoffPending || !card.workerSuspended || workerCardStaleReason(card, thread)
      || request.threadId !== card.threadId || request.sessionId !== card.sessionId
      || request.executionRevision !== card.executionRevision || request.artifactRevision !== card.artifactRevision) {
      throw makeError('stale-revision', 'Worker resume no longer matches its admitted execution');
    }
    const prior = db.prepare('SELECT 1 FROM forum_steering_resumes WHERE card_id = ?').get(card.cardId);
    if (prior) return { accepted: true };
    if (db.prepare('SELECT COUNT(*) AS count FROM forum_steering_resumes').get().count >= 512) {
      throw makeError('resume-queue-full', 'Worker resume queue is full; retry this Steering Card answer later');
    }
    db.prepare('INSERT INTO forum_steering_resumes VALUES (?, ?, ?)').run(card.cardId, card.threadId, JSON.stringify(request));
    return { accepted: true };
  }

  function listSteeringResumes() {
    return db.prepare('SELECT doc_json FROM forum_steering_resumes ORDER BY rowid').all()
      .map(row => JSON.parse(row.doc_json))
      .filter(item => getSteeringCard(item.cardId)?.answer?.applied && !workerCardStaleReason(item, getThread(item.threadId), 'queued'));
  }

  function hasSteeringResume({ cardId, threadId, executionRevision, sessionId }) {
    const card = getSteeringCard(cardId);
    const thread = card && getThread(card.threadId);
    if (!thread || card.kind !== 'worker-blocking' || !card.answer?.applied || card.threadId !== threadId
      || card.executionRevision !== executionRevision || card.sessionId !== sessionId) return false;
    // Keep the last acknowledgement usable if Agenda loses its writer before committing the resume.
    if (thread.steeringResumeCardId === cardId && !workerCardStaleReason(card, thread, 'running')) return true;
    return !workerCardStaleReason(card, thread, 'queued')
      && Boolean(db.prepare('SELECT 1 FROM forum_steering_resumes WHERE card_id = ?').get(cardId));
  }

  function acknowledgeSteeringResume(cardId) {
    return transaction(() => {
      const row = db.prepare('SELECT doc_json FROM forum_steering_resumes WHERE card_id = ?').get(cardId);
      if (!row) return false;
      const item = JSON.parse(row.doc_json);
      const thread = getThread(item.threadId);
      if (!getSteeringCard(cardId)?.answer?.applied || workerCardStaleReason(item, thread, 'queued')) return false;
      db.prepare('DELETE FROM forum_steering_resumes WHERE card_id = ?').run(cardId);
      saveThread({ ...thread, executionStatus: 'running', steeringResumeCardId: cardId,
        statusChip: `Active: worker running (${thread.mode})`, updatedAt: currentIso() });
      return true;
    });
  }

  function close() {
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    createThread,
    getThread,
    listInboxSources,
    inboxProjectionRevision,
    getWorkerBinding,
    bindDispatchedWorker,
    hasAgendaCompletion,
    finishAgendaExecution,
    bindWriterLease,
    listThreads,
    listInputs,
    listAttachments,
    getAttachment,
    pageThreadHistory,
    postInput,
    admitExecutionContract,
    retireWorkerLease,
    getRetirableWorkerLease,
    setThreadMode,
    recordDeliverableVerification,
    retryWriterFence: finishWriterFence,
    attachSanitizedExecutionArtifact,
    emitSteeringCard,
    getSteeringCard,
    listSteeringCards,
    answerSteeringCard,
    queueSteeringResume,
    listSteeringResumes,
    hasSteeringResume,
    acknowledgeSteeringResume,
    snapshot: destination => writeDatabaseSnapshot(db, destination),
    close,
  };
}
