import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';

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

export const ROUTINE_STATES = Object.freeze(new Set([
  'idle', 'running', 'awaiting-eval', 'paused', 'completed', 'escalated',
]));

export const EVALUATOR_VERDICTS = Object.freeze(new Set([
  'pass', 'fail', 'not-yet', 'cannot-verify',
]));

export const FORUM_LENSES = Object.freeze(new Set([
  'operator-inbox', 'automated-routines', 'global-agenda', 'fleet-topology',
]));

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{0,127}$/iu;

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

export function openRoutinesAndInboxStore(dbPath, {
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

  const curVer = db.prepare('SELECT value FROM routines_meta WHERE key = ?').get('schemaVersion');
  if (!curVer) {
    db.prepare('INSERT INTO routines_meta (key, value) VALUES (?, ?)').run('schemaVersion', String(ROUTINES_SCHEMA_VERSION));
  } else if (Number(curVer.value) > ROUTINES_SCHEMA_VERSION) {
    db.close();
    throw makeError('unsupported-schema', `Unsupported routines schemaVersion ${curVer.value}`);
  }
  db.prepare('INSERT OR IGNORE INTO routines_meta (key, value) VALUES (?, ?)').run('inboxSnapshotRev', '1');
  db.prepare('INSERT OR IGNORE INTO routines_meta (key, value) VALUES (?, ?)').run('inboxSeq', '0');

  const currentIso = () => new Date(nowMs()).toISOString();
  const emit = (type, detail = {}) => {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  };

  function getInboxSnapshotRev() {
    return Number(db.prepare('SELECT value FROM routines_meta WHERE key = ?').get('inboxSnapshotRev')?.value || 1);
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

  // --- Automated Routines & Graduation ---

  function registerRoutine({
    routineId = null,
    title,
    sourceThreadId = null,
    triggerKind = 'schedule',
    scheduleCron = null,
    exitCriteria = [],
    maxRemediationAttempts = 2,
    remediationBackoffMs = 60_000,
    cannotVerifyBackoffMs = 300_000,
    owner = 'operator',
    metadata = {},
  } = {}) {
    const id = routineId ? assertSafeId(routineId, 'routineId') : `rtn-${randomUUID().slice(0, 12)}`;
    if (typeof title !== 'string' || !title.trim()) throw makeError('invalid-input', 'Routine title must be non-empty');
    const nowIso = currentIso();
    const doc = {
      schemaVersion: ROUTINES_SCHEMA_VERSION,
      routineId: id,
      title: title.trim().slice(0, 256),
      sourceThreadId: sourceThreadId ? assertSafeId(sourceThreadId, 'sourceThreadId') : null,
      triggerKind: String(triggerKind || 'schedule'),
      scheduleCron: typeof scheduleCron === 'string' ? scheduleCron.trim() : null,
      exitCriteria: Array.isArray(exitCriteria) ? exitCriteria.slice(0, 20) : [],
      remediationPolicy: {
        maxAttempts: Math.max(0, Math.min(20, Number(maxRemediationAttempts ?? 2))),
        backoffMs: Math.max(1000, Number(remediationBackoffMs ?? 60_000)),
        cannotVerifyBackoffMs: Math.max(1000, Number(cannotVerifyBackoffMs ?? 300_000)),
      },
      state: 'idle',
      owner: String(owner || 'operator'),
      metadata: isPlainObject(metadata) ? metadata : {},
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    db.prepare(`
      INSERT INTO routines (routine_id, title, source_thread_id, state, doc_json, created_at, updated_at)
      VALUES (?, ?, ?, 'idle', ?, ?, ?)
      ON CONFLICT(routine_id) DO UPDATE SET
        title = excluded.title,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(id, doc.title, doc.sourceThreadId, JSON.stringify(doc), nowIso, nowIso);
    emit('routine.registered', { routineId: id, sourceThreadId: doc.sourceThreadId });
    return doc;
  }

  /**
   * Graceful Forum-to-Routine graduation: binds an approved exploratory Forum Thread into a
   * Gateway-managed Routine while keeping mechanical occurrences in `automated-routines` lens!
   */
  function graduateThreadToRoutine({ threadId, title, scheduleCron, exitCriteria = [], approvedBy = 'operator', maxRemediationAttempts = 2 }) {
    const safeThread = assertSafeId(threadId, 'threadId');
    return registerRoutine({
      title,
      sourceThreadId: safeThread,
      triggerKind: 'schedule',
      scheduleCron,
      exitCriteria,
      maxRemediationAttempts,
      owner: approvedBy,
      metadata: { graduatedFromThreadId: safeThread, graduatedAt: currentIso() },
    });
  }

  function getRoutine(routineId) {
    const row = db.prepare('SELECT doc_json FROM routines WHERE routine_id = ?').get(assertSafeId(routineId, 'routineId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function getOccurrence(occurrenceId) {
    const row = db.prepare('SELECT doc_json FROM routine_occurrences WHERE occurrence_id = ?').get(assertSafeId(occurrenceId, 'occurrenceId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  /**
   * Starts a Routine occurrence with:
   * - Stable logical `occurrenceId` derived from `(routineId, scheduleSlotKey)` (recovery-incarnation independent!).
   * - Strict idempotency deduplication (replaying same slot or `idempotencyKey` NEVER spawns a duplicate session!).
   * - Dedicated fresh AHP session per occurrence by default (never appending occurrence after occurrence into one long session!).
   */
  async function startOccurrence({
    routineId,
    scheduleSlotKey,
    idempotencyKey = null,
    spawnFreshSessionFn = null,
  } = {}) {
    const routine = getRoutine(routineId);
    if (!routine) throw makeError('not-found', `Routine not found: ${routineId}`);
    if (routine.state === 'paused') {
      throw makeError('conflict', `Routine "${routine.routineId}" is paused`);
    }
    const occurrenceId = deriveLogicalOccurrenceId(routine.routineId, scheduleSlotKey);
    const idemKey = idempotencyKey ? String(idempotencyKey).trim() : occurrenceId;

    const existing = getOccurrence(occurrenceId)
      || (() => {
        const byKey = db.prepare('SELECT doc_json FROM routine_occurrences WHERE idempotency_key = ?').get(idemKey);
        return byKey ? JSON.parse(String(byKey.doc_json)) : null;
      })();
    if (existing) {
      return { occurrence: existing, deduplicated: true, freshSessionSpawned: false };
    }

    // Spawn a dedicated fresh AHP session for this occurrence!
    const spawned = typeof spawnFreshSessionFn === 'function'
      ? await spawnFreshSessionFn({ routineId: routine.routineId, occurrenceId, scheduleSlotKey })
      : { sessionId: `ahp-fresh-${randomUUID().slice(0, 12)}` };
    const sessionId = assertSafeId(spawned?.sessionId || `ahp-fresh-${randomUUID().slice(0, 12)}`, 'sessionId');

    const nowIso = currentIso();
    const occ = {
      schemaVersion: ROUTINES_SCHEMA_VERSION,
      occurrenceId,
      routineId: routine.routineId,
      scheduleSlotKey: String(scheduleSlotKey),
      idempotencyKey: idemKey,
      sessionId,
      freshSession: true,
      state: 'running',
      executionRevision: 1,
      artifactRevision: 1,
      remediationAttempts: 0,
      lastEvidenceDigest: null,
      lastVerdict: null,
      escalatedToInbox: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    db.exec('BEGIN IMMEDIATE');
    try {
      const race = db.prepare('SELECT doc_json FROM routine_occurrences WHERE occurrence_id = ? OR idempotency_key = ?').get(occurrenceId, idemKey);
      if (race) {
        db.exec('COMMIT');
        return { occurrence: JSON.parse(String(race.doc_json)), deduplicated: true, freshSessionSpawned: false };
      }
      db.prepare(`
        INSERT INTO routine_occurrences (
          occurrence_id, routine_id, idempotency_key, session_id, state,
          execution_revision, artifact_revision, remediation_attempts, last_evidence_digest,
          doc_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'running', 1, 1, 0, NULL, ?, ?, ?)
      `).run(occurrenceId, routine.routineId, idemKey, sessionId, JSON.stringify(occ), nowIso, nowIso);
      db.prepare('UPDATE routines SET state = ?, updated_at = ? WHERE routine_id = ?').run('running', nowIso, routine.routineId);
      // Mechanical Routine occurrences route to `automated-routines` lens (kept out of default Operator Inbox unless escalated!).
      upsertInboxItemInternal({
        itemId: `occ:${occurrenceId}`,
        lens: 'automated-routines',
        kind: 'routine-occurrence',
        priority: 30,
        escalated: false,
        title: `${routine.title} (${scheduleSlotKey})`,
        statusChip: 'Running · fresh session',
        threadId: routine.sourceThreadId,
        routineId: routine.routineId,
        doc: { occurrenceId, sessionId, state: 'running' },
        nowIso,
      });
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    emit('routine.occurrence.started', { routineId: routine.routineId, occurrenceId, sessionId });
    return { occurrence: occ, deduplicated: false, freshSessionSpawned: true };
  }

  /**
   * Deterministic 4-State Programmatic Evaluator (`pass | fail | not-yet | cannot-verify`):
   * - Bound strictly to `(executionRevision, artifactRevision)` — stale evidence is ignored safely.
   * - Runs STRICTLY on NEW evidence (checked by SHA-256 digest of evidence payload — identical evidence
   *   NEVER re-triggers evaluator execution or remediation loops!).
   * - `pass`: closes occurrence cleanly (`completed`).
   * - `fail`: dispatches remediation ONLY while `remediationAttempts < maxAttempts` (with explicit backoff);
   *   when cap exhausted, escalates ONE actionable exception into `operator-inbox`!
   * - `not-yet`: stays in `awaiting-eval` waiting for external event or bounded timer — NEVER redispatches worker!
   * - `cannot-verify`: backs off cleanly and escalates ONE actionable exception into `operator-inbox` (zero retry storm!).
   */
  async function evaluateOccurrence({
    occurrenceId,
    executionRevision,
    artifactRevision,
    evidence,
    evaluateFn,
    dispatchRemediationFn = null,
  } = {}) {
    if (typeof evaluateFn !== 'function') {
      throw makeError('invalid-input', 'evaluateOccurrence requires evaluateFn({ occurrence, evidence })');
    }
    const occ = getOccurrence(occurrenceId);
    if (!occ) throw makeError('not-found', `Routine occurrence not found: ${occurrenceId}`);
    const routine = getRoutine(occ.routineId);
    if (!routine) throw makeError('not-found', `Routine not found: ${occ.routineId}`);

    if (Number(executionRevision) !== occ.executionRevision || Number(artifactRevision) !== occ.artifactRevision) {
      return {
        evaluated: false,
        reason: 'stale-revision',
        occurrence: occ,
        remediationDispatched: false,
      };
    }

    const evidenceDigest = createHash('sha256').update(JSON.stringify(evidence ?? null), 'utf8').digest('hex');
    if (occ.lastEvidenceDigest === evidenceDigest) {
      // Non-looping guarantee: identical evidence NEVER re-executes the evaluator or redispatches work!
      return {
        evaluated: false,
        reason: 'no-new-evidence',
        occurrence: occ,
        remediationDispatched: false,
      };
    }

    const rawVerdict = await evaluateFn({ occurrence: occ, evidence });
    const verdict = typeof rawVerdict === 'string' ? rawVerdict : String(rawVerdict?.verdict || '');
    const detail = isPlainObject(rawVerdict) && typeof rawVerdict.detail === 'string' ? rawVerdict.detail.slice(0, 1000) : '';
    if (!EVALUATOR_VERDICTS.has(verdict)) {
      throw makeError('invalid-verdict', `Evaluator returned unsupported verdict "${verdict}" (expected pass|fail|not-yet|cannot-verify)`);
    }

    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    let nextState = occ.state;
    let nextAttempts = occ.remediationAttempts;
    let shouldDispatchRemediation = false;
    let nextBackoffAt = null;
    let escalatedNow = false;

    if (verdict === 'pass') {
      nextState = 'completed';
    } else if (verdict === 'not-yet') {
      nextState = 'awaiting-eval';
      nextBackoffAt = new Date(now + routine.remediationPolicy.backoffMs).toISOString();
    } else if (verdict === 'fail') {
      if (occ.remediationAttempts < routine.remediationPolicy.maxAttempts) {
        nextAttempts = occ.remediationAttempts + 1;
        nextState = 'running';
        shouldDispatchRemediation = true;
        nextBackoffAt = new Date(now + routine.remediationPolicy.backoffMs * nextAttempts).toISOString();
      } else {
        nextState = 'escalated';
        escalatedNow = !occ.escalatedToInbox;
      }
    } else if (verdict === 'cannot-verify') {
      nextState = 'escalated';
      nextBackoffAt = new Date(now + routine.remediationPolicy.cannotVerifyBackoffMs).toISOString();
      escalatedNow = !occ.escalatedToInbox;
    }

    const updatedOcc = {
      ...occ,
      state: nextState,
      remediationAttempts: nextAttempts,
      lastEvidenceDigest: evidenceDigest,
      lastVerdict: verdict,
      lastVerdictDetail: detail,
      nextBackoffAt,
      escalatedToInbox: occ.escalatedToInbox || escalatedNow,
      updatedAt: nowIso,
    };

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`
        UPDATE routine_occurrences
        SET state = ?, remediation_attempts = ?, last_evidence_digest = ?, doc_json = ?, updated_at = ?
        WHERE occurrence_id = ?
      `).run(nextState, nextAttempts, evidenceDigest, JSON.stringify(updatedOcc), nowIso, occ.occurrenceId);

      // Update Routine state & surface escalated exception into Operator Inbox (at most ONE card per occurrence)!
      const routineState = nextState === 'completed' ? 'idle' : nextState;
      db.prepare('UPDATE routines SET state = ?, updated_at = ? WHERE routine_id = ?').run(routineState, nowIso, routine.routineId);

      if (escalatedNow) {
        upsertInboxItemInternal({
          itemId: `esc:${occ.occurrenceId}`,
          lens: 'operator-inbox',
          kind: 'routine-exception',
          priority: 90,
          escalated: true,
          title: `Routine exception (${verdict}): ${routine.title}`,
          statusChip: `${verdict} · ${detail || 'action required'}`.slice(0, 120),
          threadId: routine.sourceThreadId,
          routineId: routine.routineId,
          doc: { occurrenceId: occ.occurrenceId, verdict, detail, nextBackoffAt },
          nowIso,
        });
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    let remediationDispatched = false;
    if (shouldDispatchRemediation && typeof dispatchRemediationFn === 'function') {
      await dispatchRemediationFn({
        routineId: routine.routineId,
        occurrenceId: occ.occurrenceId,
        attempt: nextAttempts,
        backoffUntil: nextBackoffAt,
        detail,
      });
      remediationDispatched = true;
    }

    emit('routine.occurrence.evaluated', { occurrenceId: occ.occurrenceId, verdict, nextState, remediationDispatched, escalated: escalatedNow });
    return {
      evaluated: true,
      verdict,
      occurrence: updatedOcc,
      remediationDispatched,
      escalatedToInbox: escalatedNow,
      nextBackoffAt,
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
  }) {
    if (!FORUM_LENSES.has(lens)) throw makeError('invalid-input', `Invalid Forum lens "${lens}"`);
    const safeId = assertSafeId(itemId, 'itemId');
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
    `).run(
      safeId, seq, lens, String(kind), Number(priority), escalated ? 1 : 0,
      String(title || safeId).slice(0, 256), String(statusChip || 'Open').slice(0, 160),
      threadId || null, routineId || null, cardId || null, JSON.stringify(doc), nowIso,
    );
    return seq;
  }

  function upsertInboxItem(opts) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const seq = upsertInboxItemInternal(opts);
      const snapshotRev = bumpInboxSnapshotRev();
      db.exec('COMMIT');
      return { itemId: opts.itemId, seq, snapshotRev };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Cheap keyset-paginated Inbox query by Forum Lens:
   * - Zero runtime dependency on Grafana/telemetry!
   * - Detects cursor gaps / snapshot drift (`cursor` encodes `{ snapshotRev, priority, seq }`)
   *   and returns `{ reloadRequired: true, snapshotRev, items: [] }` so clients reload a consistent
   *   snapshot rather than duplicating or skipping Inbox items!
   */
  function queryInbox({
    lens = 'operator-inbox',
    limit = 25,
    cursor = null,
    onlySteeringCards = false,
  } = {}) {
    if (!FORUM_LENSES.has(lens)) throw makeError('invalid-input', `Invalid Forum lens "${lens}"`);
    const safeLim = Math.max(1, Math.min(200, Number(limit || 25)));
    const currentSnapshotRev = getInboxSnapshotRev();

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
      if (!parsed || Number(parsed.snapshotRev) !== currentSnapshotRev || !Number.isFinite(Number(parsed.priority)) || !Number.isInteger(Number(parsed.seq))) {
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

    const rows = db.prepare(`
      SELECT * FROM inbox_items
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
      doc: JSON.parse(String(r.doc_json)),
      updatedAt: r.updated_at,
    }));

    const last = items[items.length - 1];
    const nextCursor = hasMore && last
      ? Buffer.from(JSON.stringify({ snapshotRev: currentSnapshotRev, priority: last.priority, seq: last.seq }), 'utf8').toString('base64url')
      : null;

    return {
      lens,
      snapshotRev: currentSnapshotRev,
      reloadRequired: false,
      items,
      nextCursor,
    };
  }

  /**
   * Sequential Steering Card triage helper: after answering `answeredCardId`, removes it from the
   * pending Inbox queue and returns the next highest-priority pending Steering Card cleanly!
   */
  function advanceSteeringCardTriage(answeredCardId) {
    const safeCard = assertSafeId(answeredCardId, 'answeredCardId');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare("DELETE FROM inbox_items WHERE card_id = ? AND kind = 'steering-card'").run(safeCard);
      bumpInboxSnapshotRev();
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    const nextPage = queryInbox({ lens: 'operator-inbox', onlySteeringCards: true, limit: 1 });
    return {
      answeredCardId: safeCard,
      nextCard: nextPage.items[0] || null,
      snapshotRev: nextPage.snapshotRev,
    };
  }

  function close() {
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    registerRoutine,
    graduateThreadToRoutine,
    getRoutine,
    getOccurrence,
    startOccurrence,
    evaluateOccurrence,
    upsertInboxItem,
    queryInbox,
    advanceSteeringCardTriage,
    getInboxSnapshotRev,
    close,
  };
}
