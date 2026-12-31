import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { assertSafeDatabasePaths, writeDatabaseSnapshot } from './forum-store.mjs';

let cachedDatabaseSync = null;
function loadDatabaseSync() {
  if (cachedDatabaseSync) return cachedDatabaseSync;
  const req = createRequire(import.meta.url);
  const mod = req('node:sqlite');
  cachedDatabaseSync = mod.DatabaseSync;
  return cachedDatabaseSync;
}

// Phase 9.2: Deterministic Gateway Global Agenda DAG Scheduler & Pre-Dispatch Budget Governance.
// Zero LLM calls inside Gateway Hub:
// - Admits only explicitly admitted Thread execution contracts (external forge issues stay external).
// - Enforces explicit `dependsOn` DAG edges (with cycle rejection), parent child-success predicates
//   (canceled/superseded/failed children NEVER satisfy parent completion), Venue exclusivity locks,
//   WIP backpressure caps, eligibility-checked Preempt, soft affinity, and trusted-provenance
//   `excludeAuthor` separation of duties (pausing only self-dispatch on missing provenance).
// - Reserves spend atomically inside BEGIN IMMEDIATE across `(threadLineage, routine, fleet)`
//   with reserved operator headroom, non-refund on ambiguous outcomes, separate non-LLM caps,
//   provider outage circuit breakers, and quota-pressure load shedding.

export const AGENDA_SCHEMA_VERSION = 1;

export const AGENDA_STATUSES = Object.freeze(new Set([
  'queued', 'running', 'suspended', 'blocked-on-dep', 'blocked-on-budget',
  'paused-missing-provenance', 'verified', 'failed', 'canceled', 'superseded', 'parked',
]));

export const WORK_CLASSES = Object.freeze(new Set([
  'steering', 'interactive', 'autopilot', 'routine', 'sweep', 'distillation', 'background',
]));

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{0,127}$/iu;
const TERMINAL_STATUSES = new Set(['verified', 'failed', 'canceled', 'superseded', 'parked']);

export function isIndependentAgendaWorker(worker, author) {
  return Boolean(author?.prHeadSha && (author.authoringLineageId || author.authoringPrincipal)
    && worker?.workerId && worker.principal && worker.principal !== author.authoringOwner
    && (!author.authoringLineageId || worker.lineageId && worker.lineageId !== author.authoringLineageId)
    && (!author.authoringPrincipal || worker.principal !== author.authoringPrincipal));
}
const INTERRUPTING_STATUSES = new Set(['canceled', 'superseded', 'parked']);
const standaloneFence = { id: Symbol('standalone'), assert() {}, run: fn => fn() };

export class AgendaSchedulerError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.code = code;
    if (detail) this.detail = detail;
  }
}

const makeError = (code, message, detail) => new AgendaSchedulerError(code, message, detail);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !val.trim() || !SAFE_ID_RE.test(val.trim())) {
    throw makeError('invalid-input', `Invalid ${label}: "${String(val)}"`);
  }
  return val.trim();
}

function assertFiniteNonNeg(val, label) {
  const n = Number(val);
  if (!Number.isFinite(n) || n < 0) {
    throw makeError('invalid-input', `${label} must be a finite non-negative number (got "${String(val)}")`);
  }
  return n;
}

function assertIdList(values, label) {
  if (!Array.isArray(values)) throw makeError('invalid-input', `${label} must be an array`);
  return [...new Set(values.map(value => assertSafeId(value, label)))];
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch {}
}

function vacuumSnapshot(db, destination) {
  writeDatabaseSnapshot(db, destination, { error: makeError, stagingPrefix: '.agenda-' });
}

export function snapshotAgendaFile(source, destination) {
  source = resolve(source);
  assertSafeDatabasePaths(source, makeError);
  if (!existsSync(source)) return false;
  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(source, { readOnly: true });
  try {
    const version = db.prepare("SELECT value FROM agenda_meta WHERE key = 'schemaVersion'").get();
    if (Number(version?.value) !== AGENDA_SCHEMA_VERSION) {
      throw makeError('unsupported-schema', 'Cannot snapshot an incompatible Agenda database');
    }
    vacuumSnapshot(db, destination);
    return true;
  } finally {
    db.close();
  }
}

export function validateAgendaAssignments(source, sessions, error = makeError) {
  const assignments = Object.entries(sessions ?? {})
    .filter(([, session]) => session?.agendaAssignmentId)
    .map(([key, session]) => [session.sessionId ?? session.id ?? key, session.agendaAssignmentId]);
  if (!assignments.length) return;
  if (!source) throw error('incomplete-backup', 'Assigned sessions require a matching Agenda SQLite snapshot');
  const validate = db => {
    const matching = db.prepare(`
      SELECT 1 FROM agenda_items
      WHERE json_extract(doc_json, '$.assignmentId') = ?
        AND (worker_id = ? OR json_extract(doc_json, '$.completedWorkerId') = ?)
    `);
    if (assignments.some(([sessionId, assignmentId]) => !matching.get(assignmentId, sessionId, sessionId))) {
      throw error('incomplete-backup', 'Agenda SQLite snapshot does not match the assigned sessions in Tier 1');
    }
  };
  if (typeof source !== 'string') return validate(source);
  assertSafeDatabasePaths(source, error);
  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(source, { readOnly: true });
  try { validate(db); } finally { db.close(); }
}

function initializeDatabase(db, dbPath, nowMs, fleetBudgetUsd, fleetSoftBudgetUsd) {
  if (dbPath !== ':memory:') {
    assertSafeDatabasePaths(dbPath, makeError);
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;');
    tightenPrivateFile(dbPath);
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS agenda_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS agenda_items (
      item_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      lineage_id TEXT NOT NULL,
      routine_id TEXT,
      mode TEXT NOT NULL,
      work_class TEXT NOT NULL,
      priority INTEGER NOT NULL DEFAULT 50,
      status TEXT NOT NULL,
      worker_id TEXT,
      provider_id TEXT NOT NULL DEFAULT 'default',
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_agenda_status ON agenda_items(status, priority DESC);
    CREATE INDEX IF NOT EXISTS idx_agenda_assigned_worker ON agenda_items(worker_id)
      WHERE status IN ('running', 'suspended');
    CREATE INDEX IF NOT EXISTS idx_agenda_completed_worker ON agenda_items(json_extract(doc_json, '$.completedWorkerId'));
    CREATE TABLE IF NOT EXISTS budget_caps (
      scope_kind TEXT NOT NULL,
      scope_id TEXT NOT NULL,
      hard_limit_usd REAL NOT NULL,
      soft_limit_usd REAL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (scope_kind, scope_id)
    );
    CREATE TABLE IF NOT EXISTS budget_reservations (
      reservation_id TEXT PRIMARY KEY,
      item_id TEXT NOT NULL,
      lineage_id TEXT NOT NULL,
      routine_id TEXT,
      thread_id TEXT,
      execution_revision INTEGER,
      reserved_usd REAL NOT NULL,
      settled_usd REAL,
      status TEXT NOT NULL,
      outcome TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_res_lineage ON budget_reservations(lineage_id, status);
    CREATE INDEX IF NOT EXISTS idx_res_routine ON budget_reservations(routine_id, status);
    CREATE TABLE IF NOT EXISTS venue_locks (
      venue_lock_key TEXT PRIMARY KEY,
      item_id TEXT NOT NULL,
      worker_id TEXT NOT NULL,
      evictable INTEGER NOT NULL DEFAULT 1,
      acquired_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS provider_circuits (
      provider_id TEXT PRIMARY KEY,
      state TEXT NOT NULL,
      consecutive_failures INTEGER NOT NULL DEFAULT 0,
      opened_at TEXT,
      next_probe_at TEXT,
      probe_id TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS wake_dedup (
      dedup_key TEXT PRIMARY KEY,
      item_id TEXT NOT NULL,
      progress_digest TEXT NOT NULL,
      seen_at TEXT NOT NULL,
      accepted INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS dispatch_receipts (
      receipt_key TEXT PRIMARY KEY,
      request_json TEXT NOT NULL,
      state TEXT NOT NULL,
      result_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_dispatch_pending_assignment
      ON dispatch_receipts(json_extract(result_json, '$.dispatched.item.assignmentId')) WHERE state = 'pending';
  `);

  if (!db.prepare("PRAGMA table_info('wake_dedup')").all().some(column => column.name === 'accepted')) {
    db.exec('ALTER TABLE wake_dedup ADD COLUMN accepted INTEGER NOT NULL DEFAULT 1');
  }
  if (!db.prepare("PRAGMA table_info('provider_circuits')").all().some(column => column.name === 'probe_id')) {
    db.exec('ALTER TABLE provider_circuits ADD COLUMN probe_id TEXT');
  }
  const reservationColumns = new Set(db.prepare("PRAGMA table_info('budget_reservations')").all().map(column => column.name));
  if (!reservationColumns.has('thread_id')) db.exec('ALTER TABLE budget_reservations ADD COLUMN thread_id TEXT');
  if (!reservationColumns.has('execution_revision')) db.exec('ALTER TABLE budget_reservations ADD COLUMN execution_revision INTEGER');
  db.exec('CREATE INDEX IF NOT EXISTS idx_res_execution ON budget_reservations(thread_id, execution_revision)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_wake_accepted_item ON wake_dedup(item_id) WHERE accepted = 1');

  db.prepare('INSERT OR IGNORE INTO agenda_meta (key, value) VALUES (?, ?)').run('schemaVersion', String(AGENDA_SCHEMA_VERSION));

  // Seed default fleet budget cap if absent.
  const nowInit = new Date(nowMs()).toISOString();
  db.prepare(`
    INSERT OR IGNORE INTO budget_caps (scope_kind, scope_id, hard_limit_usd, soft_limit_usd, updated_at)
    VALUES ('fleet', 'global', ?, ?, ?)
  `).run(assertFiniteNonNeg(fleetBudgetUsd, 'fleetBudgetUsd'), assertFiniteNonNeg(fleetSoftBudgetUsd, 'fleetSoftBudgetUsd'), nowInit);
}

export function openAgendaScheduler(dbPath, {
  nowMs = () => Date.now(),
  maxPoolWorkers = 4,
  maxConcurrentAutopilot = 3,
  fleetBudgetUsd = 100,
  fleetSoftBudgetUsd = 80,
  operatorHeadroomUsd = 5,
  nonLlmCaps = { maxAttempts: 5, maxConcurrent: 4, maxWallClockMs: 300_000 },
  onEvent = null,
  captureWriterFence = () => standaloneFence,
  isAutonomyPaused = () => false,
} = {}) {
  const maxAttempts = assertFiniteNonNeg(nonLlmCaps.maxAttempts ?? 5, 'nonLlmCaps.maxAttempts');
  const maxNonLlmConcurrent = assertFiniteNonNeg(nonLlmCaps.maxConcurrent ?? 4, 'nonLlmCaps.maxConcurrent');
  const maxWallClockMs = assertFiniteNonNeg(nonLlmCaps.maxWallClockMs ?? 300_000, 'nonLlmCaps.maxWallClockMs');
  if (!Number.isSafeInteger(maxAttempts) || !Number.isSafeInteger(maxNonLlmConcurrent)) {
    throw makeError('invalid-input', 'Non-LLM attempt and concurrency caps must be integers');
  }
  const DatabaseSync = loadDatabaseSync();
  if (dbPath !== ':memory:') dbPath = resolve(dbPath);
  const db = captureWriterFence().run(() => {
    if (dbPath !== ':memory:') {
      assertSafeDatabasePaths(dbPath, makeError);
      if (existsSync(dbPath)) {
        const readOnly = new DatabaseSync(dbPath, { readOnly: true });
        try {
          const hasMeta = readOnly.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'agenda_meta'").get();
          const version = hasMeta && readOnly.prepare("SELECT value FROM agenda_meta WHERE key = 'schemaVersion'").get();
          if (version && Number(version.value) !== AGENDA_SCHEMA_VERSION) {
            throw makeError('unsupported-schema', `Unsupported agenda schemaVersion ${version.value}`);
          }
        } finally {
          readOnly.close();
        }
      }
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
      assertSafeDatabasePaths(dbPath, makeError);
    }
    const opened = new DatabaseSync(dbPath);
    try {
      initializeDatabase(opened, dbPath, nowMs, fleetBudgetUsd, fleetSoftBudgetUsd);
      return opened;
    } catch (error) {
      opened.close();
      throw error;
    }
  });

  const currentIso = () => new Date(nowMs()).toISOString();
  // Hub is the sole execution writer. Keep in-flight Host calls outside SQLite transactions.
  const transitions = new Map();
  let lastWriterLeaseId = null;
  let deadlineTimer = null;
  let deadlineStop = null;
  let finishDeadlineExecution = null;
  let deadlineSweep = false;
  let reconcilingTransitions = false;
  let closed = false;
  const emit = (type, detail = {}) => {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  };

  function transaction(fn, fence = captureWriterFence()) {
    return fence.run(() => {
      db.exec('BEGIN IMMEDIATE');
      try {
        if (lastWriterLeaseId !== fence.id) {
          // A former writer cannot start a preemption after its lease ends.
          db.exec("DELETE FROM budget_reservations WHERE status = 'preempt-held'");
        }
        const result = fn();
        fence.assert();
        db.exec('COMMIT');
        lastWriterLeaseId = fence.id;
        return result;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    });
  }

  function configureWriterFence(capture) {
    captureWriterFence = capture;
  }

  function configureAutonomyPause(check) {
    isAutonomyPaused = check;
  }

  function assertAutonomyAllowed() {
    if (isAutonomyPaused()) throw makeError('recovery-paused', 'Resume Gateway recovery before running Agenda work');
  }

  function getItem(itemId) {
    const row = db.prepare('SELECT doc_json FROM agenda_items WHERE item_id = ?').get(assertSafeId(itemId, 'itemId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function getWorkerAssignment(workerId) {
    const row = db.prepare(`
      SELECT doc_json FROM agenda_items WHERE worker_id = ? AND status IN ('running', 'suspended') LIMIT 1
    `).get(workerId);
    if (!row) return null;
    const item = JSON.parse(row.doc_json);
    return {
      itemId: item.itemId, assignmentId: item.assignmentId, status: item.status, resumePending: item.resumePending,
      operatorPaused: item.operatorPaused, suspendPending: item.suspendPending === true,
      bindingPending: item.bindingPending === true, previousAssignmentId: item.previousAssignmentId,
      transitioning: transitions.has(item.itemId) || item.suspendPending === true || item.bindingPending === true,
    };
  }

  function hasCompletedAssignment(workerId, assignmentId) {
    const item = db.prepare(`
      SELECT 1 FROM agenda_items
      WHERE json_extract(doc_json, '$.completedWorkerId') = ?
        AND json_extract(doc_json, '$.assignmentId') = ?
    `).get(workerId, assignmentId);
    return Boolean(item);
  }

  function listItems({ status = null, lineageId = null, routineId = null, threadId = null } = {}) {
    const clauses = [];
    const params = [];
    if (status) { clauses.push('status = ?'); params.push(status); }
    if (lineageId) { clauses.push('lineage_id = ?'); params.push(lineageId); }
    if (routineId) { clauses.push('routine_id = ?'); params.push(routineId); }
    if (threadId) { clauses.push('thread_id = ?'); params.push(threadId); }
    const sql = `SELECT doc_json FROM agenda_items${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY priority DESC, created_at ASC`;
    return db.prepare(sql).all(...params).map(r => JSON.parse(String(r.doc_json)));
  }

  function saveItem(doc) {
    db.prepare(`
      INSERT INTO agenda_items (
        item_id, thread_id, lineage_id, routine_id, mode, work_class, priority, status, worker_id, provider_id, doc_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(item_id) DO UPDATE SET
        priority = excluded.priority,
        status = excluded.status,
        worker_id = excluded.worker_id,
        provider_id = excluded.provider_id,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(
      doc.itemId, doc.threadId, doc.lineageId, doc.routineId || null,
      doc.mode, doc.workClass, doc.priority, doc.status, doc.workerId || null,
      doc.providerId || 'default', JSON.stringify(doc), doc.createdAt, doc.updatedAt,
    );
    return doc;
  }

  // --- Budget Caps & Spend Accounting ---

  function setBudgetCap({ scopeKind, scopeId, hardLimitUsd, softLimitUsd = null }) {
    if (!['threadLineage', 'routine', 'fleet'].includes(scopeKind)) {
      throw makeError('invalid-input', `Invalid budget scopeKind "${scopeKind}"`);
    }
    const id = scopeKind === 'fleet' ? 'global' : assertSafeId(scopeId, 'scopeId');
    const hard = assertFiniteNonNeg(hardLimitUsd, 'hardLimitUsd');
    const soft = softLimitUsd !== null && softLimitUsd !== undefined ? assertFiniteNonNeg(softLimitUsd, 'softLimitUsd') : hard * 0.8;
    const nowIso = currentIso();
    db.prepare(`
      INSERT INTO budget_caps (scope_kind, scope_id, hard_limit_usd, soft_limit_usd, updated_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(scope_kind, scope_id) DO UPDATE SET
        hard_limit_usd = excluded.hard_limit_usd,
        soft_limit_usd = excluded.soft_limit_usd,
        updated_at = excluded.updated_at
    `).run(scopeKind, id, hard, soft, nowIso);
    return { scopeKind, scopeId: id, hardLimitUsd: hard, softLimitUsd: soft };
  }

  function getBudgetCap(scopeKind, scopeId) {
    const row = db.prepare('SELECT hard_limit_usd, soft_limit_usd FROM budget_caps WHERE scope_kind = ? AND scope_id = ?').get(scopeKind, scopeId);
    if (!row) return null;
    return { hardLimitUsd: Number(row.hard_limit_usd), softLimitUsd: row.soft_limit_usd !== null ? Number(row.soft_limit_usd) : null };
  }

  // Accounted spend includes active reservations, preemption holds, and settled spend.
  function getAccountedSpendUsd(scopeKind, scopeId) {
    let row;
    if (scopeKind === 'fleet') {
      row = db.prepare(`
        SELECT COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_usd ELSE COALESCE(settled_usd, reserved_usd) END), 0) AS total
        FROM budget_reservations
      `).get();
    } else if (scopeKind === 'threadLineage') {
      row = db.prepare(`
        SELECT COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_usd ELSE COALESCE(settled_usd, reserved_usd) END), 0) AS total
        FROM budget_reservations WHERE lineage_id = ?
      `).get(scopeId);
    } else {
      row = db.prepare(`
        SELECT COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_usd ELSE COALESCE(settled_usd, reserved_usd) END), 0) AS total
        FROM budget_reservations WHERE routine_id = ?
      `).get(scopeId);
    }
    return Number(row?.total || 0);
  }

  function checkBudgetAvailability({ lineageId, routineId = null, estimatedCostUsd, workClass = 'autopilot' }) {
    const cost = assertFiniteNonNeg(estimatedCostUsd, 'estimatedCostUsd');
    const isOperatorPriority = workClass === 'steering' || workClass === 'interactive';
    const scopes = [
      { scopeKind: 'threadLineage', scopeId: lineageId },
      ...(routineId ? [{ scopeKind: 'routine', scopeId: routineId }] : []),
      { scopeKind: 'fleet', scopeId: 'global' },
    ];
    const softAlerts = [];
    for (const sc of scopes) {
      const cap = getBudgetCap(sc.scopeKind, sc.scopeId);
      if (!cap) continue;
      const used = getAccountedSpendUsd(sc.scopeKind, sc.scopeId);
      // Reserve operator headroom on fleet cap so background/autopilot work cannot starve interactive steering/recovery!
      const effectiveHard = (sc.scopeKind === 'fleet' && !isOperatorPriority)
        ? Math.max(0, cap.hardLimitUsd - operatorHeadroomUsd)
        : cap.hardLimitUsd;
      if (used + cost > effectiveHard + 1e-9) {
        return {
          allowed: false,
          blockedScope: sc.scopeKind,
          scopeId: sc.scopeId,
          usedUsd: used,
          requestedUsd: cost,
          effectiveHardLimitUsd: effectiveHard,
          reason: `Budget cap exceeded for ${sc.scopeKind}:${sc.scopeId} (${used.toFixed(2)} + ${cost.toFixed(2)} > ${effectiveHard.toFixed(2)})`,
        };
      }
      if (cap.softLimitUsd !== null && used + cost > cap.softLimitUsd + 1e-9) {
        softAlerts.push({
          scopeKind: sc.scopeKind,
          scopeId: sc.scopeId,
          usedUsd: used,
          projectedUsd: used + cost,
          softLimitUsd: cap.softLimitUsd,
        });
      }
    }
    return { allowed: true, softLimitExceeded: softAlerts.length > 0, softAlerts };
  }

  function settleReservation({ reservationId, actualCostUsd = null, outcome = 'unknown' }) {
    const safeId = assertSafeId(reservationId, 'reservationId');
    const row = db.prepare('SELECT * FROM budget_reservations WHERE reservation_id = ?').get(safeId);
    if (!row) throw makeError('not-found', `Budget reservation not found: ${safeId}`);
    if (row.status === 'settled') return { reservationId: safeId, settledUsd: Number(row.settled_usd), outcome: row.outcome, deduplicated: true };
    const reserved = Number(row.reserved_usd);
    // Uncertain outcomes retain at least the reservation, including any known overage.
    const confirmed = outcome === 'confirmed';
    const reported = actualCostUsd == null ? reserved : assertFiniteNonNeg(actualCostUsd, 'actualCostUsd');
    const settledUsd = confirmed ? reported : Math.max(reserved, reported);
    const nowIso = currentIso();
    db.prepare(`
      UPDATE budget_reservations SET settled_usd = ?, status = 'settled', outcome = ?, updated_at = ?
      WHERE reservation_id = ?
    `).run(settledUsd, String(outcome), nowIso, safeId);
    return { reservationId: safeId, reservedUsd: reserved, settledUsd, outcome: String(outcome), refunded: settledUsd < reserved };
  }

  function hasReservation(itemId, reservationId, status = 'reserved') {
    return Boolean(reservationId && db.prepare('SELECT 1 FROM budget_reservations WHERE reservation_id = ? AND item_id = ? AND status = ?')
      .get(reservationId, itemId, status));
  }

  // --- Provider Outage Circuit Breakers & Quota Pressure ---

  function providerCooldown(ms) {
    if (!Number.isInteger(ms) || ms < 1000 || ms > 300_000) {
      throw makeError('invalid-input', 'probeCooldownMs must be an integer from 1000 to 300000');
    }
    return ms;
  }

  function reportProviderHealth({ providerId = 'default', healthy, probeCooldownMs = 30_000, probeId }) {
    const pid = assertSafeId(providerId, 'providerId');
    if (typeof healthy !== 'boolean') throw makeError('invalid-input', 'healthy must be a boolean');
    const cooldown = providerCooldown(probeCooldownMs);
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const existing = db.prepare('SELECT * FROM provider_circuits WHERE provider_id = ?').get(pid);
    if (probeId !== undefined && (assertSafeId(probeId, 'probeId') !== existing?.probe_id || Date.parse(existing.next_probe_at) <= now)) {
      throw makeError('stale-provider-probe', 'Provider probe is no longer current');
    }
    if (healthy) {
      db.prepare(`
        INSERT INTO provider_circuits (provider_id, state, consecutive_failures, opened_at, next_probe_at, updated_at)
        VALUES (?, 'closed', 0, NULL, NULL, ?)
        ON CONFLICT(provider_id) DO UPDATE SET
          state = 'closed', consecutive_failures = 0, opened_at = NULL, next_probe_at = NULL, probe_id = NULL, updated_at = excluded.updated_at
      `).run(pid, nowIso);
      return { providerId: pid, state: 'closed', consecutiveFailures: 0 };
    }
    const nextFails = Number(existing?.consecutive_failures || 0) + 1;
    const nextProbe = new Date(now + cooldown).toISOString();
    db.prepare(`
      INSERT INTO provider_circuits (provider_id, state, consecutive_failures, opened_at, next_probe_at, updated_at)
      VALUES (?, 'open', ?, ?, ?, ?)
      ON CONFLICT(provider_id) DO UPDATE SET
        state = 'open',
        consecutive_failures = excluded.consecutive_failures,
        opened_at = COALESCE(provider_circuits.opened_at, excluded.opened_at),
        next_probe_at = excluded.next_probe_at,
        probe_id = NULL,
        updated_at = excluded.updated_at
    `).run(pid, nextFails, nowIso, nextProbe, nowIso);
    return { providerId: pid, state: 'open', consecutiveFailures: nextFails, nextProbeAt: nextProbe };
  }

  function claimProviderProbe({ providerId = 'default', probeCooldownMs = 30_000 } = {}) {
    const pid = assertSafeId(providerId, 'providerId');
    const cooldown = providerCooldown(probeCooldownMs);
    const circuit = db.prepare('SELECT state, next_probe_at FROM provider_circuits WHERE provider_id = ?').get(pid);
    const now = nowMs();
    if (circuit?.state !== 'open' || Date.parse(circuit.next_probe_at) > now) {
      return { claimed: false, providerId: pid, nextProbeAt: circuit?.next_probe_at ?? null };
    }
    const probeId = randomUUID();
    const nextProbeAt = new Date(now + cooldown).toISOString();
    db.prepare('UPDATE provider_circuits SET probe_id = ?, next_probe_at = ?, updated_at = ? WHERE provider_id = ?')
      .run(probeId, nextProbeAt, new Date(now).toISOString(), pid);
    return { claimed: true, providerId: pid, probeId, nextProbeAt };
  }

  function isProviderCircuitOpen(providerId = 'default') {
    const row = db.prepare('SELECT state, next_probe_at FROM provider_circuits WHERE provider_id = ?').get(providerId);
    if (!row || row.state === 'closed') return false;
    return true;
  }

  function setQuotaPressure(level) {
    if (!['normal', 'elevated', 'critical'].includes(level)) {
      throw makeError('invalid-input', `Invalid quotaPressureLevel "${level}" (expected normal|elevated|critical)`);
    }
    db.prepare("INSERT INTO agenda_meta (key, value) VALUES ('quotaPressureLevel', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .run(level);
    return { quotaPressureLevel: level };
  }

  function getQuotaPressureLevel() {
    return db.prepare("SELECT value FROM agenda_meta WHERE key = 'quotaPressureLevel'").get()?.value ?? 'normal';
  }

  function isShedUnderQuotaPressure(workClass, quotaPressureLevel) {
    if (quotaPressureLevel === 'normal') return false;
    if (quotaPressureLevel === 'elevated') {
      return workClass === 'distillation' || workClass === 'sweep' || workClass === 'background';
    }
    // critical: preserve ONLY interactive operator threads and Steering Cards!
    return workClass !== 'steering' && workClass !== 'interactive';
  }

  // --- DAG Admission, Cycle Check, Child-Success Predicates & Deduplication ---

  function wouldCreateCycle(candidate, resolveThread) {
    const visited = new Set();
    const threadItems = new Map();
    const item = id => id === candidate.itemId ? candidate : getItem(id);
    function executionItems(threadId) {
      if (!threadItems.has(threadId)) {
        const currentRevision = resolveThread?.(threadId)?.executionRevision;
        const stored = db.prepare('SELECT doc_json FROM agenda_items WHERE thread_id = ? AND item_id <> ?')
          .all(threadId, candidate.itemId).map(row => JSON.parse(row.doc_json));
        if (threadId === candidate.threadId) stored.push(candidate);
        threadItems.set(threadId, stored.filter(other => other.executionRevision != null
          && (!resolveThread || other.executionRevision === currentRevision)));
      }
      return threadItems.get(threadId);
    }
    function prerequisites(node) {
      const children = (node.childIds ?? []).map(item);
      const deps = node.dependsOn ?? [];
      return children.concat(node.executionRevision == null ? deps.map(item) : deps.flatMap(executionItems));
    }
    const stack = prerequisites(candidate);
    while (stack.length > 0) {
      const node = stack.pop();
      if (!node || visited.has(node.itemId)) continue;
      if (node.itemId === candidate.itemId) return true;
      visited.add(node.itemId);
      stack.push(...prerequisites(node));
    }
    return false;
  }

  function admitAgendaItem({
    itemId = null,
    idempotencyKey = null,
    threadId,
    executionRevision = null,
    contractBudgetUsd = null,
    lineageId = null,
    routineId = null,
    mode = 'Autopilot',
    workClass = 'autopilot',
    priority = 50,
    estimatedCostUsd = 1,
    requiresLlm,
    dependsOn = [],
    childIds = [],
    childSuccessPredicate = 'all-verified',
    requiredVenueLocks = [],
    preferredWorkerId = null,
    excludeAuthor = false,
    authorSessionId = null,
    authorProvenance = null,
    providerId = 'default',
    evictable = true,
    isExternalTrackerIssue = false,
    explicitAdmission = false,
  } = {}, { resolveThread } = {}) {
    // External forge issues stay external until explicitly admitted into a Thread!
    if (isExternalTrackerIssue && !explicitAdmission) {
      throw makeError('external-issue-not-admitted', 'External forge issues remain external until explicitly admitted into a Thread');
    }
    if (mode === 'Discuss') {
      throw makeError('forbidden', 'Discuss-mode threads cannot be admitted into the Global Agenda');
    }
    if (mode !== 'Plan' && mode !== 'Autopilot') {
      throw makeError('invalid-input', 'Agenda execution mode must be Plan or Autopilot');
    }
    if (!WORK_CLASSES.has(workClass)) {
      throw makeError('invalid-input', `Invalid workClass "${workClass}"`);
    }
    const safeThreadId = assertSafeId(threadId, 'threadId');
    if ((itemId === null) === (idempotencyKey === null)) {
      throw makeError('invalid-input', 'Agenda admission requires exactly one of itemId or idempotencyKey');
    }
    const id = itemId !== null
      ? assertSafeId(itemId, 'itemId')
      : `ag-key-${createHash('sha256').update(assertSafeId(idempotencyKey, 'idempotencyKey')).digest('hex')}`;
    const safeLineage = lineageId ? assertSafeId(lineageId, 'lineageId') : safeThreadId;
    const safeRoutine = routineId ? assertSafeId(routineId, 'routineId') : null;
    const cost = assertFiniteNonNeg(estimatedCostUsd, 'estimatedCostUsd');
    if (requiresLlm !== undefined && typeof requiresLlm !== 'boolean') {
      throw makeError('invalid-input', 'requiresLlm must be a boolean');
    }
    if (typeof evictable !== 'boolean') {
      throw makeError('invalid-input', 'evictable must be a boolean');
    }
    const deps = assertIdList(dependsOn, 'dependsOn');
    const children = assertIdList(childIds, 'childIds');
    const locks = assertIdList(requiredVenueLocks, 'requiredVenueLocks');
    if (!['all-verified', 'any-verified'].includes(childSuccessPredicate)) {
      throw makeError('invalid-input', 'childSuccessPredicate must be all-verified or any-verified');
    }

    const nowIso = currentIso();
    const contract = {
      schemaVersion: AGENDA_SCHEMA_VERSION,
      itemId: id,
      threadId: safeThreadId,
      executionRevision,
      contractBudgetUsd,
      lineageId: safeLineage,
      routineId: safeRoutine,
      mode,
      workClass,
      priority: Number.isFinite(Number(priority)) ? Number(priority) : 50,
      estimatedCostUsd: cost,
      requiresLlm: requiresLlm ?? (cost > 0),
      dependsOn: deps,
      childIds: children,
      childSuccessPredicate,
      requiredVenueLocks: locks,
      preferredWorkerId: preferredWorkerId ? assertSafeId(preferredWorkerId, 'preferredWorkerId') : null,
      excludeAuthor: Boolean(excludeAuthor),
      authorSessionId: authorSessionId ? assertSafeId(authorSessionId, 'authorSessionId') : null,
      authorProvenance: isPlainObject(authorProvenance) ? authorProvenance : null,
      providerId: assertSafeId(providerId || 'default', 'providerId'),
      evictable,
    };
    const result = transaction(() => {
      const existing = getItem(id);
      const activeAutopilot = db.prepare(
        `SELECT COUNT(*) AS cnt FROM agenda_items WHERE mode = 'Autopilot'
         AND status NOT IN (${[...TERMINAL_STATUSES].map(() => '?').join(', ')})`,
      ).get(...TERMINAL_STATUSES).cnt;
      const backpressure = mode === 'Autopilot' && activeAutopilot >= maxConcurrentAutopilot;
      const wip = { backpressure, activeAutopilot, maxConcurrentAutopilot };
      if (existing) {
        const currentContract = { requiresLlm: existing.estimatedCostUsd > 0, ...existing };
        const matches = Object.entries(contract).every(([key, value]) => isDeepStrictEqual(currentContract[key] ?? null, value));
        if (matches) return { item: existing, ...wip, deduplicated: true };
      }
      if (wouldCreateCycle(contract, resolveThread)) {
        throw makeError('dag-cycle', `Admitting "${id}" would introduce a dependency cycle through prerequisites or children`);
      }
      if (existing) throw makeError('conflicting-admission', `Agenda item "${id}" already has a different execution contract`);
      const item = saveItem({
        ...contract,
        preemptRequested: false,
        status: 'queued',
        workerId: null,
        activeReservationId: null,
        nonLlmAttempts: 0,
        nonLlmActiveMs: 0,
        createdAt: nowIso,
        updatedAt: nowIso,
      });
      return { item, ...wip };
    });
    if (!result.deduplicated) emit('agenda.item.admitted', { itemId: id, threadId: safeThreadId, backpressure: result.backpressure });
    return result;
  }

  function areDependenciesSatisfied(item, resolveThread) {
    const blockingDeps = [];
    for (const depId of (item.dependsOn || [])) {
      if (item.executionRevision != null) {
        const thread = resolveThread?.(depId);
        const verified = thread?.mode !== 'Discuss' && thread?.executionStatus === 'verified'
          && thread.contract?.executionRevision === thread.executionRevision;
        if (!verified) blockingDeps.push({ threadId: depId, status: thread?.executionStatus ?? 'missing' });
      } else {
        const dep = getItem(depId);
        if (!dep || dep.status !== 'verified') blockingDeps.push({ itemId: depId, status: dep ? dep.status : 'missing' });
      }
    }
    return { satisfied: blockingDeps.length === 0, blockingDeps };
  }

  function prerequisiteClosure(item, resolveThread) {
    const itemIds = new Set();
    const threadIds = new Set();
    const pending = [];
    const visitItem = node => {
      const forumBacked = node.executionRevision != null;
      const thread = forumBacked ? resolveThread?.(node.threadId) : null;
      const deps = thread?.contract?.dependsOn ?? node.dependsOn;
      for (const id of deps ?? []) pending.push({ id, forumBacked });
    };
    visitItem(item);
    while (pending.length) {
      const { id, forumBacked } = pending.pop();
      const seen = forumBacked ? threadIds : itemIds;
      if (seen.has(id)) continue;
      seen.add(id);
      if (forumBacked) {
        const thread = resolveThread?.(id);
        if (thread?.contract?.executionRevision === thread?.executionRevision) {
          for (const dep of thread?.contract?.dependsOn ?? []) pending.push({ id: dep, forumBacked: true });
        }
      } else {
        const node = getItem(id);
        if (node) visitItem(node);
      }
    }
    return { itemIds, threadIds };
  }

  function checkExecutionBudget(item, incrementalCostUsd = item.estimatedCostUsd) {
    if (item.contractBudgetUsd != null) {
      const used = db.prepare(`
        SELECT COALESCE(SUM(cost), 0) AS total FROM (
          SELECT COALESCE(settled_usd, reserved_usd) AS cost FROM budget_reservations
          WHERE thread_id = ? AND execution_revision = ?
          UNION ALL
          SELECT COALESCE(reservation.settled_usd, reservation.reserved_usd)
          FROM budget_reservations reservation JOIN agenda_items item ON item.item_id = reservation.item_id
          WHERE reservation.thread_id IS NULL AND item.thread_id = ? AND json_extract(item.doc_json, '$.executionRevision') = ?
        )
      `).get(item.threadId, item.executionRevision, item.threadId, item.executionRevision).total;
      if (used + incrementalCostUsd > item.contractBudgetUsd + 1e-9
        || (item.contractBudgetUsd === 0 && !isNonLlm(item))) {
        return { allowed: false, blockedScope: 'forumExecution', reason: 'Forum execution budget cap exceeded' };
      }
    }
    return checkBudgetAvailability({ ...item, estimatedCostUsd: incrementalCostUsd });
  }

  /**
   * Evaluates explicit parent child-success predicate:
   * A `canceled`, `superseded`, `failed`, or `parked` child NEVER satisfies parent completion!
   */
  function evaluateChildSuccess(parent) {
    const children = (parent.childIds || []).map(cid => ({ itemId: cid, item: getItem(cid) }));
    if (children.length === 0) return { satisfied: true, verifiedCount: 0, total: 0, unsatisfied: [] };
    const verified = children.filter(c => c.item && c.item.status === 'verified');
    const unsatisfied = children
      .filter(c => !c.item || c.item.status !== 'verified')
      .map(c => ({ itemId: c.itemId, status: c.item ? c.item.status : 'missing' }));
    const satisfied = parent.childSuccessPredicate === 'any-verified'
      ? verified.length >= 1
      : verified.length === children.length;
    return { satisfied, verifiedCount: verified.length, total: children.length, unsatisfied };
  }

  function evaluateParentCompletion(parentItemId) {
    const parent = getItem(parentItemId);
    if (!parent) throw makeError('not-found', `Agenda item not found: ${parentItemId}`);
    return evaluateChildSuccess(parent);
  }

  function getVenueLockConflicts(requiredVenueLocks, excludeItemIds = new Set()) {
    const conflicts = [];
    for (const lockKey of (requiredVenueLocks || [])) {
      const row = db.prepare('SELECT * FROM venue_locks WHERE venue_lock_key = ?').get(lockKey);
      if (row && !excludeItemIds.has(row.item_id)) {
        conflicts.push({
          venueLockKey: lockKey,
          holderItemId: row.item_id,
          holderWorkerId: row.worker_id,
          evictable: Boolean(row.evictable),
        });
      }
    }
    return conflicts;
  }

  function selectEligibleWorker(item, availableWorkers, authorProvenance) {
    if (item.excludeAuthor) {
      const prov = authorProvenance;
      const hasTrustedAuthor = Boolean(prov?.prHeadSha && (prov.authoringLineageId || prov.authoringPrincipal));
      if (!hasTrustedAuthor) {
        return {
          worker: null,
          pauseSelfDispatch: true,
          reason: 'missing-or-ambiguous-author-provenance',
        };
      }
      const eligible = availableWorkers.filter(worker => isIndependentAgendaWorker(worker, prov));
      if (eligible.length === 0) return { worker: null, pauseSelfDispatch: false, reason: 'no-independent-worker-available' };
      const preferred = item.preferredWorkerId ? eligible.find(w => w.workerId === item.preferredWorkerId) : null;
      return { worker: preferred || eligible[0], pauseSelfDispatch: false, reason: null };
    }
    if (availableWorkers.length === 0) return { worker: null, pauseSelfDispatch: false, reason: 'pool-exhausted' };
    const preferred = item.preferredWorkerId ? availableWorkers.find(w => w.workerId === item.preferredWorkerId) : null;
    return { worker: preferred || availableWorkers[0], pauseSelfDispatch: false, reason: null };
  }

  /**
   * Rechecks trusted authorship provenance AND exact PR head SHA before accepting review evidence!
   */
  function acceptReviewEvidence({ itemId, reviewerWorker, prHeadSha, resolveAuthor = savedAuthor }) {
    const item = getItem(itemId);
    if (!item) throw makeError('not-found', `Agenda item not found: ${itemId}`);
    if (item.excludeAuthor) {
      const prov = resolveAuthor(item);
      if (!prov?.prHeadSha || (!prov.authoringLineageId && !prov.authoringPrincipal)) {
        throw makeError('missing-provenance', 'Cannot accept review evidence without trusted author provenance and PR head SHA');
      }
      for (const author of [prov, item.assignedAuthorProvenance].filter(Boolean)) {
        if (author.authoringOwner && reviewerWorker?.principal === author.authoringOwner) {
          throw makeError('separation-of-duties-violation', 'Reviewer principal matches author session owner');
        }
        if (author.authoringLineageId && (!reviewerWorker?.lineageId || reviewerWorker.lineageId === author.authoringLineageId)) {
          throw makeError('separation-of-duties-violation', 'Reviewer shares authoring lineage (fresh session ID is not independent)');
        }
        if (author.authoringPrincipal && (!reviewerWorker?.principal || reviewerWorker.principal === author.authoringPrincipal)) {
          throw makeError('separation-of-duties-violation', 'Reviewer principal matches author principal');
        }
      }
      const assignedHead = item.assignedAuthorProvenance?.prHeadSha;
      if (prov.prHeadSha !== prHeadSha || (assignedHead && assignedHead !== prHeadSha)) {
        throw makeError('stale-head-sha', 'Review evidence must match both the assigned and current PR head');
      }
    }
    return { accepted: true, itemId: item.itemId, prHeadSha: prHeadSha || null };
  }

  const savedAuthor = item => item.authorProvenance;
  const workerIdentity = worker => ({ principal: worker.principal ?? null, lineageId: worker.lineageId ?? null });
  const isNonLlm = item => !(item.requiresLlm ?? (item.estimatedCostUsd > 0));
  const elapsedMs = (item, now) => (item.nonLlmActiveMs ?? 0) + (item.status === 'running'
    ? Math.max(0, now - (item.activeSinceMs ?? Date.parse(item.updatedAt))) : 0);
  const sameExecution = (a, b) => Boolean(a && b && a.status === b.status
    && a.assignmentId === b.assignmentId && a.workerId === b.workerId && a.activeReservationId === b.activeReservationId);
  const executionItems = () => [...listItems({ status: 'running' }), ...listItems({ status: 'suspended' })];
  const completedWorker = db.prepare("SELECT 1 FROM agenda_items WHERE json_extract(doc_json, '$.completedWorkerId') = ? LIMIT 1");

  function dispatchGate(item) {
    const quotaPressureLevel = getQuotaPressureLevel();
    if (isShedUnderQuotaPressure(item.workClass, quotaPressureLevel)) {
      return { code: 'quota-pressure', reason: `shed-under-quota-pressure:${quotaPressureLevel}` };
    }
    if (!isNonLlm(item) && isProviderCircuitOpen(item.providerId)) {
      return { code: 'provider-circuit-open', reason: `provider-circuit-open:${item.providerId}`, blocker: 'circuit-breaker' };
    }
    return null;
  }

  function threadContractCurrent(item, options) {
    if (item.executionRevision == null && !options.resolveThread) return true;
    const thread = options.resolveThread?.(item.threadId);
    return item.executionRevision != null && thread?.contract?.executionRevision === item.executionRevision
      && thread.executionRevision === item.executionRevision && thread.mode === item.mode
      && thread.contract.mode === item.mode && ['queued', 'running'].includes(thread.executionStatus)
      && thread.quiescenceState !== 'pending-quiescence';
  }

  function eligibility(item, options, executions, victims = new Set(), hold = null) {
    const { availableWorkers = [], resolveWorker = worker => worker, resolveAuthor = savedAuthor, resumeWorkerFn } = options;
    const running = executions.filter(e => e.status === 'running' && !victims.has(e.itemId));
    if (!threadContractCurrent(item, options)) return { reason: 'stale-forum-contract' };
    if (item.mode === 'Plan') return { reason: 'read-only-worker-required' };
    if (item.steeringCardId && !options.hasSteeringResume?.(item)) return { reason: 'steering-answer-required' };
    const gate = dispatchGate(item);
    if (gate) return gate;
    if (isNonLlm(item)) {
      if ((item.nonLlmAttempts ?? 0) >= maxAttempts) return { reason: 'non-llm-attempt-cap-reached' };
      if (elapsedMs(item, nowMs()) >= maxWallClockMs) return { reason: 'non-llm-wall-clock-cap-reached' };
    }
    const depCheck = areDependenciesSatisfied(item, options.resolveThread);
    if (!depCheck.satisfied) return { reason: 'dependencies-unsatisfied', blocker: 'dependency', status: 'blocked-on-dep', blockingDeps: depCheck.blockingDeps };
    const children = evaluateChildSuccess(item);
    if (!children.satisfied) {
      return { reason: 'child-success-unsatisfied', blocker: 'dependency', status: 'blocked-on-dep', blockingDeps: children.unsatisfied };
    }
    const lockConflicts = getVenueLockConflicts(item.requiredVenueLocks, victims);
    if (lockConflicts.length) return { reason: 'venue-lock-held', blocker: 'venue-lock', lockConflicts };
    const continuing = item.status === 'suspended';
    if (item.rolloutPaused && options.rolloutResume !== true) return { reason: 'rollout-paused' };
    if (item.operatorPaused && options.operatorResume !== true) return { reason: 'operator-paused' };
    if (continuing && (!item.workerId || !item.activeReservationId || typeof resumeWorkerFn !== 'function')) {
      return { reason: 'continuation-unavailable' };
    }
    // An evicted session is still reserved for its own continuation, not a new task.
    const busy = new Set(executions.filter(e => e.itemId !== item.itemId).map(e => e.workerId));
    for (const [id, workerId] of transitions) if (id !== item.itemId && workerId) busy.add(workerId);
    const boundWorkerId = options.resolveThread?.(item.threadId)?.activeSessionId;
    const workers = availableWorkers.map(resolveWorker).filter(w => w?.workerId && (!boundWorkerId || w.workerId === boundWorkerId)
      && !busy.has(w.workerId) && !completedWorker.get(w.workerId) && (!options.canBindWorker || options.canBindWorker(item, w.workerId))
      && (continuing ? w.workerId === item.workerId && (!w.status || w.status === 'suspended') : (!w.status || w.status === 'active')));
    const author = item.excludeAuthor ? resolveAuthor(item) : null;
    if (continuing && item.excludeAuthor && !isDeepStrictEqual(item.assignedAuthorProvenance, author)) {
      return { reason: 'stale-head-sha' };
    }
    const pick = selectEligibleWorker(item, workers, author);
    if (pick.pauseSelfDispatch) return { reason: pick.reason, status: 'paused-missing-provenance' };
    if (!pick.worker) return { reason: pick.reason };
    if (continuing && item.excludeAuthor && (!isDeepStrictEqual(item.assignedReviewerIdentity, workerIdentity(pick.worker))
      || (item.assignedReviewerOwner && item.assignedReviewerOwner !== pick.worker.owner))) {
      return { reason: 'reviewer-identity-changed' };
    }
    if (running.length >= maxPoolWorkers) return { reason: 'pool-concurrency-full' };
    if (isNonLlm(item) && running.filter(isNonLlm).length >= maxNonLlmConcurrent) {
      return { reason: 'non-llm-concurrency-cap-reached' };
    }
    const reservationId = hold?.reservationId ?? (continuing ? item.activeReservationId : null);
    if (reservationId && !hasReservation(item.itemId, reservationId, hold ? 'preempt-held' : 'reserved')) {
      return { reason: 'reservation-lost', blocker: 'budget' };
    }
    // Existing holds already count toward spend in all scopes.
    const budget = checkExecutionBudget(item, reservationId ? 0 : item.estimatedCostUsd);
    if (!budget.allowed) return { reason: budget.reason, blocker: 'budget', status: 'blocked-on-budget', blockedScope: budget.blockedScope, budget };
    return { worker: pick.worker, budget, continuing, author, bindWorker: options.bindWorker };
  }

  function recordBlocker(item, check, preemptRequested = item.preemptRequested) {
    const status = item.status === 'suspended' ? item.status : (check.status ?? item.status);
    if (item.status !== status || item.preemptRequested !== preemptRequested) {
      saveItem({
        ...item, status, preemptRequested, updatedAt: currentIso(),
        ...(status === 'paused-missing-provenance' ? { diagnosticNote: check.reason } : {}),
      });
    }
  }

  function reserveBudget(item, status, nowIso) {
    const reservationId = `bres-${randomUUID()}`;
    db.prepare(`
      INSERT INTO budget_reservations (reservation_id, item_id, lineage_id, routine_id, thread_id, execution_revision,
        reserved_usd, settled_usd, status, outcome, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)
    `).run(reservationId, item.itemId, item.lineageId, item.routineId ?? null, item.threadId ?? null,
      item.executionRevision ?? null, item.estimatedCostUsd, status, nowIso, nowIso);
    return reservationId;
  }

  function routingBudgetScope(threadId, resolveThread) {
    if (threadId === undefined) return { lineageId: 'gateway-router', routineId: null };
    const id = assertSafeId(threadId, 'threadId');
    const thread = resolveThread?.(id);
    const contract = thread?.contract?.executionRevision === thread?.executionRevision ? thread?.contract : null;
    // An admitted Agenda contract, not the routing payload, selects the budget accounts.
    const scopes = db.prepare(`
      WITH admitted AS (
        SELECT lineage_id, routine_id, json_extract(doc_json, '$.executionRevision') AS revision,
          json_extract(doc_json, '$.contractBudgetUsd') AS contractBudgetUsd
        FROM agenda_items WHERE thread_id = ?
      )
      SELECT DISTINCT lineage_id AS lineageId, routine_id AS routineId, revision AS executionRevision, contractBudgetUsd
      FROM admitted WHERE revision IS ${thread ? '?' : '(SELECT MAX(revision) FROM admitted)'}
    `).all(id, ...(thread ? [contract?.executionRevision ?? null] : []));
    if (scopes.length > 1) throw makeError('conflicting-budget-scope', 'Thread has multiple current Agenda budget scopes');
    return {
      threadId: id, lineageId: id, routineId: null, ...scopes[0],
      ...(contract && { executionRevision: contract.executionRevision, contractBudgetUsd: contract.budgetUsd }),
    };
  }

  async function runRoutingInference(invoke, { workClass = 'interactive', threadId, resolveThread } = {}) {
    if (!WORK_CLASSES.has(workClass)) throw makeError('invalid-input', 'Invalid routing work class');
    const fence = captureWriterFence();
    const call = {
      itemId: `route-${randomUUID()}`, providerId: 'default',
      workClass, estimatedCostUsd: 1,
    };
    const reservationId = transaction(() => {
      if (workClass !== 'interactive') assertAutonomyAllowed();
      Object.assign(call, routingBudgetScope(threadId, resolveThread));
      const gate = dispatchGate(call);
      if (gate) throw makeError(gate.code, gate.reason);
      const budget = checkExecutionBudget(call);
      if (!budget.allowed) throw makeError('blocked-on-budget', budget.reason, budget);
      return reserveBudget(call, 'reserved', currentIso());
    }, fence);
    let result;
    try {
      fence.assert();
      result = await invoke();
    } catch (error) {
      try {
        transaction(() => settleReservation({
          reservationId,
          ...(error?.routingNotStarted ? { outcome: 'confirmed', actualCostUsd: 0 } : { outcome: 'unknown' }),
        }), fence);
      } catch {
        // The persisted reservation still accounts for the call if the writer loses its lease.
      }
      throw error;
    }
    transaction(() => settleReservation({ reservationId, outcome: 'confirmed' }), fence);
    return result;
  }

  // Promote an existing hold and acquire the locks in the transaction that starts the execution.
  function startItem(item, { worker, budget, continuing, author, bindWorker }, hold = null) {
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const assignmentId = randomUUID();
    let reservationId = item.activeReservationId;
    if (hold) {
      reservationId = hold.reservationId;
      const promoted = db.prepare(`
        UPDATE budget_reservations SET status = 'reserved', updated_at = ?
        WHERE reservation_id = ? AND item_id = ? AND status = 'preempt-held'
      `).run(nowIso, reservationId, item.itemId);
      if (promoted.changes !== 1) throw makeError('reservation-lost', 'Agenda preemption no longer owns its budget hold');
    } else if (!continuing) {
      reservationId = reserveBudget(item, 'reserved', nowIso);
    }
    for (const lockKey of item.requiredVenueLocks) {
      db.prepare(`
        INSERT INTO venue_locks (venue_lock_key, item_id, worker_id, evictable, acquired_at) VALUES (?, ?, ?, ?, ?)
      `).run(lockKey, item.itemId, worker.workerId, item.evictable ? 1 : 0, nowIso);
    }
    const runningItem = saveItem({
      ...item, status: 'running', workerId: worker.workerId, assignmentId, activeReservationId: reservationId,
      activeSinceMs: now, assignedAuthorProvenance: author, resumePending: continuing, preemptRequested: false,
      ...(bindWorker && { bindingPending: true, previousAssignmentId: item.assignmentId ?? null }),
      ...(item.suspendReason && { suspendReason: null }),
      assignedReviewerIdentity: item.excludeAuthor ? workerIdentity(worker) : null,
      assignedReviewerOwner: item.excludeAuthor ? worker.owner ?? null : null,
      nonLlmAttempts: (item.nonLlmAttempts ?? 0) + (isNonLlm(item) ? 1 : 0),
      softLimitAlerts: budget.softAlerts, updatedAt: nowIso,
    });
    return { item: runningItem, worker, reservationId, softLimitExceeded: budget.softLimitExceeded, softAlerts: budget.softAlerts };
  }

  function confirmDispatchBinding(item, bindWorker, fence) {
    if (!item.bindingPending) return item;
    if (!bindWorker) throw makeError('binding-unconfirmed', 'No external Agenda worker binding callback');
    // The committed intent fences the worker while both external stores catch up.
    return fence.run(() => {
      const current = getItem(item.itemId);
      if (!sameExecution(current, item)) throw makeError('execution-changed', 'Agenda worker binding no longer matches its assignment');
      if (!current.bindingPending) return current;
      bindWorker(current.workerId, current.assignmentId, current);
      return transaction(() => {
        const confirmed = saveItem({ ...current, bindingPending: false, previousAssignmentId: null });
        if (!current.resumePending) {
          db.prepare(`
            UPDATE dispatch_receipts SET state = 'done',
              result_json = json_set(result_json, '$.dispatched.item', json(?))
            WHERE state = 'pending' AND json_extract(result_json, '$.dispatched.item.assignmentId') = ?
          `).run(JSON.stringify(confirmed), current.assignmentId);
        }
        return confirmed;
      }, fence);
    });
  }

  function failPendingResumeReceipt(item, error) {
    if (!item.resumePending) return;
    db.prepare(`
      UPDATE dispatch_receipts SET state = 'failed', result_json = ?
      WHERE state = 'pending' AND json_extract(result_json, '$.dispatched.item.assignmentId') = ?
    `).run(JSON.stringify({ code: error?.code ?? 'resume-unconfirmed',
      message: error?.message ?? 'Agenda continuation did not complete; use a new dispatch key' }), item.assignmentId);
  }

  function suspendAssignment(item, error, {
    rolloutPaused = item.rolloutPaused, operatorPaused = item.operatorPaused, steeringCardId = item.steeringCardId,
  } = {}) {
    const current = getItem(item.itemId);
    if (!sameExecution(current, item)) return false;
    db.prepare('DELETE FROM venue_locks WHERE item_id = ?').run(item.itemId);
    saveItem({
      ...current, status: 'suspended', resumePending: false, suspendPending: false,
      suspendSteeringCardId: null, ...(rolloutPaused && { rolloutPaused: true }),
      ...(operatorPaused && { operatorPaused: true }),
      ...(steeringCardId && { steeringCardId }),
      nonLlmActiveMs: isNonLlm(current) ? elapsedMs(current, nowMs()) : 0,
      activeSinceMs: null, updatedAt: currentIso(),
    });
    failPendingResumeReceipt(current, error);
    return true;
  }

  function recordSuspension(item, reason, steeringCardId = null) {
    const current = getItem(item.itemId);
    if (!sameExecution(current, item)) throw makeError('execution-changed', 'Agenda assignment changed before suspension');
    if (current.suspendPending) {
      if (current.suspendReason !== reason || current.suspendSteeringCardId !== steeringCardId) {
        throw makeError('suspension-in-progress', 'Another Agenda suspension is awaiting confirmation');
      }
      return current;
    }
    return saveItem({ ...current, suspendPending: true, suspendReason: reason, suspendSteeringCardId: steeringCardId, updatedAt: currentIso() });
  }

  async function confirmSuspension(item, suspendWorkerFn, fence) {
    await callWorker(suspendWorkerFn, item, item.suspendReason, 'suspend-unconfirmed', fence);
    return transaction(() => suspendAssignment(item, null, {
      rolloutPaused: item.suspendReason === 'upgrade-pause' || item.rolloutPaused,
      operatorPaused: item.suspendReason === 'operator-pause' || item.operatorPaused,
      steeringCardId: item.suspendSteeringCardId ?? item.steeringCardId,
    }), fence);
  }

  async function callWorker(fn, item, reason, code, fence) {
    if (typeof fn !== 'function') throw makeError(code, `No Host callback for ${item.workerId}`);
    fence.assert();
    const ack = await fn({ itemId: item.itemId, workerId: item.workerId, reason, assertWriter: fence.assert });
    if (ack !== true && ack?.ok !== true) throw makeError(ack?.code || code, ack?.message || `Host did not confirm ${reason}`);
  }

  function publishDispatch(dispatched) {
    emit('agenda.item.dispatched', { itemId: dispatched.item.itemId, workerId: dispatched.worker.workerId, reservationId: dispatched.reservationId });
    armDeadline();
    return dispatched;
  }

  function checkResumedReview(item, options) {
    if (!item.excludeAuthor) return;
    const author = (options.resolveAuthor ?? savedAuthor)(item);
    if (!isDeepStrictEqual(item.assignedAuthorProvenance, author)) {
      throw makeError('author-provenance-changed', 'Review author provenance changed while resuming');
    }
    const candidate = options.availableWorkers?.find(worker =>
      (typeof worker === 'string' ? worker : worker?.workerId) === item.workerId);
    const reviewer = options.resolveWorker ? options.resolveWorker(candidate ?? item.workerId) : candidate;
    if (!reviewer || reviewer.workerId !== item.workerId || (reviewer.status && reviewer.status !== 'active')
      || !isDeepStrictEqual(item.assignedReviewerIdentity, workerIdentity(reviewer))
      || (item.assignedReviewerOwner && item.assignedReviewerOwner !== reviewer.owner)
      || !selectEligibleWorker(item, [reviewer], author).worker) {
      throw makeError('reviewer-identity-changed', 'Review worker no longer matches its assigned independent identity');
    }
  }

  async function confirmResumeSuspended(item, suspendWorkerFn, fence, error) {
    await callWorker(suspendWorkerFn, item, 'resume-recovery', 'suspend-unconfirmed', fence);
    return transaction(() => suspendAssignment(item, error), fence);
  }

  async function resumeDispatch(dispatched, options, fence, receipt = null) {
    const { item } = dispatched;
    transitions.set(item.itemId, item.workerId);
    try {
      assertAutonomyAllowed();
      await callWorker(options.resumeWorkerFn, item, 'agenda-continuation', 'resume-unconfirmed', fence);
      transaction(() => {
        assertAutonomyAllowed();
        const current = getItem(item.itemId);
        if (!sameExecution(current, item) || !current.resumePending) {
          throw makeError('execution-changed', 'Agenda execution changed while resuming');
        }
        if (!threadContractCurrent(current, options)) throw makeError('stale-forum-contract', 'Forum execution changed while resuming');
        assertCompletionPredicates(current, options.resolveThread);
        if (current.steeringCardId && !options.hasSteeringResume?.(current)) {
          throw makeError('steering-answer-required', 'The Forum Steering Card handoff is no longer current');
        }
        checkResumedReview(current, options);
        const gate = dispatchGate(current);
        if (gate) throw makeError(gate.code, gate.reason);
        if (!hasReservation(current.itemId, current.activeReservationId)) {
          throw makeError('reservation-lost', 'Agenda continuation no longer owns its budget reservation');
        }
        const budget = checkExecutionBudget(current, 0);
        if (!budget.allowed) throw makeError('blocked-on-budget', budget.reason, budget);
        dispatched.softLimitExceeded = budget.softLimitExceeded;
        dispatched.softAlerts = budget.softAlerts;
        if (current.steeringCardId) options.finishSteeringResume?.(current);
        dispatched.item = saveItem({
          ...current, resumePending: false, rolloutPaused: false, operatorPaused: false,
          ...(current.steeringCardId && { steeringCardId: null }),
          softLimitAlerts: budget.softAlerts, updatedAt: currentIso(),
        });
        if (receipt) saveDispatchReceipt(receipt, 'done', { dispatched, skipped: receipt.skipped });
      }, fence);
      return publishDispatch(dispatched);
    } catch (err) {
      // A lost resume acknowledgement is not proof the session is still suspended.
      try {
        await confirmResumeSuspended(item, options.suspendWorkerFn, fence, err);
      } catch {
        emit('agenda.resume.unconfirmed', { itemId: item.itemId, workerId: item.workerId });
      }
      throw err;
    } finally {
      transitions.delete(item.itemId);
      armDeadline();
    }
  }

  async function reconcilePendingTransitions(suspendWorkerFn, bindWorker) {
    if (closed || reconcilingTransitions || (!suspendWorkerFn && !bindWorker) || isAutonomyPaused()) return [];
    reconcilingTransitions = true;
    const recovered = [];
    try {
      const fence = captureWriterFence();
      for (const item of listItems({ status: 'running' })) {
        if (isAutonomyPaused()) break;
        if (closed || (!item.resumePending && !item.suspendPending && !item.bindingPending) || transitions.has(item.itemId)) continue;
        let current = getItem(item.itemId);
        if (!sameExecution(current, item)) continue;
        if (current.bindingPending) {
          try {
            current = confirmDispatchBinding(current, bindWorker, fence);
            emit('agenda.binding.reconciled', { itemId: current.itemId, workerId: current.workerId });
          } catch (error) {
            emit('agenda.binding.unconfirmed', { itemId: current.itemId, workerId: current.workerId, code: error.code });
            continue;
          }
        }
        if ((!current.resumePending && !current.suspendPending) || !suspendWorkerFn) continue;
        const phase = current.suspendPending ? 'suspend' : 'resume';
        transitions.set(item.itemId, item.workerId);
        try {
          const confirmed = current.suspendPending
            ? await confirmSuspension(current, suspendWorkerFn, fence)
            : await confirmResumeSuspended(current, suspendWorkerFn, fence);
          if (confirmed) {
            recovered.push(item.itemId);
            emit(`agenda.${phase}.reconciled`, { itemId: item.itemId, workerId: item.workerId });
          }
        } catch (error) {
          emit(`agenda.${phase}.unconfirmed`, { itemId: item.itemId, workerId: item.workerId, code: error.code });
        } finally {
          transitions.delete(item.itemId);
        }
      }
    } finally {
      reconcilingTransitions = false;
      armDeadline();
    }
    return recovered;
  }

  async function pauseWorker(workerId, suspendWorkerFn, { rollout = false, steeringCardId } = {}) {
    const reason = steeringCardId ? 'steering-wait' : rollout ? 'upgrade-pause' : 'operator-pause';
    if (typeof suspendWorkerFn !== 'function') throw makeError('suspend-unconfirmed', 'No Host callback for suspension');
    const fence = captureWriterFence();
    const item = transaction(() => {
      const assignment = getWorkerAssignment(workerId);
      if (!assignment || assignment.status !== 'running' || assignment.resumePending || assignment.bindingPending || transitions.has(assignment.itemId)) {
        throw makeError('agenda-pause-conflict', 'Agenda worker is not available to pause');
      }
      return recordSuspension(getItem(assignment.itemId), reason, steeringCardId);
    }, fence);
    transitions.set(item.itemId, workerId);
    try {
      if (!await confirmSuspension(item, suspendWorkerFn, fence)) {
        throw makeError('execution-changed', 'Agenda assignment changed while pausing');
      }
    } finally {
      transitions.delete(item.itemId);
      armDeadline();
    }
  }

  async function resumeWorker(workerId, options, { rollout = false } = {}) {
    const fence = captureWriterFence();
    const dispatched = transaction(() => {
      assertAutonomyAllowed();
      const assignment = getWorkerAssignment(workerId);
      const item = assignment && getItem(assignment.itemId);
      if (item?.status !== 'suspended' || assignment.transitioning || (rollout && !item.rolloutPaused)) {
        throw makeError('agenda-resume-conflict', 'Agenda worker is not available to resume');
      }
      const check = eligibility(item, { ...options, rolloutResume: rollout, operatorResume: !rollout }, executionItems());
      if (!check.worker) throw makeError(check.blocker ?? 'agenda-resume-blocked', check.reason);
      return startItem(item, check);
    }, fence);
    dispatched.item = confirmDispatchBinding(dispatched.item, options.bindWorker, fence);
    return resumeDispatch(dispatched, options, fence);
  }

  function saveDispatchReceipt(receipt, state, result) {
    db.prepare(`
      INSERT INTO dispatch_receipts (receipt_key, request_json, state, result_json) VALUES (?, ?, ?, ?)
      ON CONFLICT(receipt_key) DO UPDATE SET state = excluded.state, result_json = excluded.result_json
    `).run(receipt.key, receipt.request, state, JSON.stringify(result));
  }

  function dispatchCandidate(options, skipped) {
    const executions = executionItems();
    const runningCount = executions.filter(e => e.status === 'running').length;
    if (runningCount >= maxPoolWorkers) return { dispatched: null, reason: 'pool-concurrency-full', runningCount, maxPoolWorkers, skipped };
    const candidates = db.prepare(`
      SELECT doc_json FROM agenda_items
      WHERE status IN ('queued', 'blocked-on-dep', 'blocked-on-budget', 'suspended', 'paused-missing-provenance')
      ORDER BY json_extract(doc_json, '$.preemptRequested') DESC, priority DESC, created_at ASC, rowid ASC
    `).all().map(r => JSON.parse(r.doc_json));
    for (const item of candidates) {
      if (transitions.has(item.itemId)) continue;
      const check = eligibility(item, options, executions);
      if (check.worker) return { dispatched: startItem(item, check), skipped };
      recordBlocker(item, check);
      const { reason, blockingDeps, lockConflicts, blockedScope } = check;
      skipped.push({ itemId: item.itemId, reason, ...(blockingDeps && { blockingDeps }), ...(lockConflicts && { lockConflicts }), ...(blockedScope && { blockedScope }) });
    }
    return { dispatched: null, skipped };
  }

  function dispatchNext(options = {}) {
    const fence = captureWriterFence();
    const skipped = [];
    const receipt = options.idempotencyKey === undefined ? null : {
      key: createHash('sha256').update(JSON.stringify([options.idempotencyScope ?? '', assertSafeId(options.idempotencyKey, 'idempotencyKey')])).digest('hex'),
      request: JSON.stringify((options.availableWorkers ?? []).map(worker => typeof worker === 'string' ? worker : worker?.workerId ?? null)),
      skipped,
    };
    const { result, replay, retryBinding } = transaction(() => {
      assertAutonomyAllowed();
      if (receipt) {
        const prior = db.prepare('SELECT request_json, state, result_json FROM dispatch_receipts WHERE receipt_key = ?').get(receipt.key);
        if (prior) {
          if (prior.request_json !== receipt.request) throw makeError('idempotency-conflict', 'Dispatch idempotency key already belongs to a different worker list');
          const original = JSON.parse(prior.result_json);
          if (prior.state === 'failed') throw makeError(original.code, original.message);
          if (prior.state === 'pending') {
            const item = getItem(original.dispatched.item.itemId);
            if (item?.bindingPending && !item.resumePending && sameExecution(item, original.dispatched.item)) {
              return { replay: true, result: original, retryBinding: true };
            }
            return { replay: true, result: { dispatched: null, reason: 'dispatch-in-progress', itemId: original.dispatched.item.itemId } };
          }
          return { replay: true, result: original };
        }
      }
      const result = dispatchCandidate(options, skipped);
      if (receipt) saveDispatchReceipt(receipt, result.dispatched?.item.resumePending || result.dispatched?.item.bindingPending ? 'pending' : 'done', result);
      return { result, replay: false };
    }, fence);
    if (replay && !retryBinding) return result;
    if (!result.dispatched) return result;
    result.dispatched.item = confirmDispatchBinding(result.dispatched.item, options.bindWorker, fence);
    if (result.dispatched.item.resumePending) {
      return resumeDispatch(result.dispatched, options, fence, receipt).then(dispatched => ({ dispatched, skipped }));
    }
    publishDispatch(result.dispatched);
    return result;
  }

  async function requestPreempt(options = {}) {
    const { itemId, suspendWorkerFn } = options;
    const reason = `preempted-by:${itemId}`;
    const fence = captureWriterFence();
    const blocked = check => ({
      preempted: false, heldAtHead: true, blocker: check.blocker ?? check.reason,
      detail: check.blockingDeps ?? check.lockConflicts ?? check.budget,
    });
    const plan = transaction(() => {
      assertAutonomyAllowed();
      const item = getItem(itemId);
      if (!item) throw makeError('not-found', `Agenda item not found: ${itemId}`);
      if (item.suspendPending || item.bindingPending) return { done: blocked({ reason: item.bindingPending ? 'binding-unconfirmed' : 'suspension-in-progress' }) };
      if (item.status === 'running') return { done: { preempted: false, alreadyRunning: true, item } };
      if (TERMINAL_STATUSES.has(item.status)) throw makeError('conflict', `Cannot preempt terminal Agenda item "${itemId}"`);
      if (transitions.has(itemId)) return { done: blocked({ reason: 'preempt-in-progress' }) };
      const executions = executionItems();
      const prerequisites = prerequisiteClosure(item, options.resolveThread);
      const evictable = executions.filter(e => e.status === 'running' && e.evictable && e.workerId && !e.bindingPending
        && (!e.suspendPending || e.suspendReason === reason)
        && !prerequisites.itemIds.has(e.itemId) && !prerequisites.threadIds.has(e.threadId)
        && !transitions.has(e.itemId)).sort((a, b) => a.priority - b.priority || b.createdAt.localeCompare(a.createdAt));
      const locks = getVenueLockConflicts(item.requiredVenueLocks);
      const needed = new Set(locks.map(lock => lock.holderItemId));
      let victims = evictable.filter(e => needed.has(e.itemId));
      let check = victims.length !== needed.size
        ? { reason: 'venue-lock-held', blocker: 'venue-lock', lockConflicts: locks }
        : eligibility(item, options, executions, needed);
      if (['pool-concurrency-full', 'non-llm-concurrency-cap-reached'].includes(check.reason)) {
        for (const candidate of evictable) {
          if (needed.has(candidate.itemId)) continue;
          const attempt = eligibility(item, options, executions, new Set([...needed, candidate.itemId]));
          if (attempt.worker) {
            victims = [...victims, candidate];
            check = attempt;
            break;
          }
        }
      }
      if (!check.worker || (victims.length && typeof suspendWorkerFn !== 'function')) {
        if (check.worker) check = { reason: 'suspend-callback-unavailable' };
        recordBlocker(item, check, true);
        return { done: blocked(check) };
      }
      if (victims.length === 0) return { dispatched: startItem(item, check) };
      recordBlocker(item, check, true);
      const hold = check.continuing ? null : { reservationId: reserveBudget(item, 'preempt-held', currentIso()) };
      return { item: getItem(itemId), victims, workerId: check.worker.workerId, hold };
    }, fence);
    if (plan.done) return plan.done;
    const suspendedItems = [];
    let dispatched = plan.dispatched;
    if (!dispatched) {
      transitions.set(itemId, plan.workerId);
      for (const victim of plan.victims) transitions.set(victim.itemId, victim.workerId);
      try {
        for (const [index, victim] of plan.victims.entries()) {
          const pending = transaction(() => {
            assertAutonomyAllowed();
            const item = getItem(itemId);
            if (!sameExecution(item, plan.item)) return null;
            const prerequisites = prerequisiteClosure(item, options.resolveThread);
            if (prerequisites.itemIds.has(victim.itemId) || prerequisites.threadIds.has(victim.threadId)) return null;
            const remaining = plan.victims.slice(index).filter(v => sameExecution(getItem(v.itemId), v));
            const check = eligibility(item, options, executionItems(), new Set(remaining.map(v => v.itemId)), plan.hold);
            const current = getItem(victim.itemId);
            return check.worker && sameExecution(current, victim) ? recordSuspension(current, reason) : null;
          }, fence);
          if (!pending) break;
          if (await confirmSuspension(pending, suspendWorkerFn, fence)) suspendedItems.push(victim.itemId);
        }
        const outcome = transaction(() => {
          assertAutonomyAllowed();
          const item = getItem(itemId);
          if (!sameExecution(item, plan.item)) return { reason: 'execution-changed' };
          const check = eligibility(item, options, executionItems(), new Set(), plan.hold);
          if (!check.worker) recordBlocker(item, check, true);
          return check.worker ? { dispatched: startItem(item, check, plan.hold) } : check;
        }, fence);
        if (!outcome.dispatched) return { ...blocked(outcome), suspendedItems };
        dispatched = outcome.dispatched;
      } finally {
        transitions.delete(itemId);
        for (const victim of plan.victims) transitions.delete(victim.itemId);
        if (plan.hold && !dispatched) {
          try {
            transaction(() => db.prepare("DELETE FROM budget_reservations WHERE reservation_id = ? AND status = 'preempt-held'")
              .run(plan.hold.reservationId), fence);
          } catch (error) {
            emit('agenda.preempt.hold-unreleased', { itemId, code: error.code });
          }
        }
        armDeadline();
      }
    }
    dispatched.item = confirmDispatchBinding(dispatched.item, options.bindWorker, fence);
    dispatched = dispatched.item.resumePending ? await resumeDispatch(dispatched, options, fence) : publishDispatch(dispatched);
    return { preempted: true, suspendedItems, dispatched };
  }

  function finishItem(item, { status, actualCostUsd = null, outcome, reviewEvidence, artifactRevision, finishExecution } = {}) {
    db.prepare('DELETE FROM venue_locks WHERE item_id = ?').run(item.itemId);
    const settlement = item.activeReservationId
      ? settleReservation({ reservationId: item.activeReservationId, actualCostUsd, outcome }) : null;
    if (item.workerId) finishExecution?.(item, status, artifactRevision);
    failPendingResumeReceipt(item);
    const updated = saveItem({
      ...item, status, workerId: null, activeReservationId: null, activeSinceMs: null, resumePending: false,
      suspendPending: false, suspendReason: null, suspendSteeringCardId: null,
      completedWorkerId: item.workerId,
      nonLlmActiveMs: isNonLlm(item) ? elapsedMs(item, nowMs()) : 0,
      ...(reviewEvidence && { reviewEvidence }),
      ...(artifactRevision !== undefined && { verifiedArtifactRevision: artifactRevision }),
      updatedAt: currentIso(),
    });
    return { item: updated, settlement };
  }

  function verifyAssignedReview(item, reviewerWorker, prHeadSha, resolveAuthor) {
    if (!item.assignedAuthorProvenance?.prHeadSha || !reviewerWorker?.workerId || reviewerWorker.workerId !== item.workerId
      || (item.assignedReviewerOwner && item.assignedReviewerOwner !== reviewerWorker.owner)
      || !isDeepStrictEqual(item.assignedReviewerIdentity, workerIdentity(reviewerWorker))) {
      throw makeError('review-evidence-required', 'Review evidence must identify the reviewer and current execution assignment');
    }
    acceptReviewEvidence({ itemId: item.itemId, reviewerWorker, prHeadSha, resolveAuthor });
  }

  function assertCompletionPredicates(item, resolveThread) {
    const deps = areDependenciesSatisfied(item, resolveThread);
    if (!deps.satisfied) throw makeError('dependencies-unsatisfied', 'Execution dependencies are not verified', deps);
    const children = evaluateChildSuccess(item);
    if (!children.satisfied) throw makeError('child-success-unsatisfied', 'Required child success predicate is not satisfied', children);
  }

  function assertEvaluatedForumRevision(item, artifactRevision, resolveThread) {
    const thread = resolveThread?.(item.threadId);
    if (thread?.executionRevision !== item.executionRevision || thread.artifactRevision !== artifactRevision) {
      throw makeError('stale-revision', 'The Forum execution or artifact revision no longer matches the evaluated revision');
    }
  }

  function completeItem({
    itemId, status = 'verified', actualCostUsd = null, outcome,
    reviewerWorker, prHeadSha, assignmentId, artifactRevision, workerId = reviewerWorker?.workerId,
    operatorOverride = false, suspendWorkerFn, retireWorkerFn, resolveAuthor = savedAuthor, resolveReviewer, resolveThread,
    hasCommittedForumCompletion, finishExecution,
  }) {
    if (!TERMINAL_STATUSES.has(status)) {
      throw makeError('invalid-input', `Invalid completion status "${status}"`);
    }
    const interrupting = INTERRUPTING_STATUSES.has(status);
    if (typeof operatorOverride !== 'boolean' || (operatorOverride && (!interrupting || assignmentId !== undefined || workerId !== undefined))) {
      throw makeError('invalid-input', 'Operator override requires an interrupting status and cannot specify an execution assignment');
    }
    if (actualCostUsd !== null) assertFiniteNonNeg(actualCostUsd, 'actualCostUsd');
    const fence = captureWriterFence();
    const completion = transaction(() => {
      const item = getItem(itemId);
      if (!item) throw makeError('not-found', `Agenda item not found: ${itemId}`);
      const verifyingForum = status === 'verified' && item.executionRevision != null;
      if (verifyingForum && (!Number.isSafeInteger(artifactRevision) || artifactRevision < 1)) {
        throw makeError('invalid-input', 'Verified Forum completion requires the evaluated artifactRevision');
      }
      const expectedWorkerId = item.workerId ?? item.completedWorkerId;
      const executionBound = Boolean(item.assignmentId || expectedWorkerId || item.activeReservationId);
      if (!operatorOverride && (executionBound || assignmentId !== undefined || workerId !== undefined)
        && (!item.assignmentId || assignmentId !== item.assignmentId || !expectedWorkerId || workerId !== expectedWorkerId)) {
        const code = item.excludeAuthor && status === 'verified' ? 'review-evidence-required' : 'stale-assignment';
        throw makeError(code, 'Completion must identify the current execution assignment and its worker');
      }
      if (TERMINAL_STATUSES.has(item.status)) {
        if (item.status !== status) throw makeError('conflict', `Cannot change terminal Agenda item "${itemId}" from ${item.status} to ${status}`);
        if (verifyingForum && artifactRevision !== item.verifiedArtifactRevision) {
          throw makeError('stale-revision', 'Retry must match the verified Forum artifact revision');
        }
        if (status === 'verified' && item.excludeAuthor) {
          const evidence = item.reviewEvidence;
          if (!evidence || evidence.assignmentId !== assignmentId || evidence.reviewerSessionId !== reviewerWorker?.workerId
            || evidence.prHeadSha !== prHeadSha
            || !(reviewerWorker?.owner ?? reviewerWorker?.principal)
            || item.assignedReviewerIdentity?.principal !== reviewerWorker.principal
            || (item.assignedReviewerOwner ?? item.assignedReviewerIdentity?.principal) !== (reviewerWorker.owner ?? reviewerWorker.principal)) {
            throw makeError('review-evidence-required', 'Retry must match the authenticated reviewer and recorded evidence');
          }
        }
        return { done: { item, settlement: null, deduplicated: true } };
      }
      if (!interrupting && item.resumePending) {
        throw makeError('resume-unconfirmed', `Cannot complete Agenda item "${itemId}" before resume is confirmed`);
      }
      if (item.bindingPending) throw makeError('binding-unconfirmed', 'Agenda worker binding is not confirmed');
      if (!interrupting && item.suspendPending) {
        throw makeError('suspension-in-progress', `Cannot report an outcome for Agenda item "${itemId}" before suspension is confirmed`);
      }
      if (!interrupting && item.status === 'suspended') {
        throw makeError('stale-assignment', `Cannot report an outcome for suspended Agenda item "${itemId}"`);
      }
      let reviewEvidence;
      if (status === 'verified') {
        if (item.status !== 'running' || !item.assignmentId || !item.workerId
          || !hasReservation(item.itemId, item.activeReservationId)) {
          const code = item.excludeAuthor ? 'review-evidence-required' : 'execution-not-running';
          throw makeError(code, 'Verified completion requires an active execution assignment and budget reservation');
        }
        if (verifyingForum && !hasCommittedForumCompletion?.(item, status, artifactRevision)) {
          assertEvaluatedForumRevision(item, artifactRevision, resolveThread);
        }
        assertCompletionPredicates(item, resolveThread);
        if (isNonLlm(item) && elapsedMs(item, nowMs()) >= maxWallClockMs) {
          throw makeError('non-llm-wall-clock-cap-reached', 'Non-LLM work exceeded its active wall-clock limit');
        }
        if (item.excludeAuthor) {
          verifyAssignedReview(item, reviewerWorker, prHeadSha, resolveAuthor);
          if (retireWorkerFn && typeof resolveReviewer !== 'function') {
            throw makeError('review-evidence-required', 'Review completion requires current trusted reviewer provenance');
          }
          reviewEvidence = { assignmentId, reviewerSessionId: reviewerWorker.workerId, prHeadSha };
        }
      }
      const result = { status, actualCostUsd, outcome, reviewEvidence, finishExecution, ...(verifyingForum && { artifactRevision }) };
      if (item.workerId && (retireWorkerFn || (interrupting && item.status === 'running'))) {
        if (transitions.has(itemId)) throw makeError('execution-transition-in-progress', `Agenda item "${itemId}" is already changing execution state`);
        return { item, result };
      }
      return { done: finishItem(item, result) };
    }, fence);
    if (completion.done) {
      armDeadline();
      return completion.done;
    }
    const action = retireWorkerFn ?? suspendWorkerFn;
    const unconfirmed = retireWorkerFn ? 'retirement-unconfirmed' : 'suspend-unconfirmed';
    return finalizeAssignment(completion, action, unconfirmed, fence, resolveAuthor, resolveReviewer, resolveThread);
  }

  async function finalizeAssignment({ item, result }, workerAction, unconfirmed, fence, resolveAuthor, resolveReviewer, resolveThread) {
    transitions.set(item.itemId, item.workerId);
    try {
      await callWorker(workerAction, item, `agenda-${result.status}`, unconfirmed, fence);
      return transaction(() => {
        const current = getItem(item.itemId);
        if (!sameExecution(current, item)) throw makeError('execution-changed', 'Agenda execution changed while finalizing its worker');
        if (result.reviewEvidence) {
          const { reviewerSessionId, prHeadSha } = result.reviewEvidence;
          verifyAssignedReview(current, resolveReviewer(reviewerSessionId), prHeadSha, resolveAuthor);
        }
        if (result.status === 'verified') {
          assertCompletionPredicates(current, resolveThread);
          if (result.artifactRevision !== undefined && !result.finishExecution) {
            assertEvaluatedForumRevision(current, result.artifactRevision, resolveThread);
          }
        }
        return finishItem(current, result);
      }, fence);
    } finally {
      transitions.delete(item.itemId);
      armDeadline();
    }
  }

  async function expireNonLlmWork(suspendWorkerFn = deadlineStop) {
    if (closed || !suspendWorkerFn || deadlineSweep) return [];
    if (isAutonomyPaused()) {
      armDeadline(5000);
      return [];
    }
    deadlineSweep = true;
    const expired = [];
    let retry = false;
    try {
      for (const item of listItems({ status: 'running' })) {
        if (isAutonomyPaused()) {
          retry = true;
          break;
        }
        if (closed || item.bindingPending || item.resumePending || item.suspendPending || transitions.has(item.itemId) || !isNonLlm(item) || elapsedMs(item, nowMs()) < maxWallClockMs
          || !sameExecution(getItem(item.itemId), item)) continue;
        transitions.set(item.itemId, item.workerId);
        try {
          const fence = captureWriterFence();
          await callWorker(suspendWorkerFn, item, 'non-llm-wall-clock-cap-reached', 'suspend-unconfirmed', fence);
          if (!closed && transaction(() => {
            assertAutonomyAllowed();
            const latest = getItem(item.itemId);
            if (!sameExecution(latest, item)) return false;
            finishItem(latest, { status: 'failed', outcome: 'non-llm-wall-clock-cap-reached', finishExecution: finishDeadlineExecution });
            return true;
          }, fence)) expired.push(item.itemId);
        } catch (error) {
          retry = true;
          if (error.code !== 'settlement-recovery-active') {
            emit('agenda.deadline.unconfirmed', { itemId: item.itemId, workerId: item.workerId, code: error.code });
          }
        } finally {
          transitions.delete(item.itemId);
        }
      }
    } finally {
      deadlineSweep = false;
      armDeadline(retry ? 5000 : 0);
    }
    return expired;
  }

  function armDeadline(minDelayMs = 0) {
    clearTimeout(deadlineTimer);
    if (closed || !deadlineStop || deadlineSweep) return;
    const now = nowMs();
    const remaining = listItems({ status: 'running' }).filter(item => !item.bindingPending && !item.resumePending && !item.suspendPending && isNonLlm(item) && !transitions.has(item.itemId))
      .reduce((min, item) => Math.min(min, maxWallClockMs - elapsedMs(item, now)), Infinity);
    if (!Number.isFinite(remaining)) return;
    const delay = Math.min(2_147_483_647, Math.max(minDelayMs, isAutonomyPaused() ? 5000 : 0, remaining));
    deadlineTimer = setTimeout(() => {
      expireNonLlmWork().catch(error => {
        emit('agenda.deadline.unconfirmed', { code: error.code });
      });
    }, delay);
    deadlineTimer.unref();
  }

  function configureDeadlineStop(suspendWorkerFn, finishExecution) {
    deadlineStop = suspendWorkerFn;
    finishDeadlineExecution = finishExecution;
    armDeadline();
    return () => {
      if (deadlineStop === suspendWorkerFn) {
        deadlineStop = null;
        finishDeadlineExecution = null;
        armDeadline();
      }
    };
  }

  /**
   * Deduplicates event deliveries & suppresses self-generated no-progress wakes!
   */
  function shouldAcceptWake({ dedupKey, itemId, progressDigest }) {
    const safeKey = assertSafeId(dedupKey, 'dedupKey');
    const safeItem = assertSafeId(itemId, 'itemId');
    const digest = String(progressDigest || '').trim();
    return transaction(() => {
      const existing = db.prepare('SELECT 1 FROM wake_dedup WHERE dedup_key = ?').get(safeKey);
      if (existing) return { accepted: false, reason: 'duplicate-event-delivery' };
      const last = db.prepare(`
        SELECT progress_digest FROM wake_dedup WHERE item_id = ? AND accepted = 1 ORDER BY rowid DESC LIMIT 1
      `).get(safeItem);
      const accepted = !digest || last?.progress_digest !== digest;
      db.prepare('INSERT INTO wake_dedup (dedup_key, item_id, progress_digest, seen_at, accepted) VALUES (?, ?, ?, ?, ?)')
        .run(safeKey, safeItem, digest, currentIso(), Number(accepted));
      return { accepted, reason: accepted ? null : 'no-progress-self-wake-suppressed' };
    });
  }

  function close() {
    closed = true;
    clearTimeout(deadlineTimer);
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    snapshot: destination => { vacuumSnapshot(db, destination); return true; },
    configureWriterFence,
    configureAutonomyPause,
    admitAgendaItem,
    getItem,
    getWorkerAssignment,
    hasCompletedAssignment,
    listItems,
    setBudgetCap: input => transaction(() => setBudgetCap(input)),
    getAccountedSpendUsd,
    checkBudgetAvailability,
    runRoutingInference,
    getQuotaPressureLevel,
    settleReservation: input => transaction(() => settleReservation(input)),
    reportProviderHealth: input => transaction(() => reportProviderHealth(input)),
    claimProviderProbe: input => transaction(() => claimProviderProbe(input)),
    isProviderCircuitOpen,
    setQuotaPressure: level => transaction(() => setQuotaPressure(level)),
    evaluateParentCompletion,
    acceptReviewEvidence,
    dispatchNext,
    reconcilePendingTransitions,
    pauseWorker,
    resumeWorker,
    requestPreempt,
    completeItem,
    configureDeadlineStop,
    expireNonLlmWork,
    shouldAcceptWake,
    close,
  };
}
