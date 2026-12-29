import { randomUUID } from 'node:crypto';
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

function assertFiniteNonNeg(val, label) {
  const n = Number(val);
  if (!Number.isFinite(n) || n < 0) {
    throw makeError('invalid-input', `${label} must be a finite non-negative number (got "${String(val)}")`);
  }
  return n;
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch {}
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
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS wake_dedup (
      dedup_key TEXT PRIMARY KEY,
      item_id TEXT NOT NULL,
      progress_digest TEXT NOT NULL,
      seen_at TEXT NOT NULL
    );
  `);

  const curVer = db.prepare('SELECT value FROM agenda_meta WHERE key = ?').get('schemaVersion');
  if (!curVer) {
    db.prepare('INSERT INTO agenda_meta (key, value) VALUES (?, ?)').run('schemaVersion', String(AGENDA_SCHEMA_VERSION));
  } else if (Number(curVer.value) > AGENDA_SCHEMA_VERSION) {
    db.close();
    throw makeError('unsupported-schema', `Unsupported agenda schemaVersion ${curVer.value}`);
  }

  // Seed default fleet budget cap if absent.
  const nowInit = new Date(nowMs()).toISOString();
  db.prepare(`
    INSERT OR IGNORE INTO budget_caps (scope_kind, scope_id, hard_limit_usd, soft_limit_usd, updated_at)
    VALUES ('fleet', 'global', ?, ?, ?)
  `).run(assertFiniteNonNeg(fleetBudgetUsd, 'fleetBudgetUsd'), assertFiniteNonNeg(fleetSoftBudgetUsd, 'fleetSoftBudgetUsd'), nowInit);

  let quotaPressureLevel = 'normal'; // 'normal' | 'elevated' | 'critical'
  const currentIso = () => new Date(nowMs()).toISOString();
  const emit = (type, detail = {}) => {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  };

  function getItem(itemId) {
    const row = db.prepare('SELECT doc_json FROM agenda_items WHERE item_id = ?').get(assertSafeId(itemId, 'itemId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function listItems({ status = null, lineageId = null, routineId = null } = {}) {
    const clauses = [];
    const params = [];
    if (status) { clauses.push('status = ?'); params.push(status); }
    if (lineageId) { clauses.push('lineage_id = ?'); params.push(lineageId); }
    if (routineId) { clauses.push('routine_id = ?'); params.push(routineId); }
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

  // Accounted spend = active reservations (`reserved_usd`) + settled spend (`settled_usd`; ambiguous outcomes retain full `reserved_usd`!).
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

  function settleReservation({ reservationId, actualCostUsd = null, outcome = 'confirmed' }) {
    const safeId = assertSafeId(reservationId, 'reservationId');
    const row = db.prepare('SELECT * FROM budget_reservations WHERE reservation_id = ?').get(safeId);
    if (!row) throw makeError('not-found', `Budget reservation not found: ${safeId}`);
    if (row.status === 'settled') return { reservationId: safeId, settledUsd: Number(row.settled_usd), outcome: row.outcome, deduplicated: true };
    const reserved = Number(row.reserved_usd);
    // Ambiguous/unknown provider calls NEVER silently refund spend — retain full reserved amount!
    const isAmbiguous = outcome === 'ambiguous' || outcome === 'unknown';
    const settledUsd = isAmbiguous
      ? reserved
      : (actualCostUsd !== null && actualCostUsd !== undefined ? assertFiniteNonNeg(actualCostUsd, 'actualCostUsd') : reserved);
    const nowIso = currentIso();
    db.prepare(`
      UPDATE budget_reservations SET settled_usd = ?, status = 'settled', outcome = ?, updated_at = ?
      WHERE reservation_id = ?
    `).run(settledUsd, String(outcome), nowIso, safeId);
    return { reservationId: safeId, reservedUsd: reserved, settledUsd, outcome: String(outcome), refunded: !isAmbiguous && settledUsd < reserved };
  }

  // --- Provider Outage Circuit Breakers & Quota Pressure ---

  function reportProviderHealth({ providerId = 'default', healthy, probeCooldownMs = 30_000 }) {
    const pid = assertSafeId(providerId, 'providerId');
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const existing = db.prepare('SELECT * FROM provider_circuits WHERE provider_id = ?').get(pid);
    if (healthy) {
      db.prepare(`
        INSERT INTO provider_circuits (provider_id, state, consecutive_failures, opened_at, next_probe_at, updated_at)
        VALUES (?, 'closed', 0, NULL, NULL, ?)
        ON CONFLICT(provider_id) DO UPDATE SET
          state = 'closed', consecutive_failures = 0, opened_at = NULL, next_probe_at = NULL, updated_at = excluded.updated_at
      `).run(pid, nowIso);
      return { providerId: pid, state: 'closed', consecutiveFailures: 0 };
    }
    const nextFails = Number(existing?.consecutive_failures || 0) + 1;
    const nextProbe = new Date(now + Math.max(1000, Number(probeCooldownMs || 30_000))).toISOString();
    db.prepare(`
      INSERT INTO provider_circuits (provider_id, state, consecutive_failures, opened_at, next_probe_at, updated_at)
      VALUES (?, 'open', ?, ?, ?, ?)
      ON CONFLICT(provider_id) DO UPDATE SET
        state = 'open',
        consecutive_failures = excluded.consecutive_failures,
        opened_at = COALESCE(provider_circuits.opened_at, excluded.opened_at),
        next_probe_at = excluded.next_probe_at,
        updated_at = excluded.updated_at
    `).run(pid, nextFails, nowIso, nextProbe, nowIso);
    return { providerId: pid, state: 'open', consecutiveFailures: nextFails, nextProbeAt: nextProbe };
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
    quotaPressureLevel = level;
    return { quotaPressureLevel };
  }

  function isShedUnderQuotaPressure(workClass) {
    if (quotaPressureLevel === 'normal') return false;
    if (quotaPressureLevel === 'elevated') {
      return workClass === 'distillation' || workClass === 'sweep' || workClass === 'background';
    }
    // critical: preserve ONLY interactive operator threads and Steering Cards!
    return workClass !== 'steering' && workClass !== 'interactive';
  }

  // --- DAG Admission, Cycle Check, Child-Success Predicates & Deduplication ---

  function wouldCreateCycle(itemId, dependsOn) {
    const visited = new Set();
    const stack = [...dependsOn];
    while (stack.length > 0) {
      const cur = stack.pop();
      if (cur === itemId) return true;
      if (visited.has(cur)) continue;
      visited.add(cur);
      const node = getItem(cur);
      if (node && Array.isArray(node.dependsOn)) {
        for (const dep of node.dependsOn) stack.push(dep);
      }
    }
    return false;
  }

  function admitAgendaItem({
    itemId = null,
    threadId,
    lineageId = null,
    routineId = null,
    mode = 'Autopilot',
    workClass = 'autopilot',
    priority = 50,
    estimatedCostUsd = 1,
    dependsOn = [],
    childIds = [],
    childSuccessPredicate = 'all-verified',
    requiredVenueLocks = [],
    preferredWorkerId = null,
    excludeAuthor = false,
    authorProvenance = null,
    providerId = 'default',
    evictable = true,
    isExternalTrackerIssue = false,
    explicitAdmission = false,
    nonLlmAttempts = 0,
  } = {}) {
    // External forge issues stay external until explicitly admitted into a Thread!
    if (isExternalTrackerIssue && !explicitAdmission) {
      throw makeError('external-issue-not-admitted', 'External forge issues remain external until explicitly admitted into a Thread');
    }
    if (mode === 'Discuss') {
      throw makeError('forbidden', 'Discuss-mode threads cannot be admitted into the Global Agenda');
    }
    if (!WORK_CLASSES.has(workClass)) {
      throw makeError('invalid-input', `Invalid workClass "${workClass}"`);
    }
    const safeThreadId = assertSafeId(threadId, 'threadId');
    const id = itemId ? assertSafeId(itemId, 'itemId') : `ag-${randomUUID().slice(0, 12)}`;
    const safeLineage = lineageId ? assertSafeId(lineageId, 'lineageId') : safeThreadId;
    const safeRoutine = routineId ? assertSafeId(routineId, 'routineId') : null;
    const cost = assertFiniteNonNeg(estimatedCostUsd, 'estimatedCostUsd');
    const deps = Array.isArray(dependsOn) ? [...new Set(dependsOn.map(d => assertSafeId(d, 'dependsOn')))] : [];
    const children = Array.isArray(childIds) ? [...new Set(childIds.map(c => assertSafeId(c, 'childIds')))] : [];
    const locks = Array.isArray(requiredVenueLocks) ? [...new Set(requiredVenueLocks.map(l => assertSafeId(l, 'requiredVenueLocks')))] : [];

    if (wouldCreateCycle(id, deps)) {
      throw makeError('dag-cycle', `Admitting "${id}" with dependsOn=[${deps.join(',')}] would introduce a dependency cycle`);
    }

    // Check WIP backpressure cap for Autopilot items!
    const activeAutopilot = db.prepare(
      "SELECT COUNT(*) AS cnt FROM agenda_items WHERE mode = 'Autopilot' AND status IN ('queued', 'running', 'blocked-on-dep')",
    ).get()?.cnt || 0;
    const backpressure = mode === 'Autopilot' && activeAutopilot >= maxConcurrentAutopilot;

    const nowIso = currentIso();
    const doc = {
      schemaVersion: AGENDA_SCHEMA_VERSION,
      itemId: id,
      threadId: safeThreadId,
      lineageId: safeLineage,
      routineId: safeRoutine,
      mode,
      workClass,
      priority: Number.isFinite(Number(priority)) ? Number(priority) : 50,
      estimatedCostUsd: cost,
      dependsOn: deps,
      childIds: children,
      childSuccessPredicate,
      requiredVenueLocks: locks,
      preferredWorkerId: preferredWorkerId ? assertSafeId(preferredWorkerId, 'preferredWorkerId') : null,
      excludeAuthor: Boolean(excludeAuthor),
      authorProvenance: isPlainObject(authorProvenance) ? authorProvenance : null,
      providerId: assertSafeId(providerId || 'default', 'providerId'),
      evictable: Boolean(evictable),
      preemptRequested: false,
      status: 'queued',
      workerId: null,
      activeReservationId: null,
      nonLlmAttempts: Number(nonLlmAttempts || 0),
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    saveItem(doc);
    emit('agenda.item.admitted', { itemId: id, threadId: safeThreadId, backpressure });
    return { item: doc, backpressure, activeAutopilot, maxConcurrentAutopilot };
  }

  function areDependenciesSatisfied(item) {
    const blockingDeps = [];
    for (const depId of (item.dependsOn || [])) {
      const dep = getItem(depId);
      if (!dep || dep.status !== 'verified') {
        blockingDeps.push({ itemId: depId, status: dep ? dep.status : 'missing' });
      }
    }
    return { satisfied: blockingDeps.length === 0, blockingDeps };
  }

  /**
   * Evaluates explicit parent child-success predicate:
   * A `canceled`, `superseded`, `failed`, or `parked` child NEVER satisfies parent completion!
   */
  function evaluateParentCompletion(parentItemId) {
    const parent = getItem(parentItemId);
    if (!parent) throw makeError('not-found', `Agenda item not found: ${parentItemId}`);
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

  function selectEligibleWorker(item, availableWorkers = []) {
    if (item.excludeAuthor) {
      const prov = item.authorProvenance;
      const hasTrustedAuthor = Boolean(prov && (prov.authoringLineageId || prov.authoringPrincipal));
      if (!hasTrustedAuthor) {
        return {
          worker: null,
          pauseSelfDispatch: true,
          reason: 'missing-or-ambiguous-author-provenance',
        };
      }
      const eligible = availableWorkers.filter(w => {
        if (!w || !w.workerId) return false;
        // Must have trusted worker provenance; fresh session ID from same lineage is NOT independent!
        if (prov.authoringLineageId && (!w.lineageId || w.lineageId === prov.authoringLineageId)) return false;
        if (prov.authoringPrincipal && (!w.principal || w.principal === prov.authoringPrincipal)) return false;
        return true;
      });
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
  function acceptReviewEvidence({ itemId, reviewerWorker, prHeadSha }) {
    const item = getItem(itemId);
    if (!item) throw makeError('not-found', `Agenda item not found: ${itemId}`);
    if (item.excludeAuthor) {
      const prov = item.authorProvenance;
      if (!prov || (!prov.authoringLineageId && !prov.authoringPrincipal)) {
        throw makeError('missing-provenance', 'Cannot accept review evidence without trusted author provenance');
      }
      if (prov.authoringLineageId && (!reviewerWorker?.lineageId || reviewerWorker.lineageId === prov.authoringLineageId)) {
        throw makeError('separation-of-duties-violation', 'Reviewer shares authoring lineage (fresh session ID is not independent)');
      }
      if (prov.authoringPrincipal && (!reviewerWorker?.principal || reviewerWorker.principal === prov.authoringPrincipal)) {
        throw makeError('separation-of-duties-violation', 'Reviewer principal matches author principal');
      }
      if (prov.prHeadSha && prov.prHeadSha !== prHeadSha) {
        throw makeError('stale-head-sha', `Review evidence targets SHA "${prHeadSha}", expected PR head "${prov.prHeadSha}"`);
      }
    }
    return { accepted: true, itemId: item.itemId, prHeadSha: prHeadSha || null };
  }

  /**
   * Deterministic next-item dispatch with atomic pre-dispatch spend reservation & Venue lock acquisition!
   * Runs inside `BEGIN IMMEDIATE` so concurrent dispatch calls can NEVER oversubscribe lineage/routine/fleet
   * budgets or double-acquire an exclusive Venue lock!
   */
  function dispatchNext({ availableWorkers = [] } = {}) {
    const nowIso = currentIso();
    let dispatched = null;
    let skipped = [];

    db.exec('BEGIN IMMEDIATE');
    try {
      const runningCount = db.prepare("SELECT COUNT(*) AS cnt FROM agenda_items WHERE status = 'running'").get()?.cnt || 0;
      if (runningCount >= maxPoolWorkers) {
        db.exec('COMMIT');
        return { dispatched: null, reason: 'pool-concurrency-full', runningCount, maxPoolWorkers, skipped };
      }

      const candidates = db.prepare(`
        SELECT doc_json FROM agenda_items
        WHERE status IN ('queued', 'blocked-on-dep', 'blocked-on-budget')
        ORDER BY (CASE WHEN json_extract(doc_json, '$.preemptRequested') = 1 THEN 1 ELSE 0 END) DESC,
                 priority DESC, created_at ASC
      `).all().map(r => JSON.parse(String(r.doc_json)));

      for (const item of candidates) {
        if (isShedUnderQuotaPressure(item.workClass)) {
          skipped.push({ itemId: item.itemId, reason: `shed-under-quota-pressure:${quotaPressureLevel}` });
          continue;
        }
        if (isProviderCircuitOpen(item.providerId)) {
          skipped.push({ itemId: item.itemId, reason: `provider-circuit-open:${item.providerId}` });
          continue;
        }
        if (item.nonLlmAttempts >= Number(nonLlmCaps.maxAttempts ?? 5)) {
          skipped.push({ itemId: item.itemId, reason: 'non-llm-attempt-cap-reached' });
          continue;
        }
        const depCheck = areDependenciesSatisfied(item);
        if (!depCheck.satisfied) {
          if (item.status !== 'blocked-on-dep') {
            saveItem({ ...item, status: 'blocked-on-dep', updatedAt: nowIso });
          }
          skipped.push({ itemId: item.itemId, reason: 'dependencies-unsatisfied', blockingDeps: depCheck.blockingDeps });
          continue;
        }
        const lockConflicts = getVenueLockConflicts(item.requiredVenueLocks);
        if (lockConflicts.length > 0) {
          skipped.push({ itemId: item.itemId, reason: 'venue-lock-held', lockConflicts });
          continue;
        }
        const workerPick = selectEligibleWorker(item, availableWorkers);
        if (workerPick.pauseSelfDispatch) {
          saveItem({
            ...item,
            status: 'paused-missing-provenance',
            diagnosticNote: 'Paused automated self-dispatch due to missing/ambiguous author provenance; other fleet items remain unblocked.',
            updatedAt: nowIso,
          });
          skipped.push({ itemId: item.itemId, reason: workerPick.reason });
          continue;
        }
        if (!workerPick.worker) {
          skipped.push({ itemId: item.itemId, reason: workerPick.reason });
          continue;
        }
        const budget = checkBudgetAvailability({
          lineageId: item.lineageId,
          routineId: item.routineId,
          estimatedCostUsd: item.estimatedCostUsd,
          workClass: item.workClass,
        });
        if (!budget.allowed) {
          if (item.status !== 'blocked-on-budget') {
            saveItem({ ...item, status: 'blocked-on-budget', updatedAt: nowIso });
          }
          skipped.push({ itemId: item.itemId, reason: budget.reason, blockedScope: budget.blockedScope });
          continue;
        }

        // Atomically reserve spend + acquire all exclusive Venue locks + mark item running!
        const reservationId = `bres-${randomUUID().slice(0, 12)}`;
        db.prepare(`
          INSERT INTO budget_reservations (reservation_id, item_id, lineage_id, routine_id, reserved_usd, settled_usd, status, outcome, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, NULL, 'reserved', NULL, ?, ?)
        `).run(reservationId, item.itemId, item.lineageId, item.routineId || null, item.estimatedCostUsd, nowIso, nowIso);

        for (const lockKey of (item.requiredVenueLocks || [])) {
          db.prepare(`
            INSERT INTO venue_locks (venue_lock_key, item_id, worker_id, evictable, acquired_at)
            VALUES (?, ?, ?, ?, ?)
          `).run(lockKey, item.itemId, workerPick.worker.workerId, item.evictable ? 1 : 0, nowIso);
        }

        const runningItem = {
          ...item,
          status: 'running',
          workerId: workerPick.worker.workerId,
          activeReservationId: reservationId,
          preemptRequested: false,
          softLimitAlerts: budget.softAlerts || [],
          updatedAt: nowIso,
        };
        saveItem(runningItem);
        dispatched = {
          item: runningItem,
          worker: workerPick.worker,
          reservationId,
          softLimitExceeded: budget.softLimitExceeded,
          softAlerts: budget.softAlerts,
        };
        break;
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    if (dispatched) {
      emit('agenda.item.dispatched', { itemId: dispatched.item.itemId, workerId: dispatched.worker.workerId, reservationId: dispatched.reservationId });
    }
    return { dispatched, skipped };
  }

  /**
   * Eligibility-checked Preempt:
   * - Verifies the preempting item is strictly runnable BEFORE suspending any running worker:
   *   1. All `dependsOn` prerequisites satisfied (NEVER suspending an active dependency of itself!).
   *   2. Provider circuit closed & budget available across `(threadLineage, routine, fleet)`.
   *   3. Required exclusive Venue locks are not held by a non-evictable owner.
   * - If ineligible: holds item at head of queue (`preemptRequested: true`) and reports exact blocker!
   * - If eligible: suspends lowest-priority compatible evictable worker (releasing its Venue locks)
   *   and dispatches the preempting item immediately!
   */
  async function requestPreempt({ itemId, availableWorkers = [], suspendWorkerFn = null } = {}) {
    const item = getItem(itemId);
    if (!item) throw makeError('not-found', `Agenda item not found: ${itemId}`);

    const depCheck = areDependenciesSatisfied(item);
    if (!depCheck.satisfied) {
      saveItem({ ...item, preemptRequested: true, status: 'blocked-on-dep', updatedAt: currentIso() });
      return { preempted: false, heldAtHead: true, blocker: 'dependency', detail: depCheck.blockingDeps };
    }
    if (isProviderCircuitOpen(item.providerId)) {
      saveItem({ ...item, preemptRequested: true, updatedAt: currentIso() });
      return { preempted: false, heldAtHead: true, blocker: 'circuit-breaker', detail: { providerId: item.providerId } };
    }
    const budget = checkBudgetAvailability({
      lineageId: item.lineageId,
      routineId: item.routineId,
      estimatedCostUsd: item.estimatedCostUsd,
      workClass: item.workClass,
    });
    if (!budget.allowed) {
      saveItem({ ...item, preemptRequested: true, status: 'blocked-on-budget', updatedAt: currentIso() });
      return { preempted: false, heldAtHead: true, blocker: 'budget', detail: budget };
    }

    const lockConflicts = getVenueLockConflicts(item.requiredVenueLocks);
    const nonEvictable = lockConflicts.filter(c => !c.evictable);
    if (nonEvictable.length > 0) {
      saveItem({ ...item, preemptRequested: true, updatedAt: currentIso() });
      return { preempted: false, heldAtHead: true, blocker: 'venue-lock', detail: nonEvictable };
    }

    // Choose lowest-priority evictable running item (never an active dependency of `item`!).
    const depSet = new Set(item.dependsOn || []);
    const running = listItems({ status: 'running' })
      .filter(r => r.itemId !== item.itemId && r.evictable !== false && !depSet.has(r.itemId))
      .sort((a, b) => (a.priority - b.priority) || String(b.createdAt).localeCompare(String(a.createdAt)));

    // If a lock conflict exists on an evictable holder, suspend that holder; otherwise suspend lowest-priority running worker if pool is full.
    const mustSuspendIds = new Set(lockConflicts.map(c => c.holderItemId));
    const victims = mustSuspendIds.size > 0
      ? running.filter(r => mustSuspendIds.has(r.itemId))
      : (running.length >= maxPoolWorkers ? running.slice(0, 1) : []);

    if (mustSuspendIds.size > 0 && victims.length < mustSuspendIds.size) {
      saveItem({ ...item, preemptRequested: true, updatedAt: currentIso() });
      return { preempted: false, heldAtHead: true, blocker: 'venue-lock', detail: lockConflicts };
    }

    const suspendedItems = [];
    for (const v of victims) {
      if (typeof suspendWorkerFn === 'function') {
        await suspendWorkerFn({ itemId: v.itemId, workerId: v.workerId, reason: `preempted-by:${item.itemId}` });
      }
      const nowIso = currentIso();
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('DELETE FROM venue_locks WHERE item_id = ?').run(v.itemId);
        saveItem({ ...v, status: 'suspended', workerId: null, updatedAt: nowIso });
        db.exec('COMMIT');
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
      suspendedItems.push(v.itemId);
    }

    saveItem({ ...item, preemptRequested: true, status: 'queued', updatedAt: currentIso() });
    const dispatchRes = dispatchNext({ availableWorkers });
    return {
      preempted: Boolean(dispatchRes.dispatched && dispatchRes.dispatched.item.itemId === item.itemId),
      suspendedItems,
      dispatched: dispatchRes.dispatched,
    };
  }

  function completeItem({ itemId, status = 'verified', actualCostUsd = null, outcome = 'confirmed' }) {
    if (!['verified', 'failed', 'canceled', 'superseded', 'parked'].includes(status)) {
      throw makeError('invalid-input', `Invalid completion status "${status}"`);
    }
    const nowIso = currentIso();
    let updated;
    let settlement = null;
    db.exec('BEGIN IMMEDIATE');
    try {
      const item = getItem(itemId);
      if (!item) throw makeError('not-found', `Agenda item not found: ${itemId}`);
      db.prepare('DELETE FROM venue_locks WHERE item_id = ?').run(item.itemId);
      if (item.activeReservationId) {
        settlement = settleReservation({
          reservationId: item.activeReservationId,
          actualCostUsd,
          outcome,
        });
      }
      updated = {
        ...item,
        status,
        workerId: null,
        activeReservationId: null,
        updatedAt: nowIso,
      };
      saveItem(updated);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { item: updated, settlement };
  }

  /**
   * Deduplicates event deliveries & suppresses self-generated no-progress wakes!
   */
  function shouldAcceptWake({ dedupKey, itemId, progressDigest }) {
    const safeKey = assertSafeId(dedupKey, 'dedupKey');
    const safeItem = assertSafeId(itemId, 'itemId');
    const digest = String(progressDigest || '').trim();
    const existing = db.prepare('SELECT progress_digest FROM wake_dedup WHERE dedup_key = ?').get(safeKey);
    if (existing) {
      return { accepted: false, reason: 'duplicate-event-delivery' };
    }
    const lastForItem = db.prepare('SELECT progress_digest FROM wake_dedup WHERE item_id = ? ORDER BY seen_at DESC LIMIT 1').get(safeItem);
    if (lastForItem && digest && lastForItem.progress_digest === digest) {
      return { accepted: false, reason: 'no-progress-self-wake-suppressed' };
    }
    db.prepare('INSERT INTO wake_dedup (dedup_key, item_id, progress_digest, seen_at) VALUES (?, ?, ?, ?)')
      .run(safeKey, safeItem, digest, currentIso());
    return { accepted: true, reason: null };
  }

  function close() {
    try { db.close(); } catch {}
  }

  return {
    dbPath,
    admitAgendaItem,
    getItem,
    listItems,
    setBudgetCap,
    getAccountedSpendUsd,
    checkBudgetAvailability,
    settleReservation,
    reportProviderHealth,
    isProviderCircuitOpen,
    setQuotaPressure,
    evaluateParentCompletion,
    acceptReviewEvidence,
    dispatchNext,
    requestPreempt,
    completeItem,
    shouldAcceptWake,
    close,
  };
}
