import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { assertSafeDatabasePaths, secureWindowsDatabasePaths } from './forum-store.mjs';
import {
  ALLOWED_MERGE_METHODS,
  ALLOWED_REPO_ROLES,
  ALLOWED_VISIBILITIES,
  FORGE_SCHEMA_VERSION,
  assertValidBranchName,
  checkCrossRepoLinkVisibility,
  containsForgeCredential,
  decodeForgeMarkdown,
  extractForgeLinkUrls,
  normalizeForgeLinkUrl,
  normalizeForgeRepo,
  normalizePrId,
  normalizePrProfile,
  parsePrId,
  resolveVaultAccountBinding,
  strengthenPrProfile,
} from './forge-normalize.mjs';
import {
  classifyParticipantKind, computeReviewDecision, getForgeRequestContext, gitHubCloudApiHost, matchReviewThreadAnchors, runWithForgeRequestContext,
} from './forge-adapters.mjs';

// Phase 8.2: Centralized Multi-Forge State Manager & PRs-as-Conversations Engine.
// Stores canonical multi-forge repository descriptors, Working Set short-lists (`pinned` + decaying
// `recencyScore`), Named Projects with directional related-repo graphs, normalized PR conversation
// state, Thread-bound durable PR ownership claims, and cursor-based coalesced `prs.wait` events.
// Local SQLite (`node:sqlite`) backs single-host/prototype state behind a clean store interface.

const DEFAULT_RECENCY_HALF_LIFE_HOURS = 72;
const PR_POLL_INTERVAL_MS = 60_000;
const CREDENTIAL_POLL_INTERVAL_MS = 15_000;
export const MAX_PR_WAIT_EVENTS = 100;

export function isForgePrClaimResourceId(resourceId) {
  return typeof resourceId === 'string' && /^pr:[a-f0-9]{64}$/iu.test(resourceId);
}

export function resolvePrOwningThread(threadId, { state, forum, ownerType } = {}) {
  if (typeof threadId !== 'string' || !/^[a-z0-9][a-z0-9._:-]{0,127}$/iu.test(threadId)) return null;
  const thread = ownerType !== 'session' ? forum?.getThread(threadId) : null;
  if (thread) return {
    forumThreadId: thread.threadId,
    owner: thread.owner,
    closed: ['resolved', 'archived'].includes(thread.conversationStatus),
  };
  if (ownerType === 'forum') return null;
  const session = state?.getSession(threadId);
  return session ? {
    sessionId: session.sessionId,
    machineId: session.machineId,
    owner: session.owner,
    closed: session.status === 'closed',
    worker: session.forumBound === true || Boolean(forum?.getWorkerBinding(threadId)?.threadId),
  } : null;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function assertPrSnapshotIdentity(remote, expected) {
  if (!remote || !expected || remote.prId !== expected.prId || remote.repoKey !== expected.repoKey || remote.number !== expected.number) {
    throw makeError('forge-invalid-response', 'The forge response does not match the requested pull request identity');
  }
}

function deepMergePreservingUnknown(base, patch) {
  const out = { ...(isPlainObject(base) ? base : {}) };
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

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch {}
}

function makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(v => canonicalJson(v)).join(',')}]`;
  const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function openForgeStore(dbPath = ':memory:', {
  adapterRegistry = null,
  accountBindings = {},
  allowOfflineSimulation = false,
  recencyHalfLifeHours = DEFAULT_RECENCY_HALF_LIFE_HOURS,
  nowMs = () => Date.now(),
  onEvent = null,
  checkWriterLease = () => {},
} = {}) {
  let DatabaseSync;
  try {
    ({ DatabaseSync } = createRequire(import.meta.url)('node:sqlite'));
  } catch (err) {
    throw new Error('The forge store requires node:sqlite (Node.js 22.13+, or 22.5+ with --experimental-sqlite)', { cause: err });
  }
  if (dbPath !== ':memory:') {
    dbPath = resolve(dbPath);
    assertSafeDatabasePaths(dbPath, makeError);
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    secureWindowsDatabasePaths(dbPath, makeError);
  }
  if (dbPath !== ':memory:' && existsSync(dbPath)) {
    const probe = new DatabaseSync(dbPath, { readOnly: true });
    try {
      if (probe.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'meta'").get()) {
        const version = probe.prepare("SELECT value FROM meta WHERE key = 'schemaVersion'").get()?.value;
        if (version !== undefined && Number(version) > FORGE_SCHEMA_VERSION) {
          throw makeError('unsupported-schema', `Unsupported forge store schemaVersion ${version} (supported <= ${FORGE_SCHEMA_VERSION})`);
        }
      }
    } finally {
      probe.close();
    }
  }
  if (dbPath !== ':memory:') {
    assertSafeDatabasePaths(dbPath, makeError);
    if (!existsSync(dbPath) && process.platform !== 'win32') {
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch {}
    }
  }

  const db = new DatabaseSync(dbPath);
  const currentIso = () => new Date(nowMs()).toISOString();

  try {
    checkWriterLease();
    db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; BEGIN IMMEDIATE;');
    db.exec(`
    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS repos (
      repo_key TEXT PRIMARY KEY,
      forge_kind TEXT NOT NULL,
      instance TEXT NOT NULL,
      slug TEXT NOT NULL,
      visibility TEXT NOT NULL DEFAULT 'private',
      pinned INTEGER NOT NULL DEFAULT 0,
      recency_score REAL NOT NULL DEFAULT 0,
      last_activity_ms INTEGER NOT NULL DEFAULT 0,
      doc_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
      project_id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      doc_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS prs (
      pr_id TEXT PRIMARY KEY,
      repo_key TEXT NOT NULL,
      forge_kind TEXT NOT NULL,
      number INTEGER NOT NULL,
      state TEXT NOT NULL,
      thread_id TEXT,
      doc_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_prs_repo ON prs(repo_key, state);
    CREATE INDEX IF NOT EXISTS idx_prs_thread ON prs(thread_id, state);

    CREATE TABLE IF NOT EXISTS pr_claims (
      claim_id TEXT PRIMARY KEY,
      pr_id TEXT NOT NULL UNIQUE,
      repo_key TEXT NOT NULL,
      owner_kind TEXT NOT NULL DEFAULT 'thread',
      owner_id TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL,
      settled_at TEXT,
      settled_reason TEXT
    );

    CREATE TABLE IF NOT EXISTS pr_events (
      cursor INTEGER PRIMARY KEY AUTOINCREMENT,
      pr_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_pr_events_pr ON pr_events(pr_id, cursor);

    CREATE TABLE IF NOT EXISTS pr_thread_overrides (
      pr_id TEXT NOT NULL,
      thread_id TEXT NOT NULL,
      resolved INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (pr_id, thread_id)
    );

    CREATE TABLE IF NOT EXISTS pr_thread_blocking (
      pr_id TEXT NOT NULL,
      identity TEXT NOT NULL,
      blocking INTEGER NOT NULL,
      PRIMARY KEY (pr_id, identity)
    );

    CREATE TABLE IF NOT EXISTS pr_review_anchors (
      pr_id TEXT NOT NULL,
      review_id TEXT NOT NULL,
      doc_json TEXT NOT NULL,
      PRIMARY KEY (pr_id, review_id)
    );

    CREATE TABLE IF NOT EXISTS pr_idempotency (
      principal TEXT NOT NULL,
      op TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      request_hash TEXT NOT NULL,
      response_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (principal, op, idempotency_key)
    );
    `);
    db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('schemaVersion', ?)").run(String(FORGE_SCHEMA_VERSION));
    checkWriterLease();
    db.exec('COMMIT');
  } catch (err) {
    db.close();
    throw err;
  }

  if (dbPath !== ':memory:') {
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  const waitListeners = new Map(); // prId -> Set<{ onEvent, onError, cancel }>
  const pollSchedules = new Map();
  const pollDeadlines = new Map();
  const prLocks = new Map(); // prId -> Promise<void>
  const inFlightIdempotency = new Map(); // `${principal}\0${op}\0${key}` -> { requestHash, promise }
  const shutdown = new AbortController();
  const activeWrites = new Set();
  let gatewayState = null;
  let getForumStore = () => null;
  let closed = false;

  function assertWritable() {
    if (closed || shutdown.signal.aborted || gatewayState?.closed || gatewayState?.readOnly || gatewayState?.standby) {
      throw makeError('standby-writer', 'Gateway writer authority is unavailable for forge reconciliation or mutation');
    }
    gatewayState?.assertWritable?.();
  }

  function bindGatewayState(store, { getForumStore: getForum = () => null } = {}) {
    gatewayState = store;
    getForumStore = getForum;
  }

  let sqliteWriteActive = false;
  function sqliteMutation(write) {
    if (sqliteWriteActive) return write();
    assertWritable();
    const transaction = check => {
      db.exec('BEGIN IMMEDIATE');
      sqliteWriteActive = true;
      try {
        const value = write();
        check();
        db.exec('COMMIT');
        return value;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      } finally {
        sqliteWriteActive = false;
      }
    };
    return gatewayState?.withWriterLease ? gatewayState.withWriterLease(transaction) : transaction(assertWritable);
  }

  function runWrite(sql, ...params) {
    return sqliteMutation(() => db.prepare(sql).run(...params));
  }

  async function runWithWriter(fn) {
    assertWritable();
    const context = getForgeRequestContext();
    const signal = context.signal ? AbortSignal.any([shutdown.signal, context.signal]) : shutdown.signal;
    const active = runWithForgeRequestContext({ ...context, signal, assertWritable }, fn);
    activeWrites.add(active);
    try {
      return await active;
    } finally {
      activeWrites.delete(active);
    }
  }

  async function withPrLock(prId, fn) {
    const prev = prLocks.get(prId) || Promise.resolve();
    let release;
    const next = new Promise(r => { release = r; });
    const tail = prev.then(() => next);
    prLocks.set(prId, tail);
    await prev;
    try {
      return await runWithWriter(fn);
    } finally {
      release();
      if (prLocks.get(prId) === tail) prLocks.delete(prId);
    }
  }

  function assertRemoteOrOfflineAllowed(opName) {
    if (!adapterRegistry && !allowOfflineSimulation) {
      throw makeError('forge-unavailable', `No forge adapter registry is configured for ${opName}; remote PR mutations require a configured forge adapter`);
    }
  }

  async function withIdempotency({ principal = 'default', op, idempotencyKey = null, requestPayload = {} }, fn) {
    assertWritable();
    if (idempotencyKey === undefined || idempotencyKey === null || idempotencyKey === '') {
      return await runWithWriter(() => fn((_, write) => write(), result => result));
    }
    if (typeof idempotencyKey !== 'string' || !idempotencyKey.trim() || idempotencyKey.length > 128) {
      throw makeError('invalid-input', 'idempotencyKey must be a non-empty string up to 128 characters');
    }
    const cleanKey = idempotencyKey.trim();
    const cleanPrincipal = String(principal || 'default').trim() || 'default';
    const requestHash = createHash('sha256').update(canonicalJson(requestPayload), 'utf8').digest('hex');

    const existing = db.prepare(
      'SELECT request_hash, response_json FROM pr_idempotency WHERE principal = ? AND op = ? AND idempotency_key = ?',
    ).get(cleanPrincipal, op, cleanKey);
    let progress = {};
    let pending = {};
    if (existing) {
      if (existing.request_hash !== requestHash) {
        throw makeError('idempotency-conflict', `Idempotency key "${cleanKey}" for ${op} was already used with different request parameters`);
      }
      const record = JSON.parse(String(existing.response_json));
      if (!record._progress) return record;
      progress = record._progress;
      pending = record._pending || {};
    }

    const memKey = `${cleanPrincipal}\0${op}\0${cleanKey}`;
    const inflight = inFlightIdempotency.get(memKey);
    if (inflight) {
      if (inflight.requestHash !== requestHash) {
        throw makeError('idempotency-conflict', `Idempotency key "${cleanKey}" for ${op} is in flight with different request parameters`);
      }
      return await inflight.promise;
    }

    const save = result => {
      runWrite(`
        INSERT INTO pr_idempotency (principal, op, idempotency_key, request_hash, response_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(principal, op, idempotency_key) DO UPDATE SET response_json = excluded.response_json
      `, cleanPrincipal, op, cleanKey, requestHash, JSON.stringify(result), currentIso());
    };
    const saveProgress = () => save({
      _progress: progress,
      _pending: pending,
      ...(op === 'prs.open' && requestPayload.threadId ? { _owningThreadId: requestPayload.threadId } : {}),
    });
    const checkpoint = async (name, write) => {
      if (Object.hasOwn(progress, name)) return progress[name];
      assertWritable();
      const marker = pending[name] || randomUUID();
      const tracker = {
        marker,
        uncertain: Object.hasOwn(pending, name),
        begin() {
          pending[name] = marker;
          saveProgress();
        },
        refused() {
          delete pending[name];
          saveProgress();
        },
      };
      const result = await runWithForgeRequestContext({ ...getForgeRequestContext(), writeTracker: tracker }, write);
      progress[name] = result ?? null;
      delete pending[name];
      saveProgress();
      return result;
    };
    checkpoint.isResuming = Object.keys(progress).length > 0 || Object.keys(pending).length > 0;
    const promise = runWithWriter(async () => {
      let completed = false;
      const complete = result => {
        save(result);
        completed = true;
        return result;
      };
      const result = await fn(checkpoint, complete);
      return completed ? result : complete(result);
    }).finally(() => {
      inFlightIdempotency.delete(memKey);
    });
    inFlightIdempotency.set(memKey, { requestHash, promise });
    return await promise;
  }

  function recordPrEvent(prId, eventType, payload = {}) {
    const createdAt = currentIso();
    const res = runWrite(
      'INSERT INTO pr_events (pr_id, event_type, payload_json, created_at) VALUES (?, ?, ?, ?)',
      prId, eventType, JSON.stringify(payload), createdAt,
    );
    return {
      cursor: Number(res.lastInsertRowid),
      prId,
      eventType,
      payload,
      createdAt,
    };
  }

  function notifyPrEvent(ev) {
    const listeners = waitListeners.get(ev.prId);
    if (listeners) {
      for (const entry of [...listeners]) {
        try { entry.onEvent(ev); } catch {}
      }
    }
    if (typeof onEvent === 'function') {
      try { onEvent(ev); } catch {}
    }
  }

  function commitPrChange(write) {
    const events = [];
    const value = sqliteMutation(() => write((...args) => {
      const event = recordPrEvent(...args);
      events.push(event);
      return event;
    }));
    return { value, events };
  }

  function commitPrSnapshot(prDoc, options, eventType, payloadFor) {
    const { value, events } = commitPrChange(record => {
      const saved = savePrDoc(prDoc, options);
      record(saved.prId, eventType, payloadFor(saved));
      return saved;
    });
    return { saved: value, event: events[0] };
  }

  function computeDecayedScore(rawScore, lastActivityMs, atMs = nowMs()) {
    const score = Number(rawScore || 0);
    if (score <= 0 || !Number.isFinite(lastActivityMs) || lastActivityMs <= 0) return 0;
    const elapsedHours = Math.max(0, (atMs - lastActivityMs) / 3_600_000);
    const halfLife = Math.max(1, Number(recencyHalfLifeHours || DEFAULT_RECENCY_HALF_LIFE_HOURS));
    return Number((score * Math.pow(0.5, elapsedHours / halfLife)).toFixed(4));
  }

  // --- Repository Registry & Working Set ---

  function upsertRepo(input, { now = nowMs() } = {}) {
    assertWritable();
    if (!input || typeof input !== 'object') {
      throw makeError('invalid-input', 'upsertRepo requires a repository descriptor object');
    }
    const isStructuredDescriptor = Boolean((input.owner || input.org) && input.repo && !input.repoKey && !input.cloneUrl);
    const repoSpecifier = input.repoKey || input.cloneUrl || (isStructuredDescriptor ? input : (input.repo || input));
    const preliminaryNorm = normalizeForgeRepo(repoSpecifier, {
      defaultForgeKind: input.forgeKind || 'github',
      defaultHost: input.host || (input.forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
      ...(input.scheme ? { cloneScheme: input.scheme } : {}),
    });
    const existingRow = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(preliminaryNorm.repoKey);
    const existingDoc = existingRow ? JSON.parse(String(existingRow.doc_json)) : {};
    const suppliedUrl = typeof input.cloneUrl === 'string' ? input.cloneUrl : (typeof repoSpecifier === 'string' ? repoSpecifier : '');
    const urlScheme = /^\s*(https?):\/\//iu.exec(suppliedUrl)?.[1].toLowerCase();
    const effectiveScheme = urlScheme || input.scheme || existingDoc.scheme || preliminaryNorm.scheme;
    const norm = effectiveScheme !== preliminaryNorm.scheme
      ? normalizeForgeRepo(preliminaryNorm.repoKey, { cloneScheme: effectiveScheme })
      : preliminaryNorm;

    const visibility = input.visibility !== undefined
      ? String(input.visibility).trim().toLowerCase()
      : (existingRow?.visibility || 'private');
    if (!ALLOWED_VISIBILITIES.has(visibility)) {
      throw makeError('invalid-input', `Invalid repository visibility "${visibility}"`);
    }
    const defaultBranch = input.defaultBranch !== undefined
      ? assertValidBranchName(input.defaultBranch, 'defaultBranch')
      : (existingDoc.defaultBranch || 'main');
    // Only persist an explicit repository-level accountBinding override; never freeze derived wildcard bindings!
    const explicitBinding = input.accountBinding !== undefined
      ? (input.accountBinding ? String(input.accountBinding).trim() : null)
      : (existingDoc.explicitAccountBinding || null);
    if (explicitBinding) {
      resolveVaultAccountBinding(norm, accountBindings, { explicitBinding });
    }
    const prProfile = normalizePrProfile(input.prProfile !== undefined ? input.prProfile : (existingDoc.prProfile || {}));
    const pinned = input.pinned !== undefined ? Boolean(input.pinned) : Boolean(existingRow?.pinned);
    const baseScore = existingRow
      ? computeDecayedScore(existingRow.recency_score, existingRow.last_activity_ms, now)
      : 0;
    const recencyScore = input.recencyScore !== undefined ? Number(input.recencyScore) : baseScore;
    const updatedAt = new Date(now).toISOString();

    const mergedDoc = deepMergePreservingUnknown(existingDoc, {
      ...input,
      schemaVersion: FORGE_SCHEMA_VERSION,
      ...norm,
      visibility,
      defaultBranch,
      explicitAccountBinding: explicitBinding,
      accountBinding: explicitBinding,
      locus: input.locus || existingDoc.locus || 'worktree-root',
      delegate: input.delegate && typeof input.delegate === 'object' ? input.delegate : (existingDoc.delegate || { via: 'none' }),
      prProfile,
      pinned,
      updatedAt,
    });

    runWrite(`
      INSERT INTO repos (repo_key, forge_kind, instance, slug, visibility, pinned, recency_score, last_activity_ms, doc_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(repo_key) DO UPDATE SET
        forge_kind = excluded.forge_kind,
        instance = excluded.instance,
        slug = excluded.slug,
        visibility = excluded.visibility,
        pinned = excluded.pinned,
        recency_score = excluded.recency_score,
        last_activity_ms = excluded.last_activity_ms,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `,
      norm.repoKey,
      norm.forgeKind,
      norm.instance,
      norm.slug,
      visibility,
      pinned ? 1 : 0,
      recencyScore,
      now,
      JSON.stringify(mergedDoc),
      updatedAt,
    );

    return getRepo(norm.repoKey, { atMs: now });
  }

  function getRepo(repoInput, { atMs = nowMs(), defaultForgeKind = 'github', defaultHost = 'github.com' } = {}) {
    const norm = normalizeForgeRepo(repoInput, { defaultForgeKind, defaultHost });
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) return null;
    const doc = JSON.parse(String(row.doc_json));
    return {
      ...doc,
      pinned: Boolean(row.pinned),
      recencyScore: computeDecayedScore(row.recency_score, row.last_activity_ms, atMs),
    };
  }

  function resolveRepo(repoInput, { defaultForgeKind = 'github', defaultHost = 'github.com', atMs = nowMs() } = {}) {
    const norm = normalizeForgeRepo(repoInput, { defaultForgeKind, defaultHost });
    const existing = getRepo(norm.repoKey, { atMs });
    const explicitOverride = existing?.explicitAccountBinding || null;
    const options = { explicitBinding: explicitOverride };
    const binding = adapterRegistry?.resolveAccountBinding?.(existing || norm, options)
      ?? resolveVaultAccountBinding(existing || norm, accountBindings, options);
    return {
      declared: Boolean(existing),
      repoKey: norm.repoKey,
      descriptor: existing ? { ...existing, accountBinding: explicitOverride } : {
        schemaVersion: FORGE_SCHEMA_VERSION,
        ...norm,
        visibility: 'private',
        defaultBranch: 'main',
        explicitAccountBinding: null,
        accountBinding: null,
        locus: 'worktree-root',
        delegate: { via: 'none' },
        prProfile: normalizePrProfile({}),
        pinned: false,
        recencyScore: 0,
      },
      accountBinding: binding,
    };
  }

  function touchRepoActivity(repoInput, { weight = 1, atMs = nowMs() } = {}) {
    assertWritable();
    const norm = normalizeForgeRepo(repoInput);
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) {
      upsertRepo({ repoKey: norm.repoKey, recencyScore: weight }, { now: atMs });
      return getRepo(norm.repoKey, { atMs });
    }
    const decayed = computeDecayedScore(row.recency_score, row.last_activity_ms, atMs);
    const nextScore = Number((decayed + Math.max(0.1, Number(weight || 1))).toFixed(4));
    runWrite('UPDATE repos SET recency_score = ?, last_activity_ms = ?, updated_at = ? WHERE repo_key = ?',
      nextScore, atMs, new Date(atMs).toISOString(), norm.repoKey);
    return getRepo(norm.repoKey, { atMs });
  }

  function pinRepo(repoInput, { atMs = nowMs() } = {}) {
    assertWritable();
    const norm = normalizeForgeRepo(repoInput);
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) {
      throw makeError('repo-not-registered', `Repository "${norm.repoKey}" must be explicitly registered via repos.upsert before pinning to Working Set`);
    }
    const doc = JSON.parse(String(row.doc_json));
    doc.pinned = true;
    doc.updatedAt = new Date(atMs).toISOString();
    runWrite('UPDATE repos SET pinned = 1, doc_json = ?, updated_at = ? WHERE repo_key = ?',
      JSON.stringify(doc), doc.updatedAt, norm.repoKey);
    return getRepo(norm.repoKey, { atMs });
  }

  function unpinRepo(repoInput, { atMs = nowMs() } = {}) {
    assertWritable();
    const norm = normalizeForgeRepo(repoInput);
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) throw makeError('not-found', `Repository not found in working set: ${norm.repoKey}`);
    const doc = JSON.parse(String(row.doc_json));
    doc.pinned = false;
    doc.updatedAt = new Date(atMs).toISOString();
    runWrite('UPDATE repos SET pinned = 0, doc_json = ?, updated_at = ? WHERE repo_key = ?',
      JSON.stringify(doc), doc.updatedAt, norm.repoKey);
    return getRepo(norm.repoKey, { atMs });
  }

  function listWorkingSet({ limit = 20, forgeKind = null, projectId = null, pinnedOnly = false, atMs = nowMs() } = {}) {
    let projectRepoKeys = null;
    if (projectId) {
      const proj = getProject(projectId);
      if (!proj) return [];
      projectRepoKeys = new Set((proj.repos || []).map(r => r.repoKey));
    }
    const rows = db.prepare('SELECT * FROM repos').all();
    const out = [];
    for (const r of rows) {
      if (forgeKind && r.forge_kind !== forgeKind) continue;
      if (pinnedOnly && !r.pinned) continue;
      if (projectRepoKeys && !projectRepoKeys.has(r.repo_key)) continue;
      const doc = JSON.parse(String(r.doc_json));
      out.push({
        ...doc,
        pinned: Boolean(r.pinned),
        recencyScore: computeDecayedScore(r.recency_score, r.last_activity_ms, atMs),
      });
    }
    out.sort((a, b) => (Number(b.pinned) - Number(a.pinned))
      || (b.recencyScore - a.recencyScore)
      || a.repoKey.localeCompare(b.repoKey));
    return out.slice(0, Math.max(1, Number(limit || 20)));
  }

  // --- Named Projects & Directional Related-Repo Graphs ---

  function upsertProject(input, { atMs = nowMs() } = {}) {
    assertWritable();
    if (!input || typeof input !== 'object') throw makeError('invalid-input', 'Project definition must be an object');
    const projectId = typeof input.projectId === 'string' && /^[a-z0-9][a-z0-9._:-]{0,127}$/iu.test(input.projectId.trim())
      ? input.projectId.trim()
      : null;
    if (!projectId) throw makeError('invalid-input', `Invalid projectId: "${String(input.projectId)}"`);
    const existingRow = db.prepare('SELECT * FROM projects WHERE project_id = ?').get(projectId);
    const existingDoc = existingRow ? JSON.parse(String(existingRow.doc_json)) : {};
    const name = typeof input.name === 'string' && input.name.trim() ? input.name.trim() : (existingDoc.name || projectId);

    const reposList = [];
    const repoVisByKey = new Map();
    for (const entry of (Array.isArray(input.repos) ? input.repos : (existingDoc.repos || []))) {
      const structured = entry.owner || entry.org;
      const norm = normalizeForgeRepo(entry.repoKey || entry.cloneUrl || (structured ? entry : (entry.repo || entry)), {
        defaultForgeKind: entry.forgeKind || 'github',
        defaultHost: entry.host || (entry.forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
      });
      const role = typeof entry.role === 'string' && ALLOWED_REPO_ROLES.has(entry.role.trim()) ? entry.role.trim() : 'library';
      const stored = getRepo(norm.repoKey, { atMs });
      let entryVis = null;
      if (entry.visibility !== undefined && entry.visibility !== null) {
        entryVis = String(entry.visibility).trim().toLowerCase();
        if (!ALLOWED_VISIBILITIES.has(entryVis)) {
          throw makeError('invalid-input', `Invalid visibility "${entry.visibility}" for project repo ${norm.repoKey}`);
        }
        if (stored && entryVis !== stored.visibility) {
          throw makeError('visibility-violation', `Project "${projectId}" repo ${norm.repoKey} visibility "${entryVis}" conflicts with registered repository visibility "${stored.visibility}"`);
        }
      }
      const visibility = stored ? stored.visibility : (entryVis || 'private');
      repoVisByKey.set(norm.repoKey, visibility);
      const { repo: _rawRepo, cloneUrl: _rawCloneUrl, url: _rawUrl, ...safeEntry } = (isPlainObject(entry) ? entry : {});
      reposList.push({
        ...safeEntry,
        repoKey: norm.repoKey,
        forgeKind: norm.forgeKind,
        role,
        locus: entry.locus || stored?.locus || 'worktree-root',
        visibility,
      });
    }

    // Validate public-vs-private isolation on directional cross-repo links using authoritative visibility!
    const links = [];
    for (const lnk of (Array.isArray(input.links) ? input.links : (existingDoc.links || []))) {
      const fromNorm = normalizeForgeRepo(lnk.fromRepoKey || lnk.from);
      const toNorm = normalizeForgeRepo(lnk.toRepoKey || lnk.to);
      const storedFrom = getRepo(fromNorm.repoKey, { atMs });
      const storedTo = getRepo(toNorm.repoKey, { atMs });
      const authSrcVis = storedFrom?.visibility || repoVisByKey.get(fromNorm.repoKey) || 'private';
      const authDstVis = storedTo?.visibility || repoVisByKey.get(toNorm.repoKey) || 'private';
      if (lnk.fromVisibility !== undefined && lnk.fromVisibility !== null) {
        const reqSrcVis = String(lnk.fromVisibility).trim().toLowerCase();
        if (!ALLOWED_VISIBILITIES.has(reqSrcVis)) throw makeError('invalid-input', `Invalid fromVisibility "${lnk.fromVisibility}"`);
        if (reqSrcVis !== authSrcVis) {
          throw makeError('visibility-violation', `Project "${projectId}" link fromVisibility "${reqSrcVis}" conflicts with authoritative visibility "${authSrcVis}" for ${fromNorm.repoKey}`);
        }
      }
      if (lnk.toVisibility !== undefined && lnk.toVisibility !== null) {
        const reqDstVis = String(lnk.toVisibility).trim().toLowerCase();
        if (!ALLOWED_VISIBILITIES.has(reqDstVis)) throw makeError('invalid-input', `Invalid toVisibility "${lnk.toVisibility}"`);
        if (reqDstVis !== authDstVis) {
          throw makeError('visibility-violation', `Project "${projectId}" link toVisibility "${reqDstVis}" conflicts with authoritative visibility "${authDstVis}" for ${toNorm.repoKey}`);
        }
      }
      const visCheck = checkCrossRepoLinkVisibility({ sourceVisibility: authSrcVis, targetVisibility: authDstVis });
      if (!visCheck.allowed) {
        throw makeError('visibility-violation', `Project "${projectId}" link ${fromNorm.repoKey} -> ${toNorm.repoKey} rejected: ${visCheck.reason}`);
      }
      const { from: _rawFrom, to: _rawTo, ...safeLink } = (isPlainObject(lnk) ? lnk : {});
      links.push({
        ...safeLink,
        fromRepoKey: fromNorm.repoKey,
        toRepoKey: toNorm.repoKey,
        fromVisibility: authSrcVis,
        toVisibility: authDstVis,
        bidirectional: visCheck.bidirectional,
        sequencing: typeof lnk.sequencing === 'string' ? lnk.sequencing : 'independent',
      });
    }

    const updatedAt = new Date(atMs).toISOString();
    const merged = deepMergePreservingUnknown(existingDoc, {
      ...input,
      schemaVersion: FORGE_SCHEMA_VERSION,
      projectId,
      name,
      repos: reposList,
      links,
      docs: typeof input.docs === 'string' ? input.docs : (existingDoc.docs || ''),
      updatedAt,
    });

    runWrite(`
      INSERT INTO projects (project_id, name, doc_json, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(project_id) DO UPDATE SET
        name = excluded.name,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `, projectId, name, JSON.stringify(merged), updatedAt);

    return merged;
  }

  function getProject(projectId) {
    const row = db.prepare('SELECT * FROM projects WHERE project_id = ?').get(projectId);
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function listProjects() {
    return db.prepare('SELECT * FROM projects ORDER BY project_id ASC').all().map(r => JSON.parse(String(r.doc_json)));
  }

  // --- Centralized PRs-as-Conversations State & Thread-Bound Claims ---

  function loadThreadOverrides(prId) {
    const rows = db.prepare('SELECT thread_id, resolved FROM pr_thread_overrides WHERE pr_id = ?').all(prId);
    const map = new Map();
    for (const r of rows) map.set(String(r.thread_id), Boolean(r.resolved));
    return map;
  }

  function saveThreadOverride(prId, threadId, resolved) {
    runWrite(`
      INSERT INTO pr_thread_overrides (pr_id, thread_id, resolved, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(pr_id, thread_id) DO UPDATE SET
        resolved = excluded.resolved,
        updated_at = excluded.updated_at
    `, prId, threadId, resolved ? 1 : 0, currentIso());
  }

  function blockingIdentity(thread) {
    if (thread.replyTargetId) return `gh-comment:${thread.replyTargetId}`;
    if (thread.sourceReviewId) return `gt-review:${thread.sourceReviewId}`;
    return `thread:${thread.threadId}`;
  }

  function saveThreadBlocking(prId, thread, { stableThreadOnly = false } = {}) {
    if (typeof thread.blocking !== 'boolean') return;
    const identity = stableThreadOnly ? `thread:${thread.threadId}` : blockingIdentity(thread);
    runWrite(`INSERT INTO pr_thread_blocking (pr_id, identity, blocking) VALUES (?, ?, ?)
      ON CONFLICT(pr_id, identity) DO UPDATE SET blocking = excluded.blocking`,
      prId, identity, Number(thread.blocking));
  }

  function saveReviewAnchors(prId, reviewId, doc) {
    runWrite(`INSERT INTO pr_review_anchors (pr_id, review_id, doc_json) VALUES (?, ?, ?)
      ON CONFLICT(pr_id, review_id) DO UPDATE SET doc_json = excluded.doc_json`,
      prId, reviewId, JSON.stringify(doc));
  }

  function reconcileReviewAnchors(prId, threads, previousThreads) {
    const nativeThreads = threads.filter(thread => !thread.pendingDiscovery);
    const cachedPending = new Map([...previousThreads, ...threads]
      .filter(thread => thread.pendingDiscovery).map(thread => [thread.threadId, thread]));
    const pendingThreads = [];
    for (const row of db.prepare('SELECT review_id, doc_json FROM pr_review_anchors WHERE pr_id = ?').all(prId)) {
      const doc = JSON.parse(row.doc_json);
      const discovered = new Set(doc.discovered || []);
      const available = nativeThreads.filter(thread => !discovered.has(thread.threadId));
      const nativeReply = doc.restCommentId && available.find(thread =>
        thread.replyTargetId === doc.restCommentId || thread.comments?.some(comment => comment.commentId === doc.restCommentId));
      const matches = doc.restCommentId
        ? (nativeReply ? [{ thread: nativeReply, index: 0, anchor: doc.anchors[0] }] : [])
        : matchReviewThreadAnchors(available, row.review_id, doc.anchors);
      for (const { thread, anchor } of matches) {
        discovered.add(thread.threadId);
        if (typeof anchor.blocking === 'boolean') {
          saveThreadBlocking(prId, { ...thread, blocking: anchor.blocking }, { stableThreadOnly: true });
        }
      }
      const matched = new Set(matches.map(({ index }) => index));
      const remaining = doc.anchors.filter((_, index) => !matched.has(index));
      if (!remaining.length) {
        runWrite('DELETE FROM pr_review_anchors WHERE pr_id = ? AND review_id = ?', prId, row.review_id);
      } else if (matched.size) {
        saveReviewAnchors(prId, row.review_id, { ...doc, anchors: remaining, discovered: [...discovered] });
      }
      for (const anchor of remaining) {
        const id = anchor.threadId || `pending-review:${row.review_id}:${anchor.index}`;
        pendingThreads.push({
          threadId: id,
          ...(doc.restCommentId ? { replyTargetId: doc.restCommentId } : { sourceReviewId: row.review_id }),
          pendingDiscovery: true,
          kind: 'inline',
          path: anchor.path,
          line: anchor.line,
          resolved: false,
          rawStatus: 'active',
          blocking: anchor.blocking ?? true,
          comments: cachedPending.get(id)?.comments || [{
            commentId: doc.restCommentId || id, author: doc.author, authorKind: doc.authorKind, body: anchor.body, createdAt: doc.submittedAt,
            ...(doc.submittedByPrincipal ? { submittedByPrincipal: doc.submittedByPrincipal } : {}),
          }],
        });
      }
    }
    return [...nativeThreads, ...pendingThreads];
  }

  const checkFields = new Set(['checkId', 'name', 'appId', 'status', 'required', 'requiredByForge', 'url']);
  const reviewFields = new Set(['reviewId', 'author', 'authorKind', 'verdict', 'commitSha', 'body', 'submittedAt']);
  const threadFields = new Set([
    'threadId', 'replyTargetId', 'sourceReviewId', 'originalLine', 'kind', 'resolved', 'rawStatus',
    'path', 'line', 'severity', 'blocking', 'comments', 'fallbackResolved', 'pendingDiscovery',
  ]);
  const commentFields = new Set(['commentId', 'author', 'authorKind', 'body', 'createdAt']);

  function mergeSnapshotEntries(previous, incoming, keyOf, authoritativeFields, enrich = (_prior, item) => item) {
    const byId = new Map();
    for (const item of Array.isArray(previous) ? previous : []) {
      const key = keyOf(item);
      if (key != null) byId.set(key, byId.has(key) ? null : item);
    }
    const seen = new Set();
    for (const item of incoming) {
      const key = keyOf(item);
      if (seen.has(key)) byId.delete(key);
      seen.add(key);
    }
    return incoming.map(item => {
      const prior = byId.get(keyOf(item));
      if (!prior) return item;
      const extensions = Object.fromEntries(Object.entries(prior).filter(([key]) => !authoritativeFields.has(key)));
      return deepMergePreservingUnknown(extensions, enrich(prior, item));
    });
  }

  function savePrDoc(prDoc, { threadId = null, preserveAdoVoteCommits = false } = {}) {
    assertWritable();
    const existing = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(prDoc.prId);
    const prevDoc = existing ? JSON.parse(String(existing.doc_json)) : {};
    const effectiveThreadId = threadId ?? prevDoc.threadId ?? existing?.thread_id ?? null;
    const merged = deepMergePreservingUnknown(prevDoc, {
      ...prDoc,
      schemaVersion: FORGE_SCHEMA_VERSION,
      threadId: effectiveThreadId,
    });
    if (Array.isArray(prDoc.checks)) {
      merged.checks = mergeSnapshotEntries(prevDoc.checks, prDoc.checks, check => check.checkId || check.name, checkFields);
    }
    if (Array.isArray(prDoc.reviews)) {
      merged.reviews = mergeSnapshotEntries(prevDoc.reviews, prDoc.reviews, review => review.reviewId, reviewFields, (prior, review) => {
        // Azure DevOps reports the vote, not the revision it was cast on.
        if (preserveAdoVoteCommits && prDoc.forgeKind === 'ado' && typeof review.reviewId === 'string'
            && review.reviewId.startsWith('ado-rev-') && review.commitSha == null && prior.commitSha
            && prior.verdict === review.verdict && prior.author === review.author) {
          return { ...review, commitSha: prior.commitSha };
        }
        return review;
      });
    }
    if (Array.isArray(prDoc.threads)) {
      merged.threads = mergeSnapshotEntries(prevDoc.threads, prDoc.threads, thread => thread.threadId, threadFields, (prior, thread) => ({
        ...thread,
        comments: mergeSnapshotEntries(prior.comments, thread.comments || [], comment => comment.commentId, commentFields),
      }));
    }

    // Reapply Gateway-persisted fallback thread resolution overrides (e.g. Gitea instances without native resolution).
    const overrides = loadThreadOverrides(merged.prId);
    if (overrides.size > 0 && Array.isArray(merged.threads)) {
      merged.threads = merged.threads.map(t => {
        if (!overrides.has(t.threadId)) return t;
        const ov = overrides.get(t.threadId);
        return {
          ...t,
          resolved: ov,
          rawStatus: ov ? 'resolved' : 'active',
          fallbackResolved: true,
        };
      });
    }
    if (Array.isArray(merged.threads)) {
      merged.threads = reconcileReviewAnchors(merged.prId, merged.threads, prevDoc.threads || []);
      const flags = new Map(db.prepare('SELECT identity, blocking FROM pr_thread_blocking WHERE pr_id = ?')
        .all(merged.prId).map(row => [row.identity, Boolean(row.blocking)]));
      merged.threads = merged.threads.map(thread => {
        const flag = flags.get(`thread:${thread.threadId}`) ?? flags.get(blockingIdentity(thread));
        return flag === undefined ? thread : { ...thread, blocking: flag };
      });
    }

    merged.unresolvedThreadCount = (merged.threads || []).filter(t => !t.resolved).length;
    merged.unresolvedBlockingCount = (merged.threads || []).filter(t => !t.resolved && t.blocking).length;

    runWrite(`
      INSERT INTO prs (pr_id, repo_key, forge_kind, number, state, thread_id, doc_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(pr_id) DO UPDATE SET
        state = excluded.state,
        thread_id = excluded.thread_id,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `,
      merged.prId,
      merged.repoKey,
      merged.forgeKind,
      merged.number,
      merged.state,
      effectiveThreadId,
      JSON.stringify(merged),
      merged.updatedAt || currentIso(),
    );
    return merged;
  }

  function ensureThreadPrClaim(prId, repoKey, threadId) {
    assertWritable();
    if (!threadId) return null;
    if (gatewayState) {
      const existing = getPrClaim(prId);
      if (existing?.status === 'active') return existing;
      const ownerThread = requireEligibleThread(threadId);
      return centralClaimView(gatewayState.upsertClaim({
        sessionId: ownerThread.sessionId ?? null,
        forumThreadId: ownerThread.forumThreadId,
        resourceKind: 'pr',
        resourceId: prClaimResourceId(prId),
        repo: repoKey,
        status: 'requires-settlement',
        owner: ownerThread.owner || getForgeRequestContext().actor?.principal || null,
        metadata: { prId, ownerKind: 'thread', forgeManagedPr: true },
      }, { forgeManagedPr: true }));
    }
    const existing = db.prepare('SELECT * FROM pr_claims WHERE pr_id = ?').get(prId);
    if (existing) {
      if (existing.status === 'settled') {
        runWrite("UPDATE pr_claims SET status = 'active', settled_at = NULL, settled_reason = NULL WHERE pr_id = ?", prId);
      }
      return getPrClaim(prId);
    }
    const claimId = `claim-pr-${randomUUID().slice(0, 12)}`;
    const createdAt = currentIso();
    runWrite(`
      INSERT INTO pr_claims (claim_id, pr_id, repo_key, owner_kind, owner_id, status, created_at)
      VALUES (?, ?, ?, 'thread', ?, 'active', ?)
    `, claimId, prId, repoKey, threadId, createdAt);
    return {
      claimId,
      prId,
      repoKey,
      ownerKind: 'thread',
      ownerId: threadId,
      status: 'active',
      createdAt,
      settledAt: null,
      settledReason: null,
    };
  }

  function requireEligibleThread(threadId) {
    const thread = resolvePrOwningThread(threadId, { state: gatewayState, forum: getForumStore() });
    if (!thread) throw makeError('not-found', 'Owning Thread does not exist');
    if (thread.closed) throw makeError('invalid-state', 'Cannot assign a PR to a closed Thread');
    if (thread.worker) throw makeError('invalid-input', 'Use the durable Forum Thread ID instead of its worker session ID');
    return thread;
  }

  function assertRestorableThread(threadId, claim = null) {
    const owner = resolvePrOwningThread(threadId, {
      state: gatewayState, forum: getForumStore(), ownerType: claim?.forumThreadId ? 'forum' : undefined,
    });
    if (!owner || owner.closed || owner.worker) {
      throw makeError('thread-reassignment-required', 'The owning Thread is unavailable; supply a new threadId');
    }
  }

  function settleThreadPrClaim(prId, reason) {
    assertWritable();
    if (gatewayState) {
      const existing = getPrClaim(prId);
      return existing && centralClaimView(gatewayState.releaseClaim(existing.claimId, { force: true, reason }));
    }
    const existing = db.prepare('SELECT * FROM pr_claims WHERE pr_id = ?').get(prId);
    if (!existing) return null;
    if (existing.status === 'settled') {
      return {
        claimId: existing.claim_id,
        prId: existing.pr_id,
        ownerKind: existing.owner_kind,
        ownerId: existing.owner_id,
        status: 'settled',
        settledAt: existing.settled_at,
        settledReason: existing.settled_reason,
      };
    }
    const settledAt = currentIso();
    runWrite("UPDATE pr_claims SET status = 'settled', settled_at = ?, settled_reason = ? WHERE pr_id = ?", settledAt, reason, prId);
    return {
      claimId: existing.claim_id,
      prId: existing.pr_id,
      repoKey: existing.repo_key,
      ownerKind: existing.owner_kind,
      ownerId: existing.owner_id,
      status: 'settled',
      settledAt,
      settledReason: reason,
    };
  }

  function getPrClaim(prId, resolveForum = getForumStore) {
    if (gatewayState) {
      const matches = gatewayState.listClaims({ resourceKind: 'pr', resourceId: prClaimResourceId(prId) });
      return centralClaimView(selectForgePrClaim(prId, matches, resolveForum));
    }
    const r = db.prepare('SELECT * FROM pr_claims WHERE pr_id = ?').get(prId);
    if (!r) return null;
    return {
      claimId: r.claim_id,
      prId: r.pr_id,
      repoKey: r.repo_key,
      ownerKind: r.owner_kind,
      ownerId: r.owner_id,
      status: r.status,
      createdAt: r.created_at,
      settledAt: r.settled_at,
      settledReason: r.settled_reason,
    };
  }

  function listPrClaims({ status = null, threadId = null } = {}) {
    if (gatewayState) {
      const byPr = new Map();
      for (const claim of gatewayState.listClaims({ resourceKind: 'pr' })) {
        const prId = claim.metadata?.prId;
        if (typeof prId !== 'string' || !isForgePrClaimResourceId(claim.resourceId)) continue;
        if (!byPr.has(prId)) byPr.set(prId, []);
        byPr.get(prId).push(claim);
      }
      return [...byPr].map(([prId, claims]) => selectForgePrClaim(prId, claims)).filter(Boolean).map(centralClaimView)
        .filter(c => (!threadId || c.ownerId === threadId) && (!status || c.status === status));
    }
    const clauses = [];
    const params = [];
    if (status) { clauses.push('status = ?'); params.push(status); }
    if (threadId) { clauses.push('owner_id = ?'); params.push(threadId); }
    const sql = `SELECT * FROM pr_claims${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY created_at ASC`;
    return db.prepare(sql).all(...params).map(r => ({
      claimId: r.claim_id,
      prId: r.pr_id,
      repoKey: r.repo_key,
      ownerKind: r.owner_kind,
      ownerId: r.owner_id,
      status: r.status,
      createdAt: r.created_at,
      settledAt: r.settled_at,
      settledReason: r.settled_reason,
    }));
  }

  function preferCurrentClaim(prior, claim) {
    const active = c => c?.status === 'active' || c?.status === 'requires-settlement';
    if (claim.status === 'transferred') return prior;
    if (!prior || (active(claim) && !active(prior))) return claim;
    if (active(claim) === active(prior) && claim.updatedAt >= prior.updatedAt) return claim;
    return prior;
  }

  function prClaimResourceId(prId) {
    return `pr:${createHash('sha256').update(prId, 'utf8').digest('hex')}`;
  }

  function selectForgePrClaim(prId, claims, resolveForum = getForumStore) {
    const resourceId = prClaimResourceId(prId);
    const candidates = claims.filter(c => c.resourceId === resourceId && c.metadata?.prId === prId);
    const managed = candidates.filter(c => c.forgeManagedPr === true);
    if (managed.length || !candidates.length) return managed.reduce(preferCurrentClaim, null);

    // Older Forge claims lack the trusted marker. Require the recorded PR owner or a
    // transfer chain written by the state store; client-supplied metadata is not authority.
    const snapshot = db.prepare('SELECT repo_key, thread_id FROM prs WHERE pr_id = ?').get(prId);
    if (!snapshot?.thread_id) return null;
    const legacy = candidates.filter(c => c.repo === snapshot.repo_key && c.metadata?.ownerKind === 'thread');
    const byId = new Map(legacy.map(c => [c.claimId, c]));
    const forumOwned = legacy.some(c => c.forumThreadId === snapshot.thread_id)
      || Boolean(resolveForum()?.getThread(snapshot.thread_id));
    const hasSnapshotOwner = claim => {
      const seen = new Set();
      while (claim && !seen.has(claim.claimId)) {
        if ((forumOwned ? claim.forumThreadId : claim.sessionId) === snapshot.thread_id) return true;
        seen.add(claim.claimId);
        const previous = byId.get(claim.metadata?.transferredFromClaimId);
        if (previous?.status !== 'transferred' || previous.transferredToClaimId !== claim.claimId) return false;
        claim = previous;
      }
      return false;
    };
    return legacy.filter(c => c.status !== 'transferred' && hasSnapshotOwner(c)).reduce(preferCurrentClaim, null);
  }

  function centralClaimView(record) {
    if (!record) return null;
    return {
      claimId: record.claimId,
      prId: record.metadata?.prId,
      repoKey: record.repo,
      ownerKind: 'thread',
      ownerId: record.forumThreadId ?? record.sessionId,
      ...(record.forumThreadId ? { forumThreadId: record.forumThreadId } : {}),
      status: record.status === 'released' ? 'settled' : 'active',
      createdAt: record.createdAt,
      settledAt: record.settledAt || null,
      settledReason: record.settlementReason || null,
    };
  }

  function withPrClaim(pr, resolveForum) {
    const claim = getPrClaim(pr.prId, resolveForum);
    return { pr: claim && gatewayState ? { ...pr, threadId: claim.ownerId } : pr, claim };
  }

  function publicationBaseUrl(repo, pr) {
    const repository = new URL(repo.cloneUrl);
    const repoPath = repo.forgeKind === 'ado' ? repository.pathname : repository.pathname.replace(/\.git$/u, '');
    if (pr?.url) {
      try {
        const url = new URL(pr.url);
        if (url.origin === repository.origin && url.pathname.startsWith(`${repoPath}/`)) return url;
      } catch {}
    }
    // A create has no PR URL yet. Use a URL with the same path depth as the forge's PR page.
    const route = repo.forgeKind === 'ado' ? 'pullrequest' : repo.forgeKind === 'gitea' ? 'pulls' : 'pull';
    return new URL(`${repoPath}/${route}/${pr?.number ?? 0}`, repository);
  }

  function assertOutgoingVisibility(source, fields, linked = [], pr = null) {
    const baseUrl = publicationBaseUrl(source, pr);
    const decodeReference = value => String(value).replace(/(?:%[0-9a-f]{2})+/giu, encoded => {
        try { return decodeURIComponent(encoded); } catch { return encoded; }
    });
    if (fields.some(value => containsForgeCredential(value, baseUrl))) {
      throw makeError('credential-in-content', 'Pull request content must not include credentials or credential-bearing URLs');
    }
    if (source.visibility !== 'public') return;
    const fail = () => { throw makeError('visibility-violation', 'Public pull requests cannot publish references to non-public repositories'); };
    for (const ref of Array.isArray(linked) ? linked : []) {
      if (resolveRepo(ref).descriptor.visibility !== 'public') fail();
    }
    const canonicalizeUrls = value => value.replace(
      /(?:\b(?:https?|ssh):\/\/|(?<![A-Za-z0-9_./:-])\/\/)(?:[^\s<>"'`()[\]]|\([^\s<>"'`()[\]]*\))+/giu,
      reference => normalizeForgeLinkUrl(reference, baseUrl) ?? reference,
    );
    const content = fields.filter(value => value != null).flatMap(value => {
      const raw = String(value);
      const markdown = decodeForgeMarkdown(raw);
      const decoded = decodeForgeMarkdown(decodeReference(markdown));
      // Parse both the rendered link and the decoded form used to match repository aliases.
      return [
        ...extractForgeLinkUrls(raw, baseUrl).map(decodeReference),
        decodeReference(canonicalizeUrls(markdown)),
        canonicalizeUrls(decoded),
        canonicalizeUrls(decodeForgeMarkdown(decoded)),
      ];
    });
    const escapePattern = value => decodeReference(value).replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
    const foldPattern = value => escapePattern(value).replace(/[a-z]/giu, letter => `[${letter.toLowerCase()}${letter.toUpperCase()}]`);
    const endBoundary = '(?=$|[^A-Za-z0-9_.-]|\\.(?=\\s|$))';
    const scheme = '(?:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//)?';
    const bareContent = content.map(text => text.replace(
      /(?:(?:[a-z][a-z0-9+.-]*:)?\/\/|(?:github|ado|gitea):|[a-z0-9_.-]+\.[a-z]{2,}[:/])[^\s<>"'`()[\]]+/giu, ' ',
    ));
    for (const { doc_json: json } of db.prepare("SELECT doc_json FROM repos WHERE visibility <> 'public'").iterate()) {
      const { forgeKind, host, port, basePath, org, project, repo, slug, scheme: repoScheme } = JSON.parse(json);
      const end = forgeKind === 'ado' ? endBoundary : `(?:\\.[gG][iI][tT])?${endBoundary}`;
      const hostPort = port ? `${host}:${port}` : host;
      const mount = escapePattern(basePath || '');
      const slugPattern = foldPattern(slug);
      const aliases = [`${foldPattern(forgeKind)}:${foldPattern(hostPort)}${mount}[/:]${slugPattern}`];
      const webScheme = repoScheme === 'http' ? 'http' : 'https';
      const webDefaultPort = Number(port) === (webScheme === 'http' ? 80 : 443);
      const urlAuthorities = [[hostPort, scheme]];
      // URL parsing drops a scheme's default port, but canonical keys keep their explicit port.
      if (webDefaultPort) urlAuthorities.push([host, `(?:${foldPattern(webScheme)}://)?`]);
      if (Number(port) === 22) urlAuthorities.push([host, `${foldPattern('ssh')}://`]);
      const githubServerApi = forgeKind === 'github' && !gitHubCloudApiHost({ host, port, scheme: repoScheme });
      const restPath = forgeKind === 'gitea' ? '/api/v1' : githubServerApi ? '/api/v3' : null;
      for (const [authority, urlScheme] of urlAuthorities) {
        const instance = foldPattern(authority) + mount;
        aliases.push(`${urlScheme}${instance}/${slugPattern}`);
        if (restPath) {
          const suffix = foldPattern(`${restPath}/repos/`) + slugPattern;
          aliases.push(`${urlScheme}${instance}${suffix}`);
          if (forgeKind === 'github' && basePath) aliases.push(`${urlScheme}${foldPattern(authority)}${suffix}`);
        }
        if (forgeKind === 'ado') {
          for (const path of ['_git', '_apis/git/repositories']) {
            aliases.push(`${urlScheme}${foldPattern(`${authority}/${org}/${project}/${path}/${repo}`)}`);
          }
        }
      }
      if (forgeKind === 'ado' && host === 'dev.azure.com') {
        aliases.push(
          `${scheme}${foldPattern(`ssh.dev.azure.com/v3/${org}/${project}/${repo}`)}`,
          ...['_git', '_apis/git/repositories'].map(path =>
            `${scheme}${foldPattern(`${org}.visualstudio.com/`)}(?:[A-Za-z0-9_.~ -]+/)*${foldPattern(`${project}/${path}/${repo}`)}`),
          `(?:[A-Za-z0-9._-]+@)?${foldPattern('ssh.dev.azure.com:v3/')}${slugPattern}`,
        );
      } else if (forgeKind !== 'ado') {
        aliases.push(`${foldPattern(hostPort)}:${escapePattern(basePath?.slice(1) || '')}${basePath ? '/' : ''}${slugPattern}`);
        if (forgeKind === 'github') {
          const cloudHost = gitHubCloudApiHost({ host, port: webDefaultPort ? null : port });
          if (cloudHost) aliases.push(`${scheme}${foldPattern(`${cloudHost}/repos/`)}${slugPattern}`);
          if (host === 'github.com' && (!port || webDefaultPort) && !basePath) {
            aliases.push(
              `(?:[sS][sS][hH]://)?(?:[gG][iI][tT]@)?${foldPattern('ssh.github.com:443/')}${slugPattern}`,
              `${foldPattern('git')}@${foldPattern('ssh.github.com:')}${slugPattern}`,
            );
          }
        }
      }
      for (const alias of aliases) {
        const reference = new RegExp(`(?:^|[^A-Za-z0-9_./:-])${alias}${end}`, 'u');
        if (content.some(text => reference.test(text))) fail();
      }
      const bare = new RegExp(`(?:^|[^A-Za-z0-9_./:@-])${slugPattern}${end}`, 'u');
      if (bareContent.some(text => bare.test(text))) fail();
    }
  }

  function withPublicationGuard(repoKey, fields, linkedRepos, write, pr = null) {
    const context = getForgeRequestContext();
    return runWithForgeRequestContext({
      ...context,
      beforeWrite() {
        context.beforeWrite?.();
        const current = getRepo(repoKey);
        if (!current) throw makeError('repo-not-registered', 'Repository is no longer registered; refusing to publish pull request content');
        assertOutgoingVisibility(current, fields, linkedRepos, pr);
      },
    }, write);
  }

  function recordSnapshotDiffEvents(prevDoc, nextDoc, emitPrEvent) {
    if (!prevDoc) {
      const evType = nextDoc.merged ? 'pr.merged' : (nextDoc.state === 'closed' ? 'pr.closed' : 'pr.updated');
      emitPrEvent(nextDoc.prId, evType, { state: nextDoc.state, headSha: nextDoc.headSha, reviewDecision: nextDoc.reviewDecision });
      return;
    }

    if (nextDoc.merged && !prevDoc.merged) {
      emitPrEvent(nextDoc.prId, 'pr.merged', { state: nextDoc.state, headSha: nextDoc.headSha });
    } else if (nextDoc.state === 'closed' && prevDoc.state !== 'closed') {
      emitPrEvent(nextDoc.prId, 'pr.closed', { state: nextDoc.state, headSha: nextDoc.headSha });
    }

    const normChecksKey = (doc) => canonicalJson(
      (doc.checks || [])
        .map(c => ({ name: c.name, appId: c.appId ?? null, status: c.status, required: Boolean(c.required) }))
        .sort((a, b) => a.name.localeCompare(b.name) || (a.appId ?? 0) - (b.appId ?? 0)),
    );
    if (normChecksKey(prevDoc) !== normChecksKey(nextDoc)) {
      emitPrEvent(nextDoc.prId, 'checks_changed', { headSha: nextDoc.headSha, checks: nextDoc.checks });
    }

    const prevThreadsById = new Map((prevDoc.threads || []).map(t => [t.threadId, t]));
    let anyResolved = false;
    let anyUnresolved = false;
    let anyCommented = false;
    for (const t of (nextDoc.threads || [])) {
      const prevT = prevThreadsById.get(t.threadId);
      if (!prevT) {
        if ((t.comments || []).length > 0) anyCommented = true;
      } else {
        if (!prevT.resolved && t.resolved) anyResolved = true;
        if (prevT.resolved && !t.resolved) anyUnresolved = true;
        const prevIds = new Set((prevT.comments || []).map(c => c.commentId));
        if ((t.comments || []).some(c => !prevIds.has(c.commentId)) || (t.comments || []).length > (prevT.comments || []).length) {
          anyCommented = true;
        }
      }
    }
    if (anyResolved) emitPrEvent(nextDoc.prId, 'thread.resolved', { unresolvedThreadCount: nextDoc.unresolvedThreadCount });
    if (anyUnresolved) emitPrEvent(nextDoc.prId, 'thread.unresolved', { unresolvedThreadCount: nextDoc.unresolvedThreadCount });
    if (anyCommented) emitPrEvent(nextDoc.prId, 'commented', { threadCount: (nextDoc.threads || []).length });

    const normReviewsKey = (doc) => canonicalJson(
      (doc.reviews || []).map(r => ({ id: r.reviewId, author: r.author, verdict: r.verdict, commitSha: r.commitSha || null })),
    );
    const reviewsChanged = normReviewsKey(prevDoc) !== normReviewsKey(nextDoc) || prevDoc.reviewDecision !== nextDoc.reviewDecision;
    if (reviewsChanged) {
      const prevApproved = prevDoc.reviewDecision === 'APPROVED';
      const nextApproved = nextDoc.reviewDecision === 'APPROVED';
      const prevApproveIds = new Set((prevDoc.reviews || []).filter(r => r.verdict === 'approve').map(r => `${r.reviewId}:${r.author}`));
      const hasNewApproval = (nextDoc.reviews || []).some(r => r.verdict === 'approve' && !prevApproveIds.has(`${r.reviewId}:${r.author}`));
      if ((nextApproved && !prevApproved) || hasNewApproval) {
        emitPrEvent(nextDoc.prId, 'approved', { reviewDecision: nextDoc.reviewDecision, headSha: nextDoc.headSha });
      }
      emitPrEvent(nextDoc.prId, 'review_changed', { reviewDecision: nextDoc.reviewDecision, headSha: nextDoc.headSha });
    }

    if (prevDoc.headSha !== nextDoc.headSha || prevDoc.title !== nextDoc.title || prevDoc.body !== nextDoc.body
        || prevDoc.baseRef !== nextDoc.baseRef || prevDoc.draft !== nextDoc.draft
        || (nextDoc.state === 'open' && prevDoc.state !== 'open')) {
      emitPrEvent(nextDoc.prId, 'pr.updated', { state: nextDoc.state, headSha: nextDoc.headSha });
    }
  }

  async function refreshPrUnlocked(parsed, {
    explicitBinding = null, reconcileClaims = false, authorizeClaim = null, withOwningThreadLock = null,
  } = {}) {
    assertWritable();
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    const localDoc = row ? JSON.parse(String(row.doc_json)) : null;
    if (!adapterRegistry) {
      if (!localDoc) return null;
      return withPrClaim(localDoc);
    }
    const resolved = resolveRepo(parsed.repoKey);
    if (!resolved.declared) {
      throw makeError('repo-not-registered', `Repository "${resolved.repoKey}" must be explicitly registered via repos.upsert before refreshing pull requests`);
    }
    const desc = resolved.descriptor;
    const adapter = adapterRegistry.getAdapter(desc);
    const prProfileOverride = localDoc?.prProfileOverride ?? null;
    const effectiveProfile = strengthenPrProfile(desc.prProfile || {}, prProfileOverride);
    const remote = await adapter.getPr(desc, parsed.number, {
      explicitBinding: explicitBinding || desc.accountBinding || null,
      prProfile: effectiveProfile,
    });
    assertPrSnapshotIdentity(remote, parsed);
    const { value: saved, events } = commitPrChange(record => {
      const pr = savePrDoc({ ...remote, prProfile: effectiveProfile, prProfileOverride }, {
        threadId: localDoc?.threadId || null, preserveAdoVoteCommits: true,
      });
      recordSnapshotDiffEvents(localDoc, pr, record);
      return pr;
    });
    try {
      if (!reconcileClaims) return withPrClaim(saved);
      const ownerToRestore = claimRestorationThread(saved, getPrClaim(parsed.prId));
      const reconcile = () => {
        assertWritable();
        getForgeRequestContext().signal?.throwIfAborted();
        const currentClaim = getPrClaim(parsed.prId);
        authorizeClaim?.(currentClaim || (saved.threadId ? { ownerId: saved.threadId } : null));
        const currentOwnerToRestore = claimRestorationThread(saved, currentClaim);
        if (currentOwnerToRestore && currentOwnerToRestore !== ownerToRestore) {
          throw makeError('conflict', 'PR ownership changed while waiting for the Thread lifecycle lock');
        }
        reconcilePrClaim(saved);
      };
      try {
        if (ownerToRestore && withOwningThreadLock) await withOwningThreadLock(ownerToRestore, reconcile);
        else reconcile();
      } catch (err) {
        if (err.code !== 'thread-reassignment-required') throw err;
        if (localDoc?.state !== saved.state) events.push(recordPrEvent(saved.prId, 'pr.claim_required', { state: saved.state }));
      }
      return withPrClaim(saved);
    } finally {
      events.forEach(notifyPrEvent);
    }
  }

  async function openPr({
    repo,
    title,
    body = '',
    headRef,
    baseRef = null,
    draft = false,
    threadId = null,
    actor = 'agent',
    prProfile = null,
    explicitBinding = null,
    linkedRepoKeys = [],
    number = null,
    headSha = null,
    idempotencyKey = null,
    withOwningThreadLock = null,
    operatorManagedBranch = false,
    authorizeBranch = null,
  } = {}) {
    const requestPayload = {
      repo, title, body, headRef, baseRef, draft, threadId, prProfile, linkedRepoKeys,
      ...(operatorManagedBranch ? { operatorManagedBranch: true } : {}),
    };
    const key = adapterRegistry && threadId && (idempotencyKey == null || idempotencyKey === '')
      ? `thread-open:${createHash('sha256').update(canonicalJson(requestPayload), 'utf8').digest('hex')}`
      : idempotencyKey;
    return await withIdempotency({
      principal: actor,
      op: 'prs.open',
      idempotencyKey: key,
      requestPayload,
    }, async (checkpoint, complete) => {
      assertRemoteOrOfflineAllowed('prs.open');
      if (typeof title !== 'string' || !title.trim()) throw makeError('invalid-input', 'prs.open requires a non-empty title');
      const safeHead = assertValidBranchName(headRef, 'headRef');
      const resolved = resolveRepo(repo);
      if (!resolved.declared) {
        throw makeError('repo-not-registered', `Repository "${resolved.repoKey}" must be explicitly registered via repos.upsert with verified visibility and merge policy before opening pull requests`);
      }
      const desc = resolved.descriptor;
      const safeBase = assertValidBranchName(baseRef || desc.defaultBranch || 'main', 'baseRef');
      if (threadId != null && (typeof threadId !== 'string' || !/^[a-z0-9][a-z0-9._:-]{0,127}$/iu.test(threadId))) {
        throw makeError('invalid-input', 'Invalid owning Thread ID');
      }
      const publicationFields = [title, body, safeHead, safeBase];
      const assertBranch = () => authorizeBranch?.(desc.repoKey, safeHead);
      const assertCreateAllowed = () => {
        assertOutgoingVisibility(desc, publicationFields, linkedRepoKeys);
        if (gatewayState && threadId) requireEligibleThread(threadId);
        // A pending create can only be recovered by reading the forge, even if custody changed.
        if (!getForgeRequestContext().writeTracker?.uncertain) assertBranch();
      };
      const withThread = run => threadId && withOwningThreadLock ? withOwningThreadLock(threadId, run) : run();

      // Per-PR options may ONLY strengthen the repository's mandatory merge gates.
      const effectiveProfile = strengthenPrProfile(desc.prProfile || {}, prProfile);
      if (adapterRegistry) {
        const adapter = adapterRegistry.getAdapter(desc);
        const prDoc = await withThread(() => checkpoint('open', () => {
          assertCreateAllowed();
          const context = getForgeRequestContext();
          const beforeWrite = () => {
            context.beforeWrite?.();
            assertBranch();
          };
          return runWithForgeRequestContext({ ...context, beforeWrite }, () => withPublicationGuard(desc.repoKey, publicationFields, linkedRepoKeys, () => adapter.openPr(desc, {
            title: title.trim(),
            body: String(body || ''),
            headRef: safeHead,
            baseRef: safeBase,
            draft: Boolean(draft),
            explicitBinding: explicitBinding || desc.accountBinding || null,
            prProfile: effectiveProfile,
          })));
        }));
        const expected = Number.isSafeInteger(prDoc?.number) && prDoc.number > 0 ? normalizePrId(desc, prDoc.number) : null;
        assertPrSnapshotIdentity(prDoc, expected);
        // Match update and reconciliation lock order: PR first, then its owning Thread.
        return await withPrLock(prDoc.prId, () => withThread(() => finalize(prDoc)));
      }

      // Explicit test-only offline simulation mode.
      return await withThread(() => {
        assertCreateAllowed();
        const nextNum = Number.isInteger(number) && number >= 1
          ? number
          : ((db.prepare('SELECT COALESCE(MAX(number), 0) AS m FROM prs WHERE repo_key = ?').get(desc.repoKey)?.m || 0) + 1);
        const idInfo = normalizePrId(desc, nextNum);
        return finalize({
          schemaVersion: FORGE_SCHEMA_VERSION,
          prId: idInfo.prId,
          repoKey: desc.repoKey,
          forgeKind: desc.forgeKind,
          instance: desc.instance,
          number: nextNum,
          title: title.trim(),
          body: String(body || ''),
          state: 'open',
          merged: false,
          draft: Boolean(draft),
          author: String(actor || 'agent'),
          headRef: safeHead,
          headSha: headSha || `sha-${randomUUID().slice(0, 8)}`,
          baseRef: safeBase,
          baseSha: '',
          url: publicationBaseUrl(desc, { number: nextNum }).href,
          mergeable: true,
          reviewDecision: 'REVIEW_REQUIRED',
          checks: [],
          threads: [],
          reviews: [],
          unresolvedThreadCount: 0,
          unresolvedBlockingCount: 0,
          prProfile: effectiveProfile,
          updatedAt: currentIso(),
        });
      });

      function finalize(prDoc) {
        const row = adapterRegistry && db.prepare('SELECT doc_json, thread_id FROM prs WHERE pr_id = ?').get(prDoc.prId);
        if (row) {
          // A saved create response must not roll back a later refresh, close, merge or ownership change.
          const current = JSON.parse(String(row.doc_json));
          const claim = getPrClaim(current.prId);
          const owner = current.threadId ?? row.thread_id;
          const needsClaim = !claim && current.state === 'open' && threadId && (!owner || owner === threadId);
          const newThreadId = needsClaim && !owner ? threadId : null;
          const restoreProfile = prProfile && current.prProfileOverride == null;
          if (newThreadId) {
            if (gatewayState) requireEligibleThread(newThreadId);
            current.threadId = newThreadId;
          }
          if (restoreProfile) {
            current.prProfileOverride = prProfile;
            current.prProfile = strengthenPrProfile(getRepo(current.repoKey)?.prProfile ?? desc.prProfile ?? {}, prProfile);
          }
          if (newThreadId || restoreProfile) {
            runWrite('UPDATE prs SET thread_id = ?, doc_json = ? WHERE pr_id = ?',
              newThreadId ?? row.thread_id, JSON.stringify(current), current.prId);
          }
          if (needsClaim) ensureThreadPrClaim(current.prId, current.repoKey, threadId);
          const cursor = Number(db.prepare('SELECT COALESCE(MAX(cursor), 0) AS c FROM pr_events WHERE pr_id = ?').get(current.prId).c);
          return complete({ ...withPrClaim(current), cursor });
        }
        const terminal = prDoc.state === 'merged' || prDoc.state === 'closed';
        const eventType = terminal ? `pr.${prDoc.state}` : 'pr.opened';
        const { saved, event } = commitPrSnapshot({ ...prDoc, prProfile: effectiveProfile, prProfileOverride: prProfile }, { threadId }, eventType,
          pr => ({ number: pr.number, headSha: pr.headSha, threadId, state: pr.state }));
        let claim;
        try {
          claim = terminal ? reconcilePrClaim(saved) : ensureThreadPrClaim(saved.prId, saved.repoKey, threadId);
          touchRepoActivity(desc.repoKey, { weight: 2 });
        } finally {
          notifyPrEvent(event);
        }
        return complete({ pr: saved, claim, cursor: event.cursor });
      }
    });
  }

  function hasPendingThreadCreate(threadId) {
    return Boolean(db.prepare(`
      SELECT 1 FROM pr_idempotency
      WHERE op = 'prs.open' AND json_extract(response_json, '$._owningThreadId') = ?
        AND (json_type(response_json, '$._pending.open') IS NOT NULL
          OR json_type(response_json, '$._progress.open') IS NOT NULL)
      LIMIT 1
    `).get(threadId));
  }

  function claimRestorationThread(pr, claim, replacementThreadId = null) {
    if (pr.state !== 'open' || claim?.status === 'active') return null;
    if (!replacementThreadId && claim?.settledReason !== 'pr-closed' && (claim || !gatewayState)) return null;
    return replacementThreadId || claim?.ownerId || pr.threadId;
  }

  function reconcilePrClaim(pr, replacementThreadId = null) {
    if (pr.state === 'closed' || pr.state === 'merged') {
      return settleThreadPrClaim(pr.prId, pr.state === 'merged' ? 'pr-merged' : 'pr-closed');
    }
    const claim = getPrClaim(pr.prId);
    const threadId = claimRestorationThread(pr, claim, replacementThreadId);
    if (threadId) {
      if (gatewayState && !replacementThreadId) {
        assertRestorableThread(threadId, claim);
      }
      return ensureThreadPrClaim(pr.prId, pr.repoKey, threadId);
    }
    return claim;
  }

  async function updatePr({
    prId, title, body, state, baseRef, headSha, checks, threadId = null, explicitBinding = null,
    actor = 'agent', idempotencyKey = null, authorizeClaim = null, withOwningThreadLock = null,
  } = {}) {
    return await withIdempotency({
      principal: actor,
      op: 'prs.update',
      idempotencyKey,
      requestPayload: { prId, title, body, state, baseRef, headSha, checks, ...(threadId != null ? { threadId } : {}) },
    }, async () => {
      assertRemoteOrOfflineAllowed('prs.update');
      const parsed = parsePrId(prId);
      if (adapterRegistry && (checks !== undefined || headSha !== undefined)) {
        throw makeError('forbidden', 'Cannot inject checks or headSha via prs.update when a live forge adapter is active; refresh from the forge instead');
      }
      return await withPrLock(parsed.prId, async () => {
        const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
        if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
        const current = JSON.parse(String(row.doc_json));
        if (state === 'open' && current.state === 'merged') {
          throw makeError('invalid-state', 'A merged pull request cannot be reopened');
        }
        const resolvedRepo = resolveRepo(current.repoKey);
        if (!resolvedRepo.declared) {
          throw makeError('repo-not-registered', `Repository "${resolvedRepo.repoKey}" must be explicitly registered via repos.upsert before modifying pull requests`);
        }
        const desc = resolvedRepo.descriptor;
        assertOutgoingVisibility(desc, [title, body, baseRef], [], current);
        const owningThreadId = threadId ?? getPrClaim(parsed.prId)?.ownerId ?? current.threadId;
        const update = () => applyPrUpdate(current, parsed, desc, owningThreadId);
        return owningThreadId != null && withOwningThreadLock ? await withOwningThreadLock(owningThreadId, update) : await update();
      });
    });

    async function applyPrUpdate(current, parsed, desc, owningThreadId) {
      const priorClaim = getPrClaim(parsed.prId);
      authorizeClaim?.(priorClaim || (current.threadId ? { ownerId: current.threadId } : null));
      if ((threadId ?? priorClaim?.ownerId ?? current.threadId) !== owningThreadId) {
        throw makeError('conflict', 'PR ownership changed while waiting for the Thread lifecycle lock; retry the update');
      }
      if (threadId != null && (!gatewayState || priorClaim?.status === 'active' || (state ?? current.state) !== 'open')) {
        throw makeError('invalid-state', 'Thread reassignment requires an open or reopening PR without an active claim');
      }
      if (gatewayState && (threadId != null || state === 'open') && owningThreadId != null) {
        assertRestorableThread(owningThreadId, threadId == null ? priorClaim : null);
      }

      let next;
      if (adapterRegistry && (title !== undefined || body !== undefined || state !== undefined || baseRef !== undefined)) {
        const adapter = adapterRegistry.getAdapter(desc);
        const remote = await withPublicationGuard(desc.repoKey, [title, body, baseRef], [], () => adapter.updatePr(desc, parsed.number, {
          title,
          body,
          state,
          baseRef,
          explicitBinding: explicitBinding || desc.accountBinding || null,
          prProfile: current.prProfile,
        }), current);
        assertPrSnapshotIdentity(remote, parsed);
        if (![remote.headSha, remote.baseRef].every(value => typeof value === 'string' && value.trim())) {
          throw makeError('forge-invalid-response', 'The forge update response lacks the pull request head revision or base branch');
        }
        // Metadata-only update responses do not include reviews; preserve the recorded reviews and decision.
        const retainedReviews = current.reviews || [];
        const { reviewDecision } = computeReviewDecision(retainedReviews, remote.author || current.author);
        const checksChanged = (remote.headSha !== undefined && remote.headSha !== current.headSha)
          || (remote.baseRef !== undefined && remote.baseRef !== current.baseRef);
        next = {
          ...current,
          ...remote,
          checks: checksChanged ? [] : (current.checks || []),
          threads: current.threads || [],
          reviews: retainedReviews,
          reviewDecision,
        };
      } else {
        next = {
          ...current,
          ...(title !== undefined ? { title: String(title) } : {}),
          ...(body !== undefined ? { body: String(body) } : {}),
          ...(state !== undefined ? { state: String(state), merged: state === 'merged' } : {}),
          ...(baseRef !== undefined ? { baseRef: assertValidBranchName(baseRef, 'baseRef') } : {}),
          ...(headSha !== undefined ? { headSha: String(headSha) } : {}),
          ...(checks !== undefined ? { checks } : (
            (headSha !== undefined && headSha !== current.headSha) || (baseRef !== undefined && baseRef !== current.baseRef) ? { checks: [] } : {}
          )),
          updatedAt: currentIso(),
        };
      }

      const evType = next.state === 'closed' || next.state === 'merged'
        ? `pr.${next.state}` : (checks !== undefined ? 'checks_changed' : 'pr.updated');
      const { saved, event } = commitPrSnapshot(next, { threadId: threadId || current.threadId }, evType,
        pr => ({ state: pr.state, headSha: pr.headSha }));
      try {
        authorizeClaim?.(getPrClaim(parsed.prId) || (current.threadId ? { ownerId: current.threadId } : null));
        const claim = reconcilePrClaim(saved, threadId);
        return { ...withPrClaim(saved), claim, cursor: event.cursor };
      } finally {
        notifyPrEvent(event);
      }
    }
  }

  // Strictly read-only inspection (never triggers forge writes or claim mutations).
  async function getPr(prId, { refresh = false, explicitBinding = null } = {}) {
    const parsed = parsePrId(prId);
    if (!refresh) {
      const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
      const localDoc = row ? JSON.parse(String(row.doc_json)) : null;
      if (!localDoc) return null;
      return withPrClaim(localDoc);
    }
    return await withPrLock(parsed.prId, async () => refreshPrUnlocked(parsed, { explicitBinding, reconcileClaims: false }));
  }

  async function syncPrBackground(prId, { explicitBinding = null, authorizeClaim = null, withOwningThreadLock = null } = {}) {
    const parsed = parsePrId(prId);
    return await withPrLock(parsed.prId, async () => refreshPrUnlocked(parsed, {
      explicitBinding, reconcileClaims: true, authorizeClaim, withOwningThreadLock,
    }));
  }

  function listPrs({ repoKey = null, forgeKind = null, state = null, threadId = null, limit = 50 } = {}, { resolveForum } = {}) {
    const clauses = [];
    const params = [];
    if (repoKey) {
      const norm = normalizeForgeRepo(repoKey);
      clauses.push('repo_key = ?');
      params.push(norm.repoKey);
    }
    if (forgeKind) { clauses.push('forge_kind = ?'); params.push(String(forgeKind).toLowerCase()); }
    if (state) { clauses.push('state = ?'); params.push(String(state).toLowerCase()); }
    if (threadId && gatewayState) {
      const ids = [...new Set(listPrClaims({ threadId }).map(c => c.prId))];
      if (!ids.length) return [];
      clauses.push('pr_id IN (SELECT value FROM json_each(?))');
      params.push(JSON.stringify(ids));
    } else if (threadId) { clauses.push('thread_id = ?'); params.push(String(threadId)); }
    const sql = `SELECT * FROM prs${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY updated_at DESC LIMIT ?`;
    params.push(Math.max(1, Number(limit || 50)));
    return db.prepare(sql).all(...params).map(r => {
      const pr = JSON.parse(String(r.doc_json));
      const scoped = withPrClaim(pr, resolveForum);
      return { ...scoped.pr, claim: scoped.claim };
    });
  }

  function listPrThreads(prId) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const pr = JSON.parse(String(row.doc_json));
    return pr.threads || [];
  }

  async function replyToPrThread({ prId, threadId = null, body, author = 'agent', isBot = false, path = null, line = null, blocking = undefined, explicitBinding = null, idempotencyKey = null } = {}) {
    if (threadId != null && blocking !== undefined) {
      throw makeError('invalid-input', 'Set blocking only when opening a new discussion, not when replying to a thread');
    }
    return await withIdempotency({
      principal: author,
      op: 'prs.reply',
      idempotencyKey,
      requestPayload: { prId, threadId, body, path, line, blocking: blocking ?? false },
    }, async checkpoint => {
      assertRemoteOrOfflineAllowed('prs.reply');
      if (typeof body !== 'string' || !body.trim()) throw makeError('invalid-input', 'prs.reply requires non-empty body');
      const parsed = parsePrId(prId);
      return await withPrLock(parsed.prId, async () => {
        const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
        if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
        const pr = JSON.parse(String(row.doc_json));
        const resolvedRepo = resolveRepo(pr.repoKey);
        if (!resolvedRepo.declared) {
          throw makeError('repo-not-registered', `Repository "${resolvedRepo.repoKey}" must be explicitly registered via repos.upsert before replying to pull requests`);
        }
        const desc = resolvedRepo.descriptor;
        assertOutgoingVisibility(desc, [body, path], [], pr);
        const existingTarget = threadId ? (pr.threads || []).find(t => t.threadId === threadId) : null;

        let remoteReply = null;
        if (adapterRegistry) {
          const adapter = adapterRegistry.getAdapter(desc);
          remoteReply = await withPublicationGuard(desc.repoKey, [body, path], [], () => adapter.replyToThread(desc, parsed.number, {
            threadId,
            replyTargetId: existingTarget?.replyTargetId || null,
            body: body.trim(),
            path,
            line,
            commitId: pr.headSha || null,
            explicitBinding: explicitBinding || desc.accountBinding || null,
            checkpoint,
          }), pr);
        }

        const threads = (pr.threads || []).map(t => ({ ...t, comments: [...(t.comments || [])] }));
        const commentAuthor = remoteReply?.author || String(author || 'agent');
        const commentIsBot = remoteReply?.authorIsBot !== undefined ? Boolean(remoteReply.authorIsBot) : (isBot === true);
        const comment = {
          commentId: remoteReply?.commentId || `c-${randomUUID().slice(0, 8)}`,
          author: commentAuthor,
          authorKind: classifyParticipantKind(commentAuthor, commentIsBot),
          ...(remoteReply?.author ? { submittedByPrincipal: String(author || 'agent') } : {}),
          body: body.trim(),
          createdAt: remoteReply?.createdAt || currentIso(),
        };

        const targetId = remoteReply?.threadId || threadId;
        const effectiveBlocking = Boolean(blocking);
        let targetThread = targetId ? threads.find(t => t.threadId === targetId) : null;
        if (!targetThread) {
          const newTid = targetId || `thr-${randomUUID().slice(0, 8)}`;
          targetThread = {
            threadId: newTid,
            ...(remoteReply?.replyTargetId ? { replyTargetId: String(remoteReply.replyTargetId) } : {}),
            ...(remoteReply?.sourceReviewId ? { sourceReviewId: String(remoteReply.sourceReviewId) } : {}),
            kind: (remoteReply?.kind || (path ? 'inline' : 'discussion')) === 'inline' ? 'inline' : 'discussion',
            resolved: false,
            rawStatus: 'active',
            path: remoteReply?.path ?? (path || null),
            line: Number.isInteger(remoteReply?.line) ? remoteReply.line : (Number.isInteger(line) ? line : null),
            blocking: effectiveBlocking,
            comments: [],
          };
          threads.push(targetThread);
        }
        if (!targetThread.comments.some(existing => existing.commentId === comment.commentId)) targetThread.comments.push(comment);
        if (remoteReply?.pendingDiscovery) {
          targetThread.pendingDiscovery = true;
          const restCommentId = desc.forgeKind === 'github' ? remoteReply.commentId : null;
          saveReviewAnchors(parsed.prId, restCommentId ? `gh-comment:${restCommentId}` : targetThread.sourceReviewId, {
            ...(restCommentId ? { restCommentId } : {}),
            author: comment.author, authorKind: comment.authorKind, submittedAt: comment.createdAt,
            submittedByPrincipal: comment.submittedByPrincipal,
            anchors: [{ threadId: targetThread.threadId, path: targetThread.path, line: targetThread.line, body: comment.body, blocking: effectiveBlocking }],
          });
        } else if (threadId == null) {
          targetThread.blocking = effectiveBlocking;
          saveThreadBlocking(parsed.prId, targetThread);
        }

        const { saved, event } = commitPrSnapshot({ ...pr, threads, updatedAt: currentIso() }, { threadId: pr.threadId }, 'commented',
          () => ({ threadId: targetThread.threadId, commentId: comment.commentId, author: comment.author, authorKind: comment.authorKind }));
        notifyPrEvent(event);
        return { pr: saved, thread: saved.threads.find(thread => thread.threadId === targetThread.threadId) || targetThread, comment, cursor: event.cursor };
      });
    });
  }

  async function resolvePrThread({ prId, threadId, resolved = true, explicitBinding = null, actor = 'agent', idempotencyKey = null, authorizeClaim = null } = {}) {
    return await withIdempotency({
      principal: actor,
      op: 'prs.resolve',
      idempotencyKey,
      requestPayload: { prId, threadId, resolved: Boolean(resolved) },
    }, async () => {
      assertRemoteOrOfflineAllowed('prs.resolve');
      const parsed = parsePrId(prId);
      return await withPrLock(parsed.prId, async () => {
        const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
        if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
        const pr = JSON.parse(String(row.doc_json));
        const resolvedRepo = resolveRepo(pr.repoKey);
        if (!resolvedRepo.declared) {
          throw makeError('repo-not-registered', `Repository "${resolvedRepo.repoKey}" must be explicitly registered via repos.upsert before resolving pull request threads`);
        }
        const desc = resolvedRepo.descriptor;
        const assertClaim = () => {
          if (!authorizeClaim) return;
          const claim = getPrClaim(parsed.prId);
          if (claim?.status !== 'active') {
            throw makeError('forbidden', 'Local thread resolution requires an active PR ownership claim');
          }
          authorizeClaim(claim);
        };
        if ((desc.forgeKind === 'gitea' && /^gt-disc-\d+$/u.test(threadId))
            || (desc.forgeKind === 'github' && /^gh-disc-\d+$/u.test(threadId))) assertClaim();

        const threads = (pr.threads || []).map(t => ({ ...t }));
        const target = threads.find(t => t.threadId === threadId);
        if (!target) throw makeError('not-found', `Thread "${threadId}" not found on ${parsed.prId}`);

        let resInfo = null;
        if (adapterRegistry) {
          const adapter = adapterRegistry.getAdapter(desc);
          resInfo = await adapter.resolveThread(desc, parsed.number, {
            threadId,
            resolved: Boolean(resolved),
            explicitBinding: explicitBinding || desc.accountBinding || null,
          });
          if (resInfo?.fallbackNormalized) {
            assertWritable();
            assertClaim();
            saveThreadOverride(parsed.prId, threadId, Boolean(resolved));
          } else {
            runWrite('DELETE FROM pr_thread_overrides WHERE pr_id = ? AND thread_id = ?', parsed.prId, threadId);
            delete target.fallbackResolved;
          }
        }

        target.resolved = Boolean(resolved);
        target.rawStatus = resolved ? 'resolved' : 'active';
        if (resInfo?.fallbackNormalized) target.fallbackResolved = true;
        const { saved, event } = commitPrSnapshot({ ...pr, threads, updatedAt: currentIso() }, { threadId: pr.threadId },
          resolved ? 'thread.resolved' : 'thread.unresolved', () => ({ threadId, resolved: Boolean(resolved) }));
        notifyPrEvent(event);
        return { pr: saved, thread: target, cursor: event.cursor };
      });
    });
  }

  async function submitPrReview({ prId, reviewer, verdict, body = '', comments = [], isBot = false, explicitBinding = null, idempotencyKey = null } = {}) {
    return await withIdempotency({
      principal: reviewer,
      op: 'prs.review',
      idempotencyKey,
      requestPayload: { prId, verdict, body, comments },
    }, async checkpoint => {
      assertRemoteOrOfflineAllowed('prs.review');
      const parsed = parsePrId(prId);
      const cleanReviewer = String(reviewer || '').trim();
      if (!cleanReviewer) throw makeError('invalid-input', 'prs.review requires reviewer identity');

      const normVerdict = String(verdict || '').trim().toLowerCase();
      if (!['approve', 'comment', 'request-changes'].includes(normVerdict)) {
        throw makeError('invalid-input', `Invalid review verdict "${verdict}" (expected approve|comment|request-changes)`);
      }

      return await withPrLock(parsed.prId, async () => {
        const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
        if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
        const pr = JSON.parse(String(row.doc_json));

        // Enforce no self-approval unconditionally across every forge & repo profile!
        if (!adapterRegistry && normVerdict === 'approve' && cleanReviewer.toLowerCase() === String(pr.author || '').trim().toLowerCase()) {
          throw makeError('self-approval-forbidden', `Reviewer "${cleanReviewer}" cannot self-approve their own PR ${parsed.prId}`);
        }

        const resolvedRepo = resolveRepo(pr.repoKey);
        if (!resolvedRepo.declared) {
          throw makeError('repo-not-registered', `Repository "${resolvedRepo.repoKey}" must be explicitly registered via repos.upsert before reviewing pull requests`);
        }
        const desc = resolvedRepo.descriptor;
        const fields = [body, ...(Array.isArray(comments) ? comments.flatMap(c => [c?.body, c?.path]) : [])];
        assertOutgoingVisibility(desc, fields, [], pr);
        let remoteRev = null;
        let checkpointCommitSha = pr.headSha || null;
        if (adapterRegistry) {
          const adapter = adapterRegistry.getAdapter(desc);
          const adoWrites = (normVerdict === 'comment' ? 0 : 1) + (body ? 1 : 0) + (Array.isArray(comments) ? comments.length : 0);
          if (desc.forgeKind === 'ado' && adoWrites > 1 && !idempotencyKey) {
            throw makeError('invalid-input', 'An idempotencyKey is required for an Azure DevOps review with multiple writes');
          }
          // A legacy retry without a recorded head must not infer the old review's revision from the current PR.
          checkpointCommitSha = await checkpoint('review-head', () => checkpoint.isResuming ? null : (pr.headSha || null));
          remoteRev = await withPublicationGuard(desc.repoKey, fields, [], () => adapter.submitReview(desc, parsed.number, {
            verdict: normVerdict,
            body: String(body || ''),
            comments: Array.isArray(comments) ? comments : [],
            commitId: checkpointCommitSha,
            explicitBinding: explicitBinding || desc.accountBinding || null,
            prAuthor: pr.author,
            prAuthorId: pr.authorId,
            checkpoint,
          }), pr);
        }

        const effectiveAuthor = remoteRev?.author || cleanReviewer;
        const effectiveIsBot = remoteRev?.authorIsBot !== undefined ? Boolean(remoteRev.authorIsBot) : (isBot === true);
        const review = {
          reviewId: remoteRev?.reviewId || `rev-${randomUUID().slice(0, 8)}`,
          author: effectiveAuthor,
          authorKind: classifyParticipantKind(effectiveAuthor, effectiveIsBot),
          submittedByPrincipal: cleanReviewer,
          verdict: normVerdict,
          commitSha: remoteRev?.commitSha ?? checkpointCommitSha,
          body: String(body || ''),
          submittedAt: remoteRev?.submittedAt || currentIso(),
        };
        const reviews = [...(pr.reviews || []).filter(r => r.reviewId !== review.reviewId), review];
        const threads = [...(pr.threads || [])];
        if (remoteRev?.reviewAnchors?.length) {
          saveReviewAnchors(parsed.prId, review.reviewId, {
            author: review.author,
            authorKind: review.authorKind,
            submittedAt: review.submittedAt,
            anchors: remoteRev.reviewAnchors.map((anchor, index) => ({ ...anchor, index })),
          });
        }
        if (Array.isArray(remoteRev?.createdThreads) && remoteRev.createdThreads.length > 0) {
          const existingIds = new Set(threads.map(t => t.threadId));
          for (const thread of remoteRev.createdThreads) {
            if (!remoteRev.reviewAnchors?.length) saveThreadBlocking(parsed.prId, thread, { stableThreadOnly: true });
            if (existingIds.has(thread.threadId)) continue;
            existingIds.add(thread.threadId);
            threads.push({
              ...thread,
              comments: (thread.comments || []).map(({ isBot, ...comment }) => {
                const author = comment.author || effectiveAuthor || 'unknown';
                return { ...comment, author, authorKind: classifyParticipantKind(author, isBot === true) };
              }),
            });
          }
        } else if (!adapterRegistry) {
          for (const ic of (Array.isArray(comments) ? comments : [])) {
            if (!ic || typeof ic.body !== 'string' || !ic.body.trim()) continue;
            threads.push({
              threadId: `thr-${randomUUID().slice(0, 8)}`,
              kind: ic.path ? 'inline' : 'discussion',
              resolved: false,
              rawStatus: 'active',
              path: ic.path || null,
              line: Number.isInteger(ic.line) ? ic.line : null,
              blocking: ic.blocking !== undefined ? Boolean(ic.blocking) : (normVerdict === 'request-changes'),
              comments: [{
                commentId: `c-${randomUUID().slice(0, 8)}`,
                author: effectiveAuthor,
                authorKind: review.authorKind,
                body: ic.body.trim(),
                createdAt: review.submittedAt,
              }],
            });
          }
        }

        const { reviewDecision } = computeReviewDecision(reviews, pr.author);
        const evType = normVerdict === 'approve' ? 'approved' : 'review_changed';
        const { saved, event } = commitPrSnapshot({ ...pr, reviews, threads, reviewDecision, updatedAt: currentIso() }, { threadId: pr.threadId }, evType,
          () => ({ reviewId: review.reviewId, reviewer: effectiveAuthor, submittedByPrincipal: cleanReviewer, verdict: normVerdict, reviewDecision }));
        notifyPrEvent(event);
        return { pr: saved, review, cursor: event.cursor };
      });
    });
  }

  const SHARED_WAIT_ERROR_CODES = new Set([
    'vault-binding-unconfigured',
    'vault-resolver-unavailable',
    'repo-not-registered',
    'forge-unsafe-pagination',
    'standby-writer',
    'concurrent-writer',
  ]);
  const ACTOR_WAIT_ERROR_CODES = new Set([
    'vault-credential-unavailable',
    'provider_unavailable',
    'policy_denied',
    'sign_in_required',
    'forge-auth-failed',
    'forbidden',
  ]);

  function ensureSharedPoller(parsed, { intervalMs, refreshFn, onError, authorizeClaim, withOwningThreadLock }) {
    const { prId, repoKey } = parsed;
    const repo = getRepo(repoKey);
    const binding = repo && (adapterRegistry?.resolveAccountBinding?.(repo, { explicitBinding: repo.accountBinding })
      || resolveVaultAccountBinding(repo, accountBindings, { explicitBinding: repo.accountBinding }));
    const testRefresh = typeof refreshFn === 'function';
    const key = testRefresh ? `test:${prId}` : `credential:${binding?.bindingId?.replace(/^vault:/u, '') || repo?.instance || repoKey}`;
    const subscriber = { context: getForgeRequestContext(), refreshFn, onError, authorizeClaim, withOwningThreadLock };
    let group = pollSchedules.get(key);
    if (!group) {
      group = { key, testRefresh, queue: new Map(), timer: null, running: null };
      pollSchedules.set(key, group);
    }
    let job = group.queue.get(prId);
    if (!job) {
      job = {
        prId, cadence: testRefresh ? Math.max(50, Number(intervalMs || PR_POLL_INTERVAL_MS)) : PR_POLL_INTERVAL_MS,
        lastServed: -Infinity, subscribers: new Set(),
      };
      group.queue.set(prId, job);
    }
    job.subscribers.add(subscriber);
    tickPollGroup(group);

    return () => {
      job.subscribers.delete(subscriber);
      if (!job.subscribers.size) {
        group.queue.delete(prId);
        if (group.running?.job === job) group.running.controller.abort();
      }
      tickPollGroup(group);
    };
  }

  function tickPollGroup(group) {
    if (shutdown.signal.aborted || group.running) return;
    clearTimeout(group.timer);
    group.timer = null;
    if (!group.queue.size) {
      if (pollSchedules.get(group.key) === group) pollSchedules.delete(group.key);
      return;
    }
    const now = nowMs();
    for (const [key, deadline] of pollDeadlines) if (deadline <= now) pollDeadlines.delete(key);
    const bindingDeadline = pollDeadlines.get(group.key) || 0;
    let readyAt = Infinity;
    let job;
    for (const entry of group.queue.values()) {
      const deadline = Math.max(bindingDeadline, pollDeadlines.get(`pr:${entry.prId}`) || 0);
      if (deadline <= now) {
        if (!job || entry.lastServed < job.lastServed) job = entry;
      } else {
        readyAt = Math.min(readyAt, deadline);
      }
    }
    if (!job) {
      group.timer = setTimeout(() => tickPollGroup(group), Math.min(readyAt - now, 2_147_483_647));
      group.timer.unref();
      return;
    }
    // Prefer the least recently served ready PR; insertion order breaks ties.
    group.queue.delete(job.prId);
    group.queue.set(job.prId, job);
    job.lastServed = now;
    const current = job.subscribers.values().next().value;
    const controller = new AbortController();
    group.running = { job, controller };
    const prKey = `pr:${job.prId}`;
    const budgetDeadline = now + CREDENTIAL_POLL_INTERVAL_MS;
    pollDeadlines.set(prKey, now + job.cadence);
    if (!group.testRefresh) pollDeadlines.set(group.key, budgetDeadline);
    runWithForgeRequestContext({ ...current.context, signal: controller.signal }, async () => {
      assertWritable();
      if (group.testRefresh) await current.refreshFn(job.prId);
      else await syncPrBackground(job.prId, { authorizeClaim: current.authorizeClaim, withOwningThreadLock: current.withOwningThreadLock });
    }).catch(err => {
      if (err?.code === 'forge-rate-limited' || err?.status === 429) {
        const hinted = Number.isFinite(err.retryAfterMs) ? err.retryAfterMs : 0;
        const deadline = nowMs() + Math.max(hinted, job.cadence * 2);
        pollDeadlines.set(prKey, deadline);
        if (!group.testRefresh) pollDeadlines.set(group.key, deadline);
      } else if (SHARED_WAIT_ERROR_CODES.has(err?.code)) {
        for (const subscriber of [...job.subscribers]) subscriber.onError(err);
      } else if (ACTOR_WAIT_ERROR_CODES.has(err?.code)) {
        if (err.code !== 'forge-auth-failed') {
          pollDeadlines.delete(prKey);
          if (pollDeadlines.get(group.key) === budgetDeadline) pollDeadlines.delete(group.key);
        }
        current.onError(err);
      }
    }).finally(() => {
      group.running = null;
      tickPollGroup(group);
    });
  }

  /**
   * Centralized, cursor-based coalesced PR event waiter (`prs.wait`):
   * - Returns a cursor-ordered page of matching events; use its cursor to continue.
   * - Passive by default. Explicit reconciliation joins the rate-bounded forge poller.
   */
  async function waitForPrEvents({
    prId,
    sinceCursor = 0,
    until = ['any'],
    limit = MAX_PR_WAIT_EVENTS,
    timeoutMs = 5000,
    pollIntervalMs = PR_POLL_INTERVAL_MS,
    refreshFn = null,
    signal = null,
    authorizeClaim = null,
    withOwningThreadLock = null,
    reconcile = false,
  } = {}) {
    const minCursor = Number.isInteger(Number(sinceCursor)) && Number(sinceCursor) >= 0 ? Number(sinceCursor) : 0;
    const parsed = parsePrId(prId);
    const makeResult = ({ events = [], hasMore = false } = {}, cancelled = false) => ({
      prId: parsed.prId,
      timedOut: events.length === 0,
      ...(cancelled ? { cancelled: true } : {}),
      cursor: events.at(-1)?.cursor ?? minCursor,
      hasMore,
      events,
    });
    if (closed || shutdown.signal.aborted || signal?.aborted) return makeResult(undefined, true);
    if (!Number.isSafeInteger(limit) || limit < 1) throw makeError('invalid-input', 'PR wait limit must be a positive integer');
    const pageSize = Math.min(limit, MAX_PR_WAIT_EVENTS);
    if (reconcile) {
      assertWritable();
      authorizeClaim?.(getPrClaim(parsed.prId));
    }
    const eventTypes = new Set((Array.isArray(until) ? until : String(until || 'any').split(','))
      .map(s => String(s).trim().toLowerCase())
      .filter(Boolean));
    const anyEvent = eventTypes.has('any');
    if (!anyEvent && eventTypes.size > 32) throw makeError('invalid-input', 'PR wait accepts up to 32 distinct event types');
    const matchesEvent = ev => anyEvent || eventTypes.has(ev.eventType.toLowerCase());

    async function reconcileTerminalEvents(result) {
      if (reconcile && result.events.some(event => event.eventType === 'pr.merged' || event.eventType === 'pr.closed')) {
        await withPrLock(parsed.prId, () => {
          signal?.throwIfAborted();
          const row = db.prepare('SELECT state FROM prs WHERE pr_id = ?').get(parsed.prId);
          if (row?.state !== 'closed' && row?.state !== 'merged') return;
          const claim = getPrClaim(parsed.prId);
          if (claim?.status !== 'active') return;
          authorizeClaim?.(claim);
          settleThreadPrClaim(parsed.prId, row.state === 'merged' ? 'pr-merged' : 'pr-closed');
        });
      }
      return result;
    }

    const queryPending = () => {
      if (closed || !eventTypes.size) return makeResult();
      const types = anyEvent ? [] : [...eventTypes];
      const filter = anyEvent ? '' : ` AND event_type COLLATE NOCASE IN (${types.map(() => '?').join(',')})`;
      const rows = db.prepare(
        `SELECT cursor, pr_id, event_type, payload_json, created_at
         FROM pr_events WHERE pr_id = ? AND cursor > ?${filter} ORDER BY cursor ASC LIMIT ?`,
      ).all(parsed.prId, minCursor, ...types, pageSize + 1);
      return makeResult({
        hasMore: rows.length > pageSize,
        events: rows.slice(0, pageSize).map(r => ({
          cursor: Number(r.cursor),
          prId: r.pr_id,
          eventType: r.event_type,
          payload: JSON.parse(String(r.payload_json)),
          createdAt: r.created_at,
        })),
      });
    };

    const immediate = queryPending();
    if (immediate.events.length > 0) return await reconcileTerminalEvents(immediate);

    const result = await new Promise((resolveWait, rejectWait) => {
      let settled = false;
      let releasePoller = null;
      let timeoutTimer = null;
      const listenerEntry = {
        onEvent(ev) {
          if (ev.cursor > minCursor && matchesEvent(ev)) {
            try { finish(queryPending()); } catch (err) { listenerEntry.onError(err); }
          }
        },
        onError(err) {
          if (settled) return;
          settled = true;
          cleanup();
          rejectWait(err);
        },
        cancel() {
          finish(makeResult(undefined, true));
        },
      };
      const cleanup = () => {
        signal?.removeEventListener('abort', listenerEntry.cancel);
        if (releasePoller) { releasePoller(); releasePoller = null; }
        if (timeoutTimer) { clearTimeout(timeoutTimer); timeoutTimer = null; }
        const set = waitListeners.get(parsed.prId);
        if (set) {
          set.delete(listenerEntry);
          if (set.size === 0) waitListeners.delete(parsed.prId);
        }
      };
      const finish = response => {
        if (settled) return;
        settled = true;
        cleanup();
        resolveWait(response);
      };

      if (!waitListeners.has(parsed.prId)) waitListeners.set(parsed.prId, new Set());
      waitListeners.get(parsed.prId).add(listenerEntry);
      signal?.addEventListener('abort', listenerEntry.cancel, { once: true });

      if (reconcile && (typeof refreshFn === 'function' || adapterRegistry)) {
        try {
          releasePoller = ensureSharedPoller(parsed, {
            intervalMs: pollIntervalMs, refreshFn, onError: listenerEntry.onError, authorizeClaim, withOwningThreadLock,
          });
        } catch (err) {
          listenerEntry.onError(err);
          return;
        }
        if (settled) { releasePoller(); return; }
      }

      timeoutTimer = setTimeout(() => {
        try { finish(queryPending()); } catch (err) { listenerEntry.onError(err); }
      }, Math.max(10, Number(timeoutMs || 5000)));
      timeoutTimer.unref();
    });
    return await reconcileTerminalEvents(result);
  }

  /**
   * Policy-gated PR merge (`prs.merge`):
   * - Refreshes authoritative forge state and current repository policy before evaluating merge gates.
   * - Never bypasses required CI checks, unresolved blocking threads, required approvals, or human-only gates.
   * - Upon confirmed merge, automatically settles the linked Thread-bound `pr` ownership claim!
   */
  async function mergePr({
    prId,
    method = null,
    actor = 'agent',
    actorKind = 'agent',
    operatorConsent = false,
    commitTitle = null,
    expectedHeadSha = null,
    explicitBinding = null,
    idempotencyKey = null,
    authorizeClaim = null,
    assertMergeAllowed = null,
  } = {}) {
    return await withIdempotency({
      principal: actor,
      op: 'prs.merge',
      idempotencyKey,
      requestPayload: { prId, method, actorKind, operatorConsent, commitTitle, expectedHeadSha },
    }, async () => {
      assertRemoteOrOfflineAllowed('prs.merge');
      const parsed = parsePrId(prId);
      return await withPrLock(parsed.prId, async () => {
        assertMergeAllowed?.();
        const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
        if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
        let pr = JSON.parse(String(row.doc_json));
        const authorizeOwner = () => authorizeClaim?.(getPrClaim(parsed.prId) || (pr.threadId ? { ownerId: pr.threadId } : null));
        authorizeOwner();
        const readRepoPolicy = () => {
          const descriptor = getRepo(pr.repoKey);
          if (!descriptor) {
            throw makeError('repo-not-registered', `Repository "${pr.repoKey}" is no longer registered; refusing to evaluate merge gates without authoritative policy`);
          }
          return descriptor;
        };
        const initialRepo = readRepoPolicy();
        if (commitTitle != null) assertOutgoingVisibility(initialRepo, [commitTitle], [], pr);

        // Refresh authoritative remote forge state BEFORE evaluating merge gates when a forge adapter is active.
        if (adapterRegistry) {
          const refreshed = await refreshPrUnlocked(parsed, { explicitBinding: explicitBinding || initialRepo.accountBinding || null, reconcileClaims: false });
          if (!refreshed?.pr) {
            throw makeError('not-found', `Unable to fetch authoritative state for PR ${parsed.prId}`);
          }
          pr = refreshed.pr;
        }
        const repoDesc = readRepoPolicy();

        if (pr.state === 'merged') {
          authorizeOwner();
          const claim = settleThreadPrClaim(parsed.prId, 'pr-merged');
          const cursor = Number(db.prepare('SELECT COALESCE(MAX(cursor), 0) AS c FROM pr_events WHERE pr_id = ?').get(parsed.prId).c);
          return { merged: true, alreadyMerged: true, pr, claim, cursor };
        }
        if (pr.state !== 'open') {
          throw makeError('invalid-state', `Cannot merge PR ${parsed.prId}: state is "${pr.state}"`);
        }
        if (pr.draft) {
          throw makeError('merge-blocked', `Cannot merge draft PR ${parsed.prId}`);
        }
        if (pr.mergeable === false) {
          throw makeError('merge-blocked', `Cannot merge PR ${parsed.prId}: mergeable is false (resolve conflicts first)`);
        }
        if (expectedHeadSha && pr.headSha && expectedHeadSha !== pr.headSha) {
          throw makeError('conflict', `Head SHA mismatch on ${parsed.prId}: expected ${expectedHeadSha}, actual ${pr.headSha}`);
        }

        const profile = strengthenPrProfile(repoDesc.prProfile || {}, pr.prProfileOverride ?? null);
        const chosenMethod = method ? String(method).toLowerCase() : profile.mergeMethod;
        if (!ALLOWED_MERGE_METHODS.has(chosenMethod)) {
          throw makeError('invalid-input', `Unsupported merge method "${chosenMethod}"`);
        }

        // 1. Merge policy gate (human-only / consent-gated / self-merge)
        if (profile.mergePolicy === 'human-only' && actorKind !== 'human') {
          throw makeError('merge-blocked', `PR ${parsed.prId} is human-only; agent "${actor}" cannot bypass human-only merge gate`);
        }
        if (profile.mergePolicy === 'consent-gated' && operatorConsent !== true && actorKind !== 'human') {
          throw makeError('merge-blocked', `PR ${parsed.prId} is consent-gated; explicit operatorConsent is required before merge`);
        }

        // 2. Required CI checks gate (never bypass required checks!)
        for (const reqName of (profile.requiredChecks || [])) {
          const matches = (pr.checks || []).filter(c => c.name === reqName);
          const failing = matches.find(c => c.status !== 'success');
          if (!matches.length || failing) {
            throw makeError('merge-blocked', `Required CI check "${reqName}" is not passing on ${parsed.prId} (status=${failing?.status || 'missing'})`);
          }
        }
        for (const chk of (pr.checks || [])) {
          if ((chk.requiredByForge ?? chk.required) && chk.status !== 'success') {
            throw makeError('merge-blocked', `Required CI check "${chk.name}" is not passing on ${parsed.prId} (status=${chk.status})`);
          }
        }

        // 3. Unresolved blocking review threads gate
        if (profile.requireZeroBlockingThreads && pr.unresolvedBlockingCount > 0) {
          throw makeError('merge-blocked', `PR ${parsed.prId} has ${pr.unresolvedBlockingCount} unresolved blocking review thread(s)`);
        }

        // 4. Effective review approvals & changes-requested gate (using latest effective verdict per forge reviewer)
        const reviewSummary = computeReviewDecision(pr.reviews || [], pr.author);
        if (reviewSummary.reviewDecision === 'CHANGES_REQUESTED') {
          throw makeError('merge-blocked', `PR ${parsed.prId} has active CHANGES_REQUESTED review verdict`);
        }
        if (profile.requiredApprovals > 0 && reviewSummary.nonAuthorApprovalCount < profile.requiredApprovals) {
          throw makeError('merge-blocked', `PR ${parsed.prId} requires ${profile.requiredApprovals} approval(s), found ${reviewSummary.nonAuthorApprovalCount}`);
        }

        let mergeResult = { merged: true, sha: pr.headSha || null, message: 'merged' };
        if (adapterRegistry) {
          authorizeOwner();
          const adapter = adapterRegistry.getAdapter(repoDesc);
          const mergeTitle = commitTitle || `${pr.title} (#${pr.number})`;
          assertOutgoingVisibility(repoDesc, [mergeTitle], [], pr);
          const policyKey = ({ prProfile, visibility, accountBinding, scheme }) => canonicalJson({ prProfile, visibility, accountBinding, scheme });
          const evaluatedPolicy = policyKey(repoDesc);
          const beforeWrite = () => {
            const currentRepo = readRepoPolicy();
            if (policyKey(currentRepo) !== evaluatedPolicy) {
              throw makeError('conflict', 'Repository merge policy changed before dispatch; retry the merge with current policy');
            }
            authorizeOwner();
            assertOutgoingVisibility(currentRepo, [mergeTitle], [], pr);
            assertMergeAllowed?.();
          };
          assertMergeAllowed?.();
          mergeResult = await runWithForgeRequestContext({ ...getForgeRequestContext(), beforeWrite }, () => adapter.mergePr(repoDesc, parsed.number, {
            method: chosenMethod,
            commitTitle: mergeTitle,
            expectedHeadSha: expectedHeadSha || pr.headSha || null,
            explicitBinding: explicitBinding || repoDesc.accountBinding || null,
          }));
        }
        if (mergeResult?.merged !== true) {
          throw makeError('merge-failed', `Forge did not confirm merge for ${parsed.prId}: ${mergeResult?.message || 'unconfirmed'}`);
        }

        const { saved, event } = commitPrSnapshot({
          ...pr,
          prProfile: profile,
          state: 'merged',
          merged: true,
          mergeSha: mergeResult.sha || (adapterRegistry ? null : (pr.headSha || null)),
          mergedBy: String(actor || 'agent'),
          mergedAt: currentIso(),
          updatedAt: currentIso(),
        }, { threadId: pr.threadId }, 'pr.merged', pr => ({ mergeSha: pr.mergeSha, mergedBy: pr.mergedBy }));
        try {
          authorizeOwner();
          const settledClaim = settleThreadPrClaim(saved.prId, 'pr-merged');
          touchRepoActivity(repoDesc.repoKey, { weight: 3 });
          return { merged: true, pr: saved, claim: settledClaim, cursor: event.cursor };
        } finally {
          notifyPrEvent(event);
        }
      });
    });
  }

  function cancelWaits() {
    shutdown.abort();
    for (const group of pollSchedules.values()) {
      clearTimeout(group.timer);
      group.running?.controller.abort();
    }
    pollSchedules.clear();
    for (const listeners of [...waitListeners.values()]) {
      for (const entry of [...listeners]) {
        try { entry.cancel(); } catch {}
      }
    }
    waitListeners.clear();
  }

  function close() {
    closed = true;
    cancelWaits();
    db.close();
  }

  async function drain() {
    await Promise.allSettled([...activeWrites]);
  }

  return {
    schemaVersion: FORGE_SCHEMA_VERSION,
    dbPath,
    bindGatewayState,
    drain,
    upsertRepo,
    getRepo,
    resolveRepo,
    touchRepoActivity,
    pinRepo,
    unpinRepo,
    listWorkingSet,
    upsertProject,
    getProject,
    listProjects,
    openPr,
    hasPendingThreadCreate,
    updatePr,
    getPr,
    syncPrBackground,
    listPrs,
    listPrThreads,
    replyToPrThread,
    resolvePrThread,
    submitPrReview,
    waitForPrEvents,
    mergePr,
    getPrClaim,
    listPrClaims,
    withIdempotency,
    cancelWaits,
    close,
  };
}
