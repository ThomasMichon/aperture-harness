import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  ALLOWED_MERGE_METHODS,
  ALLOWED_REPO_ROLES,
  ALLOWED_VISIBILITIES,
  FORGE_SCHEMA_VERSION,
  assertValidBranchName,
  checkCrossRepoLinkVisibility,
  normalizeForgeRepo,
  normalizePrId,
  normalizePrProfile,
  parsePrId,
  resolveVaultAccountBinding,
} from './forge-normalize.mjs';
import { classifyParticipantKind } from './forge-adapters.mjs';

// Phase 8.2: Centralized Multi-Forge State Manager & PRs-as-Conversations Engine.
// Stores canonical multi-forge repository descriptors, Working Set short-lists (`pinned` + decaying
// `recencyScore`), Named Projects with directional related-repo graphs, normalized PR conversation
// state, Thread-bound durable PR ownership claims, and cursor-based coalesced `prs.wait` events.
// Local SQLite (`node:sqlite`) backs single-host/prototype state behind a clean store interface.

const DEFAULT_RECENCY_HALF_LIFE_HOURS = 72;

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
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

export function openForgeStore(dbPath = ':memory:', {
  adapterRegistry = null,
  accountBindings = {},
  recencyHalfLifeHours = DEFAULT_RECENCY_HALF_LIFE_HOURS,
  nowMs = () => Date.now(),
  onEvent = null,
} = {}) {
  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!existsSync(dbPath) && process.platform !== 'win32') {
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch {}
    }
  }

  const db = new DatabaseSync(dbPath);
  const currentIso = () => new Date(nowMs()).toISOString();

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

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
  `);

  if (dbPath !== ':memory:') {
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
  if (!existingVer) {
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(FORGE_SCHEMA_VERSION));
  } else if (Number(existingVer.value) > FORGE_SCHEMA_VERSION) {
    db.close();
    throw makeError('unsupported-schema', `Unsupported forge store schemaVersion ${existingVer.value} (supported <= ${FORGE_SCHEMA_VERSION})`);
  }

  const waitListeners = new Map(); // prId -> Set<(event) => void>
  const inFlightPolls = new Map(); // prId -> Promise<pr>

  function emitPrEvent(prId, eventType, payload = {}) {
    const createdAt = currentIso();
    const res = db.prepare(
      'INSERT INTO pr_events (pr_id, event_type, payload_json, created_at) VALUES (?, ?, ?, ?)',
    ).run(prId, eventType, JSON.stringify(payload), createdAt);
    const ev = {
      cursor: Number(res.lastInsertRowid),
      prId,
      eventType,
      payload,
      createdAt,
    };
    const listeners = waitListeners.get(prId);
    if (listeners) {
      for (const fn of [...listeners]) {
        try { fn(ev); } catch {}
      }
    }
    if (typeof onEvent === 'function') {
      try { onEvent(ev); } catch {}
    }
    return ev;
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
    if (!input || typeof input !== 'object') {
      throw makeError('invalid-input', 'upsertRepo requires a repository descriptor object');
    }
    const norm = normalizeForgeRepo(input.repoKey || input.cloneUrl || input.repo || input, {
      defaultForgeKind: input.forgeKind || 'github',
      defaultHost: input.host || (input.forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
    });
    const existingRow = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    const existingDoc = existingRow ? JSON.parse(String(existingRow.doc_json)) : {};

    const visibility = input.visibility !== undefined
      ? String(input.visibility).trim().toLowerCase()
      : (existingRow?.visibility || 'private');
    if (!ALLOWED_VISIBILITIES.has(visibility)) {
      throw makeError('invalid-input', `Invalid repository visibility "${visibility}"`);
    }
    const defaultBranch = input.defaultBranch !== undefined
      ? assertValidBranchName(input.defaultBranch, 'defaultBranch')
      : (existingDoc.defaultBranch || 'main');
    const bindingRes = resolveVaultAccountBinding(norm, accountBindings, {
      explicitBinding: input.accountBinding || existingDoc.accountBinding || null,
    });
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
      accountBinding: bindingRes.ok ? bindingRes.bindingId : (input.accountBinding || existingDoc.accountBinding || null),
      locus: input.locus || existingDoc.locus || 'worktree-root',
      delegate: input.delegate && typeof input.delegate === 'object' ? input.delegate : (existingDoc.delegate || { via: 'none' }),
      prProfile,
      pinned,
      updatedAt,
    });

    db.prepare(`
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
    `).run(
      norm.repoKey,
      norm.forgeKind,
      norm.instance,
      norm.slug,
      visibility,
      pinned ? 1 : 0,
      recencyScore,
      existingRow ? Number(existingRow.last_activity_ms || now) : now,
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
    const binding = resolveVaultAccountBinding(norm, accountBindings, {
      explicitBinding: existing?.accountBinding || null,
    });
    return {
      declared: Boolean(existing),
      repoKey: norm.repoKey,
      descriptor: existing || {
        schemaVersion: FORGE_SCHEMA_VERSION,
        ...norm,
        visibility: 'private',
        defaultBranch: 'main',
        accountBinding: binding.ok ? binding.bindingId : null,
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
    const norm = normalizeForgeRepo(repoInput);
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) {
      upsertRepo({ repoKey: norm.repoKey, recencyScore: weight }, { now: atMs });
      return getRepo(norm.repoKey, { atMs });
    }
    const decayed = computeDecayedScore(row.recency_score, row.last_activity_ms, atMs);
    const nextScore = Number((decayed + Math.max(0.1, Number(weight || 1))).toFixed(4));
    db.prepare('UPDATE repos SET recency_score = ?, last_activity_ms = ?, updated_at = ? WHERE repo_key = ?')
      .run(nextScore, atMs, new Date(atMs).toISOString(), norm.repoKey);
    return getRepo(norm.repoKey, { atMs });
  }

  function pinRepo(repoInput, { atMs = nowMs() } = {}) {
    const norm = normalizeForgeRepo(repoInput);
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) {
      return upsertRepo({ repoKey: norm.repoKey, pinned: true }, { now: atMs });
    }
    const doc = JSON.parse(String(row.doc_json));
    doc.pinned = true;
    doc.updatedAt = new Date(atMs).toISOString();
    db.prepare('UPDATE repos SET pinned = 1, doc_json = ?, updated_at = ? WHERE repo_key = ?')
      .run(JSON.stringify(doc), doc.updatedAt, norm.repoKey);
    return getRepo(norm.repoKey, { atMs });
  }

  function unpinRepo(repoInput, { atMs = nowMs() } = {}) {
    const norm = normalizeForgeRepo(repoInput);
    const row = db.prepare('SELECT * FROM repos WHERE repo_key = ?').get(norm.repoKey);
    if (!row) throw makeError('not-found', `Repository not found in working set: ${norm.repoKey}`);
    const doc = JSON.parse(String(row.doc_json));
    doc.pinned = false;
    doc.updatedAt = new Date(atMs).toISOString();
    db.prepare('UPDATE repos SET pinned = 0, doc_json = ?, updated_at = ? WHERE repo_key = ?')
      .run(JSON.stringify(doc), doc.updatedAt, norm.repoKey);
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
    if (!input || typeof input !== 'object') throw makeError('invalid-input', 'Project definition must be an object');
    const projectId = typeof input.projectId === 'string' && /^[a-z0-9][a-z0-9._:-]{0,127}$/iu.test(input.projectId.trim())
      ? input.projectId.trim()
      : null;
    if (!projectId) throw makeError('invalid-input', `Invalid projectId: "${String(input.projectId)}"`);
    const name = typeof input.name === 'string' && input.name.trim() ? input.name.trim() : projectId;

    const existingRow = db.prepare('SELECT * FROM projects WHERE project_id = ?').get(projectId);
    const existingDoc = existingRow ? JSON.parse(String(existingRow.doc_json)) : {};

    const reposList = [];
    const repoVisByKey = new Map();
    for (const entry of (Array.isArray(input.repos) ? input.repos : (existingDoc.repos || []))) {
      const norm = normalizeForgeRepo(entry.repoKey || entry.repo || entry);
      const role = typeof entry.role === 'string' && ALLOWED_REPO_ROLES.has(entry.role.trim()) ? entry.role.trim() : 'library';
      const stored = getRepo(norm.repoKey, { atMs });
      const visibility = entry.visibility || stored?.visibility || 'private';
      repoVisByKey.set(norm.repoKey, visibility);
      reposList.push({
        ...entry,
        repoKey: norm.repoKey,
        forgeKind: norm.forgeKind,
        role,
        locus: entry.locus || stored?.locus || 'worktree-root',
        visibility,
      });
    }

    // Validate public-vs-private isolation on directional cross-repo links!
    const links = [];
    for (const lnk of (Array.isArray(input.links) ? input.links : (existingDoc.links || []))) {
      const fromNorm = normalizeForgeRepo(lnk.fromRepoKey || lnk.from);
      const toNorm = normalizeForgeRepo(lnk.toRepoKey || lnk.to);
      const srcVis = lnk.fromVisibility || repoVisByKey.get(fromNorm.repoKey) || getRepo(fromNorm.repoKey)?.visibility || 'private';
      const dstVis = lnk.toVisibility || repoVisByKey.get(toNorm.repoKey) || getRepo(toNorm.repoKey)?.visibility || 'private';
      const visCheck = checkCrossRepoLinkVisibility({ sourceVisibility: srcVis, targetVisibility: dstVis });
      if (!visCheck.allowed) {
        throw makeError('visibility-violation', `Project "${projectId}" link ${fromNorm.repoKey} -> ${toNorm.repoKey} rejected: ${visCheck.reason}`);
      }
      links.push({
        ...lnk,
        fromRepoKey: fromNorm.repoKey,
        toRepoKey: toNorm.repoKey,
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

    db.prepare(`
      INSERT INTO projects (project_id, name, doc_json, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(project_id) DO UPDATE SET
        name = excluded.name,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(projectId, name, JSON.stringify(merged), updatedAt);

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

  function savePrDoc(prDoc, { threadId = null } = {}) {
    const existing = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(prDoc.prId);
    const prevDoc = existing ? JSON.parse(String(existing.doc_json)) : {};
    const effectiveThreadId = threadId ?? prevDoc.threadId ?? existing?.thread_id ?? null;
    const merged = deepMergePreservingUnknown(prevDoc, {
      ...prDoc,
      schemaVersion: FORGE_SCHEMA_VERSION,
      threadId: effectiveThreadId,
    });
    // Always replace arrays that represent authoritative normalized state (checks, threads, reviews).
    if (Array.isArray(prDoc.checks)) merged.checks = prDoc.checks;
    if (Array.isArray(prDoc.threads)) merged.threads = prDoc.threads;
    if (Array.isArray(prDoc.reviews)) merged.reviews = prDoc.reviews;
    merged.unresolvedThreadCount = (merged.threads || []).filter(t => !t.resolved).length;
    merged.unresolvedBlockingCount = (merged.threads || []).filter(t => !t.resolved && t.blocking).length;

    db.prepare(`
      INSERT INTO prs (pr_id, repo_key, forge_kind, number, state, thread_id, doc_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(pr_id) DO UPDATE SET
        state = excluded.state,
        thread_id = excluded.thread_id,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(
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
    if (!threadId) return null;
    const existing = db.prepare('SELECT * FROM pr_claims WHERE pr_id = ?').get(prId);
    if (existing) {
      return {
        claimId: existing.claim_id,
        prId: existing.pr_id,
        repoKey: existing.repo_key,
        ownerKind: existing.owner_kind,
        ownerId: existing.owner_id,
        status: existing.status,
        createdAt: existing.created_at,
        settledAt: existing.settled_at,
        settledReason: existing.settled_reason,
      };
    }
    const claimId = `claim-pr-${randomUUID().slice(0, 12)}`;
    const createdAt = currentIso();
    db.prepare(`
      INSERT INTO pr_claims (claim_id, pr_id, repo_key, owner_kind, owner_id, status, created_at)
      VALUES (?, ?, ?, 'thread', ?, 'active', ?)
    `).run(claimId, prId, repoKey, threadId, createdAt);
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

  function settleThreadPrClaim(prId, reason) {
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
    db.prepare("UPDATE pr_claims SET status = 'settled', settled_at = ?, settled_reason = ? WHERE pr_id = ?")
      .run(settledAt, reason, prId);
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

  function getPrClaim(prId) {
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
  } = {}) {
    if (typeof title !== 'string' || !title.trim()) throw makeError('invalid-input', 'prs.open requires a non-empty title');
    const safeHead = assertValidBranchName(headRef, 'headRef');
    const resolved = resolveRepo(repo);
    const desc = resolved.descriptor;
    const safeBase = assertValidBranchName(baseRef || desc.defaultBranch || 'main', 'baseRef');

    // Enforce public-vs-private cross-link isolation before creating any PR on a public forge!
    for (const linked of (Array.isArray(linkedRepoKeys) ? linkedRepoKeys : [])) {
      const target = resolveRepo(linked).descriptor;
      const check = checkCrossRepoLinkVisibility({
        sourceVisibility: desc.visibility || 'private',
        targetVisibility: target.visibility || 'private',
      });
      if (!check.allowed) {
        throw makeError('visibility-violation', `Refusing to open PR on "${desc.repoKey}" linking to "${target.repoKey}": ${check.reason}`);
      }
    }

    const effectiveProfile = normalizePrProfile(prProfile || desc.prProfile || {});
    let prDoc;
    if (adapterRegistry) {
      const adapter = adapterRegistry.getAdapter(desc);
      prDoc = await adapter.openPr(desc, {
        title: title.trim(),
        body: String(body || ''),
        headRef: safeHead,
        baseRef: safeBase,
        draft: Boolean(draft),
        explicitBinding: explicitBinding || desc.accountBinding || null,
        prProfile: effectiveProfile,
      });
    } else {
      // Pure local/offline prototype mode when no remote forge adapter is attached.
      const nextNum = Number.isInteger(number) && number >= 1
        ? number
        : ((db.prepare('SELECT COALESCE(MAX(number), 0) AS m FROM prs WHERE repo_key = ?').get(desc.repoKey)?.m || 0) + 1);
      const idInfo = normalizePrId(desc, nextNum);
      prDoc = {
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
        url: `${desc.cloneUrl.replace(/\.git$/u, '')}/pull/${nextNum}`,
        mergeable: true,
        reviewDecision: 'REVIEW_REQUIRED',
        checks: [],
        threads: [],
        reviews: [],
        unresolvedThreadCount: 0,
        unresolvedBlockingCount: 0,
        prProfile: effectiveProfile,
        updatedAt: currentIso(),
      };
    }

    const saved = savePrDoc(prDoc, { threadId });
    const claim = ensureThreadPrClaim(saved.prId, saved.repoKey, threadId);
    touchRepoActivity(desc.repoKey, { weight: 2 });
    const ev = emitPrEvent(saved.prId, 'pr.opened', { number: saved.number, headSha: saved.headSha, threadId });
    return { pr: saved, claim, cursor: ev.cursor };
  }

  async function updatePr({ prId, title, body, state, baseRef, headSha, checks, explicitBinding = null } = {}) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const current = JSON.parse(String(row.doc_json));
    const desc = resolveRepo(current.repoKey).descriptor;

    let updated;
    if (adapterRegistry && (title !== undefined || body !== undefined || state !== undefined || baseRef !== undefined)) {
      const adapter = adapterRegistry.getAdapter(desc);
      const remote = await adapter.updatePr(desc, parsed.number, {
        title,
        body,
        state,
        baseRef,
        explicitBinding: explicitBinding || desc.accountBinding || null,
        prProfile: current.prProfile,
      });
      updated = savePrDoc({
        ...current,
        ...remote,
        checks: checks !== undefined ? checks : current.checks,
        threads: current.threads,
        reviews: current.reviews,
      }, { threadId: current.threadId });
    } else {
      updated = savePrDoc({
        ...current,
        ...(title !== undefined ? { title: String(title) } : {}),
        ...(body !== undefined ? { body: String(body) } : {}),
        ...(state !== undefined ? { state: String(state), merged: state === 'merged' } : {}),
        ...(baseRef !== undefined ? { baseRef: assertValidBranchName(baseRef, 'baseRef') } : {}),
        ...(headSha !== undefined ? { headSha: String(headSha) } : {}),
        ...(checks !== undefined ? { checks } : {}),
        updatedAt: currentIso(),
      }, { threadId: current.threadId });
    }

    let settledClaim = null;
    if (updated.state === 'closed' || updated.state === 'merged') {
      settledClaim = settleThreadPrClaim(updated.prId, updated.state === 'merged' ? 'pr-merged' : 'pr-closed');
    }
    const evType = updated.state === 'closed' ? 'pr.closed' : (checks !== undefined ? 'checks_changed' : 'pr.updated');
    const ev = emitPrEvent(updated.prId, evType, { state: updated.state, headSha: updated.headSha });
    return { pr: updated, claim: settledClaim || getPrClaim(updated.prId), cursor: ev.cursor };
  }

  // Strictly read-only inspection (never triggers forge writes or claim mutations).
  async function getPr(prId, { refresh = false, explicitBinding = null } = {}) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    const localDoc = row ? JSON.parse(String(row.doc_json)) : null;

    if (!refresh) {
      if (!localDoc) return null;
      return { pr: localDoc, claim: getPrClaim(parsed.prId) };
    }
    if (!adapterRegistry) {
      if (!localDoc) return null;
      return { pr: localDoc, claim: getPrClaim(parsed.prId) };
    }
    const desc = resolveRepo(parsed.repoKey).descriptor;
    const adapter = adapterRegistry.getAdapter(desc);
    const remote = await adapter.getPr(desc, parsed.number, {
      explicitBinding: explicitBinding || desc.accountBinding || null,
      prProfile: localDoc?.prProfile || desc.prProfile || {},
    });
    const saved = savePrDoc(remote, { threadId: localDoc?.threadId || null });
    // Read-only refresh reports current state cleanly; emit change event if head/state/threads changed.
    if (!localDoc || localDoc.state !== saved.state || localDoc.headSha !== saved.headSha || localDoc.unresolvedThreadCount !== saved.unresolvedThreadCount || (localDoc.reviews || []).length !== (saved.reviews || []).length) {
      const evType = saved.merged ? 'pr.merged' : (saved.state === 'closed' ? 'pr.closed' : 'review_changed');
      emitPrEvent(saved.prId, evType, { state: saved.state, headSha: saved.headSha, reviewDecision: saved.reviewDecision });
    }
    return { pr: saved, claim: getPrClaim(parsed.prId) };
  }

  function listPrs({ repoKey = null, forgeKind = null, state = null, threadId = null, limit = 50 } = {}) {
    const clauses = [];
    const params = [];
    if (repoKey) {
      const norm = normalizeForgeRepo(repoKey);
      clauses.push('repo_key = ?');
      params.push(norm.repoKey);
    }
    if (forgeKind) { clauses.push('forge_kind = ?'); params.push(String(forgeKind).toLowerCase()); }
    if (state) { clauses.push('state = ?'); params.push(String(state).toLowerCase()); }
    if (threadId) { clauses.push('thread_id = ?'); params.push(String(threadId)); }
    const sql = `SELECT * FROM prs${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY updated_at DESC LIMIT ?`;
    params.push(Math.max(1, Number(limit || 50)));
    return db.prepare(sql).all(...params).map(r => {
      const pr = JSON.parse(String(r.doc_json));
      return { ...pr, claim: getPrClaim(pr.prId) };
    });
  }

  function listPrThreads(prId) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const pr = JSON.parse(String(row.doc_json));
    return pr.threads || [];
  }

  async function replyToPrThread({ prId, threadId = null, body, author = 'agent', isBot = false, path = null, line = null, blocking = false, explicitBinding = null } = {}) {
    if (typeof body !== 'string' || !body.trim()) throw makeError('invalid-input', 'prs.reply requires non-empty body');
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const pr = JSON.parse(String(row.doc_json));
    const desc = resolveRepo(pr.repoKey).descriptor;

    let remoteReply = null;
    if (adapterRegistry) {
      const adapter = adapterRegistry.getAdapter(desc);
      remoteReply = await adapter.replyToThread(desc, parsed.number, {
        threadId,
        body: body.trim(),
        explicitBinding: explicitBinding || desc.accountBinding || null,
      });
    }

    const threads = [...(pr.threads || [])];
    const comment = {
      commentId: remoteReply?.commentId || `c-${randomUUID().slice(0, 8)}`,
      author: String(author || 'agent'),
      authorKind: classifyParticipantKind(author, isBot === true),
      body: body.trim(),
      createdAt: remoteReply?.createdAt || currentIso(),
    };

    let targetThread = threadId ? threads.find(t => t.threadId === threadId) : null;
    if (!targetThread) {
      const newTid = threadId || remoteReply?.threadId || `thr-${randomUUID().slice(0, 8)}`;
      targetThread = {
        threadId: newTid,
        kind: path ? 'inline' : 'discussion',
        resolved: false,
        rawStatus: 'active',
        path: path || null,
        line: Number.isInteger(line) ? line : null,
        blocking: Boolean(blocking),
        comments: [],
      };
      threads.push(targetThread);
    }
    targetThread.comments.push(comment);

    const saved = savePrDoc({ ...pr, threads, updatedAt: currentIso() }, { threadId: pr.threadId });
    const ev = emitPrEvent(saved.prId, 'commented', { threadId: targetThread.threadId, commentId: comment.commentId, author: comment.author, authorKind: comment.authorKind });
    return { pr: saved, thread: targetThread, comment, cursor: ev.cursor };
  }

  async function resolvePrThread({ prId, threadId, resolved = true, explicitBinding = null } = {}) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const pr = JSON.parse(String(row.doc_json));
    const desc = resolveRepo(pr.repoKey).descriptor;

    const threads = [...(pr.threads || [])];
    const target = threads.find(t => t.threadId === threadId);
    if (!target) throw makeError('not-found', `Thread "${threadId}" not found on ${parsed.prId}`);

    if (adapterRegistry) {
      const adapter = adapterRegistry.getAdapter(desc);
      await adapter.resolveThread(desc, parsed.number, {
        threadId,
        resolved: Boolean(resolved),
        explicitBinding: explicitBinding || desc.accountBinding || null,
      });
    }

    target.resolved = Boolean(resolved);
    target.rawStatus = resolved ? 'resolved' : 'active';
    const saved = savePrDoc({ ...pr, threads, updatedAt: currentIso() }, { threadId: pr.threadId });
    const ev = emitPrEvent(saved.prId, resolved ? 'thread.resolved' : 'thread.unresolved', { threadId, resolved: Boolean(resolved) });
    return { pr: saved, thread: target, cursor: ev.cursor };
  }

  async function submitPrReview({ prId, reviewer, verdict, body = '', comments = [], isBot = false, explicitBinding = null } = {}) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const pr = JSON.parse(String(row.doc_json));
    const cleanReviewer = String(reviewer || '').trim();
    if (!cleanReviewer) throw makeError('invalid-input', 'prs.review requires reviewer identity');

    const normVerdict = String(verdict || '').trim().toLowerCase();
    if (!['approve', 'comment', 'request-changes'].includes(normVerdict)) {
      throw makeError('invalid-input', `Invalid review verdict "${verdict}" (expected approve|comment|request-changes)`);
    }
    // Enforce no self-approval unconditionally across every forge & repo profile!
    if (normVerdict === 'approve' && cleanReviewer.toLowerCase() === String(pr.author || '').trim().toLowerCase()) {
      throw makeError('self-approval-forbidden', `Reviewer "${cleanReviewer}" cannot self-approve their own PR ${parsed.prId}`);
    }

    const desc = resolveRepo(pr.repoKey).descriptor;
    let remoteRev = null;
    if (adapterRegistry) {
      const adapter = adapterRegistry.getAdapter(desc);
      remoteRev = await adapter.submitReview(desc, parsed.number, {
        verdict: normVerdict,
        body: String(body || ''),
        comments: Array.isArray(comments) ? comments : [],
        explicitBinding: explicitBinding || desc.accountBinding || null,
      });
    }

    const review = {
      reviewId: remoteRev?.reviewId || `rev-${randomUUID().slice(0, 8)}`,
      author: cleanReviewer,
      authorKind: classifyParticipantKind(cleanReviewer, isBot === true),
      verdict: normVerdict,
      commitSha: pr.headSha || null,
      body: String(body || ''),
      submittedAt: remoteRev?.submittedAt || currentIso(),
    };
    const reviews = [...(pr.reviews || []), review];
    const threads = [...(pr.threads || [])];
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
          author: cleanReviewer,
          authorKind: review.authorKind,
          body: ic.body.trim(),
          createdAt: review.submittedAt,
        }],
      });
    }

    const hasRequestChanges = reviews.some(r => r.verdict === 'request-changes');
    const hasApproval = reviews.some(r => r.verdict === 'approve');
    const reviewDecision = hasRequestChanges ? 'CHANGES_REQUESTED' : (hasApproval ? 'APPROVED' : 'REVIEW_REQUIRED');
    const saved = savePrDoc({ ...pr, reviews, threads, reviewDecision, updatedAt: currentIso() }, { threadId: pr.threadId });
    const evType = normVerdict === 'approve' ? 'approved' : 'review_changed';
    const ev = emitPrEvent(saved.prId, evType, { reviewId: review.reviewId, reviewer: cleanReviewer, verdict: normVerdict, reviewDecision });
    return { pr: saved, review, cursor: ev.cursor };
  }

  /**
   * Centralized, cursor-based coalesced PR event waiter (`prs.wait`):
   * - Returns immediately when any persisted event with `cursor > sinceCursor` matches `until`.
   * - Otherwise coalesces concurrent upstream refresh polls per `prId` across all waiting sessions
   *   so N watchers generate at most ONE upstream forge request per poll window!
   */
  async function waitForPrEvents({
    prId,
    sinceCursor = 0,
    until = ['any'],
    timeoutMs = 5000,
    pollIntervalMs = 250,
    refreshFn = null,
  } = {}) {
    const parsed = parsePrId(prId);
    const minCursor = Number.isInteger(Number(sinceCursor)) && Number(sinceCursor) >= 0 ? Number(sinceCursor) : 0;
    const untilList = (Array.isArray(until) ? until : String(until || 'any').split(','))
      .map(s => String(s).trim().toLowerCase())
      .filter(Boolean);
    const matchesEvent = (ev) => untilList.includes('any') || untilList.includes(String(ev.eventType).toLowerCase());

    const queryPending = () => db.prepare(
      'SELECT cursor, pr_id, event_type, payload_json, created_at FROM pr_events WHERE pr_id = ? AND cursor > ? ORDER BY cursor ASC',
    ).all(parsed.prId, minCursor).map(r => ({
      cursor: Number(r.cursor),
      prId: r.pr_id,
      eventType: r.event_type,
      payload: JSON.parse(String(r.payload_json)),
      createdAt: r.created_at,
    })).filter(matchesEvent);

    const immediate = queryPending();
    if (immediate.length > 0) {
      return {
        prId: parsed.prId,
        timedOut: false,
        cursor: immediate[immediate.length - 1].cursor,
        events: immediate,
      };
    }

    const doCoalescedRefresh = () => {
      if (inFlightPolls.has(parsed.prId)) return inFlightPolls.get(parsed.prId);
      const p = (async () => {
        if (typeof refreshFn === 'function') {
          await refreshFn(parsed.prId);
        } else if (adapterRegistry) {
          await getPr(parsed.prId, { refresh: true });
        }
      })().finally(() => {
        inFlightPolls.delete(parsed.prId);
      });
      inFlightPolls.set(parsed.prId, p);
      return p;
    };

    return await new Promise((resolveWait) => {
      let settled = false;
      let pollTimer = null;
      let timeoutTimer = null;
      const cleanup = () => {
        if (pollTimer) clearInterval(pollTimer);
        if (timeoutTimer) clearTimeout(timeoutTimer);
        const set = waitListeners.get(parsed.prId);
        if (set) {
          set.delete(onLiveEvent);
          if (set.size === 0) waitListeners.delete(parsed.prId);
        }
      };
      const finish = (events, timedOut) => {
        if (settled) return;
        settled = true;
        cleanup();
        const latestCursor = events.length > 0
          ? events[events.length - 1].cursor
          : Number(db.prepare('SELECT COALESCE(MAX(cursor), 0) AS c FROM pr_events WHERE pr_id = ?').get(parsed.prId)?.c || minCursor);
        resolveWait({ prId: parsed.prId, timedOut, cursor: latestCursor, events });
      };
      const onLiveEvent = (ev) => {
        if (ev.cursor > minCursor && matchesEvent(ev)) {
          finish([ev], false);
        }
      };

      if (!waitListeners.has(parsed.prId)) waitListeners.set(parsed.prId, new Set());
      waitListeners.get(parsed.prId).add(onLiveEvent);

      if (typeof refreshFn === 'function' || adapterRegistry) {
        const triggerPoll = () => {
          doCoalescedRefresh().then(() => {
            if (settled) return;
            const found = queryPending();
            if (found.length > 0) finish(found, false);
          }).catch(() => {});
        };
        triggerPoll();
        pollTimer = setInterval(triggerPoll, Math.max(50, Number(pollIntervalMs || 250)));
        pollTimer.unref();
      }

      timeoutTimer = setTimeout(() => {
        const finalEvents = queryPending();
        finish(finalEvents, finalEvents.length === 0);
      }, Math.max(10, Number(timeoutMs || 5000)));
      timeoutTimer.unref();
    });
  }

  /**
   * Policy-gated PR merge (`prs.merge`):
   * - Honors normalized `prProfile` merge gates (`self-merge`, `consent-gated`, `human-only`).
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
  } = {}) {
    const parsed = parsePrId(prId);
    const row = db.prepare('SELECT * FROM prs WHERE pr_id = ?').get(parsed.prId);
    if (!row) throw makeError('not-found', `PR not found: ${parsed.prId}`);
    const pr = JSON.parse(String(row.doc_json));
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

    const profile = normalizePrProfile(pr.prProfile || {});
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
    const checksByName = new Map((pr.checks || []).map(c => [c.name, c]));
    for (const reqName of (profile.requiredChecks || [])) {
      const found = checksByName.get(reqName);
      if (!found || found.status !== 'success') {
        throw makeError('merge-blocked', `Required CI check "${reqName}" is not passing on ${parsed.prId} (status=${found?.status || 'missing'})`);
      }
    }
    for (const chk of (pr.checks || [])) {
      if (chk.required && chk.status !== 'success') {
        throw makeError('merge-blocked', `Required CI check "${chk.name}" is not passing on ${parsed.prId} (status=${chk.status})`);
      }
    }

    // 3. Unresolved blocking review threads gate
    if (profile.requireZeroBlockingThreads && pr.unresolvedBlockingCount > 0) {
      throw makeError('merge-blocked', `PR ${parsed.prId} has ${pr.unresolvedBlockingCount} unresolved blocking review thread(s)`);
    }

    // 4. Review approvals / changes-requested gate
    if (pr.reviewDecision === 'CHANGES_REQUESTED') {
      throw makeError('merge-blocked', `PR ${parsed.prId} has active CHANGES_REQUESTED review verdict`);
    }
    const nonAuthorApprovals = new Set(
      (pr.reviews || [])
        .filter(r => r.verdict === 'approve' && String(r.author || '').toLowerCase() !== String(pr.author || '').toLowerCase())
        .map(r => String(r.author).toLowerCase()),
    ).size;
    if (profile.requiredApprovals > 0 && nonAuthorApprovals < profile.requiredApprovals) {
      throw makeError('merge-blocked', `PR ${parsed.prId} requires ${profile.requiredApprovals} approval(s), found ${nonAuthorApprovals}`);
    }

    const desc = resolveRepo(pr.repoKey).descriptor;
    let mergeResult = { merged: true, sha: pr.headSha || null, message: 'merged' };
    if (adapterRegistry) {
      const adapter = adapterRegistry.getAdapter(desc);
      mergeResult = await adapter.mergePr(desc, parsed.number, {
        method: chosenMethod,
        commitTitle: commitTitle || `${pr.title} (#${pr.number})`,
        expectedHeadSha: expectedHeadSha || pr.headSha || null,
        explicitBinding: explicitBinding || desc.accountBinding || null,
      });
    }
    if (!mergeResult?.merged) {
      throw makeError('merge-failed', `Forge did not confirm merge for ${parsed.prId}: ${mergeResult?.message || 'unconfirmed'}`);
    }

    const saved = savePrDoc({
      ...pr,
      state: 'merged',
      merged: true,
      mergeSha: mergeResult.sha || pr.headSha || null,
      mergedBy: String(actor || 'agent'),
      mergedAt: currentIso(),
      updatedAt: currentIso(),
    }, { threadId: pr.threadId });
    const settledClaim = settleThreadPrClaim(saved.prId, 'pr-merged');
    touchRepoActivity(desc.repoKey, { weight: 3 });
    const ev = emitPrEvent(saved.prId, 'pr.merged', {
      mergeSha: saved.mergeSha,
      mergedBy: saved.mergedBy,
      claimSettled: Boolean(settledClaim),
    });
    return {
      merged: true,
      pr: saved,
      claim: settledClaim,
      cursor: ev.cursor,
    };
  }

  function close() {
    db.close();
  }

  return {
    schemaVersion: FORGE_SCHEMA_VERSION,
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
    updatePr,
    getPr,
    listPrs,
    listPrThreads,
    replyToPrThread,
    resolvePrThread,
    submitPrReview,
    waitForPrEvents,
    mergePr,
    getPrClaim,
    listPrClaims,
    close,
  };
}
