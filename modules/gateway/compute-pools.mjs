import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname } from 'node:path';
import { StateStoreError } from './state-store.mjs';

let cachedDatabaseSync = null;
function loadDatabaseSync() {
  if (!cachedDatabaseSync) {
    const req = createRequire(import.meta.url);
    const mod = req('node:sqlite');
    if (typeof mod?.DatabaseSync !== 'function') {
      throw new StateStoreError('sqlite-unavailable', 'node:sqlite DatabaseSync is unavailable in this Node.js runtime');
    }
    cachedDatabaseSync = mod.DatabaseSync;
  }
  return cachedDatabaseSync;
}

// Phase 8.3: Tiered Compute Provisioning & Managed Container/Codespace Reuse Pools.
// - Tier A (Autonomous): 1-call repo worktrees and declared OCI container templates (zero prompts).
// - Tier B (Quota / Permission-Gated): cloud Linux dev-environment drivers with quota & grant checks
//   (surfacing a Steering Card when quota or operator grant is exhausted).
// - Tier C (Guided Programmatic Wrapper): interactive cloud VMs recording durable creation intent,
//   budget, expiry, and provider correlation in Gateway BEFORE calling billable providers, with
//   crash-before-handle reconciliation (zero duplicate creates) and billing-exception surfacing.
// - Managed Reuse Pools (Containers & Codespaces):
//     1. Exclusive Commandeer (within compatible trust/data/credential scopes: stop prior processes &
//        fence prior handles; incompatible trust/data/credential scopes ALWAYS require fresh compute).
//     2. Shared Compute / Sub-Venue (disjoint scratch/config dirs, assigned endpoints, attributable
//        process lifetimes, per-operation Vault binding; blocks in-place exclusive upgrade while
//        siblings are attached, running, or hold unsettled dirty custody).

export const COMPUTE_POOL_SCHEMA_VERSION = 1;

const ALLOWED_TIERS = new Set(['A', 'B', 'C']);
const ALLOWED_ENGINES = new Set(['worktree', 'podman', 'docker', 'nerdctl', 'codespace', 'cloud-vm']);
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const SAFE_VAULT_BINDING_RE = /^[a-z0-9][a-z0-9._:/@-]{1,127}$/iu;
const RAW_SECRET_RE = /(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|bearer\s+\S+|basic\s+\S+)/iu;

function makeError(code, message, detail = null) {
  return new StateStoreError(code, message, detail ?? undefined);
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val.trim())) {
    throw makeError('invalid-input', `Invalid ${label}: "${String(val)}"`);
  }
  return val.trim();
}

function assertNonEmptyPrincipal(val, label = 'ownerId') {
  if (typeof val !== 'string' || !val.trim() || val.trim().length > 256 || /[\r\n\0]/u.test(val)) {
    throw makeError('invalid-input', `Invalid ${label}: expected non-empty principal string`);
  }
  return val.trim();
}

function assertSafeVaultBinding(val, label = 'accountBinding') {
  if (typeof val !== 'string' || !val.trim()) {
    throw makeError('invalid-input', `${label} must be a non-empty Aperture Vault binding reference`);
  }
  const trimmed = val.trim();
  if (RAW_SECRET_RE.test(trimmed) || trimmed.includes('..') || trimmed.includes('://') || !SAFE_VAULT_BINDING_RE.test(trimmed)) {
    throw makeError('invalid-input', `Invalid ${label}: expected Vault binding ID (e.g. vault:github/personal)`);
  }
  return trimmed;
}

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

export function isTrustScopeCompatible(instanceScopes, requestedScopes) {
  const instTrust = String(instanceScopes?.trustScope || 'default').trim().toLowerCase();
  const reqTrust = String(requestedScopes?.trustScope || 'default').trim().toLowerCase();
  const instData = String(instanceScopes?.dataScope || 'default').trim().toLowerCase();
  const reqData = String(requestedScopes?.dataScope || 'default').trim().toLowerCase();
  const instCred = String(instanceScopes?.credentialScope || 'default').trim().toLowerCase();
  const reqCred = String(requestedScopes?.credentialScope || 'default').trim().toLowerCase();
  return instTrust === reqTrust && instData === reqData && instCred === reqCred;
}

export function openComputePoolStore(dbPath = ':memory:', {
  nowMs = () => Date.now(),
  portRangeStart = 20_000,
  portRangeEnd = 29_999,
  onEvent = null,
} = {}) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    if (!existsSync(dbPath) && process.platform !== 'win32') {
      try { const fd = openSync(dbPath, 'wx', 0o600); closeSync(fd); } catch {}
    }
  }

  const DatabaseSync = loadDatabaseSync();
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

    CREATE TABLE IF NOT EXISTS compute_profiles (
      profile_id TEXT PRIMARY KEY,
      tier TEXT NOT NULL,
      driver TEXT NOT NULL,
      doc_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS compute_intents (
      intent_id TEXT PRIMARY KEY,
      idempotency_key TEXT UNIQUE,
      correlation_id TEXT NOT NULL UNIQUE,
      profile_id TEXT NOT NULL,
      tier TEXT NOT NULL,
      status TEXT NOT NULL,
      provider_handle TEXT,
      budget_usd REAL NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS compute_instances (
      instance_id TEXT PRIMARY KEY,
      profile_id TEXT,
      engine TEXT NOT NULL,
      trust_scope TEXT NOT NULL,
      data_scope TEXT NOT NULL,
      credential_scope TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'idle',
      incarnation INTEGER NOT NULL DEFAULT 1,
      status TEXT NOT NULL DEFAULT 'running',
      doc_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS compute_leases (
      lease_id TEXT PRIMARY KEY,
      instance_id TEXT NOT NULL,
      mode TEXT NOT NULL,
      owner_id TEXT NOT NULL,
      thread_id TEXT,
      idempotency_key TEXT UNIQUE,
      fence_token TEXT NOT NULL,
      incarnation INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      assigned_port INTEGER,
      scratch_dir TEXT,
      config_dir TEXT,
      account_binding TEXT,
      doc_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_compute_leases_inst ON compute_leases(instance_id, status);

    CREATE TABLE IF NOT EXISTS subvenue_custody (
      custody_id TEXT PRIMARY KEY,
      instance_id TEXT NOT NULL,
      lease_id TEXT,
      thread_id TEXT NOT NULL,
      repo_key TEXT,
      workspace_path TEXT NOT NULL,
      dirty_state TEXT NOT NULL DEFAULT 'clean',
      status TEXT NOT NULL DEFAULT 'active',
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_subvenue_custody_inst ON subvenue_custody(instance_id, status);
  `);

  if (dbPath !== ':memory:') {
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
  if (!existingVer) {
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(COMPUTE_POOL_SCHEMA_VERSION));
  } else if (Number(existingVer.value) > COMPUTE_POOL_SCHEMA_VERSION) {
    db.close();
    throw makeError('unsupported-schema', `Unsupported compute-pools schemaVersion ${existingVer.value}`);
  }

  function emit(type, detail = {}) {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  }

  // --- Profiles & Quotas ---

  function upsertProfile(input) {
    if (!isPlainObject(input)) throw makeError('invalid-input', 'Profile must be an object');
    const profileId = assertSafeId(input.profileId, 'profileId');
    const existing = db.prepare('SELECT doc_json FROM compute_profiles WHERE profile_id = ?').get(profileId);
    const prev = existing ? JSON.parse(String(existing.doc_json)) : {};
    const tier = String(input.tier || prev.tier || 'A').trim().toUpperCase();
    if (!ALLOWED_TIERS.has(tier)) throw makeError('invalid-input', `Invalid compute tier "${tier}" (expected A|B|C)`);
    const defaultEngine = tier === 'A' ? 'podman' : (tier === 'B' ? 'codespace' : 'cloud-vm');
    const engine = String(input.engine || prev.engine || defaultEngine).trim().toLowerCase();
    if (!ALLOWED_ENGINES.has(engine)) throw makeError('invalid-input', `Invalid compute engine "${engine}"`);
    const prevDriver = typeof prev.driver === 'string' && prev.driver.trim() ? prev.driver.trim() : null;
    const prevExplicitDriver = prevDriver && prevDriver !== prev.engine ? prevDriver : null;
    const driver = typeof input.driver === 'string' && input.driver.trim()
      ? input.driver.trim()
      : (prevExplicitDriver || engine);
    const nowIso = currentIso();
    const doc = deepMergePreservingUnknown(prev, {
      ...input,
      schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
      profileId,
      tier,
      engine,
      driver,
      trustScope: String(input.trustScope || prev.trustScope || 'default').trim().toLowerCase(),
      dataScope: String(input.dataScope || prev.dataScope || 'default').trim().toLowerCase(),
      credentialScope: String(input.credentialScope || prev.credentialScope || 'default').trim().toLowerCase(),
      quota: {
        maxActive: Number.isInteger(input.quota?.maxActive) ? input.quota.maxActive : (prev.quota?.maxActive ?? 4),
        budgetLimitUsd: Number.isFinite(Number(input.quota?.budgetLimitUsd)) ? Number(input.quota.budgetLimitUsd) : (prev.quota?.budgetLimitUsd ?? 100),
      },
      permissionGrant: input.permissionGrant !== undefined ? Boolean(input.permissionGrant) : Boolean(prev.permissionGrant ?? (tier === 'A')),
      cleanupPreauthorized: input.cleanupPreauthorized !== undefined ? Boolean(input.cleanupPreauthorized) : Boolean(prev.cleanupPreauthorized ?? false),
      updatedAt: nowIso,
    });
    db.prepare(`
      INSERT INTO compute_profiles (profile_id, tier, driver, doc_json, updated_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(profile_id) DO UPDATE SET
        tier = excluded.tier,
        driver = excluded.driver,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(profileId, tier, driver, JSON.stringify(doc), nowIso);
    return doc;
  }

  function getProfile(profileId) {
    const row = db.prepare('SELECT doc_json FROM compute_profiles WHERE profile_id = ?').get(assertSafeId(profileId, 'profileId'));
    return row ? JSON.parse(String(row.doc_json)) : null;
  }

  function listProfiles() {
    return db.prepare('SELECT doc_json FROM compute_profiles ORDER BY profile_id ASC').all().map(r => JSON.parse(String(r.doc_json)));
  }

  // --- Managed Compute Instances ---

  function registerInstance(input) {
    if (!isPlainObject(input)) throw makeError('invalid-input', 'Compute instance must be an object');
    const instanceId = assertSafeId(input.instanceId || `comp-${randomUUID().slice(0, 10)}`, 'instanceId');
    const existing = db.prepare('SELECT * FROM compute_instances WHERE instance_id = ?').get(instanceId);
    const prevDoc = existing ? JSON.parse(String(existing.doc_json)) : {};
    const engine = String(input.engine || existing?.engine || 'podman').trim().toLowerCase();
    if (!ALLOWED_ENGINES.has(engine)) throw makeError('invalid-input', `Invalid compute engine "${engine}"`);
    const trustScope = String(input.trustScope || existing?.trust_scope || 'default').trim().toLowerCase();
    const dataScope = String(input.dataScope || existing?.data_scope || 'default').trim().toLowerCase();
    const credentialScope = String(input.credentialScope || existing?.credential_scope || 'default').trim().toLowerCase();
    const profileId = input.profileId !== undefined ? (input.profileId || null) : (existing?.profile_id || prevDoc.profileId || null);

    // Reject immutable identity/scope mutation on an already-registered instance so doc_json & SQL columns never diverge!
    if (existing) {
      if (
        engine !== existing.engine
        || trustScope !== existing.trust_scope
        || dataScope !== existing.data_scope
        || credentialScope !== existing.credential_scope
        || (existing.profile_id && profileId && profileId !== existing.profile_id)
      ) {
        throw makeError(
          'conflict',
          `Cannot mutate immutable identity/scope (engine/profile/trustScope/dataScope/credentialScope) on existing compute instance "${instanceId}"`,
        );
      }
    }
    const nowIso = currentIso();

    const doc = deepMergePreservingUnknown(prevDoc, {
      ...input,
      schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
      instanceId,
      profileId: existing?.profile_id || profileId,
      engine: existing?.engine || engine,
      imageDigest: input.imageDigest || prevDoc.imageDigest || null,
      trustScope: existing?.trust_scope || trustScope,
      dataScope: existing?.data_scope || dataScope,
      credentialScope: existing?.credential_scope || credentialScope,
      mode: existing ? existing.mode : (input.mode || 'idle'),
      incarnation: existing ? Number(existing.incarnation) : 1,
      status: input.status || existing?.status || 'running',
      activeProcesses: Array.isArray(input.activeProcesses)
        ? [...new Set(input.activeProcesses.filter(p => Number.isInteger(p) && p > 0))]
        : (Array.isArray(prevDoc.activeProcesses) ? prevDoc.activeProcesses : []),
      updatedAt: nowIso,
    });
    db.prepare(`
      INSERT INTO compute_instances (instance_id, profile_id, engine, trust_scope, data_scope, credential_scope, mode, incarnation, status, doc_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(instance_id) DO UPDATE SET
        profile_id = excluded.profile_id,
        status = excluded.status,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(instanceId, doc.profileId, doc.engine, doc.trustScope, doc.dataScope, doc.credentialScope, doc.mode, doc.incarnation, doc.status, JSON.stringify(doc), nowIso);
    return doc;
  }

  function getInstance(instanceId) {
    const row = db.prepare('SELECT * FROM compute_instances WHERE instance_id = ?').get(assertSafeId(instanceId, 'instanceId'));
    if (!row) return null;
    const doc = JSON.parse(String(row.doc_json));
    return { ...doc, mode: row.mode, incarnation: Number(row.incarnation), status: row.status };
  }

  function listInstances({ engine = null, trustScope = null, status = null } = {}) {
    const clauses = [];
    const params = [];
    if (engine) { clauses.push('engine = ?'); params.push(String(engine).toLowerCase()); }
    if (trustScope) { clauses.push('trust_scope = ?'); params.push(String(trustScope).toLowerCase()); }
    if (status) { clauses.push('status = ?'); params.push(String(status).toLowerCase()); }
    const sql = `SELECT * FROM compute_instances${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY instance_id ASC`;
    return db.prepare(sql).all(...params).map(r => ({
      ...JSON.parse(String(r.doc_json)),
      mode: r.mode,
      incarnation: Number(r.incarnation),
      status: r.status,
    }));
  }

  function listIntents({ status = null, profileId = null } = {}) {
    const clauses = [];
    const params = [];
    if (status) { clauses.push('status = ?'); params.push(status); }
    if (profileId) { clauses.push('profile_id = ?'); params.push(profileId); }
    const sql = `SELECT doc_json FROM compute_intents${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY created_at ASC`;
    return db.prepare(sql).all(...params).map(r => JSON.parse(String(r.doc_json)));
  }

  function saveIntent(doc) {
    const nowIso = currentIso();
    const updated = { ...doc, updatedAt: nowIso };
    db.prepare(`
      INSERT INTO compute_intents (intent_id, idempotency_key, correlation_id, profile_id, tier, status, provider_handle, budget_usd, expires_at, doc_json, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(intent_id) DO UPDATE SET
        status = excluded.status,
        provider_handle = excluded.provider_handle,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(
      updated.intentId,
      updated.idempotencyKey || null,
      updated.correlationId,
      updated.profileId,
      updated.tier,
      updated.status,
      updated.providerHandle || null,
      Number(updated.budgetUsd || 0),
      updated.expiresAt,
      JSON.stringify(updated),
      updated.createdAt,
      nowIso,
    );
    return updated;
  }

  /**
   * Tiered Compute Provisioning (`A`, `B`, `C`):
   * - Tier A: 1-call autonomous creation (worktrees / declared OCI containers).
   * - Tier B: Quota & explicit permission-grant gate; surfaces Steering Card when exhausted;
   *   records pre-spend intent before calling billable cloud drivers.
   * - Tier C: Guided programmatic wrapper for high-friction interactive cloud VMs; ALWAYS records
   *   durable creation intent (`correlationId`, budget, expiry) BEFORE invoking any billable provider,
   *   returns irreducible interactive prompts when login/MFA is needed, and reconciles on retry!
   */
  const inFlightCreations = new Map(); // scopedIdemKey -> { profileId, trustScope, dataScope, credentialScope, promise }
  const inFlightResumes = new Map(); // `${actor}\0${intentId}` -> Promise<result>
  const liveCreateIntentCounts = new Map(); // intentId -> refCount while driver.create/resumeInteractive runs
  const inProcessReleasingLeases = new Set(); // leaseIds currently stopping PIDs in this process

  function acquireLiveIntentGuard(intentId) {
    liveCreateIntentCounts.set(intentId, (liveCreateIntentCounts.get(intentId) || 0) + 1);
  }
  function releaseLiveIntentGuard(intentId) {
    const next = (liveCreateIntentCounts.get(intentId) || 1) - 1;
    if (next <= 0) liveCreateIntentCounts.delete(intentId);
    else liveCreateIntentCounts.set(intentId, next);
  }
  function isLiveIntentGuarded(intentId) {
    return (liveCreateIntentCounts.get(intentId) || 0) > 0;
  }

  function saveIntentIfStatusIn(intent, allowedStatuses) {
    const allowed = Array.isArray(allowedStatuses) ? allowedStatuses : [allowedStatuses];
    const nowIso = currentIso();
    const doc = { ...intent, updatedAt: nowIso };
    const placeholders = allowed.map(() => '?').join(', ');
    const res = db.prepare(
      `UPDATE compute_intents SET status = ?, doc_json = ?, updated_at = ? WHERE intent_id = ? AND status IN (${placeholders})`,
    ).run(doc.status, JSON.stringify(doc), nowIso, doc.intentId, ...allowed);
    if (!res || Number(res.changes || 0) === 0) return null;
    return doc;
  }

  async function provisionCompute(opts = {}) {
    const profile = getProfile(opts.profileId);
    if (!profile) throw makeError('not-found', `Compute profile not found: ${opts.profileId}`);
    const safeActor = String(opts.actor || 'agent').trim() || 'agent';
    const rawIdemKey = opts.idempotencyKey ? String(opts.idempotencyKey).trim() : null;
    const scopedIdemKey = rawIdemKey ? `${safeActor}\0${rawIdemKey}` : null;
    const effTrust = String(opts.trustScope || profile.trustScope || 'default').trim().toLowerCase();
    const effData = String(opts.dataScope || profile.dataScope || 'default').trim().toLowerCase();
    const effCred = String(opts.credentialScope || profile.credentialScope || 'default').trim().toLowerCase();
    if (scopedIdemKey && inFlightCreations.has(scopedIdemKey)) {
      const inflight = inFlightCreations.get(scopedIdemKey);
      if (
        inflight.profileId !== profile.profileId
        || inflight.trustScope !== effTrust
        || inflight.dataScope !== effData
        || inflight.credentialScope !== effCred
      ) {
        throw makeError('conflict', `idempotencyKey "${rawIdemKey}" is already in flight with a different profile or trust/data/credential scope`);
      }
      const res = await inflight.promise;
      return { ...res, deduplicated: true };
    }
    const run = provisionComputeInternal(opts, profile, safeActor, rawIdemKey, scopedIdemKey);
    if (scopedIdemKey) {
      inFlightCreations.set(scopedIdemKey, {
        profileId: profile.profileId,
        trustScope: effTrust,
        dataScope: effData,
        credentialScope: effCred,
        promise: run,
      });
      try { return await run; } finally { inFlightCreations.delete(scopedIdemKey); }
    }
    return run;
  }

  function applyInteractiveResumeResult({ intent, resRes, profile, tier, effTrust, effData, effCred, providerMachineId = null }) {
    if (!resRes || typeof resRes !== 'object') return null;
    const explicitStatus = typeof resRes.status === 'string' ? resRes.status.trim().toLowerCase() : null;
    if (explicitStatus === 'awaiting-interactive') {
      const updated = saveIntent({
        ...intent,
        status: 'awaiting-interactive',
        providerHandle: resRes.providerHandle ?? intent.providerHandle ?? null,
        ...(providerMachineId || intent.providerMachineId ? { providerMachineId: providerMachineId || intent.providerMachineId } : {}),
        interactivePrompt: resRes.interactivePrompt || intent.interactivePrompt || 'Complete interactive sign-in / MFA to finish VM enrollment',
        resumeToken: resRes.resumeToken || intent.resumeToken,
      });
      return {
        status: 'awaiting-interactive',
        tier,
        intent: updated,
        interactivePrompt: updated.interactivePrompt,
        resumeToken: updated.resumeToken,
      };
    }
    const isReady = explicitStatus === 'ready' || explicitStatus === 'running'
      || (explicitStatus === null && Boolean(resRes.instanceId || resRes.providerHandle));
    if (!isReady) return null;
    const inst = registerInstance({
      instanceId: resRes.instanceId || `comp-${intent.correlationId}`,
      profileId: profile.profileId,
      engine: profile.engine,
      imageDigest: resRes.imageDigest || profile.imageDigest || null,
      trustScope: effTrust,
      dataScope: effData,
      credentialScope: effCred,
      status: 'running',
      providerHandle: resRes.providerHandle || resRes.instanceId || null,
      correlationId: intent.correlationId,
      metadata: {
        ...(resRes.metadata || {}),
        ...((providerMachineId || intent.providerMachineId) ? { providerMachineId: providerMachineId || intent.providerMachineId } : {}),
      },
    });
    const done = saveIntent({
      ...intent,
      status: 'ready',
      providerHandle: resRes.providerHandle || inst.instanceId,
      ...(providerMachineId || intent.providerMachineId ? { providerMachineId: providerMachineId || intent.providerMachineId } : {}),
      instanceId: inst.instanceId,
    });
    emit('compute.provisioned', { tier, profileId: profile.profileId, instanceId: inst.instanceId, intentId: done.intentId });
    return { status: 'ready', tier, intent: done, instance: inst };
  }

  async function provisionComputeInternal({
    profileId,
    idempotencyKey = null,
    resumeToken = null,
    estimatedCostUsd = 0,
    ttlSec = 3600,
    operatorGrant = false,
    driver = null,
    actor = 'agent',
    trustScope = null,
    dataScope = null,
    credentialScope = null,
  }, profile, safeActor, rawIdemKey, scopedIdemKey) {
    const tier = profile.tier;
    const effTrust = String(trustScope || profile.trustScope || 'default').trim().toLowerCase();
    const effData = String(dataScope || profile.dataScope || 'default').trim().toLowerCase();
    const effCred = String(credentialScope || profile.credentialScope || 'default').trim().toLowerCase();
    const driverMachineId = driver?.providerMachineId || null;

    // Resolve interactive continuation by resumeToken independently of whether an idempotencyKey was
    // supplied (rejecting conflicting token/key pairs so a continuation can never create a duplicate VM!).
    if (resumeToken) {
      const tokStr = String(resumeToken).trim();
      const matchingByToken = listIntents({ profileId: profile.profileId })
        .find(i => i.resumeToken === tokStr);
      if (!matchingByToken) {
        throw makeError('not-found', `Unknown compute resumeToken for profile "${profile.profileId}"`);
      }
      if (matchingByToken) {
        if (scopedIdemKey && matchingByToken.idempotencyKey && matchingByToken.idempotencyKey !== scopedIdemKey && matchingByToken.idempotencyKey !== rawIdemKey) {
          throw makeError('conflict', 'resumeToken conflicts with supplied idempotencyKey');
        }
        if (scopedIdemKey) {
          const otherByKey = db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(scopedIdemKey)
            || db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(rawIdemKey);
          if (otherByKey && JSON.parse(String(otherByKey.doc_json)).intentId !== matchingByToken.intentId) {
            throw makeError('conflict', 'idempotencyKey belongs to a different compute intent than resumeToken');
          }
        }
        if (matchingByToken.actor && matchingByToken.actor !== safeActor) {
          throw makeError('forbidden', 'resumeToken belongs to another principal');
        }
        if (
          (matchingByToken.trustScope && matchingByToken.trustScope !== effTrust)
          || (matchingByToken.dataScope && matchingByToken.dataScope !== effData)
          || (matchingByToken.credentialScope && matchingByToken.credentialScope !== effCred)
        ) {
          throw makeError('conflict', 'resumeToken scope does not match requested trust/data/credential scopes');
        }
        if (matchingByToken.status === 'ready') {
          return {
            status: 'ready',
            deduplicated: true,
            tier,
            intent: matchingByToken,
            instance: matchingByToken.instanceId ? getInstance(matchingByToken.instanceId) : null,
          };
        }
        if (matchingByToken.status !== 'awaiting-interactive') {
          throw makeError('conflict', `Compute intent "${matchingByToken.intentId}" is "${matchingByToken.status}" and can no longer be resumed`);
        }
        if (driver && typeof driver.resumeInteractive === 'function') {
          const resumeKey = `${safeActor}\0${matchingByToken.intentId}`;
          if (inFlightResumes.has(resumeKey)) {
            const shared = await inFlightResumes.get(resumeKey);
            return { ...shared, deduplicated: true };
          }
          const resumePromise = (async () => {
            acquireLiveIntentGuard(matchingByToken.intentId);
            let resRes;
            try {
              resRes = await driver.resumeInteractive({ intent: matchingByToken, resumeToken: tokStr, profile });
            } finally {
              releaseLiveIntentGuard(matchingByToken.intentId);
            }
            const handled = applyInteractiveResumeResult({
              intent: matchingByToken,
              resRes,
              profile,
              tier,
              effTrust,
              effData,
              effCred,
              providerMachineId: driverMachineId || matchingByToken.providerMachineId || null,
            });
            if (handled) return handled;
            return {
              status: 'awaiting-interactive',
              deduplicated: true,
              tier,
              intent: matchingByToken,
              interactivePrompt: matchingByToken.interactivePrompt,
              resumeToken: matchingByToken.resumeToken,
            };
          })().finally(() => { inFlightResumes.delete(resumeKey); });
          inFlightResumes.set(resumeKey, resumePromise);
          return await resumePromise;
        }
        return {
          status: 'awaiting-interactive',
          deduplicated: true,
          tier,
          intent: matchingByToken,
          interactivePrompt: matchingByToken.interactivePrompt,
          resumeToken: matchingByToken.resumeToken,
        };
      }
    }

    // Principal-scoped, scope-validated idempotency lookup BEFORE checking quota or spending!
    if (scopedIdemKey) {
      const existingRow = db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(scopedIdemKey)
        || db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(rawIdemKey);
      if (existingRow) {
        const existingIntent = JSON.parse(String(existingRow.doc_json));
        if (existingIntent.actor && existingIntent.actor !== safeActor) {
          throw makeError('forbidden', `idempotencyKey "${rawIdemKey}" belongs to another principal`);
        }
        if (
          existingIntent.profileId !== profile.profileId
          || (existingIntent.trustScope && existingIntent.trustScope !== effTrust)
          || (existingIntent.dataScope && existingIntent.dataScope !== effData)
          || (existingIntent.credentialScope && existingIntent.credentialScope !== effCred)
        ) {
          throw makeError('conflict', `idempotencyKey "${rawIdemKey}" was already used with a different profile or trust/data/credential scope`);
        }
        // Interactive continuation when caller supplies matching resumeToken + driver.resumeInteractive!
        if (
          existingIntent.status === 'awaiting-interactive'
          && resumeToken
          && existingIntent.resumeToken === String(resumeToken)
          && driver
          && typeof driver.resumeInteractive === 'function'
        ) {
          const resumeKey = `${safeActor}\0${existingIntent.intentId}`;
          if (inFlightResumes.has(resumeKey)) {
            const shared = await inFlightResumes.get(resumeKey);
            return { ...shared, deduplicated: true };
          }
          const resumePromise = (async () => {
            acquireLiveIntentGuard(existingIntent.intentId);
            let resRes;
            try {
              resRes = await driver.resumeInteractive({ intent: existingIntent, resumeToken: String(resumeToken), profile });
            } finally {
              releaseLiveIntentGuard(existingIntent.intentId);
            }
            const handled = applyInteractiveResumeResult({
              intent: existingIntent,
              resRes,
              profile,
              tier,
              effTrust,
              effData,
              effCred,
              providerMachineId: driverMachineId,
            });
            if (handled) return handled;
            return {
              status: 'awaiting-interactive',
              deduplicated: true,
              tier,
              intent: existingIntent,
              interactivePrompt: existingIntent.interactivePrompt,
              resumeToken: existingIntent.resumeToken,
            };
          })().finally(() => { inFlightResumes.delete(resumeKey); });
          inFlightResumes.set(resumeKey, resumePromise);
          return await resumePromise;
        }
        // Correlation-based reconciliation on retry for pending-create / awaiting-interactive intents!
        if (
          (existingIntent.status === 'pending-create' || existingIntent.status === 'awaiting-interactive')
          && driver
          && typeof driver.lookupByCorrelation === 'function'
        ) {
          acquireLiveIntentGuard(existingIntent.intentId);
          let found;
          try {
            found = await driver.lookupByCorrelation({ correlationId: existingIntent.correlationId, intent: existingIntent });
          } finally {
            releaseLiveIntentGuard(existingIntent.intentId);
          }
          if (found && found.exists !== false && found.state === 'running' && found.unused !== true) {
            const candidateInstanceId = found.instanceId || `comp-${existingIntent.correlationId}`;
            const adoptedProviderMachineId = existingIntent.providerMachineId || driverMachineId || null;
            // Atomically claim the still-provisional intent AND register the instance inside one SQLite TX so
            // retry adoption can NEVER overwrite a cleanup claim or leave an orphaned ready intent/instance!
            let done = null;
            let inst = null;
            db.exec('BEGIN IMMEDIATE');
            try {
              done = saveIntentIfStatusIn({
                ...existingIntent,
                status: 'ready',
                providerHandle: found.providerHandle || candidateInstanceId,
                ...(adoptedProviderMachineId ? { providerMachineId: adoptedProviderMachineId } : {}),
                instanceId: candidateInstanceId,
                reconciledAt: currentIso(),
              }, ['pending-create', 'awaiting-interactive']);
              if (done) {
                inst = registerInstance({
                  instanceId: candidateInstanceId,
                  profileId: profile.profileId,
                  engine: profile.engine,
                  imageDigest: found.imageDigest || profile.imageDigest || null,
                  trustScope: effTrust,
                  dataScope: effData,
                  credentialScope: effCred,
                  status: 'running',
                  providerHandle: found.providerHandle || found.instanceId,
                  correlationId: existingIntent.correlationId,
                  metadata: {
                    ...(found.metadata || {}),
                    ...(adoptedProviderMachineId ? { providerMachineId: adoptedProviderMachineId } : {}),
                  },
                });
              }
              db.exec('COMMIT');
            } catch (txErr) {
              db.exec('ROLLBACK');
              throw txErr;
            }
            if (done && inst) {
              return { status: 'ready', deduplicated: true, tier, intent: done, instance: inst };
            }
            const refreshedRow = db.prepare('SELECT doc_json FROM compute_intents WHERE intent_id = ?').get(existingIntent.intentId);
            if (refreshedRow) Object.assign(existingIntent, JSON.parse(String(refreshedRow.doc_json)));
          }
          if (!found || found.exists === false) {
            const isExpiredInteractive = existingIntent.status === 'awaiting-interactive' && Date.parse(existingIntent.expiresAt) <= nowMs();
            if (existingIntent.status !== 'awaiting-interactive' || isExpiredInteractive) {
              const marked = saveIntentIfStatusIn({ ...existingIntent, status: 'confirmed-absent' }, ['pending-create', 'awaiting-interactive']);
              if (marked) existingIntent.status = 'confirmed-absent';
            }
          }
        }
        // Allow retry creation ONLY after confirmed absence; otherwise replay the existing intent!
        if (existingIntent.status !== 'confirmed-absent') {
          return {
            status: existingIntent.status,
            deduplicated: true,
            tier,
            intent: existingIntent,
            instance: existingIntent.instanceId ? getInstance(existingIntent.instanceId) : null,
          };
        }
        // Clear old confirmed-absent idempotency key in BOTH SQL column and doc_json so the fresh creation attempt can safely own it.
        const clearedDoc = { ...existingIntent, idempotencyKey: null, updatedAt: currentIso() };
        db.prepare('UPDATE compute_intents SET idempotency_key = NULL, doc_json = ?, updated_at = ? WHERE intent_id = ?')
          .run(JSON.stringify(clearedDoc), clearedDoc.updatedAt, existingIntent.intentId);
      }
    }

    // Tier A: 1-call autonomous provisioning (requires a usable creation driver; persists idempotency key & providerMachineId!).
    if (tier === 'A') {
      if (!driver || typeof driver.create !== 'function') {
        throw makeError('driver-unavailable', `No compute driver supplied for Tier A profile "${profile.profileId}"`);
      }
      const intentId = `cint-${randomUUID().slice(0, 12)}`;
      const correlationId = `corr-${randomUUID().slice(0, 12)}`;
      const createdAt = currentIso();
      const expiresAt = new Date(nowMs() + Math.max(60, Number(ttlSec || 3600)) * 1000).toISOString();
      const preIntent = scopedIdemKey ? saveIntent({
        schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
        intentId,
        idempotencyKey: scopedIdemKey,
        correlationId,
        profileId: profile.profileId,
        tier: 'A',
        actor: safeActor,
        budgetUsd: 0,
        expiresAt,
        status: 'pending-create',
        providerHandle: null,
        ...(driverMachineId ? { providerMachineId: driverMachineId } : {}),
        instanceId: null,
        trustScope: effTrust,
        dataScope: effData,
        credentialScope: effCred,
        cleanupPreauthorized: Boolean(profile.cleanupPreauthorized),
        createdAt,
      }) : null;
      acquireLiveIntentGuard(intentId);
      let createdMeta;
      try {
        createdMeta = await driver.create({ profile, correlationId, trustScope: effTrust, dataScope: effData, credentialScope: effCred });
      } finally {
        releaseLiveIntentGuard(intentId);
      }
      if (!createdMeta || typeof createdMeta !== 'object' || (!createdMeta.instanceId && !createdMeta.providerHandle)) {
        throw makeError('driver-failed', `Tier A driver for "${profile.profileId}" returned neither instanceId nor providerHandle`);
      }
      const explicitTierAStatus = typeof createdMeta.status === 'string' ? createdMeta.status.trim().toLowerCase() : null;
      if (explicitTierAStatus && explicitTierAStatus !== 'running' && explicitTierAStatus !== 'ready') {
        throw makeError('driver-failed', `Tier A driver for "${profile.profileId}" returned non-ready status "${explicitTierAStatus}"`);
      }
      const instance = registerInstance({
        instanceId: createdMeta.instanceId || `tierA-${randomUUID().slice(0, 10)}`,
        profileId: profile.profileId,
        engine: profile.engine,
        imageDigest: createdMeta.imageDigest || profile.imageDigest || null,
        trustScope: effTrust,
        dataScope: effData,
        credentialScope: effCred,
        status: 'running',
        providerHandle: createdMeta.providerHandle || createdMeta.instanceId || null,
        correlationId,
        metadata: {
          ...(createdMeta.metadata || {}),
          ...(driverMachineId ? { providerMachineId: driverMachineId } : {}),
        },
      });
      if (preIntent) {
        saveIntent({
          ...preIntent,
          status: 'ready',
          providerHandle: createdMeta.providerHandle || instance.instanceId,
          ...(driverMachineId ? { providerMachineId: driverMachineId } : {}),
          instanceId: instance.instanceId,
        });
      }
      emit('compute.provisioned', { tier: 'A', profileId: profile.profileId, instanceId: instance.instanceId });
      return { status: 'ready', tier: 'A', instance };
    }

    // Tier B & C: Atomically enforce quota, budget (including unresolved intents & billing-exceptions),
    // and operator permission grant AND reserve the pre-spend intent inside BEGIN IMMEDIATE BEFORE calling driver!
    const maxActive = Number(profile.quota?.maxActive ?? 4);
    const budgetLimitUsd = Number(profile.quota?.budgetLimitUsd ?? 100);
    const rawCost = (estimatedCostUsd === undefined || estimatedCostUsd === null || estimatedCostUsd === '') ? 0 : Number(estimatedCostUsd);
    if (!Number.isFinite(rawCost) || rawCost < 0) {
      throw makeError('invalid-input', `Invalid estimatedCostUsd "${String(estimatedCostUsd)}": expected a finite non-negative number`);
    }
    const cost = rawCost;

    if (tier === 'B' && !profile.permissionGrant && operatorGrant !== true) {
      return {
        status: 'steering-required',
        tier: 'B',
        reason: 'permission-grant-required',
        steeringCard: {
          title: `Operator permission required for Tier B compute (${profile.profileId})`,
          profileId: profile.profileId,
          summary: `Profile "${profile.profileId}" has no active autonomous permissionGrant; approve grant to provision.`,
        },
      };
    }

    // Validate compute driver availability BEFORE reserving quota/budget so missing drivers never leak reservations!
    if (!driver || typeof driver.create !== 'function') {
      throw makeError('driver-unavailable', `No compute driver supplied for Tier ${tier} profile "${profile.profileId}"`);
    }

    const intentId = `cint-${randomUUID().slice(0, 12)}`;
    const correlationId = `corr-${randomUUID().slice(0, 12)}`;
    const createdAt = currentIso();
    const expiresAt = new Date(nowMs() + Math.max(60, Number(ttlSec || 3600)) * 1000).toISOString();
    let preIntent = null;
    let quotaBlocked = null;

    db.exec('BEGIN IMMEDIATE');
    try {
      const registeredActive = db.prepare(
        "SELECT COUNT(*) AS cnt FROM compute_instances WHERE profile_id = ? AND status IN ('running', 'starting', 'stopped')",
      ).get(profile.profileId)?.cnt || 0;
      // Count unresolved intents (including interrupted cleaning-up) without a registered instance as active reservations!
      const pendingReserved = db.prepare(
        "SELECT COUNT(*) AS cnt FROM compute_intents WHERE profile_id = ? AND status IN ('pending-create', 'awaiting-interactive', 'billing-exception', 'cleaning-up') AND (json_extract(doc_json, '$.instanceId') IS NULL)",
      ).get(profile.profileId)?.cnt || 0;
      const activeForProfile = registeredActive + pendingReserved;
      // Keep unresolved billing-exception and cleaning-up VMs counted against budget until confirmed deleted/absent!
      const spentUsd = db.prepare(
        "SELECT COALESCE(SUM(budget_usd), 0) AS total FROM compute_intents WHERE profile_id = ? AND status IN ('pending-create', 'awaiting-interactive', 'ready', 'billing-exception', 'cleaning-up')",
      ).get(profile.profileId)?.total || 0;

      if (activeForProfile >= maxActive || (spentUsd + cost) > budgetLimitUsd) {
        quotaBlocked = {
          status: 'steering-required',
          tier,
          reason: activeForProfile >= maxActive ? 'quota-exhausted' : 'budget-exhausted',
          steeringCard: {
            title: `Compute quota/budget exhausted for ${profile.profileId}`,
            profileId: profile.profileId,
            activeCount: activeForProfile,
            maxActive,
            spentUsd,
            budgetLimitUsd,
            summary: `Refusing billable Tier ${tier} creation: active=${activeForProfile}/${maxActive}, spend=$${spentUsd + cost}/$${budgetLimitUsd}.`,
          },
        };
      } else {
        preIntent = saveIntent({
          schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
          intentId,
          idempotencyKey: scopedIdemKey,
          correlationId,
          profileId: profile.profileId,
          tier,
          actor: safeActor,
          budgetUsd: cost,
          expiresAt,
          status: 'pending-create',
          providerHandle: null,
          ...(driverMachineId ? { providerMachineId: driverMachineId } : {}),
          instanceId: null,
          trustScope: effTrust,
          dataScope: effData,
          credentialScope: effCred,
          cleanupPreauthorized: Boolean(profile.cleanupPreauthorized),
          createdAt,
        });
      }
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      throw err;
    }

    if (quotaBlocked) return quotaBlocked;
    emit('compute.intent.recorded', { intentId, correlationId, tier, profileId: profile.profileId });

    // Invoke billable cloud provider AFTER intent is durably persisted (excluding live create from reconciliation)!
    acquireLiveIntentGuard(intentId);
    let createRes;
    try {
      createRes = await driver.create({
        intentId,
        correlationId,
        profile,
        budgetUsd: cost,
        expiresAt,
        trustScope: effTrust,
        dataScope: effData,
        credentialScope: effCred,
      });
    } finally {
      releaseLiveIntentGuard(intentId);
    }

    if (!createRes || typeof createRes !== 'object') {
      throw makeError('driver-failed', `Compute driver for "${profile.profileId}" returned empty creation response; provisional intent "${intentId}" remains reconcilable`);
    }

    if (createRes.status === 'awaiting-interactive') {
      const waiting = saveIntent({
        ...preIntent,
        status: 'awaiting-interactive',
        providerHandle: createRes.providerHandle || null,
        interactivePrompt: createRes.interactivePrompt || 'Complete interactive browser sign-in / MFA to finish VM enrollment',
        resumeToken: createRes.resumeToken || `rt-${randomUUID().slice(0, 10)}`,
      });
      return {
        status: 'awaiting-interactive',
        tier,
        intent: waiting,
        interactivePrompt: waiting.interactivePrompt,
        resumeToken: waiting.resumeToken,
      };
    }

    const explicitCreateStatus = typeof createRes.status === 'string' ? createRes.status.trim().toLowerCase() : null;
    if (explicitCreateStatus === 'failed' || explicitCreateStatus === 'error') {
      throw makeError('driver-failed', createRes.message || `Compute driver reported "${explicitCreateStatus}" for "${profile.profileId}"; provisional intent "${intentId}" remains reconcilable`);
    }
    if (explicitCreateStatus === 'starting' || explicitCreateStatus === 'pending' || explicitCreateStatus === 'provisioning' || explicitCreateStatus === 'pending-create') {
      const pending = saveIntent({
        ...preIntent,
        status: 'pending-create',
        providerHandle: createRes.providerHandle || createRes.instanceId || null,
      });
      return { status: 'pending-create', tier, intent: pending };
    }
    if (explicitCreateStatus !== null && explicitCreateStatus !== 'ready' && explicitCreateStatus !== 'running') {
      throw makeError('driver-failed', `Compute driver returned unrecognized creation status "${createRes.status}" for "${profile.profileId}"`);
    }
    if (!createRes.instanceId && !createRes.providerHandle) {
      throw makeError('driver-failed', `Compute driver for "${profile.profileId}" returned neither instanceId nor providerHandle; provisional intent "${intentId}" remains reconcilable`);
    }

    const instance = registerInstance({
      instanceId: createRes.instanceId || `comp-${randomUUID().slice(0, 10)}`,
      profileId: profile.profileId,
      engine: profile.engine,
      imageDigest: createRes.imageDigest || profile.imageDigest || null,
      trustScope: effTrust,
      dataScope: effData,
      credentialScope: effCred,
      status: 'running',
      providerHandle: createRes.providerHandle || null,
      correlationId,
      metadata: {
        ...(createRes.metadata || {}),
        ...(driverMachineId ? { providerMachineId: driverMachineId } : {}),
      },
    });
    const finalized = saveIntent({
      ...preIntent,
      status: 'ready',
      providerHandle: createRes?.providerHandle || instance.instanceId,
      instanceId: instance.instanceId,
    });
    emit('compute.provisioned', { tier, profileId: profile.profileId, instanceId: instance.instanceId, intentId });
    return { status: 'ready', tier, intent: finalized, instance };
  }

  /**
   * Crash-before-handle reconciliation for Tier B & C provisional intents:
   * - Queries provider by `correlationId` BEFORE retrying create -> ZERO duplicate billable VMs!
   * - Resumes healthy provisional VMs into Gateway inventory.
   * - Applies preauthorized cleanup to positively identified unused provisional VMs.
   * - Surfaces one actionable billing exception (noting stopped VM != zero-cost) when cleanup
   *   is not preauthorized or fails, never blocking Gateway startup!
   */
  async function reconcileProvisionalIntents({
    profileId = null,
    lookupByCorrelation,
    deleteProvisional = null,
  } = {}) {
    if (typeof lookupByCorrelation !== 'function') {
      throw makeError('invalid-input', 'reconcileProvisionalIntents requires lookupByCorrelation({ correlationId, intent })');
    }
    const pending = listIntents({ profileId }).filter(i =>
      (i.status === 'pending-create' || i.status === 'awaiting-interactive' || i.status === 'billing-exception' || i.status === 'cleaning-up')
      && !isLiveIntentGuarded(i.intentId),
    );
    const resumed = [];
    const cleanedUp = [];
    const billingExceptions = [];
    const confirmedAbsent = [];
    const errors = [];

    for (const intent of pending) {
      if (isLiveIntentGuarded(intent.intentId)) continue;
      const profile = getProfile(intent.profileId);
      let found;
      try {
        found = await lookupByCorrelation({ correlationId: intent.correlationId, intent });
      } catch (lookupErr) {
        errors.push({
          intentId: intent.intentId,
          profileId: intent.profileId,
          correlationId: intent.correlationId,
          error: lookupErr?.message || String(lookupErr),
        });
        continue;
      }
      if (isLiveIntentGuarded(intent.intentId)) continue;
      const reconcilableStatuses = ['pending-create', 'awaiting-interactive', 'billing-exception', 'cleaning-up'];
      const expired = Date.parse(intent.expiresAt) <= nowMs();
      if (!found || found.exists === false) {
        // Preserve unexpired awaiting-interactive intents while browser login/MFA is pending before VM creation!
        if (intent.status === 'awaiting-interactive' && !expired) {
          continue;
        }
        const absent = saveIntentIfStatusIn({ ...intent, status: 'confirmed-absent' }, reconcilableStatuses);
        if (absent) confirmedAbsent.push(absent);
        continue;
      }

      const healthyAndUsable = intent.status !== 'billing-exception' && intent.status !== 'cleaning-up' && found.state === 'running' && !expired && found.unused !== true;
      if (healthyAndUsable) {
        const candidateInstanceId = found.instanceId || `comp-${intent.correlationId}`;
        let done = null;
        let inst = null;
        db.exec('BEGIN IMMEDIATE');
        try {
          done = saveIntentIfStatusIn({
            ...intent,
            status: 'ready',
            providerHandle: found.providerHandle || candidateInstanceId,
            instanceId: candidateInstanceId,
            reconciledAt: currentIso(),
          }, ['pending-create', 'awaiting-interactive']);
          if (done) {
            inst = registerInstance({
              instanceId: candidateInstanceId,
              profileId: intent.profileId,
              engine: profile?.engine || 'cloud-vm',
              trustScope: intent.trustScope || 'default',
              dataScope: intent.dataScope || 'default',
              credentialScope: intent.credentialScope || 'default',
              status: 'running',
              providerHandle: found.providerHandle || found.instanceId,
              correlationId: intent.correlationId,
              metadata: intent.providerMachineId ? { providerMachineId: intent.providerMachineId } : {},
            });
          }
          db.exec('COMMIT');
        } catch (txErr) {
          db.exec('ROLLBACK');
          errors.push({
            intentId: intent.intentId,
            profileId: intent.profileId,
            correlationId: intent.correlationId,
            error: txErr?.message || String(txErr),
          });
          continue;
        }
        if (done && inst) resumed.push({ intent: done, instance: inst });
        continue;
      }

      // Keep unexpired VMs that are still starting/provisioning pending rather than permanently failing them!
      if (intent.status !== 'billing-exception' && !expired && (found.state === 'starting' || found.state === 'pending' || found.state === 'provisioning')) {
        saveIntentIfStatusIn({
          ...intent,
          providerHandle: found.providerHandle || found.instanceId || intent.providerHandle || null,
        }, ['pending-create', 'awaiting-interactive']);
        continue;
      }

      // Preserve unexpired awaiting-interactive intents when the VM is stopped unless explicitly flagged unused!
      if (intent.status === 'awaiting-interactive' && !expired && found.state === 'stopped' && found.unused !== true) {
        saveIntentIfStatusIn({
          ...intent,
          providerHandle: found.providerHandle || found.instanceId || intent.providerHandle || null,
        }, ['awaiting-interactive']);
        continue;
      }

      // Automatic deletion requires BOTH cleanupPreauthorized AND positive `found.unused === true`
      // identification, AND atomically claiming status='cleaning-up' BEFORE deleting so an interactive
      // resume or adoption can NEVER race with VM deletion!
      if (found.unused === true && intent.cleanupPreauthorized && typeof deleteProvisional === 'function') {
        const claimedForDelete = saveIntentIfStatusIn({
          ...intent,
          status: 'cleaning-up',
          providerHandle: found.providerHandle || found.instanceId,
        }, reconcilableStatuses);
        if (!claimedForDelete) continue;
        try {
          await deleteProvisional({ providerHandle: found.providerHandle || found.instanceId, correlationId: intent.correlationId, intent: claimedForDelete });
          const cleaned = saveIntentIfStatusIn({
            ...claimedForDelete,
            status: 'cleaned-up',
            cleanedAt: currentIso(),
          }, ['cleaning-up']);
          if (cleaned) cleanedUp.push(cleaned);
          continue;
        } catch (delErr) {
          const ex = saveIntentIfStatusIn({
            ...claimedForDelete,
            status: 'billing-exception',
            billingException: intent.billingException || {
              reason: `Preauthorized cleanup failed: ${delErr?.message || String(delErr)}`,
              providerState: found.state || 'unknown',
              stoppedIsNotZeroCost: true,
              actionRequired: 'Verify and delete provisional cloud VM manually to halt ongoing disk/IP/compute billing.',
            },
          }, ['cleaning-up']);
          if (ex) billingExceptions.push(ex);
          continue;
        }
      }

      // Preserve a single billing exception record without duplicating it on repeated reconciliation!
      if (intent.status === 'billing-exception' && intent.billingException) {
        billingExceptions.push(intent);
        continue;
      }

      // Not preauthorized for automatic deletion -> surface ONE actionable billing exception!
      const ex = saveIntentIfStatusIn({
        ...intent,
        status: 'billing-exception',
        providerHandle: found.providerHandle || found.instanceId,
        billingException: {
          reason: expired ? 'Provisional cloud VM expired without preauthorized cleanup' : `Orphaned provisional VM found in state "${found.state || 'unknown'}"`,
          providerState: found.state || 'unknown',
          stoppedIsNotZeroCost: true,
          actionRequired: 'Delete or adopt provisional cloud VM; note that a stopped VM is not necessarily zero-cost.',
        },
      }, reconcilableStatuses);
      if (ex) billingExceptions.push(ex);
    }

    return {
      reconciledCount: pending.length,
      resumed,
      cleanedUp,
      confirmedAbsent,
      billingExceptions,
      errors,
    };
  }

  // --- Managed Container / Codespace Reuse Pools ---

  function listActiveLeases(instanceId) {
    // Include 'releasing' and 'commandeering' leases so neither exclusive acquisition nor sub-venue
    // attachment can race with in-flight PID termination or dirty custody persistence!
    return db.prepare("SELECT * FROM compute_leases WHERE instance_id = ? AND status IN ('active', 'releasing', 'commandeering') ORDER BY created_at ASC")
      .all(instanceId)
      .map(r => JSON.parse(String(r.doc_json)));
  }

  function listUnsettledCustody(instanceId = null) {
    const rows = instanceId
      ? db.prepare("SELECT * FROM subvenue_custody WHERE instance_id = ? AND status != 'settled' ORDER BY updated_at ASC").all(instanceId)
      : db.prepare("SELECT * FROM subvenue_custody WHERE status != 'settled' ORDER BY updated_at ASC").all();
    return rows.map(r => ({
      custodyId: r.custody_id,
      instanceId: r.instance_id,
      leaseId: r.lease_id,
      threadId: r.thread_id,
      repoKey: r.repo_key,
      workspacePath: r.workspace_path,
      dirtyState: r.dirty_state,
      status: r.status,
      updatedAt: r.updated_at,
    }));
  }

  function allocateUniquePort(instanceId) {
    const used = new Set(
      db.prepare("SELECT assigned_port FROM compute_leases WHERE instance_id = ? AND status IN ('active', 'releasing') AND assigned_port IS NOT NULL")
        .all(instanceId)
        .map(r => Number(r.assigned_port)),
    );
    for (let p = portRangeStart; p <= portRangeEnd; p++) {
      if (!used.has(p)) return p;
    }
    throw makeError('resource-exhausted', `No free sub-venue ports available on instance "${instanceId}"`);
  }

  /**
   * Mode 1 — Exclusive Commandeer (whole-container / whole-Codespace lease):
   * - Enforces trust/data/credential scope compatibility (incompatible scopes MUST allocate fresh compute!).
   * - Blocks in-place exclusive upgrade whenever sibling sub-venues are attached, running, or hold
   *   unsettled dirty worktree custody on that compute!
   * - Stops prior processes and advances `incarnation` to fence all prior handles before granting lease!
   */
  function getLease(leaseId) {
    const row = db.prepare('SELECT doc_json, status FROM compute_leases WHERE lease_id = ?').get(assertSafeId(leaseId, 'leaseId'));
    if (!row) return null;
    return { ...JSON.parse(String(row.doc_json)), status: row.status };
  }

  function getCustody(custodyId) {
    const r = db.prepare('SELECT * FROM subvenue_custody WHERE custody_id = ?').get(assertSafeId(custodyId, 'custodyId'));
    if (!r) return null;
    return {
      custodyId: r.custody_id,
      instanceId: r.instance_id,
      leaseId: r.lease_id,
      threadId: r.thread_id,
      repoKey: r.repo_key,
      workspacePath: r.workspace_path,
      dirtyState: r.dirty_state,
      status: r.status,
      updatedAt: r.updated_at,
    };
  }

  async function acquireExclusiveLease({
    instanceId,
    ownerId,
    threadId = null,
    idempotencyKey = null,
    trustScope = 'default',
    dataScope = 'default',
    credentialScope = 'default',
    stopPriorProcesses = null,
  } = {}) {
    const inst = getInstance(instanceId);
    if (!inst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
    const safeOwner = assertNonEmptyPrincipal(ownerId, 'ownerId');

    // Incompatible trust/data/credential scope ALWAYS requires fresh isolated compute (even on replay)!
    if (!isTrustScopeCompatible(inst, { trustScope, dataScope, credentialScope })) {
      throw makeError(
        'incompatible-trust-scope',
        `Cannot reuse instance "${instanceId}" (${inst.trustScope}/${inst.dataScope}/${inst.credentialScope}) for (${trustScope}/${dataScope}/${credentialScope}); fresh isolated compute from an immutable image is required`,
        { requiresFreshCompute: true },
      );
    }

    const scopedLeaseKey = idempotencyKey ? `${safeOwner}\0${String(idempotencyKey).trim()}` : null;
    if (scopedLeaseKey) {
      const existingLeaseRow = db.prepare('SELECT * FROM compute_leases WHERE idempotency_key = ?').get(scopedLeaseKey);
      if (existingLeaseRow) {
        const existingLease = JSON.parse(String(existingLeaseRow.doc_json));
        if (existingLeaseRow.instance_id !== instanceId || existingLeaseRow.mode !== 'exclusive') {
          throw makeError('conflict', `Lease idempotencyKey "${idempotencyKey}" already used for a different instance or mode`);
        }
        return { lease: existingLease, instance: inst, deduplicated: true, fencedPriorIncarnation: Math.max(0, Number(existingLease.incarnation || 1) - 1) };
      }
    }

    // Atomically check leases, unsettled custody, and reserve the instance BEFORE stopping prior processes!
    const leaseId = `lease-ex-${randomUUID().slice(0, 12)}`;
    const fenceToken = `ft-${randomUUID()}`;
    let priorPids = [];
    let reservedInDb = false;
    let committedImmediate = null;
    let initialIncarnation = Number(inst.incarnation || 1);

    db.exec('BEGIN IMMEDIATE');
    try {
      const freshInst = getInstance(instanceId);
      if (!freshInst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
      initialIncarnation = Number(freshInst.incarnation || 1);

      if (scopedLeaseKey) {
        const existingLeaseRow = db.prepare('SELECT * FROM compute_leases WHERE idempotency_key = ?').get(scopedLeaseKey);
        if (existingLeaseRow) {
          const existingLease = JSON.parse(String(existingLeaseRow.doc_json));
          if (existingLeaseRow.instance_id !== instanceId || existingLeaseRow.mode !== 'exclusive') {
            throw makeError('conflict', `Lease idempotencyKey "${idempotencyKey}" already used for a different instance or mode`);
          }
          db.exec('COMMIT');
          return { lease: existingLease, instance: freshInst, deduplicated: true, fencedPriorIncarnation: Math.max(0, Number(existingLease.incarnation || 1) - 1) };
        }
      }

      const activeLeases = listActiveLeases(instanceId);
      if (activeLeases.length > 0) {
        throw makeError(
          'shared-siblings-active',
          `Cannot acquire exclusive lease on "${instanceId}": ${activeLeases.length} active sibling lease(s) attached/running; drain siblings cleanly first or allocate another instance`,
          { activeLeaseIds: activeLeases.map(l => l.leaseId) },
        );
      }

      const unsettled = listUnsettledCustody(instanceId).filter(c => c.dirtyState !== 'clean');
      if (unsettled.length > 0) {
        throw makeError(
          'unsettled-sibling-custody',
          `Cannot upgrade "${instanceId}" to exclusive mode: ${unsettled.length} unsettled dirty sibling worktree custody record(s) remain; settle or relocate custody first or allocate another instance`,
          { custodyIds: unsettled.map(c => c.custodyId) },
        );
      }

      priorPids = Array.isArray(freshInst.activeProcesses) ? [...freshInst.activeProcesses] : [];
      if (priorPids.length > 0 && typeof stopPriorProcesses !== 'function') {
        throw makeError('prior-processes-active', `Cannot commandeer "${instanceId}": ${priorPids.length} prior process(es) still active and no stopPriorProcesses verifier supplied`);
      }

      const nowIso = currentIso();
      if (priorPids.length === 0) {
        const nextIncarnation = initialIncarnation + 1;
        const updatedInst = { ...freshInst, mode: 'exclusive', incarnation: nextIncarnation, activeProcesses: [], updatedAt: nowIso };
        const leaseDoc = {
          schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
          leaseId,
          instanceId,
          mode: 'exclusive',
          ownerId: safeOwner,
          threadId: threadId || null,
          fenceToken,
          incarnation: nextIncarnation,
          status: 'active',
          trackedPids: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        db.prepare('UPDATE compute_instances SET mode = ?, incarnation = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
          .run('exclusive', nextIncarnation, JSON.stringify(updatedInst), nowIso, instanceId);
        db.prepare(`
          INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, idempotency_key, fence_token, incarnation, status, doc_json, created_at, updated_at)
          VALUES (?, ?, 'exclusive', ?, ?, ?, ?, ?, 'active', ?, ?, ?)
        `).run(leaseId, instanceId, safeOwner, threadId || null, scopedLeaseKey, fenceToken, nextIncarnation, JSON.stringify(leaseDoc), nowIso, nowIso);
        committedImmediate = { lease: leaseDoc, instance: updatedInst, fencedPriorIncarnation: nextIncarnation - 1 };
      } else {
        const reserveDoc = {
          schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
          leaseId,
          instanceId,
          mode: 'exclusive',
          ownerId: safeOwner,
          threadId: threadId || null,
          fenceToken,
          incarnation: initialIncarnation,
          status: 'commandeering',
          trackedPids: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        db.prepare(`
          INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, idempotency_key, fence_token, incarnation, status, doc_json, created_at, updated_at)
          VALUES (?, ?, 'exclusive', ?, ?, NULL, ?, ?, 'commandeering', ?, ?, ?)
        `).run(leaseId, instanceId, safeOwner, threadId || null, fenceToken, initialIncarnation, JSON.stringify(reserveDoc), nowIso, nowIso);
        reservedInDb = true;
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    if (committedImmediate) {
      emit('compute.lease.exclusive', { instanceId, leaseId, incarnation: committedImmediate.instance.incarnation });
      return committedImmediate;
    }

    // Stop lingering prior tracked processes while holding the durable 'commandeering' reservation!
    try {
      await stopPriorProcesses({ instanceId, pids: priorPids });
    } catch (stopErr) {
      if (reservedInDb) {
        db.prepare("DELETE FROM compute_leases WHERE lease_id = ? AND status = 'commandeering'").run(leaseId);
      }
      throw stopErr;
    }

    // Atomically re-verify reservation, absence of other leases/dirty custody, and incarnation before granting exclusivity!
    let updatedInst;
    let leaseDoc;
    let nextIncarnation;
    db.exec('BEGIN IMMEDIATE');
    try {
      const freshInst = getInstance(instanceId);
      if (!freshInst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
      if (Number(freshInst.incarnation || 1) !== initialIncarnation) {
        throw makeError('conflict', `Compute instance "${instanceId}" incarnation changed during exclusive takeover`);
      }
      const otherLeases = listActiveLeases(instanceId).filter(l => l.leaseId !== leaseId);
      if (otherLeases.length > 0) {
        throw makeError('shared-siblings-active', `Cannot finalize exclusive lease on "${instanceId}": competing lease(s) became active`, { activeLeaseIds: otherLeases.map(l => l.leaseId) });
      }
      const unsettled = listUnsettledCustody(instanceId).filter(c => c.dirtyState !== 'clean');
      if (unsettled.length > 0) {
        throw makeError('unsettled-sibling-custody', `Cannot finalize exclusive lease on "${instanceId}": unsettled dirty custody appeared`, { custodyIds: unsettled.map(c => c.custodyId) });
      }
      nextIncarnation = initialIncarnation + 1;
      const nowIso = currentIso();
      updatedInst = { ...freshInst, mode: 'exclusive', incarnation: nextIncarnation, activeProcesses: [], updatedAt: nowIso };
      leaseDoc = {
        schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
        leaseId,
        instanceId,
        mode: 'exclusive',
        ownerId: safeOwner,
        threadId: threadId || null,
        fenceToken,
        incarnation: nextIncarnation,
        status: 'active',
        trackedPids: [],
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      db.prepare('UPDATE compute_instances SET mode = ?, incarnation = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
        .run('exclusive', nextIncarnation, JSON.stringify(updatedInst), nowIso, instanceId);
      const upd = db.prepare(`
        UPDATE compute_leases
        SET idempotency_key = ?, incarnation = ?, status = 'active', doc_json = ?, updated_at = ?
        WHERE lease_id = ? AND status = 'commandeering'
      `).run(scopedLeaseKey, nextIncarnation, JSON.stringify(leaseDoc), nowIso, leaseId);
      if (!upd || Number(upd.changes || 0) === 0) {
        throw makeError('conflict', `Exclusive lease reservation "${leaseId}" was lost before activation`);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      db.prepare("DELETE FROM compute_leases WHERE lease_id = ? AND status = 'commandeering'").run(leaseId);
      throw err;
    }

    emit('compute.lease.exclusive', { instanceId, leaseId, incarnation: nextIncarnation });
    return { lease: leaseDoc, instance: updatedInst, fencedPriorIncarnation: nextIncarnation - 1 };
  }

  /**
   * Mode 2 — Shared Compute / Repo-Worktree Sub-Venue:
   * - Restricted strictly to compatible trust/data/credential scopes on non-exclusive instances.
   * - Grants isolated scratch & config directories, unique assigned endpoint port, attributable
   *   process tracking, and explicit per-operation Vault `accountBinding` (zero ambient auth).
   */
  function acquireSubVenueLease({
    instanceId,
    ownerId,
    threadId,
    repoKey = null,
    accountBinding,
    idempotencyKey = null,
    trustScope = 'default',
    dataScope = 'default',
    credentialScope = 'default',
  } = {}) {
    const inst = getInstance(instanceId);
    if (!inst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
    const safeOwner = assertNonEmptyPrincipal(ownerId, 'ownerId');
    const safeThread = assertSafeId(threadId, 'threadId');
    const safeBinding = assertSafeVaultBinding(accountBinding, 'accountBinding');

    if (!isTrustScopeCompatible(inst, { trustScope, dataScope, credentialScope })) {
      throw makeError(
        'incompatible-trust-scope',
        `Cannot share instance "${instanceId}" across incompatible trust/data/credential scopes; fresh isolated compute is required`,
        { requiresFreshCompute: true },
      );
    }

    const scopedLeaseKey = idempotencyKey ? `${safeOwner}\0${String(idempotencyKey).trim()}` : null;
    if (scopedLeaseKey) {
      const existingLeaseRow = db.prepare('SELECT * FROM compute_leases WHERE idempotency_key = ?').get(scopedLeaseKey);
      if (existingLeaseRow) {
        const existingLease = JSON.parse(String(existingLeaseRow.doc_json));
        if (
          existingLeaseRow.instance_id !== instanceId
          || existingLeaseRow.mode !== 'shared'
          || existingLease.threadId !== safeThread
          || existingLease.accountBinding !== safeBinding
          || (existingLease.repoKey || null) !== (repoKey || null)
        ) {
          throw makeError('conflict', `Sub-venue lease idempotencyKey "${idempotencyKey}" already used with different parameters, binding, or repository`);
        }
        return { lease: existingLease, instance: inst, deduplicated: true };
      }
    }

    let leaseDoc;
    let updatedInst;
    let assignedPort;
    db.exec('BEGIN IMMEDIATE');
    try {
      const freshInst = getInstance(instanceId);
      if (!freshInst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
      if (scopedLeaseKey) {
        const existingLeaseRow = db.prepare('SELECT * FROM compute_leases WHERE idempotency_key = ?').get(scopedLeaseKey);
        if (existingLeaseRow) {
          const existingLease = JSON.parse(String(existingLeaseRow.doc_json));
          if (
            existingLeaseRow.instance_id !== instanceId
            || existingLeaseRow.mode !== 'shared'
            || existingLease.threadId !== safeThread
            || existingLease.accountBinding !== safeBinding
            || (existingLease.repoKey || null) !== (repoKey || null)
          ) {
            throw makeError('conflict', `Sub-venue lease idempotencyKey "${idempotencyKey}" already used with different parameters, binding, or repository`);
          }
          db.exec('COMMIT');
          return { lease: existingLease, instance: freshInst, deduplicated: true };
        }
      }

      const active = listActiveLeases(instanceId);
      if (active.some(l => l.mode === 'exclusive')) {
        throw makeError('exclusive-lease-held', `Instance "${instanceId}" is currently held or being commandeered under an exclusive lease`);
      }

      const leaseId = `subv-${randomUUID().slice(0, 12)}`;
      const custodyId = `cust-${randomUUID().slice(0, 12)}`;
      const fenceToken = `ft-${randomUUID()}`;
      assignedPort = allocateUniquePort(instanceId);
      const scratchDir = `/tmp/aperture-subvenues/${leaseId}/scratch`;
      const configDir = `/tmp/aperture-subvenues/${leaseId}/config`;
      const workspacePath = `/workspaces/aperture-subvenues/${leaseId}`;
      const nowIso = currentIso();

      leaseDoc = {
        schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
        leaseId,
        instanceId,
        mode: 'shared',
        ownerId: safeOwner,
        threadId: safeThread,
        repoKey: repoKey || null,
        fenceToken,
        incarnation: Number(freshInst.incarnation || 1),
        status: 'active',
        assignedPort,
        scratchDir,
        configDir,
        workspacePath,
        accountBinding: safeBinding,
        trackedPids: [],
        custodyId,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      updatedInst = { ...freshInst, mode: 'shared', updatedAt: nowIso };
      db.prepare('UPDATE compute_instances SET mode = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
        .run('shared', JSON.stringify(updatedInst), nowIso, instanceId);
      db.prepare(`
        INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, idempotency_key, fence_token, incarnation, status, assigned_port, scratch_dir, config_dir, account_binding, doc_json, created_at, updated_at)
        VALUES (?, ?, 'shared', ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)
      `).run(
        leaseId, instanceId, safeOwner, safeThread, scopedLeaseKey, fenceToken, Number(freshInst.incarnation || 1),
        assignedPort, scratchDir, configDir, safeBinding, JSON.stringify(leaseDoc), nowIso, nowIso,
      );
      db.prepare(`
        INSERT INTO subvenue_custody (custody_id, instance_id, lease_id, thread_id, repo_key, workspace_path, dirty_state, status, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, 'clean', 'active', ?)
      `).run(custodyId, instanceId, leaseId, safeThread, repoKey || null, workspacePath, nowIso);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    emit('compute.lease.subvenue', { instanceId, leaseId: leaseDoc.leaseId, assignedPort, threadId: safeThread });
    return { lease: leaseDoc, instance: updatedInst };
  }

  function registerLeaseProcess(leaseId, pid) {
    const numPid = Number(pid);
    if (!Number.isInteger(numPid) || numPid <= 0) throw makeError('invalid-input', `Invalid PID: ${String(pid)}`);
    const row = db.prepare('SELECT doc_json, status FROM compute_leases WHERE lease_id = ?').get(assertSafeId(leaseId, 'leaseId'));
    if (!row || row.status !== 'active') throw makeError('conflict', `Lease "${leaseId}" is not active`);
    const doc = JSON.parse(String(row.doc_json));
    if (!doc.trackedPids.includes(numPid)) doc.trackedPids.push(numPid);
    doc.updatedAt = currentIso();
    db.prepare('UPDATE compute_leases SET doc_json = ?, updated_at = ? WHERE lease_id = ?').run(JSON.stringify(doc), doc.updatedAt, leaseId);
    return doc;
  }

  function verifyLeaseHandle({ leaseId, fenceToken }) {
    const row = db.prepare('SELECT * FROM compute_leases WHERE lease_id = ?').get(assertSafeId(leaseId, 'leaseId'));
    if (!row || row.status !== 'active') return { valid: false, reason: 'lease-not-active' };
    const inst = getInstance(row.instance_id);
    if (!inst) return { valid: false, reason: 'instance-missing' };
    if (row.fence_token !== fenceToken) return { valid: false, reason: 'fence-token-mismatch' };
    if (Number(row.incarnation) !== Number(inst.incarnation)) return { valid: false, reason: 'fenced-by-newer-incarnation' };
    return { valid: true, lease: JSON.parse(String(row.doc_json)), instance: inst };
  }

  /**
   * Releases an exclusive or shared sub-venue lease:
   * - Stops attributable PIDs for this lease FIRST (never by process name!).
   * - For shared sub-venues: if `dirtyState === 'clean'`, settles custody and marks worktree disposable;
   *   if `dirtyState === 'dirty'`, detaches the live lease while retaining Thread custody (`unsettled-dirty`)
   *   so in-place exclusive upgrade remains safely blocked until custody is settled or relocated!
   */
  async function releaseLease({ leaseId, dirtyState = 'unknown', stopAttributablePids = null } = {}) {
    const safeLeaseId = assertSafeId(leaseId, 'leaseId');
    let row = null;
    let doc = null;
    let trackedPids = [];

    // Atomically transition `active -> releasing` BEFORE awaiting PID cleanup so registerLeaseProcess
    // immediately rejects new PIDs during cleanup!
    db.exec('BEGIN IMMEDIATE');
    try {
      row = db.prepare('SELECT * FROM compute_leases WHERE lease_id = ?').get(safeLeaseId);
      if (!row) {
        db.exec('ROLLBACK');
        throw makeError('not-found', `Compute lease not found: ${safeLeaseId}`);
      }
      doc = JSON.parse(String(row.doc_json));
      if (row.status === 'released') {
        db.exec('COMMIT');
        return {
          released: true,
          alreadyReleased: true,
          disposable: Boolean(doc.disposable),
          custodyRetained: Boolean(doc.custodyRetained),
          ...(doc.custodyId ? { custodyId: doc.custodyId } : {}),
          lease: doc,
        };
      }
      if (row.status === 'releasing' && inProcessReleasingLeases.has(safeLeaseId)) {
        db.exec('ROLLBACK');
        throw makeError('conflict', `Compute lease "${safeLeaseId}" is already releasing`);
      }
      trackedPids = Array.isArray(doc.trackedPids) ? [...doc.trackedPids] : [];
      if (trackedPids.length > 0 && typeof stopAttributablePids !== 'function') {
        db.exec('ROLLBACK');
        throw makeError('processes-running', `Cannot release lease "${safeLeaseId}": ${trackedPids.length} attributable PID(s) still tracked and no stopAttributablePids callback supplied`);
      }
      db.prepare("UPDATE compute_leases SET status = 'releasing', updated_at = ? WHERE lease_id = ?").run(currentIso(), safeLeaseId);
      inProcessReleasingLeases.add(safeLeaseId);
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      throw err;
    }

    try {
      if (trackedPids.length > 0) {
        try {
          await stopAttributablePids({ leaseId: safeLeaseId, instanceId: row.instance_id, pids: trackedPids });
        } catch (stopErr) {
          // Restore active state (preserving trackedPids) so callers can retry without losing process tracking!
          try {
            db.prepare("UPDATE compute_leases SET status = 'active', updated_at = ? WHERE lease_id = ? AND status = 'releasing'").run(currentIso(), safeLeaseId);
          } catch {}
          throw stopErr;
        }
      }

    const nowIso = currentIso();
    // Only an EXPLICIT `dirtyState === 'clean'` settles custody and marks workspace disposable!
    // Omitted, null, unknown, or dirty values default to retaining custody.
    const isClean = typeof dirtyState === 'string' && dirtyState.trim().toLowerCase() === 'clean';
    const isDirty = !isClean;
    const normalizedDirtyState = isClean ? 'clean' : (typeof dirtyState === 'string' && dirtyState.trim() ? dirtyState.trim().toLowerCase() : 'unknown');
    let retainedCustodyId = doc.custodyId || null;

    db.exec('BEGIN IMMEDIATE');
    try {
      if (doc.custodyId) {
        if (isDirty) {
          db.prepare("UPDATE subvenue_custody SET dirty_state = ?, status = 'unsettled-dirty', updated_at = ? WHERE custody_id = ?")
            .run(normalizedDirtyState, nowIso, doc.custodyId);
        } else {
          db.prepare("UPDATE subvenue_custody SET dirty_state = 'clean', status = 'settled', updated_at = ? WHERE custody_id = ?")
            .run(nowIso, doc.custodyId);
        }
      } else if (isDirty) {
        retainedCustodyId = `cust-ex-${randomUUID().slice(0, 12)}`;
        db.prepare(`
          INSERT INTO subvenue_custody (custody_id, instance_id, lease_id, thread_id, repo_key, workspace_path, dirty_state, status, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, 'unsettled-dirty', ?)
        `).run(retainedCustodyId, row.instance_id, safeLeaseId, doc.threadId || doc.ownerId, doc.repoKey || null, doc.workspacePath || '/workspace', normalizedDirtyState, nowIso);
      }
      const nextDoc = {
        ...doc,
        status: 'released',
        trackedPids: [],
        disposable: isClean,
        custodyRetained: isDirty,
        ...(retainedCustodyId ? { custodyId: retainedCustodyId } : {}),
        releasedAt: nowIso,
        updatedAt: nowIso,
      };
      db.prepare("UPDATE compute_leases SET status = 'released', doc_json = ?, updated_at = ? WHERE lease_id = ?")
        .run(JSON.stringify(nextDoc), nowIso, safeLeaseId);
      const remainingActive = db.prepare("SELECT COUNT(*) AS cnt FROM compute_leases WHERE instance_id = ? AND status IN ('active', 'releasing')").get(row.instance_id)?.cnt || 0;
      if (remainingActive === 0) {
        const inst = getInstance(row.instance_id);
        if (inst) {
          const nextInst = { ...inst, mode: 'idle', updatedAt: nowIso };
          db.prepare("UPDATE compute_instances SET mode = 'idle', doc_json = ?, updated_at = ? WHERE instance_id = ?")
            .run(JSON.stringify(nextInst), nowIso, row.instance_id);
        }
      }
      db.exec('COMMIT');
      return {
        released: true,
        disposable: isClean,
        custodyRetained: isDirty,
        ...(isDirty && retainedCustodyId ? { custodyId: retainedCustodyId } : {}),
        lease: nextDoc,
      };
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch {}
      throw err;
    }
    } finally {
      inProcessReleasingLeases.delete(safeLeaseId);
    }
  }

  function settleSubVenueCustody(custodyId, { reason = 'settled-or-relocated' } = {}) {
    const id = assertSafeId(custodyId, 'custodyId');
    const row = db.prepare('SELECT * FROM subvenue_custody WHERE custody_id = ?').get(id);
    if (!row) throw makeError('not-found', `Sub-venue custody not found: ${id}`);
    const nowIso = currentIso();
    db.prepare("UPDATE subvenue_custody SET dirty_state = 'clean', status = 'settled', updated_at = ? WHERE custody_id = ?")
      .run(nowIso, id);
    return { custodyId: id, status: 'settled', reason, settledAt: nowIso };
  }

  function close() {
    db.close();
  }

  return {
    schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
    upsertProfile,
    getProfile,
    listProfiles,
    registerInstance,
    getInstance,
    listInstances,
    listIntents,
    provisionCompute,
    reconcileProvisionalIntents,
    acquireExclusiveLease,
    acquireSubVenueLease,
    getLease,
    getCustody,
    registerLeaseProcess,
    verifyLeaseHandle,
    releaseLease,
    listActiveLeases,
    listUnsettledCustody,
    settleSubVenueCustody,
    close,
  };
}
