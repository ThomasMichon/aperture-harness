import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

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
  const err = new Error(message);
  err.code = code;
  if (detail !== null) err.detail = detail;
  return err;
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val.trim())) {
    throw makeError('invalid-input', `Invalid ${label}: "${String(val)}"`);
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
    const tier = String(input.tier || 'A').trim().toUpperCase();
    if (!ALLOWED_TIERS.has(tier)) throw makeError('invalid-input', `Invalid compute tier "${tier}" (expected A|B|C)`);
    const engine = String(input.engine || (tier === 'A' ? 'podman' : (tier === 'B' ? 'codespace' : 'cloud-vm'))).trim().toLowerCase();
    if (!ALLOWED_ENGINES.has(engine)) throw makeError('invalid-input', `Invalid compute engine "${engine}"`);
    const driver = typeof input.driver === 'string' && input.driver.trim() ? input.driver.trim() : engine;

    const existing = db.prepare('SELECT doc_json FROM compute_profiles WHERE profile_id = ?').get(profileId);
    const prev = existing ? JSON.parse(String(existing.doc_json)) : {};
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
    const engine = String(input.engine || 'podman').trim().toLowerCase();
    if (!ALLOWED_ENGINES.has(engine)) throw makeError('invalid-input', `Invalid compute engine "${engine}"`);
    const trustScope = String(input.trustScope || 'default').trim().toLowerCase();
    const dataScope = String(input.dataScope || 'default').trim().toLowerCase();
    const credentialScope = String(input.credentialScope || 'default').trim().toLowerCase();
    const existing = db.prepare('SELECT * FROM compute_instances WHERE instance_id = ?').get(instanceId);
    const prevDoc = existing ? JSON.parse(String(existing.doc_json)) : {};
    const nowIso = currentIso();

    const doc = deepMergePreservingUnknown(prevDoc, {
      ...input,
      schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
      instanceId,
      profileId: input.profileId || prevDoc.profileId || null,
      engine,
      imageDigest: input.imageDigest || prevDoc.imageDigest || null,
      trustScope,
      dataScope,
      credentialScope,
      mode: existing ? existing.mode : (input.mode || 'idle'),
      incarnation: existing ? Number(existing.incarnation) : 1,
      status: input.status || existing?.status || 'running',
      activeProcesses: Array.isArray(prevDoc.activeProcesses) ? prevDoc.activeProcesses : [],
      updatedAt: nowIso,
    });
    db.prepare(`
      INSERT INTO compute_instances (instance_id, profile_id, engine, trust_scope, data_scope, credential_scope, mode, incarnation, status, doc_json, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(instance_id) DO UPDATE SET
        status = excluded.status,
        doc_json = excluded.doc_json,
        updated_at = excluded.updated_at
    `).run(instanceId, doc.profileId, engine, trustScope, dataScope, credentialScope, doc.mode, doc.incarnation, doc.status, JSON.stringify(doc), nowIso);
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
  async function provisionCompute({
    profileId,
    idempotencyKey = null,
    estimatedCostUsd = 0,
    ttlSec = 3600,
    operatorGrant = false,
    driver = null,
    actor = 'agent',
    trustScope = null,
    dataScope = null,
    credentialScope = null,
  } = {}) {
    const profile = getProfile(profileId);
    if (!profile) throw makeError('not-found', `Compute profile not found: ${profileId}`);

    const tier = profile.tier;
    const effTrust = String(trustScope || profile.trustScope || 'default').trim().toLowerCase();
    const effData = String(dataScope || profile.dataScope || 'default').trim().toLowerCase();
    const effCred = String(credentialScope || profile.credentialScope || 'default').trim().toLowerCase();

    // Idempotency lookup BEFORE checking quota or spending on billable providers!
    if (idempotencyKey) {
      const existingRow = db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(String(idempotencyKey));
      if (existingRow) {
        const existingIntent = JSON.parse(String(existingRow.doc_json));
        if (existingIntent.profileId !== profile.profileId) {
          throw makeError('conflict', `idempotencyKey "${idempotencyKey}" already used for profile "${existingIntent.profileId}"`);
        }
        return {
          status: existingIntent.status,
          deduplicated: true,
          tier,
          intent: existingIntent,
          instance: existingIntent.instanceId ? getInstance(existingIntent.instanceId) : null,
        };
      }
    }

    // Tier A: 1-call autonomous provisioning (no operator prompts).
    if (tier === 'A') {
      let createdMeta = { instanceId: `tierA-${randomUUID().slice(0, 10)}`, imageDigest: profile.imageDigest || 'sha256:local' };
      if (driver && typeof driver.create === 'function') {
        createdMeta = await driver.create({ profile, trustScope: effTrust, dataScope: effData, credentialScope: effCred });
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
        metadata: createdMeta.metadata || {},
      });
      emit('compute.provisioned', { tier: 'A', profileId: profile.profileId, instanceId: instance.instanceId });
      return { status: 'ready', tier: 'A', instance };
    }

    // Tier B & C: Enforce quota & operator permission grant before any billable creation!
    const activeForProfile = db.prepare(
      "SELECT COUNT(*) AS cnt FROM compute_instances WHERE profile_id = ? AND status IN ('running', 'starting', 'stopped')",
    ).get(profile.profileId)?.cnt || 0;
    const spentUsd = db.prepare(
      "SELECT COALESCE(SUM(budget_usd), 0) AS total FROM compute_intents WHERE profile_id = ? AND status IN ('pending-create', 'awaiting-interactive', 'ready')",
    ).get(profile.profileId)?.total || 0;
    const maxActive = Number(profile.quota?.maxActive ?? 4);
    const budgetLimitUsd = Number(profile.quota?.budgetLimitUsd ?? 100);
    const cost = Math.max(0, Number(estimatedCostUsd || 0));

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
    if (activeForProfile >= maxActive || (spentUsd + cost) > budgetLimitUsd) {
      return {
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
    }

    // Record durable pre-spend creation intent in Gateway BEFORE calling ANY billable cloud provider!
    const intentId = `cint-${randomUUID().slice(0, 12)}`;
    const correlationId = `corr-${randomUUID().slice(0, 12)}`;
    const createdAt = currentIso();
    const expiresAt = new Date(nowMs() + Math.max(60, Number(ttlSec || 3600)) * 1000).toISOString();
    const preIntent = saveIntent({
      schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
      intentId,
      idempotencyKey: idempotencyKey ? String(idempotencyKey) : null,
      correlationId,
      profileId: profile.profileId,
      tier,
      actor: String(actor || 'agent'),
      budgetUsd: cost,
      expiresAt,
      status: 'pending-create',
      providerHandle: null,
      instanceId: null,
      trustScope: effTrust,
      dataScope: effData,
      credentialScope: effCred,
      cleanupPreauthorized: Boolean(profile.cleanupPreauthorized),
      createdAt,
    });
    emit('compute.intent.recorded', { intentId, correlationId, tier, profileId: profile.profileId });

    if (!driver || typeof driver.create !== 'function') {
      throw makeError('driver-unavailable', `No compute driver supplied for Tier ${tier} profile "${profile.profileId}"`);
    }

    // Invoke billable cloud provider AFTER intent is durably persisted!
    const createRes = await driver.create({
      intentId,
      correlationId,
      profile,
      budgetUsd: cost,
      expiresAt,
      trustScope: effTrust,
      dataScope: effData,
      credentialScope: effCred,
    });

    if (createRes?.status === 'awaiting-interactive') {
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

    const instance = registerInstance({
      instanceId: createRes?.instanceId || `comp-${randomUUID().slice(0, 10)}`,
      profileId: profile.profileId,
      engine: profile.engine,
      imageDigest: createRes?.imageDigest || profile.imageDigest || null,
      trustScope: effTrust,
      dataScope: effData,
      credentialScope: effCred,
      status: 'running',
      providerHandle: createRes?.providerHandle || null,
      correlationId,
      metadata: createRes?.metadata || {},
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
    const pending = listIntents({ profileId }).filter(i => i.status === 'pending-create' || i.status === 'awaiting-interactive');
    const resumed = [];
    const cleanedUp = [];
    const billingExceptions = [];
    const confirmedAbsent = [];

    for (const intent of pending) {
      const profile = getProfile(intent.profileId);
      const found = await lookupByCorrelation({ correlationId: intent.correlationId, intent });
      if (!found || found.exists === false) {
        const absent = saveIntent({ ...intent, status: 'confirmed-absent' });
        confirmedAbsent.push(absent);
        continue;
      }

      const expired = Date.parse(intent.expiresAt) <= nowMs();
      const healthyAndUsable = found.state === 'running' && !expired && found.unused !== true;
      if (healthyAndUsable) {
        const inst = registerInstance({
          instanceId: found.instanceId || `comp-${intent.correlationId}`,
          profileId: intent.profileId,
          engine: profile?.engine || 'cloud-vm',
          trustScope: intent.trustScope || 'default',
          dataScope: intent.dataScope || 'default',
          credentialScope: intent.credentialScope || 'default',
          status: 'running',
          providerHandle: found.providerHandle || found.instanceId,
          correlationId: intent.correlationId,
        });
        const done = saveIntent({
          ...intent,
          status: 'ready',
          providerHandle: found.providerHandle || inst.instanceId,
          instanceId: inst.instanceId,
          reconciledAt: currentIso(),
        });
        resumed.push({ intent: done, instance: inst });
        continue;
      }

      // Unused or expired provisional VM discovered on provider: clean up ONLY if preauthorized!
      if (intent.cleanupPreauthorized && typeof deleteProvisional === 'function') {
        try {
          await deleteProvisional({ providerHandle: found.providerHandle || found.instanceId, correlationId: intent.correlationId, intent });
          const cleaned = saveIntent({
            ...intent,
            status: 'cleaned-up',
            providerHandle: found.providerHandle || found.instanceId,
            cleanedAt: currentIso(),
          });
          cleanedUp.push(cleaned);
          continue;
        } catch (delErr) {
          const ex = saveIntent({
            ...intent,
            status: 'billing-exception',
            providerHandle: found.providerHandle || found.instanceId,
            billingException: {
              reason: `Preauthorized cleanup failed: ${delErr?.message || String(delErr)}`,
              providerState: found.state || 'unknown',
              stoppedIsNotZeroCost: true,
              actionRequired: 'Verify and delete provisional cloud VM manually to halt ongoing disk/IP/compute billing.',
            },
          });
          billingExceptions.push(ex);
          continue;
        }
      }

      // Not preauthorized for automatic deletion -> surface ONE actionable billing exception!
      const ex = saveIntent({
        ...intent,
        status: 'billing-exception',
        providerHandle: found.providerHandle || found.instanceId,
        billingException: {
          reason: expired ? 'Provisional cloud VM expired without preauthorized cleanup' : `Orphaned provisional VM found in state "${found.state || 'unknown'}"`,
          providerState: found.state || 'unknown',
          stoppedIsNotZeroCost: true,
          actionRequired: 'Delete or adopt provisional cloud VM; note that a stopped VM is not necessarily zero-cost.',
        },
      });
      billingExceptions.push(ex);
    }

    return {
      reconciledCount: pending.length,
      resumed,
      cleanedUp,
      confirmedAbsent,
      billingExceptions,
    };
  }

  // --- Managed Container / Codespace Reuse Pools ---

  function listActiveLeases(instanceId) {
    return db.prepare("SELECT * FROM compute_leases WHERE instance_id = ? AND status = 'active' ORDER BY created_at ASC")
      .all(instanceId)
      .map(r => JSON.parse(String(r.doc_json)));
  }

  function listUnsettledCustody(instanceId) {
    return db.prepare("SELECT * FROM subvenue_custody WHERE instance_id = ? AND status != 'settled' ORDER BY updated_at ASC")
      .all(instanceId)
      .map(r => ({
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
      db.prepare("SELECT assigned_port FROM compute_leases WHERE instance_id = ? AND status = 'active' AND assigned_port IS NOT NULL")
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
  async function acquireExclusiveLease({
    instanceId,
    ownerId,
    threadId = null,
    trustScope = 'default',
    dataScope = 'default',
    credentialScope = 'default',
    stopPriorProcesses = null,
  } = {}) {
    const inst = getInstance(instanceId);
    if (!inst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
    const safeOwner = assertSafeId(ownerId, 'ownerId');

    // Incompatible trust/data/credential scope ALWAYS requires fresh isolated compute!
    if (!isTrustScopeCompatible(inst, { trustScope, dataScope, credentialScope })) {
      throw makeError(
        'incompatible-trust-scope',
        `Cannot reuse instance "${instanceId}" (${inst.trustScope}/${inst.dataScope}/${inst.credentialScope}) for (${trustScope}/${dataScope}/${credentialScope}); fresh isolated compute from an immutable image is required`,
        { requiresFreshCompute: true },
      );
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

    // Stop any lingering prior tracked processes BEFORE advancing incarnation and granting exclusive lease!
    const priorPids = Array.isArray(inst.activeProcesses) ? [...inst.activeProcesses] : [];
    if (priorPids.length > 0) {
      if (typeof stopPriorProcesses !== 'function') {
        throw makeError('prior-processes-active', `Cannot commandeer "${instanceId}": ${priorPids.length} prior process(es) still active and no stopPriorProcesses verifier supplied`);
      }
      await stopPriorProcesses({ instanceId, pids: priorPids });
    }

    const nextIncarnation = Number(inst.incarnation || 1) + 1;
    const leaseId = `lease-ex-${randomUUID().slice(0, 12)}`;
    const fenceToken = `ft-${randomUUID()}`;
    const nowIso = currentIso();

    const updatedInst = { ...inst, mode: 'exclusive', incarnation: nextIncarnation, activeProcesses: [], updatedAt: nowIso };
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

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE compute_instances SET mode = ?, incarnation = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
        .run('exclusive', nextIncarnation, JSON.stringify(updatedInst), nowIso, instanceId);
      db.prepare(`
        INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, fence_token, incarnation, status, doc_json, created_at, updated_at)
        VALUES (?, ?, 'exclusive', ?, ?, ?, ?, 'active', ?, ?, ?)
      `).run(leaseId, instanceId, safeOwner, threadId || null, fenceToken, nextIncarnation, JSON.stringify(leaseDoc), nowIso, nowIso);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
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
    trustScope = 'default',
    dataScope = 'default',
    credentialScope = 'default',
  } = {}) {
    const inst = getInstance(instanceId);
    if (!inst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
    const safeOwner = assertSafeId(ownerId, 'ownerId');
    const safeThread = assertSafeId(threadId, 'threadId');
    const safeBinding = assertSafeVaultBinding(accountBinding, 'accountBinding');

    if (!isTrustScopeCompatible(inst, { trustScope, dataScope, credentialScope })) {
      throw makeError(
        'incompatible-trust-scope',
        `Cannot share instance "${instanceId}" across incompatible trust/data/credential scopes; fresh isolated compute is required`,
        { requiresFreshCompute: true },
      );
    }

    const active = listActiveLeases(instanceId);
    if (inst.mode === 'exclusive' && active.some(l => l.mode === 'exclusive')) {
      throw makeError('exclusive-lease-held', `Instance "${instanceId}" is currently held under an exclusive Commandeer lease`);
    }

    const leaseId = `subv-${randomUUID().slice(0, 12)}`;
    const custodyId = `cust-${randomUUID().slice(0, 12)}`;
    const fenceToken = `ft-${randomUUID()}`;
    const assignedPort = allocateUniquePort(instanceId);
    const scratchDir = `/tmp/aperture-subvenues/${leaseId}/scratch`;
    const configDir = `/tmp/aperture-subvenues/${leaseId}/config`;
    const workspacePath = `/workspaces/aperture-subvenues/${leaseId}`;
    const nowIso = currentIso();

    const leaseDoc = {
      schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
      leaseId,
      instanceId,
      mode: 'shared',
      ownerId: safeOwner,
      threadId: safeThread,
      repoKey: repoKey || null,
      fenceToken,
      incarnation: Number(inst.incarnation || 1),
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

    const updatedInst = { ...inst, mode: 'shared', updatedAt: nowIso };
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE compute_instances SET mode = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
        .run('shared', JSON.stringify(updatedInst), nowIso, instanceId);
      db.prepare(`
        INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, fence_token, incarnation, status, assigned_port, scratch_dir, config_dir, account_binding, doc_json, created_at, updated_at)
        VALUES (?, ?, 'shared', ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)
      `).run(
        leaseId, instanceId, safeOwner, safeThread, fenceToken, Number(inst.incarnation || 1),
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

    emit('compute.lease.subvenue', { instanceId, leaseId, assignedPort, threadId: safeThread });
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
  async function releaseLease({ leaseId, dirtyState = 'clean', stopAttributablePids = null } = {}) {
    const row = db.prepare('SELECT * FROM compute_leases WHERE lease_id = ?').get(assertSafeId(leaseId, 'leaseId'));
    if (!row) throw makeError('not-found', `Compute lease not found: ${leaseId}`);
    const doc = JSON.parse(String(row.doc_json));
    if (row.status === 'released') return { released: true, alreadyReleased: true, lease: doc };

    const trackedPids = Array.isArray(doc.trackedPids) ? [...doc.trackedPids] : [];
    if (trackedPids.length > 0) {
      if (typeof stopAttributablePids !== 'function') {
        throw makeError('processes-running', `Cannot release lease "${leaseId}": ${trackedPids.length} attributable PID(s) still tracked and no stopAttributablePids callback supplied`);
      }
      await stopAttributablePids({ leaseId, instanceId: row.instance_id, pids: trackedPids });
    }

    const nowIso = currentIso();
    const isDirty = String(dirtyState || 'clean').toLowerCase() !== 'clean';
    const nextDoc = { ...doc, status: 'released', trackedPids: [], releasedAt: nowIso, updatedAt: nowIso };

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare("UPDATE compute_leases SET status = 'released', doc_json = ?, updated_at = ? WHERE lease_id = ?")
        .run(JSON.stringify(nextDoc), nowIso, leaseId);
      if (doc.custodyId) {
        if (isDirty) {
          db.prepare("UPDATE subvenue_custody SET dirty_state = 'dirty', status = 'unsettled-dirty', updated_at = ? WHERE custody_id = ?")
            .run(nowIso, doc.custodyId);
        } else {
          db.prepare("UPDATE subvenue_custody SET dirty_state = 'clean', status = 'settled', updated_at = ? WHERE custody_id = ?")
            .run(nowIso, doc.custodyId);
        }
      }
      const remainingActive = db.prepare("SELECT COUNT(*) AS cnt FROM compute_leases WHERE instance_id = ? AND status = 'active'").get(row.instance_id)?.cnt || 0;
      if (remainingActive === 0) {
        const inst = getInstance(row.instance_id);
        if (inst) {
          const nextInst = { ...inst, mode: 'idle', updatedAt: nowIso };
          db.prepare("UPDATE compute_instances SET mode = 'idle', doc_json = ?, updated_at = ? WHERE instance_id = ?")
            .run(JSON.stringify(nextInst), nowIso, row.instance_id);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return {
      released: true,
      disposable: !isDirty,
      custodyRetained: isDirty,
      lease: nextDoc,
    };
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
    registerLeaseProcess,
    verifyLeaseHandle,
    releaseLease,
    listActiveLeases,
    listUnsettledCustody,
    settleSubVenueCustody,
    close,
  };
}
