import { randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, lstatSync, mkdirSync, openSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { assertTreeContainsNoSecrets } from './blueprint.mjs';
import { COMPUTE_POOL_SCHEMA_VERSION, snapshotComputeConnection } from './compute-snapshot.mjs';
import { assertSafeDatabasePaths, secureWindowsDatabasePaths } from './forum-store.mjs';
import { assertNoInterruptedRestore, StateStoreError } from './state-store.mjs';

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

export { COMPUTE_POOL_SCHEMA_VERSION };

const ALLOWED_TIERS = new Set(['A', 'B', 'C']);
const UNRESOLVED_INTENT_STATUSES = ['pending-create', 'awaiting-interactive', 'billing-exception', 'cleaning-up'];
const UNRESOLVED_INTENT_FILTER = `status IN (${UNRESOLVED_INTENT_STATUSES.map(() => '?').join(', ')})`;
const ALLOWED_ENGINES = new Set(['worktree', 'podman', 'docker', 'nerdctl', 'codespace', 'cloud-vm']);
const BILLABLE_ENGINES = new Set(['codespace', 'cloud-vm']);
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const SAFE_VAULT_BINDING_RE = /^[a-z0-9][a-z0-9._:/@-]{1,127}$/iu;
const RAW_SECRET_RE = /(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|bearer\s+\S+|basic\s+\S+)/iu;

function makeError(code, message, detail = null) {
  return new StateStoreError(code, message, detail ?? undefined);
}

export class ComputeCreateNotSentError extends StateStoreError {
  constructor(err) {
    super(err?.code || 'driver-unavailable', err?.message || 'The compute create or continuation request was not sent', err?.detail);
  }
}

function assertTierEngine(tier, engine) {
  if (tier === 'A' && BILLABLE_ENGINES.has(engine)) {
    throw makeError('invalid-input', `Billable compute engine "${engine}" requires Tier B or C`);
  }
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
  try { assertTreeContainsNoSecrets(trimmed, label); } catch {
    throw makeError('invalid-input', `Invalid ${label}: credentials must be referenced by Vault binding ID`);
  }
  if (RAW_SECRET_RE.test(trimmed) || trimmed.includes('..') || trimmed.includes('://') || !SAFE_VAULT_BINDING_RE.test(trimmed)) {
    throw makeError('invalid-input', `Invalid ${label}: expected Vault binding ID (e.g. vault:github/personal)`);
  }
  return trimmed;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function instanceWorkspace(instance) {
  return [instance?.workspacePath, instance?.metadata?.workspacePath, instance?.metadata?.workspace, instance?.workspace]
    .find(path => typeof path === 'string' && path.trim()) || null;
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
    dbPath = resolve(dbPath);
    assertSafeDatabasePaths(dbPath, makeError);
    assertNoInterruptedRestore(dbPath);
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    const files = ['', '-wal', '-shm', '-journal'].map(suffix => `${dbPath}${suffix}`);
    for (const file of files) {
      const stat = lstatSync(file, { throwIfNoEntry: false });
      if (stat && (!stat.isFile() || stat.nlink !== 1)) {
        throw makeError('unsafe-path', 'Compute SQLite needs regular, unlinked database and sidecar files');
      }
    }
    secureWindowsDatabasePaths(dbPath, makeError);
    for (const file of files) tightenPrivateFile(file);
    if (!existsSync(dbPath) && process.platform !== 'win32') {
      try { const fd = openSync(dbPath, 'wx', 0o600); closeSync(fd); } catch {}
    }
    assertSafeDatabasePaths(dbPath, makeError);
  }

  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(dbPath);
  const currentIso = () => new Date(nowMs()).toISOString();

  try {
    const metaExists = db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'meta'").get();
    const existingVer = metaExists ? db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion') : null;
    if (existingVer && Number(existingVer.value) > COMPUTE_POOL_SCHEMA_VERSION) {
      throw makeError('unsupported-schema', `Unsupported compute-pools schemaVersion ${existingVer.value}`);
    }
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
    CREATE INDEX IF NOT EXISTS idx_compute_intents_status_profile ON compute_intents(status, profile_id);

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
    CREATE INDEX IF NOT EXISTS idx_compute_instances_worktree_venue
      ON compute_instances(json_extract(doc_json, '$.metadata.venueId')) WHERE engine = 'worktree';

    CREATE TABLE IF NOT EXISTS subvenue_custody (
      custody_id TEXT PRIMARY KEY,
      instance_id TEXT NOT NULL,
      lease_id TEXT,
      thread_id TEXT NOT NULL,
      repo_key TEXT,
      workspace_path TEXT NOT NULL,
      relocation_ref TEXT,
      dirty_state TEXT NOT NULL DEFAULT 'clean',
      status TEXT NOT NULL DEFAULT 'active',
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_subvenue_custody_inst ON subvenue_custody(instance_id, status);
  `);

    if (dbPath !== ':memory:') {
      assertSafeDatabasePaths(dbPath, makeError);
      tightenPrivateFile(dbPath);
      tightenPrivateFile(`${dbPath}-wal`);
      tightenPrivateFile(`${dbPath}-shm`);
    }

    if (!existingVer) {
      db.prepare('INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(COMPUTE_POOL_SCHEMA_VERSION));
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      if (!db.prepare('PRAGMA table_info(subvenue_custody)').all().some(column => column.name === 'relocation_ref')) {
        db.exec('ALTER TABLE subvenue_custody ADD COLUMN relocation_ref TEXT');
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  } catch (err) {
    try { db.close(); } catch {}
    throw err;
  }

  function emit(type, detail = {}) {
    if (typeof onEvent === 'function') {
      try { onEvent({ type, timestamp: currentIso(), ...detail }); } catch {}
    }
  }

  async function whileWritable(assertWritable, effect) {
    assertWritable();
    try {
      return await effect();
    } finally {
      assertWritable();
    }
  }

  function transaction(write, assertWritable = () => {}) {
    db.exec('BEGIN IMMEDIATE');
    try {
      assertWritable();
      const result = write();
      assertWritable();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  // --- Profiles & Quotas ---

  function upsertProfile(input, { assertWritable } = {}) {
    return transaction(() => writeProfile(input), assertWritable);
  }

  function writeProfile(input) {
    if (!isPlainObject(input)) throw makeError('invalid-input', 'Profile must be an object');
    try {
      assertTreeContainsNoSecrets(input, 'compute profile');
    } catch {
      throw makeError('invalid-input', 'Compute profile contains invalid credential material or exceeds safe nesting; use an Aperture Vault binding reference instead');
    }
    for (const flag of ['permissionGrant', 'cleanupPreauthorized']) {
      if (input[flag] !== undefined && typeof input[flag] !== 'boolean') {
        throw makeError('invalid-input', `${flag} must be a boolean`);
      }
    }
    const profileId = assertSafeId(input.profileId, 'profileId');
    const existing = db.prepare('SELECT doc_json FROM compute_profiles WHERE profile_id = ?').get(profileId);
    const prev = existing ? JSON.parse(String(existing.doc_json)) : {};
    const tier = String(input.tier || prev.tier || 'A').trim().toUpperCase();
    if (!ALLOWED_TIERS.has(tier)) throw makeError('invalid-input', `Invalid compute tier "${tier}" (expected A|B|C)`);
    const defaultEngine = tier === 'A' ? 'podman' : (tier === 'B' ? 'codespace' : 'cloud-vm');
    const engine = String(input.engine || prev.engine || defaultEngine).trim().toLowerCase();
    if (!ALLOWED_ENGINES.has(engine)) throw makeError('invalid-input', `Invalid compute engine "${engine}"`);
    assertTierEngine(tier, engine);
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
        defaultEstimatedCostUsd: input.quota?.defaultEstimatedCostUsd,
      },
      permissionGrant: input.permissionGrant !== undefined
        ? input.permissionGrant
        : tier === 'B' && prev.tier !== 'B' ? false : (prev.permissionGrant ?? (tier === 'A')) === true,
      cleanupPreauthorized: input.cleanupPreauthorized ?? (prev.cleanupPreauthorized === true),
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

  function registerInstance(input, { assertWritable } = {}) {
    return transaction(() => writeInstance(input), assertWritable);
  }

  function writeInstance(input) {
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
    if (existing && (
      (doc.providerHandle || null) !== (prevDoc.providerHandle || null)
      || (doc.metadata?.providerMachineId || null) !== (prevDoc.metadata?.providerMachineId || null)
      || (doc.providerMachineId || null) !== (prevDoc.providerMachineId || null)
      || (doc.metadata?.driverRole || null) !== (prevDoc.metadata?.driverRole || null)
    )) {
      throw makeError('conflict', `Cannot mutate provider identity on existing compute instance "${instanceId}"`);
    }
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

  function hasExclusiveVenueLease(venueId) {
    return Boolean(db.prepare(`
      SELECT 1 FROM compute_instances i JOIN compute_leases l ON l.instance_id = i.instance_id
      WHERE i.engine = 'worktree' AND json_extract(i.doc_json, '$.metadata.venueId') = ?
        AND l.mode = 'exclusive' AND l.status IN ('commandeering', 'active', 'releasing')
      LIMIT 1
    `).get(assertSafeId(venueId, 'venueId')));
  }

  function listIntents({ status = null, profileId = null, unresolvedOnly = false } = {}) {
    const clauses = [];
    const params = [];
    if (status) { clauses.push('status = ?'); params.push(status); }
    if (unresolvedOnly) {
      clauses.push(UNRESOLVED_INTENT_FILTER);
      params.push(...UNRESOLVED_INTENT_STATUSES);
    }
    if (profileId) { clauses.push('profile_id = ?'); params.push(profileId); }
    const sql = `SELECT doc_json FROM compute_intents${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''} ORDER BY created_at ASC`;
    return db.prepare(sql).all(...params).map(r => JSON.parse(String(r.doc_json)));
  }

  function listUnresolvedIntentProfileIds() {
    return db.prepare(`SELECT DISTINCT profile_id FROM compute_intents WHERE ${UNRESOLVED_INTENT_FILTER}`)
      .all(...UNRESOLVED_INTENT_STATUSES).map(row => row.profile_id);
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
  const inProcessCommandeeringLeases = new Map(); // leaseId -> Promise<result>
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

  function writeIntentIfCurrent(intent, allowedStatuses, patch) {
    const allowed = Array.isArray(allowedStatuses) ? allowedStatuses : [allowedStatuses];
    const nowIso = currentIso();
    const doc = { ...intent, ...patch, updatedAt: nowIso };
    const placeholders = allowed.map(() => '?').join(', ');
    // Include the original document because two writes can share a millisecond.
    const res = db.prepare(
      `UPDATE compute_intents SET status = ?, provider_handle = ?, doc_json = ?, updated_at = ?
       WHERE intent_id = ? AND updated_at = ? AND doc_json = ? AND status IN (${placeholders})`,
    ).run(doc.status, doc.providerHandle || null, JSON.stringify(doc), nowIso, doc.intentId, intent.updatedAt, JSON.stringify(intent), ...allowed);
    if (!res || Number(res.changes || 0) === 0) return null;
    return doc;
  }

  function saveIntentIfStatusIn(intent, allowedStatuses, patch, assertWritable) {
    return transaction(() => writeIntentIfCurrent(intent, allowedStatuses, patch), assertWritable);
  }

  const scopeKeys = ['trustScope', 'dataScope', 'credentialScope'];
  const effectiveScopes = (request, defaults) => Object.fromEntries(scopeKeys.map(key => [
    key, String(request[key] ?? (defaults[key] || 'default')).trim().toLowerCase(),
  ]));
  const matchesExplicitScopes = (request, intent) => scopeKeys.every(key =>
    request[key] == null || !intent[key] || String(request[key]).trim().toLowerCase() === intent[key]);
  const usableProviderReference = value => typeof value === 'string' && Boolean(value.trim());
  const isTerminalAbsence = found => found?.exists === false && found.terminal === true;
  const expiredInteractive = intent => intent.status !== 'ready'
    && (intent.status === 'awaiting-interactive' || Boolean(intent.resumeToken))
    && Date.parse(intent.expiresAt) <= nowMs();
  const findIntentByKey = (scopedKey, rawKey) =>
    db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(scopedKey)
    || db.prepare('SELECT doc_json FROM compute_intents WHERE idempotency_key = ?').get(rawKey);

  async function provisionCompute(opts = {}) {
    const assertWritable = opts.assertWritable ?? (() => {});
    assertWritable();
    if (opts.operatorGrant !== undefined && typeof opts.operatorGrant !== 'boolean') {
      throw makeError('invalid-input', 'operatorGrant must be a boolean');
    }
    const profile = getProfile(opts.profileId);
    if (!profile) throw makeError('not-found', `Compute profile not found: ${opts.profileId}`);
    const safeActor = String(opts.actor || 'agent').trim() || 'agent';
    for (const key of scopeKeys) {
      if (opts[key] != null && (typeof opts[key] !== 'string' || !opts[key].trim())) {
        throw makeError('invalid-input', `${key} must be a non-empty scope`);
      }
    }
    if (opts.idempotencyKey != null && typeof opts.idempotencyKey !== 'string') {
      throw makeError('invalid-input', 'idempotencyKey must be a string');
    }
    const rawIdemKey = opts.idempotencyKey?.trim() || null;
    const scopedIdemKey = rawIdemKey ? `${safeActor}\0${rawIdemKey}` : null;
    if (opts.resumeToken) return provisionComputeInternal(opts, profile, safeActor, rawIdemKey, scopedIdemKey);
    if (scopedIdemKey && inFlightCreations.has(scopedIdemKey)) {
      const inflight = inFlightCreations.get(scopedIdemKey);
      if (
        inflight.profileId !== profile.profileId
        || !matchesExplicitScopes(opts, inflight.scopes)
      ) {
        throw makeError('conflict', `idempotencyKey "${rawIdemKey}" is already in flight with a different profile or trust/data/credential scope`);
      }
      const res = await whileWritable(assertWritable, () => inflight.promise);
      return { ...res, deduplicated: true };
    }
    const run = provisionComputeInternal(opts, profile, safeActor, rawIdemKey, scopedIdemKey);
    if (scopedIdemKey) {
      const current = findIntentByKey(scopedIdemKey, rawIdemKey);
      inFlightCreations.set(scopedIdemKey, {
        profileId: profile.profileId,
        scopes: current ? JSON.parse(String(current.doc_json)) : effectiveScopes(opts, profile),
        promise: run,
      });
      try { return await run; } finally { inFlightCreations.delete(scopedIdemKey); }
    }
    return run;
  }

  function finalizeProvisionedInstance(intent, profile, result, { allowedStatuses = null, assertWritable } = {}) {
    const creatingProfile = intent.profileSnapshot || profile;
    const instanceId = usableProviderReference(result.instanceId) ? result.instanceId.trim() : `comp-${intent.correlationId}`;
    const providerHandle = [result.providerHandle, result.instanceId, intent.providerHandle].find(usableProviderReference);
    const workspacePath = instanceWorkspace(result);
    if (!providerHandle) throw makeError('driver-failed', `Provider returned no usable handle for intent "${intent.intentId}"`);
    const ready = { status: 'ready', providerHandle, instanceId, providerOperation: null,
      ...(allowedStatuses ? { reconciledAt: currentIso() } : {}) };
    return transaction(() => {
      const done = writeIntentIfCurrent(intent, allowedStatuses || 'pending-create', ready);
      if (!done) return null;
      const instance = writeInstance({
        instanceId,
        profileId: intent.profileId,
        engine: intent.engine || creatingProfile?.engine || 'cloud-vm',
        imageDigest: result.imageDigest || creatingProfile?.imageDigest || null,
        ...(workspacePath ? { workspacePath } : {}),
        trustScope: intent.trustScope || 'default',
        dataScope: intent.dataScope || 'default',
        credentialScope: intent.credentialScope || 'default',
        status: 'running',
        providerHandle,
        correlationId: intent.correlationId,
        metadata: {
          ...(result.metadata || {}),
          providerMachineId: intent.providerMachineId || null,
          driverRole: intent.driverRole || profile?.driver || profile?.engine || null,
        },
      });
      return { intent: done, instance };
    }, assertWritable);
  }

  function replayIntent(intent) {
    return {
      status: intent.status,
      tier: intent.tier,
      deduplicated: true,
      intent,
      instance: intent.instanceId ? getInstance(intent.instanceId) : null,
      ...(intent.status === 'awaiting-interactive' ? {
        interactivePrompt: intent.interactivePrompt,
        resumeToken: intent.resumeToken,
      } : {}),
    };
  }

  function applyInteractiveResumeResult({ intent, resRes, profile, assertWritable }) {
    assertWritable();
    if (!resRes || typeof resRes !== 'object') return null;
    const { tier } = intent;
    const explicitStatus = typeof resRes.status === 'string' ? resRes.status.trim().toLowerCase() : null;
    if (explicitStatus === 'awaiting-interactive') {
      const updated = saveIntentIfStatusIn(intent, 'awaiting-interactive', {
        status: 'awaiting-interactive',
        providerOperation: null,
        providerHandle: resRes.providerHandle ?? intent.providerHandle ?? null,
        interactivePrompt: resRes.interactivePrompt || intent.interactivePrompt || 'Complete interactive sign-in / MFA to finish VM enrollment',
        resumeToken: resRes.resumeToken || intent.resumeToken,
      }, assertWritable);
      if (!updated) throw makeError('conflict', `Compute intent "${intent.intentId}" changed during continuation`);
      return {
        status: 'awaiting-interactive',
        tier,
        intent: updated,
        interactivePrompt: updated.interactivePrompt,
        resumeToken: updated.resumeToken,
      };
    }
    const isReady = [resRes.instanceId, resRes.providerHandle].some(usableProviderReference)
      && (explicitStatus === null || explicitStatus === 'ready' || explicitStatus === 'running');
    if (!isReady) return null;
    const done = finalizeProvisionedInstance(intent, profile, resRes, { allowedStatuses: ['awaiting-interactive'], assertWritable });
    if (!done) throw makeError('conflict', `Compute intent "${intent.intentId}" changed during continuation`);
    emit('compute.provisioned', { tier, profileId: profile.profileId, instanceId: done.instance.instanceId, intentId: intent.intentId });
    return { status: 'ready', tier, ...done };
  }

  async function provisionComputeInternal({
    resumeToken = null,
    estimatedCostUsd,
    ttlSec = 3600,
    operatorGrant = false,
    driver = null,
    resolveDriver = null,
    assertWritable = () => {},
    trustScope = null,
    dataScope = null,
    credentialScope = null,
  }, profile, safeActor, rawIdemKey, scopedIdemKey) {
    assertWritable();
    const requestedScopes = { trustScope, dataScope, credentialScope };
    let retryOf = null;
    const getDriver = intent => {
      const selected = resolveDriver ? resolveDriver(intent) : driver;
      if (intent?.providerMachineId && selected?.providerMachineId !== intent.providerMachineId) return null;
      if (intent?.driverRole && selected?.driverRole && selected.driverRole !== intent.driverRole) return null;
      return selected;
    };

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
          const otherByKey = findIntentByKey(scopedIdemKey, rawIdemKey);
          if (otherByKey && JSON.parse(String(otherByKey.doc_json)).intentId !== matchingByToken.intentId) {
            throw makeError('conflict', 'idempotencyKey belongs to a different compute intent than resumeToken');
          }
        }
        if (matchingByToken.actor !== safeActor) {
          throw makeError('forbidden', 'resumeToken belongs to another principal');
        }
        if (!matchesExplicitScopes(requestedScopes, matchingByToken)) {
          throw makeError('conflict', 'resumeToken scope does not match requested trust/data/credential scopes');
        }
        if (matchingByToken.status === 'ready') return replayIntent(matchingByToken);
        const resumeDriver = getDriver(matchingByToken);
        if (matchingByToken.status !== 'awaiting-interactive') {
          throw makeError('conflict', `Compute intent "${matchingByToken.intentId}" is "${matchingByToken.status}" and can no longer be resumed`);
        }
        if (Date.parse(matchingByToken.expiresAt) <= nowMs()) {
          throw makeError('expired', `Compute intent "${matchingByToken.intentId}" has expired and can no longer be resumed`);
        }
        if (typeof resumeDriver?.resumeInteractive === 'function') {
          const resumeKey = `${safeActor}\0${matchingByToken.intentId}`;
          if (inFlightResumes.has(resumeKey)) {
            const shared = await whileWritable(assertWritable, () => inFlightResumes.get(resumeKey));
            return { ...shared, deduplicated: true };
          }
          if (matchingByToken.providerOperation) return replayIntent(matchingByToken);
          const resuming = saveIntentIfStatusIn(matchingByToken, 'awaiting-interactive', {
            providerOperation: { kind: 'resume', operationId: randomUUID() },
          }, assertWritable);
          if (!resuming) throw makeError('conflict', `Compute intent "${matchingByToken.intentId}" changed before continuation`);
          acquireLiveIntentGuard(matchingByToken.intentId);
          const resumePromise = Promise.resolve().then(async () => {
            try {
              if (Date.parse(matchingByToken.expiresAt) <= nowMs()) {
                throw new ComputeCreateNotSentError(makeError('expired', `Compute intent "${matchingByToken.intentId}" has expired and can no longer be resumed`));
              }
              const resRes = await whileWritable(assertWritable, () => resumeDriver.resumeInteractive({
                intent: structuredClone(resuming),
                operationId: resuming.providerOperation.operationId,
                resumeToken: tokStr,
                profile: structuredClone(matchingByToken.profileSnapshot || {
                  ...profile,
                  tier: matchingByToken.tier,
                  engine: matchingByToken.engine || profile.engine,
                  driver: matchingByToken.driverRole || profile.driver,
                  ...effectiveScopes({}, matchingByToken),
                }),
              }));
              return applyInteractiveResumeResult({ intent: resuming, resRes, profile, assertWritable }) || replayIntent(resuming);
            } catch (err) {
              if (err instanceof ComputeCreateNotSentError) {
                saveIntentIfStatusIn(resuming, 'awaiting-interactive', { providerOperation: null }, assertWritable);
              }
              throw err;
            } finally {
              releaseLiveIntentGuard(matchingByToken.intentId);
            }
          }).finally(() => { inFlightResumes.delete(resumeKey); });
          inFlightResumes.set(resumeKey, resumePromise);
          return await resumePromise;
        }
        return replayIntent(matchingByToken);
      }
    }

    // Principal-scoped, scope-validated idempotency lookup BEFORE checking quota or spending!
    if (scopedIdemKey) {
      const existingRow = findIntentByKey(scopedIdemKey, rawIdemKey);
      if (existingRow) {
        const existingIntent = JSON.parse(String(existingRow.doc_json));
        if (existingIntent.actor && existingIntent.actor !== safeActor) {
          throw makeError('forbidden', `idempotencyKey "${rawIdemKey}" belongs to another principal`);
        }
        if (
          existingIntent.profileId !== profile.profileId
          || !matchesExplicitScopes(requestedScopes, existingIntent)
        ) {
          throw makeError('conflict', `idempotencyKey "${rawIdemKey}" was already used with a different profile or trust/data/credential scope`);
        }
        if (existingIntent.status === 'ready') return replayIntent(existingIntent);
        const retryDriver = getDriver(existingIntent);
        if (isLiveIntentGuarded(existingIntent.intentId)) return replayIntent(existingIntent);
        if (expiredInteractive(existingIntent)) {
          throw makeError('expired', `Interactive compute intent "${existingIntent.intentId}" expired; obtain renewed authorization and use a new idempotencyKey`);
        }
        // Correlation-based reconciliation on retry for pending-create / awaiting-interactive intents!
        if (
          (existingIntent.status === 'pending-create' || existingIntent.status === 'awaiting-interactive')
          && typeof retryDriver?.lookupByCorrelation === 'function'
        ) {
          acquireLiveIntentGuard(existingIntent.intentId);
          let found;
          try {
            found = await whileWritable(assertWritable, () =>
              retryDriver.lookupByCorrelation({ correlationId: existingIntent.correlationId, intent: existingIntent }));
          } finally {
            releaseLiveIntentGuard(existingIntent.intentId);
          }
          assertWritable();
          const refreshedRow = db.prepare('SELECT doc_json FROM compute_intents WHERE intent_id = ?').get(existingIntent.intentId);
          if (isLiveIntentGuarded(existingIntent.intentId) || refreshedRow?.doc_json !== existingRow.doc_json) {
            return replayIntent(refreshedRow ? JSON.parse(String(refreshedRow.doc_json)) : existingIntent);
          }
          if (expiredInteractive(existingIntent)) {
            throw makeError('expired', `Interactive compute intent "${existingIntent.intentId}" expired; obtain renewed authorization and use a new idempotencyKey`);
          }
          if (found && found.exists !== false && found.state === 'running' && found.unused !== true
            && [found.instanceId, found.providerHandle, existingIntent.providerHandle].some(usableProviderReference)) {
            const done = finalizeProvisionedInstance(existingIntent, profile, found, {
              allowedStatuses: ['pending-create', 'awaiting-interactive'],
              assertWritable,
            });
            if (done) return { status: 'ready', deduplicated: true, tier: existingIntent.tier, ...done };
            const currentRow = db.prepare('SELECT doc_json FROM compute_intents WHERE intent_id = ?').get(existingIntent.intentId);
            if (currentRow) return replayIntent(JSON.parse(String(currentRow.doc_json)));
          }
          if (isTerminalAbsence(found) && existingIntent.status !== 'awaiting-interactive') {
            const marked = saveIntentIfStatusIn(existingIntent, 'pending-create', {
              status: 'confirmed-absent', providerOperation: null,
            }, assertWritable);
            if (marked) Object.assign(existingIntent, marked);
          }
        }
        // Allow retry creation ONLY after confirmed absence; otherwise replay the existing intent!
        if (existingIntent.status !== 'confirmed-absent') return replayIntent(existingIntent);
        retryOf = existingIntent;
      }
    }

    const tier = retryOf?.tier || profile.tier;
    const scopes = effectiveScopes(requestedScopes, retryOf || profile);
    const creatingProfile = { ...(retryOf?.profileSnapshot || profile), ...scopes };
    assertTierEngine(tier, retryOf?.engine || creatingProfile.engine);
    const intentId = retryOf?.intentId || `cint-${randomUUID().slice(0, 12)}`;
    const correlationId = retryOf?.correlationId || `corr-${randomUUID().slice(0, 12)}`;
    const createdAt = retryOf?.createdAt || currentIso();
    function reserveIntent(intent) {
      if (!retryOf) return saveIntent(intent);
      // Absence is only a snapshot: the original create may still reach the provider.
      const reserved = { ...retryOf, ...intent, idempotencyKey: retryOf.idempotencyKey, updatedAt: currentIso() };
      const result = db.prepare(`
        UPDATE compute_intents SET status = 'pending-create', provider_handle = NULL, budget_usd = ?,
          expires_at = ?, doc_json = ?, updated_at = ?
        WHERE intent_id = ? AND status = 'confirmed-absent' AND doc_json = ?
      `).run(reserved.budgetUsd, reserved.expiresAt, JSON.stringify(reserved), reserved.updatedAt, intentId, JSON.stringify(retryOf));
      if (!result.changes) throw makeError('conflict', `Compute intent "${intentId}" changed during retry`);
      return reserved;
    }
    const getBinding = selectedDriver => ({
      engine: creatingProfile.engine,
        driverRole: selectedDriver?.driverRole || retryOf?.driverRole || creatingProfile.driver || creatingProfile.engine,
      providerMachineId: selectedDriver?.providerMachineId || null,
      profileSnapshot: creatingProfile,
    });

    async function createWithIntent(intent, send) {
      acquireLiveIntentGuard(intent.intentId);
      try {
        return await whileWritable(assertWritable, send);
      } catch (err) {
        if (err instanceof ComputeCreateNotSentError) {
          saveIntentIfStatusIn(intent, 'pending-create', { status: 'confirmed-absent', providerOperation: null }, assertWritable);
        }
        throw err;
      } finally {
        releaseLiveIntentGuard(intent.intentId);
      }
    }

    // Tier A: 1-call autonomous provisioning (requires a usable creation driver; persists idempotency key & providerMachineId!).
    if (tier === 'A') {
      const selectedDriver = getDriver(retryOf);
      if (typeof selectedDriver?.create !== 'function') {
        throw makeError('driver-unavailable', `No compute driver supplied for Tier A profile "${profile.profileId}"`);
      }
      selectedDriver.validateCreate?.(creatingProfile);
      const expiresAt = new Date(nowMs() + Math.max(60, Number(ttlSec || 3600)) * 1000).toISOString();
      const preIntent = transaction(() => reserveIntent({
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
        providerOperation: { kind: 'create', operationId: randomUUID() },
        providerHandle: null,
        ...getBinding(selectedDriver),
        instanceId: null,
        ...scopes,
        cleanupPreauthorized: profile.cleanupPreauthorized === true,
        createdAt,
      }), assertWritable);
      const createdMeta = await createWithIntent(preIntent, () =>
        selectedDriver.create({
          profile: structuredClone(creatingProfile), correlationId, operationId: preIntent.providerOperation.operationId, ...scopes,
        }));
      if (!createdMeta || typeof createdMeta !== 'object' || ![createdMeta.instanceId, createdMeta.providerHandle].some(usableProviderReference)) {
        throw makeError('driver-failed', `Tier A driver for "${profile.profileId}" returned neither instanceId nor providerHandle`);
      }
      const explicitTierAStatus = typeof createdMeta.status === 'string' ? createdMeta.status.trim().toLowerCase() : null;
      if (explicitTierAStatus && explicitTierAStatus !== 'running' && explicitTierAStatus !== 'ready') {
        throw makeError('driver-failed', `Tier A driver for "${profile.profileId}" returned non-ready status "${explicitTierAStatus}"`);
      }
      const done = finalizeProvisionedInstance(preIntent, profile, createdMeta, { assertWritable });
      if (!done) throw makeError('conflict', `Compute intent "${intentId}" changed during creation`);
      const { instance } = done;
      emit('compute.provisioned', { tier: 'A', profileId: profile.profileId, instanceId: instance.instanceId });
      return { status: 'ready', tier: 'A', instance };
    }

    // Tier B & C: Atomically enforce quota, budget (including unresolved intents & billing-exceptions),
    // and operator permission grant AND reserve the pre-spend intent inside BEGIN IMMEDIATE BEFORE calling driver!
    if (!scopedIdemKey) throw makeError('invalid-input', `An idempotencyKey is required to provision billable Tier ${tier} compute`);
    const reservation = transaction(() => {
      const currentProfile = getProfile(profile.profileId);
      if (!currentProfile) throw makeError('not-found', `Compute profile not found: ${profile.profileId}`);
      const maxActive = Number(currentProfile.quota?.maxActive ?? 4);
      const budgetLimitUsd = Number(currentProfile.quota?.budgetLimitUsd ?? 100);
      let cost;
      if (estimatedCostUsd === undefined || estimatedCostUsd === null || estimatedCostUsd === '') {
        cost = [retryOf?.budgetUsd, currentProfile.quota?.defaultEstimatedCostUsd, currentProfile.estimatedCostUsd]
          .find(value => Number.isFinite(value) && value >= 0);
        if (cost === undefined) {
          return { blocked: {
            status: 'steering-required',
            tier,
            reason: 'cost-estimate-required',
            steeringCard: {
              title: `Cost estimate required for ${profile.profileId}`,
              profileId: profile.profileId,
              summary: `Supply a cost estimate before provisioning billable Tier ${tier} compute.`,
            },
          } };
        }
      } else {
        cost = typeof estimatedCostUsd === 'number' || (typeof estimatedCostUsd === 'string' && estimatedCostUsd.trim())
          ? Number(estimatedCostUsd) : NaN;
        if (!Number.isFinite(cost) || cost < 0) {
          throw makeError('invalid-input', `Invalid estimatedCostUsd "${String(estimatedCostUsd)}": expected a finite non-negative number`);
        }
      }

      if ((tier === 'B' || currentProfile.tier === 'B')
        && !(currentProfile.tier === 'B' && currentProfile.permissionGrant === true) && operatorGrant !== true) {
        return { blocked: {
          status: 'steering-required',
          tier: 'B',
          reason: 'permission-grant-required',
          steeringCard: {
            title: `Operator permission required for Tier B compute (${profile.profileId})`,
            profileId: profile.profileId,
            summary: `Profile "${profile.profileId}" has no active autonomous permissionGrant; approve grant to provision.`,
          },
        } };
      }

      const selectedDriver = getDriver(retryOf);
      if (typeof selectedDriver?.create !== 'function') {
        throw makeError('driver-unavailable', `No compute driver supplied for Tier ${tier} profile "${profile.profileId}"`);
      }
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
        return { blocked: {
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
        } };
      }
      const expiresAt = new Date(nowMs() + Math.max(60, Number(ttlSec || 3600)) * 1000).toISOString();
      return {
        selectedDriver,
        preIntent: reserveIntent({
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
          providerOperation: { kind: 'create', operationId: randomUUID() },
          providerHandle: null,
          ...getBinding(selectedDriver),
          instanceId: null,
          ...scopes,
          cleanupPreauthorized: currentProfile.cleanupPreauthorized === true,
          createdAt,
        }),
      };
    }, assertWritable);

    if (reservation.blocked) return reservation.blocked;
    const { preIntent, selectedDriver } = reservation;
    emit('compute.intent.recorded', { intentId, correlationId, tier, profileId: profile.profileId });

    // Invoke billable cloud provider AFTER intent is durably persisted (excluding live create from reconciliation)!
    const createRes = await createWithIntent(preIntent, () => selectedDriver.create({
        intentId,
        correlationId,
        operationId: preIntent.providerOperation.operationId,
        profile: structuredClone(creatingProfile),
        budgetUsd: preIntent.budgetUsd,
        expiresAt: preIntent.expiresAt,
        ...scopes,
    }));
    assertWritable();

    if (!createRes || typeof createRes !== 'object') {
      throw makeError('driver-failed', `Compute driver for "${profile.profileId}" returned empty creation response; provisional intent "${intentId}" remains reconcilable`);
    }

    if (createRes.status === 'awaiting-interactive') {
      const waiting = saveIntentIfStatusIn(preIntent, 'pending-create', {
        status: 'awaiting-interactive',
        providerOperation: null,
        providerHandle: createRes.providerHandle || null,
        interactivePrompt: createRes.interactivePrompt || 'Complete interactive browser sign-in / MFA to finish VM enrollment',
        resumeToken: createRes.resumeToken || `rt-${randomUUID().slice(0, 10)}`,
      }, assertWritable);
      if (!waiting) throw makeError('conflict', `Compute intent "${intentId}" changed during creation`);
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
      const pending = saveIntentIfStatusIn(preIntent, 'pending-create', {
        status: 'pending-create',
        ...(createRes.operationsSettled === true ? { providerOperation: null } : {}),
        providerHandle: createRes.providerHandle || createRes.instanceId || null,
      }, assertWritable);
      if (!pending) throw makeError('conflict', `Compute intent "${intentId}" changed during creation`);
      return { status: 'pending-create', tier, intent: pending };
    }
    if (explicitCreateStatus !== null && explicitCreateStatus !== 'ready' && explicitCreateStatus !== 'running') {
      throw makeError('driver-failed', `Compute driver returned unrecognized creation status "${createRes.status}" for "${profile.profileId}"`);
    }
    if (![createRes.instanceId, createRes.providerHandle].some(usableProviderReference)) {
      throw makeError('driver-failed', `Compute driver for "${profile.profileId}" returned neither instanceId nor providerHandle; provisional intent "${intentId}" remains reconcilable`);
    }

    const done = finalizeProvisionedInstance(preIntent, profile, createRes, { assertWritable });
    if (!done) throw makeError('conflict', `Compute intent "${intentId}" changed during creation`);
    emit('compute.provisioned', { tier, profileId: profile.profileId, instanceId: done.instance.instanceId, intentId });
    return { status: 'ready', tier, ...done };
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
    assertWritable = () => {},
  } = {}) {
    if (typeof lookupByCorrelation !== 'function') {
      throw makeError('invalid-input', 'reconcileProvisionalIntents requires lookupByCorrelation({ correlationId, intent })');
    }
    assertWritable();
    const pending = listIntents({ profileId, unresolvedOnly: true }).filter(i => !isLiveIntentGuarded(i.intentId));
    const resumed = [];
    const cleanedUp = [];
    const billingExceptions = [];
    const confirmedAbsent = [];
    const errors = [];

    for (const intent of pending) {
      assertWritable();
      if (isLiveIntentGuarded(intent.intentId)) continue;
      const profile = getProfile(intent.profileId);
      let found;
      try {
        found = await whileWritable(assertWritable, () => lookupByCorrelation({ correlationId: intent.correlationId, intent }));
      } catch (lookupErr) {
        assertWritable();
        errors.push({
          intentId: intent.intentId,
          profileId: intent.profileId,
          correlationId: intent.correlationId,
          error: lookupErr?.message || String(lookupErr),
        });
      }
      assertWritable();
      if (isLiveIntentGuarded(intent.intentId)) continue;
      const current = db.prepare('SELECT doc_json FROM compute_intents WHERE intent_id = ?').get(intent.intentId);
      if (current?.doc_json !== JSON.stringify(intent)) continue;
      const reconcilableStatuses = UNRESOLVED_INTENT_STATUSES;
      const billableExpired = (intent.tier === 'B' || intent.tier === 'C') && Date.parse(intent.expiresAt) <= nowMs();
      const providerOperationsSettled = isTerminalAbsence(found) || (found?.operationsSettled === true
        && (!intent.providerOperation || found.settledOperationId === intent.providerOperation.operationId));
      const clearProviderOperation = providerOperationsSettled ? { providerOperation: null } : {};
      const providerHandle = [found?.providerHandle, found?.instanceId, intent.providerHandle].find(usableProviderReference) || null;
      const operationUnsettled = intent.providerOperation !== null && !providerOperationsSettled;
      const resourceUnconfirmed = !found || (found.exists === false && !isTerminalAbsence(found));
      const waitingForEvidence = (intent.status === 'pending-create' && operationUnsettled)
        || (intent.status === 'awaiting-interactive' && (operationUnsettled || resourceUnconfirmed));
      if (billableExpired && waitingForEvidence) {
        const ex = saveIntentIfStatusIn(intent, intent.status, {
          status: 'billing-exception',
          providerHandle,
          billingException: {
            reason: operationUnsettled
              ? 'Provisional cloud VM expired before the provider confirmed the operation settled'
              : 'Interactive provisioning expired without conclusive evidence of resource state',
            providerState: found?.state || 'unknown',
            stoppedIsNotZeroCost: true,
            actionRequired: operationUnsettled
              ? 'Confirm that provisioning finished or was cancelled before authorizing deletion. The resource can still incur charges.'
              : 'Check the provider for the recorded resource. Confirm its terminal absence or verify that it is unused before deletion.',
          },
        }, assertWritable);
        if (ex) billingExceptions.push(ex);
        continue;
      }
      if (intent.status === 'billing-exception' && intent.billingException && (operationUnsettled || resourceUnconfirmed)) {
        billingExceptions.push(intent);
        continue;
      }
      if (!found) continue;
      if (found.exists === false) {
        // A point-in-time miss cannot rule out an already-sent create still reaching the provider.
        if (!isTerminalAbsence(found)) {
          if (providerOperationsSettled && intent.providerOperation) {
            saveIntentIfStatusIn(intent, reconcilableStatuses, clearProviderOperation, assertWritable);
          }
          continue;
        }
        // Preserve unexpired awaiting-interactive intents while browser login/MFA is pending before VM creation!
        if (intent.status === 'awaiting-interactive' && !billableExpired) {
          if (intent.providerOperation) saveIntentIfStatusIn(intent, reconcilableStatuses, clearProviderOperation, assertWritable);
          continue;
        }
        if (intent.status === 'cleaning-up') {
          const cleaned = saveIntentIfStatusIn(intent, 'cleaning-up', {
            status: 'cleaned-up', cleanedAt: currentIso(), ...clearProviderOperation,
          }, assertWritable);
          if (cleaned) cleanedUp.push(cleaned);
          continue;
        }
        const absent = saveIntentIfStatusIn(intent, reconcilableStatuses, { status: 'confirmed-absent', ...clearProviderOperation }, assertWritable);
        if (absent) confirmedAbsent.push(absent);
        continue;
      }

      const healthyAndUsable = intent.status !== 'billing-exception' && intent.status !== 'cleaning-up'
        && found.state === 'running' && !billableExpired && found.unused !== true;
      if (healthyAndUsable) {
        try {
          const done = finalizeProvisionedInstance(intent, profile, found, {
            allowedStatuses: ['pending-create', 'awaiting-interactive'],
            assertWritable,
          });
          if (done) resumed.push(done);
        } catch (txErr) {
          assertWritable();
          errors.push({
            intentId: intent.intentId,
            profileId: intent.profileId,
            correlationId: intent.correlationId,
            error: txErr?.message || String(txErr),
          });
        }
        continue;
      }

      // Keep unexpired VMs that are still starting/provisioning pending rather than permanently failing them!
      if (intent.status !== 'billing-exception' && !billableExpired && (found.state === 'starting' || found.state === 'pending' || found.state === 'provisioning')) {
        saveIntentIfStatusIn(intent, ['pending-create', 'awaiting-interactive'], {
          providerHandle,
          ...clearProviderOperation,
        }, assertWritable);
        continue;
      }

      // Preserve unexpired awaiting-interactive intents when the VM is stopped unless explicitly flagged unused!
      if (intent.status === 'awaiting-interactive' && !billableExpired && found.state === 'stopped' && found.unused !== true) {
        saveIntentIfStatusIn(intent, 'awaiting-interactive', {
          providerHandle,
          ...clearProviderOperation,
        }, assertWritable);
        continue;
      }

      // Automatic deletion requires BOTH cleanupPreauthorized AND positive `found.unused === true`
      // identification, AND atomically claiming status='cleaning-up' BEFORE deleting so an interactive
      // resume or adoption can NEVER race with VM deletion!
      if (intent.providerOperation !== null && !providerOperationsSettled) continue;
      if (found.unused === true && providerHandle && intent.cleanupPreauthorized === true && typeof deleteProvisional === 'function') {
        const claimedForDelete = saveIntentIfStatusIn(intent, reconcilableStatuses, {
          status: 'cleaning-up',
          providerHandle,
          ...clearProviderOperation,
        }, assertWritable);
        if (!claimedForDelete) continue;
        assertWritable();
        try {
          const reply = await whileWritable(assertWritable, () =>
            deleteProvisional({ providerHandle, correlationId: intent.correlationId, intent: claimedForDelete }));
          assertWritable();
          if (reply?.deleted !== true && reply?.status !== 'deleted' && reply?.status !== 'absent') continue;
          const cleaned = saveIntentIfStatusIn(claimedForDelete, 'cleaning-up', {
            status: 'cleaned-up',
            cleanedAt: currentIso(),
          }, assertWritable);
          if (cleaned) cleanedUp.push(cleaned);
          continue;
        } catch (delErr) {
          assertWritable();
          const ex = saveIntentIfStatusIn(claimedForDelete, 'cleaning-up', {
            billingException: intent.billingException || {
              reason: `Preauthorized cleanup failed: ${delErr?.message || String(delErr)}`,
              providerState: found.state || 'unknown',
              stoppedIsNotZeroCost: true,
              actionRequired: 'Verify and delete provisional cloud VM manually to halt ongoing disk/IP/compute billing.',
            },
          }, assertWritable);
          if (ex) billingExceptions.push(ex);
          continue;
        }
      }
      if (intent.status === 'cleaning-up') continue;

      // Preserve a single billing exception record without duplicating it on repeated reconciliation!
      if (intent.status === 'billing-exception' && intent.billingException) {
        billingExceptions.push(intent);
        continue;
      }

      // Not preauthorized for automatic deletion -> surface ONE actionable billing exception!
      const ex = saveIntentIfStatusIn(intent, reconcilableStatuses, {
        status: 'billing-exception',
        providerHandle,
        ...clearProviderOperation,
        billingException: {
          reason: billableExpired ? 'Provisional cloud VM expired without preauthorized cleanup' : `Orphaned provisional VM found in state "${found.state || 'unknown'}"`,
          providerState: found.state || 'unknown',
          stoppedIsNotZeroCost: true,
          actionRequired: 'Delete or adopt provisional cloud VM; note that a stopped VM is not necessarily zero-cost.',
        },
      }, assertWritable);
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
    return db.prepare("SELECT * FROM compute_leases WHERE instance_id = ? AND status IN ('active', 'releasing', 'commandeering', 'materializing') ORDER BY created_at ASC")
      .all(instanceId)
      .map(r => JSON.parse(String(r.doc_json)));
  }

  function markInstanceIdleIfUnleased(instanceId, nowIso) {
    if (listActiveLeases(instanceId).length) return;
    const instance = getInstance(instanceId);
    if (!instance || instance.mode === 'idle') return;
    db.prepare("UPDATE compute_instances SET mode = 'idle', doc_json = ?, updated_at = ? WHERE instance_id = ?")
      .run(JSON.stringify({ ...instance, mode: 'idle', updatedAt: nowIso }), nowIso, instanceId);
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
      workspacePath: r.workspace_path || null,
      relocationRef: r.relocation_ref || null,
      dirtyState: r.dirty_state,
      status: r.status,
      updatedAt: r.updated_at,
    }));
  }

  function allocateUniquePort(instanceId) {
    const used = new Set(
      db.prepare("SELECT assigned_port FROM compute_leases WHERE instance_id = ? AND status IN ('active', 'releasing', 'materializing') AND assigned_port IS NOT NULL")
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

  function attributePriorPids(instance, pids) {
    const requested = new Set(pids);
    const unassigned = new Set(pids);
    const groups = [];
    if (!unassigned.size) return groups;
    const previous = db.prepare(`
      SELECT lease_id, fence_token, incarnation, doc_json FROM compute_leases
      WHERE instance_id = ? AND incarnation = ? AND status = 'released'
    `).all(instance.instanceId, instance.incarnation);
    for (const row of previous) {
      const recorded = JSON.parse(String(row.doc_json)).releasedPids || [];
      const matching = recorded.filter(pid => requested.has(pid));
      if (matching.some(pid => !unassigned.delete(pid))) {
        throw makeError('prior-processes-unattributed', 'Prior PID attribution is ambiguous; use fresh compute');
      }
      if (matching.length) groups.push({
        leaseId: row.lease_id, fenceToken: row.fence_token, incarnation: Number(row.incarnation), pids: matching,
      });
    }
    if (unassigned.size) throw makeError('prior-processes-unattributed', 'Prior PIDs lack lease attribution; use fresh compute');
    return groups;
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
      workspacePath: r.workspace_path || null,
      relocationRef: r.relocation_ref || null,
      dirtyState: r.dirty_state,
      status: r.status,
      updatedAt: r.updated_at,
    };
  }

  async function acquireExclusiveLease({
    instanceId: requestedInstanceId,
    ownerId,
    threadId = null,
    idempotencyKey = null,
    trustScope = 'default',
    dataScope = 'default',
    credentialScope = 'default',
    stopPriorProcesses = null,
    assertWritable = () => {},
  } = {}) {
    assertWritable();
    const instanceId = assertSafeId(requestedInstanceId, 'instanceId');
    const safeThread = threadId == null ? null : assertSafeId(threadId, 'threadId');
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

    const rawLeaseKey = String(idempotencyKey ?? '').trim();
    const scopedLeaseKey = rawLeaseKey ? `${safeOwner}\0${rawLeaseKey}` : null;

    function activateLease(freshInst, reservation) {
      const { priorPids, priorProcessGroups, ...lease } = reservation;
      const nextIncarnation = reservation.incarnation + 1;
      const nowIso = currentIso();
      const updatedInst = { ...freshInst, mode: 'exclusive', incarnation: nextIncarnation, activeProcesses: [], updatedAt: nowIso };
      const leaseDoc = { ...lease, incarnation: nextIncarnation, status: 'active', updatedAt: nowIso };
      const upd = db.prepare(`
        UPDATE compute_leases
        SET incarnation = ?, status = 'active', doc_json = ?, updated_at = ?
        WHERE lease_id = ? AND status = 'commandeering'
      `).run(nextIncarnation, JSON.stringify(leaseDoc), nowIso, lease.leaseId);
      if (Number(upd.changes) === 0) {
        throw makeError('conflict', `Exclusive lease reservation "${lease.leaseId}" was lost before activation`);
      }
      db.prepare('UPDATE compute_instances SET mode = ?, incarnation = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
        .run('exclusive', nextIncarnation, JSON.stringify(updatedInst), nowIso, instanceId);
      return { lease: leaseDoc, instance: updatedInst, fencedPriorIncarnation: reservation.incarnation };
    }

    // Check conflicts and persist the takeover inputs before calling the provider.
    const reserved = transaction(() => {
      const freshInst = getInstance(instanceId);
      if (!freshInst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);

      if (scopedLeaseKey) {
        const existingLeaseRow = db.prepare('SELECT * FROM compute_leases WHERE idempotency_key = ?').get(scopedLeaseKey);
        if (existingLeaseRow) {
          const existingLease = { ...JSON.parse(String(existingLeaseRow.doc_json)), status: existingLeaseRow.status };
          if (existingLeaseRow.instance_id !== instanceId || existingLeaseRow.mode !== 'exclusive'
            || existingLeaseRow.owner_id !== safeOwner || (existingLease.threadId ?? null) !== safeThread) {
            throw makeError('conflict', `Lease idempotencyKey "${idempotencyKey}" already used for a different instance, mode, owner, or Thread`);
          }
          if (existingLeaseRow.status === 'commandeering') return { reservation: existingLease };
          return { result: { lease: existingLease, instance: freshInst, deduplicated: true, fencedPriorIncarnation: Math.max(0, Number(existingLease.incarnation || 1) - 1) } };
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

      const priorPids = Array.isArray(freshInst.activeProcesses) ? [...freshInst.activeProcesses] : [];
      if (priorPids.length > 0 && !scopedLeaseKey) {
        throw makeError('invalid-input', `An idempotencyKey is required to commandeer "${instanceId}" with prior processes`);
      }
      if (priorPids.length > 0 && typeof stopPriorProcesses !== 'function') {
        throw makeError('prior-processes-active', `Cannot commandeer "${instanceId}": ${priorPids.length} prior process(es) still active and no stopPriorProcesses verifier supplied`);
      }
      const priorProcessGroups = attributePriorPids(freshInst, priorPids);

      const nowIso = currentIso();
      const reservation = {
        schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
        leaseId: `lease-ex-${randomUUID().slice(0, 12)}`,
        instanceId,
        mode: 'exclusive',
        ownerId: safeOwner,
        threadId: safeThread,
        workspacePath: instanceWorkspace(freshInst),
        repoKey: freshInst.repoKey || freshInst.metadata?.repoKey || null,
        fenceToken: `ft-${randomUUID()}`,
        incarnation: Number(freshInst.incarnation || 1),
        status: 'commandeering',
        trackedPids: [],
        priorPids,
        priorProcessGroups,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      db.prepare(`
        INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, idempotency_key, fence_token, incarnation, status, doc_json, created_at, updated_at)
        VALUES (?, ?, 'exclusive', ?, ?, ?, ?, ?, 'commandeering', ?, ?, ?)
      `).run(reservation.leaseId, instanceId, safeOwner, reservation.threadId, scopedLeaseKey, reservation.fenceToken,
        reservation.incarnation, JSON.stringify(reservation), nowIso, nowIso);
      return priorPids.length ? { reservation } : { result: activateLease(freshInst, reservation) };
    }, assertWritable);

    if (reserved.result) {
      if (!reserved.result.deduplicated) {
        emit('compute.lease.exclusive', { instanceId, leaseId: reserved.result.lease.leaseId, incarnation: reserved.result.instance.incarnation });
      }
      return reserved.result;
    }

    const { reservation } = reserved;
    const { leaseId, priorProcessGroups } = reservation;
    if (inProcessCommandeeringLeases.has(leaseId)) {
      const result = await whileWritable(assertWritable, () => inProcessCommandeeringLeases.get(leaseId));
      return { ...result, deduplicated: true };
    }
    if (typeof stopPriorProcesses !== 'function') {
      throw makeError('prior-processes-active', `Cannot resume commandeering "${instanceId}" without a stopPriorProcesses verifier`);
    }
    if (!priorProcessGroups?.length) {
      throw makeError('prior-processes-unattributed', 'This reservation lacks prior lease attribution; verify processes before reusing compute');
    }

    const takeover = Promise.resolve().then(async () => {
      try {
        for (const group of priorProcessGroups) {
          await whileWritable(assertWritable, () => stopPriorProcesses({ instanceId, ...group }));
        }
        const result = transaction(() => {
          const freshInst = getInstance(instanceId);
          if (!freshInst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
          if (freshInst.incarnation !== reservation.incarnation) {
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
          return activateLease(freshInst, reservation);
        }, assertWritable);
        emit('compute.lease.exclusive', { instanceId, leaseId, incarnation: result.instance.incarnation });
        return result;
      } finally {
        inProcessCommandeeringLeases.delete(leaseId);
      }
    });
    inProcessCommandeeringLeases.set(leaseId, takeover);
    return takeover;
  }

  /**
   * Mode 2 — Shared Compute / Repo-Worktree Sub-Venue:
   * - Restricted strictly to compatible trust/data/credential scopes on non-exclusive instances.
   * - Grants isolated scratch & config directories, unique assigned endpoint port, attributable
   *   process tracking, and explicit per-operation Vault `accountBinding` (zero ambient auth).
   */
  const inFlightSubVenues = new Map();

  async function acquireSubVenueLease({
    instanceId: requestedInstanceId,
    ownerId,
    threadId,
    repoKey = null,
    accountBinding,
    idempotencyKey = null,
    trustScope = 'default',
    dataScope = 'default',
    credentialScope = 'default',
    createSubVenue = null,
    assertWritable = () => {},
  } = {}) {
    assertWritable();
    const instanceId = assertSafeId(requestedInstanceId, 'instanceId');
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

    const rawLeaseKey = String(idempotencyKey ?? '').trim();
    if (!rawLeaseKey) throw makeError('invalid-input', 'An idempotencyKey is required to materialize a sub-venue');
    const scopedLeaseKey = `${safeOwner}\0${rawLeaseKey}`;
    const reserved = transaction(() => {
      const freshInst = getInstance(instanceId);
      if (!freshInst) throw makeError('not-found', `Compute instance not found: ${instanceId}`);
      const existingLeaseRow = db.prepare('SELECT * FROM compute_leases WHERE idempotency_key = ?').get(scopedLeaseKey);
      if (existingLeaseRow) {
        const existingLease = JSON.parse(String(existingLeaseRow.doc_json));
        if (
          existingLeaseRow.instance_id !== instanceId
          || existingLeaseRow.mode !== 'shared'
          || existingLeaseRow.owner_id !== safeOwner
          || existingLease.threadId !== safeThread
          || existingLease.accountBinding !== safeBinding
          || (existingLease.repoKey || null) !== (repoKey || null)
        ) {
          throw makeError('conflict', `Sub-venue lease idempotencyKey "${idempotencyKey}" already used with different parameters, binding, or repository`);
        }
        return { lease: { ...existingLease, status: existingLeaseRow.status }, instance: freshInst, deduplicated: true };
      }

      const active = listActiveLeases(instanceId);
      if (active.some(l => l.mode === 'exclusive')) {
        throw makeError('exclusive-lease-held', `Instance "${instanceId}" is currently held or being commandeered under an exclusive lease`);
      }
      if (typeof createSubVenue !== 'function') throw makeError('driver-unavailable', 'No compute driver supports sub-venue materialization');

      const leaseId = `subv-${randomUUID().slice(0, 12)}`;
      const custodyId = `cust-${randomUUID().slice(0, 12)}`;
      const fenceToken = `ft-${randomUUID()}`;
      const assignedPort = allocateUniquePort(instanceId);
      const scratchDir = `/tmp/aperture-subvenues/${leaseId}/scratch`;
      const configDir = `/tmp/aperture-subvenues/${leaseId}/config`;
      const workspacePath = `/workspaces/aperture-subvenues/${leaseId}`;
      const nowIso = currentIso();

      const lease = {
        schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
        leaseId,
        instanceId,
        mode: 'shared',
        ownerId: safeOwner,
        threadId: safeThread,
        repoKey: repoKey || null,
        fenceToken,
        incarnation: Number(freshInst.incarnation || 1),
        status: 'materializing',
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

      db.prepare(`
        INSERT INTO compute_leases (lease_id, instance_id, mode, owner_id, thread_id, idempotency_key, fence_token, incarnation, status, assigned_port, scratch_dir, config_dir, account_binding, doc_json, created_at, updated_at)
        VALUES (?, ?, 'shared', ?, ?, ?, ?, ?, 'materializing', ?, ?, ?, ?, ?, ?, ?)
      `).run(
        leaseId, instanceId, safeOwner, safeThread, scopedLeaseKey, fenceToken, Number(freshInst.incarnation || 1),
        assignedPort, scratchDir, configDir, safeBinding, JSON.stringify(lease), nowIso, nowIso,
      );
      return { lease, instance: freshInst };
    }, assertWritable);

    const { lease } = reserved;
    const terminalFailure = () => makeError('materialization-failed',
      `Sub-venue "${lease.leaseId}" failed permanently; make a new request with a new idempotencyKey`);
    if (lease.status === 'materialization-failed') throw terminalFailure();
    if (lease.status !== 'materializing') return reserved;
    if (inFlightSubVenues.has(lease.leaseId)) {
      const result = await whileWritable(assertWritable, () => inFlightSubVenues.get(lease.leaseId));
      return { ...result, deduplicated: true };
    }
    if (typeof createSubVenue !== 'function') throw makeError('driver-unavailable', 'The creating driver is unavailable for sub-venue materialization');

    const materializing = Promise.resolve().then(async () => {
      const materialized = await whileWritable(assertWritable, () => createSubVenue({ ...lease }));
      if (['failed', 'cancelled'].includes(materialized?.status)
        && materialized.terminal === true && materialized.resourcesReleased === true) {
        transaction(() => {
          const nowIso = currentIso();
          const failed = { ...lease, status: 'materialization-failed', assignedPort: null, custodyId: null, updatedAt: nowIso };
          const updated = db.prepare(`
            UPDATE compute_leases SET status = 'materialization-failed', assigned_port = NULL, doc_json = ?, updated_at = ?
            WHERE lease_id = ? AND status = 'materializing'
          `).run(JSON.stringify(failed), nowIso, lease.leaseId);
          if (!updated.changes) throw makeError('conflict', `Sub-venue reservation "${lease.leaseId}" changed during materialization`);
          markInstanceIdleIfUnleased(instanceId, nowIso);
        }, assertWritable);
        throw terminalFailure();
      }
      if (materialized?.status !== 'ready') throw makeError('driver-failed', `Provider did not confirm sub-venue "${lease.leaseId}" is ready`);
      const result = transaction(() => {
        const freshInst = getInstance(instanceId);
        if (freshInst?.incarnation !== lease.incarnation) {
          throw makeError('conflict', `Compute instance "${instanceId}" changed during sub-venue materialization`);
        }
        const nowIso = currentIso();
        const activeLease = { ...lease, status: 'active', updatedAt: nowIso };
        const updated = db.prepare(`
          UPDATE compute_leases SET status = 'active', doc_json = ?, updated_at = ?
          WHERE lease_id = ? AND status = 'materializing'
        `).run(JSON.stringify(activeLease), nowIso, lease.leaseId);
        if (!updated.changes) throw makeError('conflict', `Sub-venue reservation "${lease.leaseId}" was lost before activation`);
        const instance = { ...freshInst, mode: 'shared', updatedAt: nowIso };
        db.prepare('UPDATE compute_instances SET mode = ?, doc_json = ?, updated_at = ? WHERE instance_id = ?')
          .run('shared', JSON.stringify(instance), nowIso, instanceId);
        db.prepare(`
          INSERT INTO subvenue_custody (custody_id, instance_id, lease_id, thread_id, repo_key, workspace_path, dirty_state, status, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, 'clean', 'active', ?)
        `).run(lease.custodyId, instanceId, lease.leaseId, safeThread, lease.repoKey, lease.workspacePath, nowIso);
        return { lease: activeLease, instance, ...(reserved.deduplicated ? { deduplicated: true } : {}) };
      }, assertWritable);
      emit('compute.lease.subvenue', { instanceId, leaseId: lease.leaseId, assignedPort: lease.assignedPort, threadId: safeThread });
      return result;
    }).finally(() => { inFlightSubVenues.delete(lease.leaseId); });
    inFlightSubVenues.set(lease.leaseId, materializing);
    return materializing;
  }

  function assertPid(pid) {
    if (!Number.isSafeInteger(pid) || pid <= 0) throw makeError('invalid-input', 'Expected a positive integer PID');
    return pid;
  }

  function registerLeaseProcess(leaseId, pid, { ownerId, fenceToken, assertWritable } = {}) {
    const numPid = assertPid(pid);
    return transaction(() => {
      const verified = verifyLeaseHandle({ leaseId, fenceToken });
      if (!verified.valid) throw makeError('conflict', `Cannot report a process for lease "${leaseId}": ${verified.reason}`);
      const doc = verified.lease;
      if (doc.ownerId !== ownerId) throw makeError('forbidden', `Compute lease "${leaseId}" belongs to another principal`);
      if (!doc.trackedPids.includes(numPid)) doc.trackedPids.push(numPid);
      doc.updatedAt = currentIso();
      db.prepare('UPDATE compute_leases SET doc_json = ?, updated_at = ? WHERE lease_id = ?').run(JSON.stringify(doc), doc.updatedAt, doc.leaseId);
      return doc;
    }, assertWritable);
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
  async function releaseLease({
    leaseId, dirtyState = 'unknown', stopAttributablePids = null, releaseSubVenue = null,
    verifiesSubVenueCleanliness = false, verifyExclusiveWorkspace = null,
    reportedPids = null, ownerId = null, fenceToken = null, assertWritable = () => {},
  } = {}) {
    assertWritable();
    const safeLeaseId = assertSafeId(leaseId, 'leaseId');
    if (reportedPids !== null && !Array.isArray(reportedPids)) throw makeError('invalid-input', 'pids must be an array');
    const finalPids = reportedPids?.map(assertPid) || [];
    const requestedDirtyState = (typeof dirtyState === 'string' && dirtyState.trim().toLowerCase()) || 'unknown';
    let row = null;
    let doc = null;
    let trackedPids = [];
    let missingStopVerifier = false;

    // Atomically transition `active -> releasing` BEFORE awaiting PID cleanup so registerLeaseProcess
    // immediately rejects new PIDs during cleanup!
    const replay = transaction(() => {
      row = db.prepare('SELECT * FROM compute_leases WHERE lease_id = ?').get(safeLeaseId);
      if (!row) {
        throw makeError('not-found', `Compute lease not found: ${safeLeaseId}`);
      }
      doc = JSON.parse(String(row.doc_json));
      if (finalPids.length && (doc.ownerId !== ownerId || fenceToken !== row.fence_token)) {
        throw makeError('forbidden', `Reporting PIDs requires ownership and the current fence token for lease "${safeLeaseId}"`);
      }
      if (row.status === 'commandeering' || row.status === 'materializing') {
        throw makeError('conflict', `Compute lease "${safeLeaseId}" is not active: ${row.status}`);
      }
      if ((row.status === 'released' || row.status === 'materialization-failed')
        && finalPids.some(pid => !doc.releasedPids?.includes(pid))) {
        throw makeError('conflict', `Cannot report new PIDs after releasing lease "${safeLeaseId}"`);
      }
      if (row.status === 'materialization-failed') {
        return { released: true, alreadyReleased: true, disposable: false, custodyRetained: false, lease: doc };
      }
      if (row.status === 'released') {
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
        throw makeError('conflict', `Compute lease "${safeLeaseId}" is already releasing`);
      }
      const instance = getInstance(row.instance_id);
      if (row.mode === 'exclusive' && !Object.hasOwn(doc, 'workspacePath')) {
        doc.workspacePath = instanceWorkspace(instance);
      }
      if (finalPids.length && instance?.incarnation !== Number(row.incarnation)) {
        throw makeError('conflict', `Lease "${safeLeaseId}" is fenced by a newer incarnation`);
      }
      trackedPids = [...new Set([...(doc.trackedPids || []), ...finalPids])];
      doc.trackedPids = trackedPids;
      // Teardown retries must use the same workspace retention decision.
      if (row.status === 'releasing') doc.releaseDirtyState ??= requestedDirtyState;
      else doc.releaseDirtyState = requestedDirtyState;
      if (trackedPids.length > 0 && typeof stopAttributablePids !== 'function') {
        missingStopVerifier = true;
        if (finalPids.length) {
          db.prepare('UPDATE compute_leases SET doc_json = ?, updated_at = ? WHERE lease_id = ?')
            .run(JSON.stringify(doc), currentIso(), safeLeaseId);
        }
      } else {
        db.prepare("UPDATE compute_leases SET status = 'releasing', doc_json = ?, updated_at = ? WHERE lease_id = ?")
          .run(JSON.stringify(doc), currentIso(), safeLeaseId);
      }
      return null;
    }, assertWritable);
    if (replay) return replay;
    if (missingStopVerifier) {
      throw makeError('processes-running', `Cannot release lease "${safeLeaseId}": ${trackedPids.length} attributable PID(s) still tracked and no stopAttributablePids callback supplied`);
    }
    inProcessReleasingLeases.add(safeLeaseId);

    try {
      if (row.mode === 'shared' && typeof releaseSubVenue !== 'function') {
        throw makeError('driver-unavailable', `No compute driver supports teardown of sub-venue "${safeLeaseId}"`);
      }
      if (trackedPids.length > 0) {
        try {
          await whileWritable(assertWritable, () => stopAttributablePids({
            leaseId: safeLeaseId, instanceId: row.instance_id, pids: trackedPids,
            fenceToken: doc.fenceToken, incarnation: doc.incarnation,
          }));
        } catch (stopErr) {
          assertWritable();
          if (row.mode !== 'shared') {
            transaction(() => {
              const { releaseDirtyState, ...activeLease } = doc;
              db.prepare("UPDATE compute_leases SET status = 'active', doc_json = ?, updated_at = ? WHERE lease_id = ? AND status = 'releasing'")
                .run(JSON.stringify(activeLease), currentIso(), safeLeaseId);
            }, assertWritable);
          }
          throw stopErr;
        }
      }

      let normalizedDirtyState = doc.releaseDirtyState ?? requestedDirtyState;
      if (row.mode === 'shared') {
        const verifyCleanliness = normalizedDirtyState === 'clean' && verifiesSubVenueCleanliness === true;
        const reply = await whileWritable(assertWritable, () => releaseSubVenue({
          leaseId: safeLeaseId,
          instanceId: row.instance_id,
          fenceToken: doc.fenceToken,
          incarnation: doc.incarnation,
          assignedPort: doc.assignedPort,
          workspacePath: doc.workspacePath,
          scratchDir: doc.scratchDir,
          configDir: doc.configDir,
          preserveWorkspace: !verifyCleanliness,
          ...(verifyCleanliness ? { verifyCleanliness: true } : {}),
        }));
        if (reply?.status !== 'released') {
          throw makeError('driver-failed', `Provider did not confirm teardown of sub-venue "${safeLeaseId}"`);
        }
        if (normalizedDirtyState === 'clean' && (!verifyCleanliness || reply.workspaceClean !== true)) {
          normalizedDirtyState = 'unknown';
        }
      } else if (normalizedDirtyState === 'clean') {
        let evidence;
        if (doc.workspacePath && typeof verifyExclusiveWorkspace === 'function') {
          try {
            evidence = await whileWritable(assertWritable, () => verifyExclusiveWorkspace({
              instanceId: row.instance_id, leaseId: safeLeaseId, fenceToken: doc.fenceToken,
              incarnation: doc.incarnation, workspacePath: doc.workspacePath,
            }));
          } catch {
            assertWritable();
          }
        }
        if (evidence?.workspaceClean !== true) normalizedDirtyState = 'unknown';
      }

      const isClean = normalizedDirtyState === 'clean';
      const isDirty = !isClean;
    const nowIso = currentIso();
    let retainedCustodyId = doc.custodyId || null;

    return transaction(() => {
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
        `).run(retainedCustodyId, row.instance_id, safeLeaseId, doc.threadId || doc.ownerId, doc.repoKey || null,
          doc.workspacePath ?? '', normalizedDirtyState, nowIso);
      }
      const { releaseDirtyState, ...lease } = doc;
      const nextDoc = {
        ...lease,
        status: 'released',
        trackedPids: [],
        releasedPids: trackedPids,
        disposable: isClean,
        custodyRetained: isDirty,
        ...(retainedCustodyId ? { custodyId: retainedCustodyId } : {}),
        releasedAt: nowIso,
        updatedAt: nowIso,
      };
      db.prepare("UPDATE compute_leases SET status = 'released', doc_json = ?, updated_at = ? WHERE lease_id = ?")
        .run(JSON.stringify(nextDoc), nowIso, safeLeaseId);
      markInstanceIdleIfUnleased(row.instance_id, nowIso);
      return {
        released: true,
        disposable: isClean,
        custodyRetained: isDirty,
        ...(isDirty && retainedCustodyId ? { custodyId: retainedCustodyId } : {}),
        lease: nextDoc,
      };
    }, assertWritable);
    } finally {
      inProcessReleasingLeases.delete(safeLeaseId);
    }
  }

  async function settleSubVenueCustody(custodyId, { reason = 'settled-or-relocated', verifyCustody, assertWritable = () => {} } = {}) {
    assertWritable();
    const id = assertSafeId(custodyId, 'custodyId');
    const custody = getCustody(id);
    if (!custody) throw makeError('not-found', `Sub-venue custody not found: ${id}`);
    const replay = current => ({ custodyId: id, status: 'settled', alreadySettled: true, relocationRef: current.relocationRef });
    if (custody.status === 'settled') return replay(custody);
    const lease = custody.leaseId ? getLease(custody.leaseId) : null;
    if (custody.status !== 'unsettled-dirty' || lease?.status !== 'released' || typeof verifyCustody !== 'function') {
      throw makeError('custody-unverified', 'Dirty workspace custody requires verification by the creating compute provider');
    }
    const evidence = await whileWritable(assertWritable, () => verifyCustody({
      custodyId: id, instanceId: custody.instanceId, leaseId: lease.leaseId,
      fenceToken: lease.fenceToken, incarnation: lease.incarnation, workspacePath: custody.workspacePath,
    }));
    const relocationRef = evidence?.relocated === true && typeof evidence.relocationRef === 'string'
      ? evidence.relocationRef.trim() || null : null;
    const verified = (custody.workspacePath !== null && evidence?.workspaceClean === true) || relocationRef;
    if (!verified) throw makeError('custody-unverified', 'The provider did not verify cleanup or durable relocation');
    return transaction(() => {
      const current = getCustody(id);
      if (current?.status === 'settled') return replay(current);
      if (JSON.stringify(current) !== JSON.stringify(custody)) {
        throw makeError('conflict', 'Workspace custody changed during verification; retry settlement');
      }
      const nowIso = currentIso();
      const updated = db.prepare("UPDATE subvenue_custody SET dirty_state = 'clean', status = 'settled', relocation_ref = ?, updated_at = ? WHERE custody_id = ?")
        .run(relocationRef, nowIso, id);
      if (!updated.changes) throw makeError('not-found', `Sub-venue custody not found: ${id}`);
      return { custodyId: id, status: 'settled', reason, settledAt: nowIso, relocationRef };
    }, assertWritable);
  }

  function close() {
    db.close();
  }

  return {
    schemaVersion: COMPUTE_POOL_SCHEMA_VERSION,
    snapshot(target) {
      if (dbPath !== ':memory:') assertSafeDatabasePaths(dbPath, makeError);
      return snapshotComputeConnection(db, target);
    },
    upsertProfile,
    getProfile,
    listProfiles,
    registerInstance,
    getInstance,
    listInstances,
    hasExclusiveVenueLease,
    listIntents,
    listUnresolvedIntentProfileIds,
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
