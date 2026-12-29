import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 7.3: External & Forge Write Broker for Aperture Gateway.
// - Holds external/forge write credentials strictly outside autonomous worker reach
//   (worker-callable Venue shells receive read-only credentials via `buildWorkerCredentialEnv`).
// - Validates current grant, `authorityIncarnation`, and target revision preconditions.
// - Persists durable write intent BEFORE sending to external providers, deduplicates via
//   idempotency keys, and holds lost-response ambiguous writes as `outcome-unknown` (NEVER blind retry).

export const WRITE_BROKER_SCHEMA_VERSION = 1;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const ALLOWED_OPERATIONS = new Set([
  'git.push', 'pr.create', 'pr.update', 'pr.merge', 'pr.comment', 'issue.create', 'issue.comment',
]);
const REVISION_REQUIRED_OPS = new Set(['git.push', 'pr.merge', 'pr.update']);

// Environment variable patterns stripped from worker-callable Venue shells so workers never bypass the broker.
const FORBIDDEN_WORKER_WRITE_ENV_RE = /(?:WRITE_TOKEN|PUSH_TOKEN|ADMIN_TOKEN|GH_TOKEN|GITHUB_TOKEN|AZURE_DEVOPS_EXT_PAT|SYSTEM_ACCESSTOKEN|FORGE_WRITE|APERTURE_BROKER_SECRET)/iu;

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}: expected safe identifier`);
  }
  return val;
}

function sha256Json(obj) {
  return createHash('sha256').update(JSON.stringify(obj ?? null)).digest('hex');
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

/**
 * Produces a read-only credential environment for worker-callable Venue shells, stripping all
 * write-capable forge/Git tokens so autonomous runtimes can never bypass Gateway's write broker.
 */
export function buildWorkerCredentialEnv(baseEnv = {}, { readOnlyToken = null } = {}) {
  const out = {};
  for (const [k, v] of Object.entries(baseEnv || {})) {
    if (v === undefined || v === null) continue;
    if (FORBIDDEN_WORKER_WRITE_ENV_RE.test(k)) continue;
    out[k] = String(v);
  }
  out.APERTURE_EXTERNAL_CREDENTIAL_SCOPE = 'read-only';
  if (typeof readOnlyToken === 'string' && readOnlyToken.length > 0) {
    out.APERTURE_FORGE_READONLY_TOKEN = readOnlyToken;
  }
  return out;
}

export function openWriteBroker(dbPath = ':memory:', {
  initialIncarnation = 1,
  nowMs = () => Date.now(),
} = {}) {
  if (!Number.isInteger(initialIncarnation) || initialIncarnation < 1) {
    throw new Error('initialIncarnation must be a positive integer');
  }

  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    const existed = existsSync(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    if (existsSync(dbPath)) {
      const ro = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const hasMeta = ro.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
        if (hasMeta) {
          const row = ro.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
          if (row && Number(row.value) > WRITE_BROKER_SCHEMA_VERSION) {
            throw new Error(`Unsupported write-broker schemaVersion ${row.value}`);
          }
        }
      } finally {
        ro.close();
      }
      tightenPrivateFile(dbPath);
    } else if (process.platform !== 'win32') {
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch { /* Proceed if created concurrently. */ }
    }
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS grants (
      grant_id TEXT PRIMARY KEY,
      actor TEXT NOT NULL,
      provider TEXT NOT NULL,
      repo TEXT NOT NULL,
      allowed_ops_json TEXT NOT NULL,
      authority_incarnation INTEGER NOT NULL,
      expires_at TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS write_intents (
      intent_id TEXT PRIMARY KEY,
      idempotency_key TEXT NOT NULL UNIQUE,
      grant_id TEXT NOT NULL,
      actor TEXT NOT NULL,
      authority_incarnation INTEGER NOT NULL,
      provider TEXT NOT NULL,
      repo TEXT NOT NULL,
      ref_name TEXT,
      expected_revision TEXT,
      operation TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL,
      status TEXT NOT NULL,
      provider_receipt_json TEXT,
      error_detail TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_intents_status ON write_intents(status);
  `);

  if (dbPath !== ':memory:') {
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
  if (!existingVer) {
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(WRITE_BROKER_SCHEMA_VERSION));
  }
  const existingInc = db.prepare('SELECT value FROM meta WHERE key = ?').get('authorityIncarnation');
  let currentIncarnation = existingInc ? Math.max(Number(existingInc.value), initialIncarnation) : initialIncarnation;
  db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run('authorityIncarnation', String(currentIncarnation));

  const currentIso = () => new Date(nowMs()).toISOString();

  function formatIntent(r) {
    if (!r) return null;
    return {
      intentId: r.intent_id,
      idempotencyKey: r.idempotency_key,
      grantId: r.grant_id,
      actor: r.actor,
      authorityIncarnation: r.authority_incarnation,
      provider: r.provider,
      repo: r.repo,
      ref: r.ref_name,
      expectedRevision: r.expected_revision,
      operation: r.operation,
      payloadSha256: r.payload_sha256,
      status: r.status,
      providerReceipt: r.provider_receipt_json ? JSON.parse(r.provider_receipt_json) : null,
      errorDetail: r.error_detail,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    };
  }

  function advanceIncarnation(nextIncarnation) {
    if (!Number.isInteger(nextIncarnation) || nextIncarnation <= currentIncarnation) {
      throw new Error(`nextIncarnation (${String(nextIncarnation)}) must exceed current (${currentIncarnation})`);
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      currentIncarnation = nextIncarnation;
      db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(currentIncarnation), 'authorityIncarnation');
      // Revoke every grant issued under any prior authority incarnation (prevents dual-Gateway external mutations).
      db.prepare('UPDATE grants SET revoked = 1 WHERE authority_incarnation < ?').run(currentIncarnation);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { authorityIncarnation: currentIncarnation };
  }

  function issueGrant({
    actor,
    provider = 'github',
    repo,
    allowedOperations = ['git.push', 'pr.create', 'pr.update'],
    ttlSec = 3600,
  } = {}) {
    const safeActor = assertSafeId(actor, 'actor');
    const safeProvider = assertSafeId(provider, 'provider');
    const safeRepo = assertSafeId(repo, 'repo');
    if (!Array.isArray(allowedOperations) || allowedOperations.length === 0) {
      throw new Error('allowedOperations must be a non-empty array');
    }
    for (const op of allowedOperations) {
      if (!ALLOWED_OPERATIONS.has(op)) throw new Error(`Unsupported external write operation: ${String(op)}`);
    }
    if (!Number.isFinite(ttlSec) || ttlSec < 1) throw new Error('ttlSec must be >= 1');

    const grantId = `wg-${randomUUID()}`;
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expiresAt = new Date(now + Math.floor(ttlSec * 1000)).toISOString();

    db.prepare(`
      INSERT INTO grants (grant_id, actor, provider, repo, allowed_ops_json, authority_incarnation, expires_at, revoked, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
    `).run(grantId, safeActor, safeProvider, safeRepo, JSON.stringify([...new Set(allowedOperations)]), currentIncarnation, expiresAt, nowIso);

    return {
      grantId,
      actor: safeActor,
      provider: safeProvider,
      repo: safeRepo,
      allowedOperations: [...new Set(allowedOperations)],
      authorityIncarnation: currentIncarnation,
      expiresAt,
    };
  }

  function revokeGrant(grantId) {
    assertSafeId(grantId, 'grantId');
    db.prepare('UPDATE grants SET revoked = 1 WHERE grant_id = ?').run(grantId);
    return { revoked: true, grantId };
  }

  /**
   * Executes one brokered external/forge mutation:
   * 1. Validates grant, current `authorityIncarnation`, and target revision precondition.
   * 2. Persists durable intent (`status: 'pending'`) BEFORE invoking `executeFn`.
   * 3. Holds lost-response / ambiguous outcomes strictly as `'outcome-unknown'` and refuses blind retries.
   */
  async function submitExternalWrite({
    grantId,
    actor,
    authorityIncarnation = currentIncarnation,
    idempotencyKey,
    target,
    operation,
    payload = {},
    executeFn,
  } = {}) {
    assertSafeId(grantId, 'grantId');
    const safeActor = assertSafeId(actor, 'actor');
    const safeIdemKey = assertSafeId(idempotencyKey, 'idempotencyKey');
    if (!ALLOWED_OPERATIONS.has(operation)) {
      throw new Error(`Unsupported broker operation: ${String(operation)}`);
    }
    if (!target || typeof target !== 'object') throw new Error('target is required');
    const provider = assertSafeId(target.provider || 'github', 'target.provider');
    const repo = assertSafeId(target.repo, 'target.repo');
    const refName = target.ref ? assertSafeId(target.ref, 'target.ref') : null;
    const expectedRevision = target.expectedRevision ? assertSafeId(target.expectedRevision, 'target.expectedRevision') : null;
    if (REVISION_REQUIRED_OPS.has(operation) && !expectedRevision) {
      throw new Error(`Operation "${operation}" requires target.expectedRevision precondition`);
    }
    if (typeof executeFn !== 'function') throw new Error('executeFn is required');

    if (authorityIncarnation !== currentIncarnation) {
      throw new Error(`Fenced external write: incarnation ${authorityIncarnation} != current ${currentIncarnation}`);
    }

    const payloadDigest = sha256Json(payload);
    const nowIso = currentIso();

    // Validate grant + check idempotency + persist intent BEFORE sending anything externally.
    let intentId;
    let txActive = false;
    let existingReplay = null;
    db.exec('BEGIN IMMEDIATE');
    txActive = true;
    try {
      const grant = db.prepare('SELECT * FROM grants WHERE grant_id = ?').get(grantId);
      if (!grant) throw new Error(`Unknown write grant: ${grantId}`);
      if (grant.revoked) throw new Error(`Write grant "${grantId}" has been revoked`);
      if (grant.authority_incarnation !== currentIncarnation) {
        throw new Error(`Write grant "${grantId}" belongs to prior incarnation ${grant.authority_incarnation}`);
      }
      if (grant.expires_at <= nowIso) throw new Error(`Write grant "${grantId}" has expired`);
      if (grant.actor !== safeActor) throw new Error(`Write grant "${grantId}" is bound to "${grant.actor}", not "${safeActor}"`);
      if (grant.provider !== provider || grant.repo !== repo) {
        throw new Error(`Write grant "${grantId}" scope mismatch (${grant.provider}/${grant.repo} != ${provider}/${repo})`);
      }
      const ops = JSON.parse(grant.allowed_ops_json);
      if (!ops.includes(operation)) {
        throw new Error(`Write grant "${grantId}" does not permit operation "${operation}"`);
      }

      const existing = db.prepare('SELECT * FROM write_intents WHERE idempotency_key = ?').get(safeIdemKey);
      if (existing) {
        if (existing.payload_sha256 !== payloadDigest || existing.operation !== operation || existing.repo !== repo) {
          throw new Error(`Idempotency key "${safeIdemKey}" reused with different target/operation/payload`);
        }
        existingReplay = formatIntent(existing);
      } else {
        intentId = `wi-${randomUUID()}`;
        db.prepare(`
          INSERT INTO write_intents (
            intent_id, idempotency_key, grant_id, actor, authority_incarnation,
            provider, repo, ref_name, expected_revision, operation, payload_sha256,
            status, provider_receipt_json, error_detail, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?, ?)
        `).run(
          intentId, safeIdemKey, grantId, safeActor, authorityIncarnation,
          provider, repo, refName, expectedRevision, operation, payloadDigest,
          nowIso, nowIso,
        );
      }
      db.exec('COMMIT');
      txActive = false;
    } catch (err) {
      if (txActive) db.exec('ROLLBACK');
      throw err;
    }

    if (existingReplay) {
      if (existingReplay.status === 'outcome-unknown') {
        throw new Error(
          `Refusing blind retry of "${safeIdemKey}" (intent=${existingReplay.intentId}): previous external write is held as outcome-unknown; reconcile provider state first`,
        );
      }
      if (existingReplay.status === 'pending') {
        throw new Error(`External write "${safeIdemKey}" (intent=${existingReplay.intentId}) is already in-flight`);
      }
      return { deduplicated: true, intent: existingReplay };
    }

    // Perform the external provider mutation AFTER intent is durably persisted.
    try {
      const outcome = await executeFn({
        intentId,
        idempotencyKey: safeIdemKey,
        target: { provider, repo, ref: refName, expectedRevision },
        operation,
        payload,
      });

      const doneIso = currentIso();
      if (outcome && outcome.ok === true) {
        db.prepare(`
          UPDATE write_intents SET status = 'committed', provider_receipt_json = ?, updated_at = ? WHERE intent_id = ?
        `).run(JSON.stringify(outcome.receipt ?? {}), doneIso, intentId);
        return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
      }

      if (outcome && outcome.confirmedNotApplied === true) {
        db.prepare(`
          UPDATE write_intents SET status = 'rejected', error_detail = ?, updated_at = ? WHERE intent_id = ?
        `).run(String(outcome.reason || 'provider-rejected').slice(0, 256), doneIso, intentId);
        return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
      }

      // Ambiguous response: hold as `outcome-unknown` (NEVER blind retry).
      db.prepare(`
        UPDATE write_intents SET status = 'outcome-unknown', error_detail = ?, updated_at = ? WHERE intent_id = ?
      `).run(String(outcome?.reason || 'ambiguous-provider-response').slice(0, 256), doneIso, intentId);
      return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
    } catch (err) {
      const failIso = currentIso();
      const confirmedNotSent = err?.confirmedNotApplied === true;
      const nextStatus = confirmedNotSent ? 'rejected' : 'outcome-unknown';
      db.prepare(`
        UPDATE write_intents SET status = ?, error_detail = ?, updated_at = ? WHERE intent_id = ?
      `).run(nextStatus, String(err?.message || 'transport-error').slice(0, 256), failIso, intentId);
      return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
    }
  }

  function reconcileUnknownOutcome(intentId, { resolvedStatus, evidence = {} } = {}) {
    assertSafeId(intentId, 'intentId');
    if (resolvedStatus !== 'committed' && resolvedStatus !== 'not-applied') {
      throw new Error('resolvedStatus must be "committed" or "not-applied"');
    }
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const row = db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId);
      if (!row) throw new Error(`Unknown write intent: ${intentId}`);
      if (row.status !== 'outcome-unknown') {
        throw new Error(`Intent "${intentId}" is in status "${row.status}", not "outcome-unknown"`);
      }
      db.prepare(`
        UPDATE write_intents SET status = ?, provider_receipt_json = ?, updated_at = ? WHERE intent_id = ?
      `).run(resolvedStatus, JSON.stringify({ reconciled: true, evidence }), nowIso, intentId);
      const updated = db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId);
      db.exec('COMMIT');
      return formatIntent(updated);
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function listIntents({ status = null } = {}) {
    const rows = status
      ? db.prepare('SELECT * FROM write_intents WHERE status = ? ORDER BY created_at ASC').all(String(status))
      : db.prepare('SELECT * FROM write_intents ORDER BY created_at ASC').all();
    return rows.map(formatIntent);
  }

  function close() {
    db.close();
  }

  return {
    get authorityIncarnation() { return currentIncarnation; },
    advanceIncarnation,
    issueGrant,
    revokeGrant,
    submitExternalWrite,
    reconcileUnknownOutcome,
    listIntents,
    close,
  };
}
