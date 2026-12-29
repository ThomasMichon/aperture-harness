import { chmodSync, closeSync, existsSync, mkdirSync, openSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname } from 'node:path';
import { compressPayload, decompressPayload, SESSION_LOG_SCHEMA_VERSION, sha256Hex } from './codec.mjs';
import { assertSafeBatchId, assertSafeMetadataId, sanitizeSessionEvent, scrubSessionExcerpt } from './ingest.mjs';

export const DEFAULT_CATALOG_RETENTION_DAYS = 90;
export const DEFAULT_CATALOG_BUDGET_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB per fleet

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;

let cachedDatabaseSync = null;
function getDatabaseSync() {
  if (cachedDatabaseSync) return cachedDatabaseSync;
  try {
    const req = createRequire(import.meta.url);
    const mod = req('node:sqlite');
    cachedDatabaseSync = mod.DatabaseSync;
    return cachedDatabaseSync;
  } catch (err) {
    throw new Error(`Session Logging catalog requires built-in node:sqlite (Node.js >= 22.13, or 22.5+ with --experimental-sqlite): ${err.message}`);
  }
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

function precheckExistingSchemaVersion(dbPath, DatabaseSync) {
  if (dbPath === ':memory:' || !existsSync(dbPath)) return;
  const ro = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const hasMeta = ro.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
    if (!hasMeta) return;
    const row = ro.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
    if (!row) return;
    const ver = Number(row.value);
    if (!Number.isInteger(ver) || ver > SESSION_LOG_SCHEMA_VERSION) {
      throw new Error(`Unsupported session-log catalog schemaVersion ${row.value} (supports <= ${SESSION_LOG_SCHEMA_VERSION})`);
    }
  } finally {
    ro.close();
  }
}

function assertSafeId(val, label) {
  return assertSafeMetadataId(val, label);
}

function escapeFtsQuery(raw) {
  // Quote whitespace-delimited tokens safely so user/agent FTS input can never inject SQL/FTS operators.
  const tokens = String(raw || '')
    .trim()
    .split(/\s+/u)
    .map(t => t.replaceAll('"', '').trim())
    .filter(Boolean)
    .slice(0, 16);
  if (tokens.length === 0) return null;
  return tokens.map(t => `"${t}"`).join(' AND ');
}

/**
 * Single-writer SQLite + contentless FTS5 Session Logging analytical catalog.
 * Designed behind a clean repository interface so local/prototype deployments run zero-dep on
 * `node:sqlite`, while full Gateway pods can plug in PostgreSQL under the exact same contract.
 */
const ALLOWED_GAP_REASONS = new Set([
  'source-truncated-or-rotated',
  'unterminated-terminal-tail-omitted',
  'oversized-source-record-omitted',
  'oversized-sanitized-record-omitted',
  'invalid-source-json',
  'records-omitted-by-sanitization',
  'spool-batch-evicted-unacknowledged',
  'skipped-invalid-records',
  'budget-evicted-events',
  'unclassified-gap',
]);
const SAFE_GAP_DETAIL_RE = /^[A-Za-z0-9._:=,-]{1,128}$/u;
const GAP_SECRET_RE = /(?:bearer|basic|password|passwd|secret|token|apikey|api_key|gh[pousr]_|github_pat_|sk-|AKIA|AIza|xox[baprs]-|BEGIN .*PRIVATE KEY|\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/iu;

function sanitizeGapReason(rawReason) {
  if (typeof rawReason !== 'string') return 'unclassified-gap';
  const trimmed = rawReason.trim();
  return ALLOWED_GAP_REASONS.has(trimmed) ? trimmed : 'unclassified-gap';
}

function sanitizeGapDetail(rawDetail, rawBatchId = null) {
  const candidate = typeof rawDetail === 'string'
    ? rawDetail.trim()
    : (typeof rawBatchId === 'string' ? `batchId=${rawBatchId.trim().slice(0, 110)}` : '');
  if (!candidate) return null;
  if (!SAFE_GAP_DETAIL_RE.test(candidate) || GAP_SECRET_RE.test(candidate) || scrubSessionExcerpt(candidate).redacted) return null;
  return candidate;
}

export function openSessionLogCatalog(dbPath, {
  maxBudgetBytes = DEFAULT_CATALOG_BUDGET_BYTES,
  maxPhysicalBytes = null,
  retentionDays = DEFAULT_CATALOG_RETENTION_DAYS,
} = {}) {
  const DatabaseSync = getDatabaseSync();
  const safeMaxBudgetBytes = Number.isFinite(maxBudgetBytes) && maxBudgetBytes >= 4096
    ? Math.floor(maxBudgetBytes)
    : DEFAULT_CATALOG_BUDGET_BYTES;
  const safeRetentionDays = Number.isFinite(retentionDays) && retentionDays > 0
    ? retentionDays
    : DEFAULT_CATALOG_RETENTION_DAYS;
  // Enforce a physical disk ceiling by default for file-backed catalogs (including WAL/indexes).
  const safeMaxPhysicalBytes = Number.isFinite(maxPhysicalBytes) && maxPhysicalBytes >= 4096
    ? Math.floor(maxPhysicalBytes)
    : (dbPath !== ':memory:' ? safeMaxBudgetBytes : null);

  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    const existed = existsSync(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    // Never chmod an existing caller-supplied parent directory (such as /tmp).
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    if (existsSync(dbPath)) {
      // Inspect existing schemaVersion read-only BEFORE running mutating pragmas or DDL.
      precheckExistingSchemaVersion(dbPath, DatabaseSync);
      tightenPrivateFile(dbPath);
    } else if (process.platform !== 'win32') {
      // Create new DB file with 0600 permissions before SQLite initializes it.
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch { /* Proceed if created concurrently. */ }
    }
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA auto_vacuum = INCREMENTAL;
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS blobs (
      blob_hash TEXT NOT NULL,
      scope_key TEXT NOT NULL,
      codec TEXT NOT NULL,
      uncompressed_bytes INTEGER NOT NULL,
      compressed_bytes INTEGER NOT NULL,
      payload BLOB NOT NULL,
      ref_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (blob_hash, scope_key)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      scope_key TEXT NOT NULL,
      session_id TEXT NOT NULL,
      source_id TEXT NOT NULL,
      machine_id TEXT NOT NULL,
      first_ts TEXT NOT NULL,
      last_ts TEXT NOT NULL,
      turn_count INTEGER NOT NULL DEFAULT 0,
      request_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (scope_key, session_id)
    );

    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source_id TEXT NOT NULL,
      event_id TEXT NOT NULL,
      session_id TEXT NOT NULL,
      machine_id TEXT NOT NULL,
      scope_key TEXT NOT NULL,
      ts TEXT NOT NULL,
      event_type TEXT NOT NULL,
      outcome TEXT NOT NULL,
      model TEXT,
      duration_ms REAL,
      input_tokens INTEGER,
      output_tokens INTEGER,
      cache_read_tokens INTEGER,
      provider_cost_usd REAL,
      estimated_cost_usd REAL,
      pricing_basis TEXT,
      blob_hash TEXT,
      redacted INTEGER NOT NULL DEFAULT 0,
      sampled INTEGER NOT NULL DEFAULT 0,
      UNIQUE (scope_key, source_id, event_id)
    );
    CREATE INDEX IF NOT EXISTS idx_events_scope_session_ts ON events(scope_key, session_id, ts);
    CREATE INDEX IF NOT EXISTS idx_events_scope_ts ON events(scope_key, ts);
    CREATE INDEX IF NOT EXISTS idx_events_scope_model ON events(scope_key, model);
    CREATE INDEX IF NOT EXISTS idx_events_scope_dur ON events(scope_key, duration_ms);

    -- Contentless FTS5 index (zero duplicate plaintext excerpts; compressed blobs stay the sole text corpus).
    CREATE VIRTUAL TABLE IF NOT EXISTS excerpts_fts USING fts5(
      excerpt,
      content='',
      contentless_delete=1
    );

    CREATE TABLE IF NOT EXISTS ingest_batches (
      batch_id TEXT PRIMARY KEY,
      source_id TEXT NOT NULL,
      scope_key TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL DEFAULT '',
      meta_sha256 TEXT NOT NULL DEFAULT '',
      accepted_at TEXT NOT NULL,
      record_count INTEGER NOT NULL,
      uncompressed_bytes INTEGER NOT NULL,
      compressed_bytes INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_batches_scope_accepted ON ingest_batches(scope_key, accepted_at);

    CREATE TABLE IF NOT EXISTS gaps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scope_key TEXT NOT NULL,
      source_id TEXT NOT NULL,
      batch_id TEXT,
      reason TEXT NOT NULL,
      source_generation INTEGER,
      start_offset INTEGER,
      end_offset INTEGER,
      detail TEXT,
      recorded_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_gaps_scope_id ON gaps(scope_key, id);

    CREATE TABLE IF NOT EXISTS tombstones (
      scope_key TEXT NOT NULL,
      session_id TEXT NOT NULL,
      deleted_at TEXT NOT NULL,
      reason TEXT NOT NULL,
      PRIMARY KEY (scope_key, session_id)
    );

    CREATE TABLE IF NOT EXISTS retention_watermarks (
      scope_key TEXT PRIMARY KEY,
      expired_before_ts TEXT,
      budget_evicted_through_ts TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scope_usage (
      scope_key TEXT PRIMARY KEY,
      logical_bytes INTEGER NOT NULL
    );
  `);

  if (dbPath !== ':memory:') {
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
  if (!existingVer) {
    db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(SESSION_LOG_SCHEMA_VERSION));
  } else {
    const ver = Number(existingVer.value);
    if (!Number.isInteger(ver) || ver > SESSION_LOG_SCHEMA_VERSION) {
      db.close();
      throw new Error(`Unsupported session-log catalog schemaVersion ${existingVer.value} (supports <= ${SESSION_LOG_SCHEMA_VERSION})`);
    }
  }

  // Contentless FTS5 shadow-table updates set SQLite's connection-wide last_insert_rowid to a
  // 64-bit internal key > Number.MAX_SAFE_INTEGER; enabling BigInt reads on write statements
  // prevents subsequent UPDATE/DELETE calls on the same connection from throwing ERR_OUT_OF_RANGE.
  const prepWrite = (sql) => {
    const stmt = db.prepare(sql);
    stmt.setReadBigInts(true);
    return stmt;
  };

  const stmtBatchExists = db.prepare('SELECT batch_id, source_id, scope_key, payload_sha256, meta_sha256, record_count FROM ingest_batches WHERE batch_id = ?');
  const stmtInsertBatch = prepWrite(`
    INSERT INTO ingest_batches (batch_id, source_id, scope_key, payload_sha256, meta_sha256, accepted_at, record_count, uncompressed_bytes, compressed_bytes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtSessionExists = db.prepare('SELECT 1 FROM sessions WHERE scope_key = ? AND session_id = ?');
  const stmtTrimOldestReceipt = prepWrite(`
    DELETE FROM ingest_batches WHERE batch_id IN (
      SELECT batch_id FROM ingest_batches WHERE scope_key = ? ORDER BY accepted_at ASC LIMIT 1
    )
  `);
  const stmtIsTombstoned = db.prepare('SELECT 1 FROM tombstones WHERE scope_key = ? AND session_id = ?');
  const stmtGetWatermark = db.prepare('SELECT expired_before_ts, budget_evicted_through_ts FROM retention_watermarks WHERE scope_key = ?');
  const stmtUpsertAgeWatermark = prepWrite(`
    INSERT INTO retention_watermarks (scope_key, expired_before_ts, budget_evicted_through_ts, updated_at) VALUES (?, ?, NULL, ?)
    ON CONFLICT(scope_key) DO UPDATE SET
      expired_before_ts = CASE
        WHEN retention_watermarks.expired_before_ts IS NULL OR excluded.expired_before_ts > retention_watermarks.expired_before_ts
        THEN excluded.expired_before_ts ELSE retention_watermarks.expired_before_ts END,
      updated_at = excluded.updated_at
  `);
  const stmtUpsertBudgetWatermark = prepWrite(`
    INSERT INTO retention_watermarks (scope_key, expired_before_ts, budget_evicted_through_ts, updated_at) VALUES (?, NULL, ?, ?)
    ON CONFLICT(scope_key) DO UPDATE SET
      budget_evicted_through_ts = CASE
        WHEN retention_watermarks.budget_evicted_through_ts IS NULL OR excluded.budget_evicted_through_ts > retention_watermarks.budget_evicted_through_ts
        THEN excluded.budget_evicted_through_ts ELSE retention_watermarks.budget_evicted_through_ts END,
      updated_at = excluded.updated_at
  `);
  const stmtEventExists = db.prepare('SELECT 1 FROM events WHERE scope_key = ? AND source_id = ? AND event_id = ?');
  const stmtBlobExists = db.prepare('SELECT 1 FROM blobs WHERE blob_hash = ? AND scope_key = ?');
  const stmtGapExists = db.prepare(`
    SELECT 1 FROM gaps
    WHERE scope_key = ? AND source_id = ? AND reason = ?
      AND COALESCE(source_generation, -1) = COALESCE(?, -1)
      AND COALESCE(start_offset, -1) = COALESCE(?, -1)
      AND COALESCE(end_offset, -1) = COALESCE(?, -1)
    LIMIT 1
  `);
  const stmtUpsertBlob = prepWrite(`
    INSERT INTO blobs (blob_hash, scope_key, codec, uncompressed_bytes, compressed_bytes, payload, ref_count)
    VALUES (?, ?, ?, ?, ?, ?, 1)
    ON CONFLICT(blob_hash, scope_key) DO UPDATE SET ref_count = ref_count + 1
  `);
  const stmtInsertEvent = prepWrite(`
    INSERT INTO events (
      source_id, event_id, session_id, machine_id, scope_key, ts, event_type, outcome,
      model, duration_ms, input_tokens, output_tokens, cache_read_tokens,
      provider_cost_usd, estimated_cost_usd, pricing_basis, blob_hash, redacted, sampled
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtInsertFts = prepWrite('INSERT INTO excerpts_fts (rowid, excerpt) VALUES (?, ?)');
  const stmtDeleteFtsById = prepWrite('DELETE FROM excerpts_fts WHERE rowid = ?');
  const stmtUpsertSession = prepWrite(`
    INSERT INTO sessions (scope_key, session_id, source_id, machine_id, first_ts, last_ts, turn_count, request_count)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(scope_key, session_id) DO UPDATE SET
      first_ts = CASE WHEN excluded.first_ts < sessions.first_ts THEN excluded.first_ts ELSE sessions.first_ts END,
      last_ts = CASE WHEN excluded.last_ts > sessions.last_ts THEN excluded.last_ts ELSE sessions.last_ts END,
      turn_count = sessions.turn_count + excluded.turn_count,
      request_count = sessions.request_count + excluded.request_count
  `);
  const stmtInsertGap = prepWrite(`
    INSERT INTO gaps (scope_key, source_id, batch_id, reason, source_generation, start_offset, end_offset, detail, recorded_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtDecBlob = prepWrite('UPDATE blobs SET ref_count = ref_count - 1 WHERE blob_hash = ? AND scope_key = ?');
  const stmtDelZeroBlob = prepWrite('DELETE FROM blobs WHERE blob_hash = ? AND scope_key = ? AND ref_count <= 0');
  const stmtDelEventById = prepWrite('DELETE FROM events WHERE id = ?');
  const stmtDelOrphanSessions = prepWrite(`
    DELETE FROM sessions WHERE scope_key = ? AND NOT EXISTS (
      SELECT 1 FROM events e WHERE e.scope_key = sessions.scope_key AND e.session_id = sessions.session_id
    )
  `);
  const stmtCapGaps = prepWrite(`
    DELETE FROM gaps WHERE scope_key = ? AND id NOT IN (
      SELECT id FROM gaps WHERE scope_key = ? ORDER BY id DESC LIMIT 100
    )
  `);
  const stmtCapBatches = prepWrite(`
    DELETE FROM ingest_batches WHERE scope_key = ? AND batch_id NOT IN (
      SELECT batch_id FROM ingest_batches WHERE scope_key = ? ORDER BY accepted_at DESC LIMIT 1000
    )
  `);
  const stmtDelEventsBySession = prepWrite('DELETE FROM events WHERE scope_key = ? AND session_id = ?');
  const stmtDelSession = prepWrite('DELETE FROM sessions WHERE scope_key = ? AND session_id = ?');
  const stmtUpsertTombstone = prepWrite(`
    INSERT INTO tombstones (scope_key, session_id, deleted_at, reason) VALUES (?, ?, ?, ?)
    ON CONFLICT(scope_key, session_id) DO UPDATE SET deleted_at = excluded.deleted_at, reason = excluded.reason
  `);
  const stmtPruneEventsScope = prepWrite('DELETE FROM events WHERE scope_key = ? AND ts < ?');
  const stmtPruneSessionsScope = prepWrite('DELETE FROM sessions WHERE scope_key = ? AND last_ts < ?');
  const stmtPruneBatchesScope = prepWrite('DELETE FROM ingest_batches WHERE scope_key = ? AND accepted_at < ?');
  const stmtPruneGapsScope = prepWrite('DELETE FROM gaps WHERE scope_key = ? AND recorded_at < ?');
  const stmtPruneEventsAll = prepWrite('DELETE FROM events WHERE ts < ?');
  const stmtPruneSessionsAll = prepWrite('DELETE FROM sessions WHERE last_ts < ?');
  const stmtPruneBatchesAll = prepWrite('DELETE FROM ingest_batches WHERE accepted_at < ?');
  const stmtPruneGapsAll = prepWrite('DELETE FROM gaps WHERE recorded_at < ?');

  function measureReusableFreelistBytes() {
    try {
      const fl = db.prepare('PRAGMA freelist_count').get()?.freelist_count || 0;
      const ps = db.prepare('PRAGMA page_size').get()?.page_size || 4096;
      return fl * ps;
    } catch {
      return 0;
    }
  }

  function measureCatalogDiskBytes() {
    if (dbPath === ':memory:') {
      const pc = db.prepare('PRAGMA page_count').get()?.page_count || 0;
      const ps = db.prepare('PRAGMA page_size').get()?.page_size || 4096;
      return pc * ps;
    }
    let total = 0;
    for (const p of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
      if (existsSync(p)) {
        try { total += statSync(p).size; } catch { /* Ignore transient file change. */ }
      }
    }
    return total;
  }

  function measureLogicalScopeBytes(scopeKey) {
    // Account for actual stored column byte lengths plus B-tree/FTS index overhead across all tables.
    const b = db.prepare(
      'SELECT COALESCE(SUM(compressed_bytes + LENGTH(blob_hash) + LENGTH(scope_key) + 128), 0) AS bytes FROM blobs WHERE scope_key = ?',
    ).get(scopeKey)?.bytes || 0;
    const e = db.prepare(
      `SELECT COALESCE(SUM(
        LENGTH(source_id) + LENGTH(event_id) + LENGTH(session_id) + LENGTH(machine_id) + LENGTH(scope_key)
        + LENGTH(ts) + LENGTH(event_type) + LENGTH(outcome)
        + COALESCE(LENGTH(model), 0) + COALESCE(LENGTH(pricing_basis), 0) + COALESCE(LENGTH(blob_hash), 0) + 384
      ), 0) AS bytes FROM events WHERE scope_key = ?`,
    ).get(scopeKey)?.bytes || 0;
    const s = db.prepare(
      'SELECT COALESCE(SUM(LENGTH(scope_key) + LENGTH(session_id) + LENGTH(source_id) + LENGTH(machine_id) + 192), 0) AS bytes FROM sessions WHERE scope_key = ?',
    ).get(scopeKey)?.bytes || 0;
    const t = db.prepare(
      'SELECT COALESCE(SUM(LENGTH(scope_key) + LENGTH(session_id) + LENGTH(reason) + 128), 0) AS bytes FROM tombstones WHERE scope_key = ?',
    ).get(scopeKey)?.bytes || 0;
    const g = db.prepare(
      'SELECT COALESCE(SUM(LENGTH(scope_key) + LENGTH(source_id) + LENGTH(reason) + COALESCE(LENGTH(detail), 0) + 192), 0) AS bytes FROM gaps WHERE scope_key = ?',
    ).get(scopeKey)?.bytes || 0;
    const ib = db.prepare(
      'SELECT COALESCE(SUM(LENGTH(batch_id) + LENGTH(source_id) + LENGTH(scope_key) + 256), 0) AS bytes FROM ingest_batches WHERE scope_key = ?',
    ).get(scopeKey)?.bytes || 0;
    return b + e + s + t + g + ib;
  }

  const stmtGetScopeUsage = db.prepare('SELECT logical_bytes FROM scope_usage WHERE scope_key = ?');
  const stmtSetScopeUsage = prepWrite(`
    INSERT INTO scope_usage (scope_key, logical_bytes) VALUES (?, ?)
    ON CONFLICT(scope_key) DO UPDATE SET logical_bytes = excluded.logical_bytes
  `);
  const stmtClearScopeUsage = prepWrite('DELETE FROM scope_usage WHERE scope_key = ?');
  const stmtClearAllScopeUsage = prepWrite('DELETE FROM scope_usage');

  function getTrackedScopeBytes(scopeKey) {
    const row = stmtGetScopeUsage.get(scopeKey);
    if (row && Number.isFinite(Number(row.logical_bytes))) return Number(row.logical_bytes);
    const computed = measureLogicalScopeBytes(scopeKey);
    stmtSetScopeUsage.run(scopeKey, computed);
    return computed;
  }

  function setTrackedScopeBytes(scopeKey, bytes) {
    stmtSetScopeUsage.run(scopeKey, Math.max(0, Math.floor(bytes)));
  }

  function reclaimFreedPages() {
    try { db.exec('PRAGMA incremental_vacuum(256)'); } catch { /* Best-effort incremental vacuum. */ }
    if (dbPath !== ':memory:') {
      try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch { /* Best-effort WAL truncate. */ }
      tightenPrivateFile(dbPath);
      tightenPrivateFile(`${dbPath}-wal`);
      tightenPrivateFile(`${dbPath}-shm`);
    }
  }

  function decrementAndReclaimBlob(blobHash, scopeKey) {
    if (!blobHash) return;
    stmtDecBlob.run(blobHash, scopeKey);
    stmtDelZeroBlob.run(blobHash, scopeKey);
  }

  function computeEnvelopeMetaSha256(env) {
    return sha256Hex(Buffer.from(JSON.stringify({
      sourceGeneration: env.sourceGeneration ?? null,
      startOffset: env.startOffset ?? null,
      endOffset: env.endOffset ?? null,
      gaps: Array.isArray(env.gaps) ? env.gaps : [],
    }), 'utf8'));
  }

  function evictOldestForBudget(scopeKey, targetBytes, nowIso) {
    // Measure once and update a running byte balance O(k) as rows/blobs are reclaimed (zero O(kN) rescans).
    let currentBytes = measureLogicalScopeBytes(scopeKey);
    const effectiveTarget = Math.max(0, targetBytes - 256);
    if (currentBytes <= effectiveTarget) return 0;

    let evictedEvents = 0;
    let maxEvictedTs = null;
    const stmtBlobMeta = db.prepare('SELECT compressed_bytes, ref_count FROM blobs WHERE blob_hash = ? AND scope_key = ?');

    while (currentBytes > effectiveTarget) {
      const oldest = db.prepare(
        'SELECT id, ts, blob_hash FROM events WHERE scope_key = ? ORDER BY ts ASC, id ASC LIMIT 64',
      ).all(scopeKey);
      if (oldest.length === 0) break;
      for (const row of oldest) {
        if (currentBytes <= effectiveTarget) break;
        if (row.blob_hash) {
          const bInfo = stmtBlobMeta.get(row.blob_hash, scopeKey);
          stmtDeleteFtsById.run(row.id);
          decrementAndReclaimBlob(row.blob_hash, scopeKey);
          if (bInfo && bInfo.ref_count <= 1) {
            currentBytes = Math.max(0, currentBytes - (bInfo.compressed_bytes + 128));
          }
        }
        stmtDelEventById.run(row.id);
        currentBytes = Math.max(0, currentBytes - 512);
        if (!maxEvictedTs || row.ts > maxEvictedTs) maxEvictedTs = row.ts;
        evictedEvents++;
      }
      if (currentBytes <= effectiveTarget) break;
    }
    if (evictedEvents > 0) {
      // Clean orphaned sessions with zero remaining events.
      stmtDelOrphanSessions.run(scopeKey);
      // Record inclusive budget-eviction watermark so evicted events at maxEvictedTs can never resurrect.
      if (maxEvictedTs) stmtUpsertBudgetWatermark.run(scopeKey, maxEvictedTs, nowIso);
      stmtInsertGap.run(scopeKey, 'catalog', null, 'budget-evicted-events', null, null, null, `count=${evictedEvents}`, nowIso);
    }
    // Cap historical gap and receipt rows per scope so metadata can never grow unbounded under pressure.
    stmtCapGaps.run(scopeKey, scopeKey);
    stmtCapBatches.run(scopeKey, scopeKey);
    return evictedEvents;
  }

  function compactBatch(batchEnvelope, { nowMs = Date.now(), allowTextExcerpts = true } = {}) {
    if (!batchEnvelope || typeof batchEnvelope !== 'object' || Array.isArray(batchEnvelope)) {
      throw new Error('Batch envelope must be a JSON object');
    }
    const ver = batchEnvelope.schemaVersion ?? 1;
    if (!Number.isInteger(ver) || ver < 1 || ver > SESSION_LOG_SCHEMA_VERSION) {
      throw new Error(`Unsupported batch schemaVersion: ${String(ver)}`);
    }
    const batchId = assertSafeBatchId(batchEnvelope.batchId);
    const sourceId = assertSafeId(batchEnvelope.sourceId, 'sourceId');
    const scopeKey = assertSafeId(batchEnvelope.scopeKey || 'default', 'scopeKey');

    // Require compressed payload and SHA-256 digest on every batch (including valid gap-only batches).
    if (typeof batchEnvelope.payloadB64 !== 'string' || batchEnvelope.payloadB64.length === 0) {
      throw new Error('Batch envelope requires non-empty payloadB64');
    }
    if (typeof batchEnvelope.payloadSha256 !== 'string' || !/^[0-9a-f]{64}$/u.test(batchEnvelope.payloadSha256)) {
      throw new Error('Batch envelope requires valid 64-hex payloadSha256');
    }
    const metaSha256 = computeEnvelopeMetaSha256(batchEnvelope);

    // Idempotent repeat acknowledgement ONLY when source, scope, payload digest, AND range/gap metadata match.
    const existingBatch = stmtBatchExists.get(batchId);
    if (existingBatch) {
      if (
        existingBatch.source_id !== sourceId
        || existingBatch.scope_key !== scopeKey
        || existingBatch.payload_sha256 !== batchEnvelope.payloadSha256
        || existingBatch.meta_sha256 !== metaSha256
      ) {
        throw new Error(`Batch ID "${batchId}" already accepted with different source, scope, range/gaps, or payload digest`);
      }
      return { accepted: true, duplicateBatch: true, batchId, insertedCount: 0, skippedDuplicates: existingBatch.record_count };
    }

    const compressedBuf = Buffer.from(batchEnvelope.payloadB64, 'base64');
    if (compressedBuf.length === 0) {
      throw new Error('Batch envelope decoded compressed payload is empty');
    }
    const rawBuf = decompressPayload(compressedBuf, {
      codec: batchEnvelope.codec || 'zstd',
      expectedSha256: batchEnvelope.payloadSha256,
    });
    if (Number.isInteger(batchEnvelope.recordCount) && batchEnvelope.recordCount > 0 && rawBuf.length === 0) {
      throw new Error('Batch declares records but decompressed payload is empty');
    }

    // Non-destructively checkpoint/reclaim freed pages before starting the writer transaction;
    // NEVER commit destructive history eviction prior to deduplicating and validating the incoming batch!
    const estimatedPhysicalDelta = Math.max(compressedBuf.length * 4, rawBuf.length * 2, 16_384);
    if (safeMaxPhysicalBytes !== null && measureCatalogDiskBytes() + estimatedPhysicalDelta > safeMaxPhysicalBytes) {
      reclaimFreedPages();
    }

    const lines = rawBuf.length > 0 ? rawBuf.toString('utf8').split(/\r?\n/u) : [];
    const nowIso = new Date(nowMs).toISOString();
    const defaultRetentionCutoffIso = new Date(nowMs - safeRetentionDays * 86_400_000).toISOString();

    let insertedCount = 0;
    let skippedDuplicates = 0;
    let skippedTombstoned = 0;
    let skippedExpired = 0;
    let skippedInvalid = 0;
    let budgetEvicted = 0;
    let budgetDroppedStaged = 0;
    let duplicateInTx = null;

    db.exec('BEGIN IMMEDIATE');
    try {
      // Recheck duplicate receipts inside the writer transaction so overlapping compactors never hit UNIQUE errors.
      const existingInTx = stmtBatchExists.get(batchId);
      if (existingInTx) {
        if (
          existingInTx.source_id !== sourceId
          || existingInTx.scope_key !== scopeKey
          || existingInTx.payload_sha256 !== batchEnvelope.payloadSha256
          || existingInTx.meta_sha256 !== metaSha256
        ) {
          throw new Error(`Batch ID "${batchId}" already accepted with different source, scope, range/gaps, or payload digest`);
        }
        duplicateInTx = {
          accepted: true,
          duplicateBatch: true,
          batchId,
          insertedCount: 0,
          skippedDuplicates: existingInTx.record_count,
        };
        db.exec('COMMIT');
      } else {
        const watermarkRow = stmtGetWatermark.get(scopeKey);
        const expiredBeforeTs = watermarkRow?.expired_before_ts || null;
        let budgetEvictedThroughTs = watermarkRow?.budget_evicted_through_ts || null;

        // Stage and deduplicate incoming records BEFORE retention/budget selection so replayed batches never evict history.
        const stagedEvents = [];
        const seenInBatch = new Set();

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          let parsed;
          try { parsed = JSON.parse(trimmed); } catch { skippedInvalid++; continue; }
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) { skippedInvalid++; continue; }
          const recVer = parsed.schemaVersion ?? 1;
          if (!Number.isInteger(recVer) || recVer < 1 || recVer > SESSION_LOG_SCHEMA_VERSION) {
            throw new Error(`Unsupported session-log record schemaVersion: ${String(parsed.schemaVersion)}`);
          }

          const check = sanitizeSessionEvent(parsed, {
            sourceId,
            machineId: batchEnvelope.machineId || parsed.machineId || 'unknown',
            allowTextExcerpts,
          });
          if (!check.ok) { skippedInvalid++; continue; }
          const ev = check.event;

          if (stmtIsTombstoned.get(scopeKey, ev.sessionId)) {
            skippedTombstoned++;
            continue;
          }
          // Exclusive cutoff for age-based pruning (including default 90-day retention); inclusive cutoff for budget eviction.
          const effectiveAgeCutoff = expiredBeforeTs && expiredBeforeTs > defaultRetentionCutoffIso
            ? expiredBeforeTs
            : defaultRetentionCutoffIso;
          if (ev.ts < effectiveAgeCutoff || (budgetEvictedThroughTs && ev.ts <= budgetEvictedThroughTs)) {
            skippedExpired++;
            continue;
          }
          const evKey = `${ev.sourceId}\0${ev.eventId}`;
          if (seenInBatch.has(evKey) || stmtEventExists.get(scopeKey, ev.sourceId, ev.eventId)) {
            skippedDuplicates++;
            continue;
          }
          seenInBatch.add(evKey);

          let packedExcerpt = null;
          if (ev.excerpt) {
            packedExcerpt = compressPayload(Buffer.from(ev.excerpt, 'utf8'));
          }
          stagedEvents.push({ ev, packedExcerpt });
        }

        // Deduplicate replayed gaps by (scope, source, reason, generation, startOffset, endOffset)
        // BEFORE budgeting and insertion so retries never inflate gaps or trigger history eviction.
        const seenGapKeys = new Set();
        const incomingGaps = [];
        for (const g of (Array.isArray(batchEnvelope.gaps) ? batchEnvelope.gaps : [])) {
          if (!g || typeof g.reason !== 'string') continue;
          const reason = sanitizeGapReason(g.reason);
          const detail = sanitizeGapDetail(g.detail, g.batchId);
          const gen = Number.isInteger(g.sourceGeneration) ? g.sourceGeneration : null;
          const sOff = Number.isInteger(g.startOffset) ? g.startOffset : null;
          const eOff = Number.isInteger(g.endOffset) ? g.endOffset : null;
          const gk = `${reason}|${gen ?? -1}|${sOff ?? -1}|${eOff ?? -1}`;
          if (seenGapKeys.has(gk)) continue;
          if (stmtGapExists.get(scopeKey, sourceId, reason, gen, sOff, eOff)) continue;
          seenGapKeys.add(gk);
          incomingGaps.push({ reason, detail, sourceGeneration: gen, startOffset: sOff, endOffset: eOff });
        }
        const gapCount = incomingGaps.length + (skippedInvalid > 0 ? 1 : 0);

        const estimateEventRowBytes = (ev, blobHash) => (
          Buffer.byteLength(ev.sourceId, 'utf8') + Buffer.byteLength(ev.eventId, 'utf8')
          + Buffer.byteLength(ev.sessionId, 'utf8') + Buffer.byteLength(ev.machineId, 'utf8')
          + Buffer.byteLength(scopeKey, 'utf8') + Buffer.byteLength(ev.ts, 'utf8')
          + Buffer.byteLength(ev.eventType, 'utf8') + Buffer.byteLength(ev.outcome, 'utf8')
          + (ev.model ? Buffer.byteLength(ev.model, 'utf8') : 0)
          + (ev.pricingBasis ? Buffer.byteLength(ev.pricingBasis, 'utf8') : 0)
          + (blobHash ? Buffer.byteLength(blobHash, 'utf8') : 0)
          + 384
        );

        const computeStagedCost = (items) => {
          const blobs = new Map();
          const sessions = new Set();
          let blobBytes = 0;
          let eventBytes = 0;
          let sessionBytes = 0;
          for (const item of items) {
            eventBytes += estimateEventRowBytes(item.ev, item.packedExcerpt?.sha256 || null);
            if (!sessions.has(item.ev.sessionId) && !stmtSessionExists.get(scopeKey, item.ev.sessionId)) {
              sessions.add(item.ev.sessionId);
              sessionBytes += Buffer.byteLength(scopeKey, 'utf8') + Buffer.byteLength(item.ev.sessionId, 'utf8')
                + Buffer.byteLength(item.ev.sourceId, 'utf8') + Buffer.byteLength(item.ev.machineId, 'utf8') + 192;
            }
            if (item.packedExcerpt && !blobs.has(item.packedExcerpt.sha256) && !stmtBlobExists.get(item.packedExcerpt.sha256, scopeKey)) {
              blobs.set(item.packedExcerpt.sha256, item.packedExcerpt);
              blobBytes += item.packedExcerpt.compressedBytes + item.packedExcerpt.sha256.length + Buffer.byteLength(scopeKey, 'utf8') + 128;
            }
          }
          const incomingGapBytes = incomingGaps.reduce(
            (acc, g) => acc + Buffer.byteLength(scopeKey, 'utf8') + Buffer.byteLength(sourceId, 'utf8')
              + Buffer.byteLength(g.reason, 'utf8') + (g.detail ? Buffer.byteLength(g.detail, 'utf8') : 0) + 192,
            0,
          ) + (skippedInvalid > 0 ? Buffer.byteLength(scopeKey, 'utf8') + Buffer.byteLength(sourceId, 'utf8') + 256 : 0);
          const batchReceiptBytes = Buffer.byteLength(batchId, 'utf8') + Buffer.byteLength(sourceId, 'utf8') + Buffer.byteLength(scopeKey, 'utf8') + 256;
          return eventBytes + sessionBytes + blobBytes + incomingGapBytes + batchReceiptBytes;
        };

        // Joint retention selection across existing AND staged events (oldest-first) so an out-of-order
        // older batch can NEVER evict newer existing history or insert below the resulting cutoff!
        let admittedStaged = [...stagedEvents].sort((a, b) => a.ev.ts.localeCompare(b.ev.ts));
        let exactIncomingBytes = computeStagedCost(admittedStaged);

        if (exactIncomingBytes > safeMaxBudgetBytes) {
          db.exec('ROLLBACK');
          return {
            accepted: false,
            reason: 'catalog-budget-exceeded',
            batchId,
            currentBytes: getTrackedScopeBytes(scopeKey),
            estimatedIncomingBytes: exactIncomingBytes,
            maxBudgetBytes: safeMaxBudgetBytes,
          };
        }

        let finalTrackedScopeBytes = getTrackedScopeBytes(scopeKey);
        const stmtOldestExisting = db.prepare(`
          SELECT id, ts, source_id, event_id, session_id, machine_id, event_type, outcome,
                 model, pricing_basis, blob_hash
          FROM events WHERE scope_key = ? ORDER BY ts ASC, id ASC LIMIT 1
        `);
        if (admittedStaged.length > 0 || gapCount > 0) {
          const stmtBlobMeta = db.prepare('SELECT compressed_bytes, ref_count FROM blobs WHERE blob_hash = ? AND scope_key = ?');
          const scopeKeyLen = Buffer.byteLength(scopeKey, 'utf8');
          let runningExistingBytes = finalTrackedScopeBytes;
          let maxCutoffTs = budgetEvictedThroughTs;
          const evictionGapBytes = scopeKeyLen + 256;

          const runOldestFirstSelection = () => {
            while (runningExistingBytes + exactIncomingBytes + ((budgetEvicted > 0 || budgetDroppedStaged > 0) ? evictionGapBytes : 0) > safeMaxBudgetBytes) {
              const oldestExisting = stmtOldestExisting.get(scopeKey);
              const oldestStaged = admittedStaged.length > 0 ? admittedStaged[0] : null;
              if (!oldestExisting && !oldestStaged) break;

              const dropStaged = oldestStaged && (!oldestExisting || oldestStaged.ev.ts <= oldestExisting.ts);
              if (dropStaged) {
                const dropped = admittedStaged.shift();
                skippedExpired++;
                budgetDroppedStaged++;
                if (!maxCutoffTs || dropped.ev.ts > maxCutoffTs) maxCutoffTs = dropped.ev.ts;
                // Recalculate full remaining staged cost so now-unused staged sessions/blobs are no longer charged.
                exactIncomingBytes = computeStagedCost(admittedStaged);
              } else if (oldestExisting) {
                const rowBytes = (
                  Buffer.byteLength(oldestExisting.source_id, 'utf8') + Buffer.byteLength(oldestExisting.event_id, 'utf8')
                  + Buffer.byteLength(oldestExisting.session_id, 'utf8') + Buffer.byteLength(oldestExisting.machine_id, 'utf8')
                  + scopeKeyLen + Buffer.byteLength(oldestExisting.ts, 'utf8')
                  + Buffer.byteLength(oldestExisting.event_type, 'utf8') + Buffer.byteLength(oldestExisting.outcome, 'utf8')
                  + (oldestExisting.model ? Buffer.byteLength(oldestExisting.model, 'utf8') : 0)
                  + (oldestExisting.pricing_basis ? Buffer.byteLength(oldestExisting.pricing_basis, 'utf8') : 0)
                  + (oldestExisting.blob_hash ? Buffer.byteLength(oldestExisting.blob_hash, 'utf8') : 0)
                  + 384
                );
                let freedBlobBytes = 0;
                if (oldestExisting.blob_hash) {
                  const bInfo = stmtBlobMeta.get(oldestExisting.blob_hash, scopeKey);
                  stmtDeleteFtsById.run(oldestExisting.id);
                  decrementAndReclaimBlob(oldestExisting.blob_hash, scopeKey);
                  if (bInfo && bInfo.ref_count <= 1) {
                    freedBlobBytes = bInfo.compressed_bytes + oldestExisting.blob_hash.length + scopeKeyLen + 128;
                  }
                }
                stmtDelEventById.run(oldestExisting.id);
                runningExistingBytes = Math.max(0, runningExistingBytes - rowBytes - freedBlobBytes);
                if (!maxCutoffTs || oldestExisting.ts > maxCutoffTs) maxCutoffTs = oldestExisting.ts;
                budgetEvicted++;
                if (freedBlobBytes > 0) {
                  exactIncomingBytes = computeStagedCost(admittedStaged);
                }
              } else {
                break;
              }
            }
          };

          runOldestFirstSelection();

          // Enforce the final cutoff on every remaining staged event and continue selection if recalculated costs still exceed budget.
          if (maxCutoffTs) {
            const filtered = [];
            for (const item of admittedStaged) {
              if (item.ev.ts <= maxCutoffTs) {
                skippedExpired++;
                budgetDroppedStaged++;
              } else {
                filtered.push(item);
              }
            }
            admittedStaged = filtered;
            exactIncomingBytes = computeStagedCost(admittedStaged);
            runOldestFirstSelection();
          }

          // After logical retention selection, if the physical database file ceiling would still be
          // exceeded, evict strictly older existing history BEFORE checking the ceiling, and ALWAYS
          // reject if freed space is still insufficient (never bypassing rejection when budgetEvicted > 0).
          if (admittedStaged.length > 0 && safeMaxPhysicalBytes !== null && measureCatalogDiskBytes() + estimatedPhysicalDelta > safeMaxPhysicalBytes) {
            const physicalOverage = (measureCatalogDiskBytes() + estimatedPhysicalDelta) - safeMaxPhysicalBytes;
            let freedForPhysical = 0;
            const newestStagedTs = admittedStaged[admittedStaged.length - 1].ev.ts;
            while (freedForPhysical < physicalOverage) {
              const oldestExisting = stmtOldestExisting.get(scopeKey);
              if (!oldestExisting || oldestExisting.ts >= newestStagedTs) break;
              const rowBytes = (
                Buffer.byteLength(oldestExisting.source_id, 'utf8') + Buffer.byteLength(oldestExisting.event_id, 'utf8')
                + Buffer.byteLength(oldestExisting.session_id, 'utf8') + Buffer.byteLength(oldestExisting.machine_id, 'utf8')
                + scopeKeyLen + Buffer.byteLength(oldestExisting.ts, 'utf8')
                + Buffer.byteLength(oldestExisting.event_type, 'utf8') + Buffer.byteLength(oldestExisting.outcome, 'utf8')
                + (oldestExisting.model ? Buffer.byteLength(oldestExisting.model, 'utf8') : 0)
                + (oldestExisting.pricing_basis ? Buffer.byteLength(oldestExisting.pricing_basis, 'utf8') : 0)
                + (oldestExisting.blob_hash ? Buffer.byteLength(oldestExisting.blob_hash, 'utf8') : 0)
                + 384
              );
              let freedBlobBytes = 0;
              if (oldestExisting.blob_hash) {
                const bInfo = stmtBlobMeta.get(oldestExisting.blob_hash, scopeKey);
                stmtDeleteFtsById.run(oldestExisting.id);
                decrementAndReclaimBlob(oldestExisting.blob_hash, scopeKey);
                if (bInfo && bInfo.ref_count <= 1) {
                  freedBlobBytes = bInfo.compressed_bytes + oldestExisting.blob_hash.length + scopeKeyLen + 128;
                }
              }
              stmtDelEventById.run(oldestExisting.id);
              runningExistingBytes = Math.max(0, runningExistingBytes - rowBytes - freedBlobBytes);
              freedForPhysical += rowBytes + freedBlobBytes;
              if (!maxCutoffTs || oldestExisting.ts > maxCutoffTs) maxCutoffTs = oldestExisting.ts;
              budgetEvicted++;
            }
            if (freedForPhysical > 0) {
              const nextAdmitted = [];
              for (const item of admittedStaged) {
                if (maxCutoffTs && item.ev.ts <= maxCutoffTs) {
                  skippedExpired++;
                  budgetDroppedStaged++;
                } else {
                  nextAdmitted.push(item);
                }
              }
              admittedStaged = nextAdmitted;
              exactIncomingBytes = computeStagedCost(admittedStaged);
            }
            if (admittedStaged.length > 0 && freedForPhysical < physicalOverage) {
              db.exec('ROLLBACK');
              return {
                accepted: false,
                reason: 'catalog-physical-budget-exceeded',
                batchId,
                currentPhysicalBytes: measureCatalogDiskBytes(),
                maxPhysicalBytes: safeMaxPhysicalBytes,
              };
            }
          }

          // Record transactional omission gap & watermark AFTER BOTH logical and physical eviction loops!
          if (budgetEvicted > 0 || budgetDroppedStaged > 0) {
            if (budgetEvicted > 0) stmtDelOrphanSessions.run(scopeKey);
            stmtInsertGap.run(
              scopeKey,
              'catalog',
              null,
              'budget-evicted-events',
              null,
              null,
              null,
              `evicted=${budgetEvicted},droppedStaged=${budgetDroppedStaged}`,
              nowIso,
            );
            stmtCapGaps.run(scopeKey, scopeKey);
            stmtCapBatches.run(scopeKey, scopeKey);
            // Re-sync exact accounted bytes AND staged cost (sessions recreated after orphan cleanup!)
            // and continue selection if the corrected total exceeds budget.
            runningExistingBytes = measureLogicalScopeBytes(scopeKey);
            exactIncomingBytes = computeStagedCost(admittedStaged);
            if (runningExistingBytes + exactIncomingBytes > safeMaxBudgetBytes) {
              runOldestFirstSelection();
              if (budgetEvicted > 0) stmtDelOrphanSessions.run(scopeKey);
              runningExistingBytes = measureLogicalScopeBytes(scopeKey);
              exactIncomingBytes = computeStagedCost(admittedStaged);
            }
          }
          if (maxCutoffTs && maxCutoffTs !== budgetEvictedThroughTs) {
            stmtUpsertBudgetWatermark.run(scopeKey, maxCutoffTs, nowIso);
            budgetEvictedThroughTs = maxCutoffTs;
          }

          if (runningExistingBytes + exactIncomingBytes > safeMaxBudgetBytes) {
            db.exec('ROLLBACK');
            return {
              accepted: false,
              reason: 'catalog-budget-exceeded',
              batchId,
              currentBytes: runningExistingBytes,
              estimatedIncomingBytes: exactIncomingBytes,
              maxBudgetBytes: safeMaxBudgetBytes,
            };
          }
          finalTrackedScopeBytes = runningExistingBytes + exactIncomingBytes;
        } else {
          // Receipt-only batch (e.g. replay under a new batchId): trim oldest receipts using exact accounted size.
          stmtCapBatches.run(scopeKey, scopeKey);
          finalTrackedScopeBytes = measureLogicalScopeBytes(scopeKey);
          while (finalTrackedScopeBytes + exactIncomingBytes > safeMaxBudgetBytes) {
            const oldestReceipt = db.prepare(
              'SELECT batch_id, source_id FROM ingest_batches WHERE scope_key = ? ORDER BY accepted_at ASC LIMIT 1',
            ).get(scopeKey);
            if (!oldestReceipt) {
              db.exec('ROLLBACK');
              return {
                accepted: false,
                reason: 'catalog-budget-exceeded',
                batchId,
                currentBytes: finalTrackedScopeBytes,
                estimatedIncomingBytes: exactIncomingBytes,
                maxBudgetBytes: safeMaxBudgetBytes,
              };
            }
            const receiptBytes = Buffer.byteLength(oldestReceipt.batch_id, 'utf8')
              + Buffer.byteLength(oldestReceipt.source_id, 'utf8')
              + Buffer.byteLength(scopeKey, 'utf8')
              + 256;
            db.prepare('DELETE FROM ingest_batches WHERE batch_id = ?').run(oldestReceipt.batch_id);
            finalTrackedScopeBytes = Math.max(0, finalTrackedScopeBytes - receiptBytes);
          }
          finalTrackedScopeBytes += exactIncomingBytes;
        }
        // Recompute physical allocation demand AFTER deduplication & retention selection so replaying
        // already-indexed events under a fresh batchId is charged only a tiny receipt (~4 KiB), not 2x raw payload!
        let admittedPhysicalDelta = admittedStaged.length === 0
          ? 4096
          : Math.max(exactIncomingBytes * 2, 16_384);
        // Apply allocation-aware physical disk ceiling across ALL batch types (including gap-only & receipt-only):
        // reusable freelist pages can offset ONLY estimated additional allocation, NEVER reducing below
        // existing measured disk bytes (so a DB already above maxPhysicalBytes is never accepted).
        if (safeMaxPhysicalBytes !== null) {
          let currentDisk = measureCatalogDiskBytes();
          let freelistBytes = measureReusableFreelistBytes();
          // Use joint oldest-first selection across existing catalog rows and staged incoming events so
          // physical pressure never deletes newer retained history while admitting older staged events!
          let physicalMaxCutoffTs = null;
          let physicalEvicted = 0;
          let physicalDroppedStaged = 0;
          while (
            admittedStaged.length > 0
            && (currentDisk + Math.max(0, admittedPhysicalDelta - freelistBytes)) > safeMaxPhysicalBytes
          ) {
            const oldestExisting = stmtOldestExisting.get(scopeKey);
            const oldestStaged = admittedStaged[0] || null;
            if (!oldestExisting && !oldestStaged) break;
            const dropStaged = oldestStaged && (!oldestExisting || oldestStaged.ev.ts <= oldestExisting.ts);
            if (dropStaged) {
              const dropped = admittedStaged.shift();
              skippedExpired++;
              budgetDroppedStaged++;
              physicalDroppedStaged++;
              if (!physicalMaxCutoffTs || dropped.ev.ts > physicalMaxCutoffTs) physicalMaxCutoffTs = dropped.ev.ts;
              exactIncomingBytes = Math.max(0, exactIncomingBytes - (dropped.accountedBytes || 0));
              admittedPhysicalDelta = admittedStaged.length === 0 ? 4096 : Math.max(exactIncomingBytes * 2, 16_384);
            } else {
              if (oldestExisting.blob_hash) {
                stmtDeleteFtsById.run(oldestExisting.id);
                decrementAndReclaimBlob(oldestExisting.blob_hash, scopeKey);
              }
              stmtDelEventById.run(oldestExisting.id);
              budgetEvicted++;
              physicalEvicted++;
              if (!physicalMaxCutoffTs || oldestExisting.ts > physicalMaxCutoffTs) physicalMaxCutoffTs = oldestExisting.ts;
              freelistBytes = measureReusableFreelistBytes();
              currentDisk = measureCatalogDiskBytes();
            }
          }
          if (physicalMaxCutoffTs) {
            // Reapply the persisted cutoff to admittedStaged so no event at or below physicalMaxCutoffTs is inserted.
            const filtered = [];
            for (const item of admittedStaged) {
              if (item.ev.ts <= physicalMaxCutoffTs) {
                skippedExpired++;
                budgetDroppedStaged++;
                physicalDroppedStaged++;
                exactIncomingBytes = Math.max(0, exactIncomingBytes - (item.accountedBytes || 0));
              } else {
                filtered.push(item);
              }
            }
            admittedStaged.length = 0;
            admittedStaged.push(...filtered);
            admittedPhysicalDelta = admittedStaged.length === 0 ? 4096 : Math.max(exactIncomingBytes * 2, 16_384);
            stmtUpsertBudgetWatermark.run(scopeKey, physicalMaxCutoffTs, nowIso);
          }
          if (physicalEvicted > 0 || physicalDroppedStaged > 0) {
            if (physicalEvicted > 0) stmtDelOrphanSessions.run(scopeKey);
            stmtInsertGap.run(
              scopeKey,
              'catalog',
              null,
              'budget-evicted-events',
              null,
              null,
              null,
              `physical_evicted=${physicalEvicted},dropped_staged=${physicalDroppedStaged}`,
              nowIso,
            );
            finalTrackedScopeBytes = measureLogicalScopeBytes(scopeKey) + exactIncomingBytes;
          }
          const effectivePhysical = currentDisk + Math.max(0, admittedPhysicalDelta - freelistBytes);
          if (effectivePhysical > safeMaxPhysicalBytes) {
            db.exec('ROLLBACK');
            return {
              accepted: false,
              reason: 'catalog-physical-budget-exceeded',
              batchId,
              currentPhysicalBytes: currentDisk,
              reusableFreelistBytes: freelistBytes,
              maxPhysicalBytes: safeMaxPhysicalBytes,
            };
          }
        }
        setTrackedScopeBytes(scopeKey, finalTrackedScopeBytes);

        for (const { ev, packedExcerpt } of admittedStaged) {
          let blobHash = null;
          if (packedExcerpt) {
            blobHash = packedExcerpt.sha256;
            stmtUpsertBlob.run(
              blobHash,
              scopeKey,
              packedExcerpt.codec,
              packedExcerpt.uncompressedBytes,
              packedExcerpt.compressedBytes,
              packedExcerpt.compressed,
            );
          }

          const insRes = stmtInsertEvent.run(
            ev.sourceId,
            ev.eventId,
            ev.sessionId,
            ev.machineId,
            scopeKey,
            ev.ts,
            ev.eventType,
            ev.outcome,
            ev.model,
            ev.durationMs,
            ev.inputTokens,
            ev.outputTokens,
            ev.cacheReadTokens,
            ev.providerCostUsd,
            ev.estimatedCostUsd,
            ev.pricingBasis,
            blobHash,
            ev.redacted ? 1 : 0,
            ev.sampled ? 1 : 0,
          );

          if (ev.excerpt) {
            stmtInsertFts.run(insRes.lastInsertRowid, ev.excerpt);
          }

          const turnInc = ev.eventType === 'turn.user' || ev.eventType === 'turn.assistant' ? 1 : 0;
          const reqInc = ev.eventType === 'model.request' ? 1 : 0;
          stmtUpsertSession.run(scopeKey, ev.sessionId, ev.sourceId, ev.machineId, ev.ts, ev.ts, turnInc, reqInc);
          insertedCount++;
        }

        for (const g of incomingGaps) {
          stmtInsertGap.run(scopeKey, sourceId, batchId, g.reason, g.sourceGeneration, g.startOffset, g.endOffset, g.detail, nowIso);
        }
        if (skippedInvalid > 0) {
          stmtInsertGap.run(scopeKey, sourceId, batchId, 'skipped-invalid-records', null, null, null, `count=${skippedInvalid}`, nowIso);
        }

        stmtInsertBatch.run(
          batchId,
          sourceId,
          scopeKey,
          batchEnvelope.payloadSha256,
          metaSha256,
          nowIso,
          insertedCount,
          rawBuf.length,
          compressedBuf.length,
        );

        // Post-insert per-scope budget verification guarantees no committed batch exceeds this fleet's quota.
        if (measureLogicalScopeBytes(scopeKey) > safeMaxBudgetBytes) {
          db.exec('ROLLBACK');
          return {
            accepted: false,
            reason: 'catalog-budget-exceeded',
            batchId,
            currentBytes: measureLogicalScopeBytes(scopeKey),
            estimatedIncomingBytes: exactIncomingBytes,
            maxBudgetBytes: safeMaxBudgetBytes,
          };
        }
        db.exec('COMMIT');
      }
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    if (duplicateInTx) return duplicateInTx;

    if (budgetEvicted > 0 || safeMaxPhysicalBytes !== null) {
      reclaimFreedPages();
    }

    return {
      accepted: true,
      duplicateBatch: false,
      batchId,
      insertedCount,
      skippedDuplicates,
      skippedTombstoned,
      skippedExpired,
      skippedInvalid,
      budgetEvicted,
    };
  }

  function query({
    scopeKey = 'default',
    sessionId = null,
    sourceId = null,
    model = null,
    since = null,
    until = null,
    ftsQuery = null,
    includeExcerpts = false,
    limit = 100,
  } = {}) {
    const safeScope = assertSafeId(scopeKey, 'scopeKey');
    const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 1000) : 100;
    const where = ['e.scope_key = ?'];
    const params = [safeScope];

    if (sessionId) { where.push('e.session_id = ?'); params.push(assertSafeId(sessionId, 'sessionId')); }
    if (sourceId) { where.push('e.source_id = ?'); params.push(assertSafeId(sourceId, 'sourceId')); }
    if (model) { where.push('e.model = ?'); params.push(assertSafeId(model, 'model')); }
    if (since) { where.push('e.ts >= ?'); params.push(new Date(Date.parse(since)).toISOString()); }
    if (until) { where.push('e.ts <= ?'); params.push(new Date(Date.parse(until)).toISOString()); }

    let sql;
    const safeFts = ftsQuery ? escapeFtsQuery(ftsQuery) : null;
    if (safeFts) {
      sql = `
        SELECT e.* FROM events e
        JOIN excerpts_fts f ON f.rowid = e.id
        WHERE ${where.join(' AND ')} AND excerpts_fts MATCH ?
        ORDER BY e.ts ASC
        LIMIT ?
      `;
      params.push(safeFts, safeLimit);
    } else {
      sql = `
        SELECT e.* FROM events e
        WHERE ${where.join(' AND ')}
        ORDER BY e.ts ASC
        LIMIT ?
      `;
      params.push(safeLimit);
    }

    const rows = db.prepare(sql).all(...params);
    const blobStmt = includeExcerpts
      ? db.prepare('SELECT codec, payload, blob_hash FROM blobs WHERE blob_hash = ? AND scope_key = ?')
      : null;

    const events = rows.map(r => {
      let excerpt = null;
      if (includeExcerpts && r.blob_hash) {
        const b = blobStmt.get(r.blob_hash, safeScope);
        if (b) {
          excerpt = decompressPayload(Buffer.from(b.payload), { codec: b.codec, expectedSha256: b.blob_hash }).toString('utf8');
        }
      }
      return {
        sourceId: r.source_id,
        eventId: r.event_id,
        sessionId: r.session_id,
        machineId: r.machine_id,
        ts: r.ts,
        eventType: r.event_type,
        outcome: r.outcome,
        model: r.model,
        durationMs: r.duration_ms,
        inputTokens: r.input_tokens,
        outputTokens: r.output_tokens,
        cacheReadTokens: r.cache_read_tokens,
        providerCostUsd: r.provider_cost_usd,
        estimatedCostUsd: r.estimated_cost_usd,
        pricingBasis: r.pricing_basis,
        redacted: Boolean(r.redacted),
        sampled: Boolean(r.sampled),
        ...(includeExcerpts ? { excerpt } : {}),
      };
    });

    const range = db.prepare(
      'SELECT MIN(ts) AS minTs, MAX(ts) AS maxTs, COUNT(*) AS totalEvents FROM events WHERE scope_key = ?',
    ).get(safeScope);
    // Strictly scope-bound gaps query preserving structured range/generation metadata.
    const gaps = db.prepare(`
      SELECT source_id AS sourceId, batch_id AS batchId, reason,
             source_generation AS sourceGeneration, start_offset AS startOffset,
             end_offset AS endOffset, detail, recorded_at AS recordedAt
      FROM gaps WHERE scope_key = ? ORDER BY id DESC LIMIT 50
    `).all(safeScope);

    return {
      indexedFrom: range?.minTs || null,
      indexedTo: range?.maxTs || null,
      totalIndexedEvents: range?.totalEvents || 0,
      returnedCount: events.length,
      gaps,
      events,
    };
  }

  /**
   * Streaming/SQL-aggregated usage and latency analytics (O(1) JS memory regardless of corpus size):
   * keeps provider-reported charges strictly distinct from estimates, aggregates each token field
   * independently (never turning missing measurements into 0), and surfaces incomplete-usage omissions.
   */
  function analytics({ scopeKey = 'default', since = null, until = null, model = null } = {}) {
    const safeScope = assertSafeId(scopeKey, 'scopeKey');
    const where = ['scope_key = ?'];
    const params = [safeScope];
    if (since) { where.push('ts >= ?'); params.push(new Date(Date.parse(since)).toISOString()); }
    if (until) { where.push('ts <= ?'); params.push(new Date(Date.parse(until)).toISOString()); }
    if (model) { where.push('model = ?'); params.push(assertSafeId(model, 'model')); }
    const whereSql = where.join(' AND ');

    const totals = db.prepare(`
      SELECT
        COUNT(*) AS eventCount,
        COALESCE(SUM(CASE WHEN event_type IN ('turn.user', 'turn.assistant') THEN 1 ELSE 0 END), 0) AS turnCount,
        COALESCE(SUM(CASE WHEN event_type = 'model.request' THEN 1 ELSE 0 END), 0) AS requestCount,
        COALESCE(SUM(CASE WHEN redacted != 0 THEN 1 ELSE 0 END), 0) AS redactedCount,
        COALESCE(SUM(CASE WHEN sampled != 0 THEN 1 ELSE 0 END), 0) AS sampledCount,
        COALESCE(SUM(CASE WHEN event_type = 'model.request' AND (input_tokens IS NULL OR output_tokens IS NULL) THEN 1 ELSE 0 END), 0) AS missingUsageEvents,
        COALESCE(SUM(CASE WHEN event_type = 'model.request' AND provider_cost_usd IS NULL AND estimated_cost_usd IS NULL THEN 1 ELSE 0 END), 0) AS missingPricingEvents,
        COUNT(duration_ms) AS durCount,
        MAX(duration_ms) AS durMax
      FROM events WHERE ${whereSql}
    `).get(...params);

    const durAt = (p) => {
      if (!totals.durCount) return null;
      const offset = Math.min(totals.durCount - 1, Math.max(0, Math.ceil((p / 100) * totals.durCount) - 1));
      const row = db.prepare(
        `SELECT duration_ms AS d FROM events WHERE ${whereSql} AND duration_ms IS NOT NULL ORDER BY duration_ms ASC LIMIT 1 OFFSET ?`,
      ).get(...params, offset);
      return row ? row.d : null;
    };

    const modelRows = db.prepare(`
      SELECT
        COALESCE(model, 'unknown') AS model,
        COUNT(*) AS eventCount,
        SUM(input_tokens) AS inputTokens,
        SUM(output_tokens) AS outputTokens,
        SUM(cache_read_tokens) AS cacheReadTokens,
        SUM(provider_cost_usd) AS providerCostUsd,
        SUM(estimated_cost_usd) AS estimatedCostUsd,
        COALESCE(SUM(CASE WHEN event_type = 'model.request' AND (input_tokens IS NULL OR output_tokens IS NULL) THEN 1 ELSE 0 END), 0) AS unknownUsageCount,
        COALESCE(SUM(CASE WHEN event_type = 'model.request' AND provider_cost_usd IS NULL AND estimated_cost_usd IS NULL THEN 1 ELSE 0 END), 0) AS unknownPricingCount
      FROM events WHERE ${whereSql}
      GROUP BY COALESCE(model, 'unknown')
      ORDER BY model ASC
    `).all(...params);

    const basisRows = db.prepare(`
      SELECT DISTINCT COALESCE(model, 'unknown') AS model, pricing_basis AS pricingBasis
      FROM events WHERE ${whereSql} AND pricing_basis IS NOT NULL
      ORDER BY pricing_basis ASC
    `).all(...params);
    const basesByModel = new Map();
    for (const br of basisRows) {
      if (!basesByModel.has(br.model)) basesByModel.set(br.model, []);
      basesByModel.get(br.model).push(br.pricingBasis);
    }

    const batchStats = db.prepare(`
      SELECT COALESCE(SUM(uncompressed_bytes), 0) AS uncompressedBytes,
             COALESCE(SUM(compressed_bytes), 0) AS compressedBytes
      FROM ingest_batches WHERE scope_key = ?
    `).get(safeScope);
    const blobStats = db.prepare(`
      SELECT COALESCE(SUM(uncompressed_bytes), 0) AS uncompressedBytes,
             COALESCE(SUM(compressed_bytes), 0) AS compressedBytes,
             COUNT(*) AS blobCount
      FROM blobs WHERE scope_key = ?
    `).get(safeScope);

    return {
      eventCount: totals.eventCount,
      turnCount: totals.turnCount,
      requestCount: totals.requestCount,
      latencyMs: {
        p50: durAt(50),
        p95: durAt(95),
        max: totals.durCount ? totals.durMax : null,
      },
      omissions: {
        redactedCount: totals.redactedCount,
        sampledCount: totals.sampledCount,
        missingUsageEvents: totals.missingUsageEvents,
        missingPricingEvents: totals.missingPricingEvents,
      },
      compression: {
        ingestUncompressedBytes: batchStats.uncompressedBytes,
        ingestCompressedBytes: batchStats.compressedBytes,
        ingestRatio: batchStats.compressedBytes > 0 ? batchStats.uncompressedBytes / batchStats.compressedBytes : null,
        blobCount: blobStats.blobCount,
        blobUncompressedBytes: blobStats.uncompressedBytes,
        blobCompressedBytes: blobStats.compressedBytes,
      },
      byModel: modelRows.map(m => ({
        model: m.model,
        eventCount: m.eventCount,
        inputTokens: m.inputTokens ?? null,
        outputTokens: m.outputTokens ?? null,
        cacheReadTokens: m.cacheReadTokens ?? null,
        providerCostUsd: m.providerCostUsd ?? null,
        estimatedCostUsd: m.estimatedCostUsd ?? null,
        pricingBases: basesByModel.get(m.model) || [],
        unknownUsageCount: m.unknownUsageCount,
        unknownPricingCount: m.unknownPricingCount,
      })),
    };
  }

  /**
   * Deletes all retained rows, contentless FTS5 entries, and unreferenced Zstd blobs for one
   * scope-bound session, recording a scope-bound tombstone so late replay never resurrects history.
   */
  function deleteSession(sessionId, { scopeKey = 'default', reason = 'operator-delete', nowMs = Date.now() } = {}) {
    const safeScope = assertSafeId(scopeKey, 'scopeKey');
    const safeSession = assertSafeId(sessionId, 'sessionId');
    db.exec('BEGIN IMMEDIATE');
    try {
      // Delete in bounded 500-row chunks so large sessions never exhaust JS heap.
      const selectChunk = db.prepare(
        'SELECT id, blob_hash FROM events WHERE scope_key = ? AND session_id = ? LIMIT 500',
      );
      let deletedEvents = 0;
      while (true) {
        const chunk = selectChunk.all(safeScope, safeSession);
        if (chunk.length === 0) break;
        for (const e of chunk) {
          if (e.blob_hash) {
            stmtDeleteFtsById.run(e.id);
            decrementAndReclaimBlob(e.blob_hash, safeScope);
          }
          stmtDelEventById.run(e.id);
          deletedEvents++;
        }
      }
      stmtDelSession.run(safeScope, safeSession);
      const safeDeleteReason = sanitizeGapDetail(reason) || 'operator-delete';
      stmtUpsertTombstone.run(safeScope, safeSession, new Date(nowMs).toISOString(), safeDeleteReason);
      stmtClearScopeUsage.run(safeScope);
      db.exec('COMMIT');
      if (deletedEvents > 0) reclaimFreedPages();
      return { deleted: true, scopeKey: safeScope, sessionId: safeSession, deletedEvents };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Enforces finite catalog age retention (default 90 days), removing events, contentless FTS5 entries,
   * unreferenced Zstd blobs, and stale receipts/gaps in one transactional boundary while advancing
   * per-scope expiry watermarks so late replay of expired events can never resurrect them.
   */
  function prune({ retentionDays = safeRetentionDays, scopeKey = null, nowMs = Date.now() } = {}) {
    if (typeof retentionDays !== 'number' || !Number.isFinite(retentionDays) || retentionDays < 0) {
      throw new Error(`Invalid retentionDays: expected non-negative finite number (got ${String(retentionDays)})`);
    }
    const cutoffIso = new Date(nowMs - retentionDays * 86_400_000).toISOString();
    const nowIso = new Date(nowMs).toISOString();
    // Reserve all-scope pruning strictly for omitted (null/undefined) scope; reject explicitly empty scope strings.
    const safeScope = (scopeKey === null || scopeKey === undefined) ? null : assertSafeId(scopeKey, 'scopeKey');
    db.exec('BEGIN IMMEDIATE');
    try {
      const scopes = safeScope
        ? [safeScope]
        : [
          ...new Set([
            ...db.prepare('SELECT DISTINCT scope_key AS s FROM events').all().map(r => r.s),
            ...db.prepare('SELECT DISTINCT scope_key AS s FROM ingest_batches').all().map(r => r.s),
            ...db.prepare('SELECT DISTINCT scope_key AS s FROM retention_watermarks').all().map(r => r.s),
          ]),
        ];

      // Prune expired events in bounded 500-row chunks so large catalogs never materialize the full corpus in JS.
      const selectChunk = safeScope
        ? db.prepare('SELECT id, scope_key, blob_hash FROM events WHERE scope_key = ? AND ts < ? LIMIT 500')
        : db.prepare('SELECT id, scope_key, blob_hash FROM events WHERE ts < ? LIMIT 500');
      let expiredEvents = 0;
      while (true) {
        const chunk = safeScope ? selectChunk.all(safeScope, cutoffIso) : selectChunk.all(cutoffIso);
        if (chunk.length === 0) break;
        for (const e of chunk) {
          if (e.blob_hash) {
            stmtDeleteFtsById.run(e.id);
            decrementAndReclaimBlob(e.blob_hash, e.scope_key);
          }
          stmtDelEventById.run(e.id);
          expiredEvents++;
        }
      }
      if (safeScope) {
        stmtPruneSessionsScope.run(safeScope, cutoffIso);
        stmtPruneBatchesScope.run(safeScope, cutoffIso);
        stmtPruneGapsScope.run(safeScope, cutoffIso);
      } else {
        stmtPruneSessionsAll.run(cutoffIso);
        stmtPruneBatchesAll.run(cutoffIso);
        stmtPruneGapsAll.run(cutoffIso);
      }

      for (const s of scopes) {
        stmtUpsertAgeWatermark.run(s, cutoffIso, nowIso);
      }
      if (safeScope) stmtClearScopeUsage.run(safeScope);
      else stmtClearAllScopeUsage.run();

      db.exec('COMMIT');
      if (expiredEvents > 0) reclaimFreedPages();
      return { expiredEvents, cutoffIso };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function exportJsonl(filter = {}) {
    const requestedLimit = Math.min(10_000, Number.isInteger(filter.limit) && filter.limit > 0 ? filter.limit : 1000);
    const maxExportBytes = Number.isInteger(filter.maxBytes) && filter.maxBytes > 0
      ? Math.min(filter.maxBytes, 16 * 1024 * 1024)
      : 16 * 1024 * 1024;
    const safeScope = assertSafeId(filter.scopeKey || 'default', 'scopeKey');
    const includeExcerpts = Boolean(filter.includeExcerpts);
    const sinceIso = filter.since ? new Date(Date.parse(String(filter.since))).toISOString() : null;
    const untilIso = filter.until ? new Date(Date.parse(String(filter.until))).toISOString() : null;
    const out = [];
    let totalBytes = 0;
    let afterId = Number.isInteger(filter.afterId) && filter.afterId > 0 ? filter.afterId : 0;
    const pageSize = Math.min(1000, requestedLimit);

    while (out.length < requestedLimit && totalBytes < maxExportBytes) {
      const remaining = requestedLimit - out.length;
      const where = ['e.scope_key = ?', 'e.id > ?'];
      const params = [safeScope, afterId];
      if (filter.sessionId) { where.push('e.session_id = ?'); params.push(assertSafeId(filter.sessionId, 'sessionId')); }
      if (filter.sourceId) { where.push('e.source_id = ?'); params.push(assertSafeId(filter.sourceId, 'sourceId')); }
      if (sinceIso) { where.push('e.ts >= ?'); params.push(sinceIso); }
      if (untilIso) { where.push('e.ts <= ?'); params.push(untilIso); }
      const rows = db.prepare(`
        SELECT e.*, b.codec AS blob_codec, b.payload AS blob_payload
        FROM events e
        LEFT JOIN blobs b ON b.blob_hash = e.blob_hash AND b.scope_key = e.scope_key
        WHERE ${where.join(' AND ')}
        ORDER BY e.id ASC
        LIMIT ?
      `).all(...params, Math.min(pageSize, remaining));
      if (rows.length === 0) break;
      for (const r of rows) {
        afterId = r.id;
        let excerpt = null;
        if (includeExcerpts && r.blob_payload) {
          excerpt = decompressPayload(Buffer.from(r.blob_payload), {
            codec: r.blob_codec || 'zstd',
            expectedSha256: r.blob_hash || null,
          }).toString('utf8');
        }
        const line = JSON.stringify({
          sourceId: r.source_id,
          eventId: r.event_id,
          sessionId: r.session_id,
          machineId: r.machine_id,
          ts: r.ts,
          eventType: r.event_type,
          outcome: r.outcome,
          model: r.model,
          durationMs: r.duration_ms,
          inputTokens: r.input_tokens,
          outputTokens: r.output_tokens,
          cacheReadTokens: r.cache_read_tokens,
          providerCostUsd: r.provider_cost_usd,
          estimatedCostUsd: r.estimated_cost_usd,
          pricingBasis: r.pricing_basis,
          redacted: Boolean(r.redacted),
          sampled: Boolean(r.sampled),
          ...(includeExcerpts ? { excerpt } : {}),
        });
        const lineBytes = Buffer.byteLength(line, 'utf8') + 1;
        if (totalBytes + lineBytes > maxExportBytes) {
          totalBytes = maxExportBytes;
          break;
        }
        out.push(line);
        totalBytes += lineBytes;
      }
      if (rows.length < Math.min(pageSize, remaining)) break;
    }
    return `${out.join('\n')}${out.length ? '\n' : ''}`;
  }

  function stats() {
    const counts = db.prepare('SELECT COUNT(*) AS events FROM events').get();
    const sess = db.prepare('SELECT COUNT(*) AS sessions FROM sessions').get();
    const blobs = db.prepare('SELECT COUNT(*) AS blobs, COALESCE(SUM(compressed_bytes), 0) AS blobBytes FROM blobs').get();
    return {
      schemaVersion: SESSION_LOG_SCHEMA_VERSION,
      dbPath,
      fileBytes: measureCatalogDiskBytes(),
      maxBudgetBytes: safeMaxBudgetBytes,
      events: counts.events,
      sessions: sess.sessions,
      blobs: blobs.blobs,
      blobCompressedBytes: blobs.blobBytes,
    };
  }

  function close() {
    db.close();
  }

  return {
    compactBatch,
    query,
    analytics,
    deleteSession,
    prune,
    exportJsonl,
    stats,
    close,
  };
}
