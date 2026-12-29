import { chmodSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { compressPayload, decompressPayload, SESSION_LOG_SCHEMA_VERSION, sha256Hex } from './codec.mjs';
import { sanitizeSessionEvent } from './ingest.mjs';

export const DEFAULT_CATALOG_RETENTION_DAYS = 90;
export const DEFAULT_CATALOG_BUDGET_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB per fleet

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}`);
  }
  return val;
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

function percentile(sortedNums, p) {
  if (!sortedNums.length) return null;
  const idx = Math.min(sortedNums.length - 1, Math.max(0, Math.ceil((p / 100) * sortedNums.length) - 1));
  return sortedNums[idx];
}

/**
 * Single-writer SQLite + FTS5 Session Logging analytical catalog.
 * Designed behind a clean repository interface so local/prototype deployments run zero-dep on
 * `node:sqlite`, while full Gateway pods can plug in PostgreSQL under the exact same contract.
 */
export function openSessionLogCatalog(dbPath) {
  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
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
      session_id TEXT PRIMARY KEY,
      source_id TEXT NOT NULL,
      machine_id TEXT NOT NULL,
      scope_key TEXT NOT NULL,
      first_ts TEXT NOT NULL,
      last_ts TEXT NOT NULL,
      turn_count INTEGER NOT NULL DEFAULT 0,
      request_count INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS events (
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
      PRIMARY KEY (source_id, event_id)
    );
    CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, ts);
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
    CREATE INDEX IF NOT EXISTS idx_events_model ON events(model);

    CREATE VIRTUAL TABLE IF NOT EXISTS excerpts_fts USING fts5(
      source_id UNINDEXED,
      event_id UNINDEXED,
      session_id UNINDEXED,
      scope_key UNINDEXED,
      excerpt
    );

    CREATE TABLE IF NOT EXISTS ingest_batches (
      batch_id TEXT PRIMARY KEY,
      source_id TEXT NOT NULL,
      scope_key TEXT NOT NULL,
      accepted_at TEXT NOT NULL,
      record_count INTEGER NOT NULL,
      uncompressed_bytes INTEGER NOT NULL,
      compressed_bytes INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS gaps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source_id TEXT NOT NULL,
      batch_id TEXT,
      reason TEXT NOT NULL,
      recorded_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tombstones (
      session_id TEXT PRIMARY KEY,
      deleted_at TEXT NOT NULL,
      reason TEXT NOT NULL
    );
  `);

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

  const stmtBatchExists = db.prepare('SELECT batch_id, record_count FROM ingest_batches WHERE batch_id = ?');
  const stmtInsertBatch = db.prepare(`
    INSERT INTO ingest_batches (batch_id, source_id, scope_key, accepted_at, record_count, uncompressed_bytes, compressed_bytes)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtIsTombstoned = db.prepare('SELECT 1 FROM tombstones WHERE session_id = ?');
  const stmtEventExists = db.prepare('SELECT 1 FROM events WHERE source_id = ? AND event_id = ?');
  const stmtUpsertBlob = db.prepare(`
    INSERT INTO blobs (blob_hash, scope_key, codec, uncompressed_bytes, compressed_bytes, payload, ref_count)
    VALUES (?, ?, ?, ?, ?, ?, 1)
    ON CONFLICT(blob_hash, scope_key) DO UPDATE SET ref_count = ref_count + 1
  `);
  const stmtInsertEvent = db.prepare(`
    INSERT INTO events (
      source_id, event_id, session_id, machine_id, scope_key, ts, event_type, outcome,
      model, duration_ms, input_tokens, output_tokens, cache_read_tokens,
      provider_cost_usd, estimated_cost_usd, pricing_basis, blob_hash, redacted, sampled
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtInsertFts = db.prepare(`
    INSERT INTO excerpts_fts (source_id, event_id, session_id, scope_key, excerpt)
    VALUES (?, ?, ?, ?, ?)
  `);
  const stmtUpsertSession = db.prepare(`
    INSERT INTO sessions (session_id, source_id, machine_id, scope_key, first_ts, last_ts, turn_count, request_count)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(session_id) DO UPDATE SET
      first_ts = CASE WHEN excluded.first_ts < sessions.first_ts THEN excluded.first_ts ELSE sessions.first_ts END,
      last_ts = CASE WHEN excluded.last_ts > sessions.last_ts THEN excluded.last_ts ELSE sessions.last_ts END,
      turn_count = sessions.turn_count + excluded.turn_count,
      request_count = sessions.request_count + excluded.request_count
  `);
  const stmtInsertGap = db.prepare('INSERT INTO gaps (source_id, batch_id, reason, recorded_at) VALUES (?, ?, ?, ?)');

  function compactBatch(batchEnvelope, { nowMs = Date.now(), allowTextExcerpts = true } = {}) {
    if (!batchEnvelope || typeof batchEnvelope !== 'object' || Array.isArray(batchEnvelope)) {
      throw new Error('Batch envelope must be a JSON object');
    }
    const ver = batchEnvelope.schemaVersion ?? 1;
    if (!Number.isInteger(ver) || ver < 1 || ver > SESSION_LOG_SCHEMA_VERSION) {
      throw new Error(`Unsupported batch schemaVersion: ${String(ver)}`);
    }
    const batchId = assertSafeId(batchEnvelope.batchId, 'batchId');
    const sourceId = assertSafeId(batchEnvelope.sourceId, 'sourceId');
    const scopeKey = assertSafeId(batchEnvelope.scopeKey || 'default', 'scopeKey');

    // Idempotent repeat acknowledgement on retry.
    const existingBatch = stmtBatchExists.get(batchId);
    if (existingBatch) {
      return { accepted: true, duplicateBatch: true, batchId, insertedCount: 0, skippedDuplicates: existingBatch.record_count };
    }

    const compressedBuf = Buffer.from(String(batchEnvelope.payloadB64 || ''), 'base64');
    const rawBuf = decompressPayload(compressedBuf, {
      codec: batchEnvelope.codec || 'zstd',
      expectedSha256: batchEnvelope.payloadSha256 || null,
    });

    const lines = rawBuf.toString('utf8').split(/\r?\n/u);
    const nowIso = new Date(nowMs).toISOString();
    let insertedCount = 0;
    let skippedDuplicates = 0;
    let skippedTombstoned = 0;
    let skippedInvalid = 0;

    db.exec('BEGIN IMMEDIATE');
    try {
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let parsed;
        try { parsed = JSON.parse(trimmed); } catch { skippedInvalid++; continue; }

        // Gateway verifies admitted shape and scrubbing before accepting any record into the catalog.
        const check = sanitizeSessionEvent(parsed, {
          sourceId,
          machineId: batchEnvelope.machineId || parsed.machineId || 'unknown',
          allowTextExcerpts,
        });
        if (!check.ok) { skippedInvalid++; continue; }
        const ev = check.event;

        // Respect deletion/expiry tombstones so late replay never resurrects deleted history.
        if (stmtIsTombstoned.get(ev.sessionId)) {
          skippedTombstoned++;
          continue;
        }
        // Retry is never another event: deduplicate by (source_id, event_id).
        if (stmtEventExists.get(ev.sourceId, ev.eventId)) {
          skippedDuplicates++;
          continue;
        }

        let blobHash = null;
        if (ev.excerpt) {
          const packedExcerpt = compressPayload(Buffer.from(ev.excerpt, 'utf8'));
          blobHash = packedExcerpt.sha256;
          stmtUpsertBlob.run(
            blobHash,
            scopeKey,
            packedExcerpt.codec,
            packedExcerpt.uncompressedBytes,
            packedExcerpt.compressedBytes,
            packedExcerpt.compressed,
          );
          stmtInsertFts.run(ev.sourceId, ev.eventId, ev.sessionId, scopeKey, ev.excerpt);
        }

        stmtInsertEvent.run(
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

        const turnInc = ev.eventType === 'turn.user' || ev.eventType === 'turn.assistant' ? 1 : 0;
        const reqInc = ev.eventType === 'model.request' ? 1 : 0;
        stmtUpsertSession.run(ev.sessionId, ev.sourceId, ev.machineId, scopeKey, ev.ts, ev.ts, turnInc, reqInc);
        insertedCount++;
      }

      if (Array.isArray(batchEnvelope.gaps)) {
        for (const g of batchEnvelope.gaps) {
          if (g && typeof g.reason === 'string') {
            stmtInsertGap.run(sourceId, batchId, g.reason.slice(0, 128), nowIso);
          }
        }
      }
      if (skippedInvalid > 0) {
        stmtInsertGap.run(sourceId, batchId, `skipped-invalid-records:${skippedInvalid}`, nowIso);
      }

      stmtInsertBatch.run(
        batchId,
        sourceId,
        scopeKey,
        nowIso,
        insertedCount,
        rawBuf.length,
        compressedBuf.length,
      );
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return {
      accepted: true,
      duplicateBatch: false,
      batchId,
      insertedCount,
      skippedDuplicates,
      skippedTombstoned,
      skippedInvalid,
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
    const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 1000) : 100;
    const where = ['e.scope_key = ?'];
    const params = [scopeKey];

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
        JOIN excerpts_fts f ON f.source_id = e.source_id AND f.event_id = e.event_id AND f.scope_key = e.scope_key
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
        const b = blobStmt.get(r.blob_hash, scopeKey);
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

    const range = db.prepare('SELECT MIN(ts) AS minTs, MAX(ts) AS maxTs, COUNT(*) AS totalEvents FROM events WHERE scope_key = ?').get(scopeKey);
    const gaps = db.prepare('SELECT source_id AS sourceId, batch_id AS batchId, reason, recorded_at AS recordedAt FROM gaps ORDER BY id DESC LIMIT 50').all();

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
   * Honest usage and latency analytics: keeps provider-reported charges strictly distinct from estimates,
   * reports missing usage/pricing as `null` (never `0`), and surfaces sampling/redaction omissions.
   */
  function analytics({ scopeKey = 'default', since = null, until = null, model = null } = {}) {
    const where = ['scope_key = ?'];
    const params = [scopeKey];
    if (since) { where.push('ts >= ?'); params.push(new Date(Date.parse(since)).toISOString()); }
    if (until) { where.push('ts <= ?'); params.push(new Date(Date.parse(until)).toISOString()); }
    if (model) { where.push('model = ?'); params.push(assertSafeId(model, 'model')); }

    const rows = db.prepare(`SELECT * FROM events WHERE ${where.join(' AND ')}`).all(...params);
    const byModel = new Map();
    const durations = [];
    let turnCount = 0;
    let requestCount = 0;
    let redactedCount = 0;
    let sampledCount = 0;
    let missingUsageEvents = 0;
    let missingPricingEvents = 0;

    for (const r of rows) {
      if (r.event_type === 'turn.user' || r.event_type === 'turn.assistant') turnCount++;
      if (r.event_type === 'model.request') requestCount++;
      if (r.redacted) redactedCount++;
      if (r.sampled) sampledCount++;
      if (r.duration_ms !== null && r.duration_ms !== undefined) durations.push(r.duration_ms);

      const mKey = r.model || 'unknown';
      if (!byModel.has(mKey)) {
        byModel.set(mKey, {
          model: mKey,
          eventCount: 0,
          inputTokens: null,
          outputTokens: null,
          cacheReadTokens: null,
          providerCostUsd: null,
          estimatedCostUsd: null,
          pricingBases: new Set(),
          unknownUsageCount: 0,
          unknownPricingCount: 0,
        });
      }
      const bucket = byModel.get(mKey);
      bucket.eventCount++;
      if (r.input_tokens !== null || r.output_tokens !== null) {
        bucket.inputTokens = (bucket.inputTokens ?? 0) + (r.input_tokens ?? 0);
        bucket.outputTokens = (bucket.outputTokens ?? 0) + (r.output_tokens ?? 0);
        if (r.cache_read_tokens !== null) {
          bucket.cacheReadTokens = (bucket.cacheReadTokens ?? 0) + r.cache_read_tokens;
        }
      } else if (r.event_type === 'model.request') {
        bucket.unknownUsageCount++;
        missingUsageEvents++;
      }

      if (r.provider_cost_usd !== null) {
        bucket.providerCostUsd = (bucket.providerCostUsd ?? 0) + r.provider_cost_usd;
      }
      if (r.estimated_cost_usd !== null) {
        bucket.estimatedCostUsd = (bucket.estimatedCostUsd ?? 0) + r.estimated_cost_usd;
      }
      if (r.pricing_basis) bucket.pricingBases.add(r.pricing_basis);
      if (r.event_type === 'model.request' && r.provider_cost_usd === null && r.estimated_cost_usd === null) {
        bucket.unknownPricingCount++;
        missingPricingEvents++;
      }
    }

    durations.sort((a, b) => a - b);
    const batchStats = db.prepare(`
      SELECT COALESCE(SUM(uncompressed_bytes), 0) AS uncompressedBytes,
             COALESCE(SUM(compressed_bytes), 0) AS compressedBytes
      FROM ingest_batches WHERE scope_key = ?
    `).get(scopeKey);
    const blobStats = db.prepare(`
      SELECT COALESCE(SUM(uncompressed_bytes), 0) AS uncompressedBytes,
             COALESCE(SUM(compressed_bytes), 0) AS compressedBytes,
             COUNT(*) AS blobCount
      FROM blobs WHERE scope_key = ?
    `).get(scopeKey);

    return {
      eventCount: rows.length,
      turnCount,
      requestCount,
      latencyMs: {
        p50: percentile(durations, 50),
        p95: percentile(durations, 95),
        max: durations.length ? durations[durations.length - 1] : null,
      },
      omissions: {
        redactedCount,
        sampledCount,
        missingUsageEvents,
        missingPricingEvents,
      },
      compression: {
        ingestUncompressedBytes: batchStats.uncompressedBytes,
        ingestCompressedBytes: batchStats.compressedBytes,
        ingestRatio: batchStats.compressedBytes > 0 ? batchStats.uncompressedBytes / batchStats.compressedBytes : null,
        blobCount: blobStats.blobCount,
        blobUncompressedBytes: blobStats.uncompressedBytes,
        blobCompressedBytes: blobStats.compressedBytes,
      },
      byModel: [...byModel.values()].map(b => ({ ...b, pricingBases: [...b.pricingBases].sort() })),
    };
  }

  function decrementAndReclaimBlob(blobHash, scopeKey) {
    if (!blobHash) return;
    db.prepare('UPDATE blobs SET ref_count = ref_count - 1 WHERE blob_hash = ? AND scope_key = ?').run(blobHash, scopeKey);
    db.prepare('DELETE FROM blobs WHERE blob_hash = ? AND scope_key = ? AND ref_count <= 0').run(blobHash, scopeKey);
  }

  /**
   * Deletes all retained rows, FTS5 entries, and unreferenced Zstd blobs for a session,
   * recording a tombstone so late replay never resurrects deleted history.
   */
  function deleteSession(sessionId, { reason = 'operator-delete', nowMs = Date.now() } = {}) {
    const safeSession = assertSafeId(sessionId, 'sessionId');
    db.exec('BEGIN IMMEDIATE');
    try {
      const evs = db.prepare('SELECT source_id, event_id, scope_key, blob_hash FROM events WHERE session_id = ?').all(safeSession);
      for (const e of evs) {
        if (e.blob_hash) decrementAndReclaimBlob(e.blob_hash, e.scope_key);
      }
      db.prepare('DELETE FROM excerpts_fts WHERE session_id = ?').run(safeSession);
      db.prepare('DELETE FROM events WHERE session_id = ?').run(safeSession);
      db.prepare('DELETE FROM sessions WHERE session_id = ?').run(safeSession);
      db.prepare(`
        INSERT INTO tombstones (session_id, deleted_at, reason) VALUES (?, ?, ?)
        ON CONFLICT(session_id) DO UPDATE SET deleted_at = excluded.deleted_at, reason = excluded.reason
      `).run(safeSession, new Date(nowMs).toISOString(), String(reason).slice(0, 128));
      db.exec('COMMIT');
      return { deleted: true, sessionId: safeSession, deletedEvents: evs.length };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Enforces finite catalog age retention (default 90 days), removing events, FTS5 entries,
   * and unreferenced Zstd blobs together in one transactional boundary.
   */
  function prune({ retentionDays = DEFAULT_CATALOG_RETENTION_DAYS, nowMs = Date.now() } = {}) {
    const cutoffIso = new Date(nowMs - retentionDays * 86_400_000).toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      const expired = db.prepare('SELECT source_id, event_id, scope_key, blob_hash FROM events WHERE ts < ?').all(cutoffIso);
      const delFts = db.prepare('DELETE FROM excerpts_fts WHERE source_id = ? AND event_id = ?');
      for (const e of expired) {
        delFts.run(e.source_id, e.event_id);
        if (e.blob_hash) decrementAndReclaimBlob(e.blob_hash, e.scope_key);
      }
      db.prepare('DELETE FROM events WHERE ts < ?').run(cutoffIso);
      db.prepare('DELETE FROM sessions WHERE last_ts < ?').run(cutoffIso);
      db.exec('COMMIT');
      return { expiredEvents: expired.length, cutoffIso };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function exportJsonl(filter = {}) {
    const res = query({ ...filter, includeExcerpts: Boolean(filter.includeExcerpts), limit: filter.limit ?? 1000 });
    return `${res.events.map(e => JSON.stringify(e)).join('\n')}${res.events.length ? '\n' : ''}`;
  }

  function stats() {
    const counts = db.prepare('SELECT COUNT(*) AS events FROM events').get();
    const sess = db.prepare('SELECT COUNT(*) AS sessions FROM sessions').get();
    const blobs = db.prepare('SELECT COUNT(*) AS blobs, COALESCE(SUM(compressed_bytes), 0) AS blobBytes FROM blobs').get();
    const fileBytes = dbPath !== ':memory:' && existsSync(dbPath) ? statSync(dbPath).size : 0;
    return {
      schemaVersion: SESSION_LOG_SCHEMA_VERSION,
      dbPath,
      fileBytes,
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
