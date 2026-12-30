import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync,
  renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { describeSource, fileSource, writeSource } from './backup-stream.mjs';

let cachedDatabaseSync = null;
function loadDatabaseSync() {
  if (cachedDatabaseSync) return cachedDatabaseSync;
  try {
    const req = createRequire(import.meta.url);
    const mod = req('node:sqlite');
    cachedDatabaseSync = mod.DatabaseSync;
    return cachedDatabaseSync;
  } catch (err) {
    throw new Error(`Artifact store requires built-in node:sqlite (Node.js >= 22.13, or 22.5+ with --experimental-sqlite): ${err.message}`);
  }
}

// Tier 2 Content-Addressed Object Store (CAS) for Aperture Gateway:
// - Immutable SHA-256 keyed object storage with instant cross-upload deduplication.
// - Scope-isolated references, retention classes (`non-regenerable` vs `cache`),
//   export pins (preventing GC during whole-system backup cuts), TTL GC, and checksum verification.
// - Exposes `/api/v1/artifacts` HTTP handler adapter with strict byte bounds.

export const ARTIFACT_STORE_SCHEMA_VERSION = 1;
export const DEFAULT_MAX_OBJECT_BYTES = 32 * 1024 * 1024; // 32 MiB per object
export const DEFAULT_STORE_BUDGET_BYTES = 4 * 1024 * 1024 * 1024; // 4 GiB default volume budget

const SAFE_SCOPE_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const SHA256_RE = /^[0-9a-f]{64}$/u;
const SAFE_MEDIA_TYPE_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/iu;
const ALLOWED_RETENTION_CLASSES = new Set(['non-regenerable', 'cache']);

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function assertSafeScope(scopeKey) {
  if (typeof scopeKey !== 'string' || !SAFE_SCOPE_RE.test(scopeKey)) {
    throw new Error('Invalid scopeKey');
  }
  return scopeKey;
}

function assertSha256(hash) {
  if (typeof hash !== 'string' || !SHA256_RE.test(hash)) {
    throw new Error('Invalid SHA-256 digest');
  }
  return hash;
}

function assertMediaType(mediaType) {
  const val = typeof mediaType === 'string' && mediaType.trim() ? mediaType.trim() : 'application/octet-stream';
  if (!SAFE_MEDIA_TYPE_RE.test(val)) throw new Error(`Invalid mediaType: ${val}`);
  return val;
}

function assertRetentionClass(cls) {
  const val = cls || 'non-regenerable';
  if (!ALLOWED_RETENTION_CLASSES.has(val)) {
    throw new Error(`Invalid retentionClass: ${String(cls)} (expected non-regenerable|cache)`);
  }
  return val;
}

function ensurePrivateDir(dirPath) {
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (!existed && process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

function fsyncDirBestEffort(dirPath) {
  if (process.platform === 'win32') return;
  let fd = null;
  try {
    fd = openSync(dirPath, 'r');
    fsyncSync(fd);
  } catch { /* Some filesystems do not support directory fsync. */ }
  finally {
    if (fd !== null) { try { closeSync(fd); } catch {} }
  }
}

function atomicWriteBlob(blobPath, writeContents, { replace = false } = {}) {
  if (!replace && existsSync(blobPath)) return false;
  const parentDir = dirname(blobPath);
  ensurePrivateDir(parentDir);
  const tmp = `${blobPath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
  try {
    writeContents(tmp);
    tightenPrivateFile(tmp);
    try {
      renameSync(tmp, blobPath);
      fsyncDirBestEffort(parentDir);
      fsyncDirBestEffort(dirname(parentDir));
      fsyncDirBestEffort(dirname(dirname(parentDir)));
    } catch (err) {
      // Another writer may have published the identical content-addressed blob concurrently.
      if (!replace && existsSync(blobPath)) {
        try { rmSync(tmp, { force: true }); } catch {}
        return false;
      }
      throw err;
    }
    return true;
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

function precheckArtifactSchemaVersion(dbPath, supportedVersion = ARTIFACT_STORE_SCHEMA_VERSION) {
  if (!existsSync(dbPath)) return { incompatible: false, foundVersion: null };
  const DatabaseSync = loadDatabaseSync();
  const ro = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const hasMeta = ro.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
    if (!hasMeta) return { incompatible: false, foundVersion: null };
    const row = ro.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
    if (!row) return { incompatible: false, foundVersion: null };
    const ver = Number(row.value);
    if (!Number.isInteger(ver) || ver < 1) {
      throw new Error(`Invalid artifact store schemaVersion: ${row.value}`);
    }
    if (ver > supportedVersion) {
      return { incompatible: true, foundVersion: ver };
    }
    return { incompatible: false, foundVersion: ver };
  } finally {
    ro.close();
  }
}

export function openArtifactStore(rootDir, {
  maxObjectBytes = DEFAULT_MAX_OBJECT_BYTES,
  maxStoreBytes = DEFAULT_STORE_BUDGET_BYTES,
  supportedVersion = ARTIFACT_STORE_SCHEMA_VERSION,
  nowMs = () => Date.now(),
} = {}) {
  const root = resolve(rootDir);
  const blobsRoot = join(root, 'blobs');
  const dbPath = join(root, 'artifacts.sqlite');
  ensurePrivateDir(root);
  ensurePrivateDir(blobsRoot);

  // Inspect existing schemaVersion read-only BEFORE running any mutating pragmas or DDL (safe-start contract).
  const precheck = precheckArtifactSchemaVersion(dbPath, supportedVersion);
  const safeStartReadOnly = precheck.incompatible;

  if (!safeStartReadOnly && !existsSync(dbPath) && process.platform !== 'win32') {
    try {
      const fd = openSync(dbPath, 'wx', 0o600);
      closeSync(fd);
    } catch { /* Proceed if created concurrently. */ }
  }

  const DatabaseSync = loadDatabaseSync();
  const db = new DatabaseSync(dbPath, safeStartReadOnly ? { readOnly: true } : {});
  if (!safeStartReadOnly) {
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blobs (
        sha256 TEXT PRIMARY KEY,
        size_bytes INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS artifact_refs (
        scope_key TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        media_type TEXT NOT NULL,
        retention_class TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        expires_at TEXT,
        ref_count INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (scope_key, sha256),
        FOREIGN KEY (sha256) REFERENCES blobs(sha256)
      );
      CREATE INDEX IF NOT EXISTS idx_artifact_refs_expires ON artifact_refs(expires_at);
      CREATE INDEX IF NOT EXISTS idx_artifact_refs_retention ON artifact_refs(scope_key, retention_class);

      CREATE TABLE IF NOT EXISTS pin_cuts (
        pin_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        refs_json TEXT
      );

      CREATE TABLE IF NOT EXISTS pins (
        pin_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (pin_id, sha256),
        FOREIGN KEY (pin_id) REFERENCES pin_cuts(pin_id),
        FOREIGN KEY (sha256) REFERENCES blobs(sha256)
      );
    `);
    const existingVer = db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
    if (!existingVer) {
      db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(supportedVersion));
    }
    tightenPrivateFile(dbPath);
    tightenPrivateFile(`${dbPath}-wal`);
    tightenPrivateFile(`${dbPath}-shm`);
  }

  function assertWritable() {
    if (safeStartReadOnly) {
      throw new Error(
        `Refusing write to Tier 2 artifact store in safe-start mode (schemaVersion=${precheck.foundVersion} > supported=${supportedVersion})`,
      );
    }
  }

  const blobPathFor = (hash) => join(blobsRoot, hash.slice(0, 2), hash.slice(2, 4), hash);
  const currentIso = () => new Date(nowMs()).toISOString();

  function totalStoredBytes() {
    return db.prepare('SELECT COALESCE(SUM(size_bytes), 0) AS bytes FROM blobs').get()?.bytes || 0;
  }

  function put(data, options) {
    assertWritable();
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    assertObjectSize(buf.length);
    return putObject(sha256Hex(buf), buf.length, path => atomicWriteBlob(path, tmp => writeSource(tmp, buf)), options);
  }

  function putVerifiedSource(source, { sha256, sizeBytes }, options) {
    const hash = assertSha256(sha256);
    if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0 || sizeBytes !== (Buffer.isBuffer(source) ? source.length : source.size)) {
      throw new Error(`Artifact size mismatch for ${hash}`);
    }
    const expected = { sha256: hash, sizeBytes };
    return putObject(hash, sizeBytes, path => {
      const stored = statSync(path, { throwIfNoEntry: false });
      if (stored?.isFile() && stored.size === sizeBytes
        && describeSource(fileSource(path, 0, sizeBytes)).sha256 === hash) {
        if (describeSource(source).sha256 !== hash) throw new Error(`Artifact checksum mismatch for ${hash}`);
      } else {
        atomicWriteBlob(path, tmp => writeSource(tmp, source, expected), { replace: true });
      }
    }, options);
  }

  function assertObjectSize(sizeBytes) {
    if (sizeBytes > maxObjectBytes) {
      throw new Error(`Artifact exceeds maxObjectBytes (${sizeBytes} > ${maxObjectBytes})`);
    }
  }

  function putObject(hash, sizeBytes, ensureBlob, {
    scopeKey = 'default',
    mediaType = 'application/octet-stream',
    retentionClass = 'non-regenerable',
    ttlSec = null,
  } = {}) {
    assertWritable();
    const safeScope = assertSafeScope(scopeKey);
    const safeMedia = assertMediaType(mediaType);
    const safeRet = assertRetentionClass(retentionClass);
    assertObjectSize(sizeBytes);
    let expiresAt = null;
    if (ttlSec !== null && ttlSec !== undefined) {
      const n = Number(ttlSec);
      if (!Number.isFinite(n) || n <= 0) throw new Error('ttlSec must be a positive number');
      expiresAt = new Date(nowMs() + Math.floor(n * 1000)).toISOString();
    }

    const nowIso = currentIso();
    const targetPath = blobPathFor(hash);

    let deduplicated = false;
    let effectiveMediaType = safeMedia;
    let effectiveRetentionClass = safeRet;
    let effectiveExpiresAt = expiresAt;

    // Serialize existence check, budget enforcement, blob publication, and metadata commit inside
    // BEGIN IMMEDIATE so concurrent uploads cannot exceed maxStoreBytes or race with remove()/runGc().
    db.exec('BEGIN IMMEDIATE');
    try {
      const existingRef = db.prepare(
        'SELECT media_type, retention_class, expires_at, ref_count FROM artifact_refs WHERE scope_key = ? AND sha256 = ?',
      ).get(safeScope, hash);

      // Enforce admission budget uniformly BEFORE checking global blob presence so cross-scope
      // blob existence can never be probed through budget-exceeded vs success side channels.
      if (!existingRef && totalStoredBytes() + sizeBytes > maxStoreBytes) {
        throw new Error(`Artifact store budget exceeded (${totalStoredBytes() + sizeBytes} > ${maxStoreBytes})`);
      }

      const blobRow = db.prepare('SELECT sha256, size_bytes FROM blobs WHERE sha256 = ?').get(hash);
      ensureBlob(targetPath);
      if (!blobRow) {
        db.prepare('INSERT INTO blobs (sha256, size_bytes, created_at) VALUES (?, ?, ?)').run(hash, sizeBytes, nowIso);
      }

      if (existingRef) {
        deduplicated = true;
        // Upgrading retention from cache -> non-regenerable or extending expiry preserves stronger durability.
        effectiveMediaType = existingRef.media_type;
        effectiveRetentionClass = existingRef.retention_class === 'non-regenerable' || safeRet === 'non-regenerable'
          ? 'non-regenerable'
          : 'cache';
        effectiveExpiresAt = (!existingRef.expires_at || !expiresAt)
          ? null
          : (expiresAt > existingRef.expires_at ? expiresAt : existingRef.expires_at);
        db.prepare(`
          UPDATE artifact_refs
          SET retention_class = ?, expires_at = ?, updated_at = ?, ref_count = ref_count + 1
          WHERE scope_key = ? AND sha256 = ?
        `).run(effectiveRetentionClass, effectiveExpiresAt, nowIso, safeScope, hash);
      } else {
        db.prepare(`
          INSERT INTO artifact_refs (scope_key, sha256, media_type, retention_class, created_at, updated_at, expires_at, ref_count)
          VALUES (?, ?, ?, ?, ?, ?, ?, 1)
        `).run(safeScope, hash, effectiveMediaType, effectiveRetentionClass, nowIso, nowIso, effectiveExpiresAt);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      // Never unlink a published blob after releasing the write lock (a concurrent upload may have
      // already committed a reference to it); transaction-protected orphan GC reclaims unused files safely.
      throw err;
    }

    return {
      sha256: hash,
      scopeKey: safeScope,
      sizeBytes,
      mediaType: effectiveMediaType,
      retentionClass: effectiveRetentionClass,
      expiresAt: effectiveExpiresAt,
      deduplicated,
    };
  }

  function stat(sha256, { scopeKey = 'default' } = {}) {
    const safeScope = assertSafeScope(scopeKey);
    const hash = assertSha256(sha256);
    const row = db.prepare(`
      SELECT r.scope_key, r.sha256, r.media_type, r.retention_class, r.created_at, r.updated_at, r.expires_at, r.ref_count, b.size_bytes
      FROM artifact_refs r
      JOIN blobs b ON b.sha256 = r.sha256
      WHERE r.scope_key = ? AND r.sha256 = ?
    `).get(safeScope, hash);
    if (!row) return null;
    if (row.expires_at && row.expires_at <= currentIso()) return null;
    return {
      sha256: row.sha256,
      scopeKey: row.scope_key,
      sizeBytes: row.size_bytes,
      mediaType: row.media_type,
      retentionClass: row.retention_class,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
      refCount: row.ref_count,
    };
  }

  function get(sha256, { scopeKey = 'default', verifyChecksum = true } = {}) {
    const meta = stat(sha256, { scopeKey });
    if (!meta) return null;
    const filePath = blobPathFor(meta.sha256);
    if (!existsSync(filePath)) {
      throw new Error(`Missing Tier 2 CAS blob on disk for ${meta.sha256}`);
    }
    const data = readFileSync(filePath);
    if (verifyChecksum) {
      const actual = sha256Hex(data);
      if (actual !== meta.sha256) {
        throw new Error(`Tier 2 CAS checksum mismatch for ${meta.sha256} (got ${actual})`);
      }
    }
    return { ...meta, data };
  }

  function reclaimUnreferencedFiles(candidateHashes) {
    // Re-verify under a fresh write lock AFTER metadata deletion has committed so neither a crash
    // before commit nor a concurrent re-upload can ever leave a committed reference missing its bytes.
    if (!candidateHashes || candidateHashes.length === 0) return [];
    const unlinked = [];
    db.exec('BEGIN IMMEDIATE');
    try {
      const stmtHasBlob = db.prepare('SELECT 1 FROM blobs WHERE sha256 = ?');
      for (const hash of candidateHashes) {
        if (!stmtHasBlob.get(hash)) {
          try {
            rmSync(blobPathFor(hash), { force: true });
            if (!existsSync(blobPathFor(hash))) unlinked.push(hash);
          } catch { /* Do not claim reclamation when unlink fails (e.g., EACCES/EBUSY). */ }
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return unlinked;
  }

  function remove(sha256, { scopeKey = 'default' } = {}) {
    assertWritable();
    const safeScope = assertSafeScope(scopeKey);
    const hash = assertSha256(sha256);
    let candidateForReclaim = false;
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT 1 FROM artifact_refs WHERE scope_key = ? AND sha256 = ?').get(safeScope, hash);
      if (!existing) {
        db.exec('COMMIT');
        return { deleted: false, sha256: hash };
      }
      db.prepare('DELETE FROM artifact_refs WHERE scope_key = ? AND sha256 = ?').run(safeScope, hash);
      const remRefs = db.prepare('SELECT COUNT(*) AS cnt FROM artifact_refs WHERE sha256 = ?').get(hash).cnt;
      const remPins = db.prepare('SELECT COUNT(*) AS cnt FROM pins WHERE sha256 = ?').get(hash).cnt;
      if (remRefs === 0 && remPins === 0) {
        db.prepare('DELETE FROM blobs WHERE sha256 = ?').run(hash);
        candidateForReclaim = true;
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    const unlinked = candidateForReclaim ? reclaimUnreferencedFiles([hash]) : [];
    return { deleted: true, sha256: hash, blobReclaimed: unlinked.length > 0 };
  }

  function pinForBackup(pinId, { scopeKey = null, includeCache = false } = {}) {
    assertWritable();
    if (typeof pinId !== 'string' || !SAFE_SCOPE_RE.test(pinId)) throw new Error('Invalid pinId');
    const nowIso = currentIso();

    // Run selection AND pin persistence inside ONE write transaction, persisting each cut
    // (including empty cuts) so retries return the exact original backup cut idempotently.
    db.exec('BEGIN IMMEDIATE');
    try {
      const pinCutCols = db.prepare('PRAGMA table_info(pin_cuts)').all().map(c => c.name);
      if (!pinCutCols.includes('refs_json')) {
        db.exec('ALTER TABLE pin_cuts ADD COLUMN refs_json TEXT');
      }
      const existingCut = db.prepare('SELECT pin_id, refs_json FROM pin_cuts WHERE pin_id = ?').get(pinId);
      if (existingCut) {
        const stored = db.prepare(`
          SELECT p.sha256, b.size_bytes FROM pins p
          JOIN blobs b ON b.sha256 = p.sha256
          WHERE p.pin_id = ?
          ORDER BY p.sha256 ASC
        `).all(pinId);
        let storedRefs = [];
        if (typeof existingCut.refs_json === 'string' && existingCut.refs_json.length > 0) {
          storedRefs = JSON.parse(existingCut.refs_json);
        } else {
          const refWhere = ['(r.expires_at IS NULL OR r.expires_at > ?)', 'r.sha256 IN (SELECT sha256 FROM pins WHERE pin_id = ?)'];
          const refParams = [nowIso, pinId];
          if (scopeKey) { refWhere.push('r.scope_key = ?'); refParams.push(assertSafeScope(scopeKey)); }
          if (!includeCache) { refWhere.push("r.retention_class = 'non-regenerable'"); }
          const refRows = db.prepare(`
            SELECT r.scope_key, r.sha256, r.media_type, r.retention_class, r.created_at, r.updated_at, r.expires_at, r.ref_count
            FROM artifact_refs r
            WHERE ${refWhere.join(' AND ')}
            ORDER BY r.scope_key ASC, r.sha256 ASC
          `).all(...refParams);
          storedRefs = refRows.map(r => ({
            scopeKey: r.scope_key,
            sha256: r.sha256,
            mediaType: r.media_type,
            retentionClass: r.retention_class,
            createdAt: r.created_at,
            updatedAt: r.updated_at,
            expiresAt: r.expires_at,
            refCount: r.ref_count,
          }));
        }
        db.exec('COMMIT');
        return {
          pinId,
          reusedCut: true,
          pinnedCount: stored.length,
          totalBytes: stored.reduce((s, r) => s + r.size_bytes, 0),
          hashes: stored.map(r => r.sha256),
          objects: stored.map(r => ({ sha256: r.sha256, sizeBytes: r.size_bytes })),
          refs: storedRefs,
        };
      }

      const where = ['(r.expires_at IS NULL OR r.expires_at > ?)'];
      const params = [nowIso];
      if (scopeKey) { where.push('r.scope_key = ?'); params.push(assertSafeScope(scopeKey)); }
      if (!includeCache) { where.push("r.retention_class = 'non-regenerable'"); }

      const rows = db.prepare(`
        SELECT DISTINCT r.sha256, b.size_bytes
        FROM artifact_refs r
        JOIN blobs b ON b.sha256 = r.sha256
        WHERE ${where.join(' AND ')}
        ORDER BY r.sha256 ASC
      `).all(...params);

      const refRows = db.prepare(`
        SELECT r.scope_key, r.sha256, r.media_type, r.retention_class, r.created_at, r.updated_at, r.expires_at, r.ref_count
        FROM artifact_refs r
        WHERE ${where.join(' AND ')}
        ORDER BY r.scope_key ASC, r.sha256 ASC
      `).all(...params);

      const refs = refRows.map(r => ({
        scopeKey: r.scope_key,
        sha256: r.sha256,
        mediaType: r.media_type,
        retentionClass: r.retention_class,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        expiresAt: r.expires_at,
        refCount: r.ref_count,
      }));

      db.prepare('INSERT INTO pin_cuts (pin_id, created_at, refs_json) VALUES (?, ?, ?)').run(pinId, nowIso, JSON.stringify(refs));
      const ins = db.prepare('INSERT OR IGNORE INTO pins (pin_id, sha256, created_at) VALUES (?, ?, ?)');
      for (const r of rows) ins.run(pinId, r.sha256, nowIso);
      db.exec('COMMIT');

      return {
        pinId,
        reusedCut: false,
        pinnedCount: rows.length,
        totalBytes: rows.reduce((s, r) => s + r.size_bytes, 0),
        hashes: rows.map(r => r.sha256),
        objects: rows.map(r => ({ sha256: r.sha256, sizeBytes: r.size_bytes })),
        refs,
      };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function unpin(pinId) {
    assertWritable();
    if (typeof pinId !== 'string' || !SAFE_SCOPE_RE.test(pinId)) throw new Error('Invalid pinId');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('DELETE FROM pins WHERE pin_id = ?').run(pinId);
      db.prepare('DELETE FROM pin_cuts WHERE pin_id = ?').run(pinId);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { unpinned: true, pinId };
  }

  function reconcileUntrackedBlobFilesInTx() {
    let reclaimed = 0;
    if (!existsSync(blobsRoot)) return reclaimed;
    const stmtHasBlob = db.prepare('SELECT 1 FROM blobs WHERE sha256 = ?');
    for (const d1 of readdirSync(blobsRoot, { withFileTypes: true })) {
      if (!d1.isDirectory() || d1.name.length !== 2) continue;
      const p1 = join(blobsRoot, d1.name);
      for (const d2 of readdirSync(p1, { withFileTypes: true })) {
        if (!d2.isDirectory() || d2.name.length !== 2) continue;
        const p2 = join(p1, d2.name);
        for (const f of readdirSync(p2, { withFileTypes: true })) {
          if (!f.isFile()) continue;
          const isOrphanBlob = SHA256_RE.test(f.name) && !stmtHasBlob.get(f.name);
          // Safe to remove abandoned `.tmp.` staging files because this runs exclusively inside BEGIN IMMEDIATE.
          const isAbandonedStaging = f.name.includes('.tmp.');
          if (isOrphanBlob || isAbandonedStaging) {
            try { rmSync(join(p2, f.name), { force: true }); reclaimed++; } catch { /* Ignore transient error. */ }
          }
        }
      }
    }
    return reclaimed;
  }

  function runGc() {
    assertWritable();
    const nowIso = currentIso();
    const candidateHashes = [];
    let expiredRefs = 0;
    db.exec('BEGIN IMMEDIATE');
    try {
      const exp = db.prepare('SELECT scope_key, sha256 FROM artifact_refs WHERE expires_at IS NOT NULL AND expires_at <= ?').all(nowIso);
      expiredRefs = exp.length;
      if (expiredRefs > 0) {
        db.prepare('DELETE FROM artifact_refs WHERE expires_at IS NOT NULL AND expires_at <= ?').run(nowIso);
      }
      const orphans = db.prepare(`
        SELECT b.sha256 FROM blobs b
        WHERE NOT EXISTS (SELECT 1 FROM artifact_refs r WHERE r.sha256 = b.sha256)
          AND NOT EXISTS (SELECT 1 FROM pins p WHERE p.sha256 = b.sha256)
      `).all();
      for (const o of orphans) {
        db.prepare('DELETE FROM blobs WHERE sha256 = ?').run(o.sha256);
        candidateHashes.push(o.sha256);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    // Reclaim committed orphan files AND any untracked disk files under a fresh write lock.
    const reclaimedHashes = reclaimUnreferencedFiles(candidateHashes);
    let reclaimedOrphanFiles = 0;
    db.exec('BEGIN IMMEDIATE');
    try {
      reclaimedOrphanFiles = reconcileUntrackedBlobFilesInTx();
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { expiredRefs, reclaimedBlobs: reclaimedHashes.length, reclaimedHashes, reclaimedOrphanFiles };
  }

  function verifyAll() {
    const blobs = db.prepare('SELECT sha256, size_bytes FROM blobs ORDER BY sha256 ASC').all();
    const failures = [];
    for (const b of blobs) {
      const p = blobPathFor(b.sha256);
      if (!existsSync(p)) {
        failures.push({ sha256: b.sha256, reason: 'missing-blob-file' });
        continue;
      }
      const data = readFileSync(p);
      if (data.length !== b.size_bytes) {
        failures.push({ sha256: b.sha256, reason: 'size-mismatch', expected: b.size_bytes, actual: data.length });
        continue;
      }
      if (sha256Hex(data) !== b.sha256) {
        failures.push({ sha256: b.sha256, reason: 'checksum-mismatch' });
      }
    }
    return { ok: failures.length === 0, checkedBlobs: blobs.length, failures };
  }

  function list({ scopeKey = 'default', retentionClass = null, limit = 500 } = {}) {
    const safeScope = assertSafeScope(scopeKey);
    const nowIso = currentIso();
    const where = ['r.scope_key = ?', '(r.expires_at IS NULL OR r.expires_at > ?)'];
    const params = [safeScope, nowIso];
    if (retentionClass) {
      where.push('r.retention_class = ?');
      params.push(assertRetentionClass(retentionClass));
    }
    const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 5000) : 500;
    params.push(safeLimit);
    return db.prepare(`
      SELECT r.sha256, r.media_type AS mediaType, r.retention_class AS retentionClass,
             r.created_at AS createdAt, r.expires_at AS expiresAt, r.ref_count AS refCount,
             b.size_bytes AS sizeBytes
      FROM artifact_refs r
      JOIN blobs b ON b.sha256 = r.sha256
      WHERE ${where.join(' AND ')}
      ORDER BY r.created_at DESC
      LIMIT ?
    `).all(...params);
  }

  function stats() {
    const b = db.prepare('SELECT COUNT(*) AS blobs, COALESCE(SUM(size_bytes), 0) AS bytes FROM blobs').get();
    const r = db.prepare('SELECT COUNT(*) AS refs FROM artifact_refs').get();
    const p = db.prepare('SELECT COUNT(*) AS pins FROM pins').get();
    return {
      schemaVersion: precheck.foundVersion ?? supportedVersion,
      safeStartReadOnly,
      rootDir: root,
      blobs: b.blobs,
      totalBytes: b.bytes,
      maxStoreBytes,
      refs: r.refs,
      activePins: p.pins,
    };
  }

  function close() {
    db.close();
  }

  return {
    get safeStartReadOnly() { return safeStartReadOnly; },
    put,
    putVerifiedSource,
    stat,
    get,
    remove,
    pinForBackup,
    unpin,
    runGc,
    verifyAll,
    list,
    stats,
    close,
  };
}

/**
 * Reusable HTTP route handler for Gateway `/api/v1/artifacts` endpoints.
 * Expects caller to supply `authenticate(req)` returning `{ scopeKey, admin }` or null.
 */
export function createArtifactApiHandler(store, {
  authenticate,
  maxObjectBytes = DEFAULT_MAX_OBJECT_BYTES,
  maxConcurrentUploadBytes = 64 * 1024 * 1024,
} = {}) {
  let inFlightUploadBytes = 0;

  async function readBoundedBody(req, limit) {
    // Drain oversized requests completely instead of throwing inside `for await` so HTTP clients
    // receive a clean 413/503 response rather than an abrupt TCP connection reset.
    return new Promise((resolveBody, rejectBody) => {
      const disconnected = () => new Error('Client disconnected before the request body was read');
      if (req.aborted || req.destroyed || (req.readableEnded && !req.complete)) {
        rejectBody(disconnected());
        return;
      }
      if (req.readableEnded) {
        rejectBody(new Error('Request body has already been read'));
        return;
      }
      const chunks = [];
      let total = 0;
      let reserved = 0;
      let rejectedErr = null;
      const releaseReserved = () => {
        if (reserved > 0) {
          inFlightUploadBytes = Math.max(0, inFlightUploadBytes - reserved);
          reserved = 0;
        }
      };
      const cleanup = () => {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('error', onError);
        req.off('aborted', onAborted);
        req.off('close', onAborted);
        releaseReserved();
      };
      const onError = err => {
        cleanup();
        rejectBody(err);
      };
      const onAborted = () => onError(disconnected());
      const onData = chunk => {
        total += chunk.length;
        if (rejectedErr) return;
        if (total > limit) {
          releaseReserved();
          chunks.length = 0;
          rejectedErr = Object.assign(new Error('Artifact payload too large'), { statusCode: 413 });
          return;
        }
        if (inFlightUploadBytes + chunk.length > maxConcurrentUploadBytes) {
          releaseReserved();
          chunks.length = 0;
          rejectedErr = Object.assign(new Error('Concurrent upload memory budget exceeded'), { statusCode: 503 });
          return;
        }
        inFlightUploadBytes += chunk.length;
        reserved += chunk.length;
        chunks.push(chunk);
      };
      const onEnd = () => {
        cleanup();
        if (!req.complete) {
          rejectBody(disconnected());
        } else if (rejectedErr) {
          rejectBody(rejectedErr);
        } else {
          resolveBody(Buffer.concat(chunks));
        }
      };
      req.once('end', onEnd);
      req.once('error', onError);
      req.once('aborted', onAborted);
      req.once('close', onAborted);
      req.on('data', onData);
    });
  }

  function sendJson(res, status, obj) {
    const body = `${JSON.stringify(obj)}\n`;
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(body);
  }

  return async function handleArtifactsHttp(req, res) {
    let url;
    try {
      url = new URL(req.url || '/', 'http://127.0.0.1');
    } catch {
      sendJson(res, 400, { ok: false, error: 'Malformed request URL' });
      return true;
    }
    if (!url.pathname.startsWith('/api/v1/artifacts')) return false;

    try {
      const auth = typeof authenticate === 'function' ? await authenticate(req) : null;
      if (auth?.forbidden) {
        sendJson(res, 403, { ok: false, error: auth.error || 'Forbidden' });
        return true;
      }
      if (!auth || typeof auth.scopeKey !== 'string') {
        sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        return true;
      }
      const canWrite = auth.canWrite !== undefined ? Boolean(auth.canWrite) : Boolean(auth.admin);
      if (req.method === 'POST' && url.pathname === '/api/v1/artifacts') {
        if (!canWrite) {
          sendJson(res, 403, { ok: false, error: 'Write role required to upload artifacts' });
          return true;
        }
        const body = await readBoundedBody(req, maxObjectBytes);
        const mediaType = String(req.headers['content-type'] || 'application/octet-stream').split(';')[0].trim();
        const retentionClass = url.searchParams.get('retention') || 'non-regenerable';
        const ttlRaw = url.searchParams.get('ttlSec');
        const resObj = store.put(body, {
          scopeKey: auth.scopeKey,
          mediaType,
          retentionClass,
          ttlSec: ttlRaw !== null ? Number(ttlRaw) : null,
        });
        sendJson(res, resObj.deduplicated ? 200 : 201, { ok: true, ...resObj });
        return true;
      }

      if (req.method === 'POST' && url.pathname === '/api/v1/artifacts/gc') {
        if (!auth.admin) {
          sendJson(res, 403, { ok: false, error: 'Admin role required for artifact GC' });
          return true;
        }
        sendJson(res, 200, { ok: true, ...store.runGc() });
        return true;
      }

      const m = url.pathname.match(/^\/api\/v1\/artifacts\/([0-9a-f]{64})$/u);
      if (m) {
        const sha = m[1];
        if (req.method === 'HEAD') {
          const meta = store.stat(sha, { scopeKey: auth.scopeKey });
          if (!meta) { res.writeHead(404); res.end(); return true; }
          res.writeHead(200, {
            'content-type': meta.mediaType,
            'content-length': String(meta.sizeBytes),
            'etag': `"${meta.sha256}"`,
            'x-aperture-retention': meta.retentionClass,
          });
          res.end();
          return true;
        }
        if (req.method === 'GET') {
          const item = store.get(sha, { scopeKey: auth.scopeKey, verifyChecksum: true });
          if (!item) { sendJson(res, 404, { ok: false, error: 'Artifact not found' }); return true; }
          const ACTIVE_MEDIA_RE = /^(?:text\/html|application\/xhtml\+xml|image\/svg\+xml|text\/javascript|application\/javascript|application\/ecmascript|text\/xml|application\/xml)$/iu;
          const safeContentType = ACTIVE_MEDIA_RE.test(item.mediaType) ? 'application/octet-stream' : item.mediaType;
          res.writeHead(200, {
            'content-type': safeContentType,
            'content-length': String(item.data.length),
            'content-disposition': `attachment; filename="${item.sha256}"`,
            'content-security-policy': "default-src 'none'; sandbox",
            'etag': `"${item.sha256}"`,
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
          });
          res.end(item.data);
          return true;
        }
        if (req.method === 'DELETE') {
          if (!canWrite) {
            sendJson(res, 403, { ok: false, error: 'Write role required to delete artifacts' });
            return true;
          }
          const del = store.remove(sha, { scopeKey: auth.scopeKey });
          // Omit cross-scope `blobReclaimed` from HTTP responses so callers cannot probe whether another scope holds the same blob.
          sendJson(res, del.deleted ? 200 : 404, { ok: del.deleted, deleted: del.deleted, sha256: del.sha256 });
          return true;
        }
      }

      sendJson(res, 404, { ok: false, error: 'Unknown artifacts endpoint' });
      return true;
    } catch (err) {
      const code = err?.statusCode || 400;
      sendJson(res, code, { ok: false, error: err?.message || 'Artifact request failed' });
      return true;
    }
  };
}
