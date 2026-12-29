import { spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, copyFileSync, existsSync, fsyncSync, mkdirSync, mkdtempSync,
  openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { gunzipSync, gzipSync } from 'node:zlib';
import { openArtifactStore } from './artifact-store.mjs';
import { openWorkingWiki } from './working-wiki.mjs';

// Phase 7.4: Consistent Whole-System Encrypted Archival Backups & Safe-Start Fresh-Host Restore.
// Realizes Home Assistant OS-style atomic whole-system Gateway backups across all storage tiers:
//   - Tier 1 control-plane backend snapshot (embedded JSON, SQLite, or PostgreSQL custom dump)
//   - Tier 2 non-regenerable CAS artifact bytes (pinned during cut, checksum-verified pre-activation)
//   - Tier 3 local-only Working Wiki git bundle (pinned to exact headOid, verified before activation)
//   - Session Logging catalog snapshot respecting retention and deletion tombstones (never resurrecting)
// Encrypted at rest with AES-256-GCM + HKDF-SHA256 using a Vault-managed backup key (never stored
// inside the archive or off-host sinks), and restored under a fresh non-reused `authorityIncarnation`
// that boots immediately interactive while pausing unattended background autonomy until prior-instance
// fencing and live host/forge reconciliation complete.

export const BACKUP_ARCHIVE_FORMAT_VERSION = 1;
export const BACKUP_MANIFEST_SCHEMA_VERSION = 1;
export const RECOVERY_STATE_SCHEMA_VERSION = 1;

const ARCHIVE_MAGIC = Buffer.from('APBK\x01', 'binary');
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const SHA256_RE = /^[0-9a-f]{64}$/u;
const MAX_ARCHIVE_HEADER_BYTES = 64 * 1024;
const MAX_ARCHIVE_PAYLOAD_BYTES = 512 * 1024 * 1024;
const AUTHORITY_INC_GAP = 1000;

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function ensurePrivateDir(dirPath) {
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (!existed && process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

function writeFilePrivateAtomic(filePath, content) {
  const abs = resolve(filePath);
  const dir = dirname(abs);
  ensurePrivateDir(dir);
  const tmp = join(dir, `.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeFileSync(fd, content);
    try { fsyncSync(fd); } catch { /* Some virtual FS skip fsync. */ }
  } finally {
    closeSync(fd);
  }
  if (process.platform !== 'win32') {
    try { chmodSync(tmp, 0o600); } catch {}
  }
  renameSync(tmp, abs);
  return abs;
}

function normalizeBackupKey(rawKey) {
  let keyBuf;
  if (Buffer.isBuffer(rawKey)) {
    keyBuf = rawKey;
  } else if (typeof rawKey === 'string') {
    const trimmed = rawKey.trim();
    if (/^[0-9a-f]{64,}$/iu.test(trimmed) && trimmed.length % 2 === 0) {
      keyBuf = Buffer.from(trimmed, 'hex');
    } else {
      keyBuf = Buffer.from(trimmed, 'utf8');
    }
  } else {
    throw new Error('Backup key must be a Buffer or non-empty string (at least 32 bytes)');
  }
  if (keyBuf.length < 32) {
    throw new Error(`Backup key too short (${keyBuf.length} bytes): Vault backup key must be at least 32 bytes`);
  }
  return keyBuf;
}

function deriveArchiveKey(masterKeyBuf, saltBuf, keyId) {
  const info = Buffer.from(`aperture-backup-v1:${String(keyId || 'default')}`, 'utf8');
  return Buffer.from(hkdfSync('sha256', masterKeyBuf, saltBuf, info, 32));
}

function formatRpoHuman(rpoMs) {
  if (!Number.isFinite(rpoMs) || rpoMs < 0) return 'unknown';
  const totalSec = Math.floor(rpoMs / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hrs < 24) return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`;
  const days = Math.floor(hrs / 24);
  const remHrs = hrs % 24;
  return remHrs > 0 ? `${days}d ${remHrs}h` : `${days}d`;
}

function runGit(args, { cwd = undefined, allowFailure = false } = {}) {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    env: {
      PATH: process.env.PATH || process.env.Path || '',
      SYSTEMROOT: process.env.SYSTEMROOT || '',
      WINDIR: process.env.WINDIR || '',
      HOME: process.env.HOME || process.env.USERPROFILE || '',
      USERPROFILE: process.env.USERPROFILE || process.env.HOME || '',
      GIT_TERMINAL_PROMPT: '0',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
    },
  });
  if (res.error) throw res.error;
  if (res.status !== 0 && !allowFailure) {
    throw new Error(`git ${args[0]} failed (${res.status}): ${(res.stderr || res.stdout || '').trim()}`);
  }
  return res;
}

/**
 * Verifies independently (without needing the lost host) that a Vault backup key resolver can
 * retrieve a valid >= 32-byte key for `keyId`, returning only a non-secret key fingerprint.
 */
export async function verifyBackupKeyAccess({ keyId = 'vault-backup-primary', resolveBackupKey } = {}) {
  if (typeof resolveBackupKey !== 'function') {
    throw new Error('verifyBackupKeyAccess requires a resolveBackupKey(keyId) callback');
  }
  if (typeof keyId !== 'string' || !SAFE_ID_RE.test(keyId)) {
    throw new Error(`Invalid backup keyId: "${String(keyId)}"`);
  }
  const raw = await resolveBackupKey(keyId);
  const keyBuf = normalizeBackupKey(raw);
  // Fingerprint uses a domain-separated hash so raw key material is never exposed.
  const fingerprint = createHash('sha256')
    .update('aperture-backup-key-fingerprint-v1:')
    .update(keyBuf)
    .digest('hex')
    .slice(0, 16);
  return { accessible: true, keyId, keyBytes: keyBuf.length, fingerprint };
}

/**
 * Encrypts a JSON-serializable bundle payload into the binary `.apbk` envelope format
 * using AES-256-GCM + HKDF-SHA256 with header-bound AAD.
 */
export function encryptBackupEnvelope(bundleObj, {
  archiveId,
  createdAt,
  keyId = 'vault-backup-primary',
  backupKey,
} = {}) {
  const masterKey = normalizeBackupKey(backupKey);
  const safeArchiveId = typeof archiveId === 'string' && SAFE_ID_RE.test(archiveId) ? archiveId : `bk-${randomUUID()}`;
  const safeKeyId = typeof keyId === 'string' && SAFE_ID_RE.test(keyId) ? keyId : 'vault-backup-primary';
  const safeCreatedAt = typeof createdAt === 'string' && !Number.isNaN(Date.parse(createdAt))
    ? new Date(Date.parse(createdAt)).toISOString()
    : new Date().toISOString();

  const plainJson = Buffer.from(JSON.stringify(bundleObj), 'utf8');
  const compressed = gzipSync(plainJson, { level: 6 });
  if (compressed.length > MAX_ARCHIVE_PAYLOAD_BYTES) {
    throw new Error(`Backup archive compressed payload exceeds ${MAX_ARCHIVE_PAYLOAD_BYTES} bytes`);
  }

  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const derivedKey = deriveArchiveKey(masterKey, salt, safeKeyId);

  const aadHeader = {
    formatVersion: BACKUP_ARCHIVE_FORMAT_VERSION,
    archiveId: safeArchiveId,
    createdAt: safeCreatedAt,
    keyId: safeKeyId,
    cipher: 'aes-256-gcm',
    kdf: 'hkdf-sha256',
    compression: 'gzip',
    saltB64: salt.toString('base64'),
    ivB64: iv.toString('base64'),
  };
  const aadBuf = Buffer.from(JSON.stringify(aadHeader), 'utf8');

  const cipher = createCipheriv('aes-256-gcm', derivedKey, iv);
  cipher.setAAD(aadBuf);
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const outerHeader = {
    ...aadHeader,
    authTagB64: authTag.toString('base64'),
    ciphertextSha256: sha256Hex(ciphertext),
    ciphertextBytes: ciphertext.length,
  };
  const headerBuf = Buffer.from(JSON.stringify(outerHeader), 'utf8');
  if (headerBuf.length > MAX_ARCHIVE_HEADER_BYTES) {
    throw new Error(`Backup archive header exceeds ${MAX_ARCHIVE_HEADER_BYTES} bytes`);
  }
  const lenPrefix = Buffer.alloc(4);
  lenPrefix.writeUInt32BE(headerBuf.length, 0);
  const envelope = Buffer.concat([ARCHIVE_MAGIC, lenPrefix, headerBuf, ciphertext]);
  return {
    envelope,
    header: outerHeader,
    envelopeSha256: sha256Hex(envelope),
  };
}

/**
 * Inspects ONLY the unencrypted outer routing header of an `.apbk` archive without decrypting it.
 */
export function inspectBackupEnvelopeHeader(envelopeBuf) {
  if (!Buffer.isBuffer(envelopeBuf) || envelopeBuf.length < ARCHIVE_MAGIC.length + 4) {
    throw new Error('Invalid backup archive: truncated envelope');
  }
  if (!envelopeBuf.subarray(0, ARCHIVE_MAGIC.length).equals(ARCHIVE_MAGIC)) {
    throw new Error('Invalid backup archive: unrecognized magic header');
  }
  const headerLen = envelopeBuf.readUInt32BE(ARCHIVE_MAGIC.length);
  if (headerLen === 0 || headerLen > MAX_ARCHIVE_HEADER_BYTES) {
    throw new Error(`Invalid backup archive header length: ${headerLen}`);
  }
  const headerStart = ARCHIVE_MAGIC.length + 4;
  const headerEnd = headerStart + headerLen;
  if (envelopeBuf.length < headerEnd) {
    throw new Error('Invalid backup archive: header truncated');
  }
  let header;
  try {
    header = JSON.parse(envelopeBuf.subarray(headerStart, headerEnd).toString('utf8'));
  } catch {
    throw new Error('Invalid backup archive: malformed JSON outer header');
  }
  if (header?.formatVersion !== BACKUP_ARCHIVE_FORMAT_VERSION) {
    throw new Error(`Unsupported backup archive formatVersion: ${String(header?.formatVersion)}`);
  }
  if (header.cipher !== 'aes-256-gcm' || header.kdf !== 'hkdf-sha256') {
    throw new Error(`Unsupported backup cipher/kdf: ${String(header.cipher)}/${String(header.kdf)}`);
  }
  const ciphertext = envelopeBuf.subarray(headerEnd);
  return { header, ciphertext };
}

/**
 * Decrypts and authenticates an `.apbk` backup archive using a Vault backup key (or async resolver).
 * Fails closed on any ciphertext tampering, header AAD mismatch, or wrong key.
 */
export async function decryptBackupEnvelope(envelopeBuf, { backupKey = null, resolveBackupKey = null } = {}) {
  const { header, ciphertext } = inspectBackupEnvelopeHeader(envelopeBuf);
  if (ciphertext.length !== header.ciphertextBytes || sha256Hex(ciphertext) !== header.ciphertextSha256) {
    throw new Error('Backup archive ciphertext checksum mismatch (corrupt or truncated archive)');
  }
  const rawKey = typeof resolveBackupKey === 'function' ? await resolveBackupKey(header.keyId) : backupKey;
  const masterKey = normalizeBackupKey(rawKey);
  const salt = Buffer.from(header.saltB64, 'base64');
  const iv = Buffer.from(header.ivB64, 'base64');
  const authTag = Buffer.from(header.authTagB64, 'base64');
  if (salt.length !== 32 || iv.length !== 12 || authTag.length !== 16) {
    throw new Error('Invalid cryptographic parameters in backup archive header');
  }

  const aadHeader = {
    formatVersion: header.formatVersion,
    archiveId: header.archiveId,
    createdAt: header.createdAt,
    keyId: header.keyId,
    cipher: header.cipher,
    kdf: header.kdf,
    compression: header.compression,
    saltB64: header.saltB64,
    ivB64: header.ivB64,
  };
  const derivedKey = deriveArchiveKey(masterKey, salt, header.keyId);
  let compressed;
  try {
    const decipher = createDecipheriv('aes-256-gcm', derivedKey, iv);
    decipher.setAAD(Buffer.from(JSON.stringify(aadHeader), 'utf8'));
    decipher.setAuthTag(authTag);
    compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Backup archive authentication/decryption failed (wrong Vault key or tampered archive)');
  }

  const plain = gunzipSync(compressed, { maxOutputLength: MAX_ARCHIVE_PAYLOAD_BYTES });
  const bundle = JSON.parse(plain.toString('utf8'));
  return { header, bundle };
}

function readConsistentSqliteSnapshotBytes(dbPath) {
  const absPath = resolve(dbPath);
  if (!existsSync(absPath)) {
    throw new Error(`SQLite database not found for backup snapshot: ${absPath}`);
  }
  const stageDir = mkdtempSync(join(dirname(absPath), '.apbk-sqlite-'));
  const snapFile = join(stageDir, 'snapshot.sqlite');
  try {
    const src = new DatabaseSync(absPath, { readOnly: true });
    try {
      // Escape single quotes inside SQLite VACUUM INTO literal safely.
      const escaped = snapFile.replaceAll("'", "''");
      src.exec(`VACUUM INTO '${escaped}'`);
    } finally {
      src.close();
    }
    return readFileSync(snapFile);
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
  }
}

function readSessionLoggingMetadata(sqliteBytes) {
  const stageDir = mkdtempSync(join(tmpdir(), 'apbk-sl-meta-'));
  const tmpFile = join(stageDir, 'sl.sqlite');
  try {
    writeFileSync(tmpFile, sqliteBytes);
    const db = new DatabaseSync(tmpFile, { readOnly: true });
    try {
      const hasTable = (name) => Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
      const tombstones = hasTable('tombstones')
        ? db.prepare('SELECT scope_key, session_id, deleted_at, reason FROM tombstones ORDER BY scope_key, session_id').all()
        : [];
      const watermarks = hasTable('retention_watermarks')
        ? db.prepare('SELECT scope_key, expired_before_ts, budget_evicted_through_ts, updated_at FROM retention_watermarks ORDER BY scope_key').all()
        : [];
      const eventCount = hasTable('events') ? (db.prepare('SELECT COUNT(*) AS c FROM events').get()?.c || 0) : 0;
      const metaRows = hasTable('meta') ? db.prepare('SELECT key, value FROM meta').all() : [];
      const meta = Object.fromEntries(metaRows.map(r => [r.key, r.value]));
      return {
        schemaVersion: Number(meta.schemaVersion || 1),
        eventCount,
        tombstones: tombstones.map(t => ({
          scopeKey: t.scope_key,
          sessionId: t.session_id,
          deletedAt: t.deleted_at,
          reason: t.reason,
        })),
        watermarks: watermarks.map(w => ({
          scopeKey: w.scope_key,
          expiredBeforeTs: w.expired_before_ts,
          budgetEvictedThroughTs: w.budget_evicted_through_ts,
          updatedAt: w.updated_at,
        })),
      };
    } finally {
      db.close();
    }
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
  }
}

/**
 * Produces a mutually consistent, encrypted whole-system Gateway backup archive covering:
 *   - Tier 1 active control-plane backend (embedded JSON, SQLite, or PostgreSQL custom dump)
 *   - Tier 2 non-regenerable CAS artifact bytes (pinned atomically during cut, verified pre-package)
 *   - Tier 3 local Working Wiki git bundle (pinned to exact headOid)
 *   - Session Logging analytical SQLite catalog + tombstones & retention watermarks
 * Optionally writes the archive to `outputPath` and ships it to configured off-host sinks.
 */
export async function createWholeSystemBackup({
  tier1 = null,
  artifactStoreDir = null,
  wikiRepoDir = null,
  sessionLogDbPath = null,
  sessionLogRetentionDays = 90,
  authorityIncarnation = 1,
  releaseVersion = '0.0.0-dev',
  keyId = 'vault-backup-primary',
  backupKey = null,
  resolveBackupKey = null,
  outputPath = null,
  sinks = [],
  nowMs = Date.now(),
} = {}) {
  const createdAt = new Date(nowMs).toISOString();
  const archiveId = `bk-${createdAt.replace(/[-:.TZ]/gu, '').slice(0, 14)}-${randomBytes(4).toString('hex')}`;
  const rawKey = typeof resolveBackupKey === 'function' ? await resolveBackupKey(keyId) : backupKey;
  const masterKey = normalizeBackupKey(rawKey);

  // 1. Capture Tier 1 control-plane snapshot (JSON, SQLite, or PostgreSQL custom dump).
  let tier1Meta = null;
  let tier1PayloadB64 = null;
  if (tier1 && typeof tier1 === 'object') {
    const backendKind = tier1.backendKind || 'json';
    if (!['json', 'sqlite', 'postgres'].includes(backendKind)) {
      throw new Error(`Unsupported Tier 1 backup backendKind: "${backendKind}"`);
    }
    let bytes;
    let schemaVersion = Number(tier1.schemaVersion || 1);
    let revision = Number(tier1.revision || 0);
    if (backendKind === 'json') {
      if (tier1.statePath) {
        const raw = readFileSync(resolve(tier1.statePath));
        const parsed = JSON.parse(raw.toString('utf8'));
        schemaVersion = Number(parsed.schemaVersion || schemaVersion);
        revision = Number(parsed.revision || revision);
        bytes = raw;
      } else if (tier1.snapshot && typeof tier1.snapshot === 'object') {
        schemaVersion = Number(tier1.snapshot.schemaVersion || schemaVersion);
        revision = Number(tier1.snapshot.revision || revision);
        bytes = Buffer.from(JSON.stringify(tier1.snapshot), 'utf8');
      } else {
        throw new Error('Tier 1 json backup requires statePath or snapshot object');
      }
    } else if (backendKind === 'sqlite') {
      if (!tier1.sqlitePath) throw new Error('Tier 1 sqlite backup requires sqlitePath');
      bytes = readConsistentSqliteSnapshotBytes(tier1.sqlitePath);
    } else {
      // PostgreSQL custom-format dump via injectable runner (for CI/container pg_dump).
      if (typeof tier1.pgDumpFn !== 'function') {
        throw new Error('Tier 1 postgres backup requires pgDumpFn returning custom-format dump Buffer');
      }
      const dumped = await tier1.pgDumpFn();
      bytes = Buffer.isBuffer(dumped) ? dumped : Buffer.from(dumped);
      if (bytes.length === 0) throw new Error('Tier 1 postgres pgDumpFn returned empty dump');
    }
    tier1Meta = {
      backendKind,
      schemaVersion,
      revision,
      sizeBytes: bytes.length,
      sha256: sha256Hex(bytes),
    };
    tier1PayloadB64 = bytes.toString('base64');
  }

  // 2. Pin and package Tier 2 non-regenerable CAS artifact bytes (excluding rebuildable caches).
  let tier2Meta = { included: false, pinnedCount: 0, totalBytes: 0, objects: [], refs: [] };
  const tier2BlobsB64 = {};
  if (artifactStoreDir && existsSync(resolve(artifactStoreDir))) {
    const store = openArtifactStore(resolve(artifactStoreDir), { nowMs: () => nowMs });
    const pinId = `backup-${archiveId}`;
    try {
      const cut = store.pinForBackup(pinId, { includeCache: false });
      const refs = [];
      const objects = [];
      // Collect all non-regenerable active refs across all scopes matching the pinned cut.
      const dbPath = join(resolve(artifactStoreDir), 'artifacts.sqlite');
      if (existsSync(dbPath)) {
        const ro = new DatabaseSync(dbPath, { readOnly: true });
        try {
          const rows = ro.prepare(`
            SELECT scope_key, sha256, media_type, retention_class, created_at, updated_at, expires_at
            FROM artifact_refs
            WHERE retention_class = 'non-regenerable' AND (expires_at IS NULL OR expires_at > ?)
            ORDER BY scope_key ASC, sha256 ASC
          `).all(createdAt);
          for (const r of rows) {
            if (!cut.hashes.includes(r.sha256)) continue;
            refs.push({
              scopeKey: r.scope_key,
              sha256: r.sha256,
              mediaType: r.media_type,
              retentionClass: r.retention_class,
              createdAt: r.created_at,
              updatedAt: r.updated_at,
              expiresAt: r.expires_at,
            });
          }
        } finally {
          ro.close();
        }
      }
      const refByHash = new Map();
      for (const r of refs) {
        if (!refByHash.has(r.sha256)) refByHash.set(r.sha256, r.scopeKey);
      }
      let totalBytes = 0;
      for (const hash of cut.hashes) {
        const scope = refByHash.get(hash) || 'default';
        const got = store.get(hash, { scopeKey: scope, verifyChecksum: true });
        if (!got) throw new Error(`Pinned Tier 2 artifact ${hash} could not be read for backup cut`);
        const verifiedSha = sha256Hex(got.data);
        if (verifiedSha !== hash) {
          throw new Error(`Tier 2 artifact checksum mismatch during backup for ${hash}`);
        }
        objects.push({ sha256: hash, sizeBytes: got.data.length });
        tier2BlobsB64[hash] = got.data.toString('base64');
        totalBytes += got.data.length;
      }
      tier2Meta = {
        included: true,
        pinnedCount: objects.length,
        totalBytes,
        objects,
        refs,
      };
    } finally {
      try { store.unpinBackup(pinId); } catch {}
      store.close();
    }
  }

  // 3. Capture Tier 3 local-only Working Wiki git bundle pinned to exact headOid.
  let tier3Meta = { included: false, headOid: null, branch: 'refs/heads/main', bundleSha256: null, sizeBytes: 0 };
  let tier3BundleB64 = null;
  if (wikiRepoDir && existsSync(resolve(wikiRepoDir))) {
    const wiki = openWorkingWiki(resolve(wikiRepoDir));
    const stageDir = mkdtempSync(join(dirname(resolve(wikiRepoDir)), '.apbk-wiki-'));
    try {
      const bundlePath = join(stageDir, 'working-wiki.bundle');
      const bRes = wiki.createBundle(bundlePath);
      if (bRes.bundled) {
        const bundleBytes = readFileSync(bundlePath);
        tier3Meta = {
          included: true,
          headOid: bRes.headOid,
          branch: bRes.branch,
          bundleSha256: sha256Hex(bundleBytes),
          sizeBytes: bundleBytes.length,
        };
        tier3BundleB64 = bundleBytes.toString('base64');
      } else {
        tier3Meta = {
          included: true,
          empty: true,
          headOid: null,
          branch: wiki.branch,
          bundleSha256: null,
          sizeBytes: 0,
        };
      }
    } finally {
      try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
    }
  }

  // 4. Capture Session Logging analytical catalog snapshot + deletion tombstones & retention watermarks.
  let sessionLogMeta = { included: false };
  let sessionLogSqliteB64 = null;
  if (sessionLogDbPath && existsSync(resolve(sessionLogDbPath))) {
    const slBytes = readConsistentSqliteSnapshotBytes(sessionLogDbPath);
    const parsedMeta = readSessionLoggingMetadata(slBytes);
    sessionLogMeta = {
      included: true,
      schemaVersion: parsedMeta.schemaVersion,
      retentionDays: Number.isInteger(sessionLogRetentionDays) && sessionLogRetentionDays >= 1 ? sessionLogRetentionDays : 90,
      eventCount: parsedMeta.eventCount,
      tombstones: parsedMeta.tombstones,
      watermarks: parsedMeta.watermarks,
      sizeBytes: slBytes.length,
      sha256: sha256Hex(slBytes),
    };
    sessionLogSqliteB64 = slBytes.toString('base64');
  }

  const manifest = {
    schemaVersion: BACKUP_MANIFEST_SCHEMA_VERSION,
    archiveId,
    createdAt,
    releaseVersion: String(releaseVersion || '0.0.0-dev'),
    authorityIncarnation: Number.isInteger(authorityIncarnation) && authorityIncarnation >= 1 ? authorityIncarnation : 1,
    tier1: tier1Meta,
    tier2: tier2Meta,
    tier3: tier3Meta,
    sessionLogging: sessionLogMeta,
  };

  const bundle = {
    manifest,
    payloads: {
      tier1B64: tier1PayloadB64,
      tier2BlobsB64,
      tier3BundleB64,
      sessionLogSqliteB64,
    },
  };

  const { envelope, header, envelopeSha256 } = encryptBackupEnvelope(bundle, {
    archiveId,
    createdAt,
    keyId,
    backupKey: masterKey,
  });

  let writtenPath = null;
  if (outputPath) {
    writtenPath = writeFilePrivateAtomic(outputPath, envelope);
  }

  const sinkResults = Array.isArray(sinks) && sinks.length > 0
    ? await shipBackupToSinks({ archiveId, envelope, envelopeSha256, createdAt, sinks, nowMs })
    : [];

  return {
    archiveId,
    createdAt,
    keyId: header.keyId,
    envelopeSha256,
    archiveBytes: envelope.length,
    outputPath: writtenPath,
    manifest,
    sinks: sinkResults,
    envelope: outputPath ? undefined : envelope,
  };
}

/**
 * Ships an encrypted backup archive atomically to configured off-host sinks (`sync-root` directory,
 * `secondary-host` directory, or pluggable `object-store` uploader) with rolling retention pruning.
 * Never writes plaintext keys or credentials into any sink.
 */
export async function shipBackupToSinks({
  archiveId,
  envelope,
  envelopeSha256 = null,
  createdAt = new Date().toISOString(),
  sinks = [],
  nowMs = Date.now(),
} = {}) {
  if (!Buffer.isBuffer(envelope) || envelope.length === 0) {
    throw new Error('shipBackupToSinks requires a non-empty encrypted archive Buffer');
  }
  const safeId = typeof archiveId === 'string' && SAFE_ID_RE.test(archiveId) ? archiveId : `bk-${randomUUID()}`;
  const expectedSha = envelopeSha256 || sha256Hex(envelope);
  const results = [];

  for (const sink of sinks) {
    if (!sink || typeof sink !== 'object') continue;
    const kind = sink.kind || 'sync-root';
    if (kind === 'sync-root' || kind === 'secondary-host' || kind === 'directory') {
      if (typeof sink.dir !== 'string' || !sink.dir.trim()) {
        throw new Error(`Backup sink (${kind}) requires a non-empty dir path`);
      }
      const absDir = resolve(sink.dir);
      ensurePrivateDir(absDir);
      const fileName = `${safeId}.apbk`;
      const destPath = join(absDir, fileName);
      writeFilePrivateAtomic(destPath, envelope);
      const verifiedSha = sha256Hex(readFileSync(destPath));
      if (verifiedSha !== expectedSha) {
        throw new Error(`Off-host sink checksum mismatch after write to ${destPath}`);
      }

      // Enforce rolling retention per sink without ever removing the newly shipped archive.
      const pruned = [];
      const maxArchives = Number.isInteger(sink.maxArchives) && sink.maxArchives >= 1 ? sink.maxArchives : null;
      const maxAgeDays = Number.isFinite(sink.maxAgeDays) && sink.maxAgeDays > 0 ? sink.maxAgeDays : null;
      const files = readdirSync(absDir)
        .filter(f => f.endsWith('.apbk'))
        .map(f => {
          const full = join(absDir, f);
          let mtimeMs = 0;
          try { mtimeMs = statSync(full).mtimeMs; } catch {}
          return { name: f, full, mtimeMs };
        })
        .sort((a, b) => b.name.localeCompare(a.name)); // Newest archiveId timestamp first

      const ageCutoffMs = maxAgeDays !== null ? nowMs - (maxAgeDays * 86_400_000) : null;
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        if (f.name === fileName) continue;
        const overCount = maxArchives !== null && i >= maxArchives;
        const overAge = ageCutoffMs !== null && f.mtimeMs > 0 && f.mtimeMs < ageCutoffMs;
        if (overCount || overAge) {
          try {
            rmSync(f.full, { force: true });
            pruned.push(f.name);
          } catch {}
        }
      }
      results.push({ kind, destination: destPath, sha256: verifiedSha, bytes: envelope.length, pruned });
    } else if (kind === 'object-store' || kind === 'custom') {
      if (typeof sink.uploadFn !== 'function') {
        throw new Error(`Backup sink (${kind}) requires an uploadFn({ archiveId, fileName, envelope, sha256, createdAt })`);
      }
      const receipt = await sink.uploadFn({
        archiveId: safeId,
        fileName: `${safeId}.apbk`,
        envelope,
        sha256: expectedSha,
        createdAt,
      });
      results.push({ kind, sha256: expectedSha, bytes: envelope.length, receipt: receipt ?? { uploaded: true } });
    } else {
      throw new Error(`Unsupported backup sink kind: "${kind}"`);
    }
  }
  return results;
}

function assertCleanTargetDir(targetDir, { allowOverwrite = false } = {}) {
  const abs = resolve(targetDir);
  if (!existsSync(abs)) {
    ensurePrivateDir(abs);
    return abs;
  }
  const entries = readdirSync(abs);
  if (entries.length > 0 && !allowOverwrite) {
    throw new Error(
      `Refusing to restore into non-empty target directory "${abs}" without allowOverwrite: true`,
    );
  }
  return abs;
}

function verifyRestoredBundleChecksums(bundle) {
  if (!bundle || typeof bundle !== 'object' || !bundle.manifest || !bundle.payloads) {
    throw new Error('Malformed backup archive bundle: missing manifest or payloads');
  }
  const { manifest, payloads } = bundle;
  if (manifest.schemaVersion > BACKUP_MANIFEST_SCHEMA_VERSION) {
    throw new Error(`Unsupported backup manifest schemaVersion ${manifest.schemaVersion}`);
  }
  if (manifest.tier1) {
    if (typeof payloads.tier1B64 !== 'string') throw new Error('Backup missing Tier 1 payload bytes');
    const b = Buffer.from(payloads.tier1B64, 'base64');
    if (b.length !== manifest.tier1.sizeBytes || sha256Hex(b) !== manifest.tier1.sha256) {
      throw new Error('Tier 1 backup payload checksum verification failed');
    }
  }
  if (manifest.tier2?.included) {
    const blobMap = payloads.tier2BlobsB64 || {};
    for (const obj of (manifest.tier2.objects || [])) {
      if (!SHA256_RE.test(obj.sha256)) throw new Error(`Invalid Tier 2 object hash in manifest: ${obj.sha256}`);
      if (typeof blobMap[obj.sha256] !== 'string') {
        throw new Error(`Missing Tier 2 artifact bytes in backup archive for ${obj.sha256}`);
      }
      const b = Buffer.from(blobMap[obj.sha256], 'base64');
      if (b.length !== obj.sizeBytes || sha256Hex(b) !== obj.sha256) {
        throw new Error(`Tier 2 artifact checksum mismatch before restore activation for ${obj.sha256}`);
      }
    }
  }
  if (manifest.tier3?.included && !manifest.tier3.empty) {
    if (typeof payloads.tier3BundleB64 !== 'string') throw new Error('Backup missing Tier 3 Working Wiki bundle bytes');
    const b = Buffer.from(payloads.tier3BundleB64, 'base64');
    if (b.length !== manifest.tier3.sizeBytes || sha256Hex(b) !== manifest.tier3.bundleSha256) {
      throw new Error('Tier 3 Working Wiki bundle checksum verification failed');
    }
  }
  if (manifest.sessionLogging?.included) {
    if (typeof payloads.sessionLogSqliteB64 !== 'string') throw new Error('Backup missing Session Logging catalog bytes');
    const b = Buffer.from(payloads.sessionLogSqliteB64, 'base64');
    if (b.length !== manifest.sessionLogging.sizeBytes || sha256Hex(b) !== manifest.sessionLogging.sha256) {
      throw new Error('Session Logging catalog checksum verification failed');
    }
  }
  return true;
}

function enforceSessionLogDeletionPolicy(sqlitePath, { manifestSessionLog, nowMs }) {
  const db = new DatabaseSync(sqlitePath);
  const retentionDays = manifestSessionLog.retentionDays || 90;
  const retentionCutoffIso = new Date(nowMs - (retentionDays * 86_400_000)).toISOString();
  const hasTable = (name) => Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
  let purgedExpired = 0;
  let purgedTombstoned = 0;

  try {
    db.exec('BEGIN IMMEDIATE');
    if (hasTable('events')) {
      // Never resurrect expired records past configured retention, per-scope watermarks, or tombstones!
      const expRes = db.prepare('DELETE FROM events WHERE ts < ?').run(retentionCutoffIso);
      purgedExpired += Number(expRes.changes || 0);
      if (hasTable('retention_watermarks')) {
        const wmRows = db.prepare('SELECT scope_key, expired_before_ts, budget_evicted_through_ts FROM retention_watermarks').all();
        for (const wm of wmRows) {
          if (typeof wm.expired_before_ts === 'string' && wm.expired_before_ts) {
            const r = db.prepare('DELETE FROM events WHERE scope_key = ? AND ts < ?').run(wm.scope_key, wm.expired_before_ts);
            purgedExpired += Number(r.changes || 0);
          }
          if (typeof wm.budget_evicted_through_ts === 'string' && wm.budget_evicted_through_ts) {
            const r = db.prepare('DELETE FROM events WHERE scope_key = ? AND ts <= ?').run(wm.scope_key, wm.budget_evicted_through_ts);
            purgedExpired += Number(r.changes || 0);
          }
        }
      }
      if (hasTable('tombstones')) {
        const tombRes = db.prepare(`
          DELETE FROM events WHERE EXISTS (
            SELECT 1 FROM tombstones t
            WHERE t.scope_key = events.scope_key AND t.session_id = events.session_id
          )
        `).run();
        purgedTombstoned += Number(tombRes.changes || 0);
      }
      if (hasTable('sessions')) {
        db.prepare(`
          DELETE FROM sessions WHERE NOT EXISTS (
            SELECT 1 FROM events e WHERE e.scope_key = sessions.scope_key AND e.session_id = sessions.session_id
          )
        `).run();
      }
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  } finally {
    db.close();
  }
  return { purgedExpired, purgedTombstoned, retentionCutoffIso };
}

/**
 * Restores a whole-system encrypted backup archive onto a fresh host (`gantry gateway restore <archive>`):
 * - Independently resolves Vault backup key, decrypts, and checksum-verifies ALL tiers BEFORE activation.
 * - Allocates a fresh non-reused `authorityIncarnation` strictly outside the restored counter space.
 * - Restores Tier 1, Tier 2 CAS, Tier 3 local bare Working Wiki, and Session Logging (enforcing
 *   retention/tombstone policy so deleted/expired records are never resurrected).
 * - Boots Gateway immediately interactive & repairable while pausing ONLY unattended background
 *   autonomy (restored mutating Routines & queued unattended Autopilot dispatches) behind a visible
 *   Recovery banner / Steering Card with explicit RPO and skip-missed-ticks default.
 */
export async function restoreWholeSystemBackup({
  archivePath = null,
  archiveBuffer = null,
  targetDir,
  backupKey = null,
  resolveBackupKey = null,
  pgRestoreFn = null,
  authorityFloor = 0,
  allowOverwrite = false,
  coalesceMissedTicks = false,
  nowMs = Date.now(),
} = {}) {
  if (!targetDir || typeof targetDir !== 'string') {
    throw new Error('restoreWholeSystemBackup requires targetDir');
  }
  const envelopeBuf = Buffer.isBuffer(archiveBuffer)
    ? archiveBuffer
    : (archivePath ? readFileSync(resolve(archivePath)) : null);
  if (!envelopeBuf) {
    throw new Error('restoreWholeSystemBackup requires archivePath or archiveBuffer');
  }

  // 1. Decrypt, authenticate, and verify EVERY tier checksum BEFORE touching targetDir!
  const { header, bundle } = await decryptBackupEnvelope(envelopeBuf, { backupKey, resolveBackupKey });
  verifyRestoredBundleChecksums(bundle);

  const absTarget = assertCleanTargetDir(targetDir, { allowOverwrite });
  const { manifest, payloads } = bundle;
  const restoredAt = new Date(nowMs).toISOString();
  const backupTsMs = Date.parse(manifest.createdAt);
  const rpoMs = Number.isFinite(backupTsMs) ? Math.max(0, nowMs - backupTsMs) : null;

  // Fresh non-reused authorityIncarnation strictly outside the restored counter space!
  const restoredIncarnation = Number.isInteger(manifest.authorityIncarnation) ? manifest.authorityIncarnation : 1;
  const freshAuthorityIncarnation = Math.max(restoredIncarnation + AUTHORITY_INC_GAP, Math.floor(authorityFloor) + 1);
  const recoveryEpochId = `rec-${randomUUID()}`;

  const restoredPaths = {
    targetDir: absTarget,
    tier1Path: null,
    artifactStoreDir: null,
    wikiRepoDir: null,
    sessionLogDbPath: null,
    recoveryStatePath: null,
  };

  // Collect restored unattended routines, queued autopilot tasks, open PRs, and disk assets to pause & reconcile.
  const pausedRoutines = [];
  const pausedAutopilotItems = [];
  const openExternalRefs = [];
  const trackedDiskAssets = [];

  // 2. Restore Tier 1 control-plane state & invalidate stale leases/attachments while pausing unattended autonomy.
  if (manifest.tier1) {
    const t1Bytes = Buffer.from(payloads.tier1B64, 'base64');
    if (manifest.tier1.backendKind === 'json') {
      const stateObj = JSON.parse(t1Bytes.toString('utf8'));
      stateObj.authorityIncarnation = freshAuthorityIncarnation;
      stateObj.recoveryEpochId = recoveryEpochId;
      stateObj.restoredFromArchiveId = manifest.archiveId;
      // Invalidate stale active attachments/leases from the prior Gateway instance.
      if (Array.isArray(stateObj.attachments)) {
        for (const att of stateObj.attachments) {
          if (att && (att.status === 'attached' || att.status === 'pending')) {
            att.status = 'detached';
            att.detachedReason = 'restored-fresh-incarnation';
          }
        }
      }
      if (Array.isArray(stateObj.venues)) {
        for (const v of stateObj.venues) {
          if (v && v.lease) v.lease = null;
        }
      }
      // Pause restored unattended mutating routines & skip missed wall-clock ticks by default.
      if (Array.isArray(stateObj.routines)) {
        for (const rt of stateObj.routines) {
          if (!rt) continue;
          const missedTicks = Array.isArray(rt.scheduledTicks)
            ? rt.scheduledTicks.filter(t => Date.parse(t.dueAt) <= nowMs && t.status === 'pending')
            : [];
          const skippedTickIds = [];
          if (!coalesceMissedTicks) {
            for (const tk of missedTicks) {
              tk.status = 'skipped-on-recovery';
              skippedTickIds.push(tk.occurrenceId || tk.dueAt);
            }
          }
          if (rt.mutating !== false && rt.enabled !== false) {
            rt.pausedForRecovery = true;
            pausedRoutines.push({
              routineId: rt.routineId || rt.id || 'routine',
              name: rt.name || rt.routineId || 'routine',
              mutating: true,
              skippedMissedTicks: skippedTickIds,
              coalesced: Boolean(coalesceMissedTicks && missedTicks.length > 0),
              logicalOccurrenceSpacePreserved: true,
            });
          }
        }
      }
      // Pause queued unattended Autopilot dispatches.
      if (Array.isArray(stateObj.tasks)) {
        for (const t of stateObj.tasks) {
          if (t && t.autopilot === true && (t.status === 'queued' || t.status === 'running')) {
            t.status = 'paused-for-recovery';
            pausedAutopilotItems.push({
              taskId: t.taskId || t.id,
              title: t.title || t.taskId || 'autopilot-task',
              repo: t.repo || null,
              prNumber: t.prNumber ?? null,
              targetRef: t.targetRef || null,
            });
          }
          if (t && t.repo && Number.isInteger(t.prNumber)) {
            openExternalRefs.push({
              itemId: t.taskId || t.id || `pr-${t.repo}#${t.prNumber}`,
              kind: 'pr',
              repo: t.repo,
              prNumber: t.prNumber,
              expectedHeadSha: t.expectedHeadSha || null,
              status: 'pending-reconciliation',
            });
          }
        }
      }
      if (Array.isArray(stateObj.assets)) {
        for (const a of stateObj.assets) {
          if (a && a.machineId && a.path) {
            trackedDiskAssets.push({
              assetId: a.assetId || `${a.machineId}:${a.path}`,
              machineId: a.machineId,
              path: a.path,
              branch: a.branch || null,
              headSha: a.headSha || null,
              status: 'pending-reconciliation',
            });
          }
        }
      }
      const tier1Out = join(absTarget, 'gateway-state.json');
      writeFilePrivateAtomic(tier1Out, JSON.stringify(stateObj, null, 2));
      restoredPaths.tier1Path = tier1Out;
    } else if (manifest.tier1.backendKind === 'sqlite') {
      const tier1Out = join(absTarget, 'gateway-state.sqlite');
      writeFilePrivateAtomic(tier1Out, t1Bytes);
      restoredPaths.tier1Path = tier1Out;
    } else if (manifest.tier1.backendKind === 'postgres') {
      if (typeof pgRestoreFn !== 'function') {
        throw new Error('Restoring a PostgreSQL Tier 1 backup requires pgRestoreFn(dumpBuffer, { freshAuthorityIncarnation })');
      }
      await pgRestoreFn(t1Bytes, { freshAuthorityIncarnation, recoveryEpochId });
      restoredPaths.tier1Path = 'postgres://restored';
    }
  }

  // 3. Restore Tier 2 non-regenerable CAS artifacts with strict checksum verification.
  let tier2RestoredCount = 0;
  if (manifest.tier2?.included) {
    const artDir = join(absTarget, 'artifacts');
    ensurePrivateDir(artDir);
    const store = openArtifactStore(artDir, { nowMs: () => nowMs });
    try {
      const blobMap = payloads.tier2BlobsB64 || {};
      const refsByHash = new Map();
      for (const r of (manifest.tier2.refs || [])) {
        if (!refsByHash.has(r.sha256)) refsByHash.set(r.sha256, []);
        refsByHash.get(r.sha256).push(r);
      }
      for (const obj of (manifest.tier2.objects || [])) {
        const data = Buffer.from(blobMap[obj.sha256], 'base64');
        const refs = refsByHash.get(obj.sha256) || [{ scopeKey: 'default', mediaType: 'application/octet-stream', retentionClass: 'non-regenerable', expiresAt: null }];
        for (const r of refs) {
          const ttlSec = r.expiresAt ? Math.max(1, Math.floor((Date.parse(r.expiresAt) - nowMs) / 1000)) : null;
          const putRes = store.put(data, {
            scopeKey: r.scopeKey || 'default',
            mediaType: r.mediaType || 'application/octet-stream',
            retentionClass: 'non-regenerable',
            ttlSec,
          });
          if (putRes.sha256 !== obj.sha256) {
            throw new Error(`Restored Tier 2 artifact hash mismatch for ${obj.sha256}`);
          }
        }
        tier2RestoredCount++;
      }
    } finally {
      store.close();
    }
    restoredPaths.artifactStoreDir = artDir;
  }

  // 4. Restore Tier 3 local-only bare Working Wiki from verified git bundle (zero remotes!).
  let tier3RestoredHead = null;
  if (manifest.tier3?.included) {
    const wikiDir = join(absTarget, 'working-wiki.git');
    ensurePrivateDir(wikiDir);
    const wiki = openWorkingWiki(wikiDir);
    if (!manifest.tier3.empty && payloads.tier3BundleB64) {
      const stageDir = mkdtempSync(join(absTarget, '.restore-wiki-'));
      try {
        const bundleFile = join(stageDir, 'wiki.bundle');
        writeFilePrivateAtomic(bundleFile, Buffer.from(payloads.tier3BundleB64, 'base64'));
        runGit(['bundle', 'verify', bundleFile], { cwd: wikiDir });
        const headsOut = runGit(['bundle', 'list-heads', bundleFile], { cwd: wikiDir }).stdout.trim();
        const firstLine = headsOut.split(/\r?\n/u)[0] || '';
        const [bundleOid, bundleRef] = firstLine.trim().split(/\s+/u);
        if (bundleOid !== manifest.tier3.headOid) {
          throw new Error(`Restored Working Wiki bundle head mismatch: expected ${manifest.tier3.headOid}, got ${bundleOid}`);
        }
        const targetBranch = manifest.tier3.branch || 'refs/heads/main';
        runGit(['fetch', '--no-tags', bundleFile, `${bundleRef}:${targetBranch}`], { cwd: wikiDir });
        runGit(['symbolic-ref', 'HEAD', targetBranch], { cwd: wikiDir });
        wiki.assertLocalOnlyNoRemotes();
        tier3RestoredHead = wiki.headOid();
        if (tier3RestoredHead !== manifest.tier3.headOid) {
          throw new Error(`Restored Working Wiki HEAD ${tier3RestoredHead} != manifest ${manifest.tier3.headOid}`);
        }
      } finally {
        try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
      }
    }
    restoredPaths.wikiRepoDir = wikiDir;
  }

  // 5. Restore Session Logging SQLite catalog and enforce retention & deletion tombstones immediately.
  let sessionLogPolicyResult = null;
  if (manifest.sessionLogging?.included) {
    const slOut = join(absTarget, 'session-logging.sqlite');
    writeFilePrivateAtomic(slOut, Buffer.from(payloads.sessionLogSqliteB64, 'base64'));
    sessionLogPolicyResult = enforceSessionLogDeletionPolicy(slOut, {
      manifestSessionLog: manifest.sessionLogging,
      nowMs,
    });
    restoredPaths.sessionLogDbPath = slOut;
  }

  // 6. Write durable Safe-Start Recovery Banner / Steering Card state.
  const recoveryState = {
    schemaVersion: RECOVERY_STATE_SCHEMA_VERSION,
    mode: 'safe-start-recovery',
    recoveryEpochId,
    archiveId: manifest.archiveId,
    keyId: header.keyId,
    backupCreatedAt: manifest.createdAt,
    restoredAt,
    rpoMs,
    rpoHuman: formatRpoHuman(rpoMs),
    restoredAuthorityIncarnation: restoredIncarnation,
    freshAuthorityIncarnation,
    interactiveReady: true,
    unattendedAutonomyPaused: true,
    priorGatewayStoppedOrFenced: false,
    priorIncarnationGrantsRevoked: false,
    missedRoutineTicksPolicy: coalesceMissedTicks ? 'bounded-coalesce' : 'skip-by-default',
    reconciliationCompleted: false,
    pausedRoutines,
    pausedAutopilotItems,
    externalRefs: openExternalRefs,
    diskAssets: trackedDiskAssets,
    triageDeltas: [],
    operatorOverrides: [],
    tier2RestoredCount,
    tier3RestoredHead,
    sessionLogPolicyResult,
    steeringCard: {
      title: `Safe-Start Recovery Active (RPO: ${formatRpoHuman(rpoMs)})`,
      status: 'awaiting-reconciliation',
      interactiveAvailable: ['inbox', 'forum', 'cli', 'diagnostics', 'operator-repair-agents'],
      pausedBackgroundScopes: ['mutating-routines', 'unattended-autopilot'],
      summary: `Restored archive ${manifest.archiveId} under fresh authorityIncarnation=${freshAuthorityIncarnation}. Interactive sessions and repair agents are live; unattended autonomy remains paused until prior-Gateway fencing and host/forge reconciliation complete.`,
    },
  };
  const recoveryPath = join(absTarget, 'recovery-state.json');
  writeFilePrivateAtomic(recoveryPath, JSON.stringify(recoveryState, null, 2));
  restoredPaths.recoveryStatePath = recoveryPath;

  return {
    restored: true,
    paths: restoredPaths,
    recoveryState,
  };
}

/**
 * Reconciles a safe-start restored Gateway against live host disk state and live forge PR state:
 * - Already-merged / closed PRs are marked `skipped-already-merged` (never replayed!).
 * - Unknown post-backup disk assets or divergent commits/branches are flagged in `triageDeltas`
 *   for explicit operator/agent triage (never silently deleted or blindly overwritten!).
 * - Persists updated `recovery-state.json` cleanly.
 */
export async function reconcileRestoredGateway({
  recoveryStatePath,
  probeHostDisk = null,
  probeForgeState = null,
  verifyPriorGatewayFenced = null,
  nowMs = Date.now(),
} = {}) {
  const absPath = resolve(recoveryStatePath);
  const state = JSON.parse(readFileSync(absPath, 'utf8'));
  const deltas = [];
  const reconciledAt = new Date(nowMs).toISOString();

  // 1. Confirm whether any prior Gateway instance is stopped or fenced (with prior-incarnation grants revoked).
  if (typeof verifyPriorGatewayFenced === 'function') {
    const verdict = await verifyPriorGatewayFenced({
      restoredAuthorityIncarnation: state.restoredAuthorityIncarnation,
      freshAuthorityIncarnation: state.freshAuthorityIncarnation,
    });
    state.priorGatewayStoppedOrFenced = Boolean(verdict?.stoppedOrFenced);
    state.priorIncarnationGrantsRevoked = Boolean(verdict?.grantsRevoked ?? verdict?.stoppedOrFenced);
  }

  // 2. Reconcile restored forge PR references against live forge state.
  if (typeof probeForgeState === 'function') {
    for (const ref of (state.externalRefs || [])) {
      const live = await probeForgeState({ repo: ref.repo, prNumber: ref.prNumber });
      if (!live) {
        ref.status = 'ambiguous-delta';
        deltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          kind: 'forge-unreachable',
          itemId: ref.itemId,
          detail: `Live forge state unavailable for ${ref.repo}#${ref.prNumber}`,
        });
      } else if (live.state === 'merged' || live.merged === true) {
        ref.status = 'skipped-already-merged';
        ref.liveState = 'merged';
      } else if (live.state === 'closed') {
        ref.status = 'skipped-closed';
        ref.liveState = 'closed';
      } else if (ref.expectedHeadSha && live.headSha && live.headSha !== ref.expectedHeadSha) {
        ref.status = 'ambiguous-delta';
        ref.liveHeadSha = live.headSha;
        deltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          kind: 'forge-head-diverged',
          itemId: ref.itemId,
          detail: `PR ${ref.repo}#${ref.prNumber} head advanced post-backup (${ref.expectedHeadSha} -> ${live.headSha})`,
        });
      } else {
        ref.status = 'reconciled-clean';
        ref.liveState = live.state || 'open';
      }
    }
  }

  // 3. Reconcile restored machine disk worktrees/assets against live host probes.
  if (typeof probeHostDisk === 'function') {
    const liveAssets = await probeHostDisk({ trackedAssets: state.diskAssets || [] });
    const liveByKey = new Map();
    for (const la of (liveAssets || [])) {
      if (!la || !la.machineId || !la.path) continue;
      liveByKey.set(`${String(la.machineId).toLowerCase()}:${String(la.path).replaceAll('\\', '/').toLowerCase()}`, la);
    }
    const trackedKeys = new Set();
    for (const asset of (state.diskAssets || [])) {
      const k = `${String(asset.machineId).toLowerCase()}:${String(asset.path).replaceAll('\\', '/').toLowerCase()}`;
      trackedKeys.add(k);
      const live = liveByKey.get(k);
      if (!live) {
        asset.status = 'missing-on-disk';
        deltas.push({
          deltaId: `disk-missing:${k}`,
          kind: 'disk-asset-missing',
          itemId: asset.assetId,
          detail: `Restored worktree/asset missing on ${asset.machineId}: ${asset.path}`,
        });
      } else if ((asset.headSha && live.headSha && live.headSha !== asset.headSha) || live.dirty === true) {
        asset.status = 'diverged-on-disk';
        deltas.push({
          deltaId: `disk-diverged:${k}`,
          kind: 'disk-asset-diverged',
          itemId: asset.assetId,
          detail: `Worktree on ${asset.machineId} diverged post-backup (${asset.path})`,
        });
      } else {
        asset.status = 'reconciled-clean';
      }
    }
    // Flag unknown post-backup assets for operator/agent triage (NEVER silently delete!).
    for (const [k, live] of liveByKey.entries()) {
      if (!trackedKeys.has(k)) {
        deltas.push({
          deltaId: `disk-unknown:${k}`,
          kind: 'unknown-post-backup-asset',
          machineId: live.machineId,
          path: live.path,
          detail: `Unknown post-backup asset discovered on ${live.machineId}: ${live.path} (retained untouched for triage)`,
        });
      }
    }
  }

  state.triageDeltas = deltas;
  state.reconciliationCompleted = true;
  state.reconciledAt = reconciledAt;
  state.steeringCard = {
    ...(state.steeringCard || {}),
    status: deltas.length === 0 && state.priorGatewayStoppedOrFenced ? 'ready-to-resume' : 'needs-triage',
    unresolvedDeltas: deltas.length,
  };

  writeFilePrivateAtomic(absPath, JSON.stringify(state, null, 2));
  return {
    reconciled: true,
    priorGatewayStoppedOrFenced: state.priorGatewayStoppedOrFenced,
    unresolvedDeltas: deltas,
    recoveryState: state,
  };
}

/**
 * Safe resume gate for unattended background autonomy after a safe-start restore:
 * Refuses one-click resume until prior Gateway stopping/fencing AND host/forge reconciliation
 * have completed with zero unresolved deltas (except explicitly operator-overridden deltaIds).
 */
export function resumeRestoredAutonomy({
  recoveryStatePath,
  operatorOverrides = [],
  nowMs = Date.now(),
} = {}) {
  const absPath = resolve(recoveryStatePath);
  const state = JSON.parse(readFileSync(absPath, 'utf8'));
  const overrideSet = new Set(Array.isArray(operatorOverrides) ? operatorOverrides.map(String) : []);

  if (!state.priorGatewayStoppedOrFenced || !state.priorIncarnationGrantsRevoked) {
    throw new Error(
      'Cannot resume unattended autonomy: prior Gateway instance is not confirmed stopped/fenced with prior-incarnation grants revoked',
    );
  }
  if (!state.reconciliationCompleted) {
    throw new Error('Cannot resume unattended autonomy: host disk and forge PR reconciliation has not completed');
  }

  const remainingDeltas = (state.triageDeltas || []).filter(d => !overrideSet.has(d.deltaId));
  if (remainingDeltas.length > 0) {
    throw new Error(
      `Cannot resume unattended autonomy: ${remainingDeltas.length} unresolved post-backup delta(s) require triage or explicit operatorOverrides (${remainingDeltas.map(d => d.deltaId).join(', ')})`,
    );
  }

  state.unattendedAutonomyPaused = false;
  state.mode = 'active';
  state.resumedAt = new Date(nowMs).toISOString();
  state.operatorOverrides = [...new Set([...(state.operatorOverrides || []), ...overrideSet])];
  state.steeringCard = {
    ...(state.steeringCard || {}),
    status: 'resumed',
    resumedAt: state.resumedAt,
  };
  writeFilePrivateAtomic(absPath, JSON.stringify(state, null, 2));
  return {
    resumed: true,
    authorityIncarnation: state.freshAuthorityIncarnation,
    resumedAt: state.resumedAt,
    overriddenDeltas: state.operatorOverrides,
    recoveryState: state,
  };
}
