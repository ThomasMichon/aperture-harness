import { spawnSync } from 'node:child_process';
import {
  AUTHORITY_STORES, findAuthorityRecoveryState, gatewayAuthorityStorePaths, hasSupportedRecoverySchema,
  isAuthorityStoreFilename, RECOVERY_STATE_SCHEMA_VERSION, resolveAgentQueueStorePath,
} from './authority-store-paths.mjs';
import { AUTHORITY_RESTORE_GUARD_FILENAME, holdAuthorityRestoreGuard } from './authority-restore-guard.mjs';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';
import { rename } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, randomInt, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, copyFileSync, createReadStream, existsSync, fsyncSync, linkSync, mkdirSync, mkdtempSync,
  lstatSync, openSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { gunzipSync, gzipSync } from 'node:zlib';
import { AGENDA_SCHEMA_VERSION, snapshotAgendaFile, validateAgendaAssignments } from './agenda-scheduler.mjs';
import { DEFAULT_MAX_OBJECT_BYTES, DEFAULT_STORE_BUDGET_BYTES, openArtifactStore } from './artifact-store.mjs';
import { openWorkingWiki } from './working-wiki.mjs';
import { assertSafeDatabasePaths, FORUM_STORE_SCHEMA_VERSION, secureWindowsDatabasePaths, snapshotForumDatabase, snapshotSqliteDatabase } from './forum-store.mjs';
import { AGENT_QUEUE_SCHEMA_VERSION, prepareRestoredAgentQueueDatabase, snapshotAgentQueueDatabase } from './agent-queues.mjs';
import { FORGE_SCHEMA_VERSION } from './forge-normalize.mjs';
import { openRoutinesAndInboxStore, snapshotRoutinesDatabase } from './routines-and-inbox.mjs';
import { ROUTING_INTAKE_SCHEMA_VERSION, snapshotRoutingIntakeDatabase } from './routing-intake.mjs';
import { openComputeSnapshotSource, snapshotComputeConnection, validateComputeSnapshot } from './compute-snapshot.mjs';
import { advanceQueueAwareRevision } from './state-ahp.mjs';
import { acquireGatewayFileLock, assertNoInterruptedRestore, resumeGuardPath } from './state-store.mjs';
import { isInteractiveRecoveryTask, readTaskDispatch } from './state-work.mjs';
import { openSessionLogCatalog } from '../session-logging/catalog.mjs';
import { acknowledgeBatchReceipt, assertSafeMetadataId } from '../session-logging/ingest.mjs';
import {
  decodePackedIndex, describeSource, encodePackedIndex, fileSource, MAX_PACKED_BYTES,
  readExact, readSource, visitSource, writeAll, writeSource, writeSourceAsync,
} from './backup-stream.mjs';

let cachedDatabaseSync = null;
async function getDatabaseSync() {
  if (!cachedDatabaseSync) {
    ({ DatabaseSync: cachedDatabaseSync } = await import('node:sqlite'));
  }
  return cachedDatabaseSync;
}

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
const AUTHORITY_BACKUP_MANIFEST_VERSION = 2;
export const BACKUP_MANIFEST_SCHEMA_VERSION = 3;

export function selectBackupManifestVersion({ agentQueues, authorityStores } = {}) {
  if (agentQueues) return BACKUP_MANIFEST_SCHEMA_VERSION;
  return authorityStores ? AUTHORITY_BACKUP_MANIFEST_VERSION : 1;
}
export { RECOVERY_STATE_SCHEMA_VERSION };

const ARCHIVE_MAGIC = Buffer.from('APBK\x01', 'binary');
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const SAFE_ARCHIVE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const SHA256_RE = /^[0-9a-f]{64}$/u;
const MAX_ARCHIVE_HEADER_BYTES = 64 * 1024;
const MAX_ARCHIVE_PAYLOAD_BYTES = 512 * 1024 * 1024;
const PACKED_VERSION = 2;
const PACKED_HEADER_BYTES = 4096;
const AUTHORITY_INC_GAP = 1000;
const positiveDays = value => Number.isFinite(value) && value > 0;

function assertSafeArchiveId(val) {
  if (typeof val !== 'string' || !SAFE_ARCHIVE_ID_RE.test(val) || val.includes('..')) {
    throw new Error(`Invalid archiveId "${String(val)}": expected filename-safe identifier without path separators or ".."`);
  }
  return val;
}

function assertValidKeyId(keyId) {
  if (typeof keyId !== 'string' || !SAFE_ID_RE.test(keyId)) {
    throw new Error(`Invalid backup keyId: "${String(keyId)}"`);
  }
  return keyId;
}

function applyMissedTickPolicy(routine, { nowMs, coalesceMissedTicks = false, maxCoalescedTicks = 1 } = {}) {
  const boundedKeep = Number.isInteger(maxCoalescedTicks) && maxCoalescedTicks >= 1 ? maxCoalescedTicks : 1;
  const missedTicks = Array.isArray(routine?.scheduledTicks)
    ? routine.scheduledTicks
      .filter(t => t && Date.parse(t.dueAt) <= nowMs && t.status === 'pending')
      .sort((a, b) => Date.parse(a.dueAt) - Date.parse(b.dueAt))
    : [];
  const skippedTickIds = [];
  let retainedCoalescedTicks = [];
  let changed = false;
  if (!coalesceMissedTicks) {
    for (const tk of missedTicks) {
      tk.status = 'skipped-on-recovery';
      skippedTickIds.push(tk.occurrenceId || tk.dueAt);
      changed = true;
    }
  } else if (missedTicks.length > boundedKeep) {
    const toSkip = missedTicks.slice(0, missedTicks.length - boundedKeep);
    retainedCoalescedTicks = missedTicks.slice(missedTicks.length - boundedKeep).map(tk => tk.occurrenceId || tk.dueAt);
    for (const tk of toSkip) {
      tk.status = 'skipped-on-recovery';
      skippedTickIds.push(tk.occurrenceId || tk.dueAt);
      changed = true;
    }
  } else {
    retainedCoalescedTicks = missedTicks.map(tk => tk.occurrenceId || tk.dueAt);
  }
  return { missedTicks, skippedTickIds, retainedCoalescedTicks, changed };
}

function iterateCollection(collection) {
  if (Array.isArray(collection)) return collection.filter(v => v && typeof v === 'object');
  if (collection && typeof collection === 'object') {
    return Object.values(collection).filter(v => v && typeof v === 'object');
  }

  return [];
}

function recoverTask(task, taskId, pausedAutopilotItems, openExternalRefs) {
  const { repo, prNumber, targetRef, expectedHeadSha } = readTaskDispatch(task);
  const alreadyPaused = task.status === 'paused-for-recovery';
  const runnable = alreadyPaused || ['queued', 'running', 'claimed', 'waiting'].includes(task.status);
  let changed = Boolean(task.lease || task.claim);
  if (task.lease) task.lease = null;
  if (task.claim) task.claim = null;
  if (alreadyPaused || (!isInteractiveRecoveryTask(task) && runnable)) {
    if (!alreadyPaused) {
      task.status = 'paused-for-recovery';
      changed = true;
    }
    pausedAutopilotItems.push({ taskId, title: task.title || taskId, repo, prNumber, targetRef });
  }
  if (runnable && repo && prNumber !== null) {
    openExternalRefs.push({ itemId: taskId, kind: 'pr', repo, prNumber, expectedHeadSha, status: 'pending-reconciliation' });
  }
  return changed;
}

function canonicalAssetPathKey(machineId, rawPath) {
  // Preserve exact machineId case (matching Gateway state-store.mjs case-sensitive machine IDs).
  const safeMachine = String(machineId || '').trim();
  const normPath = String(rawPath || '').trim().replaceAll('\\', '/').replace(/\/+$/u, '') || '/';
  // Lowercase ONLY Windows drive-letter or UNC paths; preserve exact case on POSIX filesystems!
  const isWin = /^[A-Za-z]:\//u.test(normPath) || normPath.startsWith('//');
  return `${safeMachine}:${isWin ? normPath.toLowerCase() : normPath}`;
}

async function allocateDurableIncarnation({
  authorityCounterPath = null,
  allocateAuthorityIncarnation = null,
  restoredIncarnation = 1,
  tier1Incarnation = 1,
  authorityFloor = 0,
} = {}) {
  const readCounter = () => {
    if (!authorityCounterPath || !existsSync(authorityCounterPath)) return null;
    const absCounter = authorityCounterPath;
    let doc;
    try {
      doc = JSON.parse(readFileSync(absCounter, 'utf8').replace(/^\uFEFF/u, ''));
    } catch (err) {
      throw new Error(`Authority counter file "${absCounter}" is unreadable or corrupt (repair before restore): ${err?.message || err}`);
    }
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !Number.isSafeInteger(doc.lastAuthorityIncarnation) || doc.lastAuthorityIncarnation < 0) {
      throw new Error(`Authority counter file "${absCounter}" contains invalid lastAuthorityIncarnation (repair before restore)`);
    }
    if (doc.schemaVersion !== undefined && (!Number.isInteger(doc.schemaVersion) || doc.schemaVersion < 1 || doc.schemaVersion > 1)) {
      throw new Error(`Authority counter file "${absCounter}" uses unsupported schemaVersion ${String(doc.schemaVersion)} (supported <= 1)`);
    }
    return doc;
  };
  const baseFloor = Math.max(
    Number.isInteger(restoredIncarnation) ? restoredIncarnation : 1,
    Number.isInteger(tier1Incarnation) ? tier1Incarnation : 1,
    Number.isFinite(authorityFloor) ? Math.floor(authorityFloor) : 0,
  );
  const runCounterAllocation = async (lock) => {
    const existingDoc = readCounter();
    const persistedCounter = existingDoc?.lastAuthorityIncarnation ?? 0;
    const minAllowed = Math.max(persistedCounter + 1, baseFloor + AUTHORITY_INC_GAP);
    let next;
    if (typeof allocateAuthorityIncarnation === 'function') {
      const allocated = await allocateAuthorityIncarnation({
        restoredIncarnation,
        tier1Incarnation,
        authorityFloor,
        persistedCounter,
        minAllowed,
      });
      if (!Number.isSafeInteger(allocated) || allocated < minAllowed) {
        throw new Error(`External authority allocator returned invalid incarnation ${String(allocated)} (must be integer >= ${minAllowed})`);
      }
      next = allocated;
    } else {
      // Add high-entropy positive jump so independent fresh hosts restoring the same archive never collide
      // on a fixed deterministic offset, while remaining strictly monotonic above local persisted counters.
      const jump = randomInt(1, 1_000_000_000);
      next = persistedCounter >= baseFloor + AUTHORITY_INC_GAP
        ? persistedCounter + 1 + randomInt(0, 1000)
        : baseFloor + AUTHORITY_INC_GAP + jump;
    }
    if (!Number.isSafeInteger(next)) throw new Error('Authority incarnation counter exhausted');
    if (authorityCounterPath) {
      lock.assertOwnership();
      writeFilePrivateAtomic(authorityCounterPath, JSON.stringify({
        ...(existingDoc || {}),
        schemaVersion: existingDoc?.schemaVersion ?? 1,
        lastAuthorityIncarnation: next,
        updatedAt: new Date().toISOString(),
      }, null, 2));
      syncDirectory(dirname(authorityCounterPath));
    }
    return next;
  };
  if (!authorityCounterPath) return await runCounterAllocation();
  // Serialize read/allocate/persist across concurrent restores sharing the same parent counter file!
  let counterLock = null;
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      counterLock = acquireGatewayFileLock(authorityCounterPath, { purpose: 'authority-counter', lockTtlMs: 10_000 });
      break;
    } catch (err) {
      if (attempt === 19) throw err;
      await new Promise(r => setTimeout(r, 25));
    }
  }
  try {
    return await runCounterAllocation(counterLock);
  } finally {
    try { counterLock?.release(); } catch {}
  }
}

async function readSqliteTier1Incarnation(sqliteBytes) {
  const DatabaseSync = await getDatabaseSync();
  const stageDir = mkdtempSync(join(tmpdir(), 'apbk-t1-inc-'));
  const tmpFile = join(stageDir, 't1.sqlite');
  try {
    await writeSourceAsync(tmpFile, sqliteBytes);
    const db = new DatabaseSync(tmpFile, { readOnly: true });
    try {
      return Math.max(1, readSqliteAuthorityFloor(db, readSqliteWriter(db)));
    } finally {
      db.close();
    }
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
  }
}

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
  const tmp = join(dir, `${basename(abs)}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  try {
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      writeFileSync(fd, content);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, 0o600); } catch {}
    }
    renameSync(tmp, abs);
  } finally {
    try { rmSync(tmp, { force: true }); } catch { /* Preserve the original write or publication error. */ }
  }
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

function gitOptions(cwd) {
  return {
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
  };
}

function runGit(args, { cwd = undefined, allowFailure = false } = {}) {
  const res = spawnSync('git', args, gitOptions(cwd));
  if (res.error) throw res.error;
  if (res.status !== 0 && !allowFailure) {
    throw new Error(`git ${args[0]} failed (${res.status}): ${(res.stderr || res.stdout || '').trim()}`);
  }

  return res;
}

function runRestoreStage(stage, options) {
  // Keep the publication locks on this thread while a worker stages a tier.
  return new Promise((resolveStage, reject) => {
    const worker = new Worker(new URL(import.meta.url), { execArgv: [], workerData: { backupRestoreStage: stage, options } });
    let result;
    worker.once('message', message => { result = message; });
    worker.once('error', reject);
    worker.once('exit', code => {
      if (code !== 0 || !result) reject(new Error(`Restore stage ${stage} exited without a result (${code})`));
      else if (result.error) reject(new Error(result.error));
      else resolveStage(result.value);
    });
  });
}

async function publishRename(from, to) {
  for (let i = 0;; i++) {
    try { return await rename(from, to); }
    catch (err) {
      // On Windows, a scanner briefly holding a file can block its parent directory's rename.
      if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes(err.code) || i >= 5) throw err;
      await delay(30 * (i + 1));
    }
  }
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
  const safeArchiveId = archiveId !== undefined && archiveId !== null
    ? assertSafeArchiveId(archiveId)
    : `bk-${randomUUID()}`;
  const safeKeyId = assertValidKeyId(keyId);
  const safeCreatedAt = typeof createdAt === 'string' && !Number.isNaN(Date.parse(createdAt))
    ? new Date(Date.parse(createdAt)).toISOString()
    : new Date().toISOString();

  const plainJson = Buffer.from(JSON.stringify(bundleObj), 'utf8');
  if (plainJson.length > MAX_ARCHIVE_PAYLOAD_BYTES) {
    throw new Error(`Backup archive plaintext payload exceeds ${MAX_ARCHIVE_PAYLOAD_BYTES} bytes`);
  }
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
function headerEndFromPrefix(envelopeBuf) {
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
  return ARCHIVE_MAGIC.length + 4 + headerLen;
}

export function inspectBackupEnvelopeHeader(envelopeBuf) {
  const headerStart = ARCHIVE_MAGIC.length + 4;
  const headerEnd = headerEndFromPrefix(envelopeBuf);
  if (envelopeBuf.length < headerEnd) {
    throw new Error('Invalid backup archive: header truncated');
  }
  let header;
  try {
    header = JSON.parse(envelopeBuf.subarray(headerStart, headerEnd).toString('utf8'));
  } catch {
    throw new Error('Invalid backup archive: malformed JSON outer header');
  }
  if (![BACKUP_ARCHIVE_FORMAT_VERSION, PACKED_VERSION].includes(header?.formatVersion)) {
    throw new Error(`Unsupported backup archive formatVersion: ${String(header?.formatVersion)}`);
  }
  if (header.compression !== (header.formatVersion === PACKED_VERSION ? 'none' : 'gzip')) {
    throw new Error('Unsupported backup archive compression');
  }
  if (header.cipher !== 'aes-256-gcm' || header.kdf !== 'hkdf-sha256') {
    throw new Error(`Unsupported backup cipher/kdf: ${String(header.cipher)}/${String(header.kdf)}`);
  }
  const ciphertext = envelopeBuf.subarray(headerEnd);
  return { header, ciphertext };
}

export function inspectBackupFileHeader(path) {
  const fd = openSync(path, 'r');
  try {
    const headerEnd = headerEndFromPrefix(readExact(fd, ARCHIVE_MAGIC.length + 4, 0));
    return { header: inspectBackupEnvelopeHeader(readExact(fd, headerEnd, 0)).header, headerEnd };
  } finally { closeSync(fd); }
}

function verifiedCiphertext(source, { header, headerEnd, ciphertext }, decipher = null) {
  const payload = ciphertext || fileSource(source, headerEnd, statSync(source).size - headerEnd);
  const size = Buffer.isBuffer(payload) ? payload.length : payload.size;
  const limit = header.formatVersion === PACKED_VERSION ? MAX_PACKED_BYTES : MAX_ARCHIVE_PAYLOAD_BYTES;
  if (size <= 0 || size > limit || size !== header.ciphertextBytes) {
    throw new Error('Backup archive ciphertext checksum mismatch (corrupt or truncated archive)');
  }
  const hash = createHash('sha256');
  visitSource(payload, bytes => { hash.update(bytes); decipher?.update(bytes); });
  if (hash.digest('hex') !== header.ciphertextSha256) {
    throw new Error('Backup archive ciphertext checksum mismatch (corrupt or truncated archive)');
  }
  decipher?.final();
}

function backupCryptoParameters(header) {
  const fields = [['saltB64', 32], ['ivB64', 12], ['authTagB64', 16]];
  return fields.map(([field, length]) => {
    const value = header[field];
    const bytes = typeof value === 'string' && Buffer.from(value, 'base64');
    if (!bytes || bytes.length !== length || bytes.toString('base64') !== value) {
      throw new Error('Invalid cryptographic parameters in backup archive header');
    }
    return bytes;
  });
}

async function createBackupDecipher(header, { backupKey = null, resolveBackupKey = null }) {
  const rawKey = typeof resolveBackupKey === 'function' ? await resolveBackupKey(header.keyId) : backupKey;
  const masterKey = normalizeBackupKey(rawKey);
  const [salt, iv, authTag] = backupCryptoParameters(header);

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
  const decipher = createDecipheriv('aes-256-gcm', derivedKey, iv);
  decipher.setAAD(Buffer.from(JSON.stringify(aadHeader), 'utf8'));
  decipher.setAuthTag(authTag);
  return decipher;
}

function bundleFromPacked(input, materialize = false) {
  const { manifest, entries } = decodePackedIndex(input);
  const payloads = Object.create(null);
  for (const [name, source] of entries) {
    const split = name.indexOf('/');
    const key = split === -1 ? name : name.slice(0, split);
    const value = materialize ? readSource(source).toString('base64') : source;
    if (split === -1) payloads[key] = value;
    else (payloads[key] ??= Object.create(null))[name.slice(split + 1)] = value;
  }
  return { manifest, payloads };
}

export async function decryptBackupEnvelope(envelopeBuf, keyOptions = {}) {
  const { header, ciphertext } = inspectBackupEnvelopeHeader(envelopeBuf);
  if (ciphertext.length !== header.ciphertextBytes || sha256Hex(ciphertext) !== header.ciphertextSha256) {
    throw new Error('Backup archive ciphertext checksum mismatch (corrupt or truncated archive)');
  }
  const decipher = await createBackupDecipher(header, keyOptions);
  let compressed;
  try {
    compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Backup archive authentication/decryption failed (wrong Vault key or tampered archive)');
  }

  const bundle = header.formatVersion === PACKED_VERSION
    ? bundleFromPacked(compressed, true)
    : JSON.parse(gunzipSync(compressed, { maxOutputLength: MAX_ARCHIVE_PAYLOAD_BYTES }).toString('utf8'));
  return { header, bundle };
}

async function openBackupBundle(path, keyOptions) {
  const parsed = inspectBackupFileHeader(path);
  if (parsed.header.formatVersion !== PACKED_VERSION) {
    if (statSync(path).size > MAX_ARCHIVE_PAYLOAD_BYTES + parsed.headerEnd) throw new Error('Legacy backup archive exceeds its size limit');
    return decryptBackupEnvelope(readSource(fileSource(path)), keyOptions);
  }
  const { header } = parsed;
  const decipher = await createBackupDecipher(header, keyOptions);
  const payload = fileSource(path, parsed.headerEnd, statSync(path).size - parsed.headerEnd);
  if (payload.size <= 0 || payload.size > MAX_PACKED_BYTES || payload.size !== header.ciphertextBytes) {
    throw new Error('Backup archive ciphertext checksum mismatch (corrupt or truncated archive)');
  }
  const temp = mkdtempSync(join(tmpdir(), 'apbk-decode-'));
  const cleanup = () => rmSync(temp, { recursive: true, force: true });
  const plain = join(temp, 'payload');
  try {
    const fd = openSync(plain, 'wx', 0o600);
    try {
      const hash = createHash('sha256');
      visitSource(payload, bytes => { hash.update(bytes); writeAll(fd, decipher.update(bytes)); });
      if (hash.digest('hex') !== header.ciphertextSha256) throw new Error('Backup archive ciphertext checksum mismatch (corrupt or truncated archive)');
      try { writeAll(fd, decipher.final()); }
      catch { throw new Error('Backup archive authentication/decryption failed (wrong Vault key or tampered archive)'); }
    } finally { closeSync(fd); }
    return { header, bundle: bundleFromPacked(plain), cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}

function packBackupFile(path, bundle, { archiveId, createdAt, keyId, backupKey }) {
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const aadHeader = {
    formatVersion: PACKED_VERSION, archiveId, createdAt, keyId,
    cipher: 'aes-256-gcm', kdf: 'hkdf-sha256', compression: 'none',
    saltB64: salt.toString('base64'), ivB64: iv.toString('base64'),
  };
  const entries = Object.entries(bundle.payloads).flatMap(([name, payload]) => {
    if (payload === null) return [];
    if (Buffer.isBuffer(payload) || typeof payload.file === 'string') return [[name, payload]];
    return Object.entries(payload).map(([key, source]) => [`${name}/${key}`, source]);
  });
  const index = encodePackedIndex(bundle.manifest, entries);
  const cipher = createCipheriv('aes-256-gcm', deriveArchiveKey(backupKey, salt, keyId), iv);
  cipher.setAAD(Buffer.from(JSON.stringify(aadHeader)));
  const out = resolve(path);
  ensurePrivateDir(dirname(out));
  const part = `${out}.part-${randomUUID()}`;
  const hash = createHash('sha256');
  let size = 0;
  try {
    const fd = openSync(part, 'wx', 0o600);
    try {
      const prefix = Buffer.alloc(ARCHIVE_MAGIC.length + 4 + PACKED_HEADER_BYTES, 0x20);
      ARCHIVE_MAGIC.copy(prefix);
      prefix.writeUInt32BE(PACKED_HEADER_BYTES, ARCHIVE_MAGIC.length);
      writeAll(fd, prefix);
      const writeCiphertext = ciphertext => {
        hash.update(ciphertext);
        size += ciphertext.length;
        writeAll(fd, ciphertext);
      };
      for (const source of [...index, ...entries.map(([, data]) => data)]) {
        visitSource(source, bytes => writeCiphertext(cipher.update(bytes)));
      }
      writeCiphertext(cipher.final());
      const header = Buffer.from(JSON.stringify({
        ...aadHeader, authTagB64: cipher.getAuthTag().toString('base64'),
        ciphertextSha256: hash.digest('hex'), ciphertextBytes: size,
      }));
      if (header.length > PACKED_HEADER_BYTES) throw new Error('Packed archive header is too large');
      writeAll(fd, header, ARCHIVE_MAGIC.length + 4);
      fsyncSync(fd);
    } finally { closeSync(fd); }
    renameSync(part, out);
    syncDirectory(dirname(out));
    return { path: out, ...describeSource(fileSource(out)) };
  } finally { rmSync(part, { force: true }); }
}

async function readConsistentSqliteSnapshotBytes(dbPath, snapshotPath = null) {
  const DatabaseSync = await getDatabaseSync();
  const absPath = resolve(dbPath);
  if (!existsSync(absPath)) {
    throw new Error(`SQLite database not found for backup snapshot: ${absPath}`);
  }
  const stageDir = snapshotPath ? null : mkdtempSync(join(dirname(absPath), '.apbk-sqlite-'));
  const snapFile = snapshotPath || join(stageDir, 'snapshot.sqlite');
  try {
    const src = new DatabaseSync(absPath, { readOnly: true });
    try {
      // Escape single quotes inside SQLite VACUUM INTO literal safely.
      const escaped = snapFile.replaceAll("'", "''");
      src.exec(`VACUUM INTO '${escaped}'`);
    } finally {
      src.close();
    }
    return snapshotPath ? fileSource(snapFile) : readFileSync(snapFile);
  } finally {
    if (stageDir) rmSync(stageDir, { recursive: true, force: true });
  }
}

async function readSessionLoggingMetadata(sqliteBytes) {
  const DatabaseSync = await getDatabaseSync();
  const stageDir = mkdtempSync(join(tmpdir(), 'apbk-sl-meta-'));
  const tmpFile = Buffer.isBuffer(sqliteBytes) ? join(stageDir, 'sl.sqlite') : sqliteBytes.file;
  try {
    if (Buffer.isBuffer(sqliteBytes)) writeFileSync(tmpFile, sqliteBytes);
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

const RECOVERY_MUTEXES = new Map();

async function withRecoveryStateLock(recoveryStatePath, fn, { timeoutMs = 15_000 } = {}) {
  const absPath = resolve(recoveryStatePath);
  const prev = RECOVERY_MUTEXES.get(absPath) || Promise.resolve();
  let releaseInProcess;
  const current = new Promise(r => { releaseInProcess = r; });
  const tail = prev.then(() => current);
  RECOVERY_MUTEXES.set(absPath, tail);
  await prev;

  const deadline = Date.now() + timeoutMs;
  let lock;
  try {
    while (!lock) {
      try {
        assertNoInterruptedRestore(absPath);
        lock = acquireGatewayFileLock(absPath, { purpose: 'recovery-state-change' });
      } catch (err) {
        if (err?.code !== 'concurrent-writer' || Date.now() >= deadline) throw err;
        await new Promise(r => setTimeout(r, 25));
      }
    }
    assertNoInterruptedRestore(absPath);
    return await fn(absPath, lock.assertOwnership);
  } finally {
    lock?.release();
    releaseInProcess();
    if (RECOVERY_MUTEXES.get(absPath) === tail) RECOVERY_MUTEXES.delete(absPath);
  }
}

async function readArtifactRefsSnapshot(artifactStoreDir, hashSet, createdAt) {
  const refs = [];
  const dbPath = join(resolve(artifactStoreDir), 'artifacts.sqlite');
  if (!existsSync(dbPath) || !hashSet || hashSet.size === 0) return refs;
  const DatabaseSync = await getDatabaseSync();
  const ro = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const rows = ro.prepare(`
      SELECT scope_key, sha256, media_type, retention_class, created_at, updated_at, expires_at
      FROM artifact_refs
      WHERE retention_class = 'non-regenerable' AND (expires_at IS NULL OR expires_at > ?)
      ORDER BY scope_key ASC, sha256 ASC
    `).all(createdAt);
    for (const r of rows) {
      if (!hashSet.has(r.sha256)) continue;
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
  return refs;
}

function collectSafeRelativeFiles(rootDir, { maxFiles = 20_000, store = null, fingerprintOnly = false } = {}) {
  const absRoot = resolve(rootDir);
  if (!existsSync(absRoot)) return [];
  const entries = [];
  const walk = (cur) => {
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      const full = join(cur, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        const rel = relative(absRoot, full).replace(/\\/gu, '/');
        if (!rel || rel.startsWith('..') || isAbsolute(rel)) continue;
        if (entries.length >= maxFiles) {
          throw new Error(`Session Logging tree "${absRoot}" exceeds maximum archive file limit (${maxFiles}); refusing silently truncated backup`);
        }
        const source = fileSource(full);
        const packed = store ? store(source) : null;
        const data = packed || (fingerprintOnly ? source : readFileSync(full));
        entries.push({
          relPath: rel,
          ...describeSource(data),
          data: packed || (fingerprintOnly ? null : data.toString('base64')),
        });
      }
    }
  };
  walk(absRoot);
  entries.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return entries;
}

const TIER1_COLLECTION_ID_FIELDS = Object.freeze({
  machines: ['machineId', 'id'],
  hosts: ['hostId', 'id'],
  venues: ['venueId', 'id'],
  venueSources: ['sourceId', 'id'],
  sessions: ['sessionId', 'id'],
  attachments: ['attachmentId', 'id'],
  tasks: ['taskId', 'id'],
  handoffs: ['handoffId', 'id'],
  assets: ['assetId', 'id'],
  claims: ['claimId', 'id'],
  routines: ['routineId', 'id'],
  threads: ['threadId', 'id'],
  connections: ['connectionId', 'id'],
});

function normalizeRestoredJsonCollections(stateObj) {
  if (!stateObj || typeof stateObj !== 'object') return stateObj;
  for (const [colName, idFields] of Object.entries(TIER1_COLLECTION_ID_FIELDS)) {
    const val = stateObj[colName];
    if (!Array.isArray(val)) continue;
    const mapped = {};
    for (let i = 0; i < val.length; i++) {
      const item = val[i];
      if (!item || typeof item !== 'object') continue;
      let key = null;
      for (const f of idFields) {
        if (typeof item[f] === 'string' && item[f].trim()) { key = item[f].trim(); break; }
      }
      if (!key) key = `${colName}-${i + 1}`;
      mapped[key] = item;
    }
    stateObj[colName] = mapped;
  }
  return stateObj;
}

function canonicalPath(path) {
  try { return realpathSync.native(path); }
  catch (err) {
    if (err.code !== 'ENOENT') throw err;
    const parent = dirname(path);
    return parent === path ? path : join(canonicalPath(parent), basename(path));
  }
}

function pathAliases(path) {
  const abs = resolve(path);
  return [abs, canonicalPath(abs), join(canonicalPath(dirname(abs)), basename(abs))]
    .map(value => process.platform === 'win32' ? value.toLowerCase() : value);
}

function isWithinDirectory(root, path) {
  const rel = relative(root, path);
  return rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function agendaSessionsForSnapshot(state, snapshot) {
  if (!snapshot) {
    if (state.gatewayBackup?.agendaSnapshot === true) throw new Error('The Gateway backup requires its matching Agenda snapshot');
    validateAgendaAssignments(null, state.sessions);
  }
  return state.sessions;
}

function assertSeparateBackupOutput(outputPath, {
  tier1, artifactStoreDir, wikiRepoDir, sessionLogDbPath, sessionLogBlobDir, sessionLogSpoolDir,
  agendaStorePath, forumStorePath, agentQueueStorePath, routinesStorePath, routingIntakeStorePath,
  forgeStorePath, computePoolStorePath, authorityPaths, recoveryStatePath,
}) {
  if (!outputPath) return;
  const outputs = pathAliases(outputPath);
  const outputStat = statSync(outputPath, { bigint: true, throwIfNoEntry: false });
  const files = new Set();
  if (recoveryStatePath) {
    for (const path of pathAliases(recoveryStatePath)) files.add(path);
  }
  if (tier1?.statePath) {
    for (const path of pathAliases(tier1.statePath)) {
      for (const suffix of ['', '.lock', '.lock.reclaim', '.resume-guard']) files.add(`${path}${suffix}`);
    }
  }
  for (const dbPath of [tier1?.sqlitePath, sessionLogDbPath, agendaStorePath, forumStorePath, agentQueueStorePath,
    routinesStorePath, routingIntakeStorePath, forgeStorePath, computePoolStorePath, ...authorityPaths].filter(Boolean)) {
    for (const path of pathAliases(dbPath)) {
      for (const suffix of ['', '-wal', '-shm', '-journal']) files.add(`${path}${suffix}`);
    }
  }
  for (const filename of files) {
    const stat = outputStat?.ino ? statSync(filename, { bigint: true, throwIfNoEntry: false }) : null;
    if (outputs.includes(filename) || (stat && stat.dev === outputStat.dev && stat.ino === outputStat.ino)) {
      throw new Error(`Backup output path overlaps a configured source: ${outputPath}`);
    }
  }
  const trees = [artifactStoreDir, wikiRepoDir, sessionLogBlobDir, sessionLogSpoolDir].filter(Boolean);
  if (sessionLogDbPath) {
    for (const name of ['blobs', 'spool', 'batches', 'cursors']) trees.push(join(dirname(resolve(sessionLogDbPath)), name));
  }
  for (const tree of trees) {
    for (const root of pathAliases(tree)) {
      for (const output of outputs) {
        if (isWithinDirectory(root, output)) {
          throw new Error(`Backup output path overlaps a configured source: ${outputPath}`);
        }
      }
    }
  }
}

export function assertRoutingBackupCutUnchanged({ forum, intake }) {
  for (const [label, probe] of [['Forum', forum], ['routing intake', intake]]) {
    if (!probe) continue;
    const { identity, version } = probe.observe();
    const before = probe.identity;
    if (Boolean(identity) !== Boolean(before)
      || (identity && (identity.dev !== before.dev || identity.ino !== before.ino || version !== probe.version))) {
      throw new Error(`Consistent cross-tier backup cut aborted: ${label} SQLite changed during snapshot`);
    }
  }
}

/**
 * Captures a consistent encrypted backup of Tier 1 state, pinned CAS objects, the Working
 * Wiki, and Session Logging. Optionally writes to a separate path and ships to off-host sinks.
 */
export async function createWholeSystemBackup({
  tier1 = null,
  agendaStorePath = null,
  forumStorePath = null,
  agentQueueStorePath = null,
  routinesStorePath = null,
  routingIntakeStorePath = null,
  forgeStorePath = null,
  resourceFencePath = null,
  writeBrokerPath = null,
  computePoolStorePath = null,
  artifactStoreDir = null,
  wikiRepoDir = null,
  sessionLogDbPath = null,
  sessionLogBlobDir = null,
  sessionLogSpoolDir = null,
  sessionLogRetentionDays = 90,
  authorityIncarnation = 1,
  releaseVersion = '0.0.0-dev',
  keyId = 'vault-backup-primary',
  backupKey = null,
  resolveBackupKey = null,
  outputPath = null,
  sinks = [],
  withConsistentCut = null,
  nowMs = Date.now(),
} = {}) {
  if (agentQueueStorePath && !tier1) throw new Error('Agent queue backup requires matching Tier 1 Gateway state');
  const defaultAgendaPath = tier1?.statePath ? `${resolve(tier1.statePath)}.agenda.sqlite` : null;
  const agendaPath = agendaStorePath ? resolve(agendaStorePath) : defaultAgendaPath;
  if (agendaPath) {
    assertNoInterruptedRestore(agendaPath);
    assertSafeDatabasePaths(agendaPath);
  }
  const agendaSource = agendaPath && existsSync(agendaPath) ? agendaPath : null;
  if (agendaStorePath && !agendaSource) throw new Error('Configured Agenda SQLite database not found');
  const defaultForumPath = tier1?.statePath ? `${resolve(tier1.statePath)}.forum.sqlite` : null;
  const forumPath = forumStorePath || defaultForumPath;
  const queuePath = resolveAgentQueueStorePath(tier1?.statePath || tier1?.sqlitePath, agentQueueStorePath);
  if (queuePath) {
    assertNoInterruptedRestore(queuePath);
    assertSafeDatabasePaths(queuePath);
  }
  const queueSource = queuePath && existsSync(queuePath) ? queuePath : null;
  if (agentQueueStorePath && !queueSource) throw new Error('Configured agent queue SQLite database not found');
  const defaultRoutinesPath = tier1?.statePath ? `${resolve(tier1.statePath)}.routines.sqlite` : null;
  const routinesSource = routinesStorePath || (defaultRoutinesPath && existsSync(defaultRoutinesPath) ? defaultRoutinesPath : null);
  const intakePath = routingIntakeStorePath || (tier1?.statePath ? `${resolve(tier1.statePath)}.intake.sqlite` : null);
  const defaultForgePath = tier1?.statePath ? `${resolve(tier1.statePath)}.forges.sqlite` : null;
  const forgeSource = forgeStorePath || (defaultForgePath && existsSync(defaultForgePath) ? defaultForgePath : null);
  const stateSource = tier1?.statePath || tier1?.sqlitePath;
  const recoveryStatePath = findAuthorityRecoveryState(stateSource);
  const authorityPaths = gatewayAuthorityStorePaths({
    statePath: stateSource, recoveryStatePath, cfg: { resourceFencePath, writeBrokerPath },
  });
  if (!authorityPaths) throw new Error('Cannot determine authority databases: recovery state is unavailable');
  const executorGuardPath = authorityPaths.writeBrokerPath ? `${authorityPaths.writeBrokerPath}.executors.sqlite` : null;
  assertNoInterruptedRestore(...Object.values(authorityPaths), recoveryStatePath);
  const authoritySources = AUTHORITY_STORES.filter(({ option }) => {
    const source = authorityPaths[option];
    if (source && existsSync(source)) return true;
    if ((option === 'resourceFencePath' ? resourceFencePath : writeBrokerPath)) throw new Error(`Configured authority database not found: ${option}`);
    return false;
  });
  const defaultComputePath = tier1?.statePath ? `${resolve(tier1.statePath)}.compute-pools.sqlite` : null;
  const computeSource = computePoolStorePath ? resolve(computePoolStorePath)
    : defaultComputePath && existsSync(defaultComputePath) ? defaultComputePath : null;
  assertSeparateBackupOutput(outputPath, {
    tier1, artifactStoreDir, wikiRepoDir, sessionLogDbPath, sessionLogBlobDir, sessionLogSpoolDir,
    agendaStorePath: agendaPath,
    agentQueueStorePath: queuePath,
    forumStorePath: forumPath, routinesStorePath: routinesStorePath || defaultRoutinesPath, routingIntakeStorePath: intakePath,
    forgeStorePath: forgeStorePath || defaultForgePath,
    recoveryStatePath,
    authorityPaths: [...Object.values(authorityPaths), executorGuardPath, ...Object.values(authorityPaths)
      .filter(Boolean).map(path => join(dirname(path), AUTHORITY_RESTORE_GUARD_FILENAME))],
    computePoolStorePath: computeSource || defaultComputePath,
  });
  if (forumStorePath && !existsSync(forumStorePath)) throw new Error('Configured Forum SQLite database not found');
  if (forgeStorePath && !existsSync(forgeStorePath)) throw new Error('Configured Forge SQLite database not found');
  const safeKeyId = assertValidKeyId(keyId);
  const createdAt = new Date(nowMs).toISOString();
  const archiveId = `bk-${createdAt.replace(/[-:.TZ]/gu, '').slice(0, 14)}-${randomBytes(4).toString('hex')}`;
  const rawKey = typeof resolveBackupKey === 'function' ? await resolveBackupKey(safeKeyId) : backupKey;
  const masterKey = normalizeBackupKey(rawKey);

  // Reject explicitly configured but missing backup source paths instead of silently omitting tiers!
  if (artifactStoreDir && !existsSync(resolve(artifactStoreDir))) {
    throw new Error(`Configured Tier 2 artifactStoreDir not found: ${resolve(artifactStoreDir)}`);
  }
  if (wikiRepoDir && !existsSync(resolve(wikiRepoDir))) {
    throw new Error(`Configured Tier 3 wikiRepoDir not found: ${resolve(wikiRepoDir)}`);
  }
  if (sessionLogDbPath && !existsSync(resolve(sessionLogDbPath))) {
    throw new Error(`Configured Session Logging database not found: ${resolve(sessionLogDbPath)}`);
  }

  // Pin Tier 2 non-regenerable CAS objects BEFORE reading Tier 1 (preventing GC deletion) AND re-pin
  // AFTER reading Tier 1 so any artifact added right before Tier 1 was snapshotted is also captured!
  const hasOtherTiers = Boolean(artifactStoreDir || wikiRepoDir || sessionLogDbPath || agendaSource
    || (forumPath && existsSync(forumPath)) || queueSource || routinesSource || (intakePath && existsSync(intakePath))
    || forgeSource || computeSource || authoritySources.length);
  if (
    tier1
    && (tier1.backendKind === 'sqlite' || tier1.backendKind === 'postgres')
    && hasOtherTiers
    && typeof withConsistentCut !== 'function'
    && tier1.quiesced !== true
  ) {
    throw new Error(
      `Consistent multi-tier backup with Tier 1 backend "${tier1.backendKind}" requires withConsistentCut(fn) coordinator or verified quiescence (tier1.quiesced: true)`,
    );
  }

  const packed = Boolean(outputPath || (Array.isArray(sinks) && sinks.length));
  // Output may be a sync root. Only encrypted bytes may appear there.
  const stage = packed ? mkdtempSync(join(tmpdir(), 'apbk-capture-')) : null;
  let entryId = 0;
  let stagedBytes = 0;
  let jsonCutLock;
  let lastRenewal = 0;
  const nextStageFile = () => join(stage, `entry-${++entryId}`);
  const store = (source, expected = null) => {
    if (jsonCutLock && Date.now() - lastRenewal >= 5000) {
      jsonCutLock.assertOwnership();
      lastRenewal = Date.now();
    }
    stagedBytes += Buffer.isBuffer(source) ? source.length : source.size;
    if (stagedBytes > MAX_PACKED_BYTES) throw new Error('Whole-system backup exceeds the packed archive capacity');
    const path = nextStageFile();
    writeSource(path, source, expected);
    return fileSource(path);
  };
  const storeBytes = bytes => packed ? (Buffer.isBuffer(bytes) ? store(bytes) : bytes) : bytes.toString('base64');
  try {
  let artStore = null;
  let artCutPre = null;
  let artCutPost = null;
  const pinIdPre = `backup-pre-${archiveId}`;
  const pinIdPost = `backup-post-${archiveId}`;
  let tier1Meta = null;
  let tier1PayloadB64 = null;
  let forumMeta = null;
  let forumPayloadB64 = null;
  let forumProbe = null;
  let forumVersion;
  let forumIdentity;
  let queueMeta = null;
  let queuePayload = null;
  let queueProbe = null;
  let queueVersion;
  let queueIdentity;
  let agendaMeta = null;
  let agendaPayloadB64 = null;
  let agendaProbe = null;
  let agendaVersion;
  let agendaIdentity;
  let agendaSessions;
  let routinesMeta = null;
  let routinesPayloadB64 = null;
  let intakeMeta = null;
  let intakePayloadB64 = null;
  let intakeProbe;
  let intakeVersion;
  let intakeIdentity;
  let forgeMeta = null;
  let forgePayloadB64 = null;
  let forgeProbe = null;
  let forgeVersion;
  let forgeIdentity;
  const authoritySnapshots = {};
  const authorityPayloads = {};
  const authorityProbes = [];
  let computeMeta = null;
  let computePayloadB64 = null;
  let computeProbe = null;
  let computeVersion;
  let computeIdentity;
  let tier1PreBytesSha = null;
  let capturedAuthorityIncarnation = Number.isInteger(authorityIncarnation) && authorityIncarnation >= 1 ? authorityIncarnation : 1;
  let tier2Meta = { included: false, pinnedCount: 0, totalBytes: 0, objects: [], refs: [] };
  const tier2BlobsB64 = {};
  let tier3Meta = { included: false, headOid: null, branch: 'refs/heads/main', bundleSha256: null, sizeBytes: 0 };
  let tier3BundleB64 = null;
  let sessionLogMeta = { included: false };
  let sessionLogSqliteB64 = null;
  let sessionLogBlobsB64 = {};
  let sessionLogCursorsB64 = {};
  let sessionLogBatchesB64 = {};
  let artPreRefs = [];
  let capturedWiki = null;

  function routingCutProbe(path, identity, version, db) {
    return {
      identity, version,
      observe() {
        assertSafeDatabasePaths(path);
        const latest = lstatSync(path, { bigint: true, throwIfNoEntry: false });
        return { identity: latest, version: latest && db?.prepare('PRAGMA data_version').get().data_version };
      },
    };
  }

  function assertRoutingCutUnchanged() {
    assertRoutingBackupCutUnchanged({
      forum: forumPath && (forumProbe || intakeProbe || queueProbe) ? routingCutProbe(forumPath, forumIdentity, forumVersion, forumProbe) : null,
      intake: intakePath ? routingCutProbe(intakePath, intakeIdentity, intakeVersion, intakeProbe) : null,
    });
  }

  const captureCut = async () => {
    if (queueSource) {
      const DatabaseSync = await getDatabaseSync();
      assertSafeDatabasePaths(queueSource);
      queueIdentity = statSync(queueSource, { bigint: true });
      queueProbe = new DatabaseSync(queueSource, { readOnly: true });
      queueVersion = queueProbe.prepare('PRAGMA data_version').get().data_version;
    }
    if (intakePath) {
      assertNoInterruptedRestore(intakePath);
      assertSafeDatabasePaths(intakePath);
      intakeIdentity = lstatSync(intakePath, { bigint: true, throwIfNoEntry: false });
      if (intakeIdentity) {
        if (!intakeIdentity.isFile() || intakeIdentity.nlink !== 1n) throw new Error('Routing intake backup source must be a regular, unlinked SQLite file');
        const DatabaseSync = await getDatabaseSync();
        intakeProbe = new DatabaseSync(intakePath, { readOnly: true });
        intakeVersion = intakeProbe.prepare('PRAGMA data_version').get().data_version;
      } else if (routingIntakeStorePath) {
        throw new Error('Configured routing intake SQLite database not found');
      }
    }
    if (forumPath) {
      assertSafeDatabasePaths(forumPath);
      forumIdentity = lstatSync(forumPath, { bigint: true, throwIfNoEntry: false });
      if (!forumIdentity && forumStorePath) throw new Error('Configured Forum SQLite database not found');
      if (forumIdentity && (artifactStoreDir || intakeProbe || queueProbe)) {
        // Start both probes before either snapshot so a dispatch cannot straddle the cut.
        const DatabaseSync = await getDatabaseSync();
        forumProbe = new DatabaseSync(forumPath, { readOnly: true });
        forumVersion = forumProbe.prepare('PRAGMA data_version').get().data_version;
      }
    }
    for (const { key, option } of authoritySources) {
      const path = authorityPaths[option];
      const identity = lstatSync(path, { bigint: true });
      if (!identity.isFile()) throw new Error('Authority backup source must be a regular SQLite file');
      const DatabaseSync = await getDatabaseSync();
      const db = new DatabaseSync(path, { readOnly: true });
      const probe = { key, path, identity, db };
      authorityProbes.push(probe);
      probe.version = db.prepare('PRAGMA data_version').get().data_version;
    }
    if (computeSource) {
      assertNoInterruptedRestore(computeSource);
      computeIdentity = statSync(computeSource, { bigint: true });
      computeProbe = openComputeSnapshotSource(computeSource);
      computeVersion = computeProbe.prepare('PRAGMA data_version').get().data_version;
    }
    // 1. Pre-pin Tier 2 non-regenerable artifacts BEFORE reading Tier 1 (guards against GC deletion).
    //    `pinForBackup()` returns `refs` from the exact same BEGIN IMMEDIATE transaction!
    if (artifactStoreDir && existsSync(resolve(artifactStoreDir))) {
      artStore = openArtifactStore(resolve(artifactStoreDir), { nowMs: () => nowMs });
      artCutPre = artStore.pinForBackup(pinIdPre, { includeCache: false });
      artPreRefs = Array.isArray(artCutPre.refs) ? artCutPre.refs : [];
    }

    // 2. Capture Tier 1 control-plane snapshot (JSON, SQLite, or PostgreSQL custom dump).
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
          const parsed = JSON.parse(raw.toString('utf8').replace(/^\uFEFF/u, ''));
          agendaSessions = agendaSessionsForSnapshot(parsed, agendaSource);
          schemaVersion = Number(parsed.schemaVersion || schemaVersion);
          revision = Number(parsed.revision || revision);
          if (Number.isInteger(parsed.authorityIncarnation) && parsed.authorityIncarnation > capturedAuthorityIncarnation) {
            capturedAuthorityIncarnation = parsed.authorityIncarnation;
          }
          bytes = raw;
          tier1PreBytesSha = sha256Hex(raw);
        } else if (tier1.snapshot && typeof tier1.snapshot === 'object') {
          agendaSessions = agendaSessionsForSnapshot(tier1.snapshot, agendaSource);
          schemaVersion = Number(tier1.snapshot.schemaVersion || schemaVersion);
          revision = Number(tier1.snapshot.revision || revision);
          if (Number.isInteger(tier1.snapshot.authorityIncarnation) && tier1.snapshot.authorityIncarnation > capturedAuthorityIncarnation) {
            capturedAuthorityIncarnation = tier1.snapshot.authorityIncarnation;
          }
          bytes = Buffer.from(JSON.stringify(tier1.snapshot), 'utf8');
        } else {
          throw new Error('Tier 1 json backup requires statePath or snapshot object');
        }
      } else if (backendKind === 'sqlite') {
        if (!tier1.sqlitePath) throw new Error('Tier 1 sqlite backup requires sqlitePath');
        bytes = await readConsistentSqliteSnapshotBytes(tier1.sqlitePath, packed ? nextStageFile() : null);
      } else {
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
        ...describeSource(bytes),
      };
      tier1PayloadB64 = storeBytes(bytes);
    }

    if (agendaSource) {
      const stageDir = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-agenda-'));
      try {
        assertNoInterruptedRestore(agendaSource);
        assertSafeDatabasePaths(agendaSource);
        agendaIdentity = statSync(agendaSource, { bigint: true });
        const DatabaseSync = await getDatabaseSync();
        assertSafeDatabasePaths(agendaSource);
        agendaProbe = new DatabaseSync(agendaSource, { readOnly: true });
        agendaVersion = agendaProbe.prepare('PRAGMA data_version').get().data_version;
        const path = packed ? nextStageFile() : join(stageDir, 'snapshot.sqlite');
        if (!snapshotAgendaFile(agendaSource, path)) throw new Error('Configured Agenda SQLite database not found');
        validateAgendaAssignments(path, agendaSessions);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        agendaMeta = describeSource(snapshot);
        agendaPayloadB64 = storeBytes(snapshot);
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    }

    assertRoutingCutUnchanged();
    if (forumIdentity) {
      const stageDir = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-forum-'));
      try {
        const path = packed ? nextStageFile() : join(stageDir, 'snapshot.sqlite');
        snapshotForumDatabase(forumPath, path);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        forumMeta = describeSource(snapshot);
        forumPayloadB64 = storeBytes(snapshot);
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    }

    if (queueSource) {
      const stageDir = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-queue-'));
      try {
        const path = packed ? nextStageFile() : join(stageDir, 'snapshot.sqlite');
        snapshotAgentQueueDatabase(queueSource, path);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        queueMeta = describeSource(snapshot);
        queuePayload = storeBytes(snapshot);
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    }

    if (intakeProbe) {
      const stageDir = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-intake-'));
      try {
        const path = packed ? nextStageFile() : join(stageDir, 'snapshot.sqlite');
        snapshotRoutingIntakeDatabase(intakePath, path);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        intakeMeta = describeSource(snapshot);
        intakePayloadB64 = storeBytes(snapshot);
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    }

    // 3. Post-pin Tier 2 AFTER Tier 1 and Forum snapshots so any artifact written just before either read
    //    is guaranteed to be included in the pinned union, using transactional refs returned by pinForBackup!
    if (artStore && artCutPre) {
      artCutPost = artStore.pinForBackup(pinIdPost, { includeCache: false });
      const objects = [...new Map([...artCutPre.objects, ...artCutPost.objects].map(obj => [obj.sha256, obj])).values()]
        .sort((a, b) => a.sha256.localeCompare(b.sha256));
      const combinedHashSet = new Set(objects.map(obj => obj.sha256));
      const postRefs = Array.isArray(artCutPost.refs) ? artCutPost.refs : [];
      const mergedRefMap = new Map();
      for (const r of [...artPreRefs, ...postRefs]) {
        if (!combinedHashSet.has(r.sha256)) continue;
        mergedRefMap.set(`${r.scopeKey}\0${r.sha256}`, r);
      }
      const refs = [...mergedRefMap.values()].sort((a, b) => a.scopeKey.localeCompare(b.scopeKey) || a.sha256.localeCompare(b.sha256));
      let totalBytes = 0;
      for (const obj of objects) {
        const hash = obj.sha256;
        if (!SHA256_RE.test(hash)) throw new Error('Invalid hash in pinned Tier 2 artifact metadata');
        const source = fileSource(join(resolve(artifactStoreDir), 'blobs', hash.slice(0, 2), hash.slice(2, 4), hash));
        if (source.size !== obj.sizeBytes) throw new Error(`Pinned Tier 2 artifact size mismatch for ${hash}`);
        if (packed) {
          tier2BlobsB64[hash] = store(source, obj);
        } else {
          const bytes = readSource(source);
          if (sha256Hex(bytes) !== hash) throw new Error(`Tier 2 artifact checksum mismatch during backup for ${hash}`);
          tier2BlobsB64[hash] = storeBytes(bytes);
        }
        totalBytes += obj.sizeBytes;
      }
      tier2Meta = {
        included: true,
        pinnedCount: objects.length,
        totalBytes,
        objects,
        refs,
      };
    }

    // 4. Capture Tier 3 local-only Working Wiki git bundle pinned to exact headOid & actual HEAD branch.
    if (wikiRepoDir) {
      const absWiki = resolve(wikiRepoDir);
      const detectedBranch = runGit(['symbolic-ref', 'HEAD'], { cwd: absWiki }).stdout.trim();
      const wiki = openWorkingWiki(absWiki, { branch: detectedBranch });
      capturedWiki = wiki;
      const stageDir = mkdtempSync(join(dirname(absWiki), '.apbk-wiki-'));
      try {
        const bundlePath = join(stageDir, 'working-wiki.bundle');
        const bRes = wiki.createBundle(bundlePath);
        if (bRes.bundled) {
          const bundleBytes = packed ? store(fileSource(bundlePath)) : readFileSync(bundlePath);
          const bundleData = describeSource(bundleBytes);
          tier3Meta = {
            included: true,
            headOid: bRes.headOid,
            branch: bRes.branch,
            bundleSha256: bundleData.sha256,
            sizeBytes: bundleData.sizeBytes,
          };
          tier3BundleB64 = storeBytes(bundleBytes);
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

    // 5. Capture Session Logging analytical catalog snapshot + retained sealed blobs/cursors + tombstones & watermarks.
    if (sessionLogDbPath && existsSync(resolve(sessionLogDbPath))) {
      const slAbs = resolve(sessionLogDbPath);
      let resolvedBlobDir = null;
      if (sessionLogBlobDir) {
        resolvedBlobDir = resolve(sessionLogBlobDir);
        if (!existsSync(resolvedBlobDir) || !statSync(resolvedBlobDir).isDirectory()) {
          throw new Error(`Configured sessionLogBlobDir does not exist or is not a directory: ${resolvedBlobDir}`);
        }
      } else if (existsSync(join(dirname(slAbs), 'blobs'))) {
        resolvedBlobDir = join(dirname(slAbs), 'blobs');
      }
      const legacyCursorsDir = join(dirname(slAbs), 'cursors');
      const legacyBatchesDir = join(dirname(slAbs), 'batches');
      const resolvedCursorsDir = join(resolve(sessionLogSpoolDir || join(dirname(slAbs), 'spool')), 'cursors');
      const resolvedBatchesDir = join(dirname(resolvedCursorsDir), 'batches');
      if (sessionLogSpoolDir) {
        const absSpool = resolve(sessionLogSpoolDir);
        if (!existsSync(absSpool) || !statSync(absSpool).isDirectory()) {
          throw new Error(`Configured sessionLogSpoolDir does not exist or is not a directory: ${absSpool}`);
        }
      }
      const scan = (primary, legacy, scanOptions) => collectSafeRelativeFiles(
        !sessionLogSpoolDir && !existsSync(dirname(primary)) ? legacy : primary,
        scanOptions,
      );
      const scanFiles = scanOptions => [
        collectSafeRelativeFiles(resolvedBlobDir || join(dirname(slAbs), 'blobs'), scanOptions),
        scan(resolvedCursorsDir, legacyCursorsDir, scanOptions),
        scan(resolvedBatchesDir, legacyBatchesDir, scanOptions).filter(f => !f.relPath.includes('/') && f.relPath.endsWith('.json')),
      ];
      const fingerprint = (files) => JSON.stringify(files.map(group => group.map(f => [f.relPath, f.sha256])));
      // Bracket the catalog cut with filesystem scans, including paths that do not yet exist.
      const beforeFiles = typeof withConsistentCut !== 'function' ? fingerprint(scanFiles({ fingerprintOnly: true })) : null;
      const slBytes = await readConsistentSqliteSnapshotBytes(slAbs, packed ? nextStageFile() : null);
      const slData = describeSource(slBytes);
      const parsedMeta = await readSessionLoggingMetadata(slBytes);
      const capturedFiles = scanFiles({ store: packed ? store : null });
      const [blobFiles, cursorFiles, batchFiles] = capturedFiles;
      if (beforeFiles !== null) {
        const slPostBytes = await readConsistentSqliteSnapshotBytes(slAbs, packed ? nextStageFile() : null);
        if (beforeFiles !== fingerprint(capturedFiles) || describeSource(slPostBytes).sha256 !== slData.sha256) {
          throw new Error(
            'Consistent cross-tier backup cut aborted: Session Logging files or catalog changed concurrently during snapshot; pause ingestion or pass withConsistentCut',
          );
        }
      }
      sessionLogBlobsB64 = Object.create(null);
      sessionLogCursorsB64 = Object.create(null);
      sessionLogBatchesB64 = Object.create(null);
      for (const bf of blobFiles) sessionLogBlobsB64[bf.relPath] = bf.data;
      for (const cf of cursorFiles) sessionLogCursorsB64[cf.relPath] = cf.data;
      for (const sf of batchFiles) sessionLogBatchesB64[sf.relPath] = sf.data;
      sessionLogMeta = {
        included: true,
        schemaVersion: parsedMeta.schemaVersion,
        retentionDays: positiveDays(sessionLogRetentionDays) ? sessionLogRetentionDays : 90,
        eventCount: parsedMeta.eventCount,
        tombstones: parsedMeta.tombstones,
        watermarks: parsedMeta.watermarks,
        ...slData,
        blobs: blobFiles.map(({ relPath, sizeBytes, sha256 }) => ({ relPath, sizeBytes, sha256 })),
        cursors: cursorFiles.map(({ relPath, sizeBytes, sha256 }) => ({ relPath, sizeBytes, sha256 })),
        batches: batchFiles.map(({ relPath, sizeBytes, sha256 }) => ({ relPath, sizeBytes, sha256 })),
      };
      sessionLogSqliteB64 = storeBytes(slBytes);
    }

    if (forgeSource) {
      const source = resolve(forgeSource);
      const stageDir = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-forge-'));
      try {
        const path = packed ? nextStageFile() : join(stageDir, 'snapshot.sqlite');
        const { DatabaseSync } = await import('node:sqlite');
        assertSafeDatabasePaths(source);
        forgeIdentity = statSync(source, { bigint: true });
        forgeProbe = new DatabaseSync(source, { readOnly: true });
        forgeVersion = forgeProbe.prepare('PRAGMA data_version').get().data_version;
        snapshotSqliteDatabase(source, path);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        forgeMeta = describeSource(snapshot);
        forgePayloadB64 = storeBytes(snapshot);
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    }

    if (routinesSource) {
      const auxiliaryStage = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-routines-'));
      try {
        const path = packed ? nextStageFile() : join(auxiliaryStage, 'snapshot.sqlite');
        if (!snapshotRoutinesDatabase(resolve(routinesSource), path)) throw new Error('Configured Routines SQLite database not found');
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        routinesMeta = describeSource(snapshot);
        routinesPayloadB64 = storeBytes(snapshot);
      } finally {
        if (auxiliaryStage) rmSync(auxiliaryStage, { recursive: true, force: true });
      }
    }

    for (const { key, db } of authorityProbes) {
      const stageDir = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-authority-'));
      try {
        const path = packed ? nextStageFile() : join(stageDir, 'snapshot.sqlite');
        const incarnation = readAuthorityDatabase(db, key);
        db.prepare('VACUUM INTO ?').run(path);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        authoritySnapshots[key] = { ...describeSource(snapshot), incarnation };
        authorityPayloads[key] = storeBytes(snapshot);
        capturedAuthorityIncarnation = Math.max(capturedAuthorityIncarnation, incarnation);
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    }
    for (const { db, path, version, identity } of authorityProbes) {
      const actual = lstatSync(path, { bigint: true });
      if (db.prepare('PRAGMA data_version').get().data_version !== version || actual.dev !== identity.dev || actual.ino !== identity.ino) {
        throw new Error('Consistent backup cut aborted: authority SQLite changed during snapshot');
      }
    }
    if (computeProbe) {
      const stage = packed ? null : mkdtempSync(join(tmpdir(), 'apbk-compute-'));
      try {
        const path = packed ? nextStageFile() : join(stage, 'snapshot.sqlite');
        snapshotComputeConnection(computeProbe, path);
        const snapshot = packed ? fileSource(path) : readFileSync(path);
        computeMeta = describeSource(snapshot);
        computePayloadB64 = storeBytes(snapshot);
      } finally {
        if (stage) rmSync(stage, { recursive: true, force: true });
      }
      const latest = statSync(computeSource, { bigint: true });
      if (latest.dev !== computeIdentity.dev || latest.ino !== computeIdentity.ino
        || computeProbe.prepare('PRAGMA data_version').get().data_version !== computeVersion) {
        throw new Error('Consistent cross-tier backup cut aborted: compute SQLite changed during snapshot');
      }
    }
    if (agendaProbe) {
      assertSafeDatabasePaths(agendaSource);
      const latest = statSync(agendaSource, { bigint: true });
      if (latest.dev !== agendaIdentity.dev || latest.ino !== agendaIdentity.ino
        || agendaProbe.prepare('PRAGMA data_version').get().data_version !== agendaVersion) {
        throw new Error('Consistent cross-tier backup cut aborted: Agenda SQLite changed during snapshot');
      }
    }

    assertRoutingCutUnchanged();
    if (queueProbe) {
      const latest = statSync(queueSource, { bigint: true });
      if (latest.dev !== queueIdentity.dev || latest.ino !== queueIdentity.ino
        || queueProbe.prepare('PRAGMA data_version').get().data_version !== queueVersion) {
        throw new Error('Consistent cross-tier backup cut aborted: agent queue SQLite changed during snapshot');
      }
    } else if (queuePath && lstatSync(queuePath, { throwIfNoEntry: false })) {
      throw new Error('Consistent cross-tier backup cut aborted: agent queue SQLite appeared during snapshot');
    }
    if (forgeProbe) {
      const latest = statSync(forgeSource, { bigint: true });
      if (latest.dev !== forgeIdentity.dev || latest.ino !== forgeIdentity.ino
        || forgeProbe.prepare('PRAGMA data_version').get().data_version !== forgeVersion) {
        throw new Error('Consistent cross-tier backup cut aborted: Forge SQLite changed during snapshot');
      }
    }

    // Recheck the Wiki after all catalog cuts: the bundle pins bytes, not the live branch tip.
    if (capturedWiki) {
      const absWikiDir = resolve(wikiRepoDir);
      let currentBranch = null;
      try {
        if (!existsSync(join(absWikiDir, 'commondir')) && !existsSync(join(absWikiDir, 'reftable'))) {
          const headPath = join(absWikiDir, 'HEAD');
          const headStat = lstatSync(headPath, { throwIfNoEntry: false });
          const headRaw = headStat && !headStat.isSymbolicLink() && headStat.isFile()
            ? readFileSync(headPath, 'utf8').trim() : '';
          if (headRaw.startsWith('ref: ')) {
            const candidate = headRaw.slice(5).trim();
            if (candidate.startsWith('refs/heads/') && !candidate.includes('..')) {
              const targetPath = join(absWikiDir, ...candidate.split('/'));
              const targetStat = lstatSync(targetPath, { throwIfNoEntry: false });
              if (targetStat && !targetStat.isSymbolicLink() && targetStat.isFile() && /^[0-9a-f]{40}$/u.test(readFileSync(targetPath, 'utf8').trim())) {
                currentBranch = candidate;
              }
            }
          }
        }
      } catch {
        currentBranch = null;
      }
      if (currentBranch === null) {
        const branch = runGit(['symbolic-ref', 'HEAD'], { cwd: absWikiDir, allowFailure: true });
        if (branch.status === 0) currentBranch = branch.stdout.trim();
      }
      if (currentBranch !== tier3Meta.branch || capturedWiki.headOid() !== tier3Meta.headOid) {
        throw new Error('Consistent cross-tier backup cut aborted: Working Wiki HEAD changed during snapshot; retry with a quiesced Wiki');
      }
    }

    // 6. Verify Tier 1 file did not mutate mid-cut when running without an external coordinator!
    if (tier1PreBytesSha && tier1?.statePath && typeof withConsistentCut !== 'function') {
      const postSha = sha256Hex(readFileSync(resolve(tier1.statePath)));
      if (postSha !== tier1PreBytesSha) {
        throw new Error(
          'Consistent cross-tier backup cut aborted: Tier 1 state changed concurrently during snapshot; stop active writers or pass withConsistentCut',
        );
      }
    }
  };

  try {
    if (typeof withConsistentCut === 'function') {
      await withConsistentCut(captureCut);
    } else {
      if ((tier1?.backendKind || 'json') === 'json' && tier1?.statePath) {
        const path = resolve(tier1.statePath);
        assertNoInterruptedRestore(path);
        jsonCutLock = acquireGatewayFileLock(path, { purpose: 'offline-backup', lockTtlMs: packed ? 300_000 : undefined });
        assertNoInterruptedRestore(path);
      }
      await captureCut();
      jsonCutLock?.assertOwnership();
    }
  } finally {
    jsonCutLock?.release();
    agendaProbe?.close();
    forumProbe?.close();
    queueProbe?.close();
    intakeProbe?.close();
    forgeProbe?.close();
    for (const { db } of authorityProbes) db.close();
    computeProbe?.close();
    if (artStore) {
      try { artStore.unpin(pinIdPre); } catch {}
      try { artStore.unpin(pinIdPost); } catch {}
      try { artStore.close(); } catch {}
    }
  }

  const manifest = {
    schemaVersion: selectBackupManifestVersion({ agentQueues: queueMeta, authorityStores: authoritySources.length }),
    archiveId,
    createdAt,
    releaseVersion: String(releaseVersion || '0.0.0-dev'),
    authorityIncarnation: capturedAuthorityIncarnation,
    tier1: tier1Meta,
    ...(agendaMeta ? { agenda: agendaMeta } : {}),
    ...(forumMeta ? { forum: forumMeta } : {}),
    ...(queueMeta ? { agentQueues: queueMeta } : {}),
    ...(routinesMeta ? { routines: routinesMeta } : {}),
    ...(intakeMeta ? { intake: intakeMeta } : {}),
    ...(forgeMeta ? { forge: forgeMeta } : {}),
    ...(authoritySources.length ? { authorityStores: authoritySnapshots } : {}),
    ...(computeMeta ? { compute: computeMeta } : {}),
    tier2: tier2Meta,
    tier3: tier3Meta,
    sessionLogging: sessionLogMeta,
  };

  const bundle = {
    manifest,
    payloads: {
      tier1B64: tier1PayloadB64,
      ...(agendaMeta ? { agendaSqliteB64: agendaPayloadB64 } : {}),
      ...(forumMeta ? { forumSqliteB64: forumPayloadB64 } : {}),
      ...(queueMeta ? { agentQueuesSqliteB64: queuePayload } : {}),
      ...(routinesMeta ? { routinesSqliteB64: routinesPayloadB64 } : {}),
      ...(intakeMeta ? { intakeSqliteB64: intakePayloadB64 } : {}),
      ...(forgeMeta ? { forgeSqliteB64: forgePayloadB64 } : {}),
      ...(authoritySources.length ? { authoritySqlite: authorityPayloads } : {}),
      ...(computeMeta ? { computeSqliteB64: computePayloadB64 } : {}),
      tier2BlobsB64,
      tier3BundleB64,
      sessionLogSqliteB64,
      sessionLogBlobsB64,
      sessionLogCursorsB64,
      sessionLogBatchesB64,
    },
  };

  const keyOptions = {
    archiveId,
    createdAt,
    keyId: safeKeyId,
    backupKey: masterKey,
  };
  const file = packed ? packBackupFile(outputPath || join(stage, 'archive.apbk'), bundle, keyOptions) : null;
  const legacy = !file ? encryptBackupEnvelope(bundle, keyOptions) : null;
  const envelopeSha256 = file?.sha256 || legacy.envelopeSha256;

  const sinkResults = Array.isArray(sinks) && sinks.length > 0
    ? await shipBackupToSinks({
      archiveId, envelopePath: file.path, envelopeSha256, createdAt, sinks, nowMs,
      resolveBackupKey: id => id === safeKeyId ? masterKey : resolveBackupKey?.(id),
    })
    : [];

  return {
    archiveId,
    createdAt,
    keyId: safeKeyId,
    envelopeSha256,
    archiveBytes: file?.sizeBytes ?? legacy.envelope.length,
    outputPath: outputPath ? file.path : null,
    manifest,
    sinks: sinkResults,
    envelope: legacy?.envelope,
  };
  } finally {
    if (stage) rmSync(stage, { recursive: true, force: true });
  }
}

/**
 * Ships an encrypted backup archive atomically to configured off-host sinks (`sync-root` directory,
 * `secondary-host` directory, or pluggable `object-store` uploader) with rolling retention pruning.
 * Never writes plaintext keys or credentials into any sink.
 */
export async function shipBackupToSinks({
  archiveId,
  envelope,
  envelopePath = null,
  envelopeSha256 = null,
  backupKey = null,
  resolveBackupKey = null,
  createdAt = new Date().toISOString(),
  sinks = [],
  nowMs = Date.now(),
} = {}) {
  const source = envelopePath ? fileSource(resolve(envelopePath)) : Buffer.isBuffer(envelope) ? Buffer.from(envelope) : null;
  if (!source || !(Buffer.isBuffer(source) ? source.length : source.size)) {
    throw new Error('shipBackupToSinks requires a non-empty encrypted archive');
  }
  const safeId = archiveId !== undefined && archiveId !== null
    ? assertSafeArchiveId(archiveId)
    : `bk-${randomUUID()}`;
  const expectedSha = envelopeSha256 || describeSource(source).sha256;
  const size = Buffer.isBuffer(source) ? source.length : source.size;
  const results = [];
  const keyCache = new Map();
  const hasResolver = typeof resolveBackupKey === 'function';
  const getDecipher = async header => {
    if (hasResolver && !keyCache.has(header.keyId)) {
      keyCache.set(header.keyId, Promise.resolve().then(() => resolveBackupKey(header.keyId)));
    }
    return createBackupDecipher(header, { backupKey: hasResolver ? await keyCache.get(header.keyId) : backupKey });
  };
  const canAuthenticate = backupKey !== null || hasResolver;
  const pathKey = path => process.platform === 'win32' ? path.toLowerCase() : path;
  const protectedPaths = envelopePath ? new Set([pathKey(source.file), pathKey(realpathSync.native(source.file))]) : null;
  const verifyIncoming = async archive => {
    const isBuffer = Buffer.isBuffer(archive);
    if (describeSource(isBuffer ? archive : fileSource(archive)).sha256 !== expectedSha) {
      throw new Error('Off-host sink archive checksum mismatch');
    }
    const inspected = isBuffer ? inspectBackupEnvelopeHeader(archive) : inspectBackupFileHeader(archive);
    assertSafeArchiveId(inspected.header.archiveId);
    assertValidKeyId(inspected.header.keyId);
    if (!Number.isFinite(Date.parse(inspected.header.createdAt))) throw new Error('Invalid backup archive creation time');
    const decipher = canAuthenticate ? await getDecipher(inspected.header) : null;
    if (!decipher) backupCryptoParameters(inspected.header);
    verifiedCiphertext(archive, inspected, decipher);
  };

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
      const destPath = resolve(absDir, fileName);
      const rel = relative(absDir, destPath);
      if (rel.startsWith('..') || isAbsolute(rel) || rel.includes('/') || rel.includes('\\')) {
        throw new Error(`Backup archive destination "${destPath}" escapes sink directory "${absDir}"`);
      }
      const part = `${destPath}.part-${randomUUID()}`;
      try {
        writeSource(part, source);
        await verifyIncoming(part);
        if (canAuthenticate) {
          renameSync(part, destPath);
        } else {
          try {
            linkSync(part, destPath);
          } catch (err) {
            if (err.code !== 'EEXIST') throw err;
            if (describeSource(fileSource(destPath)).sha256 !== expectedSha) {
              throw new Error(`Refusing to replace different bytes at "${destPath}" without archive authentication`);
            }
          }
        }
      } finally {
        rmSync(part, { force: true });
      }
      syncDirectory(absDir);

      // Ignore unreadable archives: retention cannot determine where they belong.
      const pruned = [];
      const maxArchives = Number.isInteger(sink.maxArchives) && sink.maxArchives >= 1 ? sink.maxArchives : null;
      const maxAgeDays = Number.isFinite(sink.maxAgeDays) && sink.maxAgeDays > 0 ? sink.maxAgeDays : null;
      const files = [];
      if ((maxArchives !== null || maxAgeDays !== null) && canAuthenticate) {
        for (const name of readdirSync(absDir).filter(f => f.endsWith('.apbk'))) {
          const full = join(absDir, name);
          try {
            const parsed = inspectBackupFileHeader(full);
            const { header } = parsed;
            const createdMs = Date.parse(header.createdAt);
            if (!Number.isFinite(createdMs)) continue;
            const decipher = await getDecipher(header);
            verifiedCiphertext(full, parsed, decipher);
            files.push({ name, full, createdMs });
          } catch { /* Never count or delete an archive that could not be authenticated. */ }
        }
        files.sort((a, b) => b.createdMs - a.createdMs || a.name.localeCompare(b.name));
      }

      // Apply retention strictly by newest archive creation order across ALL archives (including the incoming one)
      // so retrying an older archive can NEVER evict a newer recovery point!
      const ageCutoffMs = maxAgeDays !== null ? nowMs - (maxAgeDays * 86_400_000) : null;
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const overCount = maxArchives !== null && i >= maxArchives;
        const overAge = ageCutoffMs !== null && f.createdMs < ageCutoffMs;
        if (overCount || overAge) {
          try {
            if (protectedPaths && (protectedPaths.has(pathKey(f.full)) || protectedPaths.has(pathKey(realpathSync.native(f.full))))) continue;
            rmSync(f.full, { force: true });
            pruned.push(f.name);
          } catch {}
        }
      }
      const retained = !pruned.includes(fileName);
      results.push({
        kind,
        retained,
        destination: retained ? destPath : null,
        ...(retained ? {} : { prunedIncoming: true }),
        sha256: expectedSha,
        bytes: size,
        pruned,
      });
    } else if (kind === 'object-store' || kind === 'custom') {
      if (typeof sink.uploadFn !== 'function') {
        throw new Error(`Backup sink (${kind}) requires an uploadFn({ archiveId, fileName, openStream, sha256, createdAt })`);
      }
      // Snapshot file inputs before verification so the uploader cannot reopen an unverified source.
      const stageDir = envelopePath ? mkdtempSync(join(tmpdir(), 'apbk-upload-')) : null;
      try {
        const staged = stageDir ? join(stageDir, `${safeId}.apbk`) : null;
        if (staged) writeSource(staged, source);
        const uploadBytes = staged || Buffer.from(source);
        await verifyIncoming(uploadBytes);
        const receipt = await sink.uploadFn({
          archiveId: safeId,
          fileName: `${safeId}.apbk`,
          envelope: staged ? undefined : uploadBytes,
          ...(staged ? { envelopePath: staged, openStream: () => createReadStream(staged) } : {}),
          sizeBytes: size,
          sha256: expectedSha,
          createdAt,
        });
        results.push({ kind, sha256: expectedSha, bytes: size, receipt: receipt ?? { uploaded: true } });
      } finally {
        if (stageDir) rmSync(stageDir, { recursive: true, force: true });
      }
    } else {
      throw new Error(`Unsupported backup sink kind: "${kind}"`);
    }
  }
  return results;
}

const JSON_TIER1_NAMES = ['gateway-state.json', 'state.json', 'tier1-state.json'];

function readAuthorityDatabase(db, key) {
  const versions = new Map(db.prepare("SELECT key, value FROM meta WHERE key IN ('schemaVersion', 'authorityIncarnation')").all()
    .map(row => [row.key, Number(row.value)]));
  const schema = versions.get('schemaVersion');
  const incarnation = versions.get('authorityIncarnation');
  const table = key === 'resourceFence' ? 'resource_custody' : 'write_intents';
  if (!Number.isInteger(schema) || schema < 1 || schema > (key === 'resourceFence' ? 1 : 3)
      || !Number.isSafeInteger(incarnation) || incarnation < 1
      || !db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table)) {
    throw new Error('Invalid or unsupported backup authority database');
  }
  return incarnation;
}

async function stageRestoredAuthorityDatabase(path, key, incarnation) {
  const DatabaseSync = await getDatabaseSync();
  const db = new DatabaseSync(path);
  try {
    if (readAuthorityDatabase(db, key) !== incarnation || db.prepare('PRAGMA quick_check').get().quick_check !== 'ok') {
      throw new Error('Restored authority database does not match the manifest');
    }
    // Keep the old tokens, intent keys and outcomes. No old lease can become writable on the new host.
    db.exec('PRAGMA journal_mode = DELETE; BEGIN IMMEDIATE');
    if (key === 'resourceFence') {
      db.exec("UPDATE resource_custody SET state = 'fenced-prior-incarnation' WHERE state IN ('active','disconnect-grace')");
    } else {
      db.exec(`UPDATE grants SET revoked = 1;
        UPDATE write_intents SET status = 'outcome-unknown', error_detail = 'restored-pending-intent' WHERE status = 'pending'`);
    }
    db.exec('COMMIT');
  } finally { db.close(); }
}

function reclaimAbandonedRestoreStages(targetDir) {
  const stageFile = /^\.restore-(?:t1-[0-9a-f]{8}\.(?:json|sqlite)|(?:agenda|forum|agent-queues|routines|intake|authority|compute|forge|sl|sl-q)-[0-9a-f]{8}\.sqlite|recovery-[0-9a-f]{8}\.json)(?:-(?:wal|shm|journal)|\.tmp-\d+-[0-9a-f]{12})?$/u;
  const stageDir = /^\.restore-(?:(?:artifacts|wiki-repo|sl-(?:spool|blobs|cursors|batches))-[0-9a-f]{8}|wiki-bundle-[a-zA-Z0-9]{6})$/u;
  for (const entry of readdirSync(targetDir, { withFileTypes: true })) {
    if ((entry.isFile() && (stageFile.test(entry.name) || /^\.restore-transition\.json\.tmp-\d+-[0-9a-f]{12}$/u.test(entry.name)))
      || (entry.isDirectory() && stageDir.test(entry.name))) {
      rmSync(join(targetDir, entry.name), { recursive: true, force: true });
    }
  }
}

function assertCleanTargetDir(abs, { allowOverwrite = false } = {}) {
  const entries = readdirSync(abs).map(name => process.platform === 'win32' ? name.toLowerCase() : name).filter(name => ![
    AUTHORITY_RESTORE_GUARD_FILENAME, `${AUTHORITY_RESTORE_GUARD_FILENAME}-journal`,
    ...JSON_TIER1_NAMES.map(name => `${name}.lock`), 'gateway-state.sqlite.restore.lock', 'recovery-state.json.lock',
  ].includes(name));
  if (entries.length > 0 && !allowOverwrite) {
    throw new Error(
      `Refusing to restore into non-empty target directory "${abs}" without allowOverwrite: true`,
    );
  }
  if (allowOverwrite) {
    const managed = new Set([
      ...JSON_TIER1_NAMES, ...JSON_TIER1_NAMES.map(resumeGuardPath), 'gateway-state.sqlite',
      ...JSON_TIER1_NAMES.flatMap(name => ['agenda', 'forum', 'agent-queues', 'routines', 'intake', 'compute-pools', 'forges'].flatMap(kind =>
        ['', '-wal', '-shm', '-journal'].map(suffix => `${name}.${kind}.sqlite${suffix}`))),
      ...['', '-wal', '-shm', '-journal'].map(suffix => `gateway-state.sqlite.agent-queues.sqlite${suffix}`),
      'gateway-state.sqlite-wal', 'gateway-state.sqlite-shm', 'gateway-state.sqlite-journal',
      'recovery-state.json', '.resume-transition.json', 'backups', 'artifacts', 'working-wiki.git',
      'session-logging.sqlite', 'session-logging.sqlite-wal', 'session-logging.sqlite-shm',
      'session-logging.sqlite-journal', 'session-logging.quarantined.sqlite', 'spool', 'blobs', 'cursors', 'batches',
    ]);
    const unknown = entries.find(name => !managed.has(name) && !AUTHORITY_STORES.some(({ key, file }) => {
      const primary = name.replace(/-(?:wal|shm|journal)$/u, '');
      return isAuthorityStoreFilename(primary, file) || (key === 'writeBroker'
        && primary.endsWith('.executors.sqlite') && isAuthorityStoreFilename(primary.slice(0, -'.executors.sqlite'.length), file));
    }));
    if (unknown) throw new Error(`Refusing overwrite restore: unrecognized target layout entry "${unknown}"; restore into a new directory`);
  }
}

const payloadSource = payload => typeof payload === 'string' ? Buffer.from(payload, 'base64') : payload;

if (!isMainThread && workerData?.backupRestoreStage) {
  const { backupRestoreStage, options } = workerData;
  try {
    let value;
    switch (backupRestoreStage) {
      case 'sqlite-tier1': value = await applySafeStartToSqliteTier1(options.path, options); break;
      case 'artifacts': value = restoreArchivedArtifacts(options); break;
      case 'wiki': value = restoreArchivedWiki(options); break;
      case 'forge': value = await validateArchivedForge(options.path); break;
      case 'authority': value = await stageRestoredAuthorityDatabase(options.path, options.key, options.incarnation); break;
      case 'agenda': value = await validateArchivedStore(options.path, 'agenda', AGENDA_SCHEMA_VERSION, options.sessions); break;
      case 'forum': value = await validateArchivedStore(options.path, 'forum', FORUM_STORE_SCHEMA_VERSION); break;
      case 'agent-queues':
        await validateArchivedStore(options.path, 'agent_queue', AGENT_QUEUE_SCHEMA_VERSION);
        prepareRestoredAgentQueueDatabase(options.path);
        break;
      case 'intake': value = await validateArchivedStore(options.path, 'intake', ROUTING_INTAKE_SCHEMA_VERSION); break;
      case 'routines': {
        const routines = openRoutinesAndInboxStore(options.path, { readOnly: true });
        try {
          if (routines.getRecoveryStatus().phase !== 'paused') throw new Error('Archived Routines snapshot is not in safe-start recovery');
        } finally { routines.close(); }
        break;
      }
      case 'session-policy': value = await restoreSessionPolicy(options); break;
      default: throw new Error('Unknown backup restore stage');
    }
    parentPort.postMessage({ value });
  } catch (err) {
    parentPort.postMessage({ error: err.message });
  }
}

function restoreArchivedArtifacts({ stageDir, tier, blobMap, nowMs, limits }) {
  const objects = tier.objects || [];
  const sizes = new Map(objects.map(object => [object.sha256, object.sizeBytes]));
  let totalBytes = 0;
  let maxBytes = 0;
  for (const bytes of sizes.values()) {
    totalBytes += bytes;
    maxBytes = Math.max(maxBytes, bytes);
  }
  if (!Number.isSafeInteger(totalBytes) || totalBytes > MAX_PACKED_BYTES) throw new Error('Archived artifacts exceed the restore capacity');
  for (const key of ['maxObjectBytes', 'maxStoreBytes']) {
    if (limits?.[key] !== undefined && (!Number.isSafeInteger(limits[key]) || limits[key] <= 0)) {
      throw new Error(`Invalid artifact restore limit: ${key}`);
    }
  }
  if ((limits?.maxObjectBytes !== undefined && maxBytes > limits.maxObjectBytes)
    || (limits?.maxStoreBytes !== undefined && totalBytes > limits.maxStoreBytes)) {
    throw new Error('Archived artifacts exceed the configured restore byte limits');
  }
  const store = openArtifactStore(stageDir, {
    nowMs: () => nowMs,
    maxObjectBytes: Math.max(DEFAULT_MAX_OBJECT_BYTES, maxBytes),
    // put() admits a new scope against the full object size even if its bytes are already present.
    maxStoreBytes: Math.max(DEFAULT_STORE_BUDGET_BYTES, totalBytes + maxBytes),
  });
  try {
    const refsByHash = new Map();
    for (const ref of (tier.refs || [])) {
      if (!refsByHash.has(ref.sha256)) refsByHash.set(ref.sha256, []);
      refsByHash.get(ref.sha256).push(ref);
    }
    let restored = 0;
    for (const object of objects) {
      const refs = refsByHash.get(object.sha256) || (Array.isArray(tier.refs) ? [] : [{ scopeKey: 'default' }]);
      let any = false;
      let data;
      for (const ref of refs) {
        const ttlSec = ref.expiresAt ? Math.floor((Date.parse(ref.expiresAt) - nowMs) / 1000) : null;
        if (ttlSec !== null && (!Number.isFinite(ttlSec) || ttlSec <= 0)) continue;
        data ??= payloadSource(blobMap[object.sha256]);
        const scopeKey = ref.scopeKey || 'default';
        store.putVerifiedSource(data, object, { scopeKey, mediaType: ref.mediaType || 'application/octet-stream', ttlSec });
        any = true;
      }
      if (any) restored++;
    }
    return restored;
  } finally { store.close(); }
}

function restoreArchivedWiki({ stageDir, bundleDir, tier, payload }) {
  const branch = tier.branch || 'refs/heads/main';
  const wiki = openWorkingWiki(stageDir, { branch });
  if (tier.empty) return null;
  const file = join(bundleDir, 'wiki.bundle');
  writeSource(file, payloadSource(payload));
  const options = { cwd: stageDir };
  runGit(['bundle', 'verify', file], options);
  const [oid, ref] = runGit(['bundle', 'list-heads', file], options).stdout.trim().split(/\s+/u, 2);
  if (oid !== tier.headOid) throw new Error(`Restored Working Wiki bundle head mismatch: expected ${tier.headOid}, got ${oid}`);
  runGit(['fetch', '--no-tags', file, `${ref}:${branch}`], options);
  runGit(['symbolic-ref', 'HEAD', branch], options);
  wiki.assertLocalOnlyNoRemotes();
  const head = wiki.headOid();
  if (head !== tier.headOid) throw new Error(`Restored Working Wiki HEAD ${head} != manifest ${tier.headOid}`);
  return head;
}

function validateRetentionInventory(evidence) {
  if (evidence === null || evidence === undefined) return null;
  const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const timestamp = (value, label) => {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)) {
      throw new Error(`Invalid ${label}: expected a UTC timestamp`);
    }
    const ms = Date.parse(value);
    const canonical = value.includes('.') ? value : `${value.slice(0, -1)}.000Z`;
    if (!Number.isFinite(ms) || new Date(ms).toISOString() !== canonical) throw new Error(`Invalid ${label}`);
    return canonical;
  };
  if (!record(evidence)) throw new Error('Invalid Session Logging retention evidence');
  if (Object.hasOwn(evidence, 'retentionDays') && !positiveDays(evidence.retentionDays)) {
    throw new Error('Invalid Session Logging retentionDays: expected a finite positive number');
  }
  const complete = evidence.authoritative === true && evidence.complete === true;
  const entries = name => {
    if (Array.isArray(evidence[name])) return evidence[name];
    if (complete || Object.hasOwn(evidence, name)) throw new Error(`Invalid Session Logging retention inventory: ${name} must be an array`);
    return [];
  };
  const extraTombstones = Array.from(entries('extraTombstones'), (entry, i) => {
    const label = `Session Logging tombstone ${i + 1}`;
    if (!record(entry)) throw new Error(`Invalid ${label}`);
    const sessionId = assertSafeMetadataId(entry.sessionId, `${label} sessionId`);
    const scopeKey = assertSafeMetadataId(entry.scopeKey === undefined ? 'default' : entry.scopeKey, `${label} scopeKey`);
    if (entry.reason !== undefined && (typeof entry.reason !== 'string' || !entry.reason.trim())) {
      throw new Error(`Invalid ${label} reason`);
    }
    return { scopeKey, sessionId, reason: entry.reason, deletedAt: entry.deletedAt === undefined ? undefined : timestamp(entry.deletedAt, `${label} deletedAt`) };
  });
  const watermarks = Array.from(entries('watermarks'), (entry, i) => {
    const label = `Session Logging watermark ${i + 1}`;
    if (!record(entry)) throw new Error(`Invalid ${label}`);
    const scopeKey = assertSafeMetadataId(entry.scopeKey, `${label} scopeKey`);
    const expiredBeforeTs = entry.expiredBeforeTs == null ? null : timestamp(entry.expiredBeforeTs, `${label} expiredBeforeTs`);
    const budgetEvictedThroughTs = entry.budgetEvictedThroughTs == null ? null : timestamp(entry.budgetEvictedThroughTs, `${label} budgetEvictedThroughTs`);
    if (expiredBeforeTs === null && budgetEvictedThroughTs === null) throw new Error(`Invalid ${label}: no cutoff supplied`);
    return { scopeKey, expiredBeforeTs, budgetEvictedThroughTs };
  });
  return { complete, extraTombstones, watermarks };
}

async function validateArchivedStore(path, kind, schemaVersion, sessions) {
  const DatabaseSync = await getDatabaseSync();
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const label = { agenda: 'Agenda', forum: 'Forum', agent_queue: 'agent queue', intake: 'Routing intake' }[kind];
    const version = db.prepare(`SELECT value FROM ${kind}_meta WHERE key = 'schemaVersion'`).get()?.value;
    if (version !== String(schemaVersion)) throw new Error(`Unsupported archived ${label} SQLite schema version`);
    const checks = db.prepare('PRAGMA quick_check').all();
    if (checks.length !== 1 || checks[0].quick_check !== 'ok') throw new Error(`Archived ${label} SQLite integrity check failed`);
    if (kind === 'agenda') validateAgendaAssignments(db, sessions);
  } finally { db.close(); }
}

async function validateArchivedForge(path) {
  const DatabaseSync = await getDatabaseSync();
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const version = db.prepare("SELECT value FROM meta WHERE key = 'schemaVersion'").get()?.value;
    if (version !== String(FORGE_SCHEMA_VERSION)) throw new Error('Unsupported archived Forge SQLite schema version');
    const checks = db.prepare('PRAGMA quick_check').all();
    if (checks.length !== 1 || checks[0].quick_check !== 'ok') throw new Error('Archived Forge SQLite integrity check failed');
    const openPrs = db.prepare("SELECT pr_id, repo_key, number, doc_json FROM prs WHERE state = 'open' ORDER BY pr_id").all()
      .map(row => ({
        itemId: row.pr_id,
        kind: 'pr',
        repo: row.repo_key,
        prNumber: row.number,
        expectedHeadSha: JSON.parse(row.doc_json).headSha || null,
        status: 'pending-reconciliation',
      }));
    const pendingCreates = db.prepare(`
      SELECT principal, idempotency_key, request_hash,
        json_type(response_json, '$._progress.open') = 'object' AS acknowledged,
        json_extract(response_json, '$._progress.open.headSha') AS archived_head_sha,
        json_extract(response_json, '$._progress.open.state') AS archived_state
      FROM pr_idempotency
      WHERE op = 'prs.open' AND (json_type(response_json, '$._pending.open') IS NOT NULL
        OR json_type(response_json, '$._progress.open') IS NOT NULL)
      ORDER BY principal, idempotency_key
    `);
    return [...openPrs, ...Array.from(pendingCreates.iterate(), row => ({
      itemId: forgeCreateItemId(row), kind: 'pr-create', status: 'pending-reconciliation',
      ...(row.acknowledged ? {
        archivedCreateBaseline: { headSha: row.archived_head_sha || null, state: row.archived_state || 'open' },
      } : {}),
    }))];
  } finally { db.close(); }
}

function forgeCreateItemId(row) {
  return `pr-create:${sha256Hex(JSON.stringify([row.principal, row.idempotency_key, row.request_hash]))}`;
}

function pendingForgeCreateDelta(ref) {
  return {
    deltaId: `forge:${ref.itemId}`, scope: 'forge', kind: 'forge-pr-create-unconfirmed', itemId: ref.itemId,
    detail: ref.archivedCreateBaseline
      ? 'An archived PR create has no confirmed local result. Reconcile it using the original request and idempotency key, or explicitly triage it.'
      : 'The backup has no confirmed PR create baseline. Replay can identify the PR, but explicit operator triage is required.',
  };
}

async function reconcileForgeCreates(state, recoveryDir) {
  const pending = new Map((state.externalRefs || []).filter(ref =>
    ref.kind === 'pr-create' && ref.status === 'pending-reconciliation' && ref.archivedCreateBaseline).map(ref => [ref.itemId, ref]));
  if (!pending.size || !JSON_TIER1_NAMES.some(name => state.forgeStoreFile === `${name}.forges.sqlite`)) return;
  const path = join(recoveryDir, state.forgeStoreFile);
  assertSafeDatabasePaths(path);
  if (!existsSync(path)) return;
  const DatabaseSync = await getDatabaseSync();
  assertSafeDatabasePaths(path);
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    // Replay identifies the PR but may return a snapshot refreshed after the backup.
    const completed = db.prepare(`
      SELECT idem.principal, idem.idempotency_key, idem.request_hash, prs.pr_id, prs.repo_key, prs.number
      FROM pr_idempotency AS idem
      JOIN prs ON prs.pr_id = json_extract(idem.response_json, '$.pr.prId')
      WHERE idem.op = 'prs.open' AND json_type(idem.response_json, '$._pending') IS NULL
        AND json_type(idem.response_json, '$._progress') IS NULL
    `);
    for (const row of completed.iterate()) {
      const itemId = forgeCreateItemId(row);
      const ref = pending.get(itemId);
      if (ref) {
        const baseline = ref.archivedCreateBaseline;
        Object.assign(ref, {
          itemId: row.pr_id,
          kind: 'pr',
          repo: row.repo_key,
          prNumber: row.number,
          expectedHeadSha: baseline.headSha,
          expectedState: baseline.state,
          status: 'pending-reconciliation',
        });
        pending.delete(itemId);
        if (!pending.size) break;
      }
    }
  } finally { db.close(); }
}

function forgeRefsReconciled(state) {
  return (state.externalRefs || []).every(ref => ref.kind === 'pr-create'
    ? ['reconciled-clean', 'operator-overridden'].includes(ref.status)
    : ['reconciled-clean', 'ambiguous-delta', 'skipped-closed', 'skipped-already-merged'].includes(ref.status));
}

function verifyRestoredBundleChecksums(bundle) {
  if (!bundle || typeof bundle !== 'object' || !bundle.manifest || !bundle.payloads) {
    throw new Error('Malformed backup archive bundle: missing manifest or payloads');
  }
  const { manifest, payloads } = bundle;
  if (!Number.isInteger(manifest.schemaVersion) || manifest.schemaVersion < 1
    || manifest.schemaVersion > BACKUP_MANIFEST_SCHEMA_VERSION) {
    throw new Error(`Unsupported backup manifest schemaVersion ${manifest.schemaVersion}`);
  }
  if (manifest.schemaVersion === BACKUP_MANIFEST_SCHEMA_VERSION && !manifest.agentQueues) {
    throw new Error('Backup manifest is missing its required agent queue SQLite snapshot');
  }
  const verify = (entry, payload, label) => {
    if (payload === undefined || payload === null) throw new Error(`Backup missing ${label}`);
    const { sizeBytes, sha256 } = describeSource(payloadSource(payload));
    if (sizeBytes !== entry.sizeBytes || sha256 !== entry.sha256) throw new Error(`${label} checksum verification failed`);
  };
  if (manifest.tier1) verify(manifest.tier1, payloads.tier1B64, 'Tier 1 backup payload');
  if (manifest.agenda) verify(manifest.agenda, payloads.agendaSqliteB64, 'Agenda SQLite snapshot');
  if (manifest.forum) verify(manifest.forum, payloads.forumSqliteB64, 'Forum SQLite snapshot');
  if (manifest.agentQueues) verify(manifest.agentQueues, payloads.agentQueuesSqliteB64, 'Agent queues SQLite snapshot');
  if (manifest.routines) verify(manifest.routines, payloads.routinesSqliteB64, 'Routines SQLite snapshot');
  if (manifest.intake) verify(manifest.intake, payloads.intakeSqliteB64, 'Routing intake SQLite snapshot');
  if (manifest.forge) verify(manifest.forge, payloads.forgeSqliteB64, 'Forge SQLite snapshot');
  if (manifest.schemaVersion === AUTHORITY_BACKUP_MANIFEST_VERSION && !AUTHORITY_STORES.some(({ key }) => manifest.authorityStores?.[key])) {
    throw new Error('Backup manifest is missing authority SQLite snapshots');
  }
  for (const { key, file } of AUTHORITY_STORES) {
    const snapshot = manifest.authorityStores?.[key];
    if (!snapshot && !Object.hasOwn(payloads.authoritySqlite || {}, key)) continue;
    if (!snapshot) throw new Error(`Missing authority manifest entry for ${file}`);
    if (!Number.isSafeInteger(snapshot.incarnation) || snapshot.incarnation < 1 || snapshot.incarnation > manifest.authorityIncarnation) {
      throw new Error(`Invalid authority incarnation in ${file} manifest`);
    }
    verify(snapshot, payloads.authoritySqlite?.[key], file);
  }
  if (manifest.compute) verify(manifest.compute, payloads.computeSqliteB64, 'Compute SQLite snapshot');
  if (manifest.tier2?.included) {
    const blobMap = payloads.tier2BlobsB64 || {};
    for (const obj of (manifest.tier2.objects || [])) {
      if (!SHA256_RE.test(obj.sha256)) throw new Error(`Invalid Tier 2 object hash in manifest: ${obj.sha256}`);
      verify(obj, blobMap[obj.sha256], `Tier 2 artifact ${obj.sha256}`);
    }
  }
  if (manifest.tier3?.included && !manifest.tier3.empty) {
    verify({ ...manifest.tier3, sha256: manifest.tier3.bundleSha256 }, payloads.tier3BundleB64, 'Tier 3 Working Wiki bundle');
  }
  if (manifest.sessionLogging?.included) {
    verify(manifest.sessionLogging, payloads.sessionLogSqliteB64, 'Session Logging catalog');
    for (const [kind, key] of [['blob', 'Blobs'], ['cursor', 'Cursors'], ['batch', 'Batches']]) {
      const data = payloads[`sessionLog${key}B64`] || {};
      for (const item of (manifest.sessionLogging[`${kind}${kind === 'batch' ? 'es' : 's'}`] || [])) {
        verify(item, data[item.relPath], `Session Logging ${kind}: ${item.relPath}`);
      }
    }
  }
  return true;
}

async function enforceSessionLogDeletionPolicy(sqlitePath, { manifestSessionLog, nowMs }) {
  const DatabaseSync = await getDatabaseSync();
  const db = new DatabaseSync(sqlitePath);
  const retentionDays = positiveDays(manifestSessionLog.retentionDays) ? manifestSessionLog.retentionDays : 90;
  const retentionCutoffIso = new Date(nowMs - (retentionDays * 86_400_000)).toISOString();
  const nowIso = new Date(nowMs).toISOString();
  const hasTable = (name) => Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
  let purgedExpired = 0;
  let purgedTombstoned = 0;

  try {
    db.exec('BEGIN IMMEDIATE');
    if (hasTable('events')) {
      const eventCols = db.prepare('PRAGMA table_info(events)').all().map(c => c.name);
      const hasEventId = eventCols.includes('id');
      const hasBlobHash = eventCols.includes('blob_hash');
      const hasScopeKey = eventCols.includes('scope_key');
      const hasFts = hasTable('excerpts_fts');
      const hasBlobs = hasTable('blobs');
      const hasWatermarks = hasTable('retention_watermarks');
      const hasScopeUsage = hasTable('scope_usage');

      const stmtDelFts = hasFts ? db.prepare('DELETE FROM excerpts_fts WHERE rowid = ?') : null;
      const stmtDecBlob = hasBlobs ? db.prepare('UPDATE blobs SET ref_count = ref_count - 1 WHERE blob_hash = ? AND scope_key = ?') : null;
      const stmtDelZeroBlob = hasBlobs ? db.prepare('DELETE FROM blobs WHERE blob_hash = ? AND scope_key = ? AND ref_count <= 0') : null;
      const stmtDelEvent = hasEventId ? db.prepare('DELETE FROM events WHERE id = ?') : null;

      // 1. Advance per-scope expiry watermark BEFORE deleting expired events so reopening with a longer
      //    retention period can NEVER resurrect expired history through replay!
      if (hasWatermarks && hasScopeKey) {
        const scopes = new Set([
          ...db.prepare('SELECT DISTINCT scope_key AS s FROM events').all().map(r => r.s),
          ...(hasTable('sessions') ? db.prepare('SELECT DISTINCT scope_key AS s FROM sessions').all().map(r => r.s) : []),
          ...(hasTable('ingest_batches') ? db.prepare('SELECT DISTINCT scope_key AS s FROM ingest_batches').all().map(r => r.s) : []),
          ...db.prepare('SELECT DISTINCT scope_key AS s FROM retention_watermarks').all().map(r => r.s),
        ].filter(Boolean));
        const stmtAdvanceWm = db.prepare(`
          INSERT INTO retention_watermarks (scope_key, expired_before_ts, budget_evicted_through_ts, updated_at)
          VALUES (?, ?, NULL, ?)
          ON CONFLICT(scope_key) DO UPDATE SET
            expired_before_ts = CASE
              WHEN retention_watermarks.expired_before_ts IS NULL OR excluded.expired_before_ts > retention_watermarks.expired_before_ts
              THEN excluded.expired_before_ts ELSE retention_watermarks.expired_before_ts END,
            updated_at = excluded.updated_at
        `);
        for (const sc of scopes) stmtAdvanceWm.run(sc, retentionCutoffIso, nowIso);
      }

      const deleteEventRows = (rows) => {
        for (const row of rows) {
          if (stmtDelFts && row.id !== undefined) stmtDelFts.run(row.id);
          if (stmtDelEvent && row.id !== undefined) stmtDelEvent.run(row.id);
          if (stmtDecBlob && row.blob_hash && row.scope_key) {
            stmtDecBlob.run(row.blob_hash, row.scope_key);
            stmtDelZeroBlob.run(row.blob_hash, row.scope_key);
          }
        }
        return rows.length;
      };

      const selCols = `${hasEventId ? 'id' : 'rowid AS id'}${hasScopeKey ? ', scope_key' : ", 'default' AS scope_key"}${hasBlobHash ? ', blob_hash' : ', NULL AS blob_hash'}`;

      // 2. Purge expired events past configured retention cutoff
      if (hasEventId) {
        const expRows = db.prepare(`SELECT ${selCols} FROM events WHERE ts < ?`).all(retentionCutoffIso);
        purgedExpired += deleteEventRows(expRows);
      } else {
        const expRes = db.prepare('DELETE FROM events WHERE ts < ?').run(retentionCutoffIso);
        purgedExpired += Number(expRes.changes || 0);
      }

      // 3. Purge events below per-scope expiry or budget eviction watermarks
      if (hasWatermarks && hasScopeKey) {
        const wmRows = db.prepare('SELECT scope_key, expired_before_ts, budget_evicted_through_ts FROM retention_watermarks').all();
        for (const wm of wmRows) {
          if (typeof wm.expired_before_ts === 'string' && wm.expired_before_ts) {
            if (hasEventId) {
              purgedExpired += deleteEventRows(db.prepare(`SELECT ${selCols} FROM events WHERE scope_key = ? AND ts < ?`).all(wm.scope_key, wm.expired_before_ts));
            } else {
              purgedExpired += Number(db.prepare('DELETE FROM events WHERE scope_key = ? AND ts < ?').run(wm.scope_key, wm.expired_before_ts).changes || 0);
            }
          }
          if (typeof wm.budget_evicted_through_ts === 'string' && wm.budget_evicted_through_ts) {
            if (hasEventId) {
              purgedExpired += deleteEventRows(db.prepare(`SELECT ${selCols} FROM events WHERE scope_key = ? AND ts <= ?`).all(wm.scope_key, wm.budget_evicted_through_ts));
            } else {
              purgedExpired += Number(db.prepare('DELETE FROM events WHERE scope_key = ? AND ts <= ?').run(wm.scope_key, wm.budget_evicted_through_ts).changes || 0);
            }
          }
        }
      }

      // 4. Purge tombstoned sessions (removing events, contentless FTS5 entries, and embedded Zstd blob payloads!)
      if (hasTable('tombstones')) {
        if (hasEventId) {
          const tombRows = db.prepare(`
            SELECT ${selCols} FROM events WHERE EXISTS (
              SELECT 1 FROM tombstones t
              WHERE t.scope_key = events.scope_key AND t.session_id = events.session_id
            )
          `).all();
          purgedTombstoned += deleteEventRows(tombRows);
        } else {
          const tombRes = db.prepare(`
            DELETE FROM events WHERE EXISTS (
              SELECT 1 FROM tombstones t
              WHERE t.scope_key = events.scope_key AND t.session_id = events.session_id
            )
          `).run();
          purgedTombstoned += Number(tombRes.changes || 0);
        }
      }

      // 5. Reclaim any orphaned blobs (ref_count <= 0) and orphaned session rows, and invalidate cached scope_usage!
      if (hasBlobs) {
        db.prepare('DELETE FROM blobs WHERE ref_count <= 0').run();
      }
      if (hasTable('sessions')) {
        db.prepare(`
          DELETE FROM sessions WHERE NOT EXISTS (
            SELECT 1 FROM events e WHERE e.scope_key = sessions.scope_key AND e.session_id = sessions.session_id
          )
        `).run();
      }
      if (hasScopeUsage) {
        db.prepare('DELETE FROM scope_usage').run();
      }
    }
    for (const [table, column] of [['gaps', 'recorded_at'], ['ingest_batches', 'accepted_at']]) {
      if (hasTable(table)) db.prepare(`DELETE FROM ${table} WHERE ${column} < ?`).run(retentionCutoffIso);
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

async function restoreSessionPolicy({ path, spoolDir, batches, manifestSessionLog, nowMs, findBlobHashes }) {
  if (batches.length > 0) {
    const catalog = openSessionLogCatalog(path, { retentionDays: manifestSessionLog.retentionDays });
    try {
      for (const { relPath } of batches) {
        if (relPath.includes('/') || relPath.includes('\\')) throw new Error('Invalid sealed batch filename');
        const batch = JSON.parse(readFileSync(join(spoolDir, 'batches', relPath), 'utf8'));
        if (relPath !== `${batch.batchId}.json`) throw new Error('Sealed batch filename does not match its ID');
        if (!catalog.compactBatch(batch, { nowMs }).accepted) throw new Error('Session Logging batch replay was not committed');
        if (!acknowledgeBatchReceipt(spoolDir, batch.batchId).reclaimed) throw new Error('Session Logging batch receipt was not recorded');
      }
    } finally { catalog.close(); }
  }
  const policyResult = await enforceSessionLogDeletionPolicy(path, { manifestSessionLog, nowMs });
  const permittedBlobHashes = new Set();
  if (findBlobHashes) {
    const DatabaseSync = await getDatabaseSync();
    const db = new DatabaseSync(path, { readOnly: true });
    try {
      if (db.prepare('PRAGMA table_info(events)').all().some(col => col.name === 'blob_hash')) {
        for (const row of db.prepare('SELECT DISTINCT blob_hash FROM events WHERE blob_hash IS NOT NULL').iterate()) {
          permittedBlobHashes.add(String(row.blob_hash));
        }
      }
    } finally { db.close(); }
  }
  return { policyResult, permittedBlobHashes };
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
function isSupportedRecordVersion(version, supported) {
  return Number.isInteger(version) && version >= 1 && version <= supported;
}

async function applySafeStartToSqliteTier1(sqlitePath, options) {
  const DatabaseSync = await getDatabaseSync();
  const db = new DatabaseSync(sqlitePath);
  try { return applySafeStartToSqliteConnection(db, options); }
  finally { db.close(); }
}

export function applySafeStartToSqliteConnection(db, {
  freshAuthorityIncarnation,
  recoveryEpochId,
  authorityIdentity,
  coalesceMissedTicks = false,
  maxCoalescedTicks = 1,
  nowMs,
}) {
  const hasTable = (name) => Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
  if (!hasTable('gateway_meta') && !hasTable('gateway_records') && !hasTable('gateway_writer_lease')) {
    throw new Error('Refusing SQLite Tier 1 restore: unrecognized schema (missing Aperture Gateway tables)');
  }
  const nowIso = new Date(nowMs).toISOString();
  const pausedRoutines = [];
  const pausedAutopilotItems = [];
  const openExternalRefs = [];
  const trackedDiskAssets = [];
  const incompatibleRecords = [];
  const SUPPORTED_RECORD_SCHEMA_VERSION = 1;

  try {
    db.exec('BEGIN IMMEDIATE');
    {
      db.exec(`CREATE TABLE IF NOT EXISTS gateway_writer_lease (
        slot_id INTEGER PRIMARY KEY CHECK (slot_id = 1),
        writer_id TEXT NOT NULL, generation INTEGER NOT NULL,
        authority_incarnation INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL,
        acquired_at TEXT NOT NULL, heartbeat_at TEXT NOT NULL, lease_expires_at TEXT NOT NULL,
        draining_since TEXT, handoff_target_writer_id TEXT
      )`);
      db.prepare(`
        INSERT INTO gateway_writer_lease (slot_id, writer_id, generation, authority_incarnation, state, acquired_at, heartbeat_at, lease_expires_at)
        VALUES (1, ?, 1, ?, 'drained', ?, ?, ?)
        ON CONFLICT(slot_id) DO UPDATE SET
          state = excluded.state, authority_incarnation = excluded.authority_incarnation, heartbeat_at = excluded.heartbeat_at
      `).run(`restore-${recoveryEpochId}`, freshAuthorityIncarnation, nowIso, nowIso, nowIso);
    }
    if (hasTable('gateway_meta')) {
      db.prepare(`
        INSERT INTO gateway_meta (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
      `).run('authorityIncarnation', String(freshAuthorityIncarnation), nowIso);
      db.prepare(`
        INSERT INTO gateway_meta (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
      `).run('recoveryEpochId', recoveryEpochId, nowIso);
      db.prepare(`
        INSERT INTO gateway_meta (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
      `).run('authorityIdentity', authorityIdentity, nowIso);
      db.prepare(`
        INSERT INTO gateway_meta (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
      `).run('recoveryAutonomyPaused', 'true', nowIso);
    }
    if (hasTable('gateway_records')) {
      const recordCols = db.prepare('PRAGMA table_info(gateway_records)').all().map(c => c.name);
      const hasSchemaVersionCol = recordCols.includes('schema_version');
      const hasRevisionCol = recordCols.includes('revision');
      const selectCols = ['collection', 'record_id', 'payload'];
      if (hasSchemaVersionCol) selectCols.push('schema_version');
      if (hasRevisionCol) selectCols.push('revision');
      const rows = db.prepare(`SELECT ${selectCols.join(', ')} FROM gateway_records`).all();
      const stmtUpdate = hasRevisionCol
        ? db.prepare('UPDATE gateway_records SET status = ?, revision = ?, payload = ?, updated_at = ? WHERE collection = ? AND record_id = ?')
        : db.prepare('UPDATE gateway_records SET status = ?, payload = ?, updated_at = ? WHERE collection = ? AND record_id = ?');
      for (const r of rows) {
        const colVer = hasSchemaVersionCol && r.schema_version !== null && r.schema_version !== undefined
          ? Number(r.schema_version)
          : 1;
        let payload;
        try { payload = JSON.parse(String(r.payload)); } catch { continue; }
        const payloadVer = payload && payload.schemaVersion !== undefined ? Number(payload.schemaVersion) : 1;
        if (
          !isSupportedRecordVersion(colVer, SUPPORTED_RECORD_SCHEMA_VERSION)
          || !isSupportedRecordVersion(payloadVer, SUPPORTED_RECORD_SCHEMA_VERSION)
        ) {
          // Preserve newer-format records untouched and keep them write-blocked pending version-aware repair!
          incompatibleRecords.push({
            collection: String(r.collection),
            recordId: String(r.record_id),
            schemaVersion: !isSupportedRecordVersion(colVer, SUPPORTED_RECORD_SCHEMA_VERSION) && Number.isFinite(colVer)
              ? colVer : Number.isFinite(payloadVer) ? payloadVer : 999,
          });
          continue;
        }
        let changed = false;
        if (r.collection === 'sessions' && payload?.freshQueueAdmission === true) {
          payload.freshQueueAdmission = false;
          changed = true;
        } else if (r.collection === 'attachments' && (payload.status === 'attached' || payload.status === 'pending')) {
          payload.status = 'detached';
          payload.detachedReason = 'restored-fresh-incarnation';
          changed = true;
        } else if (r.collection === 'venues' && payload.lease) {
          payload.lease = null;
          changed = true;
        } else if (r.collection === 'claims' && payload.status !== 'released' && payload.status !== 'transferred') {
          // Revoke writer authority while preserving `requires-settlement` so dirty claims still gate sessions.close!
          payload.status = 'requires-settlement';
          payload.writerAuthorityRevoked = true;
          payload.revokedReason = 'restored-fresh-incarnation';
          payload.lease = null;
          changed = true;
        } else if (r.collection === 'routines') {
          const tickRes = applyMissedTickPolicy(payload, { nowMs, coalesceMissedTicks, maxCoalescedTicks });
          if (tickRes.changed) changed = true;
          if (payload.mutating !== false && payload.enabled !== false) {
            payload.pausedForRecovery = true;
            changed = true;
            pausedRoutines.push({
              routineId: payload.routineId || r.record_id,
              name: payload.name || payload.routineId || r.record_id,
              mutating: true,
              skippedMissedTicks: tickRes.skippedTickIds,
              retainedCoalescedTicks: tickRes.retainedCoalescedTicks,
              coalesced: Boolean(coalesceMissedTicks && tickRes.missedTicks.length > 0),
              logicalOccurrenceSpacePreserved: true,
            });
          }
        } else if (r.collection === 'assets') {
          if (payload.lease) { payload.lease = null; changed = true; }
          if (payload.machineId && payload.path) {
            trackedDiskAssets.push({
              assetId: payload.assetId || r.record_id,
              kind: payload.kind || null,
              machineId: payload.machineId,
              path: payload.path,
              branch: payload.branch || null,
              headSha: payload.headSha || null,
              archivedStatus: payload.status ?? null,
              status: payload.status === 'missing' ? 'missing' : 'pending-reconciliation',
            });
          }
        } else if (r.collection === 'tasks') {
          changed = recoverTask(payload, payload.taskId || r.record_id, pausedAutopilotItems, openExternalRefs);
        }
        if (changed) {
          const baseRev = hasRevisionCol && Number.isInteger(r.revision)
            ? r.revision
            : (Number.isInteger(payload.revision) ? payload.revision : 0);
          const nextRev = baseRev + 1;
          if (r.collection === 'sessions') Object.assign(payload, advanceQueueAwareRevision(payload, nextRev));
          payload.revision = nextRev;
          payload.updatedAt = nowIso;
          if (hasRevisionCol) {
            stmtUpdate.run(typeof payload.status === 'string' ? payload.status : null, nextRev, JSON.stringify(payload), nowIso, r.collection, r.record_id);
          } else {
            stmtUpdate.run(typeof payload.status === 'string' ? payload.status : null, JSON.stringify(payload), nowIso, r.collection, r.record_id);
          }
        }
      }
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  return { pausedRoutines, pausedAutopilotItems, openExternalRefs, trackedDiskAssets, incompatibleRecords };
}

function readSqliteWriter(db) {
  const hasLease = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_writer_lease'").get();
  return hasLease ? db.prepare('SELECT * FROM gateway_writer_lease WHERE slot_id = 1').get() : null;
}

function assertLocalRestoreSqlite(path) {
  const root = realpathSync.native(dirname(path));
  for (const candidate of [path, `${path}-wal`, `${path}-shm`, `${path}-journal`]) {
    const stat = lstatSync(candidate, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.nlink !== 1 || dirname(realpathSync.native(candidate)) !== root)) {
      throw new Error(`Unsafe SQLite restore target "${candidate}": expected a local regular file, not a symlink`);
    }
  }
}

function readSqliteAuthorityFloor(db, writer) {
  const hasMeta = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_meta'").get();
  const meta = hasMeta && db.prepare("SELECT value FROM gateway_meta WHERE key = 'authorityIncarnation'").get();
  const values = [];
  if (writer) values.push(['gateway_writer_lease', writer.authority_incarnation]);
  if (meta) values.push(['gateway_meta', meta.value]);
  return values.reduce((floor, [source, raw]) => {
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value < 1) throw new Error(`Invalid SQLite ${source} authority incarnation`);
    return Math.max(floor, value);
  }, 0);
}

function assertSqliteWriterOffline(writer) {
  if (writer && writer.state !== 'drained' && Date.parse(writer.lease_expires_at) > Date.now()) {
    throw new Error(`Active SQLite Tier 1 writer "${writer.writer_id}" holds gateway_writer_lease until ${writer.lease_expires_at}; drain and stop the Hub first`);
  }
}

async function holdSqliteRestoreLease(path) {
  const DatabaseSync = await getDatabaseSync();
  const writerId = `whole-system-restore-${randomUUID()}`;
  const ttlMs = 60_000;
  const transaction = fn => {
    assertLocalRestoreSqlite(path);
    const db = new DatabaseSync(path);
    try {
      db.exec('PRAGMA busy_timeout = 100; BEGIN IMMEDIATE');
      const result = fn(db);
      db.exec('COMMIT');
      return result;
    } finally {
      db.close();
    }
  };
  const initial = transaction(db => {
    const writer = readSqliteWriter(db);
    assertSqliteWriterOffline(writer);
    const incarnation = readSqliteAuthorityFloor(db, writer);
    const hasLease = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_writer_lease'").get();
    if (!hasLease) return { incarnation, leased: false };
    const at = new Date().toISOString();
    db.prepare(`
      INSERT INTO gateway_writer_lease (slot_id, writer_id, generation, authority_incarnation, state, acquired_at, heartbeat_at, lease_expires_at)
      VALUES (1, ?, 1, 1, 'active', ?, ?, ?)
      ON CONFLICT(slot_id) DO UPDATE SET writer_id = excluded.writer_id, state = 'active',
        heartbeat_at = excluded.heartbeat_at, lease_expires_at = excluded.lease_expires_at
    `).run(writerId, at, at, new Date(Date.now() + ttlMs).toISOString());
    return { incarnation, leased: true, previous: writer };
  });
  if (!initial.leased) return { incarnation: initial.incarnation }; // The filesystem gate still excludes SQLite starts.
  const renew = () => transaction(db => {
    const at = Date.now();
    const change = db.prepare(`
      UPDATE gateway_writer_lease SET heartbeat_at = ?, lease_expires_at = ?
      WHERE slot_id = 1 AND writer_id = ? AND state = 'active' AND lease_expires_at > ?
    `).run(new Date(at).toISOString(), new Date(at + ttlMs).toISOString(), writerId, new Date(at).toISOString());
    if (change.changes !== 1) throw new Error('SQLite restore lease expired or lost; aborting publication');
  });
  const timer = setInterval(() => { try { renew(); } catch {} }, ttlMs / 3);
  timer.unref();
  return {
    incarnation: initial.incarnation,
    writerId,
    stopRenewing() { clearInterval(timer); },
    assertOwnership() {
      renew();
      const db = new DatabaseSync(path);
      try {
        // Leaving WAL mode requires other connected WAL handles to close.
        // The filesystem gate prevents an Aperture writer from opening a new one.
        db.exec('PRAGMA busy_timeout = 100');
        const mode = db.prepare('PRAGMA journal_mode = DELETE').get()?.journal_mode;
        if (mode !== 'delete') throw new Error('SQLite journal is still in use');
      } catch (err) {
        throw new Error('Close all SQLite Tier 1 connections before restore publication', { cause: err });
      } finally {
        db.close();
      }
    },
    release({ published }) {
      clearInterval(timer);
      if (published || !existsSync(path)) return;
      transaction(db => {
        if (initial.previous) {
          const { writer_id, state, heartbeat_at, lease_expires_at } = initial.previous;
          db.prepare(`
            UPDATE gateway_writer_lease SET writer_id = ?, state = ?, heartbeat_at = ?, lease_expires_at = ?
            WHERE slot_id = 1 AND writer_id = ?
          `).run(writer_id, state, heartbeat_at, lease_expires_at, writerId);
        } else {
          db.prepare('DELETE FROM gateway_writer_lease WHERE slot_id = 1 AND writer_id = ?').run(writerId);
        }
      });
    },
  };
}

function restoreMappings(targetDir, journal) {
  if (!Array.isArray(journal.mappings) || journal.mappings.length === 0) {
    throw new Error('Incomplete restore journal has no recoverable mappings; inspect the target and its staged backups');
  }
  const targetSet = new Set();
  for (const { targetPath, stagePath, backupPath, hadTarget } of journal.mappings) {
    for (const path of [targetPath, backupPath, ...(stagePath === null ? [] : [stagePath])]) {
      if (typeof path !== 'string' || dirname(resolve(path)) !== targetDir || path !== resolve(path) || targetSet.has(path)) {
        throw new Error('Incomplete restore journal contains invalid or duplicate paths');
      }
      targetSet.add(path);
    }
    if (!backupPath.startsWith(join(targetDir, '.restore-prev-'))
      || (stagePath && !stagePath.startsWith(join(targetDir, '.restore-')))
      || typeof hadTarget !== 'boolean') {
      throw new Error('Incomplete restore journal contains invalid mappings');
    }
  }
  return journal.mappings;
}

function syncDirectory(dir) {
  let fd;
  try {
    fd = openSync(dir, 'r');
    fsyncSync(fd);
  } catch (err) {
    if (!['EISDIR', 'EPERM', 'EINVAL', 'EBADF', 'ENOTSUP', 'EOPNOTSUPP'].includes(err.code)
      && !(process.platform === 'win32' && err.code === 'EACCES')) throw err;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function finishRestoreJournal(targetDir, journalPath, journal) {
  const mappings = restoreMappings(targetDir, journal);
  if (journal.status === 'committing') {
    for (const { targetPath, stagePath, backupPath, hadTarget } of [...mappings].reverse()) {
      const hasBackup = existsSync(backupPath);
      if (stagePath && !existsSync(stagePath)) {
        if ((hadTarget && !hasBackup) || !existsSync(targetPath)) {
          throw new Error(`Cannot determine interrupted restore state for "${targetPath}"; journal retained`);
        }
        renameSync(targetPath, stagePath);
        syncDirectory(targetDir);
      }
      if (hasBackup) {
        renameSync(backupPath, targetPath);
      } else if (hadTarget && !existsSync(targetPath)) {
        throw new Error(`Missing original restore target "${targetPath}"; journal retained`);
      }
    }
  } else if (journal.status !== 'committed') {
    throw new Error('Restore journal requires external PostgreSQL commit verification before recovery');
  }
  syncDirectory(targetDir);
  rmSync(journalPath);
  syncDirectory(targetDir);
  for (const { stagePath, backupPath } of mappings) {
    for (const path of [stagePath, backupPath].filter(Boolean)) {
      try { rmSync(path, { recursive: true, force: true }); } catch {}
    }
  }
}

export async function restoreWholeSystemBackup({
  archivePath = null,
  archiveBuffer = null,
  backupKey = null,
  resolveBackupKey = null,
  ...options
} = {}) {
  if (!options.targetDir || typeof options.targetDir !== 'string') {
    throw new Error('restoreWholeSystemBackup requires targetDir');
  }
  const keyOptions = { backupKey, resolveBackupKey };
  const opened = Buffer.isBuffer(archiveBuffer) ? await decryptBackupEnvelope(archiveBuffer, keyOptions)
    : archivePath ? await openBackupBundle(resolve(archivePath), keyOptions) : null;
  if (!opened) throw new Error('restoreWholeSystemBackup requires archivePath or archiveBuffer');
  try {
    verifyRestoredBundleChecksums(opened.bundle);
    return await restoreVerifiedWholeSystemBackup({ ...options, ...opened });
  } finally { opened.cleanup?.(); }
}

async function restoreVerifiedWholeSystemBackup({
  header,
  bundle,
  targetDir,
  pgRestoreFn = null,
  resolveInterruptedPostgresCommit = null,
  allowedTier1Backends = null,
  requireTier1 = false,
  authorityFloor = 0,
  authorityCounterPath = null,
  allocateAuthorityIncarnation = null,
  currentRetentionEvidence = null,
  resolveRetentionEvidence = null,
  artifactStoreLimits = null,
  allowOverwrite = false,
  coalesceMissedTicks = false,
  maxCoalescedTicks = 1,
  nowMs = Date.now(),
} = {}) {
  const { manifest, payloads } = bundle;
  if (requireTier1 && !manifest.tier1) throw new Error('Starting a restored Gateway requires a Tier 1 backup');
  if (
    Array.isArray(allowedTier1Backends)
    && manifest.tier1?.backendKind
    && !allowedTier1Backends.includes(manifest.tier1.backendKind)
  ) {
    throw new Error(
      `Refusing restore: archive Tier 1 backendKind "${manifest.tier1.backendKind}" is not supported by this launcher (allowed: ${allowedTier1Backends.join(', ')})`,
    );
  }

  const absTarget = resolve(targetDir);
  const effectiveCounterPath = authorityCounterPath
    ? resolve(authorityCounterPath)
    : join(dirname(absTarget), '.aperture-authority-counter.json');
  if (pathAliases(absTarget).some(root => pathAliases(effectiveCounterPath).some(path => isWithinDirectory(root, path)))) {
    throw new Error('Authority counter path must be outside the restore target directory');
  }
  ensurePrivateDir(absTarget);
  const jsonPaths = JSON_TIER1_NAMES.map(name => join(absTarget, name));
  const existingSqlitePath = join(absTarget, 'gateway-state.sqlite');
  const queueCandidates = [...jsonPaths, existingSqlitePath];
  for (const [entry, suffix] of [['compute', '.compute-pools.sqlite'], ['forge', '.forges.sqlite'], ['intake', '.intake.sqlite']]) {
    if (!manifest[entry]) continue;
    const base = jsonPaths.find(path => existsSync(`${path}${suffix}`)) || jsonPaths[0];
    secureWindowsDatabasePaths(`${base}${suffix}`, undefined, { directoryOnly: true });
  }
  if (manifest.agentQueues) {
    const base = manifest.tier1?.backendKind === 'sqlite' ? existingSqlitePath : jsonPaths[0];
    secureWindowsDatabasePaths(resolveAgentQueueStorePath(base), undefined, { directoryOnly: true });
  }
  const restoreLocks = [];
  let jsonTier1Path = jsonPaths[0];
  const transitionJournalPath = join(absTarget, '.restore-transition.json');
  const recoveryPath = join(absTarget, 'recovery-state.json');
  let sqliteGate = null;
  let recoveryLock = null;
  let sqliteLease = null;
  let executorGuard = null;
  let authorityRestoreGuard = null;
  const incumbentAuthorities = [];
  function closeIncumbentAuthorities() {
    while (incumbentAuthorities.length) incumbentAuthorities.pop().close();
  }
  let sqlitePublished = false;
  try {
  for (const path of jsonPaths) restoreLocks.push(acquireGatewayFileLock(path, { purpose: 'whole-system-restore' }));
  sqliteGate = acquireGatewayFileLock(`${existingSqlitePath}.restore`, { purpose: 'whole-system-restore' });
  recoveryLock = acquireGatewayFileLock(recoveryPath, { purpose: 'whole-system-restore' });
  if (manifest.authorityStores || existsSync(join(absTarget, AUTHORITY_RESTORE_GUARD_FILENAME))
      || existsSync(transitionJournalPath)) {
    authorityRestoreGuard = holdAuthorityRestoreGuard(absTarget, { restore: true });
  }
  assertLocalRestoreSqlite(existingSqlitePath);
  if (existsSync(transitionJournalPath)) {
    const interrupted = JSON.parse(readFileSync(transitionJournalPath, 'utf8'));
    if (interrupted.status === 'verifying-postgres-commit' && typeof resolveInterruptedPostgresCommit === 'function') {
      const committed = await resolveInterruptedPostgresCommit({
        archiveId: interrupted.archiveId,
        authorityIdentity: interrupted.authorityIdentity,
      });
      if (typeof committed !== 'boolean') throw new Error('Unable to verify interrupted PostgreSQL commit; journal retained');
      for (const lock of restoreLocks) lock.assertOwnership();
      sqliteGate.assertOwnership();
      recoveryLock.assertOwnership();
      interrupted.status = committed ? 'committed' : 'committing';
      writeFilePrivateAtomic(transitionJournalPath, JSON.stringify(interrupted, null, 2));
      syncDirectory(absTarget);
    }
    finishRestoreJournal(absTarget, transitionJournalPath, interrupted);
    assertLocalRestoreSqlite(existingSqlitePath);
    if (interrupted.sqliteWriterId && existsSync(existingSqlitePath)) {
      const DatabaseSync = await getDatabaseSync();
      const db = new DatabaseSync(existingSqlitePath);
      try {
        db.prepare("UPDATE gateway_writer_lease SET state = 'drained' WHERE slot_id = 1 AND writer_id = ?").run(interrupted.sqliteWriterId);
      } finally { db.close(); }
    }
  }
  for (const lock of [...restoreLocks, sqliteGate, recoveryLock]) lock.assertOwnership();
  reclaimAbandonedRestoreStages(absTarget);
  assertCleanTargetDir(absTarget, { allowOverwrite });
  let jsonAuthorityFloor = 0;
  let existingAuthorityFloor = 0;
  const authorityTargets = new Map();
  if (allowOverwrite && existsSync(existingSqlitePath)) {
    sqliteLease = await holdSqliteRestoreLease(existingSqlitePath);
  }
  // With allowOverwrite, refuse partial-tier archives OR backend-mismatched Tier 1 restores over
  // existing managed tiers (preventing mixed-authority / unreplaced-backend state)!
  if (allowOverwrite) {
    const incumbentJsonPaths = jsonPaths.filter(path => existsSync(path));
    if (incumbentJsonPaths.length > 1) throw new Error(`Refusing overwrite restore into "${absTarget}": multiple Tier 1 JSON files`);
    const hasJsonT1 = incumbentJsonPaths.length === 1;
    if (hasJsonT1) [jsonTier1Path] = incumbentJsonPaths;
    const hasSqliteT1 = existsSync(existingSqlitePath);
    if (manifest.tier1?.backendKind === 'json' && hasSqliteT1) {
      throw new Error(`Refusing overwrite restore into "${absTarget}": target contains gateway-state.sqlite but archive Tier 1 backend is "json"`);
    }
    if (manifest.tier1?.backendKind === 'sqlite' && hasJsonT1) {
      throw new Error(`Refusing overwrite restore into "${absTarget}": target contains ${basename(jsonTier1Path)} but archive Tier 1 backend is "sqlite"`);
    }
    if (manifest.tier1?.backendKind === 'postgres' && (hasJsonT1 || hasSqliteT1)) {
      throw new Error(`Refusing overwrite restore into "${absTarget}": target contains file-backed Tier 1 state (gateway-state.json/sqlite) but archive Tier 1 backend is "postgres"`);
    }
    const names = readdirSync(absTarget);
    for (const { key, file } of AUTHORITY_STORES) {
      const candidates = new Set(names.map(name => name.replace(/-(?:wal|shm|journal)$/u, '')
        .replace(/\.executors\.sqlite$/u, '')).filter(name => isAuthorityStoreFilename(name, file)));
      if (candidates.size > 1) throw new Error(`Refusing overwrite restore: multiple ${file} authority stores`);
      if (candidates.size === 1) authorityTargets.set(key, join(absTarget, [...candidates][0]));
    }
    const existingManaged = [
      { present: hasJsonT1 || hasSqliteT1, included: Boolean(manifest.tier1), label: 'Tier 1 state' },
      { present: jsonPaths.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.agenda.sqlite${suffix}`))),
        included: Boolean(manifest.agenda), label: 'Agenda SQLite' },
      { present: jsonPaths.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.forum.sqlite${suffix}`))),
        included: Boolean(manifest.forum), label: 'Forum SQLite' },
      { present: queueCandidates.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${resolveAgentQueueStorePath(path)}${suffix}`))),
        included: Boolean(manifest.agentQueues), label: 'Agent queues SQLite' },
      { present: jsonPaths.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.routines.sqlite${suffix}`))),
        included: Boolean(manifest.routines), label: 'Routines SQLite' },
      { present: jsonPaths.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.intake.sqlite${suffix}`))),
        included: Boolean(manifest.intake), label: 'Routing intake SQLite' },
      { present: jsonPaths.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.forges.sqlite${suffix}`))),
        included: Boolean(manifest.forge), label: 'Forge SQLite' },
      { present: jsonPaths.some(path => ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.compute-pools.sqlite${suffix}`))),
        included: Boolean(manifest.compute), label: 'Compute SQLite' },
      { present: existsSync(join(absTarget, 'artifacts')), included: Boolean(manifest.tier2?.included), label: 'Tier 2 artifacts' },
      ...AUTHORITY_STORES.map(({ key, file }) => ({
        present: authorityTargets.has(key),
        included: Boolean(manifest.authorityStores?.[key]), label: file,
      })),
      { present: existsSync(join(absTarget, 'working-wiki.git')), included: Boolean(manifest.tier3?.included), label: 'Tier 3 Working Wiki' },
      { present: ['session-logging.sqlite', 'spool', 'blobs', 'cursors', 'batches'].some(p => existsSync(join(absTarget, p))), included: Boolean(manifest.sessionLogging?.included), label: 'Session Logging' },
    ];
    const unreplaced = existingManaged.filter(t => t.present && !t.included).map(t => t.label);
    if (unreplaced.length > 0) {
      throw new Error(
        `Refusing partial overwrite restore into "${absTarget}": archive omits existing managed tier(s) (${unreplaced.join(', ')})`,
      );
    }
    for (const [key, path] of authorityTargets) {
      assertLocalRestoreSqlite(path);
      if (!existsSync(path)) throw new Error(`Refusing overwrite restore: orphaned SQLite companion for ${basename(path)}`);
      const DatabaseSync = await getDatabaseSync();
      if (key === 'writeBroker') {
        const guardPath = `${path}.executors.sqlite`;
        assertLocalRestoreSqlite(guardPath);
        if (existsSync(guardPath)) {
          executorGuard = new DatabaseSync(guardPath);
          try { executorGuard.exec('PRAGMA busy_timeout = 0; BEGIN IMMEDIATE'); }
          catch (err) { throw new Error('Cannot overwrite write broker while an executor is active', { cause: err }); }
        }
      }
      const db = new DatabaseSync(path);
      incumbentAuthorities.push(db);
      db.exec('PRAGMA busy_timeout = 0');
      try {
        // Leaving WAL mode requires other WAL handles (including older Gateways) to be closed.
        if (db.prepare('PRAGMA journal_mode = DELETE').get().journal_mode !== 'delete') {
          throw new Error('Unable to leave WAL mode');
        }
        db.exec('BEGIN EXCLUSIVE');
      } catch (err) {
        throw new Error(`Cannot overwrite open authority database "${basename(path)}"; stop the Gateway first`, { cause: err });
      }
      existingAuthorityFloor = Math.max(existingAuthorityFloor, readAuthorityDatabase(db, key));
    }
    if (jsonPaths.some(path => path !== jsonTier1Path && ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.agenda.sqlite${suffix}`)))) {
      throw new Error('Refusing overwrite restore: Agenda SQLite path does not match the incumbent Tier 1 filename');
    }
    if (jsonPaths.some(path => path !== jsonTier1Path && existsSync(`${path}.forum.sqlite`))) {
      throw new Error('Refusing overwrite restore: Forum SQLite path does not match the incumbent Tier 1 filename');
    }
    const queueBase = manifest.tier1?.backendKind === 'sqlite' ? existingSqlitePath : jsonTier1Path;
    if (queueCandidates.some(path => path !== queueBase && ['', '-wal', '-shm', '-journal'].some(suffix =>
      existsSync(`${resolveAgentQueueStorePath(path)}${suffix}`)))) {
      throw new Error('Refusing overwrite restore: agent queue SQLite path does not match the incumbent Tier 1 filename');
    }
    if (jsonPaths.some(path => path !== jsonTier1Path && existsSync(`${path}.routines.sqlite`))) {
      throw new Error('Refusing overwrite restore: Routines SQLite path does not match the incumbent Tier 1 filename');
    }
    if (jsonPaths.some(path => path !== jsonTier1Path && ['', '-wal', '-shm', '-journal'].some(suffix => existsSync(`${path}.intake.sqlite${suffix}`)))) {
      throw new Error('Refusing overwrite restore: routing intake SQLite path does not match the incumbent Tier 1 filename');
    }
    if (jsonPaths.some(path => path !== jsonTier1Path && existsSync(`${path}.forges.sqlite`))) {
      throw new Error('Refusing overwrite restore: Forge SQLite path does not match the incumbent Tier 1 filename');
    }
    if (jsonPaths.some(path => path !== jsonTier1Path && existsSync(`${path}.compute-pools.sqlite`))) {
      throw new Error('Refusing overwrite restore: compute SQLite path does not match the incumbent Tier 1 filename');
    }
    if (hasJsonT1) {
      const incumbent = JSON.parse(readFileSync(jsonTier1Path, 'utf8').replace(/^\uFEFF/u, ''));
      if (!incumbent || typeof incumbent !== 'object' || Array.isArray(incumbent)) {
        throw new Error('Cannot establish the authority floor of the existing Tier 1 JSON state');
      }
      if (incumbent.authorityIncarnation !== undefined) {
        if (!Number.isSafeInteger(incumbent.authorityIncarnation) || incumbent.authorityIncarnation < 1) {
          throw new Error('Existing Tier 1 JSON state has an invalid authorityIncarnation');
        }
        jsonAuthorityFloor = incumbent.authorityIncarnation;
      }
    }
  }
  const restoredAt = new Date(nowMs).toISOString();
  const backupTsMs = Date.parse(manifest.createdAt);
  const rpoMs = Number.isFinite(backupTsMs) ? Math.max(0, nowMs - backupTsMs) : null;

  // Read actual Tier 1 authorityIncarnation (for BOTH JSON and SQLite before allocating), validate
  // supported Tier 1 schemaVersion BEFORE modifying any files, and allocate a fresh incarnation!
  let tier1ObservedIncarnation = 1;
  let parsedJsonTier1 = null;
  if (manifest.tier1?.backendKind === 'json') {
    parsedJsonTier1 = JSON.parse(readSource(payloadSource(payloads.tier1B64)).toString('utf8').replace(/^\uFEFF/u, ''));
    if (!parsedJsonTier1 || typeof parsedJsonTier1 !== 'object' || Array.isArray(parsedJsonTier1)) {
      throw new Error('Restored Tier 1 JSON payload is not a valid JSON object');
    }
    if (
      parsedJsonTier1.schemaVersion !== undefined
      && parsedJsonTier1.schemaVersion !== null
      && (!Number.isInteger(parsedJsonTier1.schemaVersion) || parsedJsonTier1.schemaVersion < 1 || parsedJsonTier1.schemaVersion > 1)
    ) {
      throw new Error(
        `Refusing Tier 1 JSON restore: unsupported schemaVersion ${String(parsedJsonTier1.schemaVersion)} (supported <= 1)`,
      );
    }
    if (Number.isInteger(parsedJsonTier1.authorityIncarnation)) {
      tier1ObservedIncarnation = parsedJsonTier1.authorityIncarnation;
    }
  } else if (manifest.tier1?.backendKind === 'sqlite') {
    tier1ObservedIncarnation = await readSqliteTier1Incarnation(payloadSource(payloads.tier1B64));
  }
  const restoredIncarnation = Math.max(
    Number.isInteger(manifest.authorityIncarnation) ? manifest.authorityIncarnation : 1,
    tier1ObservedIncarnation,
  );
  const freshAuthorityIncarnation = await allocateDurableIncarnation({
    authorityCounterPath: effectiveCounterPath,
    allocateAuthorityIncarnation,
    restoredIncarnation,
    tier1Incarnation: tier1ObservedIncarnation,
    authorityFloor: Math.max(Number.isFinite(authorityFloor) ? authorityFloor : 0, jsonAuthorityFloor, existingAuthorityFloor, sqliteLease?.incarnation || 0),
  });
  const recoveryEpochId = `rec-${randomUUID()}`;
  const authorityIdentity = `${freshAuthorityIncarnation}:${recoveryEpochId}`;

  const restoredPaths = {
    targetDir: absTarget,
    tier1Path: null,
    tier1BackendKind: manifest.tier1?.backendKind || null,
    artifactStoreDir: null,
    agendaStorePath: null,
    forumStorePath: null,
    agentQueueStorePath: null,
    routinesStorePath: null,
    routingIntakeStorePath: null,
    forgeStorePath: null,
    resourceFencePath: null,
    writeBrokerPath: null,
    computePoolStorePath: null,
    wikiRepoDir: null,
    sessionLogDbPath: null,
    quarantinedSessionLogPath: null,
    recoveryStatePath: null,
    authorityCounterPath: effectiveCounterPath,
  };

  const pausedRoutines = [];
  const pausedAutopilotItems = [];
  const openExternalRefs = [];
  const trackedDiskAssets = [];
  const incompatibleRecords = [];
  let pgRollbackFn = null;
  let pgCommitFn = null;
  let agendaSessions;
  // Stage EVERY restored tier and recovery-state file completely BEFORE publishing any final target so
  // a late artifact/wiki/session-logging/retention failure under `allowOverwrite` never leaves partial state!
  const stagedPublications = []; // { stagePath, targetPath, sidecarTargets?: string[], isDir?: boolean }
  const stagedTempFiles = []; // Any temp paths created before becoming eligible for publication
  const cleanupStaged = () => {
    for (const tmp of stagedTempFiles) {
      if (tmp && existsSync(tmp)) {
        try { rmSync(tmp, { recursive: true, force: true }); } catch {}
      }
      for (const s of [`${tmp}-wal`, `${tmp}-shm`]) {
        if (existsSync(s)) try { rmSync(s, { force: true }); } catch {}
      }
    }
    for (const pub of stagedPublications) {
      if (pub.stagePath && existsSync(pub.stagePath)) {
        try { rmSync(pub.stagePath, { recursive: true, force: true }); } catch {}
      }
      for (const s of [`${pub.stagePath}-wal`, `${pub.stagePath}-shm`]) {
        if (existsSync(s)) try { rmSync(s, { force: true }); } catch {}
      }
    }
  };

  try {
  // 2. Restore Tier 1 control-plane state, supporting BOTH array-backed and ID-keyed object collections,
  //    normalizing array-backed JSON collections to ID-keyed maps for `state-store.mjs`, revoking restored
  //    claims/asset leases/attachments, and pausing unattended autonomy!
  if (manifest.tier1) {
    if (manifest.tier1.backendKind === 'json') {
      const stateObj = parsedJsonTier1;
      agendaSessions = agendaSessionsForSnapshot(stateObj, manifest.agenda);
      stateObj.schemaVersion ??= 1;
      stateObj.authorityIncarnation = freshAuthorityIncarnation;
      stateObj.recoveryEpochId = recoveryEpochId;
      stateObj.authorityIdentity = authorityIdentity;
      stateObj.recoveryAutonomyPaused = true;
      stateObj.restoredFromArchiveId = manifest.archiveId;

      const isIncompatibleJsonRecord = (rec, collection, fallbackId) => {
        if (!rec || rec.schemaVersion === undefined) return false;
        const ver = Number(rec.schemaVersion);
        if (Number.isInteger(ver) && ver >= 1 && ver <= 1) return false;
        incompatibleRecords.push({
          collection,
          recordId: String(rec.taskId || rec.routineId || rec.claimId || rec.attachmentId || rec.venueId || rec.assetId || rec.id || fallbackId),
          schemaVersion: Number.isFinite(ver) ? ver : 999,
        });
        return true;
      };

      for (const att of iterateCollection(stateObj.attachments)) {
        if (isIncompatibleJsonRecord(att, 'attachments', 'attachment')) continue;
        if (att.status === 'attached' || att.status === 'pending') {
          att.status = 'detached';
          att.detachedReason = 'restored-fresh-incarnation';
        }
      }
      for (const v of iterateCollection(stateObj.venues)) {
        if (isIncompatibleJsonRecord(v, 'venues', 'venue')) continue;
        if (v.lease) v.lease = null;
      }
      // Revoke writer authority on restored non-terminal claims while keeping `requires-settlement` so
      // sessions.close and Observatory enforce settlement (preserving terminal `released` and `transferred`!).
      for (const session of iterateCollection(stateObj.sessions)) {
        if (!isIncompatibleJsonRecord(session, 'sessions', 'session') && session.freshQueueAdmission === true) {
          session.freshQueueAdmission = false;
        }
      }
      for (const cl of iterateCollection(stateObj.claims)) {
        if (isIncompatibleJsonRecord(cl, 'claims', 'claim')) continue;
        if (cl.status !== 'released' && cl.status !== 'transferred') {
          cl.status = 'requires-settlement';
          cl.writerAuthorityRevoked = true;
          cl.revokedReason = 'restored-fresh-incarnation';
        }
        if (cl.lease) cl.lease = null;
      }
      // Pause restored unattended mutating routines & enforce skip-by-default or bounded coalescing!
      for (const rt of iterateCollection(stateObj.routines)) {
        if (isIncompatibleJsonRecord(rt, 'routines', 'routine')) continue;
        const tickRes = applyMissedTickPolicy(rt, { nowMs, coalesceMissedTicks, maxCoalescedTicks });
        if (rt.mutating !== false && rt.enabled !== false) {
          rt.pausedForRecovery = true;
          pausedRoutines.push({
            routineId: rt.routineId || rt.id || 'routine',
            name: rt.name || rt.routineId || 'routine',
            mutating: true,
            skippedMissedTicks: tickRes.skippedTickIds,
            retainedCoalescedTicks: tickRes.retainedCoalescedTicks,
            coalesced: Boolean(coalesceMissedTicks && tickRes.missedTicks.length > 0),
            logicalOccurrenceSpacePreserved: true,
          });
        }
      }
      for (const t of iterateCollection(stateObj.tasks)) {
        if (isIncompatibleJsonRecord(t, 'tasks', 'task')) continue;
        recoverTask(t, t.taskId || t.id, pausedAutopilotItems, openExternalRefs);
      }
      for (const a of iterateCollection(stateObj.assets)) {
        if (isIncompatibleJsonRecord(a, 'assets', 'asset')) continue;
        if (a.lease) a.lease = null;
        if (a.machineId && a.path) {
          trackedDiskAssets.push({
            assetId: a.assetId || `${a.machineId}:${a.path}`,
            kind: a.kind || null,
            machineId: a.machineId,
            path: a.path,
            branch: a.branch || null,
            headSha: a.headSha || null,
            archivedStatus: a.status ?? null,
            status: a.status === 'missing' ? 'missing' : 'pending-reconciliation',
          });
        }
      }
      normalizeRestoredJsonCollections(stateObj);
      for (const collection of ['machines', 'hosts', 'venueSources', 'sessions', 'handoffs']) {
        for (const [id, record] of Object.entries(stateObj[collection] || {})) {
          isIncompatibleJsonRecord(record, collection, id);
        }
      }
      const tier1Out = jsonTier1Path;
      const tier1Stage = join(absTarget, `.restore-t1-${randomBytes(4).toString('hex')}.json`);
      writeFilePrivateAtomic(tier1Stage, JSON.stringify(stateObj, null, 2));
      stagedPublications.push({ stagePath: tier1Stage, targetPath: tier1Out });
      restoredPaths.tier1Path = tier1Out;
    } else if (manifest.tier1.backendKind === 'sqlite') {
      const sqliteSchemaVer = Number(manifest.tier1.schemaVersion ?? 1);
      if (!Number.isInteger(sqliteSchemaVer) || sqliteSchemaVer < 1 || sqliteSchemaVer > 1) {
        throw new Error(`Unsupported Tier 1 SQLite schemaVersion ${String(manifest.tier1.schemaVersion)} (supported <= 1)`);
      }
      const tier1Out = join(absTarget, 'gateway-state.sqlite');
      const tier1Stage = join(absTarget, `.restore-t1-${randomBytes(4).toString('hex')}.sqlite`);
      stagedPublications.push({
        stagePath: tier1Stage,
        targetPath: tier1Out,
        sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${tier1Out}${suffix}`),
      });
      // Transform and validate inside a clean staged SQLite file BEFORE publishing!
      await writeSourceAsync(tier1Stage, payloadSource(payloads.tier1B64));
      const sqliteSafe = await runRestoreStage('sqlite-tier1', { path: tier1Stage,
        freshAuthorityIncarnation,
        recoveryEpochId,
        authorityIdentity,
        coalesceMissedTicks,
        maxCoalescedTicks,
        nowMs,
      });
      pausedRoutines.push(...sqliteSafe.pausedRoutines);
      pausedAutopilotItems.push(...sqliteSafe.pausedAutopilotItems);
      openExternalRefs.push(...sqliteSafe.openExternalRefs);
      trackedDiskAssets.push(...sqliteSafe.trackedDiskAssets);
      incompatibleRecords.push(...(sqliteSafe.incompatibleRecords || []));
      restoredPaths.tier1Path = tier1Out;
    } else if (manifest.tier1.backendKind === 'postgres') {
      const pgSchemaVer = Number(manifest.tier1.schemaVersion ?? 1);
      if (!Number.isInteger(pgSchemaVer) || pgSchemaVer < 1 || pgSchemaVer > 1) {
        throw new Error(`Unsupported Tier 1 PostgreSQL schemaVersion ${String(manifest.tier1.schemaVersion)} (supported <= 1)`);
      }
      if (typeof pgRestoreFn !== 'function') {
        throw new Error('Restoring a PostgreSQL Tier 1 backup requires pgRestoreFn(dumpBuffer, { freshAuthorityIncarnation, recoveryEpochId, authorityIdentity }) returning safe-start recovery inventory');
      }
      // Defer invoking external PostgreSQL restore until ALL filesystem tiers (Tier 2, Tier 3, Session Logging)
      // have been staged and validated so a late validation error never mutates PostgreSQL!
      restoredPaths.tier1Path = 'postgres://restored';
    }
  }

  if (manifest.agenda) {
    const agendaOut = `${jsonTier1Path}.agenda.sqlite`;
    const agendaStage = join(absTarget, `.restore-agenda-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(agendaStage);
    await writeSourceAsync(agendaStage, payloadSource(payloads.agendaSqliteB64));
    await runRestoreStage('agenda', { path: agendaStage, sessions: agendaSessions });
    stagedPublications.push({
      stagePath: agendaStage, targetPath: agendaOut,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${agendaOut}${suffix}`),
    });
    restoredPaths.agendaStorePath = agendaOut;
  }

  if (manifest.forum) {
    const forumOut = `${jsonTier1Path}.forum.sqlite`;
    const forumStage = join(absTarget, `.restore-forum-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(forumStage);
    await writeSourceAsync(forumStage, payloadSource(payloads.forumSqliteB64));
    await runRestoreStage('forum', { path: forumStage });
    stagedPublications.push({
      stagePath: forumStage, targetPath: forumOut,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${forumOut}${suffix}`),
    });
    restoredPaths.forumStorePath = forumOut;
  }

  if (manifest.agentQueues) {
    const out = resolveAgentQueueStorePath(manifest.tier1?.backendKind === 'sqlite' ? existingSqlitePath : jsonTier1Path);
    const stage = join(absTarget, `.restore-agent-queues-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(stage);
    await writeSourceAsync(stage, payloadSource(payloads.agentQueuesSqliteB64));
    await runRestoreStage('agent-queues', { path: stage });
    stagedPublications.push({
      stagePath: stage, targetPath: out,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${out}${suffix}`),
    });
    restoredPaths.agentQueueStorePath = out;
  }

  if (manifest.intake) {
    const intakeOut = `${jsonTier1Path}.intake.sqlite`;
    const path = join(absTarget, `.restore-intake-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(path);
    await writeSourceAsync(path, payloadSource(payloads.intakeSqliteB64));
    await runRestoreStage('intake', { path });
    stagedPublications.push({
      stagePath: path, targetPath: intakeOut,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${intakeOut}${suffix}`),
    });
    restoredPaths.routingIntakeStorePath = intakeOut;
  }

  if (manifest.routines) {
    const routinesOut = `${jsonTier1Path}.routines.sqlite`;
    const path = join(absTarget, `.restore-routines-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(path);
    await writeSourceAsync(path, payloadSource(payloads.routinesSqliteB64));
    await runRestoreStage('routines', { path });
    stagedPublications.push({
      stagePath: path, targetPath: routinesOut,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${routinesOut}${suffix}`),
    });
    restoredPaths.routinesStorePath = routinesOut;
  }
  if (manifest.compute) {
    const computeOut = `${jsonTier1Path}.compute-pools.sqlite`;
    const path = join(absTarget, `.restore-compute-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(path);
    await writeSourceAsync(path, payloadSource(payloads.computeSqliteB64));
    validateComputeSnapshot(path);
    stagedPublications.push({
      stagePath: path, targetPath: computeOut,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${computeOut}${suffix}`),
    });
    restoredPaths.computePoolStorePath = computeOut;
  }

  if (manifest.forge) {
    const forgeOut = `${jsonTier1Path}.forges.sqlite`;
    const path = join(absTarget, `.restore-forge-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(path);
    await writeSourceAsync(path, payloadSource(payloads.forgeSqliteB64));
    openExternalRefs.push(...await runRestoreStage('forge', { path }));
    stagedPublications.push({
      stagePath: path, targetPath: forgeOut,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${forgeOut}${suffix}`),
    });
    restoredPaths.forgeStorePath = forgeOut;
  }

  const restoredAuthorityStores = {};
  for (const { key, option, file } of AUTHORITY_STORES) {
    const snapshot = manifest.authorityStores?.[key];
    if (!snapshot) continue;
    const targetPath = authorityTargets.get(key) || join(absTarget, file);
    const path = join(absTarget, `.restore-authority-${randomBytes(4).toString('hex')}.sqlite`);
    stagedTempFiles.push(path);
    await writeSourceAsync(path, payloadSource(payloads.authoritySqlite[key]));
    await runRestoreStage('authority', { path, key, incarnation: snapshot.incarnation });
    stagedPublications.push({
      stagePath: path, targetPath,
      sidecarTargets: ['-wal', '-shm', '-journal'].map(suffix => `${targetPath}${suffix}`),
    });
    restoredPaths[option] = targetPath;
    restoredAuthorityStores[key] = basename(targetPath);
  }

  // 3. Restore Tier 2 non-regenerable CAS artifacts into a clean staged store, verifying actual persisted
  //    on-disk bytes with SHA-256 before publishing (preventing corrupt pre-existing files on allowOverwrite!).
  let tier2RestoredCount = 0;
  if (manifest.tier2?.included) {
    const artDir = join(absTarget, 'artifacts');
    const stageArtDir = join(absTarget, `.restore-artifacts-${randomBytes(4).toString('hex')}`);
    ensurePrivateDir(stageArtDir);
    stagedPublications.push({ stagePath: stageArtDir, targetPath: artDir, isDir: true });
    tier2RestoredCount = await runRestoreStage('artifacts', {
      stageDir: stageArtDir, tier: manifest.tier2, blobMap: payloads.tier2BlobsB64 || {}, nowMs, limits: artifactStoreLimits,
    });
    restoredPaths.artifactStoreDir = artDir;
  }

  // 4. Restore Tier 3 local-only bare Working Wiki into a fresh staged repo bound to the manifest branch,
  //    verify exact headOid, and defer swap to the final recoverable publication commit!
  let tier3RestoredHead = null;
  if (manifest.tier3?.included) {
    const wikiDir = join(absTarget, 'working-wiki.git');
    const stageWikiDir = join(absTarget, `.restore-wiki-repo-${randomBytes(4).toString('hex')}`);
    ensurePrivateDir(stageWikiDir);
    stagedPublications.push({ stagePath: stageWikiDir, targetPath: wikiDir, isDir: true });
    const bundleDir = manifest.tier3.empty ? null : mkdtempSync(join(absTarget, '.restore-wiki-bundle-'));
    try {
      tier3RestoredHead = await runRestoreStage('wiki', {
        stageDir: stageWikiDir, bundleDir, tier: manifest.tier3, payload: payloads.tier3BundleB64,
      });
    } finally {
      if (bundleDir) rmSync(bundleDir, { recursive: true, force: true });
    }
    restoredPaths.wikiRepoDir = wikiDir;
  }

  // 5. Restore Session Logging SQLite catalog + retained sealed blobs/cursors: require authoritative
  //    gap-covering verification AND verify deletion/watermark tables exist; otherwise quarantine!
  let sessionLogPolicyResult = null;
  let sessionLogQuarantined = false;
  if (manifest.sessionLogging?.included) {
    const slOut = join(absTarget, 'session-logging.sqlite');
    const slSidecars = ['-wal', '-shm', '-journal'].map(suffix => `${slOut}${suffix}`);
    const stageSafeFileTree = async (filesMeta, b64Map, label) => {
      if (!Array.isArray(filesMeta) || filesMeta.length === 0) return null;
      const stageDir = join(absTarget, `.restore-${label}-${randomBytes(4).toString('hex')}`);
      ensurePrivateDir(stageDir);
      stagedTempFiles.push(stageDir);
      for (const f of filesMeta) {
        const safeRel = String(f.relPath || '').replace(/\\/gu, '/');
        if (!safeRel || safeRel.startsWith('/') || safeRel.split('/').includes('..')) {
          throw new Error(`Unsafe Session Logging archive relative path: ${safeRel}`);
        }
        const dest = resolve(stageDir, safeRel);
        const relCheck = relative(stageDir, dest);
        if (!relCheck || relCheck.startsWith('..') || isAbsolute(relCheck)) {
          throw new Error(`Session Logging path escapes stage directory: ${safeRel}`);
        }
        ensurePrivateDir(dirname(dest));
        await writeSourceAsync(dest, payloadSource(b64Map[f.relPath]));
      }
      return stageDir;
    };
    const effectiveRetentionEvidence = typeof resolveRetentionEvidence === 'function'
      ? await resolveRetentionEvidence({ backupCreatedAt: manifest.createdAt, restoredAt, manifest })
      : currentRetentionEvidence;
    const inventory = validateRetentionInventory(effectiveRetentionEvidence);
    const verifiedAtMs = typeof effectiveRetentionEvidence?.verifiedAt === 'string'
      ? Date.parse(effectiveRetentionEvidence.verifiedAt)
      : NaN;
    // Require an explicitly authoritative, complete post-backup deletion/watermark inventory covering
    // the recovery gap (both extraTombstones and watermarks arrays explicitly present, plus
    // authoritative: true and complete: true) verified within a 60s window of `restoredAt`.
    // Never accept a bare `{ verifiedAt, retentionDays }` timestamp without explicit gap coverage!
    const hasVerifiedEvidence = Boolean(
      inventory?.complete
      && Number.isFinite(verifiedAtMs)
      && verifiedAtMs >= (nowMs - 60_000)
      && verifiedAtMs <= (nowMs + 60_000)
      && (!Number.isFinite(backupTsMs) || verifiedAtMs >= backupTsMs)
      && (!Number.isFinite(backupTsMs) || (nowMs - backupTsMs) <= 60_000 || verifiedAtMs > backupTsMs),
    );
    const archivedSlSchemaVer = Number(manifest.sessionLogging.schemaVersion ?? 1);
    const hasSupportedSlSchema = Number.isInteger(archivedSlSchemaVer) && archivedSlSchemaVer >= 1 && archivedSlSchemaVer <= 1;
    let quarantineReason = !hasSupportedSlSchema
      ? `unsupported-session-log-schema-version:${String(manifest.sessionLogging.schemaVersion)}`
      : (hasVerifiedEvidence ? null : 'current-retention-evidence-unverified');
    if (hasSupportedSlSchema && hasVerifiedEvidence) {
      const DatabaseSync = await getDatabaseSync();
      const slStage = join(absTarget, `.restore-sl-${randomBytes(4).toString('hex')}.sqlite`);
      stagedTempFiles.push(slStage);
      await writeSourceAsync(slStage, payloadSource(payloads.sessionLogSqliteB64));
      const archivedRetentionDays = positiveDays(manifest.sessionLogging.retentionDays) ? manifest.sessionLogging.retentionDays : 90;
      const effectiveRetentionDays = Math.min(effectiveRetentionEvidence.retentionDays ?? archivedRetentionDays, archivedRetentionDays);
      const db = new DatabaseSync(slStage);
      try {
        const hasTomb = Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tombstones'").get());
        const hasWm = Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='retention_watermarks'").get());
        const needTomb = inventory.extraTombstones.length > 0;
        const needWm = inventory.watermarks.length > 0;
        // Always require BOTH tombstones and retention_watermarks tables so deletion policy and
        // expiry watermarks are durably enforced even when extra evidence arrays are empty!
        if (!hasTomb || !hasWm) {
          quarantineReason = 'missing-deletion-evidence-tables';
        } else {
          db.exec('BEGIN IMMEDIATE');
          try {
            if (needTomb) {
              const stmt = db.prepare(`
                INSERT INTO tombstones (scope_key, session_id, deleted_at, reason) VALUES (?, ?, ?, ?)
                ON CONFLICT(scope_key, session_id) DO NOTHING
              `);
              for (const tb of inventory.extraTombstones) {
                stmt.run(tb.scopeKey, tb.sessionId, tb.deletedAt ?? restoredAt, tb.reason ?? 'post-backup-delete');
              }
            }
            if (needWm) {
              const stmtWm = db.prepare(`
                INSERT INTO retention_watermarks (scope_key, expired_before_ts, budget_evicted_through_ts, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                  expired_before_ts = CASE
                    WHEN excluded.expired_before_ts IS NULL THEN retention_watermarks.expired_before_ts
                    WHEN retention_watermarks.expired_before_ts IS NULL OR excluded.expired_before_ts > retention_watermarks.expired_before_ts
                    THEN excluded.expired_before_ts ELSE retention_watermarks.expired_before_ts END,
                  budget_evicted_through_ts = CASE
                    WHEN excluded.budget_evicted_through_ts IS NULL THEN retention_watermarks.budget_evicted_through_ts
                    WHEN retention_watermarks.budget_evicted_through_ts IS NULL OR excluded.budget_evicted_through_ts > retention_watermarks.budget_evicted_through_ts
                    THEN excluded.budget_evicted_through_ts ELSE retention_watermarks.budget_evicted_through_ts END,
                  updated_at = excluded.updated_at
              `);
              for (const wm of inventory.watermarks) {
                stmtWm.run(wm.scopeKey, wm.expiredBeforeTs, wm.budgetEvictedThroughTs, restoredAt);
              }
            }
            db.exec('COMMIT');
          } catch (err) {
            db.exec('ROLLBACK');
            throw err;
          }
        }
      } finally {
        db.close();
      }
      if (!quarantineReason) {
        const spoolStage = join(absTarget, `.restore-sl-spool-${randomBytes(4).toString('hex')}`);
        stagedTempFiles.push(spoolStage);
        ensurePrivateDir(spoolStage);
        for (const [kind, files] of [['cursors', payloads.sessionLogCursorsB64], ['batches', payloads.sessionLogBatchesB64]]) {
          const stage = await stageSafeFileTree(manifest.sessionLogging[kind] || [], files || {}, `sl-${kind}`);
          if (stage) {
            renameSync(stage, join(spoolStage, kind));
          } else ensurePrivateDir(join(spoolStage, kind));
        }
        const rawBatchesMeta = Array.isArray(manifest.sessionLogging.batches) ? manifest.sessionLogging.batches : [];
        const { policyResult, permittedBlobHashes } = await runRestoreStage('session-policy', {
          path: slStage, spoolDir: spoolStage, batches: rawBatchesMeta,
          manifestSessionLog: { retentionDays: effectiveRetentionDays },
          nowMs, findBlobHashes: (manifest.sessionLogging.blobs || []).length > 0,
        });
        sessionLogPolicyResult = policyResult;
        stagedPublications.push({
          stagePath: slStage,
          targetPath: slOut,
          sidecarTargets: slSidecars,
        });
        restoredPaths.sessionLogDbPath = slOut;

        // Only publish blobs whose references survived policy enforcement.
        const rawBlobsMeta = Array.isArray(manifest.sessionLogging.blobs) ? manifest.sessionLogging.blobs : [];
        const filteredBlobsMeta = rawBlobsMeta.filter(b => {
          const base = String(b.relPath || '').split('/').pop() || '';
          const stem = base.replace(/\.(?:zst|json|bin)$/iu, '');
          return permittedBlobHashes.has(base) || permittedBlobHashes.has(stem) || permittedBlobHashes.has(b.sha256);
        });
        // Replace managed directories even when empty so no stale files stay active.
        const blobsStage = await stageSafeFileTree(filteredBlobsMeta, payloads.sessionLogBlobsB64 || {}, 'sl-blobs')
          || (() => { const d = join(absTarget, `.restore-sl-blobs-${randomBytes(4).toString('hex')}`); ensurePrivateDir(d); return d; })();
        const blobsOut = join(absTarget, 'blobs');
        stagedPublications.push({ stagePath: blobsStage, targetPath: blobsOut, isDir: true });
        restoredPaths.sessionLogBlobDir = blobsOut;

        const spoolOut = join(absTarget, 'spool');
        stagedPublications.push({
          stagePath: spoolStage, targetPath: spoolOut, isDir: true,
          retireTargets: [join(absTarget, 'cursors'), join(absTarget, 'batches')],
        });
        restoredPaths.sessionLogSpoolDir = spoolOut;
        restoredPaths.sessionLogCursorDir = join(spoolOut, 'cursors');
        restoredPaths.sessionLogBatchesDir = join(spoolOut, 'batches');
      } else {
        try { rmSync(slStage, { force: true }); } catch {}
      }
    }
    if (quarantineReason) {
      const quarantinePath = join(absTarget, 'session-logging.quarantined.sqlite');
      const quarantineStage = join(absTarget, `.restore-sl-q-${randomBytes(4).toString('hex')}.sqlite`);
      stagedTempFiles.push(quarantineStage);
      await writeSourceAsync(quarantineStage, payloadSource(payloads.sessionLogSqliteB64));
      stagedPublications.push({
        stagePath: quarantineStage,
        targetPath: quarantinePath,
        // Retire active catalog AND managed blobs/cursors/batches trees when Session Logging is quarantined!
        retireTargets: [slOut, ...slSidecars, join(absTarget, 'blobs'), join(absTarget, 'cursors'), join(absTarget, 'batches'), join(absTarget, 'spool')],
      });
      sessionLogQuarantined = true;
      restoredPaths.quarantinedSessionLogPath = quarantinePath;
      sessionLogPolicyResult = {
        quarantined: true,
        reason: quarantineReason,
      };
    }
  }

  // Execute deferred PostgreSQL Tier 1 restore ONLY now that ALL filesystem tiers (Tier 2, Tier 3,
  // Session Logging) have been completely staged and validated!
  if (manifest.tier1 && manifest.tier1.backendKind === 'postgres') {
    const t1Bytes = readSource(payloadSource(payloads.tier1B64));
    const pgSafe = await pgRestoreFn(t1Bytes, {
      freshAuthorityIncarnation,
      recoveryEpochId,
      authorityIdentity,
      coalesceMissedTicks,
      maxCoalescedTicks,
      nowMs,
    });
    if (
      !pgSafe
      || typeof pgSafe !== 'object'
      || !Array.isArray(pgSafe.pausedRoutines)
      || !Array.isArray(pgSafe.pausedAutopilotItems)
      || !Array.isArray(pgSafe.externalRefs)
      || !Array.isArray(pgSafe.diskAssets)
      || typeof pgSafe.commit !== 'function'
      || typeof pgSafe.rollback !== 'function'
    ) {
      if (typeof pgSafe?.rollback === 'function') {
        try { await pgSafe.rollback(); } catch {}
      }
      throw new Error(
        'PostgreSQL pgRestoreFn must return an explicit safe-start inventory object with arrays (pausedRoutines, pausedAutopilotItems, externalRefs, diskAssets) AND transaction-backed commit()/rollback() callbacks',
      );
    }
    pgRollbackFn = pgSafe.rollback;
    pgCommitFn = pgSafe.commit;
    pausedRoutines.push(...pgSafe.pausedRoutines);
    pausedAutopilotItems.push(...pgSafe.pausedAutopilotItems);
    openExternalRefs.push(...pgSafe.externalRefs);
    trackedDiskAssets.push(...pgSafe.diskAssets);
  }

  // 6. Stage durable Safe-Start Recovery Banner / Steering Card state, then publish ALL staged tiers
  //    together through a recoverable backup-and-swap transition!
  const initialSchemaDeltas = incompatibleRecords.map(ir => ({
    deltaId: `schema:${ir.collection}:${ir.recordId}`,
    scope: 'schema',
    kind: 'incompatible-record-schema',
    itemId: ir.recordId,
    detail: `Record ${ir.collection}/${ir.recordId} uses schema_version=${ir.schemaVersion} (> 1); preserved untouched and write-blocked pending version-aware repair`,
  }));
  const recoveryState = {
    schemaVersion: RECOVERY_STATE_SCHEMA_VERSION,
    recoveryRevision: 1,
    mode: 'safe-start-recovery',
    recoveryEpochId,
    authorityIdentity,
    archiveId: manifest.archiveId,
    keyId: header.keyId,
    backupCreatedAt: manifest.createdAt,
    restoredAt,
    rpoMs,
    rpoHuman: formatRpoHuman(rpoMs),
    restoredAuthorityIncarnation: restoredIncarnation,
    ...(Object.keys(restoredAuthorityStores).length ? { authorityStores: restoredAuthorityStores } : {}),
    freshAuthorityIncarnation,
    tier1Path: manifest.tier1?.backendKind === 'json' ? basename(jsonTier1Path)
      : (manifest.tier1?.backendKind === 'sqlite' ? 'gateway-state.sqlite' : restoredPaths.tier1Path),
    tier1BackendKind: restoredPaths.tier1BackendKind,
    ...(restoredPaths.forgeStorePath && { forgeStoreFile: basename(restoredPaths.forgeStorePath) }),
    filesRestored: true,
    gatewayStarted: false,
    interactiveReady: false,
    unattendedAutonomyPaused: true,
    priorGatewayStoppedOrFenced: false,
    priorIncarnationGrantsRevoked: false,
    missedRoutineTicksPolicy: coalesceMissedTicks ? 'bounded-coalesce' : 'skip-by-default',
    maxCoalescedTicks: Number.isInteger(maxCoalescedTicks) && maxCoalescedTicks >= 1 ? maxCoalescedTicks : 1,
    forgeReconciliationCompleted: openExternalRefs.length === 0,
    diskReconciliationCompleted: trackedDiskAssets.length === 0,
    reconciliationCompleted: openExternalRefs.length === 0 && trackedDiskAssets.length === 0,
    pausedRoutines,
    pausedAutopilotItems,
    externalRefs: openExternalRefs,
    diskAssets: trackedDiskAssets,
    incompatibleRecords,
    triageDeltas: [...initialSchemaDeltas, ...openExternalRefs.filter(ref => ref.kind === 'pr-create').map(pendingForgeCreateDelta)],
    operatorOverrides: [],
    tier2RestoredCount,
    tier3RestoredHead,
    sessionLogQuarantined,
    sessionLogPolicyResult,
    steeringCard: {
      title: `Safe-Start Recovery Prepared (RPO: ${formatRpoHuman(rpoMs)})`,
      status: 'awaiting-gateway-start',
      interactiveAvailable: ['inbox', 'forum', 'cli', 'diagnostics', 'operator-repair-agents'],
      pausedBackgroundScopes: ['mutating-routines', 'unattended-autopilot', ...(manifest.agenda ? ['agenda-dispatch'] : [])],
      summary: `Restored archive ${manifest.archiveId} under fresh authorityIncarnation=${freshAuthorityIncarnation}. Start Gateway Hub with recoveryStatePath to activate interactive recovery; unattended autonomy remains paused until prior-Gateway fencing and host/forge reconciliation complete.`,
    },
  };
  const recoveryStage = join(absTarget, `.restore-recovery-${randomBytes(4).toString('hex')}.json`);
  writeFilePrivateAtomic(recoveryStage, JSON.stringify(recoveryState, null, 2));
  stagedPublications.push({
    stagePath: recoveryStage, targetPath: recoveryPath,
    retireTargets: [join(absTarget, '.resume-transition.json'), resumeGuardPath(jsonTier1Path)],
  });
  restoredPaths.recoveryStatePath = recoveryPath;

  const swapTag = randomBytes(4).toString('hex');
  const mappings = stagedPublications.flatMap(pub => [
    ...[...(pub.sidecarTargets || []), ...(pub.retireTargets || [])].map(targetPath => ({ targetPath, stagePath: null })),
    { targetPath: pub.targetPath, stagePath: pub.stagePath },
  ]).map((mapping, i) => ({
    ...mapping,
    backupPath: join(absTarget, `.restore-prev-${swapTag}-${i}`),
    hadTarget: existsSync(mapping.targetPath),
  }));
  const journal = {
    status: 'committing',
    archiveId: manifest.archiveId,
    authorityIdentity,
    mappings,
    sqliteWriterId: sqliteLease?.writerId,
  };
  const persistJournal = () => {
    writeFilePrivateAtomic(transitionJournalPath, JSON.stringify(journal, null, 2));
    syncDirectory(absTarget);
  };
  // Both lease checks happen before any rename. The journal also blocks new opens
  // if the process stalls or dies while the filesystem paths are being replaced.
  for (const lock of restoreLocks) lock.assertOwnership();
  sqliteGate.assertOwnership();
  recoveryLock.assertOwnership();
  sqliteLease?.assertOwnership?.();
  // Closing the lease-check handle can checkpoint and remove SQLite sidecars.
  for (const mapping of mappings) mapping.hadTarget = existsSync(mapping.targetPath);
  restoreMappings(absTarget, journal);
  persistJournal();
  // The journal now excludes startups; the SQLite lease must not follow a replaced file.
  sqliteLease?.stopRenewing?.();
  try {
    // Windows cannot reliably rename open databases. The companion guard and journal
    // exclude new authority opens while the rollback-mode incumbent connections close.
    closeIncumbentAuthorities();
    for (const { targetPath, stagePath, backupPath, hadTarget } of mappings) {
      if (hadTarget) {
        await publishRename(targetPath, backupPath);
        syncDirectory(absTarget);
      }
      if (stagePath) await publishRename(stagePath, targetPath);
    }
    if (typeof pgCommitFn === 'function') {
      journal.status = 'verifying-postgres-commit';
      persistJournal();
      await pgCommitFn();
      pgCommitFn = null;
      pgRollbackFn = null;
    }
  } catch (commitErr) {
    if (typeof pgRollbackFn === 'function') {
      const rb = pgRollbackFn;
      pgRollbackFn = null;
      let rollbackConfirmed;
      try {
        rollbackConfirmed = await rb();
      } catch (rollbackError) {
        throw new AggregateError([commitErr, rollbackError], 'Restore and PostgreSQL rollback failed; journal retained');
      }
      // A lost COMMIT response does not prove PostgreSQL rolled back.
      if (journal.status === 'verifying-postgres-commit' && rollbackConfirmed !== true) throw commitErr;
      journal.status = 'committing';
      persistJournal();
    }
    try {
      finishRestoreJournal(absTarget, transitionJournalPath, journal);
    } catch (rollbackError) {
      throw new AggregateError([commitErr, rollbackError], 'Restore and filesystem rollback failed; journal retained');
    }
    throw commitErr;
  }
  sqlitePublished = true;
  journal.status = 'committed';
  persistJournal();
  finishRestoreJournal(absTarget, transitionJournalPath, journal);

  return {
    restored: true,
    paths: restoredPaths,
    recoveryState,
  };
  } catch (err) {
    if (typeof pgRollbackFn === 'function') {
      const rb = pgRollbackFn;
      pgRollbackFn = null;
      try { await rb(); } catch {}
    }
    if (!existsSync(transitionJournalPath)) cleanupStaged();
    throw err;
  }
  } finally {
    try {
      try { closeIncumbentAuthorities(); }
      finally {
        try { executorGuard?.close(); }
        finally { authorityRestoreGuard?.close(); }
      }
    }
    finally {
      try { sqliteLease?.release?.({ published: sqlitePublished || existsSync(transitionJournalPath) }); }
      finally {
        sqliteGate?.release();
        recoveryLock?.release();
        for (const lock of restoreLocks.reverse()) lock.release();
      }
    }
  }
}

export async function reconcileRestoredGateway({
  recoveryStatePath,
  probeHostDisk = null,
  probeForgeState = null,
  verifyPriorGatewayFenced = null,
  nowMs = Date.now(),
} = {}) {
  return withRecoveryStateLock(recoveryStatePath, async (absPath, assertRecoveryOwnership) => {
  const state = JSON.parse(readFileSync(absPath, 'utf8'));
  if (!hasSupportedRecoverySchema(state)) {
    throw new Error(`Unsupported recovery-state schemaVersion ${String(state?.schemaVersion)} (supported <= ${RECOVERY_STATE_SCHEMA_VERSION})`);
  }
  const startRevision = Number.isInteger(state.recoveryRevision) ? state.recoveryRevision : 1;
  const reconciledAt = new Date(nowMs).toISOString();

  // Preserve existing deltas for any scope whose probe was NOT executed in this call!
  const existingDeltas = Array.isArray(state.triageDeltas) ? state.triageDeltas : [];
  const nextForgeDeltas = [];
  const nextDiskDeltas = [];

  // 1. Confirm whether any prior Gateway instance is stopped/fenced AND explicitly confirm grantsRevoked === true!
  if (typeof verifyPriorGatewayFenced === 'function') {
    const verdict = await verifyPriorGatewayFenced({
      restoredAuthorityIncarnation: state.restoredAuthorityIncarnation,
      freshAuthorityIncarnation: state.freshAuthorityIncarnation,
      authorityIdentity: state.authorityIdentity,
    });
    state.priorGatewayStoppedOrFenced = verdict?.stoppedOrFenced === true;
    state.priorIncarnationGrantsRevoked = verdict?.grantsRevoked === true;
  }

  // Replay identifies the PR. Compare live state to the archived baseline when one was recorded.
  await reconcileForgeCreates(state, dirname(absPath));
  let forgeProbed = false;
  if (typeof probeForgeState === 'function') {
    forgeProbed = true;
    for (const ref of (state.externalRefs || [])) {
      if (ref.kind === 'pr-create') continue;
      const live = await probeForgeState({ repo: ref.repo, prNumber: ref.prNumber });
      delete ref.liveState;
      delete ref.liveHeadSha;
      const liveState = live?.merged === true ? 'merged' : live?.state;
      if (!live) {
        ref.status = 'ambiguous-delta';
        nextForgeDeltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          scope: 'forge',
          kind: 'forge-unreachable',
          itemId: ref.itemId,
          detail: `Live forge state unavailable for ${ref.repo}#${ref.prNumber}`,
        });
      } else if (!['open', 'closed', 'merged'].includes(live.state)) {
        ref.status = 'ambiguous-delta';
        nextForgeDeltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          scope: 'forge',
          kind: 'forge-state-unavailable',
          itemId: ref.itemId,
          detail: `Live forge did not report open, closed, or merged for ${ref.repo}#${ref.prNumber}`,
        });
      } else if (ref.expectedState && liveState !== ref.expectedState) {
        ref.status = 'ambiguous-delta';
        ref.liveState = liveState;
        nextForgeDeltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          scope: 'forge',
          kind: 'forge-state-diverged',
          itemId: ref.itemId,
          detail: `PR ${ref.repo}#${ref.prNumber} changed state since creation (${ref.expectedState} -> ${liveState})`,
        });
      } else if (!ref.expectedState && liveState !== 'open') {
        ref.status = liveState === 'merged' ? 'skipped-already-merged' : 'skipped-closed';
        ref.liveState = liveState;
      } else if (typeof ref.expectedHeadSha !== 'string' || !ref.expectedHeadSha.trim()) {
        ref.status = 'ambiguous-delta';
        ref.liveState = liveState;
        nextForgeDeltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          scope: 'forge',
          kind: 'forge-head-baseline-missing',
          itemId: ref.itemId,
          detail: `PR ${ref.repo}#${ref.prNumber} has no archived head SHA for comparison`,
        });
      } else if (!live.headSha) {
        ref.status = 'ambiguous-delta';
        nextForgeDeltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          scope: 'forge',
          kind: 'forge-head-unavailable',
          itemId: ref.itemId,
          detail: `PR ${ref.repo}#${ref.prNumber} live headSha unavailable to compare against expected ${ref.expectedHeadSha}`,
        });
      } else if (live.headSha !== ref.expectedHeadSha) {
        ref.status = 'ambiguous-delta';
        ref.liveHeadSha = live.headSha;
        nextForgeDeltas.push({
          deltaId: `forge:${ref.repo}#${ref.prNumber}`,
          scope: 'forge',
          kind: 'forge-head-diverged',
          itemId: ref.itemId,
          detail: `PR ${ref.repo}#${ref.prNumber} head advanced post-backup (${ref.expectedHeadSha} -> ${live.headSha})`,
        });
      } else {
        ref.status = liveState === 'open' ? 'reconciled-clean' : (liveState === 'merged' ? 'skipped-already-merged' : 'skipped-closed');
        ref.liveState = liveState;
      }
    }
  }
  const createDeltas = (state.externalRefs || [])
    .filter(ref => ref.kind === 'pr-create' && ref.status === 'pending-reconciliation').map(pendingForgeCreateDelta);
  state.forgeReconciliationCompleted = forgeRefsReconciled(state);

  // 3. Reconcile restored machine disk worktrees/assets using case-preserving POSIX canonical keys.
  let diskProbed = false;
  if (typeof probeHostDisk === 'function') {
    const liveAssets = await probeHostDisk({ trackedAssets: state.diskAssets || [] });
    if (!Array.isArray(liveAssets)) throw new Error('Live disk probe must return an array of assets');
    diskProbed = true;
    const liveByKey = new Map();
    for (const la of liveAssets) {
      if (!la || !la.machineId || !la.path) continue;
      liveByKey.set(canonicalAssetPathKey(la.machineId, la.path), la);
    }
    const trackedKeys = new Set();
    for (const asset of (state.diskAssets || [])) {
      const k = canonicalAssetPathKey(asset.machineId, asset.path);
      trackedKeys.add(k);
      const live = liveByKey.get(k);
      if (!live) {
        if (asset.archivedStatus === 'missing') {
          asset.status = 'missing';
          continue;
        }
        asset.status = 'missing-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-missing:${k}`,
          scope: 'disk',
          kind: 'disk-asset-missing',
          itemId: asset.assetId,
          detail: `Restored worktree/asset missing on ${asset.machineId}: ${asset.path}`,
        });
      } else if (asset.archivedStatus === 'missing') {
        asset.status = 'ambiguous-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-reappeared:${k}`,
          scope: 'disk',
          kind: 'disk-asset-reappeared',
          itemId: asset.assetId,
          detail: `Previously missing asset is now present on ${asset.machineId}: ${asset.path}`,
        });
      } else if ((asset.kind === 'worktree' || asset.kind === 'repo' || asset.branch)
        && (typeof asset.headSha !== 'string' || !asset.headSha.trim())) {
        asset.status = 'ambiguous-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-head-baseline-missing:${k}`,
          scope: 'disk',
          kind: 'disk-head-baseline-missing',
          itemId: asset.assetId,
          detail: `No archived head SHA for ${asset.machineId}: ${asset.path}`,
        });
      } else if (asset.headSha && !live.headSha) {
        asset.status = 'ambiguous-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-head-unavailable:${k}`,
          scope: 'disk',
          kind: 'disk-head-unavailable',
          itemId: asset.assetId,
          detail: `Worktree on ${asset.machineId} missing live headSha to compare against recorded ${asset.headSha} (${asset.path})`,
        });
      } else if (asset.branch && !live.branch) {
        asset.status = 'ambiguous-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-branch-unavailable:${k}`,
          scope: 'disk',
          kind: 'disk-branch-unavailable',
          itemId: asset.assetId,
          detail: `Worktree on ${asset.machineId} missing live branch to compare against recorded "${asset.branch}" (${asset.path})`,
        });
      } else if ((asset.headSha && live.headSha !== asset.headSha) || (asset.branch && live.branch !== asset.branch) || live.dirty === true) {
        asset.status = 'diverged-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-diverged:${k}`,
          scope: 'disk',
          kind: 'disk-asset-diverged',
          itemId: asset.assetId,
          detail: asset.branch && live.branch && live.branch !== asset.branch
            ? `Worktree on ${asset.machineId} switched branch ("${live.branch}" != "${asset.branch}") post-backup (${asset.path})`
            : `Worktree on ${asset.machineId} diverged post-backup (${asset.path})`,
        });
      } else if ((asset.kind === 'worktree' || asset.kind === 'repo' || asset.headSha || asset.branch) && live.dirty !== false) {
        asset.status = 'ambiguous-on-disk';
        nextDiskDeltas.push({
          deltaId: `disk-cleanliness-unavailable:${k}`,
          scope: 'disk',
          kind: 'disk-cleanliness-unavailable',
          itemId: asset.assetId,
          detail: `Git probe did not confirm a clean worktree on ${asset.machineId}: ${asset.path}`,
        });
      } else {
        asset.status = 'reconciled-clean';
      }
    }
    for (const [k, live] of liveByKey.entries()) {
      if (!trackedKeys.has(k)) {
        nextDiskDeltas.push({
          deltaId: `disk-unknown:${k}`,
          scope: 'disk',
          kind: 'unknown-post-backup-asset',
          machineId: live.machineId,
          path: live.path,
          detail: `Unknown post-backup asset discovered on ${live.machineId}: ${live.path} (retained untouched for triage)`,
        });
      }
    }
    state.diskReconciliationCompleted = true;
  }

  const keptOtherDeltas = existingDeltas.filter(
    d => d.scope !== 'forge' && d.scope !== 'disk' && !String(d.deltaId).startsWith('forge:') && !String(d.deltaId).startsWith('disk-'),
  );
  const keptForgeDeltas = forgeProbed
    ? nextForgeDeltas
    : existingDeltas.filter(d => d.kind !== 'forge-pr-create-unconfirmed'
      && (d.scope === 'forge' || String(d.deltaId).startsWith('forge:')));
  const keptDiskDeltas = diskProbed
    ? nextDiskDeltas
    : existingDeltas.filter(d => d.scope === 'disk' || String(d.deltaId).startsWith('disk-'));
  const deltas = [...keptOtherDeltas, ...keptForgeDeltas, ...createDeltas, ...keptDiskDeltas];

  const forgeComplete = (state.externalRefs || []).length === 0 || state.forgeReconciliationCompleted === true;
  const diskComplete = (state.diskAssets || []).length === 0 || state.diskReconciliationCompleted === true;

  state.triageDeltas = deltas;
  state.reconciliationCompleted = Boolean(forgeComplete && diskComplete);
  state.reconciledAt = reconciledAt;
  state.steeringCard = {
    ...(state.steeringCard || {}),
    status: state.reconciliationCompleted && deltas.length === 0 && state.priorGatewayStoppedOrFenced && state.priorIncarnationGrantsRevoked
      ? 'ready-to-resume'
      : 'needs-triage',
    unresolvedDeltas: deltas.length,
  };

  // Re-check persisted recoveryRevision & mode after async external probes so an in-flight
  // reconciliation can NEVER overwrite a concurrent resume or newer recovery transition!
  const latestOnDisk = JSON.parse(readFileSync(absPath, 'utf8'));
  const latestRevision = Number.isInteger(latestOnDisk.recoveryRevision) ? latestOnDisk.recoveryRevision : 1;
  if (latestOnDisk.mode === 'active' || latestOnDisk.unattendedAutonomyPaused === false) {
    throw new Error('Reconciliation aborted: recovery state was already resumed concurrently');
  }
  if (latestRevision !== startRevision) {
    throw new Error(`Reconciliation conflict: recoveryRevision changed concurrently (${startRevision} -> ${latestRevision}); retry reconciliation`);
  }
  state.recoveryRevision = startRevision + 1;
  assertRecoveryOwnership();
  writeFilePrivateAtomic(absPath, JSON.stringify(state, null, 2));
  return {
    reconciled: state.reconciliationCompleted,
    priorGatewayStoppedOrFenced: state.priorGatewayStoppedOrFenced,
    priorIncarnationGrantsRevoked: state.priorIncarnationGrantsRevoked,
    unresolvedDeltas: deltas,
    recoveryState: state,
  };
  });
}

export async function resumeRestoredAutonomy({
  recoveryStatePath,
  operatorOverrides = [],
  applyLiveResume = null,
  pgResumeFn = null,
  nowMs = Date.now(),
} = {}) {
  return withRecoveryStateLock(recoveryStatePath, async (absPath, assertRecoveryOwnership) => {
  const state = JSON.parse(readFileSync(absPath, 'utf8'));
  if (!hasSupportedRecoverySchema(state)) {
    throw new Error(`Unsupported recovery-state schemaVersion ${String(state?.schemaVersion)} (supported <= ${RECOVERY_STATE_SCHEMA_VERSION})`);
  }
  const startRevision = Number.isInteger(state.recoveryRevision) ? state.recoveryRevision : 1;
  // Always check restore/resume transition journals BEFORE treating `mode: 'active'` as completed!
  const transitionMarker = join(dirname(absPath), '.restore-transition.json');
  if (existsSync(transitionMarker)) {
    throw new Error(`Cannot resume restored autonomy: incomplete restore transition journal "${transitionMarker}" detected`);
  }
  const resumeDir = dirname(absPath);
  const resumeTransitionPath = join(resumeDir, '.resume-transition.json');
  if (existsSync(resumeTransitionPath)) {
    throw new Error(`Cannot resume restored autonomy: interrupted resume transition journal "${resumeTransitionPath}" detected; repair before resuming`);
  }
  const tier1Path = state.tier1Path && state.tier1BackendKind !== 'postgres'
    ? resolve(resumeDir, state.tier1Path) : state.tier1Path;
  const guardPath = tier1Path && state.tier1BackendKind === 'json' && dirname(tier1Path) !== resumeDir
    ? resumeGuardPath(tier1Path) : null;
  const clearGuard = () => {
    rmSync(guardPath, { force: true });
    syncDirectory(dirname(guardPath));
  };
  if (guardPath && existsSync(guardPath)) {
    const guard = JSON.parse(readFileSync(guardPath, 'utf8'));
    if (guard.recoveryStatePath !== absPath || guard.recoveryEpochId !== state.recoveryEpochId) {
      throw new Error(`Cannot resume restored autonomy: Tier 1 resume guard belongs to another recovery: "${guardPath}"`);
    }
    // The journal was durably removed before guard cleanup. Complete interrupted cleanup.
    syncDirectory(resumeDir);
    clearGuard();
  }
  // Idempotent return ONLY when recovery has cleanly completed with no pending transition journal!
  if (state.mode === 'active' && state.unattendedAutonomyPaused === false) {
    return {
      resumed: true,
      alreadyResumed: true,
      authorityIncarnation: state.freshAuthorityIncarnation,
      resumedAt: state.resumedAt || null,
      unpausedRoutines: 0,
      unpausedTasks: 0,
      skippedMergedTasks: 0,
      overriddenDeltas: state.operatorOverrides || [],
      recoveryState: state,
    };
  }
  const overrideSet = new Set(Array.isArray(operatorOverrides) ? operatorOverrides.map(String) : []);

  if (!state.priorGatewayStoppedOrFenced || !state.priorIncarnationGrantsRevoked) {
    throw new Error(
      'Cannot resume unattended autonomy: prior Gateway instance is not confirmed stopped/fenced with prior-incarnation grants revoked',
    );
  }
  let triagedCreate = false;
  const externalRefs = (state.externalRefs || []).map(ref => {
    if (ref.kind !== 'pr-create' || ref.status !== 'pending-reconciliation'
      || !overrideSet.has(pendingForgeCreateDelta(ref).deltaId)) return ref;
    triagedCreate = true;
    return { ...ref, status: 'operator-overridden' };
  });
  const triagedForgeComplete = triagedCreate && forgeRefsReconciled({ externalRefs });
  const triagedReconciliationComplete = triagedForgeComplete
    && (!(state.diskAssets || []).length || state.diskReconciliationCompleted === true);
  if (!state.reconciliationCompleted && !triagedReconciliationComplete) {
    throw new Error('Cannot resume unattended autonomy: host disk and forge PR reconciliation has not completed');
  }

  const remainingDeltas = (state.triageDeltas || []).filter(d => !overrideSet.has(d.deltaId));
  if (remainingDeltas.length > 0) {
    throw new Error(
      `Cannot resume unattended autonomy: ${remainingDeltas.length} unresolved post-backup delta(s) require triage or explicit operatorOverrides (${remainingDeltas.map(d => d.deltaId).join(', ')})`,
    );
  }

  // Pre-stage the resumed recovery-state JSON on disk BEFORE mutating Tier 1 so ENOSPC or permission
  // failures abort BEFORE any task/routine becomes claimable!
  const resumedAtIso = new Date(nowMs).toISOString();
  const nextRecoveryState = {
    ...state,
    ...(triagedReconciliationComplete && { externalRefs, forgeReconciliationCompleted: true, reconciliationCompleted: true }),
    unattendedAutonomyPaused: false,
    mode: 'active',
    recoveryRevision: startRevision + 1,
    resumedAt: resumedAtIso,
    operatorOverrides: [...new Set([...(state.operatorOverrides || []), ...overrideSet])],
    steeringCard: {
      ...(state.steeringCard || {}),
      status: 'resumed',
      resumedAt: resumedAtIso,
    },
  };
  const stagedRecoveryPath = `${absPath}.resume-${randomBytes(4).toString('hex')}.tmp`;
  const recoveryBackupPath = `${absPath}.prev-${randomBytes(4).toString('hex')}.bak`;
  let recoveryPublished = false;
  let tier1Committed = false;
  let guardCreated = false;
  let stagedTier1Path = null;
  try {
  writeFilePrivateAtomic(stagedRecoveryPath, JSON.stringify(nextRecoveryState, null, 2));
  writeFilePrivateAtomic(recoveryBackupPath, readFileSync(absPath));
  // Record an authoritative crash-safe resume transition journal BEFORE publishing either side.
  // While `.resume-transition.json` exists, Gateway Hub keeps unattended autonomy paused!
  writeFilePrivateAtomic(resumeTransitionPath, JSON.stringify({
    status: 'committing',
    recoveryRevision: startRevision,
    targetRevision: nextRecoveryState.recoveryRevision,
    startedAt: resumedAtIso,
    recoveryBackupPath,
  }, null, 2));
  syncDirectory(resumeDir);
  if (guardPath) {
    const fd = openSync(guardPath, 'wx', 0o600);
    guardCreated = true;
    try {
      writeFileSync(fd, JSON.stringify({ recoveryStatePath: absPath, recoveryEpochId: state.recoveryEpochId }));
      fsyncSync(fd);
    } finally { closeSync(fd); }
    syncDirectory(dirname(guardPath));
  }

  // Transition eligible restored Tier 1 routines & tasks out of `paused-for-recovery` while keeping
  // already-merged or closed PR tasks skipped and applying missed-tick policy through resume time!
  const skippedTaskIds = new Set(
    (state.externalRefs || [])
      .filter(r => r.status === 'skipped-already-merged' || r.status === 'skipped-closed')
      .map(r => r.itemId),
  );
  const coalesceMissedTicks = state.missedRoutineTicksPolicy === 'bounded-coalesce';
  const maxCoalescedTicks = Number.isInteger(state.maxCoalescedTicks) && state.maxCoalescedTicks >= 1
    ? state.maxCoalescedTicks
    : 1;
  let unpausedTasks = 0;
  let skippedMergedTasks = 0;
  let unpausedRoutines = 0;
  const skippedIncompatibleRecords = [];
  const SUPPORTED_RECORD_SCHEMA_VERSION = 1;

  const verifyCurrentRevision = () => {
    assertRecoveryOwnership();
    const latestBeforePublish = JSON.parse(readFileSync(absPath, 'utf8'));
    const latestRevBeforePublish = Number.isInteger(latestBeforePublish.recoveryRevision) ? latestBeforePublish.recoveryRevision : 1;
    if (latestRevBeforePublish !== startRevision) {
      throw new Error(`Resume conflict: recoveryRevision changed concurrently (${startRevision} -> ${latestRevBeforePublish}); retry resume`);
    }
  };

  if (typeof applyLiveResume === 'function') {
    verifyCurrentRevision();
    // Publish recovery-state BEFORE unpausing live Tier 1 (while `.resume-transition.json` holds
    // the authoritative crash-safe pause); if rename fails, Tier 1 is untouched; if live resume fails,
    // we restore recoveryBackupPath so both stay paused!
    renameSync(stagedRecoveryPath, absPath);
    recoveryPublished = true;
    const liveRes = await applyLiveResume({
      state: { ...state, tier1Path },
      skippedTaskIds: [...skippedTaskIds],
      coalesceMissedTicks,
      maxCoalescedTicks,
      nowMs,
    });
    unpausedRoutines = Number(liveRes?.unpausedRoutines || 0);
    unpausedTasks = Number(liveRes?.unpausedTasks || 0);
    skippedMergedTasks = Number(liveRes?.skippedMergedTasks || 0);
  } else if (state.tier1BackendKind === 'postgres') {
    if (typeof pgResumeFn !== 'function') {
      throw new Error('Resuming a PostgreSQL Tier 1 restored Gateway requires pgResumeFn({ state, skippedTaskIds, nowMs })');
    }
    verifyCurrentRevision();
    renameSync(stagedRecoveryPath, absPath);
    recoveryPublished = true;
    const pgRes = await pgResumeFn({
      state,
      skippedTaskIds: [...skippedTaskIds],
      coalesceMissedTicks,
      maxCoalescedTicks,
      nowMs,
    });
    unpausedRoutines = Number(pgRes?.unpausedRoutines || 0);
    unpausedTasks = Number(pgRes?.unpausedTasks || 0);
    skippedMergedTasks = Number(pgRes?.skippedMergedTasks || 0);
  } else if (tier1Path) {
    if (!existsSync(tier1Path)) {
      throw new Error(`Cannot resume restored autonomy: configured Tier 1 state file "${tier1Path}" is missing`);
    }
    if (state.tier1BackendKind === 'json') {
      // Acquire and hold the actual renewable Tier 1 writer lock across offline read -> mutate -> atomic write
      // so no Gateway Hub can start mid-resume and race with or overwrite the resumed file!
      const resumeLock = acquireGatewayFileLock(tier1Path, { purpose: 'offline-json-resume' });
      const releaseResumeLock = resumeLock.release;
      try {
      const stateObj = JSON.parse(readFileSync(tier1Path, 'utf8').replace(/^\uFEFF/u, ''));
      if (!stateObj || typeof stateObj !== 'object' || Array.isArray(stateObj) || stateObj.schemaVersion !== 1) {
        throw new Error(`Cannot resume restored autonomy: unsupported Tier 1 JSON schemaVersion ${String(stateObj?.schemaVersion)}`);
      }
      // Require recoveryEpochId, authorityIdentity, AND authorityIncarnation to be PRESENT and EQUAL
      // so a stale recovery file can NEVER unpause a replaced or reinitialized JSON state file!
      if (!state.recoveryEpochId || !stateObj.recoveryEpochId || state.recoveryEpochId !== stateObj.recoveryEpochId) {
        throw new Error(`Cannot resume restored autonomy: Tier 1 recoveryEpochId mismatch (${state.recoveryEpochId ?? 'missing'} != ${stateObj.recoveryEpochId ?? 'missing'})`);
      }
      if (!state.authorityIdentity || !stateObj.authorityIdentity || state.authorityIdentity !== stateObj.authorityIdentity) {
        throw new Error(`Cannot resume restored autonomy: Tier 1 authorityIdentity mismatch (${state.authorityIdentity ?? 'missing'} != ${stateObj.authorityIdentity ?? 'missing'})`);
      }
      if (!Number.isInteger(state.freshAuthorityIncarnation) || !Number.isInteger(stateObj.authorityIncarnation) || state.freshAuthorityIncarnation !== stateObj.authorityIncarnation) {
        throw new Error(`Cannot resume restored autonomy: Tier 1 authorityIncarnation mismatch (${state.freshAuthorityIncarnation ?? 'missing'} != ${stateObj.authorityIncarnation ?? 'missing'})`);
      }
      const resumeIso = new Date(nowMs).toISOString();
      for (const rt of iterateCollection(stateObj.routines)) {
        const ver = rt.schemaVersion !== undefined ? Number(rt.schemaVersion) : 1;
        if (!isSupportedRecordVersion(ver, SUPPORTED_RECORD_SCHEMA_VERSION)) {
          skippedIncompatibleRecords.push({ collection: 'routines', recordId: String(rt.routineId || rt.id || 'routine') });
          continue;
        }
        if (rt.pausedForRecovery) {
          applyMissedTickPolicy(rt, { nowMs, coalesceMissedTicks, maxCoalescedTicks });
          rt.pausedForRecovery = false;
          rt.updatedAt = resumeIso;
          unpausedRoutines++;
        }
      }
      for (const t of iterateCollection(stateObj.tasks)) {
        const ver = t.schemaVersion !== undefined ? Number(t.schemaVersion) : 1;
        if (!isSupportedRecordVersion(ver, SUPPORTED_RECORD_SCHEMA_VERSION)) {
          skippedIncompatibleRecords.push({ collection: 'tasks', recordId: String(t.taskId || t.id || 'task') });
          continue;
        }
        if (t.status === 'paused-for-recovery') {
          const tid = t.taskId || t.id;
          if (skippedTaskIds.has(tid)) {
            t.status = 'skipped-on-recovery';
            skippedMergedTasks++;
          } else {
            t.status = 'queued';
            unpausedTasks++;
          }
          t.revision = (Number.isInteger(t.revision) ? t.revision : 0) + 1;
          t.updatedAt = resumeIso;
        }
      }
      stateObj.recoveryAutonomyPaused = false;
      stateObj.revision = (Number.isInteger(stateObj.revision) ? stateObj.revision : 0) + 1;
      stateObj.updatedAt = resumeIso;
      stagedTier1Path = `${tier1Path}.resume-${randomBytes(4).toString('hex')}.tmp`;
      writeFilePrivateAtomic(stagedTier1Path, JSON.stringify(stateObj, null, 2));
      verifyCurrentRevision();
      // Fence final JSON publication against writer-lock ownership under the reclaim mutex!
      resumeLock.assertOwnership();
      // Publish recovery-state BEFORE swapping Tier 1: if recovery rename fails, Tier 1 is untouched;
      // if Tier 1 rename fails, catch restores recoveryBackupPath -> absPath so both remain paused!
      renameSync(stagedRecoveryPath, absPath);
      recoveryPublished = true;
      renameSync(stagedTier1Path, tier1Path);
      stagedTier1Path = null;
      } finally {
        releaseResumeLock();
      }
    } else if (state.tier1BackendKind === 'sqlite') {
      const DatabaseSync = await getDatabaseSync();
      const gate = acquireGatewayFileLock(`${tier1Path}.restore`, { purpose: 'offline-sqlite-resume' });
      let db;
      const nowIso = new Date(nowMs).toISOString();
      try {
        db = new DatabaseSync(tier1Path);
        db.exec('BEGIN IMMEDIATE');
        assertSqliteWriterOffline(readSqliteWriter(db));
        // Verify `gateway_meta` inside the transaction matches the recovery document's incarnation,
        // epoch, and authority identity so an older recovery document can NEVER unpause a newer restore!
        const hasMeta = Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_meta'").get());
        if (!hasMeta) {
          throw new Error('Cannot resume restored SQLite Tier 1: missing gateway_meta identity table');
        }
        const metaRows = db.prepare("SELECT key, value FROM gateway_meta WHERE key IN ('authorityIncarnation', 'recoveryEpochId', 'authorityIdentity')").all();
        const metaMap = new Map(metaRows.map(r => [String(r.key), String(r.value)]));
        const dbInc = Number(metaMap.get('authorityIncarnation'));
        const dbEpoch = metaMap.get('recoveryEpochId');
        const dbAuthId = metaMap.get('authorityIdentity');
        if (!Number.isInteger(dbInc) || dbInc !== Number(state.freshAuthorityIncarnation)) {
          throw new Error(`Cannot resume restored SQLite Tier 1: gateway_meta authorityIncarnation mismatch (${metaMap.get('authorityIncarnation') ?? 'missing'} != ${state.freshAuthorityIncarnation})`);
        }
        if (!dbEpoch || !state.recoveryEpochId || dbEpoch !== state.recoveryEpochId) {
          throw new Error(`Cannot resume restored SQLite Tier 1: gateway_meta recoveryEpochId mismatch (${dbEpoch ?? 'missing'} != ${state.recoveryEpochId ?? 'missing'})`);
        }
        if (!dbAuthId || !state.authorityIdentity || dbAuthId !== state.authorityIdentity) {
          throw new Error(`Cannot resume restored SQLite Tier 1: gateway_meta authorityIdentity mismatch (${dbAuthId ?? 'missing'} != ${state.authorityIdentity ?? 'missing'})`);
        }
        db.prepare(`
          INSERT INTO gateway_meta (key, value, updated_at) VALUES ('recoveryAutonomyPaused', 'false', ?)
          ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        `).run(nowIso);
        const hasRecords = Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_records'").get());
        if (hasRecords) {
          const recordCols = db.prepare('PRAGMA table_info(gateway_records)').all().map(c => c.name);
          const hasSchemaVersionCol = recordCols.includes('schema_version');
          const hasRevisionCol = recordCols.includes('revision');
          const selCols = ['record_id', 'payload'];
          if (hasSchemaVersionCol) selCols.push('schema_version');
          if (hasRevisionCol) selCols.push('revision');
          const taskRows = db.prepare(
            `SELECT ${selCols.join(', ')} FROM gateway_records WHERE collection = 'tasks' AND status = 'paused-for-recovery'`,
          ).all();
          const stmtUp = hasRevisionCol
            ? db.prepare('UPDATE gateway_records SET status = ?, revision = ?, payload = ?, updated_at = ? WHERE collection = ? AND record_id = ?')
            : db.prepare('UPDATE gateway_records SET status = ?, payload = ?, updated_at = ? WHERE collection = ? AND record_id = ?');
          const runUp = (statusVal, row, payload, col) => {
            const baseRev = hasRevisionCol && Number.isInteger(row.revision)
              ? row.revision
              : (Number.isInteger(payload.revision) ? payload.revision : 0);
            const nextRev = baseRev + 1;
            payload.revision = nextRev;
            payload.updatedAt = nowIso;
            if (hasRevisionCol) stmtUp.run(statusVal, nextRev, JSON.stringify(payload), nowIso, col, row.record_id);
            else stmtUp.run(statusVal, JSON.stringify(payload), nowIso, col, row.record_id);
          };
          for (const r of taskRows) {
            const colVer = hasSchemaVersionCol && r.schema_version !== null && r.schema_version !== undefined ? Number(r.schema_version) : 1;
            const payload = JSON.parse(String(r.payload));
            const payloadVer = payload && payload.schemaVersion !== undefined ? Number(payload.schemaVersion) : 1;
            if (!isSupportedRecordVersion(colVer, SUPPORTED_RECORD_SCHEMA_VERSION) || !isSupportedRecordVersion(payloadVer, SUPPORTED_RECORD_SCHEMA_VERSION)) {
              skippedIncompatibleRecords.push({ collection: 'tasks', recordId: String(r.record_id) });
              continue;
            }
            const tid = payload.taskId || r.record_id;
            const nextStatus = skippedTaskIds.has(tid) ? 'skipped-on-recovery' : 'queued';
            payload.status = nextStatus;
            runUp(nextStatus, r, payload, 'tasks');
            if (nextStatus === 'queued') unpausedTasks++;
            else skippedMergedTasks++;
          }
          const routineRows = db.prepare(
            `SELECT ${selCols.join(', ')} FROM gateway_records WHERE collection = 'routines'`,
          ).all();
          for (const r of routineRows) {
            const colVer = hasSchemaVersionCol && r.schema_version !== null && r.schema_version !== undefined ? Number(r.schema_version) : 1;
            const payload = JSON.parse(String(r.payload));
            const payloadVer = payload && payload.schemaVersion !== undefined ? Number(payload.schemaVersion) : 1;
            if (!isSupportedRecordVersion(colVer, SUPPORTED_RECORD_SCHEMA_VERSION) || !isSupportedRecordVersion(payloadVer, SUPPORTED_RECORD_SCHEMA_VERSION)) {
              skippedIncompatibleRecords.push({ collection: 'routines', recordId: String(r.record_id) });
              continue;
            }
            if (payload.pausedForRecovery) {
              applyMissedTickPolicy(payload, { nowMs, coalesceMissedTicks, maxCoalescedTicks });
              payload.pausedForRecovery = false;
              runUp(typeof payload.status === 'string' ? payload.status : null, r, payload, 'routines');
              unpausedRoutines++;
            }
          }
        }
        verifyCurrentRevision();
        // Publish recovery-state BEFORE committing SQLite transaction: if rename throws, SQLite rolls back
        // completely so Tier 1 NEVER becomes runnable!
        renameSync(stagedRecoveryPath, absPath);
        recoveryPublished = true;
        db.exec('COMMIT');
      } catch (err) {
        try { db.exec('ROLLBACK'); } catch {}
        throw err;
      } finally {
        try { db?.close(); } finally { gate.release(); }
      }
    }
  } else {
    verifyCurrentRevision();
    renameSync(stagedRecoveryPath, absPath);
    recoveryPublished = true;
  }

  // Remove resume transition marker as required finalization BEFORE deleting recoveryBackupPath;
  // do NOT roll back an already-committed Tier 1 resume if marker removal fails!
  tier1Committed = true;
  if (tier1Path && state.tier1BackendKind !== 'postgres' && dirname(tier1Path) !== resumeDir) {
    syncDirectory(dirname(tier1Path));
  }
  syncDirectory(resumeDir);
  if (existsSync(resumeTransitionPath)) rmSync(resumeTransitionPath);
  syncDirectory(resumeDir);
  if (guardCreated) clearGuard();
  try { rmSync(recoveryBackupPath, { force: true }); } catch {}
  return {
    resumed: true,
    authorityIncarnation: nextRecoveryState.freshAuthorityIncarnation,
    resumedAt: nextRecoveryState.resumedAt,
    unpausedRoutines,
    unpausedTasks,
    skippedMergedTasks,
    skippedIncompatibleRecords,
    overriddenDeltas: nextRecoveryState.operatorOverrides,
    recoveryState: nextRecoveryState,
  };
  } catch (err) {
    if (!tier1Committed) {
      let rolledBackRecovery = !recoveryPublished;
      if (recoveryPublished && existsSync(recoveryBackupPath)) {
        try {
          renameSync(recoveryBackupPath, absPath);
          rolledBackRecovery = true;
        } catch {
          rolledBackRecovery = false;
        }
      }
      try { if (stagedTier1Path && existsSync(stagedTier1Path)) rmSync(stagedTier1Path, { force: true }); } catch {}
      try { if (existsSync(stagedRecoveryPath)) rmSync(stagedRecoveryPath, { force: true }); } catch {}
      // Keep recoveryBackupPath AND .resume-transition.json whenever rollback of recovery-state failed so
      // Gateway remains safely paused and the operator can repair the interrupted transition!
      if (rolledBackRecovery) {
        try {
          syncDirectory(resumeDir);
          rmSync(resumeTransitionPath, { force: true });
          syncDirectory(resumeDir);
          if (guardCreated) clearGuard();
          rmSync(recoveryBackupPath, { force: true });
        } catch { /* Keep the backup if finalizing the rollback fails. */ }
      }
    }
    throw err;
  }
  });
}
