import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  appendFileSync, chmodSync, closeSync, existsSync, linkSync, mkdirSync, openSync, readdirSync,
  readFileSync, readSync, rmSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { mergeVersionedState, readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import {
  admitTelemetryRecord, isPriorityFailureRecord, parseStoredTelemetryRecord, TELEMETRY_SCHEMA_VERSION,
} from './schema.mjs';

export const DEFAULT_LOCAL_RETENTION_DAYS = 7;
export const DEFAULT_LOCAL_BUDGET_BYTES = 64 * 1024 * 1024; // 64 MiB per device
export const DEFAULT_ARCHIVE_RETENTION_DAYS = 90;
export const DEFAULT_ARCHIVE_BUDGET_BYTES = 512 * 1024 * 1024; // 512 MiB per writer stream
export const DEFAULT_SEGMENT_MAX_BYTES = 512 * 1024; // 512 KiB per NDJSON segment
const FAILURE_RESERVE_RATIO = 0.2;
const MAX_RECENT_RECORD_IDS = 2048;
const LOCK_FRESH_GRACE_MS = 5000;

function sleepSyncMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

export function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

/**
 * Publishes a lockfile atomically with complete metadata so concurrent processes never observe
 * an empty/partially written lock file, and reclaims ONLY locks whose recorded owner PID is dead.
 */
export function acquireExclusiveLock(lockPath, meta, { maxAttempts = 25, retryBaseMs = 15, nowMs = Date.now() } = {}) {
  const payload = `${JSON.stringify({ pid: process.pid, ...meta, acquiredAt: new Date(nowMs).toISOString() })}\n`;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    // Publish complete lock metadata atomically via pre-written temp + hard-link on both POSIX and Windows NTFS,
    // falling back to direct `wx` only if the filesystem does not support hard links.
    const tmp = `${lockPath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
    try {
      writeFileSync(tmp, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      if (process.platform !== 'win32') {
        try { chmodSync(tmp, 0o600); } catch { /* Best-effort POSIX tightening. */ }
      }
      try {
        linkSync(tmp, lockPath);
        unlinkSync(tmp);
        return () => { try { rmSync(lockPath, { force: true }); } catch { /* Best-effort release. */ } };
      } catch (err) {
        try { rmSync(tmp, { force: true }); } catch { /* Best-effort cleanup. */ }
        if (err?.code === 'EXDEV' || err?.code === 'EPERM' || err?.code === 'ENOSYS') {
          try {
            writeFileSync(lockPath, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
            return () => { try { rmSync(lockPath, { force: true }); } catch { /* Best-effort release. */ } };
          } catch (wxErr) {
            if (wxErr?.code !== 'EEXIST') throw wxErr;
          }
        } else if (err?.code !== 'EEXIST') {
          throw err;
        }
      }
    } catch (err) {
      try { rmSync(tmp, { force: true }); } catch { /* Best-effort cleanup. */ }
      if (err?.code !== 'EEXIST') throw err;
    }

    // Lock exists: serialize dead-owner inspection and reclamation via a short-lived `.reclaim` guard
    // so two contenders can never unlink a brand-new live lock acquired by the first contender.
    let reclaimed = false;
    const reclaimGuard = `${lockPath}.reclaim`;
    let holdingGuard = false;
    try {
      writeFileSync(reclaimGuard, `${process.pid}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      holdingGuard = true;
    } catch (err) {
      if (err?.code === 'EEXIST') {
        try {
          const gSt = statSync(reclaimGuard);
          const gRaw = readFileSync(reclaimGuard, 'utf8').trim();
          const gPid = Number(gRaw);
          if ((Number.isInteger(gPid) && gPid !== process.pid && !isProcessAlive(gPid))
              || (!gRaw && (Date.now() - gSt.mtimeMs) > LOCK_FRESH_GRACE_MS)) {
            rmSync(reclaimGuard, { force: true });
          }
        } catch { /* Another contender holds reclaimGuard. */ }
      }
    }
    if (holdingGuard) {
      try {
        const st = statSync(lockPath);
        const raw = readFileSync(lockPath, 'utf8');
        if (raw.trim().length > 0) {
          let parsed = null;
          try { parsed = JSON.parse(raw); } catch { parsed = null; }
          if (Number.isInteger(parsed?.pid) && parsed.pid !== process.pid && !isProcessAlive(parsed.pid)) {
            rmSync(lockPath, { force: true });
            reclaimed = true;
          } else if (!parsed && (Date.now() - st.mtimeMs) > LOCK_FRESH_GRACE_MS) {
            // Reclaim corrupt/interrupted lock metadata only after the fresh-creation grace window.
            rmSync(lockPath, { force: true });
            reclaimed = true;
          }
        } else if ((Date.now() - st.mtimeMs) > LOCK_FRESH_GRACE_MS) {
          // Reclaim an empty lock left by an interrupted fallback wx create after the grace window.
          rmSync(lockPath, { force: true });
          reclaimed = true;
        }
      } catch {
        reclaimed = false;
      } finally {
        try { rmSync(reclaimGuard, { force: true }); } catch { /* Best-effort release. */ }
      }
    }

    if (reclaimed) continue;
    if (attempt + 1 < maxAttempts) {
      sleepSyncMs(Math.min(100, retryBaseMs + attempt * 5));
    }
  }
  throw new Error(`Could not acquire exclusive lock: ${lockPath}`);
}

function withJournalLock(stateDir, fn, { nowMs = Date.now() } = {}) {
  ensurePrivateDir(stateDir);
  const release = acquireExclusiveLock(join(stateDir, '.journal.lock'), { scope: 'journal' }, { nowMs });
  try {
    return fn();
  } finally {
    release();
  }
}

// Monotonic non-reusable segment names separated by routine ('r') vs. failure ('f') class
// so routine writes never evict protected failure evidence and evicted names are never reused.
// Legacy `seg-<YYYYMMDD>-<seq6>.ndjson` names remain readable as routine segments.
const SEGMENT_RE = /^seg-(\d{8})-(?:([rf])-)?(\d{6,})\.ndjson$/u;

export function defaultTelemetryStateDir({
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  xdgStateHome = process.env.XDG_STATE_HOME,
  platform = process.platform,
} = {}) {
  if (platform === 'win32') {
    const base = localAppData || join(homeDir, 'AppData', 'Local');
    return join(base, 'aperture-harness', 'telemetry');
  }
  const base = xdgStateHome || join(homeDir, '.local', 'state');
  return join(base, 'aperture-harness', 'telemetry');
}

function ensurePrivateDir(dirPath) {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

export function telemetryConfigPath(stateDir) {
  return join(stateDir, 'config.json');
}

export function writerIdentityPath(stateDir) {
  return join(stateDir, 'writer-identity.json');
}

export function journalStatePath(stateDir) {
  return join(stateDir, 'journal-state.json');
}

export function loadTelemetryConfig(stateDir) {
  const cfgPath = telemetryConfigPath(stateDir);
  const defaults = {
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    enabled: true,
    localRetentionDays: DEFAULT_LOCAL_RETENTION_DAYS,
    localBudgetBytes: DEFAULT_LOCAL_BUDGET_BYTES,
    archiveRetentionDays: DEFAULT_ARCHIVE_RETENTION_DAYS,
    archiveBudgetBytes: DEFAULT_ARCHIVE_BUDGET_BYTES,
    segmentMaxBytes: DEFAULT_SEGMENT_MAX_BYTES,
    syncRoot: null,
  };
  if (!existsSync(cfgPath)) return defaults;
  const loaded = readVersionedState(cfgPath, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'telemetry config' });
  return {
    ...loaded,
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    enabled: loaded.enabled !== false,
    localRetentionDays: Number.isInteger(loaded.localRetentionDays) && loaded.localRetentionDays > 0
      ? loaded.localRetentionDays : DEFAULT_LOCAL_RETENTION_DAYS,
    localBudgetBytes: Number.isInteger(loaded.localBudgetBytes) && loaded.localBudgetBytes >= 4096
      ? loaded.localBudgetBytes : DEFAULT_LOCAL_BUDGET_BYTES,
    archiveRetentionDays: Number.isInteger(loaded.archiveRetentionDays) && loaded.archiveRetentionDays > 0
      ? loaded.archiveRetentionDays : DEFAULT_ARCHIVE_RETENTION_DAYS,
    archiveBudgetBytes: Number.isInteger(loaded.archiveBudgetBytes) && loaded.archiveBudgetBytes >= 4096
      ? loaded.archiveBudgetBytes : DEFAULT_ARCHIVE_BUDGET_BYTES,
    segmentMaxBytes: Number.isInteger(loaded.segmentMaxBytes) && loaded.segmentMaxBytes >= 1024
      ? loaded.segmentMaxBytes : DEFAULT_SEGMENT_MAX_BYTES,
    syncRoot: typeof loaded.syncRoot === 'string' && loaded.syncRoot.trim() ? loaded.syncRoot.trim() : null,
  };
}

export function updateTelemetryConfig(stateDir, patch) {
  ensurePrivateDir(stateDir);
  const cfgPath = telemetryConfigPath(stateDir);
  const existing = existsSync(cfgPath)
    ? readVersionedState(cfgPath, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'telemetry config' })
    : { schemaVersion: TELEMETRY_SCHEMA_VERSION, enabled: true };
  const merged = mergeVersionedState(existing, patch, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'telemetry config',
  });
  writeVersionedStateAtomic(cfgPath, merged, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'telemetry config',
  });
  return loadTelemetryConfig(stateDir);
}

/**
 * Loads or initializes the unique per-installation writer identity without clobbering concurrent initializers.
 * Preserved across restarts; independent installations / reimages get a new identity.
 */
export function ensureWriterIdentity(stateDir, { nowMs = Date.now() } = {}) {
  ensurePrivateDir(stateDir);
  const idPath = writerIdentityPath(stateDir);
  const readExisting = () => {
    if (!existsSync(idPath)) return null;
    const doc = readVersionedState(idPath, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'writer-identity' });
    if (typeof doc.writerId === 'string' && doc.writerId && typeof doc.installationId === 'string' && doc.installationId) {
      return doc;
    }
    return null;
  };
  const existing = readExisting();
  if (existing) return existing;

  // Serialize initial identity creation across processes and publish atomically so concurrent Windows/POSIX
  // callers never observe an empty/partial file or split one installation across two writer IDs.
  return withJournalLock(stateDir, () => {
    const winner = readExisting();
    if (winner) return winner;
    const identity = {
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      writerId: `w-${randomBytes(8).toString('hex')}`,
      installationId: randomUUID(),
      createdAt: new Date(nowMs).toISOString(),
    };
    writeVersionedStateAtomic(idPath, identity, {
      supportedVersion: TELEMETRY_SCHEMA_VERSION,
      label: 'writer-identity',
    });
    return identity;
  }, { nowMs });
}

export function loadJournalState(stateDir) {
  const stPath = journalStatePath(stateDir);
  if (!existsSync(stPath)) {
    return {
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      nextSegmentSeq: 1,
      droppedCount: 0,
      evictedSegments: 0,
      unreadGapCount: 0,
      lastGapReason: null,
      lastPrunedAt: null,
      recentRecordIds: [],
    };
  }
  const loaded = readVersionedState(stPath, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'journal-state' });
  return {
    ...loaded,
    nextSegmentSeq: Number.isInteger(loaded.nextSegmentSeq) && loaded.nextSegmentSeq >= 1 ? loaded.nextSegmentSeq : 1,
    recentRecordIds: Array.isArray(loaded.recentRecordIds) ? loaded.recentRecordIds : [],
  };
}

function saveJournalState(stateDir, patch) {
  ensurePrivateDir(stateDir);
  const stPath = journalStatePath(stateDir);
  const existing = loadJournalState(stateDir);
  const hasWholesaleFinalSizes = Object.prototype.hasOwnProperty.call(patch, 'closedSegmentFinalSizes');
  const patchWithoutMap = hasWholesaleFinalSizes ? { ...patch } : patch;
  if (hasWholesaleFinalSizes) delete patchWithoutMap.closedSegmentFinalSizes;
  const merged = mergeVersionedState(existing, patchWithoutMap, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'journal-state',
  });
  if (hasWholesaleFinalSizes) {
    // Replace bounded eviction-size map wholesale so recursive state merging never defeats the 512-entry cap.
    merged.closedSegmentFinalSizes = patch.closedSegmentFinalSizes;
  }
  writeVersionedStateAtomic(stPath, merged, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'journal-state',
  });
  return merged;
}

function segmentsDir(stateDir) {
  return join(stateDir, 'segments');
}

export function listLocalSegments(stateDir) {
  const dir = segmentsDir(stateDir);
  if (!existsSync(dir)) return [];
  const list = [];
  for (const name of readdirSync(dir)) {
    const m = SEGMENT_RE.exec(name);
    if (!m) continue;
    const fullPath = join(dir, name);
    try {
      const st = statSync(fullPath);
      if (!st.isFile()) continue;
      list.push({
        name,
        fullPath,
        day: m[1],
        segClass: m[2] === 'f' ? 'f' : 'r',
        seq: Number(m[3]),
        size: st.size,
        mtimeMs: st.mtimeMs,
      });
    } catch { /* Skip vanished segment. */ }
  }
  list.sort((a, b) => (a.day === b.day ? a.seq - b.seq : a.day.localeCompare(b.day)));
  return list;
}

function formatDayUtc(ms) {
  const d = new Date(ms);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return `${y}${m}${day}`;
}

function dayStringToEndMs(dayStr) {
  const y = Number(dayStr.slice(0, 4));
  const m = Number(dayStr.slice(4, 6)) - 1;
  const d = Number(dayStr.slice(6, 8));
  return Date.UTC(y, m, d, 23, 59, 59, 999);
}

function hasAnyExpiredSegment(segments, cutoffMs) {
  return segments.some(s => dayStringToEndMs(s.day) < cutoffMs && s.mtimeMs < cutoffMs);
}

/**
 * Accounts for local telemetry metadata files (config, identity, journal/archive state) plus
 * atomic-write staging headroom when checking the total per-device local disk budget.
 */
function measureMetadataAndHeadroomBytes(stateDir) {
  let bytes = 0;
  for (const name of ['config.json', 'writer-identity.json', 'journal-state.json', 'archive-state.json', 'otlp-shipper-state.json']) {
    try {
      const st = statSync(join(stateDir, name));
      if (st.isFile()) bytes += st.size;
    } catch { /* File absent. */ }
  }
  // Reserve 1x metadata size for atomic-write temp staging.
  return bytes * 2;
}

// Incremental per-segment recordId index kept in memory per stateDir so deduplication
// never rescans the entire journal on every record and never bloats journal-state.json.
const INCREMENTAL_ID_INDEX = new Map(); // stateDir -> Map<segName, { offset, ids: Set<string> }>

function hashRecordId(recordId) {
  return createHash('sha256').update(recordId).digest('hex').slice(0, 16);
}

function maxPersistedIdCacheEntries(localBudgetBytes) {
  // Keep persisted ID hash cache <= 5% of localBudgetBytes (and <= 512 entries) so metadata never crowds out failure evidence.
  return Math.max(8, Math.min(512, Math.floor((localBudgetBytes * 0.05) / 22)));
}

function hasRetainedRecordIdIncremental(stateDir, recordId) {
  const segments = listLocalSegments(stateDir);
  const activeNames = new Set(segments.map(s => s.name));
  let dirMap = INCREMENTAL_ID_INDEX.get(stateDir);
  if (!dirMap) {
    dirMap = new Map();
    INCREMENTAL_ID_INDEX.set(stateDir, dirMap);
  }
  for (const name of dirMap.keys()) {
    if (!activeNames.has(name)) dirMap.delete(name);
  }
  const idHash = hashRecordId(recordId);
  for (const seg of segments) {
    let entry = dirMap.get(seg.name);
    if (!entry || entry.offset > seg.size) {
      entry = { offset: 0, ids: new Set() };
      dirMap.set(seg.name, entry);
    }
    if (entry.offset < seg.size) {
      const fd = openSync(seg.fullPath, 'r');
      try {
        const toRead = seg.size - entry.offset;
        const buf = Buffer.allocUnsafe(toRead);
        const bytesRead = readSync(fd, buf, 0, toRead, entry.offset);
        const slice = buf.subarray(0, bytesRead);
        const lastNl = slice.lastIndexOf(0x0a);
        if (lastNl !== -1) {
          const lines = slice.subarray(0, lastNl + 1).toString('utf8').split(/\r?\n/u);
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            const parsed = parseStoredTelemetryRecord(trimmed);
            if (parsed.ok) entry.ids.add(hashRecordId(parsed.record.recordId));
          }
          entry.offset += lastNl + 1;
        }
      } catch { /* Skip unreadable segment. */ } finally {
        closeSync(fd);
      }
    }
    if (entry.ids.has(idHash)) return true;
  }
  return false;
}

function recoverUnterminatedTail(filePath, size) {
  if (size <= 0) return false;
  const fd = openSync(filePath, 'r');
  try {
    const last = Buffer.alloc(1);
    const n = readSync(fd, last, 0, 1, size - 1);
    if (n === 1 && last[0] !== 0x0a) {
      appendFileSync(filePath, '\n', { encoding: 'utf8', mode: 0o600 });
      return true;
    }
    return false;
  } finally {
    closeSync(fd);
  }
}

function pruneLocalJournalUnlocked(stateDir, {
  nowMs = Date.now(),
  retentionDays = null,
  budgetBytes = null,
  reserveBytes = 0,
  ageOnly = false,
  allowEvictFailures = true,
} = {}) {
  const cfg = loadTelemetryConfig(stateDir);
  const maxAgeMs = (retentionDays ?? cfg.localRetentionDays) * 86_400_000;
  const maxBytes = budgetBytes ?? cfg.localBudgetBytes;
  const metadataBytes = measureMetadataAndHeadroomBytes(stateDir);
  const segments = listLocalSegments(stateDir);
  let segmentBytes = segments.reduce((sum, s) => sum + s.size, 0);
  let totalBytes = segmentBytes + metadataBytes;
  let evictedCount = 0;
  let evictedBytes = 0;
  const evictedFinalSizes = {};
  const remaining = [];

  // 1. Expire by age first (applies to all segments independent of byte pressure).
  const cutoffMs = nowMs - maxAgeMs;
  for (const seg of segments) {
    if (dayStringToEndMs(seg.day) < cutoffMs && seg.mtimeMs < cutoffMs) {
      try {
        rmSync(seg.fullPath, { force: true });
        segmentBytes -= seg.size;
        totalBytes -= seg.size;
        evictedCount++;
        evictedBytes += seg.size;
        evictedFinalSizes[seg.name] = seg.size;
      } catch {
        remaining.push(seg);
      }
    } else {
      remaining.push(seg);
    }
  }

  // 2. Evict oldest eligible segments until within byte budget (routine first; failure only when allowed).
  if (!ageOnly) {
    const targetMax = Math.max(0, maxBytes - reserveBytes);
    const routineSegs = remaining.filter(s => s.segClass !== 'f');
    const failureSegs = remaining.filter(s => s.segClass === 'f');
    const evictionOrder = allowEvictFailures ? [...routineSegs, ...failureSegs] : routineSegs;
    let idx = 0;
    while (totalBytes > targetMax && idx < evictionOrder.length) {
      const seg = evictionOrder[idx++];
      try {
        rmSync(seg.fullPath, { force: true });
        segmentBytes -= seg.size;
        totalBytes -= seg.size;
        evictedCount++;
        evictedBytes += seg.size;
        evictedFinalSizes[seg.name] = seg.size;
      } catch { /* Continue attempting older segments. */ }
    }
  }

  if (evictedCount > 0) {
    const prev = loadJournalState(stateDir);
    const mergedFinalSizes = {
      ...(prev.closedSegmentFinalSizes && typeof prev.closedSegmentFinalSizes === 'object' ? prev.closedSegmentFinalSizes : {}),
      ...evictedFinalSizes,
    };
    // Bound retained final-size metadata relative to localBudgetBytes (<= 5% of budget, capped at 512 entries,
    // ~40 bytes per entry) so tiny 4 KiB budgets can NEVER be exhausted by historical segment-size metadata!
    const maxFinalEntries = Math.max(4, Math.min(512, Math.floor((maxBytes * 0.05) / 40)));
    const finalKeys = Object.keys(mergedFinalSizes);
    const boundedFinalSizes = finalKeys.length > maxFinalEntries
      ? Object.fromEntries(finalKeys.slice(-maxFinalEntries).map(k => [k, mergedFinalSizes[k]]))
      : mergedFinalSizes;
    saveJournalState(stateDir, {
      evictedSegments: (prev.evictedSegments || 0) + evictedCount,
      closedSegmentFinalSizes: boundedFinalSizes,
      lastGapReason: ageOnly ? 'local-age-expiry' : 'local-budget-eviction',
      lastPrunedAt: new Date(nowMs).toISOString(),
    });
  }

  return { evictedCount, evictedBytes, segmentBytes, metadataBytes, totalBytes };
}

export function pruneLocalJournal(stateDir, opts = {}) {
  return withJournalLock(stateDir, () => pruneLocalJournalUnlocked(stateDir, opts), { nowMs: opts.nowMs });
}

/**
 * Records a single allowlisted operational telemetry record into the local NDJSON journal.
 * Serializes pruning, deduplication, sequence allocation, and append across CLI processes,
 * deduplicates retries before pruning/appending, and protects failure segments from routine eviction.
 */
export function recordLocalTelemetry(rawRecord, {
  stateDir = defaultTelemetryStateDir(),
  nowMs = Date.now(),
} = {}) {
  const cfg = loadTelemetryConfig(stateDir);
  if (!cfg.enabled) {
    return { recorded: false, reason: 'telemetry-disabled' };
  }

  const identity = ensureWriterIdentity(stateDir, { nowMs });
  const hasExplicitRecordId = typeof rawRecord?.recordId === 'string' && rawRecord.recordId.length > 0;
  const record = admitTelemetryRecord(rawRecord, { defaultInstallationId: identity.installationId });
  const line = `${JSON.stringify(record)}\n`;
  const lineBytes = Buffer.byteLength(line, 'utf8');

  return withJournalLock(stateDir, () => {
    ensurePrivateDir(segmentsDir(stateDir));

    // Deduplicate caller-supplied retried recordIds before pruning or appending using bounded hash cache + incremental segment index.
    const idCacheCap = maxPersistedIdCacheEntries(cfg.localBudgetBytes);
    const idHash = hasExplicitRecordId ? hashRecordId(record.recordId) : null;
    if (hasExplicitRecordId) {
      const stateBefore = loadJournalState(stateDir);
      const recentIds = stateBefore.recentRecordIds || [];
      if (recentIds.includes(idHash) || recentIds.includes(record.recordId) || hasRetainedRecordIdIncremental(stateDir, record.recordId)) {
        return { recorded: false, duplicate: true, reason: 'duplicate-record-id', recordId: record.recordId, record };
      }
    }

    // Enforce age retention across ALL segments independently of byte pressure.
    const segsInitial = listLocalSegments(stateDir);
    const cutoffMs = nowMs - cfg.localRetentionDays * 86_400_000;
    if (hasAnyExpiredSegment(segsInitial, cutoffMs)) {
      pruneLocalJournalUnlocked(stateDir, { nowMs, ageOnly: true });
    }

    // Reserve projected metadata + staging growth for explicit ID hashes alongside the record bytes.
    const projectedMetaDelta = hasExplicitRecordId ? 48 : 0;
    const neededBytes = lineBytes + projectedMetaDelta;

    const segsBefore = listLocalSegments(stateDir);
    const metadataOverhead = measureMetadataAndHeadroomBytes(stateDir);
    const currentTotal = segsBefore.reduce((sum, s) => sum + s.size, 0) + metadataOverhead;
    const routineCap = Math.floor(cfg.localBudgetBytes * (1 - FAILURE_RESERVE_RATIO));
    const priorityFailure = isPriorityFailureRecord(record);
    const segClass = priorityFailure ? 'f' : 'r';

    if (!priorityFailure) {
      // Reject oversized routine records BEFORE pruning so retained evidence is never deleted for a record that cannot fit.
      const failureSegBytes = segsBefore.filter(s => s.segClass === 'f').reduce((sum, s) => sum + s.size, 0);
      if (metadataOverhead + failureSegBytes + neededBytes > routineCap) {
        const prev = loadJournalState(stateDir);
        saveJournalState(stateDir, {
          droppedCount: (prev.droppedCount || 0) + 1,
          lastGapReason: 'routine-sample-dropped-for-failure-headroom',
        });
        return { recorded: false, reason: 'dropped-routine-headroom', recordId: record.recordId };
      }
      if (currentTotal + neededBytes > routineCap) {
        const pruned = pruneLocalJournalUnlocked(stateDir, {
          nowMs,
          budgetBytes: routineCap,
          reserveBytes: neededBytes,
          allowEvictFailures: false,
        });
        if (pruned.totalBytes + neededBytes > routineCap) {
          const prev = loadJournalState(stateDir);
          saveJournalState(stateDir, {
            droppedCount: (prev.droppedCount || 0) + 1,
            lastGapReason: 'routine-sample-dropped-for-failure-headroom',
          });
          return { recorded: false, reason: 'dropped-routine-headroom', recordId: record.recordId };
        }
      }
    } else {
      // Reject oversized failure records BEFORE pruning so retained failure evidence is never deleted for a record that cannot fit.
      if (metadataOverhead + neededBytes > cfg.localBudgetBytes) {
        const prev = loadJournalState(stateDir);
        saveJournalState(stateDir, {
          droppedCount: (prev.droppedCount || 0) + 1,
          lastGapReason: 'local-budget-exhausted',
        });
        return { recorded: false, reason: 'dropped-budget-exhausted', recordId: record.recordId };
      }
      if (currentTotal + neededBytes > cfg.localBudgetBytes) {
        const pruned = pruneLocalJournalUnlocked(stateDir, {
          nowMs,
          budgetBytes: cfg.localBudgetBytes,
          reserveBytes: neededBytes,
          allowEvictFailures: true,
        });
        if (pruned.totalBytes + neededBytes > cfg.localBudgetBytes) {
          const prev = loadJournalState(stateDir);
          saveJournalState(stateDir, {
            droppedCount: (prev.droppedCount || 0) + 1,
            lastGapReason: 'local-budget-exhausted',
          });
          return { recorded: false, reason: 'dropped-budget-exhausted', recordId: record.recordId };
        }
      }
    }

    const day = formatDayUtc(Date.parse(record.ts));
    const segsNow = listLocalSegments(stateDir);
    const matching = segsNow.filter(s => s.day === day && s.segClass === segClass);
    let targetSeg = matching.length > 0 ? matching[matching.length - 1] : null;
    const statePatch = {};
    if (hasExplicitRecordId) {
      const st = loadJournalState(stateDir);
      statePatch.recentRecordIds = [...(st.recentRecordIds || []), idHash].slice(-idCacheCap);
    }
    if (!targetSeg || targetSeg.size + lineBytes > cfg.segmentMaxBytes) {
      const st = loadJournalState(stateDir);
      const highestExisting = segsNow.reduce((max, s) => Math.max(max, s.seq), 0);
      const nextSeq = Math.max(st.nextSegmentSeq || 1, highestExisting + 1);
      // Persist nextSegmentSeq BEFORE appending so a crash after append can never allow segment-name reuse.
      saveJournalState(stateDir, { nextSegmentSeq: nextSeq + 1 });
      const name = `seg-${day}-${segClass}-${String(nextSeq).padStart(6, '0')}.ndjson`;
      targetSeg = { name, fullPath: join(segmentsDir(stateDir), name), day, segClass, seq: nextSeq, size: 0 };
    } else if (targetSeg.size > 0) {
      // Recover an unterminated prior tail before appending so a crashed write never corrupts this record.
      if (recoverUnterminatedTail(targetSeg.fullPath, targetSeg.size)) {
        const st = loadJournalState(stateDir);
        statePatch.unreadGapCount = (st.unreadGapCount || 0) + 1;
        statePatch.lastGapReason = 'recovered-unterminated-tail';
      }
    }

    appendFileSync(targetSeg.fullPath, line, { encoding: 'utf8', mode: 0o600 });
    if (process.platform !== 'win32') {
      try { chmodSync(targetSeg.fullPath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
    }
    if (Object.keys(statePatch).length > 0) {
      saveJournalState(stateDir, statePatch);
    }

    return { recorded: true, recordId: record.recordId, segment: targetSeg.name, record };
  }, { nowMs });
}

export function matchesTelemetryFilter(record, filter = {}) {
  const tsMs = Date.parse(record.ts);
  if (filter.sinceMs !== undefined && tsMs < filter.sinceMs) return false;
  if (filter.untilMs !== undefined && tsMs > filter.untilMs) return false;
  if (filter.kind && record.kind !== filter.kind) return false;
  if (filter.component && record.component !== filter.component) return false;
  if (filter.producer && record.producer !== filter.producer) return false;
  if (filter.severity && record.severity !== filter.severity) return false;
  if (filter.release && record.release?.revision !== filter.release && record.release?.suite !== filter.release) {
    return false;
  }
  if (filter.track && record.release?.track !== filter.track) return false;
  if (filter.eventType && record.eventType !== filter.eventType) return false;
  if (filter.metricName && record.metricName !== filter.metricName) return false;
  if (filter.failureCode && record.failureCode !== filter.failureCode) return false;
  return true;
}

export function normalizeQueryFilter(raw = {}) {
  const out = {};
  if (raw.since) {
    const ms = Date.parse(raw.since);
    if (!Number.isFinite(ms)) throw new Error(`Invalid since timestamp: ${raw.since}`);
    out.sinceMs = ms;
  }
  if (raw.until) {
    const ms = Date.parse(raw.until);
    if (!Number.isFinite(ms)) throw new Error(`Invalid until timestamp: ${raw.until}`);
    out.untilMs = ms;
  }
  for (const k of ['kind', 'component', 'producer', 'severity', 'release', 'track', 'eventType', 'metricName', 'failureCode']) {
    if (raw[k]) out[k] = String(raw[k]);
  }
  out.limit = Number.isInteger(raw.limit) && raw.limit > 0 ? Math.min(raw.limit, 10_000) : 500;
  return out;
}

/**
 * Maintain at most `limit` newest records in a binary min-heap keyed by ascending `ts`
 * so `windowArr[0]` is always the oldest retained record (O(log limit) per update).
 */
export function pushBoundedRecordWindow(windowArr, rec, limit) {
  if (windowArr.length < limit) {
    let idx = windowArr.length;
    windowArr.push(rec);
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      if (windowArr[parent].ts <= windowArr[idx].ts) break;
      const tmp = windowArr[parent];
      windowArr[parent] = windowArr[idx];
      windowArr[idx] = tmp;
      idx = parent;
    }
    return;
  }
  if (rec.ts <= windowArr[0].ts) return;
  windowArr[0] = rec;
  let idx = 0;
  const len = windowArr.length;
  while (true) {
    const left = (idx << 1) + 1;
    const right = left + 1;
    let smallest = idx;
    if (left < len && windowArr[left].ts < windowArr[smallest].ts) smallest = left;
    if (right < len && windowArr[right].ts < windowArr[smallest].ts) smallest = right;
    if (smallest === idx) break;
    const tmp = windowArr[idx];
    windowArr[idx] = windowArr[smallest];
    windowArr[smallest] = tmp;
    idx = smallest;
  }
}

export function queryLocalTelemetry(rawFilter = {}, {
  stateDir = defaultTelemetryStateDir(),
  nowMs = Date.now(),
  maxSeenIds = 100_000,
} = {}) {
  const filter = normalizeQueryFilter(rawFilter);
  // Enforce age retention across ALL segments even on idle low-volume devices before serving queries.
  const cfg = loadTelemetryConfig(stateDir);
  const initialSegs = listLocalSegments(stateDir);
  const cutoffMs = nowMs - cfg.localRetentionDays * 86_400_000;
  if (hasAnyExpiredSegment(initialSegs, cutoffMs)) {
    pruneLocalJournal(stateDir, { nowMs, ageOnly: true });
  }
  const identity = existsSync(writerIdentityPath(stateDir))
    ? readVersionedState(writerIdentityPath(stateDir), { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'writer-identity' })
    : null;
  const segments = listLocalSegments(stateDir);
  const state = loadJournalState(stateDir);
  const seenHashes = new Set();
  const MAX_SEEN_HASHES = Math.max(1, Number.isInteger(maxSeenIds) ? maxSeenIds : 100_000);
  const MAX_GAPS = 500;
  const records = [];
  const gaps = [];
  let availableFrom = null;
  let availableTo = null;
  let totalRead = 0;
  let matchedCount = 0;
  let scanIncomplete = false;

  outer: for (const seg of segments) {
    let text;
    try {
      text = readFileSync(seg.fullPath, 'utf8');
    } catch (err) {
      if (gaps.length < MAX_GAPS) gaps.push({ segment: seg.name, reason: 'read-error', code: err?.code || 'EIO' });
      continue;
    }
    const lines = text.split(/\r?\n/u);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      const parsed = parseStoredTelemetryRecord(line);
      if (!parsed.ok) {
        if (gaps.length < MAX_GAPS) gaps.push({ segment: seg.name, line: i + 1, reason: parsed.reason, error: parsed.error });
        continue;
      }
      const rec = parsed.record;
      totalRead++;
      if (!availableFrom || rec.ts < availableFrom) availableFrom = rec.ts;
      if (!availableTo || rec.ts > availableTo) availableTo = rec.ts;
      const h = hashRecordId(rec.recordId);
      if (seenHashes.has(h)) continue;
      if (seenHashes.size >= MAX_SEEN_HASHES) {
        scanIncomplete = true;
        gaps.push({
          segment: seg.name,
          line: i + 1,
          reason: 'replay-dedup-cap-reached',
          maxTrackedIds: MAX_SEEN_HASHES,
        });
        break outer;
      }
      seenHashes.add(h);
      if (matchesTelemetryFilter(rec, filter)) {
        matchedCount++;
        pushBoundedRecordWindow(records, rec, filter.limit);
      }
    }
  }

  records.sort((a, b) => a.ts.localeCompare(b.ts));
  const truncated = matchedCount > filter.limit || scanIncomplete;

  const writerId = identity?.writerId || null;
  const droppedCount = state.droppedCount || 0;
  const evictedSegments = state.evictedSegments || 0;
  return {
    source: 'local',
    writerId,
    segmentCount: segments.length,
    totalBytes: segments.reduce((sum, s) => sum + s.size, 0),
    totalRead,
    matchedCount,
    truncated,
    scanIncomplete,
    availableFrom,
    availableTo,
    droppedCount,
    evictedSegments,
    lossByWriter: writerId ? { [writerId]: { droppedCount, evictedSegments } } : {},
    gaps,
    records,
  };
}
