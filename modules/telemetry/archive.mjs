import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync,
  readSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { assertValidMachineId } from '../gantry/maintenance.mjs';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import {
  acquireExclusiveLock, defaultTelemetryStateDir, ensureWriterIdentity, isProcessAlive,
  listLocalSegments, loadJournalState, loadTelemetryConfig, matchesTelemetryFilter, normalizeQueryFilter,
  pruneLocalJournal, pushBoundedRecordWindow,
} from './journal.mjs';
import { parseStoredTelemetryRecord, TELEMETRY_SCHEMA_VERSION } from './schema.mjs';
import { createZipBuffer, readZipBuffer } from './zip.mjs';

// Archive filename carries UTC timestamp, monotonic sequence, writerId, and non-reusable random nonce.
// Legacy names without the trailing nonce remain readable and prunable.
const ARCHIVE_FILE_RE = /^(\d{8}T\d{6}Z)-(\d{6})-([A-Za-z0-9_-]{4,24})(?:-([0-9a-f]{8}))?\.zip$/u;
const SAFE_WRITER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/u;
const STAGING_RE = /^\.staging\.([A-Za-z0-9._-]+)\.(\d+)\.[0-9a-f]+\.tmp$/u;
export const DEFAULT_MAX_SEAL_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB uncompressed per ZIP chunk (<< 16 MiB RAM & 32 MiB reader cap)
const MAX_SINGLE_RECORD_LINE_BYTES = 64 * 1024; // 64 KiB cap for a single complete NDJSON line

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function formatUtcCompact(ms) {
  const d = new Date(ms);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}T${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
}

function archiveStatePath(stateDir) {
  return join(stateDir, 'archive-state.json');
}

export function archiveStreamKey(syncRoot, machineId, writerId) {
  return `${resolve(syncRoot)}|${assertValidMachineId(machineId)}|${writerId}`;
}

export function loadArchiveState(stateDir) {
  const p = archiveStatePath(stateDir);
  if (!existsSync(p)) {
    return {
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      streams: {},
      lastSealedAt: null,
      lastArchiveName: null,
    };
  }
  const loaded = readVersionedState(p, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'archive-state' });
  const streams = loaded.streams && typeof loaded.streams === 'object' && !Array.isArray(loaded.streams)
    ? loaded.streams
    : {};
  return { ...loaded, streams };
}

/**
 * Updates the known stream checkpoint while preserving unknown N+1 fields on BOTH the outer
 * state document and the stream object, replacing only `sealedOffsets` wholesale so evicted keys stay pruned.
 */
function saveStreamCheckpoint(stateDir, streamKey, checkpoint, { lastSealedAt, lastArchiveName } = {}) {
  const release = acquireExclusiveLock(join(stateDir, '.archive-state.lock'), { scope: 'archive-state' });
  try {
    const p = archiveStatePath(stateDir);
    const existing = loadArchiveState(stateDir);
    const prevStream = existing.streams[streamKey] && typeof existing.streams[streamKey] === 'object' && !Array.isArray(existing.streams[streamKey])
      ? existing.streams[streamKey]
      : {};
    const mergedStream = {
      ...prevStream,
      ...checkpoint,
      sealedOffsets: { ...(checkpoint.sealedOffsets || {}) },
    };
    const nextDoc = {
      ...existing,
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      streams: { ...existing.streams, [streamKey]: mergedStream },
      ...(lastSealedAt !== undefined ? { lastSealedAt } : {}),
      ...(lastArchiveName !== undefined ? { lastArchiveName } : {}),
    };
    writeVersionedStateAtomic(p, nextDoc, {
      supportedVersion: TELEMETRY_SCHEMA_VERSION,
      label: 'archive-state',
    });
    return nextDoc;
  } finally {
    release();
  }
}

export function writerStreamDir(syncRoot, machineId, writerId) {
  const safeMachine = assertValidMachineId(machineId);
  if (!SAFE_WRITER_ID_RE.test(writerId)) {
    throw new Error(`Invalid writerId: ${String(writerId)}`);
  }
  return join(syncRoot, 'telemetry', safeMachine, writerId);
}

function acquireSealLock(streamDir, writerId, nowMs) {
  const lockPath = join(streamDir, `.seal.${writerId}.lock`);
  return acquireExclusiveLock(lockPath, { scope: 'seal', writerId }, { nowMs, maxAttempts: 10, retryBaseMs: 20 });
}

function publishNoClobber(tmpPath, destPath) {
  if (existsSync(destPath)) {
    throw new Error(`Refusing to overwrite existing immutable archive: ${destPath}`);
  }
  if (process.platform !== 'win32') {
    // POSIX hard-link + unlink fails atomically with EEXIST if destPath already exists.
    linkSync(tmpPath, destPath);
    unlinkSync(tmpPath);
    return;
  }
  renameSync(tmpPath, destPath);
}

function listOwnedArchives(streamDir) {
  if (!existsSync(streamDir)) return [];
  const items = [];
  for (const name of readdirSync(streamDir)) {
    const m = ARCHIVE_FILE_RE.exec(name);
    if (!m) continue;
    const fullPath = join(streamDir, name);
    try {
      const st = statSync(fullPath);
      if (!st.isFile()) continue;
      items.push({
        name,
        fullPath,
        stamp: m[1],
        seq: Number(m[2]),
        size: st.size,
        mtimeMs: st.mtimeMs,
      });
    } catch { /* Ignore vanished file. */ }
  }
  items.sort((a, b) => (a.seq === b.seq ? a.name.localeCompare(b.name) : a.seq - b.seq));
  return items;
}

/**
 * Reclaims abandoned staging `.tmp` files owned by this writer ONLY when their owning PID is confirmed dead
 * (never deleting a live owner's staging file based solely on age) and counts active staging bytes toward the budget.
 */
function reclaimOwnedStagingFiles(streamDir, writerId, { excludeName = null } = {}) {
  if (!existsSync(streamDir)) return { reclaimedCount: 0, reclaimedBytes: 0, activeStagingBytes: 0 };
  let reclaimedCount = 0;
  let reclaimedBytes = 0;
  let activeStagingBytes = 0;

  for (const name of readdirSync(streamDir)) {
    if (name === excludeName) continue;
    const m = STAGING_RE.exec(name);
    if (!m || m[1] !== writerId) continue;
    const pid = Number(m[2]);
    const fullPath = join(streamDir, name);
    try {
      const st = statSync(fullPath);
      if (!st.isFile()) continue;
      if (pid !== process.pid && !isProcessAlive(pid)) {
        rmSync(fullPath, { force: true });
        reclaimedCount++;
        reclaimedBytes += st.size;
      } else {
        activeStagingBytes += st.size;
      }
    } catch { /* Ignore vanished staging file. */ }
  }
  return { reclaimedCount, reclaimedBytes, activeStagingBytes };
}

/**
 * Prunes ONLY this writer's own immutable archive directory under age (90d) and byte (512 MiB) budgets,
 * reclaiming dead-owner staging files and optionally reserving `reserveBytes` before sealing a new ZIP.
 */
export function pruneOwnedArchiveStream({
  syncRoot,
  machineId,
  writerId,
  retentionDays,
  budgetBytes,
  reserveBytes = 0,
  nowMs = Date.now(),
  excludeStagingName = null,
}) {
  const dir = writerStreamDir(syncRoot, machineId, writerId);
  const staging = reclaimOwnedStagingFiles(dir, writerId, { excludeName: excludeStagingName });
  const items = listOwnedArchives(dir);
  const cutoffMs = nowMs - retentionDays * 86_400_000;
  let totalBytes = items.reduce((sum, i) => sum + i.size, 0) + staging.activeStagingBytes;
  let removed = 0;
  const remaining = [];

  for (const item of items) {
    if (item.mtimeMs < cutoffMs) {
      try {
        rmSync(item.fullPath, { force: true });
        totalBytes -= item.size;
        removed++;
      } catch {
        remaining.push(item);
      }
    } else {
      remaining.push(item);
    }
  }

  const targetMax = Math.max(0, budgetBytes - reserveBytes);
  let idx = 0;
  while (totalBytes > targetMax && idx < remaining.length) {
    const item = remaining[idx++];
    try {
      rmSync(item.fullPath, { force: true });
      totalBytes -= item.size;
      removed++;
    } catch { /* Continue checking older archives. */ }
  }

  return {
    removed,
    reclaimedStaging: staging.reclaimedCount,
    remainingCount: remaining.length - idx,
    totalBytes,
  };
}

function readBoundedSegmentSlice(filePath, startOff, maxBytes) {
  const fd = openSync(filePath, 'r');
  try {
    const st = statSync(filePath);
    const effectiveStart = startOff > st.size ? 0 : startOff;
    if (effectiveStart >= st.size) return { buf: Buffer.alloc(0), startOff: effectiveStart, eof: true };
    const toRead = Math.min(maxBytes, st.size - effectiveStart);
    const buf = Buffer.allocUnsafe(toRead);
    const bytesRead = readSync(fd, buf, 0, toRead, effectiveStart);
    return {
      buf: buf.subarray(0, bytesRead),
      startOff: effectiveStart,
      eof: effectiveStart + bytesRead >= st.size,
    };
  } finally {
    closeSync(fd);
  }
}

/**
 * Seals unsealed sanitized records from the local NDJSON journal into one or more bounded,
 * immutable, non-reusable compressed ZIPs under `<syncRoot>/telemetry/<machineId>/<writerId>/`.
 * Checkpoints are scoped per `(syncRoot, machineId, writerId)` and committed after each published chunk.
 */
export function sealTelemetryArchive({
  stateDir = defaultTelemetryStateDir(),
  syncRoot = null,
  machineId,
  nowMs = Date.now(),
  maxChunkBytes = DEFAULT_MAX_SEAL_CHUNK_BYTES,
  maxChunksPerCall = 16,
} = {}) {
  const cfg = loadTelemetryConfig(stateDir);
  if (!cfg.enabled) {
    return { sealed: false, reason: 'telemetry-disabled', archives: [] };
  }
  const effectiveSyncRoot = syncRoot || cfg.syncRoot;
  if (!effectiveSyncRoot) {
    throw new Error('syncRoot is required to seal portable telemetry archives');
  }

  const safeMachine = assertValidMachineId(machineId);
  const identity = ensureWriterIdentity(stateDir, { nowMs });
  const streamDir = writerStreamDir(effectiveSyncRoot, safeMachine, identity.writerId);
  mkdirSync(streamDir, { recursive: true, mode: 0o700 });

  const releaseLock = acquireSealLock(streamDir, identity.writerId, nowMs);
  try {
    // Enforce local age retention BEFORE reading counters and enumerating segments so idle seals never export expired files.
    pruneLocalJournal(stateDir, { nowMs, ageOnly: true });

    const streamKey = archiveStreamKey(effectiveSyncRoot, safeMachine, identity.writerId);
    const archState = loadArchiveState(stateDir);
    const prevStream = archState.streams[streamKey] || { nextSeq: 1, sealedOffsets: {} };
    const journalState = loadJournalState(stateDir);
    const segments = listLocalSegments(stateDir);

    // Reclaim expired archives and dead-owner staging files BEFORE sealing new chunks.
    let latestPruned = pruneOwnedArchiveStream({
      syncRoot: effectiveSyncRoot,
      machineId: safeMachine,
      writerId: identity.writerId,
      retentionDays: cfg.archiveRetentionDays,
      budgetBytes: cfg.archiveBudgetBytes,
      nowMs,
    });

    const activeNames = new Set(segments.map(s => s.name));
    const currentOffsets = {};
    let staleKeysRemoved = false;
    for (const [name, off] of Object.entries(prevStream.sealedOffsets || {})) {
      if (activeNames.has(name)) currentOffsets[name] = off;
      else staleKeysRemoved = true;
    }

    let nextSeq = Number.isInteger(prevStream.nextSeq) && prevStream.nextSeq >= 1 ? prevStream.nextSeq : 1;
    let lastPublishedDropped = Number.isInteger(prevStream.lastPublishedDroppedCount) ? prevStream.lastPublishedDroppedCount : 0;
    let lastPublishedEvicted = Number.isInteger(prevStream.lastPublishedEvictedSegments) ? prevStream.lastPublishedEvictedSegments : 0;
    const currentDropped = journalState.droppedCount || 0;
    const currentEvicted = journalState.evictedSegments || 0;

    const published = [];
    const chunkCap = Math.max(4096, Math.min(maxChunkBytes, 16 * 1024 * 1024));
    let budgetBlocked = false;

    for (let chunkNum = 0; chunkNum < maxChunksPerCall; chunkNum++) {
      const collectedLines = [];
      const gapMap = new Map();
      const addGap = (entry) => {
        const key = `${entry.segment || ''}|${entry.reason}|${entry.code || ''}`;
        const prev = gapMap.get(key);
        if (prev) prev.count++;
        else gapMap.set(key, { ...entry, count: 1 });
      };
      const seenIds = new Set();
      const nextOffsets = { ...currentOffsets };
      let chunkBytes = 0;
      let minTs = null;
      let maxTs = null;

      for (const seg of segments) {
        if (chunkBytes >= chunkCap) break;
        const prevOff = Number.isInteger(currentOffsets[seg.name]) && currentOffsets[seg.name] >= 0
          ? currentOffsets[seg.name] : 0;

        // Allow at least MAX_SINGLE_RECORD_LINE_BYTES when starting a fresh chunk so valid large events never stall.
        const readBudget = chunkBytes === 0 ? Math.max(chunkCap, MAX_SINGLE_RECORD_LINE_BYTES) : (chunkCap - chunkBytes);
        let sliceRes;
        try {
          sliceRes = readBoundedSegmentSlice(seg.fullPath, prevOff, readBudget);
        } catch (err) {
          addGap({ segment: seg.name, reason: 'read-error', code: err?.code || 'EIO' });
          continue;
        }
        if (sliceRes.buf.length === 0) continue;

        let lastNl = sliceRes.buf.lastIndexOf(0x0a);
        if (lastNl === -1) {
          if (chunkBytes === 0 && !sliceRes.eof && sliceRes.buf.length >= MAX_SINGLE_RECORD_LINE_BYTES) {
            nextOffsets[seg.name] = sliceRes.startOff + sliceRes.buf.length;
            addGap({ segment: seg.name, reason: 'oversized-line-exceeds-bound' });
          }
          continue;
        }
        if (lastNl + 1 > chunkCap && chunkBytes === 0) {
          const firstNl = sliceRes.buf.indexOf(0x0a);
          if (firstNl !== -1 && firstNl + 1 <= MAX_SINGLE_RECORD_LINE_BYTES) {
            lastNl = firstNl;
          }
        }

        const completeChunk = sliceRes.buf.subarray(0, lastNl + 1);
        const text = completeChunk.toString('utf8');
        const lines = text.split(/\r?\n/u);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line) continue;
          const parsed = parseStoredTelemetryRecord(line);
          if (!parsed.ok) {
            addGap({ segment: seg.name, reason: parsed.reason });
            continue;
          }
          const rec = parsed.record;
          if (seenIds.has(rec.recordId)) continue;
          seenIds.add(rec.recordId);
          if (!minTs || rec.ts < minTs) minTs = rec.ts;
          if (!maxTs || rec.ts > maxTs) maxTs = rec.ts;
          collectedLines.push(JSON.stringify(rec));
        }

        nextOffsets[seg.name] = sliceRes.startOff + lastNl + 1;
        chunkBytes += completeChunk.length;
      }

      const gaps = [...gapMap.values()];
      const lossCountersChanged = (currentDropped > lastPublishedDropped) || (currentEvicted > lastPublishedEvicted);
      if (collectedLines.length === 0 && gaps.length === 0 && !lossCountersChanged) {
        break;
      }

      // Publish normal record archive, gap-only archive, or loss-metadata-only archive BEFORE advancing offsets.
      const stamp = formatUtcCompact(nowMs);
      const nonce = randomBytes(4).toString('hex');
      const archiveName = `${stamp}-${String(nextSeq).padStart(6, '0')}-${identity.writerId}-${nonce}.zip`;
      const archivePath = join(streamDir, archiveName);

      const recordsBytes = collectedLines.length > 0
        ? Buffer.from(`${collectedLines.join('\n')}\n`, 'utf8')
        : Buffer.alloc(0);
      const manifest = {
        schemaVersion: TELEMETRY_SCHEMA_VERSION,
        archiveId: `${safeMachine}/${identity.writerId}/${archiveName}`,
        machineId: safeMachine,
        writerId: identity.writerId,
        installationId: identity.installationId,
        createdAt: new Date(nowMs).toISOString(),
        recordCount: collectedLines.length,
        gapOnly: collectedLines.length === 0 && (gaps.length > 0 || lossCountersChanged),
        minTs,
        maxTs,
        recordsSha256: sha256Hex(recordsBytes),
        droppedCount: currentDropped,
        evictedSegments: currentEvicted,
        gaps,
      };
      const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

      const zipBuf = createZipBuffer([
        { name: 'manifest.json', data: manifestBytes },
        { name: 'records.ndjson', data: recordsBytes },
      ], { mtime: new Date(nowMs) });

      // Reject oversized chunks BEFORE pruning retained archives so existing history is never deleted for an unpublishable ZIP.
      if (zipBuf.length * 2 > cfg.archiveBudgetBytes) {
        budgetBlocked = true;
        break;
      }

      // Reserve archive budget BEFORE staging and publication; never advance offsets if the chunk cannot fit.
      latestPruned = pruneOwnedArchiveStream({
        syncRoot: effectiveSyncRoot,
        machineId: safeMachine,
        writerId: identity.writerId,
        retentionDays: cfg.archiveRetentionDays,
        budgetBytes: cfg.archiveBudgetBytes,
        reserveBytes: zipBuf.length * 2, // Reserve space for staging + published file.
        nowMs,
      });
      if (latestPruned.totalBytes + zipBuf.length > cfg.archiveBudgetBytes) {
        budgetBlocked = true;
        break;
      }

      const stagingName = `.staging.${identity.writerId}.${process.pid}.${nonce}.tmp`;
      const tmpPath = join(streamDir, stagingName);
      try {
        writeFileSync(tmpPath, zipBuf, { mode: 0o600, flag: 'wx' });
        if (process.platform !== 'win32') {
          try { chmodSync(tmpPath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
        }
        publishNoClobber(tmpPath, archivePath);
      } catch (err) {
        try { rmSync(tmpPath, { force: true }); } catch { /* Best-effort temp cleanup. */ }
        throw err;
      }

      nextSeq++;
      lastPublishedDropped = currentDropped;
      lastPublishedEvicted = currentEvicted;
      Object.keys(currentOffsets).forEach(k => delete currentOffsets[k]);
      Object.assign(currentOffsets, nextOffsets);
      staleKeysRemoved = false;

      saveStreamCheckpoint(stateDir, streamKey, {
        nextSeq,
        sealedOffsets: { ...currentOffsets },
        lastPublishedDroppedCount: lastPublishedDropped,
        lastPublishedEvictedSegments: lastPublishedEvicted,
        lastSealedAt: manifest.createdAt,
        lastArchiveName: archiveName,
      }, { lastSealedAt: manifest.createdAt, lastArchiveName: archiveName });

      published.push({
        archiveName,
        archivePath,
        archiveBytes: zipBuf.length,
        uncompressedRecordBytes: recordsBytes.length,
        recordCount: collectedLines.length,
        gapOnly: manifest.gapOnly,
        manifest,
      });

      // Avoid infinite loop if only non-advancing read errors occurred.
      if (chunkBytes === 0) break;
    }

    if (staleKeysRemoved) {
      saveStreamCheckpoint(stateDir, streamKey, {
        nextSeq,
        sealedOffsets: { ...currentOffsets },
        lastPublishedDroppedCount: lastPublishedDropped,
        lastPublishedEvictedSegments: lastPublishedEvicted,
        lastSealedAt: prevStream.lastSealedAt || null,
        lastArchiveName: prevStream.lastArchiveName || null,
      });
    }

    if (published.length === 0) {
      return {
        sealed: false,
        reason: budgetBlocked ? 'archive-budget-exhausted' : 'nothing-new',
        archives: [],
        pruned: latestPruned,
      };
    }

    const last = published[published.length - 1];
    return {
      sealed: true,
      budgetBlocked,
      chunkCount: published.length,
      archiveName: last.archiveName,
      archivePath: last.archivePath,
      archiveBytes: published.reduce((s, a) => s + a.archiveBytes, 0),
      uncompressedRecordBytes: published.reduce((s, a) => s + a.uncompressedRecordBytes, 0),
      recordCount: published.reduce((s, a) => s + a.recordCount, 0),
      manifest: last.manifest,
      archives: published,
      pruned: latestPruned,
    };
  } finally {
    releaseLock();
  }
}

const SAFE_GAP_REASON_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const SAFE_GAP_SEGMENT_RE = /^seg-\d{8}(?:-[rf])?-\d+\.ndjson$/u;
const SAFE_GAP_CODE_RE = /^[A-Z0-9_]{1,32}$/u;

function sanitizeManifestGap(rawGap, archiveRef, writerId) {
  if (!rawGap || typeof rawGap !== 'object' || Array.isArray(rawGap)) {
    return { archive: archiveRef, writerId, reason: 'invalid-manifest-gap' };
  }
  const out = {
    archive: archiveRef,
    writerId,
    reason: typeof rawGap.reason === 'string' && SAFE_GAP_REASON_RE.test(rawGap.reason)
      ? rawGap.reason
      : 'invalid-manifest-gap',
  };
  if (typeof rawGap.segment === 'string' && SAFE_GAP_SEGMENT_RE.test(rawGap.segment)) out.segment = rawGap.segment;
  if (Number.isInteger(rawGap.line) && rawGap.line > 0) out.line = rawGap.line;
  if (Number.isInteger(rawGap.count) && rawGap.count > 0) out.count = rawGap.count;
  if (typeof rawGap.code === 'string' && SAFE_GAP_CODE_RE.test(rawGap.code)) out.code = rawGap.code;
  if (Number.isInteger(rawGap.schemaVersion) && rawGap.schemaVersion > 0) out.schemaVersion = rawGap.schemaVersion;
  return out;
}

/**
 * Read-only on-demand query across verified portable ZIP archives under `<syncRoot>/telemetry/`.
 * Verifies ZIP CRC-32, manifest shape/schemaVersion, SHA-256 integrity, and decompression bounds.
 * Surfaces archive manifest gaps and de-duplicated cumulative loss counters without modifying archives.
 */
export function queryArchiveTelemetry(rawFilter = {}, {
  syncRoot,
  machineId = null,
  writerId = null,
  maxArchiveBytes = 32 * 1024 * 1024,
  maxSeenIds = 100_000,
} = {}) {
  if (!syncRoot) throw new Error('syncRoot is required to query telemetry archives');
  const filter = normalizeQueryFilter(rawFilter);
  const telemetryRoot = join(syncRoot, 'telemetry');

  if (!existsSync(telemetryRoot)) {
    return {
      source: 'archive',
      archiveCount: 0,
      verifiedCount: 0,
      matchedCount: 0,
      truncated: false,
      scanIncomplete: false,
      availableFrom: null,
      availableTo: null,
      droppedCount: 0,
      evictedSegments: 0,
      lossByWriter: {},
      gaps: [],
      records: [],
    };
  }

  if (writerId !== null && writerId !== undefined && !SAFE_WRITER_ID_RE.test(String(writerId))) {
    throw new Error(`Invalid writerId filter: ${String(writerId)}`);
  }

  const machineDirs = machineId
    ? [assertValidMachineId(machineId)]
    : readdirSync(telemetryRoot, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name).sort();

  const seenHashes = new Set();
  const MAX_SEEN_HASHES = Math.max(1, Number.isInteger(maxSeenIds) ? maxSeenIds : 100_000);
  const MAX_GAPS = 500;
  const records = [];
  const gaps = [];
  const maxLossByWriter = new Map();
  let archiveCount = 0;
  let verifiedCount = 0;
  let matchedCount = 0;
  let availableFrom = null;
  let availableTo = null;
  let scanIncomplete = false;

  outerArchive: for (const mId of machineDirs) {
    const mDir = join(telemetryRoot, mId);
    if (!existsSync(mDir)) continue;
    const writers = writerId
      ? [String(writerId)]
      : readdirSync(mDir, { withFileTypes: true })
        .filter(d => d.isDirectory() && SAFE_WRITER_ID_RE.test(d.name))
        .map(d => d.name)
        .sort();

    for (const wId of writers) {
      const wDir = join(mDir, wId);
      if (!existsSync(wDir)) continue;
      for (const name of readdirSync(wDir).sort()) {
        if (name.endsWith('.lock')) continue;
        if (name.startsWith('.') || name.endsWith('.tmp')) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'incomplete-temp-file' });
          continue;
        }
        if (!name.endsWith('.zip')) continue;
        archiveCount++;
        const archiveRef = `${mId}/${wId}/${name}`;
        const fullPath = join(wDir, name);
        let zipBytes;
        try {
          const st = statSync(fullPath);
          if (!st.isFile()) continue;
          if (st.size > maxArchiveBytes) {
            gaps.push({ archive: archiveRef, reason: 'archive-exceeds-byte-bound', bytes: st.size });
            continue;
          }
          zipBytes = readFileSync(fullPath);
        } catch (err) {
          gaps.push({ archive: archiveRef, reason: 'read-error', code: err?.code || 'EIO' });
          continue;
        }

        let entries;
        try {
          entries = readZipBuffer(zipBytes, { maxEntries: 8, maxTotalUncompressedBytes: maxArchiveBytes });
        } catch {
          gaps.push({ archive: archiveRef, reason: 'corrupt-zip' });
          continue;
        }

        const manifestBuf = entries.get('manifest.json');
        const recordsBuf = entries.get('records.ndjson');
        if (!manifestBuf || !recordsBuf) {
          gaps.push({ archive: archiveRef, reason: 'missing-manifest-or-records' });
          continue;
        }

        let manifest;
        try {
          manifest = JSON.parse(manifestBuf.toString('utf8'));
        } catch {
          gaps.push({ archive: archiveRef, reason: 'invalid-manifest-json' });
          continue;
        }

        if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
          gaps.push({ archive: archiveRef, reason: 'invalid-manifest-shape' });
          continue;
        }

        const mVer = manifest.schemaVersion ?? 1;
        if (!Number.isInteger(mVer) || mVer < 1 || mVer > TELEMETRY_SCHEMA_VERSION) {
          gaps.push({
            archive: archiveRef,
            reason: 'unsupported-manifest-schema',
            ...(Number.isInteger(mVer) && mVer > 0 ? { schemaVersion: mVer } : {}),
          });
          continue;
        }
        if (typeof manifest.recordsSha256 !== 'string' || sha256Hex(recordsBuf) !== manifest.recordsSha256) {
          gaps.push({ archive: archiveRef, reason: 'records-sha256-mismatch' });
          continue;
        }

        verifiedCount++;

        // Surface allowlisted, typed manifest seal-time gaps (never copying arbitrary untrusted fields)
        // and aggregate per-writer cumulative loss counters without double-counting.
        if (Array.isArray(manifest.gaps)) {
          for (const g of manifest.gaps) {
            if (gaps.length < MAX_GAPS) {
              gaps.push(sanitizeManifestGap(g, archiveRef, wId));
            }
          }
        }
        const writerKey = wId;
        const prevLoss = maxLossByWriter.get(writerKey) || { droppedCount: 0, evictedSegments: 0 };
        maxLossByWriter.set(writerKey, {
          droppedCount: Math.max(prevLoss.droppedCount, Number.isInteger(manifest.droppedCount) ? manifest.droppedCount : 0),
          evictedSegments: Math.max(prevLoss.evictedSegments, Number.isInteger(manifest.evictedSegments) ? manifest.evictedSegments : 0),
        });

        const lines = recordsBuf.toString('utf8').split(/\r?\n/u);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line) continue;
          const parsed = parseStoredTelemetryRecord(line);
          if (!parsed.ok) {
            if (gaps.length < MAX_GAPS) {
              gaps.push({ archive: archiveRef, line: i + 1, reason: parsed.reason, error: parsed.error });
            }
            continue;
          }
          const rec = parsed.record;
          if (!availableFrom || rec.ts < availableFrom) availableFrom = rec.ts;
          if (!availableTo || rec.ts > availableTo) availableTo = rec.ts;
          const idHash = createHash('sha256').update(rec.recordId).digest('hex').slice(0, 16);
          if (seenHashes.has(idHash)) continue;
          if (seenHashes.size >= MAX_SEEN_HASHES) {
            scanIncomplete = true;
            gaps.push({
              archive: archiveRef,
              line: i + 1,
              reason: 'replay-dedup-cap-reached',
              maxTrackedIds: MAX_SEEN_HASHES,
            });
            break outerArchive;
          }
          seenHashes.add(idHash);
          if (matchesTelemetryFilter(rec, filter)) {
            matchedCount++;
            pushBoundedRecordWindow(records, rec, filter.limit);
          }
        }
      }
    }
  }

  let droppedCount = 0;
  let evictedSegments = 0;
  const lossByWriter = {};
  for (const [wKey, loss] of maxLossByWriter.entries()) {
    lossByWriter[wKey] = loss;
    droppedCount += loss.droppedCount;
    evictedSegments += loss.evictedSegments;
  }

  records.sort((a, b) => a.ts.localeCompare(b.ts));
  const truncated = matchedCount > filter.limit || scanIncomplete;

  return {
    source: 'archive',
    archiveCount,
    verifiedCount,
    matchedCount,
    truncated,
    scanIncomplete,
    availableFrom,
    availableTo,
    droppedCount,
    evictedSegments,
    lossByWriter,
    gaps,
    records,
  };
}
