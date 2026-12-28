import { createHash } from 'node:crypto';
import {
  chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { assertValidMachineId } from '../gantry/maintenance.mjs';
import { mergeVersionedState, readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import {
  defaultTelemetryStateDir, ensureWriterIdentity, listLocalSegments, loadJournalState, loadTelemetryConfig,
  matchesTelemetryFilter, normalizeQueryFilter,
} from './journal.mjs';
import { parseStoredTelemetryRecord, TELEMETRY_SCHEMA_VERSION } from './schema.mjs';
import { createZipBuffer, readZipBuffer } from './zip.mjs';

const ARCHIVE_FILE_RE = /^(\d{8}T\d{6}Z)-(\d{6})-([A-Za-z0-9_-]{4,24})\.zip$/u;
const SAFE_WRITER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/u;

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

export function loadArchiveState(stateDir) {
  const p = archiveStatePath(stateDir);
  if (!existsSync(p)) {
    return {
      schemaVersion: TELEMETRY_SCHEMA_VERSION,
      nextSeq: 1,
      sealedOffsets: {}, // segmentName -> byte offset already sealed into an immutable ZIP
      lastSealedAt: null,
      lastArchiveName: null,
    };
  }
  return readVersionedState(p, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'archive-state' });
}

function saveArchiveState(stateDir, patch) {
  const p = archiveStatePath(stateDir);
  const existing = loadArchiveState(stateDir);
  const merged = mergeVersionedState(existing, patch, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'archive-state',
  });
  writeVersionedStateAtomic(p, merged, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'archive-state',
  });
  return merged;
}

export function writerStreamDir(syncRoot, machineId, writerId) {
  const safeMachine = assertValidMachineId(machineId);
  if (!SAFE_WRITER_ID_RE.test(writerId)) {
    throw new Error(`Invalid writerId: ${String(writerId)}`);
  }
  return join(syncRoot, 'telemetry', safeMachine, writerId);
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
 * Prunes ONLY this writer's own immutable archive directory under age (90d) and byte (512 MiB) budgets.
 * Never modifies existing archives and never touches other writers' directories.
 */
export function pruneOwnedArchiveStream({
  syncRoot,
  machineId,
  writerId,
  retentionDays,
  budgetBytes,
  nowMs = Date.now(),
}) {
  const dir = writerStreamDir(syncRoot, machineId, writerId);
  const items = listOwnedArchives(dir);
  const cutoffMs = nowMs - retentionDays * 86_400_000;
  let totalBytes = items.reduce((sum, i) => sum + i.size, 0);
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

  let idx = 0;
  while (totalBytes > budgetBytes && idx < remaining.length) {
    const item = remaining[idx++];
    try {
      rmSync(item.fullPath, { force: true });
      totalBytes -= item.size;
      removed++;
    } catch { /* Continue checking older archives. */ }
  }

  return { removed, remainingCount: remaining.length - idx, totalBytes };
}

/**
 * Seals unsealed sanitized records from the local NDJSON journal into one immutable,
 * never-reused compressed ZIP under `<syncRoot>/telemetry/<machineId>/<writerId>/`.
 * Repeat-safe: returns `{ sealed: false, reason: 'nothing-new' }` when already caught up.
 */
export function sealTelemetryArchive({
  stateDir = defaultTelemetryStateDir(),
  syncRoot = null,
  machineId,
  nowMs = Date.now(),
} = {}) {
  const cfg = loadTelemetryConfig(stateDir);
  if (!cfg.enabled) {
    return { sealed: false, reason: 'telemetry-disabled' };
  }
  const effectiveSyncRoot = syncRoot || cfg.syncRoot;
  if (!effectiveSyncRoot) {
    throw new Error('syncRoot is required to seal portable telemetry archives');
  }

  const safeMachine = assertValidMachineId(machineId);
  const identity = ensureWriterIdentity(stateDir, { nowMs });
  const archState = loadArchiveState(stateDir);
  const journalState = loadJournalState(stateDir);
  const segments = listLocalSegments(stateDir);

  const prevOffsets = { ...(archState.sealedOffsets || {}) };
  // Drop stale offset pointers for evicted segments so state stays bounded.
  const activeNames = new Set(segments.map(s => s.name));
  for (const name of Object.keys(prevOffsets)) {
    if (!activeNames.has(name)) delete prevOffsets[name];
  }

  const collectedLines = [];
  const gaps = [];
  const seenIds = new Set();
  const nextOffsets = { ...prevOffsets };
  let minTs = null;
  let maxTs = null;

  for (const seg of segments) {
    const prevOff = Number.isInteger(prevOffsets[seg.name]) && prevOffsets[seg.name] >= 0 ? prevOffsets[seg.name] : 0;
    let rawBuf;
    try {
      rawBuf = readFileSync(seg.fullPath);
    } catch (err) {
      gaps.push({ segment: seg.name, reason: 'read-error', error: err.message });
      continue;
    }
    // Detect truncation/rotation cleanly rather than reusing stale offsets.
    const startOff = prevOff > rawBuf.length ? 0 : prevOff;
    if (startOff >= rawBuf.length) continue;

    // Only consume complete newline-terminated records so partial appends are never sealed.
    const slice = rawBuf.subarray(startOff);
    const lastNl = slice.lastIndexOf(0x0a);
    if (lastNl === -1) continue;
    const completeChunk = slice.subarray(0, lastNl + 1);
    const text = completeChunk.toString('utf8');
    const lines = text.split(/\r?\n/u);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      const parsed = parseStoredTelemetryRecord(line);
      if (!parsed.ok) {
        gaps.push({ segment: seg.name, reason: parsed.reason, error: parsed.error });
        continue;
      }
      const rec = parsed.record;
      if (seenIds.has(rec.recordId)) continue;
      seenIds.add(rec.recordId);
      if (!minTs || rec.ts < minTs) minTs = rec.ts;
      if (!maxTs || rec.ts > maxTs) maxTs = rec.ts;
      collectedLines.push(JSON.stringify(rec));
    }
    nextOffsets[seg.name] = startOff + lastNl + 1;
  }

  if (collectedLines.length === 0) {
    if (gaps.length > 0) saveArchiveState(stateDir, { sealedOffsets: nextOffsets });
    const pruned = pruneOwnedArchiveStream({
      syncRoot: effectiveSyncRoot,
      machineId: safeMachine,
      writerId: identity.writerId,
      retentionDays: cfg.archiveRetentionDays,
      budgetBytes: cfg.archiveBudgetBytes,
      nowMs,
    });
    return { sealed: false, reason: 'nothing-new', gaps, pruned };
  }

  const streamDir = writerStreamDir(effectiveSyncRoot, safeMachine, identity.writerId);
  mkdirSync(streamDir, { recursive: true, mode: 0o700 });

  const seq = Number.isInteger(archState.nextSeq) && archState.nextSeq >= 1 ? archState.nextSeq : 1;
  const stamp = formatUtcCompact(nowMs);
  const archiveName = `${stamp}-${String(seq).padStart(6, '0')}-${identity.writerId}.zip`;
  const archivePath = join(streamDir, archiveName);

  const recordsBytes = Buffer.from(`${collectedLines.join('\n')}\n`, 'utf8');
  const manifest = {
    schemaVersion: TELEMETRY_SCHEMA_VERSION,
    archiveId: `${safeMachine}/${identity.writerId}/${archiveName}`,
    machineId: safeMachine,
    writerId: identity.writerId,
    installationId: identity.installationId,
    createdAt: new Date(nowMs).toISOString(),
    recordCount: collectedLines.length,
    minTs,
    maxTs,
    recordsSha256: sha256Hex(recordsBytes),
    droppedCount: journalState.droppedCount || 0,
    evictedSegments: journalState.evictedSegments || 0,
    gaps,
  };
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  const zipBuf = createZipBuffer([
    { name: 'manifest.json', data: manifestBytes },
    { name: 'records.ndjson', data: recordsBytes },
  ], { mtime: new Date(nowMs) });

  // Publish atomically so sync clients never observe partial or mutable archives.
  const tmpPath = join(streamDir, `.${archiveName}.tmp.${process.pid}`);
  try {
    writeFileSync(tmpPath, zipBuf, { mode: 0o600, flag: 'wx' });
    if (process.platform !== 'win32') {
      try { chmodSync(tmpPath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
    }
    renameSync(tmpPath, archivePath);
  } catch (err) {
    try { rmSync(tmpPath, { force: true }); } catch { /* Best-effort temp cleanup. */ }
    throw err;
  }

  saveArchiveState(stateDir, {
    nextSeq: seq + 1,
    sealedOffsets: nextOffsets,
    lastSealedAt: manifest.createdAt,
    lastArchiveName: archiveName,
  });

  const pruned = pruneOwnedArchiveStream({
    syncRoot: effectiveSyncRoot,
    machineId: safeMachine,
    writerId: identity.writerId,
    retentionDays: cfg.archiveRetentionDays,
    budgetBytes: cfg.archiveBudgetBytes,
    nowMs,
  });

  return {
    sealed: true,
    archiveName,
    archivePath,
    archiveBytes: zipBuf.length,
    uncompressedRecordBytes: recordsBytes.length,
    recordCount: collectedLines.length,
    manifest,
    pruned,
  };
}

/**
 * Read-only on-demand query across verified portable ZIP archives under `<syncRoot>/telemetry/`.
 * Verifies ZIP CRC-32, manifest schemaVersion, SHA-256 integrity, and decompression bounds.
 * Ignores incomplete `.tmp` files and reports corrupt/unreadable archives as gaps (never modifies archives).
 */
export function queryArchiveTelemetry(rawFilter = {}, {
  syncRoot,
  machineId = null,
  writerId = null,
  maxArchiveBytes = 32 * 1024 * 1024,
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
      availableFrom: null,
      availableTo: null,
      gaps: [],
      records: [],
    };
  }

  const machineDirs = machineId
    ? [assertValidMachineId(machineId)]
    : readdirSync(telemetryRoot, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name).sort();

  const seenIds = new Set();
  const matched = [];
  const gaps = [];
  let archiveCount = 0;
  let verifiedCount = 0;
  let availableFrom = null;
  let availableTo = null;

  for (const mId of machineDirs) {
    const mDir = join(telemetryRoot, mId);
    if (!existsSync(mDir)) continue;
    const writers = writerId
      ? [writerId]
      : readdirSync(mDir, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name).sort();

    for (const wId of writers) {
      const wDir = join(mDir, wId);
      if (!existsSync(wDir)) continue;
      for (const name of readdirSync(wDir).sort()) {
        if (name.startsWith('.') || name.endsWith('.tmp')) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'incomplete-temp-file' });
          continue;
        }
        if (!name.endsWith('.zip')) continue;
        archiveCount++;
        const fullPath = join(wDir, name);
        let zipBytes;
        try {
          const st = statSync(fullPath);
          if (!st.isFile()) continue;
          if (st.size > maxArchiveBytes) {
            gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'archive-exceeds-byte-bound', bytes: st.size });
            continue;
          }
          zipBytes = readFileSync(fullPath);
        } catch (err) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'read-error', error: err.message });
          continue;
        }

        let entries;
        try {
          entries = readZipBuffer(zipBytes, { maxEntries: 8, maxTotalUncompressedBytes: maxArchiveBytes });
        } catch (err) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'corrupt-zip', error: err.message });
          continue;
        }

        const manifestBuf = entries.get('manifest.json');
        const recordsBuf = entries.get('records.ndjson');
        if (!manifestBuf || !recordsBuf) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'missing-manifest-or-records' });
          continue;
        }

        let manifest;
        try {
          manifest = JSON.parse(manifestBuf.toString('utf8'));
        } catch (err) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'invalid-manifest-json', error: err.message });
          continue;
        }

        const mVer = manifest?.schemaVersion ?? 1;
        if (!Number.isInteger(mVer) || mVer < 1 || mVer > TELEMETRY_SCHEMA_VERSION) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'unsupported-manifest-schema', schemaVersion: mVer });
          continue;
        }
        if (typeof manifest.recordsSha256 !== 'string' || sha256Hex(recordsBuf) !== manifest.recordsSha256) {
          gaps.push({ archive: `${mId}/${wId}/${name}`, reason: 'records-sha256-mismatch' });
          continue;
        }

        verifiedCount++;
        const lines = recordsBuf.toString('utf8').split(/\r?\n/u);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line) continue;
          const parsed = parseStoredTelemetryRecord(line);
          if (!parsed.ok) {
            gaps.push({ archive: `${mId}/${wId}/${name}`, line: i + 1, reason: parsed.reason, error: parsed.error });
            continue;
          }
          const rec = parsed.record;
          if (!availableFrom || rec.ts < availableFrom) availableFrom = rec.ts;
          if (!availableTo || rec.ts > availableTo) availableTo = rec.ts;
          if (seenIds.has(rec.recordId)) continue;
          seenIds.add(rec.recordId);
          if (matchesTelemetryFilter(rec, filter)) {
            matched.push(rec);
          }
        }
      }
    }
  }

  matched.sort((a, b) => a.ts.localeCompare(b.ts));
  const truncated = matched.length > filter.limit;
  const records = truncated ? matched.slice(matched.length - filter.limit) : matched;

  return {
    source: 'archive',
    archiveCount,
    verifiedCount,
    matchedCount: matched.length,
    truncated,
    availableFrom,
    availableTo,
    gaps,
    records,
  };
}
