import { randomBytes, randomUUID } from 'node:crypto';
import {
  appendFileSync, chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync,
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
 * Loads or initializes the unique per-installation writer identity.
 * Preserved across restarts; independent installations / reimages get a new identity.
 */
export function ensureWriterIdentity(stateDir, { nowMs = Date.now() } = {}) {
  ensurePrivateDir(stateDir);
  const idPath = writerIdentityPath(stateDir);
  if (existsSync(idPath)) {
    const doc = readVersionedState(idPath, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'writer-identity' });
    if (typeof doc.writerId === 'string' && doc.writerId && typeof doc.installationId === 'string' && doc.installationId) {
      return doc;
    }
  }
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
    };
  }
  const loaded = readVersionedState(stPath, { supportedVersion: TELEMETRY_SCHEMA_VERSION, label: 'journal-state' });
  return {
    ...loaded,
    nextSegmentSeq: Number.isInteger(loaded.nextSegmentSeq) && loaded.nextSegmentSeq >= 1 ? loaded.nextSegmentSeq : 1,
  };
}

function saveJournalState(stateDir, patch) {
  ensurePrivateDir(stateDir);
  const stPath = journalStatePath(stateDir);
  const existing = loadJournalState(stateDir);
  const merged = mergeVersionedState(existing, patch, {
    supportedVersion: TELEMETRY_SCHEMA_VERSION,
    label: 'journal-state',
  });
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

/**
 * Enforces finite age (7d default) and byte (64 MiB default) budgets on owned local segments.
 * Expire by age first; when evicting by byte pressure, `allowEvictFailures = false` protects
 * failure ('f') segments from ever being displaced by routine ('r') traffic.
 */
export function pruneLocalJournal(stateDir, {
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
  const segments = listLocalSegments(stateDir);
  let totalBytes = segments.reduce((sum, s) => sum + s.size, 0);
  let evictedCount = 0;
  let evictedBytes = 0;
  const remaining = [];

  // 1. Expire by age first (applies to all segments independent of byte pressure).
  const cutoffMs = nowMs - maxAgeMs;
  for (const seg of segments) {
    if (dayStringToEndMs(seg.day) < cutoffMs && seg.mtimeMs < cutoffMs) {
      try {
        rmSync(seg.fullPath, { force: true });
        totalBytes -= seg.size;
        evictedCount++;
        evictedBytes += seg.size;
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
        totalBytes -= seg.size;
        evictedCount++;
        evictedBytes += seg.size;
      } catch { /* Continue attempting older segments. */ }
    }
  }

  if (evictedCount > 0) {
    const prev = loadJournalState(stateDir);
    saveJournalState(stateDir, {
      evictedSegments: (prev.evictedSegments || 0) + evictedCount,
      lastGapReason: ageOnly ? 'local-age-expiry' : 'local-budget-eviction',
      lastPrunedAt: new Date(nowMs).toISOString(),
    });
  }

  return { evictedCount, evictedBytes, totalBytes };
}

/**
 * Records a single allowlisted operational telemetry record into the local NDJSON journal.
 * Honors opt-out (`enabled: false`), runs age expiry independently of byte pressure,
 * isolates routine ('r') and failure ('f') segments so routine traffic never evicts failure evidence,
 * and uses monotonically increasing non-reusable segment sequence IDs.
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
  const record = admitTelemetryRecord(rawRecord, { defaultInstallationId: identity.installationId });
  const line = `${JSON.stringify(record)}\n`;
  const lineBytes = Buffer.byteLength(line, 'utf8');

  ensurePrivateDir(segmentsDir(stateDir));

  // Enforce age retention independently of byte pressure whenever the oldest segment is expired.
  const segsInitial = listLocalSegments(stateDir);
  const cutoffMs = nowMs - cfg.localRetentionDays * 86_400_000;
  if (segsInitial.length > 0 && dayStringToEndMs(segsInitial[0].day) < cutoffMs && segsInitial[0].mtimeMs < cutoffMs) {
    pruneLocalJournal(stateDir, { nowMs, ageOnly: true });
  }

  const segsBefore = listLocalSegments(stateDir);
  const currentTotal = segsBefore.reduce((sum, s) => sum + s.size, 0);
  const routineCap = Math.floor(cfg.localBudgetBytes * (1 - FAILURE_RESERVE_RATIO));
  const priorityFailure = isPriorityFailureRecord(record);
  const segClass = priorityFailure ? 'f' : 'r';

  if (!priorityFailure) {
    // Routine writes may only evict older routine segments and drop cleanly once routine cap is saturated.
    if (currentTotal + lineBytes > routineCap) {
      const pruned = pruneLocalJournal(stateDir, {
        nowMs,
        budgetBytes: routineCap,
        reserveBytes: lineBytes,
        allowEvictFailures: false,
      });
      if (pruned.totalBytes + lineBytes > routineCap) {
        const prev = loadJournalState(stateDir);
        saveJournalState(stateDir, {
          droppedCount: (prev.droppedCount || 0) + 1,
          lastGapReason: 'routine-sample-dropped-for-failure-headroom',
        });
        return { recorded: false, reason: 'dropped-routine-headroom', recordId: record.recordId };
      }
    }
  } else if (currentTotal + lineBytes > cfg.localBudgetBytes) {
    // Priority failures evict routine segments first, then oldest failure segments only if full budget is hit.
    const pruned = pruneLocalJournal(stateDir, {
      nowMs,
      budgetBytes: cfg.localBudgetBytes,
      reserveBytes: lineBytes,
      allowEvictFailures: true,
    });
    if (pruned.totalBytes + lineBytes > cfg.localBudgetBytes) {
      const prev = loadJournalState(stateDir);
      saveJournalState(stateDir, {
        droppedCount: (prev.droppedCount || 0) + 1,
        lastGapReason: 'local-budget-exhausted',
      });
      return { recorded: false, reason: 'dropped-budget-exhausted', recordId: record.recordId };
    }
  }

  const day = formatDayUtc(Date.parse(record.ts));
  const segsNow = listLocalSegments(stateDir);
  const matching = segsNow.filter(s => s.day === day && s.segClass === segClass);
  let targetSeg = matching.length > 0 ? matching[matching.length - 1] : null;
  if (!targetSeg || targetSeg.size + lineBytes > cfg.segmentMaxBytes) {
    const st = loadJournalState(stateDir);
    const highestExisting = segsNow.reduce((max, s) => Math.max(max, s.seq), 0);
    const nextSeq = Math.max(st.nextSegmentSeq || 1, highestExisting + 1);
    saveJournalState(stateDir, { nextSegmentSeq: nextSeq + 1 });
    const name = `seg-${day}-${segClass}-${String(nextSeq).padStart(6, '0')}.ndjson`;
    targetSeg = { name, fullPath: join(segmentsDir(stateDir), name), day, segClass, seq: nextSeq, size: 0 };
  }

  appendFileSync(targetSeg.fullPath, line, { encoding: 'utf8', mode: 0o600 });
  if (process.platform !== 'win32') {
    try { chmodSync(targetSeg.fullPath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
  }

  return { recorded: true, recordId: record.recordId, segment: targetSeg.name, record };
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
 * On-demand local query over the rolling NDJSON journal with recordId deduplication
 * and explicit reporting of available window, unread/incompatible gaps, and drops.
 */
export function queryLocalTelemetry(rawFilter = {}, {
  stateDir = defaultTelemetryStateDir(),
  nowMs = Date.now(),
} = {}) {
  const filter = normalizeQueryFilter(rawFilter);
  // Enforce age retention even on idle low-volume devices before serving queries.
  const cfg = loadTelemetryConfig(stateDir);
  const initialSegs = listLocalSegments(stateDir);
  const cutoffMs = nowMs - cfg.localRetentionDays * 86_400_000;
  if (initialSegs.length > 0 && dayStringToEndMs(initialSegs[0].day) < cutoffMs && initialSegs[0].mtimeMs < cutoffMs) {
    pruneLocalJournal(stateDir, { nowMs, ageOnly: true });
  }
  const segments = listLocalSegments(stateDir);
  const state = loadJournalState(stateDir);
  const seenIds = new Set();
  const matched = [];
  const gaps = [];
  let availableFrom = null;
  let availableTo = null;
  let totalRead = 0;

  for (const seg of segments) {
    let text;
    try {
      text = readFileSync(seg.fullPath, 'utf8');
    } catch (err) {
      gaps.push({ segment: seg.name, reason: 'read-error', error: err.message });
      continue;
    }
    const lines = text.split(/\r?\n/u);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      const parsed = parseStoredTelemetryRecord(line);
      if (!parsed.ok) {
        gaps.push({ segment: seg.name, line: i + 1, reason: parsed.reason, error: parsed.error });
        continue;
      }
      const rec = parsed.record;
      totalRead++;
      if (!availableFrom || rec.ts < availableFrom) availableFrom = rec.ts;
      if (!availableTo || rec.ts > availableTo) availableTo = rec.ts;
      if (seenIds.has(rec.recordId)) continue;
      seenIds.add(rec.recordId);
      if (matchesTelemetryFilter(rec, filter)) {
        matched.push(rec);
      }
    }
  }

  matched.sort((a, b) => a.ts.localeCompare(b.ts));
  const truncated = matched.length > filter.limit;
  const records = truncated ? matched.slice(matched.length - filter.limit) : matched;

  return {
    source: 'local',
    segmentCount: segments.length,
    totalBytes: segments.reduce((sum, s) => sum + s.size, 0),
    totalRead,
    matchedCount: matched.length,
    truncated,
    availableFrom,
    availableTo,
    droppedCount: state.droppedCount || 0,
    evictedSegments: state.evictedSegments || 0,
    gaps,
    records,
  };
}
