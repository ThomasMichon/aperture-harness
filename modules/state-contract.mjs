import { randomBytes } from 'node:crypto';
import { chmodSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';

export const SUPPORTED_STATE_SCHEMA_VERSION = 1;

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function deepMergePreservingUnknown(base, patch) {
  const out = { ...base };
  for (const [k, v] of Object.entries(patch || {})) {
    if (v === undefined) continue;
    if (isPlainObject(v) && isPlainObject(out[k])) {
      out[k] = deepMergePreservingUnknown(out[k], v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Reads a persisted JSON record under Aperture's cross-release state contract:
 * - Legacy unversioned (N-1) records default to schemaVersion 1.
 * - Within the supported version, unknown fields are tolerated and preserved on RMW
 *   (callers must validate known fields explicitly and never treat unknown fields as authority).
 * - Higher breaking schema versions are refused before selection/rollback with a clear error.
 */
export function readVersionedState(filePath, { supportedVersion = SUPPORTED_STATE_SCHEMA_VERSION, label = null } = {}) {
  const doc = JSON.parse(readFileSync(filePath, 'utf8').replace(/^\uFEFF/u, ''));
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Error(`Invalid JSON object in ${label || filePath}`);
  }
  const rawVer = doc.schemaVersion;
  if (rawVer === undefined || rawVer === null) {
    return { ...doc, schemaVersion: 1 };
  }
  if (!Number.isInteger(rawVer) || rawVer < 1) {
    throw new Error(`Invalid schemaVersion (${String(rawVer)}) in ${label || filePath}`);
  }
  if (rawVer > supportedVersion) {
    throw new Error(
      `Unsupported schemaVersion ${rawVer} in ${label || filePath} (reader supports <= ${supportedVersion}); upgrade aperture-harness or restore a pre-migration backup before continuing`,
    );
  }
  return doc;
}

/**
 * Recursively merges a patch onto an existing versioned record while preserving unknown N+1 fields at every object level.
 */
export function mergeVersionedState(existing, patch, { supportedVersion = SUPPORTED_STATE_SCHEMA_VERSION, label = 'state' } = {}) {
  const base = isPlainObject(existing) ? existing : {};
  const existingVer = base.schemaVersion ?? 1;
  if (!Number.isInteger(existingVer) || existingVer < 1 || existingVer > supportedVersion) {
    throw new Error(`Refusing write over incompatible schemaVersion ${String(existingVer)} in ${label} (supports <= ${supportedVersion})`);
  }
  return { ...deepMergePreservingUnknown(base, patch), schemaVersion: supportedVersion };
}

const TRANSIENT_RENAME_CODES = new Set(['EPERM', 'EACCES', 'EBUSY']);

function sleepSyncMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

export function writeVersionedStateAtomic(filePath, doc, {
  supportedVersion = SUPPORTED_STATE_SCHEMA_VERSION,
  label = null,
  mode = 0o600,
  renameFn = renameSync,
  maxRenameAttempts = 12,
  retryBaseMs = 25,
} = {}) {
  const ver = doc?.schemaVersion ?? supportedVersion;
  if (!Number.isInteger(ver) || ver < 1 || ver > supportedVersion) {
    throw new Error(`Refusing atomic write with unsupported schemaVersion ${String(ver)} in ${label || filePath}`);
  }
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now().toString(36)}.${randomBytes(4).toString('hex')}`;
  try {
    writeFileSync(tmp, `${JSON.stringify({ ...doc, schemaVersion: ver }, null, 2)}\n`, { encoding: 'utf8', mode, flag: 'wx' });
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, mode); } catch { /* Best-effort POSIX tightening. */ }
    }
    const attempts = Math.max(1, Number.isInteger(maxRenameAttempts) ? maxRenameAttempts : 12);
    let lastErr;
    for (let i = 0; i < attempts; i++) {
      try {
        renameFn(tmp, filePath);
        return;
      } catch (err) {
        lastErr = err;
        if (i + 1 < attempts && TRANSIENT_RENAME_CODES.has(err?.code)) {
          sleepSyncMs(Math.min(150, retryBaseMs * (i + 1)));
          continue;
        }
        throw err;
      }
    }
    throw lastErr;
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch { /* Best-effort temp cleanup. */ }
    throw err;
  }
}
