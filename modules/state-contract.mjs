import { readFileSync, renameSync, writeFileSync } from 'node:fs';

export const SUPPORTED_STATE_SCHEMA_VERSION = 1;

/**
 * Reads a persisted JSON record under Aperture's cross-release state contract:
 * - Legacy unversioned (N-1) records default to schemaVersion 1.
 * - Within the supported version, unknown fields are tolerated and preserved on RMW
 *   (callers must validate known fields explicitly and never treat unknown fields as authority).
 * - Higher breaking schema versions are refused before selection/rollback with a clear error.
 */
export function readVersionedState(filePath, { supportedVersion = SUPPORTED_STATE_SCHEMA_VERSION, label = null } = {}) {
  const doc = JSON.parse(readFileSync(filePath, 'utf8'));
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
 * Merges a patch onto an existing versioned record while preserving unknown N+1 fields verbatim.
 */
export function mergeVersionedState(existing, patch, { supportedVersion = SUPPORTED_STATE_SCHEMA_VERSION, label = 'state' } = {}) {
  const base = existing && typeof existing === 'object' && !Array.isArray(existing) ? existing : {};
  const existingVer = base.schemaVersion ?? 1;
  if (!Number.isInteger(existingVer) || existingVer < 1 || existingVer > supportedVersion) {
    throw new Error(`Refusing write over incompatible schemaVersion ${String(existingVer)} in ${label} (supports <= ${supportedVersion})`);
  }
  return { ...base, ...patch, schemaVersion: supportedVersion };
}

export function writeVersionedStateAtomic(filePath, doc, { supportedVersion = SUPPORTED_STATE_SCHEMA_VERSION, label = null } = {}) {
  const ver = doc?.schemaVersion ?? supportedVersion;
  if (!Number.isInteger(ver) || ver < 1 || ver > supportedVersion) {
    throw new Error(`Refusing atomic write with unsupported schemaVersion ${String(ver)} in ${label || filePath}`);
  }
  const tmp = `${filePath}.tmp.${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify({ ...doc, schemaVersion: ver }, null, 2)}\n`, 'utf8');
  renameSync(tmp, filePath);
}
