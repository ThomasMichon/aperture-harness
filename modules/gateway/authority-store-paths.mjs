import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

export const RECOVERY_STATE_SCHEMA_VERSION = 1;
export const UNREADABLE_RECOVERY_STATE = Symbol('unreadable recovery state');

export const AUTHORITY_STORES = [
  { key: 'resourceFence', option: 'resourceFencePath', flag: 'resource-fence-db', file: 'resource-fence.sqlite' },
  { key: 'writeBroker', option: 'writeBrokerPath', flag: 'write-broker-db', file: 'write-broker.sqlite' },
];

export function isAuthorityStoreFilename(name, file) {
  return typeof name === 'string'
    && (name === file || (/^[0-9a-f]{32}-/u.test(name) && name.slice(33) === file));
}

export function readRecoveryState(path) {
  if (!path) return undefined;
  try {
    const recovery = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/u, ''));
    if (recovery && typeof recovery === 'object' && !Array.isArray(recovery)) return recovery;
  } catch (err) {
    if (err?.code === 'ENOENT') {
      try {
        // A dangling symlink is unreadable, not absent.
        if (!lstatSync(path, { throwIfNoEntry: false })) return undefined;
      } catch { /* Treat a failed lookup as unreadable. */ }
    }
  }
  return UNREADABLE_RECOVERY_STATE;
}

export function hasSupportedRecoverySchema(recovery) {
  if (!recovery || typeof recovery !== 'object' || Array.isArray(recovery)) return false;
  const version = Object.hasOwn(recovery, 'schemaVersion') ? recovery.schemaVersion : 1;
  return Number.isInteger(version) && version >= 1 && version <= RECOVERY_STATE_SCHEMA_VERSION;
}

export function findAuthorityRecoveryState(statePath) {
  if (!statePath) return null;
  let state = resolve(statePath);
  try { state = realpathSync.native(state); } catch { /* A new Gateway may not have a state file yet. */ }
  const candidate = join(dirname(state), 'recovery-state.json');
  const recovery = readRecoveryState(candidate);
  if (recovery === UNREADABLE_RECOVERY_STATE) return candidate;
  if (!recovery || (!recovery.authorityStores && hasSupportedRecoverySchema(recovery))
      || typeof recovery.tier1Path !== 'string' || basename(recovery.tier1Path) !== recovery.tier1Path) {
    return null;
  }
  return canonicalAuthorityPath(join(dirname(candidate), recovery.tier1Path)) === canonicalAuthorityPath(state) ? candidate : null;
}

export function restoredAuthorityAdmission(path, { explicit = Boolean(path) } = {}) {
  const recovery = readRecoveryState(path);
  if (recovery === undefined) return { ready: !explicit, floor: 1 };
  if (!hasSupportedRecoverySchema(recovery)) return { ready: false, floor: 1 };
  if (!recovery?.authorityStores) return { ready: true, floor: 1 };
  const floor = recovery.freshAuthorityIncarnation;
  if (!Number.isSafeInteger(floor) || floor < 1) throw new Error('Restored authority incarnation is invalid');
  return {
    ready: recovery.priorGatewayStoppedOrFenced === true && recovery.priorIncarnationGrantsRevoked === true
      && !existsSync(join(dirname(resolve(path)), '.resume-transition.json')),
    floor,
  };
}

function canonicalAuthorityPath(path) {
  const absolute = resolve(path);
  let canonical;
  try { canonical = realpathSync(absolute); } catch {
    const parent = dirname(absolute);
    canonical = parent === absolute ? absolute : join(canonicalAuthorityPath(parent), basename(absolute));
  }
  return process.platform === 'win32' ? canonical.toLowerCase() : canonical;
}

export function gatewayAuthorityStorePaths({
  statePath, relationalPath, runtimeDir, configPath, recoveryStatePath, cfg = {}, flags = {},
} = {}) {
  const recovery = readRecoveryState(recoveryStatePath);
  // Do not infer database paths if the selected recovery document cannot be read.
  if (recoveryStatePath && (recovery === undefined || recovery === UNREADABLE_RECOVERY_STATE)) return null;
  const stateIdentity = statePath || relationalPath;
  const identityPath = stateIdentity || configPath;
  const stateDir = stateIdentity ? dirname(canonicalAuthorityPath(stateIdentity)) : runtimeDir;
  const namespace = identityPath
    ? createHash('sha256').update(canonicalAuthorityPath(identityPath)).digest('hex').slice(0, 32) : null;
  return Object.fromEntries(AUTHORITY_STORES.map(({ key, option, flag, file }) => {
    const configured = flags[flag] || cfg[option];
    if (recovery?.authorityStores && Object.hasOwn(recovery.authorityStores, key)) {
      const name = recovery.authorityStores[key];
      if (!isAuthorityStoreFilename(name, file)) throw new Error('Invalid restored authority database name');
      const path = join(dirname(resolve(recoveryStatePath)), name);
      if (!existsSync(path)) throw new Error(`Restored authority database is missing: ${name}`);
      if (configured === false || (typeof configured === 'string' && canonicalAuthorityPath(configured.trim()) !== canonicalAuthorityPath(path))) {
        throw new Error(`${option} conflicts with the restored authority database`);
      }
      return [option, path];
    }
    if (configured === false) return [option, null];
    if (typeof configured === 'string' && configured.trim()) return [option, resolve(configured.trim())];
    if (!stateDir) return [option, null];
    const scoped = join(stateDir, namespace ? `${namespace}-${file}` : file);
    if (namespace && !existsSync(scoped) && existsSync(join(stateDir, file))) {
      throw new Error(`Unscoped ${file} already exists; set --${flag} or its config path explicitly to preserve the Gateway's authority history`);
    }
    return [option, scoped];
  }));
}
