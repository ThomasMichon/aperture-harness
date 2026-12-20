import { posix as posixPath, win32 as win32Path } from 'node:path';
import { assertValidName } from '../gateway/protocol.mjs';
import { readVersionedState } from '../state-contract.mjs';

export const CHAMBER_SERVICE = 'chamber';
export const CHAMBER_PROTOCOL = 'aperture-chamber/1';
export const CHAMBER_SCHEMA_VERSION = 1;
export const MAX_CHAMBER_MESSAGE_BYTES = 512 * 1024;
export const MAX_CHAMBER_REPLY_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_WORKSPACES = 16;
export const DEFAULT_EXEC_TIMEOUT_MS = 180_000;
export const DEFAULT_LEASE_TTL_SEC = 300;
export const DEFAULT_DRAIN_GRACE_MS = 15_000;
export const DEFAULT_MAX_OUTPUT_CHARS = 256 * 1024;

const VALID_ROOT_KINDS = new Set(['worktree', 'repo', 'artifact', 'prototype']);
const VALID_MERGE_POLICIES = new Set(['pr-only', 'squash', 'merge', 'rebase']);
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;

export class ChamberError extends Error {
  constructor(code, message, detail = undefined) {
    super(message);
    this.name = 'ChamberError';
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function assertValidChamberId(value, label = 'id') {
  if (typeof value !== 'string' || !SAFE_ID_RE.test(value)) {
    throw new ChamberError('invalid-input', `Invalid ${label}: "${String(value)}"`);
  }
  return value;
}

function validatePositiveInt(val, label, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new ChamberError('invalid-config', `${label} must be an integer between ${min} and ${max} (got ${String(val)})`);
  }
  return val;
}

function isWindowsStylePath(p) {
  return /^[A-Za-z]:/u.test(p) || p.startsWith('\\\\') || /^\/\/[^/]/u.test(p);
}

export function normalizePathPreservingCase(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new ChamberError('invalid-input', 'Path must be a non-empty string');
  }
  let trimmed = rawPath.trim();
  if (trimmed.startsWith('\\\\?\\UNC\\')) trimmed = `\\\\${trimmed.slice(8)}`;
  else if (trimmed.startsWith('\\\\?\\')) trimmed = trimmed.slice(4);
  if (isWindowsStylePath(trimmed)) {
    const norm = win32Path.normalize(trimmed.replaceAll('/', '\\'));
    if (/^[A-Za-z]:\\*$/u.test(norm)) return `${norm[0]}:/`;
    return norm.replace(/\\+$/u, '').replaceAll('\\', '/');
  }
  const norm = posixPath.normalize(trimmed.replaceAll('\\', '/'));
  return norm === '/' ? '/' : norm.replace(/\/+$/u, '');
}

export function canonicalPathKey(rawPath) {
  const norm = normalizePathPreservingCase(rawPath);
  if (/^[A-Za-z]:\//u.test(norm) || /^[A-Za-z]:$/u.test(norm) || norm.startsWith('//')) {
    return norm.toLowerCase();
  }
  return norm;
}

export function extractRelativePathWithinRoot(candidatePath, rootPath) {
  if (!isPathWithinRoot(candidatePath, rootPath)) {
    throw new ChamberError('path-escape', `Path "${candidatePath}" is outside root "${rootPath}"`);
  }
  const candNorm = normalizePathPreservingCase(candidatePath);
  const rootNorm = normalizePathPreservingCase(rootPath);
  const candKey = canonicalPathKey(candNorm);
  const rootKey = canonicalPathKey(rootNorm);
  if (candKey === rootKey) return '';
  const sliceAt = rootKey.endsWith('/') ? rootKey.length : rootKey.length + 1;
  return candNorm.slice(sliceAt).replace(/^\/+/u, '');
}

export function isPathWithinRoot(candidatePath, rootPath) {
  const cand = canonicalPathKey(candidatePath);
  const root = canonicalPathKey(rootPath);
  if (cand === root) return true;
  const prefix = root.endsWith('/') ? root : `${root}/`;
  return cand.startsWith(prefix);
}

/**
 * Resolves per-repo account & PR policy deterministically by most-specific match:
 * 1. Exact `owner/repo` (case-insensitive)
 * 2. Owner wildcard `owner/*` (case-insensitive)
 * 3. Catch-all `*`
 */
export function resolveRepoAccount(repoSlug, repoAccounts = {}) {
  if (!isPlainObject(repoAccounts)) return null;
  const normSlug = typeof repoSlug === 'string' ? repoSlug.trim().toLowerCase() : '';
  const entries = Object.entries(repoAccounts).filter(([, v]) => isPlainObject(v));
  if (!entries.length) return null;

  if (normSlug) {
    for (const [pattern, cfg] of entries) {
      if (pattern.trim().toLowerCase() === normSlug) {
        return { matchedPattern: pattern, ...structuredClone(cfg) };
      }
    }
    const slash = normSlug.indexOf('/');
    if (slash > 0) {
      const ownerWildcard = `${normSlug.slice(0, slash)}/*`;
      for (const [pattern, cfg] of entries) {
        if (pattern.trim().toLowerCase() === ownerWildcard) {
          return { matchedPattern: pattern, ...structuredClone(cfg) };
        }
      }
    }
  }
  for (const [pattern, cfg] of entries) {
    if (pattern.trim() === '*') {
      return { matchedPattern: '*', ...structuredClone(cfg) };
    }
  }
  return null;
}

function validateRootSpec(root, idx) {
  if (!isPlainObject(root)) {
    throw new ChamberError('invalid-config', `roots[${idx}] must be an object`);
  }
  const id = root.id ? assertValidChamberId(root.id, `roots[${idx}].id`) : `root-${idx + 1}`;
  if (typeof root.hostPath !== 'string' || !root.hostPath.trim() || /[\r\n\0]/u.test(root.hostPath)) {
    throw new ChamberError('invalid-config', `roots[${idx}].hostPath must be a valid non-empty path`);
  }
  if (root.containerPath !== undefined && root.containerPath !== null) {
    if (typeof root.containerPath !== 'string' || !root.containerPath.startsWith('/') || /[\r\n\0]/u.test(root.containerPath)) {
      throw new ChamberError('invalid-config', `roots[${idx}].containerPath must be an absolute container path`);
    }
  }
  const kind = root.kind || 'worktree';
  if (!VALID_ROOT_KINDS.has(kind)) {
    throw new ChamberError('invalid-config', `roots[${idx}].kind "${String(kind)}" is invalid (expected: worktree | repo | artifact | prototype)`);
  }
  return {
    ...root,
    id,
    hostPath: root.hostPath.trim(),
    containerPath: root.containerPath ? root.containerPath.trim() : null,
    kind,
    readOnly: root.readOnly === true,
  };
}

function validateRepoAccounts(repoAccounts) {
  if (!isPlainObject(repoAccounts)) {
    throw new ChamberError('invalid-config', 'Chamber config "repoAccounts" must be an object');
  }
  const out = {};
  for (const [pattern, cfg] of Object.entries(repoAccounts)) {
    if (!pattern.trim() || !isPlainObject(cfg)) {
      throw new ChamberError('invalid-config', `repoAccounts["${pattern}"] must be an object`);
    }
    if (typeof cfg.account !== 'string' || !cfg.account.trim()) {
      throw new ChamberError('invalid-config', `repoAccounts["${pattern}"] requires a non-empty string "account"`);
    }
    if (cfg.mergePolicy !== undefined && !VALID_MERGE_POLICIES.has(cfg.mergePolicy)) {
      throw new ChamberError('invalid-config', `repoAccounts["${pattern}"].mergePolicy "${String(cfg.mergePolicy)}" is invalid`);
    }
    if (cfg.prCommand !== undefined && (!Array.isArray(cfg.prCommand) || !cfg.prCommand.length || !cfg.prCommand.every(c => typeof c === 'string'))) {
      throw new ChamberError('invalid-config', `repoAccounts["${pattern}"].prCommand must be a non-empty array of strings`);
    }
    out[pattern] = {
      ...cfg,
      account: cfg.account.trim(),
      mergePolicy: cfg.mergePolicy || 'pr-only',
    };
  }
  return out;
}

/**
 * Validates an Aperture Chamber satellite configuration record while preserving
 * all unknown N+1 fields (cross-release state contract).
 */
export function validateChamberConfig(cfg) {
  if (!isPlainObject(cfg)) {
    throw new ChamberError('invalid-config', 'Chamber config must be a JSON object');
  }
  const rawVer = cfg.schemaVersion ?? 1;
  if (!Number.isInteger(rawVer) || rawVer < 1 || rawVer > CHAMBER_SCHEMA_VERSION) {
    throw new ChamberError(
      'unsupported-schema',
      `Unsupported Chamber config schemaVersion ${String(rawVer)} (reader supports <= ${CHAMBER_SCHEMA_VERSION})`,
    );
  }
  if (typeof cfg.machineId !== 'string' || !cfg.machineId.trim()) {
    throw new ChamberError('invalid-config', 'Chamber config requires a valid "machineId"');
  }
  try { assertValidName(cfg.machineId, 'machineId'); }
  catch (err) { throw new ChamberError('invalid-config', err.message); }

  const generation = cfg.generation === undefined
    ? 1
    : validatePositiveInt(cfg.generation, 'generation', { min: 1, max: 1_000_000 });

  if (!isPlainObject(cfg.gateway)) {
    throw new ChamberError('invalid-config', 'Chamber config requires a "gateway" object');
  }
  const hasEndpoints = Array.isArray(cfg.gateway.endpoints) && cfg.gateway.endpoints.length > 0 && cfg.gateway.endpoints.every(e => typeof e === 'string' && e.trim());
  const hasCarrierCmd = Array.isArray(cfg.gateway.carrierCommand) && cfg.gateway.carrierCommand.length > 0 && cfg.gateway.carrierCommand.every(e => typeof e === 'string');
  if (!hasEndpoints && !hasCarrierCmd) {
    throw new ChamberError('invalid-config', 'Chamber config "gateway" requires non-empty "endpoints" or "carrierCommand"');
  }
  if (cfg.gateway.hubMachineId !== undefined && cfg.gateway.hubMachineId !== null) {
    try { assertValidName(cfg.gateway.hubMachineId, 'gateway.hubMachineId'); }
    catch (err) { throw new ChamberError('invalid-config', err.message); }
  }

  let normalizedRoots = [];
  if (cfg.roots !== undefined) {
    if (!Array.isArray(cfg.roots)) {
      throw new ChamberError('invalid-config', 'Chamber config "roots" must be an array');
    }
    normalizedRoots = cfg.roots.map((r, i) => validateRootSpec(r, i));
  }

  const normalizedRepoAccounts = cfg.repoAccounts !== undefined ? validateRepoAccounts(cfg.repoAccounts) : {};

  if (cfg.workspaceDefaults !== undefined) {
    if (!isPlainObject(cfg.workspaceDefaults)) {
      throw new ChamberError('invalid-config', 'Chamber config "workspaceDefaults" must be an object');
    }
    if (cfg.workspaceDefaults.maxWorkspaces !== undefined) {
      validatePositiveInt(cfg.workspaceDefaults.maxWorkspaces, 'workspaceDefaults.maxWorkspaces', { min: 1, max: 256 });
    }
    if (cfg.workspaceDefaults.defaultLeaseTtlSec !== undefined) {
      validatePositiveInt(cfg.workspaceDefaults.defaultLeaseTtlSec, 'workspaceDefaults.defaultLeaseTtlSec', { min: 5, max: 86_400 });
    }
    if (cfg.workspaceDefaults.maxExecTimeoutMs !== undefined) {
      validatePositiveInt(cfg.workspaceDefaults.maxExecTimeoutMs, 'workspaceDefaults.maxExecTimeoutMs', { min: 100, max: 3_600_000 });
    }
    if (cfg.workspaceDefaults.allowedCommands !== undefined && (!Array.isArray(cfg.workspaceDefaults.allowedCommands) || !cfg.workspaceDefaults.allowedCommands.every(c => typeof c === 'string' && c.trim()))) {
      throw new ChamberError('invalid-config', 'workspaceDefaults.allowedCommands must be an array of non-empty strings');
    }
  }

  if (cfg.policy !== undefined) {
    if (!isPlainObject(cfg.policy)) {
      throw new ChamberError('invalid-config', 'Chamber config "policy" must be an object');
    }
    for (const key of ['allowedPrincipals', 'adminRoles', 'adminPrincipals']) {
      if (cfg.policy[key] !== undefined && (!Array.isArray(cfg.policy[key]) || !cfg.policy[key].every(s => typeof s === 'string'))) {
        throw new ChamberError('invalid-config', `policy.${key} must be an array of strings`);
      }
    }
  }

  if (cfg.drainGraceMs !== undefined) {
    validatePositiveInt(cfg.drainGraceMs, 'drainGraceMs', { min: 100, max: 600_000 });
  }

  return {
    ...cfg,
    schemaVersion: rawVer,
    machineId: cfg.machineId,
    generation,
    roots: normalizedRoots,
    repoAccounts: normalizedRepoAccounts,
    drainGraceMs: cfg.drainGraceMs ?? DEFAULT_DRAIN_GRACE_MS,
  };
}

export function loadChamberConfig(filePath) {
  const doc = readVersionedState(filePath, {
    supportedVersion: CHAMBER_SCHEMA_VERSION,
    label: filePath,
  });
  return validateChamberConfig(doc);
}

/**
 * Builds a stateless, replaceable rootless Podman OCI container spec for the Chamber satellite:
 * - Read-only root filesystem (`readOnly: true`) and zero local database volumes.
 * - Mounts dedicated read-only config/token directories (never single files) so atomic
 *   host-side config/token replacement stays visible inside the container.
 * - Bind-mounts explicitly configured tracked host workspace roots.
 */
export function buildChamberContainerSpec({
  name = 'aperture-chamber',
  image = 'aperture-chamber:local',
  hostConfigDir = null,
  configFileName = 'chamber.json',
  containerConfigDir = '/etc/aperture-chamber',
  hostVaultRuntimeDir = null,
  containerVaultRuntimeDir = '/run/aperture-vault',
  hostTokenDir = null,
  containerTokenDir = '/run/aperture-chamber-auth',
  roots = [],
  network = null,
  restart = 'unless-stopped',
  containerId = null,
} = {}) {
  if (!hostConfigDir || typeof hostConfigDir !== 'string') {
    throw new ChamberError('invalid-input', 'hostConfigDir is required to mount a dedicated read-only Chamber config directory');
  }
  if (!containerConfigDir || !containerConfigDir.startsWith('/')) {
    throw new ChamberError('invalid-input', 'containerConfigDir must be an absolute container path');
  }
  if (!configFileName || typeof configFileName !== 'string' || /[/\\\0]/u.test(configFileName) || configFileName === '.' || configFileName === '..') {
    throw new ChamberError('invalid-input', `Invalid configFileName: "${String(configFileName)}"`);
  }

  const normCfgDir = containerConfigDir.endsWith('/') && containerConfigDir.length > 1
    ? containerConfigDir.slice(0, -1)
    : containerConfigDir;
  const containerConfigFile = `${normCfgDir}/${configFileName}`;

  const mounts = [
    { source: hostConfigDir, target: normCfgDir, readOnly: true },
  ];
  if (hostVaultRuntimeDir) {
    mounts.push({ source: String(hostVaultRuntimeDir), target: containerVaultRuntimeDir, readOnly: true });
  }
  if (hostTokenDir) {
    mounts.push({ source: String(hostTokenDir), target: containerTokenDir, readOnly: true });
  }
  for (const r of roots || []) {
    if (!r || typeof r.hostPath !== 'string' || typeof r.containerPath !== 'string' || !r.containerPath.startsWith('/')) {
      throw new ChamberError('invalid-input', 'Each Chamber root mount requires string "hostPath" and absolute container "containerPath"');
    }
    mounts.push({ source: r.hostPath, target: r.containerPath, readOnly: r.readOnly === true });
  }

  const args = ['serve', '--config', containerConfigFile];
  if (containerId) args.push('--container-id', String(containerId));

  return {
    name,
    image,
    keepId: true,
    readOnly: true,
    restart,
    ...(network ? { network: String(network) } : {}),
    mounts,
    ports: [],
    args,
  };
}

/**
 * Builds an isolated, replaceable rootless Podman workspace container spec for a single
 * tracked host Git worktree or repository (compatible with `modules/containers/manager.mjs`).
 * - Bind-mounts ONLY the leased host worktree path at `/workspace` (never broad host roots).
 * - Optionally bind-mounts the read-only Vault runtime directory for scoped per-repo auth.
 * - Defaults to read-only rootfs, host UID preservation (`keepId: true`), and zero baked secrets.
 */
export function buildWorkspaceContainerSpec({
  workspaceId,
  image = 'aperture-chamber-workspace:local',
  hostPath,
  containerWorkspacePath = '/workspace',
  readOnlyWorkspace = false,
  gitCommonDir = null,
  containerGitCommonDir = null,
  hostVaultRuntimeDir = null,
  containerVaultRuntimeDir = '/run/aperture-vault',
  network = 'none',
  restart = 'no',
  args = [],
} = {}) {
  const safeId = assertValidChamberId(workspaceId, 'workspaceId');
  if (!hostPath || typeof hostPath !== 'string' || /[\r\n\0]/u.test(hostPath)) {
    throw new ChamberError('invalid-input', 'hostPath is required for workspace container spec');
  }
  if (!containerWorkspacePath || !containerWorkspacePath.startsWith('/')) {
    throw new ChamberError('invalid-input', 'containerWorkspacePath must be an absolute container path');
  }
  const mounts = [
    { source: hostPath, target: containerWorkspacePath, readOnly: readOnlyWorkspace === true },
  ];
  if (gitCommonDir && typeof gitCommonDir === 'string') {
    const targetGitDir = containerGitCommonDir && containerGitCommonDir.startsWith('/')
      ? containerGitCommonDir
      : (gitCommonDir.startsWith('/') ? gitCommonDir : '/workspace-git-common');
    mounts.push({ source: gitCommonDir, target: targetGitDir, readOnly: readOnlyWorkspace === true });
  }
  if (hostVaultRuntimeDir) {
    mounts.push({ source: String(hostVaultRuntimeDir), target: containerVaultRuntimeDir, readOnly: true });
  }
  return {
    name: `aperture-ws-${safeId.replaceAll(/[^a-zA-Z0-9._-]/gu, '-')}`.slice(0, 64),
    image,
    keepId: true,
    readOnly: true,
    restart,
    ...(network ? { network: String(network) } : {}),
    mounts,
    ports: [],
    args: Array.isArray(args) ? args.map(String) : [],
  };
}
