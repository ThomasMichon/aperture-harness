import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync,
  readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { SUPPORTED_STATE_SCHEMA_VERSION } from '../state-contract.mjs';
import { snapshotAgendaFile, validateAgendaAssignments } from './agenda-scheduler.mjs';
import { assertValidName } from './protocol.mjs';
import { snapshotRoutinesDatabase } from './routines-and-inbox.mjs';
import { snapshotRoutingIntakeDatabase } from './routing-intake.mjs';
import {
  canonicalAssetPathKey as canonicalAssetPathKeyImpl,
  createAssetCatalogOps,
  deriveAssetId as deriveAssetIdImpl,
  normalizeAssetPath as normalizeAssetPathImpl,
} from './state-assets.mjs';
import { advanceQueueAwareRevision, assertCurrentAhpSchema, createAhpControlOps, guidanceFields, hasSupportedAhpSchema } from './state-ahp.mjs';
import { createWorkRoutingOps } from './state-work.mjs';
import { assertSafeDatabasePaths, secureWindowsDatabasePaths, snapshotForumDatabase, snapshotSqliteDatabase } from './forum-store.mjs';
import { snapshotComputeDatabase } from './compute-snapshot.mjs';
import { snapshotAgentQueueDatabase } from './agent-queues.mjs';
import { resolveAgentQueueStorePath } from './authority-store-paths.mjs';
import { isGatewayStateId } from './gateway-state-id.mjs';

export const GATEWAY_STATE_SCHEMA_VERSION = SUPPORTED_STATE_SCHEMA_VERSION;
// Older state records can use the default Bridge provider label without a satellite binding.
export function hasBridgeSatelliteBinding(session) {
  return Boolean(session?.metadata?.bridgeInstanceId
    || (session?.provider === 'bridge' && session.metadata?.backend && session.metadata?.callerPrincipal));
}

export function hasVerifiedBridgeStop(session) {
  return hasBridgeSatelliteBinding(session) && !session.pendingHostCloseIds?.length
    && (session.bridgeExecutionEndConfirmed === true
      || (session.bridgeSuspensionConfirmed === true && ['suspended', 'draining'].includes(session.status)));
}

export function canReclaimSessionQueue(session) {
  if (!session) return true;
  if (!hasSupportedAhpSchema(session)) return false;
  if (session.pendingHostCloseIds?.length) return false;
  if (hasBridgeSatelliteBinding(session)) return session.bridgeExecutionEndConfirmed === true;
  if (session.executionEndConfirmed === true || session.hostLossConfirmed === true) return true;
  const terminal = ['closed', 'failed', 'error'].includes(session.status);
  if (terminal && (session.provider !== 'ahp' || session.hostCloseConfirmed === true
    || session.hostClosedRevision === session.revision && Number.isSafeInteger(session.hostClosedRevision)
    || session.compensatedInstantiationRevision === session.revision && Number.isSafeInteger(session.compensatedInstantiationRevision))) return true;
  return session.metadata?.hostCloseAcknowledged === true
    && (terminal || session.status === 'draining' || (session.status === 'suspended' && session.retirementNeedsSettlement === true));
}
const QUEUE_STATE_BACKUP_FORMAT = 2;

export function encodeGatewayStateBackup(doc, companions) {
  if (!Object.keys(companions).length) return doc;
  if (!companions.agentQueueSnapshot) return { ...doc, gatewayBackup: companions };
  return {
    ...doc,
    schemaVersion: QUEUE_STATE_BACKUP_FORMAT,
    gatewayBackup: { ...companions, stateSchemaVersion: doc.schemaVersion },
  };
}
export { isGatewayStateId };

export function restoreGatewayStateBackup({
  backupPath, statePath, agendaStorePath, forumStorePath, agentQueueStorePath, routinesStorePath, forgeStorePath,
  computePoolStorePath, routingIntakeStorePath,
}) {
  const source = resolve(backupPath);
  const target = resolve(statePath);
  const agendaTarget = agendaStorePath ? resolve(agendaStorePath) : `${target}.agenda.sqlite`;
  const forumTarget = forumStorePath ? resolve(forumStorePath) : `${target}.forum.sqlite`;
  const queueTarget = resolveAgentQueueStorePath(target, agentQueueStorePath);
  const routinesTarget = routinesStorePath ? resolve(routinesStorePath) : `${target}.routines.sqlite`;
  const intakeTarget = routingIntakeStorePath ? resolve(routingIntakeStorePath) : `${target}.intake.sqlite`;
  const forgeTarget = forgeStorePath ? resolve(forgeStorePath) : `${target}.forges.sqlite`;
  const computeTarget = computePoolStorePath ? resolve(computePoolStorePath) : `${target}.compute-pools.sqlite`;
  assertNotSymlink(source, 'backup file');
  const doc = JSON.parse(readFileSync(source, 'utf8').replace(/^\uFEFF/u, ''));
  const queueFormat = doc?.schemaVersion === QUEUE_STATE_BACKUP_FORMAT
    && doc.gatewayBackup?.agentQueueSnapshot === true && doc.gatewayBackup?.stateSchemaVersion === GATEWAY_STATE_SCHEMA_VERSION;
  const schemaVersion = queueFormat ? doc.gatewayBackup.stateSchemaVersion : doc?.schemaVersion ?? 0;
  if (!isPlainObject(doc) || !Number.isInteger(schemaVersion)
    || (doc.schemaVersion != null && schemaVersion < 1) || schemaVersion > GATEWAY_STATE_SCHEMA_VERSION) {
    throw new StateStoreError('invalid-backup', 'Backup does not contain a supported Gateway state snapshot');
  }
  const { gatewayBackup, agendaSnapshotRequired, ...restored } = doc;
  if (queueFormat) restored.schemaVersion = schemaVersion;
  for (const session of Object.values(restored.sessions ?? {})) {
    if (session?.freshQueueAdmission === true && (session.schemaVersion === undefined || Number(session.schemaVersion) === 1)) {
      session.freshQueueAdmission = false;
    }
  }
  const forumSource = `${source}.forum.sqlite`;
  const queueSource = resolveAgentQueueStorePath(source);
  const agendaSource = `${source}.agenda.sqlite`;
  const routinesSource = `${source}.routines.sqlite`;
  const intakeSource = `${source}.intake.sqlite`;
  const forgeSource = `${source}.forges.sqlite`;
  const computeSource = `${source}.compute-pools.sqlite`;
  assertNotSymlink(forumSource, 'Forum backup file');
  assertNotSymlink(queueSource, 'Agent queue backup file');
  assertNotSymlink(agendaSource, 'Agenda backup file');
  assertNotSymlink(routinesSource, 'Routines backup file');
  assertNotSymlink(intakeSource, 'Routing intake backup file');
  assertNotSymlink(computeSource, 'Compute backup file');
  assertNotSymlink(forgeSource, 'Forge backup file');
  const hasForum = existsSync(forumSource);
  const hasQueues = existsSync(queueSource);
  if (gatewayBackup?.agentQueueSnapshot === true && !hasQueues) {
    throw new StateStoreError('incomplete-backup', 'The agent queue SQLite snapshot must accompany this Gateway state backup');
  }
  if (gatewayBackup?.forumSnapshot === true && !hasForum) {
    throw new StateStoreError('incomplete-backup', 'The Forum SQLite snapshot must accompany this Gateway state backup');
  }
  const agendaRequired = agendaSnapshotRequired === true || gatewayBackup?.agendaSnapshot === true
    || Object.values(restored.sessions ?? {}).some(session => session?.agendaAssignmentId);
  if (agendaRequired && !existsSync(agendaSource)) {
    throw new StateStoreError('incomplete-backup', 'The Gateway backup requires its matching Agenda snapshot');
  }
  const hasRoutines = existsSync(routinesSource);
  if (gatewayBackup?.routinesSnapshot === true && !hasRoutines) {
    throw new StateStoreError('incomplete-backup', 'The Routines SQLite snapshot must accompany this Gateway state backup');
  }
  const hasIntake = existsSync(intakeSource);
  if (gatewayBackup?.intakeSnapshot === true && !hasIntake) {
    throw new StateStoreError('incomplete-backup', 'The routing intake SQLite snapshot must accompany this Gateway state backup');
  }
  const hasForge = existsSync(forgeSource);
  if (gatewayBackup?.forgeSnapshot === true && !hasForge) {
    throw new StateStoreError('incomplete-backup', 'The Forge SQLite snapshot must accompany this Gateway state backup');
  }
  const hasCompute = existsSync(computeSource);
  if (gatewayBackup?.computeSnapshot === true && !hasCompute) {
    throw new StateStoreError('incomplete-backup', 'The compute SQLite snapshot must accompany this Gateway state backup');
  }
  if (hasCompute) {
    mkdirSync(dirname(computeTarget), { recursive: true, mode: 0o700 });
    secureWindowsDatabasePaths(computeTarget, undefined, { directoryOnly: true });
  }
  if (hasQueues && process.platform === 'win32') {
    assertSafeDatabasePaths(queueTarget);
    mkdirSync(dirname(queueTarget), { recursive: true, mode: 0o700 });
    secureWindowsDatabasePaths(queueTarget, undefined, { directoryOnly: true });
  }
  if (hasForge && process.platform === 'win32') {
    assertSafeDatabasePaths(forgeTarget);
    mkdirSync(dirname(forgeTarget), { recursive: true, mode: 0o700 });
    secureWindowsDatabasePaths(forgeTarget, undefined, { directoryOnly: true });
  }
  if (hasIntake && process.platform === 'win32') {
    assertSafeDatabasePaths(intakeTarget);
    mkdirSync(dirname(intakeTarget), { recursive: true, mode: 0o700 });
    secureWindowsDatabasePaths(intakeTarget, undefined, { directoryOnly: true });
  }
  const owner = randomUUID();
  const lockPath = acquireExclusiveStoreLock(target, owner);
  try {
    const paths = [target, ...[agendaTarget, forumTarget, queueTarget, routinesTarget, forgeTarget, computeTarget, intakeTarget]
      .flatMap(path => [path, `${path}-wal`, `${path}-shm`, `${path}-journal`])];
    if (new Set(process.platform === 'win32' ? paths.map(path => path.toLowerCase()) : paths).size !== paths.length
      || paths.some(path => lstatSync(path, { throwIfNoEntry: false }))) {
      throw new StateStoreError('conflict', 'Restore requires distinct, fresh Gateway and SQLite companion paths');
    }
    let hasAgenda;
    let restoredForum;
    let restoredQueues;
    let restoredRoutines;
    let restoredIntake;
    let restoredForge;
    let restoredCompute;
    try {
      if (hasForum) {
        snapshotForumDatabase(forumSource, forumTarget);
        restoredForum = true;
      }
      if (hasQueues) {
        snapshotAgentQueueDatabase(queueSource, queueTarget, { forRestore: true });
        restoredQueues = true;
      }
      if (existsSync(agendaSource)) {
        mkdirSync(dirname(agendaTarget), { recursive: true, mode: 0o700 });
        hasAgenda = snapshotAgendaFile(agendaSource, agendaTarget);
      }
      if (agendaRequired && !hasAgenda) throw new StateStoreError('incomplete-backup', 'The Gateway backup requires its matching Agenda snapshot');
      validateAgendaAssignments(hasAgenda ? agendaTarget : null, restored.sessions, (code, message) => new StateStoreError(code, message));
      if (hasRoutines) {
        mkdirSync(dirname(routinesTarget), { recursive: true, mode: 0o700 });
        restoredRoutines = snapshotRoutinesDatabase(routinesSource, routinesTarget);
        if (!restoredRoutines) throw new StateStoreError('incomplete-backup', 'Routines snapshot disappeared');
      }
      if (hasIntake) restoredIntake = snapshotRoutingIntakeDatabase(intakeSource, intakeTarget);
      if (hasForge) {
        snapshotSqliteDatabase(forgeSource, forgeTarget);
        restoredForge = true;
      }
      if (hasCompute) {
        restoredCompute = snapshotComputeDatabase(computeSource, computeTarget);
        if (!restoredCompute) throw new StateStoreError('incomplete-backup', 'Compute snapshot disappeared');
      }
      writeExclusiveFileAtomic(target, restored, 0o600);
    } catch (error) {
      if (hasAgenda) rmSync(agendaTarget, { force: true });
      if (restoredForum) rmSync(forumTarget, { force: true });
      if (restoredQueues) rmSync(queueTarget, { force: true });
      if (restoredRoutines) rmSync(routinesTarget, { force: true });
      if (restoredIntake) rmSync(intakeTarget, { force: true });
      if (restoredForge) rmSync(forgeTarget, { force: true });
      if (restoredCompute) rmSync(computeTarget, { force: true });
      throw error;
    }
    return { statePath: target, ...(hasAgenda && { agendaStorePath: agendaTarget }),
      ...(restoredForum && { forumStorePath: forumTarget }), ...(restoredRoutines && { routinesStorePath: routinesTarget }),
      ...(restoredQueues && { agentQueueStorePath: queueTarget }),
      ...(restoredIntake && { routingIntakeStorePath: intakeTarget }),
      ...(restoredForge && { forgeStorePath: forgeTarget }),
      ...(restoredCompute && { computePoolStorePath: computeTarget }),
      schemaVersion, revision: restored.revision };
  } finally {
    releaseExclusiveStoreLock(target, lockPath, owner);
  }
}
export const COLLECTIONS = Object.freeze([
  'machines', 'sessions', 'tasks', 'handoffs', 'assets',
  'hosts', 'venueSources', 'venues', 'attachments', 'threads',
  'knowledgePromotionNominations', 'distillationJobs',
]);

const MACHINE_STATUSES = new Set(['online', 'offline', 'draining', 'unknown']);
const SESSION_STATUSES = new Set(['starting', 'active', 'idle', 'suspended', 'draining', 'closed']);

const MAX_PAYLOAD_BYTES = 128 * 1024;
const MIN_LEASE_TTL_SEC = 1;
const MAX_LEASE_TTL_SEC = 86_400;

export class StateStoreError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'StateStoreError';
    this.code = code;
    if (detail !== null) this.detail = detail;
  }
}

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

function mergeBlueprintVenuePolicy(existing, next) {
  const updated = deepMergePreservingUnknown(existing ? structuredClone(existing) : {}, next ?? {});
  for (const field of ['schemaVersion', 'desiredPolicyDigest', 'homeDir']) {
    if (!Object.hasOwn(next ?? {}, field)) delete updated[field];
  }
  for (const [group, fields] of [
    ['machineVenue', ['enabled', 'syncRoots', 'authorizedPaths', 'profile', 'consumingSuites']],
    ['homeEscapeHatch', ['allowHomeEscapeHatch', 'requireOperatorApproval']],
  ]) {
    if (!isPlainObject(updated[group])) continue;
    const nextGroup = next?.[group] ?? {};
    for (const field of fields) if (!Object.hasOwn(nextGroup, field)) delete updated[group][field];
    if (!Object.hasOwn(next ?? {}, group) && !Object.keys(updated[group]).length) delete updated[group];
  }
  return next === null && !Object.keys(updated).length ? null : updated;
}

export function assertBlueprintVenuePolicyVersion(machineId, policy) {
  const version = policy?.schemaVersion;
  if (version !== undefined && version !== 1) {
    throw new StateStoreError('incompatible-schema', `machines/${machineId}/blueprintVenuePolicy is write-blocked pending version-aware repair`);
  }
}

function assertValidId(value, label = 'id') {
  if (!isGatewayStateId(value)) {
    throw new StateStoreError('invalid-input', `Invalid ${label}: ${String(value)}`);
  }
  return value;
}

function assertValidEnum(value, allowed, label) {
  if (typeof value !== 'string' || !allowed.has(value)) {
    throw new StateStoreError('invalid-input', `Invalid ${label} "${String(value)}"; expected one of: ${[...allowed].join(', ')}`);
  }
  return value;
}

function assertBoundedJson(value, label, maxBytes = MAX_PAYLOAD_BYTES) {
  if (value === undefined || value === null) return {};
  if (!isPlainObject(value)) {
    throw new StateStoreError('invalid-input', `${label} must be a JSON object`);
  }
  const size = Buffer.byteLength(JSON.stringify(value), 'utf8');
  if (size > maxBytes) {
    throw new StateStoreError('invalid-input', `${label} exceeds maximum size of ${maxBytes} bytes`);
  }
  return structuredClone(value);
}

function parseTtlSec(raw, defaultSec) {
  const val = raw === undefined || raw === null ? defaultSec : Number(raw);
  if (!Number.isInteger(val) || val < MIN_LEASE_TTL_SEC || val > MAX_LEASE_TTL_SEC) {
    throw new StateStoreError('invalid-input', `ttlSec must be an integer between ${MIN_LEASE_TTL_SEC} and ${MAX_LEASE_TTL_SEC}`);
  }
  return val;
}

function normalizeStringList(arr, maxItems = 128) {
  if (!Array.isArray(arr)) return [];
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    const s = String(item).trim();
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= maxItems) break;
  }
  return out;
}

export function normalizeAssetPath(rawPath) {
  return normalizeAssetPathImpl(rawPath, StateStoreError);
}

export function canonicalAssetPathKey(rawPath) {
  return canonicalAssetPathKeyImpl(rawPath, StateStoreError);
}

export function deriveAssetId(machineId, rawPath) {
  return deriveAssetIdImpl(machineId, rawPath, StateStoreError);
}

function isLeaseLive(lease, nowMs) {
  if (!lease || typeof lease !== 'object' || typeof lease.expiresAt !== 'string') return false;
  const expMs = Date.parse(lease.expiresAt);
  return Number.isFinite(expMs) && expMs > nowMs;
}

function checkExpectedRevision(record, expectedRevision, label) {
  if (expectedRevision === undefined || expectedRevision === null) return;
  const expected = Number(expectedRevision);
  if (!Number.isInteger(expected) || expected < 0) {
    throw new StateStoreError('invalid-input', `Invalid expectedRevision for ${label}`);
  }
  const actual = Number(record?.revision ?? 0);
  if (actual !== expected) {
    throw new StateStoreError(
      'conflict',
      `Revision conflict on ${label}: expected ${expected}, actual ${actual}`,
      { expectedRevision: expected, actualRevision: actual },
    );
  }
}

function assertNotSymlink(targetPath, label) {
  const st = lstatSync(targetPath, { throwIfNoEntry: false });
  if (st?.isSymbolicLink()) {
    throw new StateStoreError('unsafe-path', `Refusing symlink ${label}: ${targetPath}`);
  }
}

function atomicWriteJsonSecure(targetPath, doc, mode = 0o600, { durable = false } = {}) {
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertNotSymlink(dir, 'directory');
  assertNotSymlink(targetPath, 'target');
  const tmp = `${targetPath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
  try {
    const text = `${JSON.stringify(doc, null, 2)}\n`;
    if (durable) {
      const fd = openSync(tmp, 'wx', mode);
      try {
        writeFileSync(fd, text, 'utf8');
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    } else {
      writeFileSync(tmp, text, { encoding: 'utf8', mode, flag: 'wx' });
    }
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, mode); } catch { /* Best-effort POSIX tightening. */ }
    }
    let lastErr;
    for (let i = 0; i < 8; i++) {
      try {
        renameSync(tmp, targetPath);
        return;
      } catch (err) {
        lastErr = err;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
      }
    }
    throw lastErr;
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

function extractBackupTimestamp(fileName) {
  const m = fileName.match(/(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z)/u);
  return m ? m[1] : '';
}

function findLatestBackup(backupDir, baseName) {
  if (!backupDir || !existsSync(backupDir)) return null;
  try {
    const prefix = `${baseName}.`;
    const candidates = readdirSync(backupDir)
      .filter(f => f.startsWith(prefix) && f.endsWith('.json'))
      .map(f => {
        const full = join(backupDir, f);
        let mtimeMs = 0;
        try { mtimeMs = statSync(full).mtimeMs; } catch {}
        return { full, ts: extractBackupTimestamp(f), mtimeMs };
      })
      .sort((a, b) => {
        if (a.ts !== b.ts) return b.ts.localeCompare(a.ts);
        if (a.mtimeMs !== b.mtimeMs) return b.mtimeMs - a.mtimeMs;
        return b.full.localeCompare(a.full);
      });
    return candidates.length ? candidates[0].full : null;
  } catch {
    return null;
  }
}

const DEFAULT_LOCK_TTL_MS = 15_000;

function readLockFile(lockPath) {
  try {
    const parsed = JSON.parse(readFileSync(lockPath, 'utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function isLockExpired(holder, now, lockFilePath = null, lockTtlMs = DEFAULT_LOCK_TTL_MS) {
  if (!holder) {
    // Treat empty/partially written lock files as busy during their initialization window;
    // only reclaim corrupt/unreadable locks after lockTtlMs has elapsed since creation/modification.
    if (lockFilePath) {
      try {
        const st = statSync(lockFilePath);
        if (now - st.mtimeMs < lockTtlMs) return false;
      } catch {
        return true;
      }
    }
    return true;
  }
  if (typeof holder.expiresAtMs === 'number' && Number.isFinite(holder.expiresAtMs)) {
    return now >= holder.expiresAtMs;
  }
  return true;
}

// Atomically publishes a complete JSON file exclusively (zero empty/partial initialization window).
function writeExclusiveFileAtomic(targetPath, obj, mode = 0o600) {
  const tmp = `${targetPath}.init.${process.pid}.${randomBytes(4).toString('hex')}`;
  try {
    writeFileSync(tmp, `${JSON.stringify(obj)}\n`, { encoding: 'utf8', mode, flag: 'wx' });
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, mode); } catch {}
    }
    try {
      linkSync(tmp, targetPath);
    } catch (err) {
      if (err?.code === 'EEXIST') throw err;
      // Fallback for filesystems without hard-link support (e.g., certain virtual mounts).
      writeFileSync(targetPath, `${JSON.stringify(obj)}\n`, { encoding: 'utf8', mode, flag: 'wx' });
    }
  } finally {
    try { rmSync(tmp, { force: true }); } catch {}
  }
}

function releaseReclaimMutex(reclaimPath, ownerId) {
  if (!reclaimPath || !existsSync(reclaimPath)) return;
  try {
    const holder = readLockFile(reclaimPath);
    if (holder?.ownerId === ownerId) {
      rmSync(reclaimPath, { force: true });
    }
  } catch { /* Best-effort reclaim mutex cleanup. */ }
}

function tryAcquireReclaimMutex(reclaimPath, ownerId, lockTtlMs, nowMs) {
  for (let i = 0; i < 2; i++) {
    const now = nowMs();
    try {
      writeExclusiveFileAtomic(reclaimPath, { ownerId, expiresAtMs: now + lockTtlMs }, 0o600);
      return true;
    } catch (err) {
      if (err?.code !== 'EEXIST') return false;
      const holder = readLockFile(reclaimPath);
      if (isLockExpired(holder, now, reclaimPath, lockTtlMs)) {
        const tomb = `${reclaimPath}.stale.${randomBytes(4).toString('hex')}`;
        try {
          renameSync(reclaimPath, tomb);
        } catch {
          return false;
        }
        // Re-verify the renamed file was genuinely expired; restore immediately if a live holder raced in!
        const tombHolder = readLockFile(tomb);
        if (!isLockExpired(tombHolder, nowMs(), tomb, lockTtlMs)) {
          try { renameSync(tomb, reclaimPath); } catch {}
          return false;
        }
        try { rmSync(tomb, { force: true }); } catch {}
        continue;
      }
      return false;
    }
  }
  return false;
}

function renewExclusiveStoreLock(statePath, lockPath, ownerId, lockTtlMs, nowMsFn) {
  const reclaimPath = `${statePath}.lock.reclaim`;
  if (!tryAcquireReclaimMutex(reclaimPath, ownerId, lockTtlMs, nowMsFn)) {
    return false;
  }
  try {
    const now = nowMsFn();
    const holder = readLockFile(lockPath);
    if (!holder || holder.ownerId !== ownerId || isLockExpired(holder, now, lockPath, lockTtlMs)) {
      return false;
    }
    const payload = {
      ownerId,
      acquiredAt: holder.acquiredAt || new Date(now).toISOString(),
      heartbeatAt: new Date(now).toISOString(),
      expiresAtMs: now + lockTtlMs,
    };
    atomicWriteJsonSecure(lockPath, payload, 0o600);
    return true;
  } finally {
    releaseReclaimMutex(reclaimPath, ownerId);
  }
}

function acquireExclusiveStoreLock(statePath, ownerId, { lockTtlMs = DEFAULT_LOCK_TTL_MS, nowMs = () => Date.now() } = {}) {
  const lockPath = `${statePath}.lock`;
  const reclaimPath = `${statePath}.lock.reclaim`;
  const dir = dirname(lockPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertNotSymlink(dir, 'lock directory');
  assertNotSymlink(lockPath, 'lock file');
  assertNotSymlink(reclaimPath, 'reclaim lock file');

  for (let attempt = 0; attempt < 3; attempt++) {
    const now = nowMs();
    const payload = {
      ownerId,
      acquiredAt: new Date(now).toISOString(),
      heartbeatAt: new Date(now).toISOString(),
      expiresAtMs: now + lockTtlMs,
    };
    try {
      writeExclusiveFileAtomic(lockPath, payload, 0o600);
      return lockPath;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      const holder = readLockFile(lockPath);
      if (holder && holder.ownerId === ownerId && !isLockExpired(holder, now, lockPath, lockTtlMs)) return lockPath;
      if (!isLockExpired(holder, now, lockPath, lockTtlMs)) {
        const expDesc = typeof holder?.expiresAtMs === 'number' ? new Date(holder.expiresAtMs).toISOString() : 'initializing';
        throw new StateStoreError(
          'concurrent-writer',
          `Gateway state ${statePath} is locked by active writer (owner=${holder?.ownerId ?? 'initializing'}, expiresAt=${expDesc}); drain the previous Hub generation or open in standby mode before promoting`,
          { lockPath, holder },
        );
      }
      // Serialize expired-lock reclamation under an exclusive reclaim mutex so two racing
      // candidates can never delete each other's newly acquired lock.
      if (!tryAcquireReclaimMutex(reclaimPath, ownerId, lockTtlMs, nowMs)) {
        throw new StateStoreError('concurrent-writer', `Gateway state ${statePath} lock reclamation already in progress`);
      }
      try {
        const recheckedNow = nowMs();
        const rechecked = readLockFile(lockPath);
        if (existsSync(lockPath) && !isLockExpired(rechecked, recheckedNow, lockPath, lockTtlMs)) {
          throw new StateStoreError(
            'concurrent-writer',
            `Gateway state ${statePath} was acquired by another writer (owner=${rechecked?.ownerId ?? 'initializing'}) during reclamation`,
            { lockPath, holder: rechecked },
          );
        }
        try { rmSync(lockPath, { force: true }); } catch {}
        const freshPayload = {
          ownerId,
          acquiredAt: new Date(recheckedNow).toISOString(),
          heartbeatAt: new Date(recheckedNow).toISOString(),
          expiresAtMs: recheckedNow + lockTtlMs,
        };
        writeExclusiveFileAtomic(lockPath, freshPayload, 0o600);
        return lockPath;
      } finally {
        releaseReclaimMutex(reclaimPath, ownerId);
      }
    }
  }
  throw new StateStoreError('concurrent-writer', `Failed to acquire exclusive writer lock for ${statePath}`);
}

function releaseExclusiveStoreLock(statePath, lockPath, ownerId, lockTtlMs = DEFAULT_LOCK_TTL_MS, nowMs = () => Date.now()) {
  if (!lockPath || !statePath || !existsSync(lockPath)) return;
  const reclaimPath = `${statePath}.lock.reclaim`;
  if (!tryAcquireReclaimMutex(reclaimPath, ownerId, lockTtlMs, nowMs)) {
    return;
  }

  try {
    const holder = readLockFile(lockPath);
    if (holder?.ownerId === ownerId) {
      rmSync(lockPath, { force: true });
    }
  } catch { /* Best-effort lock cleanup. */ }
  finally {
    releaseReclaimMutex(reclaimPath, ownerId);
  }
}

export function acquireGatewayFileLock(statePath, { purpose, lockTtlMs = DEFAULT_LOCK_TTL_MS } = {}) {
  const ownerId = `${purpose}-${randomUUID()}`;
  const now = () => Date.now();
  const lockPath = acquireExclusiveStoreLock(statePath, ownerId, { lockTtlMs, nowMs: now });
  const renew = () => renewExclusiveStoreLock(statePath, lockPath, ownerId, lockTtlMs, now);
  const timer = setInterval(() => { try { renew(); } catch {} }, Math.max(250, Math.floor(lockTtlMs / 3)));
  timer.unref();
  return {
    assertOwnership() {
      if (!renew()) {
        throw new StateStoreError('concurrent-writer', `Writer lock ownership lost for "${lockPath}" during ${purpose}`);
      }
    },
    release() {
      clearInterval(timer);
      releaseExclusiveStoreLock(statePath, lockPath, ownerId, lockTtlMs, now);
    },
  };
}

export function assertNoInterruptedRestore(...paths) {
  for (const path of paths.filter(Boolean)) {
    const marker = join(dirname(resolve(path)), '.restore-transition.json');
    if (existsSync(marker)) {
      throw new StateStoreError('incomplete-restore', `Incomplete restore transition journal "${marker}"; rerun restore to recover before opening Gateway state`);
    }
  }
}

export const resumeGuardPath = statePath => `${statePath}.resume-guard`;

/**
 * Streaming per-line NDJSON parser that enforces `maxLineBytes` strictly per line
 * (and on any incomplete line tail) without rejecting coalesced chunks of valid lines.
 */
export function createNdjsonLineParser({ maxLineBytes, onLine, onOversized }) {
  let tail = Buffer.alloc(0);
  let halted = false;

  return {
    push(chunk) {
      if (halted) return;
      const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      let offset = 0;
      while (!halted && offset < incoming.length) {
        const nl = incoming.indexOf(0x0a, offset);
        if (nl === -1) {
          const remLen = incoming.length - offset;
          if (tail.length + remLen > maxLineBytes) {
            halted = true;
            tail = Buffer.alloc(0);
            onOversized();
            return;
          }
          const slice = incoming.subarray(offset);
          tail = tail.length ? Buffer.concat([tail, slice]) : Buffer.from(slice);
          return;
        }
        const segLen = nl - offset;
        if (tail.length + segLen > maxLineBytes) {
          halted = true;
          tail = Buffer.alloc(0);
          onOversized();
          return;
        }
        const seg = incoming.subarray(offset, nl);
        const lineBuf = tail.length ? Buffer.concat([tail, seg]) : seg;
        tail = Buffer.alloc(0);
        offset = nl + 1;
        onLine(lineBuf);
      }
    },
    reset() {
      tail = Buffer.alloc(0);
      halted = false;
    },
    halt() {
      halted = true;
      tail = Buffer.alloc(0);
    },
  };
}

export function applyPagination(items, filter = {}) {
  const offset = Number.isInteger(filter.offset) && filter.offset > 0 ? filter.offset : 0;
  const limit = Number.isInteger(filter.limit) && filter.limit > 0 ? filter.limit : null;
  if (offset === 0 && limit === null) return items;
  return limit === null ? items.slice(offset) : items.slice(offset, offset + limit);
}

function summarizeAffectedRecords(doc) {
  const summary = {};
  const sampleIds = [];
  for (const col of COLLECTIONS) {
    const bucket = doc?.[col];
    if (!isPlainObject(bucket)) continue;
    const keys = Object.keys(bucket);
    if (!keys.length) continue;
    summary[col] = keys.length;
    for (const id of keys.slice(0, 5)) {
      sampleIds.push(`${col}/${id}`);
    }
  }
  return { counts: summary, sampleIds: sampleIds.slice(0, 15) };
}

function makeEmptyStore(nowIso, version = GATEWAY_STATE_SCHEMA_VERSION) {
  return {
    schemaVersion: version,
    storeId: randomUUID(),
    revision: 0,
    createdAt: nowIso,
    updatedAt: nowIso,
    machines: Object.create(null),
    sessions: Object.create(null),
    tasks: Object.create(null),
    handoffs: Object.create(null),
    assets: Object.create(null),
    hosts: Object.create(null),
    venueSources: Object.create(null),
    venues: Object.create(null),
    attachments: Object.create(null),
    threads: Object.create(null),
    knowledgePromotionNominations: Object.create(null),
    distillationJobs: Object.create(null),
  };
}

function normalizeLoadedStore(rawDoc, nowIso, version = GATEWAY_STATE_SCHEMA_VERSION) {
  // Preserve every unknown top-level field (N+1 contract) while ensuring required fields exist.
  const doc = { ...rawDoc };
  doc.schemaVersion = version;
  if (typeof doc.storeId !== 'string' || !doc.storeId) doc.storeId = randomUUID();
  if (!Number.isInteger(doc.revision) || doc.revision < 0) doc.revision = 0;
  if (typeof doc.createdAt !== 'string' || !doc.createdAt) doc.createdAt = nowIso;
  if (typeof doc.updatedAt !== 'string' || !doc.updatedAt) doc.updatedAt = nowIso;

  for (const col of COLLECTIONS) {
    const normalized = Object.create(null);
    if (isPlainObject(doc[col])) {
      for (const [id, rec] of Object.entries(doc[col])) {
        if (!isPlainObject(rec)) continue;
        const copy = structuredClone(rec);
        if (!Number.isInteger(copy.revision) || copy.revision < 1) copy.revision = 1;
        normalized[id] = copy;
      }
    }
    doc[col] = normalized;
  }
  return doc;
}

/**
 * Authoritative central state store for Aperture Gateway.
 * Persists fleet presence/rosters, active sessions, tasks/asks, handoff batons,
 * and machine-resident durable assets in a single schema-versioned atomic store
 * with pre-migration snapshot backups and N-1 / N+1 compatibility preservation.
 */
export function createGatewayStateStore({
  statePath = null,
  backupDir = null,
  supportedVersion = GATEWAY_STATE_SCHEMA_VERSION,
  autoMigrate = true,
  migrations = {},
  flushMode = 'sync',
  readOnly = false,
  standby = false,
  lockTtlMs = DEFAULT_LOCK_TTL_MS,
  lockNowMs = () => Date.now(),
  writeFileFn = atomicWriteJsonSecure,
  nowMs = () => Date.now(),
  isAutonomyPaused = null,
} = {}) {
  const resolvedPath = statePath ? resolve(statePath) : null;
  const resolvedBackupDir = backupDir
    ? resolve(backupDir)
    : (resolvedPath ? join(dirname(resolvedPath), 'backups') : null);
  const lockOwnerId = randomUUID();
  let writerLeaseId = Symbol('writer-lease');
  let insideWriterFence = false;
  let lockPath = null;
  let lockTimer = null;
  let lastLockRefreshMs = 0;
  let inStandby = Boolean(standby && !readOnly);

  let closed = false;
  let dirty = false;
  let lastMigration = null;
  let doc;
  let protectedRecords = [];

  function installSnapshot(next) {
    doc = next;
    protectedRecords = [];
    for (const collection of [...COLLECTIONS, 'claims', 'routines', 'commissioningOps']) {
      for (const [id, record] of Object.entries(doc[collection] || {})) {
        if (record?.schemaVersion === undefined) continue;
        const version = Number(record.schemaVersion);
        if (!Number.isInteger(version) || version < 1 || version > supportedVersion) {
          protectedRecords.push({ collection, id, serialized: JSON.stringify(record) });
        }
      }
    }
  }

  const currentIso = () => new Date(nowMs()).toISOString();

  function acquireLock() {
    const path = acquireExclusiveStoreLock(resolvedPath, lockOwnerId, { lockTtlMs, nowMs: lockNowMs });
    writerLeaseId = Symbol('writer-lease');
    return path;
  }

  function refreshLockIfDue() {
    if (!lockPath || !resolvedPath) return;
    const now = lockNowMs();
    if (now - lastLockRefreshMs < Math.max(250, Math.floor(lockTtlMs / 3))) return;
    try {
      if (renewExclusiveStoreLock(resolvedPath, lockPath, lockOwnerId, lockTtlMs, lockNowMs)) {
        lastLockRefreshMs = now;
      }
    } catch { /* Next write verifies lock ownership explicitly. */ }
  }

  function startLockHeartbeat() {
    if (!lockPath || !resolvedPath || lockTimer) return;
    lastLockRefreshMs = lockNowMs();
    const intervalMs = Math.max(250, Math.floor(lockTtlMs / 3));
    lockTimer = setInterval(() => {
      if (closed || !lockPath) return;
      try {
        if (renewExclusiveStoreLock(resolvedPath, lockPath, lockOwnerId, lockTtlMs, lockNowMs)) {
          lastLockRefreshMs = lockNowMs();
          return;
        }
        // Lock expired (e.g. after host sleep) or was superseded by another writer:
        // safely reacquire + reload from disk if clean, or step down to standby if another live writer owns it.
        if (!dirty && resolvedPath) {
          try {
            lockPath = acquireLock();
            loadSnapshotFromDisk({ allowPersist: true });
            lastLockRefreshMs = lockNowMs();
            return;
          } catch { /* Another active writer holds the lock; step down to standby below. */ }
        }
        inStandby = true;
        stopLockHeartbeat();
        lockPath = null;
      } catch { /* Next write verifies lock ownership explicitly. */ }
    }, intervalMs);
    lockTimer.unref();
  }

  function stopLockHeartbeat() {
    if (lockTimer) {
      clearInterval(lockTimer);
      lockTimer = null;
    }
  }

  function backupSnapshotPath(tag) {
    if (!resolvedBackupDir) return null;
    const base = resolvedPath ? basename(resolvedPath, '.json') : 'gateway-state';
    const stamp = new Date(nowMs()).toISOString().replaceAll(/[:.]/gu, '-');
    const safeTag = String(tag || 'snapshot').replaceAll(/[^a-zA-Z0-9._-]/gu, '-');
    return join(resolvedBackupDir, `${base}.${safeTag}-${stamp}-${randomBytes(3).toString('hex')}.json`);
  }

  function writeBackupSnapshot(sourceDoc, tag) {
    const outPath = backupSnapshotPath(tag);
    if (!outPath) return null;
    writeFileFn(outPath, sourceDoc, 0o600);
    return outPath;
  }

  function loadSnapshotFromDisk({ allowPersist }) {
    assertNoInterruptedRestore(resolvedPath);
    const nowIso = currentIso();
    if (!resolvedPath || !existsSync(resolvedPath)) {
      installSnapshot(makeEmptyStore(nowIso, supportedVersion));
      if (resolvedPath && allowPersist) writeFileFn(resolvedPath, doc, 0o600);
      return;
    }
    assertNotSymlink(resolvedPath, 'state file');
    const text = readFileSync(resolvedPath, 'utf8').replace(/^\uFEFF/u, '');
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      throw new StateStoreError('corrupt-state', `Failed to parse Gateway state file ${resolvedPath}: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      throw new StateStoreError('corrupt-state', `Invalid JSON object in Gateway state file ${resolvedPath}`);
    }

    const rawVer = parsed.schemaVersion;
    if (rawVer !== undefined && rawVer !== null && (!Number.isInteger(rawVer) || rawVer < 1)) {
      throw new StateStoreError('corrupt-state', `Invalid schemaVersion (${String(rawVer)}) in ${resolvedPath}`);
    }

    const effectiveVer = rawVer ?? 0;
    if (effectiveVer > supportedVersion) {
      const affected = summarizeAffectedRecords(parsed);
      const base = basename(resolvedPath, '.json');
      const latestBackup = findLatestBackup(resolvedBackupDir, base);
      const affectedDesc = Object.keys(affected.counts).length
        ? Object.entries(affected.counts).map(([k, v]) => `${k}=${v}`).join(', ')
        : 'no records';
      const sampleDesc = affected.sampleIds.length ? ` [${affected.sampleIds.join(', ')}]` : '';
      const backupHint = latestBackup
        ? `Restore pre-migration backup: ${latestBackup}`
        : `No backup found in ${resolvedBackupDir || dirname(resolvedPath)}`;
      throw new StateStoreError(
        'unsupported-schema-version',
        `Refusing activation: Gateway state ${resolvedPath} uses schemaVersion ${effectiveVer} (this release supports <= ${supportedVersion}). Affected records: ${affectedDesc}${sampleDesc}. ${backupHint}`,
        {
          filePath: resolvedPath,
          schemaVersion: effectiveVer,
          supportedVersion,
          affected,
          backupPath: latestBackup,
          backupDir: resolvedBackupDir,
        },
      );
    }

    let working = parsed;
    if (effectiveVer < supportedVersion) {
      if (!autoMigrate) {
        throw new StateStoreError(
          'migration-required',
          `Gateway state ${resolvedPath} requires migration from v${effectiveVer} to v${supportedVersion} (autoMigrate=false)`,
        );
      }
      if (!allowPersist) {
        for (let v = effectiveVer; v < supportedVersion; v++) {
          if (typeof migrations[v] === 'function') {
            working = migrations[v](structuredClone(working));
          }
        }
        installSnapshot(normalizeLoadedStore(working, nowIso, supportedVersion));
        return;
      }
      const backupPath = writeBackupSnapshot(parsed, `pre-migrate-v${effectiveVer}-to-v${supportedVersion}`);
      for (let v = effectiveVer; v < supportedVersion; v++) {
        if (typeof migrations[v] === 'function') {
          working = migrations[v](structuredClone(working));
        }
      }
      installSnapshot(normalizeLoadedStore(working, nowIso, supportedVersion));
      writeFileFn(resolvedPath, doc, 0o600);
      lastMigration = { fromVersion: effectiveVer, toVersion: supportedVersion, backupPath };
      return;
    }

    installSnapshot(normalizeLoadedStore(working, nowIso, supportedVersion));
  }

  function loadInitial() {
    assertNoInterruptedRestore(resolvedPath);
    if (resolvedPath && !readOnly && !inStandby) {
      lockPath = acquireLock();
    }
    try {
      loadSnapshotFromDisk({ allowPersist: !readOnly && !inStandby });
      if (lockPath) startLockHeartbeat();
    } catch (err) {
      stopLockHeartbeat();
      releaseExclusiveStoreLock(resolvedPath, lockPath, lockOwnerId, lockTtlMs, lockNowMs);
      lockPath = null;
      throw err;
    }
  }

  loadInitial();

  function promoteToWriter() {
    assertOpen();
    if (readOnly) throw new StateStoreError('read-only', 'Cannot promote a read-only Gateway state store');
    if (dirty) {
      throw new StateStoreError('conflict', 'Cannot reacquire writer lock while unflushed dirty state exists');
    }
    if (!inStandby && lockPath) {
      const holder = readLockFile(lockPath);
      if (holder?.ownerId === lockOwnerId && !isLockExpired(holder, lockNowMs(), lockPath, lockTtlMs)) {
        return { promoted: true, revision: doc.revision };
      }
    }
    if (resolvedPath) {
      lockPath = acquireLock();
    }
    try {
      loadSnapshotFromDisk({ allowPersist: true });
      inStandby = false;
      if (lockPath) startLockHeartbeat();
      return { promoted: true, revision: doc.revision };
    } catch (err) {
      stopLockHeartbeat();
      releaseExclusiveStoreLock(resolvedPath, lockPath, lockOwnerId, lockTtlMs, lockNowMs);
      lockPath = null;
      throw err;
    }
  }

  function assertOpen() {
    if (closed) {
      throw new StateStoreError('store-closed', 'Gateway state store is closed');
    }
  }

  function assertWritable() {
    assertOpen();
    assertNoInterruptedRestore(resolvedPath);
    if (readOnly) {
      throw new StateStoreError('read-only', 'Gateway state store was opened read-only');
    }
    if (inStandby) {
      throw new StateStoreError('standby-writer', 'Gateway state store is in standby mode awaiting writer handover');
    }
    if (lockPath) {
      const holder = readLockFile(lockPath);
      if (!holder || holder.ownerId !== lockOwnerId || isLockExpired(holder, lockNowMs(), lockPath, lockTtlMs)) {
        throw new StateStoreError(
          'concurrent-writer',
          `Gateway state writer lock is missing, expired, or owned by another writer (owner=${holder?.ownerId ?? 'none'})`,
        );
      }
    }
  }

  function captureWriterFence() {
    assertWritable();
    const id = writerLeaseId;
    const assert = () => {
      assertWritable();
      if (writerLeaseId !== id) throw new StateStoreError('concurrent-writer', 'Gateway writer lease changed during the operation');
    };
    return {
      id,
      assert,
      run(fn) {
        assert();
        if (!lockPath || insideWriterFence) return fn();
        const reclaimPath = `${resolvedPath}.lock.reclaim`;
        if (!tryAcquireReclaimMutex(reclaimPath, lockOwnerId, lockTtlMs, lockNowMs)) {
          throw new StateStoreError('concurrent-writer', 'Gateway state writer takeover is in progress');
        }
        try {
          assert();
          insideWriterFence = true;
          return fn();
        } finally {
          insideWriterFence = false;
          releaseReclaimMutex(reclaimPath, lockOwnerId);
        }
      },
    };
  }

  function withWriterLease(fn) {
    const fence = captureWriterFence();
    return fence.run(() => fn(fence.assert));
  }

  function withWriterFence(write) {
    assertWritable();
    if (!lockPath) return write();
    return captureWriterFence().run(() => {
      const now = lockNowMs();
      const holder = readLockFile(lockPath);
      if (!holder || holder.ownerId !== lockOwnerId || isLockExpired(holder, now, lockPath, lockTtlMs)) {
        throw new StateStoreError(
          'concurrent-writer',
          `Gateway state writer lock expired or was superseded before persistence (owner=${holder?.ownerId ?? 'none'})`,
        );
      }
      const result = write();
      if (now - lastLockRefreshMs >= Math.max(250, Math.floor(lockTtlMs / 3))) {
        try {
          atomicWriteJsonSecure(lockPath, {
            ownerId: lockOwnerId,
            acquiredAt: holder.acquiredAt || new Date(now).toISOString(),
            heartbeatAt: new Date(now).toISOString(),
            expiresAtMs: now + lockTtlMs,
          }, 0o600);
          lastLockRefreshMs = now;
        } catch { /* Next write verifies lock ownership explicitly. */ }
      }
      return result;
    });
  }

  function writePersistedStateFenced({ durable = false } = {}) {
    if (resolvedPath) withWriterFence(() => writeFileFn(resolvedPath, doc, 0o600, { durable }));
  }

  function commitMutation(rollback = null, { durable = false, flushNow = false } = {}) {
    try {
      assertWritable();
      for (const { collection, id, serialized } of protectedRecords) {
        if (JSON.stringify(doc[collection]?.[id]) !== serialized) {
          throw new StateStoreError('incompatible-schema', `${collection}/${id} is write-blocked pending version-aware repair`);
        }
      }
    } catch (err) {
      if (typeof rollback === 'function') {
        try { rollback(); } catch {}
      }
      throw err;
    }
    const prevRevision = doc.revision;
    const prevUpdatedAt = doc.updatedAt;
    const prevDirty = dirty;
    doc.revision += 1;
    doc.updatedAt = currentIso();
    dirty = true;
    if (resolvedPath && (flushMode === 'sync' || durable || flushNow)) {
      try {
        writePersistedStateFenced({ durable });
        dirty = false;
      } catch (err) {
        doc.revision = prevRevision;
        doc.updatedAt = prevUpdatedAt;
        dirty = prevDirty;
        if (typeof rollback === 'function') {
          try { rollback(); } catch {}
        }
        throw err;
      }
    }
  }

  // --- Knowledge Distillation ---

  const distillationJobKey = ({ topicKey, sourceThreadId }) => `${topicKey}/${sourceThreadId}`;

  function queueDistillationJob(job, limit) {
    assertWritable();
    const record = assertBoundedJson(job, 'distillation job');
    const jobs = doc.distillationJobs;
    const key = distillationJobKey(record);
    const previous = jobs[key];
    if (!previous && Object.keys(jobs).length >= limit) {
      throw new StateStoreError('queue-full', `Knowledge Distillation queue is full (${limit}); deferring new distillation job`);
    }
    jobs[key] = { ...previous, ...record };
    commitMutation(() => {
      if (previous) jobs[key] = previous;
      else delete jobs[key];
    }, { flushNow: true });
    return { durable: Boolean(resolvedPath) };
  }

  function peekDistillationJob() {
    assertOpen();
    const key = Object.keys(doc.distillationJobs)[0];
    return key === undefined ? null : structuredClone(doc.distillationJobs[key]);
  }

  function completeDistillationJob(job) {
    assertWritable();
    const jobs = doc.distillationJobs;
    const key = distillationJobKey(job);
    const existing = jobs[key];
    if (existing?.jobId !== job.jobId) return;
    delete jobs[key];
    commitMutation(() => { jobs[key] = existing; }, { flushNow: true });
  }

  function countDistillationJobs() {
    assertOpen();
    return Object.keys(doc.distillationJobs).length;
  }

  function listDistillationJobTopicKeys() {
    assertOpen();
    return [...new Set(Object.values(doc.distillationJobs).map(job => job.topicKey))];
  }

  function publishPromotionNomination(spec) {
    assertWritable();
    const card = assertBoundedJson(spec, 'promotion nomination');
    const targets = Object.entries(card.targetRevisions || {});
    if (card.kind !== 'standalone' || card.proposalAction !== 'knowledge.promote' || targets.length !== 1
      || !/^wiki:topics\/[a-z0-9_-]+\.md$/u.test(targets[0][0]) || typeof targets[0][1] !== 'string' || !targets[0][1]) {
      throw new StateStoreError('invalid-input', 'Promotion nomination must target one Working Wiki topic revision');
    }
    const nominationId = `promotion-${createHash('sha256').update(JSON.stringify(targets)).digest('hex')}`;
    const nominations = doc.knowledgePromotionNominations;
    if (nominations[nominationId]) return structuredClone(nominations[nominationId]);
    const record = { ...card, nominationId, createdAt: currentIso(), revision: 1 };
    nominations[nominationId] = record;
    commitMutation(() => { delete nominations[nominationId]; });
    return structuredClone(record);
  }

  function listPromotionNominations({ limit = 100, offset = 0 } = {}) {
    assertOpen();
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !Number.isSafeInteger(offset) || offset < 0) {
      throw new StateStoreError('invalid-input', 'Expected a nomination limit of 1–100 and a non-negative offset');
    }
    const newestFirst = Object.values(doc.knowledgePromotionNominations).reverse();
    return structuredClone(newestFirst.slice(offset, offset + limit));
  }

  function publishPlanSweepCard(spec) {
    assertWritable();
    const card = assertBoundedJson(spec, 'Plan sweep card');
    const previous = doc.latestPlanSweepCard;
    const targets = revisions => JSON.stringify(Object.entries(revisions || {}).sort(([a], [b]) => a.localeCompare(b)));
    if (previous && targets(previous.targetRevisions) === targets(card.targetRevisions)) {
      return structuredClone(previous);
    }
    doc.latestPlanSweepCard = {
      ...previous,
      ...card,
      cardId: 'plan-sweep',
      proposalRevision: (previous?.proposalRevision ?? 0) + 1,
      createdAt: currentIso(),
    };
    commitMutation(() => {
      if (previous === undefined) delete doc.latestPlanSweepCard;
      else doc.latestPlanSweepCard = previous;
    }, { flushNow: true });
    return structuredClone(doc.latestPlanSweepCard);
  }

  function getPlanSweepCard() {
    assertOpen();
    return structuredClone(doc.latestPlanSweepCard ?? null);
  }

  // --- Summary & Lifecycle ---

  function summary() {
    assertOpen();
    const now = nowMs();
    let onlineMachines = 0;
    for (const m of Object.values(doc.machines)) {
      if (m.status === 'online') onlineMachines += 1;
    }
    let activeLeasedAssets = 0;
    for (const a of Object.values(doc.assets)) {
      if (isLeaseLive(a.lease, now)) activeLeasedAssets += 1;
    }
    let queuedTasks = 0;
    let activeTasks = 0;
    for (const t of Object.values(doc.tasks)) {
      if (t.status === 'queued') queuedTasks += 1;
      else if (t.status === 'claimed' || t.status === 'running' || t.status === 'waiting') activeTasks += 1;
    }
    let pendingHandoffs = 0;
    for (const h of Object.values(doc.handoffs)) {
      if (h.status === 'pending' || h.status === 'claimed') pendingHandoffs += 1;
    }
    return {
      schemaVersion: doc.schemaVersion,
      storeId: doc.storeId,
      revision: doc.revision,
      standby: inStandby,
      updatedAt: doc.updatedAt,
      counts: {
        machines: Object.keys(doc.machines).length,
        onlineMachines,
        sessions: Object.keys(doc.sessions).length,
        tasks: Object.keys(doc.tasks).length,
        queuedTasks,
        activeTasks,
        handoffs: Object.keys(doc.handoffs).length,
        pendingHandoffs,
        assets: Object.keys(doc.assets).length,
        activeLeasedAssets,
        hosts: Object.keys(doc.hosts || {}).length,
        venueSources: Object.keys(doc.venueSources || {}).length,
        venues: Object.keys(doc.venues || {}).length,
        attachments: Object.values(doc.attachments || {}).filter(a => {
          if (a.status !== 'attached') return false;
          const v = (doc.venues || {})[a.venueId];
          return Boolean(v && isLeaseLive(v.lease, now) && (!v.lease?.sessionId || v.lease.sessionId === a.sessionId));
        }).length,
      },
      lastMigration: lastMigration ? structuredClone(lastMigration) : null,
    };
  }

  function createBackup(reason = 'manual', {
    computePoolStore = null,
    computePoolStorePath = resolvedPath ? `${resolvedPath}.compute-pools.sqlite` : null,
    agendaStorePath = resolvedPath && `${resolvedPath}.agenda.sqlite`, snapshotAgenda,
    forumStore = null, forumStorePath = resolvedPath && `${resolvedPath}.forum.sqlite`,
    agentQueueStore = null, agentQueueStorePath = resolveAgentQueueStorePath(resolvedPath), requireAgentQueueSnapshot = false,
    routinesStore = null, routinesStorePath = resolvedPath && `${resolvedPath}.routines.sqlite`,
    routingIntakeStore = null, routingIntakeStorePath = resolvedPath && `${resolvedPath}.intake.sqlite`,
    forgeStorePath = resolvedPath && `${resolvedPath}.forges.sqlite`,
  } = {}) {
    const fence = captureWriterFence();
    if (!resolvedBackupDir) {
      throw new StateStoreError('invalid-input', 'Backup requires a persistent statePath or backupDir');
    }
    return fence.run(() => {
      const backupPath = backupSnapshotPath(`backup-${reason}`);
      mkdirSync(resolvedBackupDir, { recursive: true, mode: 0o700 });
      assertNotSymlink(resolvedBackupDir, 'directory');
      const agendaBackupPath = `${backupPath}.agenda.sqlite`;
      const forumBackupPath = `${backupPath}.forum.sqlite`;
      const agentQueueBackupPath = resolveAgentQueueStorePath(backupPath);
      const routinesBackupPath = `${backupPath}.routines.sqlite`;
      const intakeBackupPath = `${backupPath}.intake.sqlite`;
      const forgeBackupPath = `${backupPath}.forges.sqlite`;
      const computeBackupPath = `${backupPath}.compute-pools.sqlite`;
      let hasAgenda;
      let hasForum;
      let hasQueues;
      let hasRoutines;
      let hasIntake;
      let hasCompute;
      let hasForge;
      let wroteJson;
      try {
        if (agendaStorePath && agendaStorePath !== ':memory:') assertNotSymlink(agendaStorePath, 'Agenda state file');
        if (forumStorePath) assertNotSymlink(forumStorePath, 'Forum state file');
        if (agentQueueStorePath) assertNotSymlink(agentQueueStorePath, 'Agent queue state file');
        if (routinesStorePath && routinesStorePath !== ':memory:') assertNotSymlink(routinesStorePath, 'Routines state file');
        hasAgenda = snapshotAgenda ? snapshotAgenda(agendaBackupPath)
          : agendaStorePath && snapshotAgendaFile(agendaStorePath, agendaBackupPath);
        validateAgendaAssignments(hasAgenda ? agendaBackupPath : null, doc.sessions, (code, message) => new StateStoreError(code, message));
        if (forumStore || (forumStorePath && existsSync(forumStorePath))) {
          if (forumStore) forumStore.snapshot(forumBackupPath);
          else snapshotForumDatabase(forumStorePath, forumBackupPath);
          hasForum = true;
        }
        if (agentQueueStore || (agentQueueStorePath && existsSync(agentQueueStorePath))) {
          if (agentQueueStore) agentQueueStore.snapshot(agentQueueBackupPath);
          else snapshotAgentQueueDatabase(agentQueueStorePath, agentQueueBackupPath);
          hasQueues = true;
        }
        if (requireAgentQueueSnapshot && !hasQueues) {
          throw new StateStoreError('incomplete-backup', 'Configured agent queue SQLite database not found');
        }
        if (routinesStore) hasRoutines = routinesStore.snapshot(routinesBackupPath) !== false;
        else if (routinesStorePath) hasRoutines = snapshotRoutinesDatabase(routinesStorePath, routinesBackupPath);
        if (routingIntakeStorePath && routingIntakeStorePath !== ':memory:') assertSafeDatabasePaths(routingIntakeStorePath);
        if (routingIntakeStore) hasIntake = routingIntakeStore.snapshot(intakeBackupPath) !== false;
        else if (routingIntakeStorePath && routingIntakeStorePath !== ':memory:' && existsSync(routingIntakeStorePath)) {
          hasIntake = snapshotRoutingIntakeDatabase(routingIntakeStorePath, intakeBackupPath);
        }
        if (forgeStorePath && forgeStorePath !== ':memory:') {
          assertNotSymlink(forgeStorePath, 'Forge state file');
          if (existsSync(forgeStorePath)) {
            snapshotSqliteDatabase(forgeStorePath, forgeBackupPath);
            hasForge = true;
          }
        }
        if (computePoolStore) hasCompute = computePoolStore.snapshot(computeBackupPath) !== false;
        else if (computePoolStorePath && computePoolStorePath !== ':memory:') {
          hasCompute = snapshotComputeDatabase(computePoolStorePath, computeBackupPath);
        }
        fence.assert();
        const gatewayBackup = { ...(hasAgenda && { agendaSnapshot: true }), ...(hasForum && { forumSnapshot: true }),
          ...(hasQueues && { agentQueueSnapshot: true }),
          ...(hasRoutines && { routinesSnapshot: true }), ...(hasCompute && { computeSnapshot: true }),
          ...(hasIntake && { intakeSnapshot: true }),
          ...(hasForge && { forgeSnapshot: true }) };
        writeFileFn(backupPath, encodeGatewayStateBackup(doc, gatewayBackup), 0o600);
        wroteJson = true;
        fence.assert();
        return { backupPath, ...(hasAgenda && { agendaBackupPath }), ...(hasForum && { forumBackupPath }),
          ...(hasQueues && { agentQueueBackupPath }),
          ...(hasRoutines && { routinesBackupPath }), ...(hasForge && { forgeBackupPath }),
          ...(hasIntake && { intakeBackupPath }),
          ...(hasCompute && { computeBackupPath }),
          schemaVersion: doc.schemaVersion, revision: doc.revision, createdAt: currentIso() };
      } catch (error) {
        if (hasAgenda) rmSync(agendaBackupPath, { force: true });
        if (hasForum) rmSync(forumBackupPath, { force: true });
        if (hasQueues) rmSync(agentQueueBackupPath, { force: true });
        if (hasRoutines) rmSync(routinesBackupPath, { force: true });
        if (hasIntake) rmSync(intakeBackupPath, { force: true });
        if (hasForge) rmSync(forgeBackupPath, { force: true });
        if (hasCompute) rmSync(computeBackupPath, { force: true });
        if (wroteJson) rmSync(backupPath, { force: true });
        throw error;
      }
    });
  }

  function flush() {
    if (resolvedPath && dirty) {
      assertWritable();
      writePersistedStateFenced();
      dirty = false;
      return { flushed: true, revision: doc.revision };
    }
    return { flushed: false, revision: doc.revision };
  }

  function close() {
    if (closed) return { closed: true, revision: doc.revision };
    try {
      flush();
    } finally {
      closed = true;
      stopLockHeartbeat();
      releaseExclusiveStoreLock(resolvedPath, lockPath, lockOwnerId, lockTtlMs, lockNowMs);
      lockPath = null;
    }
    return { closed: true, revision: doc.revision };
  }

  // --- Machines (Fleet Presence & Capability Rosters) ---

  function upsertMachine({
    machineId,
    principal = null,
    status = 'online',
    roles = undefined,
    capabilities = undefined,
    providers = undefined,
    platform = undefined,
    blueprintVenuePolicy = undefined,
    generation = undefined,
    metadata = undefined,
    expectedRevision = undefined,
  }) {
    assertWritable();
    assertValidName(machineId, 'machineId');
    assertValidEnum(status, MACHINE_STATUSES, 'machine status');
    const existing = doc.machines[machineId] || null;
    assertBlueprintVenuePolicyVersion(machineId, existing?.blueprintVenuePolicy);
    assertBlueprintVenuePolicyVersion(machineId, blueprintVenuePolicy);
    if (existing) checkExpectedRevision(existing, expectedRevision, `machines/${machineId}`);
    else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `machines/${machineId}`);
    }

    const nowIso = currentIso();
    const patch = {
      machineId,
      status,
      ...(principal !== null ? { principal: String(principal) } : {}),
      ...(roles !== undefined ? { roles: normalizeStringList(roles) } : {}),
      ...(capabilities !== undefined ? { capabilities: normalizeStringList(capabilities) } : {}),
      ...(providers !== undefined ? { providers: Array.isArray(providers) ? structuredClone(providers) : [] } : {}),
      ...(platform !== undefined ? { platform: isPlainObject(platform) ? structuredClone(platform) : null } : {}),
      ...(generation !== undefined ? { generation: Number.isSafeInteger(generation) && generation >= 1 ? generation : 1 } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      lastSeenAt: nowIso,
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const base = existing || {
      machineId,
      principal: principal ? String(principal) : null,
      status,
      roles: [],
      capabilities: [],
      providers: [],
      platform: null,
      generation: 1,
      metadata: {},
      firstSeenAt: nowIso,
      lastSeenAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };
    const next = deepMergePreservingUnknown(base, patch);
    if (blueprintVenuePolicy !== undefined) {
      next.blueprintVenuePolicy = mergeBlueprintVenuePolicy(
        existing?.blueprintVenuePolicy, structuredClone(blueprintVenuePolicy),
      );
    }
    doc.machines[machineId] = next;
    commitMutation(() => {
      if (existing) doc.machines[machineId] = existing;
      else delete doc.machines[machineId];
    });
    return structuredClone(doc.machines[machineId]);
  }

  function getMachine(machineId) {
    assertOpen();
    assertValidName(machineId, 'machineId');
    return doc.machines[machineId] ? structuredClone(doc.machines[machineId]) : null;
  }

  function listMachines(filter = {}) {
    assertOpen();
    const out = [];
    for (const m of Object.values(doc.machines)) {
      if (filter.status && m.status !== filter.status) continue;
      if (filter.principal && m.principal !== filter.principal) continue;
      if (filter.capability && !(Array.isArray(m.capabilities) && m.capabilities.includes(filter.capability))) continue;
      if (filter.service && !(Array.isArray(m.providers) && m.providers.some(p => p.service === filter.service))) continue;
      out.push(structuredClone(m));
    }
    out.sort((a, b) => a.machineId.localeCompare(b.machineId));
    return applyPagination(out, filter);
  }

  // --- Sessions (Active Agent Sessions) ---

  function upsertSession({
    sessionId,
    machineId,
    owner = null,
    provider = undefined,
    status = 'active',
    title = undefined,
    activity = undefined,
    worktreeAssetId = undefined,
    containerId = undefined,
    generation = undefined,
    metadata = undefined,
    expectedRevision = undefined,
  }, { resetTaskAdmission = false, beforeWrite, bridgePrincipal, bridgeQueueStopVerifiable } = {}) {
    assertWritable();
    assertValidId(sessionId, 'sessionId');
    assertValidName(machineId, 'machineId');
    assertValidEnum(status, SESSION_STATUSES, 'session status');
    const existing = doc.sessions[sessionId] || null;
    assertCurrentAhpSchema(existing, `Session "${sessionId}"`, StateStoreError);
    if (existing) checkExpectedRevision(existing, expectedRevision, `sessions/${sessionId}`);
    else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `sessions/${sessionId}`);
    }

    const nowIso = currentIso();
    const patch = {
      sessionId,
      machineId,
      provider: String(provider || existing?.provider || 'bridge'),
      status,
      ...(resetTaskAdmission ? { admittedThreadId: null, taskAdmissionAmbiguous: false } : {}),
      ...(existing?.freshQueueAdmission && (
        ['draining', 'closed'].includes(status) || machineId !== existing.machineId
        || (owner !== null && owner !== existing.owner)
        || (generation !== undefined && generation !== existing.generation)
        || (metadata && Object.hasOwn(metadata, 'hostId') && metadata.hostId !== existing.metadata?.hostId)
      ) ? { freshQueueAdmission: false } : {}),
      ...(owner !== null ? { owner: String(owner) } : {}),
      ...(bridgePrincipal !== undefined ? { bridgePrincipal } : {}),
      ...(bridgeQueueStopVerifiable !== undefined ? { bridgeQueueStopVerifiable } : {}),
      ...(existing?.hostCloseConfirmed === true && status !== 'closed' ? { hostCloseConfirmed: false } : {}),
      ...(existing?.status === 'closed' && status !== 'closed'
        ? { closeAcceptedRevision: null, hostLossConfirmed: false, executionEndConfirmed: false } : {}),
      ...(title !== undefined ? { title: String(title) } : {}),
      ...(activity !== undefined ? { activity: activity === null ? null : String(activity) } : {}),
      ...(worktreeAssetId !== undefined ? { worktreeAssetId: worktreeAssetId === null ? null : assertValidId(worktreeAssetId, 'worktreeAssetId') } : {}),
      ...(containerId !== undefined ? { containerId: containerId === null ? null : String(containerId) } : {}),
      ...(generation !== undefined ? { generation: Number.isSafeInteger(generation) && generation >= 1 ? generation : 1 } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      ...(!existing?.loadedGuidanceFingerprint && metadata?.hostId ? guidanceFields(doc.hosts?.[metadata.hostId], existing) : {}),
      lastHeartbeatAt: nowIso,
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const base = existing || {
      schemaVersion: 1,
      sessionId,
      machineId,
      owner: owner ? String(owner) : null,
      provider: String(provider || 'bridge'),
      status,
      title: '',
      activity: null,
      worktreeAssetId: null,
      containerId: null,
      generation: 1,
      metadata: {},
      createdAt: nowIso,
      updatedAt: nowIso,
      lastHeartbeatAt: nowIso,
      revision: 0,
    };
    const record = deepMergePreservingUnknown(base, patch);
    beforeWrite?.(existing);
    return saveSessionRecord(sessionId, existing, record);
  }

  function saveSessionRecord(sessionId, previous, record, { freshExecutionEnd = false } = {}) {
    const reopened = previous && ['closed', 'failed', 'error'].includes(previous.status)
      && !['closed', 'failed', 'error'].includes(record.status);
    if (!previous || reopened) {
      const priorBirth = Date.parse(previous?.createdAt);
      record.createdAt = Number.isFinite(priorBirth)
        ? new Date(Math.max(priorBirth + 1, Date.parse(record.updatedAt))).toISOString() : record.updatedAt;
      record.queueAwareRevision = record.revision;
      if (reopened) {
        if (!freshExecutionEnd) record.executionEndConfirmed = false;
        record.admittedThreadId = null;
        record.taskAdmissionAmbiguous = false;
        record.bridgeExecutionEndConfirmed = false;
        if (record.metadata && (Object.hasOwn(record.metadata, 'bridgeTermination')
          || Object.hasOwn(record.metadata, 'hostCloseAcknowledged'))) {
          const { bridgeTermination, hostCloseAcknowledged, ...metadata } = record.metadata;
          record.metadata = metadata;
        }
        if (hasBridgeSatelliteBinding(previous) && record.metadata?.bridgeInstanceId === previous.metadata?.bridgeInstanceId
          && record.metadata?.bridgeCreateId === previous.metadata?.bridgeCreateId) {
          const { bridgeInstanceId, bridgeCreateId, backend, callerPrincipal, ...metadata } = record.metadata ?? {};
          record.metadata = metadata;
          delete record.bridgePrincipal;
          delete record.bridgeQueueStopVerifiable;
        }
      }
    } else {
      Object.assign(record, advanceQueueAwareRevision(previous, record.revision));
    }
    if (record.bridgeSuspensionConfirmed && (reopened || !['suspended', 'draining'].includes(record.status)
      || record.machineId !== previous?.machineId || record.generation !== previous?.generation
      || record.metadata?.bridgeInstanceId !== previous?.metadata?.bridgeInstanceId)) {
      record.bridgeSuspensionConfirmed = false;
    }
    const threads = doc.threads;
    const cleared = [];
    const pendingHostClose = Array.isArray(record.pendingHostCloseIds) && record.pendingHostCloseIds.length > 0;
    if (record.status === 'closed' && !pendingHostClose && threads) {
      for (const [id, thread] of Object.entries(threads)) {
        if (thread?.activeSessionId !== sessionId) continue;
        cleared.push([id, thread]);
        threads[id] = { ...thread, activeSessionId: null, previousActiveSessionId: sessionId,
          previousActiveExecutionRevision: thread.executionRevision ?? 1,
          updatedAt: record.updatedAt, revision: (thread.revision ?? 0) + 1 };
      }
    }
    doc.sessions[sessionId] = record;
    commitMutation(() => {
      if (previous) doc.sessions[sessionId] = previous;
      else delete doc.sessions[sessionId];
      for (const [id, thread] of cleared) threads[id] = thread;
    });
    return structuredClone(record);
  }

  function trackSessionQueue(sessionId) {
    assertWritable();
    const previous = getSession(sessionId);
    if (!previous) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    assertCurrentAhpSchema(previous, `Session "${sessionId}"`, StateStoreError);
    if (previous.queueAwareRevision === previous.revision) return;
    doc.sessions[sessionId] = { ...previous, queueAwareRevision: previous.revision };
    commitMutation(() => { doc.sessions[sessionId] = previous; }, { durable: true });
  }

  function updateSessionMetadata(sessionId, metadata, expectedRevision) {
    assertWritable();
    assertValidId(sessionId, 'sessionId');
    const previous = doc.sessions[sessionId];
    if (!previous) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    assertCurrentAhpSchema(previous, `Session "${sessionId}"`, StateStoreError);
    checkExpectedRevision(previous, expectedRevision, `sessions/${sessionId}`);
    const revision = previous.revision + 1;
    const record = deepMergePreservingUnknown(previous, {
      metadata: assertBoundedJson(metadata, 'metadata'), updatedAt: currentIso(),
      revision, ...advanceQueueAwareRevision(previous, revision),
    });
    doc.sessions[sessionId] = record;
    commitMutation(() => { doc.sessions[sessionId] = previous; });
    return structuredClone(record);
  }

  function updateSessionStatus(sessionId, {
    status,
    activity = undefined,
    title = undefined,
    metadata = undefined,
    agendaProvenance = undefined,
    hostCloseConfirmed = false,
    retirementNeedsSettlement = undefined,
    settlementRecoveryActive = undefined,
    lifecycleGeneration = undefined,
    agendaAssignmentId = undefined,
    expectedRevision = undefined,
  }, { forumBound, hostClosed = false, pendingHostCloseIds, compensatedInstantiation = false, guidanceReloadReceipt,
    freshQueueAdmission, closeAcceptedRevision, hostLossConfirmed, executionEndConfirmed,
    bridgeExecutionEndConfirmed, bridgeSuspensionConfirmed, bridgePrincipal, bridgeQueueStopVerifiable } = {}) {
    assertWritable();
    assertValidId(sessionId, 'sessionId');
    assertValidEnum(status, SESSION_STATUSES, 'session status');
    const existing = doc.sessions[sessionId];
    if (!existing) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    assertCurrentAhpSchema(existing, `Session "${sessionId}"`, StateStoreError);
    checkExpectedRevision(existing, expectedRevision, `sessions/${sessionId}`);

    const nowIso = currentIso();
    const patch = {
      status,
      ...(forumBound !== undefined ? { forumBound } : {}),
      ...(closeAcceptedRevision !== undefined ? { closeAcceptedRevision }
        : existing.status === 'closed' && status !== 'closed' ? { closeAcceptedRevision: null } : {}),
      ...(hostLossConfirmed !== undefined ? { hostLossConfirmed: hostLossConfirmed === true }
        : existing.status === 'closed' && status !== 'closed' ? { hostLossConfirmed: false } : {}),
      ...(bridgeExecutionEndConfirmed === true ? { bridgeExecutionEndConfirmed: true } : {}),
      ...(bridgeSuspensionConfirmed === true && status === 'suspended' ? { bridgeSuspensionConfirmed: true } : {}),
      ...(bridgePrincipal !== undefined ? { bridgePrincipal } : {}),
      ...(bridgeQueueStopVerifiable !== undefined ? { bridgeQueueStopVerifiable } : {}),
      ...(executionEndConfirmed !== undefined || hostClosed || compensatedInstantiation
        ? { executionEndConfirmed: executionEndConfirmed === true || hostClosed || compensatedInstantiation }
        : status !== existing.status && ['starting', 'active', 'idle'].includes(status) ? { executionEndConfirmed: false } : {}),
      ...(freshQueueAdmission !== undefined ? { freshQueueAdmission: freshQueueAdmission === true }
        : existing.freshQueueAdmission && (['draining', 'closed'].includes(status) || lifecycleGeneration !== undefined)
          ? { freshQueueAdmission: false } : {}),
      ...(hostClosed && status === 'closed' ? { hostClosedRevision: existing.revision + 1 } : {}),
      ...(pendingHostCloseIds !== undefined ? { pendingHostCloseIds } : {}),
      ...(compensatedInstantiation && status === 'closed' ? { compensatedInstantiationRevision: existing.revision + 1 } : {}),
      ...(activity !== undefined ? { activity: activity === null ? null : String(activity) } : {}),
      ...(title !== undefined ? { title: String(title) } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      lastHeartbeatAt: nowIso,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    };
    const nextSession = deepMergePreservingUnknown(existing, patch);
    if (guidanceReloadReceipt !== undefined) nextSession.guidanceReloadReceipt = assertBoundedJson(guidanceReloadReceipt, 'guidanceReloadReceipt');
    if (retirementNeedsSettlement !== undefined) nextSession.retirementNeedsSettlement = retirementNeedsSettlement === true;
    if (settlementRecoveryActive !== undefined) nextSession.settlementRecoveryActive = settlementRecoveryActive === true;
    if (lifecycleGeneration !== undefined) nextSession.lifecycleGeneration = lifecycleGeneration;
    if (agendaAssignmentId !== undefined) nextSession.agendaAssignmentId = agendaAssignmentId;
    if (existing.hostCloseConfirmed === true || hostCloseConfirmed) {
      nextSession.hostCloseConfirmed = status === 'closed'
        && ((existing.status === 'closed' && existing.hostCloseConfirmed === true) || hostCloseConfirmed === true);
    }
    if (agendaProvenance !== undefined) {
      const incoming = assertBoundedJson(agendaProvenance, 'agendaProvenance');
      const prior = isPlainObject(existing.agendaProvenance) ? existing.agendaProvenance : {};
      const merged = deepMergePreservingUnknown(prior, incoming);
      // Authority is refreshed as a snapshot; missing known fields must not retain stale values.
      for (const field of ['lineageId', 'agentPrincipal', 'threadId', 'prHeadSha']) {
        if (Object.hasOwn(incoming, field)) merged[field] = incoming[field];
        else delete merged[field];
      }
      nextSession.agendaProvenance = assertBoundedJson(merged, 'agendaProvenance');
    }
    return saveSessionRecord(sessionId, existing, nextSession, {
      freshExecutionEnd: executionEndConfirmed === true || hostClosed || compensatedInstantiation,
    });
  }

  function markForumBound(sessionId) {
    const session = getSession(sessionId);
    if (!session) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    return session.forumBound ? session : updateSessionStatus(sessionId, { status: session.status }, { forumBound: true });
  }

  function clearForumBindingMarkerAfterRollback(sessionId, expectedRevision) {
    const session = getSession(sessionId);
    if (session?.forumBound !== true || session.revision !== expectedRevision) return;
    updateSessionStatus(sessionId, { status: session.status, expectedRevision }, { forumBound: false });
  }

  function migrateSessionHost(sessionId, {
    machineId,
    status,
    metadata = undefined,
    expectedRevision = undefined,
  }, { guidanceReloadReceipt } = {}) {
    assertWritable();
    assertValidId(sessionId, 'sessionId');
    assertValidName(machineId, 'machineId');
    assertValidEnum(status, SESSION_STATUSES, 'session status');
    const existing = doc.sessions[sessionId];
    if (!existing) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    assertCurrentAhpSchema(existing, `Session "${sessionId}"`, StateStoreError);
    checkExpectedRevision(existing, expectedRevision, `sessions/${sessionId}`);

    const nowIso = currentIso();
    const patch = {
      machineId,
      status,
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      ...(metadata?.hostId ? guidanceFields(doc.hosts?.[metadata.hostId], existing) : {}),
      lastHeartbeatAt: nowIso,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    };
    const nextSession = deepMergePreservingUnknown(existing, patch);
    if (guidanceReloadReceipt !== undefined) nextSession.guidanceReloadReceipt = assertBoundedJson(guidanceReloadReceipt, 'guidanceReloadReceipt');
    return saveSessionRecord(sessionId, existing, nextSession);
  }

  function getSession(sessionId) {
    assertOpen();
    assertValidId(sessionId, 'sessionId');
    return doc.sessions[sessionId] ? structuredClone(doc.sessions[sessionId]) : null;
  }

  function listSessions(filter = {}) {
    assertOpen();
    const out = [];
    for (const s of Object.values(doc.sessions)) {
      if (filter.machineId && s.machineId !== filter.machineId) continue;
      if (filter.status && s.status !== filter.status) continue;
      if (filter.owner && s.owner !== filter.owner) continue;
      if (filter.provider && s.provider !== filter.provider) continue;
      out.push(structuredClone(s));
    }
    out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return applyPagination(out, filter);
  }

  const sharedHelpers = {
    StateStoreError,
    isPlainObject,
    deepMergePreservingUnknown,
    assertValidId,
    assertValidEnum,
    assertBoundedJson,
    parseTtlSec,
    normalizeStringList,
    isLeaseLive,
    newLeaseId: () => doc.recoveryEpochId
      ? `lease-${doc.recoveryEpochId}-${randomUUID()}`
      : `lease-${randomUUID().slice(0, 12)}`,
    checkExpectedRevision,
    applyPagination,
  };
  const effectiveIsAutonomyPaused = () => {
    if (resolvedPath && (existsSync(join(dirname(resolvedPath), '.resume-transition.json'))
      || existsSync(resumeGuardPath(resolvedPath)))) {
      return true;
    }
    return typeof isAutonomyPaused === 'function' ? Boolean(isAutonomyPaused()) : false;
  };
  const opsCtx = {
    getDoc: () => doc,
    assertOpen,
    assertWritable,
    commitMutation,
    nowMs,
    currentIso,
    isAutonomyPaused: effectiveIsAutonomyPaused,
    helpers: sharedHelpers,
  };
  const workOps = createWorkRoutingOps(opsCtx);
  const assetOps = createAssetCatalogOps(opsCtx);
  const ahpOps = createAhpControlOps(opsCtx);

  function applyRecoveryResume({
    state = null,
    skippedTaskIds = [],
    nowMs: resumeNowMs = nowMs(),
    coalesceMissedTicks = false,
    maxCoalescedTicks = 1,
  } = {}) {
    assertWritable();
    // Verify that the recovery document matches this exact live state store (backing path, epoch, and authority identity)!
    if (state && typeof state === 'object') {
      if (state.tier1Path) {
        if (!resolvedPath) {
          throw new StateStoreError('conflict', `Recovery state names Tier 1 file "${state.tier1Path}", but live Gateway state store has no backing file path`);
        }
        if (resolve(state.tier1Path) !== resolvedPath) {
          throw new StateStoreError('conflict', `Recovery state tier1Path "${state.tier1Path}" does not match live Gateway state store "${resolvedPath}"`);
        }
      }
      if (!state.recoveryEpochId || state.recoveryEpochId !== doc.recoveryEpochId) {
        throw new StateStoreError('conflict', `Recovery epoch mismatch (${state.recoveryEpochId} != ${doc.recoveryEpochId ?? 'missing'})`);
      }
      if (!state.authorityIdentity || state.authorityIdentity !== doc.authorityIdentity) {
        throw new StateStoreError('conflict', `Authority identity mismatch (${state.authorityIdentity} != ${doc.authorityIdentity ?? 'missing'})`);
      }
    }
    const prevDoc = structuredClone(doc);
    const resumeIso = new Date(resumeNowMs).toISOString();
    const skipSet = new Set(Array.isArray(skippedTaskIds) ? skippedTaskIds.map(String) : []);
    const boundedKeep = Number.isInteger(maxCoalescedTicks) && maxCoalescedTicks >= 1 ? maxCoalescedTicks : 1;
    let unpausedRoutines = 0;
    let unpausedTasks = 0;
    let skippedMergedTasks = 0;

    const iter = (col) => (Array.isArray(col) ? col : (col && typeof col === 'object' ? Object.values(col) : []))
      .filter(v => v && typeof v === 'object');

    for (const rt of iter(doc.routines)) {
      const ver = rt.schemaVersion !== undefined ? Number(rt.schemaVersion) : 1;
      if (!Number.isInteger(ver) || ver < 1 || ver > 1) continue;
      if (!rt.pausedForRecovery) continue;
      const missedTicks = Array.isArray(rt.scheduledTicks)
        ? rt.scheduledTicks
          .filter(t => t && Date.parse(t.dueAt) <= resumeNowMs && t.status === 'pending')
          .sort((a, b) => Date.parse(a.dueAt) - Date.parse(b.dueAt))
        : [];
      if (!coalesceMissedTicks) {
        for (const tk of missedTicks) tk.status = 'skipped-on-recovery';
      } else if (missedTicks.length > boundedKeep) {
        for (const tk of missedTicks.slice(0, missedTicks.length - boundedKeep)) tk.status = 'skipped-on-recovery';
      }
      rt.pausedForRecovery = false;
      rt.updatedAt = resumeIso;
      unpausedRoutines++;
    }
    for (const t of iter(doc.tasks)) {
      const ver = t.schemaVersion !== undefined ? Number(t.schemaVersion) : 1;
      if (!Number.isInteger(ver) || ver < 1 || ver > 1) continue;
      if (t.status !== 'paused-for-recovery') continue;
      const tid = t.taskId || t.id;
      if (skipSet.has(tid)) {
        t.status = 'skipped-on-recovery';
        skippedMergedTasks++;
      } else {
        t.status = 'queued';
        unpausedTasks++;
      }
      t.revision = (Number.isInteger(t.revision) ? t.revision : 0) + 1;
      t.updatedAt = resumeIso;
    }
    const prevDirty = dirty;
    doc.recoveryAutonomyPaused = false;
    commitMutation(() => { doc = prevDoc; dirty = prevDirty; }, { durable: true });
    return { unpausedRoutines, unpausedTasks, skippedMergedTasks, revision: doc.revision };
  }

  return {
    get statePath() { return resolvedPath; },
    get backupDir() { return resolvedBackupDir; },
    get schemaVersion() { return doc.schemaVersion; },
    get revision() { return doc.revision; },
    get lastMigration() { return lastMigration ? structuredClone(lastMigration) : null; },
    get closed() { return closed; },
    get standby() { return inStandby; },
    get readOnly() { return readOnly; },
    get autonomyPaused() { return doc.recoveryAutonomyPaused === true || effectiveIsAutonomyPaused(); },

    captureWriterFence,
    summary,
    assertWritable,
    withWriterFence,
    summary,
    createBackup,
    withWriterLease,
    promoteToWriter,
    applyRecoveryResume,
    flush,
    close,

    upsertMachine,
    getMachine,
    listMachines,

    upsertSession,
    updateSessionStatus,
    updateSessionMetadata,
    markForumBound,
    clearForumBindingMarkerAfterRollback,
    migrateSessionHost,
    getSession,
    trackSessionQueue,
    listSessions,

    publishPromotionNomination,
    listPromotionNominations,
    publishPlanSweepCard,
    getPlanSweepCard,
    queueDistillationJob,
    peekDistillationJob,
    completeDistillationJob,
    countDistillationJobs,
    listDistillationJobTopicKeys,

    ...workOps,
    ...assetOps,
    ...ahpOps,
  };
}
