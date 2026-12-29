import { createHash, randomUUID } from 'node:crypto';
import { posix as posixPath, win32 as win32Path } from 'node:path';
import { assertValidName } from './protocol.mjs';

const ASSET_KINDS = new Set(['worktree', 'repo', 'artifact', 'prototype']);
const ASSET_STATUSES = new Set(['active', 'idle', 'missing', 'archived']);
const MAX_RECONCILE_ITEMS = 2000;

function isWindowsStylePath(p) {
  return /^[A-Za-z]:/u.test(p) || p.startsWith('\\\\') || /^\/\/[^/]/u.test(p);
}

export function normalizeAssetPath(rawPath, StateStoreError) {
  if (typeof rawPath !== 'string') {
    throw new StateStoreError('invalid-input', 'Asset path must be a non-empty string');
  }
  let trimmed = rawPath.trim();
  if (!trimmed || trimmed.length > 1024) {
    throw new StateStoreError('invalid-input', 'Asset path must be 1..1024 characters');
  }
  if (trimmed.startsWith('\\\\?\\UNC\\')) {
    trimmed = `\\\\${trimmed.slice(8)}`;
  } else if (trimmed.startsWith('\\\\?\\')) {
    trimmed = trimmed.slice(4);
  }

  if (isWindowsStylePath(trimmed)) {
    const winRaw = trimmed.replaceAll('/', '\\');
    const normalized = win32Path.normalize(winRaw);
    if (/^[A-Za-z]:\\*$/u.test(normalized)) {
      return `${normalized[0].toUpperCase()}:\\`;
    }
    const clean = normalized.replace(/\\+$/u, '');
    return /^[A-Za-z]:/u.test(clean) ? `${clean[0].toUpperCase()}${clean.slice(1)}` : clean;
  }

  const normalized = posixPath.normalize(trimmed.replaceAll('\\', '/'));
  if (normalized === '/' || /^\/+$/u.test(normalized)) return '/';
  return normalized.replace(/\/+$/u, '');
}

export function canonicalAssetPathKey(rawPath, StateStoreError) {
  const norm = normalizeAssetPath(rawPath, StateStoreError);
  const slash = norm.replaceAll('\\', '/');
  if (/^[A-Za-z]:\//u.test(slash) || /^[A-Za-z]:$/u.test(slash) || slash.startsWith('//')) {
    return slash.toLowerCase();
  }
  return slash;
}

export function deriveAssetId(machineId, rawPath, StateStoreError) {
  assertValidName(machineId, 'machineId');
  const key = canonicalAssetPathKey(rawPath, StateStoreError);
  const hash = createHash('sha256').update(`${machineId}:${key}`).digest('hex').slice(0, 16);
  return `asset-${hash}`;
}

function isPathWithinRoot(candidatePath, rootPath, StateStoreError) {
  const cand = canonicalAssetPathKey(candidatePath, StateStoreError);
  const root = canonicalAssetPathKey(rootPath, StateStoreError);
  if (cand === root) return true;
  const prefix = root.endsWith('/') ? root : `${root}/`;
  return cand.startsWith(prefix);
}

/**
 * Machine-resident durable asset catalog (worktrees, repos, build artifacts, prototypes).
 * Disk is truth for paths/repos/branches/refs; Gateway owns global discovery, ownership,
 * and leases reconciled from stateless host probes.
 */
export function createAssetCatalogOps({
  getDoc,
  assertOpen,
  assertWritable,
  commitMutation,
  nowMs,
  currentIso,
  helpers,
}) {
  const {
    StateStoreError,
    isPlainObject,
    deepMergePreservingUnknown,
    assertValidId,
    assertValidEnum,
    assertBoundedJson,
    parseTtlSec,
    isLeaseLive,
    checkExpectedRevision,
    applyPagination,
  } = helpers;

  function coerceOptionalString(val, fieldName) {
    if (val === undefined) return undefined;
    if (val === null) return null;
    if (typeof val !== 'string') {
      throw new StateStoreError('invalid-input', `Asset ${fieldName} must be a string or null`);
    }
    return val;
  }

  function findAssetByCanonicalPath(doc, machineId, rawPath) {
    const key = canonicalAssetPathKey(rawPath, StateStoreError);
    for (const asset of Object.values(doc.assets)) {
      if (asset.machineId !== machineId) continue;
      if (canonicalAssetPathKey(asset.path, StateStoreError) === key) {
        return asset;
      }
    }
    return null;
  }

  function findAssetByPath(machineId, rawPath) {
    assertOpen();
    assertValidName(machineId, 'machineId');
    const found = findAssetByCanonicalPath(getDoc(), machineId, rawPath);
    return found ? structuredClone(found) : null;
  }

  function upsertAsset({
    assetId = null,
    kind = 'worktree',
    machineId,
    path,
    repo = undefined,
    branch = undefined,
    headSha = undefined,
    owner = undefined,
    defaultOwner = undefined,
    status = 'active',
    metadata = undefined,
    expectedRevision = undefined,
  }) {
    assertWritable();
    assertValidName(machineId, 'machineId');
    assertValidEnum(kind, ASSET_KINDS, 'asset kind');
    assertValidEnum(status, ASSET_STATUSES, 'asset status');
    const normRepo = coerceOptionalString(repo, 'repo');
    const normBranch = coerceOptionalString(branch, 'branch');
    const normHeadSha = coerceOptionalString(headSha, 'headSha');
    const normOwner = coerceOptionalString(owner, 'owner');
    const normMeta = metadata !== undefined ? assertBoundedJson(metadata, 'metadata') : undefined;
    const doc = getDoc();
    const normalizedPath = normalizeAssetPath(path, StateStoreError);
    const existingByPath = findAssetByCanonicalPath(doc, machineId, normalizedPath);
    let id;
    if (assetId) {
      id = assertValidId(assetId, 'assetId');
      if (existingByPath && existingByPath.assetId !== id) {
        throw new StateStoreError(
          'conflict',
          `Asset at (${machineId}, "${normalizedPath}") already exists under assetId "${existingByPath.assetId}"`,
          { existingAssetId: existingByPath.assetId },
        );
      }
    } else {
      // Reuse existing canonical (machineId, path) record (including legacy N-1 IDs) instead of duplicating.
      id = existingByPath ? existingByPath.assetId : deriveAssetId(machineId, normalizedPath, StateStoreError);
    }
    const existing = Object.hasOwn(doc.assets, id) ? doc.assets[id] : null;
    if (existing) assertCompatibleAssetSchema(existing, id);
    if (existing && existing.machineId !== machineId) {
      throw new StateStoreError(
        'conflict',
        `Asset "${id}" already belongs to machine "${existing.machineId}" and cannot be reassigned to "${machineId}"`,
      );
    }
    if (existing && canonicalAssetPathKey(existing.path, StateStoreError) !== canonicalAssetPathKey(normalizedPath, StateStoreError)) {
      throw new StateStoreError(
        'conflict',
        `Asset "${id}" is already bound to path "${existing.path}" and cannot be reassigned to "${normalizedPath}"`,
      );
    }
    if (existing) checkExpectedRevision(existing, expectedRevision, `assets/${id}`);
    else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `assets/${id}`);
    }

    const nowIso = currentIso();
    const patch = {
      assetId: id,
      kind,
      machineId,
      path: normalizedPath,
      status,
      ...(normRepo !== undefined ? { repo: normRepo } : {}),
      ...(normBranch !== undefined ? { branch: normBranch } : {}),
      ...(normHeadSha !== undefined ? { headSha: normHeadSha } : {}),
      ...(normOwner !== undefined ? { owner: normOwner } : {}),
      ...(normMeta !== undefined ? { metadata: normMeta } : {}),
      lastProbedAt: nowIso,
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const base = existing || {
      assetId: id,
      kind,
      machineId,
      path: normalizedPath,
      repo: null,
      branch: null,
      headSha: null,
      owner: defaultOwner ? String(defaultOwner) : null,
      status,
      lease: null,
      metadata: {},
      discoveredAt: nowIso,
      lastProbedAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };
    const prevRecord = existing;
    doc.assets[id] = deepMergePreservingUnknown(base, patch);
    commitMutation(() => {
      if (prevRecord) doc.assets[id] = prevRecord;
      else delete doc.assets[id];
    });
    return structuredClone(doc.assets[id]);
  }

  function reconcileAssets({
    machineId,
    observed = [],
    scopeKind = null,
    rootPath = null,
    defaultOwner = null,
    ownerFilter = null,
  }) {
    assertWritable();
    assertValidName(machineId, 'machineId');
    if (scopeKind !== null && scopeKind !== undefined) {
      assertValidEnum(scopeKind, ASSET_KINDS, 'scopeKind');
    }
    const normalizedRoot = rootPath ? normalizeAssetPath(rootPath, StateStoreError) : null;
    if (!Array.isArray(observed)) {
      throw new StateStoreError('invalid-input', 'observed must be an array');
    }
    if (observed.length > MAX_RECONCILE_ITEMS) {
      throw new StateStoreError('invalid-input', `observed exceeds maximum batch size of ${MAX_RECONCILE_ITEMS}`);
    }

    // Pre-validate and coerce EVERY field up front so malformed batches never partially mutate state.
    const doc = getDoc();
    const prepared = [];
    const batchIds = new Set();
    const batchPathKeys = new Set();
    for (const item of observed) {
      if (!isPlainObject(item)) {
        throw new StateStoreError('invalid-input', 'Each observed asset must be an object');
      }
      const normPath = normalizeAssetPath(item.path, StateStoreError);
      const pathKey = canonicalAssetPathKey(normPath, StateStoreError);
      if (batchPathKeys.has(pathKey)) {
        throw new StateStoreError('invalid-input', `Duplicate asset path in observed batch: "${normPath}"`);
      }
      batchPathKeys.add(pathKey);
      const kind = item.kind ?? scopeKind ?? 'worktree';
      assertValidEnum(kind, ASSET_KINDS, 'asset kind');
      if (scopeKind && kind !== scopeKind) {
        throw new StateStoreError('invalid-input', `Observed asset kind "${kind}" outside scopeKind "${scopeKind}"`);
      }
      if (normalizedRoot && !isPathWithinRoot(normPath, normalizedRoot, StateStoreError)) {
        throw new StateStoreError('invalid-input', `Observed asset path "${normPath}" outside rootPath "${normalizedRoot}"`);
      }
      const existingByPath = findAssetByCanonicalPath(doc, machineId, normPath);
      let id;
      if (item.assetId) {
        id = assertValidId(item.assetId, 'assetId');
        if (existingByPath && existingByPath.assetId !== id) {
          throw new StateStoreError(
            'conflict',
            `Observed asset at (${machineId}, "${normPath}") already exists under assetId "${existingByPath.assetId}"`,
            { existingAssetId: existingByPath.assetId },
          );
        }
      } else {
        id = existingByPath ? existingByPath.assetId : deriveAssetId(machineId, normPath, StateStoreError);
      }
      if (batchIds.has(id)) {
        throw new StateStoreError('invalid-input', `Duplicate assetId in observed batch: "${id}"`);
      }
      batchIds.add(id);
      const existing = Object.hasOwn(doc.assets, id) ? doc.assets[id] : null;
      if (existing) assertCompatibleAssetSchema(existing, id);
      if (existing && existing.machineId !== machineId) {
        throw new StateStoreError(
          'conflict',
          `Observed assetId "${id}" belongs to machine "${existing.machineId}", not "${machineId}"`,
        );
      }
      if (existing && canonicalAssetPathKey(existing.path, StateStoreError) !== pathKey) {
        throw new StateStoreError(
          'conflict',
          `Observed assetId "${id}" is already bound to path "${existing.path}", not "${normPath}"`,
        );
      }
      if (ownerFilter && existing && existing.owner && existing.owner !== ownerFilter) {
        throw new StateStoreError(
          'forbidden',
          `Refusing reconcile overwrite of asset "${id}" owned by another principal`,
        );
      }
      const repo = coerceOptionalString(item.repo, 'repo');
      const branch = coerceOptionalString(item.branch, 'branch');
      const headSha = coerceOptionalString(item.headSha, 'headSha');
      const metadata = item.metadata !== undefined ? assertBoundedJson(item.metadata, 'metadata') : undefined;
      prepared.push({ normPath, kind, id, repo, branch, headSha, metadata });
    }

    // Also pre-validate every existing in-scope asset that would be marked missing BEFORE mutating any records!
    for (const [id, asset] of Object.entries(doc.assets)) {
      if (asset.machineId !== machineId) continue;
      if (scopeKind && asset.kind !== scopeKind) continue;
      if (normalizedRoot && !isPathWithinRoot(asset.path, normalizedRoot, StateStoreError)) continue;
      if (ownerFilter && asset.owner !== ownerFilter) continue;
      if (batchIds.has(id)) continue;
      if (asset.status !== 'missing' && asset.status !== 'archived') {
        assertCompatibleAssetSchema(asset, id);
      }
    }

    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const seenIds = new Set();
    const created = [];
    const updated = [];

    const prevEntries = new Map();
    const recordPrev = id => {
      if (!prevEntries.has(id)) prevEntries.set(id, Object.hasOwn(doc.assets, id) ? doc.assets[id] : undefined);
    };

    for (const { normPath, kind, id, repo, branch, headSha, metadata } of prepared) {
      seenIds.add(id);
      recordPrev(id);
      const existing = Object.hasOwn(doc.assets, id) ? doc.assets[id] : null;
      const patch = {
        assetId: id,
        kind,
        machineId,
        path: normPath,
        status: existing?.status === 'archived' ? 'archived' : 'active',
        ...(repo !== undefined ? { repo } : {}),
        ...(branch !== undefined ? { branch } : {}),
        ...(headSha !== undefined ? { headSha } : {}),
        ...(metadata !== undefined ? { metadata } : {}),
        lastProbedAt: nowIso,
        updatedAt: nowIso,
        revision: (existing?.revision ?? 0) + 1,
      };
      if (existing) {
        doc.assets[id] = deepMergePreservingUnknown(existing, patch);
        updated.push(id);
      } else {
        // Disk probes never assert Gateway ownership; initialize strictly from Gateway-authorized defaultOwner.
        doc.assets[id] = {
          assetId: id,
          kind,
          machineId,
          path: normPath,
          repo: repo ?? null,
          branch: branch ?? null,
          headSha: headSha ?? null,
          owner: defaultOwner ? String(defaultOwner) : null,
          status: 'active',
          lease: null,
          metadata: metadata ?? {},
          discoveredAt: nowIso,
          lastProbedAt: nowIso,
          updatedAt: nowIso,
          revision: 1,
        };
        created.push(id);
      }
    }

    const markedMissing = [];
    const missingWithActiveLease = [];
    let totalInScope = 0;
    for (const [id, asset] of Object.entries(doc.assets)) {
      if (asset.machineId !== machineId) continue;
      if (scopeKind && asset.kind !== scopeKind) continue;
      if (normalizedRoot && !isPathWithinRoot(asset.path, normalizedRoot, StateStoreError)) continue;
      if (ownerFilter && asset.owner !== ownerFilter) continue;
      totalInScope += 1;
      if (seenIds.has(id)) continue;
      if (asset.status !== 'missing' && asset.status !== 'archived') {
        recordPrev(id);
        doc.assets[id] = deepMergePreservingUnknown(asset, {
          status: 'missing',
          updatedAt: nowIso,
          revision: asset.revision + 1,
        });
        markedMissing.push(id);
      }
      if (isLeaseLive(asset.lease, now)) {
        missingWithActiveLease.push({
          assetId: id,
          path: asset.path,
          lease: structuredClone(asset.lease),
        });
      }
    }

    commitMutation(() => {
      for (const [id, prev] of prevEntries.entries()) {
        if (prev === undefined) delete doc.assets[id];
        else doc.assets[id] = prev;
      }
    });
    return {
      machineId,
      scopeKind: scopeKind || null,
      rootPath: normalizedRoot,
      created,
      updated,
      markedMissing,
      missingWithActiveLease,
      totalInScope,
      revision: doc.revision,
    };
  }

  function acquireAssetLease(assetId, {
    holder,
    sessionId = null,
    purpose = 'work',
    ttlSec = 900,
    expectedRevision = undefined,
  }) {
    assertWritable();
    assertValidId(assetId, 'assetId');
    if (typeof holder !== 'string' || !holder.trim()) {
      throw new StateStoreError('invalid-input', 'acquireAssetLease requires holder');
    }
    const ttl = parseTtlSec(ttlSec, 900);
    const doc = getDoc();
    const existing = doc.assets[assetId];
    if (!existing) throw new StateStoreError('not-found', `Asset not found: ${assetId}`);
    assertCompatibleAssetSchema(existing, assetId);
    checkExpectedRevision(existing, expectedRevision, `assets/${assetId}`);

    const now = nowMs();
    const normHolder = holder.trim();
    const normSession = sessionId ? assertValidId(sessionId, 'sessionId') : null;
    if (isLeaseLive(existing.lease, now)) {
      const sameOwner = existing.lease.holder === normHolder && existing.lease.sessionId === normSession;
      if (!sameOwner) {
        throw new StateStoreError(
          'lease-conflict',
          `Asset ${assetId} is actively leased by ${existing.lease.holder}${existing.lease.sessionId ? ` (session ${existing.lease.sessionId})` : ''} until ${existing.lease.expiresAt}`,
          { lease: structuredClone(existing.lease) },
        );
      }
    }

    const nowIso = new Date(now).toISOString();
    const continuingLive = isLeaseLive(existing.lease, now);
    const leasePatch = {
      leaseId: continuingLive ? existing.lease.leaseId : `lease-${randomUUID().slice(0, 12)}`,
      holder: normHolder,
      sessionId: normSession,
      purpose: String(purpose || 'work'),
      acquiredAt: continuingLive ? existing.lease.acquiredAt : nowIso,
      expiresAt: new Date(now + ttl * 1000).toISOString(),
    };
    // Preserve N+1 unknown fields when extending the same live lease; discard expired lease fields wholesale.
    const nextLease = continuingLive
      ? deepMergePreservingUnknown(existing.lease, leasePatch)
      : leasePatch;
    doc.assets[assetId] = {
      ...deepMergePreservingUnknown(existing, {
        updatedAt: nowIso,
        revision: existing.revision + 1,
      }),
      lease: nextLease,
    };
    commitMutation(() => { doc.assets[assetId] = existing; });
    return { asset: structuredClone(doc.assets[assetId]), lease: structuredClone(nextLease) };
  }

  function assertCompatibleAssetSchema(asset, assetId) {
    if (asset && asset.schemaVersion !== undefined) {
      const ver = Number(asset.schemaVersion);
      if (!Number.isInteger(ver) || ver > 1) {
        throw new StateStoreError(
          'incompatible-schema',
          `Asset ${assetId} uses unsupported schemaVersion=${String(asset.schemaVersion)} and is write-blocked pending version-aware repair`,
        );
      }
    }
  }

  function renewAssetLease(assetId, { leaseId, ttlSec = 900 }) {
    assertWritable();
    assertValidId(assetId, 'assetId');
    const doc = getDoc();
    const existing = doc.assets[assetId];
    if (!existing) throw new StateStoreError('not-found', `Asset not found: ${assetId}`);
    assertCompatibleAssetSchema(existing, assetId);
    if (!existing.lease || existing.lease.leaseId !== leaseId) {
      throw new StateStoreError('lease-conflict', `Asset ${assetId} lease mismatch`);
    }
    const now = nowMs();
    if (!isLeaseLive(existing.lease, now)) {
      throw new StateStoreError('lease-expired', `Asset ${assetId} lease ${leaseId} has already expired`);
    }
    const ttl = parseTtlSec(ttlSec, 900);
    const nowIso = new Date(now).toISOString();
    const lease = { ...existing.lease, expiresAt: new Date(now + ttl * 1000).toISOString() };
    doc.assets[assetId] = {
      ...deepMergePreservingUnknown(existing, {
        updatedAt: nowIso,
        revision: existing.revision + 1,
      }),
      lease,
    };
    commitMutation(() => { doc.assets[assetId] = existing; });
    return { asset: structuredClone(doc.assets[assetId]), lease: structuredClone(lease) };
  }

  function releaseAssetLease(assetId, { leaseId = null, force = false } = {}) {
    assertWritable();
    assertValidId(assetId, 'assetId');
    const doc = getDoc();
    const existing = doc.assets[assetId];
    if (!existing) throw new StateStoreError('not-found', `Asset not found: ${assetId}`);
    assertCompatibleAssetSchema(existing, assetId);
    if (!existing.lease) return structuredClone(existing);
    if (!force && existing.lease.leaseId !== leaseId) {
      throw new StateStoreError('lease-conflict', `Asset ${assetId} lease mismatch`);
    }
    doc.assets[assetId] = deepMergePreservingUnknown(existing, {
      lease: null,
      updatedAt: currentIso(),
      revision: existing.revision + 1,
    });
    commitMutation(() => { doc.assets[assetId] = existing; });
    return structuredClone(doc.assets[assetId]);
  }

  function getAsset(assetId) {
    assertOpen();
    assertValidId(assetId, 'assetId');
    const doc = getDoc();
    return doc.assets[assetId] ? structuredClone(doc.assets[assetId]) : null;
  }

  function listAssets(filter = {}) {
    assertOpen();
    const doc = getDoc();
    const now = nowMs();
    const out = [];
    for (const a of Object.values(doc.assets)) {
      if (filter.machineId && a.machineId !== filter.machineId) continue;
      if (filter.kind && a.kind !== filter.kind) continue;
      if (filter.repo && a.repo !== filter.repo) continue;
      if (filter.branch && a.branch !== filter.branch) continue;
      if (filter.owner && a.owner !== filter.owner) continue;
      if (filter.status && a.status !== filter.status) continue;
      if (filter.leased === true && !isLeaseLive(a.lease, now)) continue;
      if (filter.leased === false && isLeaseLive(a.lease, now)) continue;
      out.push(structuredClone(a));
    }
    out.sort((a, b) => a.machineId.localeCompare(b.machineId) || a.path.localeCompare(b.path));
    return applyPagination(out, filter);
  }

  return {
    upsertAsset,
    reconcileAssets,
    acquireAssetLease,
    renewAssetLease,
    releaseAssetLease,
    getAsset,
    findAssetByPath,
    listAssets,
  };
}
