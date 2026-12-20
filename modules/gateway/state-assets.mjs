import { createHash, randomUUID } from 'node:crypto';
import { assertValidName } from './protocol.mjs';

const ASSET_KINDS = new Set(['worktree', 'repo', 'artifact', 'prototype']);
const ASSET_STATUSES = new Set(['active', 'idle', 'missing', 'archived']);
const MAX_RECONCILE_ITEMS = 2000;

export function normalizeAssetPath(rawPath, StateStoreError) {
  if (typeof rawPath !== 'string') {
    throw new StateStoreError('invalid-input', 'Asset path must be a non-empty string');
  }
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.length > 1024) {
    throw new StateStoreError('invalid-input', 'Asset path must be 1..1024 characters');
  }
  if (/^[A-Za-z]:[\\/]*$/u.test(trimmed)) {
    return `${trimmed[0].toUpperCase()}:\\`;
  }
  if (/^\/+$/u.test(trimmed)) return '/';
  return trimmed.replace(/[\\/]+$/u, '');
}

export function canonicalAssetPathKey(rawPath, StateStoreError) {
  const norm = normalizeAssetPath(rawPath, StateStoreError);
  const slash = norm.replaceAll('\\', '/');
  if (/^[A-Za-z]:\//u.test(slash) || /^[A-Za-z]:$/u.test(slash)) {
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
  } = helpers;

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
    assertOpen();
    assertValidName(machineId, 'machineId');
    assertValidEnum(kind, ASSET_KINDS, 'asset kind');
    assertValidEnum(status, ASSET_STATUSES, 'asset status');
    const doc = getDoc();
    const normalizedPath = normalizeAssetPath(path, StateStoreError);
    const id = assetId ? assertValidId(assetId, 'assetId') : deriveAssetId(machineId, normalizedPath, StateStoreError);
    const existing = doc.assets[id] || null;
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
      ...(repo !== undefined ? { repo: repo === null ? null : String(repo) } : {}),
      ...(branch !== undefined ? { branch: branch === null ? null : String(branch) } : {}),
      ...(headSha !== undefined ? { headSha: headSha === null ? null : String(headSha) } : {}),
      ...(owner !== undefined ? { owner: owner === null ? null : String(owner) } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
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
    doc.assets[id] = deepMergePreservingUnknown(base, patch);
    commitMutation();
    return structuredClone(doc.assets[id]);
  }

  function reconcileAssets({
    machineId,
    observed = [],
    scopeKind = null,
    rootPath = null,
    defaultOwner = null,
  }) {
    assertOpen();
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

    // Pre-validate every entry so malformed batches never partially mutate in-memory state.
    const prepared = [];
    for (const item of observed) {
      if (!isPlainObject(item)) {
        throw new StateStoreError('invalid-input', 'Each observed asset must be an object');
      }
      const normPath = normalizeAssetPath(item.path, StateStoreError);
      const kind = item.kind ?? scopeKind ?? 'worktree';
      assertValidEnum(kind, ASSET_KINDS, 'asset kind');
      if (scopeKind && kind !== scopeKind) {
        throw new StateStoreError('invalid-input', `Observed asset kind "${kind}" outside scopeKind "${scopeKind}"`);
      }
      if (normalizedRoot && !isPathWithinRoot(normPath, normalizedRoot, StateStoreError)) {
        throw new StateStoreError('invalid-input', `Observed asset path "${normPath}" outside rootPath "${normalizedRoot}"`);
      }
      const id = item.assetId ? assertValidId(item.assetId, 'assetId') : deriveAssetId(machineId, normPath, StateStoreError);
      const metadata = item.metadata !== undefined ? assertBoundedJson(item.metadata, 'metadata') : undefined;
      prepared.push({ item, normPath, kind, id, metadata });
    }

    const doc = getDoc();
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const seenIds = new Set();
    const created = [];
    const updated = [];

    for (const { item, normPath, kind, id, metadata } of prepared) {
      seenIds.add(id);
      const existing = doc.assets[id] || null;
      const patch = {
        assetId: id,
        kind,
        machineId,
        path: normPath,
        status: existing?.status === 'archived' ? 'archived' : 'active',
        ...(item.repo !== undefined ? { repo: item.repo === null ? null : String(item.repo) } : {}),
        ...(item.branch !== undefined ? { branch: item.branch === null ? null : String(item.branch) } : {}),
        ...(item.headSha !== undefined ? { headSha: item.headSha === null ? null : String(item.headSha) } : {}),
        ...(metadata !== undefined ? { metadata } : {}),
        lastProbedAt: nowIso,
        updatedAt: nowIso,
        revision: (existing?.revision ?? 0) + 1,
      };
      if (existing) {
        doc.assets[id] = deepMergePreservingUnknown(existing, patch);
        updated.push(id);
      } else {
        doc.assets[id] = {
          assetId: id,
          kind,
          machineId,
          path: normPath,
          repo: item.repo ?? null,
          branch: item.branch ?? null,
          headSha: item.headSha ?? null,
          owner: item.owner ?? (defaultOwner ? String(defaultOwner) : null),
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
      totalInScope += 1;
      if (seenIds.has(id)) continue;
      if (asset.status !== 'missing' && asset.status !== 'archived') {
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

    commitMutation();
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
    assertOpen();
    assertValidId(assetId, 'assetId');
    if (typeof holder !== 'string' || !holder.trim()) {
      throw new StateStoreError('invalid-input', 'acquireAssetLease requires holder');
    }
    const ttl = parseTtlSec(ttlSec, 900);
    const doc = getDoc();
    const existing = doc.assets[assetId];
    if (!existing) throw new StateStoreError('not-found', `Asset not found: ${assetId}`);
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
    const lease = {
      leaseId: isLeaseLive(existing.lease, now) ? existing.lease.leaseId : `lease-${randomUUID().slice(0, 12)}`,
      holder: normHolder,
      sessionId: normSession,
      purpose: String(purpose || 'work'),
      acquiredAt: isLeaseLive(existing.lease, now) ? existing.lease.acquiredAt : nowIso,
      expiresAt: new Date(now + ttl * 1000).toISOString(),
    };
    doc.assets[assetId] = deepMergePreservingUnknown(existing, {
      lease,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return { asset: structuredClone(doc.assets[assetId]), lease: structuredClone(lease) };
  }

  function renewAssetLease(assetId, { leaseId, ttlSec = 900 }) {
    assertOpen();
    assertValidId(assetId, 'assetId');
    const doc = getDoc();
    const existing = doc.assets[assetId];
    if (!existing) throw new StateStoreError('not-found', `Asset not found: ${assetId}`);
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
    doc.assets[assetId] = deepMergePreservingUnknown(existing, {
      lease,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return { asset: structuredClone(doc.assets[assetId]), lease: structuredClone(lease) };
  }

  function releaseAssetLease(assetId, { leaseId = null, force = false } = {}) {
    assertOpen();
    assertValidId(assetId, 'assetId');
    const doc = getDoc();
    const existing = doc.assets[assetId];
    if (!existing) throw new StateStoreError('not-found', `Asset not found: ${assetId}`);
    if (!existing.lease) return structuredClone(existing);
    if (!force && existing.lease.leaseId !== leaseId) {
      throw new StateStoreError('lease-conflict', `Asset ${assetId} lease mismatch`);
    }
    doc.assets[assetId] = deepMergePreservingUnknown(existing, {
      lease: null,
      updatedAt: currentIso(),
      revision: existing.revision + 1,
    });
    commitMutation();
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
    return out;
  }

  return {
    upsertAsset,
    reconcileAssets,
    acquireAssetLease,
    renewAssetLease,
    releaseAssetLease,
    getAsset,
    listAssets,
  };
}
