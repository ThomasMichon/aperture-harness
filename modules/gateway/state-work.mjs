import { randomUUID } from 'node:crypto';
import { assertValidName } from './protocol.mjs';

const TASK_KINDS = new Set(['task', 'ask', 'review', 'maintenance']);

/**
 * Queued task/ask dispatch and exactly-once handoff baton operations
 * backed by Gateway's central versioned state store.
 */
export function createWorkRoutingOps({
  getDoc,
  assertOpen,
  commitMutation,
  nowMs,
  currentIso,
  helpers,
}) {
  const {
    StateStoreError,
    deepMergePreservingUnknown,
    assertValidId,
    assertValidEnum,
    assertBoundedJson,
    parseTtlSec,
    normalizeStringList,
    isLeaseLive,
    checkExpectedRevision,
  } = helpers;

  // --- Tasks / Asks ---

  function createTask({
    taskId = null,
    kind = 'task',
    title,
    payload = {},
    createdBy = null,
    targetMachineId = null,
    requiredCapabilities = [],
    metadata = {},
    idempotencyKey = null,
  }) {
    assertOpen();
    assertValidEnum(kind, TASK_KINDS, 'task kind');
    if (typeof title !== 'string' || !title.trim()) {
      throw new StateStoreError('invalid-input', 'Task title is required');
    }
    if (targetMachineId !== null && targetMachineId !== undefined) {
      assertValidName(targetMachineId, 'targetMachineId');
    }
    const doc = getDoc();
    if (idempotencyKey) {
      const keyStr = String(idempotencyKey);
      for (const t of Object.values(doc.tasks)) {
        if (t.idempotencyKey === keyStr && (!createdBy || t.createdBy === String(createdBy))) {
          return structuredClone(t);
        }
      }
    }
    const id = taskId ? assertValidId(taskId, 'taskId') : `task-${randomUUID().slice(0, 12)}`;
    if (doc.tasks[id]) {
      throw new StateStoreError('conflict', `Task already exists: ${id}`);
    }
    const nowIso = currentIso();
    const rec = {
      taskId: id,
      kind,
      status: 'queued',
      title: title.trim(),
      payload: assertBoundedJson(payload, 'payload'),
      createdBy: createdBy ? String(createdBy) : null,
      targetMachineId: targetMachineId || null,
      requiredCapabilities: normalizeStringList(requiredCapabilities),
      claim: null,
      result: null,
      error: null,
      ...(idempotencyKey ? { idempotencyKey: String(idempotencyKey) } : {}),
      metadata: assertBoundedJson(metadata, 'metadata'),
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 1,
    };
    doc.tasks[id] = rec;
    commitMutation();
    return structuredClone(rec);
  }

  function claimTask(taskId, {
    owner,
    machineId,
    sessionId = null,
    ttlSec = 300,
    expectedRevision = undefined,
  }) {
    assertOpen();
    assertValidId(taskId, 'taskId');
    if (typeof owner !== 'string' || !owner.trim()) {
      throw new StateStoreError('invalid-input', 'claimTask requires owner');
    }
    assertValidName(machineId, 'machineId');
    const ttl = parseTtlSec(ttlSec, 300);
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    checkExpectedRevision(existing, expectedRevision, `tasks/${taskId}`);

    if (existing.targetMachineId && existing.targetMachineId !== machineId) {
      throw new StateStoreError(
        'target-mismatch',
        `Task ${taskId} targets machine "${existing.targetMachineId}", not "${machineId}"`,
      );
    }

    const now = nowMs();
    const liveClaim = isLeaseLive(existing.claim, now);
    if (existing.status !== 'queued') {
      const reclaimable = (existing.status === 'claimed' || existing.status === 'running') && !liveClaim;
      if (!reclaimable) {
        throw new StateStoreError(
          'lease-conflict',
          `Task ${taskId} cannot be claimed (status="${existing.status}"${liveClaim ? `, held by ${existing.claim.owner} on ${existing.claim.machineId} until ${existing.claim.expiresAt}` : ''})`,
          { status: existing.status, claim: existing.claim ? structuredClone(existing.claim) : null },
        );
      }
    }

    const nowIso = new Date(now).toISOString();
    const lease = {
      leaseId: `lease-${randomUUID().slice(0, 12)}`,
      owner: owner.trim(),
      machineId,
      sessionId: sessionId ? assertValidId(sessionId, 'sessionId') : null,
      acquiredAt: nowIso,
      expiresAt: new Date(now + ttl * 1000).toISOString(),
    };
    doc.tasks[taskId] = deepMergePreservingUnknown(existing, {
      status: 'claimed',
      claim: lease,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return { task: structuredClone(doc.tasks[taskId]), lease: structuredClone(lease) };
  }

  function renewTaskLease(taskId, { leaseId, ttlSec = 300, status = undefined }) {
    assertOpen();
    assertValidId(taskId, 'taskId');
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    if (!existing.claim || existing.claim.leaseId !== leaseId) {
      throw new StateStoreError('lease-conflict', `Task ${taskId} lease mismatch`);
    }
    const now = nowMs();
    if (!isLeaseLive(existing.claim, now)) {
      throw new StateStoreError('lease-expired', `Task ${taskId} lease ${leaseId} has already expired`);
    }
    if (status !== undefined) {
      assertValidEnum(status, new Set(['claimed', 'running', 'waiting']), 'active task status');
    }
    const ttl = parseTtlSec(ttlSec, 300);
    const nowIso = new Date(now).toISOString();
    const updatedClaim = { ...existing.claim, expiresAt: new Date(now + ttl * 1000).toISOString() };
    doc.tasks[taskId] = deepMergePreservingUnknown(existing, {
      ...(status ? { status } : {}),
      claim: updatedClaim,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return { task: structuredClone(doc.tasks[taskId]), lease: structuredClone(updatedClaim) };
  }

  function releaseTask(taskId, { leaseId = null, force = false, reason = null } = {}) {
    assertOpen();
    assertValidId(taskId, 'taskId');
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    if (!['claimed', 'running', 'waiting'].includes(existing.status)) {
      throw new StateStoreError('conflict', `Task ${taskId} is not active (status="${existing.status}")`);
    }
    if (!force && (!existing.claim || existing.claim.leaseId !== leaseId)) {
      throw new StateStoreError('lease-conflict', `Task ${taskId} lease mismatch`);
    }
    const nowIso = currentIso();
    doc.tasks[taskId] = deepMergePreservingUnknown(existing, {
      status: 'queued',
      claim: null,
      ...(reason ? { metadata: { lastReleaseReason: String(reason) } } : {}),
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return structuredClone(doc.tasks[taskId]);
  }

  function finishTask(taskId, terminalStatus, { leaseId = null, force = false, result = null, error = null } = {}) {
    assertOpen();
    assertValidId(taskId, 'taskId');
    assertValidEnum(terminalStatus, new Set(['completed', 'failed', 'cancelled']), 'terminal task status');
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    if (['completed', 'failed', 'cancelled'].includes(existing.status)) {
      throw new StateStoreError('conflict', `Task ${taskId} is already terminal (status="${existing.status}")`);
    }
    if (terminalStatus !== 'cancelled' && !force) {
      if (!existing.claim || existing.claim.leaseId !== leaseId) {
        throw new StateStoreError('lease-conflict', `Task ${taskId} requires matching active leaseId to transition to ${terminalStatus}`);
      }
    }
    const nowIso = currentIso();
    doc.tasks[taskId] = deepMergePreservingUnknown(existing, {
      status: terminalStatus,
      claim: null,
      ...(result !== null ? { result: assertBoundedJson(result, 'result') } : {}),
      ...(error !== null ? { error: String(error) } : {}),
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return structuredClone(doc.tasks[taskId]);
  }

  function getTask(taskId) {
    assertOpen();
    assertValidId(taskId, 'taskId');
    const doc = getDoc();
    return doc.tasks[taskId] ? structuredClone(doc.tasks[taskId]) : null;
  }

  function listTasks(filter = {}) {
    assertOpen();
    const doc = getDoc();
    const out = [];
    for (const t of Object.values(doc.tasks)) {
      if (filter.status && t.status !== filter.status) continue;
      if (filter.kind && t.kind !== filter.kind) continue;
      if (filter.targetMachineId && t.targetMachineId !== filter.targetMachineId) continue;
      if (filter.createdBy && t.createdBy !== filter.createdBy) continue;
      out.push(structuredClone(t));
    }
    out.sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
    return out;
  }

  // --- Handoffs ---

  function createHandoff({
    handoffId = null,
    title,
    sourceMachineId,
    sourceSessionId = null,
    targetMachineId = null,
    worktreeAssetId = null,
    createdBy = null,
    payload = {},
    ttlSec = null,
    metadata = {},
  }) {
    assertOpen();
    if (typeof title !== 'string' || !title.trim()) {
      throw new StateStoreError('invalid-input', 'Handoff title is required');
    }
    assertValidName(sourceMachineId, 'sourceMachineId');
    if (targetMachineId !== null && targetMachineId !== undefined) {
      assertValidName(targetMachineId, 'targetMachineId');
    }
    const doc = getDoc();
    const id = handoffId ? assertValidId(handoffId, 'handoffId') : `handoff-${randomUUID().slice(0, 12)}`;
    if (doc.handoffs[id]) {
      throw new StateStoreError('conflict', `Handoff already exists: ${id}`);
    }
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expiresAt = ttlSec !== null && ttlSec !== undefined
      ? new Date(now + parseTtlSec(ttlSec, 3600) * 1000).toISOString()
      : null;

    const rec = {
      handoffId: id,
      status: 'pending',
      title: title.trim(),
      sourceMachineId,
      sourceSessionId: sourceSessionId ? assertValidId(sourceSessionId, 'sourceSessionId') : null,
      targetMachineId: targetMachineId || null,
      worktreeAssetId: worktreeAssetId ? assertValidId(worktreeAssetId, 'worktreeAssetId') : null,
      createdBy: createdBy ? String(createdBy) : null,
      payload: assertBoundedJson(payload, 'payload'),
      claimedBy: null,
      consumedAt: null,
      expiresAt,
      metadata: assertBoundedJson(metadata, 'metadata'),
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 1,
    };
    doc.handoffs[id] = rec;
    commitMutation();
    return structuredClone(rec);
  }

  function checkHandoffExpiry(existing, now) {
    if (existing.expiresAt && Date.parse(existing.expiresAt) <= now) {
      if (existing.status === 'pending' || existing.status === 'claimed') {
        const doc = getDoc();
        doc.handoffs[existing.handoffId] = deepMergePreservingUnknown(existing, {
          status: 'expired',
          updatedAt: new Date(now).toISOString(),
          revision: existing.revision + 1,
        });
        commitMutation();
      }
      throw new StateStoreError('handoff-expired', `Handoff ${existing.handoffId} expired at ${existing.expiresAt}`);
    }
  }

  function claimHandoff(handoffId, { principal, machineId, sessionId = null }) {
    assertOpen();
    assertValidId(handoffId, 'handoffId');
    if (typeof principal !== 'string' || !principal.trim()) {
      throw new StateStoreError('invalid-input', 'claimHandoff requires principal');
    }
    assertValidName(machineId, 'machineId');
    const doc = getDoc();
    const existing = doc.handoffs[handoffId];
    if (!existing) throw new StateStoreError('not-found', `Handoff not found: ${handoffId}`);
    const now = nowMs();
    checkHandoffExpiry(existing, now);
    if (existing.targetMachineId && existing.targetMachineId !== machineId) {
      throw new StateStoreError('target-mismatch', `Handoff ${handoffId} targets "${existing.targetMachineId}", not "${machineId}"`);
    }
    if (existing.status === 'consumed') {
      throw new StateStoreError(
        'handoff-already-consumed',
        `Handoff ${handoffId} was already consumed at ${existing.consumedAt} by ${existing.claimedBy?.principal || 'unknown'}`,
        { claimedBy: existing.claimedBy, consumedAt: existing.consumedAt },
      );
    }
    if (existing.status !== 'pending') {
      throw new StateStoreError(
        'handoff-claimed',
        `Handoff ${handoffId} is not pending (status="${existing.status}", claimant=${existing.claimedBy?.principal || 'unknown'} on ${existing.claimedBy?.machineId || 'unknown'})`,
        { status: existing.status, claimedBy: existing.claimedBy },
      );
    }
    const nowIso = new Date(now).toISOString();
    doc.handoffs[handoffId] = deepMergePreservingUnknown(existing, {
      status: 'claimed',
      claimedBy: {
        principal: principal.trim(),
        machineId,
        sessionId: sessionId ? assertValidId(sessionId, 'sessionId') : null,
        claimedAt: nowIso,
      },
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return structuredClone(doc.handoffs[handoffId]);
  }

  function consumeHandoff(handoffId, { principal, machineId, sessionId = null }) {
    assertOpen();
    assertValidId(handoffId, 'handoffId');
    if (typeof principal !== 'string' || !principal.trim()) {
      throw new StateStoreError('invalid-input', 'consumeHandoff requires principal');
    }
    assertValidName(machineId, 'machineId');
    const doc = getDoc();
    const existing = doc.handoffs[handoffId];
    if (!existing) throw new StateStoreError('not-found', `Handoff not found: ${handoffId}`);
    const now = nowMs();
    checkHandoffExpiry(existing, now);
    if (existing.targetMachineId && existing.targetMachineId !== machineId) {
      throw new StateStoreError('target-mismatch', `Handoff ${handoffId} targets "${existing.targetMachineId}", not "${machineId}"`);
    }
    if (existing.status === 'consumed') {
      throw new StateStoreError(
        'handoff-already-consumed',
        `Handoff ${handoffId} was already consumed at ${existing.consumedAt} by ${existing.claimedBy?.principal || 'unknown'}`,
        { claimedBy: existing.claimedBy, consumedAt: existing.consumedAt },
      );
    }
    if (existing.status === 'claimed') {
      const sameClaimant = existing.claimedBy?.principal === principal.trim()
        && existing.claimedBy?.machineId === machineId
        && (!existing.claimedBy?.sessionId || !sessionId || existing.claimedBy.sessionId === sessionId);
      if (!sameClaimant) {
        throw new StateStoreError(
          'handoff-claimed',
          `Handoff ${handoffId} is already claimed by ${existing.claimedBy?.principal} on ${existing.claimedBy?.machineId}`,
          { claimedBy: existing.claimedBy },
        );
      }
    } else if (existing.status !== 'pending') {
      throw new StateStoreError('conflict', `Handoff ${handoffId} cannot be consumed (status="${existing.status}")`);
    }

    const nowIso = new Date(now).toISOString();
    const claimant = existing.claimedBy || {
      principal: principal.trim(),
      machineId,
      sessionId: sessionId ? assertValidId(sessionId, 'sessionId') : null,
      claimedAt: nowIso,
    };
    doc.handoffs[handoffId] = deepMergePreservingUnknown(existing, {
      status: 'consumed',
      claimedBy: claimant,
      consumedAt: nowIso,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation();
    return structuredClone(doc.handoffs[handoffId]);
  }

  function cancelHandoff(handoffId) {
    assertOpen();
    assertValidId(handoffId, 'handoffId');
    const doc = getDoc();
    const existing = doc.handoffs[handoffId];
    if (!existing) throw new StateStoreError('not-found', `Handoff not found: ${handoffId}`);
    if (existing.status === 'consumed' || existing.status === 'cancelled') {
      throw new StateStoreError('conflict', `Handoff ${handoffId} is already ${existing.status}`);
    }
    doc.handoffs[handoffId] = deepMergePreservingUnknown(existing, {
      status: 'cancelled',
      updatedAt: currentIso(),
      revision: existing.revision + 1,
    });
    commitMutation();
    return structuredClone(doc.handoffs[handoffId]);
  }

  function getHandoff(handoffId) {
    assertOpen();
    assertValidId(handoffId, 'handoffId');
    const doc = getDoc();
    return doc.handoffs[handoffId] ? structuredClone(doc.handoffs[handoffId]) : null;
  }

  function listHandoffs(filter = {}) {
    assertOpen();
    const doc = getDoc();
    const out = [];
    for (const h of Object.values(doc.handoffs)) {
      if (filter.status && h.status !== filter.status) continue;
      if (filter.sourceMachineId && h.sourceMachineId !== filter.sourceMachineId) continue;
      if (filter.targetMachineId && h.targetMachineId !== filter.targetMachineId) continue;
      if (filter.worktreeAssetId && h.worktreeAssetId !== filter.worktreeAssetId) continue;
      out.push(structuredClone(h));
    }
    out.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return out;
  }

  return {
    createTask,
    claimTask,
    renewTaskLease,
    releaseTask,
    completeTask: (taskId, opts) => finishTask(taskId, 'completed', opts),
    failTask: (taskId, opts) => finishTask(taskId, 'failed', opts),
    cancelTask: (taskId, opts) => finishTask(taskId, 'cancelled', opts),
    getTask,
    listTasks,

    createHandoff,
    claimHandoff,
    consumeHandoff,
    cancelHandoff,
    getHandoff,
    listHandoffs,
  };
}
