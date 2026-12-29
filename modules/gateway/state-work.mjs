import { randomUUID } from 'node:crypto';
import { canonicalJson } from './auth.mjs';
import { assertValidName } from './protocol.mjs';

const TASK_KINDS = new Set(['task', 'ask', 'review', 'maintenance']);

export function readTaskDispatch(task) {
  const sources = [task.payload, task.metadata, task];
  const field = (key, valid) => sources.map(source => source?.[key]).find(valid) ?? null;
  const text = value => typeof value === 'string' && value.length > 0;
  return {
    autopilot: sources.some(source => source?.autopilot === true),
    repo: field('repo', text),
    prNumber: field('prNumber', value => Number.isSafeInteger(value) && value > 0),
    targetRef: field('targetRef', text),
    expectedHeadSha: field('expectedHeadSha', text),
  };
}

export function isInteractiveRecoveryTask(task) {
  return task.kind === 'ask' && !readTaskDispatch(task).autopilot;
}

/**
 * Queued task/ask dispatch and exactly-once handoff baton operations
 * backed by Gateway's central versioned state store.
 */
export function createWorkRoutingOps({
  getDoc,
  assertOpen,
  assertWritable,
  commitMutation,
  nowMs,
  currentIso,
  isAutonomyPaused = null,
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
    newLeaseId,
    checkExpectedRevision,
    applyPagination,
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
    assertWritable();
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
    commitMutation(() => { delete doc.tasks[id]; });
    return structuredClone(rec);
  }

  function assertCompatibleTaskSchema(task, taskId) {
    if (task && task.schemaVersion !== undefined) {
      const ver = Number(task.schemaVersion);
      if (!Number.isInteger(ver) || ver < 1 || ver > 1) {
        throw new StateStoreError(
          'incompatible-schema',
          `Task ${taskId} uses unsupported schemaVersion=${String(task.schemaVersion)} and is write-blocked pending version-aware repair`,
        );
      }
    }
  }

  function claimTask(taskId, {
    owner,
    machineId,
    sessionId = null,
    ttlSec = 300,
    claimKey = null,
    expectedRevision = undefined,
    operatorDirectedRepair = false,
  }) {
    assertWritable();
    assertValidId(taskId, 'taskId');
    if (typeof owner !== 'string' || !owner.trim()) {
      throw new StateStoreError('invalid-input', 'claimTask requires owner');
    }
    assertValidName(machineId, 'machineId');
    const normOwner = owner.trim();
    const normSession = sessionId ? assertValidId(sessionId, 'sessionId') : null;
    const normClaimKey = claimKey ? String(claimKey).trim() : null;
    const ttl = parseTtlSec(ttlSec, 300);
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    assertCompatibleTaskSchema(existing, taskId);
    const autonomyPaused = doc.recoveryAutonomyPaused === true
      || (typeof isAutonomyPaused === 'function' && Boolean(isAutonomyPaused()));
    // Interactive operator questions (`kind === 'ask'` without autopilot) remain available during safe-start recovery!
    const interactiveAskAllowed = isInteractiveRecoveryTask(existing);
    if (autonomyPaused && operatorDirectedRepair !== true && !interactiveAskAllowed) {
      throw new StateStoreError(
        'recovery-paused',
        `Unattended task claim for ${taskId} is blocked while Gateway is in safe-start recovery or interrupted resume transition`,
      );
    }

    const now = nowMs();
    const liveClaim = isLeaseLive(existing.claim, now);
    // Repeat-safe retry of an already-succeeded claim when caller provides a matching claimKey.
    if (normClaimKey && liveClaim && existing.claim.claimKey === normClaimKey
      && existing.claim.owner === normOwner
      && existing.claim.machineId === machineId
      && existing.claim.sessionId === normSession) {
      return { task: structuredClone(existing), lease: structuredClone(existing.claim) };
    }

    checkExpectedRevision(existing, expectedRevision, `tasks/${taskId}`);

    if (existing.targetMachineId && existing.targetMachineId !== machineId) {
      throw new StateStoreError(
        'target-mismatch',
        `Task ${taskId} targets machine "${existing.targetMachineId}", not "${machineId}"`,
      );
    }

    if (existing.status !== 'queued') {
      const repairClaimable = operatorDirectedRepair === true && existing.status === 'paused-for-recovery' && !liveClaim;
      const reclaimable = repairClaimable || ((existing.status === 'claimed' || existing.status === 'running' || existing.status === 'waiting') && !liveClaim);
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
      leaseId: newLeaseId(),
      owner: normOwner,
      machineId,
      sessionId: normSession,
      claimKey: normClaimKey,
      acquiredAt: nowIso,
      expiresAt: new Date(now + ttl * 1000).toISOString(),
    };
    // Replace claim wholesale so expired lease fields (such as an old claimKey) never bleed into the new lease.
    doc.tasks[taskId] = {
      ...deepMergePreservingUnknown(existing, {
        status: 'claimed',
        updatedAt: nowIso,
        revision: existing.revision + 1,
      }),
      claim: lease,
    };
    commitMutation(() => { doc.tasks[taskId] = existing; });
    return { task: structuredClone(doc.tasks[taskId]), lease: structuredClone(lease) };
  }

  function renewTaskLease(taskId, { leaseId, ttlSec = 300, status = undefined }) {
    assertWritable();
    assertValidId(taskId, 'taskId');
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    assertCompatibleTaskSchema(existing, taskId);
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
    commitMutation(() => { doc.tasks[taskId] = existing; });
    return { task: structuredClone(doc.tasks[taskId]), lease: structuredClone(updatedClaim) };
  }

  function releaseTask(taskId, { leaseId = null, force = false, reason = null } = {}) {
    assertWritable();
    assertValidId(taskId, 'taskId');
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    assertCompatibleTaskSchema(existing, taskId);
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
    commitMutation(() => { doc.tasks[taskId] = existing; });
    return structuredClone(doc.tasks[taskId]);
  }

  function finishTask(taskId, terminalStatus, { leaseId = null, force = false, result = null, error = null } = {}) {
    assertWritable();
    assertValidId(taskId, 'taskId');
    assertValidEnum(terminalStatus, new Set(['completed', 'failed', 'cancelled']), 'terminal task status');
    const doc = getDoc();
    const existing = doc.tasks[taskId];
    if (!existing) throw new StateStoreError('not-found', `Task not found: ${taskId}`);
    assertCompatibleTaskSchema(existing, taskId);
    if (['completed', 'failed', 'cancelled'].includes(existing.status)) {
      throw new StateStoreError('conflict', `Task ${taskId} is already terminal (status="${existing.status}")`);
    }
    const now = nowMs();
    if (terminalStatus !== 'cancelled' && !force) {
      if (!existing.claim || existing.claim.leaseId !== leaseId) {
        throw new StateStoreError('lease-conflict', `Task ${taskId} requires matching active leaseId to transition to ${terminalStatus}`);
      }
      if (!isLeaseLive(existing.claim, now)) {
        throw new StateStoreError('lease-expired', `Task ${taskId} lease ${leaseId} has expired; reclaim before marking ${terminalStatus}`);
      }
    }
    const nowIso = new Date(now).toISOString();
    doc.tasks[taskId] = deepMergePreservingUnknown(existing, {
      status: terminalStatus,
      claim: null,
      ...(result !== null ? { result: assertBoundedJson(result, 'result') } : {}),
      ...(error !== null ? { error: String(error) } : {}),
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation(() => { doc.tasks[taskId] = existing; });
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
    return applyPagination(out, filter);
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
    assertWritable();
    if (typeof title !== 'string' || !title.trim()) {
      throw new StateStoreError('invalid-input', 'Handoff title is required');
    }
    assertValidName(sourceMachineId, 'sourceMachineId');
    if (targetMachineId !== null && targetMachineId !== undefined) {
      assertValidName(targetMachineId, 'targetMachineId');
    }
    const doc = getDoc();
    const normTitle = title.trim();
    const normSourceSession = sourceSessionId ? assertValidId(sourceSessionId, 'sourceSessionId') : null;
    const normTarget = targetMachineId || null;
    const normAsset = worktreeAssetId ? assertValidId(worktreeAssetId, 'worktreeAssetId') : null;
    const normCreatedBy = createdBy ? String(createdBy) : null;
    const normPayload = assertBoundedJson(payload, 'payload');
    const normMetadata = assertBoundedJson(metadata, 'metadata');

    const id = handoffId ? assertValidId(handoffId, 'handoffId') : `handoff-${randomUUID().slice(0, 12)}`;
    const existing = doc.handoffs[id];
    if (existing) {
      // Caller-supplied handoffId is repeat-safe when creation parameters match verbatim.
      const sameParams = Boolean(handoffId)
        && existing.title === normTitle
        && existing.sourceMachineId === sourceMachineId
        && (existing.sourceSessionId ?? null) === normSourceSession
        && (existing.targetMachineId ?? null) === normTarget
        && (existing.worktreeAssetId ?? null) === normAsset
        && (existing.createdBy ?? null) === normCreatedBy
        && canonicalJson(existing.payload ?? {}) === canonicalJson(normPayload)
        && canonicalJson(existing.metadata ?? {}) === canonicalJson(normMetadata);
      if (sameParams) return structuredClone(existing);
      throw new StateStoreError('conflict', `Handoff already exists with different parameters: ${id}`);
    }
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expiresAt = ttlSec !== null && ttlSec !== undefined
      ? new Date(now + parseTtlSec(ttlSec, 3600) * 1000).toISOString()
      : null;

    const rec = {
      handoffId: id,
      status: 'pending',
      title: normTitle,
      sourceMachineId,
      sourceSessionId: normSourceSession,
      targetMachineId: normTarget,
      worktreeAssetId: normAsset,
      createdBy: normCreatedBy,
      payload: normPayload,
      claimedBy: null,
      consumedAt: null,
      expiresAt,
      metadata: normMetadata,
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 1,
    };
    doc.handoffs[id] = rec;
    commitMutation(() => { delete doc.handoffs[id]; });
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
        commitMutation(() => { doc.handoffs[existing.handoffId] = existing; });
      }
      throw new StateStoreError('handoff-expired', `Handoff ${existing.handoffId} expired at ${existing.expiresAt}`);
    }
  }

  function claimHandoff(handoffId, { principal, machineId, sessionId = null }) {
    assertWritable();
    assertValidId(handoffId, 'handoffId');
    if (typeof principal !== 'string' || !principal.trim()) {
      throw new StateStoreError('invalid-input', 'claimHandoff requires principal');
    }
    assertValidName(machineId, 'machineId');
    const doc = getDoc();
    const existing = doc.handoffs[handoffId];
    if (!existing) throw new StateStoreError('not-found', `Handoff not found: ${handoffId}`);
    if (existing.status === 'consumed') {
      throw new StateStoreError(
        'handoff-already-consumed',
        `Handoff ${handoffId} was already consumed at ${existing.consumedAt} by ${existing.claimedBy?.principal || 'unknown'}`,
        { claimedBy: existing.claimedBy, consumedAt: existing.consumedAt },
      );
    }
    if (existing.status === 'cancelled') {
      throw new StateStoreError('conflict', `Handoff ${handoffId} is already cancelled`);
    }
    const now = nowMs();
    checkHandoffExpiry(existing, now);
    if (existing.targetMachineId && existing.targetMachineId !== machineId) {
      throw new StateStoreError('target-mismatch', `Handoff ${handoffId} targets "${existing.targetMachineId}", not "${machineId}"`);
    }
    const normPrincipal = principal.trim();
    const normSession = sessionId ? assertValidId(sessionId, 'sessionId') : null;
    if (existing.status === 'claimed') {
      // Identical claimant retrying after a lost reply gets the existing claim idempotently.
      const sameClaimant = existing.claimedBy?.principal === normPrincipal
        && existing.claimedBy?.machineId === machineId
        && (existing.claimedBy?.sessionId ?? null) === normSession;
      if (sameClaimant) return structuredClone(existing);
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
        principal: normPrincipal,
        machineId,
        sessionId: normSession,
        claimedAt: nowIso,
      },
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation(() => { doc.handoffs[handoffId] = existing; });
    return structuredClone(doc.handoffs[handoffId]);
  }

  function consumeHandoff(handoffId, { principal, machineId, sessionId = null }) {
    assertWritable();
    assertValidId(handoffId, 'handoffId');
    if (typeof principal !== 'string' || !principal.trim()) {
      throw new StateStoreError('invalid-input', 'consumeHandoff requires principal');
    }
    assertValidName(machineId, 'machineId');
    const doc = getDoc();
    const existing = doc.handoffs[handoffId];
    if (!existing) throw new StateStoreError('not-found', `Handoff not found: ${handoffId}`);
    if (existing.status === 'consumed') {
      throw new StateStoreError(
        'handoff-already-consumed',
        `Handoff ${handoffId} was already consumed at ${existing.consumedAt} by ${existing.claimedBy?.principal || 'unknown'}`,
        { claimedBy: existing.claimedBy, consumedAt: existing.consumedAt },
      );
    }
    if (existing.status === 'cancelled') {
      throw new StateStoreError('conflict', `Handoff ${handoffId} cannot be consumed (status="cancelled")`);
    }
    const now = nowMs();
    checkHandoffExpiry(existing, now);
    if (existing.targetMachineId && existing.targetMachineId !== machineId) {
      throw new StateStoreError('target-mismatch', `Handoff ${handoffId} targets "${existing.targetMachineId}", not "${machineId}"`);
    }
    const normSession = sessionId ? assertValidId(sessionId, 'sessionId') : null;
    if (existing.status === 'claimed') {
      const sameClaimant = existing.claimedBy?.principal === principal.trim()
        && existing.claimedBy?.machineId === machineId
        && (!existing.claimedBy?.sessionId || existing.claimedBy.sessionId === normSession);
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
      sessionId: normSession,
      claimedAt: nowIso,
    };
    doc.handoffs[handoffId] = deepMergePreservingUnknown(existing, {
      status: 'consumed',
      claimedBy: claimant,
      consumedAt: nowIso,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation(() => { doc.handoffs[handoffId] = existing; });
    return structuredClone(doc.handoffs[handoffId]);
  }

  function cancelHandoff(handoffId) {
    assertWritable();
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
    commitMutation(() => { doc.handoffs[handoffId] = existing; });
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
    return applyPagination(out, filter);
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
