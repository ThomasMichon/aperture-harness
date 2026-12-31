import { isSafeMetadataDisplayName, scrubSessionExcerpt } from '../excerpt-scrubber.mjs';
import { NONTERMINAL_QUEUE_STATUSES } from './agent-queues.mjs';
import { hasSupportedAhpSchema, matchesQueueIncarnation } from './state-ahp.mjs';
import { canReclaimSessionQueue, hasBridgeSatelliteBinding, StateStoreError } from './state-store.mjs';

const LIVE = new Set(['active', 'idle', 'starting']);
const OPEN_CLAIM = new Set(['active', 'requires-settlement']);
const WAITING_SCHEDULE = new Set(['queued', 'blocked-on-dep', 'not-yet', 'awaiting-eval']);
const SETTLED_AGENDA = new Set(['verified', 'failed', 'canceled', 'superseded', 'parked']);
const PREVIEW = 5;
const RECENT_MS = 24 * 60 * 60 * 1000;
const MAX_REPLY_BYTES = 8 * 1024 * 1024;
const invalid = message => new StateStoreError('invalid-input', message);
const array = value => Array.isArray(value) ? value : [];
const age = (value, now) => Number.isFinite(Date.parse(value)) ? Math.max(0, now - Date.parse(value)) : 0;
const compareText = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const byPriority = (a, b) => b.priority - a.priority || compareText(a.createdAt ?? '', b.createdAt ?? '') || compareText(a.id, b.id);
const retained = session => Boolean(session && !session.executionEndConfirmed && !session.hostLossConfirmed
  && !session.bridgeExecutionEndConfirmed && !session.hostCloseConfirmed && !session.metadata?.hostClosePending
  && !session.pendingHostCloseIds?.length && !canReclaimSessionQueue(session));
const live = session => LIVE.has(session?.status) && retained(session);
const openThread = thread => !['resolved', 'archived'].includes(thread.conversationStatus ?? thread.status)
  && !['verified', 'canceled', 'parked'].includes(thread.executionStatus);
const dirty = claim => claim.resourceKind === 'worktree' && ['dirty', 'ahead'].includes(claim.dirtyState);
const priorityOf = (...values) => values.find(Number.isFinite) ?? 50;
const intakeThread = intake => intake.resultRef?.threadId ?? intake.finalRoute?.targetThreadId ?? intake.requirements?.targetThreadId ?? null;
const dedicatedIntake = intake => intake?.requirements?.dedicatedAgent === true
  || (intake?.finalRoute?.routeKind === 'new_task' && intake.finalRoute.proposedAssignmentMode === 'dedicated');

export function matchesStewardRoutineWorker(occurrence, session) {
  return Boolean(session && occurrence.occurrenceId && occurrence.sessionId === session.sessionId
    && occurrence.occurrenceId === session.metadata?.occurrenceId);
}

const unfinishedRoutine = occurrence => ['running', 'awaiting-eval'].includes(occurrence.status);
export const routinePreventsAssignment = (occurrence, threadId) => !threadId || occurrence.threadId !== threadId;

export function* stewardRoutineBindings(occurrences, sessionById) {
  for (const occurrence of occurrences) {
    if (unfinishedRoutine(occurrence) && matchesStewardRoutineWorker(occurrence, sessionById(occurrence.sessionId))) yield occurrence;
  }
}

function boundedText(value, max) {
  return typeof value === 'string' ? value.slice(0, max) : null;
}

export function sanitizeActivitySummary(value) {
  if (value === null) return null;
  if (typeof value !== 'string') throw invalid('activitySummary must be a string or null');
  // Redact before and after the canonical scrubber: it normalizes escaped separators.
  const paths = text => text
    .replace(/(["'])(?:[A-Za-z](?::|%3a)|~)?(?:[\\/]|%2f|%5c)[^\r\n]*?\1/giu, '[REDACTED_PATH]')
    .replace(/(^|[\s=:(),{[`<>])(?:[A-Za-z](?::|%3a)|~)?(?:[\\/]|%2f|%5c)[^\r\n]*/giu, '$1[REDACTED_PATH]');
  const prepared = value.length > 65_536 ? value : paths(value);
  const scrubbed = scrubSessionExcerpt(prepared, 65_536, { redactEmail: true }).text ?? '';
  return paths(scrubbed).replaceAll('[REDACTED]', 'REDACTED')
    .replace(/[\p{Cc}\u2028\u2029]+/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, 240) || null;
}

const safeSpecialty = value => isSafeMetadataDisplayName(value) && !/[\p{Cc}\u2028\u2029\\/]/u.test(value);

export function normalizeAgentContext(params, now) {
  const patch = {};
  if (params.specialties !== undefined) {
    if (!Array.isArray(params.specialties) || params.specialties.length > 16
      || params.specialties.some(value => !safeSpecialty(value) || value.length > 64)) {
      throw invalid('specialties must contain up to 16 safe display names, each at most 64 characters');
    }
    patch.specialties = [...new Set(params.specialties.map(value => value.trim()))];
  }
  if (params.activitySummary !== undefined) patch.activitySummary = sanitizeActivitySummary(params.activitySummary);
  if (!Object.keys(patch).length) throw invalid('Provide specialties or activitySummary');
  return { ...patch, updatedAt: new Date(now).toISOString() };
}

function pageOptions({ limit = 50, offset = 0 } = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200 || !Number.isSafeInteger(offset) || offset < 0) {
    throw invalid('Expected limit between 1 and 200 and a non-negative offset');
  }
  return { limit, offset };
}

function page(items, { limit, offset }) {
  const result = [];
  let bytes = 0;
  for (const item of items.slice(offset, offset + limit)) {
    bytes += Buffer.byteLength(JSON.stringify(item)) + 1;
    if (bytes > MAX_REPLY_BYTES / 8) break;
    result.push(item);
  }
  return { items: result, nextOffset: offset + result.length < items.length ? offset + result.length : null };
}

function group(items, key) {
  const result = new Map();
  for (const item of items) {
    const id = key(item);
    if (id == null) continue;
    if (!result.has(id)) result.set(id, []);
    result.get(id).push(item);
  }
  return result;
}

const index = (items, key) => new Map(items.map(item => [item[key], item]));
const recentFirst = (a, b) => compareText(b.updatedAt ?? '', a.updatedAt ?? '');

function requirementsOf(...sources) {
  const specialties = new Map();
  for (const source of sources) {
    for (const name of array(source?.requiredSpecialty)) {
      if (safeSpecialty(name)) specialties.set(name.trim().toLowerCase(), name.trim());
    }
  }
  const criteria = sources.find(source => Array.isArray(source?.exitCriteria))?.exitCriteria ?? [];
  return {
    dedicatedAgent: sources.some(source => source?.dedicatedAgent === true),
    requiredSpecialty: [...specialties.values()].slice(0, 32),
    exitCriteria: Buffer.byteLength(JSON.stringify(criteria)) <= 16_384 ? criteria : ['[See source for exit criteria]'],
  };
}

export function resolveStewardRequirements({ thread, item, intakes = [], requirements, priority, agendaItems = [] }) {
  const taskSources = [thread?.requirements, thread?.metadata?.requirements, thread?.contract];
  const sources = [requirements, item?.requirements, ...intakes.map(intake => intake.requirements), ...taskSources];
  const specialties = new Map();
  const criteria = new Map();
  for (const source of sources) {
    const required = source?.requiredSpecialty;
    if (required !== undefined && (!Array.isArray(required) || required.length > 32 || required.some(name => !safeSpecialty(name)))) {
      throw invalid('requirements.requiredSpecialty must contain up to 32 safe specialty names');
    }
    for (const name of required ?? []) {
      const key = name.trim().toLowerCase();
      if (!specialties.has(key)) specialties.set(key, name.trim());
    }
    if (source?.exitCriteria !== undefined && !Array.isArray(source.exitCriteria)) throw invalid('exitCriteria must be an array');
    for (const criterion of source?.exitCriteria ?? []) criteria.set(JSON.stringify(criterion), criterion);
  }
  if (specialties.size > 32) throw invalid('The combined specialty requirements exceed 32 names');
  const reviewerSources = [...sources, ...agendaItems.filter(item => !SETTLED_AGENDA.has(item.status)
    && (item.executionRevision == null || item.executionRevision === thread?.executionRevision))];
  const authors = [...new Set(reviewerSources.filter(source => source?.excludeAuthor === true).flatMap(source => {
    const ids = [source.authorSessionId, ...array(source.authorSessionIds)].filter(Boolean);
    return ids.length ? ids : [null];
  }))];
  return {
    authors,
    effective: {
      dedicatedAgent: thread?.metadata?.assignmentMode === 'dedicated' || item?.assignmentMode === 'dedicated'
        || intakes.some(dedicatedIntake) || sources.some(source => source?.dedicatedAgent === true),
      requiredSpecialty: [...specialties.values()], exitCriteria: [...criteria.values()],
      priority: Math.min(100, Math.max(0, Math.round(priorityOf(priority, requirements?.priority, item?.priority, item?.requirements?.priority,
        ...intakes.flatMap(intake => [intake.finalRoute?.proposedPriority, intake.requirements?.priority]),
        thread?.metadata?.priority, ...taskSources.map(source => source?.priority), thread?.priority)))),
      ...(authors.length && { excludeAuthor: true, authorSessionIds: authors }),
    },
  };
}

export function missingStewardSpecialties(names, required) {
  const available = new Set(array(names).filter(name => safeSpecialty(name) && name.length <= 64).slice(0, 16)
    .map(name => name.trim().toLowerCase()));
  return required.filter(name => !available.has(name.toLowerCase()));
}

export function stewardQueueItem(item) {
  const { queueItemId, sessionId, threadId, intakeId, priority, position, status, assignmentMode, blockerInfo, revision, createdAt, updatedAt } = item;
  return { queueItemId, sessionId, threadId, intakeId, title: boundedText(item.title, 300),
    priority, position, status, assignmentMode, requirements: requirementsOf(item.requirements), blockerInfo, revision, createdAt, updatedAt };
}

function post(record, kind, { requirements, assignmentStatus = 'unattended', assignedSessionId = null, pendingSteeringCardCount = 0 } = {}) {
  const id = record.threadId && kind === 'thread' ? record.threadId : record.intakeId && kind === 'intake' ? record.intakeId : record.queueItemId;
  return { kind, id, threadId: kind === 'intake' ? intakeThread(record) : record.threadId ?? null,
    title: boundedText(record.title ?? (kind === 'intake' ? record.message : null), 300),
    sourceKind: boundedText(record.sourceKind ?? record.externalOrigin?.sourceKind ?? record.externalOrigin?.source, 32) ?? 'operator',
    mode: record.mode ?? record.requirements?.mode ?? record.finalRoute?.proposedMode ?? record.proposedRoute?.proposedMode ?? null,
    priority: priorityOf(record.priority, record.finalRoute?.proposedPriority, record.requirements?.priority, record.proposedRoute?.proposedPriority),
    requirements: requirements ?? requirementsOf(record.requirements), assignmentStatus, assignedSessionId,
    pendingSteeringCardCount, createdAt: record.createdAt ?? null, updatedAt: record.updatedAt ?? null };
}

function unattended(post, reason, now, blockerInfo = null) {
  return { ...post, reason, blockerInfo, ageMs: age(post.createdAt, now) };
}

export function computeAgentLoad({ status, activeDedicated = false, activeDirect = false, activeCount = 0, queuedCount = 0,
  waitingCount = 0, obligationCount = 0, maxLoad = 6 }) {
  const loadScore = (activeDedicated ? 3 : activeCount || activeDirect ? 2 : 0) + queuedCount + 0.5 * waitingCount + obligationCount;
  const availability = !['idle', 'active'].includes(status) ? 'unavailable'
    : loadScore >= maxLoad ? 'saturated'
      : status === 'active' || activeDedicated || activeCount || activeDirect ? 'busy' : 'idle';
  return { loadScore, availability };
}

function checksState(pr) {
  if (typeof pr.checksState === 'string') return pr.checksState;
  const checks = array(pr.checks);
  if (!checks.length) return 'unknown';
  if (checks.some(check => ['failure', 'failed', 'cancelled', 'timed_out', 'action_required', 'startup_failure', 'stale', 'error']
    .includes(String(check.conclusion ?? check.state ?? check.status).toLowerCase()))) return 'failed';
  return checks.every(check => ['success', 'passed', 'neutral', 'skipped', 'succeeded']
    .includes(String(check.conclusion ?? check.state ?? check.status).toLowerCase())) ? 'passed' : 'pending';
}

function* readPages(read, name) {
  let cursor;
  do {
    const result = read(cursor);
    yield* result[name];
    cursor = result.nextCursor;
  } while (cursor != null);
}

// Authorize the records and their links before joining, counting, or paginating.
// The control plane supplies the same principal/machine checks as the writers.
export function collectStewardState({ stateStore, forumStore, routingIntakeStore, agentQueueStore, agendaScheduler, forgeStore, routinesStore,
  canRead, canAssignReview = () => false, hasPendingQueueReclaim = () => false, now, maxLoad = 6 }) {
  if (!Number.isFinite(maxLoad) || maxLoad <= 0) throw invalid('maxLoad must be positive');
  const allSessions = index(stateStore.listSessions(), 'sessionId');
  const sessions = new Map([...allSessions].filter(([, session]) => canRead('session', session)));
  const stateThreads = stateStore.listThreads();
  const allThreads = index(stateThreads, 'threadId');
  for (const thread of forumStore?.iterateThreads() ?? []) allThreads.set(thread.threadId, thread);
  const threads = new Map([...allThreads].filter(([, thread]) => canRead('thread', thread)));
  const intakes = Array.from(readPages(cursor => routingIntakeStore?.listIntake({ cursor, limit: 40 }) ?? { items: [] }, 'items'),
    ({ message, extra, ...item }) => ({ ...item, title: item.title ?? boundedText(message, 300) }));
  const allIntakes = index(intakes, 'intakeId');
  const visibleIntakes = intakes.filter(item => canRead('intake', item) && [...new Set([
    intakeThread(item), item.proposedRoute?.targetThreadId, item.finalRoute?.targetThreadId, item.resultRef?.threadId,
    ...array(item.proposedRoute?.candidates).map(candidate => candidate.threadId), ...array(item.finalRoute?.candidates).map(candidate => candidate.threadId),
  ].filter(Boolean))].every(id => !allThreads.has(id) || threads.has(id)));
  const intakeById = index(visibleIntakes, 'intakeId');
  const taskIntakes = group(intakes.filter(item => item.finalRoute?.routeKind === 'new_task' && item.resultRef?.threadId), item => item.resultRef.threadId);
  for (const items of taskIntakes.values()) items.sort((a, b) => Number(dedicatedIntake(b)) - Number(dedicatedIntake(a))
    || compareText(a.createdAt, b.createdAt) || compareText(a.intakeId, b.intakeId));
  const linkedIntakes = thread => [...new Set([allIntakes.get(thread.externalOrigin?.intakeId),
    ...(taskIntakes.get(thread.threadId) ?? [])].filter(Boolean))];
  const hiddenIntake = thread => linkedIntakes(thread).some(item => !intakeById.has(item.intakeId))
    || Boolean(thread.externalOrigin?.intakeId && !allIntakes.has(thread.externalOrigin.intakeId));
  const taskRequirements = thread => requirementsOf(
    { dedicatedAgent: thread.metadata?.assignmentMode === 'dedicated' },
    thread.requirements, thread.metadata?.requirements, ...linkedIntakes(thread).filter(item => intakeById.has(item.intakeId))
      .map(item => ({ ...item.requirements, dedicatedAgent: dedicatedIntake(item) })), thread.contract,
  );
  const queue = [];
  const unassignableQueues = new Set();
  for (const status of [...NONTERMINAL_QUEUE_STATUSES, 'returned']) {
    for (const item of readPages(cursor => {
      const items = agentQueueStore?.list({ status, cursor, limit: 200 }) ?? [];
      return { items, nextCursor: items.length === 200 ? items.at(-1).queueItemId : null };
    }, 'items')) {
      const bound = allSessions.get(item.sessionId);
      const currentBinding = matchesQueueIncarnation(bound, item);
      const nonterminal = NONTERMINAL_QUEUE_STATUSES.has(item.status);
      const matchingOwner = currentBinding && bound.owner === item.owner;
      if (nonterminal && item.sessionId && !matchingOwner) unassignableQueues.add(item.sessionId);
      if (!canRead('queue', item) || (currentBinding && !sessions.has(item.sessionId))
        || (allThreads.has(item.threadId) && !threads.has(item.threadId))
        || (item.intakeId && !intakeById.has(item.intakeId))) {
        if (nonterminal) unassignableQueues.add(item.sessionId);
        continue;
      }
      queue.push({ ...item, covered: nonterminal && matchingOwner && live(bound),
        heldSuspended: nonterminal && matchingOwner && bound.status === 'suspended' && retained(bound) });
    }
  }
  queue.sort((a, b) => b.priority - a.priority || a.position - b.position || compareText(a.queueItemId, b.queueItemId));
  const liveQueue = queue.filter(item => item.covered);
  const queuesByAgent = group(liveQueue, item => item.sessionId);
  const queuesByTask = group(liveQueue, item => item.threadId);
  const intakesCovered = new Set(liveQueue.map(item => item.intakeId));
  const cards = [...readPages(cursor => forumStore?.listSteeringCards({ status: 'pending', cursor, limit: 100 }, id => threads.has(id))
    ?? { cards: [] }, 'cards')].filter(card => threads.has(card.threadId) && canRead('steering', card))
    .map(card => ({ cardId: card.cardId, threadId: card.threadId, title: boundedText(card.title, 300), createdAt: card.createdAt }));
  const cardsByTask = group(cards, card => card.threadId);
  const agendaRecords = agendaScheduler?.listItems() ?? [];
  const agenda = agendaRecords.filter(item => {
    const thread = threads.get(item.threadId);
    return thread && canRead('agenda', item)
      && (item.executionRevision == null || item.executionRevision === thread.executionRevision);
  });
  const agendaByTask = group(agenda, item => item.threadId);
  const routineOccurrences = [...(routinesStore?.stewardOccurrences() ?? [])];
  const routineBindings = [...stewardRoutineBindings(routineOccurrences, id => allSessions.get(id))];
  const routinesByWorker = group(routineBindings, item => item.sessionId);
  const routines = routineOccurrences.filter(item => (!item.threadId || threads.has(item.threadId))
    && canRead('routine', item));
  const visibleRoutines = new Set(routines);
  const waitingRoutines = new Set(routineBindings.filter(item => item.status === 'awaiting-eval'
    && visibleRoutines.has(item) && retained(allSessions.get(item.sessionId))).map(item => item.threadId));
  const runningRoutines = group(routineBindings.filter(item => item.status === 'running'
    && visibleRoutines.has(item) && live(allSessions.get(item.sessionId))), item => item.threadId);
  const scheduleWait = thread => (agendaByTask.get(thread.threadId) ?? []).some(item => WAITING_SCHEDULE.has(item.status))
    || waitingRoutines.has(thread.threadId) || ['awaiting-eval', 'not-yet'].includes(thread.executionStatus);
  const heldWait = item => {
    const thread = item.heldSuspended && threads.get(item.threadId);
    if (!thread || !openThread(thread)) return null;
    if (cardsByTask.get(thread.threadId)?.length) return 'waiting_steer';
    return scheduleWait(thread) ? 'waiting_schedule' : null;
  };
  for (const item of queue) if (item.intakeId && heldWait(item)) intakesCovered.add(item.intakeId);
  const taskByAgent = group([...stateThreads, ...allThreads.values()].filter(openThread), thread => thread.activeSessionId);
  const claims = stateStore.listClaims().filter(claim => OPEN_CLAIM.has(claim.status) && canRead('claim', claim)
    && (!claim.sessionId || sessions.has(claim.sessionId))
    && (!(claim.forumThreadId ?? claim.threadId) || threads.has(claim.forumThreadId ?? claim.threadId)));
  const allPrs = forgeStore?.listPrs({ state: 'open', limit: Number.MAX_SAFE_INTEGER }, { resolveForum: () => forumStore }) ?? [];
  const claimsById = index(claims, 'claimId');
  const prs = allPrs.filter(pr => {
    if (!canRead('pr', pr)) return false;
    const claim = pr.claim;
    if (claim?.claimId && stateStore.getClaim(claim.claimId) && !claimsById.has(claim.claimId)) return false;
    const ownerId = claim?.ownerId ?? pr.threadId;
    return claim?.forumThreadId ? threads.has(claim.forumThreadId)
      : claim?.ownerKind === 'session' ? sessions.has(ownerId) : threads.has(ownerId) || sessions.has(ownerId);
  });
  const claimsByAgent = group(claims, claim => claim.ownerKind === 'session' || !claim.threadId && !claim.forumThreadId ? claim.sessionId : null);
  const claimsByTask = group(claims, claim => claim.forumThreadId ?? claim.threadId);
  const prsByAgent = group(prs, pr => {
    const id = pr.claim?.ownerId ?? pr.threadId;
    return pr.claim?.ownerKind === 'session' || !pr.claim?.forumThreadId && !threads.has(id) ? id : null;
  });
  const prsByTask = group(prs, pr => pr.claim?.forumThreadId ?? (pr.claim?.ownerKind !== 'session' ? pr.claim?.ownerId ?? pr.threadId : null));
  const attachmentsByAgent = group(stateStore.listAttachments().filter(item => item.status === 'attached' && canRead('attachment', item)), item => item.sessionId);
  const agents = [];
  for (const session of sessions.values()) {
    if (!LIVE.has(session.status) && age(session.updatedAt, now) > RECENT_MS) continue;
    const sessionId = session.sessionId;
    const jobs = queuesByAgent.get(sessionId) ?? [];
    const rawBindings = taskByAgent.get(sessionId) ?? [];
    const boundTasks = [...index(rawBindings, 'threadId').values()];
    const forumBinding = forumStore?.getWorkerBinding(sessionId);
    const admitted = session.admittedThreadId ?? forumBinding?.threadId ?? boundTasks[0]?.threadId ?? null;
    const taskIds = [...new Set([...boundTasks.map(task => task.threadId), admitted].filter(id => id && threads.has(id)))];
    const agentClaims = [...new Set([...(claimsByAgent.get(sessionId) ?? []), ...taskIds.flatMap(id => claimsByTask.get(id) ?? [])])];
    const agentPrs = [...new Set([...(prsByAgent.get(sessionId) ?? []), ...taskIds.flatMap(id => prsByTask.get(id) ?? [])])];
    const countedPrClaims = new Set(agentPrs.map(pr => pr.claim?.claimId));
    const claimLoad = agentClaims.filter(claim => dirty(claim) || claim.resourceKind === 'pr' && !countedPrClaims.has(claim.claimId)).length;
    const pending = taskIds.flatMap(id => cardsByTask.get(id) ?? []);
    const activeItems = jobs.filter(item => item.status === 'active');
    const activeCount = activeItems.length;
    const queuedCount = jobs.filter(item => item.status === 'queued').length;
    const waitingCount = jobs.filter(item => item.status === 'waiting').length;
    const directTasks = live(session) ? boundTasks.filter(task => threads.has(task.threadId) && task.owner === session.owner
      && !activeItems.some(item => item.threadId === task.threadId)) : [];
    const assignedRoutines = routinesByWorker.get(sessionId) ?? [];
    const activeDedicated = activeItems.some(item => item.assignmentMode === 'dedicated')
      || directTasks.some(task => taskRequirements(task).dedicatedAgent)
      || assignedRoutines.length > 0 && retained(session);
    const attachedVenues = [];
    for (const item of attachmentsByAgent.get(sessionId) ?? []) {
      const venue = stateStore.getVenue(item.venueId);
      if (!venue || !canRead('venue', venue)) continue;
      attachedVenues.push({ venueId: venue.venueId, prefix: item.prefix ?? venue.prefix ?? null, kind: venue.kind,
        ...(venue.workspace ? { workspace: boundedText(venue.workspace, 1024) } : {}) });
      if (attachedVenues.length === PREVIEW) break;
    }
    const context = session.metadata?.stewardContext;
    const host = session.metadata?.hostId ? stateStore.getHost(session.metadata.hostId) : null;
    const verifiableStopBoundary = !hasBridgeSatelliteBinding(session) || Boolean(session.bridgePrincipal
      && session.metadata?.bridgeInstanceId && session.bridgeQueueStopVerifiable === true);
    agents.push({
      sessionId, machineId: session.machineId ?? null, hostId: host && canRead('host', host) ? host.hostId : null,
      owner: boundedText(session.owner, 1024), status: session.status, provider: boundedText(session.provider, 128),
      verifiableStopBoundary, admittedThreadId: threads.has(admitted) ? admitted : null,
      specialties: array(context?.specialties).filter(name => safeSpecialty(name) && name.length <= 64).slice(0, 16),
      activitySummary: sanitizeActivitySummary(context?.activitySummary ?? null),
      activityUpdatedAt: Number.isFinite(Date.parse(context?.updatedAt)) ? new Date(context.updatedAt).toISOString() : null,
      attachedVenues, queue: { activeCount, queuedCount, waitingCount, items: jobs.slice(0, PREVIEW).map(stewardQueueItem) },
      obligations: {
        openPrs: agentPrs.slice(0, PREVIEW).map(pr => ({ prId: pr.prId, repo: boundedText(pr.repo ?? pr.repoKey, 512),
          number: pr.number, title: boundedText(pr.title, 300), reviewDecision: pr.reviewDecision ?? null, checksState: checksState(pr), url: boundedText(pr.url, 1024) })),
        claims: agentClaims.slice(0, PREVIEW).map(claim => ({ claimId: claim.claimId, resourceKind: claim.resourceKind,
          resourceId: boundedText(claim.resourceId, 512), dirtyState: claim.dirtyState, threadId: claim.forumThreadId ?? claim.threadId ?? null })),
        pendingSteeringCards: pending.slice(0, PREVIEW),
      },
      ...computeAgentLoad({ status: live(session) ? session.status : 'unavailable', activeDedicated, activeDirect: directTasks.length > 0,
        activeCount, queuedCount, waitingCount,
        obligationCount: agentPrs.length + claimLoad, maxLoad }),
      // These assignment constraints are private to the coordinator, not snapshot fields.
      assignment: {
        eligible: hasSupportedAhpSchema(session) && verifiableStopBoundary && !session.taskAdmissionAmbiguous
          && (!session.forumBound || Boolean(forumBinding)) && !unassignableQueues.has(sessionId) && !hasPendingQueueReclaim(sessionId)
          && boundTasks.length <= 1 && (!forumBinding?.threadId || !session.admittedThreadId || forumBinding.threadId === session.admittedThreadId)
          && (!boundTasks.length || !admitted || boundTasks[0].threadId === admitted)
          && (!forumBinding?.threadId || !boundTasks.length || forumBinding.executionRevision === boundTasks[0].executionRevision)
          && (!admitted || threads.has(admitted) && !hiddenIntake(threads.get(admitted)))
          && boundTasks.every(task => threads.has(task.threadId) && !hiddenIntake(task)),
        fresh: !admitted && !boundTasks.length && !jobs.length && !assignedRoutines.length
          && !session.forumBound && session.freshQueueAdmission !== false,
        activeTaskIds: taskIds,
        routines: assignedRoutines,
        exclusive: [...new Set([...jobs.filter(job => job.assignmentMode === 'dedicated' || job.requirements?.dedicatedAgent).map(job => job.threadId),
          ...taskIds.filter(id => openThread(threads.get(id)) && taskRequirements(threads.get(id)).dedicatedAgent)])],
      },
    });
  }
  agents.sort((a, b) => compareText(a.sessionId, b.sessionId));
  const openPosts = [];
  const unattendedPosts = [];
  const approvals = [];
  const activeDedicated = [];
  const blocked = [];
  const threadPosts = new Map();
  for (const thread of threads.values()) {
    if (!openThread(thread)) continue;
    const req = taskRequirements(thread);
    const worker = sessions.get(thread.activeSessionId);
    const routine = runningRoutines.get(thread.threadId)?.find(item => item.owner === thread.owner);
    const placements = queuesByTask.get(thread.threadId) ?? [];
    const scheduled = agendaByTask.get(thread.threadId) ?? [];
    const pending = cardsByTask.get(thread.threadId)?.length ?? 0;
    const workerLive = live(worker) && worker.owner === thread.owner;
    const assignmentStatus = workerLive ? (req.dedicatedAgent ? 'dedicated' : 'queued')
      : placements.length ? placements[0].assignmentMode
        : routine ? 'dedicated'
        : pending || thread.executionStatus === 'blocked-on-steer' || thread.mode === 'Discuss' && thread.conversationStatus === 'awaiting-operator' ? 'waiting_steer'
          : scheduleWait(thread) ? 'waiting_schedule' : 'unattended';
    const entry = post(thread, 'thread', { requirements: req, assignmentStatus,
      assignedSessionId: workerLive ? worker.sessionId : placements[0]?.sessionId ?? routine?.sessionId, pendingSteeringCardCount: pending });
    const source = linkedIntakes(thread).find(item => intakeById.has(item.intakeId));
    entry.sourceKind = source?.sourceKind ?? entry.sourceKind;
    entry.priority = priorityOf(thread.priority, thread.metadata?.priority, scheduled[0]?.priority, entry.priority);
    openPosts.push(entry);
    threadPosts.set(thread.threadId, entry);
    if (assignmentStatus === 'unattended' && (['Plan', 'Autopilot'].includes(thread.mode)
      || thread.mode == null && thread.status === 'active'
      || thread.mode === 'Discuss' && (thread.conversationStatus ?? thread.status) === 'open')) {
      unattendedPosts.push(unattended(entry, 'no_live_coverage', now));
    }
    if (assignmentStatus === 'dedicated' && (workerLive || routine || placements.some(item => item.status === 'active'))) activeDedicated.push(entry);
    if (thread.mode === 'Autopilot' && (thread.stalled === true || thread.metadata?.stalled === true
      || age(thread.updatedAt, now) >= RECENT_MS)) {
      blocked.push({ ...entry, status: 'stalled' });
    }
    if (thread.externalOrigin?.escalated === true || thread.metadata?.escalated === true) blocked.push({ ...entry, status: 'escalated' });
  }
  for (const item of visibleIntakes) {
    if (!['awaiting_approval', 'approved', 'overridden', 'auto_routed', 'dispatched'].includes(item.status)) continue;
    const pending = item.status === 'awaiting_approval';
    const target = intakeThread(item);
    const targetPost = threadPosts.get(target);
    const delivered = item.resultRef?.threadId === target && Boolean(target)
      || threads.get(target)?.externalOrigin?.intakeId === item.intakeId;
    const covered = intakesCovered.has(item.intakeId) || delivered && Boolean(targetPost?.assignedSessionId);
    const settled = Boolean(item.resultRef?.answerText) || delivered && threads.has(target)
      && (item.resultRef?.inputId || !openThread(threads.get(target)));
    if (!pending && (settled || (item.status === 'dispatched' && targetPost) || covered)) continue;
    const entry = post(item, 'intake', { requirements: requirementsOf(item.requirements, { dedicatedAgent: dedicatedIntake(item) }),
      assignmentStatus: pending ? 'pending_approval' : delivered ? targetPost?.assignmentStatus : 'unattended' });
    openPosts.push(entry);
    if (pending) approvals.push(entry);
    else if (entry.assignmentStatus === 'unattended') unattendedPosts.push(unattended(entry, 'dispatch_has_no_live_coverage', now));
  }
  for (const item of queue) {
    const thread = threads.get(item.threadId);
    if (thread && !openThread(thread)) continue;
    const wait = heldWait(item);
    const entry = { ...post(item, 'returned_queue_item', { requirements: requirementsOf(item.requirements, thread && taskRequirements(thread),
      { dedicatedAgent: item.assignmentMode === 'dedicated' }), assignmentStatus: item.covered ? item.assignmentMode : wait ?? 'unattended',
      assignedSessionId: item.covered || wait ? item.sessionId : null, pendingSteeringCardCount: cardsByTask.get(item.threadId)?.length ?? 0 }),
      blockerInfo: item.blockerInfo };
    const source = threadPosts.get(item.threadId);
    entry.mode = source?.mode ?? entry.mode;
    entry.sourceKind = intakeById.get(item.intakeId)?.sourceKind ?? source?.sourceKind ?? entry.sourceKind;
    if (wait) blocked.push({ ...entry, kind: 'queue_item', status: wait });
    else if (!item.covered) {
      openPosts.push(entry);
      unattendedPosts.push(unattended(entry, item.status === 'returned' ? 'returned_to_steward' : 'queue_session_not_live', now, item.blockerInfo));
    } else if (item.status === 'waiting') blocked.push({ ...entry, kind: 'queue_item', status: 'waiting' });
  }
  for (const item of agenda) {
    const thread = threadPosts.get(item.threadId);
    if (!thread) continue;
    const entry = { ...thread, kind: 'agenda_item', id: item.itemId, status: item.status, priority: item.priority, createdAt: item.createdAt,
      assignedSessionId: sessions.has(item.workerId) ? item.workerId : null };
    if (['running', 'queued'].includes(item.status)) activeDedicated.push(entry);
    if (item.status === 'blocked-on-dep') blocked.push(entry);
  }
  for (const item of routines) {
    if (!item.exception && item.status !== 'escalated') continue;
    blocked.push({ kind: 'routine_exception', id: item.occurrenceId, threadId: item.threadId, title: boundedText(item.title, 300),
      sourceKind: 'routine', status: 'escalated', priority: 90, requirements: requirementsOf(item.requirements),
      assignedSessionId: matchesStewardRoutineWorker(item, allSessions.get(item.sessionId)) ? item.sessionId : null,
      createdAt: item.createdAt, updatedAt: item.updatedAt });
  }
  const queueById = index(queue, 'queueItemId');
  return { generatedAt: new Date(now).toISOString(), agents, queuesByAgent, openPosts: openPosts.sort(byPriority),
    unattendedPosts: unattendedPosts.sort(byPriority), approvals: approvals.sort((a, b) => b.priority - a.priority || recentFirst(a, b) || compareText(a.id, b.id)),
    cards: cards.sort((a, b) => compareText(a.createdAt ?? '', b.createdAt ?? '') || compareText(a.cardId, b.cardId)),
    activeDedicated: activeDedicated.sort(byPriority), blocked: blocked.sort(byPriority),
    threads, intakeById, queueById, linkedIntakes, hiddenIntake, canAssignReview, agendaRecordsByTask: group(agendaRecords, item => item.threadId),
    counts: { totalAgents: agents.length, idleAgents: agents.filter(agent => agent.availability === 'idle').length,
      busyAgents: agents.filter(agent => ['busy', 'saturated'].includes(agent.availability)).length,
      openPosts: openPosts.length, pendingApprovals: approvals.length, pendingSteeringCards: cards.length,
      unattendedCount: unattendedPosts.length, returnedQueueItems: queue.filter(item => item.status === 'returned').length,
      openPrs: prs.length, dirtyClaims: claims.filter(dirty).length } };
}

export function buildStewardSnapshot(state, options) {
  const bounds = pageOptions(options);
  const agents = page(state.agents.map(({ assignment, ...agent }) => agent), bounds);
  const posts = page(state.openPosts, bounds);
  const unattended = page(state.unattendedPosts, bounds);
  return { generatedAt: state.generatedAt, agents: agents.items, openPosts: posts.items, unattendedPosts: unattended.items,
    counts: state.counts, nextOffsets: { agents: agents.nextOffset, openPosts: posts.nextOffset, unattendedPosts: unattended.nextOffset } };
}

export function auditUnattended(state, options) {
  const result = page(state.unattendedPosts, pageOptions(options));
  return { generatedAt: state.generatedAt, unattendedPosts: result.items, unattendedCount: state.unattendedPosts.length, nextOffset: result.nextOffset };
}

export function buildMasterAgenda(state, options) {
  const bounds = pageOptions(options);
  const queueBounds = pageOptions({ limit: Math.min(bounds.limit, 20), offset: options?.queueOffset });
  const groups = {
    unattended: state.unattendedPosts, pendingRouteApprovals: state.approvals, pendingSteeringCards: state.cards,
    activeDedicated: state.activeDedicated,
    agentQueues: state.agents.filter(agent => state.queuesByAgent.has(agent.sessionId)).map(agent => {
      const { items, nextOffset } = page(state.queuesByAgent.get(agent.sessionId).map(stewardQueueItem), queueBounds);
      return { sessionId: agent.sessionId, agentSummary: agent.activitySummary, loadScore: agent.loadScore,
        specialties: agent.specialties, ...agent.queue, items, nextItemOffset: nextOffset };
    }),
    blockedAndStalled: state.blocked,
  };
  const result = { generatedAt: state.generatedAt, nextOffsets: {} };
  for (const [name, items] of Object.entries(groups)) {
    const groupPage = page(items, bounds);
    result[name] = groupPage.items;
    result.nextOffsets[name] = groupPage.nextOffset;
  }
  return result;
}

export function proposeAssignment(state, params = {}) {
  const bounds = pageOptions(params);
  const item = params.queueItemId ? state.queueById.get(params.queueItemId) : null;
  const intakeId = params.intakeId ?? item?.intakeId;
  const intake = intakeId ? state.intakeById.get(intakeId) : null;
  const threadId = params.threadId ?? item?.threadId ?? (intake && intakeThread(intake));
  const thread = threadId ? state.threads.get(threadId) : null;
  if (params.queueItemId && !item || intakeId && !intake || params.threadId && !thread) {
    throw new StateStoreError('not-found', 'Assignment source not found or outside the caller’s scope');
  }
  if (item && (params.threadId && params.threadId !== item.threadId || params.intakeId && params.intakeId !== item.intakeId)
    || intake && intakeThread(intake) && threadId !== intakeThread(intake)) throw invalid('Assignment sources do not refer to the same Task');
  if (thread && state.hiddenIntake(thread)) throw new StateStoreError('forbidden', 'Cannot verify the Task’s linked intake requirements');
  const intakes = [...new Set([intake, ...(thread ? state.linkedIntakes(thread) : [])].filter(Boolean))];
  const { effective: req, authors } = resolveStewardRequirements({
    thread, item, intakes, requirements: params.requirements, agendaItems: state.agendaRecordsByTask.get(threadId),
  });
  const owner = item?.owner ?? intake?.owner ?? thread?.owner;
  const eligible = state.agents.filter(agent => agent.assignment.eligible && (!owner || owner === agent.owner)
    && !['unavailable', 'saturated'].includes(agent.availability)
    && !agent.assignment.exclusive.some(id => id !== threadId)
    && !agent.assignment.routines.some(item => routinePreventsAssignment(item, threadId))
    && authors.every(authorSessionId => state.canAssignReview(threadId, authorSessionId, agent.sessionId))
    && (!req.dedicatedAgent || agent.availability === 'idle' && agent.assignment.fresh));
  const candidates = eligible.map(agent => {
    const missingSpecialties = missingStewardSpecialties(agent.specialties, req.requiredSpecialty);
    if (missingSpecialties.length) return null;
    const specialtyMatches = req.requiredSpecialty;
    const sameTask = Boolean(threadId && agent.assignment.activeTaskIds.includes(threadId));
    const score = (agent.availability === 'idle' ? 100 : 0) + specialtyMatches.length * 20
      + (sameTask && !req.dedicatedAgent ? 35 : 0) + (agent.sessionId === params.preferredSessionId ? 5 : 0) - agent.loadScore;
    return { sessionId: agent.sessionId, availability: agent.availability, loadScore: agent.loadScore, score, specialtyMatches, missingSpecialties, sameTask };
  }).filter(Boolean).sort((a, b) => Number(b.availability === 'idle') - Number(a.availability === 'idle')
    || b.score - a.score || compareText(a.sessionId, b.sessionId));
  const target = candidates[0];
  const specialtyMatches = target?.specialtyMatches ?? [];
  const missingSpecialties = target?.missingSpecialties ?? req.requiredSpecialty;
  const candidatePage = page(candidates, bounds);
  return {
    recommendedAction: target ? req.dedicatedAgent ? 'assign_dedicated' : 'enqueue_existing' : 'spawn_dedicated',
    assignmentMode: !target || req.dedicatedAgent ? 'dedicated' : 'queued', targetSessionId: target?.sessionId ?? null,
    score: target?.score ?? null, rationale: target
      ? target.sameTask ? 'Selected an eligible agent with same-Task affinity.' : 'Selected an eligible agent by availability, specialty and load.'
      : 'No eligible existing agent meets the assignment requirements.',
    specialtyMatches, missingSpecialties, specialtyGap: missingSpecialties.length > 0,
    candidates: candidatePage.items, nextOffset: candidatePage.nextOffset,
  };
}
