import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { StateStoreError } from './state-store.mjs';
import { isIntakeRouterDecision } from './routing-intake.mjs';

// Phase 9.3: Stateless `decision.ask` Router, Sharded/Rolling Moderators & Idle-Capacity Knowledge Distiller.
// Architectural invariants from `visions/forum-and-agenda.md` (§§3, 7, 8):
//   1. Zero LLM inside Gateway Hub: `decision.ask` runs strictly on an AHP Host container via pluggable
//      `askHostFn` with ZERO rolling transcript (stateless single-shot classification).
//   2. Deterministic-First Routing: mechanical events (steering card submits, routine ticks, evaluator
//      transitions, mode toggles, budget checks) are handled deterministically and NEVER routed to LLM.
//   3. Moderator-Only Agenda Proposals, Gateway-Sole Transactional Commit: sharded Moderators propose
//      Agenda mutations; Gateway alone validates & commits them transactionally.
//   4. Scheduled Anti-Graveyard Sweeps: Discuss -> knowledge check -> auto-archive; Plan -> batched
//      Sweep Steering Card; Autopilot -> NEVER silently decays (surfaces stalled items prominently).
//   5. Strict Anti-Auto-Memory: Knowledge Distiller updates ONLY Gateway's local Tier 3 Working Wiki
//      for recency-weighted contextual ramp-in and nominates mature rules for external Knowledge Repo
//      promotion ONLY via an explicit standalone Steering Card (never silent writes to GitHub repos).

export const DETERMINISTIC_EVENT_TYPES = Object.freeze(new Set([
  'steering-card-submit',
  'routine-tick',
  'evaluator-transition',
  'mode-toggle',
  'budget-check',
  'venue-lock-release',
]));

export const AMBIGUOUS_ROUTER_TASKS = Object.freeze(new Set([
  'domain-routing',
  'triage-overlap',
  'session-affinity',
  'knowledge-gate',
  'sweep-classify',
]));

export const PROPOSAL_KINDS = Object.freeze(new Set([
  'admit', 'reorder', 'add-dependency', 'set-priority', 'park', 'archive',
]));

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:/-]{0,127}$/iu;
const SAFE_TOPIC_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,79}$/u;
const WIKI_ENTRY_HEADING = '## Entry from `([A-Za-z0-9][A-Za-z0-9._:/-]{0,127})`';
const WIKI_SECTION_HEADING = ' {0,3}#{1,6}(?=[ \\t\\r\\n]|$)';

function topicSlug(value) {
  return String(value || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/gu, '-').replace(/^-+|-+$/gu, '');
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !val.trim() || !SAFE_ID_RE.test(val.trim())) {
    throw new StateStoreError('invalid-input', `Invalid ${label}: "${String(val)}"`);
  }
  return val.trim();
}

/**
 * Stateless `decision.ask` Router adapter targeting an AHP Host container:
 * - Rejects deterministic events so zero mechanical state or budget checks ever touch an LLM.
 * - Guarantees zero rolling transcript (`transcript: []`, `stateless: true`) on every host call.
 * - Strictly validates structured JSON outputs before returning to Gateway/Moderators.
 */
export function createStatelessRouter({
  askHostFn,
  allowedDomains = ['general', 'platform', 'frontend', 'backend', 'infra', 'security'],
  maxPromptChars = 12_000,
} = {}) {
  if (typeof askHostFn !== 'function') {
    throw new StateStoreError('invalid-input', 'createStatelessRouter requires askHostFn({ task, payload, stateless, transcript })');
  }
  const domainSet = new Set(allowedDomains.map(d => String(d).trim().toLowerCase()).filter(Boolean));
  let llmCallCount = 0;
  let deterministicShortCircuitCount = 0;

  async function routeEvent({ eventType, task = null, payload = {}, threadId = payload?.threadId, actor = null, workClass = 'interactive' } = {}) {
    // 1. Deterministic-First Guard: NEVER route mechanical events or budget checks through decision.ask!
    if (DETERMINISTIC_EVENT_TYPES.has(eventType)) {
      deterministicShortCircuitCount += 1;
      return {
        routedViaLlm: false,
        deterministic: true,
        eventType,
        decision: { action: 'handle-deterministically', eventType },
      };
    }

    const effectiveTask = task || eventType;
    if (!AMBIGUOUS_ROUTER_TASKS.has(effectiveTask)) {
      throw new StateStoreError('invalid-input', `Unsupported router task "${String(effectiveTask)}"`);
    }

    const raw = await askDecision(effectiveTask, payload, { actor, workClass, threadId });
    const validated = validateRouterDecision(effectiveTask, raw, domainSet);
    return {
      routedViaLlm: true,
      deterministic: false,
      task: effectiveTask,
      decision: validated,
    };
  }

  async function askDecision(effectiveTask, payload, { actor, workClass, threadId }) {
    const serialized = JSON.stringify(payload || {});
    if (serialized.length > maxPromptChars) {
      throw new StateStoreError('payload-too-large', `Router payload (${serialized.length} chars) exceeds maxPromptChars (${maxPromptChars})`);
    }

    llmCallCount += 1;
    // Strictly stateless: ALWAYS pass empty transcript and stateless=true to the AHP Host container,
    // propagating the authenticated caller's actor so machine allowlists are never bypassed!
    const raw = await askHostFn({
      task: effectiveTask,
      payload,
      threadId,
      actor,
      workClass,
      stateless: true,
      transcript: [],
    });
    if (!isPlainObject(raw)) {
      throw new StateStoreError('invalid-router-output', `decision.ask (${effectiveTask}) must return a structured JSON object`);
    }

    return raw;
  }

  async function routeIntake({ message, title, sourceKind, requirements, candidates = [], actor = null } = {}) {
    if (!Array.isArray(candidates) || candidates.length > 5 || candidates.some(candidate =>
      !isPlainObject(candidate) || typeof candidate.threadId !== 'string' || !SAFE_ID_RE.test(candidate.threadId))) {
      throw new StateStoreError('invalid-input', 'Intake routing requires at most five candidate threads with valid IDs');
    }
    const payload = { message, title, sourceKind, requirements, candidates };
    const workClass = sourceKind === 'operator' ? 'interactive' : sourceKind === 'routine' ? 'routine' : 'background';
    const raw = await askDecision('intake-routing', payload, { actor, workClass });
    if (!isIntakeRouterDecision(raw, candidates)) {
      throw new StateStoreError('invalid-router-output', 'Intake routing returned an invalid decision or an unknown candidate thread');
    }
    const { routeKind, confidence, rationale, targetThreadId, proposedMode, proposedAssignmentMode } = raw;
    return { routeKind, confidence, rationale, targetThreadId, proposedMode, proposedAssignmentMode };
  }

  function parseStrictBoolean(val, field, defaultVal = undefined) {
    if (val === undefined) {
      if (defaultVal === undefined) {
        throw new StateStoreError('invalid-router-output', `decision.ask field "${field}" is required and must be a boolean`);
      }
      return defaultVal;
    }
    if (typeof val !== 'boolean') {
      throw new StateStoreError('invalid-router-output', `decision.ask field "${field}" must be a boolean (got ${typeof val})`);
    }
    return val;
  }

  function validateRouterDecision(task, raw, domains) {
    if (task === 'domain-routing') {
      const shard = String(raw.domainShard || 'general').trim().toLowerCase();
      const rawConf = raw.confidence === undefined ? 0.5 : Number(raw.confidence);
      if (!Number.isFinite(rawConf) || rawConf < 0 || rawConf > 1) {
        throw new StateStoreError('invalid-router-output', `decision.ask confidence must be a finite number in [0, 1] (got "${String(raw.confidence)}")`);
      }
      return {
        domainShard: domains.has(shard) ? shard : 'general',
        confidence: rawConf,
        rationale: typeof raw.rationale === 'string' ? raw.rationale.trim().slice(0, 500) : '',
      };
    }
    if (task === 'triage-overlap') {
      const classification = ['conversational', 'actionable', 'duplicate'].includes(raw.classification)
        ? raw.classification
        : 'conversational';
      const priorityBand = ['low', 'normal', 'high', 'urgent'].includes(raw.priorityBand) ? raw.priorityBand : 'normal';
      const duplicateOf = typeof raw.duplicateOf === 'string' && raw.duplicateOf.trim() ? raw.duplicateOf.trim() : null;
      return { classification, priorityBand, duplicateOf };
    }
    if (task === 'session-affinity') {
      const routing = raw.routing === 'resume-prior' ? 'resume-prior' : 'fresh-session';
      return { routing, reason: typeof raw.reason === 'string' ? raw.reason.trim().slice(0, 500) : '' };
    }
    if (task === 'knowledge-gate') {
      return {
        valuable: parseStrictBoolean(raw.valuable, 'valuable'),
        topicKey: typeof raw.topicKey === 'string' && raw.topicKey.trim() ? raw.topicKey.trim().toLowerCase().slice(0, 80) : null,
        summary: typeof raw.summary === 'string' ? raw.summary.trim().slice(0, 1000) : '',
        suggestExternalPromotion: parseStrictBoolean(raw.suggestExternalPromotion, 'suggestExternalPromotion', false),
      };
    }
    if (task === 'sweep-classify') {
      const recommendation = ['archive', 'park', 'promote', 'keep'].includes(raw.recommendation) ? raw.recommendation : 'park';
      return {
        recommendation,
        knowledgeWorthy: parseStrictBoolean(raw.knowledgeWorthy, 'knowledgeWorthy', false),
        topicKey: typeof raw.topicKey === 'string' && raw.topicKey.trim() ? raw.topicKey.trim().toLowerCase().slice(0, 80) : null,
        summary: typeof raw.summary === 'string' ? raw.summary.trim().slice(0, 1000) : '',
      };
    }
    throw new StateStoreError('invalid-input', `Unknown router task "${task}"`);
  }

  function stats() {
    return { llmCallCount, deterministicShortCircuitCount };
  }

  return { routeEvent, routeIntake, stats };
}

/**
 * Sharded / Rolling Moderator Coordinator & Anti-Graveyard Sweep Engine:
 * - Moderators are strictly Agenda PROPOSERS; Gateway remains sole transactional commit & dispatch authority.
 * - Enforces initial default: ONLY registered Moderators or the stateless Router may submit Agenda proposals.
 * - Anti-Graveyard Sweeps:
 *   - Quiet `Discuss` (> discussQuietDays) -> knowledge check -> auto-archive cleanly (searchable & re-openable).
 *   - Quiet `Plan` (> planQuietDays) -> bundled into ONE periodic Sweep Steering Card (never silently deleted).
 *   - Stalled `Autopilot` (> autopilotStallHours) -> NEVER silently decays; surfaced prominently on Dashboard/Inbox!
 */
export function createModeratorCoordinator({
  router,
  registeredModerators = ['mod-general', 'mod-platform', 'mod-frontend', 'mod-backend', 'mod-infra'],
  commitProposalFn,
  nowMs = () => Date.now(),
} = {}) {
  if (typeof commitProposalFn !== 'function') {
    throw new StateStoreError('invalid-input', 'createModeratorCoordinator requires commitProposalFn(proposal)');
  }
  const allowedProposers = new Set(['router', ...registeredModerators]);
  const proposals = [];
  const proposalsById = new Map();
  const inFlightProposals = new Map();

  async function submitAgendaProposal({
    proposalId = null,
    proposerId,
    proposerRole = 'moderator',
    domainShard = 'general',
    kind,
    threadId,
    payload = {},
    expectedRevision = undefined,
  } = {}) {
    if (!PROPOSAL_KINDS.has(kind)) {
      throw new StateStoreError('invalid-input', `Invalid proposal kind "${kind}"`);
    }
    const safeProposer = assertSafeId(proposerId, 'proposerId');
    const safeThread = assertSafeId(threadId, 'threadId');
    // Enforce Moderator-only Agenda proposals (workers cannot mutate Global Agenda directly in v1!).
    if ((proposerRole !== 'moderator' && proposerRole !== 'router') || !allowedProposers.has(safeProposer)) {
      throw new StateStoreError(
        'forbidden',
        `Principal "${safeProposer}" (role=${proposerRole}) is not an authorized Moderator/Router; only Moderators and Router may propose Agenda mutations`,
      );
    }

    if (!isPlainObject(payload)) {
      throw new StateStoreError('invalid-input', 'Proposal payload must be an object');
    }
    if (expectedRevision !== undefined && (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0)) {
      throw new StateStoreError('invalid-input', 'expectedRevision must be a non-negative integer');
    }

    const effectiveId = proposalId === null ? `prop-${randomUUID().slice(0, 12)}` : assertSafeId(proposalId, 'proposalId');
    const proposal = {
      proposalId: effectiveId,
      proposerId: safeProposer,
      proposerRole,
      domainShard: String(domainShard || 'general').trim().toLowerCase(),
      kind,
      threadId: safeThread,
      payload,
      ...(expectedRevision !== undefined ? { expectedRevision } : {}),
      createdAt: new Date(nowMs()).toISOString(),
    };

    const prior = proposalsById.get(effectiveId);
    const inFlight = inFlightProposals.get(effectiveId);
    const original = prior || inFlight?.proposal;
    if (original) {
      const fields = ['proposerId', 'proposerRole', 'domainShard', 'kind', 'threadId', 'payload', 'expectedRevision'];
      if (fields.some(field => !isDeepStrictEqual(original[field], proposal[field]))) {
        throw new StateStoreError('conflict', `proposalId "${effectiveId}" already used with different proposal parameters`);
      }
      return { ...(prior || await inFlight.promise), deduplicated: true };
    }

    // Reserve effectiveId synchronously before awaiting commitProposalFn so overlapping retries deduplicate cleanly!
    const commitPromise = (async () => {
      const committed = await commitProposalFn(proposal);
      const record = { ...proposal, committed: true, commitResult: committed };
      proposals.push(record);
      proposalsById.set(effectiveId, record);
      return record;
    })();
    inFlightProposals.set(effectiveId, { proposal, promise: commitPromise });
    try {
      return await commitPromise;
    } finally {
      inFlightProposals.delete(effectiveId);
    }
  }

  async function runAntiGraveyardSweep({
    threads = [],
    actor = null,
    discussQuietDays = 7,
    planQuietDays = 14,
    autopilotStallHours = 24,
    archiveThreadFn = null,
    enqueueDistillationFn = null,
    listDistillationTopicKeysFn = null,
    getQuotaPressureLevel = null,
    emitPlanSweepCardFn = null,
    proposalRevision = 1,
  } = {}) {
    const now = nowMs();
    const discussCutoff = now - discussQuietDays * 86_400_000;
    const planCutoff = now - planQuietDays * 86_400_000;
    const stallCutoff = now - autopilotStallHours * 3_600_000;

    const archivedDiscuss = [];
    const deferredDiscuss = [];
    const quietPlans = [];
    const stalledAutopilot = [];
    const distillationJobs = [];
    let topicKeys;

    for (const thr of (Array.isArray(threads) ? threads : [])) {
      if (!thr || !thr.threadId) continue;
      const updatedMs = Date.parse(thr.updatedAt || thr.createdAt || 0);
      if (!Number.isFinite(updatedMs)) continue;

      // Autopilot stall checks MUST run even if conversationStatus is archived/resolved (separate lifecycles)!
      if (thr.mode === 'Autopilot') {
        if (updatedMs <= stallCutoff && thr.executionStatus !== 'verified' && thr.executionStatus !== 'parked' && thr.executionStatus !== 'canceled') {
          stalledAutopilot.push({
            threadId: thr.threadId,
            title: thr.title,
            conversationStatus: thr.conversationStatus || 'open',
            executionStatus: thr.executionStatus,
            stalledHours: Math.round((now - updatedMs) / 3_600_000),
            surfaceInOperatorInbox: true,
          });
        }
        continue;
      }

      if (thr.conversationStatus === 'archived' || thr.conversationStatus === 'resolved') continue;

      if (thr.mode === 'Discuss' && updatedMs <= discussCutoff) {
        // Defer Discuss archival whenever the knowledge router is unavailable rather than falsely reporting knowledgeChecked!
        if (!router || typeof router.routeEvent !== 'function') {
          deferredDiscuss.push({ threadId: thr.threadId, reason: 'knowledge-router-unavailable' });
          continue;
        }
        let knowledgeCheck;
        try {
          const pressure = await getQuotaPressureLevel?.();
          if (pressure === 'elevated' || pressure === 'critical') {
            deferredDiscuss.push({ threadId: thr.threadId, reason: `quota-pressure:${pressure}` });
            continue;
          }
          topicKeys ??= new Set((await listDistillationTopicKeysFn?.() ?? []).filter(key => SAFE_TOPIC_SLUG_RE.test(key)));
          const suggestedTopic = topicSlug(thr.topicKey || thr.title).slice(0, 80);
          const topicKey = SAFE_TOPIC_SLUG_RE.test(suggestedTopic) ? suggestedTopic : null;
          const topicTerms = new Set((topicKey || '').split(/[-_]/u));
          const overlap = key => key.split(/[-_]/u).filter(term => topicTerms.has(term)).length;
          const candidateTopicKeys = [...topicKeys].sort((a, b) => overlap(b) - overlap(a)).slice(0, 15);
          const routed = await router.routeEvent({
            eventType: 'sweep-classify',
            task: 'knowledge-gate',
            actor,
            workClass: 'sweep',
            payload: { threadId: thr.threadId, title: thr.title, summary: thr.summary || '', topicKey, candidateTopicKeys },
          });
          knowledgeCheck = routed.decision;
        } catch (err) {
          deferredDiscuss.push({ threadId: thr.threadId, reason: `knowledge-router-error:${err?.message || String(err)}` });
          continue;
        }
        if (knowledgeCheck.valuable) {
          if (typeof enqueueDistillationFn !== 'function') {
            deferredDiscuss.push({ threadId: thr.threadId, reason: 'distiller-unavailable' });
            continue;
          }
          try {
            const job = await enqueueDistillationFn({
              sourceThreadId: thr.threadId,
              topicKey: knowledgeCheck.topicKey || thr.threadId,
              summary: knowledgeCheck.summary || (typeof thr.summary === 'string' && thr.summary.trim()) || thr.title,
              title: thr.title,
              tags: thr.tags,
              suggestExternalPromotion: Boolean(knowledgeCheck.suggestExternalPromotion),
            });
            distillationJobs.push(job);
            if (SAFE_TOPIC_SLUG_RE.test(job?.topicKey || '')) topicKeys.add(job.topicKey);
            if (job?.durable !== true) {
              deferredDiscuss.push({ threadId: thr.threadId, reason: 'distillation-not-durable' });
              continue;
            }
          } catch (distErr) {
            deferredDiscuss.push({ threadId: thr.threadId, reason: `distiller-error:${distErr?.message || String(distErr)}` });
            continue;
          }
        }
        if (typeof archiveThreadFn === 'function') {
          const archRes = await archiveThreadFn({
            threadId: thr.threadId,
            reason: 'discuss-quiet-auto-archive',
            knowledgeChecked: true,
            expectedMode: 'Discuss',
            expectedUpdatedAt: thr.updatedAt || thr.createdAt || null,
            expectedExecutionRevision: thr.executionRevision ?? null,
            expectedConversationStatus: thr.conversationStatus || 'open',
          });
          if (archRes === false || archRes?.archived === false) {
            deferredDiscuss.push({ threadId: thr.threadId, reason: archRes?.reason || 'thread-state-changed' });
          } else {
            archivedDiscuss.push({ threadId: thr.threadId, knowledgeValuable: knowledgeCheck.valuable });
          }
        } else {
          deferredDiscuss.push({ threadId: thr.threadId, reason: 'archive-handler-unavailable' });
        }
      } else if (thr.mode === 'Plan' && updatedMs <= planCutoff) {
        quietPlans.push(thr);
      }
    }

    // Batch ALL quiet Plan threads into ONE periodic Sweep Steering Card!
    let planSweepCard = null;
    if (quietPlans.length > 0) {
      const targetRevisions = {};
      for (const p of quietPlans) {
        targetRevisions[p.threadId] = Number(p.executionRevision || 1);
      }
      const cardSpec = {
        kind: 'standalone',
        title: `Plan Sweep: ${quietPlans.length} quiet Plan thread(s) ready for triage`,
        contextBrief: `The following Plan threads have been quiet for over ${planQuietDays} days. Choose whether to promote to Autopilot, park, or distill & archive each thread.`,
        proposalRevision,
        targetRevisions,
        proposalAction: 'plan-sweep.apply',
        questions: quietPlans.map(p => ({
          id: p.threadId,
          type: 'single-select',
          prompt: `${p.title || p.threadId}`,
          options: [
            { value: 'promote-autopilot', label: 'Promote to Autopilot' },
            { value: 'park', label: 'Park' },
            { value: 'distill-and-archive', label: 'Distill & Archive' },
          ],
          recommendedDefault: 'park',
        })),
      };
      if (typeof emitPlanSweepCardFn === 'function') {
        planSweepCard = await emitPlanSweepCardFn(cardSpec);
      } else {
        planSweepCard = cardSpec;
      }
    }

    return {
      archivedDiscuss,
      deferredDiscuss,
      quietPlanCount: quietPlans.length,
      planSweepCard,
      stalledAutopilot,
      distillationJobs,
    };
  }

  return {
    submitAgendaProposal,
    runAntiGraveyardSweep,
    listProposals: () => [...proposals],
  };
}

/**
 * Low-Priority Idle-Capacity Knowledge Distiller:
 * - Writes concise topic briefs ONLY to Gateway's local Tier 3 Working Wiki (`workingWiki`).
 * - Strictly enforces the Anti-Auto-Memory rule: NEVER silently promotes conversational remarks into
 *   permanent standing rules or mutates the external GitHub Knowledge Repo directly!
 * - Nominates mature patterns for external Knowledge Repo promotion ONLY via an explicit standalone
 *   Promotion Steering Card requiring operator approval!
 */
export function createKnowledgeDistiller({
  workingWiki,
  jobStore = null,
  emitPromotionCardFn = null,
  assertWritableFn = null,
  maturityMinSightings = 3,
  maxQueueSize = 256,
} = {}) {
  if (!workingWiki || (typeof workingWiki.putPage !== 'function' && typeof workingWiki.writeEntry !== 'function')) {
    throw new StateStoreError('invalid-input', 'createKnowledgeDistiller requires a Tier 3 workingWiki instance with putPage()');
  }
  const boundedQueueCap = Math.max(1, Number(maxQueueSize || 256));
  const pendingJobs = [];
  let activeJob = null;
  const queueLength = () => jobStore ? jobStore.countDistillationJobs() : pendingJobs.length;
  const promotedNominations = new Map(); // topicKey -> { commitRev, proposalRevision }
  const pendingNominations = new Map(); // topicKey -> { topicKey, commitRev, proposalRevision, card }
  let batchTail = Promise.resolve();

  function enqueueDistillation({
    sourceThreadId,
    topicKey,
    summary,
    title = null,
    tags = [],
    suggestExternalPromotion = false,
    directExternalWrite = false,
  } = {}) {
    // Strict Anti-Auto-Memory guard: silent direct writes to external GitHub Knowledge Repo are NEVER permitted!
    if (directExternalWrite) {
      throw new StateStoreError(
        'anti-auto-memory-violation',
        'Silent auto-memory or direct external Knowledge Repo writes are strictly prohibited; distill to local Working Wiki and nominate via Steering Card instead',
      );
    }
    const safeThread = assertSafeId(sourceThreadId, 'sourceThreadId');
    const rawTopic = String(topicKey || '').trim().toLowerCase();
    if (rawTopic.includes('..') || rawTopic.includes('/') || rawTopic.includes('\\') || rawTopic.startsWith('.')) {
      throw new StateStoreError('invalid-input', `Invalid topicKey "${String(topicKey)}": path traversal or leading dot is forbidden`);
    }
    const cleanTopic = topicSlug(rawTopic);
    if (!cleanTopic || !SAFE_TOPIC_SLUG_RE.test(cleanTopic)) {
      throw new StateStoreError('invalid-input', `Invalid topicKey "${String(topicKey)}": must normalize to a valid slug`);
    }
    const rawTitle = title == null ? '' : String(title);
    const rawTags = Array.isArray(tags) ? tags.map(String) : [];
    for (const [field, values] of [['summary', [summary]], ['title', [rawTitle]], ['tags', rawTags]]) {
      if (values.some(value => typeof value === 'string' && value.includes('\0'))) {
        throw new StateStoreError('invalid-input', `${field} must not contain NUL characters`);
      }
    }
    const cleanSummary = typeof summary === 'string' ? summary.trim().slice(0, 4000) : '';
    if (!cleanSummary) throw new StateStoreError('invalid-input', 'summary must be non-empty');

    const job = {
      jobId: `dist-${randomUUID().slice(0, 12)}`,
      workClass: 'distillation',
      sourceThreadId: safeThread,
      topicKey: cleanTopic,
      title: rawTitle.trim().slice(0, 200) || cleanTopic,
      summary: cleanSummary,
      tags: rawTags.slice(0, 10).map(tag => tag.trim()).filter(Boolean),
      suggestExternalPromotion: Boolean(suggestExternalPromotion),
      wikiWritten: false,
      contentChanged: false,
      lastCommitRev: null,
      status: 'queued',
    };

    if (jobStore) {
      const { durable } = jobStore.queueDistillationJob(job, boundedQueueCap);
      return { ...job, durable };
    }

    // Coalesce duplicate queued jobs for the same (topicKey, sourceThreadId) and reject new jobs when full
    // so previously accepted knowledge jobs are NEVER silently evicted after a Discuss thread is archived!
    const existingIdx = pendingJobs.findIndex(j => j.topicKey === cleanTopic && j.sourceThreadId === safeThread);
    if (existingIdx !== -1) {
      pendingJobs[existingIdx] = job;
    } else {
      if (pendingJobs.length >= boundedQueueCap) {
        throw new StateStoreError('queue-full', `Knowledge Distillation queue is full (${boundedQueueCap}); deferring new distillation job`);
      }
      pendingJobs.push(job);
    }
    return job;
  }

  async function processIdleBatchInternal({ quotaPressureLevel = 'normal', maxJobs = 5, assertAllowed } = {}) {
    assertAllowed?.();
    // Shed low-priority Knowledge Distillation automatically under quota pressure!
    if (quotaPressureLevel === 'elevated' || quotaPressureLevel === 'critical') {
      return { processed: [], shed: true, reason: `quota-pressure:${quotaPressureLevel}`, remainingQueue: queueLength() };
    }
    const processed = [];
    const nominations = [];
    while (processed.length < maxJobs) {
      const next = jobStore ? jobStore.peekDistillationJob() : pendingJobs[0];
      if (!next) break;
      // Keep progress in memory for retries. After a restart, replay from the durable queue and compare Wiki content.
      const job = activeJob?.jobId === next.jobId ? activeJob : next;
      activeJob = job;
      const relPath = `topics/${job.topicKey}.md`;
      let wikiRes = null;

      if (!job.wikiWritten) {
        // Capture HEAD commit OID BEFORE reading page so putPage CAS-checks against intervening edits/reverts!
        let headBeforeRead;
        if (typeof workingWiki.headOid === 'function') {
          headBeforeRead = (await workingWiki.headOid()) ?? null;
        } else if (typeof workingWiki.getHeadOid === 'function') {
          headBeforeRead = (await workingWiki.getHeadOid()) ?? null;
        }

        // Propagate transient wiki read errors rather than treating them as a missing page and overwriting accumulated entries!
        let existingContent = '';
        let existingCommitRev = null;
        const readFn = typeof workingWiki.getPage === 'function'
          ? workingWiki.getPage
          : (typeof workingWiki.readPage === 'function' ? workingWiki.readPage : null);
        if (readFn) {
          const prev = await readFn(relPath);
          if (prev && typeof prev.content === 'string') {
            existingContent = prev.content;
            existingCommitRev = prev.commitOid || prev.commitSha || prev.oid || null;
          }
        }
        if (!existingCommitRev && typeof workingWiki.history === 'function') {
          try {
            const hist = await workingWiki.history(relPath, { limit: 1 });
            if (Array.isArray(hist) && hist[0]?.commitOid) existingCommitRev = hist[0].commitOid;
          } catch {}
        }
        if (!existingCommitRev && headBeforeRead) existingCommitRev = headBeforeRead;

        const sectionHeader = `## Entry from \`${job.sourceThreadId}\``;
        const escapedHeader = sectionHeader.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
        const entryPattern = new RegExp(`^${escapedHeader}(?=\\r?$)[\\s\\S]*?(?=^${WIKI_SECTION_HEADING}|(?![\\s\\S]))`, 'mu');
        // Keep heading-like text in summaries from splitting the generated entry.
        const escapedSummary = job.summary.replace(new RegExp(`^(${WIKI_SECTION_HEADING})`, 'gmu'),
          heading => heading.replace('#', '\\#'));
        const newSection = [
          sectionHeader,
          ...(job.tags.length > 0 ? [`- **Tags:** ${job.tags.join(', ').replace(/[\r\n]+/gu, ' ')}`] : []),
          '',
          escapedSummary,
          '',
        ].join('\n');

        let content;
        if (existingContent.trim()) {
          if (entryPattern.test(existingContent)) {
            content = existingContent.replace(entryPattern, matched => {
              const newline = matched.match(/\r?\n/u)?.[0] || '\n';
              const trailing = matched.match(/(?:\r?\n)+$/u)?.[0] || '';
              return newSection.trimEnd().replace(/\r?\n/gu, newline) + trailing;
            });
          } else {
            content = `${existingContent.trimEnd()}\n\n${newSection}`;
          }
        } else {
          content = [
            `# ${job.title}`,
            '',
            '> Recency-weighted contextual ramp-in brief (local Working Wiki; never silent standing authority).',
            '',
            newSection,
          ].join('\n');
        }

        if (content !== existingContent) {
          assertAllowed?.();
          if (typeof assertWritableFn === 'function') assertWritableFn();
          const writePage = typeof workingWiki.putPage === 'function' ? workingWiki.putPage : workingWiki.writeEntry;
          wikiRes = await writePage(relPath, content, {
            message: `distill(${job.topicKey}): consolidate brief from ${job.sourceThreadId}`,
            ...(headBeforeRead !== undefined ? { expectedCommitOid: headBeforeRead } : {}),
          });
          job.contentChanged = true;
          job.lastCommitRev = wikiRes?.commitOid || wikiRes?.commitSha || null;
        } else if (existingCommitRev) {
          job.lastCommitRev = existingCommitRev;
        }
        job.sightings = new Set([...content.matchAll(new RegExp(`^${WIKI_ENTRY_HEADING}(?=\\r?$)`, 'gmu'))].map(match => match[1])).size;
        job.wikiWritten = true;
      }

      const prevNom = promotedNominations.get(job.topicKey) || null;
      const currentCommitRev = job.lastCommitRev || prevNom?.commitRev || null;
      let nominationCard = null;
      let nominationPublished = false;
      const isMature = job.sightings >= maturityMinSightings || job.suggestExternalPromotion;
      const revisionChanged = Boolean(currentCommitRev) && (!prevNom || (job.contentChanged && prevNom.commitRev !== currentCommitRev));
      if (isMature && revisionChanged) {
        const nextProposalRev = (prevNom?.proposalRevision || 0) + 1;
        const cardSpec = {
          kind: 'standalone',
          title: `Promote distilled rule "${job.topicKey}" to external Knowledge Repo?`,
          contextBrief: `Topic "${job.topicKey}" has ${job.sightings} independent sighting(s) in the local Working Wiki. Explicit operator approval is required before opening a Knowledge Repo promotion PR.`,
          proposalRevision: nextProposalRev,
          targetRevisions: { [`wiki:${relPath}`]: currentCommitRev },
          proposalAction: 'knowledge.promote',
          questions: [{
            id: 'promote',
            type: 'single-select',
            prompt: `Promote "${job.topicKey}" into external Knowledge Repo?`,
            options: [
              { value: 'open-pr', label: 'Queue Knowledge Repo PR' },
              { value: 'keep-local', label: 'Keep in local Working Wiki only' },
              { value: 'discard', label: 'Revert & discard brief' },
            ],
            recommendedDefault: 'keep-local',
          }],
        };
        if (typeof emitPromotionCardFn === 'function') {
          assertAllowed?.();
          nominationCard = await emitPromotionCardFn(cardSpec);
          nominationPublished = true;
          // Mark nomination completed ONLY once an operator-visible Steering Card was actually published!
          promotedNominations.set(job.topicKey, { commitRev: currentCommitRev, proposalRevision: nextProposalRev });
          pendingNominations.delete(job.topicKey);
        } else {
          nominationCard = cardSpec;
          // Retain unpublished nominations for an emitter to flush later.
          pendingNominations.set(job.topicKey, { topicKey: job.topicKey, commitRev: currentCommitRev, proposalRevision: nextProposalRev, card: cardSpec });
        }
        nominations.push({ topicKey: job.topicKey, card: nominationCard, published: nominationPublished });
      }

      // Remove the exact processed job by identity so concurrent queue coalescing/replacement is never discarded!
      assertAllowed?.();
      if (jobStore) {
        jobStore.completeDistillationJob(job);
      } else {
        const doneIdx = pendingJobs.indexOf(job);
        if (doneIdx !== -1) pendingJobs.splice(doneIdx, 1);
      }
      activeJob = null;
      processed.push({ jobId: job.jobId, topicKey: job.topicKey, relPath, wikiRes, contentChanged: job.contentChanged, nominated: Boolean(nominationCard) });
    }
    return { processed, nominations, shed: false, remainingQueue: queueLength() };
  }

  // Serialize overlapping processIdleBatch() calls so concurrent runs never read/overwrite the same wiki topic!
  function processIdleBatch(opts = {}) {
    const run = batchTail.catch(() => {}).then(() => processIdleBatchInternal(opts));
    batchTail = run.catch(() => {});
    return run;
  }

  async function flushPendingNominations(emitFn = emitPromotionCardFn) {
    if (typeof emitFn !== 'function') return { published: [], remaining: pendingNominations.size };
    const published = [];
    for (const [topicKey, entry] of [...pendingNominations.entries()]) {
      const card = await emitFn(entry.card);
      promotedNominations.set(topicKey, { commitRev: entry.commitRev, proposalRevision: entry.proposalRevision });
      pendingNominations.delete(topicKey);
      published.push({ topicKey, card });
    }
    return { published, remaining: pendingNominations.size };
  }

  async function listTopicKeys() {
    const pages = await workingWiki.listPages?.({ prefix: 'topics' }) ?? [];
    const queuedTopics = jobStore ? jobStore.listDistillationJobTopicKeys?.() ?? [] : pendingJobs.map(job => job.topicKey);
    const wikiTopics = pages.map(path => /^topics\/([a-z0-9][a-z0-9_-]{0,79})\.md$/u.exec(path)?.[1]).filter(Boolean);
    return [...new Set([...queuedTopics, ...wikiTopics])];
  }

  return {
    enqueueDistillation,
    processIdleBatch,
    flushPendingNominations,
    listTopicKeys,
    listPendingNominations: () => [...pendingNominations.values()],
    queueLength,
  };
}
