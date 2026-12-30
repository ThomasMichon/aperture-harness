import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { askHostDecision } from '../modules/ahp/host-decisions.mjs';
import {
  createKnowledgeDistiller,
  createModeratorCoordinator,
  createStatelessRouter,
} from '../modules/gateway/router-moderator-distiller.mjs';
import { openWorkingWiki } from '../modules/gateway/working-wiki.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 9.3 Stateless decision.ask Router, Sharded Moderators & Knowledge Distiller', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('Intake routes through the Host stateless choice protocol and verifies its candidate selection', async () => {
    const actor = { principal: 'operator', allowedMachines: ['machine-a'] };
    const input = { message: 'Keep the earlier work', sourceKind: 'operator', actor,
      candidates: [{ threadId: 'earlier-thread', title: 'Earlier work', score: 0.6 }] };
    const ask = route => askHostDecision(route, async () => ({
      ask: async ({ questions }) => {
        assert.deepEqual(questions.find(question => question.name === 'targetThreadId').options, [{ value: 'earlier-thread' }]);
        return { answers: [
          { kind: 'choice', name: 'routeKind', value: 'continue_task', confidence: 0.93 },
          { kind: 'choice', name: 'targetThreadId', value: 'earlier-thread', confidence: 0.87 },
        ] };
      },
    }));
    const router = createStatelessRouter({ askHostFn: async request => {
      assert.equal(request.actor, actor);
      assert.equal(request.stateless, true);
      assert.deepEqual(request.transcript, []);
      const { result } = await ask(request);
      return result;
    } });
    const decision = await router.routeIntake(input);
    assert.deepEqual([decision.routeKind, decision.targetThreadId, decision.confidence], ['continue_task', 'earlier-thread', 0.87]);
    for (const invalid of [{ targetThreadId: 'not-a-candidate' }, { confidence: '0.95' }, { proposedMode: 'Write' }, { proposedAssignmentMode: 'invalid' }]) {
      const badRouter = createStatelessRouter({ askHostFn: async () => ({ ...decision, ...invalid }) });
      await assert.rejects(badRouter.routeIntake(input), { code: 'invalid-router-output' });
    }
  });

  test('stateless decision.ask router short-circuits deterministic events with zero LLM calls and enforces stateless empty transcript on ambiguous routing', async () => {
    const hostCalls = [];
    const router = createStatelessRouter({
      askHostFn: async (req) => {
        hostCalls.push(req);
        if (req.task === 'domain-routing') return { domainShard: 'platform', confidence: 0.92, rationale: 'Gateway storage question' };
        if (req.task === 'triage-overlap') return { classification: 'actionable', priorityBand: 'high', duplicateOf: null };
        if (req.task === 'session-affinity') return { routing: 'fresh-session', reason: 'topic shifted' };
        if (req.task === 'knowledge-gate') return { valuable: true, topicKey: 'storage-tiers', summary: 'Use PostgreSQL for Tier 1', suggestExternalPromotion: false };
        return {};
      },
    });

    // Deterministic events MUST NEVER touch the LLM!
    for (const det of ['steering-card-submit', 'routine-tick', 'evaluator-transition', 'mode-toggle', 'budget-check']) {
      const r = await router.routeEvent({ eventType: det });
      assert.equal(r.routedViaLlm, false);
      assert.equal(r.deterministic, true);
    }
    assert.equal(hostCalls.length, 0);

    // Ambiguous NL routing invokes host strictly statelessly (empty transcript!)
    const dom = await router.routeEvent({ eventType: 'domain-routing', payload: { text: 'How should Tier 1 migrations drain?' } });
    assert.equal(dom.routedViaLlm, true);
    assert.equal(dom.decision.domainShard, 'platform');
    assert.equal(hostCalls[0].stateless, true);
    assert.deepEqual(hostCalls[0].transcript, []);

    const tri = await router.routeEvent({ eventType: 'triage-overlap', payload: { text: 'Fix CI flake' } });
    assert.equal(tri.decision.classification, 'actionable');
    assert.equal(tri.decision.priorityBand, 'high');

    const stats = router.stats();
    assert.equal(stats.deterministicShortCircuitCount, 5);
    assert.equal(stats.llmCallCount, 2);
  });

  test('sharded Moderators enforce Moderator-only Agenda proposals (Gateway sole commit) and anti-graveyard sweeps (Discuss auto-archive, batched Plan Sweep Card, Autopilot never decays)', async () => {
    const committed = [];
    const archived = [];
    const distilled = [];

    const router = createStatelessRouter({
      askHostFn: async ({ task, payload }) => {
        if (task === 'knowledge-gate') {
          return {
            valuable: payload.threadId === 'thr-disc-val',
            topicKey: 'island-terminology',
            summary: 'Island refers to modular web architecture sub-app',
            suggestExternalPromotion: false,
          };
        }
        return {};
      },
    });

    const coord = createModeratorCoordinator({
      router,
      registeredModerators: ['mod-platform', 'mod-frontend'],
      commitProposalFn: async (prop) => { committed.push(prop); return { ok: true, id: prop.proposalId }; },
      nowMs: () => Date.parse('2026-12-29T12:00:00.000Z'),
    });

    // Worker principal cannot propose Agenda mutations directly in v1!
    await assert.rejects(() => coord.submitAgendaProposal({
      proposerId: 'worker-sess-1',
      proposerRole: 'worker',
      kind: 'admit',
      threadId: 'thr-1',
    }), /not an authorized Moderator/iu);

    // Registered domain Moderator proposal is validated and committed by Gateway!
    const okProp = await coord.submitAgendaProposal({
      proposerId: 'mod-platform',
      proposerRole: 'moderator',
      domainShard: 'platform',
      kind: 'set-priority',
      threadId: 'thr-1',
      payload: { priority: 85 },
    });
    assert.equal(okProp.committed, true);
    assert.equal(committed.length, 1);

    // Anti-graveyard sweep:
    // - Discuss quiet > 7d -> knowledge check -> distill if valuable -> auto-archive
    // - Plan quiet > 14d -> bundled into ONE Sweep Steering Card
    // - Autopilot stalled > 24h -> NEVER silently archived; surfaced prominently!
    const sweep = await coord.runAntiGraveyardSweep({
      threads: [
        { threadId: 'thr-disc-val', title: 'Island architecture terms', mode: 'Discuss', conversationStatus: 'open', updatedAt: '2026-12-10T00:00:00.000Z' },
        { threadId: 'thr-disc-old', title: 'Random banter', mode: 'Discuss', conversationStatus: 'open', updatedAt: '2026-12-10T00:00:00.000Z' },
        { threadId: 'thr-plan-1', title: 'Design caching', mode: 'Plan', conversationStatus: 'open', executionRevision: 2, updatedAt: '2026-12-01T00:00:00.000Z' },
        { threadId: 'thr-plan-2', title: 'Design backups', mode: 'Plan', conversationStatus: 'open', executionRevision: 4, updatedAt: '2026-12-02T00:00:00.000Z' },
        { threadId: 'thr-auto-stall', title: 'Ship Phase 9', mode: 'Autopilot', conversationStatus: 'triaged', executionStatus: 'running', updatedAt: '2026-12-27T00:00:00.000Z' },
      ],
      archiveThreadFn: async (a) => { archived.push(a); },
      enqueueDistillationFn: async (d) => { distilled.push(d); return { ...d, durable: true }; },
    });

    assert.equal(sweep.archivedDiscuss.length, 2);
    assert.equal(archived.length, 2);
    assert.equal(distilled.length, 1);
    assert.equal(distilled[0].sourceThreadId, 'thr-disc-val');

    // Plan threads bundled into ONE batched Sweep Steering Card bound to targetRevisions!
    assert.equal(sweep.quietPlanCount, 2);
    assert.ok(sweep.planSweepCard);
    assert.equal(sweep.planSweepCard.kind, 'standalone');
    assert.equal(sweep.planSweepCard.questions.length, 2);
    assert.deepEqual(sweep.planSweepCard.targetRevisions, { 'thr-plan-1': 2, 'thr-plan-2': 4 });

    // Autopilot NEVER silently decays — surfaced in stalledAutopilot!
    assert.equal(sweep.stalledAutopilot.length, 1);
    assert.equal(sweep.stalledAutopilot[0].threadId, 'thr-auto-stall');
    assert.equal(sweep.stalledAutopilot[0].surfaceInOperatorInbox, true);
  });

  test('valuable Discuss threads stay open if distillation is queued only in memory', async () => {
    const distiller = createKnowledgeDistiller({ workingWiki: { putPage() {} } });
    const coordinator = createModeratorCoordinator({
      router: createStatelessRouter({ askHostFn: async () => ({ valuable: true }) }),
      commitProposalFn: () => assert.fail('Sweep must not commit an Agenda proposal'),
      nowMs: () => Date.parse('2026-12-29T12:00:00.000Z'),
    });
    const thread = { mode: 'Discuss', conversationStatus: 'open', updatedAt: '2026-12-01T00:00:00.000Z' };
    const result = await coordinator.runAntiGraveyardSweep({
      threads: [
        { ...thread, threadId: 'thr-with-summary', title: 'Storage', summary: '  Capture checkout revision before restart.  ' },
        { ...thread, threadId: 'thr-no-summary', title: 'Use the title', summary: '  ' },
      ],
      enqueueDistillationFn: distiller.enqueueDistillation,
      archiveThreadFn: () => assert.fail('A volatile job must not allow archival'),
    });
    assert.equal(distiller.queueLength(), 2);
    assert.deepEqual(result.archivedDiscuss, []);
    assert.deepEqual(result.deferredDiscuss.map(item => item.reason), ['distillation-not-durable', 'distillation-not-durable']);
    assert.deepEqual(result.distillationJobs.map(job => job.summary), ['Capture checkout revision before restart.', 'Use the title']);
  });

  test('[os-boundary] idle-capacity Knowledge Distiller updates local Tier 3 Working Wiki (diffable & revertible), rejects silent auto-memory, sheds under quota pressure, and nominates via Steering Card', async () => {
    const dir = makeTmp('p93-wiki-');
    const wiki = openWorkingWiki(join(dir, 'working-wiki'));
    const emittedCards = [];
    const distiller = createKnowledgeDistiller({
      workingWiki: wiki,
      maturityMinSightings: 2,
      emitPromotionCardFn: async (c) => { emittedCards.push(c); return c; },
    });

    // Strict Anti-Auto-Memory guard rejects direct external Knowledge Repo writes!
    assert.throws(() => distiller.enqueueDistillation({
      sourceThreadId: 'thr-1',
      topicKey: 'my-rule',
      summary: 'Always use X',
      directExternalWrite: true,
    }), /anti-auto-memory|prohibited/iu);

    distiller.enqueueDistillation({ sourceThreadId: 'thr-1', topicKey: 'gateway-drain', summary: 'Drain writer before upgrade.' });
    distiller.enqueueDistillation({ sourceThreadId: 'thr-2', topicKey: 'gateway-drain', summary: 'Verify zero open leases before cutover.' });

    // Under quota pressure, low-priority distillation sheds immediately!
    const shed = await distiller.processIdleBatch({ quotaPressureLevel: 'elevated' });
    assert.equal(shed.shed, true);
    assert.equal(distiller.queueLength(), 2);

    // At normal quota, processes into local Tier 3 Working Wiki & emits Promotion Steering Card upon maturity (>= 2 sightings)!
    const run = await distiller.processIdleBatch({ quotaPressureLevel: 'normal' });
    assert.equal(run.shed, false);
    assert.equal(run.processed.length, 2);
    assert.equal(emittedCards.length, 1);
    assert.equal(emittedCards[0].kind, 'standalone');
    assert.equal(emittedCards[0].proposalAction, 'knowledge.promote');

    // Verify Working Wiki page consolidates BOTH entries (never overwriting accumulated knowledge!) and is indexable!
    const docs = wiki.readIndexableDocuments({ prefix: 'topics/' });
    assert.equal(docs.length, 1);
    assert.ok(docs[0].content.includes('Drain writer before upgrade.'));
    assert.ok(docs[0].content.includes('Verify zero open leases'));
  });

  test('replays a non-final Wiki entry without changing its separators or expanding replacement tokens', async () => {
    const pages = new Map();
    let writes = 0;
    const wiki = {
      getPage: path => pages.get(path),
      putPage(path, content) {
        const page = { content, commitOid: `oid-${++writes}` };
        pages.set(path, page);
        return page;
      },
    };
    const distiller = createKnowledgeDistiller({ workingWiki: wiki });
    const job = { sourceThreadId: 'Thread-A', topicKey: 'writer-recovery', summary: "Keep the literal $& and $' tokens." };
    distiller.enqueueDistillation(job);
    distiller.enqueueDistillation({ ...job, sourceThreadId: 'thread-b', summary: 'Preserve the second entry.' });
    await distiller.processIdleBatch();
    const path = 'topics/writer-recovery.md';
    const original = pages.get(path).content;
    distiller.enqueueDistillation(job);
    assert.equal((await distiller.processIdleBatch()).processed[0].contentChanged, false);
    assert.equal(writes, 2);
    assert.equal(pages.get(path).content, original);
    distiller.enqueueDistillation({ ...job, summary: `Updated: ${job.summary}` });
    await distiller.processIdleBatch();
    assert.equal(pages.get(path).content, original.replace(job.summary, () => `Updated: ${job.summary}`));
  });

  test('rejects NUL-bearing distillation input without queueing or archiving the thread', async () => {
    const writes = [];
    const distiller = createKnowledgeDistiller({
      workingWiki: { putPage(path, content) { writes.push({ path, content }); return { commitOid: 'oid-1' }; } },
    });
    const job = { sourceThreadId: 'thread-a', topicKey: 'writer-recovery', summary: 'A valid brief' };
    for (const params of [{ summary: `${'a'.repeat(4000)}\0` }, { title: 'Bad\0title' }, { tags: ['storage', 'bad\0tag'] }]) {
      assert.throws(() => distiller.enqueueDistillation({ ...job, ...params }), { code: 'invalid-input', message: /must not contain NUL/u });
    }
    const coordinator = createModeratorCoordinator({
      router: createStatelessRouter({ askHostFn: async () => ({ valuable: true }) }),
      commitProposalFn: () => assert.fail('Sweep must not commit a proposal'),
      nowMs: () => Date.parse('2026-01-20T00:00:00.000Z'),
    });
    const sweep = await coordinator.runAntiGraveyardSweep({
      threads: [{ threadId: 'thread-a', title: 'Writer recovery', summary: 'Bad\0summary', mode: 'Discuss', updatedAt: '2026-01-01T00:00:00.000Z' }],
      enqueueDistillationFn: distiller.enqueueDistillation,
      archiveThreadFn: () => assert.fail('Invalid job must not allow archival'),
    });
    assert.equal(distiller.queueLength(), 0);
    assert.match(sweep.deferredDiscuss[0].reason, /distiller-error:.*NUL/u);
    distiller.enqueueDistillation(job);
    assert.equal((await distiller.processIdleBatch()).remainingQueue, 0);
    assert.match(writes[0].content, /A valid brief/u);
  });

  test('Wiki replay preserves operator-authored sections after a generated entry', async () => {
    for (const nextHeading of ['# Notes', '## Notes', '### References', '#### Notes', '##### References', '###### Notes']) {
      const operatorSections = `${nextHeading}\r\n\r\nKeep this exact text.\r\n\r\n## More references\r\n- Keep this too.\r\n`;
      const initial = `# Topic\r\n\r\n## Entry from \`thread-a\`\r\n\r\nOriginal brief\r\n\r\n${operatorSections}`;
      let content = initial;
      let writes = 0;
      const wiki = {
        getPage: () => ({ content, commitOid: 'oid-1' }),
        putPage(_path, text) { content = text; writes += 1; return { commitOid: 'oid-new' }; },
      };
      const distiller = createKnowledgeDistiller({ workingWiki: wiki });
      const job = { sourceThreadId: 'thread-a', topicKey: 'writer-recovery', summary: 'Original brief' };
      distiller.enqueueDistillation(job);
      await distiller.processIdleBatch();
      assert.equal(writes, 0);
      distiller.enqueueDistillation({ ...job, summary: 'New brief\n\n###### Source heading\n\nNew evidence.' });
      await distiller.processIdleBatch();
      assert.equal(content, initial.replace('Original brief', 'New brief\r\n\r\n\\###### Source heading\r\n\r\nNew evidence.'));
      assert.ok(content.endsWith(operatorSections));
    }
  });

  test('[os-boundary] an initially empty Wiki rejects stale distillation after a concurrent first commit', async () => {
    const wiki = openWorkingWiki(join(makeTmp('p93-wiki-first-'), 'working-wiki'));
    const path = 'topics/writer-recovery.md';
    const concurrentContent = '# Initial notes\n\nKeep the operator guidance.\n';
    let firstCommit;
    const distiller = createKnowledgeDistiller({
      workingWiki: {
        ...wiki,
        getPage(relPath) {
          const original = wiki.getPage(relPath);
          if (!firstCommit) {
            assert.equal(original, null);
            firstCommit = wiki.putPage(relPath, concurrentContent).commitOid;
          }
          return original;
        },
      },
    });
    distiller.enqueueDistillation({ sourceThreadId: 'thread-a', topicKey: 'writer-recovery', summary: 'Preserve writer state.' });

    await assert.rejects(distiller.processIdleBatch(), /Wiki commit conflict: expected HEAD null/u);
    assert.equal(distiller.queueLength(), 1);
    assert.equal(wiki.headOid(), firstCommit);
    assert.equal(wiki.getPage(path).content, concurrentContent);
  });

  test('a restarted distiller counts three distinct threads already recorded under a shared topic', async () => {
    const pages = new Map();
    let rev = 0;
    const wiki = {
      listPages: () => [...pages.keys()],
      getPage: path => pages.get(path),
      putPage(path, content) {
        const page = { content, commitOid: `oid-${++rev}` };
        pages.set(path, page);
        return page;
      },
    };
    const topicKey = 'writer-recovery';
    const distiller = createKnowledgeDistiller({ workingWiki: wiki });
    for (const sourceThreadId of ['thread-a', 'thread-b']) {
      distiller.enqueueDistillation({ sourceThreadId, topicKey, summary: `Context from ${sourceThreadId}` });
    }
    assert.deepEqual((await distiller.processIdleBatch()).nominations, []);
    const restarted = createKnowledgeDistiller({ workingWiki: wiki });
    restarted.enqueueDistillation({ sourceThreadId: 'thread-a', topicKey, summary: 'Context from thread-a' });
    assert.deepEqual((await restarted.processIdleBatch()).nominations, []);

    const coordinator = createModeratorCoordinator({
      router: createStatelessRouter({
        askHostFn: async ({ payload }) => {
          assert.ok(payload.candidateTopicKeys.includes(topicKey));
          return { valuable: true, topicKey };
        },
      }),
      commitProposalFn: () => assert.fail('Sweep must not commit an Agenda proposal'),
      nowMs: () => Date.parse('2026-01-20T00:00:00.000Z'),
    });
    await coordinator.runAntiGraveyardSweep({
      threads: [{ threadId: 'thread-c', mode: 'Discuss', title: 'Restore the writer', updatedAt: '2026-01-01T00:00:00.000Z' }],
      listDistillationTopicKeysFn: restarted.listTopicKeys,
      enqueueDistillationFn: restarted.enqueueDistillation,
    });
    const result = await restarted.processIdleBatch();
    assert.deepEqual([...pages.keys()], ['topics/writer-recovery.md']);
    assert.equal(result.nominations.length, 1);
    assert.match(result.nominations[0].card.contextBrief, /3 independent sighting/u);
  });

  test('regression: strict router output validation, idempotent proposalId, archived Autopilot stall detection, router-absent deferral, and retryable nomination emission', async () => {
    const pages = new Map();
    let revCounter = 0;
    const memWiki = {
      getPage: (p) => (pages.has(p) ? { content: pages.get(p) } : null),
      putPage: (p, content) => {
        pages.set(p, content);
        revCounter += 1;
        return { commitOid: `oid-${revCounter}` };
      },
    };

    const badRouter = createStatelessRouter({
      askHostFn: async ({ task }) => (task === 'domain-routing' ? { domainShard: 'platform', confidence: 'NaN' } : { valuable: 'false' }),
    });
    await assert.rejects(() => badRouter.routeEvent({ eventType: 'domain-routing', payload: {} }), /confidence/iu);
    await assert.rejects(() => badRouter.routeEvent({ eventType: 'knowledge-gate', payload: {} }), /must be a boolean/iu);

    let commitCalls = 0;
    const noRouterCoord = createModeratorCoordinator({
      router: null,
      registeredModerators: ['mod-platform'],
      commitProposalFn: async () => { commitCalls += 1; return { ok: true }; },
      nowMs: () => Date.parse('2026-12-29T12:00:00.000Z'),
    });
    const pA = await noRouterCoord.submitAgendaProposal({ proposalId: 'prop-fixed-1', proposerId: 'mod-platform', kind: 'admit', threadId: 't-1' });
    const pB = await noRouterCoord.submitAgendaProposal({ proposalId: 'prop-fixed-1', proposerId: 'mod-platform', kind: 'admit', threadId: 't-1' });
    assert.equal(pA.committed, true);
    assert.equal(pB.deduplicated, true);
    assert.equal(commitCalls, 1);

    const sw2 = await noRouterCoord.runAntiGraveyardSweep({
      threads: [
        { threadId: 'thr-disc-no-r', title: 'No router', mode: 'Discuss', conversationStatus: 'open', updatedAt: '2026-12-01T00:00:00.000Z' },
        { threadId: 'thr-auto-arch', title: 'Archived conv but stalled exec', mode: 'Autopilot', conversationStatus: 'archived', executionStatus: 'running', updatedAt: '2026-12-27T00:00:00.000Z' },
      ],
    });
    assert.equal(sw2.archivedDiscuss.length, 0);
    assert.equal(sw2.deferredDiscuss.length, 1);
    assert.equal(sw2.stalledAutopilot.length, 1);
    assert.equal(sw2.stalledAutopilot[0].threadId, 'thr-auto-arch');

    // Concurrent duplicate proposalId calls invoke commitProposalFn strictly ONCE!
    let slowCommits = 0;
    const concCoord = createModeratorCoordinator({
      router: null,
      registeredModerators: ['mod-platform'],
      commitProposalFn: async () => {
        slowCommits += 1;
        await new Promise(r => setTimeout(r, 15));
        return { ok: true };
      },
    });
    const [cA, cB] = await Promise.all([
      concCoord.submitAgendaProposal({ proposalId: 'prop-conc-1', proposerId: 'mod-platform', kind: 'admit', threadId: 't-c' }),
      concCoord.submitAgendaProposal({ proposalId: 'prop-conc-1', proposerId: 'mod-platform', kind: 'admit', threadId: 't-c' }),
    ]);
    assert.equal(slowCommits, 1);
    assert.equal(cA.committed, true);
    assert.equal(cB.deduplicated, true);

    // Missing `valuable` field in knowledge-gate rejects rather than silently archiving;
    // omitted archiveThreadFn defers rather than reporting archived!
    const emptyRouter = createStatelessRouter({ askHostFn: async () => ({}) });
    await assert.rejects(() => emptyRouter.routeEvent({ eventType: 'knowledge-gate', payload: {} }), /required and must be a boolean/iu);
    const valRouter = createStatelessRouter({ askHostFn: async () => ({ valuable: false }) });
    const noArchiveCoord = createModeratorCoordinator({
      router: valRouter,
      commitProposalFn: async () => ({ ok: true }),
      nowMs: () => Date.parse('2026-12-29T12:00:00.000Z'),
    });
    const noArchSw = await noArchiveCoord.runAntiGraveyardSweep({
      threads: [{ threadId: 'thr-d1', title: 'Old', mode: 'Discuss', conversationStatus: 'open', updatedAt: '2026-12-01T00:00:00.000Z' }],
    });
    assert.equal(noArchSw.archivedDiscuss.length, 0);
    assert.equal(noArchSw.deferredDiscuss.length, 1);

    // Failed nomination retains the job in queue for retry without re-enqueueing,
    // unchanged summary does NOT emit duplicate promotion cards, and queue cap bounds memory!
    let emitAttempt = 0;
    const retryDistiller = createKnowledgeDistiller({
      workingWiki: memWiki,
      maturityMinSightings: 1,
      maxQueueSize: 2,
      emitPromotionCardFn: async (card) => {
        emitAttempt += 1;
        if (emitAttempt === 1) throw new Error('transient card emit failure');
        return card;
      },
    });
    assert.throws(() => retryDistiller.enqueueDistillation({ sourceThreadId: 'thr-1', topicKey: '../escape', summary: 'bad' }), /Invalid topicKey/iu);
    retryDistiller.enqueueDistillation({ sourceThreadId: 'thr-r1', topicKey: 'retry-topic', summary: 'First insight' });
    await assert.rejects(() => retryDistiller.processIdleBatch(), /transient card emit failure/iu);
    assert.equal(retryDistiller.queueLength(), 1);
    const retryOk = await retryDistiller.processIdleBatch();
    assert.equal(retryOk.nominations.length, 1);
    assert.equal(retryOk.nominations[0].card.proposalRevision, 1);
    // Re-enqueueing identical summary from same thread does NOT emit a duplicate card!
    retryDistiller.enqueueDistillation({ sourceThreadId: 'thr-r1', topicKey: 'retry-topic', summary: 'First insight' });
    const unchanged = await retryDistiller.processIdleBatch();
    assert.equal(unchanged.nominations.length, 0);
    // New insight DOES refresh nomination with incremented proposalRevision!
    retryDistiller.enqueueDistillation({ sourceThreadId: 'thr-r3', topicKey: 'retry-topic', summary: 'Third insight' });
    const refreshed = await retryDistiller.processIdleBatch();
    assert.equal(refreshed.nominations.length, 1);
    assert.equal(refreshed.nominations[0].card.proposalRevision, 2);

    // Bounded queue cap rejects new jobs when full rather than silently evicting previously accepted jobs!
    retryDistiller.enqueueDistillation({ sourceThreadId: 't-a', topicKey: 'cap-1', summary: 's1' });
    retryDistiller.enqueueDistillation({ sourceThreadId: 't-b', topicKey: 'cap-2', summary: 's2' });
    assert.throws(
      () => retryDistiller.enqueueDistillation({ sourceThreadId: 't-c', topicKey: 'cap-3', summary: 's3' }),
      /queue is full/iu,
    );
    assert.equal(retryDistiller.queueLength(), 2);

    // Transient wiki read errors propagate rather than overwriting existing pages!
    const failingReadWiki = {
      getPage: async () => { throw new Error('transient disk read error'); },
      putPage: async () => { throw new Error('must not overwrite on read error'); },
    };
    const errDistiller = createKnowledgeDistiller({ workingWiki: failingReadWiki });
    errDistiller.enqueueDistillation({ sourceThreadId: 't-err', topicKey: 'err-topic', summary: 'safe' });
    await assert.rejects(() => errDistiller.processIdleBatch(), /transient disk read error/iu);
    assert.equal(errDistiller.queueLength(), 1);

    // Conditional archival defers when archiveThreadFn reports state changed mid-sweep!
    const changedSw = await noArchiveCoord.runAntiGraveyardSweep({
      threads: [{ threadId: 'thr-race', title: 'Race', mode: 'Discuss', conversationStatus: 'open', executionRevision: 3, updatedAt: '2026-12-01T00:00:00.000Z' }],
      archiveThreadFn: async (req) => {
        assert.equal(req.expectedMode, 'Discuss');
        assert.equal(req.expectedExecutionRevision, 3);
        return { archived: false, reason: 'mode-promoted-to-autopilot' };
      },
    });
    assert.equal(changedSw.archivedDiscuss.length, 0);
    assert.equal(changedSw.deferredDiscuss.length, 1);

    // Recreated distiller over existing wiki preserves real existing commitOid on unchanged brief promotion!
    const existingWiki = {
      getPage: async () => ({
        content: '# reuse-topic\n\n> Recency-weighted contextual ramp-in brief (local Working Wiki; never silent standing authority).\n\n## Entry from `thr-x`\n\nSame brief\n',
        commitOid: 'commit-real-abc123',
      }),
      putPage: async () => { throw new Error('must not rewrite unchanged content'); },
    };
    const reused = createKnowledgeDistiller({ workingWiki: existingWiki, maturityMinSightings: 1 });
    reused.enqueueDistillation({ sourceThreadId: 'thr-x', topicKey: 'reuse-topic', summary: 'Same brief' });
    const reusedRes = await reused.processIdleBatch();
    assert.equal(reusedRes.nominations.length, 1);
    assert.equal(reusedRes.nominations[0].card.targetRevisions['wiki:topics/reuse-topic.md'], 'commit-real-abc123');
    assert.equal(reusedRes.nominations[0].published, false);

    // CAS expectedCommitOid prevents overwriting intervening wiki edits/reverts!
    let casHead = 'head-1';
    const casWiki = {
      headOid: async () => casHead,
      getPage: async () => {
        casHead = 'head-2-concurrent-edit';
        return { content: '# cas\n\n## Entry from `other`\n\nPrior\n', commitOid: 'head-1' };
      },
      putPage: async (_p, _c, opts) => {
        if (opts.expectedCommitOid !== casHead) throw new Error('Wiki commit conflict');
        return { commitOid: 'head-3' };
      },
    };
    const casDist = createKnowledgeDistiller({ workingWiki: casWiki });
    casDist.enqueueDistillation({ sourceThreadId: 'thr-cas', topicKey: 'cas-topic', summary: 'New' });
    await assert.rejects(() => casDist.processIdleBatch(), /Wiki commit conflict/iu);
    assert.equal(casDist.queueLength(), 1);
  });
});
