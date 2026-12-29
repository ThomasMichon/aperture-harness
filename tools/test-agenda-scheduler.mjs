import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { openAgendaScheduler } from '../modules/gateway/agenda-scheduler.mjs';

describe('Phase 9.2 Deterministic Global Agenda DAG Scheduler & Pre-Dispatch Budget Governance', () => {
  test('DAG admission rejects external un-admitted issues, Discuss mode, and dependency cycles; enforces parent child-success predicates and Venue exclusivity locks', () => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 3, maxConcurrentAutopilot: 2, fleetBudgetUsd: 100 });
    try {
      // 1. External forge issue stays external until explicitly admitted!
      assert.throws(() => sched.admitAgendaItem({
        threadId: 'ext-1',
        isExternalTrackerIssue: true,
        explicitAdmission: false,
      }), /External forge issues remain external/iu);

      // 2. Discuss mode cannot enter Global Agenda
      assert.throws(() => sched.admitAgendaItem({ threadId: 'disc-1', mode: 'Discuss' }), /Discuss-mode/iu);

      // 3. Admit parent + 2 children + dependency chain; reject cycles!
      const c1 = sched.admitAgendaItem({ itemId: 'child-1', threadId: 'thr-1', lineageId: 'lin-1', priority: 60, requiredVenueLocks: ['repo:app'] });
      assert.equal(c1.backpressure, false);
      const c2 = sched.admitAgendaItem({ itemId: 'child-2', threadId: 'thr-2', lineageId: 'lin-1', priority: 50, dependsOn: ['child-1'], requiredVenueLocks: ['repo:app'] });
      assert.equal(c2.backpressure, false);
      // 3rd Autopilot item triggers WIP backpressure signal (>= maxConcurrentAutopilot=2)
      const parent = sched.admitAgendaItem({
        itemId: 'parent-1',
        threadId: 'thr-p',
        lineageId: 'lin-1',
        childIds: ['child-1', 'child-2'],
        childSuccessPredicate: 'all-verified',
        priority: 40,
      });
      assert.equal(parent.backpressure, true);

      // Cycle detection rejects circular dependsOn!
      assert.throws(() => sched.admitAgendaItem({ itemId: 'child-1', threadId: 'thr-1', dependsOn: ['child-2'] }), /dependency cycle/iu);

      // Dispatch respects dependsOn & exclusive Venue lock!
      const workers = [{ workerId: 'w1', lineageId: 'lin-a', principal: 'p-a' }, { workerId: 'w2', lineageId: 'lin-b', principal: 'p-b' }];
      const d1 = sched.dispatchNext({ availableWorkers: workers });
      assert.equal(d1.dispatched.item.itemId, 'child-1');

      // child-2 is blocked on child-1 (dependency)
      const d2 = sched.dispatchNext({ availableWorkers: [workers[1]] });
      assert.equal(d2.dispatched.item.itemId, 'parent-1');

      // Complete child-1 as 'canceled' -> MUST NOT satisfy parent completion or child-2 dependency!
      sched.completeItem({ itemId: 'child-1', status: 'canceled', actualCostUsd: 0.5 });
      assert.equal(sched.evaluateParentCompletion('parent-1').satisfied, false);

      // Complete child-1 as verified & child-2 as verified -> parent child-success predicate satisfied!
      sched.completeItem({ itemId: 'child-1', status: 'verified', actualCostUsd: 0.5 });
      const d3 = sched.dispatchNext({ availableWorkers: workers });
      assert.equal(d3.dispatched.item.itemId, 'child-2');
      sched.completeItem({ itemId: 'child-2', status: 'verified', actualCostUsd: 0.5 });
      assert.equal(sched.evaluateParentCompletion('parent-1').satisfied, true);
    } finally {
      sched.close();
    }
  });

  test('eligibility-checked Preempt refuses preempting an active dependency or non-evictable lock, and cleanly suspends lowest-priority compatible worker when runnable', async () => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1, maxConcurrentAutopilot: 5, fleetBudgetUsd: 100 });
    try {
      sched.admitAgendaItem({ itemId: 'dep-a', threadId: 't-a', priority: 20, requiredVenueLocks: ['v1'], evictable: true });
      sched.admitAgendaItem({ itemId: 'blocked-b', threadId: 't-b', priority: 90, dependsOn: ['dep-a'] });

      const w = [{ workerId: 'w1', lineageId: 'l1', principal: 'p1' }];
      const d1 = sched.dispatchNext({ availableWorkers: w });
      assert.equal(d1.dispatched.item.itemId, 'dep-a');

      // Now admit urgent-c after dep-a is already running on exclusive lock v1!
      sched.admitAgendaItem({ itemId: 'urgent-c', threadId: 't-c', priority: 95, requiredVenueLocks: ['v1'] });

      // Preempting with blocked-b MUST NOT suspend its own dependency dep-a!
      let suspendCalls = 0;
      const pBlocked = await sched.requestPreempt({
        itemId: 'blocked-b',
        availableWorkers: w,
        suspendWorkerFn: async () => { suspendCalls += 1; },
      });
      assert.equal(pBlocked.preempted, false);
      assert.equal(pBlocked.blocker, 'dependency');
      assert.equal(suspendCalls, 0);
      assert.equal(sched.getItem('dep-a').status, 'running');

      // Preempting with runnable urgent-c cleanly suspends dep-a and dispatches urgent-c!
      const pOk = await sched.requestPreempt({
        itemId: 'urgent-c',
        availableWorkers: w,
        suspendWorkerFn: async () => { suspendCalls += 1; },
      });
      assert.equal(pOk.preempted, true);
      assert.equal(suspendCalls, 1);
      assert.deepEqual(pOk.suspendedItems, ['dep-a']);
      assert.equal(sched.getItem('dep-a').status, 'suspended');
      assert.equal(sched.getItem('urgent-c').status, 'running');
    } finally {
      sched.close();
    }
  });

  test('trusted-provenance excludeAuthor blocks same authoring lineage even with fresh session ID, checks exact PR head SHA, and pauses only missing-provenance item without blocking fleet', () => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 4, fleetBudgetUsd: 100 });
    try {
      // Missing provenance pauses ONLY that item's automated self-dispatch while other items still dispatch!
      sched.admitAgendaItem({
        itemId: 'rev-no-prov',
        threadId: 't-rev-0',
        priority: 90,
        excludeAuthor: true,
        authorProvenance: null,
      });
      sched.admitAgendaItem({
        itemId: 'normal-task',
        threadId: 't-norm',
        priority: 50,
      });
      sched.admitAgendaItem({
        itemId: 'rev-strict',
        threadId: 't-rev-1',
        priority: 80,
        excludeAuthor: true,
        authorProvenance: { authoringLineageId: 'lin-author-1', authoringPrincipal: 'dev-a', prHeadSha: 'sha-head-1' },
      });

      const sameLineageFreshSess = { workerId: 'fresh-sess-99', lineageId: 'lin-author-1', principal: 'dev-b' };
      const independentWorker = { workerId: 'indep-sess-1', lineageId: 'lin-reviewer-2', principal: 'rev-b' };

      // Dispatch with only same-lineage fresh session -> skips rev-no-prov (pauses it!), skips rev-strict, dispatches normal-task!
      const d1 = sched.dispatchNext({ availableWorkers: [sameLineageFreshSess] });
      assert.equal(d1.dispatched.item.itemId, 'normal-task');
      assert.equal(sched.getItem('rev-no-prov').status, 'paused-missing-provenance');
      assert.equal(sched.getItem('rev-strict').status, 'queued');

      // Independent worker IS eligible for rev-strict!
      const d2 = sched.dispatchNext({ availableWorkers: [sameLineageFreshSess, independentWorker] });
      assert.equal(d2.dispatched.item.itemId, 'rev-strict');
      assert.equal(d2.dispatched.worker.workerId, 'indep-sess-1');

      // Review evidence validation rejects same-lineage fresh session AND stale head SHA!
      assert.throws(() => sched.acceptReviewEvidence({
        itemId: 'rev-strict',
        reviewerWorker: sameLineageFreshSess,
        prHeadSha: 'sha-head-1',
      }), /authoring lineage/iu);
      assert.throws(() => sched.acceptReviewEvidence({
        itemId: 'rev-strict',
        reviewerWorker: independentWorker,
        prHeadSha: 'sha-old',
      }), /stale-head-sha|expected PR head/iu);
      assert.equal(sched.acceptReviewEvidence({
        itemId: 'rev-strict',
        reviewerWorker: independentWorker,
        prHeadSha: 'sha-head-1',
      }).accepted, true);
    } finally {
      sched.close();
    }
  });

  test('atomic pre-dispatch budget reservations enforce (threadLineage, routine, fleet) caps, non-refund on ambiguous outcomes, circuit breakers, quota load shedding, and wake dedup', () => {
    const sched = openAgendaScheduler(':memory:', {
      maxPoolWorkers: 5,
      maxConcurrentAutopilot: 5,
      fleetBudgetUsd: 20,
      fleetSoftBudgetUsd: 10,
      operatorHeadroomUsd: 5,
    });
    try {
      sched.setBudgetCap({ scopeKind: 'threadLineage', scopeId: 'lin-x', hardLimitUsd: 10, softLimitUsd: 6 });
      sched.admitAgendaItem({ itemId: 'b1', threadId: 't1', lineageId: 'lin-x', priority: 80, estimatedCostUsd: 7 });
      sched.admitAgendaItem({ itemId: 'b2', threadId: 't2', lineageId: 'lin-x', priority: 70, estimatedCostUsd: 5 });

      const w = [{ workerId: 'w1', lineageId: 'la', principal: 'pa' }, { workerId: 'w2', lineageId: 'lb', principal: 'pb' }];
      const d1 = sched.dispatchNext({ availableWorkers: w });
      assert.equal(d1.dispatched.item.itemId, 'b1');
      assert.equal(d1.dispatched.softLimitExceeded, true);

      // Concurrent b2 MUST NOT oversubscribe lineage cap (7 + 5 > 10)!
      const d2 = sched.dispatchNext({ availableWorkers: [w[1]] });
      assert.equal(d2.dispatched, null);
      assert.equal(sched.getItem('b2').status, 'blocked-on-budget');

      // Ambiguous outcome on b1 NEVER silently refunds its $7 reservation!
      const comp = sched.completeItem({ itemId: 'b1', status: 'failed', actualCostUsd: 0, outcome: 'ambiguous' });
      assert.equal(comp.settlement.settledUsd, 7);
      assert.equal(comp.settlement.refunded, false);
      assert.equal(sched.getAccountedSpendUsd('threadLineage', 'lin-x'), 7);

      // Provider outage circuit breaker blocks dispatch until health probe recovers!
      sched.admitAgendaItem({ itemId: 'c1', threadId: 'tc1', lineageId: 'lin-y', providerId: 'prov-1', estimatedCostUsd: 1 });
      sched.reportProviderHealth({ providerId: 'prov-1', healthy: false });
      assert.equal(sched.dispatchNext({ availableWorkers: w }).dispatched, null);
      sched.reportProviderHealth({ providerId: 'prov-1', healthy: true });
      assert.equal(sched.dispatchNext({ availableWorkers: w }).dispatched.item.itemId, 'c1');

      // Quota-pressure load shedding sheds background/distillation FIRST while preserving interactive/steering!
      sched.admitAgendaItem({ itemId: 'bg-distill', threadId: 't-bg', lineageId: 'lin-z', workClass: 'distillation', priority: 90, estimatedCostUsd: 1 });
      sched.admitAgendaItem({ itemId: 'op-steer', threadId: 't-st', lineageId: 'lin-z', workClass: 'steering', priority: 50, estimatedCostUsd: 1 });
      sched.setQuotaPressure('elevated');
      const dShed = sched.dispatchNext({ availableWorkers: w });
      assert.equal(dShed.dispatched.item.itemId, 'op-steer');

      // Wake dedup & no-progress self-wake suppression
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-1', itemId: 'c1', progressDigest: 'h1' }).accepted, true);
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-1', itemId: 'c1', progressDigest: 'h2' }).reason, 'duplicate-event-delivery');
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-2', itemId: 'c1', progressDigest: 'h1' }).reason, 'no-progress-self-wake-suppressed');
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-3', itemId: 'c1', progressDigest: 'h2' }).accepted, true);
    } finally {
      sched.close();
    }
  });
});
