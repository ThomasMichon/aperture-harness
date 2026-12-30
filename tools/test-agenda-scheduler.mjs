import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createHostSessionCloseGate, createHostSessionLifecycle, hostLifecycleOptions } from '../modules/ahp/host-runtime.mjs';
import { AGENDA_SCHEMA_VERSION, openAgendaScheduler, snapshotAgendaFile } from '../modules/gateway/agenda-scheduler.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { openForumStore } from '../modules/gateway/forum-store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore, restoreGatewayStateBackup, StateStoreError } from '../modules/gateway/state-store.mjs';

const worker = workerId => ({ workerId });
const asWorker = (...ids) => ({ availableWorkers: ids.map(worker) });
const admit = (sched, itemId, fields = {}) => sched.admitAgendaItem({ itemId, threadId: itemId, ...fields });
const resultFor = (sched, itemId, fields = {}) => {
  const { workerId, assignmentId } = sched.getItem(itemId);
  return { itemId, ...(assignmentId && { workerId, assignmentId }), ...fields };
};
const head = 'a'.repeat(40);
const nextHead = 'b'.repeat(40);

function forumFixture(t, ...threadIds) {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  for (const threadId of threadIds) {
    forum.createThread({ threadId, title: threadId, mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId });
  }
  return { getForumStore: () => forum };
}
const author = { authoringLineageId: 'author-lineage', authoringPrincipal: 'author', prHeadSha: head };

function scratch(t) {
  const root = mkdtempSync(join(tmpdir(), 'agenda-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

function agendaProviders(replyFor, isLive = () => true) {
  return {
    listLiveProviders: ({ service }) => isLive(service) ? [{ service, role: 'provider', machineId: 'host' }] : [],
    openHubStream: async ({ service, machineId }) => {
      let onData;
      return { ok: true, providerRegistrationId: service === 'venue' ? `${service}-${machineId}` : undefined, stream: {
        onData: handler => { onData = handler; },
        onClose() {},
        end() {},
        write: chunk => {
          const reply = replyFor(JSON.parse(chunk), service);
          void Promise.resolve(reply).then(body => onData(Buffer.from(`${JSON.stringify(body)}\n`)));
        },
      } };
    },
  };
}

describe('Phase 9.2 Deterministic Global Agenda DAG Scheduler & Pre-Dispatch Budget Governance', () => {
  test('DAG admission rejects external un-admitted issues, Discuss mode, and dependency cycles; enforces parent child-success predicates and Venue exclusivity locks', () => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1, maxConcurrentAutopilot: 2, fleetBudgetUsd: 8, operatorHeadroomUsd: 0 });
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
        priority: 100,
        requiredVenueLocks: ['repo:app'],
        estimatedCostUsd: 7,
      });
      assert.equal(parent.backpressure, true);

      // Cycle detection rejects circular dependsOn!
      assert.throws(() => sched.admitAgendaItem({ itemId: 'child-1', threadId: 'thr-1', dependsOn: ['child-2'] }), /dependency cycle/iu);

      // Dispatch respects dependsOn & exclusive Venue lock!
      const workers = [worker('w1'), worker('w2'), worker('w3')];
      const d1 = sched.dispatchNext({ availableWorkers: workers });
      assert.equal(d1.dispatched.item.itemId, 'child-1');
      assert.equal(d1.skipped[0].reason, 'child-success-unsatisfied');
      assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 1);

      // The parent neither ties up the only worker slot nor reserves funds needed by the children.
      const d2 = sched.dispatchNext({ availableWorkers: [workers[1]] });
      assert.equal(d2.dispatched, null);

      // A pending child cannot satisfy parent completion or unblock a dependent.
      assert.equal(sched.evaluateParentCompletion('parent-1').satisfied, false);
      assert.throws(() => sched.completeItem(resultFor(sched, 'parent-1')), { code: 'execution-not-running' });

      // Complete child-1 as verified & child-2 as verified -> parent child-success predicate satisfied!
      sched.completeItem(resultFor(sched, 'child-1', { actualCostUsd: 0.5, outcome: 'confirmed' }));
      const d3 = sched.dispatchNext({ availableWorkers: workers });
      assert.equal(d3.dispatched.item.itemId, 'child-2');
      sched.completeItem(resultFor(sched, 'child-2', { actualCostUsd: 0.5, outcome: 'confirmed' }));
      assert.equal(sched.evaluateParentCompletion('parent-1').satisfied, true);
      assert.equal(sched.dispatchNext({ availableWorkers: workers }).dispatched.item.itemId, 'parent-1');
      assert.equal(sched.completeItem(resultFor(sched, 'parent-1')).item.status, 'verified');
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
        suspendWorkerFn: async () => { suspendCalls += 1; return true; },
      });
      assert.equal(pBlocked.preempted, false);
      assert.equal(pBlocked.blocker, 'dependency');
      assert.equal(suspendCalls, 0);
      assert.equal(sched.getItem('dep-a').status, 'running');

      // Preempting with runnable urgent-c cleanly suspends dep-a and dispatches urgent-c!
      const pOk = await sched.requestPreempt({
        itemId: 'urgent-c',
        availableWorkers: [...w, worker('w2')],
        suspendWorkerFn: async () => { suspendCalls += 1; return true; },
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
      }), { code: 'stale-head-sha' });
      assert.equal(sched.acceptReviewEvidence({
        itemId: 'rev-strict',
        reviewerWorker: independentWorker,
        prHeadSha: 'sha-head-1',
      }).accepted, true);
      admit(sched, 'missing-head', { excludeAuthor: true, authorProvenance: { authoringLineageId: 'lin-author-1' } });
      assert.throws(() => sched.acceptReviewEvidence({
        itemId: 'missing-head', reviewerWorker: independentWorker, prHeadSha: head,
      }), { code: 'missing-provenance' });
    } finally {
      sched.close();
    }
  });

  test('atomic pre-dispatch budget reservations enforce (threadLineage, routine, fleet) caps, non-refund on ambiguous outcomes, circuit breakers, quota load shedding, and wake dedup', () => {
    const sched = openAgendaScheduler(':memory:', {
      nowMs: () => 1_000,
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
      const comp = sched.completeItem(resultFor(sched, 'b1', { status: 'failed', actualCostUsd: 0, outcome: 'ambiguous' }));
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
      const dShed = sched.dispatchNext({ availableWorkers: [...w, worker('w3')] });
      assert.equal(dShed.dispatched.item.itemId, 'op-steer');

      // Wake dedup & no-progress self-wake suppression
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-1', itemId: 'c1', progressDigest: 'h1' }).accepted, true);
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-1', itemId: 'c1', progressDigest: 'h2' }).reason, 'duplicate-event-delivery');
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-2', itemId: 'c1', progressDigest: 'h1' }).reason, 'no-progress-self-wake-suppressed');
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-3', itemId: 'c1', progressDigest: 'h2' }).accepted, true);
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-4', itemId: 'c1', progressDigest: 'h2' }).reason, 'no-progress-self-wake-suppressed');
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'ev-2', itemId: 'c1', progressDigest: 'h1' }).reason, 'duplicate-event-delivery');
    } finally {
      sched.close();
    }
  });

  test('Admission retries preserve active and completed executions; busy workers are never reassigned', t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    const contract = { requiredVenueLocks: ['shared'], estimatedCostUsd: 3 };
    admit(sched, 'original', contract);
    const first = sched.dispatchNext(asWorker('first')).dispatched;
    admit(sched, 'conflicting', { requiredVenueLocks: ['shared'], priority: 90 });
    admit(sched, 'unrelated');
    assert.deepEqual(admit(sched, 'original', contract).item, first.item);
    assert.throws(() => admit(sched, 'original', { ...contract, priority: 99 }), { code: 'conflicting-admission' });
    assert.equal(sched.dispatchNext(asWorker('first')).dispatched, null);
    assert.equal(sched.dispatchNext(asWorker('first', 'second')).dispatched.worker.workerId, 'second');
    assert.equal(sched.getAccountedSpendUsd('threadLineage', 'original'), 3);
    const completion = sched.completeItem(resultFor(sched, 'original', { actualCostUsd: 1, outcome: 'confirmed' }));
    assert.deepEqual(admit(sched, 'original', contract).item, completion.item);
    assert.equal(sched.dispatchNext(asWorker('first', 'third')).dispatched.worker.workerId, 'third');
  });

  test('Admission RPC requires a stable identity and supports replay without an item ID', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    const fixture = forumFixture(t, 'thread');
    const api = createControlPlane({ stateStore: store, listLiveProviders: () => [], getAgendaScheduler: () => sched, ...fixture });
    const dispatch = (...workers) => sched.dispatchNext({ ...asWorker(...workers), resolveThread: fixture.getForumStore().getThread });
    const send = params => api.dispatch({ op: 'agenda.admit', params: { threadId: 'thread', ...params } }, actor);
    assert.equal((await send({})).code, 'invalid-input');
    assert.equal((await send({ itemId: 'item', idempotencyKey: 'revision-1' })).code, 'invalid-input');
    for (const mode of ['discuss', 'autopilot', 'Execute', null]) {
      assert.equal((await send({ itemId: 'invalid-mode', mode })).code, 'invalid-input');
    }
    for (const evictable of ['false', 0, null]) {
      assert.match((await send({ itemId: 'invalid-evictable', evictable })).message, /evictable must be a boolean/u);
    }
    assert.equal((await send({ itemId: 'non-evictable', evictable: false, priority: 1 })).result.item.evictable, false);
    const params = { idempotencyKey: 'thread:revision-1', mode: 'Autopilot' };
    const original = (await send(params)).result.item;
    const active = dispatch('first').dispatched.item;
    const replay = (await send(params)).result;
    assert.equal(replay.deduplicated, true);
    assert.equal(active.itemId, original.itemId);
    assert.deepEqual(replay.item, active);
    assert.equal((await send({ ...params, priority: 90 })).code, 'conflicting-admission');
    assert.equal(dispatch('second').dispatched.item.itemId, 'non-evictable');
    assert.equal(dispatch('third').dispatched, null);
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 2);
  });

  test('An uncertain settlement retains known overages in every budget scope', t => {
    const sched = openAgendaScheduler(':memory:', { fleetBudgetUsd: 12, operatorHeadroomUsd: 0 });
    t.after(() => sched.close());
    sched.setBudgetCap({ scopeKind: 'threadLineage', scopeId: 'lineage', hardLimitUsd: 10 });
    sched.setBudgetCap({ scopeKind: 'routine', scopeId: 'routine', hardLimitUsd: 10 });
    const scope = { lineageId: 'lineage', routineId: 'routine' };
    admit(sched, 'overage', { ...scope, estimatedCostUsd: 7 });
    sched.dispatchNext(asWorker('first'));
    const completion = sched.completeItem(resultFor(sched, 'overage', { status: 'failed', actualCostUsd: 9, outcome: 'unknown' }));
    assert.equal(completion.settlement.settledUsd, 9);
    for (const [kind, id] of [['threadLineage', 'lineage'], ['routine', 'routine'], ['fleet', 'global']]) {
      assert.equal(sched.getAccountedSpendUsd(kind, id), 9);
    }
    admit(sched, 'second', { ...scope, estimatedCostUsd: 2 });
    assert.equal(sched.dispatchNext(asWorker('second')).skipped[0].blockedScope, 'threadLineage');
  });

  test('Dispatch RPC replays a lost response instead of taking another queued assignment', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    for (const sessionId of ['w1', 'w2']) {
      store.upsertSession({ sessionId, machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    }
    const api = createControlPlane({ stateStore: store, getAgendaScheduler: () => sched, ...agendaProviders(() => assert.fail('No lifecycle call expected')) });
    const dispatch = (idempotencyKey, availableWorkerIds = ['w1', 'w2']) => api.dispatch({
      op: 'agenda.dispatchNext', params: { idempotencyKey, availableWorkerIds },
    }, actor);
    admit(sched, 'first', { estimatedCostUsd: 3 });
    admit(sched, 'second', { estimatedCostUsd: 5 });
    const original = (await dispatch('tick-1')).result;
    assert.equal(original.dispatched.item.itemId, 'first');
    assert.deepEqual((await dispatch('tick-1')).result, original);
    assert.equal((await dispatch('tick-1', ['w2'])).code, 'idempotency-conflict');
    assert.equal(sched.getItem('second').status, 'queued');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 3);
    assert.equal((await dispatch('tick-2')).result.dispatched.item.itemId, 'second');
  });

  test('Agenda skips workers without a lifecycle Host and blocks direct stops of running assignments', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1 });
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    store.upsertHost({ hostId: 'offline', machineId: 'host', service: 'ahp-host', owner: actor.principal, status: 'offline' });
    store.upsertHost({ hostId: 'starting', machineId: 'host', service: 'ahp-host', owner: actor.principal, status: 'starting' });
    store.upsertHost({ hostId: 'disconnected', machineId: 'disconnected', owner: actor.principal, metadata: { controlService: 'disconnected-control' } });
    for (const [sessionId, machineId, hostId] of [
      ['no-host-id', 'host', undefined], ['removed-host', 'host', 'missing'],
      ['mismatched-host', 'elsewhere', 'host'], ['offline-worker', 'host', 'offline'], ['starting-worker', 'host', 'starting'],
      ['disconnected-worker', 'disconnected', 'disconnected'],
      ['valid', 'host', 'host'], ['replacement', 'host', 'host'],
    ]) {
      store.upsertSession({ sessionId, machineId, owner: actor.principal, metadata: hostId ? { hostId } : {} });
    }
    const hostOps = [];
    const providers = agendaProviders(req => {
      hostOps.push(req.op);
      return { ok: true, suspended: true };
    }, service => service !== 'disconnected-control');
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...providers,
      listLiveProviders: filter => providers.listLiveProviders(filter).map(provider => ({
        ...provider, principal: actor.principal, metadata: { hostId: 'host' },
      })),
      openHubStream: route => {
        assert.equal(route.providerHostId, 'host');
        return providers.openHubStream(route);
      },
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const unbound = ['no-host-id', 'removed-host', 'mismatched-host', 'offline-worker', 'starting-worker', 'disconnected-worker'];
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'first', contract);
    assert.equal((await call('agenda.dispatchNext', { availableWorkerIds: unbound })).result.dispatched, null);
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 0);
    const first = await call('agenda.dispatchNext', { availableWorkerIds: [...unbound, 'valid'] });
    assert.equal(first.result.dispatched.worker.workerId, 'valid');
    const session = store.getSession('valid');
    assert.equal((await call('sessions.stop', { sessionId: 'valid', requireHostConfirmation: true })).code, 'agenda-stop-required');
    assert.equal((await call('sessions.close', { sessionId: 'valid' })).code, 'agenda-completion-required');
    assert.deepEqual(store.getSession('valid'), session);
    admit(sched, 'urgent', contract);
    const preempt = availableWorkerIds => call('agenda.preempt', { itemId: 'urgent', availableWorkerIds });
    assert.equal((await preempt(unbound)).result.preempted, false);
    assert.deepEqual(hostOps, []);
    assert.equal(sched.getItem('first').status, 'running');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 1);
    assert.equal((await preempt(['replacement'])).result.preempted, true);
    assert.deepEqual(hostOps, ['session.suspend']);
    assert.equal(sched.getItem('first').status, 'suspended');
    assert.equal((await call('sessions.close', { sessionId: 'valid' })).code, 'agenda-completion-required');
  });

  test('Rollout suspends and resumes Agenda work with the existing reservation', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1 });
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', provider: 'ahp', owner: actor.principal, metadata: { hostId: 'host' } });
    const generations = [];
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...agendaProviders(req => {
        if (req.op === 'session.suspend' || req.op === 'session.resume') {
          assert.equal(req.lifecycleGeneration, store.getSession('worker').lifecycleGeneration);
          generations.push(req.lifecycleGeneration);
        }
        return { ok: true, suspended: true, resumed: true, drained: true };
      }),
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const next = () => call('agenda.dispatchNext', { availableWorkerIds: ['worker'] });
    admit(sched, 'work', { requiredVenueLocks: ['shared'], estimatedCostUsd: 4 });
    const original = (await next()).result.dispatched;
    assert.equal(store.getSession('worker').agendaAssignmentId, original.item.assignmentId);
    assert.deepEqual((await call('rollout.pause', { hostId: 'host' })).result.pausedSessionIds, ['worker']);
    assert.equal(sched.getItem('work').status, 'suspended');
    assert.equal((await next()).result.skipped[0].reason, 'rollout-paused');
    const resumed = await call('rollout.resume', { hostId: 'host' });
    assert.deepEqual(resumed.result.resumeErrors, []);
    assert.deepEqual(resumed.result.resumedSessionIds, ['worker']);
    assert.equal(sched.getItem('work').activeReservationId, original.reservationId);
    assert.equal(sched.getItem('work').status, 'running');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 4);
    assert.deepEqual(generations, [1, 2]);
  });

  test('Rollout pause propagates an Agenda suspension refusal and emits success only on confirmation', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', provider: 'ahp', machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    const events = [];
    let accepted = false;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched, onEvent: ev => events.push(ev.type),
      ...agendaProviders(req => req.op === 'session.suspend'
        ? { ok: accepted, suspended: accepted, sessionId: req.sessionId } : { ok: true, drained: true }),
    });
    const pause = () => api.dispatch({ op: 'rollout.pause', params: { hostId: 'host' } }, actor);
    admit(sched, 'work', { requiredVenueLocks: ['shared'] });
    const original = sched.dispatchNext(asWorker('worker')).dispatched;
    const refusal = await pause();
    assert.equal(refusal.ok, false);
    assert.equal(refusal.code, 'host-suspend-failed');
    assert.equal(events.includes('rollout.paused'), false);
    assert.equal(store.getSession('worker').status, 'active');
    assert.equal(sched.getItem('work').suspendPending, true);
    accepted = true;
    assert.deepEqual((await pause()).result.pausedSessionIds, ['worker']);
    assert.equal(events.filter(type => type === 'rollout.paused').length, 1);
    assert.equal(sched.getItem('work').activeReservationId, original.reservationId);
  });

  test('An unavailable Agenda sidecar fences only previously assigned sessions', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    for (const sessionId of ['ordinary', 'assigned']) {
      store.upsertSession({ sessionId, machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    }
    store.updateSessionStatus('assigned', { status: 'active', agendaAssignmentId: 'assignment' });
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => { throw new StateStoreError('agenda-unavailable', 'Agenda cannot open'); },
      ...agendaProviders(() => ({ ok: true, suspended: true, resumed: true })),
    });
    for (const op of ['sessions.stop', 'sessions.resume']) {
      assert.equal((await api.dispatch({ op, params: { sessionId: 'ordinary' } }, actor)).ok, true);
      assert.equal((await api.dispatch({ op, params: { sessionId: 'assigned' } }, actor)).code, 'agenda-unavailable');
    }
    assert.equal((await api.dispatch({ op: 'agenda.list' }, actor)).code, 'agenda-unavailable');
    const empty = openAgendaScheduler(':memory:');
    t.after(() => empty.close());
    const emptyApi = createControlPlane({ stateStore: store, getAgendaScheduler: () => empty, ...agendaProviders(() => ({ ok: true, resumed: true })) });
    const resume = sessionId => emptyApi.dispatch({ op: 'sessions.resume', params: { sessionId } }, actor);
    assert.equal((await resume('assigned')).code, 'agenda-assignment-unmatched');
    assert.equal((await resume('ordinary')).ok, true);
    admit(empty, 'finished');
    const assigned = empty.dispatchNext(asWorker('assigned')).dispatched;
    store.updateSessionStatus('assigned', { status: 'active', agendaAssignmentId: assigned.item.assignmentId });
    empty.completeItem(resultFor(empty, 'finished'));
    assert.equal((await resume('assigned')).ok, true);
  });

  test('Agenda binds the Forum contract and rejects Plan and stale worker dispatch', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    const fixture = forumFixture(t, 'autopilot');
    const forum = fixture.getForumStore();
    forum.createThread({ threadId: 'discuss', title: 'Discuss' });
    forum.createThread({ threadId: 'plan', title: 'Plan', mode: 'Plan' });
    forum.admitExecutionContract({ threadId: 'plan' });
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', provider: 'ahp', owner: actor.principal, metadata: { hostId: 'host' } });
    const api = createControlPlane({ stateStore: store, getAgendaScheduler: () => sched, ...fixture, ...agendaProviders(() => ({ ok: true })) });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const admitThread = (threadId, params) => call('agenda.admit', { itemId: threadId, threadId, ...params });
    assert.equal((await admitThread('missing')).code, 'not-found');
    assert.equal((await admitThread('discuss', { mode: 'Autopilot' })).code, 'forbidden');
    assert.equal((await admitThread('plan', { mode: 'Autopilot' })).code, 'invalid-input');
    assert.equal((await admitThread('plan')).ok, true);
    const next = () => call('agenda.dispatchNext', { availableWorkerIds: ['worker'] });
    assert.equal((await next()).result.skipped[0].reason, 'read-only-worker-required');
    assert.equal((await admitThread('autopilot')).result.item.executionRevision, forum.getThread('autopilot').executionRevision);
    await forum.setThreadMode({ threadId: 'autopilot', mode: 'Discuss' });
    const result = (await next()).result;
    assert.equal(result.dispatched, null);
    assert.ok(result.skipped.some(item => item.reason === 'stale-forum-contract'));
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 0);
  });

  test('Forum mode downgrade quiesces a running Agenda assignment without settling it', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    const fixture = forumFixture(t);
    const forum = fixture.getForumStore();
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', provider: 'ahp', owner: actor.principal, metadata: { hostId: 'host' } });
    forum.createThread({ threadId: 'thread', title: 'Thread', mode: 'Autopilot' });
    const contract = forum.admitExecutionContract({ threadId: 'thread' });
    assert.equal(forum.getThread('thread').activeSessionId, null);
    let stops = 0;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched, ...fixture,
      ...agendaProviders(req => {
        assert.equal(req.op, 'session.suspend');
        stops += 1;
        return { ok: true, suspended: true, sessionId: req.sessionId };
      }),
      listLiveProviders: () => [{ service: 'ahp-host', role: 'provider', machineId: 'host', registrationId: 'registered', generation: 1 }],
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    assert.equal((await call('agenda.admit', { itemId: 'work', threadId: 'thread', requiredVenueLocks: ['shared'] })).ok, true);
    const original = (await call('agenda.dispatchNext', { availableWorkerIds: ['worker'] })).result.dispatched;
    assert.equal(store.getSession('worker').forumBound, true);
    assert.equal(forum.getThread('thread').activeSessionId, 'worker');
    assert.equal(forum.getThread('thread').executionRevision, contract.executionRevision);
    assert.deepEqual(forum.getWorkerBinding('worker'), { threadId: 'thread', executionRevision: contract.executionRevision, mode: 'Autopilot' });
    assert.equal((await call('sessions.stop', { sessionId: 'worker' })).code, 'agenda-stop-required');
    assert.equal((await call('forum.threads.setMode', { threadId: 'thread', mode: 'Discuss' })).ok, true);
    assert.equal(stops, 1);
    assert.equal(forum.getThread('thread').quiescenceState, 'quiescent');
    assert.equal(sched.getItem('work').status, 'suspended');
    assert.equal(sched.getItem('work').activeReservationId, original.reservationId);
  });

  test('Agenda enforces Forum prerequisite Thread IDs and retires the exact worker binding', async t => {
      const store = createGatewayStateStore();
      let now = 1000;
      const sched = openAgendaScheduler(':memory:', { nowMs: () => now, nonLlmCaps: { maxWallClockMs: 100 } });
      const fixture = forumFixture(t, 'prerequisite');
      const forum = fixture.getForumStore();
      t.after(() => { sched.close(); store.close(); });
      const actor = { principal: 'operator', roles: ['admin'] };
      store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
      for (const sessionId of ['worker-one', 'worker-two', 'worker-three']) {
        store.upsertSession({ sessionId, machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
      }
      for (const threadId of ['dependent', 'deadline']) forum.createThread({ threadId, title: threadId, mode: 'Autopilot' });
      forum.admitExecutionContract({ threadId: 'dependent', dependsOn: ['prerequisite'], budgetUsd: 0 });
      forum.admitExecutionContract({ threadId: 'deadline', budgetUsd: 0 });
      const api = createControlPlane({
        stateStore: store, getAgendaScheduler: () => sched, ...fixture,
        ...agendaProviders(req => ({ ok: true, sessionId: req.sessionId, closed: true, suspended: true })),
      });
      const call = (op, params) => api.dispatch({ op, params }, actor);
      const admitThread = (itemId, threadId, params) => call('agenda.admit', { itemId, threadId, ...params });
      const next = workerId => call('agenda.dispatchNext', { availableWorkerIds: [workerId] });
      assert.equal((await admitThread('blocked', 'dependent', { dependsOn: [] })).code, 'invalid-input');
      assert.equal((await admitThread('blocked', 'dependent', { budgetUsd: 1 })).code, 'invalid-input');
      assert.equal((await admitThread('blocked', 'dependent')).ok, true);
      assert.equal((await next('worker-one')).result.skipped[0].reason, 'dependencies-unsatisfied');
      await admitThread('different-agenda-id', 'prerequisite');
      const first = (await next('worker-one')).result.dispatched;
      assert.equal(first.item.itemId, 'different-agenda-id');
      const verified = resultFor(sched, first.item.itemId, { artifactRevision: forum.getThread('prerequisite').artifactRevision });
      assert.equal((await call('agenda.complete', verified)).ok, true);
      assert.equal((await call('agenda.complete', verified)).result.deduplicated, true);
      assert.equal((await call('agenda.complete', { ...verified, artifactRevision: verified.artifactRevision + 1 })).code, 'stale-revision');
      assert.equal(forum.getThread('prerequisite').activeSessionId, null);
      assert.equal(forum.getThread('prerequisite').executionStatus, 'verified');
      assert.equal(forum.getWorkerBinding('worker-one').threadId, 'prerequisite');
      assert.equal((await next('worker-two')).result.skipped[0].blockedScope, 'forumExecution');
      await call('agenda.complete', { itemId: 'blocked', status: 'canceled' });
      await admitThread('zero-compute', 'dependent', { estimatedCostUsd: 0 });
      assert.equal((await next('worker-two')).result.dispatched.item.itemId, 'zero-compute');
      assert.equal((await call('sessions.close', { sessionId: 'worker-two', agendaAction: true })).ok, true);
      assert.equal(forum.getThread('dependent').activeSessionId, null);
      assert.equal(forum.getThread('dependent').executionStatus, 'canceled');
      await admitThread('expiry', 'deadline', { estimatedCostUsd: 0 });
      assert.equal((await next('worker-three')).result.dispatched.item.itemId, 'expiry');
      const stop = sched.configureDeadlineStop(api.stopExpiredAgendaWorker, api.finishAgendaExecution);
      t.after(stop);
      now += 100;
      assert.deepEqual(await sched.expireNonLlmWork(), ['expiry']);
      assert.equal(forum.getThread('deadline').activeSessionId, null);
      assert.equal(forum.getThread('deadline').executionStatus, 'parked');
      assert.ok(forum.admitExecutionContract({ threadId: 'deadline' }).executionRevision > first.item.executionRevision);
  });

  test('Agenda rejects mixed Forum prerequisite and Agenda child cycles in either admission order', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    const fixture = forumFixture(t, 'thread-parent-first', 'thread-child-first', 'unrelated');
    const forum = fixture.getForumStore();
    t.after(() => { sched.close(); store.close(); });
    const api = createControlPlane({ stateStore: store, getAgendaScheduler: () => sched, ...fixture });
    const admitThread = (itemId, threadId, params) => api.dispatch({
      op: 'agenda.admit', params: { itemId, threadId, ...params },
    }, { principal: 'operator', roles: ['admin'] });
    for (const order of ['parent-first', 'child-first']) {
      const parent = `thread-${order}`;
      const child = `child-thread-${order}`;
      const parentItem = `parent-item-${order}`;
      const childItem = `child-item-${order}`;
      forum.createThread({ threadId: child, title: child, mode: 'Autopilot' });
      forum.admitExecutionContract({ threadId: child, dependsOn: [parent] });
      const addParent = () => admitThread(parentItem, parent, { childIds: [childItem] });
      const addChild = () => admitThread(childItem, child);
      if (order === 'parent-first') {
        assert.equal((await addParent()).ok, true);
        assert.equal((await addChild()).code, 'dag-cycle');
        forum.admitExecutionContract({ threadId: parent });
        // An obsolete revision with this child edge is not the prerequisite execution.
        assert.equal((await addChild()).ok, true);
        assert.equal((await admitThread('current-parent', parent, { childIds: [childItem] })).code, 'dag-cycle');
      } else {
        assert.equal((await admitThread(parent, 'unrelated', { childIds: [childItem] })).ok, true);
        // The prerequisite names a Thread, not the unrelated Agenda item with the same ID.
        assert.equal((await addChild()).ok, true);
        assert.equal((await addParent()).code, 'dag-cycle');
      }
    }
  });

  test('Forum predicates govern child success without a caller override', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    const fixture = forumFixture(t, 'all', 'any');
    const forum = fixture.getForumStore();
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    const api = createControlPlane({ stateStore: store, getAgendaScheduler: () => sched, ...fixture, ...agendaProviders(() => assert.fail('No lifecycle call expected')) });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    admit(sched, 'child');
    sched.dispatchNext(asWorker('first'));
    sched.completeItem(resultFor(sched, 'child'));
    const admitParent = (threadId, params) => call('agenda.admit', {
      itemId: threadId, threadId, childIds: ['child', 'not-verified'], ...params,
    });
    forum.admitExecutionContract({ threadId: 'all', childSuccessPredicate: 'all-verified' });
    forum.admitExecutionContract({ threadId: 'any', childSuccessPredicate: 'any-verified' });
    assert.equal((await admitParent('all', { childSuccessPredicate: 'any-verified' })).code, 'invalid-input');
    assert.equal((await admitParent('any', { childSuccessPredicate: 'all-verified' })).code, 'invalid-input');
    assert.equal((await admitParent('all')).ok, true);
    assert.equal((await call('agenda.dispatchNext', { availableWorkerIds: ['worker'] })).result.dispatched, null);
    assert.equal((await admitParent('any')).ok, true);
    assert.equal((await call('agenda.dispatchNext', { availableWorkerIds: ['worker'] })).result.dispatched.item.itemId, 'any');
  });

  for (const transitive of [false, true]) {
  test(`A Forum dependent cannot preempt its ${transitive ? 'transitive' : 'direct'} prerequisite while its worker holds custody`, async t => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1 });
    const forum = forumFixture(t, 'prerequisite', 'intermediate', 'dependent').getForumStore();
    t.after(() => sched.close());
    const parent = transitive ? 'intermediate' : 'prerequisite';
    forum.admitExecutionContract({ threadId: 'dependent', dependsOn: [parent] });
    if (transitive) {
      const current = forum.admitExecutionContract({ threadId: parent, dependsOn: ['prerequisite'] });
      forum.recordDeliverableVerification({
        threadId: parent, executionRevision: current.executionRevision, artifactRevision: current.artifactRevision, openCustodyCount: 0,
      });
    }
    const options = { ...asWorker('first', 'second'), resolveThread: id => forum.getThread(id) };
    const prerequisite = forum.getThread('prerequisite');
    sched.admitAgendaItem({ itemId: 'other-id', threadId: 'prerequisite', executionRevision: prerequisite.executionRevision });
    assert.equal(sched.dispatchNext({
      ...options, bindWorker: (workerId, _assignmentId, item) => forum.bindDispatchedWorker(item.threadId, item.executionRevision, workerId),
    }).dispatched.item.itemId, 'other-id');
    assert.equal(forum.recordDeliverableVerification({
      threadId: prerequisite.threadId, executionRevision: prerequisite.executionRevision, artifactRevision: prerequisite.artifactRevision,
      openCustodyCount: 1,
    }).custodyUnresolved, true);
    sched.admitAgendaItem({
      itemId: 'job', threadId: 'dependent', executionRevision: forum.getThread('dependent').executionRevision, dependsOn: [parent],
    });
    let suspends = 0;
    const preempt = await sched.requestPreempt({
      ...options, itemId: 'job', suspendWorkerFn: async () => { suspends++; return true; },
    });
    assert.equal(preempt.preempted, false);
    assert.equal(preempt.blocker, 'pool-concurrency-full');
    assert.equal(suspends, 0);
    assert.equal(sched.getItem('other-id').status, 'running');
  });
  }

  for (const change of ['prerequisite-readmitted', 'worker-revision-changed', 'artifact-revision-changed']) {
    test(`Agenda refuses verified completion after Host retirement when ${change}`, async t => {
      const store = createGatewayStateStore();
      const sched = openAgendaScheduler(':memory:');
      const fixture = forumFixture(t, 'prerequisite', 'dependent', 'contender');
      const forum = fixture.getForumStore();
      t.after(() => { sched.close(); store.close(); });
      forum.admitExecutionContract({ threadId: 'dependent', dependsOn: ['prerequisite'] });
      const actor = { principal: 'operator', roles: ['admin'] };
      store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
      for (const sessionId of ['first', 'second', 'third']) {
        store.upsertSession({ sessionId, machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
      }
      const closeSent = Promise.withResolvers();
      const closeAck = Promise.withResolvers();
      const api = createControlPlane({
        stateStore: store, getAgendaScheduler: () => sched, ...fixture,
        ...agendaProviders(req => {
          const ack = { ok: true, sessionId: req.sessionId, closed: true };
          if (req.op === 'session.close' && req.sessionId === 'second') {
            closeSent.resolve();
            return closeAck.promise.then(() => ack);
          }
          return ack;
        }),
      });
      const call = (op, params) => api.dispatch({ op, params }, actor);
      const next = workerId => call('agenda.dispatchNext', { availableWorkerIds: [workerId] });
      assert.equal((await call('agenda.admit', { itemId: 'first-item', threadId: 'prerequisite' })).ok, true);
      assert.equal((await next('first')).result.dispatched.item.itemId, 'first-item');
      assert.equal((await call('agenda.complete', resultFor(sched, 'first-item', {
        artifactRevision: forum.getThread('prerequisite').artifactRevision,
      }))).ok, true);
      const locks = { requiredVenueLocks: ['shared'] };
      assert.equal((await call('agenda.admit', { itemId: 'work', threadId: 'dependent', ...locks })).ok, true);
      const running = (await next('second')).result.dispatched;
      assert.equal((await call('agenda.admit', { itemId: 'contender', threadId: 'contender', ...locks })).ok, true);
      const { executionRevision, artifactRevision } = forum.getThread('dependent');
      assert.equal((await call('agenda.complete', resultFor(sched, 'work'))).code, 'invalid-input');
      assert.equal((await call('agenda.complete', resultFor(sched, 'work', { artifactRevision: artifactRevision + 1 }))).code, 'stale-revision');
      const completion = call('agenda.complete', resultFor(sched, 'work', { artifactRevision, actualCostUsd: 0, outcome: 'confirmed' }));
      await Promise.race([closeSent.promise, completion.then(() => assert.fail('Completion returned before Host close'))]);
      try {
        if (change === 'prerequisite-readmitted') forum.admitExecutionContract({ threadId: 'prerequisite' });
        else if (change === 'worker-revision-changed') await forum.setThreadMode({ threadId: 'dependent', mode: 'Discuss' });
        else {
          forum.attachSanitizedExecutionArtifact({
            threadId: 'dependent', executionRevision, artifactRevision, bumpArtifactRevision: true, payload: { summary: 'Updated deliverable' },
          });
          assert.equal(forum.getThread('dependent').artifactRevision, artifactRevision + 1);
        }
      } finally {
        closeAck.resolve();
      }
      assert.equal((await completion).code, change === 'prerequisite-readmitted' ? 'dependencies-unsatisfied' : 'stale-revision');
      assert.equal(store.getSession('second').status, 'closed');
      assert.notEqual(forum.getThread('dependent').executionStatus, 'verified');
      assert.equal(sched.getItem('work').status, 'running');
      assert.equal(sched.getItem('work').activeReservationId, running.reservationId);
      assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 2);
      assert.equal((await next('third')).result.dispatched, null);
    });
  }

  test('An Agenda worker waits for its current Steering Card answer and resumes with the original reservation', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    const fixture = forumFixture(t, 'thread');
    const forum = fixture.getForumStore();
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', provider: 'ahp', owner: actor.principal, metadata: { hostId: 'host' } });
    const ops = [];
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched, ...fixture,
      ...agendaProviders(req => {
        ops.push(req.op);
        return { ok: true, suspended: true, sessionId: req.sessionId };
      }),
      listLiveProviders: () => [{ service: 'ahp-host', role: 'provider', machineId: 'host', registrationId: 'registered', generation: 1 }],
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const next = () => call('agenda.dispatchNext', { availableWorkerIds: ['worker'] });
    assert.equal((await call('agenda.admit', { itemId: 'work', threadId: 'thread', requiredVenueLocks: ['shared'] })).ok, true);
    const initial = (await next()).result.dispatched;
    const { executionRevision, artifactRevision } = forum.getThread('thread');
    const emitted = await call('forum.steeringCards.emit', {
      threadId: 'thread', sessionId: 'worker', title: 'Confirm work', contextBrief: 'Ready to continue.',
      expectedExecutionRevision: executionRevision, expectedArtifactRevision: artifactRevision,
      questions: [{ id: 'confirm', type: 'boolean', prompt: 'Continue?' }],
    });
    assert.equal(emitted.result.workerSuspended, true);
    const { cardId } = emitted.result.card;
    assert.equal(sched.getItem('work').steeringCardId, cardId);
    assert.notEqual(sched.getItem('work').operatorPaused, true);
    assert.equal((await next()).result.dispatched, null);
    assert.deepEqual(ops, ['session.suspend']);
    const answer = await call('forum.steeringCards.answer', { cardId, answers: { confirm: true } });
    assert.equal(answer.result.applied, true);
    assert.equal(forum.listSteeringResumes()[0].cardId, cardId);
    const resumed = (await next()).result.dispatched;
    assert.equal(resumed.reservationId, initial.reservationId);
    assert.equal(resumed.item.resumePending, false);
    assert.equal(resumed.item.steeringCardId, null);
    assert.equal(forum.getThread('thread').executionRevision, executionRevision);
    assert.equal(forum.getThread('thread').executionStatus, 'running');
    assert.deepEqual(forum.listSteeringResumes(), []);
    assert.deepEqual(ops, ['session.suspend', 'session.resume']);
  });

  test('A dirty claim after deadline suspension authorizes settlement recovery', async t => {
    const store = createGatewayStateStore();
    let now = 1000;
    const sched = openAgendaScheduler(':memory:', { nowMs: () => now, nonLlmCaps: { maxWallClockMs: 100 } });
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    store.upsertClaim({ sessionId: 'worker', resourceId: 'worktree', dirtyState: 'dirty' });
    const hostOps = [];
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...agendaProviders(req => {
        hostOps.push(req.op);
        return { ok: true, suspended: true, resumed: true, closed: true };
      }),
    });
    admit(sched, 'zero', { estimatedCostUsd: 0, requiredVenueLocks: ['shared'] });
    const original = (await api.dispatch({ op: 'agenda.dispatchNext', params: { availableWorkerIds: ['worker'] } }, actor)).result.dispatched;
    now += 100;
    assert.deepEqual(await sched.expireNonLlmWork(api.stopExpiredAgendaWorker), []);
    assert.equal(store.getSession('worker').retirementNeedsSettlement, true);
    assert.equal(store.getSession('worker').status, 'suspended');
    assert.equal(sched.getItem('zero').activeReservationId, original.reservationId);
    const recovered = await api.dispatch({ op: 'sessions.resume', params: { sessionId: 'worker', recoverForSettlement: true } }, actor);
    assert.equal(recovered.result.session.status, 'active');
    assert.equal(recovered.result.session.settlementRecoveryActive, true);
    assert.deepEqual(await sched.expireNonLlmWork(api.stopExpiredAgendaWorker), []);
    assert.deepEqual(hostOps, ['session.suspend', 'session.resume']);
    assert.equal(store.getSession('worker').status, 'active');
    assert.equal(sched.getItem('zero').activeReservationId, original.reservationId);
    store.upsertClaim({ sessionId: 'worker', resourceId: 'worktree', dirtyState: 'clean' });
    assert.deepEqual(await sched.expireNonLlmWork(api.stopExpiredAgendaWorker), ['zero']);
    assert.deepEqual(hostOps, ['session.suspend', 'session.resume', 'session.suspend', 'session.close']);
  });

  test('Operator session controls pause, resume, and close through Agenda without bypassing its slot', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1 });
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', machineId: 'host', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    const generations = [];
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...agendaProviders(req => {
        assert.equal(req.lifecycleGeneration, store.getSession('worker').lifecycleGeneration);
        generations.push([req.op, req.lifecycleGeneration]);
        return { ok: true, suspended: true, resumed: true, closed: true };
      }),
    });
    const contract = { requiredVenueLocks: ['shared'] };
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const action = op => call(op, { sessionId: 'worker', agendaAction: true });
    const next = () => call('agenda.dispatchNext', { availableWorkerIds: ['worker'] });
    admit(sched, 'work', contract);
    const entry = (await next()).result.dispatched;
    assert.equal((await action('sessions.stop')).result.session.status, 'suspended');
    assert.equal((await action('sessions.stop')).result.deduplicated, true);
    assert.equal((await next()).result.skipped[0].reason, 'operator-paused');
    assert.equal(sched.getItem('work').activeReservationId, entry.reservationId);
    for (const op of ['sessions.upsert', 'sessions.updateStatus']) {
      const denied = dispatchStateRpc(store, { op, params: {
        sessionId: 'worker', ...(op === 'sessions.upsert' && { machineId: 'host' }), status: 'active',
      } }, actor);
      assert.equal(denied.code, 'agenda-lifecycle-required');
      const redirected = dispatchStateRpc(store, { op, params: {
        sessionId: 'worker', ...(op === 'sessions.upsert' && { machineId: 'host' }),
        status: 'suspended', metadata: { hostId: 'other-host' },
      } }, actor);
      assert.equal(redirected.code, 'agenda-lifecycle-required');
    }
    assert.equal(dispatchStateRpc(store, { op: 'sessions.upsert', params: {
      sessionId: 'worker', machineId: 'other-machine', status: 'suspended',
    } }, actor).code, 'agenda-lifecycle-required');
    const title = dispatchStateRpc(store, { op: 'sessions.upsert', params: {
      sessionId: 'worker', machineId: 'host', title: 'Paused worker',
    } }, actor);
    assert.equal(title.result.status, 'suspended');
    admit(sched, 'competing', contract);
    sched.dispatchNext(asWorker('other'));
    assert.equal((await action('sessions.resume')).ok, false);
    assert.equal(generations.length, 1);
    sched.completeItem(resultFor(sched, 'competing'));
    assert.equal((await action('sessions.resume')).result.session.status, 'active');
    assert.equal((await action('sessions.resume')).result.alreadyActive, true);
    assert.equal(sched.getItem('work').activeReservationId, entry.reservationId);
    assert.equal((await action('sessions.close')).result.agendaItem.status, 'canceled');
    assert.deepEqual(generations, [['session.suspend', 1], ['session.resume', 2], ['session.suspend', 3], ['session.close', 4]]);
  });

  test('The same dispatch key cannot start new work while a continuation is pending', async t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'original', contract);
    sched.dispatchNext(asWorker('first'));
    admit(sched, 'replacement', contract);
    await sched.requestPreempt({ itemId: 'replacement', ...asWorker('second'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'replacement'));
    admit(sched, 'other', { priority: 1 });
    const host = Promise.withResolvers();
    const options = { ...asWorker('first', 'third'), idempotencyKey: 'tick', resumeWorkerFn: () => host.promise };
    const pending = sched.dispatchNext(options);
    assert.equal(sched.dispatchNext(options).reason, 'dispatch-in-progress');
    assert.equal(sched.getItem('other').status, 'queued');
    host.resolve(true);
    const resumed = await pending;
    assert.deepEqual(sched.dispatchNext(options), resumed);
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 2);
  });

  test('Only an explicit confirmed outcome can refund a reservation', t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    for (const [workerId, outcome, settledUsd] of [
      ['timeout-worker', 'timeout', 7], ['unspecified-worker', undefined, 7], ['confirmed-worker', 'confirmed', 0],
    ]) {
      admit(sched, workerId, { estimatedCostUsd: 7 });
      sched.dispatchNext(asWorker(workerId));
      const completion = sched.completeItem(resultFor(sched, workerId, { status: 'failed', actualCostUsd: 0, outcome }));
      assert.equal(completion.settlement.settledUsd, settledUsd);
      assert.equal(completion.settlement.refunded, outcome === 'confirmed');
    }
  });

  test('LLM outages do not block non-LLM work or bypass its concurrency cap', t => {
    const sched = openAgendaScheduler(':memory:', { nonLlmCaps: { maxConcurrent: 1 } });
    t.after(() => sched.close());
    sched.reportProviderHealth({ healthy: false });
    admit(sched, 'llm', { priority: 90, estimatedCostUsd: 0, requiresLlm: true });
    admit(sched, 'non-llm', { priority: 80, requiresLlm: false });
    admit(sched, 'legacy-zero', { estimatedCostUsd: 0 });
    const first = sched.dispatchNext(asWorker('first'));
    assert.equal(first.dispatched.item.itemId, 'non-llm');
    assert.equal(first.skipped[0].reason, 'provider-circuit-open:default');
    assert.equal(sched.dispatchNext(asWorker('second')).skipped[1].reason, 'non-llm-concurrency-cap-reached');
    sched.completeItem(resultFor(sched, 'non-llm'));
    assert.equal(sched.dispatchNext(asWorker('second')).dispatched.item.itemId, 'legacy-zero');
  });

  test('[os-boundary] Running Hub accepts authenticated provider and quota observations and bounds recovery probes', async t => {
    const store = createGatewayStateStore();
    let now = 10_000;
    const sched = openAgendaScheduler(':memory:', { nowMs: () => now });
    const hub = createGatewayHub({
      stateStore: store, agendaScheduler: sched, verifyAuth: createStaticTokenVerifier({
        'health-admin': { principal: 'operator', roles: ['admin'] },
        'health-observer': { principal: 'observer', roles: ['user'] },
      }),
    });
    let connector;
    t.after(async () => { await connector?.close(); await hub.close(); sched.close(); store.close(); });
    const address = await hub.listen(0, '127.0.0.1');
    connector = createGatewayConnector({
      machineId: 'host', endpoints: [`ws://127.0.0.1:${address.port}/gw`], auth: { scheme: 'bearer', token: 'health-admin' },
    });
    await connector.start();
    await connector.registerProvider({ service: 'ahp-host', role: 'provider', onStream: () => assert.fail('No lifecycle call expected') });
    const call = async (op, params, token = 'health-admin') => {
      const reply = await fetch(`http://127.0.0.1:${address.port}/api/v1/rpc`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ op, params }),
      });
      return reply.json();
    };
    const health = 'agenda.provider.reportHealth';
    const claim = 'agenda.provider.claimProbe';
    const quota = 'agenda.quota.setPressure';
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: 'operator' });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: 'operator', metadata: { hostId: 'host' } });
    assert.equal((await call(health, { healthy: false }, 'health-observer')).code, 'forbidden');
    assert.equal((await call(health, { healthy: 'false' })).code, 'invalid-input');
    assert.equal((await call(health, { healthy: false, probeCooldownMs: 1000 })).result.state, 'open');
    admit(sched, 'model');
    admit(sched, 'background', { workClass: 'background', estimatedCostUsd: 0 });
    await call(quota, { level: 'critical' });
    const next = () => call('agenda.dispatchNext', { availableWorkerIds: ['worker'] });
    const blocked = await next();
    assert.ok(blocked.result.skipped.some(item => item.reason === 'shed-under-quota-pressure:critical'));
    assert.equal((await call(claim, {})).result.claimed, false);
    now += 1000;
    const { probeId } = (await call(claim, { probeCooldownMs: 1000 })).result;
    assert.ok(probeId);
    assert.equal((await call(claim, {})).result.claimed, false);
    await call(quota, { level: 'normal' });
    const eligible = await next();
    assert.equal(eligible.result.dispatched.item.itemId, 'background');
    assert.equal(eligible.result.skipped[0].reason, 'provider-circuit-open:default');
    assert.equal((await call(health, { healthy: false, probeId })).result.state, 'open');
    assert.equal((await call(health, { healthy: true, probeId })).code, 'stale-provider-probe');
    now += 30_000;
    const retry = (await call(claim, {})).result;
    assert.equal((await call(health, { healthy: true, probeId: retry.probeId })).result.state, 'closed');
    store.upsertSession({ sessionId: 'new-worker', machineId: 'host', owner: 'operator', metadata: { hostId: 'host' } });
    assert.equal((await call('agenda.dispatchNext', { availableWorkerIds: ['new-worker'] })).result.dispatched.item.itemId, 'model');
  });

  test('Agenda cannot verify undispatched prerequisites or accept a completion from an unauthorized caller', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const admin = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: admin.principal });
    store.upsertSession({ sessionId: 'first', owner: admin.principal, machineId: 'host', metadata: { hostId: 'host' } });
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...agendaProviders(() => ({ ok: true, closed: true })),
    });
    const verify = (params, actor = admin) => api.dispatch({ op: 'agenda.complete', params }, actor);
    admit(sched, 'prerequisite');
    admit(sched, 'dependent', { dependsOn: ['prerequisite'], priority: 90 });
    assert.equal((await verify({ itemId: 'prerequisite' })).code, 'execution-not-running');
    assert.equal(sched.dispatchNext().dispatched, null);
    assert.equal(sched.getItem('dependent').status, 'blocked-on-dep');
    assert.equal((await verify({ itemId: 'dependent' })).code, 'execution-not-running');
    const first = sched.dispatchNext(asWorker('first'));
    assert.equal(first.dispatched.item.itemId, 'prerequisite');
    const evidence = resultFor(sched, 'prerequisite');
    assert.equal((await verify(evidence, { principal: 'other' })).code, 'forbidden');
    assert.equal((await verify(evidence)).result.item.status, 'verified');
    assert.equal(sched.dispatchNext(asWorker('second')).dispatched.item.itemId, 'dependent');
  });

  test('A rolled-back Gateway can use authenticated legacy lifecycle commands after a generation was recorded', async t => {
    const central = { status: 'suspended', lifecycleGeneration: 3, forumBound: true };
    const legacy = { via: 'hub-control' };
    const current = { ...legacy, lifecycleProtocol: 2 };
    const authorized = [];
    const authorize = async (op, sessionId, token) => {
      assert.equal(sessionId, 'worker');
      if (token !== 'fixture-authority') throw Object.assign(new Error('Missing lifecycle authority'), { code: 'forbidden' });
      authorized.push(op);
    };
    const lifecycle = createHostSessionLifecycle({
      getSessionRecord: () => central, resumeSession: async () => ({ session: { disconnect: async () => {} } }),
    });
    t.after(() => lifecycle.dispose());
    const options = (op, metadata, fields) => hostLifecycleOptions({ op, sessionId: 'worker', ...fields }, metadata, authorize);
    const token = { authorityToken: 'fixture-authority' };
    await lifecycle.checkLifecycle('worker', central.lifecycleGeneration);
    assert.equal((await lifecycle.suspend('worker', options('session.suspend', current, token))).code, 'stale-lifecycle-generation');
    assert.equal((await lifecycle.suspend('worker', options('session.suspend', legacy, { ...token, lifecycleGeneration: 2 }))).code, 'stale-lifecycle-generation');
    assert.equal((await lifecycle.suspend('worker', options('session.suspend', legacy, token))).suspended, true);
    assert.equal((await lifecycle.resume('worker', options('session.resume', legacy, token))).resumed, true);
    const close = metadata => {
      const closeOptions = options('session.close', metadata);
      return lifecycle.checkLifecycle('worker', closeOptions.generation, closeOptions);
    };
    await assert.rejects(close(current), { code: 'forbidden' });
    await assert.rejects(close({}), { code: 'forbidden' });
    assert.equal((await close(legacy)).status, 'suspended');
    assert.deepEqual(authorized.slice(-2), ['session.suspend', 'session.resume']);
  });

  test('Only authorized settlement resume can publish through a pending close', async t => {
    const central = { status: 'suspended', lifecycleGeneration: 4, retirementNeedsSettlement: true, metadata: { hostClosePending: true } };
    const cache = new Map();
    const gate = createHostSessionCloseGate(cache, null, { lookupSession: async () => central });
    let publications = 0;
    const lifecycle = createHostSessionLifecycle({
      sessionCache: cache, getSessionRecord: () => central,
      resumeSession: async (id, options) => {
        await gate.verifyPublication(id, options);
        publications++;
        return { sessionUri: id };
      },
    });
    t.after(() => lifecycle.dispose());
    const resume = params => lifecycle.resume('worker', hostLifecycleOptions({
      op: 'session.resume', sessionId: 'worker', lifecycleGeneration: 4, ...params,
    }, { via: 'hub-control', lifecycleProtocol: 2 }, async (_op, _id, token) => {
      if (token !== 'fixture-authority') throw Object.assign(new Error('Missing lifecycle authority'), { code: 'forbidden' });
    }));
    await assert.rejects(gate.verifyPublication('worker'), { code: 'session-closed' });
    assert.equal((await resume({ authorityToken: 'fixture-authority' })).code, 'conflict');
    await assert.rejects(resume({ recoverPendingClose: true }), { code: 'forbidden' });
    central.retirementNeedsSettlement = false;
    assert.equal((await resume({ authorityToken: 'fixture-authority', recoverPendingClose: true })).code, 'conflict');
    central.retirementNeedsSettlement = true;
    assert.equal((await resume({ authorityToken: 'fixture-authority', recoverPendingClose: true })).resumed, true);
    central.status = 'closed';
    assert.equal((await resume({ authorityToken: 'fixture-authority', recoverPendingClose: true })).code, 'conflict');
    assert.equal(publications, 1);
  });

  test('Only confirmed terminal Host closes queue lifecycle generation pruning', async t => {
    const records = new Map(['terminal', 'cleanup', 'failed'].map(id => [id, { status: 'active', lifecycleGeneration: 2 }]));
    const cache = new Map([['failed', { session: { disconnect: async () => { throw new Error('not closed'); } } }]]);
    const checked = [];
    const lifecycle = createHostSessionLifecycle({
      sessionCache: cache, getSessionRecord: id => records.get(id),
      getSessionStatus: id => { checked.push(id); return records.get(id).status; },
    });
    t.after(() => lifecycle.dispose());
    const closeGate = createHostSessionCloseGate(cache, null, { onTerminalClose: lifecycle.markClosed });
    const close = (id, terminal) => closeGate.close(id, { terminal, authorize: () => lifecycle.checkLifecycle(id, 2) });
    await close('terminal', true);
    await close('cleanup', false);
    await assert.rejects(close('failed', true), /not closed/u);
    await lifecycle.pruneClosedTombstones();
    assert.deepEqual(checked, ['terminal']);
    assert.equal(lifecycle.isStoppedLocally('terminal'), true);
    records.set('terminal', { status: 'closed', lifecycleGeneration: 2 });
    await lifecycle.pruneClosedTombstones();
    assert.equal(lifecycle.isStoppedLocally('terminal'), false);
    assert.equal(lifecycle.isStoppedLocally('cleanup'), false);
    for (const id of records.keys()) records.set(id, { status: 'closed', lifecycleGeneration: 1 });
    assert.equal((await lifecycle.checkLifecycle('terminal', 1)).status, 'closed');
    for (const id of ['cleanup', 'failed']) assert.equal((await lifecycle.checkLifecycle(id, 1)).code, 'stale-lifecycle-generation');
  });

  test('Host lifecycle queues operations for one session without blocking other sessions', async () => {
    const startedDisconnect = Promise.withResolvers();
    const disconnect = Promise.withResolvers();
    const resumedSessions = [];
    const destroyed = [];
    const old = { sessionUri: 'old', session: { async disconnect() { startedDisconnect.resolve(); await disconnect.promise; } } };
    const cache = new Map([['same', old]]);
    const lifecycle = createHostSessionLifecycle({
      sessionCache: cache,
      resumeSession: async sessionId => {
        resumedSessions.push(sessionId);
        return { sessionUri: `new:${sessionId}`, session: { destroy: async () => { destroyed.push(sessionId); } } };
      },
    });
    const suspending = lifecycle.suspend('same');
    await startedDisconnect.promise;
    const resuming = lifecycle.resume('same');
    const closing = lifecycle.close('same');
    assert.equal((await lifecycle.resume('other')).sessionUri, 'new:other');
    assert.deepEqual(resumedSessions, ['other']);
    assert.equal(cache.get('same'), old);
    disconnect.resolve();
    assert.equal((await suspending).suspended, true);
    const resumed = await resuming;
    assert.equal(resumed.sessionUri, 'new:same');
    assert.notEqual(resumed.alreadyActive, true);
    assert.equal((await closing).closed, true);
    assert.deepEqual(destroyed, ['same']);
    assert.equal(cache.has('same'), false);
  });

  test('Host boot rehydration cannot revive a suspended worker or race its suspension acknowledgement', async () => {
    const resumed = Promise.withResolvers();
    const started = Promise.withResolvers();
    const cache = new Map();
    const disconnects = [];
    const lifecycle = createHostSessionLifecycle({
      sessionCache: cache,
      resumeSession: async sessionId => {
        started.resolve();
        await resumed.promise;
        return { sessionUri: sessionId, session: { disconnect: async () => disconnects.push(sessionId) } };
      },
    });
    const rehydrating = lifecycle.rehydrate('in-flight', () => true);
    await started.promise;
    let acknowledged = false;
    const suspending = lifecycle.suspend('in-flight').then(reply => { acknowledged = reply.suspended; });
    assert.equal(await lifecycle.rehydrate('already-suspended', () => false), null);
    assert.equal(acknowledged, false);
    resumed.resolve();
    assert.ok(await rehydrating);
    await suspending;
    assert.equal(acknowledged, true);
    assert.deepEqual(disconnects, ['in-flight']);
    assert.equal(cache.has('in-flight'), false);
    assert.equal(await lifecycle.rehydrate('in-flight', () => true), null);
    assert.equal((await lifecycle.resume('in-flight')).resumed, true);
  });
  test('Preempt checks all gates, counts non-evictable occupancy, and resumes the original reservation', async t => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 2, nonLlmCaps: { maxAttempts: 0 } });
    t.after(() => sched.close());
    admit(sched, 'fixed', { evictable: false });
    const fixed = sched.dispatchNext(asWorker('fixed-worker')).dispatched.item;
    admit(sched, 'victim', { estimatedCostUsd: 7 });
    const victim = sched.dispatchNext(asWorker('victim-worker')).dispatched;
    let stops = 0;
    const preempt = (itemId, availableWorkers = [worker('spare')]) => sched.requestPreempt({
      itemId, availableWorkers, suspendWorkerFn: async () => { stops += 1; return true; },
    });
    assert.equal((await preempt('victim')).alreadyRunning, true);
    admit(sched, 'done');
    sched.completeItem({ itemId: 'done', status: 'canceled' });
    await assert.rejects(preempt('done'), { code: 'conflict' });
    admit(sched, 'review', { excludeAuthor: true, authorProvenance: author });
    assert.equal((await preempt('review', [{ workerId: 'spare', lineageId: 'author-lineage', principal: 'other' }])).blocker, 'no-independent-worker-available');
    admit(sched, 'non-llm', { estimatedCostUsd: 0 });
    assert.equal((await preempt('non-llm')).blocker, 'non-llm-attempt-cap-reached');
    admit(sched, 'urgent', { workClass: 'autopilot' });
    sched.setQuotaPressure('critical');
    assert.equal((await preempt('urgent')).blocker, 'shed-under-quota-pressure:critical');
    assert.equal(stops, 0);
    sched.setQuotaPressure('normal');
    const result = await preempt('urgent');
    assert.deepEqual(result.suspendedItems, ['victim']);
    assert.deepEqual(sched.getItem('fixed'), fixed);
    assert.equal(sched.getItem('victim').workerId, 'victim-worker');
    assert.equal((await preempt('urgent')).alreadyRunning, true);
    sched.completeItem(resultFor(sched, 'urgent'));
    const continued = await sched.dispatchNext({
      ...asWorker('victim-worker'),
      resumeWorkerFn: async ({ workerId, itemId }) => {
        assert.deepEqual([workerId, itemId], ['victim-worker', 'victim']);
        return true;
      },
    });
    assert.equal(continued.dispatched.item.status, 'running');
    assert.notEqual(continued.dispatched.item.assignmentId, victim.item.assignmentId);
    assert.equal(continued.dispatched.reservationId, victim.reservationId);
    assert.equal(sched.getAccountedSpendUsd('threadLineage', 'victim'), 7);
  });

  test('Preempt keeps locks after unconfirmed suspension and never starts a canceled target', async t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    admit(sched, 'victim', { requiredVenueLocks: ['exclusive'] });
    const original = sched.dispatchNext(asWorker('first')).dispatched.item;
    admit(sched, 'target', { requiredVenueLocks: ['exclusive'] });
    const attempt = suspendWorkerFn => sched.requestPreempt({ itemId: 'target', ...asWorker('second'), suspendWorkerFn });
    await assert.rejects(attempt(async () => ({ ok: false, code: 'detach-unconfirmed' })), { code: 'detach-unconfirmed' });
    assert.equal(sched.getItem('victim').assignmentId, original.assignmentId);
    assert.equal(sched.getItem('victim').status, 'running');
    assert.equal(sched.getItem('victim').suspendPending, true);
    assert.equal(sched.dispatchNext(asWorker('second')).dispatched, null);
    const resumed = Promise.withResolvers();
    const preemption = attempt(() => resumed.promise);
    assert.equal((await attempt(async () => assert.fail('duplicate suspension'))).blocker, 'preempt-in-progress');
    assert.throws(() => sched.completeItem(resultFor(sched, 'victim')), { code: 'suspension-in-progress' });
    assert.equal(sched.dispatchNext(asWorker('second')).dispatched, null);
    sched.completeItem({ itemId: 'target', status: 'canceled' });
    resumed.resolve(true);
    assert.equal((await preemption).blocker, 'execution-changed');
    assert.equal(sched.getItem('victim').status, 'suspended');
    assert.equal(sched.getItem('target').status, 'canceled');
  });

  test('[os-boundary] Non-LLM attempt, concurrency and active wall-clock caps survive reopen and exclude suspended time', async t => {
    let sched;
    t.after(() => sched?.close());
    const path = join(scratch(t), 'agenda.sqlite');
    let now = 1_000;
    const config = { nowMs: () => now, nonLlmCaps: { maxAttempts: 2, maxConcurrent: 1, maxWallClockMs: 100 } };
    sched = openAgendaScheduler(path, config);
    admit(sched, 'zero', { estimatedCostUsd: 0, priority: 80, requiredVenueLocks: ['exclusive'] });
    assert.equal(sched.dispatchNext(asWorker('zero-worker')).dispatched.item.nonLlmAttempts, 1);
    admit(sched, 'other-zero', { estimatedCostUsd: 0 });
    assert.equal(sched.dispatchNext(asWorker('spare')).skipped[0].reason, 'non-llm-concurrency-cap-reached');
    admit(sched, 'llm', { requiredVenueLocks: ['exclusive'] });
    now += 40;
    await sched.requestPreempt({ itemId: 'llm', ...asWorker('spare'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'llm'));
    sched.close();
    now += 10_000;
    sched = openAgendaScheduler(path, config);
    const continuation = await sched.dispatchNext({ ...asWorker('zero-worker'), resumeWorkerFn: async () => true });
    assert.equal(continuation.dispatched.item.nonLlmAttempts, 2);
    now += 60;
    assert.throws(() => sched.completeItem(resultFor(sched, 'zero')), { code: 'non-llm-wall-clock-cap-reached' });
    assert.deepEqual(await sched.expireNonLlmWork(async () => false), []);
    assert.equal(sched.getItem('zero').status, 'running');
    assert.deepEqual(await sched.expireNonLlmWork(async () => true), ['zero']);
    assert.equal(sched.getItem('zero').nonLlmActiveMs, 100);
    assert.equal(sched.getItem('zero').status, 'failed');
    assert.equal(sched.dispatchNext(asWorker('new-worker')).dispatched.item.itemId, 'other-zero');
  });

  test('An unconfirmed continuation keeps its reservation and Venue locks', async t => {
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1 });
    t.after(() => sched.close());
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'original', contract);
    const first = sched.dispatchNext(asWorker('first')).dispatched;
    admit(sched, 'replacement', contract);
    await sched.requestPreempt({ itemId: 'replacement', ...asWorker('second'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'replacement'));
    const options = { ...asWorker('first'), resumeWorkerFn: async () => false };
    await assert.rejects(sched.dispatchNext({ ...options, suspendWorkerFn: async () => true }), { code: 'resume-unconfirmed' });
    assert.equal(sched.getItem('original').status, 'suspended');
    await assert.rejects(sched.dispatchNext({ ...options, suspendWorkerFn: async () => false }), { code: 'resume-unconfirmed' });
    assert.throws(() => sched.completeItem(resultFor(sched, 'original')), { code: 'resume-unconfirmed' });
    assert.equal(sched.getItem('original').activeReservationId, first.reservationId);
    admit(sched, 'conflict', contract);
    const preemption = await sched.requestPreempt({ itemId: 'conflict', ...asWorker('third'), suspendWorkerFn: async () => true });
    assert.deepEqual(preemption.suspendedItems, ['original']);
  });

  test('Required child completion rejects failed, canceled, and missing children', t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    for (const [status, child] of [['failed', 'failed-child'], ['canceled', 'canceled-child']]) {
      admit(sched, child);
      sched.completeItem({ itemId: child, status });
    }
    admit(sched, 'parent', { childIds: ['failed-child', 'canceled-child', 'missing-child'] });
    admit(sched, 'dependent', { dependsOn: ['parent'], priority: 90 });
    assert.throws(() => sched.completeItem({ itemId: 'parent' }), { code: 'execution-not-running' });
    assert.deepEqual(sched.evaluateParentCompletion('parent'), {
      satisfied: false, verifiedCount: 0, total: 3, unsatisfied: [
        { itemId: 'failed-child', status: 'failed' },
        { itemId: 'canceled-child', status: 'canceled' },
        { itemId: 'missing-child', status: 'missing' },
      ],
    });
    const result = sched.dispatchNext(asWorker('first'));
    assert.equal(result.dispatched, null);
    assert.ok(result.skipped.some(item => item.itemId === 'dependent' && item.reason === 'dependencies-unsatisfied'));
  });

  test('Control RPC resolves trusted identities and binds verified review evidence to the assignment and current head', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const admin = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: admin.principal });
    store.upsertMachine({ machineId: 'host', principal: 'host-connector', status: 'online' });
    let closing;
    let closeCount = 0;
    const fixture = forumFixture(t, 'review-thread', 'racing-thread', 'unattributed-thread');
    const artifactRevision = threadId => fixture.getForumStore().getThread(threadId).artifactRevision;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched, ...fixture,
      ...agendaProviders(req => {
        closeCount += 1;
        if (req.sessionId === 'racing-reviewer' && closing) {
          closing.started.resolve();
          return closing.ack.promise;
        }
        return { ok: true, closed: true };
      }),
    });
    const call = (op, params, actor = admin) => api.dispatch({ op, params }, actor);
    const authorId = 'author-session';
    const authorFact = { threadId: 'review-thread', lineageId: 'author-lineage', agentPrincipal: 'author-agent', prHeadSha: head };
    const revise = (sessionId, agendaProvenance, actor = admin, status = 'active') => dispatchStateRpc(store, {
      op: 'sessions.updateStatus', params: { sessionId, agendaProvenance, status,
        ...(['closed', 'failed', 'error'].includes(status) ? { expectedRevision: store.getSession(sessionId).revision } : {}) },
    }, actor);
    for (const [sessionId, owner, lineageId, agentPrincipal] of [
      [authorId, 'reviewer-owner', 'author-lineage', 'author-agent'],
      ['same-lineage', 'other', 'author-lineage', 'other-agent'],
      ['same-principal', 'other', 'other-lineage', 'author-agent'],
      ['reviewer', 'reviewer-owner', 'reviewer-lineage', 'reviewer-agent'],
      ['alternate-reviewer', 'alternate-owner', 'alternate-lineage', 'alternate-agent'],
      ['racing-reviewer', 'race-owner', 'race-lineage', 'race-agent'],
    ]) {
      store.upsertSession({ sessionId, owner, machineId: 'host', metadata: { hostId: 'host', lineageId: 'untrusted' } });
      assert.equal(revise(sessionId, sessionId === authorId ? authorFact : { lineageId, agentPrincipal }).ok, true);
    }
    const forge = revise('same-lineage', { lineageId: 'independent' }, { principal: 'other', machineId: 'host' });
    assert.equal(forge.code, 'forbidden');
    const itemId = 'review';
    const admitReview = params => call('agenda.admit', { itemId, threadId: 'review-thread', excludeAuthor: true, ...params });
    assert.equal((await admitReview({ authorSessionId: authorId })).ok, true);
    const forged = await call('agenda.dispatchNext', {
      availableWorkers: ['same-lineage', 'same-principal', 'missing'].map(workerId => ({ workerId, lineageId: 'made-up', principal: 'anonymous' })),
    });
    assert.equal(forged.result.dispatched, null);
    const result = await call('agenda.dispatchNext', { availableWorkerIds: ['reviewer'] });
    const assignmentId = result.result.dispatched.item.assignmentId;
    const reviewerActor = { principal: 'reviewer-agent', machineId: 'host', allowedMachines: ['host'] };
    const verified = (params, actor = reviewerActor) => call('agenda.complete', {
      itemId, status: 'verified', artifactRevision: artifactRevision('review-thread'), ...params,
    }, actor);
    assert.equal((await verified({})).code, 'review-evidence-required');
    assert.equal((await verified({ assignmentId, reviewerSessionId: 'alternate-reviewer', prHeadSha: head }, {
      principal: 'alternate-agent', machineId: 'host', allowedMachines: ['host'],
    })).code, 'forbidden');
    assert.equal((await verified({ assignmentId: 'stale-id', reviewerSessionId: 'reviewer', prHeadSha: head })).code, 'review-evidence-required');
    const proof = { assignmentId, reviewerSessionId: 'reviewer', prHeadSha: head };
    assert.equal((await verified(proof, admin)).code, 'forbidden');
    assert.equal((await verified(proof, { ...reviewerActor, allowedMachines: ['elsewhere'] })).code, 'forbidden');
    assert.equal((await verified({ ...proof, workerId: 'reviewer', principal: 'reviewer-agent' }, {
      principal: 'reviewer-owner', machineId: 'host',
    })).code, 'forbidden');
    assert.equal((await verified(proof, { principal: 'author-agent', machineId: 'host' })).code, 'forbidden');
    assert.equal(closeCount, 0);
    assert.equal((await verified({ status: 'canceled' })).code, 'forbidden');
    revise('reviewer', { lineageId: 'changed-reviewer-lineage', agentPrincipal: 'reviewer-agent' });
    assert.equal((await verified(proof)).code, 'review-evidence-required');
    revise('reviewer', { lineageId: 'reviewer-lineage', agentPrincipal: 'reviewer-agent' });
    assert.equal((await verified({ ...proof, prHeadSha: nextHead })).code, 'stale-head-sha');
    revise(authorId, { ...authorFact, prHeadSha: nextHead });
    assert.equal((await verified(proof)).code, 'stale-head-sha');
    assert.equal((await verified({ ...proof, prHeadSha: nextHead })).code, 'stale-head-sha');
    revise(authorId, { ...authorFact, prHeadSha: null });
    assert.equal((await verified(proof)).code, 'missing-provenance');
    assert.equal(sched.getItem(itemId).status, 'running');
    revise(authorId, authorFact);
    assert.deepEqual((await verified(proof)).result.item.reviewEvidence, proof);
    assert.equal(store.getSession('reviewer').status, 'closed');
    revise(authorId, { ...authorFact, prHeadSha: nextHead });
    const retry = await verified(proof);
    assert.equal(retry.result.deduplicated, true);
    assert.deepEqual(retry.result.item.reviewEvidence, proof);
    assert.equal((await verified({ ...proof, prHeadSha: nextHead })).code, 'review-evidence-required');
    assert.equal((await verified(proof, admin)).code, 'forbidden');
    assert.equal(closeCount, 1);

    revise(authorId, { ...authorFact, threadId: 'racing-thread', prHeadSha: nextHead });
    assert.equal((await admitReview({ itemId: 'racing-review', threadId: 'racing-thread', authorSessionId: authorId })).ok, true);
    const race = await call('agenda.dispatchNext', { availableWorkerIds: ['racing-reviewer'] });
    closing = { started: Promise.withResolvers(), ack: Promise.withResolvers() };
    const completion = call('agenda.complete', {
      itemId: 'racing-review', assignmentId: race.result.dispatched.item.assignmentId,
      reviewerSessionId: 'racing-reviewer', prHeadSha: nextHead, artifactRevision: artifactRevision('racing-thread'),
    }, { principal: 'race-agent', machineId: 'host', allowedMachines: ['host'] });
    await closing.started.promise;
    assert.equal(revise('racing-reviewer', { lineageId: 'author-lineage', agentPrincipal: 'race-agent' }).ok, true);
    closing.ack.resolve({ ok: true, closed: true });
    assert.equal((await completion).code, 'review-evidence-required');
    assert.equal(sched.getItem('racing-review').status, 'running');
    assert.equal(sched.getItem('racing-review').activeReservationId, race.result.dispatched.reservationId);
    assert.equal(store.getSession('racing-reviewer').status, 'closed');
    const closesBeforeRetry = closeCount;
    revise('racing-reviewer', { lineageId: 'race-lineage', agentPrincipal: 'race-agent' }, admin, 'closed');
    const retried = await call('agenda.complete', {
      itemId: 'racing-review', assignmentId: race.result.dispatched.item.assignmentId,
      reviewerSessionId: 'racing-reviewer', prHeadSha: nextHead, artifactRevision: artifactRevision('racing-thread'),
    }, { principal: 'race-agent', machineId: 'host', allowedMachines: ['host'] });
    assert.equal(retried.result.item.status, 'verified');
    assert.equal(closeCount, closesBeforeRetry);

    const noProof = 'no-author';
    assert.equal((await admitReview({ itemId: noProof, threadId: 'unattributed-thread', authorProvenance: author })).ok, true);
    await call('agenda.dispatchNext', { availableWorkerIds: ['reviewer'] });
    assert.equal(sched.getItem(noProof).status, 'paused-missing-provenance');
    assert.equal((await call('agenda.complete', { itemId: noProof, ...proof }, reviewerActor)).code, 'forbidden');
  });

  test('Refreshing Agenda provenance preserves future fields and clears stale authority', t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: 'operator' });
    const status = fields => store.updateSessionStatus('worker', { status: 'active', ...fields }).agendaProvenance;
    const future = { policy: { tags: ['trusted'], schema: 'v-next' }, anotherFact: true };
    status({ agendaProvenance: { lineageId: 'old', threadId: 'old-thread', prHeadSha: head, ...future } });
    assert.deepEqual(status({ agendaProvenance: { lineageId: 'fresh', prHeadSha: nextHead } }), {
      ...future, lineageId: 'fresh', prHeadSha: nextHead,
    });
    assert.deepEqual(status({ agendaProvenance: null }), future);
    assert.deepEqual(status({}), future);
  });

  test('[os-boundary] Agenda persists dispatch intent before binding and reconciles an interrupted resume binding after reopen', async t => {
    const store = createGatewayStateStore();
    let sched;
    t.after(() => { sched?.close(); store.close(); });
    const dbPath = join(scratch(t), 'agenda.sqlite');
    sched = openAgendaScheduler(dbPath);
    const fixture = forumFixture(t, 'thread');
    const forum = fixture.getForumStore();
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', provider: 'ahp', machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    const hostOps = [];
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched, ...fixture,
      ...agendaProviders(req => {
        hostOps.push(req.op);
        return { ok: true, suspended: true, resumed: true, sessionId: req.sessionId };
      }),
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const next = () => call('agenda.dispatchNext', { availableWorkerIds: ['worker'], idempotencyKey: 'same-dispatch' });
    assert.equal((await call('agenda.admit', { itemId: 'work', threadId: 'thread', requiredVenueLocks: ['shared'] })).ok, true);
    const interruptCommit = async (run, commit) => {
      let commits = 0;
      const exec = DatabaseSync.prototype.exec;
      DatabaseSync.prototype.exec = function(sql) {
        if (sql === 'COMMIT' && this.prepare("SELECT 1 FROM sqlite_master WHERE name = 'agenda_items'").get() && ++commits === commit) {
          throw new Error('Agenda commit interrupted');
        }
        return exec.call(this, sql);
      };
      try { assert.match((await run()).message, /Agenda commit interrupted/u); } finally { DatabaseSync.prototype.exec = exec; }
    };
    await interruptCommit(next, 1);
    assert.equal(store.getSession('worker').agendaAssignmentId, undefined);
    assert.equal(forum.getThread('thread').activeSessionId, null);
    assert.equal(sched.getItem('work').status, 'queued');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 0);
    await interruptCommit(next, 2);
    const pending = sched.getItem('work');
    assert.equal(pending.bindingPending, true);
    assert.equal(pending.assignmentId, store.getSession('worker').agendaAssignmentId);
    assert.equal(forum.getThread('thread').activeSessionId, 'worker');
    const retried = (await next()).result.dispatched;
    assert.equal(retried.item.assignmentId, pending.assignmentId);
    assert.equal(retried.item.bindingPending, false);
    assert.deepEqual((await next()).result.dispatched, retried);
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 1);
    const args = { sessionId: 'worker', agendaAction: true };
    assert.equal((await call('sessions.stop', args)).ok, true);
    await interruptCommit(() => call('sessions.resume', args), 2);
    const continuation = sched.getItem('work');
    assert.equal(continuation.bindingPending, true);
    assert.equal(continuation.resumePending, true);
    assert.equal(continuation.assignmentId, store.getSession('worker').agendaAssignmentId);
    assert.deepEqual(hostOps, ['session.suspend']);
    sched.close();
    sched = openAgendaScheduler(dbPath, { captureWriterFence: store.captureWriterFence });
    assert.deepEqual(await sched.reconcilePendingTransitions(api.suspendOrphanedAgendaWorker, api.bindAgendaWorker), ['work']);
    assert.equal((await call('sessions.resume', args)).ok, true);
    assert.equal(sched.getItem('work').activeReservationId, pending.activeReservationId);
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 1);
    assert.deepEqual(hostOps, ['session.suspend', 'session.suspend', 'session.resume']);
  });

  test('Agenda completion retries the exact Forum receipt after an Agenda commit failure', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    const fixture = forumFixture(t, 'thread');
    const forum = fixture.getForumStore();
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', owner: actor.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    let closes = 0;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched, ...fixture,
      ...agendaProviders(() => { closes++; return { ok: true, closed: true }; }),
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    assert.equal((await call('agenda.admit', { itemId: 'work', threadId: 'thread', requiredVenueLocks: ['shared'] })).ok, true);
    assert.equal((await call('agenda.dispatchNext', { availableWorkerIds: ['worker'] })).ok, true);
    const original = forum.getThread('thread');
    const evidence = resultFor(sched, 'work', { artifactRevision: original.artifactRevision, outcome: 'confirmed', actualCostUsd: 0 });
    const exec = DatabaseSync.prototype.exec;
    DatabaseSync.prototype.exec = function(sql) {
      if (sql === 'COMMIT' && this.prepare("SELECT 1 FROM sqlite_master WHERE name = 'agenda_items'").get()
        && store.getSession('worker').status === 'closed' && forum.getThread('thread').executionStatus === 'verified') {
        throw new Error('Agenda commit interrupted');
      }
      return exec.call(this, sql);
    };
    try {
      assert.match((await call('agenda.complete', evidence)).message, /commit interrupted/u);
    } finally {
      DatabaseSync.prototype.exec = exec;
    }
    assert.equal(forum.getThread('thread').executionStatus, 'verified');
    assert.equal(sched.getItem('work').status, 'running');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 1);
    const next = forum.admitExecutionContract({ threadId: 'thread' });
    assert.equal((await call('agenda.complete', { ...evidence, artifactRevision: evidence.artifactRevision + 1 })).code, 'stale-revision');
    assert.equal((await call('agenda.complete', evidence)).result.item.status, 'verified');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 0);
    assert.equal(closes, 1);
    assert.deepEqual(forum.getThread('thread'), next);
  });

  test('Agenda completion confirms Venue detach and Host retirement before dispatching a fresh worker', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    for (const sessionId of ['used', 'fresh']) {
      store.upsertSession({ sessionId, machineId: 'host', owner: actor.principal, metadata: { hostId: 'host' } });
    }
    store.upsertVenue({ venueId: 'venue', machineId: 'host', kind: 'dynamic', prefix: 'agenda_venue', owner: actor.principal });
    store.attachVenue({ sessionId: 'used', hostId: 'host', venueId: 'venue', prefix: 'recovery_prefix', owner: actor.principal, runtimeConfirmed: true });
    const operations = [];
    let confirmed = false;
    let dirtyDuringDetach = true;
    let dirtyDuringClose = false;
    const updateClaim = dirtyState => store.upsertClaim({
      sessionId: 'used', resourceId: 'worktree', venueId: 'venue', machineId: 'host', owner: actor.principal, dirtyState,
    });
    updateClaim('clean');
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...agendaProviders(req => {
        operations.push(req.op);
        if (req.op === 'venue.detach' && dirtyDuringDetach) updateClaim('dirty');
        if (req.op === 'session.close' && dirtyDuringClose) updateClaim('dirty');
        if (req.op === 'session.resume') {
          assert.equal(req.recoverPendingClose, true);
          return { ok: true, resumed: true };
        }
        return req.op === 'session.close' ? { ok: confirmed, closed: confirmed } : { ok: true };
      }),
    });
    const call = (op, params) => api.dispatch({ op, params }, actor);
    const next = (...availableWorkerIds) => call('agenda.dispatchNext', { availableWorkerIds });
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'done', contract);
    await next('used');
    admit(sched, 'unrelated', contract);
    const evidence = resultFor(sched, 'done');
    assert.equal((await call('agenda.complete', evidence)).code, 'requires-settlement');
    assert.deepEqual(operations, ['venue.detach']);
    assert.equal(store.getSession('used').status, 'active');
    updateClaim('clean');
    assert.equal((await call('agenda.complete', evidence)).code, 'host-close-failed');
    assert.deepEqual(operations, ['venue.detach', 'session.close']);
    assert.equal(sched.getItem('done').status, 'running');
    assert.equal((await next('fresh')).result.dispatched, null);
    confirmed = true;
    dirtyDuringClose = true;
    assert.equal((await call('agenda.complete', evidence)).code, 'requires-settlement');
    assert.equal(sched.getItem('done').status, 'running');
    assert.equal(store.getSession('used').status, 'suspended');
    store.updateSessionStatus('used', { status: 'suspended', metadata: { hostClosePending: true } });
    assert.equal((await call('sessions.resume', { sessionId: 'used' })).code, 'agenda-continuation-required');
    const recovery = (await call('sessions.resume', { sessionId: 'used', recoverForSettlement: true })).result;
    assert.equal(recovery.session.status, 'active');
    assert.equal(recovery.session.metadata.hostClosePending, false);
    assert.deepEqual(recovery.attachments.map(att => [att.venueId, att.prefix, att.status]), [['venue', 'recovery_prefix', 'attached']]);
    dirtyDuringClose = false;
    dirtyDuringDetach = false;
    updateClaim('clean');
    assert.equal((await call('agenda.complete', evidence)).result.item.status, 'verified');
    assert.equal(store.getSession('used').status, 'closed');
    assert.equal((await next('used')).result.dispatched, null);
    assert.equal((await next('used', 'fresh')).result.dispatched.worker.workerId, 'fresh');
  });

  test('Control Preempt fails closed when the Host refuses, is absent, or its worker session is missing', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const admin = { principal: 'operator', roles: ['admin'] };
    let hostAvailable = true;
    let hostReply = { ok: false, message: 'suspend failed' };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: admin.principal });
    store.upsertSession({ sessionId: 'first', owner: admin.principal, machineId: 'host', metadata: { hostId: 'host' } });
    store.upsertSession({ sessionId: 'second', owner: admin.principal, machineId: 'host', metadata: { hostId: 'host' } });
    store.upsertSession({ sessionId: 'third', owner: admin.principal, machineId: 'host', metadata: { hostId: 'host' } });
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      listLiveProviders: () => hostAvailable ? [{ service: 'ahp-host', role: 'provider', machineId: 'host' }] : [],
      openHubStream: async () => {
        let onData;
        return { ok: true, stream: {
          onData: handler => { onData = handler; },
          onClose() {},
          end() {},
          write: chunk => {
            assert.ok(['session.suspend', 'session.close'].includes(JSON.parse(chunk).op));
            onData(Buffer.from(`${JSON.stringify(hostReply)}\n`));
          },
        } };
      },
    });
    const contract = { requiredVenueLocks: ['shared'] };
    const preempt = (itemId, workerId = 'second') => api.dispatch({ op: 'agenda.preempt', params: { itemId, availableWorkerIds: [workerId] } }, admin);
    admit(sched, 'original', contract);
    sched.dispatchNext(asWorker('first'));
    admit(sched, 'target', contract);
    assert.equal((await preempt('target')).code, 'host-suspend-failed');
    const cancel = () => api.dispatch({
      op: 'agenda.complete', params: { itemId: 'original', status: 'canceled', operatorOverride: true },
    }, admin);
    assert.equal((await cancel()).code, 'host-suspend-failed');
    hostAvailable = false;
    assert.equal((await preempt('target')).result.preempted, false);
    assert.equal(sched.getItem('original').status, 'running');
    assert.equal(sched.dispatchNext(asWorker('second')).dispatched, null);
    hostAvailable = true;
    hostReply = { ok: true, suspended: true };
    const updateClaim = dirtyState => store.upsertClaim({
      sessionId: 'first', resourceId: 'worktree', machineId: 'host', owner: admin.principal, dirtyState,
    });
    updateClaim('dirty');
    assert.equal((await cancel()).code, 'requires-settlement');
    assert.equal(store.getSession('first').status, 'suspended');
    assert.equal(sched.getItem('original').status, 'running');
    assert.equal(sched.dispatchNext(asWorker('third')).dispatched, null);
    updateClaim('clean');
    assert.equal((await preempt('target')).result.preempted, true);
    sched.completeItem(resultFor(sched, 'target'));
    sched.completeItem(resultFor(sched, 'original', { status: 'parked' }));
    admit(sched, 'missing', contract);
    sched.dispatchNext(asWorker('missing-session'));
    admit(sched, 'new-target', contract);
    assert.equal((await preempt('new-target', 'third')).code, 'not-found');
    assert.equal(sched.getItem('missing').status, 'running');
  });

  test('Control rejects workers beyond an admin token’s machine scope before taking locks or reserving funds', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const api = createControlPlane({ stateStore: store, listLiveProviders: () => [], getAgendaScheduler: () => sched, ...forumFixture(t, 'invalid') });
    const actor = { principal: 'operator', roles: ['admin'], allowedMachines: ['local-host'] };
    store.upsertSession({ sessionId: 'other-worker', machineId: 'other-host', owner: actor.principal });
    for (const field of ['dependsOn', 'childIds', 'requiredVenueLocks']) {
      const invalid = await api.dispatch({ op: 'agenda.admit', params: { itemId: 'invalid', threadId: 'invalid', [field]: 'not-a-list' } }, actor);
      assert.equal(invalid.code, 'invalid-input');
    }
    admit(sched, 'restricted');
    for (const op of ['agenda.dispatchNext', 'agenda.preempt']) {
      const reply = await api.dispatch({
        op, params: { itemId: 'restricted', availableWorkerIds: ['other-worker'] },
      }, actor);
      assert.equal(reply.code, 'forbidden');
    }
    assert.equal(sched.getItem('restricted').status, 'queued');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 0);
  });

  test('Preemption holds spend before calling the Host and releases unused holds on refusal', async t => {
    const sched = openAgendaScheduler(':memory:', { fleetBudgetUsd: 8, operatorHeadroomUsd: 0 });
    t.after(() => sched.close());
    admit(sched, 'victim', { requiredVenueLocks: ['shared'], estimatedCostUsd: 2 });
    sched.dispatchNext(asWorker('first'));
    admit(sched, 'target', { requiredVenueLocks: ['shared'], estimatedCostUsd: 6 });
    admit(sched, 'other', { estimatedCostUsd: 2 });
    const host = Promise.withResolvers();
    const preempt = suspendWorkerFn => sched.requestPreempt({ itemId: 'target', ...asWorker('second'), suspendWorkerFn });
    const pending = preempt(() => host.promise);
    assert.equal(sched.getAccountedSpendUsd('threadLineage', 'target'), 6);
    assert.equal(sched.dispatchNext(asWorker('third')).dispatched, null);
    host.resolve(false);
    await assert.rejects(pending, { code: 'suspend-unconfirmed' });
    assert.equal(sched.getAccountedSpendUsd('threadLineage', 'target'), 0);
    const successful = await preempt(async () => {
      assert.equal(sched.dispatchNext(asWorker('third')).dispatched, null);
      return true;
    });
    assert.equal(successful.dispatched.item.itemId, 'target');
    assert.equal(sched.getAccountedSpendUsd('fleet', 'global'), 8);
  });

  test('Preemption holds and suspended continuations recheck current caps without charging twice', async t => {
    const sched = openAgendaScheduler(':memory:', { fleetBudgetUsd: 9, operatorHeadroomUsd: 0 });
    t.after(() => sched.close());
    admit(sched, 'first', { requiredVenueLocks: ['shared'], estimatedCostUsd: 2, lineageId: 'first-lineage' });
    const first = sched.dispatchNext(asWorker('worker-1')).dispatched;
    admit(sched, 'second', { requiredVenueLocks: ['shared'], estimatedCostUsd: 6, lineageId: 'second-lineage' });
    const host = Promise.withResolvers();
    const pending = sched.requestPreempt({
      itemId: 'second', ...asWorker('worker-2'), suspendWorkerFn: () => host.promise,
    });
    sched.setBudgetCap({ scopeKind: 'threadLineage', scopeId: 'second-lineage', hardLimitUsd: 5 });
    host.resolve(true);
    const refused = await pending;
    assert.equal(refused.blocker, 'budget');
    assert.equal(sched.getItem('second').status, 'blocked-on-budget');
    assert.equal(sched.getAccountedSpendUsd('threadLineage', 'second-lineage'), 0);
    assert.equal(sched.getItem('first').status, 'suspended');
    let resumes = 0;
    const options = { ...asWorker('worker-1'), resumeWorkerFn: async () => { resumes += 1; return true; } };
    sched.setBudgetCap({ scopeKind: 'threadLineage', scopeId: 'first-lineage', hardLimitUsd: 1 });
    const blockedResume = await sched.dispatchNext(options);
    assert.equal(blockedResume.dispatched, null);
    assert.equal(resumes, 0);
    sched.setBudgetCap({ scopeKind: 'threadLineage', scopeId: 'first-lineage', hardLimitUsd: 2 });
    const resumed = await sched.dispatchNext(options);
    assert.equal(resumed.dispatched.reservationId, first.reservationId);
    assert.equal(resumes, 1);
    assert.equal(sched.getAccountedSpendUsd('threadLineage', 'first-lineage'), 2);
  });

  test('[os-boundary] An expired writer cannot dispatch, settle or release locks after an in-flight Host call', async t => {
    let first;
    let second;
    let oldHub;
    let newHub;
    t.after(async () => {
      await oldHub?.close();
      await newHub?.close();
      first?.close();
      second?.close();
    });
    const statePath = join(scratch(t), 'state.json');
    let clock = Date.now();
    const config = { statePath, lockTtlMs: 9000, lockNowMs: () => clock };
    first = createGatewayStateStore(config);
    const verifyAuth = () => null;
    oldHub = createGatewayHub({ stateStore: first, verifyAuth });
    const old = oldHub.agendaScheduler;
    admit(old, 'victim', { requiredVenueLocks: ['exclusive'], estimatedCostUsd: 3 });
    old.dispatchNext(asWorker('first'));
    admit(old, 'target', { requiredVenueLocks: ['exclusive'], estimatedCostUsd: 7 });
    const host = Promise.withResolvers();
    const pending = old.requestPreempt({
      itemId: 'target', ...asWorker('second'), suspendWorkerFn: () => host.promise,
    });
    clock += 9001;
    assert.equal(first.standby, false);
    assert.throws(() => old.dispatchNext(asWorker('third')), { code: 'concurrent-writer' });
    assert.throws(() => old.completeItem(resultFor(old, 'victim')), { code: 'concurrent-writer' });
    assert.throws(() => old.setBudgetCap({ scopeKind: 'fleet', hardLimitUsd: 5 }), { code: 'concurrent-writer' });

    second = createGatewayStateStore(config);
    newHub = createGatewayHub({ stateStore: second, verifyAuth });
    const successor = newHub.agendaScheduler;
    assert.equal(successor.dispatchNext(asWorker('second')).dispatched, null);
    assert.equal(successor.getAccountedSpendUsd('threadLineage', 'target'), 0);
    host.resolve(true);
    await assert.rejects(pending, { code: 'concurrent-writer' });
    assert.equal(successor.getItem('victim').status, 'running');
    assert.equal(successor.dispatchNext(asWorker('second')).dispatched, null);
  });

  test('Interrupting an execution waits for isolation; stale completions cannot settle a resumed assignment', async t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    const contract = { requiredVenueLocks: ['shared'], estimatedCostUsd: 2 };
    admit(sched, 'work', contract);
    sched.dispatchNext(asWorker('first'));
    const stale = resultFor(sched, 'work');
    admit(sched, 'replacement', contract);
    await sched.requestPreempt({ itemId: 'replacement', ...asWorker('second'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'replacement'));
    await sched.dispatchNext({ ...asWorker('first'), resumeWorkerFn: async () => true });
    for (const status of ['verified', 'failed', 'canceled', 'superseded', 'parked']) {
      assert.throws(() => sched.completeItem({ ...stale, status }), { code: 'stale-assignment' });
    }
    assert.throws(() => sched.completeItem({ itemId: 'work' }), { code: 'stale-assignment' });
    assert.throws(() => sched.completeItem(resultFor(sched, 'work', { workerId: 'second' })), { code: 'stale-assignment' });
    admit(sched, 'contender', contract);
    for (const status of ['canceled', 'superseded', 'parked']) {
      await assert.rejects(sched.completeItem(resultFor(sched, 'work', { status, suspendWorkerFn: async () => false })), { code: 'suspend-unconfirmed' });
      assert.equal(sched.dispatchNext(asWorker('second')).dispatched, null);
    }
    const stopped = Promise.withResolvers();
    const parking = sched.completeItem({ itemId: 'work', status: 'parked', operatorOverride: true, suspendWorkerFn: () => stopped.promise });
    assert.equal(sched.dispatchNext(asWorker('second')).dispatched, null);
    stopped.resolve(true);
    assert.equal((await parking).item.status, 'parked');
    assert.equal(sched.dispatchNext(asWorker('third')).dispatched.item.itemId, 'contender');
  });

  test('Agenda treats a pending Venue attachment as an unconfirmed continuation', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    store.upsertSession({ sessionId: 'first', owner: actor.principal, machineId: 'host', metadata: { hostId: 'host' } });
    store.upsertVenue({ venueId: 'worktree', machineId: 'host', kind: 'dynamic', prefix: 'worktree_venue', owner: actor.principal });
    let venueAvailable = false;
    let attached = false;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      listLiveProviders: ({ service }) => service === 'ahp-host' || venueAvailable ? [{ service, role: 'provider', machineId: 'host' }] : [],
      openHubStream: async () => {
        let onData;
        return { ok: true, stream: {
          onData: handler => { onData = handler; },
          onClose() {},
          end() {},
          write: chunk => {
            const { op } = JSON.parse(chunk);
            if (op === 'venue.attach') attached = true;
            onData(Buffer.from(`${JSON.stringify({ ok: true, suspended: op === 'session.suspend' })}\n`));
          },
        } };
      },
    });
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'original', contract);
    const assignment = sched.dispatchNext(asWorker('first')).dispatched;
    admit(sched, 'replacement', contract);
    await sched.requestPreempt({ itemId: 'replacement', ...asWorker('second'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'replacement'));
    store.updateSessionStatus('first', { status: 'suspended', metadata: { suspendedVenueIds: ['worktree'] } });
    const resume = () => api.dispatch({ op: 'agenda.dispatchNext', params: { availableWorkerIds: ['first'] } }, actor);
    assert.equal((await resume()).code, 'resume-unconfirmed');
    assert.equal(sched.getItem('original').status, 'suspended');
    assert.equal(attached, false);
    venueAvailable = true;
    const confirmed = await resume();
    assert.equal(confirmed.result.dispatched.reservationId, assignment.reservationId);
    assert.equal(confirmed.result.dispatched.item.resumePending, false);
    assert.equal(attached, true);
  });

  test('Public session resume cannot bypass an Agenda continuation or forge settlement recovery', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:', { maxPoolWorkers: 1 });
    t.after(() => { sched.close(); store.close(); });
    const admin = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: admin.principal });
    store.upsertSession({ sessionId: 'worker', machineId: 'host', owner: admin.principal, metadata: { hostId: 'host' } });
    let resumeCalls = 0;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...agendaProviders(({ op }) => {
        assert.equal(op, 'session.resume');
        resumeCalls += 1;
        return { ok: true, resumed: true };
      }),
    });
    const call = (op, params) => api.dispatch({ op, params }, admin);
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'preempted', contract);
    const original = sched.dispatchNext(asWorker('worker')).dispatched;
    admit(sched, 'replacement', contract);
    await sched.requestPreempt({ itemId: 'replacement', ...asWorker('spare'), suspendWorkerFn: async () => true });
    assert.equal(dispatchStateRpc(store, { op: 'sessions.updateStatus', params: {
      sessionId: 'worker', status: 'suspended', retirementNeedsSettlement: true,
      metadata: { retirementNeedsSettlement: true },
    } }, admin).ok, true);
    assert.equal(store.getSession('worker').retirementNeedsSettlement, undefined);
    store.upsertClaim({ sessionId: 'worker', resourceId: 'worktree', dirtyState: 'dirty' });
    for (const params of [{}, { recoverForSettlement: true }, { targetHostId: 'other-host', reattachVenues: false }]) {
      assert.equal((await call('sessions.resume', { sessionId: 'worker', ...params })).code, 'agenda-continuation-required');
    }
    assert.equal((await call('agenda.dispatchNext', { availableWorkerIds: ['worker'] })).result.reason, 'pool-concurrency-full');
    assert.equal(resumeCalls, 0);
    sched.completeItem(resultFor(sched, 'replacement'));
    assert.equal((await call('sessions.resume', { sessionId: 'worker' })).code, 'agenda-continuation-required');
    const continued = (await call('agenda.dispatchNext', { availableWorkerIds: ['worker'] })).result.dispatched;
    assert.equal(continued.item.resumePending, false);
    assert.equal(continued.reservationId, original.reservationId);
    assert.equal(resumeCalls, 1);
  });

  test('Review continuation rechecks trusted author and reviewer after Host resume', async t => {
    const store = createGatewayStateStore();
    const sched = openAgendaScheduler(':memory:');
    t.after(() => { sched.close(); store.close(); });
    const actor = { principal: 'operator', roles: ['admin'] };
    store.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: actor.principal });
    for (const sessionId of ['author', 'reviewer']) {
      store.upsertSession({ sessionId, owner: actor.principal, machineId: 'host', metadata: { hostId: 'host' } });
    }
    const authorFact = { threadId: 'review', lineageId: 'author-lineage', prHeadSha: head };
    const authorRevision = fact => store.updateSessionStatus('author', { status: 'active', agendaProvenance: fact });
    const reviewerFact = lineageId => ({ lineageId, agentPrincipal: 'reviewer-agent' });
    const reviewerRevision = lineageId => store.updateSessionStatus('reviewer', { status: 'suspended', agendaProvenance: reviewerFact(lineageId) });
    authorRevision(authorFact);
    store.updateSessionStatus('reviewer', { status: 'active', agendaProvenance: reviewerFact('reviewer-lineage') });
    let duringResume = () => {};
    let stops = 0;
    const api = createControlPlane({
      stateStore: store, getAgendaScheduler: () => sched,
      ...forumFixture(t, 'review'),
      ...agendaProviders(req => {
        if (req.op === 'session.resume') {
          duringResume();
          return { ok: true, resumed: true };
        }
        assert.equal(req.op, 'session.suspend');
        stops += 1;
        return { ok: true, suspended: true };
      }),
    });

    const call = (op, params) => api.dispatch({ op, params }, actor);
    const next = idempotencyKey => call('agenda.dispatchNext', { availableWorkerIds: ['reviewer'], idempotencyKey });
    const contract = { requiredVenueLocks: ['shared'] };
    assert.equal((await call('agenda.admit', { itemId: 'review', threadId: 'review', excludeAuthor: true, authorSessionId: 'author', ...contract })).ok, true);
    const original = (await next('first')).result.dispatched;
    admit(sched, 'preempting', contract);
    await sched.requestPreempt({ itemId: 'preempting', ...asWorker('spare'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'preempting'));
    reviewerRevision('reviewer-lineage');

    duringResume = () => reviewerRevision('author-lineage');
    assert.equal((await next('reviewer-drift')).code, 'reviewer-identity-changed');
    assert.equal(sched.getItem('review').status, 'suspended');
    assert.equal((await next('reviewer-drift')).code, 'reviewer-identity-changed');
    reviewerRevision('reviewer-lineage');
    duringResume = () => authorRevision({ ...authorFact, prHeadSha: nextHead });
    assert.equal((await next('author-drift')).code, 'author-provenance-changed');
    assert.equal(stops, 2);
    assert.equal(sched.getItem('review').activeReservationId, original.reservationId);
    authorRevision(authorFact);
    duringResume = () => {};
    assert.equal((await next('confirmed')).result.dispatched.item.resumePending, false);
  });

  test('A continuation is suspended if provider health or quota pressure changes while the Host resumes', async t => {
    const sched = openAgendaScheduler(':memory:');
    t.after(() => sched.close());
    const contract = { requiredVenueLocks: ['shared'] };
    admit(sched, 'work', contract);
    const original = sched.dispatchNext(asWorker('first')).dispatched;
    admit(sched, 'preempting', contract);
    await sched.requestPreempt({ itemId: 'preempting', ...asWorker('spare'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'preempting'));
    let suspends = 0;
    const options = { ...asWorker('first'), suspendWorkerFn: async () => { suspends += 1; return true; } };
    await assert.rejects(sched.dispatchNext({
      ...options, resumeWorkerFn: async () => { sched.reportProviderHealth({ healthy: false }); return true; },
    }), { code: 'provider-circuit-open' });
    assert.equal(sched.getItem('work').status, 'suspended');
    sched.reportProviderHealth({ healthy: true });
    await assert.rejects(sched.dispatchNext({
      ...options, resumeWorkerFn: async () => { sched.setQuotaPressure('critical'); return true; },
    }), { code: 'quota-pressure' });
    assert.equal(sched.getItem('work').status, 'suspended');
    assert.equal(sched.getItem('work').activeReservationId, original.reservationId);
    assert.equal(suspends, 2);
  });

  test('A Forum continuation keeps its reservation but suspends when a prerequisite is readmitted during Host resume', async t => {
    const sched = openAgendaScheduler(':memory:');
    const forum = forumFixture(t, 'prerequisite', 'dependent').getForumStore();
    t.after(() => sched.close());
    const prior = forum.getThread('prerequisite');
    forum.recordDeliverableVerification({
      threadId: prior.threadId, executionRevision: prior.executionRevision, artifactRevision: prior.artifactRevision, openCustodyCount: 0,
    });
    const contract = forum.admitExecutionContract({ threadId: 'dependent', dependsOn: ['prerequisite'] });
    sched.admitAgendaItem({
      itemId: 'work', threadId: 'dependent', executionRevision: contract.executionRevision,
      dependsOn: contract.contract.dependsOn, requiredVenueLocks: ['shared'],
    });
    const options = { ...asWorker('worker'), resolveThread: forum.getThread };
    const original = sched.dispatchNext(options).dispatched;
    await sched.pauseWorker('worker', async () => true);
    let suspends = 0;
    await assert.rejects(sched.resumeWorker('worker', {
      ...options,
      resumeWorkerFn: async () => { forum.admitExecutionContract({ threadId: 'prerequisite' }); return true; },
      suspendWorkerFn: async () => { suspends++; return true; },
    }), { code: 'dependencies-unsatisfied' });
    assert.equal(suspends, 1);
    assert.equal(sched.getItem('work').status, 'suspended');
    assert.equal(sched.getItem('work').activeReservationId, original.reservationId);
  });

  test('Model routing and dispatch share the current Forum execution budget, including routing before Agenda admission', async t => {
    const sched = openAgendaScheduler(':memory:');
    const forum = forumFixture(t, 'thread').getForumStore();
    t.after(() => sched.close());
    const options = { threadId: 'thread', resolveThread: forum.getThread };
    let calls = 0;
    const invoke = () => { calls++; return { ok: true }; };
    forum.admitExecutionContract({ threadId: 'thread', budgetUsd: 0 });
    await assert.rejects(sched.runRoutingInference(invoke, options), {
      code: 'blocked-on-budget', detail: { allowed: false, blockedScope: 'forumExecution', reason: 'Forum execution budget cap exceeded' },
    });
    assert.equal(calls, 0);
    const current = forum.admitExecutionContract({ threadId: 'thread', budgetUsd: 2 });
    await sched.runRoutingInference(invoke, options);
    sched.admitAgendaItem({
      threadId: current.threadId, itemId: 'expensive', executionRevision: current.executionRevision, contractBudgetUsd: 2, estimatedCostUsd: 2,
    });
    assert.equal(sched.dispatchNext({ ...asWorker('worker'), resolveThread: forum.getThread }).skipped[0].blockedScope, 'forumExecution');
    sched.admitAgendaItem({ itemId: 'fits', threadId: 'thread', executionRevision: current.executionRevision, contractBudgetUsd: 2 });
    assert.equal(sched.dispatchNext({ ...asWorker('worker'), resolveThread: forum.getThread }).dispatched.item.itemId, 'fits');
    await assert.rejects(sched.runRoutingInference(invoke, options), { code: 'blocked-on-budget' });
    assert.equal(calls, 1);
    const next = forum.admitExecutionContract({ threadId: 'thread', budgetUsd: 1 });
    assert.ok(next.executionRevision > current.executionRevision);
    await sched.runRoutingInference(invoke, options);
    assert.equal(calls, 2);
  });

  for (const preempt of [false, true]) {
    test(`[os-boundary] A successor reconciles an orphaned ${preempt ? 'preemption' : 'rollout pause'} without losing its reason`, async t => {
      let store;
      let current;
      t.after(() => { current?.close(); store?.close(); });
      const path = join(scratch(t), 'agenda.sqlite');
      let oldWriter = true;
      const assertWriter = () => { if (!oldWriter) throw new StateStoreError('concurrent-writer', 'Writer lease expired'); };
      const fence = { id: 'old-writer', assert: assertWriter, run: fn => { assertWriter(); return fn(); } };
      const old = openAgendaScheduler(path, { captureWriterFence: () => fence });
      const contract = { requiredVenueLocks: ['shared'] };
      const reason = preempt ? 'preempted-by:target' : 'upgrade-pause';
      let original;
      try {
        admit(old, 'work', contract);
        original = old.dispatchNext(asWorker('first')).dispatched;
        admit(old, 'target', contract);
        const hostSuspended = worker => {
          assert.equal(worker.reason, reason);
          assert.equal(old.getItem('work').suspendPending, true);
          oldWriter = false;
          return true;
        };
        const pending = preempt
          ? old.requestPreempt({ itemId: 'target', ...asWorker('second'), suspendWorkerFn: hostSuspended })
          : old.pauseWorker('first', hostSuspended, { rollout: true });
        await assert.rejects(pending, { code: 'concurrent-writer' });
      } finally {
        old.close();
      }
      store = createGatewayStateStore();
      store.upsertHost({ hostId: 'host', machineId: 'host', owner: 'operator' });
      store.upsertSession({ sessionId: 'first', machineId: 'host', owner: 'operator', provider: 'ahp', metadata: { hostId: 'host' } });
      store.updateSessionStatus('first', { status: 'suspended', agendaAssignmentId: original.item.assignmentId });
      current = openAgendaScheduler(path, { captureWriterFence: store.captureWriterFence });
      const api = createControlPlane({
        stateStore: store, getAgendaScheduler: () => current,
        ...agendaProviders(req => {
          assert.equal(req.op, 'session.suspend');
          assert.equal(req.sessionId, 'first');
          return { ok: true, suspended: true, sessionId: req.sessionId };
        }),
      });
      assert.equal(current.getWorkerAssignment('first').transitioning, true);
      assert.equal(current.dispatchNext(asWorker('second')).dispatched, null);
      assert.deepEqual(await current.reconcilePendingTransitions(async () => false), []);
      assert.equal(current.getItem('work').suspendPending, true);
      assert.deepEqual(await current.reconcilePendingTransitions(api.suspendOrphanedAgendaWorker), ['work']);
      assert.deepEqual(await current.reconcilePendingTransitions(async () => assert.fail('Already reconciled')), []);
      const suspended = current.getItem('work');
      assert.equal(suspended.status, 'suspended');
      assert.equal(suspended.suspendPending, false);
      assert.equal(suspended.suspendReason, reason);
      assert.equal(suspended.rolloutPaused === true, !preempt);
      assert.equal(store.getSession('first').metadata?.pauseKind === 'upgrade', !preempt);
      assert.equal(suspended.activeReservationId, original.reservationId);
      assert.equal(current.getAccountedSpendUsd('fleet', 'global'), 1);
      assert.equal(current.getItem('target').workerId, null);
      assert.equal(current.dispatchNext(asWorker('second')).dispatched.item.itemId, 'target');
    });
  }

  test('[os-boundary] Successor Hub suspends an orphaned continuation before allowing a new attempt', { timeout: 12_000 }, async t => {
    let newStore;
    let old;
    let newHub;
    let newAgenda;
    let connector;
    t.after(async () => {
      await connector?.close();
      old?.close();
      await newHub?.close();
      newAgenda?.close();
      newStore?.close();
    });
    const dbPath = join(scratch(t), 'agenda.sqlite');
    const token = 'fixture-token';
    const verifyAuth = createStaticTokenVerifier({ [token]: { principal: 'operator', roles: ['admin'] } });
    let oldWriter = true;
    const assertOldWriter = () => {
      if (!oldWriter) throw new StateStoreError('concurrent-writer', 'Writer lease expired');
    };
    const oldFence = { id: 'old-writer', assert: assertOldWriter, run: fn => { assertOldWriter(); return fn(); } };
    old = openAgendaScheduler(dbPath, { captureWriterFence: () => oldFence });
    const contract = { requiredVenueLocks: ['shared'] };
    admit(old, 'original', contract);
    const assignment = old.dispatchNext(asWorker('worker')).dispatched;
    admit(old, 'replacement', contract);
    await old.requestPreempt({ itemId: 'replacement', ...asWorker('spare'), suspendWorkerFn: async () => true });
    old.completeItem(resultFor(old, 'replacement'));
    const lost = Promise.withResolvers();
    const dispatchOptions = { ...asWorker('worker'), idempotencyKey: 'orphan', resumeWorkerFn: () => lost.promise };
    const waiting = assert.rejects(old.dispatchNext(dispatchOptions), { code: 'concurrent-writer' });
    const lostAssignment = old.getItem('original').assignmentId;
    oldWriter = false;
    newStore = createGatewayStateStore();
    newStore.upsertHost({ hostId: 'host', machineId: 'host', service: 'ahp-host', owner: 'operator', metadata: { controlService: 'ahp-host-control' } });
    newStore.upsertSession({ sessionId: 'worker', machineId: 'host', owner: 'operator', metadata: { hostId: 'host' } });
    const reconciled = Promise.withResolvers();
    newAgenda = openAgendaScheduler(dbPath, {
      captureWriterFence: newStore.captureWriterFence,
      onEvent: ev => { if (ev.type === 'agenda.resume.reconciled') reconciled.resolve(ev); },
    });
    newHub = createGatewayHub({ stateStore: newStore, agendaScheduler: newAgenda, verifyAuth });
    lost.resolve(true);
    await waiting;
    await newHub.reconcileAgendaContinuations();
    assert.equal(newAgenda.dispatchNext(dispatchOptions).reason, 'dispatch-in-progress');
    admit(newAgenda, 'contender', contract);
    assert.equal(newAgenda.dispatchNext(asWorker('different')).dispatched, null);
    assert.equal(newAgenda.getItem('original').resumePending, true);
    const address = await newHub.listen(0, '127.0.0.1');
    connector = createGatewayConnector({
      machineId: 'host', endpoints: [`ws://127.0.0.1:${address.port}/gw`], auth: { scheme: 'bearer', token },
    });
    await connector.start();
    await connector.registerProvider({
      service: 'ahp-host-control', role: 'provider', capabilities: ['ahp-host-control/1'],
      onStream(stream) {
        stream.onData(chunk => {
          const req = JSON.parse(chunk.toString('utf8'));
          assert.equal(req.op, 'session.suspend');
          assert.equal(req.sessionId, 'worker');
          stream.write(Buffer.from(`${JSON.stringify({ ok: true, suspended: true, sessionId: req.sessionId })}\n`));
        });
        return { ok: true };
      },
    });
    assert.equal((await reconciled.promise).itemId, 'original');
    assert.throws(() => newAgenda.dispatchNext(dispatchOptions), { code: 'resume-unconfirmed' });
    assert.equal(newStore.getSession('worker').status, 'suspended');
    const suspended = newAgenda.getItem('original');
    assert.equal(suspended.status, 'suspended');
    assert.equal(suspended.resumePending, false);
    assert.equal(suspended.activeReservationId, assignment.reservationId);
    assert.equal(newAgenda.getAccountedSpendUsd('threadLineage', 'original'), 1);
    const resumed = await newAgenda.dispatchNext({ ...dispatchOptions, idempotencyKey: 'retry', resumeWorkerFn: async () => true });
    assert.equal(resumed.dispatched.reservationId, assignment.reservationId);
    assert.notEqual(resumed.dispatched.item.assignmentId, lostAssignment);
  });

  test('Autopilot backpressure counts blocked, paused and suspended obligations, but not terminal work', async t => {
    const sched = openAgendaScheduler(':memory:', { fleetBudgetUsd: 10, operatorHeadroomUsd: 0, maxConcurrentAutopilot: 6 });
    t.after(() => sched.close());
    admit(sched, 'suspended', { requiredVenueLocks: ['shared'] });
    sched.dispatchNext(asWorker('first'));
    admit(sched, 'replacement', { requiredVenueLocks: ['shared'] });
    await sched.requestPreempt({ itemId: 'replacement', ...asWorker('second'), suspendWorkerFn: async () => true });
    sched.completeItem(resultFor(sched, 'replacement'));
    admit(sched, 'blocked-budget', { estimatedCostUsd: 100, priority: 90 });
    admit(sched, 'blocked-dep', { dependsOn: ['missing'], priority: 90 });
    admit(sched, 'paused', { excludeAuthor: true, priority: 90 });
    admit(sched, 'running');
    sched.dispatchNext(asWorker('third'));
    admit(sched, 'queued');
    admit(sched, 'done');
    sched.completeItem({ itemId: 'done', status: 'canceled' });
    const result = admit(sched, 'probe');
    assert.equal(result.activeAutopilot, 6);
    assert.equal(result.backpressure, true);
  });

  test('[os-boundary] Opening a legacy wake table migrates existing wake digests before accepting deliveries', t => {
    const path = join(scratch(t), 'agenda.sqlite');
    const db = new DatabaseSync(path);
    db.exec(`
      CREATE TABLE wake_dedup (dedup_key TEXT PRIMARY KEY, item_id TEXT NOT NULL, progress_digest TEXT NOT NULL, seen_at TEXT NOT NULL);
      INSERT INTO wake_dedup VALUES ('initial', 'item', 'same', '2000-01-01T00:00:00.000Z');
    `);
    db.close();
    const sched = openAgendaScheduler(path);
    try {
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'repeat', itemId: 'item', progressDigest: 'same' }).reason, 'no-progress-self-wake-suppressed');
      assert.equal(sched.shouldAcceptWake({ dedupKey: 'progress', itemId: 'item', progressDigest: 'new' }).accepted, true);
    } finally {
      sched.close();
    }
    const current = new DatabaseSync(path, { readOnly: true });
    try {
      assert.ok(current.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_wake_accepted_item'").get());
    } finally {
      current.close();
    }
  });

  test('[os-boundary] CLI serve reads Agenda restored at a custom path', { timeout: 12_000 }, async t => {
    const root = scratch(t);
    const sourcePath = join(root, 'source.json');
    const sourceStore = createGatewayStateStore({ statePath: sourcePath });
    const sourceAgenda = openAgendaScheduler(`${sourcePath}.agenda.sqlite`);
    let backup;
    try {
      admit(sourceAgenda, 'restored');
      backup = sourceStore.createBackup();
    } finally {
      sourceAgenda.close();
      sourceStore.close();
    }
    const cli = fileURLToPath(new URL('../modules/gateway/cli.mjs', import.meta.url));
    const restoredPath = join(root, 'fresh.json');
    const customAgenda = join(root, 'restored.sqlite');
    restoreGatewayStateBackup({ backupPath: backup.backupPath, statePath: restoredPath, agendaStorePath: customAgenda });
    const config = join(root, 'config.json');
    writeFileSync(config, JSON.stringify({
      host: '127.0.0.1', port: 0, state: restoredPath,
      auth: { scheme: 'static-tokens', tokens: { 'fixture-token': { principal: 'operator', roles: ['admin'] } } },
    }));
    const child = spawn(process.execPath, [cli, 'serve', '--config', config, '--agenda-store-path', customAgenda], {
      windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], signal: t.signal,
      env: { ...process.env, APERTURE_AGENDA_STORE_PATH: join(root, 'ignored.sqlite') },
    });
    const exited = once(child, 'exit');
    const lines = createInterface({ input: child.stdout });
    let errors = '';
    child.stderr.on('data', data => { errors += data; });
    try {
      const address = await Promise.race([
        (async () => {
          for await (const line of lines) {
            try {
              const entry = JSON.parse(line);
              if (entry.event === 'gateway-hub-listening') return entry;
            } catch {}
          }
          throw new Error('Gateway CLI closed before listening');
        })(),
        exited.then(([code]) => { throw new Error(`Gateway CLI exited (${code}): ${errors}`); }),
      ]);
      const response = await fetch(`http://127.0.0.1:${address.port}/api/v1/rpc`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer fixture-token' },
        body: JSON.stringify({ op: 'agenda.list' }),
      });
      assert.equal((await response.json()).result[0].itemId, 'restored');
      assert.equal(existsSync(`${restoredPath}.agenda.sqlite`), false);
    } finally {
      lines.close();
      child.kill();
      await exited;
    }
  });

  test('[os-boundary] Agenda opens and snapshots only real database directories, files, and sidecars', async t => {
    const root = scratch(t);
    const real = join(root, 'real');
    mkdirSync(real);
    const source = join(real, 'agenda.sqlite');
    openAgendaScheduler(source).close();
    const destination = join(root, 'copy.sqlite');
    const directoryLink = join(root, 'directory-link');
    symlinkSync(real, directoryLink, process.platform === 'win32' ? 'junction' : 'dir');
    const reject = path => {
      assert.throws(() => { openAgendaScheduler(path).close(); }, { code: 'unsafe-path' });
      assert.throws(() => snapshotAgendaFile(path, destination), { code: 'unsafe-path' });
      assert.equal(existsSync(destination), false);
    };
    reject(join(directoryLink, 'agenda.sqlite'));
    for (const suffix of ['', '-wal', '-shm', '-journal']) {
      await t.test(`database${suffix} symlink`, part => {
        const path = suffix ? source : join(root, 'database-link.sqlite');
        const link = `${path}${suffix}`;
        try {
          symlinkSync(suffix ? join(root, 'absent') : source, link, 'file');
        } catch (error) {
          if (process.platform === 'win32' && ['EACCES', 'EPERM'].includes(error.code)) return part.skip('Runner cannot create file symlinks');
          throw error;
        }
        try {
          reject(path);
        } finally {
          rmSync(link);
        }
      });
    }
  });

  test('[os-boundary] Agenda publishes online and offline snapshots from private staging without overwriting files', t => {
    const root = scratch(t);
    const source = join(root, 'agenda.sqlite');
    const dest = join(root, 'copy.sqlite');
    const sched = openAgendaScheduler(source);
    const prepare = DatabaseSync.prototype.prepare;
    let stages = 0;
    DatabaseSync.prototype.prepare = function(sql) {
      const stmt = prepare.call(this, sql);
      if (!sql.startsWith('VACUUM INTO')) return stmt;
      return { run(path) {
        stages++;
        assert.equal(dirname(dirname(path)), root);
        if (process.platform !== 'win32') assert.equal(statSync(dirname(path)).mode & 0o777, 0o700);
        return stmt.run(path);
      } };
    };
    try {
      admit(sched, 'queued');
      assert.equal(sched.snapshot(dest), true);
      const original = readFileSync(dest);
      assert.throws(() => snapshotAgendaFile(source, dest), { code: 'EEXIST' });
      assert.deepEqual(readFileSync(dest), original);
      assert.equal(stages, 2);
    } finally {
      DatabaseSync.prototype.prepare = prepare;
      sched.close();
    }
    if (process.platform === 'win32') {
      const powershell = join(process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows',
        'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      const acl = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-Command', `
        $ErrorActionPreference = 'Stop'
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $rules = [IO.File]::GetAccessControl($env:AGENDA_TEST_SNAPSHOT).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if (!$rules.Count -or @($rules | Where-Object { $_.IdentityReference -ne $user }).Count) { exit 1 }
      `], { env: { ...process.env, AGENDA_TEST_SNAPSHOT: dest }, encoding: 'utf8', timeout: 5000 });
      assert.equal(acl.status, 0, acl.error?.message ?? acl.stderr);
    } else {
      assert.equal(statSync(dest).mode & 0o777, 0o600);
    }
    assert.equal(readdirSync(root).some(name => name.startsWith('.agenda-')), false);
    const restored = openAgendaScheduler(dest);
    try {
      assert.equal(restored.getItem('queued').status, 'queued');
    } finally {
      restored.close();
    }
  });

  test('[os-boundary] Hub backup restores Agenda reservations, Venue locks and dispatch receipts with Gateway state', async t => {
    const root = scratch(t);
    const statePath = join(root, 'owner.json');
    const agendaPath = join(root, 'custom.sqlite');
    const token = 'fixture-token';
    const hub = createGatewayHub({
      statePath, agendaStorePath: agendaPath,
      verifyAuth: createStaticTokenVerifier({ [token]: { principal: 'operator', roles: ['admin'] } }),
    });
    const address = await hub.listen(0, '127.0.0.1');
    const connector = createGatewayConnector({
      machineId: 'operator', endpoints: [`ws://127.0.0.1:${address.port}/gw`], auth: { scheme: 'bearer', token },
    });
    const client = createGatewayStateClient({ connector });
    try {
      await connector.start();
      admit(hub.agendaScheduler, 'first', { requiredVenueLocks: ['shared'], estimatedCostUsd: 7 });
      admit(hub.agendaScheduler, 'second', { requiredVenueLocks: ['shared'] });
      const options = { ...asWorker('first-worker'), idempotencyKey: 'tick' };
      const dispatch = hub.agendaScheduler.dispatchNext(options);
      hub.stateStore.upsertSession({ sessionId: 'first-worker', machineId: 'host' });
      hub.stateStore.updateSessionStatus('first-worker', { status: 'active', agendaAssignmentId: dispatch.dispatched.item.assignmentId });
      assert.throws(() => hub.stateStore.createBackup('missing-custom-path'), { code: 'incomplete-backup' });
      const backup = await client.createBackup('agenda');
      assert.ok(existsSync(backup.agendaBackupPath));
      assert.ok(existsSync(backup.forumBackupPath));
      const freshPath = join(root, 'fresh.json');
      const incomplete = join(root, 'missing-sidecar.json');
      writeFileSync(incomplete, readFileSync(backup.backupPath));
      writeFileSync(`${incomplete}.forum.sqlite`, readFileSync(backup.forumBackupPath));
      assert.throws(() => restoreGatewayStateBackup({ backupPath: incomplete, statePath: freshPath }), /matching Agenda snapshot/u);
      const restored = restoreGatewayStateBackup({ backupPath: backup.backupPath, statePath: freshPath });
      assert.ok(existsSync(restored.forumStorePath));
      assert.throws(() => restoreGatewayStateBackup({ backupPath: backup.backupPath, statePath: freshPath }), { code: 'conflict' });
      const agenda = openAgendaScheduler(restored.agendaStorePath);
      try {
        assert.deepEqual(agenda.dispatchNext(options), dispatch);
        assert.equal(agenda.getAccountedSpendUsd('fleet', 'global'), 7);
        assert.equal(agenda.getItem('second').status, 'queued');
        assert.equal(agenda.dispatchNext(asWorker('other-worker')).skipped[0].reason, 'venue-lock-held');
      } finally {
        agenda.close();
      }
    } finally {
      client.close();
      await connector.close();
      await hub.close();
    }
  });

  test('[os-boundary] JSON backup and restore reject an Agenda companion without the matching session assignment', t => {
    const root = scratch(t);
    const sourcePath = join(root, 'source.json');
    const wrongPath = join(root, 'unrelated.sqlite');
    const backupDir = join(root, 'backups');
    openAgendaScheduler(wrongPath).close();
    const store = createGatewayStateStore({ statePath: sourcePath, backupDir });
    try {
      store.upsertSession({ sessionId: 'worker', machineId: 'host' });
      store.updateSessionStatus('worker', { status: 'active', agendaAssignmentId: 'missing-assignment' });
      assert.throws(() => store.createBackup('wrong-custom-path', { agendaStorePath: wrongPath }), { code: 'incomplete-backup' });
      assert.deepEqual(readdirSync(backupDir), []);
    } finally {
      store.close();
    }
    const backupPath = join(root, 'bad-backup.json');
    writeFileSync(backupPath, readFileSync(sourcePath));
    writeFileSync(`${backupPath}.agenda.sqlite`, readFileSync(wrongPath));
    const statePath = join(root, 'restored.json');
    assert.throws(() => restoreGatewayStateBackup({ backupPath, statePath }), { code: 'incomplete-backup' });
    for (const suffix of ['', '.agenda.sqlite']) assert.equal(existsSync(`${statePath}${suffix}`), false);
  });

  test('[os-boundary] Hub stays bootable when the Agenda sidecar is incompatible or corrupt', async t => {
    let hub;
    let store;
    t.after(async () => {
      if (hub) await hub.close();
      store?.close();
    });
    const root = scratch(t);
    const statePath = join(root, 'state.json');
    const agendaPath = `${statePath}.agenda.sqlite`;
    store = createGatewayStateStore({ statePath });
    const verifyAuth = createStaticTokenVerifier({ 'test-token': { principal: 'operator', roles: ['admin'] } });
    const errors = [];
    const makeHub = () => createGatewayHub({ stateStore: store, verifyAuth, onStateError: err => errors.push(err.code) });
    hub = makeHub();
    assert.equal(hub.agendaScheduler.dbPath, agendaPath);
    await hub.listen(0, '127.0.0.1');
    await hub.close();
    hub = null;

    const db = new DatabaseSync(agendaPath);
    db.exec('PRAGMA journal_mode = DELETE');
    db.prepare("UPDATE agenda_meta SET value = ? WHERE key = 'schemaVersion'").run(String(AGENDA_SCHEMA_VERSION + 1));
    db.close();
    const before = readFileSync(agendaPath);
    assert.throws(() => openAgendaScheduler(agendaPath), { code: 'unsupported-schema' });
    hub = makeHub();
    assert.equal(hub.agendaScheduler, null);
    const { port } = await hub.listen(0, '127.0.0.1');
    const url = `http://127.0.0.1:${port}`;
    assert.equal((await fetch(`${url}/healthz`)).ok, true);
    const reply = await fetch(`${url}/api/v1/rpc`, {
      method: 'POST',
      headers: { Authorization: 'Bearer test-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ op: 'agenda.admit', params: { threadId: 'none' } }),
    });
    assert.equal((await reply.json()).code, 'unsupported-schema');
    assert.deepEqual(errors, ['unsupported-schema']);
    assert.deepEqual(readFileSync(agendaPath), before);
    assert.equal(existsSync(`${agendaPath}-wal`), false);

    await hub.close();
    hub = null;
    const corrupt = 'Not a SQLite database';
    writeFileSync(agendaPath, corrupt);
    hub = makeHub();
    const corruptAddress = await hub.listen(0, '127.0.0.1');
    const corruptUrl = `http://127.0.0.1:${corruptAddress.port}`;
    assert.equal((await fetch(`${corruptUrl}/healthz`)).ok, true);
    const call = op => fetch(`${corruptUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: { Authorization: 'Bearer test-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ op, params: {} }),
    }).then(response => response.json());
    assert.equal((await call('machines.list')).ok, true);
    assert.equal((await call('agenda.list')).code, 'agenda-unavailable');
    assert.equal(errors.length, 2);
    assert.equal(readFileSync(agendaPath, 'utf8'), corrupt);
  });
});
