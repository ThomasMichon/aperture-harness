import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { askHostDecision } from '../modules/ahp/host-decisions.mjs';
import { openAgentQueueStore } from '../modules/gateway/agent-queues.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler } from '../modules/gateway/control-mcp.mjs';
import { assertRoutingBackupCutUnchanged, createWholeSystemBackup, restoreWholeSystemBackup } from '../modules/gateway/backup-archive.mjs';
import { openForumStore } from '../modules/gateway/forum-store.mjs';
import { openRoutingIntakeStore, proposeRoute, snapshotRoutingIntakeDatabase } from '../modules/gateway/routing-intake.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createStatelessRouter } from '../modules/gateway/router-moderator-distiller.mjs';
import { createGatewayStateStore, restoreGatewayStateBackup } from '../modules/gateway/state-store.mjs';

const owner = { principal: 'operator' };
const admin = { ...owner, roles: ['admin'] };
const other = { principal: 'other' };
const clock = () => Date.UTC(2026, 0, 1);
const work = { message: 'Implement a calendar importer' };
const question = { message: 'What time is it?' };
const thread = { threadId: 'cache-thread', title: 'Search result cache invalidation', conversationStatus: 'open' };

function fixtureDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'routing-intake-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fixture(t, options = {}) {
  const stateStore = createGatewayStateStore();
  const intake = openRoutingIntakeStore(':memory:', { now: clock });
  const forum = openForumStore(':memory:');
  const events = [];
  const control = createControlPlane({
    stateStore, listLiveProviders: () => [], routingIntakeStore: intake, getForumStore: () => forum,
    onEvent: event => events.push(event), ...options,
  });
  t.after(() => { forum.close(); intake.close(); stateStore.close(); });
  const send = (op, params = {}, actor = owner) => control.dispatch({ op, params }, actor);
  const call = async (...args) => {
    const reply = await send(...args);
    assert.equal(reply.ok, true, `${reply.op}: ${reply.code} ${reply.message}`);
    return reply.result;
  };
  return { stateStore, intake, forum, control, events, send, call };
}

test('Structured and heuristic routing distinguish questions, work, replies and steers', () => {
  const route = (message, options) => proposeRoute({ message, openThreads: [thread], ...options });
  assert.equal(route('What is the current time?').routeKind, 'instant_answer');
  const task = route('Build new storage adapters');
  assert.deepEqual([task.routeKind, task.proposedMode, task.proposedAssignmentMode], ['new_task', 'Autopilot', 'dedicated']);
  assert.equal(route('Describe a storage architecture').proposedMode, 'Plan');

  const reply = route('Search result cache invalidation looks good');
  assert.deepEqual([reply.routeKind, reply.targetThreadId, reply.inputType], ['continue_task', thread.threadId, 'reply']);
  assert.equal(reply.candidates[0].threadId, thread.threadId);
  const steer = route('Change thread:cache-thread instead', { openThreads: [{ ...thread, conversationStatus: 'archived' }] });
  assert.deepEqual([steer.targetThreadId, steer.inputType], [thread.threadId, 'steer']);
  assert.equal(route(thread.threadId).confidence, 0.95);
  assert.equal(route(thread.title, { openThreads: [{ ...thread, conversationStatus: 'resolved' }] }).routeKind, 'new_task');

  const automated = route('Periodic notification', {
    sourceKind: 'monitor', requirements: { targetThreadId: thread.threadId, dedicatedAgent: true },
    router: { route: () => assert.fail('Mechanical input must not invoke the router') },
  });
  assert.deepEqual([automated.routeKind, automated.confidence], ['continue_task', 0.98]);
  const automatedTask = route('Periodic notification', { sourceKind: 'routine', requirements: { exitCriteria: ['Result verified'] } });
  assert.deepEqual([automatedTask.routeKind, automatedTask.proposedMode, automatedTask.proposedAssignmentMode], ['new_task', 'Autopilot', 'dedicated']);
});

test('Optional stateless routing can select candidates but cannot invent targets or invalid output', async () => {
  const message = 'How is the search result cache?';
  const suggested = { routeKind: 'continue_task', confidence: 0.92, rationale: 'Follow up on the cache.', targetThreadId: thread.threadId };
  const route = overrides => proposeRoute({ message, openThreads: [thread], router: { async route(input) {
    assert.equal(input.stateless, true);
    assert.deepEqual(input.transcript, []);
    return { ...suggested, ...overrides };
  } } });
  assert.equal((await route({})).engineVersion, 'router-v1');
  for (const decision of [{ targetThreadId: 'hallucinated' }, { confidence: 5 }, { proposedMode: 'Unknown' }, { proposedAssignmentMode: 'shared' }]) {
    const result = await route(decision);
    assert.equal(result.engineVersion, 'deterministic-v1');
    assert.notEqual(result.targetThreadId, decision.targetThreadId);
  }
});

describe('Intake candidate authorization', () => {
  const accessible = { ...thread, owner: owner.principal, metadata: { machineId: 'machine-a' } };
  const offMachine = { ...accessible, threadId: 'other-machine', metadata: { machineId: 'machine-b' } };
  const otherOwner = { ...accessible, threadId: 'other-owner', owner: other.principal };
  const newestFirst = [otherOwner, offMachine, accessible];
  // One candidate slot is enough to distinguish filtering before and after the limit.
  const forum = {
    getThread: threadId => newestFirst.find(candidate => candidate.threadId === threadId),
    listThreads: ({ owner: filter }, authorize = () => true) =>
      newestFirst.filter(candidate => (!filter || filter === candidate.owner) && authorize(candidate)).slice(0, 1),
  };
  let stateStore, intake, control;
  before(() => {
    stateStore = createGatewayStateStore();
    intake = openRoutingIntakeStore();
    control = createControlPlane({ stateStore, routingIntakeStore: intake, getForumStore: () => forum, listLiveProviders: () => [] });
  });
  after(() => { intake.close(); stateStore.close(); });
  test('Inaccessible Threads do not exhaust the intake candidate limit', async () => {
    const reply = await control.dispatch({ op: 'intake.submit', params: { message: `${thread.title} looks good` } },
      { ...admin, allowedMachines: ['machine-a'] });
    assert.equal(reply.ok, true, reply.message);
    const { proposedRoute } = reply.result;
    assert.equal(proposedRoute.routeKind, 'continue_task');
    assert.equal(proposedRoute.targetThreadId, accessible.threadId);
    assert.deepEqual(proposedRoute.candidates.map(candidate => candidate.threadId), [accessible.threadId]);
  });
});

test('New-task confidence cannot exceed the confidence of any required choice', async () => {
  const request = { task: 'intake-routing', stateless: true, transcript: [], payload: work };
  for (const [route, mode, assignment] of [[0.99, 0.05, 0.96], [0.98, 0.95, 0.2], [0.8, 0.99, 0.98]]) {
    const reply = await askHostDecision(request, async () => ({
      ask: async () => ({ answers: [
        { kind: 'choice', name: 'routeKind', value: 'new_task', confidence: route },
        { kind: 'choice', name: 'proposedMode', value: 'Autopilot', confidence: mode },
        { kind: 'choice', name: 'proposedAssignmentMode', value: 'dedicated', confidence: assignment },
      ] }),
    }));
    assert.equal(reply.ok, true, reply.message);
    assert.equal(reply.result.confidence, Math.min(route, mode, assignment));
  }
});

test('Instant answers never discard explicit work requirements', () => {
  const answer = { routeKind: 'instant_answer', confidence: 0.99, rationale: 'Direct answer.' };
  const router = { route: () => answer };
  for (const requirements of [
    { mode: 'Autopilot' }, { mode: 'Plan' }, { requiredSpecialty: ['calendar'] }, { priority: 0 },
    { dedicatedAgent: true }, { exitCriteria: ['Results verified'] },
  ]) {
    const deterministic = proposeRoute({ ...question, requirements });
    const model = proposeRoute({ ...question, requirements, router });
    assert.equal(deterministic.routeKind, 'new_task');
    assert.deepEqual(model, deterministic);
  }
  const targeted = proposeRoute({ ...question, requirements: { targetThreadId: thread.threadId }, router, openThreads: [thread] });
  assert.equal(targeted.routeKind, 'continue_task');
  assert.equal(proposeRoute({ ...question, requirements: { requireApproval: true }, router }).engineVersion, 'router-v1');
});

test('Explicit operator targets and automated read-only modes survive Forum dispatch', async t => {
  const { call, forum } = fixture(t);
  const approve = item => call('intake.decide', { intakeId: item.intakeId, expectedRevision: item.revision, verdict: 'approved' });
  const target = forum.createThread({ owner: owner.principal, title: 'Calendar maintenance' });
  const followup = await call('intake.submit', { message: 'A separate observation', requirements: { targetThreadId: target.threadId } });
  assert.equal((await approve(followup)).resultRef.threadId, target.threadId);
  assert.equal(forum.listThreads().length, 1);
  for (const mode of ['Plan', 'Discuss']) {
    const item = await call('intake.submit', { ...work, sourceKind: 'monitor', requirements: { mode, dedicatedAgent: true } });
    const task = await approve(item);
    assert.equal(task.proposedRoute.proposedAssignmentMode, 'dedicated');
    assert.equal(forum.getThread(task.resultRef.threadId).mode, mode);
  }
});

test('Control intake calls the real stateless router for ambiguous submissions only', async t => {
  const calls = [];
  const router = createStatelessRouter({ askHostFn: async request => {
    calls.push(request);
    return { routeKind: 'instant_answer', confidence: 0.88, rationale: 'No task is needed.' };
  } });
  const { call } = fixture(t, { getStatelessRouter: () => router });
  const result = await call('intake.submit', work);
  assert.equal(result.proposedRoute.engineVersion, 'router-v1');
  assert.equal(result.proposedRoute.routeKind, 'instant_answer');
  assert.equal(calls[0].task, 'intake-routing');
  assert.equal(calls[0].actor, owner);
  await call('intake.submit', { ...work, sourceKind: 'routine', requirements: { dedicatedAgent: true } });
  assert.equal(calls.length, 1);
});

test('Submission and decisions are revision-checked, idempotent and preserve requirements', async t => {
  const intake = openRoutingIntakeStore(':memory:', { now: clock });
  t.after(() => intake.close());
  const request = { ...work, owner: 'operator', idempotencyKey: 'submit-1', requirements: { dedicatedAgent: true, priority: 2 },
    extra: { futureField: { choices: ['a'] } } };
  const item = await intake.submitIntake(request);
  assert.equal(item.status, 'awaiting_approval');
  assert.deepEqual(item.extra, request.extra);
  const replay = await intake.submitIntake({ ...request, message: ` ${request.message} `, requirements: { priority: 2, dedicatedAgent: true } });
  assert.deepEqual(replay, item);
  await assert.rejects(intake.submitIntake({ ...request, title: 'Different title' }), { code: 'idempotency-conflict' });

  const decision = { intakeId: item.intakeId, actorPrincipal: item.owner, expectedRevision: item.revision, verdict: 'overridden',
    overrideRoute: { routeKind: 'new_task', assignmentMode: 'queued' }, idempotencyKey: 'decision-1' };
  assert.throws(() => intake.decideIntake({ ...decision, expectedRevision: 7 }), { code: 'revision-conflict' });
  assert.throws(() => intake.decideIntake(decision), { code: 'requirements-conflict' });
  assert.equal(intake.getTuningSummary().totalDecisions, 0);
  const override = { ...decision, overrideRoute: { ...decision.overrideRoute, operatorOverride: true } };
  const updated = intake.decideIntake(override);
  assert.equal(updated.finalRoute.proposedAssignmentMode, 'queued');
  const terminal = intake.markDispatched({ intakeId: item.intakeId, expectedRevision: updated.revision, status: 'dispatched', resultRef: { threadId: 'result' } });
  assert.deepEqual(intake.decideIntake(override), terminal);
  assert.throws(() => intake.decideIntake({ ...override, feedback: 'Different reason' }), { code: 'idempotency-conflict' });
  assert.throws(() => intake.decideIntake({ ...override, idempotencyKey: 'new-key', expectedRevision: terminal.revision }), { code: 'invalid-status' });
  assert.equal(intake.getTuningSummary().overridden, 1);
});

test('Control dispatch creates a thread, posts replies and steers, and keeps answers outside Forum', async t => {
  const { call, forum, events } = fixture(t);
  const initial = await call('intake.submit', work);
  assert.equal(forum.listThreads().length, 0);
  const approve = item => ({ intakeId: item.intakeId, expectedRevision: item.revision, verdict: 'approved', idempotencyKey: 'approve' });
  const task = await call('intake.decide', approve(initial));
  assert.equal(task.status, 'dispatched');
  assert.deepEqual(await call('intake.decide', approve(initial)), task);
  const { threadId } = task.resultRef;
  assert.equal(forum.listThreads().length, 1);
  assert.equal(forum.getThread(threadId).owner, owner.principal);
  assert.equal(forum.listInputs(threadId)[0].body, work.message);
  const { executionRevision } = forum.admitExecutionContract({ threadId });

  const reply = await call('intake.submit', { message: `Thanks, thread:${threadId}` });
  const replyResult = await call('intake.decide', approve(reply));
  assert.equal(forum.listInputs(threadId).at(-1).inputId, replyResult.resultRef.inputId);
  assert.equal(forum.listInputs(threadId).at(-1).inputType, 'reply');
  assert.equal(forum.getThread(threadId).executionRevision, executionRevision);

  const steer = await call('intake.submit', { message: `Change the import format instead, thread:${threadId}` });
  const steerResult = await call('intake.decide', approve(steer));
  assert.deepEqual(await call('intake.decide', approve(steer)), steerResult);
  assert.equal(forum.listInputs(threadId).at(-1).inputType, 'steer');
  assert.equal(forum.getThread(threadId).executionRevision, executionRevision + 1);
  assert.equal(forum.listInputs(threadId).length, 3);

  const quick = await call('intake.submit', question);
  const answer = await call('intake.decide', { ...approve(quick), answerText: 'No clock is available.' });
  assert.equal(answer.status, 'answered');
  assert.deepEqual(answer.resultRef, { staysOutsideTasks: true, answerText: 'No clock is available.' });
  assert.equal(forum.listThreads().length, 1);
  assert.ok(events.some(event => event.type === 'intake.submitted'));
  assert.ok(events.some(event => event.type === 'intake.decided' && event.status === 'dispatched'));
});

test('Retry recovers a Forum write from its committed revision without the original decision key', async t => {
  let markDispatched;
  let restricted = false;
  const store = openRoutingIntakeStore();
  t.after(() => store.close());
  const { call, send, forum } = fixture(t, {
    routingIntakeStore: { ...store, markDispatched: args => markDispatched(args) },
    isAuthorityRestricted: () => restricted,
  });
  const item = await call('intake.submit', work);
  const decision = { intakeId: item.intakeId, expectedRevision: 1, verdict: 'approved', idempotencyKey: 'retry' };
  assert.equal((await send('intake.retryDelivery', { intakeId: item.intakeId, expectedRevision: 1 })).code, 'invalid-status');
  markDispatched = () => { throw new Error('Simulated interruption'); };
  assert.equal((await send('intake.decide', decision)).code, 'internal-error');
  const committed = await call('intake.get', { intakeId: item.intakeId });
  assert.equal(committed.status, 'approved');
  const retry = { intakeId: committed.intakeId, expectedRevision: committed.revision };
  assert.equal((await send('intake.retryDelivery', retry, other)).code, 'forbidden');
  assert.equal((await send('intake.retryDelivery', decision)).code, 'revision-conflict');
  markDispatched = store.markDispatched;
  restricted = true;
  assert.equal((await send('intake.retryDelivery', retry)).code, 'standby-writer');
  restricted = false;
  const result = await call('intake.retryDelivery', retry);
  assert.equal(result.status, 'dispatched');
  assert.deepEqual(await call('intake.retryDelivery', retry), result);
  assert.deepEqual(await call('intake.decide', decision), result);
  assert.equal(forum.listThreads().length, 1);
  assert.equal(store.getTuningSummary().totalDecisions, 1);
});

test('A pending steer retries Host suspension without duplicating the Forum input', async t => {
  let confirmed = false;
  let stops = 0;
  const { call, send, stateStore, forum, intake, events } = fixture(t, {
    onStopActiveWriters: () => { stops++; return { stopped: confirmed }; },
  });
  stateStore.upsertSession({ sessionId: 'worker', machineId: 'machine-a' });
  const { threadId } = forum.createThread({ title: 'Calendar importer', mode: 'Autopilot', owner: owner.principal });
  forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
  const item = await call('intake.submit', { message: `Change the import format instead, thread:${threadId}` });
  const approval = { intakeId: item.intakeId, expectedRevision: item.revision, verdict: 'approved', idempotencyKey: 'steer-approval' };
  const pending = await call('intake.decide', approval);
  assert.equal(pending.pendingQuiescence, true);
  assert.equal(intake.getIntake(item.intakeId).status, 'approved');
  assert.equal(forum.getThread(threadId).executionStatus, 'parked');
  assert.equal(stops, 1);
  assert.ok(events.some(event => event.type === 'intake.decided' && event.pendingQuiescence));

  const refreshed = await call('intake.get', { intakeId: item.intakeId });
  assert.equal(refreshed.pendingQuiescence, undefined);
  const retry = { intakeId: item.intakeId, expectedRevision: refreshed.revision };
  assert.equal((await send('intake.retryDelivery', retry, { ...owner, allowedMachines: ['machine-b'] })).code, 'forbidden');
  confirmed = true;
  const dispatched = await call('intake.retryDelivery', retry);
  assert.equal(dispatched.status, 'dispatched');
  assert.equal(forum.getThread(threadId).quiescenceState, 'quiescent');
  assert.deepEqual(forum.listInputs(threadId).map(input => input.inputId), [dispatched.resultRef.inputId]);
  assert.deepEqual(await call('intake.decide', approval), dispatched);
  assert.equal(stops, 2);
  assert.equal(intake.getTuningSummary().totalDecisions, 1);
});

test('Retry delivers an override or automatic Task but never completes a direct answer', async t => {
  let available = false;
  let forum;
  const { call, send, intake, forum: store } = fixture(t, { getForumStore: () => available ? forum : null });
  forum = store;
  const original = await call('intake.submit', question);
  const overridden = await call('intake.decide', { intakeId: original.intakeId, expectedRevision: original.revision,
    verdict: 'overridden', overrideRoute: { routeKind: 'new_task' } });
  intake.setPolicy({ routeKind: 'new_task', approvalMode: 'auto_route', minConfidence: 0.5,
    actorPrincipal: owner.principal, expectedRevision: 1 });
  const automatic = await call('intake.submit', work);
  assert.equal(automatic.status, 'auto_routed');
  const pendingAnswer = await call('intake.submit', { message: 'What is the current time?' });
  const answer = await call('intake.decide', { intakeId: pendingAnswer.intakeId, expectedRevision: pendingAnswer.revision, verdict: 'approved' });
  available = true;
  for (const item of [overridden, automatic]) {
    const retried = await call('intake.retryDelivery', { intakeId: item.intakeId, expectedRevision: item.revision });
    assert.equal(retried.status, 'dispatched');
    assert.equal(forum.getThread(retried.resultRef.threadId).externalOrigin.intakeId, item.intakeId);
  }
  assert.equal((await send('intake.retryDelivery', { intakeId: answer.intakeId, expectedRevision: answer.revision })).code, 'invalid-status');
  assert.equal(forum.listThreads().length, 2);
});

test('The Hub fences injected intake writes after its writer lease is lost during Forum dispatch', async t => {
  const stateStore = createGatewayStateStore();
  const intake = openRoutingIntakeStore();
  const forum = openForumStore(':memory:');
  const injectedForum = {
    ...forum,
    async postInput(args) {
      const input = await forum.postInput(args);
      stateStore.close();
      return input;
    },
  };
  const hub = createGatewayHub({ verifyAuth: () => false, stateStore, routingIntakeStore: intake, forumStore: injectedForum });
  t.after(async () => { await hub.close(); stateStore.close(); intake.close(); forum.close(); });
  const control = createControlPlane({
    stateStore, listLiveProviders: () => [], getRoutingIntakeStore: () => hub.routingIntakeStore, getForumStore: () => hub.forumStore,
  });
  const { threadId } = forum.createThread({ title: 'Calendar importer', owner: owner.principal });
  const submit = await control.dispatch({ op: 'intake.submit', params: { message: `See thread:${threadId}` } }, owner);
  assert.equal(submit.ok, true, submit.message);
  const { intakeId, revision } = submit.result;
  const result = await control.dispatch({ op: 'intake.decide', params: { intakeId, expectedRevision: revision, verdict: 'approved', idempotencyKey: 'reply-approval' } }, owner);
  assert.equal(result.code, 'store-closed');
  assert.equal(forum.listInputs(threadId).length, 1);
  const item = intake.getIntake(intakeId);
  assert.equal(item.status, 'approved');
  assert.equal(item.resultRef, null);
});

test('Approved, overridden, and automatic direct answers can be completed without Forum writes', async t => {
  const { call, send, forum, events } = fixture(t);
  const manual = await call('intake.submit', { ...question, machineId: 'machine-a' });
  const approved = await call('intake.decide', { intakeId: manual.intakeId, expectedRevision: 1, verdict: 'approved' });
  const workItem = await call('intake.submit', work);
  const overridden = await call('intake.decide', {
    intakeId: workItem.intakeId, expectedRevision: 1, verdict: 'overridden', overrideRoute: { routeKind: 'instant_answer' },
  });
  await call('intake.policy.set', { routeKind: 'instant_answer', approvalMode: 'auto_route', minConfidence: 0.75, expectedRevision: 1 }, admin);
  const automatic = await call('intake.submit', question);
  const request = item => ({ intakeId: item.intakeId, expectedRevision: item.revision, answerText: 'A direct answer.', idempotencyKey: 'answer' });
  assert.equal((await send('intake.completeAnswer', request(approved), other)).code, 'forbidden');
  assert.equal((await send('intake.completeAnswer', request(approved), { ...admin, allowedMachines: ['machine-b'] })).code, 'forbidden');
  assert.equal((await send('intake.completeAnswer', { ...request(approved), expectedRevision: 1 })).code, 'revision-conflict');
  for (const item of [approved, overridden, automatic]) {
    const answer = await call('intake.completeAnswer', request(item));
    assert.equal(answer.status, 'answered');
    assert.equal(answer.revision, item.revision + 1);
    assert.deepEqual(answer.resultRef, { staysOutsideTasks: true, answerText: 'A direct answer.' });
    assert.deepEqual(await call('intake.completeAnswer', request(item)), answer);
    assert.equal((await send('intake.completeAnswer', { ...request(item), answerText: 'Different answer.' })).code, 'idempotency-conflict');
  }
  assert.equal(events.filter(event => event.type === 'intake.answered').length, 3);
  assert.equal((await call('intake.tuning.summary')).totalDecisions, 3);
  assert.equal(forum.listThreads().length, 0);
});

test('Global routing policy requires fleet scope even for the configured sole operator', async t => {
  const { send, call } = fixture(t, { statePolicy: { allowedPrincipals: [owner.principal] } });
  const change = { routeKind: 'instant_answer', approvalMode: 'auto_route', expectedRevision: 1 };
  for (const actor of [owner, admin]) {
    assert.equal((await send('intake.policy.set', change, { ...actor, allowedMachines: ['machine-a'] })).code, 'forbidden');
  }
  assert.equal((await call('intake.policy.set', change, { ...owner, allowedMachines: ['*'] })).approvalMode, 'auto_route');
});

test('Tuning retains sanitized decisions, rates and a paginated confusion dataset', async t => {
  const { call } = fixture(t);
  const marker = 'fixture-value';
  const privatePath = ['', 'home', 'example', 'workspace', 'private.txt'].join('/');
  const first = await call('intake.submit', {
    message: `Build an importer\npassword=${marker}\n${privatePath}`, requirements: { requiredSpecialty: [`password=${marker}`] },
  });
  const second = await call('intake.submit', question);
  const third = await call('intake.submit', work);
  await call('intake.decide', { intakeId: first.intakeId, expectedRevision: 1, verdict: 'approved', feedback: `token=${marker}` });
  await call('intake.decide', { intakeId: second.intakeId, expectedRevision: 1, verdict: 'overridden', overrideRoute: { routeKind: 'new_task' } });
  await call('intake.decide', { intakeId: third.intakeId, expectedRevision: 1, verdict: 'dismissed' });

  const summary = await call('intake.tuning.summary');
  assert.equal(summary.totalDecisions, 3);
  assert.equal(summary.approvalRate, 1 / 3);
  assert.equal(summary.overrideRate, 1 / 3);
  assert.equal(summary.confusionMatrix.instant_answer.new_task, 1);
  assert.equal(summary.byProposedRoute.new_task.dismissed, 1);
  const page = await call('intake.tuning.list', { limit: 1 });
  const next = await call('intake.tuning.list', { cursor: page.nextCursor, limit: 1 });
  assert.notEqual(page.decisions[0].decisionId, next.decisions[0].decisionId);
  const exportResult = await call('intake.tuning.export');
  assert.equal(exportResult.schemaVersion, 1);
  assert.equal(exportResult.count, 3);
  const exportedText = JSON.stringify(exportResult);
  assert.ok(exportedText.includes('[REDACTED]'));
  assert.ok(!exportedText.includes(marker));
  assert.ok(!exportedText.includes(privatePath));
  assert.ok(!exportedText.includes('requiredSpecialty":'));
});

test('UNC paths stay out of router prompts, decision excerpts, and feedback', async t => {
  const intake = openRoutingIntakeStore();
  t.after(() => intake.close());
  const windowsPath = String.raw`\\example.invalid\team\workspace\private-note.txt`;
  const forwardPath = '//example.invalid/team/workspace/forward-note.txt';
  const paths = `${windowsPath}; ${forwardPath}`;
  let prompt;
  const item = await intake.submitIntake({
    ...work, message: `${work.message}\n${paths}`, title: windowsPath, owner: 'operator',
    router: { route(input) { prompt = input; return null; } },
  });
  intake.decideIntake({ intakeId: item.intakeId, actorPrincipal: item.owner, expectedRevision: 1, verdict: 'dismissed', feedback: paths });
  const exported = intake.exportTuningDataset();
  for (const data of [prompt.message, prompt.title, exported.decisions[0].messageExcerpt, exported.decisions[0].feedback]) {
    assert.match(data, /\[REDACTED_PATH\]/u);
    assert.doesNotMatch(data, /example\.invalid|private-note|forward-note/u);
  }
});

test('Colon-adjacent UNC and decoded rooted paths are scrubbed without removing HTTP links', async t => {
  const intake = openRoutingIntakeStore();
  t.after(() => intake.close());
  const links = 'https://docs.example.org/calendar/guide http://docs.example.org/calendar/help';
  const paths = [
    String.raw`workspace:\\example.invalid\team\private-note.txt`,
    String.raw`decoded:\u005cstaging\decoded-note.txt`,
    'share://storage.example.invalid/team/forward-note.txt',
  ];
  const message = `[OMITTED:operator-label] ${paths.join('; ')} ${links}`;
  let prompt;
  const item = await intake.submitIntake({ owner: owner.principal, message, router: {
    route(input) { prompt = input.message; return null; },
  } });
  intake.decideIntake({ intakeId: item.intakeId, actorPrincipal: item.owner, expectedRevision: 1, verdict: 'dismissed', feedback: message });
  const [record] = intake.exportTuningDataset().decisions;
  for (const text of [prompt, record.messageExcerpt, record.feedback]) {
    assert.match(text, /\[REDACTED_PATH\]/u);
    assert.doesNotMatch(text, /example\.invalid|private-note|decoded-note|forward-note/u);
    assert.ok(text.includes(links));
  }
});

test('A file path cannot hide the start of a PEM block from intake scrubbing', async t => {
  const intake = openRoutingIntakeStore();
  t.after(() => intake.close());
  const keyType = ['PRIVATE', 'KEY'].join(' ');
  const fixtureBody = 'synthetic-key-block-body';
  const url = 'https://docs.example.org/calendar/guide';
  const message = [
    `file /tmp/key.pem: -----BEGIN ${keyType}-----`,
    fixtureBody,
    `-----END ${keyType}-----`,
    String.raw`workspace:\\example.invalid\team\private-note.txt` + ` ${url}`,
  ].join('\n');
  let prompt;
  const item = await intake.submitIntake({ owner: owner.principal, message, router: {
    route(input) { prompt = input.message; return null; },
  } });
  intake.decideIntake({ intakeId: item.intakeId, actorPrincipal: item.owner, expectedRevision: 1, verdict: 'dismissed', feedback: message });
  const [record] = intake.exportTuningDataset().decisions;
  for (const text of [prompt, record.messageExcerpt, record.feedback]) {
    assert.doesNotMatch(text, /synthetic-key-block-body|example\.invalid|private-note|key\.pem/u);
    assert.match(text, /\[REDACTED\]/u);
    assert.ok(text.includes(url));
  }
});

test('Policy graduates only the requested category and keeps the confidence and approval gates', async t => {
  const { call, send, forum, events } = fixture(t);
  const policy = { routeKind: 'instant_answer', approvalMode: 'auto_route', minConfidence: 0.9, expectedRevision: 1 };
  assert.ok((await call('intake.policy.get')).every(row => row.approvalMode === 'require_approval'));
  await call('intake.policy.set', policy, admin);
  assert.equal((await call('intake.submit', question)).status, 'awaiting_approval');
  assert.equal((await send('intake.policy.set', { ...policy, minConfidence: 0.7 }, admin)).code, 'revision-conflict');
  await call('intake.policy.set', { ...policy, expectedRevision: 2, minConfidence: 0.7 }, admin);
  const automatic = await call('intake.submit', { ...question, answerText: 'No clock is available.', idempotencyKey: 'automatic' });
  assert.equal(automatic.status, 'answered');
  assert.deepEqual(await call('intake.submit', { ...question, answerText: 'No clock is available.', idempotencyKey: 'automatic' }), automatic);
  assert.equal((await call('intake.submit', { ...question, requirements: { requireApproval: true } })).status, 'awaiting_approval');
  assert.equal((await call('intake.submit', work)).status, 'awaiting_approval');
  assert.equal(forum.listThreads().length, 0);
  assert.equal((await call('intake.tuning.summary')).autoRouted, 1);
  assert.ok(events.some(event => event.type === 'intake.policy_updated'));

  await call('intake.policy.set', { ...policy, routeKind: 'new_task' }, admin);
  const autoTask = await call('intake.submit', { ...work, idempotencyKey: 'auto-task' });
  assert.equal(autoTask.status, 'dispatched');
  assert.deepEqual(await call('intake.submit', { ...work, idempotencyKey: 'auto-task' }), autoTask);
  assert.equal(forum.listThreads().length, 1);
});

test('Owner, machine, and target authorization protect item, tuning, and event reads', async t => {
  const { call, send, forum, control } = fixture(t, { statePolicy: { machineOwners: { 'machine-a': 'operator', 'machine-b': 'operator' } } });
  const scoped = { ...admin, allowedMachines: ['MACHINE-B'] };
  const scopedEvents = [];
  t.after(control.subscribeEvents(event => scopedEvents.push(event), scoped));
  const item = await call('intake.submit', { ...work, machineId: 'machine-a', owner: 'spoofed' });
  const decision = { intakeId: item.intakeId, expectedRevision: 1, verdict: 'approved' };
  assert.equal(item.owner, owner.principal);
  for (const actor of [other, scoped]) {
    assert.equal((await send('intake.get', { intakeId: item.intakeId }, actor)).code, 'forbidden');
    assert.equal((await send('intake.decide', decision, actor)).code, 'forbidden');
    assert.deepEqual((await call('intake.list', {}, actor)).items, []);
  }
  assert.equal((await send('intake.submit', { ...work, machineId: 'machine-a' }, scoped)).code, 'forbidden');
  assert.equal((await send('intake.policy.set', { routeKind: 'new_task', approvalMode: 'auto_route', expectedRevision: 1 }, other)).code, 'forbidden');
  const hidden = forum.createThread({ title: 'Other machine task', owner: 'operator', metadata: { machineId: 'machine-b' } });
  assert.equal((await send('intake.decide', { ...decision, verdict: 'overridden',
    overrideRoute: { routeKind: 'continue_task', targetThreadId: hidden.threadId } }, admin)).code, 'forbidden');
  const otherOwnersTarget = forum.createThread({ title: 'Other owner task', owner: 'other' });
  assert.equal((await send('intake.decide', { ...decision, verdict: 'overridden',
    overrideRoute: { routeKind: 'continue_task', targetThreadId: otherOwnersTarget.threadId } })).code, 'forbidden');
  await call('intake.decide', decision);
  assert.equal((await call('intake.tuning.summary', {}, scoped)).totalDecisions, 0);
  assert.deepEqual((await call('intake.tuning.export', { owner: owner.principal }, scoped)).decisions, []);
  for (const op of ['intake.tuning.list', 'intake.tuning.summary', 'intake.tuning.export']) {
    assert.equal((await send(op, { owner: owner.principal }, other)).code, 'forbidden');
  }
  assert.ok(!scopedEvents.some(event => event.intakeId === item.intakeId));
  const visible = await call('intake.submit', { ...question, machineId: 'machine-b' });
  assert.equal((await call('intake.get', { intakeId: visible.intakeId }, scoped)).owner, 'operator');
});

test('An inferred target binds machine scope before replies, tuning, or events can expose the item', async t => {
  const { call, send, forum, control } = fixture(t);
  const scopedA = { ...owner, allowedMachines: ['machine-a'] };
  const scopedB = { ...admin, allowedMachines: ['machine-b'] };
  const aEvents = [];
  const bEvents = [];
  t.after(control.subscribeEvents(event => aEvents.push(event), scopedA));
  t.after(control.subscribeEvents(event => bEvents.push(event), scopedB));
  const target = forum.createThread({ owner: owner.principal, title: 'Calendar maintenance', metadata: { machineId: 'machine-a' } });
  const submission = { message: 'A new observation', requirements: { targetThreadId: target.threadId }, idempotencyKey: 'scoped-target' };
  assert.equal((await send('intake.submit', submission, scopedB)).code, 'forbidden');
  const item = await call('intake.submit', submission, scopedA);
  assert.equal(item.machineId, 'machine-a');
  const decide = { intakeId: item.intakeId, expectedRevision: item.revision, verdict: 'approved' };
  assert.equal((await send('intake.decide', decide, scopedB)).code, 'forbidden');
  assert.equal((await send('intake.submit', { ...submission, message: 'Changed payload' }, scopedB)).code, 'forbidden');
  assert.equal((await call('intake.decide', decide, scopedA)).resultRef.threadId, target.threadId);
  assert.equal((await send('intake.get', { intakeId: item.intakeId }, scopedB)).code, 'forbidden');
  assert.deepEqual((await call('intake.list', {}, scopedB)).items, []);
  assert.deepEqual((await call('intake.tuning.list', {}, scopedB)).decisions, []);
  assert.equal((await call('intake.tuning.summary', {}, scopedB)).totalDecisions, 0);
  assert.equal((await call('intake.tuning.export', {}, scopedB)).count, 0);
  assert.equal((await call('intake.tuning.summary', {}, scopedA)).approved, 1);
  assert.ok(aEvents.some(event => event.type === 'intake.submitted' && event.intakeId === item.intakeId));
  assert.deepEqual(bEvents, []);
});

test('Candidate scope protects instant answers and follows live worker scope for legacy records', async t => {
  const { call, send, forum, stateStore, intake } = fixture(t, { getStatelessRouter: () => ({ route: () => ({
    routeKind: 'instant_answer', confidence: 0.9, rationale: 'Answer directly.',
  }) }) });
  const scopedA = { ...owner, allowedMachines: ['machine-a'] };
  const scopedB = { ...owner, allowedMachines: ['machine-b'] };
  stateStore.upsertSession({ sessionId: 'calendar-worker', machineId: 'machine-a' });
  const target = forum.createThread({ owner: owner.principal, title: 'Calendar maintenance', mode: 'Autopilot' });
  forum.admitExecutionContract({ threadId: target.threadId, activeSessionId: 'calendar-worker' });
  const legacy = await intake.submitIntake({ owner: owner.principal, message: `See thread:${target.threadId}` });
  assert.equal(legacy.machineId, null);
  assert.equal((await send('intake.get', { intakeId: legacy.intakeId }, scopedB)).code, 'forbidden');
  const item = await call('intake.submit', { message: 'Explain calendar maintenance?' }, scopedA);
  assert.equal(item.proposedRoute.routeKind, 'instant_answer');
  assert.deepEqual(item.machineScope, ['machine-a']);
  const approved = await call('intake.decide', { intakeId: item.intakeId, expectedRevision: 1, verdict: 'approved' }, scopedA);
  const finish = { intakeId: item.intakeId, expectedRevision: approved.revision, answerText: 'See the calendar settings.' };
  assert.equal((await send('intake.completeAnswer', finish, scopedB)).code, 'forbidden');
  stateStore.upsertSession({ sessionId: 'calendar-worker', machineId: 'machine-b' });
  assert.equal((await send('intake.completeAnswer', finish, scopedA)).code, 'forbidden');
  assert.equal((await send('intake.completeAnswer', finish, scopedB)).code, 'forbidden');
  assert.equal((await call('intake.completeAnswer', finish, { ...owner, allowedMachines: ['machine-a', 'machine-b'] })).status, 'answered');
});

test('A dispatched result follows the scope of its newly bound Forum worker', async t => {
  const { call, send, forum, stateStore } = fixture(t);
  const pending = await call('intake.submit', work);
  const task = await call('intake.decide', { intakeId: pending.intakeId, expectedRevision: 1, verdict: 'approved' });
  assert.equal(task.machineId, null);
  assert.equal(task.finalRoute.targetThreadId, null);
  stateStore.upsertSession({ sessionId: 'new-worker', machineId: 'machine-a' });
  forum.admitExecutionContract({ threadId: task.resultRef.threadId, activeSessionId: 'new-worker' });
  const otherMachine = { ...owner, allowedMachines: ['machine-b'] };
  assert.equal((await send('intake.get', { intakeId: task.intakeId }, otherMachine)).code, 'forbidden');
  assert.equal((await call('intake.tuning.summary', {}, otherMachine)).totalDecisions, 0);
});

test('Forum dispatch and history retain the intake owner and full machine scope', async t => {
  const { call, send, forum, intake } = fixture(t);
  const both = { ...owner, allowedMachines: ['machine-a', 'machine-b'] };
  const one = { ...owner, allowedMachines: ['machine-a'] };
  const pending = await intake.submitIntake({
    ...work, owner: owner.principal, machineId: 'machine-a',
    beforeCommit: () => ({ machineScope: ['machine-a', 'machine-b'] }),
  });
  const unsafe = forum.createThread({ owner: owner.principal, title: 'Unscoped task' });
  const decision = { intakeId: pending.intakeId, expectedRevision: 1, verdict: 'approved' };
  const rejected = await send('intake.decide', { ...decision, verdict: 'overridden',
    overrideRoute: { routeKind: 'continue_task', targetThreadId: unsafe.threadId } }, both);
  assert.equal(rejected.code, 'forbidden');
  assert.deepEqual(forum.listInputs(unsafe.threadId), []);
  const differentOwner = forum.createThread({ owner: other.principal, title: 'Separate owner',
    metadata: { machineId: 'machine-a', intakeMachineScope: ['machine-a', 'machine-b'] } });
  const crossOwner = await send('intake.decide', { ...decision, verdict: 'overridden',
    overrideRoute: { routeKind: 'continue_task', targetThreadId: differentOwner.threadId } }, admin);
  assert.equal(crossOwner.code, 'forbidden');
  assert.deepEqual(forum.listInputs(differentOwner.threadId), []);

  const task = await call('intake.decide', decision, both);
  const { threadId } = task.resultRef;
  const message = 'A private follow-up';
  const reply = await call('intake.submit', { message, requirements: { targetThreadId: threadId } }, both);
  await call('intake.decide', { ...decision, intakeId: reply.intakeId }, both);
  const history = await call('forum.threads.get', { threadId }, both);
  assert.equal(history.inputs[0].body, work.message);
  assert.equal(history.inputs[1].body, message);
  assert.deepEqual(history.inputs[1].intakeScope, { owner: owner.principal, machineId: null, machineScope: ['machine-a', 'machine-b'] });
  for (const actor of [one, other]) {
    assert.equal((await send('forum.threads.get', { threadId }, actor)).code, 'forbidden');
    assert.ok(!(await call('forum.threads.list', {}, actor)).some(record => record.threadId === threadId));
  }
});

test('Steering Card pages and mutations respect their parent Thread scope', async t => {
  const { call, send, forum } = fixture(t);
  const scopedA = { ...admin, allowedMachines: ['machine-a'] };
  const scopedB = { ...admin, allowedMachines: ['machine-b'] };
  const privateThread = forum.createThread({ owner: owner.principal, title: 'Private task', metadata: { intakeMachineScope: ['machine-a'] } });
  const visibleThread = forum.createThread({ owner: owner.principal, title: 'Visible task', metadata: { machineId: 'machine-b' } });
  const details = threadId => ({ threadId, title: 'Confirm plan', kind: 'standalone', contextBrief: 'Task details',
    questions: [{ id: 'confirm', type: 'boolean', prompt: 'Proceed?' }] });
  const emit = async (target, actor) => (await call('forum.steeringCards.emit', details(target.threadId), actor)).card.cardId;
  const hidden = await emit(privateThread, scopedA);
  const firstVisible = await emit(visibleThread, scopedB);
  await emit(privateThread, scopedA);
  const secondVisible = await emit(visibleThread, scopedB);
  const first = await call('forum.steeringCards.list', { limit: 1 }, scopedB);
  assert.deepEqual(first.cards.map(card => card.cardId), [firstVisible]);
  assert.notEqual(first.nextCursor, null);
  const last = await call('forum.steeringCards.list', { limit: 1, cursor: first.nextCursor }, scopedB);
  assert.deepEqual(last.cards.map(card => card.cardId), [secondVisible]);
  assert.equal(last.nextCursor, null);
  assert.deepEqual(await call('forum.steeringCards.list', { threadId: privateThread.threadId }, scopedB), { cards: [], nextCursor: null });
  assert.equal((await send('forum.steeringCards.emit', details(privateThread.threadId), scopedB)).code, 'forbidden');
  assert.equal((await send('forum.steeringCards.answer', { cardId: hidden, answers: { confirm: true } }, scopedB)).code, 'forbidden');
  assert.equal(forum.getSteeringCard(hidden).status, 'pending');
});

test('Forum events reach only subscribers authorized for the parent intake Thread', async t => {
  const { call, control } = fixture(t, { steeringDecisionHandlers: new Map([['review.confirm', {
    resolveRevisions: () => ({ proposalRevision: 1, targetRevisions: {} }),
    commit: () => ({ accepted: true }),
  }]]) });
  const scopedA = { ...admin, allowedMachines: ['machine-a'] };
  const scopedB = { ...admin, allowedMachines: ['machine-b'] };
  const item = await call('intake.submit', { ...work, machineId: 'machine-a' }, scopedA);
  const task = await call('intake.decide', { intakeId: item.intakeId, expectedRevision: item.revision, verdict: 'approved' }, scopedA);
  const { threadId } = task.resultRef;
  const visible = [];
  const denied = [];
  t.after(control.subscribeEvents(event => visible.push(event), scopedA));
  t.after(control.subscribeEvents(event => denied.push(event), scopedB));

  await call('forum.threads.setMode', { threadId, mode: 'Plan' }, scopedA);
  await call('forum.threads.postInput', { threadId, inputType: 'reply', body: 'Private follow-up' }, scopedA);
  const { card } = await call('forum.steeringCards.emit', {
    threadId, kind: 'standalone', title: 'Confirm plan', contextBrief: 'Task details', proposalAction: 'review.confirm',
    questions: [{ id: 'confirm', type: 'boolean', prompt: 'Proceed?' }],
  }, scopedA);
  await call('forum.steeringCards.answer', { cardId: card.cardId, answers: { confirm: true } }, scopedA);
  assert.deepEqual(visible.map(event => event.type), [
    'forum.thread.mode_changed', 'forum.input.posted', 'forum.steering_card.emitted', 'forum.steering_card.answered',
  ]);
  assert.ok(visible.every(event => event.threadId === threadId));
  assert.deepEqual(denied, []);
});

test('MCP lists and invokes intake operations from the same control schemas', async t => {
  const { call } = fixture(t, { statePolicy: { allowedPrincipals: ['operator'] } });
  const mcp = createControlMcpHandler({ controlClient: { call } });
  const listed = await mcp({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const tools = listed.result.tools.filter(tool => tool.name.startsWith('intake_'));
  assert.deepEqual(tools.map(tool => tool.name).sort(), [
    'intake_complete_answer', 'intake_decide', 'intake_get', 'intake_list', 'intake_policy_get', 'intake_policy_set', 'intake_retry_delivery', 'intake_submit',
    'intake_tuning_export', 'intake_tuning_list', 'intake_tuning_summary',
  ]);
  const result = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'intake_submit', arguments: question } });
  assert.equal(result.result.structuredContent.status, 'awaiting_approval');
  await call('intake.policy.set', { routeKind: 'instant_answer', approvalMode: 'auto_route', expectedRevision: 1 });
});

test('Future checkpointed WAL schema is refused without modifying bytes or blocking the Hub', async t => {
  const dir = fixtureDir(t);
  const path = join(dir, 'intake.sqlite');
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA synchronous = OFF; PRAGMA journal_mode = WAL;
    CREATE TABLE intake_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    INSERT INTO intake_meta VALUES ('schemaVersion', '99');`);
  db.close();
  const before = readFileSync(path);
  assert.throws(() => openRoutingIntakeStore(path), { code: 'unsupported-schema' });
  assert.deepEqual(readFileSync(path), before);
  assert.deepEqual(readdirSync(dir), ['intake.sqlite']);
  const diagnostics = [];
  const stateStore = createGatewayStateStore();
  const hub = createGatewayHub({
    verifyAuth: () => false, stateStore, routingIntakeStorePath: path, onStateError: (error, context) => diagnostics.push([error, context]),
  });
  t.after(async () => { await hub.close(); stateStore.close(); });
  assert.equal(hub.routingIntakeStore, null);
  assert.equal(hub.routingIntakeStoreError.code, 'unsupported-schema');
  assert.ok(diagnostics.some(([error, context]) => error.code === 'unsupported-schema' && context.op === 'intake.open'));
  assert.equal(hub.stateStore.closed, false);
  assert.deepEqual(readFileSync(path), before);
  assert.deepEqual(readdirSync(dir), ['intake.sqlite']);
});

test('[os-boundary] Snapshots capture the committed tuning dataset while the source stays open', {
  skip: process.platform === 'win32' && 'Windows snapshot ACLs require the platform helper process',
}, async t => {
  const dir = fixtureDir(t);
  const path = join(dir, 'intake.sqlite');
  const intake = openRoutingIntakeStore(path);
  t.after(() => intake.close());
  const item = await intake.submitIntake({ ...work, owner: 'operator' });
  intake.decideIntake({ intakeId: item.intakeId, actorPrincipal: 'operator', expectedRevision: 1, verdict: 'dismissed' });
  const databaseCopy = snapshotRoutingIntakeDatabase(path, join(dir, 'copy.sqlite'));
  const storeCopy = intake.snapshot(join(dir, 'store-copy.sqlite'));
  for (const snapshot of [databaseCopy, storeCopy]) {
    assert.equal(statSync(snapshot).mode & 0o777, 0o600);
    const restored = openRoutingIntakeStore(snapshot);
    try { assert.equal(restored.exportTuningDataset().decisions[0].verdict, 'dismissed'); }
    finally { restored.close(); }
  }
});

test('Future schema committed only to WAL does not create missing sidecars', {
  skip: process.platform === 'win32' && 'Windows private staging requires the platform helper process',
}, t => {
  const dir = fixtureDir(t);
  const writer = join(dir, 'writer.sqlite');
  const path = join(dir, 'intake.sqlite');
  const db = new DatabaseSync(writer);
  try {
    db.exec(`PRAGMA synchronous = OFF; PRAGMA journal_mode = WAL;
      CREATE TABLE intake_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO intake_meta VALUES ('schemaVersion', '1');
      PRAGMA wal_checkpoint(TRUNCATE);
      UPDATE intake_meta SET value = '99';`);
    copyFileSync(writer, path);
    copyFileSync(`${writer}-wal`, `${path}-wal`);
  } finally { db.close(); }
  const before = [readFileSync(path), readFileSync(`${path}-wal`)];
  assert.throws(() => openRoutingIntakeStore(path), { code: 'unsupported-schema' });
  assert.deepEqual([readFileSync(path), readFileSync(`${path}-wal`)], before);
  assert.deepEqual(readdirSync(dir).filter(name => name.startsWith('intake') || name.startsWith('.intake')), ['intake.sqlite', 'intake.sqlite-wal']);
});

async function createBackupIntake(statePath) {
  const store = openRoutingIntakeStore(`${statePath}.intake.sqlite`, { now: clock });
  const submission = { ...question, owner: 'operator', idempotencyKey: 'source-key' };
  try {
    const item = await store.submitIntake(submission);
    const decision = { intakeId: item.intakeId, expectedRevision: 1, verdict: 'approved', actorPrincipal: item.owner, idempotencyKey: 'decision-key' };
    const approved = store.decideIntake(decision);
    const complete = { intakeId: item.intakeId, expectedRevision: approved.revision, actorPrincipal: item.owner,
      answerText: 'The answer', idempotencyKey: 'answer-key' };
    const answered = store.completeInstantAnswer(complete);
    const policy = store.setPolicy({ routeKind: 'instant_answer', approvalMode: 'auto_route', minConfidence: 0.7,
      expectedRevision: 1, actorPrincipal: item.owner });
    return { submission, decision, complete, answered, policy };
  } finally { store.close(); }
}

async function assertBackupIntake(path, { submission, decision, complete, answered, policy }) {
  const store = openRoutingIntakeStore(path);
  try {
    assert.deepEqual(store.getIntake(answered.intakeId), answered);
    assert.deepEqual(await store.submitIntake(submission), answered);
    assert.deepEqual(store.decideIntake(decision), answered);
    assert.deepEqual(store.completeInstantAnswer(complete), answered);
    assert.deepEqual(store.getPolicy().find(row => row.routeKind === policy.routeKind), policy);
    assert.equal(store.getTuningSummary().approved, 1);
    assert.equal(store.listIntake().items.length, 1);
  } finally { store.close(); }
}

test('State backup preserves intake replay keys and linked queue items, and requires both companions', {
  skip: process.platform === 'win32' && 'Windows private SQLite snapshots use the platform helper process',
}, async t => {
  const dir = fixtureDir(t);
  const statePath = join(dir, 'state.json');
  const state = createGatewayStateStore({ statePath });
  const queue = openAgentQueueStore(`${statePath}.agent-queues.sqlite`);
  let original;
  let queued;
  let backup;
  try {
    original = await createBackupIntake(statePath);
    queued = queue.enqueue({ sessionId: 'session-a', owner: 'operator', threadId: 'task-a',
      intakeId: original.answered.intakeId, title: 'Follow up on the answer' });
    backup = state.createBackup();
  } finally { queue.close(); state.close(); }
  assert.equal(backup.intakeBackupPath, `${backup.backupPath}.intake.sqlite`);
  assert.equal(backup.agentQueueBackupPath, `${backup.backupPath}.agent-queues.sqlite`);
  const metadata = JSON.parse(readFileSync(backup.backupPath, 'utf8')).gatewayBackup;
  assert.equal(metadata.intakeSnapshot, true);
  assert.equal(metadata.agentQueueSnapshot, true);
  const restored = restoreGatewayStateBackup({ backupPath: backup.backupPath, statePath: join(dir, 'restored', 'state.json') });
  await assertBackupIntake(restored.routingIntakeStorePath, original);
  const restoredQueue = openAgentQueueStore(restored.agentQueueStorePath);
  try { assert.deepEqual(restoredQueue.get(queued.queueItemId), queued); }
  finally { restoredQueue.close(); }
  rmSync(backup.intakeBackupPath);
  assert.throws(() => restoreGatewayStateBackup({ backupPath: backup.backupPath, statePath: join(dir, 'missing', 'state.json') }),
    { code: 'incomplete-backup' });
});

test('Whole-system restore preserves intake decisions, policy, and retry keys beside Gateway state', {
  skip: process.platform === 'win32' && 'Windows private SQLite snapshots use the platform helper process',
}, async t => {
  const dir = fixtureDir(t);
  const statePath = join(dir, 'state.json');
  const state = createGatewayStateStore({ statePath });
  state.upsertMachine({ machineId: 'worker' });
  state.close();
  const original = await createBackupIntake(statePath);
  const backupKey = Buffer.alloc(32, 7);
  const { envelope, manifest } = await createWholeSystemBackup({ tier1: { statePath }, backupKey });
  assert.ok(manifest.intake.sizeBytes > 0);
  const restored = await restoreWholeSystemBackup({ archiveBuffer: envelope, targetDir: join(dir, 'restored'), backupKey });
  assert.equal(restored.paths.routingIntakeStorePath, `${restored.paths.tier1Path}.intake.sqlite`);
  await assertBackupIntake(restored.paths.routingIntakeStorePath, original);
});

test('Archive cuts reject intake changes without Forum and changes to either database in a joint cut', () => {
  const identity = { dev: 1n, ino: 2n };
  const stable = { identity, version: 1, observe: () => ({ identity, version: 1 }) };
  const updated = { ...stable, observe: () => ({ identity, version: 2 }) };
  const replaced = { ...stable, observe: () => ({ identity: { dev: 1n, ino: 3n }, version: 1 }) };
  const appeared = { identity: undefined, observe: stable.observe };
  assert.doesNotThrow(() => assertRoutingBackupCutUnchanged({ forum: stable, intake: stable }));
  assert.throws(() => assertRoutingBackupCutUnchanged({ intake: updated }), /routing intake SQLite changed/u);
  assert.throws(() => assertRoutingBackupCutUnchanged({ forum: stable, intake: replaced }), /routing intake SQLite changed/u);
  assert.throws(() => assertRoutingBackupCutUnchanged({ forum: updated, intake: stable }), /Forum SQLite changed/u);
  assert.throws(() => assertRoutingBackupCutUnchanged({ forum: appeared, intake: stable }), /Forum SQLite changed/u);
});
