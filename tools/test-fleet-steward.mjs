import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { openAgendaScheduler } from '../modules/gateway/agenda-scheduler.mjs';
import { openAgentQueueStore, withAgentQueueReader } from '../modules/gateway/agent-queues.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler } from '../modules/gateway/control-mcp.mjs';
import { openForgeStore } from '../modules/gateway/forge-store.mjs';
import { openForumStore } from '../modules/gateway/forum-store.mjs';
import { openRoutinesAndInboxStore } from '../modules/gateway/routines-and-inbox.mjs';
import { openRoutingIntakeStore, withRoutingIntakeReader } from '../modules/gateway/routing-intake.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const owner = { principal: 'owner@example.org', allowedMachines: ['node-a'] };
const other = { principal: 'other@example.org', allowedMachines: ['node-a'] };
const admin = { ...other, roles: ['admin'] };
const remote = { ...admin, allowedMachines: ['node-b'] };
const actor = owner.principal;
const blockerInfo = { kind: 'awaiting-review', detail: { check: 'build' } };

function fixture(t) {
  const state = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  const queue = openAgentQueueStore(':memory:');
  const intake = openRoutingIntakeStore();
  const agenda = openAgendaScheduler(':memory:');
  const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
  forge.bindGatewayState(state, { getForumStore: () => forum });
  t.after(() => [forge, agenda, intake, queue, forum, state].forEach(store => store.close()));
  const control = createControlPlane({ stateStore: state, agentQueueStore: queue, routingIntakeStore: intake,
    getForumStore: () => forum, getAgendaScheduler: () => agenda, getForgeStore: () => forge, listLiveProviders: () => [] });
  const call = (op, params = {}, caller = owner) => control.dispatch({ op, params }, caller);
  const steward = (name, args, caller) => call(`steward.${name}`, args, caller);
  const result = async (name, args, caller) => {
    const reply = await steward(name, args, caller);
    assert.equal(reply.ok, true, `${name}: ${reply.code} ${reply.message}`);
    return reply.result;
  };
  const session = (sessionId, extras = {}) => state.upsertSession({ sessionId, machineId: 'node-a', owner: actor,
    status: 'idle', provider: 'ahp', ...extras });
  const thread = (threadId, extras = {}) => forum.createThread({ threadId, title: threadId, owner: actor, mode: 'Autopilot',
    metadata: { machineId: 'node-a' }, ...extras });
  const enqueue = (sessionId, threadId, args = {}) => queue.enqueue({
    owner: actor, machineId: 'node-a', title: threadId, sessionId, threadId, ...args,
  });
  const status = (item, value) => queue.updateStatus({ actor, queueItemId: item.queueItemId,
    expectedRevision: item.revision, status: value, ...(value === 'waiting' ? { blockerInfo } : {}) });
  const card = threadId => forum.emitSteeringCard({ threadId, kind: 'standalone', title: 'Review the plan', contextBrief: 'The plan is ready.',
    questions: [{ id: 'confirm', type: 'boolean', prompt: 'Proceed?' }] });
  const submit = extras => intake.submitIntake({ owner: actor, machineId: 'node-a', message: 'Implement the plan', ...extras });
  return { state, forum, intake, queue, forge, agenda, control, call, steward, result, session, thread, enqueue, status, card, submit };
}

test('agent context is source-scrubbed, additive, revision-gated and emits only scoped events', async t => {
  const f = fixture(t);
  const session = f.session('agent-a', { metadata: { extension: { retained: true } } });
  const deliveries = [[], [], [], []];
  for (const [i, caller] of [owner, other, remote, admin].entries()) {
    t.after(f.control.subscribeEvents(event => deliveries[i].push(event), caller));
  }
  const args = { sessionId: session.sessionId, expectedRevision: session.revision, specialties: ['C++', 'Node.js'],
    activitySummary: 'Reviewing the plan\npassword=example-value\n\\\\files.example.org\\share\\private folder\\file' };
  const updated = await f.result('updateAgentContext', args);
  assert.deepEqual(updated.specialties, ['C++', 'Node.js']);
  assert.match(updated.activitySummary, /Reviewing the plan.*REDACTED/u);
  assert.doesNotMatch(updated.activitySummary, /[\r\n]|example-value|files\.example|private folder/u);
  const stored = f.state.getSession(session.sessionId);
  assert.equal(stored.metadata.stewardContext.activitySummary, updated.activitySummary);
  assert.deepEqual(stored.metadata.extension, { retained: true });
  assert.equal(stored.lastHeartbeatAt, session.lastHeartbeatAt);
  assert.equal((await f.steward('updateAgentContext', args)).ok, false);
  assert.equal((await f.steward('updateAgentContext', { ...args, expectedRevision: updated.revision }, remote)).code, 'forbidden');
  assert.equal((await f.steward('updateAgentContext', { ...args, expectedRevision: updated.revision, specialties: ['api_key'] })).code, 'invalid-input');
  assert.deepEqual(deliveries.map(events => events.map(event => event.type)),
    [['steward.agent_context_updated'], [], [], ['steward.agent_context_updated']]);
  assert.equal((await f.result('snapshot')).agents[0].activitySummary, updated.activitySummary);
  t.mock.method(f.state, 'getSession', () => ({ ...stored, schemaVersion: 2 }));
  assert.equal((await f.steward('updateAgentContext', { ...args, expectedRevision: updated.revision })).code, 'incompatible-schema');
});

test('audit separates uncovered work from live, scheduled, steering, approval, and resolved work', async t => {
  const f = fixture(t);
  f.session('worker-a', { status: 'active' });
  f.session('worker-b', { status: 'starting' });
  f.session('worker-c', { status: 'closed' });
  for (const id of ['unowned', 'queued', 'active-item', 'waiting', 'scheduled', 'dependency', 'steered', 'returned', 'orphaned']) f.thread(id);
  f.thread('discussion', { mode: 'Discuss', initialBody: 'New question' });
  f.thread('answered-discussion', { mode: 'Discuss' });
  for (const [id, conversationStatus, executionStatus] of [
    ['resolved', 'resolved', 'unadmitted'], ['archived', 'archived', 'unadmitted'],
    ['verified', 'open', 'verified'], ['parked', 'open', 'parked'],
    ['evaluator', 'open', 'awaiting-eval'], ['answered-discussion', 'awaiting-operator', 'unadmitted'],
  ]) {
    const current = f.forum.getThread(id) ?? f.thread(id);
    const record = { ...current, conversationStatus, executionStatus };
    const iterate = f.forum.iterateThreads.bind(f.forum);
    f.forum.iterateThreads = function* () { for (const row of iterate()) yield row.threadId === id ? record : row; };
  }
  f.state.upsertThread({ threadId: 'bound', owner: actor, activeSessionId: 'worker-b', metadata: { machineId: 'node-a' } });
  f.enqueue('worker-a', 'queued');
  f.status(f.enqueue('worker-a', 'active-item'), 'active');
  f.status(f.enqueue('worker-a', 'waiting'), 'waiting');
  const returned = f.status(f.status(f.enqueue('worker-c', 'returned'), 'waiting'), 'returned');
  const orphaned = f.enqueue('worker-c', 'orphaned');
  f.agenda.admitAgendaItem({ itemId: 'schedule-a', threadId: 'scheduled', mode: 'Autopilot' });
  f.agenda.admitAgendaItem({ itemId: 'schedule-b', threadId: 'dependency', mode: 'Autopilot', dependsOn: ['schedule-a'] });
  await f.card('steered');
  const pending = await f.submit();
  const approved = await f.submit({ message: 'Build the sample', requirements: { dedicatedAgent: true } });
  f.intake.decideIntake({ intakeId: approved.intakeId, actorPrincipal: actor, expectedRevision: approved.revision, verdict: 'approved' });
  const undelivered = await f.submit({ message: 'Update the active Task', requirements: { targetThreadId: 'active-item' } });
  f.intake.decideIntake({ intakeId: undelivered.intakeId, actorPrincipal: actor, expectedRevision: undelivered.revision, verdict: 'approved' });
  const audit = await f.result('auditUnattended');
  const found = new Map(audit.unattendedPosts.map(item => [item.id, item]));
  assert.deepEqual(new Set(found.keys()), new Set(['unowned', 'discussion', 'returned', 'orphaned',
    returned.queueItemId, orphaned.queueItemId, approved.intakeId, undelivered.intakeId]));
  assert.deepEqual(found.get(returned.queueItemId).blockerInfo, blockerInfo);
  assert.equal(found.get(orphaned.queueItemId).reason, 'queue_session_not_live');
  assert.equal(found.get(approved.intakeId).requirements.dedicatedAgent, true);
  const master = await f.result('masterAgenda');
  assert.equal(master.pendingRouteApprovals[0].id, pending.intakeId);
  assert.equal(master.pendingSteeringCards[0].threadId, 'steered');
  assert.ok(master.blockedAndStalled.some(item => item.threadId === 'waiting' && item.blockerInfo.kind === blockerInfo.kind));
  assert.equal(master.agentQueues[0].loadScore, 3.5);
  assert.equal((await f.result('proposeAssignment', { intakeId: approved.intakeId })).recommendedAction, 'spawn_dedicated');
});

test('a routine waiting for evidence covers its Task; an escalation appears in the Master Agenda', async t => {
  const f = fixture(t);
  const routines = openRoutinesAndInboxStore(':memory:');
  t.after(() => routines.close());
  f.state.upsertHost({ hostId: 'host-a', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online', owner: actor });
  for (const [id, verdict] of [['wait', 'not-yet'], ['escalation', 'cannot-verify']]) {
    f.thread(`task-${id}`);
    f.session(`worker-${id}`, { metadata: { hostId: 'host-a' } });
    routines.registerRoutine({ routineId: id, title: id, owner: actor, machineScope: ['node-a'], sourceThreadId: `task-${id}` });
    const { occurrence } = await routines.startOccurrence({ routineId: id, scheduleSlotKey: 'example',
      spawnFreshSessionFn: () => ({ sessionId: `worker-${id}` }) });
    await routines.evaluateOccurrence({ occurrenceId: occurrence.occurrenceId, executionRevision: 1, artifactRevision: 1,
      evidence: { check: 'example' }, evaluateFn: () => verdict });
  }
  const control = createControlPlane({ stateStore: f.state, listLiveProviders: () => [],
    readStewardCompanions: read => read({ forumStore: f.forum, routinesStore: routines }) });
  const reply = await control.dispatch({ op: 'steward.masterAgenda' }, owner);
  assert.equal(reply.ok, true, reply.message);
  assert.deepEqual(reply.result.unattended.map(item => item.threadId), ['task-escalation']);
  assert.deepEqual(reply.result.blockedAndStalled.map(item => item.kind), ['routine_exception']);
  const limited = await control.dispatch({ op: 'steward.masterAgenda' }, remote);
  assert.deepEqual(limited.result.blockedAndStalled, []);
});

test('proposal enforces inherited dedication and specialties before ranking load and Task affinity', async t => {
  const f = fixture(t);
  const profile = (...specialties) => ({ stewardContext: { specialties } });
  f.session('agent-heavy', { status: 'active', metadata: profile('C++') });
  f.session('agent-fresh', { metadata: profile('c++') });
  f.session('agent-general', { metadata: profile('CI') });
  f.session('agent-offline', { status: 'suspended', metadata: profile('C++') });
  const affinity = f.session('agent-affinity', { status: 'active', metadata: profile('TypeScript') });
  f.session('agent-other', { status: 'active', metadata: profile('TypeScript') });
  f.session('agent-exclusive', { status: 'active', metadata: profile('TypeScript') });
  f.session('agent-saturated', { status: 'idle', metadata: profile('TypeScript') });
  f.thread('dedicated', { metadata: { machineId: 'node-a', requirements: { dedicatedAgent: true, requiredSpecialty: ['C++'] } } });
  f.thread('follow-up');
  f.state.recordVerifiedTaskAdmission(affinity.sessionId, 'follow-up', affinity.revision);
  f.thread('exclusive');
  f.enqueue('agent-exclusive', 'exclusive', { assignmentMode: 'dedicated' });
  for (let i = 0; i < 6; i++) f.enqueue('agent-saturated', 'follow-up');
  const dedicated = await f.result('proposeAssignment', { threadId: 'dedicated', requirements: { dedicatedAgent: false } });
  assert.equal(dedicated.recommendedAction, 'assign_dedicated');
  assert.equal(dedicated.assignmentMode, 'dedicated');
  assert.equal(dedicated.targetSessionId, 'agent-fresh');
  f.state.updateSessionStatus('agent-fresh', { status: 'active' });
  const spawn = await f.result('proposeAssignment', { threadId: 'dedicated' });
  assert.equal(spawn.recommendedAction, 'spawn_dedicated');
  assert.deepEqual(spawn.missingSpecialties, ['C++']);
  const queued = await f.result('proposeAssignment', { threadId: 'follow-up', requirements: { requiredSpecialty: ['TypeScript'] } });
  assert.equal(queued.targetSessionId, 'agent-affinity');
  assert.deepEqual(queued.candidates.map(item => item.sessionId), ['agent-affinity', 'agent-other']);
  const excluded = await f.result('proposeAssignment', { threadId: 'follow-up', requirements: {
    requiredSpecialty: ['TypeScript'], excludeAuthor: true, authorSessionId: 'agent-affinity',
  } });
  assert.equal(excluded.targetSessionId, 'agent-other');
  f.session('agent-lighter', { metadata: profile('CI') });
  f.enqueue('agent-general', 'follow-up');
  const byLoad = await f.result('proposeAssignment', { threadId: 'follow-up', requirements: { requiredSpecialty: ['CI'] } });
  assert.equal(byLoad.targetSessionId, 'agent-lighter');
});

test('apply reuses queue authorization and persisted enqueue/reassign replay guards', async t => {
  const f = fixture(t);
  f.session('agent-a');
  f.session('agent-b');
  f.session('agent-remote', { machineId: 'node-b' });
  f.session('agent-other', { owner: other.principal });
  f.thread('needs-worker', { metadata: { machineId: 'node-a', assignmentMode: 'dedicated' } });
  const args = { sessionId: 'agent-a', threadId: 'needs-worker', assignmentMode: 'queued', idempotencyKey: 'assign-first' };
  assert.equal((await f.steward('applyAssignment', args)).code, 'dedicated-agent-required');
  assert.equal((await f.steward('applyAssignment', { ...args, operatorOverride: true })).code, 'forbidden');
  const applied = await f.result('applyAssignment', { ...args, assignmentMode: 'dedicated' });
  assert.deepEqual(await f.result('applyAssignment', { ...args, assignmentMode: 'dedicated' }), applied);
  assert.equal(f.queue.list({ sessionId: args.sessionId }).length, 1);
  assert.equal((await f.steward('applyAssignment', { ...args, sessionId: 'agent-remote' }, admin)).code, 'forbidden');
  assert.equal((await f.steward('applyAssignment', { ...args, sessionId: 'agent-other' }, admin)).code, 'forbidden');
  const denied = await f.steward('applyAssignment', { ...args, machineId: 'node-b' }, admin);
  assert.equal(denied.code, 'forbidden');
  const returned = f.status(applied, 'returned');
  const move = { queueItemId: returned.queueItemId, sessionId: 'agent-b', expectedRevision: returned.revision,
    idempotencyKey: 'move-returned', assignmentMode: 'queued' };
  assert.equal((await f.steward('applyAssignment', move)).code, 'dedicated-agent-required');
  const reassigned = await f.result('applyAssignment', { ...move, operatorOverride: true }, admin);
  assert.deepEqual(await f.result('applyAssignment', { ...move, operatorOverride: true }, admin), reassigned);
  assert.equal(reassigned.status, 'queued');
  assert.equal(reassigned.revision, returned.revision + 1);
  assert.equal((await f.steward('applyAssignment', { ...move, reason: 'Different payload', operatorOverride: true }, admin)).code, 'idempotency-conflict');
});

test('snapshot and Master Agenda join only authorized sessions, custody and work before pagination', async t => {
  const f = fixture(t);
  for (const [tag, machineId, principal] of [['visible', 'node-a', actor], ['remote', 'node-b', actor], ['other', 'node-a', other.principal]]) {
    const sessionId = `agent-${tag}`;
    const owner = principal;
    const threadId = `task-${tag}`;
    const venueId = `venue-${tag}`;
    const session = f.session(sessionId, { machineId, owner });
    f.thread(threadId, { owner, metadata: { machineId } });
    f.state.recordVerifiedTaskAdmission(sessionId, threadId, session.revision);
    f.thread(`unattended-${tag}`, { owner, metadata: { machineId } });
    f.state.upsertVenue({ venueId, prefix: `demo_${tag}`, owner, machineId, workspace: '/workspace/example' });
    f.state.attachVenue({ venueId, sessionId, runtimeConfirmed: true });
    f.state.upsertClaim({ sessionId, machineId, owner, resourceKind: 'worktree', resourceId: `work-${tag}`, dirtyState: 'dirty' });
    const repo = f.forge.upsertRepo({ repoKey: 'github:github.com/example/app' });
    f.state.upsertClaim({ sessionId, machineId, owner, resourceKind: 'worktree', resourceId: `branch-${tag}`, repo: repo.repoKey,
      branch: tag }, { forgeBranch: { repoKey: repo.repoKey, branch: tag } });
    const pr = await f.call('prs.open', { repo: repo.repoKey, title: `PR ${tag}`, headRef: tag, threadId: sessionId },
      { principal: owner, allowedMachines: [machineId] });
    assert.equal(pr.ok, true, pr.message);
    f.enqueue(sessionId, threadId, { machineId, owner });
    await f.submit({ title: `intake-${tag}`, owner, machineId });
    await f.card(threadId);
  }
  f.state.upsertClaim({ sessionId: 'agent-visible', machineId: 'node-b', owner: actor,
    resourceKind: 'worktree', resourceId: 'cross-machine', dirtyState: 'dirty' });
  f.enqueue('agent-visible', 'task-remote');
  const listPrs = f.forge.listPrs.bind(f.forge);
  t.mock.method(f.forge, 'listPrs', (...args) => listPrs(...args).map(pr => ({ ...pr, checks: [{ state: 'success' }] })));
  const snapshot = await f.result('snapshot');
  assert.deepEqual(snapshot.agents.map(item => item.sessionId), ['agent-visible']);
  const [agent] = snapshot.agents;
  assert.equal(agent.attachedVenues[0].venueId, 'venue-visible');
  assert.equal(agent.queue.items[0].threadId, 'task-visible');
  assert.equal(agent.queue.queuedCount, 1);
  assert.deepEqual(agent.obligations.openPrs.map(pr => [pr.title, pr.reviewDecision, pr.checksState]), [['PR visible', 'REVIEW_REQUIRED', 'passed']]);
  assert.equal(agent.obligations.claims.find(claim => claim.dirtyState === 'dirty').resourceId, 'work-visible');
  assert.equal(agent.obligations.pendingSteeringCards[0].threadId, 'task-visible');
  assert.equal(agent.loadScore, 3);
  assert.equal(snapshot.counts.openPrs, 1);
  assert.equal(snapshot.counts.dirtyClaims, 1);
  const limited = await f.result('masterAgenda', { limit: 1 }, admin);
  assert.equal(limited.unattended.length, 1);
  assert.equal(limited.nextOffsets.unattended, 1);
  assert.doesNotMatch(JSON.stringify(limited), /-remote|PR remote/u);
  const page = await f.result('masterAgenda', { limit: 1, offset: limited.nextOffsets.unattended }, admin);
  assert.notEqual(page.unattended[0].id, limited.unattended[0].id);
  const scoped = await f.result('snapshot', {}, admin);
  assert.deepEqual(scoped.agents.map(item => item.sessionId), ['agent-other', 'agent-visible']);
  assert.equal(scoped.counts.openPrs, 2);
  assert.equal(scoped.counts.pendingApprovals, 2);
  assert.equal(scoped.counts.pendingSteeringCards, 2);
  assert.equal((await f.steward('snapshot', { limit: 201 })).code, 'invalid-input');
});

test('read-only probes create no companion files and fail closed on invalid configured storage', async t => {
  const dir = mkdtempSync('steward-test-');
  const state = createGatewayStateStore();
  t.after(() => { state.close(); rmSync(dir, { recursive: true, force: true }); });
  const queuePath = join(dir, 'queue.sqlite');
  const intakePath = join(dir, 'intake.sqlite');
  const guarded = createControlPlane({ stateStore: state, listLiveProviders: () => [],
    getAgentQueueStore: () => assert.fail('Read opened the queue writer'),
    getRoutingIntakeStore: () => assert.fail('Read opened the intake writer'),
    getForumStore: () => assert.fail('Read opened the Forum writer'),
    readAgentQueueStore: read => withAgentQueueReader(queuePath, read),
    readStewardCompanions: read => withRoutingIntakeReader(intakePath, routingIntakeStore => read({ routingIntakeStore })),
  });
  const handler = createControlMcpHandler({ controlClient: { call: (op, params) => guarded.dispatch({ op, params }, owner) } });
  const { result } = await handler({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.equal(result.tools.filter(tool => tool.name.startsWith('aperture_steward_')).length, 6);
  for (const op of ['snapshot', 'masterAgenda', 'auditUnattended', 'proposeAssignment']) {
    const reply = await guarded.dispatch({ op: `steward.${op}` }, owner);
    assert.equal(reply.ok, true, reply.message);
  }
  assert.deepEqual(readdirSync(dir), []);
  const unavailable = createControlPlane({ stateStore: state, listLiveProviders: () => [],
    readStewardCompanions: read => withRoutingIntakeReader(dir, routingIntakeStore => read({ routingIntakeStore })),
  });
  assert.equal((await unavailable.dispatch({ op: 'steward.proposeAssignment' }, owner)).code, 'unsafe-path');
  assert.deepEqual(readdirSync(dir), []);
});

test('all steward calls refuse standby before consulting live companion state', async t => {
  for (const options of [{ readOnly: true }, { standby: true }]) {
    const state = createGatewayStateStore(options);
    t.after(() => state.close());
    const control = createControlPlane({ stateStore: state, listLiveProviders: () => [],
      readStewardCompanions: () => assert.fail('Read reached a live companion on standby') });
    for (const op of ['snapshot', 'masterAgenda', 'auditUnattended', 'proposeAssignment', 'applyAssignment', 'updateAgentContext']) {
      assert.equal((await control.dispatch({ op: `steward.${op}` }, owner)).code, 'standby-writer');
    }
  }
});
