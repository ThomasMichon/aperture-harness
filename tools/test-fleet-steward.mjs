import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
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
const profile = (...specialties) => ({ stewardContext: { specialties } });

function probeDirectory(t) {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-steward-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function smallFixture(t, options = {}) {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], ...options });
  const request = (name, params) => control.dispatch({ op: `steward.${name}`, params }, owner);
  const result = async (name, params) => {
    const reply = await request(name, params);
    assert.equal(reply.ok, true, reply.message);
    return reply.result;
  };
  const session = (sessionId, extras = {}) => state.upsertSession({ sessionId, machineId: 'node-a', owner: actor,
    status: 'idle', provider: 'ahp', ...extras });
  const task = (threadId, extras = {}) => state.upsertThread({ threadId, owner: actor, metadata: { machineId: 'node-a' }, ...extras });
  return { state, request, result, session, task };
}

function attest(state, session, threadId, principal, lineageId) {
  state.updateSessionStatus(session.sessionId, { status: session.status,
    agendaProvenance: { threadId, agentPrincipal: principal, lineageId, prHeadSha: 'a'.repeat(40) } });
}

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
    routines.registerRoutine({ routineId: id, title: id, owner: actor, machineScope: ['node-a'], sourceThreadId: `task-${id}` });
    const { occurrence } = await routines.startOccurrence({ routineId: id, scheduleSlotKey: 'example',
      spawnFreshSessionFn: ({ occurrenceId }) => f.session(`worker-${id}`, { metadata: { hostId: 'host-a', occurrenceId } }) });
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
  f.session('agent-heavy', { status: 'active', metadata: profile('C++') });
  f.session('agent-fresh', { metadata: profile('c++') });
  f.session('agent-general', { metadata: profile('CI') });
  f.session('agent-offline', { status: 'suspended', metadata: profile('C++') });
  const affinity = f.session('agent-affinity', { status: 'active', metadata: profile('TypeScript') });
  const independent = f.session('agent-other', { status: 'active', metadata: profile('TypeScript') });
  f.session('agent-exclusive', { status: 'active', metadata: profile('TypeScript') });
  f.session('agent-saturated', { status: 'idle', metadata: profile('TypeScript') });
  f.thread('dedicated', { metadata: { machineId: 'node-a', requirements: { dedicatedAgent: true, requiredSpecialty: ['C++'] } } });
  f.thread('follow-up');
  attest(f.state, affinity, 'follow-up', 'author-agent', 'lineage-a');
  attest(f.state, independent, 'follow-up', 'review-agent', 'lineage-b');
  f.state.recordVerifiedTaskAdmission(affinity.sessionId, 'follow-up', f.state.getSession(affinity.sessionId).revision);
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
  const { openPosts } = await f.result('snapshot');
  const post = openPosts.find(post => post.kind === 'returned_queue_item' && post.id === returned.queueItemId);
  const move = { queueItemId: post.queueItemId, sessionId: 'agent-b', expectedRevision: post.revision,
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
  const dir = probeDirectory(t);
  const state = createGatewayStateStore();
  t.after(() => state.close());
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

describe('Fleet Steward regressions', () => {
  test('proposal and application require trusted Agenda author and reviewer provenance', async t => {
    const agenda = { listItems: () => [{ threadId: 'review-task', status: 'queued', excludeAuthor: true, authorSessionId: 'author' }] };
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const f = smallFixture(t, { getAgendaScheduler: () => agenda, agentQueueStore: queue });
    f.task('review-task');
    attest(f.state, f.session('author'), 'review-task', 'author-agent', 'lineage-a');
    attest(f.state, f.session('same-lineage'), 'review-task', 'successor-agent', 'lineage-a');
    attest(f.state, f.session('same-principal'), 'review-task', 'author-agent', 'lineage-b');
    attest(f.state, f.session('independent'), 'review-task', 'review-agent', 'lineage-b');
    f.session('unproven');
    const proposal = await f.result('proposeAssignment', { threadId: 'review-task', preferredSessionId: 'same-lineage' });
    assert.deepEqual(proposal.candidates.map(item => item.sessionId), ['independent']);
    const args = { threadId: 'review-task', idempotencyKey: 'assign-review' };
    for (const sessionId of ['same-lineage', 'unproven']) {
      assert.equal((await f.request('applyAssignment', { ...args, sessionId })).code, 'forbidden');
    }
    assert.equal((await f.result('applyAssignment', { ...args, sessionId: 'independent' })).sessionId, 'independent');
  });

  test('a configured non-file companion under the temporary root is not rewritten by a probe', t => {
    const dir = probeDirectory(t);
    assert.throws(() => withAgentQueueReader(dir, () => assert.fail('A directory reached the SQLite reader')), { code: 'unsafe-path' });
    assert.deepEqual(readdirSync(dir), []);
  });

  test('applying a proposal persists specialties, exit criteria, dedication and priority from every source', async t => {
    const queue = openAgentQueueStore(':memory:');
    const intake = openRoutingIntakeStore();
    t.after(() => { queue.close(); intake.close(); });
    const incoming = await intake.submitIntake({ owner: actor, message: 'Implement the example', machineId: 'node-a',
      requirements: { dedicatedAgent: true, requiredSpecialty: ['CI'], exitCriteria: ['Checks pass'], priority: 83 } });
    const approved = intake.decideIntake({ intakeId: incoming.intakeId, actorPrincipal: actor, expectedRevision: incoming.revision, verdict: 'approved' });
    const task = {
      threadId: 'task', title: 'Review the sample', owner: actor, mode: 'Autopilot', conversationStatus: 'open',
      externalOrigin: { intakeId: incoming.intakeId }, metadata: { machineId: 'node-a', requirements: { requiredSpecialty: ['Node.js'] } },
      contract: { requiredSpecialty: ['C++'], exitCriteria: ['Build the sample'] },
    };
    const forum = { getThread: () => task, iterateThreads: () => [task], getWorkerBinding: () => null,
      listSteeringCards: () => ({ cards: [], nextCursor: null }) };
    intake.markDispatched({ intakeId: incoming.intakeId, expectedRevision: approved.revision, status: 'dispatched', resultRef: { threadId: task.threadId } });
    const f = smallFixture(t, { agentQueueStore: queue, routingIntakeStore: intake, getForumStore: () => forum });
    f.session('partial', { metadata: profile('Node.js', 'CI', 'Playwright') });
    f.session('specialist', { metadata: profile('Node.js', 'CI', 'Playwright', 'C++') });
    const request = { threadId: task.threadId, requirements: { requiredSpecialty: ['Playwright'], exitCriteria: ['Run browser tests'] } };
    const proposal = await f.result('proposeAssignment', request);
    assert.equal(proposal.targetSessionId, 'specialist');
    const result = await f.result('applyAssignment', {
      ...request, sessionId: proposal.targetSessionId, assignmentMode: proposal.assignmentMode, idempotencyKey: 'apply-requirements',
    });
    assert.deepEqual(new Set(result.requirements.requiredSpecialty), new Set(['Node.js', 'CI', 'Playwright', 'C++']));
    assert.deepEqual(new Set(result.requirements.exitCriteria), new Set(['Run browser tests', 'Checks pass', 'Build the sample']));
    assert.equal(result.requirements.dedicatedAgent, true);
    assert.equal(result.priority, approved.finalRoute.proposedPriority);
  });

  test('a live direct Task consumes an active slice without doubling an active queue item', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const f = smallFixture(t, { agentQueueStore: queue });
    f.session('worker');
    f.task('direct', { activeSessionId: 'worker' });
    const load = async () => {
      const [agent] = (await f.result('snapshot')).agents;
      return [agent.loadScore, agent.availability, agent.queue.activeCount];
    };
    assert.deepEqual(await load(), [2, 'busy', 0]);
    const item = queue.enqueue({ owner: actor, sessionId: 'worker', machineId: 'node-a', threadId: 'direct', title: 'Direct task' });
    queue.updateStatus({ actor, queueItemId: item.queueItemId, expectedRevision: item.revision, status: 'active' });
    assert.deepEqual(await load(), [2, 'busy', 1]);
  });

  test('unsettled running and evaluating routine workers are not fresh dedicated candidates', async t => {
    const routinesStore = { stewardOccurrences: () => [
      { occurrenceId: 'busy-occ', status: 'running', sessionId: 'busy-routine' },
      { occurrenceId: 'wait-occ', status: 'awaiting-eval', sessionId: 'waiting-routine' },
    ] };
    const f = smallFixture(t, { readStewardCompanions: read => read({ routinesStore }) });
    f.session('busy-routine', { metadata: { occurrenceId: 'busy-occ' } });
    f.session('waiting-routine', { metadata: { occurrenceId: 'wait-occ' } });
    f.session('fresh');
    f.task('unrelated');
    const proposal = await f.result('proposeAssignment', { threadId: 'unrelated', requirements: { dedicatedAgent: true } });
    assert.deepEqual(proposal.candidates.map(item => item.sessionId), ['fresh']);
  });

  test('an auto-routed answer is settled before dispatch acknowledges it', async t => {
    const routingIntakeStore = openRoutingIntakeStore();
    t.after(() => routingIntakeStore.close());
    routingIntakeStore.setPolicy({ routeKind: 'instant_answer', approvalMode: 'auto_route', minConfidence: 0.1, expectedRevision: 1, actorPrincipal: actor });
    const args = { owner: actor, machineId: 'node-a', message: 'What is the current status?' };
    const answered = await routingIntakeStore.submitIntake({ ...args, answerText: 'The build is ready.' });
    const missing = await routingIntakeStore.submitIntake(args);
    assert.equal(answered.status, 'auto_routed');
    const f = smallFixture(t, { routingIntakeStore });
    assert.deepEqual((await f.result('auditUnattended')).unattendedPosts.map(item => item.id), [missing.intakeId]);
  });

  test('partial specialty matches never receive an assignment recommendation', async t => {
    const f = smallFixture(t);
    f.session('only-ci', { metadata: profile('CI') });
    f.session('only-playwright', { metadata: profile('Playwright') });
    const result = await f.result('proposeAssignment', { requirements: { requiredSpecialty: ['CI', 'Playwright'] } });
    assert.equal(result.recommendedAction, 'spawn_dedicated');
    assert.equal(result.targetSessionId, null);
    assert.deepEqual(result.candidates, []);
    assert.deepEqual(result.missingSpecialties, ['CI', 'Playwright']);
  });

  test('a running routine covers its Task only while its authorized worker is live', async t => {
    const routinesStore = openRoutinesAndInboxStore(':memory:');
    t.after(() => routinesStore.close());
    const f = smallFixture(t, { readStewardCompanions: read => read({ routinesStore }) });
    f.state.upsertHost({ hostId: 'host-a', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online', owner: actor });
    f.task('routine-task');
    routinesStore.registerRoutine({ routineId: 'scheduled', title: 'Scheduled work', owner: actor,
      machineScope: ['node-a'], sourceThreadId: 'routine-task' });
    await routinesStore.startOccurrence({ routineId: 'scheduled', scheduleSlotKey: 'example',
      spawnFreshSessionFn: ({ occurrenceId }) => f.session('worker', { status: 'active', metadata: { hostId: 'host-a', occurrenceId } }) });
    const covering = await f.result('snapshot');
    assert.deepEqual(covering.unattendedPosts, []);
    assert.equal(covering.openPosts[0].assignedSessionId, 'worker');
    f.state.updateSessionStatus('worker', { status: 'closed' });
    assert.deepEqual((await f.result('auditUnattended')).unattendedPosts.map(item => item.id), ['routine-task']);
  });

  test('reassignment keeps compatible fields already stored in the queue requirements', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const f = smallFixture(t, { agentQueueStore: queue });
    f.session('source');
    f.session('target', { metadata: profile('CI') });
    f.task('task', { metadata: { machineId: 'node-a', requirements: { requiredSpecialty: ['CI'] } } });
    const extension = { reviewClass: 'documentation' };
    const item = queue.enqueue({ owner: actor, sessionId: 'source', machineId: 'node-a', threadId: 'task',
      title: 'Review the plan', requirements: { extension, exitCriteria: ['Review the guide'] } });
    const moved = await f.result('applyAssignment', { queueItemId: item.queueItemId, expectedRevision: item.revision,
      sessionId: 'target', idempotencyKey: 'move-with-extension' });
    const stored = queue.get(moved.queueItemId).requirements;
    assert.deepEqual(stored.extension, extension);
    assert.deepEqual(stored.exitCriteria, ['Review the guide']);
    assert.deepEqual(stored.requiredSpecialty, ['CI']);
  });

  test('stale or untracked queue incarnations never cover work or qualify for a proposal', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const f = smallFixture(t, { agentQueueStore: queue, hasPendingQueueReclaim: id => id === 'pending-reclaim' });
    const old = f.session('reopened');
    f.session('legacy');
    f.session('pending-reclaim');
    f.session('fresh');
    const listSessions = f.state.listSessions.bind(f.state);
    t.mock.method(f.state, 'listSessions', () => listSessions().map(row => row.sessionId === 'legacy' ? { ...row, queueAwareRevision: null } : row));
    f.task('stale-task');
    f.task('untracked-task');
    const stale = queue.enqueue({ owner: actor, sessionId: old.sessionId, sessionCreatedAt: old.createdAt, machineId: 'node-a',
      threadId: 'stale-task', title: 'Review the old branch' });
    const untracked = queue.enqueue({ owner: actor, sessionId: 'legacy', machineId: 'node-a', threadId: 'untracked-task', title: 'Verify the build' });
    f.state.updateSessionStatus(old.sessionId, { status: 'closed' });
    assert.notEqual(f.session(old.sessionId).createdAt, old.createdAt);
    const audit = await f.result('auditUnattended');
    assert.deepEqual(new Set(audit.unattendedPosts.filter(post => post.kind === 'returned_queue_item').map(post => post.id)),
      new Set([stale.queueItemId, untracked.queueItemId]));
    assert.deepEqual((await f.result('proposeAssignment')).candidates.map(candidate => candidate.sessionId), ['fresh']);
  });

  test('routine load and exclusivity prevent unrelated work without breaking assignment replay', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const occurrences = [];
    const f = smallFixture(t, { agentQueueStore: queue, readStewardCompanions: read => read({
      routinesStore: { stewardOccurrences: () => occurrences },
    }) });
    f.session('worker', { metadata: { occurrenceId: 'occurrence' } });
    f.session('other-worker');
    f.task('assigned-before-routine');
    f.task('routine-task');
    f.task('unrelated');
    const args = { threadId: 'assigned-before-routine', sessionId: 'worker', idempotencyKey: 'assign-first' };
    const applied = await f.result('applyAssignment', args);
    occurrences.push({ occurrenceId: 'occurrence', sessionId: 'worker', threadId: 'routine-task', status: 'awaiting-eval' });
    const snapshot = await f.result('snapshot');
    const worker = snapshot.agents.find(agent => agent.sessionId === 'worker');
    assert.equal(worker.loadScore, 4);
    assert.equal(worker.availability, 'busy');
    assert.deepEqual((await f.result('proposeAssignment', { threadId: 'unrelated' })).candidates.map(candidate => candidate.sessionId), ['other-worker']);
    assert.equal((await f.request('applyAssignment', { threadId: 'unrelated', sessionId: 'worker', idempotencyKey: 'assign-unrelated' })).code,
      'dedicated-agent-required');
    assert.deepEqual(await f.result('applyAssignment', args), applied);
    const queued = queue.enqueue({ owner: actor, sessionId: 'other-worker', machineId: 'node-a', threadId: 'unrelated', title: 'Unrelated work' });
    assert.equal((await f.request('applyAssignment', { queueItemId: queued.queueItemId, expectedRevision: queued.revision,
      sessionId: 'worker', idempotencyKey: 'move-unrelated' })).code, 'dedicated-agent-required');
  });

  test('an authorized routine covers its Task through the verified service-owned worker binding', async t => {
    const routinesStore = { stewardOccurrences: () => ['matched', 'mismatched'].map(id => ({
      occurrenceId: `${id}-occ`, sessionId: `${id}-worker`, threadId: `${id}-task`, status: 'running', owner: actor, machineScope: ['node-a'],
    })) };
    const f = smallFixture(t, { readStewardCompanions: read => read({ routinesStore }) });
    f.state.upsertHost({ hostId: 'host-a', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online', owner: actor });
    for (const id of ['matched', 'mismatched']) {
      f.task(`${id}-task`);
      f.session(`${id}-worker`, { owner: 'gateway-routines', status: 'active',
        metadata: { hostId: 'host-a', occurrenceId: id === 'matched' ? 'matched-occ' : 'different-occ' } });
    }
    const snapshot = await f.result('snapshot');
    assert.deepEqual(snapshot.agents, []);
    assert.equal(snapshot.openPosts.find(post => post.id === 'matched-task').assignedSessionId, 'matched-worker');
    assert.deepEqual(snapshot.unattendedPosts.map(post => post.id), ['mismatched-task']);
  });

  test('suspended queue work stays attended only during a verified wait on its current worker', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const cardTasks = ['steer', 'terminated', 'returned'];
    const forum = { getThread: () => null, iterateThreads: () => [], getWorkerBinding: () => null,
      listSteeringCards: () => ({ cards: cardTasks.map(threadId => ({ threadId, cardId: `card-${threadId}`, title: 'Confirm the plan' })) }) };
    const agenda = { listItems: () => [{ itemId: 'schedule', threadId: 'scheduled', status: 'queued', priority: 50 }] };
    const f = smallFixture(t, { agentQueueStore: queue, getForumStore: () => forum, getAgendaScheduler: () => agenda });
    const held = f.session('held', { status: 'suspended' });
    const stopped = f.session('stopped', { status: 'suspended' });
    f.state.updateSessionStatus(stopped.sessionId, { status: 'suspended' }, { executionEndConfirmed: true });
    const queueIds = {};
    for (const id of [...cardTasks, 'scheduled']) {
      f.task(id);
      const worker = id === 'terminated' ? stopped : held;
      const item = queue.enqueue({ owner: actor, sessionId: worker.sessionId, sessionCreatedAt: worker.createdAt,
        machineId: 'node-a', threadId: id, title: 'Review the plan' });
      queueIds[id] = item.queueItemId;
      if (id === 'returned') queue.updateStatus({ actor, queueItemId: item.queueItemId, expectedRevision: item.revision, status: 'returned' });
    }
    const agendaView = await f.result('masterAgenda');
    assert.deepEqual(new Set(agendaView.unattended.map(item => item.id)), new Set([queueIds.terminated, queueIds.returned]));
    assert.deepEqual(new Set(agendaView.blockedAndStalled.map(item => item.assignmentStatus)), new Set(['waiting_steer', 'waiting_schedule']));
  });

  test('a reassignment replay uses the original binding, not a replacement session', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const f = smallFixture(t, { agentQueueStore: queue });
    const source = f.session('source');
    f.session('target');
    f.task('task');
    const row = queue.enqueue({ owner: actor, sessionId: source.sessionId, sessionCreatedAt: source.createdAt,
      machineId: 'node-a', threadId: 'task', title: 'Review the plan' });
    const request = { queueItemId: row.queueItemId, expectedRevision: row.revision, sessionId: 'target', idempotencyKey: 'move-once' };
    const moved = await f.result('applyAssignment', request);
    f.state.updateSessionStatus(source.sessionId, { status: 'closed' });
    f.session(source.sessionId, { machineId: 'node-b', owner: other.principal });
    assert.deepEqual(await f.result('applyAssignment', request), moved);
  });

  test('activity scrubbing finds a key block after a path before saving the summary', async t => {
    const f = smallFixture(t);
    const session = f.session('worker');
    const body = 'synthetic-key-block-body';
    const label = 'PRIVATE KEY';
    await f.result('updateAgentContext', { sessionId: session.sessionId, expectedRevision: session.revision,
      activitySummary: `Inspecting /workspace/example-key: -----BEGIN ${label}-----\n${body}\n-----END ${label}-----` });
    const summary = f.state.getSession(session.sessionId).metadata.stewardContext.activitySummary;
    assert.match(summary, /REDACTED_PATH/u);
    assert.doesNotMatch(summary, /synthetic-key-block-body|\/workspace\/example-key/u);
  });

  test('new steward enqueues keep supplied extensions when overlaying inherited requirements', async t => {
    const queue = openAgentQueueStore(':memory:');
    t.after(() => queue.close());
    const f = smallFixture(t, { agentQueueStore: queue });
    f.session('worker');
    f.task('task', { metadata: { machineId: 'node-a', requirements: { dedicatedAgent: true } } });
    const extension = { reviewClass: 'documentation' };
    const item = await f.result('applyAssignment', { sessionId: 'worker', threadId: 'task', assignmentMode: 'dedicated',
      idempotencyKey: 'enqueue-extension', requirements: { dedicatedAgent: false, extension } });
    const stored = queue.get(item.queueItemId).requirements;
    assert.deepEqual(stored.extension, extension);
    assert.equal(stored.dedicatedAgent, true);
  });

  test('snapshot and Master Agenda combine exit criteria even when the queue has none', async t => {
    const duplicate = { id: 'check-review', kind: 'manual' };
    const task = { threadId: 'task', title: 'Review the plan', owner: actor, mode: 'Plan', conversationStatus: 'open',
      metadata: { machineId: 'node-a', requirements: { exitCriteria: ['Metadata check', duplicate] } },
      contract: { exitCriteria: [duplicate, 'Contract check'] } };
    const forum = { getThread: () => task, iterateThreads: () => [task], getWorkerBinding: () => null,
      listSteeringCards: () => ({ cards: [] }) };
    const intake = { intakeId: 'intake', owner: actor, machineId: 'node-a', status: 'dispatched',
      resultRef: { threadId: task.threadId }, finalRoute: { routeKind: 'new_task' }, requirements: { exitCriteria: ['Intake check'] } };
    const returned = { queueItemId: 'returned', threadId: task.threadId, owner: actor, machineId: 'node-a',
      status: 'returned', assignmentMode: 'queued', requirements: { exitCriteria: [] } };
    const f = smallFixture(t, { getForumStore: () => forum, routingIntakeStore: { listIntake: () => ({ items: [intake] }) },
      agentQueueStore: { list: ({ status }) => status === 'returned' ? [returned] : [] } });
    const expected = ['Metadata check', duplicate, 'Intake check', 'Contract check'];
    const snapshot = await f.result('snapshot');
    assert.deepEqual(snapshot.openPosts.find(post => post.kind === 'thread').requirements.exitCriteria, expected);
    const agenda = await f.result('masterAgenda');
    assert.deepEqual(agenda.unattended.find(post => post.id === 'returned').requirements.exitCriteria, expected);
  });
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
