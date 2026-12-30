import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { openAgentQueueStore, snapshotAgentQueueDatabase } from '../modules/gateway/agent-queues.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler } from '../modules/gateway/control-mcp.mjs';
import { openForumStore } from '../modules/gateway/forum-store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const owner = 'operator@example.org';
const operator = { principal: owner, machineId: 'node-a', allowedMachines: ['node-a'] };
const admin = { principal: 'admin@example.org', roles: ['admin'], allowedMachines: ['node-a'] };
const proof = { venuesDetached: true, grantsRevoked: true, freshAdmissionAuthorized: true };
const blockerInfo = { kind: 'awaiting-review', detail: { check: 'build' } };
const add = (queue, overrides = {}) => queue.enqueue({
  owner, sessionId: 'session-a', machineId: 'node-a', threadId: 'task-a', title: 'Review the results', ...overrides,
});
const find = (queue, item) => queue.get(item.queueItemId);
const setStatus = (queue, item, status, extra = {}) => queue.updateStatus({
  queueItemId: item.queueItemId, expectedRevision: item.revision, actor: owner, status, ...extra,
});
const keys = items => items.map(item => item.queueItemId);

function fixture(t) {
  const queue = openAgentQueueStore(':memory:', { now: () => 1_800_000_000_000 });
  t.after(() => queue.close());
  return queue;
}

function directory(t) {
  const dir = mkdtempSync(join(tmpdir(), 'agent-queue-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function controlFixture(t, options) {
  const queue = fixture(t);
  const state = createGatewayStateStore({ statePath: null });
  t.after(() => state.close());
  for (const [sessionId, machineId, sessionOwner] of [
    ['session-a', 'node-a', owner],
    ['session-b', 'node-b', owner],
    ['session-c', 'node-a', 'other@example.org'],
    ['session-d', 'node-a', owner],
    ['session-e', 'node-a', owner],
  ]) {
    state.upsertSession({ sessionId, machineId, owner: sessionOwner, status: 'idle', provider: 'ahp' });
  }
  const events = [];
  const control = createControlPlane({
    stateStore: state, agentQueueStore: queue, listLiveProviders: () => [], onEvent: event => events.push(event), ...options,
  });
  const dispatch = (op, params, actor = operator) => control.dispatch({ op, params }, actor);
  return { queue, state, events, dispatch, control };
}

test('orders by priority then position, pages stably, and rejects a stale reorder atomically', t => {
  const queue = fixture(t);
  const a = add(queue);
  const b = add(queue);
  const c = add(queue, { requirements: { priority: 90 } });
  assert.deepEqual(keys(queue.list({ sessionId: 'session-a', limit: 2 })), keys([c, a]));
  assert.deepEqual(keys(queue.list({ sessionId: 'session-a', cursor: a.queueItemId })), keys([b]));
  const orderedItemIds = keys([b, a, c]);
  const expectedRevisions = Object.fromEntries([a, b, c].map(item => [item.queueItemId, item.revision]));
  const reorder = extra => queue.reorder({ sessionId: 'session-a', orderedItemIds, expectedRevisions, actor: owner, ...extra });
  assert.throws(() => reorder({ orderedItemIds: keys([b, b, c]) }), { code: 'queue-order-mismatch' });
  assert.throws(() => reorder({ expectedRevisions: { ...expectedRevisions, [a.queueItemId]: 2 } }), { code: 'stale-revision' });
  assert.deepEqual(queue.list(), [c, a, b]);
  const reordered = reorder();
  assert.deepEqual(reordered.map(item => [item.position, item.revision]), [[0, 2], [1, 2], [2, 1]]);
  assert.deepEqual(keys(queue.list()), keys([c, b, a]));
});

test('replays the original enqueue after an update, rejects payload changes, and retains metadata and removal audit', t => {
  const queue = fixture(t);
  const requirements = { requiredSpecialty: ['review'], exitCriteria: [{ type: 'check' }], futureRule: { enabled: true } };
  const a = add(queue, { idempotencyKey: 'request-a', requirements, extra: { futureField: 17 } });
  const waiting = setStatus(queue, a, 'waiting', { blockerInfo });
  assert.deepEqual(waiting.blockerInfo, blockerInfo);
  assert.throws(() => setStatus(queue, a, 'done'), { code: 'stale-revision' });
  assert.deepEqual(add(queue, {
    idempotencyKey: 'request-a', extra: { futureField: 17 },
    requirements: { futureRule: { enabled: true }, exitCriteria: [{ type: 'check' }], requiredSpecialty: ['review'] },
  }), waiting);
  assert.throws(() => add(queue, { idempotencyKey: 'request-a', title: 'Different request' }), { code: 'idempotency-conflict' });
  const target = add(queue, { sessionId: 'session-b' });
  const moved = queue.reassign({
    queueItemId: a.queueItemId, toSessionId: target.sessionId, toAgentKey: 'review-slot',
    expectedRevision: waiting.revision, actor: owner,
  });
  assert.deepEqual([moved.status, moved.position, moved.agentKey], ['queued', 1, 'review-slot']);
  assert.deepEqual(moved.extra, a.extra);
  assert.deepEqual(moved.requirements, requirements);
  const done = setStatus(queue, moved, 'done');
  assert.equal(done.blockerInfo, null);
  assert.throws(() => setStatus(queue, done, 'waiting', { blockerInfo }), { code: 'invalid-state' });
  assert.throws(() => queue.remove({ queueItemId: done.queueItemId, expectedRevision: moved.revision, actor: owner }), { code: 'stale-revision' });
  assert.equal(queue.remove({ queueItemId: done.queueItemId, expectedRevision: done.revision, actor: owner }).removed, true);
  assert.equal(find(queue, done), null);
  assert.equal(queue.listEvents(done.queueItemId)[0].eventType, 'removed');
  assert.equal(add(queue, { idempotencyKey: 'request-a', requirements, extra: { futureField: 17 } }).queueItemId, a.queueItemId);
  assert.deepEqual(queue.list({ includeTerminal: true }), [target]);
});

test('enforces explicit dedicated requirements and exclusivity on enqueue and reassign', t => {
  const queue = fixture(t);
  const requirements = { dedicatedAgent: true };
  const refused = { code: 'dedicated-agent-required' };
  assert.throws(() => add(queue, { assignmentMode: 'queued', requirements }), refused);
  const dedicated = add(queue, { assignmentMode: 'dedicated', requirements });
  assert.throws(() => add(queue, { threadId: 'task-b' }), refused);
  const allowed = add(queue, { threadId: 'task-b', requirements, operatorOverride: true });
  const returned = setStatus(queue, allowed, 'returned');
  const reassign = overrides => queue.reassign({
    queueItemId: returned.queueItemId, expectedRevision: returned.revision, toSessionId: dedicated.sessionId,
    actor: owner, ...overrides,
  });
  assert.throws(() => reassign({}), refused);
  assert.equal(reassign({ operatorOverride: true }).status, 'queued');
  assert.throws(() => add(queue, { sessionId: 'session-a', threadId: 'task-c', assignmentMode: 'dedicated', requirements }), refused);
});

test('activates a same-Task continuation directly and switches Tasks only with proof and a fresh successor', t => {
  const queue = fixture(t);
  const args = { sessionId: 'session-a', currentThreadId: 'task-a', actor: owner };
  const same = add(queue);
  const active = queue.next(args);
  assert.equal(active.sessionId, same.sessionId);
  assert.equal(active.status, 'active');
  const pending = add(queue, { threadId: 'task-c', agentKey: 'review-slot', priority: 60 });
  assert.throws(() => queue.next({ ...args, currentThreadId: pending.threadId }), { code: 'task-switch-isolation-required' });
  assert.throws(() => queue.next({ ...args, taskSwitchVerified: proof, successorSessionId: 'session-b' }),
    { code: 'task-switch-isolation-required', message: /Finish, park, or return/ });
  setStatus(queue, active, 'done');
  const b = add(queue, { threadId: 'task-b', agentKey: 'review-slot', priority: 90 });
  const waiting = setStatus(queue, add(queue, { threadId: 'task-d', agentKey: 'review-slot' }), 'waiting', { blockerInfo });
  const refused = { code: 'task-switch-isolation-required' };
  assert.throws(() => queue.next(args), refused);
  assert.throws(() => queue.next({ ...args, taskSwitchVerified: proof }), refused);
  assert.throws(() => queue.next({ ...args, taskSwitchVerified: proof, successorSessionId: same.sessionId }), refused);
  assert.throws(() => queue.next({ ...args, taskSwitchVerified: { ...proof, grantsRevoked: false }, successorSessionId: 'session-b' }), refused);
  const unrelated = add(queue, { sessionId: 'session-c' });
  assert.throws(() => queue.next({ ...args, taskSwitchVerified: proof, successorSessionId: unrelated.sessionId }), refused);
  assert.deepEqual(queue.list({ sessionId: same.sessionId }), [b, pending, waiting]);
  const switched = queue.next({ ...args, taskSwitchVerified: proof, successorSessionId: 'session-b', machineId: 'node-b' });
  assert.equal(switched.status, 'active');
  assert.deepEqual(queue.list({ sessionId: 'session-b' }), [b, pending, waiting].map(item => ({
    ...item, sessionId: 'session-b', machineId: 'node-b', revision: item.revision + 1,
    status: item === b ? 'active' : item.status,
  })));
  assert.deepEqual(queue.listEvents(b.queueItemId)[0].fromSessionId, same.sessionId);
  assert.equal(queue.listEvents(b.queueItemId)[0].eventType, 'successor-handoff');
  assert.equal(queue.reclaimOrphaned({ sessionId: same.sessionId, actor: owner }).reclaimedCount, 0);
});

test('a same-Task next retry does not consume a second queued item', t => {
  const queue = fixture(t);
  const first = add(queue);
  const second = add(queue);
  const args = { sessionId: first.sessionId, currentThreadId: first.threadId, idempotencyKey: 'next-a', actor: owner };
  const activated = queue.next(args);
  assert.equal(activated.queueItemId, first.queueItemId);
  assert.deepEqual(queue.next(args), activated);
  assert.equal(find(queue, second).status, 'queued');
  assert.equal(queue.next({ ...args, idempotencyKey: 'next-b' }).queueItemId, second.queueItemId);
});

test('handoff transfers active and waiting items before close; orphan recovery returns all three nonterminal states', t => {
  const queue = fixture(t);
  const a = setStatus(queue, add(queue), 'active');
  const b = setStatus(queue, add(queue), 'waiting', { blockerInfo });
  const c = add(queue);
  const handoff = { fromSessionId: a.sessionId, toSessionId: 'session-b', actor: owner };
  assert.throws(() => queue.handoffToSuccessor({ ...handoff, toSessionId: a.sessionId }), { code: 'invalid-input' });
  const moved = queue.handoffToSuccessor(handoff);
  assert.equal(moved.transferredCount, 3);
  assert.deepEqual(moved.items.map(item => [item.status, item.position, item.agentKey]), [
    ['active', 0, 'session-a'], ['waiting', 1, 'session-a'], ['queued', 2, 'session-a'],
  ]);
  assert.equal(queue.reclaimOrphaned({ sessionId: a.sessionId, actor: owner }).reclaimedCount, 0);
  const returned = queue.reclaimOrphaned({ sessionId: handoff.toSessionId, actor: owner, reason: 'host-lost' });
  assert.equal(returned.reclaimedCount, 3);
  for (const item of [a, b, c]) {
    const actual = find(queue, item);
    assert.deepEqual([actual.status, actual.sessionId, actual.blockerInfo, actual.revision],
      ['returned', null, item.blockerInfo, item.revision + 2]);
    assert.equal(queue.listEvents(item.queueItemId)[0].eventType, 'orphaned-returned');
  }
  assert.deepEqual(new Set(keys(queue.listUnassigned({ owner }))), new Set(keys([a, b, c])));
});

for (const [op, status] of [['sessions.close'], ['sessions.updateStatus', 'closed'], ['sessions.updateStatus', 'failed'], ['sessions.updateStatus', 'error']]) {
  test(`control ${op}${status ? ` (${status})` : ''} returns queued, active, and waiting work`, async t => {
    const { queue, events, dispatch, state } = controlFixture(t);
    const queued = add(queue);
    const active = setStatus(queue, add(queue), 'active');
    const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
    const params = { sessionId: queued.sessionId, ...(status ? { status } : {}) };
    const reply = await dispatch(op, params);
    assert.equal(reply.ok, true, reply.message);
    assert.equal(state.getSession(queued.sessionId).status, 'closed');
    assert.equal((await dispatch(op, params)).ok, true);
    assert.deepEqual(queue.list({ sessionId: queued.sessionId }), []);
    assert.deepEqual(new Set(keys(queue.listUnassigned({ owner }))), new Set(keys([queued, active, waiting])));
    assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
    assert.deepEqual(events.filter(event => event.type === 'agents.queue_reclaimed').map(event => event.reclaimedCount), [3]);
  });
}

test('state-service status reporting returns work through its terminal callback', t => {
  const { queue, state, control } = controlFixture(t);
  state.upsertSession({ sessionId: 'legacy', machineId: 'node-a', owner, provider: 'legacy', status: 'idle' });
  const waiting = setStatus(queue, add(queue, { sessionId: 'legacy' }), 'waiting', { blockerInfo });
  const close = actor => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId: waiting.sessionId, status: 'failed' },
  }, actor, {}, { onSessionTerminal: (session, caller) => control.reclaimSessionQueue(session, caller.principal) });
  assert.equal(close({ ...admin, allowedMachines: ['node-b'] }).code, 'forbidden');
  assert.equal(find(queue, waiting).status, 'waiting');
  const reply = close(operator);
  assert.equal(reply.ok, true, reply.message);
  assert.equal(find(queue, waiting).status, 'returned');
  assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
});

test('compensated Host instantiation returns work queued before attachment failed', async t => {
  const queue = fixture(t);
  const state = createGatewayStateStore({ statePath: null });
  t.after(() => state.close());
  state.upsertHost({ hostId: 'host-a', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online' });
  state.upsertVenue({ venueId: 'venue-a', machineId: 'node-a', kind: 'dynamic', prefix: 'workspace' });
  let waiting;
  t.mock.method(state, 'attachVenue', ({ sessionId }) => {
    assert.equal(state.getSession(sessionId).status, 'starting');
    waiting = setStatus(queue, add(queue, { sessionId }), 'waiting', { blockerInfo });
    throw new Error('Fixture attachment refusal');
  });
  const control = createControlPlane({
    stateStore: state, agentQueueStore: queue,
    listLiveProviders: () => [{ machineId: 'node-a', service: 'ahp-host', role: 'provider', generation: 1 }],
    openHubStream: async () => {
      let receive;
      return {
        ok: true, providerMachineId: 'node-a', providerRole: 'provider', providerGeneration: 1,
        stream: {
          onData: fn => { receive = fn; },
          onClose() {},
          end() {},
          write(data) {
            const request = JSON.parse(data.toString('utf8'));
            const result = request.op === 'session.create' ? { sessionId: request.sessionId ?? 'session-new', deduplicated: false }
              : { sessionId: request.sessionId, closed: true };
            queueMicrotask(() => receive(Buffer.from(`${JSON.stringify({ ok: true, ...result })}\n`)));
          },
        },
      };
    },
  });
  const call = params => control.dispatch({ op: 'sessions.instantiate', params: { hostId: 'host-a', ...params } }, operator);
  const reply = await call({ sessionId: 'session-starting', venueIds: ['venue-a'] });
  assert.equal(reply.ok, false);
  assert.match(reply.message, /Fixture attachment refusal/u);
  assert.equal(state.getSession('session-starting').status, 'closed');
  assert.equal(find(queue, waiting).status, 'returned');
  assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
  const retry = await call({ sessionId: 'session-starting' });
  assert.equal(retry.ok, true, retry.message);
  assert.equal(state.getSession('session-starting').freshQueueAdmission, true);
});

test('scopes every queue mutation and list page to owners and allowed machines, including admins', async t => {
  const { queue, dispatch, control, state } = controlFixture(t);
  const own = add(queue);
  const remote = add(queue, { sessionId: 'session-b', priority: 90 }); // Session location takes precedence over the stored location.
  const other = add(queue, { sessionId: 'session-c', owner: 'other@example.org' });
  state.upsertThread({ threadId: 'task-previous', activeSessionId: own.sessionId, owner });
  const request = (name, params, actor) => dispatch(`agents.queue.${name}`, params, actor);
  const forbidden = async (name, params, actor) => assert.equal((await request(name, params, actor)).code, 'forbidden', name);
  assert.deepEqual(keys((await request('list', { limit: 1 })).result.items), keys([own]));
  assert.deepEqual(new Set(keys((await request('list', {}, admin)).result.items)), new Set(keys([own, other])));
  await forbidden('list', { sessionId: remote.sessionId }, admin);
  await forbidden('list', { owner: other.owner }, operator);
  await forbidden('enqueue', { sessionId: remote.sessionId, threadId: 'task-a', title: 'Follow up' }, admin);
  await forbidden('enqueue', { sessionId: other.sessionId, threadId: 'task-a', title: 'Follow up' }, operator);
  await forbidden('reorder', { sessionId: remote.sessionId, orderedItemIds: keys([remote]), expectedRevisions: {} }, admin);
  await forbidden('updateStatus', { queueItemId: remote.queueItemId, expectedRevision: remote.revision, status: 'waiting' }, admin);
  await forbidden('remove', { queueItemId: other.queueItemId, expectedRevision: other.revision }, operator);
  await forbidden('reassign', { queueItemId: own.queueItemId, expectedRevision: own.revision, toSessionId: remote.sessionId }, admin);
  await forbidden('reclaimOrphaned', { sessionId: remote.sessionId }, admin);
  await forbidden('handoffToSuccessor', { fromSessionId: own.sessionId, toSessionId: remote.sessionId }, admin);
  await forbidden('next', { sessionId: own.sessionId, successorSessionId: remote.sessionId, currentThreadId: 'task-previous',
    taskSwitchVerified: proof }, admin);
  assert.equal((await request('updateStatus', {
    queueItemId: own.queueItemId, expectedRevision: own.revision, status: 'active',
  })).code, 'task-switch-isolation-required');
  const observed = [];
  t.after(control.subscribeEvents(event => observed.push(event.type), { ...admin, allowedMachines: ['node-b'] }));
  state.upsertThread({ threadId: 'task-a', owner, activeSessionId: 'session-e' });
  state.updateSessionStatus('session-e', { status: 'idle' }, { freshQueueAdmission: true });
  const next = await request('next', { sessionId: own.sessionId, successorSessionId: 'session-e',
    currentThreadId: 'task-previous', taskSwitchVerified: proof });
  assert.equal(next.result.sessionId, 'session-e', next.message);
  assert.equal((await dispatch('sessions.close', { sessionId: own.sessionId })).ok, true);
  assert.equal(next.result.status, 'active');
  assert.equal(find(queue, own).sessionId, 'session-e');
  assert.ok(!observed.some(type => type.startsWith('agents.queue_')));
});

test('ordinary owners cannot override dedicated work, and admins cannot move it to a different owner', async t => {
  const { queue, dispatch, state } = controlFixture(t);
  const call = (op, params, actor) => dispatch(`agents.queue.${op}`, params, actor);
  const input = {
    sessionId: 'session-a', threadId: 'task-a', title: 'Dedicated work', operatorOverride: true,
    requirements: { dedicatedAgent: true },
  };
  assert.equal((await call('enqueue', input)).code, 'forbidden');
  assert.equal((await call('enqueue', input, admin)).ok, true);
  assert.equal((await call('enqueue', { ...input, owner: 'other@example.org' }, admin)).code, 'forbidden');
  const item = queue.list({ sessionId: 'session-a' })[0];
  const reassignment = { queueItemId: item.queueItemId, expectedRevision: item.revision, toSessionId: 'session-d', operatorOverride: true };
  assert.equal((await call('reassign', reassignment)).code, 'forbidden');
  assert.equal((await call('reassign', { ...reassignment, toSessionId: 'session-c' }, admin)).code, 'forbidden');
  assert.equal((await call('handoffToSuccessor', { fromSessionId: 'session-a', toSessionId: 'session-c' }, admin)).code, 'forbidden');
  state.upsertThread({ threadId: 'task-previous', activeSessionId: 'session-a' });
  state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-c' });
  assert.equal((await call('next', { sessionId: 'session-a', currentThreadId: 'task-previous',
    successorSessionId: 'session-c', taskSwitchVerified: proof }, admin)).code, 'forbidden');
});

for (const missing of ['store', 'binding']) {
  test(`blocks next without a Forum ${missing} for a Forum-bound session`, async t => {
    const forum = missing === 'binding' ? openForumStore(':memory:') : null;
    if (forum) t.after(() => forum.close());
    const { queue, state, dispatch } = controlFixture(t, { getForumStore: () => forum });
    add(queue);
    state.markForumBound('session-a');
    state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-a' });
    assert.equal((await dispatch('agents.queue.next', { sessionId: 'session-a', currentThreadId: 'task-a' })).code, 'forum-unavailable');
  });
}

test('requires a current Thread lease for same-session activation and rejects ambiguous leases', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const item = add(queue, { threadId: 'secrets-audit', intakeId: 'password-audit', agentKey: 'secret-reviewer' });
  const next = threadId => dispatch('agents.queue.next', { sessionId: item.sessionId, currentThreadId: threadId });
  assert.equal((await next(item.threadId)).code, 'task-switch-isolation-required');
  state.upsertThread({ threadId: 'task-previous', activeSessionId: item.sessionId });
  assert.equal((await next(item.threadId)).code, 'task-switch-isolation-required');
  const lease = state.upsertThread({ threadId: item.threadId, activeSessionId: item.sessionId });
  assert.equal((await next(item.threadId)).code, 'task-switch-isolation-required');
  const prior = state.getThread('task-previous');
  state.upsertThread({ threadId: prior.threadId, activeSessionId: null, expectedRevision: prior.revision });
  assert.equal((await next(lease.threadId)).result.status, 'active');
});

test('verifies successor admission and predecessor custody, and replays both request types after close', async t => {
  const { state, dispatch, queue, events } = controlFixture(t);
  const enqueue = { sessionId: 'session-a', threadId: 'task-b', title: 'Continue on a fresh successor', idempotencyKey: 'enqueue-b' };
  const item = (await dispatch('agents.queue.enqueue', enqueue)).result;
  const next = { sessionId: 'session-a', currentThreadId: 'task-a', successorSessionId: 'session-d',
    idempotencyKey: 'next-b', taskSwitchVerified: proof };
  const callNext = (overrides = {}) => dispatch('agents.queue.next', { ...next, ...overrides });
  state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-a' });
  state.updateSessionStatus('session-d', { status: 'idle' }, { freshQueueAdmission: true });
  assert.equal((await callNext()).code, 'task-switch-isolation-required');
  state.upsertThread({ threadId: 'task-b', activeSessionId: 'session-d' });
  state.updateSessionStatus('session-d', { status: 'idle' }, { freshQueueAdmission: false });
  assert.equal((await callNext()).code, 'task-switch-isolation-required');
  state.updateSessionStatus('session-d', { status: 'idle' }, { freshQueueAdmission: true });
  const claim = state.upsertClaim({
    sessionId: 'session-a', machineId: 'node-a', owner, resourceId: 'worktree-a', dirtyState: 'clean',
  });
  assert.equal((await callNext()).code, 'task-switch-isolation-required');
  assert.equal(find(queue, item).status, 'queued');
  state.releaseClaim(claim.claimId);
  const asset = state.upsertAsset({ machineId: 'node-a', path: '/workspace/task-a', owner });
  const leased = state.acquireAssetLease(asset.assetId, { holder: owner, sessionId: 'session-a' });
  assert.equal((await callNext()).code, 'task-switch-isolation-required');
  state.releaseAssetLease(asset.assetId, { leaseId: leased.lease.leaseId });
  const activation = await callNext();
  assert.equal(activation.ok, true, activation.message);
  assert.equal((await dispatch('sessions.close', { sessionId: 'session-a' })).ok, true);
  assert.equal((await dispatch('agents.queue.enqueue', enqueue)).result.queueItemId, item.queueItemId);
  setStatus(queue, activation.result, 'done');
  assert.deepEqual((await callNext()).result, activation.result);
  assert.equal((await callNext({ successorSessionId: 'session-e' })).code, 'idempotency-conflict');
  assert.equal(events.filter(event => event.type === 'agents.queue_handoff').length, 1);
  assert.equal((await dispatch('agents.queue.enqueue', { ...enqueue, idempotencyKey: 'no-replay' })).code, 'invalid-state');
});

test('explicit handoff preserves active work only after the same Task lease moves', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const active = setStatus(queue, add(queue), 'active');
  const claim = state.upsertThread({ threadId: active.threadId, activeSessionId: active.sessionId });
  state.upsertThread({ threadId: 'task-b', activeSessionId: 'session-e' });
  const handoff = toSessionId => dispatch('agents.queue.handoffToSuccessor', { fromSessionId: active.sessionId, toSessionId });
  assert.equal((await handoff('session-e')).code, 'task-switch-isolation-required');
  assert.equal((await handoff('session-d')).code, 'task-switch-isolation-required');
  state.upsertThread({ threadId: claim.threadId, activeSessionId: 'session-d', expectedRevision: claim.revision });
  const reply = await handoff('session-d');
  assert.equal(reply.ok, true, reply.message);
  assert.equal(reply.result.items[0].status, 'active');
  assert.equal(find(queue, active).sessionId, 'session-d');
});

test('an explicit return keeps the current machine scope after migration', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
  state.upsertSession({ sessionId: waiting.sessionId, owner, machineId: 'node-b', status: 'idle' });
  const actor = { ...operator, allowedMachines: ['node-b'] };
  const reply = await dispatch('agents.queue.updateStatus', {
    queueItemId: waiting.queueItemId, expectedRevision: waiting.revision, status: 'returned',
  }, actor);
  assert.equal(reply.ok, true, reply.message);
  assert.equal(reply.result.machineId, 'node-b');
  assert.deepEqual(reply.result.blockerInfo, blockerInfo);
  assert.deepEqual(keys((await dispatch('agents.queue.list', { status: 'returned' }, actor)).result.items), keys([waiting]));
  assert.deepEqual((await dispatch('agents.queue.list', { status: 'returned' })).result.items, []);
});

test('projects all queue operations as MCP tools and dispatches to the same handlers', async t => {
  const { dispatch } = controlFixture(t);
  const mcp = createControlMcpHandler({ controlClient: { async call(op, params) {
    const reply = await dispatch(op, params);
    if (!reply.ok) throw Object.assign(new Error(reply.message), { code: reply.code });
    return reply.result;
  } } });
  const listed = await mcp({ id: 1, method: 'tools/list' });
  const tools = listed.result.tools.filter(tool => tool.name.startsWith('aperture_agents_queue_'));
  assert.deepEqual(tools.map(tool => tool.name.slice('aperture_agents_queue_'.length)).sort(), [
    'enqueue', 'handoff_to_successor', 'list', 'next', 'reassign', 'reclaim_orphaned', 'remove', 'reorder', 'update_status',
  ]);
  const created = await mcp({ id: 2, method: 'tools/call', params: {
    name: 'aperture_agents_queue_enqueue', arguments: { sessionId: 'session-a', threadId: 'task-a', title: 'Follow up' },
  } });
  assert.equal(created.result.structuredContent.status, 'queued');
});

test('refuses a future WAL-mode schema without changing bytes or creating sidecars, including at Hub startup', async t => {
  const dir = directory(t);
  const path = join(dir, 'queue.sqlite');
  const future = new DatabaseSync(path);
  future.exec("PRAGMA journal_mode = WAL; CREATE TABLE agent_queue_meta (key TEXT PRIMARY KEY, value TEXT); INSERT INTO agent_queue_meta VALUES ('schemaVersion', '99')");
  future.close();
  const baseline = readFileSync(path);
  assert.throws(() => openAgentQueueStore(path), { code: 'unsupported-schema' });
  const hub = createGatewayHub({
    verifyAuth: createStaticTokenVerifier({ fixture: operator }), agentQueueStorePath: path,
  });
  try {
    assert.equal(hub.agentQueueStoreError?.code, 'unsupported-schema');
    assert.equal(hub.agentQueueStore, null);
  } finally { await hub.close(); }
  assert.deepEqual(readdirSync(dir), ['queue.sqlite']);
  assert.deepEqual(readFileSync(path), baseline);
});

test('a transient queue open is retried after backoff, but an unsupported schema stays fenced', async t => {
  const dir = directory(t);
  const path = join(dir, 'queue.sqlite');
  const db = new DatabaseSync(path);
  db.exec("CREATE TABLE agent_queue_meta (key TEXT PRIMARY KEY, value TEXT); INSERT INTO agent_queue_meta VALUES ('schemaVersion', '99')");
  db.close();
  const state = createGatewayStateStore({ statePath: null });
  t.after(() => state.close());
  let time = Date.now();
  let attempts = 0;
  t.mock.method(Date, 'now', () => time);
  t.mock.method(state, 'withWriterLease', fn => {
    attempts += 1;
    if (attempts === 1) throw Object.assign(new Error('Writer acquisition pending'), { code: 'concurrent-writer' });
    return fn();
  });
  const hub = createGatewayHub({ verifyAuth: createStaticTokenVerifier({ fixture: operator }), stateStore: state, agentQueueStorePath: path });
  try {
    assert.equal(hub.agentQueueStoreError.code, 'agent-queue-unavailable');
    assert.equal(hub.agentQueueStore, null);
    assert.equal(attempts, 1);
    time += 1000;
    assert.equal(hub.agentQueueStore, null);
    assert.equal(hub.agentQueueStoreError.code, 'unsupported-schema');
    time += 60_000;
    assert.equal(hub.agentQueueStore, null);
    assert.equal(attempts, 2);
  } finally { await hub.close(); }
});

test('Hub keeps failed orphan returns pending until the next eligible sweep', async t => {
  const queue = fixture(t);
  const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
  const state = createGatewayStateStore({ statePath: null });
  t.after(() => state.close());
  const reclaim = queue.reclaimOrphaned;
  let attempts = 0;
  let time = Date.now();
  t.mock.method(Date, 'now', () => time);
  t.mock.method(queue, 'reclaimOrphaned', params => {
    attempts += 1;
    if (attempts === 1) throw new Error('Writer acquisition pending');
    return reclaim(params);
  });
  const hub = createGatewayHub({ verifyAuth: createStaticTokenVerifier({ fixture: operator }), stateStore: state, agentQueueStore: queue });
  try {
    assert.equal(hub.agentQueueStore.get(waiting.queueItemId).status, 'waiting');
    assert.equal(attempts, 1);
    time += 1000;
    assert.equal(hub.agentQueueStore.get(waiting.queueItemId).status, 'returned');
    assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
    assert.equal(attempts, 2);
  } finally { await hub.close(); }
});

test('snapshots committed queue state and audit history into independent private databases', {
  skip: process.platform === 'win32' && 'Owner-only snapshot publication uses the Windows ACL helper process',
}, t => {
  const dir = directory(t);
  const source = openAgentQueueStore(join(dir, 'state', 'queue.sqlite'));
  const destination = join(dir, 'snapshot.sqlite');
  const second = join(dir, 'second.sqlite');
  try {
    const item = setStatus(source, add(source), 'waiting', { blockerInfo });
    source.snapshot(destination);
    snapshotAgentQueueDatabase(source.dbPath, second);
    for (const path of [destination, second]) {
      assert.equal(statSync(path).mode & 0o777, 0o600);
      const restored = openAgentQueueStore(path);
      try {
        assert.deepEqual(find(restored, item), item);
        assert.deepEqual(restored.listEvents(item.queueItemId), source.listEvents(item.queueItemId));
      } finally { restored.close(); }
    }
  } finally { source.close(); }
});
