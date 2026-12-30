import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { openAgentQueueStore, snapshotAgentQueueDatabase } from '../modules/gateway/agent-queues.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler } from '../modules/gateway/control-mcp.mjs';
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
  const dir = mkdtempSync(resolve('.agent-queue-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function controlFixture(t) {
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
    state.upsertSession({ sessionId, machineId, owner: sessionOwner, status: 'idle' });
  }
  const events = [];
  const control = createControlPlane({
    stateStore: state, agentQueueStore: queue, listLiveProviders: () => [], onEvent: event => events.push(event),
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
  const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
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

test('scopes every queue mutation and list page to owners and allowed machines, including admins', async t => {
  const { queue, dispatch, control } = controlFixture(t);
  const own = add(queue);
  const remote = add(queue, { sessionId: 'session-b', priority: 90 }); // Session location takes precedence over the stored location.
  const other = add(queue, { sessionId: 'session-c', owner: 'other@example.org' });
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
  const moved = await request('handoffToSuccessor', { fromSessionId: own.sessionId, toSessionId: 'session-d' });
  assert.equal(moved.result.transferredCount, 1);
  assert.equal((await dispatch('sessions.close', { sessionId: own.sessionId })).ok, true);
  assert.equal(find(queue, own).sessionId, 'session-d');
  const next = await request('next', { sessionId: 'session-d', successorSessionId: 'session-e',
    currentThreadId: 'task-previous', taskSwitchVerified: proof });
  assert.equal(next.result.sessionId, 'session-e');
  assert.equal(next.result.status, 'active');
  assert.equal((await dispatch('sessions.close', { sessionId: 'session-d' })).ok, true);
  assert.equal(find(queue, own).sessionId, 'session-e');
  assert.ok(!observed.some(type => type.startsWith('agents.queue_')));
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
