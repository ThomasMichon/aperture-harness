import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { createQueueTurnAdmission, fenceQueueSessionSends } from '../modules/ahp/queue-turn-admission.mjs';
import { confirmMissingHostSession, createSessionLossReconciler, rehydrateHostSession, reportMissingHostSession } from '../modules/ahp/host-runtime.mjs';
import { randomBytes } from 'node:crypto';
import { checkAgentQueueSchema, clearArchivedQueueReservations, openAgentQueueStore,
  snapshotAgentQueueDatabase, withAgentQueueReader } from '../modules/gateway/agent-queues.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { applySafeStartToSqliteConnection, createWholeSystemBackup, selectBackupManifestVersion } from '../modules/gateway/backup-archive.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler } from '../modules/gateway/control-mcp.mjs';
import { openForumStore } from '../modules/gateway/forum-store.mjs';
import { openRoutingIntakeStore } from '../modules/gateway/routing-intake.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createLengthPrefixedParser, decodeFrame, encodeControl, encodeData, FRAME_DATA,
  packLengthPrefixed, PROTOCOL_V1 } from '../modules/gateway/protocol.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createAhpControlOps } from '../modules/gateway/state-ahp.mjs';
import { createGatewayStateStore, encodeGatewayStateBackup, GATEWAY_STATE_SCHEMA_VERSION, isGatewayStateId,
  restoreGatewayStateBackup, StateStoreError } from '../modules/gateway/state-store.mjs';
import { openWriteBroker } from '../modules/gateway/write-broker.mjs';
import { resolveAgentQueueConfigPath } from '../modules/gateway/authority-store-paths.mjs';
import { runGatewayStateCli, upsertOfflineSession } from '../modules/gateway/state-cli.mjs';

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

function fixture(t, now = () => 1_800_000_000_000) {
  const queue = openAgentQueueStore(':memory:', { now });
  t.after(() => queue.close());
  return queue;
}

function directory(t) {
  const dir = mkdtempSync(join(tmpdir(), 'agent-queue-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function controlFixture(t, options, hostRequest = () => true) {
  const queue = fixture(t, () => Date.now());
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
  state.upsertHost({ hostId: 'queue-host', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online',
    metadata: { hostGeneration: 1, queueAdmissionInstanceId: 'queue-instance' } });
  const provider = { machineId: 'node-a', service: 'ahp-host', role: 'provider', generation: 1,
    registrationId: 'queue-provider', capabilities: ['ahp-host-queue-admission/1'],
    metadata: { hostId: 'queue-host', queueAdmissionInstanceId: 'queue-instance' }, available: true };
  const providers = [provider];
  const events = [];
  const control = createControlPlane({
    stateStore: state, agentQueueStore: queue, listLiveProviders: () => providers.filter(candidate => candidate.available),
    onEvent: event => events.push(event),
    openHubStream: async ({ registrationId } = {}) => {
      const selected = providers.find(candidate => candidate.registrationId === registrationId) ?? provider;
      let receive;
      let disconnect;
      return {
        ok: true, providerRegistrationId: selected.registrationId, providerMachineId: selected.machineId,
        providerRole: selected.role, providerGeneration: selected.generation,
        stream: {
          onData: fn => { receive = fn; }, onClose: fn => { disconnect = fn; }, end() {},
          write(data) {
            const request = JSON.parse(data.toString('utf8'));
            const response = hostRequest(request, selected);
            const reply = { ok: response === true, sessionId: request.sessionId, claimId: request.claimId,
              committed: request.committed, ...(response && typeof response === 'object' ? response : {}) };
            queueMicrotask(() => response === 'disconnect' ? disconnect() : receive(Buffer.from(`${JSON.stringify(reply)}\n`)));
          },
        },
      };
    },
    ...options,
  });
  const dispatch = (op, params, actor = operator) => control.dispatch({ op, params }, actor);
  return { queue, state, events, dispatch, control, provider, providers };
}

function bindFreshSuccessor(state, sessionId) {
  state.updateSessionStatus(sessionId, { status: 'idle', metadata: { hostId: 'queue-host' } }, { freshQueueAdmission: true });
}

function releaseThread(state, lease) {
  state.upsertThread({ threadId: lease.threadId, activeSessionId: null, expectedRevision: lease.revision });
}

function planSwitch(state, queue) {
  const item = add(queue, { threadId: 'task-b' });
  releaseThread(state, state.upsertThread({ threadId: 'task-a', activeSessionId: item.sessionId }));
  state.upsertThread({ threadId: item.threadId, activeSessionId: 'session-d' });
  bindFreshSuccessor(state, 'session-d');
  return { item, params: { sessionId: item.sessionId, successorSessionId: 'session-d',
    currentThreadId: 'task-a', idempotencyKey: 'next-b', taskSwitchVerified: proof } };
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
  assert.deepEqual(reordered, { sessionId: 'session-a', items: [
    { queueItemId: b.queueItemId, position: 0, revision: 2 },
    { queueItemId: a.queueItemId, position: 1, revision: 2 },
    { queueItemId: c.queueItemId, position: 2, revision: 1 },
  ] });
  assert.deepEqual(keys(queue.list()), keys([c, b, a]));
});

test('a lost writer fence blocks a queue mutation before writes and rolls back before commit', t => {
  let failAt = 0;
  let checks = 0;
  let itemsAtFailure;
  const queue = openAgentQueueStore(':memory:', { withWriterLease: write => write(() => {
    if (++checks === failAt) {
      itemsAtFailure = queue.list().length;
      throw Object.assign(new Error('Writer lease lost'), { code: 'concurrent-writer' });
    }
  }) });
  t.after(() => queue.close());
  for (const [step, written] of [[1, 0], [2, 1]]) {
    checks = 0;
    failAt = step;
    assert.throws(() => add(queue, { idempotencyKey: 'same-request' }), { code: 'concurrent-writer' });
    assert.equal(itemsAtFailure, written);
    assert.deepEqual(queue.list(), []);
  }
  failAt = 0;
  assert.equal(add(queue, { idempotencyKey: 'same-request' }).status, 'queued');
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
  const blocked = setStatus(queue, add(queue, { threadId: 'task-b', agentKey: 'review-slot', priority: 90 }), 'waiting', { blockerInfo });
  const returned = setStatus(queue, blocked, 'returned');
  const b = queue.reassign({ queueItemId: returned.queueItemId, toSessionId: args.sessionId, toAgentKey: 'review-slot',
    machineId: 'node-a', expectedRevision: returned.revision, actor: owner });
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
    status: item === b ? 'active' : item.status, blockerInfo: item === b ? null : item.blockerInfo,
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
  assert.throws(() => queue.next({ ...args, idempotencyKey: 'next-b' }), { code: 'queue-work-active' });
  assert.equal(find(queue, second).status, 'queued');
  setStatus(queue, activated, 'waiting', { blockerInfo });
  assert.equal(queue.next({ ...args, idempotencyKey: 'next-b' }).queueItemId, second.queueItemId);
});

test('empty polls leave no receipt and expired activation keys cannot consume more work', t => {
  let time = Date.now();
  const queue = openAgentQueueStore(':memory:', { now: () => time });
  t.after(() => queue.close());
  const args = { sessionId: 'session-a', currentThreadId: 'task-a', idempotencyKey: 'poll-a', actor: owner };
  assert.equal(queue.next(args), null);
  const first = add(queue);
  const second = add(queue);
  assert.equal(queue.next(args).queueItemId, first.queueItemId);
  time += 25 * 60 * 60 * 1000;
  assert.throws(() => queue.next(args), { code: 'idempotency-expired' });
  assert.equal(find(queue, second).status, 'queued');
  setStatus(queue, find(queue, first), 'done');
  assert.equal(queue.next({ ...args, idempotencyKey: 'poll-b' }).queueItemId, second.queueItemId);
  time -= 25 * 60 * 60 * 1000;
  assert.throws(() => queue.next(args), { code: 'idempotency-expired' });
});

test('handoff retry replays the original result and leaves newly queued work in the old session', t => {
  const queue = fixture(t);
  const first = add(queue);
  const params = { fromSessionId: first.sessionId, toSessionId: 'session-b', idempotencyKey: 'handoff-a', actor: owner };
  const moved = queue.handoffToSuccessor(params);
  const later = add(queue);
  assert.deepEqual(queue.handoffToSuccessor(params), moved);
  assert.equal(find(queue, later).sessionId, first.sessionId);
  assert.throws(() => queue.handoffToSuccessor({ ...params, toSessionId: 'session-c' }), { code: 'idempotency-conflict' });
});

test('a same-Task handoff cannot merge two active items even at distinct positions', t => {
  const queue = fixture(t);
  const from = setStatus(queue, add(queue), 'active');
  const filler = add(queue, { sessionId: 'session-b' });
  const to = setStatus(queue, add(queue, { sessionId: 'session-b' }), 'active');
  setStatus(queue, filler, 'done');
  const request = { fromSessionId: from.sessionId, toSessionId: to.sessionId, actor: owner, idempotencyKey: 'handoff-a' };
  assert.notEqual(from.position, to.position);
  assert.throws(() => queue.handoffToSuccessor(request), { code: 'queue-handoff-conflict' });
  assert.deepEqual(find(queue, from), from);
  assert.deepEqual(find(queue, to), to);
  assert.equal(queue.listEvents(from.queueItemId).some(event => event.eventType === 'successor-handoff'), false);
  setStatus(queue, to, 'waiting', { blockerInfo });
  assert.equal(queue.handoffToSuccessor(request).activeItemId, from.queueItemId);
});

test('handoff appends incoming positions after the successor maximum in source order', t => {
  const queue = fixture(t);
  const first = add(queue, { priority: 10 });
  const gap = add(queue);
  const last = add(queue, { priority: 90 });
  setStatus(queue, gap, 'done');
  const predecessor = add(queue, { sessionId: 'session-b' });
  const existing = add(queue, { sessionId: 'session-b' });
  setStatus(queue, predecessor, 'done');
  queue.handoffToSuccessor({ fromSessionId: first.sessionId, toSessionId: existing.sessionId, actor: owner });
  assert.deepEqual([existing, first, last].map(item => {
    const moved = find(queue, item);
    return [moved.sessionId, moved.position];
  }), [['session-b', 1], ['session-b', 2], ['session-b', 3]]);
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
  assert.equal(moved.activeItemId, a.queueItemId);
  assert.equal(Object.hasOwn(moved, 'items'), false);
  assert.deepEqual([a, b, c].map(item => find(queue, item)).map(item => [item.status, item.position, item.agentKey]), [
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
    const params = { sessionId: queued.sessionId, ...(status ? { status, expectedRevision: state.getSession(queued.sessionId).revision } : {}) };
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
    op: 'sessions.updateStatus', params: { sessionId: waiting.sessionId, status: 'failed', expectedRevision: state.getSession(waiting.sessionId).revision },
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
  let canReturn = false;
  let pending = false;
  let hostCreates = 0;
  const reclaim = queue.reclaimOrphaned;
  t.mock.method(queue, 'reclaimOrphaned', params => {
    if (!canReturn) throw new Error('Queue writer is unavailable');
    return reclaim(params);
  });
  t.mock.method(state, 'attachVenue', ({ sessionId }) => {
    assert.equal(state.getSession(sessionId).status, 'starting');
    waiting = setStatus(queue, add(queue, { sessionId }), 'waiting', { blockerInfo });
    throw new Error('Fixture attachment refusal');
  });
  const control = createControlPlane({
    stateStore: state, agentQueueStore: queue,
    deferQueueReclaim: () => { pending = true; }, hasPendingQueueReclaim: () => pending,
    queueReclaimComplete: () => { pending = false; },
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
            if (request.op === 'session.create') hostCreates += 1;
            const result = request.op === 'session.create' ? { sessionId: request.sessionId ?? 'session-new', deduplicated: false, fresh: true }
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
  assert.equal(find(queue, waiting).status, 'waiting');
  const held = await call({ sessionId: 'session-starting' });
  assert.equal(held.code, 'queue-reclaim-pending');
  assert.equal(hostCreates, 1);
  assert.equal(pending, true);
  canReturn = true;
  const retry = await call({ sessionId: 'session-starting' });
  assert.equal(retry.ok, true, retry.message);
  assert.equal(pending, false);
  assert.equal(find(queue, waiting).status, 'returned');
  assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
  assert.equal(state.getSession('session-starting').freshQueueAdmission, true);
});

test('a forced close does not return follow-ups until both Hosts have stopped', async t => {
  let migrationHostStopped = false;
  const { queue, state, dispatch, provider, providers } = controlFixture(t, {}, (request, selected) => {
    if (request.op !== 'session.close') return false;
    return selected.registrationId === provider.registrationId || migrationHostStopped
      ? { ok: true, closed: true } : { ok: false, code: 'host-unreachable' };
  });
  const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
  bindFreshSuccessor(state, waiting.sessionId);
  state.upsertHost({ hostId: 'target-host', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online' });
  providers.push({ ...provider, registrationId: 'target-registration', metadata: { hostId: 'target-host' } });
  state.updateSessionStatus(waiting.sessionId, { status: 'idle', metadata: { pendingMigrationTargetHostId: 'target-host' } });
  const params = { sessionId: waiting.sessionId, expectedRevision: state.getSession(waiting.sessionId).revision,
    force: true, reason: 'Record closure and reconcile the other Host' };
  const first = await dispatch('sessions.close', params, admin);
  assert.equal(first.result.session.status, 'closed', first.message);
  assert.deepEqual(first.result.session.pendingHostCloseIds, ['target-host']);
  assert.equal(find(queue, waiting).status, 'waiting');
  assert.equal((await dispatch('agents.queue.reclaimOrphaned', { sessionId: waiting.sessionId }, admin)).code, 'invalid-state');
  migrationHostStopped = true;
  const second = await dispatch('sessions.close', params, admin);
  assert.equal(second.result.hostClosed, true, second.message);
  assert.equal(find(queue, waiting).status, 'returned');
  assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
});

for (const op of ['sessions.close', 'sessions.retireIdle']) {
  test(`${op} returns follow-ups after confirmed stop but keeps a late unsettled claim`, async t => {
    let claim;
    const { queue, state, dispatch } = controlFixture(t, {}, request => {
      if (request.op !== 'session.close') return false;
      claim = state.upsertClaim({ claimId: claim.claimId, sessionId: request.sessionId, machineId: 'node-a', owner,
        resourceKind: 'container', resourceId: 'existing-container', dirtyState: 'dirty' });
      return { ok: true, closed: true, retirementId: request.retirementId, ahpIdle: true, queuedTurns: 0 };
    });
    const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
    bindFreshSuccessor(state, waiting.sessionId);
    claim = state.upsertClaim({ sessionId: waiting.sessionId, machineId: 'node-a', owner,
      resourceKind: 'container', resourceId: 'existing-container', dirtyState: 'clean' });
    const result = await dispatch(op, { sessionId: waiting.sessionId, quietBoundary: { ahpIdle: true, queuedTurns: 0 } });
    if (op === 'sessions.close') assert.equal(result.code, 'requires-settlement', result.message);
    else assert.equal(result.result?.retired, false, result.message);
    assert.ok(claim);
    assert.equal(state.getSession(waiting.sessionId).executionEndConfirmed, true);
    assert.equal(state.getSession(waiting.sessionId).status, 'draining');
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
    assert.equal(find(queue, waiting).status, 'returned');
    assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
  });
}

test('failed queue verification discards a newly acknowledged unregistered Host session', async t => {
  const requests = [];
  const { state, dispatch } = controlFixture(t, { isQueueStoreCheckUnavailable: () => true, getAgentQueueStore: () => null }, request => {
    requests.push(request);
    return request.op === 'session.create' ? { ok: true, sessionId: 'new-host-session', fresh: true }
      : { ok: true, sessionId: request.sessionId, closed: true };
  });
  const reply = await dispatch('sessions.instantiate', { hostId: 'queue-host' });
  assert.equal(reply.code, 'queue-reclaim-pending', reply.message);
  assert.deepEqual(requests.map(request => request.op), ['session.create', 'session.close']);
  assert.equal(requests[1].discardUnregistered, true);
  assert.equal(state.getSession('new-host-session'), null);
});

test('a deduplicated but unused Host session remains eligible as a successor', async t => {
  const { state, dispatch } = controlFixture(t, {}, request => request.op === 'session.create'
    ? { ok: true, sessionId: request.sessionId, deduplicated: true, fresh: true } : true);
  const result = await dispatch('sessions.instantiate', { hostId: 'queue-host', sessionId: 'fresh-retry', idempotencyKey: 'session-retry' });
  assert.equal(result.ok, true, result.message);
  assert.equal(state.getSession('fresh-retry').freshQueueAdmission, true);
});

test('list does not open a writable queue or initialize an absent database', async t => {
  const dir = directory(t);
  const path = join(dir, 'uninitialized.sqlite');
  const { dispatch } = controlFixture(t, {
    getAgentQueueStore: () => { throw new Error('list must not enter the writer or orphan sweep'); },
    readAgentQueueStore: read => withAgentQueueReader(path, read),
  });
  const result = await dispatch('agents.queue.list', { sessionId: 'session-a' });
  assert.deepEqual(result.result, { items: [], nextCursor: null });
  assert.deepEqual(readdirSync(dir), []);
});

test('standby and read-only Gateways refuse to list against a different queue snapshot', async t => {
  for (const options of [{ standby: true }, { readOnly: true }]) {
    const state = createGatewayStateStore(options);
    try {
      const control = createControlPlane({
        stateStore: state, readAgentQueueStore: () => assert.fail('Read current queue data against stale authorization'),
      });
      assert.equal((await control.dispatch({ op: 'agents.queue.list' }, operator)).code, 'standby-writer');
    } finally { state.close(); }
  }
});

test('ordinary owners can stage queued follow-ups across Tasks but cannot share a dedicated assignment', async t => {
  const { queue, state, dispatch } = controlFixture(t);
  state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-d' });
  state.upsertThread({ threadId: 'task-b' });
  const item = add(queue, { threadId: 'task-b', assignmentMode: 'dedicated' });
  const enqueue = { sessionId: 'session-d', threadId: 'task-b', title: 'Unrelated follow-up', assignmentMode: 'dedicated' };
  const reassign = { queueItemId: item.queueItemId, toSessionId: 'session-d', expectedRevision: item.revision };
  assert.equal((await dispatch('agents.queue.enqueue', enqueue)).code, 'dedicated-agent-required');
  const staged = await dispatch('agents.queue.enqueue', { ...enqueue, assignmentMode: 'queued' });
  assert.equal(staged.result.status, 'queued', staged.message);
  const ordinary = add(queue, { threadId: 'task-b' });
  assert.equal((await dispatch('agents.queue.reassign', {
    ...reassign, queueItemId: ordinary.queueItemId, expectedRevision: ordinary.revision,
  })).result.sessionId, 'session-d');
  assert.equal((await dispatch('agents.queue.reassign', reassign)).code, 'dedicated-agent-required');
  assert.equal((await dispatch('agents.queue.reassign', { ...reassign, operatorOverride: true })).code, 'forbidden');
  assert.equal((await dispatch('agents.queue.reassign', { ...reassign, operatorOverride: true }, admin)).result.sessionId, 'session-d');
  assert.equal((await dispatch('agents.queue.enqueue', { ...enqueue, operatorOverride: true }, admin)).result.assignmentMode, 'dedicated');
});

test('enqueue honors a linked intake’s mandatory dedicated assignment', async t => {
  const intake = openRoutingIntakeStore(':memory:');
  t.after(() => intake.close());
  const { dispatch, queue } = controlFixture(t, { routingIntakeStore: intake });
  const item = await intake.submitIntake({ owner, message: 'Review the intake results', requirements: { dedicatedAgent: true } });
  const params = { sessionId: 'session-d', threadId: 'task-a', intakeId: item.intakeId, title: 'Review intake' };
  const omitted = await dispatch('agents.queue.enqueue', params);
  assert.equal(omitted.code, 'dedicated-agent-required', omitted.message);
  assert.equal((await dispatch('agents.queue.enqueue', { ...params, requirements: { dedicatedAgent: false } })).code, 'dedicated-agent-required');
  assert.deepEqual(queue.list(), []);
  const assigned = await dispatch('agents.queue.enqueue', { ...params, assignmentMode: 'dedicated' });
  assert.equal(assigned.result.requirements.dedicatedAgent, true, assigned.message);
});

test('enqueue and reassign inherit the Task’s dedicated requirement without intakeId', async t => {
  const intake = openRoutingIntakeStore(':memory:');
  const forum = openForumStore(':memory:');
  t.after(() => intake.close());
  t.after(() => forum.close());
  const { dispatch, queue } = controlFixture(t, { routingIntakeStore: intake, getForumStore: () => forum });
  const { intakeId, revision } = await intake.submitIntake({
    owner, message: 'Implement a calendar importer', requirements: { dedicatedAgent: true },
  });
  const decided = intake.decideIntake({ intakeId, expectedRevision: revision, actorPrincipal: owner, verdict: 'approved' });
  forum.createThread({ threadId: 'task-a', owner, title: 'Calendar importer', metadata: { machineId: 'node-a' } });
  intake.markDispatched({ intakeId, expectedRevision: decided.revision, status: 'dispatched', resultRef: { threadId: 'task-a' } });
  const enqueue = await dispatch('agents.queue.enqueue', { sessionId: 'session-d', threadId: 'task-a', title: 'Review intake' });
  assert.equal(enqueue.code, 'dedicated-agent-required', enqueue.message);
  const legacy = add(queue);
  const params = { queueItemId: legacy.queueItemId, expectedRevision: legacy.revision, toSessionId: 'session-d' };
  assert.equal((await dispatch('agents.queue.reassign', params)).code, 'dedicated-agent-required');
  const override = await dispatch('agents.queue.reassign', { ...params, operatorOverride: true }, admin);
  assert.equal(override.result.requirements.dedicatedAgent, true, override.message);
});

test('active work cannot be reassigned until the worker parks it', t => {
  const queue = fixture(t);
  const active = setStatus(queue, add(queue), 'active');
  const reassign = expectedRevision => queue.reassign({
    queueItemId: active.queueItemId, expectedRevision, toSessionId: 'session-d', actor: owner,
  });
  assert.throws(() => reassign(active.revision), { code: 'invalid-state', message: /handoffToSuccessor/ });
  assert.deepEqual(find(queue, active), active);
  assert.equal(reassign(setStatus(queue, active, 'waiting', { blockerInfo }).revision).status, 'queued');
});

test('active work cannot be removed before the worker parks it', t => {
  const queue = fixture(t);
  const active = setStatus(queue, add(queue), 'active');
  const remove = item => queue.remove({ queueItemId: item.queueItemId, expectedRevision: item.revision, actor: owner });
  assert.throws(() => remove(active), { code: 'invalid-state', message: /Park, return, or complete/ });
  assert.deepEqual(find(queue, active), active);
  assert.equal(remove(setStatus(queue, active, 'waiting', { blockerInfo })).removed, true);
});

test('queue assignment fails closed when a configured Forum store cannot be opened', async t => {
  let fault = { code: 'unsupported-schema', message: 'Forum schema is newer than the Gateway' };
  const { queue, dispatch } = controlFixture(t, { getForumStore: () => null, getForumStoreError: () => fault });
  const item = add(queue);
  const enqueue = () => dispatch('agents.queue.enqueue', { sessionId: 'session-d', threadId: 'task-b', title: 'Review results' });
  const reassign = () => dispatch('agents.queue.reassign', {
    queueItemId: item.queueItemId, expectedRevision: item.revision, toSessionId: 'session-d',
  });
  assert.equal((await enqueue()).code, fault.code);
  assert.equal((await reassign()).code, fault.code);
  assert.deepEqual(queue.list({ sessionId: 'session-d' }), []);
  assert.deepEqual(find(queue, item), item);
  fault = null;
  assert.equal((await enqueue()).ok, true);
});

test('approved dedicated placement survives enqueue and reassign through either Task record', async t => {
  const forum = openForumStore(':memory:');
  const intake = openRoutingIntakeStore(':memory:');
  t.after(() => { forum.close(); intake.close(); });
  const { queue, dispatch } = controlFixture(t, { routingIntakeStore: intake, getForumStore: () => forum });
  forum.createThread({ threadId: 'forum-task', owner, title: 'Dedicated venue',
    metadata: { assignmentMode: 'dedicated', machineId: 'node-a' } });
  forum.createThread({ threadId: 'intake-task', owner, title: 'Dedicated request', metadata: { machineId: 'node-a' } });
  const item = await intake.submitIntake({ owner, message: 'Implement a calendar importer' });
  const approved = intake.decideIntake({ intakeId: item.intakeId, actorPrincipal: owner, expectedRevision: item.revision,
    verdict: 'overridden', overrideRoute: { routeKind: 'new_task', assignmentMode: 'dedicated' } });
  intake.markDispatched({ intakeId: item.intakeId, expectedRevision: approved.revision, status: 'dispatched', resultRef: { threadId: 'intake-task' } });
  for (const threadId of ['forum-task', 'intake-task']) {
    const enqueue = await dispatch('agents.queue.enqueue', { sessionId: 'session-d', threadId, title: 'Review results' });
    assert.equal(enqueue.code, 'dedicated-agent-required', enqueue.message);
    const followup = add(queue, { threadId });
    const params = { queueItemId: followup.queueItemId, expectedRevision: followup.revision, toSessionId: 'session-d' };
    assert.equal((await dispatch('agents.queue.reassign', params)).code, 'dedicated-agent-required');
    const override = await dispatch('agents.queue.reassign', { ...params, operatorOverride: true }, admin);
    assert.equal(override.result.requirements.dedicatedAgent, true, override.message);
  }
});

test('specialty display names accept punctuation but still reject unsafe metadata', t => {
  const queue = fixture(t);
  const requiredSpecialty = ['C++', 'Data analysis'];
  assert.deepEqual(add(queue, { requirements: { requiredSpecialty } }).requirements.requiredSpecialty, requiredSpecialty);
  for (const name of ['', 'password handbook']) {
    assert.throws(() => add(queue, { requirements: { requiredSpecialty: [name] } }), { code: 'invalid-input' });
  }
});

test('activation history distinguishes a fresh replacement from its prior incarnation', t => {
  const queue = fixture(t);
  const sessionId = 'reusable-worker';
  const priorBirth = '2026-01-01T00:00:00.000Z';
  const nextBirth = '2026-01-02T00:00:00.000Z';
  const original = add(queue, { sessionId, sessionCreatedAt: priorBirth });
  const active = queue.next({ sessionId, sessionCreatedAt: priorBirth, currentThreadId: original.threadId, actor: owner });
  setStatus(queue, active, 'done');
  const queued = add(queue, { threadId: 'target-task' });
  const next = sessionCreatedAt => queue.next({
    sessionId: queued.sessionId, currentThreadId: 'outgoing-task', successorSessionId: sessionId,
    taskSwitchVerified: proof, actor: owner, authorizeSuccessor: () => ({ sessionCreatedAt, executionRevision: 1 }),
  });
  assert.throws(() => next(priorBirth), { code: 'task-switch-isolation-required', message: /already activated/ });
  const replacement = next(nextBirth);
  assert.equal(replacement.status, 'active');
  assert.equal(replacement.sessionCreatedAt, nextBirth);
  assert.equal(replacement.queueItemId, queued.queueItemId);
});

test('enqueue inherits linked specialties, exit criteria, and bounded priority unless supplied by the caller', async t => {
  const inherited = { requiredSpecialty: ['Database review'], exitCriteria: [{ check: 'Verified migration' }], priority: 124.3 };
  const linked = { owner, machineId: 'node-a', requirements: inherited };
  const intake = { getTaskIntake: threadId => threadId === 'intake-task' ? linked : null, getIntake: () => linked };
  const { dispatch } = controlFixture(t, { routingIntakeStore: intake });
  const input = { sessionId: 'session-d', threadId: 'intake-task', title: 'Review results' };
  const defaulted = await dispatch('agents.queue.enqueue', input);
  assert.equal(defaulted.ok, true, defaulted.message);
  assert.equal(defaulted.result.priority, 100);
  assert.deepEqual(defaulted.result.requirements, { ...inherited, priority: 100 });
  const supplied = { requiredSpecialty: ['Release review'], exitCriteria: [], priority: 12 };
  const overridden = await dispatch('agents.queue.enqueue', { ...input, intakeId: 'source', priority: supplied.priority,
    requirements: { requiredSpecialty: supplied.requiredSpecialty, exitCriteria: supplied.exitCriteria } });
  assert.equal(overridden.ok, true, overridden.message);
  assert.equal(overridden.result.priority, 12);
  assert.deepEqual(overridden.result.requirements, supplied);
});

test('a keyed enqueue replay does not re-read mutable intake requirements', async t => {
  let finalRoute = null;
  let reads = 0;
  const intake = {
    getTaskIntake: () => null,
    getIntake: () => { reads++; return { owner, machineId: 'node-a', requirements: {}, finalRoute }; },
  };
  const { dispatch } = controlFixture(t, { routingIntakeStore: intake });
  const params = { sessionId: 'session-d', threadId: 'task-a', intakeId: 'source', title: 'Review results', idempotencyKey: 'offer' };
  const original = await dispatch('agents.queue.enqueue', params);
  assert.equal(original.ok, true, original.message);
  finalRoute = { routeKind: 'new_task', proposedAssignmentMode: 'dedicated' };
  assert.deepEqual((await dispatch('agents.queue.enqueue', params)).result, original.result);
  assert.equal((await dispatch('agents.queue.enqueue', { ...params, priority: 50 })).code, 'idempotency-conflict');
  assert.equal(reads, 1);
  assert.equal((await dispatch('agents.queue.enqueue', { ...params, idempotencyKey: 'new' })).code, 'dedicated-agent-required');
});

test('finishing active work requires its Task lease and original execution revision', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const { sessionId, threadId } = add(queue);
  add(queue);
  const lease = state.upsertThread({ threadId, activeSessionId: sessionId });
  const activate = async key => (await dispatch('agents.queue.next', {
    sessionId, currentThreadId: threadId, idempotencyKey: key,
  })).result;
  const write = (item, status, extra) => dispatch('agents.queue.updateStatus', {
    queueItemId: item.queueItemId, expectedRevision: item.revision, status, ...extra,
  });
  assert.equal((await write(await activate('finish-current'), 'done')).result.status, 'done');
  const stale = await activate('finish-stale');
  const advanced = state.upsertThread({ threadId, expectedRevision: lease.revision, incrementExecutionRevision: true });
  assert.equal((await write(stale, 'done')).code, 'task-switch-isolation-required');
  releaseThread(state, advanced);
  assert.equal((await write(stale, 'done')).code, 'task-switch-isolation-required');
  state.updateSessionStatus(sessionId, { status: 'suspended' }, { executionEndConfirmed: true });
  assert.equal((await write(stale, 'waiting', { blockerInfo })).result.status, 'waiting');
});

test('an active follow-up cannot be parked or returned until its turn is confirmed stopped', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const active = setStatus(queue, add(queue), 'active');
  const change = (status, expectedRevision = active.revision) => dispatch('agents.queue.updateStatus', {
    queueItemId: active.queueItemId, status, expectedRevision,
  });
  for (const status of ['waiting', 'returned']) {
    assert.equal((await change(status)).code, 'task-switch-isolation-required');
  }
  assert.deepEqual(find(queue, active), active);
  state.updateSessionStatus(active.sessionId, { status: 'suspended' }, { executionEndConfirmed: true });
  assert.equal((await change('waiting', active.revision + 1)).code, 'stale-revision');
  assert.equal((await change('returned')).result.status, 'returned');
});

for (const status of ['suspended', 'idle']) {
  test(`a ${status === 'idle' ? 'pending-close' : status} session can receive waiting work but not active work`, async t => {
    const { queue, state, dispatch } = controlFixture(t);
    const target = add(queue, { sessionId: 'session-d' });
    const active = setStatus(queue, add(queue), 'active');
    const thread = state.upsertThread({ threadId: target.threadId, activeSessionId: active.sessionId });
    state.upsertThread({ threadId: thread.threadId, activeSessionId: target.sessionId, expectedRevision: thread.revision });
    state.updateSessionStatus(target.sessionId, { status, metadata: { hostClosePending: status === 'idle' } });
    const next = await dispatch('agents.queue.next', {
      sessionId: target.sessionId, currentThreadId: target.threadId, idempotencyKey: 'next-a',
    });
    assert.equal(next.code, 'invalid-state');
    assert.equal(find(queue, target).status, 'queued');
    // Keep distinct positions so the successor's existing queued item does not conflict with the handoff.
    setStatus(queue, target, 'done');
    const transfer = () => dispatch('agents.queue.handoffToSuccessor', {
      fromSessionId: active.sessionId, toSessionId: target.sessionId, idempotencyKey: 'handoff-a',
    });
    assert.equal((await transfer()).code, 'invalid-state');
    assert.equal(find(queue, active).status, 'active');
    setStatus(queue, active, 'waiting', { blockerInfo });
    assert.equal((await transfer()).result.transferredCount, 1);
    assert.deepEqual(find(queue, active).blockerInfo, blockerInfo);
  });
}

test('terminal status requires a current revision and retries cannot close a replacement session', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const sessionId = 'session-a';
  const revision = state.getSession(sessionId).revision;
  const close = expectedRevision => dispatch('sessions.updateStatus', { sessionId, status: 'closed', expectedRevision });
  assert.equal((await close()).code, 'invalid-input');
  assert.equal((await close(revision + 1)).code, 'stale-revision');
  const first = await close(revision);
  assert.equal(first.ok, true, first.message);
  const replay = await close(revision);
  assert.equal(replay.ok, true, replay.message);
  assert.deepEqual(replay.result, first.result);
  state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle' });
  const item = add(queue);
  assert.equal((await close(revision)).code, 'stale-revision');
  const report = expectedRevision => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId, status: 'closed', expectedRevision },
  }, operator);
  assert.equal(report().code, 'invalid-input');
  assert.equal(report(revision).code, 'conflict');
  assert.equal(state.getSession(sessionId).status, 'idle');
  assert.equal(find(queue, item).status, 'queued');
});

test('terminal upsert checks the observed revision before queue callbacks', t => {
  const { state, queue, control } = controlFixture(t);
  const sessionId = 'legacy-worker';
  const record = state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'legacy', status: 'idle' });
  const item = add(queue, { sessionId });
  let terminalCalls = 0;
  const write = expectedRevision => dispatchStateRpc(state, {
    op: 'sessions.upsert', params: { sessionId, machineId: 'node-a', status: 'failed', expectedRevision },
  }, operator, {}, { onSessionTerminal(session, actor) {
    terminalCalls += 1;
    control.reclaimSessionQueue(session, actor.principal);
  } });
  assert.equal(write().code, 'invalid-input');
  assert.equal(write(0).code, 'invalid-input');
  assert.equal(write(record.revision + 1).code, 'conflict');
  assert.equal(terminalCalls, 0);
  assert.equal(find(queue, item).status, 'queued');
  assert.equal(write(record.revision).ok, true);
  assert.equal(terminalCalls, 1);
  assert.equal(find(queue, item).status, 'returned');
});

test('Bridge queues wait for a stop report from the hosting satellite', async t => {
  const { state, queue, dispatch, control } = controlFixture(t);
  const sessionId = 'bridge-worker';
  const bridgeInstanceId = 'bridge-instance';
  state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle', metadata: { bridgeInstanceId } },
    { bridgePrincipal: owner });
  const session = state.updateSessionStatus(sessionId, { status: 'idle' }, { executionEndConfirmed: true });
  const item = add(queue, { sessionId });
  const close = await dispatch('sessions.close', { sessionId, force: true, reason: 'Finish cleanup' }, admin);
  assert.equal(close.code, 'bridge-stop-unconfirmed');
  const report = connectionId => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId, status: 'closed', expectedRevision: session.revision,
      bridgeInstanceId, bridgeSessionCreatedAt: session.createdAt, bridgeExecutionEnded: true },
  }, { ...operator, connectionId }, {}, {
    isAuthenticatedProviderPrincipal: identity => identity.service === 'bridge' && identity.connectionId === 'current-connection'
      && identity.bridgeInstanceId === bridgeInstanceId,
    onSessionTerminal: (closed, actor) => control.reclaimSessionQueue(closed, actor.principal),
  });
  assert.equal(report('unrelated-connection').code, 'forbidden');
  assert.equal(find(queue, item).status, 'queued');
  assert.equal(report('current-connection').ok, true);
  assert.equal(find(queue, item).status, 'returned');
});

test('authenticated Bridge suspension permits active handoff and later close without returning work on suspension', async t => {
  const { state, queue, dispatch, control } = controlFixture(t);
  const sessionId = 'bridge-worker';
  const bridgeInstanceId = 'bridge-instance';
  const session = state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { bridgeInstanceId } }, { bridgePrincipal: owner });
  const item = add(queue, { sessionId, sessionCreatedAt: session.createdAt });
  const lease = state.upsertThread({ threadId: item.threadId, activeSessionId: sessionId });
  const started = queue.next({ sessionId, sessionCreatedAt: session.createdAt, currentThreadId: item.threadId, actor: owner,
    verifyCurrent: () => lease.executionRevision });
  assert.equal(started.status, 'active');
  const suspend = connectionId => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId, status: 'suspended', expectedRevision: state.getSession(sessionId).revision,
      bridgeInstanceId, bridgeSessionCreatedAt: session.createdAt, bridgeExecutionSuspended: true },
  }, { ...operator, connectionId }, {}, {
    isAuthenticatedProviderPrincipal: identity => identity.service === 'bridge' && identity.connectionId === 'current-connection'
      && identity.bridgeInstanceId === bridgeInstanceId,
    onSessionTerminal: (closed, actor) => control.reclaimSessionQueue(closed, actor.principal),
  });
  assert.equal(suspend('unrelated-connection').code, 'forbidden');
  assert.equal(suspend('current-connection').ok, true);
  assert.equal(control.reclaimSessionQueue(state.getSession(sessionId), owner), null);
  assert.equal(find(queue, item).status, 'active');

  state.upsertThread({ threadId: item.threadId, activeSessionId: 'session-d', expectedRevision: lease.revision });
  const handedOff = await dispatch('agents.queue.handoffToSuccessor', {
    fromSessionId: sessionId, toSessionId: 'session-d', idempotencyKey: 'bridge-handoff',
  });
  assert.equal(handedOff.result?.activeItemId, item.queueItemId, handedOff.message);
  const remaining = add(queue, { sessionId, sessionCreatedAt: session.createdAt });
  const closed = await dispatch('sessions.close', { sessionId });
  assert.equal(closed.result?.hostClosed, true, closed.message);
  assert.equal(find(queue, remaining).status, 'returned');
  assert.equal(find(queue, item).sessionId, 'session-d');
});

test('only the authenticated Bridge principal that created a session can confirm its stop after reconnect', t => {
  const { state } = controlFixture(t);
  const provider = { ...admin, machineId: 'node-a', principal: 'bridge-provider' };
  const auth = { isAuthenticatedProviderPrincipal: identity => identity.service === 'bridge'
    && identity.machineId === 'node-a' && identity.bridgeInstanceId === 'bound-instance' };
  const create = dispatchStateRpc(state, {
    op: 'sessions.upsert',
    params: { sessionId: 'bound-bridge', machineId: 'node-a', generation: 1, provider: 'bridge', owner,
      status: 'idle', metadata: { bridgeInstanceId: 'bound-instance', bridgeCreateId: 'bound-create' } },
  }, { ...provider, connectionId: 'first-connection' }, {}, auth);
  assert.equal(create.ok, true, create.message);
  const bound = state.getSession('bound-bridge');
  assert.equal(bound.bridgePrincipal, provider.principal);
  const report = principal => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId: bound.sessionId, status: 'closed', expectedRevision: bound.revision,
      bridgeInstanceId: 'bound-instance', bridgeCreateId: 'bound-create',
      bridgeSessionCreatedAt: bound.createdAt, bridgeExecutionEnded: true },
  }, { ...provider, principal, connectionId: 'replacement-connection' }, {}, auth);
  assert.equal(report('an-unrelated-provider').code, 'forbidden');
  assert.deepEqual(state.getSession(bound.sessionId), bound);
  assert.equal(report(provider.principal).ok, true);
  assert.equal(state.getSession(bound.sessionId).bridgeExecutionEndConfirmed, true);
});

test('idle retirement does not alter a Bridge session or its claims without verified quiescence', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const sessionId = 'bridge-idle';
  const session = state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { bridgeInstanceId: 'idle-instance' } });
  const item = add(queue, { sessionId, sessionCreatedAt: session.createdAt });
  const claim = state.upsertClaim({ sessionId, machineId: 'node-a', owner, resourceKind: 'container',
    resourceId: 'idle-container', dirtyState: 'clean' });
  const retire = () => dispatch('sessions.retireIdle', { sessionId, quietBoundary: { ahpIdle: true, queuedTurns: 0 } });
  assert.equal((await retire()).code, 'bridge-stop-unconfirmed');
  assert.deepEqual(state.getSession(sessionId), session);
  assert.equal(state.getClaim(claim.claimId).status, 'active');
  assert.equal(find(queue, item).status, 'queued');
  state.updateSessionStatus(sessionId, {
    status: 'suspended', metadata: { suspensionExpiresAt: new Date(0).toISOString() },
  }, { bridgeSuspensionConfirmed: true });
  const retired = await retire();
  assert.equal(retired.result?.retired, true, retired.message);
  assert.equal(find(queue, item).status, 'returned');
  assert.equal(state.getClaim(claim.claimId).status, 'released');
});

test('same-Task activation refuses conflicting Forum and Gateway execution revisions', async t => {
  const { state, dispatch, queue } = controlFixture(t, {
    getForumStore: () => ({
      getWorkerBinding: () => ({ threadId: 'task-a', executionRevision: 2 }),
      getThread: () => ({ threadId: 'task-a', activeSessionId: 'session-a', executionRevision: 2 }),
    }),
  });
  const item = add(queue);
  const lease = state.upsertThread({ threadId: item.threadId, activeSessionId: item.sessionId });
  assert.equal(lease.executionRevision, 1);
  const reply = await dispatch('agents.queue.next', {
    sessionId: item.sessionId, currentThreadId: item.threadId, idempotencyKey: 'conflicting-leases',
  });
  assert.equal(reply.code, 'task-switch-isolation-required');
  assert.match(reply.message, /disagree on the execution revision/);
  assert.equal(find(queue, item).status, 'queued');
});

test('an older Host generation cannot update any status on its replacement', async t => {
  const { state, dispatch } = controlFixture(t);
  const current = state.upsertHost({ hostId: 'queue-host', machineId: 'node-a', status: 'online',
    metadata: { hostGeneration: 2, queueAdmissionInstanceId: 'current-instance' } });
  for (const status of ['online', 'draining', 'offline']) {
    const reply = await dispatch('hosts.upsert', { hostId: current.hostId, machineId: current.machineId,
      status, metadata: { hostGeneration: 1, queueAdmissionInstanceId: 'old-instance' } }, admin);
    assert.equal(reply.code, 'conflict');
  }
  assert.deepEqual(state.getHost(current.hostId), current);
});

test('a pre-queue Bridge can report closed during rollout only when its queue is empty', t => {
  const { state, queue, control } = controlFixture(t);
  const makeLegacy = sessionId => state.upsertSession({
    sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { backend: 'command', callerPrincipal: owner },
  });
  const empty = makeLegacy('legacy-empty');
  const bound = makeLegacy('legacy-queued');
  const item = add(queue, { sessionId: bound.sessionId });
  const close = (sessionId, expectedRevision, options = {}) => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId, status: 'closed', expectedRevision },
  }, operator, {}, options);
  const withQueue = { sessionHasQueuedWork: control.sessionHasQueuedWork };
  assert.equal(close(empty.sessionId, undefined, withQueue).ok, true);
  assert.equal(close(makeLegacy('legacy-no-store').sessionId).ok, true);
  assert.equal(close(bound.sessionId, undefined, withQueue).code, 'invalid-input');
  assert.equal(close(bound.sessionId, bound.revision, withQueue).code, 'bridge-stop-unconfirmed');
  assert.equal(find(queue, item).status, 'queued');
  const standby = makeLegacy('legacy-standby');
  t.mock.getter(state, 'standby', () => true);
  assert.equal(close(standby.sessionId, undefined, withQueue).code, 'standby-writer');
  assert.equal(state.getSession(standby.sessionId).status, 'idle');
});

test('a state-only session with the default Bridge label can close and return its queue', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const stateOnly = add(queue, { sessionId: 'state-only' });
  state.upsertSession({ sessionId: stateOnly.sessionId, machineId: 'node-a', owner, status: 'idle' });
  assert.equal(state.getSession(stateOnly.sessionId).provider, 'bridge');
  const closed = await dispatch('sessions.close', { sessionId: stateOnly.sessionId });
  assert.equal(closed.ok, true, closed.message);
  assert.equal(find(queue, stateOnly).status, 'returned');
});

test('new assignments reject old Bridge satellites but not the default state-only provider', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const hosted = 'legacy-worker';
  const stateOnly = 'state-only';
  state.upsertSession({ sessionId: hosted, machineId: 'node-a', owner, status: 'idle',
    metadata: { backend: 'command', callerPrincipal: owner } });
  state.upsertSession({ sessionId: stateOnly, machineId: 'node-a', owner, status: 'idle' });
  const enqueue = sessionId => dispatch('agents.queue.enqueue', { sessionId, threadId: 'task-a', title: 'Follow-up' });
  assert.equal((await enqueue(hosted)).code, 'bridge-upgrade-required');
  const assigned = await enqueue(stateOnly);
  assert.equal(assigned.ok, true, assigned.message);
  const item = add(queue);
  assert.equal((await dispatch('agents.queue.reassign', {
    queueItemId: item.queueItemId, expectedRevision: item.revision, toSessionId: hosted,
  })).code, 'bridge-upgrade-required');
  assert.equal(find(queue, item).sessionId, item.sessionId);
});

test('Bridge queue placement requires both a verified principal and a verifiable stop boundary', async t => {
  const { state, queue, dispatch, control } = controlFixture(t);
  const unbound = state.upsertSession({ sessionId: 'unbound-worker', machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { bridgeInstanceId: 'old-instance', bridgeCreateId: 'old-create', bridgeQueueStopVerifiable: true } });
  const native = state.upsertSession({ sessionId: 'native-worker', machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { bridgeInstanceId: 'native-instance', bridgeQueueStopVerifiable: false } },
  { bridgePrincipal: owner, bridgeQueueStopVerifiable: false });
  const place = sessionId => dispatch('agents.queue.enqueue', { sessionId, threadId: 'task-a', title: 'Follow-up' });
  assert.equal((await place(unbound.sessionId)).code, 'bridge-upgrade-required');
  assert.equal((await place(native.sessionId)).code, 'bridge-boundary-unverifiable');
  const reconcile = actor => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId: unbound.sessionId, status: 'idle', expectedRevision: unbound.revision,
      bridgeInstanceId: 'old-instance', bridgeCreateId: 'old-create', bridgeSessionCreatedAt: unbound.createdAt,
      bridgeQueueStopVerifiable: true },
  }, { ...actor, connectionId: 'reconnected-instance' }, {}, {
    isAuthenticatedProviderPrincipal: identity => identity.connectionId === 'reconnected-instance'
      && identity.bridgeInstanceId === 'old-instance',
  });
  assert.equal(reconcile(operator).code, 'bridge-binding-unverified');
  assert.equal(reconcile({ ...admin, allowedMachines: ['*'] }).ok, true);
  assert.equal((await place(unbound.sessionId)).ok, true);
  const close = () => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId: native.sessionId, status: 'closed', expectedRevision: native.revision,
      bridgeInstanceId: native.metadata.bridgeInstanceId, bridgeSessionCreatedAt: native.createdAt, bridgeWorkerExited: true },
  }, { ...operator, connectionId: 'native-connection' }, {}, {
    isAuthenticatedProviderPrincipal: identity => identity.connectionId === 'native-connection',
    sessionHasQueuedWork: control.sessionHasQueuedWork,
  });
  const old = add(queue, { sessionId: native.sessionId });
  assert.equal(close().code, 'bridge-boundary-unverifiable');
  setStatus(queue, old, 'returned');
  const closed = close();
  assert.equal(closed.result?.status, 'closed', closed.message);
  assert.notEqual(closed.result?.bridgeExecutionEndConfirmed, true);
});

test('an authenticated Bridge worker without containment cannot report a verified stop or suspension', t => {
  const { state } = controlFixture(t);
  const sessionId = 'uncontained-worker';
  const bridgeInstanceId = 'uncontained-provider';
  const session = state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { bridgeInstanceId } }, { bridgePrincipal: owner, bridgeQueueStopVerifiable: false });
  const report = (status, proof) => dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId, status, expectedRevision: session.revision,
      bridgeInstanceId, bridgeSessionCreatedAt: session.createdAt, ...proof },
  }, { ...operator, connectionId: 'uncontained-connection' }, {}, {
    isAuthenticatedProviderPrincipal: identity => identity.connectionId === 'uncontained-connection',
    sessionHasQueuedWork: () => false,
  });
  assert.equal(report('closed', { bridgeExecutionEnded: true }).code, 'bridge-boundary-unverifiable');
  assert.equal(report('suspended', { bridgeExecutionSuspended: true }).code, 'bridge-boundary-unverifiable');
  assert.deepEqual(state.getSession(sessionId), session);
  const closed = report('closed', { bridgeWorkerExited: true });
  assert.equal(closed.result?.status, 'closed', closed.message);
  assert.notEqual(closed.result.bridgeExecutionEndConfirmed, true);
});

test('a reconnect during Host session loss reconciliation schedules a serialized retry', async () => {
  const interrupted = Promise.withResolvers();
  const errors = [];
  let scans = 0;
  const onRegistered = createSessionLossReconciler(async () => {
    if (++scans === 1) await interrupted.promise;
  }, error => errors.push(error.message));
  const initial = onRegistered();
  await Promise.resolve();
  assert.equal(scans, 1);
  assert.equal(onRegistered(), initial);
  assert.equal(onRegistered(), initial);
  interrupted.reject(new Error('Gateway disconnected'));
  await initial;
  assert.equal(scans, 2);
  assert.deepEqual(errors, ['Gateway disconnected']);
});

test('a fleet operator can verify termination of a specific crashed Bridge instance, but disconnect alone does not return work', async t => {
  const bridgeInstanceId = 'crashed-satellite';
  let registered = true;
  const { state, queue, dispatch, control } = controlFixture(t, {
    listLiveProviders: () => registered ? [{ service: 'bridge', role: 'provider', machineId: 'node-a', metadata: { bridgeInstanceId } }] : [],
  });
  const session = state.upsertSession({ sessionId: 'bridge-worker', machineId: 'node-a', owner, status: 'idle', metadata: { bridgeInstanceId } });
  const item = setStatus(queue, add(queue, { sessionId: session.sessionId }), 'waiting', { blockerInfo });
  const params = { sessionId: session.sessionId, bridgeInstanceId, reason: 'bridge-instance-terminated',
    expectedRevision: session.revision, terminationConfirmed: true, workerBoundaryStopped: true,
    terminationEvidence: 'supervisor-stop-record-1' };
  const fleet = { ...admin, allowedMachines: ['*'] };
  const report = (extra, actor = fleet) => dispatch('sessions.reportUnrecoverable', { ...params, ...extra }, actor);
  assert.equal((await report({}, operator)).code, 'forbidden');
  assert.equal((await report({}, admin)).code, 'forbidden');
  assert.equal((await report({})).code, 'conflict');
  registered = false;
  assert.equal(control.reclaimSessionQueue(session, fleet.principal), null);
  assert.equal(find(queue, item).status, 'waiting');
  assert.equal((await report({ terminationConfirmed: false })).code, 'invalid-input');
  assert.equal((await report({ bridgeInstanceId: 'other-satellite' })).code, 'conflict');
  const stopped = await report({});
  assert.equal(stopped.ok, true, stopped.message);
  assert.equal(stopped.result.executionEndConfirmed, true);
  assert.equal(stopped.result.metadata.bridgeTermination.evidence, params.terminationEvidence);
  assert.equal(find(queue, item).status, 'returned');
  assert.deepEqual(find(queue, item).blockerInfo, blockerInfo);
});

test('Bridge satellite termination alone does not return follow-ups', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const bridgeInstanceId = 'satellite-exited';
  const sessionId = 'worker-still-running';
  const session = state.upsertSession({ sessionId, machineId: 'node-a', owner, status: 'idle', metadata: { bridgeInstanceId } });
  const item = add(queue, { sessionId });
  const params = { sessionId, bridgeInstanceId, reason: 'bridge-instance-terminated',
    expectedRevision: session.revision, terminationConfirmed: true, terminationEvidence: 'supervisor-stop-record' };
  const report = extra => dispatch('sessions.reportUnrecoverable', { ...params, ...extra }, { ...admin, allowedMachines: ['*'] });
  assert.equal((await report()).code, 'invalid-input');
  assert.equal((await report({ workerBoundaryStopped: false })).code, 'invalid-input');
  assert.deepEqual(state.getSession(sessionId), session);
  assert.equal(find(queue, item).status, 'queued');
  const accepted = await report({ workerBoundaryStopped: true });
  assert.equal(accepted.result?.executionEndConfirmed, true, accepted.message);
  assert.equal(find(queue, item).status, 'returned');
});

test('Bridge termination replays the accepted revision but rejects a changed report or replacement', async t => {
  const { state, dispatch } = controlFixture(t);
  const bridgeInstanceId = 'terminated-satellite';
  const sessionId = 'terminated-worker';
  const session = state.upsertSession({ sessionId, machineId: 'node-a', owner, status: 'idle', metadata: { bridgeInstanceId } });
  const params = { sessionId, bridgeInstanceId, reason: 'bridge-instance-terminated',
    expectedRevision: session.revision, terminationConfirmed: true, workerBoundaryStopped: true,
    terminationEvidence: 'supervisor-record' };
  const report = extra => dispatch('sessions.reportUnrecoverable', { ...params, ...extra }, { ...admin, allowedMachines: ['*'] });
  const first = await report();
  assert.equal(first.ok, true, first.message);
  assert.equal(first.result.metadata.bridgeTermination.expectedRevision, session.revision);
  assert.deepEqual((await report()).result, first.result);
  assert.equal((await report({ terminationEvidence: 'different-record' })).code, 'conflict');
  const closed = state.updateSessionStatus(sessionId, { status: 'closed' });
  assert.deepEqual((await report()).result, closed);
  const replacement = state.updateSessionStatus(sessionId, { status: 'idle' });
  assert.notEqual(replacement.createdAt, session.createdAt);
  assert.equal((await report()).code, 'conflict');
  assert.equal(state.getSession(sessionId).revision, replacement.revision);
});

test('closing a Bridge session after root exit returns the closed record without settling claims', async t => {
  const { state, dispatch, control } = controlFixture(t);
  const sessionId = 'closed-root-worker';
  const bridgeInstanceId = 'root-satellite';
  const session = state.upsertSession({ sessionId, machineId: 'node-a', owner, status: 'idle',
    metadata: { bridgeInstanceId }, provider: 'bridge' }, { bridgePrincipal: owner, bridgeQueueStopVerifiable: false });
  const claim = state.upsertClaim({ sessionId, machineId: 'node-a', owner, resourceKind: 'container',
    resourceId: 'remaining-custody', status: 'active' });
  const closed = dispatchStateRpc(state, {
    op: 'sessions.updateStatus', params: { sessionId, status: 'closed', expectedRevision: session.revision,
      bridgeInstanceId, bridgeSessionCreatedAt: session.createdAt, bridgeWorkerExited: true },
  }, { ...operator, connectionId: 'root-provider' }, {}, {
    isAuthenticatedProviderPrincipal: identity => identity.connectionId === 'root-provider',
    sessionHasQueuedWork: control.sessionHasQueuedWork,
  });
  assert.equal(closed.ok, true, closed.message);
  const retried = await dispatch('sessions.close', { sessionId });
  assert.equal(retried.result?.hostClosed, false, retried.message);
  assert.deepEqual(retried.result.session, closed.result);
  assert.deepEqual(retried.result.releasedClaims, []);
  assert.deepEqual(state.getClaim(claim.claimId), claim);
  assert.equal((await dispatch('sessions.close', { sessionId, requireHostConfirmation: true })).code, 'bridge-stop-unconfirmed');
});

test('close retry uses persisted execution confirmation to release the Forum lease', async t => {
  const retired = [];
  const forum = { getWorkerBinding: () => null, retireWorkerLease: lease => retired.push(lease) };
  const { state, dispatch } = controlFixture(t, { getForumStore: () => forum }, () => assert.fail('Host was already stopped'));
  const sessionId = 'session-a';
  const lease = { threadId: 'forum-task', executionRevision: 7 };
  bindFreshSuccessor(state, sessionId);
  const original = state.getSession(sessionId);
  state.updateSessionStatus(sessionId, { status: 'draining', metadata: { hostCloseForumLease: lease } }, {
    closeAcceptedRevision: original.revision, executionEndConfirmed: true,
  });
  const closed = await dispatch('sessions.close', { sessionId, expectedRevision: original.revision });
  assert.equal(closed.ok, true, closed.message);
  assert.equal(closed.result.hostClosed, true);
  assert.deepEqual(retired, [{ ...lease, sessionId, hasOpenCustody: false }]);
});

test('a reopened Bridge ID records a new Task admission instead of reusing the old one', t => {
  const { state } = controlFixture(t);
  const sessionId = 'bridge-worker';
  const initial = state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'bridge', status: 'idle',
    metadata: { bridgeInstanceId: 'prior-bridge', backend: 'test', callerPrincipal: owner } });
  state.upsertThread({ threadId: 'original-task', activeSessionId: sessionId });
  assert.equal(state.getSession(sessionId).admittedThreadId, 'original-task');
  state.updateSessionStatus(sessionId, { status: 'closed' }, { bridgeExecutionEndConfirmed: true });
  const reopened = state.upsertSession({ sessionId, machineId: 'node-a', owner, status: 'idle' });
  assert.notEqual(reopened.createdAt, initial.createdAt);
  assert.equal(reopened.admittedThreadId, null);
  assert.equal(reopened.taskAdmissionAmbiguous, false);
  assert.equal(reopened.bridgeExecutionEndConfirmed, false);
  assert.equal(reopened.metadata.bridgeInstanceId, undefined);
  state.upsertThread({ threadId: 'new-task', activeSessionId: sessionId });
  assert.equal(state.getSession(sessionId).admittedThreadId, 'new-task');
});

test('reopening a terminal session as suspended does not inherit execution-end confirmation', t => {
  const { state } = controlFixture(t);
  const start = sessionId => {
    state.upsertSession({ sessionId, machineId: 'node-a', owner, provider: 'legacy', status: 'idle' });
    state.updateSessionStatus(sessionId, { status: 'closed' }, { executionEndConfirmed: true });
  };
  start('update-reopen');
  start('upsert-reopen');
  start('fresh-confirmation');
  assert.equal(state.updateSessionStatus('update-reopen', { status: 'suspended' }).executionEndConfirmed, false);
  assert.equal(state.upsertSession({
    sessionId: 'upsert-reopen', machineId: 'node-a', status: 'suspended',
  }).executionEndConfirmed, false);
  assert.equal(state.updateSessionStatus('fresh-confirmation', { status: 'suspended' },
    { executionEndConfirmed: true }).executionEndConfirmed, true);
});

test('reopening via status update or upsert discards the prior Host close acknowledgement', t => {
  const { state } = controlFixture(t);
  const createClosed = sessionId => state.upsertSession({
    sessionId, machineId: 'node-a', owner, provider: 'ahp', status: 'closed',
    metadata: { hostCloseAcknowledged: true, hostId: 'node-a-host' },
  });
  const initial = createClosed('status-reopen-host');
  const replacement = createClosed('upsert-reopen-host');
  const reopened = [
    state.updateSessionStatus(initial.sessionId, { status: 'suspended' }),
    state.upsertSession({ sessionId: replacement.sessionId, machineId: 'node-a', status: 'idle' }),
  ];
  for (const session of reopened) {
    assert.equal(session.metadata.hostCloseAcknowledged, undefined);
    assert.equal(session.metadata.hostId, 'node-a-host');
  }
});

for (const force of [false, true]) {
  test(`an accepted close revision can finish cleanup after a ${force ? 'closed' : 'draining'} retry`, async t => {
    let hostAvailable = false;
    let hostCalls = 0;
    const { state, dispatch } = controlFixture(t, {}, request => {
      if (request.op !== 'session.close') return false;
      hostCalls += 1;
      return hostAvailable ? { ok: true, closed: true } : { ok: false, code: 'host-unreachable' };
    });
    const sessionId = 'session-a';
    bindFreshSuccessor(state, sessionId);
    const initialRevision = state.getSession(sessionId).revision;
    const close = expectedRevision => dispatch('sessions.close', {
      sessionId, expectedRevision, ...(force ? { force: true, reason: 'Finish terminal cleanup' } : {}),
    }, force ? admin : operator);
    const first = await close(initialRevision);
    assert.equal(first.ok, force, first.message);
    assert.equal(state.getSession(sessionId).status, force ? 'closed' : 'draining');
    assert.equal(state.getSession(sessionId).closeAcceptedRevision, initialRevision);
    if (!force) assert.equal((await close(initialRevision - 1)).code, 'stale-revision');
    hostAvailable = true;
    const retry = await close(initialRevision);
    assert.equal(retry.ok, true, retry.message);
    assert.equal(retry.result.hostClosed, true);
    assert.equal(hostCalls, 2);
  });
}

test('upsert cannot recreate a missing Session until its old queue can be checked and returned', t => {
  let unavailable = true;
  let pending = false;
  let backingQueue;
  const { queue, state, control } = controlFixture(t, {
    hasPendingQueueReclaim: id => pending && id === 'missing',
    getAgentQueueStore: () => unavailable ? null : backingQueue,
    isQueueStoreCheckUnavailable: () => unavailable,
  });
  backingQueue = queue;
  const item = add(queue, { sessionId: 'missing' });
  const upsert = () => dispatchStateRpc(state, {
    op: 'sessions.upsert', params: { sessionId: 'missing', machineId: 'node-a', status: 'idle' },
  }, operator, {}, { onSessionReuse: (session, caller) => control.assertSessionQueueReusable(session, caller.principal) });
  assert.equal(upsert().code, 'queue-reclaim-pending');
  pending = true;
  assert.equal(upsert().code, 'queue-reclaim-pending');
  assert.equal(find(queue, item).status, 'queued');
  unavailable = false;
  assert.equal(upsert().ok, true);
  assert.equal(find(queue, item).status, 'returned');
});

test('a machine-scoped admin cannot reclaim another machine’s closed session during reuse', t => {
  const { queue, state, control } = controlFixture(t);
  state.upsertSession({ sessionId: 'closed-local', machineId: 'node-a', provider: 'bridge', owner, status: 'closed' });
  state.upsertSession({ sessionId: 'closed-remote', machineId: 'node-b', provider: 'bridge', owner, status: 'closed' });
  const item = add(queue, { sessionId: 'closed-remote', machineId: 'node-b' });
  let reuseCalls = 0;
  const call = (op, sessionId, extra = {}) => dispatchStateRpc(state, {
    op, params: { sessionId, status: 'active', ...extra },
  }, admin, {}, { onSessionReuse(session, caller) {
    reuseCalls += 1;
    control.assertSessionQueueReusable(session, caller.principal);
  } });
  assert.equal(call('sessions.updateStatus', 'closed-remote').code, 'forbidden');
  assert.equal(call('sessions.upsert', 'closed-remote', { machineId: 'node-a' }).code, 'forbidden');
  assert.equal(call('sessions.upsert', 'closed-local', { machineId: 'node-b' }).code, 'forbidden');
  assert.equal(reuseCalls, 0);
  assert.equal(find(queue, item).status, 'queued');
  assert.equal(call('sessions.updateStatus', 'closed-local').ok, true);
  assert.equal(reuseCalls, 1);
});

test('every session upsert checks the live source and destination machine for a scoped admin', t => {
  const { state } = controlFixture(t);
  const upsert = (sessionId, machineId) => dispatchStateRpc(state, {
    op: 'sessions.upsert', params: { sessionId, machineId, owner, status: 'active' },
  }, admin);
  assert.equal(upsert('session-b', 'node-a').code, 'forbidden');
  assert.equal(upsert('session-a', 'node-b').code, 'forbidden');
  assert.equal(upsert('session-b', 'node-b').code, 'forbidden');
  assert.equal(state.getSession('session-b').machineId, 'node-b');
  assert.equal(upsert('session-a', 'node-a').ok, true);
});

test('orphan recovery does not return items for a newer Session schema', t => {
  const { state, control, queue } = controlFixture(t, {
    getAgentQueueStore: () => assert.fail('Queue recovery must not start for an incompatible Session'),
  });
  const item = add(queue);
  const future = { ...state.getSession(item.sessionId), schemaVersion: 99, status: 'closed', executionEndConfirmed: true };
  const getSession = state.getSession;
  t.mock.method(state, 'getSession', id => id === future.sessionId ? future : getSession(id));
  assert.equal(control.reclaimSessionQueue(future, owner), null);
  assert.equal(find(queue, item).status, 'queued');
});

test('offline upsert fails closed if a reused session’s configured queue cannot be checked', t => {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const previous = state.upsertSession({ sessionId: 'closed-session', machineId: 'node-a', owner, status: 'closed' });
  const missing = join(directory(t), 'absent-queue.sqlite');
  assert.throws(() => upsertOfflineSession(state, { ...previous, status: 'active' }, missing), { code: 'queue-reclaim-pending' });
  assert.deepEqual(state.getSession(previous.sessionId), previous);
});

test('offline upsert returns missing-session work in its old scope and protects live ownership', t => {
  const { state, queue } = controlFixture(t);
  const orphan = add(queue, { sessionId: 'unrecorded', machineId: 'node-b' });
  const openQueue = () => ({ ...queue, close() {} });
  const upsert = params => upsertOfflineSession(state, { machineId: 'node-a', status: 'idle', ...params }, undefined, openQueue);
  assert.throws(() => upsert({ sessionId: orphan.sessionId, owner, expectedRevision: 1 }), { code: 'conflict' });
  assert.equal(find(queue, orphan).status, 'queued');
  upsert({ sessionId: orphan.sessionId, owner });
  assert.equal(find(queue, orphan).status, 'returned');
  assert.equal(find(queue, orphan).machineId, 'node-b');
  const live = add(queue);
  const change = () => upsert({ sessionId: live.sessionId, owner: 'new-owner@example.org' });
  assert.throws(change, { code: 'queue-owner-conflict' });
  assert.equal(state.getSession(live.sessionId).owner, owner);
  setStatus(queue, live, 'returned');
  assert.equal(change().owner, 'new-owner@example.org');
});

test('queue recovery returns only stale incarnations and rejects unverified legacy writes', async t => {
  const { state, queue, control, dispatch } = controlFixture(t);
  const { sessionId, createdAt: firstBirth } = state.getSession('session-a');
  const old = setStatus(queue, add(queue, { sessionId, machineId: 'node-b', sessionCreatedAt: firstBirth }), 'waiting', { blockerInfo });
  state.updateSessionStatus(sessionId, { status: 'closed' }, { executionEndConfirmed: true });
  const replacement = state.upsertSession({ sessionId, machineId: 'node-a', owner, status: 'idle' });
  assert.notEqual(replacement.createdAt, firstBirth);
  const live = add(queue, { sessionId, sessionCreatedAt: replacement.createdAt });
  assert.equal(control.reclaimSessionQueue(replacement, owner).reclaimedCount, 1);
  assert.equal(find(queue, old).status, 'returned');
  assert.equal(find(queue, old).machineId, 'node-b');
  assert.deepEqual(find(queue, old).blockerInfo, blockerInfo);
  assert.deepEqual(find(queue, live), live);
  const getSession = state.getSession;
  t.mock.method(state, 'getSession', id => id === sessionId
    ? { ...getSession(id), revision: replacement.revision + 1, machineId: 'node-b' } : getSession(id));
  assert.deepEqual(keys((await dispatch('agents.queue.list', { owner })).result.items), [live.queueItemId]);
  const moved = await dispatch('agents.queue.reassign', {
    queueItemId: live.queueItemId, expectedRevision: live.revision, toSessionId: 'session-d',
  });
  assert.equal(moved.code, 'queue-reclaim-pending');
  assert.deepEqual(find(queue, live), live);
});

test('an admin cannot change the owner of a session with outstanding queue items', t => {
  const { queue, state, control } = controlFixture(t);
  const item = add(queue);
  const change = () => dispatchStateRpc(state, {
    op: 'sessions.upsert',
    params: { sessionId: item.sessionId, machineId: item.machineId, status: 'idle', owner: 'new-owner@example.org' },
  }, admin, {}, { onSessionOwnerChange: session => control.assertSessionQueueOwnerChange(session) });
  assert.equal(change().code, 'queue-owner-conflict');
  assert.equal(state.getSession(item.sessionId).owner, owner);
  setStatus(queue, item, 'returned');
  assert.equal(change().ok, true);
  assert.equal(state.getSession(item.sessionId).owner, 'new-owner@example.org');
  assert.equal(find(queue, item).owner, owner);
});

test('a terminal status RPC can outlast the default control timeout and still return success', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let onData;
  const sent = Promise.withResolvers();
  const client = createGatewayControlClient({ timeoutMs: 5, connector: {
    async openStream() {
      return { stream: { onData: fn => { onData = fn; }, onClose() {}, end() {},
        write(bytes) { sent.resolve(JSON.parse(bytes.toString('utf8'))); } } };
    },
  } });
  t.after(() => client.close());
  const reply = client.call('sessions.updateStatus', { sessionId: 'session-a', status: 'closed', expectedRevision: 1 });
  const request = await sent.promise;
  t.mock.timers.tick(100);
  const result = { sessionId: 'session-a', status: 'closed' };
  onData(Buffer.from(`${JSON.stringify({ id: request.id, ok: true, result })}\n`));
  assert.deepEqual(await reply, result);
});

test('native SDK sends consume freshness and cannot start while Gateway holds a claim', async () => {
  const used = createQueueTurnAdmission();
  const previouslyUsed = { send: async () => 'turn started' };
  assert.equal(fenceQueueSessionSends(previouslyUsed, used), true);
  assert.equal(await previouslyUsed.send(), 'turn started');
  assert.equal(used.isFresh(), false);
  assert.equal(used.claim('request-a', () => true), false);
  const fresh = createQueueTurnAdmission();
  const successor = { send: async () => 'turn started' };
  fenceQueueSessionSends(successor, fresh);
  assert.equal(fresh.isFresh(), true);
  assert.equal(fresh.claim('request-b', () => true), true);
  assert.equal(fresh.claim('request-c', () => true), false);
  await assert.rejects(successor.send(), { code: 'queue-admission-pending' });
  fresh.finish('request-c', false);
  await assert.rejects(successor.send(), { code: 'queue-admission-pending' });
  fresh.finish('request-b', true);
  assert.equal(await successor.send(), 'turn started');
  assert.equal(fresh.claim('request-b', () => true), false);
});

test('scopes every queue mutation and list page to owners and allowed machines, including admins', async t => {
  const { queue, dispatch, control, state } = controlFixture(t);
  const own = add(queue);
  const remote = add(queue, { sessionId: 'session-b', priority: 90 }); // Session location takes precedence over the stored location.
  const other = add(queue, { sessionId: 'session-c', owner: 'other@example.org' });
  const prior = state.upsertThread({ threadId: 'task-previous', activeSessionId: own.sessionId, owner });
  releaseThread(state, prior);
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
  await forbidden('handoffToSuccessor', { fromSessionId: own.sessionId, toSessionId: remote.sessionId, idempotencyKey: 'handoff-a' }, admin);
  await forbidden('next', { sessionId: own.sessionId, successorSessionId: remote.sessionId, currentThreadId: 'task-previous',
    taskSwitchVerified: proof, idempotencyKey: 'next-a' }, admin);
  assert.equal((await request('updateStatus', {
    queueItemId: own.queueItemId, expectedRevision: own.revision, status: 'active',
  })).code, 'task-switch-isolation-required');
  const observed = [];
  t.after(control.subscribeEvents(event => observed.push(event.type), { ...admin, allowedMachines: ['node-b'] }));
  state.upsertThread({ threadId: 'task-a', owner, activeSessionId: 'session-e' });
  bindFreshSuccessor(state, 'session-e');
  const next = await request('next', { sessionId: own.sessionId, successorSessionId: 'session-e',
    currentThreadId: 'task-previous', taskSwitchVerified: proof, idempotencyKey: 'next-b' });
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
  assert.equal((await call('handoffToSuccessor', {
    fromSessionId: 'session-a', toSessionId: 'session-c', idempotencyKey: 'handoff-a',
  }, admin)).code, 'forbidden');
  releaseThread(state, state.upsertThread({ threadId: 'task-previous', activeSessionId: 'session-a' }));
  state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-c' });
  assert.equal((await call('next', { sessionId: 'session-a', currentThreadId: 'task-previous',
    successorSessionId: 'session-c', taskSwitchVerified: proof, idempotencyKey: 'next-a' }, admin)).code, 'forbidden');
});

for (const missing of ['store', 'binding']) {
  test(`blocks next without a Forum ${missing} for a Forum-bound session`, async t => {
    const forum = missing === 'binding' ? openForumStore(':memory:') : null;
    if (forum) t.after(() => forum.close());
    const { queue, state, dispatch } = controlFixture(t, { getForumStore: () => forum });
    add(queue);
    state.markForumBound('session-a');
    state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-a' });
    assert.equal((await dispatch('agents.queue.next', {
      sessionId: 'session-a', currentThreadId: 'task-a', idempotencyKey: 'next-a',
    })).code, 'forum-unavailable');
  });
}

test('requires a current Thread lease for same-session activation and rejects ambiguous leases', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const item = add(queue, { threadId: 'secrets-audit', intakeId: 'password-audit', agentKey: 'secret-reviewer' });
  const next = threadId => dispatch('agents.queue.next', { sessionId: item.sessionId, currentThreadId: threadId, idempotencyKey: 'next-a' });
  assert.equal((await next(item.threadId)).code, 'task-switch-isolation-required');
  const lease = state.upsertThread({ threadId: item.threadId, activeSessionId: item.sessionId });
  assert.equal((await next('task-previous')).code, 'task-switch-isolation-required');
  state.upsertThread({ threadId: 'task-previous', activeSessionId: item.sessionId });
  assert.equal((await next(item.threadId)).code, 'task-switch-isolation-required');
  const prior = state.getThread('task-previous');
  state.upsertThread({ threadId: prior.threadId, activeSessionId: null, expectedRevision: prior.revision });
  assert.equal((await next(lease.threadId)).result.status, 'active');
});

test('rebinding a Thread lease cannot change the Session’s admitted Task', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const prior = state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-a' });
  releaseThread(state, prior);
  state.upsertThread({ threadId: 'task-b', activeSessionId: 'session-a' });
  const item = add(queue, { threadId: 'task-b' });
  const reply = await dispatch('agents.queue.next', {
    sessionId: item.sessionId, currentThreadId: item.threadId, idempotencyKey: 'rebound-task',
  });
  assert.equal(reply.code, 'task-switch-isolation-required');
  assert.equal(state.getSession(item.sessionId).admittedThreadId, 'task-a');
  assert.equal(find(queue, item).status, 'queued');
});

test('a Forum binding cannot override recorded or ambiguous Task admission', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { state, dispatch, queue } = controlFixture(t, { getForumStore: () => forum });
  releaseThread(state, state.upsertThread({ threadId: 'original-task', activeSessionId: 'session-a' }));
  const item = add(queue, { threadId: 'new-forum-task' });
  forum.createThread({ threadId: item.threadId, title: item.title, mode: 'Autopilot' });
  forum.admitExecutionContract({ threadId: item.threadId, activeSessionId: item.sessionId });
  state.markForumBound(item.sessionId);
  const next = () => dispatch('agents.queue.next', {
    sessionId: item.sessionId, currentThreadId: item.threadId, idempotencyKey: 'forum-next',
  });
  const conflict = await next();
  assert.equal(conflict.code, 'task-switch-isolation-required');
  assert.match(conflict.message, /recorded Task admission/u);
  const getSession = state.getSession;
  t.mock.method(state, 'getSession', sessionId => sessionId === item.sessionId
    ? { ...getSession(sessionId), admittedThreadId: undefined, taskAdmissionAmbiguous: true } : getSession(sessionId));
  const ambiguous = await next();
  assert.equal(ambiguous.code, 'task-switch-isolation-required');
  assert.match(ambiguous.message, /ambiguous Task admission/u);
  assert.deepEqual(find(queue, item), item);
});

test('newer Session schemas allow queue reads but cannot authorize queue writes', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const item = add(queue);
  const { queueItemId, revision: expectedRevision, sessionId, threadId } = item;
  const getSession = state.getSession;
  t.mock.method(state, 'getSession', id => id === sessionId ? { ...getSession(id), schemaVersion: 99 } : getSession(id));
  const call = (name, params) => dispatch(`agents.queue.${name}`, params);
  assert.deepEqual((await call('list', { sessionId })).result.items, [item]);
  const itemRevision = { queueItemId, expectedRevision };
  for (const [name, params] of [
    ['enqueue', { sessionId, threadId, title: 'Follow up' }],
    ['reorder', { sessionId, orderedItemIds: [queueItemId], expectedRevisions: { [queueItemId]: expectedRevision } }],
    ['reassign', { ...itemRevision, toSessionId: 'session-d' }],
    ['updateStatus', { ...itemRevision, status: 'done' }],
    ['remove', itemRevision],
    ['next', { sessionId, currentThreadId: threadId, idempotencyKey: 'next-a' }],
    ['handoffToSuccessor', { fromSessionId: 'session-d', toSessionId: sessionId, idempotencyKey: 'handoff-a' }],
    ['reclaimOrphaned', { sessionId }],
  ]) {
    assert.equal((await call(name, params)).code, 'incompatible-schema', name);
  }
  assert.deepEqual(find(queue, item), item);
});

function legacyAdmissionFixture(t) {
  const legacySession = sessionId => ({
    sessionId, owner, machineId: 'node-a', status: 'idle', provider: 'ahp', revision: 1, queueAwareRevision: 1,
  });
  const legacyThread = (threadId, activeSessionId) => ({ threadId, activeSessionId, status: 'active', revision: 1 });
  const legacy = {
    sessions: { legacy: legacySession('legacy'), ambiguous: legacySession('ambiguous') },
    threads: { original: legacyThread('original', 'legacy'), first: legacyThread('first', 'ambiguous'),
      second: legacyThread('second', 'ambiguous') },
  };
  let failCommit = false;
  let durableAdmissions = 0;
  const state = {
    ...createAhpControlOps({
      getDoc: () => legacy, assertOpen() {}, assertWritable() {},
      commitMutation(rollback, { durable } = {}) {
        if (!durable) return;
        if (failCommit) {
          failCommit = false;
          rollback();
          throw new StateStoreError('write-failed', 'Admission could not be saved');
        }
        durableAdmissions++;
      },
      currentIso: () => new Date(0).toISOString(),
      helpers: {
        StateStoreError,
        assertValidId(id) { assert.ok(isGatewayStateId(id)); return id; },
        checkExpectedRevision(record, revision) { if (revision !== undefined) assert.equal(record?.revision, revision); },
        deepMergePreservingUnknown: (record, patch) => ({ ...record, ...patch }),
        applyPagination: items => items,
      },
    }),
    assertWritable() {},
    getSession: id => structuredClone(legacy.sessions[id] ?? null),
  };
  const queue = fixture(t);
  const control = createControlPlane({ stateStore: state, agentQueueStore: queue });
  const next = (sessionId, currentThreadId, idempotencyKey) => control.dispatch({
    op: 'agents.queue.next', params: { sessionId, currentThreadId, idempotencyKey },
  }, operator);
  return { legacy, state, queue, next, legacyThread, failNextCommit: () => { failCommit = true; },
    get durableAdmissions() { return durableAdmissions; } };
}

test('legacy leases resolve the current Task and preserve it before a rebind', async t => {
  const { state, queue, next } = legacyAdmissionFixture(t);
  assert.equal(state.getSession('legacy').admittedThreadId, undefined);
  const original = add(queue, { sessionId: 'legacy', threadId: 'original' });
  assert.equal((await next('legacy', 'original', 'legacy-next')).result.queueItemId, original.queueItemId);
  setStatus(queue, find(queue, original), 'done');
  releaseThread(state, state.getThread('original'));
  state.upsertThread({ threadId: 'different', activeSessionId: 'legacy' });
  assert.equal(state.getSession('legacy').admittedThreadId, 'original');
  add(queue, { sessionId: 'legacy', threadId: 'different' });
  assert.equal((await next('legacy', 'different', 'different-next')).code, 'task-switch-isolation-required');
  add(queue, { sessionId: 'ambiguous', threadId: 'second' });
  assert.equal((await next('ambiguous', 'second', 'ambiguous-next')).code, 'task-switch-isolation-required');
  releaseThread(state, state.getThread('first'));
  assert.equal(state.getSession('ambiguous').taskAdmissionAmbiguous, true);
  assert.equal((await next('ambiguous', 'second', 'ambiguous-next')).code, 'task-switch-isolation-required');
});

test('next records legacy admission durably before activation and fences a rollback-era lease move', async t => {
  const fixture = legacyAdmissionFixture(t);
  const { state, queue, next, legacy, legacyThread } = fixture;
  const original = add(queue, { sessionId: 'legacy', threadId: 'original' });
  fixture.failNextCommit();
  const blocked = await next('legacy', 'original', 'legacy-next');
  assert.equal(blocked.code, 'task-switch-isolation-required');
  assert.match(blocked.message, /fresh successor/);
  assert.equal(state.getSession('legacy').admittedThreadId, undefined);
  assert.equal(find(queue, original).status, 'queued');
  const activated = await next('legacy', 'original', 'legacy-next');
  assert.equal(activated.result?.status, 'active', activated.message);
  assert.equal(fixture.durableAdmissions, 1);
  assert.equal(state.getSession('legacy').admittedThreadId, 'original');
  setStatus(queue, activated.result, 'done');
  // An older writer changes the live lease without updating the admission.
  legacy.threads.original.activeSessionId = null;
  legacy.threads.replacement = legacyThread('replacement', 'legacy');
  const followup = add(queue, { sessionId: 'legacy', threadId: 'replacement' });
  assert.equal((await next('legacy', 'replacement', 'legacy-replacement')).code, 'task-switch-isolation-required');
  assert.equal(find(queue, followup).status, 'queued');
});

test('queue admission routes to the current registered Host, not a stale instance or newer generation', async t => {
  const contacted = [];
  const { state, queue, dispatch, provider, providers } = controlFixture(t, {}, (_request, selected) => {
    contacted.push(selected.registrationId);
    return true;
  });
  const { params } = planSwitch(state, queue);
  providers.push(
    { ...provider, registrationId: 'old-instance', registeredAt: '2026-01-01', metadata: { ...provider.metadata, queueAdmissionInstanceId: 'stale' } },
    { ...provider, registrationId: 'other-generation', generation: 2 },
  );
  const next = () => dispatch('agents.queue.next', params);
  provider.available = false;
  assert.equal((await next()).code, 'task-switch-isolation-required');
  assert.deepEqual(contacted, []);
  provider.available = true;
  const reply = await next();
  assert.equal(reply.result.status, 'active', reply.message);
  assert.deepEqual(contacted, [provider.registrationId, provider.registrationId]);
});

test('verifies Host admission and cleared predecessor custody, then replays even with the Host offline', async t => {
  const hostOps = [];
  let time = Date.now();
  t.mock.method(Date, 'now', () => time);
  let allowHostClaim = false;
  let allowHostFinish = true;
  let restrictAuthority = false;
  const { state, dispatch, queue, events, provider, control } = controlFixture(t, { isAuthorityRestricted: () => restrictAuthority }, request => {
    hostOps.push(request.op);
    return request.op === 'session.finishQueueAdmission' ? allowHostFinish : allowHostClaim;
  });
  const enqueue = { sessionId: 'session-a', threadId: 'task-b', title: 'Continue on a fresh successor', idempotencyKey: 'enqueue-b' };
  const item = (await dispatch('agents.queue.enqueue', enqueue)).result;
  const next = { sessionId: 'session-a', currentThreadId: 'task-a', successorSessionId: 'session-d',
    idempotencyKey: 'next-b', taskSwitchVerified: proof };
  const callNext = (overrides = {}) => dispatch('agents.queue.next', { ...next, ...overrides });
  const prior = state.upsertThread({ threadId: 'task-a', activeSessionId: 'session-a' });
  bindFreshSuccessor(state, 'session-d');
  state.upsertThread({ threadId: 'task-b', activeSessionId: 'session-d' });
  assert.match((await callNext()).message, /Release the predecessor Task execution lease/u);
  releaseThread(state, prior);
  restrictAuthority = true;
  assert.match((await callNext()).message, /custody authority/u);
  restrictAuthority = false;
  assert.equal(hostOps.length, 0);
  assert.equal((await callNext()).code, 'task-switch-isolation-required');
  assert.deepEqual(hostOps, ['session.claimQueueAdmission', 'session.finishQueueAdmission']);
  allowHostClaim = true;
  state.updateSessionStatus('session-d', { status: 'idle' }, { freshQueueAdmission: false });
  assert.equal((await callNext()).code, 'task-switch-isolation-required');
  bindFreshSuccessor(state, 'session-d');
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
  allowHostFinish = false;
  assert.equal((await callNext()).code, 'queue-admission-pending');
  assert.equal(find(queue, item).status, 'active');
  allowHostFinish = true;
  time += 1000;
  await control.reconcileQueueHostClaims(queue);
  const beforeOfflineReplay = hostOps.length;
  provider.available = false;
  const activation = await callNext();
  assert.equal(activation.ok, true, activation.message);
  assert.equal(activation.result.activeExecutionRevision, state.getThread(activation.result.threadId).executionRevision);
  assert.deepEqual(hostOps.slice(-3), ['session.claimQueueAdmission', 'session.finishQueueAdmission', 'session.finishQueueAdmission']);
  assert.equal((await dispatch('sessions.close', { sessionId: 'session-a' })).ok, true);
  assert.equal((await dispatch('agents.queue.enqueue', enqueue)).result.queueItemId, item.queueItemId);
  setStatus(queue, activation.result, 'done');
  assert.deepEqual((await callNext()).result, activation.result);
  assert.equal(hostOps.length, beforeOfflineReplay);
  assert.equal((await callNext({ successorSessionId: 'session-e' })).code, 'idempotency-conflict');
  assert.equal(events.filter(event => event.type === 'agents.queue_handoff').length, 1);
  assert.equal((await dispatch('agents.queue.enqueue', { ...enqueue, idempotencyKey: 'no-replay' })).code, 'invalid-state');
});

test('an active principal-bound broker grant prevents a cross-Task activation until revoked', async t => {
  const broker = openWriteBroker(':memory:');
  t.after(() => broker.close());
  const grant = broker.issueGrant({ actor: owner, repo: 'example/project' });
  let available = true;
  const { state, queue, dispatch } = controlFixture(t, { getWriteBroker: () => available ? broker : null });
  const { item, params } = planSwitch(state, queue);
  const next = () => dispatch('agents.queue.next', params);
  available = false;
  assert.match((await next()).message, /cannot verify.*write-broker/u);
  available = true;
  assert.match((await next()).message, /active broker grants/u);
  assert.equal(find(queue, item).status, 'queued');
  broker.revokeGrant(grant.grantId);
  const activated = await next();
  assert.equal(activated.result.status, 'active', activated.message);
});

test('a Bridge provider grant fences a cross-Task switch even when the owner has no grant', async t => {
  const broker = openWriteBroker(':memory:');
  t.after(() => broker.close());
  const bridgePrincipal = 'bridge-provider@example.org';
  const grant = broker.issueGrant({ actor: bridgePrincipal, repo: 'example/project' });
  const { state, queue, dispatch } = controlFixture(t, { getWriteBroker: () => broker });
  state.upsertSession({ sessionId: 'session-a', machineId: 'node-a', owner, provider: 'bridge',
    status: 'idle', metadata: { bridgeInstanceId: 'bridge-instance' } }, { bridgePrincipal, bridgeQueueStopVerifiable: true });
  const { item, params } = planSwitch(state, queue);
  assert.match((await dispatch('agents.queue.next', params)).message, /active broker grants/u);
  assert.equal(find(queue, item).status, 'queued');
  broker.revokeGrant(grant.grantId);
  assert.equal((await dispatch('agents.queue.next', params)).result?.status, 'active');
});

test('cross-Task next checks all incoming work against dedicated placement before and after the Host reservation', async t => {
  let queue;
  let arriveDuringClaim = false;
  const hostOps = [];
  const fixture = controlFixture(t, { getForumStore: () => ({
    getWorkerBinding: () => null,
    getThread: threadId => threadId === 'task-b'
      ? { threadId, owner, metadata: { machineId: 'node-a', assignmentMode: 'dedicated' } } : null,
  }) }, request => {
    hostOps.push(request.op);
    if (arriveDuringClaim && request.op === 'session.claimQueueAdmission') add(queue, { threadId: 'task-c', operatorOverride: true });
    return true;
  });
  const { state, dispatch } = fixture;
  queue = fixture.queue;
  const item = add(queue, { threadId: 'task-b', assignmentMode: 'dedicated' });
  const conflicting = add(queue, { threadId: 'task-c', operatorOverride: true });
  releaseThread(state, state.upsertThread({ threadId: 'task-a', activeSessionId: item.sessionId }));
  state.upsertThread({ threadId: 'task-b', activeSessionId: 'session-d' });
  bindFreshSuccessor(state, 'session-d');
  const next = () => dispatch('agents.queue.next', {
    sessionId: item.sessionId, successorSessionId: 'session-d', currentThreadId: 'task-a',
    idempotencyKey: 'exclusive-next', taskSwitchVerified: proof,
  });
  assert.equal((await next()).code, 'dedicated-agent-required');
  assert.deepEqual(hostOps, []);
  queue.remove({ queueItemId: conflicting.queueItemId, expectedRevision: conflicting.revision, actor: owner });
  arriveDuringClaim = true;
  assert.equal((await next()).code, 'dedicated-agent-required');
  assert.ok(hostOps.includes('session.claimQueueAdmission'));
  assert.equal(find(queue, item).status, 'queued');
  assert.deepEqual(queue.list({ sessionId: 'session-d' }), []);
});

test('cross-Task activation checks outgoing Task custody after the predecessor releases its lease', async t => {
  const { state, queue, dispatch } = controlFixture(t);
  const { item, params } = planSwitch(state, queue);
  const claim = state.upsertClaim({
    threadId: params.currentThreadId, owner, machineId: 'node-a', resourceId: 'task-worktree', dirtyState: 'clean',
  });
  const next = () => dispatch('agents.queue.next', params);
  const blocked = await next();
  assert.equal(blocked.code, 'task-switch-isolation-required');
  assert.match(blocked.message, /outgoing Task.*custody/);
  assert.equal(find(queue, item).status, 'queued');
  state.releaseClaim(claim.claimId);
  const activated = await next();
  assert.equal(activated.result.status, 'active', activated.message);
});

test('cross-Task activation cannot leave a blocked-on-steer Forum lease behind', async t => {
  const thread = { threadId: 'task-a', activeSessionId: 'session-a', executionStatus: 'blocked-on-steer', executionRevision: 1 };
  const forum = {
    getThread: id => id === thread.threadId ? thread : null,
    getWorkerBinding: id => id === thread.activeSessionId ? thread : null,
  };
  const { state, queue, dispatch } = controlFixture(t, { getForumStore: () => forum });
  const { item, params } = planSwitch(state, queue);
  const blocked = await dispatch('agents.queue.next', params);
  assert.equal(blocked.code, 'task-switch-isolation-required');
  assert.match(blocked.message, /active Forum execution authority/);
  assert.equal(find(queue, item).status, 'queued');
});

test('a lost claim reply is reconciled on the reconnected original Host without a client retry', async t => {
  let time = Date.now();
  t.mock.method(Date, 'now', () => time);
  const gate = createQueueTurnAdmission();
  let canSettle = false;
  let attempts = 0;
  const { state, queue, dispatch, control, provider } = controlFixture(t, {}, request => {
    if (request.op === 'session.claimQueueAdmission') {
      assert.equal(gate.claim(request.claimId, () => true), true);
      return 'disconnect';
    }
    if (!canSettle) return 'disconnect';
    attempts += 1;
    gate.finish(request.claimId, request.committed);
    assert.equal(request.committed, false);
    return true;
  });
  const { item, params } = planSwitch(state, queue);
  assert.equal((await dispatch('agents.queue.next', params)).code, 'task-switch-isolation-required');
  assert.throws(() => gate.admitTurn(), { code: 'queue-admission-pending' });
  assert.equal(find(queue, item).status, 'queued');
  canSettle = true;
  const original = provider.metadata.queueAdmissionInstanceId;
  provider.metadata.queueAdmissionInstanceId = 'replacement-instance';
  time += 1000;
  await control.reconcileQueueHostClaims(queue);
  assert.equal(attempts, 0);
  provider.metadata.queueAdmissionInstanceId = original;
  provider.registrationId = 'reconnected-provider';
  time += 1000;
  await control.reconcileQueueHostClaims(queue);
  assert.equal(attempts, 1);
  assert.equal(gate.claim('a-new-request', () => true), true);
  assert.equal(find(queue, item).status, 'queued');
});

test('an aborted reservation retains freshness and rejects the late claim ID after a stale queue revision', async t => {
  const gate = createQueueTurnAdmission();
  let disrupted = false;
  const claims = [];
  const { state, queue, dispatch } = controlFixture(t, {}, request => {
    if (request.op === 'session.claimQueueAdmission') {
      claims.push(request.claimId);
      assert.equal(gate.claim(request.claimId, () => true), true);
      if (!disrupted) {
        disrupted = true;
        add(queue, { threadId: 'task-b', priority: 100 });
      }
    } else {
      gate.finish(request.claimId, request.committed);
    }
    return true;
  });
  const { item, params } = planSwitch(state, queue);
  assert.equal((await dispatch('agents.queue.next', params)).code, 'stale-revision');
  assert.equal(find(queue, item).status, 'queued');
  assert.equal(gate.claim(claims[0], () => true), false);
  const retry = await dispatch('agents.queue.next', params);
  assert.equal(retry.result.status, 'active', retry.message);
  assert.notEqual(claims[0], claims[1]);
});

test('a successor Task revision change during the Host claim rolls the switch back', async t => {
  let changed = false;
  const finished = [];
  const { state, queue, dispatch } = controlFixture(t, {}, request => {
    if (request.op === 'session.finishQueueAdmission') finished.push(request.committed);
    else if (!changed) {
      changed = true;
      const binding = state.getThread('task-b');
      state.upsertThread({ threadId: 'task-b', expectedRevision: binding.revision, incrementExecutionRevision: true });
    }
    return true;
  });
  const { item, params } = planSwitch(state, queue);
  const result = await dispatch('agents.queue.next', params);
  assert.equal(result.code, 'stale-revision', result.message);
  assert.deepEqual(finished, [false]);
  assert.deepEqual(find(queue, item), item);
  assert.equal(queue.list({ sessionId: 'session-d' }).length, 0);
});

for (const committed of [false, true]) {
  test(`confirmed Host replacement settles the ${committed ? 'committed' : 'uncommitted'} reservation without contacting the replacement`, async t => {
    let time = Date.now();
    t.mock.method(Date, 'now', () => time);
    let replaced = false;
    const calls = [];
    const { state, queue, dispatch, control, provider } = controlFixture(t, {}, request => {
      calls.push(request.op);
      if (replaced) return true;
      return request.op === 'session.claimQueueAdmission' && committed ? true : 'disconnect';
    });
    const { item, params } = planSwitch(state, queue);
    const next = () => dispatch('agents.queue.next', params);
    assert.equal((await next()).code, committed ? 'queue-admission-pending' : 'task-switch-isolation-required');
    provider.available = false;
    time += 1000;
    await control.reconcileQueueHostClaims(queue);
    time += 1000;
    assert.equal(queue.listDueHostClaims().length, 1);
    const callCount = calls.length;
    provider.available = true;
    provider.registrationId = 'replacement-provider';
    provider.generation = 2;
    provider.metadata.queueAdmissionInstanceId = 'replacement-instance';
    state.upsertHost({ hostId: 'queue-host', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online',
      metadata: { queueAdmissionInstanceId: 'replacement-instance', hostGeneration: 2 } });
    replaced = true;
    await control.reconcileQueueHostClaims(queue);
    assert.equal(calls.length, callCount);
    assert.equal(queue.listDueHostClaims().length, 0);
    assert.equal(find(queue, item).status, committed ? 'active' : 'queued');
    const replay = await next();
    assert.equal(replay.result.status, 'active', replay.message);
    assert.equal(calls.length, committed ? callCount : callCount + 2);
  });
}

test('only authenticated retirement can settle an offline Host’s reservation locally', async t => {
  let time = Date.now();
  t.mock.method(Date, 'now', () => time);
  const { state, queue, dispatch, control, provider } = controlFixture(t, {
    isAuthenticatedProviderPrincipal: args => args.connectionId === 'current-host'
      && args.generation === 1 && args.queueAdmissionInstanceId === 'queue-instance',
  }, () => 'disconnect');
  const metadata = { hostGeneration: 1, queueAdmissionInstanceId: 'queue-instance' };
  const hostParams = { hostId: 'queue-host', machineId: 'node-a', service: 'ahp-host', role: 'provider', metadata };
  provider.principal = owner;
  state.upsertHost({ ...hostParams, status: 'online', owner });
  const { item, params } = planSwitch(state, queue);
  assert.equal((await dispatch('agents.queue.next', params)).code, 'task-switch-isolation-required');
  provider.available = false;
  assert.equal((await dispatch('hosts.upsert', { ...hostParams, status: 'offline' })).ok, true);
  time += 1000;
  await control.reconcileQueueHostClaims(queue);
  time += 1000;
  assert.equal(queue.listDueHostClaims().length, 1);
  const confirmed = { ...hostParams, status: 'offline', metadata: { ...metadata, queueAdmissionRetired: true } };
  assert.equal((await dispatch('hosts.upsert', confirmed)).code, 'forbidden');
  assert.equal((await dispatch('hosts.upsert', confirmed, { ...operator, connectionId: 'current-host' })).ok, true);
  await control.reconcileQueueHostClaims(queue);
  assert.equal(queue.listDueHostClaims().length, 0);
  assert.equal(find(queue, item).status, 'queued');
});

test('confirmed Host loss returns work without skipping coordinated Venue and claim cleanup', async t => {
  let hostCalls = 0;
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { state, queue, dispatch, control } = controlFixture(t, {
    getForumStore: () => forum,
    isAuthenticatedProviderPrincipal: args => args.principal === 'host-provider' && args.generation === 1
      && args.queueAdmissionInstanceId === { 'current-host': 'queue-instance', 'old-host': 'stale-instance' }[args.connectionId],
  }, () => { hostCalls += 1; return false; });
  const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
  bindFreshSuccessor(state, waiting.sessionId);
  state.upsertVenue({ venueId: 'pending-venue', machineId: 'node-a', kind: 'dynamic', prefix: 'workspace' });
  state.attachVenue({ sessionId: waiting.sessionId, hostId: 'queue-host', venueId: 'pending-venue', owner, runtimeConfirmed: false });
  const claim = state.upsertClaim({
    sessionId: waiting.sessionId, machineId: 'node-a', owner, resourceId: 'worktree-a', dirtyState: 'clean',
  });
  forum.createThread({ threadId: waiting.threadId, title: waiting.title, mode: 'Autopilot' });
  forum.admitExecutionContract({ threadId: waiting.threadId, activeSessionId: waiting.sessionId });
  state.markForumBound(waiting.sessionId);
  state.updateSessionStatus(waiting.sessionId, { status: 'starting' });
  const params = { sessionId: waiting.sessionId, hostId: 'queue-host', hostGeneration: 1,
    expectedRevision: state.getSession(waiting.sessionId).revision, reason: 'durable-session-missing' };
  const hostActor = { principal: 'host-provider', machineId: 'node-a', connectionId: 'current-host' };
  const visible = [];
  const hidden = [];
  t.after(control.subscribeEvents(event => visible.push(event.type), operator));
  t.after(control.subscribeEvents(event => hidden.push(event.type), { ...admin, allowedMachines: ['node-b'] }));
  const report = (override, actor = hostActor) => dispatch('sessions.reportUnrecoverable', { ...params, ...override }, actor);
  assert.equal((await report({ reason: 'network-disconnect' })).code, 'invalid-input');
  assert.equal((await report({}, operator)).code, 'forbidden');
  assert.equal((await report({}, { ...hostActor, connectionId: 'old-host' })).code, 'forbidden');
  assert.equal((await report({ hostGeneration: 2 })).code, 'forbidden');
  assert.equal((await report({ expectedRevision: params.expectedRevision - 1 })).code, 'conflict');
  assert.equal(find(queue, waiting).status, 'waiting');
  const lost = (await report({})).result;
  assert.equal(lost.status, 'draining');
  assert.equal(lost.hostLossConfirmed, true);
  assert.ok(visible.includes('session.host_lost'));
  assert.ok(!hidden.includes('session.host_lost'));
  assert.equal(find(queue, waiting).status, 'returned');
  assert.deepEqual(find(queue, waiting).blockerInfo, blockerInfo);
  assert.equal(state.getClaim(claim.claimId).status, 'active');
  const closed = await dispatch('sessions.close', { sessionId: waiting.sessionId, requireHostConfirmation: true });
  assert.equal(closed.result.session.status, 'closed', closed.message);
  assert.equal(closed.result.hostClosed, true);
  assert.equal(closed.result.session.hostCloseConfirmed, true);
  assert.equal(forum.getThread(waiting.threadId).activeSessionId, null);
  assert.deepEqual(closed.result.detachedVenueIds, ['pending-venue']);
  assert.equal(state.getClaim(claim.claimId).status, 'released');
  assert.equal(hostCalls, 0);
});

test('rehydration checks for a missing Forum session even when the restore lease is gone', async () => {
  const session = { sessionId: 'forum-worker', provider: 'ahp', status: 'idle', revision: 3, forumBound: true,
    metadata: { hostId: 'queue-host' } };
  const reports = [];
  const restore = code => rehydrateHostSession(session.sessionId, {
    rehydrate: async (id, authorize) => authorize(id),
    getSession: async () => session,
    isActiveOnHost: () => true,
    assertRestoreAuthority: async () => { throw Object.assign(new Error('Cannot resume Forum worker'), { code }); },
    onRestoreFailure: candidate => reportMissingHostSession({
      session: candidate, hostId: 'queue-host', hostGeneration: 1, getSession: async () => session,
      confirmMissing: async () => true, report: async evidence => { reports.push(evidence); },
    }),
  });
  await assert.rejects(restore('forbidden'), { code: 'forbidden' });
  await assert.rejects(restore('recovery-paused'), { code: 'recovery-paused' });
  assert.deepEqual(reports, [{ sessionId: session.sessionId, expectedRevision: 3, hostId: 'queue-host',
    hostGeneration: 1, reason: 'durable-session-missing' }]);
});

test('Host retries a transient starting-session loss report after rechecking revision and absence', async () => {
  const session = { sessionId: 'session-starting', revision: 4, status: 'starting', provider: 'ahp', metadata: { hostId: 'queue-host' } };
  const delays = [];
  const reports = [];
  let reads = 0;
  let inspections = 0;
  const sent = await reportMissingHostSession({
    session, hostId: 'queue-host', hostGeneration: 1, retryDelaysMs: [2, 4], delay: async ms => { delays.push(ms); },
    getSession: async () => { reads++; return session; },
    confirmMissing: async () => { inspections++; return true; },
    report: async payload => {
      reports.push(payload);
      if (reports.length === 1) throw Object.assign(new Error('Connector unavailable'), { code: 'ECONNRESET' });
    },
  });
  assert.equal(sent, true);
  assert.deepEqual(delays, [2]);
  assert.equal(reads, 2);
  assert.equal(inspections, 2);
  assert.deepEqual(reports, [reports[0], reports[0]]);
  assert.equal(reports[0].expectedRevision, session.revision);
});

test('Host drops a loss-report retry when the session revision changes or its state reappears', async () => {
  const session = { sessionId: 'session-starting', revision: 4, status: 'starting', provider: 'ahp', metadata: { hostId: 'queue-host' } };
  for (const revised of [true, false]) {
    let slept = false;
    let reports = 0;
    const sent = await reportMissingHostSession({
      session, hostId: 'queue-host', hostGeneration: 1, retryDelaysMs: [2], delay: async () => { slept = true; },
      getSession: async () => ({ ...session, revision: slept && revised ? 5 : session.revision }),
      confirmMissing: async () => !slept,
      report: async () => { reports++; throw Object.assign(new Error('Gateway is starting'), { code: 'store-unavailable' }); },
    });
    assert.equal(sent, false);
    assert.equal(reports, 1);
  }
});

test('a missing Session reclaim notifies scoped subscribers and returns no item metadata', async t => {
  const { queue, control, dispatch } = controlFixture(t);
  const item = add(queue, { sessionId: 'missing' });
  const other = add(queue, { sessionId: 'another-missing' });
  const visible = [];
  const denied = [];
  t.after(control.subscribeEvents(event => visible.push(event), operator));
  t.after(control.subscribeEvents(event => denied.push(event), { ...operator, allowedMachines: ['node-b'] }));
  const reclaimed = control.reclaimSessionQueue({ sessionId: item.sessionId }, owner);
  assert.deepEqual(reclaimed, { sessionId: item.sessionId, reclaimedCount: 1,
    returnedItemIds: [item.queueItemId], returnedItemIdsTruncated: false });
  assert.deepEqual(visible.map(event => event.type), ['agents.queue_reclaimed']);
  assert.equal(denied.length, 0);
  const reply = await dispatch('agents.queue.reclaimOrphaned', { sessionId: other.sessionId });
  assert.deepEqual(reply.result, { ...reclaimed, sessionId: other.sessionId, returnedItemIds: [other.queueItemId] });
});

test('Host inventory and durable directory must both confirm missing Session state', async t => {
  const base = directory(t);
  const root = join(base, 'session-state');
  assert.equal(await confirmMissingHostSession(base, 'session-a', async () => []), false);
  mkdirSync(root);
  assert.equal(await confirmMissingHostSession(base, 'session-a', async () => { throw new Error('SDK unavailable'); }), false);
  assert.equal(await confirmMissingHostSession(base, 'session-a', async () => [{ sessionId: 'session-a' }]), false);
  assert.equal(await confirmMissingHostSession(base, 'session-a', async () => []), true);
  mkdirSync(join(root, 'session-a'));
  assert.equal(await confirmMissingHostSession(base, 'session-a', async () => []), false);
});

test('active handoff waits for both the same Task lease transfer and confirmed predecessor suspension', async t => {
  const { state, dispatch, queue } = controlFixture(t, {}, request => request.op === 'session.suspend'
    ? { ok: true, suspended: true } : false);
  const item = add(queue);
  bindFreshSuccessor(state, item.sessionId);
  const claim = state.upsertThread({ threadId: item.threadId, activeSessionId: item.sessionId });
  const activated = await dispatch('agents.queue.next', {
    sessionId: item.sessionId, currentThreadId: item.threadId, idempotencyKey: 'activate-a',
  });
  const active = activated.result;
  assert.equal(active.activeExecutionRevision, claim.executionRevision, activated.message);
  state.upsertThread({ threadId: 'task-b', activeSessionId: 'session-e' });
  const handoff = toSessionId => dispatch('agents.queue.handoffToSuccessor', {
    fromSessionId: active.sessionId, toSessionId, idempotencyKey: 'handoff-a',
  });
  assert.equal((await handoff('session-e')).code, 'task-switch-isolation-required');
  assert.equal((await handoff('session-d')).code, 'task-switch-isolation-required');
  state.upsertThread({ threadId: claim.threadId, activeSessionId: 'session-d', expectedRevision: claim.revision });
  const stillRunning = await handoff('session-d');
  assert.equal(stillRunning.code, 'task-switch-isolation-required');
  assert.match(stillRunning.message, /predecessor stopped or suspended/u);
  state.updateSessionStatus(item.sessionId, { status: 'suspended', metadata: { hostSuspended: true } });
  assert.equal((await handoff('session-d')).code, 'task-switch-isolation-required');
  const suspended = await dispatch('sessions.stop', { sessionId: item.sessionId, confirmHostSuspension: true });
  assert.equal(suspended.result?.hostSuspended, true, suspended.message);
  const reply = await handoff('session-d');
  assert.equal(reply.ok, true, reply.message);
  assert.deepEqual(reply.result, {
    fromSessionId: active.sessionId, toSessionId: 'session-d', transferredCount: 1,
    activeItemId: active.queueItemId, idempotencyKey: 'handoff-a',
  });
  assert.equal(find(queue, active).sessionId, 'session-d');
  assert.equal(find(queue, active).activeExecutionRevision, claim.executionRevision);
});

test('a later lease transfer cannot carry active work from an older execution revision', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const item = add(queue);
  const original = state.upsertThread({ threadId: item.threadId, activeSessionId: item.sessionId });
  const activated = await dispatch('agents.queue.next', {
    sessionId: item.sessionId, currentThreadId: item.threadId, idempotencyKey: 'activate-old',
  });
  assert.equal(activated.result.activeExecutionRevision, original.executionRevision, activated.message);
  const advanced = state.upsertThread({ threadId: item.threadId, incrementExecutionRevision: true, expectedRevision: original.revision });
  state.upsertThread({ threadId: item.threadId, activeSessionId: 'session-d', expectedRevision: advanced.revision });
  const handoff = () => dispatch('agents.queue.handoffToSuccessor', {
    fromSessionId: item.sessionId, toSessionId: 'session-d', idempotencyKey: 'handoff-stale',
  });
  const blocked = await handoff();
  assert.equal(blocked.code, 'task-switch-isolation-required');
  assert.match(blocked.message, /stale Task execution revision/u);
  assert.deepEqual(find(queue, item), activated.result);
  const parked = setStatus(queue, activated.result, 'waiting', { blockerInfo });
  assert.equal(parked.activeExecutionRevision, null);
  const moved = await handoff();
  assert.equal(moved.result.transferredCount, 1, moved.message);
  assert.equal(find(queue, item).status, 'waiting');
});

test('handoff enforces the successor Task dedication unless a Gateway admin explicitly overrides it', async t => {
  const { state, queue, dispatch } = controlFixture(t, { getForumStore: () => ({
    getWorkerBinding: () => null,
    getThread: threadId => threadId === 'task-a'
      ? { threadId, owner, metadata: { machineId: 'node-a', assignmentMode: 'dedicated' } } : null,
  }) });
  const staged = add(queue, { threadId: 'task-b' });
  const lease = state.upsertThread({ threadId: 'task-a', activeSessionId: staged.sessionId });
  state.upsertThread({ threadId: lease.threadId, activeSessionId: 'session-d', expectedRevision: lease.revision });
  const request = { fromSessionId: staged.sessionId, toSessionId: 'session-d', idempotencyKey: 'exclusive-handoff' };
  assert.equal((await dispatch('agents.queue.handoffToSuccessor', request)).code, 'dedicated-agent-required');
  assert.deepEqual(find(queue, staged), staged);
  assert.equal((await dispatch('agents.queue.handoffToSuccessor', { ...request, operatorOverride: true })).code, 'forbidden');
  const moved = await dispatch('agents.queue.handoffToSuccessor', { ...request, operatorOverride: true }, admin);
  assert.equal(moved.result?.transferredCount, 1, moved.message);
  assert.equal(find(queue, staged).sessionId, 'session-d');
});

test('a draining successor cannot receive queued or waiting work by explicit handoff', async t => {
  const { state, dispatch, queue } = controlFixture(t);
  const queued = add(queue);
  const waiting = setStatus(queue, add(queue), 'waiting', { blockerInfo });
  const claim = state.upsertThread({ threadId: queued.threadId, activeSessionId: queued.sessionId });
  state.upsertThread({ threadId: claim.threadId, activeSessionId: 'session-d', expectedRevision: claim.revision });
  state.updateSessionStatus('session-d', { status: 'draining', metadata: { hostClosePending: true } });
  const reply = await dispatch('agents.queue.handoffToSuccessor', {
    fromSessionId: queued.sessionId, toSessionId: 'session-d', idempotencyKey: 'draining-handoff',
  });
  assert.equal(reply.code, 'invalid-state');
  assert.deepEqual(find(queue, queued), queued);
  assert.deepEqual(find(queue, waiting), waiting);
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
  for (const name of ['next', 'handoff_to_successor']) {
    assert.ok(tools.find(tool => tool.name === `aperture_agents_queue_${name}`).inputSchema.required.includes('idempotencyKey'));
  }
  const update = tools.find(tool => tool.name === 'aperture_agents_queue_update_status');
  const list = tools.find(tool => tool.name === 'aperture_agents_queue_list');
  assert.equal(update.inputSchema.properties.status.enum.includes('reassigned'), false);
  assert.equal(list.inputSchema.properties.status.enum.includes('reassigned'), true);
  const missing = await mcp({ id: 3, method: 'tools/call', params: {
    name: 'aperture_agents_queue_next', arguments: { sessionId: 'session-a', currentThreadId: 'task-a' },
  } });
  assert.equal(missing.result.isError, true);
  assert.match(missing.result.content[0].text, /idempotencyKey/u);
  const created = await mcp({ id: 2, method: 'tools/call', params: {
    name: 'aperture_agents_queue_enqueue', arguments: { sessionId: 'session-a', threadId: 'task-a', title: 'Follow up' },
  } });
  assert.equal(created.result.structuredContent.status, 'queued');
});

test('the queue schema probe admits empty initialization but rejects a database owned by another store', () => {
  const db = new DatabaseSync(':memory:');
  try {
    assert.doesNotThrow(() => checkAgentQueueSchema(db));
    db.exec("CREATE TABLE inventory (name TEXT); INSERT INTO inventory VALUES ('apples')");
    assert.throws(() => checkAgentQueueSchema(db), { code: 'unsupported-schema' });
    assert.throws(() => checkAgentQueueSchema(db, { required: true }), { code: 'unsupported-schema' });
    assert.equal(db.prepare('SELECT name FROM inventory').get().name, 'apples');
  } finally { db.close(); }
});

test('restore clears Host reservations without recycling their request keys or changing queue history', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(`
      CREATE TABLE agent_queue_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO agent_queue_meta VALUES ('schemaVersion', '1');
      CREATE TABLE agent_queue_items (queue_item_id TEXT, status TEXT);
      INSERT INTO agent_queue_items VALUES ('work-a', 'active'), ('work-b', 'waiting');
      CREATE TABLE agent_queue_events (queue_item_id TEXT, event_type TEXT);
      INSERT INTO agent_queue_events VALUES ('work-a', 'successor-handoff');
      CREATE TABLE agent_queue_next_requests (
        session_id TEXT, actor TEXT, idempotency_key TEXT, fingerprint TEXT, result_json TEXT, expires_at TEXT, host_claim_id TEXT,
        PRIMARY KEY (session_id, actor, idempotency_key)
      );
      INSERT INTO agent_queue_next_requests VALUES
        ('old-session', 'operator', 'committed', 'request-a', '{"queueItemId":"work-a"}', '2100-01-01', 'claim-a'),
        ('new-session', 'operator', 'acknowledged', 'request-c', '{"queueItemId":"work-b"}', '2100-01-01', NULL);
      CREATE TABLE agent_queue_host_claims (claim_id TEXT, source_session_id TEXT, actor TEXT, idempotency_key TEXT);
      INSERT INTO agent_queue_host_claims VALUES ('claim-a', 'old-session', 'operator', 'committed'),
        ('claim-b', 'old-session', 'operator', 'unconfirmed');
    `);
    clearArchivedQueueReservations(db);
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM agent_queue_host_claims').get().count, 0);
    assert.deepEqual(db.prepare('SELECT idempotency_key, result_json, host_claim_id FROM agent_queue_next_requests ORDER BY idempotency_key').all()
      .map(row => Object.values(row)), [
      ['acknowledged', '{"queueItemId":"work-b"}', null], ['committed', '', null], ['unconfirmed', '', null],
    ]);
    assert.deepEqual(db.prepare('SELECT status FROM agent_queue_items ORDER BY queue_item_id').all().map(row => row.status), ['active', 'waiting']);
    assert.equal(db.prepare('SELECT event_type FROM agent_queue_events').get().event_type, 'successor-handoff');
  } finally { db.close(); }
});

test('SQLite safe start clears fresh admission only on supported session records', () => {
  const db = new DatabaseSync(':memory:');
  db.exec(`CREATE TABLE gateway_records (
    collection TEXT, record_id TEXT, schema_version INTEGER, status TEXT, payload TEXT, updated_at TEXT
  ); INSERT INTO gateway_records VALUES
    ('sessions', 'supported', 1, 'idle', '{"freshQueueAdmission":true,"status":"idle"}', 'one'),
    ('sessions', 'future', 99, 'idle', '{"freshQueueAdmission":true,"status":"idle"}', 'two')`);
  try {
    applySafeStartToSqliteConnection(db, {
      freshAuthorityIncarnation: 2, recoveryEpochId: 'restore-test', authorityIdentity: 'test', nowMs: Date.now(),
    });
    const records = db.prepare('SELECT record_id, payload FROM gateway_records ORDER BY record_id').all();
    assert.deepEqual(records.map(record => [record.record_id, JSON.parse(record.payload).freshQueueAdmission]),
      [['future', true], ['supported', false]]);
  } finally { db.close(); }
});

test('offline JSON restore preserves fresh admission on unsupported Session schemas', t => {
  const dir = directory(t);
  const backupPath = join(dir, 'backup.json');
  const statePath = join(dir, 'restored.json');
  writeFileSync(backupPath, JSON.stringify({
    schemaVersion: 1, revision: 1, sessions: {
      supported: { schemaVersion: 1, sessionId: 'supported', freshQueueAdmission: true },
      future: { schemaVersion: 99, sessionId: 'future', freshQueueAdmission: true },
    },
  }));
  restoreGatewayStateBackup({ backupPath, statePath });
  const restored = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(restored.sessions.supported.freshQueueAdmission, false);
  assert.equal(restored.sessions.future.freshQueueAdmission, true);
});

test('a queue-bearing JSON backup requires a new-format reader and its companion', t => {
  const dir = directory(t);
  const backupPath = join(dir, 'backup.json');
  const statePath = join(dir, 'restored.json');
  const snapshot = { schemaVersion: GATEWAY_STATE_SCHEMA_VERSION, revision: 1 };
  const encoded = encodeGatewayStateBackup(snapshot, { agentQueueSnapshot: true });
  assert.ok(encoded.schemaVersion > GATEWAY_STATE_SCHEMA_VERSION);
  assert.equal(encoded.gatewayBackup.stateSchemaVersion, snapshot.schemaVersion);
  writeFileSync(backupPath, JSON.stringify(encoded));
  assert.throws(() => restoreGatewayStateBackup({ backupPath, statePath }), { code: 'incomplete-backup' });
});

test('only queue-bearing whole-system archives require a newer reader than authority-only archives', () => {
  const withoutCompanions = selectBackupManifestVersion();
  const withAuthority = selectBackupManifestVersion({ authorityStores: true });
  assert.ok(withAuthority > withoutCompanions);
  const withQueue = selectBackupManifestVersion({ agentQueues: true });
  assert.ok(withQueue > withAuthority);
  assert.equal(selectBackupManifestVersion({ agentQueues: true, authorityStores: true }), withQueue);
});

test('whole-system backup rejects a queue without matching Tier 1 state', async () => {
  await assert.rejects(createWholeSystemBackup({
    agentQueueStorePath: 'queue-only.sqlite',
    resolveBackupKey: () => assert.fail('A queue-only backup must fail before resolving a key'),
  }), /Agent queue backup requires matching Tier 1 Gateway state/u);
});

test('whole-system backup rejects a queue database that appears during an otherwise queue-free cut', async t => {
  const statePath = join(directory(t), 'state.sqlite');
  await assert.rejects(createWholeSystemBackup({
    backupKey: randomBytes(32),
    tier1: { backendKind: 'postgres', statePath, quiesced: true, pgDumpFn: () => {
      writeFileSync(`${statePath}.agent-queues.sqlite`, '');
      return Buffer.from('fixture-dump');
    } },
  }), /agent queue SQLite appeared during snapshot/u);
});

test('without a Forum store, whole-system backup refuses an agent queue change during the cut', {
  skip: process.platform === 'win32' && 'Owner-only snapshot publication uses the Windows ACL helper process',
}, async t => {
  const path = join(directory(t), 'queue.sqlite');
  const queue = openAgentQueueStore(path);
  try {
    add(queue);
    await assert.rejects(createWholeSystemBackup({
      agentQueueStorePath: path, backupKey: randomBytes(32),
      tier1: { backendKind: 'postgres', quiesced: true, pgDumpFn: () => {
        add(queue, { title: 'Added during backup' });
        return Buffer.from('fixture-dump');
      } },
    }), /agent queue SQLite changed during snapshot/u);
  } finally { queue.close(); }
});

test('malformed queue config is refused and an explicitly missing offline snapshot fails before writing', async t => {
  const dir = directory(t);
  const path = join(dir, 'missing-queues.sqlite');
  assert.throws(() => resolveAgentQueueConfigPath(undefined, { path }), /non-empty file path/u);
  assert.equal(resolveAgentQueueConfigPath(path, 'ignored'), path);
  await assert.rejects(runGatewayStateCli(['backup'], {
    'state-file': join(dir, 'state.json'), 'agent-queue-store-path': path,
  }, {}), /Configured agent queue SQLite database not found/u);
  await assert.rejects(runGatewayStateCli(['restore', join(dir, 'missing-backup.json')], {
    'state-file': join(dir, 'state.json'), 'agent-queue-store-path': true,
  }, {}), /non-empty file path/u);
  assert.deepEqual(readdirSync(dir), []);
});

test('live backup with a configured queue companion', async t => {
  const dir = directory(t);
  const path = join(dir, 'missing.sqlite');
  const state = createGatewayStateStore({ backupDir: dir });
  const hub = createGatewayHub({
    stateStore: state, closeStateStore: true, agentQueueStorePath: path,
    verifyAuth: createStaticTokenVerifier({ fixture: admin }),
  });
  const incoming = new PassThrough();
  const outgoing = new PassThrough();
  hub.attachStdio(incoming, outgoing);
  let accept;
  outgoing.on('data', createLengthPrefixedParser(frame => accept(decodeFrame(frame))));
  const exchange = frame => new Promise(resolve => {
    accept = resolve;
    incoming.write(packLengthPrefixed(frame));
  });
  try {
    const hello = await exchange(encodeControl({ op: 'hello', protocols: [PROTOCOL_V1], machineId: 'node-a',
      auth: { scheme: 'bearer', token: 'fixture' } }));
    assert.equal(hello.message?.op, 'hello-ok');
    const opened = await exchange(encodeControl({ op: 'open', service: 'gateway-state', streamId: 1 }));
    assert.equal(opened.message?.op, 'open-ok');
    await t.test('live backup fails when the explicitly configured queue is missing', async () => {
      const backup = await exchange(encodeData(1, Buffer.from('{"id":"backup","op":"backup.create"}\n')));
      assert.equal(backup.type, FRAME_DATA);
      assert.equal(JSON.parse(backup.data).code, 'incomplete-backup');
      assert.deepEqual(readdirSync(dir), []);
    });
  } finally {
    incoming.end();
    outgoing.end();
    await hub.close();
  }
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

test('Hub injection fences queue mutations with the current Gateway writer lease', async t => {
  const queue = fixture(t);
  const state = createGatewayStateStore({ statePath: null });
  t.after(() => state.close());
  let writer = true;
  t.mock.method(state, 'withWriterLease', fn => fn(() => {
    if (!writer) throw Object.assign(new Error('Gateway no longer holds the writer lease'), { code: 'concurrent-writer' });
  }));
  const hub = createGatewayHub({ verifyAuth: createStaticTokenVerifier({ fixture: operator }), stateStore: state, agentQueueStore: queue });
  try {
    const item = add(queue);
    writer = false;
    assert.throws(() => setStatus(queue, item, 'active'), { code: 'concurrent-writer' });
    assert.deepEqual(find(queue, item), item);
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
