import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  assertDirectSessionResumable, createHostSessionCloseGate, createHostSessionLifecycle, createSendDeduplicator,
  lookupHostSession, runHostSessionSend, sendAhpChatTurn,
} from '../modules/ahp/host-runtime.mjs';
import { createGatewayControlClient } from '../modules/gateway/control-api.mjs';

test('Host only prunes tombstones confirmed closed by Gateway', async t => {
  const statuses = new Map([['retired', 'active'], ['paused', 'suspended']]);
  const readFailures = new Set(['retired']);
  const restored = [];
  const sessionCache = new Map();
  const lifecycle = createHostSessionLifecycle({
    sessionCache,
    getSessionStatus: sessionId => {
      if (readFailures.has(sessionId)) throw new Error('Gateway unavailable');
      return statuses.get(sessionId);
    },
    resumeSession: async sessionId => {
      restored.push(sessionId);
      return { sessionUri: sessionId };
    },
  });

  t.after(() => lifecycle.dispose());
  await lifecycle.close('retired');
  await lifecycle.suspend('paused');
  let checked = 0;
  const stillActive = sessionId => { checked += 1; return statuses.get(sessionId) === 'active'; };
  await lifecycle.pruneClosedTombstones();
  readFailures.clear();
  await lifecycle.pruneClosedTombstones();
  assert.equal(await lifecycle.rehydrate('retired', stillActive), null);
  assert.equal(checked, 0, 'failed or unconfirmed state reads keep the tombstone');

  statuses.set('retired', 'closed');
  await lifecycle.pruneClosedTombstones();
  assert.equal(await lifecycle.rehydrate('retired', stillActive), null);
  assert.equal(checked, 1, 'the pruned entry is checked against current Gateway state');
  assert.equal((await lifecycle.resume('retired', { recoverPendingClose: true })).code, 'conflict');
  sessionCache.set('retired', { sessionUri: 'stale-cache' });
  assert.equal((await lifecycle.resume('retired')).code, 'conflict');
  assert.equal((await lifecycle.resume('missing')).code, 'not-found');
  assert.equal(await lifecycle.rehydrate('paused', () => true), null);
  assert.deepEqual(restored, []);
});

test('Only explicit Gateway recovery can resume a pending retirement', async t => {
  let disconnected = false;
  const lifecycle = createHostSessionLifecycle({
    sessionCache: new Map([['worker', { session: {
      disconnect: async () => { disconnected = true; },
      destroy: async () => assert.fail('Retirement must preserve recoverable state'),
    } }]]),
    resumeSession: async sessionId => ({ sessionUri: sessionId }),
  });

  t.after(() => lifecycle.dispose());
  assert.equal((await lifecycle.close('worker', { preserveState: true })).closed, true);
  assert.equal(disconnected, true);
  assert.equal(await lifecycle.rehydrate('worker', () => true), null);
  assert.equal((await lifecycle.resume('worker')).code, 'conflict');
  assert.equal((await lifecycle.resume('worker', { recoverPendingClose: true })).resumed, true);
  assert.equal(lifecycle.isStoppedLocally('worker'), false);
});

test('Late suspension cannot disconnect a newer resumed handle', async t => {
  let record = { status: 'active', lifecycleGeneration: 1 };
  let disconnected = 0;
  const handle = { sessionUri: 'worker', session: { disconnect: async () => { disconnected += 1; } } };
  const sessionCache = new Map([['worker', handle]]);
  const lifecycle = createHostSessionLifecycle({ sessionCache, getSessionRecord: () => record, resumeSession: async () => handle });
  t.after(() => lifecycle.dispose());
  assert.equal((await lifecycle.suspend('worker', { generation: 1 })).suspended, true);
  record = { status: 'suspended', lifecycleGeneration: 2 };
  assert.equal((await lifecycle.resume('worker', { generation: 2 })).resumed, true);
  assert.equal((await lifecycle.suspend('worker', { generation: 1 })).code, 'stale-lifecycle-generation');
  record = { status: 'active', lifecycleGeneration: 1 };
  assert.equal((await lifecycle.suspend('worker', { generation: 1 })).code, 'stale-lifecycle-generation');
  assert.equal(sessionCache.get('worker'), handle);
  assert.equal(disconnected, 1);
});

test('Late close cannot disconnect a session recovered after retirement', async t => {
  let record = { status: 'active', lifecycleGeneration: 1 };
  let disconnected = 0;
  const handle = { sessionUri: 'worker', session: { disconnect: async () => { disconnected += 1; } } };
  const cache = new Map([['worker', handle]]);
  const lifecycle = createHostSessionLifecycle({ sessionCache: cache, getSessionRecord: () => record, resumeSession: async () => handle });
  t.after(() => lifecycle.dispose());
  assert.equal((await lifecycle.close('worker', { preserveState: true, generation: 1 })).closed, true);
  record = { status: 'suspended', lifecycleGeneration: 2 };
  assert.equal((await lifecycle.resume('worker', { generation: 2, recoverPendingClose: true })).resumed, true);
  assert.equal((await lifecycle.close('worker', { preserveState: true, generation: 1 })).code, 'stale-lifecycle-generation');
  assert.equal(cache.get('worker'), handle);
  assert.equal(disconnected, 1);
});

test('N-1 lifecycle requests work only until Gateway establishes a generation', async t => {
  let record = { status: 'active' };
  let disconnects = 0;
  const handle = { sessionUri: 'worker', session: { disconnect: async () => { disconnects += 1; } } };
  const cache = new Map([['worker', handle]]);
  const lifecycle = createHostSessionLifecycle({ sessionCache: cache, getSessionRecord: () => record, resumeSession: async () => handle });
  t.after(() => lifecycle.dispose());
  assert.equal((await lifecycle.suspend('worker')).suspended, true);
  record = { status: 'suspended' };
  assert.equal((await lifecycle.resume('worker')).resumed, true);
  assert.equal((await lifecycle.close('worker', { preserveState: true })).closed, true);
  record = { status: 'suspended', lifecycleGeneration: 1 };
  assert.equal((await lifecycle.resume('worker', { generation: 1, recoverPendingClose: true })).resumed, true);
  assert.equal((await lifecycle.suspend('worker')).code, 'stale-lifecycle-generation');
  assert.equal((await lifecycle.resume('worker')).code, 'stale-lifecycle-generation');
  assert.equal((await lifecycle.close('worker', { preserveState: true })).code, 'stale-lifecycle-generation');
  assert.equal(cache.get('worker'), handle);
  assert.equal(disconnects, 2);
});

test('Host session lookup uses an independent stream while rollout is blocked and closes after lookup', async () => {
  const opened = [];
  const rolloutEntered = Promise.withResolvers();
  let finishRollout;
  const connector = {
    async openStream() {
      let onData;
      const record = { closed: false };
      opened.push(record);
      return { stream: {
        onData(fn) { onData = fn; }, onClose() {}, end() { record.closed = true; },
        write(bytes) {
          const { id, op, params } = JSON.parse(bytes.toString());
          const reply = result => onData(Buffer.from(`${JSON.stringify({ id, ...result })}\n`));
          if (op === 'rollout.resume') {
            finishRollout = () => reply({ ok: true, result: { resumed: true } });
            rolloutEntered.resolve();
          } else if (params.sessionId === 'worker') reply({ ok: true, result: { sessionId: 'worker' } });
          else reply({ ok: false, code: 'not-found' });
        },
      } };
    },
  };
  const shared = createGatewayControlClient({ connector });
  const rollout = shared.call('rollout.resume', {});
  try {
    await rolloutEntered.promise;
    assert.equal((await lookupHostSession(connector, 'worker')).sessionId, 'worker');
    assert.equal(await lookupHostSession(connector, 'missing'), null);
    assert.deepEqual(opened.map(stream => stream.closed), [false, true, true]);
    finishRollout();
    assert.equal((await rollout).resumed, true);
  } finally {
    shared.close();
    await rollout.catch(() => {});
  }
});

test('waited retries recover a cached unconfirmed dispatch with one deterministic replay', async () => {
  const deduper = createSendDeduplicator();
  let sends = 0;
  const request = (wait, work) => runHostSessionSend(deduper, 'worker', 'retry-key', wait, work);
  const first = await request(false, async () => ({ ok: true, status: 'dispatched', turnId: 'host-send-retry-key' }));
  assert.equal(first.result.status, 'dispatched');
  const send = replayOnly => {
    assert.equal(replayOnly, false);
    return sendAhpChatTurn({
      hostUrl: 'ws://127.0.0.1:9999', sessionId: 'worker', text: 'Verify checks', wait: true, idempotencyKey: 'retry-key', replayOnly,
      WebSocketTransport: { async connect() { return {}; } },
      AhpClient: class {
        actions = [];
        connect() {}
        async initialize() {}
        async subscribe(uri) {
          if (uri.startsWith('ahp-session:')) return {};
          const client = this;
          return { result: { snapshot: { state: { turns: [] } } }, subscription: {
            async *[Symbol.asyncIterator]() {
              await Promise.resolve();
              yield* client.actions;
            },
          } };
        }
        dispatch(_, action) {
          sends++;
          assert.equal(action.turnId, first.result.turnId);
          for (const event of [action,
            { type: 'chat/responsePart', turnId: action.turnId, part: { kind: 'markdown', id: 'result', content: 'Recovered' } },
            { type: 'chat/turnComplete', turnId: action.turnId }]) this.actions.push({ params: { action: event } });
        }
      },
    });
  };
  const replies = await Promise.all([request(true, send), request(true, send)]);
  assert.equal(sends, 1);
  assert.deepEqual(replies[0], replies[1]);
  assert.equal(replies[0].result.reply, 'Recovered');
  assert.equal(replies[0].result.status, 'completed');
});

test('evicted Host tombstones still block publication using the durable Gateway state', async () => {
  const state = new Map();
  const gate = createHostSessionCloseGate(new Map(), null, { maxClosedIds: 2, lookupSession: async id => state.get(id) });
  for (const id of ['first', 'second', 'third']) {
    await gate.close(id);
    state.set(id, { status: 'closed' });
  }
  assert.throws(() => gate.assertCanPublish('third'), { code: 'session-closed' });
  assert.doesNotThrow(() => gate.assertCanPublish('first'));
  await assert.rejects(gate.publish('first', () => assert.fail('Do not recreate a closed session')), { code: 'session-closed' });
  assert.equal(await gate.publish('fresh', () => 'created'), 'created');
});

test('waited AHP send replays completed snapshot results and waits for a running replay without dispatch', async () => {
  const turnId = 'host-send-replay-key';
  for (const state of ['complete', 'running']) {
    const reply = await sendAhpChatTurn({
      hostUrl: 'ws://127.0.0.1:9999', sessionId: 'worker', text: 'Verify checks', wait: true, idempotencyKey: 'replay-key',
      WebSocketTransport: { async connect() { return {}; } },
      AhpClient: class {
        connect() {}
        async initialize() {}
        async subscribe(uri) {
          if (uri.startsWith('ahp-session:')) return {};
          return {
            result: { snapshot: { state: { turns: [{ id: turnId, state, responseParts: [
              { kind: 'markdown', id: 'reply', content: 'Checks passed' },
              { kind: 'toolCall', toolCallId: 'tool-one', toolName: 'read', status: 'completed', pastTenseMessage: 'Read report' },
            ] }] } } },
            subscription: {
              async *[Symbol.asyncIterator]() {
                if (state === 'running') {
                  yield { params: { action: { type: 'chat/delta', turnId, partId: 'reply', content: ' after retry' } } };
                  yield { params: { action: { type: 'chat/turnComplete', turnId } } };
                }
              },
            },
          };
        }
        dispatch() { assert.fail('Do not dispatch a replayed turn'); }
      },
    });
    assert.equal(reply.status, 'completed');
    assert.equal(reply.reply, state === 'running' ? 'Checks passed after retry' : 'Checks passed');
    assert.deepEqual(reply.toolCalls, [{ toolCallId: 'tool-one', toolName: 'read', status: 'completed', message: 'Read report' }]);
  }
});

test('publication rejects a reconnect authorized before the session started draining', async () => {
  const lookupEntered = Promise.withResolvers();
  const lookupResult = Promise.withResolvers();
  const gate = createHostSessionCloseGate(new Map(), null, {
    lookupSession() {
      lookupEntered.resolve();
      return lookupResult.promise;
    },
  });
  const publication = gate.publish('worker', () => assert.fail('Do not publish a draining worker'));
  await lookupEntered.promise;
  lookupResult.resolve({ status: 'draining', metadata: {} });
  await assert.rejects(publication, { code: 'session-closed' });
});

test('a restarted Host refuses direct reconnect as soon as the session is draining', () => {
  const persisted = { status: 'draining', metadata: { hostCloseAcknowledged: true } };
  assert.throws(() => assertDirectSessionResumable(persisted, 'worker', 'host-one'), /stopped pending custody settlement/u);
  assert.throws(() => assertDirectSessionResumable({ status: 'draining', metadata: {} }, 'worker', 'host-one'), /is closing/u);
  assert.doesNotThrow(() => assertDirectSessionResumable({ status: 'active', metadata: { hostCloseAcknowledged: false } }, 'worker', 'host-one'));
});

test('Host close rejects new sends, shares teardown, and can retry after failure', async () => {
  let teardown = Promise.withResolvers();
  let disconnectCalls = 0;
  let removed = 0;
  const record = { session: {
    disconnect() { disconnectCalls++; return teardown.promise; },
    destroy() { assert.fail('A terminal close must preserve logs'); },
  } };
  const sessions = new Map([['worker', record]]);
  const gate = createHostSessionCloseGate(sessions, () => { removed++; });
  const first = gate.close('worker');
  const duplicate = gate.close('worker');
  assert.equal(first, duplicate);
  assert.throws(() => gate.forSend('worker'), { code: 'session-closing' });
  await Promise.resolve();
  assert.equal(disconnectCalls, 1);
  assert.equal(removed, 0);
  teardown.reject(new Error('teardown failed'));
  await assert.rejects(first, /teardown failed/u);
  assert.equal(gate.forSend('worker'), record);
  teardown = Promise.withResolvers();
  const retried = gate.close('worker');
  assert.throws(() => gate.forSend('worker'), { code: 'session-closing' });
  teardown.resolve();
  await retried;
  assert.equal(disconnectCalls, 2);
  assert.equal(removed, 1);
  await gate.close('worker');
  assert.throws(() => gate.forSend('worker'), { code: 'session-not-active' });
});

test('a send preparing its loopback connection cannot dispatch after teardown starts', async () => {
  const teardown = Promise.withResolvers();
  const connected = Promise.withResolvers();
  const transportReady = Promise.withResolvers();
  const record = { session: { disconnect: () => teardown.promise } };
  const gate = createHostSessionCloseGate(new Map([['worker', record]]));
  const sending = sendAhpChatTurn({
    hostUrl: 'ws://127.0.0.1:9999',
    sessionId: 'worker',
    text: 'Start work',
    beforeDispatch: () => gate.forSend('worker', record),
    WebSocketTransport: { connect() { connected.resolve(); return transportReady.promise; } },
    AhpClient: class {
      connect() {}
      async initialize() {}
      async subscribe() { return {}; }
      dispatch() { assert.fail('Must not dispatch into a closing session'); }
    },
  });
  await connected.promise;
  const closing = gate.close('worker');
  transportReady.resolve({});
  try {
    await assert.rejects(sending, { code: 'session-closing' });
  } finally {
    teardown.resolve();
    await closing;
  }
});

test('close waits for a pending create even before a session handle exists, then fences stale publication', async () => {
  const sessions = new Map();
  const gate = createHostSessionCloseGate(sessions);
  const enterCreate = Promise.withResolvers();
  const finishCreate = Promise.withResolvers();
  const disconnected = [];
  const creation = assert.rejects(gate.publish('worker', async () => {
    enterCreate.resolve();
    await finishCreate.promise;
    sessions.set('worker', { session: { async disconnect() { disconnected.push('worker'); } } });
    gate.assertCanPublish('worker');
    assert.fail('Do not publish the newly created handle once closing has started');
  }), { code: 'session-closing' });
  await enterCreate.promise;
  let acknowledged = false;
  const closing = gate.close('worker').then(() => { acknowledged = true; });
  try {
    await Promise.resolve();
    assert.equal(acknowledged, false);
    assert.equal(sessions.has('worker'), false);
  } finally {
    finishCreate.resolve();
    await Promise.all([creation, closing]);
  }
  assert.deepEqual(disconnected, ['worker']);
  assert.equal(sessions.has('worker'), false);
  await assert.rejects(gate.publish('worker', () => assert.fail('Do not rehydrate a closed session')), { code: 'session-closed' });
});

test('close drains publication already in flight and blocks later rehydration of the closed ID', async () => {
  const sessions = new Map();
  const gate = createHostSessionCloseGate(sessions);
  const enterPublish = Promise.withResolvers();
  const finishPublish = Promise.withResolvers();
  const order = [];
  const publishing = gate.publish('resumed', async () => {
    sessions.set('resumed', { session: { async disconnect() { order.push('disconnect'); } } });
    enterPublish.resolve();
    await finishPublish.promise;
    order.push('published');
  });
  await enterPublish.promise;
  const closing = gate.close('resumed').then(() => order.push('closed'));
  try {
    assert.equal(gate.isClosing('resumed'), true);
    await assert.rejects(gate.publish('resumed', () => assert.fail('Do not queue fresh publication during close')), { code: 'session-closing' });
    assert.deepEqual(order, []);
  } finally {
    finishPublish.resolve();
    await Promise.all([publishing, closing]);
  }
  assert.deepEqual(order, ['published', 'disconnect', 'closed']);
  await assert.rejects(gate.publish('resumed', () => assert.fail('Do not reopen a closed session')), { code: 'session-closed' });
  await gate.close('reservation', { terminal: false });
  assert.equal(await gate.publish('reservation', () => 'retried'), 'retried');
});
