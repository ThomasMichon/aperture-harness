import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHostSessionCloseGate, sendAhpChatTurn } from '../modules/ahp/host-runtime.mjs';

test('Host close rejects new sends, shares teardown, and can retry after failure', async () => {
  let teardown = Promise.withResolvers();
  let destroyCalls = 0;
  let removed = 0;
  const record = { session: { destroy() { destroyCalls++; return teardown.promise; } } };
  const sessions = new Map([['worker', record]]);
  const gate = createHostSessionCloseGate(sessions, () => { removed++; });
  const first = gate.close('worker');
  const duplicate = gate.close('worker');
  assert.equal(first, duplicate);
  assert.throws(() => gate.forSend('worker'), { code: 'session-closing' });
  await Promise.resolve();
  assert.equal(destroyCalls, 1);
  assert.equal(removed, 0);
  teardown.reject(new Error('teardown failed'));
  await assert.rejects(first, /teardown failed/u);
  assert.equal(gate.forSend('worker'), record);
  teardown = Promise.withResolvers();
  const retried = gate.close('worker');
  assert.throws(() => gate.forSend('worker'), { code: 'session-closing' });
  teardown.resolve();
  await retried;
  assert.equal(destroyCalls, 2);
  assert.equal(removed, 1);
  await gate.close('worker');
  assert.throws(() => gate.forSend('worker'), { code: 'session-not-active' });
});

test('a send preparing its loopback connection cannot dispatch after teardown starts', async () => {
  const teardown = Promise.withResolvers();
  const connected = Promise.withResolvers();
  const transportReady = Promise.withResolvers();
  const record = { session: { destroy: () => teardown.promise } };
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
