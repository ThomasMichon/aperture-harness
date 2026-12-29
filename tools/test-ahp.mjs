import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHostSessionLifecycle } from '../modules/ahp/host-runtime.mjs';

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
