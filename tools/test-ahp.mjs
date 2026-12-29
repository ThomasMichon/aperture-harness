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
  assert.equal(await lifecycle.rehydrate('paused', () => true), null);
  assert.deepEqual(restored, []);
});
