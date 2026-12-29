import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

test('the PR drawer watches one conversation at a time and cancels on hide or collapse', async () => {
  const drawer = new EventTarget();
  drawer.open = false;
  const calls = [];
  const pending = [];
  const ids = ['pr-1', 'pr-2', 'pr-3'];
  const element = () => ({ style: {}, append() {}, replaceChildren() {} });
  const document = {
    hidden: false,
    getElementById: id => id === 'pr-conversations-drawer' ? drawer
      : id === 'chat-shell' ? { classList: { contains: () => true } } : element(),
  };
  const html = renderObservatoryHtml();
  const source = html.split('// --- PRs-as-Conversations Drawer')[1].split('// --- Interactive Fleet Topology')[0];
  const context = {
    AbortController, document, window: new EventTarget(), setTimeout, clearTimeout,
    el: element, activeTab: 'workbench', chatSessionId: 'worker-1', chatSessionStatus: 'active',
    async rpc(op, params, signal) {
      calls.push({ op, params });
      if (op === 'prs.list') {
        assert.equal(params.sessionId, 'worker-1');
        assert.equal(params.threadId, undefined);
        return { prs: ids.map(prId => ({ prId, threadId: 'forum-thread-1' })) };
      }
      assert.equal(op, 'prs.wait');
      return new Promise((resolve, reject) => {
        pending.push({ resolve, signal });
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    },
  };
  runInNewContext(`// ${source}`, context);
  const turn = () => new Promise(resolve => setImmediate(resolve));
  context.updatePrDrawerVisibility();
  assert.equal(calls.length, 0);
  drawer.open = true;
  drawer.dispatchEvent(new Event('toggle'));
  await turn();
  assert.equal(calls[0].params.sessionId, 'worker-1');
  assert.deepEqual(calls.slice(1).map(c => c.params.prId), ['pr-1']);
  pending[0].resolve({ timedOut: true, events: [] });
  await turn();
  assert.deepEqual(calls.slice(1).map(c => c.params.prId), ['pr-1', 'pr-2']);
  drawer.open = false;
  drawer.dispatchEvent(new Event('toggle'));
  await turn();
  assert.equal(pending[1].signal.aborted, true);
  assert.equal(pending.length, 2);
  drawer.open = true;
  drawer.dispatchEvent(new Event('toggle'));
  await turn();
  context.activeTab = 'topology';
  context.updatePrDrawerVisibility();
  await turn();
  assert.equal(pending[2].signal.aborted, true);
  assert.equal(pending.length, 3);
});
