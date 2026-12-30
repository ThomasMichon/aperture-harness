import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

test('Workbench reconnects a recovered session on the same Host without re-entering connection setup', async () => {
  const sockets = [];
  class FixtureWebSocket extends EventTarget {
    constructor(url) {
      super();
      this.url = url;
      this.closed = false;
      sockets.push(this);
    }
    close() {
      this.closed = true;
      this.dispatchEvent(new Event('close'));
    }
  }
  const element = () => ({ style: {}, classList: { add() {} }, replaceChildren() {} });
  const context = {
    document: { getElementById: element },
    window: { location: { protocol: 'https:', host: 'example.org' } },
    WebSocket: FixtureWebSocket, launchToken: null, directBearer: null,
    activeSnap: null, chatSessionId: null, chatSessionStatus: null, chatWs: null, chatHostId: null, chatUri: null, activeWsCleanup: null,
    chatConnectingSessionId: null, wasSuspended: false, wasUpgradePaused: false,
    partNodes: new Map(), seenTurnIds: new Set(),
    uiSet() {}, uiGet: (_key, fallback) => fallback,
    showAlert() {}, updatePrDrawerVisibility() {}, renderSessionList() {}, appendChatMsg() {}, setWsStatus() {},
    renderSelectedWorktrees: snap => context.renderSessionHeaderState(snap),
    makeCopyPill: element,
  };
  for (const key of ['chatTitleEl', 'chatHostPillEl', 'lifecyclePillEl', 'chatIdStripEl', 'guidancePillEl',
    'reloadGuidanceBtn', 'stopSessionBtn', 'resumeSessionBtn', 'closeSessionBtn', 'quickAttachBtn',
    'chatInputEl', 'chatSendBtn', 'lifecycleBannerEl', 'transcriptEl']) context[key] = element();
  const html = renderObservatoryHtml();
  const render = html.slice(html.indexOf('    function renderSessionHeaderState('), html.indexOf('    function renderSelectedWorktrees('));
  const connect = html.slice(html.indexOf('    async function connectChatSession('), html.indexOf('    function sendPrompt('));
  runInNewContext(`${render}\n${connect}`, context);
  const session = { sessionId: 'session-one', provider: 'ahp', status: 'active', metadata: { hostId: 'host-one' } };
  const update = value => {
    context.activeSnap = { sessions: [value] };
    context.renderSessionHeaderState(context.activeSnap);
  };

  context.activeSnap = { sessions: [session] };
  await context.connectChatSession(session);
  assert.equal(sockets.length, 1);
  update({ ...session, status: 'suspended' });
  assert.equal(sockets[0].closed, true);
  assert.equal(sockets.length, 1);
  update(session);
  update(session);
  assert.equal(sockets.length, 2);
  assert.equal(sockets[1].url, sockets[0].url);

  // Rendering a stale snapshot during connection must not divert the new WebSocket to the old Host.
  await context.connectChatSession({ ...session, metadata: { hostId: 'host-two' } });
  assert.equal(sockets.length, 3);
  assert.match(sockets[2].url, /\/hosts\/host-two\/ahp$/u);
  context.activeWsCleanup('test complete');
});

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
