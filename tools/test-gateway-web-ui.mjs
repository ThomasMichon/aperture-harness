import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runInNewContext, Script } from 'node:vm';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';
import { installFleetUi, workbenchTab } from '../modules/gateway/workbench-fleet-ui.mjs';

test('new and legacy Workbench links select the primary Forum and preserve known tabs', () => {
  const html = renderObservatoryHtml();
  assert.match(html, /<nav[^>]*>\s*<button[^>]*class="tab active" id="tab-forum">Forum &amp; Tasks<\/button>/u);
  assert.doesNotMatch(html, /Slow-Chat Inbox|id="tab-inbox"/u);
  assert.equal(workbenchTab('inbox'), 'forum');
  assert.equal(workbenchTab('workbench'), 'workbench');
  assert.equal(workbenchTab('unknown'), 'forum');
  assert.match(html, /normalizeTab\(urlTab \|\| uiGet\('activeTab', 'forum'\)\)/u);
});

function forumFixture(rpc) {
  const nodes = new Map();
  class Element extends EventTarget {
    children = [];
    dataset = {};
    textContent = '';
    get childElementCount() { return this.children.length; }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute() {}
  }
  const element = id => {
    if (!nodes.has(id)) nodes.set(id, new Element());
    return nodes.get(id);
  };
  const form = element('forum-composer');
  form.elements = { message: { value: '' }, mode: { value: '' } };
  const context = {
    document: { getElementById: element }, crypto: { randomUUID: () => 'submission-id' },
    bindings: {
      rpc,
      el(_tag, text) {
        const node = new Element();
        node.textContent = text ?? '';
        return node;
      },
      snapshot: () => null,
      renderTopology() {},
    },
  };
  const fleet = runInNewContext(`(${installFleetUi.toString()})(bindings)`, context);
  return {
    element, fleet,
    submit(message) {
      form.elements.message.value = message;
      form.dispatchEvent(new Event('submit', { cancelable: true }));
    },
  };
}

test('the composer exposes routing progress and keeps returned content as text', async () => {
  const callbacks = [];
  const pending = Promise.withResolvers();
  const { element, submit } = forumFixture((op, params) => { callbacks.push({ op, ...params }); return pending.promise; });
  const html = renderObservatoryHtml();
  const markup = '<span data-untrusted>Question</span>';
  submit(markup);
  assert.equal(element('forum-status').textContent, 'Routing…');
  assert.deepEqual(callbacks, [{ op: 'intake.submit', message: markup, sourceKind: 'operator', idempotencyKey: 'submission-id' }]);
  pending.resolve({ intakeId: 'item-1', revision: 1, status: 'awaiting_approval', message: markup,
    proposedRoute: { routeKind: 'instant_answer', confidence: 0.9, rationale: markup } });
  await new Promise(resolve => setImmediate(resolve));
  const card = element('forum-preview').children[0];
  assert.equal(card.children[0].textContent, 'Proposed: Instant Answer');
  assert.equal(card.children.filter(child => child.textContent === markup).length, 2);
  assert.equal(card.children.find(child => child.children.some(node => node.dataset.fleetAction === 'approve'))
    .children[0].dataset.recordId, 'item-1');
  assert.doesNotMatch(html, /\son(?:click|change)\s*=|\.innerHTML\s*=/u);
});

test('a Forum snapshot replaces only an older route preview and does not add a duplicate list card', async () => {
  let item = { intakeId: 'item-1', revision: 1, status: 'awaiting_approval', message: 'What time is it?',
    proposedRoute: { routeKind: 'instant_answer' } };
  const { element, fleet, submit } = forumFixture(async op => {
    if (op === 'intake.submit') return item;
    if (op === 'steward.snapshot') return { openPosts: [] };
    if (op === 'intake.list') return { items: [{ ...item }] };
    throw new Error(`Unexpected operation: ${op}`);
  });
  submit(item.message);
  await new Promise(resolve => setImmediate(resolve));
  const original = element('forum-preview').children[0];
  await fleet.loadForum('all');
  assert.equal(element('forum-preview').children[0], original, 'unchanged form and draft stay in place');
  item = { ...item, revision: 2, status: 'answered', finalRoute: item.proposedRoute, resultRef: { answerText: 'Noon.' } };
  await fleet.loadForum('all');
  const updated = element('forum-preview').children[0];
  assert.notEqual(updated, original);
  assert.ok(updated.children.some(section => section.children.some(child => child.textContent === 'Noon.')));
  assert.ok(element('forum-results').children.every(card => card.dataset.intakeId !== item.intakeId));
});

test('the served browser module wires the views to the supported control-plane operations', () => {
  const html = renderObservatoryHtml();
  const [script] = html.split('<script type="module">')[1].split('</script>');
  assert.doesNotThrow(() => new Script(script));
  for (const [view, guards] of [
    ['forum', ['All Tasks &amp; Posts', 'Pending Route Approvals', 'Master Agenda', 'Automated &amp; Routines', 'Steering Cards',
      'Unattended', 'Dedicated agent required', 'Exit criterion:', 'intake.decide', 'intake.completeAnswer',
      'intake.tuning.summary', 'intake.tuning.list', 'intake.tuning.export', 'intake.policy.get', 'intake.policy.set', 'steward.masterAgenda']],
    ['workbench', ['Assigned Follow-Up Queue', 'Obligations & Claims', 'openPrs', 'pendingSteeringCards', 'steward.updateAgentContext',
      'agents.queue.list', 'agents.queue.reorder', 'agents.queue.updateStatus', 'steward.applyAssignment']],
    ['topology', ['Machines / Cloud → Hosts → Live Sessions', 'Machines / Cloud → Venues / Worktrees / Containers',
      'Threads / Tasks → Durable Custody / Claims / Open PRs', 'Session ↔ Venue', 'Task ↔ Agent', 'topo-search',
      'forum.threads.get', 'Open Session', 'Open Task']],
  ]) {
    assert.ok(html.includes('id="view-' + view + '"'));
    for (const guard of guards) assert.ok(html.includes(guard), `${view}: missing ${guard}`);
  }
});

test('Workbench reconnects a recovered session on the same Host without re-entering connection setup', async () => {
  const sockets = [];
  class FixtureWebSocket extends EventTarget {
    static OPEN = 1;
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
    open() {
      this.readyState = FixtureWebSocket.OPEN;
      this.dispatchEvent(new Event('open'));
    }
    send(payload) {
      const { id } = JSON.parse(payload);
      queueMicrotask(() => this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify({ id, result: {} }) })));
    }
  }
  const element = () => ({ style: {}, classList: { add() {} }, replaceChildren() {}, focus() {} });
  const context = {
    document: { getElementById: element },
    window: { location: { protocol: 'https:', host: 'example.org' } },
    WebSocket: FixtureWebSocket, launchToken: null, directBearer: null,
    activeSnap: null, snapshotSequence: 0, chatSessionId: null, chatSessionStatus: null, chatWs: null, chatHostId: null,
    chatLifecycleGeneration: null, chatUri: null, activeWsCleanup: null,
    chatConnectingSessionId: null, chatLifecycleGeneration: null, wasSuspended: false, wasUpgradePaused: false, rpcSeq: 1,
    partNodes: new Map(), seenTurnIds: new Set(),
    uiSet() {}, uiGet: (_key, fallback) => fallback,
    showAlert() {}, updatePrDrawerVisibility() {}, renderSessionList() {}, appendChatMsg() {}, setWsStatus() {}, log() {},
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

  // Recovery can complete without Workbench observing the intermediate suspended snapshot.
  sockets[1].close();
  assert.equal(context.chatSendBtn.disabled, true);
  update({ ...session, lifecycleGeneration: 2 });
  assert.equal(sockets.length, 3);
  sockets[2].open();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(context.chatInputEl.disabled, false);
  assert.equal(context.chatSendBtn.disabled, false);

  // Rendering a stale snapshot during connection must not divert the new WebSocket to the old Host.
  await context.connectChatSession({ ...session, metadata: { hostId: 'host-two' } });
  assert.equal(sockets.length, 4);
  assert.equal(context.snapshotSequence, 1);
  assert.match(sockets[3].url, /\/hosts\/host-two\/ahp$/u);
  context.activeWsCleanup('test complete');
});

test('an overlapping stale snapshot cannot switch Workbench back to the source Host', async () => {
  const html = renderObservatoryHtml();
  const refresh = html.slice(html.indexOf('    async function refreshSnapshot('), html.indexOf('    function refresh()'));
  const previous = Promise.withResolvers();
  const latest = Promise.withResolvers();
  const replies = [previous.promise, latest.promise];
  const context = { activeSnap: null, snapshotSequence: 0, rpc: () => replies.shift(), log() {} };
  runInNewContext(refresh, context);
  const rendered = [];
  const apply = snap => rendered.push(snap.host);
  const first = context.refreshSnapshot(apply);
  const second = context.refreshSnapshot(apply);
  latest.resolve({ host: 'replacement' });
  await second;
  previous.resolve({ host: 'source' });
  await first;
  assert.equal(context.activeSnap.host, 'replacement');
  assert.deepEqual(rendered, ['replacement']);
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
