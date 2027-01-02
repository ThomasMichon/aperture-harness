import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { generateApertureCodename, isApertureCodename } from '../modules/ahp/codenames.mjs';
import { createSendDeduplicator, dispatchAhpContinuationTurn, projectAhpTurns, schedulePostIdleContinuation, sendAhpChatTurn, startProductionAhpHost } from '../modules/ahp/host-runtime.mjs';
import { buildEnrichedVenuePath } from '../modules/ahp/venue-runtime.mjs';
import { buildCleanGitEnv, createWorktreeAllocator, registerWorktreeAllocatorOnGateway, resolveGitExecutable } from '../modules/ahp/worktree-allocator.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { openAgendaScheduler } from '../modules/gateway/agenda-scheduler.mjs';
import { resolveClientPipe, resolveCopilotExecutable } from '../modules/gateway/cli.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { CONTROL_OPERATIONS, createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler, listControlMcpTools } from '../modules/gateway/control-mcp.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { openForgeStore } from '../modules/gateway/forge-store.mjs';
import { openResourceFence } from '../modules/gateway/resource-fence.mjs';
import { normalizePrId } from '../modules/gateway/forge-normalize.mjs';
import { createForgeAdapterRegistry, getForgeRequestContext } from '../modules/gateway/forge-adapters.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { createGatewayStateStore, StateStoreError } from '../modules/gateway/state-store.mjs';
import { createKnowledgeDistiller, createModeratorCoordinator } from '../modules/gateway/router-moderator-distiller.mjs';
import { renderObservatoryHtml, startLocalUiProxy } from '../modules/gateway/web-ui.mjs';

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function seedPrBranch(state, repoKey, sessionId, branch = 'feature') {
  const { machineId, owner } = state.getSession(sessionId);
  return state.upsertClaim({
    sessionId, machineId, owner, resourceKind: 'worktree', resourceId: `worktree-${sessionId}-${branch}`, repo: repoKey, branch,
  }, { forgeBranch: { repoKey, branch } });
}

function makeJsonRpcProviderHandler(responder) {
  return async function onStream(gwStream) {
    let buf = '';
    gwStream.onData(chunk => {
      buf += (Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)).toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const req = JSON.parse(line);
          const reply = responder(req);
          gwStream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
        } catch (err) {
          gwStream.write(Buffer.from(`${JSON.stringify({ ok: false, message: err.message })}\n`, 'utf8'));
        }
      }
    });
    return { ok: true };
  };
}

async function startFixtureHub(tmp, options = {}) {
  const tokens = {
    'tok-op': { principal: 'operator@example.com', roles: ['admin'] },
    'tok-ro': { principal: 'viewer@example.com', roles: ['readonly'] },
  };
  const hub = createGatewayHub({
    verifyAuth: createStaticTokenVerifier(tokens),
    statePath: tmp ? join(tmp, 'gateway-state.json') : null,
    ...options,
  });
  const addr = await hub.listen(0, '127.0.0.1');
  return { hub, wsUrl: `ws://127.0.0.1:${addr.port}/gw` };
}

test('venue.commission accepts the repos.resolve key for new and previously stored GitHub SSH aliases', async t => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:');
  t.after(() => { forge.close(); state.close(); });
  const control = createControlPlane({
    stateStore: state,
    getForgeStore: () => forge,
    listLiveProviders: ({ machineId }) => [{ machineId, service: 'venue-allocator', role: 'provider' }],
    openHubStream: async ({ machineId }) => {
      let onData;
      return {
        ok: true, providerMachineId: machineId, providerRole: 'provider', providerGeneration: 1,
        stream: {
          onData(callback) { onData = callback; },
          onClose() {},
          end() {},
          write() {
            queueMicrotask(() => onData(Buffer.from(`${JSON.stringify({
              ok: true, venueId: `v-${machineId}`, prefix: 'demo', workspace: '/workspace/example', tools: [],
            })}\n`)));
          },
        },
      };
    },
  });
  const dispatch = (op, params) => control.dispatch({ op, params }, { principal: 'operator', roles: ['admin'] });
  const sshUrl = new URL('ssh://ssh.github.com:443/example/app.git');
  sshUrl.username = 'git';
  const remote = sshUrl.href;
  const declared = await dispatch('blueprint.reconcile', {
    blueprint: { schemaVersion: 1, machines: [{ machineId: 'new-node' }],
      venueSources: [{ sourceId: 'new-src', machineId: 'new-node', repo: remote, defaultPrefix: 'demo' }] },
  });
  assert.equal(declared.ok, true, declared.message);
  state.upsertVenueSource({
    sourceId: 'old-src', machineId: 'old-node', kind: 'worktree-root', repo: 'example/app', defaultPrefix: 'demo',
    metadata: { blueprintManaged: true, repoKey: 'github:ssh.github.com:443/example/app', role: 'writable' },
  });
  const { result: { repoKey } } = await dispatch('repos.resolve', { repo: remote });
  assert.equal(state.getVenueSource('new-src').metadata.repoKey, repoKey);
  for (const machineId of ['new-node', 'old-node']) {
    const commissioned = await dispatch('venue.commission', { repoKey, machineId });
    assert.equal(commissioned.ok, true, commissioned.message);
    assert.equal(commissioned.result.status, 'ready');
    assert.equal(commissioned.result.sourceId, machineId.replace('-node', '-src'));
  }
});

test('venue.commission does not use a Blueprint source for a different .git repository name', async t => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:');
  t.after(() => { forge.close(); state.close(); });
  const control = createControlPlane({
    stateStore: state, getForgeStore: () => forge, listLiveProviders: () => [],
  });
  const dispatch = (op, params) => control.dispatch({ op, params }, { principal: 'operator', roles: ['admin'] });
  const machineId = 'example-node';
  const machine = { machineId };
  const source = { sourceId: 'plain-app', machineId, repo: 'example/app', defaultPrefix: 'demo' };
  const applySources = venueSources => dispatch('blueprint.reconcile', {
    blueprint: { schemaVersion: 1, machines: [machine], venueSources },
  });
  const declared = await applySources([source]);
  assert.equal(declared.ok, true, declared.message);
  const { result: { repoKey } } = await dispatch('repos.resolve', { repo: 'https://github.com/example/app.git.git' });
  assert.equal(repoKey, 'github:github.com/example/app.git');
  const undeclared = await dispatch('venue.commission', { repoKey, machineId });
  assert.equal(undeclared.result?.status, 'scope-expansion-required', undeclared.message);
  assert.equal(undeclared.result.proposedSource.repoKey, repoKey);

  const literal = { ...source, sourceId: 'literal-app', repoKey };
  const both = await applySources([source, literal]);
  assert.equal(both.ok, true, both.message);
  assert.equal(state.getVenueSource('plain-app').metadata.repoKey, 'github:github.com/example/app');
  assert.equal(state.getVenueSource('literal-app').metadata.repoKey, repoKey);
});

test('pending PR waits do not delay replies and resolutions on the same control stream', { timeout: 2000 }, async () => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  const replies = new Map();
  const pending = new Map();
  const stream = control.createStreamSession({
    actor: { principal: 'writer' },
    sendData(chunk) {
      const reply = JSON.parse(chunk.toString('utf8'));
      replies.set(reply.id, reply);
      pending.get(reply.id)?.(reply);
    },
    closeStream() {},
  });
  const send = (id, op, params) => stream.onData(Buffer.from(`${JSON.stringify({ id, op, params })}\n`));
  const response = id => replies.has(id) ? Promise.resolve(replies.get(id)) : new Promise(resolveReply => pending.set(id, resolveReply));
  try {
    const repo = forge.upsertRepo({ repoKey: 'github:github.com/example/app' });
    const { pr: { prId }, cursor } = await forge.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
    for (const op of ['prs.wait', 'prs.waitReconcile']) {
      send(op, op, { prId, sinceCursor: cursor, until: 'pr.closed', timeoutMs: 60_000 });
    }
    send('reply', 'prs.reply', { prId, body: 'First comment' });
    const reply = await response('reply');
    assert.equal(reply.ok, true, reply.message);
    send('resolve', 'prs.resolve', { prId, threadId: reply.result.thread.threadId });
    assert.equal((await response('resolve')).result.thread.resolved, true);
    assert.equal(replies.has('prs.wait'), false);
    assert.equal(replies.has('prs.waitReconcile'), false);
    send('close', 'prs.update', { prId, state: 'closed' });
    for (const id of ['prs.wait', 'prs.waitReconcile']) {
      assert.equal((await response(id)).result.events[0].eventType, 'pr.closed');
    }
  } finally {
    stream.onClose();
    forge.close();
    state.close();
  }
});

test('Thread-bound PR creation and Thread closure use the same lifecycle lock', async () => {
  const state = createGatewayStateStore({ statePath: null });
  let finishForgeWrite;
  const pendingWrite = new Promise(resolveWrite => { finishForgeWrite = resolveWrite; });
  let markStarted;
  const started = new Promise(resolveStarted => { markStarted = resolveStarted; });
  let attempts = 0;
  const adapter = {
    async openPr(repo) {
      attempts++;
      markStarted();
      await pendingWrite;
      return { ...normalizePrId(repo, 1), state: 'open' };
    },
  };
  const forge = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
  forge.bindGatewayState(state);
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  const actor = { principal: 'writer' };
  const dispatch = (op, params) => control.dispatch({ op, params }, actor);
  try {
    const repo = forge.upsertRepo({ repoKey: 'github:github.com/example/app' });
    state.upsertSession({ sessionId: 'thread-1', machineId: 'work-node', owner: actor.principal });
    state.upsertSession({ sessionId: 'thread-2', machineId: 'work-node', owner: actor.principal });
    seedPrBranch(state, repo.repoKey, 'thread-1');
    const options = { repo: repo.repoKey, title: 'Feature', headRef: 'feature' };
    const opening = dispatch('prs.open', { ...options, threadId: 'thread-1' });
    await started;
    const closing = dispatch('sessions.close', { sessionId: 'thread-1' });
    await new Promise(resolveTurn => setImmediate(resolveTurn));
    assert.notEqual(state.getSession('thread-1').status, 'closed');
    finishForgeWrite();
    const opened = await opening;
    assert.equal(opened.ok, true, opened.message);
    assert.equal(opened.result.claim.ownerId, 'thread-1');
    assert.equal((await closing).code, 'requires-settlement');
    const closedFirst = dispatch('sessions.close', { sessionId: 'thread-2' });
    const openedSecond = dispatch('prs.open', { ...options, threadId: 'thread-2' });
    const closed = await closedFirst;
    assert.equal(closed.ok, true, closed.message);
    assert.equal((await openedSecond).code, 'invalid-state');
    assert.equal(attempts, 1);
  } finally {
    finishForgeWrite();
    forge.close();
    state.close();
  }
});

test('an unconfirmed PR create blocks Thread closure until it can be reconciled', async () => {
  for (const key of [undefined, 'open-request']) {
    const stateStore = createGatewayStateStore({ statePath: null });
    let markedBody;
    let posts = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { default: 'example-github' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method, body }) {
        if (method === 'POST') {
          markedBody = JSON.parse(body).body;
          posts++;
          throw new Error('Lost confirmation');
        }
        assert.equal(new URL(url).searchParams.get('state'), 'all');
        return Response.json([{ number: 1, state: 'closed', body: markedBody }]);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    store.bindGatewayState(stateStore);
    const control = createControlPlane({ stateStore, listLiveProviders: () => [], getForgeStore: () => store });
    const dispatch = (op, params) => control.dispatch({ op, params }, { principal: 'writer' });
    try {
      stateStore.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'writer' });
      const { repoKey } = store.upsertRepo({ repoKey: 'github:github.com/example/app' });
      const branchClaim = seedPrBranch(stateStore, repoKey, 'thread-1');
      const args = { repo: repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1', idempotencyKey: key };
      assert.match((await dispatch('prs.open', args)).message, /Lost confirmation/u);
      const closing = { sessionId: 'thread-1', force: true, reason: 'Operator requested close' };
      assert.equal((await dispatch('sessions.close', closing)).code, 'requires-settlement');
      stateStore.releaseClaim(branchClaim.claimId);
      const recovered = await dispatch('prs.open', args);
      assert.equal(recovered.result.pr.state, 'closed');
      assert.equal((await dispatch('sessions.close', closing)).result.session.status, 'closed');
      assert.equal(posts, 1);
    } finally {
      store.close();
      stateStore.close();
    }
  }
});

test('an authorized original PR open replays after Thread closure without permitting new work', async () => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
  forge.bindGatewayState(state);
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  const dispatch = (op, params, actor = { principal: 'writer' }) => control.dispatch({ op, params }, actor);
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'writer' });
    const repo = forge.upsertRepo({ repoKey: 'github:github.com/example/app' }).repoKey;
    seedPrBranch(state, repo, 'thread-1');
    const args = { repo, title: 'Feature', headRef: 'feature', threadId: 'thread-1', idempotencyKey: 'original' };
    const opened = await dispatch('prs.open', args);
    assert.equal(opened.ok, true, opened.message);
    assert.equal((await dispatch('prs.update', { prId: opened.result.pr.prId, state: 'closed' })).ok, true);
    assert.equal((await dispatch('sessions.close', { sessionId: 'thread-1' })).ok, true);
    assert.deepEqual((await dispatch('prs.open', args)).result, opened.result);
    assert.equal((await dispatch('prs.open', { ...args, idempotencyKey: 'new' })).code, 'invalid-state');
    assert.equal((await dispatch('prs.open', args, { principal: 'other' })).code, 'forbidden');
    assert.equal((await dispatch('prs.open', args, { principal: 'writer', allowedMachines: ['other-machine'] })).code, 'forbidden');
  } finally {
    forge.close();
    state.close();
  }
});

test('PR reopening holds the previous or replacement Thread lifecycle lock through claim restoration', async () => {
  for (const replaceOwner of [false, true]) {
    const state = createGatewayStateStore({ statePath: null });
    let startWrite;
    let finishWrite;
    const writing = new Promise(resolveWrite => { startWrite = resolveWrite; });
    const gate = new Promise(resolveWrite => { finishWrite = resolveWrite; });
    const adapter = {
      async openPr(repo) { return { ...normalizePrId(repo, 1), state: 'open' }; },
      async updatePr(repo, number, { state: prState }) {
        if (prState === 'open') {
          startWrite();
          await gate;
        }
        return { ...normalizePrId(repo, number), state: prState, headSha: 'head-sha', baseRef: 'main' };
      },
    };
    const forge = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
    forge.bindGatewayState(state);
    const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
    const actor = { principal: 'writer' };
    const dispatch = (op, params) => control.dispatch({ op, params }, actor);
    const expectedOwner = replaceOwner ? 'thread-2' : 'thread-1';
    try {
      const repo = forge.upsertRepo({ repoKey: 'github:github.com/example/app' });
      for (const sessionId of ['thread-1', 'thread-2']) {
        state.upsertSession({ sessionId, machineId: 'work-node', owner: actor.principal });
      }
      seedPrBranch(state, repo.repoKey, 'thread-1');
      const opened = await dispatch('prs.open', { repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
      assert.equal(opened.ok, true, opened.message);
      const { prId } = opened.result.pr;
      assert.equal((await dispatch('prs.update', { prId, state: 'closed' })).result.claim.status, 'settled');
      const reopening = dispatch('prs.update', { prId, state: 'open', ...(replaceOwner ? { threadId: expectedOwner } : {}) });
      await Promise.race([writing, reopening.then(reply => assert.fail(`Reopening did not reach the forge: ${reply.message}`))]);
      const closing = dispatch('sessions.close', { sessionId: expectedOwner });
      await new Promise(resolveTurn => setImmediate(resolveTurn));
      assert.notEqual(state.getSession(expectedOwner).status, 'closed');
      finishWrite();
      const reopened = await reopening;
      assert.equal(reopened.ok, true, reopened.message);
      assert.equal(reopened.result.claim.ownerId, expectedOwner);
      assert.equal(reopened.result.claim.status, 'active');
      assert.equal((await closing).code, 'requires-settlement');
    } finally {
      finishWrite();
      forge.close();
      state.close();
    }
  }
});

test('background PR reopening waits for Host teardown and cannot restore a claim to the closed Thread', { timeout: 2000 }, async () => {
  const state = createGatewayStateStore({ statePath: null });
  const actor = { principal: 'writer' };
  let finishHostClose;
  let markClosing;
  let markRefreshing;
  const hostClose = new Promise(resolveClose => { finishHostClose = resolveClose; });
  const closingHost = new Promise(resolveStarted => { markClosing = resolveStarted; });
  const refreshing = new Promise(resolveRefreshed => { markRefreshing = resolveRefreshed; });
  const adapter = {
    async openPr(repo) { return { ...normalizePrId(repo, 1), state: 'open' }; },
    async updatePr(repo, number) { return { ...normalizePrId(repo, number), state: 'closed', headSha: 'head-sha', baseRef: 'main' }; },
    async getPr(repo, number) {
      markRefreshing();
      return { ...normalizePrId(repo, number), state: 'open' };
    },
  };
  const forge = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
  forge.bindGatewayState(state);
  const control = createControlPlane({
    stateStore: state,
    listLiveProviders: ({ service } = {}) => service === 'ahp-host' ? [{ registrationId: 'host-provider', generation: 1 }] : [],
    getForgeStore: () => forge,
    async openHubStream({ registrationId }) {
      assert.equal(registrationId, 'host-provider');
      markClosing();
      await hostClose;
      let onData;
      return {
        ok: true,
        stream: {
          onData(callback) { onData = callback; },
          onClose() {},
          end() {},
          write(buffer) {
            const request = JSON.parse(buffer.toString('utf8'));
            assert.equal(request.op, 'session.close');
            queueMicrotask(() => onData(Buffer.from(`${JSON.stringify({ ok: true, closed: true, sessionId: request.sessionId })}\n`)));
          },
        },
      };
    },
  });
  const dispatch = (op, params) => control.dispatch({ op, params }, actor);
  try {
    state.upsertHost({ hostId: 'host-1', machineId: 'work-node', service: 'ahp-host', owner: actor.principal });
    state.upsertSession({ sessionId: 'thread-1', machineId: 'work-node', owner: actor.principal, metadata: { hostId: 'host-1' } });
    const repo = forge.upsertRepo({ repoKey: 'github:github.com/example/app' });
    seedPrBranch(state, repo.repoKey, 'thread-1');
    const opened = await dispatch('prs.open', { repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    assert.equal(opened.ok, true, opened.message);
    const { prId } = opened.result.pr;
    const closedPr = await dispatch('prs.update', { prId, state: 'closed' });
    assert.equal(closedPr.result.claim.status, 'settled');
    const closing = dispatch('sessions.close', { sessionId: 'thread-1' });
    await Promise.race([closingHost, closing.then(reply => assert.fail(`Host teardown was not reached: ${reply.message}`))]);
    const poll = dispatch('prs.waitReconcile', { prId, sinceCursor: closedPr.result.cursor, until: 'pr.claim_required', timeoutMs: 1000 });
    await Promise.race([refreshing, poll.then(reply => assert.fail(`Forge refresh was not reached: ${reply.message}`))]);
    await new Promise(resolveTurn => setImmediate(resolveTurn));
    assert.equal(forge.getPrClaim(prId).status, 'settled');
    finishHostClose();
    const closedSession = await closing;
    assert.equal(closedSession.ok, true, closedSession.message);
    assert.equal(closedSession.result.session.status, 'closed');
    const observed = await poll;
    assert.equal(observed.result.events[0].eventType, 'pr.claim_required');
    assert.equal(forge.getPrClaim(prId).status, 'settled');
  } finally {
    finishHostClose();
    forge.close();
    state.close();
  }
});

test('prs.merge returns the merged PR and settled claim with or without a resource fence', async () => {
  for (const withFence of [false, true]) {
    const state = createGatewayStateStore({ statePath: null });
    const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
    const fence = withFence ? openResourceFence(':memory:') : null;
    forge.bindGatewayState(state);
    const control = createControlPlane({
      stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge, getResourceFence: () => fence,
    });
    const dispatch = (op, params) => control.dispatch({ op, params }, { principal: 'writer' });
    try {
      state.upsertSession({ sessionId: 'thread-1', machineId: 'example-node', owner: 'writer' });
      const { repoKey } = forge.upsertRepo({
        repoKey: 'github:github.com/example/app', prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 },
      });
      seedPrBranch(state, repoKey, 'thread-1');
      const opened = await dispatch('prs.open', { repo: repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
      assert.equal(opened.ok, true, opened.message);
      const { pr: { prId }, claim } = opened.result;
      const merged = await dispatch('prs.merge', { prId });
      assert.equal(merged.ok, true, merged.message);
      assert.equal(merged.result.merged, true);
      assert.equal(merged.result.pr.prId, prId);
      assert.equal(merged.result.pr.state, 'merged');
      assert.equal(merged.result.claim.claimId, claim.claimId);
      assert.equal(merged.result.claim.status, 'settled');
      assert.equal(merged.result.claim.settledReason, 'pr-merged');
    } finally {
      fence?.close();
      forge.close();
      state.close();
    }
  }
});

test('Safe-Start blocks agent PR merges at entry and before dispatch but allows create recovery', async t => {
  const state = createGatewayStateStore({ statePath: null });
  const repoKey = 'github:github.com/example/app';
  const raw = { number: 1, title: 'Feature', state: 'open', head: { ref: 'feature', sha: 'head-sha' }, base: { ref: 'main' } };
  let paused = false;
  let pauseAtWrite = false;
  let markedBody;
  let creates = 0;
  let mergeCredentials = 0;
  let merges = 0;
  const adapterRegistry = createForgeAdapterRegistry({
    accountBindings: { [repoKey]: 'example-forge' },
    async resolveVaultCredential({ targetUrl }) {
      if (targetUrl.endsWith('/merge')) {
        mergeCredentials++;
        if (pauseAtWrite) paused = true;
      }
      return { token: 'fixture-token' };
    },
    async fetchFn(url, { method, body }) {
      const path = new URL(url).pathname;
      if (path.endsWith('/pulls')) {
        if (method === 'POST') {
          creates++;
          markedBody = JSON.parse(body).body;
          return new Response(null, { status: 204 });
        }
        return Response.json([{ ...raw, body: markedBody }]);
      }
      if (path.endsWith('/merge')) {
        merges++;
        return Response.json({ merged: true, sha: 'merge-sha' });
      }
      if (path === '/graphql') {
        return Response.json({ data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
      }
      if (path.endsWith('/check-runs')) return Response.json({ check_runs: [] });
      if (path.endsWith('/status')) return Response.json({ statuses: [] });
      if (/\/(branches|rules)\//u.test(path)) return Response.json({}, { status: 404 });
      if (path.endsWith('/reviews') || path.endsWith('/comments')) return Response.json([]);
      return Response.json(raw);
    },
  });
  const forge = openForgeStore(':memory:', { adapterRegistry });
  forge.bindGatewayState(state);
  t.after(() => { forge.close(); state.close(); });
  state.upsertSession({ sessionId: 'thread-1', machineId: 'example-node', owner: 'writer' });
  forge.upsertRepo({ repoKey, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
  seedPrBranch(state, repoKey, 'thread-1');
  const control = createControlPlane({
    stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge,
    getRecoveryState: () => ({ unattendedAutonomyPaused: paused }),
  });
  const dispatch = (op, params) => control.dispatch({ op, params }, { principal: 'writer' });
  const open = { repo: repoKey, title: raw.title, headRef: raw.head.ref, threadId: 'thread-1', idempotencyKey: 'restore-create' };
  assert.equal((await dispatch('prs.open', open)).code, 'forge-write-unconfirmed');
  paused = true;
  const recovered = await dispatch('prs.open', open);
  assert.equal(recovered.ok, true, recovered.message);
  const { pr: { prId }, claim } = recovered.result;
  assert.equal(creates, 1);
  assert.equal((await dispatch('prs.get', { prId, refresh: true })).result.pr.state, 'open');
  assert.equal((await dispatch('prs.list', {})).result.prs.length, 1);

  assert.equal((await dispatch('prs.merge', { prId })).code, 'recovery-paused');
  assert.equal(mergeCredentials, 0);
  paused = false;
  pauseAtWrite = true;
  assert.equal((await dispatch('prs.merge', { prId })).code, 'recovery-paused');
  assert.equal(mergeCredentials, 1, 'The second request reached the forge credential boundary');
  assert.equal(merges, 0);
  assert.equal(forge.getPrClaim(prId).claimId, claim.claimId);
  assert.equal(forge.getPrClaim(prId).status, 'active');
  paused = false;
  pauseAtWrite = false;
  assert.equal((await dispatch('prs.merge', { prId })).result.merged, true);
  assert.equal(merges, 1);
});

test('prs.open requires verified branch custody or explicit fleet operator authorization', async t => {
  const state = createGatewayStateStore({ statePath: null });
  let posts = 0;
  let atWriteBoundary;
  const adapter = {
    async openPr(repo) {
      atWriteBoundary?.();
      getForgeRequestContext().beforeWrite?.();
      return { ...normalizePrId(repo, ++posts), state: 'open' };
    },
  };
  const forge = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
  forge.bindGatewayState(state);
  t.after(() => { forge.close(); state.close(); });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  const repoKey = 'github:github.com/example/app';
  const otherRepoKey = 'gitea:code.example.org/example/app';
  forge.upsertRepo({ repoKey });
  forge.upsertRepo({ repoKey: otherRepoKey });
  state.upsertSession({ sessionId: 'thread-1', machineId: 'example-node', owner: 'writer' });
  state.upsertSession({ sessionId: 'thread-2', machineId: 'example-node', owner: 'other' });
  const ownedClaim = seedPrBranch(state, repoKey, 'thread-1', 'owned');
  const movingClaim = seedPrBranch(state, repoKey, 'thread-1', 'moving');
  seedPrBranch(state, repoKey, 'thread-2', 'other');
  const dispatch = (op, params, actor = { principal: 'writer' }) => control.dispatch({ op, params }, actor);
  const open = (params, actor) => dispatch('prs.open', { repo: repoKey, title: 'Feature', ...params }, actor);
  const asserted = await dispatch('claims.upsert', {
    sessionId: 'thread-1', resourceKind: 'worktree', resourceId: 'workspace', repo: repoKey, branch: 'unverified',
    forgeBranch: { repoKey, branch: 'unverified' },
  });
  assert.equal(asserted.ok, true, asserted.message);
  const changed = await dispatch('claims.upsert', {
    claimId: ownedClaim.claimId, sessionId: 'thread-1',
    resourceKind: 'worktree', resourceId: ownedClaim.resourceId, repo: repoKey, branch: 'unverified',
  });
  assert.equal(changed.code, 'forbidden');
  for (const headRef of ['unclaimed', 'other', 'unverified']) {
    assert.equal((await open({ headRef, threadId: 'thread-1' })).code, 'forbidden');
  }
  assert.equal((await open({ repo: otherRepoKey, headRef: 'owned', threadId: 'thread-1' })).code, 'forbidden');
  assert.equal((await open({ headRef: 'unclaimed', operatorManagedBranch: true })).code, 'forbidden');
  assert.equal((await open({ headRef: 'unclaimed', operatorManagedBranch: true }, {
    principal: 'operator', roles: ['admin'], allowedMachines: ['example-node'],
  })).code, 'forbidden');
  const operator = { principal: 'operator', roles: ['admin'] };
  assert.equal((await open({ headRef: 'other', operatorManagedBranch: true }, operator)).code, 'forbidden');
  atWriteBoundary = () => state.transferClaim(movingClaim.claimId, { toSessionId: 'thread-2' });
  assert.equal((await open({ headRef: 'moving', threadId: 'thread-1' })).code, 'forbidden');
  atWriteBoundary = null;
  assert.equal(posts, 0);
  const owned = await open({ headRef: 'owned', threadId: 'thread-1' });
  assert.equal(owned.ok, true, owned.message);
  assert.equal(owned.result.claim.ownerId, 'thread-1');
  const manual = await open({ headRef: 'unclaimed', operatorManagedBranch: true }, operator);
  assert.equal(manual.ok, true, manual.message);
  assert.equal(posts, 2);
});

test('generic claim writes reserve Forge PR identities and support legacy claims', async t => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
  forge.bindGatewayState(state);
  t.after(() => { forge.close(); state.close(); });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  const sessionId = 'thread-1';
  const actor = { principal: 'writer' };
  const dispatch = (op, params) => control.dispatch({ op, params }, actor);
  state.upsertSession({ sessionId, machineId: 'example-node', owner: actor.principal });
  const { repoKey } = forge.upsertRepo({ repoKey: 'github:github.com/example/app' });
  seedPrBranch(state, repoKey, sessionId);
  const opened = await dispatch('prs.open', { repo: repoKey, title: 'Feature', headRef: 'feature', threadId: sessionId });
  assert.equal(opened.ok, true, opened.message);
  const { claim, pr } = opened.result;
  const { resourceId } = state.getClaim(claim.claimId);
  for (const params of [
    { resourceKind: 'pr', resourceId },
    { resourceKind: 'worktree', resourceId },
    { resourceKind: 'worktree', resourceId: 'workspace', metadata: { forgeManagedPr: true } },
    { claimId: claim.claimId, resourceKind: 'worktree', resourceId: 'workspace' },
  ]) {
    const denied = await dispatch('claims.upsert', { sessionId, ...params });
    assert.equal(denied.code, 'forbidden');
    assert.equal(denied.message, 'Manage Forge PR claims through prs.open or prs.update');
  }
  const release = await dispatch('claims.release', { claimId: claim.claimId, force: true });
  assert.equal(release.code, 'forbidden');
  assert.equal(release.message, 'Manage Forge PR claims through prs.open or prs.update');
  assert.deepEqual(forge.getPrClaim(pr.prId), claim);
  for (const [resourceKind, id] of [['pr', 'pr:example/app#123'], ['worktree', 'example-worktree']]) {
    const reply = await dispatch('claims.upsert', { sessionId, resourceKind, resourceId: id });
    assert.equal(reply.ok, true, reply.message);
    assert.equal(reply.result.resourceId, id);
    const released = await dispatch('claims.release', { claimId: reply.result.claimId, force: true });
    assert.equal(released.ok, true, released.message);
    assert.equal(released.result.status, 'released');
  }
  // Simulate older generic claim data, which did not reserve the Forge namespace.
  state.upsertSession({ sessionId: 'legacy-thread', machineId: 'example-node', owner: actor.principal });
  state.upsertClaim({
    sessionId: 'legacy-thread', resourceKind: 'pr', resourceId, repo: repoKey,
    metadata: { prId: pr.prId, forgeManagedPr: true },
  });
  assert.deepEqual(forge.getPrClaim(pr.prId), claim);
  assert.deepEqual(forge.listPrClaims({ threadId: 'legacy-thread' }), []);
  const closed = await dispatch('sessions.close', { sessionId, force: true, reason: 'Close the session but keep the PR open' });
  assert.equal(closed.ok, true, closed.message);
  assert.ok(closed.result.preservedThreadClaims.some(c => c.claimId === claim.claimId));
  assert.deepEqual(forge.getPrClaim(pr.prId), claim);

  const legacyState = createGatewayStateStore({ statePath: null });
  t.after(() => legacyState.close());
  for (const id of [sessionId, 'next-thread']) legacyState.upsertSession({ sessionId: id, machineId: 'example-node', owner: actor.principal });
  const oldForgeClaim = legacyState.upsertClaim({
    sessionId, resourceKind: 'pr', resourceId, repo: repoKey, metadata: { prId: pr.prId, ownerKind: 'thread' },
  });
  forge.bindGatewayState(legacyState);
  assert.equal(forge.getPrClaim(pr.prId)?.claimId, oldForgeClaim.claimId);
  const transferred = legacyState.transferClaim(oldForgeClaim.claimId, { toSessionId: 'next-thread' });
  assert.equal(forge.getPrClaim(pr.prId)?.claimId, transferred.claim.claimId);
});

test('repository policy updates require fleet-wide admin authority', async t => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:');
  t.after(() => { forge.close(); state.close(); });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  const repoKey = 'github:github.com/example/app';
  const update = (params, actor) => control.dispatch({ op: 'repos.upsert', params: { repoKey, ...params } }, actor);
  const admin = { principal: 'operator', roles: ['admin'] };
  const registered = await update({ visibility: 'private', prProfile: { mergePolicy: 'human-only' } }, admin);
  assert.equal(registered.ok, true, registered.message);

  const denied = await update(
    { visibility: 'public', prProfile: { mergePolicy: 'self-merge' } },
    { ...admin, allowedMachines: ['node-a'] },
  );
  assert.equal(denied.code, 'forbidden');
  assert.match(denied.message, /fleet-wide operator\/admin authority/u);
  assert.equal(forge.getRepo(repoKey).visibility, 'private');
  assert.equal(forge.getRepo(repoKey).prProfile.mergePolicy, 'human-only');
});

test('repository registration rejects an invalid account binding without exposing it over RPC', async () => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => forge });
  try {
    const userinfo = ['fixture-user', 'fixture-value'].join(':');
    const reply = await control.dispatch({
      op: 'repos.upsert',
      params: { repoKey: 'github:github.com/example/app', accountBinding: `https://${userinfo}@example.org/project` },
    }, { principal: 'writer', roles: ['admin'] });
    assert.equal(reply.ok, false);
    assert.match(reply.message, /expected a Vault binding identifier/u);
    assert.doesNotMatch(JSON.stringify(reply), /fixture-user|fixture-value|example\.org/u);
  } finally {
    forge.close();
    state.close();
  }
});

test('[os-boundary] default Agenda proposals reject without creating any work; validation errors keep their RPC codes', async () => {
  const tmp = makeTempDir('ap-ctrl-agenda-');
  const stateStore = createGatewayStateStore();
  const { hub, wsUrl } = await startFixtureHub(tmp, { stateStore, closeStateStore: true });
  const conn = createGatewayConnector({
    machineId: 'operator-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector: conn });
  try {
    await conn.start();
    const propose = (params) => ctrl.call('moderator.propose', {
      proposerId: 'mod-platform', kind: 'archive', threadId: 'thread-1', ...params,
    });
    await assert.rejects(propose({ kind: 'invented' }), { code: 'invalid-input' });
    await assert.rejects(propose({ expectedRevision: '1' }), { code: 'invalid-input' });
    await assert.rejects(propose({ proposerId: 'unknown-moderator' }), { code: 'forbidden' });
    for (const kind of ['archive', 'set-priority', 'reorder']) {
      await assert.rejects(propose({ kind, expectedRevision: 1 }), { code: 'unsupported-mutation' });
    }
    assert.deepEqual(hub.stateStore.listTasks(), []);
    assert.deepEqual(hub.moderatorCoordinator.listProposals(), []);
    await assert.rejects(ctrl.call('router.route', { eventType: 'invented' }), { code: 'invalid-input' });
    await assert.rejects(ctrl.call('router.route', { eventType: 'domain-routing' }), { code: 'not-found' });
  } finally {
    ctrl.close();
    await conn.close();
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Model-bound router RPC reserves Agenda spend and honors the provider circuit', async () => {
  const stateStore = createGatewayStateStore();
  const agendaScheduler = openAgendaScheduler(':memory:');
  const { hub, wsUrl } = await startFixtureHub(null, { stateStore, agendaScheduler, closeStateStore: true });
  const connector = createGatewayConnector({
    machineId: 'operator-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector });
  let calls = 0;
  let accountedDuringCall;
  try {
    await connector.start();
    await connector.registerProvider({
      service: 'ahp-host-control', role: 'provider', capabilities: ['ahp-host-control/1', 'ahp-host-decision/1'],
      onStream: makeJsonRpcProviderHandler(req => {
        assert.equal(req.op, 'decision.ask');
        accountedDuringCall = hub.agendaScheduler.getAccountedSpendUsd('fleet', 'global');
        calls += 1;
        if (calls === 2) return { ok: false, code: 'host-error', message: 'Provider response unknown' };
        return { ok: true, result: { domainShard: 'platform', confidence: 1 } };
      }),
    });
    const cap = hardLimitUsd => ctrl.call('agenda.budget.setCap', { scopeKind: 'fleet', hardLimitUsd });
    const health = healthy => ctrl.call('agenda.provider.reportHealth', { healthy });
    const route = eventType => ctrl.call('router.route', { eventType });
    const sweep = () => ctrl.call('moderator.sweep', {
      threads: [{ threadId: 'quiet', title: 'Quiet', mode: 'Discuss', updatedAt: '2000-01-01T00:00:00.000Z' }],
    });
    await cap(0);
    assert.equal((await route('budget-check')).deterministic, true);
    await assert.rejects(route('domain-routing'), { code: 'blocked-on-budget' });
    await cap(2);
    assert.match((await sweep()).deferredDiscuss[0].reason, /Budget cap exceeded/u);
    assert.equal(calls, 0, 'a background sweep cannot spend reserved operator headroom');
    await ctrl.call('agenda.quota.setPressure', { level: 'elevated' });
    assert.equal((await sweep()).deferredDiscuss[0].reason, 'quota-pressure:elevated');
    await ctrl.call('agenda.quota.setPressure', { level: 'normal' });
    await health(false);
    await assert.rejects(route('domain-routing'), { code: 'provider-circuit-open' });
    assert.equal(calls, 0);
    assert.equal(hub.agendaScheduler.getAccountedSpendUsd('fleet', 'global'), 0);
    await health(true);
    assert.equal((await route('domain-routing')).decision.domainShard, 'platform');
    assert.equal(accountedDuringCall, 1);
    await assert.rejects(route('domain-routing'), { code: 'host-error' });
    assert.equal(accountedDuringCall, 2);
    assert.equal(hub.agendaScheduler.getAccountedSpendUsd('fleet', 'global'), 2);
    await assert.rejects(route('domain-routing'), { code: 'blocked-on-budget' });
    assert.equal(calls, 2);
  } finally {
    ctrl.close();
    await connector.close();
    await hub.close();
    agendaScheduler.close();
  }
});

test('[os-boundary] Thread routing and Moderator sweeps charge stored Agenda lineage and routine scopes', async () => {
  const stateStore = createGatewayStateStore();
  const agendaScheduler = openAgendaScheduler(':memory:');
  agendaScheduler.admitAgendaItem({
    itemId: 'admitted', threadId: 'quiet', lineageId: 'research', routineId: 'daily',
  });
  const calls = [];
  const { hub, wsUrl } = await startFixtureHub(null, {
    stateStore, agendaScheduler, closeStateStore: true,
    askDecisionHostFn: ({ task }) => {
      calls.push(task);
      return task === 'knowledge-gate' ? { valuable: false } : { domainShard: 'platform', confidence: 1 };
    },
  });
  const connector = createGatewayConnector({
    machineId: 'operator-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector });
  try {
    await connector.start();
    const cap = (scopeKind, scopeId, hardLimitUsd) => ctrl.call('agenda.budget.setCap', { scopeKind, scopeId, hardLimitUsd });
    const route = params => ctrl.call('router.route', { eventType: 'domain-routing', ...params });
    const sweep = () => ctrl.call('moderator.sweep', {
      threads: [{ threadId: 'quiet', title: 'Quiet', mode: 'Discuss', updatedAt: '2000-01-01T00:00:00.000Z' }],
    });
    const spoofed = { lineageId: 'cheap', routineId: 'other-routine' };
    await cap('threadLineage', 'quiet', 0);
    await cap('threadLineage', 'research', 0);
    await assert.rejects(route({ threadId: 'quiet', payload: { threadId: 'different' } }), { code: 'invalid-input' });
    await assert.rejects(route({ threadId: 'quiet', ...spoofed }), { code: 'blocked-on-budget' });
    assert.match((await sweep()).deferredDiscuss[0].reason, /threadLineage:research/u);
    await cap('threadLineage', 'research', 2);
    await cap('routine', 'daily', 0);
    await assert.rejects(route({ payload: { threadId: 'quiet', ...spoofed } }), { code: 'blocked-on-budget' });
    assert.deepEqual(calls, []);
    await cap('routine', 'daily', 2);
    await route({ payload: { threadId: 'quiet', ...spoofed } });
    await sweep();
    assert.deepEqual(calls, ['domain-routing', 'knowledge-gate']);
    assert.equal(agendaScheduler.getAccountedSpendUsd('threadLineage', 'research'), 2);
    assert.equal(agendaScheduler.getAccountedSpendUsd('routine', 'daily'), 2);
    await cap('threadLineage', 'unadmitted', 0);
    await assert.rejects(route({ threadId: 'unadmitted' }), { code: 'blocked-on-budget' });
    assert.equal(agendaScheduler.getAccountedSpendUsd('threadLineage', 'gateway-router'), 0);
    await route();
    assert.equal(agendaScheduler.getAccountedSpendUsd('threadLineage', 'gateway-router'), 1);
  } finally {
    ctrl.close();
    await connector.close();
    await hub.close();
    agendaScheduler.close();
  }
});

test('Agenda RPC forwards a commit revision and preserves backend errors and retry conflicts', async () => {
  const store = createGatewayStateStore();
  const distiller = createKnowledgeDistiller({ workingWiki: { putPage() {} }, maxQueueSize: 1 });
  let item = { threadId: 'thread-1', revision: 3, priority: 10 };
  const coordinator = createModeratorCoordinator({
    commitProposalFn: ({ threadId, expectedRevision, payload }) => {
      if (threadId !== item.threadId) throw new StateStoreError('not-found', 'Thread not found');
      if (expectedRevision !== item.revision) {
        throw new StateStoreError('conflict', 'Stale Thread revision', { expectedRevision, actualRevision: item.revision });
      }
      item = { ...item, revision: item.revision + 1, priority: payload.priority };
      return item;
    },
  });
  const plane = createControlPlane({
    stateStore: store,
    getModeratorCoordinator: () => coordinator,
    getKnowledgeDistiller: () => distiller,
  });
  const actor = { principal: 'operator@example.com', roles: ['admin'] };
  const dispatch = (op, params) => plane.dispatch({ op, params }, actor);
  const params = {
    proposalId: 'proposal-1', proposerId: 'mod-platform', kind: 'set-priority',
    threadId: 'thread-1', expectedRevision: 3, payload: { priority: 85 },
  };
  try {
    assert.equal((await dispatch('moderator.propose', { ...params, threadId: 'missing-thread' })).code, 'not-found');
    const stale = await dispatch('moderator.propose', { ...params, expectedRevision: 2 });
    assert.equal(stale.code, 'conflict');
    assert.deepEqual(stale.detail, { expectedRevision: 2, actualRevision: 3 });
    assert.equal(item.priority, 10);
    assert.deepEqual(coordinator.listProposals(), []);
    const committed = await dispatch('moderator.propose', params);
    assert.deepEqual(committed.result.commitResult, { threadId: 'thread-1', revision: 4, priority: 85 });
    assert.equal((await dispatch('moderator.propose', params)).result.deduplicated, true);
    assert.equal((await dispatch('moderator.propose', { ...params, expectedRevision: 4 })).code, 'conflict');
    assert.equal((await dispatch('moderator.propose', { ...params, payload: { priority: 99 } })).code, 'conflict');
    assert.equal(item.priority, 85);

    const job = { sourceThreadId: 'thread-1', topicKey: 'routing', summary: 'Reusable context' };
    assert.equal((await dispatch('distiller.enqueue', { ...job, directExternalWrite: true })).code, 'anti-auto-memory-violation');
    assert.equal((await dispatch('distiller.enqueue', job)).ok, true);
    assert.equal((await dispatch('distiller.enqueue', { ...job, sourceThreadId: 'thread-2' })).code, 'queue-full');
  } finally {
    store.close();
  }
});

test('[os-boundary] an expired Gateway writer lease fences the Agenda commit backend', async () => {
  const tmp = makeTempDir('ap-agenda-lease-');
  let leaseClock = Date.now();
  const store = createGatewayStateStore({
    statePath: join(tmp, 'state.json'), lockTtlMs: 5_000, lockNowMs: () => leaseClock,
  });
  const commits = [];
  const coordinator = createModeratorCoordinator({ commitProposalFn: proposal => { commits.push(proposal.proposalId); } });
  const plane = createControlPlane({ stateStore: store, getModeratorCoordinator: () => coordinator });
  const propose = proposalId => plane.dispatch({
    op: 'moderator.propose',
    params: { proposalId, proposerId: 'mod-platform', kind: 'archive', threadId: 'thread-a', expectedRevision: 1 },
  }, { principal: 'operator@example.com', roles: ['admin'] });
  try {
    assert.equal((await propose('before-expiry')).ok, true);
    leaseClock += 6_000;
    assert.equal(store.standby, false);
    assert.equal((await propose('after-expiry')).code, 'concurrent-writer');
    assert.deepEqual(commits, ['before-expiry']);
  } finally {
    store.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] explicitly configured Working Wiki opens on demand and can recover without restarting Gateway', async () => {
  const tmp = makeTempDir('ap-wiki-recovery-');
  const workingWikiDir = join(tmp, 'working-wiki');
  writeFileSync(workingWikiDir, 'Not a directory', 'utf8');
  const stateStore = createGatewayStateStore();
  const wikiErrors = [];
  let hub;
  let conn;
  let ctrl;
  try {
    const fixture = await startFixtureHub(tmp, {
      stateStore, workingWikiDir, onStateError: (_err, ctx) => wikiErrors.push(ctx.subsystem),
    });
    hub = fixture.hub;
    conn = createGatewayConnector({
      machineId: 'operator-box', endpoints: [fixture.wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
    });
    ctrl = createGatewayControlClient({ connector: conn });
    await conn.start();
    assert.equal((await ctrl.call('router.route', { eventType: 'budget-check' })).deterministic, true);
    assert.deepEqual(wikiErrors, [], 'Startup must not open the configured Wiki');

    const params = { sourceThreadId: 'thread-a', topicKey: 'writer-recovery', summary: 'Preserve writer state.' };
    await assert.rejects(ctrl.call('distiller.enqueue', params), { code: 'not-found' });
    assert.deepEqual(wikiErrors, ['working-wiki']);
    assert.equal((await ctrl.call('router.route', { eventType: 'budget-check' })).deterministic, true);

    rmSync(workingWikiDir);
    const job = await ctrl.call('distiller.enqueue', params);
    assert.equal(job.summary, params.summary);
    assert.ok(existsSync(join(workingWikiDir, 'HEAD')));
  } finally {
    ctrl?.close();
    await conn?.close();
    await hub?.close();
    stateStore.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] default promotion publisher retains nominations across a Gateway restart', async () => {
  const tmp = makeTempDir('ap-ctrl-promotions-');
  const statePath = join(tmp, 'gateway-state.json');
  const workingWiki = { putPage: () => ({ commitOid: 'a'.repeat(40) }) };
  const { hub, wsUrl } = await startFixtureHub(tmp, { workingWiki });
  const conn = createGatewayConnector({
    machineId: 'operator-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector: conn });
  try {
    await conn.start();
    await ctrl.call('distiller.enqueue', {
      sourceThreadId: 'thread-1', topicKey: 'routing', summary: 'Reusable context', suggestExternalPromotion: true,
    });
    const { nominations: [nomination] } = await ctrl.call('distiller.processIdle');
    assert.equal(nomination.published, true);
    assert.equal(nomination.card.proposalAction, 'knowledge.promote');
    assert.equal(nomination.card.questions[0].recommendedDefault, 'keep-local');
    assert.deepEqual(await ctrl.call('distiller.listNominations'), [nomination.card]);
    ctrl.close();
    await conn.close();
    await hub.close();

    const restored = createGatewayStateStore({ statePath, readOnly: true });
    try {
      assert.deepEqual(restored.listPromotionNominations(), [nomination.card]);
    } finally {
      restored.close();
    }
  } finally {
    ctrl.close();
    await conn.close();
    if (!hub.stateStore.closed) await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Discuss archival persists the job before acknowledgement and a successor distills it', async () => {
  const tmp = makeTempDir('ap-sweep-');
  const statePath = join(tmp, 'gateway-state.json');
  const store = createGatewayStateStore({ statePath, flushMode: 'manual' });
  const successor = createGatewayStateStore({ statePath, standby: true });
  const pages = new Map();
  const summary = 'Preserve the checkout revision before restarting the writer.';
  const wiki = { putPage: (path, content) => { pages.set(path, content); return { commitOid: 'a'.repeat(40) }; } };
  const hub = createGatewayHub({
    verifyAuth: async () => null,
    stateStore: store,
    workingWiki: wiki,
    askDecisionHostFn: async () => ({ valuable: true }),
  });
  const thread = {
    threadId: 'thr-knowledge', mode: 'Discuss', conversationStatus: 'open',
    title: 'Writer restart', summary, updatedAt: '2020-01-01T00:00:00.000Z',
  };
  const runSweep = (archiveThreadFn) => createControlPlane({
    stateStore: store,
    getModeratorCoordinator: () => hub.moderatorCoordinator,
    getKnowledgeDistiller: () => hub.knowledgeDistiller,
    archiveSweepThreadFn: archiveThreadFn,
  }).dispatch({ op: 'moderator.sweep', params: { threads: [thread] } }, { principal: 'operator@example.com', roles: ['admin'] });
  try {
    let archived = false;
    const swept = await runSweep(() => {
      const snapshot = createGatewayStateStore({ statePath, readOnly: true });
      try {
        assert.equal(snapshot.peekDistillationJob().summary, summary);
        assert.equal(pages.size, 0);
        archived = true;
      } finally {
        snapshot.close();
      }
    });
    assert.equal(swept.ok, true, swept.message);
    assert.equal(archived, true);
    assert.deepEqual(swept.result.archivedDiscuss.map(item => item.threadId), [thread.threadId]);
    assert.equal((await hub.knowledgeDistiller.processIdleBatch({ quotaPressureLevel: 'critical' })).remainingQueue, 1);
    store.close();
    successor.promoteToWriter();
    const newHub = createGatewayHub({ verifyAuth: async () => null, stateStore: successor, workingWiki: wiki });
    try {
      const processed = await newHub.knowledgeDistiller.processIdleBatch();
      assert.equal(processed.remainingQueue, 0);
      assert.match(pages.get('topics/thr-knowledge.md'), /Preserve the checkout revision/u);
      const snapshot = createGatewayStateStore({ statePath, readOnly: true });
      try {
        assert.equal(snapshot.countDistillationJobs(), 0);
      } finally {
        snapshot.close();
      }
    } finally {
      await newHub.close();
    }
  } finally {
    await hub.close();
    store.close();
    successor.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] bundled AHP Host routes decisions through its Vault-authenticated SDK, not a session', async (t) => {
  const tmp = makeTempDir('ap-ctrl-host-decisions-');
  const stateStore = createGatewayStateStore();
  const { hub, wsUrl } = await startFixtureHub(tmp, { stateStore, closeStateStore: true });
  const conn = createGatewayConnector({
    machineId: 'host-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector: conn });
  const concurrentCtrl = createGatewayControlClient({ connector: conn });
  const calls = [];
  const decisionClients = [];
  let clientCount = 0;
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const refreshStarted = Promise.withResolvers();
  const resumeRefresh = Promise.withResolvers();
  const secondDecisionReceived = Promise.withResolvers();
  const refreshRequests = [];
  let refuseKnowledge = false;
  let duplicateOf = 'thread-b';
  let topicKey = 'writer-recovery';
  let host;
  try {
    await conn.start();
    await conn.registerProvider({
      service: 'vault', role: 'user', generation: 1,
      onStream: makeJsonRpcProviderHandler(req => {
        assert.equal(req.op, 'token');
        return { ok: true, token: 'test-copilot-token', expiresAt: new Date(now + 180_000).toISOString() };
      }),
    });
    const hostConnector = {
      ...conn,
      registerProvider(config) {
        if (config.service !== 'custom-host-control') return conn.registerProvider(config);
        return conn.registerProvider({ ...config, onStream: (stream, meta) => config.onStream({
          ...stream,
          onData: handler => stream.onData(chunk => {
            handler(chunk);
            if (chunk.toString().includes('concurrent decision during refresh')) {
              setImmediate(secondDecisionReceived.resolve);
            }
          }),
        }, meta) });
      },
    };
    host = await startProductionAhpHost({
      connector: hostConnector, hostId: 'host-1', machineId: 'host-box', controlService: 'custom-host-control',
      workspace: join(tmp, 'workspace'), baseDir: join(tmp, 'host-state'),
      loadSdkPackages: async () => ({
        RuntimeConnection: { forDefault: () => ({}) },
        CopilotClient: class {
          id = ++clientCount;
          constructor(config) { assert.equal(config.github.token, 'test-copilot-token'); }
          start() {}
          async stop() {
            if (this.id === 1) {
              refreshStarted.resolve();
              await resumeRefresh.promise;
            }
          }
          startAhpHost() { return { url: 'ws://127.0.0.1:1' }; }
          createSession() { assert.fail('Routing must not create a session'); }
          decisions = {
            ask: async (request) => {
              calls.push(request);
              decisionClients.push(this.id);
              return { answers: request.questions.map(({ name, options }) => {
                if (name === 'domainShard') return { name, kind: 'choice', value: 'platform', confidence: 0.95 };
                if (name === 'classification') return { name, kind: 'choice', value: options.some(o => o.value === 'duplicate') ? 'duplicate' : 'actionable', confidence: 0.95 };
                if (name === 'priorityBand') return { name, kind: 'choice', value: 'normal', confidence: 0.95 };
                if (name === 'duplicateOf') return { name, kind: 'choice', value: duplicateOf, confidence: 0.95 };
                if (name === 'topicKey') return { name, kind: 'choice', value: topicKey, confidence: 0.95 };
                if (refuseKnowledge) return { name, kind: 'refused' };
                return { name, kind: 'boolean', probability: name === 'valuable' ? 0.8 : 0.1 };
              }) };
            },
          };
        },
      }),
    });
    assert.equal(host.status, 'online');
    assert.equal((await ctrl.call('router.route', { eventType: 'budget-check' })).deterministic, true);
    assert.equal(calls.length, 0);
    const payload = { text: 'Storage topic' };
    const route = await ctrl.call('router.route', { eventType: 'domain-routing', payload });
    assert.equal(route.decision.domainShard, 'platform');
    assert.equal(route.decision.confidence, 0.95);
    assert.deepEqual(JSON.parse(calls[0].context.text), payload);
    const topics = { ...payload, topicKey: 'storage-issue', candidateTopicKeys: ['writer-recovery', '../bad'] };
    const gate = await ctrl.call('router.route', { eventType: 'knowledge-gate', payload: topics });
    assert.equal(gate.decision.valuable, true);
    assert.equal(gate.decision.suggestExternalPromotion, false);
    assert.equal(gate.decision.topicKey, 'writer-recovery');
    assert.deepEqual(calls.at(-1).questions.find(q => q.name === 'topicKey').options.map(o => o.value),
      ['writer-recovery', 'storage-issue']);
    topicKey = '../bad';
    await assert.rejects(ctrl.call('router.route', { eventType: 'knowledge-gate', payload: topics }), { code: 'invalid-router-output' });
    refuseKnowledge = true;
    await assert.rejects(ctrl.call('router.route', { eventType: 'knowledge-gate', payload: topics }), { code: 'invalid-router-output' });
    const triage = input => ctrl.call('router.route', { eventType: 'triage-overlap', payload: input });
    const candidates = { threadId: 'thread-self', candidateThreadIds: ['thread-a', 'thread-b', 'thread-a', 'thread-self', 'bad id'] };
    assert.equal((await triage(candidates)).decision.duplicateOf, 'thread-b');
    assert.deepEqual(calls.at(-1).questions.find(q => q.name === 'duplicateOf').options.map(o => o.value),
      ['thread-a', 'thread-b', '__none__']);
    duplicateOf = 'thread-other';
    await assert.rejects(triage(candidates), { code: 'invalid-router-output' });
    assert.deepEqual((await triage(payload)).decision, { classification: 'actionable', priorityBand: 'normal', duplicateOf: null });
    const priorCalls = calls.length;
    now += 61_000;
    const startDecision = (control, text) => control.call('router.route', { eventType: 'domain-routing', payload: { text } });
    const first = startDecision(ctrl, 'trigger credential refresh');
    refreshRequests.push(first);
    await Promise.race([refreshStarted.promise, first.then(() => assert.fail('Expected a credential refresh'))]);
    const second = startDecision(concurrentCtrl, 'concurrent decision during refresh');
    refreshRequests.push(second);
    await Promise.race([secondDecisionReceived.promise, second.then(() => assert.fail('Decision finished before refresh'))]);
    assert.equal(calls.length, priorCalls, 'Requests must not use the retiring client');
    resumeRefresh.resolve();
    await Promise.all(refreshRequests);
    assert.deepEqual(decisionClients.slice(priorCalls), [2, 2]);
  } finally {
    resumeRefresh.resolve();
    await Promise.allSettled(refreshRequests);
    await host?.dispose();
    concurrentCtrl.close();
    ctrl.close();
    await conn.close();
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] writer-only recurring sweeps defer inference under pressure and persist Plan sweep cards', async (t) => {
  const start = Date.parse('2026-01-20T00:00:00.000Z');
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: start });
  const tmp = makeTempDir('ap-plan-sweep-');
  const statePath = join(tmp, 'state.json');
  const store = createGatewayStateStore({ statePath, standby: true, flushMode: 'manual' });
  const threads = [
    { threadId: 'quiet-discuss', title: 'Discuss', mode: 'Discuss', updatedAt: '2026-01-01T00:00:00.000Z' },
    { threadId: 'quiet-plan', title: 'Plan', mode: 'Plan', executionRevision: 2, updatedAt: '2026-01-01T00:00:00.000Z' },
  ];
  const locks = [];
  const archived = [];
  const errors = [];
  let pressure = 'critical';
  let modelCalls = 0;
  store.listThreads = () => new Promise(resolve => locks.push(() => resolve(threads)));
  store.archiveDiscussThread = ({ threadId }) => { archived.push(threadId); };
  const hub = createGatewayHub({
    stateStore: store, verifyAuth: async () => null, heartbeatTimeoutMs: 15_000, moderatorSweepIntervalMs: 10_000,
    askDecisionHostFn: async () => { modelCalls += 1; return { valuable: false }; },
    getQuotaPressureLevel: () => pressure,
    onStateError: err => { errors.push(err); },
  });
  const tick = async ms => {
    t.mock.timers.tick(ms);
    await new Promise(resolve => setImmediate(resolve));
  };
  try {
    await tick(5_000);
    assert.equal(locks.length, 0);
    store.promoteToWriter();
    await tick(5_000);
    assert.equal(locks.length, 1);
    await tick(10_000);
    assert.equal(locks.length, 1);
    locks.shift()();
    await tick(0);
    assert.deepEqual(archived, []);
    assert.equal(modelCalls, 0);
    const readCard = () => {
      const snapshot = createGatewayStateStore({ statePath, readOnly: true });
      try { return snapshot.getPlanSweepCard(); }
      finally { snapshot.close(); }
    };
    const card = readCard();
    assert.deepEqual(card.targetRevisions, { 'quiet-plan': 2 });
    assert.equal(card.questions[0].id, 'quiet-plan');
    const plane = createControlPlane({ stateStore: store });
    const read = await plane.dispatch({ op: 'moderator.getPlanSweepCard' }, { principal: 'operator@example.com', roles: ['admin'] });
    assert.deepEqual(read.result, card);

    pressure = 'normal';
    await tick(5_000);
    assert.equal(locks.length, 1);
    locks.shift()();
    await tick(0);
    assert.equal(modelCalls, 1);
    assert.deepEqual(archived, ['quiet-discuss']);
    assert.deepEqual(readCard(), card, 'An unchanged sweep must not replace the card');

    threads[1].executionRevision = 3;
    await tick(10_000);
    assert.equal(locks.length, 1);
    locks.shift()();
    await tick(0);
    assert.equal(readCard().proposalRevision, card.proposalRevision + 1);
    assert.deepEqual(readCard().targetRevisions, { 'quiet-plan': 3 });
    assert.deepEqual(errors, []);
  } finally {
    await hub.close();
    store.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] replacing a Plan sweep card preserves fields written by a newer release', () => {
  const tmp = makeTempDir('ap-plan-card-');
  const statePath = join(tmp, 'state.json');
  const base = { kind: 'standalone', proposalAction: 'plan-sweep.apply', title: 'Plan sweep' };
  let store;
  try {
    store = createGatewayStateStore({ statePath });
    const previous = store.publishPlanSweepCard({ ...base, targetRevisions: { 'thread-a': 1, 'thread-b': 2 } });
    store.close();
    const doc = JSON.parse(readFileSync(statePath, 'utf8'));
    const newerReleaseField = { presentation: 'compact' };
    doc.latestPlanSweepCard.newerReleaseField = newerReleaseField;
    writeFileSync(statePath, JSON.stringify(doc), 'utf8');

    store = createGatewayStateStore({ statePath });
    const updated = store.publishPlanSweepCard({ ...base, targetRevisions: { 'thread-a': 3 } });
    store.close();
    store = createGatewayStateStore({ statePath, readOnly: true });
    const saved = store.getPlanSweepCard();
    assert.deepEqual(saved, updated);
    assert.deepEqual(saved.newerReleaseField, newerReleaseField);
    assert.deepEqual(saved.targetRevisions, { 'thread-a': 3 });
    assert.equal(saved.proposalRevision, previous.proposalRevision + 1);
  } finally {
    store?.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('manual Moderator sweep defers knowledge checks under pressure but reports stalled Autopilot', async () => {
  const store = createGatewayStateStore();
  const events = [];
  const threads = [
    { threadId: 'quiet-discuss', mode: 'Discuss', updatedAt: '2026-01-01T00:00:00.000Z' },
    { threadId: 'stalled-run', mode: 'Autopilot', executionStatus: 'running', updatedAt: '2026-01-01T00:00:00.000Z' },
  ];
  let modelCalls = 0;
  const coordinator = createModeratorCoordinator({
    router: { async routeEvent() { modelCalls += 1; return { decision: { valuable: false } }; } },
    commitProposalFn: () => assert.fail('Sweep must not commit a proposal'),
    nowMs: () => Date.parse('2026-01-20T00:00:00.000Z'),
  });
  try {
    for (const pressure of ['elevated', 'critical']) {
      const plane = createControlPlane({
        stateStore: store,
        getModeratorCoordinator: () => coordinator,
        getQuotaPressureLevel: async () => pressure,
        onEvent: event => events.push(event),
      });
      const response = await plane.dispatch({ op: 'moderator.sweep', params: { threads, quotaPressureLevel: 'normal' } },
        { principal: 'operator@example.com', roles: ['admin'] });
      assert.equal(response.ok, true, response.message);
      assert.deepEqual(response.result.deferredDiscuss, [{ threadId: 'quiet-discuss', reason: `quota-pressure:${pressure}` }]);
      assert.equal(response.result.stalledAutopilot[0].threadId, 'stalled-run');
    }
    assert.equal(modelCalls, 0);
    assert.deepEqual(events.map(event => [event.type, event.threadId]), [
      ['moderator.thread-stalled', 'stalled-run'], ['moderator.thread-stalled', 'stalled-run'],
    ]);
  } finally {
    store.close();
  }
});

test('distiller.processIdle RPC cannot override Gateway quota pressure', async () => {
  const stateStore = createGatewayStateStore();
  const agendaScheduler = openAgendaScheduler(':memory:');
  let pressure = 'critical';
  let writes = 0;
  const { hub, wsUrl } = await startFixtureHub(null, {
    statePath: null, stateStore, closeStateStore: true,
    agendaScheduler,
    getQuotaPressureLevel: () => pressure,
    workingWiki: { putPage() { writes += 1; return { commitOid: 'oid-1' }; } },
  });
  const conn = createGatewayConnector({
    machineId: 'operator-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector: conn });
  try {
    await conn.start();
    await ctrl.call('distiller.enqueue', { sourceThreadId: 'thread-a', topicKey: 'writer-recovery', summary: 'Preserve the writer state.' });
    for (const params of [{}, { quotaPressureLevel: 'normal' }]) {
      const result = await ctrl.call('distiller.processIdle', params);
      assert.equal(result.reason, 'quota-pressure:critical');
      assert.equal(result.remainingQueue, 1);
    }
    assert.equal(writes, 0);
    await ctrl.call('agenda.quota.setPressure', { level: 'elevated' });
    assert.equal((await ctrl.call('distiller.processIdle')).reason, 'quota-pressure:critical');
    pressure = 'normal';
    assert.equal((await ctrl.call('distiller.processIdle')).reason, 'quota-pressure:elevated');
    await ctrl.call('agenda.quota.setPressure', { level: 'normal' });
    assert.equal((await ctrl.call('distiller.processIdle')).remainingQueue, 0);
    assert.equal(writes, 1);
  } finally {
    ctrl.close();
    await conn.close();
    await hub.close();
    agendaScheduler.close();
  }
});

test('[os-boundary] recovery pauses automatic distillation and sweeps but permits operator-directed work', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: Date.parse('2026-01-20T00:00:00Z') });
  const tmp = makeTempDir('ap-recovery-maintenance-');
  const statePath = join(tmp, 'state.json');
  const recoveryStatePath = join(tmp, 'recovery-state.json');
  const marker = join(tmp, '.resume-transition.json');
  const recovery = paused => writeFileSync(recoveryStatePath, JSON.stringify({ unattendedAutonomyPaused: paused }));
  recovery(true);
  let writes = 0;
  let sweeps = 0;
  const { hub, wsUrl } = await startFixtureHub(null, {
    statePath, recoveryStatePath, heartbeatTimeoutMs: 15_000,
    listSweepThreadsFn: async () => { sweeps++; return []; },
    askDecisionHostFn: async () => assert.fail('No inference expected'),
    workingWiki: { putPage() { writes++; return { commitOid: 'oid-1' }; } },
  });
  const conn = createGatewayConnector({
    machineId: 'operator-box', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const ctrl = createGatewayControlClient({ connector: conn });
  const tick = async () => {
    t.mock.timers.tick(5_000);
    await new Promise(resolve => setImmediate(resolve));
  };
  try {
    await conn.start();
    await ctrl.call('distiller.enqueue', { sourceThreadId: 'first', topicKey: 'first', summary: 'Repair this topic.' });
    await tick();
    assert.deepEqual([writes, sweeps], [0, 0]);
    await ctrl.call('distiller.processIdle', { maxJobs: 1 });
    assert.equal(writes, 1);
    await ctrl.call('distiller.enqueue', { sourceThreadId: 'second', topicKey: 'second', summary: 'A queued brief.' });
    recovery(false);
    writeFileSync(marker, '{}');
    await tick();
    assert.deepEqual([writes, sweeps], [1, 0]);
    rmSync(marker);
    await tick();
    assert.deepEqual([writes, sweeps], [2, 1]);
  } finally {
    ctrl.close();
    await conn.close();
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] coalescing a persisted distillation job preserves newer fields', () => {
  const tmp = makeTempDir('ap-dist-job-');
  const statePath = join(tmp, 'state.json');
  const job = { sourceThreadId: 'thread-a', topicKey: 'writer-recovery', summary: 'Initial summary' };
  const workingWiki = { putPage() { assert.fail('Coalescing must not write to the Wiki'); } };
  let store;
  try {
    store = createGatewayStateStore({ statePath });
    const original = createKnowledgeDistiller({ workingWiki, jobStore: store }).enqueueDistillation(job);
    store.close();
    const snapshot = JSON.parse(readFileSync(statePath, 'utf8'));
    const [record] = Object.values(snapshot.distillationJobs);
    record.newerReleaseHint = { pinned: true };
    writeFileSync(statePath, JSON.stringify(snapshot), 'utf8');
    store = createGatewayStateStore({ statePath });
    const replacement = createKnowledgeDistiller({ workingWiki, jobStore: store }).enqueueDistillation({ ...job, summary: 'Updated summary' });
    assert.notEqual(original.jobId, replacement.jobId);
    assert.equal(store.countDistillationJobs(), 1);
    store.close();
    store = createGatewayStateStore({ statePath, readOnly: true });
    const saved = store.peekDistillationJob();
    assert.deepEqual(saved.newerReleaseHint, { pinned: true });
    assert.equal(saved.jobId, replacement.jobId);
    assert.equal(saved.summary, 'Updated summary');
  } finally {
    store?.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Service-API-First gateway-control/1: Observatory, authorization, zero-inference & prefix invariants', async () => {
  const tmp = makeTempDir('ap-ctrl-obs-');
  const { hub, wsUrl } = await startFixtureHub(tmp);
  const hostConn = createGatewayConnector({
    machineId: 'win-host-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const venueConn = createGatewayConnector({
    machineId: 'linux-venue-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const opConn = createGatewayConnector({
    machineId: 'workstation-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const roConn = createGatewayConnector({
    machineId: 'viewer-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-ro' },
  });

  try {
    await Promise.all([hostConn.start(), venueConn.start(), opConn.start(), roConn.start()]);

    await hostConn.registerProvider({
      service: 'ahp-host',
      role: 'provider',
      generation: 2,
      capabilities: ['ahp/1.0'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'ping') return { ok: true, ahpVersion: '1.0.0' };
        if (req.op === 'session.create') return { ok: true, sessionId: req.sessionId || 'host-sess-obs', sessionUri: `ahp-session:/${req.sessionId || 'host-sess-obs'}` };
        return { ok: false, message: `Unsupported op: ${req.op}` };
      }),
    });
    await venueConn.registerProvider({
      service: 'venue',
      role: 'provider',
      generation: 1,
      capabilities: ['tools-only'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'status') return { ok: true, venueModelRequests: 0, tools: ['linux_wt_view'] };
        if (req.op === 'venue.attach' || req.op === 'venue.detach') return { ok: true };
        return { ok: false, message: `Unsupported op: ${req.op}` };
      }),
    });
    await opConn.registerProvider({
      service: 'vault',
      role: 'user',
      generation: 1,
      capabilities: ['token'],
      onStream: makeJsonRpcProviderHandler(req => (req.op === 'status' ? { ok: true, standby: false } : { ok: false })),
    });

    const stateClient = createGatewayStateClient({ connector: venueConn });
    await stateClient.call('assets.upsert', {
      machineId: 'linux-venue-1',
      kind: 'repo',
      path: '/work/repos/demo-app',
      repo: 'org/demo-app',
      branch: 'main',
    });
    await stateClient.call('assets.upsert', {
      machineId: 'linux-venue-1',
      kind: 'worktree',
      path: '/work/wt/demo-app-feat',
      repo: 'org/demo-app',
      branch: 'feat/control-plane',
    });
    stateClient.close();

    const ctrl = createGatewayControlClient({ connector: opConn });
    const roCtrl = createGatewayControlClient({ connector: roConn });

    // Read-only principal can observe but cannot mutate
    const roSnap = await roCtrl.observatory();
    assert.equal(roSnap.protocol, 'gateway-control/1');
    await assert.rejects(
      () => roCtrl.call('hosts.upsert', { hostId: 'host-denied', machineId: 'win-host-1' }),
      err => err.code === 'forbidden',
    );

    const host = await ctrl.call('hosts.upsert', {
      hostId: 'host-win-1',
      machineId: 'win-host-1',
      computeId: 'compute-win-1',
      service: 'ahp-host',
      role: 'provider',
      harnessMode: 'ro-slot',
      stateVolume: 'ahp-host-state-ext4',
      workspace: '/work/host',
    });
    assert.equal(host.harnessMode, 'ro-slot');

    await ctrl.call('venueSources.upsert', {
      sourceId: 'src-linux-wt',
      machineId: 'linux-venue-1',
      kind: 'worktree-root',
      path: '/work/wt',
      repo: 'org/demo-app',
      defaultPrefix: 'linux_wt',
      platform: 'linux',
    });
    const v1 = await ctrl.call('venues.upsert', {
      venueId: 'venue-linux-1',
      sourceId: 'src-linux-wt',
      machineId: 'linux-venue-1',
      kind: 'dynamic',
      prefix: 'linux_wt',
      platform: 'linux',
      workspace: '/work/wt/demo-app-feat',
      tools: ['linux_wt_view', 'linux_wt_bash', 'linux_wt_grep'],
      venueModelRequests: 0,
    });
    assert.equal(v1.state, 'available');

    // Enforce zero-inference Venue invariant and reserved-core prefix rejection
    await assert.rejects(
      () => ctrl.call('venues.upsert', { venueId: 'bad-inf', machineId: 'linux-venue-1', prefix: 'ok_pref', venueModelRequests: 1 }),
      err => err.code === 'policy-violation',
    );
    await assert.rejects(
      () => ctrl.call('venues.upsert', { venueId: 'bad-pref', machineId: 'linux-venue-1', prefix: 'bash' }),
      err => err.code === 'invalid-input',
    );

    // Multi-hop connection validation actively probes Vault, Host, and Venue streams end-to-end
    const valOk = await ctrl.validateConnections({
      hostId: 'host-win-1',
      venueId: 'venue-linux-1',
      requireVault: true,
    });
    assert.equal(valOk.ok, true);
    assert.ok(valOk.checks.some(c => c.hop === 'vault-provider' && c.ok));
    assert.ok(valOk.checks.some(c => c.hop === 'host:host-win-1' && c.ok));
    assert.ok(valOk.checks.some(c => c.hop === 'venue:venue-linux-1' && c.ok));

    const snap = await ctrl.observatory();
    assert.equal(snap.hosts.length, 1);
    assert.equal(snap.hosts[0].liveProvider, true);
    assert.equal(snap.venues.length, 1);
    assert.equal(snap.venueSources.length, 1);
    assert.equal(snap.repos.length, 1);
    assert.equal(snap.worktrees.length, 1);

    ctrl.close();
    roCtrl.close();
  } finally {
    await Promise.all([hostConn.close(), venueConn.close(), opConn.close(), roConn.close()]);
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Service-API-First gateway-control/1: atomic idempotent session instantiation, 1-to-N attachments, lease exclusivity, and idempotent detach', async () => {
  const tmp = makeTempDir('ap-ctrl-life-');
  const { hub, wsUrl } = await startFixtureHub(tmp);
  const hostConn = createGatewayConnector({
    machineId: 'win-host-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const opConn = createGatewayConnector({
    machineId: 'workstation-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });

  try {
    await Promise.all([hostConn.start(), opConn.start()]);
    let hostSeq = 0;
    await hostConn.registerProvider({
      service: 'ahp-host',
      role: 'provider',
      generation: 1,
      capabilities: ['ahp/1.0'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'session.create') {
          hostSeq += 1;
          const sid = req.sessionId || `host-ack-sess-${hostSeq}`;
          return { ok: true, sessionId: sid, sessionUri: `ahp-session:/${sid}` };
        }
        return { ok: true };
      }),
    });

    const ctrl = createGatewayControlClient({ connector: opConn });
    await ctrl.call('hosts.upsert', { hostId: 'host-win-1', machineId: 'win-host-1', service: 'ahp-host', role: 'provider' });
    await ctrl.call('venues.upsert', { venueId: 'venue-linux-1', machineId: 'win-host-1', kind: 'dynamic', prefix: 'linux_wt', platform: 'linux', tools: ['linux_wt_view'] });
    await ctrl.call('venues.upsert', { venueId: 'venue-win-2', machineId: 'workstation-1', kind: 'static', prefix: 'win_home', platform: 'win32', tools: ['win_home_view'] });

    // Atomic instantiation pre-validation: missing venue fails BEFORE creating a dangling session!
    await assert.rejects(
      () => ctrl.instantiateSession({ hostId: 'host-win-1', venueIds: ['venue-missing-999'], idempotencyKey: 'idem-atomic-fail' }),
      err => err.code === 'not-found',
    );
    assert.equal((await ctrl.call('sessions.list', {})).length, 0);

    // Idempotent session instantiation with initial Venue attached (pending until runtime confirmation)
    const inst1 = await ctrl.instantiateSession({
      hostId: 'host-win-1',
      title: 'Control Plane Integration',
      model: 'auto',
      venueIds: ['venue-linux-1'],
      idempotencyKey: 'idem-sess-1',
    });
    assert.equal(inst1.deduplicated, false);
    assert.equal(inst1.hostAcknowledged, true);
    assert.equal(inst1.attachments.length, 1);
    assert.equal(inst1.attachments[0].status, 'pending');

    const inst2 = await ctrl.instantiateSession({
      hostId: 'host-win-1',
      title: 'Control Plane Integration',
      venueIds: ['venue-linux-1'],
      idempotencyKey: 'idem-sess-1',
    });
    assert.equal(inst2.deduplicated, true);
    assert.equal(inst2.session.sessionId, inst1.session.sessionId);

    // Prefix collision rejected
    await assert.rejects(
      () => ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2', prefix: 'linux_wt' }),
      err => err.code === 'conflict',
    );

    // 1-to-N attach starts pending when no live Venue runtime is registered, rejects mismatched idempotencyKey reuse,
    // and confirms to `attached` ONLY after a live Venue provider acknowledges `venue.attach`!
    const att2 = await ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2', idempotencyKey: 'idem-att-2' });
    assert.equal(att2.status, 'pending');
    await assert.rejects(
      () => ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-linux-1', idempotencyKey: 'idem-att-2' }),
      err => err.code === 'conflict',
    );
    await opConn.registerProvider({
      service: 'venue',
      role: 'provider',
      generation: 1,
      capabilities: ['tools-only'],
      onStream: makeJsonRpcProviderHandler(req => (req.op === 'venue.attach' || req.op === 'venue.detach' ? { ok: true } : { ok: false })),
    });
    const att2Confirmed = await ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2' });
    assert.equal(att2Confirmed.status, 'attached');

    // Lease exclusivity: venues.transition refuses clearing to available while attached
    await assert.rejects(
      () => ctrl.call('venues.transition', { venueId: 'venue-win-2', state: 'available' }),
      err => err.code === 'conflict',
    );

    // Detach releases venue lease back to available, and repeated detach is idempotent
    const det = await ctrl.detachVenue({ attachmentId: att2.attachmentId, reason: 'done' });
    assert.equal(det.status, 'detached');
    const detAgain = await ctrl.detachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2' });
    assert.equal(detAgain.status, 'detached');
    assert.equal(detAgain.attachmentId, att2.attachmentId);
    const v2After = (await ctrl.call('venues.list', {})).find(v => v.venueId === 'venue-win-2');
    assert.equal(v2After.state, 'available');
    assert.equal(v2After.leaseActive, false);

    ctrl.close();
  } finally {
    await Promise.all([hostConn.close(), opConn.close()]);
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Gateway-served HTTP API, SSE events, /ui/ HTML, localhost reverse proxy security, and schema-derived MCP toolset', async () => {
  const tmp = makeTempDir('ap-ui-mcp-');
  const { hub, wsUrl } = await startFixtureHub(tmp);
  const opConn = createGatewayConnector({
    machineId: 'ws-local',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  let uiProxy = null;

  try {
    await opConn.start();

    // 1) Direct Gateway HTTP endpoints enforce auth & serve /ui/
    const httpBase = wsUrl.replace(/^ws/u, 'http').replace(/\/gw$/u, '');
    const unauthRes = await fetch(`${httpBase}/api/v1/observatory`);
    assert.equal(unauthRes.status, 401);

    const uiRes = await fetch(`${httpBase}/ui/`);
    assert.equal(uiRes.status, 200);
    const uiHtml = await uiRes.text();
    assert.match(uiHtml, /Aperture Fleet Observatory/u);
    assert.match(uiHtml, /history\.replaceState/u);

    const authObsRes = await fetch(`${httpBase}/api/v1/observatory`, {
      headers: { Authorization: 'Bearer tok-op' },
    });
    assert.equal(authObsRes.status, 200);
    const authObs = await authObsRes.json();
    assert.equal(authObs.ok, true);
    assert.equal(authObs.result.protocol, 'gateway-control/1');

    // Read-only HTTP token blocked on mutating /api/v1/rpc (consistent authorization across transports!)
    const roHttpMut = await fetch(`${httpBase}/api/v1/rpc`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-ro', 'Content-Type': 'application/json' },
      body: JSON.stringify({ op: 'hosts.upsert', params: { hostId: 'h-ro', machineId: 'ws-local' } }),
    });
    assert.equal(roHttpMut.status, 403);

    // 2) Localhost reverse proxy enforces per-launch token, Host/Origin, and CSRF headers, and embeds
    // the launch token in same-origin localhost /ui HTML (frame-ancestors 'none') so refresh/direct visits never prompt.
    uiProxy = await startLocalUiProxy({ connector: opConn, port: 0 });
    assert.ok(uiProxy.launchUrl.includes(`#token=${uiProxy.launchToken}`));
    const localUiRes = await fetch(`${uiProxy.baseUrl}/ui`);
    assert.equal(localUiRes.status, 200);
    assert.match(localUiRes.headers.get('content-security-policy') || '', /frame-ancestors 'none'/u);
    assert.ok((await localUiRes.text()).includes(uiProxy.launchToken));

    // Missing CSRF rejected
    const noCsrf = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aperture-Launch-Token': uiProxy.launchToken },
      body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
    });
    assert.equal(noCsrf.status, 403);

    // Missing/bad per-launch token rejected
    const badTok = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aperture-CSRF': '1', 'X-Aperture-Launch-Token': 'wrong' },
      body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
    });
    assert.equal(badTok.status, 401);

    // Cross-origin request rejected even with valid token
    const badOrigin = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aperture-CSRF': '1',
        'X-Aperture-Launch-Token': uiProxy.launchToken,
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
    });
    assert.equal(badOrigin.status, 403);

    // Authorized localhost proxy request succeeds
    const okProxy = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aperture-CSRF': '1',
        'X-Aperture-Launch-Token': uiProxy.launchToken,
        Origin: uiProxy.baseUrl,
      },
      body: JSON.stringify({ op: 'hosts.upsert', params: { hostId: 'host-via-proxy', machineId: 'ws-local', harnessMode: 'checkout-free' } }),
    });
    assert.equal(okProxy.status, 200);
    const okProxyBody = await okProxy.json();
    assert.equal(okProxyBody.result.hostId, 'host-via-proxy');

    // 3) Schema-derived MCP server exposes the public MCP operations and calls Gateway identically
    const tools = listControlMcpTools();
    assert.equal(tools.length, CONTROL_OPERATIONS.filter(op => op.mcpName).length);
    const ctrlClient = createGatewayControlClient({ connector: opConn });
    const mcp = createControlMcpHandler({ controlClient: ctrlClient });

    const initReply = await mcp({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(initReply.result.serverInfo.name, 'aperture-gateway-control');

    const listReply = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    assert.deepEqual(listReply.result.tools, tools);

    const callReply = await mcp({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'aperture_observatory_snapshot', arguments: {} },
    });
    assert.equal(callReply.result.isError, undefined);
    assert.equal(callReply.result.structuredContent.hosts[0].hostId, 'host-via-proxy');

    // MCP list tool wraps array result in an object for structuredContent compliance!
    const listHostsReply = await mcp({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'aperture_hosts_list', arguments: {} },
    });
    assert.equal(Array.isArray(listHostsReply.result.structuredContent), false);
    assert.equal(Array.isArray(listHostsReply.result.structuredContent.items), true);
    assert.equal(listHostsReply.result.structuredContent.items[0].hostId, 'host-via-proxy');

    // MCP ping notification (absent id) must produce null (no unsolicited JSON-RPC reply)
    const pingNotif = await mcp({ jsonrpc: '2.0', method: 'ping' });
    assert.equal(pingNotif, null);

    // Keep SSE stream OPEN across hub.close() to prove active SSE subscribers never stall Hub shutdown!
    const sseAbort = new AbortController();
    let closedHub = false;
    try {
      const sseRes = await fetch(`${httpBase}/api/v1/events`, {
        headers: { Authorization: 'Bearer tok-op' },
        signal: sseAbort.signal,
      });
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body.getReader();
      const firstChunk = await reader.read();
      assert.match(new TextDecoder().decode(firstChunk.value), /event: connected/u);
      ctrlClient.close();
      if (uiProxy) { await uiProxy.close(); uiProxy = null; }
      await opConn.close();
      await Promise.race([
        hub.close(),
        new Promise((_, rej) => setTimeout(() => rej(new Error('hub.close() stalled with active SSE subscriber')), 3000)),
      ]);
      closedHub = true;
    } finally {
      sseAbort.abort();
      if (!closedHub) await hub.close();
    }
  } finally {
    if (uiProxy) await uiProxy.close();
    await opConn.close().catch(() => {});
    await hub.close().catch(() => {});
    rmSync(tmp, { recursive: true, force: true });
  }
});

function initTempGitRepo(dir, fileName, content) {
  mkdirSync(dir, { recursive: true });
  const runGit = args => {
    const res = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8', windowsHide: true });
    assert.equal(res.status, 0, `git ${args.join(' ')} failed: ${res.stderr || res.stdout}`);
  };
  runGit(['init', '-q', '--template=']);
  writeFileSync(join(dir, fileName), content, 'utf8');
  runGit(['add', fileName]);
  runGit(['-c', 'user.email=test@example.com', '-c', 'user.name=Aperture Test', 'commit', '-q', '-m', 'Initial commit']);
}

test('[os-boundary] venues.provision + createWorktreeAllocator: creates real multi-repo Git worktrees and attaches Host-routed zero-inference Venues', async () => {
  const tmp = makeTempDir('ap-ctrl-prov-');
  const repoAlpha = join(tmp, 'anchors', 'repo-alpha');
  const worktreesRoot = join(tmp, 'worktrees');
  initTempGitRepo(repoAlpha, 'README.md', '# Repo Alpha\n');
  const repoBeta = join(tmp, 'anchors', 'repo-beta');
  cpSync(repoAlpha, repoBeta, { recursive: true });
  const hooksDir = join(repoAlpha, '.git', 'hooks');
  mkdirSync(hooksDir);
  writeFileSync(join(hooksDir, 'post-checkout'), '#!/bin/sh\nprintf ran > hook-ran.txt\n', { mode: 0o755 });

  const { hub, wsUrl } = await startFixtureHub(null, { stateStore: createGatewayStateStore({ statePath: null }), closeStateStore: true });
  const hostConn = createGatewayConnector({
    machineId: 'ahp-host-box',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const allocConn = createGatewayConnector({
    machineId: 'workstation-alloc',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const roConn = createGatewayConnector({
    machineId: 'viewer-alloc',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-ro' },
  });

  const attachPayloads = [];
  let allocator = null;

  try {
    await Promise.all([hostConn.start(), allocConn.start(), roConn.start()]);

    await hostConn.registerProvider({
      service: 'ahp-host-control',
      role: 'provider',
      generation: 1,
      capabilities: ['ahp-host-control/1'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'ping') return { ok: true, ahpVersion: '1.0.0' };
        if (req.op === 'session.create') {
          const sid = req.sessionId || 'sess-two-repo';
          return { ok: true, sessionId: sid, sessionUri: `ahp-session:/${sid}` };
        }
        if (req.op === 'session.close') return { ok: true };
        return { ok: false, message: `Unsupported op: ${req.op}` };
      }),
    });

    const ctrl = createGatewayControlClient({ connector: allocConn });
    const roCtrl = createGatewayControlClient({ connector: roConn });

    await ctrl.call('hosts.upsert', {
      hostId: 'host-primary',
      machineId: 'ahp-host-box',
      service: 'ahp-host',
      role: 'provider',
      harnessMode: 'ro-slot',
      metadata: { controlService: 'ahp-host-control' },
    });

    allocator = createWorktreeAllocator({
      machineId: 'workstation-alloc',
      worktreesRoot,
      hostFenceDir: join(worktreesRoot, '.host-locks'),
      sources: [
        { sourceId: 'src-alpha', repo: 'org/repo-alpha', path: repoAlpha, kind: 'worktree-root', defaultPrefix: 'repo_alpha' },
        { sourceId: 'src-beta', repo: 'org/repo-beta', path: repoBeta, kind: 'worktree-root', defaultPrefix: 'repo_beta' },
      ],
      launchVenue: async ({ venueId, prefix, workspace }) => ({
        tools: [`${prefix}_view`, `${prefix}_grep`, `${prefix}_glob`],
        async status() {
          return { ok: true, venueId, prefix, workspace, tools: [`${prefix}_view`, `${prefix}_grep`, `${prefix}_glob`], venueModelRequests: 0 };
        },
        async attach(req) {
          attachPayloads.push(req);
          return { sessionUri: req.sessionUri, prefix: req.prefix, tools: [`${req.prefix}_view`] };
        },
        async detach() {},
        async dispose() {},
      }),
    });

    const reg = await registerWorktreeAllocatorOnGateway({
      connector: allocConn,
      allocator,
      controlClient: ctrl,
    });
    assert.equal(reg.registeredSources.length, 2);

    // MCP catalog exposes aperture_venues_provision
    assert.ok(listControlMcpTools().some(t => t.name === 'aperture_venues_provision'));

    // Read-only caller cannot provision worktrees OR bypass gateway-control via raw internal streams
    await assert.rejects(
      () => roCtrl.call('venues.provision', { repo: 'repo-alpha' }),
      err => err.code === 'forbidden',
    );
    await assert.rejects(
      () => roConn.openStream({ service: 'venue-allocator', role: 'provider', machineId: 'workstation-alloc' }),
      /forbidden|must be accessed through gateway-control/iu,
    );
    await assert.rejects(
      () => roConn.openStream({ service: 'venue', role: 'provider', machineId: 'workstation-alloc' }),
      /forbidden|must be accessed through gateway-control/iu,
    );
    await assert.rejects(
      () => roConn.openStream({ service: 'ahp-host-control', role: 'provider', machineId: 'ahp-host-box' }),
      /forbidden|must be accessed through gateway-control/iu,
    );

    // Instantiate Host session, then provision & attach repo-alpha and repo-beta into the same live session
    const inst = await ctrl.call('sessions.instantiate', {
      hostId: 'host-primary',
      sessionId: 'sess-two-repo',
      title: 'Two-repo dynamic worktree session',
    });
    assert.equal(inst.session.sessionId, 'sess-two-repo');

    const provAlpha = await ctrl.call('venues.provision', {
      repo: 'repo-alpha',
      sessionId: 'sess-two-repo',
      idempotencyKey: 'idem-alpha-1',
    });
    assert.equal(provAlpha.venue.prefix, 'repo_alpha');
    assert.equal(provAlpha.attachment.status, 'attached');
    assert.ok(existsSync(join(provAlpha.venue.workspace, 'README.md')));
    assert.equal(existsSync(join(provAlpha.venue.workspace, 'hook-ran.txt')), false, 'provisioning must not run checkout hooks');
    assert.equal(provAlpha.worktree.kind, 'worktree');

    // Replaying idempotencyKey preserves existing attached state & rejects mismatched parameters
    const provAlphaReplay = await ctrl.call('venues.provision', {
      repo: 'repo-alpha',
      sessionId: 'sess-two-repo',
      idempotencyKey: 'idem-alpha-1',
    });
    assert.equal(provAlphaReplay.deduplicated, true);
    assert.equal(provAlphaReplay.venue.venueId, provAlpha.venue.venueId);
    assert.equal(provAlphaReplay.attachment.status, 'attached');
    await assert.rejects(
      () => ctrl.call('venues.provision', { repo: 'org/repo-beta', sessionId: 'sess-two-repo', idempotencyKey: 'idem-alpha-1' }),
      err => err.code === 'conflict',
    );

    const provBeta = await ctrl.call('venues.provision', {
      repo: 'org/repo-beta',
      sessionId: 'sess-two-repo',
    });
    assert.equal(provBeta.venue.prefix, 'repo_beta');
    assert.equal(provBeta.attachment.status, 'attached');
    assert.ok(existsSync(join(provBeta.venue.workspace, 'README.md')));

    // Verify Host routing fields arrived on venue.attach RPC!
    assert.equal(attachPayloads.length, 2);
    assert.equal(attachPayloads[0].hostId, 'host-primary');
    assert.equal(attachPayloads[0].hostService, 'ahp-host');
    assert.equal(attachPayloads[0].hostMachineId, 'ahp-host-box');
    assert.equal(attachPayloads[0].sessionUri, 'ahp-session:/sess-two-repo');

    // Explicit colliding prefix fails fast BEFORE provisioning an orphan worktree
    await assert.rejects(
      () => ctrl.call('venues.provision', { repo: 'repo-alpha', sessionId: 'sess-two-repo', prefix: 'repo_alpha' }),
      err => err.code === 'prefix-collision',
    );
    assert.equal(allocator.managedVenues.size, 2);

    const snap = await ctrl.observatory();
    assert.equal(snap.worktrees.length, 2);
    const liveSess = snap.sessions.find(s => s.sessionId === 'sess-two-repo');
    assert.equal(liveSess.attachments.length, 2);

    // venues.renew extends attachment lease, persists connectivity health telemetry, and enforces leaseId & RBAC
    const renewed = await ctrl.call('venues.renew', {
      attachmentId: provAlpha.attachment.attachmentId,
      leaseId: provAlpha.attachment.leaseId,
      ttlSec: 7200,
      health: 'reconnecting',
      reconnectCount: 2,
      lastError: 'transient stream reset',
    });
    assert.equal(renewed.connectivity.health, 'reconnecting');
    assert.equal(renewed.connectivity.reconnectCount, 2);
    assert.equal(renewed.connectivity.lastError, 'transient stream reset');
    assert.ok(Date.parse(renewed.leaseExpiresAt) > Date.parse(provAlpha.attachment.leaseExpiresAt));

    const recovered = await ctrl.call('venues.renew', {
      venueId: provAlpha.venue.venueId,
      sessionId: 'sess-two-repo',
      leaseId: provAlpha.attachment.leaseId,
      ttlSec: 7200,
      health: 'connected',
      reconnectCount: 2,
    });
    assert.equal(recovered.connectivity.health, 'connected');
    assert.equal(recovered.connectivity.lastError, null);

    await assert.rejects(
      () => ctrl.call('venues.renew', { attachmentId: provAlpha.attachment.attachmentId, leaseId: 'vlease-wrong' }),
      err => err.code === 'conflict',
    );
    await assert.rejects(
      () => roCtrl.call('venues.renew', { attachmentId: provAlpha.attachment.attachmentId, leaseId: provAlpha.attachment.leaseId }),
      err => err.code === 'forbidden',
    );

    // Central ownership claim was automatically recorded on venues.provision and survives detach!
    assert.ok(provAlpha.claim);
    assert.equal(provAlpha.claim.resourceKind, 'worktree');
    assert.equal(provAlpha.claim.sessionId, 'sess-two-repo');
    assert.equal(provAlpha.claim.dirtyState, 'clean');

    // Marking a worktree claim dirty blocks silent release (requires-settlement) until settled or explicitly forced
    const dirtyClaim = await ctrl.call('claims.upsert', {
      claimId: provAlpha.claim.claimId,
      sessionId: 'sess-two-repo',
      resourceKind: 'worktree',
      resourceId: provAlpha.worktree.assetId,
      machineId: 'workstation-alloc',
      dirtyState: 'dirty',
    });
    assert.equal(dirtyClaim.status, 'requires-settlement');
    await assert.rejects(
      () => ctrl.call('claims.release', { claimId: dirtyClaim.claimId }),
      err => err.code === 'requires-settlement',
    );

    // Clean claim releases cleanly; dirty claim can be transferred to another live session or force-released with reason
    const settledClaim = await ctrl.call('claims.upsert', {
      claimId: provAlpha.claim.claimId,
      sessionId: 'sess-two-repo',
      resourceKind: 'worktree',
      resourceId: provAlpha.worktree.assetId,
      machineId: 'workstation-alloc',
      dirtyState: 'clean',
    });
    assert.equal(settledClaim.status, 'active');
    const released = await ctrl.call('claims.release', { claimId: settledClaim.claimId, reason: 'merged-and-cleaned' });
    assert.equal(released.status, 'released');

    const snapWithClaims = await ctrl.observatory();
    assert.ok(Array.isArray(snapWithClaims.claims));

    // Web UI shell includes worktree-session form, live AHP Chat panel, Topology A/B/C toggle, and configured namespace CLI command
    const html = renderObservatoryHtml({ title: 'Test Observatory', namespace: 'demo-ns' });
    assert.match(html, /form-worktree-session/u);
    assert.match(html, /chat-transcript/u);
    assert.match(html, /topo-mode-a/u);
    assert.match(html, /topo-mode-b/u);
    assert.match(html, /topo-mode-c/u);
    assert.match(html, /demo-ns/u);

    ctrl.close();
    roCtrl.close();
  } finally {
    if (allocator) await allocator.disposeAll();
    await Promise.all([
      hostConn.close().catch(() => {}),
      allocConn.close().catch(() => {}),
      roConn.close().catch(() => {}),
    ]);
    await hub.close().catch(() => {});
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] venues.provision guards: clean Git env, scoped idempotency, routing names, invalid branches, and zero-inference', async () => {
  const cleanEnv = buildCleanGitEnv({ PATH: '/usr/bin', GIT_DIR: '/evil/.git', GIT_WORK_TREE: '/evil' });
  assert.equal(cleanEnv.GIT_DIR, undefined);
  assert.equal(cleanEnv.GIT_WORK_TREE, undefined);
  assert.equal(cleanEnv.GIT_TERMINAL_PROMPT, '0');

  const tmp = makeTempDir('ap-ctrl-prov-unit-');
  const repoPath = join(tmp, 'anchor');
  const worktreesRoot = join(tmp, 'worktrees');
  mkdirSync(repoPath, { recursive: true });
  let failZeroInf = false;
  const allocator = createWorktreeAllocator({
    machineId: 'unit-alloc',
    worktreesRoot,
    hostFenceDir: join(worktreesRoot, '.host-locks'),
    venueService: 'custom-venue',
    venueRole: 'custom-role',
    sources: [
      { sourceId: 'src-u', repo: 'org/unit-repo', path: repoPath, kind: 'worktree-root', defaultPrefix: 'unit_repo' },
      { sourceId: 'src-u2', repo: 'org/other-repo', path: repoPath, kind: 'worktree-root', defaultPrefix: 'other_repo' },
    ],
    gitRunner: async args => {
      const dst = args[args.length - 2];
      if (args.includes('add') && dst) mkdirSync(dst, { recursive: true });
      return { status: 0, stdout: '', stderr: '' };
    },
    launchVenue: async ({ venueId, prefix, workspace }) => ({
      tools: [`${prefix}_view`],
      async status() {
        return { ok: true, venueId, prefix, workspace, tools: [`${prefix}_view`], venueModelRequests: failZeroInf ? 1 : 0 };
      },
      async attach(req) { return { sessionUri: req.sessionUri }; },
      async detach() {},
      async dispose() {},
    }),
  });
  try {
    const p1 = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-u', owner: 'alice@example.com', idempotencyKey: 'idem-u1' });
    assert.equal(p1.ok, true);
    assert.equal(p1.prefix, 'unit_repo');
    assert.equal(p1.service, 'custom-venue');
    assert.equal(p1.role, 'custom-role');
    assert.equal(p1.venueModelRequests, 0);

    // Same owner + same params replays cleanly
    const p1Replay = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-u', owner: 'alice@example.com', idempotencyKey: 'idem-u1' });
    assert.equal(p1Replay.ok, true);
    assert.equal(p1Replay.venueId, p1.venueId);
    assert.equal(p1Replay.deduplicated, true);

    // Same owner + DIFFERENT sourceId rejects with conflict
    const mismatch = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-u2', owner: 'alice@example.com', idempotencyKey: 'idem-u1' });
    assert.equal(mismatch.ok, false);
    assert.equal(mismatch.code, 'conflict');

    // Different owner with same idempotencyKey gets an independent allocation (no cross-principal leak!)
    const bobAlloc = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-u', owner: 'bob@example.com', idempotencyKey: 'idem-u1' });
    assert.equal(bobAlloc.ok, true);
    assert.notEqual(bobAlloc.venueId, p1.venueId);

    // Reject invalid traversal branch names
    const badBranch = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-u', branch: '../bad-branch' });
    assert.equal(badBranch.ok, false);
    assert.equal(badBranch.code, 'invalid-input');

    // Reject zero-inference violations
    failZeroInf = true;
    const badInf = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'src-u' });
    assert.equal(badInf.ok, false);
    assert.equal(badInf.code, 'zero-inference-violation');

    // resolveCopilotExecutable and resolveGitExecutable find standard binaries even when Switchframe strips PATH
    const fakeWinGetBin = join(tmp, 'localapp', 'Microsoft', 'WinGet', 'Links', 'copilot.exe');
    const resolvedWin = resolveCopilotExecutable({
      env: { PATH: '', LOCALAPPDATA: join(tmp, 'localapp') },
      platform: 'win32',
      homeDir: tmp,
      fileExists: p => p === fakeWinGetBin,
    });
    assert.equal(resolvedWin, fakeWinGetBin);

    const fakeGitBin = join(tmp, 'progfiles', 'Git', 'cmd', 'git.exe');
    const resolvedGit = resolveGitExecutable({
      env: { PATH: '', ProgramFiles: join(tmp, 'progfiles') },
      platform: 'win32',
      homeDir: tmp,
      fileExists: p => p === fakeGitBin,
    });
    assert.equal(resolvedGit, fakeGitBin);

    // buildEnrichedVenuePath restores standard Git/gh/node tool dirs into sanitized Venue PATH while keeping existing dirs first
    const gitCmdDir = join(tmp, 'progfiles', 'Git', 'cmd');
    const ghDir = join(tmp, 'progfiles', 'GitHub CLI');
    const enrichedWin = buildEnrichedVenuePath({
      env: { PATH: 'C:\\CustomBin', ProgramFiles: join(tmp, 'progfiles'), LOCALAPPDATA: join(tmp, 'localapp') },
      platform: 'win32',
      homeDir: tmp,
      execPath: join(tmp, 'node', 'node.exe'),
      fileExists: p => p === gitCmdDir || p === ghDir,
    });
    const partsWin = enrichedWin.split(';');
    assert.equal(partsWin[0], 'C:\\CustomBin');
    assert.ok(partsWin.includes(gitCmdDir));
    assert.ok(partsWin.includes(ghDir));

    // Aperture codenames follow <adj>-<noun>-<4digits> and appear on provisioned worktrees
    const cn = generateApertureCodename();
    assert.equal(isApertureCodename(cn), true);
    assert.equal(isApertureCodename(p1.codename), true);
    assert.ok(p1.venueId.includes(p1.codename));
    assert.ok(p1.worktreeAssetId.includes(p1.codename));
  } finally {
    await allocator.disposeAll();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('AHP continuation coalescing and loopback chat/turnStarted dispatch', async () => {
  // 1. Coalesced post-idle AHP continuation turn dispatches ONE chat/turnStarted after session.idle
  const listeners = new Map();
  const fakeSess = {
    on(ev, fn) { listeners.set(ev, fn); return () => listeners.delete(ev); },
  };
  const dispatchedPrompts = [];
  schedulePostIdleContinuation({
    session: fakeSess,
    sessionId: 'sess-cont-1',
    prompt: '[Aperture Host] Venue alpha attached.',
    dispatchTurn: async text => { dispatchedPrompts.push(text); },
  });
  schedulePostIdleContinuation({
    session: fakeSess,
    sessionId: 'sess-cont-1',
    prompt: '[Aperture Host] Venue beta attached.',
    dispatchTurn: async text => { dispatchedPrompts.push(text); },
  });
  listeners.get('session.idle')();
  await new Promise(r => setTimeout(r, 260));
  assert.equal(dispatchedPrompts.length, 1);
  assert.match(dispatchedPrompts[0], /Venue alpha attached/u);
  assert.match(dispatchedPrompts[0], /Venue beta attached/u);

  // 2. Verify dispatchAhpContinuationTurn sends chat/turnStarted with aperture.hostContinuation metadata
  const ahpDispatched = [];
  class FakeTransport {
    static async connect(url) { return new FakeTransport(url); }
    constructor(url) { this.url = url; }
    async close() {}
  }
  class FakeAhpClient {
    constructor() { this.pendingEvents = []; this.waiter = null; }
    connect() {}
    async initialize() {}
    async subscribe(uri) {
      if (uri.startsWith('ahp-session:')) {
        return { result: { snapshot: { state: { defaultChat: 'ahp-chat:/sess-cont-1/default' } } }, subscription: { async close() {} } };
      }
      const self = this;
      return {
        result: { snapshot: { state: {} } },
        subscription: {
          async *[Symbol.asyncIterator]() {
            if (self.pendingEvents.length === 0) {
              await new Promise(r => { self.waiter = r; });
            }
            while (self.pendingEvents.length > 0) yield self.pendingEvents.shift();
          },
          async close() { if (self.waiter) self.waiter(); },
        },
      };
    }
    dispatch(channel, action) {
      ahpDispatched.push({ channel, action });
      this.pendingEvents.push({ type: 'action', params: { action } });
      if (this.waiter) { const w = this.waiter; this.waiter = null; w(); }
    }
    async close() {}
  }
  const contRes = await dispatchAhpContinuationTurn({
    hostUrl: 'ws://127.0.0.1:9999',
    sessionId: 'sess-cont-1',
    prompt: '[Aperture Host] Continue now',
    AhpClient: FakeAhpClient,
    WebSocketTransport: FakeTransport,
  });
  assert.equal(contRes.ok, true);
  assert.equal(ahpDispatched.length, 1);
  assert.equal(ahpDispatched[0].channel, 'ahp-chat:/sess-cont-1/default');
  assert.equal(ahpDispatched[0].action.type, 'chat/turnStarted');
  assert.equal(ahpDispatched[0].action._meta['aperture.hostContinuation'], true);
});

class FakeLoopbackTransport {
  static async connect(url) { return new FakeLoopbackTransport(url); }
  constructor(url) { this.url = url; }
  async close() {}
}

// Minimal AHP client: subscriptions yield queued events; `dispatch` records actions and emits scripted events.
function makeFakeChatAhp({ onDispatch, turns = [] }) {
  return class FakeChatAhp {
    constructor() { this.queue = []; this.waiter = null; }
    connect() {}
    async initialize() {}
    async subscribe(uri) {
      if (uri.startsWith('ahp-session:')) {
        return { result: { snapshot: { state: { defaultChat: 'ahp-chat:/sess-chat-1/default' } } }, subscription: { async close() {} } };
      }
      const self = this;
      return {
        result: { snapshot: { state: { turns } } },
        subscription: {
          async *[Symbol.asyncIterator]() {
            for (;;) {
              if (self.queue.length === 0) await new Promise(r => { self.waiter = r; });
              while (self.queue.length > 0) {
                const ev = self.queue.shift();
                if (ev === null) return;
                yield ev;
              }
            }
          },
          async close() { self.queue.push(null); self.waiter?.(); self.waiter = null; },
        },
      };
    }
    emit(action) {
      this.queue.push({ type: 'action', params: { action } });
      this.waiter?.();
      this.waiter = null;
    }
    dispatch(channel, action) {
      onDispatch(action, this);
    }
    async close() {}
  };
}

test('AHP chat send collects the turn reply and tool calls; transcript projection is bounded', async () => {
  const dispatched = [];
  const FakeChatAhp = makeFakeChatAhp({
    onDispatch(action, client) {
      dispatched.push({ channel: 'ahp-chat:/sess-chat-1/default', action });
      const { turnId } = action;
      client.emit({ type: 'chat/turnStarted', turnId });
      client.emit({ type: 'chat/responsePart', turnId, part: { id: 'p1', kind: 'markdown', content: 'Hel' } });
      client.emit({ type: 'chat/toolCallStart', turnId, toolCall: { toolCallId: 'tc1', toolName: 'view' } });
      client.emit({ type: 'chat/toolCallComplete', turnId, toolCallId: 'tc1', result: { success: true, pastTenseMessage: 'Viewed file' } });
      client.emit({ type: 'chat/delta', turnId, partId: 'p1', content: 'lo' });
      client.emit({ type: 'chat/delta', turnId, partId: 'p1', content: ' world' });
      client.emit({ type: 'chat/turnComplete', turnId });
    },
  });
  const res = await sendAhpChatTurn({
    hostUrl: 'ws://127.0.0.1:9999',
    sessionId: 'sess-chat-1',
    text: 'Say hello',
    wait: true,
    timeoutMs: 2000,
    AhpClient: FakeChatAhp,
    WebSocketTransport: FakeLoopbackTransport,
  });
  assert.equal(res.ok, true);
  assert.equal(res.status, 'completed');
  assert.equal(res.reply, 'Hello world');
  assert.deepEqual(res.toolCalls, [{ toolCallId: 'tc1', toolName: 'view', status: 'completed', message: 'Viewed file' }]);
  assert.equal(dispatched[0].channel, 'ahp-chat:/sess-chat-1/default');
  assert.equal(dispatched[0].action.type, 'chat/turnStarted');
  assert.equal(dispatched[0].action.message.text, 'Say hello');
  assert.equal(dispatched[0].action.message.origin.kind, 'user');

  const rawTurns = Array.from({ length: 5 }, (_, i) => ({
    turnId: `t${i}`,
    message: { text: i === 4 ? 'x'.repeat(5000) : `prompt ${i}`, origin: { kind: 'user' } },
    responseParts: [
      { kind: 'markdown', id: `m${i}`, content: `reply ${i}` },
      { kind: 'toolCall', toolCallId: `tc${i}`, toolName: 'grep', pastTenseMessage: 'Searched' },
    ],
    state: 'complete',
  }));
  const proj = projectAhpTurns(rawTurns, 2);
  assert.equal(proj.totalTurns, 5);
  assert.deepEqual(proj.turns.map(t => t.turnId), ['t3', 't4']);
  assert.equal(proj.turns[0].reply, 'reply 3');
  assert.deepEqual(proj.turns[0].toolCalls, [{ toolCallId: 'tc3', toolName: 'grep', status: null, message: 'Searched' }]);
  assert.match(proj.turns[1].prompt, /\[truncated 1000 chars\]$/u);
  assert.equal(projectAhpTurns(rawTurns, 0).turns.length, 1);
  assert.equal(projectAhpTurns(rawTurns, 1000).turns.length, 5);
});

test('an acknowledged AHP assignment can be replayed from the session snapshot without starting another turn', async () => {
  const turns = [];
  let dispatched = 0;
  const AhpClient = makeFakeChatAhp({
    turns,
    onDispatch({ turnId }, client) {
      dispatched++;
      turns.push({ turnId });
      client.emit({ type: 'chat/turnStarted', turnId });
    },
  });
  const request = {
    hostUrl: 'ws://127.0.0.1:9999', sessionId: 'sess-chat-1', text: 'Verify required checks',
    idempotencyKey: 'same-assignment', AhpClient, WebSocketTransport: FakeLoopbackTransport,
  };
  const initial = await sendAhpChatTurn(request);
  const replay = await sendAhpChatTurn(request);
  assert.equal(initial.status, 'started');
  assert.equal(replay.turnId, initial.turnId);
  assert.equal(dispatched, 1);
});

test('sessions.send/transcript gateway guards: ownership, session state, read-only principals, and Host routing', async () => {
  const hostCalls = [];
  const hostOpenCalls = [];
  const openHubStream = async opts => {
    hostOpenCalls.push(opts);
    let onData = null;
    return {
      ok: true,
      providerMachineId: 'm1',
      providerRole: 'provider',
      providerGeneration: 1,
      stream: {
        onData(fn) { onData = fn; },
        onClose() {},
        end() {},
        write(buf) {
          const req = JSON.parse(buf.toString('utf8'));
          hostCalls.push(req);
          const reply = req.op === 'session.send'
            ? { ok: true, sessionId: req.sessionId, turnId: 'turn-1', status: req.wait ? 'completed' : 'started', reply: req.text === 'big' ? '界'.repeat(60000) : (req.wait ? 'pong' : null), toolCalls: [] }
            : { ok: true, sessionId: req.sessionId, totalTurns: 1, turns: [{ turnId: 'turn-1', prompt: 'ping' }] };
          queueMicrotask(() => onData?.(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')));
        },
      },
    };
  };
  const stateStore = {
    readOnly: false,
    standby: false,
    closed: false,
    getSession: id => ({
      'sess-a': { sessionId: 'sess-a', machineId: 'm1', owner: 'alice', status: 'active', metadata: { hostId: 'host-1' } },
      'sess-s': { sessionId: 'sess-s', machineId: 'm1', owner: 'alice', status: 'suspended', metadata: { hostId: 'host-1' } },
      'sess-c': { sessionId: 'sess-c', machineId: 'm1', owner: 'alice', status: 'closed', metadata: { hostId: 'host-1' } },
    })[id] ?? null,
    getHost: id => (id === 'host-1' ? { hostId: 'host-1', machineId: 'm1', service: 'ahp-host', role: 'provider', metadata: {} } : null),
  };
  const plane = createControlPlane({
    stateStore,
    listLiveProviders: () => [],
    openHubStream,
    statePolicy: { machineOwners: { m1: ['alice', 'carol'] } },
  });
  const alice = { principal: 'alice', roles: [] };
  const send = (params, actor = alice) => plane.dispatch({ op: 'sessions.send', params }, actor);

  const ok = await send({ sessionId: 'sess-a', text: 'ping', wait: true, timeoutMs: 5000 });
  assert.equal(ok.ok, true);
  assert.equal(ok.result.reply, 'pong');
  assert.equal(ok.result.turnId, 'turn-1');
  assert.equal(hostCalls[0].op, 'session.send');
  assert.equal(hostCalls[0].text, 'ping');
  assert.equal(hostOpenCalls[0].timeoutMs, 10000);

  const expectCode = async (pending, code) => {
    const r = await pending;
    assert.equal(r.ok, false);
    assert.equal(r.code, code);
  };
  await expectCode(send({ sessionId: 'sess-s', text: 'hi' }), 'conflict');
  await expectCode(send({ sessionId: 'sess-c', text: 'hi' }), 'conflict');
  await expectCode(send({ sessionId: 'sess-a', text: '   ' }), 'invalid-input');
  await expectCode(send({ sessionId: 'sess-a', text: 42 }), 'invalid-input');
  await expectCode(send({ sessionId: 'sess-a', text: 'hi', timeoutMs: 500 }), 'invalid-input');
  await expectCode(send({ sessionId: 'sess-a', text: 'hi' }, { principal: 'alice', roles: ['readonly'] }), 'forbidden');
  await expectCode(send({ sessionId: 'sess-a', text: 'hi' }, { principal: 'carol', roles: [] }), 'forbidden');
  assert.equal(hostCalls.length, 1, 'only the valid send reaches the Host');

  const big = await send({ sessionId: 'sess-a', text: 'big', wait: true, timeoutMs: 5000 });
  assert.equal(big.ok, true, 'a 60,000-char CJK reply (180 KB UTF-8) must not hit the default 128 KiB cap');
  assert.equal(big.result.reply.length, 60000);
  assert.equal(big.result.truncated, false);

  const keyed = await send({ sessionId: 'sess-a', text: 'ping', idempotencyKey: 'retry-1' });
  assert.equal(keyed.ok, true);
  assert.equal(keyed.result.deduplicated, false);
  assert.match(hostCalls.at(-1).idempotencyKey, /^[0-9a-f]{64}$/u);
  assert.notEqual(hostCalls.at(-1).idempotencyKey, 'retry-1', 'idempotency keys are hashed and caller-scoped before reaching the Host');
  await expectCode(send({ sessionId: 'sess-a', text: 'ping', idempotencyKey: '   ' }), 'invalid-input');
  await expectCode(send({ sessionId: 'sess-a', text: 'ping', idempotencyKey: 'x'.repeat(257) }), 'invalid-input');

  const standbyPlane = createControlPlane({
    stateStore: { ...stateStore, standby: true },
    listLiveProviders: () => [],
    openHubStream,
    statePolicy: { machineOwners: { m1: ['alice', 'carol'] } },
  });
  await expectCode(standbyPlane.dispatch({ op: 'sessions.send', params: { sessionId: 'sess-a', text: 'hi' } }, alice), 'standby-writer');
  assert.equal(hostCalls.length, 3, 'standby send never reaches the Host');

  const tr = await plane.dispatch({ op: 'sessions.transcript', params: { sessionId: 'sess-a', limit: 5 } }, { principal: 'alice', roles: ['readonly'] });
  assert.equal(tr.ok, true);
  assert.equal(tr.result.totalTurns, 1);
  assert.equal(tr.result.turns[0].prompt, 'ping');
  assert.equal(hostCalls.at(-1).op, 'session.transcript');
  assert.equal(hostCalls.at(-1).limit, 5);
  await expectCode(plane.dispatch({ op: 'sessions.transcript', params: { sessionId: 'sess-a', limit: 0 } }, alice), 'invalid-input');
});

test('session.send idempotency: concurrent and retried sends share one turn, failures are retryable, and entries are bounded', async () => {
  const dedupe = createSendDeduplicator({ maxEntries: 2 });
  let calls = 0;
  const turn = async () => {
    calls += 1;
    await new Promise(r => setTimeout(r, 5));
    return { ok: true, turnId: `turn-${calls}` };
  };
  const [first, concurrent] = await Promise.all([dedupe.run('s1', 'k1', turn), dedupe.run('s1', 'k1', turn)]);
  assert.equal(calls, 1, 'concurrent retry must not dispatch a second turn');
  assert.equal(first.deduplicated, false);
  assert.equal(concurrent.deduplicated, true);
  assert.equal(concurrent.result.turnId, first.result.turnId);
  assert.equal((await dedupe.run('s1', 'k1', turn)).deduplicated, true, 'later retry returns the completed turn');
  assert.equal(calls, 1);
  await dedupe.run('s2', 'k1', turn);
  assert.equal(calls, 2, 'keys are scoped per session');

  let failing = true;
  const flaky = async () => {
    calls += 1;
    if (failing) throw new Error('connect failed');
    return { ok: true, turnId: 'retried' };
  };
  await assert.rejects(dedupe.run('s3', 'k9', flaky), /connect failed/u);
  failing = false;
  const retried = await dedupe.run('s3', 'k9', flaky);
  assert.equal(retried.deduplicated, false, 'a failed send is forgotten so it can be retried');
  assert.equal(retried.result.turnId, 'retried');

  await dedupe.run('s4', 'k1', turn);
  const afterEviction = await dedupe.run('s1', 'k1', turn);
  assert.equal(afterEviction.deduplicated, false, 'oldest settled entries are evicted beyond maxEntries');
});

test('AHP chat send bounds retained reply text and part count while streaming', async () => {
  const runWith = (emitScript) => sendAhpChatTurn({
    hostUrl: 'ws://127.0.0.1:9999',
    sessionId: 'sess-chat-1',
    text: 'stream',
    wait: true,
    timeoutMs: 2000,
    AhpClient: makeFakeChatAhp({
      onDispatch(action, client) {
        client.emit({ type: 'chat/turnStarted', turnId: action.turnId });
        emitScript(client, action.turnId);
        client.emit({ type: 'chat/turnComplete', turnId: action.turnId });
      },
    }),
    WebSocketTransport: FakeLoopbackTransport,
  });

  const oversized = await runWith((client, turnId) => {
    client.emit({ type: 'chat/responsePart', turnId, part: { id: 'big', kind: 'markdown', content: '' } });
    client.emit({ type: 'chat/delta', turnId, partId: 'big', content: 'a'.repeat(50000) });
    client.emit({ type: 'chat/delta', turnId, partId: 'big', content: 'b'.repeat(20000) });
  });
  assert.equal(oversized.ok, true);
  assert.equal(oversized.status, 'completed', 'the turn still completes after the reply stops growing');
  assert.equal(oversized.reply.length, 60000);
  assert.equal(oversized.truncated, true);

  const manyParts = await runWith((client, turnId) => {
    for (let i = 0; i < 300; i += 1) {
      client.emit({ type: 'chat/responsePart', turnId, part: { id: `p${i}`, kind: 'markdown', content: 'x' } });
    }
  });
  assert.equal(manyParts.reply.length, 256);
  assert.equal(manyParts.truncated, true);
});

test('[os-boundary] Session lifecycle (stop/resume/close with claim gate) and fuzzy venueSources.list', async () => {
  // Full Gateway integration: fuzzy venueSources.list and Stop -> Resume -> Close claim gate
  const tmp = makeTempDir('ap-ctrl-lifecycle-');
  const repoAnchor = join(tmp, 'repo-demo');
  const repoKey = 'github:github.com/org/demo-repo';
  const worktreesRoot = join(tmp, 'worktrees');
  mkdirSync(repoAnchor, { recursive: true });
  mkdirSync(worktreesRoot, { recursive: true });

  const { hub, wsUrl } = await startFixtureHub(null, { stateStore: createGatewayStateStore({ statePath: null }), closeStateStore: true });
  const hostConn = createGatewayConnector({ machineId: 'host-lc', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' } });
  const allocConn1 = createGatewayConnector({ machineId: 'alloc-lc', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' } });
  let alloc1 = null;
  const hostEvents = [];

  try {
    await Promise.all([hostConn.start(), allocConn1.start()]);
    await hostConn.registerProvider({
      service: 'ahp-host',
      role: 'provider',
      generation: 1,
      capabilities: ['ahp/1.0'],
      onStream: makeJsonRpcProviderHandler(req => {
        hostEvents.push(req.op);
        if (req.op === 'ping') return { ok: true };
        if (req.op === 'session.create') return { ok: true, sessionId: req.sessionId || 'sess-lc-1', sessionUri: `ahp-session:/${req.sessionId || 'sess-lc-1'}` };
        if (req.op === 'session.suspend') return { ok: true, sessionId: req.sessionId, suspended: true, resumable: true };
        if (req.op === 'session.resume') return { ok: true, sessionId: req.sessionId, sessionUri: `ahp-session:/${req.sessionId}`, resumed: true };
        if (req.op === 'session.close') return { ok: true, sessionId: req.sessionId, closed: true };
        return { ok: false, message: `Unsupported: ${req.op}` };
      }),
    });

    const ctrl = createGatewayControlClient({ connector: hostConn });
    await ctrl.call('hosts.upsert', { hostId: 'host-lc-1', machineId: 'host-lc', service: 'ahp-host', harnessMode: 'checkout-free' });

    const fakeGit = async args => {
      const dst = args[args.length - 2];
      if (args.includes('add') && dst) mkdirSync(dst, { recursive: true });
      return { status: 0, stdout: '', stderr: '' };
    };
    const makeFakeVenue = async ({ venueId, prefix, workspace }) => ({
      tools: [`${prefix}_view`, `${prefix}_powershell`],
      async status() { return { ok: true, venueId, prefix, workspace, tools: [`${prefix}_view`, `${prefix}_powershell`], venueModelRequests: 0 }; },
      async attach(req) { return { sessionUri: req.sessionUri }; },
      async reconcileAttachment(req) { return { ok: true, connected: true, sessionUri: req.sessionUri }; },
      async detach() {},
      async dispose() {},
    });

    alloc1 = createWorktreeAllocator({
      machineId: 'alloc-lc',
      worktreesRoot,
      hostFenceDir: join(worktreesRoot, '.host-locks'),
      sources: [{ sourceId: 'demo-repo', repo: 'org/demo-repo', repoKey, path: repoAnchor, kind: 'worktree-root', defaultPrefix: 'demo_repo' }],
      gitRunner: fakeGit,
      launchVenue: makeFakeVenue,
    });
    await registerWorktreeAllocatorOnGateway({ connector: allocConn1, allocator: alloc1, controlClient: ctrl, generation: 1 });

    // Fuzzy venueSources.list matches short repo slug and case-insensitive owner/repo
    const bySlug = await ctrl.call('venueSources.list', { repo: 'demo-repo' });
    assert.equal(bySlug.length, 1);
    assert.equal(bySlug[0].sourceId, 'demo-repo');
    const byUpper = await ctrl.call('venueSources.list', { repo: 'ORG/DEMO-REPO' });
    assert.equal(byUpper.length, 1);

    // Instantiate session -> gets Aperture codename automatically
    const inst = await ctrl.call('sessions.instantiate', { hostId: 'host-lc-1', sessionId: 'sess-lc-1', title: 'Lifecycle Test' });
    assert.equal(isApertureCodename(inst.session.metadata.codename), true);

    // Provision worktree Venue with custom prefix -> creates claim and attaches
    const prov = await ctrl.call('venues.provision', { repo: 'demo-repo', sessionId: 'sess-lc-1', prefix: 'custom_demo' });
    assert.equal(isApertureCodename(prov.venue.metadata.codename), true);
    assert.equal(prov.attachment.status, 'attached');
    assert.equal(prov.attachment.prefix, 'custom_demo');
    assert.equal(prov.claim.status, 'active');
    assert.deepEqual(prov.claim.forgeBranch, { repoKey, branch: prov.claim.branch });

    // Stop (Suspend): detaches live Venues, preserves claims, transitions session to suspended
    const stopped = await ctrl.call('sessions.stop', { sessionId: 'sess-lc-1', reason: 'pause-for-lunch' });
    assert.equal(stopped.session.status, 'suspended');
    assert.equal(stopped.resumable, true);
    assert.deepEqual(stopped.detachedVenueIds, [prov.venue.venueId]);
    assert.equal(stopped.preservedClaims.length, 1);

    // Resume: restores Host session and automatically reattaches saved Venues preserving custom prefix!
    const resumed = await ctrl.call('sessions.resume', { sessionId: 'sess-lc-1', reattachVenues: true });
    assert.equal(resumed.session.status, 'active');
    assert.equal(resumed.attachments.length, 1);
    assert.equal(resumed.attachments[0].status, 'attached');
    assert.equal(resumed.attachments[0].prefix, 'custom_demo');
    assert.ok(hostEvents.includes('session.suspend'));
    assert.ok(hostEvents.includes('session.resume'));

    // Dirty claim blocks sessions.close (requires-settlement) and non-boolean force ("false") is rejected!
    await ctrl.call('claims.upsert', {
      claimId: prov.claim.claimId,
      sessionId: 'sess-lc-1',
      resourceKind: 'worktree',
      resourceId: prov.worktree.assetId,
      machineId: 'alloc-lc',
      dirtyState: 'dirty',
    });
    await assert.rejects(
      () => ctrl.call('sessions.close', { sessionId: 'sess-lc-1', force: 'false', reason: 'nope' }),
      err => err.code === 'invalid-input',
    );
    await assert.rejects(
      () => ctrl.call('sessions.close', { sessionId: 'sess-lc-1' }),
      err => err.code === 'requires-settlement',
    );

    // Once claim is clean, sessions.close detaches Venues, releases clean claims, and closes terminally!
    await ctrl.call('claims.upsert', {
      claimId: prov.claim.claimId,
      sessionId: 'sess-lc-1',
      resourceKind: 'worktree',
      resourceId: prov.worktree.assetId,
      machineId: 'alloc-lc',
      dirtyState: 'clean',
    });
    const closed = await ctrl.call('sessions.close', { sessionId: 'sess-lc-1', reason: 'done' });
    assert.equal(closed.session.status, 'closed');
    assert.equal(closed.releasedClaims.length, 1);
    assert.equal(closed.releasedClaims[0].status, 'released');

    // Closed sessions cannot be resumed
    await assert.rejects(
      () => ctrl.call('sessions.resume', { sessionId: 'sess-lc-1' }),
      err => err.code === 'conflict',
    );

    // Web UI includes 1-click Copy IDs, Debug JSON, Stop/Resume/Close controls, F5 draft cache, and adaptive health refresh
    const uiHtml = renderObservatoryHtml({ title: 'Lifecycle UI', namespace: 'demo' });
    assert.match(uiHtml, /btn-copy-debug/u);
    assert.match(uiHtml, /chat-id-strip/u);
    assert.match(uiHtml, /btn-stop-session/u);
    assert.match(uiHtml, /btn-resume-session/u);
    assert.match(uiHtml, /btn-close-session/u);
    assert.match(uiHtml, /aperture\.ui\./u);
    assert.match(uiHtml, /scheduleAdaptiveRefresh/u);

    ctrl.close();
  } finally {
    if (alloc1) await alloc1.disposeAll();
    await Promise.all([
      hostConn.close().catch(() => {}),
      allocConn1.close().catch(() => {}),
    ]);
    await hub.close().catch(() => {});
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Worktree allocator restart continuity preserves draining lease and rejects path escape', async () => {
  const tmp = makeTempDir('ap-ctrl-alloc-restart-');
  const repoAnchor = join(tmp, 'repo-demo');
  const repoKey = 'github:github.com/org/demo-repo';
  const worktreesRoot = join(tmp, 'worktrees');
  mkdirSync(repoAnchor, { recursive: true });
  mkdirSync(worktreesRoot, { recursive: true });

  const { hub, wsUrl } = await startFixtureHub(null, { stateStore: createGatewayStateStore({ statePath: null }), closeStateStore: true });
  const hostConn = createGatewayConnector({ machineId: 'host-lc', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' } });
  const allocConn1 = createGatewayConnector({ machineId: 'alloc-lc', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' } });
  let allocConn2 = null;
  let alloc1 = null;
  let alloc2 = null;

  try {
    await Promise.all([hostConn.start(), allocConn1.start()]);
    await hostConn.registerProvider({
      service: 'ahp-host',
      role: 'provider',
      generation: 1,
      capabilities: ['ahp/1.0'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'ping') return { ok: true };
        if (req.op === 'session.create') return { ok: true, sessionId: req.sessionId || 'sess-lc-restart', sessionUri: `ahp-session:/${req.sessionId || 'sess-lc-restart'}` };
        if (req.op === 'session.suspend') return { ok: true, sessionId: req.sessionId, suspended: true, resumable: true };
        return { ok: false, message: `Unsupported: ${req.op}` };
      }),
    });

    const ctrl = createGatewayControlClient({ connector: hostConn });
    await ctrl.call('hosts.upsert', { hostId: 'host-lc-1', machineId: 'host-lc', service: 'ahp-host', harnessMode: 'checkout-free' });

    const fakeGit = async args => {
      const dst = args[args.length - 2];
      if (args.includes('add') && dst) mkdirSync(dst, { recursive: true });
      return { status: 0, stdout: '', stderr: '' };
    };
    const makeFakeVenue = async ({ venueId, prefix, workspace }) => ({
      tools: [`${prefix}_view`, `${prefix}_powershell`],
      async status() { return { ok: true, venueId, prefix, workspace, tools: [`${prefix}_view`, `${prefix}_powershell`], venueModelRequests: 0 }; },
      async attach(req) { return { sessionUri: req.sessionUri }; },
      async reconcileAttachment(req) { return { ok: true, connected: true, sessionUri: req.sessionUri }; },
      async detach() {},
      async dispose() {},
    });

    alloc1 = createWorktreeAllocator({
      machineId: 'alloc-lc',
      worktreesRoot,
      hostFenceDir: join(worktreesRoot, '.host-locks'),
      sources: [{ sourceId: 'demo-repo', repo: 'org/demo-repo', repoKey, path: repoAnchor, kind: 'worktree-root', defaultPrefix: 'demo_repo' }],
      gitRunner: fakeGit,
      launchVenue: makeFakeVenue,
    });
    await registerWorktreeAllocatorOnGateway({ connector: allocConn1, allocator: alloc1, controlClient: ctrl, generation: 1 });

    // A replacement allocator can restore a workspace, but its response cannot settle the old runtime's lease.
    await ctrl.call('sessions.instantiate', { hostId: 'host-lc-1', sessionId: 'sess-lc-restart' });
    const prov = await ctrl.call('venues.provision', { repo: 'demo-repo', sessionId: 'sess-lc-restart', prefix: 'custom_demo' });
    const active = prov.attachment;
    assert.equal(active.status, 'attached');
    await alloc1.disposeAll();
    await allocConn1.close();
    alloc1 = null;
    allocConn2 = createGatewayConnector({ machineId: 'alloc-lc', endpoints: [wsUrl], auth: { scheme: 'bearer', token: 'tok-op' } });
    await allocConn2.start();
    alloc2 = createWorktreeAllocator({
      machineId: 'alloc-lc',
      worktreesRoot,
      hostFenceDir: join(worktreesRoot, '.host-locks'),
      sources: [{ sourceId: 'demo-repo', repo: 'org/demo-repo', repoKey, path: repoAnchor, kind: 'worktree-root', defaultPrefix: 'demo_repo' }],
      gitRunner: fakeGit,
      launchVenue: makeFakeVenue,
    });
    await registerWorktreeAllocatorOnGateway({ connector: allocConn2, allocator: alloc2, controlClient: ctrl, generation: 2 });
    const recSummary = await alloc2.reconcileActiveAttachments({ controlClient: ctrl });
    assert.equal(recSummary.attempted, 1);
    assert.equal(recSummary.connected, 1);
    assert.equal(alloc2.managedVenues.has(prov.venue.venueId), true);
    await assert.rejects(() => ctrl.call('sessions.stop', { sessionId: 'sess-lc-restart' }),
      err => err.code === 'detach-unconfirmed');
    const [draining] = await ctrl.call('venues.list', { machineId: 'alloc-lc', state: 'draining' });
    assert.equal(draining.lease.leaseId, active.leaseId);
    const escapedRes = await alloc2.handleVenueRpc({ op: 'status', venueId: 'venue-evil', workspace: tmp, prefix: 'evil_wt' });
    assert.equal(escapedRes.ok, false);
    const anchorRes = await alloc2.handleVenueRpc({ op: 'status', venueId: 'venue-anchor', sourceId: 'demo-repo', workspace: repoAnchor, prefix: 'demo_repo' });
    assert.equal(anchorRes.ok, false);

    ctrl.close();
  } finally {
    if (alloc1) await alloc1.disposeAll();
    if (alloc2) await alloc2.disposeAll();
    await Promise.all([
      hostConn.close().catch(() => {}),
      allocConn1.close().catch(() => {}),
      allocConn2 ? allocConn2.close().catch(() => {}) : Promise.resolve(),
    ]);
    await hub.close().catch(() => {});
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Containerfile import closure: every OCI image copies all relative ESM imports it executes', () => {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const modulesDir = join(repoRoot, 'modules');
  const containerfiles = readdirSync(modulesDir, { withFileTypes: true })
    .filter(e => e.isDirectory() && existsSync(join(modulesDir, e.name, 'Containerfile')))
    .map(e => join(modulesDir, e.name, 'Containerfile'));
  assert.ok(containerfiles.length >= 6, 'Expected at least 6 module Containerfiles');

  const collectMjs = (absPath, out) => {
    if (!existsSync(absPath)) return;
    const st = statSync(absPath);
    if (st.isFile()) {
      if (absPath.endsWith('.mjs')) out.add(relative(repoRoot, absPath).replaceAll('\\', '/'));
      return;
    }
    for (const entry of readdirSync(absPath, { withFileTypes: true })) {
      collectMjs(join(absPath, entry.name), out);
    }
  };

  const importRe = /(?:from\s+['"]|import\s*\(\s*['"])(\.\.?\/[^'"]+\.mjs)['"]/gu;
  for (const cf of containerfiles) {
    const text = readFileSync(cf, 'utf8');
    const copied = new Set();
    for (const line of text.split(/\r?\n/u)) {
      const m = /^\s*COPY\s+([^\s]+)\s+/u.exec(line);
      if (m) collectMjs(resolve(repoRoot, m[1]), copied);
    }
    assert.ok(copied.size > 0, `Containerfile ${cf} must COPY at least one .mjs file`);
    for (const relFile of copied) {
      const absFile = join(repoRoot, relFile);
      const src = readFileSync(absFile, 'utf8');
      importRe.lastIndex = 0;
      let match;
      while ((match = importRe.exec(src)) !== null) {
        const target = relative(repoRoot, resolve(dirname(absFile), match[1])).replaceAll('\\', '/');
        assert.ok(
          copied.has(target),
          `${relative(repoRoot, cf)}: ${relFile} imports "${match[1]}" (${target}) which is NOT copied into the OCI image!`,
        );
      }
    }
  }
});

test('[os-boundary] Hardening: sole-pipe namespace auto-discovery, coalesced heartbeat writes, and rollout.pause/rollout.resume', async () => {
  const tmp = makeTempDir('ap-ctrl-harden-');
  try {
    // 1. resolveClientPipe auto-discovers a sole live namespaced connector when --namespace is omitted,
    //    and fails closed when multiple namespaces are simultaneously live.
    const rtDir = join(tmp, 'rt');
    mkdirSync(rtDir, { recursive: true });
    writeFileSync(join(rtDir, 'active-connector-citadel.json'), JSON.stringify({ namespace: 'citadel', pid: 4201, pipePath: '\\\\.\\pipe\\citadel-pipe' }));
    assert.equal(resolveClientPipe({}, rtDir, { isAliveFn: pid => pid === 4201 }), '\\\\.\\pipe\\citadel-pipe');
    // Explicit --namespace remains strictly isolated
    assert.notEqual(resolveClientPipe({ namespace: 'other' }, rtDir, { isAliveFn: pid => pid === 4201 }), '\\\\.\\pipe\\citadel-pipe');
    // Multiple live namespaces fail closed with an explicit message
    writeFileSync(join(rtDir, 'active-connector-beta.json'), JSON.stringify({ namespace: 'beta', pid: 4202, pipePath: '\\\\.\\pipe\\beta-pipe' }));
    assert.throws(
      () => resolveClientPipe({}, rtDir, { isAliveFn: pid => pid === 4201 || pid === 4202 }),
      /Multiple live Gateway namespaces detected \(beta, citadel\)/u,
    );

    // 2. Coalesced steady-state venues.renew heartbeats avoid redundant gateway-state.json disk rewrites!
    let now = Date.parse('2026-12-26T00:00:00.000Z');
    const store = createGatewayStateStore({ statePath: join(tmp, 'state.json'), nowMs: () => now });
    store.upsertMachine({ machineId: 'h1', status: 'online', generation: 1 });
    store.upsertMachine({ machineId: 'a1', status: 'online', generation: 1 });
    store.upsertHost({ hostId: 'host-1', machineId: 'h1', service: 'ahp-host', status: 'online', harnessMode: 'checkout-free', owner: 'op@example.com' });
    store.upsertSession({
      sessionId: 'sess-roll-1',
      machineId: 'h1',
      provider: 'ahp',
      status: 'active',
      owner: 'op@example.com',
      title: 'Rollout Test',
      metadata: { hostId: 'host-1', sessionUri: 'ahp-session:/sess-roll-1' },
    });
    store.upsertVenue({ venueId: 'v-1', machineId: 'a1', kind: 'dynamic', prefix: 'demo_wt', workspace: '/w', owner: 'op@example.com', venueModelRequests: 0 });
    const att = store.attachVenue({ sessionId: 'sess-roll-1', hostId: 'host-1', venueId: 'v-1', prefix: 'custom_p', owner: 'op@example.com', ttlSec: 3600, runtimeConfirmed: true });
    store.upsertClaim({ sessionId: 'sess-roll-1', resourceKind: 'worktree', resourceId: 'wt-1', machineId: 'a1', venueId: 'v-1', dirtyState: 'dirty', owner: 'op@example.com' });

    // First renewal sets initial connectivity (persists because health changed from undefined -> connected)
    store.renewAttachmentLease({ attachmentId: att.attachmentId, ttlSec: 3600, health: 'connected' });
    const revAfterFirst = store.revision;
    // Steady-state heartbeat 10s later with same health & <60s lease delta MUST NOT bump disk revision!
    now += 10_000;
    const hb = store.renewAttachmentLease({ attachmentId: att.attachmentId, ttlSec: 3600, health: 'connected' });
    assert.equal(store.revision, revAfterFirst);
    assert.equal(hb.connectivity.health, 'connected');
    // Health transition (connected -> reconnecting) MUST persist immediately!
    now += 1000;
    store.renewAttachmentLease({ attachmentId: att.attachmentId, ttlSec: 3600, health: 'reconnecting', reconnectCount: 1, lastError: 'drop' });
    assert.equal(store.revision, revAfterFirst + 1);

    // 3. Coordinated rollout.pause -> rollout.resume preserves claims, saves exact prefixes, drains Host & Allocator, and restores cleanly!
    const rpcCalls = [];
    const openHubStream = async ({ service }) => {
      let onDataCb = null;
      return {
        ok: true,
        providerMachineId: service === 'ahp-host' ? 'h1' : 'a1',
        providerRole: 'provider',
        providerGeneration: 1,
        stream: {
          onData(fn) { onDataCb = fn; },
          onClose() {},
          end() {},
          write(buf) {
            const req = JSON.parse(buf.toString('utf8').trim());
            rpcCalls.push({ service, op: req.op, req });
            let reply = { ok: true };
            if (req.op === 'host.drain') reply = { ok: true, drained: true, timedOut: false, pausedSessionIds: ['sess-roll-1'] };
            else if (req.op === 'allocator.drain') reply = { ok: true, drained: true, drainedVenues: [] };
            else if (req.op === 'session.resume') reply = { ok: true, sessionId: req.sessionId, sessionUri: `ahp-session:/${req.sessionId}` };
            setImmediate(() => onDataCb && onDataCb(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')));
          },
        },
      };
    };
    const cp = createControlPlane({
      stateStore: store,
      listLiveProviders: ({ service, machineId } = {}) => {
        const all = [
          { service: 'ahp-host', role: 'provider', machineId: 'h1', generation: 1 },
          { service: 'venue-allocator', role: 'provider', machineId: 'a1', generation: 1 },
          { service: 'venue', role: 'provider', machineId: 'a1', generation: 1 },
        ];
        return all.filter(p => (!service || p.service === service) && (!machineId || p.machineId === machineId));
      },
      openHubStream,
    });
    const actor = { principal: 'op@example.com', roles: ['admin'] };

    const pauseRes = await cp.dispatch({ op: 'rollout.pause', params: { hostId: 'host-1', machineId: 'a1', waitIdleMs: 5000, reason: 'copilot-rev' } }, actor);
    assert.equal(pauseRes.ok, true);
    assert.deepEqual(pauseRes.result.pausedSessionIds, ['sess-roll-1']);
    assert.equal(store.getHost('host-1').status, 'draining');
    assert.equal(store.getSession('sess-roll-1').status, 'suspended');
    assert.equal(store.getSession('sess-roll-1').metadata.pauseKind, 'upgrade');
    assert.equal(store.listClaims({ sessionId: 'sess-roll-1' })[0].status, 'requires-settlement', 'Dirty claim must stay preserved across upgrade pause');
    assert.ok(rpcCalls.some(c => c.op === 'host.drain'));
    assert.ok(rpcCalls.some(c => c.op === 'allocator.drain'));

    const resumeRes = await cp.dispatch({ op: 'rollout.resume', params: { hostId: 'host-1', machineId: 'a1' } }, actor);
    assert.equal(resumeRes.ok, true);
    assert.deepEqual(resumeRes.result.resumedSessionIds, ['sess-roll-1']);
    assert.equal(store.getHost('host-1').status, 'online');
    assert.equal(store.getSession('sess-roll-1').status, 'active');
    assert.equal(store.getSession('sess-roll-1').metadata.pauseKind, null);
    const reattached = store.listAttachments({ sessionId: 'sess-roll-1', status: 'attached' });
    assert.equal(reattached.length, 1);
    assert.equal(reattached[0].prefix, 'custom_p', 'rollout.resume must preserve exact prior Venue prefix');

    const uiHtml = renderObservatoryHtml({ title: 'Upgrade UI', namespace: 'demo' });
    assert.match(uiHtml, /Upgrading · Paused/u);

    store.close();
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('Web UI layout containment invariants prevent sidebar, drawer, toolbar, and observatory button clipping', () => {
  const html = renderObservatoryHtml({ title: 'Layout Check', namespace: 'demo', authMode: 'sso' });
  // Grid tracks must use minmax(0, ...) so long <select> options cannot blow past the 330px sidebar and clip buttons.
  assert.match(html, /#view-workbench\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*330px\)\s+minmax\(0,\s*1fr\)/u);
  assert.match(html, /\.sidebar-top\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/u);
  assert.match(html, /\.create-drawer\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/u);
  assert.match(html, /label\.field\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/u);
  // Header and Observatory action bars must wrap on narrow/mobile viewports without slicing buttons.
  assert.match(html, /header\s*\{[^}]*flex-wrap:\s*wrap/u);
  assert.match(html, /\.obs-header\s*\{[^}]*flex-wrap:\s*wrap/u);
  assert.match(html, /\.obs-grid\s*\{[^}]*minmax\(min\(420px,\s*100%\),\s*1fr\)/u);
  assert.match(html, /\.create-drawer-actions\s*\{[^}]*flex-wrap:\s*wrap/u);
  // Mobile @media override must appear after base .workspace rule so it wins the CSS cascade.
  const baseWorkspaceIdx = html.indexOf('.workspace {');
  const mobileWbIdx = html.indexOf('#view-workbench.active { display: flex; flex-direction: column;');
  assert.ok(baseWorkspaceIdx !== -1 && mobileWbIdx > baseWorkspaceIdx);
  // Public placeholders must stay org-neutral.
  assert.match(html, /Fix login in my-service/u);
  assert.match(html, /Connect my-repo/u);
  // Create drawer uses explicit JS validation (novalidate) and Auto least-loaded Host spreading.
  assert.match(html, /id="form-worktree-session"\s+novalidate/u);
  assert.match(html, /hostId === '__auto__'/u);
});

test('[os-boundary] Location-agnostic session state export/import and cross-host sessions.resume migration', async () => {
  const { exportSessionStateFiles, importSessionStateFiles } = await import('../modules/ahp/host-runtime.mjs');
  const tmp = mkdtempSync(join(tmpdir(), 'aperture-migrate-'));
  try {
    const srcBase = join(tmp, 'host-a-state');
    const dstBase = join(tmp, 'host-b-state');
    const sid = 'sess-migrate-1';
    const sessDir = join(srcBase, 'session-state', sid);
    mkdirSync(join(sessDir, 'checkpoints'), { recursive: true });
    writeFileSync(join(sessDir, 'events.jsonl'), '{"type":"turn","text":"PORTAL-CAKE-42"}\n');
    writeFileSync(join(sessDir, 'workspace.yaml'), 'id: sess-migrate-1\ncwd: /workspace\n');
    writeFileSync(join(sessDir, 'checkpoints', 'index.md'), '# Index\n');
    writeFileSync(join(sessDir, 'inuse.1.lock'), '1');
    writeFileSync(join(sessDir, 'inuse.1.hold'), '');

    const exported = exportSessionStateFiles(srcBase, sid);
    assert.equal(exported.fileCount, 3, 'lock/hold files must be excluded from portable state export');
    assert.ok(exported.files.every(f => !f.relPath.endsWith('.lock') && !f.relPath.endsWith('.hold')));

    // Path traversal must be rejected on import
    assert.throws(
      () => importSessionStateFiles(dstBase, sid, [{ relPath: '../escape.txt', contentBase64: Buffer.from('x').toString('base64') }]),
      /escapes destination root/u,
    );

    const imported = importSessionStateFiles(dstBase, sid, exported.files);
    assert.equal(imported.written, 3);
    assert.equal(imported.bundleSha256, exported.bundleSha256);
    assert.equal(readFileSync(join(dstBase, 'session-state', sid, 'events.jsonl'), 'utf8'), '{"type":"turn","text":"PORTAL-CAKE-42"}\n');

    // Atomic snapshot replacement removes stale files on subsequent A->B->A re-imports.
    writeFileSync(join(dstBase, 'session-state', sid, 'stale-obsolete.txt'), 'old');
    importSessionStateFiles(dstBase, sid, exported.files);
    assert.equal(existsSync(join(dstBase, 'session-state', sid, 'stale-obsolete.txt')), false);

    // Crash recovery restores stranded .import-backup-* directory if process died mid-swap.
    const { recoverInterruptedSessionSwaps, readImportTransferLedger, recordImportTransferLedger } = await import('../modules/ahp/host-runtime.mjs');
    const strandedBackup = join(dstBase, 'session-state', `.import-backup-${sid}-9999.deadbeef`);
    mkdirSync(strandedBackup, { recursive: true });
    writeFileSync(join(strandedBackup, 'events.jsonl'), '{"recovered":true}\n');
    rmSync(join(dstBase, 'session-state', sid), { recursive: true, force: true });
    const recov = recoverInterruptedSessionSwaps(dstBase, sid);
    assert.deepEqual(recov.restored, [sid]);
    assert.equal(readFileSync(join(dstBase, 'session-state', sid, 'events.jsonl'), 'utf8'), '{"recovered":true}\n');

    // Cross-release state contract on import transfer ledger: N-1 legacy read, N+1 unknown-field preservation on RMW, and v2 refusal.
    const ledgerDir = join(dstBase, 'aperture-import-ledger');
    mkdirSync(ledgerDir, { recursive: true });
    const ledgerFile = join(ledgerDir, `${sid}.json`);
    // N-1 legacy unversioned file + N+1 unknown field preserved on update:
    writeFileSync(ledgerFile, JSON.stringify({
      transfers: [{ transferId: 'tx-legacy', bundleSha256: 'abc123', futureEntryNote: 'keep-me' }],
      lastBundleSha256: 'abc123',
      futureTopLevelFlag: { nested: 42 },
    }));
    const nMinus1 = readImportTransferLedger(dstBase, sid);
    assert.equal(nMinus1.raw.schemaVersion, 1);
    assert.equal(nMinus1.transfers[0].transferId, 'tx-legacy');
    const updatedLedger = recordImportTransferLedger(dstBase, sid, { transferId: 'tx-new', bundleSha256: exported.bundleSha256 });
    assert.equal(updatedLedger.schemaVersion, 1);
    assert.deepEqual(updatedLedger.futureTopLevelFlag, { nested: 42 });
    assert.equal(updatedLedger.transfers.find(t => t.transferId === 'tx-legacy')?.futureEntryNote, 'keep-me');
    // Breaking schemaVersion 2 must be refused on both read and write without overwriting!
    writeFileSync(ledgerFile, JSON.stringify({ schemaVersion: 2, transfers: [], futureBreaking: true }));
    assert.throws(() => readImportTransferLedger(dstBase, sid), /Unsupported schemaVersion 2/u);
    assert.throws(() => recordImportTransferLedger(dstBase, sid, { transferId: 'tx-v2', bundleSha256: 'def456' }), /Unsupported schemaVersion 2/u);
    assert.equal(JSON.parse(readFileSync(ledgerFile, 'utf8')).schemaVersion, 2);

    // Control plane sessions.resume with targetHostId migrates suspended session from host-a -> host-b and reattaches Venues!
    const store = createGatewayStateStore({ statePath: join(tmp, 'state.json') });
    store.upsertHost({ hostId: 'host-a', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online', metadata: { controlService: 'ahp-host-control' } });
    store.upsertHost({ hostId: 'host-b', machineId: 'node-b', service: 'ahp-host', role: 'provider', status: 'online', metadata: { controlService: 'ahp-host-control' } });
    store.upsertVenue({ venueId: 'v-1', machineId: 'alloc-1', kind: 'dynamic', state: 'available', prefix: 'repo_one', workspace: '/srv/wt/1', metadata: { venueService: 'venue', venueRole: 'provider' } });
    store.upsertSession({
      sessionId: sid,
      machineId: 'node-a',
      owner: 'op@example.com',
      provider: 'ahp',
      status: 'active',
      metadata: { hostId: 'host-a', suspendedVenues: [{ venueId: 'v-1', prefix: 'repo_one' }] },
    });

    const rpcLog = [];
    let targetOnline = true;
    let targetCloseAcknowledged = false;
    const cp = createControlPlane({
      stateStore: store,
      listLiveProviders: () => [
        { service: 'ahp-host', role: 'provider', machineId: 'node-a', generation: 1 },
        { service: 'ahp-host-control', role: 'provider', machineId: 'node-a', generation: 1, registrationId: 'control-a', metadata: { hostId: 'host-a' } },
        ...(targetOnline ? [
          { service: 'ahp-host', role: 'provider', machineId: 'node-b', generation: 1 },
          { service: 'ahp-host-control', role: 'provider', machineId: 'node-b', generation: 1, registrationId: 'control-b', metadata: { hostId: 'host-b' } },
        ] : []),
        { service: 'venue', role: 'provider', machineId: 'alloc-1', generation: 1 },
      ],
      openHubStream: async ({ service, machineId, registrationId }) => {
        let onDataCb = null;
        return {
          ok: true,
          providerMachineId: machineId,
          providerRole: 'provider',
          providerGeneration: 1,
          providerRegistrationId: registrationId ?? `${service}-${machineId}`,
          stream: {
            onData(fn) { onDataCb = fn; },
            onClose() {},
            end() {},
            write(buf) {
              const req = JSON.parse(buf.toString('utf8').trim());
              rpcLog.push({ service, machineId, op: req.op, transferId: req.transferId || null });
              let reply = { ok: true };
              if (req.op === 'session.state.export') reply = { ok: true, ...exported };
              else if (req.op === 'session.state.import') reply = { ok: true, written: req.files.length, totalBytes: exported.totalBytes };
              else if (req.op === 'session.resume') reply = { ok: true, sessionId: req.sessionId, sessionUri: `ahp-session:/${req.sessionId}` };
              else if (req.op === 'session.close') reply = {
                ok: machineId !== 'node-b' || targetCloseAcknowledged,
                closed: machineId !== 'node-b' || targetCloseAcknowledged,
                sessionId: req.sessionId,
                terminalBoundary: {
                  sourceId: req.sessionId, scopeKey: 'default', sourceGeneration: 1,
                  terminalPosition: machineId === 'node-b' ? 64 : 32,
                },
              };
              else if (req.op === 'venue.attach') reply = { ok: true, attached: true, prefix: req.prefix, tools: ['repo_one_view'] };
              setImmediate(() => onDataCb && onDataCb(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')));
            },
          },
        };
      },
    });
    const actor = { principal: 'op@example.com', roles: ['admin'] };

    // Active session cannot be migrated without suspending first
    const activeErr = await cp.dispatch({ op: 'sessions.resume', params: { sessionId: sid, targetHostId: 'host-b' } }, actor);
    assert.equal(activeErr.ok, false);
    assert.equal(activeErr.code, 'conflict');

    // Pre-transfer interrupted fence (migrationStateTransferred: false) with offline target is cleared by sessions.stop
    // so the preserved source session can be recovered on host-a.
    store.updateSessionStatus(sid, {
      status: 'suspended',
      metadata: {
        ...(store.getSession(sid)?.metadata || {}),
        pendingMigrationTargetHostId: 'host-b',
        migrationStateTransferred: false,
        migrationTransferId: 'tx-interrupted-1',
      },
    });
    targetOnline = false;
    const stopInterrupted = await cp.dispatch({ op: 'sessions.stop', params: { sessionId: sid, reason: 'abort-pre-transfer' } }, actor);
    assert.equal(stopInterrupted.ok, true);
    assert.equal(stopInterrupted.result.session.metadata.pendingMigrationTargetHostId, null);
    assert.equal(stopInterrupted.result.session.metadata.migrationTransferId, null);
    targetOnline = true;
    rpcLog.length = 0;

    // Suspend session, then migrate to host-b in one call!
    store.updateSessionStatus(sid, { status: 'suspended' });
    const mig = await cp.dispatch({ op: 'sessions.resume', params: { sessionId: sid, targetHostId: 'host-b', reattachVenues: true } }, actor);
    assert.equal(mig.ok, true);
    assert.equal(mig.result.session.status, 'active');
    assert.equal(mig.result.session.machineId, 'node-b');
    assert.equal(mig.result.session.metadata.hostId, 'host-b');
    assert.equal(mig.result.session.metadata.previousHostId, 'host-a');
    assert.equal(mig.result.session.metadata.migrationTransferId, null);
    assert.equal(mig.result.attachments.length, 1);
    assert.equal(mig.result.attachments[0].status, 'attached');
    assert.deepEqual(
      rpcLog.map(r => `${r.machineId}:${r.op}`),
      ['node-a:session.state.export', 'node-b:session.state.import', 'node-b:session.resume', 'alloc-1:venue.attach'],
    );
    assert.ok(rpcLog[1].transferId && rpcLog[1].transferId.length >= 16, 'session.state.import must receive a unique transferId');

    // An interrupted post-transfer migration must retain its fence until both Hosts acknowledge close.
    store.migrateSessionHost(sid, { machineId: 'node-a', status: 'suspended', metadata: {
      hostId: 'host-a', pendingMigrationTargetHostId: 'host-b', migrationStateTransferred: true, migrationTransferId: 'tx-close',
    } });
    const retire = await cp.dispatch({ op: 'sessions.retireIdle', params: { sessionId: sid } }, actor);
    assert.equal(retire.result.evaluation.reason, 'session-migration-pending');
    const close = () => cp.dispatch({ op: 'sessions.close', params: { sessionId: sid } }, actor);
    assert.equal((await close()).code, 'host-unreachable');
    assert.equal(store.getSession(sid).status, 'draining');
    assert.equal(store.getSession(sid).metadata.pendingMigrationTargetHostId, 'host-b');
    targetCloseAcknowledged = true;
    const closed = await close();
    assert.equal(closed.ok, true, closed.message);
    assert.equal(closed.result.session.metadata.terminalBoundary.terminalPosition, 64);
    assert.equal(closed.result.session.metadata.pendingMigrationTargetHostId, null);
    assert.equal(closed.result.session.metadata.migrationStateTransferred, false);
    store.close();
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

