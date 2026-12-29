import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createForgeAdapterRegistry, runWithForgeRequestContext } from '../modules/gateway/forge-adapters.mjs';
import { normalizeForgeRepo, normalizePrId, strengthenPrProfile } from '../modules/gateway/forge-normalize.mjs';
import { openForgeStore } from '../modules/gateway/forge-store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const github = normalizeForgeRepo('https://github.com/example/app');
const gitea = normalizeForgeRepo('https://forge.example.org/example/app', { defaultForgeKind: 'gitea' });
const ado = normalizeForgeRepo('https://dev.azure.com/example/project/_git/app');
const prPayload = {
  number: 1, title: 'Add a feature', state: 'open', user: { id: 41, login: 'author' },
  head: { ref: 'feature', sha: 'head-sha' }, base: { ref: 'main' },
};
const response = (value, status = 200) => Response.json(value, { status });

function registry(repo, fetchFn, resolveVaultCredential = async () => ({ token: 'fixture-token' })) {
  return createForgeAdapterRegistry({
    accountBindings: { [repo.repoKey]: 'vault:example' }, fetchFn, resolveVaultCredential,
  });
}

test('partial PR policy retains self-merge and a disabled blocking-thread gate', () => {
  const profile = strengthenPrProfile({
    mergePolicy: 'self-merge', requiredApprovals: 0, requireZeroBlockingThreads: false,
  }, { requiredChecks: ['validate'] });
  assert.equal(profile.mergePolicy, 'self-merge');
  assert.equal(profile.requireZeroBlockingThreads, false);
  assert.equal(profile.requiredApprovals, 0);
  assert.deepEqual(profile.requiredChecks, ['validate']);
});

test('public write surfaces reject registered private references before publishing', async () => {
  const writes = [];
  const adapterRegistry = registry(github, async (url, { method }) => {
    writes.push([url, method]);
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ cloneUrl: 'https://code.example.org/private/service', forgeKind: 'gitea', visibility: 'private' });
    const options = { repo: github.repoKey, title: prPayload.title, headRef: 'feature' };
    const blocked = { code: 'visibility-violation' };
    await assert.rejects(store.openPr({ ...options, title: 'Related to code.example.org/private/service' }), blocked);
    assert.equal(writes.length, 0);
    const { pr } = await store.openPr({ ...options, body: 'Public URL: https://github.com/example/app' });
    const { prId } = pr;
    await assert.rejects(store.updatePr({ prId, body: 'See `gitea:code.example.org/private/service`.' }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: 'See https://code.example.org/private/s%65rvice/pulls/2' }), blocked);
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body: 'See private/service.' }), blocked);
    await assert.rejects(store.submitPrReview({
      prId, reviewer: 'other', verdict: 'comment', comments: [{ path: 'x', line: 1, body: 'See code.example.org/private/service.git' }],
    }), blocked);
    assert.equal(writes.length, 1);
  } finally { store.close(); }
});

test('GitHub verifies the forge author before approval and keeps acknowledged reply IDs', async () => {
  const targets = [];
  let inlinePosts = 0, discussionPosts = 0, reviewPosts = 0;
  let graphAvailable = false;
  let merged = false;
  let mergeRequests = 0;
  const adapterRegistry = registry(github, async (url, { method }) => {
    if (url === 'https://api.github.com/user') return response({ id: 41, login: 'renamed-author' });
    if (url === 'https://api.github.com/graphql') {
      return graphAvailable
        ? response({ data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } })
        : response({ message: 'Unavailable' }, 503);
    }
    const { pathname } = new URL(url);
    if (pathname.endsWith('/merge')) {
      mergeRequests++;
      merged = true;
      throw new Error('Response lost');
    }
    if (pathname.endsWith('/reviews')) {
      if (method === 'POST') reviewPosts++;
      return response([]);
    }
    if (pathname.endsWith('/pulls/1/comments')) {
      inlinePosts++;
      return response({ id: 50 });
    }
    if (pathname.endsWith('/issues/1/comments')) {
      if (method === 'POST') {
        discussionPosts++;
        return response({ id: 51 });
      }
      return response([{ id: 51, body: 'Flat comment' }]);
    }
    if (pathname.includes('/commits/')) return response([]);
    return response(merged ? { ...prPayload, state: 'closed', merged, merge_commit_sha: 'merged-sha' } : prPayload);
  }, async ({ bindingId, targetUrl }) => {
    assert.equal(bindingId, 'example');
    targets.push(targetUrl);
    return { token: 'fixture-token', username: 'unrelated-vault-label' };
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
    const { pr: { prId } } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-a' });
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'worker', verdict: 'approve' }), { code: 'self-approval-forbidden' });
    assert.equal(reviewPosts, 0);
    const inline = { prId, path: 'file.mjs', line: 3, body: 'Inline comment', idempotencyKey: 'inline' };
    assert.equal((await store.replyToPrThread(inline)).thread.threadId, 'gh-thr-50');
    assert.equal((await store.replyToPrThread(inline)).thread.threadId, 'gh-thr-50');
    assert.equal(inlinePosts, 1);
    const flat = await store.replyToPrThread({ prId, threadId: 'gh-disc-7', body: 'Flat comment' });
    assert.equal(flat.thread.threadId, 'gh-disc-51');
    graphAvailable = true;
    assert.ok((await store.getPr(prId, { refresh: true })).pr.threads.some(t => t.threadId === flat.thread.threadId));
    assert.equal(discussionPosts, 1);
    assert.ok(targets.includes('https://api.github.com/repos/example/app/pulls/1/comments'));
    assert.ok(targets.includes('https://api.github.com/graphql'));
    assert.ok(targets.includes('https://api.github.com/user'));
    const merge = { prId, idempotencyKey: 'merge-1' };
    await assert.rejects(store.mergePr(merge), /Response lost/u);
    const retry = await store.mergePr(merge);
    assert.equal(retry.alreadyMerged, true);
    assert.equal(retry.pr.mergeSha, 'merged-sha');
    assert.equal(retry.claim.settledReason, 'pr-merged');
    assert.equal(mergeRequests, 1);
  } finally { store.close(); }
});

test('Gitea retains acknowledged writes when native comment discovery fails', async () => {
  let posts = 0;
  const store = openForgeStore(':memory:', { adapterRegistry: registry(gitea, async (url, { method }) => {
    if (url.endsWith('/reviews') && method === 'POST') return response({ id: ++posts, user: { login: 'reviewer' } }, 201);
    if (/\/reviews\/\d+\/comments$/u.test(url)) return response({ message: 'Unavailable' }, 503);
    return response(prPayload);
  }) });
  try {
    store.upsertRepo(gitea);
    const { pr: { prId } } = await store.openPr({ repo: gitea.repoKey, title: 'Feature', headRef: 'feature' });
    const inline = { path: 'source.mjs', line: 3, body: 'Inline comment' };
    const reply = { prId, ...inline, idempotencyKey: 'reply' };
    const review = { prId, reviewer: 'worker', verdict: 'comment', comments: [inline], idempotencyKey: 'review' };
    assert.equal((await store.replyToPrThread(reply)).thread.threadId, 'gt-rev-pending-1');
    assert.equal((await store.replyToPrThread(reply)).thread.threadId, 'gt-rev-pending-1');
    assert.equal((await store.submitPrReview(review)).review.reviewId, '2');
    assert.equal((await store.submitPrReview(review)).review.reviewId, '2');
    assert.equal(posts, 2);
  } finally { store.close(); }
});

test('ADO resumes at the first unacknowledged write after reopening the store', async () => {
  const calls = [];
  const basic = Buffer.from('example:fixture').toString('base64');
  let failLast = true;
  const adapterRegistry = registry(ado, async (url, { method, body, headers }) => {
    assert.equal(headers.Authorization, `Basic ${basic}`);
    if (url.includes('/connectionData?')) return response({ authenticatedUser: { id: 'reviewer-id' } });
    if (method === 'PUT') {
      calls.push('vote');
      return response({ id: 'reviewer-id', uniqueName: 'reviewer' });
    }
    if (url.includes('/threads?')) {
      const text = JSON.parse(body).comments[0].content;
      calls.push(text);
      if (text === 'Second' && failLast) return response({ message: 'Unavailable' }, 503);
      return response({ id: calls.length, comments: [{ id: 1 }] });
    }
    return response({ pullRequestId: 1, title: 'Feature', status: 'active', createdBy: { id: 'author-id' } });
  }, async () => ({ scheme: 'Basic', token: basic }));
  const dir = mkdtempSync(join(tmpdir(), 'forge-checkpoint-'));
  const file = join(dir, 'forges.sqlite');
  let store = openForgeStore(file, { adapterRegistry });
  try {
    store.upsertRepo(ado);
    const { pr: { prId } } = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature' });
    const request = {
      prId, reviewer: 'worker', verdict: 'request-changes', body: 'Body', idempotencyKey: 'ado-review',
      comments: [{ path: 'one', line: 1, body: 'First' }, { path: 'two', line: 1, body: 'Second' }],
    };
    await assert.rejects(store.submitPrReview(request), /Unavailable/u);
    store.close();
    failLast = false;
    store = openForgeStore(file, { adapterRegistry });
    assert.equal((await store.submitPrReview(request)).pr.threads.length, 3);
    await store.submitPrReview(request);
    assert.deepEqual(calls, ['vote', 'Body', 'First', 'Second', 'Second']);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('forge polling needs write access and settles the central Thread-owned claim', async () => {
  const state = createGatewayStateStore({ statePath: null, standby: true });
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  store.bindGatewayState(state);
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
  const writer = { principal: 'writer', roles: ['admin'] };
  const reader = { principal: 'reader', roles: ['state-reader'] };
  const dispatch = (op, params, actor = writer) => control.dispatch({ op, params }, actor);
  try {
    assert.equal((await dispatch('repos.upsert', github)).code, 'standby-writer');
    state.promoteToWriter();
    assert.equal((await dispatch('repos.upsert', github)).ok, true);
    const opened = await dispatch('prs.open', { repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const { pr: { prId }, claim } = opened.result;
    const snapshot = await dispatch('observatory.snapshot', {});
    const record = snapshot.result.claims.find(c => c.claimId === claim.claimId);
    assert.equal(record.sessionId, 'thread-1');
    assert.equal(record.metadata.prId, prId);
    assert.equal((await dispatch('prs.wait', { prId }, reader)).code, 'forbidden');
    assert.equal((await dispatch('prs.get', { prId, refresh: true }, reader)).code, 'forbidden');
    assert.equal((await dispatch('prs.get', { prId }, reader)).ok, true);
    state.upsertSession({ sessionId: 'thread-2', machineId: 'example-machine', owner: 'writer' });
    const transfer = await dispatch('claims.transfer', { claimId: claim.claimId, toSessionId: 'thread-2' });
    assert.equal(transfer.ok, true, transfer.message);
    assert.equal((await dispatch('prs.list', { threadId: 'thread-1' })).result.prs.length, 0);
    assert.equal((await dispatch('prs.list', { threadId: 'thread-2' })).result.prs[0].prId, prId);
    assert.equal((await dispatch('prs.get', { prId })).result.pr.threadId, 'thread-2');
    await dispatch('prs.update', { prId, state: 'closed' });
    const settled = (await dispatch('claims.list', {})).result.find(c => c.claimId === transfer.result.claim.claimId);
    assert.equal(settled.settlementReason, 'pr-closed');
    store.cancelWaits();
    assert.equal((await dispatch('prs.open', { repo: github.repoKey, title: 'Another feature', headRef: 'more' })).code, 'standby-writer');
  } finally {
    store.close();
    state.close();
  }
});

test('Hub Vault streams use the requester machine policy and preserve split UTF-8', async () => {
  const seen = [];
  const forgeServer = createServer((req, res) => {
    seen.push({ url: req.url, authorization: req.headers.authorization });
    res.writeHead(201, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(prPayload));
  });
  await new Promise(resolve => forgeServer.listen(0, '127.0.0.1', resolve));
  const forgePort = forgeServer.address().port;
  const repo = normalizeForgeRepo(`http://127.0.0.1:${forgePort}/example/app`, { defaultForgeKind: 'gitea' });
  const actors = {
    writer: { principal: 'writer', roles: ['admin'] },
    worker: { principal: 'worker', roles: ['gateway-client'], allowedMachines: ['vault-node'] },
    limited: { principal: 'limited', roles: ['gateway-client'], allowedMachines: ['other-node'] },
    unowned: { principal: 'unowned', roles: ['gateway-client'], allowedMachines: ['vault-node'] },
  };
  const hub = createGatewayHub({
    stateStore: createGatewayStateStore({ statePath: null }),
    statePolicy: { machineOwners: { 'vault-node': 'worker' } },
    verifyAuth: async ({ auth }) => ({ ok: Boolean(actors[auth.token]), ...actors[auth.token] }),
    forgeStorePath: ':memory:',
    forgeAccountBindings: { [repo.repoKey]: 'vault:example' },
  });
  const { port } = await hub.listen();
  const provider = createGatewayConnector({
    machineId: 'vault-node', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'worker' },
  });
  let lookup;
  let consumer;
  const token = 'caf\u00e9';
  try {
    await provider.start();
    await provider.registerProvider({
      service: 'vault', role: 'authority',
      onStream(stream, context) {
        consumer = context.consumerPrincipal;
        stream.onData(chunk => {
          lookup = JSON.parse(chunk.toString('utf8'));
          const reply = Buffer.from(JSON.stringify({ ok: true, token, scheme: 'token' }) + '\n', 'utf8');
          const splitAt = reply.indexOf(Buffer.from('\u00e9')) + 1;
          stream.write(reply.subarray(0, splitAt));
          stream.write(reply.subarray(splitAt));
        });
        return { ok: true };
      },
    });
    const rpc = async (op, params, actor) => (await fetch(`http://127.0.0.1:${port}/api/v1/rpc`, {
      method: 'POST', headers: { Authorization: `Bearer ${actor}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ op, params }),
    })).json();
    const registered = await rpc('repos.upsert', repo, 'writer');
    assert.equal(registered.ok, true, registered.message);
    const args = { repo: repo.repoKey, title: 'Feature', headRef: 'feature' };
    assert.equal((await rpc('prs.open', args, 'limited')).code, 'forbidden');
    assert.equal((await rpc('prs.open', args, 'unowned')).code, 'forbidden');
    assert.equal(lookup, undefined);
    const opened = await rpc('prs.open', args, 'worker');
    assert.equal(opened.ok, true, opened.message);
    assert.equal(consumer, 'worker');
    assert.equal(lookup.bindingId, 'example');
    assert.equal(lookup.targetUrl, `http://127.0.0.1:${forgePort}/api/v1/repos/example/app/pulls`);
    assert.deepEqual(seen, [{ url: '/api/v1/repos/example/app/pulls', authorization: `token ${token}` }]);
  } finally {
    await provider.close();
    await hub.close();
    await new Promise(resolve => forgeServer.close(resolve));
  }
});

test('a long forge cooldown survives waiter turnover', async () => {
  let now = Date.now();
  let attempts = 0;
  const keepAlive = setInterval(() => {}, 100);
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true, nowMs: () => now });
  try {
    store.upsertRepo(github);
    const { pr: { prId }, cursor } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    const wait = () => store.waitForPrEvents({
      prId, sinceCursor: cursor, timeoutMs: 15, pollIntervalMs: 50,
      refreshFn() {
        attempts++;
        if (attempts === 1) throw Object.assign(new Error('Rate limited'), { retryAfterMs: 100_000, status: 429 });
      },
    });
    await wait();
    assert.equal(attempts, 1);
    now += 61_000;
    await wait();
    assert.equal(attempts, 1);
    now += 40_000;
    await wait();
    assert.equal(attempts, 2);
  } finally {
    clearInterval(keepAlive);
    store.close();
  }
});

test('different PRs share a production polling budget when they use one binding', async () => {
  let nextNumber = 0;
  const refreshes = [];
  const keepAlive = setInterval(() => {}, 100);
  const customAdapters = { github: {
    async openPr(repo) {
      const number = ++nextNumber;
      return { ...prPayload, ...normalizePrId(repo, number) };
    },
    async getPr(repo, number) {
      refreshes.push(number);
      return { ...prPayload, ...normalizePrId(repo, number) };
    },
  } };
  const adapterRegistry = createForgeAdapterRegistry({ customAdapters, accountBindings: { [github.repoKey]: 'example' } });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo(github);
    const open = headRef => store.openPr({ repo: github.repoKey, title: 'Feature', headRef });
    const [one, two] = await Promise.all([open('one'), open('two')]);
    const wait = ({ pr, cursor }) => store.waitForPrEvents({ prId: pr.prId, sinceCursor: cursor, timeoutMs: 15 });
    await Promise.all([wait(one), wait(two)]);
    assert.equal(refreshes.length, 1);
  } finally {
    clearInterval(keepAlive);
    store.close();
  }
});

test('forge deadlines and shutdown cancel pending reads', async () => {
  let started;
  const keepAlive = setInterval(() => {}, 100);
  const adapterRegistry = registry(github, async (_url, { method, signal }) => {
    if (method === 'POST') return response(prPayload);
    started?.();
    return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    const adapter = adapterRegistry.getAdapter(github);
    await assert.rejects(
      runWithForgeRequestContext({ timeoutMs: 15 }, () => adapter.getPr(github, 1)),
      { name: 'TimeoutError' },
    );
    store.upsertRepo(github);
    const { pr: { prId } } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    const fetchStarted = new Promise(resolve => { started = resolve; });
    const pending = store.syncPrBackground(prId);
    await fetchStarted;
    store.cancelWaits();
    await assert.rejects(pending, { name: 'AbortError' });
  } finally {
    clearInterval(keepAlive);
    store.close();
  }
});
