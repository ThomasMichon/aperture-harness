import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { normalizeRepoKey } from '../modules/gateway/blueprint.mjs';
import { makeSnapshotStagingPrivate, snapshotSqliteDatabase } from '../modules/gateway/forum-store.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createForgeAdapterRegistry, runWithForgeRequestContext } from '../modules/gateway/forge-adapters.mjs';
import { assertSafeVaultBindingId, containsForgeCredential, extractForgeLinkUrls, normalizeForgeRepo, normalizePrId, strengthenPrProfile } from '../modules/gateway/forge-normalize.mjs';
import { openForgeStore } from '../modules/gateway/forge-store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore, restoreGatewayStateBackup } from '../modules/gateway/state-store.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';

const github = normalizeForgeRepo('https://github.com/example/app');
const gitea = normalizeForgeRepo('https://forge.example.org/example/app', { defaultForgeKind: 'gitea' });
const ado = normalizeForgeRepo('https://dev.azure.com/example/project/_git/app');
const adoRevision = { lastMergeSourceCommit: { commitId: 'head-sha' }, targetRefName: 'refs/heads/main' };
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

function seedPrBranch(state, repoKey, sessionId) {
  const { machineId, owner } = state.getSession(sessionId);
  return state.upsertClaim({
    sessionId, machineId, owner, resourceKind: 'worktree', resourceId: `worktree-${sessionId}`, repo: repoKey, branch: 'feature',
  }, { forgeBranch: { repoKey, branch: 'feature' } });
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

test('repository URL errors never echo credentials and Vault IDs retain case', () => {
  const userinfo = ['fixture-user', 'fixture-value'].join(':');
  for (const url of [
    `https://${userinfo}@[`,
    `https://${userinfo}@dev.azure.com/no-repository`,
    `https://${userinfo}@example.org/no-repository`,
    `https://${userinfo}@example.org/%invalid/project`,
  ]) {
    assert.throws(() => normalizeForgeRepo(url), error => !error.message.includes('fixture-') && !error.message.includes('@'));
  }
  assert.equal(assertSafeVaultBindingId('vault:GitHub-Personal'), 'vault:GitHub-Personal');
  assert.throws(() => assertSafeVaultBindingId('vault:GitHub/Personal'), /binding identifier/u);
});

test('clone suffix normalization preserves literal Azure DevOps names', () => {
  const githubUrl = 'https://github.com/example/App';
  const githubRepo = normalizeForgeRepo(githubUrl);
  assert.equal(normalizeForgeRepo(`${githubUrl}.git`).repoKey, githubRepo.repoKey);
  assert.equal(normalizeForgeRepo(`${githubUrl}%2Egit/`).cloneUrl, githubRepo.cloneUrl);
  assert.throws(() => normalizeForgeRepo(`${githubUrl}%2Fother%2Egit`), /path segment/u);
  const adoUrl = 'https://dev.azure.com/example/project/_git/App';
  const expected = 'ado:dev.azure.com/example/project/app.git';
  for (const remote of [`${adoUrl}.git`, `${adoUrl}%2Egit/`, 'ssh://ssh.dev.azure.com/v3/example/project/App.git',
    'https://example.visualstudio.com/project/_git/App.git']) {
    const repo = normalizeForgeRepo(remote);
    assert.equal(repo.repoKey, expected);
    assert.equal(normalizeForgeRepo(repo.cloneUrl).repoKey, expected);
  }
  assert.throws(() => normalizeForgeRepo(`${adoUrl}%2Fother%2Egit`), /path segment/u);
});

test('repository names ending in .git round-trip through registry keys and descriptors', () => {
  const store = openForgeStore(':memory:');
  try {
    for (const [forgeKind, url, key] of [
      ['ado', 'https://dev.azure.com/example/project/_git/app', 'ado:dev.azure.com/example/project/app.git'],
      ['github', 'https://github.com/example/app', 'github:github.com/example/app.git'],
      ['gitea', 'https://code.example.org/Forge/example/app', 'gitea:code.example.org/Forge/example/app.git'],
    ]) {
      const { repoKey: plainKey } = store.upsertRepo({ cloneUrl: url, forgeKind });
      const remote = `${url}${forgeKind === 'ado' ? '.git' : '.git.git'}`;
      const entry = store.upsertRepo({ cloneUrl: remote, forgeKind, visibility: 'public' });
      assert.equal(entry?.repoKey, key);
      assert.equal(entry.repo, 'app.git');
      assert.equal(normalizeForgeRepo(entry).repoKey, key);
      assert.equal(normalizeForgeRepo(entry.cloneUrl, { defaultForgeKind: forgeKind }).repoKey, key);
      assert.equal(normalizeForgeRepo(key.replace(/\.git$/u, '%2Egit')).repoKey, key);
      for (const spec of [key, remote, entry]) assert.equal(store.getRepo(spec, { defaultForgeKind: forgeKind })?.repoKey, key);
      assert.equal(store.getRepo(plainKey).visibility, 'private');
    }
  } finally { store.close(); }
});

test('structured repository host errors omit credentials directly and over RPC', async () => {
  const repo = { forgeKind: 'gitea', host: `${['fixture-user', 'fixture-value'].join(':')}@code.example.org`, owner: 'example', repo: 'app' };
  for (const normalize of [normalizeForgeRepo, normalizeRepoKey]) {
    assert.throws(() => normalize(repo), { message: 'Invalid forge host' });
  }
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore();
  try {
    const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
    const reply = await control.dispatch({ op: 'repos.resolve', params: { repo } }, { principal: 'reader' });
    assert.equal(reply.ok, false);
    assert.equal(reply.message, 'Invalid forge host');
    assert.doesNotMatch(JSON.stringify(reply), /fixture-user|fixture-value/u);
  } finally {
    store.close();
    state.close();
  }
});

test('partial project updates preserve the display name', () => {
  const store = openForgeStore();
  try {
    store.upsertProject({ projectId: 'release', name: 'Release Tools' });
    assert.equal(store.upsertProject({ projectId: 'release', docs: ['Guide'] }).name, 'Release Tools');
  } finally { store.close(); }
});

test('project descriptors preserve forge defaults and qualified public URLs do not match private slugs', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const privateRepo = { forgeKind: 'gitea', host: 'code.example.org', owner: 'example', repo: 'app' };
  try {
    const registered = store.upsertRepo({ ...privateRepo, visibility: 'private' });
    store.upsertRepo({ ...github, visibility: 'public' });
    for (const entry of [privateRepo, { forgeKind: 'gitea', repo: 'https://code.example.org/example/app' }]) {
      const project = store.upsertProject({ projectId: 'release', repos: [entry] });
      assert.equal(project.repos[0].repoKey, registered.repoKey);
      assert.equal(project.repos[0].visibility, 'private');
    }
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature' };
    await store.openPr({ ...args, body: 'Public URL: https://github.com/example/app' });
    await assert.rejects(store.openPr({ ...args, body: 'Private URL: https://code.example.org/example/app' }), { code: 'visibility-violation' });
    await assert.rejects(store.openPr({ ...args, body: 'Private URL: https://code.example.org./example/app' }), { code: 'visibility-violation' });
    await assert.rejects(store.openPr({ ...args, body: 'Ambiguous slug: example/app' }), { code: 'visibility-violation' });
  } finally { store.close(); }
});

test('public PRs reject private canonical PR IDs and bare ADO slugs without conflating Gitea mount case', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const privateAdo = normalizeForgeRepo('https://dev.azure.com/example/web/_git/private-app');
  const upperMount = normalizeForgeRepo('https://forge.example.org/ForgeA/team/service', { defaultForgeKind: 'gitea' });
  const lowerMount = normalizeForgeRepo('https://forge.example.org/forgea/team/service', { defaultForgeKind: 'gitea' });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ ...privateAdo, visibility: 'private' });
    store.upsertRepo({ cloneUrl: 'https://dev.azure.com/example/web/_git/another.git', visibility: 'private' });
    store.upsertRepo({ cloneUrl: 'https://dev.azure.com/example/web/_git/private-app.git', visibility: 'public' });
    store.upsertRepo({ cloneUrl: 'https://dev.azure.com/example/web/_git/public-app', visibility: 'public' });
    store.upsertRepo({ ...upperMount, visibility: 'private' });
    store.upsertRepo({ ...lowerMount, visibility: 'public' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    for (const ref of [
      normalizePrId(privateAdo, 88).prId, privateAdo.slug.toUpperCase(),
      'https://example.visualstudio.com/DefaultCollection/web/_git/private-app',
      'https://example.visualstudio.com/Team%20Collection/web/_git/private-app/pullrequest/88',
      ['git', 'ssh.dev.azure.com:v3/example/web/private-app'].join('@'),
      ['git', 'SSH.dev.azure.com:V3/Example/Web/Another%2Egit'].join('@'),
      normalizePrId(upperMount, 2).prId, upperMount.repoKey,
      'https://FORGE.example.org/ForgeA/TEAM/Service%2Egit',
      'forge.example.org:ForgeA/TEAM/Service',
    ]) {
      await assert.rejects(open(`See ${ref}`), { code: 'visibility-violation' });
    }
    const publicRefs = [
      'https://example.visualstudio.com/DefaultCollection/web/_git/public-app',
      'https://dev.azure.com/example/web/_git/private-app.git',
      ['git', 'ssh.dev.azure.com:v3/example/web/public-app'].join('@'),
      normalizePrId(lowerMount, 3).prId, lowerMount.repoKey,
      'https://FORGE.example.org/forgea/TEAM/Service',
      'forge.example.org:forgea/TEAM/Service',
    ];
    for (const ref of publicRefs) assert.equal((await open(`See ${ref}`)).pr.body, `See ${ref}`);
  } finally { store.close(); }
});

test('a full Git clone suffix matches the private repository but not a distinct .git-prefixed name', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ repoKey: 'github:github.com/example/private-app', visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    await assert.rejects(open('See https://github.com/example/private-app.git?tab=readme'), { code: 'visibility-violation' });
    await assert.rejects(open('See example/private-app.git.'), { code: 'visibility-violation' });
    assert.equal((await open('See https://github.com/example/private-app.git-tools')).pr.state, 'open');
    assert.equal((await open('See example/private-app.git-tools')).pr.state, 'open');
  } finally { store.close(); }
});

test('waiting with an advanced cursor never moves backwards after a timeout or cancellation', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const keepAlive = setInterval(() => {}, 100);
  try {
    store.upsertRepo(github);
    const { pr: { prId }, cursor } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    const args = { prId, sinceCursor: cursor + 10, timeoutMs: 15 };
    const timedOut = await store.waitForPrEvents(args);
    assert.equal(timedOut.cursor, args.sinceCursor);
    assert.equal(timedOut.timedOut, true);
    const controller = new AbortController();
    const pending = store.waitForPrEvents({ ...args, signal: controller.signal });
    controller.abort();
    assert.equal((await pending).cursor, args.sinceCursor);
    const cancelled = await store.waitForPrEvents({ ...args, signal: controller.signal });
    assert.equal(cancelled.cursor, args.sinceCursor);
    assert.equal(cancelled.cancelled, true);
  } finally {
    clearInterval(keepAlive);
    store.close();
  }
});

test('PR waits filter before paging and resume from the last returned cursor', async () => {
  const state = createGatewayStateStore({ statePath: null });
  const forge = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const keepAlive = setInterval(() => {}, 100);
  try {
    const control = createControlPlane({ stateStore: state, getForgeStore: () => forge, listLiveProviders: () => [] });
    const actor = { principal: 'reader', roles: ['readonly'] };
    forge.upsertRepo(github);
    const { pr: { prId }, cursor: opened } = await forge.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    const expected = [opened];
    const checkCursors = [];
    for (let i = 0; i < 110; i++) {
      const update = i % 21 === 20 ? { checks: [{ name: 'ci', status: 'pending' }] } : { title: `Edit ${i}` };
      const { cursor } = await forge.updatePr({ prId, ...update });
      expected.push(cursor);
      if (update.checks) checkCursors.push(cursor);
    }
    const wait = async params => {
      const result = await control.dispatch({ op: 'prs.wait', params: { prId, timeoutMs: 15, ...params } }, actor);
      assert.equal(result.ok, true, result.message);
      return result.result;
    };
    const first = await wait({});
    assert.deepEqual(first.events.map(e => e.cursor), expected.slice(0, 100));
    assert.equal(first.cursor, expected[99]);
    assert.equal(first.hasMore, true);
    const rest = await wait({ sinceCursor: first.cursor, limit: 10_000 });
    assert.deepEqual(rest.events.map(e => e.cursor), expected.slice(100));
    assert.equal(rest.cursor, expected.at(-1));
    assert.equal(rest.hasMore, false);

    let sinceCursor = opened;
    const observed = [];
    for (let page = 0; page < 3; page++) {
      const response = await wait({ sinceCursor, until: ' CHECKS_CHANGED, pr.merged ', limit: 2 });
      assert.ok(response.events.every(e => e.eventType === 'checks_changed'));
      assert.equal(response.hasMore, page < 2);
      assert.equal(response.cursor, response.events.at(-1).cursor);
      sinceCursor = response.cursor;
      observed.push(...response.events.map(e => e.cursor));
    }
    assert.deepEqual(observed, checkCursors);
    const empty = await wait({ sinceCursor, until: 'checks_changed', limit: 2 });
    assert.equal(empty.timedOut, true);
    assert.equal(empty.cursor, sinceCursor, 'a trailing nonmatching event must not advance the cursor');
    assert.equal(empty.hasMore, false);
    const tail = await wait({ sinceCursor, until: 'any' });
    assert.deepEqual(tail.events.map(e => e.cursor), expected.filter(cursor => cursor > sinceCursor));
  } finally {
    clearInterval(keepAlive);
    forge.close();
    state.close();
  }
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

test('public PR writes treat explicit HTTP and HTTPS default ports as the same private repository', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  const prProfile = { mergePolicy: 'self-merge', requiredApprovals: 0 };
  const mount = (scheme, authority, path = 'Forge') => `${scheme}://${authority}/${path}/team/app`;
  try {
    store.upsertRepo({ ...github, visibility: 'public', prProfile });
    store.upsertRepo({ cloneUrl: mount('https', 'code.example.org'), forgeKind: 'gitea', visibility: 'private' });
    store.upsertRepo({ cloneUrl: mount('https', 'code.example.org:8443'), forgeKind: 'gitea', visibility: 'public' });
    store.upsertRepo({ cloneUrl: mount('https', 'code.example.org', 'forge'), forgeKind: 'gitea', visibility: 'public' });
    store.upsertRepo({ cloneUrl: mount('http', 'git.example.org'), forgeKind: 'gitea', visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    const https = mount('https', 'code.example.org:443');
    const http = mount('http', 'git.example.org:80');
    const blocked = { code: 'visibility-violation' };
    await assert.rejects(open(`See [repository](${https}.git)`), blocked);
    await assert.rejects(open(`See ${http}/pulls/1`), blocked);
    await assert.rejects(open(`See ${mount('HTTPS', 'CODE.example.org:00443')}`), blocked);
    const { pr: { prId } } = await open([
      mount('https', 'code.example.org:8443'),
      mount('https', 'code.example.org:443', 'forge'),
    ].join(' '));
    await assert.rejects(store.updatePr({ prId, body: https }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: http }), blocked);
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body: https }), blocked);
    await assert.rejects(store.mergePr({ prId, commitTitle: `Merge ${http}` }), blocked);
    assert.equal((await store.getPr(prId)).pr.state, 'open');
  } finally { store.close(); }
});

test('public PR publication recognizes URL aliases for private keys with explicit default ports', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    const httpsKey = 'gitea:code.example.org:443/team/private';
    store.upsertRepo({ repoKey: httpsKey, visibility: 'private' });
    store.upsertRepo({ repoKey: 'gitea:plain.example.org:80/Forge/team/private', scheme: 'http', visibility: 'private' });
    store.upsertRepo({ repoKey: 'gitea:ssh.example.org:22/team/private', visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    const { pr: { prId } } = await open([
      'http://code.example.org/team/private/pulls/1',
      'https://code.example.org:8443/team/private/pulls/1',
      'http://plain.example.org/forge/api/v1/repos/team/private/pulls/1',
      'https://ssh.example.org/team/private/pulls/1',
    ].join('\n'));
    for (const body of [
      httpsKey,
      'https://code.example.org/team/private/pulls/1',
      'https://code.example.org:443/api/v1/repos/team/private/pulls/1',
      'http://plain.example.org/Forge/api/v1/repos/team/private/pulls/1',
      'ssh://ssh.example.org/team/private.git',
      'ssh://ssh.example.org/api/v1/repos/team/private/pulls/1',
    ]) {
      await assert.rejects(open(body), { code: 'visibility-violation' });
      await assert.rejects(store.replyToPrThread({ prId, body }), { code: 'visibility-violation' });
    }
  } finally { store.close(); }
});

test('public PR writes match private repository URLs after normalizing dot segments', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ cloneUrl: 'https://code.example.org/Forge/private/service', forgeKind: 'gitea', visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    const lexical = 'https://code.example.org/Forge/unused/../private/service';
    const encoded = 'https://code.example.org/Forge/%2e/unused/%2E%2e/private/service/commits';
    const relative = '//code.example.org:443/Forge/unused/.%2e/private/service.git';
    const blocked = { code: 'visibility-violation' };
    await assert.rejects(open(`See [repository](${lexical})`), blocked);
    await assert.rejects(open(encoded), blocked);
    await assert.rejects(open(relative), blocked);
    await assert.rejects(open('[repository](https://code.example.org/Forge/unused(v1);x/../private/service)'), blocked);
    const { pr: { prId } } = await open([
      'https://code.example.org/forge/unused/../private/service', // Different mount.
      'https://code.example.org/Forge/private/service/../../public/app', // Leaves the private repository.
    ].join(' '));
    await assert.rejects(store.updatePr({ prId, body: encoded }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: relative }), blocked);
  } finally { store.close(); }
});

test('public PRs cannot publish a private GitHub repository through its SSH alias', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ repoKey: 'github:github.com/example/private', visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    const { pr: { prId } } = await open('https://ssh.github.com.example.org/example/private.git');
    const sshHost = 'ssh.github.com';
    const scpLink = ['git', `@${sshHost}:example/private.git`].join('');
    const userLink = `ssh://git${'@'}${sshHost}:443/example/private.git`;
    const denied = { code: 'visibility-violation' };
    await assert.rejects(open(`[repository](ssh://${sshHost}:443/example/private.git)`), denied);
    await assert.rejects(open(userLink), { code: 'credential-in-content' });
    await assert.rejects(open(`${sshHost}:443/example/private`), denied);
    await assert.rejects(store.replyToPrThread({ prId, body: scpLink }), denied);
    await assert.rejects(store.submitPrReview({
      prId, reviewer: 'other', verdict: 'comment', comments: [{
        path: 'x.mjs', line: 1, body: `ssh://${sshHost}:443/unused/../example/private.git`,
      }],
    }), denied);
  } finally { store.close(); }
});

test('public PR publication rejects private references on the default SSH port', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    store.upsertRepo({ ...github, visibility: 'public', prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
    store.upsertRepo({ repoKey: 'github:github.com/example/private', visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    const link = 'ssh://github.com:22/example/private.git';
    const denied = { code: 'visibility-violation' };
    await assert.rejects(open(`[repository](${link})`), denied);
    const { pr: { prId } } = await open('ssh://github.com:2222/example/private.git');
    await assert.rejects(store.updatePr({ prId, body: link }), denied);
    await assert.rejects(store.replyToPrThread({ prId, body: link }), denied);
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body: link }), denied);
    await assert.rejects(store.mergePr({ prId, commitTitle: `Merge ${link}` }), denied);
    assert.equal((await store.getPr(prId)).pr.state, 'open');
  } finally { store.close(); }
});

test('public PR writes reject REST links to private repositories across forges', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    store.upsertRepo({ ...github, visibility: 'public', prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
    for (const repoKey of [
      'github:github.com/example/private',
      'github:ghe.example.org/example/private',
      'github:tenant.ghe.com/example/private',
      'gitea:code.example.org/Forge/example/private',
      'ado:dev.azure.com/example/project/private',
    ]) store.upsertRepo({ repoKey, visibility: 'private' });
    const open = body => store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', body });
    const { pr: { prId } } = await open([
      'https://api.github.com/repos/example/public/pulls/1',
      'https://ghe.example.org:8443/api/v3/repos/example/private/pulls/1',
      'https://code.example.org/forge/api/v1/repos/example/private/pulls/1',
    ].join('\n'));
    const denied = { code: 'visibility-violation' };
    for (const body of [
      'https://api.github.com/repos/example/private/pulls/1',
      'https://ghe.example.org/api/v3/repos/example/private/pulls/1',
      'https://api.tenant.ghe.com/repos/example/private/pulls/1',
      'https://code.example.org/Forge/api/v1/repos/example/private/pulls/1',
      'https://dev.azure.com/example/project/_apis/git/repositories/private/pullrequests/1',
      'https://example.visualstudio.com/project/_apis/git/repositories/private/pullrequests/1',
    ]) {
      await assert.rejects(open(body), denied);
      await assert.rejects(store.updatePr({ prId, body }), denied);
      await assert.rejects(store.replyToPrThread({ prId, body }), denied);
      await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body }), denied);
      await assert.rejects(store.mergePr({ prId, commitTitle: `Merge ${body}` }), denied);
    }
    assert.equal((await store.getPr(prId)).pr.state, 'open');
  } finally { store.close(); }
});

test('signed object-storage URLs never reach forge writes', async () => {
  let writes = 0;
  const adapterRegistry = registry(github, async () => {
    writes++;
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature' };
    const { pr: { prId } } = await store.openPr(args);
    const amz = 'https://objects.example.org/report?X-Amz-Signature=fixture';
    const goog = 'https://objects.example.org/report?alt=media&x-goog-%53ignature=fixture';
    const blocked = { code: 'credential-in-content' };
    await assert.rejects(store.openPr({ ...args, body: amz }), blocked);
    await assert.rejects(store.updatePr({ prId, body: goog }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: goog }), blocked);
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body: amz }), blocked);
    await assert.rejects(store.submitPrReview({
      prId, reviewer: 'other', verdict: 'comment', comments: [{ path: 'x.mjs', line: 1, body: goog }],
    }), blocked);
    assert.equal(writes, 1);
  } finally { store.close(); }
});

test('Markdown entities and punctuation escapes cannot hide credentials or private links from PR guards', async () => {
  let writes = 0;
  const adapterRegistry = registry(github, async () => {
    writes++;
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ cloneUrl: 'https://code.example.org/private/service', forgeKind: 'gitea', visibility: 'private' });
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature' };
    const { pr: { prId } } = await store.openPr({ ...args, body: String.raw`Build &amp; run \(the tests\).` });
    const signed = '[report](https&colon;&sol;&sol;objects.example.org/report?alt=media&amp;X-Amz-&#83;ignature&equals;fixture)';
    const privateLink = '[private](https&#x3a;&sol;&sol;code&period;example.org/private/s&#x65;rvice)';
    const escapedParameter = String.raw`[report](https://objects.example.org/report?token\=fixture)`;
    const escapedPrefix = String.raw`ghp\_${'x'.repeat(24)}`;
    const escapedPrivateLink = String.raw`[private](https://code.example.org/private\/service)`;
    const combinedParameter = '[report](https://objects.example.org/report?token&amp;#92;&equals;fixture)';
    const combinedPrivateLink = String.raw`[private](https://code.example.org/unused/..\/private&amp;#92;&sol;s&#x65;rvice)`;
    const decimalUserInfo = '<a href="https://example:fixture-value&#64example.org/repo">link</a>';
    const hexUserInfo = '<a href="https://example:fixture-value&#x40www.example.org/repo">link</a>';
    const paddedUserInfo = '<a href="https://example:fixture-value&#000000064example.org/repo">link</a>';
    const decimalPrivateLink = '<a href="https://code.example.org&#47private/service">link</a>';
    const hexPrivateLink = '<a href="https://code.example.org&#x2fprivate/service">link</a>';
    for (const [body, code] of [
      ...[signed, escapedParameter, escapedPrefix, combinedParameter, decimalUserInfo, hexUserInfo, paddedUserInfo].map(body => [body, 'credential-in-content']),
      ...[privateLink, escapedPrivateLink, combinedPrivateLink, decimalPrivateLink, hexPrivateLink].map(body => [body, 'visibility-violation']),
    ]) {
      await assert.rejects(store.openPr({ ...args, body }), { code });
      await assert.rejects(store.updatePr({ prId, body }), { code });
      await assert.rejects(store.replyToPrThread({ prId, body }), { code });
      await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body }), { code });
      await assert.rejects(store.submitPrReview({
        prId, reviewer: 'other', verdict: 'comment', comments: [{ path: 'x.mjs', line: 1, body }],
      }), { code });
    }
    assert.equal(writes, 1);
  } finally { store.close(); }
});

test('PR guards check complete HTML and Markdown link URLs as browsers parse them', async () => {
  let writes = 0;
  const adapterRegistry = registry(github, async () => {
    writes++;
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ repoKey: 'github:github.com/private/service', visibility: 'private' });
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature' };
    const { pr: { prId } } = await store.openPr({ ...args, body: 'See https://github.com/private/ser\nvice is a separate word.' });
    for (const body of [
      '<a href="https://objects.example.org/report?to&#9;ken=fixture">report</a>',
      "<video poster='https://objects.example.org/report?to&#10;ken=fixture'></video>",
      '[report](https://objects.example.org/report(v1)?to&#13;ken=fixture "Report")',
    ]) {
      await assert.rejects(store.openPr({ ...args, body }), { code: 'credential-in-content' });
      await assert.rejects(store.replyToPrThread({ prId, body }), { code: 'credential-in-content' });
    }
    for (const body of [
      '<a href="https://github.com/private/ser&#9;vice">repository</a>',
      '<form action=https://github.com/private/ser&#10;vice></form>',
      "<img src='https://github.com/private/ser&#13;vice'>",
      '[repository](<https://github.com/private/ser&Tab;vice>)',
    ]) {
      await assert.rejects(store.openPr({ ...args, body }), { code: 'visibility-violation' });
      await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body }), { code: 'visibility-violation' });
    }
    assert.equal(writes, 1);
  } finally { store.close(); }
});

test('PR guards resolve relative links and reference definitions against the publishing forge', async () => {
  const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
  try {
    const mounted = 'gitea:code.example.org/Forge/example/app';
    store.upsertRepo({ ...github, visibility: 'public' });
    store.upsertRepo({ repoKey: mounted, visibility: 'public' });
    store.upsertRepo({ repoKey: 'github:github.com/private/service', visibility: 'private' });
    store.upsertRepo({ repoKey: 'gitea:code.example.org/Forge/private/service', visibility: 'private' });
    const open = (repo, body) => store.openPr({ repo, title: 'Feature', headRef: 'feature', body });
    const { pr: { prId } } = await open(mounted, '[public](../../../public/service) and [outside mount](/private/service)');
    const blocked = { code: 'visibility-violation' };
    for (const body of [
      '[private](/private/service/pull/1)',
      '<a href="/private/service/pull/1">private</a>',
      '[private][repo]\n\n[repo]: https://github.com/private/ser&#9;vice',
      '> [private][repo]\n>\n> [repo]: /private/service',
      '- [repo]: /private/service\n- [private][repo]',
      '> 1. [repo]:\r\n>    </private/ser&#9;vice>',
    ]) await assert.rejects(open(github.repoKey, body), blocked);
    for (const body of [
      '[private](../../../private/service/pulls/1)',
      '<a href="/Forge/private/service/pulls/1">private</a>',
      '[private][repo]\n\n   [repo]:\n   <../../../private/ser&#9;vice>',
    ]) {
      await assert.rejects(open(mounted, body), blocked);
      await assert.rejects(store.replyToPrThread({ prId, body }), blocked);
    }
    await assert.rejects(open(mounted, '[report][asset]\n\n[asset]: <?to&#9;ken=fixture>'), { code: 'credential-in-content' });
  } finally { store.close(); }
});

test('malformed inline Markdown cannot exhaust the PR publication scanner', () => {
  const body = '](a('.repeat(5000);
  const times = [];
  for (let attempt = 0; attempt < 3; attempt++) {
    const started = performance.now();
    assert.throws(() => extractForgeLinkUrls(body), { code: 'invalid-input' });
    times.push(performance.now() - started);
  }
  assert.ok(Math.min(...times) < 10, `Expected a bounded scan under 10 ms; observed ${times.join(', ')} ms`);
});

test('outgoing writes reject recognizable credentials even for private repositories', async () => {
  let writes = 0;
  const adapterRegistry = registry(github, async (_url, { method }) => {
    if (method === 'POST') writes++;
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, visibility: 'private', prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature' };
    const blocked = { code: 'credential-in-content' };
    const userinfo = ['example', 'fixture-value'].join(':');
    const header = (scheme, value) => [scheme, value].join(' ');
    await assert.rejects(store.openPr({ ...args, body: `See https://${userinfo}@example.org/project` }), blocked);
    const { pr: { prId } } = await store.openPr(args);
    await assert.rejects(store.updatePr({ prId, title: 'See https://example.org/project?%74oken=fixture' }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: header('Bearer', 'fixture') }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: ['\\u0042earer%20', 'fixture'].join('') }), blocked);
    await assert.rejects(store.replyToPrThread({ prId, body: ['\\u{0067}hp_', 'x'.repeat(24)].join('') }), blocked);
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body: header('Authorization: Basic', 'Zml4dHVyZQ==') }), blocked);
    await assert.rejects(store.submitPrReview({
      prId, reviewer: 'other', verdict: 'comment',
      comments: [{ path: 'x', line: 1, body: ['ghp_', 'x'.repeat(24)].join('') }],
    }), blocked);
    await assert.rejects(store.submitPrReview({
      prId, reviewer: 'other', verdict: 'comment', body: ['-----BEGIN', 'ENCRYPTED', 'PRIVATE', 'KEY-----'].join(' '),
    }), blocked);
    await assert.rejects(store.mergePr({ prId, commitTitle: 'https://example.org/project#client_secret=fixture' }), blocked);
    assert.equal(writes, 1);
  } finally { store.close(); }
});

test('literal and encoded token authorization headers never reach public PR writes', async () => {
  let writes = 0;
  const adapterRegistry = registry(gitea, async () => {
    writes++;
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...gitea, visibility: 'public' });
    const args = { repo: gitea.repoKey, title: 'Feature', headRef: 'feature' };
    const { pr: { prId } } = await store.openPr({ ...args, body: 'The service uses the token authorization scheme.' });
    const fixture = 'a1'.repeat(20);
    for (const body of [
      ['Authorization:', 'token', fixture].join(' '),
      ['AuThOrIzAtIoN&#58;', 'ToKeN', fixture].join(' '),
      ['Authorization:', 'token', 'abc123'].join(' '),
    ]) {
      assert.equal(containsForgeCredential(body), true);
      const blocked = { code: 'credential-in-content' };
      await assert.rejects(store.openPr({ ...args, body }), blocked);
      await assert.rejects(store.replyToPrThread({ prId, body }), blocked);
      await assert.rejects(store.submitPrReview({ prId, reviewer: 'other', verdict: 'comment', body }), blocked);
    }
    assert.equal(writes, 1);
  } finally { store.close(); }
});

test('GitHub rejects every GraphQL page that promises continuation without a cursor', async () => {
  const done = { hasNextPage: false, endCursor: null };
  const node = pageInfo => ({
    id: 'thread-1', path: 'x.mjs', line: 1, isResolved: false,
    comments: { nodes: [{ databaseId: 1, body: 'Blocking issue' }], pageInfo },
  });
  const threads = (nodes, pageInfo = done) => response({ data: { repository: { pullRequest: {
    reviewThreads: { nodes, pageInfo },
  } } } });
  const graphCalls = [];
  let mode = 'valid';
  const adapterRegistry = registry(github, async (url, { body }) => {
    if (url.endsWith('/graphql')) {
      const { cursor, threadId } = JSON.parse(body).variables;
      graphCalls.push(cursor ?? null);
      if (threadId) return response({ data: { node: { comments: {
        nodes: [], pageInfo: { hasNextPage: true, endCursor: '' },
      } } } });
      if (mode === 'initial-thread' || (mode === 'later-thread' && cursor)) {
        return threads([], { hasNextPage: true });
      }
      if (mode === 'later-thread') return threads([node(done)], { hasNextPage: true, endCursor: 'thread-page' });
      if (mode === 'initial-comment') return threads([node({ hasNextPage: true, endCursor: null })]);
      if (mode === 'later-comment') return threads([node({ hasNextPage: true, endCursor: 'comment-page' })]);
      return threads([node(done)]);
    }
    if (url.includes('/branches/')) return response({}, 404);
    if (/\/(reviews|comments)\?/u.test(url)) return response([]);
    if (url.includes('/check-runs?')) return response({ check_runs: [] });
    if (url.includes('/status?')) return response({ statuses: [] });
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo(github);
    const { pr: { prId } } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    const before = await store.getPr(prId, { refresh: true });
    assert.equal(before.pr.threads.length, 1);
    for (const [failure, continued] of [
      ['initial-thread', null],
      ['later-thread', 'thread-page'],
      ['initial-comment', null],
      ['later-comment', 'comment-page'],
    ]) {
      mode = failure;
      graphCalls.length = 0;
      await assert.rejects(store.getPr(prId, { refresh: true }), { code: 'forge-incomplete-snapshot', message: /without an endCursor/u });
      assert.deepEqual(graphCalls, continued ? [null, continued] : [null]);
      assert.deepEqual(await store.getPr(prId), before);
    }
  } finally { store.close(); }
});

test('body refresh emits an update and successful legacy status cannot hide a failing check run', async () => {
  let body = 'Initial';
  let check = 'failure';
  let merged = false;
  const adapterRegistry = registry(github, async (url, { method }) => {
    if (url.includes('/branches/')) return response({}, 404);
    if (url.endsWith('/graphql')) {
      return response({ data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
    }
    if (url.includes('/check-runs?')) return response({ check_runs: [{ name: 'validate', status: 'completed', conclusion: check }] });
    if (url.includes('/status?')) return response({ statuses: [
      { context: 'validate', state: 'success', id: 20 }, { context: 'validate', state: 'failure', id: 10 },
    ] });
    if (url.endsWith('/merge')) {
      assert.equal(method, 'PUT');
      merged = true;
      return response({ merged: true });
    }
    if (/\/(reviews|comments)\?/u.test(url)) return response([]);
    return response({ ...prPayload, body });
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0, requiredChecks: ['validate'] } });
    const { pr: { prId }, cursor } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    body = 'Edited body';
    await store.syncPrBackground(prId);
    const waited = await store.waitForPrEvents({ prId, sinceCursor: cursor, until: 'pr.updated' });
    assert.equal(waited.events[0].eventType, 'pr.updated');
    await assert.rejects(store.mergePr({ prId }), /validate.*failure/u);
    assert.equal(merged, false);
    check = 'success';
    assert.equal((await store.mergePr({ prId })).merged, true);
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
    if (pathname.includes('/branches/')) return response({}, 404);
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
    if (pathname.endsWith('/check-runs')) return response({ check_runs: [] });
    if (pathname.includes('/commits/')) return response([]);
    return response(merged ? { ...prPayload, state: 'closed', merged, merge_commit_sha: 'merged-sha' } : prPayload);
  }, async ({ bindingId, targetUrl }) => {
    assert.equal(bindingId, 'example');
    targets.push(targetUrl);
    return { token: 'fixture-token', username: 'unrelated-vault-label' };
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo({ ...github, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0, requireZeroBlockingThreads: false } });
    const { pr: { prId } } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-a' });
    await assert.rejects(store.submitPrReview({ prId, reviewer: 'worker', verdict: 'approve' }), { code: 'self-approval-forbidden' });
    assert.equal(reviewPosts, 0);
    const inline = { prId, path: 'file.mjs', line: 3, body: 'Inline comment', idempotencyKey: 'inline' };
    assert.equal((await store.replyToPrThread(inline)).thread.threadId, 'gh-thr-50');
    assert.equal((await store.replyToPrThread(inline)).thread.threadId, 'gh-thr-50');
    assert.equal(inlinePosts, 1);
    const flat = await store.replyToPrThread({ prId, body: 'Flat comment', blocking: true });
    assert.equal(flat.thread.threadId, 'gh-disc-51');
    graphAvailable = true;
    assert.equal((await store.getPr(prId, { refresh: true })).pr.threads.find(t => t.threadId === flat.thread.threadId)?.blocking, true);
    await assert.rejects(store.replyToPrThread({
      prId, threadId: flat.thread.threadId, body: 'Reply', blocking: false,
    }), { code: 'invalid-input' });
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

test('incomplete PR update responses preserve the cached revision and checks across forges', async () => {
  for (const repo of [github, ado, gitea]) {
    const isAdo = repo.forgeKind === 'ado';
    const partial = isAdo ? { pullRequestId: 1, status: 'active' } : { number: 1, state: 'open' };
    const raw = { ...(isAdo ? adoRevision : prPayload), ...partial, title: 'Feature' };
    let updateResponse = partial;
    const adapterRegistry = registry(repo, async (url, { method }) => {
      const path = new URL(url).pathname;
      if (method === 'PATCH') return response(updateResponse);
      if (path === '/graphql') {
        return response({ data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
      }
      if (path.includes('/branches/') || path.includes('/rules/')) return response({}, 404);
      if (path.endsWith('/check-runs')) {
        return response({ check_runs: [{ name: 'ci', status: 'completed', conclusion: 'success' }] });
      }
      if (path.endsWith('/status')) return response({ statuses: [] });
      if (path.endsWith('/statuses')) {
        return response(isAdo ? { value: [{ context: { name: 'ci' }, state: 'succeeded' }] } : [{ context: 'ci', status: 'success' }]);
      }
      if (path.endsWith('/threads')) return response({ value: [] });
      if (path.endsWith('/reviews') || path.endsWith('/comments')) return response([]);
      return response(raw);
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: 'feature' });
      const cached = await store.getPr(prId, { refresh: true });
      assert.equal(cached.pr.headSha, 'head-sha');
      assert.equal(cached.pr.baseRef, 'main');
      assert.deepEqual(cached.pr.checks.map(check => [check.name, check.status]), [['ci', 'success']]);
      await assert.rejects(store.updatePr({ prId, title: 'Changed' }), { code: 'forge-invalid-response' });
      assert.deepEqual(await store.getPr(prId), cached);

      updateResponse = isAdo ? { pullRequestId: 1, status: 'abandoned' } : { number: 1, state: 'closed' };
      await assert.rejects(store.updatePr({ prId, state: 'closed' }), { code: 'forge-invalid-response' });
      assert.deepEqual(await store.getPr(prId), cached);

      updateResponse = { ...raw, title: 'Changed' };
      const updated = await store.updatePr({ prId, title: 'Changed' });
      assert.equal(updated.pr.title, 'Changed');
      assert.deepEqual(updated.pr.checks, cached.pr.checks);
    } finally { store.close(); }
  }
});

test('empty or malformed forge merge acknowledgments do not settle claims', async () => {
  for (const repo of [github, gitea]) {
    let remoteMerged = false;
    let mergeOnPost = false;
    let reply = new Response(null, { status: 204 });
    const adapterRegistry = registry(repo, async url => {
      if (url.includes('/branches/')) return response({}, 404);
      if (url.endsWith('/merge')) {
        if (mergeOnPost) remoteMerged = true;
        return reply;
      }
      if (url.endsWith('/graphql')) {
        return response({ data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
      }
      if (url.includes('/check-runs?')) return response({ check_runs: [] });
      if (/\/(?:comments|reviews|status(?:es)?)(?:\?|$)/u.test(url)) return response([]);
      return response({ ...prPayload, state: remoteMerged ? 'closed' : 'open', merged: remoteMerged, merge_commit_sha: 'merged-head' });
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
      for (const ack of [reply, response({ merged: 'true' })]) {
        reply = ack;
        await assert.rejects(store.mergePr({ prId }), { code: 'merge-failed' });
        const current = await store.getPr(prId);
        assert.equal(current.pr.state, 'open');
        assert.equal(current.claim.status, 'active');
      }
      if (repo.forgeKind === 'gitea') {
        reply = new Response(null, { status: 204 });
        mergeOnPost = true;
      } else reply = response({ merged: true, sha: 'merged-head' });
      const result = await store.mergePr({ prId });
      assert.equal(result.pr.state, 'merged');
      assert.equal(result.claim.status, 'settled');
    } finally { store.close(); }
  }
});

test('GitHub thread resolution changes local state only for the requested ID and boolean', async () => {
  const threadId = 'example-thread';
  let returnedThread;
  const adapterRegistry = registry(github, async (url, { body }) => {
    const path = new URL(url).pathname;
    if (path === '/graphql') {
      const { query, variables } = JSON.parse(body);
      if (query.startsWith('mutation')) {
        assert.match(query, /thread \{ id isResolved \}/u);
        assert.equal(variables.id, threadId);
        const key = query.includes('unresolveReviewThread') ? 'unresolveReviewThread' : 'resolveReviewThread';
        return response({ data: { [key]: { thread: returnedThread } } });
      }
      return response({ data: { repository: { pullRequest: { reviewThreads: {
        pageInfo: {}, nodes: [{
          id: threadId, isResolved: false, path: 'example.mjs', line: 1,
          comments: { pageInfo: {}, nodes: [{ databaseId: 12, body: 'Review note', author: { login: 'reviewer' } }] },
        }],
      } } } } });
    }
    if (path.endsWith('/check-runs')) return response({ check_runs: [] });
    if (path.endsWith('/status')) return response({ statuses: [] });
    if (path.includes('/branches/') || path.includes('/rules/')) return response({}, 404);
    if (path.endsWith('/reviews') || path.endsWith('/comments')) return response([]);
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo(github);
    const { pr: { prId } } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
    await store.getPr(prId, { refresh: true });
    for (const resolved of [true, false]) {
      for (const malformed of [{ id: 'other-thread', isResolved: resolved }, { id: threadId, isResolved: resolved ? 'true' : null }]) {
        returnedThread = malformed;
        await assert.rejects(store.resolvePrThread({ prId, threadId, resolved }), { code: 'forge-graphql-error' });
        const { pr } = await store.getPr(prId);
        assert.equal(pr.threads[0].resolved, !resolved);
        assert.equal(pr.unresolvedBlockingCount, resolved ? 1 : 0);
      }
      returnedThread = { id: threadId, isResolved: resolved };
      assert.equal((await store.resolvePrThread({ prId, threadId, resolved })).thread.resolved, resolved);
    }
  } finally { store.close(); }
});

test('Gitea and Azure DevOps require merge confirmation for the requested PR', async () => {
  for (const repo of [gitea, ado]) {
    const isAdo = repo.forgeKind === 'ado';
    const open = isAdo ? { ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active' } : prPayload;
    const merged = isAdo ? { pullRequestId: 1, status: 'completed' } : { number: 1, state: 'closed', merged: true };
    let acknowledgement;
    let verifyMerge = false;
    const adapterRegistry = registry(repo, async (url, { method }) => {
      const path = new URL(url).pathname;
      if (method === 'PATCH') return response(acknowledgement);
      if (path.endsWith('/merge')) {
        verifyMerge = true;
        return new Response(null, { status: 204 });
      }
      if (verifyMerge) {
        verifyMerge = false;
        return response(acknowledgement);
      }
      if (/\/(?:comments|reviews|statuses|threads|iterations)$/u.test(path)) return response(isAdo ? { value: [] } : []);
      return response(open);
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
      acknowledgement = { ...merged, [isAdo ? 'pullRequestId' : 'number']: 2 };
      await assert.rejects(store.mergePr({ prId }), { code: isAdo ? 'forge-invalid-response' : 'merge-failed' });
      if (!isAdo) {
        acknowledgement = { ...merged, state: 'unknown' };
        await assert.rejects(store.mergePr({ prId }), { code: 'merge-failed' });
      }
      const current = await store.getPr(prId);
      assert.equal(current.pr.state, 'open');
      assert.equal(current.claim.status, 'active');
      acknowledgement = merged;
      assert.equal((await store.mergePr({ prId })).claim.status, 'settled');
    } finally { store.close(); }
  }
});

test('[os-boundary] lost create acknowledgments recover PRs, comments and reviews without resending', async () => {
  const resources = new Map();
  let posts = 0;
  let visible = false;
  const adapterRegistry = registry(github, async (value, { method, body }) => {
    const url = new URL(value);
    if (method === 'GET') return response(visible ? [resources.get(url.pathname)] : []);
    const payload = JSON.parse(body);
    const item = url.pathname.endsWith('/pulls')
      ? { ...prPayload, body: payload.body }
      : { id: 42, body: payload.body, user: { login: 'reviewer' } };
    posts++;
    resources.set(url.pathname, item);
    throw new Error('Response lost');
  });
  const dir = mkdtempSync(join(tmpdir(), 'forge-recovery-'));
  const file = join(dir, 'forges.sqlite');
  let store = openForgeStore(file, { adapterRegistry });
  try {
    store.upsertRepo(github);
    const open = { repo: github.repoKey, title: 'Feature', body: 'Original body', headRef: 'feature', threadId: 'thread-1', idempotencyKey: 'open-key' };
    await assert.rejects(store.openPr(open), /Response lost/u);
    store.close();
    store = openForgeStore(file, { adapterRegistry });
    await assert.rejects(store.openPr(open), { code: 'forge-write-unconfirmed' });
    assert.equal(posts, 1);
    visible = true;
    const opened = await store.openPr(open);
    assert.equal(opened.pr.body, open.body);
    assert.equal(opened.claim.ownerId, 'thread-1');
    const { prId } = opened.pr;
    const reply = { prId, body: 'A reply', idempotencyKey: 'reply-key' };
    const review = { prId, reviewer: 'worker', verdict: 'comment', body: 'A review', idempotencyKey: 'review-key' };
    await assert.rejects(store.replyToPrThread(reply), /Response lost/u);
    assert.equal((await store.replyToPrThread(reply)).comment.body, reply.body);
    await assert.rejects(store.submitPrReview(review), /Response lost/u);
    assert.equal((await store.submitPrReview(review)).review.reviewId, '42');
    assert.equal(posts, 3);
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a recovered review keeps its original commit after the PR advances', async () => {
  for (const [repo, reportedCommit] of [[github, null], [gitea, 'head-one']]) {
    let headSha = reportedCommit ? '' : 'head-one';
    let visible = false;
    let postedReview;
    let reviewPosts = 0;
    const adapterRegistry = registry(repo, async (url, { method, body }) => {
      const path = new URL(url).pathname;
      if (path === '/graphql') {
        return response({ data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
      }
      if (path.endsWith('/user')) return response({ login: 'reviewer' });
      if (path.endsWith('/pulls') || path.endsWith('/pulls/1')) {
        return response({ ...prPayload, head: { ...prPayload.head, sha: headSha } });
      }
      if (path.endsWith('/reviews')) {
        if (method === 'POST') {
          reviewPosts++;
          const payload = JSON.parse(body);
          assert.equal(payload.commit_id, headSha || undefined);
          postedReview = { id: 21, body: payload.body, user: { login: 'reviewer' }, ...(reportedCommit ? { commitId: reportedCommit } : {}) };
          throw new Error('Review response lost');
        }
        return response(visible ? [postedReview] : []);
      }
      if (path.endsWith('/check-runs')) return response({ check_runs: [] });
      if (path.endsWith('/status')) return response({ statuses: [] });
      if (path.includes('/branches/') || path.includes('/rules/')) return response({}, 404);
      return response([]);
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      const args = { prId, reviewer: 'reviewer', verdict: 'approve', body: 'Reviewed', idempotencyKey: 'same-review' };
      await assert.rejects(store.submitPrReview(args), /Review response lost/u);
      headSha = 'head-two';
      assert.equal((await store.getPr(prId, { refresh: true })).pr.headSha, headSha);
      visible = true;
      const recovered = await store.submitPrReview(args);
      assert.equal(recovered.pr.headSha, 'head-two');
      assert.equal(recovered.review.commitSha, 'head-one');
      assert.equal(recovered.pr.reviews.find(review => review.reviewId === '21').commitSha, 'head-one');
      assert.deepEqual(await store.submitPrReview(args), recovered);
      assert.equal(reviewPosts, 1);
    } finally { store.close(); }
  }
});

test('[os-boundary] a standby Hub creates no writable forge DB until the Gateway writer is promoted', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'forge-writer-'));
  makeSnapshotStagingPrivate(dir);
  const file = join(dir, 'forge.sqlite');
  const state = createGatewayStateStore({ statePath: join(dir, 'state.json'), standby: true });
  const hub = createGatewayHub({ stateStore: state, verifyAuth: async () => ({ ok: true }), forgeStorePath: file });
  await hub.listen();
  try {
    assert.equal(hub.forgeStore, null);
    assert.equal(existsSync(file), false);
    state.promoteToWriter();
    assert.ok(hub.forgeStore);
    assert.equal(existsSync(file), true);
  } finally {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Gitea retains acknowledged writes when native comment discovery fails', async () => {
  let posts = 0;
  let discover = false;
  const store = openForgeStore(':memory:', { adapterRegistry: registry(gitea, async (url, { method }) => {
    if (url.endsWith('/reviews') && method === 'POST') return response({ id: ++posts, user: { login: 'reviewer' } }, 201);
    if (/\/reviews\/\d+\/comments$/u.test(url)) return discover
      ? response(url.endsWith('/1/comments') ? [{ id: 99, path: 'source.mjs', line: 3, body: 'Inline comment' }] : [])
      : response({ message: 'Unavailable' }, 503);
    if (url.endsWith('/reviews')) return response([{ id: 1, state: 'COMMENT' }, { id: 2, state: 'COMMENT' }]);
    if (url.endsWith('/comments') || url.endsWith('/statuses')) return response([]);
    return response(prPayload);
  }) });
  try {
    store.upsertRepo(gitea);
    const { pr: { prId } } = await store.openPr({ repo: gitea.repoKey, title: 'Feature', headRef: 'feature' });
    const inline = { path: 'source.mjs', line: 3, body: 'Inline comment' };
    const reply = { prId, ...inline, blocking: false, idempotencyKey: 'reply' };
    const review = { prId, reviewer: 'worker', verdict: 'comment', comments: [inline], idempotencyKey: 'review' };
    assert.equal((await store.replyToPrThread(reply)).thread.threadId, 'gt-rev-pending-1');
    assert.equal((await store.replyToPrThread(reply)).thread.threadId, 'gt-rev-pending-1');
    await assert.rejects(store.resolvePrThread({ prId, threadId: 'gt-rev-pending-1' }), { code: 'unsupported-operation' });
    assert.equal((await store.submitPrReview(review)).review.reviewId, '2');
    assert.equal((await store.submitPrReview(review)).review.reviewId, '2');
    assert.equal(posts, 2);
    discover = true;
    const refreshed = await store.getPr(prId, { refresh: true });
    assert.equal(refreshed.pr.threads.find(thread => thread.threadId === 'gt-rev-thr-99')?.blocking, false);
  } finally { store.close(); }
});

test('Gitea local resolution requires both the current Thread owner and authorized Vault access', async () => {
  let authorizeVault = true;
  let vaultCalls = 0;
  const adapterRegistry = registry(gitea, async url => {
    if (url.endsWith('/issues/1/comments')) return response([{ id: 17, user: { login: 'reviewer' }, body: 'Please address' }]);
    if (url.endsWith('/reviews') || url.endsWith('/statuses')) return response([]);
    return response(prPayload);
  }, async ({ targetUrl }) => {
    if (targetUrl.endsWith('/pulls/1')) {
      vaultCalls++;
      if (!authorizeVault) throw Object.assign(new Error('Vault policy denied'), { code: 'policy_denied' });
    }
    return { token: 'fixture-token' };
  });
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore(':memory:', { adapterRegistry });
  store.bindGatewayState(state);
  const plane = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
  const owner = { principal: 'owner', allowedMachines: ['thread-machine'] };
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'thread-machine', owner: 'owner' });
    store.upsertRepo(gitea);
    const { pr: { prId } } = await store.openPr({ repo: gitea.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    await store.getPr(prId, { refresh: true });
    const request = { op: 'prs.resolve', params: { prId, threadId: 'gt-disc-17' } };
    const initialCalls = vaultCalls;
    assert.equal((await plane.dispatch(request, { principal: 'other' })).code, 'forbidden');
    assert.equal((await plane.dispatch(request, { ...owner, allowedMachines: ['other-machine'] })).code, 'forbidden');
    assert.equal(vaultCalls, initialCalls);
    authorizeVault = false;
    assert.equal((await plane.dispatch(request, owner)).code, 'policy_denied');
    assert.equal(store.listPrThreads(prId)[0].resolved, false);
    authorizeVault = true;
    assert.equal((await plane.dispatch(request, owner)).ok, true);
    assert.equal((await store.getPr(prId, { refresh: true })).pr.threads[0].resolved, true);
  } finally {
    store.close();
    state.close();
  }
});

test('[os-boundary] ADO resumes at the first unacknowledged write after reopening the store', async () => {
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
      const text = JSON.parse(body).comments[0].content.split('\n\n')[0];
      calls.push(text);
      if (text === 'Second' && failLast) return response({ message: 'Unavailable' }, 429);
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
    await assert.rejects(store.submitPrReview({ ...request, idempotencyKey: null }), /idempotencyKey is required/u);
    assert.deepEqual(calls, []);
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

test('Azure DevOps review threads keep blocking decisions and normalized authors after refresh', async () => {
  const remoteThreads = [];
  const remote = { ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active', createdBy: { id: 'author-id' } };
  const adapterRegistry = registry(ado, async (url, { method, body }) => {
    if (url.includes('/connectionData?')) return response({ authenticatedUser: { id: 'reviewer-id' } });
    if (method === 'PUT') return response({ id: 'reviewer-id', uniqueName: 'reviewer' });
    if (url.includes('/threads?') && method === 'POST') {
      const thread = JSON.parse(body);
      const id = remoteThreads.length + 1;
      const author = id === 1 ? { uniqueName: 'reviewer' } : { uniqueName: 'automation', isContainer: true };
      const item = { ...thread, id, comments: thread.comments.map(comment => ({ ...comment, id, author })) };
      remoteThreads.push(item);
      return response(item);
    }
    if (url.includes('/threads?')) return response({ value: remoteThreads });
    if (url.includes('/statuses?')) return response({ value: [] });
    return response(remote);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo(ado);
    const { pr: { prId } } = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature' });
    const review = await store.submitPrReview({
      prId, reviewer: 'worker', verdict: 'request-changes', body: 'Blocking discussion', idempotencyKey: 'mixed-review',
      comments: [{ path: 'file.mjs', line: 1, blocking: false, body: 'Informational inline comment' }],
    });
    const verify = threads => {
      assert.deepEqual(threads.map(t => t.blocking), [true, false]);
      assert.deepEqual(threads.map(t => t.comments[0].authorKind), ['human', 'bot']);
      assert.ok(threads.every(t => !Object.hasOwn(t.comments[0], 'isBot')));
    };
    verify(review.pr.threads);
    verify(store.listPrThreads(prId));
    const refreshed = await store.getPr(prId, { refresh: true });
    verify(refreshed.pr.threads);
    assert.equal(refreshed.pr.unresolvedBlockingCount, 1);
  } finally { store.close(); }
});

test('Azure DevOps refresh preserves known commits for unchanged votes without inventing revisions', async () => {
  let headSha = 'head-one';
  const recorded = { id: 'reviewer-id', uniqueName: 'reviewer', vote: 0 };
  const external = { id: 'external-id', uniqueName: 'external-reviewer', vote: 10 };
  const adapterRegistry = registry(ado, async (url, { method, body }) => {
    if (url.includes('/connectionData?')) return response({ authenticatedUser: { id: recorded.id, uniqueName: recorded.uniqueName } });
    if (method === 'PUT') {
      recorded.vote = JSON.parse(body).vote;
      return response(recorded);
    }
    if (/\/(threads|statuses)\?/u.test(url)) return response({ value: [] });
    return response({
      ...adoRevision, lastMergeSourceCommit: { commitId: headSha }, pullRequestId: 1, title: 'Feature', status: 'active',
      createdBy: { id: 'author-id', uniqueName: 'author' }, reviewers: [recorded, external],
    });
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo(ado);
    const { pr: { prId } } = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature' });
    const { review } = await store.submitPrReview({ prId, reviewer: 'worker', verdict: 'approve' });
    assert.equal(review.commitSha, 'head-one');
    headSha = 'head-two';
    const { pr } = await store.getPr(prId, { refresh: true });
    assert.equal(pr.headSha, 'head-two');
    assert.deepEqual(Object.fromEntries(pr.reviews.map(vote => [vote.reviewId, vote.commitSha])), {
      'ado-rev-reviewer-id': 'head-one', 'ado-rev-external-id': null,
    });
    assert.equal(pr.reviewDecision, 'APPROVED');

    recorded.vote = -10;
    const refreshed = (await store.getPr(prId, { refresh: true })).pr;
    assert.equal(refreshed.reviews.find(vote => vote.reviewId === review.reviewId).commitSha, null);
    assert.equal(refreshed.reviewDecision, 'CHANGES_REQUESTED');
  } finally { store.close(); }
});

test('Azure DevOps comment reviews leave an existing changes-requested vote intact', async () => {
  let vote = -10;
  let votesWritten = 0;
  const remote = () => ({
    ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active', createdBy: { id: 'author-id', uniqueName: 'author' },
    reviewers: [{ id: 'reviewer-id', uniqueName: 'reviewer', vote }],
  });
  const adapterRegistry = registry(ado, async (url, { method, body }) => {
    if (url.includes('/connectionData?')) return response({ authenticatedUser: { id: 'reviewer-id', uniqueName: 'reviewer' } });
    if (method === 'PUT') {
      vote = JSON.parse(body).vote;
      votesWritten++;
      return response({ id: 'reviewer-id', uniqueName: 'reviewer' });
    }
    if (url.includes('/threads?') && method === 'POST') {
      return response({ id: 1, comments: [{ id: 1, author: { uniqueName: 'reviewer' } }] });
    }
    if (/\/(threads|statuses)\?/u.test(url)) return response({ value: [] });
    return response(remote());
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  try {
    store.upsertRepo(ado);
    const { pr: { prId } } = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature' });
    assert.equal((await store.getPr(prId, { refresh: true })).pr.reviewDecision, 'CHANGES_REQUESTED');
    const comment = await store.submitPrReview({ prId, reviewer: 'worker', verdict: 'comment', body: 'More detail' });
    assert.equal(comment.review.author, 'reviewer');
    assert.equal(comment.pr.reviewDecision, 'CHANGES_REQUESTED');
    assert.equal(votesWritten, 0);
    assert.equal((await store.getPr(prId, { refresh: true })).pr.reviewDecision, 'CHANGES_REQUESTED');
  } finally { store.close(); }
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
    assert.equal((await dispatch('prs.open', { repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'missing-thread' })).code, 'not-found');
    assert.equal(store.listPrs().length, 0);
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'writer' });
    seedPrBranch(state, github.repoKey, 'thread-1');
    const opened = await dispatch('prs.open', { repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const { pr: { prId }, claim } = opened.result;
    assert.equal((await dispatch('prs.update', { prId, state: 'closed' }, { principal: 'other', roles: [] })).code, 'forbidden');
    assert.equal((await dispatch('prs.waitReconcile', { prId }, { principal: 'other', roles: [] })).code, 'forbidden');
    assert.equal((await dispatch('prs.update', { prId, state: 'closed' }, { principal: 'writer', roles: [], allowedMachines: ['other-machine'] })).code, 'forbidden');
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
    const snapshot = await dispatch('observatory.snapshot', {});
    const record = snapshot.result.claims.find(c => c.claimId === claim.claimId);
    assert.equal(record.sessionId, 'thread-1');
    assert.equal(record.metadata.prId, prId);
    assert.equal((await dispatch('prs.waitReconcile', { prId }, reader)).code, 'forbidden');
    assert.equal((await dispatch('prs.wait', { prId }, reader)).ok, true);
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
    const reopened = await dispatch('prs.update', { prId, state: 'open' });
    assert.equal(reopened.result.claim.ownerId, 'thread-2');
    assert.equal(reopened.result.claim.status, 'active');
    assert.equal(state.getClaim(reopened.result.claim.claimId).status, 'requires-settlement');
    await dispatch('prs.update', { prId, state: 'closed' });
    state.upsertSession({ sessionId: 'thread-2', machineId: 'example-machine', owner: 'writer', status: 'closed' });
    assert.equal((await dispatch('prs.update', { prId, state: 'open' })).code, 'thread-reassignment-required');
    const reassigned = await dispatch('prs.update', { prId, state: 'open', threadId: 'thread-1' });
    assert.equal(reassigned.result.claim.ownerId, 'thread-1');
    store.cancelWaits();
    assert.equal((await dispatch('prs.open', { repo: github.repoKey, title: 'Another feature', headRef: 'more' })).code, 'standby-writer');
  } finally {
    store.close();
    state.close();
  }
});

test('read-only wait observes recorded events without starting the claim reconciler', async () => {
  let upstreamReads = 0;
  let merged = false;
  const adapterRegistry = registry(ado, async (url, { method }) => {
    if (method === 'GET') upstreamReads++;
    if (/\/(threads|statuses)\?/u.test(url)) return response({ value: [] });
    return response({ pullRequestId: 1, title: 'Feature', status: merged ? 'completed' : 'active', createdBy: { id: 'author-id' } });
  });
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore(':memory:', { adapterRegistry });
  store.bindGatewayState(state);
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
  const writer = { principal: 'writer' };
  const reader = { principal: 'reader', roles: ['state-reader'] };
  const keepAlive = setInterval(() => {}, 100);
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: writer.principal });
    store.upsertRepo(ado);
    const opened = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const params = { prId: opened.pr.prId, sinceCursor: opened.cursor, until: 'pr.merged', timeoutMs: 50 };
    merged = true;
    const passive = await control.dispatch({ op: 'prs.wait', params }, reader);
    assert.equal(passive.result.timedOut, true);
    assert.equal(upstreamReads, 0);
    assert.equal((await store.getPr(params.prId)).pr.state, 'open');
    assert.equal(state.getClaim(opened.claim.claimId).status, 'requires-settlement');
    const waiting = control.dispatch({ op: 'prs.wait', params: { ...params, timeoutMs: 1000 } }, reader);
    const reconciled = await control.dispatch({ op: 'prs.waitReconcile', params: { ...params, timeoutMs: 1000 } }, writer);
    assert.equal(reconciled.ok, true, reconciled.message);
    const observed = await waiting;
    assert.equal(observed.result.events[0].eventType, 'pr.merged');
    assert.equal(state.getClaim(opened.claim.claimId).status, 'released');
  } finally {
    clearInterval(keepAlive);
    store.close();
    state.close();
  }
});

test('reconciling waits settle claims before returning stored terminal events, without another forge read', async () => {
  let status = 'active';
  let upstreamReads = 0;
  const adapterRegistry = registry(ado, async (url, { method }) => {
    if (method === 'GET') upstreamReads++;
    if (/\/(threads|statuses)\?/u.test(url)) return response({ value: [] });
    return response({ ...adoRevision, pullRequestId: 1, title: 'Feature', status, createdBy: { id: 'author-id' } });
  });
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore(':memory:', { adapterRegistry });
  store.bindGatewayState(state);
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
  const owner = { principal: 'writer' };
  const reader = { principal: 'reader', roles: ['state-reader'] };
  const dispatch = (op, params, actor = owner) => control.dispatch({ op, params }, actor);
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: owner.principal });
    store.upsertRepo(ado);
    const opened = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const { pr: { prId }, claim } = opened;
    status = 'abandoned';
    assert.equal((await dispatch('prs.get', { prId, refresh: true })).result.pr.state, 'closed');
    const wait = { prId, sinceCursor: opened.cursor, until: 'pr.closed' };
    const passive = await dispatch('prs.wait', wait, reader);
    assert.equal(passive.result.events[0].eventType, 'pr.closed');
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
    status = 'active';
    assert.equal((await dispatch('prs.get', { prId, refresh: true })).result.pr.state, 'open');
    assert.equal((await dispatch('prs.waitReconcile', wait)).ok, true);
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement', 'An old close event must not settle a reopened PR');
    status = 'completed';
    assert.equal((await dispatch('prs.get', { prId, refresh: true })).result.pr.state, 'merged');
    const readsBeforeWait = upstreamReads;
    const mergeWait = { ...wait, sinceCursor: passive.result.cursor, until: 'pr.merged' };
    assert.equal((await dispatch('prs.waitReconcile', mergeWait, { principal: 'other' })).code, 'forbidden');
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
    const reconciled = await dispatch('prs.waitReconcile', mergeWait);
    assert.equal(reconciled.result.events[0].eventType, 'pr.merged');
    assert.equal(state.getClaim(claim.claimId).settlementReason, 'pr-merged');
    assert.equal(upstreamReads, readsBeforeWait);
  } finally {
    store.close();
    state.close();
  }
});

test('forge writes roll back if the Gateway lease fails at commit and never hold it across network calls', async () => {
  let leaseHeld = false;
  let refuseCommit = false;
  let calls = 0;
  const adapterRegistry = registry(github, async () => {
    assert.equal(leaseHeld, false);
    calls++;
    return response(prPayload);
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  store.bindGatewayState({
    withWriterLease(fn) {
      assert.equal(leaseHeld, false);
      leaseHeld = true;
      try {
        return fn(() => {
          if (refuseCommit) throw Object.assign(new Error('Writer lease expired'), { code: 'concurrent-writer' });
        });
      } finally { leaseHeld = false; }
    },
  });
  try {
    refuseCommit = true;
    assert.throws(() => store.upsertRepo(github), { code: 'concurrent-writer' });
    assert.equal(store.getRepo(github), null);
    refuseCommit = false;
    store.upsertRepo(github);
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature', idempotencyKey: 'same-open' };
    refuseCommit = true;
    await assert.rejects(store.openPr(args), { code: 'concurrent-writer' });
    assert.equal(calls, 0, 'The checkpoint must commit before the provider write');
    refuseCommit = false;
    assert.equal((await store.openPr(args)).pr.state, 'open');
    assert.equal(calls, 1);
    refuseCommit = true;
    await assert.rejects(store.replyToPrThread({ prId: normalizePrId(github, 1).prId, body: 'Reply', idempotencyKey: 'reply-key' }),
      { code: 'concurrent-writer' });
    assert.equal(calls, 1);
  } finally { store.close(); }
});

test('an unfinished PR create retry preserves a newer snapshot and settled claim', { timeout: 5000 }, async () => {
  let posts = 0;
  const { prId, ...identity } = normalizePrId(github, 1);
  const original = { ...identity, prId, state: 'open', title: 'Feature', headSha: 'head-sha', baseRef: 'main' };
  const refreshStarted = Promise.withResolvers();
  const resumeRefresh = Promise.withResolvers();
  const adapter = {
    async openPr() {
      posts++;
      return original;
    },
    async getPr() {
      refreshStarted.resolve();
      await resumeRefresh.promise;
      return original;
    },
    async updatePr(_repo, _number, { state, title }) { return { ...original, state, title }; },
  };
  let refuseCompletion = false;
  let interrupted = false;
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore(':memory:', {
    adapterRegistry: { getAdapter: () => adapter },
    onEvent(event) {
      if (event.eventType === 'pr.opened' && !interrupted) {
        interrupted = true;
        refuseCompletion = true;
      }
    },
  });
  store.bindGatewayState({
    ...state,
    withWriterLease(fn) {
      return state.withWriterLease(assertLease => fn(() => {
        assertLease();
        if (refuseCompletion) {
          refuseCompletion = false;
          throw Object.assign(new Error('Writer lease expired before completing create'), { code: 'concurrent-writer' });
        }
      }));
    },
  });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
  const dispatch = (op, params) => control.dispatch({ op, params }, { principal: 'writer' });
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'writer' });
    store.upsertRepo(github);
    seedPrBranch(state, github.repoKey, 'thread-1');
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1', idempotencyKey: 'same-open' };
    assert.equal((await dispatch('prs.open', args)).code, 'concurrent-writer');
    assert.equal(store.hasPendingThreadCreate('thread-1'), true);
    assert.equal((await store.getPr(prId)).claim.status, 'active');
    const refreshing = store.getPr(prId, { refresh: true });
    await refreshStarted.promise;
    const closing = dispatch('prs.update', { prId, state: 'closed', title: 'Updated before closing' });
    await new Promise(resolve => setImmediate(resolve));
    const retrying = dispatch('prs.open', args);
    await new Promise(resolve => setImmediate(resolve));
    resumeRefresh.resolve();
    await refreshing;
    const closed = (await closing).result;
    assert.equal(closed.claim.status, 'settled');
    const retried = (await retrying).result;
    assert.deepEqual(retried, closed);
    assert.deepEqual((await dispatch('prs.open', args)).result, retried);
    assert.equal(store.hasPendingThreadCreate('thread-1'), false);
    assert.deepEqual(await store.getPr(prId), { pr: closed.pr, claim: closed.claim });
    assert.deepEqual((await store.waitForPrEvents({ prId, timeoutMs: 1 })).events.map(e => e.eventType), ['pr.opened', 'pr.closed']);
    assert.equal(posts, 1);
  } finally {
    resumeRefresh.resolve();
    store.close();
    state.close();
  }
});

test('a Thread-bound create retry preserves the refreshed PR and restores its required checks', async () => {
  for (const owner of [null, 'thread-2']) {
    const identity = normalizePrId(github, 1);
    const { prId } = identity;
    let posts = 0;
    let merges = 0;
    let createCheckPassed = false;
    let writesUntilSnapshotFailure = 0;
    const adapter = {
      async openPr() {
        posts++;
        writesUntilSnapshotFailure = 2; // The checkpoint commits; the snapshot does not.
        return { ...identity, state: 'open', title: 'Feature', headSha: 'create-head' };
      },
      async getPr() {
        return {
          ...identity, state: 'open', title: 'Feature after refresh', headSha: 'new-head',
          reviews: [{ reviewId: '4', author: 'reviewer', verdict: 'approve' }],
          checks: [
            { name: 'repo-ci', status: 'success' },
            ...(createCheckPassed ? [{ name: 'create-ci', status: 'success' }] : []),
          ],
        };
      },
      async mergePr() { merges++; return { merged: true }; },
    };
    const state = createGatewayStateStore({ statePath: null });
    const store = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
    store.bindGatewayState({
      ...state,
      withWriterLease(fn) {
        return state.withWriterLease(assertLease => fn(() => {
          assertLease();
          if (writesUntilSnapshotFailure > 0 && --writesUntilSnapshotFailure === 0) {
            throw Object.assign(new Error('Snapshot write failed'), { code: 'concurrent-writer' });
          }
        }));
      },
    });
    const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], getForgeStore: () => store });
    const call = async (op, params) => {
      const reply = await control.dispatch({ op, params }, { principal: 'writer' });
      assert.equal(reply.ok, true, reply.message);
      return reply.result;
    };
    try {
      for (const sessionId of ['thread-1', 'thread-2']) state.upsertSession({ sessionId, machineId: 'example-machine', owner: 'writer' });
      store.upsertRepo({ ...github, prProfile: { mergePolicy: 'self-merge', requiredChecks: ['repo-ci'] } });
      seedPrBranch(state, github.repoKey, 'thread-1');
      const prProfile = { requiredChecks: ['create-ci'] };
      const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1', idempotencyKey: 'same-open', prProfile };
      const failed = await control.dispatch({ op: 'prs.open', params: args }, { principal: 'writer' });
      assert.equal(failed.code, 'concurrent-writer');
      assert.equal(store.hasPendingThreadCreate('thread-1'), true);
      assert.equal(await store.getPr(prId), null);
      const refreshed = await call('prs.get', { prId, refresh: true });
      assert.equal(refreshed.pr.threadId, null);
      assert.equal(refreshed.claim, null);
      assert.equal(refreshed.pr.prProfileOverride, null);
      const prior = owner ? await call('prs.update', { prId, threadId: owner }) : refreshed;
      const retried = await call('prs.open', args);
      const expectedOwner = owner ?? args.threadId;
      assert.deepEqual(retried.pr, {
        ...prior.pr, threadId: expectedOwner, prProfileOverride: prProfile,
        prProfile: { ...prior.pr.prProfile, requiredChecks: ['repo-ci', 'create-ci'] },
      });
      assert.equal(retried.claim?.ownerId, expectedOwner);
      assert.equal(retried.claim?.status, 'active');
      if (owner) assert.deepEqual(retried.claim, prior.claim);
      assert.equal(store.hasPendingThreadCreate('thread-1'), false);
      assert.deepEqual(await call('prs.get', { prId }), { pr: retried.pr, claim: retried.claim });
      assert.equal(posts, 1);
      const blocked = await control.dispatch({ op: 'prs.merge', params: { prId } }, { principal: 'writer' });
      assert.equal(blocked.code, 'merge-blocked');
      assert.match(blocked.message, /create-ci.*missing/u);
      assert.equal(merges, 0);
      createCheckPassed = true;
      assert.equal((await call('prs.merge', { prId })).merged, true);
    } finally {
      store.close();
      state.close();
    }
  }
});

test('[os-boundary] a Gateway backup restores the configured forge database and completed PR retry checkpoints', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'forge-backup-'));
  makeSnapshotStagingPrivate(dir);
  const file = join(dir, 'custom.sqlite');
  const statePath = join(dir, 'gateway.json');
  let posts = 0;
  const adapterRegistry = registry(github, async () => { posts++; return response(prPayload); });
  const hub = createGatewayHub({
    statePath, forgeStorePath: file, forgeAdapterRegistry: adapterRegistry,
    verifyAuth: async () => ({ ok: true, principal: 'writer', roles: ['admin'] }),
  });
  let connector, restoredState, restoredForge;
  try {
    const { port } = await hub.listen();
    connector = createGatewayConnector({
      machineId: 'reader-node', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
    });
    await connector.start();
    const client = createGatewayStateClient({ connector });
    const store = hub.forgeStore;
    store.upsertRepo(github);
    store.upsertProject({ projectId: 'example-project' });
    hub.stateStore.upsertSession({ sessionId: 'thread-1', machineId: 'reader-node', owner: 'writer' });
    const args = { repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1', idempotencyKey: 'open-key' };
    const open = await store.openPr(args);
    const backup = await client.createBackup('test');
    assert.equal(existsSync(backup.forgeBackupPath), true);
    assert.equal(existsSync(backup.agendaBackupPath), true);
    const restored = restoreGatewayStateBackup({
      backupPath: backup.backupPath, statePath: join(dir, 'fresh', 'state.json'), forgeStorePath: join(dir, 'fresh', 'custom.sqlite'),
    });
    assert.equal(existsSync(restored.agendaStorePath), true);
    restoredState = createGatewayStateStore({ statePath: restored.statePath });
    restoredForge = openForgeStore(restored.forgeStorePath, { adapterRegistry });
    restoredForge.bindGatewayState(restoredState);
    assert.equal(restoredForge.getProject('example-project').projectId, 'example-project');
    assert.equal((await restoredForge.getPr(open.pr.prId)).claim.claimId, open.claim.claimId);
    assert.deepEqual(await restoredForge.openPr(args), open);
    assert.equal(posts, 1);
  } finally {
    restoredForge?.close();
    restoredState?.close();
    await connector?.close();
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[os-boundary] terminal snapshots and cursor rows commit or roll back together before claim reconciliation', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'forge-atomic-'));
  const file = join(dir, 'forges.sqlite');
  const state = createGatewayStateStore({ statePath: null });
  const started = Promise.withResolvers();
  const completion = Promise.withResolvers();
  let remoteMerged = false;
  const snapshot = repo => ({
    ...normalizePrId(repo, 1), title: 'Feature', state: remoteMerged ? 'merged' : 'open',
    merged: remoteMerged, headSha: 'head-sha', prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 },
  });
  const adapter = {
    async openPr(repo) { return snapshot(repo); },
    async getPr(repo) { return snapshot(repo); },
    async mergePr() {
      started.resolve();
      await completion.promise;
      remoteMerged = true;
      return { merged: true, sha: 'merge-sha' };
    },
  };
  const notified = [];
  const store = openForgeStore(file, { adapterRegistry: { getAdapter: () => adapter }, onEvent: ev => notified.push(ev) });
  const reader = new DatabaseSync(file);
  store.bindGatewayState(state);
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'first-owner' });
    state.upsertSession({ sessionId: 'thread-2', machineId: 'example-machine', owner: 'next-owner' });
    store.upsertRepo({ ...github, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
    const opened = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const { prId } = opened.pr;
    const terminalRows = () => reader.prepare("SELECT * FROM pr_events WHERE pr_id = ? AND event_type = 'pr.merged'").all(prId);
    const readState = () => reader.prepare('SELECT state FROM prs WHERE pr_id = ?').get(prId)?.state;
    reader.exec(`CREATE TRIGGER refuse_merge_event BEFORE INSERT ON pr_events
      WHEN NEW.event_type = 'pr.merged' BEGIN SELECT RAISE(ABORT, 'test cursor write failure'); END;`);
    remoteMerged = true;
    await assert.rejects(store.syncPrBackground(prId), /test cursor write failure/u);
    assert.equal(readState(), 'open');
    assert.deepEqual(terminalRows(), []);
    assert.equal(notified.some(ev => ev.eventType === 'pr.merged'), false);
    assert.equal(state.getClaim(opened.claim.claimId).status, 'requires-settlement');
    reader.exec('DROP TRIGGER refuse_merge_event');
    remoteMerged = false;
    const merging = store.mergePr({ prId, authorizeClaim(claim) {
      if (claim.ownerId !== 'thread-1') throw Object.assign(new Error('Claim transferred'), { code: 'forbidden' });
    } });
    await Promise.race([started.promise, merging.then(() => assert.fail('Merge did not reach the forge'))]);
    const { claim } = state.transferClaim(opened.claim.claimId, { toSessionId: 'thread-2' });
    completion.resolve();
    await assert.rejects(merging, { code: 'forbidden' });
    assert.equal(readState(), 'merged');
    assert.equal(terminalRows().length, 1);
    assert.equal(notified.filter(ev => ev.eventType === 'pr.merged').length, 1);
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
    const wait = await store.waitForPrEvents({ prId, sinceCursor: opened.cursor, until: 'pr.merged', reconcile: true });
    assert.equal(wait.events[0].cursor, Number(terminalRows()[0].cursor));
    assert.equal(state.getClaim(claim.claimId).status, 'released');
  } finally {
    completion.resolve();
    reader.close();
    store.close();
    state.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a PR update rejects a different identity without touching either snapshot or claim', async () => {
  const state = createGatewayStateStore({ statePath: null });
  let nextNumber = 0;
  const adapter = {
    async openPr(repo) {
      return { ...normalizePrId(repo, ++nextNumber), state: 'open', title: `PR ${nextNumber}` };
    },
    async updatePr(repo) {
      return { ...normalizePrId(repo, 2), state: 'closed', title: 'Unexpected result' };
    },
  };
  const store = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
  store.bindGatewayState(state);
  try {
    store.upsertRepo(github);
    const opened = [];
    for (const threadId of ['thread-1', 'thread-2']) {
      state.upsertSession({ sessionId: threadId, machineId: 'example-machine', owner: threadId });
      opened.push(await store.openPr({ repo: github.repoKey, threadId, title: 'Feature', headRef: threadId }));
    }
    const [first, second] = opened;
    const snapshot = entry => store.getPr(entry.pr.prId);
    const before = await Promise.all(opened.map(snapshot));
    await assert.rejects(store.updatePr({ prId: first.pr.prId, title: 'New title' }), { code: 'forge-invalid-response' });
    assert.deepEqual(await Promise.all(opened.map(snapshot)), before);
    assert.equal(state.getClaim(second.claim.claimId).status, 'requires-settlement');
  } finally {
    store.close();
    state.close();
  }
});

test('PR refresh and reconciliation reject mismatched adapter identities before writing snapshots or settling claims', async () => {
  const state = createGatewayStateStore({ statePath: null });
  let nextNumber = 0;
  let remote;
  const adapter = {
    async openPr(repo) {
      return remote || { ...normalizePrId(repo, ++nextNumber), state: 'open', title: `PR ${nextNumber}` };
    },
    async getPr() { return remote; },
  };
  const store = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
  store.bindGatewayState(state);
  try {
    store.upsertRepo(github);
    const opened = [];
    for (const threadId of ['thread-1', 'thread-2']) {
      state.upsertSession({ sessionId: threadId, machineId: 'example-machine', owner: threadId });
      opened.push(await store.openPr({ repo: github.repoKey, threadId, title: 'Feature', headRef: threadId }));
    }
    const [first, second] = opened;
    const { prId } = first.pr;
    const snapshots = () => Promise.all(opened.map(entry => store.getPr(entry.pr.prId)));
    const before = await snapshots();
    const priorEvents = await Promise.all(opened.map(entry => store.waitForPrEvents({ prId: entry.pr.prId })));
    const invalid = { code: 'forge-invalid-response' };
    const terminal = { ...normalizePrId(github, 1), state: 'closed', title: 'Unexpected result' };
    for (const wrongIdentity of [
      normalizePrId(github, 2),
      { prId: second.pr.prId },
      { repoKey: gitea.repoKey },
      { number: 2 },
    ]) {
      remote = { ...terminal, ...wrongIdentity };
      await assert.rejects(store.getPr(prId, { refresh: true }), invalid);
      await assert.rejects(store.syncPrBackground(prId, {
        authorizeClaim: claim => assert.equal(claim.ownerId, 'thread-1'),
      }), invalid);
    }
    remote = { ...terminal, ...normalizePrId(gitea, 3) };
    await assert.rejects(store.openPr({ repo: github.repoKey, title: 'New feature', headRef: 'new-feature' }), invalid);
    assert.equal(await store.getPr(remote.prId), null);
    assert.deepEqual(await snapshots(), before);
    assert.deepEqual(await Promise.all(opened.map(entry => store.waitForPrEvents({ prId: entry.pr.prId }))), priorEvents);
    for (const { claim } of opened) assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
  } finally {
    store.close();
    state.close();
  }
});

test('a claim transfer during a forge read does not lose the stored merge event', async () => {
  const state = createGatewayStateStore({ statePath: null });
  const merged = Promise.withResolvers();
  const started = Promise.withResolvers();
  const adapterRegistry = registry(ado, async (url, { method }) => {
    if (/\/(threads|statuses)\?/u.test(url)) return response({ value: [] });
    if (method === 'GET') {
      started.resolve();
      await merged.promise;
    }
    return response({ pullRequestId: 1, title: 'Feature', status: method === 'GET' ? 'completed' : 'active' });
  });
  const store = openForgeStore(':memory:', { adapterRegistry });
  store.bindGatewayState(state);
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'first-owner' });
    state.upsertSession({ sessionId: 'thread-2', machineId: 'example-machine', owner: 'next-owner' });
    store.upsertRepo(ado);
    const opened = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const { prId } = opened.pr;
    const syncing = store.syncPrBackground(prId, {
      authorizeClaim(claim) {
        assert.equal(claim.ownerId, 'thread-2');
        throw Object.assign(new Error('Claim transferred'), { code: 'forbidden' });
      },
    });
    await started.promise;
    const { claim } = state.transferClaim(opened.claim.claimId, { toSessionId: 'thread-2' });
    merged.resolve();
    await assert.rejects(syncing, { code: 'forbidden' });
    assert.equal(state.getClaim(claim.claimId).status, 'requires-settlement');
    const observed = await store.waitForPrEvents({ prId, sinceCursor: opened.cursor, until: 'pr.merged' });
    assert.equal(observed.events[0].eventType, 'pr.merged');
    assert.equal((await store.getPr(prId)).pr.state, 'merged');
  } finally {
    merged.resolve();
    store.close();
    state.close();
  }
});

test('background reconciliation restores a closed PR claim when the forge reopens it', async () => {
  let status = 'active';
  const adapterRegistry = registry(ado, async url => {
    if (/\/(threads|statuses)\?/u.test(url)) return response({ value: [] });
    return response({ ...adoRevision, pullRequestId: 1, title: 'Feature', status, createdBy: { id: 'author-id' } });
  });
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore(':memory:', { adapterRegistry });
  store.bindGatewayState(state);
  try {
    state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'worker' });
    store.upsertRepo(ado);
    const opened = await store.openPr({ repo: ado.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
    const { prId } = opened.pr;
    status = 'abandoned';
    assert.equal((await store.syncPrBackground(prId)).claim.status, 'settled');
    status = 'active';
    const reopened = await store.syncPrBackground(prId);
    assert.equal(reopened.pr.state, 'open');
    assert.equal(reopened.claim.ownerId, 'thread-1');
    assert.equal(state.getClaim(reopened.claim.claimId).status, 'requires-settlement');
    assert.equal((await store.syncPrBackground(prId)).claim.claimId, reopened.claim.claimId);
  } finally {
    store.close();
    state.close();
  }
});

test('[os-boundary] Forge refuses linked SQLite paths without touching the target', t => {
  const root = mkdtempSync(join(tmpdir(), 'forge-links-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = mkdtempSync(join(root, 'unowned-'));
  const target = join(dir, 'unowned.sqlite');
  writeFileSync(target, 'Original file content');
  const linkedDir = join(root, 'linked-directory');
  symlinkSync(dir, linkedDir, 'junction');
  assert.throws(() => openForgeStore(join(linkedDir, 'new.sqlite')), { code: 'unsafe-path' });
  assert.equal(existsSync(join(dir, 'new.sqlite')), false);
  mkdirSync(join(dir, 'subdir'));
  const nestedPath = join(linkedDir, 'subdir', 'new.sqlite');
  assert.throws(() => openForgeStore(nestedPath), { code: 'unsafe-path' });
  assert.throws(() => snapshotSqliteDatabase(nestedPath, join(root, 'snapshot.sqlite')), { code: 'unsafe-path' });
  assert.throws(() => openForgeStore(join(linkedDir, 'subdir', 'missing', 'new.sqlite')), { code: 'unsafe-path' });
  assert.equal(existsSync(join(dir, 'subdir', 'new.sqlite')), false);
  assert.equal(existsSync(join(dir, 'subdir', 'missing')), false);

  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const file = join(root, `forge-${suffix.length}.sqlite`);
    try {
      symlinkSync(target, `${file}${suffix}`, 'file');
    } catch (err) {
      if (process.platform === 'win32' && ['EPERM', 'EACCES'].includes(err.code)) {
        t.diagnostic('Windows runner does not allow file symlinks; verified the directory junction');
        break;
      }
      throw err;
    }
    assert.throws(() => openForgeStore(file), { code: 'unsafe-path' });
    assert.equal(readFileSync(target, 'utf8'), 'Original file content');
  }
});

function windowsAcl(path, script) {
  const root = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  const executable = join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const result = spawnSync(executable, ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference = 'Stop'; ${script}`], {
    env: { ...process.env, APERTURE_FORGE_ACL_TEST_PATH: path }, encoding: 'utf8', windowsHide: true, timeout: 5000,
  });
  assert.equal(result.status, 0, result.stderr || result.error?.message);
  return result.stdout.trim();
}

test('[os-boundary] Forge secures its Windows database and new sidecars', { skip: process.platform !== 'win32' }, t => {
  const dir = mkdtempSync(join(tmpdir(), 'forge-private-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'forges.sqlite');
  const original = new DatabaseSync(file);
  original.close();
  windowsAcl(file, `
    $file = $env:APERTURE_FORGE_ACL_TEST_PATH
    $acl = [IO.File]::GetAccessControl($file)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      [Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow'))
    [IO.File]::SetAccessControl($file, $acl)
  `);
  const store = openForgeStore(file);
  try {
    store.upsertRepo(github);
    assert.equal(windowsAcl(file, `
      $file = $env:APERTURE_FORGE_ACL_TEST_PATH
      $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
      function Check($acl) {
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if ($rules.Count -ne 1 -or $rules[0].IdentityReference -ne $user) { throw 'Expected owner-only storage' }
      }
      Check ([IO.Directory]::GetAccessControl([IO.Path]::GetDirectoryName($file)))
      foreach ($path in @($file, "$file-wal", "$file-shm")) { Check ([IO.File]::GetAccessControl($path)) }
      'private'
    `), 'private');
  } finally { store.close(); }
});

test('[os-boundary] Forge rejects shared Windows storage without altering unrelated files', { skip: process.platform !== 'win32' }, t => {
  const dir = mkdtempSync(join(tmpdir(), 'forge-shared-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  windowsAcl(dir, `
    $dir = $env:APERTURE_FORGE_ACL_TEST_PATH
    $acl = [IO.Directory]::GetAccessControl($dir)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      [Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'ReadAndExecute', 'ObjectInherit', 'None', 'Allow'))
    [IO.Directory]::SetAccessControl($dir, $acl)
  `);
  const unrelated = join(dir, 'other-state');
  writeFileSync(unrelated, 'Unrelated data');
  const readAcl = () => windowsAcl(unrelated, '[IO.File]::GetAccessControl($env:APERTURE_FORGE_ACL_TEST_PATH).Sddl');
  const previous = readAcl();
  const target = join(dir, 'forges.sqlite');
  assert.throws(() => openForgeStore(target), { code: 'unsafe-path' });
  assert.equal(existsSync(target), false);
  assert.equal(readAcl(), previous);
  assert.equal(readFileSync(unrelated, 'utf8'), 'Unrelated data');
});

test('[os-boundary] a corrupt forge database fails closed without disabling the Gateway Hub', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'forge-corrupt-'));
  const file = join(dir, 'forges.sqlite');
  writeFileSync(file, 'not a SQLite database');
  const stateStore = createGatewayStateStore({ statePath: null });
  const diagnostics = [];
  const hub = createGatewayHub({
    stateStore, closeStateStore: true, forgeStorePath: file,
    verifyAuth: async () => ({ ok: true, principal: 'writer', roles: ['admin'] }),
    onStateError(error, context) { diagnostics.push({ error, context }); },
  });
  try {
    const { port } = await hub.listen();
    const base = `http://127.0.0.1:${port}`;
    const rpc = async (op, params = {}) => (await fetch(`${base}/api/v1/rpc`, {
      method: 'POST', headers: { Authorization: 'Bearer fixture', 'Content-Type': 'application/json' },
      body: JSON.stringify({ op, params }),
    })).json();
    assert.equal(hub.forgeStore, null);
    assert.equal(hub.forgeStoreError.code, 'forge-unavailable');
    const health = await (await fetch(`${base}/healthz`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.forge.code, 'forge-unavailable');
    assert.equal(diagnostics[0].context.op, 'forge.open');
    assert.equal((await rpc('sessions.list')).ok, true);
    assert.equal((await rpc('prs.list')).code, 'forge-unavailable');
    stateStore.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'writer' });
    assert.equal((await rpc('sessions.close', { sessionId: 'thread-1' })).code, 'forge-unavailable');
    assert.notEqual(stateStore.getSession('thread-1').status, 'closed');
    assert.equal(diagnostics.length, 1);
  } finally {
    await hub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hub Vault streams honor requester scope, preserve split UTF-8 and reject oversized replies', async () => {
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
    forgeAccountBindings: { [repo.repoKey]: 'vault:Example-Binding' },
  });
  const { port } = await hub.listen();
  const provider = createGatewayConnector({
    machineId: 'vault-node', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'worker' },
  });
  let lookup;
  let consumer;
  let refusal = false;
  let oversized = false;
  let closedOversized;
  const oversizedClosed = new Promise(resolve => { closedOversized = resolve; });
  const token = 'caf\u00e9';
  try {
    await provider.start();
    await provider.registerProvider({
      service: 'vault', role: 'authority',
      onStream(stream, context) {
        consumer = context.consumerPrincipal;
        stream.onData(chunk => {
          lookup = JSON.parse(chunk.toString('utf8'));
          if (oversized) {
            stream.onClose(closedOversized);
            stream.write(Buffer.alloc(64 * 1024, 0x61));
            stream.write(Buffer.alloc(64 * 1024, 0x61));
            stream.write(Buffer.from('a'));
            return;
          }
          const reply = Buffer.from(JSON.stringify(refusal
            ? { ok: false, code: 'policy_denied', error: 'Allow this repository path in the Vault binding', hint: 'Update allowedPathPrefixes' }
            : { ok: true, token, scheme: 'token' }) + '\n', 'utf8');
          if (refusal) { stream.write(reply); return; }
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
    hub.stateStore.upsertSession({ sessionId: 'vault-worker', machineId: 'vault-node', owner: 'worker' });
    seedPrBranch(hub.stateStore, repo.repoKey, 'vault-worker');
    const args = { repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'vault-worker' };
    assert.equal((await rpc('prs.open', args, 'limited')).code, 'forbidden');
    assert.equal((await rpc('prs.open', args, 'unowned')).code, 'forbidden');
    assert.equal(lookup, undefined);
    const opened = await rpc('prs.open', args, 'worker');
    assert.equal(opened.ok, true, opened.message);
    assert.equal(consumer, 'worker');
    assert.equal(lookup.bindingId, 'Example-Binding');
    assert.equal(lookup.targetUrl, `http://127.0.0.1:${forgePort}/api/v1/repos/example/app/pulls`);
    assert.deepEqual(seen, [{ url: '/api/v1/repos/example/app/pulls', authorization: `token ${token}` }]);
    refusal = true;
    const denied = await rpc('prs.open', { ...args, idempotencyKey: 'policy-denied' }, 'worker');
    assert.equal(denied.code, 'policy_denied');
    assert.match(denied.message, /Allow this repository path/u);
    assert.equal(denied.detail.hint, 'Update allowedPathPrefixes');
    oversized = true;
    const tooLarge = await rpc('prs.open', { ...args, idempotencyKey: 'vault-oversized' }, 'worker');
    assert.equal(tooLarge.code, 'vault-response-too-large');
    await oversizedClosed;
    assert.equal(seen.length, 1);
  } finally {
    await provider.close();
    await hub.close();
    await new Promise(resolve => forgeServer.close(resolve));
  }
});

test('shared permanent poll errors reach every same-PR subscriber but authorization errors do not', async () => {
  for (const code of ['vault-binding-unconfigured', 'forbidden', 'policy_denied', 'sign_in_required']) {
    const started = Promise.withResolvers();
    const release = Promise.withResolvers();
    const adapter = {
      async openPr(repo) { return { ...normalizePrId(repo, 1), state: 'open' }; },
      async getPr(repo) {
        if (!release.firstFinished) {
          started.resolve();
          await release.promise;
          release.firstFinished = true;
          throw Object.assign(new Error('Polling failed'), { code });
        }
        return { ...normalizePrId(repo, 1), state: 'closed' };
      },
    };
    const store = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
    const keepAlive = setInterval(() => {}, 100);
    try {
      store.upsertRepo(github);
      const { pr: { prId }, cursor } = await store.openPr({ repo: github.repoKey, title: 'Feature', headRef: 'feature' });
      const args = { prId, sinceCursor: cursor, until: 'pr.closed', timeoutMs: 500, reconcile: true };
      const first = assert.rejects(store.waitForPrEvents(args), { code });
      await started.promise;
      const secondWait = store.waitForPrEvents(args);
      const sharedFailure = code === 'vault-binding-unconfigured';
      const second = sharedFailure ? assert.rejects(secondWait, { code }) : secondWait;
      release.resolve();
      await first;
      if (!sharedFailure) assert.equal((await second).events[0]?.eventType, 'pr.closed', code);
      else await second;
    } finally {
      release.resolve();
      clearInterval(keepAlive);
      store.close();
    }
  }
});

test('prs.waitReconcile reports an unavailable Vault provider only to the affected requester', { timeout: 5000 }, async () => {
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  const adapterRegistry = registry(gitea, async (url, { method }) => {
    if (method === 'POST') return response(prPayload);
    if (new URL(url).pathname.endsWith('/pulls/1')) return response({ ...prPayload, state: 'closed' });
    return response([]);
  }, async ({ actor }) => {
    if (actor?.principal === 'unavailable') {
      started.resolve();
      await release.promise;
      throw Object.assign(new Error('Vault credential provider is unavailable'), { code: 'provider_unavailable' });
    }
    return { token: 'fixture-token' };
  });
  const state = createGatewayStateStore({ statePath: null });
  const store = openForgeStore(':memory:', { adapterRegistry });
  const control = createControlPlane({ stateStore: state, getForgeStore: () => store, listLiveProviders: () => [] });
  const keepAlive = setInterval(() => {}, 100);
  try {
    store.upsertRepo(gitea);
    const { pr: { prId }, cursor } = await store.openPr({ repo: gitea.repoKey, title: 'Feature', headRef: 'feature' });
    const wait = principal => control.dispatch({
      op: 'prs.waitReconcile', params: { prId, sinceCursor: cursor, until: 'pr.closed', timeoutMs: 500 },
    }, { principal });
    const first = wait('unavailable');
    await started.promise;
    const second = wait('healthy');
    release.resolve();
    const refusal = await first;
    assert.equal(refusal.code, 'provider_unavailable');
    assert.match(refusal.message, /Vault credential provider is unavailable/u);
    const healthy = await second;
    assert.equal(healthy.ok, true, healthy.message);
    assert.equal(healthy.result.events[0]?.eventType, 'pr.closed');
  } finally {
    release.resolve();
    clearInterval(keepAlive);
    store.close();
    state.close();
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
      reconcile: true,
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

test('six busy PRs share the binding budget in round-robin order across successive rounds', async () => {
  let now = Date.now();
  let nextNumber = 0;
  const refreshes = [];
  const controller = new AbortController();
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
  const store = openForgeStore(':memory:', { adapterRegistry, nowMs: () => now });
  try {
    store.upsertRepo(github);
    const open = headRef => store.openPr({ repo: github.repoKey, title: 'Feature', headRef });
    const prs = await Promise.all(Array.from({ length: 6 }, (_, index) => open(`feature-${index}`)));
    const wait = ({ pr, cursor }, signal = controller.signal) => store.waitForPrEvents({
      prId: pr.prId, sinceCursor: cursor, timeoutMs: 30_000, signal, reconcile: true,
    });
    const waiters = prs.map(pr => wait(pr));
    const flush = () => new Promise(resolve => setImmediate(resolve));
    await flush();
    assert.deepEqual(refreshes, [1]);
    for (let index = 0; index < 11; index++) {
      now += 15_000;
      const tick = new AbortController();
      const kick = wait(prs[index % prs.length], tick.signal);
      await flush();
      tick.abort();
      await kick;
    }
    assert.deepEqual(refreshes, [1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5, 6]);
    controller.abort();
    await Promise.all(waiters);
  } finally {
    controller.abort();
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
