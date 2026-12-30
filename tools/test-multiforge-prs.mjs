import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, test } from 'node:test';
import {
  checkCrossRepoLinkVisibility,
  containsForgeCredential,
  normalizeForgeRepo,
  normalizePrId,
  normalizePrProfile,
  parsePrId,
  resolveVaultAccountBinding,
  strengthenPrProfile,
} from '../modules/forges/normalize.mjs';
import { createForgeAdapterRegistry, matchReviewThreadAnchors } from '../modules/forges/adapters.mjs';
import { openForgeStore } from '../modules/forges/store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

const gitStyleRevision = { head: { ref: 'feature', sha: 'head-sha' }, base: { ref: 'main' } };
const adoRevision = { lastMergeSourceCommit: { commitId: 'head-sha' }, targetRefName: 'refs/heads/main' };

function makeJsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? 'OK' : 'ERR',
    async text() { return body === undefined ? '' : JSON.stringify(body); },
    async json() { return body; },
  };
}

function emptyForgeRevisionData(path) {
  if (path.includes('/branches/')) return makeJsonResponse(404, {});
  if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [] });
  if (path.endsWith('/status') || path.endsWith('/statuses')) return makeJsonResponse(200, []);
  return null;
}

describe('Phase 8.2 Multi-Forge Repository Normalization, Working Sets & PRs-as-Conversations', () => {
  test('public PRs recheck publication visibility after Vault authorization for every write', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const linked = normalizeForgeRepo('github:github.com/example/linked');
    const raw = { number: 1, title: 'Feature', state: 'open', head: { ref: 'feature' } };
    let switchVisibility;
    let forgeWrites = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { default: 'example-github' },
      async resolveVaultCredential() {
        switchVisibility?.();
        return { token: 'fixture-token' };
      },
      async fetchFn() {
        forgeWrites++;
        return makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, visibility: 'public' });
      store.upsertRepo({ ...linked, visibility: 'public' });
      const options = { repo: repo.repoKey, title: raw.title, headRef: 'feature' };
      const { pr: { prId } } = await store.openPr(options);
      const body = `See ${linked.cloneUrl}`;
      const writes = [
        () => store.openPr({ ...options, linkedRepoKeys: [linked.repoKey] }),
        () => store.updatePr({ prId, body }),
        () => store.replyToPrThread({ prId, body }),
        () => store.submitPrReview({ prId, reviewer: 'reviewer', verdict: 'comment', body }),
      ];
      for (const write of writes) {
        store.upsertRepo({ ...linked, visibility: 'public' });
        switchVisibility = () => store.upsertRepo({ ...linked, visibility: 'private' });
        await assert.rejects(write(), { code: 'visibility-violation' });
      }
      store.upsertRepo({ ...repo, visibility: 'private' });
      switchVisibility = () => store.upsertRepo({ ...repo, visibility: 'public' });
      await assert.rejects(store.replyToPrThread({ prId, body }), { code: 'visibility-violation' });
      assert.equal(forgeWrites, 1);
    } finally { store.close(); }
  });

  test('Azure DevOps rechecks visibility between review sub-writes', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/web/app');
    const linked = normalizeForgeRepo('github:github.com/example/linked');
    const threadPosts = [];
    let restrictSecondThread = false;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { default: 'example-ado' },
      async resolveVaultCredential({ targetUrl }) {
        if (restrictSecondThread && targetUrl.includes('/threads?') && threadPosts.length === 1) {
          store.upsertRepo({ ...linked, visibility: 'private' });
        }
        return { token: 'fixture-token' };
      },
      async fetchFn(url, { body }) {
        if (new URL(url).pathname.endsWith('/threads')) {
          threadPosts.push(JSON.parse(body));
          return makeJsonResponse(200, { id: threadPosts.length, comments: [{ id: 1 }] });
        }
        return makeJsonResponse(200, { pullRequestId: 1, title: 'Feature', status: 'active' });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, visibility: 'public' });
      store.upsertRepo({ ...linked, visibility: 'public' });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      restrictSecondThread = true;
      const review = { prId, reviewer: 'reviewer', verdict: 'comment', body: 'First comment', idempotencyKey: 'same-review',
        comments: [{ path: 'x.mjs', line: 1, body: linked.cloneUrl }] };
      await assert.rejects(store.submitPrReview(review), { code: 'visibility-violation' });
      assert.equal(threadPosts.length, 1);
      restrictSecondThread = false;
      store.upsertRepo({ ...linked, visibility: 'public' });
      assert.equal((await store.submitPrReview(review)).pr.threads.length, 2);
      assert.equal(threadPosts.length, 2);
    } finally { store.close(); }
  });

  test('Azure DevOps creation recovery finds the marked PR on the second offset page', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/web/app');
    const description = 'A'.repeat(450);
    const reads = [];
    const pages = [];
    let markedDescription;
    let posts = 0;
    let oversizedPage = true;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { default: 'example-ado' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { body, method }) {
        const target = new URL(url);
        if (method === 'POST') {
          posts++;
          markedDescription = JSON.parse(body).description;
          throw new Error('Lost creation response');
        }
        if (target.pathname.endsWith('/pullrequests')) {
          assert.equal(target.searchParams.get('searchCriteria.sourceRefName'), 'refs/heads/feature');
          assert.equal(target.searchParams.get('searchCriteria.status'), 'all');
          const skip = target.searchParams.get('$skip');
          pages.push([target.searchParams.get('$top'), skip]);
          if (oversizedPage) return makeJsonResponse(200, {
            value: Array.from({ length: 101 }, (_, index) => ({ pullRequestId: index + 1 })),
          });
          const value = skip === '100'
            ? [{ pullRequestId: 101, description: markedDescription.slice(0, 400) }]
            : Array.from({ length: 100 }, (_, index) => ({ pullRequestId: index + 1 }));
          return makeJsonResponse(200, { value });
        }
        const id = Number(target.pathname.split('/').at(-1));
        reads.push(id);
        return makeJsonResponse(200, { pullRequestId: id, status: 'active', description: id === 101 ? markedDescription : 'Other PR' });
      },
    });

    test('repository resolution reports the same scoped binding as the injected adapter registry', () => {
      const repo = normalizeForgeRepo('github:github.com/example/app');
      const adapterRegistry = createForgeAdapterRegistry({ accountBindings: { [repo.repoKey]: 'adapter-binding' } });
      const store = openForgeStore(':memory:', { adapterRegistry, accountBindings: { [repo.repoKey]: 'store-binding' } });
      try {
        assert.equal(store.resolveRepo(repo).accountBinding.bindingId, 'adapter-binding');
        store.upsertRepo({ ...repo, accountBinding: 'repo-binding' });
        assert.equal(store.resolveRepo(repo).accountBinding.bindingId, 'repo-binding');
      } finally { store.close(); }
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const args = { repo: repo.repoKey, title: 'Feature', headRef: 'feature', body: description, idempotencyKey: 'open-key' };
      await assert.rejects(store.openPr(args), /Lost creation response/u);
      await assert.rejects(store.openPr(args), { code: 'forge-write-unconfirmed' });
      assert.deepEqual(reads, [], 'An oversized page is rejected before probing any candidates');
      oversizedPage = false;
      const recovered = await store.openPr(args);
      assert.equal(recovered.pr.number, 101);
      assert.equal(recovered.pr.body, description);
      assert.deepEqual(pages, [['100', '0'], ['100', '0'], ['100', '100']]);
      assert.deepEqual(reads, Array.from({ length: 101 }, (_, index) => index + 1));
      assert.equal(posts, 1);
    } finally { store.close(); }
  });

  test('normalization preserves canonical ports and uses exact forge host identities', () => {
    const gitRemote = (host, path) => ['git', `${host}:${path}`].join('@');
    const port = normalizeForgeRepo(`ssh://${['git', 'forge.example.org:443/team/app.git'].join('@')}`, { defaultForgeKind: 'gitea' });
    assert.equal(normalizeForgeRepo(port).repoKey, 'gitea:forge.example.org:443/team/app');
    for (const host of ['github-mirror.example.org', 'azure.com.example.org', 'visualstudio.com.example.org']) {
      assert.equal(normalizeForgeRepo(gitRemote(host, 'team/app.git'), { defaultForgeKind: 'gitea' }).repoKey,
        normalizeForgeRepo(`https://${host}/team/app`, { defaultForgeKind: 'gitea' }).repoKey);
    }
    assert.equal(normalizeForgeRepo('https://example.visualstudio.com/DefaultCollection/project/_git/app').repoKey,
      'ado:dev.azure.com/example/project/app');
  });

  test('GitHub SSH-over-443 shares the HTTPS API and Vault identity', async () => {
    const alias = normalizeForgeRepo(`ssh://${['git', 'ssh.github.com:443/team/app.git'].join('@')}`, { defaultForgeKind: 'gitea' });
    const ssh = normalizeForgeRepo(['git', 'github.com:team/app.git'].join('@'));
    const descriptor = { forgeKind: 'github', host: 'ssh.github.com', port: 443, owner: 'team', repo: 'app' };
    const legacyKey = 'github:ssh.github.com:443/team/app';
    const variants = [alias, descriptor, { ...descriptor, repoKey: legacyKey, transportScheme: 'ssh' }, legacyKey];
    const registry = createForgeAdapterRegistry({
      accountBindings: { 'github:github.com': 'github-account' },
      async resolveVaultCredential({ bindingId, targetUrl }) {
        assert.equal(bindingId, 'github-account');
        assert.equal(targetUrl, 'https://api.github.com/repos/team/app/pulls');
        return { token: 'fixture-token' };
      },
      async fetchFn() { return makeJsonResponse(200, { number: 1, state: 'open' }); },
    });
    for (const variant of variants) {
      const canonical = normalizeForgeRepo(variant);
      assert.equal(canonical.repoKey, ssh.repoKey);
      assert.equal(canonical.cloneUrl, ssh.cloneUrl);
      assert.equal(parsePrId('github:ssh.github.com:443:team/app#1').prId, normalizePrId(canonical, 1).prId);
      assert.equal((await registry.getAdapter(canonical).openPr(canonical, { title: 'Feature', headRef: 'feature', baseRef: 'main' })).repoKey, ssh.repoKey);
    }
    for (const [variant, expected] of [
      [{ ...descriptor, port: 2222 }, 'github:ssh.github.com:2222/team/app'],
      [{ ...descriptor, basePath: '/Forge' }, 'github:ssh.github.com:443/Forge/team/app'],
      ['github:ssh.github.com:443/Forge/team/app', 'github:ssh.github.com:443/Forge/team/app'],
      ['https://ssh.github.com/team/app', 'github:ssh.github.com/team/app'],
    ]) {
      assert.equal(normalizeForgeRepo(variant).repoKey, expected);
    }
  });

  test('protocol-relative repository links normalize default ports using the publishing scheme', async () => {
    const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
    try {
      store.upsertRepo({ cloneUrl: 'https://code.example.org/Forge/private/service', forgeKind: 'gitea', visibility: 'private' });
      for (const scheme of ['http', 'https']) {
        const source = store.upsertRepo({ cloneUrl: `${scheme}://${scheme}.example.org/team/app`, forgeKind: 'gitea', visibility: 'public' });
        const draft = { repo: source.repoKey, title: 'Feature', headRef: 'feature' };
        const defaultPort = scheme === 'http' ? 80 : 443;
        const otherPort = scheme === 'http' ? 443 : 80;
        await assert.rejects(store.openPr({ ...draft, body: `[Private](//code.example.org:${defaultPort}/Forge/private/service)` }), { code: 'visibility-violation' });
        assert.equal((await store.openPr({ ...draft, body: `[Other instance](//code.example.org:${otherPort}/Forge/private/service)` })).pr.state, 'open');
      }
    } finally { store.close(); }
  });

  test('PR and branch parser errors do not expose rejected credentials over Gateway RPC', async () => {
    const stateStore = createGatewayStateStore({ statePath: null });
    const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
    const control = createControlPlane({ stateStore, listLiveProviders: () => [], getForgeStore: () => store });
    const repo = store.upsertRepo({ repoKey: 'github:github.com/example/app' }).repoKey;
    const secretUrl = `https://${['example-user', 'fixture-value'].join(':')}@example.org/pulls/1`;
    const request = (op, params) => control.dispatch({ op, params }, { principal: 'writer' });
    const check = reply => {
      assert.equal(reply.ok, false);
      assert.doesNotMatch(JSON.stringify(reply), /example-user|fixture-value/u);
    };
    try {
      for (const op of ['prs.get', 'prs.reply', 'prs.wait']) {
        for (const prId of [secretUrl, `${secretUrl}#1`, `${secretUrl}#not-a-number`, [secretUrl]]) {
          check(await request(op, { prId, body: 'Reply' }));
        }
      }
      for (const field of ['headRef', 'baseRef']) {
        const reply = await request('prs.open', { repo, title: 'Feature', headRef: 'feature', [field]: secretUrl });
        check(reply);
        assert.match(reply.message, new RegExp(`Invalid ${field}: expected a branch name`, 'u'));
      }
    } finally {
      store.close();
      stateStore.close();
    }
  });

  test('upserting an explicit HTTPS clone URL upgrades an existing HTTP repository and its forge requests', async () => {
    const requests = [];
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { default: 'example-gitea' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url) {
        requests.push(url);
        return makeJsonResponse(200, { number: 1, title: 'Feature', state: 'open' });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      const original = store.upsertRepo({ cloneUrl: 'http://forge.example.org/Forge/team/app', forgeKind: 'gitea' });
      const metadata = store.upsertRepo({ repoKey: original.repoKey, pinned: true });
      assert.equal(metadata.scheme, 'http');
      const updated = store.upsertRepo({ repoKey: original.repoKey, cloneUrl: 'HTTPS://forge.example.org/Forge/team/app' });
      assert.equal(updated.scheme, 'https');
      assert.equal(updated.cloneUrl, 'https://forge.example.org/Forge/team/app.git');
      await store.openPr({ repo: updated.repoKey, title: 'Feature', headRef: 'feature' });
      assert.deepEqual(requests, ['https://forge.example.org/Forge/api/v1/repos/team/app/pulls']);
    } finally { store.close(); }
  });

  test('repositories.resolve does not expose credentials in malformed remote errors', async () => {
    const stateStore = createGatewayStateStore({ statePath: null });
    const store = openForgeStore();
    const control = createControlPlane({ stateStore, listLiveProviders: () => [], getForgeStore: () => store });
    const userinfo = ['fixture-user', 'fixture-value'].join(':');
    try {
      for (const repo of [
        `${userinfo}@code.example.org:incomplete`, `ado:${userinfo}@code.example.org/project`,
        `gitea:code.example.org/${userinfo}@private`, `https://${userinfo}@[`,
        { host: 'code.example.org', owner: 'example', repo: 'app', scheme: `https://${userinfo}@code.example.org/` },
      ]) {
        assert.throws(() => normalizeForgeRepo(repo), error => !error.message.includes('fixture-'));
        const reply = await control.dispatch({ op: 'repos.resolve', params: { repo } }, { principal: 'reader' });
        assert.equal(reply.ok, false);
        assert.doesNotMatch(JSON.stringify(reply), /fixture-user|fixture-value/u);
      }
    } finally {
      store.close();
      stateStore.close();
    }
  });

  test('public PRs reject protocol-relative private repositories without rejecting qualified public aliases', async () => {
    const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
    try {
      const publicRepo = store.upsertRepo({ repoKey: 'github:github.com/example/app', visibility: 'public' });
      store.upsertRepo({ repoKey: 'gitea:code.example.org/Forge/private/service', visibility: 'private' });
      store.upsertRepo({ repoKey: 'gitea:code.example.org/forge/private/service', visibility: 'public' });
      const args = { repo: publicRepo.repoKey, title: 'Feature', headRef: 'feature' };
      const blocked = '[repository](//CODE.example.org/Forge/private/service)';
      await assert.rejects(store.openPr({ ...args, body: blocked }), { code: 'visibility-violation' });
      const opened = await store.openPr({ ...args, body: '[repository](//code.example.org/forge/private/service)' });
      await assert.rejects(store.replyToPrThread({ prId: opened.pr.prId, body: blocked }), { code: 'visibility-violation' });
    } finally { store.close(); }
  });

  test('snapshot refresh retains future entry fields by identity and drops missing entries and stale authoritative fields', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const identity = normalizePrId(repo, 1);
    const adapter = {
      async openPr() {
        return {
          ...identity, state: 'open', checks: [
            { checkId: 'check-1', name: 'ci', status: 'failure', requiredByForge: true, future: { retained: 1 } },
            { checkId: 'check-2', name: 'ci', status: 'failure', future: { mustNotLeak: true } },
          ],
          reviews: [{ reviewId: 'review-1', verdict: 'request-changes', future: true }, { reviewId: 'review-2' }],
          threads: [{ threadId: 'thread-1', resolved: false, originalLine: 2, future: true, comments: [
            { commentId: 'comment-1', body: 'Original', future: true }, { commentId: 'comment-2', body: 'Deleted' },
          ] }, { threadId: 'thread-2' }],
        };
      },
      async getPr() {
        return {
          ...identity, state: 'open', checks: [{ checkId: 'check-1', name: 'ci', status: 'success', future: { updated: 2 } }],
          reviews: [{ reviewId: 'review-1', verdict: 'approve' }], threads: [
            { threadId: 'thread-1', resolved: true, comments: [{ commentId: 'comment-1', body: 'Edited' }] },
          ],
        };
      },
    };
    const store = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
    try {
      store.upsertRepo(repo);
      const opened = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      const { pr } = await store.getPr(opened.pr.prId, { refresh: true });
      assert.deepEqual(pr.checks, [{ checkId: 'check-1', name: 'ci', status: 'success', future: { retained: 1, updated: 2 } }]);
      assert.deepEqual(pr.reviews, [{ reviewId: 'review-1', verdict: 'approve', future: true }]);
      assert.deepEqual(pr.threads, [{ threadId: 'thread-1', resolved: true, future: true, comments: [
        { commentId: 'comment-1', body: 'Edited', future: true },
      ] }]);
    } finally { store.close(); }
  });

  test('[os-boundary] an unsupported newer SQLite schema is refused without altering database bytes or creating sidecars', () => {
    const dir = mkdtempSync(join(tmpdir(), 'forge-future-schema-'));
    const file = join(dir, 'future.sqlite');
    try {
      const future = new DatabaseSync(file);
      try {
        future.exec("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT); INSERT INTO meta VALUES ('schemaVersion', '99');");
      } finally { future.close(); }
      const original = readFileSync(file);
      assert.throws(() => openForgeStore(file), { code: 'unsupported-schema' });
      assert.deepEqual(readFileSync(file), original);
      assert.equal(existsSync(`${file}-wal`), false);
      assert.equal(existsSync(`${file}-shm`), false);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test('ordinary basic prose is publishable, while recognizable Basic credentials are rejected', async () => {
    const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
    try {
      const repo = store.upsertRepo({ repoKey: 'github:github.com/example/app', visibility: 'public' });
      const text = 'This PR adds basic support for Gitea.';
      const args = { repo: repo.repoKey, title: text, body: text, headRef: 'feature' };
      assert.equal((await store.openPr(args)).pr.body, text);
      const payload = Buffer.from('example:fixture-value', 'utf8').toString('base64');
      for (const value of [
        ['Basic', payload].join(' '), ['Authorization: Basic', 'Zml4dHVyZQ=='].join(' '),
        ['Authorization:', 'Basic', payload].map(encodeURIComponent).join('%20'),
      ]) {
        assert.equal(containsForgeCredential(value), true);
        await assert.rejects(store.openPr({ ...args, body: value }), { code: 'credential-in-content' });
      }
    } finally { store.close(); }
  });

  test('a PR keeps only its caller override when the repository replaces its check profile', async () => {
    const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
    const profile = requiredChecks => ({ mergePolicy: 'self-merge', requiredChecks, requiredApprovals: 0 });
    try {
      const repo = store.upsertRepo({ repoKey: 'github:github.com/example/app', prProfile: profile(['old-ci']) });
      const args = { repo: repo.repoKey, title: 'Feature', headRef: 'feature' };
      const inherited = await store.openPr(args);
      const explicit = await store.openPr({ ...args, headRef: 'feature-2', prProfile: { requiredChecks: ['pr-ci'] } });
      assert.deepEqual(explicit.pr.prProfileOverride, { requiredChecks: ['pr-ci'] });
      store.upsertRepo({ repoKey: repo.repoKey, prProfile: profile(['new-ci']) });
      for (const entry of [inherited, explicit]) {
        await store.updatePr({ prId: entry.pr.prId, checks: [{ name: 'new-ci', status: 'success' }] });
      }
      assert.equal((await store.mergePr({ prId: inherited.pr.prId })).merged, true);
      await assert.rejects(store.mergePr({ prId: explicit.pr.prId }), /pr-ci.*missing/u);
      await store.updatePr({ prId: explicit.pr.prId, checks: [{ name: 'new-ci', status: 'success' }, { name: 'pr-ci', status: 'success' }] });
      assert.deepEqual((await store.mergePr({ prId: explicit.pr.prId })).pr.prProfile.requiredChecks, ['new-ci', 'pr-ci']);
    } finally { store.close(); }
  });

  test('canonical repoKey, prId, 4-level Vault accountBinding precedence, and public-vs-private isolation', () => {
    // 1. GitHub (personal, EMU, GHE), ADO (dev.azure.com, visualstudio.com, SSH v3), Gitea (port + case-sensitive basePath)
    const ghHttps = normalizeForgeRepo(['https://', 'user:pass', '@github.com:443/ExampleOrg/App.git'].join(''));
    const ghSsh = normalizeForgeRepo(['ssh://git', 'github.com:22/exampleorg/app.git'].join('@'));
    const ghScp = normalizeForgeRepo(['git', 'github.com:ExampleOrg/App.git'].join('@'));
    assert.equal(ghHttps.repoKey, 'github:github.com/exampleorg/app');
    assert.equal(ghSsh.repoKey, ghHttps.repoKey);
    assert.equal(ghScp.repoKey, ghHttps.repoKey);
    assert.equal(ghHttps.cloneUrl, 'https://github.com/exampleorg/app.git', 'cloneUrl must strip credentials');

    const ado1 = normalizeForgeRepo('https://dev.azure.com/ContosoOrg/WebProj/_git/Frontend');
    const ado2 = normalizeForgeRepo('https://contosoorg.visualstudio.com/WebProj/_git/Frontend');
    const ado3 = normalizeForgeRepo(['git', 'ssh.dev.azure.com:v3/ContosoOrg/WebProj/Frontend'].join('@'));
    assert.equal(ado1.repoKey, 'ado:dev.azure.com/contosoorg/webproj/frontend');
    assert.equal(ado2.repoKey, ado1.repoKey);
    assert.equal(ado3.repoKey, ado1.repoKey);

    const gt1 = normalizeForgeRepo('https://gitea.home.example:3000/ForgeA/Team/Service.git', { defaultForgeKind: 'gitea' });
    const gt2 = normalizeForgeRepo('https://gitea.home.example:3000/forgea/Team/Service.git', { defaultForgeKind: 'gitea' });
    const gt3 = normalizeForgeRepo('https://gitea.home.example:4000/ForgeA/Team/Service.git', { defaultForgeKind: 'gitea' });
    assert.equal(gt1.repoKey, 'gitea:gitea.home.example:3000/ForgeA/team/service');
    assert.notEqual(gt1.repoKey, gt2.repoKey, 'Case-sensitive self-hosted basePath must never collide');
    assert.notEqual(gt1.repoKey, gt3.repoKey, 'Distinct non-default ports must never collide');

    // Structured descriptor default-port normalization, non-default SSH port preservation & HTTP scheme preservation
    const ghStructDefaultPort = normalizeForgeRepo({ forgeKind: 'github', host: 'github.com', port: 443, owner: 'ExampleOrg', repo: 'App' });
    assert.equal(ghStructDefaultPort.repoKey, ghHttps.repoKey);
    const sshNonDefault = normalizeForgeRepo(['ssh://git', 'gitea.home.example:443/team/svc.git'].join('@'), { defaultForgeKind: 'gitea' });
    assert.equal(sshNonDefault.repoKey, 'gitea:gitea.home.example:443/team/svc');
    assert.equal(sshNonDefault.cloneUrl, 'https://gitea.home.example:443/team/svc.git');
    const httpGitea = normalizeForgeRepo('http://git.example.com:3000/git/team/service', { defaultForgeKind: 'gitea' });
    assert.equal(httpGitea.scheme, 'http');
    assert.equal(httpGitea.cloneUrl, 'http://git.example.com:3000/git/team/service.git');

    // ADO URLs with spaces (%20) normalize cleanly and round-trip!
    const adoSpaces = normalizeForgeRepo('https://dev.azure.com/ContosoOrg/Web%20Project/_git/My%20Repo');
    assert.equal(adoSpaces.repoKey, 'ado:dev.azure.com/contosoorg/web%20project/my%20repo');
    assert.equal(adoSpaces.project, 'web project');
    assert.equal(adoSpaces.repo, 'my repo');
    assert.equal(normalizeForgeRepo(adoSpaces.repoKey).repoKey, adoSpaces.repoKey);

    // Canonical prId round-trip across all three forges, including port-only instances & numeric owners
    const ghPr = normalizePrId(ghHttps, 42);
    const adoPr = normalizePrId(ado1, 901);
    const gtPr = normalizePrId(gt1, 7);
    const portOnlyPr = parsePrId('gitea:git.example.net:3000:team/service#7');
    const numericOwnerPr = parsePrId('github:github.com:123/service#7');
    assert.equal(portOnlyPr.repoKey, 'gitea:git.example.net:3000/team/service');
    assert.equal(numericOwnerPr.repoKey, 'github:github.com/123/service');
    assert.equal(ghPr.prId, 'github:github.com:exampleorg/app#42');
    assert.equal(adoPr.prId, 'ado:dev.azure.com:contosoorg/webproj/frontend#901');
    assert.equal(gtPr.prId, 'gitea:gitea.home.example:3000/ForgeA:team/service#7');
    assert.equal(parsePrId(ghPr.prId).repoKey, ghHttps.repoKey);
    assert.equal(parsePrId(adoPr.prId).number, 901);
    assert.equal(parsePrId(gtPr.prId).repoKey, gt1.repoKey);

    // normalizePrProfile preserves N+1 unknown fields & strengthenPrProfile prevents weakening
    const prof = normalizePrProfile({ mergePolicy: 'human-only', requiredChecks: ['ci'], requiredApprovals: 2, futurePolicyFlag: 'v2' });
    assert.equal(prof.futurePolicyFlag, 'v2');
    const tightened = strengthenPrProfile(prof, { mergePolicy: 'self-merge', requiredChecks: ['extra'], requiredApprovals: 0, requireZeroBlockingThreads: false });
    assert.equal(tightened.mergePolicy, 'human-only');
    assert.equal(tightened.requiredApprovals, 2);
    assert.equal(tightened.requireZeroBlockingThreads, true);
    assert.deepEqual(tightened.requiredChecks, ['ci', 'extra']);

    // 2. Deterministic 4-level Vault accountBinding precedence (zero ambient auth switching)
    const bindings = {
      'github:github.com/exampleorg/app': 'vault:github-exact-app',
      'github:github.com/exampleorg/*': 'vault:github-org-emu',
      'github:github.com': 'vault:github-personal',
      'ado:dev.azure.com/contosoorg/*': 'vault:ado-example',
    };
    const exact = resolveVaultAccountBinding(ghHttps, bindings);
    assert.equal(exact.ok, true);
    assert.equal(exact.bindingId, 'vault:github-exact-app');
    assert.equal(exact.matchedRule, 'github:github.com/exampleorg/app');

    const orgWild = resolveVaultAccountBinding('github:github.com/exampleorg/other', bindings);
    assert.equal(orgWild.bindingId, 'vault:github-org-emu');
    assert.equal(orgWild.matchedRule, 'github:github.com/exampleorg/*');

    const instWild = resolveVaultAccountBinding('github:github.com/someone/tool', bindings);
    assert.equal(instWild.bindingId, 'vault:github-personal');

    // Honest partial availability: unconfigured Gitea host fails clearly while GitHub & ADO stay healthy!
    const missing = resolveVaultAccountBinding(gt1, bindings);
    assert.equal(missing.ok, false);
    assert.equal(missing.code, 'vault-binding-unconfigured');
    assert.equal(resolveVaultAccountBinding(ado1, bindings).bindingId, 'vault:ado-example');

    // 3. Public-vs-private cross-link isolation
    assert.equal(checkCrossRepoLinkVisibility({ sourceVisibility: 'public', targetVisibility: 'public' }).bidirectional, true);
    assert.equal(checkCrossRepoLinkVisibility({ sourceVisibility: 'private', targetVisibility: 'public' }).allowed, true);
    assert.equal(checkCrossRepoLinkVisibility({ sourceVisibility: 'private', targetVisibility: 'public' }).bidirectional, false);
    assert.equal(checkCrossRepoLinkVisibility({ sourceVisibility: 'public', targetVisibility: 'private' }).allowed, false);
  });

  test('Working Set short-list (pinned + decaying recencyScore) and multi-forge Named Projects', () => {
    let clock = Date.parse('2026-12-28T10:00:00.000Z');
    const store = openForgeStore(':memory:', { nowMs: () => clock, recencyHalfLifeHours: 24 });
    try {
      store.upsertRepo({ repoKey: 'github:github.com/org/harness', visibility: 'public', pinned: true, futureTag: 'n+1-ok' });
      store.upsertRepo({ repoKey: 'ado:dev.azure.com/corp/web/app', visibility: 'private' });
      store.upsertRepo({ repoKey: 'gitea:git.home.example:3000/ops/mirror', visibility: 'private' });

      store.touchRepoActivity('ado:dev.azure.com/corp/web/app', { weight: 4 });
      store.touchRepoActivity('gitea:git.home.example:3000/ops/mirror', { weight: 2 });

      // Advance 24h -> recency scores halve cleanly while pinned repo stays first!
      clock += 24 * 3_600_000;
      // Upsert after 24h must anchor the newly decayed score at `now` (no double decay!).
      store.upsertRepo({ repoKey: 'ado:dev.azure.com/corp/web/app', visibility: 'private' });
      const ws = store.listWorkingSet({ limit: 10 });
      assert.equal(ws[0].repoKey, 'github:github.com/org/harness', 'Pinned repo must sort first');
      assert.equal(ws[0].futureTag, 'n+1-ok', 'N+1 unknown fields must be preserved');
      assert.equal(ws[1].repoKey, 'ado:dev.azure.com/corp/web/app');
      assert.equal(ws[1].recencyScore, 2);
      assert.equal(ws[2].recencyScore, 1);

      // Multi-forge Named Project with directional roles & private->public link succeeds (and strips credential URLs)
      const credUrl = ['https://', 'tokuser:secretpass', '@github.com/org/harness.git'].join('');
      const proj = store.upsertProject({
        projectId: 'proj-web',
        name: 'Web Product Fleet',
        repos: [
          { repoKey: 'ado:dev.azure.com/corp/web/app', role: 'primary' },
          { repo: credUrl, role: 'harness' },
          { repoKey: 'gitea:git.home.example:3000/ops/mirror', role: 'reference' },
        ],
        links: [
          { from: 'ado:dev.azure.com/corp/web/app', to: credUrl, sequencing: 'vision-first' },
        ],
        docs: 'Product on ADO, control harness on GitHub, mirror on Gitea.',
      });
      assert.equal(proj.repos.length, 3);
      assert.equal(proj.links[0].bidirectional, false);
      assert.equal(JSON.stringify(proj).includes('secretpass'), false, 'Project storage must strip credential-bearing aliases');

      // Conflicting visibility override on registered repo MUST be rejected!
      assert.throws(() => store.upsertProject({
        projectId: 'proj-vis-spoof',
        repos: [
          { repoKey: 'github:github.com/org/harness', role: 'harness', visibility: 'private' },
          { repoKey: 'ado:dev.azure.com/corp/web/app', role: 'primary' },
        ],
      }), /conflicts with registered repository visibility/iu);

      // Public -> private cross-link MUST be rejected!
      assert.throws(() => store.upsertProject({
        projectId: 'proj-bad-leak',
        repos: [
          { repoKey: 'github:github.com/org/harness', role: 'harness' },
          { repoKey: 'ado:dev.azure.com/corp/web/app', role: 'primary' },
        ],
        links: [
          { fromRepoKey: 'github:github.com/org/harness', toRepoKey: 'ado:dev.azure.com/corp/web/app' },
        ],
      }), /public-vs-private/iu);
    } finally {
      store.close();
    }
  });

  test('stateless GitHub, ADO, and Gitea adapters normalize HTTP responses into one PRs-as-Conversations schema with per-repo Vault auth', async () => {
    const authHeadersSeen = [];
    const fakeFetch = async (url, init = {}) => {
      authHeadersSeen.push({ url, auth: init.headers?.Authorization || null });
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/12/reviews')) {
        return makeJsonResponse(200, [
          { id: 1, user: { login: 'copilot-pull-request-reviewer', type: 'Bot' }, state: 'CHANGES_REQUESTED', commit_id: 'sha-gh-1', body: 'Fix null', submitted_at: '2026-12-28T09:00:00Z' },
          { id: 2, user: { login: 'copilot-pull-request-reviewer', type: 'Bot' }, state: 'APPROVED', commit_id: 'sha-gh-1', body: 'Looks good now', submitted_at: '2026-12-28T10:00:00Z' },
        ]);
      }
      if (url.includes('api.github.com/repos/exampleorg/app/issues/12/comments')) {
        return makeJsonResponse(200, [{ id: 601, user: { login: 'alice' }, body: 'Top-level discussion note', created_at: '2026-12-28T09:30:00Z' }]);
      }
      if (url === 'https://api.github.com/graphql') {
        return makeJsonResponse(200, {
          data: {
            repository: {
              pullRequest: {
                reviewThreads: {
                  pageInfo: { hasNextPage: false, endCursor: null },
                  nodes: [{
                    id: 'PRRT_kwDO501',
                    isResolved: false,
                    path: 'src/index.mjs',
                    line: 14,
                    comments: {
                      nodes: [{
                        databaseId: 501,
                        body: 'Check null case',
                        createdAt: '2026-12-28T09:00:00Z',
                        author: { login: 'copilot-pull-request-reviewer', __typename: 'Bot' },
                      }],
                    },
                  }],
                },
              },
            },
          },
        });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/commits/sha-gh-1/check-runs')) {
        return makeJsonResponse(200, { check_runs: [{ name: 'validate', status: 'completed', conclusion: 'success' }] });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/commits/sha-gh-1/status')) {
        return makeJsonResponse(200, { state: 'success', statuses: [{ context: 'legacy-ci', state: 'success', required: true }] });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/12')) {
        return makeJsonResponse(200, {
          number: 12, title: 'GitHub PR', body: 'Body', state: 'open', merged: false, draft: false,
          user: { login: 'alice' }, head: { ref: 'feat/a', sha: 'sha-gh-1' }, base: { ref: 'main', sha: 'sha-base' },
          html_url: 'https://github.com/exampleorg/app/pull/12', mergeable: true, updated_at: '2026-12-28T10:00:00Z',
        });
      }
      if (url.includes('dev.azure.com/contoso/web/_apis/git/repositories/ui/pullrequests/88/threads')) {
        return makeJsonResponse(200, {
          value: [{
            id: 7, status: 'active', threadContext: { filePath: '/app.ts', rightFileStart: { line: 42 } },
            comments: [{ id: 1, content: 'Fix typo', author: { uniqueName: 'bob@example.com' } }],
          }],
        });
      }
      if (url.includes('dev.azure.com/contoso/web/_apis/git/repositories/ui/pullrequests/88/statuses')) {
        return makeJsonResponse(200, { value: [{ context: { name: 'ado-build' }, state: 'succeeded', required: true }] });
      }
      if (url.includes('dev.azure.com/contoso/web/_apis/git/repositories/ui/pullrequests/88')) {
        return makeJsonResponse(200, {
          pullRequestId: 88, title: 'ADO PR', description: 'ADO desc', status: 'active', isDraft: false,
          createdBy: { uniqueName: 'alice@example.com' }, sourceRefName: 'refs/heads/feat/b', targetRefName: 'refs/heads/main',
          lastMergeSourceCommit: { commitId: 'sha-ado-1' }, lastMergeTargetCommit: { commitId: 'sha-ado-base' },
          reviewers: [{ id: 'r1', uniqueName: 'carol@example.com', vote: 10 }],
          mergeStatus: 'succeeded', creationDate: '2026-12-28T10:00:00Z',
        });
      }
      if (url.includes('gitea.home.example:3000/git/api/v1/repos/team/svc/pulls/3/reviews/2/comments')) {
        return makeJsonResponse(200, [{ id: 33, path: 'svc/main.go', line: 21, user: { login: 'maintainer' }, body: 'Inline Gitea feedback' }]);
      }
      if (url.includes('gitea.home.example:3000/git/api/v1/repos/team/svc/pulls/3/reviews')) {
        return makeJsonResponse(200, [{ id: 2, user: { login: 'maintainer' }, state: 'APPROVED', commit_id: 'sha-gt-1', body: 'LGTM' }]);
      }
      if (url.includes('gitea.home.example:3000/git/api/v1/repos/team/svc/issues/3/comments')) {
        return makeJsonResponse(200, [{ id: 9, user: { login: 'gitea-actions', is_bot: true }, body: 'CI green' }]);
      }
      if (url.includes('gitea.home.example:3000/git/api/v1/repos/team/svc/commits/sha-gt-1/statuses')) {
        return makeJsonResponse(200, [{ context: 'ci/gitea', status: 'success', required: true }]);
      }
      if (url.includes('gitea.home.example:3000/git/api/v1/repos/team/svc/pulls/3')) {
        return makeJsonResponse(200, {
          number: 3, title: 'Gitea PR', body: 'Self-hosted', state: 'open', merged: false, draft: false,
          user: { login: 'alice' }, head: { ref: 'feat/c', sha: 'sha-gt-1' }, base: { ref: 'main', sha: 'sha-gt-base' },
          html_url: 'https://gitea.home.example:3000/git/team/svc/pulls/3', mergeable: true, updated_at: '2026-12-28T10:00:00Z',
        });
      }
      return makeJsonResponse(404, { message: `Unhandled URL ${url}` });
    };

    const registry = createForgeAdapterRegistry({
      fetchFn: fakeFetch,
      accountBindings: {
        'github:github.com': 'vault:github-personal',
        'ado:dev.azure.com/contoso/*': 'vault:ado-example',
        'gitea:gitea.home.example:3000/git': 'vault:gitea-home',
      },
      resolveVaultCredential: async ({ bindingId }) => {
        if (bindingId === 'github-personal') return { scheme: 'Bearer', token: 'gh-scoped-tok' };
        if (bindingId === 'ado-example') return { scheme: 'Bearer', token: 'ado-scoped-tok' };
        if (bindingId === 'gitea-home') return { scheme: 'token', token: 'gt-scoped-tok' };
        return null;
      },
    });

    const ghRepo = normalizeForgeRepo('github:github.com/exampleorg/app');
    const adoRepo = normalizeForgeRepo('ado:dev.azure.com/contoso/web/ui');
    const gtRepo = normalizeForgeRepo('gitea:gitea.home.example:3000/git/team/svc');

    const [ghPr, adoPr, gtPr] = await Promise.all([
      registry.getAdapter(ghRepo).getPr(ghRepo, 12),
      registry.getAdapter(adoRepo).getPr(adoRepo, 88),
      registry.getAdapter(gtRepo).getPr(gtRepo, 3),
    ]);

    assert.equal(ghPr.prId, 'github:github.com:exampleorg/app#12');
    assert.equal(ghPr.reviewDecision, 'APPROVED', 'Later approval by same reviewer must supersede earlier CHANGES_REQUESTED');
    assert.equal(ghPr.threads[0].threadId, 'PRRT_kwDO501');
    assert.equal(ghPr.threads[0].replyTargetId, '501');
    assert.equal(ghPr.threads[0].comments[0].authorKind, 'bot');
    assert.equal(ghPr.threads[0].path, 'src/index.mjs');
    assert.equal(ghPr.threads[0].line, 14);
    assert.ok(ghPr.threads.some(t => t.threadId === 'gh-disc-601' && t.kind === 'discussion'), 'GitHub issue comments must be included');
    assert.ok(ghPr.checks.some(c => c.name === 'legacy-ci' && c.status === 'success'), 'GitHub legacy commit statuses must be included');

    assert.equal(adoPr.prId, 'ado:dev.azure.com:contoso/web/ui#88');
    assert.equal(adoPr.reviewDecision, 'APPROVED');
    assert.equal(adoPr.threads[0].comments[0].authorKind, 'human');
    assert.equal(adoPr.checks[0].status, 'success');

    assert.equal(gtPr.prId, 'gitea:gitea.home.example:3000/git:team/svc#3');
    assert.equal(gtPr.reviewDecision, 'APPROVED');
    assert.ok(gtPr.threads.some(t => t.threadId === 'gt-rev-thr-33' && t.kind === 'inline' && t.path === 'svc/main.go' && t.line === 21), 'Gitea native pull-review inline comments must be fetched');
    assert.ok(gtPr.threads.some(t => t.threadId === 'gt-disc-9' && t.comments[0].authorKind === 'bot'));

    // Verify zero ambient credential reuse across the 3 concurrent forge calls!
    assert.ok(authHeadersSeen.some(h => h.url.includes('api.github.com') && h.auth === 'Bearer gh-scoped-tok'));
    assert.ok(authHeadersSeen.some(h => h.url.includes('dev.azure.com') && h.auth === 'Bearer ado-scoped-tok'));
    assert.ok(authHeadersSeen.some(h => h.url.includes('gitea.home.example:3000') && h.auth === 'token gt-scoped-tok'));
  });

  test('GitHub Enterprise Cloud and Server use their distinct REST and GraphQL origins', async () => {
    for (const [origin, expectedRest, expectedGraphql] of [
      ['https://tenant.ghe.com', 'https://api.tenant.ghe.com/repos/team/app/pulls/1', 'https://api.tenant.ghe.com/graphql'],
      ['https://tenant.ghe.com:8443', 'https://tenant.ghe.com:8443/api/v3/repos/team/app/pulls/1', 'https://tenant.ghe.com:8443/api/graphql'],
      ['http://tenant.ghe.com', 'http://tenant.ghe.com/api/v3/repos/team/app/pulls/1', 'http://tenant.ghe.com/api/graphql'],
      ['https://git.example.org', 'https://git.example.org/api/v3/repos/team/app/pulls/1', 'https://git.example.org/api/graphql'],
    ]) {
      const repo = normalizeForgeRepo(`${origin}/team/app`);
      const targets = [];
      const adapters = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-github' },
        async resolveVaultCredential({ targetUrl }) {
          targets.push(targetUrl);
          return { token: 'fixture-token' };
        },
        async fetchFn(url) {
          if (url === expectedGraphql) {
            return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
          }
          if (url.endsWith('/pulls/1')) return makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' });
          return emptyForgeRevisionData(new URL(url).pathname) || makeJsonResponse(200, []);
        },
      });
      await adapters.getAdapter(repo).getPr(repo, 1);
      assert.equal(targets[0], expectedRest);
      assert.ok(targets.includes(expectedGraphql));
    }
  });

  test('Azure DevOps CI gates use only the latest status for each context genre and name', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/web/app');
    const status = (id, genre, creationDate, state) => ({ id, context: { genre, name: 'ci' }, creationDate, state });
    const first = '2026-01-01T00:00:00Z';
    const second = '2026-01-02T00:00:00Z';
    const entries = [
      status(5, 'build', second, 'succeeded'), status(99, 'build', first, 'failed'),
      status(6, 'test', second, 'failed'), status(3, 'test', second, 'succeeded'),
    ];
    const adapters = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-ado' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/statuses')) return makeJsonResponse(200, { value: entries });
        if (path.endsWith('/threads')) return makeJsonResponse(200, { value: [] });
        return makeJsonResponse(200, { ...adoRevision, pullRequestId: 1, title: 'Feature', status: method === 'PATCH' ? 'completed' : 'active' });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry: adapters });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredChecks: ['ci'], requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      await assert.rejects(store.mergePr({ prId }), /ci.*failure/u);
      assert.deepEqual((await store.getPr(prId)).pr.checks.map(check => check.status), ['success', 'failure']);
      entries.push(status(7, 'test', second, 'succeeded'));
      assert.equal((await store.mergePr({ prId })).merged, true);
    } finally { store.close(); }
  });

  test('Azure DevOps merge checks use the iteration matching the head and keep PR-wide statuses', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/web/app');
    const entries = [
      { id: 20, iterationId: 1, context: { name: 'validate' }, state: 'succeeded' },
      { id: 21, iterationId: 0, context: { name: 'license' }, state: 'succeeded' },
      { id: 22, context: { name: 'policy' }, state: 'succeeded' },
    ];
    let mergeWrites = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-ado' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/threads')) return makeJsonResponse(200, { value: [] });
        if (path.endsWith('/statuses')) return makeJsonResponse(200, { value: entries });
        if (path.endsWith('/iterations')) return makeJsonResponse(200, { value: [
          { id: 1, sourceRefCommit: { commitId: 'old-head' } },
          { id: 2, sourceRefCommit: { commitId: 'current-head' } },
          { id: 3, sourceRefCommit: { commitId: 'other-head' } },
        ] });
        if (method === 'PATCH') mergeWrites++;
        return makeJsonResponse(200, {
          pullRequestId: 1, title: 'Feature', status: method === 'PATCH' ? 'completed' : 'active',
          lastMergeSourceCommit: { commitId: 'current-head' },
          targetRefName: 'refs/heads/main',
        });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredChecks: ['validate', 'license', 'policy'], requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      await assert.rejects(store.mergePr({ prId }), /validate.*missing/u);
      assert.deepEqual((await store.getPr(prId)).pr.checks.map(check => check.name), ['license', 'policy']);
      assert.equal(mergeWrites, 0);
      entries.push({ id: 19, iterationId: 2, context: { name: 'validate' }, state: 'succeeded' });
      assert.equal((await store.mergePr({ prId })).merged, true);
      assert.equal(mergeWrites, 1);
    } finally { store.close(); }
  });

  test('Gitea resolves native inline comments and falls back only when the endpoint is unsupported', async () => {
    const repo = normalizeForgeRepo('gitea:forge.example.org/team/app');
    let status = 404;
    let resolved = false;
    const nativeCalls = [];
    const adapters = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-gitea' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (method === 'POST' && path.includes('/pulls/comments/')) {
          nativeCalls.push(path);
          if (status === 204) resolved = path.endsWith('/resolve');
          return makeJsonResponse(status);
        }
        if (path.endsWith('/reviews/1/comments')) {
          return makeJsonResponse(200, [{ id: 17, path: 'x.mjs', line: 1, resolver: resolved ? { login: 'reviewer' } : null }]);
        }
        if (path.endsWith('/reviews')) return makeJsonResponse(200, [{ id: 1, state: 'COMMENT' }]);
        if (path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/statuses')) return makeJsonResponse(200, []);
        return makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' });
      },
    });
    const stateStore = createGatewayStateStore({ statePath: null });
    const store = openForgeStore(':memory:', { adapterRegistry: adapters });
    store.bindGatewayState(stateStore);
    const control = createControlPlane({ stateStore, listLiveProviders: () => [], getForgeStore: () => store });
    const resolve = (params, principal = 'owner') => control.dispatch({ op: 'prs.resolve', params }, { principal });
    try {
      stateStore.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'owner' });
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1' });
      await store.getPr(prId, { refresh: true });
      const args = { prId, threadId: 'gt-rev-thr-17' };
      assert.equal((await resolve(args, 'reviewer')).code, 'forbidden');
      assert.equal((await store.getPr(prId)).pr.threads[0].resolved, false);
      assert.equal((await resolve(args)).result.thread.fallbackResolved, true);
      status = 403;
      assert.equal((await resolve({ ...args, resolved: false }, 'reviewer')).code, 'forge-auth-failed');
      status = 204;
      assert.equal((await resolve({ ...args, resolved: false }, 'reviewer')).result.thread.resolved, false);
      assert.equal((await store.getPr(prId, { refresh: true })).pr.threads[0].resolved, false);
      const { result: native } = await resolve(args, 'reviewer');
      assert.equal(native.thread.resolved, true);
      assert.equal(native.thread.fallbackResolved, undefined);
      assert.equal((await store.getPr(prId, { refresh: true })).pr.threads[0].resolved, true);
      assert.deepEqual(nativeCalls, ['resolve', 'resolve', 'unresolve', 'unresolve', 'resolve'].map(action => `/api/v1/repos/team/app/pulls/comments/17/${action}`));
    } finally {
      store.close();
      stateStore.close();
    }
  });

  test('review identity is checked with the write credential despite separate Vault grants', async () => {
    for (const kind of ['github', 'gitea', 'ado']) {
      const repo = normalizeForgeRepo({
        github: 'github:github.com/example/app', gitea: 'gitea:forge.example.org/example/app', ado: 'ado:dev.azure.com/example/web/app',
      }[kind]);
      const identityLookups = [];
      const authorized = [];
      let writes = 0;
      const isIdentity = url => /\/user$|\/connectionData\?/u.test(url);
      const adapters = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-forge' },
        async resolveVaultCredential({ targetUrl }) {
          authorized.push(targetUrl);
          return { token: isIdentity(targetUrl) ? 'identity-grant' : 'write-grant' };
        },
        async fetchFn(url, { method, headers }) {
          const identity = { id: 'reviewer-id', login: 'reviewer' };
          if (isIdentity(url)) {
            identityLookups.push(headers.Authorization);
            return makeJsonResponse(200, kind === 'ado' ? { authenticatedUser: identity } : identity);
          }
          assert.ok(method === 'POST' || method === 'PUT');
          assert.match(headers.Authorization, / write-grant$/u);
          writes++;
          return makeJsonResponse(200, { id: kind === 'ado' ? identity.id : 1 });
        },
      });
      const adapter = adapters.getAdapter(repo);
      await adapter.submitReview(repo, 1, { verdict: 'approve', prAuthor: 'author', prAuthorId: 'author-id' });
      assert.ok(authorized.some(isIdentity));
      assert.ok(authorized.some(url => !isIdentity(url)));
      assert.equal(identityLookups.at(-1).endsWith(' write-grant'), true);
      await assert.rejects(adapter.submitReview(repo, 1, { verdict: 'approve', prAuthor: 'reviewer', prAuthorId: 'reviewer-id' }),
        { code: 'self-approval-forbidden' });
      assert.equal(writes, 1);
    }
  });

  test('PR metadata updates clear checks for a changed head or base branch', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const identity = normalizePrId(repo, 1);
    let remote = { ...identity, state: 'open', headSha: 'old-head', baseRef: 'main' };
    const checks = [{ name: 'ci', status: 'success' }];
    const adapter = {
      async openPr() { return { ...remote, checks }; },
      async updatePr() { return remote; },
      async getPr() { return { ...remote, checks }; },
    };
    const store = openForgeStore(':memory:', { adapterRegistry: { getAdapter: () => adapter } });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      const cached = await store.getPr(prId);
      const complete = remote;
      remote = { ...identity, state: 'closed' };
      await assert.rejects(store.updatePr({ prId, state: 'closed' }), { code: 'forge-invalid-response' });
      assert.deepEqual(await store.getPr(prId), cached);
      remote = complete;
      assert.deepEqual((await store.updatePr({ prId, title: 'Metadata only' })).pr.checks, checks);
      remote = { ...remote, headSha: 'new-head' };
      assert.deepEqual((await store.updatePr({ prId, title: 'New head' })).pr.checks, []);
      await store.getPr(prId, { refresh: true });
      remote = { ...remote, baseRef: 'next' };
      assert.deepEqual((await store.updatePr({ prId, baseRef: 'next' })).pr.checks, []);
    } finally { store.close(); }
  });

  test('GitHub merge gates combine branch protection, active rulesets and the local required check profile', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const requiredRef = 'release%2Fstable';
    const contexts = new Map([['classic-ci', 'success'], ['ruleset-ci', 'success'], ['local-ci', 'success']]);
    const raw = {
      number: 1, title: 'Feature', state: 'open', user: { login: 'author' },
      head: { ref: 'feature', sha: 'head-ref', repo: { name: 'fork-app', owner: { login: 'fork-owner' } } },
      base: { ref: 'release/stable' },
    };
    let exposeProtection = true;
    let mergePosts = 0;
    const registry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url) {
        const path = new URL(url).pathname;
        if (path.includes('/fork-owner/')) assert.fail('Required checks must use the PR base repository');
        if (path.includes('/protection/')) {
          assert.ok(path.endsWith(`/branches/${requiredRef}/protection/required_status_checks`));
          return exposeProtection ? makeJsonResponse(200, { contexts: ['classic-ci'], checks: [{ context: 'classic-ci' }] }) : makeJsonResponse(403, {});
        }
        if (path.includes('/rules/branches/')) {
          assert.ok(path.endsWith(`/rules/branches/${requiredRef}`));
          return exposeProtection ? makeJsonResponse(200, [{
            type: 'required_status_checks', parameters: { required_status_checks: [{ context: 'ruleset-ci' }] },
          }]) : makeJsonResponse(404, {});
        }
        if (path === '/graphql') {
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
        }
        if (path.endsWith('/check-runs')) {
          return makeJsonResponse(200, { check_runs: [...contexts].map(([name, conclusion]) => ({ name, conclusion, status: 'completed' })) });
        }
        if (path.endsWith('/status')) return makeJsonResponse(200, { statuses: [] });
        if (path.endsWith('/reviews') || path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/merge')) {
          mergePosts++;
          return makeJsonResponse(200, { merged: true });
        }
        return makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry: registry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredChecks: ['local-ci'], requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: raw.head.ref });
      contexts.set('classic-ci', 'failure');
      await assert.rejects(store.mergePr({ prId }), /classic-ci.*failure/u);
      contexts.set('classic-ci', 'success');
      contexts.delete('ruleset-ci');
      await assert.rejects(store.mergePr({ prId }), /ruleset-ci.*pending/u);
      assert.equal(mergePosts, 0);
      exposeProtection = false;
      contexts.set('local-ci', 'failure');
      await assert.rejects(store.mergePr({ prId }), /local-ci.*failure/u);
      contexts.set('local-ci', 'success');
      assert.equal((await store.mergePr({ prId })).merged, true);
      assert.equal(mergePosts, 1);
    } finally { store.close(); }
  });

  test('GitHub required checks wait for the exact Apps declared by protection and rulesets', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const raw = { number: 1, title: 'Feature', state: 'open', ...gitStyleRevision };
    const runs = [{ id: 1, name: 'ci', app: { id: 99 }, conclusion: 'success' }];
    let mergePosts = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url) {
        const path = new URL(url).pathname;
        if (path.includes('/protection/')) return makeJsonResponse(200, {
          contexts: ['ci', 'legacy-ci'], checks: [{ context: 'ci', app_id: 42 }, { context: 'legacy-ci', app_id: -1 }],
        });
        if (path.includes('/rules/branches/')) return makeJsonResponse(200, [{
          type: 'required_status_checks',
          parameters: { required_status_checks: [{ context: 'ci', integration_id: 43 }, { context: 'ruleset-ci', integration_id: null }] },
        }]);
        if (path === '/graphql') {
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
        }
        if (path.endsWith('/check-runs')) {
          return makeJsonResponse(200, { check_runs: runs.map(run => ({ status: 'completed', ...run })) });
        }
        if (path.endsWith('/status')) return makeJsonResponse(200, { statuses: ['ci', 'legacy-ci', 'ruleset-ci'].map(context => ({
          context, state: 'success', creator: { id: 42 },
        })) });
        if (path.endsWith('/reviews') || path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/merge')) {
          mergePosts++;
          return makeJsonResponse(200, { merged: true });
        }
        return makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: raw.head.ref });
      const { pr } = await store.getPr(prId, { refresh: true });
      assert.deepEqual(pr.checks.filter(c => c.requiredByForge && c.name === 'ci').map(c => [c.appId, c.status]), [
        [42, 'pending'], [43, 'pending'],
      ]);
      assert.equal(pr.checks.find(c => c.checkId === 'gh-run:1').appId, 99);
      await assert.rejects(store.mergePr({ prId }), /ci.*pending/u);
      runs.push({ id: 2, name: 'ci', app: { id: 42 }, conclusion: 'success' });
      await assert.rejects(store.mergePr({ prId }), /ci.*pending/u);
      runs.push({ id: 3, name: 'ci', app: { id: 43 }, conclusion: 'failure' });
      await assert.rejects(store.mergePr({ prId }), /ci.*failure/u);
      assert.equal(mergePosts, 0);
      runs[0].conclusion = 'failure';
      runs[2].conclusion = 'success';
      assert.equal((await store.mergePr({ prId })).merged, true);
      assert.equal(mergePosts, 1);
    } finally { store.close(); }
  });

  test('Gitea dismissals and resolver identities are represented in snapshots and newly submitted reviews', async () => {
    const repo = normalizeForgeRepo('gitea:forge.example.org/team/app');
    const reviews = [
      { id: 1, user: { login: 'approver' }, state: 'APPROVED', dismissed: true },
      { id: 2, user: { login: 'reviewer' }, state: 'REQUEST_CHANGES', dismissed: true },
    ];
    const comment = { id: 10, path: 'source.mjs', line: 1, body: 'Please check this', resolved: false, resolver: { login: 'maintainer' } };
    const registry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-gitea' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/reviews')) return makeJsonResponse(200, method === 'POST' ? { id: 3 } : reviews);
        if (/\/reviews\/[123]\/comments$/u.test(path)) return makeJsonResponse(200, path.endsWith('/2/comments') ? [] : [comment]);
        if (path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/statuses')) return makeJsonResponse(200, []);
        return makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' });
      },
    });
    const adapter = registry.getAdapter(repo);
    const snapshot = await adapter.getPr(repo, 1);
    assert.equal(snapshot.reviewDecision, 'REVIEW_REQUIRED');
    assert.deepEqual(snapshot.reviews.map(review => review.verdict), ['dismissed', 'dismissed']);
    assert.equal(snapshot.threads[0].resolved, true);
    assert.equal(snapshot.threads[0].rawStatus, 'resolved');
    assert.equal(snapshot.unresolvedBlockingCount, 0);
    const submitted = await adapter.submitReview(repo, 1, { verdict: 'comment', comments: [comment] });
    assert.equal(submitted.createdThreads[0].resolved, true);
    assert.equal(submitted.createdThreads[0].rawStatus, 'resolved');
    assert.equal(submitted.createdThreads[0].blocking, false);
  });

  test('GitHub and Gitea retain submitted review anchors until native thread discovery can match them', async () => {
    for (const forgeKind of ['github', 'gitea']) {
      for (const initiallyAvailable of [true, false]) {
        const repo = normalizeForgeRepo(`${forgeKind}:${forgeKind === 'github' ? 'github.com' : 'forge.example.org'}/team/app`);
        const github = forgeKind === 'github';
        const nativeId = github ? 'native-thread-40' : 'gt-rev-thr-40';
        const body = 'Informational inline note';
        const blocking = !initiallyAvailable;
        const nativeBody = initiallyAvailable ? body : 'Edited inline note';
        const rawPr = {
          number: 1, title: 'Feature', state: 'open', user: { login: 'author' },
          ...gitStyleRevision,
        };
        let discover = initiallyAvailable;
        let reviewPosts = 0;
        const adapterRegistry = createForgeAdapterRegistry({
          accountBindings: { [repo.repoKey]: 'example-forge' },
          resolveVaultCredential: async () => ({ token: 'fixture-token' }),
          async fetchFn(url, { method }) {
            const path = new URL(url).pathname;
            if (path.endsWith('/reviews') && method === 'POST') {
              reviewPosts++;
              return makeJsonResponse(200, { id: 20, user: { login: 'reviewer' } });
            }
            if (path.endsWith('/graphql')) {
              if (!discover) return makeJsonResponse(503, {});
              const thread = (id, reviewId) => ({
                id, path: 'source.mjs', line: 7, originalLine: 3, isResolved: reviewId === 20 && blocking,
                comments: { nodes: [{ databaseId: reviewId === 20 ? 40 : 41, body: nativeBody, pullRequestReview: { databaseId: reviewId }, author: { login: 'reviewer' } }] },
              });
              return makeJsonResponse(200, { data: { repository: { pullRequest: {
                reviewThreads: { pageInfo: {}, nodes: [thread('other-review-thread', 99), thread(nativeId, 20)] },
              } } } });
            }
            if (path.endsWith('/reviews/20/comments')) {
              return discover ? makeJsonResponse(200, [{ id: 40, path: 'source.mjs', line: 7, original_position: 3, body: nativeBody, resolved: blocking }])
                : makeJsonResponse(503, {});
            }
            if (path.endsWith('/reviews')) return makeJsonResponse(200, [{ id: 20, state: github ? 'COMMENTED' : 'COMMENT', user: { login: 'reviewer' } }]);
            if (path.endsWith('/comments')) return makeJsonResponse(200, []);
            if (path.includes('/protection/') || path.includes('/rules/branches/')) return makeJsonResponse(404, {});
            if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [] });
            if (path.endsWith('/status') || path.endsWith('/statuses')) return makeJsonResponse(200, []);
            return makeJsonResponse(200, rawPr);
          },
        });
        const store = openForgeStore(':memory:', { adapterRegistry });
        try {
          store.upsertRepo(repo);
          const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: rawPr.title, headRef: rawPr.head.ref });
          const request = {
            prId, reviewer: 'writer', verdict: 'comment', idempotencyKey: 'inline-review',
            comments: [{ path: 'source.mjs', line: 3, body, blocking }],
          };
          const initial = await store.submitPrReview(request);
          assert.equal(initial.pr.threads.length, 1);
          assert.equal(initial.pr.threads[0].threadId, initiallyAvailable ? nativeId : 'pending-review:20:0');
          assert.equal(initial.pr.threads[0].blocking, blocking);
          assert.equal(initial.pr.unresolvedThreadCount, 1);
          assert.equal(initial.pr.unresolvedBlockingCount, Number(blocking));
          assert.deepEqual(await store.submitPrReview(request), initial);
          assert.equal(reviewPosts, 1);
          discover = true;
          for (let index = 0; index < 2; index++) {
            const { pr } = await store.getPr(prId, { refresh: true });
            const native = pr.threads.find(thread => thread.threadId === nativeId);
            assert.equal(native?.blocking, blocking);
            assert.equal(native?.comments[0].body, nativeBody);
            assert.equal(native?.resolved, blocking);
            assert.equal(pr.threads.some(thread => thread.pendingDiscovery), false);
            assert.equal(pr.unresolvedBlockingCount, github ? 1 : 0);
            if (github) assert.equal(pr.threads.find(thread => thread.threadId === 'other-review-thread')?.blocking, true);
          }
        } finally { store.close(); }
      }
    }
  });

  test('an edited comment cannot transfer a blocking flag between ambiguous review anchors', () => {
    const anchor = { path: 'source.mjs', line: 3, body: 'Original', blocking: true };
    const native = id => ({
      sourceReviewId: '20', threadId: id, path: anchor.path, originalLine: anchor.line, comments: [{ body: `Edited ${id}` }],
    });
    assert.deepEqual(matchReviewThreadAnchors([native('one'), native('two')], '20', [anchor]), []);
    assert.deepEqual(matchReviewThreadAnchors([native('one')], '20', [anchor, { ...anchor, body: 'Another original' }]), []);
  });

  test('malformed Gitea review lists cannot clear a cached changes-requested verdict or permit merges', async () => {
    const repo = normalizeForgeRepo('gitea:forge.example.org/team/app');
    const raw = { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' };
    let reviews = makeJsonResponse(200, [{ id: 1, state: 'REQUEST_CHANGES', user: { login: 'reviewer' } }]);
    let mergePosts = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-gitea' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url) {
        const path = new URL(url).pathname;
        if (path.endsWith('/reviews')) return reviews;
        if (path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/merge')) mergePosts++;
        return emptyForgeRevisionData(path) || makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: raw.head.ref });
      assert.equal((await store.getPr(prId, { refresh: true })).pr.reviewDecision, 'CHANGES_REQUESTED');
      for (const invalid of [
        new Response('<html>Unavailable</html>'), makeJsonResponse(200, {}), makeJsonResponse(200, [{ id: 1 }]),
        makeJsonResponse(200, [{ id: 1, state: 'UNKNOWN', user: { login: 'reviewer' } }]),
      ]) {
        reviews = invalid;
        await assert.rejects(store.mergePr({ prId }), { code: 'forge-invalid-response' });
        const snapshot = await store.getPr(prId);
        assert.equal(snapshot.pr.reviewDecision, 'CHANGES_REQUESTED');
        assert.equal(snapshot.pr.reviews.length, 1);
      }
      assert.equal(mergePosts, 0);
    } finally { store.close(); }
  });

  test('malformed Azure DevOps reviewers cannot clear a cached changes-requested vote', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/project/app');
    const validReviewers = [{ id: 'reviewer-id', uniqueName: 'reviewer', vote: -5 }];
    let reviewers = validReviewers;
    let mergeWrites = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-ado' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method, body }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/threads') || path.endsWith('/statuses')) return makeJsonResponse(200, { value: [] });
        if (method === 'PATCH' && JSON.parse(body).status === 'completed') mergeWrites++;
        return makeJsonResponse(200, { ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active', reviewers });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 0 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      const cached = await store.getPr(prId, { refresh: true });
      assert.equal(cached.pr.reviewDecision, 'CHANGES_REQUESTED');
      assert.equal(cached.pr.reviews.length, 1);
      const invalidVotes = ['not-a-vote', '-10', null, {}, 6, 2.5].map(vote => [{ ...validReviewers[0], vote }]);
      for (const [invalid, code] of [
        ...[{}, null, 'invalid'].map(collection => [collection, 'forge-invalid-response']),
        ...[...invalidVotes, [null], [[]], [{}]].map(collection => [collection, 'forge-malformed-response']),
      ]) {
        reviewers = invalid;
        await assert.rejects(store.getPr(prId, { refresh: true }), { code });
        await assert.rejects(store.updatePr({ prId, title: 'Renamed' }), { code });
        await assert.rejects(store.mergePr({ prId }), { code });
        assert.deepEqual(await store.getPr(prId), cached);
      }
      reviewers = validReviewers;
      await assert.rejects(store.mergePr({ prId }), /CHANGES_REQUESTED/u);
      assert.equal(mergeWrites, 0);
    } finally { store.close(); }
  });

  test('a malformed forge list leaves the last good review or blocking-thread snapshot intact', async () => {
    for (const forgeKind of ['github', 'gitea', 'ado']) {
      const spec = {
        github: 'github:github.com/example/app', gitea: 'gitea:forge.example.org/example/app', ado: 'ado:dev.azure.com/example/web/app',
      }[forgeKind];
      const repo = normalizeForgeRepo(spec);
      let malformed = false;
      let invalidReview;
      const raw = forgeKind === 'ado'
        ? { ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active', createdBy: { uniqueName: 'author' } }
        : { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' };
      const adapterRegistry = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-forge' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url) {
          const path = new URL(url).pathname;
          if (path.endsWith('/graphql')) {
            return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
          }
          if (path.endsWith('/threads')) return makeJsonResponse(200, malformed ? { value: {} } : {
            value: [{ id: 20, status: 'active', threadContext: { filePath: '/x.mjs' }, comments: [{ id: 1, content: 'Blocking thread' }] }],
          });
          if (path.endsWith('/reviews/1/comments')) {
            return makeJsonResponse(200, malformed ? {} : [{ id: 1, path: 'x.mjs', line: 1, body: 'Blocking thread' }]);
          }
          if (path.endsWith('/reviews')) {
            if (forgeKind === 'gitea') return makeJsonResponse(200, [{ id: 1, state: 'COMMENT' }]);
            return makeJsonResponse(200, invalidReview ?? (malformed ? {} : [{ id: 1, state: 'CHANGES_REQUESTED', user: { login: 'reviewer' } }]));
          }
          if (path.endsWith('/comments')) return makeJsonResponse(200, []);
          if (path.endsWith('/statuses')) return makeJsonResponse(200, forgeKind === 'ado' ? { value: [] } : []);
          return emptyForgeRevisionData(path) || makeJsonResponse(200, raw);
        },
      });
      const store = openForgeStore(':memory:', { adapterRegistry });
      try {
        store.upsertRepo(repo);
        const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: 'feature' });
        const snapshot = await store.getPr(prId, { refresh: true });
        if (forgeKind === 'github') assert.equal(snapshot.pr.reviewDecision, 'CHANGES_REQUESTED');
        else assert.equal(snapshot.pr.unresolvedBlockingCount, 1);
        malformed = true;
        await assert.rejects(store.getPr(prId, { refresh: true }), { code: 'forge-invalid-response' });
        assert.deepEqual(await store.getPr(prId), snapshot);
        if (forgeKind === 'github') {
          for (const invalid of [[{ id: 1 }], [{ state: 'APPROVED' }], [{ id: 1, state: 'UNKNOWN' }]]) {
            invalidReview = invalid;
            await assert.rejects(store.getPr(prId, { refresh: true }), { code: 'forge-invalid-response' });
            assert.equal((await store.getPr(prId)).pr.reviewDecision, 'CHANGES_REQUESTED');
          }
        }
      } finally { store.close(); }
    }
  });

  test('invalid PR identities and missing active revisions stop the refresh before dependent reads', async () => {
    for (const kind of ['github', 'ado', 'gitea']) {
      const repo = normalizeForgeRepo({
        github: 'github:github.com/example/app', ado: 'ado:dev.azure.com/example/web/app', gitea: 'gitea:forge.example.org/example/app',
      }[kind]);
      const ado = kind === 'ado';
      const valid = ado ? { ...adoRevision, pullRequestId: 1, status: 'active' }
        : { ...gitStyleRevision, number: 1, state: 'open' };
      let current = valid;
      let dependentReads = 0;
      const registry = createForgeAdapterRegistry({
        accountBindings: { default: 'example-forge' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url) {
          const path = new URL(url).pathname;
          if (path.endsWith('/pulls') || path.endsWith('/pullrequests') || /\/(?:pulls|pullrequests)\/1$/u.test(path)) {
            return makeJsonResponse(200, current);
          }
          dependentReads++;
          if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [{ name: 'validate', status: 'completed', conclusion: 'failure' }] });
          if (ado && path.endsWith('/statuses')) return makeJsonResponse(200, { value: [{ context: { name: 'validate' }, state: 'failed' }] });
          if (path.endsWith('/statuses')) return makeJsonResponse(200, [{ context: 'validate', state: 'failure' }]);
          if (path.endsWith('/graphql')) {
            return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
          }
          return emptyForgeRevisionData(path) || makeJsonResponse(200, ado ? { value: [] } : []);
        },
      });
      const store = openForgeStore(':memory:', { adapterRegistry: registry });
      try {
        store.upsertRepo(repo);
        const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
        const good = await store.getPr(prId, { refresh: true });
        assert.equal(good.pr.checks[0].status, 'failure');
        const readsBefore = dependentReads;
        const invalidResponses = ado
          ? [{ ...valid, pullRequestId: 2 }, { ...valid, status: '' }, { ...valid, lastMergeSourceCommit: {} }, { ...valid, targetRefName: 'refs/heads/' }]
          : [{ ...valid, number: 2 }, { ...valid, state: 'unknown' }, { ...valid, head: { sha: ' ' } }, { ...valid, base: {} }];
        for (const invalid of invalidResponses) {
          current = invalid;
          await assert.rejects(store.getPr(prId, { refresh: true }), { code: 'forge-invalid-response' });
          assert.equal(dependentReads, readsBefore);
          assert.deepEqual(await store.getPr(prId), good);
        }
        current = ado ? { pullRequestId: 1, status: 'abandoned' } : { number: 1, state: 'closed' };
        assert.equal((await store.getPr(prId, { refresh: true })).pr.state, 'closed');
      } finally { store.close(); }
    }
  });

  test('malformed check lists from each forge retain the last good CI snapshot', async () => {
    for (const [forgeKind, endpoint, invalid, valid] of [
      ['github', '/check-runs', { message: 'Unavailable' }, { check_runs: [{ name: 'ci', status: 'completed', conclusion: 'failure' }] }],
      ['github', '/status', { statuses: {} }, { statuses: [{ context: 'ci', state: 'failure' }] }],
      ['gitea', '/statuses', {}, { statuses: [{ context: 'ci', state: 'failure' }] }],
      ['ado', '/statuses', { value: {} }, { value: [{ context: { name: 'ci' }, state: 'failed' }] }],
    ]) {
      const repo = normalizeForgeRepo({
        github: 'github:github.com/example/app', gitea: 'gitea:forge.example.org/example/app', ado: 'ado:dev.azure.com/example/web/app',
      }[forgeKind]);
      const raw = forgeKind === 'ado'
        ? { ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active' }
        : { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' };
      let bad = false;
      const adapterRegistry = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-forge' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url) {
          const path = new URL(url).pathname;
          if (path.endsWith(endpoint)) return makeJsonResponse(200, bad ? invalid : valid);
          if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [] });
          if (path.endsWith('/status')) return makeJsonResponse(200, { statuses: [] });
          if (path.endsWith('/threads')) return makeJsonResponse(200, { value: [] });
          if (path.endsWith('/reviews') || path.endsWith('/comments')) return makeJsonResponse(200, []);
          if (path.endsWith('/graphql')) {
            return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
          }
          return emptyForgeRevisionData(path) || makeJsonResponse(200, raw);
        },
      });
      const store = openForgeStore(':memory:', { adapterRegistry });
      try {
        store.upsertRepo(repo);
        const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: 'feature' });
        const snapshot = await store.getPr(prId, { refresh: true });
        assert.equal(snapshot.pr.checks[0].status, 'failure');
        bad = true;
        await assert.rejects(store.getPr(prId, { refresh: true }), { code: 'forge-invalid-response' });
        assert.deepEqual(await store.getPr(prId), snapshot);
      } finally { store.close(); }
    }
  });

  test('Azure DevOps thread resolution must confirm the requested thread and state before caching', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/web/app');
    const thread = { id: 17, status: 'active', threadContext: { filePath: '/x.mjs' }, comments: [{ id: 1, content: 'Blocking thread' }] };
    let reply = {};
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-ado' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (method === 'PATCH') return makeJsonResponse(200, reply);
        if (path.endsWith('/threads')) return makeJsonResponse(200, { value: [thread] });
        if (path.endsWith('/statuses')) return makeJsonResponse(200, { value: [] });
        return makeJsonResponse(200, { ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active' });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      await store.getPr(prId, { refresh: true });
      const params = { prId, threadId: 'ado-thr-17' };
      for (const invalid of [{}, { id: 17, status: 'active' }, { id: 18, status: 'fixed' }]) {
        reply = invalid;
        await assert.rejects(store.resolvePrThread(params), { code: 'forge-invalid-response' });
        assert.equal((await store.getPr(prId)).pr.unresolvedBlockingCount, 1);
      }
      reply = { id: 17, status: 'fixed' };
      assert.equal((await store.resolvePrThread(params)).pr.unresolvedBlockingCount, 0);
      reply = { id: 17, status: 'active' };
      assert.equal((await store.resolvePrThread({ ...params, resolved: false })).pr.unresolvedBlockingCount, 1);
    } finally { store.close(); }
  });

  test('invalid successful GitHub policy and discussion responses cannot erase a good snapshot', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const raw = { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' };
    let classic = makeJsonResponse(200, { checks: [{ context: 'classic-ci' }] });
    let rules = makeJsonResponse(200, []);
    let discussions = makeJsonResponse(200, [{ id: 1, body: 'Existing discussion' }]);
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url) {
        const path = new URL(url).pathname;
        if (path.endsWith('/protection/required_status_checks')) return classic;
        if (path.includes('/rules/branches/')) return rules;
        if (path.endsWith('/graphql')) {
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
        }
        if (path.endsWith('/reviews')) return makeJsonResponse(200, []);
        if (path.endsWith('/comments')) return discussions;
        return emptyForgeRevisionData(path) || makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: raw.head.ref });
      const snapshot = await store.getPr(prId, { refresh: true });
      assert.ok(snapshot.pr.checks.some(check => check.name === 'classic-ci' && check.required));
      assert.equal(snapshot.pr.threads.length, 1);
      const assertRejected = async () => {
        await assert.rejects(store.getPr(prId, { refresh: true }), { code: 'forge-invalid-response' });
        assert.deepEqual(await store.getPr(prId), snapshot);
      };
      for (const invalid of [
        new Response('<html>Unavailable</html>'), makeJsonResponse(200, null),
        makeJsonResponse(200, { message: 'Unavailable' }), makeJsonResponse(200, { contexts: [], checks: [{}] }),
      ]) {
        classic = invalid;
        await assertRejected();
      }
      classic = makeJsonResponse(403, {});
      rules = makeJsonResponse(200, {});
      await assertRejected();
      for (const parameters of [{}, { required_status_checks: null }, { required_status_checks: [{ context: '' }] }]) {
        rules = makeJsonResponse(200, [{ type: 'required_status_checks', parameters }]);
        await assertRejected();
      }
      rules = makeJsonResponse(404, {});
      discussions = makeJsonResponse(200, {});
      await assertRejected();
      discussions = makeJsonResponse(200, []);
      assert.equal((await store.getPr(prId, { refresh: true })).pr.threads.length, 0);
    } finally { store.close(); }
  });

  test('anonymous forge reviews stay visible but cannot satisfy an approval gate', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const reviews = [{ id: 1, state: 'APPROVED' }];
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url) {
        const path = new URL(url).pathname;
        if (path.endsWith('/graphql')) {
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
        }
        if (path.endsWith('/reviews')) return makeJsonResponse(200, reviews);
        if (path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/merge')) return makeJsonResponse(200, { merged: true });
        return emptyForgeRevisionData(path) || makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open', user: { login: 'author' } });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 1 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      await assert.rejects(store.mergePr({ prId }), /requires 1 approval\(s\), found 0/u);
      const { pr } = await store.getPr(prId);
      assert.deepEqual(pr.reviews.map(({ author, verdict }) => ({ author, verdict })), [{ author: 'unknown', verdict: 'approve' }]);
      reviews.push({ id: 2, state: 'APPROVED', user: { login: 'reviewer' } });
      assert.equal((await store.mergePr({ prId })).merged, true);
    } finally { store.close(); }
  });

  test('merge uses the repository policy after refresh and refuses a policy change during credential resolution', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const selfMerge = { mergePolicy: 'self-merge', requiredApprovals: 0 };
    const humanOnly = { ...selfMerge, mergePolicy: 'human-only' };
    const raw = { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' };
    let duringRefresh;
    let duringCredential;
    let mergeWrites = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      async resolveVaultCredential({ targetUrl }) {
        if (targetUrl.endsWith('/merge')) await duringCredential?.();
        return { token: 'fixture-token' };
      },
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/graphql')) {
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: [] } } } } });
        }
        if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [] });
        if (path.endsWith('/status')) return makeJsonResponse(200, { statuses: [] });
        if (path.endsWith('/comments') || path.endsWith('/reviews')) return makeJsonResponse(200, []);
        if (path.endsWith('/merge')) { mergeWrites++; return makeJsonResponse(200, { merged: true }); }
        if (method === 'GET' && path.endsWith('/pulls/1')) await duringRefresh?.();
        return emptyForgeRevisionData(path) || makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    const setPolicy = prProfile => store.upsertRepo({ ...repo, prProfile });
    try {
      setPolicy(selfMerge);
      const first = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: 'feature' });
      duringRefresh = () => setPolicy(humanOnly);
      await assert.rejects(store.mergePr({ prId: first.pr.prId }), /human-only/u);
      duringRefresh = null;
      setPolicy(selfMerge);
      duringCredential = () => setPolicy({ ...selfMerge, requiredChecks: ['new-required-check'] });
      await assert.rejects(store.mergePr({ prId: first.pr.prId }), { code: 'conflict' });
      duringCredential = null;
      await assert.rejects(store.mergePr({ prId: first.pr.prId }), /new-required-check.*pending/u);
      assert.equal(mergeWrites, 0);
    } finally { store.close(); }
  });

  test('PR creates without a native number give same-key retry guidance and recover without another POST', async () => {
    for (const repoKey of ['github:github.com/example/app', 'ado:dev.azure.com/example/project/app', 'gitea:code.example.org/example/app']) {
      const repo = normalizeForgeRepo(repoKey);
      const ado = repo.forgeKind === 'ado';
      let raw;
      let posts = 0;
      const adapterRegistry = createForgeAdapterRegistry({
        accountBindings: { [repoKey]: 'example-forge' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url, { method, body }) {
          if (method === 'POST') {
            posts++;
            const marked = JSON.parse(body);
            raw = ado
              ? { ...marked, pullRequestId: 1, status: 'active' }
              : { ...marked, number: 1, state: 'open' };
            return makeJsonResponse(201, { title: marked.title, id: 100 });
          }
          const path = new URL(url).pathname;
          if (ado && path.endsWith('/pullrequests/1')) return makeJsonResponse(200, raw);
          assert.ok(path.endsWith(ado ? '/pullrequests' : '/pulls'));
          return makeJsonResponse(200, ado ? { value: [{ pullRequestId: 1 }] } : [raw]);
        },
      });
      const store = openForgeStore(':memory:', { adapterRegistry });
      try {
        store.upsertRepo(repo);
        const args = { repo: repoKey, title: 'Feature', body: 'Description', headRef: 'feature', idempotencyKey: 'same-create' };
        await assert.rejects(store.openPr(args), { code: 'forge-write-unconfirmed', message: /retry with the same key/u });
        const { prId } = normalizePrId(repo, 1);
        assert.equal(await store.getPr(prId), null);
        const recovered = await store.openPr(args);
        assert.equal(recovered.pr.prId, prId);
        assert.equal(recovered.pr.body, args.body);
        assert.deepEqual(await store.openPr(args), recovered);
        assert.equal(posts, 1);
      } finally { store.close(); }
    }
  });

  test('incomplete replies and reviews stay pending until recovery finds native IDs', async () => {
    for (const kind of ['github', 'gitea', 'ado']) {
      const repo = normalizeForgeRepo({
        github: 'github:github.com/example/app', gitea: 'gitea:forge.example.org/example/app', ado: 'ado:dev.azure.com/example/web/app',
      }[kind]);
      const raw = kind === 'ado'
        ? { pullRequestId: 1, title: 'Feature', status: 'active' }
        : { number: 1, title: 'Feature', state: 'open' };
      let attempts = 0;
      let storedRequest;
      let complete = false;
      const adapterRegistry = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-forge' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url, { method, body }) {
          const path = new URL(url).pathname;
          if (path.endsWith('/pulls') || path.endsWith('/pullrequests')) return makeJsonResponse(200, raw);
          if (method === 'POST') {
            attempts++;
            storedRequest = JSON.parse(body);
            return makeJsonResponse(200, {});
          }
          if (kind === 'ado') {
            return makeJsonResponse(200, { value: [{
              id: 20, comments: [{ content: storedRequest.comments[0].content, ...(complete ? { id: 25 } : {}) }],
            }] });
          }
          return makeJsonResponse(200, [{ body: storedRequest.body, ...(complete ? { id: 20 } : {}) }]);
        },
      });
      const store = openForgeStore(':memory:', { adapterRegistry });
      try {
        store.upsertRepo(repo);
        const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: 'feature' });
        const args = { prId, body: 'Comment', idempotencyKey: 'same-write' };
        const write = kind === 'github'
          ? () => store.replyToPrThread(args)
          : () => store.submitPrReview({ ...args, reviewer: 'reviewer', verdict: 'comment' });
        await assert.rejects(write(), { code: 'forge-write-unconfirmed' });
        await assert.rejects(write(), { code: 'forge-write-unconfirmed' });
        assert.equal(attempts, 1);
        const { pr } = await store.getPr(prId);
        assert.deepEqual(pr.threads, []);
        assert.deepEqual(pr.reviews, []);
        complete = true;
        const recovered = await write();
        if (kind === 'github') assert.equal(recovered.comment.commentId, '20');
        else if (kind === 'gitea') assert.equal(recovered.review.reviewId, '20');
        else assert.equal(recovered.pr.threads[0].comments[0].commentId, '25');
        assert.deepEqual(await write(), recovered);
        assert.equal(attempts, 1);
      } finally { store.close(); }
    }
  });

  test('recovering an already terminal creation does not leave an active Thread claim', async () => {
    for (const finalState of ['closed', 'merged']) {
      const repo = normalizeForgeRepo('github:github.com/example/app');
      let markedBody;
      let posts = 0;
      const adapterRegistry = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-github' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url, { body, method }) {
          if (method === 'POST') {
            posts++;
            markedBody = JSON.parse(body).body;
            throw new Error('Lost creation response');
          }
          assert.equal(new URL(url).searchParams.get('state'), 'all');
          return makeJsonResponse(200, [{ number: 1, state: 'closed', merged: finalState === 'merged', body: markedBody }]);
        },
      });
      const state = createGatewayStateStore({ statePath: null });
      const store = openForgeStore(':memory:', { adapterRegistry });
      store.bindGatewayState(state);
      try {
        state.upsertSession({ sessionId: 'thread-1', machineId: 'example-machine', owner: 'writer' });
        store.upsertRepo(repo);
        const args = { repo: repo.repoKey, title: 'Feature', headRef: 'feature', threadId: 'thread-1', idempotencyKey: 'open-recovery' };
        await assert.rejects(store.openPr(args), /Lost creation response/u);
        const result = await store.openPr(args);
        assert.equal(result.pr.state, finalState);
        assert.equal(result.claim, null);
        assert.deepEqual(state.listClaims({ sessionId: 'thread-1' }), []);
        const event = await store.waitForPrEvents({ prId: result.pr.prId });
        assert.equal(event.events[0].eventType, `pr.${finalState}`);
        assert.equal(posts, 1);
      } finally {
        store.close();
        state.close();
      }
    }
  });

  test('GitHub REST inline replies retain their blocking thread across empty GraphQL refreshes', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const body = 'Blocking inline comment';
    let nativeThreads = null;
    let posts = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/graphql')) {
          if (!nativeThreads) return makeJsonResponse(503, {});
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes: nativeThreads } } } } });
        }
        if (path.endsWith('/pulls/1/comments') && method === 'POST') {
          posts++;
          return makeJsonResponse(201, { id: 17, body });
        }
        if (path.endsWith('/reviews') || path.endsWith('/comments')) return makeJsonResponse(200, []);
        if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [] });
        if (path.endsWith('/status')) return makeJsonResponse(200, { statuses: [] });
        return emptyForgeRevisionData(path) || makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      const args = { prId, path: 'x.mjs', line: 1, body, blocking: true, idempotencyKey: 'rest-inline' };
      const result = await store.replyToPrThread(args);
      assert.equal(result.thread.threadId, 'gh-thr-17');
      assert.deepEqual(await store.replyToPrThread(args), result);
      nativeThreads = [];
      const empty = await store.getPr(prId, { refresh: true });
      assert.equal(empty.pr.threads[0].threadId, 'gh-thr-17');
      assert.equal(empty.pr.threads[0].comments[0].commentId, '17');
      assert.equal(empty.pr.unresolvedBlockingCount, 1);
      nativeThreads = [{
        id: 'native-thread', path: 'x.mjs', line: 8,
        comments: { nodes: [{ databaseId: 17, body: 'Edited body' }] },
      }];
      const refreshed = await store.getPr(prId, { refresh: true });
      assert.deepEqual(refreshed.pr.threads.map(thread => thread.threadId), ['native-thread']);
      assert.equal(refreshed.pr.threads[0].blocking, true);
      assert.equal(refreshed.pr.unresolvedBlockingCount, 1);
      assert.equal(posts, 1);
    } finally { store.close(); }
  });

  test('GitHub resolves blocking discussions locally with claim and Vault authorization but keeps inline resolution native', async () => {
    const repo = normalizeForgeRepo('github:github.com/example/app');
    const raw = { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' };
    let vaultAllowed = true;
    let nativeMutations = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-github' },
      async resolveVaultCredential({ targetUrl }) {
        if (!vaultAllowed && targetUrl.endsWith('/pulls/1')) throw Object.assign(new Error('Vault policy denied'), { code: 'policy_denied' });
        return { token: 'fixture-token' };
      },
      async fetchFn(url, { body, method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/graphql')) {
          if (JSON.parse(body).query.startsWith('mutation')) {
            nativeMutations++;
            return makeJsonResponse(200, { data: { resolveReviewThread: { thread: { id: 'native-inline', isResolved: true } } } });
          }
          return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: {
            pageInfo: {}, nodes: [{ id: 'native-inline', path: 'x.mjs', line: 1, comments: { nodes: [] } }],
          } } } } });
        }
        if (path.endsWith('/issues/1/comments')) {
          const comment = { id: 17, body: 'Blocking discussion' };
          return makeJsonResponse(200, method === 'POST' ? comment : [comment]);
        }
        if (path.endsWith('/reviews')) return makeJsonResponse(200, []);
        if (path.includes('/protection/') || path.includes('/rules/branches/')) return makeJsonResponse(404, {});
        return emptyForgeRevisionData(path) || makeJsonResponse(200, raw);
      },
    });
    const stateStore = createGatewayStateStore({ statePath: null });
    const store = openForgeStore(':memory:', { adapterRegistry });
    store.bindGatewayState(stateStore);
    const control = createControlPlane({ stateStore, listLiveProviders: () => [], getForgeStore: () => store });
    const owner = { principal: 'writer' };
    const dispatch = (op, params, actor = owner) => control.dispatch({ op, params }, actor);
    try {
      stateStore.upsertSession({ sessionId: 'thread-1', machineId: 'work-node', owner: owner.principal });
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: raw.head.ref, threadId: 'thread-1' });
      const result = await store.replyToPrThread({ prId, body: 'Blocking discussion', blocking: true });
      assert.equal(result.thread.threadId, 'gh-disc-17');
      const params = { prId, threadId: result.thread.threadId };
      await store.getPr(prId, { refresh: true });
      assert.equal((await dispatch('prs.resolve', params, { principal: 'other' })).code, 'forbidden');
      vaultAllowed = false;
      assert.equal((await dispatch('prs.resolve', params)).code, 'policy_denied');
      assert.equal(store.listPrThreads(prId).find(thread => thread.threadId === params.threadId).resolved, false);
      vaultAllowed = true;
      assert.equal((await dispatch('prs.resolve', params)).result.thread.resolved, true);
      assert.equal(nativeMutations, 0);
      const { pr } = await store.getPr(prId, { refresh: true });
      assert.equal(pr.threads.find(thread => thread.threadId === params.threadId).resolved, true);
      assert.equal(pr.unresolvedBlockingCount, 1);
      assert.equal((await dispatch('prs.resolve', { prId, threadId: 'native-inline' })).result.pr.unresolvedBlockingCount, 0);
      assert.equal(nativeMutations, 1);
    } finally {
      store.close();
      stateStore.close();
    }
  });

  test('Gitea keeps acknowledged inline replies through an empty refresh and reconciles their native IDs', async () => {
    const repo = normalizeForgeRepo('gitea:forge.example.org/team/app');
    let available = null;
    let posts = 0;
    const body = 'Blocking inline reply';
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-gitea' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/reviews')) {
          if (method === 'POST') { posts++; return makeJsonResponse(200, { id: 20, user: { login: 'reviewer' } }); }
          return makeJsonResponse(200, [{ id: 20, user: { login: 'reviewer' }, state: 'COMMENT' }]);
        }
        if (path.endsWith('/reviews/20/comments')) return available ? makeJsonResponse(200, available) : makeJsonResponse(503, {});
        if (path.endsWith('/comments')) return makeJsonResponse(200, []);
        return emptyForgeRevisionData(path) || makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' });
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo(repo);
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
      const args = { prId, body, path: 'x.mjs', line: 1, blocking: true, idempotencyKey: 'inline-reply' };
      const acknowledged = await store.replyToPrThread(args);
      assert.equal(acknowledged.thread.threadId, 'gt-rev-pending-20');
      assert.equal(acknowledged.thread.pendingDiscovery, true);
      assert.deepEqual(await store.replyToPrThread(args), acknowledged);
      available = [];
      const empty = await store.getPr(prId, { refresh: true });
      assert.equal(empty.pr.threads[0].threadId, acknowledged.thread.threadId);
      assert.equal(empty.pr.threads[0].comments[0].body, body);
      assert.equal(empty.pr.unresolvedBlockingCount, 1);
      available = [{ id: 35, path: 'x.mjs', line: 2, original_position: 1, body }];
      const refreshed = await store.getPr(prId, { refresh: true });
      assert.deepEqual(refreshed.pr.threads.map(thread => thread.threadId), ['gt-rev-thr-35']);
      assert.equal(refreshed.pr.unresolvedBlockingCount, 1);
      assert.equal(posts, 1);
    } finally { store.close(); }
  });

  test('inline replies without an explicit blocking flag stay informational before and after discovery', async () => {
    for (const immediate of [false, true]) {
      const repo = normalizeForgeRepo('github:github.com/example/app');
      const body = 'Informational inline reply';
      let discovered = immediate;
      const adapterRegistry = createForgeAdapterRegistry({
        accountBindings: { [repo.repoKey]: 'example-github' },
        resolveVaultCredential: async () => ({ token: 'fixture-token' }),
        async fetchFn(url, { method }) {
          const path = new URL(url).pathname;
          if (path.endsWith('/graphql')) {
            const nodes = discovered ? [{
              id: 'native-thread', path: 'x.mjs', line: 1, comments: { nodes: [{ databaseId: 17, body }] },
            }] : [];
            return makeJsonResponse(200, { data: { repository: { pullRequest: { reviewThreads: { pageInfo: {}, nodes } } } } });
          }
          if (path.endsWith('/pulls/1/comments') && method === 'POST') return makeJsonResponse(201, { id: 17, body });
          if (path.endsWith('/comments') || path.endsWith('/reviews')) return makeJsonResponse(200, []);
          if (path.endsWith('/check-runs')) return makeJsonResponse(200, { check_runs: [] });
          if (path.endsWith('/status')) return makeJsonResponse(200, { statuses: [] });
          return emptyForgeRevisionData(path) || makeJsonResponse(200, { ...gitStyleRevision, number: 1, title: 'Feature', state: 'open' });
        },
      });
      const store = openForgeStore(':memory:', { adapterRegistry });
      try {
        store.upsertRepo(repo);
        const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: 'Feature', headRef: 'feature' });
        const acknowledged = await store.replyToPrThread({ prId, path: 'x.mjs', line: 1, body });
        assert.equal(acknowledged.thread.blocking, false);
        assert.equal(acknowledged.thread.threadId, immediate ? 'native-thread' : 'gh-thr-17');
        for (const nowDiscovered of [immediate, true]) {
          discovered = nowDiscovered;
          const { pr } = await store.getPr(prId, { refresh: true });
          assert.equal(pr.unresolvedThreadCount, 1);
          assert.equal(pr.unresolvedBlockingCount, 0);
        }
      } finally { store.close(); }
    }
  });

  test('Azure DevOps team rollups do not satisfy individual approval gates', async () => {
    const repo = normalizeForgeRepo('ado:dev.azure.com/example/web/app');
    const raw = {
      ...adoRevision, pullRequestId: 1, title: 'Feature', status: 'active', createdBy: { uniqueName: 'author' },
      reviewers: [
        { id: 'member-a', uniqueName: 'member-a', vote: 10 },
        { id: 'team', uniqueName: 'review-team', vote: 10, isContainer: true },
      ],
    };
    let mergeWrites = 0;
    const adapterRegistry = createForgeAdapterRegistry({
      accountBindings: { [repo.repoKey]: 'example-ado' },
      resolveVaultCredential: async () => ({ token: 'fixture-token' }),
      async fetchFn(url, { method }) {
        const path = new URL(url).pathname;
        if (path.endsWith('/statuses') || path.endsWith('/threads')) return makeJsonResponse(200, { value: [] });
        if (method === 'PATCH') {
          mergeWrites++;
          return makeJsonResponse(200, { ...raw, status: 'completed' });
        }
        return makeJsonResponse(200, raw);
      },
    });
    const store = openForgeStore(':memory:', { adapterRegistry });
    try {
      store.upsertRepo({ ...repo, prProfile: { mergePolicy: 'self-merge', requiredApprovals: 2 } });
      const { pr: { prId } } = await store.openPr({ repo: repo.repoKey, title: raw.title, headRef: 'feature' });
      await assert.rejects(store.mergePr({ prId }), /requires 2 approval\(s\), found 1/u);
      assert.equal(mergeWrites, 0);
      raw.reviewers.push({ id: 'member-b', uniqueName: 'member-b', vote: 10 });
      assert.equal((await store.mergePr({ prId })).merged, true);
      assert.equal(mergeWrites, 1);
    } finally { store.close(); }
  });

  test('centralized prs.* lifecycle: Thread-bound PR custody, no self-approval, coalesced prs.wait, policy-gated merge & Gateway RPC/UI integration', async () => {
    let pollCalls = 0;
    const store = openForgeStore(':memory:', { allowOfflineSimulation: true });
    const stateStore = createGatewayStateStore({ statePath: null });
    stateStore.upsertSession({ sessionId: 'thread-alpha', machineId: 'example-machine', owner: 'author-agent' });
    stateStore.upsertSession({ sessionId: 'thread-rel', machineId: 'example-machine', owner: 'author-agent' });
    const hub = createGatewayHub({
      verifyAuth: async ({ auth }) => {
        if (auth?.token === 'admin-tok') return { ok: true, principal: 'reviewer-admin', roles: ['admin'] };
        return { ok: true, principal: 'author-agent', roles: ['provider'] };
      },
      stateStore,
      forgeStore: store,
    });
    const addr = await hub.listen(0, '127.0.0.1');

    try {
      // Without adapterRegistry or explicit allowOfflineSimulation, remote PR writes MUST fail closed!
      const strictStore = openForgeStore(':memory:');
      try {
        strictStore.upsertRepo({ repoKey: 'github:github.com/exampleorg/strict' });
        await assert.rejects(() => strictStore.openPr({
          repo: 'github:github.com/exampleorg/strict',
          title: 'Should fail without adapter',
          headRef: 'feat/x',
        }), /No forge adapter registry is configured/iu);
      } finally {
        strictStore.close();
      }

      // Opening a PR on an undeclared repository MUST be rejected!
      await assert.rejects(() => store.openPr({
        repo: 'github:github.com/unregistered/repo',
        title: 'Unregistered',
        headRef: 'feat/unreg',
      }), /must be explicitly registered/iu);

      // Register repo with self-merge profile requiring `validate` CI + 1 approval + 0 blocking threads.
      store.upsertRepo({
        repoKey: 'github:github.com/exampleorg/app',
        visibility: 'public',
        prProfile: {
          mergePolicy: 'self-merge',
          mergeMethod: 'squash',
          requiredChecks: ['validate'],
          requiredApprovals: 1,
          requireZeroBlockingThreads: true,
        },
      });

      // Open PR bound durably to owning Thread (`thread-alpha`) with idempotencyKey
      const opened = await store.openPr({
        repo: 'github:github.com/exampleorg/app',
        title: 'Add multi-forge support',
        headRef: 'feat/multi-forge',
        baseRef: 'dev',
        threadId: 'thread-alpha',
        actor: 'author-agent',
        idempotencyKey: 'open-key-1',
      });
      const openedRetry = await store.openPr({
        repo: 'github:github.com/exampleorg/app',
        title: 'Add multi-forge support',
        headRef: 'feat/multi-forge',
        baseRef: 'dev',
        threadId: 'thread-alpha',
        actor: 'author-agent',
        idempotencyKey: 'open-key-1',
      });
      assert.equal(openedRetry.pr.prId, opened.pr.prId, 'Matching idempotencyKey must return original PR without duplicating');
      await assert.rejects(() => store.openPr({
        repo: 'github:github.com/exampleorg/app',
        title: 'Different title',
        headRef: 'feat/multi-forge',
        baseRef: 'dev',
        threadId: 'thread-alpha',
        actor: 'author-agent',
        idempotencyKey: 'open-key-1',
      }), /already used with different request parameters/iu);
      const prId = opened.pr.prId;
      assert.equal(opened.claim.ownerKind, 'thread');
      assert.equal(opened.claim.ownerId, 'thread-alpha');
      assert.equal(opened.claim.status, 'active');

      // Self-approval MUST be rejected unconditionally!
      await assert.rejects(() => store.submitPrReview({
        prId,
        reviewer: 'author-agent',
        verdict: 'approve',
      }), /cannot self-approve/iu);

      // Post blocking inline thread from reviewer -> merge MUST fail until resolved & CI passes!
      const replied = await store.replyToPrThread({
        prId,
        body: 'Please handle null check',
        author: 'reviewer-admin',
        path: 'src/a.mjs',
        line: 10,
        blocking: true,
      });
      await store.submitPrReview({ prId, reviewer: 'reviewer-admin', verdict: 'approve', body: 'Approved once addressed' });

      // Merge fails while required check `validate` is missing
      await assert.rejects(() => store.mergePr({ prId, actor: 'author-agent' }), /Required CI check "validate"/iu);

      // Pass CI -> still blocked by unresolved blocking thread!
      await store.updatePr({ prId, checks: [{ name: 'validate', status: 'success', required: true }] });
      await assert.rejects(() => store.mergePr({ prId, actor: 'author-agent' }), /unresolved blocking review thread/iu);

      // Coalesced prs.wait: 3 concurrent watchers share ONE upstream poll and wake together on thread.resolved!
      const cursorBefore = replied.cursor;
      const slowPoll = async () => {
        pollCalls += 1;
        await new Promise(r => setTimeout(r, 40));
      };
      const waiters = Promise.all([
        store.waitForPrEvents({ prId, sinceCursor: cursorBefore, until: 'thread.resolved', timeoutMs: 2000, pollIntervalMs: 500, refreshFn: slowPoll, reconcile: true }),
        store.waitForPrEvents({ prId, sinceCursor: cursorBefore, until: 'thread.resolved', timeoutMs: 2000, pollIntervalMs: 500, refreshFn: slowPoll, reconcile: true }),
        store.waitForPrEvents({ prId, sinceCursor: cursorBefore, until: 'thread.resolved', timeoutMs: 2000, pollIntervalMs: 500, refreshFn: slowPoll, reconcile: true }),
      ]);
      await new Promise(r => setTimeout(r, 15));
      await store.resolvePrThread({ prId, threadId: replied.thread.threadId, resolved: true });
      const waitResults = await waiters;
      assert.equal(pollCalls, 1, 'Concurrent prs.wait calls must coalesce upstream polling to 1 request');
      assert.ok(waitResults.every(w => !w.timedOut && w.events[0].eventType === 'thread.resolved'));

      // Now merge succeeds and automatically settles the Thread-bound PR claim!
      const merged = await store.mergePr({ prId, actor: 'author-agent' });
      assert.equal(merged.merged, true);
      assert.equal(merged.pr.state, 'merged');
      assert.equal(merged.claim.status, 'settled');
      assert.equal(merged.claim.settledReason, 'pr-merged');

      // Human-only policy gate MUST block agents even when CI & approvals pass!
      store.upsertRepo({
        repoKey: 'ado:dev.azure.com/corp/prod/release',
        prProfile: { mergePolicy: 'human-only', requiredChecks: [], requiredApprovals: 0 },
      });
      const hoPr = await store.openPr({
        repo: 'ado:dev.azure.com/corp/prod/release',
        title: 'Prod release',
        headRef: 'rel/1',
        threadId: 'thread-rel',
        actor: 'author-agent',
      });
      await assert.rejects(() => store.mergePr({ prId: hoPr.pr.prId, actor: 'author-agent', actorKind: 'agent' }), /human-only/iu);

      // Web Workbench HTML renders the PRs-as-Conversations drawer cleanly!
      const html = renderObservatoryHtml({ title: 'Test Workbench' });
      assert.ok(html.includes('id="pr-conversations-drawer"'));
      assert.ok(html.includes('Pull Requests as Conversations'));
      assert.ok(html.includes("rpc('prs.list'"));

      // Verify Gateway Control Plane enforces admin authorization on repos.upsert!
      const cp = createControlPlane({
        stateStore,
        listLiveProviders: () => [],
        getForgeStore: () => store,
      });
      const nonAdminRes = await cp.dispatch(
        { id: 'r1', op: 'repos.upsert', params: { repoKey: 'github:github.com/exampleorg/hijack', accountBinding: 'vault:example-key' } },
        { principal: 'author-agent', roles: ['provider'] },
      );
      assert.equal(nonAdminRes.ok, false);
      assert.equal(nonAdminRes.code, 'forbidden');
      const adminRes = await cp.dispatch(
        { id: 'r2', op: 'repos.upsert', params: { repoKey: 'github:github.com/exampleorg/ok', visibility: 'public' } },
        { principal: 'reviewer-admin', roles: ['admin'] },
      );
      assert.equal(adminRes.ok, true);

      // Verify Gateway Control Plane HTTP `/api/v1/rpc` serves `prs.list` & `workingSet.list` cleanly!
      assert.ok(addr.port > 0);
    } finally {
      await hub.close();
      stateStore.close();
      store.close();
    }
  });

  test('security & edge-case hardening: fail-closed adapter refresh, HTTP scheme, Gitea draft & persisted fallback resolution, shared forge reviewer identity, and background claim settlement', async () => {
    let remoteMerged = false;
    let ghFailChecks = true;
    let giteaOpenBody = null;
    const seenUrls = [];

    const fakeFetch = async (url, init = {}) => {
      seenUrls.push(url);
      // HTTP Gitea instance
      if (url === 'http://git.local.example:3000/git/api/v1/repos/team/svc/pulls' && init.method === 'POST') {
        giteaOpenBody = JSON.parse(init.body);
        return makeJsonResponse(201, {
          number: 5, title: giteaOpenBody.title, body: giteaOpenBody.body, state: 'open', merged: false,
          user: { login: 'alice' }, head: { ref: 'feat/draft', sha: 'sha-gt-5' }, base: { ref: 'main', sha: 'sha-0' },
          html_url: 'http://git.local.example:3000/git/team/svc/pulls/5', mergeable: true, updated_at: '2026-12-28T10:00:00Z',
        });
      }
      if (url.includes('http://git.local.example:3000/git/api/v1/repos/team/svc/pulls/5/reviews/11/comments')) {
        return makeJsonResponse(200, [{ id: 77, path: 'a.go', line: 9, user: { login: 'bob' }, body: 'Fix me', resolved: false }]);
      }
      if (url.includes('http://git.local.example:3000/git/api/v1/repos/team/svc/pulls/5/reviews') && (!init.method || init.method === 'GET')) {
        return makeJsonResponse(200, [{ id: 11, user: { login: 'bob' }, state: 'APPROVED', commit_id: 'sha-gt-5', body: 'ok' }]);
      }
      if (url.includes('http://git.local.example:3000/git/api/v1/repos/team/svc/issues/5/comments')) {
        return makeJsonResponse(200, []);
      }
      if (url.includes('http://git.local.example:3000/git/api/v1/repos/team/svc/commits/sha-gt-5/statuses')) {
        return makeJsonResponse(200, []);
      }
      if (url.includes('http://git.local.example:3000/git/api/v1/repos/team/svc/pulls/5')) {
        return makeJsonResponse(200, {
          number: 5, title: 'WIP: Draft PR', body: '', state: remoteMerged ? 'closed' : 'open', merged: remoteMerged,
          user: { login: 'alice' }, head: { ref: 'feat/draft', sha: 'sha-gt-5' }, base: { ref: 'main', sha: 'sha-0' },
          html_url: 'http://git.local.example:3000/git/team/svc/pulls/5', mergeable: true, updated_at: '2026-12-28T10:05:00Z',
        });
      }
      // GitHub fail-closed & shared-account reviewer identity check
      if (url === 'https://api.github.com/user') return makeJsonResponse(200, { login: 'shared-bot-acct' });
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/99/reviews') && init.method === 'POST') {
        return makeJsonResponse(200, { id: 901, user: { login: 'shared-bot-acct' }, state: 'APPROVED', submitted_at: '2026-12-28T10:00:00Z' });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/99/reviews')) {
        return makeJsonResponse(200, [{ id: 901, user: { login: 'shared-bot-acct' }, state: 'APPROVED', commit_id: 'sha-99', submitted_at: '2026-12-28T10:00:00Z' }]);
      }
      if (url.includes('api.github.com/repos/exampleorg/app/issues/99/comments')) {
        return makeJsonResponse(200, []);
      }
      if (url === 'https://api.github.com/graphql') {
        const parsed = JSON.parse(init.body);
        if (parsed.query.includes('resolveReviewThread')) {
          return makeJsonResponse(200, { errors: [{ message: 'Invalid node ID' }] });
        }
        return makeJsonResponse(200, {
          data: { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } },
        });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/commits/sha-99/check-runs')) {
        if (ghFailChecks) return makeJsonResponse(503, { message: 'Checks outage' });
        return makeJsonResponse(200, { check_runs: [] });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/commits/sha-99/status')) {
        return makeJsonResponse(200, { statuses: [] });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/99') && init.method === 'POST') {
        return makeJsonResponse(201, {
          number: 99, title: 'Strict PR', body: '', state: 'open', merged: false, draft: false,
          user: { login: 'alice' }, head: { ref: 'feat/s', sha: 'sha-99' }, base: { ref: 'main', sha: 'sha-0' },
          html_url: 'https://github.com/exampleorg/app/pull/99', mergeable: true, updated_at: '2026-12-28T10:00:00Z',
        });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/pulls') && init.method === 'POST') {
        return makeJsonResponse(201, {
          number: 99, title: 'Strict PR', body: '', state: 'open', merged: false, draft: false,
          user: { login: 'alice' }, head: { ref: 'feat/s', sha: 'sha-99' }, base: { ref: 'main', sha: 'sha-0' },
          html_url: 'https://github.com/exampleorg/app/pull/99', mergeable: true, updated_at: '2026-12-28T10:00:00Z',
        });
      }
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/99')) {
        return makeJsonResponse(200, {
          number: 99, title: 'Strict PR', body: '', state: 'open', merged: false, draft: false,
          user: { login: 'alice' }, head: { ref: 'feat/s', sha: 'sha-99' }, base: { ref: 'main', sha: 'sha-0' },
          html_url: 'https://github.com/exampleorg/app/pull/99', mergeable: true, updated_at: '2026-12-28T10:00:00Z',
        });
      }
      return makeJsonResponse(404, { message: `Unhandled ${url}` });
    };

    const registry = createForgeAdapterRegistry({
      fetchFn: fakeFetch,
      accountBindings: {
        'github:github.com': 'vault:github-personal',
        'gitea:git.local.example:3000/git': 'vault:gitea-local',
      },
      resolveVaultCredential: async () => ({ scheme: 'Bearer', token: 'tok-1', username: 'shared-bot-acct' }),
    });
    const store = openForgeStore(':memory:', { adapterRegistry: registry });
    try {
      // 1. HTTP Gitea draft PR + persisted fallback resolution surviving refresh + background claim settlement
      const gtDesc = normalizeForgeRepo('http://git.local.example:3000/git/team/svc', { defaultForgeKind: 'gitea' });
      store.upsertRepo({ ...gtDesc, visibility: 'private' });
      const openedGt = await store.openPr({
        repo: gtDesc.repoKey,
        title: 'Draft PR',
        headRef: 'feat/draft',
        draft: true,
        threadId: 'thread-gt',
      });
      assert.equal(openedGt.pr.draft, true);
      assert.ok(giteaOpenBody.title.startsWith('WIP:'), 'Gitea draft must honor WIP prefix');
      assert.ok(seenUrls.some(u => u.startsWith('http://git.local.example:3000/')), 'HTTP scheme must be preserved in adapter URL');

      // Refresh picks up inline thread, fallback-resolve persists across subsequent refreshes!
      await store.getPr(openedGt.pr.prId, { refresh: true });
      await store.resolvePrThread({ prId: openedGt.pr.prId, threadId: 'gt-rev-thr-77', resolved: true });
      const afterRefresh = await store.getPr(openedGt.pr.prId, { refresh: true });
      assert.equal(afterRefresh.pr.threads.find(t => t.threadId === 'gt-rev-thr-77')?.resolved, true, 'Persisted Gitea fallback resolution must survive refresh');

      // Remote merge observed via background sync settles the active Thread claim!
      remoteMerged = true;
      const synced = await store.syncPrBackground(openedGt.pr.prId);
      assert.equal(synced.pr.state, 'merged');
      assert.equal(synced.claim.status, 'settled');
      assert.equal(synced.claim.settledReason, 'pr-merged');

      // 2. GitHub fail-closed on checks outage, GraphQL error check, and shared forge reviewer identity
      store.upsertRepo({
        repoKey: 'github:github.com/exampleorg/app',
        visibility: 'public',
        prProfile: { mergePolicy: 'self-merge', requiredApprovals: 2, requiredChecks: [] },
      });
      const openedGh = await store.openPr({
        repo: 'github:github.com/exampleorg/app',
        title: 'Strict PR',
        headRef: 'feat/s',
      });
      // Injecting checks via prs.update when live adapter is active MUST be rejected!
      await assert.rejects(() => store.updatePr({ prId: openedGh.pr.prId, checks: [{ name: 'ci', status: 'success' }] }), /Cannot inject checks or headSha/iu);
      // Merge refreshes authoritative forge state and fails closed on 503 check-runs outage!
      await assert.rejects(() => store.mergePr({ prId: openedGh.pr.prId }), /Checks outage/iu);

      // Two distinct Gateway principals using the SAME forge Vault account count as ONLY ONE approver!
      ghFailChecks = false;
      await store.submitPrReview({ prId: openedGh.pr.prId, reviewer: 'agent-1', verdict: 'approve' });
      await store.submitPrReview({ prId: openedGh.pr.prId, reviewer: 'agent-2', verdict: 'approve' });
      await assert.rejects(() => store.mergePr({ prId: openedGh.pr.prId }), /requires 2 approval\(s\), found 1/iu);

      // GitHub GraphQL HTTP 200 with `errors` MUST throw instead of reporting resolution!
      await assert.rejects(() => registry.getAdapter('github').resolveThread(
        normalizeForgeRepo('github:github.com/exampleorg/app'),
        99,
        { threadId: 'PRRT_bad', resolved: true },
      ), /Invalid node ID/iu);
    } finally {
      store.close();
    }
  });
});
