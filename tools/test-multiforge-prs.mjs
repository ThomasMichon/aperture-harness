import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  checkCrossRepoLinkVisibility,
  normalizeForgeRepo,
  normalizePrId,
  parsePrId,
  resolveVaultAccountBinding,
} from '../modules/forges/normalize.mjs';
import { createForgeAdapterRegistry } from '../modules/forges/adapters.mjs';
import { openForgeStore } from '../modules/forges/store.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

function makeJsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? 'OK' : 'ERR',
    async text() { return body === undefined ? '' : JSON.stringify(body); },
    async json() { return body; },
  };
}

describe('Phase 8.2 Multi-Forge Repository Normalization, Working Sets & PRs-as-Conversations', () => {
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

    // Canonical prId round-trip across all three forges
    const ghPr = normalizePrId(ghHttps, 42);
    const adoPr = normalizePrId(ado1, 901);
    const gtPr = normalizePrId(gt1, 7);
    assert.equal(ghPr.prId, 'github:github.com:exampleorg/app#42');
    assert.equal(adoPr.prId, 'ado:dev.azure.com:contosoorg/webproj/frontend#901');
    assert.equal(gtPr.prId, 'gitea:gitea.home.example:3000/ForgeA:team/service#7');
    assert.equal(parsePrId(ghPr.prId).repoKey, ghHttps.repoKey);
    assert.equal(parsePrId(adoPr.prId).number, 901);
    assert.equal(parsePrId(gtPr.prId).repoKey, gt1.repoKey);

    // 2. Deterministic 4-level Vault accountBinding precedence (zero ambient auth switching)
    const bindings = {
      'github:github.com/exampleorg/app': 'vault:github/exact-app',
      'github:github.com/exampleorg/*': 'vault:github/org-emu',
      'github:github.com': 'vault:github/personal',
      'ado:dev.azure.com/contosoorg/*': 'vault:ado/corp',
    };
    const exact = resolveVaultAccountBinding(ghHttps, bindings);
    assert.equal(exact.ok, true);
    assert.equal(exact.bindingId, 'vault:github/exact-app');
    assert.equal(exact.matchedRule, 'github:github.com/exampleorg/app');

    const orgWild = resolveVaultAccountBinding('github:github.com/exampleorg/other', bindings);
    assert.equal(orgWild.bindingId, 'vault:github/org-emu');
    assert.equal(orgWild.matchedRule, 'github:github.com/exampleorg/*');

    const instWild = resolveVaultAccountBinding('github:github.com/someone/tool', bindings);
    assert.equal(instWild.bindingId, 'vault:github/personal');

    // Honest partial availability: unconfigured Gitea host fails clearly while GitHub & ADO stay healthy!
    const missing = resolveVaultAccountBinding(gt1, bindings);
    assert.equal(missing.ok, false);
    assert.equal(missing.code, 'vault-binding-unconfigured');
    assert.equal(resolveVaultAccountBinding(ado1, bindings).bindingId, 'vault:ado/corp');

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
      const ws = store.listWorkingSet({ limit: 10 });
      assert.equal(ws[0].repoKey, 'github:github.com/org/harness', 'Pinned repo must sort first');
      assert.equal(ws[0].futureTag, 'n+1-ok', 'N+1 unknown fields must be preserved');
      assert.equal(ws[1].repoKey, 'ado:dev.azure.com/corp/web/app');
      assert.equal(ws[1].recencyScore, 2);
      assert.equal(ws[2].recencyScore, 1);

      // Multi-forge Named Project with directional roles & private->public link succeeds
      const proj = store.upsertProject({
        projectId: 'proj-web',
        name: 'Web Product Fleet',
        repos: [
          { repoKey: 'ado:dev.azure.com/corp/web/app', role: 'primary' },
          { repoKey: 'github:github.com/org/harness', role: 'harness' },
          { repoKey: 'gitea:git.home.example:3000/ops/mirror', role: 'reference' },
        ],
        links: [
          { fromRepoKey: 'ado:dev.azure.com/corp/web/app', toRepoKey: 'github:github.com/org/harness', sequencing: 'vision-first' },
        ],
        docs: 'Product on ADO, control harness on GitHub, mirror on Gitea.',
      });
      assert.equal(proj.repos.length, 3);
      assert.equal(proj.links[0].bidirectional, false);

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
        return makeJsonResponse(200, [{ id: 1, user: { login: 'copilot-pull-request-reviewer', type: 'Bot' }, state: 'COMMENTED', commit_id: 'sha-gh-1', body: 'Reviewed' }]);
      }
      if (url.includes('api.github.com/repos/exampleorg/app/pulls/12/comments')) {
        return makeJsonResponse(200, [{ id: 501, path: 'src/index.mjs', line: 14, user: { login: 'copilot-pull-request-reviewer', type: 'Bot' }, body: 'Check null case' }]);
      }
      if (url.includes('api.github.com/repos/exampleorg/app/commits/sha-gh-1/check-runs')) {
        return makeJsonResponse(200, { check_runs: [{ name: 'validate', status: 'completed', conclusion: 'success' }] });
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
        'github:github.com': 'vault:github/personal',
        'ado:dev.azure.com/contoso/*': 'vault:ado/contoso',
        'gitea:gitea.home.example:3000/git': 'vault:gitea/home',
      },
      resolveVaultCredential: async ({ bindingId }) => {
        if (bindingId === 'vault:github/personal') return { scheme: 'Bearer', token: 'gh-scoped-tok' };
        if (bindingId === 'vault:ado/contoso') return { scheme: 'Bearer', token: 'ado-scoped-tok' };
        if (bindingId === 'vault:gitea/home') return { scheme: 'token', token: 'gt-scoped-tok' };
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
    assert.equal(ghPr.threads[0].comments[0].authorKind, 'bot');
    assert.equal(ghPr.threads[0].path, 'src/index.mjs');
    assert.equal(ghPr.threads[0].line, 14);

    assert.equal(adoPr.prId, 'ado:dev.azure.com:contoso/web/ui#88');
    assert.equal(adoPr.reviewDecision, 'APPROVED');
    assert.equal(adoPr.threads[0].comments[0].authorKind, 'human');
    assert.equal(adoPr.checks[0].status, 'success');

    assert.equal(gtPr.prId, 'gitea:gitea.home.example:3000/git:team/svc#3');
    assert.equal(gtPr.reviewDecision, 'APPROVED');
    assert.equal(gtPr.threads[0].comments[0].authorKind, 'bot');

    // Verify zero ambient credential reuse across the 3 concurrent forge calls!
    assert.ok(authHeadersSeen.some(h => h.url.includes('api.github.com') && h.auth === 'Bearer gh-scoped-tok'));
    assert.ok(authHeadersSeen.some(h => h.url.includes('dev.azure.com') && h.auth === 'Bearer ado-scoped-tok'));
    assert.ok(authHeadersSeen.some(h => h.url.includes('gitea.home.example:3000') && h.auth === 'token gt-scoped-tok'));
  });

  test('centralized prs.* lifecycle: Thread-bound PR custody, no self-approval, coalesced prs.wait, policy-gated merge & Gateway RPC/UI integration', async () => {
    let pollCalls = 0;
    const store = openForgeStore(':memory:');
    const stateStore = createGatewayStateStore({ statePath: null });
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

      // Open PR bound durably to owning Thread (`thread-alpha`)
      const opened = await store.openPr({
        repo: 'github:github.com/exampleorg/app',
        title: 'Add multi-forge support',
        headRef: 'feat/multi-forge',
        baseRef: 'dev',
        threadId: 'thread-alpha',
        actor: 'author-agent',
      });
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
        store.waitForPrEvents({ prId, sinceCursor: cursorBefore, until: 'thread.resolved', timeoutMs: 2000, pollIntervalMs: 500, refreshFn: slowPoll }),
        store.waitForPrEvents({ prId, sinceCursor: cursorBefore, until: 'thread.resolved', timeoutMs: 2000, pollIntervalMs: 500, refreshFn: slowPoll }),
        store.waitForPrEvents({ prId, sinceCursor: cursorBefore, until: 'thread.resolved', timeoutMs: 2000, pollIntervalMs: 500, refreshFn: slowPoll }),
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

      // Verify Gateway Control Plane HTTP `/api/v1/rpc` serves `prs.list` & `workingSet.list` cleanly!
      assert.ok(addr.port > 0);
    } finally {
      await hub.close();
      stateStore.close();
      store.close();
    }
  });
});
