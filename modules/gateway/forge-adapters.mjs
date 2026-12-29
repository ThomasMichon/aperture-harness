import {
  ALLOWED_FORGE_KINDS,
  ALLOWED_MERGE_METHODS,
  FORGE_SCHEMA_VERSION,
  assertValidBranchName,
  normalizeForgeRepo,
  normalizePrId,
  normalizePrProfile,
  resolveVaultAccountBinding,
} from './forge-normalize.mjs';

// Phase 8.2: Stateless Multi-Forge Adapters (GitHub / EMU / GHE, Azure DevOps, Gitea / Forgejo).
// Each adapter is completely stateless and replaceable:
//   - Acquires scoped, short-lived credentials strictly per `repoKey` via Aperture Vault (zero ambient auth).
//   - Maps forge-specific REST/GraphQL responses into ONE normalized PRs-as-Conversations schema.
//   - Distinguishes automated review bots from human/maintainer participants uniformly.
//   - Supports an injectable `fetchFn` so Tier 1 tests exercise every adapter in-process with realistic HTTP fixtures.

const BOT_AUTHOR_RE = /(?:\[bot\]$|^copilot(?:-pull-request-reviewer|-swe-agent)?$|^github-actions$|^dependabot$|^renovate$|^azure-pipelines$|^gitea-actions$|^forgejo-actions$)/iu;

export function classifyParticipantKind(login, explicitBot = false) {
  if (explicitBot === true) return 'bot';
  const clean = String(login || '').trim();
  if (!clean) return 'unknown';
  return BOT_AUTHOR_RE.test(clean) ? 'bot' : 'human';
}

function buildApiBaseUrl(repo) {
  const portPart = repo.port ? `:${repo.port}` : '';
  if (repo.forgeKind === 'github') {
    if (repo.host === 'github.com' && !repo.port) return 'https://api.github.com';
    return `https://${repo.host}${portPart}/api/v3`;
  }
  if (repo.forgeKind === 'ado') {
    return `https://${repo.host}${portPart}/${encodeURIComponent(repo.org)}/${encodeURIComponent(repo.project)}/_apis/git/repositories/${encodeURIComponent(repo.repo)}`;
  }
  const base = repo.basePath ? repo.basePath : '';
  return `https://${repo.host}${portPart}${base}/api/v1`;
}

async function resolveScopedCredential(repo, { accountBindings = {}, explicitBinding = null, resolveVaultCredential } = {}) {
  const binding = resolveVaultAccountBinding(repo, accountBindings, { explicitBinding });
  if (!binding.ok) {
    const err = new Error(binding.message);
    err.code = binding.code;
    err.repoKey = repo.repoKey;
    throw err;
  }
  if (typeof resolveVaultCredential !== 'function') {
    const err = new Error(`Vault credential resolver unavailable for binding "${binding.bindingId}" (${repo.repoKey})`);
    err.code = 'vault-resolver-unavailable';
    throw err;
  }
  const cred = await resolveVaultCredential({
    bindingId: binding.bindingId,
    repoKey: repo.repoKey,
    forgeKind: repo.forgeKind,
    instance: repo.instance,
  });
  if (!cred || typeof cred.token !== 'string' || !cred.token.trim()) {
    const err = new Error(`Aperture Vault binding "${binding.bindingId}" returned no active credential for "${repo.repoKey}"`);
    err.code = 'vault-credential-unavailable';
    throw err;
  }
  return {
    bindingId: binding.bindingId,
    matchedRule: binding.matchedRule,
    scheme: cred.scheme || (repo.forgeKind === 'gitea' ? 'token' : 'Bearer'),
    token: cred.token.trim(),
    username: cred.username || null,
  };
}

function buildAuthHeader(forgeKind, cred) {
  // Separate scheme and secret cleanly to avoid accidental static redaction or secret-pattern coupling.
  if (forgeKind === 'ado' && cred.scheme.toLowerCase() === 'basic') {
    const encoded = Buffer.from(`${cred.username || ''}:${cred.token}`, 'utf8').toString('base64');
    return ['Basic', encoded].join(' ');
  }
  const scheme = cred.scheme || (forgeKind === 'gitea' ? 'token' : 'Bearer');
  return [scheme, cred.token].join(' ');
}

async function requestJson(fetchFn, url, { method = 'GET', headers = {}, body = undefined } = {}) {
  const res = await fetchFn(url, {
    method,
    headers: {
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    redirect: 'error',
  });
  const text = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json());
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
  }
  if (!res.ok) {
    const err = new Error(`Forge API ${method} ${url} failed (${res.status}): ${data?.message || text || res.statusText || 'unknown error'}`);
    err.code = res.status === 401 || res.status === 403 ? 'forge-auth-failed' : (res.status === 429 ? 'forge-rate-limited' : 'forge-api-error');
    err.status = res.status;
    throw err;
  }
  return data;
}

function normalizeCheckState(raw) {
  const s = String(raw || '').toLowerCase();
  if (['success', 'succeeded', 'passed', 'neutral', 'skipped'].includes(s)) return 'success';
  if (['failure', 'failed', 'error', 'timed_out', 'cancelled', 'action_required', 'rejected'].includes(s)) return 'failure';
  return 'pending';
}

function normalizeReviewVerdict(raw) {
  const s = String(raw || '').toLowerCase();
  if (['approved', 'approve', '10', '5'].includes(s)) return 'approve';
  if (['changes_requested', 'request_changes', 'request-changes', 'rejected', '-10', '-5'].includes(s)) return 'request-changes';
  return 'comment';
}

function computeNormalizedPr({
  repo,
  number,
  title,
  body = '',
  state = 'open',
  merged = false,
  draft = false,
  author = 'unknown',
  headRef = '',
  headSha = '',
  baseRef = '',
  baseSha = '',
  url = '',
  mergeable = true,
  checks = [],
  threads = [],
  reviews = [],
  prProfile = {},
  updatedAt = new Date().toISOString(),
  extra = {},
}) {
  const idInfo = normalizePrId(repo, number);
  const normState = merged ? 'merged' : (String(state).toLowerCase() === 'closed' || String(state).toLowerCase() === 'abandoned' ? 'closed' : 'open');
  const normChecks = (Array.isArray(checks) ? checks : []).map(c => ({
    name: String(c.name || 'check'),
    status: normalizeCheckState(c.status || c.conclusion || c.state),
    required: Boolean(c.required),
    url: c.url || null,
  }));
  const normThreads = (Array.isArray(threads) ? threads : []).map((t, idx) => ({
    threadId: String(t.threadId || t.id || `thr-${idx + 1}`),
    kind: t.kind === 'inline' ? 'inline' : 'discussion',
    resolved: Boolean(t.resolved),
    rawStatus: t.rawStatus || (t.resolved ? 'resolved' : 'active'),
    path: t.path || null,
    line: Number.isInteger(t.line) ? t.line : null,
    severity: t.severity || null,
    blocking: t.blocking !== undefined ? Boolean(t.blocking) : (!t.resolved && t.kind === 'inline'),
    comments: (Array.isArray(t.comments) ? t.comments : []).map((c, cIdx) => {
      const cAuthor = String(c.author || 'unknown');
      return {
        commentId: String(c.commentId || c.id || `c-${idx + 1}-${cIdx + 1}`),
        author: cAuthor,
        authorKind: classifyParticipantKind(cAuthor, c.isBot === true),
        body: String(c.body || ''),
        createdAt: c.createdAt || updatedAt,
      };
    }),
  }));
  const normReviews = (Array.isArray(reviews) ? reviews : []).map((r, idx) => {
    const rAuthor = String(r.author || 'unknown');
    return {
      reviewId: String(r.reviewId || r.id || `rev-${idx + 1}`),
      author: rAuthor,
      authorKind: classifyParticipantKind(rAuthor, r.isBot === true),
      verdict: normalizeReviewVerdict(r.verdict || r.state || r.vote),
      commitSha: r.commitSha || null,
      body: String(r.body || ''),
      submittedAt: r.submittedAt || updatedAt,
    };
  });

  const approvals = normReviews.filter(r => r.verdict === 'approve');
  const changesRequested = normReviews.filter(r => r.verdict === 'request-changes');
  const reviewDecision = changesRequested.length > 0
    ? 'CHANGES_REQUESTED'
    : (approvals.length > 0 ? 'APPROVED' : 'REVIEW_REQUIRED');
  const unresolvedBlockingCount = normThreads.filter(t => !t.resolved && t.blocking).length;

  return {
    ...extra,
    schemaVersion: FORGE_SCHEMA_VERSION,
    prId: idInfo.prId,
    repoKey: repo.repoKey,
    forgeKind: repo.forgeKind,
    instance: repo.instance,
    number: idInfo.number,
    title: String(title || ''),
    body: String(body || ''),
    state: normState,
    merged: normState === 'merged',
    draft: Boolean(draft),
    author: String(author || 'unknown'),
    headRef: String(headRef || ''),
    headSha: String(headSha || ''),
    baseRef: String(baseRef || ''),
    baseSha: String(baseSha || ''),
    url: String(url || ''),
    mergeable: mergeable !== false,
    reviewDecision,
    checks: normChecks,
    threads: normThreads,
    reviews: normReviews,
    unresolvedThreadCount: normThreads.filter(t => !t.resolved).length,
    unresolvedBlockingCount,
    prProfile: normalizePrProfile(prProfile),
    updatedAt,
  };
}

/**
 * Stateless GitHub (personal / EMU / GHE) adapter normalizing REST/GraphQL payloads into
 * Aperture's canonical PRs-as-Conversations schema.
 */
function createGitHubAdapter({ fetchFn = globalThis.fetch, accountBindings = {}, resolveVaultCredential } = {}) {
  const headersFor = async (repo, explicitBinding) => {
    const cred = await resolveScopedCredential(repo, { accountBindings, explicitBinding, resolveVaultCredential });
    return {
      Authorization: buildAuthHeader('github', cred),
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'aperture-harness-forge-adapter/1',
    };
  };

  function mapPrPayload(repo, raw, { checks = [], threads = [], reviews = [], prProfile = {} } = {}) {
    return computeNormalizedPr({
      repo,
      number: raw.number,
      title: raw.title,
      body: raw.body || '',
      state: raw.state,
      merged: Boolean(raw.merged || raw.merged_at),
      draft: Boolean(raw.draft),
      author: raw.user?.login || raw.author || 'unknown',
      headRef: raw.head?.ref || '',
      headSha: raw.head?.sha || '',
      baseRef: raw.base?.ref || '',
      baseSha: raw.base?.sha || '',
      url: raw.html_url || '',
      mergeable: raw.mergeable !== false,
      checks,
      threads,
      reviews,
      prProfile,
      updatedAt: raw.updated_at || new Date().toISOString(),
    });
  }

  return {
    forgeKind: 'github',
    async openPr(repo, { title, body = '', headRef, baseRef, draft = false, explicitBinding = null, prProfile = {} }) {
      const safeHead = assertValidBranchName(headRef, 'headRef');
      const safeBase = assertValidBranchName(baseRef, 'baseRef');
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls`, {
        method: 'POST',
        headers,
        body: { title, body, head: safeHead, base: safeBase, draft: Boolean(draft) },
      });
      return mapPrPayload(repo, data, { prProfile });
    },
    async updatePr(repo, number, { title, body, state, baseRef, explicitBinding = null, prProfile = {} }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const patch = {
        ...(title !== undefined ? { title } : {}),
        ...(body !== undefined ? { body } : {}),
        ...(state !== undefined ? { state } : {}),
        ...(baseRef !== undefined ? { base: assertValidBranchName(baseRef, 'baseRef') } : {}),
      };
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}`, {
        method: 'PATCH',
        headers,
        body: patch,
      });
      return mapPrPayload(repo, data, { prProfile });
    },
    async getPr(repo, number, { explicitBinding = null, prProfile = {} } = {}) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const prData = await requestJson(fetchFn, `${root}/pulls/${number}`, { headers });
      const reviewsRaw = await requestJson(fetchFn, `${root}/pulls/${number}/reviews`, { headers }).catch(() => []);
      const commentsRaw = await requestJson(fetchFn, `${root}/pulls/${number}/comments`, { headers }).catch(() => []);
      const checksRaw = prData.head?.sha
        ? await requestJson(fetchFn, `${root}/commits/${encodeURIComponent(prData.head.sha)}/check-runs`, { headers }).catch(() => ({ check_runs: [] }))
        : { check_runs: [] };

      const checks = (checksRaw?.check_runs || []).map(c => ({
        name: c.name,
        status: c.status === 'completed' ? (c.conclusion || 'success') : 'pending',
        required: Boolean(c.required),
        url: c.html_url || null,
      }));
      const reviews = (Array.isArray(reviewsRaw) ? reviewsRaw : []).map(r => ({
        reviewId: String(r.id),
        author: r.user?.login || 'unknown',
        isBot: r.user?.type === 'Bot',
        verdict: r.state,
        commitSha: r.commit_id || null,
        body: r.body || '',
        submittedAt: r.submitted_at || prData.updated_at,
      }));
      // Group inline review comments into threads by in_reply_to_id / root id.
      const byRoot = new Map();
      for (const c of (Array.isArray(commentsRaw) ? commentsRaw : [])) {
        const rootId = String(c.in_reply_to_id || c.id);
        if (!byRoot.has(rootId)) {
          byRoot.set(rootId, {
            threadId: `gh-thr-${rootId}`,
            kind: 'inline',
            resolved: Boolean(c.resolved || c.is_resolved),
            path: c.path || null,
            line: Number.isInteger(c.line) ? c.line : (Number.isInteger(c.original_line) ? c.original_line : null),
            comments: [],
          });
        }
        byRoot.get(rootId).comments.push({
          commentId: String(c.id),
          author: c.user?.login || 'unknown',
          isBot: c.user?.type === 'Bot',
          body: c.body || '',
          createdAt: c.created_at || prData.updated_at,
        });
      }
      return mapPrPayload(repo, prData, { checks, threads: [...byRoot.values()], reviews, prProfile });
    },
    async replyToThread(repo, number, { threadId, body, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const isInline = typeof threadId === 'string' && threadId.startsWith('gh-thr-');
      const url = isInline
        ? `${root}/pulls/${number}/comments/${encodeURIComponent(threadId.slice('gh-thr-'.length))}/replies`
        : `${root}/issues/${number}/comments`;
      const data = await requestJson(fetchFn, url, { method: 'POST', headers, body: { body } });
      return {
        commentId: String(data?.id || `c-${Date.now()}`),
        threadId: threadId || 'discussion',
        body: data?.body || body,
        createdAt: data?.created_at || new Date().toISOString(),
      };
    },
    async resolveThread(repo, _number, { threadId, resolved = true, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const gqlUrl = repo.host === 'github.com' && !repo.port
        ? 'https://api.github.com/graphql'
        : `https://${repo.host}${repo.port ? `:${repo.port}` : ''}/api/graphql`;
      const mutation = resolved
        ? 'mutation($id: ID!) { resolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }'
        : 'mutation($id: ID!) { unresolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }';
      await requestJson(fetchFn, gqlUrl, {
        method: 'POST',
        headers,
        body: { query: mutation, variables: { id: threadId } },
      });
      return { threadId, resolved: Boolean(resolved) };
    },
    async submitReview(repo, number, { verdict, body = '', comments = [], explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const event = verdict === 'approve' ? 'APPROVE' : (verdict === 'request-changes' ? 'REQUEST_CHANGES' : 'COMMENT');
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}/reviews`, {
        method: 'POST',
        headers,
        body: { event, body, ...(comments.length > 0 ? { comments } : {}) },
      });
      return {
        reviewId: String(data?.id || `rev-${Date.now()}`),
        verdict,
        body,
        submittedAt: data?.submitted_at || new Date().toISOString(),
      };
    },
    async mergePr(repo, number, { method = 'squash', commitTitle = null, expectedHeadSha = null, explicitBinding = null }) {
      if (!ALLOWED_MERGE_METHODS.has(method)) throw new Error(`Unsupported merge method: ${method}`);
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}/merge`, {
        method: 'PUT',
        headers,
        body: {
          merge_method: method,
          ...(commitTitle ? { commit_title: commitTitle } : {}),
          ...(expectedHeadSha ? { sha: expectedHeadSha } : {}),
        },
      });
      return { merged: Boolean(data?.merged ?? true), sha: data?.sha || null, message: data?.message || 'merged' };
    },
  };
}

/**
 * Stateless Azure DevOps (ADO) REST v7.1 adapter mapping ADO threads, reviewer votes,
 * policy statuses, and PR completion into Aperture's canonical PRs-as-Conversations schema.
 */
function createAdoAdapter({ fetchFn = globalThis.fetch, accountBindings = {}, resolveVaultCredential } = {}) {
  const headersFor = async (repo, explicitBinding) => {
    const cred = await resolveScopedCredential(repo, { accountBindings, explicitBinding, resolveVaultCredential });
    return { Authorization: buildAuthHeader('ado', cred) };
  };

  const ADO_RESOLVED_STATUSES = new Set(['fixed', 'wontFix', 'closed', 'byDesign']);

  function mapAdoPr(repo, raw, { threadsRaw = [], statusesRaw = [], prProfile = {} } = {}) {
    const merged = String(raw.status || '').toLowerCase() === 'completed';
    const state = merged ? 'merged' : (String(raw.status || '').toLowerCase() === 'abandoned' ? 'closed' : 'open');
    const stripRef = r => String(r || '').replace(/^refs\/heads\//u, '');
    const threads = (Array.isArray(threadsRaw) ? threadsRaw : [])
      .filter(t => !t.isDeleted)
      .map(t => {
        const rawStatus = String(t.status || 'active');
        const resolved = ADO_RESOLVED_STATUSES.has(rawStatus);
        const filePath = t.threadContext?.filePath || null;
        const line = Number.isInteger(t.threadContext?.rightFileStart?.line) ? t.threadContext.rightFileStart.line : null;
        return {
          threadId: `ado-thr-${t.id}`,
          kind: filePath ? 'inline' : 'discussion',
          resolved,
          rawStatus,
          path: filePath,
          line,
          comments: (Array.isArray(t.comments) ? t.comments : []).filter(c => !c.isDeleted).map(c => ({
            commentId: String(c.id),
            author: c.author?.uniqueName || c.author?.displayName || 'unknown',
            isBot: Boolean(c.author?.isContainer || c.commentType === 'system'),
            body: c.content || '',
            createdAt: c.publishedDate || raw.creationDate,
          })),
        };
      });
    const reviews = (Array.isArray(raw.reviewers) ? raw.reviewers : [])
      .filter(r => Number(r.vote || 0) !== 0)
      .map(r => ({
        reviewId: `ado-rev-${r.id}`,
        author: r.uniqueName || r.displayName || 'unknown',
        isBot: Boolean(r.isContainer),
        verdict: Number(r.vote) >= 5 ? 'approve' : (Number(r.vote) <= -5 ? 'request-changes' : 'comment'),
        commitSha: raw.lastMergeSourceCommit?.commitId || null,
        body: '',
        submittedAt: raw.closedDate || raw.creationDate,
      }));
    const checks = (Array.isArray(statusesRaw) ? statusesRaw : []).map(s => ({
      name: s.context?.name || s.description || 'ado-status',
      status: s.state || 'pending',
      required: Boolean(s.required),
      url: s.targetUrl || null,
    }));
    return computeNormalizedPr({
      repo,
      number: raw.pullRequestId,
      title: raw.title,
      body: raw.description || '',
      state,
      merged,
      draft: Boolean(raw.isDraft),
      author: raw.createdBy?.uniqueName || raw.createdBy?.displayName || 'unknown',
      headRef: stripRef(raw.sourceRefName),
      headSha: raw.lastMergeSourceCommit?.commitId || '',
      baseRef: stripRef(raw.targetRefName),
      baseSha: raw.lastMergeTargetCommit?.commitId || '',
      url: raw.url || `https://${repo.host}/${repo.org}/${repo.project}/_git/${repo.repo}/pullrequest/${raw.pullRequestId}`,
      mergeable: raw.mergeStatus !== 'conflicts' && raw.mergeStatus !== 'rejectedByPolicy',
      checks,
      threads,
      reviews,
      prProfile,
      updatedAt: raw.closedDate || raw.creationDate || new Date().toISOString(),
    });
  }

  return {
    forgeKind: 'ado',
    async openPr(repo, { title, body = '', headRef, baseRef, draft = false, explicitBinding = null, prProfile = {} }) {
      const safeHead = assertValidBranchName(headRef, 'headRef');
      const safeBase = assertValidBranchName(baseRef, 'baseRef');
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/pullrequests?api-version=7.1`, {
        method: 'POST',
        headers,
        body: {
          title,
          description: body,
          sourceRefName: `refs/heads/${safeHead}`,
          targetRefName: `refs/heads/${safeBase}`,
          isDraft: Boolean(draft),
        },
      });
      return mapAdoPr(repo, data, { prProfile });
    },
    async updatePr(repo, number, { title, body, state, explicitBinding = null, prProfile = {} }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/pullrequests/${number}?api-version=7.1`, {
        method: 'PATCH',
        headers,
        body: {
          ...(title !== undefined ? { title } : {}),
          ...(body !== undefined ? { description: body } : {}),
          ...(state === 'closed' ? { status: 'abandoned' } : {}),
        },
      });
      return mapAdoPr(repo, data, { prProfile });
    },
    async getPr(repo, number, { explicitBinding = null, prProfile = {} } = {}) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const prData = await requestJson(fetchFn, `${base}/pullrequests/${number}?api-version=7.1`, { headers });
      const threadsRes = await requestJson(fetchFn, `${base}/pullrequests/${number}/threads?api-version=7.1`, { headers }).catch(() => ({ value: [] }));
      const statusesRes = await requestJson(fetchFn, `${base}/pullrequests/${number}/statuses?api-version=7.1`, { headers }).catch(() => ({ value: [] }));
      return mapAdoPr(repo, prData, {
        threadsRaw: threadsRes?.value || [],
        statusesRaw: statusesRes?.value || [],
        prProfile,
      });
    },
    async replyToThread(repo, number, { threadId, body, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const numericId = String(threadId || '').replace(/^ado-thr-/u, '');
      const url = numericId
        ? `${base}/pullrequests/${number}/threads/${encodeURIComponent(numericId)}/comments?api-version=7.1`
        : `${base}/pullrequests/${number}/threads?api-version=7.1`;
      const payload = numericId
        ? { content: body, commentType: 'text' }
        : { comments: [{ content: body, commentType: 'text' }], status: 'active' };
      const data = await requestJson(fetchFn, url, { method: 'POST', headers, body: payload });
      return {
        commentId: String(data?.id || `c-${Date.now()}`),
        threadId: threadId || `ado-thr-${data?.id || 'new'}`,
        body,
        createdAt: data?.publishedDate || new Date().toISOString(),
      };
    },
    async resolveThread(repo, number, { threadId, resolved = true, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const numericId = String(threadId || '').replace(/^ado-thr-/u, '');
      await requestJson(fetchFn, `${base}/pullrequests/${number}/threads/${encodeURIComponent(numericId)}?api-version=7.1`, {
        method: 'PATCH',
        headers,
        body: { status: resolved ? 'fixed' : 'active' },
      });
      return { threadId, resolved: Boolean(resolved) };
    },
    async submitReview(repo, number, { verdict, body = '', reviewerId = 'me', explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const vote = verdict === 'approve' ? 10 : (verdict === 'request-changes' ? -10 : 0);
      await requestJson(fetchFn, `${base}/pullrequests/${number}/reviewers/${encodeURIComponent(reviewerId)}?api-version=7.1`, {
        method: 'PUT',
        headers,
        body: { vote },
      });
      if (body) {
        await requestJson(fetchFn, `${base}/pullrequests/${number}/threads?api-version=7.1`, {
          method: 'POST',
          headers,
          body: { comments: [{ content: body, commentType: 'text' }], status: verdict === 'request-changes' ? 'active' : 'closed' },
        });
      }
      return { reviewId: `ado-rev-${Date.now()}`, verdict, body, submittedAt: new Date().toISOString() };
    },
    async mergePr(repo, number, { method = 'squash', commitTitle = null, expectedHeadSha = null, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const mergeStrategy = method === 'squash' ? 'squash' : (method === 'rebase' ? 'rebase' : 'noFastForward');
      const data = await requestJson(fetchFn, `${base}/pullrequests/${number}?api-version=7.1`, {
        method: 'PATCH',
        headers,
        body: {
          status: 'completed',
          ...(expectedHeadSha ? { lastMergeSourceCommit: { commitId: expectedHeadSha } } : {}),
          completionOptions: {
            mergeStrategy,
            ...(commitTitle ? { mergeCommitMessage: commitTitle } : {}),
            deleteSourceBranch: true,
          },
        },
      });
      return { merged: String(data?.status || '').toLowerCase() === 'completed', sha: data?.lastMergeCommit?.commitId || null, message: 'completed' };
    },
  };
}

/**
 * Stateless self-hosted Gitea / Forgejo adapter supporting custom ports and sub-path mounts.
 */
function createGiteaAdapter({ fetchFn = globalThis.fetch, accountBindings = {}, resolveVaultCredential } = {}) {
  const headersFor = async (repo, explicitBinding) => {
    const cred = await resolveScopedCredential(repo, { accountBindings, explicitBinding, resolveVaultCredential });
    return { Authorization: buildAuthHeader('gitea', cred) };
  };

  function mapGiteaPr(repo, raw, { reviewsRaw = [], commentsRaw = [], statusesRaw = [], prProfile = {} } = {}) {
    const merged = Boolean(raw.merged || raw.merged_at);
    const reviews = (Array.isArray(reviewsRaw) ? reviewsRaw : []).map(r => ({
      reviewId: String(r.id),
      author: r.user?.login || 'unknown',
      isBot: Boolean(r.user?.is_bot),
      verdict: r.state,
      commitSha: r.commit_id || null,
      body: r.body || '',
      submittedAt: r.submitted_at || raw.updated_at,
    }));
    const threads = (Array.isArray(commentsRaw) ? commentsRaw : []).map(c => ({
      threadId: `gt-thr-${c.id}`,
      kind: c.path ? 'inline' : 'discussion',
      resolved: Boolean(c.resolved),
      path: c.path || null,
      line: Number.isInteger(c.line) ? c.line : null,
      comments: [{
        commentId: String(c.id),
        author: c.user?.login || 'unknown',
        isBot: Boolean(c.user?.is_bot),
        body: c.body || '',
        createdAt: c.created_at || raw.updated_at,
      }],
    }));
    const checks = (Array.isArray(statusesRaw) ? statusesRaw : []).map(s => ({
      name: s.context || 'gitea-status',
      status: s.status || s.state || 'pending',
      required: Boolean(s.required),
      url: s.target_url || null,
    }));
    return computeNormalizedPr({
      repo,
      number: raw.number,
      title: raw.title,
      body: raw.body || '',
      state: raw.state,
      merged,
      draft: Boolean(raw.draft || raw.work_in_progress),
      author: raw.user?.login || 'unknown',
      headRef: raw.head?.ref || '',
      headSha: raw.head?.sha || '',
      baseRef: raw.base?.ref || '',
      baseSha: raw.base?.sha || '',
      url: raw.html_url || '',
      mergeable: raw.mergeable !== false,
      checks,
      threads,
      reviews,
      prProfile,
      updatedAt: raw.updated_at || new Date().toISOString(),
    });
  }

  return {
    forgeKind: 'gitea',
    async openPr(repo, { title, body = '', headRef, baseRef, explicitBinding = null, prProfile = {} }) {
      const safeHead = assertValidBranchName(headRef, 'headRef');
      const safeBase = assertValidBranchName(baseRef, 'baseRef');
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls`, {
        method: 'POST',
        headers,
        body: { title, body, head: safeHead, base: safeBase },
      });
      return mapGiteaPr(repo, data, { prProfile });
    },
    async updatePr(repo, number, { title, body, state, baseRef, explicitBinding = null, prProfile = {} }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}`, {
        method: 'PATCH',
        headers,
        body: {
          ...(title !== undefined ? { title } : {}),
          ...(body !== undefined ? { body } : {}),
          ...(state !== undefined ? { state } : {}),
          ...(baseRef !== undefined ? { base: assertValidBranchName(baseRef, 'baseRef') } : {}),
        },
      });
      return mapGiteaPr(repo, data, { prProfile });
    },
    async getPr(repo, number, { explicitBinding = null, prProfile = {} } = {}) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const prData = await requestJson(fetchFn, `${root}/pulls/${number}`, { headers });
      const reviewsRaw = await requestJson(fetchFn, `${root}/pulls/${number}/reviews`, { headers }).catch(() => []);
      const commentsRaw = await requestJson(fetchFn, `${root}/issues/${number}/comments`, { headers }).catch(() => []);
      const statusesRaw = prData.head?.sha
        ? await requestJson(fetchFn, `${root}/commits/${encodeURIComponent(prData.head.sha)}/statuses`, { headers }).catch(() => [])
        : [];
      return mapGiteaPr(repo, prData, { reviewsRaw, commentsRaw, statusesRaw, prProfile });
    },
    async replyToThread(repo, number, { threadId, body, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/issues/${number}/comments`, {
        method: 'POST',
        headers,
        body: { body },
      });
      return {
        commentId: String(data?.id || `c-${Date.now()}`),
        threadId: threadId || 'discussion',
        body: data?.body || body,
        createdAt: data?.created_at || new Date().toISOString(),
      };
    },
    async resolveThread(_repo, _number, { threadId, resolved = true }) {
      // Normalized fallback when a Gitea instance lacks native comment resolution endpoints.
      return { threadId, resolved: Boolean(resolved), fallbackNormalized: true };
    },
    async submitReview(repo, number, { verdict, body = '', explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const event = verdict === 'approve' ? 'APPROVED' : (verdict === 'request-changes' ? 'REQUEST_CHANGES' : 'COMMENT');
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}/reviews`, {
        method: 'POST',
        headers,
        body: { event, body },
      });
      return {
        reviewId: String(data?.id || `rev-${Date.now()}`),
        verdict,
        body,
        submittedAt: data?.submitted_at || new Date().toISOString(),
      };
    },
    async mergePr(repo, number, { method = 'squash', commitTitle = null, expectedHeadSha = null, explicitBinding = null }) {
      const headers = await headersFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const Do = method === 'squash' ? 'squash' : (method === 'rebase' ? 'rebase' : 'merge');
      await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}/merge`, {
        method: 'POST',
        headers,
        body: {
          Do,
          ...(commitTitle ? { merge_title_field: commitTitle } : {}),
          ...(expectedHeadSha ? { head_commit_id: expectedHeadSha } : {}),
          delete_branch_after_merge: true,
        },
      });
      return { merged: true, sha: expectedHeadSha || null, message: 'merged' };
    },
  };
}

export function createForgeAdapterRegistry({
  fetchFn = globalThis.fetch,
  accountBindings = {},
  resolveVaultCredential = null,
  customAdapters = {},
} = {}) {
  const adapters = new Map([
    ['github', customAdapters.github || createGitHubAdapter({ fetchFn, accountBindings, resolveVaultCredential })],
    ['ado', customAdapters.ado || createAdoAdapter({ fetchFn, accountBindings, resolveVaultCredential })],
    ['gitea', customAdapters.gitea || createGiteaAdapter({ fetchFn, accountBindings, resolveVaultCredential })],
  ]);

  function getAdapter(repoOrKind) {
    const kind = typeof repoOrKind === 'string'
      ? (ALLOWED_FORGE_KINDS.has(repoOrKind.toLowerCase()) ? repoOrKind.toLowerCase() : normalizeForgeRepo(repoOrKind).forgeKind)
      : repoOrKind?.forgeKind;
    const adapter = adapters.get(kind);
    if (!adapter) throw new Error(`Unsupported forge adapter: "${String(kind)}"`);
    return adapter;
  }

  return {
    getAdapter,
    listForgeKinds: () => [...adapters.keys()],
  };
}
