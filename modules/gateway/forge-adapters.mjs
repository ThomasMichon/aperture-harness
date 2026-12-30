import { AsyncLocalStorage } from 'node:async_hooks';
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

export function matchReviewThreadAnchors(threads, reviewId, anchors) {
  const unused = new Set(anchors.keys());
  const available = new Set(threads.filter(thread => thread.sourceReviewId === String(reviewId)));
  const matches = [];

  function matchUnique(predicate) {
    const candidates = new Map();
    const contenders = new Map();
    for (const index of unused) {
      for (const thread of available) {
        if (!predicate(thread, anchors[index])) continue;
        if (!candidates.has(index)) candidates.set(index, []);
        candidates.get(index).push(thread);
        contenders.set(thread, (contenders.get(thread) || 0) + 1);
      }
    }
    for (const [index, [thread, ...others]] of candidates) {
      if (others.length || contenders.get(thread) !== 1) continue;
      matches.push({ thread, index, anchor: anchors[index] });
      unused.delete(index);
      available.delete(thread);
    }
  }

  matchUnique((thread, anchor) => thread.path === anchor.path
    && (thread.originalLine === anchor.line || thread.line === anchor.line)
    && String(thread.comments?.[0]?.body ?? '').trim() === anchor.body.trim());
  // Editing a comment changes its body, not its original review anchor.
  matchUnique((thread, anchor) => thread.path === anchor.path
    && ((thread.originalLine > 0 ? thread.originalLine : thread.line) === anchor.line));
  return matches;
}

function applySubmittedBlockingFlags(threads, reviewId, anchors) {
  const flags = new Map(matchReviewThreadAnchors(threads, reviewId, anchors)
    .filter(({ anchor }) => typeof anchor.blocking === 'boolean').map(({ thread, anchor }) => [thread.threadId, anchor.blocking]));
  return threads.map(thread => flags.has(thread.threadId) ? { ...thread, blocking: flags.get(thread.threadId) } : thread);
}

export function gitHubCloudApiHost({ host, port, scheme }) {
  if ((host === 'github.com' || host.endsWith('.ghe.com')) && !port && scheme !== 'http') {
    return `api.${host}`;
  }
  return null;
}

function gitHubCloudApiOrigin(repo) {
  const host = gitHubCloudApiHost(repo);
  return host ? `https://${host}` : null;
}

function buildApiBaseUrl(repo) {
  const scheme = repo.scheme === 'http' ? 'http' : 'https';
  const portPart = repo.port ? `:${repo.port}` : '';
  if (repo.forgeKind === 'github') {
    return gitHubCloudApiOrigin(repo) || `${scheme}://${repo.host}${portPart}/api/v3`;
  }
  if (repo.forgeKind === 'ado') {
    return `${scheme}://${repo.host}${portPart}/${encodeURIComponent(repo.org)}/${encodeURIComponent(repo.project)}/_apis/git/repositories/${encodeURIComponent(repo.repo)}`;
  }
  const base = repo.basePath ? repo.basePath : '';
  return `${scheme}://${repo.host}${portPart}${base}/api/v1`;
}

function buildGitHubGraphqlUrl(repo) {
  const scheme = repo.scheme === 'http' ? 'http' : 'https';
  const portPart = repo.port ? `:${repo.port}` : '';
  const cloud = gitHubCloudApiOrigin(repo);
  if (cloud) return `${cloud}/graphql`;
  return `${scheme}://${repo.host}${portPart}/api/graphql`;
}

function getHeaderValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return null;
}

function parseNextLinkUrl(linkHeader) {
  if (typeof linkHeader !== 'string' || !linkHeader.trim()) return null;
  for (const part of linkHeader.split(',')) {
    const match = /<([^>]+)>\s*;\s*rel="?next"?/iu.exec(part.trim());
    if (match) return match[1];
  }
  return null;
}

function parseRetryAfterMs(headers) {
  const raw = getHeaderValue(headers, 'retry-after');
  if (!raw) return null;
  const secs = Number(raw);
  if (Number.isFinite(secs) && secs >= 0) return Math.round(secs * 1000);
  const ts = Date.parse(raw);
  if (Number.isFinite(ts)) return Math.max(0, ts - Date.now());
  return null;
}

function latestGitHubStatuses(statuses) {
  const byContext = new Map();
  for (const status of statuses) {
    const context = status.context || status.name || 'commit-status';
    const prior = byContext.get(context);
    const date = Date.parse(status.created_at) || 0;
    const priorDate = Date.parse(prior?.created_at) || 0;
    if (!prior || date > priorDate || (date === priorDate && Number(status.id) > Number(prior.id))) {
      byContext.set(context, status);
    }
  }
  return [...byContext.values()];
}

const requestContext = new AsyncLocalStorage();
const scopedCredential = Symbol('scoped forge credential');
const runWrite = (_, write) => write();
export const getForgeRequestContext = () => requestContext.getStore() || {};
export const runWithForgeRequestContext = (context, fn) => requestContext.run(context, fn);

async function resolveScopedCredential(repo, { accountBindings = {}, explicitBinding = null, resolveVaultCredential, targetUrl, signal } = {}) {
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
    bindingId: binding.bindingId.replace(/^vault:/u, ''),
    repoKey: repo.repoKey,
    forgeKind: repo.forgeKind,
    instance: repo.instance,
    targetUrl,
    actor: getForgeRequestContext().actor,
    signal,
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
    authorization: typeof cred.authorization === 'string' && cred.authorization.trim() ? cred.authorization.trim() : null,
    username: cred.username || null,
    identityId: cred.identityId || null,
  };
}

function buildAuthHeader(forgeKind, cred) {
  // Use pre-formed Vault authorization header directly when supplied (avoiding double-encoding Basic credentials!).
  if (typeof cred.authorization === 'string' && cred.authorization.trim()) {
    return cred.authorization.trim();
  }
  const scheme = cred.scheme || (forgeKind === 'gitea' ? 'token' : 'Bearer');
  return [scheme, cred.token].join(' ');
}

function createAuthContext(repo, explicitBinding, options, extraHeaders = {}) {
  const cred = {};
  const headers = {
    ...extraHeaders,
    async [scopedCredential](targetUrl, signal, { remember = true } = {}) {
      const scoped = await resolveScopedCredential(repo, { ...options, explicitBinding, targetUrl, signal });
      if (remember) Object.assign(cred, scoped);
      return buildAuthHeader(repo.forgeKind, scoped);
    },
  };
  return { cred, headers };
}

const requestMarker = id => `<!-- aperture-request:${id} -->`;
const markerPattern = /\n\n<!-- aperture-request:[a-f0-9-]{36} -->$/u;

function visitForgeText(value, fn) {
  if (Array.isArray(value)) return value.map(item => visitForgeText(item, fn));
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([field, child]) => [
    field,
    typeof child === 'string' && ['body', 'description', 'content'].includes(field) ? fn(child) : visitForgeText(child, fn),
  ]));
}

function addRequestMarker(body, marker) {
  const suffix = `\n\n${marker}`;
  if (typeof body?.body === 'string') return { ...body, body: body.body + suffix };
  if (typeof body?.description === 'string') return { ...body, description: body.description + suffix };
  if (typeof body?.content === 'string') return { ...body, content: body.content + suffix };
  if (typeof body?.comments?.[0]?.content === 'string') {
    const [first, ...rest] = body.comments;
    return { ...body, comments: [{ ...first, content: first.content + suffix }, ...rest] };
  }
  throw Object.assign(new Error('This forge write has no recovery marker field'), { code: 'unsupported-operation' });
}

async function recoverForgeCreate(fetchFn, url, headers, marker, requestBody) {
  const endpoint = new URL(url);
  const ado = /\/_apis\/git\//iu.test(endpoint.pathname);
  if (endpoint.pathname.endsWith('/replies')) {
    endpoint.pathname = endpoint.pathname.replace(/\/[^/]+\/replies$/u, '');
  }
  if (ado && /\/threads\/\d+\/comments$/u.test(endpoint.pathname)) {
    endpoint.pathname = endpoint.pathname.replace(/\/comments$/u, '');
  }
  if (endpoint.pathname.endsWith('/pulls')) endpoint.searchParams.set('state', 'all');
  const adoPullRequest = ado && endpoint.pathname.endsWith('/pullrequests');
  if (adoPullRequest) {
    endpoint.searchParams.set('searchCriteria.status', 'all');
    if (requestBody?.sourceRefName) endpoint.searchParams.set('searchCriteria.sourceRefName', requestBody.sourceRefName);
  }
  const findMarked = value => {
    let found = false;
    visitForgeText(value, text => { if (text.endsWith(`\n\n${marker}`)) found = true; return text; });
    return found;
  };
  const candidates = await requestPaginatedItems(fetchFn, endpoint.href, {
    headers, mode: adoPullRequest ? 'ado-offset' : ado ? 'ado' : 'link', preserveMarkers: true,
    extractItems: data => {
      if (Array.isArray(data)) return data;
      return adoPullRequest ? data?.value : data?.value || data?.comments || [];
    },
  });
  const matching = [];
  if (adoPullRequest) {
    const seen = new Set();
    for (const candidate of candidates) {
      const id = candidate?.pullRequestId;
      if (!hasNativeNumericId(id) || seen.has(String(id))) continue;
      seen.add(String(id));
      const detail = new URL(url);
      detail.pathname += `/${encodeURIComponent(id)}`;
      const full = await requestJson(fetchFn, detail.href, { headers, preserveMarkers: true });
      if (String(full?.pullRequestId) === String(id) && findMarked(full)) matching.push(full);
      if (matching.length > 1) return null;
    }
  } else {
    matching.push(...candidates.filter(findMarked));
  }
  return matching.length === 1 ? visitForgeText(matching[0], text => text.replace(markerPattern, '')) : null;
}

const hasNativeNumericId = id => (Number.isSafeInteger(id) && id > 0) || (typeof id === 'string' && /^[1-9]\d*$/u.test(id));
const hasNativeId = data => hasNativeNumericId(data?.id);
const hasAdoThreadIds = data => hasNativeId(data) && hasNativeId(data?.comments?.[0]);

function reviewCommitSha(data) {
  const sha = data?.commit_id || data?.commitId;
  return typeof sha === 'string' ? sha.trim() || null : null;
}

function assertWriteAcknowledged(data, acknowledges) {
  if (!acknowledges(data)) {
    throw Object.assign(new Error('The forge response lacks a valid native write ID; retry with the same key to reconcile'), { code: 'forge-write-unconfirmed' });
  }
}

async function requestJsonWithMeta(fetchFn, url, { method = 'GET', headers = {}, body = undefined, preserveMarkers = false, acknowledges = null } = {}) {
  const { signal: shutdownSignal, timeoutMs = 15_000, assertWritable, writeTracker, beforeWrite } = getForgeRequestContext();
  const tracked = method === 'POST' && writeTracker;
  if (tracked?.uncertain) {
    let recovered;
    try { recovered = await recoverForgeCreate(fetchFn, url, headers, requestMarker(tracked.marker), body); }
    catch (err) {
      if (err?.code && !['forge-api-error', 'forge-incomplete-snapshot'].includes(err.code)) throw err;
    }
    if (recovered) {
      if (acknowledges) assertWriteAcknowledged(recovered, acknowledges);
      return { data: recovered, headers: null, status: 200 };
    }
    throw Object.assign(new Error('The forge has not confirmed the previous write; reuse the same key to retry reconciliation without repeating the write'), { code: 'forge-write-unconfirmed' });
  }
  const deadline = AbortSignal.timeout(timeoutMs);
  const signal = shutdownSignal ? AbortSignal.any([shutdownSignal, deadline]) : deadline;
  const { [scopedCredential]: authorize, ...requestHeaders } = headers;
  signal.throwIfAborted();
  assertWritable?.();
  const authorization = authorize ? await authorize(url, signal) : null;
  signal.throwIfAborted();
  assertWritable?.();
  if (method !== 'GET') beforeWrite?.();
  if (tracked) {
    body = addRequestMarker(body, requestMarker(tracked.marker));
    tracked.begin();
  }
  const res = await fetchFn(url, {
    method,
    headers: {
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...requestHeaders,
      ...(authorization ? { Authorization: authorization } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    redirect: 'error',
    signal,
  });
  const text = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json());
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
  }
  if (!res.ok) {
    if (tracked && [400, 401, 403, 404, 405, 413, 415, 422, 429].includes(res.status)) tracked.refused();
    const errText = String(data?.message || text || res.statusText || 'unknown error');
    const rateRemaining = getHeaderValue(res.headers, 'x-ratelimit-remaining');
    const retryAfterMs = parseRetryAfterMs(res.headers);
    const isRateLimited = res.status === 429
      || (res.status === 403 && (rateRemaining === '0' || retryAfterMs !== null || /rate\s*limit|secondary\s*rate|abuse\s*detection/iu.test(errText)));
    const err = new Error(`Forge API ${method} ${url} failed (${res.status}): ${errText}`);
    err.code = isRateLimited
      ? 'forge-rate-limited'
      : (res.status === 401 || res.status === 403 ? 'forge-auth-failed' : 'forge-api-error');
    err.status = res.status;
    if (isRateLimited) {
      const resetHeader = Number(getHeaderValue(res.headers, 'x-ratelimit-reset'));
      const resetDelayMs = Number.isFinite(resetHeader) && resetHeader > 0 ? Math.max(1000, resetHeader * 1000 - Date.now()) : 0;
      err.retryAfterMs = Math.max(retryAfterMs ?? 0, resetDelayMs);
    }
    throw err;
  }
  if (tracked && (!data || Array.isArray(data) || Object.hasOwn(data, 'raw'))) {
    throw Object.assign(new Error('The forge did not return a usable write acknowledgment; retry with the same key to reconcile'), { code: 'forge-write-unconfirmed' });
  }
  if (acknowledges) assertWriteAcknowledged(data, acknowledges);
  return { data: preserveMarkers ? data : visitForgeText(data, text => text.replace(markerPattern, '')), headers: res.headers || null, status: res.status };
}

function assertNotSelfApproval(author, authorId, identity, identityId = null) {
  const normalize = value => String(value || '').trim().toLowerCase();
  const compareIds = normalize(authorId) && normalize(identityId);
  if (!compareIds && (!normalize(identity) || !normalize(author) || normalize(author) === 'unknown')) {
    throw Object.assign(new Error('Unable to verify the authenticated forge reviewer against the PR author'), { code: 'forge-auth-failed' });
  }
  const self = compareIds
    ? normalize(authorId) === normalize(identityId)
    : normalize(author) && normalize(author) === normalize(identity);
  if (self) {
    throw Object.assign(new Error('The authenticated forge account cannot approve its own PR'), { code: 'self-approval-forbidden' });
  }
}

function readWriteCredentialIdentity(fetchFn, headers, identityUrl, writeUrl, authorization, signal) {
  if (new URL(identityUrl).origin !== new URL(writeUrl).origin) {
    throw Object.assign(new Error('Forge identity and write endpoints must use the same origin'), { code: 'forge-auth-failed' });
  }
  return runWithForgeRequestContext({ ...getForgeRequestContext(), signal }, () => requestJson(fetchFn, identityUrl, {
    headers: {
      ...headers,
      async [scopedCredential](targetUrl, identitySignal) {
        await headers[scopedCredential](targetUrl, identitySignal, { remember: false });
        return authorization;
      },
    },
  }));
}

function approvalHeaders(fetchFn, headers, userUrl, author, authorId) {
  return {
    ...headers,
    async [scopedCredential](targetUrl, signal) {
      const authorization = await headers[scopedCredential](targetUrl, signal);
      const user = await readWriteCredentialIdentity(fetchFn, headers, userUrl, targetUrl, authorization, signal);
      assertNotSelfApproval(author, authorId, user?.login, user?.id);
      return authorization;
    },
  };
}

async function requestJson(fetchFn, url, opts = {}) {
  const { data } = await requestJsonWithMeta(fetchFn, url, opts);
  return data;
}

const MAX_PAGINATION_PAGES = 50;
const ADO_OFFSET_PAGE_SIZE = 100;

function requireForgeList(value, label) {
  if (!Array.isArray(value)) {
    throw Object.assign(new Error(`${label} response must contain an array`), { code: 'forge-invalid-response' });
  }
  return value;
}

async function requestPaginatedItems(fetchFn, initialUrl, { headers = {}, extractItems = data => data, mode = 'link', preserveMarkers = false } = {}) {
  const initialOrigin = new URL(initialUrl).origin;
  const adoOffsetUrl = offset => {
    const url = new URL(initialUrl);
    url.searchParams.set('$top', String(ADO_OFFSET_PAGE_SIZE));
    url.searchParams.set('$skip', String(offset));
    return url.href;
  };
  const items = [];
  let nextUrl = mode === 'ado-offset' ? adoOffsetUrl(0) : initialUrl;
  let pages = 0;
  while (nextUrl && pages < MAX_PAGINATION_PAGES) {
    pages += 1;
    let parsedNext;
    try { parsedNext = new URL(nextUrl); } catch {
      const err = new Error(`Forge returned malformed pagination link: "${nextUrl}"`);
      err.code = 'forge-unsafe-pagination';
      throw err;
    }
    if (parsedNext.origin !== initialOrigin) {
      const err = new Error(`Refusing cross-origin forge pagination redirect (${parsedNext.origin} != ${initialOrigin}) to protect Vault credentials`);
      err.code = 'forge-unsafe-pagination';
      throw err;
    }
    const { data, headers: resHeaders } = await requestJsonWithMeta(fetchFn, nextUrl, { headers, preserveMarkers });
    const page = requireForgeList(extractItems(data), 'Forge pagination');
    if (mode === 'ado-offset' && page.length > ADO_OFFSET_PAGE_SIZE) {
      throw Object.assign(new Error('Azure DevOps returned more pull requests than the requested page size'), { code: 'forge-incomplete-snapshot' });
    }
    items.push(...page);
    if (mode === 'ado-offset') {
      nextUrl = page.length === ADO_OFFSET_PAGE_SIZE ? adoOffsetUrl(items.length) : null;
    } else if (mode === 'ado') {
      const token = getHeaderValue(resHeaders, 'x-ms-continuationtoken');
      if (token) {
        const u = new URL(initialUrl);
        u.searchParams.set('continuationToken', token);
        nextUrl = u.toString();
      } else {
        nextUrl = null;
      }
    } else {
      nextUrl = parseNextLinkUrl(getHeaderValue(resHeaders, 'link'));
    }
  }
  if (nextUrl) {
    const err = new Error(`Forge pagination for ${initialUrl} exceeded ${MAX_PAGINATION_PAGES} pages; refusing to return an incomplete snapshot`);
    err.code = 'forge-incomplete-snapshot';
    throw err;
  }
  return items;
}

function normalizeCheckState(raw) {
  const s = String(raw ?? '').toLowerCase();
  if (['success', 'succeeded', 'passed', 'neutral', 'skipped'].includes(s)) return 'success';
  if (['failure', 'failed', 'error', 'timed_out', 'cancelled', 'action_required', 'rejected'].includes(s)) return 'failure';
  return 'pending';
}

export function normalizeReviewVerdict(raw) {
  const s = String(raw || '').toLowerCase();
  if (['approved', 'approve', '10', '5'].includes(s)) return 'approve';
  if (['changes_requested', 'request_changes', 'request-changes', 'rejected', '-10', '-5'].includes(s)) return 'request-changes';
  if (['dismissed', 'dismiss', '0'].includes(s)) return 'dismissed';
  return 'comment';
}

/**
 * Computes the effective review decision and non-author approval count from each reviewer's
 * latest effective verdict (approve, request-changes, or dismissed), while retaining complete
 * chronological review history separately.
 */
export function computeReviewDecision(reviews = [], prAuthor = '') {
  const authorLower = String(prAuthor || '').trim().toLowerCase();
  const indexed = (Array.isArray(reviews) ? reviews : []).map((r, idx) => ({
    review: r,
    idx,
    ts: Date.parse(r?.submittedAt || '') || 0,
  }));
  indexed.sort((a, b) => (a.ts - b.ts) || (a.idx - b.idx));

  const effectiveByReviewer = new Map();
  for (const { review } of indexed) {
    const reviewerKey = String(review?.author || '').trim().toLowerCase();
    if (!reviewerKey) continue;
    const verdict = normalizeReviewVerdict(review?.verdict ?? review?.state ?? review?.vote);
    if (reviewerKey === 'unknown' && verdict !== 'request-changes') continue;
    if (verdict === 'approve' || verdict === 'request-changes') {
      effectiveByReviewer.set(reviewerKey, verdict);
    } else if (verdict === 'dismissed') {
      effectiveByReviewer.delete(reviewerKey);
    }
  }

  let changesRequestedCount = 0;
  let approvalCount = 0;
  let nonAuthorApprovalCount = 0;
  for (const [reviewerKey, verdict] of effectiveByReviewer.entries()) {
    if (verdict === 'request-changes') changesRequestedCount += 1;
    if (verdict === 'approve') {
      approvalCount += 1;
      if (!authorLower || reviewerKey !== authorLower) nonAuthorApprovalCount += 1;
    }
  }

  const reviewDecision = changesRequestedCount > 0
    ? 'CHANGES_REQUESTED'
    : (approvalCount > 0 ? 'APPROVED' : 'REVIEW_REQUIRED');

  return {
    reviewDecision,
    effectiveByReviewer,
    approvalCount,
    nonAuthorApprovalCount,
    changesRequestedCount,
  };
}

function hasMergeConfirmation(raw) {
  return raw?.merged === true || (typeof raw?.merged_at === 'string' && Number.isFinite(Date.parse(raw.merged_at)));
}

function validatePrRead(forge, number, { nativeNumber, state, activeState, terminalStates, headSha, baseRef, requireRevision }) {
  const nonEmpty = value => typeof value === 'string' && value.trim() !== '';
  if (!hasNativeNumericId(nativeNumber) || String(nativeNumber) !== String(number)
      || (state !== activeState && !terminalStates.includes(state))
      || ((requireRevision || state === activeState) && (!nonEmpty(headSha) || !nonEmpty(baseRef)))) {
    throw Object.assign(new Error(`${forge} returned an invalid pull request identity, state, or revision`), { code: 'forge-invalid-response' });
  }
}

function validateGitHubStylePrRead(forge, number, pr, { requireRevision = false } = {}) {
  validatePrRead(forge, number, {
    nativeNumber: pr?.number, state: pr?.state, activeState: 'open', terminalStates: ['closed'],
    headSha: pr?.head?.sha, baseRef: pr?.base?.ref, requireRevision,
  });
}

const ADO_REVIEW_VOTES = new Set([-10, -5, 0, 5, 10]);

function readAdoReviewers(pr) {
  const reviewers = pr?.reviewers === undefined ? [] : requireForgeList(pr.reviewers, 'Azure DevOps reviewers');
  if (reviewers.some(r => !r || typeof r !== 'object' || Array.isArray(r) || !ADO_REVIEW_VOTES.has(r.vote))) {
    throw Object.assign(new Error('Azure DevOps returned a malformed reviewer entry or vote'), { code: 'forge-malformed-response' });
  }
  return reviewers;
}

function validateAdoPrRead(number, pr, { requireRevision = false } = {}) {
  validatePrRead('Azure DevOps', number, {
    nativeNumber: pr?.pullRequestId, state: pr?.status, activeState: 'active', terminalStates: ['abandoned', 'completed'],
    headSha: pr?.lastMergeSourceCommit?.commitId,
    baseRef: typeof pr?.targetRefName === 'string' ? pr.targetRefName.replace(/^refs\/heads\//u, '') : null,
    requireRevision,
  });
  readAdoReviewers(pr);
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
    ...(c.checkId ? { checkId: String(c.checkId) } : {}),
    name: String(c.name || 'check'),
    ...(c.appId !== undefined ? { appId: c.appId } : {}),
    status: normalizeCheckState(c.status || c.conclusion || c.state),
    required: Boolean(c.required),
    ...(typeof c.requiredByForge === 'boolean' ? { requiredByForge: c.requiredByForge } : {}),
    url: c.url || null,
  }));
  const normThreads = (Array.isArray(threads) ? threads : []).map((t, idx) => ({
    threadId: String(t.threadId || t.id || `thr-${idx + 1}`),
    ...(t.replyTargetId ? { replyTargetId: String(t.replyTargetId) } : {}),
    ...(t.sourceReviewId ? { sourceReviewId: String(t.sourceReviewId) } : {}),
    ...(Number.isInteger(t.originalLine) ? { originalLine: t.originalLine } : {}),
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
      ...(r.submittedByPrincipal ? { submittedByPrincipal: String(r.submittedByPrincipal) } : {}),
      verdict: normalizeReviewVerdict(r.verdict || r.state || r.vote),
      commitSha: r.commitSha || null,
      body: String(r.body || ''),
      submittedAt: r.submittedAt || updatedAt,
    };
  });

  const { reviewDecision } = computeReviewDecision(normReviews, author);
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
  const authContextFor = (repo, explicitBinding) =>
    createAuthContext(repo, explicitBinding, { accountBindings, resolveVaultCredential }, {
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'aperture-harness-forge-adapter/1',
    });

  const reviewStates = new Set(['APPROVED', 'CHANGES_REQUESTED', 'COMMENTED', 'DISMISSED', 'PENDING']);
  function extractReviews(data) {
    const reviews = requireForgeList(data, 'GitHub reviews');
    if (reviews.some(review => !Number.isSafeInteger(review?.id) || review.id < 1 || !reviewStates.has(review.state))) {
      throw Object.assign(new Error('GitHub returned an invalid pull request review entry'), { code: 'forge-invalid-response' });
    }
    return reviews;
  }

  const validCheckContext = value => typeof value === 'string' && value.trim() !== '';
  const isAppId = value => Number.isSafeInteger(value) && value > 0;
  const validRequiredApp = value => value == null || value === -1 || isAppId(value);

  function extractClassicRequiredChecks(policy) {
    const invalid = () => Object.assign(new Error('GitHub returned invalid required status checks for branch protection'), { code: 'forge-invalid-response' });
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)
        || (!Object.hasOwn(policy, 'contexts') && !Object.hasOwn(policy, 'checks'))) {
      throw invalid();
    }
    const { contexts = [], checks = [] } = policy;
    if (!Array.isArray(contexts) || !contexts.every(validCheckContext)
        || !Array.isArray(checks) || !checks.every(check => validCheckContext(check?.context) && validRequiredApp(check.app_id))) {
      throw invalid();
    }
    // The legacy contexts list also includes names specified with an App in checks.
    const modernContexts = new Set(checks.map(check => check.context));
    return [
      ...contexts.filter(name => !modernContexts.has(name)).map(name => ({ name, appId: null })),
      ...checks.map(check => ({ name: check.context, appId: isAppId(check.app_id) ? check.app_id : null })),
    ];
  }

  function extractRulesetRequiredChecks(rules) {
    return (rules || []).flatMap(rule => {
      if (rule?.type !== 'required_status_checks') return [];
      const checks = rule.parameters?.required_status_checks;
      if (!Array.isArray(checks) || !checks.every(check => validCheckContext(check?.context) && validRequiredApp(check.integration_id))) {
        throw Object.assign(new Error('GitHub returned invalid required status checks for a branch ruleset'), { code: 'forge-invalid-response' });
      }
      return checks.map(check => ({ name: check.context, appId: isAppId(check.integration_id) ? check.integration_id : null }));
    });
  }

  async function requiredChecksForBranch(root, branch, headers) {
    if (typeof branch !== 'string' || !branch) return [];
    const ref = encodeURIComponent(branch);
    const optionalPolicy = err => {
      if (err?.code === 'policy_denied' || err?.status === 404 || (err?.status === 403 && err?.code !== 'forge-rate-limited')) return null;
      throw err;
    };
    const [classic, rules] = await Promise.all([
      requestJson(fetchFn, `${root}/branches/${ref}/protection/required_status_checks`, { headers })
        .then(extractClassicRequiredChecks).catch(optionalPolicy),
      requestPaginatedItems(fetchFn, `${root}/rules/branches/${ref}`, { headers }).catch(optionalPolicy),
    ]);
    return [
      ...(classic || []),
      ...extractRulesetRequiredChecks(rules),
    ];
  }

  function mapPrPayload(repo, raw, { checks = [], threads = [], reviews = [], prProfile = {} } = {}) {
    return computeNormalizedPr({
      repo,
      number: raw.number,
      title: raw.title,
      body: raw.body || '',
      state: raw.state,
      merged: hasMergeConfirmation(raw),
      draft: Boolean(raw.draft),
      author: raw.user?.login || raw.author || 'unknown',
      extra: { authorId: raw.user?.id ?? null, ...(raw.merged ? { mergeSha: raw.merge_commit_sha || null } : {}) },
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

  async function fetchGitHubReviewThreadsGraphql(repo, number, headers, fallbackUpdatedAt) {
    const gqlUrl = buildGitHubGraphqlUrl(repo);
    const query = `query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
      repository(owner: $owner, name: $repo) {
        pullRequest(number: $number) {
          reviewThreads(first: 100, after: $cursor) {
            pageInfo { hasNextPage endCursor }
            nodes {
              id
              isResolved
              path
              line
              originalLine
              comments(first: 100) {
                pageInfo { hasNextPage endCursor }
                nodes {
                  databaseId
                  pullRequestReview { databaseId }
                  body
                  createdAt
                  author { login __typename }
                }
              }
            }
          }
        }
      }
    }`;
    const threadCommentsQuery = `query($threadId: ID!, $cursor: String) {
      node(id: $threadId) {
        ... on PullRequestReviewThread {
          comments(first: 100, after: $cursor) {
            pageInfo { hasNextPage endCursor }
            nodes {
              databaseId
              pullRequestReview { databaseId }
              body
              createdAt
              author { login __typename }
            }
          }
        }
      }
    }`;
    const nextCursor = (pageInfo, label) => {
      if (!pageInfo?.hasNextPage) return null;
      if (typeof pageInfo.endCursor !== 'string' || !pageInfo.endCursor.trim()) {
        throw Object.assign(new Error(`GitHub GraphQL ${label} advertised another page without an endCursor; refusing incomplete snapshot`),
          { code: 'forge-incomplete-snapshot' });
      }
      return pageInfo.endCursor;
    };
    const threads = [];
    let cursor = null;
    let hasMoreThreads = true;
    let pages = 0;
    while (hasMoreThreads && pages < MAX_PAGINATION_PAGES) {
      pages += 1;
      const gqlRes = await requestJson(fetchFn, gqlUrl, {
        method: 'POST',
        headers,
        body: { query, variables: { owner: repo.owner, repo: repo.repo, number: Number(number), cursor } },
      });
      if (Array.isArray(gqlRes?.errors) && gqlRes.errors.length > 0) {
        const err = new Error(`GitHub GraphQL reviewThreads query failed: ${gqlRes.errors.map(e => e?.message || 'error').join('; ')}`);
        err.code = 'forge-graphql-error';
        throw err;
      }
      const conn = gqlRes?.data?.repository?.pullRequest?.reviewThreads;
      if (!conn || !Array.isArray(conn.nodes)) {
        const err = new Error(`GitHub GraphQL reviewThreads response missing thread data for ${repo.owner}/${repo.repo}#${number}`);
        err.code = 'forge-graphql-error';
        throw err;
      }
      cursor = nextCursor(conn.pageInfo, 'reviewThreads');
      hasMoreThreads = cursor !== null;
      for (const node of conn.nodes) {
        const commentNodes = Array.isArray(node.comments?.nodes) ? [...node.comments.nodes] : [];
        let cCursor = nextCursor(node.comments?.pageInfo, 'thread comments');
        let cPages = 0;
        while (cCursor !== null && cPages < MAX_PAGINATION_PAGES) {
          cPages += 1;
          const cRes = await requestJson(fetchFn, gqlUrl, {
            method: 'POST',
            headers,
            body: { query: threadCommentsQuery, variables: { threadId: String(node.id), cursor: cCursor } },
          });
          if (Array.isArray(cRes?.errors) && cRes.errors.length > 0) {
            const err = new Error(`GitHub GraphQL thread comments query failed: ${cRes.errors.map(e => e?.message || 'error').join('; ')}`);
            err.code = 'forge-graphql-error';
            throw err;
          }
          const cConn = cRes?.data?.node?.comments;
          if (!cConn || !Array.isArray(cConn.nodes)) {
            const err = new Error(`GitHub GraphQL thread comments response missing data for thread "${node.id}"`);
            err.code = 'forge-graphql-error';
            throw err;
          }
          cCursor = nextCursor(cConn.pageInfo, 'thread comments');
          commentNodes.push(...cConn.nodes);
        }
        if (cCursor !== null) {
          const err = new Error(`GitHub GraphQL comments pagination for thread "${node.id}" exceeded ${MAX_PAGINATION_PAGES} pages; refusing incomplete snapshot`);
          err.code = 'forge-incomplete-snapshot';
          throw err;
        }
        const rootDbId = commentNodes[0]?.databaseId !== undefined && commentNodes[0]?.databaseId !== null
          ? String(commentNodes[0].databaseId)
          : null;
        const sourceReviewId = commentNodes[0]?.pullRequestReview?.databaseId;
        threads.push({
          threadId: String(node.id),
          ...(rootDbId ? { replyTargetId: rootDbId } : {}),
          ...(sourceReviewId != null ? { sourceReviewId: String(sourceReviewId) } : {}),
          kind: 'inline',
          resolved: Boolean(node.isResolved),
          path: node.path || null,
          line: Number.isInteger(node.line) ? node.line : (Number.isInteger(node.originalLine) ? node.originalLine : null),
          originalLine: node.originalLine,
          comments: commentNodes.map((c, idx) => ({
            commentId: String(c.databaseId ?? `${node.id}-c-${idx + 1}`),
            author: c.author?.login || 'unknown',
            isBot: c.author?.__typename === 'Bot',
            body: c.body || '',
            createdAt: c.createdAt || fallbackUpdatedAt,
          })),
        });
      }
    }
    if (hasMoreThreads) {
      const err = new Error(`GitHub GraphQL reviewThreads pagination for ${repo.owner}/${repo.repo}#${number} exceeded ${MAX_PAGINATION_PAGES} pages; refusing incomplete snapshot`);
      err.code = 'forge-incomplete-snapshot';
      throw err;
    }
    return threads;
  }

  return {
    forgeKind: 'github',
    async openPr(repo, { title, body = '', headRef, baseRef, draft = false, explicitBinding = null, prProfile = {} }) {
      const safeHead = assertValidBranchName(headRef, 'headRef');
      const safeBase = assertValidBranchName(baseRef, 'baseRef');
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls`, {
        method: 'POST',
        headers,
        body: { title, body, head: safeHead, base: safeBase, draft: Boolean(draft) },
        acknowledges: data => hasNativeNumericId(data?.number),
      });
      return mapPrPayload(repo, data, { prProfile });
    },
    async updatePr(repo, number, { title, body, state, baseRef, explicitBinding = null, prProfile = {} }) {
      const { headers } = await authContextFor(repo, explicitBinding);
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
      validateGitHubStylePrRead('GitHub', number, data, { requireRevision: true });
      return mapPrPayload(repo, data, { prProfile });
    },
    async getPr(repo, number, { explicitBinding = null, prProfile = {} } = {}) {
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const prData = await requestJson(fetchFn, `${root}/pulls/${number}`, { headers });
      validateGitHubStylePrRead('GitHub', number, prData);
      const requiredByForge = await requiredChecksForBranch(root, prData.base?.ref, headers);
      const localRequired = new Set(normalizePrProfile(prProfile).requiredChecks);
      const reviewsRaw = await requestPaginatedItems(fetchFn, `${root}/pulls/${number}/reviews?per_page=100`, {
        headers, extractItems: extractReviews,
      });
      const issueCommentsRaw = await requestPaginatedItems(fetchFn, `${root}/issues/${number}/comments?per_page=100`, { headers });
      const inlineThreads = await fetchGitHubReviewThreadsGraphql(repo, number, headers, prData.updated_at);
      const checkRunsRaw = prData.head?.sha
        ? await requestPaginatedItems(fetchFn, `${root}/commits/${encodeURIComponent(prData.head.sha)}/check-runs?filter=latest&per_page=100`, {
            headers,
            extractItems: d => requireForgeList(d?.check_runs, 'GitHub check runs'),
          })
        : [];
      const commitStatusesRaw = prData.head?.sha
        ? await requestPaginatedItems(fetchFn, `${root}/commits/${encodeURIComponent(prData.head.sha)}/status?per_page=100`, {
            headers,
            extractItems: d => requireForgeList(Array.isArray(d) ? d : d?.statuses, 'GitHub commit statuses'),
          })
        : [];

      // GitHub's combined-status endpoint returns the current status for each context.
      const reportedChecks = [
        ...checkRunsRaw.map(c => ({
          ...(hasNativeId(c) ? { checkId: `gh-run:${c.id}` } : {}),
          name: c.name,
          status: c.status === 'completed' && c.conclusion ? c.conclusion : 'pending',
          appId: isAppId(c.app?.id) ? c.app.id : null,
          url: c.html_url || null,
        })),
        // A commit status does not identify a GitHub App. Its creator ID is not an App ID.
        ...latestGitHubStatuses(commitStatusesRaw).map(s => ({
          checkId: `gh-status:${s.context || s.name || 'commit-status'}`,
          name: s.context || s.name || 'commit-status',
          status: s.state || s.status || 'pending',
          url: s.target_url || s.url || null,
        })),
      ];
      const requirementId = (name, appId) => appId === null ? `gh-missing:${name}` : `gh-missing-app:${appId}:${name}`;
      const requirements = new Map();
      const requireCheck = (name, appId, requiredByForge) => {
        const checkId = requirementId(name, appId);
        requirements.set(checkId, { checkId, name, appId, status: 'pending', required: true, requiredByForge, url: null });
      };
      for (const name of localRequired) requireCheck(name, null, false);
      for (const { name, appId } of requiredByForge) requireCheck(name, appId, true);
      const missing = new Map(requirements);
      const checks = reportedChecks.map(check => {
        const anySource = requirementId(check.name, null);
        const exactSource = requirementId(check.name, check.appId ?? null);
        const requiredByForge = requirements.get(anySource)?.requiredByForge === true || requirements.get(exactSource)?.requiredByForge === true;
        missing.delete(anySource);
        missing.delete(exactSource);
        return { ...check, required: requiredByForge || localRequired.has(check.name), requiredByForge };
      });
      checks.push(...missing.values());
      const reviews = reviewsRaw.map(r => ({
        reviewId: String(r.id),
        author: r.user?.login || 'unknown',
        isBot: r.user?.type === 'Bot',
        verdict: r.state,
        commitSha: reviewCommitSha(r),
        body: r.body || '',
        submittedAt: r.submitted_at || prData.updated_at,
      }));
      const discussionThreads = issueCommentsRaw.map(c => ({
        threadId: `gh-disc-${c.id}`,
        kind: 'discussion',
        resolved: false,
        blocking: false,
        path: null,
        line: null,
        comments: [{
          commentId: String(c.id),
          author: c.user?.login || 'unknown',
          isBot: c.user?.type === 'Bot',
          body: c.body || '',
          createdAt: c.created_at || prData.updated_at,
        }],
      }));
      return mapPrPayload(repo, prData, { checks, threads: [...inlineThreads, ...discussionThreads], reviews, prProfile });
    },
    async replyToThread(repo, number, { threadId = null, replyTargetId = null, body, path = null, line = null, commitId = null, explicitBinding = null, checkpoint = runWrite }) {
      const { cred, headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;

      // New anchored inline review comment
      if (!threadId && path) {
        if (!Number.isInteger(line) || line < 1 || !commitId) {
          const err = new Error('GitHub anchored inline review comments require path, positive integer line, and head commitId');
          err.code = 'invalid-input';
          throw err;
        }
        const data = await checkpoint('reply', () => requestJson(fetchFn, `${root}/pulls/${number}/comments`, {
          method: 'POST',
          headers,
          acknowledges: hasNativeId,
          body: { body, commit_id: commitId, path, line, side: 'RIGHT' },
        }));
        const createdCommentId = String(data.id);
        let nativeThreadId = null;
        if (createdCommentId) {
          const allThreads = await fetchGitHubReviewThreadsGraphql(repo, number, headers, data?.created_at || new Date().toISOString()).catch(() => []);
          const matched = allThreads.find(t => t.replyTargetId === createdCommentId || (t.comments || []).some(c => c.commentId === createdCommentId));
          if (matched) nativeThreadId = matched.threadId;
        }
        return {
          commentId: createdCommentId,
          threadId: nativeThreadId || `gh-thr-${createdCommentId}`,
          replyTargetId: createdCommentId,
          pendingDiscovery: createdCommentId != null && !nativeThreadId,
          kind: 'inline',
          path,
          line,
          author: data?.user?.login || cred.username || null,
          authorIsBot: data?.user?.type === 'Bot',
          body: data?.body || body,
          createdAt: data?.created_at || new Date().toISOString(),
        };
      }

      // Reply to an existing inline review thread using its root REST comment ID
      const rootCommentId = replyTargetId
        || (typeof threadId === 'string' && /^gh-thr-\d+$/u.test(threadId) ? threadId.slice('gh-thr-'.length) : null);
      if (rootCommentId) {
        const data = await checkpoint('reply', () => requestJson(fetchFn, `${root}/pulls/${number}/comments/${encodeURIComponent(rootCommentId)}/replies`, {
          method: 'POST',
          headers,
          acknowledges: hasNativeId,
          body: { body },
        }));
        return {
          commentId: String(data.id),
          threadId: threadId || `gh-thr-${rootCommentId}`,
          replyTargetId: rootCommentId,
          author: data?.user?.login || cred.username || null,
          authorIsBot: data?.user?.type === 'Bot',
          body: data?.body || body,
          createdAt: data?.created_at || new Date().toISOString(),
        };
      }

      if (threadId && threadId !== 'discussion' && !String(threadId).startsWith('gh-disc-')) {
        const err = new Error(`Cannot reply to GitHub thread "${threadId}" without a root REST review comment ID (refresh PR first or omit threadId for a top-level discussion comment)`);
        err.code = 'unsupported-operation';
        throw err;
      }

      const data = await checkpoint('reply', () => requestJson(fetchFn, `${root}/issues/${number}/comments`, {
        method: 'POST', headers, body: { body }, acknowledges: hasNativeId,
      }));
      return {
        commentId: String(data.id),
        threadId: `gh-disc-${data.id}`,
        author: data?.user?.login || cred.username || null,
        authorIsBot: data?.user?.type === 'Bot',
        body: data?.body || body,
        createdAt: data?.created_at || new Date().toISOString(),
      };
    },
    async resolveThread(repo, number, { threadId, resolved = true, explicitBinding = null }) {
      const { headers } = await authContextFor(repo, explicitBinding);
      if (/^gh-disc-\d+$/u.test(threadId)) {
        const base = buildApiBaseUrl(repo);
        await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}`, { headers });
        return { threadId, resolved: Boolean(resolved), fallbackNormalized: true };
      }
      const gqlUrl = buildGitHubGraphqlUrl(repo);
      const mutation = resolved
        ? 'mutation($id: ID!) { resolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }'
        : 'mutation($id: ID!) { unresolveReviewThread(input: { threadId: $id }) { thread { id isResolved } } }';
      const data = await requestJson(fetchFn, gqlUrl, {
        method: 'POST',
        headers,
        body: { query: mutation, variables: { id: threadId } },
      });
      if (Array.isArray(data?.errors) && data.errors.length > 0) {
        const err = new Error(`GitHub GraphQL thread resolution failed: ${data.errors.map(e => e?.message || 'error').join('; ')}`);
        err.code = 'forge-graphql-error';
        throw err;
      }
      const returnedThread = resolved ? data?.data?.resolveReviewThread?.thread : data?.data?.unresolveReviewThread?.thread;
      if (returnedThread?.id !== threadId || typeof returnedThread?.isResolved !== 'boolean'
          || returnedThread.isResolved !== Boolean(resolved)) {
        const err = new Error(`GitHub GraphQL did not confirm thread "${threadId}" isResolved=${Boolean(resolved)}`);
        err.code = 'forge-graphql-error';
        throw err;
      }
      return { threadId: returnedThread.id, resolved: returnedThread.isResolved };
    },
    async submitReview(repo, number, { verdict, body = '', comments = [], commitId = null, explicitBinding = null, prAuthor, prAuthorId, checkpoint = runWrite }) {
      const { cred, headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const event = verdict === 'approve' ? 'APPROVE' : (verdict === 'request-changes' ? 'REQUEST_CHANGES' : 'COMMENT');
      const formattedComments = (Array.isArray(comments) ? comments : []).map(c => {
        if (!c?.path || !Number.isInteger(c?.line) || !c?.body) {
          const err = new Error('GitHub inline review comments require path, integer line, and body');
          err.code = 'invalid-input';
          throw err;
        }
        return { path: c.path, line: c.line, body: c.body };
      });
      const data = await checkpoint('review', () => requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls/${number}/reviews`, {
        method: 'POST',
        acknowledges: hasNativeId,
        headers: verdict === 'approve' ? approvalHeaders(fetchFn, headers, `${base}/user`, prAuthor, prAuthorId) : headers,
        body: {
          event,
          body,
          ...(commitId ? { commit_id: commitId } : {}),
          ...(formattedComments.length > 0 ? { comments: formattedComments } : {}),
        },
      }));
      const reviewId = String(data.id);
      const submittedAt = data?.submitted_at || new Date().toISOString();
      const reviewAnchors = formattedComments.map((comment, index) => ({ ...comment, blocking: comments[index]?.blocking }));
      const createdThreads = reviewAnchors.length && data?.id != null
        ? (await fetchGitHubReviewThreadsGraphql(repo, number, headers, submittedAt).catch(() => []))
          .filter(thread => thread.sourceReviewId === reviewId)
        : [];
      return {
        reviewId,
        author: data?.user?.login || cred.username || null,
        authorIsBot: data?.user?.type === 'Bot',
        verdict,
        commitSha: reviewCommitSha(data),
        body,
        submittedAt,
        reviewAnchors,
        createdThreads: applySubmittedBlockingFlags(createdThreads.map(thread => ({
          ...thread,
          blocking: !thread.resolved,
          rawStatus: thread.resolved ? 'resolved' : 'active',
        })), reviewId, reviewAnchors),
      };
    },
    async mergePr(repo, number, { method = 'squash', commitTitle = null, expectedHeadSha = null, explicitBinding = null }) {
      if (!ALLOWED_MERGE_METHODS.has(method)) throw new Error(`Unsupported merge method: ${method}`);
      const { headers } = await authContextFor(repo, explicitBinding);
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
      return { merged: data?.merged === true, sha: data?.sha || null, message: data?.message || 'unconfirmed' };
    },
  };
}

/**
 * Stateless Azure DevOps (ADO) REST v7.1 adapter mapping ADO threads, reviewer votes,
 * policy statuses, and PR completion into Aperture's canonical PRs-as-Conversations schema.
 */
function createAdoAdapter({ fetchFn = globalThis.fetch, accountBindings = {}, resolveVaultCredential } = {}) {
  const authContextFor = (repo, explicitBinding) =>
    createAuthContext(repo, explicitBinding, { accountBindings, resolveVaultCredential });

  const ADO_RESOLVED_STATUSES = new Set(['fixed', 'wontFix', 'closed', 'byDesign']);

  function buildAdoThreadContext(path, line) {
    if (!path) return undefined;
    const normalizedPath = path.startsWith('/') ? path : `/${path}`;
    return {
      filePath: normalizedPath,
      ...(Number.isInteger(line) && line >= 1
        ? { rightFileStart: { line, offset: 1 }, rightFileEnd: { line, offset: 1 } }
        : {}),
    };
  }

  function mapAdoPr(repo, raw, { threadsRaw = [], statusesRaw = [], prProfile = {} } = {}) {
    const scheme = repo.scheme === 'http' ? 'http' : 'https';
    const portPart = repo.port ? `:${repo.port}` : '';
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
    const reviews = readAdoReviewers(raw)
      .filter(r => r.isContainer !== true && r.vote !== 0)
      .map(r => ({
        reviewId: `ado-rev-${r.id}`,
        author: r.uniqueName || r.displayName || 'unknown',
        isBot: Boolean(r.isContainer),
        verdict: r.vote > 0 ? 'approve' : 'request-changes',
        commitSha: null,
        body: '',
        submittedAt: raw.closedDate || raw.creationDate,
      }));
    const latest = new Map();
    for (const status of statusesRaw) {
      const key = JSON.stringify([status.context?.genre || '', status.context?.name || status.description || 'ado-status']);
      const prior = latest.get(key);
      const byDate = (Date.parse(status.creationDate) - Date.parse(prior?.creationDate)) || 0;
      if (!prior || byDate > 0 || (byDate === 0 && Number(status.id) > Number(prior.id))) latest.set(key, status);
    }
    const checks = [...latest].map(([context, s]) => ({
      checkId: `ado-status:${context}`,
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
      extra: { authorId: raw.createdBy?.id || null, ...(merged ? { mergeSha: raw.lastMergeCommit?.commitId || null } : {}) },
      headRef: stripRef(raw.sourceRefName),
      headSha: raw.lastMergeSourceCommit?.commitId || '',
      baseRef: stripRef(raw.targetRefName),
      baseSha: raw.lastMergeTargetCommit?.commitId || '',
      url: raw.url || `${scheme}://${repo.host}${portPart}/${encodeURIComponent(repo.org)}/${encodeURIComponent(repo.project)}/_git/${encodeURIComponent(repo.repo)}/pullrequest/${raw.pullRequestId}`,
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
      const { headers } = await authContextFor(repo, explicitBinding);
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
        acknowledges: data => hasNativeNumericId(data?.pullRequestId),
      });
      return mapAdoPr(repo, data, { prProfile });
    },
    async updatePr(repo, number, { title, body, state, baseRef, explicitBinding = null, prProfile = {} }) {
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const data = await requestJson(fetchFn, `${base}/pullrequests/${number}?api-version=7.1`, {
        method: 'PATCH',
        headers,
        body: {
          ...(title !== undefined ? { title } : {}),
          ...(body !== undefined ? { description: body } : {}),
          ...(baseRef !== undefined ? { targetRefName: `refs/heads/${assertValidBranchName(baseRef, 'baseRef')}` } : {}),
          ...(state === 'closed' ? { status: 'abandoned' } : (state === 'open' ? { status: 'active' } : {})),
        },
      });
      validateAdoPrRead(number, data, { requireRevision: true });
      return mapAdoPr(repo, data, { prProfile });
    },
    async getPr(repo, number, { explicitBinding = null, prProfile = {} } = {}) {
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const prData = await requestJson(fetchFn, `${base}/pullrequests/${number}?api-version=7.1`, { headers });
      validateAdoPrRead(number, prData);
      const threadsRaw = await requestPaginatedItems(fetchFn, `${base}/pullrequests/${number}/threads?api-version=7.1`, {
        headers,
        mode: 'ado',
        extractItems: d => requireForgeList(d?.value, 'Azure DevOps threads'),
      });
      const statusesRaw = await requestPaginatedItems(fetchFn, `${base}/pullrequests/${number}/statuses?api-version=7.1`, {
        headers,
        mode: 'ado',
        extractItems: d => requireForgeList(d?.value, 'Azure DevOps statuses'),
      });
      const isPrWide = status => status.iterationId == null || status.iterationId === 0 || status.iterationId === '0';
      const headSha = prData.lastMergeSourceCommit?.commitId;
      let currentIteration = null;
      if (headSha && statusesRaw.some(status => !isPrWide(status))) {
        const iterations = await requestPaginatedItems(fetchFn, `${base}/pullrequests/${number}/iterations?api-version=7.1`, {
          headers,
          mode: 'ado',
          extractItems: d => requireForgeList(d?.value, 'Azure DevOps iterations'),
        });
        for (const iteration of iterations) {
          if (iteration?.sourceRefCommit?.commitId === headSha && hasNativeId(iteration)
              && (currentIteration == null || Number(iteration.id) > Number(currentIteration))) {
            currentIteration = iteration.id;
          }
        }
      }
      return mapAdoPr(repo, prData, {
        threadsRaw, prProfile,
        statusesRaw: statusesRaw.filter(status => isPrWide(status)
          || (currentIteration != null && String(status.iterationId) === String(currentIteration))),
      });
    },
    async replyToThread(repo, number, { threadId = null, body, path = null, line = null, explicitBinding = null, checkpoint = runWrite }) {
      const { cred, headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      if (threadId && !/^ado-thr-\d+$/u.test(String(threadId))) {
        const err = new Error(`Invalid ADO threadId "${threadId}": expected ado-thr-<id> or omit threadId for a new thread`);
        err.code = 'unsupported-operation';
        throw err;
      }
      const numericId = threadId ? String(threadId).replace(/^ado-thr-/u, '') : '';
      const url = numericId
        ? `${base}/pullrequests/${number}/threads/${encodeURIComponent(numericId)}/comments?api-version=7.1`
        : `${base}/pullrequests/${number}/threads?api-version=7.1`;
      const threadContext = !numericId ? buildAdoThreadContext(path, line) : undefined;
      const payload = numericId
        ? { content: body, commentType: 'text' }
        : {
            comments: [{ content: body, commentType: 'text' }],
            status: 'active',
            ...(threadContext ? { threadContext } : {}),
          };
      const data = await checkpoint('reply', () => requestJson(fetchFn, url, {
        method: 'POST', headers, body: payload, acknowledges: numericId ? hasNativeId : hasAdoThreadIds,
      }));
      const firstComment = numericId ? data : data.comments[0];
      return {
        commentId: String(firstComment.id),
        threadId: threadId || `ado-thr-${data.id}`,
        ...(path ? { kind: 'inline', path, line: Number.isInteger(line) ? line : null } : {}),
        author: firstComment?.author?.uniqueName || firstComment?.author?.displayName || cred.username || null,
        authorIsBot: Boolean(firstComment?.author?.isContainer),
        body,
        createdAt: firstComment?.publishedDate || data?.publishedDate || new Date().toISOString(),
      };
    },
    async resolveThread(repo, number, { threadId, resolved = true, explicitBinding = null }) {
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const numericId = String(threadId || '').replace(/^ado-thr-/u, '');
      const status = resolved ? 'fixed' : 'active';
      const data = await requestJson(fetchFn, `${base}/pullrequests/${number}/threads/${encodeURIComponent(numericId)}?api-version=7.1`, {
        method: 'PATCH',
        headers,
        body: { status },
      });
      if (!hasNativeId(data) || String(data.id) !== numericId || data.status !== status) {
        throw Object.assign(new Error('Azure DevOps did not confirm the requested thread resolution'), { code: 'forge-invalid-response' });
      }
      return { threadId, resolved: Boolean(resolved) };
    },
    async submitReview(repo, number, { verdict, body = '', comments = [], explicitBinding = null, prAuthor, prAuthorId, checkpoint = runWrite }) {
      const { cred, headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const validComments = (Array.isArray(comments) ? comments : []).map(ic => {
        if (!ic || typeof ic.body !== 'string' || !ic.body.trim()) {
          const err = new Error('ADO review comments require a non-empty body');
          err.code = 'invalid-input';
          throw err;
        }
        return ic;
      });
      if (verdict === 'comment' && !body.trim() && !validComments.length) {
        throw Object.assign(new Error('An Azure DevOps comment review requires a body or inline comment'), { code: 'invalid-input' });
      }
      const revData = verdict === 'comment' ? null : await checkpoint('vote', async () => {
        const scheme = repo.scheme === 'http' ? 'http' : 'https';
        const portPart = repo.port ? `:${repo.port}` : '';
        const connUrl = `${scheme}://${repo.host}${portPart}/${encodeURIComponent(repo.org)}/_apis/connectionData?api-version=7.1-preview`;
        const connData = await requestJson(fetchFn, connUrl, { headers });
        const identity = connData?.authenticatedUser;
        const effectiveReviewerId = identity?.id;
        if (!effectiveReviewerId) {
          const err = new Error('Unable to resolve authenticated Azure DevOps reviewer UUID for prs.review');
          err.code = 'forge-auth-failed';
          throw err;
        }
        const vote = verdict === 'approve' ? 10 : -10;
        return await requestJson(fetchFn, `${base}/pullrequests/${number}/reviewers/${encodeURIComponent(effectiveReviewerId)}?api-version=7.1`, {
          method: 'PUT',
          acknowledges: data => typeof data?.id === 'string' && data.id.toLowerCase() === String(effectiveReviewerId).toLowerCase(),
          headers: {
            ...headers,
            async [scopedCredential](targetUrl, signal) {
              const authorization = await headers[scopedCredential](targetUrl, signal);
              const { authenticatedUser: actual } = await readWriteCredentialIdentity(fetchFn, headers, connUrl, targetUrl, authorization, signal) || {};
              if (!actual?.id || String(actual.id).toLowerCase() !== String(effectiveReviewerId).toLowerCase()) {
                throw Object.assign(new Error('The write credential does not belong to the selected Azure DevOps reviewer'), { code: 'forge-auth-failed' });
              }
              if (verdict === 'approve') {
                assertNotSelfApproval(prAuthor, prAuthorId, actual.uniqueName || actual.providerDisplayName || actual.displayName, actual.id);
              }
              return authorization;
            },
          },
          body: { vote },
        });
      });
      let reviewAuthor = revData?.uniqueName || revData?.displayName || null;
      let authorIsBot = Boolean(revData?.isContainer);
      const createdThreads = [];
      const rememberAuthor = thread => {
        const author = thread?.comments?.[0]?.author;
        reviewAuthor ||= author?.uniqueName || author?.displayName || cred.username || null;
        authorIsBot ||= Boolean(author?.isContainer);
      };
      const commentAuthor = thread => {
        const author = thread?.comments?.[0]?.author;
        return {
          author: author?.uniqueName || author?.displayName || reviewAuthor || 'unknown',
          isBot: author ? Boolean(author.isContainer || thread.comments[0].commentType === 'system') : authorIsBot,
        };
      };
      if (body) {
        const t = await checkpoint('body', () => requestJson(fetchFn, `${base}/pullrequests/${number}/threads?api-version=7.1`, {
          method: 'POST',
          headers,
          acknowledges: hasAdoThreadIds,
          body: { comments: [{ content: body, commentType: 'text' }], status: verdict === 'request-changes' ? 'active' : 'closed' },
        }));
        rememberAuthor(t);
        createdThreads.push({
          threadId: `ado-thr-${t.id}`,
          kind: 'discussion',
          resolved: verdict !== 'request-changes',
          rawStatus: verdict === 'request-changes' ? 'active' : 'closed',
          path: null,
          line: null,
          blocking: verdict === 'request-changes',
          comments: [{
            commentId: String(t.comments[0].id),
            ...commentAuthor(t),
            body,
            createdAt: t?.publishedDate || new Date().toISOString(),
          }],
        });
      }
      for (const [index, ic] of validComments.entries()) {
        const threadContext = buildAdoThreadContext(ic.path, ic.line);
        const isBlocking = ic.blocking !== undefined ? Boolean(ic.blocking) : (verdict === 'request-changes' || Boolean(ic.path));
        const t = await checkpoint(`inline:${index}`, () => requestJson(fetchFn, `${base}/pullrequests/${number}/threads?api-version=7.1`, {
          method: 'POST',
          headers,
          acknowledges: hasAdoThreadIds,
          body: {
            comments: [{ content: ic.body.trim(), commentType: 'text' }],
            status: 'active',
            ...(threadContext ? { threadContext } : {}),
          },
        }));
        rememberAuthor(t);
        createdThreads.push({
          threadId: `ado-thr-${t.id}`,
          kind: ic.path ? 'inline' : 'discussion',
          resolved: false,
          rawStatus: 'active',
          path: ic.path || null,
          line: Number.isInteger(ic.line) ? ic.line : null,
          blocking: isBlocking,
          comments: [{
            commentId: String(t.comments[0].id),
            ...commentAuthor(t),
            body: ic.body.trim(),
            createdAt: t?.publishedDate || new Date().toISOString(),
          }],
        });
      }
      return {
        reviewId: revData ? `ado-rev-${revData.id}` : `ado-comment-review-${createdThreads[0].threadId}`,
        author: reviewAuthor,
        authorIsBot,
        verdict,
        commitSha: reviewCommitSha(revData),
        body,
        createdThreads,
        submittedAt: new Date().toISOString(),
      };
    },
    async mergePr(repo, number, { method = 'squash', commitTitle = null, expectedHeadSha = null, explicitBinding = null }) {
      const { headers } = await authContextFor(repo, explicitBinding);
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
      const merged = data?.status === 'completed';
      if (merged) validateAdoPrRead(number, data);
      return { merged, sha: data?.lastMergeCommit?.commitId || null, message: 'completed' };
    },
  };
}

/**
 * Stateless self-hosted Gitea / Forgejo adapter supporting custom ports and sub-path mounts.
 */
function createGiteaAdapter({ fetchFn = globalThis.fetch, accountBindings = {}, resolveVaultCredential } = {}) {
  const authContextFor = (repo, explicitBinding) =>
    createAuthContext(repo, explicitBinding, { accountBindings, resolveVaultCredential });
  const isCommentResolved = comment => Boolean(comment.resolved || comment.resolver);
  const reviewStates = new Set(['APPROVED', 'REQUEST_CHANGES', 'COMMENT', 'REQUEST_REVIEW', 'PENDING']);

  function isGiteaWipTitle(title) {
    return /^(?:\[?wip\]?|draft)\s*:/iu.test(String(title || '').trim());
  }

  function mapGiteaPr(repo, raw, { reviewsRaw = [], reviewCommentsRaw = [], commentsRaw = [], statusesRaw = [], prProfile = {} } = {}) {
    const merged = hasMergeConfirmation(raw);
    const reviews = (Array.isArray(reviewsRaw) ? reviewsRaw : []).map(r => ({
      reviewId: String(r.id),
      author: r.user?.login || 'unknown',
      isBot: Boolean(r.user?.is_bot),
      verdict: r.dismissed === true ? 'dismissed' : r.state,
      commitSha: reviewCommitSha(r),
      body: r.body || '',
      submittedAt: r.submitted_at || raw.updated_at,
    }));
    const inlineThreads = (Array.isArray(reviewCommentsRaw) ? reviewCommentsRaw : []).map(c => ({
      threadId: `gt-rev-thr-${c.id}`,
      sourceReviewId: c.sourceReviewId,
      kind: 'inline',
      resolved: isCommentResolved(c),
      path: c.path || null,
      line: Number.isInteger(c.line) ? c.line : (Number.isInteger(c.position) ? c.position : (Number.isInteger(c.original_position) ? c.original_position : null)),
      originalLine: c.original_position,
      comments: [{
        commentId: String(c.id),
        author: c.user?.login || 'unknown',
        isBot: Boolean(c.user?.is_bot),
        body: c.body || '',
        createdAt: c.created_at || raw.updated_at,
      }],
    }));
    const discussionThreads = (Array.isArray(commentsRaw) ? commentsRaw : []).map(c => ({
      threadId: `gt-disc-${c.id}`,
      kind: 'discussion',
      resolved: isCommentResolved(c),
      blocking: false,
      path: null,
      line: null,
      comments: [{
        commentId: String(c.id),
        author: c.user?.login || 'unknown',
        isBot: Boolean(c.user?.is_bot),
        body: c.body || '',
        createdAt: c.created_at || raw.updated_at,
      }],
    }));
    // Gitea returns historical commit statuses newest-first; keep only the latest status per context!
    const latestStatusByContext = new Map();
    for (const s of (Array.isArray(statusesRaw) ? statusesRaw : [])) {
      const ctx = String(s.context || 'gitea-status');
      const existing = latestStatusByContext.get(ctx);
      if (!existing) {
        latestStatusByContext.set(ctx, s);
      } else {
        const curTs = Date.parse(s.updated_at || s.created_at || '') || 0;
        const prevTs = Date.parse(existing.updated_at || existing.created_at || '') || 0;
        if (curTs > prevTs || (curTs === prevTs && Number(s.id || 0) > Number(existing.id || 0))) {
          latestStatusByContext.set(ctx, s);
        }
      }
    }
    const checks = [...latestStatusByContext.values()].map(s => ({
      checkId: `gt-status:${s.context || s.name || 'commit-status'}`,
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
      draft: Boolean(raw.draft || raw.work_in_progress || isGiteaWipTitle(raw.title)),
      author: raw.user?.login || 'unknown',
      extra: { authorId: raw.user?.id ?? null, ...(merged ? { mergeSha: raw.merge_commit_sha || null } : {}) },
      headRef: raw.head?.ref || '',
      headSha: raw.head?.sha || '',
      baseRef: raw.base?.ref || '',
      baseSha: raw.base?.sha || '',
      url: raw.html_url || '',
      mergeable: raw.mergeable !== false,
      checks,
      threads: [...inlineThreads, ...discussionThreads],
      reviews,
      prProfile,
      updatedAt: raw.updated_at || new Date().toISOString(),
    });
  }

  return {
    forgeKind: 'gitea',
    async openPr(repo, { title, body = '', headRef, baseRef, draft = false, explicitBinding = null, prProfile = {} }) {
      const safeHead = assertValidBranchName(headRef, 'headRef');
      const safeBase = assertValidBranchName(baseRef, 'baseRef');
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const effectiveTitle = draft && !isGiteaWipTitle(title) ? `WIP: ${title}` : title;
      const data = await requestJson(fetchFn, `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/pulls`, {
        method: 'POST',
        headers,
        body: { title: effectiveTitle, body, head: safeHead, base: safeBase },
        acknowledges: data => hasNativeNumericId(data?.number),
      });
      const mapped = mapGiteaPr(repo, data, { prProfile });
      if (draft && !mapped.draft) {
        const err = new Error('Gitea instance did not honor WIP/draft PR state');
        err.code = 'unsupported-operation';
        throw err;
      }
      return mapped;
    },
    async updatePr(repo, number, { title, body, state, baseRef, explicitBinding = null, prProfile = {} }) {
      const { headers } = await authContextFor(repo, explicitBinding);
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
      validateGitHubStylePrRead('Gitea', number, data, { requireRevision: true });
      return mapGiteaPr(repo, data, { prProfile });
    },
    async getPr(repo, number, { explicitBinding = null, prProfile = {} } = {}) {
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const prData = await requestJson(fetchFn, `${root}/pulls/${number}`, { headers });
      validateGitHubStylePrRead('Gitea', number, prData);
      const reviewsRaw = await requestPaginatedItems(fetchFn, `${root}/pulls/${number}/reviews`, {
        headers,
        extractItems(data) {
          if (!Array.isArray(data) || data.some(review =>
            !hasNativeId(review) || !reviewStates.has(review.state)
          )) {
            throw Object.assign(new Error('Gitea returned an invalid pull request review list'), { code: 'forge-invalid-response' });
          }
          return data;
        },
      });
      const reviewCommentsRaw = [];
      for (const rev of reviewsRaw) {
        if (rev?.id === undefined || rev?.id === null) continue;
        const revComments = await requestPaginatedItems(fetchFn, `${root}/pulls/${number}/reviews/${encodeURIComponent(rev.id)}/comments`, {
          headers, extractItems: data => requireForgeList(data, 'Gitea review comments'),
        });
        reviewCommentsRaw.push(...revComments.map(comment => ({ ...comment, sourceReviewId: rev.id })));
      }
      const commentsRaw = await requestPaginatedItems(fetchFn, `${root}/issues/${number}/comments`, { headers });
      const statusesRaw = prData.head?.sha
        ? await requestPaginatedItems(fetchFn, `${root}/commits/${encodeURIComponent(prData.head.sha)}/statuses`, {
            headers, extractItems: data => requireForgeList(Array.isArray(data) ? data : data?.statuses, 'Gitea commit statuses'),
          })
        : [];
      return mapGiteaPr(repo, prData, { reviewsRaw, reviewCommentsRaw, commentsRaw, statusesRaw, prProfile });
    },
    async replyToThread(repo, number, { threadId = null, body, path = null, line = null, commitId = null, explicitBinding = null, checkpoint = runWrite }) {
      const { cred, headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;

      if (!threadId && path) {
        if (!Number.isInteger(line) || line < 1) {
          const err = new Error('Gitea anchored inline comments require path and positive integer line');
          err.code = 'invalid-input';
          throw err;
        }
        const data = await checkpoint('reply', () => requestJson(fetchFn, `${root}/pulls/${number}/reviews`, {
          method: 'POST',
          headers,
          acknowledges: hasNativeId,
          body: {
            event: 'COMMENT',
            body: '',
            ...(commitId ? { commit_id: commitId } : {}),
            comments: [{ path, new_position: line, body }],
          },
        }));
        let postedComment = null;
        if (data?.id !== undefined && data?.id !== null) {
          const revComments = await requestPaginatedItems(fetchFn, `${root}/pulls/${number}/reviews/${encodeURIComponent(data.id)}/comments`, { headers }).catch(() => []);
          postedComment = revComments.find(c => hasNativeId(c) && c.path === path && (c.line === line || c.position === line || c.body === body)) || null;
        }
        const nativeCommentId = postedComment?.id;
        const fallbackId = `gt-rev-pending-${data.id}`;
        return {
          commentId: String(nativeCommentId ?? fallbackId),
          threadId: nativeCommentId != null ? `gt-rev-thr-${nativeCommentId}` : fallbackId,
          sourceReviewId: data?.id,
          pendingDiscovery: nativeCommentId == null && data?.id != null,
          kind: 'inline',
          path: postedComment?.path || path,
          line: Number.isInteger(postedComment?.line) ? postedComment.line : line,
          author: postedComment?.user?.login || data?.user?.login || cred.username || null,
          authorIsBot: Boolean(postedComment?.user?.is_bot ?? data?.user?.is_bot),
          body: postedComment?.body || body,
          createdAt: postedComment?.created_at || data?.submitted_at || new Date().toISOString(),
        };
      }

      if (threadId && threadId !== 'discussion' && !String(threadId).startsWith('gt-disc-')) {
        const err = new Error(`Gitea REST API does not support replying inside existing inline review thread "${threadId}"; omit threadId to post a top-level discussion comment`);
        err.code = 'unsupported-operation';
        throw err;
      }

      const data = await checkpoint('reply', () => requestJson(fetchFn, `${root}/issues/${number}/comments`, {
        method: 'POST',
        headers,
        acknowledges: hasNativeId,
        body: { body },
      }));
      return {
        commentId: String(data.id),
        threadId: `gt-disc-${data.id}`,
        author: data?.user?.login || cred.username || null,
        authorIsBot: Boolean(data?.user?.is_bot),
        body: data?.body || body,
        createdAt: data?.created_at || new Date().toISOString(),
      };
    },
    async resolveThread(repo, number, { threadId, resolved = true, explicitBinding = null }) {
      if (!/^gt-(?:disc|rev-thr)-\d+$/u.test(threadId)) {
        throw Object.assign(new Error('Refresh the pull request to obtain a stable Gitea thread ID before resolving it'), { code: 'unsupported-operation' });
      }
      const { headers } = authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const inline = /^gt-rev-thr-(\d+)$/u.exec(threadId);
      if (inline) {
        try {
          const { status } = await requestJsonWithMeta(fetchFn, `${root}/pulls/comments/${inline[1]}/${resolved ? 'resolve' : 'unresolve'}`, {
            method: 'POST', headers,
          });
          if (status !== 204) {
            throw Object.assign(new Error('Gitea did not confirm the requested thread resolution'), { code: 'forge-invalid-response' });
          }
          return { threadId, resolved: Boolean(resolved) };
        } catch (err) {
          if (![404, 405, 501].includes(err?.status)) throw err;
        }
      }
      await requestJson(fetchFn, `${root}/pulls/${number}`, { headers });
      // Normalized fallback persisted by stable threadId in Gateway store when Gitea lacks native thread resolution.
      return { threadId, resolved: Boolean(resolved), fallbackNormalized: true };
    },
    async submitReview(repo, number, { verdict, body = '', comments = [], commitId = null, explicitBinding = null, prAuthor, prAuthorId, checkpoint = runWrite }) {
      const { cred, headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const formattedComments = (Array.isArray(comments) ? comments : []).map(c => {
        if (!c || typeof c.body !== 'string' || !c.body.trim() || !c.path || !Number.isInteger(c.line) || c.line < 1) {
          const err = new Error('Gitea inline review comments require path, positive integer line, and non-empty body');
          err.code = 'invalid-input';
          throw err;
        }
        return { path: c.path, new_position: c.line, body: c.body.trim() };
      });
      const event = verdict === 'approve' ? 'APPROVED' : (verdict === 'request-changes' ? 'REQUEST_CHANGES' : 'COMMENT');
      const data = await checkpoint('review', () => requestJson(fetchFn, `${root}/pulls/${number}/reviews`, {
        method: 'POST',
        acknowledges: hasNativeId,
        headers: verdict === 'approve' ? approvalHeaders(fetchFn, headers, `${base}/user`, prAuthor, prAuthorId) : headers,
        body: {
          event,
          body,
          ...(commitId ? { commit_id: commitId } : {}),
          ...(formattedComments.length > 0 ? { comments: formattedComments } : {}),
        },
      }));
      const author = data?.user?.login || cred.username || null;
      const authorIsBot = Boolean(data?.user?.is_bot);
      const reviewId = String(data.id);
      const reviewAnchors = formattedComments.map((comment, index) => ({
        path: comment.path, line: comment.new_position, body: comment.body, blocking: comments[index]?.blocking,
      }));
      let createdThreads = [];
      if (formattedComments.length > 0 && data?.id !== undefined && data?.id !== null) {
        const postedComments = await requestPaginatedItems(fetchFn, `${root}/pulls/${number}/reviews/${encodeURIComponent(data.id)}/comments`, { headers }).catch(() => []);
        createdThreads = postedComments.filter(hasNativeId).map(c => {
          const line = [c.line, c.position, c.original_position].find(Number.isInteger) ?? null;
          const resolved = isCommentResolved(c);
          return {
            threadId: `gt-rev-thr-${c.id}`,
            sourceReviewId: reviewId,
            kind: 'inline',
            resolved,
            rawStatus: resolved ? 'resolved' : 'active',
            path: c.path || null,
            line,
            originalLine: c.original_position,
            blocking: verdict === 'request-changes' || !resolved,
            comments: [{
              commentId: String(c.id),
              author: c.user?.login || author || 'unknown',
              isBot: Boolean(c.user?.is_bot ?? authorIsBot),
              body: c.body || '',
              createdAt: c.created_at || data?.submitted_at || new Date().toISOString(),
            }],
          };
        });
      }
      return {
        reviewId,
        author,
        authorIsBot,
        verdict,
        commitSha: reviewCommitSha(data),
        body,
        createdThreads: applySubmittedBlockingFlags(createdThreads, reviewId, reviewAnchors),
        reviewAnchors,
        submittedAt: data?.submitted_at || new Date().toISOString(),
      };
    },
    async mergePr(repo, number, { method = 'squash', commitTitle = null, expectedHeadSha = null, explicitBinding = null }) {
      const { headers } = await authContextFor(repo, explicitBinding);
      const base = buildApiBaseUrl(repo);
      const root = `${base}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}`;
      const Do = method === 'squash' ? 'squash' : (method === 'rebase' ? 'rebase' : 'merge');
      const result = await requestJson(fetchFn, `${root}/pulls/${number}/merge`, {
        method: 'POST',
        headers,
        body: {
          Do,
          ...(commitTitle ? { merge_title_field: commitTitle } : {}),
          ...(expectedHeadSha ? { head_commit_id: expectedHeadSha } : {}),
          delete_branch_after_merge: true,
        },
      });
      if (result?.merged === true) return { merged: true, sha: result.sha || null };
      try {
        const afterPr = await requestJson(fetchFn, `${root}/pulls/${number}`, { headers });
        validateGitHubStylePrRead('Gitea', number, afterPr);
        return { merged: hasMergeConfirmation(afterPr), sha: afterPr?.merge_commit_sha || null };
      } catch {
        return { merged: false, message: 'Could not verify the pull request state after the merge request' };
      }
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
    resolveAccountBinding: (repo, options) => resolveVaultAccountBinding(repo, accountBindings, options),
    listForgeKinds: () => [...adapters.keys()],
  };
}
