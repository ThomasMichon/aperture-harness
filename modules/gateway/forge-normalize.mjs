// Phase 8.2: Canonical Multi-Forge Repository Normalization, Vault Binding Precedence & PR Identity.
// Realizes a single forge-agnostic repository & pull-request identity substrate across:
//   - GitHub (personal, Enterprise Managed Users / EMU, GitHub Enterprise Server / GHE)
//   - Azure DevOps (dev.azure.com, *.visualstudio.com, ssh.dev.azure.com v3)
//   - Self-hosted Gitea / Forgejo (preserving non-default ports & case-sensitive sub-paths)
// Zero ambient auth switching: every operation resolves a scoped Aperture Vault accountBinding
// strictly per `repoKey` via deterministic 4-level precedence.

export const FORGE_SCHEMA_VERSION = 1;

export const ALLOWED_FORGE_KINDS = Object.freeze(new Set(['github', 'ado', 'gitea']));
export const ALLOWED_REPO_ROLES = Object.freeze(new Set(['primary', 'library', 'harness', 'reference', 'managed-worktree', 'isolated-container']));
export const ALLOWED_VISIBILITIES = Object.freeze(new Set(['public', 'internal', 'private']));
export const ALLOWED_MERGE_POLICIES = Object.freeze(new Set(['self-merge', 'consent-gated', 'human-only']));
export const ALLOWED_MERGE_METHODS = Object.freeze(new Set(['squash', 'merge', 'rebase']));

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/iu;
const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/u;
const SAFE_VAULT_BINDING_RE = /^[a-z0-9][a-z0-9._:/@-]{1,127}$/iu;
const RAW_SECRET_RE = /(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|bearer\s+\S+|basic\s+\S+)/iu;

function assertSafeSegment(val, label) {
  if (typeof val !== 'string' || !SAFE_SEGMENT_RE.test(val) || val === '.' || val === '..') {
    throw new Error(`Invalid ${label} path segment: "${String(val)}"`);
  }
  return val;
}

export function assertSafeVaultBindingId(val, label = 'accountBinding') {
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`${label} must be a non-empty Aperture Vault binding identifier`);
  }
  const trimmed = val.trim();
  if (RAW_SECRET_RE.test(trimmed)) {
    throw new Error(`${label} must reference a Vault binding ID, never an inline secret or token`);
  }
  if (!SAFE_VAULT_BINDING_RE.test(trimmed) || trimmed.includes('..') || trimmed.includes('://')) {
    throw new Error(`Invalid ${label} reference "${trimmed}": expected Vault binding identifier (e.g. vault:github/personal)`);
  }
  return trimmed;
}

function defaultPortForScheme(protocol) {
  if (protocol === 'https:') return 443;
  if (protocol === 'http:') return 80;
  if (protocol === 'ssh:') return 22;
  return null;
}

function buildCanonicalCloneUrl({ forgeKind, host, port, basePath, org, project, owner, repo, scheme = 'https' }) {
  const defaultPort = defaultPortForScheme(`${scheme}:`);
  const hostPort = port !== null && port !== defaultPort ? `${host}:${port}` : host;
  if (forgeKind === 'ado') {
    return `${scheme}://${hostPort}/${org}/${project}/_git/${repo}`;
  }
  const base = basePath ? basePath : '';
  return `${scheme}://${hostPort}${base}/${owner}/${repo}.git`;
}

/**
 * Normalizes a repository specifier (canonical `repoKey`, HTTPS/HTTP/SSH URL, SCP SSH remote,
 * `owner/repo` shorthand, or structured object) into one canonical repository identity descriptor:
 *   - GitHub: `github:<host>[:port]/<owner>/<repo>`
 *   - Azure DevOps: `ado:<host>[:port]/<org>/<project>/<repo>`
 *   - Gitea/Forgejo: `gitea:<host>[:port][/<basePath>]/<owner>/<repo>`
 *
 * Case-insensitive identity components (`forgeKind`, `host`, `owner`/`org`/`project`, `repo`) are
 * folded to lowercase while self-hosted `basePath` mount segments preserve exact case so distinct
 * case-sensitive instances never collide. Scheme-default ports (`:443` for https, `:80` for http,
 * `:22` for ssh) are omitted while all non-default ports are retained. Embedded URL credentials
 * are always stripped from `cloneUrl` and `repoKey`.
 */
export function normalizeForgeRepo(input, {
  defaultForgeKind = 'github',
  defaultHost = 'github.com',
  cloneScheme = 'https',
} = {}) {
  if (!input) {
    throw new Error('normalizeForgeRepo requires a canonical repoKey, repository URL, owner/repo slug, or structured object');
  }

  if (typeof input === 'object' && !Array.isArray(input)) {
    const forgeKind = String(input.forgeKind || defaultForgeKind).trim().toLowerCase();
    if (!ALLOWED_FORGE_KINDS.has(forgeKind)) {
      throw new Error(`Unsupported forgeKind "${forgeKind}" (expected github|ado|gitea)`);
    }
    const rawHost = String(input.host || (forgeKind === 'ado' ? 'dev.azure.com' : defaultHost)).trim().toLowerCase();
    if (!SAFE_HOST_RE.test(rawHost)) throw new Error(`Invalid forge host: "${rawHost}"`);
    const portNum = input.port !== undefined && input.port !== null && input.port !== '' ? Number(input.port) : null;
    if (portNum !== null && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)) {
      throw new Error(`Invalid forge port: "${String(input.port)}"`);
    }
    const hostPort = portNum !== null ? `${rawHost}:${portNum}` : rawHost;

    if (forgeKind === 'ado') {
      const org = assertSafeSegment(String(input.org || input.owner || '').trim(), 'ado org').toLowerCase();
      const project = assertSafeSegment(String(input.project || '').trim(), 'ado project').toLowerCase();
      const repo = assertSafeSegment(String(input.repo || '').trim().replace(/\.git$/iu, ''), 'ado repo').toLowerCase();
      const instance = hostPort;
      const slug = `${org}/${project}/${repo}`;
      const repoKey = `ado:${instance}/${slug}`;
      return {
        repoKey,
        forgeKind: 'ado',
        instance,
        host: rawHost,
        port: portNum,
        basePath: null,
        namespace: `${org}/${project}`,
        org,
        project,
        owner: org,
        repo,
        slug,
        cloneUrl: buildCanonicalCloneUrl({ forgeKind: 'ado', host: rawHost, port: portNum, org, project, repo, scheme: cloneScheme }),
      };
    }

    const baseSegs = typeof input.basePath === 'string' && input.basePath.trim()
      ? input.basePath.trim().replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean).map(s => assertSafeSegment(s, 'basePath'))
      : [];
    const owner = assertSafeSegment(String(input.owner || input.org || '').trim(), 'owner').toLowerCase();
    const repo = assertSafeSegment(String(input.repo || '').trim().replace(/\.git$/iu, ''), 'repo').toLowerCase();
    const basePath = baseSegs.length > 0 ? `/${baseSegs.join('/')}` : null;
    const instance = basePath ? `${hostPort}${basePath}` : hostPort;
    const slug = `${owner}/${repo}`;
    const repoKey = `${forgeKind}:${instance}/${slug}`;
    return {
      repoKey,
      forgeKind,
      instance,
      host: rawHost,
      port: portNum,
      basePath,
      namespace: owner,
      org: null,
      project: null,
      owner,
      repo,
      slug,
      cloneUrl: buildCanonicalCloneUrl({ forgeKind, host: rawHost, port: portNum, basePath, owner, repo, scheme: cloneScheme }),
    };
  }

  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('normalizeForgeRepo input must be a non-empty string or object');
  }
  const raw = input.trim();
  if (RAW_SECRET_RE.test(raw)) {
    throw new Error('Repository specifier must not contain an inline secret or token');
  }

  // 1. Canonical `<forge>:<instance>/<path...>`
  const prefixedMatch = /^(github|ado|gitea):([^/\s]+)\/(.+)$/iu.exec(raw);
  if (prefixedMatch) {
    const forgeKind = prefixedMatch[1].toLowerCase();
    const inst = prefixedMatch[2].toLowerCase();
    const [hostPart, portPart] = inst.split(':');
    const port = portPart ? Number(portPart) : null;
    const parts = prefixedMatch[3].replace(/\.git$/iu, '').replace(/\/+$/u, '').split('/').filter(Boolean);
    if (forgeKind === 'ado') {
      if (parts.length !== 3) {
        throw new Error(`Invalid ADO repoKey "${raw}": expected ado:<host>/<org>/<project>/<repo>`);
      }
      return normalizeForgeRepo({ forgeKind: 'ado', host: hostPart, port, org: parts[0], project: parts[1], repo: parts[2] }, { cloneScheme });
    }
    if (parts.length < 2) {
      throw new Error(`Invalid ${forgeKind} repoKey "${raw}": expected ${forgeKind}:<host>[/<basePath>]/<owner>/<repo>`);
    }
    const repo = parts[parts.length - 1];
    const owner = parts[parts.length - 2];
    const basePath = parts.length > 2 ? parts.slice(0, -2).join('/') : null;
    return normalizeForgeRepo({ forgeKind, host: hostPart, port, basePath, owner, repo }, { cloneScheme });
  }

  // 2. SCP-style SSH remote (`<user>@<host>:org/repo.git`, `<user>@<ado-host>:v3/org/proj/repo`)
  const scpMatch = /^(?:[^@\s]+@)?([a-z0-9.-]+):([^/\s].*)$/iu.exec(raw);
  if (scpMatch && !raw.includes('://')) {
    const host = scpMatch[1].toLowerCase();
    const pathParts = scpMatch[2].replace(/\.git$/iu, '').replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
    if (host === 'ssh.dev.azure.com' && pathParts[0] === 'v3' && pathParts.length === 4) {
      return normalizeForgeRepo({ forgeKind: 'ado', host: 'dev.azure.com', org: pathParts[1], project: pathParts[2], repo: pathParts[3] }, { cloneScheme });
    }
    const inferredForge = host.includes('github') ? 'github' : (host.includes('azure.com') || host.includes('visualstudio.com') ? 'ado' : defaultForgeKind);
    if (inferredForge === 'ado' && pathParts.length >= 3) {
      return normalizeForgeRepo({ forgeKind: 'ado', host, org: pathParts[0], project: pathParts[1], repo: pathParts[2] }, { cloneScheme });
    }
    if (pathParts.length < 2) throw new Error(`Cannot parse SSH repository remote "${raw}"`);
    const repo = pathParts[pathParts.length - 1];
    const owner = pathParts[pathParts.length - 2];
    const basePath = pathParts.length > 2 ? pathParts.slice(0, -2).join('/') : null;
    return normalizeForgeRepo({ forgeKind: inferredForge, host, basePath, owner, repo }, { cloneScheme });
  }

  // 3. Full URL (`https://`, `http://`, `ssh://`) — strip userinfo & omit only scheme default ports!
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(raw)) {
    let parsed;
    try { parsed = new URL(raw); } catch {
      throw new Error(`Invalid repository URL: "${raw}"`);
    }
    const host = parsed.hostname.toLowerCase();
    const rawPort = parsed.port ? Number(parsed.port) : null;
    const defPort = defaultPortForScheme(parsed.protocol);
    const port = rawPort !== null && rawPort !== defPort ? rawPort : null;
    const scheme = parsed.protocol === 'http:' ? 'http' : 'https';
    const segs = parsed.pathname.replace(/\.git$/iu, '').replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
    if (host === 'ssh.dev.azure.com' && segs[0] === 'v3' && segs.length === 4) {
      return normalizeForgeRepo({ forgeKind: 'ado', host: 'dev.azure.com', port, org: segs[1], project: segs[2], repo: segs[3] }, { cloneScheme: 'https' });
    }
    if (host === 'dev.azure.com' || host.endsWith('.visualstudio.com')) {
      const gitIdx = segs.indexOf('_git');
      if (host === 'dev.azure.com' && gitIdx >= 2 && segs[gitIdx + 1]) {
        return normalizeForgeRepo({ forgeKind: 'ado', host: 'dev.azure.com', port, org: segs[0], project: segs[1], repo: segs[gitIdx + 1] }, { cloneScheme: scheme });
      }
      if (host.endsWith('.visualstudio.com') && gitIdx >= 1 && segs[gitIdx + 1]) {
        const org = host.slice(0, -'.visualstudio.com'.length);
        return normalizeForgeRepo({ forgeKind: 'ado', host: 'dev.azure.com', port, org, project: segs[0], repo: segs[gitIdx + 1] }, { cloneScheme: scheme });
      }
      throw new Error(`Unsupported Azure DevOps repository URL shape: "${raw}"`);
    }
    const inferredForge = host === 'github.com' || host.endsWith('.github.com') ? 'github' : (defaultForgeKind === 'ado' ? 'gitea' : defaultForgeKind);
    if (segs.length < 2) throw new Error(`Repository URL missing owner/repo path: "${raw}"`);
    const repo = segs[segs.length - 1];
    const owner = segs[segs.length - 2];
    const basePath = segs.length > 2 ? segs.slice(0, -2).join('/') : null;
    return normalizeForgeRepo({ forgeKind: inferredForge, host, port, basePath, owner, repo }, { cloneScheme: scheme });
  }

  // 4. Shorthand `owner/repo` (or ADO `org/project/repo`)
  const plainParts = raw.replace(/\.git$/iu, '').replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
  if (defaultForgeKind === 'ado' && plainParts.length === 3) {
    return normalizeForgeRepo({
      forgeKind: 'ado',
      host: defaultHost === 'github.com' ? 'dev.azure.com' : defaultHost,
      org: plainParts[0],
      project: plainParts[1],
      repo: plainParts[2],
    }, { cloneScheme });
  }
  if (plainParts.length === 2) {
    return normalizeForgeRepo({ forgeKind: defaultForgeKind, host: defaultHost, owner: plainParts[0], repo: plainParts[1] }, { cloneScheme });
  }
  throw new Error(`Cannot normalize repository identifier "${raw}": expected canonical repoKey, URL, or owner/repo`);
}

/**
 * Deterministic 4-level Aperture Vault `accountBinding` resolution (zero ambient auth switching):
 *   1. Exact `repoKey` (`github:github.com/org/repo`)
 *   2. Owner/org wildcard (`<forge>:<instance>/<owner>/*` or ADO `<forge>:<instance>/<org>/<project>/*` > `<forge>:<instance>/<org>/*`)
 *   3. Instance (`<forge>:<instance>`)
 *   4. Forge default (`<forge>:*` > `default`)
 */
export function resolveVaultAccountBinding(repoInput, bindings = {}, { explicitBinding = null } = {}) {
  const desc = typeof repoInput === 'object' && repoInput?.repoKey ? repoInput : normalizeForgeRepo(repoInput);
  if (typeof explicitBinding === 'string' && explicitBinding.trim()) {
    const clean = assertSafeVaultBindingId(explicitBinding, 'explicitBinding');
    return {
      ok: true,
      repoKey: desc.repoKey,
      bindingId: clean,
      matchedRule: 'explicit-repo-descriptor',
      isolated: true,
    };
  }
  const map = bindings && typeof bindings === 'object' ? bindings : {};
  const candidates = [
    desc.repoKey,
    ...(desc.forgeKind === 'ado'
      ? [`ado:${desc.instance}/${desc.org}/${desc.project}/*`, `ado:${desc.instance}/${desc.org}/*`]
      : [`${desc.forgeKind}:${desc.instance}/${desc.owner}/*`]),
    `${desc.forgeKind}:${desc.instance}`,
    `${desc.forgeKind}:*`,
    'default',
  ];
  for (const rule of candidates) {
    if (Object.hasOwn(map, rule) && typeof map[rule] === 'string' && map[rule].trim()) {
      const bindingId = assertSafeVaultBindingId(map[rule], `accountBindings["${rule}"]`);
      return {
        ok: true,
        repoKey: desc.repoKey,
        bindingId,
        matchedRule: rule,
        isolated: true,
      };
    }
  }
  return {
    ok: false,
    code: 'vault-binding-unconfigured',
    repoKey: desc.repoKey,
    forgeKind: desc.forgeKind,
    instance: desc.instance,
    bindingId: null,
    matchedRule: null,
    message: `No Aperture Vault accountBinding configured for "${desc.repoKey}". Configure a scoped Vault binding for "${desc.repoKey}", "${desc.forgeKind}:${desc.instance}/${desc.owner}/*", or "${desc.forgeKind}:${desc.instance}".`,
  };
}

/**
 * Produces the canonical Pull Request ID across all three forges:
 *   - GitHub: `github:<instance>:<owner>/<repo>#<n>`
 *   - ADO: `ado:<instance>:<org>/<project>/<repo>#<n>`
 *   - Gitea: `gitea:<instance>:<owner>/<repo>#<n>`
 */
export function normalizePrId(repoInput, prNumber, opts = {}) {
  const num = Number(prNumber);
  if (!Number.isInteger(num) || num < 1) {
    throw new Error(`Invalid pull request number: "${String(prNumber)}"`);
  }
  const desc = typeof repoInput === 'object' && repoInput?.repoKey ? repoInput : normalizeForgeRepo(repoInput, opts);
  return {
    prId: `${desc.forgeKind}:${desc.instance}:${desc.slug}#${num}`,
    repoKey: desc.repoKey,
    forgeKind: desc.forgeKind,
    instance: desc.instance,
    slug: desc.slug,
    number: num,
    repo: desc,
  };
}

export function parsePrId(prId) {
  if (typeof prId !== 'string' || !prId.trim()) {
    throw new Error(`Invalid prId: "${String(prId)}"`);
  }
  const trimmed = prId.trim();
  const hashIdx = trimmed.lastIndexOf('#');
  if (hashIdx === -1) throw new Error(`Invalid canonical prId "${prId}": missing #<number>`);
  const num = Number(trimmed.slice(hashIdx + 1));
  if (!Number.isInteger(num) || num < 1) throw new Error(`Invalid PR number in prId "${prId}"`);
  const head = trimmed.slice(0, hashIdx);
  const firstColon = head.indexOf(':');
  if (firstColon === -1) throw new Error(`Invalid canonical prId "${prId}": missing forge prefix`);
  const forgeKind = head.slice(0, firstColon).toLowerCase();
  if (!ALLOWED_FORGE_KINDS.has(forgeKind)) throw new Error(`Unsupported forge in prId "${prId}"`);
  const rest = head.slice(firstColon + 1);
  // Find the colon separating `<instance>` from `<slug>` (skipping optional `:port` digits inside instance!).
  let splitIdx = -1;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] !== ':') continue;
    const after = rest.slice(i + 1);
    if (/^\d+(?:\/|$)/u.test(after)) continue; // host:port inside instance
    splitIdx = i;
    break;
  }
  if (splitIdx === -1) throw new Error(`Invalid canonical prId "${prId}": missing :<slug> separator`);
  const instance = rest.slice(0, splitIdx);
  const slug = rest.slice(splitIdx + 1);
  const repo = normalizeForgeRepo(`${forgeKind}:${instance}/${slug}`);
  return normalizePrId(repo, num);
}

/**
 * Enforces public vs. private isolation on cross-repository links:
 * - Bidirectional links are permitted only when both repos share the same visibility boundary.
 * - Private/internal downstream artifacts may link to public upstream artifacts.
 * - Public artifacts must NEVER receive links, IDs, or context pointing to private/internal repos!
 */
export function checkCrossRepoLinkVisibility({ sourceVisibility = 'private', targetVisibility = 'private' } = {}) {
  const src = String(sourceVisibility || 'private').trim().toLowerCase();
  const dst = String(targetVisibility || 'private').trim().toLowerCase();
  if (!ALLOWED_VISIBILITIES.has(src)) throw new Error(`Invalid sourceVisibility "${src}"`);
  if (!ALLOWED_VISIBILITIES.has(dst)) throw new Error(`Invalid targetVisibility "${dst}"`);
  if (src === 'public' && dst !== 'public') {
    return {
      allowed: false,
      bidirectional: false,
      reason: `Public artifact cannot link to ${dst} repository (public-vs-private isolation violation)`,
    };
  }
  return {
    allowed: true,
    bidirectional: src === dst,
    reason: src === dst ? 'same-visibility-boundary' : 'private-to-public-unidirectional-only',
  };
}

export function normalizePrProfile(raw = {}) {
  const p = raw && typeof raw === 'object' ? raw : {};
  const mergePolicy = ALLOWED_MERGE_POLICIES.has(String(p.mergePolicy || '').toLowerCase())
    ? String(p.mergePolicy).toLowerCase()
    : 'consent-gated';
  const mergeMethod = ALLOWED_MERGE_METHODS.has(String(p.mergeMethod || '').toLowerCase())
    ? String(p.mergeMethod).toLowerCase()
    : 'squash';
  const requiredChecks = Array.isArray(p.requiredChecks)
    ? [...new Set(p.requiredChecks.filter(c => typeof c === 'string' && c.trim()).map(c => c.trim()))]
    : [];
  const requiredApprovals = Number.isInteger(p.requiredApprovals) && p.requiredApprovals >= 0 ? p.requiredApprovals : 0;
  return {
    mergePolicy,
    mergeMethod,
    requiredChecks,
    requiredApprovals,
    requireZeroBlockingThreads: p.requireZeroBlockingThreads !== false,
    allowSelfApproval: false, // Self-approval is unconditionally forbidden across all profiles.
    aiAttributionMode: typeof p.aiAttributionMode === 'string' && p.aiAttributionMode.trim() ? p.aiAttributionMode.trim() : 'disclose-to-other-parties',
  };
}

export function assertValidBranchName(branch, label = 'branch') {
  if (typeof branch !== 'string' || !SAFE_BRANCH_RE.test(branch.trim()) || branch.includes('..') || branch.endsWith('/') || branch.endsWith('.lock')) {
    throw new Error(`Invalid ${label}: "${String(branch)}"`);
  }
  return branch.trim();
}
