// Phase 8.2: Canonical Multi-Forge Repository Normalization, Vault Binding Precedence & PR Identity.
// Realizes a single forge-agnostic repository & pull-request identity substrate across:
//   - GitHub (personal, Enterprise Managed Users / EMU, GitHub Enterprise Server / GHE)
//   - Azure DevOps (dev.azure.com, *.visualstudio.com, ssh.dev.azure.com v3)
//   - Self-hosted Gitea / Forgejo (preserving non-default ports & case-sensitive sub-paths)
// Zero ambient auth switching: every operation resolves a scoped Aperture Vault accountBinding
// strictly per `repoKey` via deterministic 4-level precedence.

export const FORGE_SCHEMA_VERSION = 1;

export function canonicalGitHubSshEndpoint({ host, port, transport, basePath }) {
  return transport === 'ssh' && host === 'ssh.github.com' && port === 443 && !basePath
    ? { host: 'github.com', port: null }
    : null;
}

export const ALLOWED_FORGE_KINDS = Object.freeze(new Set(['github', 'ado', 'gitea']));
export const ALLOWED_REPO_ROLES = Object.freeze(new Set(['primary', 'library', 'harness', 'reference', 'managed-worktree', 'isolated-container']));
export const ALLOWED_VISIBILITIES = Object.freeze(new Set(['public', 'internal', 'private']));
export const ALLOWED_MERGE_POLICIES = Object.freeze(new Set(['self-merge', 'consent-gated', 'human-only']));
export const ALLOWED_MERGE_METHODS = Object.freeze(new Set(['squash', 'merge', 'rebase']));

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const SAFE_REPO_NAME_RE = /^[A-Za-z0-9._-]{1,128}$/u;
const SAFE_ADO_SEGMENT_RE = /^[A-Za-z0-9._-](?:[A-Za-z0-9 ._-]{0,126}[A-Za-z0-9._-])?$/u;
const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/iu;
const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/u;
const isGitHubHosted = host => host === 'github.com' || host.endsWith('.github.com') || host.endsWith('.ghe.com');
const SAFE_VAULT_BINDING_RE = /^(?:vault:)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;
const RAW_SECRET_RE = /(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|bearer\s+\S+)/iu;

function safeDecodeSegment(val, label) {
  if (typeof val !== 'string') {
    throw new Error(`Invalid ${label} path segment`);
  }
  try {
    return decodeURIComponent(val);
  } catch {
    throw new Error(`Invalid percent-encoded ${label} path segment`);
  }
}

function assertSafeSegment(val, label) {
  if (typeof val !== 'string' || !SAFE_SEGMENT_RE.test(val) || val === '.' || val === '..') {
    throw new Error(`Invalid ${label} path segment`);
  }
  return val;
}

function assertSafeRepoSegment(val, label) {
  if (typeof val !== 'string' || !SAFE_REPO_NAME_RE.test(val) || val === '.' || val === '..' || val.includes('..')) {
    throw new Error(`Invalid ${label} path segment`);
  }
  return val;
}

function assertSafeAdoSegment(val, label) {
  const decoded = safeDecodeSegment(val, label);
  if (!SAFE_ADO_SEGMENT_RE.test(decoded) || decoded === '.' || decoded === '..' || decoded.includes('..') || /[/\\:#?%]/u.test(decoded)) {
    throw new Error(`Invalid ${label} path segment`);
  }
  return decoded;
}

export function assertSafeVaultBindingId(val, label = 'accountBinding') {
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`${label} must be a non-empty Aperture Vault binding identifier`);
  }
  const trimmed = val.trim();
  if (RAW_SECRET_RE.test(trimmed)) {
    throw new Error(`${label} must reference a Vault binding ID, never an inline secret or token`);
  }
  if (!SAFE_VAULT_BINDING_RE.test(trimmed)) {
    throw new Error(`Invalid ${label}: expected a Vault binding identifier (e.g. vault:github-personal)`);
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
  // `port` is already normalized against the original transport scheme, so any non-null port is preserved.
  const hostPort = port !== null ? `${host}:${port}` : host;
  if (forgeKind === 'ado') {
    return `${scheme}://${hostPort}/${encodeURIComponent(org)}/${encodeURIComponent(project)}/_git/${encodeURIComponent(repo)}`;
  }
  const base = basePath ? basePath : '';
  return `${scheme}://${hostPort}${base}/${owner}/${repo}.git`;
}

function normalizeSchemeOption(rawScheme, fallback = 'https') {
  const s = String(rawScheme || fallback).trim().toLowerCase().replace(/:$/u, '');
  if (s === 'http' || s === 'https') return s;
  if (s === 'ssh') return 'https';
  throw new Error('Unsupported repository transport scheme');
}

function normalizeTransportScheme(rawScheme, fallback = 'https') {
  const s = String(rawScheme || fallback).trim().toLowerCase().replace(/:$/u, '');
  if (s === 'http' || s === 'https' || s === 'ssh') return s;
  throw new Error('Unsupported repository transport scheme');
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
 * are always stripped from `cloneUrl` and `repoKey`. Strip a trailing `.git` only from
 * GitHub and Gitea remotes. Azure DevOps remotes, canonical keys, and descriptors preserve it as part of the name.
 */
export function normalizeForgeRepo(input, options) {
  return normalizeRepo(input, options);
}

function normalizeRemoteRepo(input, options) {
  return normalizeRepo(input, options, true);
}

function normalizeRepo(input, {
  defaultForgeKind = 'github',
  defaultHost = 'github.com',
  cloneScheme = 'https',
  transportScheme = null,
  preservePort = false,
} = {}, stripCloneSuffix = false) {
  if (!input) {
    throw new Error('normalizeForgeRepo requires a canonical repoKey, repository URL, owner/repo slug, or structured object');
  }

  if (typeof input === 'object' && !Array.isArray(input)) {
    const forgeKind = String(input.forgeKind || defaultForgeKind).trim().toLowerCase();
    if (!ALLOWED_FORGE_KINDS.has(forgeKind)) {
      throw new Error('Unsupported forgeKind (expected github|ado|gitea)');
    }
    const rawHost = String(input.host || (forgeKind === 'ado' ? 'dev.azure.com' : defaultHost)).trim().toLowerCase();
    if (!SAFE_HOST_RE.test(rawHost)) throw new Error('Invalid forge host');
    const effectiveTransport = normalizeTransportScheme(input.transportScheme || input.scheme || transportScheme || cloneScheme);
    const effectiveScheme = normalizeSchemeOption(input.scheme || cloneScheme);
    const rawPort = input.port !== undefined && input.port !== null && input.port !== '' ? Number(input.port) : null;
    if (rawPort !== null && (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535)) {
      throw new Error('Invalid forge port');
    }
    const githubSshEndpoint = forgeKind === 'github' && canonicalGitHubSshEndpoint({
      host: rawHost, port: rawPort, transport: normalizeTransportScheme(input.transportScheme || transportScheme || 'ssh'),
    });
    const defPort = defaultPortForScheme(githubSshEndpoint ? 'ssh:' : `${effectiveTransport}:`);
    const canonicalDescriptor = typeof input.repoKey === 'string' && input.repoKey.startsWith(`${forgeKind}:`);
    const portNum = rawPort !== null && (preservePort || canonicalDescriptor || rawPort !== defPort) ? rawPort : null;
    const hostPort = portNum !== null ? `${rawHost}:${portNum}` : rawHost;

    if (forgeKind === 'ado') {
      const org = assertSafeSegment(safeDecodeSegment(String(input.org || input.owner || '').trim(), 'ado org'), 'ado org').toLowerCase();
      const project = assertSafeAdoSegment(String(input.project || '').trim(), 'ado project').toLowerCase();
      const repo = assertSafeAdoSegment(String(input.repo || '').trim(), 'ado repo').toLowerCase();
      const instance = hostPort;
      const slug = `${encodeURIComponent(org)}/${encodeURIComponent(project)}/${encodeURIComponent(repo)}`;
      const repoKey = `ado:${instance}/${slug}`;
      return {
        repoKey,
        forgeKind: 'ado',
        scheme: effectiveScheme,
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
        cloneUrl: buildCanonicalCloneUrl({ forgeKind: 'ado', host: rawHost, port: portNum, org, project, repo, scheme: effectiveScheme }),
      };
    }

    const baseSegs = typeof input.basePath === 'string' && input.basePath.trim()
      ? input.basePath.trim().replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean).map(s => assertSafeSegment(safeDecodeSegment(s, 'basePath'), 'basePath'))
      : [];
    const owner = assertSafeSegment(safeDecodeSegment(String(input.owner || input.org || '').trim(), 'owner'), 'owner').toLowerCase();
    const repoName = safeDecodeSegment(String(input.repo || '').trim(), 'repo');
    const repo = assertSafeRepoSegment(stripCloneSuffix ? repoName.replace(/\.git$/iu, '') : repoName, 'repo').toLowerCase();
    const basePath = baseSegs.length > 0 ? `/${baseSegs.join('/')}` : null;
    const alias = !basePath && githubSshEndpoint;
    const host = alias ? alias.host : rawHost;
    const port = alias ? alias.port : portNum;
    const instance = `${port === null ? host : `${host}:${port}`}${basePath || ''}`;
    const slug = `${owner}/${repo}`;
    const repoKey = `${forgeKind}:${instance}/${slug}`;
    return {
      repoKey,
      forgeKind,
      scheme: effectiveScheme,
      instance,
      host,
      port,
      basePath,
      namespace: owner,
      org: null,
      project: null,
      owner,
      repo,
      slug,
      cloneUrl: buildCanonicalCloneUrl({ forgeKind, host, port, basePath, owner, repo, scheme: effectiveScheme }),
    };
  }

  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('normalizeForgeRepo input must be a non-empty string or object');
  }
  const raw = input.trim();
  if (RAW_SECRET_RE.test(raw)) {
    throw new Error('Repository specifier must not contain an inline secret or token');
  }

  // 1. Canonical `<forge>:<instance>/<path...>` — preserve explicit ports already encoded in canonical keys!
  const prefixedMatch = /^(github|ado|gitea):([^/\s]+)\/(.+)$/iu.exec(raw);
  if (prefixedMatch) {
    const forgeKind = prefixedMatch[1].toLowerCase();
    const inst = prefixedMatch[2].toLowerCase();
    const [hostPart, portPart] = inst.split(':');
    const port = portPart ? Number(portPart) : null;
    const parts = prefixedMatch[3].replace(/\/+$/u, '').split('/').filter(Boolean);
    if (forgeKind === 'ado') {
      if (parts.length !== 3) {
        throw new Error('Invalid ADO repoKey: expected ado:<host>/<org>/<project>/<repo>');
      }
      return normalizeForgeRepo({ forgeKind: 'ado', host: hostPart, port, org: parts[0], project: parts[1], repo: parts[2] }, { cloneScheme, transportScheme: transportScheme || cloneScheme, preservePort: true });
    }
    if (parts.length < 2) {
      throw new Error(`Invalid ${forgeKind} repoKey: expected ${forgeKind}:<host>[/<basePath>]/<owner>/<repo>`);
    }
    const repo = parts[parts.length - 1];
    const owner = parts[parts.length - 2];
    const basePath = parts.length > 2 ? parts.slice(0, -2).join('/') : null;
    return normalizeForgeRepo({ forgeKind, host: hostPart, port, basePath, owner, repo }, { cloneScheme, preservePort: true });
  }

  // 2. SCP-style SSH remote (`<user>@<host>:org/repo.git`, `<user>@<ado-host>:v3/org/proj/repo`)
  const scpMatch = /^(?:[^@\s]+@)?([a-z0-9.-]+):([^/\s].*)$/iu.exec(raw);
  if (scpMatch && !raw.includes('://')) {
    const host = scpMatch[1].toLowerCase();
    const pathParts = scpMatch[2].replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
    if (host === 'ssh.dev.azure.com' && pathParts[0] === 'v3' && pathParts.length === 4) {
      return normalizeRemoteRepo({ forgeKind: 'ado', host: 'dev.azure.com', org: pathParts[1], project: pathParts[2], repo: pathParts[3] }, { cloneScheme, transportScheme: 'ssh' });
    }
    const inferredForge = isGitHubHosted(host)
      ? 'github'
      : (host === 'dev.azure.com' || host === 'ssh.dev.azure.com' || host.endsWith('.visualstudio.com') ? 'ado' : defaultForgeKind);
    if (inferredForge === 'ado' && pathParts.length >= 3) {
      return normalizeRemoteRepo({ forgeKind: 'ado', host, org: pathParts[0], project: pathParts[1], repo: pathParts[2] }, { cloneScheme, transportScheme: 'ssh' });
    }
    if (pathParts.length < 2) throw new Error('Cannot parse SSH repository remote');
    const repo = pathParts[pathParts.length - 1];
    const owner = pathParts[pathParts.length - 2];
    const basePath = pathParts.length > 2 ? pathParts.slice(0, -2).join('/') : null;
    return normalizeRemoteRepo({ forgeKind: inferredForge, host, basePath, owner, repo }, { cloneScheme, transportScheme: 'ssh' });
  }

  // 3. Full URL (`https://`, `http://`, `ssh://`) — strip userinfo & omit only scheme default ports!
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(raw)) {
    let parsed;
    try { parsed = new URL(raw); } catch {
      throw new Error('Invalid repository URL');
    }
    const host = parsed.hostname.toLowerCase();
    const origTransport = normalizeTransportScheme(parsed.protocol);
    const rawPort = parsed.port ? Number(parsed.port) : null;
    const defPort = defaultPortForScheme(parsed.protocol);
    const port = rawPort !== null && rawPort !== defPort ? rawPort : null;
    const scheme = parsed.protocol === 'http:' ? 'http' : 'https';
    const segs = parsed.pathname.replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
    const githubSshEndpoint = segs.length === 2 && canonicalGitHubSshEndpoint({ host, port: rawPort, transport: origTransport });
    if (githubSshEndpoint) {
      return normalizeRemoteRepo({ forgeKind: 'github', ...githubSshEndpoint, owner: segs[0], repo: segs[1] },
        { cloneScheme: 'https', transportScheme: 'ssh' });
    }
    if (host === 'ssh.dev.azure.com' && segs[0] === 'v3' && segs.length === 4) {
      return normalizeRemoteRepo({ forgeKind: 'ado', host: 'dev.azure.com', port, org: segs[1], project: segs[2], repo: segs[3] }, { cloneScheme: 'https', transportScheme: origTransport });
    }
    if (host === 'dev.azure.com' || host.endsWith('.visualstudio.com')) {
      const gitIdx = segs.indexOf('_git');
      if (host === 'dev.azure.com' && gitIdx >= 2 && segs[gitIdx + 1]) {
        return normalizeRemoteRepo({ forgeKind: 'ado', host: 'dev.azure.com', port, org: segs[0], project: segs[1], repo: segs[gitIdx + 1] }, { cloneScheme: scheme, transportScheme: origTransport });
      }
      if (host.endsWith('.visualstudio.com') && gitIdx >= 1 && segs[gitIdx + 1]) {
        const org = host.slice(0, -'.visualstudio.com'.length);
        return normalizeRemoteRepo({ forgeKind: 'ado', host: 'dev.azure.com', port, org, project: segs[gitIdx - 1], repo: segs[gitIdx + 1] }, { cloneScheme: scheme, transportScheme: origTransport });
      }
      throw new Error('Unsupported Azure DevOps repository URL shape');
    }
    const inferredForge = isGitHubHosted(host) ? 'github' : (defaultForgeKind === 'ado' ? 'gitea' : defaultForgeKind);
    if (segs.length < 2) throw new Error('Repository URL missing owner/repo path');
    const repo = segs[segs.length - 1];
    const owner = segs[segs.length - 2];
    const basePath = segs.length > 2 ? segs.slice(0, -2).join('/') : null;
    return normalizeRemoteRepo({ forgeKind: inferredForge, host, port, basePath, owner, repo }, { cloneScheme: scheme, transportScheme: origTransport });
  }

  // 4. Shorthand `owner/repo` (or ADO `org/project/repo`)
  const plainParts = raw.replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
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
  throw new Error('Cannot normalize repository identifier: expected canonical repoKey, URL, or owner/repo');
}

const URL_USERINFO_RE = /(?:[a-z][a-z0-9+.-]*:)?\/\/[^/\s@<>"']+@/iu;
const SECRET_URL_PARAM_RE = /[?#&;](?:token|access[_-]?token|refresh[_-]?token|api[_-]?key|key|password|passwd|pwd|secret|sig|signature|x-amz-signature|x-goog-signature|auth|authorization|pat|client[_-]?secret)=[^&#;\s<>"']+/iu;

// Named references that decode to ASCII or whitespace relevant to URL and credential scanning.
const HTML_REFERENCE_TEXT = new Map(Object.entries({
  AMP: '&', amp: '&', apos: "'", QUOT: '"', quot: '"', LT: '<', lt: '<', GT: '>', gt: '>',
  excl: '!', num: '#', dollar: '$', percnt: '%', lpar: '(', rpar: ')', ast: '*', midast: '*',
  plus: '+', comma: ',', period: '.', sol: '/', colon: ':', semi: ';', equals: '=', quest: '?', commat: '@',
  lsqb: '[', lbrack: '[', bsol: '\\', rsqb: ']', rbrack: ']', Hat: '^', lowbar: '_', UnderBar: '_',
  grave: '`', DiacriticalGrave: '`', lcub: '{', lbrace: '{', verbar: '|', vert: '|', VerticalLine: '|',
  rcub: '}', rbrace: '}', fjlig: 'fj', Tab: '\t', NewLine: '\n', nbsp: '\u00a0', NonBreakingSpace: '\u00a0',
  ensp: '\u2002', emsp: '\u2003', emsp13: '\u2004', emsp14: '\u2005', numsp: '\u2007', puncsp: '\u2008',
  thinsp: '\u2009', ThinSpace: '\u2009', hairsp: '\u200a', VeryThinSpace: '\u200a',
  MediumSpace: '\u205f', ThickSpace: '\u205f\u200a',
}));

function decodeForgeHtmlReferences(value) {
  // HTML consumes the entire numeric reference, including leading zeroes, even without a semicolon.
  return value.replace(/&(?:#([0-9]+);?|#[xX]([0-9a-fA-F]+);?|([A-Za-z][A-Za-z0-9]{1,31});)/gu,
    (reference, decimal, hex, name) => {
      if (name) return HTML_REFERENCE_TEXT.get(name) ?? reference;
      const point = decimal ? Number(decimal) : Number.parseInt(hex, 16);
      return point > 0 && point <= 0x10ffff && !(point >= 0xd800 && point <= 0xdfff)
        ? String.fromCodePoint(point) : '\ufffd';
    });
}

export function decodeForgeMarkdown(value) {
  return decodeForgeHtmlReferences(value.replace(/\\([!-/:-@[-`{-~])/gu, '$1'));
}

export function normalizeForgeLinkUrl(value, baseUrl = null, { allowRelative = true } = {}) {
  const destination = value.replace(/[\t\r\n]/gu, '').replace(/^[\u0000-\u0020]+/u, '');
  const networkPath = /^[/\\]{2}/u.test(destination);
  if ((!baseUrl || !allowRelative) && !networkPath && !/^[a-z][a-z0-9+.-]*:/iu.test(destination)) return null;
  try {
    const url = new URL(!baseUrl && networkPath ? `https:${destination}` : destination, baseUrl ?? undefined);
    const host = url.hostname.replace(/\.+$/u, '');
    if (host && host !== url.hostname) url.hostname = host;
    if (url.protocol === 'ssh:' && url.port === '22') url.port = '';
    return url.href;
  } catch {
    return null;
  }
}

const HTML_LINK_ATTRIBUTES = new Set(['href', 'src', 'action', 'formaction', 'poster', 'cite']);

export function extractForgeLinkUrls(text, baseUrl = null) {
  const links = new Set();
  const add = (value, decode, allowRelative = true) => {
    const url = normalizeForgeLinkUrl(decode(value), baseUrl, { allowRelative });
    if (url) links.add(url);
  };
  // Extract destinations before decoding. A reference can turn into whitespace or a quote inside a URL.
  for (const [tag] of text.matchAll(/<[a-z][a-z0-9:-]*(?=[ \t\r\n\f/>])(?:[^<>"']|"[^"]*"|'[^']*')*>/giu)) {
    for (const [, name, double, single, bare] of tag.matchAll(/[ \t\r\n\f]+([^ \t\r\n\f"'<>/=]+)(?:[ \t\r\n\f]*=[ \t\r\n\f]*(?:"([^"]*)"|'([^']*)'|([^ \t\r\n\f>"']+)))?/gu)) {
      const value = double ?? single ?? bare;
      if (value !== undefined && HTML_LINK_ATTRIBUTES.has(name.toLowerCase())) add(value, decodeForgeHtmlReferences);
    }
  }
  for (const [, angle] of text.matchAll(/<((?:\\.|[^<>\r\n\\])*)>/gu)) {
    add(angle, decodeForgeMarkdown, false);
  }

  // Nested or unclosed destinations can overlap. Bound their combined scan rather than
  // skipping a later link or treating an incomplete scan as safe.
  let remaining = 2 * text.length;
  const readDestination = start => {
    const angle = text[start] === '<';
    if (angle) start++;
    let end = start;
    let depth = 0;
    for (; end < text.length; end++) {
      if (--remaining < 0) {
        throw Object.assign(new Error('Pull request links are too complex to scan'), { code: 'invalid-input' });
      }
      const char = text[end];
      if (char === '\\' && /[!-/:-@[-`{-~]/u.test(text[end + 1] ?? '')) {
        end++;
        remaining--;
      } else if (angle) {
        if (char === '>') return text.slice(start, end);
        if (char === '<' || char === '\r' || char === '\n') return null;
      } else if (char === '(') depth++;
      else if (char === ')') {
        if (depth === 0) break;
        depth--;
      } else if (/\s/u.test(char)) break;
    }
    return !angle && depth === 0 && end > start ? text.slice(start, end) : null;
  };
  const addMarkdownDestination = start => {
    const destination = readDestination(start);
    if (destination !== null) add(destination, decodeForgeMarkdown);
  };
  for (const opening of text.matchAll(/\]\([ \t\r\n]*/gu)) addMarkdownDestination(opening.index + opening[0].length);

  // Match container prefixes separately so a failed label cannot backtrack through their markers.
  const containerPrefix = /[ \t]*(?:>[ \t]*|(?:[-+*]|[0-9]{1,9}[.)])[ \t]+)*/yu;
  const afterContainers = start => {
    containerPrefix.lastIndex = start;
    containerPrefix.exec(text);
    return containerPrefix.lastIndex;
  };
  const referenceLabel = /\[(?:\\[^\r\n]|[^\\\]\r\n])+\]:[ \t]*/yu;
  for (const { index } of text.matchAll(/^/gmu)) {
    referenceLabel.lastIndex = afterContainers(index);
    if (!referenceLabel.test(text)) continue;
    let start = referenceLabel.lastIndex;
    if (text[start] === '\r' || text[start] === '\n') {
      const newlineLength = text[start] === '\r' && text[start + 1] === '\n' ? 2 : 1;
      start = afterContainers(start + newlineLength);
    }
    addMarkdownDestination(start);
  }
  return [...links];
}

export function containsForgeCredential(text, baseUrl = null) {
  const raw = String(text ?? '');
  const hasBasicAuth = value => {
    if (/\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/]+={0,2}(?![A-Za-z0-9+/=])/iu.test(value)) return true;
    for (const [, candidate] of value.matchAll(/\bbasic\s+([A-Za-z0-9+/]+={0,2})(?![A-Za-z0-9+/=])/giu)) {
      const bytes = Buffer.from(candidate, 'base64');
      if (bytes.toString('base64') !== candidate && bytes.toString('base64').replace(/=+$/u, '') !== candidate) continue;
      const decoded = bytes.toString('utf8');
      if (Buffer.from(decoded, 'utf8').equals(bytes) && /^[^:\p{Cc}]*:[^\p{Cc}]+$/u.test(decoded)) return true;
    }
    return false;
  };
  const scan = value => RAW_SECRET_RE.test(value)
    || hasBasicAuth(value)
    || /\bauthorization\s*[:=]\s*token\s+[^\s"'`<>]+/iu.test(value)
    || URL_USERINFO_RE.test(value)
    || SECRET_URL_PARAM_RE.test(value)
    || /\b(?:pat|personal access token)\s*[:=]\s*[a-z0-9_-]{20,}\b/iu.test(value)
    || /(?:^|[^a-z0-9])(?:glpat-|gitea_|ado_)[a-z0-9_-]{20,}\b/iu.test(value)
    || /\b[a-z0-9]{75}AZDO[a-z0-9]{5}\b/iu.test(value);
  const decode = value => decodeForgeMarkdown(value)
    .replace(/(?:%[0-9a-f]{2})+/giu, encoded => {
      try { return decodeURIComponent(encoded); } catch {
        return encoded.replace(/%([0-7][0-9a-f])/giu, (_, octet) => String.fromCharCode(parseInt(octet, 16)));
      }
    })
    .replace(/\\(?:u\{([0-9a-f]{1,6})\}|u([0-9a-f]{4})|x([0-9a-f]{2}))/giu, (match, point, unit, octet) => {
      const code = parseInt(point || unit || octet, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : match;
    });
  const containsCredential = value => {
    const decoded = decode(value);
    return scan(value) || scan(decoded) || scan(decodeForgeMarkdown(decode(decoded)));
  };
  return containsCredential(raw) || extractForgeLinkUrls(raw, baseUrl).some(containsCredential);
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
      ? [`ado:${desc.instance}/${encodeURIComponent(desc.org)}/${encodeURIComponent(desc.project)}/*`, `ado:${desc.instance}/${encodeURIComponent(desc.org)}/*`]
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
    throw new Error('Invalid pull request number: expected a positive integer');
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
    throw new Error('Invalid prId: expected <forge>:<instance>:<slug>#<number>');
  }
  const trimmed = prId.trim();
  const hashIdx = trimmed.lastIndexOf('#');
  if (hashIdx === -1) throw new Error('Invalid canonical prId: missing #<number>');
  const num = Number(trimmed.slice(hashIdx + 1));
  if (!Number.isInteger(num) || num < 1) throw new Error('Invalid PR number in prId: expected a positive integer');
  const head = trimmed.slice(0, hashIdx);
  const firstColon = head.indexOf(':');
  if (firstColon === -1) throw new Error('Invalid canonical prId: missing forge prefix');
  const forgeKind = head.slice(0, firstColon).toLowerCase();
  if (!ALLOWED_FORGE_KINDS.has(forgeKind)) throw new Error('Unsupported forge in prId: expected github, ado, or gitea');
  const rest = head.slice(firstColon + 1);
  // Normalized slugs never contain ':', so the final colon always separates `<instance>` from `<slug>`.
  const splitIdx = rest.lastIndexOf(':');
  if (splitIdx <= 0 || splitIdx === rest.length - 1) throw new Error('Invalid canonical prId: missing :<slug> separator');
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
  if (!ALLOWED_VISIBILITIES.has(src)) throw new Error('Invalid sourceVisibility: expected public, internal, or private');
  if (!ALLOWED_VISIBILITIES.has(dst)) throw new Error('Invalid targetVisibility: expected public, internal, or private');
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

const MERGE_POLICY_STRICTNESS = Object.freeze({
  'self-merge': 0,
  'consent-gated': 1,
  'human-only': 2,
});

export function normalizePrProfile(raw = {}) {
  const p = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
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
    ...p,
    mergePolicy,
    mergeMethod,
    requiredChecks,
    requiredApprovals,
    requireZeroBlockingThreads: p.requireZeroBlockingThreads !== false,
    allowSelfApproval: false, // Self-approval is unconditionally forbidden across all profiles.
    aiAttributionMode: typeof p.aiAttributionMode === 'string' && p.aiAttributionMode.trim() ? p.aiAttributionMode.trim() : 'disclose-to-other-parties',
  };
}

/**
 * Merges a per-PR profile override onto a repository's mandatory `prProfile` such that
 * per-PR options may ONLY strengthen (never weaken) mandatory merge gates.
 */
export function strengthenPrProfile(repoProfile = {}, overrideProfile = null) {
  const base = normalizePrProfile(repoProfile);
  if (!overrideProfile || typeof overrideProfile !== 'object' || Array.isArray(overrideProfile)) {
    return base;
  }
  const over = normalizePrProfile({ ...base, ...overrideProfile });
  const baseRank = MERGE_POLICY_STRICTNESS[base.mergePolicy] ?? 1;
  const overRank = MERGE_POLICY_STRICTNESS[over.mergePolicy] ?? 1;
  const mergePolicy = overRank > baseRank ? over.mergePolicy : base.mergePolicy;
  const requiredChecks = [...new Set([...(base.requiredChecks || []), ...(over.requiredChecks || [])])];
  const requiredApprovals = Math.max(base.requiredApprovals, over.requiredApprovals);
  const requireZeroBlockingThreads = Boolean(base.requireZeroBlockingThreads || over.requireZeroBlockingThreads);
  const mergeMethod = overrideProfile.mergeMethod !== undefined && ALLOWED_MERGE_METHODS.has(String(overrideProfile.mergeMethod).toLowerCase())
    ? String(overrideProfile.mergeMethod).toLowerCase()
    : base.mergeMethod;
  const aiAttributionMode = typeof overrideProfile.aiAttributionMode === 'string' && overrideProfile.aiAttributionMode.trim()
    ? overrideProfile.aiAttributionMode.trim()
    : base.aiAttributionMode;
  return normalizePrProfile({
    ...base,
    ...overrideProfile,
    mergePolicy,
    mergeMethod,
    requiredChecks,
    requiredApprovals,
    requireZeroBlockingThreads,
    allowSelfApproval: false,
    aiAttributionMode,
  });
}

export function assertValidBranchName(branch, label = 'branch') {
  if (typeof branch !== 'string' || !SAFE_BRANCH_RE.test(branch.trim()) || branch.includes('..') || branch.endsWith('/') || branch.endsWith('.lock')) {
    throw new Error(`Invalid ${label}: expected a branch name starting with a letter or digit and containing only letters, digits, dots, underscores, hyphens, or slashes`);
  }
  return branch.trim();
}
