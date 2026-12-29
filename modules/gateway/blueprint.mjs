import { createHash, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { canonicalGitHubSshEndpoint } from './forge-normalize.mjs';
import { assertValidName } from './protocol.mjs';
import { assertValidVenuePrefix } from './state-ahp.mjs';
import {
  mergeVersionedState, readVersionedState, writeVersionedStateAtomic,
} from '../state-contract.mjs';

// Phase 8.1: Declarative Knowledge Repo Blueprint & One-Call Commissioning.
// Cleanly separates slow-moving operator intent (Knowledge Repo Blueprint committed in Git)
// from dynamic Gateway allocations (live worktrees, containers, leases, attachments, sessions):
//   - Reconciling a Blueprint into Gateway NEVER writes dynamic allocations back to Git.
//   - Removing a source from the Blueprint marks it decommissioned (stopping NEW allocations)
//     without silently deleting live worktrees, containers, or active attachments.
//   - Declared spaces commission in a single call (`venue_commission`), returning a resumable
//     operation handle when underlying compute is still converging.
//   - Undeclared repositories ALWAYS gate behind an explicit operator-approved scope-expansion
//     proposal that normalizes `repoKey`, Vault `accountBinding`, and `role` before mutating
//     the Blueprint and reconciling Gateway.

export const BLUEPRINT_SCHEMA_VERSION = 1;

const ALLOWED_FORGE_KINDS = new Set(['github', 'ado', 'gitea']);
const ALLOWED_LOCI = new Set(['worktree-root', 'singleton-repo', 'static-dir', 'container-template', 'codespace']);
const ALLOWED_ROLES = new Set(['writable', 'read-only', 'reference', 'delegated']);
const ALLOWED_TIERS = new Set(['A', 'B', 'C']);

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const SAFE_ADO_SEGMENT_RE = /^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,126}[A-Za-z0-9._-])?$/u;
const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/iu;
const SAFE_PREFIX_RE = /^[a-z][a-z0-9_]{1,31}$/u;
const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/u;
const SAFE_VAULT_BINDING_RE = /^(?:vault:)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;
const LEGACY_VAULT_BINDING_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{1,127}$/u;
const isVaultBindingReference = value => SAFE_VAULT_BINDING_RE.test(value)
  || (LEGACY_VAULT_BINDING_RE.test(value) && !value.includes('..') && !value.includes('://'));
const RAW_SECRET_RE = /(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|bearer\s+\S+|basic\s+\S+)/iu;
const SECRET_PROP_NAME_RE = /(?:^|[_-])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?header|authorization|cookie|credentials?|pat|webhook[_-]?secret|signing[_-]?key|session[_-]?secret|refresh[_-]?token|access[_-]?token|connection[_-]?string)$/iu;
const SECRET_QUERY_PARAM_RE = /^(?:key|sig|signature|auth)$/iu;
const URL_WITH_SCHEME_RE = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/giu;
const MAX_BLUEPRINT_NESTING_DEPTH = 32;

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val.trim())) {
    throw new Error(`Invalid ${label}: "${String(val)}"`);
  }
  return val.trim();
}

function assertValidMachineId(val, label) {
  try {
    return assertValidName(typeof val === 'string' ? val.trim() : val, label);
  } catch (err) {
    throw new Error(`Invalid ${label}: ${err.message}`);
  }
}

function isSecretProperty(name) {
  return SECRET_PROP_NAME_RE.test(name
    .replace(/([A-Z]+)([A-Z][a-z])/gu, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/gu, '$1_$2'));
}

function assertNoUrlCredentials(val, label) {
  if (typeof val !== 'string') return;
  URL_WITH_SCHEME_RE.lastIndex = 0;
  let m;
  while ((m = URL_WITH_SCHEME_RE.exec(val)) !== null) {
    let parsed;
    try { parsed = new URL(m[0]); } catch { continue; }
    // Reject embedded URL password or non-git userinfo secrets (`https://alice:pw@host`, `https://tok@host`).
    const user = decodeURIComponent(parsed.username || '');
    const pass = decodeURIComponent(parsed.password || '');
    if (pass || (user && !(parsed.protocol === 'ssh:' && user.toLowerCase() === 'git'))) {
      throw new Error(`${label} contains credential-bearing URL userinfo; reference an Aperture Vault accountBinding instead`);
    }
    for (const [qk, qv] of parsed.searchParams.entries()) {
      if (qv && (SECRET_QUERY_PARAM_RE.test(qk) || isSecretProperty(qk))) {
        throw new Error(`${label} contains credential-bearing URL query parameter "${qk}"`);
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      const fragment = parsed.hash.slice(1);
      const queryStart = fragment.indexOf('?');
      const parts = queryStart === -1 ? [fragment] : [fragment, fragment.slice(queryStart + 1), ...fragment.split('?').slice(2)];
      for (const part of parts) {
        for (const [fk, fv] of new URLSearchParams(part)) {
          if (fv && (SECRET_QUERY_PARAM_RE.test(fk) || isSecretProperty(fk))) {
            throw new Error(`${label} contains credential-bearing URL fragment parameter "${fk}"`);
          }
        }
      }
    }
  }
}

function assertNoRawSecret(val, label) {
  if (typeof val === 'string') {
    if (RAW_SECRET_RE.test(val)) {
      throw new Error(`${label} must reference a Vault accountBinding ID, never an inline secret or token`);
    }
    assertNoUrlCredentials(val, label);
  }
}

export function assertTreeContainsNoSecrets(val, path = 'blueprint', depth = 0) {
  if (depth > MAX_BLUEPRINT_NESTING_DEPTH) {
    throw new Error(`${path} exceeds maximum Knowledge Blueprint nesting depth (${MAX_BLUEPRINT_NESTING_DEPTH})`);
  }
  if (val === null || val === undefined) return;
  if (typeof val === 'string') {
    assertNoRawSecret(val, path);
    return;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      assertTreeContainsNoSecrets(val[i], `${path}[${i}]`, depth + 1);
    }
    return;
  }
  if (typeof val === 'object') {
    for (const [k, v] of Object.entries(val)) {
      assertNoRawSecret(k, path);
      const childPath = `${path}.${k}`;
      if (isSecretProperty(k) && v !== null && v !== undefined) {
        if (typeof v !== 'string') {
          throw new Error(`${childPath} must not contain a non-string credential value; reference a Vault accountBinding (vault:...) instead`);
        }
        const trimmed = v.trim();
        if (trimmed && (!trimmed.startsWith('vault:') || !isVaultBindingReference(trimmed))) {
          throw new Error(`${childPath} must not contain a literal credential value; reference a Vault accountBinding (vault:...) instead`);
        }
      }
      assertTreeContainsNoSecrets(v, childPath, depth + 1);
    }
  }
}

export function deriveDefaultSourceId(normalizedRepo, machineId = null) {
  const norm = typeof normalizedRepo === 'string' ? normalizeRepoKey(normalizedRepo) : normalizedRepo;
  const seed = `${norm.repoKey}\0${machineId ? String(machineId).trim().toLowerCase() : ''}`;
  const digest = createHash('sha256').update(seed, 'utf8').digest('hex').slice(0, 8);
  const rawBase = `${norm.forgeKind}-${norm.owner}-${norm.repo}`.toLowerCase().replace(/[^a-z0-9._:-]+/gu, '-').slice(0, 52).replace(/-+$/u, '');
  return `${rawBase}-${digest}`;
}

function assertSafeSegment(val, label) {
  if (typeof val !== 'string' || !SAFE_SEGMENT_RE.test(val) || val === '.' || val === '..') {
    throw new Error(`Invalid ${label} path segment: "${String(val)}"`);
  }
  return val;
}

function assertSafeAdoSegment(val, label) {
  if (typeof val !== 'string') throw new Error(`Invalid ${label} path segment: "${String(val)}"`);
  let decoded = val;
  try { decoded = decodeURIComponent(val); } catch {
    throw new Error(`Invalid percent-encoding in ${label} path segment: "${val}"`);
  }
  const trimmed = decoded.trim();
  if (!SAFE_ADO_SEGMENT_RE.test(trimmed) || trimmed === '.' || trimmed === '..' || trimmed.includes('..') || /[/\\]/u.test(trimmed)) {
    throw new Error(`Invalid ${label} path segment: "${String(val)}"`);
  }
  // Canonicalize spaces as `%20` inside repoKey while rejecting traversal and path separators!
  return encodeURIComponent(trimmed.toLowerCase());
}

function assertSafeVaultBinding(val, label = 'accountBinding') {
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`${label} must be a non-empty Aperture Vault credential binding reference`);
  }
  const trimmed = val.trim();
  assertNoRawSecret(trimmed, label);
  if (!isVaultBindingReference(trimmed)) {
    throw new Error(`Invalid ${label}: expected a Vault binding identifier (e.g. vault:github-personal)`);
  }
  return trimmed;
}

/**
 * Normalizes a repository specifier (canonical key, HTTPS/SSH URL, `owner/repo` shorthand, or
 * structured object) into a deterministic, collision-free `repoKey` across GitHub, Azure DevOps,
 * and self-hosted Gitea/Forgejo instances (preserving explicit non-default ports and sub-paths):
 *   - GitHub: `github:<host>[:port]/<owner>/<repo>`
 *   - Azure DevOps: `ado:<host>[:port]/<org>/<project>/<repo>`
 *   - Gitea/Forgejo: `gitea:<host>[:port][/<basePath>]/<owner>/<repo>`
 */
export function normalizeRepoKey(input, { defaultForgeKind = 'github', defaultHost = 'github.com' } = {}) {
  if (!input) {
    throw new Error('normalizeRepoKey requires a repository URL, canonical repoKey, owner/repo slug, or structured object');
  }

  // 1. Structured object form
  if (typeof input === 'object' && !Array.isArray(input)) {
    const forgeKind = String(input.forgeKind || defaultForgeKind).trim().toLowerCase();
    if (!ALLOWED_FORGE_KINDS.has(forgeKind)) {
      throw new Error(`Unsupported forgeKind "${forgeKind}" (expected github|ado|gitea)`);
    }
    const rawHost = String(input.host || (forgeKind === 'ado' ? 'dev.azure.com' : defaultHost)).trim().toLowerCase();
    if (!SAFE_HOST_RE.test(rawHost)) throw new Error('Invalid forge host');
    const portNum = input.port !== undefined && input.port !== null && input.port !== '' ? Number(input.port) : null;
    if (portNum !== null && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)) {
      throw new Error(`Invalid forge port: "${String(input.port)}"`);
    }
    // Preserve explicitly supplied ports verbatim so `https://host:80/...` never collides with `https://host/...`
    // (URL parsing already strips only the default port for the actual URL scheme).
    const instance = portNum !== null ? `${rawHost}:${portNum}` : rawHost;

    if (forgeKind === 'ado') {
      const org = assertSafeSegment(String(input.org || input.owner || '').trim(), 'ado org').toLowerCase();
      const project = assertSafeAdoSegment(String(input.project || '').trim(), 'ado project');
      const repo = assertSafeAdoSegment(String(input.repo || '').trim().replace(/\.git$/iu, ''), 'ado repo');
      return {
        repoKey: `ado:${instance}/${org}/${project}/${repo}`,
        forgeKind: 'ado',
        host: rawHost,
        port: portNum,
        basePath: null,
        org,
        project,
        owner: org,
        repo,
        slug: `${org}/${project}/${repo}`,
      };
    }

    // Preserve exact case of self-hosted mount `basePath` segments while folding case-insensitive
    // identity components (`forgeKind`, `host`, `owner`, `repo`) to lowercase.
    const baseSegs = typeof input.basePath === 'string' && input.basePath.trim()
      ? input.basePath.trim().replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean).map(s => assertSafeSegment(s, 'basePath'))
      : [];
    const owner = assertSafeSegment(String(input.owner || input.org || '').trim(), 'owner').toLowerCase();
    const repo = assertSafeSegment(String(input.repo || '').trim().replace(/\.git$/iu, ''), 'repo').toLowerCase();
    const basePart = baseSegs.length > 0 ? `/${baseSegs.join('/')}` : '';
    return {
      repoKey: `${forgeKind}:${instance}${basePart}/${owner}/${repo}`,
      forgeKind,
      host: rawHost,
      port: portNum,
      basePath: baseSegs.length > 0 ? `/${baseSegs.join('/')}` : null,
      org: null,
      project: null,
      owner,
      repo,
      slug: `${owner}/${repo}`,
    };
  }

  if (typeof input !== 'string' || !input.trim()) {
    throw new Error('normalizeRepoKey input must be a non-empty string or object');
  }
  const raw = input.trim();
  if (RAW_SECRET_RE.test(raw)) {
    throw new Error('repoKey must reference a Vault accountBinding ID, never an inline secret or token');
  }

  // 2. Already prefixed canonical form: `<forge>:<instance>/<path...>`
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
      return normalizeRepoKey({ forgeKind: 'ado', host: hostPart, port, org: parts[0], project: parts[1], repo: parts[2] });
    }
    if (parts.length < 2) {
      throw new Error(`Invalid ${forgeKind} repoKey "${raw}": expected ${forgeKind}:<host>[/<basePath>]/<owner>/<repo>`);
    }
    const repo = parts[parts.length - 1];
    const owner = parts[parts.length - 2];
    const basePath = parts.length > 2 ? parts.slice(0, -2).join('/') : null;
    // Older Blueprints kept the SSH alias in source keys without a transport field.
    const githubSshEndpoint = forgeKind === 'github'
      && canonicalGitHubSshEndpoint({ host: hostPart, port, transport: 'ssh', basePath });
    return normalizeRepoKey({ forgeKind, ...(githubSshEndpoint || { host: hostPart, port }), basePath, owner, repo });
  }

  // 3. SCP-style SSH remote: `<user>@<host>:owner/repo.git` or `<user>@<ado-ssh-host>:v3/org/project/repo`
  const scpMatch = /^(?:[^@\s]+@)?([a-z0-9.-]+):([^/\s].*)$/iu.exec(raw);
  if (scpMatch && !raw.includes('://')) {
    const host = scpMatch[1].toLowerCase();
    const pathParts = scpMatch[2].replace(/\.git$/iu, '').replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
    if (host === 'ssh.dev.azure.com' && pathParts[0] === 'v3' && pathParts.length === 4) {
      return normalizeRepoKey({ forgeKind: 'ado', host: 'dev.azure.com', org: pathParts[1], project: pathParts[2], repo: pathParts[3] });
    }
    const inferredForge = (host === 'github.com' || host.endsWith('.github.com'))
      ? 'github'
      : ((host === 'dev.azure.com' || host.endsWith('.visualstudio.com')) ? 'ado' : defaultForgeKind);
    if (inferredForge === 'ado' && pathParts.length >= 3) {
      return normalizeRepoKey({ forgeKind: 'ado', host, org: pathParts[0], project: pathParts[1], repo: pathParts[2] });
    }
    if (pathParts.length < 2) throw new Error(`Cannot parse SSH repository remote "${raw}"`);
    const repo = pathParts[pathParts.length - 1];
    const owner = pathParts[pathParts.length - 2];
    const basePath = pathParts.length > 2 ? pathParts.slice(0, -2).join('/') : null;
    return normalizeRepoKey({ forgeKind: inferredForge, host, basePath, owner, repo });
  }

  // 4. Full URL (`https://`, `http://`, `ssh://`) — normalize default SSH port 22 as well!
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(raw)) {
    let parsed;
    try { parsed = new URL(raw); } catch {
      throw new Error('Invalid repository URL');
    }
    // Strip embedded userinfo, query parameters, and fragments before including URL in any diagnostic!
    const safeUrlDesc = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    const host = parsed.hostname.toLowerCase();
    const rawPort = parsed.port ? Number(parsed.port) : null;
    const port = (parsed.protocol === 'ssh:' && rawPort === 22) ? null : rawPort;
    const segs = parsed.pathname.replace(/\.git$/iu, '').replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
    if (host === 'ssh.dev.azure.com' && segs[0] === 'v3' && segs.length === 4) {
      return normalizeRepoKey({ forgeKind: 'ado', host: 'dev.azure.com', port, org: segs[1], project: segs[2], repo: segs[3] });
    }
    if (host === 'dev.azure.com' || host.endsWith('.visualstudio.com')) {
      // Handle `https://dev.azure.com/<org>/<project>/_git/<repo>` and `https://<org>.visualstudio.com/<project>/_git/<repo>`
      const gitIdx = segs.indexOf('_git');
      if (host === 'dev.azure.com' && gitIdx >= 2 && segs[gitIdx + 1]) {
        return normalizeRepoKey({ forgeKind: 'ado', host: 'dev.azure.com', port, org: segs[0], project: segs[gitIdx - 1], repo: segs[gitIdx + 1] });
      }
      if (host.endsWith('.visualstudio.com') && gitIdx >= 1 && segs[gitIdx + 1]) {
        const org = host.slice(0, -'.visualstudio.com'.length);
        return normalizeRepoKey({ forgeKind: 'ado', host: 'dev.azure.com', port, org, project: segs[gitIdx - 1], repo: segs[gitIdx + 1] });
      }
      throw new Error(`Unsupported Azure DevOps repository URL shape: "${safeUrlDesc}"`);
    }
    const inferredForge = host === 'github.com' || host.endsWith('.github.com') ? 'github' : (defaultForgeKind === 'ado' ? 'gitea' : defaultForgeKind);
    if (segs.length < 2) throw new Error(`Repository URL missing owner/repo path: "${safeUrlDesc}"`);
    const repo = segs[segs.length - 1];
    const owner = segs[segs.length - 2];
    const basePath = segs.length > 2 ? segs.slice(0, -2).join('/') : null;
    const githubSshEndpoint = canonicalGitHubSshEndpoint({ host, port, transport: parsed.protocol.slice(0, -1), basePath });
    if (githubSshEndpoint) return normalizeRepoKey({ forgeKind: 'github', ...githubSshEndpoint, owner, repo });
    return normalizeRepoKey({ forgeKind: inferredForge, host, port, basePath, owner, repo });
  }

  // 5. Shorthand `owner/repo` (or ADO `org/project/repo`)
  const plainParts = raw.replace(/\.git$/iu, '').replace(/^\/+|\/+$/gu, '').split('/').filter(Boolean);
  if (defaultForgeKind === 'ado' && plainParts.length === 3) {
    return normalizeRepoKey({ forgeKind: 'ado', host: defaultHost === 'github.com' ? 'dev.azure.com' : defaultHost, org: plainParts[0], project: plainParts[1], repo: plainParts[2] });
  }
  if (plainParts.length === 2) {
    return normalizeRepoKey({ forgeKind: defaultForgeKind, host: defaultHost, owner: plainParts[0], repo: plainParts[1] });
  }
  throw new Error(`Cannot normalize repository identifier "${raw}": expected canonical repoKey, URL, or owner/repo`);
}

function validateMachineEntry(m, idx) {
  if (!m || typeof m !== 'object' || Array.isArray(m)) {
    throw new Error(`Blueprint machines[${idx}] must be an object`);
  }
  const machineId = assertValidMachineId(m.machineId, `machines[${idx}].machineId`);
  const os = typeof m.os === 'string' && m.os.trim() ? m.os.trim().toLowerCase() : 'linux';
  const driver = typeof m.driver === 'string' && m.driver.trim() ? m.driver.trim() : 'local';
  const role = typeof m.role === 'string' && m.role.trim() ? m.role.trim() : 'worker';
  const allowedEngines = Array.isArray(m.allowedEngines)
    ? m.allowedEngines.filter(e => typeof e === 'string' && e.trim()).map(e => e.trim().toLowerCase())
    : ['podman'];
  const capabilities = Array.isArray(m.capabilities)
    ? m.capabilities.filter(c => typeof c === 'string' && c.trim()).map(c => c.trim())
    : [];
  return {
    ...m,
    machineId,
    displayName: typeof m.displayName === 'string' && m.displayName.trim() ? m.displayName.trim() : machineId,
    os,
    driver,
    role,
    allowedEngines,
    capabilities,
  };
}

function validateVenueSourceEntry(s, idx) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) {
    throw new Error(`Blueprint venueSources[${idx}] must be an object`);
  }
  const sourceId = assertSafeId(s.sourceId, `venueSources[${idx}].sourceId`);
  const machineId = assertValidMachineId(s.machineId, `venueSources[${idx}].machineId`);
  const locus = typeof s.locus === 'string' && s.locus.trim() ? s.locus.trim() : (typeof s.kind === 'string' && s.kind.trim() ? s.kind.trim() : 'worktree-root');
  if (!ALLOWED_LOCI.has(locus)) {
    throw new Error(`Invalid venueSources[${idx}].locus "${locus}" (expected ${[...ALLOWED_LOCI].join('|')})`);
  }
  const role = typeof s.role === 'string' && s.role.trim() ? s.role.trim() : 'writable';
  if (!ALLOWED_ROLES.has(role)) {
    throw new Error(`Invalid venueSources[${idx}].role "${role}" (expected ${[...ALLOWED_ROLES].join('|')})`);
  }
  let normalizedRepo = null;
  if (s.repoKey || s.repo) {
    normalizedRepo = normalizeRepoKey(s.repoKey || s.repo, {
      defaultForgeKind: s.forgeKind || 'github',
      defaultHost: s.forgeHost || (s.forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
    });
  }
  if (s.accountBinding !== undefined && s.accountBinding !== null) {
    assertSafeVaultBinding(s.accountBinding, `venueSources[${idx}].accountBinding`);
  }
  if (s.defaultBranch !== undefined && s.defaultBranch !== null) {
    if (typeof s.defaultBranch !== 'string' || !SAFE_BRANCH_RE.test(s.defaultBranch.trim())) {
      throw new Error(`Invalid venueSources[${idx}].defaultBranch: "${String(s.defaultBranch)}"`);
    }
  }
  if (s.defaultPrefix !== undefined && s.defaultPrefix !== null) {
    if (typeof s.defaultPrefix !== 'string' || !SAFE_PREFIX_RE.test(s.defaultPrefix.trim())) {
      throw new Error(`Invalid venueSources[${idx}].defaultPrefix: "${String(s.defaultPrefix)}"`);
    }
    try {
      assertValidVenuePrefix(s.defaultPrefix.trim(), Error);
    } catch (err) {
      throw new Error(`Invalid venueSources[${idx}].defaultPrefix: ${err?.message || String(s.defaultPrefix)}`);
    }
  }
  if (typeof s.path === 'string') {
    assertNoRawSecret(s.path, `venueSources[${idx}].path`);
  }
  return {
    ...s,
    sourceId,
    machineId,
    locus,
    kind: locus,
    role,
    repoKey: normalizedRepo ? normalizedRepo.repoKey : null,
    forgeKind: normalizedRepo ? normalizedRepo.forgeKind : (s.forgeKind || null),
    repo: normalizedRepo ? normalizedRepo.slug : (typeof s.repo === 'string' ? s.repo.trim() : null),
    defaultBranch: typeof s.defaultBranch === 'string' ? s.defaultBranch.trim() : 'main',
    accountBinding: typeof s.accountBinding === 'string' ? s.accountBinding.trim() : null,
    defaultPrefix: typeof s.defaultPrefix === 'string' ? s.defaultPrefix.trim() : null,
    path: typeof s.path === 'string' && s.path.trim() ? s.path.trim() : null,
    delegate: s.delegate && typeof s.delegate === 'object' ? s.delegate : { via: 'none' },
  };
}

function validateOciTemplateEntry(t, idx) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) {
    throw new Error(`Blueprint ociTemplates[${idx}] must be an object`);
  }
  const templateId = assertSafeId(t.templateId, `ociTemplates[${idx}].templateId`);
  if (typeof t.image !== 'string' || !t.image.trim() || t.image.trim().startsWith('-')) {
    throw new Error(`Invalid ociTemplates[${idx}].image: "${String(t.image)}"`);
  }
  assertNoRawSecret(t.image, `ociTemplates[${idx}].image`);
  return {
    ...t,
    templateId,
    image: t.image.trim(),
    trustScope: typeof t.trustScope === 'string' && t.trustScope.trim() ? t.trustScope.trim() : 'default',
  };
}

function validateComputeProfileEntry(p, idx) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    throw new Error(`Blueprint computeProfiles[${idx}] must be an object`);
  }
  const profileId = assertSafeId(p.profileId, `computeProfiles[${idx}].profileId`);
  const tier = String(p.tier || 'A').trim().toUpperCase();
  if (!ALLOWED_TIERS.has(tier)) {
    throw new Error(`Invalid computeProfiles[${idx}].tier "${tier}" (expected A|B|C)`);
  }
  return {
    ...p,
    profileId,
    tier,
    driver: typeof p.driver === 'string' && p.driver.trim() ? p.driver.trim() : 'local',
  };
}

function validateCharterEntry(c, idx) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) {
    throw new Error(`Blueprint charters[${idx}] must be an object`);
  }
  return {
    ...c,
    charterId: assertSafeId(c.charterId, `charters[${idx}].charterId`),
    role: typeof c.role === 'string' && c.role.trim() ? c.role.trim() : 'worker',
  };
}

function validateRoutineEntry(r, idx) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) {
    throw new Error(`Blueprint routines[${idx}] must be an object`);
  }
  return {
    ...r,
    routineId: assertSafeId(r.routineId, `routines[${idx}].routineId`),
    mutating: r.mutating !== false,
    enabled: r.enabled !== false,
  };
}

/**
 * Validates and normalizes a declarative Knowledge Repo Blueprint document while preserving
 * N+1 unknown fields at root and on every entry.
 */
export function validateKnowledgeBlueprint(rawDoc) {
  if (!rawDoc || typeof rawDoc !== 'object' || Array.isArray(rawDoc)) {
    throw new Error('Knowledge Blueprint must be a JSON object');
  }
  const ver = rawDoc.schemaVersion ?? 1;
  if (!Number.isInteger(ver) || ver < 1 || ver > BLUEPRINT_SCHEMA_VERSION) {
    throw new Error(`Unsupported Knowledge Blueprint schemaVersion ${String(ver)} (supported <= ${BLUEPRINT_SCHEMA_VERSION})`);
  }

  // Reject dynamic Gateway runtime collections/fields if someone tries to commit live state into Git Blueprint!
  const forbiddenRuntimeFields = [
    'venues', 'attachments', 'sessions', 'assets', 'claims', 'tasks', 'handoffs',
    'commissioningOps', 'liveAllocations', 'activeLeases', 'activeAttachments', 'ephemeralSessions',
  ];
  for (const forbidden of forbiddenRuntimeFields) {
    if (rawDoc[forbidden] !== undefined) {
      throw new Error(`Knowledge Blueprint must not contain dynamic Gateway runtime field "${forbidden}"`);
    }
  }

  // Recursively verify NO inline secrets or credentials exist anywhere in the Blueprint (including N+1 fields)!
  assertTreeContainsNoSecrets(rawDoc, 'blueprint');

  const assertArrayOrUndefined = (val, field) => {
    if (val === undefined) return [];
    if (!Array.isArray(val)) {
      throw new Error(`Knowledge Blueprint field "${field}" must be an array (got ${typeof val})`);
    }
    return val;
  };

  const seenMachines = new Set();
  const machines = assertArrayOrUndefined(rawDoc.machines, 'machines').map((m, i) => {
    const clean = validateMachineEntry(m, i);
    if (seenMachines.has(clean.machineId)) throw new Error(`Duplicate machineId in Blueprint: "${clean.machineId}"`);
    seenMachines.add(clean.machineId);
    return clean;
  });

  const seenSources = new Set();
  const venueSources = assertArrayOrUndefined(rawDoc.venueSources, 'venueSources').map((s, i) => {
    const clean = validateVenueSourceEntry(s, i);
    if (seenSources.has(clean.sourceId)) throw new Error(`Duplicate sourceId in Blueprint: "${clean.sourceId}"`);
    seenSources.add(clean.sourceId);
    return clean;
  });

  const seenTemplates = new Set();
  const ociTemplates = assertArrayOrUndefined(rawDoc.ociTemplates, 'ociTemplates').map((t, i) => {
    const clean = validateOciTemplateEntry(t, i);
    if (seenTemplates.has(clean.templateId)) throw new Error(`Duplicate templateId in Blueprint: "${clean.templateId}"`);
    seenTemplates.add(clean.templateId);
    return clean;
  });

  const seenProfiles = new Set();
  const computeProfiles = assertArrayOrUndefined(rawDoc.computeProfiles, 'computeProfiles').map((p, i) => {
    const clean = validateComputeProfileEntry(p, i);
    if (seenProfiles.has(clean.profileId)) throw new Error(`Duplicate profileId in Blueprint: "${clean.profileId}"`);
    seenProfiles.add(clean.profileId);
    return clean;
  });

  const seenCharters = new Set();
  const charters = assertArrayOrUndefined(rawDoc.charters, 'charters').map((c, i) => {
    const clean = validateCharterEntry(c, i);
    if (seenCharters.has(clean.charterId)) throw new Error(`Duplicate charterId in Blueprint: "${clean.charterId}"`);
    seenCharters.add(clean.charterId);
    return clean;
  });

  const seenRoutines = new Set();
  const routines = assertArrayOrUndefined(rawDoc.routines, 'routines').map((r, i) => {
    const clean = validateRoutineEntry(r, i);
    if (seenRoutines.has(clean.routineId)) throw new Error(`Duplicate routineId in Blueprint: "${clean.routineId}"`);
    seenRoutines.add(clean.routineId);
    return clean;
  });

  return {
    ...rawDoc,
    schemaVersion: ver,
    machines,
    venueSources,
    ociTemplates,
    computeProfiles,
    charters,
    routines,
  };
}

export function computeBlueprintDigest(blueprint) {
  const normalized = validateKnowledgeBlueprint(blueprint);
  return createHash('sha256').update(JSON.stringify(normalized), 'utf8').digest('hex');
}

export function loadKnowledgeBlueprint(blueprintPath) {
  const abs = resolve(blueprintPath);
  if (!existsSync(abs)) {
    throw new Error(`Knowledge Blueprint file not found: ${abs}`);
  }
  const raw = readVersionedState(abs, {
    supportedVersion: BLUEPRINT_SCHEMA_VERSION,
    label: 'knowledge-blueprint',
  });
  return validateKnowledgeBlueprint(raw);
}

function mergeEntriesById(existingArr, nextArr, idKey) {
  const prevById = new Map();
  if (Array.isArray(existingArr)) {
    for (const item of existingArr) {
      if (item && typeof item === 'object' && typeof item[idKey] === 'string') {
        prevById.set(item[idKey], item);
      }
    }
  }
  return nextArr.map(nextItem => {
    const prev = prevById.get(nextItem[idKey]);
    if (!prev) return nextItem;
    // Preserve N+1 unknown fields on retained entries while applying updated declared fields cleanly!
    return mergeVersionedState(prev, nextItem, {
      supportedVersion: BLUEPRINT_SCHEMA_VERSION,
      label: 'knowledge-blueprint-entry',
    });
  });
}

export function saveKnowledgeBlueprint(blueprintPath, blueprintDoc) {
  const abs = resolve(blueprintPath);
  const validated = validateKnowledgeBlueprint(blueprintDoc);
  const existing = existsSync(abs)
    ? readVersionedState(abs, { supportedVersion: BLUEPRINT_SCHEMA_VERSION, label: 'knowledge-blueprint' })
    : null;
  const merged = existing
    ? mergeVersionedState(existing, validated, { supportedVersion: BLUEPRINT_SCHEMA_VERSION, label: 'knowledge-blueprint' })
    : validated;
  // Merge retained entries by stable ID so N+1 fields on entries survive while removed entries are cleanly dropped!
  merged.machines = mergeEntriesById(existing?.machines, validated.machines, 'machineId');
  merged.venueSources = mergeEntriesById(existing?.venueSources, validated.venueSources, 'sourceId');
  merged.ociTemplates = mergeEntriesById(existing?.ociTemplates, validated.ociTemplates, 'templateId');
  merged.computeProfiles = mergeEntriesById(existing?.computeProfiles, validated.computeProfiles, 'profileId');
  merged.charters = mergeEntriesById(existing?.charters, validated.charters, 'charterId');
  merged.routines = mergeEntriesById(existing?.routines, validated.routines, 'routineId');
  // Re-validate the FINAL merged document before atomic write so preserved unknown fields or forbidden
  // runtime fields from an existing file can NEVER bypass secret or runtime-state rejection!
  const finalDoc = validateKnowledgeBlueprint(merged);
  writeVersionedStateAtomic(abs, finalDoc, {
    supportedVersion: BLUEPRINT_SCHEMA_VERSION,
    label: 'knowledge-blueprint',
  });
  return finalDoc;
}

/**
 * Reconciles a validated Knowledge Repo Blueprint ONE-WAY into Gateway's central `stateStore`:
 *   - Upserts declared machines and approved Venue Sources (tagged with `blueprintManaged: true`).
 *   - Marks previously Blueprint-managed Venue Sources removed from the Blueprint as
 *     `decommissioned: true` (stopping NEW allocations) WITHOUT deleting live Venues, worktrees,
 *     or active attachments!
 *   - Never writes dynamic Gateway allocations back to the Blueprint file.
 */
export function reconcileBlueprintToGateway({
  blueprint,
  stateStore,
  actor = 'blueprint-reconciler',
  nowMs = Date.now(),
} = {}) {
  if (!stateStore || typeof stateStore.upsertVenueSource !== 'function') {
    throw new Error('reconcileBlueprintToGateway requires an active Gateway stateStore');
  }
  if (stateStore.readOnly || stateStore.standby) {
    throw new Error('Cannot reconcile Blueprint into a read-only or standby Gateway stateStore');
  }
  const bp = validateKnowledgeBlueprint(blueprint);
  const digest = computeBlueprintDigest(bp);
  const reconciledAt = new Date(nowMs).toISOString();

  const machinesUpserted = [];
  if (typeof stateStore.upsertMachine === 'function') {
    for (const m of bp.machines) {
      const existing = typeof stateStore.getMachine === 'function' ? stateStore.getMachine(m.machineId) : null;
      stateStore.upsertMachine({
        machineId: m.machineId,
        status: existing?.status || 'offline',
        platform: {
          ...(existing?.platform && typeof existing.platform === 'object' ? existing.platform : {}),
          os: m.os,
        },
        providers: existing?.providers || [],
        metadata: {
          ...(existing?.metadata || {}),
          blueprintManaged: true,
          blueprintDigest: digest,
          displayName: m.displayName,
          driver: m.driver,
          role: m.role,
          allowedEngines: m.allowedEngines,
          capabilities: m.capabilities,
          reconciledAt,
        },
      });
      machinesUpserted.push(m.machineId);
    }
  }

  const declaredSourceIds = new Set();
  const sourcesUpserted = [];
  for (const s of bp.venueSources) {
    declaredSourceIds.add(s.sourceId);
    const existing = typeof stateStore.getVenueSource === 'function' ? stateStore.getVenueSource(s.sourceId) : null;
    const adoptingLegacy = Boolean(existing && existing.metadata?.blueprintManaged !== true);
    const baseExistingMeta = { ...(existing?.metadata || {}) };
    if (adoptingLegacy) {
      // Explicitly null out non-admin legacy routing fields because upsertVenueSource deep-merges metadata!
      baseExistingMeta.allocatorService = null;
      baseExistingMeta.allocatorRole = null;
      baseExistingMeta.venueService = null;
      baseExistingMeta.venueRole = null;
    }
    const clearFields = [];
    if (!s.path) clearFields.push('path');
    if (!s.defaultPrefix) clearFields.push('defaultPrefix');
    stateStore.upsertVenueSource({
      sourceId: s.sourceId,
      machineId: s.machineId,
      kind: s.locus,
      repo: s.repo || s.sourceId,
      path: s.path || undefined,
      defaultPrefix: s.defaultPrefix || undefined,
      ...(clearFields.length > 0 ? { clearFields } : {}),
      owner: adoptingLegacy ? actor : (existing?.owner || actor),
      metadata: {
        ...baseExistingMeta,
        ...(typeof s.allocatorService === 'string' && s.allocatorService.trim() ? { allocatorService: s.allocatorService.trim() } : {}),
        ...(typeof s.allocatorRole === 'string' && s.allocatorRole.trim() ? { allocatorRole: s.allocatorRole.trim() } : {}),
        blueprintManaged: true,
        blueprintDigest: digest,
        decommissioned: false,
        repoKey: s.repoKey,
        forgeKind: s.forgeKind,
        role: s.role,
        locus: s.locus,
        defaultBranch: s.defaultBranch,
        accountBinding: s.accountBinding,
        delegate: s.delegate,
        worktreePolicy: s.worktreePolicy || null,
        containerPolicy: s.containerPolicy || null,
        reconciledAt,
      },
    });
    sourcesUpserted.push(s.sourceId);
  }

  // Sources removed from the Blueprint stop NEW allocations (`decommissioned: true`) while preserving
  // every existing live Venue, worktree asset, and active attachment untouched!
  const sourcesDecommissioned = [];
  const existingSources = typeof stateStore.listVenueSources === 'function' ? stateStore.listVenueSources() : [];
  for (const existing of existingSources) {
    if (existing?.metadata?.blueprintManaged !== true) continue;
    if (declaredSourceIds.has(existing.sourceId)) continue;
    if (existing.metadata.decommissioned === true) continue;
    stateStore.upsertVenueSource({
      sourceId: existing.sourceId,
      machineId: existing.machineId,
      kind: existing.kind,
      repo: existing.repo,
      path: existing.path,
      defaultPrefix: existing.defaultPrefix,
      owner: existing.owner,
      metadata: {
        ...(existing.metadata || {}),
        decommissioned: true,
        decommissionedAt: reconciledAt,
        blueprintDigest: digest,
      },
    });
    sourcesDecommissioned.push(existing.sourceId);
  }

  const preservedLiveVenues = typeof stateStore.listVenues === 'function'
    ? stateStore.listVenues().filter(v => sourcesDecommissioned.includes(v.sourceId)).map(v => v.venueId)
    : [];
  const preservedLiveAssets = typeof stateStore.listAssets === 'function'
    ? stateStore.listAssets().length
    : 0;

  return {
    reconciled: true,
    blueprintDigest: digest,
    reconciledAt,
    machinesUpserted,
    sourcesUpserted,
    sourcesDecommissioned,
    preservedLiveVenues,
    preservedLiveAssets,
    ociTemplateCount: bp.ociTemplates.length,
    computeProfileCount: bp.computeProfiles.length,
    charterCount: bp.charters.length,
    routineCount: bp.routines.length,
  };
}

/**
 * Resolves a commissioning request (`sourceId`, `repoKey`, or `repo` + optional `machineId`)
 * against the declared Venue Sources. Returns `{ matched, candidates, normalizedRepo }`.
 */
export function resolveDeclaredVenueSource(sources, {
  sourceId = null,
  repoKey = null,
  repo = null,
  machineId = null,
  forgeKind = null,
  forgeHost = null,
} = {}) {
  const list = Array.isArray(sources) ? sources : [];
  const filterByMachine = (arr) => (machineId ? arr.filter(s => s.machineId === machineId) : arr);

  if (typeof sourceId === 'string' && sourceId.trim()) {
    const exact = filterByMachine(list.filter(s => s.sourceId === sourceId.trim()));
    return { matched: exact.length === 1 ? exact[0] : null, candidates: exact, normalizedRepo: null };
  }

  const rawTarget = (typeof repoKey === 'string' && repoKey.trim())
    ? repoKey.trim()
    : (typeof repo === 'string' && repo.trim() ? repo.trim() : null);
  if (!rawTarget) {
    return { matched: null, candidates: [], normalizedRepo: null };
  }

  let normalized = null;
  try {
    normalized = normalizeRepoKey(rawTarget, {
      defaultForgeKind: forgeKind || 'github',
      defaultHost: forgeHost || (forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
    });
  } catch { /* Fall back to slug/sourceId matching below if plain short name. */ }

  const needle = rawTarget.toLowerCase();
  const candidates = filterByMachine(list.filter(s => {
    const rawSRepoKey = typeof s.repoKey === 'string' && s.repoKey.trim()
      ? s.repoKey.trim()
      : (typeof s.metadata?.repoKey === 'string' && s.metadata.repoKey.trim() ? s.metadata.repoKey.trim() : '');
    let canonicalSRepoKey = rawSRepoKey;
    if (rawSRepoKey) {
      try { canonicalSRepoKey = normalizeRepoKey(rawSRepoKey).repoKey; } catch {}
    }
    const sRepo = String(s.repo || '').toLowerCase();
    const sId = String(s.sourceId || '').toLowerCase();
    // When both the request and the declared source have canonical repoKeys, exact key equality
    // (preserving case-sensitive mount basePaths while folding host/owner/repo) is authoritative!
    if (normalized && canonicalSRepoKey) {
      return canonicalSRepoKey === normalized.repoKey;
    }
    if (canonicalSRepoKey === rawTarget || sId === needle || sRepo === needle) return true;
    if (normalized && sRepo && sRepo === normalized.slug) return true;
    if (sRepo && sRepo.endsWith(`/${needle}`)) return true;
    return false;
  }));

  return {
    matched: candidates.length === 1 ? candidates[0] : null,
    candidates,
    normalizedRepo: normalized,
  };
}

/**
 * Single-call commissioning (`venue_commission`):
 * - For declared, non-decommissioned Blueprint spaces: enforces role policy (refuses writable
 *   commissioning on `read-only`/`reference`/`delegated` sources) and invokes `provisionFn`,
 *   returning either `status: 'ready'` or a resumable `status: 'converging'` operation handle.
 * - For undeclared repositories: refuses automatic provisioning and returns a structured
 *   `status: 'scope-expansion-required'` proposal with normalized `repoKey`, proposed Vault
 *   `accountBinding`, and `role` for explicit operator approval.
 */
export async function commissionDeclaredVenue({
  venueSources = [],
  provisionFn = null,
  request = {},
  nowMs = Date.now(),
} = {}) {
  if (!request || typeof request !== 'object') {
    throw new Error('commissionDeclaredVenue requires a request object');
  }
  const {
    sourceId = null,
    repoKey = null,
    repo = null,
    machineId = null,
    forgeKind = null,
    forgeHost = null,
    readOnly = false,
    proposedAccountBinding = null,
    proposedRole = 'writable',
    proposedLocus = 'worktree-root',
    proposedPath = null,
  } = request;

  if (!sourceId && !repoKey && !repo) {
    throw new Error('venue_commission requires sourceId, repoKey, or repo');
  }

  const { matched, candidates, normalizedRepo } = resolveDeclaredVenueSource(venueSources, {
    sourceId,
    repoKey,
    repo,
    machineId,
    forgeKind,
    forgeHost,
  });

  if (candidates.length > 1) {
    throw new Error(
      `Multiple declared Venue sources match "${sourceId || repoKey || repo}" (${candidates.map(c => c.sourceId).join(', ')}); pass an explicit sourceId or machineId`,
    );
  }

  if (!matched) {
    const norm = normalizedRepo || (repoKey || repo ? normalizeRepoKey(repoKey || repo, {
      defaultForgeKind: forgeKind || 'github',
      defaultHost: forgeHost || (forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
    }) : null);
    if (!norm) {
      throw new Error(`Undeclared Venue source "${String(sourceId)}" cannot be proposed for scope expansion without repo or repoKey`);
    }
    const safeRole = ALLOWED_ROLES.has(proposedRole) ? proposedRole : 'writable';
    const safeLocus = ALLOWED_LOCI.has(proposedLocus) ? proposedLocus : 'worktree-root';
    const safeBinding = proposedAccountBinding
      ? assertSafeVaultBinding(proposedAccountBinding, 'proposedAccountBinding')
      : `vault:${`${norm.forgeKind}-${norm.owner}`.replace(/[^a-z0-9._-]/gu, '-').slice(0, 64)}`;
    const suggestedSourceId = sourceId
      ? assertSafeId(sourceId, 'sourceId')
      : deriveDefaultSourceId(norm, machineId);

    return {
      status: 'scope-expansion-required',
      commissioned: false,
      requiresOperatorApproval: true,
      proposalId: `exp-${randomUUID()}`,
      createdAt: new Date(nowMs).toISOString(),
      proposedSource: {
        sourceId: suggestedSourceId,
        repoKey: norm.repoKey,
        forgeKind: norm.forgeKind,
        repo: norm.slug,
        machineId: machineId || null,
        locus: safeLocus,
        role: safeRole,
        accountBinding: safeBinding,
        defaultBranch: 'main',
        path: proposedPath || null,
      },
      summary: `Repository "${norm.repoKey}" is not declared in the Knowledge Repo Blueprint. Operator approval is required to amend the Blueprint with accountBinding="${safeBinding}" and role="${safeRole}" before commissioning.`,
    };
  }

  const isDecommissioned = matched.decommissioned === true || matched.metadata?.decommissioned === true;
  if (isDecommissioned) {
    throw new Error(`Venue source "${matched.sourceId}" was removed from the Blueprint (decommissioned); refusing new allocation`);
  }

  const effectiveRole = matched.role || matched.metadata?.role || 'writable';
  if (readOnly) {
    throw new Error(
      `Read-only Venue commissioning is not yet supported end-to-end for "${matched.sourceId}"; refusing to provision a writable Venue for a readOnly request`,
    );
  }
  if (effectiveRole !== 'writable') {
    throw new Error(
      `Venue source "${matched.sourceId}" has Blueprint role "${effectiveRole}": refusing writable commissioning (amend Blueprint role to writable when authorized)`,
    );
  }
  const delegateVia = matched.delegate?.via || matched.metadata?.delegate?.via || 'none';
  if (delegateVia !== 'none') {
    throw new Error(
      `Venue source "${matched.sourceId}" is agent-guarded (delegate.via="${delegateVia}"); refusing direct writable commissioning`,
    );
  }

  if (typeof provisionFn !== 'function') {
    throw new Error('commissionDeclaredVenue requires a provisionFn callback to materialize declared Venues');
  }

  const operationId = `comm-${randomUUID()}`;
  const out = await provisionFn({
    operationId,
    source: matched,
    request: {
      ...request,
      sourceId: matched.sourceId,
      machineId: matched.machineId,
      repo: matched.repo,
      repoKey: matched.repoKey || matched.metadata?.repoKey || null,
      accountBinding: matched.accountBinding || matched.metadata?.accountBinding || null,
      role: effectiveRole,
      readOnly: Boolean(readOnly),
    },
  });

  if (out && (out.status === 'pending' || out.status === 'converging')) {
    const hasProviderHandle = typeof out.operationId === 'string' && out.operationId.trim().length > 0
      && typeof out.resumeToken === 'string' && out.resumeToken.trim().length > 0;
    const canResume = out.resumable !== false && hasProviderHandle;
    return {
      status: 'converging',
      commissioned: false,
      resumable: canResume,
      operationId: canResume ? out.operationId.trim() : null,
      ...(canResume ? { resumeToken: out.resumeToken.trim() } : {}),
      pollAfterMs: Number.isInteger(out.pollAfterMs) && out.pollAfterMs >= 500 ? out.pollAfterMs : 3000,
      sourceId: matched.sourceId,
      repoKey: matched.repoKey || matched.metadata?.repoKey || null,
      machineId: matched.machineId,
      ...(out.deduplicated ? { deduplicated: true } : {}),
      detail: out.detail || (canResume
        ? 'Compute is converging; resume with operationId and resumeToken'
        : 'Compute is converging; provider did not return a resumable handle'),
    };
  }

  return {
    status: 'ready',
    commissioned: true,
    operationId: out?.operationId || operationId,
    sourceId: matched.sourceId,
    repoKey: matched.repoKey || matched.metadata?.repoKey || null,
    machineId: matched.machineId,
    role: effectiveRole,
    ...out,
  };
}

/**
 * Applies an operator-approved scope expansion to the Knowledge Repo Blueprint on disk
 * (normalizing `repoKey`, Vault `accountBinding`, and `role`) and optionally reconciles
 * the amended Blueprint into Gateway's live `stateStore`!
 * Fails closed without explicit operator approval.
 */
export function approveScopeExpansion({
  blueprintPath,
  proposal,
  operatorApproval,
  stateStore = null,
  nowMs = Date.now(),
} = {}) {
  if (!operatorApproval || operatorApproval.approved !== true || typeof operatorApproval.approvedBy !== 'string' || !operatorApproval.approvedBy.trim()) {
    throw new Error('Blueprint scope expansion requires explicit operatorApproval ({ approved: true, approvedBy })');
  }
  if (!proposal || typeof proposal !== 'object') {
    throw new Error('approveScopeExpansion requires a scope-expansion proposal object');
  }
  const src = proposal.proposedSource || proposal;
  if (!src.machineId || typeof src.machineId !== 'string' || !src.machineId.trim()) {
    throw new Error('Scope expansion requires a target machineId declared in the Blueprint');
  }
  const norm = normalizeRepoKey(src.repoKey || src.repo, {
    defaultForgeKind: src.forgeKind || 'github',
    defaultHost: src.forgeHost || (src.forgeKind === 'ado' ? 'dev.azure.com' : 'github.com'),
  });
  const accountBinding = assertSafeVaultBinding(src.accountBinding, 'accountBinding');
  const role = typeof src.role === 'string' && ALLOWED_ROLES.has(src.role.trim()) ? src.role.trim() : null;
  if (!role) {
    throw new Error(`Invalid scope-expansion role "${String(src.role)}" (expected ${[...ALLOWED_ROLES].join('|')})`);
  }
  const locus = typeof src.locus === 'string' && ALLOWED_LOCI.has(src.locus.trim()) ? src.locus.trim() : 'worktree-root';
  const targetMachineId = assertValidMachineId(src.machineId, 'machineId');
  const sourceId = assertSafeId(src.sourceId || deriveDefaultSourceId(norm, targetMachineId), 'sourceId');
  const localLoci = new Set(['worktree-root', 'singleton-repo', 'static-dir']);
  const cleanPath = typeof src.path === 'string' && src.path.trim() ? src.path.trim() : null;
  if (localLoci.has(locus) && !cleanPath) {
    throw new Error(
      `Scope expansion for local locus "${locus}" requires an explicit checkout path (--path / proposal.path) so the approved source is immediately commissionable`,
    );
  }

  const bp = loadKnowledgeBlueprint(blueprintPath);
  if (!bp.machines.some(m => m.machineId === targetMachineId)) {
    throw new Error(`Scope expansion target machineId "${targetMachineId}" is not declared in Blueprint machines[] inventory`);
  }
function stableJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(v => stableJson(v)).join(',')}]`;
  const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(',')}}`;
}

  const normalizedDelegate = src.delegate && typeof src.delegate === 'object' && !Array.isArray(src.delegate)
    ? src.delegate
    : { via: 'none' };
  const addedSource = {
    sourceId,
    repoKey: norm.repoKey,
    forgeKind: norm.forgeKind,
    repo: norm.slug,
    machineId: targetMachineId,
    locus,
    role,
    accountBinding,
    defaultBranch: typeof src.defaultBranch === 'string' && src.defaultBranch.trim() ? src.defaultBranch.trim() : 'main',
    delegate: normalizedDelegate,
    ...(src.path ? { path: String(src.path).trim() } : {}),
    ...(src.defaultPrefix ? { defaultPrefix: String(src.defaultPrefix).trim() } : {}),
    ...(src.worktreePolicy && typeof src.worktreePolicy === 'object' && !Array.isArray(src.worktreePolicy)
      ? { worktreePolicy: src.worktreePolicy }
      : {}),
    ...(src.containerPolicy && typeof src.containerPolicy === 'object' && !Array.isArray(src.containerPolicy)
      ? { containerPolicy: src.containerPolicy }
      : {}),
    approvedBy: operatorApproval.approvedBy.trim(),
    approvedAt: typeof operatorApproval.approvedAt === 'string' ? operatorApproval.approvedAt : new Date(nowMs).toISOString(),
  };

  const existingSrc = bp.venueSources.find(s => s.sourceId === sourceId);
  if (existingSrc) {
    const existingDelegate = existingSrc.delegate && typeof existingSrc.delegate === 'object' ? existingSrc.delegate : { via: 'none' };
    const sameDecl = existingSrc.repoKey === addedSource.repoKey
      && existingSrc.machineId === addedSource.machineId
      && existingSrc.locus === addedSource.locus
      && existingSrc.role === addedSource.role
      && existingSrc.accountBinding === addedSource.accountBinding
      && existingSrc.defaultBranch === addedSource.defaultBranch
      && (existingSrc.path || null) === (addedSource.path || null)
      && (existingSrc.defaultPrefix || null) === (addedSource.defaultPrefix || null)
      && stableJson(existingDelegate) === stableJson(addedSource.delegate)
      && stableJson(existingSrc.worktreePolicy || null) === stableJson(addedSource.worktreePolicy || null)
      && stableJson(existingSrc.containerPolicy || null) === stableJson(addedSource.containerPolicy || null);
    if (!sameDecl) {
      throw new Error(`Blueprint already declares sourceId "${sourceId}" with different parameters`);
    }
    const reconciled = stateStore
      ? reconcileBlueprintToGateway({ blueprint: bp, stateStore, actor: operatorApproval.approvedBy.trim(), nowMs })
      : null;
    return {
      expanded: true,
      unchanged: true,
      blueprintPath: resolve(blueprintPath),
      addedSource: existingSrc,
      blueprintDigest: computeBlueprintDigest(bp),
      reconciled,
    };
  }

  const nextBp = {
    ...bp,
    venueSources: [...bp.venueSources, addedSource],
  };
  const saved = saveKnowledgeBlueprint(blueprintPath, nextBp);
  const reconciled = stateStore
    ? reconcileBlueprintToGateway({ blueprint: saved, stateStore, actor: operatorApproval.approvedBy.trim(), nowMs })
    : null;

  return {
    expanded: true,
    unchanged: false,
    blueprintPath: resolve(blueprintPath),
    addedSource: saved.venueSources.find(s => s.sourceId === sourceId),
    blueprintDigest: computeBlueprintDigest(saved),
    reconciled,
  };
}
