import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, realpathSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { assertValidVenuePrefix } from '../gateway/state-ahp.mjs';
import { StateStoreError } from '../gateway/state-store.mjs';

const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/u;
const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/u;

const CLEAN_GIT_ENV_KEYS = [
  'PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'HOME', 'USERPROFILE', 'TMP', 'TEMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ',
];

// Resolves the `git` binary even when invoked under Switchframe's sanitized `suite-cmd` PATH.
export function resolveGitExecutable({
  env = process.env,
  platform = process.platform,
  homeDir = homedir(),
  fileExists = existsSync,
} = {}) {
  const pathSep = platform === 'win32' ? ';' : ':';
  const exeName = platform === 'win32' ? 'git.exe' : 'git';
  const searchDirs = [];
  for (const dir of String(env.PATH || env.Path || '').split(pathSep)) {
    const clean = dir.trim().replace(/^"|"$/gu, '');
    if (clean) searchDirs.push(clean);
  }
  if (platform === 'win32') {
    const progFiles = env.ProgramFiles || env.PROGRAMFILES || join(env.SystemDrive || 'C:', 'Program Files');
    const progFiles86 = env['ProgramFiles(x86)'] || join(env.SystemDrive || 'C:', 'Program Files (x86)');
    const localAppData = env.LOCALAPPDATA || join(homeDir, 'AppData', 'Local');
    searchDirs.push(
      join(progFiles, 'Git', 'cmd'),
      join(progFiles, 'Git', 'bin'),
      join(progFiles86, 'Git', 'cmd'),
      join(localAppData, 'Programs', 'Git', 'cmd'),
    );
  } else {
    searchDirs.push('/usr/bin', '/usr/local/bin', '/opt/homebrew/bin');
  }
  const seen = new Set();
  for (const dir of searchDirs) {
    const norm = platform === 'win32' ? dir.toLowerCase() : dir;
    if (seen.has(norm)) continue;
    seen.add(norm);
    const candidate = join(dir, exeName);
    if (fileExists(candidate)) return candidate;
  }
  return 'git';
}

export function buildCleanGitEnv(baseEnv = process.env, { extraPath = [] } = {}) {
  const env = {};
  for (const key of CLEAN_GIT_ENV_KEYS) {
    if (typeof baseEnv[key] === 'string' && baseEnv[key].length > 0) env[key] = baseEnv[key];
  }
  const extras = extraPath.filter(Boolean);
  if (extras.length > 0) {
    const sep = process.platform === 'win32' ? ';' : ':';
    const existing = env.PATH || env.Path || '';
    env.PATH = [...extras, ...(existing ? [existing] : [])].join(sep);
    delete env.Path;
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_CONFIG_GLOBAL = process.platform === 'win32' ? 'NUL' : '/dev/null';
  return env;
}

export function sanitizeSlug(input, fallback = 'repo') {
  const raw = String(input || '').trim().toLowerCase().replace(/[^a-z0-9]+/gu, '-').replace(/^-+|-+$/gu, '');
  const trimmed = raw.slice(0, 40) || fallback;
  return SAFE_SLUG_RE.test(trimmed) ? trimmed : fallback;
}

export function deriveVenuePrefix(input, fallback = 'venue') {
  const base = String(input || '').trim().toLowerCase().split('/').pop() || fallback;
  let candidate = base.replace(/[^a-z0-9]+/gu, '_').replace(/^_+|_+$/gu, '');
  if (!candidate || !/^[a-z]/u.test(candidate)) candidate = `v_${candidate || fallback}`;
  candidate = candidate.slice(0, 32).replace(/_+$/gu, '');
  if (candidate.length < 2) candidate = `${candidate}_wt`;
  return assertValidVenuePrefix(candidate, StateStoreError);
}

export function assertValidGitBranch(branch) {
  if (typeof branch !== 'string' || !SAFE_BRANCH_RE.test(branch) || branch.includes('..') || branch.endsWith('/') || branch.endsWith('.lock')) {
    throw new StateStoreError('invalid-input', `Invalid Git branch name: "${String(branch)}"`);
  }
  return branch;
}

export function assertContainedPath(rootDir, targetPath) {
  const absRoot = resolve(rootDir);
  const absTarget = resolve(targetPath);
  const rel = relative(absRoot, absTarget);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new StateStoreError('invalid-input', `Worktree destination "${absTarget}" escapes configured root "${absRoot}"`);
  }
  return absTarget;
}

function defaultGitRunner(args, { cwd = null, timeoutMs = 30_000 } = {}) {
  const gitExe = resolveGitExecutable();
  const extraPath = gitExe !== 'git' ? [dirname(gitExe)] : [];
  return new Promise(resolveGit => {
    const child = spawn(gitExe, args, {
      ...(cwd ? { cwd } : {}),
      env: buildCleanGitEnv(process.env, { extraPath }),
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const outChunks = [];
    const errChunks = [];
    let settled = false;
    const finish = val => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveGit(val);
    };
    const timer = setTimeout(() => {
      try { child.kill('SIGTERM'); } catch {}
      finish({
        status: 1,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
        error: `git timed out after ${timeoutMs}ms`,
      });
    }, timeoutMs);
    timer.unref();
    child.stdout.on('data', chunk => outChunks.push(chunk));
    child.stderr.on('data', chunk => errChunks.push(chunk));
    child.once('error', err => finish({ status: 1, stdout: '', stderr: '', error: err.message }));
    child.once('close', code => finish({
      status: code ?? 1,
      stdout: Buffer.concat(outChunks).toString('utf8'),
      stderr: Buffer.concat(errChunks).toString('utf8'),
      error: null,
    }));
  });
}

/**
 * Pure-Node dynamic Git worktree allocator and managed Venue registry.
 * - Creates durable Git worktrees under a confined `worktreesRoot` using async argv-only `git`
 *   spawns with a stripped minimal environment and realpath symlink confinement.
 * - Launches zero-inference Venue adapters via injectable `launchVenue` (real SDK in production,
 *   lightweight fake in Tier 1 unit tests).
 * - Exposes two Gateway providers (`venue-allocator` for provisioning and `venue` for lifecycle
 *   `status` / `venue.attach` / `venue.detach` routing by `venueId`), both gated to Hub control mediation.
 */
export function createWorktreeAllocator({
  machineId = hostname(),
  worktreesRoot,
  sources = [],
  launchVenue,
  gitRunner = defaultGitRunner,
  venueService = 'venue',
  venueRole = 'provider',
  platform = process.platform === 'win32' ? 'windows' : (process.platform === 'darwin' ? 'macos' : 'linux'),
} = {}) {
  if (!worktreesRoot || typeof worktreesRoot !== 'string') {
    throw new Error('createWorktreeAllocator requires worktreesRoot');
  }
  if (typeof launchVenue !== 'function') {
    throw new Error('createWorktreeAllocator requires launchVenue');
  }
  const absRoot = resolve(worktreesRoot);
  mkdirSync(absRoot, { recursive: true });
  const canonicalRoot = existsSync(absRoot) ? realpathSync(absRoot) : absRoot;

  let activeVenueService = venueService;
  let activeVenueRole = venueRole;

  const sourceMap = new Map();
  for (const s of sources) {
    if (!s || typeof s.sourceId !== 'string' || !s.sourceId.trim()) continue;
    sourceMap.set(s.sourceId.trim(), { ...s, sourceId: s.sourceId.trim() });
  }

  const managedVenues = new Map(); // venueId -> { venueId, sourceId, prefix, workspace, branch, repo, runtime }
  const completedIdempotency = new Map(); // `${owner}\0${key}` -> { fingerprint, response }
  const inFlightIdempotency = new Map(); // `${owner}\0${key}` -> { fingerprint, promise }

  function resolveSource({ sourceId = null, repo = null } = {}) {
    if (sourceId && sourceMap.has(sourceId)) return sourceMap.get(sourceId);
    if (repo) {
      const needle = String(repo).trim().toLowerCase();
      for (const s of sourceMap.values()) {
        const sRepo = typeof s.repo === 'string' ? s.repo.toLowerCase() : '';
        if (sRepo === needle || s.sourceId.toLowerCase() === needle || (sRepo && sRepo.endsWith(`/${needle}`))) {
          return s;
        }
      }
    }
    return null;
  }

  function resolveDefaultBaseRef(requestedBaseRef) {
    if (typeof requestedBaseRef === 'string' && requestedBaseRef.trim()) {
      const ref = requestedBaseRef.trim();
      if (ref.startsWith('-') || /\s/u.test(ref)) {
        throw new StateStoreError('invalid-input', `Invalid baseRef: "${ref}"`);
      }
      return ref;
    }
    return 'HEAD';
  }

  async function cleanupCreatedWorktree(repoPath, workspace, branch) {
    try { await gitRunner(['-C', repoPath, 'worktree', 'remove', '--force', workspace]); } catch {}
    try { await gitRunner(['-C', repoPath, 'branch', '-D', branch]); } catch {}
  }

  async function provision(req) {
    const declared = resolveSource({ sourceId: req.sourceId, repo: req.repo });
    const repoPath = declared?.path || (typeof req.path === 'string' && req.path.trim() ? req.path.trim() : null);
    if (!declared) {
      throw new StateStoreError('not-found', `Allocator has no declared source matching "${req.sourceId || req.repo || ''}"`);
    }
    if (!repoPath || !existsSync(repoPath)) {
      throw new StateStoreError('not-found', `Declared source path does not exist on ${machineId}: ${repoPath || '(missing)'}`);
    }

    const ownerScope = typeof req.owner === 'string' && req.owner.trim() ? req.owner.trim() : 'anonymous';
    const rawIdemKey = typeof req.idempotencyKey === 'string' && req.idempotencyKey.trim() ? req.idempotencyKey.trim() : null;
    const scopedIdemKey = rawIdemKey ? `${ownerScope}\0${rawIdemKey}` : null;
    const fingerprint = JSON.stringify({
      sourceId: declared.sourceId,
      branch: req.branch || null,
      baseRef: req.baseRef || declared.baseRef || 'HEAD',
      prefix: req.prefix || null,
      kind: declared.kind || req.kind || 'worktree-root',
    });

    if (scopedIdemKey) {
      const done = completedIdempotency.get(scopedIdemKey);
      if (done) {
        if (done.fingerprint !== fingerprint) {
          throw new StateStoreError('conflict', `Idempotency key "${rawIdemKey}" was already used with different provisioning parameters`);
        }
        return { ...done.response, deduplicated: true };
      }
      const inflight = inFlightIdempotency.get(scopedIdemKey);
      if (inflight) {
        if (inflight.fingerprint !== fingerprint) {
          throw new StateStoreError('conflict', `Concurrent idempotency key "${rawIdemKey}" used with different parameters`);
        }
        return { ...(await inflight.promise), deduplicated: true };
      }
    }

    const runProvision = async () => {
      const repoLabel = declared.repo || req.repo || basename(repoPath);
      const repoSlug = sanitizeSlug(repoLabel.split('/').pop() || declared.sourceId);
      const shortId = randomBytes(4).toString('hex');
      const prefix = req.prefix
        ? assertValidVenuePrefix(String(req.prefix).trim(), StateStoreError)
        : deriveVenuePrefix(declared.defaultPrefix || repoSlug);
      const branch = req.branch
        ? assertValidGitBranch(String(req.branch).trim())
        : assertValidGitBranch(`aperture/${repoSlug}-${shortId}`);
      const baseRef = resolveDefaultBaseRef(req.baseRef || declared.baseRef);

      const sourceKind = declared.kind || req.kind || 'worktree-root';
      let workspace;
      let createdWorktree = false;

      if (sourceKind === 'worktree-root') {
        const repoWorktreeBase = assertContainedPath(canonicalRoot, join(canonicalRoot, repoSlug));
        mkdirSync(repoWorktreeBase, { recursive: true });
        // Resolve realpath after mkdir to defeat pre-existing symlink escapes under worktreesRoot!
        const canonicalRepoBase = assertContainedPath(canonicalRoot, realpathSync(repoWorktreeBase));
        workspace = assertContainedPath(canonicalRepoBase, join(canonicalRepoBase, `${repoSlug}-${shortId}`));
        if (existsSync(workspace)) {
          const st = lstatSync(workspace);
          if (st.isSymbolicLink()) {
            throw new StateStoreError('invalid-input', `Refusing pre-existing symlink at worktree destination: ${workspace}`);
          }
        }
        const addRes = await gitRunner(['-C', repoPath, 'worktree', 'add', '-b', branch, workspace, baseRef]);
        if (addRes.status !== 0) {
          throw new StateStoreError(
            'git-worktree-failed',
            `git worktree add failed for "${repoLabel}" (${addRes.status}): ${(addRes.stderr || addRes.stdout || addRes.error || '').trim()}`,
          );
        }
        createdWorktree = true;
      } else {
        workspace = resolve(repoPath);
      }

      const venueId = `venue-${repoSlug}-${shortId}`;
      let runtime = null;
      let status = {};
      try {
        runtime = await launchVenue({
          venueId,
          sourceId: declared.sourceId,
          prefix,
          workspace,
          repo: repoLabel,
          branch: createdWorktree ? branch : null,
          platform,
          source: declared,
        });
        status = typeof runtime.status === 'function' ? await runtime.status() : {};
        const venueModelRequests = status.venueModelRequests ?? 0;
        if (venueModelRequests !== 0) {
          throw new StateStoreError('zero-inference-violation', `Venue "${venueId}" reported venueModelRequests=${venueModelRequests}`);
        }
      } catch (err) {
        if (runtime && typeof runtime.dispose === 'function') {
          try { await runtime.dispose(); } catch {}
        }
        if (createdWorktree) {
          await cleanupCreatedWorktree(repoPath, workspace, branch);
        }
        throw err;
      }

      const record = {
        venueId,
        sourceId: declared.sourceId,
        prefix,
        workspace,
        repo: repoLabel,
        branch: createdWorktree ? branch : null,
        kind: createdWorktree ? 'worktree' : sourceKind,
        platform,
        tools: Array.isArray(status.tools) ? status.tools : (Array.isArray(runtime.tools) ? runtime.tools : []),
        runtime,
      };
      managedVenues.set(venueId, record);

      const response = {
        ok: true,
        venueId,
        sourceId: declared.sourceId,
        prefix,
        workspace,
        repo: repoLabel,
        branch: record.branch,
        kind: record.kind,
        platform,
        tools: record.tools,
        venueModelRequests: 0,
        service: activeVenueService,
        role: activeVenueRole,
        worktreeAssetId: createdWorktree ? `wt-${repoSlug}-${shortId}` : null,
        metadata: {
          allocatedBy: machineId,
          repoAnchor: repoPath,
        },
      };
      if (scopedIdemKey) {
        completedIdempotency.set(scopedIdemKey, { fingerprint, response });
      }
      return response;
    };

    if (scopedIdemKey) {
      const promise = runProvision();
      inFlightIdempotency.set(scopedIdemKey, { fingerprint, promise });
      try { return await promise; }
      finally { inFlightIdempotency.delete(scopedIdemKey); }
    }
    return runProvision();
  }

  function setVenueRouting({ service, role }) {
    if (typeof service === 'string' && service.trim()) activeVenueService = service.trim();
    if (typeof role === 'string' && role.trim()) activeVenueRole = role.trim();
  }

  async function handleAllocatorRpc(req) {
    if (!req || typeof req !== 'object') return { ok: false, message: 'Request must be a JSON object' };
    try {
      if (req.op === 'status') {
        return {
          ok: true,
          machineId,
          platform,
          worktreesRoot: canonicalRoot,
          sources: [...sourceMap.values()].map(s => ({
            sourceId: s.sourceId,
            repo: s.repo || null,
            kind: s.kind || 'worktree-root',
            defaultPrefix: s.defaultPrefix || null,
          })),
          activeVenues: [...managedVenues.keys()],
        };
      }
      if (req.op === 'venue.provision') {
        return await provision(req);
      }
      if (req.op === 'venue.destroy') {
        const entry = managedVenues.get(req.venueId);
        if (!entry) return { ok: false, code: 'not-found', message: `Managed venue not found: ${req.venueId}` };
        if (typeof entry.runtime?.dispose === 'function') await entry.runtime.dispose();
        managedVenues.delete(req.venueId);
        return { ok: true, venueId: req.venueId, disposed: true };
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported allocator op: ${req.op}` };
    } catch (err) {
      return { ok: false, code: err.code || 'allocator-error', message: err.message || String(err) };
    }
  }

  async function handleVenueRpc(req) {
    if (!req || typeof req !== 'object') return { ok: false, message: 'Request must be a JSON object' };
    const entry = managedVenues.get(req.venueId);
    if (!entry) {
      return { ok: false, code: 'not-found', message: `Managed venue not found on ${machineId}: ${req.venueId}` };
    }
    try {
      if (req.op === 'status') {
        const st = typeof entry.runtime?.status === 'function' ? await entry.runtime.status() : {};
        return {
          ok: true,
          venueId: entry.venueId,
          prefix: entry.prefix,
          workspace: entry.workspace,
          platform: entry.platform,
          tools: st.tools || entry.tools,
          venueModelRequests: st.venueModelRequests ?? 0,
          attachedSessions: st.attachedSessions || [],
        };
      }
      if (req.op === 'venue.attach') {
        if (typeof entry.runtime?.attach !== 'function') {
          return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, prefix: req.prefix || entry.prefix };
        }
        const res = await entry.runtime.attach(req);
        return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, ...res };
      }
      if (req.op === 'venue.detach') {
        if (typeof entry.runtime?.detach === 'function') {
          await entry.runtime.detach(req);
        }
        return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, detached: true };
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported venue op: ${req.op}` };
    } catch (err) {
      return { ok: false, code: err.code || 'venue-error', message: err.message || String(err) };
    }
  }

  async function disposeAll() {
    for (const entry of [...managedVenues.values()]) {
      try { if (typeof entry.runtime?.dispose === 'function') await entry.runtime.dispose(); } catch {}
    }
    managedVenues.clear();
  }

  return {
    machineId,
    worktreesRoot: canonicalRoot,
    sources: [...sourceMap.values()],
    managedVenues,
    provision,
    setVenueRouting,
    handleAllocatorRpc,
    handleVenueRpc,
    disposeAll,
  };
}

function makeNdjsonStreamHandler(handler) {
  return async function onStream(gwStream, streamMeta) {
    if (streamMeta?.metadata?.via !== 'hub-control') {
      return { ok: false, code: 'forbidden', message: 'Internal AHP control provider requires Hub gateway-control/1 mediation' };
    }
    let buf = '';
    let chain = Promise.resolve();
    gwStream.onData(chunk => {
      buf += (Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)).toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        chain = chain.then(async () => {
          let req;
          try { req = JSON.parse(line); }
          catch (err) {
            gwStream.write(Buffer.from(`${JSON.stringify({ ok: false, code: 'invalid-json', message: err.message })}\n`, 'utf8'));
            return;
          }
          const reply = await handler(req);
          gwStream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
        }).catch(() => {});
      }
    });
    return { ok: true };
  };
}

/**
 * Registers the worktree allocator (`venue-allocator`) and dynamic Venue router (`venue`)
 * on an active Gateway connector, and optionally publishes declared `venueSources` into
 * `gateway-control/1`.
 */
export async function registerWorktreeAllocatorOnGateway({
  connector,
  allocator,
  controlClient = null,
  registerSources = true,
  allocatorService = 'venue-allocator',
  allocatorRole = 'provider',
  venueService = 'venue',
  venueRole = 'provider',
  generation = 1,
} = {}) {
  if (typeof allocator.setVenueRouting === 'function') {
    allocator.setVenueRouting({ service: venueService, role: venueRole });
  }
  const allocReg = await connector.registerProvider({
    service: allocatorService,
    role: allocatorRole,
    generation,
    capabilities: ['venue-allocator/1', 'git-worktree', 'zero-inference'],
    metadata: { worktreesRoot: allocator.worktreesRoot, sourceCount: allocator.sources.length },
    onStream: makeNdjsonStreamHandler(req => allocator.handleAllocatorRpc(req)),
  });

  const venueReg = await connector.registerProvider({
    service: venueService,
    role: venueRole,
    generation,
    capabilities: ['tools-only', 'ahp/1.0', 'zero-inference'],
    metadata: { dynamicRouter: true },
    onStream: makeNdjsonStreamHandler(req => allocator.handleVenueRpc(req)),
  });

  const registeredSources = [];
  if (registerSources && controlClient) {
    for (const s of allocator.sources) {
      const upserted = await controlClient.call('venueSources.upsert', {
        sourceId: s.sourceId,
        machineId: allocator.machineId,
        kind: s.kind || 'worktree-root',
        path: s.path,
        repo: s.repo || s.sourceId,
        defaultPrefix: s.defaultPrefix || deriveVenuePrefix(s.repo || s.sourceId),
        platform: s.platform || (process.platform === 'win32' ? 'windows' : (process.platform === 'darwin' ? 'macos' : 'linux')),
        capabilities: ['git-worktree', 'zero-inference', 'ahp-tools'],
        metadata: {
          allocatorService,
          allocatorRole,
          venueService,
          venueRole,
          ...(s.baseRef ? { baseRef: s.baseRef } : {}),
        },
      });
      registeredSources.push(upserted);
    }
  }

  return { allocReg, venueReg, registeredSources };
}
