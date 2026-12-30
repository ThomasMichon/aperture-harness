import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { computeWorktreeBranch } from '../gateway/autonomous-compute.mjs';
import { buildCleanGitEnv } from '../gateway/git-env.mjs';
import { assertValidVenuePrefix } from '../gateway/state-ahp.mjs';
import { StateStoreError } from '../gateway/state-store.mjs';
import { disposeCleanWorktree, verifyWorktreeTrueClean } from '../gateway/worktree-clean-disposal.mjs';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { generateApertureCodename, isApertureCodename } from './codenames.mjs';

const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/u;
const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/u;

export { buildCleanGitEnv };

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
  const localConfiguredSources = new Map();
  for (const s of sources) {
    if (!s || typeof s.sourceId !== 'string' || !s.sourceId.trim()) continue;
    const sid = s.sourceId.trim();
    sourceMap.set(sid, { ...s, sourceId: sid });
    localConfiguredSources.set(sid, {
      path: typeof s.path === 'string' && s.path.trim() ? s.path.trim() : null,
      defaultPrefix: typeof s.defaultPrefix === 'string' && s.defaultPrefix.trim() ? s.defaultPrefix.trim() : null,
      repoKey: typeof s.repoKey === 'string' && s.repoKey.trim()
        ? s.repoKey.trim()
        : (typeof s.metadata?.repoKey === 'string' && s.metadata.repoKey.trim() ? s.metadata.repoKey.trim() : null),
    });
  }

  const managedVenues = new Map(); // venueId -> { venueId, sourceId, prefix, workspace, branch, repo, codename, runtime }
  const inFlightRehydrations = new Map(); // venueId -> Promise<record>
  const venueDetachGen = new Map(); // venueId -> monotonic detach generation to cancel stale startup reconciliations
  const disposingVenues = new Set();
  const disposalDir = join(canonicalRoot, '.disposal-outcomes');
  const completedIdempotency = new Map(); // `${owner}\0${key}` -> { fingerprint, response }
  const inFlightIdempotency = new Map(); // `${owner}\0${key}` -> { fingerprint, promise }
  const inFlightAllocations = new Set();
  let allocatorDraining = false;
  let drainEpoch = 0;

  const drainingReply = () => ({
    ok: false, code: 'allocator-draining', notStarted: true,
    message: `Allocator on ${machineId} is briefly paused for upgrade; retry shortly`,
  });

  async function trackAllocation(run) {
    const pending = Promise.resolve().then(run);
    inFlightAllocations.add(pending);
    try { return await pending; } finally { inFlightAllocations.delete(pending); }
  }

  async function awaitLaunches(waitIdleMs) {
    const pending = [...inFlightAllocations, ...inFlightRehydrations.values()];
    if (!pending.length) return true;
    let timer;
    try {
      return await Promise.race([
        Promise.allSettled(pending).then(() => true),
        new Promise(resolveWait => { timer = setTimeout(() => resolveWait(false), waitIdleMs); }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  function bumpVenueDetachGen(venueId) {
    const next = (venueDetachGen.get(venueId) || 0) + 1;
    venueDetachGen.set(venueId, next);
    return next;
  }

  function disposalOutcomePath(venueId) {
    const digest = createHash('sha256').update(venueId).digest('hex');
    return join(disposalDir, `${digest}.json`);
  }

  function readDisposalOutcome(venueId) {
    if (typeof venueId !== 'string' || !venueId || !existsSync(disposalDir)) return null;
    if (relative(disposalDir, realpathSync(disposalDir))) throw new Error('Disposal outcomes directory must not be a symbolic link');
    const path = disposalOutcomePath(venueId);
    const stat = lstatSync(path, { throwIfNoEntry: false });
    if (!stat) return null;
    if (!stat.isFile()) throw new Error('Disposal outcome must be a regular file');
    const record = readVersionedState(path, { label: 'worktree disposal outcome' });
    if (record.venueId !== venueId) throw new Error('Disposal outcome does not match the requested Venue');
    return record;
  }

  function saveDisposalOutcome(record) {
    mkdirSync(disposalDir, { mode: 0o700, recursive: true });
    if (relative(disposalDir, realpathSync(disposalDir))) throw new Error('Disposal outcomes directory must not be a symbolic link');
    writeVersionedStateAtomic(disposalOutcomePath(record.venueId), record);
  }

  function isAllowedRehydrationWorkspace(rawWorkspace, source = null) {
    if (typeof rawWorkspace !== 'string' || !rawWorkspace.trim() || !existsSync(rawWorkspace)) return null;
    let realWs;
    try { realWs = realpathSync(rawWorkspace); } catch { return null; }
    // Allow any directory strictly inside the confined canonical worktreesRoot.
    try {
      return assertContainedPath(canonicalRoot, realWs);
    } catch {}
    // Also allow exact declared static-dir or singleton-repo paths (never worktree-root canonical anchors!).
    const candidates = source ? [source] : [...sourceMap.values()];
    for (const s of candidates) {
      if (!s?.path || !existsSync(s.path)) continue;
      const sKind = s.kind || 'worktree-root';
      if (sKind !== 'static-dir' && sKind !== 'singleton-repo') continue;
      try {
        const realSrc = realpathSync(s.path);
        const match = process.platform === 'win32'
          ? realWs.toLowerCase() === realSrc.toLowerCase()
          : realWs === realSrc;
        if (match) return realWs;
      } catch {}
    }
    return null;
  }

  async function rehydrateVenue(req, gatewaySource = null) {
    const venueId = typeof req?.venueId === 'string' ? req.venueId.trim() : '';
    if (!venueId || disposingVenues.has(venueId) || readDisposalOutcome(venueId)?.reply) return null;
    if (managedVenues.has(venueId)) return managedVenues.get(venueId);
    if (inFlightRehydrations.has(venueId)) return inFlightRehydrations.get(venueId);
    if (allocatorDraining) throw new StateStoreError('allocator-draining', 'New Venue launches are paused for upgrade');

    const declared = rehydrationSource(req, gatewaySource);
    const safeWorkspace = isAllowedRehydrationWorkspace(req.workspace, declared);
    if (!safeWorkspace) return null;

    const p = (async () => {
      const repoLabel = req.repo || declared?.repo || basename(safeWorkspace);
      const prefix = req.prefix
        ? assertValidVenuePrefix(String(req.prefix).trim(), StateStoreError)
        : deriveVenuePrefix(declared?.defaultPrefix || repoLabel);
      const branch = typeof req.branch === 'string' && req.branch.trim() ? req.branch.trim() : null;
      const runtime = await launchVenue({
        venueId,
        sourceId: req.sourceId || declared?.sourceId || null,
        prefix,
        workspace: safeWorkspace,
        repo: repoLabel,
        branch,
        platform,
        source: declared || null,
      });
      const status = typeof runtime.status === 'function' ? await runtime.status() : {};
      const venueModelRequests = status.venueModelRequests ?? 0;
      if (venueModelRequests !== 0) {
        if (typeof runtime.dispose === 'function') { try { await runtime.dispose(); } catch {} }
        throw new StateStoreError('zero-inference-violation', `Rehydrated venue "${venueId}" reported venueModelRequests=${venueModelRequests}`);
      }
      const record = {
        venueId,
        sourceId: req.sourceId || declared?.sourceId || null,
        prefix,
        workspace: safeWorkspace,
        repo: repoLabel,
        branch,
        codename: typeof req.codename === 'string' ? req.codename : null,
        kind: declared?.kind === 'static-dir' || declared?.kind === 'singleton-repo' ? declared.kind : 'worktree',
        source: declared,
        intendedUpstreamRef: req.intendedUpstreamRef ?? null,
        platform,
        tools: Array.isArray(status.tools) ? status.tools : (Array.isArray(runtime.tools) ? runtime.tools : []),
        runtime,
      };
      managedVenues.set(venueId, record);
      return record;
    })();

    inFlightRehydrations.set(venueId, p);
    try { return await p; }
    finally { inFlightRehydrations.delete(venueId); }
  }

  function rehydrationSource(req, gatewaySource = null) {
    const configured = req.sourceId ? sourceMap.get(req.sourceId) : resolveSource({ repo: req.repo });
    const declared = configured || gatewaySource ? { ...configured, ...gatewaySource, path: gatewaySource?.path ?? configured?.path } : null;
    const anchor = typeof req.repoAnchor === 'string' && isAbsolute(req.repoAnchor) ? req.repoAnchor : null;
    if (anchor && req.sourceId && (!declared?.kind || declared.kind === 'worktree-root')) {
      return { ...declared, sourceId: req.sourceId, repo: req.repo || declared?.repo, kind: 'worktree-root', path: anchor };
    }
    return declared || null;
  }

  function resolveSource({ sourceId = null, repo = null, repoKey = null } = {}) {
    if (sourceId && sourceMap.has(sourceId)) {
      const s = sourceMap.get(sourceId);
      const sKey = s.repoKey || s.metadata?.repoKey || null;
      if (repoKey && sKey && sKey !== repoKey) return null;
      return s;
    }
    if (repoKey) {
      for (const s of sourceMap.values()) {
        const sKey = s.repoKey || s.metadata?.repoKey || null;
        if (sKey && sKey === repoKey) return s;
      }
      // When a canonical repoKey was explicitly requested, never fall through to cross-instance slug matching!
      return null;
    }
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

  function resolveProvisionSource(req) {
    const reqRepoKey = typeof req.repoKey === 'string' && req.repoKey.trim()
      ? req.repoKey.trim()
      : (typeof req.sourceMetadata?.repoKey === 'string' && req.sourceMetadata.repoKey.trim() ? req.sourceMetadata.repoKey.trim() : null);
    let declared = resolveSource({ sourceId: req.sourceId, repo: req.repo, repoKey: reqRepoKey });
    // Consume AND refresh Blueprint-managed source declarations mediated by the Gateway Hub on EVERY
    // request: distinguish omitted fields (preserve allocator-local configured anchor) from explicit
    // `clearFields` while still clearing any stale prior Blueprint-supplied override!
    if (req.sourceMetadata?.blueprintManaged === true && typeof req.sourceId === 'string' && req.sourceId.trim()) {
      const sid = req.sourceId.trim();
      const clearFields = new Set(Array.isArray(req.clearFields) ? req.clearFields : []);
      const localCfg = localConfiguredSources.get(sid) || null;
      const hasExplicitReqPath = typeof req.path === 'string' && req.path.trim().length > 0;
      if (!clearFields.has('path') && !hasExplicitReqPath && localCfg?.path && reqRepoKey && localCfg.repoKey !== reqRepoKey) {
        throw new StateStoreError(
          'conflict',
          `Blueprint repoKey "${reqRepoKey}" does not match allocator-local anchor repoKey "${localCfg.repoKey || '(unverified legacy source)'}" for source "${sid}"; supply an explicit replacement path`,
        );
      }
      const nextPath = clearFields.has('path')
        ? null
        : (hasExplicitReqPath ? req.path.trim() : (localCfg?.path ?? null));
      const nextDefaultPrefix = clearFields.has('defaultPrefix')
        ? null
        : (typeof req.defaultPrefix === 'string' && req.defaultPrefix.trim() ? req.defaultPrefix.trim() : (localCfg?.defaultPrefix ?? null));
      declared = {
        ...(declared || {}),
        sourceId: sid,
        repo: typeof req.repo === 'string' && req.repo.trim() ? req.repo.trim() : (declared?.repo || sid),
        repoKey: reqRepoKey ?? declared?.repoKey ?? null,
        path: nextPath,
        kind: typeof req.kind === 'string' && req.kind.trim() ? req.kind.trim() : (declared?.kind || 'worktree-root'),
        defaultPrefix: nextDefaultPrefix,
        ...(typeof req.sourceMetadata.defaultBranch === 'string' ? { baseRef: req.sourceMetadata.defaultBranch } : {}),
        metadata: req.sourceMetadata,
      };
      sourceMap.set(sid, declared);
    }
    const repoPath = declared?.path || (typeof req.path === 'string' && req.path.trim() ? req.path.trim() : null);
    if (!declared) {
      throw new StateStoreError('not-found', `Allocator has no declared source matching "${req.sourceId || req.repo || ''}"`);
    }
    if (req.worktreeOnly === true && (declared.kind || 'worktree-root') !== 'worktree-root') {
      throw new StateStoreError('invalid-input', 'Autonomous worktree compute requires a declared worktree source');
    }
    if (!repoPath || !existsSync(repoPath)) {
      throw new StateStoreError('not-found', `Declared source path does not exist on ${machineId}: ${repoPath || '(missing)'}`);
    }
    return { declared, repoPath };
  }

  async function provision(req) {
    const { declared, repoPath } = resolveProvisionSource(req);
    const ownerScope = typeof req.owner === 'string' && req.owner.trim() ? req.owner.trim() : 'anonymous';
    const rawIdemKey = typeof req.idempotencyKey === 'string' && req.idempotencyKey.trim() ? req.idempotencyKey.trim() : null;
    const scopedIdemKey = rawIdemKey ? `${ownerScope}\0${rawIdemKey}` : null;
    const fingerprint = JSON.stringify({
      sourceId: declared.sourceId,
      repoKey: declared.repoKey || null,
      repoPath,
      branch: req.branch || null,
      baseRef: req.baseRef || declared.baseRef || 'HEAD',
      intendedUpstreamRef: req.intendedUpstreamRef,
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
      const existingCodenames = new Set([...managedVenues.values()].map(v => v.codename).filter(Boolean));
      const codename = typeof req.codename === 'string' && isApertureCodename(req.codename)
        ? req.codename.trim()
        : generateApertureCodename({ existing: existingCodenames });
      const prefix = req.prefix
        ? assertValidVenuePrefix(String(req.prefix).trim(), StateStoreError)
        : deriveVenuePrefix(declared.defaultPrefix || repoSlug);
      const branch = req.branch
        ? assertValidGitBranch(String(req.branch).trim())
        : assertValidGitBranch(`aperture/${repoSlug}-${codename}`);
      const baseRef = resolveDefaultBaseRef(req.baseRef || declared.baseRef);
      const selectedUpstream = req.intendedUpstreamRef === undefined ? baseRef : req.intendedUpstreamRef;
      let intendedUpstreamRef = selectedUpstream === null || selectedUpstream === 'HEAD' ? null : resolveDefaultBaseRef(selectedUpstream);

      const sourceKind = declared.kind || req.kind || 'worktree-root';
      let workspace;
      let createdWorktree = false;

      if (sourceKind === 'worktree-root') {
        if (selectedUpstream !== null) {
          const resolvedRef = await gitRunner(['-C', repoPath, 'rev-parse', '--symbolic-full-name', '--verify', selectedUpstream]);
          const namedRef = resolvedRef.status === 0 ? resolvedRef.stdout.trim() : '';
          if (namedRef.startsWith('refs/')) intendedUpstreamRef = namedRef;
        }
        const repoWorktreeBase = assertContainedPath(canonicalRoot, join(canonicalRoot, repoSlug));
        mkdirSync(repoWorktreeBase, { recursive: true });
        // Resolve realpath after mkdir to defeat pre-existing symlink escapes under worktreesRoot!
        const canonicalRepoBase = assertContainedPath(canonicalRoot, realpathSync(repoWorktreeBase));
        workspace = assertContainedPath(canonicalRepoBase, join(canonicalRepoBase, `${repoSlug}-${codename}`));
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

      const venueId = `venue-${repoSlug}-${codename}`;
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
        codename,
        kind: createdWorktree ? 'worktree' : sourceKind,
        source: declared,
        intendedUpstreamRef,
        platform,
        tools: Array.isArray(status.tools) ? status.tools : (Array.isArray(runtime.tools) ? runtime.tools : []),
        runtime,
      };
      managedVenues.set(venueId, record);

      const response = {
        ok: true,
        venueId,
        codename,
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
        worktreeAssetId: createdWorktree ? `wt-${repoSlug}-${codename}` : null,
        metadata: {
          allocatedBy: machineId,
          repoAnchor: repoPath,
          intendedUpstreamRef,
          codename,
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

  async function findComputeWorktree(req) {
    const branch = computeWorktreeBranch(req.idempotencyKey);
    const { declared, repoPath } = resolveProvisionSource({ ...req, worktreeOnly: true });
    const repo = declared.repo || req.repo || basename(repoPath);
    const repoSlug = sanitizeSlug(repo.split('/').pop() || declared.sourceId);
    const repoBase = join(canonicalRoot, repoSlug);
    if (!existsSync(repoBase)) return null;
    const safeRepoBase = assertContainedPath(canonicalRoot, realpathSync(repoBase));
    const common = await gitRunner(['-C', repoPath, 'rev-parse', '--path-format=absolute', '--git-common-dir']);
    if (common.status !== 0 || !common.stdout.trim()) return null;
    const canonicalCommonDir = realpathSync(common.stdout.trim());
    let workspace;
    let codename;
    // Let Git resolve the linked repository and checked-out branch, without parsing worktree listing paths or backlinks.
    for (const entry of readdirSync(safeRepoBase, { withFileTypes: true })) {
      if (!entry.isDirectory() || !entry.name.startsWith(`${repoSlug}-`)) continue;
      const candidateCodename = entry.name.slice(repoSlug.length + 1);
      if (!isApertureCodename(candidateCodename)) continue;
      const candidate = join(safeRepoBase, entry.name);
      try {
        if (!lstatSync(join(candidate, '.git')).isFile()) continue;
        const resolved = await gitRunner(['-C', candidate, 'rev-parse', '--path-format=absolute', '--git-common-dir', '--symbolic-full-name', 'HEAD']);
        const [commonDir, ref] = resolved.stdout.trim().split(/\r?\n/u);
        if (resolved.status !== 0 || ref !== `refs/heads/${branch}`
          || relative(canonicalCommonDir, realpathSync(commonDir)) !== '') continue;
        workspace = candidate;
        codename = candidateCodename;
        break;
      } catch {
        // Missing or incomplete Git metadata is not proof of absence.
      }
    }
    if (!workspace) return null;
    const prefix = deriveVenuePrefix(declared.defaultPrefix || repoSlug);
    const venueId = `venue-${repoSlug}-${codename}`;
    return { declared, repoPath, repoSlug, branch, workspace, repo, prefix, codename, venueId };
  }

  async function recoverComputeWorktree(req) {
    const found = await findComputeWorktree(req);
    if (!found) return null;
    const { declared, repoPath, repoSlug, branch, workspace, repo, prefix, codename, venueId } = found;
    const entry = await rehydrateVenue({ venueId, sourceId: declared.sourceId, prefix, workspace, repo, branch, codename });
    if (!entry) return null;
    return {
      ok: true, exists: true, state: 'running',
      venueId, sourceId: declared.sourceId, workspace: entry.workspace, prefix, repo, branch, codename,
      kind: 'worktree', platform, tools: entry.tools, venueModelRequests: 0,
      service: activeVenueService, role: activeVenueRole, worktreeAssetId: `wt-${repoSlug}-${codename}`,
      metadata: { allocatedBy: machineId, repoAnchor: repoPath, codename },
    };
  }

  async function verifyComputeWorkspace(req) {
    const found = await findComputeWorktree(req);
    if (!found || req.venueId !== found.venueId || req.branch !== found.branch || !req.leaseId || !req.fenceToken
      || !Number.isSafeInteger(req.incarnation) || typeof req.workspacePath !== 'string' || !existsSync(req.workspacePath)
      || relative(realpathSync(found.workspace), realpathSync(req.workspacePath)) !== '') {
      return { ok: true, workspaceClean: false };
    }
    const status = await gitRunner([
      '-C', found.workspace, '--no-optional-locks', 'status',
      '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching', '--ignore-submodules=none',
    ]);
    if (status.status !== 0 || status.stdout.length) return { ok: true, workspaceClean: false };
    const branch = await gitRunner(['-C', found.workspace, 'symbolic-ref', 'HEAD']);
    if (branch.status !== 0 || branch.stdout.trim() !== `refs/heads/${found.branch}`) return { ok: true, workspaceClean: false };
    // The worktree branch itself is not evidence that its commits survive removal.
    const unique = await gitRunner([
      '-C', found.workspace, 'rev-list', '--count', 'HEAD', '--not', `--exclude=${found.branch}`, '--branches', '--remotes',
    ]);
    return { ok: true, workspaceClean: unique.status === 0 && unique.stdout.trim() === '0' };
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
        if (allocatorDraining) return drainingReply();
        return await trackAllocation(() => provision(req));
      }
      if (req.op === 'venue.verifyWorkspace') {
        return await verifyComputeWorkspace(req);
      }
      if (req.op === 'venue.lookupProvisioned') {
        if (req.owner !== 'gateway-compute') {
          throw new StateStoreError('invalid-input', 'Expected a Gateway compute worktree lookup');
        }
        const key = `${req.owner}\0${req.idempotencyKey}`;
        const completed = completedIdempotency.get(key)?.response;
        if (completed && managedVenues.has(completed.venueId)) {
          return { ...completed, exists: true, state: 'running' };
        }
        if (inFlightIdempotency.has(key)) return { ok: true, exists: true, state: 'starting' };
        if (allocatorDraining) return drainingReply();
        return await trackAllocation(() => recoverComputeWorktree(req)) || { ok: true }; // A miss is not proof of absence.
      }
      if (req.op === 'allocator.drain') {
        allocatorDraining = true;
        const epoch = drainEpoch;
        const waitIdleMs = Number.isFinite(Number(req.waitIdleMs)) ? Math.max(100, Number(req.waitIdleMs)) : 30_000;
        const deadline = performance.now() + waitIdleMs;
        const launchesDrained = await awaitLaunches(waitIdleMs);
        if (epoch !== drainEpoch) {
          return { ok: true, machineId, draining: allocatorDraining, drained: false, drainedVenues: [] };
        }
        const drainedVenues = await Promise.all([...managedVenues.values()].map(entry => {
          if (typeof entry.runtime?.drainInFlight === 'function') {
            // Still close admission when launches consumed the budget; zero permits no further wait.
            const remainingMs = launchesDrained ? Math.max(0, Math.floor(deadline - performance.now())) : 0;
            return entry.runtime.drainInFlight({ waitIdleMs: remainingMs });
          }
          return { ok: true, venueId: entry.venueId, drained: true, inFlightAtStart: 0, timedOut: false };
        }));
        return {
          ok: true,
          machineId,
          draining: allocatorDraining,
          drained: launchesDrained && epoch === drainEpoch && drainedVenues.every(v => v.drained),
          drainedVenues,
        };
      }
      if (req.op === 'allocator.undrain') {
        drainEpoch += 1;
        allocatorDraining = false;
        for (const entry of managedVenues.values()) {
          if (typeof entry.runtime?.resumeAdmission === 'function') entry.runtime.resumeAdmission();
        }
        return { ok: true, machineId, draining: false };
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
    try {
      if (req.op === 'venue.detach' && req.venueId) {
        if (disposingVenues.has(req.venueId)) {
          return { ok: false, code: 'venue-draining', message: 'Venue is checking worktree disposal; retry shortly' };
        }
        // Invalidate any stale in-flight startup reconciliation before awaiting any concurrent rehydration.
        if (req.historicalLease !== true) bumpVenueDetachGen(req.venueId);
        if (inFlightRehydrations.has(req.venueId)) {
          try { await inFlightRehydrations.get(req.venueId); } catch {}
        }
        const prior = readDisposalOutcome(req.venueId);
        if (prior && prior.leaseId === (req.leaseId ?? null) && prior.sessionId === (req.sessionId ?? null)) {
          if (prior.reply) return prior.reply;
          if (!existsSync(prior.workspace) || req.disposeIfClean !== true) {
            return { ok: false, code: 'disposal-unresolved', message: 'Worktree disposal was interrupted and could not be confirmed' };
          }
        }
      }
      let entry = managedVenues.get(req.venueId);
      if (!entry && (req.op === 'venue.attach' || req.op === 'status') && req.workspace) {
        entry = await rehydrateVenue(req);
      }
      if (!entry && req.op === 'venue.detach' && req.disposeIfClean === true && req.workspace) {
        entry = await rehydrateVenue(req);
      }
      if (!entry) {
        // Detaching an already-unloaded venue after an allocator restart (with no in-flight launch) is a clean no-op.
        if (req.op === 'venue.detach') {
          if (req.disposeIfClean === true || (req.workspace && !existsSync(req.workspace))) {
            return { ok: false, code: 'disposal-unresolved', message: 'Worktree could not be loaded and there is no confirmed disposal outcome' };
          }
          return { ok: true, venueId: req.venueId, sessionId: req.sessionId, detached: true, alreadyUnloaded: true };
        }
        return { ok: false, code: 'not-found', message: `Managed venue not found on ${machineId}: ${req.venueId}` };
      }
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
        if (disposingVenues.has(entry.venueId)) {
          return { ok: false, code: 'venue-draining', message: 'Venue is checking worktree disposal; retry shortly' };
        }
        if (typeof entry.runtime?.attach !== 'function') {
          return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, prefix: req.prefix || entry.prefix };
        }
        const res = await entry.runtime.attach(req);
        return { ok: true, venueId: entry.venueId, sessionId: req.sessionId, ...res };
      }
      if (req.op === 'venue.verifyQuiescent') {
        const quiescent = typeof entry.runtime?.verifyQuiescent === 'function'
          && await entry.runtime.verifyQuiescent() === true;
        return { ok: true, venueId: entry.venueId, quiescent };
      }
      if (req.op === 'venue.detach') {
        if (disposingVenues.has(entry.venueId)) {
          return { ok: false, code: 'venue-draining', message: 'Venue is checking worktree disposal; retry shortly' };
        }
        const reply = { ok: true, venueId: entry.venueId, sessionId: req.sessionId, detached: true };
        const checkDisposal = req.disposeIfClean === true && entry.kind === 'worktree';
        if (checkDisposal) disposingVenues.add(entry.venueId);
        try {
          if (typeof entry.runtime?.detach === 'function') await entry.runtime.detach(req);
          if (checkDisposal) {
            const source = entry.source?.path && existsSync(entry.source.path)
              ? entry.source : rehydrationSource({ ...req, sourceId: entry.sourceId });
            reply.disposal = await checkAndDisposeWorktree({ ...entry, source }, req, reply);
          }
          return reply;
        } finally {
          if (checkDisposal) disposingVenues.delete(entry.venueId);
        }
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported venue op: ${req.op}` };
    } catch (err) {
      return { ok: false, code: err.code || 'venue-error', message: err.message || String(err) };
    }
  }

  async function checkAndDisposeWorktree(entry, req, reply) {
    const retain = (reasons, dirtyState = 'unknown') => ({ disposed: false, dirtyState, reasons });
    try {
      if (!entry.source?.path || (entry.source.kind || 'worktree-root') !== 'worktree-root' || !existsSync(entry.source.path)) {
        return retain(['disposal-unconfirmed:source-anchor-unavailable']);
      }
      assertContainedPath(canonicalRoot, realpathSync(entry.workspace));
      if (typeof entry.runtime?.status !== 'function' || typeof entry.runtime?.dispose !== 'function') {
        return retain(['writers-not-stopped']);
      }
      const status = await entry.runtime.status();
      if (status.attachedSessions?.length || Object.keys(status.connectivity || {}).length) {
        return retain(['venue-still-in-use']);
      }
      const runGit = async args => {
        const result = await gitRunner(args, { timeoutMs: 1200 });
        if (result.status !== 0) throw new Error((result.stderr || result.error || 'Git failed').trim());
        return result;
      };
      const source = entry.source;
      const intendedUpstreamRef = entry.intendedUpstreamRef;
      const verification = await verifyWorktreeTrueClean({
        workspaceDir: entry.workspace,
        intendedUpstreamRef,
        stopWritersFn: async () => {
          if (typeof entry.runtime.verifyQuiescent === 'function' && await entry.runtime.verifyQuiescent() !== true) return false;
          const stopped = await entry.runtime.dispose({ requireWriterStop: true });
          if (stopped === false || stopped?.stopped === false) return false;
          managedVenues.delete(entry.venueId);
          return true;
        },
        gitRunner: runGit,
      });
      if (!verification.clean) return retain(verification.reasons, verification.dirtyState);
      const outcome = {
        venueId: entry.venueId, workspace: entry.workspace,
        leaseId: req.leaseId ?? null, sessionId: req.sessionId ?? null,
      };
      saveDisposalOutcome(outcome);
      const disposal = await disposeCleanWorktree({
        repoPath: source.path, workspaceDir: entry.workspace, verification, gitRunner: runGit,
      });
      saveDisposalOutcome({ ...outcome, reply: { ...reply, disposal } });
      return disposal;
    } catch (err) {
      if (!existsSync(entry.workspace)) {
        throw new StateStoreError('disposal-unresolved', 'Worktree has disappeared without a durable disposal acknowledgment');
      }
      if (readDisposalOutcome(entry.venueId) && existsSync(entry.workspace)) {
        rmSync(disposalOutcomePath(entry.venueId), { force: true });
      }
      return retain([`disposal-unconfirmed:${err.message}`]);
    }
  }

  /**
   * Reconciles active Venue attachments belonging to this machine from Gateway's authoritative
   * state store across Switchframe version updates or allocator restarts: rehydrates on-disk
   * worktree Venues and reconnects them to their live Host sessions automatically.
   */
  async function reconcileActiveAttachments({ controlClient, onLog = null } = {}) {
    if (!controlClient || typeof controlClient.call !== 'function') {
      return { attempted: 0, connected: 0, reconnecting: 0, skipped: 0 };
    }
    const log = ev => { if (typeof onLog === 'function') onLog(ev); };
    const snap = await controlClient.call('observatory.snapshot', {});
    const venuesById = new Map((snap.venues || []).map(v => [v.venueId, v]));
    const sourcesById = new Map((snap.venueSources || []).filter(s => s.machineId === machineId).map(s => [s.sourceId, s]));
    const sessionsById = new Map((snap.sessions || []).map(s => [s.sessionId, s]));
    const hostsById = new Map((snap.hosts || []).map(h => [h.hostId, h]));

    const activeAtts = (snap.attachments || []).filter(a => {
      if (a.status !== 'attached' && a.status !== 'pending') return false;
      const v = venuesById.get(a.venueId);
      if (!v || v.machineId !== machineId || v.state === 'draining' || !v.workspace) return false;
      const s = sessionsById.get(a.sessionId);
      if (!s || s.status === 'closed' || s.status === 'suspended' || s.status === 'draining') return false;
      return true;
    });

    let connected = 0;
    let reconnecting = 0;
    let skipped = 0;

    for (const att of activeAtts) {
      const v = venuesById.get(att.venueId);
      const s = sessionsById.get(att.sessionId);
      const hostId = att.hostId || s?.metadata?.hostId || s?.machineId || null;
      const hostRec = hostId ? hostsById.get(hostId) : null;
      const startDetachGen = venueDetachGen.get(v.venueId) || 0;
      try {
        const entry = await rehydrateVenue({
          venueId: v.venueId,
          sourceId: v.sourceId,
          prefix: v.prefix,
          workspace: v.workspace,
          repo: v.metadata?.repo || null,
          repoAnchor: v.metadata?.repoAnchor || null,
          branch: v.metadata?.branch || null,
          intendedUpstreamRef: v.metadata?.intendedUpstreamRef || null,
          codename: v.metadata?.codename || null,
        }, sourcesById.get(v.sourceId));
        if (!entry) {
          skipped += 1;
          log({ event: 'venue-reconcile-skipped', venueId: v.venueId, reason: 'workspace-missing-or-unconfined', workspace: v.workspace });
          continue;
        }
        // Abort if an explicit venue.detach arrived while this venue was still launching.
        if (disposingVenues.has(v.venueId) || readDisposalOutcome(v.venueId)?.reply
            || (venueDetachGen.get(v.venueId) || 0) !== startDetachGen) {
          skipped += 1;
          log({ event: 'venue-reconcile-cancelled-by-detach', venueId: v.venueId, sessionId: att.sessionId });
          continue;
        }
        const attachReq = {
          op: 'venue.attach',
          sessionId: att.sessionId,
          venueId: v.venueId,
          prefix: att.prefix || v.prefix,
          leaseId: att.leaseId,
          expiresAt: att.leaseExpiresAt,
          hostId,
          hostService: hostRec?.service || s?.metadata?.hostService || 'ahp-host',
          hostRole: hostRec?.role || s?.metadata?.hostRole || 'provider',
          hostMachineId: hostRec?.machineId || s?.machineId || null,
          sessionUri: s?.metadata?.sessionUri || `ahp-session:/${att.sessionId}`,
        };
        let isConnected = false;
        if (typeof entry.runtime?.reconcileAttachment === 'function') {
          const out = await entry.runtime.reconcileAttachment(attachReq);
          if (out?.connected) { connected += 1; isConnected = true; }
          else reconnecting += 1;
        } else if (typeof entry.runtime?.attach === 'function') {
          await entry.runtime.attach(attachReq);
          connected += 1;
          isConnected = true;
        } else {
          connected += 1;
          isConnected = true;
        }
        // Complete Gateway confirmation for attachments that were still `pending` while this provider was offline.
        if (isConnected && att.status === 'pending') {
          await controlClient.call('venues.attach', {
            sessionId: att.sessionId,
            venueId: v.venueId,
            prefix: attachReq.prefix,
            ...(att.idempotencyKey ? { idempotencyKey: att.idempotencyKey } : {}),
          }).catch(err => {
            log({ event: 'venue-reconcile-confirm-error', venueId: v.venueId, sessionId: att.sessionId, error: err?.message || String(err) });
          });
        }
        log({ event: 'venue-reconciled', venueId: v.venueId, sessionId: att.sessionId, prefix: attachReq.prefix });
      } catch (err) {
        skipped += 1;
        log({ event: 'venue-reconcile-failed', venueId: v.venueId, sessionId: att.sessionId, error: err?.message || String(err) });
      }
    }

    const summary = { attempted: activeAtts.length, connected, reconnecting, skipped };
    if (activeAtts.length > 0) log({ event: 'venue-allocator-reconcile-complete', machineId, ...summary });
    return summary;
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
    rehydrateVenue,
    reconcileActiveAttachments,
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
    capabilities: ['venue-allocator/1', 'git-worktree', 'zero-inference', 'venue-allocator.compute-worktree/1'],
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
