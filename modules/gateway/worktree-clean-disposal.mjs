import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import {
  existsSync, lstatSync, mkdirSync, readdirSync, readFileSync,
  realpathSync, renameSync, rmSync, rmdirSync, statSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, normalize, relative, resolve, sep } from 'node:path';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { buildCleanGitEnv } from './git-env.mjs';

// Phase 8.4: Strict True-Clean Worktree Disposal & Out-of-Worktree Reproducible Cache Manager.
// Enforces the "losing nothing unique" contract from `visions/ownership-and-topology.md`:
//   1. Stop Venue-owned writers BEFORE inspecting the worktree.
//   2. Check for in-progress Git operations (rebase, merge, cherry-pick, revert, bisect).
//   3. Check staged, unstaged, untracked, AND unknown ignored files (never treating directory names
//      like `node_modules` or `target/` as blindly disposable outside explicitly declared paths).
//   4. Check stashes touching the worktree or branch (never pruning shared stashes).
//   5. Verify HEAD / branch tips against an INTENDED upstream ref or explicit durable recovery ref
//      (detecting unfetched tracking refs and squash-merge local commits that would be stranded).
//   6. Keep reproducible dependency/build caches strictly OUTSIDE disposable worktrees under
//      separate trust/platform/toolchain-scoped quotas and LRU eviction.

const SAFE_CACHE_SCOPE_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/u;
const DEVICE_NAME_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/u;
const SAFE_REF_RE = /^[A-Za-z0-9@][A-Za-z0-9._/@{}-]{0,200}$/u;
const PERSISTENT_REF_RE = /^refs\/(?!bisect\/|rewritten\/|worktree\/).+\/.+$/u;
const CACHE_INDEX_SCHEMA_VERSION = 1;
const require = createRequire(import.meta.url);

const IN_PROGRESS_GIT_MARKERS = Object.freeze([
  { path: 'rebase-merge', kind: 'rebase' },
  { path: 'rebase-apply', kind: 'rebase' },
  { path: 'MERGE_HEAD', kind: 'merge' },
  { path: 'CHERRY_PICK_HEAD', kind: 'cherry-pick' },
  { path: 'REVERT_HEAD', kind: 'revert' },
  { path: 'BISECT_START', kind: 'bisect' },
  { path: 'BISECT_HEAD', kind: 'bisect' },
  { path: 'BISECT_LOG', kind: 'bisect' },
  { path: 'sequencer', kind: 'sequencer' },
]);

export function defaultGitRunner(args, { cwd = undefined, timeoutMs = 15_000 } = {}) {
  return new Promise((resolveRun, rejectRun) => {
    execFile('git', args, {
      cwd,
      env: buildCleanGitEnv(),
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 8 * 1024 * 1024,
    }, (err, stdout, stderr) => {
      if (err) {
        const e = new Error(`git ${args.join(' ')} failed: ${String(stderr || err.message || '').trim()}`);
        e.code = err.code ?? 1;
        e.stdout = String(stdout || '');
        e.stderr = String(stderr || '');
        rejectRun(e);
        return;
      }
      resolveRun({ stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

function assertSafeRef(ref, label = 'ref') {
  if (typeof ref !== 'string' || !ref.trim()) {
    throw new Error(`${label} must be a non-empty Git ref`);
  }
  const clean = ref.trim();
  if (clean.startsWith('-') || clean.includes('..') || clean.includes('\0') || /\s/u.test(clean) || !SAFE_REF_RE.test(clean)) {
    throw new Error(`Invalid Git ${label}: "${clean}"`);
  }
  return clean;
}

function resolveWorktreeGitDir(workspaceDir) {
  const absWs = resolve(workspaceDir);
  const dotGit = join(absWs, '.git');
  if (!existsSync(dotGit)) return null;
  const st = lstatSync(dotGit);
  if (st.isDirectory()) return dotGit;
  if (st.isFile()) {
    const content = readFileSync(dotGit, 'utf8');
    const match = /^gitdir:\s*(.+)$/imu.exec(content);
    if (!match) return null;
    const raw = match[1].trim();
    return isAbsolute(raw) ? raw : resolve(absWs, raw);
  }
  return null;
}

function findInProgressGitOperations(gitDir) {
  return [...new Set(IN_PROGRESS_GIT_MARKERS
    .filter(({ path }) => lstatSync(join(gitDir, path), { throwIfNoEntry: false }))
    .map(({ kind }) => kind))];
}

function normalizeRelativePosix(p) {
  const path = String(p || '');
  return (process.platform === 'win32' ? path.replace(/\\/gu, '/') : path).replace(/^\/+|\/+$/gu, '');
}

function isDeclaredDisposablePath(relPath, declaredDisposablePaths = []) {
  const norm = normalizeRelativePosix(relPath);
  if (!norm) return false;
  for (const rawDecl of (Array.isArray(declaredDisposablePaths) ? declaredDisposablePaths : [])) {
    const decl = normalizeRelativePosix(rawDecl);
    if (!decl || decl.includes('..')) continue;
    if (norm === decl || norm.startsWith(`${decl}/`)) return true;
  }
  return false;
}

function parsePorcelainStatus(stdout) {
  const staged = [];
  const unstaged = [];
  const untracked = [];
  const ignored = [];
  // Parse NUL-terminated `git status --porcelain=v1 -z` entries cleanly (handles spaces/quotes safely).
  const tokens = String(stdout || '').split('\0');
  for (let i = 0; i < tokens.length; i++) {
    const entry = tokens[i];
    if (!entry) continue;
    const xy = entry.slice(0, 2);
    const filePath = entry.slice(3);
    if (xy === '??') {
      untracked.push(filePath);
    } else if (xy === '!!') {
      ignored.push(filePath);
    } else {
      const x = xy[0];
      const y = xy[1];
      if (x && x !== ' ') staged.push(filePath);
      if (y && y !== ' ') unstaged.push(filePath);
      // Renames/copies in `-z` format carry an extra NUL-separated source path token.
      if (x === 'R' || x === 'C' || y === 'R' || y === 'C') i += 1;
    }
  }
  return { staged, unstaged, untracked, ignored };
}

async function hasHiddenIndexFlags(workspaceDir, gitRunner) {
  const { stdout } = await gitRunner(['-C', workspaceDir, 'ls-files', '-v', '-z']);
  // Lowercase marks assume-unchanged; S marks skip-worktree. Match only the tag of each record.
  return /(?:^|\0)[a-zS] /u.test(stdout);
}

async function readWorktreeStatus(workspaceDir, gitRunner) {
  const { stdout } = await gitRunner(['-C', workspaceDir, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching']);
  return parsePorcelainStatus(stdout);
}

/**
 * Verifies whether a Git worktree is strictly **true-clean** ("losing nothing unique") and therefore
 * eligible for immediate automatic teardown upon Venue detach:
 * - Stops Venue-owned writers FIRST via `stopWritersFn` when provided.
 * - Rejects in-progress Git operations (rebase, merge, cherry-pick, revert, bisect).
 * - Rejects staged, unstaged, untracked, and ANY unknown ignored files outside `declaredDisposablePaths`.
 * - Rejects index flags that can hide tracked-file edits from Git status.
 * - Rejects stashes referencing this worktree's branch or an unattributed stash sharing its HEAD.
 * - Verifies HEAD is strictly an ancestor of the verified `intendedUpstreamRef` OR an approved durable
 *   `recoveryRefs` entry (preventing silent loss of local commits after an upstream squash merge or
 *   when tracking refs are missing/unfetched).
 */
export async function verifyWorktreeTrueClean({
  workspaceDir,
  intendedUpstreamRef = null,
  recoveryRefs = [],
  declaredDisposablePaths = [],
  stopWritersFn = null,
  gitRunner = defaultGitRunner,
} = {}) {
  if (typeof workspaceDir !== 'string' || !workspaceDir.trim()) {
    throw new Error('verifyWorktreeTrueClean requires workspaceDir');
  }
  let absWs = resolve(workspaceDir);
  if (!existsSync(absWs) || !statSync(absWs).isDirectory()) {
    return {
      clean: false,
      dirtyState: 'unknown',
      reasons: ['workspace-missing'],
      workspaceDir: absWs,
      headSha: null,
      branch: null,
      upstreamRef: null,
      inProgressOps: [],
      stagedFiles: [],
      unstagedFiles: [],
      untrackedFiles: [],
      unknownIgnoredFiles: [],
      matchingStashes: [],
      unpushedCommitCount: null,
    };
  }
  absWs = realpathSync(absWs);
  const disposablePaths = Array.isArray(declaredDisposablePaths) ? [...declaredDisposablePaths] : [];

  // 1. Stop Venue-owned writers BEFORE probing workspace state!
  if (typeof stopWritersFn === 'function') {
    try {
      const stopRes = await stopWritersFn();
      if (stopRes === false || (stopRes && stopRes.stopped === false)) {
        return {
          clean: false,
          dirtyState: 'unknown',
          reasons: ['writers-not-stopped'],
          workspaceDir: absWs,
          headSha: null,
          branch: null,
          upstreamRef: null,
          inProgressOps: [],
          stagedFiles: [],
          unstagedFiles: [],
          untrackedFiles: [],
          unknownIgnoredFiles: [],
          matchingStashes: [],
          unpushedCommitCount: null,
        };
      }
    } catch (err) {
      return {
        clean: false,
        dirtyState: 'unknown',
        reasons: [`writers-stop-failed:${err?.message || String(err)}`],
        workspaceDir: absWs,
        headSha: null,
        branch: null,
        upstreamRef: null,
        inProgressOps: [],
        stagedFiles: [],
        unstagedFiles: [],
        untrackedFiles: [],
        unknownIgnoredFiles: [],
        matchingStashes: [],
        unpushedCommitCount: null,
      };
    }
  }

  const reasons = [];

  // 2. Inspect worktree gitdir for in-progress Git operations (rebase/merge/cherry-pick/revert/bisect).
  const gitDir = resolveWorktreeGitDir(absWs);
  if (!gitDir) {
    return {
      clean: false,
      dirtyState: 'unknown',
      reasons: ['not-a-git-worktree'],
      workspaceDir: absWs,
      headSha: null,
      branch: null,
      upstreamRef: null,
      inProgressOps: [],
      stagedFiles: [],
      unstagedFiles: [],
      untrackedFiles: [],
      unknownIgnoredFiles: [],
      matchingStashes: [],
      unpushedCommitCount: null,
    };
  }
  const inProgressOps = findInProgressGitOperations(gitDir);
  reasons.push(...inProgressOps.map(kind => `in-progress-git-op:${kind}`));

  // 3. Check staged, unstaged, untracked, AND ignored files (never blindly allowing node_modules/target!).
  let statusParsed = { staged: [], unstaged: [], untracked: [], ignored: [] };
  try {
    statusParsed = await readWorktreeStatus(absWs, gitRunner);
  } catch (err) {
    reasons.push(`git-status-failed:${err?.message || String(err)}`);
  }

  if (statusParsed.staged.length > 0) reasons.push('staged-changes');
  if (statusParsed.unstaged.length > 0) reasons.push('unstaged-changes');
  if (statusParsed.untracked.length > 0) reasons.push('untracked-files');

  const unknownIgnoredFiles = statusParsed.ignored.filter(p => !isDeclaredDisposablePath(p, disposablePaths));
  if (unknownIgnoredFiles.length > 0) {
    reasons.push('unknown-ignored-files');
  }
  try {
    if (await hasHiddenIndexFlags(absWs, gitRunner)) reasons.push('hidden-index-flags');
  } catch (err) {
    reasons.push(`git-index-flags-check-failed:${err?.message || String(err)}`);
  }

  // 4. Resolve current HEAD and branch name.
  let headSha = null;
  let branch = null;
  try {
    const headRes = await gitRunner(['-C', absWs, 'rev-parse', '--verify', 'HEAD']);
    headSha = headRes.stdout.trim() || null;
  } catch {
    reasons.push('unborn-or-missing-head');
  }
  try {
    const brRes = await gitRunner(['-C', absWs, 'symbolic-ref', '--quiet', '--short', 'HEAD']);
    branch = brRes.stdout.trim() || null;
  } catch {
    branch = null; // Detached HEAD
  }

  // 5. Check stashes touching this worktree's branch/HEAD (never pruning shared stashes).
  const matchingStashes = [];
  try {
    const stashRes = await gitRunner(['-C', absWs, 'stash', 'list', '--format=%H\t%P\t%gs']);
    const lines = stashRes.stdout.split(/\r?\n/u).filter(Boolean);
    for (const line of lines) {
      const [stashHash, parentsRaw = '', msg = ''] = line.split('\t');
      const stashBranch = /^(?:On|WIP on) ([^:]+):/u.exec(msg)?.[1];
      const namedBranch = stashBranch && stashBranch !== '(no branch)' && stashBranch !== 'HEAD';
      const matches = namedBranch ? stashBranch === branch : headSha && parentsRaw.split(/\s+/u)[0] === headSha;
      if (matches) {
        matchingStashes.push({ stashHash, message: msg });
      }
    }
    if (matchingStashes.length > 0) {
      reasons.push('stash-present');
    }
  } catch (err) {
    reasons.push(`stash-check-failed:${err?.message || String(err)}`);
  }

  // 6. Verify HEAD against intended upstream ref OR explicit durable recovery refs (strictly handling
  //    unfetched/missing tracking refs and squash-merge commit loss!).
  let resolvedUpstream = null;
  let unpushedCommitCount = null;
  if (headSha) {
    const candidateRefs = [];
    if (intendedUpstreamRef) {
      candidateRefs.push(assertSafeRef(intendedUpstreamRef, 'intendedUpstreamRef'));
    } else if (branch) {
      try {
        const upRes = await gitRunner(['-C', absWs, 'rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']);
        const tracked = upRes.stdout.trim();
        if (tracked) candidateRefs.push(assertSafeRef(tracked, 'trackingUpstream'));
      } catch { /* No configured tracking upstream. */ }
    }
    for (const recRef of (Array.isArray(recoveryRefs) ? recoveryRefs : [])) {
      if (typeof recRef === 'string' && recRef.trim()) {
        candidateRefs.push(assertSafeRef(recRef, 'recoveryRef'));
      }
    }

    if (candidateRefs.length === 0) {
      reasons.push('upstream-unverified');
    } else {
      let coveredByRef = null;
      let minAhead = null;
      let anyRefResolved = false;
      for (const candidate of new Set(candidateRefs)) {
        try {
          const resolved = await gitRunner(['-C', absWs, 'rev-parse', '--symbolic-full-name', '--verify', candidate]);
          const ref = resolved.stdout.trim();
          if (!PERSISTENT_REF_RE.test(ref) || ref === `refs/heads/${branch}`) continue;
          anyRefResolved = true;
          const cntRes = await gitRunner(['-C', absWs, 'rev-list', '--count', `${ref}^{commit}..HEAD`]);
          const rawCount = cntRes.stdout.trim();
          const ahead = Number(rawCount);
          if (/^\d+$/u.test(rawCount) && Number.isSafeInteger(ahead)) {
            if (minAhead === null || ahead < minAhead) minAhead = ahead;
            if (ahead === 0) {
              coveredByRef = ref;
              break;
            }
          }
        } catch { /* Ref not yet fetched or does not exist locally. */ }
      }
      if (!anyRefResolved) {
        reasons.push('upstream-ref-unfetched-or-missing');
      } else if (coveredByRef) {
        resolvedUpstream = coveredByRef;
        unpushedCommitCount = 0;
      } else {
        unpushedCommitCount = minAhead;
        reasons.push('commits-not-in-upstream-or-recovery-ref');
      }
    }
  }

  const clean = reasons.length === 0;
  let dirtyState = 'clean';
  if (!clean) {
    if (
      reasons.includes('staged-changes')
      || reasons.includes('unstaged-changes')
      || reasons.includes('untracked-files')
      || reasons.includes('unknown-ignored-files')
      || inProgressOps.length > 0
      || matchingStashes.length > 0
    ) {
      dirtyState = 'dirty';
    } else if (reasons.includes('commits-not-in-upstream-or-recovery-ref')) {
      dirtyState = 'ahead';
    } else {
      dirtyState = 'unknown';
    }
  }

  return {
    clean,
    dirtyState,
    reasons,
    workspaceDir: absWs,
    headSha,
    branch,
    upstreamRef: resolvedUpstream,
    inProgressOps,
    stagedFiles: statusParsed.staged,
    unstagedFiles: statusParsed.unstaged,
    untrackedFiles: statusParsed.untracked,
    unknownIgnoredFiles,
    declaredDisposablePaths: disposablePaths,
    matchingStashes,
    unpushedCommitCount,
  };
}

/**
 * Safely disposes a verified true-clean Git worktree upon Venue detach:
 * - Refuses disposal unless `verification.clean === true`.
 * - Removes ONLY the target worktree (never `--force`, never pruning shared refs, stashes, or remotes).
 * - Optionally deletes ONLY the worktree's own local branch using safe `-d` (never `-D`) when verified merged.
 */
export async function disposeCleanWorktree({
  repoPath,
  workspaceDir,
  branch = null,
  headSha = null,
  deleteBranch = false,
  verification,
  gitRunner = defaultGitRunner,
} = {}) {
  if (!verification || verification.clean !== true) {
    const err = new Error(
      `Refusing worktree disposal for "${workspaceDir}": worktree is not verified true-clean (dirtyState=${verification?.dirtyState || 'unknown'}, reasons=${(verification?.reasons || []).join(',') || 'unverified'})`,
    );
    err.code = 'requires-settlement';
    throw err;
  }
  const absRepo = realpathSync(repoPath);
  const absWs = realpathSync(workspaceDir);
  if (!relative(absRepo, absWs)) {
    const err = new Error('Refusing to dispose primary repository anchor directory');
    err.code = 'forbidden';
    throw err;
  }
  if (typeof verification.workspaceDir !== 'string' || relative(realpathSync(verification.workspaceDir), absWs)
      || (branch != null && branch !== verification.branch) || (headSha != null && headSha !== verification.headSha)) {
    throw new Error('Refusing worktree disposal: verification does not match target workspace, branch or HEAD');
  }
  const safeBranch = deleteBranch ? assertSafeRef(verification.branch === branch ? branch : null, 'branch') : null;
  if (!verification.headSha || !PERSISTENT_REF_RE.test(verification.upstreamRef || '')
    || verification.upstreamRef === `refs/heads/${verification.branch}`) {
    throw new Error('Refusing worktree disposal: no persistent ref covers the verified HEAD');
  }
  const currentHead = await gitRunner(['-C', absWs, 'rev-parse', '--verify', 'HEAD']);
  let currentBranch = null;
  try { currentBranch = (await gitRunner(['-C', absWs, 'symbolic-ref', '--quiet', '--short', 'HEAD'])).stdout.trim() || null; } catch {}
  if (currentHead.stdout.trim() !== verification.headSha || currentBranch !== verification.branch) {
    throw new Error('Refusing worktree disposal: branch or HEAD changed since verification');
  }
  await gitRunner(['-C', absWs, 'merge-base', '--is-ancestor', verification.headSha, verification.upstreamRef]);

  if (await hasHiddenIndexFlags(absWs, gitRunner)) {
    const err = new Error('Refusing worktree disposal: hidden-index-flags');
    err.code = 'requires-settlement';
    throw err;
  }
  const { ignored } = await readWorktreeStatus(absWs, gitRunner);
  if (ignored.some(path => !isDeclaredDisposablePath(path, verification.declaredDisposablePaths))) {
    const err = new Error('Refusing worktree disposal: unknown-ignored-files');
    err.code = 'requires-settlement';
    throw err;
  }
  const gitDir = resolveWorktreeGitDir(absWs);
  if (!gitDir || !statSync(gitDir, { throwIfNoEntry: false })?.isDirectory()) {
    const err = new Error('Refusing worktree disposal: worktree gitdir unavailable');
    err.code = 'requires-settlement';
    throw err;
  }
  const inProgressOps = findInProgressGitOperations(gitDir);
  if (inProgressOps.length > 0) {
    const err = new Error(`Refusing worktree disposal: ${inProgressOps.map(kind => `in-progress-git-op:${kind}`).join(', ')}`);
    err.code = 'requires-settlement';
    throw err;
  }
  await gitRunner(['-C', absRepo, 'worktree', 'remove', absWs]);
  let branchDeleted = false;
  if (safeBranch) {
    try {
      const branchTip = await gitRunner(['-C', absRepo, 'rev-parse', '--verify', `refs/heads/${safeBranch}`]);
      if (branchTip.stdout.trim() === verification.headSha) {
        await gitRunner(['-C', absRepo, 'branch', '-d', '--', safeBranch]);
        branchDeleted = true;
      }
    } catch {
      branchDeleted = false;
    }
  }
  return {
    disposed: true,
    workspaceDir: absWs,
    branchDeleted,
    headSha: verification.headSha || null,
    upstreamRef: verification.upstreamRef || null,
  };
}

function realpathWithMissingTail(path) {
  try { return realpathSync(path); }
  catch (err) {
    if (err.code !== 'ENOENT' || lstatSync(path, { throwIfNoEntry: false })) throw err;
    const parent = dirname(path);
    if (parent === path) throw err;
    return join(realpathWithMissingTail(parent), basename(path));
  }
}

function containsPath(parent, child) {
  const rel = relative(parent, child);
  return !isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`);
}

function atomicCacheWrite(path, data) {
  const tmp = `${path}.${randomUUID()}.tmp`;
  try {
    writeFileSync(tmp, data, { mode: 0o600, flag: 'wx', flush: true });
    renameSync(tmp, path);
  } finally {
    rmSync(tmp, { force: true });
  }
}

/**
 * Out-of-worktree reproducible dependency/build cache pool:
 * - Lives strictly OUTSIDE disposable worktrees.
 * - Each `(trustScope, platform, toolchain)` has independent byte and entry quotas and LRU eviction.
 * - Entries are addressed by verified input manifest SHA-256 digest rather than arbitrary writable output.
 */
export function createExternalCachePool({
  cacheRoot,
  maxBytes = 512 * 1024 * 1024,
  maxEntries = 4096,
  nowMs = () => Date.now(),
} = {}) {
  if (typeof cacheRoot !== 'string' || !cacheRoot.trim()) {
    throw new Error('createExternalCachePool requires cacheRoot');
  }
  if (!Number.isFinite(maxBytes) || maxBytes < 1024) {
    throw new Error('createExternalCachePool maxBytes must be >= 1024');
  }
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new Error('createExternalCachePool maxEntries must be a positive integer');
  }
  const absRoot = resolve(cacheRoot);
  const indexPath = join(absRoot, 'cache-index.json');
  const indexContract = { supportedVersion: CACHE_INDEX_SCHEMA_VERSION, label: 'worktree cache index' };

  function withCacheLock(operation) {
    mkdirSync(absRoot, { recursive: true, mode: 0o700 });
    const lockPath = join(realpathSync(absRoot), '.cache.lock');
    const stat = lstatSync(lockPath, { throwIfNoEntry: false });
    if (stat && !stat.isFile()) throw new Error('Cache lock must be a regular file');
    try { writeFileSync(lockPath, '', { flag: 'wx', mode: 0o600 }); }
    catch (err) { if (err.code !== 'EEXIST') throw err; }
    // SQLite takes an OS-backed exclusive lock on this file and releases it on process exit.
    const { DatabaseSync } = require('node:sqlite');
    const lock = new DatabaseSync(lockPath);
    try {
      lock.exec('PRAGMA busy_timeout = 500; BEGIN EXCLUSIVE');
      return operation();
    } finally {
      lock.close();
    }
  }

  function isScopePart(s) {
    return typeof s === 'string' && s === s.trim() && SAFE_CACHE_SCOPE_RE.test(s)
      && !s.includes('..') && !s.endsWith('.') && !DEVICE_NAME_RE.test(s);
  }

  function assertSafeScopePart(val, label) {
    if (!isScopePart(val)) {
      throw new Error(`Invalid cache ${label}: "${String(val)}"`);
    }
    return val;
  }

  function loadIndex() {
    let doc = { schemaVersion: CACHE_INDEX_SCHEMA_VERSION };
    const indexStat = lstatSync(indexPath, { throwIfNoEntry: false });
    if (indexStat) {
      if (!indexStat.isFile()) throw new Error('Worktree cache index must be a regular file');
      try { doc = readVersionedState(indexPath, indexContract); }
      catch (err) {
        if (!(err instanceof SyntaxError)) throw err;
        // A truncated legacy index cannot supply metadata; rebuild quota accounting from disk.
      }
    }
    const savedEntries = doc.entries && typeof doc.entries === 'object' && !Array.isArray(doc.entries) ? doc.entries : {};
    const entries = {};
    const pendingBytes = new Map();
    const temporaryFile = /^(?:(?:artifact\.bin|cache-index\.json)\.[a-f0-9-]{36}\.tmp|cache-index\.json\.tmp\.\d+\.[a-z0-9]+\.[a-f0-9]{8})$/u;
    function scan(dir, parts) {
      if (!existsSync(dir)) return;
      for (const item of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, item.name);
        if (item.isFile() && temporaryFile.test(item.name)) {
          const st = lstatSync(path, { throwIfNoEntry: false });
          // Avoid racing a writer in another process; expire abandoned atomic writes.
          if (st && Date.now() - st.mtimeMs > 60_000) rmSync(path, { force: true });
          else if (st && parts.length === 4 && item.name.startsWith('artifact.bin.')) {
            const scopeKey = parts.slice(0, 3).join('/');
            pendingBytes.set(scopeKey, (pendingBytes.get(scopeKey) ?? 0) + st.size);
          }
        } else if (parts.length < 4 && item.isDirectory()) {
          const valid = parts.length === 3 ? /^[a-f0-9]{16,64}$/u.test(item.name) : isScopePart(item.name);
          if (valid) scan(path, [...parts, item.name]);
        } else if (parts.length === 4 && item.name === 'artifact.bin' && item.isFile()) {
          const st = lstatSync(path, { throwIfNoEntry: false });
          if (!st?.isFile()) continue;
          const [trustScope, platform, toolchain, digest] = parts;
          const key = parts.join('/');
          const lastAccessedMs = savedEntries[key]?.lastAccessedMs;
          entries[key] = {
            key, relPath: join(...parts, item.name), trustScope, platform, toolchain, digest,
            sizeBytes: st.size, lastAccessedMs: Number.isFinite(lastAccessedMs) ? lastAccessedMs : st.mtimeMs,
          };
        }
      }
    }
    scan(absRoot, []);
    return { doc, savedEntries, entries, pendingBytes };
  }

  function saveIndex({ doc, savedEntries, entries }) {
    const indexedEntries = Object.fromEntries(Object.entries(entries).map(([key, entry]) => {
      const saved = savedEntries[key];
      return [key, saved && typeof saved === 'object' && !Array.isArray(saved) ? { ...saved, ...entry } : entry];
    }));
    writeVersionedStateAtomic(indexPath, { ...doc, entries: indexedEntries }, indexContract);
  }

  function pruneEmptyCacheParents(file) {
    for (let dir = dirname(file); dir !== absRoot; dir = dirname(dir)) {
      try { rmdirSync(dir); }
      catch (err) {
        if (err.code === 'ENOENT') continue;
        if (err.code === 'ENOTEMPTY' || err.code === 'EEXIST' || err.code === 'EBUSY' || err.code === 'EPERM') break;
        throw err;
      }
    }
  }

  function assertOutsideWorktree(worktreeDir) {
    if (!worktreeDir) return;
    const realWt = realpathWithMissingTail(resolve(worktreeDir));
    const realRoot = realpathWithMissingTail(absRoot);
    if (containsPath(realWt, realRoot)) {
      throw new Error(`External cacheRoot "${realRoot}" must live strictly outside disposable worktree "${realWt}"`);
    }
  }

  function assertEntryOutsideWorktree(worktreeDir, entryDir) {
    assertOutsideWorktree(worktreeDir);
    if (!worktreeDir) return;
    const realWt = realpathWithMissingTail(resolve(worktreeDir));
    const realEntry = realpathWithMissingTail(entryDir);
    if (containsPath(realWt, realEntry) || containsPath(realEntry, realWt)) {
      throw new Error('External cache entry directory must not overlap the disposable worktree');
    }
  }

  function scopeKeyFor({ trustScope = 'default', platform = process.platform, toolchain = 'default', inputManifestHash }) {
    const t = assertSafeScopePart(trustScope, 'trustScope');
    const p = assertSafeScopePart(platform, 'platform');
    const tc = assertSafeScopePart(toolchain, 'toolchain');
    const digest = typeof inputManifestHash === 'string' && /^[a-f0-9]{16,64}$/iu.test(inputManifestHash.trim())
      ? inputManifestHash.trim().toLowerCase()
      : createHash('sha256').update(String(inputManifestHash || ''), 'utf8').digest('hex').slice(0, 32);
    const scopeKey = `${t}/${p}/${tc}`;
    return { scopeKey, key: `${scopeKey}/${digest}`, relDir: join(t, p, tc, digest), trustScope: t, platform: p, toolchain: tc, digest };
  }

  function put({ trustScope, platform, toolchain, inputManifestHash, payload, worktreeDir = null }) {
    const sc = scopeKeyFor({ trustScope, platform, toolchain, inputManifestHash });
    const bytes = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload || ''), 'utf8');
    const entryDir = join(absRoot, sc.relDir);
    assertEntryOutsideWorktree(worktreeDir, entryDir);
    return withCacheLock(() => putLocked(sc, bytes, worktreeDir, entryDir));
  }

  function putLocked(sc, bytes, worktreeDir, entryDir) {
    assertEntryOutsideWorktree(worktreeDir, entryDir);
    const idx = loadIndex();
    const pendingBytes = idx.pendingBytes.get(sc.scopeKey) ?? 0;
    if (bytes.length + pendingBytes > maxBytes) {
      const err = new Error(`Cache artifact (${bytes.length} bytes) and pending writes exceed external cache pool quota (${maxBytes} bytes)`);
      err.code = 'quota-exceeded';
      throw err;
    }
    if (relative(join(realpathWithMissingTail(absRoot), sc.relDir), realpathWithMissingTail(entryDir))) {
      throw new Error('Cache entry directory must not traverse a symbolic link');
    }
    const dataFile = join(entryDir, 'artifact.bin');
    const evicted = [];
    const scopeEntries = Object.values(idx.entries).filter(entry => entry.key.startsWith(`${sc.scopeKey}/`));
    let reservedBytes = scopeEntries.reduce((sum, entry) => sum + entry.sizeBytes, pendingBytes + bytes.length);
    const replaced = idx.entries[sc.key];
    let reservedEntries = scopeEntries.length + (replaced ? 0 : 1);
    if (replaced && reservedBytes > maxBytes) {
      // The old contents are about to be replaced, so free them before evicting unrelated entries.
      rmSync(dataFile, { force: true });
      delete idx.entries[sc.key];
      reservedBytes -= replaced.sizeBytes;
    }
    const victims = scopeEntries.filter(entry => entry.key !== sc.key)
      .sort((a, b) => (a.lastAccessedMs - b.lastAccessedMs) || a.key.localeCompare(b.key));
    for (const victim of victims) {
      if (reservedBytes <= maxBytes && reservedEntries <= maxEntries) break;
      const victimPath = resolve(absRoot, victim.relPath);
      rmSync(victimPath, { force: true });
      pruneEmptyCacheParents(victimPath);
      delete idx.entries[victim.key];
      reservedBytes -= victim.sizeBytes;
      reservedEntries -= 1;
      evicted.push(victim.key);
    }
    mkdirSync(entryDir, { recursive: true, mode: 0o700 });
    atomicCacheWrite(dataFile, bytes);

    idx.entries[sc.key] = {
      key: sc.key,
      relPath: normalize(join(sc.relDir, 'artifact.bin')),
      trustScope: sc.trustScope,
      platform: sc.platform,
      toolchain: sc.toolchain,
      digest: sc.digest,
      sizeBytes: bytes.length,
      lastAccessedMs: nowMs(),
    };

    saveIndex(idx);
    return { key: sc.key, path: dataFile, sizeBytes: bytes.length, evicted };
  }

  function get({ trustScope, platform, toolchain, inputManifestHash }) {
    const sc = scopeKeyFor({ trustScope, platform, toolchain, inputManifestHash });
    if (!existsSync(absRoot)) return null;
    return withCacheLock(() => getLocked(sc));
  }

  function getLocked(sc) {
    const idx = loadIndex();
    const entry = idx.entries[sc.key];
    if (!entry) return null;
    const dataFile = resolve(absRoot, entry.relPath);
    if (!existsSync(dataFile)) {
      delete idx.entries[sc.key];
      saveIndex(idx);
      return null;
    }
    entry.lastAccessedMs = nowMs();
    saveIndex(idx);
    return { ...entry, path: dataFile, data: readFileSync(dataFile) };
  }

  function stats() {
    const idx = existsSync(absRoot) ? withCacheLock(loadIndex) : { entries: {}, pendingBytes: new Map() };
    const entries = Object.values(idx.entries);
    const pendingBytes = [...idx.pendingBytes.values()].reduce((sum, bytes) => sum + bytes, 0);
    return {
      cacheRoot: absRoot,
      maxBytes,
      maxEntries,
      entryCount: entries.length,
      usedBytes: entries.reduce((sum, e) => sum + e.sizeBytes, pendingBytes),
    };
  }

  return { put, get, stats, assertOutsideWorktree };
}
