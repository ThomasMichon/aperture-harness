import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

// Tier 3 Internal Working Wiki for Aperture Gateway:
// - Local-only bare Git repository on a dedicated Gateway volume (NEVER synced or pushed to GitHub).
// - Atomic page commits without a mutable working tree (pure Git plumbing + temporary index + CAS update-ref).
// - Clean history, human-readable diffs, trivial revert of degraded distiller briefs, `git bundle` backup export,
//   and read-only document enumeration for Aperture Search indexing.

const DEFAULT_BRANCH = 'refs/heads/main';
const OID_RE = /^[0-9a-f]{40}$/u;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const MAX_PAGE_BYTES = 2 * 1024 * 1024; // 2 MiB max text brief (large binaries belong in Tier 2 CAS)

function ensurePrivateDir(dirPath) {
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (!existed && process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

export function normalizeWikiPagePath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new Error('Wiki page path must be a non-empty string');
  }
  const clean = rawPath.replaceAll('\\', '/').replace(/^\/+/u, '').replace(/\/+$/u, '');
  if (!clean) throw new Error('Wiki page path cannot be empty');
  const parts = clean.split('/');
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || part === '.git' || !SAFE_SEGMENT_RE.test(part)) {
      throw new Error(`Invalid wiki page path segment: "${part}"`);
    }
  }
  return parts.join('/');
}

const EMPTY_TREE_OID = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';

function buildIsolatedGitEnv(envExtra = null) {
  // Strip ALL inherited GIT_* variables so ambient GIT_OBJECT_DIRECTORY, GIT_COMMON_DIR,
  // GIT_DEFAULT_HASH, or GIT_CONFIG_* can never redirect or corrupt the bare Working Wiki volume.
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (k.toUpperCase().startsWith('GIT_')) continue;
    env[k] = v;
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_CONFIG_GLOBAL = process.platform === 'win32' ? 'NUL' : '/dev/null';
  if (envExtra) Object.assign(env, envExtra);
  return env;
}

function runGit(repoDir, args, { input = null, envExtra = null, allowFailure = false } = {}) {
  const env = buildIsolatedGitEnv(envExtra);
  const res = spawnSync('git', ['--git-dir', repoDir, ...args], {
    input,
    env,
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  if (res.status !== 0 && !allowFailure) {
    throw new Error(`git ${args[0]} failed (${res.status}): ${(res.stderr || res.stdout || '').trim()}`);
  }
  return res;
}

export function openWorkingWiki(repoDir, {
  branch = null,
  defaultAuthorName = 'Aperture Distiller',
  defaultAuthorEmail = 'wiki@example.invalid',
} = {}) {
  const absRepoDir = resolve(repoDir);
  const headPath = join(absRepoDir, 'HEAD');
  const hasHead = existsSync(headPath);
  if (branch == null) {
    if (hasHead) {
      let fastBranch = null;
      try {
        if (!existsSync(join(absRepoDir, 'commondir')) && !existsSync(join(absRepoDir, 'reftable')) && !lstatSync(headPath).isSymbolicLink()) {
          const headRaw = readFileSync(headPath, 'utf8').trim();
          if (headRaw.startsWith('ref: ')) {
            const candidate = headRaw.slice(5).trim();
            if (candidate.startsWith('refs/heads/') && !candidate.includes('..') && /^refs\/heads\/[A-Za-z0-9._/-]{1,64}$/u.test(candidate)) {
              const targetPath = join(absRepoDir, ...candidate.split('/'));
              const targetStat = lstatSync(targetPath, { throwIfNoEntry: false });
              if (!targetStat || (!targetStat.isSymbolicLink() && targetStat.isFile() && OID_RE.test(readFileSync(targetPath, 'utf8').trim()))) {
                fastBranch = candidate;
              }
            }
          }
        }
      } catch {
        fastBranch = null;
      }
      branch = fastBranch ?? runGit(absRepoDir, ['symbolic-ref', 'HEAD']).stdout.trim();
    } else {
      branch = DEFAULT_BRANCH;
    }
  }
  if (!branch.startsWith('refs/heads/') || !/^refs\/heads\/[A-Za-z0-9._/-]{1,64}$/u.test(branch) || branch.includes('..')) {
    throw new Error(`Invalid wiki branch ref: ${branch}`);
  }

  if (!hasHead) {
    ensurePrivateDir(absRepoDir);
    runGit(absRepoDir, ['init', '--bare', '--initial-branch', branch.replace('refs/heads/', ''), absRepoDir]);
    // Lock down bare repo so it can never inadvertently push to an external remote.
    runGit(absRepoDir, ['config', 'receive.denyDeleteCurrent', 'true']);
  }

  function assertLocalOnlyNoRemotes() {
    // Fast path: buildIsolatedGitEnv() sets GIT_CONFIG_NOSYSTEM=1 and GIT_CONFIG_GLOBAL=/dev/null,
    // so Git can only learn about remotes from <repo>/config (or included files), config.worktree,
    // commondir redirects, or legacy remotes/branches dirs. Defer to `git remote` unless none apply.
    let needsGitCheck = true;
    try {
      const cfgPath = join(absRepoDir, 'config');
      if (existsSync(cfgPath)
        && !existsSync(join(absRepoDir, 'commondir'))
        && !existsSync(join(absRepoDir, 'config.worktree'))
        && !existsSync(join(absRepoDir, 'remotes'))
        && !existsSync(join(absRepoDir, 'branches'))) {
        const cfg = readFileSync(cfgPath, 'utf8');
        if (!/(?:remote|include|worktreeconfig)/iu.test(cfg)) needsGitCheck = false;
      }
    } catch {
      needsGitCheck = true;
    }
    if (!needsGitCheck) return;
    // Always query Git's effective remote list so remotes added via include/includeIf/worktree/commondir can never bypass the guard.
    const out = runGit(absRepoDir, ['remote']).stdout.trim();
    if (out.length > 0) {
      throw new Error(`Working Wiki must remain local-only with zero Git remotes (found: ${out.split(/\r?\n/u).join(', ')})`);
    }
  }
  assertLocalOnlyNoRemotes();

  function headOid() {
    const looseRef = join(absRepoDir, ...branch.split('/'));
    if (existsSync(looseRef)) {
      const oid = readFileSync(looseRef, 'utf8').trim();
      if (OID_RE.test(oid)) return oid;
    }
    const res = runGit(absRepoDir, ['rev-parse', '--verify', '--quiet', branch], { allowFailure: true });
    if (res.status !== 0) return null;
    const oid = res.stdout.trim();
    return OID_RE.test(oid) ? oid : null;
  }

  function withTempIndex(fn) {
    const idxFile = join(absRepoDir, `.tmp-index-${process.pid}-${randomBytes(6).toString('hex')}`);
    const envExtra = { GIT_INDEX_FILE: idxFile };
    try {
      return fn(envExtra);
    } finally {
      try { rmSync(idxFile, { force: true }); } catch { /* Best-effort cleanup. */ }
    }
  }

  function putPage(rawPath, content, {
    message = null,
    authorName = defaultAuthorName,
    authorEmail = defaultAuthorEmail,
    expectedCommitOid,
  } = {}) {
    assertLocalOnlyNoRemotes();
    const pagePath = normalizeWikiPagePath(rawPath);
    const text = typeof content === 'string' ? content : Buffer.from(content).toString('utf8');
    if (text.includes('\0')) throw new Error('Working Wiki stores text briefs only (store binary payloads in Tier 2 CAS)');
    const bytes = Buffer.byteLength(text, 'utf8');
    if (bytes > MAX_PAGE_BYTES) {
      throw new Error(`Wiki page exceeds ${MAX_PAGE_BYTES} bytes (store large payloads in Tier 2 CAS)`);
    }

    const parent = headOid();
    // An explicit null expects an unborn branch; an omitted value imposes no precondition.
    if (expectedCommitOid !== undefined && expectedCommitOid !== parent) {
      throw new Error(`Wiki commit conflict: expected HEAD ${String(expectedCommitOid)}, actual ${String(parent)}`);
    }

    const blobOid = runGit(absRepoDir, ['hash-object', '-w', '--stdin'], { input: text }).stdout.trim();
    const treeOid = withTempIndex((envExtra) => {
      if (parent) runGit(absRepoDir, ['read-tree', parent], { envExtra });
      runGit(absRepoDir, ['update-index', '--add', '--cacheinfo', `100644,${blobOid},${pagePath}`], { envExtra });
      return runGit(absRepoDir, ['write-tree'], { envExtra }).stdout.trim();
    });

    const commitMsg = (message && String(message).trim()) || `Update ${pagePath}`;
    const commitArgs = ['commit-tree', treeOid, ...(parent ? ['-p', parent] : []), '-m', commitMsg];
    const commitOid = runGit(absRepoDir, commitArgs, {
      envExtra: {
        GIT_AUTHOR_NAME: authorName,
        GIT_AUTHOR_EMAIL: authorEmail,
        GIT_COMMITTER_NAME: authorName,
        GIT_COMMITTER_EMAIL: authorEmail,
      },
    }).stdout.trim();

    // Compare-and-swap ref update prevents silent overwrites under concurrent writers.
    const oldRef = parent || '0'.repeat(40);
    runGit(absRepoDir, ['update-ref', branch, commitOid, oldRef]);

    return {
      committed: true,
      path: pagePath,
      blobOid,
      treeOid,
      commitOid,
      parentOid: parent,
      bytes,
    };
  }

  const SAFE_GIT_REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u;
  function assertSafeGitRef(rawRef, label = 'ref') {
    if (typeof rawRef !== 'string' || !SAFE_GIT_REF_RE.test(rawRef) || rawRef.includes('..') || rawRef.includes('@{') || rawRef.endsWith('/') || rawRef.endsWith('.lock')) {
      throw new Error(`Invalid Git ${label}: ${String(rawRef)}`);
    }
    return rawRef;
  }

  function getPage(rawPath, { ref = branch } = {}) {
    const pagePath = normalizeWikiPagePath(rawPath);
    const safeRef = assertSafeGitRef(ref, 'ref');
    const rev = safeRef === branch ? headOid() : safeRef;
    if (!rev) return null;
    const res = runGit(absRepoDir, ['show', `${rev}:${pagePath}`], { allowFailure: true });
    if (res.status !== 0) return null;
    return {
      path: pagePath,
      ref: rev,
      content: res.stdout,
    };
  }

  function listPages({ prefix = null, ref = branch } = {}) {
    const safeRef = assertSafeGitRef(ref, 'ref');
    const rev = safeRef === branch ? headOid() : safeRef;
    if (!rev) return [];
    const args = ['ls-tree', '-r', '--name-only', rev];
    const out = runGit(absRepoDir, args).stdout.trim();
    if (!out) return [];
    let pages = out.split(/\r?\n/u).filter(Boolean).sort();
    if (prefix) {
      const cleanPrefix = normalizeWikiPagePath(prefix);
      pages = pages.filter(p => p === cleanPrefix || p.startsWith(`${cleanPrefix}/`));
    }
    return pages;
  }

  function history(rawPath = null, { limit = 50, ref = branch } = {}) {
    const safeRef = assertSafeGitRef(ref, 'ref');
    const rev = safeRef === branch ? headOid() : safeRef;
    if (!rev) return [];
    const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 500) : 50;
    const args = ['log', '-n', String(safeLimit), '--format=%H%x1f%an%x1f%aI%x1f%s', rev];
    if (rawPath) args.push('--', normalizeWikiPagePath(rawPath));
    const out = runGit(absRepoDir, args).stdout.trim();
    if (!out) return [];
    return out.split(/\r?\n/u).filter(Boolean).map(line => {
      const [commitOid, author, timestamp, subject] = line.split('\x1f');
      return { commitOid, author, timestamp, subject };
    });
  }

  function diff(fromRef, toRef = branch, { path: rawPath = null } = {}) {
    const safeFrom = assertSafeGitRef(fromRef, 'fromRef');
    const safeTo = assertSafeGitRef(toRef, 'toRef');
    const resolvedTo = safeTo === branch ? (headOid() || branch) : safeTo;
    const args = ['diff', safeFrom, resolvedTo];
    if (rawPath) args.push('--', normalizeWikiPagePath(rawPath));
    return runGit(absRepoDir, args).stdout;
  }

  /**
   * Reverts a single commit non-destructively using a 3-way bare-repository merge
   * (`git merge-tree --write-tree --merge-base <target> <currentHead> <targetParent>`)
   * so unrelated later edits to the same page are preserved and conflicts fail closed
   * without advancing the branch ref.
   */
  function revertCommit(targetCommitOid, {
    reason = null,
    authorName = defaultAuthorName,
    authorEmail = defaultAuthorEmail,
  } = {}) {
    assertLocalOnlyNoRemotes();
    if (typeof targetCommitOid !== 'string' || !OID_RE.test(targetCommitOid)) {
      throw new Error(`Invalid commit OID for revert: ${String(targetCommitOid)}`);
    }
    const currentHead = headOid();
    if (!currentHead) throw new Error('Cannot revert commit on an empty Working Wiki');

    const parentsOut = runGit(absRepoDir, ['rev-list', '--parents', '-n', '1', targetCommitOid]).stdout.trim().split(/\s+/u);
    let targetParent = parentsOut[1] || null;
    if (!targetParent) {
      // Materialize an empty synthetic parent commit so `git merge-tree --write-tree` supports root-commit reverts.
      const emptyTree = runGit(absRepoDir, ['mktree'], { input: '' }).stdout.trim() || EMPTY_TREE_OID;
      targetParent = runGit(absRepoDir, ['commit-tree', emptyTree, '-m', 'synthetic empty root'], {
        envExtra: {
          GIT_AUTHOR_NAME: authorName,
          GIT_AUTHOR_EMAIL: authorEmail,
          GIT_COMMITTER_NAME: authorName,
          GIT_COMMITTER_EMAIL: authorEmail,
        },
      }).stdout.trim();
    }

    // 3-way inverse merge: base=targetCommitOid, branch1=currentHead, branch2=targetParent.
    const mergeRes = runGit(
      absRepoDir,
      ['merge-tree', '--write-tree', '--merge-base', targetCommitOid, currentHead, targetParent],
      { allowFailure: true },
    );
    if (mergeRes.status !== 0) {
      throw new Error(`Revert conflict for commit ${targetCommitOid.slice(0, 12)}: later edits conflict with reverting this commit`);
    }
    const treeOid = mergeRes.stdout.trim().split(/\r?\n/u)[0].trim();
    if (!OID_RE.test(treeOid)) {
      throw new Error(`Unexpected tree OID from git merge-tree: ${treeOid}`);
    }

    const headTree = runGit(absRepoDir, ['rev-parse', `${currentHead}^{tree}`]).stdout.trim();
    if (treeOid === headTree) {
      return { reverted: false, reason: 'no-op', headOid: currentHead };
    }

    const changed = runGit(absRepoDir, ['diff-tree', '--no-commit-id', '--name-only', '-r', headTree, treeOid])
      .stdout.trim().split(/\r?\n/u).filter(Boolean);

    const msg = reason
      ? `Revert ${targetCommitOid.slice(0, 12)}: ${String(reason).trim()}`
      : `Revert commit ${targetCommitOid.slice(0, 12)}`;
    const commitOid = runGit(absRepoDir, ['commit-tree', treeOid, '-p', currentHead, '-m', msg], {
      envExtra: {
        GIT_AUTHOR_NAME: authorName,
        GIT_AUTHOR_EMAIL: authorEmail,
        GIT_COMMITTER_NAME: authorName,
        GIT_COMMITTER_EMAIL: authorEmail,
      },
    }).stdout.trim();

    runGit(absRepoDir, ['update-ref', branch, commitOid, currentHead]);
    return {
      reverted: true,
      revertedCommitOid: targetCommitOid,
      commitOid,
      restoredPaths: changed,
    };
  }

  /**
   * Produces a self-contained `git bundle` archive of the Working Wiki pinned strictly
   * at the captured `rev` (via an immutable temporary ref) so concurrent writes can never
   * cause the bundle's tip to diverge from the reported `headOid`.
   */
  function createBundle(outputPath) {
    assertLocalOnlyNoRemotes();
    const rev = headOid();
    if (!rev) {
      return { bundled: false, reason: 'empty-wiki', headOid: null };
    }
    const absOut = resolve(outputPath);
    const outDir = dirname(absOut);
    ensurePrivateDir(outDir);
    const stageDir = mkdtempSync(join(outDir, '.wiki-bundle-'));
    if (process.platform !== 'win32') {
      try { chmodSync(stageDir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    const stagedBundle = join(stageDir, 'wiki.bundle');
    const tmpRef = `refs/aperture-tmp/bundle-${process.pid}-${randomBytes(6).toString('hex')}`;
    runGit(absRepoDir, ['update-ref', tmpRef, rev]);
    try {
      runGit(absRepoDir, ['bundle', 'create', stagedBundle, tmpRef]);
      if (process.platform !== 'win32') {
        chmodSync(stagedBundle, 0o600);
      }
      runGit(absRepoDir, ['bundle', 'verify', stagedBundle]);
      const heads = runGit(absRepoDir, ['bundle', 'list-heads', stagedBundle]).stdout.trim();
      if (!heads.startsWith(rev)) {
        throw new Error(`Bundle head verification failed: expected ${rev}, got "${heads}"`);
      }
      renameSync(stagedBundle, absOut);
    } finally {
      runGit(absRepoDir, ['update-ref', '-d', tmpRef], { allowFailure: true });
      try { rmSync(stageDir, { recursive: true, force: true }); } catch { /* Best-effort staging cleanup. */ }
    }
    return { bundled: true, bundlePath: absOut, headOid: rev, branch };
  }

  /**
   * Read-only document snapshot for Aperture Search indexing (never mutating wiki refs;
   * reads both page content and latest commit history from the same captured `rev`).
   */
  function readIndexableDocuments({ prefix = null } = {}) {
    const rev = headOid();
    if (!rev) return [];
    const pages = listPages({ prefix, ref: rev });
    return pages.map(p => {
      const page = getPage(p, { ref: rev });
      const log = history(p, { limit: 1, ref: rev })[0] || null;
      return {
        path: p,
        commitOid: log?.commitOid || rev,
        updatedAt: log?.timestamp || null,
        content: page?.content || '',
      };
    });
  }

  return {
    repoDir: absRepoDir,
    branch,
    headOid,
    assertLocalOnlyNoRemotes,
    putPage,
    getPage,
    listPages,
    history,
    diff,
    revertCommit,
    createBundle,
    readIndexableDocuments,
  };
}
