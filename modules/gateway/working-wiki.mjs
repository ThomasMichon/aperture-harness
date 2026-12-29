import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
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

function runGit(repoDir, args, { input = null, envExtra = null, allowFailure = false } = {}) {
  const env = {
    ...process.env,
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    ...(envExtra || {}),
  };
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
  branch = DEFAULT_BRANCH,
  defaultAuthorName = 'Aperture Distiller',
  defaultAuthorEmail = 'wiki@example.invalid',
} = {}) {
  const absRepoDir = resolve(repoDir);
  if (!branch.startsWith('refs/heads/') || !/^refs\/heads\/[A-Za-z0-9._/-]{1,64}$/u.test(branch) || branch.includes('..')) {
    throw new Error(`Invalid wiki branch ref: ${branch}`);
  }

  if (!existsSync(join(absRepoDir, 'HEAD'))) {
    ensurePrivateDir(absRepoDir);
    runGit(absRepoDir, ['init', '--bare', '--initial-branch', branch.replace('refs/heads/', ''), absRepoDir]);
    // Lock down bare repo so it can never inadvertently push to an external remote.
    runGit(absRepoDir, ['config', 'receive.denyDeleteCurrent', 'true']);
  }

  function assertLocalOnlyNoRemotes() {
    const cfgPath = join(absRepoDir, 'config');
    if (existsSync(cfgPath)) {
      const cfgText = readFileSync(cfgPath, 'utf8');
      if (/^\s*\[remote\s+"/imu.test(cfgText)) {
        throw new Error('Working Wiki must remain local-only with zero Git remotes');
      }
      return;
    }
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
    expectedCommitOid = null,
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
    if (expectedCommitOid !== null && expectedCommitOid !== undefined && expectedCommitOid !== parent) {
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

  function getPage(rawPath, { ref = branch } = {}) {
    const pagePath = normalizeWikiPagePath(rawPath);
    const rev = ref === branch ? headOid() : ref;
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
    const rev = ref === branch ? headOid() : ref;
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

  function history(rawPath = null, { limit = 50 } = {}) {
    const rev = headOid();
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
    if (!fromRef || typeof fromRef !== 'string') throw new Error('fromRef is required');
    const resolvedTo = toRef === branch ? (headOid() || branch) : toRef;
    const args = ['diff', fromRef, resolvedTo];
    if (rawPath) args.push('--', normalizeWikiPagePath(rawPath));
    return runGit(absRepoDir, args).stdout;
  }

  /**
   * Reverts a single commit non-destructively (creating a new commit that restores the
   * pre-commit state of every file touched by `targetCommitOid` while keeping full audit history).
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
    const targetParent = parentsOut[1] || null;

    // Identify files changed by targetCommitOid relative to its parent.
    const changed = targetParent
      ? runGit(absRepoDir, ['diff-tree', '--no-commit-id', '--name-only', '-r', targetParent, targetCommitOid]).stdout.trim().split(/\r?\n/u).filter(Boolean)
      : runGit(absRepoDir, ['ls-tree', '-r', '--name-only', targetCommitOid]).stdout.trim().split(/\r?\n/u).filter(Boolean);

    if (changed.length === 0) {
      return { reverted: false, reason: 'empty-commit', headOid: currentHead };
    }

    const treeOid = withTempIndex((envExtra) => {
      runGit(absRepoDir, ['read-tree', currentHead], { envExtra });
      for (const filePath of changed) {
        if (!targetParent) {
          runGit(absRepoDir, ['update-index', '--force-remove', '--', filePath], { envExtra });
          continue;
        }
        const ls = runGit(absRepoDir, ['ls-tree', targetParent, '--', filePath], { allowFailure: true }).stdout.trim();
        if (!ls) {
          runGit(absRepoDir, ['update-index', '--force-remove', '--', filePath], { envExtra });
        } else {
          // Format: "<mode> <type> <oid>\t<path>"
          const parts = ls.split(/\s+/u);
          const mode = parts[0];
          const oid = parts[2];
          runGit(absRepoDir, ['update-index', '--add', '--cacheinfo', `${mode},${oid},${filePath}`], { envExtra });
        }
      }
      return runGit(absRepoDir, ['write-tree'], { envExtra }).stdout.trim();
    });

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
   * Produces a self-contained `git bundle` archive of the Working Wiki pinned at the current
   * commit for Phase 7.4 consistent whole-system archival backups.
   */
  function createBundle(outputPath) {
    assertLocalOnlyNoRemotes();
    const rev = headOid();
    if (!rev) {
      return { bundled: false, reason: 'empty-wiki', headOid: null };
    }
    const absOut = resolve(outputPath);
    ensurePrivateDir(dirname(absOut));
    runGit(absRepoDir, ['bundle', 'create', absOut, branch]);
    runGit(absRepoDir, ['bundle', 'verify', absOut]);
    return { bundled: true, bundlePath: absOut, headOid: rev, branch };
  }

  /**
   * Read-only document snapshot for Aperture Search indexing (never mutating wiki refs).
   */
  function readIndexableDocuments({ prefix = null } = {}) {
    const rev = headOid();
    if (!rev) return [];
    const pages = listPages({ prefix, ref: rev });
    return pages.map(p => {
      const page = getPage(p, { ref: rev });
      const log = history(p, { limit: 1 })[0] || null;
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
