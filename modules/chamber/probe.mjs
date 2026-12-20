import { spawn } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { ChamberError, isPathWithinRoot } from './protocol.mjs';

const SAFE_GIT_ENV_KEYS = new Set([
  'PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ', 'HOME', 'USERPROFILE',
]);

const SKIP_SCAN_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', 'dist', 'build', 'target', '__pycache__']);

export function buildCleanGitEnv(extraEnv = {}) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (SAFE_GIT_ENV_KEYS.has(k) || SAFE_GIT_ENV_KEYS.has(k.toUpperCase())) env[k] = v;
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_ASKPASS = '';
  for (const [k, v] of Object.entries(extraEnv || {})) {
    if (v !== undefined && v !== null) env[k] = String(v);
  }
  return env;
}

/**
 * Safely parses a Git remote URL into `{ host, slug }` (`owner/repo`), stripping any
 * embedded credentials before parsing so tokens/passwords are never surfaced.
 */
export function parseGitRemoteSlug(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  const trimmed = rawUrl.trim();

  // SCP-style SSH URL: git@example.com:owner/repo.git
  const scp = /^(?:[^@\s/]+@)?([a-z0-9._-]+):(.+)$/iu.exec(trimmed);
  if (scp && !trimmed.includes('://')) {
    const host = scp[1].toLowerCase();
    const cleaned = scp[2].replace(/^\/+/u, '').replace(/\.git$/iu, '').replace(/\/+$/u, '');
    const parts = cleaned.split('/').filter(Boolean);
    if (parts.length >= 2) {
      return { host, slug: `${parts[parts.length - 2]}/${parts[parts.length - 1]}` };
    }
    return null;
  }

  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    const cleaned = parsed.pathname.replace(/^\/+/u, '').replace(/\.git$/iu, '').replace(/\/+$/u, '');
    const parts = cleaned.split('/').filter(Boolean);
    if (parts.length >= 2) {
      return { host, slug: `${parts[parts.length - 2]}/${parts[parts.length - 1]}` };
    }
    return null;
  } catch {
    return null;
  }
}

export function runGitCommand(cwd, args, { timeoutMs = 10_000, extraEnv = {} } = {}) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn('git', args, {
      cwd,
      env: buildCleanGitEnv(extraEnv),
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let out = '';
    let err = '';
    let settled = false;
    const finish = (ok, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (ok) resolvePromise(val); else reject(val);
    };
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      finish(false, new ChamberError('git-timeout', `git ${args[0] || ''} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref();
    child.stdout.on('data', c => { if (out.length < 64 * 1024) out += c.toString('utf8'); });
    child.stderr.on('data', c => { if (err.length < 16 * 1024) err += c.toString('utf8'); });
    child.on('error', e => finish(false, new ChamberError('git-spawn-error', e.message)));
    child.on('close', code => {
      finish(true, { ok: code === 0, exitCode: code, stdout: out.trim(), stderr: err.trim() });
    });
  });
}

function readLinkedWorktreeGitDir(dotGitPath, dirPath) {
  try {
    const raw = readFileSync(dotGitPath, 'utf8').trim();
    const m = /^gitdir:\s*(.+)$/imu.exec(raw);
    if (!m) return null;
    const rawTarget = m[1].trim();
    return rawTarget.startsWith('/') || /^[A-Za-z]:/u.test(rawTarget)
      ? rawTarget
      : resolve(dirPath, rawTarget);
  } catch {
    return null;
  }
}

/**
 * Inspects a single Git repo or linked worktree directory without mutating disk state.
 */
export async function inspectGitWorkspace(dirPath, { timeoutMs = 10_000 } = {}) {
  const dotGit = join(dirPath, '.git');
  const st = lstatSync(dotGit, { throwIfNoEntry: false });
  if (!st) return null;

  const isLinkedWorktree = st.isFile();
  const linkedGitDir = isLinkedWorktree ? readLinkedWorktreeGitDir(dotGit, dirPath) : null;
  const [branchRes, shaRes, remoteRes, statusRes, commonDirRes] = await Promise.all([
    runGitCommand(dirPath, ['rev-parse', '--abbrev-ref', 'HEAD'], { timeoutMs }),
    runGitCommand(dirPath, ['rev-parse', 'HEAD'], { timeoutMs }),
    runGitCommand(dirPath, ['remote', 'get-url', 'origin'], { timeoutMs }),
    runGitCommand(dirPath, ['status', '--porcelain'], { timeoutMs }),
    isLinkedWorktree
      ? runGitCommand(dirPath, ['rev-parse', '--path-format=absolute', '--git-common-dir'], { timeoutMs })
      : Promise.resolve({ ok: false, stdout: '' }),
  ]);

  const branch = branchRes.ok && branchRes.stdout ? branchRes.stdout : null;
  const headSha = shaRes.ok && shaRes.stdout ? shaRes.stdout : null;
  const parsedRemote = remoteRes.ok ? parseGitRemoteSlug(remoteRes.stdout) : null;
  const statusKnown = statusRes.ok;
  const porcelainLines = statusKnown && statusRes.stdout
    ? statusRes.stdout.split(/\r?\n/u).filter(Boolean)
    : [];
  const gitCommonDir = commonDirRes.ok && commonDirRes.stdout ? commonDirRes.stdout : null;

  return {
    kind: isLinkedWorktree ? 'worktree' : 'repo',
    repo: parsedRemote?.slug ?? null,
    remoteHost: parsedRemote?.host ?? null,
    branch,
    headSha,
    statusKnown,
    statusError: statusKnown ? null : (statusRes.stderr || `git status exited ${statusRes.exitCode}`),
    dirty: statusKnown ? porcelainLines.length > 0 : null,
    changedFileCount: statusKnown ? porcelainLines.length : null,
    isLinkedWorktree,
    ...(linkedGitDir ? { gitDir: linkedGitDir } : {}),
    ...(gitCommonDir ? { gitCommonDir } : {}),
  };
}

/**
 * Stateless filesystem probe discovering Git repos/worktrees under a configured root.
 * - Maps discovered container paths back to canonical `hostPath` when running inside an OCI container.
 * - Strictly refuses symlink escapes outside the configured scan root.
 */
export async function probeWorkspaceRoot({
  hostPath,
  containerPath = null,
  kind = null,
  maxDepth = 2,
  maxItems = 500,
  timeoutMs = 10_000,
}) {
  const safeMaxDepth = Number.isInteger(maxDepth) && maxDepth >= 0 && maxDepth <= 8 ? maxDepth : 2;
  const safeMaxItems = Number.isInteger(maxItems) && maxItems >= 1 && maxItems <= 2000 ? maxItems : 500;
  const scanRoot = resolve(containerPath || hostPath);
  if (!existsSync(scanRoot)) return { observed: [], truncated: false };
  const realScanRoot = realpathSync(scanRoot);
  const observed = [];
  let truncated = false;

  const mapToHostPath = localDir => {
    if (!containerPath) return resolve(localDir);
    const rel = relative(scanRoot, localDir);
    if (!rel) return hostPath;
    const isWinHost = /^[A-Za-z]:/u.test(hostPath) || hostPath.startsWith('\\\\');
    const sep = isWinHost ? '\\' : '/';
    const cleanHost = hostPath.replace(/[/\\]+$/u, '');
    const cleanRel = rel.split(/[/\\]+/u).filter(Boolean).join(sep);
    return `${cleanHost}${sep}${cleanRel}`;
  };

  async function scanDir(currentDir, depth) {
    if (observed.length >= safeMaxItems) {
      truncated = true;
      return;
    }
    let realCurrent;
    try { realCurrent = realpathSync(currentDir); }
    catch { return; }
    if (!isPathWithinRoot(realCurrent, realScanRoot)) return;

    const gitInfo = await inspectGitWorkspace(currentDir, { timeoutMs });
    if (gitInfo) {
      observed.push({
        path: mapToHostPath(currentDir),
        kind: kind || gitInfo.kind,
        repo: gitInfo.repo,
        branch: gitInfo.branch,
        headSha: gitInfo.headSha,
        metadata: {
          statusKnown: gitInfo.statusKnown,
          dirty: gitInfo.dirty,
          changedFileCount: gitInfo.changedFileCount,
          isLinkedWorktree: gitInfo.isLinkedWorktree,
          ...(gitInfo.remoteHost ? { remoteHost: gitInfo.remoteHost } : {}),
          ...(gitInfo.gitDir ? { gitDir: gitInfo.gitDir } : {}),
          ...(gitInfo.gitCommonDir ? { gitCommonDir: gitInfo.gitCommonDir } : {}),
        },
      });
      // Do not descend inside a discovered Git repo/worktree (avoids scanning submodules/nested build dirs).
      return;
    }

    let entries;
    try { entries = readdirSync(currentDir, { withFileTypes: true }); }
    catch {
      // Unreadable subtree means the scan is incomplete; prevent destructive missing-sweep.
      truncated = true;
      return;
    }
    if (depth >= safeMaxDepth) {
      for (const entry of entries) {
        if (SKIP_SCAN_DIRS.has(entry.name)) continue;
        if (entry.isDirectory()) {
          truncated = true;
          break;
        }
      }
      return;
    }
    for (const entry of entries) {
      if (observed.length >= safeMaxItems) {
        truncated = true;
        break;
      }
      if (SKIP_SCAN_DIRS.has(entry.name)) continue;
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
      const childPath = join(currentDir, entry.name);
      const childSt = lstatSync(childPath, { throwIfNoEntry: false });
      if (!childSt || childSt.isSymbolicLink()) continue; // Never follow symlinks during discovery scan.
      await scanDir(childPath, depth + 1);
    }
  }

  await scanDir(scanRoot, 0);
  return { observed, truncated };
}
