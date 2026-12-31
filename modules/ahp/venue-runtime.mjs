import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { canonicalizeJsonSchema, hashJsonSchema, projectVenueTools, CORE_VENUE_TOOL_SCHEMAS } from './venue-tool-muxer.mjs';
import { isNonCoreVenueTool, projectAhpNonCoreCatalog, resolveVenueResourceUri } from './ahp-muxer.mjs';
import { isReservedMuxedVenuePrefix } from '../gateway/venue-projection.mjs';
import { createServer as createHttpServer } from 'node:http';
import { chmodSync, closeSync, constants, existsSync, fchownSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir, hostname, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openPipeStream } from '../gateway/ssh-bridge.mjs';
import { buildWorkerCredentialEnv } from '../gateway/write-broker.mjs';
import { createLinuxVenueProcessBoundary, linuxVenueContainmentOptions } from './process-boundary.mjs';
import { createWorkspaceFileTools, WORKSPACE_FILE_TOOLS } from './workspace-file-tools.mjs';

const CREDENTIAL_SENSITIVE_SEGMENTS = new Set([
  '.git', '.ssh', '.gnupg', '.aws', '.azure', '.kube',
  '.git-credentials', '.netrc', '.npmrc', '.pypirc',
]);

/**
 * Returns true ONLY when the runtime is explicitly attested to run inside a credential-isolated
 * container mount namespace (container existence markers like `/.dockerenv` alone do NOT prove
 * host credential mounts were excluded).
 */
export function isRunningInContainerBoundary({
  env = process.env,
} = {}) {
  return env.APERTURE_CREDENTIAL_ISOLATED_CONTAINER === '1';
}

function resolveNearestRealPath(absTarget, depth = 0) {
  if (depth > 32) {
    throw new Error(`Too many symlink indirections while validating workspace path: "${absTarget}"`);
  }
  // Walk path components with lstatSync so dangling symlinks inside the workspace are resolved
  // through readlinkSync (never treated as missing ordinary files!).
  let cursor = absTarget;
  const tail = [];
  while (true) {
    let st = null;
    try { st = lstatSync(cursor); } catch { st = null; }
    if (st) {
      if (st.isSymbolicLink()) {
        const linkTarget = readlinkSync(cursor);
        const resolvedLink = isAbsolute(linkTarget) ? resolve(linkTarget) : resolve(dirname(cursor), linkTarget);
        const nextFull = tail.length > 0 ? join(resolvedLink, ...tail) : resolvedLink;
        return resolveNearestRealPath(nextFull, depth + 1);
      }
      const baseReal = realpathSync(cursor);
      return tail.length > 0 ? join(baseReal, ...tail) : baseReal;
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    tail.unshift(basename(cursor));
    cursor = parent;
  }
  return tail.length > 0 ? join(cursor, ...tail) : cursor;
}

/**
 * Checks a path for diagnostics. The worker opens actual files through descriptor-bound traversal;
 * a path returned here is not proof that a later pathname lookup is safe.
 */
export function assertWorkspacePathSafe(rawPath, workspaceRoot, { realHomeDir = homedir() } = {}) {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new Error('Tool path argument must be a non-empty string');
  }
  const realWorkspace = existsSync(workspaceRoot) ? realpathSync(workspaceRoot) : resolve(workspaceRoot);
  const candidate = isAbsolute(rawPath) ? resolve(rawPath) : resolve(realWorkspace, rawPath);
  const resolvedCandidate = resolveNearestRealPath(candidate);
  const rel = relative(realWorkspace, resolvedCandidate);
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`Venue filesystem boundary violation: path "${rawPath}" escapes workspace "${realWorkspace}"`);
  }
  const displaySeparators = p => process.platform === 'win32' ? p.replaceAll('\\', '/') : p;
  const normalized = displaySeparators(resolvedCandidate).toLowerCase();
  const segments = [candidate, resolvedCandidate].flatMap(p => displaySeparators(p).toLowerCase().split('/').filter(Boolean));
  for (const seg of segments) {
    if (CREDENTIAL_SENSITIVE_SEGMENTS.has(seg)) {
      throw new Error(`Venue credential boundary violation: refusing access to sensitive segment "${seg}"`);
    }
  }
  if (normalized.includes('/.config/gh') || normalized.includes('/appdata/roaming/github cli')) {
    throw new Error('Venue credential boundary violation: refusing access to forge CLI credential store');
  }
  if (realHomeDir) {
    const normHome = displaySeparators(resolve(realHomeDir)).toLowerCase();
    for (const sensitive of ['/.ssh', '/.git-credentials', '/.netrc', '/.config/gh', '/.gnupg']) {
      if (normalized === `${normHome}${sensitive}` || normalized.startsWith(`${normHome}${sensitive}/`)) {
        throw new Error(`Venue credential boundary violation: refusing access to host credential path under "${sensitive}"`);
      }
    }
  }
  return resolvedCandidate;
}

/**
 * The worker account and cgroup protect the supervisor, not one Venue from another.
 * Project only individually checked file operations until workers have separate filesystem and process access.
 */
export function selectBoundarySafeNativeTools({
  containerIsolated = isRunningInContainerBoundary(),
  dedicatedOsAccount = false,
  platform = process.platform,
} = {}) {
  // The SDK's recursive file tools cannot apply our path policy to every traversed file.
  // Shell tools are enabled ONLY when BOTH a credential-isolated container boundary AND a
  // dedicated non-root OS worker account (kernel cgroup v2 + setpriv UID isolation) are active.
  const fileTools = ['view', 'edit', 'create'];
  const shellTools = platform === 'win32'
    ? ['powershell', 'read_powershell']
    : ['bash', 'read_bash'];
  const hasOsCredentialBoundary = Boolean(containerIsolated || dedicatedOsAccount);
  const shellToolsAllowed = Boolean(containerIsolated && dedicatedOsAccount);
  const credentialBoundary = containerIsolated
    ? 'container'
    : (dedicatedOsAccount
      ? 'dedicated-account'
      : 'workspace-jailed-native');
  return {
    credentialBoundary,
    hasOsCredentialBoundary,
    shellToolsAllowed,
    nativeCandidates: shellToolsAllowed ? [...fileTools, ...shellTools] : fileTools,
  };
}

/**
 * Restores standard developer CLI directories (`git`, `gh`, `node`, user `.local/bin`) onto `PATH`
 * when a Venue runtime is launched under a sanitized environment (for example Switchframe's
 * `suite-cmd` launcher), preserving any existing `PATH` entries first so explicit overrides win.
 */
export function buildEnrichedVenuePath({
  env = process.env,
  platform = process.platform,
  homeDir = homedir(),
  execPath = process.execPath,
  fileExists = existsSync,
} = {}) {
  const sep = platform === 'win32' ? ';' : ':';
  const rawPath = String(env.PATH || env.Path || '');
  const existing = rawPath
    .split(sep)
    .map(p => p.trim().replace(/^"|"$/gu, ''))
    .filter(Boolean);

  const candidates = [];
  if (execPath) candidates.push(dirname(execPath));
  if (platform === 'win32') {
    const progFiles = env.ProgramFiles || env.PROGRAMFILES || join(env.SystemDrive || 'C:', 'Program Files');
    const progFiles86 = env['ProgramFiles(x86)'] || join(env.SystemDrive || 'C:', 'Program Files (x86)');
    const localAppData = env.LOCALAPPDATA || join(homeDir, 'AppData', 'Local');
    candidates.push(
      join(progFiles, 'Git', 'cmd'),
      join(progFiles, 'Git', 'bin'),
      join(progFiles, 'Git', 'usr', 'bin'),
      join(progFiles86, 'Git', 'cmd'),
      join(localAppData, 'Programs', 'Git', 'cmd'),
      join(progFiles, 'GitHub CLI'),
      join(progFiles, 'nodejs'),
      join(localAppData, 'Microsoft', 'WinGet', 'Links'),
      join(homeDir, '.local', 'bin'),
    );
  } else {
    candidates.push('/usr/local/bin', '/usr/bin', '/bin', '/opt/homebrew/bin', join(homeDir, '.local', 'bin'));
  }

  const seen = new Set();
  const out = [];
  const addDir = dir => {
    const key = platform === 'win32' ? dir.toLowerCase() : dir;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(dir);
  };
  for (const dir of existing) addDir(dir);
  for (const dir of candidates) {
    if (dir && fileExists(dir)) addDir(dir);
  }
  return out.join(sep);
}

/**
 * Builds the allowlisted, read-only runtime environment for worker-callable Venue shells,
 * combining `buildWorkerCredentialEnv` (stripping write tokens, SSH agents, `GIT_ASKPASS`, and
 * `GIT_CONFIG_*` overrides) with `buildEnrichedVenuePath` so standard developer tools stay usable.
 */
export function buildVenueWorkerEnv({
  env = process.env,
  platform = process.platform,
  homeDir = homedir(),
  execPath = process.execPath,
  fileExists = existsSync,
  readOnlyToken = null,
  readOnlyCredentialHelper = null,
  isolatedHomeDir = null,
  workspaceDir = null,
} = {}) {
  const sanitized = buildWorkerCredentialEnv(env, {
    readOnlyToken,
    readOnlyCredentialHelper,
    isolatedHomeDir,
    workspaceDir,
    platform,
  });
  const enrichedPath = buildEnrichedVenuePath({ env: sanitized, platform, homeDir, execPath, fileExists });
  if (enrichedPath) {
    sanitized.PATH = enrichedPath;
    delete sanitized.Path;
  }
  return sanitized;
}

export function resolveEsmSpecifierInDir(baseDir, specifier) {
  const parts = specifier.split('/');
  const isScoped = specifier.startsWith('@');
  const pkgName = isScoped ? `${parts[0]}/${parts[1]}` : parts[0];
  const subpath = isScoped
    ? (parts.length > 2 ? `./${parts.slice(2).join('/')}` : '.')
    : (parts.length > 1 ? `./${parts.slice(1).join('/')}` : '.');

  const pkgDir = join(resolve(baseDir), 'node_modules', ...pkgName.split('/'));
  const pkgJsonPath = join(pkgDir, 'package.json');
  if (existsSync(pkgJsonPath)) {
    const pkg = JSON.parse(readFileSync(pkgJsonPath, 'utf8'));
    let relTarget = null;
    if (typeof pkg.exports === 'string' && subpath === '.') {
      relTarget = pkg.exports;
    } else if (pkg.exports && typeof pkg.exports === 'object') {
      const hasSubpathKeys = Object.keys(pkg.exports).some(k => k.startsWith('.'));
      const entry = hasSubpathKeys
        ? (Object.hasOwn(pkg.exports, subpath) ? pkg.exports[subpath] : null)
        : (subpath === '.' ? pkg.exports : null);
      if (typeof entry === 'string') relTarget = entry;
      else if (entry && typeof entry === 'object') {
        relTarget = entry.import || entry.node || entry.default || null;
        if (relTarget && typeof relTarget === 'object') relTarget = relTarget.default || relTarget.import || null;
      }
    }
    if (!relTarget && subpath === '.') {
      relTarget = pkg.module || pkg.main || './index.js';
    }
    if (typeof relTarget === 'string') {
      return pathToFileURL(resolve(pkgDir, relTarget)).href;
    }
  }
  const req = createRequire(join(resolve(baseDir), 'package.json'));
  return pathToFileURL(req.resolve(specifier)).href;
}

export async function loadAhpSdkPackages({ sdkDir = null } = {}) {
  const dir = sdkDir || process.env.APERTURE_AHP_SDK_DIR || null;
  if (dir && process.env.COPILOT_CLI_PATH) {
    // Prevent an ambient parent Copilot CLI shim path (for example a WinGet link) from overriding
    // the bundled runtime artifacts inside the explicitly configured --sdk-dir.
    delete process.env.COPILOT_CLI_PATH;
  }
  const resolvePkg = specifier => (dir ? resolveEsmSpecifierInDir(dir, specifier) : specifier);
  const [sdkMod, ahpClientMod, ahpWsMod] = await Promise.all([
    import(resolvePkg('@microsoft/copilot-sdk')),
    import(resolvePkg('@microsoft/agent-host-protocol/client')),
    import(resolvePkg('@microsoft/agent-host-protocol/ws')),
  ]);
  return {
    CopilotClient: sdkMod.CopilotClient,
    RuntimeConnection: sdkMod.RuntimeConnection,
    defineTool: sdkMod.defineTool,
    AhpClient: ahpClientMod.AhpClient,
    WebSocketTransport: ahpWsMod.WebSocketTransport,
  };
}

export async function drainVenueLeaseTools(sessionId, leaseId, inFlightToolCalls) {
  const pending = [];
  for (const call of inFlightToolCalls.values()) {
    if (call.sessionId === sessionId && (!leaseId || call.leaseId === leaseId)) pending.push(call.promise);
  }
  if (pending.length) await Promise.allSettled(pending);
}

export function disconnectVenueAttachment(attachment) {
  attachment.disconnected = true;
  attachment.admitting = false;
  attachment.projectionAbort.abort(new Error('Venue attachment disconnected'));
}

export function createVenueToolExecution({
  sessionId, leaseId, venueId, prefix, isAttached, isCustodyValid, isExpired,
  onRevoked, onExpired, inFlightToolCalls, completedToolCalls, recordCompletedToolCall,
  inFlightExecutions, venueSession, workspaceFiles, shellActivity, signal, log = () => {},
}) {
  const failure = (message, detail) => ({ success: false, pastTenseMessage: detail, error: { message } });
  function admissionFailure() {
    if (!isAttached()) return failure('Venue tool admissions are closed', `Venue ${prefix} detached`);
    if (!isCustodyValid()) {
      onRevoked();
      return failure(`Venue "${venueId}" write custody or authority incarnation has been revoked`, `Venue ${prefix} custody revoked`);
    }
    if (isExpired()) {
      onExpired();
      return failure(`Venue "${venueId}" attachment lease "${leaseId || ''}" expired`, `Venue ${prefix} lease expired`);
    }
    return null;
  }
  return async function execute({ toolName, mapped, args, toolCallId }) {
    const denied = admissionFailure();
    if (denied) return denied;
    const cacheKey = JSON.stringify([sessionId, leaseId, toolCallId]);
    if (completedToolCalls.has(cacheKey)) return completedToolCalls.get(cacheKey);
    if (inFlightToolCalls.has(cacheKey)) {
      const replay = await inFlightToolCalls.get(cacheKey).promise;
      return admissionFailure() ?? replay;
    }

    let authorizationFailure;
    const assertToolAuthorized = () => {
      authorizationFailure = admissionFailure();
      if (authorizationFailure) throw new Error(authorizationFailure.error.message);
    };
    const promise = Promise.resolve().then(async () => {
      let result;
      try {
        assertToolAuthorized();
        shellActivity.beforeToolCall(mapped.nativeName);
        log({ event: 'venue-tool-executing', venueId, toolName, nativeName: mapped.nativeName });
        const sdk = mapped.kind === 'sdk';
        const raw = mapped.executor
          ? await mapped.executor({ name: mapped.nativeName, arguments: args, toolCallId }, { assertToolAuthorized, signal })
          : sdk
          ? await venueSession.rpc.tools.execute({ name: mapped.nativeName, arguments: args, toolCallId })
          : await workspaceFiles.execute(mapped.nativeName, args, { beforeExecute: assertToolAuthorized });
        const text = typeof raw?.textResultForLlm === 'string' ? raw.textResultForLlm : typeof raw === 'string' ? raw : JSON.stringify(raw);
        const success = !sdk || !['failure', 'rejected'].includes(raw?.resultType);
        result = mapped.executor && typeof raw?.success === 'boolean' ? raw : {
          success,
          pastTenseMessage: `Executed ${toolName} on venue ${prefix} (${hostname()})`,
          content: [{ type: 'text', text }],
          ...(success ? {} : { error: { message: text } }),
        };
        log({ event: 'venue-tool-completed', venueId, toolName, success });
      } catch (err) {
        result = authorizationFailure ?? failure(err.message, `Failed ${toolName} on venue ${prefix}`);
        log({ event: 'venue-tool-error', venueId, toolName, error: err.message });
      }
      if (!authorizationFailure) recordCompletedToolCall(cacheKey, result);
      return result;
    });
    inFlightToolCalls.set(cacheKey, { sessionId, leaseId, promise });
    inFlightExecutions.add(promise);
    try {
      const result = await promise;
      return mapped.executor ? admissionFailure() ?? result : result;
    }
    finally {
      inFlightToolCalls.delete(cacheKey);
      inFlightExecutions.delete(promise);
    }
  };
}

export async function drainVenueAttachments(attachments, waitIdleMs = 30_000) {
  const pending = [];
  for (const attachment of attachments) {
    attachment.admitting = false;
    for (const execution of attachment.inFlightExecutions) pending.push(execution);
  }
  return drainVenueExecutions(pending, waitIdleMs);
}

async function drainVenueExecutions(pending, waitIdleMs) {
  const inFlightAtStart = pending.length;
  if (!inFlightAtStart) return { drained: true, inFlightAtStart, timedOut: false };
  const requestedMs = Number(waitIdleMs);
  const remainingMs = Number.isFinite(requestedMs) && requestedMs >= 0 ? requestedMs : 30_000;
  if (remainingMs === 0) return { drained: false, inFlightAtStart, timedOut: true };

  let timeout;
  try {
    const drained = await Promise.race([
      Promise.allSettled(pending).then(() => true),
      new Promise(resolveWait => {
        timeout = setTimeout(() => resolveWait(false), remainingMs);
        timeout.unref();
      }),
    ]);
    return { drained, inFlightAtStart, timedOut: !drained };
  } finally {
    clearTimeout(timeout);
  }
}

const SHELL_TOOLS = new Set(['bash', 'powershell', 'read_bash', 'read_powershell']);

function defaultVenueShellStateDir() {
  const root = process.platform === 'win32'
    ? (process.env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local'))
    : (process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'));
  return join(root, 'aperture-harness', 'venue-shell-activity');
}

export function createVenueShellActivityFence(workspace, { stateDir = defaultVenueShellStateDir() } = {}) {
  const canonical = realpathSync(workspace);
  const identity = process.platform === 'win32' ? canonical.toLowerCase() : canonical;
  const directory = resolve(stateDir);
  const rel = relative(canonical, directory);
  if (!rel || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`))) {
    // Keep the Venue usable without treating an untracked workspace as safe to reuse.
    return {
      beforeToolCall() {},
      verifyQuiescent: () => false,
      clear() {},
    };
  }
  const key = createHash('sha256').update(identity).digest('hex');
  const marker = join(directory, key);
  const legacyDirectory = join(dirname(canonical), '.aperture-venue-shell-activity');
  const hasUnverifiedShell = dir => {
    const parent = lstatSync(dir, { throwIfNoEntry: false });
    return parent && (!parent.isDirectory() || lstatSync(join(dir, key), { throwIfNoEntry: false }));
  };
  let recorded = false;
  return {
    beforeToolCall(nativeName) {
      if (!SHELL_TOOLS.has(nativeName) || recorded) return;
      mkdirSync(directory, { recursive: true, mode: 0o700 });
      if (!lstatSync(directory).isDirectory()) throw new Error('Venue shell activity directory must not be a symbolic link');
      try {
        writeFileSync(marker, 'Shell process termination is unverified.\n', { flag: 'wx', mode: 0o600, flush: true });
      } catch (err) {
        if (err.code !== 'EEXIST' || !lstatSync(marker).isFile()) throw err;
      }
      recorded = true;
    },
    verifyQuiescent() {
      if (recorded) return false;
      try {
        // Honor old markers without writing beside the workspace.
        return !hasUnverifiedShell(directory) && !hasUnverifiedShell(legacyDirectory);
      } catch {
        return false;
      }
    },
    clear() {
      recorded = false;
      try { rmSync(marker, { force: true }); } catch {}
    },
  };
}

/**
 * Starts a zero-inference tools-only `@microsoft/copilot-sdk` Venue adapter bound to `workspace`.
 * - Enforces `venueModelRequests === 0` via a counting loopback 503 dummy provider (zero Copilot auth!).
 * - Exposes individually confined file tools over AHP.
 * - Supports dynamic `attach(...)` and `detach(...)` driven by Gateway Control Plane `venues.provision` / `venues.attach`.
 */
export function createVenueStateDirectories({ baseDir = null, tempRoot = tmpdir(), workerIdentity = null } = {}) {
  const parent = baseDir ? dirname(resolve(baseDir)) : realpathSync(tempRoot);
  if (realpathSync(parent) !== parent || !statSync(parent).isDirectory()) throw new Error('Venue state parent must be a canonical directory');
  if (process.geteuid) {
    for (let path = parent; ; path = dirname(path)) {
      const st = statSync(path);
      if ((st.uid !== 0 && st.uid !== process.geteuid()) || ((st.mode & 0o022) && !(st.mode & 0o1000))) {
        throw new Error('Venue state parent is not trusted');
      }
      if (dirname(path) === path) break;
    }
  }
  const root = baseDir ? resolve(baseDir) : mkdtempSync(join(parent, 'aperture-venue-'));
  if (baseDir) mkdirSync(root, { mode: 0o700 });
  const identity = lstatSync(root, { bigint: true });
  let removed = false;
  function remove() {
    if (removed) return;
    const actual = lstatSync(root, { bigint: true, throwIfNoEntry: false });
    if (actual && (!actual.isDirectory() || actual.dev !== identity.dev || actual.ino !== identity.ino)) {
      throw new Error('Refusing to remove a replaced Venue state directory');
    }
    if (actual) rmSync(root, { recursive: true });
    removed = true;
  }
  const stateDir = join(root, 'state');
  const workerHomeDir = join(root, 'worker-home');
  try {
    mkdirSync(stateDir, { mode: 0o700 });
    mkdirSync(workerHomeDir, { mode: 0o700 });
    if (workerIdentity && process.geteuid) {
      for (const path of [workerHomeDir, stateDir]) {
        const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
        try {
          const st = fstatSync(fd);
          if (!st.isDirectory() || st.uid !== process.geteuid() || (st.mode & 0o077)) {
            throw new Error('Refusing untrusted Venue state directory');
          }
          fchownSync(fd, workerIdentity.uid, workerIdentity.gid);
        } finally { closeSync(fd); }
      }
      // Let the worker traverse the root, but keep it supervisor-owned so the worker cannot replace it.
      chmodSync(root, 0o711);
    }
  } catch (err) {
    remove();
    throw err;
  }
  return { stateDir, workerHomeDir, remove };
}

export async function startVenueRuntime({
  venueId,
  prefix,
  workspace,
  repo = null,
  branch = null,
  tools = [],
  executor = null,
  customizations = [],
  resourceList = null,
  resourceRead = null,
  baseDir = null,
  sdkDir = null,
  sdkPackages = null,
  connector = null,
  controlClient = null,
  pipePath = null,
  readOnlyToken = null,
  readOnlyCredentialHelper = null,
  isCustodyValid = null,
  processBoundary = null,
  containerIsolated = null,
  dedicatedOsAccount = false,
  runtimeExecutable = process.env.COPILOT_CLI_PATH,
  loadSdk = loadAhpSdkPackages,
  openWorkspaceFiles = createWorkspaceFileTools,
  onLog = null,
  maxRevokedLeases = 1024,
} = {}) {
  if (!venueId || !prefix || !workspace) {
    throw new Error('startVenueRuntime requires venueId, prefix, and workspace');
  }
  if (typeof isCustodyValid !== 'function' || !isCustodyValid()) {
    throw new Error('Venue startup requires active workspace custody');
  }
  if (!Number.isSafeInteger(maxRevokedLeases) || maxRevokedLeases < 1) throw new Error('maxRevokedLeases must be a positive integer');
  if (tools.some(tool => !isNonCoreVenueTool(tool?.name)) || (tools.length && typeof executor !== 'function')) {
    throw new Error('Custom Venue tools require distinct non-core names and an explicit executor');
  }
  if (tools.length || customizations.length) projectAhpNonCoreCatalog([{ venueId, prefix, leaseId: 'startup', tools, customizations }]);
  tools = structuredClone(tools);
  customizations = structuredClone(customizations);
  const log = ev => { if (typeof onLog === 'function') onLog(ev); };
  mkdirSync(workspace, { recursive: true });
  const shellActivity = createVenueShellActivityFence(workspace);
  const workerBaseEnv = { env: process.env, readOnlyToken, readOnlyCredentialHelper, workspaceDir: workspace };
  // Build an allowlisted, Git-isolated read-only worker environment with an isolated HOME so Venue shells
  // never read ambient ~/.git-credentials, ~/.ssh, or repository-local credential helpers.
  const workerEnv = buildVenueWorkerEnv(workerBaseEnv);

  const { CopilotClient, RuntimeConnection, AhpClient, WebSocketTransport } = sdkPackages || await loadSdk({ sdkDir });
  const boundary = processBoundary || createLinuxVenueProcessBoundary(linuxVenueContainmentOptions());
  const hasDedicatedWorkerUid = Boolean(
    typeof process.geteuid === 'function'
    && Number.isSafeInteger(boundary.workerIdentity?.uid)
    && boundary.workerIdentity.uid !== process.geteuid(),
  );
  const toolPolicy = selectBoundarySafeNativeTools({
    containerIsolated: containerIsolated ?? isRunningInContainerBoundary(),
    dedicatedOsAccount: Boolean(dedicatedOsAccount || hasDedicatedWorkerUid),
  });

  // Zero-inference proof server: any unexpected model call increments venueModelRequests and fails closed with 503.
  let venueModelRequests = 0;
  const dummyServer = createHttpServer((_req, res) => {
    venueModelRequests += 1;
    res.writeHead(503, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Venue runtime must never make model requests' }));
  });
  const approveAll = async () => ({ kind: 'approved' });
  let venueSdk = null;
  let venueSession = null;
  let venueState = null;
  let workspaceFiles = null;
  const nativeMap = new Map();
  const projectedTools = tools.map(tool => ({ ...tool, name: `${prefix}_${tool.name}` }));
  let coreToolSchemas;
  try {
    venueState = createVenueStateDirectories({ baseDir, workerIdentity: boundary.workerIdentity });
    const { stateDir, workerHomeDir } = venueState;
    Object.assign(workerEnv, { HOME: workerHomeDir, USERPROFILE: workerHomeDir, XDG_CONFIG_HOME: workerHomeDir });
    delete workerEnv.APPDATA;
    delete workerEnv.LOCALAPPDATA;
    await new Promise((resolveListen, rejectListen) => {
      dummyServer.once('error', rejectListen);
      dummyServer.listen(0, '127.0.0.1', () => {
        dummyServer.removeListener('error', rejectListen);
        resolveListen();
      });
    });
    const dummyPort = dummyServer.address().port;
    venueSdk = new CopilotClient({
      mode: 'coding-agent',
      runtime: boundary.createSdkConnection(RuntimeConnection, {
        runtimePath: runtimeExecutable, baseDirectory: stateDir, env: workerEnv,
      }),
      github: { useLoggedInUser: false },
    });
    await venueSdk.start();
    boundary.assertSdkEnrolled();
    if (!isCustodyValid()) throw new Error('Workspace custody was lost during SDK startup');
    workspaceFiles = openWorkspaceFiles(workspace, boundary);

    const listedTools = await venueSdk.rpc.tools.list({});
    const listedByName = new Map((listedTools.tools ?? []).map(tool => [tool.name, tool]));
    const repoTag = repo ? ` repo=${repo}` : '';
    const branchTag = branch ? ` branch=${branch}` : '';
    for (const tool of WORKSPACE_FILE_TOOLS) {
      if (!listedByName.has(tool.name)) continue;
      const prefixed = `${prefix}_${tool.name}`;
      nativeMap.set(prefixed, { nativeName: tool.name, kind: 'workspace-file', tool });
      projectedTools.push({
        name: prefixed,
        description: `[Venue ${prefix} on ${hostname()} (${process.platform}),${repoTag}${branchTag} cwd=${workspace}] ${tool.description || ''}`,
        inputSchema: tool.parameters || { type: 'object', properties: {} },
      });
    }
    if (toolPolicy.shellToolsAllowed) {
      const shellNames = process.platform === 'win32'
        ? ['powershell', 'read_powershell']
        : ['bash', 'read_bash'];
      for (const shellName of shellNames) {
        const sdkTool = listedByName.get(shellName);
        if (!sdkTool) continue;
        const prefixed = `${prefix}_${shellName}`;
        nativeMap.set(prefixed, { nativeName: shellName, kind: 'sdk', tool: sdkTool });
        projectedTools.push({
          name: prefixed,
          description: `[Venue ${prefix} on ${hostname()} (${process.platform}),${repoTag}${branchTag} cwd=${workspace}] ${sdkTool.description || ''}`,
          inputSchema: sdkTool.parameters || { type: 'object', properties: {} },
        });
      }
    }
    coreToolSchemas = Object.fromEntries([...nativeMap.values()]
      .filter(({ nativeName }) => Object.hasOwn(CORE_VENUE_TOOL_SCHEMAS, nativeName))
      .map(({ nativeName, tool }) => [nativeName, {
        parameters: canonicalizeJsonSchema(tool.parameters),
        schemaHash: hashJsonSchema(tool.parameters),
      }]));

    venueSession = await venueSdk.createSession({
      workingDirectory: workspace,
      filesystem: { workingDirectory: workspace },
      model: 'zero/dummy',
      inference: {
        providers: [
          {
            name: 'zero',
            type: 'openai',
            baseUrl: `http://127.0.0.1:${dummyPort}/v1`,
            apiKey: 'venue-zero-inference-unused',
          },
        ],
        models: [{ id: 'dummy', provider: 'zero' }],
      },
      permissions: { onRequest: approveAll },
    });
    await venueSession.rpc.tools.initializeAndValidate();
  } catch (initErr) {
    try { workspaceFiles?.close(); } catch {}
    let stopped = false;
    try {
      await boundary.terminateAll();
      stopped = boundary.verifyStopped().stopped === true;
    } catch {}
    if (venueSdk) { try { await venueSdk.stop(); } catch {} }
    try { await new Promise(r => dummyServer.close(() => r())); } catch {}
    if (stopped) {
      try { venueState?.remove(); }
      catch (err) { log({ event: 'venue-state-cleanup-error', venueId, error: err.message }); }
    }
    throw initErr;
  }

  log({
    event: 'venue-runtime-ready',
    venueId,
    prefix,
    workspace,
    repo,
    branch,
    tools: projectedTools.map(t => t.name),
    coreToolSchemas,
    venueModelRequests,
  });

  const activeAttachments = new Map(); // sessionId -> attRecord
  const desiredAttachments = new Map(); // sessionId -> { req, leaseId, health, reconnectCount, consecutiveFailures, lastConnectedAt, lastError, retryTimer, renewTimer }
  const attachingLeases = new Map();
  const detachingLeases = new Map(); // sessionId -> Map(leaseId -> teardown)
  const revokedLeases = new Map(); // exact lease ID -> issued sequence
  let revokedSequenceFloor = [0, 0];
  let retiredLegacyLeases = false;
  const locallyExpiredLeases = new Map(); // sessionId -> Map(leaseId -> local teardown)
  const sessionAttachGen = new Map(); // sessionId -> monotonic generation counter (cancels stale/concurrent attaches on detach!)
  const inFlightToolCalls = new Map(); // call key -> { sessionId, leaseId, promise } (NEVER evicted!)
  let inFlightAttachments = 0;
  const completedToolCalls = new Map(); // call key -> result (LRU bounded)
  const MAX_COMPLETED_TOOL_CACHE = 500;
  const RECONNECT_BACKOFF_MS = [1000, 2000, 4000, 8000, 15_000, 30_000];
  let nextAttachGeneration = 0;

  function bumpSessionGen(sessionId) {
    const next = ++nextAttachGeneration;
    sessionAttachGen.set(sessionId, next);
    return next;
  }

  function forgetInactiveGeneration(sessionId) {
    if (!activeAttachments.has(sessionId) && !desiredAttachments.has(sessionId) && !attachingLeases.has(sessionId)
      && !detachingLeases.has(sessionId) && !locallyExpiredLeases.has(sessionId)) sessionAttachGen.delete(sessionId);
  }

  function leaseSequence(leaseId) {
    const match = /^vlease-([1-9]\d*)-([1-9]\d*)-[a-f0-9]{12}$/u.exec(leaseId ?? '');
    if (!match) return null;
    const sequence = [Number(match[1]), Number(match[2])];
    return sequence.every(Number.isSafeInteger) ? sequence : null;
  }

  function isAtOrBelowRevocationFloor([epoch, sequence]) {
    const [floorEpoch, floorSequence] = revokedSequenceFloor;
    return epoch < floorEpoch || (epoch === floorEpoch && sequence <= floorSequence);
  }

  function isRevokedLease(sessionId, leaseId) {
    if (revokedLeases.has(leaseId)) return true;
    // The cutoff covers forgotten leases, not a lease still known to this session.
    const attaching = attachingLeases.get(sessionId);
    if (activeAttachments.get(sessionId)?.leaseId === leaseId
      || desiredAttachments.get(sessionId)?.leaseId === leaseId
      || (attaching?.leaseId === leaseId && !attaching.controller.signal.aborted)
      || locallyExpiredLeases.get(sessionId)?.has(leaseId)) return false;
    const sequence = leaseSequence(leaseId);
    return sequence === null ? retiredLegacyLeases : isAtOrBelowRevocationFloor(sequence);
  }

  function revokeLease(sessionId, leaseId) {
    if (!leaseId) return;
    if (isRevokedLease(sessionId, leaseId)) return;
    revokedLeases.set(leaseId, leaseSequence(leaseId));
    while (revokedLeases.size > maxRevokedLeases) {
      const [id, sequence] = revokedLeases.entries().next().value;
      revokedLeases.delete(id);
      // Unsequenced leases cannot prove they are newer than an evicted legacy tombstone.
      if (sequence === null) retiredLegacyLeases = true;
      else if (!isAtOrBelowRevocationFloor(sequence)) revokedSequenceFloor = sequence;
    }
  }

  function expireLocalLease(sessionId, leaseId) {
    if (revokedLeases.has(leaseId)) return Promise.resolve();
    let expiries = locallyExpiredLeases.get(sessionId);
    if (!expiries) locallyExpiredLeases.set(sessionId, expiries = new Map());
    const existing = expiries.get(leaseId);
    if (existing) return existing.cleanup;
    const { promise: cleanup, resolve: done, reject: failed } = Promise.withResolvers();
    expiries.set(leaseId, { desired: desiredAttachments.get(sessionId), cleanup });
    detach({ sessionId, leaseId }, { localExpiry: true }).then(done, failed);
    log({ event: 'venue-lease-expired', venueId, sessionId, leaseId });
    return cleanup;
  }

  function clearDesiredTimers(desired) {
    if (!desired) return;
    if (desired.retryTimer) { clearTimeout(desired.retryTimer); desired.retryTimer = null; }
    if (desired.renewTimer) { clearTimeout(desired.renewTimer); desired.renewTimer = null; }
  }

  async function reportVenueHealthAndRenew(sessionId, desired) {
    if (!controlClient || !desired || desiredAttachments.get(sessionId) !== desired) return null;
    try {
      const renewed = await controlClient.call('venues.renew', {
        venueId,
        sessionId,
        ...(desired.leaseId ? { leaseId: desired.leaseId } : {}),
        ttlSec: 3600,
        health: desired.health,
        reconnectCount: desired.reconnectCount,
        ...(desired.lastError ? { lastError: desired.lastError } : {}),
        ...(activeAttachments.get(sessionId)?.projection ? { projection: activeAttachments.get(sessionId).projection } : {}),
      });
      if (desiredAttachments.get(sessionId) !== desired) {
        const expiry = locallyExpiredLeases.get(sessionId)?.get(desired.leaseId);
        // The Gateway can extend the lease before its reply reaches the locally expired Venue.
        if (expiry?.desired === desired && Date.parse(renewed?.leaseExpiresAt) > Date.now()) {
          await expiry.cleanup;
          if (locallyExpiredLeases.get(sessionId)?.get(desired.leaseId) === expiry
            && !activeAttachments.has(sessionId) && !desiredAttachments.has(sessionId) && !attachingLeases.has(sessionId)
            && !isRevokedLease(sessionId, desired.leaseId)) {
            await reconcileAttachment({ ...desired.req, expiresAt: renewed.leaseExpiresAt });
          }
        }
        return null;
      }
      if (renewed?.leaseExpiresAt) {
        const nextExp = Date.parse(renewed.leaseExpiresAt);
        if (Number.isFinite(nextExp)) {
          desired.req = { ...desired.req, expiresAt: renewed.leaseExpiresAt };
          const liveAtt = activeAttachments.get(sessionId);
          if (liveAtt && (!desired.leaseId || liveAtt.leaseId === desired.leaseId)) {
            liveAtt.expiresAtMs = nextExp;
            if (liveAtt.expiryTimer) clearTimeout(liveAtt.expiryTimer);
            const delayMs = Math.max(0, nextExp - Date.now());
            liveAtt.expiryTimer = setTimeout(() => {
              expireLocalLease(sessionId, liveAtt.leaseId).catch(() => {});
            }, Math.min(delayMs, 2_147_483_647));
            liveAtt.expiryTimer.unref();
          }
        }
      }
      return renewed;
    } catch (err) {
      if (desiredAttachments.get(sessionId) !== desired) {
        if ((err?.code === 'not-found' || err?.code === 'conflict')
          && locallyExpiredLeases.get(sessionId)?.get(desired.leaseId)?.desired === desired) {
          await detach({ sessionId, leaseId: desired.leaseId }).catch(() => {});
        }
        return null;
      }
      if (err?.code === 'not-found' || err?.code === 'conflict') {
        // Deliberately detached or session closed at the Gateway: stop desired-state reconciliation cleanly.
        log({ event: 'venue-desired-state-ended', venueId, sessionId, reason: err.message });
        clearDesiredTimers(desired);
        desiredAttachments.delete(sessionId);
        await detach({ sessionId, leaseId: desired.leaseId }).catch(() => {});
      } else {
        log({ event: 'venue-renew-transient-error', venueId, sessionId, error: err.message });
      }
      return null;
    }
  }

  function scheduleLeaseRenewal(sessionId, desired) {
    if (!controlClient || !desired) return;
    if (desired.renewTimer) { clearTimeout(desired.renewTimer); desired.renewTimer = null; }
    const expMs = desired.req?.expiresAt ? Date.parse(desired.req.expiresAt) : NaN;
    const remainingMs = Number.isFinite(expMs) ? Math.max(60_000, expMs - Date.now()) : 600_000;
    const intervalMs = Math.max(30_000, Math.min(300_000, Math.floor(remainingMs * 0.5)));
    desired.renewTimer = setTimeout(async () => {
      desired.renewTimer = null;
      if (desiredAttachments.get(sessionId) !== desired) return;
      await reportVenueHealthAndRenew(sessionId, desired);
      if (desiredAttachments.get(sessionId) === desired) {
        scheduleLeaseRenewal(sessionId, desired);
      }
    }, intervalMs);
    desired.renewTimer.unref();
  }

  function scheduleDesiredReconnect(sessionId, desired, errorMessage) {
    if (desiredAttachments.get(sessionId) !== desired) return;
    if (desired.retryTimer) return;
    desired.consecutiveFailures += 1;
    desired.lastError = errorMessage || 'Transport disconnected';
    desired.health = desired.consecutiveFailures >= 3 ? 'degraded' : 'reconnecting';
    const needsPrefixConfirmation = controlClient && isReservedMuxedVenuePrefix(desired.req.prefix || prefix);
    if (!needsPrefixConfirmation) reportVenueHealthAndRenew(sessionId, desired).catch(() => {});

    const delayMs = RECONNECT_BACKOFF_MS[Math.min(desired.consecutiveFailures - 1, RECONNECT_BACKOFF_MS.length - 1)];
    log({ event: 'venue-reconnect-scheduled', venueId, sessionId, attempt: desired.consecutiveFailures, delayMs, health: desired.health });
    desired.retryTimer = setTimeout(async () => {
      desired.retryTimer = null;
      if (desiredAttachments.get(sessionId) !== desired) return;
      try {
        // A legacy prefix may no longer be valid if the Host upgraded while disconnected.
        if (needsPrefixConfirmation && !await reportVenueHealthAndRenew(sessionId, desired)) {
          scheduleDesiredReconnect(sessionId, desired, 'Could not confirm the legacy Venue prefix');
          return;
        }
        if (desiredAttachments.get(sessionId) !== desired) return;
        await attach(desired.req, { isReconnect: true });
      } catch (err) {
        if (err.code === 'venue-attach-revoked' && isRevokedLease(sessionId, desired.leaseId)) {
          if (desiredAttachments.get(sessionId) === desired) {
            await detach({ sessionId, leaseId: desired.leaseId }).catch(() => {});
          }
          return;
        }
        if (desiredAttachments.get(sessionId) === desired) {
          scheduleDesiredReconnect(sessionId, desired, err.message);
        }
      }
    }, delayMs);
    desired.retryTimer.unref();
  }

  function recordCompletedToolCall(key, result) {
    if (completedToolCalls.size >= MAX_COMPLETED_TOOL_CACHE) {
      const oldest = completedToolCalls.keys().next().value;
      if (oldest !== undefined) completedToolCalls.delete(oldest);
    }
    completedToolCalls.set(key, result);
  }

  function clearProjectedTools({ ahp, sessionUri, clientId, prefix: toolPrefix, projection }) {
    try {
      ahp.dispatch(sessionUri, projection?.projectionClientId ? { type: 'session/activeClientRemoved', clientId } : {
        type: 'session/activeClientSet',
        activeClient: { clientId, displayName: `Aperture Venue (${toolPrefix} detaching)`, tools: [] },
      });
    } catch {}
  }

  function trackLeaseTeardown(sessionId, leaseId, work) {
    let pending = detachingLeases.get(sessionId);
    if (!pending) detachingLeases.set(sessionId, pending = new Map());
    const prior = pending.get(leaseId);
    const teardown = (prior ? Promise.all([prior, work]) : work).finally(() => {
      if (pending.get(leaseId) === teardown) pending.delete(leaseId);
      if (!pending.size) detachingLeases.delete(sessionId);
      forgetInactiveGeneration(sessionId);
    });
    pending.set(leaseId, teardown);
    return teardown;
  }

  async function detach({ sessionId, leaseId = null, force = false } = {}, { localExpiry = false } = {}) {
    const keys = sessionId ? [sessionId] : [...new Set([...activeAttachments.keys(), ...desiredAttachments.keys(), ...sessionAttachGen.keys(), ...detachingLeases.keys()])];
    const matches = record => record && (force || !leaseId || record.leaseId === leaseId);
    const teardowns = [];
    for (const sid of keys) {
      for (const [pendingLease, teardown] of detachingLeases.get(sid) || []) {
        if (force || !leaseId || pendingLease === leaseId) teardowns.push(teardown);
      }
      const att = activeAttachments.get(sid);
      const desired = desiredAttachments.get(sid);
      const attaching = attachingLeases.get(sid);
      const expiries = locallyExpiredLeases.get(sid);
      if (!localExpiry) revokeLease(sid, leaseId);
      if (!localExpiry && expiries) {
        for (const expiredId of leaseId && !force ? [leaseId] : expiries.keys()) {
          const expiry = expiries.get(expiredId);
          if (!expiry) continue;
          revokeLease(sid, expiredId);
          expiries.delete(expiredId);
          teardowns.push(trackLeaseTeardown(sid, expiredId, expiry.cleanup));
        }
        if (!expiries.size) locallyExpiredLeases.delete(sid);
      }
      for (const record of [att, desired, attaching]) {
        if (!localExpiry && matches(record)) revokeLease(sid, record.leaseId);
      }
      if (matches(desired)) {
        clearDesiredTimers(desired);
        desiredAttachments.delete(sid);
      }
      if (matches(attaching)) {
        attaching.controller.abort();
        teardowns.push(trackLeaseTeardown(sid, attaching.leaseId, attaching.finished));
      }
      if (matches(attaching) || (!attaching && matches(att))) bumpSessionGen(sid);
      if (!matches(att)) {
        forgetInactiveGeneration(sid);
        continue;
      }
      att.admitting = false;
      att.explicitlyDetached = true;
      att.projectionAbort.abort(new Error('Venue attachment detached'));
      activeAttachments.delete(sid);
      if (att.expiryTimer) clearTimeout(att.expiryTimer);
      teardowns.push(trackLeaseTeardown(sid, att.leaseId, Promise.resolve().then(async () => {
        clearProjectedTools(att);
        try { await att.subscription?.close?.(); } catch {}
        try { await att.ahp?.close?.(); } catch {}
        try { await att.transport?.close?.(); } catch {}
        try { await att.closeRelay(); } catch {}
        await Promise.allSettled(att.inFlightExecutions);
        log({ event: 'venue-detached', venueId, sessionId: sid, leaseId: att.leaseId || null });
      })));
    }
    // Everything above is synchronous: no matching reconnect can admit work while cleanup waits.
    const drains = keys.map(sid => drainVenueLeaseTools(sid, force ? null : leaseId, inFlightToolCalls));
    await Promise.all([...drains, ...teardowns]);
  }

  function revokedAttachError() {
    return Object.assign(new Error('Attachment superseded or detached'), { code: 'venue-attach-revoked' });
  }

  let runtimeDisposing = false;
  async function attach(req, options) {
    inFlightAttachments += 1;
    try {
      return await attachInternal(req, options);
    } finally {
      inFlightAttachments -= 1;
    }
  }

  async function attachInternal(req, { isReconnect = false } = {}) {
    if (runtimeDisposing || boundary.closed || !isCustodyValid()) {
      throw new Error(`Venue "${venueId}" is disposing/shutting down; refusing new attachment`);
    }
    const sessionId = String(req.sessionId || '').trim();
    if (!sessionId) throw new Error('venue.attach requires sessionId');
    const leaseId = typeof req.leaseId === 'string' && req.leaseId.trim() ? req.leaseId.trim() : null;
    if (isRevokedLease(sessionId, leaseId)) throw revokedAttachError();
    const expiresAtMs = typeof req.expiresAt === 'string' && Number.isFinite(Date.parse(req.expiresAt))
      ? Date.parse(req.expiresAt)
      : null;
    const expiry = locallyExpiredLeases.get(sessionId)?.get(leaseId);
    if (expiry) {
      if (expiresAtMs === null) throw new Error('Restoring a locally expired lease requires an updated Gateway expiry');
      const generation = sessionAttachGen.get(sessionId);
      await expiry.cleanup;
      if (isRevokedLease(sessionId, leaseId) || generation !== sessionAttachGen.get(sessionId)
        || [activeAttachments, attachingLeases, desiredAttachments].some(records => {
          const current = records.get(sessionId);
          return current && current.leaseId !== leaseId;
        })) throw revokedAttachError();
    }
    if (expiresAtMs !== null && Date.now() >= expiresAtMs) {
      throw new Error(`Refusing attachment with already-expired lease "${leaseId || ''}" (${req.expiresAt})`);
    }

    const hostService = req.hostService || 'ahp-host';
    const hostRole = req.hostRole || 'provider';
    const hostMachineId = req.hostMachineId || null;
    const requestedSessionUri = req.sessionUri || `ahp-session:/${sessionId}`;
    const effectivePrefix = typeof req.prefix === 'string' && req.prefix.trim() ? req.prefix.trim() : prefix;
    const projectionMode = req.projectionMode ?? (req.hostCoreSchemas ? 'muxed' : 'prefixed');
    if (!['muxed', 'prefixed'].includes(projectionMode)) throw new Error('Invalid Venue projection mode');
    const aggregate = projectionMode === 'muxed' && req.aggregateVenueProjection === true;
    const contractHash = hashJsonSchema([req.hostCoreSchemas, aggregate]);

    // Idempotent replay: return existing healthy attachment without interrupting live calls when lease/prefix/route match.
    const existing = activeAttachments.get(sessionId);
    if (
      !isReconnect
      && existing
      && !existing.disconnected
      && existing.leaseId === leaseId
      && existing.prefix === effectivePrefix
      && existing.hostService === hostService
      && existing.hostRole === hostRole
      && existing.hostMachineId === hostMachineId
      && existing.providerHostId === req.providerHostId
      && existing.projection.projectionMode === projectionMode
      && existing.contractHash === contractHash
    ) {
      return {
        sessionUri: existing.sessionUri,
        clientId: existing.clientId,
        prefix: existing.prefix,
        tools: existing.tools,
        ...existing.projection,
        coreToolSchemas,
        venueModelRequests,
        deduplicated: true,
      };
    }
    const myGen = bumpSessionGen(sessionId);
    const priorAttach = attachingLeases.get(sessionId);
    if (priorAttach) {
      trackLeaseTeardown(sessionId, priorAttach.leaseId, priorAttach.finished).catch(() => {});
      priorAttach.controller.abort();
    }
    const controller = new AbortController();
    const { promise: finished, resolve: finish } = Promise.withResolvers();
    attachingLeases.set(sessionId, { leaseId, generation: myGen, controller, finished });
    const isAttachmentCurrent = () => !runtimeDisposing && !boundary.closed
      && sessionAttachGen.get(sessionId) === myGen && !controller.signal.aborted;
    const isCurrent = () => isAttachmentCurrent() && isCustodyValid();
    try {
      return await connectAttachment({
        sessionId, leaseId, expiresAtMs, hostService, hostRole, hostMachineId,
        requestedSessionUri, effectivePrefix, existing, isAttachmentCurrent, isCurrent, isReconnect, req, signal: controller.signal,
        projectionMode, contractHash, aggregate,
      });
    } catch (err) {
      if (!isCurrent()) throw revokedAttachError();
      throw err;
    } finally {
      if (attachingLeases.get(sessionId)?.generation === myGen) attachingLeases.delete(sessionId);
      finish();
      forgetInactiveGeneration(sessionId);
    }
  }

  async function connectAttachment({
    sessionId, leaseId, expiresAtMs, hostService, hostRole, hostMachineId,
    requestedSessionUri, effectivePrefix, existing, isAttachmentCurrent, isCurrent, isReconnect, req, signal,
    projectionMode, contractHash, aggregate,
  }) {
    if (existing) {
      // Tear down previous socket/relay before re-attaching while keeping desired state intact on reconnect.
      existing.admitting = false;
      existing.explicitlyDetached = true;
      existing.projectionAbort.abort(new Error('Venue attachment replaced'));
      activeAttachments.delete(sessionId);
      if (existing.expiryTimer) clearTimeout(existing.expiryTimer);
      clearProjectedTools(existing);
      try { await existing.subscription?.close?.(); } catch {}
      try { await existing.ahp?.close?.(); } catch {}
      try { await existing.transport?.close?.(); } catch {}
      try { await existing.closeRelay(); } catch {}
      if (existing.inFlightExecutions.size > 0) {
        await Promise.allSettled([...existing.inFlightExecutions]);
      }
    }
    if (!isCurrent()) throw revokedAttachError();
    const clientId = `aperture-venue-${venueId}-${process.pid}-${randomBytes(6).toString('hex')}`;

    // Build projected tool list for the requested prefix (normally matches venue prefix).
    const byNativeName = new Map([...nativeMap.values()].map(entry => [entry.nativeName, entry]));
    const repoTag = repo ? ` repo=${repo}` : '';
    const branchTag = branch ? ` branch=${branch}` : '';
    const { tools: activeTools, ...toolProjection } = projectVenueTools({
      prefix: effectivePrefix, projectionMode, hostCoreSchemas: req.hostCoreSchemas,
      tools: [...byNativeName.values()].map(({ nativeName, tool }) => ({
        nativeName, parameters: tool.parameters,
        definition: {
          description: `[Venue ${effectivePrefix} on ${hostname()} (${process.platform}),${repoTag}${branchTag} cwd=${workspace}] ${tool.description || ''}`,
          inputSchema: tool.parameters || { type: 'object', properties: {} },
        },
      })).concat(aggregate ? [] : tools.map(({ name, description, inputSchema }) => ({
        nativeName: name, parameters: inputSchema, definition: { description, inputSchema },
      }))),
    });
    const projection = {
      ...toolProjection, projectedTools: activeTools, customizations: structuredClone(customizations), platform: process.platform,
      nonCoreTools: aggregate ? tools : [], projectionClientId: aggregate ? clientId : '',
    };
    const customByName = new Map(tools.map(tool => [tool.name, { nativeName: tool.name, kind: 'custom', executor }]));
    if (!aggregate) for (const [name, mapped] of customByName) byNativeName.set(name, mapped);
    const activeNativeMap = new Map(activeTools.map(tool => [tool.name, byNativeName.get(tool.name.slice(effectivePrefix.length + 1))]));

    // Authenticated per-attachment loopback WebSocket upgrade relay (prevents local OS user hijacking!).
    const relaySecret = randomBytes(24).toString('hex');
    const relayPairs = new Set();
    let relayPort = 0;
    const relayServer = createHttpServer((_httpReq, httpRes) => {
      httpRes.writeHead(426, { 'Content-Type': 'text/plain' });
      httpRes.end('WebSocket Upgrade Required');
    });
    relayServer.on('upgrade', (upgradeReq, socket, head) => {
      let pairClosed = false;
      let upstreamCleanup = null;
      const pair = {
        close() {
          if (pairClosed) return;
          pairClosed = true;
          relayPairs.delete(pair);
          if (upstreamCleanup) { try { upstreamCleanup(); } catch {} }
          if (!socket.destroyed) { try { socket.destroy(); } catch {} }
        },
      };
      relayPairs.add(pair);
      socket.on('error', () => pair.close());
      socket.on('close', () => pair.close());

      const expectedPath = `/${relaySecret}`;
      const providedPath = (upgradeReq.url || '/').split('?')[0];
      const hostOk = upgradeReq.headers.host === `127.0.0.1:${relayPort}`;
      const a = Buffer.from(providedPath, 'utf8');
      const b = Buffer.from(expectedPath, 'utf8');
      const secretOk = a.length === b.length && timingSafeEqual(a, b);
      if (!hostOk || !secretOk) {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        pair.close();
        return;
      }

      const upgradeLine = `GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: ${upgradeReq.headers['sec-websocket-version'] || '13'}\r\nSec-WebSocket-Key: ${upgradeReq.headers['sec-websocket-key'] || ''}\r\n\r\n`;
      Promise.resolve((async () => {
        if (connector) {
          const { stream } = await connector.openStream({
            service: hostService,
            role: hostRole,
            ...(hostMachineId ? { machineId: hostMachineId } : {}),
            ...(req.providerHostId ? { providerHostId: req.providerHostId } : {}),
          });
          if (pairClosed || socket.destroyed) { stream.end(0, 'venue-closed-early'); return; }
          upstreamCleanup = () => stream.end(0, 'venue-closed');
          stream.onData(chunk => { if (!socket.destroyed) socket.write(chunk); });
          stream.onClose(() => pair.close());
          socket.on('data', chunk => { try { stream.write(chunk); } catch { pair.close(); } });
          stream.write(Buffer.from(upgradeLine, 'utf8'));
          if (head?.length) stream.write(head);
        } else if (pipePath) {
          const { socket: gwSock, initialData } = await openPipeStream(pipePath, {
            service: hostService,
            role: hostRole,
            ...(hostMachineId ? { machineId: hostMachineId } : {}),
            ...(req.providerHostId ? { providerHostId: req.providerHostId } : {}),
          });
          if (pairClosed || socket.destroyed) { gwSock.destroy(); return; }
          upstreamCleanup = () => { if (!gwSock.destroyed) gwSock.destroy(); };
          gwSock.on('error', () => pair.close());
          gwSock.on('close', () => pair.close());
          gwSock.write(Buffer.from(upgradeLine, 'utf8'));
          if (head?.length) gwSock.write(head);
          if (initialData?.length && !socket.destroyed) socket.write(initialData);
          socket.pipe(gwSock);
          gwSock.pipe(socket);
        } else {
          throw new Error('Venue runtime has neither Gateway connector nor local connector pipePath');
        }
      })()).catch(err => {
        log({ event: 'venue-relay-error', venueId, error: err.message });
        if (!socket.destroyed) { try { socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {} }
        pair.close();
      });
    });

    const closeRelay = () => new Promise(resolveClose => {
      for (const p of [...relayPairs]) p.close();
      relayServer.close(() => resolveClose());
    });

    await new Promise((resolveListen, rejectListen) => {
      relayServer.once('error', rejectListen);
      relayServer.listen(0, '127.0.0.1', () => {
        relayServer.removeListener('error', rejectListen);
        resolveListen();
      });
    });
    relayPort = relayServer.address().port;

    const localUrl = `ws://127.0.0.1:${relayPort}/${relaySecret}`;
    let transport = null;
    let ahp = null;
    let subscription = null;
    let projectedSessionUri = null;

    try {
      transport = await WebSocketTransport.connect(localUrl);
      if (!isCurrent()) throw new Error('Attachment superseded or detached during connect');
      ahp = new AhpClient(transport);
      ahp.connect();
      await ahp.initialize({ clientId, protocolVersions: ['1.0.0'] });
      if (!isCurrent()) throw new Error('Attachment superseded or detached during initialize');

      let sessionUri = requestedSessionUri;
      const sessionsRes = await ahp.request('listSessions', { channel: 'ahp-root://' });
      const items = sessionsRes?.items || sessionsRes?.sessions || [];
      const matched = items.find(s => s.resource === requestedSessionUri || s.resource?.endsWith(`/${sessionId}`));
      if (matched?.resource) sessionUri = matched.resource;

      const subOut = await ahp.subscribe(sessionUri);
      subscription = subOut.subscription;
      if (!isCurrent()) throw new Error('Attachment superseded or detached during subscribe');

      const attRecord = {
        ahp,
        transport,
        subscription,
        closeRelay,
        sessionUri,
        clientId,
        prefix: effectivePrefix,
        tools: activeTools.map(t => t.name),
        projection,
        contractHash,
        executeMuxed: nativeCall => handleExecutionRequest({ nativeCall }),
        hostService,
        hostRole,
        hostMachineId,
        providerHostId: req.providerHostId,
        leaseId,
        expiresAtMs,
        expiryTimer: null,
        disconnected: false,
        explicitlyDetached: false,
        admitting: true,
        projectionAbort: new AbortController(),
        inFlightExecutions: new Set(),
      };

      const executeTool = createVenueToolExecution({
        sessionId, leaseId, venueId, prefix: effectivePrefix,
        isAttached: () => attRecord.admitting && isAttachmentCurrent(),
        isCustodyValid,
        isExpired: () => attRecord.expiresAtMs !== null && Date.now() >= attRecord.expiresAtMs,
        onExpired: () => expireLocalLease(sessionId, leaseId).catch(() => {}),
        onRevoked: () => {
          boundary.terminateAll().catch(() => {});
          detach({ sessionId, leaseId }).catch(() => {});
        },
        inFlightToolCalls, completedToolCalls, recordCompletedToolCall, inFlightExecutions: attRecord.inFlightExecutions,
        venueSession, workspaceFiles, shellActivity, signal: attRecord.projectionAbort.signal,
        log: event => log({ ...event, venueModelRequests }),
      });

      async function handleExecutionRequest(execReq) {
        const direct = execReq.nativeCall;
        const callId = direct?.toolCallId ?? execReq.toolCall?.toolCallId;
        if (!callId) return;
        const toolName = direct ? `venue_${direct.name}` : execReq.toolCall?.toolName;
        const mapped = direct
          ? direct.nonCore === true
            ? aggregate && customByName.get(direct.name)
            : projection.muxedTools.includes(toolName) && byNativeName.get(direct.name)
          : activeNativeMap.get(toolName);
        if (direct && !mapped) throw new Error(`Tool "${direct.name}" is not muxed for this Venue attachment`);
        if (!mapped) return;
        if (!direct && (!attRecord.admitting || !isAttachmentCurrent())) return;

        function complete(result) {
          if (!direct) {
            try {
              ahp.dispatch(execReq.chat, { type: 'chat/toolCallComplete', turnId: execReq.turnId, toolCallId: callId, result });
            } catch {
              // A detached Host may no longer accept completions.
            }
          }
          return result;
        }
        let parsedArgs = direct?.arguments ?? {};
        const rawInput = execReq.toolCall?.toolInput;
        if (typeof rawInput === 'string') {
          try { parsedArgs = JSON.parse(rawInput); } catch { parsedArgs = {}; }
        } else if (rawInput && typeof rawInput === 'object') {
          if (typeof rawInput.inline === 'string') {
            try { parsedArgs = JSON.parse(rawInput.inline); } catch { parsedArgs = {}; }
          } else if (typeof rawInput.value === 'string') {
            try { parsedArgs = JSON.parse(rawInput.value); } catch { parsedArgs = {}; }
          } else {
            parsedArgs = rawInput;
          }
        }

        return complete(await executeTool({ toolName, mapped, args: parsedArgs, toolCallId: callId }));
      }

      let confirmResolve;
      const confirmedPromise = new Promise(r => { confirmResolve = r; });

      // Start consumer loop BEFORE dispatching activeClientSet so we catch confirmation immediately,
      // and handle unexpected disconnects by attempting bounded reconnect within the live lease.
      (async () => {
        try {
          for await (const ev of subscription) {
            if (ev.type === 'action') {
              const action = ev.params?.action;
              if (action?.type === 'session/activeClientSet' && action.activeClient?.clientId === clientId) {
                confirmResolve(true);
              } else if (action?.type === 'session/inputNeededSet' && action.request?.kind === 'toolClientExecution') {
                handleExecutionRequest(action.request).catch(err => log({ event: 'venue-exec-error', venueId, error: err.message }));
              }
            }
          }
        } catch (loopErr) {
          log({ event: 'venue-subscription-ended', venueId, sessionId, error: loopErr.message });
        } finally {
          if (!attRecord.explicitlyDetached && isCurrent() && activeAttachments.get(sessionId) === attRecord) {
            disconnectVenueAttachment(attRecord);
            const desired = desiredAttachments.get(sessionId);
            const curExp = attRecord.expiresAtMs;
            if (desired && (curExp === null || Date.now() < curExp)) {
              scheduleDesiredReconnect(sessionId, desired, 'AHP subscription closed unexpectedly');
            } else {
              activeAttachments.delete(sessionId);
              if (attRecord.expiryTimer) clearTimeout(attRecord.expiryTimer);
              closeRelay().catch(() => {});
            }
          }
        }
      })().catch(() => {});

      for (const pending of subOut?.result?.snapshot?.state?.inputNeeded || []) {
        if (pending.kind === 'toolClientExecution') {
          handleExecutionRequest(pending).catch(() => {});
        }
      }

      if (!isCurrent()) throw new Error('Attachment superseded or detached before publishing tools');
      projectedSessionUri = sessionUri;
      ahp.dispatch(sessionUri, {
        type: 'session/activeClientSet',
        activeClient: {
          clientId,
          displayName: `Aperture Venue (${effectivePrefix}${repo ? ` · ${repo}` : ''} @ ${hostname()})`,
          tools: activeTools,
          ...(!aggregate && projection.customizations.length ? { customizations: projection.customizations } : {}),
        },
      });

      let confirmationTimer;
      const onAbort = () => confirmResolve(false);
      signal.addEventListener('abort', onAbort, { once: true });
      if (signal.aborted) onAbort();
      const confirmed = await Promise.race([
        confirmedPromise,
        new Promise(r => { confirmationTimer = setTimeout(() => r(false), 8000); }),
      ]).finally(() => {
        clearTimeout(confirmationTimer);
        signal.removeEventListener('abort', onAbort);
      });
      if (!confirmed || !isCurrent()) {
        throw new Error(!isCurrent() ? 'Attachment revoked before confirmation' : `AHP Host did not confirm session/activeClientSet for venue "${venueId}" within 8s`);
      }

      if (expiresAtMs !== null) {
        const delayMs = Math.max(0, expiresAtMs - Date.now());
        attRecord.expiryTimer = setTimeout(() => {
          expireLocalLease(sessionId, leaseId).catch(() => {});
        }, Math.min(delayMs, 2_147_483_647));
        attRecord.expiryTimer.unref();
      }

      activeAttachments.set(sessionId, attRecord);
      const expiries = locallyExpiredLeases.get(sessionId);
      expiries?.delete(leaseId);
      if (expiries && !expiries.size) locallyExpiredLeases.delete(sessionId);

      // Register or refresh desired-state tracking + automatic lease renewal heartbeat so deliberate
      // attachments remain healthy and never silently drop out from under an active session!
      const prevDesired = desiredAttachments.get(sessionId);
      const desiredRecord = prevDesired && prevDesired.leaseId === leaseId
        ? prevDesired
        : {
            req: { ...req },
            leaseId,
            health: 'connected',
            reconnectCount: 0,
            consecutiveFailures: 0,
            lastConnectedAt: null,
            lastError: null,
            retryTimer: null,
            renewTimer: null,
          };
      if (prevDesired && prevDesired !== desiredRecord) clearDesiredTimers(prevDesired);
      desiredRecord.req = { ...req };
      if (isReconnect) desiredRecord.reconnectCount += 1;
      desiredRecord.consecutiveFailures = 0;
      desiredRecord.health = 'connected';
      desiredRecord.lastConnectedAt = new Date().toISOString();
      desiredRecord.lastError = null;
      desiredAttachments.set(sessionId, desiredRecord);
      scheduleLeaseRenewal(sessionId, desiredRecord);
      if (isReconnect) reportVenueHealthAndRenew(sessionId, desiredRecord).catch(() => {});

      log({ event: 'venue-attached', venueId, sessionId, sessionUri, prefix: effectivePrefix, tools: activeTools.map(t => t.name), reconnected: isReconnect });
      return {
        sessionUri,
        clientId,
        prefix: effectivePrefix,
        tools: activeTools.map(t => t.name),
        ...projection,
        coreToolSchemas,
        venueModelRequests,
      };
    } catch (err) {
      if (projectedSessionUri) clearProjectedTools({ ahp, sessionUri: projectedSessionUri, clientId, prefix: effectivePrefix, projection });
      try { await subscription?.close?.(); } catch {}
      try { await ahp?.close?.(); } catch {}
      try { await transport?.close?.(); } catch {}
      try { await closeRelay(); } catch {}
      throw err;
    }
  }

  async function reconcileAttachment(req) {
    const sessionId = String(req?.sessionId || '').trim();
    if (!sessionId) throw new Error('reconcileAttachment requires sessionId');
    try {
      const res = await attach(req, { isReconnect: true });
      return { ok: true, connected: true, ...res };
    } catch (err) {
      // During simultaneous Gateway/Host/Allocator version rollouts, register desired state
      // immediately and retry with bounded exponential backoff so continuity heals automatically.
      const leaseId = typeof req.leaseId === 'string' && req.leaseId.trim() ? req.leaseId.trim() : null;
      if (err.code === 'venue-attach-revoked' || isRevokedLease(sessionId, leaseId)) {
        return { ok: false, reconnecting: false, error: err.message };
      }
      const prevDesired = desiredAttachments.get(sessionId);
      if (prevDesired) clearDesiredTimers(prevDesired);
      const desiredRecord = {
        req: { ...req },
        leaseId,
        health: 'reconnecting',
        reconnectCount: prevDesired?.reconnectCount || 0,
        consecutiveFailures: 0,
        lastConnectedAt: prevDesired?.lastConnectedAt || null,
        lastError: err.message,
        retryTimer: null,
        renewTimer: null,
      };
      desiredAttachments.set(sessionId, desiredRecord);
      scheduleDesiredReconnect(sessionId, desiredRecord, err.message);
      return { ok: false, reconnecting: true, error: err.message };
    }
  }

  /**
   * Stops admitting new tool executions across all live attachments on this Venue and waits
   * up to `waitIdleMs` for already-admitted in-flight tool executions to reach a quiet boundary.
   */
  async function drainInFlight({ waitIdleMs = 30_000 } = {}) {
    return { ok: true, venueId, ...await drainVenueAttachments(activeAttachments.values(), waitIdleMs) };
  }

  function resumeAdmission() {
    if (runtimeDisposing || boundary.closed) return;
    for (const att of activeAttachments.values()) {
      if (!att.explicitlyDetached && !att.disconnected) att.admitting = true;
    }
  }

  // Background custody watchdog: if Gateway advances authority incarnation or revokes custody
  // while an asynchronous shell/process is running, immediately terminate the entire process boundary.
  let custodyWatchdog = null;
  if (typeof isCustodyValid === 'function') {
    custodyWatchdog = setInterval(() => {
      if (!isCustodyValid()) {
        clearInterval(custodyWatchdog);
        custodyWatchdog = null;
        runtimeDisposing = true;
        for (const att of activeAttachments.values()) att.admitting = false;
        boundary.terminateAll().catch(() => {});
        detach({ force: true }).catch(() => {});
      }
    }, 1000);
    custodyWatchdog.unref();
  }

  return {
    venueId,
    prefix,
    workspace,
    processBoundary: boundary,
    credentialBoundary: toolPolicy.credentialBoundary,
    tools: projectedTools.map(t => t.name),
    coreToolSchemas,
    attach,
    async executeMuxed({ sessionId, leaseId, projectionClientId, name, arguments: args, toolCallId, nonCore }) {
      const attachment = activeAttachments.get(sessionId);
      if (!attachment || !leaseId || attachment.leaseId !== leaseId || attachment.disconnected
        || (nonCore && (!projectionClientId || attachment.clientId !== projectionClientId))) {
        throw new Error('Venue attachment is not active for this lease');
      }
      if (typeof name !== 'string' || typeof toolCallId !== 'string' || !toolCallId
        || !args || typeof args !== 'object' || Array.isArray(args)) {
        throw new Error('Invalid muxed Venue tool execution request');
      }
      return attachment.executeMuxed({ name, arguments: args, toolCallId, nonCore });
    },
    async readCustomizationResource({ sessionId, leaseId, projectionClientId, method, params }) {
      const attachment = activeAttachments.get(sessionId);
      const admitted = () => attachment && activeAttachments.get(sessionId) === attachment && attachment.admitting
        && !attachment.disconnected && attachment.leaseId === leaseId && Boolean(leaseId) && isCustodyValid()
        && Boolean(projectionClientId) && attachment.clientId === projectionClientId
        && (attachment.expiresAtMs === null || attachment.expiresAtMs > Date.now());
      if (!admitted()) throw new Error('Venue attachment is not admitting customization requests');
      const read = method === 'resourceList' ? resourceList : method === 'resourceRead' ? resourceRead : null;
      if (typeof read !== 'function') throw new Error(`Unsupported customization resource operation "${method}"`);
      const { namespacedUri, uri: _uri, ...options } = params;
      const uri = resolveVenueResourceUri(venueId, customizations, namespacedUri);
      const pending = Promise.resolve().then(() => {
        attachment.projectionAbort.signal.throwIfAborted();
        return read({ ...options, uri }, { signal: attachment.projectionAbort.signal });
      });
      attachment.inFlightExecutions.add(pending);
      try {
        const result = await pending;
        if (!admitted()) throw new Error('Venue detached while accessing the customization resource');
        return result;
      } finally {
        attachment.inFlightExecutions.delete(pending);
      }
    },
    reconcileAttachment,
    detach,
    drainInFlight,
    resumeAdmission,
    verifyQuiescent({ allowTerminatedShellBoundary = false } = {}) {
      const noActiveWork = !inFlightAttachments && !activeAttachments.size && !desiredAttachments.size && !inFlightToolCalls.size && !detachingLeases.size;
      if (!noActiveWork) return false;
      // During disposal of an enforced kernel cgroup v2 boundary, cleanupManagedVenue runs
      // cgroup.kill + verifyStopped() before inspecting/removing the worktree; for live reuse
      // or non-cgroup boundaries, shell activity stays unverified and fails closed.
      if (allowTerminatedShellBoundary && boundary?.containmentKind === 'cgroup') return true;
      return shellActivity.verifyQuiescent();
    },
    async status() {
      const connectivity = {};
      for (const [sid, d] of desiredAttachments.entries()) {
        connectivity[sid] = {
          health: d.health,
          reconnectCount: d.reconnectCount,
          lastConnectedAt: d.lastConnectedAt,
          lastError: d.lastError,
        };
      }
      return {
        ok: true,
        venueId,
        prefix,
        workspace,
        repo,
        branch,
        credentialBoundary: toolPolicy.credentialBoundary,
        boundaryId: boundary.boundaryId,
        livePids: boundary.getLivePids(),
        tools: projectedTools.map(t => t.name),
        venueModelRequests,
        attachedSessions: [...activeAttachments.keys()],
        connectivity,
      };
    },
    async dispose({ drainTimeoutMs = 3000, requireWriterStop = false } = {}) {
      // Close all admissions synchronously BEFORE the first await so no concurrent tool call or
      // attach() can enter while the SDK and process boundary are shutting down!
      runtimeDisposing = true;
      for (const att of activeAttachments.values()) {
        att.admitting = false;
      }
      const requestedMs = Number(drainTimeoutMs);
      const drainMs = Number.isFinite(requestedMs) && requestedMs >= 0 ? requestedMs : 3000;
      if (!boundary.closed && isCustodyValid()) {
        // The global registry also holds executions whose attachments are already detaching.
        const pending = [...inFlightToolCalls.values()].map(call => call.promise);
        const result = await drainVenueExecutions(pending, drainMs);
        if (result.timedOut) log({ event: 'venue-tool-drain-timeout', venueId, drainTimeoutMs: drainMs });
      }
      workspaceFiles.close();
      if (custodyWatchdog) {
        clearInterval(custodyWatchdog);
        custodyWatchdog = null;
      }
      const errors = [];
      try {
        await boundary.terminateAll();
        if (boundary.verifyStopped().stopped !== true) throw new Error('Venue boundary has not been verified stopped');
      } catch (err) { errors.push(`processBoundary shutdown: ${err?.message || err}`); }
      try { await venueSdk.stop(); } catch (err) {
        log({ event: 'venue-sdk-close-error', venueId, error: err?.message || String(err) });
        if (requireWriterStop) errors.push(`Venue SDK shutdown: ${err?.message || err}`);
      }
      try {
        let timer = null;
        await Promise.race([
          detach({ force: true }),
          new Promise((_, rejectTimeout) => {
            timer = setTimeout(() => rejectTimeout(new Error(`detach drain timed out after ${drainMs}ms`)), Math.max(100, drainMs));
            timer.unref();
          }),
        ]).finally(() => { if (timer) clearTimeout(timer); });
      } catch (err) {
        log({ event: 'venue-detach-close-error', venueId, error: err?.message || String(err) });
        if (requireWriterStop) errors.push(`Venue detach: ${err?.message || err}`);
      }
      try { await new Promise(r => dummyServer.close(() => r())); } catch {}
      if (errors.length === 0) {
        if (boundary?.containmentKind === 'cgroup') shellActivity.clear?.();
        try { venueState.remove(); }
        catch (err) { errors.push(`Venue state cleanup: ${err?.message || err}`); }
      }
      if (errors.length > 0) {
        throw new Error(`Venue "${venueId}" shutdown failed (custody must remain held): ${errors.join('; ')}`);
      }
    },
  };
}
