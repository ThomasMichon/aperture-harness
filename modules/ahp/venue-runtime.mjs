import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer as createHttpServer } from 'node:http';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir, hostname, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { openPipeStream } from '../gateway/ssh-bridge.mjs';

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

export async function drainVenueAttachments(attachments, waitIdleMs = 30_000) {
  const pending = [];
  for (const attachment of attachments) {
    attachment.admitting = false;
    for (const execution of attachment.inFlightExecutions) pending.push(execution);
  }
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
  };
}

/**
 * Starts a zero-inference tools-only `@microsoft/copilot-sdk` Venue adapter bound to `workspace`.
 * - Enforces `venueModelRequests === 0` via a counting loopback 503 dummy provider (zero Copilot auth!).
 * - Exposes `<prefix>_{view,grep,glob,edit,create,bash|powershell}` over AHP 1.0 `session/activeClientSet`.
 * - Supports dynamic `attach(...)` and `detach(...)` driven by Gateway Control Plane `venues.provision` / `venues.attach`.
 */
export async function startVenueRuntime({
  venueId,
  prefix,
  workspace,
  repo = null,
  branch = null,
  baseDir = null,
  sdkDir = null,
  connector = null,
  controlClient = null,
  pipePath = null,
  onLog = null,
} = {}) {
  if (!venueId || !prefix || !workspace) {
    throw new Error('startVenueRuntime requires venueId, prefix, and workspace');
  }
  const log = ev => { if (typeof onLog === 'function') onLog(ev); };
  const stateDir = resolve(baseDir || join(tmpdir(), `aperture-venue-state-${venueId}-${process.pid}`));
  mkdirSync(workspace, { recursive: true });
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const shellActivity = createVenueShellActivityFence(workspace);

  // Restore standard developer tool dirs (`git`, `gh`, `node`) onto PATH before spawning the Venue SDK
  // so `*_powershell` / `*_bash` inherit them even when launched under Switchframe's sanitized `suite-cmd` PATH.
  // Note: On Windows, `process.env` is case-insensitive (`PATH` and `Path` alias the same key), so assign without deleting.
  const enrichedPath = buildEnrichedVenuePath({ env: process.env });
  if (enrichedPath) {
    process.env.PATH = enrichedPath;
  }

  const { CopilotClient, RuntimeConnection, AhpClient, WebSocketTransport } = await loadAhpSdkPackages({ sdkDir });

  // Zero-inference proof server: any unexpected model call increments venueModelRequests and fails closed with 503.
  let venueModelRequests = 0;
  const dummyServer = createHttpServer((_req, res) => {
    venueModelRequests += 1;
    res.writeHead(503, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Venue runtime must never make model requests' }));
  });
  await new Promise(resolveListen => dummyServer.listen(0, '127.0.0.1', resolveListen));
  const dummyPort = dummyServer.address().port;

  const approveAll = async () => ({ kind: 'approved' });
  let venueSdk = null;
  let venueSession = null;
  const nativeMap = new Map();
  const projectedTools = [];
  try {
    venueSdk = new CopilotClient({
      mode: 'coding-agent',
      runtime: RuntimeConnection.forDefault({ baseDirectory: stateDir }),
      github: { useLoggedInUser: false },
    });
    await venueSdk.start();

    const listedTools = await venueSdk.rpc.tools.list({});
    const nativeCandidates = process.platform === 'win32'
      ? ['view', 'grep', 'glob', 'edit', 'create', 'powershell', 'read_powershell']
      : ['view', 'grep', 'glob', 'edit', 'create', 'bash', 'read_bash'];

    for (const tool of listedTools.tools || []) {
      if (!nativeCandidates.includes(tool.name)) continue;
      const prefixed = `${prefix}_${tool.name}`;
      nativeMap.set(prefixed, { nativeName: tool.name, tool });
      const repoTag = repo ? ` repo=${repo}` : '';
      const branchTag = branch ? ` branch=${branch}` : '';
      projectedTools.push({
        name: prefixed,
        description: `[Venue ${prefix} on ${hostname()} (${process.platform}),${repoTag}${branchTag} cwd=${workspace}] ${tool.description || ''}`,
        inputSchema: tool.parameters || { type: 'object', properties: {} },
      });
    }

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
    if (venueSdk) { try { await venueSdk.stop(); } catch {} }
    try { await new Promise(r => dummyServer.close(() => r())); } catch {}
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
    venueModelRequests,
  });

  const activeAttachments = new Map(); // sessionId -> attRecord
  const desiredAttachments = new Map(); // sessionId -> { req, leaseId, health, reconnectCount, consecutiveFailures, lastConnectedAt, lastError, retryTimer, renewTimer }
  const sessionAttachGen = new Map(); // sessionId -> monotonic generation counter (cancels stale/concurrent attaches on detach!)
  const inFlightToolCalls = new Map(); // `${sessionId}:${leaseId || ''}:${toolCallId}` -> Promise<result> (NEVER evicted!)
  let inFlightAttachments = 0;
  const completedToolCalls = new Map(); // `${sessionId}:${leaseId || ''}:${toolCallId}` -> result (LRU bounded)
  const MAX_COMPLETED_TOOL_CACHE = 500;
  const RECONNECT_BACKOFF_MS = [1000, 2000, 4000, 8000, 15_000, 30_000];

  function bumpSessionGen(sessionId) {
    const next = (sessionAttachGen.get(sessionId) || 0) + 1;
    sessionAttachGen.set(sessionId, next);
    return next;
  }

  function clearDesiredTimers(desired) {
    if (!desired) return;
    if (desired.retryTimer) { clearTimeout(desired.retryTimer); desired.retryTimer = null; }
    if (desired.renewTimer) { clearTimeout(desired.renewTimer); desired.renewTimer = null; }
  }

  async function reportVenueHealthAndRenew(sessionId, desired) {
    if (!controlClient || !desired || !desiredAttachments.has(sessionId)) return null;
    try {
      const renewed = await controlClient.call('venues.renew', {
        venueId,
        sessionId,
        ...(desired.leaseId ? { leaseId: desired.leaseId } : {}),
        ttlSec: 3600,
        health: desired.health,
        reconnectCount: desired.reconnectCount,
        ...(desired.lastError ? { lastError: desired.lastError } : {}),
      });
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
              log({ event: 'venue-lease-expired', venueId, sessionId, leaseId: liveAtt.leaseId });
              detach({ sessionId, leaseId: liveAtt.leaseId }).catch(() => {});
            }, Math.min(delayMs, 2_147_483_647));
            liveAtt.expiryTimer.unref();
          }
        }
      }
      return renewed;
    } catch (err) {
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
    reportVenueHealthAndRenew(sessionId, desired).catch(() => {});

    const delayMs = RECONNECT_BACKOFF_MS[Math.min(desired.consecutiveFailures - 1, RECONNECT_BACKOFF_MS.length - 1)];
    log({ event: 'venue-reconnect-scheduled', venueId, sessionId, attempt: desired.consecutiveFailures, delayMs, health: desired.health });
    desired.retryTimer = setTimeout(async () => {
      desired.retryTimer = null;
      if (desiredAttachments.get(sessionId) !== desired) return;
      try {
        await attach(desired.req, { isReconnect: true });
      } catch (err) {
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

  async function detach({ sessionId, leaseId = null, force = false } = {}) {
    const keys = sessionId ? [sessionId] : [...new Set([...activeAttachments.keys(), ...desiredAttachments.keys(), ...sessionAttachGen.keys()])];
    for (const sid of keys) {
      const att = activeAttachments.get(sid);
      const desired = desiredAttachments.get(sid);
      if (att && !force && leaseId && att.leaseId && att.leaseId !== leaseId) {
        log({ event: 'venue-detach-ignored-superseded', venueId, sessionId: sid, requestedLeaseId: leaseId, activeLeaseId: att.leaseId });
        continue;
      }
      if (desired && !force && leaseId && desired.leaseId && desired.leaseId !== leaseId) {
        continue;
      }
      // Deliberate detach: remove desired state and cancel any reconnect/renewal timers first.
      if (desired) {
        clearDesiredTimers(desired);
        desiredAttachments.delete(sid);
      }
      // Cancel any concurrent or reconnecting attach attempt for this session immediately.
      bumpSessionGen(sid);
      if (!att) continue;
      att.admitting = false;
      att.explicitlyDetached = true;
      activeAttachments.delete(sid);
      if (att.expiryTimer) clearTimeout(att.expiryTimer);
      try {
        att.ahp.dispatch(att.sessionUri, {
          type: 'session/activeClientSet',
          activeClient: {
            clientId: att.clientId,
            displayName: `Aperture Venue (${prefix} detaching)`,
            tools: [],
          },
        });
      } catch {}
      try { await att.subscription?.close?.(); } catch {}
      try { await att.ahp?.close?.(); } catch {}
      try { await att.transport?.close?.(); } catch {}
      try { await att.closeRelay(); } catch {}
      // Drain all already-admitted workspace tool executions before acknowledging detach!
      if (att.inFlightExecutions.size > 0) {
        await Promise.allSettled([...att.inFlightExecutions]);
      }
      log({ event: 'venue-detached', venueId, sessionId: sid, leaseId: att.leaseId || null });
    }
  }

  async function attach(req, options) {
    inFlightAttachments += 1;
    try {
      return await attachInternal(req, options);
    } finally {
      inFlightAttachments -= 1;
    }
  }

  async function attachInternal(req, { isReconnect = false } = {}) {
    const sessionId = String(req.sessionId || '').trim();
    if (!sessionId) throw new Error('venue.attach requires sessionId');
    const leaseId = typeof req.leaseId === 'string' && req.leaseId.trim() ? req.leaseId.trim() : null;
    const expiresAtMs = typeof req.expiresAt === 'string' && Number.isFinite(Date.parse(req.expiresAt))
      ? Date.parse(req.expiresAt)
      : null;
    if (expiresAtMs !== null && Date.now() >= expiresAtMs) {
      throw new Error(`Refusing attachment with already-expired lease "${leaseId || ''}" (${req.expiresAt})`);
    }

    const hostService = req.hostService || 'ahp-host';
    const hostRole = req.hostRole || 'provider';
    const hostMachineId = req.hostMachineId || null;
    const requestedSessionUri = req.sessionUri || `ahp-session:/${sessionId}`;
    const effectivePrefix = typeof req.prefix === 'string' && req.prefix.trim() ? req.prefix.trim() : prefix;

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
    ) {
      return {
        sessionUri: existing.sessionUri,
        clientId: existing.clientId,
        prefix: existing.prefix,
        tools: existing.tools,
        venueModelRequests,
        deduplicated: true,
      };
    }
    if (existing) {
      // Tear down previous socket/relay before re-attaching while keeping desired state intact on reconnect.
      existing.admitting = false;
      existing.explicitlyDetached = true;
      activeAttachments.delete(sessionId);
      if (existing.expiryTimer) clearTimeout(existing.expiryTimer);
      try { await existing.subscription?.close?.(); } catch {}
      try { await existing.ahp?.close?.(); } catch {}
      try { await existing.transport?.close?.(); } catch {}
      try { await existing.closeRelay(); } catch {}
      if (existing.inFlightExecutions.size > 0) {
        await Promise.allSettled([...existing.inFlightExecutions]);
      }
    }
    const myGen = bumpSessionGen(sessionId);
    const isCurrent = () => sessionAttachGen.get(sessionId) === myGen;
    const clientId = `aperture-venue-${venueId}-${process.pid}`;

    // Build projected tool list for the requested prefix (normally matches venue prefix).
    const activeNativeMap = new Map();
    const activeTools = [];
    for (const [, entry] of nativeMap) {
      const toolName = `${effectivePrefix}_${entry.nativeName}`;
      activeNativeMap.set(toolName, entry);
      const repoTag = repo ? ` repo=${repo}` : '';
      const branchTag = branch ? ` branch=${branch}` : '';
      activeTools.push({
        name: toolName,
        description: `[Venue ${effectivePrefix} on ${hostname()} (${process.platform}),${repoTag}${branchTag} cwd=${workspace}] ${entry.tool.description || ''}`,
        inputSchema: entry.tool.parameters || { type: 'object', properties: {} },
      });
    }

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
        hostService,
        hostRole,
        hostMachineId,
        leaseId,
        expiresAtMs,
        expiryTimer: null,
        disconnected: false,
        explicitlyDetached: false,
        admitting: true,
        inFlightExecutions: new Set(),
      };

      async function handleExecutionRequest(execReq) {
        const callId = execReq.toolCall?.toolCallId;
        if (!callId) return;
        const toolName = execReq.toolCall?.toolName;
        const mapped = activeNativeMap.get(toolName);
        if (!mapped) return;

        const cacheKey = `${sessionId}:${leaseId || ''}:${callId}`;
        if (completedToolCalls.has(cacheKey)) {
          try {
            ahp.dispatch(execReq.chat, {
              type: 'chat/toolCallComplete',
              turnId: execReq.turnId,
              toolCallId: callId,
              result: completedToolCalls.get(cacheKey),
            });
          } catch {}
          return;
        }
        if (inFlightToolCalls.has(cacheKey)) {
          const replayResult = await inFlightToolCalls.get(cacheKey);
          try {
            ahp.dispatch(execReq.chat, {
              type: 'chat/toolCallComplete',
              turnId: execReq.turnId,
              toolCallId: callId,
              result: replayResult,
            });
          } catch {}
          return;
        }

        // Refuse new tool admissions if detaching/superseded or lease expired.
        if (!attRecord.admitting || !isCurrent()) return;
        const currentExpMs = attRecord.expiresAtMs;
        if (currentExpMs !== null && Date.now() >= currentExpMs) {
          ahp.dispatch(execReq.chat, {
            type: 'chat/toolCallComplete',
            turnId: execReq.turnId,
            toolCallId: callId,
            result: {
              success: false,
              pastTenseMessage: `Venue ${effectivePrefix} lease expired`,
              error: { message: `Venue "${venueId}" attachment lease "${leaseId || ''}" expired` },
            },
          });
          detach({ sessionId, leaseId }).catch(() => {});
          return;
        }

        let parsedArgs = {};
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

        const execPromise = (async () => {
          log({ event: 'venue-tool-executing', venueId, toolName, nativeName: mapped.nativeName, venueModelRequests });
          let finalResult;
          try {
            shellActivity.beforeToolCall(mapped.nativeName);
            const execRes = await venueSession.rpc.tools.execute({
              name: mapped.nativeName,
              arguments: parsedArgs,
              toolCallId: callId,
            });
            const text = typeof execRes?.textResultForLlm === 'string'
              ? execRes.textResultForLlm
              : JSON.stringify(execRes);
            const isSuccess = execRes?.resultType !== 'failure' && execRes?.resultType !== 'rejected';
            finalResult = {
              success: isSuccess,
              pastTenseMessage: `Executed ${toolName} on venue ${effectivePrefix} (${hostname()})`,
              content: [{ type: 'text', text }],
            };
            log({ event: 'venue-tool-completed', venueId, toolName, success: isSuccess, venueModelRequests });
          } catch (err) {
            finalResult = {
              success: false,
              pastTenseMessage: `Failed ${toolName} on venue ${effectivePrefix}`,
              error: { message: err.message },
            };
            log({ event: 'venue-tool-error', venueId, toolName, error: err.message });
          }
          recordCompletedToolCall(cacheKey, finalResult);
          return finalResult;
        })();

        inFlightToolCalls.set(cacheKey, execPromise);
        attRecord.inFlightExecutions.add(execPromise);
        let finalResult;
        try {
          finalResult = await execPromise;
        } finally {
          inFlightToolCalls.delete(cacheKey);
          attRecord.inFlightExecutions.delete(execPromise);
        }
        try {
          ahp.dispatch(execReq.chat, {
            type: 'chat/toolCallComplete',
            turnId: execReq.turnId,
            toolCallId: callId,
            result: finalResult,
          });
        } catch {}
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
            attRecord.disconnected = true;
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
      ahp.dispatch(sessionUri, {
        type: 'session/activeClientSet',
        activeClient: {
          clientId,
          displayName: `Aperture Venue (${effectivePrefix}${repo ? ` · ${repo}` : ''} @ ${hostname()})`,
          tools: activeTools,
        },
      });

      const confirmed = await Promise.race([
        confirmedPromise,
        new Promise(r => setTimeout(() => r(false), 8000)),
      ]);
      if (!confirmed || !isCurrent()) {
        throw new Error(!isCurrent() ? 'Attachment revoked before confirmation' : `AHP Host did not confirm session/activeClientSet for venue "${venueId}" within 8s`);
      }

      if (expiresAtMs !== null) {
        const delayMs = Math.max(0, expiresAtMs - Date.now());
        attRecord.expiryTimer = setTimeout(() => {
          log({ event: 'venue-lease-expired', venueId, sessionId, leaseId });
          detach({ sessionId, leaseId }).catch(() => {});
        }, Math.min(delayMs, 2_147_483_647));
        attRecord.expiryTimer.unref();
      }

      activeAttachments.set(sessionId, attRecord);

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
        venueModelRequests,
      };
    } catch (err) {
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
    for (const att of activeAttachments.values()) {
      if (!att.explicitlyDetached && !att.disconnected) att.admitting = true;
    }
  }

  return {
    venueId,
    prefix,
    workspace,
    tools: projectedTools.map(t => t.name),
    attach,
    reconcileAttachment,
    detach,
    drainInFlight,
    resumeAdmission,
    verifyQuiescent() {
      return !inFlightAttachments && !activeAttachments.size && !desiredAttachments.size && !inFlightToolCalls.size
        && shellActivity.verifyQuiescent();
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
        tools: projectedTools.map(t => t.name),
        venueModelRequests,
        attachedSessions: [...activeAttachments.keys()],
        connectivity,
      };
    },
    async dispose() {
      await detach({ force: true });
      try { await venueSdk.stop(); } catch {}
      try { await new Promise(r => dummyServer.close(() => r())); } catch {}
    },
  };
}
