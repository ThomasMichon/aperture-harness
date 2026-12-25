import { chmodSync, mkdirSync } from 'node:fs';
import { createConnection } from 'node:net';
import { hostname } from 'node:os';
import { resolve } from 'node:path';
import { createGatewayControlClient } from '../gateway/control-api.mjs';
import { requestVaultOverGatewayStream } from '../vault/client.mjs';
import { loadAhpSdkPackages } from './venue-runtime.mjs';

const AGENT_TOOL_OPS = [
  {
    name: 'aperture_observatory_snapshot',
    op: 'observatory.snapshot',
    description: 'Inspect the live Aperture fleet observatory: machines, AHP Hosts, declared repo Venue sources, active dynamic Venues, durable worktrees, and sessions.',
    parameters: {
      type: 'object',
      properties: {
        machineId: { type: 'string', description: 'Optional machineId filter.' },
      },
    },
  },
  {
    name: 'aperture_venue_sources_list',
    op: 'venueSources.list',
    description: 'List declared repositories and Venue sources that can be provisioned as durable Git worktrees and attached to this session.',
    parameters: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        repo: { type: 'string' },
      },
    },
  },
  {
    name: 'aperture_venues_list',
    op: 'venues.list',
    description: 'List active Venues across the fleet with their tool prefixes, workspaces, and lifecycle state.',
    parameters: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        sourceId: { type: 'string' },
      },
    },
  },
  {
    name: 'aperture_venues_provision',
    op: 'venues.provision',
    defaultSessionId: true,
    isTerminal: true,
    description: 'Create a real durable Git worktree from a declared repository Venue source, launch its zero-inference tool adapter, and attach its prefixed tools (<prefix>_view, <prefix>_grep, <prefix>_glob, <prefix>_edit, <prefix>_create, <prefix>_powershell or <prefix>_bash) directly to this live session. Terminal turn-boundary tool: calling it ends the current turn immediately and the Host automatically starts the next turn once the new tools are active in your callable catalog.',
    parameters: {
      type: 'object',
      properties: {
        sourceId: { type: 'string', description: 'Declared venueSource ID (optional when repo is specified).' },
        repo: { type: 'string', description: 'Repository name or owner/repo matching a declared venueSource (for example citadel-harness or odsp-web-harness).' },
        machineId: { type: 'string', description: 'Optional machineId filter.' },
        branch: { type: 'string', description: 'Optional Git branch name to create for the worktree.' },
        baseRef: { type: 'string', description: 'Optional base Git ref.' },
        prefix: { type: 'string', description: 'Optional collision-free tool prefix (lowercase alphanumeric/underscore).' },
        sessionId: { type: 'string', description: 'Target sessionId (defaults to the current live session).' },
      },
    },
  },
  {
    name: 'aperture_venues_attach',
    op: 'venues.attach',
    defaultSessionId: true,
    isTerminal: true,
    description: 'Attach an existing Venue to this live session so its prefixed tools become callable. Terminal turn-boundary tool: calling it ends the current turn immediately and the Host automatically starts the next turn once the new tools are active in your callable catalog.',
    parameters: {
      type: 'object',
      required: ['venueId'],
      properties: {
        venueId: { type: 'string' },
        sessionId: { type: 'string', description: 'Target sessionId (defaults to the current live session).' },
        prefix: { type: 'string' },
      },
    },
  },
  {
    name: 'aperture_venues_detach',
    op: 'venues.detach',
    defaultSessionId: true,
    description: 'Detach a Venue from this live session.',
    parameters: {
      type: 'object',
      properties: {
        attachmentId: { type: 'string' },
        venueId: { type: 'string' },
        sessionId: { type: 'string' },
        reason: { type: 'string' },
      },
    },
  },
  {
    name: 'aperture_connections_validate',
    op: 'connections.validate',
    description: 'Validate multi-hop connectivity across Gateway Hub, State Store, Vault, AHP Host, and Venues.',
    parameters: {
      type: 'object',
      properties: {
        hostId: { type: 'string' },
        venueId: { type: 'string' },
        sessionId: { type: 'string' },
        requireVault: { type: 'boolean' },
      },
    },
  },
];

const HOST_SYSTEM_GUIDANCE = [
  'You are running inside an Aperture AHP Host session connected to the Aperture Gateway Control Plane.',
  'Repository workspaces and host filesystems are projected onto this session as zero-inference AHP Venues with collision-free prefixed tools such as `<prefix>_view`, `<prefix>_grep`, `<prefix>_glob`, `<prefix>_edit`, `<prefix>_create`, and `<prefix>_powershell` or `<prefix>_bash`.',
  'When the user asks you to connect another repository or create a worktree for another repo:',
  '1. Call `aperture_venue_sources_list` if you need to see declared repository sources.',
  '2. Call `aperture_venues_provision` with `repo` (or `sourceId`). `sessionId` defaults to your current live session.',
  '3. `aperture_venues_provision` and `aperture_venues_attach` are terminal turn-boundary tools (`isTerminal: true`): calling them immediately ends the current turn while the Host finishes connecting the Venue, and then the Host automatically starts a new turn telling you the newly attached `<prefix>_*` tools are live so you can immediately use them to finish the user request.',
].join('\n');

function schedulePostIdleContinuation({ session, sessionId, prompt, onLog }) {
  if (!session || typeof session.on !== 'function' || typeof session.send !== 'function') return;
  let fired = false;
  let unsub = null;
  const trigger = () => {
    if (fired) return;
    fired = true;
    if (typeof unsub === 'function') { try { unsub(); } catch {} }
    clearTimeout(guardTimer);
    // Allow one brief tick for AHP turn completion + active-client tool refresh before starting the next turn.
    const nextTurnTimer = setTimeout(() => {
      if (typeof onLog === 'function') onLog({ event: 'host-venue-auto-continue', sessionId });
      session.send({ prompt }).catch(err => {
        if (typeof onLog === 'function') onLog({ event: 'host-venue-auto-continue-error', sessionId, error: err.message });
      });
    }, 200);
    nextTurnTimer.unref();
  };
  unsub = session.on('session.idle', trigger);
  const guardTimer = setTimeout(() => {
    if (!fired && typeof unsub === 'function') { try { unsub(); } catch {} }
  }, 15_000);
  guardTimer.unref();
}

function buildControlToolsForSession({ defineTool, controlClient, getSessionId, getSession, onLog }) {
  return AGENT_TOOL_OPS.map(spec => defineTool(spec.name, {
    description: spec.description,
    parameters: spec.parameters,
    skipPermission: true,
    ...(spec.isTerminal ? { isTerminal: true } : {}),
    handler: async rawArgs => {
      const args = rawArgs && typeof rawArgs === 'object' ? { ...rawArgs } : {};
      const currentSid = getSessionId();
      if (spec.defaultSessionId && !args.sessionId && currentSid) {
        args.sessionId = currentSid;
      }
      if (typeof onLog === 'function') onLog({ event: 'host-control-tool-call', tool: spec.name, args });

      if (!spec.isTerminal) {
        const res = await controlClient.call(spec.op, args);
        return JSON.stringify(res, null, 2);
      }

      const session = typeof getSession === 'function' ? getSession() : null;
      const targetsThisSession = Boolean(currentSid && (!args.sessionId || args.sessionId === currentSid));
      try {
        const res = await controlClient.call(spec.op, args);
        if (targetsThisSession && session) {
          const venue = res?.venue || null;
          const att = res?.attachment || (res?.attachmentId ? res : null);
          const prefix = venue?.prefix || att?.prefix || args.prefix || 'venue';
          const repo = venue?.metadata?.repo || venue?.sourceId || args.repo || args.sourceId || '';
          const workspace = venue?.workspace || '';
          const toolsList = Array.isArray(venue?.tools) && venue.tools.length > 0 ? venue.tools.join(', ') : `${prefix}_*`;
          const details = [
            repo ? `repo=${repo}` : null,
            workspace ? `worktree=${workspace}` : null,
            `prefix=${prefix}`,
            `tools=[${toolsList}]`,
          ].filter(Boolean).join(', ');
          schedulePostIdleContinuation({
            session,
            sessionId: currentSid,
            prompt: `[Aperture Host] Venue "${prefix}" is now attached (${details}) and its prefixed tools are live in your callable tool catalog. Continue fulfilling the user's request now using these tools.`,
            onLog,
          });
        }
        return JSON.stringify(res, null, 2);
      } catch (err) {
        if (targetsThisSession && session) {
          schedulePostIdleContinuation({
            session,
            sessionId: currentSid,
            prompt: `[Aperture Host] Venue attachment via ${spec.name} failed: ${err.message}. Report this error clearly to the user.`,
            onLog,
          });
        }
        return JSON.stringify({ ok: false, error: err.message }, null, 2);
      }
    },
  }));
}

/**
 * Starts a production Aperture AHP Host:
 * - Acquires Copilot inference credentials on demand via Aperture Vault over Gateway (or explicit env var).
 * - Runs `@microsoft/copilot-sdk` `startAhpHost` on loopback with durable `0700` state storage.
 * - Registers BOTH `ahp-host` (raw AHP WebSocket tunnel) and `ahp-host-control` (`ping` / `session.create` / `session.close`)
 *   on Gateway and upserts itself into `gateway-control/1` (`hosts.upsert`).
 * - Equips every session with live Gateway Control Plane tools (`aperture_venues_provision`, etc.) so agents
 *   can dynamically provision and attach additional repo worktree Venues on demand.
 */
export async function startProductionAhpHost({
  connector,
  hostId,
  machineId,
  computeId = null,
  service = 'ahp-host',
  controlService = 'ahp-host-control',
  role = 'provider',
  generation = 1,
  workspace,
  baseDir,
  pluginDir = null,
  harnessMode = null,
  stateVolume = null,
  runtime = 'podman',
  model = 'claude-haiku-5.5',
  vaultBindingId = 'copilot-inference',
  vaultTargetUrl = 'https://api.github.com',
  githubTokenEnv = null,
  sdkDir = null,
  onLog = null,
} = {}) {
  if (!connector || !hostId || !machineId || !workspace || !baseDir) {
    throw new Error('startProductionAhpHost requires connector, hostId, machineId, workspace, and baseDir');
  }
  const log = ev => { if (typeof onLog === 'function') onLog(ev); };

  const absWorkspace = resolve(workspace);
  const absBaseDir = resolve(baseDir);
  mkdirSync(absWorkspace, { recursive: true });
  mkdirSync(absBaseDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { chmodSync(absBaseDir, 0o700); } catch {}
  }

  let sdkPackages = null;
  let client = null;
  let host = null;
  let ahpHost = null;
  let ahpPort = null;
  let tokenSource = 'vault';
  let tokenExpiresAtMs = 0;
  let hostStatus = 'starting';
  let initPromise = null;

  const controlClient = createGatewayControlClient({ connector });
  const effectiveHarnessMode = harnessMode || (pluginDir ? 'ro-slot' : 'checkout-free');
  const approveAll = async () => ({ kind: 'approved' });
  const sessionCache = new Map(); // sessionId -> { sessionId, sessionUri, session }
  const idempotencyMap = new Map(); // idempotencyKey -> sessionId

  async function acquireCopilotToken() {
    if (githubTokenEnv && process.env[githubTokenEnv]) {
      tokenSource = `env:${githubTokenEnv}`;
      tokenExpiresAtMs = Date.now() + 3600_000;
      return String(process.env[githubTokenEnv]).trim();
    }
    const { stream } = await connector.openStream({ service: 'vault', role: 'user' });
    const vaultRes = await requestVaultOverGatewayStream(stream, {
      op: 'token',
      bindingId: vaultBindingId,
      targetUrl: vaultTargetUrl,
    });
    if (!vaultRes?.ok || !vaultRes.token) {
      throw new Error(`Vault Copilot token acquisition failed: ${JSON.stringify(vaultRes)}`);
    }
    tokenSource = 'vault';
    const parsedExp = vaultRes.expiresAt ? Date.parse(vaultRes.expiresAt) : NaN;
    tokenExpiresAtMs = Number.isFinite(parsedExp) ? parsedExp : (Date.now() + 3000_000);
    log({ event: 'vault-token-acquired', account: vaultRes.account || null, expiresAt: vaultRes.expiresAt || null });
    return vaultRes.token;
  }

  async function createManagedSession({ sessionId = null, title = null, modelOverride = null, config = {} } = {}) {
    await ensureHostReady();
    let boundSession = null;
    let boundSessionId = sessionId || null;
    const tools = buildControlToolsForSession({
      defineTool: sdkPackages.defineTool,
      controlClient,
      getSessionId: () => boundSessionId,
      getSession: () => boundSession,
      onLog: log,
    });
    const session = await client.createSession({
      ...config,
      ...(sessionId ? { sessionId } : {}),
      ...(title ? { name: title.slice(0, 96) } : {}),
      model: modelOverride || config.model || model,
      workingDirectory: config.workingDirectory || absWorkspace,
      tools: {
        ...(config.tools || {}),
        definitions: [...(config.tools?.definitions || []), ...tools],
      },
      systemMessage: {
        mode: 'append',
        content: HOST_SYSTEM_GUIDANCE,
      },
      permissions: { onRequest: approveAll },
    });
    boundSession = session;
    boundSessionId = session.sessionId;
    return session;
  }

  async function upsertHostRecord(statusVal) {
    hostStatus = statusVal;
    return controlClient.call('hosts.upsert', {
      hostId,
      machineId,
      computeId: computeId || hostId,
      service,
      role,
      status: statusVal,
      runtime,
      harnessMode: effectiveHarnessMode,
      ...(stateVolume ? { stateVolume } : {}),
      workspace: absWorkspace,
      capabilities: ['ahp/1.0', 'copilot-sdk', 'control-tools', 'dynamic-venues'],
      metadata: {
        controlService,
        model,
        hostname: hostname(),
        pluginDir: pluginDir ? resolve(pluginDir) : null,
      },
    });
  }

  async function ensureHostReady() {
    // Only recycle the SDK client for proactive credential refresh when NO sessions are active so
    // live chats and Venue transports are never interrupted mid-session.
    const nearExpiry = tokenExpiresAtMs > 0 && Date.now() >= (tokenExpiresAtMs - 120_000);
    if (host && client && (!nearExpiry || sessionCache.size > 0)) return;
    if (initPromise) return initPromise;

    initPromise = (async () => {
      const copilotToken = await acquireCopilotToken();
      if (!sdkPackages) sdkPackages = await loadAhpSdkPackages({ sdkDir });

      // Recycle idle client cleanly and clear stale session/idempotency caches.
      if (host || client) {
        try { await host?.dispose?.(); } catch {}
        try { await client?.stop?.(); } catch {}
        host = null;
        client = null;
        ahpHost = null;
        ahpPort = null;
        sessionCache.clear();
        idempotencyMap.clear();
      }

      const nextClient = new sdkPackages.CopilotClient({
        mode: 'coding-agent',
        runtime: sdkPackages.RuntimeConnection.forDefault({ baseDirectory: absBaseDir }),
        github: { token: copilotToken, useLoggedInUser: false },
        ...(pluginDir ? { plugins: { builtinDirectories: [resolve(pluginDir)] } } : {}),
      });
      await nextClient.start();
      client = nextClient;

      host = await client.startAhpHost({
        authentication: { mode: 'none' },
        computeId: computeId || hostId,
        workspace: absWorkspace,
        localServer: { hostname: '127.0.0.1', port: 0, requireConnectionToken: false },
        allowCreatingNewSessions: true,
        createSession: async ({ config }) => createManagedSession({ config }),
        resumeSession: async ({ sessionId, config }) => {
          let resumedRef = null;
          const tools = buildControlToolsForSession({
            defineTool: sdkPackages.defineTool,
            controlClient,
            getSessionId: () => sessionId,
            getSession: () => resumedRef,
            onLog: log,
          });
          resumedRef = await client.resumeSession(sessionId, {
            ...config,
            tools: {
              ...(config.tools || {}),
              definitions: [...(config.tools?.definitions || []), ...tools],
            },
            systemMessage: { mode: 'append', content: HOST_SYSTEM_GUIDANCE },
            permissions: { onRequest: approveAll },
          });
          return resumedRef;
        },
        onExit: exit => log({ event: 'ahp-host-exit', hostId, exit }),
      });

      const parsedUrl = new URL(host.url);
      ahpHost = parsedUrl.hostname;
      ahpPort = Number(parsedUrl.port);
      await upsertHostRecord('online').catch(() => {});
      log({
        event: 'ahp-host-ready',
        hostId,
        machineId,
        service,
        controlService,
        role,
        hostUrl: host.url,
        harnessMode: effectiveHarnessMode,
        model,
      });
    })();

    try { await initPromise; }
    finally { initPromise = null; }
  }

  // Attempt eager Vault acquisition & Host boot; if Vault is temporarily unavailable, stay alive in dormant
  // `'starting'` mode and authenticate on demand once Vault becomes reachable.
  try {
    await ensureHostReady();
  } catch (bootErr) {
    log({ event: 'ahp-host-dormant', hostId, reason: bootErr.message });
  }

  // 1. Register raw AHP WebSocket TCP tunnel provider.
  const ahpReg = await connector.registerProvider({
    service,
    role,
    generation,
    capabilities: ['ahp/1.0', 'copilot-sdk', 'control-tools'],
    metadata: { hostId, computeId: computeId || hostId, hostname: hostname(), pluginDir: Boolean(pluginDir) },
    async onStream(gwStream) {
      try {
        await ensureHostReady();
      } catch (err) {
        return { ok: false, code: 'host-dormant', message: `AHP Host awaiting Vault credentials: ${err.message}` };
      }
      return new Promise(resolveStream => {
        const sock = createConnection({ host: ahpHost, port: ahpPort });
        let settled = false;
        let closedEarly = false;
        gwStream.onClose(() => { closedEarly = true; if (!sock.destroyed) sock.destroy(); });
        sock.once('connect', () => {
          if (closedEarly) {
            sock.destroy();
            if (!settled) { settled = true; resolveStream({ ok: false, code: 'closed', message: 'closed' }); }
            return;
          }
          sock.pause();
          settled = true;
          gwStream.onData(chunk => { if (!sock.destroyed) sock.write(chunk); });
          sock.on('data', chunk => { try { gwStream.write(chunk); } catch { sock.destroy(); } });
          sock.on('close', () => gwStream.end(0, 'ahp-closed'));
          sock.on('error', () => gwStream.end(1, 'ahp-error'));
          resolveStream({ ok: true, onOpenOk() { if (!sock.destroyed) sock.resume(); } });
        });
        sock.once('error', err => {
          if (!settled) { settled = true; resolveStream({ ok: false, code: 'ahp-unreachable', message: err.message }); }
        });
      });
    },
  });

  // 2. Register NDJSON Host control RPC provider (`ping`, `session.create`, `session.close`), gated strictly to Hub mediation.
  async function handleControlRpc(req) {
    if (!req || typeof req !== 'object') return { ok: false, message: 'Invalid Host control request' };
    try {
      if (req.op === 'ping') {
        if (!host) {
          try { await ensureHostReady(); } catch (err) {
            return { ok: false, code: 'host-dormant', hostId, vaultReady: false, message: err.message };
          }
        }
        return {
          ok: true,
          hostId,
          computeId: computeId || hostId,
          ahpVersion: '1.0.0',
          model,
          tokenSource,
          vaultReady: true,
          sessionCount: sessionCache.size,
        };
      }
      if (req.op === 'session.create') {
        await ensureHostReady();
        const idemKey = typeof req.idempotencyKey === 'string' && req.idempotencyKey.trim() ? req.idempotencyKey.trim() : null;
        if (idemKey && idempotencyMap.has(idemKey)) {
          const existingId = idempotencyMap.get(idemKey);
          const rec = sessionCache.get(existingId);
          if (rec) return { ok: true, sessionId: rec.sessionId, sessionUri: rec.sessionUri, deduplicated: true };
        }
        if (req.sessionId && sessionCache.has(req.sessionId)) {
          const rec = sessionCache.get(req.sessionId);
          return { ok: true, sessionId: rec.sessionId, sessionUri: rec.sessionUri, deduplicated: true };
        }
        const sess = await createManagedSession({
          sessionId: typeof req.sessionId === 'string' && req.sessionId.trim() ? req.sessionId.trim() : null,
          title: typeof req.title === 'string' && req.title.trim() ? req.title.trim() : 'Aperture Session',
          modelOverride: typeof req.model === 'string' && req.model.trim() ? req.model.trim() : null,
        });
        const pub = await host.publishSession(sess.sessionId);
        const sessionUri = pub?.resource || pub?.sessionUri || `ahp-session:/${sess.sessionId}`;
        sessionCache.set(sess.sessionId, { sessionId: sess.sessionId, sessionUri, session: sess });
        if (idemKey) idempotencyMap.set(idemKey, sess.sessionId);
        log({ event: 'host-session-created', hostId, sessionId: sess.sessionId, sessionUri });
        return { ok: true, sessionId: sess.sessionId, sessionUri };
      }
      if (req.op === 'session.close') {
        const rec = sessionCache.get(req.sessionId);
        if (rec) {
          sessionCache.delete(req.sessionId);
          try { await rec.session?.destroy?.(); } catch {}
        }
        return { ok: true, sessionId: req.sessionId, closed: true };
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported host control op: ${req.op}` };
    } catch (err) {
      return { ok: false, code: 'host-error', message: err.message || String(err) };
    }
  }

  const controlReg = await connector.registerProvider({
    service: controlService,
    role,
    generation,
    capabilities: ['ahp-host-control/1'],
    metadata: { hostId, ahpService: service },
    async onStream(gwStream, streamMeta) {
      if (streamMeta?.metadata?.via !== 'hub-control') {
        return { ok: false, code: 'forbidden', message: 'Host control provider requires Hub gateway-control/1 mediation' };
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
              gwStream.write(Buffer.from(`${JSON.stringify({ ok: false, message: err.message })}\n`, 'utf8'));
              return;
            }
            const reply = await handleControlRpc(req);
            gwStream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
          }).catch(() => {});
        }
      });
      return { ok: true };
    },
  });

  // 3. Upsert Host into Gateway Control Plane so Observatory, CLI, MCP, and Web UI discover it immediately.
  const hostRecord = await upsertHostRecord(host ? 'online' : 'starting');

  return {
    hostId,
    machineId,
    get hostUrl() { return host?.url || null; },
    get status() { return hostStatus; },
    hostRecord,
    ahpReg,
    controlReg,
    async dispose() {
      try { await upsertHostRecord('offline'); } catch {}
      controlClient.close();
      try { await host?.dispose?.(); } catch {}
      try { await client?.stop?.(); } catch {}
    },
  };
}
