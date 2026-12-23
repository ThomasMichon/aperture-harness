import { assertValidName } from '../gateway/protocol.mjs';
import { createGatewayStateClient } from '../gateway/state-client.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { authorizeTarget } from '../vault/client.mjs';
import {
  buildRampUpBriefing, collateSessionDigest, collectQuotaSnapshot,
  prepareActivityLog, readBoundedSessionEvents,
} from './engine.mjs';
import {
  CHRONICLE_PROTOCOL, CHRONICLE_SERVICE, ChronicleError, DEFAULT_DRAIN_GRACE_MS,
  DEFAULT_MAX_DIGEST_BYTES, DEFAULT_MAX_EVENTS_PER_SESSION, DEFAULT_MAX_RAMPUP_BYTES,
  DEFAULT_MAX_SESSIONS_PER_LOG, MAX_CHRONICLE_MESSAGE_BYTES, MAX_CHRONICLE_REPLY_BYTES,
} from './protocol.mjs';

function asList(res, key) {
  if (Array.isArray(res)) return res;
  if (res && Array.isArray(res[key])) return res[key];
  return [];
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function extractPrincipalName(raw) {
  if (typeof raw === 'string') return raw.length > 0 ? raw : null;
  if (raw && typeof raw === 'object') {
    const p = raw.principal ?? raw.sub;
    return typeof p === 'string' && p.length > 0 ? p : null;
  }
  return null;
}

function isAdminPrincipal(actor, policy = {}) {
  const adminRoles = Array.isArray(policy.adminRoles) && policy.adminRoles.length
    ? policy.adminRoles
    : ['admin', 'gateway-admin'];
  const roles = Array.isArray(actor?.roles) ? actor.roles : [];
  if (roles.some(r => adminRoles.includes(r))) return true;
  const adminPrincipals = Array.isArray(policy.adminPrincipals) ? policy.adminPrincipals : [];
  return Boolean(actor?.principal && adminPrincipals.includes(actor.principal));
}

/**
 * Stateless, replaceable containerized Aperture Chronicle satellite.
 * - Registers on Aperture Gateway as `(service: "chronicle", role: "provider", generation)`.
 * - Collates session digests, takeover ramp-up briefings, time-windowed activity logs,
 *   and honest usage/quota snapshots strictly from Gateway central state, optional `:ro`
 *   session-log mounts, and explicitly configured quota providers (zero durable local state).
 */
export function createChronicleSatellite({
  machineId,
  generation = 1,
  containerId = null,
  connector,
  stateClient = null,
  hubMachineId = null,
  sessionRoots = [],
  quota = {},
  limits = {},
  vault = null,
  policy = {},
  drainGraceMs = DEFAULT_DRAIN_GRACE_MS,
  fetchImpl = globalThis.fetch,
  nowIso = () => new Date().toISOString(),
  onError = null,
} = {}) {
  assertValidName(machineId, 'machineId');
  if (!connector || typeof connector.registerProvider !== 'function') {
    throw new ChronicleError('invalid-config', 'createChronicleSatellite requires a Gateway connector');
  }

  const ownsStateClient = !stateClient;
  const gwState = stateClient || createGatewayStateClient({ connector, machineId: hubMachineId });
  const redactSecrets = policy.redactSecrets !== false;
  const quotaProviders = Array.isArray(quota.providers) ? quota.providers : [];
  const maxDigestBytes = limits.maxDigestBytes || DEFAULT_MAX_DIGEST_BYTES;
  const maxRampUpBytes = limits.maxRampUpBytes || DEFAULT_MAX_RAMPUP_BYTES;
  const maxEventsPerSession = limits.maxEventsPerSession || DEFAULT_MAX_EVENTS_PER_SESSION;
  const maxSessionsPerLog = limits.maxSessionsPerLog || DEFAULT_MAX_SESSIONS_PER_LOG;

  const activeStreams = new Set();
  const inFlight = new Set();
  let registration = null;
  let draining = false;
  let closed = false;

  function authorizeCaller(actor, { requiresGatewayState = true } = {}) {
    if (!actor || typeof actor.principal !== 'string' || !actor.principal) {
      throw new ChronicleError('unauthorized', 'Authenticated Gateway principal is required for Chronicle operations');
    }
    if (requiresGatewayState && actor.consumerStateAllowed === false) {
      throw new ChronicleError('forbidden', `Principal "${actor.principal}" is excluded by Gateway state read policy`);
    }
    if (isAdminPrincipal(actor, policy)) return { admin: true };
    if (Array.isArray(policy.allowedPrincipals) && policy.allowedPrincipals.length > 0) {
      if (!policy.allowedPrincipals.includes(actor.principal)) {
        throw new ChronicleError('forbidden', `Principal "${actor.principal}" is not in Chronicle allowedPrincipals`);
      }
      return { admin: false };
    }
    if (policy.allowNonAdminReads === true) return { admin: false };
    throw new ChronicleError('forbidden', 'Chronicle fleet state operations require an admin or explicitly allowed principal');
  }

  function canReadSessionLogs(actor) {
    if (isAdminPrincipal(actor, policy)) return true;
    if (Array.isArray(policy.sessionLogAllowedPrincipals) && policy.sessionLogAllowedPrincipals.length > 0) {
      return Boolean(actor?.principal && policy.sessionLogAllowedPrincipals.includes(actor.principal));
    }
    return policy.allowNonAdminSessionLogs === true;
  }

  function isCurrentlyRegistered() {
    return Boolean(!draining && !closed && connector.connected && registration?.registrationId);
  }

  const maxConcurrentOps = Number.isInteger(policy.maxConcurrentOps) && policy.maxConcurrentOps > 0
    ? policy.maxConcurrentOps
    : 16;

  async function listAllPaginated(listFn, key, idField = null, pageSize = 200, maxItems = 10_000) {
    const readOnce = async () => {
      const startRev = (await gwState.summary().catch(() => null))?.revision ?? null;
      const all = [];
      const seenIds = idField ? new Set() : null;
      let offset = 0;
      let currentLimit = pageSize;
      let pages = 0;
      let truncated = false;
      while (all.length < maxItems) {
        const remaining = maxItems - all.length;
        const reqLimit = Math.min(currentLimit, remaining);
        let res;
        try {
          res = await listFn({ limit: reqLimit, offset });
        } catch (err) {
          if (err?.code === 'reply-too-large' && currentLimit > 1) {
            currentLimit = Math.max(1, Math.floor(currentLimit / 2));
            continue;
          }
          throw err;
        }
        pages += 1;
        const items = asList(res, key);
        for (const item of items) {
          if (seenIds && item?.[idField]) {
            if (seenIds.has(item[idField])) continue;
            seenIds.add(item[idField]);
          }
          all.push(item);
        }
        offset += items.length;
        if (items.length < reqLimit) break;
        if (all.length >= maxItems) {
          try {
            const probe = await listFn({ limit: 1, offset });
            truncated = asList(probe, key).length > 0;
          } catch {
            truncated = true;
          }
        }
      }
      const endRev = pages > 1 ? ((await gwState.summary().catch(() => null))?.revision ?? null) : startRev;
      const shifted = pages > 1 && startRev !== null && endRev !== null && startRev !== endRev;
      return { items: all, truncated, shifted };
    };
    const first = await readOnce();
    if (!first.shifted) return { items: first.items, truncated: first.truncated };
    const retry = await readOnce();
    return { items: retry.items, truncated: retry.truncated || retry.shifted };
  }

  async function fetchGatewaySnapshot({ optional = false, sessionsOnly = false, logOnly = false, singleSessionId = null } = {}) {
    try {
      if (sessionsOnly) {
        const sessionsP = await listAllPaginated(f => gwState.listSessions(f), 'sessions', 'sessionId');
        return {
          machines: [],
          sessions: sessionsP.items,
          tasks: [],
          handoffs: [],
          assets: [],
          incomplete: sessionsP.truncated,
          incompleteCollections: sessionsP.truncated ? ['sessions'] : [],
        };
      }
      if (logOnly) {
        const [machinesP, sessionsP, tasksP] = await Promise.all([
          listAllPaginated(f => gwState.listMachines(f), 'machines', 'machineId'),
          listAllPaginated(f => gwState.listSessions(f), 'sessions', 'sessionId'),
          listAllPaginated(f => gwState.listTasks(f), 'tasks', 'taskId'),
        ]);
        const incompleteCollections = [];
        if (machinesP.truncated) incompleteCollections.push('machines');
        if (sessionsP.truncated) incompleteCollections.push('sessions');
        if (tasksP.truncated) incompleteCollections.push('tasks');
        return {
          machines: machinesP.items,
          sessions: sessionsP.items,
          tasks: tasksP.items,
          handoffs: [],
          assets: [],
          incomplete: incompleteCollections.length > 0,
          incompleteCollections,
        };
      }
      if (singleSessionId) {
        const [sessionRec, tasksP, handoffsP, assetsP] = await Promise.all([
          gwState.getSession(singleSessionId),
          listAllPaginated(f => gwState.listTasks(f), 'tasks', 'taskId'),
          listAllPaginated(f => gwState.listHandoffs(f), 'handoffs', 'handoffId'),
          listAllPaginated(f => gwState.listAssets(f), 'assets', 'assetId'),
        ]);
        const incompleteCollections = [];
        if (tasksP.truncated) incompleteCollections.push('tasks');
        if (handoffsP.truncated) incompleteCollections.push('handoffs');
        if (assetsP.truncated) incompleteCollections.push('assets');
        return {
          machines: [],
          sessions: sessionRec ? [sessionRec] : [],
          tasks: tasksP.items,
          handoffs: handoffsP.items,
          assets: assetsP.items,
          incomplete: incompleteCollections.length > 0,
          incompleteCollections,
        };
      }
      const [machinesP, sessionsP, tasksP, handoffsP, assetsP] = await Promise.all([
        listAllPaginated(f => gwState.listMachines(f), 'machines', 'machineId'),
        listAllPaginated(f => gwState.listSessions(f), 'sessions', 'sessionId'),
        listAllPaginated(f => gwState.listTasks(f), 'tasks', 'taskId'),
        listAllPaginated(f => gwState.listHandoffs(f), 'handoffs', 'handoffId'),
        listAllPaginated(f => gwState.listAssets(f), 'assets', 'assetId'),
      ]);
      const incompleteCollections = [];
      if (machinesP.truncated) incompleteCollections.push('machines');
      if (sessionsP.truncated) incompleteCollections.push('sessions');
      if (tasksP.truncated) incompleteCollections.push('tasks');
      if (handoffsP.truncated) incompleteCollections.push('handoffs');
      if (assetsP.truncated) incompleteCollections.push('assets');
      return {
        machines: machinesP.items,
        sessions: sessionsP.items,
        tasks: tasksP.items,
        handoffs: handoffsP.items,
        assets: assetsP.items,
        incomplete: incompleteCollections.length > 0,
        incompleteCollections,
      };
    } catch (err) {
      const msg = err?.message || String(err);
      if (optional) {
        return { machines: [], sessions: [], tasks: [], handoffs: [], assets: [], gatewayUnavailable: msg };
      }
      throw new ChronicleError('gateway-unavailable', `Failed to read Gateway central state: ${msg}`);
    }
  }

  async function getQuotaAuthHeader(prov, { timeoutMs = 10_000 } = {}) {
    if (!prov.vaultBindingId) return null;
    const res = await authorizeTarget({
      bindingId: prov.vaultBindingId,
      targetUrl: prov.endpoint,
    }, {
      pipePath: vault?.pipePath || null,
      runtimeDir: vault?.runtimeDir || null,
      scopeKey: vault?.scopeKey || 'default',
      timeoutMs: Math.max(100, Math.min(timeoutMs, 15_000)),
    });
    const headerValue = res?.authorization || res?.headerValue || null;
    if (!res?.ok || !headerValue) {
      throw new ChronicleError('vault-refused', `Vault refused quota auth (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
    }
    return { headerName: res.headerName || 'Authorization', headerValue };
  }

  function clampPositiveInt(raw, maxAllowed) {
    if (raw === undefined || raw === null) return maxAllowed;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 1) {
      throw new ChronicleError('invalid-input', `Expected positive integer (got ${String(raw)})`);
    }
    return Math.min(n, maxAllowed);
  }

  async function dispatchOp(op, params, actor) {
    if (!isPlainObject(params)) {
      throw new ChronicleError('invalid-input', 'params must be a JSON object');
    }
    authorizeCaller(actor, { requiresGatewayState: op !== 'status' && op !== 'quota' });
    const allowedLogs = canReadSessionLogs(actor);
    const allowedGatewayState = actor?.consumerStateAllowed !== false;

    switch (op) {
      case 'status':
        return {
          protocol: CHRONICLE_PROTOCOL,
          service: CHRONICLE_SERVICE,
          machineId,
          generation,
          containerId,
          draining,
          registered: isCurrentlyRegistered(),
          registrationId: isCurrentlyRegistered() ? registration.registrationId : null,
          stateless: true,
          redactSecrets,
          sessionRoots: allowedLogs
            ? sessionRoots.map(r => ({ id: r.id, containerPath: r.containerPath, readOnly: true }))
            : [],
          quotaProviders: quotaProviders.map(p => ({ id: p.id, kind: p.kind, unit: p.unit })),
        };
      case 'digest': {
        if (!params.sessionId) throw new ChronicleError('invalid-input', 'digest requires params.sessionId');
        const state = await fetchGatewaySnapshot({ singleSessionId: params.sessionId });
        const local = allowedLogs
          ? readBoundedSessionEvents(params.sessionId, sessionRoots, {
            maxEvents: clampPositiveInt(params.maxEvents, maxEventsPerSession),
            redactSecrets,
          })
          : { events: [], sourceFile: null, truncated: false };
        return collateSessionDigest({
          sessionId: params.sessionId,
          state,
          localEvents: local.events,
          sourceFile: local.sourceFile,
          eventsTruncated: local.truncated,
          maxBytes: clampPositiveInt(params.maxBytes, maxDigestBytes),
          redactSecrets,
          nowIso,
        });
      }
      case 'ramp-up': {
        const state = await fetchGatewaySnapshot();
        const targetSession = params.sessionId
          ? state.sessions.find(s => s.sessionId === params.sessionId) || null
          : null;
        // When machineId is requested alongside sessionId, verify the Gateway session belongs to that machine before reading local events.
        const sessionOwnedByMachine = !params.machineId
          || (targetSession !== null && targetSession.machineId === params.machineId);
        const local = (params.sessionId && allowedLogs && sessionOwnedByMachine)
          ? readBoundedSessionEvents(params.sessionId, sessionRoots, {
            maxEvents: clampPositiveInt(params.maxEvents, maxEventsPerSession),
            redactSecrets,
          })
          : { events: [] };
        return buildRampUpBriefing({
          sessionId: params.sessionId || null,
          machineId: params.machineId || null,
          state,
          localEvents: local.events,
          maxBytes: clampPositiveInt(params.maxBytes, maxRampUpBytes),
          redactSecrets,
          nowIso,
        });
      }
      case 'log': {
        const state = await fetchGatewaySnapshot({ logOnly: true });
        return prepareActivityLog({
          state,
          sinceIso: params.sinceIso || null,
          machineId: params.machineId || null,
          limit: clampPositiveInt(params.limit, maxSessionsPerLog),
          redactSecrets,
          nowIso,
        });
      }
      case 'quota': {
        const state = allowedGatewayState
          ? await fetchGatewaySnapshot({ optional: true, sessionsOnly: true })
          : { machines: [], sessions: [], tasks: [], handoffs: [], assets: [] };
        const filteredProviders = params.providerId
          ? quotaProviders.filter(p => p.id === params.providerId)
          : quotaProviders;
        return collectQuotaSnapshot({
          providers: filteredProviders,
          state,
          getAuthHeader: getQuotaAuthHeader,
          fetchImpl,
          nowIso,
        });
      }
      default:
        throw new ChronicleError('unknown-op', `Unknown Chronicle RPC op "${String(op)}"`);
    }
  }

  function handleStream(stream, ctx = {}) {
    if (draining || closed) {
      stream.end(0, 'satellite-draining');
      return;
    }
    const actor = {
      principal: extractPrincipalName(ctx.consumerPrincipal) || extractPrincipalName(ctx),
      roles: Array.isArray(ctx.consumerPrincipal?.roles)
        ? ctx.consumerPrincipal.roles
        : (Array.isArray(ctx.consumerRoles) ? ctx.consumerRoles : (Array.isArray(ctx.roles) ? ctx.roles : [])),
      sourceMachineId: ctx.consumerMachineId || ctx.sourceMachineId || null,
      consumerStateAllowed: ctx.consumerStateAllowed !== false,
    };
    activeStreams.add(stream);

    const sendReply = payload => {
      const encoded = Buffer.from(`${JSON.stringify(payload)}\n`, 'utf8');
      if (encoded.length > MAX_CHRONICLE_REPLY_BYTES) {
        const errFrame = Buffer.from(`${JSON.stringify({
          id: payload.id ?? null,
          ok: false,
          code: 'reply-too-large',
          message: `Chronicle reply exceeded ${MAX_CHRONICLE_REPLY_BYTES} bytes`,
        })}\n`, 'utf8');
        try { stream.write(errFrame); } catch {}
        return;
      }
      try { stream.write(encoded); } catch {}
    };

    const parser = createNdjsonLineParser({
      maxLineBytes: MAX_CHRONICLE_MESSAGE_BYTES,
      onOversized() {
        sendReply({ id: null, ok: false, code: 'message-too-large', message: `Chronicle request exceeds ${MAX_CHRONICLE_MESSAGE_BYTES} bytes` });
        stream.end(0, 'message-too-large');
      },
      onLine(lineBuf) {
        const text = lineBuf.toString('utf8').trim();
        if (!text) return;
        let req;
        try { req = JSON.parse(text); }
        catch {
          sendReply({ id: null, ok: false, code: 'invalid-json', message: 'Invalid JSON request' });
          return;
        }
        const id = req?.id ?? null;
        if (draining || closed) {
          sendReply({ id, ok: false, code: 'draining', message: 'Chronicle satellite is draining' });
          return;
        }
        if (inFlight.size >= maxConcurrentOps) {
          sendReply({ id, ok: false, code: 'busy', message: 'Chronicle satellite is busy; retry later', detail: { retryable: true } });
          return;
        }
        const task = (async () => {
          try {
            const result = await dispatchOp(req.op, req.params || {}, actor);
            sendReply({ id, ok: true, result });
          } catch (err) {
            if (err?.name !== 'ChronicleError') onError?.(err, { op: req?.op });
            sendReply({
              id,
              ok: false,
              code: err?.code || 'chronicle-error',
              message: err?.message || String(err),
              ...(err?.detail !== undefined ? { detail: err.detail } : {}),
            });
          }
        })();
        inFlight.add(task);
        task.finally(() => inFlight.delete(task));
      },
    });

    stream.onData(chunk => parser.push(chunk));
    stream.onClose(() => {
      parser.halt();
      activeStreams.delete(stream);
    });
  }

  async function start() {
    if (closed) throw new ChronicleError('closed', 'Chronicle satellite is already closed');
    // Verify Gateway state read access BEFORE registering when connected (unless explicitly quota-only)
    // so Gantry never retires a healthy generation for a replacement lacking state read permission.
    const quotaOnly = policy.quotaOnly === true;
    const verifyGatewayReadable = async () => {
      try {
        await gwState.summary();
      } catch (err) {
        throw new ChronicleError('gateway-unavailable', `Chronicle cannot read Gateway state before registration: ${err?.message || String(err)}`);
      }
    };
    if (connector.connected && !quotaOnly) {
      await verifyGatewayReadable();
    }
    registration = await connector.registerProvider({
      service: CHRONICLE_SERVICE,
      role: 'provider',
      generation,
      metadata: {
        protocol: CHRONICLE_PROTOCOL,
        containerId,
        quotaProviders: quotaProviders.map(p => p.id),
        quotaOnly,
        stateless: true,
      },
      beforeRegister: !quotaOnly ? verifyGatewayReadable : null,
      onStream: handleStream,
    });
    return {
      machineId,
      generation,
      registered: isCurrentlyRegistered(),
      registrationId: isCurrentlyRegistered() ? registration.registrationId : null,
    };
  }

  async function drain({ graceMs = drainGraceMs } = {}) {
    if (closed) return;
    draining = true;
    // Deregister BEFORE waiting for in-flight work so Gateway stops routing new streams immediately.
    if (registration) {
      const reg = registration;
      registration = null;
      try { await reg.deregister?.(); } catch (err) { onError?.(err, { phase: 'drain.deregister' }); }
    }
    const deadline = Date.now() + Math.max(0, graceMs);
    while (inFlight.size > 0 && Date.now() < deadline) {
      await Promise.race([
        Promise.allSettled([...inFlight]),
        new Promise(r => setTimeout(r, 50)),
      ]);
    }
    for (const s of [...activeStreams]) {
      try { s.end(0, 'satellite-closed'); } catch {}
    }
    activeStreams.clear();
    if (ownsStateClient) {
      try { gwState.close(); } catch {}
    }
    closed = true;
  }

  return {
    start,
    drain,
    get generation() { return generation; },
    get draining() { return draining; },
    get registered() { return isCurrentlyRegistered(); },
    get registrationId() { return isCurrentlyRegistered() ? registration.registrationId : null; },
  };
}
