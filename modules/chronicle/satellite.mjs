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

  async function fetchGatewaySnapshot() {
    const [machinesRes, sessionsRes, tasksRes, handoffsRes, assetsRes] = await Promise.all([
      gwState.listMachines().catch(() => []),
      gwState.listSessions().catch(() => []),
      gwState.listTasks().catch(() => []),
      gwState.listHandoffs().catch(() => []),
      gwState.listAssets().catch(() => []),
    ]);
    return {
      machines: asList(machinesRes, 'machines'),
      sessions: asList(sessionsRes, 'sessions'),
      tasks: asList(tasksRes, 'tasks'),
      handoffs: asList(handoffsRes, 'handoffs'),
      assets: asList(assetsRes, 'assets'),
    };
  }

  async function getQuotaAuthHeader(prov) {
    if (!prov.vaultBindingId) return null;
    const res = await authorizeTarget({
      bindingId: prov.vaultBindingId,
      targetUrl: prov.endpoint,
    }, {
      pipePath: vault?.pipePath || null,
      runtimeDir: vault?.runtimeDir || null,
      scopeKey: vault?.scopeKey || 'default',
    });
    if (!res?.ok || !res.headerValue) {
      throw new ChronicleError('vault-refused', `Vault refused quota auth (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
    }
    return { headerName: res.headerName || 'Authorization', headerValue: res.headerValue };
  }

function clampPositiveInt(raw, maxAllowed) {
  if (raw === undefined || raw === null) return maxAllowed;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) {
    throw new ChronicleError('invalid-input', `Expected positive integer (got ${String(raw)})`);
  }
  return Math.min(n, maxAllowed);
}

  async function dispatchOp(op, params) {
    if (!isPlainObject(params)) {
      throw new ChronicleError('invalid-input', 'params must be a JSON object');
    }
    switch (op) {
      case 'status':
        return {
          protocol: CHRONICLE_PROTOCOL,
          service: CHRONICLE_SERVICE,
          machineId,
          generation,
          containerId,
          draining,
          registered: Boolean(registration?.registered),
          stateless: true,
          redactSecrets,
          sessionRoots: sessionRoots.map(r => ({ id: r.id, containerPath: r.containerPath, readOnly: true })),
          quotaProviders: quotaProviders.map(p => ({ id: p.id, kind: p.kind, unit: p.unit })),
        };
      case 'digest': {
        if (!params.sessionId) throw new ChronicleError('invalid-input', 'digest requires params.sessionId');
        const state = await fetchGatewaySnapshot();
        const local = readBoundedSessionEvents(params.sessionId, sessionRoots, {
          maxEvents: clampPositiveInt(params.maxEvents, maxEventsPerSession),
          redactSecrets,
        });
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
        const local = params.sessionId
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
        const state = await fetchGatewaySnapshot();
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
        const state = await fetchGatewaySnapshot();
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

  function handleStream(stream) {
    if (draining || closed) {
      stream.end(0, 'satellite-draining');
      return;
    }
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
        const task = (async () => {
          try {
            const result = await dispatchOp(req.op, req.params || {});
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
    registration = await connector.registerProvider({
      service: CHRONICLE_SERVICE,
      role: 'provider',
      generation,
      metadata: {
        protocol: CHRONICLE_PROTOCOL,
        containerId,
        quotaProviders: quotaProviders.map(p => p.id),
        stateless: true,
      },
      onStream: handleStream,
    });
    return {
      machineId,
      generation,
      registered: Boolean(registration?.registered),
    };
  }

  async function drain({ graceMs = drainGraceMs } = {}) {
    if (closed) return;
    draining = true;
    try { await registration?.drain?.(); } catch {}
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
    try { await registration?.unregister?.(); } catch {}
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
    get registered() { return Boolean(registration?.registered); },
    get registrationId() { return registration?.registrationId || null; },
  };
}
