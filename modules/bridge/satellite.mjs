import { randomUUID } from 'node:crypto';
import { assertValidName } from '../gateway/protocol.mjs';
import { createGatewayStateClient } from '../gateway/state-client.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { createBackendRegistry } from './backends.mjs';
import { createBridgeClient } from './client.mjs';
import {
  BRIDGE_PROTOCOL, BRIDGE_SERVICE, BridgeError, DEFAULT_DRAIN_GRACE_MS,
  DEFAULT_MAX_OUTPUT_CHARS, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_TRANSCRIPT_EVENTS,
  DEFAULT_TURN_TIMEOUT_MS, MAX_BRIDGE_MESSAGE_BYTES, MAX_BRIDGE_REPLY_BYTES,
  assertValidBridgeId,
} from './protocol.mjs';

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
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

function isTrustedPeerPrincipal(actor, policy = {}) {
  if (isAdminPrincipal(actor, policy)) return true;
  const trusted = Array.isArray(policy.trustedPeerPrincipals) ? policy.trustedPeerPrincipals : [];
  return Boolean(actor?.principal && trusted.includes(actor.principal));
}

function extractPrincipalName(raw) {
  if (typeof raw === 'string') return raw.trim() || null;
  if (raw && typeof raw === 'object') {
    const p = raw.principal || raw.sub;
    return typeof p === 'string' ? p.trim() || null : null;
  }
  return null;
}

const GATEWAY_SAFE_PAYLOAD_BYTES = 112 * 1024; // Comfortably inside Gateway state-store's 128 KiB MAX_PAYLOAD_BYTES.

function fitTextToUtf8Bytes(text, maxBytes) {
  const s = String(text ?? '');
  const buf = Buffer.from(s, 'utf8');
  if (buf.length <= maxBytes) return { text: s, truncated: false };
  if (maxBytes <= 0) return { text: '', truncated: true };
  let end = maxBytes;
  // Avoid slicing in the middle of a multi-byte UTF-8 sequence.
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end -= 1;
  return { text: buf.subarray(0, end).toString('utf8'), truncated: true };
}

function boundGatewayTaskResult(resultObj, maxBytes = GATEWAY_SAFE_PAYLOAD_BYTES) {
  const copy = { ...resultObj };
  if (Buffer.byteLength(JSON.stringify(copy), 'utf8') <= maxBytes) return copy;
  const overhead = Buffer.byteLength(JSON.stringify({ ...copy, output: '', truncated: true, metadata: {} }), 'utf8');
  const budgetForOutput = Math.max(0, maxBytes - overhead - 256);
  const fitted = fitTextToUtf8Bytes(copy.output || '', budgetForOutput);
  copy.output = fitted.text;
  copy.truncated = true;
  if (Buffer.byteLength(JSON.stringify(copy), 'utf8') > maxBytes) {
    copy.metadata = {};
  }
  return copy;
}

function boundHandoffPayload(payload, maxBytes = GATEWAY_SAFE_PAYLOAD_BYTES) {
  const copy = structuredClone(payload);
  if (Buffer.byteLength(JSON.stringify(copy), 'utf8') <= maxBytes) return copy;
  if (Array.isArray(copy.transcriptTail)) {
    // First bound individual transcript event texts, then drop oldest events until within budget.
    copy.transcriptTail = copy.transcriptTail.map(ev => {
      if (!ev || typeof ev !== 'object') return ev;
      if (typeof ev.text === 'string' && Buffer.byteLength(ev.text, 'utf8') > 4096) {
        const fitted = fitTextToUtf8Bytes(ev.text, 4096);
        return { ...ev, text: fitted.text, truncated: true };
      }
      return ev;
    });
    while (copy.transcriptTail.length > 0 && Buffer.byteLength(JSON.stringify(copy), 'utf8') > maxBytes) {
      copy.transcriptTail.shift();
      copy.transcriptTailTruncated = true;
    }
  }
  if (Buffer.byteLength(JSON.stringify(copy), 'utf8') > maxBytes && typeof copy.summary === 'string') {
    const fitted = fitTextToUtf8Bytes(copy.summary, Math.floor(maxBytes / 3));
    copy.summary = fitted.text;
    copy.truncated = true;
  }
  if (Buffer.byteLength(JSON.stringify(copy), 'utf8') > maxBytes && typeof copy.nextSteps === 'string') {
    const fitted = fitTextToUtf8Bytes(copy.nextSteps, Math.floor(maxBytes / 3));
    copy.nextSteps = fitted.text;
    copy.truncated = true;
  }
  return copy;
}

function normalizeCaps(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const s = String(item || '').trim();
    if (s && !seen.has(s)) { seen.add(s); out.push(s); }
  }
  return out;
}

/**
 * Stateless, replaceable containerized Aperture Bridge satellite.
 * - Registers on Aperture Gateway as `(service: "bridge", role: "provider", generation)`.
 * - Persists ZERO durable local state: all sessions, queued task claims/leases, peer asks,
 *   and handoff batons flow strictly through Gateway's central `gateway-state` authority.
 * - Hosts pluggable agent session backends (`stdio-ndjson` AHP/SDK workers, `command` adapters,
 *   or programmatic JS factories) with bounded ephemeral in-memory transcripts and clean
 *   zero-downtime generation drain on `SIGTERM` / image upgrade.
 */
export function createBridgeSatellite({
  machineId,
  generation = 1,
  containerId = null,
  connector,
  stateClient = null,
  hubMachineId = null,
  backends = {},
  backendFactories = {},
  defaultBackend = null,
  capabilities = [],
  dispatch = {},
  policy = {},
  drainGraceMs = DEFAULT_DRAIN_GRACE_MS,
  terminalReportRetryMs = 500,
  nowMs = () => Date.now(),
  onError = null,
} = {}) {
  assertValidName(machineId, 'machineId');
  if (!connector || typeof connector.registerProvider !== 'function') {
    throw new BridgeError('invalid-config', 'createBridgeSatellite requires a Gateway connector');
  }

  const registry = createBackendRegistry(backends, backendFactories);
  const maxTerminalReportRetryMs = 30_000;
  const reportRetryBase = Number.isSafeInteger(terminalReportRetryMs) && terminalReportRetryMs > 0
    ? Math.min(terminalReportRetryMs, maxTerminalReportRetryMs) : 500;
  const bridgeInstanceId = randomUUID();
  const ownsStateClient = !stateClient;
  const gwState = stateClient || createGatewayStateClient({ connector, machineId: hubMachineId });

  const maxSessions = Number.isInteger(policy.maxSessions) && policy.maxSessions > 0
    ? policy.maxSessions
    : DEFAULT_MAX_SESSIONS;
  const maxTranscriptEvents = Number.isInteger(policy.maxTranscriptEvents) && policy.maxTranscriptEvents > 0
    ? policy.maxTranscriptEvents
    : DEFAULT_MAX_TRANSCRIPT_EVENTS;
  const maxTurnTimeoutMs = Number.isInteger(policy.maxTurnTimeoutMs) && policy.maxTurnTimeoutMs > 0
    ? policy.maxTurnTimeoutMs
    : DEFAULT_TURN_TIMEOUT_MS;
  const maxOutputChars = Number.isInteger(policy.maxOutputChars) && policy.maxOutputChars > 0
    ? policy.maxOutputChars
    : DEFAULT_MAX_OUTPUT_CHARS;

  const dispatchCfg = {
    enabled: Boolean(dispatch.enabled),
    pollIntervalMs: Number.isInteger(dispatch.pollIntervalMs) && dispatch.pollIntervalMs >= 100 ? dispatch.pollIntervalMs : 5000,
    leaseTtlSec: Number.isInteger(dispatch.leaseTtlSec) && dispatch.leaseTtlSec >= 5 ? dispatch.leaseTtlSec : 120,
    maxConcurrentTasks: Number.isInteger(dispatch.maxConcurrentTasks) && dispatch.maxConcurrentTasks >= 1 ? dispatch.maxConcurrentTasks : 4,
    defaultBackend: dispatch.defaultBackend || defaultBackend || null,
    kinds: new Set(Array.isArray(dispatch.kinds) && dispatch.kinds.length ? dispatch.kinds : ['task', 'review', 'maintenance']),
  };

  const satelliteCapabilities = normalizeCaps([
    'bridge-v1',
    ...capabilities,
    ...(Array.isArray(dispatch.capabilities) ? dispatch.capabilities : []),
    ...registry.list().map(b => `backend:${b.name}`),
  ]);

  let registration = null;
  let started = false;
  let draining = false;
  let closed = false;
  let dispatchTimer = null;
  let polling = false;

  const hostedSessions = new Map(); // sessionId -> ephemeral session entry
  const startingSessions = new Map(); // reserve IDs and track backends before Gateway registration
  const activeTurns = new Set(); // Promise<void> for graceful drain
  const inflightOps = new Set(); // Promise<void> barrier for create/resume/dispatch lifecycle ops
  const activeTaskLeases = new Map(); // taskId -> { leaseId, sessionId, renewTimer, released }
  const pendingDrainLeases = new Map();
  let drainAttempt = null;
  const openRpcStreams = new Set(); // active inbound Gateway stream handles

  const trackedSessions = () => [...startingSessions.values(), ...hostedSessions.values()];
  const isTracked = entry => startingSessions.get(entry.sessionId) === entry || hostedSessions.get(entry.sessionId) === entry;

  function trackInflight(promise) {
    const settled = promise.then(() => {}, () => {});
    inflightOps.add(settled);
    settled.finally(() => inflightOps.delete(settled));
    return promise;
  }

  function reportError(err, ctx) {
    if (typeof onError === 'function') {
      try { onError(err, ctx); } catch {}
    }
  }

  function currentIso() {
    return new Date(nowMs()).toISOString();
  }

  function appendTranscript(entry, event) {
    const rec = {
      seq: entry.nextSeq++,
      ts: currentIso(),
      ...event,
    };
    entry.transcript.push(rec);
    if (entry.transcript.length > maxTranscriptEvents) {
      entry.transcript.splice(0, entry.transcript.length - maxTranscriptEvents);
    }
    return rec;
  }

  function authorizeCaller(actor) {
    if (!actor || typeof actor.principal !== 'string' || !actor.principal) {
      throw new BridgeError('unauthorized', 'Authenticated Gateway principal is required for Bridge operations');
    }
    if (Array.isArray(policy.allowedPrincipals) && policy.allowedPrincipals.length > 0) {
      if (!policy.allowedPrincipals.includes(actor.principal)) {
        throw new BridgeError('forbidden', `Principal "${actor.principal}" is not in Bridge allowedPrincipals`);
      }
    }
    return { admin: isAdminPrincipal(actor, policy) };
  }

  function assertSessionAccess(entry, actor, { admin = false, allowPeer = false } = {}) {
    if (admin) return;
    const ownerMatch = entry.callerPrincipal === actor.principal || entry.owner === actor.principal;
    if (ownerMatch) return;
    if (allowPeer && Array.isArray(entry.allowPeerPrincipals) && entry.allowPeerPrincipals.includes(actor.principal)) {
      return;
    }
    throw new BridgeError(
      'forbidden',
      `Principal "${actor.principal}" is not authorized to access session "${entry.sessionId}" owned by "${entry.callerPrincipal || entry.owner || 'unknown'}"`,
    );
  }

  function summarizeLocalSession(entry) {
    return {
      sessionId: entry.sessionId,
      machineId,
      provider: BRIDGE_SERVICE,
      backend: entry.backendName,
      owner: entry.owner,
      callerPrincipal: entry.callerPrincipal,
      status: entry.status,
      title: entry.title,
      activity: entry.activity,
      worktreeAssetId: entry.worktreeAssetId,
      containerId,
      generation,
      hostedLocally: true,
      runningTurnId: entry.activeTurn?.turnId ?? null,
      transcriptCount: entry.transcript.length,
      lastSeq: entry.nextSeq - 1,
      createdAt: entry.createdAt,
      updatedAt: entry.updatedAt,
      metadata: entry.metadata,
    };
  }

  async function createHostedSession(params, actor, taskTracker = null) {
    return trackInflight((async () => {
      if (draining || closed) {
        throw new BridgeError('satellite-draining', `Bridge satellite on "${machineId}" (gen ${generation}) is draining; route new sessions to the active generation`);
      }
      if (hostedSessions.size + startingSessions.size >= maxSessions) {
        throw new BridgeError('capacity-exceeded', `Bridge satellite reached maxSessions limit (${maxSessions})`);
      }
      const backendName = registry.resolveName(params.backend, defaultBackend);
      if (!backendName) {
        throw new BridgeError('no-backend', 'No Bridge session backend is configured on this satellite');
      }
      if (taskTracker && !registry.supportsTaskDispatch(backendName)) {
        throw new BridgeError('bridge-boundary-unverifiable', 'This backend cannot verify queued worker shutdown on this platform');
      }
      if (!registry.isCustom(backendName) && connector.supportsCapability?.('bridge-boundary-v1') === false) {
        throw new BridgeError('bridge-boundary-unverifiable', 'Upgrade Gateway before starting this backend without a verified stop boundary');
      }
      const sessionId = params.sessionId
        ? assertValidBridgeId(params.sessionId, 'sessionId')
        : `sess-${randomUUID().slice(0, 12)}`;
      if (hostedSessions.has(sessionId) || startingSessions.has(sessionId)) {
        throw new BridgeError('conflict', `Session "${sessionId}" is already hosted or starting on this satellite`);
      }

      const entry = { sessionId, backendName, registrationState: 'unsubmitted', owner: actor.principal };
      startingSessions.set(sessionId, entry);
      try {
        const title = typeof params.title === 'string' ? params.title.trim() : '';
        const worktreeAssetId = params.worktreeAssetId ? assertValidBridgeId(params.worktreeAssetId, 'worktreeAssetId') : null;
        const allowPeerPrincipals = Array.isArray(params.allowPeerPrincipals)
          ? params.allowPeerPrincipals.map(String).filter(Boolean)
          : [];
        const userMetadata = isPlainObject(params.metadata) ? structuredClone(params.metadata) : {};
        const metaForGateway = {
          ...userMetadata,
          bridgeInstanceId,
          bridgeCreateId: randomUUID(),
          backend: backendName,
          callerPrincipal: actor.principal,
          ...(allowPeerPrincipals.length ? { allowPeerPrincipals } : {}),
        };
        const initMetadata = params.handoffContext
          ? { ...metaForGateway, handoffContext: params.handoffContext }
          : metaForGateway;

        Object.assign(entry, {
          title, worktreeAssetId, allowPeerPrincipals, callerPrincipal: actor.principal, metadata: metaForGateway,
          status: 'idle', activity: null, activeTurn: null, transcript: [], completedTurns: new Map(),
          pendingHandoffContext: params.handoffContext || null, nextSeq: 1,
        });
        let earlyExit;
        function recordBackendExit({ boundaryConfirmed, rootExited, cleanupPending, unexpected }) {
          if (cleanupPending) return false;
          if (boundaryConfirmed === false || !entry.metadata.bridgeQueueStopVerifiable) {
            if (!rootExited || entry.metadata.bridgeQueueStopVerifiable) return false;
            entry.backendExited = true;
          } else {
            entry.backendStopped = true;
          }
          if (unexpected && !entry.pendingStopStatus) {
            entry.pendingStopStatus = 'failed';
            entry.pendingStopReason = 'backend-exited';
          }
          return true;
        }
        const onExit = async details => {
          if (!isTracked(entry)) return;
          if (!entry.backend) {
            earlyExit = details;
            return;
          }
          if (!recordBackendExit(details) || !entry.pendingStopStatus) return;
          if (entry.stopPromise) {
            try { await entry.stopPromise; } catch {}
          }
          if (isTracked(entry)) await stopHostedSession(entry).catch(() => {});
        };
        entry.backend = await registry.create(backendName, {
          sessionId,
          machineId,
          title,
          worktreeAssetId,
          metadata: initMetadata,
          maxOutputChars,
          onExit,
          onUnexpectedExit: details => onExit({ ...details, unexpected: true }),
        });
        entry.metadata.bridgeQueueStopVerifiable = entry.backend.verifiableStopBoundary === true;
        if (earlyExit) recordBackendExit(earlyExit);
        if (taskTracker) {
          taskTracker.entry = entry;
          if (!entry.metadata.bridgeQueueStopVerifiable) {
            entry.stopRequested = true;
            throw new BridgeError('bridge-boundary-unverifiable', 'This backend cannot verify queued worker shutdown');
          }
        }

        if (draining || closed || entry.stopRequested || entry.backendStopped || entry.backendExited) {
          await stopHostedSession(entry, { reason: 'satellite-drained' });
          if (entry.pendingStopStatus === 'failed') throw new BridgeError('backend-exited', 'Session backend exited before registration');
          throw new BridgeError('satellite-draining', `Bridge satellite on "${machineId}" began draining during session creation`);
        }

        let gwRecord;
        entry.registrationState = 'pending';
        try {
          // expectedRevision: 0 atomically prevents overwriting an existing session owned by another principal or machine!
          gwRecord = await gwState.upsertSession({
            sessionId,
            machineId,
            owner: actor.principal,
            provider: BRIDGE_SERVICE,
            status: 'idle',
            title,
            activity: null,
            worktreeAssetId,
            containerId,
            generation,
            metadata: metaForGateway,
            expectedRevision: 0,
          });
          bindGatewaySession(entry, gwRecord);
        } catch (err) {
          entry.registrationState = 'uncertain';
          await stopHostedSession(entry, { reason: 'session-registration-unconfirmed' }).catch(() => {});
          if (err?.code === 'conflict') {
            throw new BridgeError('conflict', `Session "${sessionId}" already exists in Gateway state`);
          }
          throw err;
        }

        if (draining || closed || entry.stopRequested || entry.backendStopped || entry.backendExited) {
          await stopHostedSession(entry, { reason: 'satellite-drained' });
          if (entry.pendingStopStatus === 'failed') throw new BridgeError('backend-exited', 'Session backend exited during registration');
          throw new BridgeError('satellite-draining', `Bridge satellite on "${machineId}" began draining during session registration`);
        }
        startingSessions.delete(sessionId);
        hostedSessions.set(sessionId, entry);
        return { ...gwRecord, ...summarizeLocalSession(entry) };
      } finally {
        if (!entry.backend && startingSessions.get(sessionId) === entry) startingSessions.delete(sessionId);
      }
    })());
  }

  function formatHandoffPromptPrefix(ctx) {
    if (!ctx || typeof ctx !== 'object') return '';
    const lines = [
      `[Handoff Context: ${ctx.handoffId}${ctx.sourceSessionId ? ` from ${ctx.sourceSessionId}` : ''}${ctx.sourceMachineId ? ` (${ctx.sourceMachineId})` : ''}]`,
    ];
    if (ctx.title) lines.push(`Title: ${ctx.title}`);
    if (ctx.summary) lines.push(`Summary: ${ctx.summary}`);
    if (ctx.nextSteps) lines.push(`Next steps: ${ctx.nextSteps}`);
    if (Array.isArray(ctx.transcriptTail) && ctx.transcriptTail.length) {
      lines.push('Recent transcript:');
      for (const ev of ctx.transcriptTail.slice(-10)) {
        const role = ev?.role || 'event';
        const txt = typeof ev?.text === 'string' ? ev.text.slice(0, 500) : '';
        if (txt) lines.push(`- ${role}: ${txt}`);
      }
    }
    return `${lines.join('\n')}\n\n`;
  }

  function matchesCreateAttempt(entry, current) {
    return current?.sessionId === entry.sessionId && current.machineId === machineId && current.generation === generation
      && current.metadata?.bridgeInstanceId === bridgeInstanceId
      && current.metadata?.bridgeCreateId === entry.metadata.bridgeCreateId
      && (!current.bridgePrincipal || current.bridgePrincipal === connector.principal);
  }

  function bindGatewaySession(entry, record) {
    if (!matchesCreateAttempt(entry, record) || !Number.isFinite(Date.parse(record.createdAt))
      || !Number.isSafeInteger(record.revision)) {
      throw new BridgeError('bridge-session-mismatch', 'Gateway did not confirm the Bridge creation attempt');
    }
    entry.owner = record.owner || entry.owner;
    entry.createdAt = record.createdAt;
    entry.updatedAt = record.updatedAt || currentIso();
    entry.gatewayRevision = record.revision;
    entry.gatewayStatus = record.status;
    entry.registrationState = 'known';
  }

  async function reportHostedSessionStatus(entry, patch) {
    const report = expectedRevision => gwState.updateSessionStatus(entry.sessionId, {
      ...patch, expectedRevision, bridgeInstanceId, bridgeCreateId: entry.metadata.bridgeCreateId, bridgeSessionCreatedAt: entry.createdAt,
      bridgeQueueStopVerifiable: entry.metadata.bridgeQueueStopVerifiable,
    });
    let record;
    try {
      record = await report(entry.gatewayRevision);
    } catch (err) {
      if (!['conflict', 'stale-revision', 'not-found', 'forbidden'].includes(err.code)) throw err;
      const verifyingStop = (entry.backendStopped || entry.backendExited)
        && (patch.bridgeExecutionEnded || patch.bridgeExecutionSuspended || patch.bridgeWorkerExited);
      if (!verifyingStop && err.detail?.bridgeIdentityMismatch === true) {
        throw new BridgeError('bridge-session-mismatch', err.message);
      }
      const current = await gwState.getSession(entry.sessionId, { requireWriter: true });
      const terminal = ['closed', 'failed', 'error'].includes(patch.status);
      if (verifyingStop && (!current || Date.parse(current.createdAt) > Date.parse(entry.createdAt))) {
        discardHostedSession(entry);
        throw err;
      }
      if (!isTracked(entry) || !matchesCreateAttempt(entry, current) || current.createdAt !== entry.createdAt
        || current.owner !== entry.owner) {
        throw new BridgeError('bridge-session-mismatch', 'Gateway confirmed a different Bridge session incarnation');
      }
      if (err.code === 'forbidden') throw err;
      const canRetry = terminal || (patch.bridgeExecutionSuspended ? current.status !== 'closed'
        : patch.status === 'idle' ? ['starting', 'active', 'idle'].includes(current.status)
        : current.status === entry.gatewayStatus || current.status === patch.status);
      if (patch.bridgeExecutionSuspended && current.bridgeExecutionEndConfirmed) return current;
      if (!canRetry) throw err;
      const alreadyConfirmed = terminal
        ? current.status === 'closed' && (patch.bridgeWorkerExited || (patch.bridgeExecutionEnded && current.bridgeExecutionEndConfirmed))
        : current.status === 'suspended' && (patch.bridgeWorkerExited || (patch.bridgeExecutionSuspended && current.bridgeSuspensionConfirmed));
      record = alreadyConfirmed ? current : await report(current.revision);
    }
    entry.gatewayRevision = record.revision;
    entry.gatewayStatus = record.status;
    return record;
  }

  async function executeTurn(entry, { prompt, metadata = {}, activity = 'running-turn', timeoutMs = undefined, wait = true, kind = 'user', idempotencyKey = null }) {
    if (draining || closed) {
      throw new BridgeError('satellite-draining', `Bridge satellite on "${machineId}" is draining; cannot start new turns`);
    }
    if (entry.stopRequested) throw new BridgeError('session-stopping', 'The Bridge session is stopping');
    if (typeof prompt !== 'string' || !prompt.length) {
      throw new BridgeError('invalid-input', 'Prompt must be a non-empty string');
    }

    const normKey = typeof idempotencyKey === 'string' && idempotencyKey.trim() ? idempotencyKey.trim() : null;
    if (normKey) {
      if (entry.completedTurns.has(normKey)) {
        return { ...entry.completedTurns.get(normKey), idempotentReplay: true };
      }
      if (entry.activeTurn?.idempotencyKey === normKey) {
        throw new BridgeError('turn-in-progress', `Turn with idempotencyKey "${normKey}" is already running on session "${entry.sessionId}"`, {
          runningTurnId: entry.activeTurn.turnId,
        });
      }
    }

    if (entry.activeTurn) {
      throw new BridgeError('session-busy', `Session "${entry.sessionId}" already has an active turn (${entry.activeTurn.turnId})`, {
        runningTurnId: entry.activeTurn.turnId,
      });
    }

    const turnId = `turn-${randomUUID().slice(0, 12)}`;
    const boundedTimeout = Math.min(
      Number.isInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : maxTurnTimeoutMs,
      maxTurnTimeoutMs,
    );

    // Synchronously reserve the turn slot BEFORE any await to prevent concurrent TOCTOU overlap.
    const turnSlot = { turnId, idempotencyKey: normKey, promise: null, startedAt: currentIso() };
    entry.activeTurn = turnSlot;

    const userEvent = appendTranscript(entry, {
      turnId,
      role: kind === 'peer-message' ? 'peer' : 'user',
      text: prompt.length > maxOutputChars ? prompt.slice(0, maxOutputChars) : prompt,
      metadata: isPlainObject(metadata) ? metadata : {},
    });

    entry.status = 'active';
    entry.activity = String(activity || 'running-turn');
    entry.updatedAt = currentIso();

    const turnPromise = (async () => {
      try {
        try {
          await reportHostedSessionStatus(entry, {
            status: 'active',
            activity: entry.activity,
          });
        } catch (err) {
          if (err.code === 'bridge-session-mismatch') {
            entry.stopRequested = true;
            throw err;
          }
          reportError(err, { op: 'sessions.updateStatus', sessionId: entry.sessionId, status: 'active' });
        }

        if (draining || closed || entry.stopRequested || hostedSessions.get(entry.sessionId) !== entry) {
          throw new BridgeError('satellite-draining', `Session "${entry.sessionId}" was drained or stopped before turn execution`);
        }

        // Deliver pending handoff context to the successor backend on its first turn (works for all backend kinds).
        const handoffCtx = entry.pendingHandoffContext;
        const effectivePrompt = handoffCtx ? `${formatHandoffPromptPrefix(handoffCtx)}${prompt}` : prompt;
        const effectiveMeta = {
          ...(isPlainObject(metadata) ? metadata : {}),
          ...(handoffCtx ? { handoffContext: handoffCtx } : {}),
        };

        const res = await entry.backend.send({
          turnId,
          prompt: effectivePrompt,
          metadata: effectiveMeta,
          timeoutMs: boundedTimeout,
        });
        if (handoffCtx && entry.pendingHandoffContext === handoffCtx) {
          entry.pendingHandoffContext = null;
        }
        const output = typeof res?.output === 'string' ? res.output : String(res?.output ?? '');
        const assistantEvent = appendTranscript(entry, {
          turnId,
          role: 'assistant',
          text: output,
          truncated: Boolean(res?.truncated),
          metadata: isPlainObject(res?.metadata) ? res.metadata : {},
        });
        const turnResult = {
          sessionId: entry.sessionId,
          turnId,
          output,
          truncated: Boolean(res?.truncated),
          metadata: isPlainObject(res?.metadata) ? res.metadata : {},
          userSeq: userEvent.seq,
          assistantSeq: assistantEvent.seq,
        };
        let statusMetaPatch = undefined;
        if (normKey) {
          entry.completedTurns.set(normKey, turnResult);
          if (entry.completedTurns.size > maxTranscriptEvents) {
            const oldestKey = entry.completedTurns.keys().next().value;
            entry.completedTurns.delete(oldestKey);
          }
          // Persist bounded recent turn results in Gateway metadata so replay survives reconnects.
          const recentMap = {};
          const keys = [...entry.completedTurns.keys()].slice(-16);
          for (const k of keys) {
            const r = entry.completedTurns.get(k);
            recentMap[k] = boundGatewayTaskResult({
              turnId: r.turnId,
              output: r.output,
              truncated: r.truncated,
              userSeq: r.userSeq,
              assistantSeq: r.assistantSeq,
            }, 4096);
          }
          statusMetaPatch = { completedTurns: recentMap };
        }
        entry.status = draining ? 'draining' : 'idle';
        entry.activity = null;
        entry.updatedAt = currentIso();
        if (!entry.stopRequested && !entry.backend.closed) {
          try {
            await reportHostedSessionStatus(entry, {
              status: entry.status,
              activity: null,
              ...(statusMetaPatch ? { metadata: statusMetaPatch } : {}),
            });
          } catch (err) {
            reportError(err, { op: 'sessions.updateStatus', sessionId: entry.sessionId, status: entry.status });
          }
        }
        return turnResult;
      } catch (err) {
        const errCode = err?.code || 'turn-error';
        const errMsg = err?.message || String(err);
        appendTranscript(entry, {
          turnId,
          role: 'error',
          code: errCode,
          text: errMsg,
        });
        entry.status = draining ? 'draining' : 'idle';
        entry.activity = `error:${errCode}`;
        entry.updatedAt = currentIso();
        if (!entry.stopRequested && !entry.backend.closed) {
          try {
            await reportHostedSessionStatus(entry, { status: entry.status, activity: entry.activity });
          } catch (stErr) {
            reportError(stErr, { op: 'sessions.updateStatus', sessionId: entry.sessionId, status: entry.status });
          }
        }
        throw err;
      } finally {
        if (entry.activeTurn === turnSlot) {
          entry.activeTurn = null;
        }
      }
    })();

    turnSlot.promise = turnPromise;
    const settledTracker = turnPromise.then(() => {}, () => {});
    activeTurns.add(settledTracker);
    settledTracker.finally(() => activeTurns.delete(settledTracker));

    if (!wait) {
      return {
        accepted: true,
        sessionId: entry.sessionId,
        turnId,
        userSeq: userEvent.seq,
      };
    }
    return await turnPromise;
  }

  function clearTerminalReportTimer(entry) {
    clearTimeout(entry.terminalReportTimer);
    entry.terminalReportTimer = null;
  }

  function discardHostedSession(entry) {
    clearTerminalReportTimer(entry);
    entry.pendingTerminalReport = null;
    if (hostedSessions.get(entry.sessionId) === entry) hostedSessions.delete(entry.sessionId);
    if (startingSessions.get(entry.sessionId) === entry) startingSessions.delete(entry.sessionId);
  }

  function scheduleTerminalReportRetry(entry) {
    if (closed || entry.unverifiableStopBlocked || !entry.pendingTerminalReport || entry.terminalReportTimer || !isTracked(entry)) return;
    const attempt = Math.min(entry.terminalReportAttempts ?? 0, 15);
    entry.terminalReportAttempts = attempt + 1;
    entry.terminalReportTimer = setTimeout(() => {
      entry.terminalReportTimer = null;
      if (connector.connected !== false) void retryTerminalReport(entry);
    }, Math.min(maxTerminalReportRetryMs, reportRetryBase * (2 ** attempt)));
    entry.terminalReportTimer.unref?.();
  }

  function retryTerminalReport(entry) {
    if (closed || entry.unverifiableStopBlocked || !entry.pendingTerminalReport || !isTracked(entry)) return;
    if (entry.terminalReportAttempt) return entry.terminalReportAttempt;
    clearTerminalReportTimer(entry);
    entry.terminalReportAttempt = stopHostedSession(entry, { status: entry.pendingTerminalReport.status })
      .catch(() => {}).finally(() => { entry.terminalReportAttempt = null; });
    return entry.terminalReportAttempt;
  }

  async function stopHostedSession(entry, { status = 'closed', reason = null } = {}) {
    const terminal = ['closed', 'failed', 'error'];
    if (!entry.pendingStopStatus || (!terminal.includes(entry.pendingStopStatus) && terminal.includes(status))) {
      entry.pendingStopStatus = status;
      entry.pendingStopReason = reason;
    }
    if (entry.stopPromise) return entry.stopPromise;
    const stopReport = () => ({
      status: entry.pendingStopStatus, activity: entry.pendingStopReason ? String(entry.pendingStopReason) : null,
      ...(!entry.backendStopped ? { bridgeWorkerExited: true }
        : terminal.includes(entry.pendingStopStatus) ? { bridgeExecutionEnded: true } : { bridgeExecutionSuspended: true }),
    });
    entry.stopRequested = true;
    entry.stopPromise = (async () => {
      const activeTurn = entry.activeTurn;
      if (activeTurn && !entry.backendStopped && !entry.backendExited) {
        try { await entry.backend.cancel(activeTurn.turnId); } catch {}
      }
      if (!entry.backendStopped && !entry.backendExited) {
        try {
          const result = await entry.backend.close();
          if (!entry.backendStopped && (result?.cleanupPending || result?.boundaryConfirmed === false || !entry.metadata.bridgeQueueStopVerifiable)) {
            if (result?.cleanupPending || result?.rootExited === false || entry.metadata.bridgeQueueStopVerifiable !== false) {
              throw new BridgeError('backend-stop-unconfirmed', 'The worker boundary is not confirmed empty');
            }
            entry.backendExited = true;
          } else {
            entry.backendStopped = true;
          }
        }
        catch (err) { throw new BridgeError('backend-stop-unconfirmed', `Backend stop was not confirmed: ${err.message}`); }
      }
      if (entry.backendStopped) {
        await Promise.all([...pendingDrainLeases].filter(([, tracker]) => tracker.entry === entry)
          .map(([taskId, tracker]) => releaseDrainLease(taskId, tracker)));
      }
      if (activeTurn) await activeTurn.promise.catch(() => {});
      const patch = entry.pendingTerminalReport ?? stopReport();
      if (terminal.includes(patch.status)) entry.pendingTerminalReport = patch;
      if (entry.registrationState === 'pending') {
        throw new BridgeError('session-registration-pending', 'Gateway has not confirmed the Bridge creation attempt');
      }
      if (entry.registrationState === 'uncertain') {
        const current = await gwState.getSession(entry.sessionId, { requireWriter: true });
        if (matchesCreateAttempt(entry, current)) bindGatewaySession(entry, current);
      }
      if (entry.registrationState !== 'known') {
        discardHostedSession(entry);
        return null;
      }
      let gwRecord = await reportHostedSessionStatus(entry, patch);
      if (!terminal.includes(patch.status) && terminal.includes(entry.pendingStopStatus)) {
        entry.pendingTerminalReport = stopReport();
        gwRecord = await reportHostedSessionStatus(entry, entry.pendingTerminalReport);
      }
      discardHostedSession(entry);
      return gwRecord;
    })();
    try {
      return await entry.stopPromise;
    } catch (err) {
      reportError(err, { op: 'sessions.stop', sessionId: entry.sessionId });
      if (entry.backendExited && !entry.backendStopped
        && ['bridge-boundary-unverifiable', 'bridge-binding-unverified', 'bridge-stop-unconfirmed'].includes(err.code)) {
        entry.unverifiableStopBlocked = true;
      }
      if ((entry.backendStopped || entry.backendExited) && terminal.includes(entry.pendingStopStatus)) {
        entry.pendingTerminalReport ??= stopReport();
      }
      scheduleTerminalReportRetry(entry);
      throw err;
    } finally { entry.stopPromise = null; }
  }

  async function deliverPeerMessage(params, actor, { admin }) {
    const targetSessionId = assertValidBridgeId(params.targetSessionId, 'targetSessionId');
    const message = params.message;
    if (typeof message !== 'string' || !message.length) {
      throw new BridgeError('invalid-input', 'messages.send requires a non-empty string "message"');
    }
    const hopCount = Number.isInteger(params.hopCount) ? params.hopCount : 0;
    const isRelayedByTrustedPeer = hopCount > 0
      && typeof params.fromPrincipal === 'string'
      && params.fromPrincipal.trim().length > 0
      && isTrustedPeerPrincipal(actor, policy);
    const effectiveSenderPrincipal = isRelayedByTrustedPeer ? params.fromPrincipal.trim() : actor.principal;
    const fromMeta = {
      kind: 'peer-message',
      fromPrincipal: effectiveSenderPrincipal,
      fromMachineId: params.fromMachineId || actor.machineId || machineId,
      fromSessionId: params.fromSessionId || null,
      ...(isPlainObject(params.metadata) ? params.metadata : {}),
    };

    const localEntry = hostedSessions.get(targetSessionId);
    if (localEntry) {
      const accessActor = isRelayedByTrustedPeer
        ? { principal: effectiveSenderPrincipal, roles: [], machineId: fromMeta.fromMachineId }
        : actor;
      assertSessionAccess(localEntry, accessActor, { admin: isRelayedByTrustedPeer ? false : admin, allowPeer: true });
      const turnRes = await executeTurn(localEntry, {
        prompt: message,
        metadata: fromMeta,
        activity: `peer-message:${fromMeta.fromSessionId || fromMeta.fromPrincipal}`,
        timeoutMs: params.timeoutMs,
        wait: params.wait !== false,
        kind: 'peer-message',
      });
      return { delivered: true, targetMachineId: machineId, local: true, ...turnRes };
    }

    const remoteRec = await gwState.getSession(targetSessionId);
    if (!remoteRec) {
      throw new BridgeError('not-found', `Target session not found in Gateway state: ${targetSessionId}`);
    }
    if (remoteRec.machineId === machineId) {
      throw new BridgeError(
        'session-not-hosted',
        `Session "${targetSessionId}" is recorded on "${machineId}" (status="${remoteRec.status}") but is not currently live in this Bridge container`,
      );
    }
    if (hopCount >= 1) {
      throw new BridgeError('routing-loop', `Refusing repeated Bridge forwarding for session "${targetSessionId}"`);
    }

    const effectiveTurnTimeout = Math.min(
      Number.isInteger(params.timeoutMs) && params.timeoutMs > 0 ? params.timeoutMs : maxTurnTimeoutMs,
      maxTurnTimeoutMs,
    );
    const remoteClient = createBridgeClient({
      connector,
      machineId: remoteRec.machineId,
      timeoutMs: Math.max(15_000, effectiveTurnTimeout + 10_000),
    });
    try {
      const remoteRes = await remoteClient.sendMessage({
        targetSessionId,
        message,
        fromPrincipal: effectiveSenderPrincipal,
        fromSessionId: fromMeta.fromSessionId,
        fromMachineId: fromMeta.fromMachineId,
        wait: params.wait !== false,
        timeoutMs: effectiveTurnTimeout,
        metadata: params.metadata || {},
        hopCount: hopCount + 1,
      });
      return { ...remoteRes, relayedViaMachineId: machineId, local: false };
    } finally {
      remoteClient.close();
    }
  }

  async function executePeerAsk(params, actor, { admin }) {
    const targetSessionId = assertValidBridgeId(params.targetSessionId, 'targetSessionId');
    const question = params.question ?? params.message;
    if (typeof question !== 'string' || !question.length) {
      throw new BridgeError('invalid-input', 'messages.ask requires a non-empty string "question"');
    }
    const targetRec = await gwState.getSession(targetSessionId);
    if (!targetRec) {
      throw new BridgeError('not-found', `Target session not found in Gateway state: ${targetSessionId}`);
    }
    const title = typeof params.title === 'string' && params.title.trim()
      ? params.title.trim()
      : `Ask ${targetSessionId}: ${question.slice(0, 80)}`;

    const scopedIdempotencyKey = params.idempotencyKey
      ? `${actor.principal}:${String(params.idempotencyKey)}`
      : null;

    const askTask = await gwState.createTask({
      kind: 'ask',
      title,
      createdBy: actor.principal,
      targetMachineId: null,
      payload: {
        targetSessionId,
        targetMachineId: targetRec.machineId,
        question,
        fromSessionId: params.fromSessionId || null,
        fromMachineId: params.fromMachineId || actor.machineId || machineId,
      },
      metadata: {
        ...(isPlainObject(params.metadata) ? params.metadata : {}),
        protocol: BRIDGE_PROTOCOL,
        callerPrincipal: actor.principal,
      },
      idempotencyKey: scopedIdempotencyKey,
    });

    if (scopedIdempotencyKey && askTask.status === 'completed') {
      const sameOwner = admin
        || askTask.metadata?.callerPrincipal === actor.principal
        || askTask.createdBy === actor.principal;
      if (!sameOwner || askTask.payload?.targetSessionId !== targetSessionId) {
        throw new BridgeError('forbidden', `Refusing cross-principal or mismatched idempotency replay for ask "${askTask.taskId}"`);
      }
      return { askTask, reply: askTask.result, idempotentReplay: true };
    }

    // Use a distinct per-attempt claimKey so concurrent asks with the same idempotencyKey
    // cannot share one live lease and race each other; completed asks still replay above.
    const claimed = await gwState.claimTask(askTask.taskId, {
      owner: actor.principal,
      machineId,
      sessionId: params.fromSessionId || null,
      ttlSec: Math.max(30, Math.ceil(((params.timeoutMs || maxTurnTimeoutMs) + 10_000) / 1000)),
      claimKey: `ask-${machineId}-${askTask.taskId}-${randomUUID().slice(0, 8)}`,
    });

    try {
      const reply = await deliverPeerMessage({
        targetSessionId,
        message: question,
        fromSessionId: params.fromSessionId || null,
        fromMachineId: params.fromMachineId || actor.machineId || machineId,
        wait: true,
        timeoutMs: params.timeoutMs,
        metadata: { ...(isPlainObject(params.metadata) ? params.metadata : {}), askTaskId: askTask.taskId },
      }, actor, { admin });

      const completedTask = await gwState.completeTask(askTask.taskId, {
        leaseId: claimed.lease.leaseId,
        result: boundGatewayTaskResult({
          targetSessionId,
          targetMachineId: reply.targetMachineId || targetRec.machineId,
          turnId: reply.turnId,
          output: reply.output,
          truncated: Boolean(reply.truncated),
        }),
      });
      return { askTask: completedTask, reply };
    } catch (err) {
      try {
        await gwState.failTask(askTask.taskId, {
          leaseId: claimed.lease.leaseId,
          error: err?.message || String(err),
        });
      } catch (failErr) {
        reportError(failErr, { op: 'messages.ask.failTask', taskId: askTask.taskId });
      }
      throw err;
    }
  }

  function isTaskEligibleForSatellite(task, now = nowMs()) {
    if (!task) return false;
    const isQueued = task.status === 'queued';
    const isExpiredActive = (task.status === 'claimed' || task.status === 'running' || task.status === 'waiting')
      && (!task.claim || !task.claim.expiresAt || Date.parse(task.claim.expiresAt) <= now);
    if (!isQueued && !isExpiredActive) return false;
    if (!dispatchCfg.kinds.has(task.kind)) return false;
    if (task.targetMachineId && task.targetMachineId !== machineId) return false;
    const reqCaps = Array.isArray(task.requiredCapabilities) ? task.requiredCapabilities : [];
    for (const c of reqCaps) {
      if (!satelliteCapabilities.includes(c)) return false;
    }
    return true;
  }

  function keepTaskLeaseRenewing(taskId, tracker) {
    if (tracker.renewTimer || tracker.backendStopped || tracker.released) return;
    const renewIntervalMs = Math.max(500, Math.floor((dispatchCfg.leaseTtlSec * 1000) / 3));
    tracker.renewTimer = setInterval(async () => {
      if (tracker.backendStopped || tracker.released || closed) return;
      try { await gwState.renewTaskLease(taskId, { leaseId: tracker.leaseId, ttlSec: dispatchCfg.leaseTtlSec }); }
      catch (err) {
        if (!tracker.backendStopped && !tracker.released) reportError(err, { op: 'dispatch.renewTaskLease', taskId });
      }
    }, renewIntervalMs);
    tracker.renewTimer.unref();
  }

  function stopTaskLeaseRenewal(tracker) {
    clearInterval(tracker.renewTimer);
    tracker.renewTimer = null;
  }

  function takeDrainLease(taskId, tracker) {
    if (tracker.released) return;
    tracker.drainOwned = true;
    pendingDrainLeases.set(taskId, tracker);
    keepTaskLeaseRenewing(taskId, tracker);
  }

  function releaseDrainLease(taskId, tracker) {
    if (tracker.releasePromise) return tracker.releasePromise;
    tracker.backendStopped = true;
    stopTaskLeaseRenewal(tracker);
    const released = () => {
      tracker.released = true;
      pendingDrainLeases.delete(taskId);
    };
    tracker.releasePromise = (async () => {
      try {
        await gwState.releaseTask(taskId, { leaseId: tracker.leaseId, reason: 'satellite-drained' });
        released();
      } catch (err) {
        if (['not-found', 'lease-conflict', 'conflict'].includes(err.code)) released();
        else reportError(err, { op: 'drain.releaseTask', taskId });
      }
    })().finally(() => { tracker.releasePromise = null; });
    return tracker.releasePromise;
  }

  function dispatchTarget(task) {
    const payload = isPlainObject(task.payload) ? task.payload : {};
    try {
      if (payload.sessionId != null) {
        const entry = hostedSessions.get(assertValidBridgeId(payload.sessionId, 'payload.sessionId'));
        if (!entry || entry.stopRequested || entry.activeTurn || entry.backend.closed
          || entry.metadata.bridgeQueueStopVerifiable !== true
          || (payload.backend && registry.resolveName(payload.backend) !== entry.backendName)) return null;
        return { entry, backendName: entry.backendName };
      }
      const backendName = registry.resolveName(payload.backend, dispatchCfg.defaultBackend || defaultBackend);
      return backendName && registry.supportsTaskDispatch(backendName) ? { backendName } : null;
    } catch { return null; }
  }

  async function runClaimedTask(task, lease, actor, existingTracker, target) {
    const taskId = task.taskId;
    const leaseId = lease.leaseId;
    const leaseTracker = existingTracker || { leaseId };
    activeTaskLeases.set(taskId, leaseTracker);
    keepTaskLeaseRenewing(taskId, leaseTracker);

    let ephemeralSession = null;
    try {
      await gwState.renewTaskLease(taskId, { leaseId, ttlSec: dispatchCfg.leaseTtlSec, status: 'running' });

      const payload = isPlainObject(task.payload) ? task.payload : {};
      const prompt = typeof payload.prompt === 'string' && payload.prompt.length
        ? payload.prompt
        : `${task.title}${Object.keys(payload).length ? `\n\n${JSON.stringify(payload)}` : ''}`;

      const taskCreatorPrincipal = typeof task.createdBy === 'string' && task.createdBy.trim()
        ? task.createdBy.trim()
        : null;
      const taskOwnerActor = {
        principal: taskCreatorPrincipal || actor.principal,
        roles: [],
        machineId,
      };

      const currentTarget = dispatchTarget(task);
      if (!currentTarget || currentTarget.entry !== target.entry || currentTarget.backendName !== target.backendName) {
        try {
          await gwState.releaseTask(taskId, { leaseId, reason: 'dispatch-target-unavailable' });
          leaseTracker.released = true;
        } catch (err) {
          reportError(err, { op: 'dispatch.releaseUnavailableTarget', taskId });
          return { taskId, status: 'unavailable' };
        }
        return { taskId, status: 'queued' };
      }
      let targetEntry = target.entry;
      if (targetEntry) {
        if (!taskCreatorPrincipal) {
          throw new BridgeError('forbidden', `Refusing dispatched task "${taskId}" targeting a live session without an authenticated task.createdBy principal`);
        }
        assertSessionAccess(targetEntry, { principal: taskCreatorPrincipal, roles: [] }, { admin: false });
      }
      if (!targetEntry) {
        const created = await createHostedSession({
          backend: target.backendName,
          title: `Task ${taskId}: ${task.title}`,
          worktreeAssetId: payload.worktreeAssetId || null,
          metadata: { dispatchTaskId: taskId, taskKind: task.kind },
        }, taskOwnerActor, leaseTracker);
        targetEntry = hostedSessions.get(created.sessionId);
        ephemeralSession = targetEntry;
      }
      leaseTracker.entry = targetEntry;

      const turnRes = await executeTurn(targetEntry, {
        prompt,
        metadata: { dispatchTaskId: taskId, taskKind: task.kind, payload },
        activity: `task:${taskId}`,
        timeoutMs: payload.timeoutMs,
        wait: true,
      });

      if (leaseTracker.released) {
        return { taskId, status: 'released' };
      }
      if (leaseTracker.drainOwned) return { taskId, status: 'draining' };
      const completed = await gwState.completeTask(taskId, {
        leaseId,
        result: boundGatewayTaskResult({
          sessionId: targetEntry.sessionId,
          turnId: turnRes.turnId,
          output: turnRes.output,
          truncated: Boolean(turnRes.truncated),
          metadata: turnRes.metadata,
        }),
      });
      leaseTracker.released = true;
      return { taskId, status: completed.status, result: completed.result };
    } catch (err) {
      if (leaseTracker.released) {
        return { taskId, status: 'released' };
      }
      if (leaseTracker.drainOwned) return { taskId, status: 'draining' };
      if (err?.code === 'backend-cleanup-unconfirmed' && leaseTracker.entry) leaseTracker.entry.stopRequested = true;
      if (draining || closed || err?.code === 'backend-cleanup-unconfirmed'
        || (leaseTracker.entry?.stopRequested && !leaseTracker.entry.backendStopped)) {
        takeDrainLease(taskId, leaseTracker);
        return { taskId, status: 'draining' };
      }
      try {
        await gwState.failTask(taskId, { leaseId, error: err?.message || String(err) });
        leaseTracker.released = true;
      } catch (failErr) {
        reportError(failErr, { op: 'dispatch.failTask', taskId });
      }
      return { taskId, status: 'failed', error: err?.message || String(err) };
    } finally {
      if (!leaseTracker.drainOwned) stopTaskLeaseRenewal(leaseTracker);
      leaseTracker.operationFinished = true;
      activeTaskLeases.delete(taskId);
      if (ephemeralSession && !task.payload?.keepSession && hostedSessions.has(ephemeralSession.sessionId)) {
        await stopHostedSession(ephemeralSession, { reason: `task-finished:${taskId}` });
      }
    }
  }

  async function pollDispatchOnce({ limit = null, actor = null } = {}) {
    return trackInflight((async () => {
      if (draining || closed) {
        throw new BridgeError('satellite-draining', 'Bridge satellite is draining');
      }
      if (polling) return { claimed: 0, results: [], skipped: 'already-polling' };
      polling = true;
      try {
        const availableSlots = Math.max(0, dispatchCfg.maxConcurrentTasks - activeTaskLeases.size - pendingDrainLeases.size);
        const maxToClaim = Number.isInteger(limit) && limit > 0 ? Math.min(limit, availableSlots) : availableSlots;
        if (maxToClaim <= 0) return { claimed: 0, results: [] };

        const allTasks = await gwState.listTasks({});
        if (draining || closed) return { claimed: 0, results: [] };
        const now = nowMs();
        const eligible = allTasks.filter(t => isTaskEligibleForSatellite(t, now));
        const dispatchActor = actor || {
          principal: extractPrincipalName(connector.principal) || `bridge-${machineId}`,
          roles: Array.isArray(connector.principal?.roles) ? connector.principal.roles : [],
          machineId,
        };

        const claimedPairs = [];
        const claimedTargets = new Set([...activeTaskLeases.values()].map(tracker => tracker.entry));
        for (const t of eligible) {
          if (draining || closed || claimedPairs.length >= maxToClaim) break;
          const target = dispatchTarget(t);
          if (!target || (target.entry && claimedTargets.has(target.entry))) continue;
          try {
            const { task, lease } = await gwState.claimTask(t.taskId, {
              owner: dispatchActor.principal,
              machineId,
              ttlSec: dispatchCfg.leaseTtlSec,
              claimKey: `bridge-${machineId}-g${generation}-${t.taskId}`,
            });
            if (draining || closed) {
              try {
                await gwState.releaseTask(task.taskId, { leaseId: lease.leaseId, reason: 'satellite-drained' });
              } catch (relErr) {
                reportError(relErr, { op: 'dispatch.releaseAfterClaimOnDrain', taskId: task.taskId });
              }
              break;
            }
            const tracker = { leaseId: lease.leaseId, entry: target.entry };
            activeTaskLeases.set(task.taskId, tracker);
            if (target.entry) claimedTargets.add(target.entry);
            claimedPairs.push({ task, lease, tracker, target });
          } catch (err) {
            // Concurrent claim conflict from another satellite is normal; skip cleanly.
            if (err?.code !== 'lease-conflict' && err?.code !== 'conflict') {
              reportError(err, { op: 'dispatch.claimTask', taskId: t.taskId });
            }
          }
        }

        const results = await Promise.all(
          claimedPairs.map(({ task, lease, tracker, target }) => runClaimedTask(task, lease, dispatchActor, tracker, target)),
        );
        return { claimed: claimedPairs.length, results };
      } finally {
        polling = false;
      }
    })());
  }

  async function createHandoffFromSession(params, actor, { admin }) {
    const sourceSessionId = params.sourceSessionId
      ? assertValidBridgeId(params.sourceSessionId, 'sourceSessionId')
      : null;
    const localEntry = sourceSessionId ? hostedSessions.get(sourceSessionId) : null;
    let sourceRec = null;
    if (localEntry) {
      assertSessionAccess(localEntry, actor, { admin });
    } else if (sourceSessionId) {
      sourceRec = await gwState.getSession(sourceSessionId);
      if (!sourceRec) throw new BridgeError('not-found', `Source session not found: ${sourceSessionId}`);
      if (!admin && sourceRec.owner && sourceRec.owner !== actor.principal && sourceRec.metadata?.callerPrincipal !== actor.principal) {
        throw new BridgeError('forbidden', `Refusing handoff creation from session "${sourceSessionId}" owned by another principal`);
      }
    }

    const tailLimit = Number.isInteger(params.transcriptTailLimit) && params.transcriptTailLimit >= 0
      ? Math.min(params.transcriptTailLimit, 100)
      : 20;
    const transcriptTail = localEntry && tailLimit > 0
      ? localEntry.transcript.slice(-tailLimit)
      : [];

    const title = (typeof params.title === 'string' && params.title.trim())
      || localEntry?.title
      || sourceRec?.title
      || `Handoff from ${sourceSessionId || machineId}`;

    const handoffPayload = boundHandoffPayload({
      ...(isPlainObject(params.payload) ? params.payload : {}),
      summary: typeof params.summary === 'string' ? params.summary : (params.payload?.summary || ''),
      nextSteps: typeof params.nextSteps === 'string' ? params.nextSteps : (params.payload?.nextSteps || ''),
      backend: params.backend || localEntry?.backendName || sourceRec?.metadata?.backend || null,
      transcriptTail,
    });

    const allowPrincipals = Array.isArray(params.allowPrincipals)
      ? params.allowPrincipals.map(String).filter(Boolean)
      : [];

    const baton = await gwState.createHandoff({
      handoffId: params.handoffId || null,
      title,
      sourceMachineId: machineId,
      sourceSessionId,
      targetMachineId: params.targetMachineId || null,
      worktreeAssetId: params.worktreeAssetId ?? localEntry?.worktreeAssetId ?? sourceRec?.worktreeAssetId ?? null,
      createdBy: actor.principal,
      payload: handoffPayload,
      ttlSec: params.ttlSec ?? null,
      metadata: {
        ...(isPlainObject(params.metadata) ? params.metadata : {}),
        protocol: BRIDGE_PROTOCOL,
        sourceGeneration: generation,
        callerPrincipal: actor.principal,
        ...(allowPrincipals.length ? { allowPrincipals } : {}),
      },
    });

    if (localEntry && (params.closeSource === true || params.suspendSource === true)) {
      await stopHostedSession(localEntry, {
        status: params.closeSource ? 'closed' : 'suspended',
        reason: `handed-off:${baton.handoffId}`,
      });
    }

    return baton;
  }

  async function resumeHandoffIntoSession(params, actor, { admin = false } = {}) {
    return trackInflight((async () => {
      if (draining || closed) {
        throw new BridgeError('satellite-draining', 'Bridge satellite is draining; cannot resume handoff');
      }
      const handoffId = assertValidBridgeId(params.handoffId, 'handoffId');
      const precheck = await gwState.getHandoff(handoffId);
      if (!precheck) {
        throw new BridgeError('not-found', `Handoff not found: ${handoffId}`);
      }
      const allowedRecipients = Array.isArray(precheck.metadata?.allowPrincipals) ? precheck.metadata.allowPrincipals : [];
      const batonOwner = precheck.metadata?.callerPrincipal || precheck.createdBy || null;
      const authorizedForBaton = admin
        || (batonOwner && batonOwner === actor.principal)
        || (precheck.createdBy && precheck.createdBy === actor.principal)
        || allowedRecipients.includes(actor.principal);
      if (!authorizedForBaton) {
        throw new BridgeError(
          'forbidden',
          `Principal "${actor.principal}" is not authorized to resume handoff "${handoffId}" owned by "${batonOwner || 'unknown'}"`,
        );
      }
      if (hostedSessions.size >= maxSessions) {
        throw new BridgeError('capacity-exceeded', `Bridge satellite reached maxSessions limit (${maxSessions})`);
      }
      const precheckPayload = isPlainObject(precheck.payload) ? precheck.payload : {};
      const resolvedBackend = registry.resolveName(params.backend, precheckPayload.backend || defaultBackend);
      if (!resolvedBackend) {
        throw new BridgeError('no-backend', 'No Bridge session backend is configured on this satellite');
      }

      const newSessionId = params.sessionId
        ? assertValidBridgeId(params.sessionId, 'sessionId')
        : `sess-${randomUUID().slice(0, 12)}`;
      if (hostedSessions.has(newSessionId) || startingSessions.has(newSessionId)) {
        throw new BridgeError('conflict', `Session "${newSessionId}" is already hosted or starting on this satellite`);
      }

      // Step 1: Claim the baton bound to the new successor sessionId.
      const claimed = await gwState.claimHandoff(handoffId, {
        principal: actor.principal,
        machineId,
        sessionId: newSessionId,
      });

      if (draining || closed) {
        throw new BridgeError('satellite-draining', 'Bridge satellite began draining after claiming handoff; baton remains unconsumed');
      }

      // Step 2: Spawn the replacement Bridge session carrying full baton context & worktreeAssetId.
      const batonPayload = isPlainObject(claimed.payload) ? claimed.payload : {};
      const handoffContext = {
        handoffId,
        title: claimed.title,
        sourceMachineId: claimed.sourceMachineId,
        sourceSessionId: claimed.sourceSessionId,
        summary: typeof batonPayload.summary === 'string' ? batonPayload.summary : '',
        nextSteps: typeof batonPayload.nextSteps === 'string' ? batonPayload.nextSteps : '',
        transcriptTail: Array.isArray(batonPayload.transcriptTail) ? batonPayload.transcriptTail : [],
      };
      try {
        await createHostedSession({
          sessionId: newSessionId,
          backend: resolvedBackend,
          title: params.title || claimed.title,
          worktreeAssetId: params.worktreeAssetId ?? claimed.worktreeAssetId ?? null,
          allowPeerPrincipals: params.allowPeerPrincipals,
          handoffContext,
          metadata: {
            ...(isPlainObject(params.metadata) ? params.metadata : {}),
            resumedFromHandoffId: handoffId,
            sourceSessionId: claimed.sourceSessionId,
            sourceMachineId: claimed.sourceMachineId,
          },
        }, actor);
      } catch (err) {
        throw new BridgeError(
          err?.code || 'handoff-resume-failed',
          `Failed to create replacement session "${newSessionId}" after claiming handoff "${handoffId}": ${err?.message || String(err)}`,
          { handoffId, sessionId: newSessionId },
        );
      }

      const entry = hostedSessions.get(newSessionId);
      if (draining || closed || !entry) {
        if (entry) await stopHostedSession(entry, { status: 'closed', reason: 'handoff-aborted-on-drain' });
        throw new BridgeError('satellite-draining', 'Bridge satellite began draining before handoff consumption; baton remains unconsumed');
      }

      // Step 3: Atomically consume the baton in Gateway (strictly session-bound, exactly once).
      let consumed;
      try {
        consumed = await gwState.consumeHandoff(handoffId, {
          principal: actor.principal,
          machineId,
          sessionId: newSessionId,
        });
      } catch (err) {
        if (entry) {
          await stopHostedSession(entry, { status: 'closed', reason: 'handoff-consume-failed' });
        }
        throw err;
      }

      // Seed the ephemeral transcript with the handoff context so `sessions.read` shows full lineage.
      appendTranscript(entry, {
        role: 'handoff',
        handoffId,
        title: consumed.title,
        sourceMachineId: consumed.sourceMachineId,
        sourceSessionId: consumed.sourceSessionId,
        text: batonPayload.summary || consumed.title,
        nextSteps: batonPayload.nextSteps || '',
        payload: batonPayload,
      });

      let initialTurn = null;
      if (typeof params.initialPrompt === 'string' && params.initialPrompt.trim()) {
        initialTurn = await executeTurn(entry, {
          prompt: params.initialPrompt,
          metadata: { resumedFromHandoffId: handoffId },
          activity: 'resuming-handoff',
          timeoutMs: params.timeoutMs,
          wait: params.wait !== false,
        });
      }

      return {
        session: summarizeLocalSession(entry),
        handoff: consumed,
        ...(initialTurn ? { initialTurn } : {}),
      };
    })());
  }

  async function dispatchBridgeRpc(req, actor) {
    try {
      if (!isPlainObject(req) || typeof req.op !== 'string') {
        throw new BridgeError('invalid-input', 'Bridge RPC request must be a JSON object with string "op"');
      }
      const params = req.params === undefined ? {} : req.params;
      if (!isPlainObject(params)) {
        throw new BridgeError('invalid-input', 'Bridge RPC params must be a JSON object');
      }

      const { admin } = authorizeCaller(actor);
      let result;

      switch (req.op) {
        case 'health':
        case 'status':
          result = {
            ok: true,
            service: BRIDGE_SERVICE,
            protocol: BRIDGE_PROTOCOL,
            machineId,
            generation,
            containerId,
            stateless: true,
            draining,
            hostedSessionCount: hostedSessions.size,
            activeTurnCount: activeTurns.size,
            activeTaskCount: activeTaskLeases.size,
            capabilities: satelliteCapabilities,
            backends: registry.list(),
            dispatchEnabled: dispatchCfg.enabled,
          };
          break;

        case 'sessions.create':
          result = await createHostedSession(params, actor);
          break;

        case 'sessions.list': {
          const filter = isPlainObject(params.filter) ? params.filter : {};
          const records = await gwState.listSessions(filter);
          result = records
            .filter(r => admin || !r.owner || r.owner === actor.principal || r.metadata?.callerPrincipal === actor.principal)
            .map(r => {
              const local = hostedSessions.get(r.sessionId);
              return local ? { ...r, ...summarizeLocalSession(local) } : { ...r, hostedLocally: false };
            });
          break;
        }

        case 'sessions.get': {
          const sid = assertValidBridgeId(params.sessionId, 'sessionId');
          const rec = await gwState.getSession(sid);
          const local = hostedSessions.get(sid);
          if (!rec && !local) {
            result = null;
            break;
          }
          if (local) assertSessionAccess(local, actor, { admin });
          else if (!admin && rec.owner && rec.owner !== actor.principal && rec.metadata?.callerPrincipal !== actor.principal) {
            throw new BridgeError('forbidden', `Not authorized to inspect session "${sid}"`);
          }
          result = local ? { ...(rec || {}), ...summarizeLocalSession(local) } : { ...rec, hostedLocally: false };
          break;
        }

        case 'sessions.send': {
          const sid = assertValidBridgeId(params.sessionId, 'sessionId');
          const entry = hostedSessions.get(sid);
          if (!entry) {
            throw new BridgeError('session-not-hosted', `Session "${sid}" is not live on Bridge satellite "${machineId}"`);
          }
          assertSessionAccess(entry, actor, { admin });
          result = await executeTurn(entry, {
            prompt: params.prompt,
            metadata: params.metadata,
            activity: params.activity,
            timeoutMs: params.timeoutMs,
            wait: params.wait !== false,
            idempotencyKey: params.idempotencyKey || null,
          });
          break;
        }

        case 'sessions.read': {
          const sid = assertValidBridgeId(params.sessionId, 'sessionId');
          const entry = hostedSessions.get(sid);
          if (!entry) {
            throw new BridgeError('session-not-hosted', `Session "${sid}" is not live on Bridge satellite "${machineId}"`);
          }
          assertSessionAccess(entry, actor, { admin });
          const sinceSeq = Number.isInteger(params.sinceSeq) && params.sinceSeq > 0 ? params.sinceSeq : 0;
          const limit = Number.isInteger(params.limit) && params.limit > 0 ? params.limit : 100;
          const filtered = entry.transcript.filter(ev => ev.seq > sinceSeq);
          result = {
            sessionId: sid,
            status: entry.status,
            runningTurnId: entry.activeTurn?.turnId ?? null,
            lastSeq: entry.nextSeq - 1,
            events: filtered.slice(0, limit),
            hasMore: filtered.length > limit,
          };
          break;
        }

        case 'sessions.cancel': {
          const sid = assertValidBridgeId(params.sessionId, 'sessionId');
          const entry = hostedSessions.get(sid);
          if (!entry) {
            throw new BridgeError('session-not-hosted', `Session "${sid}" is not live on Bridge satellite "${machineId}"`);
          }
          assertSessionAccess(entry, actor, { admin });
          if (!entry.activeTurn) {
            result = { sessionId: sid, cancelled: false, reason: 'no-active-turn' };
          } else {
            const turnId = entry.activeTurn.turnId;
            await entry.backend.cancel(turnId);
            result = { sessionId: sid, cancelled: true, turnId };
          }
          break;
        }

        case 'sessions.stop': {
          const sid = assertValidBridgeId(params.sessionId, 'sessionId');
          const entry = hostedSessions.get(sid);
          if (!entry) {
            throw new BridgeError('session-not-hosted', `Session "${sid}" is not live on Bridge satellite "${machineId}"`);
          }
          assertSessionAccess(entry, actor, { admin });
          result = await stopHostedSession(entry, {
            status: params.suspend ? 'suspended' : 'closed',
            reason: params.reason || 'stopped-by-caller',
          });
          break;
        }

        case 'messages.send':
          result = await deliverPeerMessage(params, actor, { admin });
          break;

        case 'messages.ask':
          result = await executePeerAsk(params, actor, { admin });
          break;

        case 'dispatch.pollOnce': {
          const satellitePrincipal = extractPrincipalName(connector.principal);
          if (!admin && (!satellitePrincipal || actor.principal !== satellitePrincipal)) {
            throw new BridgeError('forbidden', `Principal "${actor.principal}" requires an admin role (or satellite principal) to trigger dispatch.pollOnce`);
          }
          result = await pollDispatchOnce({ limit: params.limit, actor });
          break;
        }

        case 'handoffs.create':
          result = await createHandoffFromSession(params, actor, { admin });
          break;

        case 'handoffs.resume':
          result = await resumeHandoffIntoSession(params, actor, { admin });
          break;

        default:
          throw new BridgeError('unknown-op', `Unknown Bridge RPC operation: ${req.op}`);
      }

      return { ok: true, result };
    } catch (err) {
      return {
        ok: false,
        code: err?.code || 'bridge-error',
        message: err?.message || String(err),
        ...(err?.detail !== undefined ? { detail: err.detail } : {}),
      };
    }
  }

  function handleInboundStream(gwStream, ctx) {
    const actor = {
      principal: extractPrincipalName(ctx.consumerPrincipal),
      roles: Array.isArray(ctx.consumerPrincipal?.roles)
        ? ctx.consumerPrincipal.roles
        : (Array.isArray(ctx.consumerRoles) ? ctx.consumerRoles : []),
      machineId: ctx.consumerMachineId || null,
    };
    try {
      authorizeCaller(actor);
    } catch (err) {
      return { ok: false, code: err.code || 'forbidden', message: err.message };
    }

    openRpcStreams.add(gwStream);
    let streamClosed = false;

    const sendLine = obj => {
      if (streamClosed) return;
      const encoded = Buffer.from(`${JSON.stringify(obj)}\n`, 'utf8');
      if (encoded.length > MAX_BRIDGE_REPLY_BYTES) {
        const tooLarge = {
          id: obj.id ?? null,
          ok: false,
          code: 'reply-too-large',
          message: `Bridge reply exceeds ${MAX_BRIDGE_REPLY_BYTES} bytes`,
        };
        try { gwStream.write(Buffer.from(`${JSON.stringify(tooLarge)}\n`, 'utf8')); } catch {}
        return;
      }
      try { gwStream.write(encoded); } catch {}
    };

    const parser = createNdjsonLineParser({
      maxLineBytes: MAX_BRIDGE_MESSAGE_BYTES,
      onOversized() {
        if (streamClosed) return;
        sendLine({ id: null, ok: false, code: 'message-too-large', message: `Bridge message exceeds ${MAX_BRIDGE_MESSAGE_BYTES} bytes` });
        streamClosed = true;
        openRpcStreams.delete(gwStream);
        gwStream.end(1009, 'message-too-large');
      },
      onLine(lineBuf) {
        if (streamClosed) return;
        const line = lineBuf.toString('utf8').trim();
        if (!line) return;
        let req;
        try { req = JSON.parse(line); }
        catch (err) {
          sendLine({ id: null, ok: false, code: 'bad-json', message: err.message });
          return;
        }
        const id = req?.id ?? null;
        dispatchBridgeRpc(req, actor).then(reply => {
          sendLine({ id, ...reply });
        });
      },
    });

    gwStream.onData(chunk => {
      if (!streamClosed) parser.push(chunk);
    });
    gwStream.onClose(() => {
      streamClosed = true;
      parser.halt();
      openRpcStreams.delete(gwStream);
    });

    return { ok: true };
  }

  return {
    get machineId() { return machineId; },
    get generation() { return generation; },
    get registered() { return Boolean(connector.connected && registration?.registrationId); },
    get registrationId() { return registration?.registrationId || null; },
    get draining() { return draining; },
    get closed() { return closed; },
    get hostedSessionCount() { return hostedSessions.size; },
    get activeTurnCount() { return activeTurns.size; },
    get registrationId() { return registration?.registrationId ?? null; },
    registry,
    dispatchRpc: dispatchBridgeRpc,
    pollDispatchOnce,

    async start() {
      if (started) return;
      started = true;
      registration = await connector.registerProvider({
        service: BRIDGE_SERVICE,
        role: 'provider',
        generation,
        capabilities: satelliteCapabilities,
        metadata: {
          protocol: BRIDGE_PROTOCOL,
          bridgeInstanceId,
          stateless: true,
          ...(containerId ? { containerId } : {}),
          backends: registry.list().map(b => b.name),
        },
        onStream: handleInboundStream,
        onRegistered: () => Promise.all(trackedSessions()
          .filter(entry => entry.pendingTerminalReport).map(retryTerminalReport)),
      });

      if (dispatchCfg.enabled) {
        dispatchTimer = setInterval(() => {
          if (!draining && !closed) {
            pollDispatchOnce().catch(err => reportError(err, { op: 'dispatch.loop' }));
          }
        }, dispatchCfg.pollIntervalMs);
        dispatchTimer.unref();
      }
    },

    drain({ graceMs = drainGraceMs } = {}) {
      if (drainAttempt) return drainAttempt;
      drainAttempt = drainSatellite(graceMs).finally(() => { drainAttempt = null; });
      return drainAttempt;
    },

    async close() {
      return this.drain({ graceMs: 0 });
    },
  };

  async function drainSatellite(graceMs) {
    if (closed) return { drained: true, remainingSessions: 0 };
    draining = true;
    if (dispatchTimer) {
      clearInterval(dispatchTimer);
      dispatchTimer = null;
    }

    const pendingWork = [...activeTurns, ...inflightOps];
    if (pendingWork.length > 0 && graceMs > 0) {
      let graceTimer = null;
      try {
        await Promise.race([
          Promise.allSettled(pendingWork),
          new Promise(resolveGrace => {
            graceTimer = setTimeout(resolveGrace, graceMs);
            graceTimer.unref();
          }),
        ]);
      } finally {
        if (graceTimer) clearTimeout(graceTimer);
      }
    }

    // Take ownership of unfinished leases before issuing stops so cancellation cannot settle them early.
    const attempted = new Set();
    const stopDrainSessions = async () => {
      for (const [taskId, tracker] of activeTaskLeases) {
        takeDrainLease(taskId, tracker);
      }
      activeTaskLeases.clear();
      const remaining = trackedSessions().filter(entry => entry.backend && !entry.unverifiableStopBlocked && !attempted.has(entry));
      await Promise.allSettled(remaining.map(entry => {
        attempted.add(entry);
        return stopHostedSession(entry, { reason: 'satellite-drained' });
      }));
    };

    await stopDrainSessions();
    if (inflightOps.size > 0) {
      let settleTimer = null;
      try {
        await Promise.race([
          Promise.allSettled([...inflightOps]),
          new Promise(r => { settleTimer = setTimeout(r, 200); settleTimer.unref(); }),
        ]);
      } finally {
        if (settleTimer) clearTimeout(settleTimer);
      }
    }
    await stopDrainSessions();
    await Promise.all([...pendingDrainLeases].map(([taskId, tracker]) => {
      const entry = tracker.entry;
      if (entry ? entry.backendStopped : (tracker.operationFinished || inflightOps.size === 0)) {
        return releaseDrainLease(taskId, tracker);
      }
    }));

    if (hostedSessions.size || startingSessions.size || inflightOps.size || pendingDrainLeases.size) {
      const blocked = !inflightOps.size && !pendingDrainLeases.size
        && trackedSessions().every(entry => entry.unverifiableStopBlocked === true);
      return { drained: false, remainingSessions: hostedSessions.size + startingSessions.size, pendingTaskLeases: pendingDrainLeases.size,
        remainingOperations: inflightOps.size, ...(blocked && { blocked: true, reason: 'bridge-boundary-unverifiable' }) };
    }

    // Retain provider authority until every terminal stop report has been accepted.
    if (registration) {
      try { await registration.deregister(); } catch (err) { reportError(err, { op: 'drain.deregister' }); }
      registration = null;
    }

    for (const st of [...openRpcStreams]) {
      try { st.end(0, 'satellite-drained'); } catch {}
    }
    openRpcStreams.clear();

    if (ownsStateClient) gwState.close();
    closed = true;
    return { drained: true, remainingSessions: 0 };
  }
}
