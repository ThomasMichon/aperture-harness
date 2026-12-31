import { createHash, randomUUID } from 'node:crypto';
import { existsSync, lstatSync, realpathSync, statSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { StringDecoder } from 'node:string_decoder';
import { dirname, join } from 'node:path';
import {
  isAuthorizedHostProvider, selectHostProvider,
  FRAME_CLOSE, FRAME_CONTROL, FRAME_DATA, MAX_DATA_CHUNK_BYTES, PROTOCOL_V1,
  allocateStreamId, assertValidName, assertValidRole, computeWebSocketAccept,
  createLengthPrefixedParser, createWsServerFrameParser, decodeFrame, encodeClose,
  encodeControl, encodeData, encodeWsFrame, packLengthPrefixed,
} from './protocol.mjs';
import {
  GATEWAY_CONTROL_PROTOCOL, GATEWAY_CONTROL_SERVICE, assertVenueSourceAllocatable, createControlPlane, getVenueAllocatorRouting, registerProvisionedVenue,
} from './control-api.mjs';
import {
  GATEWAY_STATE_PROTOCOL, GATEWAY_STATE_SERVICE, canActorWriteState, configuredMachineOwnerAllows, createGatewayStateStreamSession, isAdminActor,
} from './state-service.mjs';
import { canReclaimSessionQueue, createGatewayStateStore, isGatewayStateId, StateStoreError } from './state-store.mjs';
import { hasSupportedAhpSchema } from './state-ahp.mjs';
import { createForgeAdapterRegistry } from './forge-adapters.mjs';
import { openForgeStore } from './forge-store.mjs';
import { readRecoveryState, resolveAgentQueueStorePath, UNREADABLE_RECOVERY_STATE } from './authority-store-paths.mjs';
import { openResourceFence } from './resource-fence.mjs';
import { openWriteBroker } from './write-broker.mjs';
import { ComputeCreateNotSentError, openComputePoolStore } from './compute-pools.mjs';
import { AUTONOMOUS_OCI_ENGINES, computeWorktreeBranch, createLocalOciDriver } from './autonomous-compute.mjs';
import { createArtifactApiHandler, openArtifactStore } from './artifact-store.mjs';
import { AgendaSchedulerError, openAgendaScheduler } from './agenda-scheduler.mjs';
import { openAgentQueueStore, withAgentQueueReader } from './agent-queues.mjs';
import { openRoutinesAndInboxStore, withStewardRoutineReader } from './routines-and-inbox.mjs';
import { openForumStore } from './forum-store.mjs';
import { openRoutingIntakeStore, withRoutingIntakeReader } from './routing-intake.mjs';
import {
  createKnowledgeDistiller,
  createModeratorCoordinator,
  createStatelessRouter,
} from './router-moderator-distiller.mjs';
import { openWorkingWiki } from './working-wiki.mjs';
import { createBrowserAuthHandler } from './browser-auth.mjs';
import { dirname as dirnamePath, join as joinPath, resolve as resolvePath } from 'node:path';
import { createWs101SubprotocolInjector, renderObservatoryHtml } from './web-ui.mjs';

// Aperture Gateway Tunnel Hub (container-ready, zero external dependencies).
// Providers—including authoritative services co-located on the Gateway host—dial in and
// broadcast typed capabilities (`service`, `role`, `machineId`, `generation`).
// Consumers open named streams without static ports; higher generations take new streams
// immediately while active streams on older generations drain cleanly.

const VALID_HEALTHZ_MODES = new Set(['full', 'minimal']);
const MAX_VAULT_RESPONSE_BYTES = 128 * 1024;

export function createGatewayHub({
  verifyAuth,
  browserAuth = null,
  tls = null,
  heartbeatTimeoutMs = 90_000,
  path = '/gw',
  healthzMode = 'full',
  stateStore = null,
  statePath = null,
  stateBackupDir = null,
  artifactStore = null,
  artifactStoreDir = null,
  forgeStore = null,
  forgeStorePath = null,
  forgeAdapterRegistry = null,
  forgeAccountBindings = {},
  forgeVaultService = 'vault',
  forgeVaultRole = null,
  forgeVaultMachineId = null,
  forgeAllowOfflineSimulation = false,
  computePoolStore = null,
  computePoolStorePath = null,
  getComputeDriver = null,
  refreshProjectedVenue = null,
  reloadHostProvider = null,
  createOciDriver = createLocalOciDriver,
  agendaScheduler = null,
  agendaStorePath = null,
  recoveryStatePath = null,
  routinesStore = null,
  routinesStorePath = null,
  forumStore = null,
  forumStorePath = null,
  agentQueueStore = null,
  agentQueueStorePath = null,
  routingIntakeStore = null,
  routingIntakeStorePath = null,
  steeringDecisionHandlers,
  workingWiki = null,
  workingWikiDir = null,
  statelessRouter = null,
  askDecisionHostFn = null,
  moderatorCoordinator = null,
  commitAgendaProposalFn = null,
  archiveSweepThreadFn = null,
  emitPlanSweepCardFn = null,
  listSweepThreadsFn = null,
  moderatorSweepIntervalMs = 60 * 60_000,
  emitPromotionCardFn = null,
  getQuotaPressureLevel = null,
  knowledgeDistiller = null,
  statePolicy = {},
  providerPolicy = {},
  hubMachineId = 'gateway-hub',
  hubGeneration = 1,
  closeStateStore = null,
  onStateError = null,
  resourceFence = null,
  resourceFencePath = null,
  writeBroker = null,
  writeBrokerPath = null,
  executeBrokerWrite = null,
  providerExecutors = null,
  verifyHostRelease = null,
  requireAuthorityActivation = false,
} = {}) {
  if (typeof verifyAuth !== 'function') {
    throw new Error('createGatewayHub requires a pluggable verifyAuth callback');
  }
  if (!VALID_HEALTHZ_MODES.has(healthzMode)) {
    throw new Error(`Invalid healthzMode "${healthzMode}": expected "full" or "minimal"`);
  }
  const canonicalizeDbIdentity = (rawPath) => {
    const abs = resolvePath(rawPath);
    let cursor = abs;
    const tail = [];
    while (!existsSync(cursor)) {
      const parent = dirnamePath(cursor);
      if (parent === cursor) break;
      tail.unshift(cursor.slice(parent.length).replace(/^[/\\]+/u, ''));
      cursor = parent;
    }
    const base = existsSync(cursor) ? realpathSync(cursor) : cursor;
    const resolved = tail.length > 0 ? joinPath(base, ...tail) : base;
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  if (
    typeof resourceFencePath === 'string' && resourceFencePath.trim() && resourceFencePath !== ':memory:'
    && typeof writeBrokerPath === 'string' && writeBrokerPath.trim() && writeBrokerPath !== ':memory:'
  ) {
    if (canonicalizeDbIdentity(resourceFencePath) === canonicalizeDbIdentity(writeBrokerPath)) {
      throw new Error('resourceFencePath and writeBrokerPath must refer to distinct SQLite database paths');
    }
  }
  if (routinesStorePath !== null && (typeof routinesStorePath !== 'string' || !routinesStorePath.trim()
    || routinesStorePath.includes('\0') || routinesStorePath.trim() === ':memory:')) {
    throw new Error('routinesStorePath must be a non-empty file path');
  }
  if (routingIntakeStorePath !== null && (typeof routingIntakeStorePath !== 'string' || !routingIntakeStorePath.trim()
    || routingIntakeStorePath.includes('\0') || routingIntakeStorePath.trim() === ':memory:')) {
    throw new Error('routingIntakeStorePath must be a non-empty file path');
  }
  if (!Number.isSafeInteger(moderatorSweepIntervalMs) || moderatorSweepIntervalMs < 1) {
    throw new Error('moderatorSweepIntervalMs must be a positive integer');
  }
  const browserAuthHandler = createBrowserAuthHandler(browserAuth);

  // Refuse startup if an interrupted restore publication journal exists in the target state/recovery dir!
  for (const checkPath of [statePath, stateStore?.statePath, recoveryStatePath, artifactStoreDir, workingWikiDir, forumStorePath,
    routinesStorePath, agendaStorePath, agentQueueStorePath, routingIntakeStorePath]) {
    if (!checkPath) continue;
    const candidateDirs = [dirname(checkPath), checkPath];
    for (const d of candidateDirs) {
      const marker = join(d, '.restore-transition.json');
      if (existsSync(marker)) {
        throw new Error(`Refusing Gateway Hub startup: incomplete restore transition journal "${marker}" detected; recover or quarantine before starting`);
      }
    }
  }

  const ownsStateStore = !stateStore && Boolean(statePath);
  const activeStateStore = stateStore || (statePath
    ? createGatewayStateStore({
      statePath,
      backupDir: stateBackupDir,
      isAutonomyPaused: () => Boolean(readLiveRecoveryState()?.unattendedAutonomyPaused),
    })
    : null);
  const shouldCloseStore = closeStateStore ?? ownsStateStore;
  const ownsResourceFence = !resourceFence && Boolean(resourceFencePath);
  const ownsWriteBroker = !writeBroker && Boolean(writeBrokerPath);
  const authoritySchemaWarnings = [];
  const safeOpenAuthorityDb = (kind, opener, dbPath) => {
    try {
      return opener(dbPath);
    } catch (err) {
      if (/Unsupported .* schemaVersion/iu.test(err?.message || '')) {
        authoritySchemaWarnings.push({ component: kind, dbPath, message: err.message });
        return null;
      }
      throw err;
    }
  };
  let retiring = false;
  let authorityReady = !requireAuthorityActivation;
  let brokerRecoveryReady = !requireAuthorityActivation;
  const isStateRestricted = () => Boolean(retiring || activeStateStore?.standby || activeStateStore?.readOnly);
  let authorityTransitionError = null;
  const openLocalResourceFence = path => openResourceFence(path, { localMachineId: hubMachineId });
  // Defer opening file-backed fence/broker handles while in standby or read-only mode so a promoted
  // successor Hub opens them at the latest persisted incarnation and read-only Hubs never mutate them!
  let activeResourceFence = resourceFence || (resourceFencePath && authorityReady && !isStateRestricted() ? safeOpenAuthorityDb('resource-fence', openLocalResourceFence, resourceFencePath) : null);
  let activeWriteBroker = writeBroker || (writeBrokerPath && authorityReady && !isStateRestricted() ? safeOpenAuthorityDb('write-broker', openWriteBroker, writeBrokerPath) : null);

  const isAuthorityAligned = () => {
    if (activeResourceFence && activeWriteBroker) {
      return activeResourceFence.authorityIncarnation === activeWriteBroker.authorityIncarnation;
    }
    return true;
  };
  const isAuthorityRestricted = () => isStateRestricted()
    || !authorityReady
    || Boolean(authorityTransitionError)
    || authoritySchemaWarnings.length > 0
    || !isAuthorityAligned();

  const hasBrokerExecutor = operation => typeof executeBrokerWrite === 'function'
    || Boolean(providerExecutors && Object.hasOwn(providerExecutors, operation) && typeof providerExecutors[operation] === 'function');

  async function runBrokerProviderWrite(writeReq, actor) {
    if (typeof executeBrokerWrite === 'function') {
      return await executeBrokerWrite(writeReq, actor);
    }
    if (hasBrokerExecutor(writeReq.operation)) {
      return await providerExecutors[writeReq.operation](writeReq, actor);
    }
    throw new Error('No Gateway provider executor configured');
  }
  const listSweepThreads = listSweepThreadsFn ?? activeStateStore?.listThreads?.bind(activeStateStore);
  if (browserAuthHandler && !activeStateStore) {
    throw new Error('browserAuth requires a Gateway stateStore (statePath or stateStore) to serve /ui and /api/v1/*');
  }

  const ownsArtifactStore = !artifactStore && Boolean(artifactStoreDir);
  const activeArtifactStore = artifactStore || (artifactStoreDir ? openArtifactStore(artifactStoreDir) : null);
  const ownsForgeStore = !forgeStore && Boolean(forgeStorePath);
  const resolveHubVaultCredential = async ({ bindingId, repoKey, forgeKind, instance, targetUrl, actor, signal }) => {
    signal?.throwIfAborted();
    if (!actor?.principal) {
      throw Object.assign(new Error('An authenticated Gateway principal is required for forge credential resolution'), { code: 'forbidden' });
    }
    const candidates = listProviders({
      service: forgeVaultService || 'vault',
      ...(forgeVaultRole ? { role: forgeVaultRole } : {}),
      ...(forgeVaultMachineId ? { machineId: forgeVaultMachineId } : {}),
    });
    const target = candidates.find(({ machineId }) => isMachineAuthorizedForPrincipal({ ...actor, machineId }).ok);
    if (!target) {
      const err = new Error(`No registered Vault provider "${forgeVaultService || 'vault'}" available on Gateway Hub for "${bindingId}" (${repoKey})`);
      err.code = candidates.length ? 'forbidden' : 'vault-credential-unavailable';
      throw err;
    }
    const opened = await openHubStream({
      service: target.service,
      role: target.role,
      machineId: target.machineId,
      actor,
      signal,
      timeoutMs: 5000,
      maxBufferedBytes: MAX_VAULT_RESPONSE_BYTES,
    });
    if (!opened?.ok || !opened.stream) {
      const err = new Error(opened?.message || `Vault provider "${target.machineId}" rejected stream open for "${bindingId}"`);
      err.code = opened?.code || 'vault-credential-unavailable';
      throw err;
    }
    const { stream } = opened;
    return await new Promise((resolveCred, rejectCred) => {
      const decoder = new StringDecoder('utf8');
      let buf = '';
      let replyBytes = 0;
      let settled = false;
      const done = (fn, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        try { stream.end?.(0, 'vault-done'); } catch {}
        fn(val);
      };
      const timer = setTimeout(() => {
        const err = new Error(`Timed out resolving Vault binding "${bindingId}" via Hub provider "${target.machineId}"`);
        err.code = 'vault-credential-unavailable';
        done(rejectCred, err);
      }, 5000);
      timer.unref();
      const abort = () => done(rejectCred, signal.reason);
      if (signal?.aborted) return abort();
      signal?.addEventListener('abort', abort, { once: true });
      stream.onData((chunk) => {
        if (settled) return;
        replyBytes += chunk.byteLength;
        if (replyBytes > MAX_VAULT_RESPONSE_BYTES) {
          done(rejectCred, Object.assign(new Error('Vault credential response exceeds 128 KiB'), { code: 'vault-response-too-large' }));
          return;
        }
        buf += decoder.write(Buffer.from(chunk));
        const nl = buf.indexOf('\n');
        if (nl === -1) return;
        const line = buf.slice(0, nl).trim();
        try {
          const reply = JSON.parse(line);
          if (!reply?.ok || typeof reply?.token !== 'string' || !reply.token.trim()) {
            const err = new Error(reply?.error || reply?.message || `Vault provider rejected credential lookup for "${bindingId}"`);
            err.code = reply?.code || 'vault-credential-unavailable';
            if (typeof reply?.hint === 'string') err.detail = { hint: reply.hint };
            done(rejectCred, err);
            return;
          }
          done(resolveCred, {
            token: reply.token.trim(),
            scheme: reply.scheme || null,
            authorization: reply.authorization || null,
            username: reply.account || reply.username || null,
            identityId: reply.identityId || null,
          });
        } catch (parseErr) {
          done(rejectCred, parseErr);
        }
      });
      stream.onClose(info => {
        if (info?.reason === 'vault-response-too-large') {
          done(rejectCred, Object.assign(new Error('Vault credential response exceeds 128 KiB'), { code: 'vault-response-too-large' }));
          return;
        }
        const err = new Error(`Vault provider stream closed before returning credential for "${bindingId}"`);
        err.code = 'vault-credential-unavailable';
        done(rejectCred, err);
      });
      stream.write(Buffer.from(`${JSON.stringify({
        op: 'token',
        bindingId,
        targetUrl: targetUrl || null,
        repoKey,
        forgeKind,
        instance,
      })}\n`, 'utf8'));
    });
  };
  const effectiveForgeAdapterRegistry = forgeAdapterRegistry || (forgeStorePath && !forgeAllowOfflineSimulation
    ? createForgeAdapterRegistry({
        accountBindings: forgeAccountBindings,
        resolveVaultCredential: resolveHubVaultCredential,
      })
    : null);
  let activeForgeStore = forgeStore;
  let forgeStoreError = null;
  let forgeRetiring = false;
  function getForgeStore() {
    if (activeForgeStore || forgeRetiring || forgeStoreError || !forgeStorePath || !activeStateStore
        || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) return activeForgeStore;
    try {
      activeForgeStore = activeStateStore.withWriterLease(checkWriterLease => openForgeStore(forgeStorePath, {
        adapterRegistry: effectiveForgeAdapterRegistry,
        accountBindings: forgeAccountBindings,
        allowOfflineSimulation: Boolean(forgeAllowOfflineSimulation),
        checkWriterLease,
      }));
      activeForgeStore.bindGatewayState(activeStateStore, { getForumStore });
    } catch (err) {
      forgeStoreError = {
        code: err.code === 'unsupported-schema' ? 'unsupported-schema' : 'forge-unavailable',
        message: 'Forge store could not be opened; check Gateway diagnostics',
      };
      reportStateError(err, { op: 'forge.open' });
    }
    return activeForgeStore;
  }
  if (forgeStore) forgeStore.bindGatewayState?.(activeStateStore, { getForumStore });
  else getForgeStore();

  const ownsComputePoolStore = !computePoolStore && Boolean(computePoolStorePath);
  let activeComputePoolStore = computePoolStore;
  let computeOpenError = null;
  if (ownsComputePoolStore) {
    try {
      activeComputePoolStore = openComputePoolStore(computePoolStorePath);
    } catch (err) {
      computeOpenError = {
        status: 'unavailable',
        code: err instanceof StateStoreError ? err.code : 'compute-store-open-failed',
      };
      reportStateError(err, { op: 'openComputePoolStore', ...computeOpenError });
    }
  }
  const computeHealth = () => computeOpenError || { status: activeComputePoolStore ? 'available' : 'unconfigured' };
  const agendaStatePath = activeStateStore?.statePath || statePath;
  const resolvedAgendaPath = agendaStorePath || (agendaStatePath ? `${agendaStatePath}.agenda.sqlite` : null);
  let activeAgendaScheduler = agendaScheduler;
  let agendaUnavailable = null;
  let configureAgendaDeadlines = null;
  let stopAgendaDeadlines = null;
  const captureAgendaWriterFence = activeStateStore?.captureWriterFence;
  const isAgendaRecoveryPaused = () => Boolean(activeStateStore?.autonomyPaused || readLiveRecoveryState()?.unattendedAutonomyPaused);
  if (captureAgendaWriterFence) activeAgendaScheduler?.configureWriterFence(captureAgendaWriterFence);
  activeAgendaScheduler?.configureAutonomyPause?.(isAgendaRecoveryPaused);

  function reportAgendaUnavailable(error) {
    reportStateError(error, { store: 'agenda' });
    if (error.code !== 'concurrent-writer') {
      agendaUnavailable = error instanceof AgendaSchedulerError && error.code === 'unsupported-schema'
        ? error : new AgendaSchedulerError('agenda-unavailable', 'Agenda store could not be opened; other Gateway operations remain available');
    }
  }

  function openAgendaIfWritable() {
    if (activeAgendaScheduler || agendaUnavailable || !resolvedAgendaPath || activeStateStore?.standby || activeStateStore?.readOnly) return;
    try {
      activeAgendaScheduler = openAgendaScheduler(resolvedAgendaPath, {
        captureWriterFence: captureAgendaWriterFence, isAutonomyPaused: isAgendaRecoveryPaused,
      });
      configureAgendaDeadlines?.();
    } catch (error) {
      reportAgendaUnavailable(error);
    }
  }
  openAgendaIfWritable();
  const ownsAgendaScheduler = !agendaScheduler;
  const derivedStatePath = statePath || activeStateStore?.statePath || null;
  const resolvedRoutinesPath = routinesStorePath || routinesStore?.dbPath || (derivedStatePath ? `${derivedStatePath}.routines.sqlite` : null);
  const ownsRoutinesStore = !routinesStore && Boolean(resolvedRoutinesPath);
  let activeRoutinesStore = routinesStore || null;
  const writerAuthority = {
    assertWritable: () => activeStateStore.assertWritable(),
    withWriterFence: write => activeStateStore.withWriterFence ? activeStateStore.withWriterFence(write) : write(),
  };
  if (activeStateStore) activeRoutinesStore?.bindWriterAuthority?.(writerAuthority);
  let routinesReader = null;
  let routinesClosing = false;
  const routinesOpenRetry = new Map();
  function getRoutinesStore(create = true) {
    if (routinesClosing || !activeStateStore || activeStateStore.closed) return null;
    const readOnly = activeStateStore.readOnly || activeStateStore.standby;
    const existing = readOnly ? routinesReader : activeRoutinesStore;
    if (existing || !resolvedRoutinesPath) return existing;
    if ((readOnly || !create) && !existsSync(resolvedRoutinesPath)) return null;
    const retry = routinesOpenRetry.get(readOnly);
    if (retry && Date.now() < retry.after) return null;
    try {
      const store = openRoutinesAndInboxStore(resolvedRoutinesPath, { readOnly, writerAuthority });
      routinesOpenRetry.delete(readOnly);
      if (readOnly) routinesReader = store;
      else {
        activeRoutinesStore = store;
        routinesReader?.close();
        routinesReader = null;
      }
      return store;
    } catch (err) {
      const delay = Math.min((retry?.delay ?? 250) * 2, 30_000);
      routinesOpenRetry.set(readOnly, { delay, after: Date.now() + delay });
      reportStateError(err, { subsystem: 'routines-store' });
      return null;
    }
  }
  function getRoutinesStoreForInspection() {
    const store = getRoutinesStore(false);
    if (store) return store;
    if (!routinesStore && !resolvedRoutinesPath) return null;
    if (!routinesStore && resolvedRoutinesPath) {
      try { statSync(resolvedRoutinesPath); }
      catch (err) {
        if (err?.code === 'ENOENT') return null;
      }
    }
    throw new StateStoreError('routines-store-unavailable', 'The routines database cannot be inspected');
  }
  const persistentStatePath = activeStateStore?.statePath || statePath;
  const resolvedAgentQueuePath = resolveAgentQueueStorePath(persistentStatePath, agentQueueStorePath);
  const ownsAgentQueueStore = !agentQueueStore && Boolean(resolvedAgentQueuePath);
  let activeAgentQueueStore = agentQueueStore;
  if (activeStateStore?.withWriterLease) activeAgentQueueStore?.bindWriterLease?.(activeStateStore.withWriterLease);
  let agentQueueStoreError = null;
  let agentQueueOpenRetry = null;
  let scanQueueOrphans = Boolean(agentQueueStore);
  let recoveringQueueOrphans = false;
  const pendingQueueReclaims = new Map();
  function deferQueueReclaim(sessionId, principal, reason, err) {
    if (agentQueueStoreError?.code === 'unsupported-schema') return;
    if (!activeAgentQueueStore && !agentQueueStoreError && !activeStateStore?.standby) return;
    const prior = pendingQueueReclaims.get(sessionId);
    const delay = Math.min((prior?.delay ?? 0) * 2 || 250, 30_000);
    pendingQueueReclaims.set(sessionId, { principal, reason, delay, after: Date.now() + delay });
    if (err) reportStateError(err, { op: 'agents.queue.recover', sessionId });
  }
  function retryQueueReclaims(excludeSessionId) {
    if (recoveringQueueOrphans || !activeAgentQueueStore || !controlPlane) return;
    recoveringQueueOrphans = true;
    const needsReclaim = (sessionId, session) => canReclaimSessionQueue(session)
      || (session?.createdAt && hasSupportedAhpSchema(session)
        && activeAgentQueueStore.hasStaleBindings(sessionId, session.createdAt));
    try {
      if (scanQueueOrphans) {
        for (const sessionId of activeAgentQueueStore.listBoundSessionIds()) {
          if (sessionId === excludeSessionId) continue;
          const session = activeStateStore?.getSession(sessionId);
          if (needsReclaim(sessionId, session) && !pendingQueueReclaims.has(sessionId)) {
            pendingQueueReclaims.set(sessionId, { principal: hubMachineId, reason: 'session-closed', after: 0 });
          }
        }
        scanQueueOrphans = false;
      }
      for (const [sessionId, retry] of pendingQueueReclaims) {
        if (sessionId === excludeSessionId || retry.after > Date.now()) continue;
        const session = activeStateStore?.getSession(sessionId);
        if (!needsReclaim(sessionId, session)) {
          continue;
        }
        try {
          const result = controlPlane.reclaimSessionQueue(session ?? { sessionId }, retry.principal, retry.reason, { retry: false });
          if (result) pendingQueueReclaims.delete(sessionId);
        } catch (err) { deferQueueReclaim(sessionId, retry.principal, retry.reason, err); }
      }
    } catch (err) {
      reportStateError(err, { op: 'agents.queue.recover' });
    } finally { recoveringQueueOrphans = false; }
  }
  function getAgentQueueStore({ create = true, excludeSessionId = null } = {}) {
    if (activeStateStore?.standby || activeStateStore?.readOnly || activeStateStore?.closed) return null;
    if (activeAgentQueueStore) {
      retryQueueReclaims(excludeSessionId);
      return activeAgentQueueStore;
    }
    if (!ownsAgentQueueStore || agentQueueStoreError?.code === 'unsupported-schema'
      || (agentQueueOpenRetry && Date.now() < agentQueueOpenRetry.after)) return null;
    create ||= agentQueueOpenRetry?.create === true;
    try {
      if (!create) {
        try { lstatSync(resolvedAgentQueuePath); }
        catch (err) { if (err.code === 'ENOENT') return null; throw err; }
      }
      activeAgentQueueStore = openAgentQueueStore(resolvedAgentQueuePath, { withWriterLease: activeStateStore?.withWriterLease });
      agentQueueOpenRetry = null;
      agentQueueStoreError = null;
      scanQueueOrphans = true;
    } catch (err) {
      agentQueueStoreError = err.code === 'unsupported-schema'
        ? { code: err.code, message: err.message }
        : { code: 'agent-queue-unavailable', message: 'Agent queue store could not be opened; check Gateway diagnostics' };
      if (err.code === 'unsupported-schema') {
        agentQueueOpenRetry = null;
      } else {
        const delay = Math.min((agentQueueOpenRetry?.delay ?? 0) * 2 || 250, 30_000);
        agentQueueOpenRetry = { delay, after: Date.now() + delay, create };
      }
      reportStateError(err, { op: 'agents.queue.open' });
      return null;
    }
    retryQueueReclaims(excludeSessionId);
    return activeAgentQueueStore;
  }
  const resolvedForumPath = forumStorePath || (persistentStatePath ? `${persistentStatePath}.forum.sqlite` : null);
  const ownsForumStore = !forumStore && Boolean(resolvedForumPath);
  let activeForumStore = forumStore;
  let forumStoreError = null;
  function getForumStore() {
    return activeForumStore || (!forumStoreError ? initializeForumStore() : null);
  }
  function initializeForumStore() {
    if (!ownsForumStore || activeForumStore || activeStateStore?.standby || activeStateStore?.readOnly) return activeForumStore;
    try {
      const open = () => openForumStore(resolvedForumPath);
      activeForumStore = activeStateStore?.withWriterLease ? activeStateStore.withWriterLease(open) : open();
      forumStoreError = null;
    } catch (err) {
      forumStoreError = err.code === 'unsupported-schema'
        ? { code: err.code, message: err.message }
        : { code: 'forum-unavailable', message: 'Forum store could not be opened; check Gateway diagnostics' };
      reportStateError(err, { op: 'forum.open' });
    }
    if (activeStateStore?.withWriterLease) activeForumStore?.bindWriterLease?.(activeStateStore.withWriterLease);
    return activeForumStore;
  }
  if (activeStateStore?.withWriterLease) activeForumStore?.bindWriterLease?.(activeStateStore.withWriterLease);
  initializeForumStore();
  const resolvedIntakePath = routingIntakeStorePath || (persistentStatePath ? `${persistentStatePath}.intake.sqlite` : null);
  const ownsIntakeStore = !routingIntakeStore && Boolean(resolvedIntakePath);
  let activeRoutingIntakeStore = routingIntakeStore;
  let routingIntakeStoreError = null;
  if (activeStateStore?.withWriterLease) activeRoutingIntakeStore?.bindWriterLease?.(activeStateStore.withWriterLease);
  function getRoutingIntakeStore() {
    if (activeRoutingIntakeStore || routingIntakeStoreError || !ownsIntakeStore
      || !activeStateStore || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) return activeRoutingIntakeStore;
    try {
      const withWriterLease = activeStateStore.withWriterLease;
      const open = () => openRoutingIntakeStore(resolvedIntakePath, { withWriterLease });
      activeRoutingIntakeStore = withWriterLease ? withWriterLease(open) : open();
    } catch (err) {
      if (err.code !== 'concurrent-writer') {
        routingIntakeStoreError = err.code === 'unsupported-schema'
          ? { code: err.code, message: err.message }
          : { code: 'intake-unavailable', message: 'Routing intake store could not be opened; check Gateway diagnostics' };
      }
      reportStateError(err, { op: 'intake.open' });
    }
    return activeRoutingIntakeStore;
  }
  const defaultAskDecisionHostFn = async ({ task, payload, actor = null, stateless, transcript }) => {
    const callerActor = actor || { principal: hubMachineId, roles: ['admin'] };
    const allowedByActor = (machineId) => {
      if (!Array.isArray(callerActor.allowedMachines) || callerActor.allowedMachines.length === 0 || callerActor.allowedMachines.includes('*')) {
        return true;
      }
      return callerActor.allowedMachines.includes(machineId);
    };
    // Target the structured Host control service (`ahp-host-control` or configured controlService), NEVER raw TCP tunnels!
    const supportsDecision = p => p.capabilities.includes('ahp-host-control/1') && p.capabilities.includes('ahp-host-decision/1');
    const controlCandidates = listProviders()
      .filter(p => p.service === 'ahp-host-control' || supportsDecision(p))
      .filter(p => allowedByActor(p.machineId) && isMachineAuthorizedForPrincipal({
        machineId: p.machineId,
        principal: callerActor.principal,
        roles: Array.isArray(callerActor.roles) ? callerActor.roles : [],
        allowedMachines: Array.isArray(callerActor.allowedMachines) ? callerActor.allowedMachines : null,
      }).ok);
    const prov = controlCandidates.find(supportsDecision) || controlCandidates[0];
    if (!prov) {
      const error = new StateStoreError('not-found', 'No authorized live AHP Host control service registered for stateless decision.ask routing');
      error.routingNotStarted = true;
      throw error;
    }
    const opened = await openHubStream({
      service: prov.service,
      role: prov.role,
      machineId: prov.machineId,
      actor: callerActor,
      timeoutMs: 10_000,
    });
    if (!opened?.ok) {
      const error = new StateStoreError(opened?.code || 'decision-unavailable', opened?.message || 'AHP Host rejected decision.ask stream');
      error.routingNotStarted = true;
      throw error;
    }
    const MAX_DECISION_REPLY_BYTES = 64 * 1024;
    return new Promise((resolveCall, rejectCall) => {
      let settled = false;
      const chunks = [];
      let totalBytes = 0;
      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(t);
        try { opened.stream.end(0, 'done'); } catch {}
        if (err) rejectCall(err);
        else resolveCall(val);
      };
      const t = setTimeout(() => finish(new Error('decision.ask host RPC timed out')), 15_000);
      t.unref();
      opened.stream.onData(buf => {
        if (settled) return;
        const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
        totalBytes += b.length;
        if (totalBytes > MAX_DECISION_REPLY_BYTES) {
          finish(new Error(`decision.ask host reply exceeded ${MAX_DECISION_REPLY_BYTES} bytes`));
          return;
        }
        chunks.push(b);
        if (b.includes(0x0a)) {
          const text = Buffer.concat(chunks).toString('utf8');
          const nl = text.indexOf('\n');
          try {
            const parsed = JSON.parse(text.slice(0, nl).trim());
            if (parsed?.ok === false) {
              const code = typeof parsed.code === 'string' && parsed.code ? parsed.code : 'host-error';
              finish(new StateStoreError(code, parsed.message || 'decision.ask failed'));
            } else finish(null, parsed?.result !== undefined ? parsed.result : parsed);
          } catch {
            finish(new Error('Invalid JSON from decision.ask AHP Host'));
          }
        }
      });
      opened.stream.onClose(() => { if (!settled) finish(new Error('decision.ask stream closed without reply')); });
      try {
        opened.stream.write(Buffer.from(`${JSON.stringify({ op: 'decision.ask', task, payload, stateless, transcript })}\n`, 'utf8'));
      } catch (err) {
        finish(err);
      }
    });
  };
  const askHost = typeof askDecisionHostFn === 'function' ? askDecisionHostFn : defaultAskDecisionHostFn;
  const activeStatelessRouter = statelessRouter || createStatelessRouter({
    askHostFn: args => {
      openAgendaIfWritable();
      if (agendaUnavailable) throw agendaUnavailable;
      if (activeAgendaScheduler) return activeAgendaScheduler.runRoutingInference(() => askHost(args), {
        workClass: args.workClass, threadId: args.threadId,
        resolveThread: id => {
          const forum = activeForumStore || (!forumStoreError ? initializeForumStore() : null);
          if (!forum && resolvedForumPath) {
            throw new StateStoreError(forumStoreError?.code || 'forum-unavailable', 'Forum budget cannot be checked for model routing');
          }
          return forum?.getThread(id);
        },
      });
      if (resolvedAgendaPath) throw new StateStoreError('agenda-unavailable', 'Agenda cannot reserve spend for model routing');
      return askHost(args);
    },
  });
  const activeModeratorCoordinator = moderatorCoordinator || (activeStateStore
    ? createModeratorCoordinator({
      router: activeStatelessRouter,
      commitProposalFn: commitAgendaProposalFn ?? (({ kind }) => {
        throw new StateStoreError('unsupported-mutation', `Cannot commit Agenda mutation "${kind}": no Forum/Agenda transaction backend is configured`);
      }),
    })
    : null);
  const assertDistillerWritable = () => {
    if (!activeStateStore || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) {
      throw new StateStoreError('standby-writer', 'Gateway state store is not writable; refusing Working Wiki distillation write');
    }
    if (typeof activeStateStore.assertWritable === 'function') activeStateStore.assertWritable();
  };
  const distillationJobStore = activeStateStore?.statePath && typeof activeStateStore.queueDistillationJob === 'function'
    ? activeStateStore
    : null;
  const makeDistiller = (wiki) => createKnowledgeDistiller({
    workingWiki: wiki,
    jobStore: distillationJobStore,
    assertWritableFn: assertDistillerWritable,
    emitPromotionCardFn: emitPromotionCardFn ?? (activeStateStore?.publishPromotionNomination
      ? (card) => activeStateStore.publishPromotionNomination(card)
      : null),
  });
  let lazyKnowledgeDistiller = knowledgeDistiller;
  const derivedWikiDir = workingWikiDir || (statePath ? `${statePath}.working-wiki` : (activeStateStore?.statePath ? `${activeStateStore.statePath}.working-wiki` : null));
  function getEffectiveKnowledgeDistiller() {
    if (lazyKnowledgeDistiller) return lazyKnowledgeDistiller;
    if (!workingWiki && !derivedWikiDir) return null;
    try {
      lazyKnowledgeDistiller = makeDistiller(workingWiki || openWorkingWiki(derivedWikiDir));
      return lazyKnowledgeDistiller;
    } catch (err) {
      reportStateError(err, { subsystem: 'working-wiki' });
      return null;
    }
  }
  const resolveArtifactScope = (actor) => {
    const raw = typeof actor.scopeKey === 'string' && actor.scopeKey.length > 0
      ? `scope:${actor.scopeKey}`
      : `principal:${String(actor.principal || 'default')}`;
    // Canonicalize every identity through the same SHA-256 encoding so raw and hashed forms can never collide.
    return `id:${createHash('sha256').update(raw, 'utf8').digest('hex')}`;
  };
  const handleArtifactsHttp = activeArtifactStore
    ? createArtifactApiHandler(activeArtifactStore, {
      authenticate: async (req) => {
        const isMutation = req.method !== 'GET' && req.method !== 'HEAD';
        const authRes = await authenticateHttpActor(req, {
          requireCsrf: isMutation,
          requireSameOrigin: isMutation,
        });
        if (!authRes.ok) {
          if (authRes.status === 403) {
            return { forbidden: true, error: authRes.message || 'Forbidden' };
          }
          return null;
        }
        if (Array.isArray(statePolicy?.allowedPrincipals) && statePolicy.allowedPrincipals.length > 0) {
          if (!statePolicy.allowedPrincipals.includes(authRes.actor.principal)) {
            return {
              forbidden: true,
              error: `Principal "${authRes.actor.principal}" is not in gateway-state allowedPrincipals`,
            };
          }
        }
        return {
          scopeKey: resolveArtifactScope(authRes.actor),
          admin: isAdminActor(authRes.actor, statePolicy),
          canWrite: canActorWriteState(authRes.actor, statePolicy),
        };
      },
    })
    : null;
  const builtinStateProvider = activeStateStore ? {
    registrationId: 'builtin-gateway-state',
    connId: null,
    builtin: GATEWAY_STATE_SERVICE,
    service: GATEWAY_STATE_SERVICE,
    role: 'authority',
    machineId: assertValidName(hubMachineId, 'hubMachineId'),
    generation: Number.isSafeInteger(hubGeneration) && hubGeneration >= 1 ? hubGeneration : 1,
    capabilities: [GATEWAY_STATE_PROTOCOL, 'machines', 'sessions', 'tasks', 'handoffs', 'assets'],
    metadata: { schemaVersion: activeStateStore.schemaVersion },
    registeredAt: new Date().toISOString(),
    registeredAtMs: Date.now(),
  } : null;

  const builtinControlProvider = activeStateStore ? {
    registrationId: 'builtin-gateway-control',
    connId: null,
    builtin: GATEWAY_CONTROL_SERVICE,
    service: GATEWAY_CONTROL_SERVICE,
    role: 'authority',
    machineId: assertValidName(hubMachineId, 'hubMachineId'),
    generation: Number.isSafeInteger(hubGeneration) && hubGeneration >= 1 ? hubGeneration : 1,
    capabilities: [GATEWAY_CONTROL_PROTOCOL, 'observatory', 'hosts', 'venues', 'sessions', 'connections'],
    metadata: { schemaVersion: activeStateStore.schemaVersion },
    registeredAt: new Date().toISOString(),
    registeredAtMs: Date.now(),
  } : null;

  const connections = new Map(); // connId -> conn
  const registrations = new Map(); // regId -> { registrationId, connId, service, role, machineId, generation, capabilities, metadata, registeredAt }
  const pendingPresenceResync = new Set();
  const activeSseClients = new Set(); // { res, unsub, sessionId, close() }
  const activeAhpProxies = new Set(); // { sessionId, close() }

  function scheduleExpiryClose(expiresAtMs, onExpire) {
    if (!Number.isFinite(expiresAtMs)) return () => {};
    let timer = null;
    let cancelled = false;
    const arm = () => {
      if (cancelled) return;
      const remaining = expiresAtMs - Date.now();
      if (remaining <= 0) {
        onExpire();
        return;
      }
      const delay = Math.min(remaining, 2_147_483_647);
      timer = setTimeout(() => {
        timer = null;
        if (Date.now() >= expiresAtMs) onExpire();
        else arm();
      }, delay);
      timer.unref();
    };
    arm();
    return () => {
      cancelled = true;
      if (timer) { clearTimeout(timer); timer = null; }
    };
  }

  if (browserAuthHandler) {
    browserAuthHandler.onSessionRevoked(sid => {
      for (const proxy of [...activeAhpProxies]) {
        if (sid === '*' ? Boolean(proxy.sessionId) : proxy.sessionId === sid) proxy.close();
      }
      for (const sse of [...activeSseClients]) {
        if (sid === '*' ? Boolean(sse.sessionId) : sse.sessionId === sid) sse.close();
      }
    });
  }

  // Opens a Hub-initiated multiplexed stream to a live registered provider (used for
  // active connection probing, Host acknowledgement, and direct Hub AHP WebSocket proxying).
  function openHubStream({
    service, role = null, machineId = null, registrationId = null, providerVenueId = null, providerHostId = null,
    providerInstanceId = null, providerGeneration = null, providerPrincipal = null,
    actor = null, timeoutMs = 5000, requiredCapability = null, signal = null, maxBufferedBytes = Infinity,
  }) {
    const providerReg = findProvider({
      service, role, machineId, providerVenueId, providerHostId,
      predicate: reg => providerInstanceId
        ? reg.providerInstanceId === providerInstanceId && reg.generation === providerGeneration
          && (reg.metadata?.venueId ?? null) === providerVenueId
          && connections.get(reg.connId)?.principal === providerPrincipal
        : !registrationId || reg.registrationId === registrationId,
    });
    if (!providerReg || providerReg.builtin) {
      return Promise.resolve({
        ok: false,
        code: 'provider-not-found',
        message: `No live provider for service="${service}"${role ? ` role="${role}"` : ''}${machineId ? ` machine="${machineId}"` : ''}`,
      });
    }
    if (!providerReg.metadata?.hostId && !providerHostId && activeStateStore && !activeStateStore.closed) {
      const hosts = hostsOnProviderRoute(providerReg);
      if (hosts.length > 1 || (hosts.length === 1 && !authorizeRegisteredHostProvider(hosts[0], providerReg))) {
        return Promise.resolve({ ok: false, code: 'forbidden', message: 'Provider is not bound to the selected Host route' });
      }
    }
    if (requiredCapability && !providerReg.capabilities.includes(requiredCapability)) {
      return Promise.resolve({
        ok: false,
        code: 'provider-capability-unavailable',
        message: `Provider "${service}" does not support "${requiredCapability}"`,
      });
    }
    if (Array.isArray(actor?.allowedMachines) && actor.allowedMachines.length > 0) {
      const allowed = actor.allowedMachines.map(id => String(id).trim().toLowerCase());
      if (!allowed.includes('*') && !allowed.includes(providerReg.machineId.trim().toLowerCase())) {
        return Promise.resolve({
          ok: false,
          code: 'forbidden',
          message: `Principal "${actor.principal}" is not authorized to reach machine "${providerReg.machineId}"`,
        });
      }
    }
    const providerConn = connections.get(providerReg.connId);
    if (!providerConn) {
      return Promise.resolve({ ok: false, code: 'provider-offline', message: `Provider connection for "${service}" is offline` });
    }
    const providerStreamId = allocateStreamId(providerConn.evenIdState, 0, providerConn.streams);
    return new Promise(resolveOpen => {
      let settled = false;
      let streamClosed = false;
      let bufferedBytes = 0;
      let closeInfo = null;
      const dataListeners = [];
      const closeListeners = [];
      const buffered = [];
      const stopOpen = (code, message) => {
        if (settled) return;
        settled = true;
        streamClosed = true;
        buffered.length = 0;
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        providerConn.streams.delete(providerStreamId);
        try { providerConn.sendFrame(encodeClose(providerStreamId, 1008, code)); } catch {}
        resolveOpen({ ok: false, code, message });
      };
      const abort = () => stopOpen('cancelled', 'Provider stream open cancelled');
      const timer = setTimeout(() => stopOpen('open-timeout', `Provider "${service}" timed out (${timeoutMs}ms)`), timeoutMs);
      timer.unref();
      if (signal?.aborted) return abort();
      signal?.addEventListener('abort', abort, { once: true });

      const streamHandle = {
        write(chunk) {
          if (streamClosed || !connections.has(providerConn.id)) return;
          const raw = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          for (let offset = 0; offset < raw.length; offset += MAX_DATA_CHUNK_BYTES) {
            providerConn.sendFrame(encodeData(providerStreamId, raw.subarray(offset, Math.min(raw.length, offset + MAX_DATA_CHUNK_BYTES))));
          }
        },
        end(code = 0, reason = '') {
          if (streamClosed) return;
          streamClosed = true;
          closeInfo = { code, reason };
          buffered.length = 0;
          providerConn.streams.delete(providerStreamId);
          try { providerConn.sendFrame(encodeClose(providerStreamId, code, reason)); } catch {}
          for (const fn of closeListeners) { try { fn({ code, reason }); } catch {} }
        },
        onData(fn) {
          dataListeners.push(fn);
          if (dataListeners.length === 1 && buffered.length) {
            for (const b of buffered.splice(0, buffered.length)) fn(b);
          }
        },
        onClose(fn) {
          closeListeners.push(fn);
          if (streamClosed) { try { fn(closeInfo || { code: 0, reason: 'closed' }); } catch {} }
        },
      };

      providerConn.streams.set(providerStreamId, {
        side: 'provider',
        pending: true,
        providerReg,
        hubConsumer: {
          onOpenOk() {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            signal?.removeEventListener('abort', abort);
            resolveOpen({
              ok: true,
              stream: streamHandle,
              providerMachineId: providerReg.machineId,
              providerRole: providerReg.role,
              providerGeneration: providerReg.generation,
              providerInstanceId: providerReg.providerInstanceId,
              providerPrincipal: providerConn.principal,
              providerRegistrationId: providerReg.registrationId,
              providerVenueId: providerReg.metadata?.venueId ?? null,
            });
          },
          onOpenErr(code, message) {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            signal?.removeEventListener('abort', abort);
            resolveOpen({ ok: false, code: code || 'provider-rejected', message: message || 'Provider rejected stream' });
          },
          onData(buf) {
            if (dataListeners.length === 0) {
              bufferedBytes += buf.byteLength;
              if (bufferedBytes > maxBufferedBytes) {
                if (settled) streamHandle.end(1009, 'vault-response-too-large');
                else stopOpen('vault-response-too-large', 'Vault credential response exceeds 128 KiB');
              } else buffered.push(buf);
            } else for (const fn of dataListeners) { try { fn(buf); } catch {} }
          },
          onClose(info) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              signal?.removeEventListener('abort', abort);
              resolveOpen({ ok: false, code: 'provider-closed', message: info?.reason || 'Provider closed before open-ok' });
            }
            if (!streamClosed) {
              streamClosed = true;
              closeInfo = info || null;
              for (const fn of closeListeners) { try { fn(info || { code: 0, reason: 'closed' }); } catch {} }
            }
          },
        },
      });

      providerConn.sendFrame(encodeControl({
        op: 'open',
        streamId: providerStreamId,
        service: providerReg.service,
        role: providerReg.role,
        registrationId: providerReg.registrationId,
        providerInstanceId: providerReg.providerInstanceId,
        providerGeneration: providerReg.generation,
        consumerPrincipal: actor?.principal || hubMachineId,
        consumerRoles: Array.isArray(actor?.roles) ? actor.roles : [],
        consumerMachineId: actor?.machineId ?? null,
        consumerStateAllowed: true,
        grant: null,
        metadata: { via: 'hub-control', lifecycleProtocol: 2 },
      }));
    });
  }

  const MAX_COMPUTE_DRIVER_REPLY_BYTES = 128 * 1024;

  let maintenanceClosed = false;
  function assertComputeWritable() {
    if (maintenanceClosed) throw new StateStoreError('hub-closed', 'Compute effects are disabled while the Gateway Hub closes');
    activeStateStore?.assertWritable();
  }

  async function callComputeDriverProvider({
    service = 'compute-driver', role = null, machineId = null, registrationId = null,
    actor = null, payload, timeoutMs = 30_000, requiredCapability = null,
    beforeSend = null, classifyPreSend = false,
  }) {
    const preSendError = err => classifyPreSend ? new ComputeCreateNotSentError(err) : err;
    const callerActor = actor || { principal: hubMachineId, roles: ['admin'] };
    let opened;
    try {
      opened = await openHubStream({ service, role, machineId, registrationId, actor: callerActor, timeoutMs, requiredCapability });
    } catch (err) {
      throw preSendError(err);
    }
    if (!opened?.ok) {
      throw preSendError(new StateStoreError(opened?.code || 'driver-unavailable', opened?.message || `No live compute driver provider for "${service}"`));
    }
    return new Promise((resolveCall, rejectCall) => {
      let settled = false;
      const chunks = [];
      let totalBytes = 0;
      const finish = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { opened.stream.end(0, 'rpc-done'); } catch {}
        if (err) rejectCall(err);
        else resolveCall(val);
      };
      const timer = setTimeout(() => finish(new Error(`Compute driver "${service}" timed out (${timeoutMs}ms)`)), timeoutMs);
      timer.unref();
      const parseReply = (buf) => {
        const line = buf.toString('utf8').split('\n')[0].trim();
        if (!line) return finish(new Error(`Compute driver "${service}" closed without reply`));
        try {
          const parsed = JSON.parse(line);
          if (parsed?.ok === false) {
            const err = new StateStoreError(parsed.code || 'driver-failed', parsed.message || `Compute driver "${service}" error`);
            const refusedBeforeCreate = payload.op === 'venue.provision'
              && parsed.code === 'allocator-draining' && parsed.notStarted === true;
            return finish(refusedBeforeCreate ? preSendError(err) : err);
          }
          finish(null, parsed?.result !== undefined ? parsed.result : parsed);
        } catch {
          finish(new Error(`Compute driver "${service}" returned invalid JSON`));
        }
      };
      opened.stream.onData(chunk => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > MAX_COMPUTE_DRIVER_REPLY_BYTES) {
          finish(new Error(`Compute driver "${service}" reply exceeded ${MAX_COMPUTE_DRIVER_REPLY_BYTES} bytes`));
          return;
        }
        chunks.push(buf);
        if (buf.includes(0x0a)) parseReply(Buffer.concat(chunks));
      });
      opened.stream.onClose(() => { if (!settled) parseReply(Buffer.concat(chunks)); });
      let requestBytes;
      try {
        requestBytes = Buffer.from(`${JSON.stringify(payload)}\n`, 'utf8');
        assertComputeWritable();
        beforeSend?.();
      } catch (err) {
        finish(preSendError(err));
        return;
      }
      // A failed write may have sent bytes. Only errors before this point prove that no create was sent.
      try { opened.stream.write(requestBytes); } catch (err) { finish(err); }
    });
  }

  function isProviderMachineAllowedForActor(machineId, actor) {
    if (!actor) return true;
    const verdict = isMachineAuthorizedForPrincipal({
      machineId,
      principal: actor.principal,
      roles: Array.isArray(actor.roles) ? actor.roles : [],
      allowedMachines: Array.isArray(actor.allowedMachines) ? actor.allowedMachines : null,
    });
    return verdict.ok;
  }

  function assertComputeEngineAllowed(engine, machineId) {
    if (!AUTONOMOUS_OCI_ENGINES.includes(engine)) return;
    const machinePolicy = activeStateStore?.getMachine(machineId)?.metadata;
    const layers = [statePolicy?.allowedEngines, statePolicy?.containerPolicy?.allowedEngines,
      machinePolicy?.allowedEngines, machinePolicy?.containerPolicy?.allowedEngines];
    if (layers.some(allowed => Array.isArray(allowed) && !allowed.includes(engine))) {
      throw new StateStoreError('engine-disallowed', `The ${engine} engine is not permitted on machine "${machineId}"`);
    }
  }

  function autonomousDriver(engine, { profile, actor, machineId, podmanConnection = null, allocatorRouting = null }) {
    if (engine === 'worktree') {
      const sourceId = profile?.sourceId || profile?.profileId;
      const source = sourceId ? activeStateStore?.getVenueSource(sourceId) : null;
      machineId ||= source?.machineId;
      if (!machineId) {
        throw new StateStoreError('invalid-input', 'Declare a worktree allocator machine on the compute profile or its venue source');
      }
      const capability = 'venue-allocator.compute-worktree/1';
      const routing = allocatorRouting || getVenueAllocatorRouting(source);
      const allocator = findProvider({
        ...routing, machineId,
        predicate: reg => isProviderMachineAllowedForActor(reg.machineId, actor),
      });
      if (!allocator?.capabilities.includes(capability)) {
        throw new StateStoreError('engine-unavailable', 'No authorized worktree compute allocator is available');
      }
      const call = (payload, beforeSend = null) => callComputeDriverProvider({
        service: allocator.service, role: allocator.role, machineId: allocator.machineId, actor,
        requiredCapability: capability, payload, beforeSend, classifyPreSend: payload.op === 'venue.provision',
      });
      function identity(correlationId) {
        return { instanceId: `worktree-${correlationId}`, providerHandle: computeWorktreeBranch(correlationId) };
      }
      function sourceOnAllocator(sourceId) {
        const source = activeStateStore?.getVenueSource(sourceId);
        if (!source) throw new StateStoreError('not-found', 'Declared worktree Venue source not found');
        if (source.machineId !== machineId || source.kind !== 'worktree-root') {
          throw new StateStoreError('conflict', 'The worktree source does not match its bound allocator');
        }
        return source;
      }
      const sourceRequest = source => ({
        sourceId: source.sourceId, repo: source.repo || null, repoKey: source.metadata?.repoKey || null,
        ...(source.path ? { path: source.path } : {}), kind: source.kind, defaultPrefix: source.defaultPrefix,
        sourceMetadata: source.metadata,
      });
      function publishVenue(reply, resource, sourceId, owner) {
        assertComputeWritable();
        if (!activeStateStore || !owner || reply?.kind !== 'worktree' || reply.branch !== resource.providerHandle
          || reply.sourceId !== sourceId || typeof reply.workspace !== 'string' || !reply.workspace.trim()) {
          throw new StateStoreError('driver-failed', 'Allocator did not confirm the declared worktree Venue');
        }
        const source = sourceOnAllocator(sourceId);
        const { venue, worktreeAsset } = registerProvisionedVenue(activeStateStore, {
          source,
          reply,
          owner,
          metadata: { computeInstanceId: resource.instanceId },
          authorizeExisting(existing) {
            if (existing.owner !== owner) throw new StateStoreError('conflict', 'Allocated Venue belongs to another owner');
          },
        });
        return {
          ...resource,
          metadata: {
            venueId: venue.venueId,
            sourceId: source.sourceId,
            workspace: venue.workspace,
            service: venue.metadata.service,
            role: venue.metadata.role,
            worktreeAssetId: worktreeAsset.assetId,
          },
        };
      }
      return {
        providerMachineId: allocator.machineId,
        driverRole: routing.service === 'venue-allocator' && routing.role === 'provider'
          ? 'builtin-worktree' : `builtin-worktree:${routing.service}:${routing.role}`,
        async verifyCustody(req) {
          const instance = activeComputePoolStore.getInstance(req.instanceId);
          const venueId = instance?.metadata?.venueId;
          const venue = venueId ? activeStateStore?.getVenue(venueId) : null;
          if (!venue || venue.machineId !== machineId || venue.workspace !== req.workspacePath
            || venue.metadata?.branch !== instance.providerHandle) return { workspaceClean: false };
          const isAttached = () => activeStateStore.listAttachments({ venueId })
            .some(attachment => attachment.status === 'pending' || attachment.status === 'attached');
          if (isAttached()) return { workspaceClean: false };
          const runtimeRouting = { service: venue.metadata?.service || 'venue', role: venue.metadata?.role || 'provider', machineId };
          const runtimeProviders = () => listProviders(runtimeRouting);
          const [runtime, competing] = runtimeProviders();
          if (!runtime || competing) return { workspaceClean: false };
          const isQuiescent = async () => {
            const [current, overlap] = runtimeProviders();
            if (overlap || current?.registrationId !== runtime.registrationId || isAttached()) return false;
            const reply = await callComputeDriverProvider({
              ...runtimeRouting, actor, registrationId: runtime.registrationId, timeoutMs: 3000,
              payload: { op: 'venue.verifyQuiescent', venueId },
            });
            assertComputeWritable();
            const [after, newOverlap] = runtimeProviders();
            return reply?.ok === true && reply.venueId === venueId && reply.quiescent === true
              && after?.registrationId === runtime.registrationId && !newOverlap && !isAttached();
          };
          if (!await isQuiescent()) return { workspaceClean: false };
          const source = sourceOnAllocator(venue.sourceId);
          const reply = await call({
            ...req,
            ...sourceRequest(source),
            op: 'venue.verifyWorkspace',
            venueId,
            branch: instance.providerHandle,
            idempotencyKey: instance.correlationId,
          });
          assertComputeWritable();
          return { workspaceClean: reply?.workspaceClean === true && await isQuiescent() };
        },
        async create({ profile: template, correlationId }) {
          const { sourceId = template.profileId, baseRef } = template;
          const checkSource = latest => assertVenueSourceAllocatable(latest, actor, Boolean(actor && isAdminActor(actor, statePolicy)));
          let source;
          let resource;
          try {
            if (typeof sourceId !== 'string' || !/^[a-z0-9][a-z0-9._:-]{0,127}$/iu.test(sourceId)) {
              throw new StateStoreError('invalid-input', 'Autonomous worktree compute requires a declared sourceId');
            }
            source = sourceOnAllocator(sourceId);
            checkSource(source);
            resource = identity(correlationId);
          } catch (err) {
            throw new ComputeCreateNotSentError(err);
          }
          const reply = await call({
            op: 'venue.provision', ...sourceRequest(source), baseRef, branch: resource.providerHandle,
            worktreeOnly: true, owner: 'gateway-compute', idempotencyKey: correlationId,
          }, () => {
            const latest = sourceOnAllocator(sourceId);
            checkSource(latest);
            if (latest.revision !== source.revision) {
              throw new StateStoreError('conflict', 'The worktree source changed before allocation; retry the request');
            }
          });
          return publishVenue(reply, resource, sourceId, actor?.principal);
        },
        async lookupByCorrelation({ correlationId, intent }) {
          const sourceId = intent.profileSnapshot?.sourceId || intent.profileId;
          const source = sourceOnAllocator(sourceId);
          const reply = await call({
            op: 'venue.lookupProvisioned', ...sourceRequest(source), owner: 'gateway-compute', idempotencyKey: correlationId,
          });
          return reply?.state === 'running'
            ? { exists: true, state: 'running', ...publishVenue(
              reply, identity(correlationId), sourceId, intent.actor,
            ) }
            : (reply?.state === 'starting' ? { exists: true, state: 'starting' } : null);
        },
      };
    }
    if (!AUTONOMOUS_OCI_ENGINES.includes(engine)) return null;
    if ((machineId && machineId !== hubMachineId) || !isProviderMachineAllowedForActor(hubMachineId, actor)) {
      throw new StateStoreError('engine-unavailable', 'No authorized local OCI runtime is available for the selected machine');
    }
    assertComputeEngineAllowed(engine, hubMachineId);
    const driver = createOciDriver({
      engine, machineId: hubMachineId, podmanConnection,
      assertWritable() {
        assertComputeWritable();
        assertComputeEngineAllowed(engine, hubMachineId);
      },
    });
    return {
      ...driver,
      verifyCustody: req => {
        const instance = activeComputePoolStore.getInstance(req.instanceId);
        return driver.verifyCustody({ ...req, correlationId: instance?.correlationId });
      },
      stopAttributablePids: req => {
        const instance = activeComputePoolStore.getInstance(req.instanceId);
        return driver.stopAttributablePids({ ...req, correlationId: instance?.correlationId });
      },
    };
  }

  const effectiveGetComputeDriver = typeof getComputeDriver === 'function'
    ? getComputeDriver
    : (profileId, { actor = null, providerMachineId = null, driverRole = null, engine = null } = {}) => {
      if (!activeComputePoolStore || !profileId) return null;
      const profile = !driverRole || !engine ? activeComputePoolStore.getProfile(profileId) : null;
      // A stored role takes precedence over the current profile.
      const role = driverRole || profile?.driver || profile?.engine;
      if (!role) return null;
      const machineId = providerMachineId || profile?.machineId || null;
      if (driverRole === 'builtin-worktree') return autonomousDriver('worktree', { actor, machineId });
      if (driverRole?.startsWith('builtin-worktree:')) {
        const [, service, role] = driverRole.split(':');
        return autonomousDriver('worktree', { actor, machineId, allocatorRouting: { service, role } });
      }
      if (driverRole?.startsWith('builtin-oci-')) {
        const [engine, connection = null] = driverRole.slice('builtin-oci-'.length).split(':');
        return autonomousDriver(engine, { actor, machineId, podmanConnection: connection });
      }
      const liveProv = findProvider({
        service: 'compute-driver',
        role,
        machineId,
        predicate: reg => isProviderMachineAllowedForActor(reg.machineId, actor),
      });
      if (!liveProv) {
        return !driverRole && profile?.tier === 'A' && role === profile.engine
          ? autonomousDriver(profile.engine, { profile, actor, machineId, podmanConnection: statePolicy.podmanConnection ?? null })
          : null;
      }
      const boundEngine = engine || profile?.engine;
      assertComputeEngineAllowed(boundEngine, liveProv.machineId);
      const callOpts = { service: liveProv.service, role: liveProv.role, machineId: liveProv.machineId, actor };
      const call = (payload, requiredCapability = null) => callComputeDriverProvider({
        ...callOpts, payload, requiredCapability,
        beforeSend: () => {
          assertComputeEngineAllowed(boundEngine, liveProv.machineId);
          if (payload.op === 'compute.resume' && !(Date.parse(payload.intent?.expiresAt) > Date.now())) {
            throw new StateStoreError('expired', 'Interactive compute intent expired before sending the continuation');
          }
        },
        classifyPreSend: payload.op === 'compute.create' || payload.op === 'compute.resume',
      });
      const instancePayload = (op, req) => {
        const inst = req?.instanceId && activeComputePoolStore ? activeComputePoolStore.getInstance(req.instanceId) : null;
        return {
          ...req,
          op,
          ...(inst?.providerHandle ? { providerHandle: inst.providerHandle } : {}),
          ...(inst?.correlationId ? { correlationId: inst.correlationId } : {}),
        };
      };
      return {
        providerMachineId: liveProv.machineId,
        driverRole: liveProv.role,
        create: (req) => call({ ...req, op: 'compute.create' }),
        lookupByCorrelation: (req) => call({ ...req, op: 'compute.lookup' }),
        resumeInteractive: (req) => call({ ...req, op: 'compute.resume' }),
        deleteProvisional: (req) => call({ ...req, op: 'compute.delete' }),
        ...(liveProv.capabilities.includes('compute.subvenue/1') ? {
          verifiesSubVenueCleanliness: liveProv.capabilities.includes('compute.subvenue.verified-clean/1'),
          createSubVenue: (req) => call(instancePayload('compute.createSubVenue', req), 'compute.subvenue/1'),
          releaseSubVenue: (req) => call(instancePayload('compute.releaseSubVenue', req),
            req.verifyCleanliness === true ? 'compute.subvenue.verified-clean/1' : 'compute.subvenue/1'),
        } : {}),
        stopAttributablePids: (req) => call(instancePayload('compute.stopPids', req)),
        stopPriorProcesses: (req) => call(instancePayload('compute.stopPids', req)),
        ...(liveProv.capabilities.includes('compute.custody.verify/1') ? {
          verifyCustody: req => call(instancePayload('compute.verifyCustody', req), 'compute.custody.verify/1'),
        } : {}),
      };
    };

  let computeReconcileInFlight = false;
  function runComputeProvisionalReconciliation() {
    if (maintenanceClosed || computeReconcileInFlight || !activeComputePoolStore) return;
    if (activeStateStore && (activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly)) return;
    if (activeStateStore?.autonomyPaused || readLiveRecoveryState()?.unattendedAutonomyPaused) return;
    const profileIds = activeComputePoolStore.listUnresolvedIntentProfileIds();
    if (profileIds.length === 0) return;
    computeReconcileInFlight = true;
    Promise.allSettled(profileIds.map(async (pid) => {
      const resolveIntentDriver = intent => effectiveGetComputeDriver(pid, {
        providerMachineId: intent.providerMachineId || null,
        driverRole: intent.driverRole || null,
        engine: intent.engine || intent.profileSnapshot?.engine || null,
      });
      await activeComputePoolStore.reconcileProvisionalIntents({
        profileId: pid,
        assertWritable() {
          assertComputeWritable();
          if (activeStateStore?.autonomyPaused || readLiveRecoveryState()?.unattendedAutonomyPaused) {
            throw new StateStoreError('recovery-paused', 'Automatic compute reconciliation is paused by Safe-Start');
          }
        },
        lookupByCorrelation: (req) => {
          const targetDrv = resolveIntentDriver(req.intent);
          if (typeof targetDrv?.lookupByCorrelation !== 'function') {
            throw new Error(`Creating compute provider for intent "${req.intent.intentId}" is currently unavailable`);
          }
          return targetDrv.lookupByCorrelation(req);
        },
        deleteProvisional: (req) => {
          const targetDrv = resolveIntentDriver(req.intent);
          if (typeof targetDrv?.deleteProvisional !== 'function') {
            throw new Error(`Creating compute provider for intent "${req.intent.intentId}" is currently unavailable for cleanup`);
          }
          return targetDrv.deleteProvisional(req);
        },
      });
    })).catch(() => {}).finally(() => { computeReconcileInFlight = false; });
  }

  function isAuthenticatedProviderPrincipal({ hostId, service, role, machineId, principal, connectionId, generation,
    queueAdmissionInstanceId, bridgeInstanceId }) {
    for (const reg of registrations.values()) {
      const conn = connections.get(reg.connId);
      if (!conn?.authenticated || conn.principal !== principal) continue;
      if (service && reg.service !== service) continue;
      if (role && reg.role !== role) continue;
      if (machineId && reg.machineId !== machineId) continue;
      if (generation !== undefined && reg.generation !== generation) continue;
      if (queueAdmissionInstanceId !== undefined && reg.metadata?.queueAdmissionInstanceId !== queueAdmissionInstanceId) continue;
      if (bridgeInstanceId !== undefined && (conn.id !== connectionId || conn.machineId !== reg.machineId
        || reg.service !== 'bridge' || reg.role !== 'provider' || !reg.providerInstanceId
        || reg.metadata?.bridgeInstanceId !== bridgeInstanceId)) continue;
      if (hostId && (reg.metadata?.hostId !== hostId || conn.id !== connectionId
        || !authorizeRegisteredHostProvider(activeStateStore.getHost(hostId), reg))) continue;
      return true;
    }
    return false;
  }

  const controlPlane = activeStateStore ? createControlPlane({
    stateStore: activeStateStore,
    refreshProjectedVenue,
    reloadHostProvider,
    listLiveProviders: filter => listProviders(filter),
    isAuthenticatedProviderPrincipal,
    openHubStream,
    getRecoveryState: () => readLiveRecoveryState(),
    onRecoveryResume: async ({ operatorOverrides = [] } = {}) => {
      if (!recoveryStatePath || !existsSync(recoveryStatePath)) {
        throw new Error('No active recovery state configured');
      }
      if (!activeStateStore || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) {
        throw new Error('Live writable Gateway state store is unavailable');
      }
      const { resumeRestoredAutonomy } = await import('./backup-archive.mjs');
      return resumeRestoredAutonomy({
        recoveryStatePath,
        operatorOverrides: Array.isArray(operatorOverrides) ? operatorOverrides : [],
        applyLiveResume: (ctx) => activeStateStore.applyRecoveryResume(ctx),
      });
    },
    statePolicy,
    getForgeStore: () => {
      const forge = getForgeStore();
      if (!forge && forgeStoreError) throw new StateStoreError(forgeStoreError.code, forgeStoreError.message);
      return forge;
    },
    getResourceFence: () => activeResourceFence,
    requireQueueResourceFence: Boolean(resourceFence || resourceFencePath),
    getWriteBroker: () => activeWriteBroker,
    requireQueueWriteBroker: Boolean(writeBroker || writeBrokerPath),
    isAuthorityRestricted,
    hasBrokerExecutor,
    executeBrokerWrite: runBrokerProviderWrite,
    verifyHostRelease,
    canRecoverWriteBroker: () => brokerRecoveryReady && !isStateRestricted(),
    getComputePoolStore: () => {
      if (computeOpenError) {
        throw new StateStoreError('compute-store-unavailable', 'Compute store unavailable; repair it and restart the Hub', computeHealth());
      }
      return activeComputePoolStore;
    },
    getComputeDriver: effectiveGetComputeDriver,
    assertComputeWritable,
    getAgendaScheduler: () => {
      openAgendaIfWritable();
      if (agendaUnavailable) throw agendaUnavailable;
      return activeAgendaScheduler;
    },
    getRoutinesStore,
    getRoutinesStoreForInspection,
    onRoutineTickError: (err, context) => reportStateError(err, { subsystem: 'routines-tick', ...context }),
    getForumStore,
    getForumStoreError: () => forumStoreError,
    getAgentQueueStore,
    readAgentQueueStore: read => activeAgentQueueStore ? read(activeAgentQueueStore) : withAgentQueueReader(resolvedAgentQueuePath, read),
    getAgentQueueStoreError: () => agentQueueStoreError,
    isQueueStoreCheckUnavailable: () => Boolean(resolvedAgentQueuePath || agentQueueStore)
      && Boolean(agentQueueStoreError || activeStateStore?.standby || activeStateStore?.readOnly || activeStateStore?.closed),
    deferQueueReclaim,
    hasPendingQueueReclaim: sessionId => pendingQueueReclaims.has(sessionId),
    queueReclaimComplete: sessionId => pendingQueueReclaims.delete(sessionId),
    getRoutingIntakeStore,
    getRoutingIntakeStoreError: () => routingIntakeStoreError,
    readStewardCompanions: read => {
      for (const [active, configured, diagnostic, code] of [
        [activeForumStore, resolvedForumPath, forumStoreError, 'forum-unavailable'],
        [activeAgendaScheduler, resolvedAgendaPath, agendaUnavailable, 'agenda-unavailable'],
        [activeForgeStore, forgeStorePath, forgeStoreError, 'forge-unavailable'],
        [activeRoutingIntakeStore, null, routingIntakeStoreError, 'intake-unavailable'],
      ]) {
        if (!active && (diagnostic || configured)) {
          throw new StateStoreError(diagnostic?.code ?? code, diagnostic?.message ?? 'Configured companion store is unavailable');
        }
      }
      const readWithIntake = routingIntakeStore => {
        const readWithRoutines = routinesStore => read({
          routingIntakeStore, forumStore: activeForumStore, agendaScheduler: activeAgendaScheduler, forgeStore: activeForgeStore, routinesStore,
        });
        return activeRoutinesStore ? readWithRoutines(activeRoutinesStore) : withStewardRoutineReader(resolvedRoutinesPath, readWithRoutines);
      };
      return activeRoutingIntakeStore ? readWithIntake(activeRoutingIntakeStore) : withRoutingIntakeReader(resolvedIntakePath, readWithIntake);
    },
    getArtifactStore: () => activeArtifactStore,
    steeringDecisionHandlers,
    getStatelessRouter: () => activeStatelessRouter,
    getModeratorCoordinator: () => activeModeratorCoordinator,
    getKnowledgeDistiller: () => getEffectiveKnowledgeDistiller(),
    getQuotaPressureLevel,
    archiveSweepThreadFn: archiveSweepThreadFn ?? activeStateStore?.archiveDiscussThread?.bind(activeStateStore),
    emitPlanSweepCardFn: emitPlanSweepCardFn ?? activeStateStore?.publishPlanSweepCard?.bind(activeStateStore),
  }) : null;
  getAgentQueueStore({ create: false });
  configureAgendaDeadlines = () => {
    if (controlPlane?.stopExpiredAgendaWorker) {
      try {
        stopAgendaDeadlines = activeAgendaScheduler?.configureDeadlineStop?.(controlPlane.stopExpiredAgendaWorker, controlPlane.finishAgendaExecution);
      } catch (error) {
        if (ownsAgendaScheduler) activeAgendaScheduler?.close();
        activeAgendaScheduler = null;
        reportAgendaUnavailable(error);
      }
    }
  };
  configureAgendaDeadlines();
  let closing = false;

  async function reconcileAgendaContinuations() {
    if (closing || !controlPlane || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) return;
    try {
      await activeAgendaScheduler?.reconcilePendingTransitions?.(controlPlane.suspendOrphanedAgendaWorker, controlPlane.bindAgendaWorker);
    } catch (error) {
      if (error.code !== 'concurrent-writer') reportStateError(error, { store: 'agenda', op: 'lifecycle-reconcile' });
    }
  }

  function reportStateError(err, ctx) {
    if (err?.code === 'standby-writer') return;
    if (typeof onStateError === 'function') {
      try { onStateError(err, ctx); } catch {}
    }
  }

  function canMutateFence() {
    return activeResourceFence && !activeStateStore?.closed && !isAuthorityRestricted();
  }

  function reconcileLivePresence() {
    if (!activeStateStore || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) return;
    const liveMachineIds = new Set();
    const liveCanonicalIds = new Set();
    for (const c of connections.values()) {
      if (c.authenticated && c.machineId) {
        liveMachineIds.add(c.machineId);
        liveCanonicalIds.add(String(c.machineId).trim().toLowerCase());
      }
    }
    try {
      for (const stale of activeStateStore.listMachines({ status: 'online' })) {
        if (!liveMachineIds.has(stale.machineId)) {
          activeStateStore.upsertMachine({
            machineId: stale.machineId,
            status: 'offline',
            providers: [],
          });
          if (canMutateFence() && !liveCanonicalIds.has(String(stale.machineId).trim().toLowerCase())) {
            try { activeResourceFence.reportMachineDisconnect(stale.machineId); } catch {}
          }
        }
      }
    } catch (err) {
      reportStateError(err, { op: 'reconcileLivePresence' });
    }
    for (const machineId of liveMachineIds) {
      syncMachinePresence(machineId);
    }
  }

  function isMachineAuthorizedForPrincipal({ machineId, principal, roles, allowedMachines = null }) {
    const canonicalMachine = String(machineId || '').trim().toLowerCase();
    if (Array.isArray(allowedMachines) && allowedMachines.length > 0 && !allowedMachines.includes('*')) {
      const allowedLower = new Set(allowedMachines.map(m => String(m || '').trim().toLowerCase()));
      if (!allowedLower.has(canonicalMachine)) {
        return { ok: false, message: `Identity "${principal}" is not authorized for machineId "${machineId}"` };
      }
    }
    const admin = isAdminActor({ principal, roles }, statePolicy);
    if (!admin) {
      const configured = configuredMachineOwnerAllows(statePolicy?.machineOwners, canonicalMachine, principal);
      if (configured === false) return { ok: false, message: `Machine "${machineId}" is restricted to authorized principal(s)` };
      if (configured === true) return { ok: true };
      for (const c of connections.values()) {
        if (c.authenticated && String(c.machineId || '').trim().toLowerCase() === canonicalMachine && c.principal && c.principal !== principal) {
          return { ok: false, message: `Machine "${machineId}" already has a live connection owned by "${c.principal}"` };
        }
      }
      if (activeStateStore && !activeStateStore.closed) {
        const matchedMachines = activeStateStore.listMachines({}).filter(
          m => String(m.machineId || '').trim().toLowerCase() === canonicalMachine,
        );
        for (const existing of matchedMachines) {
          if (existing?.principal && existing.principal !== principal) {
            return { ok: false, message: `Machine "${machineId}" is already bound to principal "${existing.principal}"` };
          }
        }
      }
    }
    return { ok: true };
  }

  function isAllowedPrincipal(actor) {
    if (Array.isArray(statePolicy?.allowedPrincipals) && statePolicy.allowedPrincipals.length > 0) {
      return statePolicy.allowedPrincipals.includes(actor?.principal);
    }
    return true;
  }

  function syncMachinePresence(targetMachineId) {
    if (!targetMachineId) return;
    const liveConns = [];
    const canonicalLower = String(targetMachineId).trim().toLowerCase();
    let canonicalLiveCount = 0;
    for (const c of connections.values()) {
      if (!c.authenticated || !c.machineId) continue;
      if (c.machineId === targetMachineId) liveConns.push(c);
      if (String(c.machineId).trim().toLowerCase() === canonicalLower) canonicalLiveCount += 1;
    }
    // Only the selected active writable authority reports global machine disconnects, counting by the
    // fence's canonical (case-insensitive) machine identity so mixed-case siblings do not prematurely disconnect!
    if (canonicalLiveCount === 0 && canMutateFence()) {
      try { activeResourceFence.reportMachineDisconnect(targetMachineId); } catch {}
    }
    if (!activeStateStore || activeStateStore.closed || activeStateStore.readOnly) return;
    if (activeStateStore.standby) {
      pendingPresenceResync.add(targetMachineId);
      return;
    }
    const providers = [];
    let maxGen = 1;
    for (const reg of registrations.values()) {
      if (reg.machineId !== targetMachineId || !connections.has(reg.connId)) continue;
      if (reg.generation > maxGen) maxGen = reg.generation;
      providers.push({
        service: reg.service,
        role: reg.role,
        generation: reg.generation,
        capabilities: [...reg.capabilities],
      });
    }
    try {
      if (liveConns.length > 0) {
        const latest = liveConns[liveConns.length - 1];
        const existing = activeStateStore.getMachine(targetMachineId);
        const ownerCheck = isMachineAuthorizedForPrincipal({
          machineId: targetMachineId,
          principal: latest.principal,
          roles: latest.roles,
          allowedMachines: latest.allowedMachines,
        });
        if (!ownerCheck.ok) return;
        const roles = [...new Set(liveConns.flatMap(c => c.roles || []))];
        activeStateStore.upsertMachine({
          machineId: targetMachineId,
          principal: existing?.principal || latest.principal,
          status: 'online',
          roles,
          providers,
          generation: maxGen,
        });
      } else if (activeStateStore.getMachine(targetMachineId)) {
        activeStateStore.upsertMachine({
          machineId: targetMachineId,
          status: 'offline',
          providers: [],
        });
      }
      pendingPresenceResync.delete(targetMachineId);
    } catch (err) {
      pendingPresenceResync.add(targetMachineId);
      reportStateError(err, { op: 'syncMachinePresence', machineId: targetMachineId });
    }
  }

  // Reconcile any stale "online" machine presence left over from a prior Hub crash/restart.
  reconcileLivePresence();

  function matchesFilter(reg, filter) {
    if (filter.service && reg.service !== filter.service) return false;
    if (filter.role && reg.role !== filter.role) return false;
    if (filter.machineId && reg.machineId !== filter.machineId) return false;
    return true;
  }

  function hostsOnProviderRoute({ machineId, role, service }) {
    if (!machineId || !activeStateStore || activeStateStore.closed) return [];
    return activeStateStore.listHosts({ machineId }).filter(host => matchesHostProviderRoute(host, { machineId, role, service }));
  }

  function matchesHostProviderRoute(host, provider) {
    return host.machineId === provider.machineId && host.role === provider.role
      && (host.service === provider.service || (typeof host.metadata?.controlService === 'string'
        && host.metadata.controlService.trim() === provider.service));
  }

  function hostProviderIdentity(conn, machineId) {
    return {
      principal: conn.principal,
      hostAdmin: isAdminActor(conn, statePolicy) && isProviderMachineAllowedForActor(machineId, conn),
    };
  }

  function authorizeRegisteredHostProvider(host, reg) {
    const conn = connections.get(reg.connId);
    return Boolean(host && conn?.authenticated && matchesHostProviderRoute(host, reg)
      && isAuthorizedHostProvider(host, hostProviderIdentity(conn, reg.machineId)));
  }

  function hasCurrentHostBinding(reg) {
    const hostId = reg.metadata?.hostId;
    return !hostId || Boolean(activeStateStore && !activeStateStore.closed
      && authorizeRegisteredHostProvider(activeStateStore.getHost(hostId), reg));
  }

  function findProvider({ service, role = null, machineId = null, providerVenueId = null, providerHostId = null, predicate = () => true }) {
    if (providerHostId && !isGatewayStateId(providerHostId)) return null;
    const matches = [];
    if (!providerVenueId && !providerHostId && builtinStateProvider && matchesFilter(builtinStateProvider, { service, role, machineId }) && predicate(builtinStateProvider)) {
      matches.push(builtinStateProvider);
    }
    if (!providerVenueId && !providerHostId && builtinControlProvider && matchesFilter(builtinControlProvider, { service, role, machineId }) && predicate(builtinControlProvider)) {
      matches.push(builtinControlProvider);
    }
    for (const reg of registrations.values()) {
      if (!matchesFilter(reg, { service, role, machineId })) continue;
      if (providerVenueId && reg.metadata?.venueId !== providerVenueId) continue;
      if (!connections.has(reg.connId) || !hasCurrentHostBinding(reg) || (!providerHostId && !predicate(reg))) continue;
      matches.push(reg);
    }
    if (!matches.length) return null;
    matches.sort((a, b) => {
      // Built-in Hub authority always wins when matching service/role.
      const aBuiltin = a.builtin ? 1 : 0;
      const bBuiltin = b.builtin ? 1 : 0;
      if (aBuiltin !== bBuiltin) return bBuiltin - aBuiltin;
      // When role is unspecified, prefer authoritative masters first.
      if (!role) {
        const aAuth = a.role === 'authority' ? 1 : 0;
        const bAuth = b.role === 'authority' ? 1 : 0;
        if (aAuth !== bAuth) return bAuth - aAuth;
      }
      if (a.generation !== b.generation) return b.generation - a.generation;
      return b.registeredAtMs - a.registeredAtMs;
    });
    if (!providerHostId) return matches[0];
    const binding = activeStateStore && !activeStateStore.closed ? activeStateStore.getHost(providerHostId) : null;
    if (!binding) return null;
    return selectHostProvider(matches, providerHostId, () => hostsOnProviderRoute({
      service, role: binding.role, machineId: machineId || binding.machineId,
    }), (host, reg) => predicate(reg) && authorizeRegisteredHostProvider(host, reg));
  }

  function listProviders(filter = {}) {
    const out = [];
    for (const bp of [builtinStateProvider, builtinControlProvider]) {
      if (bp && matchesFilter(bp, filter)) {
        out.push({
          registrationId: bp.registrationId,
          service: bp.service,
          role: bp.role,
          machineId: bp.machineId,
          generation: bp.generation,
          capabilities: bp.capabilities,
          metadata: bp.metadata,
          registeredAt: bp.registeredAt,
        });
      }
    }
    for (const reg of registrations.values()) {
      const conn = connections.get(reg.connId);
      if (!conn || !hasCurrentHostBinding(reg)) continue;
      if (!matchesFilter(reg, filter)) continue;
      out.push({
        registrationId: reg.registrationId,
        service: reg.service,
        role: reg.role,
        machineId: reg.machineId,
        generation: reg.generation,
        capabilities: reg.capabilities,
        metadata: reg.metadata,
        ...hostProviderIdentity(conn, reg.machineId),
        registeredAt: reg.registeredAt,
      });
    }
    return out;
  }

  function attachConnection({ sendRaw, closeRaw, destroyRaw }) {
    const connId = randomUUID();
    const conn = {
      id: connId,
      authenticated: false,
      principal: null,
      roles: [],
      machineId: null,
      instanceId: null,
      lastSeenMs: Date.now(),
      evenIdState: { next: 2 },
      frameChain: Promise.resolve(),
      sendFrame(frameBuf) {
        try { sendRaw(frameBuf); } catch { /* Connection closing. */ }
      },
      close() {
        try { closeRaw(); } catch { /* Ignore. */ }
      },
      destroy() {
        try { (destroyRaw || closeRaw)(); } catch { /* Ignore. */ }
      },
      // Active spliced streams owned by this connection:
      // localStreamId -> { side: 'consumer'|'provider', peerConn, peerStreamId, providerReg, pending }
      streams: new Map(),
      regIds: new Set(),
    };
    connections.set(connId, conn);

    function teardown() {
      if (!connections.has(connId)) return;
      const departedMachineId = conn.authenticated ? conn.machineId : null;
      connections.delete(connId);
      for (const regId of conn.regIds) registrations.delete(regId);
      conn.regIds.clear();
      for (const [localId, splice] of conn.streams.entries()) {
        conn.streams.delete(localId);
        if (splice.builtinSession) {
          splice.builtinSession.onClose();
        } else if (splice.hubConsumer) {
          splice.hubConsumer.onClose({ code: 1001, reason: 'peer-disconnected' });
        } else if (splice.peerConn && splice.peerConn.streams.has(splice.peerStreamId)) {
          splice.peerConn.streams.delete(splice.peerStreamId);
          splice.peerConn.sendFrame(encodeClose(splice.peerStreamId, 1001, 'peer-disconnected'));
        }
      }
      if (departedMachineId) syncMachinePresence(departedMachineId);
    }

    async function processFrame(rawBuf) {
      if (!connections.has(connId)) return;
      conn.lastSeenMs = Date.now();
      let frame;
      try { frame = decodeFrame(rawBuf); }
      catch (err) {
        conn.sendFrame(encodeControl({ op: 'error', code: 'bad-frame', message: err.message }));
        teardown();
        conn.destroy();
        return;
      }

      if (frame.type === FRAME_CONTROL) {
        const msg = frame.message;
        if (msg.op === 'ping') {
          conn.sendFrame(encodeControl({ op: 'pong', ts: msg.ts ?? Date.now() }));
          return;
        }
        if (!conn.authenticated) {
          if (msg.op !== 'hello') {
            conn.sendFrame(encodeControl({ op: 'hello-err', code: 'hello-required', message: 'Expected hello first' }));
            teardown();
            conn.destroy();
            return;
          }
          if (!Array.isArray(msg.protocols) || !msg.protocols.includes(PROTOCOL_V1)) {
            conn.sendFrame(encodeControl({ op: 'hello-err', code: 'unsupported-protocol', message: `Requires ${PROTOCOL_V1}` }));
            teardown();
            conn.destroy();
            return;
          }
          try {
            assertValidName(msg.machineId, 'machineId');
          } catch (err) {
            conn.sendFrame(encodeControl({ op: 'hello-err', code: 'invalid-machine', message: err.message }));
            teardown();
            conn.destroy();
            return;
          }
          const verdict = await verifyAuth({ auth: msg.auth, machineId: msg.machineId, instanceId: msg.instanceId });
          // Connection may have torn down while verifyAuth was awaiting.
          if (!connections.has(connId)) return;
          if (!verdict || !verdict.ok) {
            conn.sendFrame(encodeControl({ op: 'hello-err', code: verdict?.code || 'unauthorized', message: verdict?.message || 'Unauthorized' }));
            teardown();
            conn.destroy();
            return;
          }
          const machineCheck = isMachineAuthorizedForPrincipal({
            machineId: msg.machineId,
            principal: verdict.principal,
            roles: verdict.roles || [],
            allowedMachines: verdict.allowedMachines || null,
          });
          if (!machineCheck.ok) {
            conn.sendFrame(encodeControl({ op: 'hello-err', code: 'machine-unauthorized', message: machineCheck.message }));
            teardown();
            conn.destroy();
            return;
          }
          conn.authenticated = true;
          conn.principal = verdict.principal;
          conn.roles = verdict.roles || [];
          conn.allowedMachines = Array.isArray(verdict.allowedMachines) ? [...verdict.allowedMachines] : null;
          conn.machineId = msg.machineId;
          conn.instanceId = String(msg.instanceId || connId);
          syncMachinePresence(conn.machineId);
          conn.sendFrame(encodeControl({
            op: 'hello-ok',
            protocol: PROTOCOL_V1,
            principal: conn.principal,
            connectionId: connId,
            hubCapabilities: ['provider-auth-v1', 'bridge-boundary-v1'],
            serverTime: new Date().toISOString(),
          }));
          return;
        }

        if (msg.op === 'register') {
          try {
            const service = assertValidName(msg.service, 'service');
            const role = assertValidRole(msg.role, service);
            if (service === 'compute-driver' && /^builtin-(?:worktree(?:$|:)|oci-)/iu.test(role)) {
              throw new Error('This compute driver role is reserved by the Gateway Hub');
            }
            if ((service === GATEWAY_STATE_SERVICE || service === GATEWAY_CONTROL_SERVICE) && role === 'authority') {
              throw new Error(`Service "${service}" role "authority" is reserved by the Gateway Hub`);
            }
            const svcPolicy = providerPolicy && typeof providerPolicy === 'object' ? providerPolicy[service] : null;
            const restrictedDefault = service === 'search' || service === 'chronicle' || service === 'compute-driver';
            if (svcPolicy || restrictedDefault) {
              const actor = { principal: conn.principal, roles: conn.roles || [] };
              const allowedPrincipals = Array.isArray(svcPolicy?.allowedPrincipals) ? svcPolicy.allowedPrincipals : null;
              const allowedRoles = Array.isArray(svcPolicy?.allowedRoles) ? svcPolicy.allowedRoles : null;
              const allowAny = svcPolicy?.allowAnyPrincipal === true;
              const okByPrincipal = Boolean(allowedPrincipals && allowedPrincipals.includes(actor.principal));
              const okByRole = Boolean(allowedRoles && actor.roles.some(r => allowedRoles.includes(r)));
              const okByAdmin = isAdminActor(actor, statePolicy);
              if (!allowAny && !okByPrincipal && !okByRole && !okByAdmin) {
                throw new Error(`Principal "${actor.principal}" is not authorized to register provider for service "${service}"`);
              }
            }
            const machineId = msg.machineId ? assertValidName(msg.machineId, 'machineId') : conn.machineId;
            if (machineId !== conn.machineId) {
              throw new Error(`Provider may only register for its authenticated machineId (${conn.machineId})`);
            }
            const generation = Number.isSafeInteger(msg.generation) && msg.generation >= 1 ? msg.generation : 1;
            const providerInstanceId = msg.providerInstanceId === undefined ? null
              : assertValidName(msg.providerInstanceId, 'providerInstanceId');
            const metadata = msg.metadata && typeof msg.metadata === 'object' && !Array.isArray(msg.metadata) ? msg.metadata : {};
            if (metadata.hostId != null) {
              const { hostId } = metadata;
              if (!isGatewayStateId(hostId)) throw new Error('Invalid provider Host ID');
              const host = activeStateStore && !activeStateStore.closed ? activeStateStore.getHost(hostId) : null;
              if (host && (host.machineId !== machineId || !isAuthorizedHostProvider(host, hostProviderIdentity(conn, machineId)))) {
                throw new Error(`Provider is not authorized to register Host "${hostId}"`);
              }
              for (const live of registrations.values()) {
                const other = connections.get(live.connId);
                if (other?.authenticated && other.principal !== conn.principal && live.machineId === machineId
                  && live.service === service && live.metadata?.hostId === hostId
                  && (!host || authorizeRegisteredHostProvider(host, live))) {
                  throw new Error(`Host "${hostId}" is already registered by another principal on this route`);
                }
              }
            }
            const registrationId = randomUUID();
            const nowMs = Date.now();
            registrations.set(registrationId, {
              registrationId,
              connId,
              service,
              role,
              machineId,
              generation,
              providerInstanceId,
              capabilities: Array.isArray(msg.capabilities) ? msg.capabilities.map(String) : [],
              metadata,
              registeredAt: new Date(nowMs).toISOString(),
              registeredAtMs: nowMs,
            });
            conn.regIds.add(registrationId);
            syncMachinePresence(machineId);
            conn.sendFrame(encodeControl({ op: 'register-ok', reqId: msg.reqId ?? null, registrationId, service, role, generation }));
            if (registrations.get(registrationId).capabilities.includes('ahp-host-control/1')) {
              void reconcileAgendaContinuations();
            }
          } catch (err) {
            conn.sendFrame(encodeControl({ op: 'register-err', reqId: msg.reqId ?? null, code: 'invalid-register', message: err.message }));
          }
          return;
        }

        if (msg.op === 'deregister') {
          if (typeof msg.registrationId === 'string' && conn.regIds.has(msg.registrationId)) {
            conn.regIds.delete(msg.registrationId);
            registrations.delete(msg.registrationId);
            syncMachinePresence(conn.machineId);
          }
          conn.sendFrame(encodeControl({ op: 'deregister-ok', reqId: msg.reqId ?? null, registrationId: msg.registrationId }));
          return;
        }

        if (msg.op === 'discover') {
          conn.sendFrame(encodeControl({
            op: 'discover-ok',
            reqId: msg.reqId ?? null,
            providers: listProviders(msg.filter || {}),
          }));
          return;
        }

        if (msg.op === 'open') {
          const consumerStreamId = msg.streamId;
          // Consumer-initiated streams must use odd uint32 IDs (1, 3, 5, ...).
          if (!Number.isSafeInteger(consumerStreamId) || consumerStreamId <= 0 || consumerStreamId > 0xffffffff ||
              (consumerStreamId & 1) !== 1 || conn.streams.has(consumerStreamId)) {
            conn.sendFrame(encodeControl({ op: 'open-err', streamId: consumerStreamId, code: 'bad-stream-id', message: 'Invalid, even, or duplicate consumer streamId' }));
            return;
          }
          let service;
          try { service = assertValidName(msg.service, 'service'); }
          catch (err) {
            conn.sendFrame(encodeControl({ op: 'open-err', streamId: consumerStreamId, code: 'bad-service', message: err.message }));
            return;
          }
          const providerReg = findProvider({
            service,
            role: msg.role || null,
            machineId: msg.machineId || null,
            providerHostId: msg.providerHostId || null,
          });
          if (!providerReg) {
            conn.sendFrame(encodeControl({
              op: 'open-err',
              streamId: consumerStreamId,
              code: 'provider-not-found',
              message: `No live provider for service="${service}"${msg.role ? ` role="${msg.role}"` : ''}${msg.machineId ? ` machine="${msg.machineId}"` : ''}`,
            }));
            return;
          }
          if ((providerReg.builtin === GATEWAY_STATE_SERVICE || providerReg.builtin === GATEWAY_CONTROL_SERVICE) && activeStateStore) {
            if (Array.isArray(statePolicy?.allowedPrincipals) && statePolicy.allowedPrincipals.length > 0 &&
                !statePolicy.allowedPrincipals.includes(conn.principal)) {
              conn.sendFrame(encodeControl({
                op: 'open-err',
                streamId: consumerStreamId,
                code: 'forbidden',
                message: `Principal "${conn.principal}" is not authorized for ${providerReg.builtin}`,
              }));
              return;
            }
            const sendStreamData = buf => {
              const raw = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
              for (let offset = 0; offset < raw.length; offset += MAX_DATA_CHUNK_BYTES) {
                const slice = raw.subarray(offset, Math.min(raw.length, offset + MAX_DATA_CHUNK_BYTES));
                conn.sendFrame(encodeData(consumerStreamId, slice));
              }
            };
            const closeBuiltInStream = (code, reason) => {
              if (conn.streams.has(consumerStreamId)) {
                conn.streams.delete(consumerStreamId);
                conn.sendFrame(encodeClose(consumerStreamId, code, reason));
              }
            };
            const actor = {
              principal: conn.principal,
              roles: conn.roles,
              machineId: conn.machineId,
              allowedMachines: conn.allowedMachines,
              connectionId: conn.id,
            };
            const builtinSession = providerReg.builtin === GATEWAY_CONTROL_SERVICE
              ? controlPlane.createStreamSession({ actor, sendData: sendStreamData, closeStream: closeBuiltInStream })
              : createGatewayStateStreamSession({
                  stateStore: activeStateStore,
                  backupOptions: () => ({
                    agendaStorePath: activeAgendaScheduler?.dbPath ?? resolvedAgendaPath,
                    snapshotAgenda: activeAgendaScheduler?.snapshot,
                    computePoolStore: activeComputePoolStore,
                    computePoolStorePath,
                    forumStore: activeForumStore, forumStorePath: resolvedForumPath,
                    agentQueueStore: activeAgentQueueStore, agentQueueStorePath: resolvedAgentQueuePath,
                    requireAgentQueueSnapshot: Boolean(agentQueueStorePath),
                    routinesStore: activeRoutinesStore, routinesStorePath: resolvedRoutinesPath,
                    routingIntakeStore: activeRoutingIntakeStore, routingIntakeStorePath: resolvedIntakePath,
                    forgeStorePath: activeForgeStore?.dbPath ?? forgeStorePath,
                  }),
                  actor,
                  policy: statePolicy,
                  isAuthenticatedProviderPrincipal,
                  isAutonomyPaused: () => Boolean(readLiveRecoveryState()?.unattendedAutonomyPaused),
                  onSessionTerminal: (session, actor) => controlPlane.reclaimSessionQueue(session, actor.principal),
                  onSessionReuse: (session, actor) => controlPlane.assertSessionQueueReusable(session, actor.principal),
                  onSessionOwnerChange: session => controlPlane.assertSessionQueueOwnerChange(session),
                  sessionHasQueuedWork: controlPlane.sessionHasQueuedWork,
                  sendData: sendStreamData,
                  closeStream: closeBuiltInStream,
                });
            conn.streams.set(consumerStreamId, {
              side: 'consumer',
              builtinSession,
              providerReg,
              pending: false,
            });
            conn.sendFrame(encodeControl({
              op: 'open-ok',
              streamId: consumerStreamId,
              providerMachineId: providerReg.machineId,
              providerRole: providerReg.role,
              providerGeneration: providerReg.generation,
              providerAuthEnforced: true,
            }));
            return;
          }

          // Enforce Hub-only mediation for internal AHP control-plane providers (`ahp-host-control`,
          // `venue-allocator`, `venue`) and Host tunnel authorization on raw AHP Host streams so
          // authenticated read-only or unrelated callers can never bypass `gateway-control/1` ACLs.
          const isInternalControlProvider = (
            providerReg.service === 'ahp-host-control'
            || providerReg.service === 'venue-allocator'
            || providerReg.service === 'venue'
            || providerReg.service === 'compute-driver'
            || providerReg.capabilities.includes('ahp-host-control/1')
            || providerReg.capabilities.includes('venue-allocator/1')
            || providerReg.capabilities.includes('venue-allocator.compute-worktree/1')
            || providerReg.capabilities.includes('tools-only')
          );
          if (isInternalControlProvider) {
            conn.sendFrame(encodeControl({
              op: 'open-err',
              streamId: consumerStreamId,
              code: 'forbidden',
              message: `Internal control provider "${providerReg.service}" must be accessed through gateway-control/1`,
            }));
            return;
          }
          const resolvedHostId = msg.providerHostId || providerReg.metadata?.hostId;
          const hasHostIdentity = msg.providerHostId != null || providerReg.metadata?.hostId != null;
          const hostStateAvailable = controlPlane && activeStateStore && !activeStateStore.closed;
          if (hasHostIdentity && (!hostStateAvailable || !isGatewayStateId(resolvedHostId))) {
            conn.sendFrame(encodeControl({
              op: 'open-err', streamId: consumerStreamId, code: 'forbidden', message: 'Cannot verify the selected Host identity',
            }));
            return;
          }
          if (hostStateAvailable) {
            const machineHosts = activeStateStore.listHosts({ machineId: providerReg.machineId });
            const matchedHostCtrl = machineHosts.find(
              h => typeof h.metadata?.controlService === 'string' && h.metadata.controlService === providerReg.service && h.role === providerReg.role,
            );
            const matchedAllocator = activeStateStore.listVenueSources({ machineId: providerReg.machineId }).find(
              s => (s.metadata?.allocatorService || 'venue-allocator') === providerReg.service && (s.metadata?.allocatorRole || 'provider') === providerReg.role,
            );
            const matchedVenueSvc = activeStateStore.listVenues({ machineId: providerReg.machineId }).find(
              v => (v.metadata?.service || 'venue') === providerReg.service && (v.metadata?.role || 'provider') === providerReg.role,
            );
            if (matchedHostCtrl || matchedAllocator || matchedVenueSvc) {
              conn.sendFrame(encodeControl({
                op: 'open-err',
                streamId: consumerStreamId,
                code: 'forbidden',
                message: `Control provider "${providerReg.service}" must be accessed through gateway-control/1`,
              }));
              return;
            }
            let matchedHost;
            if (hasHostIdentity) {
              const exact = activeStateStore.getHost(resolvedHostId);
              if (!exact || !matchesFilter(exact, providerReg) || !authorizeRegisteredHostProvider(exact, providerReg)) {
                conn.sendFrame(encodeControl({
                  op: 'open-err', streamId: consumerStreamId, code: 'forbidden', message: 'Cannot verify the selected Host identity',
                }));
                return;
              }
              matchedHost = exact;
            } else {
              const legacyHosts = machineHosts.filter(host => matchesFilter(host, providerReg));
              if (legacyHosts.length > 1) {
                conn.sendFrame(encodeControl({
                  op: 'open-err', streamId: consumerStreamId, code: 'forbidden', message: 'Multiple Hosts share this route; select a Host explicitly',
                }));
                return;
              }
              [matchedHost] = legacyHosts;
            }
            if (matchedHost) {
              if (!authorizeRegisteredHostProvider(matchedHost, providerReg)) {
                conn.sendFrame(encodeControl({
                  op: 'open-err', streamId: consumerStreamId, code: 'forbidden', message: 'Provider is not bound to the selected Host route',
                }));
                return;
              }
              const tunnelActor = {
                principal: conn.principal,
                roles: conn.roles,
                machineId: conn.machineId,
                allowedMachines: conn.allowedMachines,
              };
              const tunnelVerdict = controlPlane.authorizeHostTunnel(matchedHost, tunnelActor);
              if (!tunnelVerdict.ok) {
                conn.sendFrame(encodeControl({
                  op: 'open-err',
                  streamId: consumerStreamId,
                  code: 'forbidden',
                  message: tunnelVerdict.message,
                }));
                return;
              }
            }
          }

          const providerConn = connections.get(providerReg.connId);
          // Hub-initiated provider streams use even uint32 IDs (2, 4, 6, ...), isolated from consumer IDs.
          const providerStreamId = allocateStreamId(providerConn.evenIdState, 0, providerConn.streams);
          conn.streams.set(consumerStreamId, {
            side: 'consumer',
            peerConn: providerConn,
            peerStreamId: providerStreamId,
            providerReg,
            pending: true,
          });
          providerConn.streams.set(providerStreamId, {
            side: 'provider',
            peerConn: conn,
            peerStreamId: consumerStreamId,
            providerReg,
            pending: true,
          });
          const consumerStateAllowed = !(
            Array.isArray(statePolicy?.allowedPrincipals)
            && statePolicy.allowedPrincipals.length > 0
            && !statePolicy.allowedPrincipals.includes(conn.principal)
          );
          const safeConsumerMetadata = (msg.metadata && typeof msg.metadata === 'object' && !Array.isArray(msg.metadata))
            ? { ...msg.metadata }
            : {};
          delete safeConsumerMetadata.via;
          delete safeConsumerMetadata.lifecycleProtocol;
          providerConn.sendFrame(encodeControl({
            op: 'open',
            streamId: providerStreamId,
            service: providerReg.service,
            role: providerReg.role,
            registrationId: providerReg.registrationId,
            providerInstanceId: providerReg.providerInstanceId,
            providerGeneration: providerReg.generation,
            consumerPrincipal: conn.principal,
            consumerRoles: Array.isArray(conn.roles) ? conn.roles : [],
            consumerMachineId: conn.machineId,
            consumerStateAllowed,
            grant: msg.grant ?? null,
            metadata: safeConsumerMetadata,
          }));
          return;
        }

        if (msg.op === 'open-ok') {
          const splice = conn.streams.get(msg.streamId);
          // Only the provider side may approve a pending stream!
          if (!splice || splice.side !== 'provider' || !splice.pending) return;
          splice.pending = false;
          if (splice.hubConsumer) {
            splice.hubConsumer.onOpenOk();
            return;
          }
          const peerSplice = splice.peerConn.streams.get(splice.peerStreamId);
          if (peerSplice) peerSplice.pending = false;
          splice.peerConn.sendFrame(encodeControl({
            op: 'open-ok',
            streamId: splice.peerStreamId,
            providerMachineId: splice.providerReg.machineId,
            providerRole: splice.providerReg.role,
            providerGeneration: splice.providerReg.generation,
            providerAuthEnforced: true,
          }));
          return;
        }

        if (msg.op === 'open-err') {
          const splice = conn.streams.get(msg.streamId);
          // Only the provider side may reject via open-err!
          if (!splice || splice.side !== 'provider' || !splice.pending) return;
          conn.streams.delete(msg.streamId);
          if (splice.hubConsumer) {
            splice.hubConsumer.onOpenErr(msg.code, msg.message);
            return;
          }
          splice.peerConn.streams.delete(splice.peerStreamId);
          splice.peerConn.sendFrame(encodeControl({
            op: 'open-err',
            streamId: splice.peerStreamId,
            code: msg.code || 'provider-rejected',
            message: msg.message || 'Provider rejected stream',
          }));
          return;
        }
        return;
      }

      if (frame.type === FRAME_DATA) {
        const splice = conn.streams.get(frame.streamId);
        if (!splice || splice.pending) return;
        if (splice.builtinSession) {
          splice.builtinSession.onData(frame.data);
          return;
        }
        if (splice.hubConsumer) {
          splice.hubConsumer.onData(frame.data);
          return;
        }
        splice.peerConn.sendFrame(encodeData(splice.peerStreamId, frame.data));
        return;
      }

      if (frame.type === FRAME_CLOSE) {
        const splice = conn.streams.get(frame.streamId);
        if (!splice) return;
        conn.streams.delete(frame.streamId);
        if (splice.builtinSession) {
          splice.builtinSession.onClose();
          return;
        }
        if (splice.hubConsumer) {
          splice.hubConsumer.onClose({ code: frame.code, reason: frame.reason });
          return;
        }
        splice.peerConn.streams.delete(splice.peerStreamId);
        splice.peerConn.sendFrame(encodeClose(splice.peerStreamId, frame.code, frame.reason));
      }
    }

    function handleFrame(rawBuf) {
      conn.frameChain = conn.frameChain
        .then(() => processFrame(rawBuf))
        .catch(() => { teardown(); conn.destroy(); });
      return conn.frameChain;
    }

    return { connId, handleFrame, teardown, destroy: () => conn.destroy() };
  }

  const observatoryHtml = renderObservatoryHtml();
  const observatoryHtmlSso = renderObservatoryHtml({ authMode: 'sso' });

  async function authenticateHttpActor(req, { requireCsrf = false, requireSameOrigin = false } = {}) {
    const authHeader = String(req.headers.authorization || '');
    const m = authHeader.match(/^Bearer\s+(.+)$/iu);
    if (!m) {
      if (browserAuthHandler) {
        return browserAuthHandler.authenticateRequest(req, { requireCsrf, requireSameOrigin });
      }
      return { ok: false, status: 401, message: 'Missing Authorization: Bearer token' };
    }
    const token = m[1].trim();
    // Try both JWT (`scheme: 'jwt'` for JWT/Authelia verifiers) and static bearer (`scheme: 'bearer'`)
    // so HTTP/SSE/WS endpoints support every verifier configuration identically to Gateway streams!
    const looksJwt = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u.test(token);
    const schemes = looksJwt ? ['jwt', 'bearer'] : ['bearer', 'jwt'];
    let lastReason = 'Authentication rejected';
    for (const scheme of schemes) {
      try {
        const verdict = await verifyAuth({
          auth: { scheme, token },
          machineId: hubMachineId,
          instanceId: 'http-api',
        });
        if (verdict && verdict.ok) {
          return {
            ok: true,
            actor: {
              principal: verdict.principal,
              scopeKey: typeof verdict.scopeKey === 'string' && verdict.scopeKey.length > 0 ? verdict.scopeKey : null,
              roles: Array.isArray(verdict.roles) ? verdict.roles : [],
              allowedMachines: Array.isArray(verdict.allowedMachines) ? [...verdict.allowedMachines] : null,
              machineId: null,
            },
          };
        }
        if (verdict?.reason) lastReason = verdict.reason;
      } catch (err) {
        lastReason = err?.message || lastReason;
      }
    }
    return { ok: false, status: 401, message: lastReason };
  }

  function readHttpJsonBody(req, { maxBytes = 256 * 1024, trim = false } = {}) {
    return new Promise((resolveBody, rejectBody) => {
      const disconnected = () => new Error('Client disconnected before the request body was read');
      if (req.aborted || req.destroyed || (req.readableEnded && !req.complete)) {
        rejectBody(disconnected());
        return;
      }
      if (req.readableEnded) {
        rejectBody(new Error('Request body has already been read'));
        return;
      }
      const chunks = [];
      let total = 0;
      const cleanup = () => {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('error', onError);
        req.off('aborted', onAborted);
        req.off('close', onAborted);
      };
      const onError = err => {
        cleanup();
        rejectBody(err);
      };
      const onAborted = () => onError(disconnected());
      const onData = chunk => {
        total += chunk.length;
        if (total > maxBytes) {
          onError(new Error(`Request body exceeds ${maxBytes} bytes`));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      };
      const onEnd = () => {
        cleanup();
        if (!req.complete) {
          rejectBody(disconnected());
          return;
        }
        const raw = Buffer.concat(chunks).toString('utf8');
        try { resolveBody(JSON.parse((trim ? raw.trim() : raw) || '{}')); }
        catch (err) { rejectBody(err); }
      };
      req.once('end', onEnd);
      req.once('error', onError);
      req.once('aborted', onAborted);
      req.once('close', onAborted);
      req.on('data', onData);
    });
  }

  const activeHttpRequests = new Set();
  function refuseLateAuthorityAdmission(res) {
    if (!isAuthorityRestricted()) return false;
    res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: false, code: 'authority-unavailable' }));
    return true;
  }
  function readLiveRecoveryState() {
    if (!recoveryStatePath) return null;
    let interactiveReady = Boolean(activeStateStore && !activeStateStore.closed && !activeStateStore.readOnly && !activeStateStore.standby);
    if (interactiveReady) {
      try { activeStateStore.assertWritable?.(); }
      catch { interactiveReady = false; }
    }
    const transitionMarker = join(dirname(recoveryStatePath), '.resume-transition.json');
    const interruptedResumeTransition = existsSync(transitionMarker);
    const doc = readRecoveryState(recoveryStatePath);
    if (doc === undefined) {
      if (interruptedResumeTransition) {
        return {
          mode: 'safe-start-recovery',
          gatewayStarted: true,
          interactiveReady,
          unattendedAutonomyPaused: true,
          interruptedResumeTransition: true,
          recoveryDocumentMissing: true,
        };
      }
      return null;
    }
    if (doc === UNREADABLE_RECOVERY_STATE) {
      return {
        mode: 'safe-start-recovery',
        gatewayStarted: true,
        interactiveReady,
        unattendedAutonomyPaused: true,
        interruptedResumeTransition,
        readError: true,
      };
    }
    return {
      ...doc,
      gatewayStarted: true,
      interactiveReady,
      ...(interruptedResumeTransition ? {
        mode: 'safe-start-recovery',
        unattendedAutonomyPaused: true,
        interruptedResumeTransition: true,
      } : {}),
    };
  }

  const requestHandler = (req, res) => {
    res.once('finish', () => {
      if (retiring) server.closeIdleConnections?.();
    });
    const run = (async () => {
      if (retiring) {
        res.writeHead(503, { Connection: 'close' });
        res.end('Gateway is shutting down');
        return;
      }
      const reqPath = (req.url || '/').split('?')[0];
      if (reqPath === '/healthz') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        if (healthzMode === 'minimal') {
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        const liveRecovery = readLiveRecoveryState();
        res.end(JSON.stringify({
          ok: true,
          protocol: PROTOCOL_V1,
          connections: connections.size,
          providers: registrations.size + (builtinStateProvider ? 1 : 0) + (builtinControlProvider ? 1 : 0),
          state: activeStateStore && !activeStateStore.closed ? activeStateStore.summary() : null,
          compute: computeHealth(),
          ...(liveRecovery ? {
            recovery: {
              mode: liveRecovery.mode,
              recoveryEpochId: liveRecovery.recoveryEpochId,
              interactiveReady: liveRecovery.interactiveReady,
              unattendedAutonomyPaused: Boolean(liveRecovery.unattendedAutonomyPaused),
              rpoHuman: liveRecovery.rpoHuman,
              steeringCard: liveRecovery.steeringCard || null,
            },
          } : {}),
          ...(forumStoreError ? { forum: { ok: false, ...forumStoreError } } : {}),
          ...(agentQueueStoreError ? { agentQueues: { ok: false, ...agentQueueStoreError } } : {}),
          ...(forgeStoreError ? { forge: { ok: false, ...forgeStoreError } } : {}),
        }));
        return;
      }
      if (reqPath === '/api/v1/recovery' && req.method === 'GET') {
        const authRes = await authenticateHttpActor(req);
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'unauthorized', message: authRes.message }));
          return;
        }
        if (Array.isArray(statePolicy?.allowedPrincipals) && statePolicy.allowedPrincipals.length > 0) {
          if (!statePolicy.allowedPrincipals.includes(authRes.actor.principal)) {
            res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ ok: false, code: 'forbidden', message: `Principal "${authRes.actor.principal}" is not authorized for recovery state` }));
            return;
          }
        }
        const liveRecovery = readLiveRecoveryState();
        if (!liveRecovery) {
          res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'No active recovery state configured' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, recovery: liveRecovery }));
        return;
      }
      if (reqPath === '/api/v1/recovery/resume' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        if (Array.isArray(statePolicy?.allowedPrincipals) && statePolicy.allowedPrincipals.length > 0) {
          if (!statePolicy.allowedPrincipals.includes(authRes.actor.principal)) {
            res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ ok: false, code: 'forbidden', message: `Principal "${authRes.actor.principal}" is not authorized for recovery mutations` }));
            return;
          }
        }
        if (!isAdminActor(authRes.actor, statePolicy)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Resuming restored autonomy requires admin role' }));
          return;
        }
        if (!recoveryStatePath || !existsSync(recoveryStatePath)) {
          res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'No active recovery state configured' }));
          return;
        }
        if (!activeStateStore || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) {
          res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'state-unavailable', message: 'Live writable Gateway state store is unavailable' }));
          return;
        }
        let body;
        try {
          body = await readHttpJsonBody(req, { maxBytes: 64 * 1024, trim: true });
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err?.message || 'Invalid JSON body' }));
          return;
        }
        try {
          const { resumeRestoredAutonomy } = await import('./backup-archive.mjs');
          const out = await resumeRestoredAutonomy({
            recoveryStatePath,
            operatorOverrides: Array.isArray(body?.operatorOverrides) ? body.operatorOverrides : [],
            applyLiveResume: (ctx) => activeStateStore.applyRecoveryResume(ctx),
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: true, ...out }));
        } catch (err) {
          res.writeHead(409, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'recovery-resume-blocked', message: err?.message || String(err) }));
        }
        return;
      }
      if (handleArtifactsHttp && reqPath.startsWith('/api/v1/artifacts')) {
        const handled = await handleArtifactsHttp(req, res);
        if (handled) return;
      }
      if (reqPath === '/api/v1/fence/status' && req.method === 'GET') {
        const authRes = await authenticateHttpActor(req);
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Principal is not permitted to access Gateway custody state' }));
          return;
        }
        if (!activeResourceFence) {
          res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'Resource fence not configured' }));
          return;
        }
        const custody = activeResourceFence.listCustody().filter(e => isMachineAuthorizedForPrincipal({
          machineId: e.machineId,
          principal: authRes.actor.principal,
          roles: authRes.actor.roles,
          allowedMachines: authRes.actor.allowedMachines,
        }).ok);
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, authorityIncarnation: activeResourceFence.authorityIncarnation, custody }));
        return;
      }
      if (reqPath === '/api/v1/fence/sync' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor) || !canActorWriteState(authRes.actor, statePolicy)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Custody synchronization requires permitted write permission' }));
          return;
        }
        if (!activeResourceFence || isAuthorityRestricted()) {
          const unavailable = isAuthorityRestricted() || authoritySchemaWarnings.length > 0;
          res.writeHead(unavailable ? 503 : 404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({
            ok: false,
            code: isStateRestricted() ? 'read-only-or-standby' : (unavailable ? 'authority-unavailable' : 'not-found'),
            message: authorityTransitionError
              ? `Resource fence admissions closed after incomplete authority transition: ${authorityTransitionError}`
              : 'Resource fence unavailable for mutations',
          }));
          return;
        }
        let body;
        try { body = await readHttpJsonBody(req); }
        catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        if (refuseLateAuthorityAdmission(res)) return;
        const mId = typeof body?.machineId === 'string' ? body.machineId.trim().toLowerCase() : '';
        if (!mId) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-input', message: 'machineId is required' }));
          return;
        }
        const mAuth = isMachineAuthorizedForPrincipal({
          machineId: mId,
          principal: authRes.actor.principal,
          roles: authRes.actor.roles,
          allowedMachines: Array.isArray(authRes.actor.allowedMachines)
            ? authRes.actor.allowedMachines.map(m => (m === '*' ? '*' : String(m).toLowerCase()))
            : authRes.actor.allowedMachines,
        });
        if (!mAuth.ok) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: mAuth.message }));
          return;
        }
        try {
          const synced = activeResourceFence.reconcileHostCustody({
            machineId: mId,
            custodyEntries: Array.isArray(body.custodyEntries) ? body.custodyEntries : [],
            releasedKeys: Array.isArray(body.releasedKeys) ? body.releasedKeys : [],
          }, verifyHostRelease);
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: true, ...synced }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'fence-sync-error', message: err.message }));
        }
        return;
      }
      if (reqPath === '/api/v1/broker/grants' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor) || !isAdminActor(authRes.actor, statePolicy)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Issuing broker write grants requires permitted admin role' }));
          return;
        }
        if (!activeWriteBroker || isAuthorityRestricted()) {
          const unavailable = isAuthorityRestricted() || authoritySchemaWarnings.length > 0;
          res.writeHead(unavailable ? 503 : 404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({
            ok: false,
            code: isStateRestricted() ? 'read-only-or-standby' : (unavailable ? 'authority-unavailable' : 'not-found'),
            message: authorityTransitionError
              ? `Write broker admissions closed after incomplete authority transition: ${authorityTransitionError}`
              : 'Write broker unavailable for mutations',
          }));
          return;
        }
        let body;
        try { body = await readHttpJsonBody(req); }
        catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        try {
          if (refuseLateAuthorityAdmission(res)) return;
          if (typeof body?.idempotencyKey !== 'string' || !body.idempotencyKey.trim()) {
            throw new Error('Broker grant requires idempotencyKey');
          }
          const grant = activeWriteBroker.issueGrant({
            actor: body.actor,
            provider: body.provider || 'github',
            repo: body.repo,
            allowedOperations: body.allowedOperations,
            ttlSec: body.ttlSec,
            idempotencyKey: body.idempotencyKey,
            issuer: authRes.actor.principal,
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: true, grant }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'broker-grant-error', message: err.message }));
        }
        return;
      }
      if (reqPath === '/api/v1/broker/writes' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor) || !canActorWriteState(authRes.actor, statePolicy)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'External write execution requires permitted write permission' }));
          return;
        }
        if (!activeWriteBroker || isAuthorityRestricted()) {
          const unavailable = isAuthorityRestricted() || authoritySchemaWarnings.length > 0;
          res.writeHead(unavailable ? 503 : 404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({
            ok: false,
            code: isStateRestricted() ? 'read-only-or-standby' : (unavailable ? 'authority-unavailable' : 'not-found'),
            message: authorityTransitionError
              ? `Write broker admissions closed after incomplete authority transition: ${authorityTransitionError}`
              : 'Write broker unavailable for mutations',
          }));
          return;
        }
        let body;
        try { body = await readHttpJsonBody(req); }
        catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        if (refuseLateAuthorityAdmission(res)) return;
        if (!hasBrokerExecutor(body?.operation)) {
          res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'broker-executor-unavailable', message: `No Gateway provider executor configured for operation "${String(body?.operation || '')}"` }));
          return;
        }
        try {
          const out = await activeWriteBroker.submitExternalWrite({
            grantId: body.grantId,
            actor: authRes.actor.principal,
            idempotencyKey: body.idempotencyKey,
            target: body.target,
            operation: body.operation,
            payload: body.payload || {},
            executeFn: writeReq => runBrokerProviderWrite(writeReq, authRes.actor),
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: true, ...out }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'broker-write-error', message: err.message }));
        }
        return;
      }
      if (reqPath === '/api/v1/broker/reconcile' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor) || !isAdminActor(authRes.actor, statePolicy)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Reconciling unknown writes requires permitted admin role' }));
          return;
        }
        if (!activeWriteBroker || isAuthorityRestricted()) {
          const unavailable = isAuthorityRestricted() || authoritySchemaWarnings.length > 0;
          res.writeHead(unavailable ? 503 : 404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({
            ok: false,
            code: isStateRestricted() ? 'read-only-or-standby' : (unavailable ? 'authority-unavailable' : 'not-found'),
            message: authorityTransitionError
              ? `Write broker admissions closed after incomplete authority transition: ${authorityTransitionError}`
              : 'Write broker unavailable for mutations',
          }));
          return;
        }
        let body;
        try { body = await readHttpJsonBody(req); }
        catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        try {
          if (refuseLateAuthorityAdmission(res)) return;
          const intent = activeWriteBroker.reconcileUnknownOutcome(body.intentId, {
            resolvedStatus: body.resolvedStatus,
            evidence: body.evidence || {},
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: true, intent }));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'broker-reconcile-error', message: err.message }));
        }
        return;
      }
      if (reqPath === '/api/v1/broker/intents' && req.method === 'GET') {
        const authRes = await authenticateHttpActor(req);
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Principal is not permitted to inspect broker intents' }));
          return;
        }
        if (!activeWriteBroker) {
          res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'Write broker not configured' }));
          return;
        }
        const admin = isAdminActor(authRes.actor, statePolicy);
        let intents = activeWriteBroker.listIntents();
        if (!admin) intents = intents.filter(i => i.actor === authRes.actor.principal);
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, authorityIncarnation: activeWriteBroker.authorityIncarnation, intents }));
        return;
      }
      if (reqPath === '/api/v1/fleet/reconcile-nudge' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        if (!isAllowedPrincipal(authRes.actor)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Principal is not permitted to nudge fleet reconciliation' }));
          return;
        }
        if (!isAdminActor(authRes.actor, statePolicy)) {
          res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden', message: 'Fleet reconcile nudge requires admin role' }));
          return;
        }
        let body = {};
        try {
          body = await readHttpJsonBody(req, { maxBytes: 16 * 1024, trim: true });
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          res.writeHead(400, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-nudge', message: 'Reconcile nudge body must be a JSON object' }));
          return;
        }
        try {
          const result = broadcastReconcileNudge({
            ...body,
            actor: authRes.actor,
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify(result));
        } catch (err) {
          const status = err?.status === 403 ? 403 : 400;
          const code = err?.code || (status === 403 ? 'forbidden' : 'invalid-nudge');
          res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code, message: err.message }));
        }
        return;
      }
      if (browserAuthHandler?.hasOidc && reqPath === '/auth/login' && req.method === 'GET') {
        try {
          await browserAuthHandler.handleOidcLogin(req, res);
        } catch {
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ ok: false, code: 'oidc-provider-error', message: 'OIDC login failed' }));
          }
        }
        return;
      }
      if (browserAuthHandler?.hasOidc && reqPath === '/auth/callback' && req.method === 'GET') {
        try {
          await browserAuthHandler.handleOidcCallback(req, res);
        } catch {
          if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ ok: false, code: 'oidc-provider-error', message: 'OIDC callback failed' }));
          }
        }
        return;
      }
      if (browserAuthHandler?.hasOidc && reqPath === '/auth/logout' && req.method === 'POST') {
        await browserAuthHandler.handleOidcLogout(req, res);
        return;
      }
      if (controlPlane && req.method === 'GET' && (reqPath === '/ui' || reqPath === '/ui/')) {
        if (browserAuthHandler) {
          // Always require browser SSO credentials on `/ui` when browserAuth is enabled (never admit Bearer alone to SSO UI).
          const authRes = await browserAuthHandler.authenticateRequest(req, { requireCsrf: false, requireSameOrigin: false });
          if (!authRes.ok) {
            if (authRes.status === 401 && browserAuthHandler.hasOidc) {
              // Append `#` to clear any browser URL fragment before redirecting through `/auth/login` to the IdP.
              res.writeHead(302, {
                Location: `/auth/login?next=${encodeURIComponent(reqPath)}#`,
                'Cache-Control': 'no-store',
              });
              res.end();
              return;
            }
            res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ ok: false, code: authRes.status === 400 ? 'https-required' : 'unauthorized', message: authRes.message }));
            return;
          }
        }
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws: wss:;",
        });
        res.end(browserAuthHandler ? observatoryHtmlSso : observatoryHtml);
        return;
      }
      if (controlPlane && reqPath === '/api/v1/observatory' && req.method === 'GET') {
        const authRes = await authenticateHttpActor(req);
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        const reply = await controlPlane.dispatch({ op: 'observatory.snapshot', params: {} }, authRes.actor);
        res.writeHead(reply.ok ? 200 : (reply.code === 'forbidden' ? 403 : 400), { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(reply));
        return;
      }
      if (controlPlane && reqPath === '/api/v1/rpc' && req.method === 'POST') {
        const authRes = await authenticateHttpActor(req, { requireCsrf: true, requireSameOrigin: true });
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: authRes.status === 403 ? 'forbidden' : 'unauthorized', message: authRes.message }));
          return;
        }
        let body;
        try { body = await readHttpJsonBody(req); }
        catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        const controller = (body?.op === 'prs.wait' || body?.op === 'prs.waitReconcile') ? new AbortController() : null;
        if (controller) {
          if (res.destroyed) controller.abort();
          else res.once('close', () => controller.abort());
        }
        const reply = await controlPlane.dispatch(body, authRes.actor, { signal: controller?.signal });
        if (res.destroyed) return;
        const status = reply.ok ? 200 : (reply.code === 'forbidden' ? 403 : (reply.code === 'not-found' ? 404 : (reply.code === 'conflict' ? 409 : 400)));
        res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(reply));
        return;
      }
      if (controlPlane && reqPath === '/api/v1/events' && req.method === 'GET') {
        const authRes = await authenticateHttpActor(req);
        if (!authRes.ok) {
          res.writeHead(authRes.status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'unauthorized', message: authRes.message }));
          return;
        }
        const authCheck = await controlPlane.dispatch({ op: 'machines.list', params: { limit: 1 } }, authRes.actor);
        if (!authCheck.ok) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(authCheck));
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-store',
          Connection: 'keep-alive',
        });
        res.write(`event: connected\ndata: ${JSON.stringify({ protocol: GATEWAY_CONTROL_PROTOCOL, timestamp: new Date().toISOString() })}\n\n`);
        const unsub = controlPlane.subscribeEvents(ev => {
          if (!res.writableEnded) res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
        }, authRes.actor);
        let cancelSseExpiry = () => {};
        const sseEntry = {
          res,
          unsub,
          sessionId: authRes.sessionId || null,
          close() {
            cleanupSse();
            if (!res.writableEnded) { try { res.end(); } catch {} }
          },
        };
        const cleanupSse = () => {
          if (!activeSseClients.has(sseEntry)) return;
          activeSseClients.delete(sseEntry);
          cancelSseExpiry();
          unsub();
        };
        activeSseClients.add(sseEntry);
        cancelSseExpiry = scheduleExpiryClose(authRes.expiresAtMs, () => sseEntry.close());
        req.on('close', cleanupSse);
        res.on('close', cleanupSse);
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    })().catch(err => {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'internal-error', message: err?.message || 'Internal error' }));
      } else if (!res.writableEnded) {
        res.end();
      }
    });
    activeHttpRequests.add(run);
    const forget = () => activeHttpRequests.delete(run);
    run.then(forget, forget);
  };

  const server = tls
    ? createHttpsServer(tls, requestHandler)
    : createHttpServer(requestHandler);

  server.on('upgrade', (req, socket, head) => {
    if (retiring) { socket.destroy(); return; }
    const reqPath = (req.url || '/').split('?')[0];
    const wsKey = req.headers['sec-websocket-key'];
    const upgrade = String(req.headers.upgrade || '').toLowerCase();

    // Authenticated direct Hub AHP WebSocket proxy: `/api/v1/hosts/:hostId/ahp`
    const ahpMatch = controlPlane ? reqPath.match(/^\/api\/v1\/hosts\/([^/]+)\/ahp$/u) : null;
    if (ahpMatch && upgrade === 'websocket' && typeof wsKey === 'string') {
      let cleaned = false;
      let streamCleanup = null;
      let cancelExpiry = () => {};
      const entry = {
        sessionId: null,
        close() {
          if (cleaned) return;
          cleaned = true;
          cancelExpiry();
          activeAhpProxies.delete(entry);
          if (streamCleanup) { try { streamCleanup(); } catch {} }
          if (!socket.destroyed) { try { socket.destroy(); } catch {} }
        },
      };
      activeAhpProxies.add(entry);
      socket.on('error', () => entry.close());
      socket.on('close', () => entry.close());

      Promise.resolve((async () => {
        const wsProto = String(req.headers['sec-websocket-protocol'] || '');
        const bearerProto = wsProto.split(',').map(s => s.trim()).find(s => s.startsWith('aperture-bearer.'));
        const synthReq = bearerProto && !req.headers.authorization
          ? { headers: { ...req.headers, authorization: `Bearer ${bearerProto.slice('aperture-bearer.'.length)}` }, socket: req.socket }
          : req;
        const authRes = await authenticateHttpActor(synthReq, { requireCsrf: false, requireSameOrigin: true });
        if (cleaned || socket.destroyed) return;
        if (!authRes.ok) {
          socket.write(authRes.status === 403 ? 'HTTP/1.1 403 Forbidden\r\n\r\n' : 'HTTP/1.1 401 Unauthorized\r\n\r\n');
          entry.close();
          return;
        }
        entry.sessionId = authRes.sessionId || null;
        cancelExpiry = scheduleExpiryClose(authRes.expiresAtMs, () => entry.close());
        let hostId;
        try {
          hostId = decodeURIComponent(ahpMatch[1]);
        } catch {
          socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
          entry.close();
          return;
        }
        const hostsReply = await controlPlane.dispatch({ op: 'hosts.list', params: {} }, authRes.actor);
        if (cleaned || socket.destroyed) return;
        if (!hostsReply.ok) {
          socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
          entry.close();
          return;
        }
        const host = (hostsReply.result || []).find(h => h.hostId === hostId);
        if (!host) {
          socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
          entry.close();
          return;
        }
        // Opaque AHP tunnel can drive mutating agent turns: enforce write role, Host ownership, and machine authorization!
        const authCheck = controlPlane.authorizeHostTunnel(host, authRes.actor);
        if (!authCheck.ok) {
          socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
          entry.close();
          return;
        }
        const opened = await openHubStream({
          service: host.service,
          role: host.role,
          machineId: host.machineId,
          providerHostId: host.hostId,
          actor: authRes.actor,
          timeoutMs: 10_000,
        });
        if (cleaned || socket.destroyed) { if (opened.ok) opened.stream.end(0, 'client-closed'); return; }
        if (!opened.ok) {
          socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
          entry.close();
          return;
        }
        streamCleanup = () => opened.stream.end(0, 'hub-proxy-closed');
        const forwardToClient = createWs101SubprotocolInjector(
          bearerProto || null,
          chunk => { if (!socket.destroyed) socket.write(chunk); },
        );
        opened.stream.onData(forwardToClient);
        opened.stream.onClose(() => entry.close());
        socket.on('data', chunk => { try { opened.stream.write(chunk); } catch { entry.close(); } });
        const upgradeReq = `GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: ${req.headers['sec-websocket-version'] || '13'}\r\nSec-WebSocket-Key: ${wsKey}\r\n\r\n`;
        opened.stream.write(Buffer.from(upgradeReq, 'utf8'));
        if (head?.length) opened.stream.write(head);
      })()).catch(() => {
        if (!socket.destroyed) { try { socket.write('HTTP/1.1 500 Internal Server Error\r\n\r\n'); } catch {} }
        entry.close();
      });
      return;
    }

    if (reqPath !== path || upgrade !== 'websocket' || typeof wsKey !== 'string') {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = computeWebSocketAccept(wsKey);
    socket.write([
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '\r\n',
    ].join('\r\n'));

    const attached = attachConnection({
      sendRaw: frameBuf => { if (!socket.destroyed) socket.write(encodeWsFrame(0x02, frameBuf)); },
      closeRaw: () => {
        if (!socket.destroyed) {
          try { socket.write(encodeWsFrame(0x08, Buffer.alloc(0))); } catch {}
          socket.end();
        }
      },
      destroyRaw: () => {
        if (!socket.destroyed) {
          try { socket.write(encodeWsFrame(0x08, Buffer.alloc(0))); } catch {}
          socket.destroy();
        }
      },
    });

    const parser = createWsServerFrameParser({
      onMessage: msgBuf => { attached.handleFrame(msgBuf); },
      onPing: payload => { if (!socket.destroyed) socket.write(encodeWsFrame(0x0a, payload)); },
      onClose: () => { attached.teardown(); socket.end(); },
    });

    socket.on('data', chunk => {
      try { parser(chunk); }
      catch { attached.teardown(); socket.destroy(); }
    });
    socket.on('close', () => attached.teardown());
    socket.on('error', () => { attached.teardown(); socket.destroy(); });

    // Process any bytes pipelined immediately after the HTTP Upgrade header!
    if (head && head.length) {
      try { parser(head); }
      catch { attached.teardown(); socket.destroy(); }
    }
  });

  let moderatorSweepInFlight = false;
  let distillationInFlight = false;
  let nextModeratorSweepAt = 0;
  function canRunMaintenance() {
    if (maintenanceClosed || !activeStateStore || activeStateStore.closed || activeStateStore.standby || activeStateStore.readOnly) return false;
    try { activeStateStore.assertWritable?.(); }
    catch { return false; }
    return !activeStateStore.autonomyPaused && !readLiveRecoveryState()?.unattendedAutonomyPaused;
  }

  function assertAutomaticMaintenanceAllowed() {
    if (!canRunMaintenance()) throw new StateStoreError('recovery-paused', 'Automatic maintenance is paused');
  }

  async function sweepBackendThreads() {
    const threads = await listSweepThreads();
    if (!canRunMaintenance()) return;
    if (!Array.isArray(threads)) throw new StateStoreError('invalid-input', 'Moderator thread scan must return an array of threads');
    await controlPlane.runModeratorSweep({ threads }, { principal: hubMachineId, roles: ['admin'] }, assertAutomaticMaintenanceAllowed);
  }

  // Evict dead/half-open connections promptly (teardown + destroy socket).
  const sweepTimer = setInterval(() => {
    openAgendaIfWritable();
    void reconcileAgendaContinuations();
    const now = Date.now();
    for (const conn of [...connections.values()]) {
      if (now - conn.lastSeenMs > heartbeatTimeoutMs) {
        const cId = conn.id;
        const departedMachineId = conn.authenticated ? conn.machineId : null;
        // Evict registrations & close peer streams immediately even if TCP socket is half-open.
        connections.delete(cId);
        for (const regId of conn.regIds) registrations.delete(regId);
        conn.regIds.clear();
        for (const [localId, splice] of conn.streams.entries()) {
          conn.streams.delete(localId);
          if (splice.builtinSession) {
            splice.builtinSession.onClose();
          } else if (splice.peerConn && splice.peerConn.streams.has(splice.peerStreamId)) {
            splice.peerConn.streams.delete(splice.peerStreamId);
            splice.peerConn.sendFrame(encodeClose(splice.peerStreamId, 1001, 'peer-timeout'));
          }
        }
        if (departedMachineId) syncMachinePresence(departedMachineId);
        conn.destroy();
      }
    }
    if (pendingPresenceResync.size > 0 && activeStateStore && !activeStateStore.closed && !activeStateStore.standby) {
      for (const machineId of [...pendingPresenceResync]) {
        syncMachinePresence(machineId);
      }
    }
    if (canMutateFence()) {
      try { activeResourceFence.evaluatePartitions(); } catch {}
    }
    if (browserAuthHandler && (activeAhpProxies.size > 0 || activeSseClients.size > 0)) {
      browserAuthHandler.checkSecretRotation();
    }
    runComputeProvisionalReconciliation();
    if (agentQueueOpenRetry || scanQueueOrphans || pendingQueueReclaims.size) getAgentQueueStore({ create: false });
    if (activeAgentQueueStore && !isStateRestricted()) {
      controlPlane?.reconcileQueueHostClaims(activeAgentQueueStore)?.catch(err => reportStateError(err, { op: 'agents.queue.settleHost' }));
    }
    if (canRunMaintenance()) {
      try {
        const routines = getRoutinesStore(false);
        if (routines && !routines.recoveryPaused?.()) {
          controlPlane.tickRoutines({ waitForWork: false }).catch(err => reportStateError(err, { subsystem: 'routines-tick' }));
        }
      } catch (err) {
        reportStateError(err, { subsystem: 'routines-recovery' });
      }
    }
    if (!canRunMaintenance()) return;
    sweepIdleSessions().catch(err => reportStateError(err, 'idle-session-retirement'));
    if (typeof listSweepThreads === 'function' && activeModeratorCoordinator && !moderatorSweepInFlight && now >= nextModeratorSweepAt) {
      nextModeratorSweepAt = now + moderatorSweepIntervalMs;
      moderatorSweepInFlight = true;
      sweepBackendThreads()
        .catch(err => reportStateError(err, { subsystem: 'moderator-sweep' }))
        .finally(() => { moderatorSweepInFlight = false; });
    }
    if (!distillationInFlight && (lazyKnowledgeDistiller?.queueLength() ?? distillationJobStore?.countDistillationJobs() ?? 0) > 0) {
      distillationInFlight = true;
      controlPlane.processIdleDistillation({ maxJobs: 2 }, assertAutomaticMaintenanceAllowed)
        .catch(err => reportStateError(err, { subsystem: 'working-wiki' }))
        .finally(() => { distillationInFlight = false; });
    }
  }, Math.min(30_000, Math.max(5_000, Math.floor(heartbeatTimeoutMs / 3))));
  sweepTimer.unref();
  queueMicrotask(() => { try { runComputeProvisionalReconciliation(); } catch {} });

  function advanceAuthorityIncarnation({ incarnationFloor = 1 } = {}) {
    const curFence = activeResourceFence ? activeResourceFence.authorityIncarnation : 0;
    const curBroker = activeWriteBroker ? activeWriteBroker.authorityIncarnation : 0;
    const nextInc = Math.max(curFence + 1, curBroker + 1, incarnationFloor);
    // Mark admissions closed BEFORE committing either DB so a partial failure between separate
    // SQLite databases (fence advanced while broker failed) keeps all write admissions closed!
    authorityTransitionError = `authority incarnation transition to ${nextInc} incomplete`;
    try {
      if (activeWriteBroker) activeWriteBroker.advanceIncarnation(nextInc);
      if (activeResourceFence) activeResourceFence.advanceIncarnation(nextInc);
      if (!isAuthorityAligned()) {
        throw new Error('Authority incarnation mismatch between resource-fence and write-broker after transition');
      }
      authorityTransitionError = null;
      return nextInc;
    } catch (err) {
      authorityTransitionError = err?.message || String(err);
      throw err;
    }
  }

  /**
   * Opens or refreshes owned fence and broker handles at their latest persisted incarnation
   * (used right after acquiring active writer ownership on startup or standby promotion) and
   * advances both atomically so the promoted Hub holds usable, current authority handles.
   */
  function activateAuthority({ incarnationFloor = 1 } = {}) {
    if (isStateRestricted()) {
      throw new Error('Cannot activate Gateway authority while state store is in standby or read-only mode');
    }
    authorityTransitionError = 'authority activation in progress';
    brokerRecoveryReady = true;
    try {
      if (ownsResourceFence && activeResourceFence && activeResourceFence.handleIncarnation !== activeResourceFence.authorityIncarnation) {
        activeResourceFence.close();
        activeResourceFence = null;
      }
      if (ownsWriteBroker && activeWriteBroker && activeWriteBroker.handleIncarnation !== activeWriteBroker.authorityIncarnation) {
        activeWriteBroker.close();
        activeWriteBroker = null;
      }
      if (ownsResourceFence && resourceFencePath && !activeResourceFence) {
        activeResourceFence = safeOpenAuthorityDb('resource-fence', openLocalResourceFence, resourceFencePath);
      }
      if (ownsWriteBroker && writeBrokerPath && !activeWriteBroker) {
        activeWriteBroker = safeOpenAuthorityDb('write-broker', openWriteBroker, writeBrokerPath);
      }
      activeWriteBroker?.recoverStoppedExecutors?.();
      if (!activeResourceFence && !activeWriteBroker) {
        authorityTransitionError = null;
        authorityReady = true;
        getAgentQueueStore({ create: false });
        return null;
      }
      const next = advanceAuthorityIncarnation({ incarnationFloor });
      authorityReady = true;
      getAgentQueueStore({ create: false });
      return next;
    } catch (err) {
      authorityTransitionError = err?.message || String(err);
      throw err;
    }
  }

  function broadcastReconcileNudge({
    suiteId = null,
    branch = null,
    revision = null,
    source = null,
    machines = null,
    actor = null,
  } = {}) {
    let safeSuiteId = null;
    if (suiteId !== null && suiteId !== undefined && suiteId !== '') {
      if (typeof suiteId !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/u.test(suiteId.trim())) {
        throw new Error(`Invalid suiteId: "${suiteId}"`);
      }
      safeSuiteId = suiteId.trim();
    }
    let safeBranch = null;
    if (branch !== null && branch !== undefined && branch !== '') {
      if (typeof branch !== 'string' || branch.trim().length > 128 || /[\r\n\0]/u.test(branch)) {
        throw new Error(`Invalid branch: "${branch}"`);
      }
      safeBranch = branch.trim();
    }
    let safeRevision = null;
    if (revision !== null && revision !== undefined && revision !== '') {
      if (typeof revision !== 'string' || !/^[a-f0-9]{7,64}$/iu.test(revision.trim())) {
        throw new Error(`Invalid revision: "${revision}"`);
      }
      safeRevision = revision.trim().toLowerCase();
    }
    let safeSource = null;
    if (source !== null && source !== undefined && source !== '') {
      if (typeof source !== 'string' || source.trim().length > 128 || /[\r\n\0]/u.test(source)) {
        throw new Error(`Invalid source: "${source}"`);
      }
      safeSource = source.trim();
    }
    let targetSet = null;
    if (machines !== null && machines !== undefined) {
      if (!Array.isArray(machines)) {
        throw new Error('machines must be an array of machine IDs');
      }
      const normalized = machines.map(m => assertValidName(String(m).trim(), 'machineId'));
      if (actor) {
        const denied = normalized.find(m => !isProviderMachineAllowedForActor(m, actor));
        if (denied) {
          const err = new Error(`Actor "${actor.principal}" is not authorized to nudge machine "${denied}"`);
          err.status = 403;
          err.code = 'forbidden';
          throw err;
        }
      }
      targetSet = new Set(normalized);
    }
    const ts = new Date().toISOString();
    const frame = encodeControl({
      op: 'reconcile-nudge',
      ...(safeSuiteId ? { suiteId: safeSuiteId } : {}),
      ...(safeBranch ? { branch: safeBranch } : {}),
      ...(safeRevision ? { revision: safeRevision } : {}),
      ...(safeSource ? { source: safeSource } : {}),
      ts,
    });
    const nudgedSet = new Set();
    let connectionCount = 0;
    for (const conn of connections.values()) {
      if (!conn.authenticated || !conn.machineId) continue;
      if (targetSet && !targetSet.has(conn.machineId)) continue;
      if (actor && !isProviderMachineAllowedForActor(conn.machineId, actor)) continue;
      conn.sendFrame(frame);
      nudgedSet.add(conn.machineId);
      connectionCount++;
    }
    return {
      ok: true,
      nudged: [...nudgedSet].sort(),
      connectionCount,
      suiteId: safeSuiteId,
      branch: safeBranch,
      revision: safeRevision,
      source: safeSource,
      ts,
    };
  }

  async function sweepIdleSessions() {
    await controlPlane?.sweepIdleSessions();
  }

  let closePromise;
  return {
    server,
    stateStore: activeStateStore,
    get resourceFence() { return activeResourceFence; },
    get writeBroker() { return activeWriteBroker; },
    get authoritySchemaWarnings() { return [...authoritySchemaWarnings]; },
    artifactStore: activeArtifactStore,
    get forgeStore() { return getForgeStore(); },
    get forgeStoreError() { return forgeStoreError; },
    advanceAuthorityIncarnation,
    activateAuthority,
    suspendAuthority() {
      authorityReady = false;
      brokerRecoveryReady = false;
      activeWriteBroker?.abortInFlightExecutions?.('Gateway writer ownership lost');
    },
    computePoolStore: activeComputePoolStore,
    get agendaScheduler() { return activeAgendaScheduler; },
    reconcileAgendaContinuations,
    get routinesStore() { return getRoutinesStore(false); },
    get forumStore() { return getForumStore(); },
    get forumStoreError() { return forumStoreError; },
    get routingIntakeStore() { return getRoutingIntakeStore(); },
    get routingIntakeStoreError() { return routingIntakeStoreError; },
    initializeForumStore,
    get agentQueueStore() { return getAgentQueueStore(); },
    get agentQueueStoreError() { return agentQueueStoreError; },
    statelessRouter: activeStatelessRouter,
    moderatorCoordinator: activeModeratorCoordinator,
    get knowledgeDistiller() { return getEffectiveKnowledgeDistiller(); },
    reconcileLivePresence,
    broadcastReconcileNudge,
    sweepIdleSessions,
    listProviders,
    attachStdio(readable, writable) {
      const attached = attachConnection({
        sendRaw: frameBuf => { if (writable.writable) writable.write(packLengthPrefixed(frameBuf)); },
        closeRaw: () => { try { writable.end(); } catch {} },
        destroyRaw: () => { try { writable.end(); readable.destroy?.(); } catch {} },
      });
      const parser = createLengthPrefixedParser(buf => {
        attached.handleFrame(buf);
      });
      readable.on('data', chunk => {
        try { parser(chunk); } catch { attached.teardown(); attached.destroy(); }
      });
      readable.on('end', () => attached.teardown());
      readable.on('close', () => attached.teardown());
      readable.on('error', () => attached.teardown());
      return attached;
    },
    listen(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve(server.address()));
      });
    },
    close({ httpDrainTimeoutMs = 30_000 } = {}) {
      if (closePromise) return closePromise;
      if (!Number.isSafeInteger(httpDrainTimeoutMs) || httpDrainTimeoutMs < 0 || httpDrainTimeoutMs > 2_147_483_647) {
        throw new RangeError('httpDrainTimeoutMs must be a non-negative timeout in milliseconds');
      }
      retiring = true;
      closing = true;
      const retirementDrain = controlPlane?.stopIdleRetirement().catch(err => reportStateError(err, 'idle-session-retirement'));
      const controlDrain = controlPlane?.drain({ timeoutMs: 5000 });
      const brokerDrain = activeWriteBroker?.shutdown?.();
      const httpDrain = new Promise(resolveClose => {
        const timer = setTimeout(() => server.closeAllConnections?.(), httpDrainTimeoutMs);
        timer.unref();
        // Keep the deadline until the server has flushed the last admitted response.
        server.close(() => { clearTimeout(timer); resolveClose(); });
        server.closeIdleConnections?.();
      });
      maintenanceClosed = true;
      clearInterval(sweepTimer);
      forgeRetiring = true;
      activeForgeStore?.cancelWaits?.();
      stopAgendaDeadlines?.();
      routinesClosing = true;
      controlPlane?.stopRoutineAdmission();
      closePromise = (async () => {
        // An admitted retirement can still need its Host stream to confirm shutdown.
        if (retirementDrain) await retirementDrain;
        if (browserAuthHandler) {
          try { browserAuthHandler.close(); } catch {}
        }
        for (const sse of [...activeSseClients]) {
          try { sse.close(); } catch {}
        }
        server.closeIdleConnections?.();
        for (const proxy of [...activeAhpProxies]) {
          try { proxy.close(); } catch {}
        }
        const departedMachines = new Set();
        for (const conn of [...connections.values()]) {
          if (conn.authenticated && conn.machineId) departedMachines.add(conn.machineId);
          for (const splice of conn.streams.values()) {
            if (splice.builtinSession) splice.builtinSession.onClose();
            splice.hubConsumer?.onClose({ code: 'hub-shutdown', reason: 'Gateway is shutting down' });
          }
          conn.streams.clear();
          conn.destroy();
        }
        connections.clear();
        registrations.clear();
        await Promise.allSettled([controlDrain, brokerDrain, httpDrain, controlPlane?.drainRoutines(), ...activeHttpRequests]);
        let storeErr = null;
        try { await activeForgeStore?.drain?.(); } catch (err) { storeErr = err; }
        if (activeStateStore && !activeStateStore.closed) {
          for (const machineId of departedMachines) syncMachinePresence(machineId);
          try {
            if (shouldCloseStore) activeStateStore.close();
            else activeStateStore.flush();
          } catch (err) { storeErr ??= err; }
        }
        if (ownsResourceFence && activeResourceFence) {
          try { activeResourceFence.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (ownsWriteBroker && activeWriteBroker) {
          try { activeWriteBroker.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (ownsRoutinesStore && activeRoutinesStore) {
          try { activeRoutinesStore.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        try { routinesReader?.close(); } catch (err) { if (!storeErr) storeErr = err; }
        if (ownsAgendaScheduler && activeAgendaScheduler) {
          try { activeAgendaScheduler.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (ownsForumStore && activeForumStore) {
          try { activeForumStore.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (ownsAgentQueueStore && activeAgentQueueStore) {
          try { activeAgentQueueStore.close(); } catch (err) { storeErr ??= err; }
        }
        if (ownsIntakeStore && activeRoutingIntakeStore) {
          try { activeRoutingIntakeStore.close(); } catch (err) { if (!storeErr) storeErr = err; }
          activeRoutingIntakeStore = null;
        }
        if (ownsArtifactStore && activeArtifactStore) {
          try { activeArtifactStore.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (ownsForgeStore && activeForgeStore) {
          try { activeForgeStore.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (ownsComputePoolStore && activeComputePoolStore) {
          try { activeComputePoolStore.close(); } catch (err) { if (!storeErr) storeErr = err; }
        }
        if (storeErr) throw storeErr;
      })();
      return closePromise;
    },
  };
}

