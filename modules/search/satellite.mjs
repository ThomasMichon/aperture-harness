import { assertValidName } from '../gateway/protocol.mjs';
import { createGatewayStateClient } from '../gateway/state-client.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { authorizeTarget } from '../vault/client.mjs';
import { createHttpEmbedder, createSearchEngine } from './engine.mjs';
import {
  DEFAULT_DRAIN_GRACE_MS, DEFAULT_MAX_DOCS, MAX_SEARCH_MESSAGE_BYTES, MAX_SEARCH_REPLY_BYTES,
  RESERVED_GATEWAY_CORPUS_ID, SEARCH_PROTOCOL, SEARCH_SERVICE, SearchError,
} from './protocol.mjs';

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

function asList(res, key) {
  if (Array.isArray(res)) return res;
  if (res && Array.isArray(res[key])) return res[key];
  return [];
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
 * Stateless, replaceable containerized Aperture Search satellite.
 * - Registers on Aperture Gateway as `(service: "search", role: "provider", generation)`.
 * - Holds zero durable local state: builds hybrid BM25 + semantic index strictly in memory
 *   from mounted `:ro` corpora and Gateway's central `gateway-state` authority.
 */
export function createSearchSatellite({
  machineId,
  generation = 1,
  containerId = null,
  connector,
  stateClient = null,
  hubMachineId = null,
  corpora = [],
  includeGatewayState = true,
  index = {},
  embeddings = {},
  vault = null,
  policy = {},
  drainGraceMs = DEFAULT_DRAIN_GRACE_MS,
  embedder = null,
  fetchImpl = globalThis.fetch,
  nowIso = () => new Date().toISOString(),
  onError = null,
} = {}) {
  assertValidName(machineId, 'machineId');
  if (!connector || typeof connector.registerProvider !== 'function') {
    throw new SearchError('invalid-config', 'createSearchSatellite requires a Gateway connector');
  }
  for (const c of corpora) {
    if (c?.id === RESERVED_GATEWAY_CORPUS_ID) {
      throw new SearchError('invalid-config', `Corpus id "${RESERVED_GATEWAY_CORPUS_ID}" is reserved for Gateway central state`);
    }
  }

  const ownsStateClient = !stateClient;
  const gwState = stateClient || createGatewayStateClient({ connector, machineId: hubMachineId });
  const embeddingMode = embeddings.mode || 'hash-ngram';
  const allowRemoteGatewayState = embeddings.allowRemoteGatewayState === true;
  const skipGatewayEmbeddings = embeddingMode === 'http' && !allowRemoteGatewayState;
  const effectiveMaxDocs = Number.isInteger(index.maxDocs) && index.maxDocs > 0 ? index.maxDocs : DEFAULT_MAX_DOCS;
  const gatewayReservedDocs = includeGatewayState
    ? Math.max(1, Math.min(Math.floor(effectiveMaxDocs * 0.2), Math.floor(effectiveMaxDocs / 2)))
    : 0;

  let resolvedEmbedder = embedder;
  if (!resolvedEmbedder && embeddingMode === 'http') {
    resolvedEmbedder = createHttpEmbedder({
      endpoint: embeddings.endpoint,
      model: embeddings.model || null,
      dimensions: embeddings.dimensions ?? null,
      timeoutMs: embeddings.timeoutMs || 15_000,
      fetchImpl,
      getAuthHeader: embeddings.vaultBindingId
        ? async () => {
          const res = await authorizeTarget({
            bindingId: embeddings.vaultBindingId,
            targetUrl: embeddings.endpoint,
          }, {
            pipePath: vault?.pipePath || null,
            runtimeDir: vault?.runtimeDir || null,
            scopeKey: vault?.scopeKey || 'default',
          });
          const headerValue = res?.authorization || res?.headerValue || null;
          if (!res?.ok || !headerValue) {
            throw new SearchError('vault-refused', `Vault refused embedding auth (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
          }
          return { headerName: res.headerName || 'Authorization', headerValue };
        }
        : null,
    });
  }

  const engine = createSearchEngine({
    chunkLines: index.chunkLines,
    chunkOverlapLines: index.chunkOverlapLines,
    maxDocs: effectiveMaxDocs,
    gatewayReservedDocs,
    maxChunkChars: index.maxChunkChars,
    embeddingMode,
    embeddingDimensions: embeddings.dimensions ?? undefined,
    embedder: resolvedEmbedder,
    nowIso,
  });

  const activeStreams = new Set();
  const inFlight = new Set();
  let registration = null;
  let draining = false;
  let closed = false;
  let indexingPromise = null;
  let refreshTimer = null;
  let lastSeenRegId = null;
  let lastGatewayRefreshMs = 0;
  let lastGatewayAttemptMs = 0;
  let lastGatewayError = null;
  let lastCappedCollections = [];
  const gatewayRefreshIntervalMs = Number.isInteger(index.gatewayRefreshIntervalMs) && index.gatewayRefreshIntervalMs >= 1000
    ? index.gatewayRefreshIntervalMs
    : 60_000;

  function authorizeCaller(actor) {
    if (!actor || typeof actor.principal !== 'string' || !actor.principal) {
      throw new SearchError('unauthorized', 'Authenticated Gateway principal is required for Search operations');
    }
    if (Array.isArray(policy.allowedPrincipals) && policy.allowedPrincipals.length > 0) {
      if (!policy.allowedPrincipals.includes(actor.principal) && !isAdminPrincipal(actor, policy)) {
        throw new SearchError('forbidden', `Principal "${actor.principal}" is not in Search allowedPrincipals`);
      }
    }
    return { admin: isAdminPrincipal(actor, policy) };
  }

  function canAccessGatewayState(actor) {
    // Honor Gateway Hub's own statePolicy.allowedPrincipals for the original caller first.
    if (actor?.consumerStateAllowed === false) return false;
    if (isAdminPrincipal(actor, policy)) return true;
    const stateAllow = Array.isArray(policy.gatewayStateAllowedPrincipals)
      ? policy.gatewayStateAllowedPrincipals
      : (Array.isArray(policy.stateAllowedPrincipals) ? policy.stateAllowedPrincipals : null);
    if (stateAllow) {
      return Boolean(actor?.principal && stateAllow.includes(actor.principal));
    }
    // Never inherit general Search `allowedPrincipals` for Gateway-state access; require an explicit grant.
    return policy.allowNonAdminGatewayState === true;
  }

  function validateCorpusIdList(raw, fieldName = 'corpusIds') {
    if (raw === undefined || raw === null) return null;
    if (!Array.isArray(raw)) throw new SearchError('invalid-input', `${fieldName} must be an array of non-empty strings`);
    const out = [];
    for (const item of raw) {
      if (typeof item !== 'string' || !item.trim()) {
        throw new SearchError('invalid-input', `${fieldName} entries must be non-empty strings`);
      }
      out.push(item.trim());
    }
    return out;
  }

  function visibleCorpusIdsForActor(actor) {
    const allowedGw = canAccessGatewayState(actor);
    const ids = corpora.map(c => c.id).filter(id => id !== RESERVED_GATEWAY_CORPUS_ID);
    if (allowedGw) return null;
    return ids;
  }

  function scopeCorpusIdsForActor(requestedCorpusIds, actor) {
    const allowedGw = canAccessGatewayState(actor);
    const nonGwIds = corpora.map(c => c.id).filter(id => id !== RESERVED_GATEWAY_CORPUS_ID);
    const validated = validateCorpusIdList(requestedCorpusIds, 'corpusIds');
    if (validated && validated.length > 0) {
      if (!allowedGw && validated.includes(RESERVED_GATEWAY_CORPUS_ID)) {
        throw new SearchError('forbidden', 'Principal is not authorized to query Gateway central state');
      }
      return validated;
    }
    if (allowedGw) return null;
    return nonGwIds.length > 0 ? nonGwIds : ['__no_authorized_corpora__'];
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
    if (!first.shifted) return { items: first.items, capped: first.truncated, shifted: false };
    const retry = await readOnce();
    return { items: retry.items, capped: retry.truncated, shifted: retry.shifted };
  }

  async function reindexAll({ corpusIds = null, includeGateway = includeGatewayState, throwOnGatewayError = false } = {}) {
    const run = async () => {
      const filter = Array.isArray(corpusIds) && corpusIds.length > 0 ? new Set(corpusIds.map(String)) : null;
      const results = [];
      for (const spec of corpora) {
        if (filter && !filter.has(spec.id)) continue;
        results.push(await engine.indexDirectoryCorpus(spec));
      }
      if (includeGateway && (!filter || filter.has(RESERVED_GATEWAY_CORPUS_ID))) {
        lastGatewayAttemptMs = Date.now();
        try {
          const [assetsP, tasksP, sessionsP, handoffsP] = await Promise.all([
            listAllPaginated(f => gwState.listAssets(f), 'assets', 'assetId'),
            listAllPaginated(f => gwState.listTasks(f), 'tasks', 'taskId'),
            listAllPaginated(f => gwState.listSessions(f), 'sessions', 'sessionId'),
            listAllPaginated(f => gwState.listHandoffs(f), 'handoffs', 'handoffId'),
          ]);
          const shiftedCollections = [];
          if (assetsP.shifted) shiftedCollections.push('assets');
          if (tasksP.shifted) shiftedCollections.push('tasks');
          if (sessionsP.shifted) shiftedCollections.push('sessions');
          if (handoffsP.shifted) shiftedCollections.push('handoffs');
          if (shiftedCollections.length > 0) {
            throw new SearchError(
              'gateway-inconsistent',
              `Gateway central state shifted during multi-page scan (${shiftedCollections.join(', ')}); retaining previous snapshot`,
            );
          }
          const cappedCollections = [];
          if (assetsP.capped) cappedCollections.push('assets');
          if (tasksP.capped) cappedCollections.push('tasks');
          if (sessionsP.capped) cappedCollections.push('sessions');
          if (handoffsP.capped) cappedCollections.push('handoffs');
          const gwStats = await engine.indexGatewayState({
            assets: assetsP.items,
            tasks: tasksP.items,
            sessions: sessionsP.items,
            handoffs: handoffsP.items,
          }, { skipEmbeddings: skipGatewayEmbeddings });
          if (cappedCollections.length > 0) gwStats.cappedCollections = cappedCollections;
          lastGatewayRefreshMs = Date.now();
          lastGatewayError = null;
          lastCappedCollections = cappedCollections;
          results.push(gwStats);
        } catch (err) {
          lastGatewayError = err?.message || String(err);
          onError?.(err, { phase: 'index-gateway-state' });
          if (throwOnGatewayError) {
            throw new SearchError(err?.code || 'gateway-unavailable', `Failed to refresh Gateway central state: ${lastGatewayError}`);
          }
          results.push({
            corpusId: RESERVED_GATEWAY_CORPUS_ID,
            kind: RESERVED_GATEWAY_CORPUS_ID,
            ok: false,
            error: lastGatewayError,
            retainedPreviousSnapshot: true,
          });
        }
      }
      return {
        reindexed: results,
        status: engine.status(),
      };
    };
    const prev = indexingPromise || Promise.resolve();
    const next = prev.catch(() => {}).then(run);
    indexingPromise = next;
    try {
      return await next;
    } finally {
      if (indexingPromise === next) indexingPromise = null;
    }
  }

  function isCurrentlyRegistered() {
    return Boolean(!draining && !closed && connector.connected && registration?.registrationId);
  }

  function maybeRefreshGatewayState() {
    if (!includeGatewayState || draining || closed) return;
    const rid = connector.connected ? (registration?.registrationId || null) : null;
    if (!rid) {
      lastSeenRegId = null;
      return;
    }
    const now = Date.now();
    const reconnected = rid !== lastSeenRegId;
    // Pace repeated attempts using lastGatewayAttemptMs so persistent failures do not hammer Gateway every 2s.
    const due = lastGatewayAttemptMs === 0 || (now - lastGatewayAttemptMs) >= gatewayRefreshIntervalMs;
    if ((reconnected || due) && !indexingPromise) {
      lastSeenRegId = rid;
      reindexAll({ corpusIds: [RESERVED_GATEWAY_CORPUS_ID], includeGateway: true }).catch(() => {});
    }
  }

  async function dispatchOp(op, params, actor) {
    if (!isPlainObject(params)) {
      throw new SearchError('invalid-input', 'params must be a JSON object');
    }
    authorizeCaller(actor);
    const allowedGw = canAccessGatewayState(actor);

    switch (op) {
      case 'status': {
        const visibleIds = visibleCorpusIdsForActor(actor);
        const st = engine.status({ corpusIds: visibleIds });
        return {
          protocol: SEARCH_PROTOCOL,
          service: SEARCH_SERVICE,
          machineId,
          generation,
          containerId,
          draining,
          registered: isCurrentlyRegistered(),
          registrationId: isCurrentlyRegistered() ? registration.registrationId : null,
          ...(allowedGw && lastGatewayError ? { gatewayRefreshError: lastGatewayError } : {}),
          ...(allowedGw && lastCappedCollections.length > 0 ? { gatewayCappedCollections: lastCappedCollections } : {}),
          ...st,
        };
      }
      case 'corpora': {
        const visibleIds = visibleCorpusIdsForActor(actor);
        const st = engine.status({ corpusIds: visibleIds });
        return {
          corpora: corpora.map(c => ({
            id: c.id,
            containerPath: c.containerPath,
            hostPath: c.hostPath || null,
            readOnly: true,
          })),
          includeGatewayState: includeGatewayState && allowedGw,
          indexed: st.corpora,
        };
      }
      case 'reindex': {
        if (policy.allowNonAdminReindex !== true && !isAdminPrincipal(actor, policy)) {
          throw new SearchError('forbidden', 'reindex requires an admin principal');
        }
        const reqCorpora = validateCorpusIdList(params.corpusIds, 'corpusIds');
        if (!allowedGw) {
          if (params.includeGateway === true || (reqCorpora && reqCorpora.includes(RESERVED_GATEWAY_CORPUS_ID))) {
            throw new SearchError('forbidden', 'Principal is not authorized to reindex Gateway central state');
          }
        }
        const effectiveIncludeGw = allowedGw
          ? (params.includeGateway === undefined ? includeGatewayState : Boolean(params.includeGateway))
          : false;
        const res = await reindexAll({
          corpusIds: reqCorpora,
          includeGateway: effectiveIncludeGw,
          throwOnGatewayError: Boolean(reqCorpora && reqCorpora.length === 1 && reqCorpora[0] === RESERVED_GATEWAY_CORPUS_ID),
        });
        const visibleIds = visibleCorpusIdsForActor(actor);
        return {
          reindexed: allowedGw ? res.reindexed : res.reindexed.filter(r => r.corpusId !== RESERVED_GATEWAY_CORPUS_ID),
          status: engine.status({ corpusIds: visibleIds }),
        };
      }
      case 'search': {
        const scopedCorpora = scopeCorpusIdsForActor(params.corpusIds || null, actor);
        return engine.search({
          query: params.query,
          mode: params.mode || 'hybrid',
          corpusIds: scopedCorpora,
          limit: params.limit,
          minScore: params.minScore ?? 0,
          includeText: Boolean(params.includeText),
        });
      }
      case 'similar': {
        const storedCorpus = typeof params.docId === 'string' ? engine.getDocCorpusId(params.docId) : null;
        if (!allowedGw && (storedCorpus === RESERVED_GATEWAY_CORPUS_ID
          || (typeof params.docId === 'string' && params.docId.startsWith(`${RESERVED_GATEWAY_CORPUS_ID}:`)))) {
          throw new SearchError('forbidden', 'Principal is not authorized to query Gateway central state');
        }
        const scopedCorpora = scopeCorpusIdsForActor(params.corpusIds || null, actor);
        return engine.similar({
          docId: params.docId,
          corpusIds: scopedCorpora,
          limit: params.limit,
        });
      }
      case 'clusters': {
        let singleCorpus = null;
        if (params.corpusId !== undefined && params.corpusId !== null) {
          if (typeof params.corpusId !== 'string' || !params.corpusId.trim()) {
            throw new SearchError('invalid-input', 'clusters corpusId must be a non-empty string');
          }
          singleCorpus = params.corpusId.trim();
        }
        const requestedList = singleCorpus ? [singleCorpus] : (params.corpusIds || null);
        const scopedCorpora = scopeCorpusIdsForActor(requestedList, actor);
        return engine.clusters({
          corpusId: singleCorpus,
          corpusIds: scopedCorpora,
          maxClusters: params.maxClusters,
          similarityThreshold: params.similarityThreshold ?? 0.35,
          minSize: params.minSize ?? 1,
          maxCandidates: params.maxCandidates,
        });
      }
      default:
        throw new SearchError('unknown-op', `Unknown Search RPC op "${String(op)}"`);
    }
  }

  function handleStream(stream, ctx = {}) {
    if (draining || closed) {
      stream.end(0, 'satellite-draining');
      return;
    }
    activeStreams.add(stream);
    const actor = {
      principal: extractPrincipalName(ctx.consumerPrincipal) || extractPrincipalName(ctx),
      roles: Array.isArray(ctx.consumerPrincipal?.roles)
        ? ctx.consumerPrincipal.roles
        : (Array.isArray(ctx.consumerRoles) ? ctx.consumerRoles : (Array.isArray(ctx.roles) ? ctx.roles : [])),
      sourceMachineId: ctx.consumerMachineId || ctx.sourceMachineId || null,
      consumerStateAllowed: ctx.consumerStateAllowed !== false,
    };

    const sendReply = payload => {
      const encoded = Buffer.from(`${JSON.stringify(payload)}\n`, 'utf8');
      if (encoded.length > MAX_SEARCH_REPLY_BYTES) {
        const errFrame = Buffer.from(`${JSON.stringify({
          id: payload.id ?? null,
          ok: false,
          code: 'reply-too-large',
          message: `Search reply exceeded ${MAX_SEARCH_REPLY_BYTES} bytes`,
        })}\n`, 'utf8');
        try { stream.write(errFrame); } catch {}
        return;
      }
      try { stream.write(encoded); } catch {}
    };

    const parser = createNdjsonLineParser({
      maxLineBytes: MAX_SEARCH_MESSAGE_BYTES,
      onOversized() {
        sendReply({ id: null, ok: false, code: 'message-too-large', message: `Search request exceeds ${MAX_SEARCH_MESSAGE_BYTES} bytes` });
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
          sendReply({ id, ok: false, code: 'draining', message: 'Search satellite is draining' });
          return;
        }
        if (inFlight.size >= maxConcurrentOps) {
          sendReply({ id, ok: false, code: 'busy', message: 'Search satellite is busy; retry later', detail: { retryable: true } });
          return;
        }
        const task = (async () => {
          try {
            const result = await dispatchOp(req.op, req.params || {}, actor);
            sendReply({ id, ok: true, result });
          } catch (err) {
            if (err?.name !== 'SearchError') onError?.(err, { op: req?.op });
            sendReply({
              id,
              ok: false,
              code: err?.code || 'search-error',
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

  async function start({ initialReindex = true } = {}) {
    if (closed) throw new SearchError('closed', 'Search satellite is already closed');
    const requireInitialGw = includeGatewayState && (generation > 1 || corpora.length === 0);
    if (initialReindex) {
      // Warm configured local corpora AND Gateway state (when connected) BEFORE registering
      // so the previous generation keeps serving until this candidate has a usable index.
      for (const spec of corpora) {
        let stats;
        try {
          stats = await engine.indexDirectoryCorpus(spec);
        } catch (err) {
          onError?.(err, { phase: 'initial-corpus-index', corpusId: spec.id });
          // Fall back to lexical-only indexing if remote embeddings are unavailable at startup.
          stats = await engine.indexDirectoryCorpus(spec, { skipEmbeddings: true });
        }
        if (generation > 1 && stats?.available === false) {
          throw new SearchError('corpus-unavailable', `Configured corpus "${spec.id}" mount is unavailable (${spec.containerPath})`);
        }
      }
      if (includeGatewayState && connector.connected) {
        await reindexAll({
          corpusIds: [RESERVED_GATEWAY_CORPUS_ID],
          includeGateway: true,
          throwOnGatewayError: requireInitialGw,
        });
      }
    }
    registration = await connector.registerProvider({
      service: SEARCH_SERVICE,
      role: 'provider',
      generation,
      metadata: {
        protocol: SEARCH_PROTOCOL,
        containerId,
        embeddingMode,
        corpora: corpora.map(c => c.id),
        stateless: true,
      },
      beforeRegister: (initialReindex && requireInitialGw)
        ? async () => {
          if (lastGatewayRefreshMs === 0) {
            await reindexAll({
              corpusIds: [RESERVED_GATEWAY_CORPUS_ID],
              includeGateway: true,
              throwOnGatewayError: true,
            });
          }
        }
        : null,
      onStream: handleStream,
    });
    if (includeGatewayState && registration?.registrationId && lastGatewayRefreshMs > 0) {
      lastSeenRegId = registration.registrationId;
    }
    if (includeGatewayState && !refreshTimer) {
      refreshTimer = setInterval(maybeRefreshGatewayState, Math.min(2000, gatewayRefreshIntervalMs));
      refreshTimer.unref?.();
    }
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
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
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
    engine,
    start,
    drain,
    reindexAll,
    get generation() { return generation; },
    get draining() { return draining; },
    get registered() { return isCurrentlyRegistered(); },
    get registrationId() { return isCurrentlyRegistered() ? registration.registrationId : null; },
  };
}
