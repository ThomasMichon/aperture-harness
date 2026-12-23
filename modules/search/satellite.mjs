import { assertValidName } from '../gateway/protocol.mjs';
import { createGatewayStateClient } from '../gateway/state-client.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { authorizeTarget } from '../vault/client.mjs';
import { createHttpEmbedder, createSearchEngine } from './engine.mjs';
import {
  DEFAULT_DRAIN_GRACE_MS, MAX_SEARCH_MESSAGE_BYTES, MAX_SEARCH_REPLY_BYTES,
  SEARCH_PROTOCOL, SEARCH_SERVICE, SearchError,
} from './protocol.mjs';

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function extractPrincipalName(raw) {
  if (typeof raw === 'string') return raw.trim() || null;
  if (raw && typeof raw === 'object') {
    const p = raw.principal || raw.sub;
    return typeof p === 'string' ? p.trim() || null : null;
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

  const ownsStateClient = !stateClient;
  const gwState = stateClient || createGatewayStateClient({ connector, machineId: hubMachineId });
  const embeddingMode = embeddings.mode || 'hash-ngram';

  let resolvedEmbedder = embedder;
  if (!resolvedEmbedder && embeddingMode === 'http') {
    resolvedEmbedder = createHttpEmbedder({
      endpoint: embeddings.endpoint,
      model: embeddings.model || null,
      dimensions: embeddings.dimensions || null,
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
          if (!res?.ok || !res.headerValue) {
            throw new SearchError('vault-refused', `Vault refused embedding auth (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
          }
          return { headerName: res.headerName || 'Authorization', headerValue: res.headerValue };
        }
        : null,
    });
  }

  const engine = createSearchEngine({
    chunkLines: index.chunkLines,
    chunkOverlapLines: index.chunkOverlapLines,
    maxDocs: index.maxDocs,
    maxChunkChars: index.maxChunkChars,
    embeddingMode,
    embeddingDimensions: embeddings.dimensions,
    embedder: resolvedEmbedder,
    nowIso,
  });

  const activeStreams = new Set();
  const inFlight = new Set();
  let registration = null;
  let draining = false;
  let closed = false;
  let indexingPromise = null;

  async function reindexAll({ corpusIds = null, includeGateway = includeGatewayState } = {}) {
    const run = async () => {
      const filter = Array.isArray(corpusIds) && corpusIds.length > 0 ? new Set(corpusIds.map(String)) : null;
      const results = [];
      for (const spec of corpora) {
        if (filter && !filter.has(spec.id)) continue;
        results.push(await engine.indexDirectoryCorpus(spec));
      }
      if (includeGateway && (!filter || filter.has('gateway-state'))) {
        try {
          const [assetsRes, tasksRes, sessionsRes, handoffsRes] = await Promise.all([
            gwState.listAssets().catch(() => []),
            gwState.listTasks().catch(() => []),
            gwState.listSessions().catch(() => []),
            gwState.listHandoffs().catch(() => []),
          ]);
          const gwStats = await engine.indexGatewayState({
            assets: asList(assetsRes, 'assets'),
            tasks: asList(tasksRes, 'tasks'),
            sessions: asList(sessionsRes, 'sessions'),
            handoffs: asList(handoffsRes, 'handoffs'),
          });
          results.push(gwStats);
        } catch (err) {
          onError?.(err, { phase: 'index-gateway-state' });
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

  async function dispatchOp(op, params, actor) {
    if (!isPlainObject(params)) {
      throw new SearchError('invalid-input', 'params must be a JSON object');
    }
    switch (op) {
      case 'status':
        return {
          protocol: SEARCH_PROTOCOL,
          service: SEARCH_SERVICE,
          machineId,
          generation,
          containerId,
          draining,
          registered: Boolean(registration?.registered),
          ...engine.status(),
        };
      case 'corpora':
        return {
          corpora: corpora.map(c => ({
            id: c.id,
            containerPath: c.containerPath,
            hostPath: c.hostPath || null,
            readOnly: true,
          })),
          includeGatewayState,
          indexed: engine.status().corpora,
        };
      case 'reindex': {
        if (policy.allowNonAdminReindex !== true && !isAdminPrincipal(actor, policy)) {
          throw new SearchError('forbidden', 'reindex requires an admin principal');
        }
        return reindexAll({
          corpusIds: params.corpusIds || null,
          includeGateway: params.includeGateway === undefined ? includeGatewayState : Boolean(params.includeGateway),
        });
      }
      case 'search':
        return engine.search({
          query: params.query,
          mode: params.mode || 'hybrid',
          corpusIds: params.corpusIds || null,
          limit: params.limit,
          minScore: params.minScore ?? 0,
          includeText: Boolean(params.includeText),
        });
      case 'similar':
        return engine.similar({
          docId: params.docId,
          corpusIds: params.corpusIds || null,
          limit: params.limit,
        });
      case 'clusters':
        return engine.clusters({
          corpusId: params.corpusId || null,
          maxClusters: params.maxClusters,
          similarityThreshold: params.similarityThreshold ?? 0.35,
          minSize: params.minSize ?? 1,
        });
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
    if (initialReindex) {
      // Index local read-only corpora immediately; Gateway state refresh runs non-blockingly once connected.
      for (const spec of corpora) {
        try { await engine.indexDirectoryCorpus(spec); }
        catch (err) { onError?.(err, { phase: 'initial-corpus-index', corpusId: spec.id }); }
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
      onStream: handleStream,
    });
    if (initialReindex && includeGatewayState) {
      // Best-effort initial Gateway state index without delaying registration readiness.
      reindexAll({ corpusIds: ['gateway-state'], includeGateway: true }).catch(() => {});
    }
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
    engine,
    start,
    drain,
    reindexAll,
    get generation() { return generation; },
    get draining() { return draining; },
    get registered() { return Boolean(registration?.registered); },
    get registrationId() { return registration?.registrationId || null; },
  };
}
