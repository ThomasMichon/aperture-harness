import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, mkdirSync, rmSync, statSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { normalizeUpgradeHeaders, openOrderedWebSocketCarrier } from './carriers.mjs';
import {
  FRAME_CLOSE, FRAME_CONTROL, FRAME_DATA, MAX_CONTROL_BYTES, MAX_DATA_CHUNK_BYTES,
  PROTOCOL_V1, allocateStreamId, assertValidName, assertValidRole, decodeFrame,
  encodeClose, encodeControl, encodeData,
} from './protocol.mjs';

const MAX_PRE_LISTENER_BUFFER_BYTES = 4 * 1024 * 1024;

// Thin host-native (or container-side) Aperture Gateway Connector.
// Maintains one outbound multiplexed carrier into the Gateway Hub, broadcasts local providers,
// exposes a local per-user Named Pipe / Unix domain socket (zero static localhost ports!),
// and reconnects automatically with bounded exponential backoff.

export function defaultConnectorPipe(scopeKey, runtimeDir = null, generation = null) {
  const hash = createHash('sha256').update(String(scopeKey)).digest('hex').slice(0, 16);
  const genSuffix = Number.isSafeInteger(generation) && generation > 0 ? `-g${generation}` : '';
  if (process.platform === 'win32') return `\\\\.\\pipe\\aperture-gw-${hash}${genSuffix}`;
  const baseDir = runtimeDir || process.env.XDG_RUNTIME_DIR || join(tmpdir(), `aperture-gw-${process.getuid?.() ?? 'u'}`);
  return join(baseDir, `aperture-gw-${hash}${genSuffix}.sock`);
}

export function createGatewayConnector({
  machineId,
  instanceId = randomUUID(),
  endpoints = [],
  openCarrier = null,
  headers = null,
  getHeaders = null,
  auth = null,
  getAuth = null,
  pipePath = null,
  helloTimeoutMs = 45_000,
  pingIntervalMs = 25_000,
  minReconnectMs = 500,
  maxReconnectMs = 30_000,
  allowOfflineStart = false,
  onReconcileNudge = null,
} = {}) {
  assertValidName(machineId, 'machineId');
  if (headers !== null && headers !== undefined && typeof headers !== 'function') {
    normalizeUpgradeHeaders(headers, 'headers');
  }

  let carrier = null;
  let connected = false;
  let closed = false;
  let principal = null;
  let connectionId = null;
  let hubCapabilities = new Set();
  let activeEndpoint = null;
  let lastError = null;
  let lastAuthError = null;
  const oddIdState = { next: 1 };
  let reconnectAttempt = 0;
  let reconnectTimer = null;
  let pingTimer = null;
  let ipcServer = null;
  let ownedSocketIno = null;

  const localProviders = new Map(); // localKey -> { service, role, generation, capabilities, metadata, onStream, registrationId }
  const pendingReqs = new Map(); // reqId -> { resolve, reject, timer }
  const pendingOpens = new Map(); // streamId -> { resolve, reject, timer, stream }
  const activeStreams = new Map(); // streamId -> stream handle

  function sendFrame(buf) {
    if (!carrier || !connected) {
      if (lastAuthError) {
        throw new Error(`Gateway auth refused: ${lastAuthError}`);
      }
      throw new Error('Gateway connector is offline');
    }
    carrier.send(buf);
  }

  function makeStreamHandle(streamId) {
    const dataListeners = [];
    const closeListeners = [];
    const bufferedChunks = [];
    let bufferedBytes = 0;
    let pendingCloseInfo = null;
    let ended = false;

    const handle = {
      streamId,
      write(chunk) {
        if (ended) throw new Error('Stream closed');
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (!buf.length) return;
        for (let offset = 0; offset < buf.length; offset += MAX_DATA_CHUNK_BYTES) {
          const slice = buf.subarray(offset, Math.min(buf.length, offset + MAX_DATA_CHUNK_BYTES));
          sendFrame(encodeData(streamId, slice));
        }
      },
      end(code = 0, reason = '') {
        if (ended) return;
        ended = true;
        activeStreams.delete(streamId);
        try { sendFrame(encodeClose(streamId, code, reason)); } catch {}
        for (const fn of closeListeners) fn({ code, reason });
      },
      onData(fn) {
        dataListeners.push(fn);
        if (dataListeners.length === 1 && bufferedChunks.length) {
          const toFlush = bufferedChunks.splice(0, bufferedChunks.length);
          bufferedBytes = 0;
          for (const b of toFlush) fn(b);
          if (pendingCloseInfo && closeListeners.length) {
            const info = pendingCloseInfo;
            pendingCloseInfo = null;
            for (const cfn of closeListeners) cfn(info);
          }
        }
      },
      onClose(fn) {
        closeListeners.push(fn);
        if (ended && pendingCloseInfo && bufferedChunks.length === 0) {
          const info = pendingCloseInfo;
          pendingCloseInfo = null;
          fn(info);
        }
      },
      _emitData(buf) {
        if (dataListeners.length === 0) {
          if (bufferedBytes + buf.length > MAX_PRE_LISTENER_BUFFER_BYTES) {
            handle.end(1009, 'pre-listener-buffer-overflow');
            return;
          }
          bufferedChunks.push(buf);
          bufferedBytes += buf.length;
          return;
        }
        for (const fn of dataListeners) fn(buf);
      },
      _emitClose(info) {
        if (ended) return;
        ended = true;
        activeStreams.delete(streamId);
        if (bufferedChunks.length > 0 || closeListeners.length === 0) {
          pendingCloseInfo = info;
          return;
        }
        for (const fn of closeListeners) fn(info);
      },
    };
    activeStreams.set(streamId, handle);
    return handle;
  }

  function sendControlReq(op, fields, timeoutMs = 10_000) {
    const reqId = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingReqs.delete(reqId);
        reject(new Error(`Gateway ${op} request timed out`));
      }, timeoutMs);
      timer.unref();
      pendingReqs.set(reqId, { resolve, reject, timer });
      try {
        sendFrame(encodeControl({ op, reqId, ...fields }));
      } catch (err) {
        clearTimeout(timer);
        pendingReqs.delete(reqId);
        reject(err);
      }
    });
  }

  const REQUIRE_PROVIDER_AUTH_SERVICES = new Set(['search', 'chronicle']);

  function clearProviderRetryTimer(p) {
    if (p?.retryTimer) {
      clearTimeout(p.retryTimer);
      p.retryTimer = null;
    }
  }

  function scheduleProviderReadinessRetry(key, p, expectedCarrier) {
    if (closed || !connected || carrier !== expectedCarrier || !localProviders.has(key)) return;
    clearProviderRetryTimer(p);
    const delayMs = Math.min(30_000, 1000 * (2 ** Math.min(p.readinessAttempts || 0, 5)));
    p.readinessAttempts = (p.readinessAttempts || 0) + 1;
    p.retryTimer = setTimeout(() => {
      p.retryTimer = null;
      if (closed || !connected || carrier !== expectedCarrier || !localProviders.has(key)) return;
      registerSingleProvider(key, p, expectedCarrier, { throwOnFailure: false }).catch(() => {});
    }, delayMs);
    p.retryTimer.unref?.();
  }

  async function registerSingleProvider(key, p, expectedCarrier, { throwOnFailure = false } = {}) {
    if (!connected || carrier !== expectedCarrier || !localProviders.has(key)) return;
    if (REQUIRE_PROVIDER_AUTH_SERVICES.has(p.service) && !hubCapabilities.has('provider-auth-v1')) {
      p.registrationId = null;
      p.lastRefusal = `Gateway Hub does not advertise provider-auth-v1 required for service "${p.service}"`;
      if (throwOnFailure) {
        localProviders.delete(key);
        const err = new Error(p.lastRefusal);
        err.code = 'hub-unsupported';
        throw err;
      }
      return;
    }
    if (typeof p.beforeRegister === 'function') {
      try {
        await p.beforeRegister();
      } catch (err) {
        p.registrationId = null;
        p.lastRefusal = err?.message || String(err);
        if (throwOnFailure) {
          localProviders.delete(key);
          throw err;
        }
        // Retry failed readiness check with bounded backoff on the active carrier.
        scheduleProviderReadinessRetry(key, p, expectedCarrier);
        return;
      }
      if (!connected || carrier !== expectedCarrier || !localProviders.has(key)) return;
    }
    try {
      const res = await sendControlReq('register', {
        service: p.service,
        role: p.role,
        machineId,
        generation: p.generation,
        providerInstanceId: p.providerInstanceId,
        capabilities: p.capabilities,
        metadata: p.metadata,
      });
      if (!localProviders.has(key) || carrier !== expectedCarrier) {
        // Provider was removed or carrier changed while register was in flight: immediately deregister.
        if (connected && carrier === expectedCarrier && res.registrationId) {
          sendControlReq('deregister', { registrationId: res.registrationId }).catch(() => {});
        }
        return;
      }
      p.registrationId = res.registrationId;
      p.lastRefusal = null;
      p.readinessAttempts = 0;
      clearProviderRetryTimer(p);
    } catch (err) {
      if (err?.code === 'invalid-register') {
        p.registrationId = null;
        p.lastRefusal = err.message;
        if (throwOnFailure) {
          localProviders.delete(key);
          throw err;
        }
        return;
      }
      throw err;
    }
    if (p.onRegistered) {
      const registrationId = p.registrationId;
      void Promise.resolve().then(() => {
        if (connected && carrier === expectedCarrier && localProviders.has(key) && p.registrationId === registrationId) {
          return p.onRegistered();
        }
      }).catch(() => {});
    }
  }

  async function registerAllLocalProviders() {
    const activeCarrier = carrier;
    for (const [key, p] of [...localProviders.entries()]) {
      if (!connected || carrier !== activeCarrier) break;
      await registerSingleProvider(key, p, activeCarrier, { throwOnFailure: false });
    }
  }

  function handleCarrierClosed(closedCarrier) {
    if (closedCarrier && carrier && carrier !== closedCarrier) return;
    const wasConnected = connected;
    connected = false;
    carrier = null;
    hubCapabilities = new Set();
    for (const p of localProviders.values()) {
      p.registrationId = null;
      p.readinessAttempts = 0;
      clearProviderRetryTimer(p);
    }
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    for (const [reqId, p] of pendingReqs.entries()) {
      clearTimeout(p.timer);
      p.reject(new Error('Gateway carrier closed'));
      pendingReqs.delete(reqId);
    }
    for (const [sid, p] of pendingOpens.entries()) {
      clearTimeout(p.timer);
      p.reject(new Error('Gateway carrier closed'));
      pendingOpens.delete(sid);
    }
    for (const st of [...activeStreams.values()]) {
      st._emitClose({ code: 1006, reason: 'carrier-closed' });
    }
    if (!closed && wasConnected) scheduleReconnect();
  }

  function scheduleReconnect() {
    if (closed || reconnectTimer) return;
    const delay = Math.min(maxReconnectMs, minReconnectMs * (2 ** reconnectAttempt));
    reconnectAttempt++;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectOnce().catch(() => scheduleReconnect());
    }, delay);
    reconnectTimer.unref();
  }

  async function connectOnce() {
    if (closed) return;
    // Acquire credentials on-demand per connection attempt (never frozen as startup constants).
    let resolvedAuth;
    try {
      const provider = typeof getAuth === 'function' ? getAuth : (typeof auth === 'function' ? auth : null);
      resolvedAuth = provider ? await provider() : auth;
      if (!resolvedAuth || typeof resolvedAuth !== 'object') {
        throw new Error('Auth provider returned no credentials');
      }
    } catch (err) {
      lastError = err.message;
      lastAuthError = err.message;
      throw err;
    }
    if (closed) return;

    let resolvedHeaders = {};
    if (!openCarrier) {
      try {
        const headerProvider = typeof getHeaders === 'function'
          ? getHeaders
          : (typeof headers === 'function' ? headers : null);
        const rawHeaders = headerProvider ? await headerProvider() : headers;
        resolvedHeaders = normalizeUpgradeHeaders(rawHeaders, 'headers');
      } catch (err) {
        lastError = err.message;
        lastAuthError = err.message;
        throw err;
      }
    }
    if (closed) return;

    let c;
    try {
      c = openCarrier
        ? await openCarrier()
        : await openOrderedWebSocketCarrier(endpoints, { headers: resolvedHeaders });
    } catch (err) {
      lastError = err.message;
      if (err?.code === 'edge-auth-rejected') {
        lastAuthError = err.message;
      }
      throw err;
    }
    if (closed) {
      try { c.close(); } catch {}
      return;
    }
    carrier = c;
    activeEndpoint = c.url;

    const helloDone = new Promise((resolve, reject) => {
      let settled = false;
      const finish = (ok, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(helloTimer);
        if (ok) resolve(val); else reject(val);
      };
      const helloTimer = setTimeout(() => {
        c.close();
        finish(false, new Error('Gateway hello timeout'));
      }, helloTimeoutMs);
      helloTimer.unref();

      c.onFrame(rawBuf => {
        if (carrier !== c) return;
        let frame;
        try { frame = decodeFrame(rawBuf); } catch { return; }

        if (frame.type === FRAME_CONTROL) {
          const msg = frame.message;
          if (msg.op === 'hello-ok') {
            connected = true;
            lastError = null;
            lastAuthError = null;
            principal = msg.principal;
            connectionId = msg.connectionId;
            hubCapabilities = new Set(Array.isArray(msg.hubCapabilities) ? msg.hubCapabilities.map(String) : []);
            reconnectAttempt = 0;
            finish(true, msg);
            return;
          }
          if (msg.op === 'hello-err') {
            const errMsg = `Gateway auth rejected (${msg.code}): ${msg.message}`;
            lastAuthError = errMsg;
            c.close();
            finish(false, new Error(errMsg));
            return;
          }
          if (msg.op === 'ping') {
            try { c.send(encodeControl({ op: 'pong', ts: msg.ts })); } catch {}
            return;
          }
          if (msg.op === 'pong') return;
          if (msg.op === 'reconcile-nudge') {
            if (typeof onReconcileNudge === 'function') {
              try {
                Promise.resolve(onReconcileNudge(msg)).catch(() => {});
              } catch { /* Non-fatal nudge handler error. */ }
            }
            return;
          }

          if (msg.reqId && pendingReqs.has(msg.reqId)) {
            const p = pendingReqs.get(msg.reqId);
            clearTimeout(p.timer);
            pendingReqs.delete(msg.reqId);
            if (msg.op.endsWith('-err')) {
              const err = new Error(`${msg.code}: ${msg.message}`);
              err.code = msg.code || 'gateway-error';
              p.reject(err);
            } else {
              p.resolve(msg);
            }
            return;
          }

          if (msg.op === 'open-ok' && pendingOpens.has(msg.streamId)) {
            const p = pendingOpens.get(msg.streamId);
            clearTimeout(p.timer);
            pendingOpens.delete(msg.streamId);
            p.resolve({ stream: p.stream, meta: msg });
            return;
          }
          if (msg.op === 'open-err' && pendingOpens.has(msg.streamId)) {
            const p = pendingOpens.get(msg.streamId);
            clearTimeout(p.timer);
            pendingOpens.delete(msg.streamId);
            activeStreams.delete(msg.streamId);
            p.reject(new Error(`${msg.code}: ${msg.message}`));
            return;
          }

          // Inbound stream open request from Gateway Hub (even streamId).
          if (msg.op === 'open') {
            const providers = [...localProviders.values()].filter(p => p.service === msg.service && p.role === msg.role);
            const provider = msg.providerInstanceId
              ? providers.find(p => p.providerInstanceId === msg.providerInstanceId && p.generation === msg.providerGeneration
                && (!p.registrationId || p.registrationId === msg.registrationId))
              : msg.registrationId ? providers.find(p => p.registrationId === msg.registrationId) : providers[0];
            if (!provider) {
              try { c.send(encodeControl({ op: 'open-err', streamId: msg.streamId, code: 'no-local-handler', message: 'Provider no longer active' })); } catch {}
              return;
            }
            const stream = makeStreamHandle(msg.streamId);
            Promise.resolve(provider.onStream(stream, {
              service: msg.service,
              role: msg.role,
              consumerPrincipal: msg.consumerPrincipal,
              consumerRoles: Array.isArray(msg.consumerRoles) ? msg.consumerRoles : [],
              consumerMachineId: msg.consumerMachineId,
              consumerStateAllowed: msg.consumerStateAllowed,
              grant: msg.grant ?? null,
              metadata: msg.metadata ?? {},
            })).then(verdict => {
              if (verdict && verdict.ok === false) {
                activeStreams.delete(msg.streamId);
                c.send(encodeControl({ op: 'open-err', streamId: msg.streamId, code: verdict.code || 'rejected', message: verdict.message || 'Rejected by provider' }));
              } else {
                c.send(encodeControl({ op: 'open-ok', streamId: msg.streamId }));
                // Allow provider (e.g. TCP SSH bridge) to resume reading only AFTER open-ok is sent!
                if (verdict && typeof verdict.onOpenOk === 'function') verdict.onOpenOk();
              }
            }).catch(err => {
              activeStreams.delete(msg.streamId);
              try { c.send(encodeControl({ op: 'open-err', streamId: msg.streamId, code: 'provider-error', message: err.message })); } catch {}
            });
            return;
          }
          return;
        }

        if (frame.type === FRAME_DATA) {
          const st = activeStreams.get(frame.streamId);
          if (st) st._emitData(frame.data);
          return;
        }
        if (frame.type === FRAME_CLOSE) {
          const st = activeStreams.get(frame.streamId);
          if (st) st._emitClose({ code: frame.code, reason: frame.reason });
        }
      });

      c.onClose(() => {
        finish(false, new Error('Gateway carrier closed before hello-ok'));
        handleCarrierClosed(c);
      });
      c.send(encodeControl({
        op: 'hello',
        protocols: [PROTOCOL_V1],
        machineId,
        instanceId,
        auth: resolvedAuth,
      }));
    });

    try {
      await helloDone;
      // Start keepalive heartbeats immediately after hello-ok so long provider readiness
      // warm-up hooks never let the Gateway Hub reap an otherwise healthy carrier.
      pingTimer = setInterval(() => {
        if (connected && carrier === c) {
          try { c.send(encodeControl({ op: 'ping', ts: Date.now() })); } catch {}
        }
      }, pingIntervalMs);
      pingTimer.unref();
      await registerAllLocalProviders();
    } catch (err) {
      lastError = err.message;
      c.close();
      handleCarrierClosed(c);
      throw err;
    }
  }

  function startLocalIpc(resolvedPipePath) {
    if (!resolvedPipePath) return Promise.resolve(null);
    if (process.platform !== 'win32') {
      mkdirSync(dirname(resolvedPipePath), { recursive: true, mode: 0o700 });
      rmSync(resolvedPipePath, { force: true });
    }
    return new Promise((resolve, reject) => {
      ipcServer = createNetServer(socket => {
        let headerBuf = Buffer.alloc(0);
        let ipcState = 'header'; // 'header' | 'opening' | 'spliced' | 'closed'
        let splicedStream = null;

        const cleanupSocket = () => {
          ipcState = 'closed';
          if (splicedStream) {
            const s = splicedStream;
            splicedStream = null;
            s.end(0, 'local-ipc-closed');
          }
        };
        // Always register error/close listeners immediately to prevent unhandled socket errors!
        socket.on('error', cleanupSocket);
        socket.on('close', cleanupSocket);

        socket.on('data', chunk => {
          if (ipcState === 'spliced' && splicedStream) {
            try { splicedStream.write(chunk); }
            catch { cleanupSocket(); socket.destroy(); }
            return;
          }
          if (ipcState !== 'header') return;

          if (headerBuf.length + chunk.length > MAX_CONTROL_BYTES) {
            ipcState = 'closed';
            socket.end(`${JSON.stringify({ ok: false, error: 'IPC header exceeds limit' })}\n`);
            return;
          }
          headerBuf = headerBuf.length ? Buffer.concat([headerBuf, chunk]) : chunk;
          const nl = headerBuf.indexOf(0x0a);
          if (nl === -1) return;
          const line = headerBuf.subarray(0, nl).toString('utf8');
          const trailing = headerBuf.subarray(nl + 1);
          headerBuf = Buffer.alloc(0);

          let req;
          try { req = JSON.parse(line); }
          catch (err) {
            ipcState = 'closed';
            socket.end(`${JSON.stringify({ ok: false, error: err.message })}\n`);
            return;
          }

          if (req.cmd === 'status') {
            ipcState = 'closed';
            socket.end(`${JSON.stringify({
              ok: true,
              connected,
              endpoint: activeEndpoint,
              machineId,
              instanceId,
              principal,
              connectionId,
              localProviders: [...localProviders.values()].map(p => ({ service: p.service, role: p.role, generation: p.generation, registrationId: p.registrationId })),
            })}\n`);
            return;
          }

          if (req.cmd === 'discover') {
            ipcState = 'closed';
            api.discover(req.filter || {})
              .then(providers => { if (!socket.destroyed) socket.end(`${JSON.stringify({ ok: true, providers })}\n`); })
              .catch(err => { if (!socket.destroyed) socket.end(`${JSON.stringify({ ok: false, error: err.message })}\n`); });
            return;
          }

          if (req.cmd === 'open') {
            ipcState = 'opening';
            socket.pause();
            api.openStream({
              service: req.service,
              role: req.role || null,
              machineId: req.machineId || null,
              providerHostId: req.providerHostId || null,
              grant: req.grant || null,
              metadata: req.metadata || {},
            }).then(({ stream, meta }) => {
              if (ipcState === 'closed' || socket.destroyed) {
                stream.end(0, 'local-ipc-closed-before-open');
                return;
              }
              ipcState = 'spliced';
              splicedStream = stream;
              socket.write(`${JSON.stringify({ ok: true, meta })}\n`);
              stream.onData(buf => { if (!socket.destroyed) socket.write(buf); });
              stream.onClose(() => {
                splicedStream = null;
                ipcState = 'closed';
                if (!socket.destroyed) socket.end();
              });
              try {
                if (trailing.length) stream.write(trailing);
              } catch {
                cleanupSocket();
                socket.destroy();
                return;
              }
              socket.resume();
            }).catch(err => {
              ipcState = 'closed';
              if (!socket.destroyed) socket.end(`${JSON.stringify({ ok: false, error: err.message })}\n`);
            });
            return;
          }

          ipcState = 'closed';
          socket.end(`${JSON.stringify({ ok: false, error: `Unknown IPC command: ${req.cmd}` })}\n`);
        });
      });
      ipcServer.once('error', reject);
      ipcServer.listen(resolvedPipePath, () => {
        if (process.platform !== 'win32') {
          try {
            chmodSync(resolvedPipePath, 0o600);
            ownedSocketIno = statSync(resolvedPipePath).ino;
          } catch {}
        }
        resolve(resolvedPipePath);
      });
    });
  }

  const api = {
    get connected() { return connected; },
    get lastError() { return lastError; },
    get principal() { return principal; },
    get endpoint() { return activeEndpoint; },
    get pipePath() { return pipePath; },
    get activeStreamCount() { return activeStreams.size; },
    supportsCapability(name) { return hubCapabilities.has(name); },

    async start() {
      if (pipePath) await startLocalIpc(pipePath);
      try {
        await connectOnce();
      } catch (err) {
        if (allowOfflineStart) {
          scheduleReconnect();
          return api;
        }
        await api.close();
        throw err;
      }
      return api;
    },

    async registerProvider({ service, role, generation = 1, capabilities = [], metadata = {},
      onStream, beforeRegister = null, onRegistered = null }) {
      assertValidName(service, 'service');
      assertValidRole(role, service);
      if (typeof onStream !== 'function') throw new Error('registerProvider requires onStream handler');
      const key = `${service}:${role}:${generation}:${randomUUID().slice(0, 8)}`;
      const entry = {
        service,
        role,
        generation,
        providerInstanceId: randomUUID(),
        capabilities,
        metadata,
        onStream,
        beforeRegister: typeof beforeRegister === 'function' ? beforeRegister : null,
        onRegistered: typeof onRegistered === 'function' ? onRegistered : null,
        registrationId: null,
        lastRefusal: null,
        retryTimer: null,
        readinessAttempts: 0,
      };
      localProviders.set(key, entry);
      if (connected && carrier) {
        await registerSingleProvider(key, entry, carrier, { throwOnFailure: true });
      }
      return {
        key,
        get registrationId() { return entry.registrationId; },
        async deregister() {
          clearProviderRetryTimer(entry);
          localProviders.delete(key);
          if (connected && entry.registrationId) {
            await sendControlReq('deregister', { registrationId: entry.registrationId });
          }
        },
      };
    },

    async discover(filter = {}) {
      const res = await sendControlReq('discover', { filter });
      return res.providers;
    },

    openStream({ service, role = null, machineId: targetMachine = null, providerHostId = null, grant = null, metadata = {}, timeoutMs = 10_000 }) {
      assertValidName(service, 'service');
      // Consumer-initiated streams use odd uint32 IDs (1, 3, 5, ...), isolated from Hub's even IDs.
      const streamId = allocateStreamId(oddIdState, 1, activeStreams);
      const stream = makeStreamHandle(streamId);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pendingOpens.delete(streamId);
          activeStreams.delete(streamId);
          try { sendFrame(encodeClose(streamId, 1008, 'open-timeout')); } catch {}
          reject(new Error(`Gateway open stream timed out for ${service}`));
        }, timeoutMs);
        timer.unref();
        pendingOpens.set(streamId, { resolve, reject, timer, stream });
        try {
          sendFrame(encodeControl({
            op: 'open',
            streamId,
            service,
            ...(role ? { role } : {}),
            ...(targetMachine ? { machineId: targetMachine } : {}),
            ...(providerHostId ? { providerHostId } : {}),
            ...(grant ? { grant } : {}),
            metadata,
          }));
        } catch (err) {
          clearTimeout(timer);
          pendingOpens.delete(streamId);
          activeStreams.delete(streamId);
          reject(err);
        }
      });
    },

    // Graceful peer drain for Switchframe generation handover:
    // stops accepting new streams/providers and waits up to graceMs for active streams to finish.
    async drain({ graceMs = 15_000 } = {}) {
      for (const p of [...localProviders.values()]) {
        if (connected && p.registrationId) {
          try { await sendControlReq('deregister', { registrationId: p.registrationId }, 2000); } catch {}
        }
      }
      localProviders.clear();
      if (ipcServer) {
        try { ipcServer.close(); } catch {}
      }
      const deadline = Date.now() + graceMs;
      while (activeStreams.size > 0 && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 100));
      }
      await api.close();
    },

    async close() {
      closed = true;
      if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
      if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
      const c = carrier;
      try { c?.close(); } catch {}
      handleCarrierClosed(c);
      if (ipcServer) {
        const srv = ipcServer;
        ipcServer = null;
        await new Promise(r => srv.close(() => r()));
        if (pipePath && process.platform !== 'win32' && ownedSocketIno !== null) {
          try {
            if (statSync(pipePath).ino === ownedSocketIno) rmSync(pipePath, { force: true });
          } catch {}
          ownedSocketIno = null;
        }
      }
    },
  };

  return api;
}

