import { randomUUID } from 'node:crypto';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import {
  FRAME_CLOSE, FRAME_CONTROL, FRAME_DATA, PROTOCOL_V1,
  allocateStreamId, assertValidName, assertValidRole, computeWebSocketAccept,
  createLengthPrefixedParser, createWsServerFrameParser, decodeFrame, encodeClose,
  encodeControl, encodeData, encodeWsFrame, packLengthPrefixed,
} from './protocol.mjs';

// Aperture Gateway Tunnel Hub (container-ready, zero external dependencies).
// Providers—including authoritative services co-located on the Gateway host—dial in and
// broadcast typed capabilities (`service`, `role`, `machineId`, `generation`).
// Consumers open named streams without static ports; higher generations take new streams
// immediately while active streams on older generations drain cleanly.

export function createGatewayHub({
  verifyAuth,
  tls = null,
  heartbeatTimeoutMs = 90_000,
  path = '/gw',
} = {}) {
  if (typeof verifyAuth !== 'function') {
    throw new Error('createGatewayHub requires a pluggable verifyAuth callback');
  }

  const connections = new Map(); // connId -> conn
  const registrations = new Map(); // regId -> { registrationId, connId, service, role, machineId, generation, capabilities, metadata, registeredAt }

  function findProvider({ service, role = null, machineId = null }) {
    const matches = [];
    for (const reg of registrations.values()) {
      if (reg.service !== service) continue;
      if (role && reg.role !== role) continue;
      if (machineId && reg.machineId !== machineId) continue;
      if (!connections.has(reg.connId)) continue;
      matches.push(reg);
    }
    if (!matches.length) return null;
    matches.sort((a, b) => {
      // When role is unspecified, prefer authoritative masters first.
      if (!role) {
        const aAuth = a.role === 'authority' ? 1 : 0;
        const bAuth = b.role === 'authority' ? 1 : 0;
        if (aAuth !== bAuth) return bAuth - aAuth;
      }
      if (a.generation !== b.generation) return b.generation - a.generation;
      return b.registeredAtMs - a.registeredAtMs;
    });
    return matches[0];
  }

  function listProviders(filter = {}) {
    const out = [];
    for (const reg of registrations.values()) {
      if (!connections.has(reg.connId)) continue;
      if (filter.service && reg.service !== filter.service) continue;
      if (filter.role && reg.role !== filter.role) continue;
      if (filter.machineId && reg.machineId !== filter.machineId) continue;
      out.push({
        registrationId: reg.registrationId,
        service: reg.service,
        role: reg.role,
        machineId: reg.machineId,
        generation: reg.generation,
        capabilities: reg.capabilities,
        metadata: reg.metadata,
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
      connections.delete(connId);
      for (const regId of conn.regIds) registrations.delete(regId);
      conn.regIds.clear();
      for (const [localId, splice] of conn.streams.entries()) {
        conn.streams.delete(localId);
        if (splice.peerConn && splice.peerConn.streams.has(splice.peerStreamId)) {
          splice.peerConn.streams.delete(splice.peerStreamId);
          splice.peerConn.sendFrame(encodeClose(splice.peerStreamId, 1001, 'peer-disconnected'));
        }
      }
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
          conn.authenticated = true;
          conn.principal = verdict.principal;
          conn.roles = verdict.roles || [];
          conn.machineId = msg.machineId;
          conn.instanceId = String(msg.instanceId || connId);
          conn.sendFrame(encodeControl({
            op: 'hello-ok',
            protocol: PROTOCOL_V1,
            principal: conn.principal,
            connectionId: connId,
            serverTime: new Date().toISOString(),
          }));
          return;
        }

        if (msg.op === 'register') {
          try {
            const service = assertValidName(msg.service, 'service');
            const role = assertValidRole(msg.role);
            const machineId = msg.machineId ? assertValidName(msg.machineId, 'machineId') : conn.machineId;
            if (machineId !== conn.machineId) {
              throw new Error(`Provider may only register for its authenticated machineId (${conn.machineId})`);
            }
            const generation = Number.isSafeInteger(msg.generation) && msg.generation >= 1 ? msg.generation : 1;
            const registrationId = randomUUID();
            const nowMs = Date.now();
            registrations.set(registrationId, {
              registrationId,
              connId,
              service,
              role,
              machineId,
              generation,
              capabilities: Array.isArray(msg.capabilities) ? msg.capabilities.map(String) : [],
              metadata: msg.metadata && typeof msg.metadata === 'object' ? msg.metadata : {},
              registeredAt: new Date(nowMs).toISOString(),
              registeredAtMs: nowMs,
            });
            conn.regIds.add(registrationId);
            conn.sendFrame(encodeControl({ op: 'register-ok', reqId: msg.reqId ?? null, registrationId, service, role, generation }));
          } catch (err) {
            conn.sendFrame(encodeControl({ op: 'register-err', reqId: msg.reqId ?? null, code: 'invalid-register', message: err.message }));
          }
          return;
        }

        if (msg.op === 'deregister') {
          if (typeof msg.registrationId === 'string' && conn.regIds.has(msg.registrationId)) {
            conn.regIds.delete(msg.registrationId);
            registrations.delete(msg.registrationId);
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
          providerConn.sendFrame(encodeControl({
            op: 'open',
            streamId: providerStreamId,
            service: providerReg.service,
            role: providerReg.role,
            registrationId: providerReg.registrationId,
            consumerPrincipal: conn.principal,
            consumerMachineId: conn.machineId,
            grant: msg.grant ?? null,
            metadata: msg.metadata ?? {},
          }));
          return;
        }

        if (msg.op === 'open-ok') {
          const splice = conn.streams.get(msg.streamId);
          // Only the provider side may approve a pending stream!
          if (!splice || splice.side !== 'provider' || !splice.pending) return;
          splice.pending = false;
          const peerSplice = splice.peerConn.streams.get(splice.peerStreamId);
          if (peerSplice) peerSplice.pending = false;
          splice.peerConn.sendFrame(encodeControl({
            op: 'open-ok',
            streamId: splice.peerStreamId,
            providerMachineId: splice.providerReg.machineId,
            providerRole: splice.providerReg.role,
            providerGeneration: splice.providerReg.generation,
          }));
          return;
        }

        if (msg.op === 'open-err') {
          const splice = conn.streams.get(msg.streamId);
          // Only the provider side may reject via open-err!
          if (!splice || splice.side !== 'provider' || !splice.pending) return;
          conn.streams.delete(msg.streamId);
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
        splice.peerConn.sendFrame(encodeData(splice.peerStreamId, frame.data));
        return;
      }

      if (frame.type === FRAME_CLOSE) {
        const splice = conn.streams.get(frame.streamId);
        if (!splice) return;
        conn.streams.delete(frame.streamId);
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

  const requestHandler = (req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        protocol: PROTOCOL_V1,
        connections: connections.size,
        providers: registrations.size,
      }));
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  };

  const server = tls
    ? createHttpsServer(tls, requestHandler)
    : createHttpServer(requestHandler);

  server.on('upgrade', (req, socket, head) => {
    const reqPath = (req.url || '/').split('?')[0];
    const wsKey = req.headers['sec-websocket-key'];
    const upgrade = String(req.headers.upgrade || '').toLowerCase();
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

  // Evict dead/half-open connections promptly (teardown + destroy socket).
  const sweepTimer = setInterval(() => {
    const now = Date.now();
    for (const conn of [...connections.values()]) {
      if (now - conn.lastSeenMs > heartbeatTimeoutMs) {
        const cId = conn.id;
        // Evict registrations & close peer streams immediately even if TCP socket is half-open.
        connections.delete(cId);
        for (const regId of conn.regIds) registrations.delete(regId);
        conn.regIds.clear();
        for (const [localId, splice] of conn.streams.entries()) {
          conn.streams.delete(localId);
          if (splice.peerConn && splice.peerConn.streams.has(splice.peerStreamId)) {
            splice.peerConn.streams.delete(splice.peerStreamId);
            splice.peerConn.sendFrame(encodeClose(splice.peerStreamId, 1001, 'peer-timeout'));
          }
        }
        conn.destroy();
      }
    }
  }, Math.min(30_000, Math.max(5_000, Math.floor(heartbeatTimeoutMs / 3))));
  sweepTimer.unref();

  return {
    server,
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
    close() {
      clearInterval(sweepTimer);
      for (const conn of [...connections.values()]) {
        conn.destroy();
      }
      connections.clear();
      registrations.clear();
      return new Promise(resolve => server.close(() => resolve()));
    },
  };
}

