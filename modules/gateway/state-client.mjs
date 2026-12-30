import { randomUUID } from 'node:crypto';
import { openPipeStream } from './ssh-bridge.mjs';
import { GATEWAY_STATE_SERVICE, MAX_STATE_REPLY_BYTES } from './state-service.mjs';
import { createNdjsonLineParser } from './state-store.mjs';

export class GatewayStateClientError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'GatewayStateClientError';
    this.code = code;
    if (detail !== null) this.detail = detail;
  }
}

/**
 * Consumer client for Aperture Gateway's authoritative `gateway-state` service.
 * Works identically over:
 * - an in-process / container `connector` (`connector.openStream`), OR
 * - a host-local per-user Named Pipe / Unix domain socket (`pipePath`).
 */
export function createGatewayStateClient({
  connector = null,
  pipePath = null,
  machineId = null,
  timeoutMs = 15_000,
  maxReplyBytes = MAX_STATE_REPLY_BYTES,
} = {}) {
  if (!connector && !pipePath) {
    throw new Error('createGatewayStateClient requires either connector or pipePath');
  }

  let transport = null; // { write(buf), close(), parser }
  let opening = null;
  let closed = false;
  const pending = new Map(); // id -> { resolve, reject, timer }

  function failAllPending(err) {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
      pending.delete(id);
    }
  }

  function makeTransportParser(activeT) {
    return createNdjsonLineParser({
      maxLineBytes: maxReplyBytes,
      onOversized() {
        if (transport !== activeT) return;
        const err = new GatewayStateClientError('reply-too-large', `Gateway state reply exceeds limit (${maxReplyBytes} bytes)`);
        transport = null;
        failAllPending(err);
        activeT.close();
      },
      onLine(lineBuf) {
        if (transport !== activeT) return;
        const line = lineBuf.toString('utf8').trim();
        if (!line) return;
        let msg;
        try { msg = JSON.parse(line); }
        catch { return; }
        const entry = pending.get(msg.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new GatewayStateClientError(msg.code || 'state-error', msg.message || 'Gateway state error', msg.detail ?? null));
        }
      },
    });
  }

  function onTransportClosed(activeT) {
    if (transport !== activeT) return;
    transport = null;
    activeT.parser.halt();
    failAllPending(new GatewayStateClientError('stream-closed', 'Gateway state stream closed'));
  }

  async function ensureTransport() {
    if (closed) throw new GatewayStateClientError('client-closed', 'Gateway state client is closed');
    if (transport) return transport;
    if (opening) return opening;

    opening = (async () => {
      try {
        if (connector) {
          const { stream } = await connector.openStream({
            service: GATEWAY_STATE_SERVICE,
            role: 'authority',
            machineId,
            timeoutMs,
          });
          if (closed) {
            stream.end(0, 'client-closed-during-open');
            throw new GatewayStateClientError('client-closed', 'Gateway state client is closed');
          }
          const t = {
            write: buf => stream.write(buf),
            close: () => stream.end(0, 'client-close'),
            parser: null,
          };
          t.parser = makeTransportParser(t);
          transport = t;
          stream.onData(chunk => { if (transport === t) t.parser.push(chunk); });
          stream.onClose(() => onTransportClosed(t));
          return t;
        }
        const { socket, initialData } = await openPipeStream(pipePath, {
          service: GATEWAY_STATE_SERVICE,
          role: 'authority',
          machineId,
          timeoutMs,
        });
        if (closed) {
          try { socket.end(); } catch {}
          throw new GatewayStateClientError('client-closed', 'Gateway state client is closed');
        }
        const t = {
          write: buf => socket.write(buf),
          close: () => { try { socket.end(); } catch {} },
          parser: null,
        };
        t.parser = makeTransportParser(t);
        transport = t;
        socket.on('data', chunk => { if (transport === t) t.parser.push(chunk); });
        socket.on('close', () => onTransportClosed(t));
        socket.on('error', () => onTransportClosed(t));
        if (initialData?.length && transport === t) t.parser.push(initialData);
        return t;
      } finally {
        opening = null;
      }
    })();
    return opening;
  }

  async function call(op, params = {}) {
    const t = await ensureTransport();
    if (closed || transport !== t) {
      throw new GatewayStateClientError('client-closed', 'Gateway state client is closed');
    }
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new GatewayStateClientError('timeout', `Gateway state "${op}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref();
      pending.set(id, { resolve, reject, timer });
      try {
        t.write(Buffer.from(`${JSON.stringify({ id, op, params })}\n`, 'utf8'));
      } catch (err) {
        clearTimeout(timer);
        pending.delete(id);
        reject(err);
      }
    });
  }

  return {
    call,
    summary: () => call('summary'),
    createBackup: (reason = 'manual') => call('backup.create', { reason }),

    listMachines: (filter = {}) => call('machines.list', { filter }),
    getMachine: machineIdArg => call('machines.get', { machineId: machineIdArg }),
    heartbeatMachine: (data = {}) => call('machines.heartbeat', data),

    listSessions: (filter = {}) => call('sessions.list', { filter }),
    getSession: (sessionId, { requireWriter = false } = {}) => call('sessions.get', {
      sessionId, ...(requireWriter ? { requireWriter: true } : {}),
    }),
    upsertSession: data => call('sessions.upsert', data),
    updateSessionStatus: (sessionId, patch) => call('sessions.updateStatus', { sessionId, ...patch }),

    listTasks: (filter = {}) => call('tasks.list', { filter }),
    getTask: taskId => call('tasks.get', { taskId }),
    createTask: data => call('tasks.create', data),
    claimTask: (taskId, opts = {}) => call('tasks.claim', { taskId, ...opts }),
    renewTaskLease: (taskId, opts = {}) => call('tasks.renewLease', { taskId, ...opts }),
    releaseTask: (taskId, opts = {}) => call('tasks.release', { taskId, ...opts }),
    completeTask: (taskId, opts = {}) => call('tasks.complete', { taskId, ...opts }),
    failTask: (taskId, opts = {}) => call('tasks.fail', { taskId, ...opts }),
    cancelTask: (taskId, opts = {}) => call('tasks.cancel', { taskId, ...opts }),

    listHandoffs: (filter = {}) => call('handoffs.list', { filter }),
    getHandoff: handoffId => call('handoffs.get', { handoffId }),
    createHandoff: data => call('handoffs.create', data),
    claimHandoff: (handoffId, opts = {}) => call('handoffs.claim', { handoffId, ...opts }),
    consumeHandoff: (handoffId, opts = {}) => call('handoffs.consume', { handoffId, ...opts }),
    cancelHandoff: handoffId => call('handoffs.cancel', { handoffId }),

    listAssets: (filter = {}) => call('assets.list', { filter }),
    getAsset: assetId => call('assets.get', { assetId }),
    upsertAsset: data => call('assets.upsert', data),
    reconcileAssets: data => call('assets.reconcile', data),
    acquireAssetLease: (assetId, opts = {}) => call('assets.acquireLease', { assetId, ...opts }),
    renewAssetLease: (assetId, opts = {}) => call('assets.renewLease', { assetId, ...opts }),
    releaseAssetLease: (assetId, opts = {}) => call('assets.releaseLease', { assetId, ...opts }),

    close() {
      closed = true;
      if (transport) {
        const t = transport;
        transport = null;
        t.close();
      }
      failAllPending(new GatewayStateClientError('client-closed', 'Gateway state client closed'));
    },
  };
}
