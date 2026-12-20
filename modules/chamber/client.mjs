import { randomUUID } from 'node:crypto';
import { openPipeStream } from '../gateway/ssh-bridge.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { CHAMBER_SERVICE, DEFAULT_EXEC_TIMEOUT_MS, MAX_CHAMBER_REPLY_BYTES } from './protocol.mjs';

export class ChamberClientError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'ChamberClientError';
    this.code = code;
    if (detail !== null && detail !== undefined) this.detail = detail;
  }
}

/**
 * Thin consumer client for Aperture Chamber containerized satellites (`service: "chamber", role: "provider"`).
 * Works identically over an in-process Gateway `connector` or a host-local Gateway connector Named Pipe / Unix socket.
 */
export function createChamberClient({
  connector = null,
  pipePath = null,
  machineId = null,
  timeoutMs = 30_000,
  maxReplyBytes = MAX_CHAMBER_REPLY_BYTES,
} = {}) {
  if (!connector && !pipePath) {
    throw new Error('createChamberClient requires either connector or pipePath');
  }

  let transport = null;
  let opening = null;
  let closed = false;
  const pending = new Map();

  function failAllPending(err) {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
      pending.delete(id);
    }
  }

  function makeParser(activeT) {
    return createNdjsonLineParser({
      maxLineBytes: maxReplyBytes,
      onOversized() {
        if (transport !== activeT) return;
        const err = new ChamberClientError('reply-too-large', `Chamber reply exceeds limit (${maxReplyBytes} bytes)`);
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
        if (msg.ok) entry.resolve(msg.result);
        else entry.reject(new ChamberClientError(msg.code || 'chamber-error', msg.message || 'Chamber RPC error', msg.detail ?? null));
      },
    });
  }

  function onTransportClosed(activeT) {
    if (transport !== activeT) return;
    transport = null;
    activeT.parser.halt();
    failAllPending(new ChamberClientError('stream-closed', 'Chamber stream closed'));
  }

  async function ensureTransport() {
    if (closed) throw new ChamberClientError('client-closed', 'Chamber client is closed');
    if (transport) return transport;
    if (opening) return opening;

    opening = (async () => {
      try {
        if (connector) {
          const { stream } = await connector.openStream({
            service: CHAMBER_SERVICE,
            role: 'provider',
            machineId,
            timeoutMs,
          });
          if (closed) {
            stream.end(0, 'client-closed-during-open');
            throw new ChamberClientError('client-closed', 'Chamber client is closed');
          }
          const t = {
            write: buf => stream.write(buf),
            close: () => stream.end(0, 'client-close'),
            parser: null,
          };
          t.parser = makeParser(t);
          transport = t;
          stream.onData(chunk => { if (transport === t) t.parser.push(chunk); });
          stream.onClose(() => onTransportClosed(t));
          return t;
        }

        const { socket, initialData } = await openPipeStream(pipePath, {
          service: CHAMBER_SERVICE,
          role: 'provider',
          machineId,
          timeoutMs,
        });
        if (closed) {
          try { socket.end(); } catch {}
          throw new ChamberClientError('client-closed', 'Chamber client is closed');
        }
        const t = {
          write: buf => socket.write(buf),
          close: () => { try { socket.end(); } catch {} },
          parser: null,
        };
        t.parser = makeParser(t);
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

  async function call(op, params = {}, { callTimeoutMs = timeoutMs } = {}) {
    const t = await ensureTransport();
    if (closed || transport !== t) {
      throw new ChamberClientError('client-closed', 'Chamber client is closed');
    }
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new ChamberClientError('timeout', `Chamber "${op}" timed out after ${callTimeoutMs}ms`));
      }, callTimeoutMs);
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
    health: () => call('health'),
    status: () => call('status'),

    probeAssets: (opts = {}) => call('assets.probe', opts, { callTimeoutMs: Math.max(timeoutMs, 60_000) }),
    listAssets: (filter = {}) => call('assets.list', { filter }),
    getAsset: assetId => call('assets.get', { assetId }),

    acquireWorkspace: (data = {}) => call('workspaces.acquire', data),
    listWorkspaces: () => call('workspaces.list'),
    getWorkspace: workspaceId => call('workspaces.get', { workspaceId }),
    exec: (workspaceId, command, opts = {}) => {
      const execBudget = Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
      return call('workspaces.exec', { workspaceId, command, ...opts }, {
        callTimeoutMs: Math.max(timeoutMs, execBudget + 5000),
      });
    },
    cancelExec: workspaceId => call('workspaces.cancel', { workspaceId }),
    prPlan: (workspaceId, opts = {}) => call('workspaces.prPlan', { workspaceId, ...opts }),
    prPublish: (workspaceId, opts = {}) => {
      const execBudget = Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
      return call('workspaces.prPublish', { workspaceId, ...opts }, {
        callTimeoutMs: Math.max(timeoutMs, execBudget + 5000),
      });
    },
    releaseWorkspace: (workspaceId, opts = {}) => call('workspaces.release', { workspaceId, ...opts }),

    close() {
      closed = true;
      if (transport) {
        const t = transport;
        transport = null;
        t.close();
      }
      failAllPending(new ChamberClientError('client-closed', 'Chamber client closed'));
    },
  };
}
