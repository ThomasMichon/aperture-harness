import { randomUUID } from 'node:crypto';
import { openPipeStream } from '../gateway/ssh-bridge.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { BRIDGE_SERVICE, DEFAULT_TURN_TIMEOUT_MS, MAX_BRIDGE_REPLY_BYTES } from './protocol.mjs';

export class BridgeClientError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'BridgeClientError';
    this.code = code;
    if (detail !== null && detail !== undefined) this.detail = detail;
  }
}

/**
 * Thin consumer client for Aperture Bridge containerized satellites (`service: "bridge", role: "provider"`).
 * Works identically over:
 * - an in-process / container `connector` (`connector.openStream`), OR
 * - a host-local per-user Gateway connector Named Pipe / Unix domain socket (`pipePath`).
 */
export function createBridgeClient({
  connector = null,
  pipePath = null,
  machineId = null,
  timeoutMs = 30_000,
  maxReplyBytes = MAX_BRIDGE_REPLY_BYTES,
} = {}) {
  if (!connector && !pipePath) {
    throw new Error('createBridgeClient requires either connector or pipePath');
  }

  let transport = null;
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

  function makeParser(activeT) {
    return createNdjsonLineParser({
      maxLineBytes: maxReplyBytes,
      onOversized() {
        if (transport !== activeT) return;
        const err = new BridgeClientError('reply-too-large', `Bridge reply exceeds limit (${maxReplyBytes} bytes)`);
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
          entry.reject(new BridgeClientError(msg.code || 'bridge-error', msg.message || 'Bridge RPC error', msg.detail ?? null));
        }
      },
    });
  }

  function onTransportClosed(activeT) {
    if (transport !== activeT) return;
    transport = null;
    activeT.parser.halt();
    failAllPending(new BridgeClientError('stream-closed', 'Bridge stream closed'));
  }

  async function ensureTransport() {
    if (closed) throw new BridgeClientError('client-closed', 'Bridge client is closed');
    if (transport) return transport;
    if (opening) return opening;

    opening = (async () => {
      try {
        if (connector) {
          const { stream } = await connector.openStream({
            service: BRIDGE_SERVICE,
            role: 'provider',
            machineId,
            timeoutMs,
          });
          if (closed) {
            stream.end(0, 'client-closed-during-open');
            throw new BridgeClientError('client-closed', 'Bridge client is closed');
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
          service: BRIDGE_SERVICE,
          role: 'provider',
          machineId,
          timeoutMs,
        });
        if (closed) {
          try { socket.end(); } catch {}
          throw new BridgeClientError('client-closed', 'Bridge client is closed');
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
      throw new BridgeClientError('client-closed', 'Bridge client is closed');
    }
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new BridgeClientError('timeout', `Bridge "${op}" timed out after ${callTimeoutMs}ms`));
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

    createSession: (data = {}) => call('sessions.create', data),
    listSessions: (filter = {}) => call('sessions.list', { filter }),
    getSession: sessionId => call('sessions.get', { sessionId }),
    send: (sessionId, prompt, opts = {}) => {
      const wait = opts.wait !== false;
      const turnBudget = Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_TURN_TIMEOUT_MS;
      return call('sessions.send', { sessionId, prompt, ...opts }, {
        callTimeoutMs: wait ? Math.max(timeoutMs, turnBudget + 5000) : timeoutMs,
      });
    },
    read: (sessionId, opts = {}) => call('sessions.read', { sessionId, ...opts }),
    cancel: (sessionId, opts = {}) => call('sessions.cancel', { sessionId, ...opts }),
    stopSession: (sessionId, opts = {}) => call('sessions.stop', { sessionId, ...opts }),

    sendMessage: (data = {}) => {
      const wait = data.wait !== false;
      const turnBudget = Number.isInteger(data.timeoutMs) && data.timeoutMs > 0 ? data.timeoutMs : DEFAULT_TURN_TIMEOUT_MS;
      return call('messages.send', data, {
        callTimeoutMs: wait ? Math.max(timeoutMs, turnBudget + 5000) : timeoutMs,
      });
    },
    ask: (data = {}) => {
      const turnBudget = Number.isInteger(data.timeoutMs) && data.timeoutMs > 0 ? data.timeoutMs : DEFAULT_TURN_TIMEOUT_MS;
      return call('messages.ask', data, {
        callTimeoutMs: Math.max(timeoutMs, turnBudget + 5000),
      });
    },

    pollDispatch: (opts = {}) => call('dispatch.pollOnce', opts),

    createHandoff: (data = {}) => call('handoffs.create', data),
    resumeHandoff: (handoffId, opts = {}) => {
      const hasPrompt = typeof opts.initialPrompt === 'string' && opts.initialPrompt.trim().length > 0;
      const wait = opts.wait !== false;
      const turnBudget = Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_TURN_TIMEOUT_MS;
      return call('handoffs.resume', { handoffId, ...opts }, {
        callTimeoutMs: hasPrompt && wait ? Math.max(timeoutMs, turnBudget + 5000) : timeoutMs,
      });
    },

    close() {
      closed = true;
      if (transport) {
        const t = transport;
        transport = null;
        t.close();
      }
      failAllPending(new BridgeClientError('client-closed', 'Bridge client closed'));
    },
  };
}
