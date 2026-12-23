import { randomUUID } from 'node:crypto';
import { openPipeStream } from '../gateway/ssh-bridge.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { CHRONICLE_SERVICE, MAX_CHRONICLE_REPLY_BYTES } from './protocol.mjs';

export class ChronicleClientError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'ChronicleClientError';
    this.code = code;
    if (detail !== null && detail !== undefined) this.detail = detail;
  }
}

/**
 * Thin consumer client for Aperture Chronicle containerized satellites (`service: "chronicle", role: "provider"`).
 * Works over either an in-process Gateway `connector` or the host-local per-user connector pipe (`pipePath`).
 */
export function createChronicleClient({
  connector = null,
  pipePath = null,
  machineId = null,
  timeoutMs = 30_000,
  maxReplyBytes = MAX_CHRONICLE_REPLY_BYTES,
} = {}) {
  if (!connector && !pipePath) {
    throw new Error('createChronicleClient requires either connector or pipePath');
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
        const err = new ChronicleClientError('reply-too-large', `Chronicle reply exceeds limit (${maxReplyBytes} bytes)`);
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
        else entry.reject(new ChronicleClientError(msg.code || 'chronicle-error', msg.message || 'Chronicle RPC error', msg.detail ?? null));
      },
    });
  }

  function onTransportClosed(activeT) {
    if (transport !== activeT) return;
    transport = null;
    activeT.parser.halt();
    failAllPending(new ChronicleClientError('stream-closed', 'Chronicle stream closed'));
  }

  async function ensureTransport() {
    if (closed) throw new ChronicleClientError('client-closed', 'Chronicle client is closed');
    if (transport) return transport;
    if (opening) return opening;

    opening = (async () => {
      try {
        if (connector) {
          const { stream, meta } = await connector.openStream({
            service: CHRONICLE_SERVICE,
            role: 'provider',
            machineId,
            timeoutMs,
          });
          if (meta?.providerAuthEnforced !== true) {
            stream.end(0, 'hub-provider-auth-unsupported');
            throw new ChronicleClientError(
              'hub-unsupported',
              'Gateway Hub does not advertise provider authorization enforcement; upgrade Gateway before using Chronicle',
            );
          }
          if (closed) {
            stream.end(0, 'client-closed-during-open');
            throw new ChronicleClientError('client-closed', 'Chronicle client is closed');
          }
          const t = { write: buf => stream.write(buf), close: () => stream.end(0, 'client-close'), parser: null };
          t.parser = makeParser(t);
          transport = t;
          stream.onData(chunk => { if (transport === t) t.parser.push(chunk); });
          stream.onClose(() => onTransportClosed(t));
          return t;
        }
        const { socket, meta, initialData } = await openPipeStream(pipePath, {
          service: CHRONICLE_SERVICE,
          role: 'provider',
          machineId,
          timeoutMs,
        });
        if (meta?.providerAuthEnforced !== true) {
          try { socket.end(); } catch {}
          throw new ChronicleClientError(
            'hub-unsupported',
            'Gateway Hub does not advertise provider authorization enforcement; upgrade Gateway before using Chronicle',
          );
        }
        if (closed) {
          try { socket.end(); } catch {}
          throw new ChronicleClientError('client-closed', 'Chronicle client is closed');
        }
        const t = { write: buf => socket.write(buf), close: () => { try { socket.end(); } catch {} }, parser: null };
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
    if (closed || transport !== t) throw new ChronicleClientError('client-closed', 'Chronicle client is closed');
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new ChronicleClientError('timeout', `Chronicle "${op}" timed out after ${callTimeoutMs}ms`));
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
    status: () => call('status'),
    digest: (sessionId, opts = {}) => call('digest', { sessionId, ...opts }),
    rampUp: (opts = {}) => call('ramp-up', opts),
    log: (opts = {}) => call('log', opts),
    quota: (opts = {}) => call('quota', opts),
    close() {
      closed = true;
      const active = transport;
      transport = null;
      if (active) {
        active.parser.halt();
        active.close();
      }
      failAllPending(new ChronicleClientError('client-closed', 'Chronicle client closed'));
    },
  };
}
