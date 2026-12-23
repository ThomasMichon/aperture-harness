import { randomUUID } from 'node:crypto';
import { openPipeStream } from '../gateway/ssh-bridge.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { MAX_SEARCH_REPLY_BYTES, SEARCH_SERVICE } from './protocol.mjs';

export class SearchClientError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'SearchClientError';
    this.code = code;
    if (detail !== null && detail !== undefined) this.detail = detail;
  }
}

/**
 * Thin consumer client for Aperture Search containerized satellites (`service: "search", role: "provider"`).
 * Works over either an in-process Gateway `connector` or the host-local per-user connector pipe (`pipePath`).
 */
export function createSearchClient({
  connector = null,
  pipePath = null,
  machineId = null,
  timeoutMs = 30_000,
  maxReplyBytes = MAX_SEARCH_REPLY_BYTES,
} = {}) {
  if (!connector && !pipePath) {
    throw new Error('createSearchClient requires either connector or pipePath');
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
        const err = new SearchClientError('reply-too-large', `Search reply exceeds limit (${maxReplyBytes} bytes)`);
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
        else entry.reject(new SearchClientError(msg.code || 'search-error', msg.message || 'Search RPC error', msg.detail ?? null));
      },
    });
  }

  function onTransportClosed(activeT) {
    if (transport !== activeT) return;
    transport = null;
    activeT.parser.halt();
    failAllPending(new SearchClientError('stream-closed', 'Search stream closed'));
  }

  async function ensureTransport() {
    if (closed) throw new SearchClientError('client-closed', 'Search client is closed');
    if (transport) return transport;
    if (opening) return opening;

    opening = (async () => {
      try {
        if (connector) {
          const { stream, meta } = await connector.openStream({
            service: SEARCH_SERVICE,
            role: 'provider',
            machineId,
            timeoutMs,
          });
          if (meta?.providerAuthEnforced !== true) {
            stream.end(0, 'hub-provider-auth-unsupported');
            throw new SearchClientError(
              'hub-unsupported',
              'Gateway Hub does not advertise provider authorization enforcement; upgrade Gateway before using Search',
            );
          }
          if (closed) {
            stream.end(0, 'client-closed-during-open');
            throw new SearchClientError('client-closed', 'Search client is closed');
          }
          const t = { write: buf => stream.write(buf), close: () => stream.end(0, 'client-close'), parser: null };
          t.parser = makeParser(t);
          transport = t;
          stream.onData(chunk => { if (transport === t) t.parser.push(chunk); });
          stream.onClose(() => onTransportClosed(t));
          return t;
        }
        const { socket, meta, initialData } = await openPipeStream(pipePath, {
          service: SEARCH_SERVICE,
          role: 'provider',
          machineId,
          timeoutMs,
        });
        if (meta?.providerAuthEnforced !== true) {
          try { socket.end(); } catch {}
          throw new SearchClientError(
            'hub-unsupported',
            'Gateway Hub does not advertise provider authorization enforcement; upgrade Gateway before using Search',
          );
        }
        if (closed) {
          try { socket.end(); } catch {}
          throw new SearchClientError('client-closed', 'Search client is closed');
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
    if (closed || transport !== t) throw new SearchClientError('client-closed', 'Search client is closed');
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new SearchClientError('timeout', `Search "${op}" timed out after ${callTimeoutMs}ms`));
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
    corpora: () => call('corpora'),
    reindex: (opts = {}) => call('reindex', opts),
    search: (query, opts = {}) => call('search', { query, ...opts }),
    similar: (docId, opts = {}) => call('similar', { docId, ...opts }),
    clusters: (opts = {}) => call('clusters', opts),
    close() {
      closed = true;
      const active = transport;
      transport = null;
      if (active) {
        active.parser.halt();
        active.close();
      }
      failAllPending(new SearchClientError('client-closed', 'Search client closed'));
    },
  };
}
