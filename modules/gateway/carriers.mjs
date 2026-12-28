import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { join } from 'node:path';
import { createLengthPrefixedParser, packLengthPrefixed } from './protocol.mjs';

// Pluggable outbound carriers for Aperture Gateway connectors.
// Every carrier exposes the exact same minimal event interface:
//   { send(frameBuf), close(), onFrame(fn), onClose(fn), onError(fn), ready: Promise<void> }
//
// Supported built-in carriers:
// - `direct-ws`: WebSocket (wss:// or ws://) over direct internal DNS or HTTPS tunnel (e.g. Cloudflare Tunnel)
// - `fallback-ws`: tries ordered list of URLs (e.g., direct internal LAN DNS first, then external tunnel URL)
// - `stdio-cmd`: runs an external tunnel command (configured by host/companion suite) speaking length-prefixed frames

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/u;
const UNSAFE_HEADER_VALUE_RE = /[\r\n\0]/u;
const RESERVED_WS_HEADERS = new Set([
  'host',
  'upgrade',
  'connection',
  'sec-websocket-key',
  'sec-websocket-version',
  'sec-websocket-accept',
  'sec-websocket-extensions',
  'content-length',
  'transfer-encoding',
]);

export function normalizeUpgradeHeaders(raw, label = 'headers') {
  if (raw === null || raw === undefined) return {};
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected a plain object of HTTP header names to string values`);
  }
  const out = {};
  const seenLower = new Map();
  for (const [key, val] of Object.entries(raw)) {
    if (typeof key !== 'string' || !key || key.length > 256 || !HTTP_HEADER_NAME_RE.test(key)) {
      throw new Error(`Invalid ${label} header name`);
    }
    const lower = key.toLowerCase();
    if (RESERVED_WS_HEADERS.has(lower)) {
      throw new Error(`Invalid ${label}: header "${key}" is reserved for the WebSocket handshake`);
    }
    if (typeof val !== 'string' || val.length > 16_384 || UNSAFE_HEADER_VALUE_RE.test(val)) {
      throw new Error(`Invalid ${label} value for header "${key}"`);
    }
    if (seenLower.has(lower)) {
      delete out[seenLower.get(lower)];
    }
    seenLower.set(lower, key);
    out[key] = val;
  }
  return out;
}

export function mergeUpgradeHeaders(base, override) {
  const merged = normalizeUpgradeHeaders(base, 'headers');
  const next = normalizeUpgradeHeaders(override, 'headers');
  const lowerToKey = new Map(Object.keys(merged).map(k => [k.toLowerCase(), k]));
  for (const [k, v] of Object.entries(next)) {
    const lower = k.toLowerCase();
    if (lowerToKey.has(lower)) {
      delete merged[lowerToKey.get(lower)];
    }
    lowerToKey.set(lower, k);
    merged[k] = v;
  }
  return merged;
}

const EDGE_AUTH_REDIRECT_LOCATION_RE = /(?:cloudflareaccess\.com|\/cdn-cgi\/access\/login|\/oauth2?\/|\/authorize\b|\/login\b)/iu;

// Node's WHATWG WebSocket strips HTTP status codes on handshake failures. Probe the failed
// WebSocket upgrade with node:http(s) so 401/403 (and Access login redirects) are classified
// as authentication refusals rather than generic network outages.
function probeWebSocketUpgradeRejection(wsUrl, headers, timeoutMs = 3000) {
  let parsed;
  try {
    parsed = new URL(wsUrl);
  } catch {
    return Promise.resolve({ authRejected: false, statusCode: null, message: null });
  }
  const isSecure = parsed.protocol === 'wss:' || parsed.protocol === 'https:';
  const reqFn = isSecure ? httpsRequest : httpRequest;
  const httpUrl = new URL(wsUrl);
  httpUrl.protocol = isSecure ? 'https:' : 'http:';

  return new Promise(resolve => {
    let settled = false;
    let timer = null;
    const finish = result => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(result);
    };
    let req;
    try {
      req = reqFn(httpUrl, {
        method: 'GET',
        headers: {
          ...headers,
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Version': '13',
          'Sec-WebSocket-Key': randomBytes(16).toString('base64'),
        },
      });
    } catch {
      finish({ authRejected: false, statusCode: null, message: null });
      return;
    }
    timer = setTimeout(() => {
      try { req.destroy(); } catch {}
      finish({ authRejected: false, statusCode: null, message: null });
    }, Math.max(250, Math.min(timeoutMs, 3000)));
    timer.unref();

    req.on('response', res => {
      const code = res.statusCode || 0;
      const location = String(res.headers.location || '');
      const hasAuthChallenge = Boolean(res.headers['www-authenticate'] || res.headers['cf-access-domain']);
      res.resume();
      try { req.destroy(); } catch {}
      if (code === 401 || code === 403) {
        finish({
          authRejected: true,
          statusCode: code,
          message: `Edge authentication rejected WebSocket upgrade (HTTP ${code})`,
        });
        return;
      }
      if ([301, 302, 303, 307, 308].includes(code) && (hasAuthChallenge || EDGE_AUTH_REDIRECT_LOCATION_RE.test(location))) {
        finish({
          authRejected: true,
          statusCode: code,
          message: `Edge authentication redirected WebSocket upgrade (HTTP ${code})`,
        });
        return;
      }
      finish({ authRejected: false, statusCode: code, message: null });
    });
    req.on('upgrade', (_res, socket) => {
      try { socket.destroy(); } catch {}
      finish({ authRejected: false, statusCode: 101, message: null });
    });
    req.on('error', () => finish({ authRejected: false, statusCode: null, message: null }));
    req.end();
  });
}

export function openWebSocketCarrier(url, { headers = {}, connectTimeoutMs = 10_000 } = {}) {
  const validatedHeaders = normalizeUpgradeHeaders(headers, 'WebSocket upgrade headers');
  const frameListeners = [];
  const closeListeners = [];
  const errorListeners = [];
  let ws;
  let closed = false;
  let opened = false;
  let readySettled = false;

  const ready = new Promise((resolve, reject) => {
    const settleResolve = () => {
      if (readySettled) return;
      readySettled = true;
      clearTimeout(timer);
      resolve();
    };
    const settleReject = err => {
      if (readySettled) return;
      readySettled = true;
      clearTimeout(timer);
      reject(err);
    };
    const timer = setTimeout(() => {
      try { ws?.close(); } catch {}
      settleReject(new Error(`WebSocket carrier connect timeout (${connectTimeoutMs}ms): ${url}`));
    }, connectTimeoutMs);
    timer.unref();

    ws = new WebSocket(url, { headers: validatedHeaders });
    ws.binaryType = 'arraybuffer';

    ws.addEventListener('open', () => {
      opened = true;
      settleResolve();
    });
    ws.addEventListener('message', ev => {
      const buf = Buffer.from(ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : ev.data);
      for (const fn of frameListeners) fn(buf);
    });
    ws.addEventListener('close', () => {
      clearTimeout(timer);
      if (closed) return;
      closed = true;
      for (const fn of closeListeners) fn();
    });
    ws.addEventListener('error', ev => {
      clearTimeout(timer);
      const baseErr = new Error(ev?.message || `WebSocket carrier error for ${url}`);
      if (!opened && !readySettled) {
        probeWebSocketUpgradeRejection(url, validatedHeaders, connectTimeoutMs)
          .catch(() => ({ authRejected: false, statusCode: null, message: null }))
          .then(probe => {
            const finalErr = probe.authRejected
              ? Object.assign(new Error(`${probe.message}: ${url}`), { code: 'edge-auth-rejected', statusCode: probe.statusCode })
              : baseErr;
            settleReject(finalErr);
            for (const fn of errorListeners) fn(finalErr);
          });
        return;
      }
      settleReject(baseErr);
      for (const fn of errorListeners) fn(baseErr);
    });
  });

  return {
    url,
    ready,
    send(frameBuf) {
      if (closed || ws.readyState !== WebSocket.OPEN) throw new Error('WebSocket carrier not open');
      ws.send(frameBuf);
    },
    close() {
      if (closed) return;
      closed = true;
      try { ws.close(); } catch {}
    },
    onFrame(fn) { frameListeners.push(fn); },
    onClose(fn) { closeListeners.push(fn); },
    onError(fn) { errorListeners.push(fn); },
  };
}

// Tries each configured endpoint in order (e.g. direct internal DNS first, then external HTTPS tunnel).
export async function openOrderedWebSocketCarrier(urls, opts = {}) {
  const list = Array.isArray(urls) ? urls : [urls];
  const errors = [];
  let authRejection = null;
  for (const url of list) {
    const carrier = openWebSocketCarrier(url, opts);
    try {
      await carrier.ready;
      return carrier;
    } catch (err) {
      carrier.close();
      if (err?.code === 'edge-auth-rejected' && !authRejection) {
        authRejection = err;
      }
      errors.push(`${url}: ${err.message}`);
    }
  }
  if (authRejection) {
    const err = new Error(`Gateway edge authentication rejected: ${errors.join('; ')}`);
    err.code = 'edge-auth-rejected';
    err.statusCode = authRejection.statusCode;
    throw err;
  }
  throw new Error(`All Gateway endpoints unreachable: ${errors.join('; ')}`);
}

// External stdio tunnel carrier (for custom tunnel bridges supplied by external suites).
const UNSAFE_WIN_CMD_RE = /[\r\n\0"&|<>^%!]/u;

export function openStdioCommandCarrier(command, args = [], { env = undefined, cwd = undefined, onStderr = null } = {}) {
  const frameListeners = [];
  const closeListeners = [];
  const errorListeners = [];
  let closed = false;

  const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(command);
  let spawnExe = command;
  let spawnArgs = args.map(String);
  let spawnExtra = {};
  if (isWinCmd) {
    if (UNSAFE_WIN_CMD_RE.test(command)) {
      throw new Error(`Unsafe Windows batch carrier command path: "${command}"`);
    }
    for (const a of spawnArgs) {
      if (UNSAFE_WIN_CMD_RE.test(a)) {
        throw new Error(`Unsafe argument for Windows batch carrier: "${a}"`);
      }
    }
    const quoteCmd = s => (s === '' || /[\s,;=]/u.test(s) ? `"${s.replace(/\\+$/u, m => m + m)}"` : s);
    const sysRoot = env?.SYSTEMROOT || env?.WINDIR || process.env.SYSTEMROOT || process.env.WINDIR || 'C:\\Windows';
    spawnExe = join(sysRoot, 'System32', 'cmd.exe');
    spawnArgs = ['/d', '/s', '/c', `"${[quoteCmd(command), ...spawnArgs.map(quoteCmd)].join(' ')}"`];
    spawnExtra = { windowsVerbatimArguments: true };
  }

  const child = spawn(spawnExe, spawnArgs, {
    cwd,
    env,
    windowsHide: true,
    shell: false,
    stdio: ['pipe', 'pipe', onStderr ? 'pipe' : 'ignore'],
    ...spawnExtra,
  });
  let terminating = false;
  const terminateChild = () => {
    if (terminating) return;
    terminating = true;
    try { child.stdin?.end(); } catch {}
    try { child.stdin?.destroy(); } catch {}
    try { child.stdout?.destroy(); } catch {}
    if (isWinCmd && child.pid && child.exitCode === null) {
      try {
        const sysRoot = env?.SYSTEMROOT || env?.WINDIR || process.env.SYSTEMROOT || process.env.WINDIR || 'C:\\Windows';
        const killer = spawn(join(sysRoot, 'System32', 'taskkill.exe'), ['/PID', String(child.pid), '/T', '/F'], {
          env,
          windowsHide: true,
          shell: false,
          stdio: 'ignore',
        });
        const t = setTimeout(() => {
          try { killer.kill(); } catch {}
          if (child.exitCode === null) { try { child.kill(); } catch {} }
        }, 3000);
        t.unref();
        killer.once('exit', () => {
          clearTimeout(t);
          if (child.exitCode === null) { try { child.kill(); } catch {} }
        });
        killer.once('error', () => {
          clearTimeout(t);
          if (child.exitCode === null) { try { child.kill(); } catch {} }
        });
        return;
      } catch {}
    }
    if (child.exitCode === null) { try { child.kill(); } catch {} }
  };
  const emitCloseOnce = () => {
    if (closed) return;
    closed = true;
    for (const fn of closeListeners) fn();
  };
  const parser = createLengthPrefixedParser(frame => {
    for (const fn of frameListeners) fn(frame);
  });

  if (child.stderr && onStderr) {
    child.stderr.on('data', chunk => { try { onStderr(chunk); } catch {} });
  }
  child.stdin.on('error', err => {
    for (const fn of errorListeners) fn(err);
    terminateChild();
    emitCloseOnce();
  });
  child.stdout.on('data', chunk => {
    try { parser(chunk); }
    catch (err) {
      for (const fn of errorListeners) fn(err);
      terminateChild();
      emitCloseOnce();
    }
  });

  const ready = new Promise((resolve, reject) => {
    child.once('spawn', () => resolve());
    child.once('error', err => {
      reject(err);
      for (const fn of errorListeners) fn(err);
      emitCloseOnce();
    });
  });
  child.on('close', () => emitCloseOnce());

  return {
    url: `stdio://${command}`,
    ready,
    send(frameBuf) {
      if (closed || !child.stdin.writable) throw new Error('Stdio carrier not open');
      child.stdin.write(packLengthPrefixed(frameBuf));
    },
    close() {
      if (closed) {
        terminateChild();
        return;
      }
      closed = true;
      terminateChild();
    },
    onFrame(fn) { frameListeners.push(fn); },
    onClose(fn) { closeListeners.push(fn); },
    onError(fn) { errorListeners.push(fn); },
  };
}

const MAX_STDIO_OUTBOUND_QUEUE_BYTES = 4 * 1024 * 1024;

// Bridges length-prefixed `aperture-gw/1` frames on stdin/stdout to a WebSocket endpoint.
// Used by companion stdio-cmd carriers (for example Azure Bastion or SSH tunnel wrappers)
// so `openStdioCommandCarrier` works cleanly with zero static ports.
export async function runStdioToWebSocketBridge({
  wsUrl,
  headers = {},
  connectTimeoutMs = 15_000,
  input = process.stdin,
  output = process.stdout,
  onClose = null,
} = {}) {
  let finished = false;
  let wsReady = false;
  let wsCarrier = null;
  const earlyFrames = [];
  let resolveDone;
  const done = new Promise(r => { resolveDone = r; });

  const finish = () => {
    if (finished) return;
    finished = true;
    try { wsCarrier?.close(); } catch {}
    try { input.pause?.(); } catch {}
    try { onClose?.(); } catch {}
    resolveDone();
  };

  const parser = createLengthPrefixedParser(frame => {
    if (finished) return;
    if (wsReady && wsCarrier) {
      try { wsCarrier.send(frame); }
      catch { finish(); }
    } else {
      earlyFrames.push(Buffer.from(frame));
    }
  });
  input.on('data', chunk => {
    try { parser(chunk); }
    catch { finish(); }
  });
  // Register EOF/error handlers BEFORE async connect so pre-handshake closes never hang!
  input.on('end', () => finish());
  input.on('error', () => finish());
  output.on('error', () => finish());

  try {
    wsCarrier = openWebSocketCarrier(wsUrl, { headers, connectTimeoutMs });
    await wsCarrier.ready;
  } catch (err) {
    finish();
    throw err;
  }
  if (finished) return;
  wsReady = true;

  wsCarrier.onFrame(frameBuf => {
    if (finished || !output.writable) return;
    const packed = packLengthPrefixed(frameBuf);
    if ((output.writableLength || 0) + packed.length > MAX_STDIO_OUTBOUND_QUEUE_BYTES) {
      finish();
      return;
    }
    try { output.write(packed); }
    catch { finish(); }
  });
  wsCarrier.onClose(() => finish());
  wsCarrier.onError(() => finish());

  for (const frame of earlyFrames.splice(0, earlyFrames.length)) {
    if (finished) break;
    try { wsCarrier.send(frame); }
    catch { finish(); break; }
  }

  await done;
}
