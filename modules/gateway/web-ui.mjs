import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer as createHttpServer } from 'node:http';
import { createGatewayControlClient } from './control-api.mjs';
import { openPipeStream } from './ssh-bridge.mjs';

const MAX_HTTP_BODY_BYTES = 256 * 1024;

function readRequestBody(req, maxBytes = MAX_HTTP_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeds ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function safeTokenEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}

// Helper that injects the negotiated Sec-WebSocket-Protocol into the upstream 101 response
// so browser subprotocol authentication succeeds while keeping secrets out of the Host handshake.
export function createWs101SubprotocolInjector(selectedProtocol, onChunk) {
  if (!selectedProtocol) return onChunk;
  let injected = false;
  let headerBuf = Buffer.alloc(0);
  return chunk => {
    if (injected) {
      onChunk(chunk);
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    headerBuf = headerBuf.length ? Buffer.concat([headerBuf, buf]) : buf;
    const sep = headerBuf.indexOf('\r\n\r\n');
    if (sep === -1) {
      if (headerBuf.length > 16384) {
        injected = true;
        onChunk(headerBuf);
        headerBuf = Buffer.alloc(0);
      }
      return;
    }
    injected = true;
    const headText = headerBuf.subarray(0, sep).toString('utf8');
    const tail = headerBuf.subarray(sep + 4);
    headerBuf = Buffer.alloc(0);
    const hasProto = /\r\nsec-websocket-protocol:/iu.test(headText);
    const rewritten = (/^HTTP\/1\.1 101\b/u.test(headText) && !hasProto)
      ? `${headText}\r\nSec-WebSocket-Protocol: ${selectedProtocol}\r\n\r\n`
      : `${headText}\r\n\r\n`;
    onChunk(Buffer.from(rewritten, 'utf8'));
    if (tail.length) onChunk(tail);
  };
}

/**
 * Self-contained Gateway-served Web Observatory & Control Plane UI.
 * - Zero external build step or host-side npm tree.
 * - Reads the per-launch token strictly from URL fragment `#token=<hex>`, clears the fragment
 *   immediately via `history.replaceState`, and stores it solely in JS closure memory (never cookies
 *   or persistent storage) so another `127.0.0.1` server on a different port can never steal it.
 * - Drives `/api/v1/rpc` for all observatory reads, session instantiation, venue attach/detach,
 *   and connection validation, and includes an AHP Chat UX panel targeting `/api/v1/hosts/:id/ahp`
 *   ready for off-the-shelf `@microsoft/agent-host-protocol` / `@ahpd/web` components.
 */
export function renderObservatoryHtml({ title = 'Aperture Fleet Observatory' } = {}) {
  const safeTitle = String(title).replaceAll(/[<>&"]/gu, '');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${safeTitle}</title>
  <style>
    :root { color-scheme: dark; --bg: #0d1117; --card: #161b22; --border: #30363d; --fg: #e6edf3; --muted: #8b949e; --accent: #58a6ff; --ok: #3fb950; --bad: #f85149; }
    * { box-sizing: border-box; }
    body { margin: 0; font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--fg); }
    header { display: flex; align-items: center; justify-content: space-between; padding: 12px 20px; border-bottom: 1px solid var(--border); background: var(--card); }
    header h1 { margin: 0; font-size: 16px; }
    .toolbar { display: flex; gap: 8px; }
    button { background: #21262d; color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px; }
    button.primary { background: #1f6feb; border-color: #388bfd; }
    button:hover { filter: brightness(1.12); }
    main { padding: 16px 20px; display: grid; gap: 16px; max-width: 1400px; margin: 0 auto; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }
    .stat { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
    .stat .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
    .stat .val { font-size: 22px; font-weight: 600; margin-top: 4px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px; }
    section { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; overflow: auto; }
    section h2 { margin: 0 0 10px; font-size: 14px; color: var(--accent); display: flex; justify-content: space-between; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 500; }
    .pill { display: inline-block; padding: 1px 7px; border-radius: 12px; font-size: 11px; border: 1px solid var(--border); }
    .pill.ok { color: var(--ok); border-color: var(--ok); }
    .pill.bad { color: var(--bad); border-color: var(--bad); }
    form.inline { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
    input, select { background: var(--bg); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 5px 8px; font-size: 12px; }
    pre.log { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 12px; max-height: 220px; overflow: auto; margin: 8px 0 0; }
  </style>
</head>
<body>
  <header>
    <h1>Aperture Fleet Observatory</h1>
    <div class="toolbar">
      <button id="btn-refresh">Refresh</button>
      <button id="btn-validate" class="primary">Validate Connections</button>
    </div>
  </header>
  <main>
    <div class="stats" id="stats"></div>
    <div class="grid">
      <section>
        <h2>Machines &amp; Live Roles</h2>
        <table id="tbl-machines"><thead><tr><th>Machine</th><th>Status</th><th>Gen</th><th>Providers</th></tr></thead><tbody></tbody></table>
      </section>
      <section>
        <h2>AHP Hosts</h2>
        <table id="tbl-hosts"><thead><tr><th>Host</th><th>Machine</th><th>Harness</th><th>Live</th></tr></thead><tbody></tbody></table>
      </section>
      <section>
        <h2>Venues &amp; Sources</h2>
        <table id="tbl-venues"><thead><tr><th>Venue</th><th>Machine</th><th>Prefix</th><th>State</th><th>Tools</th></tr></thead><tbody></tbody></table>
      </section>
      <section>
        <h2>Repos &amp; Worktrees</h2>
        <table id="tbl-assets"><thead><tr><th>Kind</th><th>Machine</th><th>Repo</th><th>Branch / Path</th></tr></thead><tbody></tbody></table>
      </section>
      <section>
        <h2>Sessions &amp; Orchestration</h2>
        <form class="inline" id="form-instantiate">
          <input id="inp-host" placeholder="hostId" required />
          <input id="inp-title" placeholder="Session title" />
          <input id="inp-venue" placeholder="Optional venueId" />
          <button type="submit" class="primary">Instantiate Session</button>
        </form>
        <table id="tbl-sessions"><thead><tr><th>Session</th><th>Host/Machine</th><th>Status</th><th>Attached Venues</th></tr></thead><tbody></tbody></table>
      </section>
      <section>
        <h2>Connection Validation &amp; AHP Chat Proxy</h2>
        <div id="validation-out">Click "Validate Connections" to run multi-hop health probes.</div>
        <pre class="log" id="event-log"></pre>
      </section>
    </div>
  </main>
  <script type="module">
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const launchToken = hashParams.get('token') || '';
    let directBearer = hashParams.get('bearer') || '';
    if (launchToken || directBearer) {
      history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    const logEl = document.getElementById('event-log');
    function log(line) {
      logEl.textContent = (new Date().toISOString().slice(11, 19) + ' ' + line + '\\n' + logEl.textContent).slice(0, 6000);
    }
    async function rpc(op, params = {}) {
      const headers = { 'Content-Type': 'application/json', 'X-Aperture-CSRF': '1' };
      if (launchToken) headers['X-Aperture-Launch-Token'] = launchToken;
      else if (directBearer) headers['Authorization'] = 'Bearer ' + directBearer;
      const res = await fetch('/api/v1/rpc', { method: 'POST', headers, body: JSON.stringify({ op, params }) });
      if (res.status === 401 && !launchToken && !directBearer) {
        const entered = window.prompt('Enter Gateway Bearer token (kept in memory only):') || '';
        if (entered.trim()) {
          directBearer = entered.trim();
          return rpc(op, params);
        }
      }
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.message || ('HTTP ' + res.status));
      return data.result;
    }
    function el(tag, text, cls) {
      const node = document.createElement(tag);
      if (cls) node.className = cls;
      node.textContent = text ?? '';
      return node;
    }
    function fillTable(id, rows) {
      const tbody = document.querySelector('#' + id + ' tbody');
      tbody.replaceChildren(...rows.map(cells => {
        const tr = document.createElement('tr');
        for (const c of cells) {
          const td = document.createElement('td');
          if (c instanceof Node) td.appendChild(c); else td.textContent = String(c ?? '');
          tr.appendChild(td);
        }
        return tr;
      }));
    }
    async function refresh() {
      try {
        const snap = await rpc('observatory.snapshot', {});
        const c = snap.summary?.counts || {};
        const stats = [
          ['Machines', (c.onlineMachines ?? 0) + '/' + (c.machines ?? 0)],
          ['Live Roles', snap.roles.length],
          ['AHP Hosts', snap.hosts.length],
          ['Venues', snap.venues.length],
          ['Worktrees', snap.worktrees.length],
          ['Sessions', snap.sessions.length],
        ];
        document.getElementById('stats').replaceChildren(...stats.map(([l, v]) => {
          const box = el('div', '', 'stat');
          box.append(el('div', l, 'label'), el('div', String(v), 'val'));
          return box;
        }));
        fillTable('tbl-machines', snap.machines.map(m => [
          m.machineId,
          el('span', m.status, 'pill ' + (m.status === 'online' ? 'ok' : 'bad')),
          m.generation,
          (m.providers || []).map(p => p.service + '/' + p.role).join(', '),
        ]));
        fillTable('tbl-hosts', snap.hosts.map(h => [
          h.hostId, h.machineId, h.harnessMode,
          el('span', h.liveProvider ? 'live' : 'offline', 'pill ' + (h.liveProvider ? 'ok' : 'bad')),
        ]));
        fillTable('tbl-venues', snap.venues.map(v => [
          v.venueId, v.machineId, v.prefix, v.state, (v.tools || []).length,
        ]));
        fillTable('tbl-assets', [...snap.repos, ...snap.worktrees].map(a => [
          a.kind, a.machineId, a.repo || '-', (a.branch ? a.branch + ' · ' : '') + a.path,
        ]));
        fillTable('tbl-sessions', snap.sessions.map(s => [
          s.sessionId, s.metadata?.hostId || s.machineId, s.status,
          (s.attachments || []).map(a => a.venueId + ' (' + a.prefix + ')').join(', ') || '-',
        ]));
        log('Refreshed observatory (rev ' + (snap.summary?.revision ?? 0) + ')');
      } catch (err) {
        log('Refresh error: ' + err.message);
      }
    }
    document.getElementById('btn-refresh').addEventListener('click', refresh);
    document.getElementById('btn-validate').addEventListener('click', async () => {
      try {
        const res = await rpc('connections.validate', {});
        const out = document.getElementById('validation-out');
        out.replaceChildren(...res.checks.map(ch => {
          const row = el('div', '');
          row.append(el('span', ch.ok ? 'PASS' : 'FAIL', 'pill ' + (ch.ok ? 'ok' : 'bad')), ' ' + ch.hop + ': ' + ch.detail);
          return row;
        }));
        log('Validation: ' + (res.ok ? 'PASS' : 'FAIL'));
      } catch (err) {
        log('Validate error: ' + err.message);
      }
    });
    document.getElementById('form-instantiate').addEventListener('submit', async e => {
      e.preventDefault();
      const hostId = document.getElementById('inp-host').value.trim();
      const title = document.getElementById('inp-title').value.trim();
      const venueId = document.getElementById('inp-venue').value.trim();
      try {
        const res = await rpc('sessions.instantiate', {
          hostId,
          ...(title ? { title } : {}),
          ...(venueId ? { venueIds: [venueId] } : {}),
        });
        log('Instantiated ' + res.session.sessionId + ' on ' + hostId + ' (AHP proxy: ' + res.ahpProxyPath + ')');
        await refresh();
      } catch (err) {
        log('Instantiate error: ' + err.message);
      }
    });
    refresh();
  </script>
</body>
</html>
`;
}

/**
 * Localhost reverse proxy for `gateway ui` (zero fifth host daemon).
 * Binds strictly to `127.0.0.1` on an ephemeral (or configured) port and tunnels every
 * authorized browser API call and AHP WebSocket upgrade through the user's existing
 * Gateway Connector Named Pipe / Unix domain socket.
 *
 * Security invariants (visions/control-plane-and-ui.md):
 * - Per-launch 256-bit high-entropy secret held in origin-isolated browser memory (`#token=...`).
 * - Strict `Host` validation (`127.0.0.1:<port>` / `localhost:<port>`) preventing DNS rebinding.
 * - Strict `Origin` validation on API and WebSocket requests preventing cross-origin hijacking.
 * - Explicit `X-Aperture-CSRF: 1` header required on all mutating HTTP requests.
 * - Upstream Gateway credentials stay strictly server-side inside the Gateway Connector.
 */
export async function startLocalUiProxy({
  pipePath = null,
  connector = null,
  port = 0,
  launchToken = randomBytes(32).toString('hex'),
  title = 'Aperture Fleet Observatory',
} = {}) {
  const controlClient = createGatewayControlClient({ pipePath, connector });
  const html = renderObservatoryHtml({ title });
  let boundPort = port;

  function isValidHostHeader(hostHeader) {
    if (typeof hostHeader !== 'string') return false;
    return hostHeader === `127.0.0.1:${boundPort}` || hostHeader === `localhost:${boundPort}`;
  }

  function isValidOriginHeader(originHeader) {
    if (originHeader === undefined) return true; // Non-browser direct callers with valid launch token
    return originHeader === `http://127.0.0.1:${boundPort}` || originHeader === `http://localhost:${boundPort}`;
  }

  const server = createHttpServer((req, res) => {
    Promise.resolve((async () => {
      let reqUrl;
      try {
        reqUrl = new URL(req.url || '/', `http://127.0.0.1:${boundPort}`);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'bad-request', message: 'Malformed request URL' }));
        return;
      }
      if (!isValidHostHeader(req.headers.host)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'forbidden-host', message: 'Rejected invalid Host header' }));
        return;
      }

      // Serve the static UI shell at `/` or `/ui` (contains zero privileged data until token-authorized API fetch).
      if (req.method === 'GET' && (reqUrl.pathname === '/' || reqUrl.pathname === '/ui' || reqUrl.pathname === '/ui/')) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws:;",
        });
        res.end(html);
        return;
      }

      if (reqUrl.pathname === '/api/v1/rpc' && req.method === 'POST') {
        if (!isValidOriginHeader(req.headers.origin)) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'forbidden-origin', message: 'Rejected cross-origin request' }));
          return;
        }
        if (req.headers['x-aperture-csrf'] !== '1') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'csrf-required', message: 'Missing X-Aperture-CSRF header' }));
          return;
        }
        if (!safeTokenEqual(req.headers['x-aperture-launch-token'], launchToken)) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'unauthorized', message: 'Invalid or missing per-launch token' }));
          return;
        }
        let body;
        try {
          body = JSON.parse(await readRequestBody(req));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'invalid-json', message: err.message }));
          return;
        }
        try {
          const result = await controlClient.call(body.op, body.params || {});
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: true, op: body.op, result }));
        } catch (err) {
          const status = err.code === 'forbidden' ? 403 : (err.code === 'not-found' ? 404 : (err.code === 'conflict' ? 409 : 400));
          res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ ok: false, code: err.code || 'rpc-error', message: err.message }));
        }
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, code: 'not-found', message: 'Not found' }));
    })()).catch(err => {
      if (!res.headersSent) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, code: 'bad-request', message: err?.message || 'Bad request' }));
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  });

  // Track active upgraded WebSocket pairs so proxy.close() tears down every downstream & upstream socket cleanly.
  const activeWsPairs = new Set();

  // WebSocket proxy for off-the-shelf AHP chat UX: `/api/v1/hosts/:hostId/ahp`
  server.on('upgrade', (req, socket, head) => {
    // Register error handler BEFORE first await so early resets never emit unhandled socket errors!
    let cleaned = false;
    let upstreamCleanup = null;
    const pair = {
      close() {
        if (cleaned) return;
        cleaned = true;
        activeWsPairs.delete(pair);
        if (upstreamCleanup) { try { upstreamCleanup(); } catch {} }
        if (!socket.destroyed) { try { socket.destroy(); } catch {} }
      },
    };
    activeWsPairs.add(pair);
    socket.on('error', () => pair.close());
    socket.on('close', () => pair.close());

    Promise.resolve((async () => {
      let reqUrl;
      try {
        reqUrl = new URL(req.url || '/', `http://127.0.0.1:${boundPort}`);
      } catch {
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        pair.close();
        return;
      }
      const match = reqUrl.pathname.match(/^\/api\/v1\/hosts\/([^/]+)\/ahp$/u);
      const wsProtoHeader = String(req.headers['sec-websocket-protocol'] || '');
      const protoTokenMatch = wsProtoHeader.split(',').map(s => s.trim()).find(s => s.startsWith('aperture-token.'));
      const providedToken = req.headers['x-aperture-launch-token']
        || (protoTokenMatch ? protoTokenMatch.slice('aperture-token.'.length) : null)
        || reqUrl.searchParams.get('token');
      if (
        !match
        || !isValidHostHeader(req.headers.host)
        || !isValidOriginHeader(req.headers.origin)
        || !safeTokenEqual(providedToken, launchToken)
      ) {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        pair.close();
        return;
      }
      let hostId;
      try {
        hostId = decodeURIComponent(match[1]);
      } catch {
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        pair.close();
        return;
      }
      const hosts = await controlClient.call('hosts.list', {});
      if (cleaned || socket.destroyed) return;
      const host = hosts.find(h => h.hostId === hostId);
      if (!host) {
        socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
        pair.close();
        return;
      }
      const forwardUpstreamToClient = createWs101SubprotocolInjector(
        protoTokenMatch || null,
        chunk => { if (!socket.destroyed) socket.write(chunk); },
      );
      const upgradeLine = `GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: ${req.headers['sec-websocket-version'] || '13'}\r\nSec-WebSocket-Key: ${req.headers['sec-websocket-key'] || ''}\r\n\r\n`;
      if (connector) {
        const { stream } = await connector.openStream({ service: host.service, role: host.role, machineId: host.machineId });
        if (cleaned || socket.destroyed) { stream.end(0, 'client-closed-early'); return; }
        upstreamCleanup = () => stream.end(0, 'proxy-closed');
        stream.onData(forwardUpstreamToClient);
        stream.onClose(() => pair.close());
        socket.on('data', chunk => { try { stream.write(chunk); } catch { pair.close(); } });
        stream.write(Buffer.from(upgradeLine, 'utf8'));
        if (head?.length) stream.write(head);
      } else {
        const { socket: gwSock, initialData } = await openPipeStream(pipePath, {
          service: host.service,
          role: host.role,
          machineId: host.machineId,
        });
        if (cleaned || socket.destroyed) { gwSock.destroy(); return; }
        upstreamCleanup = () => { if (!gwSock.destroyed) gwSock.destroy(); };
        gwSock.on('error', () => pair.close());
        gwSock.on('close', () => pair.close());
        gwSock.on('data', forwardUpstreamToClient);
        socket.on('data', chunk => { if (!gwSock.destroyed) gwSock.write(chunk); });
        if (initialData?.length) forwardUpstreamToClient(initialData);
        gwSock.write(Buffer.from(upgradeLine, 'utf8'));
        if (head?.length) gwSock.write(head);
      }
    })()).catch(() => {
      if (!socket.destroyed) { try { socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {} }
      pair.close();
    });
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, '127.0.0.1', () => {
      server.removeListener('error', rejectListen);
      resolveListen();
    });
  });
  boundPort = server.address().port;

  return {
    port: boundPort,
    launchToken,
    baseUrl: `http://127.0.0.1:${boundPort}`,
    launchUrl: `http://127.0.0.1:${boundPort}/ui#token=${launchToken}`,
    async close() {
      for (const pair of [...activeWsPairs]) pair.close();
      controlClient.close();
      await new Promise(resolveClose => server.close(() => resolveClose()));
    },
  };
}
