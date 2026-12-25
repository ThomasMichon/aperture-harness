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
export function renderObservatoryHtml({ title = 'Aperture Fleet Observatory', namespace = '', embeddedLaunchToken = '' } = {}) {
  const safeTitle = String(title).replaceAll(/[<>&"]/gu, '');
  const safeNs = /^[A-Za-z0-9._-]{1,64}$/u.test(String(namespace || '')) ? String(namespace) : '';
  const safeEmbeddedToken = /^[A-Fa-f0-9]{32,128}$/u.test(String(embeddedLaunchToken || '')) ? String(embeddedLaunchToken) : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${safeTitle}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0d1117;
      --panel: #161b22;
      --panel2: #1c2128;
      --border: #30363d;
      --fg: #e6edf3;
      --muted: #8b949e;
      --accent: #58a6ff;
      --ok: #3fb950;
      --bad: #f85149;
      --warn: #d29922;
    }
    * { box-sizing: border-box; }
    html, body { height: 100%; margin: 0; font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--fg); }
    body { display: flex; flex-direction: column; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 10px 18px; border-bottom: 1px solid var(--border); background: var(--panel); flex-shrink: 0; }
    .brand { display: flex; align-items: center; gap: 14px; }
    .brand h1 { margin: 0; font-size: 15px; font-weight: 600; letter-spacing: 0.01em; }
    .tabs { display: flex; gap: 4px; background: var(--bg); padding: 3px; border-radius: 8px; border: 1px solid var(--border); }
    .tab { background: transparent; border: none; color: var(--muted); padding: 5px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 500; }
    .tab.active { background: var(--panel2); color: var(--fg); }
    .toolbar { display: flex; align-items: center; gap: 8px; }
    button { background: #21262d; color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px; font-family: inherit; }
    button.primary { background: #1f6feb; border-color: #388bfd; font-weight: 500; }
    button.small { padding: 4px 9px; font-size: 12px; }
    button:hover:not(:disabled) { filter: brightness(1.12); }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    input, select, textarea { background: var(--bg); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 7px 9px; font-size: 13px; font-family: inherit; }
    .pill { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 999px; font-size: 11px; border: 1px solid var(--border); color: var(--muted); }
    .pill.ok { color: var(--ok); border-color: rgba(63,185,80,0.5); background: rgba(63,185,80,0.08); }
    .pill.bad { color: var(--bad); border-color: rgba(248,81,73,0.5); background: rgba(248,81,73,0.08); }
    .pill.warn { color: var(--warn); border-color: rgba(210,153,34,0.5); background: rgba(210,153,34,0.08); }
    .pill.accent { color: var(--accent); border-color: rgba(88,166,255,0.45); background: rgba(88,166,255,0.08); }

    /* Tab 1: Clean Workspace & Chat two-pane layout */
    #view-workbench { flex: 1; min-height: 0; display: grid; grid-template-columns: 330px 1fr; }
    @media (max-width: 900px) { #view-workbench { grid-template-columns: 1fr; } }
    aside.sidebar { border-right: 1px solid var(--border); background: var(--panel); display: flex; flex-direction: column; min-height: 0; }
    .sidebar-top { padding: 14px; border-bottom: 1px solid var(--border); display: grid; gap: 10px; }
    .create-drawer { background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; display: none; gap: 10px; }
    .create-drawer.open { display: grid; }
    label.field { display: grid; gap: 4px; font-size: 12px; color: var(--muted); }
    details.adv { font-size: 12px; color: var(--muted); }
    details.adv summary { cursor: pointer; user-select: none; margin-bottom: 6px; }
    .adv-grid { display: grid; gap: 8px; padding-top: 6px; }
    .alert { border-radius: 6px; padding: 8px 10px; font-size: 12px; display: none; }
    .alert.show { display: block; }
    .alert.err { background: rgba(248,81,73,0.12); border: 1px solid var(--bad); color: #ffb4ae; }
    .alert.info { background: rgba(88,166,255,0.12); border: 1px solid var(--accent); color: #c9e1ff; }
    .steps { display: none; gap: 4px; font-size: 12px; color: var(--muted); padding: 8px 10px; background: var(--bg); border-radius: 6px; border: 1px solid var(--border); }
    .steps.show { display: grid; }
    .step.active { color: var(--accent); font-weight: 500; }
    .step.done { color: var(--ok); }
    .step.fail { color: var(--bad); }

    .session-list { flex: 1; overflow: auto; padding: 10px; display: flex; flex-direction: column; gap: 8px; }
    .session-card { text-align: left; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; cursor: pointer; display: grid; gap: 6px; transition: border-color 0.12s; }
    .session-card:hover { border-color: #58a6ff88; }
    .session-card.selected { border-color: var(--accent); background: #131d2b; }
    .session-card .title { font-weight: 600; font-size: 13px; color: var(--fg); display: flex; justify-content: space-between; align-items: center; gap: 6px; }
    .session-card .meta { font-size: 11px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; }
    .session-card .repos { display: flex; flex-wrap: wrap; gap: 4px; }
    .sidebar-foot { padding: 8px 14px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; align-items: center; justify-content: space-between; }

    /* Main chat workspace */
    .workspace { display: flex; flex-direction: column; min-height: 0; background: var(--bg); }
    .empty-state { flex: 1; display: grid; place-items: center; padding: 32px; }
    .empty-card { max-width: 560px; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 24px 28px; display: grid; gap: 14px; }
    .empty-card h2 { margin: 0; font-size: 18px; }
    .empty-card ol { margin: 0; padding-left: 20px; display: grid; gap: 8px; color: var(--muted); }
    .empty-card ol strong { color: var(--fg); }

    .chat-shell { flex: 1; display: none; flex-direction: column; min-height: 0; }
    .chat-shell.active { display: flex; }
    .session-header { padding: 12px 18px; border-bottom: 1px solid var(--border); background: var(--panel); display: grid; gap: 10px; flex-shrink: 0; }
    .session-header-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .session-title-group { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .session-title-group h2 { margin: 0; font-size: 16px; }
    .worktree-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .wt-chip { display: inline-flex; flex-direction: column; gap: 2px; padding: 5px 10px; border-radius: 8px; border: 1px solid rgba(63,185,80,0.45); background: rgba(63,185,80,0.07); font-size: 12px; }
    .wt-chip .wt-name { font-weight: 600; color: var(--fg); }
    .wt-chip .wt-path { font-family: ui-monospace, Consolas, monospace; font-size: 11px; color: var(--muted); }
    .connect-repo-inline { display: inline-flex; align-items: center; gap: 6px; margin-left: auto; }

    .chat-transcript { flex: 1; overflow: auto; padding: 18px 22px; display: flex; flex-direction: column; gap: 12px; }
    .msg { padding: 10px 14px; border-radius: 10px; border: 1px solid var(--border); white-space: pre-wrap; word-break: break-word; max-width: 860px; line-height: 1.5; }
    .msg.user { background: #162844; border-color: #1f6feb; align-self: flex-end; }
    .msg.assistant { background: var(--panel); align-self: flex-start; }
    .msg.system { background: #131b26; border-style: dashed; color: var(--muted); align-self: flex-start; font-size: 13px; }
    .msg.tool { background: #111c15; border-color: rgba(63,185,80,0.4); font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #8ddb8c; padding: 6px 10px; align-self: flex-start; }
    .msg .who { font-size: 11px; color: var(--muted); margin-bottom: 4px; font-weight: 500; }

    .composer { padding: 12px 18px; border-top: 1px solid var(--border); background: var(--panel); display: flex; gap: 10px; align-items: flex-end; flex-shrink: 0; }
    .composer textarea { flex: 1; resize: none; min-height: 42px; max-height: 140px; }

    /* Tab 2: Fleet Observatory */
    #view-observatory { flex: 1; overflow: auto; padding: 16px 20px; display: none; gap: 16px; max-width: 1480px; width: 100%; margin: 0 auto; }
    #view-observatory.active { display: grid; align-content: start; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; }
    .stat { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
    .stat .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
    .stat .val { font-size: 22px; font-weight: 600; margin-top: 4px; }
    .obs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px; }
    section.card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; overflow: auto; }
    section.card h2 { margin: 0 0 10px; font-size: 14px; color: var(--accent); display: flex; justify-content: space-between; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 500; }
    pre.log { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 12px; max-height: 220px; overflow: auto; margin: 8px 0 0; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>Aperture Workbench</h1>
      <nav class="tabs" aria-label="Workbench views">
        <button type="button" class="tab active" id="tab-workbench">Workspaces &amp; Chat</button>
        <button type="button" class="tab" id="tab-observatory">Fleet Observatory</button>
      </nav>
    </div>
    <div class="toolbar">
      <span id="hdr-health" class="pill">Loading fleet...</span>
      <button type="button" id="btn-refresh" class="small">Refresh</button>
    </div>
  </header>

  <div id="view-workbench">
    <aside class="sidebar">
      <div class="sidebar-top">
        <button type="button" class="primary" id="btn-toggle-create">+ New Worktree Session</button>
        <form class="create-drawer" id="form-worktree-session">
          <label class="field">Repository to create a Git worktree for
            <select id="sel-source" required></select>
          </label>
          <label class="field">Session Title
            <input id="inp-wt-title" placeholder="e.g. Fix login in citadel-harness" />
          </label>
          <details class="adv">
            <summary>Advanced options (Host, branch, tool prefix)</summary>
            <div class="adv-grid">
              <label class="field">AHP Host
                <select id="sel-host" required></select>
              </label>
              <label class="field">Branch Name (optional)
                <input id="inp-wt-branch" placeholder="auto: aperture/<repo>-<id>" />
              </label>
              <label class="field">Tool Prefix (optional)
                <input id="inp-wt-prefix" placeholder="auto from repo" />
              </label>
            </div>
          </details>
          <div class="steps" id="create-steps">
            <div class="step" id="step-1">1. Start agent session on Host</div>
            <div class="step" id="step-2">2. Create Git worktree &amp; attach Venue tools</div>
            <div class="step" id="step-3">3. Connect live AHP chat</div>
          </div>
          <div class="alert err" id="create-error"></div>
          <div style="display:flex;gap:8px;justify-content:flex-end;">
            <button type="button" class="small" id="btn-cancel-create">Cancel</button>
            <button type="submit" class="primary small" id="btn-create-wt">Create &amp; Open Chat</button>
          </div>
        </form>
      </div>

      <div class="session-list" id="session-list"></div>

      <div class="sidebar-foot">
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
          <input type="checkbox" id="chk-show-all-sessions" />
          <span id="lbl-hidden-count">Show older/non-AHP sessions</span>
        </label>
      </div>
    </aside>

    <main class="workspace">
      <div class="empty-state" id="empty-state">
        <div class="empty-card">
          <h2>Start a Worktree Agent Session</h2>
          <p style="margin:0;color:var(--muted);">Select an active session on the left, or click <strong>+ New Worktree Session</strong> to spin up a fresh workspace:</p>
          <ol>
            <li><strong>Creates an isolated agent session</strong> on your containerized AHP Host (<span id="empty-host-name">ahp-host</span>).</li>
            <li><strong>Creates a real Git worktree on your workstation</strong> for the repo you choose and attaches its zero-inference file &amp; shell tools.</li>
            <li><strong>Opens live chat right here</strong> (plus a 1-click <code>aperture gateway attach</code> command for Copilot CLI). Ask the agent anytime to <em>"connect another repo"</em> and it will create &amp; attach a second worktree automatically.</li>
          </ol>
          <div>
            <button type="button" class="primary" id="btn-empty-create">+ New Worktree Session</button>
          </div>
        </div>
      </div>

      <div class="chat-shell" id="chat-shell">
        <div class="session-header">
          <div class="session-header-row">
            <div class="session-title-group">
              <h2 id="chat-title">Session</h2>
              <span id="chat-ws-status" class="pill">Disconnected</span>
              <span id="chat-host-pill" class="pill"></span>
            </div>
            <div style="display:flex;gap:8px;align-items:center;">
              <button type="button" class="small" id="btn-copy-cli">Copy Copilot CLI Command</button>
            </div>
          </div>
          <div class="worktree-bar">
            <div id="chat-worktrees" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;"></div>
            <form class="connect-repo-inline" id="form-quick-attach">
              <select id="sel-attach-source" aria-label="Repository source to provision and attach to active session"></select>
              <button type="submit" class="small" id="btn-quick-attach" disabled>+ Connect Repo Worktree</button>
            </form>
          </div>
          <div class="alert err" id="chat-error"></div>
        </div>

        <div class="chat-transcript" id="chat-transcript"></div>

        <form class="composer" id="form-chat-send">
          <textarea id="inp-chat-msg" rows="2" placeholder="Message the agent (Enter to send, Shift+Enter for newline) — e.g. Connect odsp-web-harness and inspect its README..." disabled></textarea>
          <button type="submit" class="primary" id="btn-chat-send" disabled>Send</button>
        </form>
      </div>
    </main>
  </div>

  <div id="view-observatory">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <div style="color:var(--muted);font-size:13px;">Infrastructure diagnostics for Aperture Gateway, AHP Hosts, Venues, and durable Git worktrees.</div>
      <button type="button" id="btn-validate" class="primary small">Validate All Connections</button>
    </div>
    <div class="stats" id="stats"></div>
    <div class="obs-grid">
      <section class="card">
        <h2>AHP Hosts</h2>
        <table id="tbl-hosts"><thead><tr><th>Host</th><th>Machine</th><th>Harness</th><th>Status</th></tr></thead><tbody></tbody></table>
      </section>
      <section class="card">
        <h2>Declared Repo Sources</h2>
        <table id="tbl-sources"><thead><tr><th>Source</th><th>Machine</th><th>Repo</th><th>Prefix</th></tr></thead><tbody></tbody></table>
      </section>
      <section class="card">
        <h2>Active Venues</h2>
        <table id="tbl-venues"><thead><tr><th>Venue</th><th>Machine</th><th>Prefix</th><th>State</th><th>Tools</th></tr></thead><tbody></tbody></table>
      </section>
      <section class="card">
        <h2>Repos &amp; Worktrees</h2>
        <table id="tbl-assets"><thead><tr><th>Kind</th><th>Machine</th><th>Repo</th><th>Branch / Path</th></tr></thead><tbody></tbody></table>
      </section>
      <section class="card">
        <h2>Machines &amp; Live Roles</h2>
        <table id="tbl-machines"><thead><tr><th>Machine</th><th>Status</th><th>Gen</th><th>Providers</th></tr></thead><tbody></tbody></table>
      </section>
      <section class="card">
        <h2>Connection Validation &amp; Event Log</h2>
        <div id="validation-out" style="display:grid;gap:6px;font-size:12px;">Click "Validate All Connections" to run multi-hop health probes.</div>
        <pre class="log" id="event-log"></pre>
      </section>
    </div>
  </div>

  <script type="module">
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const embeddedToken = ${JSON.stringify(safeEmbeddedToken)};
    const launchToken = hashParams.get('token') || embeddedToken || '';
    let directBearer = hashParams.get('bearer') || '';
    if (hashParams.get('token') || hashParams.get('bearer')) {
      history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    const defaultNamespace = ${JSON.stringify(safeNs)};
    const INTERACTIVE_LEASE_TTL_SEC = 14400; // 4 hours for interactive worktree sessions

    const logEl = document.getElementById('event-log');
    function log(line) {
      logEl.textContent = (new Date().toISOString().slice(11, 19) + ' ' + line + '\\n' + logEl.textContent).slice(0, 8000);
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
      if (text !== undefined && text !== null) node.textContent = text;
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
    function populateSelect(selectId, items, labelFn, valueFn) {
      const sel = document.getElementById(selectId);
      const prev = sel.value;
      sel.replaceChildren(...items.map(item => {
        const opt = document.createElement('option');
        opt.value = valueFn(item);
        opt.textContent = labelFn(item);
        return opt;
      }));
      if (prev && items.some(it => valueFn(it) === prev)) sel.value = prev;
    }
    function relativeTime(iso) {
      if (!iso) return '';
      const sec = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
      if (sec < 60) return 'just now';
      if (sec < 3600) return Math.floor(sec / 60) + 'm ago';
      if (sec < 86400) return Math.floor(sec / 3600) + 'h ago';
      return Math.floor(sec / 86400) + 'd ago';
    }
    function showAlert(id, msg) {
      const node = document.getElementById(id);
      if (!msg) { node.classList.remove('show'); node.textContent = ''; return; }
      node.textContent = msg;
      node.classList.add('show');
    }

    // --- Tab switching ---
    const tabWb = document.getElementById('tab-workbench');
    const tabObs = document.getElementById('tab-observatory');
    const viewWb = document.getElementById('view-workbench');
    const viewObs = document.getElementById('view-observatory');
    function selectTab(which) {
      const isWb = which === 'workbench';
      tabWb.classList.toggle('active', isWb);
      tabObs.classList.toggle('active', !isWb);
      viewWb.style.display = isWb ? 'grid' : 'none';
      viewObs.classList.toggle('active', !isWb);
    }
    tabWb.addEventListener('click', () => selectTab('workbench'));
    tabObs.addEventListener('click', () => selectTab('observatory'));

    // --- Create drawer toggle ---
    const createDrawer = document.getElementById('form-worktree-session');
    function openCreateDrawer(open) {
      createDrawer.classList.toggle('open', open);
      if (open) {
        showAlert('create-error', '');
        document.getElementById('create-steps').classList.remove('show');
      }
    }
    document.getElementById('btn-toggle-create').addEventListener('click', () => openCreateDrawer(!createDrawer.classList.contains('open')));
    document.getElementById('btn-empty-create').addEventListener('click', () => openCreateDrawer(true));
    document.getElementById('btn-cancel-create').addEventListener('click', () => openCreateDrawer(false));

    // --- State & Live AHP 1.0 WebSocket Chat ---
    let activeSnap = null;
    let chatWs = null;
    let chatSessionId = null;
    let chatHostId = null;
    let chatUri = null;
    let rpcSeq = 1;
    let clientSeq = 1;
    let activeWsCleanup = null;
    const partNodes = new Map();
    const seenTurnIds = new Set();

    const transcriptEl = document.getElementById('chat-transcript');
    const wsStatusEl = document.getElementById('chat-ws-status');
    const chatTitleEl = document.getElementById('chat-title');
    const chatHostPillEl = document.getElementById('chat-host-pill');
    const chatWorktreesEl = document.getElementById('chat-worktrees');
    const chatInputEl = document.getElementById('inp-chat-msg');
    const chatSendBtn = document.getElementById('btn-chat-send');
    const quickAttachBtn = document.getElementById('btn-quick-attach');
    const copyCliBtn = document.getElementById('btn-copy-cli');

    function setWsStatus(text, cls) {
      wsStatusEl.textContent = text;
      wsStatusEl.className = 'pill ' + (cls || '');
    }
    function appendChatMsg(role, who, text) {
      const box = el('div', '', 'msg ' + role);
      if (who) box.append(el('div', who, 'who'));
      const body = el('div', text || '');
      box.append(body);
      transcriptEl.append(box);
      transcriptEl.scrollTop = transcriptEl.scrollHeight;
      return body;
    }

    function renderSelectedWorktrees(snap) {
      if (!chatSessionId || !snap) return;
      const sess = snap.sessions.find(s => s.sessionId === chatSessionId);
      const venuesById = new Map((snap.venues || []).map(v => [v.venueId, v]));
      const activeAtts = (sess?.attachments || []).filter(a => a.status === 'attached' || a.status === 'pending');
      if (activeAtts.length === 0) {
        chatWorktreesEl.replaceChildren(el('span', 'No repo worktree attached yet — connect one on the right or ask the agent to connect a repo.', 'pill warn'));
        return;
      }
      const chips = activeAtts.map(a => {
        const v = venuesById.get(a.venueId);
        const repoLabel = v?.metadata?.repo || v?.sourceId || a.prefix;
        const branchLabel = v?.metadata?.branch ? (' · ' + v.metadata.branch) : '';
        const health = a.connectivity?.health || (a.status === 'attached' ? 'connected' : 'reconnecting');
        const healthCls = health === 'connected' ? 'ok' : (health === 'reconnecting' ? 'warn' : 'bad');
        const chip = el('div', '', 'wt-chip');
        const topRow = el('div', '', 'wt-name');
        topRow.style.display = 'flex';
        topRow.style.alignItems = 'center';
        topRow.style.gap = '6px';
        topRow.append(
          el('span', repoLabel + branchLabel + ' [' + a.prefix + '_*]'),
          el('span', health, 'pill ' + healthCls),
        );
        const detachBtn = el('button', 'Detach', 'small');
        detachBtn.type = 'button';
        detachBtn.style.padding = '1px 6px';
        detachBtn.style.fontSize = '11px';
        detachBtn.addEventListener('click', async () => {
          if (!window.confirm('Detach worktree ' + repoLabel + ' (' + a.prefix + ') from this session?')) return;
          detachBtn.disabled = true;
          try {
            await rpc('venues.detach', { attachmentId: a.attachmentId, reason: 'operator-detach' });
            appendChatMsg('tool', '', 'Detached ' + repoLabel + ' (' + a.prefix + ') from session.');
            await refresh();
          } catch (err) {
            showAlert('chat-error', 'Detach failed: ' + err.message);
            detachBtn.disabled = false;
          }
        });
        topRow.append(detachBtn);
        chip.append(topRow);
        if (v?.workspace) chip.append(el('div', v.workspace, 'wt-path'));
        return chip;
      });
      chatWorktreesEl.replaceChildren(...chips);
    }

    copyCliBtn.addEventListener('click', () => {
      if (!chatSessionId) return;
      const nsFlag = defaultNamespace ? ('--namespace ' + defaultNamespace + ' ') : '';
      const cmd = 'aperture gateway attach ' + nsFlag + '--session ' + chatSessionId + ' --launch-copilot';
      navigator.clipboard?.writeText(cmd).catch(() => {});
      const prev = copyCliBtn.textContent;
      copyCliBtn.textContent = 'Copied CLI Command!';
      setTimeout(() => { copyCliBtn.textContent = prev; }, 2000);
      log('Copied CLI attach command: ' + cmd);
    });

    async function connectChatSession(session) {
      if (!session || session.provider !== 'ahp') return;
      const sessionId = session.sessionId;
      const hostId = session.metadata?.hostId || session.machineId;
      const authoritativeSessionUri = session.metadata?.sessionUri || null;

      if (activeWsCleanup) { activeWsCleanup('Session switched'); activeWsCleanup = null; }
      partNodes.clear();
      seenTurnIds.clear();
      chatSessionId = sessionId;
      chatHostId = hostId;
      chatUri = null;
      showAlert('chat-error', '');
      document.getElementById('empty-state').style.display = 'none';
      document.getElementById('chat-shell').classList.add('active');
      chatTitleEl.textContent = session.title || ('Session ' + sessionId.slice(0, 8));
      chatHostPillEl.textContent = 'Host: ' + hostId;
      transcriptEl.replaceChildren();
      setWsStatus('Connecting...', '');
      chatInputEl.disabled = true;
      chatSendBtn.disabled = true;
      quickAttachBtn.disabled = false;
      renderSessionList();
      renderSelectedWorktrees(activeSnap);

      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = proto + '//' + window.location.host + '/api/v1/hosts/' + encodeURIComponent(hostId) + '/ahp';
      const protocols = launchToken
        ? ['aperture-token.' + launchToken]
        : (directBearer ? ['aperture-bearer.' + directBearer] : []);
      const ws = new WebSocket(wsUrl, protocols);
      const wsPending = new Map();
      const rejectAllWsPending = reason => {
        for (const [, entry] of wsPending) entry.reject(new Error(reason));
        wsPending.clear();
      };
      const sendWsRequest = (method, params) => new Promise((resolveReq, rejectReq) => {
        if (chatWs !== ws || ws.readyState !== WebSocket.OPEN) {
          rejectReq(new Error('AHP WebSocket is not active'));
          return;
        }
        const id = rpcSeq++;
        wsPending.set(id, { resolve: resolveReq, reject: rejectReq });
        ws.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
      });
      chatWs = ws;
      activeWsCleanup = reason => {
        rejectAllWsPending(reason);
        if (chatWs === ws) chatWs = null;
        try { ws.close(); } catch {}
      };

      ws.addEventListener('open', async () => {
        if (chatWs !== ws) return;
        try {
          setWsStatus('Initializing...', '');
          await sendWsRequest('initialize', {
            channel: 'ahp-root://',
            clientId: 'aperture-web-ui-' + Math.random().toString(16).slice(2, 8),
            protocolVersions: ['1.0.0'],
          });
          if (chatWs !== ws) return;
          const sessionUri = authoritativeSessionUri || ('ahp-session:/' + sessionId);
          const sessSub = await sendWsRequest('subscribe', { channel: sessionUri });
          if (chatWs !== ws) return;
          const defaultChat = sessSub?.snapshot?.state?.defaultChat || ('ahp-chat:/' + sessionId + '/default');
          chatUri = defaultChat;
          const chatSub = await sendWsRequest('subscribe', { channel: defaultChat });
          if (chatWs !== ws) return;
          const turns = chatSub?.snapshot?.state?.turns || [];
          if (turns.length === 0) {
            appendChatMsg('system', 'Session Ready', 'Your workspace is live. Ask the agent to inspect or edit files in the attached worktree(s), or ask it to connect another repository (for example: "Connect odsp-web-harness to this session") to dynamically create and attach a second worktree.');
          } else {
            for (const t of turns) {
              if (t.id) seenTurnIds.add(t.id);
              if (t.turnId) seenTurnIds.add(t.turnId);
              const promptText = t.message?.text || t.userMessage?.text || '';
              if (promptText) appendChatMsg('user', 'You', promptText);
              for (const p of (t.responseParts || [])) {
                if (p.kind === 'markdown' && p.content) appendChatMsg('assistant', 'Agent', p.content);
                else if (p.kind === 'toolCall') {
                  const tcName = p.toolName || p.name || 'tool';
                  const tcMsg = p.pastTenseMessage || p.invocationMessage || ('Ran ' + tcName);
                  appendChatMsg('tool', '', '✓ ' + tcMsg);
                }
              }
            }
          }
          setWsStatus('Connected · AHP 1.0', 'ok');
          chatInputEl.disabled = false;
          chatSendBtn.disabled = false;
          chatInputEl.focus();
          log('Connected AHP WebSocket to ' + sessionId + ' via host ' + hostId);
        } catch (err) {
          if (chatWs !== ws) return;
          setWsStatus('Connection failed', 'bad');
          showAlert('chat-error', 'Could not subscribe to this session on ' + hostId + ': ' + err.message + '. (If the Host container restarted, create a new worktree session.)');
          log('AHP chat init error: ' + err.message);
        }
      });

      ws.addEventListener('message', ev => {
        if (chatWs !== ws) return;
        let msg;
        try { msg = JSON.parse(String(ev.data)); } catch { return; }
        if (msg.id !== undefined && wsPending.has(msg.id)) {
          const entry = wsPending.get(msg.id);
          wsPending.delete(msg.id);
          if (msg.error) entry.reject(new Error(msg.error.message || 'AHP RPC error'));
          else entry.resolve(msg.result);
          return;
        }
        if (msg.method === 'action' && msg.params?.action) {
          const action = msg.params.action;
          if (action.type === 'chat/turnStarted') {
            const tid = action.turnId;
            if (!tid || !seenTurnIds.has(tid)) {
              if (tid) seenTurnIds.add(tid);
              const txt = action.message?.text || '';
              if (txt) appendChatMsg('user', 'You', txt);
            }
          } else if (action.type === 'chat/responsePart' && action.part?.kind === 'markdown') {
            const key = action.turnId + ':' + action.part.id;
            const body = appendChatMsg('assistant', 'Agent', action.part.content || '');
            partNodes.set(key, body);
          } else if (action.type === 'chat/delta') {
            const key = action.turnId + ':' + action.partId;
            let body = partNodes.get(key);
            if (!body) {
              body = appendChatMsg('assistant', 'Agent', '');
              partNodes.set(key, body);
            }
            body.textContent += action.content || '';
            transcriptEl.scrollTop = transcriptEl.scrollHeight;
          } else if (action.type === 'chat/toolCallStart' || action.type === 'chat/toolCallReady') {
            const tc = action.toolCall || action;
            const tname = tc.toolName || tc.name || action.toolName || 'tool';
            appendChatMsg('tool', '', 'Running ' + tname + '...');
          } else if (action.type === 'chat/toolCallComplete') {
            const ok = action.result?.success !== false;
            const summary = action.result?.pastTenseMessage || (ok ? 'Tool completed' : 'Tool failed');
            appendChatMsg('tool', '', (ok ? '✓ ' : '✗ ') + summary);
            refresh();
          } else if (action.type === 'session/activeClientSet') {
            log('Venue attached on ' + sessionId + ': ' + (action.activeClient?.displayName || action.activeClient?.clientId));
            refresh();
          }
        }
      });

      ws.addEventListener('close', () => {
        rejectAllWsPending('AHP WebSocket closed');
        if (chatWs === ws) {
          chatWs = null;
          setWsStatus('Disconnected', 'bad');
          chatInputEl.disabled = true;
          chatSendBtn.disabled = true;
        }
      });
    }

    function sendPrompt() {
      const text = chatInputEl.value.trim();
      if (!text || !chatWs || chatWs.readyState !== WebSocket.OPEN || !chatUri) return;
      chatInputEl.value = '';
      appendChatMsg('user', 'You', text);
      const turnId = 'turn-' + Date.now() + '-' + Math.random().toString(16).slice(2, 6);
      seenTurnIds.add(turnId);
      chatWs.send(JSON.stringify({
        jsonrpc: '2.0',
        method: 'dispatchAction',
        params: {
          channel: chatUri,
          clientSeq: clientSeq++,
          action: {
            type: 'chat/turnStarted',
            turnId,
            startedAt: new Date().toISOString(),
            message: { text, origin: { kind: 'user' } },
          },
        },
      }));
    }
    document.getElementById('form-chat-send').addEventListener('submit', e => { e.preventDefault(); sendPrompt(); });
    chatInputEl.addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendPrompt(); }
    });

    function setStepState(stepIdx, state, label) {
      const node = document.getElementById('step-' + stepIdx);
      node.className = 'step ' + (state || '');
      if (label) node.textContent = label;
    }

    document.getElementById('form-worktree-session').addEventListener('submit', async e => {
      e.preventDefault();
      const btn = document.getElementById('btn-create-wt');
      btn.disabled = true;
      showAlert('create-error', '');
      const stepsEl = document.getElementById('create-steps');
      stepsEl.classList.add('show');
      setStepState(1, 'active', '1. Starting session on Host...');
      setStepState(2, '', '2. Create Git worktree & attach Venue tools');
      setStepState(3, '', '3. Connect live AHP chat');

      try {
        const hostId = document.getElementById('sel-host').value;
        const sourceId = document.getElementById('sel-source').value;
        const branch = document.getElementById('inp-wt-branch').value.trim();
        const prefix = document.getElementById('inp-wt-prefix').value.trim();
        const title = document.getElementById('inp-wt-title').value.trim() || (sourceId + ' worktree');
        if (!hostId) throw new Error('No online AHP Host available.');
        if (!sourceId) throw new Error('No repository Venue source registered.');

        const inst = await rpc('sessions.instantiate', { hostId, title });
        const sid = inst.session.sessionId;
        setStepState(1, 'done', '✓ 1. Session created (' + sid.slice(0, 8) + ')');
        setStepState(2, 'active', '2. Creating Git worktree for ' + sourceId + '...');

        const prov = await rpc('venues.provision', {
          sourceId,
          sessionId: sid,
          ttlSec: INTERACTIVE_LEASE_TTL_SEC,
          ...(branch ? { branch } : {}),
          ...(prefix ? { prefix } : {}),
        });
        setStepState(2, 'done', '✓ 2. Worktree ready (' + (prov.venue?.prefix || sourceId) + '_*)');
        setStepState(3, 'active', '3. Connecting live AHP chat...');

        document.getElementById('inp-wt-title').value = '';
        document.getElementById('inp-wt-branch').value = '';
        document.getElementById('inp-wt-prefix').value = '';
        await refresh();
        const createdSess = activeSnap?.sessions?.find(s => s.sessionId === sid) || inst.session;
        await connectChatSession(createdSess);
        setStepState(3, 'done', '✓ 3. Live chat connected');
        openCreateDrawer(false);
      } catch (err) {
        showAlert('create-error', err.message);
        log('Create worktree session error: ' + err.message);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('form-quick-attach').addEventListener('submit', async e => {
      e.preventDefault();
      if (!chatSessionId) return;
      quickAttachBtn.disabled = true;
      showAlert('chat-error', '');
      try {
        const sourceId = document.getElementById('sel-attach-source').value;
        appendChatMsg('tool', '', 'Provisioning Git worktree & Venue for ' + sourceId + '...');
        const prov = await rpc('venues.provision', {
          sourceId,
          sessionId: chatSessionId,
          ttlSec: INTERACTIVE_LEASE_TTL_SEC,
        });
        appendChatMsg('tool', '', '✓ Attached ' + sourceId + ' (' + (prov.venue?.workspace || '') + ') with tools ' + (prov.venue?.prefix || '') + '_*');
        await refresh();
      } catch (err) {
        showAlert('chat-error', 'Could not connect repo: ' + err.message);
        log('Quick attach error: ' + err.message);
      } finally {
        quickAttachBtn.disabled = false;
      }
    });

    function renderSessionList() {
      const listEl = document.getElementById('session-list');
      if (!activeSnap) return;
      const showAll = document.getElementById('chk-show-all-sessions').checked;
      const venuesById = new Map((activeSnap.venues || []).map(v => [v.venueId, v]));
      const allSessions = [...(activeSnap.sessions || [])].sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0));
      const ahpActive = allSessions.filter(s => s.provider === 'ahp' && s.status !== 'closed');
      const hiddenCount = allSessions.length - ahpActive.length;
      document.getElementById('lbl-hidden-count').textContent = hiddenCount > 0
        ? ('Show older/non-AHP sessions (' + hiddenCount + ')')
        : 'Show older/non-AHP sessions';

      const visible = showAll ? allSessions : ahpActive;
      if (visible.length === 0) {
        listEl.replaceChildren(el('div', 'No active worktree sessions yet. Click "+ New Worktree Session" above to start one.', 'pill'));
        return;
      }
      listEl.replaceChildren(...visible.map(s => {
        const isAhp = s.provider === 'ahp';
        const card = el('button', '', 'session-card' + (s.sessionId === chatSessionId ? ' selected' : ''));
        card.type = 'button';
        card.disabled = !isAhp;
        const titleRow = el('div', '', 'title');
        titleRow.append(el('span', s.title || ('Session ' + s.sessionId.slice(0, 8))));
        titleRow.append(el('span', isAhp ? s.status : s.provider, 'pill ' + (isAhp && s.status === 'active' ? 'ok' : '')));
        card.append(titleRow);

        const activeAtts = (s.attachments || []).filter(a => a.status === 'attached' || a.status === 'pending');
        const reposRow = el('div', '', 'repos');
        if (activeAtts.length > 0) {
          for (const a of activeAtts) {
            const v = venuesById.get(a.venueId);
            const name = v?.sourceId || a.prefix;
            reposRow.append(el('span', name, 'pill ok'));
          }
        } else if (isAhp) {
          reposRow.append(el('span', 'No repo attached', 'pill warn'));
        }
        card.append(reposRow);

        const meta = el('div', '', 'meta');
        meta.append(
          el('span', s.metadata?.hostId || s.machineId),
          el('span', s.sessionId.slice(0, 8)),
          el('span', relativeTime(s.createdAt)),
        );
        card.append(meta);
        if (isAhp) card.addEventListener('click', () => connectChatSession(s));
        return card;
      }));
    }
    document.getElementById('chk-show-all-sessions').addEventListener('change', renderSessionList);

    async function refresh() {
      try {
        const snap = await rpc('observatory.snapshot', {});
        activeSnap = snap;
        const c = snap.summary?.counts || {};
        const onlineHosts = (snap.hosts || []).filter(h => h.status !== 'offline');
        const hdrHealth = document.getElementById('hdr-health');
        if (onlineHosts.length > 0 && (snap.venueSources || []).length > 0) {
          hdrHealth.textContent = onlineHosts.length + ' Host ready · ' + snap.venueSources.length + ' repos available';
          hdrHealth.className = 'pill ok';
        } else {
          hdrHealth.textContent = onlineHosts.length + ' Host(s) · ' + (snap.venueSources || []).length + ' repo source(s)';
          hdrHealth.className = 'pill warn';
        }
        if (onlineHosts[0]) {
          document.getElementById('empty-host-name').textContent = onlineHosts[0].hostId;
        }

        populateSelect('sel-host', onlineHosts.length ? onlineHosts : (snap.hosts || []), h => h.hostId + ' (' + h.machineId + ')', h => h.hostId);
        populateSelect('sel-source', snap.venueSources || [], s => (s.sourceId || s.repo) + ' (' + (s.repo || '') + ')', s => s.sourceId);
        populateSelect('sel-attach-source', snap.venueSources || [], s => s.sourceId || s.repo, s => s.sourceId);

        renderSessionList();
        renderSelectedWorktrees(snap);

        // Observatory diagnostics tab
        const stats = [
          ['Machines', (c.onlineMachines ?? 0) + '/' + (c.machines ?? 0)],
          ['Live Roles', (snap.roles || []).length],
          ['AHP Hosts', (snap.hosts || []).length],
          ['Repo Sources', (snap.venueSources || []).length],
          ['Venues', (snap.venues || []).length],
          ['Worktrees', (snap.worktrees || []).length],
          ['Sessions', (snap.sessions || []).length],
        ];
        document.getElementById('stats').replaceChildren(...stats.map(([l, v]) => {
          const box = el('div', '', 'stat');
          box.append(el('div', l, 'label'), el('div', String(v), 'val'));
          return box;
        }));
        fillTable('tbl-machines', (snap.machines || []).map(m => [
          m.machineId,
          el('span', m.status, 'pill ' + (m.status === 'online' ? 'ok' : 'bad')),
          m.generation,
          (m.providers || []).map(p => p.service + '/' + p.role).join(', '),
        ]));
        fillTable('tbl-hosts', (snap.hosts || []).map(h => [
          h.hostId, h.machineId, h.harnessMode,
          el('span', h.liveProvider ? 'live' : 'offline', 'pill ' + (h.liveProvider ? 'ok' : 'bad')),
        ]));
        fillTable('tbl-sources', (snap.venueSources || []).map(s => [
          s.sourceId, s.machineId, s.repo || '-', s.defaultPrefix || '-',
        ]));
        fillTable('tbl-venues', (snap.venues || []).map(v => [
          v.venueId, v.machineId, v.prefix, v.state, (v.tools || []).length,
        ]));
        fillTable('tbl-assets', [...(snap.repos || []), ...(snap.worktrees || [])].map(a => [
          a.kind, a.machineId, a.repo || '-', (a.branch ? a.branch + ' · ' : '') + a.path,
        ]));
        log('Refreshed observatory (rev ' + (snap.summary?.revision ?? 0) + ')');
      } catch (err) {
        log('Refresh error: ' + err.message);
      }
    }

    document.getElementById('btn-refresh').addEventListener('click', refresh);
    document.getElementById('btn-validate').addEventListener('click', async () => {
      try {
        const firstHost = activeSnap?.hosts?.[0]?.hostId;
        const res = await rpc('connections.validate', firstHost ? { hostId: firstHost, requireVault: true } : {});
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
  namespace = '',
} = {}) {
  const controlClient = createGatewayControlClient({ pipePath, connector });
  const html = renderObservatoryHtml({ title, namespace, embeddedLaunchToken: launchToken });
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

      // Serve the static UI shell at `/` or `/ui` (localhost-only, SOP + frame-ancestors protected so
      // users can bookmark/refresh http://127.0.0.1:<port> directly with zero bearer-token prompts).
      if (req.method === 'GET' && (reqUrl.pathname === '/' || reqUrl.pathname === '/ui' || reqUrl.pathname === '/ui/')) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws:;",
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
