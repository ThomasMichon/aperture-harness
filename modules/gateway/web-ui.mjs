import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer as createHttpServer } from 'node:http';
import { createGatewayControlClient } from './control-api.mjs';
import { openPipeStream } from './ssh-bridge.mjs';
import { hostProviderSelector } from './venue-projection.mjs';
import { installFleetUi, workbenchTab } from './workbench-fleet-ui.mjs';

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
export function renderObservatoryHtml({ title = 'Aperture Fleet Observatory', namespace = '', embeddedLaunchToken = '', authMode = 'direct' } = {}) {
  const safeTitle = String(title).replaceAll(/[<>&"]/gu, '');
  const safeNs = /^[A-Za-z0-9._-]{1,64}$/u.test(String(namespace || '')) ? String(namespace) : '';
  const safeEmbeddedToken = /^[A-Fa-f0-9]{32,128}$/u.test(String(embeddedLaunchToken || '')) ? String(embeddedLaunchToken) : '';
  const safeAuthMode = authMode === 'sso' ? 'sso' : 'direct';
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
    [hidden] { display: none !important; }
    html, body { height: 100%; margin: 0; font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--fg); overflow-x: hidden; }
    body { display: flex; flex-direction: column; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 10px 16px; flex-wrap: wrap; padding: 10px 18px; border-bottom: 1px solid var(--border); background: var(--panel); flex-shrink: 0; min-width: 0; }
    .brand { display: flex; align-items: center; gap: 10px 14px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
    .brand h1 { margin: 0; font-size: 15px; font-weight: 600; letter-spacing: 0.01em; }
    .tabs { display: flex; gap: 4px; background: var(--bg); padding: 3px; border-radius: 8px; border: 1px solid var(--border); flex-wrap: wrap; max-width: 100%; }
    .tab { background: transparent; border: none; color: var(--muted); padding: 5px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 500; }
    .tab.active { background: var(--panel2); color: var(--fg); }
    .toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
    button { background: #21262d; color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px; font-family: inherit; max-width: 100%; min-width: 0; }
    button.primary { background: #1f6feb; border-color: #388bfd; font-weight: 500; }
    button.small { padding: 4px 9px; font-size: 12px; }
    button:hover:not(:disabled) { filter: brightness(1.12); }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    input, select, textarea { background: var(--bg); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 7px 9px; font-size: 13px; font-family: inherit; max-width: 100%; min-width: 0; }
    .pill { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 999px; font-size: 11px; border: 1px solid var(--border); color: var(--muted); max-width: 100%; }
    #chat-guidance-pill[hidden], #btn-reload-guidance[hidden] { display: none; }
    .pill.ok { color: var(--ok); border-color: rgba(63,185,80,0.5); background: rgba(63,185,80,0.08); }
    .pill.bad { color: var(--bad); border-color: rgba(248,81,73,0.5); background: rgba(248,81,73,0.08); }
    .pill.warn { color: var(--warn); border-color: rgba(210,153,34,0.5); background: rgba(210,153,34,0.08); }
    .pill.accent { color: var(--accent); border-color: rgba(88,166,255,0.45); background: rgba(88,166,255,0.08); }
    .copy-pill { display: inline-flex; align-items: center; gap: 4px; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-family: ui-monospace, Consolas, monospace; border: 1px solid var(--border); background: var(--bg); color: var(--muted); cursor: pointer; line-height: 1.4; }
    .copy-pill:hover { border-color: var(--accent); color: var(--fg); }
    .copy-pill.copied { border-color: var(--ok); color: var(--ok); background: rgba(63,185,80,0.1); }
    .id-strip { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    button.danger { background: rgba(248,81,73,0.12); border-color: rgba(248,81,73,0.5); color: #ffb4ae; }
    button.warn-btn { background: rgba(210,153,34,0.14); border-color: rgba(210,153,34,0.55); color: #f2cc60; }
    .lifecycle-banner { padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border); font-size: 13px; display: none; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .lifecycle-banner.show { display: flex; }
    .lifecycle-banner.suspended { background: rgba(210,153,34,0.1); border-color: rgba(210,153,34,0.55); color: #f2cc60; }
    .lifecycle-banner.closed { background: rgba(139,148,158,0.1); border-color: var(--border); color: var(--muted); }

    /* Tab 1: Clean Workspace & Chat two-pane layout */
    #view-workbench { flex: 1; min-height: 0; min-width: 0; display: none; grid-template-columns: minmax(0, 330px) minmax(0, 1fr); }
    #view-workbench.active { display: grid; }
    aside.sidebar { border-right: 1px solid var(--border); background: var(--panel); display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow-x: hidden; }
    .sidebar-top { padding: 14px; border-bottom: 1px solid var(--border); display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; min-width: 0; overflow-y: auto; max-height: 75vh; flex-shrink: 0; }
    .create-drawer { background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; display: none; grid-template-columns: minmax(0, 1fr); gap: 10px; min-width: 0; max-width: 100%; overflow: hidden; }
    .create-drawer.open { display: grid; }
    .create-drawer-actions { display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; min-width: 0; }
    label.field { display: grid; grid-template-columns: minmax(0, 1fr); gap: 4px; font-size: 12px; color: var(--muted); min-width: 0; }
    label.field > input, label.field > select, label.field > textarea { width: 100%; min-width: 0; max-width: 100%; text-overflow: ellipsis; }
    details.adv { font-size: 12px; color: var(--muted); min-width: 0; }
    details.adv summary { cursor: pointer; user-select: none; margin-bottom: 6px; }
    .adv-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; padding-top: 6px; min-width: 0; }
    .alert { border-radius: 6px; padding: 8px 10px; font-size: 12px; display: none; overflow-wrap: anywhere; }
    .alert.show { display: block; }
    .alert.err { background: rgba(248,81,73,0.12); border: 1px solid var(--bad); color: #ffb4ae; }
    .alert.info { background: rgba(88,166,255,0.12); border: 1px solid var(--accent); color: #c9e1ff; }
    .steps { display: none; gap: 4px; font-size: 12px; color: var(--muted); padding: 8px 10px; background: var(--bg); border-radius: 6px; border: 1px solid var(--border); min-width: 0; }
    .steps.show { display: grid; }
    .step.active { color: var(--accent); font-weight: 500; }
    .step.done { color: var(--ok); }
    .step.fail { color: var(--bad); }

    .session-list { flex: 1; overflow-y: auto; overflow-x: hidden; padding: 10px; display: flex; flex-direction: column; gap: 8px; min-width: 0; }
    .session-card { text-align: left; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; cursor: pointer; display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; transition: border-color 0.12s; min-width: 0; max-width: 100%; }
    .session-card:hover { border-color: #58a6ff88; }
    .session-card.selected { border-color: var(--accent); background: #131d2b; }
    .session-card .title { font-weight: 600; font-size: 13px; color: var(--fg); display: flex; justify-content: space-between; align-items: center; gap: 6px; min-width: 0; }
    .session-card .title > .pill { flex: 0 0 auto; white-space: nowrap; }
    .session-card .meta { font-size: 11px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; }
    .session-card .repos { display: flex; flex-wrap: wrap; gap: 4px; }
    .sidebar-foot { padding: 8px 14px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; align-items: center; justify-content: space-between; min-width: 0; }

    /* Main chat workspace */
    .workspace { display: flex; flex-direction: column; min-height: 0; min-width: 0; background: var(--bg); }
    @media (max-width: 900px) {
      #view-workbench.active { display: flex; flex-direction: column; overflow-y: auto; }
      aside.sidebar { flex: 0 0 auto; border-right: none; border-bottom: 1px solid var(--border); overflow: visible; }
      .sidebar-top { max-height: none; overflow: visible; }
      .session-list { flex: 0 0 auto; overflow: visible; }
      .workspace { flex: 1 0 auto; min-height: 360px; }
    }
    .empty-state { flex: 1; display: grid; place-items: center; padding: 24px; min-width: 0; }
    .empty-card { width: 100%; max-width: 560px; min-width: 0; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 24px 28px; display: grid; gap: 14px; }
    .empty-card h2 { margin: 0; font-size: 18px; }
    .empty-card ol { margin: 0; padding-left: 20px; display: grid; gap: 8px; color: var(--muted); }
    .empty-card ol strong { color: var(--fg); }

    .chat-shell { flex: 1; display: none; flex-direction: column; min-height: 0; min-width: 0; }
    .chat-shell.active { display: flex; }
    .pr-drawer { flex: 0 0 auto; min-width: 0; }
    .pr-conversations-list { display: grid; gap: 8px; margin-top: 8px; max-height: min(14rem, 24vh); overflow: auto; overscroll-behavior: contain; overflow-wrap: anywhere; }
    .session-header { padding: 12px 18px; border-bottom: 1px solid var(--border); background: var(--panel); display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; flex-shrink: 0; min-width: 0; }
    .session-header-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; min-width: 0; }
    .session-title-group { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; min-width: 0; }
    .session-title-group h2 { margin: 0; font-size: 16px; overflow-wrap: anywhere; }
    .worktree-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
    .wt-chip { display: inline-flex; flex-direction: column; gap: 2px; padding: 5px 10px; border-radius: 8px; border: 1px solid rgba(63,185,80,0.45); background: rgba(63,185,80,0.07); font-size: 12px; max-width: 100%; min-width: 0; }
    .wt-chip .wt-name { font-weight: 600; color: var(--fg); overflow-wrap: anywhere; }
    .wt-chip .wt-path { font-family: ui-monospace, Consolas, monospace; font-size: 11px; color: var(--muted); word-break: break-all; }
    .connect-repo-inline { display: flex; align-items: center; gap: 6px; margin-left: auto; flex-wrap: wrap; min-width: 0; max-width: 100%; }
    .connect-repo-inline select { min-width: 0; max-width: 100%; flex: 1 1 180px; text-overflow: ellipsis; }

    .chat-transcript { flex: 1; overflow: auto; padding: 18px 22px; display: flex; flex-direction: column; gap: 12px; }
    .msg { padding: 10px 14px; border-radius: 10px; border: 1px solid var(--border); white-space: pre-wrap; word-break: break-word; max-width: 860px; line-height: 1.5; }
    .msg.user { background: #162844; border-color: #1f6feb; align-self: flex-end; }
    .msg.assistant { background: var(--panel); align-self: flex-start; }
    .msg.system { background: #131b26; border-style: dashed; color: var(--muted); align-self: flex-start; font-size: 13px; }
    .msg.tool { background: #111c15; border-color: rgba(63,185,80,0.4); font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #8ddb8c; padding: 6px 10px; align-self: flex-start; }
    .msg .who { font-size: 11px; color: var(--muted); margin-bottom: 4px; font-weight: 500; }

    .composer { padding: 12px 18px; border-top: 1px solid var(--border); background: var(--panel); display: flex; gap: 10px; align-items: flex-end; flex-shrink: 0; }
    .composer textarea { flex: 1; resize: none; min-height: 42px; max-height: 140px; }

    /* Tab 2: Interactive Fleet Topology (Designs A, B, C) */
    #view-topology { flex: 1; min-height: 0; display: none; flex-direction: column; overflow: hidden; }
    #view-topology.active { display: flex; }
    #view-forum { flex: 1; min-height: 0; display: none; overflow: auto; padding: 14px 16px; }
    #view-forum.active { display: block; }
    #view-forum > :not([hidden]) { margin: 0 auto 12px; max-width: 76rem; }
    .fleet-stack, .fleet-card { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; align-content: start; min-width: 0; }
    .fleet-card { border: 1px solid var(--border); border-radius: 8px; background: var(--panel); padding: 10px 12px; overflow-wrap: anywhere; }
    .fleet-card .fleet-card { background: var(--bg); }
    .fleet-card summary, #session-steward summary { cursor: pointer; }
    .fleet-card details[open] > summary { margin-bottom: 6px; }
    .fleet-card .field { margin-bottom: 4px; }
    .fleet-card [hidden] { display: none; }
    .fleet-body { white-space: pre-wrap; overflow-wrap: anywhere; }
    .fleet-list { margin: 0; padding-inline-start: 24px; }
    .fleet-status { color: var(--warn); overflow-wrap: anywhere; }
    .fleet-status:empty { display: none; }
    #forum-preview:empty, #forum-task-focus:empty, #forum-results:empty { display: none; }
    #forum-composer textarea { resize: vertical; }
    #forum-tuning-content { margin: 8px 0; }
    #session-steward { flex: 0 0 auto; padding: 8px 18px; border-bottom: 1px solid var(--border); background: var(--panel2); min-width: 0; }
    #session-steward-content { margin-top: 6px; max-height: 25vh; overflow: auto; overscroll-behavior: contain; }
    #chat-worktrees { min-width: 0; max-width: 100%; max-height: 20vh; overflow: auto; }
    .session-card, .machine-box, .container-box, .entity-pill, .pill { overflow-wrap: anywhere; }
    .inbox-bar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .inbox-list { min-height: 0; display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; align-content: start; }
    .inbox-item-title, .inbox-card-prompt { min-width: 0; overflow-wrap: anywhere; }
    .topo-bar { padding: 10px 18px; border-bottom: 1px solid var(--border); background: var(--panel); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; flex-shrink: 0; min-width: 0; }
    .topo-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; min-width: 0; max-width: 100%; }
    #topo-focus-session { max-width: 100%; min-width: 0; width: min(320px, 100%); text-overflow: ellipsis; }
    .seg { display: inline-flex; flex-wrap: wrap; max-width: 100%; background: var(--bg); padding: 3px; border-radius: 8px; border: 1px solid var(--border); gap: 2px; }
    .seg button { background: transparent; border: none; color: var(--muted); padding: 4px 10px; border-radius: 6px; font-size: 12px; cursor: pointer; }
    .seg button.active { background: var(--panel2); color: var(--fg); font-weight: 500; }
    .topo-legend { display: flex; align-items: center; gap: 12px; font-size: 11px; color: var(--muted); flex-wrap: wrap; }
    .leg-item { display: inline-flex; align-items: center; gap: 5px; }
    .leg-line { width: 22px; height: 0; border-top: 2px solid var(--ok); }
    .leg-line.dashed { border-top-style: dashed; border-top-color: var(--warn); }
    .leg-line.dotted { border-top-style: dotted; border-top-color: #f778ba; }
    .topo-stage { flex: 1; overflow: auto; position: relative; padding: 18px 22px; min-width: 0; }
    .topo-svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; z-index: 2; overflow: visible; }
    .topo-edge { fill: none; stroke-width: 2.2; opacity: 0.78; transition: opacity 0.14s, stroke-width 0.14s; }
    .topo-edge.dim { opacity: 0.1; }
    .topo-edge.lit { opacity: 1; stroke-width: 3.2; }
    .topo-node { position: relative; z-index: 3; transition: opacity 0.14s, border-color 0.14s, transform 0.12s; }
    .topo-node.dim { opacity: 0.25; }
    .topo-node.lit { border-color: var(--accent) !important; box-shadow: 0 0 0 1px var(--accent); }

    /* Design B: Split Machine Tree + Center Tendril Rail */
    .topo-split { position: relative; z-index: 3; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; align-items: start; }
    @media (max-width: 960px) { .topo-split { grid-template-columns: minmax(0, 1fr); gap: 16px; } }
    .topo-col { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; min-width: 0; }
    .topo-col-title { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 0 4px; font-weight: 600; }
    .machine-box { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; min-width: 0; }
    .machine-box.external { border-style: dashed; background: #121721; }
    .machine-hdr { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; font-size: 12px; font-weight: 600; color: var(--fg); }
    .container-box { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; min-width: 0; }
    .container-hdr { font-size: 11px; color: var(--muted); display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; }
    .entity-pill { background: var(--panel2); border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 7px; padding: 7px 10px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 3px; cursor: pointer; font-size: 12px; min-width: 0; }
    .entity-pill:hover { border-color: #58a6ffaa; }
    .entity-pill .ep-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; font-weight: 600; }
    .entity-pill .ep-top, .entity-pill .ep-top > :first-child { overflow-wrap: anywhere; word-break: break-word; min-width: 0; }
    .entity-pill .ep-sub { font-size: 11px; color: var(--muted); font-family: ui-monospace, Consolas, monospace; word-break: break-all; }
    .steering-response { display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; max-width: 36rem; margin-top: 6px; }
    .steering-response select, .steering-response textarea { width: 100%; min-width: 0; }
    .steering-response button { justify-self: start; }
    .inbox-exception-detail { white-space: pre-wrap; overflow-wrap: anywhere; }

    /* Design A: Spatial Machine Swimlanes */
    .topo-lanes { position: relative; z-index: 3; display: flex; gap: 28px; align-items: flex-start; min-height: 460px; flex-wrap: nowrap; }
    .lane-card { min-width: 300px; max-width: 360px; flex: 1 0 300px; }

    /* Design C: Session Focus Orbit */
    .topo-orbit-wrap { position: relative; z-index: 3; display: grid; grid-template-columns: minmax(0, 1fr); gap: 18px; max-width: 1160px; margin: 0 auto; }
    .orbit-custody { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 32px; align-items: start; }
    .orbit-grid { display: grid; grid-template-columns: minmax(220px, 0.9fr) minmax(240px, 1fr) minmax(300px, 1.3fr); gap: 36px; align-items: center; min-height: 260px; }
    @media (max-width: 900px) { .orbit-grid, .orbit-custody { grid-template-columns: minmax(0, 1fr); gap: 16px; } }
    .orbit-hub { background: #132036; border: 2px solid var(--accent); border-radius: 12px; padding: 16px; display: grid; gap: 8px; min-width: 0; }
    .orbit-obligations { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: grid; gap: 10px; min-width: 0; }

    /* Tab 3: Fleet Observatory */
    #view-observatory { flex: 1; overflow-y: auto; overflow-x: hidden; padding: 16px 20px; display: none; grid-template-columns: minmax(0, 1fr); gap: 16px; max-width: 1480px; width: 100%; margin: 0 auto; min-width: 0; }
    #view-observatory.active { display: grid; align-content: start; }
    .obs-header { display: flex; justify-content: space-between; align-items: center; gap: 10px 14px; flex-wrap: wrap; min-width: 0; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(130px, 100%), 1fr)); gap: 10px; min-width: 0; }
    .stat { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px; min-width: 0; }
    .stat .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
    .stat .val { font-size: 22px; font-weight: 600; margin-top: 4px; }
    .obs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(420px, 100%), 1fr)); gap: 16px; min-width: 0; }
    section.card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; overflow-x: auto; min-width: 0; max-width: 100%; }
    section.card h2 { margin: 0 0 10px; font-size: 14px; color: var(--accent); display: flex; justify-content: space-between; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 500; }
    pre.log { background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 12px; max-height: 220px; overflow: auto; margin: 8px 0 0; }
    .recovery-banner { display: none; padding: 10px 18px; background: rgba(210,153,34,0.14); border-bottom: 1px solid rgba(210,153,34,0.5); color: var(--fg); align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; flex-shrink: 0; font-size: 13px; }
    .recovery-banner.show { display: flex; }
    .recovery-meta { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .recovery-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>Aperture Workbench</h1>
      <nav class="tabs" aria-label="Workbench views">
        <button type="button" class="tab active" id="tab-forum">Forum &amp; Tasks</button>
        <button type="button" class="tab" id="tab-workbench">Workspaces &amp; Chat</button>
        <button type="button" class="tab" id="tab-topology">Topology</button>
        <button type="button" class="tab" id="tab-observatory">Fleet Observatory</button>
      </nav>
    </div>
    <div class="toolbar">
      <span id="hdr-health" class="pill">Loading fleet...</span>
      <button type="button" id="btn-refresh" class="small">Refresh</button>
    </div>
  </header>
  <section id="recovery-banner" class="recovery-banner" aria-live="polite">
    <div class="recovery-meta">
      <span class="pill warn" id="recovery-badge">Safe-Start Recovery</span>
      <strong id="recovery-title"></strong>
      <span id="recovery-detail"></span>
    </div>
    <div class="recovery-actions">
      <button type="button" id="btn-resume-recovery" class="primary small">Resume Autonomy</button>
    </div>
  </section>

  <div id="view-workbench">
    <aside class="sidebar">
      <div class="sidebar-top">
        <button type="button" class="primary" id="btn-toggle-create">+ New Worktree Session</button>
        <form class="create-drawer" id="form-worktree-session" novalidate>
          <label class="field">Repository to create a Git worktree for
            <select id="sel-source"></select>
          </label>
          <label class="field">Session Title
            <input id="inp-wt-title" placeholder="e.g. Fix login in my-service" />
          </label>
          <details class="adv">
            <summary>Advanced options (Host, branch, tool prefix)</summary>
            <div class="adv-grid">
              <label class="field">AHP Host
                <select id="sel-host"></select>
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
          <div class="create-drawer-actions">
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
              <span id="chat-lifecycle-pill" class="pill">active</span>
              <span id="chat-ws-status" class="pill">Disconnected</span>
              <span id="chat-host-pill" class="pill"></span>
              <span id="chat-guidance-pill" class="pill warn" hidden>Stale guidance</span>
            </div>
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
              <button type="button" class="small" id="btn-copy-debug" title="Copy session, host, venue, and claim IDs as JSON for bug reports">Copy Debug JSON</button>
              <button type="button" class="small" id="btn-copy-cli">Copy CLI</button>
              <button type="button" class="small warn-btn" id="btn-reload-guidance" hidden>Reload guidance</button>
              <button type="button" class="small primary" id="btn-resume-session" style="display:none;">Resume Session</button>
              <button type="button" class="small warn-btn" id="btn-stop-session" style="display:none;" title="Suspend session (detaches live Venues, preserves transcripts & claims, 100% resumable)">Stop (Suspend)</button>
              <button type="button" class="small danger" id="btn-close-session" style="display:none;" title="Finalize and archive session (gated on settled claims)">Close Session</button>
            </div>
          </div>
          <div class="id-strip" id="chat-id-strip"></div>
          <div class="lifecycle-banner" id="chat-lifecycle-banner"></div>
          <div class="worktree-bar">
            <div id="chat-worktrees" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;"></div>
            <form class="connect-repo-inline" id="form-quick-attach">
              <select id="sel-attach-source" aria-label="Repository source to provision and attach to active session"></select>
              <button type="submit" class="small" id="btn-quick-attach" disabled>+ Connect Repo Worktree</button>
            </form>
          </div>
          <div class="alert err" id="chat-error"></div>
        </div>

        <details id="session-steward">
          <summary>Queue, Obligations &amp; Agent Context</summary>
          <div id="session-steward-status" class="fleet-status" role="status"></div>
          <div id="session-steward-content" class="fleet-stack"></div>
        </details>

        <details class="pr-drawer" id="pr-conversations-drawer" style="border-bottom:1px solid var(--border);background:var(--panel2);padding:8px 18px;font-size:12px;">
          <summary style="cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:8px;font-weight:500;">
            <span>Pull Requests as Conversations (GitHub · ADO · Gitea)</span>
            <span id="pr-drawer-summary" class="pill">0 open</span>
          </summary>
          <div id="pr-conversations-list" class="pr-conversations-list" tabindex="0" aria-label="Open pull requests"></div>
        </details>

        <div class="chat-transcript" id="chat-transcript"></div>

        <form class="composer" id="form-chat-send">
          <textarea id="inp-chat-msg" rows="2" placeholder="Message the agent (Enter to send, Shift+Enter for newline) — e.g. Connect my-repo and inspect its README..." disabled></textarea>
          <button type="submit" class="primary" id="btn-chat-send" disabled>Send</button>
        </form>
      </div>
    </main>
  </div>

  <div id="view-forum" class="active">
    <form id="forum-composer" class="fleet-card">
      <label class="field">Message
        <textarea name="message" rows="3" maxlength="16000" required placeholder="Ask a question, start a task, or continue existing work"></textarea>
      </label>
      <div class="toolbar">
        <label class="field">Task mode (optional)
          <select name="mode">
            <option value="">Let the router decide</option>
            <option>Discuss</option><option>Plan</option><option>Autopilot</option>
          </select>
        </label>
        <button type="submit" class="primary" id="forum-submit">Submit Message</button>
      </div>
      <div id="forum-status" class="fleet-status" role="status"></div>
    </form>
    <div id="forum-preview" aria-live="polite"></div>
    <details id="forum-tuning" class="fleet-card">
      <summary>Routing Tuning &amp; Accuracy</summary>
      <div id="forum-tuning-status" class="fleet-status" role="status"></div>
      <div id="forum-tuning-content" class="fleet-stack"></div>
      <div class="toolbar">
        <button type="button" class="small" data-fleet-action="export">Download JSON</button>
        <button type="button" class="small" data-fleet-action="copy">Copy JSONL</button>
      </div>
    </details>
    <div class="inbox-bar">
      <div class="seg" role="group" aria-label="Forum Lenses">
        <button type="button" id="lens-all" class="active" data-lens="all">All Tasks &amp; Posts</button>
        <button type="button" id="lens-pending" data-lens="pending">Pending Route Approvals</button>
        <button type="button" id="lens-global-agenda" data-lens="agenda">Master Agenda</button>
        <button type="button" id="lens-automated-routines" data-lens="automated">Automated &amp; Routines</button>
        <button type="button" id="lens-operator-inbox" data-lens="steering">Steering Cards</button>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <span id="inbox-snapshot-rev" class="pill">rev 1</span>
        <button type="button" id="btn-inbox-reload" class="small">Reload Snapshot</button>
      </div>
    </div>
    <div id="forum-task-focus"></div>
    <div id="inbox-triage-banner" class="card" role="status" style="display:none;padding:10px 12px;"></div>
    <div id="inbox-list" class="inbox-list"></div>
    <div style="display:flex;justify-content:flex-end;">
      <button type="button" id="btn-inbox-more" class="small" style="display:none;">Load Next Page</button>
    </div>
    <div id="forum-results" class="fleet-stack"></div>
    <button type="button" id="forum-more" class="small" hidden>Load More Tasks &amp; Posts</button>
  </div>

  <div id="view-topology">
    <div class="topo-bar">
      <div class="topo-controls">
        <div class="seg" role="group" aria-label="Topology layout">
          <button type="button" id="topo-mode-b" class="active">B · Split Tree + Rails</button>
          <button type="button" id="topo-mode-a">A · Machine Swimlanes</button>
          <button type="button" id="topo-mode-c">C · Session Focus Orbit</button>
        </div>
        <div class="seg" role="group" aria-label="Color coding">
          <button type="button" id="topo-color-repo" class="active">Color by Repo</button>
          <button type="button" id="topo-color-session">Color by Session</button>
        </div>
        <select id="topo-focus-session" aria-label="Focused session for Orbit view" style="display:none;padding:4px 8px;font-size:12px;"></select>
        <input id="topo-search" type="search" aria-label="Filter placement trees" placeholder="Find machine, task, PR, dirty…" />
      </div>
      <div class="topo-legend">
        <span class="leg-item"><span class="leg-line"></span>Live Venue</span>
        <span class="leg-item"><span class="leg-line dashed"></span>Reconnecting / Degraded</span>
        <span class="leg-item"><span class="leg-line dotted"></span>Owned (Detached / Unsettled)</span>
      </div>
    </div>
    <div class="topo-stage" id="topo-stage">
      <svg class="topo-svg" id="topo-svg" aria-hidden="true"></svg>
      <div id="topo-canvas"></div>
    </div>
  </div>

  <div id="view-observatory">
    <div class="obs-header">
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
    const uiAuthMode = ${JSON.stringify(safeAuthMode)};
    const launchToken = uiAuthMode === 'sso' ? '' : (hashParams.get('token') || embeddedToken || '');
    let directBearer = uiAuthMode === 'sso' ? '' : (hashParams.get('bearer') || '');
    if (hashParams.get('token') || hashParams.get('bearer')) {
      history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    const defaultNamespace = ${JSON.stringify(safeNs)};
    const INTERACTIVE_LEASE_TTL_SEC = 14400; // 4 hours for interactive worktree sessions

    const logEl = document.getElementById('event-log');
    function log(line) {
      logEl.textContent = (new Date().toISOString().slice(11, 19) + ' ' + line + '\\n' + logEl.textContent).slice(0, 8000);
    }

    async function rpc(op, params = {}, signal) {
      const headers = { 'Content-Type': 'application/json', 'X-Aperture-CSRF': '1' };
      if (launchToken) headers['X-Aperture-Launch-Token'] = launchToken;
      else if (directBearer) headers['Authorization'] = 'Bearer ' + directBearer;
      const res = await fetch('/api/v1/rpc', { method: 'POST', credentials: 'same-origin', headers, body: JSON.stringify({ op, params }), signal });
      if (res.status === 401 && !launchToken && !directBearer) {
        if (uiAuthMode === 'sso') {
          throw new Error('Browser SSO authentication failed or expired (HTTP 401); reload the page to sign in again.');
        }
        const entered = window.prompt('Enter Gateway Bearer token (kept in memory only):') || '';
        if (entered.trim()) {
          directBearer = entered.trim();
          return rpc(op, params, signal);
        }
      }
      const data = await res.json();
      if (!res.ok || data?.ok !== true) throw Object.assign(new Error(data?.message || ('HTTP ' + res.status)), {
        status: res.status, code: data?.ok === false ? data.code : undefined,
      });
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
    function venueKindLabel(venue) {
      switch (venue?.kind) {
        case 'machine-harness': return 'Machine Venue · read-only';
        case 'knowledge-ro': return 'Knowledge mirror · read-only';
        case 'dynamic':
        case 'worktree': return 'Worktree Venue';
        case 'container': return 'Container Venue';
        case 'codespace': return 'Cloud Venue';
        case 'static': return 'Static Venue';
        default: return venue?.kind || 'Venue';
      }
    }
    function showAlert(id, msg) {
      const node = document.getElementById(id);
      if (!msg) { node.classList.remove('show'); node.textContent = ''; return; }
      node.textContent = msg;
      node.classList.add('show');
    }

    // --- Stateless non-secret UI state & F5 draft cache (NEVER stores auth tokens; disabled in SSO mode so shared browser profiles do not leak drafts across operators) ---
    const UI_PREFIX = 'aperture.ui.';
    function uiGet(key, fallback = '') {
      if (uiAuthMode === 'sso' && (key === 'createDraft' || key.startsWith('draft.'))) return fallback;
      try { const v = window.localStorage.getItem(UI_PREFIX + key); return v === null ? fallback : v; }
      catch { return fallback; }
    }
    function uiSet(key, val) {
      if (uiAuthMode === 'sso' && (key === 'createDraft' || key.startsWith('draft.'))) return;
      try {
        if (val === null || val === undefined || val === '') window.localStorage.removeItem(UI_PREFIX + key);
        else window.localStorage.setItem(UI_PREFIX + key, String(val));
      } catch {}
    }

    function copyText(text, btn, copiedLabel = 'Copied!') {
      const str = String(text ?? '');
      if (!str) return;
      const done = () => {
        if (!btn) return;
        const orig = btn.dataset.origLabel || btn.textContent;
        btn.dataset.origLabel = orig;
        btn.textContent = copiedLabel;
        btn.classList.add('copied');
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove('copied');
        }, 1600);
      };
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard.writeText(str).then(done).catch(() => {
          try {
            const ta = document.createElement('textarea');
            ta.value = str;
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
            done();
          } catch {}
        });
      } else {
        try {
          const ta = document.createElement('textarea');
          ta.value = str;
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          ta.remove();
          done();
        } catch {}
      }
    }

    function makeCopyPill(label, value, tooltip) {
      const btn = el('button', label, 'copy-pill');
      btn.type = 'button';
      btn.title = tooltip || ('Copy ' + value);
      btn.addEventListener('click', e => {
        e.stopPropagation();
        copyText(value, btn);
        log('Copied ' + value);
      });
      return btn;
    }

    // --- Tab switching ---
    const tabWb = document.getElementById('tab-workbench');
    const tabForum = document.getElementById('tab-forum');
    const tabTopo = document.getElementById('tab-topology');
    const tabObs = document.getElementById('tab-observatory');
    const viewWb = document.getElementById('view-workbench');
    const viewForum = document.getElementById('view-forum');
    const viewTopo = document.getElementById('view-topology');
    const viewObs = document.getElementById('view-observatory');
    const normalizeTab = ${workbenchTab.toString()};
    const urlTab = hashParams.get('tab') || new URLSearchParams(window.location.search).get('tab');
    let activeTab = normalizeTab(urlTab || uiGet('activeTab', 'forum'));
    const savedLens = uiGet('activeLens', 'all');
    let activeLens = ({ 'operator-inbox': 'all', 'automated-routines': 'automated', 'global-agenda': 'agenda' })[savedLens] ?? savedLens;
    if (!['all', 'pending', 'agenda', 'automated', 'steering'].includes(activeLens)) activeLens = 'all';
    let inboxCursor = null;
    let inboxRequest = 0;
    let inboxLoading = false;
    let reloadSteeringSnapshot = false;
    let steeringSubmitting = false;
    const renderedInboxItems = new Map();
    const inboxLenses = ['all', 'automated', 'steering'];

    function renderInboxItem(item) {
      const row = el('div', '', 'entity-pill');
      row.style.borderLeftColor = item.escalated ? '#f85149' : (item.kind === 'steering-card' ? '#d29922' : '#58a6ff');
      const top = el('div', '', 'ep-top');
      top.append(el('span', item.title, 'inbox-item-title'), el('span', item.statusChip, 'pill ' + (item.escalated ? 'bad' : 'ok')));
      row.append(top, el('div', item.kind + ' · priority ' + item.priority, 'ep-sub'));
      const doc = item.doc || {};
      const owner = doc.sessionId ?? fleetUi.assignedTo(item.threadId);
      if (owner) row.append(fleetUi.linkSession(owner));
      if (item.threadId) row.append(fleetUi.linkTask(item.threadId));
      row.append(fleetUi.requirements(doc.requirements, doc.routineId ? 'routine' : doc.sourceKind, doc.routineId ?? doc.scheduleId));
      if (item.kind === 'routine-exception') {
        if (typeof doc.detail === 'string' && doc.detail) row.append(el('div', doc.detail, 'inbox-exception-detail'));
        if (typeof doc.sessionId === 'string' && doc.sessionId) row.append(el('div', 'Session: ' + doc.sessionId, 'ep-sub'));
      }
      if (item.kind !== 'steering-card' || !item.cardId) return row;
      function renderAdvanceControls(message = '') {
        form.replaceChildren(el('div', 'Response saved.', 'ep-sub'));
        const next = el('button', 'Continue Triage', 'small');
        next.type = 'button';
        next.dataset.steeringContinue = '';
        const status = el('span', message, 'ep-sub');
        status.setAttribute('role', 'status');
        form.append(next, status);
        next.addEventListener('click', async () => {
          if (steeringSubmitting) return;
          steeringSubmitting = true;
          next.disabled = true;
          status.textContent = '';
          try { await advance(); }
          catch (err) { status.textContent = 'Could not advance: ' + err.message; }
          finally { steeringSubmitting = false; next.disabled = false; }
        });
        return next;
      }
      async function advance() {
        await rpc('inbox.advanceSteeringTriage', { answeredCardId: item.cardId });
        if (activeTab === 'forum' && ['all', 'steering'].includes(activeLens)) await loadInboxPage(true, true);
      }
      const form = el('form', '', 'steering-response');
      if (typeof doc.prompt === 'string') row.append(el('div', doc.prompt, 'inbox-card-prompt'));
      row.append(form);
      if (Array.isArray(doc.forumQuestions)) {
        const readAnswers = [];
        if (!doc.forumAnswer) {
          for (const q of doc.forumQuestions) {
            const label = el('label', q.prompt, 'inbox-card-prompt');
            const multi = q.type === 'multi-select';
            const typedChoice = q.type === 'single-select' && q.allowFreeText;
            const field = q.type === 'text' ? el('textarea') : el('select');
            field.setAttribute('aria-label', q.prompt);
            field.required = q.required && !multi;
            if (field.tagName === 'TEXTAREA') {
              field.rows = 2;
              field.maxLength = 4000;
            } else {
              field.multiple = multi;
              if (!multi) {
                const option = el('option', 'Choose an answer');
                option.value = '';
                field.append(option);
              }
              for (const choice of q.type === 'boolean' ? [{ value: 'yes', label: 'Yes' }, { value: 'no', label: 'No' }] : q.options) {
                const option = el('option', choice.label);
                option.value = choice.value;
                field.append(option);
              }
            }
            form.append(label, field);
            let otherAnswer = null;
            let otherChoice = null;
            if (typedChoice) {
              otherChoice = el('option', 'Enter another answer');
              field.append(otherChoice);
              otherAnswer = el('textarea');
              otherAnswer.rows = 2;
              otherAnswer.maxLength = 4000;
              otherAnswer.setAttribute('aria-label', 'Other answer for ' + q.prompt);
              otherAnswer.hidden = true;
              otherAnswer.disabled = true;
              field.addEventListener('change', () => {
                const selected = field.options[field.selectedIndex] === otherChoice;
                otherAnswer.hidden = !selected;
                otherAnswer.disabled = !selected;
                otherAnswer.required = selected;
              });
              form.append(otherAnswer);
            }
            const extras = multi && q.allowFreeText ? el('textarea') : null;
            if (extras) {
              extras.rows = 2;
              extras.maxLength = 4000;
              extras.setAttribute('aria-label', 'Other choices for ' + q.prompt);
              extras.placeholder = 'Optional: enter other choices, one per line';
              form.append(extras);
            }
            readAnswers.push(() => {
              if (multi) return [q.id, [...new Set([
                ...Array.from(field.selectedOptions, option => option.value),
                ...(extras ? extras.value.split(/\\r?\\n/).map(value => value.trim()).filter(Boolean) : []),
              ])]];
              if (q.type === 'boolean') return [q.id, field.value ? field.value === 'yes' : null];
              if (otherAnswer && field.options[field.selectedIndex] === otherChoice) return [q.id, otherAnswer.value.trim()];
              return [q.id, field.value];
            });
          }
        }
        const submit = el('button', doc.forumAnswer ? 'Retry Application' : 'Submit Response', 'small');
        submit.type = 'submit';
        const status = el('span', '', 'ep-sub');
        status.setAttribute('role', 'status');
        form.append(submit, status);
        form.addEventListener('submit', async ev => {
          ev.preventDefault();
          if (steeringSubmitting) return;
          steeringSubmitting = true;
          submit.disabled = true;
          status.textContent = '';
          try {
            await rpc('inbox.answerSteeringCard', { cardId: item.cardId, ...(doc.forumAnswer ? {} : { answers: Object.fromEntries(readAnswers.map(read => read())) }) });
            await advance();
          } catch (err) {
            status.textContent = 'Could not apply the Forum answer: ' + err.message;
            if (activeTab === 'forum' && activeLens === 'steering') {
              document.getElementById('inbox-triage-banner').textContent = 'Reload Snapshot to check whether the Forum saved the answer.';
              document.getElementById('inbox-triage-banner').style.display = 'block';
            }
          } finally {
            steeringSubmitting = false;
            submit.disabled = false;
          }
        });
        return row;
      }
      if (item.answered) {
        renderAdvanceControls();
        return row;
      }
      const actions = Array.isArray(doc.actions) ? doc.actions.filter(a => a && typeof a.id === 'string') : [];
      const select = el('select');
      if (actions.length) {
        select.required = true;
        select.setAttribute('aria-label', 'Steering action');
        const placeholder = el('option', 'Choose an action');
        placeholder.value = '';
        select.append(placeholder);
        for (const action of actions) {
          const option = el('option', action.label || action.id);
          option.value = action.id;
          select.append(option);
        }
        form.append(select);
      }
      const text = el('textarea');
      text.rows = 2;
      text.maxLength = 4000;
      text.required = !actions.length;
      text.setAttribute('aria-label', 'Steering response');
      text.placeholder = text.required ? 'Enter a response' : 'Add a note (optional)';
      select.addEventListener('change', () => {
        text.required = Boolean(actions.find(a => a.id === select.value)?.requiresText);
        text.placeholder = text.required ? 'Enter a response' : 'Add a note (optional)';
      });
      const submit = el('button', 'Submit Response', 'small');
      submit.type = 'submit';
      const status = el('span', '', 'ep-sub');
      status.setAttribute('role', 'status');
      form.append(text, submit, status);
      form.addEventListener('submit', async ev => {
        ev.preventDefault();
        if (steeringSubmitting) return;
        steeringSubmitting = true;
        submit.disabled = true;
        status.textContent = '';
        let saved = false;
        try {
          await rpc('inbox.answerSteeringCard', { cardId: item.cardId, text: text.value, ...(select.value ? { actionId: select.value } : {}) });
          saved = true;
          await advance();
        } catch (err) {
          if (saved) renderAdvanceControls('Could not advance: ' + err.message).focus();
          else status.textContent = 'Could not submit: ' + err.message;
        } finally {
          steeringSubmitting = false;
          submit.disabled = false;
        }
      });
      return row;
    }

    async function loadInboxPage(reset = true, restoreSteeringFocus = false, retryDrift = true) {
      const listEl = document.getElementById('inbox-list');
      const revEl = document.getElementById('inbox-snapshot-rev');
      const moreBtn = document.getElementById('btn-inbox-more');
      const bannerEl = document.getElementById('inbox-triage-banner');
      if (!reset && (inboxLoading || !inboxCursor)) return;
      const view = activeLens;
      if (!inboxLenses.includes(view)) return;
      const lens = view === 'automated' ? 'automated-routines' : 'operator-inbox';
      const request = ++inboxRequest;
      const isCurrent = () => request === inboxRequest && view === activeLens && activeTab === 'forum';
      if (reset) {
        reloadSteeringSnapshot = restoreSteeringFocus;
        inboxCursor = null;
        listEl.replaceChildren();
        renderedInboxItems.clear();
        moreBtn.style.display = 'none';
        revEl.textContent = '—';
      }
      inboxLoading = true;
      moreBtn.disabled = true;
      let focusCardId;
      try {
        const res = await rpc('inbox.query', { lens, limit: 25, ...(view === 'steering' ? { onlySteeringCards: true } : {}),
          ...(inboxCursor ? { cursor: inboxCursor } : {}) });
        if (!isCurrent()) return;
        if (res.reloadRequired) {
          bannerEl.style.display = 'block';
          if (!reset) {
            bannerEl.textContent = 'Forum changed. Reloading…';
            return await loadInboxPage(true, restoreSteeringFocus);
          }
          bannerEl.textContent = 'Reload the Forum to get the current snapshot.';
          return;
        }
        let nextCard = null;
        bannerEl.style.display = 'none';
        if (restoreSteeringFocus) {
          let steering;
          try {
            steering = await rpc('inbox.query', { lens, limit: 1, onlySteeringCards: true });
          } catch (err) {
            if (!isCurrent()) return;
            bannerEl.textContent = 'Could not load the next Steering Card: ' + err.message;
            bannerEl.style.display = 'block';
          }
          if (!isCurrent()) return;
          if (steering && (steering.reloadRequired || steering.snapshotRev !== res.snapshotRev)) {
            if (retryDrift) return await loadInboxPage(true, true, false);
            reloadSteeringSnapshot = true;
            bannerEl.textContent = 'The Forum changed during triage. Reload Snapshot to continue.';
            bannerEl.style.display = 'block';
            return;
          }
          nextCard = steering?.items[0] || null;
          focusCardId = steering ? nextCard?.itemId ?? null : undefined;
          if (steering) reloadSteeringSnapshot = false;
        }
        revEl.textContent = 'rev ' + res.snapshotRev;
        if (view !== 'all' && reset && !res.items.length && !nextCard) listEl.append(el('div', 'No items in this lens.', 'ep-sub'));
        for (const item of nextCard ? [nextCard, ...res.items] : res.items) {
          // The Steward feed owns Task cards; related Steering Cards and exceptions are separate obligations.
          if (view === 'all' && item.kind === 'thread' && item.threadId) continue;
          if (renderedInboxItems.has(item.itemId)) continue;
          const row = renderInboxItem(item);
          renderedInboxItems.set(item.itemId, row);
          listEl.append(row);
        }
        inboxCursor = res.nextCursor;
        moreBtn.style.display = inboxCursor ? 'inline-block' : 'none';
      } catch (err) {
        if (!isCurrent()) return;
        bannerEl.style.display = 'block';
        bannerEl.textContent = 'Forum snapshot unavailable: ' + err.message;
      } finally {
        if (isCurrent()) {
          inboxLoading = false;
          moreBtn.disabled = false;
          if (restoreSteeringFocus) {
            const controls = '.steering-response select, .steering-response textarea, .steering-response button';
            const currentCard = focusCardId === undefined ? listEl : renderedInboxItems.get(focusCardId);
            (currentCard?.querySelector(controls) || document.getElementById('btn-inbox-reload')).focus();
          }
        }
      }
    }
    function selectForumLens(lens, restoreSteeringFocus = false) {
      activeLens = lens;
      uiSet('activeLens', lens);
      document.querySelectorAll('[data-lens]').forEach(b => b.classList.toggle('active', b.dataset.lens === lens));
      inboxRequest++;
      document.getElementById('inbox-list').replaceChildren();
      document.getElementById('btn-inbox-more').style.display = 'none';
      document.getElementById('inbox-triage-banner').style.display = 'none';
      document.getElementById('inbox-snapshot-rev').hidden = !inboxLenses.includes(lens);
      if (inboxLenses.includes(lens)) void loadInboxPage(true, restoreSteeringFocus);
      void fleetUi.loadForum(lens);
    }
    document.querySelectorAll('[data-lens]').forEach(btn => btn.addEventListener('click', () => selectForumLens(btn.dataset.lens)));
    document.getElementById('btn-inbox-reload').addEventListener('click', () => selectForumLens(activeLens, reloadSteeringSnapshot));
    document.getElementById('btn-inbox-more').addEventListener('click', () => loadInboxPage(false));

    function selectTab(which) {
      which = normalizeTab(which);
      if (which !== 'forum') inboxRequest++;
      const changed = activeTab !== which;
      activeTab = which;
      uiSet('activeTab', which);
      if (urlTab) {
        const url = new URL(window.location.href);
        if (url.searchParams.has('tab')) url.searchParams.set('tab', which);
        const hash = new URLSearchParams(url.hash.slice(1));
        if (hash.has('tab')) { hash.set('tab', which); url.hash = hash.toString(); }
        history.replaceState(null, '', url.pathname + url.search + url.hash);
      }
      tabWb.classList.toggle('active', which === 'workbench');
      tabForum.classList.toggle('active', which === 'forum');
      tabTopo.classList.toggle('active', which === 'topology');
      tabObs.classList.toggle('active', which === 'observatory');
      viewWb.classList.toggle('active', which === 'workbench');
      viewForum.classList.toggle('active', which === 'forum');
      viewTopo.classList.toggle('active', which === 'topology');
      viewObs.classList.toggle('active', which === 'observatory');
      updatePrDrawerVisibility();
      if (which === 'topology') { renderTopology(); void refreshTopologyData(); }
      if (which === 'forum') selectForumLens(activeLens);
      if (which === 'workbench' && changed) void fleetUi.loadWorkspace();
    }
    tabWb.addEventListener('click', () => selectTab('workbench'));
    tabForum.addEventListener('click', () => selectTab('forum'));
    tabTopo.addEventListener('click', () => selectTab('topology'));
    tabObs.addEventListener('click', () => selectTab('observatory'));

    // --- Create drawer toggle & F5 draft persistence ---
    const createDrawer = document.getElementById('form-worktree-session');
    let pendingCreateDraftSourceId = '';
    function saveCreateDraft() {
      uiSet('createDraft', JSON.stringify({
        open: createDrawer.classList.contains('open'),
        sourceId: document.getElementById('sel-source').value || '',
        title: document.getElementById('inp-wt-title').value || '',
        branch: document.getElementById('inp-wt-branch').value || '',
        prefix: document.getElementById('inp-wt-prefix').value || '',
      }));
    }
    function restoreCreateDraft() {
      try {
        const raw = uiGet('createDraft', '');
        if (!raw) return;
        const d = JSON.parse(raw);
        if (d.sourceId) pendingCreateDraftSourceId = d.sourceId;
        if (d.title) document.getElementById('inp-wt-title').value = d.title;
        if (d.branch) document.getElementById('inp-wt-branch').value = d.branch;
        if (d.prefix) document.getElementById('inp-wt-prefix').value = d.prefix;
        if (d.open) openCreateDrawer(true, true);
      } catch {}
    }
    function openCreateDrawer(open, skipSave = false) {
      createDrawer.classList.toggle('open', open);
      if (open) {
        showAlert('create-error', '');
        document.getElementById('create-steps').classList.remove('show');
      }
      if (!skipSave) saveCreateDraft();
    }
    document.getElementById('btn-toggle-create').addEventListener('click', () => openCreateDrawer(!createDrawer.classList.contains('open')));
    document.getElementById('btn-empty-create').addEventListener('click', () => openCreateDrawer(true));
    document.getElementById('btn-cancel-create').addEventListener('click', () => openCreateDrawer(false));
    for (const id of ['sel-source', 'inp-wt-title', 'inp-wt-branch', 'inp-wt-prefix']) {
      document.getElementById(id).addEventListener('input', saveCreateDraft);
      document.getElementById(id).addEventListener('change', saveCreateDraft);
    }

    // --- State & Live AHP 1.0 WebSocket Chat ---
    let activeSnap = null;
    let snapshotSequence = 0;
    let chatWs = null;
    let chatSessionId = null;
    let chatSessionStatus = null;
    let wasUpgradePaused = false;
    let wasSuspended = false;
    let chatConnectingSessionId = null;
    let chatHostId = null;
    let chatLifecycleGeneration = null;
    let chatUri = null;
    let rpcSeq = 1;
    let clientSeq = 1;
    let activeWsCleanup = null;
    let restoredSelectionOnce = false;
    const partNodes = new Map();
    const seenTurnIds = new Set();

    const transcriptEl = document.getElementById('chat-transcript');
    const wsStatusEl = document.getElementById('chat-ws-status');
    const lifecyclePillEl = document.getElementById('chat-lifecycle-pill');
    const lifecycleBannerEl = document.getElementById('chat-lifecycle-banner');
    const chatIdStripEl = document.getElementById('chat-id-strip');
    const chatTitleEl = document.getElementById('chat-title');
    const chatHostPillEl = document.getElementById('chat-host-pill');
    const chatWorktreesEl = document.getElementById('chat-worktrees');
    const chatInputEl = document.getElementById('inp-chat-msg');
    const chatSendBtn = document.getElementById('btn-chat-send');
    const quickAttachBtn = document.getElementById('btn-quick-attach');
    const copyCliBtn = document.getElementById('btn-copy-cli');
    const copyDebugBtn = document.getElementById('btn-copy-debug');
    const stopSessionBtn = document.getElementById('btn-stop-session');
    const resumeSessionBtn = document.getElementById('btn-resume-session');
    const reloadGuidanceBtn = document.getElementById('btn-reload-guidance');
    const guidancePillEl = document.getElementById('chat-guidance-pill');
    const closeSessionBtn = document.getElementById('btn-close-session');

    // Live-cache prompt drafts per session so F5 refreshes never lose unsent text.
    chatInputEl.addEventListener('input', () => {
      if (chatSessionId) uiSet('draft.' + chatSessionId, chatInputEl.value);
    });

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

    function renderSessionHeaderState(snap) {
      if (!chatSessionId || !snap) return;
      const sess = (snap.sessions || []).find(s => s.sessionId === chatSessionId);
      if (!sess) return;
      chatSessionStatus = sess.status;
      const hostId = sess.metadata?.hostId || sess.machineId;
      const codename = sess.metadata?.codename || '';
      chatTitleEl.textContent = sess.title || (codename || ('Session ' + sess.sessionId.slice(0, 8)));
      chatHostPillEl.textContent = 'Host: ' + hostId;

      const statusCls = sess.status === 'active' ? 'ok' : (sess.status === 'suspended' ? 'warn' : (sess.status === 'closed' ? '' : 'accent'));
      lifecyclePillEl.textContent = sess.status;
      lifecyclePillEl.className = 'pill ' + statusCls;

      // 1-click Copy ID strip (Codename, Session ID, Host ID)
      const idPills = [];
      if (codename) idPills.push(makeCopyPill('codename: ' + codename, codename, 'Copy Aperture codename'));
      idPills.push(makeCopyPill('session: ' + sess.sessionId, sess.sessionId, 'Copy full Session ID'));
      idPills.push(makeCopyPill('host: ' + hostId, hostId, 'Copy Host ID'));
      chatIdStripEl.replaceChildren(...idPills);

      const isActive = sess.status === 'active' || sess.status === 'idle' || sess.status === 'starting';
      const isUpgradePaused = sess.status === 'suspended' && sess.metadata?.pauseKind === 'upgrade';
      const isSuspended = sess.status === 'suspended' && !isUpgradePaused;
      const isClosed = sess.status === 'closed';
      const staleGuidance = !isClosed && sess.guidanceStatus === 'stale';
      guidancePillEl.hidden = !staleGuidance;
      guidancePillEl.textContent = sess.guidanceSeverity === 'required' ? 'Guidance reload required' : 'Stale guidance';
      guidancePillEl.title = (sess.guidanceChangedSources || []).join(', ');
      reloadGuidanceBtn.hidden = !staleGuidance || !(isActive || isSuspended);
      stopSessionBtn.style.display = isActive ? 'inline-block' : 'none';
      resumeSessionBtn.style.display = isSuspended ? 'inline-block' : 'none';
      closeSessionBtn.style.display = (isActive || isSuspended) ? 'inline-block' : 'none';
      quickAttachBtn.disabled = !isActive;

      if (!isActive) {
        wasSuspended = isSuspended;
        wasUpgradePaused = isUpgradePaused;
        if (activeWsCleanup) {
          activeWsCleanup('Session is ' + (isUpgradePaused ? 'paused for upgrade' : sess.status));
          activeWsCleanup = null;
        }
        chatInputEl.disabled = true;
        chatSendBtn.disabled = true;
        setWsStatus(
          isUpgradePaused ? 'Upgrading · Paused' : (isSuspended ? 'Stopped (Resumable)' : 'Closed (Archived)'),
          isUpgradePaused ? 'accent' : (isSuspended ? 'warn' : ''),
        );
      } else if (chatConnectingSessionId !== sess.sessionId
        && (chatHostId !== hostId || (!chatWs
          && (wasSuspended || wasUpgradePaused || chatLifecycleGeneration !== (sess.lifecycleGeneration ?? null))))) {
        wasSuspended = false;
        wasUpgradePaused = false;
        connectChatSession(sess);
        return;
      }

      if (isUpgradePaused) {
        lifecyclePillEl.textContent = 'upgrading';
        lifecyclePillEl.className = 'pill accent';
        lifecycleBannerEl.className = 'lifecycle-banner show suspended';
        lifecycleBannerEl.textContent = 'Briefly paused for a rolling Host/Venue version update. Your session, worktrees, and unsent prompt draft are preserved and will reconnect automatically once ready.';
      } else if (isSuspended) {
        const saved = Array.isArray(sess.metadata?.suspendedVenueIds) ? sess.metadata.suspendedVenueIds : [];
        lifecycleBannerEl.className = 'lifecycle-banner show suspended';
        lifecycleBannerEl.textContent = 'Session is stopped (suspended). Durable transcripts and open ownership claims are preserved'
          + (saved.length ? (' (' + saved.length + ' saved worktree Venue(s) ready to reattach)') : '')
          + '. Viewing this session does not resume it — click "Resume Session" when ready.';
      } else if (isClosed) {
        lifecycleBannerEl.className = 'lifecycle-banner show closed';
        lifecycleBannerEl.textContent = 'Session is closed (archived). Read-only — create a new worktree session for further work.';
      } else {
        lifecycleBannerEl.className = 'lifecycle-banner';
        lifecycleBannerEl.textContent = '';
      }
    }

    function renderSelectedWorktrees(snap) {
      if (!chatSessionId || !snap) return;
      renderSessionHeaderState(snap);
      const sess = snap.sessions.find(s => s.sessionId === chatSessionId);
      const venuesById = new Map((snap.venues || []).map(v => [v.venueId, v]));
      const claimsByVenue = new Map((snap.claims || []).filter(c => c.sessionId === chatSessionId && (c.status === 'active' || c.status === 'requires-settlement')).map(c => [c.venueId, c]));
      const activeAtts = (sess?.attachments || []).filter(a => a.status === 'attached' || a.status === 'pending');
      if (activeAtts.length === 0) {
        const msg = sess?.status === 'suspended'
          ? 'Live Venues detached while suspended — click Resume Session to reattach.'
          : (sess?.status === 'closed'
            ? 'No active Venues (session closed).'
            : 'No repo worktree attached yet — connect one on the right or ask the agent to connect a repo.');
        chatWorktreesEl.replaceChildren(el('span', msg, 'pill ' + (sess?.status === 'closed' ? '' : 'warn')));
        return;
      }
      const chips = activeAtts.map(a => {
        const v = venuesById.get(a.venueId);
        const claim = claimsByVenue.get(a.venueId);
        const repoLabel = v?.metadata?.repo || v?.sourceId || a.prefix;
        const codename = v?.metadata?.codename || '';
        const branchLabel = v?.metadata?.branch ? (' · ' + v.metadata.branch) : '';
        const health = a.connectivity?.health || (a.status === 'attached' ? 'connected' : 'reconnecting');
        const healthCls = health === 'connected' ? 'ok' : (health === 'reconnecting' ? 'warn' : 'bad');
        const chip = el('div', '', 'wt-chip');
        const topRow = el('div', '', 'wt-name');
        topRow.style.display = 'flex';
        topRow.style.alignItems = 'center';
        topRow.style.gap = '6px';
        topRow.style.flexWrap = 'wrap';
        topRow.append(
          el('span', repoLabel + (codename ? (' (' + codename + ')') : '') + branchLabel + ' [' + a.prefix + '_*]'),
          el('span', venueKindLabel(v), 'pill'),
          el('span', health, 'pill ' + healthCls),
          makeCopyPill('venue: ' + a.venueId, a.venueId, 'Copy Venue ID'),
        );
        if (claim) topRow.append(makeCopyPill('claim: ' + claim.claimId, claim.claimId, 'Copy Claim ID'));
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
        if (v?.workspace) {
          const pathRow = el('div', '', 'wt-path');
          pathRow.style.display = 'flex';
          pathRow.style.alignItems = 'center';
          pathRow.style.gap = '6px';
          pathRow.append(el('span', v.workspace), makeCopyPill('copy path', v.workspace, 'Copy worktree directory path'));
          chip.append(pathRow);
        }
        return chip;
      });
      chatWorktreesEl.replaceChildren(...chips);
    }

    copyCliBtn.addEventListener('click', () => {
      if (!chatSessionId) return;
      const nsFlag = defaultNamespace ? ('--namespace ' + defaultNamespace + ' ') : '';
      const cmd = 'aperture gateway attach ' + nsFlag + '--session ' + chatSessionId + ' --launch-copilot';
      copyText(cmd, copyCliBtn, 'Copied CLI!');
      log('Copied CLI attach command: ' + cmd);
    });

    copyDebugBtn.addEventListener('click', () => {
      if (!chatSessionId || !activeSnap) return;
      const sess = (activeSnap.sessions || []).find(s => s.sessionId === chatSessionId);
      if (!sess) return;
      const venuesById = new Map((activeSnap.venues || []).map(v => [v.venueId, v]));
      const sessClaims = (activeSnap.claims || []).filter(c => c.sessionId === chatSessionId);
      const bundle = {
        sessionId: sess.sessionId,
        codename: sess.metadata?.codename || null,
        title: sess.title || null,
        status: sess.status,
        hostId: sess.metadata?.hostId || sess.machineId,
        machineId: sess.machineId,
        attachments: (sess.attachments || []).map(a => {
          const v = venuesById.get(a.venueId);
          return {
            attachmentId: a.attachmentId,
            venueId: a.venueId,
            codename: v?.metadata?.codename || null,
            prefix: a.prefix,
            status: a.status,
            health: a.connectivity?.health || null,
            repo: v?.metadata?.repo || null,
            branch: v?.metadata?.branch || null,
            workspace: v?.workspace || null,
          };
        }),
        claims: sessClaims.map(c => ({
          claimId: c.claimId,
          resourceKind: c.resourceKind,
          resourceId: c.resourceId,
          dirtyState: c.dirtyState,
          status: c.status,
        })),
      };
      copyText(JSON.stringify(bundle, null, 2), copyDebugBtn, 'Copied JSON!');
      log('Copied debug bundle for session ' + sess.sessionId);
    });

    stopSessionBtn.addEventListener('click', async () => {
      if (!chatSessionId) return;
      if (!window.confirm('Stop (suspend) this session? Live Venues will detach, while durable transcripts and worktree ownership claims stay preserved so you can Resume anytime.')) return;
      stopSessionBtn.disabled = true;
      showAlert('chat-error', '');
      try {
        await rpc('sessions.stop', { sessionId: chatSessionId, reason: 'operator-stop', agendaAction: true });
        if (activeWsCleanup) { activeWsCleanup('Session suspended'); activeWsCleanup = null; }
        await refresh();
        const updated = activeSnap?.sessions?.find(s => s.sessionId === chatSessionId);
        if (updated) await connectChatSession(updated);
      } catch (err) {
        showAlert('chat-error', 'Stop failed: ' + err.message);
      } finally {
        stopSessionBtn.disabled = false;
      }
    });

    resumeSessionBtn.addEventListener('click', async () => {
      const sessionId = chatSessionId;
      if (!sessionId) return;
      resumeSessionBtn.disabled = true;
      showAlert('chat-error', '');
      try {
        const res = await rpc('sessions.resume', { sessionId, reattachVenues: true, ttlSec: INTERACTIVE_LEASE_TTL_SEC, agendaAction: true });
        if (res.reattachErrors?.length) {
          showAlert('chat-error', 'Session resumed, but some Venues need manual reattach: ' + res.reattachErrors.map(e => e.venueId + ' (' + e.message + ')').join('; '));
        }
        await refresh();
        const updated = activeSnap?.sessions?.find(s => s.sessionId === sessionId);
        if (chatSessionId === sessionId && updated && !chatWs) await connectChatSession(updated);
      } catch (err) {
        showAlert('chat-error', 'Resume failed: ' + err.message);
      } finally {
        resumeSessionBtn.disabled = false;
      }
    });

    async function reconnectChatAfterReload(sessionId, fallback) {
      await refresh();
      if (chatSessionId !== sessionId) return;
      const observed = activeSnap?.sessions?.find(s => s.sessionId === sessionId);
      const observedGeneration = observed?.lifecycleGeneration ?? 0;
      const fallbackGeneration = fallback?.lifecycleGeneration ?? 0;
      const observedIsNewer = observed && (observedGeneration > fallbackGeneration
        || (observedGeneration === fallbackGeneration && (observed.revision ?? 0) > (fallback?.revision ?? 0)));
      const updated = observedIsNewer ? observed : (fallback ?? observed);
      if (updated && (chatHostId !== (updated.metadata?.hostId || updated.machineId)
        || (!chatWs && ['active', 'idle', 'starting'].includes(updated.status)))) await connectChatSession(updated);
    }

    reloadGuidanceBtn.addEventListener('click', async () => {
      const sessionId = chatSessionId;
      if (!sessionId) return;
      reloadGuidanceBtn.disabled = true;
      showAlert('chat-error', '');
      try {
        const result = await rpc('hosts.reload', { sessionId, reason: 'workbench-request' });
        await reconnectChatAfterReload(sessionId, result.session);
        if (chatSessionId !== sessionId) return;
        if (result.reattachErrors?.length) showAlert('chat-error', 'Guidance reloaded. Some Venues need to be attached again.');
      } catch (error) {
        if (chatSessionId === sessionId) {
          try { await reconnectChatAfterReload(sessionId); } catch {}
        }
        if (chatSessionId === sessionId) showAlert('chat-error', 'Guidance reload failed: ' + error.message);
      } finally {
        reloadGuidanceBtn.disabled = false;
      }
    });

    closeSessionBtn.addEventListener('click', async () => {
      if (!chatSessionId) return;
      if (!window.confirm('Close (finalize) this session permanently? Clean worktree claims will be released; dirty/ahead claims will block closing until settled.')) return;
      closeSessionBtn.disabled = true;
      showAlert('chat-error', '');
      try {
        await rpc('sessions.close', { sessionId: chatSessionId, releaseCleanClaims: true, reason: 'operator-close', agendaAction: true });
        if (activeWsCleanup) { activeWsCleanup('Session closed'); activeWsCleanup = null; }
        await refresh();
        const updated = activeSnap?.sessions?.find(s => s.sessionId === chatSessionId);
        if (updated) await connectChatSession(updated);
      } catch (err) {
        showAlert('chat-error', 'Cannot close session: ' + err.message);
      } finally {
        closeSessionBtn.disabled = false;
      }
    });

    // Strictly READ-ONLY view switcher: viewing a session NEVER mutates server state (never resumes or attaches!).
    async function connectChatSession(session) {
      if (!session || session.provider !== 'ahp' || chatConnectingSessionId === session.sessionId) return;
      const sessionId = session.sessionId;
      const hostId = session.metadata?.hostId || session.machineId;
      const authoritativeSessionUri = session.metadata?.sessionUri || null;
      const reconnecting = chatSessionId === sessionId;

      if (reconnecting && chatHostId !== hostId) snapshotSequence++;
      if (activeWsCleanup) { activeWsCleanup('Session switched'); activeWsCleanup = null; }
      partNodes.clear();
      seenTurnIds.clear();
      chatSessionId = sessionId;
      chatSessionStatus = session.status;
      wasUpgradePaused = session.status === 'suspended' && session.metadata?.pauseKind === 'upgrade';
      wasSuspended = session.status === 'suspended' && !wasUpgradePaused;
      chatHostId = hostId;
      chatLifecycleGeneration = session.lifecycleGeneration ?? null;
      chatUri = null;
      uiSet('selectedSessionId', sessionId);
      showAlert('chat-error', '');
      document.getElementById('empty-state').style.display = 'none';
      document.getElementById('chat-shell').classList.add('active');
      updatePrDrawerVisibility();
      transcriptEl.replaceChildren();
      if (!reconnecting) chatInputEl.value = uiGet('draft.' + sessionId, '');
      chatInputEl.disabled = true;
      chatSendBtn.disabled = true;
      chatConnectingSessionId = sessionId;
      try {
        renderSessionList();
        renderSelectedWorktrees(activeSnap);
      } finally {
        chatConnectingSessionId = null;
      }

      // Viewing a suspended or closed session is strictly read-only — never connect/resume implicitly!
      if (session.status === 'suspended') {
        setWsStatus('Stopped (Resumable)', 'warn');
        appendChatMsg('system', 'Session Suspended', 'This session is stopped. Its transcripts and worktree ownership claims are preserved. Click "Resume Session" above to restore it and reconnect its worktrees.');
        return;
      }
      if (session.status === 'closed') {
        setWsStatus('Closed (Archived)', '');
        appendChatMsg('system', 'Session Closed', 'This session has been finalized and archived. Viewing it is read-only.');
        return;
      }

      setWsStatus('Connecting...', '');
      quickAttachBtn.disabled = false;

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
            appendChatMsg('system', 'Session Ready', 'Your workspace is live. Ask the agent to inspect or edit files in the attached worktree(s), or ask it to connect another repository (for example: "Connect my-repo to this session") to dynamically create and attach a second worktree.');
          } else {
            for (const t of turns) {
              if (t.id) seenTurnIds.add(t.id);
              if (t.turnId) seenTurnIds.add(t.turnId);
              const promptText = t.message?.text || t.userMessage?.text || '';
              const isHostCont = promptText.startsWith('[Aperture Host]');
              if (promptText) appendChatMsg(isHostCont ? 'system' : 'user', isHostCont ? 'Aperture Host' : 'You', promptText);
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
              const isHostCont = Boolean(action._meta?.['aperture.hostContinuation']) || txt.startsWith('[Aperture Host]');
              if (txt) appendChatMsg(isHostCont ? 'system' : 'user', isHostCont ? 'Aperture Host' : 'You', txt);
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
      if (chatSessionId) uiSet('draft.' + chatSessionId, '');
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
        let hostId = document.getElementById('sel-host').value;
        const sourceId = document.getElementById('sel-source').value;
        const branch = document.getElementById('inp-wt-branch').value.trim();
        const prefix = document.getElementById('inp-wt-prefix').value.trim();
        const title = document.getElementById('inp-wt-title').value.trim() || (sourceId + ' worktree');
        const onlineMachineIds = new Set((activeSnap?.machines || []).filter(m => m.status === 'online').map(m => m.machineId));
        if (hostId === '__auto__' || !hostId) {
          const onlineHosts = (activeSnap?.hosts || []).filter(h => h.status === 'online' && h.liveProvider !== false && (onlineMachineIds.size === 0 || onlineMachineIds.has(h.machineId)));
          const activeByHost = new Map();
          for (const s of (activeSnap?.sessions || [])) {
            if (s.status === 'active' || s.status === 'idle' || s.status === 'starting') {
              const hid = s.metadata?.hostId || s.machineId;
              activeByHost.set(hid, (activeByHost.get(hid) || 0) + 1);
            }
          }
          const ranked = [...onlineHosts].sort((a, b) => (activeByHost.get(a.hostId) || 0) - (activeByHost.get(b.hostId) || 0));
          hostId = ranked[0]?.hostId || '';
        }
        if (!hostId) {
          stepsEl.classList.remove('show');
          throw new Error('No online AHP Host is available in this fleet. Start an AHP Host container ("aperture ahp host") or inspect the Fleet Observatory tab.');
        }
        if (!sourceId) {
          stepsEl.classList.remove('show');
          throw new Error('No repository Venue source is registered yet. Start a Worktree Venue Allocator ("aperture ahp allocator") or register a repo source.');
        }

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
        uiSet('createDraft', '');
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
      const ahpVisible = allSessions.filter(s => s.provider === 'ahp' && !['closed', 'failed', 'error'].includes(s.status));
      const hiddenCount = allSessions.length - ahpVisible.length;
      document.getElementById('lbl-hidden-count').textContent = hiddenCount > 0
        ? ('Show closed/non-AHP sessions (' + hiddenCount + ')')
        : 'Show closed/non-AHP sessions';

      const visible = showAll ? allSessions : ahpVisible;
      if (visible.length === 0) {
        listEl.replaceChildren(el('div', 'No live AHP sessions. Select “+ New Worktree Session” to start one.', 'pill'));
        return;
      }
      listEl.replaceChildren(...visible.map(s => {
        const isAhp = s.provider === 'ahp';
        const card = el('div', '', 'session-card' + (s.sessionId === chatSessionId ? ' selected' : ''));
        card.dataset.sessionId = s.sessionId;
        card.setAttribute('role', 'button');
        card.tabIndex = isAhp ? 0 : -1;
        if (!isAhp) card.style.opacity = '0.55';
        const titleRow = el('div', '', 'title');
        const codename = s.metadata?.codename || '';
        const statusCls = isAhp
          ? (s.status === 'active' ? 'ok' : (s.status === 'suspended' ? 'warn' : ''))
          : '';
        titleRow.append(el('span', s.title || codename || ('Session ' + s.sessionId.slice(0, 8))));
        titleRow.append(el('span', isAhp ? s.status : s.provider, 'pill ' + statusCls));
        card.append(titleRow);

        const activeAtts = (s.attachments || []).filter(a => a.status === 'attached' || a.status === 'pending');
        const reposRow = el('div', '', 'repos');
        if (s.guidanceStatus === 'stale' && s.status !== 'closed') reposRow.append(el('span', 'Stale guidance', 'pill warn'));
        if (codename) reposRow.append(makeCopyPill(codename, codename, 'Copy Aperture codename'));
        if (activeAtts.length > 0) {
          for (const a of activeAtts) {
            const v = venuesById.get(a.venueId);
            const name = v?.sourceId || a.prefix;
            const h = a.connectivity?.health || (a.status === 'attached' ? 'connected' : 'reconnecting');
            const hCls = h === 'connected' ? 'ok' : (h === 'reconnecting' ? 'warn' : 'bad');
            reposRow.append(el('span', name + ' · ' + venueKindLabel(v) + (h !== 'connected' ? (' · ' + h) : ''), 'pill ' + hCls));
          }
        } else if (isAhp && s.status === 'suspended') {
          const savedCnt = Array.isArray(s.metadata?.suspendedVenueIds) ? s.metadata.suspendedVenueIds.length : 0;
          reposRow.append(el('span', savedCnt ? (savedCnt + ' saved worktree(s)') : 'Suspended', 'pill warn'));
        } else if (isAhp && s.status !== 'closed') {
          reposRow.append(el('span', 'No repo attached', 'pill warn'));
        }
        card.append(reposRow);

        const meta = el('div', '', 'meta');
        meta.style.alignItems = 'center';
        meta.append(
          el('span', s.metadata?.hostId || s.machineId),
          makeCopyPill(s.sessionId.slice(0, 8), s.sessionId, 'Copy full Session ID: ' + s.sessionId),
          el('span', relativeTime(s.createdAt)),
        );
        card.append(meta);
        if (isAhp) {
          card.addEventListener('click', () => openWorkspace(s.sessionId));
          card.addEventListener('keydown', ev => {
            if (ev.target !== card) return;
            if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openWorkspace(s.sessionId); }
          });
        }
        return card;
      }));
    }
    function openWorkspace(sessionId) {
      const selected = (activeSnap?.sessions || []).find(s => s.sessionId === sessionId && s.provider === 'ahp');
      if (!selected) return;
      if (activeTab !== 'workbench') selectTab('workbench');
      if (chatSessionId !== sessionId || !document.getElementById('chat-shell').classList.contains('active')
        || !chatWs || chatWs.readyState === WebSocket.CLOSED || chatWs.readyState === WebSocket.CLOSING) {
        void connectChatSession(selected);
      }
      const card = [...document.querySelectorAll('.session-card')].find(node => node.dataset.sessionId === sessionId);
      card?.focus();
      void fleetUi.loadWorkspace(true);
    }
    const showAllChk = document.getElementById('chk-show-all-sessions');
    showAllChk.checked = uiGet('showAllSessions', '') === '1';
    showAllChk.addEventListener('change', () => {
      uiSet('showAllSessions', showAllChk.checked ? '1' : '');
      renderSessionList();
    });

    function renderRecoveryBanner(recovery) {
      const banner = document.getElementById('recovery-banner');
      if (!banner) return;
      if (!recovery || (!recovery.unattendedAutonomyPaused && recovery.mode !== 'safe-start-recovery')) {
        banner.classList.remove('show');
        return;
      }
      banner.classList.add('show');
      const titleEl = document.getElementById('recovery-title');
      const detailEl = document.getElementById('recovery-detail');
      const badgeEl = document.getElementById('recovery-badge');
      const btn = document.getElementById('btn-resume-recovery');
      badgeEl.textContent = recovery.unattendedAutonomyPaused ? 'Autonomy Paused' : 'Recovery';
      titleEl.textContent = recovery.steeringCard?.title || ('Safe-Start Recovery (RPO: ' + (recovery.rpoHuman || 'unknown') + ')');
      const pausedR = (recovery.pausedRoutines || []).length;
      const pausedT = (recovery.pausedAutopilotItems || []).length;
      const deltas = (recovery.triageDeltas || []).length;
      detailEl.textContent = 'RPO: ' + (recovery.rpoHuman || 'unknown')
        + ' · Paused routines: ' + pausedR
        + ' · Paused autopilot: ' + pausedT
        + ' · Unresolved deltas: ' + deltas;
      btn.disabled = false;
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          const data = await rpc('recovery.resume', {});
          log('Recovery autonomy resumed (incarnation ' + data.authorityIncarnation + ')');
          await refresh();
        } catch (err) {
          btn.disabled = false;
          log('Resume recovery blocked: ' + err.message);
        }
      };
    }

    async function refreshSnapshot(apply) {
      const sequence = ++snapshotSequence;
      try {
        const snap = await rpc('observatory.snapshot', {});
        if (sequence !== snapshotSequence) return;
        activeSnap = snap;
        apply(snap);
      } catch (err) {
        if (sequence === snapshotSequence) log('Refresh error: ' + err.message);
      }
    }

    function refresh() {
      return refreshSnapshot(snap => {
        renderRecoveryBanner(snap.recovery || null);
        const c = snap.summary?.counts || {};
        const liveMachineIds = new Set((snap.machines || []).filter(m => m.status === 'online').map(m => m.machineId));
        const onlineHosts = (snap.hosts || []).filter(h => h.status === 'online' && h.liveProvider !== false && (liveMachineIds.size === 0 || liveMachineIds.has(h.machineId)));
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

        const hostChoices = onlineHosts.length > 0
          ? [{ hostId: '__auto__', machineId: 'least-loaded' }, ...onlineHosts]
          : (snap.hosts || []);
        populateSelect('sel-host', hostChoices, h => h.hostId === '__auto__' ? 'Auto (least-loaded online Host)' : (h.hostId + ' (' + h.machineId + ')'), h => h.hostId);
        populateSelect('sel-source', snap.venueSources || [], s => (s.sourceId || s.repo) + ' (' + (s.repo || '') + ')', s => s.sourceId);
        if (pendingCreateDraftSourceId) {
          const selSrc = document.getElementById('sel-source');
          if ((snap.venueSources || []).some(s => s.sourceId === pendingCreateDraftSourceId)) {
            selSrc.value = pendingCreateDraftSourceId;
          }
          pendingCreateDraftSourceId = '';
        }
        populateSelect('sel-attach-source', snap.venueSources || [], s => s.sourceId || s.repo, s => s.sourceId);

        renderSessionList();
        renderSelectedWorktrees(snap);
        updatePrDrawerVisibility();
        renderPrConversationsDrawer();
        if (activeTab === 'topology' && viewTopo.classList.contains('active')) { renderTopology(); void refreshTopologyData(); }
        if (activeTab === 'workbench') void fleetUi.loadWorkspace();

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
      });
    }

    // --- PRs-as-Conversations Drawer (Phase 8.2: GitHub / ADO / Gitea) ---
    const prDrawer = document.getElementById('pr-conversations-drawer');
    const prCursors = new Map();
    let prView = null;
    let visiblePrIds = [];
    let prWait = null;
    function stopPrDrawer() {
      prView?.controller.abort();
      prView = null;
      visiblePrIds = [];
      prCursors.clear();
    }
    function updatePrDrawerVisibility() {
      const visible = prDrawer.open && activeTab === 'workbench' && !document.hidden
        && chatSessionId && chatSessionStatus !== 'closed'
        && document.getElementById('chat-shell').classList.contains('active');
      if (prView && (!visible || prView.sessionId !== chatSessionId)) {
        stopPrDrawer();
      }
      if (visible && !prView) {
        prView = { sessionId: chatSessionId, controller: new AbortController(), next: 0 };
        renderPrConversationsDrawer();
      }
    }
    prDrawer.addEventListener('toggle', updatePrDrawerVisibility);
    window.addEventListener('pagehide', stopPrDrawer);
    window.addEventListener('pageshow', updatePrDrawerVisibility);
    function startPrDrawerWait(view) {
      if (prWait || !visiblePrIds.length || view.controller.signal.aborted) return;
      const { signal } = view.controller;
      const prId = visiblePrIds[view.next++ % visiblePrIds.length];
      prWait = true;
      (async () => {
        try {
          const cursor = prCursors.get(prId) || 0;
          const w = await rpc('prs.wait', { prId, sinceCursor: cursor, until: 'any', timeoutMs: 5000 }, signal);
          if (signal.aborted) return;
          if (typeof w?.cursor === 'number' && w.cursor > cursor) prCursors.set(prId, w.cursor);
          if (w?.events?.length) await renderPrConversationsDrawer();
        } catch {
          if (!signal.aborted) await new Promise(resolve => {
            const done = () => { clearTimeout(timer); signal.removeEventListener('abort', done); resolve(); };
            const timer = setTimeout(done, 5000);
            signal.addEventListener('abort', done, { once: true });
          });
        } finally {
          prWait = null;
          if (prView) {
            startPrDrawerWait(prView);
          }
        }
      })();
    }

    async function renderPrConversationsDrawer() {
      const view = prView;
      if (!view || view.loading || view.controller.signal.aborted) return;
      const { signal } = view.controller;
      const listEl = document.getElementById('pr-conversations-list');
      const sumEl = document.getElementById('pr-drawer-summary');
      if (!listEl || !sumEl) return;
      view.loading = true;
      try {
        const res = await rpc('prs.list', { state: 'open', sessionId: view.sessionId, limit: 25 }, signal);
        if (signal.aborted) return;
        const prs = Array.isArray(res?.prs) ? res.prs : [];
        visiblePrIds = prs.map(p => p.prId);
        for (const id of prCursors.keys()) if (!visiblePrIds.includes(id)) prCursors.delete(id);
        startPrDrawerWait(view);
        sumEl.textContent = prs.length + ' open';
        if (prs.length === 0) {
          listEl.replaceChildren(el('div', 'No open pull requests tracked in Gateway.', 'pill'));
          return;
        }
        const forgeLabel = k => (k === 'github' ? 'GitHub' : (k === 'ado' ? 'ADO' : (k === 'gitea' ? 'Gitea' : String(k || 'Forge'))));
        listEl.replaceChildren(...prs.map(pr => {
          const card = el('div', '', 'entity-pill');
          const top = el('div', '', '');
          top.style.display = 'flex';
          top.style.justifyContent = 'space-between';
          top.style.gap = '8px';
          top.append(
            el('strong', '#' + pr.number + ' ' + pr.title),
            el('span', forgeLabel(pr.forgeKind) + ' · ' + (pr.reviewDecision || 'OPEN'), 'pill'),
          );
          const meta = el('div', pr.prId + ' · ' + (pr.unresolvedThreadCount || 0) + ' unresolved · checks ' + (pr.checks || []).filter(c => c.status === 'success').length + '/' + (pr.checks || []).length + (pr.threadId ? ' · thread ' + pr.threadId : ''), '');
          meta.style.color = 'var(--muted)';
          card.append(top, meta);
          return card;
        }));
      } catch {
        if (!signal.aborted) sumEl.textContent = 'unavailable';
      } finally {
        view.loading = false;
      }
    }

    // --- Interactive Fleet Topology (Designs A, B, C) ---
    let topoMode = uiGet('topoMode', 'b');
    if (!['a', 'b', 'c'].includes(topoMode)) topoMode = 'b';
    let topoColorMode = uiGet('topoColorMode', 'repo');
    if (!['repo', 'session'].includes(topoColorMode)) topoColorMode = 'repo';
    let topoFocusSessionId = uiGet('topoFocusSessionId', '') || null;
    let currentTopoEdges = [];

    const PALETTE = ['#58a6ff', '#3fb950', '#d2a8ff', '#f0883e', '#56d4dd', '#f778ba', '#e3b341', '#79c0ff'];
    function stableColor(key) {
      const s = String(key || 'default');
      let h = 0;
      for (let i = 0; i < s.length; i++) h = ((h << 5) - h + s.charCodeAt(i)) | 0;
      return PALETTE[Math.abs(h) % PALETTE.length];
    }

    function setTopoMode(m) {
      topoMode = m;
      uiSet('topoMode', m);
      document.getElementById('topo-mode-b').classList.toggle('active', m === 'b');
      document.getElementById('topo-mode-a').classList.toggle('active', m === 'a');
      document.getElementById('topo-mode-c').classList.toggle('active', m === 'c');
      document.getElementById('topo-focus-session').style.display = m === 'c' ? 'inline-block' : 'none';
      renderTopology();
    }
    function setTopoColorMode(cm) {
      topoColorMode = cm;
      uiSet('topoColorMode', cm);
      document.getElementById('topo-color-repo').classList.toggle('active', cm === 'repo');
      document.getElementById('topo-color-session').classList.toggle('active', cm === 'session');
      renderTopology();
    }
    document.getElementById('topo-mode-b').addEventListener('click', () => setTopoMode('b'));
    document.getElementById('topo-mode-a').addEventListener('click', () => setTopoMode('a'));
    document.getElementById('topo-mode-c').addEventListener('click', () => setTopoMode('c'));
    document.getElementById('topo-color-repo').addEventListener('click', () => setTopoColorMode('repo'));
    document.getElementById('topo-color-session').addEventListener('click', () => setTopoColorMode('session'));
    document.getElementById('topo-focus-session').addEventListener('change', e => {
      topoFocusSessionId = e.target.value;
      uiSet('topoFocusSessionId', topoFocusSessionId);
      renderTopology();
    });

    const activeTopologyClaims = snap => (snap.claims || []).filter(c => c.status === 'active' || c.status === 'requires-settlement');
    function buildTopologyModel(snap) {
      const ahpSessions = (snap.sessions || []).filter(s => s.provider === 'ahp' && !['closed', 'failed', 'error'].includes(s.status))
        .sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0));
      const hostsById = new Map((snap.hosts || []).map(h => [h.hostId, h]));
      const venuesById = new Map((snap.venues || []).map(v => [v.venueId, v]));
      const claims = activeTopologyClaims(snap);
      const threadsById = new Map((snap.threads || []).map(t => [t.threadId, t]));
      for (const c of claims) {
        if (c.threadId && !threadsById.has(c.threadId)) {
          threadsById.set(c.threadId, { threadId: c.threadId, title: c.threadId, status: 'active', executionRevision: 1, activeSessionId: null, handback: null });
        }
      }
      const threads = [...threadsById.values()]
        .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
      const liveAttachments = [];
      for (const s of ahpSessions) {
        for (const a of (s.attachments || [])) {
          if (a.status === 'attached' || a.status === 'pending') liveAttachments.push(a);
        }
      }
      // Build unified resource targets (Venues, Worktrees, Bare-machine static dirs, Codespaces/PR claims)
      const resources = new Map();
      const addRes = (id, item) => {
        if (!resources.has(id)) resources.set(id, item);
        else Object.assign(resources.get(id), item);
      };
      for (const v of (snap.venues || [])) {
        addRes('venue:' + v.venueId, {
          nodeId: 'venue:' + v.venueId,
          kind: v.kind ?? 'venue',
          machineId: v.machineId,
          title: v.metadata?.repo || v.sourceId || v.prefix || v.venueId,
          subtitle: (v.metadata?.branch ? v.metadata.branch + ' · ' : '') + (v.workspace || v.venueId),
          repo: v.metadata?.repo || v.sourceId || v.prefix,
          prefix: v.prefix,
          venue: v,
          dirtyState: v.dirtyState ?? v.metadata?.dirtyState,
          external: ['codespace', 'external'].includes(v.kind),
        });
      }
      for (const c of claims) {
        const isExternal = c.resourceKind === 'codespace' || c.resourceKind === 'pr' || c.resourceKind === 'external';
        const targetId = c.venueId && resources.has('venue:' + c.venueId) ? ('venue:' + c.venueId) : ('claim:' + c.claimId);
        if (resources.has(targetId)) {
          const existing = resources.get(targetId);
          existing.claim = c;
          existing.dirtyState = c.dirtyState;
        } else {
          addRes(targetId, {
            nodeId: targetId,
            kind: c.resourceKind,
            machineId: isExternal ? '__cloud__' : (c.machineId || 'unknown'),
            title: (c.repo || c.resourceId) + ' (' + c.resourceKind + ')',
            subtitle: (c.branch ? c.branch + ' · ' : '') + (c.path || c.resourceId),
            repo: c.repo || c.resourceId,
            prefix: c.metadata?.prefix || c.resourceKind,
            claim: c,
            dirtyState: c.dirtyState,
            external: isExternal,
          });
        }
      }

      // Compute edges: live attachment tendrils + detached ownership tethers
      const edges = [];
      const attachedPairs = new Set();
      for (const a of liveAttachments) {
        const targetNodeId = 'venue:' + a.venueId;
        if (!resources.has(targetNodeId)) continue;
        const v = venuesById.get(a.venueId);
        const health = a.connectivity?.health || (a.status === 'attached' ? 'connected' : 'reconnecting');
        const repoKey = v?.metadata?.repo || v?.sourceId || a.prefix;
        attachedPairs.add(a.sessionId + '->' + targetNodeId);
        edges.push({
          id: 'att:' + a.attachmentId,
          fromNodeId: 'sess:' + a.sessionId,
          toNodeId: targetNodeId,
          kind: health === 'connected' ? 'live' : 'reconnecting',
          color: stableColor(topoColorMode === 'repo' ? repoKey : a.sessionId),
          label: a.prefix + ' (' + health + ')',
          sessionId: a.sessionId,
        });
      }
      for (const c of claims) {
        const targetNodeId = c.venueId && resources.has('venue:' + c.venueId) ? ('venue:' + c.venueId) : ('claim:' + c.claimId);
        if (!resources.has(targetNodeId)) continue;
        if (!c.threadId && attachedPairs.has(c.sessionId + '->' + targetNodeId)) continue;
        const fromId = c.threadId ? ('thread:' + c.threadId) : ('sess:' + c.sessionId);
        edges.push({
          id: 'own:' + c.claimId,
          fromNodeId: fromId,
          toNodeId: targetNodeId,
          kind: 'owned-detached',
          color: '#f778ba',
          label: 'owned (' + (c.dirtyState || c.status) + ')',
          threadId: c.threadId || null,
          sessionId: c.sessionId || null,
        });
      }

      return { ahpSessions, threads, hostsById, venuesById, claims, resources: [...resources.values()], edges };
    }

    function applyHoverIsolation(focusNodeId) {
      const stage = document.getElementById('topo-stage');
      const nodes = stage.querySelectorAll('[data-topo-node]');
      const paths = document.querySelectorAll('#topo-svg .topo-edge');
      if (!focusNodeId) {
        nodes.forEach(n => n.classList.remove('dim', 'lit'));
        paths.forEach(p => p.classList.remove('dim', 'lit'));
        return;
      }
      const relatedNodes = new Set([focusNodeId]);
      const relatedEdges = new Set();
      for (const e of currentTopoEdges) {
        if (e.fromNodeId === focusNodeId || e.toNodeId === focusNodeId) {
          relatedNodes.add(e.fromNodeId);
          relatedNodes.add(e.toNodeId);
          relatedEdges.add(e.id);
        }
      }
      nodes.forEach(n => {
        const nid = n.getAttribute('data-topo-node');
        n.classList.toggle('lit', relatedNodes.has(nid));
        n.classList.toggle('dim', !relatedNodes.has(nid));
      });
      paths.forEach(p => {
        const eid = p.getAttribute('data-edge-id');
        p.classList.toggle('lit', relatedEdges.has(eid));
        p.classList.toggle('dim', !relatedEdges.has(eid));
      });
    }

    function drawTopoTendrils() {
      const svg = document.getElementById('topo-svg');
      const stage = document.getElementById('topo-stage');
      svg.replaceChildren();
      if (!stage || currentTopoEdges.length === 0) return;
      const stageRect = stage.getBoundingClientRect();
      const scrollLeft = stage.scrollLeft;
      const scrollTop = stage.scrollTop;
      svg.setAttribute('width', String(stage.scrollWidth));
      svg.setAttribute('height', String(stage.scrollHeight));

      const ns = 'http://www.w3.org/2000/svg';
      for (const e of currentTopoEdges) {
        const fromEl = stage.querySelector('[data-topo-node="' + CSS.escape(e.fromNodeId) + '"]');
        const toEl = stage.querySelector('[data-topo-node="' + CSS.escape(e.toNodeId) + '"]');
        if (!fromEl || !toEl) continue;
        const fr = fromEl.getBoundingClientRect();
        const tr = toEl.getBoundingClientRect();
        const x1 = fr.right - stageRect.left + scrollLeft;
        const y1 = fr.top + fr.height / 2 - stageRect.top + scrollTop;
        const x2 = tr.left - stageRect.left + scrollLeft;
        const y2 = tr.top + tr.height / 2 - stageRect.top + scrollTop;
        const dx = Math.max(48, Math.abs(x2 - x1) * 0.45);
        const d = x2 >= x1
          ? ('M ' + x1 + ' ' + y1 + ' C ' + (x1 + dx) + ' ' + y1 + ', ' + (x2 - dx) + ' ' + y2 + ', ' + x2 + ' ' + y2)
          : ('M ' + (fr.left - stageRect.left + scrollLeft) + ' ' + y1 + ' C ' + (fr.left - stageRect.left + scrollLeft - dx) + ' ' + y1 + ', ' + (tr.right - stageRect.left + scrollLeft + dx) + ' ' + y2 + ', ' + (tr.right - stageRect.left + scrollLeft) + ' ' + y2);

        const path = document.createElementNS(ns, 'path');
        path.setAttribute('d', d);
        path.setAttribute('class', 'topo-edge');
        path.setAttribute('data-edge-id', e.id);
        path.setAttribute('stroke', e.kind === 'reconnecting' ? '#d29922' : e.color);
        if (e.kind === 'reconnecting') path.setAttribute('stroke-dasharray', '6 4');
        else if (e.kind === 'owned-detached') path.setAttribute('stroke-dasharray', '2 5');
        svg.append(path);
      }
    }

    function makeSessionNode(s) {
      const node = el('div', '', 'entity-pill topo-node');
      node.setAttribute('data-topo-node', 'sess:' + s.sessionId);
      const primaryAtt = (s.attachments || [])[0];
      const accentKey = topoColorMode === 'repo' ? (primaryAtt?.prefix || s.sessionId) : s.sessionId;
      node.style.borderLeftColor = stableColor(accentKey);
      const codename = s.metadata?.codename || '';
      const top = el('div', '', 'ep-top');
      top.append(
        el('span', s.title || codename || ('Session ' + s.sessionId.slice(0, 8))),
        el('span', s.status, 'pill ' + (s.status === 'active' ? 'ok' : (s.status === 'suspended' ? 'warn' : ''))),
      );
      const sub = el('div', '', 'ep-sub');
      sub.style.display = 'flex';
      sub.style.alignItems = 'center';
      sub.style.gap = '6px';
      sub.style.flexWrap = 'wrap';
      if (codename) sub.append(makeCopyPill(codename, codename, 'Copy codename'));
      sub.append(
        makeCopyPill(s.sessionId.slice(0, 8), s.sessionId, 'Copy full Session ID: ' + s.sessionId),
        el('span', ((s.attachments || []).length) + ' live venue(s)'),
      );
      node.append(top, sub);
      node.addEventListener('mouseenter', () => applyHoverIsolation('sess:' + s.sessionId));
      node.addEventListener('mouseleave', () => applyHoverIsolation(null));
      node.addEventListener('click', event => {
        if (event.target.closest('button')) return;
        if (topoMode === 'c') {
          topoFocusSessionId = s.sessionId;
          uiSet('topoFocusSessionId', s.sessionId);
          renderTopology();
        } else {
          selectTab('workbench');
          connectChatSession(s);
        }
      });
      return node;
    }

    function makeResourceNode(r) {
      const node = el('div', '', 'entity-pill topo-node');
      node.setAttribute('data-topo-node', r.nodeId);
      node.style.borderLeftColor = stableColor(r.repo);
      const top = el('div', '', 'ep-top');
      const codename = r.venue?.metadata?.codename || r.claim?.metadata?.codename || '';
      top.append(el('span', r.title + (codename ? (' · ' + codename) : '')));
      const badgeText = r.dirtyState === 'dirty' || r.dirtyState === 'ahead'
        ? ('DIRTY · owned')
        : (r.claim ? (r.dirtyState || 'owned') : r.kind);
      const badgeCls = (r.dirtyState === 'dirty' || r.dirtyState === 'ahead') ? 'bad' : (r.venue?.state === 'claimed' ? 'ok' : 'accent');
      top.append(el('span', badgeText, 'pill ' + badgeCls));
      const idsRow = el('div', '', 'ep-sub');
      idsRow.style.display = 'flex';
      idsRow.style.alignItems = 'center';
      idsRow.style.gap = '6px';
      idsRow.style.flexWrap = 'wrap';
      if (r.venue?.venueId) idsRow.append(makeCopyPill('venue: ' + r.venue.venueId, r.venue.venueId, 'Copy Venue ID'));
      if (r.claim?.claimId) idsRow.append(makeCopyPill('claim: ' + r.claim.claimId, r.claim.claimId, 'Copy Claim ID'));
      if (r.claim?.threadId) idsRow.append(makeCopyPill('thread: ' + r.claim.threadId, r.claim.threadId, 'Copy owning Thread ID'));
      node.append(top, el('div', r.subtitle, 'ep-sub'), idsRow);
      node.addEventListener('mouseenter', () => applyHoverIsolation(r.nodeId));
      node.addEventListener('mouseleave', () => applyHoverIsolation(null));
      return node;
    }

    const claimPrId = claim => claim.metadata?.prId ?? claim.resourceId;
    function makeThreadNode(t, threadClaims) {
      const node = el('div', '', 'entity-pill topo-node thread-node');
      node.setAttribute('data-topo-node', 'thread:' + t.threadId);
      const hasDirty = threadClaims.some(c => c.dirtyState === 'dirty' || c.dirtyState === 'ahead' || c.status === 'requires-settlement');
      node.style.borderLeftColor = hasDirty ? '#f778ba' : '#58a6ff';
      const top = el('div', '', 'ep-top');
      top.append(
        el('span', '🧵 ' + (t.title || t.threadId)),
        el('span', t.status + ' · rev ' + (t.executionRevision || 1), 'pill ' + (hasDirty ? 'bad' : (t.status === 'active' ? 'ok' : ''))),
      );
      const sub = el('div', '', 'ep-sub');
      sub.style.display = 'flex';
      sub.style.alignItems = 'center';
      sub.style.gap = '6px';
      sub.style.flexWrap = 'wrap';
      sub.append(
        makeCopyPill(t.threadId, t.threadId, 'Copy Thread ID'),
        el('span', threadClaims.length + ' open claim(s)'),
        el('span', t.activeSessionId ? ('lease: ' + t.activeSessionId.slice(0, 8)) : 'idle (0 sessions)'),
      );
      node.append(top, sub);
      node.append(fleetUi.linkTask(t.threadId));

      // Inline Thread Obligation Drawer (durable custody survives session retirement & Thread archival)
      const drawer = document.createElement('details');
      drawer.className = 'thread-obligation-drawer';
      drawer.addEventListener('toggle', () => requestAnimationFrame(drawTopoTendrils));
      if (hasDirty) drawer.open = true;
      const summary = document.createElement('summary');
      summary.className = 'ep-sub';
      summary.style.cursor = 'pointer';
      summary.textContent = 'Thread Obligation Drawer (' + threadClaims.length + ' claim(s)' + (t.handback?.summary ? ' · handback ready' : '') + ')';
      drawer.append(summary);

      if (t.handback?.summary) {
        const hb = el('div', 'Handback: ' + t.handback.summary, 'ep-sub');
        hb.style.marginTop = '4px';
        drawer.append(hb);
      }
      if (threadClaims.length === 0) {
        drawer.append(el('div', 'No open resource custody obligations on this Thread.', 'ep-sub'));
      } else {
        for (const c of threadClaims) {
          const row = el('div', '', 'ep-sub');
          row.style.display = 'flex';
          row.style.alignItems = 'center';
          row.style.justifyContent = 'space-between';
          row.style.gap = '6px';
          row.style.marginTop = '4px';
          const resource = c.resourceKind === 'pr' ? claimPrId(c) : c.repo || c.resourceId;
          const lbl = el('span', resource + ' (' + c.resourceKind + ' · ' + c.dirtyState + ')');
          const relBtn = el('button', 'Release', 'small');
          relBtn.type = 'button';
          relBtn.addEventListener('click', async ev => {
            ev.stopPropagation();
            try {
              await rpc('claims.release', { claimId: c.claimId, reason: 'operator-thread-drawer-release' });
              await refresh();
            } catch (err) {
              window.alert('Cannot release claim: ' + err.message);
            }
          });
          row.append(lbl, relBtn);
          drawer.append(row);
        }
      }
      node.append(drawer);
      node.addEventListener('mouseenter', () => applyHoverIsolation('thread:' + t.threadId));
      node.addEventListener('mouseleave', () => applyHoverIsolation(null));
      return node;
    }

    function makeThreadGroup(model, className) {
      const box = el('div', '', className);
      const header = el('div', '', 'machine-hdr');
      header.append(el('span', '🧵 Durable Threads (Custody Owners)'), el('span', model.threads.length + ' thread(s)', 'pill'));
      box.append(header);
      for (const thread of model.threads) {
        box.append(makeThreadNode(thread, model.claims.filter(c => c.threadId === thread.threadId)));
      }
      return box;
    }

    let topologyData = { posts: [], prs: new Map(), queue: [] };
    let topologyRead = 0;
    async function refreshTopologyData() {
      const read = ++topologyRead;
      const current = () => read === topologyRead && activeTab === 'topology';
      if (!activeSnap) return;
      const prIds = activeTopologyClaims(activeSnap).filter(c => c.threadId && c.resourceKind === 'pr').map(claimPrId).filter(Boolean);
      const data = await fleetUi.topologyData(current, prIds);
      if (!current()) return;
      topologyData = data;
      renderTopology();
    }

    function renderPlacementTrees(snap, model) {
      const query = document.getElementById('topo-search').value.trim().toLowerCase().split(/\\s+/u).filter(Boolean);
      const matches = (...parts) => query.every(term => parts.some(part => String(part ?? '').toLowerCase().includes(term)));
      const tree = (name, title) => {
        const col = el('section', '', 'topo-col');
        col.dataset.placementTree = name;
        col.append(el('h2', title, 'topo-col-title'));
        return col;
      };
      const grid = el('div', '', 'topo-split');
      const hosts = tree('sessions', 'Machines / Cloud → Hosts → Live Sessions');
      const venues = tree('venues', 'Machines / Cloud → Venues / Worktrees / Containers');
      const tasks = tree('custody', 'Threads / Tasks → Durable Custody / Claims / Open PRs');
      grid.append(hosts, venues, tasks);

      const bySession = new Map(model.ahpSessions.map(s => [s.sessionId, s]));
      const byVenueNode = new Map(model.resources.map(r => [r.nodeId, r]));
      const posts = new Map(topologyData.posts.filter(p => p.kind === 'thread').map(p => [p.threadId, p]));
      const threads = new Map(model.threads.map(t => [t.threadId, t]));
      const assignments = new Map();
      const addAssignment = (threadId, id, type, recordId) => {
        if (!threadId || !bySession.has(id)) return;
        if (!assignments.has(threadId)) assignments.set(threadId, new Map());
        assignments.get(threadId).set(id, { id, type, recordId });
      };
      for (const [threadId, t] of threads) addAssignment(threadId, t.activeSessionId, 'Active execution lease');
      for (const [threadId, p] of posts) {
        if (!threads.has(threadId)) threads.set(threadId, { ...p, status: p.assignmentStatus });
        addAssignment(threadId, p.assignedSessionId, p.assignmentStatus);
      }
      for (const item of topologyData.queue) {
        if (!['active', 'queued', 'waiting'].includes(item.status)) continue;
        addAssignment(item.threadId, item.sessionId, item.assignmentMode + ' · ' + item.status, item.queueItemId);
        if (item.threadId && !threads.has(item.threadId)) threads.set(item.threadId, { ...item });
      }
      const machineLabels = new Map((snap.machines || []).map(m => [m.machineId, m.displayName || m.label || m.machineId]));
      const machineId = value => value || 'unknown';
      const machineLabel = mid => mid === '__cloud__' ? 'Cloud / External' : 'Machine: ' + (machineLabels.get(mid) || mid);
      function machineGroup(column, mid, groups) {
        if (!groups.has(mid)) {
          const box = el('div', '', 'machine-box' + (mid === '__cloud__' ? ' external' : ''));
          box.append(el('div', machineLabel(mid), 'machine-hdr'));
          groups.set(mid, box);
          column.append(box);
        }
        return groups.get(mid);
      }
      const hostGroups = new Map(), venueGroups = new Map(), hostBoxes = new Map();
      function hostGroup(mid, id, record) {
        const key = mid + ':' + id;
        if (!hostBoxes.has(key)) {
          const box = el('div', '', 'container-box');
          const header = el('div', 'Host: ' + id, 'container-hdr');
          header.append(el('span', record?.guidanceStatus ? 'Guidance: ' + record.guidanceStatus : 'Guidance not reported',
            'pill ' + (record?.guidanceStatus === 'stale' ? 'warn' : '')));
          box.append(header);
          hostBoxes.set(key, box);
          machineGroup(hosts, mid, hostGroups).append(box);
        }
        return hostBoxes.get(key);
      }
      const attachments = model.edges.filter(edge => edge.id.startsWith('att:'));
      const attachmentsBySession = Map.groupBy(attachments, edge => edge.sessionId);
      const attachmentsByVenue = Map.groupBy(attachments, edge => edge.toNodeId);
      const claimsByThread = Map.groupBy(model.claims, claim => claim.threadId);
      const livePaths = new Set(model.resources.filter(r => r.venue?.workspace).map(r => r.machineId + ':' + r.venue.workspace));
      const assetList = (snap.worktrees ?? []).filter(w => !livePaths.has(w.machineId + ':' + w.path)).map(w => ({
        nodeId: 'worktree:' + (w.assetId ?? w.path), machineId: w.machineId, kind: 'worktree',
        title: w.repo || w.repoKey || w.path, subtitle: [w.branch, w.path].filter(Boolean).join(' · '),
        dirtyState: w.dirtyState ?? w.metadata?.dirtyState,
      }));
      const resources = [...model.resources, ...assetList];
      for (const host of (snap.hosts ?? [])) {
        const mid = machineId(host.machineId);
        if (matches(mid, machineLabel(mid), host.hostId, host.guidanceStatus, host.runtime)) hostGroup(mid, host.hostId, host);
      }
      for (const s of model.ahpSessions) {
        const hostId = s.metadata?.hostId || 'unknown';
        const host = model.hostsById.get(hostId);
        const mid = machineId(s.machineId ?? host?.machineId);
        const attached = attachmentsBySession.get(s.sessionId) ?? [];
        if (!matches(mid, machineLabel(mid), hostId, s.sessionId, s.title, s.metadata?.codename, s.status,
          ...attached.map(e => byVenueNode.get(e.toNodeId)?.title))) continue;
        const node = makeSessionNode(s);
        node.append(fleetUi.linkSession(s.sessionId));
        for (const e of attached) node.append(el('div', 'Session ↔ Venue: ' + (byVenueNode.get(e.toNodeId)?.title || e.label)
          + ' · ' + e.label, 'ep-sub'));
        hostGroup(mid, hostId, host).append(node);
      }
      for (const r of resources) {
        const mid = r.external ? '__cloud__' : machineId(r.machineId);
        const attached = attachmentsByVenue.get(r.nodeId) ?? [];
        if (!matches(mid, machineLabel(mid), r.kind, r.title, r.subtitle, r.venue?.venueId, r.dirtyState, r.claim?.status,
          ...attached.map(e => bySession.get(e.sessionId)?.title))) continue;
        const node = makeResourceNode(r);
        node.append(el('div', (r.venue ? venueKindLabel(r.venue) : r.kind)
          + (r.dirtyState ? ' · ' + r.dirtyState : ''), 'ep-sub'));
        for (const e of attached) node.append(fleetUi.linkSession(e.sessionId));
        machineGroup(venues, mid, venueGroups).append(node);
      }
      for (const role of (snap.roles ?? [])) {
        const mid = machineId(role.machineId);
        const name = role.metadata?.containerName ?? role.metadata?.containerId;
        if (!name || !matches(mid, machineLabel(mid), name, role.service, 'container')) continue;
        machineGroup(venues, mid, venueGroups).append(el('div', 'Container: ' + name, 'entity-pill'));
      }
      for (const [id, task] of threads) {
        const claims = claimsByThread.get(id) ?? [];
        const prs = claims.filter(c => c.resourceKind === 'pr').map(claim => {
          const prId = claimPrId(claim);
          const pr = topologyData.prs.get(prId);
          const repo = pr?.repo ?? pr?.repoKey ?? claim.repo;
          return { prId, pr, repo, ref: repo && pr?.number != null ? repo + '#' + pr.number : prId };
        });
        const edges = [...(assignments.get(id)?.values() ?? [])];
        const unattended = posts.get(id)?.assignmentStatus === 'unattended';
        if (!matches(id, task.title, task.status, unattended ? 'unattended' : '',
          ...claims.flatMap(c => [c.repo, c.resourceKind, c.resourceId, c.dirtyState, c.status]),
          ...prs.flatMap(({ prId, pr, repo, ref }) => [prId, pr?.title, repo, ref, pr?.number]),
          ...edges.flatMap(edge => [edge.id, bySession.get(edge.id)?.title, edge.type]))) continue;
        const node = makeThreadNode(task, claims);
        if (unattended) node.append(el('span', 'Unattended', 'pill warn'));
        for (const { pr, ref } of prs) {
          node.append(el('div', 'Open PR: ' + ref + (pr?.title ? ' · ' + pr.title : '')
            + (pr ? ' · ' + (pr.reviewDecision ?? 'Review unknown') + ' · CI: ' + (pr.checksState ?? 'unknown') : ''), 'ep-sub'));
        }
        for (const edge of edges) {
          const target = bySession.get(edge.id);
          node.append(el('div', 'Task ↔ Agent: ' + (target.title || edge.id) + ' · ' + edge.type, 'ep-sub'), fleetUi.linkSession(edge.id));
          currentTopoEdges.push({ id: 'assign:' + (edge.recordId ?? id + ':' + edge.id),
            fromNodeId: 'thread:' + id, toNodeId: 'sess:' + edge.id, kind: 'assignment', color: '#58a6ff' });
        }
        tasks.append(node);
      }
      if (topologyData.incomplete) tasks.append(el('div', 'Some assignment data is unavailable or not in this snapshot.', 'ep-sub'));
      for (const col of [hosts, venues, tasks]) if (col.childElementCount === 1) col.append(el('div', 'No matching records.', 'ep-sub'));
      return grid;
    }

    function renderTopology() {
      const canvas = document.getElementById('topo-canvas');
      if (!activeSnap) { canvas.replaceChildren(el('div', 'Loading fleet topology...', 'pill')); return; }
      const model = buildTopologyModel(activeSnap);
      currentTopoEdges = [...model.edges];

      // Sync Focus Orbit session picker
      const focusSel = document.getElementById('topo-focus-session');
      populateSelect('topo-focus-session', model.ahpSessions, s => (s.title || s.sessionId.slice(0, 8)) + ' (' + s.sessionId.slice(0, 8) + ')', s => s.sessionId);
      if (!topoFocusSessionId || !model.ahpSessions.some(s => s.sessionId === topoFocusSessionId)) {
        topoFocusSessionId = chatSessionId && model.ahpSessions.some(s => s.sessionId === chatSessionId)
          ? chatSessionId
          : (model.ahpSessions[0]?.sessionId || null);
      }
      if (topoFocusSessionId) focusSel.value = topoFocusSessionId;

      document.getElementById('topo-search').hidden = topoMode !== 'b';
      if (topoMode === 'b') {
        canvas.replaceChildren(renderPlacementTrees(activeSnap, model));
      } else if (topoMode === 'a') {
        // DESIGN A: Spatial Machine Swimlanes + Curved SVG Tendrils
        const lanes = el('div', '', 'topo-lanes');
        if (model.threads.length > 0) lanes.append(makeThreadGroup(model, 'machine-box lane-card'));
        const allMachines = new Set([
          ...(activeSnap.hosts || []).map(h => h.machineId),
          ...model.resources.filter(r => !r.external).map(r => r.machineId),
        ]);
        for (const mid of allMachines) {
          const lane = el('div', '', 'machine-box lane-card');
          const mRec = (activeSnap.machines || []).find(m => m.machineId === mid);
          const hdr = el('div', '', 'machine-hdr');
          hdr.append(el('span', '🖥 ' + mid), el('span', mRec?.status || 'online', 'pill ok'));
          lane.append(hdr);

          const mHosts = (activeSnap.hosts || []).filter(h => h.machineId === mid);
          for (const h of mHosts) {
            const cBox = el('div', '', 'container-box');
            cBox.append(el('div', '📦 Container: ' + h.hostId + ' (' + h.harnessMode + ')', 'container-hdr'));
            for (const s of model.ahpSessions.filter(sess => (sess.metadata?.hostId || sess.machineId) === h.hostId)) {
              cBox.append(makeSessionNode(s));
            }
            lane.append(cBox);
          }

          const mResources = model.resources.filter(r => !r.external && r.machineId === mid);
          if (mResources.length > 0) {
            const vBox = el('div', '', 'container-box');
            vBox.append(el('div', '📂 Worktrees & Bare-Machine Venues', 'container-hdr'));
            for (const r of mResources) vBox.append(makeResourceNode(r));
            lane.append(vBox);
          }
          lanes.append(lane);
        }
        const cloudLane = el('div', '', 'machine-box external lane-card');
        cloudLane.append(el('div', '☁ Cloud / External (Codespaces & PRs)', 'machine-hdr'));
        const cloudItems = model.resources.filter(r => r.external);
        if (cloudItems.length === 0) cloudLane.append(el('div', 'External Codespaces & PR claims render in this lane.', 'ep-sub'));
        else for (const r of cloudItems) cloudLane.append(makeResourceNode(r));
        lanes.append(cloudLane);
        canvas.replaceChildren(lanes);
      } else {
        // DESIGN C: Session-Centric Focus Orbit + Unsettled Obligations
        const focused = model.ahpSessions.find(s => s.sessionId === topoFocusSessionId) || model.ahpSessions[0];
        const wrap = el('div', '', 'topo-orbit-wrap');
        const resourcesById = new Map(model.resources.map(resource => [resource.nodeId, resource]));
        const shownTargets = new Set();
        const threadEdges = model.edges.filter(e => e.kind === 'owned-detached' && e.threadId);
        currentTopoEdges = [...threadEdges];
        if (!focused) {
          wrap.append(el('div', 'No active AHP sessions to inspect. Create one in Workspaces & Chat first.', 'pill'));
        } else {
          const grid = el('div', '', 'orbit-grid');
          const hostId = focused.metadata?.hostId || focused.machineId;
          const hostRec = model.hostsById.get(hostId);

          const lineageBox = el('div', '', 'machine-box topo-node');
          lineageBox.setAttribute('data-topo-node', 'host:' + hostId);
          lineageBox.append(
            el('div', '🖥 Machine: ' + (hostRec?.machineId || focused.machineId), 'machine-hdr'),
            el('div', '📦 Container: ' + hostId + ' (' + (hostRec?.runtime || 'podman') + ')', 'ep-sub'),
          );

          const hubCard = el('div', '', 'orbit-hub topo-node');
          hubCard.setAttribute('data-topo-node', 'sess:' + focused.sessionId);
          hubCard.append(
            el('div', focused.title || ('Session ' + focused.sessionId.slice(0, 8)), 'machine-hdr'),
            el('div', focused.sessionId, 'ep-sub'),
          );
          const hubBtns = el('div', '');
          hubBtns.style.display = 'flex';
          hubBtns.style.gap = '8px';
          const openChatBtn = el('button', 'Open Chat', 'primary small');
          openChatBtn.type = 'button';
          openChatBtn.addEventListener('click', () => { selectTab('workbench'); connectChatSession(focused); });
          hubBtns.append(openChatBtn);
          hubCard.append(hubBtns);

          const rightBox = el('div', '', 'topo-col');
          rightBox.append(el('div', 'Live Attached Venues', 'topo-col-title'));
          const liveAtts = (focused.attachments || []).filter(a => a.status === 'attached' || a.status === 'pending');
          if (liveAtts.length === 0) rightBox.append(el('div', 'No live Venues attached.', 'pill warn'));
          for (const a of liveAtts) {
            const nodeId = 'venue:' + a.venueId;
            const r = resourcesById.get(nodeId);
            if (!r || shownTargets.has(nodeId)) continue;
            rightBox.append(makeResourceNode(r));
            shownTargets.add(nodeId);
          }

          currentTopoEdges.push(
            { id: 'lin:' + hostId, fromNodeId: 'host:' + hostId, toNodeId: 'sess:' + focused.sessionId, kind: 'live', color: '#58a6ff', sessionId: focused.sessionId },
            ...model.edges.filter(e => e.sessionId === focused.sessionId && e.kind !== 'owned-detached'),
          );
          grid.append(lineageBox, hubCard, rightBox);
          wrap.append(grid);

          // Owned claims / unsettled obligations drawer directly below orbit
          const sessClaims = model.claims.filter(c => c.sessionId === focused.sessionId);
          const oblBox = el('div', '', 'orbit-obligations');
          oblBox.append(el('div', 'Owned Resources & Settlement Claims (' + sessClaims.length + ')', 'machine-hdr'));
          if (sessClaims.length === 0) {
            oblBox.append(el('div', 'No active resource ownership claims on this session.', 'ep-sub'));
          } else {
            for (const c of sessClaims) {
              const row = el('div', '', 'entity-pill');
              row.style.borderLeftColor = (c.dirtyState === 'dirty' || c.dirtyState === 'ahead') ? '#f85149' : '#3fb950';
              const top = el('div', '', 'ep-top');
              top.append(
                el('span', (c.repo || c.resourceId) + ' (' + c.resourceKind + ')'),
                el('span', c.dirtyState + ' · ' + c.status, 'pill ' + ((c.dirtyState === 'dirty' || c.dirtyState === 'ahead') ? 'bad' : 'ok')),
              );
              const acts = el('div', '');
              acts.style.display = 'flex';
              acts.style.gap = '6px';
              acts.style.marginTop = '4px';
              const relBtn = el('button', 'Release Claim', 'small');
              relBtn.type = 'button';
              relBtn.addEventListener('click', async () => {
                try {
                  await rpc('claims.release', { claimId: c.claimId, reason: 'operator-release' });
                  await refresh();
                } catch (err) {
                  window.alert('Cannot release claim: ' + err.message);
                }
              });
              acts.append(relBtn);
              row.append(top, el('div', (c.branch ? c.branch + ' · ' : '') + (c.path || c.resourceId), 'ep-sub'), acts);
              oblBox.append(row);
            }
          }
          wrap.append(oblBox);
        }
        if (model.threads.length > 0) {
          const group = makeThreadGroup(model, 'machine-box');
          const targets = el('div', '', 'topo-col');
          for (const { toNodeId } of threadEdges) {
            if (shownTargets.has(toNodeId)) continue;
            const target = resourcesById.get(toNodeId);
            if (!target) continue;
            targets.append(makeResourceNode(target));
            shownTargets.add(toNodeId);
          }
          if (targets.childElementCount > 0) {
            targets.prepend(el('div', 'Thread-Owned Resources', 'topo-col-title'));
            const custody = el('div', '', 'orbit-custody');
            custody.append(group, targets);
            wrap.prepend(custody);
          } else {
            wrap.prepend(group);
          }
        }
        canvas.replaceChildren(wrap);
      }

      requestAnimationFrame(() => drawTopoTendrils());
    }

    window.addEventListener('resize', () => { if (activeTab === 'topology') drawTopoTendrils(); });
    document.getElementById('topo-stage').addEventListener('scroll', () => { if (activeTab === 'topology') drawTopoTendrils(); });

    document.getElementById('btn-refresh').addEventListener('click', async () => {
      await refresh();
      if (activeTab === 'forum') selectForumLens(activeLens);
    });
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

    // Restore saved non-secret UI view state + unsent F5 drafts cleanly without mutating server state.
    let autoRefreshTimer = null;
    function scheduleAdaptiveRefresh() {
      clearTimeout(autoRefreshTimer);
      const hasTransient = Boolean(activeSnap?.attachments?.some(a =>
        a.status === 'pending'
        || a.connectivity?.health === 'reconnecting'
        || a.connectivity?.health === 'degraded',
      ));
      const delayMs = hasTransient ? 3000 : 15000;
      autoRefreshTimer = setTimeout(async () => {
        if (!document.hidden) await refresh();
        scheduleAdaptiveRefresh();
      }, delayMs);
    }
    document.addEventListener('visibilitychange', () => {
      updatePrDrawerVisibility();
      if (!document.hidden) refresh();
    });

    restoreCreateDraft();
    const installFleet = ${installFleetUi.toString()};
    const fleetUi = installFleet({
      rpc, el, copyText, session: () => chatSessionId, snapshot: () => activeSnap, navigate: selectTab,
      selectForumLens, selectSession: openWorkspace, renderTopology,
    });
    document.getElementById('topo-mode-b').classList.toggle('active', topoMode === 'b');
    document.getElementById('topo-mode-a').classList.toggle('active', topoMode === 'a');
    document.getElementById('topo-mode-c').classList.toggle('active', topoMode === 'c');
    document.getElementById('topo-focus-session').style.display = topoMode === 'c' ? 'inline-block' : 'none';
    document.getElementById('topo-color-repo').classList.toggle('active', topoColorMode === 'repo');
    document.getElementById('topo-color-session').classList.toggle('active', topoColorMode === 'session');
    function finishStartup() {
      selectTab(activeTab);
      if (!restoredSelectionOnce && activeSnap) {
        restoredSelectionOnce = true;
        const savedSid = uiGet('selectedSessionId', '');
        if (savedSid) {
          const found = (activeSnap.sessions || []).find(s => s.sessionId === savedSid && s.provider === 'ahp');
          if (found) connectChatSession(found);
        }
      }
      scheduleAdaptiveRefresh();
    }
    refresh().then(finishStartup, finishStartup);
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
        const { stream } = await connector.openStream({ service: host.service, role: host.role, machineId: host.machineId,
          ...hostProviderSelector(host) });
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
          ...hostProviderSelector(host),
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
