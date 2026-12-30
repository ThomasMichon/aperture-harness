#!/usr/bin/env node
/**
 * Playwright UX layout & alignment validator for Aperture Gateway Web UI (`modules/gateway/web-ui.mjs`).
 *
 * Verifies zero clipping, zero horizontal overflow, and zero button occlusion across desktop,
 * narrow, and mobile viewports in Firefox and Chromium/Edge:
 *   - Page, header, sidebar, and create-drawer horizontal overflow checks
 *   - Viewport and container bounding-box containment for all visible controls
 *   - Button text overflow (`scrollWidth <= clientWidth`)
 *   - Button hit-test occlusion (`document.elementFromPoint` at left, center, right edges)
 *
 * Usage:
 *   node tools/test-ui-layout.mjs [--browsers firefox,msedge] [--screenshots <dir>] [--playwright-path <pkg.json>]
 */
import assert from 'node:assert/strict';
import { existsSync, mkdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeWebSocketAccept, createWsServerFrameParser, encodeWsFrame } from '../modules/gateway/protocol.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (!t.startsWith('--')) continue;
    const eq = t.indexOf('=');
    if (eq !== -1) flags[t.slice(2, eq)] = t.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) { flags[t.slice(2)] = argv[++i]; }
    else flags[t.slice(2)] = true;
  }
  return flags;
}

function loadPlaywright(explicitPath = null) {
  const candidates = [];
  if (explicitPath) candidates.push(resolve(explicitPath));
  if (process.env.PLAYWRIGHT_PATH) candidates.push(resolve(process.env.PLAYWRIGHT_PATH));
  candidates.push(join(REPO_ROOT, 'package.json'));
  if (process.env.APPDATA) {
    candidates.push(join(process.env.APPDATA, 'npm', 'node_modules', '@playwright', 'cli', 'package.json'));
    candidates.push(join(process.env.APPDATA, 'npm', 'node_modules', 'playwright', 'package.json'));
  }
  for (const base of ['/usr/local/lib/node_modules/@playwright/cli/package.json', '/usr/lib/node_modules/@playwright/cli/package.json']) {
    candidates.push(base);
  }
  for (const cand of candidates) {
    if (!existsSync(cand)) continue;
    try {
      const req = createRequire(cand);
      try { return req('playwright'); } catch {}
      try { return req('playwright-core'); } catch {}
    } catch {}
  }
  throw new Error(
    'Playwright not found. Install playwright / @playwright/cli or pass --playwright-path <path-to-package.json> (or set PLAYWRIGHT_PATH).',
  );
}

const FIXTURE_SNAPSHOT = {
  protocol: 'gateway-control/1',
  observedAt: '2026-12-29T00:00:00.000Z',
  summary: { counts: { machines: 4, onlineMachines: 4, hosts: 1, venueSources: 4, venues: 1, sessions: 1, attachments: 1 } },
  machines: [
    { machineId: 'node-alpha', status: 'online', generation: 4, providers: [{ service: 'ssh', role: 'user' }] },
    { machineId: 'node-beta-wsl', status: 'online', generation: 4, providers: [{ service: 'ssh', role: 'user' }, { service: 'vault', role: 'user' }] },
    { machineId: 'workstation-primary', status: 'online', generation: 1, providers: [] },
    { machineId: 'node-edge', status: 'online', generation: 4, providers: [{ service: 'ssh', role: 'user' }] },
  ],
  hosts: [
    { hostId: 'ahp-host-primary', machineId: 'node-beta-wsl', status: 'online', harnessMode: 'ro-slot' },
  ],
  venueSources: [
    { sourceId: 'knowledge-repo', machineId: 'node-beta-wsl', kind: 'worktree-root', repo: 'example-org/knowledge-repo', path: '/srv/repos/knowledge-repo', defaultPrefix: 'knowledge_repo' },
    { sourceId: 'knowledge-repo-replica-long-source-name', machineId: 'node-alpha', kind: 'worktree-root', repo: 'example-org/knowledge-repo-replica-workspace', path: '/srv/repos/knowledge-repo', defaultPrefix: 'knowledge_repo' },
    { sourceId: 'platform-extensions', machineId: 'node-beta-wsl', kind: 'worktree-root', repo: 'example-org/platform-extensions', path: '/srv/repos/platform-extensions', defaultPrefix: 'platform_extensions' },
    { sourceId: 'fleet-overlay-suite', machineId: 'workstation-primary', kind: 'worktree-root', repo: 'example-org/fleet-overlay-suite', path: '/srv/repos/fleet-overlay-suite', defaultPrefix: 'fleet_overlay' },
  ],
  venues: [
    {
      venueId: 'venue-knowledge-repo-crimson-1234',
      machineId: 'node-beta-wsl',
      sourceId: 'knowledge-repo',
      kind: 'dynamic',
      state: 'proved-usable',
      workspace: '/srv/worktrees/knowledge-repo/crimson-1234',
      prefix: 'knowledge_repo',
      metadata: { repo: 'example-org/knowledge-repo', codename: 'crimson-1234', branch: 'feat/ui-layout-audit' },
      tools: ['view', 'edit', 'bash'],
    },
  ],
  assets: [
    { kind: 'worktree', machineId: 'node-beta-wsl', repo: 'example-org/knowledge-repo', branch: 'feat/ui-layout-audit', path: '/srv/worktrees/knowledge-repo/crimson-1234' },
  ],
  sessions: [
    {
      sessionId: 'sess-demo-0001-abcd-ef01',
      provider: 'ahp',
      title: 'Validate Workbench layout alignment across viewports',
      guidanceStatus: 'stale',
      machineId: 'node-beta-wsl',
      status: 'active',
      updatedAt: '2026-12-29T00:00:00.000Z',
      metadata: { hostId: 'ahp-host-primary', codename: 'cobalt-hinge-1024', sessionUri: 'ahp-session:/sess-demo-0001-abcd-ef01' },
      attachments: [
        { attachmentId: 'att-1', sessionId: 'sess-demo-0001-abcd-ef01', venueId: 'venue-knowledge-repo-crimson-1234',
          prefix: 'knowledge_repo', status: 'attached', connectivity: { health: 'connected' } },
      ],
    },
  ],
  threads: [
    { threadId: 'thread-layout', title: 't'.repeat(128), status: 'active', executionRevision: 1 },
  ],
  claims: [
    { claimId: 'clm-1', sessionId: 'sess-demo-0001-abcd-ef01', venueId: 'venue-knowledge-repo-crimson-1234', status: 'active', resourceKind: 'worktree' },
    { claimId: 'clm-thread', threadId: 'thread-layout', status: 'requires-settlement', dirtyState: 'dirty', resourceKind: 'pr', resourceId: 'example-pr' },
    { claimId: 'clm-thread-venue', threadId: 'thread-layout', status: 'active', dirtyState: 'clean', resourceKind: 'worktree',
      resourceId: 'knowledge-repo-worktree', venueId: 'venue-knowledge-repo-crimson-1234' },
  ],
};

const VIEWPORTS = [
  { name: '1440x900', width: 1440, height: 900 },
  { name: '1280x800', width: 1280, height: 800 },
  { name: '1024x768', width: 1024, height: 768 },
  { name: '390x844', width: 390, height: 844 },
];

async function auditPage(page, label) {
  return page.evaluate((lbl) => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const issues = [];
    if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
      issues.push({ kind: 'page-horizontal-overflow', scrollWidth: document.documentElement.scrollWidth, clientWidth: document.documentElement.clientWidth });
    }
    const header = document.querySelector('header');
    const hdrBottom = header ? header.getBoundingClientRect().bottom : 0;
    if (header && header.scrollWidth > header.clientWidth + 1) {
      issues.push({ kind: 'header-horizontal-overflow', scrollWidth: header.scrollWidth, clientWidth: header.clientWidth });
    }
    const sidebar = document.querySelector('aside.sidebar');
    const sbRect = sidebar ? sidebar.getBoundingClientRect() : null;
    if (sidebar && sbRect.width > 0 && sidebar.scrollWidth > sidebar.clientWidth + 1) {
      issues.push({ kind: 'sidebar-horizontal-overflow', scrollWidth: sidebar.scrollWidth, clientWidth: sidebar.clientWidth });
    }
    const drawer = document.querySelector('#form-worktree-session.open');
    const drRect = drawer ? drawer.getBoundingClientRect() : null;
    if (drawer && drRect.width > 0 && drawer.scrollWidth > drawer.clientWidth + 1) {
      issues.push({ kind: 'drawer-horizontal-overflow', scrollWidth: drawer.scrollWidth, clientWidth: drawer.clientWidth });
    }
    for (const el of document.querySelectorAll('#view-inbox.active .inbox-list, #view-inbox.active .inbox-item-title, #view-inbox.active .inbox-card-prompt')) {
      if (el.scrollWidth > el.clientWidth + 1) {
        issues.push({ kind: 'inbox-horizontal-overflow', target: el.className, scrollWidth: el.scrollWidth, clientWidth: el.clientWidth });
      }
    }
    const els = document.querySelectorAll('button, [role="button"], input, select, textarea, .tab');
    for (const el of els) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      if (el.closest('details:not([open])')) continue;
      const isInteractiveButton = el.tagName === 'BUTTON' || el.getAttribute('role') === 'button';
      let r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const id = el.id || el.className || el.tagName;
      const text = (el.innerText || el.value || el.placeholder || '').trim().slice(0, 40);
      const minTop = (header && !header.contains(el)) ? hdrBottom : 0;
      const isOutsideScrollport = (rect) => {
        if (rect.top < minTop || rect.bottom > vh || rect.left < 0 || rect.right > vw) return true;
        for (let anc = el.parentElement; anc && anc !== document.documentElement; anc = anc.parentElement) {
          const ast = getComputedStyle(anc);
          const ar = anc.getBoundingClientRect();
          if ((ast.overflowY === 'auto' || ast.overflowY === 'scroll') && (rect.top < ar.top - 1 || rect.bottom > ar.bottom + 1)) return true;
          if ((ast.overflowX === 'auto' || ast.overflowX === 'scroll') && (rect.left < ar.left - 1 || rect.right > ar.right + 1)) return true;
        }
        return false;
      };
      // Scroll controls into view within both the viewport and any scrollable (`auto`/`scroll`) ancestors
      // before verifying containment and hit-testing, distinguishing scrollable panes from clipping.
      if (isOutsideScrollport(r)) {
        el.scrollIntoView({ block: 'center', inline: 'nearest' });
        r = el.getBoundingClientRect();
      }
      if (r.right > vw + 1 || r.left < -1) {
        issues.push({ kind: 'viewport-x-clip', id, text, rect: { l: Math.round(r.left), r: Math.round(r.right), w: Math.round(r.width) }, vw });
      }
      if (sidebar && sidebar.contains(el) && sbRect && sbRect.width > 0 && r.right > sbRect.right + 1) {
        issues.push({ kind: 'sidebar-x-overflow', id, text, elRight: Math.round(r.right), sbRight: Math.round(sbRect.right) });
      }
      if (drawer && drawer.contains(el) && drRect && drRect.width > 0 && r.right > drRect.right + 1) {
        issues.push({ kind: 'drawer-x-overflow', id, text, elRight: Math.round(r.right), drRight: Math.round(drRect.right) });
      }
      // Verify no clipping (`hidden`/`clip`) or scrollport (`auto`/`scroll`) ancestor clips this control after scrolling into view.
      const CLIP_MODES = new Set(['hidden', 'clip', 'auto', 'scroll']);
      for (let anc = el.parentElement; anc && anc !== document.documentElement; anc = anc.parentElement) {
        const ast = getComputedStyle(anc);
        const ar = anc.getBoundingClientRect();
        if (CLIP_MODES.has(ast.overflowX) && (r.right > ar.right + 1 || r.left < ar.left - 1)) {
          issues.push({ kind: 'ancestor-x-clip', id, text, ancId: anc.id || anc.className || anc.tagName, elRight: Math.round(r.right), ancRight: Math.round(ar.right) });
        }
        if (CLIP_MODES.has(ast.overflowY) && (r.bottom > ar.bottom + 1 || r.top < ar.top - 1)) {
          issues.push({ kind: 'ancestor-y-clip', id, text, ancId: anc.id || anc.className || anc.tagName, elBottom: Math.round(r.bottom), ancBottom: Math.round(ar.bottom) });
        }
      }
      if (el.tagName === 'BUTTON' && el.scrollWidth > el.clientWidth + 2) {
        issues.push({ kind: 'button-text-overflow', id, text, scrollW: el.scrollWidth, clientW: el.clientWidth });
      }
      if (isInteractiveButton) {
        if (r.bottom > vh + 1 || r.top < -1) {
          issues.push({ kind: 'viewport-y-unreachable', id, text, rect: { t: Math.round(r.top), b: Math.round(r.bottom) }, vh });
        } else if (r.left >= 0 && r.right <= vw) {
          const py = r.top + Math.min(r.height / 2, 16);
          for (const [ptName, px] of [
            ['left-edge', Math.min(r.right - 2, r.left + 4)],
            ['center', r.left + r.width / 2],
            ['right-edge', Math.max(r.left + 2, r.right - 4)],
          ]) {
            const hit = document.elementFromPoint(px, py);
            if (hit && hit !== el && !el.contains(hit)) {
              issues.push({ kind: 'button-occluded', ptName, id, text, hitTag: hit.tagName, hitId: hit.id || hit.className });
            }
          }
        }
      }
    }
    return { label: lbl, vw, vh, issueCount: issues.length, issues };
  }, label);
}

async function launchBrowser(pw, name) {
  if (name === 'firefox') return pw.firefox.launch({ headless: true });
  if (name === 'msedge') return pw.chromium.launch({ channel: 'msedge', headless: true, args: ['--disable-gpu', '--disable-crash-reporter'] });
  if (name === 'chromium') return pw.chromium.launch({ headless: true, args: ['--disable-gpu', '--disable-crash-reporter'] });
  throw new Error(`Unsupported browser "${name}" (expected firefox, msedge, or chromium)`);
}

async function installInboxFixture(page) {
  const longUrl = 'https://example.invalid/' + 'x'.repeat(176);
  const cards = [
    { itemId: 'steer-first', cardId: 'card-first', kind: 'steering-card', title: `Review next steps: ${longUrl}`, statusChip: 'Needs answer', priority: 90,
      doc: { prompt: `How should this work proceed? ${longUrl}`, actions: [{ id: 'plan', label: 'Make a plan', requiresText: true }] } },
    { itemId: 'steer-second', cardId: 'card-second', kind: 'steering-card', title: 'Confirm timing', statusChip: 'Needs answer', priority: 85,
      doc: { forumQuestions: [
        { id: 'engine', type: 'single-select', prompt: 'Primary database?', required: true, allowFreeText: true,
          options: [{ value: 'pg', label: 'PostgreSQL' }] },
        { id: 'fallback', type: 'single-select', prompt: 'Fallback database?', required: true, allowFreeText: true,
          options: [{ value: 'sqlite', label: 'SQLite' }] },
      ] } },
  ];
  const exception = {
    itemId: 'routine-exception', kind: 'routine-exception', title: 'Routine custody needs settlement', statusChip: 'Needs action',
    priority: 90, escalated: true, doc: { detail: 'Transfer claim check-output before closing.', sessionId: 'worker-checks' },
  };
  let snapshotRev = 4;
  let loseFirstAdvance = true;
  let prioritizeThreads = false;
  let triageSnapshotDrifts = 0;
  let transientMixedFailure = false;
  let transientCardFailure = false;
  const oldRequest = Promise.withResolvers();
  const oldResponse = Promise.withResolvers();
  const oldDelivered = Promise.withResolvers();
  const pageRequest = Promise.withResolvers();
  const finishPage = Promise.withResolvers();
  const calls = [];
  function item(itemId, title) { return { itemId, title, kind: 'thread', statusChip: 'Open', priority: 40 }; }
  await page.route('**/api/v1/rpc', async route => {
    const { op, params } = route.request().postDataJSON();
    if (!op.startsWith('inbox.')) return route.fallback();
    calls.push({ op, params });
    let result;
    let error;
    if (op === 'inbox.query') {
      if (params.lens === 'global-agenda') {
        oldRequest.resolve();
        await oldResponse.promise;
        result = { items: [item('old-lens', 'Old lens response')], snapshotRev: 2, nextCursor: null };
      } else if (params.lens === 'automated-routines') {
        result = { items: [item('current-lens', 'Current routine')], snapshotRev: 3, nextCursor: null };
      } else if (params.onlySteeringCards) {
        if (transientCardFailure) {
          transientCardFailure = false;
          error = 'Card query unavailable';
        } else if (triageSnapshotDrifts) {
          triageSnapshotDrifts--;
          snapshotRev++;
        }
        result = { items: cards.slice(0, 1), snapshotRev, nextCursor: null };
      } else if (params.cursor) {
        pageRequest.resolve();
        await finishPage.promise;
        result = { items: [item('next-page', 'Next Inbox page')], snapshotRev, nextCursor: null };
      } else {
        if (transientMixedFailure) {
          transientMixedFailure = false;
          error = 'Snapshot query unavailable';
        }
        const items = triageSnapshotDrifts
          ? [{ itemId: 'stale-card', cardId: 'stale-card',
            kind: 'steering-card', title: 'Stale card must not render', statusChip: 'Needs answer', priority: 90 }]
          : prioritizeThreads
          ? Array.from({ length: 25 }, (_, i) => ({ ...item('priority-' + i, 'Priority item ' + i), priority: 99 }))
          : [...cards, exception];
        result = { items, snapshotRev, nextCursor: 'next' };
      }
    } else if (op === 'inbox.answerSteeringCard') {
      if (params.cardId === 'card-second' ? params.answers?.engine !== 'pg' || params.answers?.fallback !== 'External database'
        : params.text !== 'Proceed tomorrow') error = 'Answer was rejected';
      else {
        cards.find(card => card.cardId === params.cardId).answered = true;
        snapshotRev++;
        result = { cardId: params.cardId };
      }
    } else if (op === 'inbox.advanceSteeringTriage') {
      if (loseFirstAdvance) {
        loseFirstAdvance = false;
        error = 'Advancement did not commit';
      } else {
        cards.shift();
        result = { snapshotRev: ++snapshotRev, nextCard: cards[0] };
        prioritizeThreads = true;
        snapshotRev++; // A different Inbox change hides the next card beyond the mixed first page.
        triageSnapshotDrifts = cards.length ? 2 : 1;
        if (cards.length) {
          transientMixedFailure = true;
          transientCardFailure = true;
        }
      }
    }
    await route.fulfill({ json: error ? { ok: false, message: error } : { ok: true, result } });
    if (params.lens === 'global-agenda') oldDelivered.resolve();
  });
  return { oldRequest, oldResponse, oldDelivered, pageRequest, finishPage, calls };
}

async function main() {
  const flags = parseArgs(process.argv.slice(2));
  const pw = loadPlaywright(typeof flags['playwright-path'] === 'string' ? flags['playwright-path'] : null);
  const browserNames = typeof flags.browsers === 'string'
    ? flags.browsers.split(',').map(s => s.trim()).filter(Boolean)
    : ['firefox', 'msedge'];
  const shotDir = typeof flags.screenshots === 'string' ? resolve(flags.screenshots) : null;
  if (shotDir) mkdirSync(shotDir, { recursive: true });

  const html = renderObservatoryHtml({ title: 'Aperture Fleet Observatory', namespace: 'example', authMode: 'sso' });
  const srv = createServer((req, res) => {
    if (req.url === '/ui' || req.url === '/ui/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }
    if (req.url === '/api/v1/rpc' && req.method === 'POST') {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        res.writeHead(200, { 'content-type': 'application/json' });
        if (parsed.op === 'observatory.snapshot') res.end(JSON.stringify({ ok: true, result: FIXTURE_SNAPSHOT }));
        else if (parsed.op === 'prs.list') res.end(JSON.stringify({ ok: true, result: {
          prs: Array.from({ length: 25 }, (_, index) => ({
            prId: `github:github.com:example/app#${index + 1}`, number: index + 1,
            title: `Pull request ${index + 1}`, forgeKind: 'github',
          })),
        } }));
        else if (parsed.op === 'prs.wait') res.end(JSON.stringify({ ok: false, message: 'No live forge in layout fixture' }));
        else res.end(JSON.stringify({ ok: true, result: { checks: [{ target: 'gateway-hub', ok: true, detail: 'Live' }] } }));
      });
      return;
    }
    res.writeHead(204);
    res.end();
  });

  srv.on('upgrade', (req, socket, head) => {
    const key = req.headers['sec-websocket-key'];
    if (!key || !req.url?.startsWith('/api/v1/hosts/')) {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = computeWebSocketAccept(key);
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    const parser = createWsServerFrameParser({
      onMessage(payload) {
        let msg;
        try { msg = JSON.parse(payload.toString('utf8')); } catch { return; }
        if (msg?.id === undefined) return;
        let result = {};
        if (msg.method === 'initialize') {
          result = { protocolVersion: '1.0.0', serverInfo: { name: 'fixture-ahp-host', version: '1.0.0' } };
        } else if (msg.method === 'subscribe') {
          const ch = String(msg.params?.channel || '');
          if (ch.startsWith('ahp-session:/')) {
            const sid = ch.slice('ahp-session:/'.length);
            result = { snapshot: { state: { defaultChat: `ahp-chat:/${sid}/default` } } };
          } else {
            result = {
              snapshot: {
                state: {
                  turns: [
                    {
                      id: 'turn-1',
                      userMessage: { text: 'Inspect the attached worktree and verify responsive alignment.' },
                      responseParts: [
                        { kind: 'markdown', content: 'Worktree attached and verified cleanly across desktop and mobile viewports.' },
                      ],
                    },
                  ],
                },
              },
            };
          }
        }
        const reply = JSON.stringify({ jsonrpc: '2.0', id: msg.id, result });
        socket.write(encodeWsFrame(0x1, Buffer.from(reply, 'utf8')));
      },
      onPing(payload) {
        socket.write(encodeWsFrame(0xA, payload));
      },
      onClose() {
        try { socket.end(); } catch {}
      },
    });
    if (head && head.length) parser(head);
    socket.on('data', parser);
    socket.on('error', () => {});
  });

  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  const url = `http://127.0.0.1:${port}/ui`;

  const verbose = Boolean(flags.verbose);
  const trace = msg => { if (verbose) console.error(`[ui-layout] ${msg}`); };
  const report = [];
  try {
    for (const bName of browserNames) {
      trace(`launch ${bName}`);
      const browser = await launchBrowser(pw, bName);
      trace(`launched ${bName}`);
      try {
        for (const vp of VIEWPORTS) {
          trace(`${bName}/${vp.name}: newContext`);
          const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
          const page = await ctx.newPage();
          page.setDefaultTimeout(15000);
          await page.goto(url, { waitUntil: 'domcontentloaded' });
          await page.waitForFunction(() => document.querySelectorAll('#sel-source option').length > 0);
          trace(`${bName}/${vp.name}: loaded`);

          // 1. Workbench with Create Drawer open
          await page.click('#btn-toggle-create');
          await page.waitForSelector('#form-worktree-session.open');
          report.push(await auditPage(page, `${bName}/${vp.name}/workbench-create-drawer`));
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-create-drawer.png`) });
          }

          // 2. Workbench Create Drawer with Advanced options open
          await page.click('details.adv summary');
          report.push(await auditPage(page, `${bName}/${vp.name}/workbench-create-advanced`));

          // 3. Active Chat Session view (unconditionally require fixture session card & live AHP WebSocket init)
          await page.click('#btn-cancel-create');
          await page.waitForSelector('.session-card');
          await page.locator('.session-card .title').first().click();
          await page.waitForSelector('#chat-shell.active');
          await page.waitForSelector('#btn-chat-send:not([disabled])');
          await page.waitForSelector('#chat-guidance-pill:visible');
          await page.waitForSelector('#btn-reload-guidance:visible');
          await page.waitForSelector('#chat-transcript .msg.assistant');
          report.push(await auditPage(page, `${bName}/${vp.name}/workbench-chat-active`));
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-chat.png`) });
          }
          await page.click('#pr-conversations-drawer summary');
          await page.waitForFunction(() => document.querySelector('#pr-conversations-list')?.children.length === 25);
          const expanded = await auditPage(page, `${bName}/${vp.name}/workbench-pr-drawer`);
          const drawerLayout = await page.evaluate(() => {
            const list = document.querySelector('#pr-conversations-list');
            const transcript = document.querySelector('#chat-transcript');
            const composer = document.querySelector('#form-chat-send').getBoundingClientRect();
            list.scrollTop = list.scrollHeight;
            return {
              scrollable: list.clientHeight > 0 && list.scrollTop > 0,
              transcriptHeight: transcript.getBoundingClientRect().height,
              composerVisible: composer.bottom <= innerHeight + 1,
            };
          });
          if (!drawerLayout.scrollable || drawerLayout.transcriptHeight <= 48 || !drawerLayout.composerVisible) {
            expanded.issues.push({ kind: 'pr-drawer-constrains-chat', ...drawerLayout });
            expanded.issueCount++;
          }
          report.push(expanded);
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-pr-drawer.png`) });
          }
          await page.click('#pr-conversations-drawer summary');

          // 4. Topology tab (Modes B, A, C)
          await page.click('#tab-topology');
          await page.waitForSelector('#view-topology.active');
          const custodyEdge = '#topo-svg path[data-edge-id="own:clm-thread"]';
          await page.waitForSelector(custodyEdge, { state: 'attached' });
          const threadNode = '[data-topo-node="thread:thread-layout"]';
          const assertThreadTitleFits = async () => {
            const fits = await page.locator(`${threadNode} .ep-top > :first-child`).evaluate(title => {
              const header = title.parentElement;
              return title.scrollWidth <= title.clientWidth + 1 && header.scrollWidth <= header.clientWidth + 1;
            });
            if (!fits) throw new Error('Long Thread title overflows its topology header');
          };
          await assertThreadTitleFits();
          report.push(await auditPage(page, `${bName}/${vp.name}/topology-b`));
          await page.click('#topo-mode-a');
          await page.waitForSelector(`.topo-lanes ${threadNode}`, { state: 'attached' });
          await assertThreadTitleFits();
          await page.waitForSelector(custodyEdge, { state: 'attached' });
          const beforeToggle = await page.locator(custodyEdge).getAttribute('d');
          await page.locator('.topo-lanes .thread-obligation-drawer summary').click();
          await page.waitForFunction(({ selector, before }) => {
            const after = document.querySelector(selector)?.getAttribute('d');
            return after && after !== before;
          }, { selector: custodyEdge, before: beforeToggle });
          await page.locator('.topo-lanes .thread-obligation-drawer summary').click();
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-topology-a.png`) });
          }
          report.push(await auditPage(page, `${bName}/${vp.name}/topology-a`));
          await page.click('#topo-mode-c');
          await page.waitForSelector(`.topo-orbit-wrap ${threadNode}`);
          const ownedPr = page.locator('.topo-orbit-wrap [data-topo-node="claim:clm-thread"]');
          const ownedVenue = page.locator('.topo-orbit-wrap [data-topo-node="venue:venue-knowledge-repo-crimson-1234"]');
          const venueCustodyEdge = '#topo-svg path[data-edge-id="own:clm-thread-venue"]';
          const checkOrbitCustody = async () => {
            await ownedPr.waitFor();
            await page.waitForSelector(custodyEdge, { state: 'attached' });
            await page.waitForSelector(venueCustodyEdge, { state: 'attached' });
            if (await ownedVenue.count() !== 1) throw new Error('Focus Orbit must render each Thread-owned Venue once');
          };
          await checkOrbitCustody();
          await page.waitForSelector('#topo-svg path[data-edge-id="att:att-1"]', { state: 'attached' });
          report.push(await auditPage(page, `${bName}/${vp.name}/topology-c`));
          const snapshotRoute = async route => {
            if (route.request().postDataJSON()?.op !== 'observatory.snapshot') return route.fallback();
            return route.fulfill({ json: { ok: true, result: { ...FIXTURE_SNAPSHOT, sessions: [] } } });
          };
          await page.route('**/api/v1/rpc', snapshotRoute);
          await page.click('#btn-refresh');
          await page.getByText('No active AHP sessions to inspect.', { exact: false }).waitFor();
          await checkOrbitCustody();
          await page.waitForSelector('#topo-svg path[data-edge-id="att:att-1"]', { state: 'detached' });
          await assertThreadTitleFits();
          const drawer = page.locator(`.topo-orbit-wrap ${threadNode} .thread-obligation-drawer`);
          if (!await drawer.evaluate(details => details.open)) await drawer.locator('summary').click();
          await drawer.getByText('example-pr', { exact: false }).waitFor();
          report.push(await auditPage(page, `${bName}/${vp.name}/topology-c-retired`));
          if (shotDir && vp.name === '390x844') await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-topology-c-retired.png`) });
          await page.unroute('**/api/v1/rpc', snapshotRoute);

          // 5. Fleet Observatory tab
          await page.click('#tab-observatory');
          await page.waitForSelector('#view-observatory.active');
          report.push(await auditPage(page, `${bName}/${vp.name}/observatory`));
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-observatory.png`) });
          }

          const inbox = await installInboxFixture(page);
          await page.click('#tab-inbox');
          await page.waitForSelector('#view-inbox .steering-response');
          await page.getByText('Transfer claim check-output before closing.').waitFor();
          await page.getByText('Session: worker-checks').waitFor();
          report.push(await auditPage(page, `${bName}/${vp.name}/inbox-steering`));
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-inbox.png`) });
          }
          if (vp === VIEWPORTS[0]) {
            await page.selectOption('#view-inbox select', 'plan');
            await page.locator('#view-inbox textarea').first().fill('Try again');
            await page.getByRole('button', { name: 'Submit Response' }).first().click();
            await page.getByText('Could not submit: Answer was rejected').waitFor();
            assert.equal(inbox.calls.some(c => c.op === 'inbox.advanceSteeringTriage'), false);
            await page.locator('#view-inbox textarea').first().fill('Proceed tomorrow');
            await page.getByRole('button', { name: 'Submit Response' }).first().click();
            await page.getByText('Could not advance: Advancement did not commit').waitFor();
            await page.reload({ waitUntil: 'domcontentloaded' });
            await page.getByText('Response saved.').waitFor();
            assert.equal(await page.locator('#view-inbox textarea:visible').count(), 0);
            await page.getByRole('button', { name: 'Continue Triage' }).click();
            await page.getByText('Inbox unavailable: Snapshot query unavailable').waitFor();
            await page.click('#btn-inbox-reload');
            await page.getByText('Could not load the next Steering Card: Card query unavailable').waitFor();
            await page.click('#btn-inbox-reload');
            await page.getByText('The Inbox changed during triage. Reload Snapshot to continue.').waitFor();
            assert.equal(await page.getByText('Stale card must not render').count(), 0);
            assert.equal(await page.getByText('Confirm timing').count(), 0);
            assert.equal(await page.locator('#btn-inbox-more').isVisible(), false);
            assert.equal(await page.locator('#inbox-snapshot-rev').textContent(), '—');
            await page.click('#btn-inbox-reload');
            await page.getByText('Review next steps').waitFor({ state: 'detached' });
            await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Primary database?');
            await page.getByText('Confirm timing').waitFor();
            assert.deepEqual(inbox.calls.find(c => c.op === 'inbox.advanceSteeringTriage')?.params, { answeredCardId: 'card-first' });
            assert.equal(await page.locator('#inbox-snapshot-rev').textContent(), 'rev 9');
            assert.equal(inbox.calls.filter(c => c.op === 'inbox.answerSteeringCard' && c.params.cardId === 'card-first').length, 2);
            assert.ok(inbox.calls.some(c => c.op === 'inbox.query' && c.params.onlySteeringCards && c.params.limit === 1));
            await page.getByLabel('Primary database?', { exact: true }).selectOption({ label: 'PostgreSQL' });
            assert.equal(await page.getByLabel('Other answer for Primary database?').isVisible(), false);
            await page.getByLabel('Fallback database?', { exact: true }).selectOption({ label: 'Enter another answer' });
            await page.getByLabel('Other answer for Fallback database?').fill('External database');
            await page.getByRole('button', { name: 'Submit Response' }).click();
            await page.getByText('Confirm timing').waitFor({ state: 'detached' });
            assert.deepEqual(inbox.calls.find(c => c.op === 'inbox.answerSteeringCard' && c.params.cardId === 'card-second')?.params.answers,
              { engine: 'pg', fallback: 'External database' });
            await page.waitForFunction(() => document.activeElement?.id === 'btn-inbox-reload');

            await page.click('#btn-inbox-more');
            await inbox.pageRequest.promise;
            await page.dispatchEvent('#btn-inbox-more', 'click');
            inbox.finishPage.resolve();
            await page.getByText('Next Inbox page').waitFor();
            assert.equal(inbox.calls.filter(c => c.op === 'inbox.query' && c.params.cursor).length, 1);

            await page.click('#lens-global-agenda');
            await inbox.oldRequest.promise;
            await page.click('#lens-automated-routines');
            await page.getByText('Current routine').waitFor();
            const staleResponse = page.waitForResponse(response => response.request().postDataJSON()?.params?.lens === 'global-agenda');
            inbox.oldResponse.resolve();
            await inbox.oldDelivered.promise;
            await (await staleResponse).finished();
            await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
            assert.equal(await page.getByText('Old lens response').count(), 0);
            await page.click('#lens-fleet-topology');
            await page.waitForSelector('#view-topology.active');
            await page.click('#tab-inbox');
            await page.getByText('Current routine').waitFor();
            assert.equal(await page.getByText('Old lens response').count(), 0);
            assert.equal(await page.locator('#lens-automated-routines.active').count(), 1);
          }

          trace(`${bName}/${vp.name}: closing ctx`);
          await Promise.race([page.close().catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
          await Promise.race([ctx.close().catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
          trace(`${bName}/${vp.name}: closed ctx`);
        }
      } finally {
        trace(`closing ${bName}`);
        await Promise.race([browser.close().catch(() => {}), new Promise(r => setTimeout(r, 3000))]);
        trace(`closed ${bName}`);
      }
    }
  } finally {
    srv.closeAllConnections();
    srv.close();
  }

  const withIssues = report.filter(r => r.issueCount > 0);
  console.log(JSON.stringify({
    passed: withIssues.length === 0,
    scenariosChecked: report.length,
    scenariosWithIssues: withIssues.length,
    browsers: browserNames,
    viewports: VIEWPORTS.map(v => v.name),
    ...(shotDir ? { screenshots: shotDir } : {}),
    issues: withIssues,
  }, null, 2));
  process.exit(withIssues.length === 0 ? 0 : 1);
}

main().catch(err => {
  console.error(err?.stack || err?.message || String(err));
  process.exit(1);
});
