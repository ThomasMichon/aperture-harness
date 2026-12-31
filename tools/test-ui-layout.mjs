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
const SIXTH_PR = 'github:github.com:example/app#8';
const RETIRED_PR = 'github:github.com:example/archived#9';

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
    { hostId: 'ahp-host-primary', machineId: 'node-beta-wsl', status: 'online', harnessMode: 'ro-slot', guidanceStatus: 'stale' },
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
    { venueId: 'node-alpha', machineId: 'node-alpha', sourceId: 'machine view', kind: 'machine-harness', prefix: 'machine_view' },
    { venueId: 'knowledge-view', machineId: 'node-alpha', sourceId: 'knowledge view', kind: 'knowledge-ro', prefix: 'knowledge_view' },
    { venueId: 'container-view', machineId: 'node-alpha', sourceId: 'test container', kind: 'container', prefix: 'container_view' },
  ],
  worktrees: [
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
      revision: 3,
      updatedAt: '2026-12-29T00:00:00.000Z',
      metadata: { hostId: 'ahp-host-primary', codename: 'cobalt-hinge-1024', sessionUri: 'ahp-session:/sess-demo-0001-abcd-ef01' },
      attachments: [
        { attachmentId: 'att-1', sessionId: 'sess-demo-0001-abcd-ef01', venueId: 'venue-knowledge-repo-crimson-1234',
          prefix: 'knowledge_repo', status: 'attached', connectivity: { health: 'connected' } },
      ],
    },
    { sessionId: 'sess-demo-0002', provider: 'ahp', title: 'Agent for reassignment', status: 'idle',
      machineId: 'node-beta-wsl', metadata: { hostId: 'ahp-host-primary' },
      attachments: ['node-alpha', 'knowledge-view', 'container-view'].map((venueId, i) => ({
        attachmentId: 'att-extra-' + i, sessionId: 'sess-demo-0002', venueId,
        prefix: ['machine_view', 'knowledge_view', 'container_view'][i], status: 'attached',
      })),
    },
  ],
  threads: [
    { threadId: 'thread-layout', title: 't'.repeat(128), status: 'active', executionRevision: 1 },
  ],
  claims: [
    { claimId: 'clm-1', sessionId: 'sess-demo-0001-abcd-ef01', venueId: 'venue-knowledge-repo-crimson-1234', status: 'active', resourceKind: 'worktree' },
    { claimId: 'clm-thread', threadId: 'thread-layout', status: 'requires-settlement', dirtyState: 'dirty', resourceKind: 'pr',
      resourceId: 'pr:' + 'a'.repeat(64), metadata: { prId: 'example-pr' } },
    { claimId: 'clm-sixth', threadId: 'thread-layout', status: 'active', resourceKind: 'pr', metadata: { prId: SIXTH_PR } },
    { claimId: 'clm-retired', threadId: 'thread-retired', status: 'active', resourceKind: 'pr', resourceId: RETIRED_PR },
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
    for (const el of document.querySelectorAll('#view-forum.active .inbox-list, #view-forum.active .inbox-item-title, #view-forum.active .inbox-card-prompt, .fleet-card, .topo-col')) {
      if (!el.getClientRects().length) continue;
      if (el.scrollWidth > el.clientWidth + 1) {
        issues.push({ kind: 'inbox-horizontal-overflow', target: el.className, scrollWidth: el.scrollWidth, clientWidth: el.clientWidth });
      }
    }
    const els = document.querySelectorAll('button, [role="button"], input, select, textarea, .tab');
    for (const el of els) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      if (el.closest('details:not([open])')) continue;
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
      {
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
  let holdOldRequest = false;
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
      if (params.lens === 'automated-routines' && holdOldRequest) {
        holdOldRequest = false;
        oldRequest.resolve();
        await oldResponse.promise;
        result = { items: [item('old-lens', 'Old lens response')], snapshotRev: 2, nextCursor: null };
      } else if (params.lens === 'automated-routines') {
        result = { items: [item('current-lens', 'Current routine'), exception], snapshotRev: 3, nextCursor: null };
      } else if (params.onlySteeringCards && params.limit === 1) {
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
          : params.onlySteeringCards ? cards : [...cards, exception,
            { ...item('thread-projection', 'Routine follow-up'), threadId: 'thread-layout' }];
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
    if (result?.items?.[0]?.itemId === 'old-lens') oldDelivered.resolve();
  });
  return { oldRequest, oldResponse, oldDelivered, pageRequest, finishPage, calls, holdNextRoutineRead() { holdOldRequest = true; } };
}

async function installFleetFixture(page) {
  const sessionId = FIXTURE_SNAPSHOT.sessions[0].sessionId;
  const threadId = FIXTURE_SNAPSHOT.threads[0].threadId;
  const post = { kind: 'thread', id: threadId, threadId, title: 'Routine follow-up',
    assignmentStatus: 'unattended', priority: 80, sourceKind: 'routine',
    requirements: { dedicatedAgent: true, requiredSpecialty: ['Testing'], exitCriteria: ['All checks pass'] } };
  const assignedPost = { kind: 'thread', id: 'thread-assigned', threadId: 'thread-assigned', title: 'Assigned verification',
    assignmentStatus: 'queued', assignedSessionId: sessionId };
  const queue = ['Confirm layout', 'Check fallback', 'Protect controls'].map((title, position) => ({
    queueItemId: 'queue-' + position, title, threadId, sessionId, position, priority: 50, status: 'queued',
    assignmentMode: position === 0 ? 'dedicated' : 'queued', revision: 1,
  }));
  const agent = { sessionId, availability: 'busy', specialties: ['Testing'], activitySummary: 'Checking responsive layouts',
    loadScore: 4, obligations: { openPrs: [{ prId: 'example-pr', repo: 'example/app', number: 7, title: 'Layout update',
      checksState: 'passed', reviewDecision: 'approved' }, ...Array.from({ length: 4 }, (_, i) => ({
      prId: `preview-${i}`, repo: 'example/app', number: i + 1, title: `Open change ${i + 1}`,
    }))], claims: [{ resourceKind: 'worktree', resourceId: 'layout', dirtyState: 'dirty', threadId }],
    pendingSteeringCards: [{ cardId: 'card-agent', title: 'Choose a plan', threadId }] } };
  const centralPrs = new Map([
    [SIXTH_PR, { prId: SIXTH_PR, repo: 'example/app', number: 8, title: 'Beyond agent preview', reviewDecision: 'approved',
      checks: [{ name: 'ci', conclusion: 'success' }] }],
    [RETIRED_PR, { prId: RETIRED_PR, repo: 'example/archived', number: 9, title: 'Retired worker follow-up', reviewDecision: 'review-required',
      checks: [{ name: 'ci', status: 'in_progress' }] }],
  ]);
  const policies = ['instant_answer', 'new_task', 'continue_task'].map(routeKind => ({
    routeKind, approvalMode: 'require_approval', minConfidence: 0.9, revision: 1,
  }));
  const calls = [];
  const assignments = new Map();
  let intake;
  let failNext = false;
  let assignmentFailure;
  let firstSnapshot = true;
  await page.route('**/api/v1/rpc', async route => {
    const { op, params } = route.request().postDataJSON();
    let result;
    switch (op) {
      case 'observatory.snapshot':
        if (firstSnapshot) {
          firstSnapshot = false;
          await new Promise(resolve => setTimeout(resolve, 150));
        }
        result = FIXTURE_SNAPSHOT;
        break;
      case 'intake.submit': {
        if (failNext) {
          failNext = false;
          await route.fulfill({ json: { ok: false, message: 'Router temporarily unavailable' } });
          return;
        }
        await new Promise(resolve => setTimeout(resolve, 120));
        const answer = params.message.startsWith('What');
        intake = { intakeId: answer ? 'intake-answer' : 'intake-task', revision: 1, title: null,
          message: params.message, status: 'awaiting_approval', sourceKind: 'operator',
          requirements: params.message.startsWith('<span') ? { dedicatedAgent: true } : {},
          proposedRoute: { routeKind: answer ? 'instant_answer' : 'new_task', confidence: 0.94,
            rationale: 'The message describes the requested work.', ...(answer ? {} : { proposedAssignmentMode: 'dedicated' }),
            candidates: [{ threadId, title: post.title, score: 0.8 }] } };
        result = intake;
        break;
      }
      case 'intake.decide': {
        assert.equal(params.expectedRevision, intake.revision);
        const finalRoute = params.overrideRoute ?? intake.proposedRoute;
        const task = finalRoute.routeKind !== 'instant_answer';
        intake = { ...intake, revision: 2, finalRoute, status: task ? 'dispatched' : 'approved',
          ...(task ? { resultRef: { threadId } } : {}) };
        result = intake;
        break;
      }
      case 'intake.completeAnswer':
        assert.equal(params.expectedRevision, intake.revision);
        intake = { ...intake, status: 'answered', revision: 3, resultRef: { answerText: params.answerText, staysOutsideTasks: true } };
        result = intake;
        break;
      case 'intake.retryDelivery':
        assert.deepEqual(params, { intakeId: intake.intakeId, expectedRevision: intake.revision });
        intake = { ...intake, status: 'dispatched', revision: intake.revision + 1, resultRef: { threadId } };
        result = intake;
        break;
      case 'intake.get': result = intake; break;
      case 'intake.list': result = { items: intake ? [intake] : [], nextCursor: null }; break;
      case 'intake.tuning.summary': result = { totalDecisions: 3, approvalRate: 2 / 3, overrideRate: 1 / 3,
        dismissed: 0, autoRouted: 0, confusionMatrix: { new_task: { new_task: 1, continue_task: 1 } } }; break;
      case 'intake.tuning.list': result = { decisions: [{ proposedRouteKind: 'new_task', chosenRouteKind: 'new_task', verdict: 'approved' }] }; break;
      case 'intake.tuning.export': result = { schemaVersion: 1, decisions: [] }; break;
      case 'intake.policy.get': result = policies; break;
      case 'intake.policy.set': {
        const policy = policies.find(rule => rule.routeKind === params.routeKind);
        assert.equal(params.expectedRevision, policy.revision);
        Object.assign(policy, params, { revision: policy.revision + 1 });
        result = policy;
        break;
      }
      case 'steward.snapshot': {
        const returned = queue.filter(job => job.status === 'returned').map(job => ({ ...job, kind: 'returned_queue_item',
          id: job.queueItemId, assignmentStatus: 'unattended' }));
        result = { agents: [agent], openPosts: [post, assignedPost, ...returned],
          unattendedPosts: [...(post.assignedSessionId ? [] : [post]), ...returned], nextOffsets: {} };
        break;
      }
      case 'steward.masterAgenda': result = { unattended: post.assignedSessionId ? [] : [post], nextOffsets: {} }; break;
      case 'steward.proposeAssignment': {
        const dedicated = params.requirements?.dedicatedAgent || !params.queueItemId && params.threadId && post.requirements.dedicatedAgent;
        result = { targetSessionId: sessionId, assignmentMode: (params.intakeId && intake.finalRoute?.assignmentMode)
          || (dedicated ? 'dedicated' : 'queued'),
          rationale: 'Matches the required specialty.', specialtyMatches: ['Testing'], candidates: [{ sessionId, loadScore: 4 }] };
        break;
      }
      case 'steward.applyAssignment': {
        const failure = assignmentFailure && (params.queueItemId ?? params.intakeId) === assignmentFailure.id && assignmentFailure.when;
        if (failure) assignmentFailure = null;
        if (failure === 'before') {
          calls.push({ op, params });
          await route.fulfill({ status: 409, json: { ok: false, code: 'invalid-state', message: 'Assignment did not commit' } });
          return;
        }
        if (!assignments.has(params.idempotencyKey)) {
          if (params.queueItemId) {
            const job = queue.find(job => job.queueItemId === params.queueItemId);
            assert.equal(params.expectedRevision, job.revision);
            assert.equal(params.threadId, undefined);
            Object.assign(job, { sessionId: params.sessionId, status: 'queued', revision: job.revision + 1 });
          } else Object.assign(post, { assignmentStatus: params.assignmentMode, assignedSessionId: params.sessionId });
          assignments.set(params.idempotencyKey, params);
        }
        if (failure === 'after') {
          calls.push({ op, params });
          await route.fulfill({ json: { ok: false, message: 'Assignment response lost' } });
          return;
        }
        result = {};
        break;
      }
      case 'steward.updateAgentContext':
        Object.assign(agent, { specialties: params.specialties, activitySummary: params.activitySummary });
        result = { sessionId, revision: params.expectedRevision + 1, specialties: agent.specialties, activitySummary: agent.activitySummary };
        break;
      case 'agents.queue.list':
        result = { items: queue.filter(job => job.status !== 'returned' && (!params.sessionId || job.sessionId === params.sessionId)), nextCursor: null };
        break;
      case 'agents.queue.reorder':
        assert.deepEqual(Object.keys(params.expectedRevisions).sort(), queue.map(job => job.queueItemId).sort());
        for (const job of queue) { job.position = params.orderedItemIds.indexOf(job.queueItemId); job.revision++; }
        result = { items: queue };
        break;
      case 'agents.queue.updateStatus': {
        const job = queue.find(job => job.queueItemId === params.queueItemId);
        Object.assign(job, { status: params.status, revision: job.revision + 1 });
        result = {};
        break;
      }
      case 'forum.threads.get': result = { threadId, title: post.title, conversationStatus: 'open' }; break;
      case 'forum.threads.list': result = [{ threadId, title: post.title, conversationStatus: 'open' }]; break;
      case 'prs.get': {
        assert.ok(centralPrs.has(params.prId), `Unexpected central PR read: ${params.prId}`);
        result = { pr: centralPrs.get(params.prId), claim: null };
        break;
      }
      default: return route.fallback();
    }
    calls.push({ op, params });
    await route.fulfill({ json: { ok: true, result } });
  });
  return { calls, assignments, failSubmit() { failNext = true; }, failAssignment(when, id = 'queue-2') { assignmentFailure = { id, when }; },
    updateIntake(fields) { intake = { ...intake, revision: intake.revision + 1, ...fields }; } };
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
        else if (parsed.op === 'inbox.query') res.end(JSON.stringify({ ok: true, result: { items: [], snapshotRev: 1 } }));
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

  const chatSockets = new Set();
  srv.on('upgrade', (req, socket, head) => {
    const key = req.headers['sec-websocket-key'];
    if (!key || !req.url?.startsWith('/api/v1/hosts/')) {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = computeWebSocketAccept(key);
    chatSockets.add(socket);
    socket.once('close', () => chatSockets.delete(socket));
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
          const errors = [];
          page.on('pageerror', err => { errors.push(err.message); trace(err.stack); });
          page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
          const fleet = await installFleetFixture(page);
          page.setDefaultTimeout(15000);
          if (vp === VIEWPORTS[0]) await page.addInitScript(() => {
            if (!localStorage.getItem('aperture.ui.activeTab')) localStorage.setItem('aperture.ui.activeTab', 'inbox');
          });
          await page.goto(url + (vp === VIEWPORTS[1] ? '#tab=inbox' : ''), { waitUntil: 'domcontentloaded' });
          await page.waitForFunction(() => document.querySelectorAll('#sel-source option').length > 0);
          trace(`${bName}/${vp.name}: loaded`);

          await page.waitForSelector('#view-forum.active');
          assert.equal(await page.evaluate(() => localStorage.getItem('aperture.ui.activeTab')), 'forum');
          await page.getByText('Unattended', { exact: true }).waitFor();
          await page.getByText('Specialty: Testing', { exact: true }).waitFor();
          await page.locator('#forum-results [data-task-id="thread-assigned"]').getByRole('button', { name: 'Open Session' }).waitFor();
          assert.ok(await page.locator('#forum-results [data-task-id="thread-layout"] select[name="agent"]').evaluate(select =>
            [...select.options].some(option => option.value === 'sess-demo-0002')));
          report.push(await auditPage(page, `${bName}/${vp.name}/forum`));
          const message = page.locator('#forum-composer textarea');
          const preview = page.locator('#forum-preview');
          const submit = page.locator('#forum-submit');
          const markup = '<span data-fixture-marker>Inspect the layout</span>';
          await message.fill(markup);
          if (vp === VIEWPORTS[0]) {
            fleet.failSubmit();
            await submit.click();
            await page.getByText('Router temporarily unavailable').waitFor();
            assert.equal(await message.inputValue(), markup);
          }
          await submit.click();
          await page.getByText('Routing…', { exact: true }).waitFor();
          await preview.getByText('Proposed: New Task', { exact: true }).waitFor();
          await preview.getByText('94% confidence', { exact: true }).waitFor();
          await preview.getByText(markup, { exact: true }).waitFor();
          assert.equal(await page.locator('[data-fixture-marker]').count(), 0);
          await preview.getByText('Override route or placement').click();
          await preview.getByLabel('Route', { exact: true }).selectOption('continue_task');
          await preview.getByLabel('Target Task').selectOption('thread-layout');
          report.push(await auditPage(page, `${bName}/${vp.name}/routing-preview`));
          if (shotDir) {
            await preview.scrollIntoViewIfNeeded();
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-forum.png`) });
          }
          await preview.getByLabel('Feedback (optional)').fill('Use the existing task');
          if (vp === VIEWPORTS[0]) {
            await page.click('#btn-inbox-reload');
            await page.locator('#forum-results [data-task-id="thread-layout"]').waitFor();
            assert.equal(await preview.getByLabel('Feedback (optional)').inputValue(), 'Use the existing task');
            assert.equal(await preview.getByLabel('Route', { exact: true }).inputValue(), 'continue_task');
            assert.equal(await page.locator('#forum-results [data-intake-id="intake-task"]').count(), 0);
            await preview.getByLabel('Placement').selectOption('queued');
            await preview.getByLabel('Agent', { exact: true }).selectOption('sess-demo-0002');
            await preview.getByLabel('Allow queue instead of dedicated agent').check();
            fleet.failAssignment('after', 'intake-task');
            await preview.getByRole('button', { name: 'Apply Override' }).click();
            const retry = preview.getByRole('button', { name: 'Retry Placement' });
            await retry.waitFor();
            const agentSelect = preview.getByLabel('Agent', { exact: true });
            assert.equal(await agentSelect.inputValue(), 'sess-demo-0002');
            assert.equal(await agentSelect.isDisabled(), true);
            assert.equal(await preview.getByLabel('Placement').inputValue(), 'queued');
            assert.equal(await preview.getByLabel('Allow queue instead of dedicated agent').isChecked(), true);
            const proposals = fleet.calls.filter(call => call.op === 'steward.proposeAssignment').length;
            await retry.click();
            await retry.waitFor({ state: 'detached' });
            await preview.getByText('Route: Continue Task #thread-layout').waitFor();
            const decision = fleet.calls.find(call => call.op === 'intake.decide').params;
            assert.deepEqual(decision.overrideRoute, { routeKind: 'continue_task', targetThreadId: 'thread-layout',
              assignmentMode: 'queued', operatorOverride: true });
            assert.equal(decision.feedback, 'Use the existing task');
            const [placement, replay] = fleet.calls.filter(call => call.op === 'steward.applyAssignment'
              && call.params.intakeId === 'intake-task').map(call => call.params);
            assert.equal(placement.sessionId, 'sess-demo-0002');
            assert.equal(placement.operatorOverride, true);
            assert.deepEqual(replay, placement);
            assert.equal(fleet.calls.filter(call => call.op === 'steward.proposeAssignment').length, proposals);
          } else {
            await preview.getByRole('button', { name: 'Approve', exact: true }).click();
            await preview.getByText('Route: New Task', { exact: true }).waitFor();
          }
          assert.ok(fleet.calls.some(call => call.op === 'steward.applyAssignment' && call.params.intakeId === 'intake-task'));
          await preview.getByRole('button', { name: 'Open Session' }).click();
          await page.waitForSelector('#view-workbench.active .session-card.selected');
          await page.click('#tab-forum');
          if (vp === VIEWPORTS[0]) {
            await message.fill('What is the status?');
            await submit.click();
            await preview.getByText('Proposed: Instant Answer', { exact: true }).waitFor();
            fleet.updateIntake({ status: 'approved', finalRoute: { routeKind: 'instant_answer' } });
            const refreshed = page.waitForResponse(response => response.request().postDataJSON()?.op === 'intake.list');
            await page.click('#btn-inbox-reload');
            await (await refreshed).finished();
            await preview.getByLabel('Answer to record').fill('Layout is ready.');
            await preview.getByRole('button', { name: 'Complete Answer' }).click();
            await preview.getByText('Layout is ready.', { exact: true }).waitFor();
            assert.equal(await preview.getByRole('button', { name: 'Open Task' }).count(), 0);

            await message.fill('What changes does this task need?');
            await submit.click();
            await preview.getByText('Proposed: Instant Answer', { exact: true }).waitFor();
            await preview.getByText('Override route or placement').click();
            await preview.getByLabel('Route', { exact: true }).selectOption('continue_task');
            await preview.getByLabel('Target Task').selectOption('thread-layout');
            await preview.getByLabel('Agent', { exact: true }).selectOption('sess-demo-0002');
            await preview.getByRole('button', { name: 'Apply Override' }).click();
            await preview.getByText('Route: Continue Task #thread-layout').waitFor();
            const placement = fleet.calls.filter(call => call.op === 'steward.applyAssignment').at(-1).params;
            assert.equal(placement.sessionId, 'sess-demo-0002');
            assert.equal(placement.assignmentMode, 'dedicated');
          }
          await page.locator('#forum-tuning summary').click();
          await page.getByText('3 samples', { exact: true }).waitFor();
          const autoRoute = page.getByLabel('Auto-route Instant Answer');
          assert.equal(await autoRoute.isChecked(), false);
          await autoRoute.check();
          await page.locator('form[data-policy="instant_answer"] button').click();
          await page.waitForSelector('form[data-policy="instant_answer"][data-revision="2"]');
          assert.equal(fleet.calls.find(call => call.op === 'intake.policy.set').params.approvalMode, 'auto_route');
          const download = page.waitForEvent('download');
          await page.getByRole('button', { name: 'Download JSON' }).click();
          assert.equal((await download).suggestedFilename(), 'routing-decisions.json');
          report.push(await auditPage(page, `${bName}/${vp.name}/routing-tuning`));
          if (shotDir) {
            await page.locator('#forum-tuning > summary').scrollIntoViewIfNeeded();
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-tuning.png`) });
          }
          await page.locator('#forum-tuning summary').click();
          await page.click('#lens-global-agenda');
          await page.getByText('Unattended Posts', { exact: true }).waitFor();
          await page.click('#tab-workbench');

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
          await page.locator('#session-list').getByText(/Machine Venue · read-only/u).waitFor();
          await page.locator('.session-card .title').first().click();
          await page.waitForSelector('#chat-shell.active');
          await page.waitForSelector('#btn-chat-send:not([disabled])');
          await page.waitForSelector('#chat-guidance-pill:visible');
          await page.waitForSelector('#btn-reload-guidance:visible');
          await page.waitForSelector('#chat-transcript .msg.assistant');
          if (vp === VIEWPORTS[0]) {
            for (const socket of chatSockets) socket.write(encodeWsFrame(0x8, Buffer.from([0x03, 0xe9])));
            await page.waitForFunction(() => document.getElementById('chat-ws-status').textContent === 'Disconnected');
            await page.locator('.session-card.selected .title').click();
            await page.waitForSelector('#btn-chat-send:not([disabled])');
            await page.waitForSelector('#chat-transcript .msg.assistant');
          }
          await page.locator('#session-steward > summary').click();
          const queue = page.locator('#session-steward-content');
          await queue.getByText('Assigned Follow-Up Queue', { exact: true }).waitFor();
          await queue.getByText('example/app#7 · Layout update · Review: approved · CI: passed').waitFor();
          await queue.getByText('Steering Card: Choose a plan').waitFor();
          await queue.getByText('Edit Agent Context').click();
          report.push(await auditPage(page, `${bName}/${vp.name}/queue-obligations`));
          if (shotDir) {
            await queue.evaluate(node => { node.scrollTop = 0; });
            await page.locator('#session-steward > summary').scrollIntoViewIfNeeded();
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-queue.png`) });
          }
          const job = queue.locator('[data-queue-id="queue-1"]');
          await job.getByRole('button', { name: 'Up', exact: true }).click();
          await job.getByText('Order 1', { exact: true }).waitFor();
          await job.getByRole('button', { name: 'Park', exact: true }).click();
          await job.getByText('waiting', { exact: true }).waitFor();
          await job.getByLabel('Reassign to agent').selectOption('sess-demo-0002');
          const reassignJob = job.getByRole('button', { name: 'Reassign', exact: true });
          fleet.failAssignment('after', 'queue-1');
          await reassignJob.click();
          await page.locator('#session-steward-status').getByText('Assignment response lost').waitFor();
          await reassignJob.click();
          await job.waitFor({ state: 'detached' });
          const reassignments = fleet.calls.filter(call => call.op === 'steward.applyAssignment' && call.params.queueItemId === 'queue-1');
          assert.equal(reassignments.length, 2);
          assert.deepEqual(reassignments[1].params, reassignments[0].params);
          const returningJob = queue.locator('[data-queue-id="queue-2"]');
          await returningJob.getByRole('button', { name: 'Return to Forum', exact: true }).click();
          await returningJob.waitFor({ state: 'detached' });
          await queue.getByText('Edit Agent Context').click();
          await queue.getByLabel('Activity summary / load notes').fill('Ready for another task');
          await queue.getByRole('button', { name: 'Save Agent Context' }).click();
          await queue.getByText('Ready for another task', { exact: true }).waitFor();
          await page.locator('#session-steward > summary').click();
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
          assert.equal(await page.locator('[data-placement-tree]').count(), 3);
          await page.getByText('Task ↔ Agent:', { exact: false }).first().waitFor();
          await page.getByText('Session ↔ Venue:', { exact: false }).first().waitFor();
          const custody = page.locator('[data-placement-tree="custody"]');
          await page.locator('#topo-search').fill('Beyond agent preview example/app#8');
          await custody.getByText('Open PR: example/app#8 · Beyond agent preview · approved · CI: passed', { exact: true }).waitFor();
          await page.locator('#topo-search').fill('Retired worker follow-up 9');
          await custody.getByText('Open PR: example/archived#9 · Retired worker follow-up · review-required · CI: pending', { exact: true }).waitFor();
          assert.equal(await custody.getByRole('button', { name: 'Open Session' }).count(), 0);
          await page.locator('#topo-search').fill('Layout update dirty');
          await custody.getByText('Open PR: example/app#7 · Layout update · approved · CI: passed', { exact: true }).waitFor();
          await page.locator('[data-placement-tree="custody"]').getByRole('button', { name: 'Open Task' }).click();
          await page.locator('#forum-task-focus').getByText('Routine follow-up').waitFor();
          await page.click('#tab-topology');
          await page.locator('#topo-search').fill('');
          await page.locator('[data-placement-tree="sessions"] [data-record-id="sess-demo-0001-abcd-ef01"]').click();
          await page.waitForSelector('#view-workbench.active .session-card.selected');
          await page.click('#tab-topology');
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
          if (shotDir) await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-topology.png`) });
          await page.click('#topo-mode-a');
          await page.waitForSelector(`.topo-lanes ${threadNode}`, { state: 'attached' });
          await assertThreadTitleFits();
          await page.waitForSelector(custodyEdge, { state: 'attached' });
          const beforeToggle = await page.locator(custodyEdge).getAttribute('d');
          const laneObligations = page.locator(`.topo-lanes ${threadNode} .thread-obligation-drawer summary`);
          await laneObligations.click();
          await page.waitForFunction(({ selector, before }) => {
            const after = document.querySelector(selector)?.getAttribute('d');
            return after && after !== before;
          }, { selector: custodyEdge, before: beforeToggle });
          await laneObligations.click();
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
          await page.click('#tab-forum');
          const waitingStatus = ['approved', 'overridden', 'auto_routed', 'approved'][VIEWPORTS.indexOf(vp)];
          fleet.updateIntake({ status: waitingStatus, finalRoute: { routeKind: 'new_task', proposedAssignmentMode: 'dedicated' }, resultRef: null });
          await page.reload({ waitUntil: 'domcontentloaded' });
          const retryDelivery = page.getByRole('button', { name: 'Retry Delivery', exact: true });
          await retryDelivery.click();
          await retryDelivery.waitFor({ state: 'detached' });
          assert.ok(fleet.calls.some(call => call.op === 'intake.retryDelivery'));
          assert.equal(await page.locator('#forum-results [data-intake-id]').count(), 0);
          const returned = page.locator('#forum-results [data-queue-item-id="queue-2"]');
          const reassign = returned.getByRole('button', { name: 'Assign / Route' });
          await reassign.waitFor();
          if (vp === VIEWPORTS[0]) {
            await page.waitForFunction(() => document.querySelectorAll('#sel-source option').length > 0);
            await page.click('#btn-inbox-reload');
            await returned.getByLabel('Agent').selectOption('sess-demo-0002');
            fleet.failAssignment('before');
            await reassign.click();
            await returned.getByText('Assignment did not commit').waitFor();
            const expected409 = errors.findIndex(text => /status of 409/u.test(text));
            if (expected409 >= 0) errors.splice(expected409, 1);
            assert.equal(await returned.getByLabel('Agent').isDisabled(), false);
            assert.equal(await returned.getByLabel('Placement').isDisabled(), false);
            await returned.getByLabel('Agent').selectOption('');
            fleet.failAssignment('after');
            await reassign.click();
            await returned.getByText('Assignment response lost').waitFor();
            assert.equal(await returned.getByLabel('Agent').isDisabled(), true);
            assert.equal(await returned.getByLabel('Placement').isDisabled(), true);
            assert.equal(await returned.getByLabel('Agent').inputValue(), FIXTURE_SNAPSHOT.sessions[0].sessionId);
            assert.equal(await returned.getByLabel('Placement').inputValue(), 'queued');
            await reassign.click();
            await returned.waitFor({ state: 'detached' });
            const requests = fleet.calls.filter(call => call.op === 'steward.applyAssignment' && call.params.queueItemId === 'queue-2')
              .map(call => call.params);
            assert.equal(requests.length, 3);
            assert.notEqual(requests[0].idempotencyKey, requests[1].idempotencyKey);
            assert.equal(requests[0].sessionId, 'sess-demo-0002');
            assert.equal(requests[1].sessionId, FIXTURE_SNAPSHOT.sessions[0].sessionId);
            assert.equal(requests[1].expectedRevision, 3);
            assert.deepEqual(requests[2], requests[1]);
            assert.equal([...fleet.assignments.values()].filter(request => request.queueItemId === 'queue-2').length, 1);
            assert.equal(fleet.calls.filter(call => call.op === 'steward.proposeAssignment' && call.params.queueItemId === 'queue-2').length, 2);
          }
          await page.waitForSelector('#inbox-list .steering-response');
          await page.getByText('Transfer claim check-output before closing.').waitFor();
          assert.equal(await page.locator('#inbox-list').getByText('Routine follow-up', { exact: true }).count(), 0);
          assert.equal(await page.locator('#forum-results').getByText('Routine follow-up', { exact: true }).count(), 1);
          assert.equal(await page.locator('#inbox-list .steering-response').count(), 2);
          report.push(await auditPage(page, `${bName}/${vp.name}/all-inbox`));
          if (shotDir) {
            await page.locator('#inbox-list > :first-child').scrollIntoViewIfNeeded();
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-all-inbox.png`) });
          }
          await page.click('#lens-automated-routines');
          await page.getByText('Transfer claim check-output before closing.').waitFor();
          await page.getByText('Session: worker-checks').waitFor();
          await page.click('#lens-operator-inbox');
          await page.waitForSelector('#inbox-list .steering-response');
          report.push(await auditPage(page, `${bName}/${vp.name}/inbox-steering`));
          if (shotDir && (vp.name === '1280x800' || vp.name === '390x844')) {
            await page.screenshot({ path: join(shotDir, `${bName}-${vp.name}-inbox.png`) });
          }
          if (vp === VIEWPORTS[0]) {
            await page.click('#lens-all');
            await page.selectOption('#inbox-list select', 'plan');
            await page.locator('#inbox-list textarea').first().fill('Try again');
            await page.getByRole('button', { name: 'Submit Response' }).first().click();
            await page.getByText('Could not submit: Answer was rejected').waitFor();
            assert.equal(inbox.calls.some(c => c.op === 'inbox.advanceSteeringTriage'), false);
            await page.locator('#inbox-list textarea').first().fill('Proceed tomorrow');
            await page.getByRole('button', { name: 'Submit Response' }).first().click();
            await page.getByText('Could not advance: Advancement did not commit').waitFor();
            await page.reload({ waitUntil: 'domcontentloaded' });
            await page.getByText('Response saved.').waitFor();
            assert.equal(await page.locator('#inbox-list textarea:visible').count(), 0);
            await page.getByRole('button', { name: 'Continue Triage' }).click();
            await page.getByText('Forum snapshot unavailable: Snapshot query unavailable').waitFor();
            await page.click('#btn-inbox-reload');
            await page.getByText('Could not load the next Steering Card: Card query unavailable').waitFor();
            await page.click('#btn-inbox-reload');
            await page.getByText('The Forum changed during triage. Reload Snapshot to continue.').waitFor();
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

            inbox.holdNextRoutineRead();
            await page.click('#lens-automated-routines');
            await inbox.oldRequest.promise;
            await page.click('#lens-global-agenda');
            await page.click('#lens-automated-routines');
            await page.getByText('Current routine').waitFor();
            const staleResponse = page.waitForResponse(response => response.request().postDataJSON()?.params?.lens === 'automated-routines');
            inbox.oldResponse.resolve();
            await inbox.oldDelivered.promise;
            await (await staleResponse).finished();
            await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
            assert.equal(await page.getByText('Old lens response').count(), 0);
            await page.click('#tab-topology');
            await page.waitForSelector('#view-topology.active');
            await page.click('#tab-forum');
            await page.getByText('Current routine').waitFor();
            assert.equal(await page.getByText('Old lens response').count(), 0);
            assert.equal(await page.locator('#lens-automated-routines.active').count(), 1);
          }
          assert.deepEqual(errors, [], `${bName}/${vp.name}: console or page errors`);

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
