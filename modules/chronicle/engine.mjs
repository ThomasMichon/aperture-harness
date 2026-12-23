import {
  closeSync, constants as fsConstants, existsSync, fstatSync, lstatSync, openSync,
  readSync, realpathSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';
import {
  CHRONICLE_SCHEMA_VERSION, ChronicleError, DEFAULT_MAX_DIGEST_BYTES,
  DEFAULT_MAX_EVENTS_PER_SESSION, DEFAULT_MAX_RAMPUP_BYTES, DEFAULT_MAX_SESSIONS_PER_LOG,
  assertValidChronicleId,
} from './protocol.mjs';

const SECRET_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----/gu,
  /(["']?Authorization["']?\s*:\s*["']?(?:Bearer|Basic|Token)\s+)[^\s"',;\\}]+/giu,
  /(["']?Cookie["']?\s*:\s*["']?)[^\r\n"'}]+/giu,
  /\b(Bearer\s+)[A-Za-z0-9._~+/-]{16,}=*/giu,
  /\b(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/gu,
];

const OPEN_TASK_STATUSES = new Set(['queued', 'claimed', 'running', 'waiting', 'suspended']);

export function redactSecretsText(text) {
  if (typeof text !== 'string' || !text) return String(text ?? '');
  let out = text;
  out = out.replace(SECRET_PATTERNS[0], '[REDACTED_PRIVATE_KEY]');
  out = out.replace(SECRET_PATTERNS[1], '$1[REDACTED]');
  out = out.replace(SECRET_PATTERNS[2], '$1[REDACTED]');
  out = out.replace(SECRET_PATTERNS[3], '$1[REDACTED]');
  out = out.replace(SECRET_PATTERNS[4], '[REDACTED_TOKEN]');
  return out;
}

function maybeRedact(text, enabled) {
  const s = String(text ?? '');
  return enabled ? redactSecretsText(s) : s;
}

function redactRepoDisplay(rawRepo, enabled) {
  if (!rawRepo) return null;
  let out = String(rawRepo);
  if (enabled) {
    try {
      const parsed = new URL(out);
      if (parsed.username || parsed.password) {
        parsed.username = '';
        parsed.password = '';
        out = parsed.toString();
      }
    } catch { /* Non-URL repo slug (e.g. owner/repo) stays intact. */ }
    out = redactSecretsText(out);
  }
  return out;
}

function clipText(text, maxChars) {
  const s = String(text ?? '');
  if (s.length <= maxChars) return s;
  return `${s.slice(0, Math.max(0, maxChars - 1))}…`;
}

function normalizeTimestamp(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms).toISOString();
}

function isContainedInRoot(realCandidate, realRoot) {
  if (realCandidate === realRoot) return true;
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  return realCandidate.startsWith(prefix);
}

/**
 * Safely reads bounded NDJSON events for a session from configured `:ro` sessionRoots,
 * resolving full realpaths (catching parent-dir symlinks) and opening with O_NOFOLLOW + fstat.
 */
export function readBoundedSessionEvents(sessionId, sessionRoots = [], {
  maxEvents = DEFAULT_MAX_EVENTS_PER_SESSION,
  maxFileBytes = 2 * 1024 * 1024,
  redactSecrets = true,
} = {}) {
  const safeId = assertValidChronicleId(sessionId, 'sessionId');
  const events = [];
  let sourceFile = null;
  let truncated = false;

  for (const root of sessionRoots) {
    const rootDir = resolve(root.containerPath);
    if (!existsSync(rootDir)) continue;
    let realRoot;
    try { realRoot = realpathSync(rootDir); }
    catch { continue; }

    const candidates = [
      join(realRoot, safeId, 'events.jsonl'),
      join(realRoot, `${safeId}.jsonl`),
    ];
    for (const cand of candidates) {
      let realCand;
      try { realCand = realpathSync(cand); }
      catch { continue; }
      if (!isContainedInRoot(realCand, realRoot)) continue;
      let preStat;
      try { preStat = lstatSync(realCand); }
      catch { continue; }
      if (!preStat.isFile()) continue;

      const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0) | (fsConstants.O_NONBLOCK || 0);
      let fd;
      try { fd = openSync(realCand, openFlags); }
      catch { continue; }

      let bytesRead = 0;
      let startOffset = 0;
      let buf;
      let validFile = false;
      try {
        const st = fstatSync(fd);
        let fdContained = true;
        if (process.platform === 'linux') {
          try { fdContained = isContainedInRoot(realpathSync(`/proc/self/fd/${fd}`), realRoot); }
          catch { fdContained = false; }
        } else {
          try { fdContained = isContainedInRoot(realpathSync(realCand), realRoot); }
          catch { fdContained = false; }
        }
        if (st.isFile() && st.ino === preStat.ino && st.dev === preStat.dev && fdContained) {
          startOffset = st.size > maxFileBytes ? st.size - maxFileBytes : 0;
          const readLen = Math.min(st.size, maxFileBytes);
          buf = Buffer.allocUnsafe(readLen);
          while (bytesRead < readLen) {
            const n = readSync(fd, buf, bytesRead, readLen - bytesRead, startOffset + bytesRead);
            if (n <= 0) break;
            bytesRead += n;
          }
          validFile = true;
        }
      } finally {
        closeSync(fd);
      }
      if (!validFile) continue;

      sourceFile = `${root.id}:${safeId}`;
      let boundedRaw = buf.subarray(0, bytesRead).toString('utf8');
      if (startOffset > 0) {
        truncated = true;
        const nl = boundedRaw.indexOf('\n');
        boundedRaw = nl === -1 ? '' : boundedRaw.slice(nl + 1);
      }
      const lines = boundedRaw.split(/\r?\n/u).filter(Boolean);
      const tail = lines.length > maxEvents ? (truncated = true, lines.slice(-maxEvents)) : lines;
      for (const line of tail) {
        try {
          const obj = JSON.parse(line);
          if (!obj || typeof obj !== 'object') continue;
          events.push({
            type: clipText(maybeRedact(obj.type || obj.kind || 'event', redactSecrets), 80),
            timestamp: normalizeTimestamp(obj.timestamp || obj.at || obj.createdAt),
            summary: clipText(
              maybeRedact(
                obj.summary || obj.message || obj.content || obj.text || obj.toolName || '',
                redactSecrets,
              ),
              400,
            ),
            ...(obj.usage && typeof obj.usage === 'object' ? { usage: obj.usage } : {}),
          });
        } catch { /* Skip malformed JSONL lines safely. */ }
      }
      return { events, sourceFile, truncated };
    }
  }
  return { events, sourceFile, truncated };
}

function parseTimeMs(iso) {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : 0;
}

function isLiveLease(lease, nowMs) {
  if (!lease || typeof lease !== 'object' || !lease.expiresAt) return false;
  return parseTimeMs(lease.expiresAt) > nowMs;
}

function taskMatchesSession(t, sessionId) {
  return t.sessionId === sessionId
    || t.claim?.sessionId === sessionId
    || t.claimedBy === sessionId
    || t.ownerSessionId === sessionId
    || t.metadata?.sessionId === sessionId;
}

function taskMatchesMachine(t, machineId) {
  return t.targetMachineId === machineId
    || t.claim?.machineId === machineId
    || t.machineId === machineId;
}

function handoffMatchesSession(h, sessionId) {
  return h.sourceSessionId === sessionId
    || h.claimedBy?.sessionId === sessionId
    || h.fromSessionId === sessionId
    || h.toSessionId === sessionId
    || h.claimedBy === sessionId;
}

function handoffMatchesMachine(h, machineId) {
  return h.sourceMachineId === machineId
    || h.targetMachineId === machineId
    || h.claimedBy?.machineId === machineId;
}

function assetMatchesSession(a, sessionId, session = null) {
  return a.lease?.sessionId === sessionId
    || (session?.worktreeAssetId && a.assetId === session.worktreeAssetId)
    || a.owner === sessionId
    || a.lease?.holder === sessionId;
}

function handoffDisplaySummary(h, redactSecrets) {
  const raw = h.payload?.summary || h.title || h.summary || '';
  return clipText(maybeRedact(raw, redactSecrets), 300);
}

function renderDigestMarkdown(digest) {
  const mdLines = [
    `# Session Digest: ${digest.sessionId}`,
    `- Status: ${digest.session.status}${digest.session.machineId ? ` (${digest.session.machineId})` : ''}`,
    ...(digest.session.title ? [`- Title: ${digest.session.title}`] : []),
    ...(digest.session.activity ? [`- Activity: ${digest.session.activity}`] : []),
    `- Counts: ${digest.counts.tasks} tasks (${digest.counts.openTasks} open), ${digest.counts.handoffs} handoffs, ${digest.counts.assets} assets, ${digest.timeline.length} timeline events`,
  ];
  if (digest.tasks.length) {
    mdLines.push('', '## Tasks', ...digest.tasks.slice(0, 20).map(t => `- [${t.status}] ${t.taskId}: ${t.title}`));
  }
  if (digest.handoffs.length) {
    mdLines.push('', '## Handoffs', ...digest.handoffs.slice(0, 10).map(h => `- [${h.status}] ${h.handoffId}: ${h.summary}`));
  }
  if (digest.assets.length) {
    mdLines.push('', '## Assets', ...digest.assets.slice(0, 20).map(a => `- ${a.machineId}:${a.path}${a.branch ? ` (${a.branch})` : ''}${a.leaseActive ? ' [leased]' : ''}`));
  }
  return mdLines.join('\n');
}

function renderRampUpMarkdown(briefing) {
  const { sessionId, machineId } = briefing.scope;
  const md = [
    `# Ramp-Up Briefing${sessionId ? `: ${sessionId}` : (machineId ? `: ${machineId}` : ' (Fleet)')}`,
    ...(briefing.goal ? [`- Goal: ${briefing.goal}`] : []),
    ...(briefing.currentActivity ? [`- Current activity: ${briefing.currentActivity}`] : []),
    `- Active sessions: ${briefing.activeSessions.length} · Open tasks: ${briefing.openTasks.length} · Pending handoffs: ${briefing.pendingHandoffs.length} · Active leases: ${briefing.activeLeases.length}`,
    '',
    '## Next Actions',
    ...briefing.nextActions.map(a => `- ${a}`),
  ];
  return md.join('\n');
}

function fitResponseToMaxBytes(doc, renderMd, trimOrder, maxBytes, label) {
  doc.markdown = renderMd(doc);
  const measure = () => Buffer.byteLength(JSON.stringify(doc), 'utf8');
  if (measure() <= maxBytes) return doc;

  // Binary-search each trimmable array in O(log N) serializations instead of item-by-item.
  for (const field of trimOrder) {
    if (!Array.isArray(doc[field]) || doc[field].length === 0) continue;
    const orig = doc[field];
    const keepTail = field === 'timeline' || field === 'recentEvents';

    doc[field] = [];
    doc.truncated = true;
    doc.markdown = renderMd(doc);
    if (measure() > maxBytes) {
      // Even clearing this entire section isn't enough; proceed to the next section.
      continue;
    }

    // Binary search for the largest count of items from `orig` that fits within `maxBytes`.
    let lo = 0;
    let hi = orig.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      doc[field] = keepTail ? orig.slice(orig.length - mid) : orig.slice(0, mid);
      doc.markdown = renderMd(doc);
      if (measure() <= maxBytes) lo = mid;
      else hi = mid - 1;
    }
    doc[field] = keepTail ? orig.slice(orig.length - lo) : orig.slice(0, lo);
    doc.markdown = renderMd(doc);
    if (measure() <= maxBytes) return doc;
  }

  // Binary-search markdown length if still over budget.
  if (doc.markdown.length > 0 && measure() > maxBytes) {
    const origMd = doc.markdown;
    doc.truncated = true;
    doc.markdown = '';
    if (measure() <= maxBytes) {
      let lo = 0;
      let hi = origMd.length;
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2);
        doc.markdown = mid < origMd.length ? `${origMd.slice(0, mid)}…` : origMd;
        if (measure() <= maxBytes) lo = mid;
        else hi = mid - 1;
      }
      doc.markdown = lo === 0 ? '' : (lo < origMd.length ? `${origMd.slice(0, lo)}…` : origMd);
    }
  }
  if (measure() > maxBytes) {
    throw new ChronicleError('budget-exceeded', `${label} minimum response exceeds maxBytes (${maxBytes})`);
  }
  return doc;
}

/**
 * Collates a compact, schema-versioned session digest combining Gateway central state
 * (session metadata, linked tasks, handoffs, and leased/owned assets) with optional
 * bounded local JSONL events.
 */
export function collateSessionDigest({
  sessionId,
  state = {},
  localEvents = [],
  sourceFile = null,
  eventsTruncated = false,
  maxBytes = DEFAULT_MAX_DIGEST_BYTES,
  redactSecrets = true,
  nowIso = () => new Date().toISOString(),
} = {}) {
  const safeId = assertValidChronicleId(sessionId, 'sessionId');
  const sessions = Array.isArray(state.sessions) ? state.sessions : [];
  const tasks = Array.isArray(state.tasks) ? state.tasks : [];
  const handoffs = Array.isArray(state.handoffs) ? state.handoffs : [];
  const assets = Array.isArray(state.assets) ? state.assets : [];

  const session = sessions.find(s => s.sessionId === safeId) || null;
  if (!session && localEvents.length === 0) {
    if (state.incomplete) {
      throw new ChronicleError('gateway-incomplete', `Gateway state was truncated before finding session "${safeId}"`);
    }
    throw new ChronicleError('not-found', `Session "${safeId}" not found in Gateway state or mounted session roots`);
  }

  const redactOpt = val => (val === undefined || val === null ? null : maybeRedact(val, redactSecrets));
  const nowMs = parseTimeMs(nowIso());
  const relatedTasks = tasks.filter(t => taskMatchesSession(t, safeId)).map(t => ({
    taskId: maybeRedact(t.taskId, redactSecrets),
    title: clipText(maybeRedact(t.title || t.taskId, redactSecrets), 200),
    status: t.status,
    updatedAt: normalizeTimestamp(t.updatedAt || t.createdAt),
  }));

  const relatedHandoffs = handoffs.filter(h => handoffMatchesSession(h, safeId)).map(h => ({
    handoffId: maybeRedact(h.handoffId, redactSecrets),
    status: h.status,
    sourceSessionId: redactOpt(h.sourceSessionId || h.fromSessionId || null),
    claimedBySessionId: redactOpt(h.claimedBy?.sessionId || h.toSessionId || null),
    summary: handoffDisplaySummary(h, redactSecrets),
    updatedAt: normalizeTimestamp(h.updatedAt || h.createdAt),
  }));

  const relatedAssets = assets.filter(a => assetMatchesSession(a, safeId, session)).map(a => ({
    assetId: maybeRedact(a.assetId, redactSecrets),
    machineId: maybeRedact(a.machineId || '', redactSecrets),
    kind: a.kind || 'worktree',
    path: maybeRedact(a.path || '', redactSecrets),
    repo: redactRepoDisplay(a.repo, redactSecrets),
    branch: a.branch ? maybeRedact(a.branch, redactSecrets) : null,
    leaseActive: isLiveLease(a.lease, nowMs),
  }));

  const timeline = localEvents.map(ev => ({
    type: clipText(maybeRedact(ev.type || 'event', redactSecrets), 80),
    timestamp: normalizeTimestamp(ev.timestamp),
    summary: clipText(maybeRedact(ev.summary || '', redactSecrets), 300),
  }));

  const displaySessionId = maybeRedact(safeId, redactSecrets);
  const digest = {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    generatedAt: nowIso(),
    stateless: true,
    sessionId: displaySessionId,
    session: session
      ? {
        sessionId: maybeRedact(session.sessionId, redactSecrets),
        machineId: redactOpt(session.machineId || null),
        status: session.status || 'unknown',
        provider: (session.provider || session.backend)
          ? clipText(maybeRedact(session.provider || session.backend, redactSecrets), 80)
          : null,
        worktreeAssetId: redactOpt(session.worktreeAssetId || null),
        title: clipText(maybeRedact(session.title || '', redactSecrets), 240),
        activity: clipText(maybeRedact(session.activity || '', redactSecrets), 300),
        createdAt: normalizeTimestamp(session.createdAt),
        updatedAt: normalizeTimestamp(session.updatedAt),
      }
      : { sessionId: displaySessionId, status: 'local-only' },
    counts: {
      tasks: relatedTasks.length,
      openTasks: relatedTasks.filter(t => OPEN_TASK_STATUSES.has(t.status)).length,
      handoffs: relatedHandoffs.length,
      assets: relatedAssets.length,
      events: timeline.length,
    },
    tasks: relatedTasks,
    handoffs: relatedHandoffs,
    assets: relatedAssets,
    timeline,
    sourceFile: redactOpt(sourceFile),
    truncated: Boolean(eventsTruncated),
    ...(state.incomplete ? { incomplete: true, incompleteCollections: state.incompleteCollections || [] } : {}),
    markdown: '',
  };

  return fitResponseToMaxBytes(digest, renderDigestMarkdown, ['timeline', 'assets', 'handoffs', 'tasks'], maxBytes, 'Session digest');
}

/**
 * Builds a compact, factual takeover ramp-up briefing for a target session, machine, or fleet slice.
 */
export function buildRampUpBriefing({
  sessionId = null,
  machineId = null,
  state = {},
  localEvents = [],
  maxBytes = DEFAULT_MAX_RAMPUP_BYTES,
  redactSecrets = true,
  nowIso = () => new Date().toISOString(),
} = {}) {
  const nowMs = parseTimeMs(nowIso());
  const allSessions = Array.isArray(state.sessions) ? state.sessions : [];
  const sessions = allSessions.filter(s => (!sessionId || s.sessionId === sessionId) && (!machineId || s.machineId === machineId));
  const primarySession = sessionId ? sessions[0] || null : null;

  const tasks = (Array.isArray(state.tasks) ? state.tasks : [])
    .filter(t => (!sessionId || taskMatchesSession(t, sessionId))
      && (!machineId || taskMatchesMachine(t, machineId)));
  const handoffs = (Array.isArray(state.handoffs) ? state.handoffs : [])
    .filter(h => (!sessionId || handoffMatchesSession(h, sessionId))
      && (!machineId || handoffMatchesMachine(h, machineId)));
  const assets = (Array.isArray(state.assets) ? state.assets : [])
    .filter(a => (!machineId || a.machineId === machineId)
      && (!sessionId || assetMatchesSession(a, sessionId, primarySession)));

  const redactOpt = val => (val === undefined || val === null ? null : maybeRedact(val, redactSecrets));
  const openTasks = tasks
    .filter(t => OPEN_TASK_STATUSES.has(t.status) || !['completed', 'cancelled', 'failed'].includes(t.status))
    .slice(0, 15)
    .map(t => ({
      taskId: maybeRedact(t.taskId, redactSecrets),
      status: t.status,
      title: clipText(maybeRedact(t.title || t.taskId, redactSecrets), 180),
    }));
  const pendingHandoffs = handoffs
    .filter(h => (h.status === 'pending' || h.status === 'claimed') && (!h.expiresAt || parseTimeMs(h.expiresAt) > nowMs))
    .slice(0, 10)
    .map(h => ({
      handoffId: maybeRedact(h.handoffId, redactSecrets),
      status: h.status,
      summary: handoffDisplaySummary(h, redactSecrets),
      nextSteps: clipText(maybeRedact(h.payload?.nextSteps || '', redactSecrets), 240),
      ...(h.expiresAt ? { expiresAt: normalizeTimestamp(h.expiresAt) } : {}),
    }));
  const activeLeases = assets
    .filter(a => isLiveLease(a.lease, nowMs))
    .slice(0, 15)
    .map(a => ({
      assetId: maybeRedact(a.assetId, redactSecrets),
      machineId: maybeRedact(a.machineId || '', redactSecrets),
      path: maybeRedact(a.path || '', redactSecrets),
      holder: redactOpt(a.lease?.holder || null),
      sessionId: redactOpt(a.lease?.sessionId || null),
      expiresAt: normalizeTimestamp(a.lease?.expiresAt),
    }));

  const nextActions = [];
  for (const h of pendingHandoffs) {
    nextActions.push(`Resume pending handoff ${h.handoffId}${h.nextSteps ? `: ${h.nextSteps}` : ''}`);
  }
  for (const t of openTasks.slice(0, 5)) {
    nextActions.push(`Continue task ${t.taskId} [${t.status}]: ${t.title}`);
  }
  if (nextActions.length === 0) {
    nextActions.push('No pending handoffs or open tasks matched this scope.');
  }

  const recentEvents = localEvents.slice(-10).map(ev => ({
    type: clipText(maybeRedact(ev.type || 'event', redactSecrets), 80),
    timestamp: normalizeTimestamp(ev.timestamp),
    summary: clipText(maybeRedact(ev.summary || '', redactSecrets), 200),
  }));

  const briefing = {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    generatedAt: nowIso(),
    scope: { sessionId: redactOpt(sessionId), machineId: redactOpt(machineId) },
    goal: primarySession?.title ? clipText(maybeRedact(primarySession.title, redactSecrets), 240) : null,
    currentActivity: primarySession?.activity ? clipText(maybeRedact(primarySession.activity, redactSecrets), 240) : null,
    activeSessions: sessions
      .filter(s => s.status !== 'closed')
      .slice(0, 10)
      .map(s => ({
        sessionId: maybeRedact(s.sessionId, redactSecrets),
        machineId: redactOpt(s.machineId || null),
        status: s.status,
        title: clipText(maybeRedact(s.title || '', redactSecrets), 160),
      })),
    openTasks,
    pendingHandoffs,
    activeLeases,
    recentEvents,
    nextActions: nextActions.slice(0, 10),
    truncated: false,
    ...(state.incomplete ? { incomplete: true, incompleteCollections: state.incompleteCollections || [] } : {}),
    markdown: '',
  };

  return fitResponseToMaxBytes(
    briefing,
    renderRampUpMarkdown,
    ['recentEvents', 'activeLeases', 'activeSessions', 'openTasks', 'pendingHandoffs', 'nextActions'],
    maxBytes,
    'Ramp-up briefing',
  );
}

/**
 * Prepares a bounded chronological activity log across Gateway sessions and tasks.
 */
export function prepareActivityLog({
  state = {},
  sinceIso = null,
  machineId = null,
  limit = DEFAULT_MAX_SESSIONS_PER_LOG,
  redactSecrets = true,
  nowIso = () => new Date().toISOString(),
} = {}) {
  const sinceMs = sinceIso ? parseTimeMs(sinceIso) : 0;
  if (sinceIso && sinceMs === 0) {
    throw new ChronicleError('invalid-input', `Invalid sinceIso timestamp: "${sinceIso}"`);
  }
  const cap = Math.max(1, Math.min(500, Number.isInteger(limit) ? limit : DEFAULT_MAX_SESSIONS_PER_LOG));

  const sessions = (Array.isArray(state.sessions) ? state.sessions : [])
    .filter(s => (!machineId || s.machineId === machineId) && parseTimeMs(s.updatedAt || s.createdAt) >= sinceMs)
    .sort((a, b) => parseTimeMs(b.updatedAt || b.createdAt) - parseTimeMs(a.updatedAt || a.createdAt))
    .slice(0, cap)
    .map(s => ({
      sessionId: maybeRedact(s.sessionId, redactSecrets),
      machineId: s.machineId ? maybeRedact(s.machineId, redactSecrets) : null,
      status: s.status,
      title: clipText(maybeRedact(s.title || '', redactSecrets), 200),
      updatedAt: normalizeTimestamp(s.updatedAt || s.createdAt),
    }));

  const tasks = (Array.isArray(state.tasks) ? state.tasks : [])
    .filter(t => (!machineId || taskMatchesMachine(t, machineId)) && parseTimeMs(t.updatedAt || t.createdAt) >= sinceMs)
    .sort((a, b) => parseTimeMs(b.updatedAt || b.createdAt) - parseTimeMs(a.updatedAt || a.createdAt))
    .slice(0, cap)
    .map(t => ({
      taskId: maybeRedact(t.taskId, redactSecrets),
      status: t.status,
      title: clipText(maybeRedact(t.title || t.taskId, redactSecrets), 200),
      updatedAt: normalizeTimestamp(t.updatedAt || t.createdAt),
    }));

  const machines = Array.isArray(state.machines) ? state.machines : [];
  const onlineMachines = machines.filter(m => m.status === 'online').length;

  return {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    generatedAt: nowIso(),
    sinceIso: sinceIso || null,
    machineId: machineId || null,
    ...(state.incomplete ? { incomplete: true, incompleteCollections: state.incompleteCollections || [] } : {}),
    fleetSummary: {
      totalMachines: machines.length,
      onlineMachines,
      sessionsMatched: sessions.length,
      tasksMatched: tasks.length,
    },
    sessions,
    tasks,
  };
}

function normalizeQuotaNumbers(raw, fallbackUnit = 'requests') {
  const used = typeof raw?.used === 'number' && Number.isFinite(raw.used) ? raw.used : null;
  const limit = typeof raw?.limit === 'number' && Number.isFinite(raw.limit) ? raw.limit : null;
  let remaining = typeof raw?.remaining === 'number' && Number.isFinite(raw.remaining) ? raw.remaining : null;
  if (remaining === null && used !== null && limit !== null) {
    remaining = Math.max(0, limit - used);
  }
  const hasEvidence = used !== null || limit !== null || remaining !== null;
  return {
    status: hasEvidence ? 'ok' : 'unavailable',
    unit: typeof raw?.unit === 'string' && raw.unit.trim() ? raw.unit.trim() : fallbackUnit,
    used,
    limit,
    remaining,
    utilizationPct: used !== null && limit !== null && limit > 0
      ? Number(((used / limit) * 100).toFixed(2))
      : null,
    resetAt: typeof raw?.resetAt === 'string' ? raw.resetAt : null,
  };
}

const MAX_QUOTA_PAYLOAD_BYTES = 256 * 1024;

function readBoundedQuotaFile(filePath, maxBytes = MAX_QUOTA_PAYLOAD_BYTES) {
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0) | (fsConstants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = openSync(filePath, openFlags);
  } catch (err) {
    return { ok: false, reason: err?.code === 'ENOENT' ? 'quota-file-not-found' : 'quota-file-unreadable' };
  }
  try {
    let buf;
    let total = 0;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) return { ok: false, reason: 'quota-file-not-regular' };
      if (st.size > maxBytes) return { ok: false, reason: 'quota-file-too-large' };
      const cap = maxBytes + 1;
      buf = Buffer.allocUnsafe(Math.min(st.size + 1, cap));
      while (total < buf.length) {
        const n = readSync(fd, buf, total, buf.length - total, total);
        if (n <= 0) break;
        total += n;
      }
    } catch {
      return { ok: false, reason: 'quota-file-unreadable' };
    }
    if (total > maxBytes) return { ok: false, reason: 'quota-file-too-large' };
    try {
      const parsed = JSON.parse(buf.subarray(0, total).toString('utf8'));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { ok: false, reason: 'quota-file-invalid-json' };
      }
      return { ok: true, data: parsed };
    } catch {
      return { ok: false, reason: 'quota-file-invalid-json' };
    }
  } finally {
    closeSync(fd);
  }
}

async function readBoundedQuotaHttpJson(res, maxBytes = MAX_QUOTA_PAYLOAD_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    let parsed;
    try { parsed = await res.json(); }
    catch { return { ok: false, reason: 'quota-http-invalid-json' }; }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, reason: 'quota-http-invalid-json' };
    }
    if (Buffer.byteLength(JSON.stringify(parsed), 'utf8') > maxBytes) {
      return { ok: false, reason: 'quota-http-response-too-large' };
    }
    return { ok: true, data: parsed };
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const buf = Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        return { ok: false, reason: 'quota-http-response-too-large' };
      }
      chunks.push(buf);
    }
  } catch {
    return { ok: false, reason: 'quota-http-read-failed' };
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, reason: 'quota-http-invalid-json' };
    }
    return { ok: true, data: parsed };
  } catch {
    return { ok: false, reason: 'quota-http-invalid-json' };
  }
}

function unavailableQuotaEntry(prov, reason, observedAt) {
  return {
    providerId: prov.id,
    kind: prov.kind,
    status: 'unavailable',
    reason,
    unit: prov.unit,
    used: null,
    limit: null,
    remaining: null,
    utilizationPct: null,
    resetAt: null,
    observedAt,
  };
}

/**
 * Collects usage and quota snapshots from explicitly configured providers (`static`, `file`, `http`)
 * plus Gateway session usage metadata. Queries providers concurrently under a shared snapshot deadline,
 * enforces HTTPS-only before credential acquisition, and never reports unavailable as zero.
 */
export async function collectQuotaSnapshot({
  providers = [],
  state = {},
  getAuthHeader = null,
  fetchImpl = globalThis.fetch,
  snapshotTimeoutMs = 15_000,
  maxConcurrency = 4,
  nowIso = () => new Date().toISOString(),
} = {}) {
  const observedAt = nowIso();
  const deadlineMs = Date.now() + Math.max(500, Number.isInteger(snapshotTimeoutMs) ? snapshotTimeoutMs : 15_000);

  async function querySingleProvider(prov) {
    if (prov.kind === 'static') {
      const norm = normalizeQuotaNumbers(prov, prov.unit);
      return { providerId: prov.id, kind: 'static', ...norm, observedAt };
    }

    if (prov.kind === 'file') {
      if (typeof prov.path !== 'string' || !prov.path.trim()) {
        return unavailableQuotaEntry(prov, 'quota-file-invalid-path', observedAt);
      }
      const res = readBoundedQuotaFile(prov.path.trim());
      if (!res.ok) return unavailableQuotaEntry(prov, res.reason, observedAt);
      const norm = normalizeQuotaNumbers(res.data, prov.unit);
      return { providerId: prov.id, kind: 'file', ...norm, observedAt };
    }

    if (prov.kind === 'http') {
      if (typeof fetchImpl !== 'function') {
        return unavailableQuotaEntry(prov, 'quota-http-unavailable', observedAt);
      }
      let parsedUrl;
      try { parsedUrl = new URL(String(prov.endpoint || '').trim()); }
      catch { return unavailableQuotaEntry(prov, 'quota-http-invalid-endpoint', observedAt); }
      if (parsedUrl.protocol !== 'https:') {
        return unavailableQuotaEntry(prov, 'quota-http-non-https-refused', observedAt);
      }

      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        return unavailableQuotaEntry(prov, 'quota-snapshot-timeout', observedAt);
      }

      const headers = { accept: 'application/json' };
      if (prov.vaultBindingId && typeof getAuthHeader === 'function') {
        try {
          const auth = await getAuthHeader({ ...prov, endpoint: parsedUrl.toString() }, { timeoutMs: remainingMs });
          if (auth?.headerName && auth?.headerValue) headers[auth.headerName] = auth.headerValue;
        } catch {
          return unavailableQuotaEntry(prov, 'quota-auth-unavailable', observedAt);
        }
      }

      const afterAuthRemainingMs = deadlineMs - Date.now();
      if (afterAuthRemainingMs <= 0) {
        return unavailableQuotaEntry(prov, 'quota-snapshot-timeout', observedAt);
      }
      const effectiveTimeout = Math.min(prov.timeoutMs || 10_000, afterAuthRemainingMs);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), effectiveTimeout);
      timer.unref?.();
      try {
        const res = await fetchImpl(parsedUrl.toString(), {
          method: 'GET',
          headers,
          redirect: 'error',
          signal: controller.signal,
        });
        if (!res.ok) {
          try { await res.body?.cancel?.(); } catch {}
          return unavailableQuotaEntry(prov, `quota-http-${res.status}`, observedAt);
        }
        const parsed = await readBoundedQuotaHttpJson(res);
        if (!parsed.ok) return unavailableQuotaEntry(prov, parsed.reason, observedAt);
        const norm = normalizeQuotaNumbers(parsed.data, prov.unit);
        return { providerId: prov.id, kind: 'http', ...norm, observedAt };
      } catch (err) {
        const reason = err?.name === 'AbortError' ? 'quota-http-timeout' : 'quota-http-request-failed';
        return unavailableQuotaEntry(prov, reason, observedAt);
      } finally {
        clearTimeout(timer);
      }
    }

    return unavailableQuotaEntry(prov, 'quota-unsupported-provider', observedAt);
  }

  const entries = new Array(providers.length);
  if (providers.length > 0) {
    let cursor = 0;
    const workers = Math.max(1, Math.min(maxConcurrency, providers.length));
    await Promise.all(Array.from({ length: workers }, async () => {
      while (cursor < providers.length) {
        const idx = cursor++;
        entries[idx] = await querySingleProvider(providers[idx]);
      }
    }));
  }

  // Aggregate any recorded usage telemetry on Gateway sessions, tracking evidence per counter
  // so missing counters remain `null` while explicit `0` values remain `0`.
  const sessions = Array.isArray(state?.sessions) ? state.sessions : [];
  let sessionsWithUsage = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let totalRequests = 0;
  let hasInputTokens = false;
  let hasOutputTokens = false;
  let hasRequests = false;
  for (const s of sessions) {
    const u = s?.metadata?.usage;
    if (!u || typeof u !== 'object') continue;
    let counted = false;
    if (typeof u.inputTokens === 'number' && Number.isFinite(u.inputTokens)) { totalInputTokens += u.inputTokens; hasInputTokens = true; counted = true; }
    if (typeof u.outputTokens === 'number' && Number.isFinite(u.outputTokens)) { totalOutputTokens += u.outputTokens; hasOutputTokens = true; counted = true; }
    if (typeof u.requests === 'number' && Number.isFinite(u.requests)) { totalRequests += u.requests; hasRequests = true; counted = true; }
    if (counted) sessionsWithUsage += 1;
  }

  const gatewayUsage = state?.gatewayUnavailable
    ? {
      status: 'unavailable',
      reason: 'gateway-state-unavailable',
      sessionsWithUsage: null,
      totalInputTokens: null,
      totalOutputTokens: null,
      totalRequests: null,
    }
    : (sessionsWithUsage > 0
      ? {
        status: state?.incomplete ? 'partial' : 'ok',
        ...(state?.incomplete ? { incomplete: true } : {}),
        sessionsWithUsage,
        totalInputTokens: hasInputTokens ? totalInputTokens : null,
        totalOutputTokens: hasOutputTokens ? totalOutputTokens : null,
        totalRequests: hasRequests ? totalRequests : null,
      }
      : {
        status: 'unavailable',
        ...(state?.incomplete ? { incomplete: true } : {}),
        sessionsWithUsage: 0,
        totalInputTokens: null,
        totalOutputTokens: null,
        totalRequests: null,
      });

  // Compute overall status from BOTH configured quota providers AND Gateway session usage.
  let overallStatus = 'unavailable';
  if (entries.length === 0) {
    overallStatus = gatewayUsage.status;
  } else {
    const provOk = entries.filter(e => e.status === 'ok').length;
    const provAllOk = provOk === entries.length;
    const gwHasData = gatewayUsage.status === 'ok' || gatewayUsage.status === 'partial';
    if (provAllOk && gatewayUsage.status !== 'partial' && !state?.incomplete && !state?.gatewayUnavailable) {
      overallStatus = 'ok';
    } else if (provOk > 0 || gwHasData) {
      overallStatus = 'partial';
    } else {
      overallStatus = 'unavailable';
    }
  }

  return {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    observedAt,
    status: overallStatus,
    providers: entries,
    gatewayUsage,
  };
}
