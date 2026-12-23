import { closeSync, existsSync, lstatSync, openSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import {
  CHRONICLE_SCHEMA_VERSION, ChronicleError, DEFAULT_MAX_DIGEST_BYTES,
  DEFAULT_MAX_EVENTS_PER_SESSION, DEFAULT_MAX_RAMPUP_BYTES, DEFAULT_MAX_SESSIONS_PER_LOG,
  assertValidChronicleId,
} from './protocol.mjs';

const SECRET_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----/gu,
  /(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s"',;]+/giu,
  /(Cookie\s*:\s*)[^\r\n]+/giu,
  /\b(Bearer\s+)[A-Za-z0-9._~+/-]{16,}=*/gu,
  /\b(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/gu,
];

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

function clipText(text, maxChars) {
  const s = String(text ?? '');
  if (s.length <= maxChars) return s;
  return `${s.slice(0, Math.max(0, maxChars - 1))}…`;
}

function isContainedInRoot(realCandidate, realRoot) {
  if (realCandidate === realRoot) return true;
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  return realCandidate.startsWith(prefix);
}

/**
 * Safely reads bounded NDJSON events for a session from configured `:ro` sessionRoots,
 * enforcing path containment and byte/event caps without ever escaping the mounted root.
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
      if (!existsSync(cand)) continue;
      let lst;
      try { lst = lstatSync(cand); }
      catch { continue; }
      if (lst.isSymbolicLink()) {
        let target;
        try { target = realpathSync(cand); }
        catch { continue; }
        if (!isContainedInRoot(target, realRoot)) continue;
      }
      let st;
      try { st = statSync(cand); }
      catch { continue; }
      if (!st.isFile()) continue;

      sourceFile = `${root.id}:${safeId}`;
      const startOffset = st.size > maxFileBytes ? st.size - maxFileBytes : 0;
      const readLen = Math.min(st.size, maxFileBytes);
      const buf = Buffer.allocUnsafe(readLen);
      const fd = openSync(cand, 'r');
      let bytesRead = 0;
      try {
        while (bytesRead < readLen) {
          const n = readSync(fd, buf, bytesRead, readLen - bytesRead, startOffset + bytesRead);
          if (n <= 0) break;
          bytesRead += n;
        }
      } finally {
        closeSync(fd);
      }
      let boundedRaw = buf.subarray(0, bytesRead).toString('utf8');
      if (startOffset > 0) {
        truncated = true;
        // Drop potentially partial first line when seeking into the tail of a large file.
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
            type: String(obj.type || obj.kind || 'event'),
            timestamp: obj.timestamp || obj.at || obj.createdAt || null,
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
    throw new ChronicleError('not-found', `Session "${safeId}" not found in Gateway state or mounted session roots`);
  }

  const nowMs = parseTimeMs(nowIso());
  const relatedTasks = tasks.filter(t =>
    t.sessionId === safeId
    || t.claimedBy === safeId
    || t.ownerSessionId === safeId
    || t.metadata?.sessionId === safeId,
  ).map(t => ({
    taskId: t.taskId,
    title: clipText(maybeRedact(t.title || t.taskId, redactSecrets), 200),
    status: t.status,
    updatedAt: t.updatedAt || t.createdAt || null,
  }));

  const relatedHandoffs = handoffs.filter(h =>
    h.fromSessionId === safeId || h.toSessionId === safeId || h.claimedBy === safeId,
  ).map(h => ({
    handoffId: h.handoffId,
    status: h.status,
    fromSessionId: h.fromSessionId || null,
    toSessionId: h.toSessionId || null,
    summary: clipText(maybeRedact(h.summary || '', redactSecrets), 300),
    updatedAt: h.updatedAt || h.createdAt || null,
  }));

  const relatedAssets = assets.filter(a =>
    a.owner === safeId
    || a.lease?.holder === safeId
    || (session?.machineId && a.machineId === session.machineId && a.lease?.holder === session.sessionId),
  ).map(a => ({
    assetId: a.assetId,
    machineId: a.machineId,
    kind: a.kind || 'worktree',
    path: a.path,
    repo: a.repo || null,
    branch: a.branch || null,
    leaseActive: isLiveLease(a.lease, nowMs),
  }));

  const timeline = localEvents.map(ev => ({
    type: ev.type,
    timestamp: ev.timestamp || null,
    summary: clipText(maybeRedact(ev.summary || '', redactSecrets), 300),
  }));

  const digest = {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    generatedAt: nowIso(),
    stateless: true,
    sessionId: safeId,
    session: session
      ? {
        sessionId: session.sessionId,
        machineId: session.machineId || null,
        status: session.status || 'unknown',
        backend: session.backend || null,
        title: clipText(maybeRedact(session.title || '', redactSecrets), 240),
        activity: clipText(maybeRedact(session.activity || '', redactSecrets), 300),
        createdAt: session.createdAt || null,
        updatedAt: session.updatedAt || null,
      }
      : { sessionId: safeId, status: 'local-only' },
    counts: {
      tasks: relatedTasks.length,
      openTasks: relatedTasks.filter(t => ['queued', 'claimed', 'running', 'suspended'].includes(t.status)).length,
      handoffs: relatedHandoffs.length,
      assets: relatedAssets.length,
      events: timeline.length,
    },
    tasks: relatedTasks,
    handoffs: relatedHandoffs,
    assets: relatedAssets,
    timeline,
    sourceFile,
    truncated: Boolean(eventsTruncated),
  };

  // Enforce hard byte budget on returned digest by dropping oldest timeline entries first.
  while (digest.timeline.length > 0 && Buffer.byteLength(JSON.stringify(digest), 'utf8') > maxBytes) {
    digest.timeline.shift();
    digest.truncated = true;
  }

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
  digest.markdown = mdLines.join('\n');
  return digest;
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
  const sessions = (Array.isArray(state.sessions) ? state.sessions : [])
    .filter(s => (!sessionId || s.sessionId === sessionId) && (!machineId || s.machineId === machineId));
  const tasks = (Array.isArray(state.tasks) ? state.tasks : [])
    .filter(t => (!sessionId || t.sessionId === sessionId || t.claimedBy === sessionId || t.ownerSessionId === sessionId)
      && (!machineId || t.targetMachineId === machineId || t.machineId === machineId));
  const handoffs = (Array.isArray(state.handoffs) ? state.handoffs : [])
    .filter(h => (!sessionId || h.fromSessionId === sessionId || h.toSessionId === sessionId));
  const assets = (Array.isArray(state.assets) ? state.assets : [])
    .filter(a => (!machineId || a.machineId === machineId)
      && (!sessionId || a.owner === sessionId || a.lease?.holder === sessionId));

  const primarySession = sessionId ? sessions[0] || null : null;
  const openTasks = tasks
    .filter(t => !['completed', 'cancelled', 'failed'].includes(t.status))
    .slice(0, 15)
    .map(t => ({
      taskId: t.taskId,
      status: t.status,
      title: clipText(maybeRedact(t.title || t.taskId, redactSecrets), 180),
    }));
  const pendingHandoffs = handoffs
    .filter(h => h.status === 'pending' || h.status === 'claimed')
    .slice(0, 10)
    .map(h => ({
      handoffId: h.handoffId,
      status: h.status,
      summary: clipText(maybeRedact(h.summary || '', redactSecrets), 240),
      nextSteps: clipText(maybeRedact(h.payload?.nextSteps || '', redactSecrets), 240),
    }));
  const activeLeases = assets
    .filter(a => isLiveLease(a.lease, nowMs))
    .slice(0, 15)
    .map(a => ({
      assetId: a.assetId,
      machineId: a.machineId,
      path: a.path,
      holder: a.lease?.holder || null,
      expiresAt: a.lease?.expiresAt || null,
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
    type: ev.type,
    timestamp: ev.timestamp || null,
    summary: clipText(maybeRedact(ev.summary || '', redactSecrets), 200),
  }));

  const briefing = {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    generatedAt: nowIso(),
    scope: { sessionId: sessionId || null, machineId: machineId || null },
    goal: primarySession?.title ? clipText(maybeRedact(primarySession.title, redactSecrets), 240) : null,
    currentActivity: primarySession?.activity ? clipText(maybeRedact(primarySession.activity, redactSecrets), 240) : null,
    activeSessions: sessions.slice(0, 10).map(s => ({
      sessionId: s.sessionId,
      machineId: s.machineId || null,
      status: s.status,
      title: clipText(maybeRedact(s.title || '', redactSecrets), 160),
    })),
    openTasks,
    pendingHandoffs,
    activeLeases,
    recentEvents,
    nextActions: nextActions.slice(0, 10),
    truncated: false,
  };

  while (briefing.recentEvents.length > 0 && Buffer.byteLength(JSON.stringify(briefing), 'utf8') > maxBytes) {
    briefing.recentEvents.shift();
    briefing.truncated = true;
  }

  const md = [
    `# Ramp-Up Briefing${sessionId ? `: ${sessionId}` : (machineId ? `: ${machineId}` : ' (Fleet)')}`,
    ...(briefing.goal ? [`- Goal: ${briefing.goal}`] : []),
    ...(briefing.currentActivity ? [`- Current activity: ${briefing.currentActivity}`] : []),
    `- Active sessions: ${briefing.activeSessions.length} · Open tasks: ${briefing.openTasks.length} · Pending handoffs: ${briefing.pendingHandoffs.length} · Active leases: ${briefing.activeLeases.length}`,
    '',
    '## Next Actions',
    ...briefing.nextActions.map(a => `- ${a}`),
  ];
  briefing.markdown = md.join('\n');
  return briefing;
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
      sessionId: s.sessionId,
      machineId: s.machineId || null,
      status: s.status,
      title: clipText(maybeRedact(s.title || '', redactSecrets), 200),
      updatedAt: s.updatedAt || s.createdAt || null,
    }));

  const tasks = (Array.isArray(state.tasks) ? state.tasks : [])
    .filter(t => (!machineId || t.targetMachineId === machineId || t.machineId === machineId) && parseTimeMs(t.updatedAt || t.createdAt) >= sinceMs)
    .sort((a, b) => parseTimeMs(b.updatedAt || b.createdAt) - parseTimeMs(a.updatedAt || a.createdAt))
    .slice(0, cap)
    .map(t => ({
      taskId: t.taskId,
      status: t.status,
      title: clipText(maybeRedact(t.title || t.taskId, redactSecrets), 200),
      updatedAt: t.updatedAt || t.createdAt || null,
    }));

  const machines = Array.isArray(state.machines) ? state.machines : [];
  const onlineMachines = machines.filter(m => m.status === 'online').length;

  return {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    generatedAt: nowIso(),
    sinceIso: sinceIso || null,
    machineId: machineId || null,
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

/**
 * Collects usage and quota snapshots from explicitly configured providers (`static`, `file`, `http`)
 * plus Gateway session usage metadata. Strictly preserves `status: "unavailable"` whenever quota
 * evidence is absent or unreachable — never reporting `unavailable` as zero.
 */
export async function collectQuotaSnapshot({
  providers = [],
  state = {},
  getAuthHeader = null,
  fetchImpl = globalThis.fetch,
  nowIso = () => new Date().toISOString(),
} = {}) {
  const observedAt = nowIso();
  const entries = [];

  for (const prov of providers) {
    if (prov.kind === 'static') {
      const norm = normalizeQuotaNumbers(prov, prov.unit);
      entries.push({ providerId: prov.id, kind: 'static', ...norm, observedAt });
      continue;
    }

    if (prov.kind === 'file') {
      try {
        if (!existsSync(prov.path)) {
          entries.push({
            providerId: prov.id,
            kind: 'file',
            status: 'unavailable',
            reason: `Quota file not present: ${prov.path}`,
            unit: prov.unit,
            used: null,
            limit: null,
            remaining: null,
            utilizationPct: null,
            resetAt: null,
            observedAt,
          });
          continue;
        }
        const qst = statSync(prov.path);
        if (!qst.isFile() || qst.size > 256 * 1024) {
          throw new Error(`Quota file must be a regular file <= 256 KiB: ${prov.path}`);
        }
        const parsed = JSON.parse(readFileSync(prov.path, 'utf8'));
        const norm = normalizeQuotaNumbers(parsed, prov.unit);
        entries.push({ providerId: prov.id, kind: 'file', ...norm, observedAt });
      } catch (err) {
        entries.push({
          providerId: prov.id,
          kind: 'file',
          status: 'unavailable',
          reason: err.message,
          unit: prov.unit,
          used: null,
          limit: null,
          remaining: null,
          utilizationPct: null,
          resetAt: null,
          observedAt,
        });
      }
      continue;
    }

    if (prov.kind === 'http') {
      try {
        if (typeof fetchImpl !== 'function') throw new Error('Global fetch is unavailable');
        const headers = { accept: 'application/json' };
        if (prov.vaultBindingId && typeof getAuthHeader === 'function') {
          const auth = await getAuthHeader(prov);
          if (auth?.headerName && auth?.headerValue) headers[auth.headerName] = auth.headerValue;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), prov.timeoutMs || 10_000);
        timer.unref?.();
        try {
          const res = await fetchImpl(prov.endpoint, { method: 'GET', headers, signal: controller.signal });
          if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
          }
          const data = await res.json();
          const norm = normalizeQuotaNumbers(data, prov.unit);
          entries.push({ providerId: prov.id, kind: 'http', ...norm, observedAt });
        } finally {
          clearTimeout(timer);
        }
      } catch (err) {
        entries.push({
          providerId: prov.id,
          kind: 'http',
          status: 'unavailable',
          reason: err.message,
          unit: prov.unit,
          used: null,
          limit: null,
          remaining: null,
          utilizationPct: null,
          resetAt: null,
          observedAt,
        });
      }
    }
  }

  // Aggregate any recorded usage telemetry on Gateway sessions without inventing 0 when absent.
  const sessions = Array.isArray(state.sessions) ? state.sessions : [];
  let sessionsWithUsage = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let totalRequests = 0;
  for (const s of sessions) {
    const u = s?.metadata?.usage;
    if (!u || typeof u !== 'object') continue;
    let counted = false;
    if (typeof u.inputTokens === 'number' && Number.isFinite(u.inputTokens)) { totalInputTokens += u.inputTokens; counted = true; }
    if (typeof u.outputTokens === 'number' && Number.isFinite(u.outputTokens)) { totalOutputTokens += u.outputTokens; counted = true; }
    if (typeof u.requests === 'number' && Number.isFinite(u.requests)) { totalRequests += u.requests; counted = true; }
    if (counted) sessionsWithUsage += 1;
  }

  const overallStatus = entries.length === 0
    ? 'unavailable'
    : (entries.some(e => e.status === 'ok')
      ? (entries.every(e => e.status === 'ok') ? 'ok' : 'partial')
      : 'unavailable');

  return {
    schemaVersion: CHRONICLE_SCHEMA_VERSION,
    observedAt,
    status: overallStatus,
    providers: entries,
    gatewayUsage: sessionsWithUsage > 0
      ? {
        status: 'ok',
        sessionsWithUsage,
        totalInputTokens,
        totalOutputTokens,
        totalRequests,
      }
      : {
        status: 'unavailable',
        sessionsWithUsage: 0,
        totalInputTokens: null,
        totalOutputTokens: null,
        totalRequests: null,
      },
  };
}
