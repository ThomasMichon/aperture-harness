import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { hostname } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { consumeRecordedGuidanceNotice, createGuidanceSourceWatcher, createStaleGuidanceTracker, readProjectedGuidanceFingerprint } from './guidance-reload.mjs';
import { StringDecoder } from 'node:string_decoder';
import { setTimeout as sleep } from 'node:timers/promises';
import { createGatewayControlClient, VENUE_ATTACH_SELECTION } from '../gateway/control-api.mjs';
import { CORE_MUXED_VENUE_TOOLS, CORE_VENUE_TOOL_SCHEMAS, createVenueToolMuxer, VENUE_MUX_CAPABILITY } from './venue-tool-muxer.mjs';
import { connectAhpVenueProjection } from './ahp-muxer.mjs';
import { AHP_NON_CORE_MUX_CAPABILITY } from '../gateway/venue-projection.mjs';
import { isGatewayStateId } from '../gateway/state-store.mjs';
import { clearSourceTerminal, markSourceTerminal } from '../session-logging/ingest.mjs';
import { createGatewayStateClient } from '../gateway/state-client.mjs';
import { mergeVersionedState, readVersionedState, SUPPORTED_STATE_SCHEMA_VERSION, writeVersionedStateAtomic } from '../state-contract.mjs';
import { requestVaultOverGatewayStream } from '../vault/client.mjs';
import { askHostDecision } from './host-decisions.mjs';
import { loadAhpSdkPackages } from './venue-runtime.mjs';
import { createQueueTurnAdmission, fenceQueueSessionSends } from './queue-turn-admission.mjs';

const SAFE_SESSION_DIR_RE = /^[A-Za-z0-9._-]{1,128}$/u;
const MAX_STATE_BUNDLE_BYTES = 16 * 1024 * 1024;
const MAX_STATE_BUNDLE_FILES = 512;

function assertSafeSessionDirId(sessionId) {
  const sid = typeof sessionId === 'string' ? sessionId.trim() : '';
  if (!SAFE_SESSION_DIR_RE.test(sid) || sid === '.' || sid === '..' || sid.includes('..')) {
    throw new Error(`Invalid sessionId for state transfer: "${String(sessionId)}"`);
  }

  return sid;
}

export async function confirmMissingHostSession(baseDir, sessionId, listSessions) {
  try {
    const sid = assertSafeSessionDirId(sessionId);
    const root = resolve(baseDir, 'session-state');
    const stat = lstatSync(root);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    const sessions = await listSessions();
    return Array.isArray(sessions) && sessions.every(entry => typeof entry?.sessionId === 'string' && entry.sessionId !== sid)
      && !lstatSync(join(root, sid), { throwIfNoEntry: false });
  } catch { return false; }
}

export function createSessionLossReconciler(scan, onError = () => {}) {
  let running;
  let rescanNeeded = false;
  return function schedule() {
    rescanNeeded = true;
    running ??= Promise.resolve().then(async () => {
      try {
        while (rescanNeeded) {
          rescanNeeded = false;
          try { await scan(); } catch (err) { onError(err); }
        }
      } finally { running = null; }
    });
    return running;
  };
}

export async function reportMissingHostSession({
  session, hostId, hostGeneration, getSession, confirmMissing, report,
  canReport = () => true, retryDelaysMs = [100, 300, 900], delay = ms => sleep(ms, undefined, { ref: false }),
}) {
  const { sessionId, revision } = session;
  if (!Number.isSafeInteger(revision) || revision < 1) return false;
  for (let attempt = 0; ; attempt += 1) {
    try {
      if (!canReport()) return false;
      const current = await getSession(sessionId);
      if (current?.revision !== revision || current.provider !== 'ahp'
        || !['active', 'idle', 'starting'].includes(current.status) || current.metadata?.hostId !== hostId
        || current.metadata.hostClosePending === true || current.metadata.pendingMigrationTargetHostId
        || !canReport() || !await confirmMissing(sessionId) || !canReport()) return false;
      await report({
        hostId, hostGeneration, sessionId, expectedRevision: revision, reason: 'durable-session-missing',
      });
      return true;
    } catch (err) {
      const transient = !err?.code || [
        'standby-writer', 'concurrent-writer', 'store-unavailable', 'unavailable', 'server-closing',
        'connection-closed', 'stream-closed', 'ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ETIMEDOUT', 'internal-error',
      ].includes(err.code);
      if (!transient || attempt >= retryDelaysMs.length) throw err;
    }
    if (!canReport()) return false;
    await delay(retryDelaysMs[attempt]);
  }
}

export async function rehydrateHostSession(sessionId, {
  rehydrate, getSession, isActiveOnHost, assertRestoreAuthority, onRestoreFailure,
}) {
  let checkedSession;
  try {
    return await rehydrate(sessionId, async sid => {
      const current = await getSession(sid);
      if (!isActiveOnHost(current)) return false;
      checkedSession = current;
      await assertRestoreAuthority(sid);
      return true;
    });
  } catch (err) {
    if (checkedSession && err?.code !== 'recovery-paused') await onRestoreFailure(checkedSession);
    throw err;
  }
}

function assertNotSymlinkIfExists(targetPath, label) {
  const st = lstatSync(targetPath, { throwIfNoEntry: false });
  if (st?.isSymbolicLink()) {
    throw new Error(`Refusing symlinked ${label}: "${targetPath}"`);
  }
  return st;
}

function computeStateBundleSha256(files) {
  const h = createHash('sha256');
  const sorted = [...files].sort((a, b) => a.relPath.localeCompare(b.relPath));
  for (const f of sorted) {
    h.update(`${f.relPath}\0${f.contentBase64}\n`, 'utf8');
  }
  return h.digest('hex');
}

export function readImportTransferLedger(baseDir, sessionId) {
  const sid = assertSafeSessionDirId(sessionId);
  const absBase = resolve(baseDir);
  assertNotSymlinkIfExists(absBase, 'state base directory');
  const ledgerDir = resolve(absBase, 'aperture-import-ledger');
  assertNotSymlinkIfExists(ledgerDir, 'import ledger directory');
  const ledgerPath = resolve(ledgerDir, `${sid}.json`);
  const st = assertNotSymlinkIfExists(ledgerPath, 'import ledger file');
  if (!st || !st.isFile()) {
    return { raw: { schemaVersion: SUPPORTED_STATE_SCHEMA_VERSION }, transfers: [], lastBundleSha256: null };
  }
  const parsed = readVersionedState(ledgerPath, { label: `import ledger ${sid}` });
  const transfers = Array.isArray(parsed.transfers)
    ? parsed.transfers.filter(t => t && typeof t.transferId === 'string' && typeof t.bundleSha256 === 'string')
    : [];
  return {
    raw: parsed,
    transfers,
    lastBundleSha256: typeof parsed.lastBundleSha256 === 'string' ? parsed.lastBundleSha256 : null,
  };
}

export function recordImportTransferLedger(baseDir, sessionId, { transferId = null, bundleSha256 }) {
  const sid = assertSafeSessionDirId(sessionId);
  const absBase = resolve(baseDir);
  assertNotSymlinkIfExists(absBase, 'state base directory');
  const ledgerDir = resolve(absBase, 'aperture-import-ledger');
  assertNotSymlinkIfExists(ledgerDir, 'import ledger directory');
  mkdirSync(ledgerDir, { recursive: true, mode: 0o700 });
  const ledger = readImportTransferLedger(absBase, sid);
  const transfers = [...ledger.transfers];
  if (transferId) {
    const existingIdx = transfers.findIndex(t => t.transferId === transferId);
    const entry = {
      ...(existingIdx >= 0 ? transfers[existingIdx] : {}),
      transferId,
      bundleSha256,
      importedAt: new Date().toISOString(),
    };
    if (existingIdx >= 0) transfers[existingIdx] = entry;
    else transfers.push(entry);
  }
  const bounded = transfers.slice(-64);
  const ledgerPath = resolve(ledgerDir, `${sid}.json`);
  assertNotSymlinkIfExists(ledgerPath, 'import ledger file');
  const merged = mergeVersionedState(
    ledger.raw,
    { transfers: bounded, lastBundleSha256: bundleSha256 },
    { label: `import ledger ${sid}` },
  );
  writeVersionedStateAtomic(ledgerPath, merged, { label: `import ledger ${sid}`, mode: 0o600 });
  return merged;
}

/**
 * Recovers any interrupted two-step session directory swap (`.import-backup-<sid>-*` / `.import-stage-<sid>-*`)
 * if the Host process crashed between moving an old session out of the way and renaming the new stage in.
 */
export function recoverInterruptedSessionSwaps(baseDir, targetSessionId = null) {
  const absBase = resolve(baseDir);
  const stateParent = resolve(absBase, 'session-state');
  if (!existsSync(stateParent)) return { restored: [], cleaned: [] };
  assertNotSymlinkIfExists(absBase, 'state base directory');
  assertNotSymlinkIfExists(stateParent, 'session-state root');
  const filterSid = targetSessionId ? assertSafeSessionDirId(targetSessionId) : null;
  const restored = [];
  const cleaned = [];
  const backupsBySid = new Map();
  const stages = [];
  for (const entry of readdirSync(stateParent, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
    const bMatch = /^\.import-backup-(.+)-\d+\.[0-9a-f]{8}$/u.exec(entry.name);
    if (bMatch) {
      const sid = bMatch[1];
      if (!SAFE_SESSION_DIR_RE.test(sid) || (filterSid && sid !== filterSid)) continue;
      if (!backupsBySid.has(sid)) backupsBySid.set(sid, []);
      backupsBySid.get(sid).push(join(stateParent, entry.name));
      continue;
    }
    const sMatch = /^\.import-stage-(.+)-\d+\.[0-9a-f]{8}$/u.exec(entry.name);
    if (sMatch) {
      const sid = sMatch[1];
      if (!SAFE_SESSION_DIR_RE.test(sid) || (filterSid && sid !== filterSid)) continue;
      stages.push(join(stateParent, entry.name));
    }
  }
  for (const [sid, paths] of backupsBySid.entries()) {
    const canonical = resolve(stateParent, sid);
    if (!existsSync(canonical)) {
      // Restore the stranded backup back to canonical path so no durable transcript is lost.
      const pick = paths.sort().pop();
      renameSync(pick, canonical);
      restored.push(sid);
    }
    for (const p of paths) {
      if (existsSync(p)) {
        try { rmSync(p, { recursive: true, force: true }); cleaned.push(p); } catch {}
      }
    }
  }
  for (const sp of stages) {
    try { rmSync(sp, { recursive: true, force: true }); cleaned.push(sp); } catch {}
  }
  return { restored, cleaned };
}

/**
 * Exports a suspended session's portable `/state/session-state/<sessionId>/` files
 * (excluding transient `*.lock` / `*.hold` files) as bounded base64 payloads so a session
 * can migrate cleanly between location-agnostic AHP Host containers across machines.
 */
export function exportSessionStateFiles(baseDir, sessionId) {
  const sid = assertSafeSessionDirId(sessionId);
  recoverInterruptedSessionSwaps(baseDir, sid);
  const absBase = resolve(baseDir);
  const stateParent = resolve(absBase, 'session-state');
  const rootDir = resolve(stateParent, sid);
  assertNotSymlinkIfExists(absBase, 'state base directory');
  assertNotSymlinkIfExists(stateParent, 'session-state root');
  const rootSt = assertNotSymlinkIfExists(rootDir, 'session state directory');
  if (!rootSt || !rootSt.isDirectory()) {
    throw new Error(`Session state directory not found for "${sid}"`);
  }
  const realBase = realpathSync(absBase);
  const realRoot = realpathSync(rootDir);
  const relFromBase = relative(realBase, realRoot);
  if (!relFromBase || relFromBase.startsWith('..') || isAbsolute(relFromBase)) {
    throw new Error(`Session state root escapes configured base directory for "${sid}"`);
  }

  const files = [];
  let totalBytes = 0;
  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.endsWith('.lock') || entry.name.endsWith('.hold')) continue;
      const full = join(dir, entry.name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        if (files.length >= MAX_STATE_BUNDLE_FILES) {
          throw new Error(`Session state exceeds max file count (${MAX_STATE_BUNDLE_FILES})`);
        }
        // Check file size BEFORE allocating memory with readFileSync.
        if (totalBytes + st.size > MAX_STATE_BUNDLE_BYTES) {
          throw new Error(`Session state exceeds max bundle size (${MAX_STATE_BUNDLE_BYTES} bytes)`);
        }
        const buf = readFileSync(full);
        totalBytes += buf.length;
        if (totalBytes > MAX_STATE_BUNDLE_BYTES) {
          throw new Error(`Session state exceeds max bundle size (${MAX_STATE_BUNDLE_BYTES} bytes)`);
        }
        const relPath = relative(rootDir, full).replaceAll('\\', '/');
        files.push({ relPath, contentBase64: buf.toString('base64') });
      }
    }
  }
  walk(rootDir);
  files.sort((a, b) => a.relPath.localeCompare(b.relPath));
  const bundleSha256 = computeStateBundleSha256(files);
  return { sessionId: sid, bundleSha256, totalBytes, fileCount: files.length, files };
}

/**
 * Validates, stages, and atomically replaces `<baseDir>/session-state/<sessionId>/`
 * with strict symlink rejection across all ancestors and `0700`/`0600` permissions.
 */
export function importSessionStateFiles(baseDir, sessionId, files) {
  const sid = assertSafeSessionDirId(sessionId);
  recoverInterruptedSessionSwaps(baseDir, sid);
  if (!Array.isArray(files) || files.length === 0 || files.length > MAX_STATE_BUNDLE_FILES) {
    throw new Error(`Session state import requires 1..${MAX_STATE_BUNDLE_FILES} files`);
  }
  const absBase = resolve(baseDir);
  const stateParent = resolve(absBase, 'session-state');
  const rootDir = resolve(stateParent, sid);
  assertNotSymlinkIfExists(absBase, 'state base directory');
  assertNotSymlinkIfExists(stateParent, 'session-state root');
  assertNotSymlinkIfExists(rootDir, 'session state directory');

  // Validate every entry and total size budget up front before touching disk.
  const prepared = [];
  const seenPaths = new Set();
  let totalBytes = 0;
  for (const item of files) {
    if (!item || typeof item.relPath !== 'string' || typeof item.contentBase64 !== 'string') {
      throw new Error('Invalid file entry in session state bundle');
    }
    const cleanRel = item.relPath.replaceAll('\\', '/');
    if (!cleanRel || cleanRel.startsWith('/') || isAbsolute(cleanRel) || cleanRel.includes('\0')) {
      throw new Error(`Invalid relative path in session state bundle: "${item.relPath}"`);
    }
    if (cleanRel.endsWith('.lock') || cleanRel.endsWith('.hold')) continue;
    const segments = cleanRel.split('/');
    if (segments.some(seg => !seg || seg === '.' || seg === '..')) {
      throw new Error(`Session state path escapes destination root: "${item.relPath}"`);
    }
    const normRel = segments.join('/');
    if (seenPaths.has(normRel)) {
      throw new Error(`Duplicate relative path in session state bundle: "${normRel}"`);
    }
    seenPaths.add(normRel);
    const buf = Buffer.from(item.contentBase64, 'base64');
    totalBytes += buf.length;
    if (totalBytes > MAX_STATE_BUNDLE_BYTES) {
      throw new Error(`Session state import exceeds max bundle size (${MAX_STATE_BUNDLE_BYTES} bytes)`);
    }
    prepared.push({ relPath: normRel, buf, contentBase64: item.contentBase64 });
  }
  if (prepared.length === 0) {
    throw new Error('Session state bundle contains no importable files');
  }

  mkdirSync(stateParent, { recursive: true, mode: 0o700 });
  assertNotSymlinkIfExists(stateParent, 'session-state root');
  if (process.platform !== 'win32') {
    try { chmodSync(stateParent, 0o700); } catch {}
  }

  const realBase = realpathSync(absBase);
  const realParent = realpathSync(stateParent);
  const relParent = relative(realBase, realParent);
  if (relParent.startsWith('..') || isAbsolute(relParent)) {
    throw new Error('session-state root escapes configured base directory');
  }

  // Stage complete snapshot into a fresh sibling temp directory, then swap atomically
  // so partial failures never corrupt existing state and A->B->A migrations leave zero stale files.
  const suffix = `${process.pid}.${randomBytes(4).toString('hex')}`;
  const stageDir = join(stateParent, `.import-stage-${sid}-${suffix}`);
  const backupDir = join(stateParent, `.import-backup-${sid}-${suffix}`);
  mkdirSync(stageDir, { mode: 0o700 });
  let movedExisting = false;
  try {
    for (const entry of prepared) {
      const dest = resolve(stageDir, entry.relPath);
      const relCheck = relative(stageDir, dest);
      if (!relCheck || relCheck.startsWith('..') || isAbsolute(relCheck)) {
        throw new Error(`Session state path escapes destination root: "${entry.relPath}"`);
      }
      mkdirSync(dirname(dest), { recursive: true, mode: 0o700 });
      writeFileSync(dest, entry.buf, { mode: 0o600, flag: 'wx' });
    }
    if (process.platform !== 'win32') {
      try { chmodSync(stageDir, 0o700); } catch {}
    }
    const existingSt = assertNotSymlinkIfExists(rootDir, 'session state directory');
    if (existingSt) {
      renameSync(rootDir, backupDir);
      movedExisting = true;
    }
    renameSync(stageDir, rootDir);
    if (movedExisting) {
      try { rmSync(backupDir, { recursive: true, force: true }); } catch {}
    }
  } catch (err) {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch {}
    if (movedExisting && !existsSync(rootDir) && existsSync(backupDir)) {
      try { renameSync(backupDir, rootDir); } catch {}
    }
    throw err;
  }
  const bundleSha256 = computeStateBundleSha256(prepared);
  return { sessionId: sid, bundleSha256, written: prepared.length, totalBytes };
}

const AGENT_TOOL_OPS = [
  {
    name: 'aperture_host_reload',
    op: 'hosts.reload',
    isTerminal: true,
    description: 'Move this session to a Host with updated guidance after the current turn. Keep transcripts and Venue attachments.',
    parameters: { type: 'object', properties: {
      targetHostId: { type: 'string' }, reason: { type: 'string' },
    } },
  },
  {
    name: 'aperture_observatory_snapshot',
    op: 'observatory.snapshot',
    description: 'Inspect the live Aperture fleet observatory: machines, AHP Hosts, declared repo Venue sources, active dynamic Venues, durable worktrees, and sessions.',
    parameters: {
      type: 'object',
      properties: {
        machineId: { type: 'string', description: 'Optional machineId filter.' },
      },
    },
  },
  {
    name: 'aperture_venue_sources_list',
    op: 'venueSources.list',
    description: 'List declared repositories and Venue sources that can be provisioned as durable Git worktrees and attached to this session.',
    parameters: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        repo: { type: 'string' },
      },
    },
  },
  {
    name: 'aperture_venues_list',
    op: 'venues.list',
    description: 'List active Venues across the fleet with their tool prefixes, workspaces, and lifecycle state.',
    parameters: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        sourceId: { type: 'string' },
      },
    },
  },
  {
    name: 'aperture_venues_provision',
    op: 'venues.provision',
    defaultSessionId: true,
    isTerminal: true,
    description: 'Create and attach a durable Git worktree from a declared Venue source. The Host resumes the request in a new turn when the Venue is ready.',
    parameters: {
      type: 'object',
      properties: {
        sourceId: { type: 'string', description: 'Declared venueSource ID (optional when repo is specified).' },
        repo: { type: 'string', description: 'Repository name or owner/repo matching a declared venueSource (for example citadel-harness or odsp-web-harness).' },
        machineId: { type: 'string', description: 'Optional machineId filter.' },
        branch: { type: 'string', description: 'Optional Git branch name to create for the worktree.' },
        baseRef: { type: 'string', description: 'Optional base Git ref.' },
        prefix: { type: 'string', description: 'Optional collision-free tool prefix (lowercase alphanumeric/underscore).' },
        sessionId: { type: 'string', description: 'Target sessionId (defaults to the current live session).' },
      },
    },
  },
  {
    name: 'aperture_venues_attach',
    op: 'venues.attach',
    defaultSessionId: true,
    description: 'Attach one or more existing Venues. Use venueId, venueIds, or targets with optional per-Venue prefixes. Returns the tools available at each Venue.',
    parameters: {
      type: 'object',
      properties: {
        ...VENUE_ATTACH_SELECTION,
        sessionId: { type: 'string', description: 'Target sessionId (defaults to the current live session).' },
      },
    },
  },
  {
    name: 'aperture_venues_refresh',
    op: 'venues.refresh',
    description: 'Refresh the read-only projection of a Machine Venue or Knowledge mirror. Update a writable Venue in its own worktree instead.',
    parameters: {
      type: 'object',
      required: ['venueId'],
      properties: { venueId: { type: 'string' } },
    },
  },
  {
    name: 'aperture_venues_detach',
    op: 'venues.detach',
    defaultSessionId: true,
    description: 'Detach a Venue from this live session.',
    parameters: {
      type: 'object',
      properties: {
        attachmentId: { type: 'string' },
        venueId: { type: 'string' },
        sessionId: { type: 'string' },
        reason: { type: 'string' },
        disposeIfClean: { type: 'boolean', description: 'Remove a worktree only if the allocator verifies it is safe to dispose.' },
      },
    },
  },
  {
    name: 'aperture_connections_validate',
    op: 'connections.validate',
    description: 'Validate multi-hop connectivity across Gateway Hub, State Store, Vault, AHP Host, and Venues.',
    parameters: {
      type: 'object',
      properties: {
        hostId: { type: 'string' },
        venueId: { type: 'string' },
        sessionId: { type: 'string' },
        requireVault: { type: 'boolean' },
      },
    },
  },
];

const HOST_SYSTEM_GUIDANCE = [
  'Use `aperture_venues_*` to manage Venues. Attach existing Venues in one call with `venueIds` or `targets`. To create a worktree, use `aperture_venues_provision` with `repo` or `sourceId`.',
  'Run work on attached Venues with the static `venue_*` tools. Pass the returned `venue` handle and run independent calls in parallel. Use `venue_powershell` on win32 and `venue_bash` on linux or darwin when the Venue offers shell access.',
  'Use the reported `<prefix>_<tool>` fallback when a tool is not muxed. If attachments change tools or guidance, the Host resumes the request in one new turn.',
].join('\n');

/**
 * Dispatches a single AHP `chat/turnStarted` action to the Host's own loopback WebSocket
 * so Copilot's AHP Host runs its standard turn-start pipeline (syncing `activeClients[].tools`
 * into the model's callable tool catalog before inference begins).
 */
export async function dispatchAhpContinuationTurn({
  hostUrl,
  sessionId,
  sessionUri = null,
  prompt,
  AhpClient,
  WebSocketTransport,
  clientId = null,
  onLog = null,
  onDispatched = null,
} = {}) {
  if (!hostUrl || !sessionId || !prompt || !AhpClient || !WebSocketTransport) {
    throw new Error('dispatchAhpContinuationTurn requires hostUrl, sessionId, prompt, AhpClient, and WebSocketTransport');
  }
  const targetSessionUri = sessionUri || `ahp-session:/${sessionId}`;
  const effectiveClientId = clientId || `aperture-host-cont-${randomBytes(4).toString('hex')}`;
  let transport = null;
  let ahp = null;
  let sessSub = null;
  let chatSub = null;
  try {
    transport = await WebSocketTransport.connect(hostUrl);
    ahp = new AhpClient(transport);
    ahp.connect();
    await ahp.initialize({ clientId: effectiveClientId, protocolVersions: ['1.0.0'] });
    const sessOut = await ahp.subscribe(targetSessionUri);
    sessSub = sessOut?.subscription || null;
    const defaultChat = sessOut?.result?.snapshot?.state?.defaultChat || `ahp-chat:/${sessionId}/default`;
    const chatOut = await ahp.subscribe(defaultChat);
    chatSub = chatOut?.subscription || null;

    const turnId = `host-cont-${Date.now()}-${randomBytes(3).toString('hex')}`;
    let confirmResolve;
    const confirmed = new Promise(r => { confirmResolve = r; });
    if (chatSub) {
      (async () => {
        try {
          for await (const ev of chatSub) {
            if (ev?.type === 'action' && ev.params?.action?.type === 'chat/turnStarted' && ev.params.action.turnId === turnId) {
              confirmResolve(true);
              break;
            }
          }
        } catch {}
      })().catch(() => {});
    }

    ahp.dispatch(defaultChat, {
      type: 'chat/turnStarted',
      turnId,
      startedAt: new Date().toISOString(),
      message: {
        text: prompt,
        origin: { kind: 'user' },
      },
      _meta: { 'aperture.hostContinuation': true },
    });
    onDispatched?.();

    await Promise.race([
      confirmed,
      new Promise(r => setTimeout(() => r(false), 3000)),
    ]);
    if (typeof onLog === 'function') {
      onLog({ event: 'host-venue-auto-continue-dispatched', sessionId, defaultChat, turnId });
    }
    return { ok: true, turnId, defaultChat };
  } finally {
    try { await chatSub?.close?.(); } catch {}
    try { await sessSub?.close?.(); } catch {}
    try { await ahp?.close?.(); } catch {}
    try { await transport?.close?.(); } catch {}
  }
}

export async function runHostVenueContinuation({ activity, activeContinuations, refreshProjection, getDispatchOptions, onSettled }) {
  activity.inFlight += 1;
  const run = Promise.resolve().then(refreshProjection).then(() => dispatchAhpContinuationTurn({
    ...getDispatchOptions(),
    onDispatched: () => { activity.idle = false; },
  }));
  activeContinuations.add(run);
  try {
    return await run;
  } finally {
    activity.inFlight -= 1;
    activeContinuations.delete(run);
    onSettled();
  }
}

const AHP_TEXT_MAX_CHARS = 4000;
const AHP_REPLY_MAX_CHARS = 60000;
const AHP_REPLY_MAX_PARTS = 256;
const AHP_SEND_DEDUPE_MAX = 256;
const AHP_TOOL_CALLS_MAX = 20;
const AHP_TRANSCRIPT_MAX_TURNS = 200;

function boundText(value, max = AHP_TEXT_MAX_CHARS) {
  const s = typeof value === 'string' ? value : '';
  return s.length > max ? `${s.slice(0, max)}…[truncated ${s.length - max} chars]` : s;
}

/**
 * Coalesces `session.send` retries keyed by (sessionId, idempotencyKey). Concurrent or later retries
 * await the original send instead of dispatching a second turn; failed sends are forgotten so they can
 * be retried. Settled entries are bounded by evicting the oldest settled entries first.
 */
export function createSendDeduplicator({ maxEntries = AHP_SEND_DEDUPE_MAX } = {}) {
  const entries = new Map(); // `${sessionId}\0${key}` -> { promise, settled }
  const evict = () => {
    for (const [k, e] of entries) {
      if (entries.size <= maxEntries) break;
      if (e.settled) entries.delete(k);
    }
  };
  return {
    async run(sessionId, key, fn, retry) {
      const mapKey = `${sessionId}\0${key}`;
      const existing = entries.get(mapKey);
      if (existing) {
        const result = await existing.promise;
        const current = entries.get(mapKey);
        if (current && current !== existing) return { result: await current.promise, deduplicated: true };
        const retryFn = retry?.(result);
        if (!retryFn) return { result, deduplicated: true };
        fn = retryFn;
      }
      const entry = { promise: Promise.resolve().then(fn), settled: false };
      entries.set(mapKey, entry);
      evict();
      try {
        const result = await entry.promise;
        entry.settled = true;
        return { result, deduplicated: Boolean(existing) };
      } catch (err) {
        if (entries.get(mapKey) === entry) {
          if (existing) entries.set(mapKey, existing);
          else entries.delete(mapKey);
        }
        throw err;
      }
    },
  };
}

export function runHostSessionSend(deduper, sessionId, key, wait, sendTurn, { refreshProjection } = {}) {
  const dispatch = refreshProjection ? async replayOnly => {
    if (!replayOnly) await refreshProjection();
    return sendTurn(replayOnly);
  } : sendTurn;
  if (!key) return dispatch().then(result => ({ result, deduplicated: false }));
  return deduper.run(sessionId, key, dispatch, result => {
    if (!wait) return null;
    if (result.status === 'dispatched') return () => dispatch(false);
    if (result.status === 'started' || result.code === 'turn-timeout') return () => dispatch(true);
    return null;
  });
}

export async function lookupHostSession(connector, sessionId) {
  // A rollout can be waiting for this Host on the shared control stream.
  const lookup = createGatewayControlClient({ connector });
  try {
    return await lookup.call('sessions.get', { sessionId });
  } catch (err) {
    if (err?.code !== 'not-found') throw err;
    return null;
  } finally {
    lookup.close();
  }
}

async function disconnectPreservingState(session) {
  if (typeof session.disconnect === 'function') await session.disconnect();
  else if (typeof session.abort === 'function') await session.abort();
  else throw new Error('Session handle cannot be retired without losing state');
}

export function createHostSessionCloseGate(sessions, onClosed, { maxClosedIds = 512, lookupSession = null, onTerminalClose } = {}) {
  const closing = new Map();
  const closed = new Set();
  const operations = new Map();
  function run(id, work) {
    const next = (operations.get(id) ?? Promise.resolve()).then(work);
    const tail = next.catch(() => {});
    operations.set(id, tail);
    void tail.then(() => {
      if (operations.get(id) === tail) operations.delete(id);
    });
    return next;
  }
  function assertCanPublish(id) {
    const code = closing.has(id) ? 'session-closing' : closed.has(id) ? 'session-closed' : null;
    if (code) throw Object.assign(new Error(`Session "${id}" is ${code === 'session-closing' ? 'closing' : 'closed'} on this Host`), { code });
  }
  async function verifyPublication(id, { allowCompensatedCreate = false, recoverPendingClose = false } = {}) {
    assertCanPublish(id);
    const central = lookupSession ? await lookupSession(id) : null;
    assertCanPublish(id);
    const settling = recoverPendingClose && central?.status === 'suspended' && central.retirementNeedsSettlement === true;
    if ((central?.metadata?.hostClosePending === true && !settling)
      || central?.status === 'draining'
      || (central?.status === 'closed' && !(allowCompensatedCreate && central.compensatedInstantiationRevision === central.revision))) {
      throw Object.assign(new Error(`Gateway session "${id}" is closed or closing`), { code: 'session-closed' });
    }
    return central;
  }
  return {
    run,
    pendingSessionIds: () => [...operations.keys()],
    assertCanPublish,
    verifyPublication,
    async publish(id, work, options) {
      assertCanPublish(id);
      return run(id, async () => work(await verifyPublication(id, options)));
    },
    isClosing: id => closing.has(id),
    forSend(id, expected) {
      const session = sessions.get(id);
      const code = closing.has(id) ? 'session-closing' : !session || (expected && expected !== session) ? 'session-not-active' : null;
      if (code) throw Object.assign(new Error(`Session "${id}" is ${code === 'session-closing' ? 'closing' : 'not active'} on this Host`), { code });
      return session;
    },
    close(id, { terminal = true, preserveState = terminal, authorize, onConfirmed } = {}) {
      const existing = closing.get(id);
      if (existing) {
        if (!authorize) existing.terminal ||= terminal;
        return existing.pending;
      }
      if (closed.has(id)) return Promise.resolve();
      const request = { terminal };
      request.pending = run(id, async () => {
        if (authorize) await authorize();
        // Resolve the live handle after any in-flight create, resume, or publication finishes.
        const record = sessions.get(id);
        if (record) {
          if (preserveState) await disconnectPreservingState(record.session);
          else if (typeof record.session?.destroy === 'function') await record.session.destroy();
          else if (typeof record.session?.disconnect === 'function') await record.session.disconnect();
          if (sessions.get(id) === record) sessions.delete(id);
        }
        onClosed?.(record, id);
        onConfirmed?.();
        if (request.terminal) {
          onTerminalClose?.(id);
          closed.add(id);
          if (closed.size > maxClosedIds) closed.delete(closed.values().next().value);
        }
      }).finally(() => { closing.delete(id); });
      closing.set(id, request);
      return request.pending;
    },
  };
}

export function hostLifecycleOptions(request, metadata, assertAuthority) {
  const { op, lifecycleGeneration: generation, authorityToken } = request;
  const allowLegacy = metadata?.via === 'hub-control' && metadata.lifecycleProtocol === undefined && generation === undefined;
  return {
    generation, allowLegacy,
    recoverPendingClose: request.recoverPendingClose === true,
    allowPendingClose: typeof authorityToken === 'string' && authorityToken.length > 0,
    authorize: async central => {
      if (authorityToken || (central?.forumBound && !(allowLegacy && op === 'session.close'))
        || (request.recoverPendingClose === true && central?.metadata?.hostClosePending === true)) {
        await assertAuthority(op, request.sessionId.trim(), authorityToken);
      }
    },
  };
}

export function assertDirectSessionResumable(session, sessionId, hostId) {
  const stopped = session.status === 'draining' && session.metadata?.hostCloseAcknowledged === true;
  const closing = session.status === 'draining' || session.metadata?.hostClosePending === true;
  if (session.status === 'closed' || session.status === 'suspended' || closing) {
    const status = stopped ? 'stopped pending custody settlement' : closing ? 'closing' : session.status;
    throw new Error(`Session "${sessionId}" is ${status} and cannot be resumed directly on "${hostId}"`);
  }
}

function waitFor(promise, ms) {
  let timer = null;
  const timeout = new Promise(resolveTimeout => {
    timer = setTimeout(() => resolveTimeout(null), ms);
    timer.unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function withLoopbackAhp({ hostUrl, sessionUri, sessionId, AhpClient, WebSocketTransport, clientId, onChatSubscribed }) {
  let transport = null;
  let ahp = null;
  let sessSub = null;
  let chatSub = null;
  const effectiveClientId = clientId || `aperture-host-chat-${randomBytes(4).toString('hex')}`;
  try {
    transport = await WebSocketTransport.connect(hostUrl);
    ahp = new AhpClient(transport);
    ahp.connect();
    await ahp.initialize({ clientId: effectiveClientId, protocolVersions: ['1.0.0'] });
    const sessOut = await ahp.subscribe(sessionUri || `ahp-session:/${sessionId}`);
    sessSub = sessOut?.subscription || null;
    const defaultChat = sessOut?.result?.snapshot?.state?.defaultChat || `ahp-chat:/${sessionId}/default`;
    const chatOut = await ahp.subscribe(defaultChat);
    chatSub = chatOut?.subscription || null;
    return await onChatSubscribed({ ahp, defaultChat, chatSnapshot: chatOut?.result?.snapshot, chatSub });
  } finally {
    try { await chatSub?.close?.(); } catch {}
    try { await sessSub?.close?.(); } catch {}
    try { await ahp?.close?.(); } catch {}
    try { await transport?.close?.(); } catch {}
  }
}

/**
 * Sends one user `chat/turnStarted` to a live session over the Host's loopback AHP socket.
 * With `wait`, resolves once `chat/turnComplete` or `chat/error` arrives, returning the collected
 * markdown reply and tool calls for that turn.
 */
export async function sendAhpChatTurn({
  hostUrl,
  sessionId,
  sessionUri = null,
  text,
  wait = false,
  timeoutMs = 60000,
  AhpClient,
  WebSocketTransport,
  clientId = null,
  idempotencyKey = null,
  requireAcknowledgement = Boolean(idempotencyKey),
  replayOnly = false,
  beforeDispatch = null,
} = {}) {
  if (!hostUrl || !sessionId || typeof text !== 'string' || !text.trim() || !AhpClient || !WebSocketTransport) {
    throw new Error('sendAhpChatTurn requires hostUrl, sessionId, non-empty text, AhpClient, and WebSocketTransport');
  }
  const turnId = idempotencyKey ? `host-send-${idempotencyKey}` : `host-send-${Date.now()}-${randomBytes(3).toString('hex')}`;
  const replyParts = [];
  const partsById = new Map();
  const toolCalls = [];
  let outcome = null;
  let resolveDone;
  const done = new Promise(r => { resolveDone = r; });
  let resolveStarted;
  const started = new Promise(r => { resolveStarted = r; });

  const upsertToolCall = (toolCallId, patch) => {
    const existing = toolCallId ? toolCalls.find(tc => tc.toolCallId === toolCallId) : null;
    if (existing) Object.assign(existing, patch);
    else if (toolCalls.length < AHP_TOOL_CALLS_MAX) toolCalls.push({ toolCallId: toolCallId || null, toolName: 'tool', ...patch });
  };

  let retainedChars = 0;
  let truncated = false;
  // Retains streamed markdown under aggregate char and part caps; later chunks are counted but dropped.
  const appendReply = (partId, text) => {
    let part = partsById.get(partId);
    if (!part) {
      if (replyParts.length >= AHP_REPLY_MAX_PARTS) { truncated = true; return; }
      part = { id: partId, content: '' };
      partsById.set(partId, part);
      replyParts.push(part);
    }
    const chunk = typeof text === 'string' ? text : '';
    const room = AHP_REPLY_MAX_CHARS - retainedChars;
    if (room <= 0) {
      if (chunk) truncated = true;
      return;
    }
    if (chunk.length > room) truncated = true;
    const kept = chunk.slice(0, room);
    part.content += kept;
    retainedChars += kept.length;
  };

  const handleAction = action => {
    switch (action.type) {
      case 'chat/turnStarted':
        resolveStarted(true);
        break;
      case 'chat/responsePart':
        if (action.part?.kind === 'markdown' && !partsById.has(action.part.id)) appendReply(action.part.id, action.part.content);
        break;
      case 'chat/delta':
        appendReply(action.partId, action.content);
        break;
      case 'chat/toolCallStart':
      case 'chat/toolCallReady': {
        const tc = action.toolCall || action;
        upsertToolCall(tc.toolCallId || action.toolCallId, { toolName: tc.toolName || tc.name || 'tool', status: 'running' });
        break;
      }
      case 'chat/toolCallComplete':
        upsertToolCall(action.toolCallId, {
          status: action.result?.success === false ? 'failed' : 'completed',
          message: boundText(action.result?.pastTenseMessage || '', 500) || null,
        });
        break;
      case 'chat/turnComplete':
        outcome = { status: 'completed' };
        resolveDone();
        break;
      case 'chat/error':
        outcome = { status: 'error', error: boundText(action.error?.message || action.message || 'Turn failed', 500) };
        resolveDone();
        break;
      default:
        break;
    }
  };

  return withLoopbackAhp({
    hostUrl,
    sessionUri,
    sessionId,
    AhpClient,
    WebSocketTransport,
    clientId,
    onChatSubscribed: async ({ ahp, defaultChat, chatSub, chatSnapshot }) => {
      const turns = chatSnapshot?.state?.turns;
      const existing = idempotencyKey && Array.isArray(turns) ? turns.find(t => (t?.turnId || t?.id) === turnId) : null;
      if (replayOnly && !existing) {
        return { ok: false, code: 'turn-not-found', sessionId, turnId, message: 'The acknowledged turn is not present in the session snapshot' };
      }
      if (existing && !wait) return { ok: true, sessionId, turnId, status: 'started', reply: null, toolCalls: [] };
      if (existing) {
        for (const part of Array.isArray(existing.responseParts) ? existing.responseParts : []) {
          if (part?.kind === 'markdown' && !partsById.has(part.id)) appendReply(part.id, part.content || '');
          if (part?.kind === 'toolCall') {
            upsertToolCall(part.toolCallId || part.id, {
              toolName: part.toolName || part.name || 'tool', status: part.status ?? null,
              message: boundText(part.pastTenseMessage || part.invocationMessage || '', 500) || null,
            });
          }
        }
        const state = existing.state ?? existing.status;
        if (existing.error || ['error', 'failed', 'cancelled', 'canceled'].includes(state)) {
          outcome = { status: 'error', error: boundText(existing.error?.message || existing.error || 'Turn failed', 500) };
        } else if (state === 'complete' || state === 'completed') outcome = { status: 'completed' };
        if (outcome) resolveDone();
      }
      if (!outcome && chatSub) {
        (async () => {
          try {
            for await (const ev of chatSub) {
              const action = ev?.params?.action;
              if (action && action.turnId === turnId) handleAction(action);
            }
          } catch {}
          resolveDone();
        })().catch(() => {});
      }
      if (!existing) {
        beforeDispatch?.();
        ahp.dispatch(defaultChat, {
          type: 'chat/turnStarted',
          turnId,
          startedAt: new Date().toISOString(),
          message: { text, origin: { kind: 'user' } },
        });
        const confirmed = (await waitFor(started, 3000)) === true;
        if (!wait) {
          if (requireAcknowledgement && !confirmed) throw new Error(`AHP did not acknowledge turn "${turnId}"`);
          return { ok: true, sessionId, turnId, status: confirmed ? 'started' : 'dispatched', reply: null, toolCalls: [] };
        }
      }
      await waitFor(done, timeoutMs);
      if (!outcome) {
        return { ok: false, code: 'turn-timeout', sessionId, turnId, message: `Turn ${turnId} did not complete within ${timeoutMs}ms` };
      }
      if (outcome.status === 'error') {
        return { ok: false, code: 'turn-failed', sessionId, turnId, message: outcome.error };
      }
      return {
        ok: true,
        sessionId,
        turnId,
        status: 'completed',
        reply: replyParts.map(p => p.content).join(''),
        truncated,
        toolCalls,
      };
    },
  });
}

/**
 * Projects raw AHP chat turns into a bounded, agent-friendly list containing only the last `limit` turns.
 */
export function projectAhpTurns(rawTurns, limit = 50) {
  const list = Array.isArray(rawTurns) ? rawTurns : [];
  const bounded = Math.min(Math.max(Math.trunc(limit) || 1, 1), AHP_TRANSCRIPT_MAX_TURNS);
  return {
    totalTurns: list.length,
    turns: list.slice(-bounded).map(t => {
      const parts = Array.isArray(t?.responseParts) ? t.responseParts : [];
      return {
        turnId: t?.turnId || t?.id || null,
        prompt: boundText(t?.message?.text ?? t?.userMessage?.text ?? ''),
        origin: t?.message?.origin?.kind || null,
        state: t?.state ?? null,
        reply: boundText(parts.filter(p => p?.kind === 'markdown').map(p => p.content || '').join('')),
        toolCalls: parts
          .filter(p => p?.kind === 'toolCall')
          .slice(0, AHP_TOOL_CALLS_MAX)
          .map(p => ({
            toolCallId: p.toolCallId || p.id || null,
            toolName: p.toolName || p.name || 'tool',
            status: p.status ?? null,
            message: boundText(p.pastTenseMessage || p.invocationMessage || '', 500) || null,
          })),
        error: t?.error ? boundText(t.error.message || String(t.error), 500) : null,
      };
    }),
  };
}

/** Reads the last `limit` turns of a live session's default chat over the Host's loopback AHP socket. */
export async function readAhpChatTranscript({ hostUrl, sessionId, sessionUri = null, limit = 50, AhpClient, WebSocketTransport, clientId = null } = {}) {
  if (!hostUrl || !sessionId || !AhpClient || !WebSocketTransport) {
    throw new Error('readAhpChatTranscript requires hostUrl, sessionId, AhpClient, and WebSocketTransport');
  }
  return withLoopbackAhp({
    hostUrl,
    sessionUri,
    sessionId,
    AhpClient,
    WebSocketTransport,
    clientId,
    onChatSubscribed: async ({ chatSnapshot }) => ({
      ok: true,
      sessionId,
      ...projectAhpTurns(chatSnapshot?.state?.turns, limit),
    }),
  });
}

const pendingContinuations = new Map(); // sessionId -> { notes: string[], scheduled: boolean }

export function trackHostSessionActivity(session, pendingMap = pendingContinuations, { initiallyIdle = false } = {}) {
  const activity = { idle: initiallyIdle, inFlight: 0 };
  const unsubscribers = [
    session.on('user.message', () => { activity.idle = false; }),
    session.on('assistant.turn_start', () => { activity.idle = false; }),
    session.on('session.idle', () => { activity.idle = true; }),
  ];
  activity.quietBoundary = () => ({
    ahpIdle: activity.idle && activity.inFlight === 0,
    queuedTurns: (pendingMap.get(session.sessionId)?.notes.length || 0) + activity.inFlight,
  });
  activity.dispose = () => { for (const unsubscribe of unsubscribers) unsubscribe?.(); };
  return activity;
}

export async function readHostSessionForAdmission(connector, sessionId, { allowCompensatedCreate = false } = {}) {
  const session = await lookupHostSession(connector, sessionId);
  const compensated = allowCompensatedCreate && session?.status === 'closed' && session.compensatedInstantiationRevision === session.revision;
  if ((session?.status === 'closed' && !compensated) || session?.status === 'draining') {
    throw Object.assign(new Error(`Session "${sessionId}" is ${session.status}`), { code: 'session-not-active' });
  }
  return session;
}

export function readHostRetirementRecord(baseDir, sessionId, retirementId) {
  if (!isGatewayStateId(sessionId) || !isGatewayStateId(retirementId)) return null;
  const path = hostRetirementReplyPath(baseDir, sessionId);
  if (!existsSync(path)) return null;
  const record = readVersionedState(path, { label: 'Host retirement reply' });
  return record.retirementId === retirementId && record.sessionId === sessionId ? record : null;
}

function hostRetirementReplyPath(baseDir, sessionId) {
  const dir = join(baseDir, 'retired-sessions');
  assertNotSymlinkIfExists(dir, 'Host retirement reply directory');
  const digest = createHash('sha256').update(sessionId).digest('hex');
  const path = join(dir, `${digest}.json`);
  assertNotSymlinkIfExists(path, 'Host retirement reply');
  return path;
}

export function persistHostRetirementReply(baseDir, sessionId, reply) {
  const path = hostRetirementReplyPath(baseDir, sessionId);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeVersionedStateAtomic(path, reply, { label: 'Host retirement reply' });
}

export function captureHostTerminalBoundary(baseDir, sessionId, {
  sessionStateDir = join(baseDir, 'session-state'),
  spoolDir = join(baseDir, 'session-logging', 'spool'),
  scopeKey = 'default',
} = {}) {
  if (!isGatewayStateId(sessionId)) return null;
  const sourcePath = join(realpathSync(sessionStateDir), sessionId, 'events.jsonl');
  if (realpathSync(sourcePath) !== sourcePath) return null;
  const cursor = markSourceTerminal({
    spoolDir, scopeKey, sourceId: sessionId, sourcePath,
  });
  return {
    sourceId: cursor.sourceId, scopeKey: cursor.scopeKey,
    sourceGeneration: cursor.terminalGeneration, terminalPosition: cursor.terminalPosition,
  };
}

/**
 * Coalesces one or more terminal venue tool notifications into ONE post-idle continuation turn
 * dispatched over loopback AHP `chat/turnStarted` (never raw `session.send`, which bypasses
 * AHP `activeClients[].tools` synchronization).
 */
export function schedulePostIdleContinuation({
  session,
  sessionId,
  prompt,
  dispatchTurn,
  onLog,
  pendingMap = pendingContinuations,
  onSettled = null,
  interrupt = false,
  keepQueued = false,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
}) {
  if (!session || !sessionId || !prompt || typeof session.on !== 'function' || typeof dispatchTurn !== 'function') return;
  let state = pendingMap.get(sessionId);
  if (!state) {
    state = { notes: [], scheduled: false };
    pendingMap.set(sessionId, state);
  }
  state.notes.push(String(prompt));
  if (state.scheduled) return;
  state.scheduled = true;

  let fired = false;
  let unsub = null;
  let unsubShutdown = null;
  let guardTimer;
  let nextTurnTimer;
  const unsubscribe = fn => { if (typeof fn === 'function') { try { fn(); } catch {} } };
  const settled = () => { if (typeof onSettled === 'function') { try { onSettled(sessionId); } catch {} } };
  state.cancel = () => {
    if (pendingMap.get(sessionId) !== state) return;
    fired = true;
    clearTimer(guardTimer);
    clearTimer(nextTurnTimer);
    unsubscribe(unsub);
    unsubscribe(unsubShutdown);
    pendingMap.delete(sessionId);
    settled();
  };
  const trigger = () => {
    if (fired) return;
    fired = true;
    unsubscribe(unsub);
    unsub = null;
    clearTimer(guardTimer);
    // Allow a brief settle tick for AHP turn completion + activeClientSet confirmation before starting the next turn.
    nextTurnTimer = setTimer(() => {
      if (pendingMap.get(sessionId) !== state) return;
      unsubscribe(unsubShutdown);
      const combinedPrompt = state.notes.join('\n');
      if (typeof onLog === 'function') onLog({ event: 'host-venue-auto-continue', sessionId, coalescedCount: state.notes.length });
      // Invoke dispatchTurn before deleting pendingMap entry so Host continuation tracking sees zero gap.
      let turnPromise;
      try { turnPromise = Promise.resolve(dispatchTurn(combinedPrompt)); }
      catch (err) { turnPromise = Promise.reject(err); }
      pendingMap.delete(sessionId);
      turnPromise
        .catch(err => {
          if (typeof onLog === 'function') onLog({ event: 'host-venue-auto-continue-error', sessionId, error: err?.message || String(err) });
        })
        .finally(settled);
    }, 200);
    nextTurnTimer?.unref?.();
  };
  unsub = session.on('session.idle', trigger);
  if (keepQueued) {
    unsubShutdown = session.on('session.shutdown', state.cancel);
  } else {
    guardTimer = setTimer(state.cancel, 15_000);
    guardTimer?.unref?.();
  }
  if (interrupt && typeof session.abort === 'function') {
    setImmediate(() => {
      if (!fired && pendingMap.get(sessionId) === state) {
        Promise.resolve().then(() => session.abort()).catch(err => {
          onLog?.({ event: 'host-venue-turn-interrupt-error', sessionId, error: err.message });
        });
      }
    }).unref();
  }
}

export function createHostReloadQueue() {
  const pending = new Map();
  const active = new Map();
  return {
    pending,
    cancel(id) {
      pending.get(id)?.cancel?.();
      active.get(id)?.abort();
    },
    has: id => pending.has(id) || active.has(id),
    isActive: id => active.has(id),
    get size() { return pending.size + active.size; },
    async run(id, work) {
      const controller = new AbortController();
      active.set(id, controller);
      try { return await work(controller.signal); }
      finally { active.delete(id); }
    },
  };
}

export function readHostQuietBoundary(activity, { sessionBusy, pendingReload = false }) {
  const quiet = activity?.quietBoundary();
  if (!quiet) return undefined;
  return {
    ahpIdle: quiet.ahpIdle && !sessionBusy && !pendingReload,
    queuedTurns: quiet.queuedTurns + Number(pendingReload),
  };
}

export function buildControlToolsForSession({
  defineTool,
  controlClient,
  reloadControlClient,
  hostId,
  muxer,
  getSessionId,
  getSession,
  dispatchContinuation,
  onLog,
  pendingContinuationsMap = pendingContinuations,
  onContinuationSettled = null,
  scheduleContinuation = schedulePostIdleContinuation,
  reloadQueue = createHostReloadQueue(),
  reloadRetryDelay = (ms, options) => sleep(ms, undefined, options),
}) {
  const controlTools = AGENT_TOOL_OPS.map(spec => defineTool(spec.name, {
    description: spec.description,
    parameters: spec.parameters,
    skipPermission: true,
    ...(spec.isTerminal ? { isTerminal: true } : {}),
    handler: async rawArgs => {
      const args = rawArgs && typeof rawArgs === 'object' ? { ...rawArgs } : {};
      const currentSid = getSessionId();
      if (spec.defaultSessionId && !args.sessionId && currentSid) {
        args.sessionId = currentSid;
      }
      if (typeof onLog === 'function') onLog({ event: 'host-control-tool-call', tool: spec.name, args });

      if (spec.op === 'hosts.reload') {
        const session = getSession?.();
        if (!currentSid || !session) return JSON.stringify({ ok: false, error: 'Session is not active' });
        if (!reloadControlClient) return JSON.stringify({ ok: false, error: 'Host reload control is unavailable' });
        if (!reloadQueue.has(currentSid)) {
          const reloadKey = randomUUID();
          scheduleContinuation({
            session, sessionId: currentSid, pendingMap: reloadQueue.pending, onLog, onSettled: onContinuationSettled, keepQueued: true,
            prompt: 'Reload Host guidance',
            dispatchTurn: () => reloadQueue.run(currentSid, async signal => {
              const request = {
                sessionId: currentSid, sourceHostId: hostId, targetHostId: args.targetHostId, reason: args.reason, reloadKey,
              };
              let continuationPending = false;
              let failure;
              let quietRetries = 0;
              let continuationRetries = 0;
              const notifySourceFailure = async () => {
                if (failure.detail?.sourceRecoveryNoticeSent) return;
                if (!dispatchContinuation) throw failure;
                await dispatchContinuation(currentSid, `[Aperture Host] Guidance reload did not complete: ${failure.message}`.slice(0, 4000));
              };
              for (;;) {
                try {
                  const result = await reloadControlClient.call('hosts.reload', request);
                  if (!result.continuationError) return;
                  continuationPending = true;
                  failure = new Error(result.continuationError);
                } catch (error) {
                  failure = error;
                  if (['session-not-idle', 'not-idle'].includes(error.code)) {
                    const retrySignal = continuationPending ? undefined : signal;
                    if (retrySignal?.aborted) return;
                    // Allow a 125 s Venue call to settle, without delaying a short turn unnecessarily.
                    if (quietRetries >= 28) break;
                    try { await reloadRetryDelay(Math.min(100 * 4 ** quietRetries++, 5000), { signal: retrySignal }); }
                    catch (err) { if (!retrySignal?.aborted) throw err; }
                    if (retrySignal?.aborted) return;
                    continue;
                  }
                  if (!continuationPending && error.code) break;
                }
                const delay = [100, 400][continuationRetries++];
                if (!delay) break;
                await reloadRetryDelay(delay);
              }
              if (!continuationPending && failure?.code) return notifySourceFailure();
              try {
                const report = await reloadControlClient.call('hosts.reload', { ...request, reportContinuationFailure: true });
                if (report.continuationError) throw new Error(report.continuationError);
              } catch (error) {
                if (!continuationPending && !signal.aborted && dispatchContinuation) return notifySourceFailure();
                throw new Error(`Could not deliver the reload continuation or failure notice: ${error.message}`, { cause: failure });
              }
            }),
          });
        }
        return JSON.stringify({ ok: true, scheduled: true });
      }

      if (spec.op === 'venues.attach') {
        if (args.venueId !== undefined && args.venueIds === undefined && args.targets === undefined) {
          const { venueId, prefix } = args;
          args.targets = [{ venueId, ...(prefix !== undefined ? { prefix } : {}) }];
          delete args.venueId;
          delete args.prefix;
        }
        const res = await controlClient.call(spec.op, args);
        const session = getSession?.();
        if (res.requiresTurnBoundary && session && args.sessionId === currentSid) {
          scheduleContinuation({
            session, sessionId: currentSid, interrupt: true,
            prompt: `[Aperture Host] Venue attachment updated the callable tools or guidance. Finished attachments: ${JSON.stringify(res.attachments)}. Continue fulfilling the user's request.`,
            dispatchTurn: prompt => dispatchContinuation(currentSid, prompt),
            pendingMap: pendingContinuationsMap, onSettled: onContinuationSettled, onLog,
          });
        }
        return JSON.stringify(res, null, 2);
      }

      if (spec.op === 'venues.list' && currentSid) {
        const [venues, attached] = await Promise.all([
          controlClient.call(spec.op, args),
          controlClient.call('venues.muxRoster', { sessionId: currentSid, hostId }).catch(() => []),
        ]);
        return JSON.stringify({ venues, attached: attached.map(({ attachmentId, leaseId, ...capability }) => capability) }, null, 2);
      }

      if (!spec.isTerminal) {
        const res = await controlClient.call(spec.op, args);
        return JSON.stringify(res, null, 2);
      }

      const session = typeof getSession === 'function' ? getSession() : null;
      const targetsThisSession = Boolean(currentSid && (!args.sessionId || args.sessionId === currentSid));
      try {
        const res = await controlClient.call(spec.op, args);
        if (targetsThisSession && session) {
          const venue = res?.venue || null;
          const att = res?.attachment || (res?.attachmentId ? res : null);
          const prefix = att?.prefix || venue?.prefix || args.prefix || 'venue';
          const repo = venue?.metadata?.repo || venue?.sourceId || args.repo || args.sourceId || '';
          const workspace = venue?.workspace || '';
          const tools = [...(att?.muxedTools ?? []), ...(att?.fallbackTools ?? venue?.tools ?? [])];
          const toolsList = tools.length ? tools.join(', ') : `${prefix}_*`;
          const details = [
            repo ? `repo=${repo}` : null,
            workspace ? `worktree=${workspace}` : null,
            `prefix=${prefix}`,
            `tools=[${toolsList}]`,
          ].filter(Boolean).join(', ');
          scheduleContinuation({
            session,
            sessionId: currentSid,
            prompt: `[Aperture Host] Venue "${prefix}" is now attached (${details}). Continue fulfilling the user's request using its available tools.`,
            dispatchTurn: promptText => dispatchContinuation(currentSid, promptText),
            onLog,
            pendingMap: pendingContinuationsMap,
            onSettled: onContinuationSettled,
          });
        }
        return JSON.stringify(res, null, 2);
      } catch (err) {
        if (targetsThisSession && session) {
          scheduleContinuation({
            session,
            sessionId: currentSid,
            prompt: `[Aperture Host] Venue attachment via ${spec.name} failed: ${err.message}. Report this error clearly to the user.`,
            dispatchTurn: promptText => dispatchContinuation(currentSid, promptText),
            onLog,
            pendingMap: pendingContinuationsMap,
            onSettled: onContinuationSettled,
          });
        }
        return JSON.stringify({ ok: false, error: err.message }, null, 2);
      }
    },
  }));
  const executionTools = CORE_MUXED_VENUE_TOOLS.map(({ name, description, parameters }) => defineTool(name, {
    description,
    parameters,
    skipPermission: true,
    handler: async (args, invocation) => {
      const result = await muxer.execute(getSessionId(), name, args, invocation?.toolCallId);
      if (result?.success !== true) throw new Error(result?.error?.message || 'Venue tool execution failed');
      return result.content?.map(item => item.text ?? '').join('\n') ?? '';
    },
  }));
  return [...controlTools, ...executionTools];
}

export function createHostSessionLifecycle({
  sessionCache = new Map(), resumeSession, getSessionStatus, getSessionRecord, unpublishSession, publishSession,
  onLog = () => {}, maxTerminalEntries = 1024, serialize,
} = {}) {
  const tails = new Map();
  const lifecycleGenerations = new Map();
  // A Gateway snapshot may still report active after the Host has acknowledged a stop.
  const stoppedLocally = new Set();
  const awaitingClosure = new Set();
  let pruneTimer = null;
  let pruning = false;
  let disposed = false;

  function withSessionLifecycleLock(sessionId, run) {
    if (serialize) return serialize(sessionId, run);
    const next = (tails.get(sessionId) ?? Promise.resolve()).then(run);
    const tail = next.catch(() => {});
    tails.set(sessionId, tail);
    return next.finally(() => {
      if (tails.get(sessionId) === tail) tails.delete(sessionId);
    });
  }

  async function checkLifecycle(sessionId, generation, { discardUnregistered = false, authorize, allowLegacy } = {}) {
    if (!getSessionRecord) {
      await authorize?.(null);
      return null;
    }
    const lastGeneration = lifecycleGenerations.get(sessionId) ?? 0;
    const session = await getSessionRecord(sessionId);
    await authorize?.(session);
    if (!session) {
      if (discardUnregistered && generation === undefined && lastGeneration === 0) return null;
      return { ok: false, code: 'not-found', message: 'Gateway has no record for this session' };
    }
    if (generation === undefined && (allowLegacy === true
      || (allowLegacy === undefined && lastGeneration === 0 && session.lifecycleGeneration == null))) return session;
    if (!Number.isSafeInteger(generation) || generation < 1 || generation < lastGeneration || generation !== session.lifecycleGeneration) {
      return { ok: false, code: 'stale-lifecycle-generation', message: 'Gateway has superseded this session lifecycle request' };
    }
    lifecycleGenerations.set(sessionId, generation);
    return session;
  }

  function markClosed(sessionId) {
    stoppedLocally.add(sessionId);
    awaitingClosure.add(sessionId);
    if (!getSessionStatus && awaitingClosure.size > maxTerminalEntries) {
      const oldest = awaitingClosure.values().next().value;
      awaitingClosure.delete(oldest);
      stoppedLocally.delete(oldest);
    }
    armClosurePrune();
  }

  function restore(sessionId, fn, explicit = false, freshCreate = false) {
    return withSessionLifecycleLock(sessionId, async () => {
      const closed = awaitingClosure.has(sessionId);
      if ((closed && !freshCreate) || (!closed && !explicit && stoppedLocally.has(sessionId))) return null;
      const result = await fn();
      if ((explicit && result && result.ok !== false) || (freshCreate && result?.ok)) {
        stoppedLocally.delete(sessionId);
        awaitingClosure.delete(sessionId);
      }
      return result;
    });
  }

  function suspend(sessionId, options = {}, terminal = false) {
    return withSessionLifecycleLock(sessionId, async () => {
      if (typeof options === 'function') {
        const reply = await options();
        if (reply?.ok && terminal) markClosed(sessionId);
        else if (reply?.ok) stoppedLocally.add(sessionId);
        return reply;
      }
      const { generation, authorize, allowLegacy, checkQuiet } = options;
      const central = await checkLifecycle(sessionId, generation, { authorize, allowLegacy });
      if (central?.ok === false) return central;
      const record = sessionCache.get(sessionId);
      let restorePublication = false;
      try {
        if (checkQuiet && record && record.published !== false) {
          if (typeof unpublishSession !== 'function' || typeof publishSession !== 'function') {
            throw new Error('Host cannot fence direct session turns before suspension');
          }
          await unpublishSession(sessionId);
          record.published = false;
          restorePublication = true;
        }
        // Check after fencing direct AHP turns. A cold Host has no runtime to disconnect.
        const quiet = checkQuiet ? (record ? checkQuiet(record) : { ahpIdle: true, queuedTurns: 0 }) : null;
        if (checkQuiet && (!quiet?.ahpIdle || quiet.queuedTurns !== 0)) {
          return { ok: false, code: 'session-not-idle', message: 'Finish the current turn before reloading guidance', ...quiet };
        }
        if (record) {
          if (typeof record.session?.disconnect === 'function') await record.session.disconnect();
          else if (typeof record.session?.abort === 'function') await record.session.abort();
          else return { ok: false, code: 'host-suspend-failed', message: 'Session handle cannot be suspended' };
          sessionCache.delete(sessionId);
        }
        restorePublication = false;
        stoppedLocally.add(sessionId);
        onLog({ event: 'host-session-suspended', sessionId });
        return { ok: true, sessionId, suspended: true, resumable: true, ...quiet };
      } catch (error) {
        return { ok: false, code: 'host-suspend-failed', message: error.message };
      } finally {
        if (restorePublication) {
          try {
            const pub = await publishSession(sessionId);
            record.sessionUri = pub?.resource || pub?.sessionUri || record.sessionUri;
            record.published = true;
          } catch (error) {
            onLog({ event: 'host-session-republish-failed', sessionId, error: error.message });
          }
        }
      }
    });
  }

  function resume(sessionId, { recoverPendingClose = false, generation, authorize, allowLegacy, allowPendingClose = false } = {}) {
    return withSessionLifecycleLock(sessionId, async () => {
      const central = await checkLifecycle(sessionId, generation, { authorize, allowLegacy });
      if (central?.ok === false) return central;
      if (central || getSessionStatus) {
        const status = central?.status ?? await getSessionStatus(sessionId);
        if (status === 'closed') return { ok: false, code: 'conflict', message: 'Session is closed' };
        if (!status) return { ok: false, code: 'not-found', message: 'Gateway has no record for this session' };
      }
      const settling = recoverPendingClose && allowPendingClose && typeof authorize === 'function';
      if ((awaitingClosure.has(sessionId) && !recoverPendingClose)
        || (central?.metadata?.hostClosePending === true && !(settling && central.status === 'suspended' && central.retirementNeedsSettlement === true))) {
        return { ok: false, code: 'conflict', message: 'Session is closing' };
      }
      const existing = sessionCache.get(sessionId);
      if (existing && existing.published !== false) {
        return { ok: true, sessionId, sessionUri: existing.sessionUri, resumed: true, alreadyActive: true };
      }
      const record = await resumeSession(sessionId, { recoverPendingClose: settling });
      sessionCache.set(sessionId, record);
      awaitingClosure.delete(sessionId);
      stoppedLocally.delete(sessionId);
      onLog({ event: 'host-session-resumed', sessionId, sessionUri: record.sessionUri });
      return { ok: true, sessionId, sessionUri: record.sessionUri, resumed: true };
    });
  }

  function armClosurePrune(delay = 1000) {
    if (disposed || pruning || pruneTimer || !getSessionStatus || !awaitingClosure.size) return;
    pruneTimer = setTimeout(() => { pruneTimer = null; void pruneClosedTombstones(); }, delay);
    pruneTimer.unref();
  }

  async function pruneClosedTombstones() {
    if (disposed || pruning || !getSessionStatus) return;
    pruning = true;
    let removed = 0;
    try {
      const batch = [];
      for (const sessionId of awaitingClosure) {
        batch.push(sessionId);
        if (batch.length === 32) break;
      }
      for (const sessionId of batch) {
        if (disposed) break;
        await withSessionLifecycleLock(sessionId, async () => {
          if (!awaitingClosure.has(sessionId)) return;
          let status;
          try { status = await getSessionStatus(sessionId); } catch { /* Keep the tombstone until closure is confirmed. */ }
          awaitingClosure.delete(sessionId);
          if (status === 'closed') {
            stoppedLocally.delete(sessionId);
            lifecycleGenerations.delete(sessionId);
            removed += 1;
          } else {
            awaitingClosure.add(sessionId);
          }
        });
      }
    } finally {
      pruning = false;
      armClosurePrune(removed > 0 ? 1000 : 30_000);
    }
  }

  function rehydrate(sessionId, isStillActive) {
    return withSessionLifecycleLock(sessionId, async () => {
      const existing = sessionCache.get(sessionId);
      if ((existing && existing.published !== false) || stoppedLocally.has(sessionId) || !await isStillActive(sessionId)) return null;
      const record = await resumeSession(sessionId);
      sessionCache.set(sessionId, record);
      return record;
    });
  }

  function close(sessionId, { preserveState = false, generation, discardUnregistered = false, authorize } = {}) {
    return withSessionLifecycleLock(sessionId, async () => {
      const central = await checkLifecycle(sessionId, generation, { discardUnregistered, authorize });
      if (central?.ok === false) return central;
      const record = sessionCache.get(sessionId);
      if (record) {
        try {
          if (!preserveState && typeof record.session?.destroy === 'function') await record.session.destroy();
          else if (typeof record.session?.disconnect === 'function') await record.session.disconnect();
          else if (preserveState && typeof record.session?.abort === 'function') await record.session.abort();
          else return { ok: false, code: 'host-close-failed', message: 'Session handle cannot be retired' };
        } catch (error) {
          return { ok: false, code: 'host-close-failed', message: error.message };
        }
        sessionCache.delete(sessionId);
      }
      markClosed(sessionId);
      onLog({ event: 'host-session-closed', sessionId });
      return { ok: true, sessionId, closed: true };
    });
  }

  return {
    withSessionLifecycleLock, suspend, resume, rehydrate, close, pruneClosedTombstones,
    run: withSessionLifecycleLock, restore, pendingSessionIds: () => [...tails.keys()],
    isStoppedLocally: sessionId => stoppedLocally.has(sessionId),
    forgetSuspended: sessionId => stoppedLocally.delete(sessionId),
    checkLifecycle, markClosed,
    dispose() { disposed = true; clearTimeout(pruneTimer); },
  };
}

export function createHostVenueProjectionLifecycle({ canRefresh, readRoster, connectProjection, onError }) {
  const entries = new Map();
  const current = (sessionId, entry) => entries.get(sessionId) === entry && canRefresh(sessionId);

  function resetRetry(entry) {
    clearTimeout(entry.retryTimer);
    entry.retryTimer = undefined;
    entry.attempts = 0;
  }

  function retry(sessionId, entry) {
    if (!current(sessionId, entry) || entry.retryTimer || entry.attempts >= 6) return;
    // Retry at 250 ms, doubling to 8 s. A successful publication starts a new retry budget.
    entry.retryTimer = setTimeout(() => {
      entry.retryTimer = undefined;
      if (current(sessionId, entry)) {
        refresh(sessionId, { flush: true }).catch(() => {});
      }
    }, 250 * 2 ** entry.attempts++);
    entry.retryTimer.unref?.();
  }

  function refresh(sessionId, { flush = false } = {}) {
    if (!canRefresh(sessionId)) return;
    let entry = entries.get(sessionId);
    if (!entry) {
      entry = { tail: Promise.resolve(), projection: null, attempts: 0 };
      entries.set(sessionId, entry);
    }
    const update = entry.tail.then(async () => {
      if (!current(sessionId, entry)) return;
      const roster = await readRoster(sessionId);
      if (!current(sessionId, entry)) return;
      if (!entry.projection || entry.projection.closed) {
        const projection = await connectProjection(sessionId, {
          clientId: `aperture-venue-mux-${sessionId}`,
          onUnexpectedClose(lost) {
            if (current(sessionId, entry) && entry.projection === lost) {
              entry.projection = null;
              retry(sessionId, entry);
            }
          },
          onPublished(published) {
            if (current(sessionId, entry) && entry.projection === published && !published.closed) resetRetry(entry);
          },
          onPublishError(failed, err) {
            if (current(sessionId, entry) && entry.projection === failed) {
              onError(sessionId, err);
              retry(sessionId, entry);
            }
          },
        });
        if (!current(sessionId, entry)) {
          await projection.close();
          return;
        }
        if (projection.closed) {
          throw new Error('Venue projection subscription ended during connect');
        }
        entry.projection = projection;
      }
      const projection = entry.projection;
      const boundary = await projection.update(roster, { flush });
      if (flush && current(sessionId, entry) && entry.projection === projection && !projection.closed) resetRetry(entry);
      return boundary;
    });
    entry.tail = update.catch(err => {
      onError(sessionId, err);
      retry(sessionId, entry);
    });
    return update;
  }

  async function close(sessionId) {
    const entry = entries.get(sessionId);
    if (!entry) return;
    entries.delete(sessionId);
    resetRetry(entry);
    await entry.projection?.close();
    await entry.tail;
  }

  return { refresh, close, closeAll: () => Promise.all([...entries.keys()].map(close)) };
}

/**
 * Starts a production Aperture AHP Host:
 * - Acquires Copilot inference credentials on demand via Aperture Vault over Gateway (or explicit env var).
 * - Runs `@microsoft/copilot-sdk` `startAhpHost` on loopback with durable `0700` state storage.
 * - Registers BOTH `ahp-host` (raw AHP WebSocket tunnel) and `ahp-host-control` (including stateless `decision.ask`)
 *   on Gateway and upserts itself into `gateway-control/1` (`hosts.upsert`).
 * - Equips every session with live Gateway Control Plane tools (`aperture_venues_provision`, etc.) so agents
 *   can dynamically provision and attach additional repo worktree Venues on demand.
 */
export async function startProductionAhpHost({
  connector,
  hostId,
  machineId,
  computeId = null,
  service = 'ahp-host',
  controlService = 'ahp-host-control',
  role = 'provider',
  generation = 1,
  workspace,
  baseDir,
  sessionLogging = undefined,
  pluginDir = null,
  harnessMode = null,
  stateVolume = null,
  runtime = 'podman',
  model = 'claude-haiku-5.5',
  vaultBindingId = 'copilot-inference',
  vaultTargetUrl = 'https://api.github.com',
  githubTokenEnv = null,
  sdkDir = null,
  guidanceFingerprint = undefined,
  guidanceSources = [],
  availableGuidanceProvenance = null,
  readCurrentGuidanceFingerprint = null,
  loadSdkPackages = loadAhpSdkPackages,
  onLog = null,
} = {}) {
  if (!connector || !hostId || !machineId || !workspace || !baseDir) {
    throw new Error('startProductionAhpHost requires connector, hostId, machineId, workspace, and baseDir');
  }
  const log = ev => { if (typeof onLog === 'function') onLog(ev); };

  const absWorkspace = resolve(workspace);
  const absBaseDir = resolve(baseDir);
  const provenancePath = join(absWorkspace, 'harness-provenance.json');
  const loadedGuidance = guidanceFingerprint ?? (existsSync(provenancePath) ? readProjectedGuidanceFingerprint(provenancePath) : null);
  const guidanceTracker = createStaleGuidanceTracker();
  if (loadedGuidance) {
    let existingParent = absBaseDir;
    while (!existsSync(existingParent) && dirname(existingParent) !== existingParent) existingParent = dirname(existingParent);
    const statePath = resolve(realpathSync(existingParent), relative(existingParent, absBaseDir));
    const fromProjection = relative(realpathSync(absWorkspace), statePath);
    if (!fromProjection || (!isAbsolute(fromProjection) && fromProjection.split(/[\\/]/u)[0] !== '..')) {
      throw new Error('Host state must be outside the read-only guidance workspace');
    }
  } else mkdirSync(absWorkspace, { recursive: true });
  mkdirSync(absBaseDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    try { chmodSync(absBaseDir, 0o700); } catch {}
  }
  try { recoverInterruptedSessionSwaps(absBaseDir); } catch {}

  let sdkPackages = null;
  let client = null;
  let host = null;
  let ahpHost = null;
  let ahpPort = null;
  let tokenSource = 'vault';
  let tokenExpiresAtMs = 0;
  let hostStatus = 'starting';
  let initPromise = null;
  let providersReady = false;

  const controlClient = createGatewayControlClient({ connector });
  const muxer = createVenueToolMuxer({
    async getAttachments(sessionId) {
      const attachments = await controlClient.call('venues.muxRoster', { sessionId, hostId });
      return attachments.map(attachment => ({
        ...attachment,
        executor: call => controlClient.call('venues.executeMuxed', {
          ...call, sessionId, hostId, attachmentId: attachment.attachmentId, leaseId: attachment.leaseId,
        }),
      }));
    },
  });
  const stateClient = createGatewayStateClient({ connector });
  // Authority callbacks must not wait behind the Host's own rollout.resume request.
  const lifecycleAuthorityClient = createGatewayControlClient({ connector });
  // Source suspension can wait for a Venue roster request on controlClient.
  const reloadControlClient = createGatewayControlClient({ connector });
  const guidanceClient = loadedGuidance ? createGatewayControlClient({ connector }) : null;

  function withGuidanceNotice(config, getSessionId) {
    if (!guidanceClient) return config;
    return {
      ...config,
      hooks: {
        ...config.hooks,
        onUserPromptSubmitted: async (input, invocation) => {
          const output = await config.hooks?.onUserPromptSubmitted?.(input, invocation);
          const sessionId = getSessionId();
          if (!sessionId) return output;
          try {
            const state = await guidanceClient.call('sessions.get', { sessionId });
            if (state.metadata?.hostId !== hostId) return output;
            const notice = consumeRecordedGuidanceNotice(guidanceTracker, sessionId, state, loadedGuidance);
            if (!notice) return output;
            // Gateway admission also deduplicates a notice across Host restarts.
            const reply = await guidanceClient.call('hosts.ackGuidanceNotice', {
              hostId, sessionId, digest: notice.availableDigest, severity: notice.severity,
            });
            if (reply.acknowledged) {
              return { ...output, additionalContext: [output?.additionalContext, notice.text].filter(Boolean).join('\n') };
            }
          } catch (error) {
            log({ event: 'host-guidance-notice-unavailable', hostId, sessionId, code: error.code || 'notice-failed' });
          }
          return output;
        },
      },
    };
  }
  const effectiveHarnessMode = harnessMode || (pluginDir ? 'ro-slot' : 'checkout-free');
  const approveAll = async () => ({ kind: 'approved' });
  const sessionCache = new Map(); // sessionId -> { sessionId, sessionUri, session, published }
  const queueAdmissionInstanceId = randomUUID();
  let hostDisposing = false;
  const { refresh: refreshVenueProjection, close: closeVenueProjection, closeAll: closeVenueProjections } = createHostVenueProjectionLifecycle({
    canRefresh: sessionId => !hostDisposing && Boolean(host?.url) && sessionCache.has(sessionId) && !closingSessions.has(sessionId),
    onError: (sessionId, err) => log({ event: 'host-venue-projection-error', hostId, sessionId, error: err.message }),
    async readRoster(sessionId) {
      const roster = await controlClient.call('venues.muxRoster', { sessionId, hostId, includeProjection: true });
      return roster.map(venue => {
        const route = { sessionId, hostId, attachmentId: venue.attachmentId, leaseId: venue.leaseId,
          projectionClientId: venue.projectionClientId };
        const resource = (method, params) => controlClient.call('venues.readCustomizationResource', { ...route, method, params });
        return {
          ...venue,
          isAdmitting: () => Date.parse(venue.leaseExpiresAt) > Date.now(),
          executor: call => controlClient.call('venues.executeMuxed', { ...call, ...route, nonCore: true }),
          resourceList: params => resource('resourceList', params),
          resourceRead: params => resource('resourceRead', params),
        };
      });
    },
    connectProjection(sessionId, callbacks) {
      return connectAhpVenueProjection({
        hostUrl: host.url, sessionUri: sessionCache.get(sessionId).sessionUri,
        AhpClient: sdkPackages.AhpClient, WebSocketTransport: sdkPackages.WebSocketTransport, ...callbacks,
        onError: err => log({ event: 'host-venue-projection-error', hostId, sessionId, error: err.message }),
        reservedToolNames: AGENT_TOOL_OPS.map(spec => spec.name),
      });
    },
  });
  const activities = new WeakMap();
  const closingSessions = new Set();
  const closedReplies = new Map();
  const idempotencyMap = new Map(); // idempotencyKey -> sessionId
  const sessionActivity = new Map(); // sessionId -> { busy, pendingTools, pendingToolCounter, pendingExternalTools, backgroundTasks, unsubs }
  const hostPendingContinuations = new Map(); // sessionId -> { notes, scheduled }
  const activeContinuations = new Set();
  const reloadQueue = createHostReloadQueue();
  const idleWaiters = new Set();

  function notifyIdleWaiters() {
    for (const fn of [...idleWaiters]) {
      try { fn(); } catch {}
    }
  }

  function detachSessionActivity(sessionId) {
    reloadQueue.cancel(sessionId);
    guidanceTracker.forgetSession(sessionId);
    const st = sessionActivity.get(sessionId);
    if (!st) return;
    for (const unsub of st.unsubs) {
      try { unsub(); } catch {}
    }
    sessionActivity.delete(sessionId);
    notifyIdleWaiters();
  }

  function attachSessionActivity(sessionId, session) {
    detachSessionActivity(sessionId);
    const st = {
      busy: false,
      pendingTools: new Set(),
      pendingToolCounter: 0,
      pendingExternalTools: 0,
      backgroundTasks: 0,
      unsubs: [],
    };
    sessionActivity.set(sessionId, st);
    if (typeof session?.on !== 'function') return;
    const sub = (eventType, handler) => {
      try {
        const unsub = session.on(eventType, handler);
        if (typeof unsub === 'function') st.unsubs.push(unsub);
      } catch {}
    };
    sub('user.message', () => { st.busy = true; });
    sub('assistant.turn_start', () => { st.busy = true; });
    sub('tool.execution_start', ev => {
      st.busy = true;
      const callId = ev?.data?.toolCallId;
      if (typeof callId === 'string' && callId) st.pendingTools.add(callId);
      else st.pendingToolCounter += 1;
    });
    sub('tool.execution_complete', ev => {
      const callId = ev?.data?.toolCallId;
      if (typeof callId === 'string' && callId) st.pendingTools.delete(callId);
      else st.pendingToolCounter = Math.max(0, st.pendingToolCounter - 1);
      notifyIdleWaiters();
    });
    sub('external_tool.requested', () => {
      st.busy = true;
      st.pendingExternalTools += 1;
    });
    sub('external_tool.completed', () => {
      st.pendingExternalTools = Math.max(0, st.pendingExternalTools - 1);
      notifyIdleWaiters();
    });
    sub('session.background_tasks_changed', ev => {
      const tasks = ev?.data?.backgroundTasks ?? ev?.data?.tasks;
      if (Array.isArray(tasks)) st.backgroundTasks = tasks.length;
      else if (Number.isFinite(Number(ev?.data?.count))) st.backgroundTasks = Math.max(0, Number(ev.data.count));
      notifyIdleWaiters();
    });
    const markIdle = () => {
      st.busy = false;
      st.pendingTools.clear();
      st.pendingToolCounter = 0;
      st.pendingExternalTools = 0;
      notifyIdleWaiters();
    };
    sub('session.idle', markIdle);
    sub('session.shutdown', () => {
      st.backgroundTasks = 0;
      markIdle();
    });
    sub('abort', markIdle);
  }

  function isSessionBusy(sessionId) {
    const st = sessionActivity.get(sessionId);
    if (!st) return false;
    return Boolean(st.busy || st.pendingTools.size > 0 || st.pendingToolCounter > 0 || st.pendingExternalTools > 0 || st.backgroundTasks > 0);
  }

  function sessionQuietBoundary(sessionId, record, { excludeReload = false } = {}) {
    return readHostQuietBoundary(activities.get(record.session), {
      sessionBusy: isSessionBusy(sessionId),
      pendingReload: reloadQueue.has(sessionId) && !(excludeReload && reloadQueue.isActive(sessionId)),
    });
  }

  const sessionClose = createHostSessionCloseGate(sessionCache, (record, sessionId) => {
    activities.get(record?.session)?.dispose();
    if (record?.idempotencyKey) idempotencyMap.delete(record.idempotencyKey);
    detachSessionActivity(sessionId);
    void closeVenueProjection(sessionId);
    sessionLifecycle.forgetSuspended(sessionId);
  }, {
    lookupSession: sessionId => lookupHostSession(connector, sessionId),
    onTerminalClose: sessionId => sessionLifecycle.markClosed(sessionId),
  });
  function readTerminalBoundary(sessionId) {
    try { return captureHostTerminalBoundary(absBaseDir, sessionId, sessionLogging); }
    catch (err) {
      log({ event: 'host-session-terminal-boundary-unavailable', hostId, sessionId, code: err.code || 'capture-failed' });
      return null;
    }
  }
  const withSessionOpLock = sessionClose.run;
  const sessionLifecycle = createHostSessionLifecycle({
    sessionCache, serialize: withSessionOpLock,
    unpublishSession: sessionId => {
      if (typeof host?.unpublishSession !== 'function') throw new Error('Host cannot unpublish the session');
      return host.unpublishSession(sessionId);
    },
    publishSession: sessionId => {
      sessionClose.assertCanPublish(sessionId);
      return host.publishSession(sessionId);
    },
    getSessionRecord: sessionId => stateClient.getSession(sessionId),
    getSessionStatus: async sessionId => (await stateClient.getSession(sessionId))?.status,
    resumeSession: async (sessionId, options) => {
      const central = await sessionClose.verifyPublication(sessionId, options);
      if (options?.recoverPendingClose && central?.retirementNeedsSettlement === true) {
        const { spoolDir = join(absBaseDir, 'session-logging', 'spool'), scopeKey } = sessionLogging ?? {};
        clearSourceTerminal({ spoolDir, scopeKey, sourceId: sessionId });
      }
      return resumeManagedSessionUnderLock(sessionId, { publish: true }, central);
    },
    onLog: event => log({ hostId, ...event }),
  });
  const activeDecisions = new Set();
  const sendDeduper = createSendDeduplicator();
  let hostDraining = false;
  const activeSendPromises = new Set();

  function getHostBusyState({ includePendingLifecycle = true } = {}) {
    const busySessionIds = [...sessionCache.keys()].filter(isSessionBusy);
    const activeSends = activeSendPromises.size;
    const activeDecisionCount = activeDecisions.size;
    const pendingContCount = hostPendingContinuations.size + activeContinuations.size + reloadQueue.size;
    const pendingLifecycleOps = includePendingLifecycle ? sessionClose.pendingSessionIds().length : 0;
    const busy = busySessionIds.length > 0
      || activeSends > 0
      || activeDecisionCount > 0
      || pendingContCount > 0
      || pendingLifecycleOps > 0;
    return {
      busy,
      busySessionIds,
      activeSends,
      activeDecisions: activeDecisionCount,
      pendingContinuations: pendingContCount,
      pendingLifecycleOps,
    };
  }

  async function waitForHostQuiet(waitIdleMs, { includePendingLifecycle = true } = {}) {
    const initial = getHostBusyState({ includePendingLifecycle });
    if (!initial.busy) return { quiet: true, timedOut: false, ...initial };
    const requestedMs = Number(waitIdleMs);
    const budgetMs = Number.isFinite(requestedMs) && requestedMs >= 0 ? requestedMs : 30_000;
    if (budgetMs === 0) return { quiet: false, timedOut: true, ...initial };

    return new Promise(resolveWait => {
      let settled = false;
      let timeoutTimer = null;
      let pollTimer = null;
      const finish = (timedOut) => {
        if (settled) return;
        settled = true;
        idleWaiters.delete(check);
        if (timeoutTimer) clearTimeout(timeoutTimer);
        if (pollTimer) clearInterval(pollTimer);
        const snap = getHostBusyState({ includePendingLifecycle });
        resolveWait({ quiet: !snap.busy, timedOut: timedOut && snap.busy, ...snap });
      };
      const check = () => {
        if (!getHostBusyState({ includePendingLifecycle }).busy) finish(false);
      };
      idleWaiters.add(check);
      timeoutTimer = setTimeout(() => finish(true), budgetMs);
      pollTimer = setInterval(check, 50);
      pollTimer.unref?.();
      check();
    });
  }

  async function acquireCopilotToken() {
    if (githubTokenEnv && process.env[githubTokenEnv]) {
      tokenSource = `env:${githubTokenEnv}`;
      tokenExpiresAtMs = Date.now() + 3600_000;
      return String(process.env[githubTokenEnv]).trim();
    }
    const { stream } = await connector.openStream({ service: 'vault', role: 'user' });
    const vaultRes = await requestVaultOverGatewayStream(stream, {
      op: 'token',
      bindingId: vaultBindingId,
      targetUrl: vaultTargetUrl,
    });
    if (!vaultRes?.ok || !vaultRes.token) {
      throw new Error(`Vault Copilot token acquisition failed: ${JSON.stringify(vaultRes)}`);
    }
    tokenSource = 'vault';
    const parsedExp = vaultRes.expiresAt ? Date.parse(vaultRes.expiresAt) : NaN;
    tokenExpiresAtMs = Number.isFinite(parsedExp) ? parsedExp : (Date.now() + 3000_000);
    log({ event: 'vault-token-acquired', account: vaultRes.account || null, expiresAt: vaultRes.expiresAt || null });
    return vaultRes.token;
  }

  async function dispatchContinuation(targetSessionId, promptText) {
    if (!host?.url || !sdkPackages) {
      throw new Error('AHP Host is not ready to dispatch continuation turn');
    }
    const rec = sessionCache.get(targetSessionId);
    if (!rec || closingSessions.has(targetSessionId)) throw new Error('Session is no longer available for continuation');
    return runHostVenueContinuation({
      activity: activities.get(rec.session),
      activeContinuations,
      refreshProjection: () => refreshVenueProjection(targetSessionId, { flush: true }),
      getDispatchOptions() {
        if (hostDisposing || !host?.url || sessionCache.get(targetSessionId) !== rec || closingSessions.has(targetSessionId)) {
          throw new Error('Session is no longer available for continuation');
        }
        return {
          hostUrl: host.url,
          sessionId: targetSessionId,
          sessionUri: rec.sessionUri,
          prompt: promptText,
          AhpClient: sdkPackages.AhpClient,
          WebSocketTransport: sdkPackages.WebSocketTransport,
          clientId: `aperture-host-cont-${hostId}`,
          onLog: log,
        };
      },
      onSettled: notifyIdleWaiters,
    });
  }

  async function createManagedSession({ sessionId = null, title = null, modelOverride = null, config = {} } = {}) {
    await ensureHostReady();
    let boundSession = null;
    let boundSessionId = sessionId || null;
    const tools = buildControlToolsForSession({
      defineTool: sdkPackages.defineTool,
      controlClient,
      hostId, muxer,
      getSessionId: () => boundSessionId,
      getSession: () => boundSession,
      reloadControlClient,
      reloadQueue,
      dispatchContinuation,
      onLog: log,
      pendingContinuationsMap: hostPendingContinuations,
      onContinuationSettled: notifyIdleWaiters,
    });
    const admission = createQueueTurnAdmission();
    const configured = withGuidanceNotice(config, () => boundSessionId);
    const session = await client.createSession({
      ...configured,
      hooks: { ...configured.hooks, onUserPromptSubmitted(input, invocation) {
        admission.admitTurn();
        return configured.hooks?.onUserPromptSubmitted?.(input, invocation);
      } },
      ...(sessionId ? { sessionId } : {}),
      ...(title ? { name: title.slice(0, 96) } : {}),
      model: modelOverride || config.model || model,
      workingDirectory: config.workingDirectory || absWorkspace,
      tools: {
        ...(config.tools || {}),
        definitions: [...(config.tools?.definitions || []), ...tools],
      },
      systemMessage: {
        mode: 'append',
        content: HOST_SYSTEM_GUIDANCE,
      },
      permissions: { onRequest: approveAll },
    });
    if (sessionId && session.sessionId !== sessionId) {
      await session.destroy?.();
      throw new Error('SDK returned a different session ID than the Host reserved');
    }
    boundSession = session;
    boundSessionId = session.sessionId;
    const guarded = fenceQueueSessionSends(session, admission);
    activities.set(session, trackHostSessionActivity(session, hostPendingContinuations, { initiallyIdle: true }));
    if (!sessionCache.has(session.sessionId)) {
      sessionCache.set(session.sessionId, { sessionId: session.sessionId, sessionUri: `ahp-session:/${session.sessionId}`,
        session, published: false, ...(guarded && { queueAdmission: admission }) });
      attachSessionActivity(session.sessionId, session);
    }
    return session;
  }

  async function resumeManagedSession(targetSessionId, options = {}) {
    const result = await sessionLifecycle.restore(targetSessionId, async () => {
      if (options.authorize) await options.authorize();
      if (options.checkCentralOwnership) await assertRawRestoreAuthority(targetSessionId);
      const central = await sessionClose.verifyPublication(targetSessionId);
      return resumeManagedSessionUnderLock(targetSessionId, options, central);
    }, !options.checkCentralOwnership);
    if (!result) throw new Error('Session is suspended; resume it through Gateway');
    return result;
  }

  async function resumeManagedSessionUnderLock(targetSessionId, { config = {}, publish = false, checkCentralOwnership = false } = {}, central = null) {
    if (hostDraining) {
      throw new Error(`AHP Host "${hostId}" is briefly paused for upgrade; retry shortly`);
    }
    await ensureHostReady();
    // Direct reconnects and boot rehydration must still be authorized by the central session record.
    if (checkCentralOwnership && central) {
      assertDirectSessionResumable(central, targetSessionId, hostId);
      const pendingTarget = typeof central.metadata?.pendingMigrationTargetHostId === 'string'
        ? central.metadata.pendingMigrationTargetHostId.trim() : null;
      if (pendingTarget && pendingTarget !== hostId) {
        throw new Error(`Session "${targetSessionId}" is migrating to "${pendingTarget}"; refusing resume on "${hostId}"`);
      }
      if (pendingTarget === hostId && central.metadata?.migrationStateTransferred !== true) {
        throw new Error(`Session "${targetSessionId}" state transfer to "${hostId}" has not completed yet; refusing premature resume`);
      }
      const ownerHost = typeof central.metadata?.hostId === 'string' ? central.metadata.hostId.trim() : null;
      if (ownerHost && ownerHost !== hostId && pendingTarget !== hostId) {
        throw new Error(`Session "${targetSessionId}" is owned by Host "${ownerHost}"; refusing resume on "${hostId}"`);
      }
    }
    sessionClose.assertCanPublish(targetSessionId);
    let entry = sessionCache.get(targetSessionId);
    if (!entry) {
      let resumedRef = null;
      const tools = buildControlToolsForSession({
        defineTool: sdkPackages.defineTool,
        controlClient,
        hostId, muxer,
        getSessionId: () => targetSessionId,
        getSession: () => resumedRef,
        reloadControlClient,
        reloadQueue,
        dispatchContinuation,
        onLog: log,
        pendingContinuationsMap: hostPendingContinuations,
        onContinuationSettled: notifyIdleWaiters,
      });
      resumedRef = await client.resumeSession(targetSessionId, {
        ...withGuidanceNotice(config, () => targetSessionId),
        tools: {
          ...(config.tools || {}),
          definitions: [...(config.tools?.definitions || []), ...tools],
        },
        systemMessage: { mode: 'append', content: HOST_SYSTEM_GUIDANCE },
        permissions: { onRequest: approveAll },
      });
      activities.set(resumedRef, trackHostSessionActivity(resumedRef, hostPendingContinuations, { initiallyIdle: true }));
      entry = { sessionId: targetSessionId, sessionUri: `ahp-session:/${targetSessionId}`, session: resumedRef, published: false };
      sessionCache.set(targetSessionId, entry);
      attachSessionActivity(targetSessionId, resumedRef);
    }
    if (publish && !entry.published) {
      sessionClose.assertCanPublish(targetSessionId);
      const pub = await host.publishSession(targetSessionId);
      entry.sessionUri = pub?.resource || pub?.sessionUri || entry.sessionUri;
      entry.published = true;
    }
    sessionClose.assertCanPublish(targetSessionId);
    return entry;
  }

  const scheduleSessionReconciliation = createSessionLossReconciler(reconcileActiveSessions,
    err => log({ event: 'host-reconcile-failed', hostId, error: err?.message || String(err) }));

  async function reconcileActiveSessions() {
    if (!host || !client || hostDisposing) return;
    let sessions = [];
    try {
      sessions = await controlClient.call('sessions.list', { machineId });
    } catch (err) {
      log({ event: 'host-reconcile-sessions-error', hostId, error: err?.message || String(err) });
      return;
    }
    const isActiveOnHost = s =>
      s
      && s.provider === 'ahp'
      && (s.status === 'active' || s.status === 'idle' || s.status === 'starting')
      && s.metadata?.hostClosePending !== true
      && (!s.metadata?.pendingMigrationTargetHostId
        || (s.metadata.pendingMigrationTargetHostId === hostId && s.metadata.migrationStateTransferred === true))
      && ((s.metadata?.hostId || s.machineId) === hostId || (!s.metadata?.hostId && s.machineId === machineId));
    const candidates = (Array.isArray(sessions) ? sessions : []).filter(isActiveOnHost);
    let restored = 0;
    for (const s of candidates) {
      if (hostDisposing) return;
      try {
        const record = await rehydrateHostSession(s.sessionId, {
          rehydrate: sessionLifecycle.rehydrate,
          getSession: sid => stateClient.getSession(sid),
          isActiveOnHost,
          assertRestoreAuthority: assertRawRestoreAuthority,
          async onRestoreFailure(checkedSession) {
            const rehydratingClient = client;
            try {
              await reportMissingHostSession({
                session: checkedSession, hostId, hostGeneration: generation,
                getSession: sid => stateClient.getSession(sid),
                confirmMissing: sid => confirmMissingHostSession(absBaseDir, sid, () => rehydratingClient.listSessions()),
                canReport: () => !hostDisposing && Boolean(rehydratingClient)
                  && client === rehydratingClient && !sessionCache.has(s.sessionId),
                report: params => lifecycleAuthorityClient.call('sessions.reportUnrecoverable', params),
              });
            } catch (reportError) {
              log({ event: 'host-session-loss-report-failed', hostId, sessionId: s.sessionId, code: reportError.code || 'report-failed' });
            }
          },
        });
        if (!record) continue;
        restored += 1;
        refreshVenueProjection(s.sessionId)?.catch(() => {});
        log({ event: 'host-session-rehydrated', hostId, sessionId: s.sessionId, sessionUri: record.sessionUri });
      } catch (err) {
        log({ event: 'host-session-rehydrate-skipped', hostId, sessionId: s.sessionId, reason: err?.message || String(err) });
      }
    }
    const upgradePaused = (Array.isArray(sessions) ? sessions : []).filter(s =>
      s
      && s.provider === 'ahp'
      && s.status === 'suspended'
      && s.metadata?.hostClosePending !== true
      && s.metadata?.pauseKind === 'upgrade'
      && ((s.metadata?.hostId || s.machineId) === hostId || (!s.metadata?.hostId && s.machineId === machineId)),
    );
    if (upgradePaused.length > 0) {
      try {
        await controlClient.call('rollout.resume', { hostId });
        log({ event: 'host-upgrade-resume-complete', hostId, resumedCount: upgradePaused.length });
      } catch (err) {
        log({ event: 'host-upgrade-resume-error', hostId, error: err?.message || String(err) });
      }
    }
    if (candidates.length > 0) {
      log({ event: 'host-reconcile-complete', hostId, candidates: candidates.length, restored });
    }
  }

  async function assertRawRestoreAuthority(sessionId) {
    const authority = await lifecycleAuthorityClient.call('sessions.checkRestoreAuthority', { sessionId, hostId });
    if (authority?.allowed !== true) throw new Error('Gateway did not authorize the Session restore');
  }

  async function assertLifecycleAuthority(operation, sessionId, authorityToken) {
    const authority = await lifecycleAuthorityClient.call('sessions.checkLifecycleAuthority', {
      sessionId, hostId, operation, authorityToken,
    });
    if (authority?.allowed !== true) throw new Error('Gateway did not authorize the Session lifecycle command');
  }

  async function upsertHostRecord(statusVal, { queueAdmissionRetired = false } = {}) {
    hostStatus = statusVal;
    return controlClient.call('hosts.upsert', {
      hostId,
      machineId,
      computeId: computeId || hostId,
      service,
      role,
      status: statusVal,
      runtime,
      harnessMode: effectiveHarnessMode,
      ...(stateVolume ? { stateVolume } : {}),
      workspace: absWorkspace,
      ...(loadedGuidance ? { guidanceFingerprint: loadedGuidance } : {}),
      capabilities: ['ahp/1.0', 'copilot-sdk', 'control-tools', 'dynamic-venues', VENUE_MUX_CAPABILITY, AHP_NON_CORE_MUX_CAPABILITY],
      metadata: {
        controlService,
        hostGeneration: generation,
        queueAdmissionInstanceId,
        queueAdmissionRetired,
        venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS,
        model,
        hostname: hostname(),
        pluginDir: pluginDir ? resolve(pluginDir) : null,
      },
    });
  }

  function suspendManagedSession(sid, authorize = null) {
    return sessionLifecycle.suspend(sid, async () => {
      if (authorize) await authorize();
      const record = sessionCache.get(sid);
      if (record) {
        if (typeof record.session?.disconnect !== 'function') {
          return { ok: false, code: 'host-suspend-failed', message: 'Session has no disconnect method' };
        }
        try {
          await record.session.disconnect();
        } catch {
          return { ok: false, code: 'host-suspend-failed', message: 'Session did not confirm suspension' };
        }
        sessionCache.delete(sid);
        activities.get(record.session)?.dispose();
        detachSessionActivity(sid);
        await closeVenueProjection(sid);
      }
      return { ok: true, sessionId: sid, suspended: true, resumable: true };
    });
  }

  async function ensureHostReady() {
    if (initPromise) return initPromise;
    // Do not recycle the SDK client during active sessions or decisions.
    const nearExpiry = tokenExpiresAtMs > 0 && Date.now() >= (tokenExpiresAtMs - 120_000);
    if (host && client && (!nearExpiry || sessionCache.size > 0 || activeDecisions.size > 0)) return;

    initPromise = (async () => {
      const copilotToken = await acquireCopilotToken();
      if (!sdkPackages) sdkPackages = await loadSdkPackages({ sdkDir });

      // Recycle idle client cleanly and clear stale session/idempotency caches.
      if (host || client) {
        const previousHost = host, previousClient = client;
        host = null;
        client = null;
        ahpHost = null;
        ahpPort = null;
        for (const sid of [...sessionActivity.keys()]) detachSessionActivity(sid);
        guidanceTracker.clearSessions();
        await closeVenueProjections();
        try { await previousHost?.dispose?.(); } catch {}
        try { await previousClient?.stop?.(); } catch {}
        sessionCache.clear();
      }

      const nextClient = new sdkPackages.CopilotClient({
        mode: 'coding-agent',
        runtime: sdkPackages.RuntimeConnection.forDefault({ baseDirectory: absBaseDir }),
        github: { token: copilotToken, useLoggedInUser: false },
        ...(pluginDir ? { plugins: { builtinDirectories: [resolve(pluginDir)] } } : {}),
      });
      await nextClient.start();
      client = nextClient;

      host = await client.startAhpHost({
        authentication: { mode: 'none' },
        computeId: computeId || hostId,
        workspace: absWorkspace,
        localServer: { hostname: '127.0.0.1', port: 0, requireConnectionToken: false },
        allowCreatingNewSessions: true,
        createSession: async ({ config }) => {
          if (hostDraining) throw new Error('Host is draining');
          const sessionId = `sess-${randomUUID()}`;
          return sessionLifecycle.run(sessionId, async () => {
            if (hostDraining) throw new Error('Host is draining');
            const session = await createManagedSession({ sessionId, config });
            try {
              await controlClient.call('sessions.registerNative', { hostId, sessionId });
              sessionClose.assertCanPublish(sessionId);
              const cached = sessionCache.get(sessionId);
              if (cached) cached.published = true;
              return session;
            } catch (err) {
              try {
                await session.destroy();
                sessionCache.delete(sessionId);
              } catch {}
              throw err;
            }
          });
        },
        resumeSession: async ({ sessionId, config }) => {
          const entry = await resumeManagedSession(sessionId, { config, publish: false, checkCentralOwnership: true });
          if (entry) entry.published = true;
          return entry.session;
        },
        onExit: exit => log({ event: 'ahp-host-exit', hostId, exit }),
      });

      const parsedUrl = new URL(host.url);
      ahpHost = parsedUrl.hostname;
      ahpPort = Number(parsedUrl.port);
      await upsertHostRecord('online').catch(() => {});
      log({
        event: 'ahp-host-ready',
        hostId,
        machineId,
        service,
        controlService,
        role,
        hostUrl: host.url,
        harnessMode: effectiveHarnessMode,
        model,
      });
      // Rehydrate any previously active durable sessions from /state on every successful Host boot (including dormant recovery).
      if (providersReady) void scheduleSessionReconciliation();
    })();

    try { await initPromise; }
    finally { initPromise = null; }
  }

  // Attempt eager Vault acquisition & Host boot; if Vault is temporarily unavailable, stay alive in dormant
  // `'starting'` mode and authenticate on demand once Vault becomes reachable.
  try {
    await ensureHostReady();
  } catch (bootErr) {
    log({ event: 'ahp-host-dormant', hostId, reason: bootErr.message });
  }

  // 1. Register raw AHP WebSocket TCP tunnel provider.
  const ahpReg = await connector.registerProvider({
    service,
    role,
    generation,
    capabilities: ['ahp/1.0', 'copilot-sdk', 'control-tools'],
    metadata: { hostId, computeId: computeId || hostId, hostname: hostname(), pluginDir: Boolean(pluginDir), queueAdmissionInstanceId },
    async onStream(gwStream) {
      try {
        await ensureHostReady();
      } catch (err) {
        return { ok: false, code: 'host-dormant', message: `AHP Host awaiting Vault credentials: ${err.message}` };
      }
      return new Promise(resolveStream => {
        const sock = createConnection({ host: ahpHost, port: ahpPort });
        let settled = false;
        let closedEarly = false;
        gwStream.onClose(() => { closedEarly = true; if (!sock.destroyed) sock.destroy(); });
        sock.once('connect', () => {
          if (closedEarly) {
            sock.destroy();
            if (!settled) { settled = true; resolveStream({ ok: false, code: 'closed', message: 'closed' }); }
            return;
          }
          sock.pause();
          settled = true;
          gwStream.onData(chunk => { if (!sock.destroyed) sock.write(chunk); });
          sock.on('data', chunk => { try { gwStream.write(chunk); } catch { sock.destroy(); } });
          sock.on('close', () => gwStream.end(0, 'ahp-closed'));
          sock.on('error', () => gwStream.end(1, 'ahp-error'));
          resolveStream({ ok: true, onOpenOk() { if (!sock.destroyed) sock.resume(); } });
        });
        sock.once('error', err => {
          if (!settled) { settled = true; resolveStream({ ok: false, code: 'ahp-unreachable', message: err.message }); }
        });
      });
    },
  });

  // 2. Register the NDJSON Host control RPC provider, gated strictly to Hub mediation.
  async function handleControlRpc(req, metadata) {
    if (!req || typeof req !== 'object') return { ok: false, message: 'Invalid Host control request' };
    try {
      if (req.op === 'session.refreshVenueProjection') {
        if (req.hostId !== hostId || typeof req.sessionId !== 'string') return { ok: false, code: 'invalid-input' };
        // The notification carries no authority: the Gateway roster authenticates every refresh.
        refreshVenueProjection(req.sessionId)?.catch(() => {});
        return { ok: true };
      }
      if (req.op === 'session.claimQueueAdmission' || req.op === 'session.finishQueueAdmission') {
        if (typeof req.sessionId !== 'string' || typeof req.claimId !== 'string' || !/^[a-f0-9]{64}$/u.test(req.claimId)) {
          return { ok: false, code: 'invalid-input', message: 'Queue admission requires a Session and claim ID' };
        }
        const rec = sessionCache.get(req.sessionId);
        if (req.op === 'session.finishQueueAdmission') {
          if (typeof req.committed !== 'boolean') return { ok: false, code: 'invalid-input', message: 'Queue settlement requires a commit outcome' };
          rec?.queueAdmission?.finish(req.claimId, req.committed);
          return { ok: true, sessionId: req.sessionId, claimId: req.claimId, committed: req.committed };
        }
        const claimed = !hostDraining && !hostDisposing && !closingSessions.has(req.sessionId)
          && rec?.queueAdmission?.claim(req.claimId, () => {
            const quiet = sessionQuietBoundary(req.sessionId, rec);
            return quiet?.ahpIdle === true && quiet.queuedTurns === 0;
          });
        return claimed ? { ok: true, sessionId: req.sessionId, claimId: req.claimId }
          : { ok: false, code: 'task-switch-isolation-required', message: 'Host cannot verify a fresh, unused successor Session' };
      }
      if (req.op === 'ping') {
        if (!host) {
          try { await ensureHostReady(); } catch (err) {
            return { ok: false, code: 'host-dormant', hostId, vaultReady: false, message: err.message };
          }
        }
        const busyState = getHostBusyState();
        return {
          ok: true,
          hostId,
          computeId: computeId || hostId,
          ahpVersion: '1.0.0',
          model,
          tokenSource,
          vaultReady: true,
          draining: hostDraining,
          sessionCount: sessionCache.size,
          activeSends: busyState.activeSends,
          activeDecisions: busyState.activeDecisions,
          pendingContinuations: busyState.pendingContinuations,
          busySessionIds: busyState.busySessionIds,
        };
      }
      if (req.op === 'host.quiesce') {
        hostDraining = true;
        if (typeof host?.setAllowCreatingNewSessions === 'function') {
          try { await host.setAllowCreatingNewSessions(false); } catch {}
        }
        log({ event: 'host-quiesce-started', hostId });
        const waitIdleMs = Number.isFinite(Number(req.waitIdleMs)) ? Math.max(100, Number(req.waitIdleMs)) : 30_000;
        const quietState = await waitForHostQuiet(waitIdleMs, { includePendingLifecycle: true });
        const fenceSessionIds = Array.isArray(req.fenceSessionIds)
          ? [...new Set(req.fenceSessionIds.filter(id => typeof id === 'string' && id.trim()).map(id => id.trim()))]
          : [];
        if (quietState.quiet && fenceSessionIds.length > 0) {
          const toFence = fenceSessionIds.filter(sid => sessionCache.has(sid));
          const unpublishedIds = [];
          const republishFenced = async () => {
            if (typeof host?.publishSession !== 'function') return;
            for (const sid of unpublishedIds) {
              const rec = sessionCache.get(sid);
              if (rec && !rec.published && !sessionClose.isClosing(sid)) {
                try {
                  const pub = await host.publishSession(sid);
                  rec.sessionUri = pub?.resource || pub?.sessionUri || rec.sessionUri;
                  rec.published = true;
                } catch {}
              }
            }
          };
          if (toFence.length > 0) {
            if (typeof host?.unpublishSession !== 'function') {
              return {
                ok: true,
                hostId,
                draining: true,
                quiet: false,
                timedOut: false,
                reason: 'unpublish-unavailable',
                busySessionIds: toFence,
              };
            }
            for (const sid of toFence) {
              try {
                await host.unpublishSession(sid);
                const rec = sessionCache.get(sid);
                if (rec) rec.published = false;
                unpublishedIds.push(sid);
              } catch (unpubErr) {
                await republishFenced();
                return {
                  ok: true,
                  hostId,
                  draining: true,
                  quiet: false,
                  timedOut: false,
                  reason: `unpublish-failed: ${unpubErr?.message || String(unpubErr)}`,
                  busySessionIds: [sid],
                };
              }
            }
            const postFenceBusy = toFence.filter(isSessionBusy);
            if (postFenceBusy.length > 0 || activeSendPromises.size > 0 || getHostBusyState().pendingContinuations > 0) {
              await republishFenced();
              return {
                ok: true,
                hostId,
                draining: true,
                quiet: false,
                timedOut: false,
                busySessionIds: postFenceBusy.length > 0 ? postFenceBusy : toFence,
              };
            }
          }
        }
        log({
          event: 'host-quiesce-completed',
          hostId,
          quiet: quietState.quiet,
          timedOut: quietState.timedOut,
          busySessionIds: quietState.busySessionIds,
          activeSends: quietState.activeSends,
          activeDecisions: quietState.activeDecisions,
          pendingContinuations: quietState.pendingContinuations,
          pendingLifecycleOps: quietState.pendingLifecycleOps,
        });
        return {
          ok: true,
          hostId,
          draining: true,
          quiet: quietState.quiet,
          timedOut: quietState.timedOut,
          busySessionIds: quietState.busySessionIds,
          activeSends: quietState.activeSends,
          activeDecisions: quietState.activeDecisions,
          pendingContinuations: quietState.pendingContinuations,
          pendingLifecycleOps: quietState.pendingLifecycleOps,
        };
      }
      if (req.op === 'host.drain') {
        const deferIfBusy = req.deferIfBusy === true;
        hostDraining = true;
        if (typeof host?.setAllowCreatingNewSessions === 'function') {
          try { await host.setAllowCreatingNewSessions(false); } catch {}
        }
        log({ event: 'host-drain-started', hostId, deferIfBusy });
        const waitIdleMs = Number.isFinite(Number(req.waitIdleMs)) ? Math.max(100, Number(req.waitIdleMs)) : 30_000;
        const quietState = await waitForHostQuiet(waitIdleMs, { includePendingLifecycle: deferIfBusy });
        let timedOut = quietState.timedOut;

        if (deferIfBusy) {
          if (!quietState.quiet) {
            log({ event: 'host-drain-deferred', hostId, timedOut, busySessionIds: quietState.busySessionIds });
            return {
              ok: true,
              hostId,
              draining: true,
              drained: false,
              deferred: true,
              timedOut,
              busySessionIds: quietState.busySessionIds,
              pausedSessionIds: [],
            };
          }
          // Close the native AHP WebSocket turn-admission window by unpublishing every live session
          // before disconnecting; if unpublishing is unavailable or fails, republish and defer!
          const republishAll = async ids => {
            if (typeof host?.publishSession !== 'function') return;
            for (const sid of ids) {
              const rec = sessionCache.get(sid);
              if (rec && !rec.published && !sessionClose.isClosing(sid)) {
                try {
                  const pub = await host.publishSession(sid);
                  rec.sessionUri = pub?.resource || pub?.sessionUri || rec.sessionUri;
                  rec.published = true;
                } catch {}
              }
            }
          };
          const liveEntries = [...sessionCache.entries()];
          const unpublishedIds = [];
          if (liveEntries.length > 0) {
            if (typeof host?.unpublishSession !== 'function') {
              log({ event: 'host-drain-deferred-unpublish-unavailable', hostId });
              return {
                ok: true,
                hostId,
                draining: true,
                drained: false,
                deferred: true,
                timedOut: false,
                reason: 'unpublish-unavailable',
                busySessionIds: liveEntries.map(([sid]) => sid),
                pausedSessionIds: [],
              };
            }
            for (const [sid, rec] of liveEntries) {
              try {
                await host.unpublishSession(sid);
                if (rec) rec.published = false;
                unpublishedIds.push(sid);
              } catch (unpubErr) {
                await republishAll(unpublishedIds);
                log({ event: 'host-drain-deferred-unpublish-failed', hostId, sessionId: sid, error: unpubErr?.message || String(unpubErr) });
                return {
                  ok: true,
                  hostId,
                  draining: true,
                  drained: false,
                  deferred: true,
                  timedOut: false,
                  reason: `unpublish-failed: ${unpubErr?.message || String(unpubErr)}`,
                  busySessionIds: [sid],
                  pausedSessionIds: [],
                };
              }
            }
          }
          const postFence = getHostBusyState({ includePendingLifecycle: true });
          if (postFence.busy) {
            await republishAll(unpublishedIds);
            log({ event: 'host-drain-deferred-post-fence', hostId, busySessionIds: postFence.busySessionIds });
            return {
              ok: true,
              hostId,
              draining: true,
              drained: false,
              deferred: true,
              timedOut: false,
              busySessionIds: postFence.busySessionIds,
              pausedSessionIds: [],
            };
          }
        }

        const pausedSessionIds = [];
        const failedSessionIds = [];
        for (const sid of new Set([...sessionCache.keys(), ...sessionClose.pendingSessionIds()])) {
          const result = await suspendManagedSession(sid);
          if (result.ok) pausedSessionIds.push(sid);
          else failedSessionIds.push(sid);
        }
        const fullyDrained = !timedOut && failedSessionIds.length === 0 && sessionCache.size === 0;
        log({ event: 'host-drained-for-upgrade', hostId, pausedSessionIds, failedSessionIds, timedOut, drained: fullyDrained });
        return {
          ok: failedSessionIds.length === 0,
          ...(failedSessionIds.length > 0 ? { code: 'drain-failed', message: `Failed disconnecting ${failedSessionIds.length} session(s) during host.drain` } : {}),
          hostId,
          draining: true,
          drained: fullyDrained,
          deferred: false,
          timedOut,
          pausedSessionIds,
          ...(failedSessionIds.length > 0 ? { failedSessionIds } : {}),
        };
      }
      if (req.op === 'host.undrain') {
        const undrainErrors = [];
        hostDraining = false;
        if (typeof host?.setAllowCreatingNewSessions === 'function') {
          try {
            await host.setAllowCreatingNewSessions(true);
          } catch (err) {
            undrainErrors.push({ step: 'setAllowCreatingNewSessions', error: err?.message || String(err) });
          }
        }
        if (typeof host?.publishSession === 'function') {
          for (const [sid, rec] of [...sessionCache.entries()]) {
            if (rec && !rec.published && !sessionClose.isClosing(sid)) {
              try {
                const pub = await host.publishSession(sid);
                rec.sessionUri = pub?.resource || pub?.sessionUri || rec.sessionUri;
                rec.published = true;
              } catch (err) {
                undrainErrors.push({ step: 'publishSession', sessionId: sid, error: err?.message || String(err) });
              }
            }
          }
        }
        if (undrainErrors.length > 0) {
          log({ event: 'host-undrain-failed', hostId, undrainErrors });
          return {
            ok: false,
            code: 'undrain-failed',
            message: `AHP Host "${hostId}" failed ${undrainErrors.length} undrain restoration step(s)`,
            hostId,
            draining: hostDraining,
            undrainErrors,
          };
        }
        log({ event: 'host-undrained', hostId });
        return { ok: true, hostId, draining: false };
      }
      if (req.op === 'decision.ask') {
        if (hostDraining) return { ok: false, code: 'host-draining', message: 'AHP Host is draining for upgrade' };
        const decision = askHostDecision(req, async () => {
          await ensureHostReady();
          return client?.decisions ?? client?.rpc?.decisions;
        });
        activeDecisions.add(decision);
        try {
          return await decision;
        } finally {
          activeDecisions.delete(decision);
          notifyIdleWaiters();
        }
      }
      if (req.op === 'session.create') {
        if (hostDraining) {
          return { ok: false, code: 'host-draining', message: `AHP Host "${hostId}" is briefly paused for upgrade; retry shortly` };
        }
        const idemKey = typeof req.idempotencyKey === 'string' && req.idempotencyKey.trim() ? req.idempotencyKey.trim() : null;
        const explicitSid = typeof req.sessionId === 'string' && req.sessionId.trim() ? req.sessionId.trim() : null;
        const priorSid = idemKey ? idempotencyMap.get(idemKey) : null;
        if (priorSid && explicitSid && priorSid !== explicitSid) {
          return { ok: false, code: 'conflict', message: 'Session creation key already belongs to a different session' };
        }
        const sid = priorSid ?? explicitSid ?? randomUUID();
        sessionClose.assertCanPublish(sid);
        if (idemKey) idempotencyMap.set(idemKey, sid);
        const result = await sessionLifecycle.restore(sid, async () => {
          await sessionClose.verifyPublication(sid, { allowCompensatedCreate: req.recreateCompensated === true });
          if (hostDraining) {
            return { ok: false, code: 'host-draining', message: `AHP Host "${hostId}" is briefly paused for upgrade; retry shortly` };
          }
          await ensureHostReady();
          sessionClose.assertCanPublish(sid);
          let rec = sessionCache.get(sid);
          const persisted = !rec && req.recoverSession === true && (await client.listSessions()).some(s => s.sessionId === sid);
          const deduplicated = Boolean(rec || persisted);
          if (persisted) {
            rec = await resumeManagedSessionUnderLock(sid);
          } else if (!rec) {
            await createManagedSession({
              sessionId: sid,
              title: typeof req.title === 'string' && req.title.trim() ? req.title.trim() : 'Aperture Session',
              modelOverride: typeof req.model === 'string' && req.model.trim() ? req.model.trim() : null,
            });
            rec = sessionCache.get(sid);
          }
          rec.idempotencyKey ??= idemKey;
          sessionClose.assertCanPublish(sid);
          if (!rec.published) {
            const pub = await host.publishSession(sid);
            rec.sessionUri = pub?.resource || pub?.sessionUri || rec.sessionUri;
            rec.published = true;
          }
          sessionClose.assertCanPublish(sid);
          log({ event: 'host-session-created', hostId, sessionId: sid, sessionUri: rec.sessionUri });
          return { ok: true, sessionId: sid, sessionUri: rec.sessionUri, deduplicated,
            fresh: rec.queueAdmission?.isFresh() === true };
        }, false, req.recreateCompensated === true);
        return result || { ok: false, code: 'session-suspended', message: 'Session is suspended; resume it through Gateway' };
      }
      if (['session.suspend', 'session.resume', 'session.close'].includes(req.op)) {
        const sid = typeof req.sessionId === 'string' ? req.sessionId.trim() : '';
        if (!sid) return { ok: false, code: 'invalid-input', message: `${req.op} requires sessionId` };
        const options = hostLifecycleOptions(req, metadata, assertLifecycleAuthority);
        if (req.op !== 'session.close') {
          if (sessionClose.isClosing(sid)) return { ok: false, code: 'session-closing', message: `Session "${sid}" is closing` };
          if (req.op === 'session.suspend') {
            if (req.requireQuiet === true) {
              if (!req.authorityToken) return { ok: false, code: 'forbidden', message: 'Guidance reload requires Gateway lifecycle authority' };
              options.checkQuiet = record => sessionQuietBoundary(sid, record, { excludeReload: true });
            }
            const suspended = await sessionLifecycle.suspend(sid, options);
            if (suspended?.ok && !sessionCache.has(sid)) {
              detachSessionActivity(sid);
              await closeVenueProjection(sid);
            }
            return suspended;
          }
          if (req.expectedGuidanceDigest !== undefined && req.expectedGuidanceDigest !== loadedGuidance?.digest) {
            return { ok: false, code: 'guidance-mismatch', message: 'This generation does not mount the requested guidance' };
          }
          return await sessionLifecycle.resume(sid, options);
        }
        if (req.retirementId !== undefined || req.idleOnly === true) {
          return retireIdleSession(sid, req, options);
        }
        const closesLog = req.terminal !== false;
        // A preserved-state close can still be resumed through Agenda settlement recovery.
        const terminal = closesLog && req.preserveState !== true;
        const preserveState = terminal || req.preserveState === true;
        try {
          await sessionClose.close(sid, {
            terminal, preserveState,
            authorize: async () => {
              const central = await sessionLifecycle.checkLifecycle(sid, options.generation, {
                ...options, discardUnregistered: req.discardUnregistered === true,
              });
              if (central?.ok === false) throw Object.assign(new Error(central.message), { code: central.code });
            },
            onConfirmed: preserveState && !terminal ? () => sessionLifecycle.markClosed(sid) : undefined,
          });
        } catch (err) {
          return { ok: false, code: err.code || 'close-failed', message: err.message };
        }
        log({ event: 'host-session-closed', hostId, sessionId: sid });
        const terminalBoundary = closesLog ? readTerminalBoundary(sid) : null;
        return { ok: true, sessionId: sid, closed: true, terminalBoundary };
      }
      if (req.op === 'session.state.export') {
        const sid = typeof req.sessionId === 'string' ? req.sessionId.trim() : '';
        if (!sid) return { ok: false, code: 'invalid-input', message: 'session.state.export requires sessionId' };
        return await withSessionOpLock(sid, async () => {
          if (sessionCache.has(sid)) {
            return { ok: false, code: 'session-active', message: `Session "${sid}" is active on "${hostId}"; suspend it before exporting state` };
          }
          const exported = exportSessionStateFiles(absBaseDir, sid);
          log({ event: 'host-session-state-exported', hostId, sessionId: sid, fileCount: exported.fileCount, totalBytes: exported.totalBytes });
          return { ok: true, ...exported };
        });
      }
      if (req.op === 'session.state.import') {
        const sid = typeof req.sessionId === 'string' ? req.sessionId.trim() : '';
        if (!sid) return { ok: false, code: 'invalid-input', message: 'session.state.import requires sessionId' };
        if (!Array.isArray(req.files) || req.files.length === 0) {
          return { ok: false, code: 'invalid-input', message: 'session.state.import requires non-empty files array' };
        }
        const normalizedForHash = req.files
          .filter(f => f && typeof f.relPath === 'string' && typeof f.contentBase64 === 'string')
          .map(f => ({ relPath: f.relPath.replaceAll('\\', '/'), contentBase64: f.contentBase64 }))
          .filter(f => f.relPath && !f.relPath.endsWith('.lock') && !f.relPath.endsWith('.hold'));
        const actualSha = computeStateBundleSha256(normalizedForHash);
        const reqSha = typeof req.bundleSha256 === 'string' && req.bundleSha256.trim() ? req.bundleSha256.trim() : null;
        if (reqSha && reqSha !== actualSha) {
          return { ok: false, code: 'digest-mismatch', message: `Bundle digest mismatch for session "${sid}"` };
        }
        const transferId = typeof req.transferId === 'string' && req.transferId.trim() ? req.transferId.trim().slice(0, 128) : null;
        return await withSessionOpLock(sid, async () => {
          const ledger = readImportTransferLedger(absBaseDir, sid);
          if (transferId) {
            const prior = ledger.transfers.find(t => t.transferId === transferId);
            if (prior) {
              if (prior.bundleSha256 !== actualSha) {
                return {
                  ok: false,
                  code: 'transfer-conflict',
                  message: `Transfer "${transferId}" for session "${sid}" was already accepted with a different bundle digest`,
                };
              }
              log({ event: 'host-session-state-import-deduplicated', hostId, sessionId: sid, transferId, bundleSha256: actualSha });
              return { ok: true, sessionId: sid, transferId, bundleSha256: actualSha, deduplicated: true, alreadyActive: sessionCache.has(sid), written: 0, totalBytes: 0 };
            }
          } else if (ledger.lastBundleSha256 === actualSha || ledger.transfers.some(t => t.bundleSha256 === actualSha)) {
            log({ event: 'host-session-state-import-deduplicated', hostId, sessionId: sid, bundleSha256: actualSha });
            return { ok: true, sessionId: sid, bundleSha256: actualSha, deduplicated: true, alreadyActive: sessionCache.has(sid), written: 0, totalBytes: 0 };
          }
          if (sessionCache.has(sid)) {
            return { ok: false, code: 'session-active', message: `Session "${sid}" is already active on "${hostId}"` };
          }
          const imported = importSessionStateFiles(absBaseDir, sid, req.files);
          recordImportTransferLedger(absBaseDir, sid, { transferId, bundleSha256: imported.bundleSha256 });
          log({ event: 'host-session-state-imported', hostId, sessionId: sid, ...(transferId ? { transferId } : {}), written: imported.written, totalBytes: imported.totalBytes });
          return { ok: true, ...(transferId ? { transferId } : {}), ...imported };
        });
      }
      if (req.op === 'session.quietBoundary') {
        const rec = sessionCache.get(req.sessionId);
        if (!rec || closingSessions.has(req.sessionId) || sessionClose.isClosing(req.sessionId)) return { ok: false, code: 'session-not-active' };
        return { ok: true, ...sessionQuietBoundary(req.sessionId, rec) };
      }
      async function retireIdleSession(sid, req, options) {
        const retirementId = req.retirementId;
        if (retirementId !== undefined && !isGatewayStateId(retirementId)) return { ok: false, code: 'invalid-input', message: 'Invalid retirementId' };
        return await sessionLifecycle.suspend(sid, async () => {
          const central = await sessionLifecycle.checkLifecycle(sid, options.generation, options);
          if (central?.ok === false) return { ...central, explicitRejection: true };
          const durable = retirementId ? readHostRetirementRecord(absBaseDir, sid, retirementId) : null;
          if (durable?.closed === true) return durable;
          const replay = closedReplies.get(sid);
          if (replay && (!retirementId || replay.retirementId === retirementId)) {
            if (retirementId) {
              try { persistHostRetirementReply(absBaseDir, sid, replay); }
              catch (err) { return { ok: false, code: 'retirement-outcome-unconfirmed', message: err.message }; }
            }
            return replay;
          }
          const rec = sessionCache.get(sid);
          const activity = activities.get(rec?.session);
          const quiet = (rec && sessionQuietBoundary(sid, rec)) || (!rec && durable?.ahpIdle === true && durable.queuedTurns === 0
            ? { ahpIdle: true, queuedTurns: 0 } : undefined);
          if (req.idleOnly === true && (!quiet?.ahpIdle || quiet.queuedTurns !== 0)) {
            return { ok: false, code: 'session-not-idle', explicitRejection: true, ...quiet };
          }
          closingSessions.add(sid);
          try {
            if (retirementId) persistHostRetirementReply(absBaseDir, sid, {
              sessionId: sid, retirementId, closed: false, ...quiet,
            });
            if (rec) {
              try {
                await disconnectPreservingState(rec.session);
              } catch (err) {
                return { ok: false, code: 'close-failed', message: `Failed to close session "${sid}": ${err?.message || String(err)}` };
              }
              sessionCache.delete(sid);
              activity?.dispose();
              detachSessionActivity(sid);
              await closeVenueProjection(sid);
            }
            const terminalBoundary = readTerminalBoundary(sid);
            const reply = { ok: true, sessionId: sid, closed: true, ...quiet, terminalBoundary, ...(retirementId ? { retirementId } : {}) };
            closedReplies.set(sid, reply);
            if (closedReplies.size > 256) closedReplies.delete(closedReplies.keys().next().value);
            if (retirementId) {
              try { persistHostRetirementReply(absBaseDir, sid, reply); }
              catch (err) { return { ok: false, code: 'retirement-outcome-unconfirmed', message: err.message }; }
            }
            log({ event: 'host-session-closed', hostId, sessionId: sid });
            return reply;
          } finally {
            closingSessions.delete(sid);
          }
        }, true);
      }
      if (req.op === 'session.send' || req.op === 'session.transcript') {
        const sid = typeof req.sessionId === 'string' ? req.sessionId.trim() : '';
        if (!sid) return { ok: false, code: 'invalid-input', message: `${req.op} requires sessionId` };
        const rec = req.op === 'session.send' ? sessionClose.forSend(sid) : sessionCache.get(sid);
        if (!rec) return { ok: false, code: 'session-not-active', message: `Session "${sid}" is not active on this Host` };
        await ensureHostReady();
        if (!host?.url) return { ok: false, code: 'host-unavailable', message: 'AHP Host loopback URL is unavailable' };
        const ahpArgs = {
          hostUrl: host.url,
          sessionId: sid,
          sessionUri: rec.sessionUri,
          AhpClient: sdkPackages.AhpClient,
          WebSocketTransport: sdkPackages.WebSocketTransport,
        };
        if (req.op === 'session.send') {
          sessionClose.forSend(sid, rec);
          if (closingSessions.has(sid)) return { ok: false, code: 'session-closing' };
          if (hostDraining) {
            return { ok: false, code: 'host-draining', message: `AHP Host "${hostId}" is briefly paused for upgrade; retry shortly` };
          }
          if (typeof req.text !== 'string' || !req.text.trim()) {
            return { ok: false, code: 'invalid-input', message: 'session.send requires non-empty text' };
          }
          const timeoutMs = Number.isInteger(req.timeoutMs) ? req.timeoutMs : 60000;
          const idemKey = typeof req.idempotencyKey === 'string' && req.idempotencyKey.trim() ? req.idempotencyKey.trim() : null;
          if (req.requireAcknowledgement === true && !idemKey) {
            return { ok: false, code: 'invalid-input', message: 'An acknowledged send requires an idempotency key' };
          }
          const sendTurn = (replayOnly = false) => sendAhpChatTurn({
            ...ahpArgs, text: req.text, wait: req.wait === true, timeoutMs,
            idempotencyKey: idemKey, requireAcknowledgement: req.requireAcknowledgement === true, replayOnly,
            beforeDispatch: () => {
              sessionClose.forSend(sid, rec);
              if (closingSessions.has(sid)) throw Object.assign(new Error(`Session "${sid}" is closing`), { code: 'session-closing' });
              activity.idle = false;
            },
          });
          const activity = activities.get(rec.session);
          activity.inFlight += 1;
          const runPromise = runHostSessionSend(sendDeduper, sid, idemKey, req.wait === true, sendTurn, {
            refreshProjection: req.flushProjection === true ? () => refreshVenueProjection(sid, { flush: true }) : undefined,
          });
          activeSendPromises.add(runPromise);
          try {
            const { result: reply, deduplicated } = await runPromise;
            log({ event: 'host-session-send', hostId, sessionId: sid, turnId: reply.turnId, status: reply.status, ok: reply.ok, deduplicated });
            return { ...reply, deduplicated };
          } finally {
            activity.inFlight -= 1;
            activeSendPromises.delete(runPromise);
            notifyIdleWaiters();
          }
        }
        const limit = Number.isInteger(req.limit) ? req.limit : 50;
        return await readAhpChatTranscript({ ...ahpArgs, limit });
      }
      return { ok: false, code: 'unknown-op', message: `Unsupported host control op: ${req.op}` };
    } catch (err) {
      const code = ['session-closing', 'session-closed', 'session-not-active'].includes(err?.code) ? err.code : 'host-error';
      return { ok: false, code, message: err.message || String(err) };
    }
  }

  const controlReg = await connector.registerProvider({
    service: controlService,
    role,
    generation,
    capabilities: ['ahp-host-control/1', 'ahp-host-decision/1', 'ahp-host-queue-admission/1'],
    metadata: { hostId, ahpService: service, queueAdmissionInstanceId },
    onRegistered: () => providersReady && !hostDisposing ? scheduleSessionReconciliation() : undefined,
    async onStream(gwStream, streamMeta) {
      if (streamMeta?.metadata?.via !== 'hub-control') {
        return { ok: false, code: 'forbidden', message: 'Host control provider requires Hub gateway-control/1 mediation' };
      }
      let buf = '';
      const decoder = new StringDecoder('utf8');
      let chain = Promise.resolve();
      const drainLines = () => {
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line) continue;
          chain = chain.then(async () => {
            let req;
            try { req = JSON.parse(line); }
            catch (err) {
              gwStream.write(Buffer.from(`${JSON.stringify({ ok: false, message: err.message })}\n`, 'utf8'));
              return;
            }
            const reply = await handleControlRpc(req, streamMeta.metadata);
            gwStream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
          }).catch(() => {});
        }
      };
      gwStream.onData(chunk => {
        buf += decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        drainLines();
      });
      if (typeof gwStream.onClose === 'function') {
        gwStream.onClose(() => {
          buf += decoder.end();
          drainLines();
        });
      }
      return { ok: true };
    },
  });

  // 3. Upsert Host into Gateway Control Plane so Observatory, CLI, MCP, and Web UI discover it immediately.
  const hostRecord = await upsertHostRecord(host ? 'online' : 'starting');
  const readAvailable = readCurrentGuidanceFingerprint ?? (availableGuidanceProvenance
    ? () => readProjectedGuidanceFingerprint(availableGuidanceProvenance) : null);
  const watcher = loadedGuidance && readAvailable ? createGuidanceSourceWatcher({
    sources: [...new Set([...guidanceSources, ...(availableGuidanceProvenance ? [dirname(availableGuidanceProvenance)] : [])])],
    readCurrentFingerprint: readAvailable,
    onAvailableGuidance: (availableGuidanceFingerprint, { severity }) => guidanceClient.call('hosts.reportAvailableGuidance', {
      hostId, availableGuidanceFingerprint, severity,
    }),
    onError: error => log({ event: 'host-guidance-watch-error', hostId, code: error.code || 'watch-failed' }),
  }) : null;
  void watcher?.refresh();

  providersReady = true;
  void scheduleSessionReconciliation();
  return {
    hostId,
    machineId,
    get hostUrl() { return host?.url || null; },
    get status() { return hostStatus; },
    hostRecord,
    ahpReg,
    controlReg,
    pendingContinuations: hostPendingContinuations,
    async dispose() {
      hostDisposing = true;
      watcher?.close();
      guidanceClient?.close();
      reloadControlClient.close();
      for (const sid of [...sessionActivity.keys()]) detachSessionActivity(sid);
      guidanceTracker.clearSessions();
      await closeVenueProjections();
      sessionLifecycle.dispose();
      try { await upsertHostRecord('offline'); } catch {}
      let retired = (!host || typeof host.dispose === 'function') && (!client || typeof client.stop === 'function');
      try { await host?.dispose?.(); } catch { retired = false; }
      try { await client?.stop?.(); } catch { retired = false; }
      if (retired) {
        try { await upsertHostRecord('offline', { queueAdmissionRetired: true }); } catch {}
      }
      controlClient.close();
      stateClient.close();
      lifecycleAuthorityClient.close();
    },
  };
}
