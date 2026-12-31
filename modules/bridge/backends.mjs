import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createVenueProcessBoundary } from '../ahp/process-boundary.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import {
  BridgeError, DEFAULT_MAX_OUTPUT_CHARS, DEFAULT_TURN_TIMEOUT_MS,
  assertValidBackendName, validateBackendSpec,
} from './protocol.mjs';

const SAFE_OS_ENV_KEYS = new Set([
  'PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TERM', 'TZ', 'HOME', 'USERPROFILE',
]);

const MAX_STDERR_BYTES = 8 * 1024;
const MAX_WORKER_LINE_BYTES = 4 * 1024 * 1024;
const WINDOWS_PIPE_DRAIN_MS = 50;

/**
 * Builds a minimal, credential-free subprocess environment for Bridge agent backends.
 * Never inherits ambient host tokens (GITHUB_TOKEN, AZURE_*, AWS_*, SSH_AUTH_SOCK, etc.);
 * callers explicitly allowlist non-secret keys via `envAllowlist`.
 */
export function buildBackendEnv(envAllowlist = [], extraEnv = {}) {
  const allowed = new Set([...SAFE_OS_ENV_KEYS, ...(Array.isArray(envAllowlist) ? envAllowlist : [])]);
  const allowedUpper = new Set([...allowed].map(k => String(k).toUpperCase()));
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (allowed.has(k) || allowedUpper.has(k.toUpperCase())) env[k] = v;
  }
  for (const [k, v] of Object.entries(extraEnv || {})) {
    if (v !== undefined && v !== null) env[k] = String(v);
  }
  return env;
}

function appendBoundedText(current, chunkStr, maxChars) {
  if (current.length >= maxChars) return { text: current, truncated: true };
  const remaining = maxChars - current.length;
  if (chunkStr.length <= remaining) return { text: current + chunkStr, truncated: false };
  return { text: current + chunkStr.slice(0, remaining), truncated: true };
}

function killProcessBestEffort(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  try { child.kill('SIGTERM'); } catch {}
  const forceTimer = setTimeout(() => {
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill('SIGKILL'); } catch {}
    }
  }, 1500);
  forceTimer.unref();
  child.once('close', () => clearTimeout(forceTimer));
}

async function waitForProcessExit(exited, timeoutMs = 3000) {
  let timer;
  try {
    await Promise.race([exited, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new BridgeError('backend-stop-unconfirmed', 'Backend process exit was not confirmed')), timeoutMs);
    })]);
  } finally { clearTimeout(timer); }
}

function spawnWorker(command, args, options, spawnFn, createBoundary, platform) {
  const grouped = platform !== 'win32';
  const boundary = createBoundary({ requireEnforcedContainment: false, spawnFn, platform });
  const child = spawnFn(command, args, { ...options, detached: grouped });
  let tracked = false;
  if (child.pid) {
    try {
      boundary.registerPid(child.pid, { asProcessGroup: grouped, child });
      tracked = true;
    } catch { /* Retain the child even when its boundary cannot be verified. */ }
  }
  const tracksGroup = grouped && tracked;
  let processClosed = false;
  let rootExited = false;
  let boundaryConfirmed = false;
  let groupStopped = false;
  let stopping;
  let pipeDrainTimer;
  const exited = new Promise(resolve => child.once('close', (code, signal) => {
    clearTimeout(pipeDrainTimer);
    processClosed = true;
    rootExited = true;
    resolve({ code, signal });
  }));
  const worker = {
    child, exited,
    get rootExited() { return rootExited; },
    tracksGroup,
    requiresGroupCleanup: grouped && Boolean(child.pid),
    disconnectExitedRoot() {
      if (!tracksGroup && rootExited && !processClosed) {
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
      }
    },
    stop() {
      if (groupStopped || boundaryConfirmed) return Promise.resolve({ boundaryConfirmed, rootExited, cleanupPending: false });
      stopping ??= (async () => {
        try {
          if (tracksGroup || (tracked && !processClosed && child.exitCode === null && child.signalCode === null)) {
            await boundary.terminateAll({ graceMs: 500 });
          } else if (!processClosed) {
            killProcessBestEffort(child);
          }
          if (tracksGroup || !rootExited || platform === 'win32') await waitForProcessExit(exited);
          groupStopped = tracksGroup;
          // Neither a process group nor a Windows tree-kill establishes containment.
          boundaryConfirmed = !child.pid && processClosed;
        } catch {
          if (!tracksGroup && !processClosed) killProcessBestEffort(child);
        }
        return { boundaryConfirmed, rootExited, cleanupPending: grouped && Boolean(child.pid) && !groupStopped };
      })().finally(() => { stopping = null; });
      return stopping;
    },
  };
  // A descendant can keep stdout open after the root exits. Stop the group before waiting for close.
  child.once('exit', () => {
    rootExited = true;
    if (tracksGroup) void worker.stop();
    else if (platform === 'win32' && !processClosed) {
      pipeDrainTimer = setTimeout(() => worker.disconnectExitedRoot(), WINDOWS_PIPE_DRAIN_MS);
      pipeDrainTimer.unref?.();
    }
  });
  return worker;
}

/**
 * Persistent NDJSON stdio worker backend (AHP / Copilot SDK stdio host contract):
 * - Request frames (Bridge -> worker stdin):
 *   `{"id":"<turnId>","op":"prompt","sessionId":"<id>","prompt":"...","metadata":{...}}\n`
 *   `{"op":"cancel","turnId":"<turnId>"}\n`
 *   `{"op":"close"}\n`
 * - Response frames (worker stdout -> Bridge):
 *   `{"id":"<turnId>","ok":true,"output":"...","metadata":{...}}\n`
 *   `{"id":"<turnId>","ok":false,"code":"...","error":"..."}\n`
 */
export function createStdioNdjsonBackend(spec, {
  sessionId, metadata = {}, maxOutputChars = DEFAULT_MAX_OUTPUT_CHARS, onUnexpectedExit, onExit, spawnFn = spawn,
  createBoundary = createVenueProcessBoundary, platform = process.platform,
} = {}) {
  const env = buildBackendEnv(spec.envAllowlist, {
    APERTURE_BRIDGE_SESSION_ID: sessionId,
  });
  const args = (spec.args || []).map(a => a.replaceAll('{sessionId}', sessionId));
  const worker = spawnWorker(spec.command, args, {
    cwd: spec.cwd || undefined,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  }, spawnFn, createBoundary, platform);
  const { child } = worker;
  let closed = false;
  let stopping = false;
  let shutdownPromise;
  let stderrTail = '';
  const pending = new Map(); // turnId -> { resolve, reject, timer }

  function failAll(err) {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
      pending.delete(id);
    }
  }

  function clearTurnTimers() {
    for (const { timer } of pending.values()) clearTimeout(timer);
  }

  function stopAcceptingTurns() {
    closed = true;
    parser.halt();
    clearTurnTimers();
  }

  function shutdown(error, { drainOutput = false } = {}) {
    if (drainOutput) clearTurnTimers();
    else stopAcceptingTurns();
    if (shutdownPromise) return shutdownPromise;
    shutdownPromise = worker.stop().then(proof => {
      stopAcceptingTurns();
      failAll(proof.rootExited && !proof.cleanupPending ? error
        : new BridgeError('backend-cleanup-unconfirmed', 'Backend worker root exit or required process-group cleanup was not confirmed'));
      return proof;
    }).finally(() => { shutdownPromise = null; });
    return shutdownPromise;
  }

  const stdinFailure = err => shutdown(new BridgeError('backend-write-error', `Backend worker stdin error: ${err.message}`));
  function workerExitError(code, signal) {
    if (stopping) return new BridgeError('backend-closed', 'Session backend closed');
    const detail = stderrTail.trim() ? `: ${stderrTail.trim().slice(-400)}` : '';
    return new BridgeError('backend-exited', `Backend worker exited (code=${code}, signal=${signal})${detail}`);
  }

  const parser = createNdjsonLineParser({
    maxLineBytes: MAX_WORKER_LINE_BYTES,
    onOversized() {
      void shutdown(new BridgeError('backend-output-too-large', `Backend worker output exceeded ${MAX_WORKER_LINE_BYTES} bytes`));
    },
    onLine(lineBuf) {
      const line = lineBuf.toString('utf8').trim();
      if (!line) return;
      let msg;
      try { msg = JSON.parse(line); }
      catch { return; }
      const entry = pending.get(msg.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      pending.delete(msg.id);
      if (msg.ok === false) {
        entry.reject(new BridgeError(msg.code || 'backend-error', msg.error || msg.message || 'Backend turn failed', msg.detail));
      } else {
        const rawOut = typeof msg.output === 'string' ? msg.output : (msg.output === undefined ? '' : JSON.stringify(msg.output));
        const bounded = appendBoundedText('', rawOut, maxOutputChars);
        entry.resolve({
          output: bounded.text,
          truncated: bounded.truncated,
          metadata: msg.metadata && typeof msg.metadata === 'object' ? msg.metadata : {},
        });
      }
    },
  });

  child.stdin.on('error', err => void stdinFailure(err));
  child.once('exit', (code, signal) => void shutdown(workerExitError(code, signal), { drainOutput: true }));
  child.stdout.on('data', chunk => parser.push(chunk));
  child.stderr.on('data', chunk => {
    stderrTail += chunk.toString('utf8');
    if (stderrTail.length > MAX_STDERR_BYTES) {
      stderrTail = stderrTail.slice(stderrTail.length - MAX_STDERR_BYTES);
    }
  });
  child.on('error', err => {
    void shutdown(new BridgeError('backend-spawn-error', `Backend worker error: ${err.message}`));
  });
  void worker.exited.then(async ({ code, signal }) => {
    const proof = await shutdown(workerExitError(code, signal));
    if (onExit) await onExit({ code, signal, ...proof, unexpected: !stopping });
    else if (!stopping && onUnexpectedExit) await onUnexpectedExit({ code, signal, ...proof });
  }).catch(() => {});

  // Optional session init notification (workers may ignore unknown ops or initialize state).
  try {
    child.stdin.write(`${JSON.stringify({ op: 'init', sessionId, metadata })}\n`);
  } catch (err) { void stdinFailure(err); }

  return {
    kind: 'stdio-ndjson',
    verifiableStopBoundary: false,
    get closed() { return closed || worker.rootExited; },

    async send({ turnId = randomUUID(), prompt, metadata: turnMeta = {}, timeoutMs = spec.timeoutMs ?? DEFAULT_TURN_TIMEOUT_MS }) {
      if (closed || worker.rootExited) throw new BridgeError('backend-closed', 'Session backend worker is closed');
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(turnId);
          try { child.stdin.write(`${JSON.stringify({ op: 'cancel', turnId })}\n`); } catch {}
          reject(new BridgeError('turn-timeout', `Turn ${turnId} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref();
        pending.set(turnId, { resolve, reject, timer });
        try {
          child.stdin.write(`${JSON.stringify({ id: turnId, op: 'prompt', sessionId, prompt: String(prompt), metadata: turnMeta })}\n`);
        } catch (err) { void stdinFailure(err); }
      });
    },

    async cancel(turnId) {
      if (closed || worker.rootExited) return;
      const entry = pending.get(turnId);
      if (entry) {
        clearTimeout(entry.timer);
        pending.delete(turnId);
        entry.reject(new BridgeError('turn-cancelled', `Turn ${turnId} was cancelled`));
      }
      try { child.stdin.write(`${JSON.stringify({ op: 'cancel', turnId })}\n`); } catch (err) { void stdinFailure(err); }
    },

    async close() {
      stopping = true;
      if (!closed) {
        stopAcceptingTurns();
        try { child.stdin.write(`${JSON.stringify({ op: 'close' })}\n`); } catch {}
        try { child.stdin.end(); } catch {}
        if (!worker.rootExited) {
          try { await waitForProcessExit(worker.exited, 500); } catch { /* Escalate to a boundary stop. */ }
        }
      }
      const proof = await shutdown(new BridgeError('backend-closed', 'Session backend closed'));
      if (!proof.boundaryConfirmed) worker.disconnectExitedRoot();
      return proof;
    },
  };
}

/**
 * One-shot headless command adapter backend: spawns the configured command per turn,
 * delivers the prompt on stdin, captures bounded stdout/stderr, and supports cancellation.
 */
export function createCommandBackend(spec, {
  sessionId, maxOutputChars = DEFAULT_MAX_OUTPUT_CHARS, onExit, spawnFn = spawn,
  createBoundary = createVenueProcessBoundary, platform = process.platform,
} = {}) {
  let closed = false;
  let unconfirmedBoundary = false;
  let exitNotified = false;
  const activeChildren = new Map();

  function cleanupError({ rootExited, cleanupPending }) {
    return rootExited && !cleanupPending ? null
      : new BridgeError('backend-cleanup-unconfirmed', 'Command root exit or required process-group cleanup was not confirmed');
  }

  async function settleWorker(turnId, entry) {
    const proof = await entry.worker.stop();
    if (activeChildren.get(turnId) === entry && proof.rootExited && !proof.cleanupPending) {
      activeChildren.delete(turnId);
      if (!proof.boundaryConfirmed) unconfirmedBoundary = true;
    }
    if (closed && !exitNotified && activeChildren.size === 0) {
      exitNotified = true;
      if (onExit) void Promise.resolve().then(() => onExit({
        boundaryConfirmed: !unconfirmedBoundary, rootExited: true, unexpected: false,
      })).catch(() => {});
    }
    return proof;
  }

  return {
    kind: 'command',
    verifiableStopBoundary: false,
    get closed() { return closed; },

    async send({ turnId = randomUUID(), prompt, timeoutMs = spec.timeoutMs ?? DEFAULT_TURN_TIMEOUT_MS }) {
      if (closed) throw new BridgeError('backend-closed', 'Session backend is closed');
      if (activeChildren.size) throw new BridgeError('turn-in-progress', 'The previous command process has not exited');
      const env = buildBackendEnv(spec.envAllowlist, {
        APERTURE_BRIDGE_SESSION_ID: sessionId,
        APERTURE_BRIDGE_TURN_ID: turnId,
      });
      const args = (spec.args || []).map(a => a.replaceAll('{sessionId}', sessionId));
      return new Promise((resolve, reject) => {
        const worker = spawnWorker(spec.command, args, {
          cwd: spec.cwd || undefined,
          env,
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        }, spawnFn, createBoundary, platform);
        const { child } = worker;
        let settled = false;
        let interruption;
        let outText = '';
        let outTruncated = false;
        let errText = '';

        const finish = (ok, val) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (ok) resolve(val); else reject(val);
        };

        const interrupt = err => {
          if (settled) return;
          clearTimeout(timer);
          interruption ??= settleWorker(turnId, entry)
            .then(proof => finish(false, cleanupError(proof) ?? err), failure => finish(false, failure));
          return interruption;
        };

        const timer = setTimeout(() => void interrupt(
          new BridgeError('turn-timeout', `Command turn ${turnId} timed out after ${timeoutMs}ms`)), timeoutMs);
        timer.unref();

        const entry = { worker, interrupt };
        activeChildren.set(turnId, entry);

        child.stdin.on('error', err => void interrupt(
          new BridgeError('backend-write-error', `Backend command stdin error: ${err.message}`)));
        child.stdout.on('data', chunk => {
          const next = appendBoundedText(outText, chunk.toString('utf8'), maxOutputChars);
          outText = next.text;
          if (next.truncated) outTruncated = true;
        });
        child.stderr.on('data', chunk => {
          errText += chunk.toString('utf8');
          if (errText.length > MAX_STDERR_BYTES) errText = errText.slice(errText.length - MAX_STDERR_BYTES);
        });
        child.on('error', err => {
          if (!interruption) finish(false, new BridgeError('backend-spawn-error', err.message));
        });
        void worker.exited.then(async ({ code, signal }) => {
          const proof = await settleWorker(turnId, entry);
          if (interruption) return;
          const error = cleanupError(proof);
          if (error) {
            finish(false, error);
          } else if (code === 0) {
            finish(true, {
              output: outText,
              truncated: outTruncated,
              metadata: { exitCode: 0, ...(errText.trim() ? { stderr: errText.trim().slice(-400) } : {}) },
            });
          } else {
            const detail = errText.trim() ? `: ${errText.trim().slice(-400)}` : '';
            finish(false, new BridgeError('backend-error', `Backend command exited with code=${code} signal=${signal}${detail}`));
          }
        }).catch(err => finish(false, err));
        try {
          child.stdin.end(String(prompt), 'utf8');
        } catch { /* Handled by error/close listeners. */ }
      });
    },

    async cancel(turnId) {
      const entry = activeChildren.get(turnId);
      if (!entry) return;
      await entry.interrupt(new BridgeError('turn-cancelled', `Turn ${turnId} was cancelled`));
    },

    async close() {
      closed = true;
      const processes = [...activeChildren.entries()];
      await Promise.all(processes.map(async ([turnId, entry]) => {
        await (entry.interrupt(new BridgeError('backend-closed', `Backend closed during turn ${turnId}`))
          ?? settleWorker(turnId, entry));
        entry.worker.disconnectExitedRoot();
      }));
      return { boundaryConfirmed: !unconfirmedBoundary && activeChildren.size === 0,
        rootExited: [...activeChildren.values()].every(entry => entry.worker.rootExited),
        cleanupPending: [...activeChildren.values()].some(entry => entry.worker.requiresGroupCleanup) };
    },
  };
}

/**
 * Registry of pluggable Bridge session backends (declarative config specs + programmatic JS factories).
 */
export function createBackendRegistry(configuredBackends = {}, customFactories = {}) {
  const specs = new Map();
  const factories = new Map();

  for (const [name, spec] of Object.entries(configuredBackends || {})) {
    specs.set(name, validateBackendSpec(name, spec));
  }
  for (const [name, fn] of Object.entries(customFactories || {})) {
    assertValidBackendName(name);
    if (typeof fn !== 'function') throw new BridgeError('invalid-config', `Custom backend factory "${name}" must be a function`);
    factories.set(name, fn);
  }

  return {
    register(name, factory) {
      assertValidBackendName(name);
      if (typeof factory !== 'function') throw new BridgeError('invalid-config', `Backend factory "${name}" must be a function`);
      factories.set(name, factory);
    },
    has(name) {
      return factories.has(name) || specs.has(name);
    },
    list() {
      const names = new Set([...specs.keys(), ...factories.keys()]);
      return [...names].sort().map(name => ({
        name,
        kind: factories.has(name) ? 'custom' : specs.get(name).kind,
      }));
    },
    resolveName(requested = null, fallback = null) {
      if (requested !== undefined && requested !== null && String(requested).trim() !== '') {
        const name = String(requested).trim();
        if (!factories.has(name) && !specs.has(name)) {
          throw new BridgeError(
            'unknown-backend',
            `Unknown Bridge backend "${name}" (available: ${this.list().map(b => b.name).join(', ') || 'none'})`,
          );
        }
        return name;
      }
      if (fallback !== undefined && fallback !== null && String(fallback).trim() !== '') {
        const name = String(fallback).trim();
        if (!factories.has(name) && !specs.has(name)) {
          throw new BridgeError(
            'unknown-backend',
            `Configured default Bridge backend "${name}" is not registered (available: ${this.list().map(b => b.name).join(', ') || 'none'})`,
          );
        }
        return name;
      }
      const all = this.list();
      return all.length ? all[0].name : null;
    },
    defaultName(preferred = null) {
      return this.resolveName(preferred, null);
    },
    isCustom(name) {
      return factories.has(name);
    },
    async create(name, ctx) {
      if (factories.has(name)) {
        return await factories.get(name)(ctx);
      }
      if (specs.has(name)) {
        const spec = specs.get(name);
        if (spec.kind === 'stdio-ndjson') return createStdioNdjsonBackend(spec, ctx);
        if (spec.kind === 'command') return createCommandBackend(spec, ctx);
      }
      throw new BridgeError('unknown-backend', `Unknown Bridge backend "${String(name)}" (available: ${this.list().map(b => b.name).join(', ') || 'none'})`);
    },
  };
}
