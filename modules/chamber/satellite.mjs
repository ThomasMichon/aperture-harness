import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { findOciExecutable } from '../containers/manager.mjs';
import { assertValidName } from '../gateway/protocol.mjs';
import { createGatewayStateClient } from '../gateway/state-client.mjs';
import { createNdjsonLineParser } from '../gateway/state-store.mjs';
import { buildCleanGitEnv, inspectGitWorkspace, probeWorkspaceRoot } from './probe.mjs';
import {
  CHAMBER_PROTOCOL, CHAMBER_SERVICE, ChamberError, DEFAULT_DRAIN_GRACE_MS,
  DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_LEASE_TTL_SEC, DEFAULT_MAX_OUTPUT_CHARS,
  DEFAULT_MAX_WORKSPACES, MAX_CHAMBER_MESSAGE_BYTES, MAX_CHAMBER_REPLY_BYTES,
  assertValidChamberId, buildWorkspaceContainerSpec, canonicalPathKey,
  extractRelativePathWithinRoot, isPathWithinRoot, resolveRepoAccount,
} from './protocol.mjs';

const PROTECTED_DEFAULT_BRANCHES = new Set(['main', 'master', 'HEAD']);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function extractPrincipalName(raw) {
  if (typeof raw === 'string') return raw.trim() || null;
  if (raw && typeof raw === 'object') {
    const p = raw.principal || raw.sub;
    return typeof p === 'string' ? p.trim() || null : null;
  }
  return null;
}

function isAdminPrincipal(actor, policy = {}) {
  const adminRoles = Array.isArray(policy.adminRoles) && policy.adminRoles.length
    ? policy.adminRoles
    : ['admin', 'gateway-admin'];
  const roles = Array.isArray(actor?.roles) ? actor.roles : [];
  if (roles.some(r => adminRoles.includes(r))) return true;
  const adminPrincipals = Array.isArray(policy.adminPrincipals) ? policy.adminPrincipals : [];
  return Boolean(actor?.principal && adminPrincipals.includes(actor.principal));
}

function appendBoundedText(current, chunkStr, maxChars) {
  if (current.length >= maxChars) return { text: current, truncated: true };
  const remaining = maxChars - current.length;
  if (chunkStr.length <= remaining) return { text: current + chunkStr, truncated: false };
  return { text: current + chunkStr.slice(0, remaining), truncated: true };
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const pid = child.pid;
  const sendTerm = () => {
    if (process.platform === 'win32' && pid) {
      // Terminate exact numeric PID tree on Windows so build/test descendants never outlive the lease.
      try { spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, timeout: 3000 }); return; }
      catch { /* Fall back to child.kill below. */ }
    }
    if (process.platform !== 'win32' && pid) {
      try { process.kill(-pid, 'SIGTERM'); return; } catch {}
    }
    try { child.kill('SIGTERM'); } catch {}
  };
  const sendKill = () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    if (process.platform === 'win32' && pid) {
      try { spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, timeout: 3000 }); return; }
      catch {}
    }
    if (process.platform !== 'win32' && pid) {
      try { process.kill(-pid, 'SIGKILL'); return; } catch {}
    }
    try { child.kill('SIGKILL'); } catch {}
  };
  sendTerm();
  const t = setTimeout(sendKill, 1500);
  t.unref();
  child.once('exit', () => clearTimeout(t));
}

function defaultSubprocessExec({ command, args = [], cwd, env, stdin = null, timeoutMs, maxOutputChars, onSpawn }) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, {
      cwd,
      env,
      detached: process.platform !== 'win32',
      stdio: [stdin !== null && stdin !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    if (typeof onSpawn === 'function') onSpawn(() => killProcessTree(child));

    let settled = false;
    let timedOut = false;
    let stdinErr = null;
    let hardKillTimer = null;
    let stdout = '';
    let stderr = '';
    let stdoutTruncated = false;
    let stderrTruncated = false;

    const finish = (ok, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (hardKillTimer) clearTimeout(hardKillTimer);
      if (ok) resolvePromise(val); else reject(val);
    };

    const armHardStop = makeErr => {
      if (hardKillTimer) return;
      hardKillTimer = setTimeout(() => finish(false, makeErr()), 2500);
      hardKillTimer.unref();
    };

    if (child.stdin) {
      child.stdin.on('error', err => {
        // Record error, kill process tree, and wait for confirmed exit before settling
        // so the workspace lease is never released while the child or descendants still run.
        if (!stdinErr) stdinErr = err;
        killProcessTree(child);
        armHardStop(() => new ChamberError('exec-stdin-error', `Workspace command stdin error: ${stdinErr.message}`));
      });
    }

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child);
      armHardStop(() => new ChamberError('exec-timeout', `Workspace command "${command}" timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref();

    child.stdout.on('data', chunk => {
      const next = appendBoundedText(stdout, chunk.toString('utf8'), maxOutputChars);
      stdout = next.text;
      if (next.truncated) stdoutTruncated = true;
    });
    child.stderr.on('data', chunk => {
      const next = appendBoundedText(stderr, chunk.toString('utf8'), maxOutputChars);
      stderr = next.text;
      if (next.truncated) stderrTruncated = true;
    });
    child.on('error', err => finish(false, new ChamberError('exec-spawn-error', err.message)));
    child.on('close', (code, signal) => {
      if (timedOut) {
        finish(false, new ChamberError('exec-timeout', `Workspace command "${command}" timed out after ${timeoutMs}ms`));
        return;
      }
      if (stdinErr) {
        finish(false, new ChamberError('exec-stdin-error', `Workspace command stdin error: ${stdinErr.message}`));
        return;
      }
      finish(true, {
        ok: code === 0,
        exitCode: code,
        signal,
        stdout,
        stderr,
        truncated: stdoutTruncated || stderrTruncated,
      });
    });

    if (child.stdin) {
      try { child.stdin.end(String(stdin), 'utf8'); } catch {}
    }
  });
}

/**
 * Isolated OCI workspace container command runner (production default for `chamber serve`).
 * Executes each workspace command inside a disposable rootless Podman/OCI container using
 * `containerSpec` (mounting ONLY the leased host worktree, `:ro` Vault runtime if configured,
 * read-only rootfs, `--userns=keep-id`, and `network: 'none'` by default). On cancel/timeout,
 * `rm -f` terminates the entire container PID namespace atomically before releasing the lease.
 */
export function createOciWorkspaceExecRunner({ engine = 'auto', allowedEngines = undefined } = {}) {
  return async function runInWorkspaceContainer({
    command,
    args = [],
    env = {},
    stdin = null,
    timeoutMs,
    maxOutputChars,
    containerSpec,
    onSpawn,
  }) {
    const detected = findOciExecutable({ engine, ...(allowedEngines ? { allowedEngines } : {}) });
    if (!detected?.executable) {
      throw new ChamberError(
        'oci-runtime-unavailable',
        'No allowed OCI container engine (Podman/nerdctl/Docker) found to run isolated Chamber workspace container',
      );
    }
    const execName = `${containerSpec.name}-${randomUUID().slice(0, 8)}`.slice(0, 64);
    const ociArgs = ['run', '--rm', '--name', execName];
    if (containerSpec.readOnly) ociArgs.push('--read-only');
    if (containerSpec.keepId && detected.engine === 'podman') ociArgs.push('--userns=keep-id');
    if (containerSpec.network) ociArgs.push('--network', String(containerSpec.network));
    for (const m of containerSpec.mounts || []) {
      ociArgs.push('-v', `${m.source}:${m.target}${m.readOnly ? ':ro' : ''}`);
    }
    ociArgs.push('-w', '/workspace');
    for (const [k, v] of Object.entries(env || {})) {
      if (k === 'PATH' || k === 'HOME' || k === 'USERPROFILE' || k === 'TEMP' || k === 'TMP' || k === 'TMPDIR') continue;
      if (v !== undefined && v !== null) ociArgs.push('-e', `${k}=${v}`);
    }
    if (stdin !== null && stdin !== undefined) ociArgs.push('-i');
    ociArgs.push(containerSpec.image, command, ...args);

    return defaultSubprocessExec({
      command: detected.executable,
      args: ociArgs,
      cwd: undefined,
      env: buildCleanGitEnv(),
      stdin,
      timeoutMs,
      maxOutputChars,
      onSpawn(killWrapper) {
        if (typeof onSpawn === 'function') {
          onSpawn(() => {
            try { spawnSync(detected.executable, ['rm', '-f', execName], { windowsHide: true, timeout: 5000 }); } catch {}
            killWrapper();
          });
        }
      },
    });
  };
}

/**
 * Stateless, replaceable containerized Aperture Chamber satellite.
 * - Registers on Aperture Gateway as `(service: "chamber", role: "provider", generation)`.
 * - Persists ZERO durable local state: disk remains truth for Git/files; Gateway's central
 *   `gateway-state` catalog owns global asset discovery, ownership, and exclusive leases.
 * - Strictly confines every probe, bind-mount spec, command execution, and PR operation to
 *   explicitly configured tracked host roots (with symlink escape rejection).
 * - Enforces per-repo account scoping (never switching global credentials), exclusive
 *   Gateway asset leases with heartbeat renewal, and stop-before-release Gen N -> N+1 drain.
 */
export function createChamberSatellite({
  machineId,
  generation = 1,
  containerId = null,
  connector,
  stateClient = null,
  hubMachineId = null,
  roots = [],
  repoAccounts = {},
  workspaceDefaults = {},
  vault = null,
  capabilities = [],
  policy = {},
  drainGraceMs = DEFAULT_DRAIN_GRACE_MS,
  execRunner = null,
  prPublisher = null,
  probeFn = probeWorkspaceRoot,
  inspectGitFn = inspectGitWorkspace,
  nowMs = () => Date.now(),
  onError = null,
} = {}) {
  assertValidName(machineId, 'machineId');
  if (!connector || typeof connector.registerProvider !== 'function') {
    throw new ChamberError('invalid-config', 'createChamberSatellite requires a Gateway connector');
  }

  const ownsStateClient = !stateClient;
  const gwState = stateClient || createGatewayStateClient({ connector, machineId: hubMachineId });

  const normalizedRoots = (Array.isArray(roots) ? roots : []).map((r, i) => ({
    id: r.id || `root-${i + 1}`,
    hostPath: String(r.hostPath),
    containerPath: r.containerPath ? String(r.containerPath) : null,
    kind: r.kind || 'worktree',
    readOnly: r.readOnly === true,
  }));

  const maxWorkspaces = Number.isInteger(workspaceDefaults.maxWorkspaces) && workspaceDefaults.maxWorkspaces > 0
    ? workspaceDefaults.maxWorkspaces
    : DEFAULT_MAX_WORKSPACES;
  const defaultLeaseTtlSec = Number.isInteger(workspaceDefaults.defaultLeaseTtlSec) && workspaceDefaults.defaultLeaseTtlSec >= 5
    ? workspaceDefaults.defaultLeaseTtlSec
    : DEFAULT_LEASE_TTL_SEC;
  const maxExecTimeoutMs = Number.isInteger(workspaceDefaults.maxExecTimeoutMs) && workspaceDefaults.maxExecTimeoutMs > 0
    ? workspaceDefaults.maxExecTimeoutMs
    : DEFAULT_EXEC_TIMEOUT_MS;
  const maxOutputChars = Number.isInteger(workspaceDefaults.maxOutputChars) && workspaceDefaults.maxOutputChars > 0
    ? workspaceDefaults.maxOutputChars
    : DEFAULT_MAX_OUTPUT_CHARS;
  let allowedBareCommands = null;
  let allowedPathCommands = null;
  if (Array.isArray(workspaceDefaults.allowedCommands) && workspaceDefaults.allowedCommands.length) {
    allowedBareCommands = new Set();
    allowedPathCommands = new Set();
    for (const raw of workspaceDefaults.allowedCommands) {
      const c = String(raw).trim();
      if (!c) continue;
      if (c.includes('/') || c.includes('\\')) {
        allowedPathCommands.add(canonicalPathKey(c));
      } else {
        allowedBareCommands.add(c);
        if (c.toLowerCase().endsWith('.exe')) allowedBareCommands.add(c.slice(0, -4));
      }
    }
  }
  const defaultWorkspaceImage = workspaceDefaults.image || 'aperture-chamber-workspace:local';
  const defaultWorkspaceNetwork = workspaceDefaults.network ?? 'none';

  const satelliteCapabilities = [...new Set([
    'chamber-v1',
    ...capabilities.map(String).filter(Boolean),
    ...normalizedRoots.map(r => `root:${r.id}`),
  ])];

  let registration = null;
  let started = false;
  let draining = false;
  let closed = false;

  const activeWorkspaces = new Map(); // workspaceId -> ephemeral workspace entry
  const releasingWorkspaces = new Map(); // workspaceId -> entry undergoing/retrying Gateway release
  const completedReleases = new Map(); // workspaceId -> { owner, result } (bounded idempotent replay)
  const activeAssetIds = new Map(); // assetId -> entry (identity-guarded exclusivity)
  const pendingWorkspaceIds = new Set(); // synchronous reservation for maxWorkspaces
  const pendingAssetIds = new Set(); // synchronous reservation for concurrent acquire on same assetId
  const activeExecs = new Set(); // Promise<void> for graceful drain
  const inflightOps = new Set(); // Promise<void> barrier for acquire/probe/prPublish/release
  const openRpcStreams = new Set();

  function trackInflight(promise) {
    const settled = promise.then(() => {}, () => {});
    inflightOps.add(settled);
    settled.finally(() => inflightOps.delete(settled));
    return promise;
  }

  function reportError(err, ctx) {
    if (typeof onError === 'function') {
      try { onError(err, ctx); } catch {}
    }
  }

  function currentIso() {
    return new Date(nowMs()).toISOString();
  }

  function authorizeCaller(actor) {
    if (!actor || typeof actor.principal !== 'string' || !actor.principal) {
      throw new ChamberError('unauthorized', 'Authenticated Gateway principal is required for Chamber operations');
    }
    if (Array.isArray(policy.allowedPrincipals) && policy.allowedPrincipals.length > 0) {
      if (!policy.allowedPrincipals.includes(actor.principal)) {
        throw new ChamberError('forbidden', `Principal "${actor.principal}" is not in Chamber allowedPrincipals`);
      }
    }
    return { admin: isAdminPrincipal(actor, policy) };
  }

  function findMatchingRoot(hostAssetPath) {
    for (const root of normalizedRoots) {
      if (isPathWithinRoot(hostAssetPath, root.hostPath)) return root;
    }
    return null;
  }

  function mapHostPathToLocalExecPath(hostAssetPath, root) {
    if (!root.containerPath) return resolve(hostAssetPath);
    const rel = extractRelativePathWithinRoot(hostAssetPath, root.hostPath);
    return rel ? resolve(root.containerPath, rel) : resolve(root.containerPath);
  }

  function verifyLocalPathContainment(localPath, root) {
    const scanRoot = resolve(root.containerPath || root.hostPath);
    if (!existsSync(localPath)) {
      throw new ChamberError('path-missing', `Tracked workspace path does not exist on disk: ${localPath}`);
    }
    const realRoot = realpathSync(scanRoot);
    const realTarget = realpathSync(localPath);
    if (!isPathWithinRoot(realTarget, realRoot)) {
      throw new ChamberError(
        'path-escape',
        `Refusing workspace path "${localPath}" whose realpath escapes configured root "${root.id}"`,
      );
    }
    return realTarget;
  }

  function assertWorkspaceAccess(entry, actor, { admin = false } = {}) {
    if (admin) return;
    if (entry.holder === actor.principal || entry.callerPrincipal === actor.principal) return;
    throw new ChamberError(
      'forbidden',
      `Principal "${actor.principal}" does not hold workspace "${entry.workspaceId}" (held by "${entry.callerPrincipal || entry.holder}")`,
    );
  }

  function summarizeWorkspace(entry) {
    return {
      workspaceId: entry.workspaceId,
      assetId: entry.assetId,
      machineId,
      hostPath: entry.hostPath,
      rootId: entry.root.id,
      readOnly: entry.readOnly,
      repo: entry.repo,
      branch: entry.branch,
      holder: entry.holder,
      callerPrincipal: entry.callerPrincipal,
      sessionId: entry.sessionId,
      purpose: entry.purpose,
      leaseId: entry.leaseId,
      leaseExpiresAt: entry.leaseExpiresAt,
      repoAccount: entry.repoAccount,
      containerSpec: entry.containerSpec,
      runningExecId: entry.activeExec?.execId ?? null,
      createdAt: entry.createdAt,
    };
  }

  async function probeConfiguredRoots(params, actor, { admin }) {
    return trackInflight((async () => {
      if (draining || closed) {
        throw new ChamberError('satellite-draining', 'Chamber satellite is draining');
      }
      const satPrincipal = extractPrincipalName(connector.principal);
      const isSatSelf = Boolean(satPrincipal && actor.principal === satPrincipal);
      if (!admin && !isSatSelf) {
        throw new ChamberError(
          'forbidden',
          `Principal "${actor.principal}" requires an admin role (or satellite principal) to run assets.probe`,
        );
      }
      if (params.maxDepth !== undefined && (!Number.isInteger(params.maxDepth) || params.maxDepth < 1 || params.maxDepth > 8)) {
        throw new ChamberError('invalid-input', 'assets.probe maxDepth must be an integer between 1 and 8');
      }
      if (params.maxItems !== undefined && (!Number.isInteger(params.maxItems) || params.maxItems < 1 || params.maxItems > 2000)) {
        throw new ChamberError('invalid-input', 'assets.probe maxItems must be an integer between 1 and 2000');
      }

      const requestedRootId = params.rootId ? String(params.rootId) : null;
      const targets = requestedRootId
        ? normalizedRoots.filter(r => r.id === requestedRootId)
        : normalizedRoots;
      if (requestedRootId && !targets.length) {
        throw new ChamberError('not-found', `Configured Chamber root not found: "${requestedRootId}"`);
      }

      const effectiveDefaultOwner = admin && typeof params.defaultOwner === 'string' && params.defaultOwner.trim()
        ? params.defaultOwner.trim()
        : actor.principal;

      const rootResults = [];
      for (const root of targets) {
        if (draining || closed) break;
        const probeOut = await probeFn({
          hostPath: root.hostPath,
          containerPath: root.containerPath,
          kind: params.kind || root.kind || null,
          maxDepth: params.maxDepth ?? 2,
          maxItems: params.maxItems ?? 500,
        });
        const observed = Array.isArray(probeOut) ? probeOut : (probeOut?.observed || []);
        const truncated = Array.isArray(probeOut) ? false : Boolean(probeOut?.truncated);
        if (truncated) {
          // Never run destructive missing-reconciliation on a truncated/incomplete scan;
          // upsert observed assets while honoring admin defaultOwner ONLY for newly discovered assets.
          const existingAssets = await gwState.listAssets({ machineId });
          const existingPaths = new Set(existingAssets.map(a => canonicalPathKey(a.path)));
          const upsertedIds = [];
          for (const item of observed) {
            const isNew = !existingPaths.has(canonicalPathKey(item.path));
            const rec = await gwState.upsertAsset({
              machineId,
              path: item.path,
              kind: item.kind || params.kind || root.kind || 'worktree',
              repo: item.repo,
              branch: item.branch,
              headSha: item.headSha,
              metadata: item.metadata,
              ...(isNew ? { owner: effectiveDefaultOwner } : {}),
            });
            upsertedIds.push(rec.assetId);
          }
          rootResults.push({
            rootId: root.id,
            hostPath: root.hostPath,
            observedCount: observed.length,
            truncated: true,
            reconciled: { upserted: upsertedIds, skippedMissingSweep: true },
          });
        } else {
          const reconcileRes = await gwState.reconcileAssets({
            machineId,
            observed,
            scopeKind: params.kind || root.kind || null,
            rootPath: root.hostPath,
            defaultOwner: effectiveDefaultOwner,
          });
          rootResults.push({
            rootId: root.id,
            hostPath: root.hostPath,
            observedCount: observed.length,
            truncated: false,
            reconciled: reconcileRes,
          });
        }
      }
      return { machineId, rootsProbed: rootResults.length, results: rootResults };
    })());
  }

  function evictLostLeaseWorkspace(entry, code) {
    if (entry.renewTimer) {
      clearInterval(entry.renewTimer);
      entry.renewTimer = null;
    }
    entry.releasing = true;
    entry.released = true;
    // Identity-guarded removal: a stale renewal rejection must never evict a replacement workspace!
    if (activeWorkspaces.get(entry.workspaceId) === entry) {
      activeWorkspaces.delete(entry.workspaceId);
    }
    if (releasingWorkspaces.get(entry.workspaceId) === entry) {
      releasingWorkspaces.delete(entry.workspaceId);
    }
    if (activeAssetIds.get(entry.assetId) === entry) {
      activeAssetIds.delete(entry.assetId);
    }
    if (entry.activeExec) {
      cancelWorkspaceExec(entry).catch(() => {});
    }
    reportError(new ChamberError(code || 'lease-lost', `Workspace "${entry.workspaceId}" lost Gateway asset lease`), {
      op: 'workspaces.leaseLost',
      workspaceId: entry.workspaceId,
      assetId: entry.assetId,
    });
  }

  function assertWorkspaceLeaseLive(entry) {
    if (entry.releasing || entry.released) {
      throw new ChamberError('workspace-released', `Workspace "${entry.workspaceId}" is releasing or already released`);
    }
    if (entry.leaseExpiresAt && Date.parse(entry.leaseExpiresAt) <= nowMs()) {
      evictLostLeaseWorkspace(entry, 'lease-expired');
      throw new ChamberError('lease-expired', `Workspace "${entry.workspaceId}" asset lease expired at ${entry.leaseExpiresAt}`);
    }
  }

  async function acquireWorkspace(params, actor, { admin }) {
    return trackInflight((async () => {
      if (draining || closed) {
        throw new ChamberError('satellite-draining', `Chamber satellite on "${machineId}" (gen ${generation}) is draining`);
      }
      if (activeWorkspaces.size + pendingWorkspaceIds.size >= maxWorkspaces) {
        throw new ChamberError('capacity-exceeded', `Chamber satellite reached maxWorkspaces limit (${maxWorkspaces})`);
      }

      const assetId = assertValidChamberId(params.assetId, 'assetId');
      const workspaceId = params.workspaceId
        ? assertValidChamberId(params.workspaceId, 'workspaceId')
        : `ws-${randomUUID().slice(0, 12)}`;
      if (activeWorkspaces.has(workspaceId) || releasingWorkspaces.has(workspaceId) || pendingWorkspaceIds.has(workspaceId)) {
        throw new ChamberError('conflict', `Workspace "${workspaceId}" is already active, releasing, or starting`);
      }
      if (activeAssetIds.has(assetId) || pendingAssetIds.has(assetId)) {
        throw new ChamberError('lease-conflict', `Asset "${assetId}" is already leased or being acquired on "${machineId}"`);
      }

      pendingWorkspaceIds.add(workspaceId);
      pendingAssetIds.add(assetId);
      let lease = null;
      let leaseReleased = false;
      const releaseBestEffort = async () => {
        if (!lease || leaseReleased) return;
        leaseReleased = true;
        try { await gwState.releaseAssetLease(assetId, { leaseId: lease.leaseId }); } catch {}
      };

      try {
        const asset = await gwState.getAsset(assetId);
        if (!asset) {
          throw new ChamberError('not-found', `Tracked asset not found in Gateway state: ${assetId}`);
        }
        if (asset.machineId !== machineId) {
          throw new ChamberError(
            'machine-mismatch',
            `Asset "${assetId}" resides on machine "${asset.machineId}", not "${machineId}"`,
          );
        }
        if (!admin && asset.owner && asset.owner !== actor.principal) {
          throw new ChamberError(
            'forbidden',
            `Principal "${actor.principal}" is not authorized to acquire asset "${assetId}" owned by "${asset.owner}"`,
          );
        }

        const root = findMatchingRoot(asset.path);
        if (!root) {
          throw new ChamberError(
            'root-not-allowed',
            `Asset path "${asset.path}" is outside all configured Chamber roots on "${machineId}"`,
          );
        }

        const localExecPath = mapHostPathToLocalExecPath(asset.path, root);
        const realLocalPath = verifyLocalPathContainment(localExecPath, root);

        const ttlSec = Number.isInteger(params.ttlSec) && params.ttlSec >= 5
          ? params.ttlSec
          : defaultLeaseTtlSec;
        const purpose = typeof params.purpose === 'string' && params.purpose.trim()
          ? params.purpose.trim()
          : `chamber-workspace:${workspaceId}`;

        // Unique Chamber-acquisition session ID prevents overlapping Gen N / Gen N+1 satellites
        // from ever sharing one Gateway leaseId for the same (holder, null) session!
        const leaseSessionId = `chamber:${machineId}:g${generation}:${workspaceId}`;
        const leaseRes = await gwState.acquireAssetLease(assetId, {
          holder: actor.principal,
          sessionId: leaseSessionId,
          purpose,
          ttlSec,
        });
        lease = leaseRes.lease;

        if (draining || closed) {
          await releaseBestEffort();
          throw new ChamberError('satellite-draining', 'Chamber satellite began draining during workspace acquisition');
        }

        const repoAccount = resolveRepoAccount(asset.repo, repoAccounts);
        const readOnly = root.readOnly || params.readOnly === true;
        const containerSpec = buildWorkspaceContainerSpec({
          workspaceId,
          image: params.image || defaultWorkspaceImage,
          hostPath: asset.path,
          readOnlyWorkspace: readOnly,
          gitCommonDir: asset.metadata?.gitCommonDir || null,
          hostVaultRuntimeDir: vault?.hostRuntimeDir || null,
          network: params.network ?? defaultWorkspaceNetwork,
        });

        const entry = {
          workspaceId,
          assetId,
          hostPath: asset.path,
          localExecPath: realLocalPath,
          root,
          readOnly,
          repo: asset.repo || null,
          branch: asset.branch || null,
          holder: lease.holder || actor.principal,
          callerPrincipal: actor.principal,
          sessionId: params.sessionId || null,
          leaseSessionId,
          purpose,
          leaseId: lease.leaseId,
          leaseExpiresAt: lease.expiresAt,
          ttlSec,
          repoAccount,
          containerSpec,
          activeExec: null,
          renewTimer: null,
          releasing: false,
          released: false,
          releasePromise: null,
          createdAt: currentIso(),
        };

        const renewMs = Math.max(500, Math.floor((ttlSec * 1000) / 3));
        entry.renewTimer = setInterval(() => {
          if (entry.released || closed) return;
          // Local lease-expiry watchdog: if renewal couldn't confirm extension (e.g. Gateway outage),
          // stop running work BEFORE it can overlap a new holder after expiry!
          if (entry.leaseExpiresAt && Date.parse(entry.leaseExpiresAt) <= nowMs()) {
            evictLostLeaseWorkspace(entry, 'lease-expired');
            return;
          }
          // Keep renewing even while draining/releasing IF an active exec is still shutting down!
          if ((entry.releasing || draining) && !entry.activeExec) return;
          gwState.renewAssetLease(assetId, { leaseId: entry.leaseId, ttlSec })
            .then(r => {
              if (!entry.released && r?.lease?.expiresAt) entry.leaseExpiresAt = r.lease.expiresAt;
            })
            .catch(err => {
              if (entry.released) return;
              if (['lease-expired', 'lease-conflict', 'not-found'].includes(err?.code)) {
                evictLostLeaseWorkspace(entry, err.code);
              } else if (entry.leaseExpiresAt && Date.parse(entry.leaseExpiresAt) <= nowMs()) {
                evictLostLeaseWorkspace(entry, 'lease-expired');
              } else {
                reportError(err, { op: 'workspaces.renewAssetLease', workspaceId, assetId });
              }
            });
        }, renewMs);
        entry.renewTimer.unref();

        activeWorkspaces.set(workspaceId, entry);
        activeAssetIds.set(assetId, entry);
        completedReleases.delete(workspaceId);
        return {
          workspace: summarizeWorkspace(entry),
          asset: leaseRes.asset,
          lease,
        };
      } catch (err) {
        await releaseBestEffort();
        throw err;
      } finally {
        pendingWorkspaceIds.delete(workspaceId);
        pendingAssetIds.delete(assetId);
      }
    })());
  }

  function assertCommandAllowed(command) {
    if (!allowedBareCommands && !allowedPathCommands) return;
    const hasPathSep = command.includes('/') || command.includes('\\');
    if (hasPathSep) {
      if (!allowedPathCommands || !allowedPathCommands.has(canonicalPathKey(command))) {
        throw new ChamberError(
          'command-not-allowed',
          `Path-qualified command "${command}" is not explicitly listed in Chamber allowedCommands policy`,
        );
      }
      return;
    }
    const bareNoExe = command.toLowerCase().endsWith('.exe') ? command.slice(0, -4) : command;
    if (!allowedBareCommands || (!allowedBareCommands.has(command) && !allowedBareCommands.has(bareNoExe))) {
      throw new ChamberError(
        'command-not-allowed',
        `Command "${command}" is not in Chamber allowedCommands policy`,
      );
    }
  }

  async function executeInWorkspace(entry, params, { repoAccountOverride = null } = {}) {
    if (draining || closed) {
      throw new ChamberError('satellite-draining', 'Chamber satellite is draining; cannot start new workspace command');
    }
    assertWorkspaceLeaseLive(entry);
    if (typeof execRunner !== 'function' && policy.allowHostExec !== true) {
      throw new ChamberError(
        'isolated-runner-required',
        'Chamber refuses in-process host command execution by default; supply an isolated OCI execRunner or explicitly opt into policy.allowHostExec',
      );
    }
    if (entry.readOnly && typeof execRunner !== 'function') {
      throw new ChamberError(
        'read-only-workspace',
        `Refusing in-process command execution on read-only workspace "${entry.workspaceId}" (use an isolated :ro container runner)`,
      );
    }
    const command = typeof params.command === 'string' ? params.command.trim() : '';
    if (!command) {
      throw new ChamberError('invalid-input', 'workspaces.exec requires a non-empty string "command"');
    }
    assertCommandAllowed(command);
    const args = Array.isArray(params.args) ? params.args.map(String) : [];
    if (entry.activeExec) {
      throw new ChamberError('workspace-busy', `Workspace "${entry.workspaceId}" already has a running command (${entry.activeExec.execId})`, {
        runningExecId: entry.activeExec.execId,
      });
    }

    // Re-verify realpath containment right before execution (guards against symlink swap on disk).
    const execCwd = verifyLocalPathContainment(entry.localExecPath, entry.root);
    const execId = `exec-${randomUUID().slice(0, 12)}`;
    const boundedTimeout = Math.min(
      Number.isInteger(params.timeoutMs) && params.timeoutMs > 0 ? params.timeoutMs : maxExecTimeoutMs,
      maxExecTimeoutMs,
    );

    // Synchronously reserve activeExec slot BEFORE any await!
    const execSlot = { execId, child: null, cancelFn: null, promise: null, startedAt: currentIso() };
    entry.activeExec = execSlot;

    const effectiveAccount = repoAccountOverride ?? entry.repoAccount;
    const scopedEnv = buildCleanGitEnv({
      APERTURE_CHAMBER_WORKSPACE_ID: entry.workspaceId,
      APERTURE_CHAMBER_ASSET_ID: entry.assetId,
      ...(effectiveAccount?.account ? { APERTURE_CHAMBER_ACCOUNT: effectiveAccount.account } : {}),
      ...(effectiveAccount?.gitUserName ? {
        GIT_AUTHOR_NAME: effectiveAccount.gitUserName,
        GIT_COMMITTER_NAME: effectiveAccount.gitUserName,
      } : {}),
      ...(effectiveAccount?.gitUserEmail ? {
        GIT_AUTHOR_EMAIL: effectiveAccount.gitUserEmail,
        GIT_COMMITTER_EMAIL: effectiveAccount.gitUserEmail,
      } : {}),
    });

    const execPromise = (async () => {
      try {
        const runner = typeof execRunner === 'function' ? execRunner : defaultSubprocessExec;
        const res = await runner({
          workspaceId: entry.workspaceId,
          assetId: entry.assetId,
          command,
          args,
          cwd: execCwd,
          env: scopedEnv,
          stdin: params.stdin ?? null,
          timeoutMs: boundedTimeout,
          maxOutputChars,
          containerSpec: entry.containerSpec,
          repoAccount: effectiveAccount,
          onSpawn(childOrCancel) {
            if (typeof childOrCancel === 'function') execSlot.cancelFn = childOrCancel;
            else execSlot.child = childOrCancel;
          },
        });
        return {
          workspaceId: entry.workspaceId,
          execId,
          ok: Boolean(res?.ok),
          exitCode: res?.exitCode ?? (res?.ok ? 0 : 1),
          signal: res?.signal ?? null,
          stdout: typeof res?.stdout === 'string' ? res.stdout : '',
          stderr: typeof res?.stderr === 'string' ? res.stderr : '',
          truncated: Boolean(res?.truncated),
        };
      } finally {
        if (entry.activeExec === execSlot) entry.activeExec = null;
      }
    })();

    execSlot.promise = execPromise;
    const settled = execPromise.then(() => {}, () => {});
    activeExecs.add(settled);
    settled.finally(() => activeExecs.delete(settled));

    return await execPromise;
  }

  async function cancelWorkspaceExec(entry) {
    const slot = entry.activeExec;
    if (!slot) return { workspaceId: entry.workspaceId, cancelled: false, reason: 'no-active-exec' };
    if (typeof slot.cancelFn === 'function') {
      try { await slot.cancelFn(); } catch {}
    } else if (slot.child) {
      killProcessBestEffort(slot.child);
    }
    try { await slot.promise; } catch {}
    return { workspaceId: entry.workspaceId, cancelled: true, execId: slot.execId };
  }

  async function buildPrPlanInternal(entry, params = {}) {
    assertWorkspaceLeaseLive(entry);
    const cwd = verifyLocalPathContainment(entry.localExecPath, entry.root);
    const gitInfo = await inspectGitFn(cwd);
    if (!gitInfo) {
      throw new ChamberError('not-git-workspace', `Workspace "${entry.workspaceId}" at "${entry.hostPath}" is not a Git repository/worktree`);
    }
    if (params.repo && gitInfo.repo && String(params.repo).trim().toLowerCase() !== gitInfo.repo.trim().toLowerCase()) {
      throw new ChamberError(
        'repo-mismatch',
        `Requested repo "${params.repo}" does not match workspace origin remote "${gitInfo.repo}"`,
      );
    }
    // Fail-closed: always require freshly inspected origin slug (never fall back to caller input or stale acquire-time repo).
    const repo = gitInfo.repo || null;
    const fullRepoAccount = resolveRepoAccount(repo, repoAccounts);
    const baseBranch = typeof params.baseBranch === 'string' && params.baseBranch.trim() ? params.baseBranch.trim() : 'main';
    const branch = gitInfo.branch;
    const blockers = [];

    if (!branch || branch === 'HEAD') {
      blockers.push({ code: 'detached-head', message: 'Cannot open a PR from a detached HEAD' });
    } else if (PROTECTED_DEFAULT_BRANCHES.has(branch) && params.allowProtectedBranch !== true) {
      blockers.push({ code: 'protected-branch', message: `Refusing PR publication from protected default branch "${branch}"` });
    }
    if (branch && branch === baseBranch) {
      blockers.push({ code: 'same-base-branch', message: `Head branch "${branch}" matches base branch "${baseBranch}"` });
    }
    if (gitInfo.statusKnown === false) {
      blockers.push({ code: 'git-status-failed', message: `Could not verify worktree cleanliness: ${gitInfo.statusError || 'git status failed'}` });
    } else if (gitInfo.dirty && params.allowDirty !== true) {
      blockers.push({ code: 'dirty-worktree', message: `Worktree has ${gitInfo.changedFileCount} uncommitted change(s); commit or pass allowDirty` });
    }
    if (!repo) {
      blockers.push({ code: 'unknown-repo', message: 'Could not determine origin owner/repo slug for workspace' });
    }
    if (!fullRepoAccount) {
      blockers.push({
        code: 'account-policy-missing',
        message: `No per-repo account scoping policy matched "${repo || '(unknown)'}" (fail-closed to prevent cross-account publication)`,
      });
    }
    if (entry.readOnly) {
      blockers.push({ code: 'read-only-workspace', message: 'Workspace is mounted read-only' });
    }

    const plan = {
      ready: blockers.length === 0,
      workspaceId: entry.workspaceId,
      assetId: entry.assetId,
      repo,
      branch,
      baseBranch,
      headSha: gitInfo.headSha,
      dirty: gitInfo.dirty,
      changedFileCount: gitInfo.changedFileCount,
      repoAccount: fullRepoAccount ? {
        matchedPattern: fullRepoAccount.matchedPattern,
        account: fullRepoAccount.account,
        host: fullRepoAccount.host || gitInfo.remoteHost || null,
        vaultBindingId: fullRepoAccount.vaultBindingId || null,
        mergePolicy: fullRepoAccount.mergePolicy || 'pr-only',
      } : null,
      blockers,
    };
    return { plan, fullRepoAccount };
  }

  async function buildPrPlan(entry, params = {}) {
    const { plan } = await buildPrPlanInternal(entry, params);
    return plan;
  }

  async function publishPrFromWorkspace(entry, params, actor) {
    return trackInflight((async () => {
      if (draining || closed) {
        throw new ChamberError('satellite-draining', 'Chamber satellite is draining; cannot publish PR');
      }
      assertWorkspaceLeaseLive(entry);
      const { plan, fullRepoAccount } = await buildPrPlanInternal(entry, params);
      if (draining || closed || entry.releasing || entry.released) {
        throw new ChamberError('workspace-released', 'Workspace was released or drained during PR planning');
      }
      assertWorkspaceLeaseLive(entry);
      if (!plan.ready) {
        throw new ChamberError(
          plan.blockers[0]?.code || 'pr-plan-blocked',
          `PR publication blocked: ${plan.blockers.map(b => `${b.code} (${b.message})`).join('; ')}`,
          { plan },
        );
      }
      const title = typeof params.title === 'string' && params.title.trim() ? params.title.trim() : null;
      if (!title) {
        throw new ChamberError('invalid-input', 'workspaces.prPublish requires a non-empty "title"');
      }
      const body = typeof params.body === 'string' ? params.body : '';
      const draft = params.draft === true;
      const scopedPubKey = typeof params.idempotencyKey === 'string' && params.idempotencyKey.trim()
        ? `${actor.principal}:${params.idempotencyKey.trim()}`
        : null;

      // Repeat-safe PR publication replay backed by Gateway asset metadata.
      let existingPublishedMap = {};
      if (scopedPubKey) {
        const curAsset = await gwState.getAsset(entry.assetId);
        if (isPlainObject(curAsset?.metadata?.publishedPrs)) {
          existingPublishedMap = { ...curAsset.metadata.publishedPrs };
          const hit = existingPublishedMap[scopedPubKey];
          if (hit && hit.branch === plan.branch && hit.baseBranch === plan.baseBranch && hit.headSha === plan.headSha) {
            return { plan, pr: hit, idempotentReplay: true };
          }
        }
      }

      let published;
      if (typeof prPublisher === 'function') {
        published = await prPublisher({
          workspace: summarizeWorkspace(entry),
          plan,
          repoAccount: fullRepoAccount,
          title,
          body,
          draft,
          actor,
        });
      } else if (Array.isArray(fullRepoAccount?.prCommand) && fullRepoAccount.prCommand.length) {
        const cmd = fullRepoAccount.prCommand[0];
        const cmdArgs = [
          ...fullRepoAccount.prCommand.slice(1),
          '--repo', plan.repo,
          '--base', plan.baseBranch,
          '--head', plan.branch,
          '--title', title,
          ...(draft ? ['--draft'] : []),
        ];
        const res = await executeInWorkspace(entry, {
          command: cmd,
          args: cmdArgs,
          stdin: body,
          timeoutMs: params.timeoutMs,
        }, { repoAccountOverride: fullRepoAccount });
        if (!res.ok) {
          throw new ChamberError('pr-publish-failed', `PR command exited ${res.exitCode}: ${res.stderr || res.stdout}`);
        }
        published = { url: res.stdout.trim(), stdout: res.stdout.trim() };
      } else {
        throw new ChamberError(
          'no-pr-publisher',
          `No prCommand configured for repo account "${plan.repoAccount.account}" (configure repoAccounts[].prCommand or pass prPublisher)`,
        );
      }

      const prRecord = {
        url: published?.url || null,
        number: published?.number ?? null,
        title,
        repo: plan.repo,
        branch: plan.branch,
        baseBranch: plan.baseBranch,
        headSha: plan.headSha,
        account: plan.repoAccount.account,
        draft,
        publishedBy: actor.principal,
        publishedAt: currentIso(),
      };

      const nextPublishedPrs = { ...existingPublishedMap };
      if (scopedPubKey) {
        nextPublishedPrs[scopedPubKey] = prRecord;
        const keys = Object.keys(nextPublishedPrs);
        while (keys.length > 10) {
          delete nextPublishedPrs[keys.shift()];
        }
      }

      try {
        await gwState.upsertAsset({
          assetId: entry.assetId,
          machineId,
          path: entry.hostPath,
          repo: plan.repo,
          branch: plan.branch,
          headSha: plan.headSha,
          metadata: {
            lastPr: prRecord,
            ...(scopedPubKey ? { publishedPrs: nextPublishedPrs } : {}),
          },
        });
      } catch (err) {
        reportError(err, { op: 'workspaces.prPublish.upsertAsset', assetId: entry.assetId });
      }

      return { plan, pr: prRecord };
    })());
  }

  async function releaseWorkspaceEntry(entry, { reason = 'released', swallowGatewayError = false } = {}) {
    if (entry.releasePromise) return entry.releasePromise;
    // Synchronously mark releasing & move to releasingWorkspaces BEFORE any await so no
    // concurrent workspaces.exec can slip in, while callers can still await/retry release!
    entry.releasing = true;
    if (activeWorkspaces.get(entry.workspaceId) === entry) {
      activeWorkspaces.delete(entry.workspaceId);
    }
    releasingWorkspaces.set(entry.workspaceId, entry);

    entry.releasePromise = trackInflight((async () => {
      // Stop running commands FIRST (keep renewTimer alive until command exits!).
      if (entry.activeExec) {
        await cancelWorkspaceExec(entry);
      }
      if (entry.renewTimer) {
        clearInterval(entry.renewTimer);
        entry.renewTimer = null;
      }
      if (!entry.released) {
        try {
          await gwState.releaseAssetLease(entry.assetId, { leaseId: entry.leaseId });
          entry.released = true;
        } catch (err) {
          if (err?.code === 'not-found' || err?.code === 'lease-expired') {
            entry.released = true;
          } else {
            reportError(err, { op: 'workspaces.releaseAssetLease', workspaceId: entry.workspaceId, assetId: entry.assetId });
            // Clear releasePromise so the caller can retry workspaces.release cleanly!
            entry.releasePromise = null;
            if (swallowGatewayError) {
              return { workspaceId: entry.workspaceId, assetId: entry.assetId, released: false, reason, error: err?.message || String(err) };
            }
            throw new ChamberError(
              err?.code || 'release-failed',
              `Failed to release Gateway asset lease for workspace "${entry.workspaceId}": ${err?.message || String(err)}`,
            );
          }
        }
      }
      if (releasingWorkspaces.get(entry.workspaceId) === entry) {
        releasingWorkspaces.delete(entry.workspaceId);
      }
      if (activeAssetIds.get(entry.assetId) === entry) {
        activeAssetIds.delete(entry.assetId);
      }
      const res = { workspaceId: entry.workspaceId, assetId: entry.assetId, released: true, reason };
      completedReleases.set(entry.workspaceId, {
        holder: entry.holder,
        callerPrincipal: entry.callerPrincipal,
        result: res,
      });
      if (completedReleases.size > 64) {
        completedReleases.delete(completedReleases.keys().next().value);
      }
      return res;
    })());
    return entry.releasePromise;
  }

  async function dispatchChamberRpc(req, actor) {
    try {
      if (!isPlainObject(req) || typeof req.op !== 'string') {
        throw new ChamberError('invalid-input', 'Chamber RPC request must be a JSON object with string "op"');
      }
      const params = req.params === undefined ? {} : req.params;
      if (!isPlainObject(params)) {
        throw new ChamberError('invalid-input', 'Chamber RPC params must be a JSON object');
      }

      const { admin } = authorizeCaller(actor);
      let result;

      switch (req.op) {
        case 'health':
        case 'status':
          result = {
            ok: true,
            service: CHAMBER_SERVICE,
            protocol: CHAMBER_PROTOCOL,
            machineId,
            generation,
            containerId,
            stateless: true,
            draining,
            roots: normalizedRoots.map(r => ({ id: r.id, hostPath: r.hostPath, kind: r.kind, readOnly: r.readOnly })),
            activeWorkspaceCount: activeWorkspaces.size,
            activeExecCount: activeExecs.size,
            capabilities: satelliteCapabilities,
          };
          break;

        case 'assets.probe':
          result = await probeConfiguredRoots(params, actor, { admin });
          break;

        case 'assets.list': {
          const filter = isPlainObject(params.filter) ? params.filter : {};
          const items = await gwState.listAssets({ ...filter, machineId });
          result = items
            .filter(a => admin || !a.owner || a.owner === actor.principal)
            .map(a => ({
              ...a,
              repoAccount: resolveRepoAccount(a.repo, repoAccounts),
              inAllowedRoot: Boolean(findMatchingRoot(a.path)),
            }));
          break;
        }

        case 'assets.get': {
          const aid = assertValidChamberId(params.assetId, 'assetId');
          const item = await gwState.getAsset(aid);
          if (!item) { result = null; break; }
          if (item.machineId !== machineId) {
            throw new ChamberError('machine-mismatch', `Asset "${aid}" resides on "${item.machineId}", not "${machineId}"`);
          }
          if (!admin && item.owner && item.owner !== actor.principal) {
            throw new ChamberError('forbidden', `Not authorized to inspect asset "${aid}"`);
          }
          result = {
            ...item,
            repoAccount: resolveRepoAccount(item.repo, repoAccounts),
            inAllowedRoot: Boolean(findMatchingRoot(item.path)),
          };
          break;
        }

        case 'workspaces.acquire':
          result = await acquireWorkspace(params, actor, { admin });
          break;

        case 'workspaces.list':
          result = [...activeWorkspaces.values()]
            .filter(w => admin || w.callerPrincipal === actor.principal || w.holder === actor.principal)
            .map(summarizeWorkspace);
          break;

        case 'workspaces.get': {
          const wid = assertValidChamberId(params.workspaceId, 'workspaceId');
          const entry = activeWorkspaces.get(wid);
          if (!entry) { result = null; break; }
          assertWorkspaceAccess(entry, actor, { admin });
          result = summarizeWorkspace(entry);
          break;
        }

        case 'workspaces.exec': {
          const wid = assertValidChamberId(params.workspaceId, 'workspaceId');
          const entry = activeWorkspaces.get(wid);
          if (!entry) throw new ChamberError('workspace-not-found', `Workspace "${wid}" is not active on "${machineId}"`);
          assertWorkspaceAccess(entry, actor, { admin });
          result = await executeInWorkspace(entry, params);
          break;
        }

        case 'workspaces.cancel': {
          const wid = assertValidChamberId(params.workspaceId, 'workspaceId');
          const entry = activeWorkspaces.get(wid);
          if (!entry) throw new ChamberError('workspace-not-found', `Workspace "${wid}" is not active on "${machineId}"`);
          assertWorkspaceAccess(entry, actor, { admin });
          result = await cancelWorkspaceExec(entry);
          break;
        }

        case 'workspaces.prPlan': {
          const wid = assertValidChamberId(params.workspaceId, 'workspaceId');
          const entry = activeWorkspaces.get(wid);
          if (!entry) throw new ChamberError('workspace-not-found', `Workspace "${wid}" is not active on "${machineId}"`);
          assertWorkspaceAccess(entry, actor, { admin });
          result = await buildPrPlan(entry, params);
          break;
        }

        case 'workspaces.prPublish': {
          const wid = assertValidChamberId(params.workspaceId, 'workspaceId');
          const entry = activeWorkspaces.get(wid);
          if (!entry) throw new ChamberError('workspace-not-found', `Workspace "${wid}" is not active on "${machineId}"`);
          assertWorkspaceAccess(entry, actor, { admin });
          result = await publishPrFromWorkspace(entry, params, actor);
          break;
        }

        case 'workspaces.release': {
          const wid = assertValidChamberId(params.workspaceId, 'workspaceId');
          const entry = activeWorkspaces.get(wid) || releasingWorkspaces.get(wid);
          if (entry) {
            assertWorkspaceAccess(entry, actor, { admin });
            result = await releaseWorkspaceEntry(entry, { reason: params.reason || 'released-by-caller' });
            break;
          }
          const done = completedReleases.get(wid);
          if (done) {
            if (!admin && done.callerPrincipal !== actor.principal && done.holder !== actor.principal) {
              throw new ChamberError('forbidden', `Principal "${actor.principal}" is not authorized for workspace "${wid}"`);
            }
            result = { ...done.result, alreadyReleased: true };
            break;
          }
          throw new ChamberError('workspace-not-found', `Workspace "${wid}" is not active on "${machineId}"`);
        }

        default:
          throw new ChamberError('unknown-op', `Unknown Chamber RPC operation: ${req.op}`);
      }

      return { ok: true, result };
    } catch (err) {
      return {
        ok: false,
        code: err?.code || 'chamber-error',
        message: err?.message || String(err),
        ...(err?.detail !== undefined ? { detail: err.detail } : {}),
      };
    }
  }

  function handleInboundStream(gwStream, ctx) {
    const actor = {
      principal: extractPrincipalName(ctx.consumerPrincipal),
      roles: Array.isArray(ctx.consumerPrincipal?.roles)
        ? ctx.consumerPrincipal.roles
        : (Array.isArray(ctx.consumerRoles) ? ctx.consumerRoles : []),
      machineId: ctx.consumerMachineId || null,
    };
    try {
      authorizeCaller(actor);
    } catch (err) {
      return { ok: false, code: err.code || 'forbidden', message: err.message };
    }

    openRpcStreams.add(gwStream);
    let streamClosed = false;

    const sendLine = obj => {
      if (streamClosed) return;
      const encoded = Buffer.from(`${JSON.stringify(obj)}\n`, 'utf8');
      if (encoded.length > MAX_CHAMBER_REPLY_BYTES) {
        const tooLarge = { id: obj.id ?? null, ok: false, code: 'reply-too-large', message: `Chamber reply exceeds ${MAX_CHAMBER_REPLY_BYTES} bytes` };
        try { gwStream.write(Buffer.from(`${JSON.stringify(tooLarge)}\n`, 'utf8')); } catch {}
        return;
      }
      try { gwStream.write(encoded); } catch {}
    };

    const parser = createNdjsonLineParser({
      maxLineBytes: MAX_CHAMBER_MESSAGE_BYTES,
      onOversized() {
        if (streamClosed) return;
        sendLine({ id: null, ok: false, code: 'message-too-large', message: `Chamber message exceeds ${MAX_CHAMBER_MESSAGE_BYTES} bytes` });
        streamClosed = true;
        openRpcStreams.delete(gwStream);
        gwStream.end(1009, 'message-too-large');
      },
      onLine(lineBuf) {
        if (streamClosed) return;
        const line = lineBuf.toString('utf8').trim();
        if (!line) return;
        let req;
        try { req = JSON.parse(line); }
        catch (err) {
          sendLine({ id: null, ok: false, code: 'bad-json', message: err.message });
          return;
        }
        const id = req?.id ?? null;
        dispatchChamberRpc(req, actor).then(reply => sendLine({ id, ...reply }));
      },
    });

    gwStream.onData(chunk => { if (!streamClosed) parser.push(chunk); });
    gwStream.onClose(() => {
      streamClosed = true;
      parser.halt();
      openRpcStreams.delete(gwStream);
    });

    return { ok: true };
  }

  return {
    get machineId() { return machineId; },
    get generation() { return generation; },
    get registered() { return Boolean(connector.connected && registration?.registrationId); },
    get registrationId() { return registration?.registrationId || null; },
    get draining() { return draining; },
    get closed() { return closed; },
    get activeWorkspaceCount() { return activeWorkspaces.size; },
    get activeExecCount() { return activeExecs.size; },
    get registrationId() { return registration?.registrationId ?? null; },
    dispatchRpc: dispatchChamberRpc,

    async start() {
      if (started) return;
      started = true;
      registration = await connector.registerProvider({
        service: CHAMBER_SERVICE,
        role: 'provider',
        generation,
        capabilities: satelliteCapabilities,
        metadata: {
          protocol: CHAMBER_PROTOCOL,
          stateless: true,
          ...(containerId ? { containerId } : {}),
          rootIds: normalizedRoots.map(r => r.id),
        },
        onStream: handleInboundStream,
      });
    },

    async drain({ graceMs = drainGraceMs } = {}) {
      if (closed) return { drained: true, remainingWorkspaces: 0 };
      draining = true;

      // Immediately deregister from Gateway so new streams route to Gen N+1.
      if (registration) {
        const reg = registration;
        registration = null;
        try { await reg.deregister(); } catch (err) { reportError(err, { op: 'drain.deregister' }); }
      }

      // Wait up to graceMs for running workspace execs & in-flight acquire/probe ops to finish cleanly.
      const pending = [...activeExecs, ...inflightOps];
      if (pending.length > 0 && graceMs > 0) {
        let graceTimer = null;
        try {
          await Promise.race([
            Promise.allSettled(pending),
            new Promise(r => { graceTimer = setTimeout(r, graceMs); graceTimer.unref(); }),
          ]);
        } finally {
          if (graceTimer) clearTimeout(graceTimer);
        }
      }

      // Release every active or pending-release workspace (stop/kill any running exec FIRST, THEN release Gateway lease!).
      for (const entry of [...activeWorkspaces.values(), ...releasingWorkspaces.values()]) {
        await releaseWorkspaceEntry(entry, { reason: 'satellite-drained', swallowGatewayError: true });
      }

      // Final settle for any unwinding acquire/probe op, then clean up any straggler workspace.
      if (inflightOps.size > 0) {
        let settleTimer = null;
        try {
          await Promise.race([
            Promise.allSettled([...inflightOps]),
            new Promise(r => { settleTimer = setTimeout(r, 200); settleTimer.unref(); }),
          ]);
        } finally {
          if (settleTimer) clearTimeout(settleTimer);
        }
      }
      for (const entry of [...activeWorkspaces.values(), ...releasingWorkspaces.values()]) {
        await releaseWorkspaceEntry(entry, { reason: 'satellite-drained', swallowGatewayError: true });
      }

      for (const st of [...openRpcStreams]) {
        try { st.end(0, 'satellite-drained'); } catch {}
      }
      openRpcStreams.clear();

      if (ownsStateClient) gwState.close();
      closed = true;
      return { drained: true, remainingWorkspaces: activeWorkspaces.size };
    },

    async close() {
      return this.drain({ graceMs: 0 });
    },
  };
}
