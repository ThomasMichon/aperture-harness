import { createHash } from 'node:crypto';
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, realpathSync, rmdirSync, statSync } from 'node:fs';
import { hostname, homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openStdioCommandCarrier } from '../gateway/carriers.mjs';
import { attestCustodyReleases, readCustodyKeyFile } from '../gateway/custody-attestation.mjs';
import { normalizeResourceKey, openResourceFence } from '../gateway/resource-fence.mjs';
import { resolveConnectorAuthOnDemand } from '../gateway/cli.mjs';
import { createGatewayConnector } from '../gateway/connector.mjs';
import { createGatewayControlClient } from '../gateway/control-api.mjs';
import { isHomeWorkspace } from '../gateway/projection-policy.mjs';
import { startProductionAhpHost } from './host-runtime.mjs';
import { startVenueRuntime } from './venue-runtime.mjs';
import { createLinuxVenueProcessBoundary, linuxVenueContainmentOptions } from './process-boundary.mjs';
import {
  createHostWorkspaceLockManager, createWorktreeAllocator, defaultVenueCustodyPath,
  isRunningInOciContainer, registerWorktreeAllocatorOnGateway, resolveHostFenceDir, resolveWorkspaceLocation,
} from './worktree-allocator.mjs';

export function reserveStandaloneWorkspace({
  workspace, machineId, hostLockManager, venueId, boundaryId, workerIdentity,
  setOwner = chownSync, setMode = chmodSync,
}) {
  const location = resolveWorkspaceLocation(workspace);
  if (location.path !== workspace) throw new Error('Standalone workspace path changed during provisioning');
  if (location.existing) return null;
  const resourceKey = normalizeResourceKey({ kind: 'worktree', machineId, resolvedPath: workspace });
  const reservation = hostLockManager.reserve(resourceKey, venueId, boundaryId);
  const created = [];
  try {
    const missing = [];
    for (let path = workspace; !resolveWorkspaceLocation(path).existing; path = dirname(path)) missing.push(path);
    for (const path of missing.reverse()) {
      // A racing creator must not cause us to change the ownership of its directory.
      mkdirSync(path, { mode: 0o700 });
      created.push(path);
    }
    if (workerIdentity) {
      for (const path of [...created].reverse()) {
        setMode(path, 0o700);
        setOwner(path, workerIdentity.uid, workerIdentity.gid);
      }
    }
    return { reservation, created };
  } catch (err) {
    removeEmptyStandaloneDirectories(created);
    hostLockManager.releaseReservation(reservation);
    throw err;
  }
}

function removeEmptyStandaloneDirectories(created) {
  for (const path of [...created].reverse()) {
    try {
      if (realpathSync(path) !== path) break;
      rmdirSync(path);
    } catch { break; }
  }
}

export async function startAllocatorAuthority({ allocator, controlClient, connector, initialize }) {
  try { return await initialize(); }
  catch (err) {
    try { await allocator.disposeAll(); } catch {}
    try { controlClient.close(); } catch {}
    try { await connector.close(); } catch {}
    throw err;
  }
}

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      if (eq !== -1) flags[body.slice(0, eq)] = body.slice(eq + 1);
      else {
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) flags[body] = true;
        else { flags[body] = next; i++; }
      }
    } else {
      positional.push(t);
    }
  }
  return { positional, flags };
}

function defaultConnectorConfigPath() {
  return process.platform === 'win32'
    ? join(process.env.LOCALAPPDATA || homedir(), 'aperture-harness', 'state', 'gateway-connector', 'gateway-connector.json')
    : join(homedir(), '.local', 'share', 'aperture-harness', 'state', 'gateway-connector', 'gateway-connector.json');
}

function resolveConnectorOptions(flags, fallbackMachineId) {
  const machineId = typeof flags.machine === 'string' && flags.machine.trim() ? flags.machine.trim() : fallbackMachineId;
  if (typeof flags['gateway-ws'] === 'string' && flags['gateway-ws'].trim()) {
    const tokFile = typeof flags['gateway-token-file'] === 'string' ? resolve(flags['gateway-token-file']) : null;
    const tokEnv = typeof flags['gateway-token-env'] === 'string' ? flags['gateway-token-env'].trim() : null;
    if (!tokFile && !tokEnv) {
      throw new Error('Direct --gateway-ws mode requires --gateway-token-file or --gateway-token-env');
    }
    const getAuth = () => {
      const token = tokFile
        ? readFileSync(tokFile, 'utf8').trim()
        : String(process.env[tokEnv] || '').trim();
      if (!token) throw new Error('Direct Gateway auth token source is empty');
      return { scheme: 'bearer', token };
    };
    getAuth(); // Fail fast on missing startup token while re-reading fresh on every reconnect.
    return {
      machineId,
      endpoints: [flags['gateway-ws'].trim()],
      getAuth,
    };
  }
  const cfgPath = typeof flags['connector-config'] === 'string' ? resolve(flags['connector-config']) : defaultConnectorConfigPath();
  if (!existsSync(cfgPath)) {
    throw new Error(`No --gateway-ws specified and connector config not found: ${cfgPath}`);
  }
  const raw = JSON.parse(readFileSync(cfgPath, 'utf8'));
  const getAuth = () => resolveConnectorAuthOnDemand(cfgPath, raw.auth || null);
  let openCarrier = null;
  if (raw.carrier && typeof raw.carrier === 'object') {
    if (raw.carrier.type === 'stdio-cmd' && typeof raw.carrier.command === 'string') {
      const cmd = raw.carrier.command;
      const cmdArgs = Array.isArray(raw.carrier.args) ? raw.carrier.args.map(String) : [];
      openCarrier = async () => {
        const c = openStdioCommandCarrier(cmd, cmdArgs);
        await c.ready;
        return c;
      };
    } else {
      throw new Error(`Unsupported connector carrier type in ${cfgPath}: ${String(raw.carrier.type)}`);
    }
  }
  return {
    machineId,
    authorityId: raw.authorityId,
    ...(raw.endpoints ? { endpoints: raw.endpoints } : {}),
    ...(openCarrier ? { openCarrier } : {}),
    getAuth,
  };
}

function resolveVenueCustodyOptions(flags, connOpts, container) {
  const hostFenceDir = resolveHostFenceDir({
    configured: flags['host-fence-dir'] || process.env.APERTURE_HOST_FENCE_DIR,
    container,
  });
  const authorityId = flags['authority-id'] || connOpts.authorityId
    || (connOpts.endpoints?.length && [...connOpts.endpoints].sort().join('\n'));
  const defaultDb = defaultVenueCustodyPath(hostFenceDir, authorityId);
  const fencePath = flags['resource-fence-db'] ? resolve(flags['resource-fence-db']) : defaultDb;
  if (container && fencePath !== defaultDb) {
    throw new Error('OCI Venue custody database must use the shared host mount and Gateway authority identity');
  }
  const custodyScope = JSON.stringify(fencePath === defaultDb ? ['gateway', authorityId] : ['database', fencePath]);
  const keyFile = flags['custody-attestation-key-file'] || process.env.APERTURE_CUSTODY_ATTESTATION_KEY_FILE;
  if (!keyFile) throw new Error('Venue requires a private --custody-attestation-key-file');
  const containment = linuxVenueContainmentOptions();
  const attestationKey = readCustodyKeyFile(keyFile, { excludedUid: containment.uid });
  mkdirSync(hostFenceDir, { recursive: true, mode: 0o700 });
  const lockRoot = statSync(hostFenceDir);
  if (!lockRoot.isDirectory() || lockRoot.uid === containment.uid || (lockRoot.mode & 0o077) !== 0) {
    throw new Error('Venue host custody mount must be private and inaccessible to the worker UID');
  }
  const runtimeExecutable = flags['runtime-executable'] || process.env.COPILOT_CLI_PATH;
  if (!runtimeExecutable || !existsSync(runtimeExecutable)) throw new Error('Venue requires --runtime-executable or COPILOT_CLI_PATH');
  return { hostFenceDir, custodyScope, fencePath, attestationKey, containment, runtimeExecutable: resolve(runtimeExecutable) };
}

export function waitForShutdown(onShutdown, signalTarget = process) {
  const keepAlive = setInterval(() => {}, 60_000);
  let pendingShutdown;
  const run = () => pendingShutdown ??= Promise.resolve().then(async () => {
    clearInterval(keepAlive);
    try { await onShutdown(); } catch {}
    signalTarget.removeListener('SIGINT', run);
    signalTarget.removeListener('SIGTERM', run);
    signalTarget.exit(0);
  });
  signalTarget.on('SIGINT', run);
  signalTarget.on('SIGTERM', run);
  return run;
}

export function createStandaloneShutdown(settle, controlClient, connector) {
  let cleanup;
  return options => cleanup ??= Promise.resolve().then(() => settle(options)).finally(async () => {
    try { controlClient.close(); } finally { await connector.close(); }
  });
}

export async function dispatchStandaloneCustody(allocator, resourceKey, request) {
  if (!['custody.takeover', 'custody.release'].includes(request.op) || request.resource !== resourceKey) {
    return { ok: false, code: 'forbidden', message: 'Standalone Venue cannot manage custody for another workspace' };
  }
  return allocator.handleAllocatorRpc(request);
}

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;

  if (!command || command === 'help' || flags.help) {
    console.log('Usage: aperture ahp <host|allocator|venue> [options]');
    console.log('  host       --host-id <id> --workspace <dir> --base-dir <dir> [--gateway-ws <url> --gateway-token-file <f> | --connector-config <f>] [--model <m>] [--sdk-dir <d>]');
    console.log('  allocator  --sources-file <json> --worktrees-root <dir> [--machine <id>] [--gateway-ws <url> --gateway-token-file <f> | --connector-config <f>] [--sdk-dir <d>]');
    console.log('  venue      --venue-id <id> --prefix <p> --workspace <dir> [--gateway-ws <url> --gateway-token-file <f> | --connector-config <f>] [--sdk-dir <d>]');
    console.log('  For allocator and venue: --host-fence-dir <shared-mount> --custody-attestation-key-file <key-file> --runtime-executable <file> [--authority-id <id>]. See docs/self-hosting.md for Linux cgroup setup.');
    return;
  }

  const sdkDir = typeof flags['sdk-dir'] === 'string' ? resolve(flags['sdk-dir']) : null;
  const log = ev => console.log(JSON.stringify(ev));

  if (command === 'host') {
    const inContainer = isRunningInOciContainer();
    if (!inContainer && !flags['allow-native-host']) {
      throw new Error('AHP Host runs inside an OCI container by default (visions/ahp-hosts-and-venues.md). Launch inside rootless Podman or pass --allow-native-host explicitly for local debugging.');
    }
    const machineId = typeof flags.machine === 'string' ? flags.machine : `${hostname().toLowerCase()}-ahp-host`;
    const hostId = typeof flags['host-id'] === 'string' ? flags['host-id'] : machineId;
    const workspace = typeof flags.workspace === 'string' ? flags.workspace : resolve(join(homedir(), '.aperture', 'ahp-host', 'workspace'));
    const baseDir = typeof flags['base-dir'] === 'string' ? flags['base-dir'] : resolve(join(homedir(), '.aperture', 'ahp-host', 'state'));
    const connOpts = resolveConnectorOptions(flags, machineId);
    const connector = createGatewayConnector(connOpts);
    await connector.start();

    const host = await startProductionAhpHost({
      connector,
      hostId,
      machineId: connOpts.machineId,
      computeId: typeof flags['compute-id'] === 'string' ? flags['compute-id'] : hostId,
      service: typeof flags.service === 'string' ? flags.service : 'ahp-host',
      controlService: typeof flags['control-service'] === 'string' ? flags['control-service'] : 'ahp-host-control',
      role: typeof flags.role === 'string' ? flags.role : 'provider',
      generation: flags.generation ? Number(flags.generation) : Math.floor(Date.now() / 1000),
      workspace,
      baseDir,
      sessionLogging: {
        sessionStateDir: typeof flags['session-state-dir'] === 'string' ? resolve(flags['session-state-dir']) : undefined,
        spoolDir: typeof flags['session-log-spool-dir'] === 'string' ? resolve(flags['session-log-spool-dir']) : undefined,
        scopeKey: typeof flags['session-log-scope'] === 'string' ? flags['session-log-scope'] : undefined,
      },
      pluginDir: typeof flags['plugin-dir'] === 'string' ? flags['plugin-dir'] : null,
      harnessMode: typeof flags['harness-mode'] === 'string' ? flags['harness-mode'] : null,
      stateVolume: typeof flags['state-volume'] === 'string' ? flags['state-volume'] : null,
      runtime: typeof flags.runtime === 'string' ? flags.runtime : (inContainer ? 'podman' : 'native'),
      model: typeof flags.model === 'string' ? flags.model : 'claude-haiku-5.5',
      githubTokenEnv: typeof flags['github-token-env'] === 'string' ? flags['github-token-env'] : null,
      sdkDir,
      onLog: log,
    });

    waitForShutdown(async () => {
      await host.dispose();
      await connector.close();
    });
    return;
  }

  if (command === 'allocator') {
    const container = isRunningInOciContainer();
    if (!container && !flags['allow-native-venue']) {
      throw new Error('Worktree Venue Allocator defaults to OCI container execution (visions/ahp-hosts-and-venues.md). Run inside a container with mounted repositories or pass --allow-native-venue for an explicit workstation-resident Venue.');
    }
    if (typeof flags['sources-file'] !== 'string' || typeof flags['worktrees-root'] !== 'string') {
      throw new Error('aperture ahp allocator requires --sources-file <json> and --worktrees-root <dir>');
    }
    const sourcesDoc = JSON.parse(readFileSync(resolve(flags['sources-file']), 'utf8'));
    const sources = Array.isArray(sourcesDoc) ? sourcesDoc : (Array.isArray(sourcesDoc.sources) ? sourcesDoc.sources : []);
    const machineId = typeof flags.machine === 'string' ? flags.machine : `${hostname().toLowerCase()}-allocator`;
    const connOpts = resolveConnectorOptions(flags, machineId);
    const custodyOptions = resolveVenueCustodyOptions(flags, connOpts, container);
    const connector = createGatewayConnector(connOpts);
    await connector.start();
    const controlClient = createGatewayControlClient({ connector });

    const allocator = createWorktreeAllocator({
      machineId: connOpts.machineId,
      worktreesRoot: resolve(flags['worktrees-root']),
      resourceFencePath: custodyOptions.fencePath,
      hostFenceDir: custodyOptions.hostFenceDir,
      custodyScope: custodyOptions.custodyScope,
      workerIdentity: { uid: custodyOptions.containment.uid, gid: custodyOptions.containment.gid },
      createProcessBoundary: () => createLinuxVenueProcessBoundary(custodyOptions.containment),
      createProvisioningBoundary: () => createLinuxVenueProcessBoundary(custodyOptions.containment),
      recoverProcessBoundary: boundaryId => createLinuxVenueProcessBoundary({ ...custodyOptions.containment, boundaryId }),
      syncOperatorCustody: () => performCustodySync(),
      sources,
      async launchVenue({ venueId, prefix, workspace, repo, branch, processBoundary, isCustodyValid, custody }) {
        const reply = await performCustodySync();
        if (!reply.acceptedKeys.includes(custody.resourceKey) || !isCustodyValid()) {
          throw new Error('Gateway did not admit the Venue custody grant');
        }
        return startVenueRuntime({
          venueId, prefix, workspace, repo, branch, processBoundary, isCustodyValid, sdkDir,
          runtimeExecutable: custodyOptions.runtimeExecutable, connector, controlClient, onLog: log,
        });
      },
    });

    let lastCustodySync = Promise.resolve();
    let backgroundSyncEnabled = true;
    const performCustodySync = () => {
      lastCustodySync = lastCustodySync.catch(() => {}).then(() => allocator.syncWithHubAuthority({
        syncFn: payload => controlClient.call('fence.sync', {
          ...payload,
          releasedKeys: attestCustodyReleases(payload.releasedKeys, custodyOptions.attestationKey),
        }),
      }));
      return lastCustodySync;
    };
    const runCustodySync = () => performCustodySync().catch(err => {
      log({ event: 'venue-allocator-fence-sync-error', machineId: connOpts.machineId, error: err?.message || String(err) });
    });
    let backgroundCycle = null;
    const syncInBackground = () => {
      if (!backgroundSyncEnabled || backgroundCycle) return;
      // Rehydration calls performCustodySync itself to admit the new grant.
      // Keep it outside the serialized sync so it cannot wait on itself.
      backgroundCycle = runCustodySync().then(reply => {
        if (reply && backgroundSyncEnabled) {
          return allocator.reconcileActiveAttachments({ controlClient, onLog: log, recoveredOnly: true });
        }
      }).catch(err => {
        log({ event: 'venue-allocator-reconcile-error', machineId: connOpts.machineId, error: err?.message || String(err) });
      }).finally(() => { backgroundCycle = null; });
    };

    // Establish initial authority fence with Gateway Hub BEFORE registering or rehydrating Venues:
    // fail closed if initial fence.sync is rejected or Hub is unreachable!
    const reg = await startAllocatorAuthority({
      allocator, controlClient, connector,
      async initialize() {
        await performCustodySync();
        return registerWorktreeAllocatorOnGateway({
          connector,
          allocator,
          controlClient,
          registerSources: flags['no-register-sources'] ? false : true,
          generation: flags.generation ? Number(flags.generation) : Math.floor(Date.now() / 1000),
        });
      },
    });
    log({
      event: 'venue-allocator-ready',
      machineId: connOpts.machineId,
      worktreesRoot: allocator.worktreesRoot,
      registeredSources: reg.registeredSources.map(s => ({ sourceId: s.sourceId, repo: s.repo, defaultPrefix: s.defaultPrefix })),
    });

    // Reconcile existing active worktree Venues from Gateway state across Switchframe version updates / restarts,
    // then publish newly acquired custody entries to the Gateway Hub.
    allocator.reconcileActiveAttachments({ controlClient, onLog: log })
      .then(syncInBackground)
      .catch(err => {
        log({ event: 'venue-allocator-reconcile-error', machineId: connOpts.machineId, error: err?.message || String(err) });
      });

    const fenceSyncTimer = setInterval(syncInBackground, 15_000);
    fenceSyncTimer.unref();

    waitForShutdown(async () => {
      allocator.stopAdmissions();
      backgroundSyncEnabled = false;
      clearInterval(fenceSyncTimer);
      try {
        await backgroundCycle;
        await lastCustodySync.catch(() => {});
        await allocator.disposeAll({ beforeClose: runCustodySync });
      } finally {
        controlClient.close();
        await connector.close();
      }
    });
    return;
  }

  if (command === 'venue') {
    const container = isRunningInOciContainer();
    if (!container && !flags['allow-native-venue']) {
      throw new Error('Standalone Venue runtime defaults to OCI container execution (visions/ahp-hosts-and-venues.md). Run inside a container or pass --allow-native-venue for an explicit workstation-resident Venue.');
    }
    if (typeof flags.prefix !== 'string' || typeof flags.workspace !== 'string') {
      throw new Error('aperture ahp venue requires --prefix <p> and --workspace <dir>');
    }
    const fallbackMachineId = typeof flags.machine === 'string' ? flags.machine : `${hostname().toLowerCase()}-venue`;
    const connOpts = resolveConnectorOptions(flags, fallbackMachineId);
    const custodyOptions = resolveVenueCustodyOptions(flags, connOpts, container);
    const effectiveMachineId = connOpts.machineId;

    // Resolve the realpath of the workspace on the host FIRST so symlinks/junctions always collapse
    // to the exact same canonical custody key, then acquire BOTH local DB custody AND the shared
    // host-wide workspace lock used by createWorktreeAllocator().
    const venueWorkspace = resolveWorkspaceLocation(resolve(flags.workspace)).path;
    const home = resolveWorkspaceLocation(homedir()).path;
    const homeVenue = isHomeWorkspace(venueWorkspace, { platform: { os: process.platform, homeDir: home } });
    if (homeVenue && flags['operator-approved'] !== true) {
      throw new Error('A home workspace requires explicit admin operator approval (--operator-approved) and enabled machine policy');
    }
    const connector = createGatewayConnector(connOpts);
    await connector.start();
    const controlClient = createGatewayControlClient({ connector });
    const venueId = typeof flags['venue-id'] === 'string' ? flags['venue-id']
      : `venue-${flags.prefix}-${createHash('sha256').update(venueWorkspace).digest('hex').slice(0, 12)}`;
    const standaloneFence = openResourceFence(custodyOptions.fencePath, { localMachineId: effectiveMachineId });
    const hostLockManager = createHostWorkspaceLockManager({ hostFenceDir: custodyOptions.hostFenceDir, machineId: effectiveMachineId });
    const processBoundary = createLinuxVenueProcessBoundary(custodyOptions.containment);
    const resource = { kind: 'worktree', machineId: effectiveMachineId, path: venueWorkspace, resolvedPath: venueWorkspace };

    let standaloneCustody = null;
    let workspaceSetup = null;
    let runtime = null;
    let fenceSyncTimer = null;
    let retireStandalone = null;
    let cleanupStarted = false;
    let retirementRequested = false;
    let custodyOperations = Promise.resolve();
    const resourceKey = normalizeResourceKey(resource);
    const custodyAllocator = createWorktreeAllocator({
      machineId: effectiveMachineId, worktreesRoot: dirname(venueWorkspace),
      resourceFence: standaloneFence, workspaceLocks: hostLockManager, custodyScope: custodyOptions.custodyScope,
      createProcessBoundary: () => createLinuxVenueProcessBoundary(custodyOptions.containment),
      recoverProcessBoundary: boundaryId => createLinuxVenueProcessBoundary({ ...custodyOptions.containment, boundaryId }),
      syncOperatorCustody: () => syncStandaloneWithHub({ custodyOnly: true }),
      async launchVenue() { throw new Error('Standalone custody provider cannot launch Venues'); },
    });

    const isCustodyValid = () => {
      if (!standaloneCustody) return false;
      try {
        const cur = standaloneFence.getCustody(standaloneCustody.resourceKey);
        if (
          !cur
          || cur.state !== 'active'
          || cur.ownerId !== standaloneCustody.ownerId
          || cur.containmentToken !== standaloneCustody.containmentToken
          || cur.authorityIncarnation !== standaloneFence.authorityIncarnation
        ) return false;
        const expMs = Date.parse(cur.leaseExpiresAt);
        return Number.isFinite(expMs) && Date.now() < expMs;
      } catch {
        return false;
      }
    };

    const publishStandaloneRelease = async (resourceKey, proofOfStop) => {
      try {
        await controlClient.call('fence.sync', {
          machineId: effectiveMachineId,
          custodyEntries: [],
          releasedKeys: attestCustodyReleases([{ resourceKey, proofOfStop }], custodyOptions.attestationKey),
        });
        standaloneFence.clearPendingHubReleases([{ resourceKey, containmentToken: proofOfStop.containmentToken }]);
      } catch (err) {
        log({ event: 'standalone-venue-fence-release-sync-error', venueId, machineId: effectiveMachineId, error: err?.message || String(err) });
      }
    };

    const releaseAndCloseStandalone = createStandaloneShutdown(async ({ startupFailed = false } = {}) => {
      retirementRequested = true;
      await custodyOperations;
      cleanupStarted = true;
      if (fenceSyncTimer) {
        clearInterval(fenceSyncTimer);
        fenceSyncTimer = null;
      }
      let verifiedStopped = !runtime;
      let proofOfStop = null;
      if (runtime && typeof runtime.dispose === 'function') {
        try { await runtime.dispose(); verifiedStopped = true; } catch { verifiedStopped = false; }
      }
      try {
        await processBoundary.terminateAll();
        if (verifiedStopped) {
          proofOfStop = processBoundary.verifyStopped({
            containmentToken: standaloneCustody?.containmentToken,
            authorityIncarnation: standaloneCustody?.authorityIncarnation,
            processGroupId: standaloneCustody?.processGroupId,
          });
          verifiedStopped = proofOfStop.stopped === true;
        }
      } catch {
        verifiedStopped = false;
      }
      if (startupFailed && verifiedStopped && workspaceSetup) removeEmptyStandaloneDirectories(workspaceSetup.created);
      if (standaloneCustody?.ownerKind === 'worker' && verifiedStopped) {
        try {
          // Persist verified stop-proof outbox BEFORE committing local release so a crash or outbox
          // write failure never leaves the Hub holding an unreleasable custody token!
          standaloneFence.recordPendingHubRelease(standaloneCustody.resourceKey, proofOfStop);
          standaloneFence.releaseCustody({
            resource: standaloneCustody.resourceKey,
            ownerId: standaloneCustody.ownerId,
            proofOfStop,
          });
          hostLockManager.release(standaloneCustody.resourceKey, standaloneCustody.containmentToken);
          await publishStandaloneRelease(standaloneCustody.resourceKey, proofOfStop);
          standaloneCustody = null;
        } catch (err) {
          log({ event: 'standalone-venue-custody-release-error', venueId, error: err?.message || String(err) });
        }
      }
      if (workspaceSetup) {
        hostLockManager.releaseReservation(workspaceSetup.reservation, { settled: verifiedStopped });
        workspaceSetup = null;
      }
      hostLockManager.close();
      try { standaloneFence.close(); } catch {}
    }, controlClient, connector);

    const syncStandaloneWithHub = async ({ custodyOnly = false } = {}) => {
      if (cleanupStarted) return;
      const canonicalMach = String(effectiveMachineId || '').trim().toLowerCase();
      const current = standaloneFence.getCustody(resource);
      const activeEntries = current?.state === 'active'
        && (current.ownerKind === 'operator' || current.containmentToken === standaloneCustody?.containmentToken) ? [current] : [];
      const sentTokens = new Map(activeEntries.map(e => [e.resourceKey, e.containmentToken]));
      // Filter shared-DB pending releases strictly to this machine's canonical ID so other machines' proofs are never lost!
      const queuedReleases = standaloneFence.listPendingHubReleases()
        .filter(r => String(r.resourceKey || '').split(':')[1]?.toLowerCase() === canonicalMach);
      const reply = await controlClient.call('fence.sync', {
        machineId: effectiveMachineId,
        custodyEntries: activeEntries,
        releasedKeys: attestCustodyReleases(queuedReleases, custodyOptions.attestationKey),
      });
      if (cleanupStarted) return;
      const authInc = Number(reply?.authorityIncarnation);
      if (Number.isInteger(authInc) && authInc >= 1) {
        standaloneFence.syncFromAuthority({
          authorityIncarnation: authInc,
          fencedResourceKeys: Array.isArray(reply?.fencedResourceKeys) ? reply.fencedResourceKeys : [],
          fencedTargets: Array.isArray(reply?.fencedTargets) ? reply.fencedTargets : [],
          expectedTokensByResource: sentTokens,
        });
      }
      if (queuedReleases.length > 0) {
        standaloneFence.clearPendingHubReleases(queuedReleases);
      }
      if (!custodyOnly && standaloneCustody?.ownerKind === 'worker'
          && standaloneFence.getCustody(resource)?.ownerKind !== 'operator') {
        if (!isCustodyValid()) {
          // Hub fenced or superseded this standalone Venue: stop boundary and release custody cleanly.
          log({ event: 'standalone-venue-fenced-by-hub', venueId, resourceKey: standaloneCustody.resourceKey });
          if (!retireStandalone) throw new Error('Standalone Venue was fenced during startup');
          await retireStandalone();
          return;
        }
        if (
          Array.isArray(reply?.acceptedKeys)
          && reply.acceptedKeys.includes(standaloneCustody.resourceKey)
          && sentTokens.get(standaloneCustody.resourceKey) === standaloneCustody.containmentToken
        ) {
          try {
            standaloneFence.acquireWriteCustody({
              resource: standaloneCustody.resourceKey,
              ownerId: standaloneCustody.ownerId,
              ownerKind: standaloneCustody.ownerKind,
              processGroupId: standaloneCustody.processGroupId,
            });
          } catch {}
        }
      }
      return reply;
    };

    try {
      // Fail closed if initial Hub authority synchronization fails: never acquire writable custody
      // or start a standalone Venue under a potentially stale local authority incarnation!
      await syncStandaloneWithHub();
      await hostLockManager.recoverReservations(resourceKey, boundaryId =>
        createLinuxVenueProcessBoundary({ ...custodyOptions.containment, boundaryId }));
      standaloneFence.withCustodyWriteLock(() =>
        hostLockManager.settleTransfer(resourceKey, custodyOptions.custodyScope, standaloneFence.getCustody));
      const previous = standaloneFence.getCustody(resourceKey);
      if (previous?.state === 'released') {
        hostLockManager.releaseRecovered(resourceKey, previous.containmentToken);
      } else if (previous?.ownerKind === 'worker' && previous.ownerId === venueId && previous.processGroupId) {
        hostLockManager.assertTransferAllowed(resourceKey, previous.containmentToken);
        const prior = createLinuxVenueProcessBoundary({ ...custodyOptions.containment, boundaryId: previous.processGroupId });
        await prior.terminateAll();
        const proof = prior.verifyStopped(previous);
        standaloneFence.recordPendingHubRelease(resourceKey, proof);
        standaloneFence.releaseCustody({ resource: resourceKey, ownerId: venueId, proofOfStop: proof });
        hostLockManager.releaseRecovered(resourceKey, previous.containmentToken);
      }

      if (previous?.ownerKind === 'operator' && previous.state !== 'released') {
        // Keep serving custody RPCs after restart, but do not start a second writer.
        standaloneCustody = previous;
      } else {
        workspaceSetup = reserveStandaloneWorkspace({
          workspace: venueWorkspace, machineId: effectiveMachineId, hostLockManager, venueId, boundaryId: processBoundary.boundaryId,
          workerIdentity: processBoundary.workerIdentity,
        });
        const custodyRes = standaloneFence.acquireWriteCustody({
          resource,
          ownerId: venueId,
          ownerKind: 'worker',
          processGroupId: processBoundary.boundaryId,
        });
        standaloneCustody = custodyRes.custody;
        try {
          hostLockManager.acquire(standaloneCustody.resourceKey, venueId, standaloneCustody.containmentToken, {
            reservation: workspaceSetup?.reservation,
          });
        } catch (lockErr) {
          // Roll back local DB custody immediately if another supervisor holds the host lock.
          try {
            const rollbackProof = processBoundary.verifyStopped({
              containmentToken: standaloneCustody.containmentToken,
              authorityIncarnation: standaloneCustody.authorityIncarnation,
              processGroupId: standaloneCustody.processGroupId,
              method: 'process-tree-exit',
            });
            standaloneFence.releaseCustody({
              resource: standaloneCustody.resourceKey,
              ownerId: venueId,
              proofOfStop: rollbackProof,
            });
          } catch {}
          standaloneCustody = null;
          throw lockErr;
        }

        const admission = await syncStandaloneWithHub();
        if (!admission?.acceptedKeys?.includes(standaloneCustody?.resourceKey) || !isCustodyValid()) {
          throw new Error('Gateway did not admit the Venue custody grant');
        }
        runtime = await startVenueRuntime({
          venueId,
          prefix: flags.prefix,
          workspace: venueWorkspace,
          repo: typeof flags.repo === 'string' ? flags.repo : null,
          branch: typeof flags.branch === 'string' ? flags.branch : null,
          sdkDir,
          runtimeExecutable: custodyOptions.runtimeExecutable,
          connector,
          controlClient,
          processBoundary,
          isCustodyValid,
          onLog: log,
        });
        custodyAllocator.managedVenues.set(venueId, {
          venueId, workspace: venueWorkspace, custody: standaloneCustody, processBoundary, runtime,
        });
      }

      const venueService = typeof flags.service === 'string' ? flags.service : 'venue';
      const venueRole = typeof flags.role === 'string' ? flags.role : 'provider';
      await connector.registerProvider({
        service: venueService,
        role: venueRole,
        generation: flags.generation ? Number(flags.generation) : Math.floor(Date.now() / 1000),
        capabilities: ['tools-only', 'ahp/1.0', 'zero-inference'],
        metadata: { venueId, prefix: flags.prefix },
        async onStream(gwStream, streamMeta) {
          if (streamMeta?.metadata?.via !== 'hub-control') {
            return { ok: false, code: 'forbidden', message: 'Venue provider requires Hub gateway-control/1 mediation' };
          }
          let buf = '';
          let chain = Promise.resolve();
          gwStream.onData(chunk => {
            buf += (Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)).toString('utf8');
            let nl;
            while ((nl = buf.indexOf('\n')) !== -1) {
              const line = buf.slice(0, nl).trim();
              buf = buf.slice(nl + 1);
              if (!line) continue;
              chain = chain.then(async () => {
                let req;
                try { req = JSON.parse(line); } catch (err) {
                  gwStream.write(Buffer.from(`${JSON.stringify({ ok: false, message: err.message })}\n`, 'utf8'));
                  return;
                }
                let reply;
                try {
                  if (['custody.takeover', 'custody.release'].includes(req.op)) {
                    if (retirementRequested) throw new Error('Standalone Venue is shutting down');
                    const operation = custodyOperations.then(async () => {
                      const result = await dispatchStandaloneCustody(custodyAllocator, resourceKey, req);
                      const current = standaloneFence.getCustody(resourceKey);
                      if (current?.ownerKind === 'operator') {
                        standaloneCustody = current;
                        runtime = null;
                      }
                      if (req.op === 'custody.release' && result.ok) await syncStandaloneWithHub({ custodyOnly: true });
                      return result;
                    });
                    custodyOperations = operation.catch(() => {});
                    reply = await operation;
                  } else if (!runtime || !isCustodyValid()) {
                    reply = { ok: false, code: 'venue-unsettled', message: 'Standalone Venue is not accepting tool calls' };
                  } else if (req.op === 'status') reply = await runtime.status();
                  else if (req.op === 'venue.attach') reply = { ok: true, ...(await runtime.attach(req)) };
                  else if (req.op === 'venue.detach') { await runtime.detach(req); reply = { ok: true, detached: true }; }
                  else reply = { ok: false, message: `Unsupported op: ${req.op}` };
                } catch (err) {
                  reply = { ok: false, message: err.message };
                }
                gwStream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
              }).catch(() => {});
            }
          });
          return { ok: true };
        },
      });

      await controlClient.call('venues.upsert', {
        venueId,
        machineId: effectiveMachineId,
        kind: homeVenue ? 'home-escape-hatch' : 'static',
        ...(homeVenue ? { operatorApproved: true } : {}),
        prefix: flags.prefix,
        platform: process.platform === 'win32' ? 'windows' : (process.platform === 'darwin' ? 'macos' : 'linux'),
        workspace: venueWorkspace,
        tools: runtime?.tools ?? [],
        state: runtime ? 'available' : 'draining',
        venueModelRequests: 0,
        metadata: { service: venueService, role: venueRole },
      });

      // Publish active standalone custody to Hub and periodically renew lease / pull Hub fencing updates.
      await syncStandaloneWithHub().catch(err => {
        if (!isCustodyValid()) throw err;
        log({ event: 'standalone-venue-fence-sync-error', venueId, machineId: effectiveMachineId, error: err?.message || String(err) });
      });
      fenceSyncTimer = setInterval(() => {
        syncStandaloneWithHub().catch(err => {
          log({ event: 'standalone-venue-fence-sync-error', venueId, machineId: effectiveMachineId, error: err?.message || String(err) });
        });
      }, 15_000);
      fenceSyncTimer.unref();
      if (workspaceSetup) {
        hostLockManager.releaseReservation(workspaceSetup.reservation);
        workspaceSetup = null;
      }
    } catch (startupErr) {
      await releaseAndCloseStandalone({ startupFailed: true }).catch(() => {});
      throw startupErr;
    }

    log({ event: 'standalone-venue-ready', venueId, machineId: effectiveMachineId, prefix: flags.prefix, tools: runtime?.tools ?? [] });
    retireStandalone = waitForShutdown(releaseAndCloseStandalone);
    return;
  }

  throw new Error(`Unknown ahp command: ${command}`);
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(process.argv[1]);
    return process.platform === 'win32'
      ? selfPath.toLowerCase() === entryPath.toLowerCase()
      : selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isInvokedDirectly()) {
  main(process.argv.slice(2)).catch(err => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
