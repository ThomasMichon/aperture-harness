import { existsSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import { hostname, homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openStdioCommandCarrier } from '../gateway/carriers.mjs';
import { resolveConnectorAuthOnDemand } from '../gateway/cli.mjs';
import { createGatewayConnector } from '../gateway/connector.mjs';
import { createGatewayControlClient } from '../gateway/control-api.mjs';
import { startProductionAhpHost } from './host-runtime.mjs';
import { startVenueRuntime } from './venue-runtime.mjs';
import {
  createHostWorkspaceLockManager, createWorktreeAllocator, registerWorktreeAllocatorOnGateway,
} from './worktree-allocator.mjs';

function isRunningInOciContainer() {
  return Boolean(
    process.env.container === 'podman'
    || process.env.container === 'oci'
    || existsSync('/run/.containerenv')
    || existsSync('/.dockerenv'),
  );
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
    ...(raw.endpoints ? { endpoints: raw.endpoints } : {}),
    ...(openCarrier ? { openCarrier } : {}),
    getAuth,
  };
}

function waitForShutdown(onShutdown) {
  const keepAlive = setInterval(() => {}, 60_000);
  let shuttingDown = false;
  const run = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(keepAlive);
    try { await onShutdown(); } catch {}
    process.exit(0);
  };
  process.once('SIGINT', run);
  process.once('SIGTERM', run);
}

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;

  if (!command || command === 'help' || flags.help) {
    console.log('Usage: aperture ahp <host|allocator|venue> [options]');
    console.log('  host       --host-id <id> --workspace <dir> --base-dir <dir> [--gateway-ws <url> --gateway-token-file <f> | --connector-config <f>] [--model <m>] [--sdk-dir <d>]');
    console.log('  allocator  --sources-file <json> --worktrees-root <dir> [--machine <id>] [--gateway-ws <url> --gateway-token-file <f> | --connector-config <f>] [--sdk-dir <d>]');
    console.log('  venue      --venue-id <id> --prefix <p> --workspace <dir> [--gateway-ws <url> --gateway-token-file <f> | --connector-config <f>] [--sdk-dir <d>]');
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
    if (!isRunningInOciContainer() && !flags['allow-native-venue']) {
      throw new Error('Worktree Venue Allocator defaults to OCI container execution (visions/ahp-hosts-and-venues.md). Run inside a container with mounted repositories or pass --allow-native-venue for an explicit workstation-resident Venue.');
    }
    if (typeof flags['sources-file'] !== 'string' || typeof flags['worktrees-root'] !== 'string') {
      throw new Error('aperture ahp allocator requires --sources-file <json> and --worktrees-root <dir>');
    }
    const sourcesDoc = JSON.parse(readFileSync(resolve(flags['sources-file']), 'utf8'));
    const sources = Array.isArray(sourcesDoc) ? sourcesDoc : (Array.isArray(sourcesDoc.sources) ? sourcesDoc.sources : []);
    const machineId = typeof flags.machine === 'string' ? flags.machine : `${hostname().toLowerCase()}-allocator`;
    const connOpts = resolveConnectorOptions(flags, machineId);
    const connector = createGatewayConnector(connOpts);
    await connector.start();
    const controlClient = createGatewayControlClient({ connector });

    const allocatorHostFenceDir = typeof flags['host-fence-dir'] === 'string' && flags['host-fence-dir'].trim()
      ? resolve(flags['host-fence-dir'].trim())
      : (process.env.APERTURE_HOST_FENCE_DIR ? resolve(process.env.APERTURE_HOST_FENCE_DIR) : null);
    const allocator = createWorktreeAllocator({
      machineId: connOpts.machineId,
      worktreesRoot: resolve(flags['worktrees-root']),
      resourceFencePath: typeof flags['resource-fence-db'] === 'string'
        ? resolve(flags['resource-fence-db'])
        : join(resolve(flags['worktrees-root']), '.aperture-custody.sqlite'),
      ...(allocatorHostFenceDir ? { hostFenceDir: allocatorHostFenceDir } : {}),
      sources,
      launchVenue: ({ venueId, prefix, workspace, repo, branch, processBoundary, isCustodyValid }) => startVenueRuntime({
        venueId,
        prefix,
        workspace,
        repo,
        branch,
        processBoundary,
        isCustodyValid,
        sdkDir,
        connector,
        controlClient,
        onLog: log,
      }),
    });

    const performCustodySync = () => allocator.syncWithHubAuthority({
      syncFn: payload => controlClient.call('fence.sync', payload),
    });
    const runCustodySync = () => performCustodySync().catch(err => {
      log({ event: 'venue-allocator-fence-sync-error', machineId: connOpts.machineId, error: err?.message || String(err) });
    });

    // Establish initial authority fence with Gateway Hub BEFORE registering or rehydrating Venues:
    // fail closed if initial fence.sync is rejected or Hub is unreachable!
    await performCustodySync();

    const reg = await registerWorktreeAllocatorOnGateway({
      connector,
      allocator,
      controlClient,
      registerSources: flags['no-register-sources'] ? false : true,
      generation: flags.generation ? Number(flags.generation) : Math.floor(Date.now() / 1000),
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
      .then(() => runCustodySync())
      .catch(err => {
        log({ event: 'venue-allocator-reconcile-error', machineId: connOpts.machineId, error: err?.message || String(err) });
      });

    const fenceSyncTimer = setInterval(runCustodySync, 15_000);
    fenceSyncTimer.unref();

    waitForShutdown(async () => {
      clearInterval(fenceSyncTimer);
      // Dispose Venues and deliver verified stop-proof releases BEFORE closing the local fence DB!
      await allocator.disposeVenues();
      await runCustodySync();
      allocator.closeFence();
      controlClient.close();
      await connector.close();
    });
    return;
  }

  if (command === 'venue') {
    if (!isRunningInOciContainer() && !flags['allow-native-venue']) {
      throw new Error('Standalone Venue runtime defaults to OCI container execution (visions/ahp-hosts-and-venues.md). Run inside a container or pass --allow-native-venue for an explicit workstation-resident Venue.');
    }
    if (typeof flags.prefix !== 'string' || typeof flags.workspace !== 'string') {
      throw new Error('aperture ahp venue requires --prefix <p> and --workspace <dir>');
    }
    const venueId = typeof flags['venue-id'] === 'string' ? flags['venue-id'] : `venue-${flags.prefix}-${process.pid}`;
    const fallbackMachineId = typeof flags.machine === 'string' ? flags.machine : `${hostname().toLowerCase()}-venue`;
    const connOpts = resolveConnectorOptions(flags, fallbackMachineId);
    const effectiveMachineId = connOpts.machineId;
    const connector = createGatewayConnector(connOpts);
    await connector.start();
    const controlClient = createGatewayControlClient({ connector });

    // Resolve the realpath of the workspace on the host FIRST so symlinks/junctions always collapse
    // to the exact same canonical custody key, then acquire BOTH local DB custody AND the shared
    // host-wide workspace lock used by createWorktreeAllocator().
    const { openResourceFence } = await import('../gateway/resource-fence.mjs');
    const { createVenueProcessBoundary } = await import('./process-boundary.mjs');
    const rawWorkspace = resolve(flags.workspace);
    if (!existsSync(rawWorkspace)) mkdirSync(rawWorkspace, { recursive: true });
    const venueWorkspace = realpathSync(rawWorkspace);
    const fencePath = typeof flags['resource-fence-db'] === 'string' && flags['resource-fence-db'].trim()
      ? resolve(flags['resource-fence-db'].trim())
      : join(homedir(), '.aperture', 'resource-fence.sqlite');
    const hostFenceDir = typeof flags['host-fence-dir'] === 'string' && flags['host-fence-dir'].trim()
      ? resolve(flags['host-fence-dir'].trim())
      : null;
    const standaloneFence = openResourceFence(fencePath);
    const hostLockManager = createHostWorkspaceLockManager({ hostFenceDir, machineId: effectiveMachineId });
    const processBoundary = createVenueProcessBoundary({ venueId });

    let standaloneCustody = null;
    let runtime = null;
    let fenceSyncTimer = null;
    let cleanedUp = false;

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
          releasedKeys: [{ resourceKey, proofOfStop }],
        });
        standaloneFence.clearPendingHubReleases([{ resourceKey, containmentToken: proofOfStop.containmentToken }]);
      } catch (err) {
        log({ event: 'standalone-venue-fence-release-sync-error', venueId, machineId: effectiveMachineId, error: err?.message || String(err) });
      }
    };

    const releaseAndCloseStandalone = async () => {
      if (cleanedUp) return;
      cleanedUp = true;
      if (fenceSyncTimer) {
        clearInterval(fenceSyncTimer);
        fenceSyncTimer = null;
      }
      let verifiedStopped = !runtime;
      if (runtime && typeof runtime.dispose === 'function') {
        try { await runtime.dispose(); verifiedStopped = true; } catch { verifiedStopped = false; }
      }
      try {
        await processBoundary.terminateAll();
      } catch {
        verifiedStopped = false;
      }
      if (standaloneCustody && verifiedStopped) {
        try {
          const proofOfStop = processBoundary.verifyStopped({
            containmentToken: standaloneCustody.containmentToken,
            authorityIncarnation: standaloneCustody.authorityIncarnation,
            processGroupId: standaloneCustody.processGroupId,
            method: 'process-tree-exit',
          });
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
      try { standaloneFence.close(); } catch {}
    };

    const syncStandaloneWithHub = async () => {
      const canonicalMach = String(effectiveMachineId || '').trim().toLowerCase();
      const activeEntries = standaloneCustody ? standaloneFence.listCustody({ state: 'active', machineId: effectiveMachineId }) : [];
      const sentTokens = new Map(activeEntries.map(e => [e.resourceKey, e.containmentToken]));
      // Filter shared-DB pending releases strictly to this machine's canonical ID so other machines' proofs are never lost!
      const queuedReleases = standaloneFence.listPendingHubReleases()
        .filter(r => String(r.resourceKey || '').split(':')[1]?.toLowerCase() === canonicalMach);
      const reply = await controlClient.call('fence.sync', {
        machineId: effectiveMachineId,
        custodyEntries: activeEntries,
        releasedKeys: queuedReleases.map(r => ({ resourceKey: r.resourceKey, proofOfStop: r.proofOfStop })),
      });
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
      if (standaloneCustody) {
        if (!isCustodyValid()) {
          // Hub fenced or superseded this standalone Venue: stop boundary and release custody cleanly.
          log({ event: 'standalone-venue-fenced-by-hub', venueId, resourceKey: standaloneCustody.resourceKey });
          await releaseAndCloseStandalone();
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
    };

    try {
      // Fail closed if initial Hub authority synchronization fails: never acquire writable custody
      // or start a standalone Venue under a potentially stale local authority incarnation!
      await syncStandaloneWithHub();

      const custodyRes = standaloneFence.acquireWriteCustody({
        resource: { kind: 'worktree', machineId: effectiveMachineId, path: venueWorkspace, resolvedPath: venueWorkspace },
        ownerId: venueId,
        ownerKind: 'worker',
        processGroupId: processBoundary.boundaryId,
      });
      standaloneCustody = custodyRes.custody;
      try {
        hostLockManager.acquire(standaloneCustody.resourceKey, venueId, standaloneCustody.containmentToken);
      } catch (lockErr) {
        // Roll back local DB custody immediately if another allocator or standalone Venue holds the host lock!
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

      runtime = await startVenueRuntime({
        venueId,
        prefix: flags.prefix,
        workspace: venueWorkspace,
        repo: typeof flags.repo === 'string' ? flags.repo : null,
        branch: typeof flags.branch === 'string' ? flags.branch : null,
        sdkDir,
        connector,
        controlClient,
        processBoundary,
        isCustodyValid,
        onLog: log,
      });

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
                  if (req.op === 'status') reply = await runtime.status();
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
        kind: 'static',
        prefix: flags.prefix,
        platform: process.platform === 'win32' ? 'windows' : (process.platform === 'darwin' ? 'macos' : 'linux'),
        workspace: venueWorkspace,
        tools: runtime.tools,
        state: 'available',
        venueModelRequests: 0,
        metadata: { service: venueService, role: venueRole },
      });

      // Publish active standalone custody to Hub and periodically renew lease / pull Hub fencing updates.
      await syncStandaloneWithHub().catch(err => {
        log({ event: 'standalone-venue-fence-sync-error', venueId, machineId: effectiveMachineId, error: err?.message || String(err) });
      });
      fenceSyncTimer = setInterval(() => {
        syncStandaloneWithHub().catch(err => {
          log({ event: 'standalone-venue-fence-sync-error', venueId, machineId: effectiveMachineId, error: err?.message || String(err) });
        });
      }, 15_000);
      fenceSyncTimer.unref();
    } catch (startupErr) {
      await releaseAndCloseStandalone();
      controlClient.close();
      await connector.close().catch(() => {});
      throw startupErr;
    }

    log({ event: 'standalone-venue-ready', venueId, machineId: effectiveMachineId, prefix: flags.prefix, tools: runtime.tools });
    waitForShutdown(async () => {
      await releaseAndCloseStandalone();
      controlClient.close();
      await connector.close();
    });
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
