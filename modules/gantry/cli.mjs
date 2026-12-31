import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildVmResourceId, checkBastionExtension, findAzInvocation,
  runBastionGatewayCarrier, runBastionStdioTcpProxy,
} from './azure-bastion.mjs';
import {
  deriveBootstrapSpecFromHost, emitBootstrapScripts, readBootstrapReceipts,
  readBootstrapScriptsStatus,
} from './bootstrap.mjs';
import { reconcileManagedContainers } from './container-rollout.mjs';
import { main as runSetupCli } from './setup.mjs';
import {
  createDriverRegistry, defaultGatewaySourceDir, deployGatewayRole,
  discoverSwitchframeSuiteOverlays, loadExternalDriverConfig, reconcileFleet,
} from './fleet.mjs';
import {
  enqueueMaintenanceTask, evaluateFleetPromotionGate, planMachineMaintenance, readFleetMaintenanceStatus,
  reconcileFleetIntentQueues, reconcileFleetSshConfigs, resolveFleetIntent,
  resolveLocalMachineId, resolveSyncRoot, runElevatedBatchWorkerFromFile, runMachineMaintenance,
} from './maintenance.mjs';

export const CITADEL_CORE_VERSION = '0.4.0';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      if (eq !== -1) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
      } else {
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

function parseStrictBoolFlag(val, name) {
  if (val === undefined) return false;
  if (val === true) return true;
  if (val === false) return false;
  if (typeof val === 'string') {
    const low = val.trim().toLowerCase();
    if (low === 'true' || low === '1') return true;
    if (low === 'false' || low === '0') return false;
  }
  throw new Error(`Invalid boolean value for --${name}: "${String(val)}" (expected true or false)`);
}

function resolveBastionFlags(flags) {
  const bastionName = flags['bastion-name'];
  const bastionResourceGroup = flags['bastion-rg'];
  const subscriptionId = flags.subscription;
  let targetResourceId = flags['target-resource-id'];
  if (!targetResourceId && flags['vm-name']) {
    targetResourceId = buildVmResourceId({
      subscriptionId: flags['vm-subscription'] || subscriptionId,
      resourceGroupName: flags['vm-rg'] || bastionResourceGroup,
      vmName: flags['vm-name'],
    });
  }
  if (!bastionName || !bastionResourceGroup || !subscriptionId || !targetResourceId) {
    throw new Error('Required Bastion flags: --bastion-name <name> --bastion-rg <rg> --subscription <subId> (--target-resource-id <vmId> | --vm-name <vm>)');
  }
  return {
    bastionName,
    bastionResourceGroup,
    subscriptionId,
    targetResourceId,
  };
}

export async function main(argv, { drivers = null, platform = process.platform } = {}) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;

  const suiteOverlays = discoverSwitchframeSuiteOverlays();
  const externalDrivers = loadExternalDriverConfig(flags['drivers-config'] ? resolve(flags['drivers-config']) : null);
  const registry = drivers || createDriverRegistry({ externalDrivers });

  if (!command || command === 'status') {
    const az = findAzInvocation();
    console.log(JSON.stringify({
      module: 'gantry',
      version: CITADEL_CORE_VERSION,
      platform: `${process.platform}-${process.arch}`,
      drivers: registry.list(),
      containerPolicy: suiteOverlays.containerPolicy,
      azureCli: { ok: Boolean(az), command: az?.command || null },
    }));
    return;
  }

  if (command === 'drivers') {
    console.log(JSON.stringify({ drivers: registry.list() }));
    return;
  }

  if (command === 'bastion-check') {
    console.log(JSON.stringify(checkBastionExtension()));
    return;
  }

  if (command === 'bastion-ssh-proxy') {
    const b = resolveBastionFlags(flags);
    await runBastionStdioTcpProxy({
      ...b,
      remotePort: flags['remote-port'] ? Number(flags['remote-port']) : 22,
      timeoutMs: flags['timeout-ms'] ? Number(flags['timeout-ms']) : 45_000,
    });
    return;
  }

  if (command === 'bastion-gateway-carrier') {
    const b = resolveBastionFlags(flags);
    await runBastionGatewayCarrier({
      ...b,
      remotePort: flags['remote-port'] ? Number(flags['remote-port']) : 8797,
      path: typeof flags.path === 'string' ? flags.path : '/gw',
      timeoutMs: flags['timeout-ms'] ? Number(flags['timeout-ms']) : 45_000,
      sshUser: typeof flags['ssh-user'] === 'string' ? flags['ssh-user'] : null,
      sshPort: flags['ssh-port'] ? Number(flags['ssh-port']) : 22,
      identityFile: typeof flags['ssh-identity'] === 'string' ? flags['ssh-identity'] : null,
      knownHostsFile: typeof flags['known-hosts'] === 'string' ? flags['known-hosts'] : null,
      hostKeyAlias: typeof flags['host-key-alias'] === 'string' ? flags['host-key-alias'] : null,
    });
    return;
  }

  if (command === 'machines') {
    const driverId = typeof flags.driver === 'string' ? flags.driver : 'local';
    const drv = registry.get(driverId);
    console.log(JSON.stringify({ driver: drv.id, machines: drv.list() }));
    return;
  }

  if (command === 'reconcile') {
    if (typeof flags.spec !== 'string' || !existsSync(flags.spec)) {
      throw new Error('Usage: gantry reconcile --spec <fleet.json> [--gateway-source <dir>] [--drivers-config <json>] [--dry-run]');
    }
    const spec = JSON.parse(readFileSync(resolve(flags.spec), 'utf8'));
    if (!spec.containerPolicy && suiteOverlays.containerPolicy) {
      spec.containerPolicy = suiteOverlays.containerPolicy;
    }
    const extraDrivers = spec.drivers && typeof spec.drivers === 'object' ? spec.drivers : {};
    const mergedRegistry = createDriverRegistry({ externalDrivers: { ...externalDrivers, ...extraDrivers } });
    const result = reconcileFleet({
      spec,
      registry: mergedRegistry,
      gatewaySourceDir: flags['gateway-source'] ? resolve(flags['gateway-source']) : defaultGatewaySourceDir(),
      dryRun: Boolean(flags['dry-run']),
    });
    console.log(JSON.stringify(result));
    return;
  }

  if (command === 'deploy-gateway') {
    const driverId = typeof flags.driver === 'string' ? flags.driver : 'local';
    const target = flags.target || flags.machine || 'local';
    const drv = registry.get(driverId);
    const auth = flags['auth-file'] ? JSON.parse(readFileSync(resolve(flags['auth-file']), 'utf8')) : null;
    const res = deployGatewayRole({
      driver: drv,
      namespace: typeof flags.namespace === 'string' ? flags.namespace : 'default',
      machineSpec: {
        id: flags['machine-id'] || target,
        driver: driverId,
        target,
        user: typeof flags.user === 'string' ? flags.user : null,
        host: typeof flags.host === 'string' ? flags.host : target,
      },
      roleSpec: {
        id: typeof flags.id === 'string' ? flags.id : 'gateway',
        kind: 'gateway',
        containerName: typeof flags['container-name'] === 'string' ? flags['container-name'] : undefined,
        port: flags.port ? Number(flags.port) : 8797,
        bindHost: typeof flags['bind-host'] === 'string' ? flags['bind-host'] : '127.0.0.1',
        path: typeof flags.path === 'string' ? flags.path : '/gw',
        engine: typeof flags.engine === 'string' ? flags.engine : (suiteOverlays.containerPolicy?.preferredEngine || 'auto'),
        allowedEngines: suiteOverlays.containerPolicy?.allowedEngines || undefined,
        dedupeKey: typeof flags['dedupe-key'] === 'string' ? flags['dedupe-key'] : null,
        replace: Boolean(flags.replace),
        auth,
      },
      gatewaySourceDir: flags['gateway-source'] ? resolve(flags['gateway-source']) : defaultGatewaySourceDir(),
      dryRun: Boolean(flags['dry-run']),
    });
    console.log(JSON.stringify(res));
    return;
  }

  if (command === 'maintain') {
    if (flags['elevated-batch']) {
      if (typeof flags['elevated-batch'] !== 'string' || typeof flags['elevated-result'] !== 'string' || typeof flags['expected-sha256'] !== 'string') {
        throw new Error('Usage: gantry maintain --elevated-batch <req.json> --elevated-result <res.json> --expected-sha256 <sha256>');
      }
      const res = runElevatedBatchWorkerFromFile({
        reqFile: resolve(flags['elevated-batch']),
        resFile: resolve(flags['elevated-result']),
        expectedSha256: String(flags['expected-sha256']),
      });
      if (!res.ok) process.exitCode = 1;
      return;
    }

    const sub = positional[1] || null;
    const syncRoot = resolveSyncRoot({
      explicitRoot: typeof flags['sync-root'] === 'string' ? flags['sync-root'] : null,
    });
    const switchframeConfigPath = typeof flags['switchframe-config'] === 'string' ? resolve(flags['switchframe-config']) : null;
    const connectorConfigPath = typeof flags['connector-config'] === 'string' ? resolve(flags['connector-config']) : null;
    const machineId = resolveLocalMachineId({
      explicitMachineId: typeof flags.machine === 'string' ? flags.machine : null,
      connectorConfigPath,
      switchframeConfigPath,
    });

    if (sub === 'status') {
      const res = readFleetMaintenanceStatus({
        syncRoot,
        machineId: flags.all ? null : machineId,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    if (sub === 'promotion-check') {
      const res = evaluateFleetPromotionGate({
        syncRoot,
        candidateCommit: typeof flags.candidate === 'string' ? flags.candidate : null,
      });
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exitCode = 1;
      return;
    }

    if (sub === 'enqueue') {
      const target = typeof flags.target === 'string' ? flags.target : (typeof flags.machine === 'string' ? flags.machine : null);
      const taskId = typeof flags.id === 'string' ? flags.id : (typeof flags['task-id'] === 'string' ? flags['task-id'] : null);
      if (!target || !taskId) {
        throw new Error('Usage: gantry maintain enqueue --target <machineId|_all> --id <taskId> (--handler <name> [--params-json <json> | --params-file <path>] | --script <path>) [--title <text>] [--elevated] [--disruptive] [--platforms win32,linux] [--depends-on a,b] [--revision 1] [--sync-root <dir>]');
      }
      let params = {};
      if (typeof flags['params-file'] === 'string') {
        params = JSON.parse(readFileSync(resolve(flags['params-file']), 'utf8'));
      } else if (typeof flags['params-json'] === 'string') {
        params = JSON.parse(flags['params-json']);
      }
      const kind = typeof flags.script === 'string' ? 'script' : 'declarative';
      const platforms = typeof flags.platforms === 'string'
        ? flags.platforms.split(',').map(s => s.trim()).filter(Boolean)
        : null;
      const dependsOn = typeof flags['depends-on'] === 'string'
        ? flags['depends-on'].split(',').map(s => s.trim()).filter(Boolean)
        : [];
      const res = enqueueMaintenanceTask({
        syncRoot,
        target,
        taskId,
        revision: flags.revision ? Number(flags.revision) : 1,
        kind,
        handler: typeof flags.handler === 'string' ? flags.handler : null,
        params,
        scriptSourcePath: typeof flags.script === 'string' ? resolve(flags.script) : null,
        scriptName: typeof flags['script-name'] === 'string' ? flags['script-name'] : null,
        args: typeof flags['script-args'] === 'string' ? JSON.parse(flags['script-args']) : [],
        title: typeof flags.title === 'string' ? flags.title : null,
        elevated: Boolean(flags.elevated),
        disruptive: Boolean(flags.disruptive),
        platforms,
        dependsOn,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    const fleetSpecPath = typeof flags['fleet-spec'] === 'string' ? resolve(flags['fleet-spec']) : null;

    if (sub === 'sync-fleet') {
      const discovery = resolveFleetIntent({ explicitSpecPath: fleetSpecPath });
      if (!discovery.found) {
        throw new Error('No declarative fleet.json found in --fleet-spec, ~/.aperture/maintenance.json, or Switchframe loadout source');
      }
      const dryRun = Boolean(flags['dry-run']);
      const queues = reconcileFleetIntentQueues({
        syncRoot,
        machineId,
        fleets: discovery.fleets,
        targetAllMachines: Boolean(flags['all-machines']),
        dryRun,
      });
      const sshConfigs = reconcileFleetSshConfigs({
        syncRoot,
        fleets: discovery.fleets,
        dryRun,
      });
      const ok = sshConfigs.every(c => c.ok);
      console.log(JSON.stringify({
        event: dryRun ? 'sync-fleet-dry-run' : 'sync-fleet-complete',
        ok,
        machineId,
        syncRoot,
        source: discovery.source,
        specPath: discovery.specPath,
        queues,
        sshConfigs,
      }, null, 2));
      if (!ok) process.exitCode = 1;
      return;
    }

    if (sub === 'plan' || flags['dry-run']) {
      const plan = runMachineMaintenance({
        syncRoot,
        machineId,
        fleetSpecPath,
        switchframeConfigPath,
        connectorConfigPath,
        dryRun: true,
      });
      const containerRollout = reconcileManagedContainers({
        configPath: typeof flags['containers-config'] === 'string' ? resolve(flags['containers-config']) : null,
        enginesConfigPath: typeof flags['engines-config'] === 'string' ? resolve(flags['engines-config']) : null,
        switchframeConfigPath,
        slotDir: typeof flags['slot-dir'] === 'string' ? resolve(flags['slot-dir']) : null,
        dryRun: true,
      });
      console.log(JSON.stringify({ ...plan, containerRollout }, null, 2));
      return;
    }

    if (!flags['auto-non-admin']) {
      // Print the exact reviewable plan to stderr before running or prompting elevation
      // so the operator always sees every pending task/script/gate before approving UAC/sudo.
      const preview = runMachineMaintenance({
        syncRoot,
        machineId,
        fleetSpecPath,
        switchframeConfigPath,
        connectorConfigPath,
        dryRun: true,
      });
      if (preview.event === 'dry-run' && (preview.pendingNonAdmin.length > 0 || preview.pendingElevated.length > 0 || preview.switchframeGates.length > 0 || preview.blocked.length > 0)) {
        const lines = [`[gantry maintain] Plan for "${machineId}" (${preview.syncRoot}):`];
        for (const t of preview.pendingNonAdmin) lines.push(`  [user]     ${t.taskId} (rev ${t.revision}): ${t.title}`);
        for (const t of preview.pendingElevated) {
          const hashNote = t.scriptSha256 ? ` [sha256:${t.scriptSha256.slice(0, 12)}]` : '';
          lines.push(`  [elevated] ${t.taskId} (rev ${t.revision}): ${t.title}${hashNote}`);
        }
        for (const g of preview.switchframeGates) {
          lines.push(`  [sf-gate]  ${g.kind === 'loadout-gate' ? `loadout (${g.revision || 'pending'})` : `${g.suiteId} (${g.count} gate(s))`}`);
        }
        for (const b of preview.blocked) lines.push(`  [blocked]  ${b.taskId}: ${b.reason}`);
        process.stderr.write(`${lines.join('\n')}\n`);
      }
    }

    const maintainStartedAtMs = Date.now();
    const res = runMachineMaintenance({
      syncRoot,
      machineId,
      fleetSpecPath,
      switchframeConfigPath,
      connectorConfigPath,
      autoNonAdmin: Boolean(flags['auto-non-admin']),
      dryRun: false,
    });
    const autoBudgetMs = flags['auto-non-admin']
      ? Math.max(0, 270_000 - (Date.now() - maintainStartedAtMs))
      : null;
    const containerRollout = flags['skip-containers']
      ? null
      : reconcileManagedContainers({
        configPath: typeof flags['containers-config'] === 'string' ? resolve(flags['containers-config']) : null,
        enginesConfigPath: typeof flags['engines-config'] === 'string' ? resolve(flags['engines-config']) : null,
        switchframeConfigPath,
        slotDir: typeof flags['slot-dir'] === 'string' ? resolve(flags['slot-dir']) : null,
        dryRun: false,
        budgetMs: autoBudgetMs,
      });
    const combinedOk = Boolean(res.ok && (!containerRollout || containerRollout.ok));
    console.log(JSON.stringify({
      ...res,
      ok: combinedOk,
      ...(containerRollout ? { containerRollout } : {}),
    }, null, 2));
    if (!combinedOk) process.exitCode = 1;
    return;
  }

  if (command === 'rollout-containers') {
    const res = reconcileManagedContainers({
      configPath: typeof flags.config === 'string' ? resolve(flags.config) : null,
      enginesConfigPath: typeof flags['engines-config'] === 'string' ? resolve(flags['engines-config']) : null,
      switchframeConfigPath: typeof flags['switchframe-config'] === 'string' ? resolve(flags['switchframe-config']) : null,
      slotDir: typeof flags['slot-dir'] === 'string' ? resolve(flags['slot-dir']) : null,
      dryRun: Boolean(flags['dry-run']),
      force: Boolean(flags.force),
      deferIfBusy: flags['no-defer'] ? false : null,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (command === 'bootstrap-scripts') {
    const sub = positional[1] || 'status';
    const syncRoot = resolveSyncRoot({
      explicitRoot: typeof flags['sync-root'] === 'string' ? flags['sync-root'] : null,
    });

    if (sub === 'status') {
      const st = readBootstrapScriptsStatus(syncRoot);
      console.log(JSON.stringify(st, null, 2));
      if (!st.ok) process.exitCode = 1;
      return;
    }

    if (sub === 'receipts') {
      const rec = readBootstrapReceipts(syncRoot);
      console.log(JSON.stringify(rec, null, 2));
      if (!rec.ok) process.exitCode = 1;
      return;
    }

    if (sub === 'emit') {
      if (!syncRoot) {
        throw new Error('Could not resolve sync root; pass --sync-root <dir> or configure ~/.aperture/maintenance.json');
      }
      let spec;
      if (typeof flags.spec === 'string') {
        spec = JSON.parse(readFileSync(resolve(flags.spec), 'utf8'));
      } else {
        let tokenFetch = null;
        if (typeof flags['token-fetch-json'] === 'string') {
          tokenFetch = JSON.parse(flags['token-fetch-json']);
        } else if (typeof flags['token-fetch-file'] === 'string') {
          tokenFetch = JSON.parse(readFileSync(resolve(flags['token-fetch-file']), 'utf8'));
        }
        spec = deriveBootstrapSpecFromHost({
          switchframeConfigPath: typeof flags['switchframe-config'] === 'string' ? flags['switchframe-config'] : null,
          connectorConfigPath: typeof flags['connector-config'] === 'string' ? flags['connector-config'] : null,
          overrideConfigPath: typeof flags['override-config'] === 'string' ? flags['override-config'] : null,
          includeLocalSuites: Boolean(flags['include-local-suites']),
          tokenFetch,
        });
      }
      const platforms = typeof flags.platforms === 'string'
        ? flags.platforms.split(',').map(s => s.trim()).filter(Boolean)
        : ['win32', 'posix'];
      const res = emitBootstrapScripts({
        syncRoot,
        spec,
        platforms,
        dryRun: Boolean(flags['dry-run']),
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    throw new Error('Usage: gantry bootstrap-scripts <emit|status|receipts> [--sync-root <dir>] [--spec <json>] [--switchframe-config <path>] [--connector-config <path>] [--include-local-suites] [--dry-run]');
  }

  if (command === 'gateway') {
    const sub = positional[1] || 'help';
    const {
      createWholeSystemBackup,
      inspectBackupFileHeader,
      reconcileRestoredGateway,
      restoreWholeSystemBackup,
      resumeRestoredAutonomy,
    } = await import('../gateway/backup-archive.mjs');
    const resolveKeyFromFlags = () => {
      if (typeof flags['key-file'] === 'string' && flags['key-file'].trim()) {
        return readFileSync(resolve(flags['key-file'].trim()), 'utf8').trim();
      }
      if (typeof process.env.APERTURE_BACKUP_KEY_FILE === 'string' && process.env.APERTURE_BACKUP_KEY_FILE.trim()) {
        return readFileSync(resolve(process.env.APERTURE_BACKUP_KEY_FILE.trim()), 'utf8').trim();
      }
      throw new Error('Vault backup key is required: pass --key-file <path> or set APERTURE_BACKUP_KEY_FILE');
    };

    if (sub === 'backup') {
      const backupKey = resolveKeyFromFlags();
      const keyId = typeof flags['key-id'] === 'string' && flags['key-id'].trim() ? flags['key-id'].trim() : 'vault-backup-primary';
      const outputPath = typeof flags.out === 'string' && flags.out.trim() ? resolve(flags.out.trim()) : null;
      const sinks = [];
      const maxArchivesValue = flags['max-archives'];
      let maxArchives;
      if (maxArchivesValue !== undefined) {
        if (typeof maxArchivesValue !== 'string' || !/^[0-9]+$/u.test(maxArchivesValue)
          || !Number.isSafeInteger(Number(maxArchivesValue)) || Number(maxArchivesValue) < 1) {
          throw new Error('--max-archives requires a positive whole number');
        }
        maxArchives = Number(maxArchivesValue);
        if (typeof flags.sink !== 'string' || !flags.sink.trim()) throw new Error('--max-archives requires --sink');
      }
      if (typeof flags.sink === 'string' && flags.sink.trim()) {
        sinks.push({
          kind: 'sync-root',
          dir: resolve(flags.sink.trim()),
          ...(maxArchives === undefined ? {} : { maxArchives }),
        });
      }
      if (!outputPath && sinks.length === 0) {
        throw new Error('gantry gateway backup requires at least one destination (--out <path> and/or --sink <dir>)');
      }
      const backendKind = typeof flags.backend === 'string' ? flags.backend : 'json';
      if (backendKind !== 'json') {
        throw new Error(`Unsupported CLI Tier 1 backend "${backendKind}": gantry gateway CLI currently supports only "json" (Gateway startup reads JSON state)`);
      }
      let tier1 = null;
      if (typeof flags.state === 'string' && flags.state.trim()) {
        tier1 = { backendKind: 'json', statePath: resolve(flags.state.trim()) };
      }
      const artifactStoreDir = typeof flags['artifacts-dir'] === 'string' && flags['artifacts-dir'].trim() ? resolve(flags['artifacts-dir'].trim()) : null;
      const wikiRepoDir = typeof flags['wiki-dir'] === 'string' && flags['wiki-dir'].trim() ? resolve(flags['wiki-dir'].trim()) : null;
      const sessionLogDbPath = typeof flags['session-log-db'] === 'string' && flags['session-log-db'].trim() ? resolve(flags['session-log-db'].trim()) : null;
      const forumStorePath = flags['forum-store'] === undefined ? null : flags['forum-store'];
      if (forumStorePath !== null && (typeof forumStorePath !== 'string' || !forumStorePath.trim())) {
        throw new Error('--forum-store expects a Forum SQLite path');
      }
      const routinesStorePath = flags['routines-store-path'] ?? null;
      const agentQueueStorePath = flags['agent-queue-store-path'] ?? null;
      if (agentQueueStorePath !== null && (typeof agentQueueStorePath !== 'string' || !agentQueueStorePath.trim())) {
        throw new Error('--agent-queue-store-path expects an agent queue SQLite path');
      }
      const routingIntakeStorePath = flags['intake-store-path'] ?? null;
      const computePoolStorePath = flags['compute-pool-db'] ?? null;
      if (computePoolStorePath !== null && (typeof computePoolStorePath !== 'string' || !computePoolStorePath.trim())) {
        throw new Error('--compute-pool-db must be a non-empty file path');
      }
      if (routinesStorePath !== null && (typeof routinesStorePath !== 'string' || !routinesStorePath.trim())) {
        throw new Error('--routines-store-path expects a Routines SQLite path');
      }
      if (routingIntakeStorePath !== null && (typeof routingIntakeStorePath !== 'string' || !routingIntakeStorePath.trim()
        || routingIntakeStorePath.includes('\0') || routingIntakeStorePath.trim() === ':memory:')) {
        throw new Error('--intake-store-path expects a routing intake SQLite path');
      }
      const forgeStorePath = flags['forge-store-path'] ?? null;
      if (forgeStorePath !== null && (typeof forgeStorePath !== 'string' || !forgeStorePath.trim())) {
        throw new Error('--forge-store-path expects a Forge SQLite path');
      }
      const resourceFencePath = flags['resource-fence-db'] ?? null;
      const writeBrokerPath = flags['write-broker-db'] ?? null;
      for (const [flag, path] of [['resource-fence-db', resourceFencePath], ['write-broker-db', writeBrokerPath]]) {
        if (path !== null && (typeof path !== 'string' || !path.trim())) throw new Error(`--${flag} expects a SQLite path`);
      }
      const agendaStorePath = flags['agenda-store-path'] ?? process.env.APERTURE_AGENDA_STORE_PATH ?? null;
      if (agendaStorePath !== null && (typeof agendaStorePath !== 'string' || !agendaStorePath.trim())) {
        throw new Error('--agenda-store-path expects an Agenda SQLite path');
      }
      const retentionDays = flags['session-log-retention-days'] === undefined ? 90 : Number(flags['session-log-retention-days']);
      if (flags['session-log-retention-days'] === true || !Number.isFinite(retentionDays) || retentionDays <= 0) {
        throw new Error('--session-log-retention-days expects a positive number of days');
      }
      if (!tier1 && !artifactStoreDir && !wikiRepoDir && !sessionLogDbPath && !agendaStorePath
          && !forumStorePath && !agentQueueStorePath && !routinesStorePath && !routingIntakeStorePath
          && !forgeStorePath && !resourceFencePath && !writeBrokerPath && !computePoolStorePath) {
        throw new Error('gantry gateway backup requires at least one source (--state, --agenda-store-path, --forum-store, --agent-queue-store-path, --routines-store-path, --intake-store-path, --forge-store-path, --resource-fence-db, --write-broker-db, --compute-pool-db, --artifacts-dir, --wiki-dir, or --session-log-db)');
      }
      const res = await createWholeSystemBackup({
        tier1,
        forumStorePath: forumStorePath ? resolve(forumStorePath.trim()) : null,
        agentQueueStorePath: agentQueueStorePath ? resolve(agentQueueStorePath.trim()) : null,
        agendaStorePath: agendaStorePath ? resolve(agendaStorePath.trim()) : null,
        routinesStorePath: routinesStorePath ? resolve(routinesStorePath.trim()) : null,
        routingIntakeStorePath: routingIntakeStorePath ? resolve(routingIntakeStorePath.trim()) : null,
        forgeStorePath: forgeStorePath ? resolve(forgeStorePath.trim()) : null,
        resourceFencePath: resourceFencePath ? resolve(resourceFencePath.trim()) : null,
        writeBrokerPath: writeBrokerPath ? resolve(writeBrokerPath.trim()) : null,
        computePoolStorePath: computePoolStorePath ? resolve(computePoolStorePath.trim()) : null,
        artifactStoreDir,
        wikiRepoDir,
        sessionLogDbPath,
        sessionLogRetentionDays: retentionDays,
        authorityIncarnation: flags.incarnation ? Number(flags.incarnation) : 1,
        releaseVersion: typeof flags['release-version'] === 'string' ? flags['release-version'] : '0.0.0-dev',
        keyId,
        backupKey,
        outputPath,
        sinks,
      });
      console.log(JSON.stringify({
        ok: true,
        archiveId: res.archiveId,
        createdAt: res.createdAt,
        keyId: res.keyId,
        envelopeSha256: res.envelopeSha256,
        archiveBytes: res.archiveBytes,
        outputPath: res.outputPath,
        sinks: res.sinks,
        manifest: res.manifest,
      }, null, 2));
      return;
    }

    if (sub === 'restore') {
      const archiveArg = positional[2] || (typeof flags.archive === 'string' ? flags.archive : null);
      if (!archiveArg) {
        throw new Error('Usage: gantry gateway restore <archive> --target-dir <dir> --key-file <path> (--gateway-config <path> | --offline) [--allow-overwrite]');
      }
      if (typeof flags['target-dir'] !== 'string' || !flags['target-dir'].trim()) {
        throw new Error('gantry gateway restore requires --target-dir <dir>');
      }
      const offline = parseStrictBoolFlag(flags.offline, 'offline');
      const gatewayConfig = typeof flags['gateway-config'] === 'string' && flags['gateway-config'].trim()
        ? resolve(flags['gateway-config'].trim()) : null;
      if (offline === Boolean(gatewayConfig)) {
        throw new Error('Specify --gateway-config to deploy the restored Hub as a container, or --offline to restore files only');
      }
      const config = gatewayConfig ? JSON.parse(readFileSync(gatewayConfig, 'utf8').replace(/^\uFEFF/u, '')) : null;
      if (gatewayConfig) {
        if (platform === 'win32') throw new Error('Deploy the restored Gateway from Linux or WSL, or use --offline');
        if (!config?.auth || typeof config.auth !== 'object') throw new Error('Gateway config must specify authentication');
      }
      const readOptionalPath = name => {
        if (flags[name] === undefined) return null;
        if (typeof flags[name] !== 'string' || !flags[name].trim()) throw new Error(`--${name} expects a path`);
        return resolve(flags[name].trim());
      };
      const authorityCounterPath = readOptionalPath('authority-counter');
      const retentionEvidencePath = readOptionalPath('retention-evidence-file');
      const currentRetentionEvidence = retentionEvidencePath
        ? JSON.parse(readFileSync(retentionEvidencePath, 'utf8').replace(/^\uFEFF/u, '')) : null;
      const backupKey = resolveKeyFromFlags();
      const res = await restoreWholeSystemBackup({
        archivePath: resolve(archiveArg),
        targetDir: resolve(flags['target-dir'].trim()),
        backupKey,
        authorityCounterPath,
        currentRetentionEvidence,
        allowedTier1Backends: ['json'],
        requireTier1: !offline,
        allowOverwrite: parseStrictBoolFlag(flags['allow-overwrite'], 'allow-overwrite'),
        coalesceMissedTicks: parseStrictBoolFlag(flags['coalesce-missed-ticks'], 'coalesce-missed-ticks'),
      });
      const report = (gateway = null) => console.log(JSON.stringify({
        ok: true,
        restored: res.restored,
        paths: res.paths,
        recoveryState: gateway ? { ...res.recoveryState, gatewayStarted: true, interactiveReady: true } : res.recoveryState,
        ...(gateway ? { gateway } : {}),
      }, null, 2));
      if (offline) {
        report();
        return;
      }
      const gateway = deployGatewayRole({
        driver: registry.get('local'),
        machineSpec: { id: 'local', target: 'local', driver: 'local' },
        namespace: typeof flags.namespace === 'string' ? flags.namespace : 'default',
        restoredStateDir: res.paths.targetDir,
        recoveryEpochId: res.recoveryState.recoveryEpochId,
        roleSpec: {
          port: config.port,
          path: config.path,
          bindHost: config.host,
          auth: config.auth,
          browserAuth: config.browserAuth,
          heartbeatTimeoutMs: config.heartbeatTimeoutMs,
          providerPolicy: config.providerPolicy,
          state: { path: `/var/lib/aperture-gateway/${basename(res.paths.tier1Path)}`, policy: config.state?.policy, machineId: config.state?.machineId },
          artifactStoreDir: res.paths.artifactStoreDir ? '/var/lib/aperture-gateway/artifacts' : false,
          workingWikiDir: res.paths.wikiRepoDir ? '/var/lib/aperture-gateway/working-wiki.git' : null,
          engine: typeof flags.engine === 'string' ? flags.engine : (suiteOverlays.containerPolicy?.preferredEngine || 'auto'),
          allowedEngines: suiteOverlays.containerPolicy?.allowedEngines || undefined,
          replace: parseStrictBoolFlag(flags.replace, 'replace'),
        },
      });
      if (gateway.healthz?.recovery?.recoveryEpochId !== res.recoveryState.recoveryEpochId
        || gateway.healthz.recovery.interactiveReady !== true) throw new Error('Gateway health check did not confirm the restored recovery epoch');
      report(gateway);
      return;
    }

    if (sub === 'inspect-backup') {
      const archiveArg = positional[2] || (typeof flags.archive === 'string' ? flags.archive : null);
      if (!archiveArg) throw new Error('Usage: gantry gateway inspect-backup <archive>');
      const { header } = inspectBackupFileHeader(resolve(archiveArg));
      console.log(JSON.stringify({ ok: true, header }, null, 2));
      return;
    }

    if (sub === 'reconcile-recovery') {
      const stateArg = positional[2] || (typeof flags['recovery-state'] === 'string' ? flags['recovery-state'] : null);
      if (!stateArg) {
        throw new Error('Usage: gantry gateway reconcile-recovery <recovery-state.json> [--prior-gateway-stopped] [--grants-revoked] [--forge-probe-file <path>] [--disk-probe-file <path>]');
      }
      const verifyPriorGatewayFenced = (flags['prior-gateway-stopped'] !== undefined || flags['grants-revoked'] !== undefined)
        ? async () => ({
          stoppedOrFenced: parseStrictBoolFlag(flags['prior-gateway-stopped'], 'prior-gateway-stopped'),
          grantsRevoked: parseStrictBoolFlag(flags['grants-revoked'], 'grants-revoked'),
        })
        : null;
      let probeForgeState = null;
      if (typeof flags['forge-probe-file'] === 'string' && flags['forge-probe-file'].trim()) {
        const forgeEntries = JSON.parse(readFileSync(resolve(flags['forge-probe-file'].trim()), 'utf8').replace(/^\uFEFF/u, ''));
        const list = Array.isArray(forgeEntries) ? forgeEntries : [];
        probeForgeState = async ({ repo, prNumber }) => (
          list.find(e => e && e.repo === repo && Number(e.prNumber) === Number(prNumber)) || null
        );
      }
      let probeHostDisk = null;
      if (typeof flags['disk-probe-file'] === 'string' && flags['disk-probe-file'].trim()) {
        const diskEntries = JSON.parse(readFileSync(resolve(flags['disk-probe-file'].trim()), 'utf8').replace(/^\uFEFF/u, ''));
        probeHostDisk = async () => diskEntries;
      }
      const res = await reconcileRestoredGateway({
        recoveryStatePath: resolve(stateArg),
        verifyPriorGatewayFenced,
        probeForgeState,
        probeHostDisk,
      });
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      return;
    }

    if (sub === 'resume-recovery') {
      const overrides = typeof flags.override === 'string'
        ? flags.override.split(',').map(s => s.trim()).filter(Boolean)
        : [];
      if (typeof flags['hub-url'] === 'string' && flags['hub-url'].trim()) {
        const hubBase = flags['hub-url'].trim().replace(/\/+$/u, '');
        const token = typeof flags['token-file'] === 'string' && flags['token-file'].trim()
          ? readFileSync(resolve(flags['token-file'].trim()), 'utf8').trim()
          : (typeof flags.token === 'string' ? flags.token.trim() : '');
        const headers = { 'Content-Type': 'application/json' };
        if (token) headers.Authorization = `Bearer ${token}`;
        const resp = await fetch(`${hubBase}/api/v1/recovery/resume`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ operatorOverrides: overrides }),
        });
        const data = await resp.json().catch(() => ({ ok: false, message: `HTTP ${resp.status}` }));
        if (!resp.ok || !data?.ok) {
          throw new Error(data?.message || `Hub recovery resume failed (HTTP ${resp.status})`);
        }
        console.log(JSON.stringify(data, null, 2));
        return;
      }
      const stateArg = positional[2] || (typeof flags['recovery-state'] === 'string' ? flags['recovery-state'] : null);
      if (!stateArg) throw new Error('Usage: gantry gateway resume-recovery <recovery-state.json> [--override <id1,id2>] [--hub-url <url> --token-file <path>]');
      const res = await resumeRestoredAutonomy({
        recoveryStatePath: resolve(stateArg),
        operatorOverrides: overrides,
      });
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      return;
    }

    throw new Error('Usage: gantry gateway <backup|restore|inspect-backup|reconcile-recovery|resume-recovery> ...');
  }

  if (command === 'blueprint') {
    const sub = positional[1] || 'help';
    const {
      approveScopeExpansion,
      computeBlueprintDigest,
      loadKnowledgeBlueprint,
      normalizeRepoKey,
    } = await import('../gateway/blueprint.mjs');

    if (sub === 'normalize-repo') {
      const target = positional[2] || (typeof flags.repo === 'string' ? flags.repo : '');
      if (!target) throw new Error('Usage: gantry blueprint normalize-repo <repo-url-or-slug> [--forge github|ado|gitea] [--host <host>]');
      const norm = normalizeRepoKey(target, {
        defaultForgeKind: typeof flags.forge === 'string' ? flags.forge : 'github',
        defaultHost: typeof flags.host === 'string' ? flags.host : (flags.forge === 'ado' ? 'dev.azure.com' : 'github.com'),
      });
      console.log(JSON.stringify({ ok: true, ...norm }, null, 2));
      return;
    }

    if (sub === 'validate') {
      const bpPath = positional[2] || (typeof flags.file === 'string' ? flags.file : '');
      if (!bpPath) throw new Error('Usage: gantry blueprint validate <blueprint.json>');
      const bp = loadKnowledgeBlueprint(bpPath);
      console.log(JSON.stringify({
        ok: true,
        schemaVersion: bp.schemaVersion,
        blueprintDigest: computeBlueprintDigest(bp),
        counts: {
          machines: bp.machines.length,
          venueSources: bp.venueSources.length,
          ociTemplates: bp.ociTemplates.length,
          computeProfiles: bp.computeProfiles.length,
          charters: bp.charters.length,
          routines: bp.routines.length,
        },
      }, null, 2));
      return;
    }

    if (sub === 'expand-scope') {
      const bpPath = positional[2] || (typeof flags.file === 'string' ? flags.file : '');
      if (!bpPath) {
        throw new Error('Usage: gantry blueprint expand-scope <blueprint.json> --repo <url-or-key> --machine <id> --account-binding <vault-ref> --approved-by <operator> [--role writable|read-only|reference|delegated] [--locus worktree-root|...] [--source-id <id>]');
      }
      if (flags.approved !== true && String(flags.approved || '').toLowerCase() !== 'true') {
        throw new Error('gantry blueprint expand-scope requires explicit --approved flag confirming operator approval');
      }
      const res = approveScopeExpansion({
        blueprintPath: bpPath,
        proposal: {
          sourceId: typeof flags['source-id'] === 'string' ? flags['source-id'] : undefined,
          repoKey: typeof flags['repo-key'] === 'string' ? flags['repo-key'] : undefined,
          repo: typeof flags.repo === 'string' ? flags.repo : undefined,
          forgeKind: typeof flags.forge === 'string' ? flags.forge : undefined,
          forgeHost: typeof flags.host === 'string' ? flags.host : undefined,
          machineId: typeof flags.machine === 'string' ? flags.machine : undefined,
          accountBinding: typeof flags['account-binding'] === 'string' ? flags['account-binding'] : undefined,
          role: typeof flags.role === 'string' ? flags.role : 'writable',
          locus: typeof flags.locus === 'string' ? flags.locus : 'worktree-root',
          defaultBranch: typeof flags['default-branch'] === 'string' ? flags['default-branch'] : 'main',
          path: typeof flags.path === 'string' ? flags.path : undefined,
        },
        operatorApproval: {
          approved: true,
          approvedBy: typeof flags['approved-by'] === 'string' ? flags['approved-by'] : '',
        },
      });
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      return;
    }

    throw new Error('Usage: gantry blueprint <validate|normalize-repo|expand-scope> ...');
  }

  if (command === 'setup') {
    await runSetupCli(argv.slice(1));
    return;
  }

  throw new Error('Commands: status | drivers | machines | reconcile | rollout-containers | deploy-gateway | gateway | blueprint | maintain | bootstrap-scripts | setup | bastion-check | bastion-ssh-proxy | bastion-gateway-carrier');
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
