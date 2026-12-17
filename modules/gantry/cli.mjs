import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildVmResourceId, checkBastionExtension, findAzInvocation,
  runBastionGatewayCarrier, runBastionStdioTcpProxy,
} from './azure-bastion.mjs';
import {
  createDriverRegistry, defaultGatewaySourceDir, deployGatewayRole,
  discoverSwitchframeSuiteOverlays, loadExternalDriverConfig, reconcileFleet,
} from './fleet.mjs';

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

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;

  const suiteOverlays = discoverSwitchframeSuiteOverlays();
  const externalDrivers = loadExternalDriverConfig(flags['drivers-config'] ? resolve(flags['drivers-config']) : null);
  const registry = createDriverRegistry({ externalDrivers });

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

  throw new Error('Commands: status | drivers | machines | reconcile | deploy-gateway | bastion-check | bastion-ssh-proxy | bastion-gateway-carrier');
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
