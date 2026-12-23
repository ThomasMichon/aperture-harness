import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openStdioCommandCarrier } from '../gateway/carriers.mjs';
import { waitForValidConfig, watchConfigFiles } from '../gateway/cli.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../gateway/connector.mjs';
import { assertValidNamespace } from '../gateway/ssh-config.mjs';
import { readVersionedState } from '../state-contract.mjs';
import { requestVaultToken } from '../vault/client.mjs';
import { createChamberClient } from './client.mjs';
import {
  buildChamberContainerSpec, buildWorkspaceContainerSpec,
  loadChamberConfig, validateChamberConfig,
} from './protocol.mjs';
import { createChamberSatellite, createOciWorkspaceExecRunner } from './satellite.mjs';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  let passthrough = false;
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (passthrough) {
      positional.push(t);
      continue;
    }
    if (t === '--') {
      passthrough = true;
      continue;
    }
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      let key;
      let val;
      if (eq !== -1) {
        key = body.slice(0, eq);
        val = body.slice(eq + 1);
      } else {
        key = body;
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) val = true;
        else { val = next; i++; }
      }
      if (Object.prototype.hasOwnProperty.call(flags, key)) {
        flags[key] = Array.isArray(flags[key]) ? [...flags[key], val] : [flags[key], val];
      } else {
        flags[key] = val;
      }
    } else {
      positional.push(t);
    }
  }
  return { positional, flags };
}

function parseOptionalInt(raw, flagName) {
  if (raw === undefined || raw === null) return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n)) throw new Error(`Invalid integer for --${flagName}: ${raw}`);
  return n;
}

function asArray(val) {
  if (val === undefined || val === null || val === false) return [];
  return Array.isArray(val) ? val.map(String) : [String(val)];
}

function resolveClientPipe(flags, runtimeDir) {
  if (flags.pipe) return flags.pipe;
  const ns = flags.namespace ? assertValidNamespace(flags.namespace) : null;
  if (runtimeDir) {
    const ptrPath = ns ? join(runtimeDir, `active-connector-${ns}.json`) : join(runtimeDir, 'active-connector.json');
    if (existsSync(ptrPath)) {
      try {
        const ptr = readVersionedState(ptrPath, { label: ptrPath });
        if (ns && ptr?.namespace !== ns) {
          return defaultConnectorPipe(flags.scope || ns || 'default', runtimeDir);
        }
        if (ptr?.pipePath) return ptr.pipePath;
      } catch { /* Fall back to defaultConnectorPipe. */ }
    }
  }
  return defaultConnectorPipe(flags.scope || ns || 'default', runtimeDir);
}

/**
 * Resolves Gateway authentication credentials on demand per connection attempt.
 * Never freezes credentials at startup or reads ambient env secrets.
 */
export async function resolveChamberGatewayAuth(cfgPath, authCfg, vaultCfg = null) {
  if (!authCfg || typeof authCfg !== 'object') {
    throw new Error('Chamber gateway.auth is required');
  }
  const scheme = authCfg.scheme || 'bearer';
  if (authCfg.kind === 'vault') {
    const res = await requestVaultToken({
      bindingId: authCfg.bindingId || null,
      targetUrl: authCfg.targetUrl || null,
      audience: authCfg.audience || null,
      scopes: Array.isArray(authCfg.scopes) ? authCfg.scopes : [],
      account: authCfg.account || null,
    }, {
      pipePath: authCfg.pipePath || vaultCfg?.pipePath || null,
      runtimeDir: authCfg.runtimeDir || vaultCfg?.runtimeDir || null,
      scopeKey: authCfg.scopeKey || vaultCfg?.scopeKey || 'default',
    });
    if (!res?.ok || !res.token) {
      throw new Error(`Vault refused Chamber Gateway token (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
    }
    return { scheme, token: res.token };
  }
  if (authCfg.kind === 'token-file' || authCfg.tokenFile) {
    const p = resolve(dirname(cfgPath), authCfg.tokenFile);
    const token = readFileSync(p, 'utf8').trim();
    if (!token) throw new Error(`Empty Chamber Gateway token file: ${p}`);
    return { scheme, token };
  }
  if (authCfg.kind === 'command' && Array.isArray(authCfg.command) && authCfg.command.length) {
    const res = spawnSync(authCfg.command[0], authCfg.command.slice(1), {
      encoding: 'utf8',
      windowsHide: true,
      timeout: authCfg.timeoutMs || 15_000,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error(`Chamber auth command exited ${res.status}: ${(res.stderr || '').trim()}`);
    const token = (res.stdout || '').trim();
    if (!token) throw new Error('Chamber auth command produced empty token');
    return { scheme, token };
  }
  if (typeof authCfg.token === 'string' && authCfg.token.trim()) {
    return { scheme, token: authCfg.token.trim() };
  }
  throw new Error(`Unsupported Chamber gateway.auth configuration: ${JSON.stringify(Object.keys(authCfg))}`);
}

export async function main(argv = process.argv.slice(2)) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const runtimeDir = flags['runtime-dir'] || process.env.SWITCHFRAME_RUNTIME_DIR || null;

  if (!command || command === 'help' || command === '--help' || flags.help) {
    console.log(JSON.stringify({
      commands: [
        'serve --config <chamber.json> [--container-id <id>]',
        'container-spec --config-dir <host-dir> [--config-file <chamber.json>] [--root <host:container[:ro]>] [--vault-runtime-dir <dir>] [--token-dir <dir>]',
        'workspace-spec --id <workspaceId> --host-path <worktree-dir> [--image <ref>] [--network none|bridge] [--read-only] [--vault-runtime-dir <dir>]',
        'status | probe | assets | acquire | workspaces | exec | cancel | pr-plan | pr-publish | release',
      ],
    }, null, 2));
    return;
  }

  if (command === 'container-spec') {
    const roots = asArray(flags.root).map(raw => {
      const parts = raw.split(':');
      if (parts.length < 2) throw new Error(`Invalid --root "${raw}": expected <hostPath>:<containerPath>[:ro]`);
      const isRo = parts[parts.length - 1] === 'ro';
      const containerPath = isRo ? parts[parts.length - 2] : parts[parts.length - 1];
      const hostPath = parts.slice(0, isRo ? -2 : -1).join(':');
      return { hostPath, containerPath, readOnly: isRo };
    });
    const spec = buildChamberContainerSpec({
      name: flags.name || 'aperture-chamber',
      image: flags.image || 'aperture-chamber:local',
      hostConfigDir: flags['config-dir'] || flags['host-config-dir'],
      configFileName: flags['config-file'] || 'chamber.json',
      containerConfigDir: flags['container-config-dir'] || '/etc/aperture-chamber',
      hostVaultRuntimeDir: flags['vault-runtime-dir'] || null,
      hostTokenDir: flags['token-dir'] || null,
      roots,
      network: flags.network || null,
      restart: flags.restart || 'unless-stopped',
      containerId: flags['container-id'] || null,
    });
    console.log(JSON.stringify(spec, null, 2));
    return;
  }

  if (command === 'workspace-spec') {
    const spec = buildWorkspaceContainerSpec({
      workspaceId: flags.id || positional[1],
      image: flags.image || 'aperture-chamber-workspace:local',
      hostPath: flags['host-path'] || positional[2],
      containerWorkspacePath: flags['container-path'] || '/workspace',
      readOnlyWorkspace: Boolean(flags['read-only']),
      hostVaultRuntimeDir: flags['vault-runtime-dir'] || null,
      network: flags.network ?? 'none',
      restart: flags.restart || 'no',
    });
    console.log(JSON.stringify(spec, null, 2));
    return;
  }

  if (command === 'serve') {
    if (Array.isArray(flags.config)) {
      throw new Error('Duplicate --config flag passed to chamber serve (specify --config once)');
    }
    const cfgPath = typeof flags.config === 'string' && flags.config.trim() ? resolve(flags.config) : null;
    if (!cfgPath) throw new Error('Usage: chamber serve --config <chamber.json> [--container-id <id>]');
    const containerId = flags['container-id'] || null;

    let terminating = false;
    let activeDrain = null;
    const shutdown = (reason = 'signal') => {
      if (terminating) return;
      terminating = true;
      Promise.resolve(activeDrain?.(reason)).catch(() => {});
    };
    const onSigTerm = () => shutdown('SIGTERM');
    const onSigInt = () => shutdown('SIGINT');
    process.on('SIGTERM', onSigTerm);
    process.on('SIGINT', onSigInt);

    try {
      while (!terminating) {
        const rawCfg = await waitForValidConfig({
          cfgPath,
          validate: doc => validateChamberConfig(doc),
          runtimeDir,
          appId: 'chamber-satellite',
          generation: parseOptionalInt(flags.generation, 'generation') ?? 1,
        });
        if (terminating || !rawCfg) break;

        const cfg = loadChamberConfig(cfgPath);
        let openCarrier = null;
        if (Array.isArray(cfg.gateway.carrierCommand) && cfg.gateway.carrierCommand.length) {
          openCarrier = () => openStdioCommandCarrier(cfg.gateway.carrierCommand[0], cfg.gateway.carrierCommand.slice(1));
        }

        const connector = createGatewayConnector({
          machineId: cfg.machineId,
          endpoints: cfg.gateway.endpoints || [],
          openCarrier,
          getAuth: () => resolveChamberGatewayAuth(cfgPath, cfg.gateway.auth, cfg.vault || null),
          allowOfflineStart: true,
        });
        await connector.start();

        const execRunner = cfg.policy?.allowHostExec === true
          ? null
          : createOciWorkspaceExecRunner({
            engine: cfg.workspaceDefaults?.ociEngine || 'auto',
            allowedEngines: cfg.workspaceDefaults?.allowedEngines,
          });

        const satellite = createChamberSatellite({
          machineId: cfg.machineId,
          generation: parseOptionalInt(flags.generation, 'generation') ?? cfg.generation,
          containerId: containerId || cfg.containerId || null,
          connector,
          hubMachineId: cfg.gateway.hubMachineId || null,
          roots: cfg.roots,
          repoAccounts: cfg.repoAccounts,
          workspaceDefaults: cfg.workspaceDefaults || {},
          vault: cfg.vault || null,
          capabilities: cfg.capabilities || [],
          policy: cfg.policy || {},
          drainGraceMs: cfg.drainGraceMs,
          execRunner,
          onError(err, ctx) {
            console.error(JSON.stringify({ event: 'chamber-satellite-error', ...ctx, code: err?.code || 'error', message: err?.message || String(err) }));
          },
        });
        await satellite.start();
        const readyReceiptPath = '/tmp/aperture-satellite-ready.json';
        let lastAnnouncedRegId = null;
        let lastReceiptMs = 0;
        const syncRegistrationReceipt = () => {
          const rid = satellite.registrationId;
          if (satellite.registered && !satellite.draining && rid) {
            const nowMs = Date.now();
            if (rid !== lastAnnouncedRegId || nowMs - lastReceiptMs >= 1000) {
              const receipt = {
                event: 'chamber-satellite-registered',
                machineId: cfg.machineId,
                generation: satellite.generation,
                registrationId: rid,
                pid: process.pid,
                observedAtMs: nowMs,
              };
              try { writeFileSync(readyReceiptPath, `${JSON.stringify(receipt)}\n`, { mode: 0o600 }); } catch {}
              lastReceiptMs = nowMs;
              if (rid !== lastAnnouncedRegId) {
                lastAnnouncedRegId = rid;
                console.log(JSON.stringify(receipt));
              }
            }
          } else {
            lastAnnouncedRegId = null;
            try { rmSync(readyReceiptPath, { force: true }); } catch {}
          }
        };
        syncRegistrationReceipt();
        const regPoll = setInterval(syncRegistrationReceipt, 250);
        regPoll.unref?.();
        console.log(JSON.stringify({
          event: 'chamber-satellite-ready',
          machineId: cfg.machineId,
          generation: satellite.generation,
          containerId: containerId || cfg.containerId || null,
          roots: cfg.roots.map(r => r.id),
          registered: satellite.registered,
          stateless: true,
        }));

        await new Promise(resolveReload => {
          let done = false;
          const keepalive = setInterval(() => {}, 60_000);
          const drainAll = async (reason = 'config-changed') => {
            if (done) return;
            done = true;
            clearInterval(keepalive);
            clearInterval(regPoll);
            try { rmSync(readyReceiptPath, { force: true }); } catch {}
            stopWatch();
            console.log(JSON.stringify({ event: 'chamber-satellite-draining', machineId: cfg.machineId, generation: satellite.generation, reason }));
            await satellite.drain({ graceMs: cfg.drainGraceMs });
            await connector.close();
            resolveReload();
          };
          activeDrain = drainAll;
          const watchTargets = [cfgPath, ...(Array.isArray(cfg.watchFiles) ? cfg.watchFiles : [])];
          const stopWatch = watchConfigFiles(watchTargets, changedPath => {
            console.log(JSON.stringify({ event: 'chamber-satellite-config-changed', path: changedPath }));
            drainAll('config-changed');
          });
          if (terminating) drainAll('signal-during-startup');
        });
        activeDrain = null;
      }
    } finally {
      process.removeListener('SIGTERM', onSigTerm);
      process.removeListener('SIGINT', onSigInt);
    }
    return;
  }

  // Client subcommands talk to a containerized Chamber satellite through Gateway's local connector pipe.
  const pipePath = resolveClientPipe(flags, runtimeDir);
  const timeoutMs = parseOptionalInt(flags.timeout, 'timeout') ?? 30_000;
  const client = createChamberClient({
    pipePath,
    machineId: flags.machine || null,
    timeoutMs,
  });

  try {
    let output;
    switch (command) {
      case 'status':
      case 'health':
        output = await client.status();
        break;

      case 'probe':
        output = await client.probeAssets({
          ...(flags['root-id'] ? { rootId: flags['root-id'] } : {}),
          ...(flags.kind ? { kind: flags.kind } : {}),
          ...(flags['max-depth'] !== undefined ? { maxDepth: parseOptionalInt(flags['max-depth'], 'max-depth') } : {}),
        });
        break;

      case 'assets':
        output = await client.listAssets({
          ...(flags.kind ? { kind: flags.kind } : {}),
          ...(flags.repo ? { repo: flags.repo } : {}),
          ...(flags.status ? { status: flags.status } : {}),
        });
        break;

      case 'acquire':
        output = await client.acquireWorkspace({
          assetId: flags.asset || positional[1],
          ...(flags.id ? { workspaceId: flags.id } : {}),
          ...(flags.session ? { sessionId: flags.session } : {}),
          ...(flags.purpose ? { purpose: flags.purpose } : {}),
          ...(flags.ttl !== undefined ? { ttlSec: parseOptionalInt(flags.ttl, 'ttl') } : {}),
          ...(flags.image ? { image: flags.image } : {}),
          ...(flags.network ? { network: flags.network } : {}),
          readOnly: Boolean(flags['read-only']),
        });
        break;

      case 'workspaces':
        output = await client.listWorkspaces();
        break;

      case 'exec': {
        const workspaceId = flags.workspace || positional[1];
        const cmdIdx = flags.workspace ? 1 : 2;
        const cmd = flags.cmd || positional[cmdIdx];
        const extraArgs = positional.slice(flags.cmd ? cmdIdx : cmdIdx + 1);
        output = await client.exec(workspaceId, cmd, {
          args: extraArgs,
          ...(flags['exec-timeout'] !== undefined ? { timeoutMs: parseOptionalInt(flags['exec-timeout'], 'exec-timeout') } : {}),
        });
        break;
      }

      case 'cancel':
        output = await client.cancelExec(flags.workspace || positional[1]);
        break;

      case 'pr-plan':
        output = await client.prPlan(flags.workspace || positional[1], {
          ...(flags.base ? { baseBranch: flags.base } : {}),
          allowDirty: Boolean(flags['allow-dirty']),
        });
        break;

      case 'pr-publish':
        output = await client.prPublish(flags.workspace || positional[1], {
          title: flags.title,
          body: flags.body || '',
          ...(flags.base ? { baseBranch: flags.base } : {}),
          draft: Boolean(flags.draft),
          allowDirty: Boolean(flags['allow-dirty']),
        });
        break;

      case 'release':
        output = await client.releaseWorkspace(flags.workspace || positional[1], {
          ...(flags.reason ? { reason: flags.reason } : {}),
        });
        break;

      default:
        throw new Error(`Unknown chamber command: ${command}`);
    }
    console.log(JSON.stringify(output, null, 2));
  } finally {
    client.close();
  }
}

const isDirectRun = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  main().catch(err => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
