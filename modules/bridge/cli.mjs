import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { openStdioCommandCarrier } from '../gateway/carriers.mjs';
import { waitForValidConfig, watchConfigFiles } from '../gateway/cli.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../gateway/connector.mjs';
import { assertValidNamespace } from '../gateway/ssh-config.mjs';
import { readVersionedState } from '../state-contract.mjs';
import { requestVaultToken } from '../vault/client.mjs';
import { createBridgeClient } from './client.mjs';
import {
  buildBridgeContainerSpec, loadBridgeConfig, validateBridgeConfig,
} from './protocol.mjs';
import { createBridgeSatellite } from './satellite.mjs';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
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

function parseOptionalJson(raw, flagName) {
  if (raw === undefined || raw === null) return undefined;
  try { return JSON.parse(String(raw)); }
  catch (err) { throw new Error(`Invalid JSON for --${flagName}: ${err.message}`); }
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
export async function resolveBridgeGatewayAuth(cfgPath, authCfg, vaultCfg = null) {
  if (!authCfg || typeof authCfg !== 'object') {
    throw new Error('Bridge gateway.auth is required');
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
      throw new Error(`Vault refused Bridge Gateway token (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
    }
    return { scheme, token: res.token };
  }
  if (authCfg.kind === 'token-file' || authCfg.tokenFile) {
    const p = resolve(dirname(cfgPath), authCfg.tokenFile);
    const token = readFileSync(p, 'utf8').trim();
    if (!token) throw new Error(`Empty Bridge Gateway token file: ${p}`);
    return { scheme, token };
  }
  if (authCfg.kind === 'command' && Array.isArray(authCfg.command) && authCfg.command.length) {
    const res = spawnSync(authCfg.command[0], authCfg.command.slice(1), {
      encoding: 'utf8',
      windowsHide: true,
      timeout: authCfg.timeoutMs || 15_000,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error(`Bridge auth command exited ${res.status}: ${(res.stderr || '').trim()}`);
    const token = (res.stdout || '').trim();
    if (!token) throw new Error('Bridge auth command produced empty token');
    return { scheme, token };
  }
  if (typeof authCfg.token === 'string' && authCfg.token.trim()) {
    return { scheme, token: authCfg.token.trim() };
  }
  throw new Error(`Unsupported Bridge gateway.auth configuration: ${JSON.stringify(Object.keys(authCfg))}`);
}

export async function finishBridgeDrain(satellite, { graceMs, onIncomplete, waitForRetry = () => delay(1000) } = {}) {
  for (;;) {
    let result;
    try { result = await satellite.drain({ graceMs }); }
    catch (err) { result = { drained: false, code: err.code ?? 'drain-failed', message: err.message }; }
    if (result.drained) return result;
    onIncomplete?.(result);
    if (result.blocked) return result;
    graceMs = 0;
    await waitForRetry();
  }
}

export async function main(argv = process.argv.slice(2)) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const runtimeDir = flags['runtime-dir'] || process.env.SWITCHFRAME_RUNTIME_DIR || null;

  if (!command || command === 'help' || command === '--help' || flags.help) {
    console.log(JSON.stringify({
      commands: [
        'serve --config <bridge.json> [--container-id <id>]',
        'container-spec --config-dir <host-dir> [--config-file <bridge.json>] [--name <name>] [--image <ref>] [--vault-runtime-dir <dir>] [--token-dir <dir>] [--workspace <host:container[:ro]>]',
        'status | sessions | create | send | read | cancel | stop | message | ask | dispatch-poll | handoff-create | handoff-resume',
      ],
    }, null, 2));
    return;
  }

  if (command === 'container-spec') {
    const workspaces = asArray(flags.workspace).map(raw => {
      const parts = raw.split(':');
      if (parts.length < 2) throw new Error(`Invalid --workspace "${raw}": expected <hostPath>:<containerPath>[:ro]`);
      const isRo = parts[parts.length - 1] === 'ro';
      const target = isRo ? parts[parts.length - 2] : parts[parts.length - 1];
      const source = parts.slice(0, isRo ? -2 : -1).join(':');
      return { source, target, readOnly: isRo };
    });
    const spec = buildBridgeContainerSpec({
      name: flags.name || 'aperture-bridge',
      image: flags.image || 'aperture-bridge:local',
      hostConfigDir: flags['config-dir'] || flags['host-config-dir'],
      configFileName: flags['config-file'] || 'bridge.json',
      containerConfigDir: flags['container-config-dir'] || '/etc/aperture-bridge',
      hostVaultRuntimeDir: flags['vault-runtime-dir'] || null,
      hostTokenDir: flags['token-dir'] || null,
      workspaces,
      network: flags.network || null,
      restart: flags.restart || 'unless-stopped',
      containerId: flags['container-id'] || null,
    });
    console.log(JSON.stringify(spec, null, 2));
    return;
  }

  if (command === 'serve') {
    if (Array.isArray(flags.config)) {
      throw new Error('Duplicate --config flag passed to bridge serve (specify --config once)');
    }
    const cfgPath = typeof flags.config === 'string' && flags.config.trim() ? resolve(flags.config) : null;
    if (!cfgPath) throw new Error('Usage: bridge serve --config <bridge.json> [--container-id <id>]');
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
          validate: doc => validateBridgeConfig(doc),
          runtimeDir,
          appId: 'bridge-satellite',
          generation: parseOptionalInt(flags.generation, 'generation') ?? 1,
        });
        if (terminating || !rawCfg) break;

        const cfg = loadBridgeConfig(cfgPath);
        let openCarrier = null;
        if (Array.isArray(cfg.gateway.carrierCommand) && cfg.gateway.carrierCommand.length) {
          openCarrier = () => openStdioCommandCarrier(cfg.gateway.carrierCommand[0], cfg.gateway.carrierCommand.slice(1));
        }

        const connector = createGatewayConnector({
          machineId: cfg.machineId,
          endpoints: cfg.gateway.endpoints || [],
          openCarrier,
          getAuth: () => resolveBridgeGatewayAuth(cfgPath, cfg.gateway.auth, cfg.vault || null),
          allowOfflineStart: true,
        });
        await connector.start();

        const satellite = createBridgeSatellite({
          machineId: cfg.machineId,
          generation: parseOptionalInt(flags.generation, 'generation') ?? cfg.generation,
          containerId: containerId || cfg.containerId || null,
          connector,
          hubMachineId: cfg.gateway.hubMachineId || null,
          backends: cfg.backends,
          defaultBackend: cfg.defaultBackend || null,
          capabilities: cfg.capabilities || [],
          dispatch: cfg.dispatch || {},
          policy: cfg.policy || {},
          drainGraceMs: cfg.drainGraceMs,
          onError(err, ctx) {
            console.error(JSON.stringify({ event: 'bridge-satellite-error', ...ctx, code: err?.code || 'error', message: err?.message || String(err) }));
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
                event: 'bridge-satellite-registered',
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
          event: 'bridge-satellite-ready',
          machineId: cfg.machineId,
          generation: satellite.generation,
          containerId: containerId || cfg.containerId || null,
          backends: satellite.registry.list().map(b => b.name),
          registered: satellite.registered,
          stateless: true,
        }));

        await new Promise(resolveReload => {
          let done = false;
          // Keep the Node event loop alive during offline-start / auth-recovery standby until drained.
          const keepalive = setInterval(() => {}, 60_000);
          const drainAll = async (reason = 'config-changed') => {
            if (done) return;
            done = true;
            clearInterval(regPoll);
            try { rmSync(readyReceiptPath, { force: true }); } catch {}
            stopWatch();
            console.log(JSON.stringify({ event: 'bridge-satellite-draining', machineId: cfg.machineId, generation: satellite.generation, reason }));
            const result = await finishBridgeDrain(satellite, {
              graceMs: cfg.drainGraceMs,
              onIncomplete: result => console.warn(JSON.stringify({
                event: 'bridge-satellite-drain-incomplete', machineId: cfg.machineId, generation: satellite.generation, ...result,
              })),
            });
            if (!result.drained) {
              terminating = true;
              process.exitCode = 1;
            }
            try { await connector.close(); }
            catch (err) {
              console.warn(JSON.stringify({ event: 'bridge-satellite-disconnect-failed', machineId: cfg.machineId, message: err.message }));
            }
            finally {
              clearInterval(keepalive);
              resolveReload();
            }
          };
          activeDrain = drainAll;
          const watchTargets = [cfgPath, ...(Array.isArray(cfg.watchFiles) ? cfg.watchFiles : [])];
          const stopWatch = watchConfigFiles(watchTargets, changedPath => {
            console.log(JSON.stringify({ event: 'bridge-satellite-config-changed', path: changedPath }));
            drainAll('config-changed');
          });
          // Honor SIGTERM/SIGINT received while connector.start() or satellite.start() was still running.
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

  // Client subcommands talk to a containerized Bridge satellite through Gateway's local connector pipe.
  const pipePath = resolveClientPipe(flags, runtimeDir);
  const timeoutMs = parseOptionalInt(flags.timeout, 'timeout') ?? 30_000;
  const client = createBridgeClient({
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

      case 'sessions':
        output = await client.listSessions({
          ...(flags['filter-machine'] ? { machineId: flags['filter-machine'] } : {}),
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags.owner ? { owner: flags.owner } : {}),
          ...(flags.limit !== undefined ? { limit: parseOptionalInt(flags.limit, 'limit') } : {}),
          ...(flags.offset !== undefined ? { offset: parseOptionalInt(flags.offset, 'offset') } : {}),
        });
        break;

      case 'create':
        output = await client.createSession({
          ...(flags.id ? { sessionId: flags.id } : {}),
          ...(flags.backend ? { backend: flags.backend } : {}),
          ...(flags.title !== undefined ? { title: flags.title } : {}),
          ...(flags['worktree-asset'] ? { worktreeAssetId: flags['worktree-asset'] } : {}),
          ...(flags['metadata-json'] ? { metadata: parseOptionalJson(flags['metadata-json'], 'metadata-json') } : {}),
        });
        break;

      case 'send': {
        const sessionId = flags.session || positional[1];
        const prompt = flags.prompt || positional[2];
        output = await client.send(sessionId, prompt, {
          wait: flags['no-wait'] ? false : true,
          ...(flags['turn-timeout'] !== undefined ? { timeoutMs: parseOptionalInt(flags['turn-timeout'], 'turn-timeout') } : {}),
          ...(flags['metadata-json'] ? { metadata: parseOptionalJson(flags['metadata-json'], 'metadata-json') } : {}),
        });
        break;
      }

      case 'read': {
        const sessionId = flags.session || positional[1];
        output = await client.read(sessionId, {
          ...(flags['since-seq'] !== undefined ? { sinceSeq: parseOptionalInt(flags['since-seq'], 'since-seq') } : {}),
          ...(flags.limit !== undefined ? { limit: parseOptionalInt(flags.limit, 'limit') } : {}),
        });
        break;
      }

      case 'cancel': {
        const sessionId = flags.session || positional[1];
        output = await client.cancel(sessionId);
        break;
      }

      case 'stop': {
        const sessionId = flags.session || positional[1];
        output = await client.stopSession(sessionId, {
          suspend: Boolean(flags.suspend),
          ...(flags.reason ? { reason: flags.reason } : {}),
        });
        break;
      }

      case 'message': {
        const targetSessionId = flags.to || positional[1];
        const message = flags.message || positional[2];
        output = await client.sendMessage({
          targetSessionId,
          message,
          ...(flags.from ? { fromSessionId: flags.from } : {}),
          wait: flags['no-wait'] ? false : true,
          ...(flags['turn-timeout'] !== undefined ? { timeoutMs: parseOptionalInt(flags['turn-timeout'], 'turn-timeout') } : {}),
        });
        break;
      }

      case 'ask': {
        const targetSessionId = flags.to || positional[1];
        const question = flags.question || flags.message || positional[2];
        output = await client.ask({
          targetSessionId,
          question,
          ...(flags.title ? { title: flags.title } : {}),
          ...(flags.from ? { fromSessionId: flags.from } : {}),
          ...(flags['idempotency-key'] ? { idempotencyKey: flags['idempotency-key'] } : {}),
          ...(flags['turn-timeout'] !== undefined ? { timeoutMs: parseOptionalInt(flags['turn-timeout'], 'turn-timeout') } : {}),
        });
        break;
      }

      case 'dispatch-poll':
        output = await client.pollDispatch({
          ...(flags.limit !== undefined ? { limit: parseOptionalInt(flags.limit, 'limit') } : {}),
        });
        break;

      case 'handoff-create':
        output = await client.createHandoff({
          ...(flags.id ? { handoffId: flags.id } : {}),
          ...(flags.session ? { sourceSessionId: flags.session } : {}),
          ...(flags.title ? { title: flags.title } : {}),
          ...(flags.summary ? { summary: flags.summary } : {}),
          ...(flags['next-steps'] ? { nextSteps: flags['next-steps'] } : {}),
          ...(flags['target-machine'] ? { targetMachineId: flags['target-machine'] } : {}),
          ...(flags['worktree-asset'] ? { worktreeAssetId: flags['worktree-asset'] } : {}),
          ...(flags.ttl !== undefined ? { ttlSec: parseOptionalInt(flags.ttl, 'ttl') } : {}),
          closeSource: Boolean(flags['close-source']),
          suspendSource: Boolean(flags['suspend-source']),
        });
        break;

      case 'handoff-resume': {
        const handoffId = flags.id || positional[1];
        output = await client.resumeHandoff(handoffId, {
          ...(flags.session ? { sessionId: flags.session } : {}),
          ...(flags.backend ? { backend: flags.backend } : {}),
          ...(flags.title ? { title: flags.title } : {}),
          ...(flags['initial-prompt'] ? { initialPrompt: flags['initial-prompt'] } : {}),
        });
        break;
      }

      default:
        throw new Error(`Unknown bridge command: ${command}`);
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
