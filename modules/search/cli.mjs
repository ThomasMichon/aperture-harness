import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openStdioCommandCarrier } from '../gateway/carriers.mjs';
import { buildAuthCmdCleanEnv, waitForValidConfig, watchConfigFiles } from '../gateway/cli.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../gateway/connector.mjs';
import { assertValidNamespace } from '../gateway/ssh-config.mjs';
import { readVersionedState } from '../state-contract.mjs';
import { requestVaultToken } from '../vault/client.mjs';
import { createSearchClient } from './client.mjs';
import { buildSearchContainerSpec, loadSearchConfig, validateSearchConfig } from './protocol.mjs';
import { createSearchSatellite } from './satellite.mjs';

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

export async function resolveSearchGatewayAuth(cfgPath, authCfg, vaultCfg = null) {
  if (!authCfg || typeof authCfg !== 'object') {
    throw new Error('Search gateway.auth is required');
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
      throw new Error(`Vault refused Search Gateway token (${res?.code || 'unavailable'}): ${res?.error || 'no token'}`);
    }
    return { scheme, token: res.token };
  }
  if (authCfg.kind === 'token-file' || authCfg.tokenFile) {
    const p = resolve(dirname(cfgPath), authCfg.tokenFile);
    const token = readFileSync(p, 'utf8').trim();
    if (!token) throw new Error(`Empty Search Gateway token file: ${p}`);
    return { scheme, token };
  }
  if (authCfg.kind === 'command' && Array.isArray(authCfg.command) && authCfg.command.length) {
    const res = spawnSync(authCfg.command[0], authCfg.command.slice(1), {
      encoding: 'utf8',
      env: buildAuthCmdCleanEnv(),
      windowsHide: true,
      timeout: authCfg.timeoutMs || 15_000,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error(`Search auth command exited ${res.status}: ${(res.stderr || '').trim()}`);
    const token = (res.stdout || '').trim();
    if (!token) throw new Error('Search auth command produced empty token');
    return { scheme, token };
  }
  if (typeof authCfg.token === 'string' && authCfg.token.trim()) {
    return { scheme, token: authCfg.token.trim() };
  }
  throw new Error(`Unsupported Search gateway.auth configuration: ${JSON.stringify(Object.keys(authCfg))}`);
}

export async function main(argv = process.argv.slice(2)) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const runtimeDir = flags['runtime-dir'] || process.env.SWITCHFRAME_RUNTIME_DIR || null;

  if (!command || command === 'help' || command === '--help' || flags.help) {
    console.log(JSON.stringify({
      commands: [
        'serve --config <search.json> [--container-id <id>]',
        'container-spec --config-dir <host-dir> [--config-file <search.json>] [--name <name>] [--image <ref>] [--vault-runtime-dir <dir>] [--token-dir <dir>] [--corpus <host:container>]',
        'status | corpora | reindex [--corpus <id>] [--no-gateway] | query <text> [--mode hybrid|lexical|semantic] [--corpus <id>] [--limit <n>] | similar <docId> [--limit <n>] | clusters [--corpus <id>] [--max <n>]',
      ],
    }, null, 2));
    return;
  }

  if (command === 'container-spec') {
    const corpora = asArray(flags.corpus).map(raw => {
      const idx = raw.lastIndexOf(':');
      if (idx <= 0) throw new Error(`Invalid --corpus "${raw}": expected <hostPath>:<containerPath>`);
      return { source: raw.slice(0, idx), target: raw.slice(idx + 1) };
    });
    const spec = buildSearchContainerSpec({
      name: flags.name || 'aperture-search',
      image: flags.image || 'aperture-search:local',
      hostConfigDir: flags['config-dir'] || flags['host-config-dir'],
      configFileName: flags['config-file'] || 'search.json',
      containerConfigDir: flags['container-config-dir'] || '/etc/aperture-search',
      hostVaultRuntimeDir: flags['vault-runtime-dir'] || null,
      hostTokenDir: flags['token-dir'] || null,
      corpora,
      network: flags.network || null,
      restart: flags.restart || 'unless-stopped',
      containerId: flags['container-id'] || null,
    });
    console.log(JSON.stringify(spec, null, 2));
    return;
  }

  if (command === 'serve') {
    if (Array.isArray(flags.config)) {
      throw new Error('Duplicate --config flag passed to search serve (specify --config once)');
    }
    const cfgPath = typeof flags.config === 'string' && flags.config.trim() ? resolve(flags.config) : null;
    if (!cfgPath) throw new Error('Usage: search serve --config <search.json> [--container-id <id>]');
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
        let rawCfg;
        try {
          rawCfg = await waitForValidConfig({
            cfgPath,
            validate: doc => validateSearchConfig(doc),
            runtimeDir,
            appId: 'search-satellite',
            generation: parseOptionalInt(flags.generation, 'generation') ?? 1,
          });
        } catch (err) {
          if (terminating) break;
          throw err;
        }
        if (terminating || !rawCfg) break;

        const cfg = validateSearchConfig(rawCfg);
        const tokenWatch = cfg.gateway.auth?.tokenFile
          ? [resolve(dirname(cfgPath), cfg.gateway.auth.tokenFile)]
          : [];
        const watchTargets = [...new Set([cfgPath, ...tokenWatch, ...(Array.isArray(cfg.watchFiles) ? cfg.watchFiles : [])])];
        let reloadRequestedDuringStartup = false;
        let onConfigChanged = null;
        // Start watching BEFORE connector/satellite startup so edits made during startup are never lost.
        const stopWatch = watchConfigFiles(watchTargets, changedPath => {
          console.log(JSON.stringify({ event: 'search-satellite-config-changed', path: changedPath }));
          if (onConfigChanged) onConfigChanged('config-changed');
          else reloadRequestedDuringStartup = true;
        });

        let openCarrier = null;
        if (Array.isArray(cfg.gateway.carrierCommand) && cfg.gateway.carrierCommand.length) {
          openCarrier = async () => {
            const carrier = openStdioCommandCarrier(
              cfg.gateway.carrierCommand[0],
              cfg.gateway.carrierCommand.slice(1),
              { env: buildAuthCmdCleanEnv() },
            );
            await carrier.ready;
            return carrier;
          };
        }

        const connector = createGatewayConnector({
          machineId: cfg.machineId,
          endpoints: cfg.gateway.endpoints || [],
          openCarrier,
          getAuth: () => resolveSearchGatewayAuth(cfgPath, cfg.gateway.auth, cfg.vault || null),
          allowOfflineStart: true,
        });
        let satellite = null;
        try {
          await connector.start();
          satellite = createSearchSatellite({
            machineId: cfg.machineId,
            generation: parseOptionalInt(flags.generation, 'generation') ?? cfg.generation,
            containerId: containerId || cfg.containerId || null,
            connector,
            hubMachineId: cfg.gateway.hubMachineId || null,
            corpora: cfg.corpora,
            includeGatewayState: cfg.includeGatewayState,
            index: cfg.index,
            embeddings: cfg.embeddings,
            vault: cfg.vault || null,
            policy: cfg.policy || {},
            drainGraceMs: cfg.drainGraceMs,
            onError(err, ctx) {
              console.error(JSON.stringify({ event: 'search-satellite-error', ...ctx, code: err?.code || 'error', message: err?.message || String(err) }));
            },
          });
          await satellite.start();
        } catch (err) {
          stopWatch();
          try { await satellite?.drain({ graceMs: cfg.drainGraceMs }); } catch {}
          try { await connector.close(); } catch {}
          throw err;
        }

        const readyReceiptPath = '/tmp/aperture-satellite-ready.json';
        let lastAnnouncedRegId = null;
        let lastReceiptMs = 0;
        const syncRegistrationReceipt = () => {
          const rid = satellite.registrationId;
          if (satellite.registered && !satellite.draining && rid) {
            const nowMs = Date.now();
            if (rid !== lastAnnouncedRegId || nowMs - lastReceiptMs >= 1000) {
              const receipt = {
                event: 'search-satellite-registered',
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
          event: 'search-satellite-ready',
          machineId: cfg.machineId,
          generation: satellite.generation,
          containerId: containerId || cfg.containerId || null,
          corpora: cfg.corpora.map(c => c.id),
          embeddingMode: cfg.embeddings.mode,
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
            console.log(JSON.stringify({ event: 'search-satellite-draining', machineId: cfg.machineId, generation: satellite.generation, reason }));
            await satellite.drain({ graceMs: cfg.drainGraceMs });
            await connector.close();
            resolveReload();
          };
          activeDrain = drainAll;
          onConfigChanged = drainAll;
          if (terminating) drainAll('signal-during-startup');
          else if (reloadRequestedDuringStartup) drainAll('config-changed-during-startup');
        });
        activeDrain = null;
      }
    } finally {
      process.removeListener('SIGTERM', onSigTerm);
      process.removeListener('SIGINT', onSigInt);
    }
    return;
  }

  const pipePath = resolveClientPipe(flags, runtimeDir);
  const timeoutMs = parseOptionalInt(flags.timeout, 'timeout') ?? 30_000;
  const client = createSearchClient({ pipePath, machineId: flags.machine || null, timeoutMs });
  try {
    let out;
    if (command === 'status') {
      out = await client.status();
    } else if (command === 'corpora') {
      out = await client.corpora();
    } else if (command === 'reindex') {
      const corpusIds = asArray(flags.corpus);
      out = await client.reindex({
        corpusIds: corpusIds.length ? corpusIds : null,
        ...(flags['no-gateway'] ? { includeGateway: false } : {}),
      });
    } else if (command === 'query' || command === 'search') {
      const q = positional.slice(1).join(' ').trim() || (typeof flags.query === 'string' ? flags.query : '');
      if (!q) throw new Error('Usage: search query <text> [--mode hybrid|lexical|semantic] [--corpus <id>] [--limit <n>]');
      const corpusIds = asArray(flags.corpus);
      out = await client.search(q, {
        mode: flags.mode || 'hybrid',
        corpusIds: corpusIds.length ? corpusIds : null,
        limit: parseOptionalInt(flags.limit, 'limit') ?? 10,
        includeText: Boolean(flags['include-text']),
      });
    } else if (command === 'similar') {
      const docId = positional[1] || flags.doc;
      if (!docId) throw new Error('Usage: search similar <docId> [--corpus <id>] [--limit <n>]');
      const corpusIds = asArray(flags.corpus);
      out = await client.similar(docId, {
        corpusIds: corpusIds.length ? corpusIds : null,
        limit: parseOptionalInt(flags.limit, 'limit') ?? 5,
      });
    } else if (command === 'clusters') {
      out = await client.clusters({
        corpusId: typeof flags.corpus === 'string' ? flags.corpus : null,
        maxClusters: parseOptionalInt(flags.max, 'max') ?? 12,
        minSize: parseOptionalInt(flags['min-size'], 'min-size') ?? 1,
      });
    } else {
      throw new Error(`Unknown search command "${command}"`);
    }
    console.log(JSON.stringify(out, null, 2));
  } finally {
    client.close();
  }
}

const isEntrypoint = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  main().catch(err => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
