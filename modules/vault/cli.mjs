import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, watch, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readVersionedState } from '../state-contract.mjs';
import {
  activeVaultPointerPath, authorizeTarget, evictVaultCache, getVaultStatus,
  isGatewayTransportRequested, listVaultProviders, requestVaultToken,
} from './client.mjs';
import { createVaultMcpProxy } from './mcp-proxy.mjs';
import {
  VAULT_SCHEMA_VERSION, defaultVaultConfigPath, defaultVaultPipe, defaultVaultRuntimeDir,
  loadVaultConfig, redactVaultObject, removeVaultBinding, upsertVaultBinding,
} from './policy.mjs';
import { createVaultRelay } from './relay.mjs';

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

function asArray(val) {
  if (val === undefined || val === null || val === false) return [];
  if (Array.isArray(val)) return val.flatMap(v => String(v).split(',')).map(s => s.trim()).filter(Boolean);
  return String(val).split(',').map(s => s.trim()).filter(Boolean);
}

export function parseBoolFlag(val, flagName) {
  if (val === undefined || val === null) return false;
  if (val === true) return true;
  if (val === false) return false;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  throw new Error(`Invalid boolean value for --${flagName}: "${val}"`);
}

function parseParamFlags(val) {
  const out = {};
  const list = Array.isArray(val) ? val : (val !== undefined && val !== true ? [val] : []);
  for (const item of list) {
    const s = String(item);
    const eq = s.indexOf('=');
    if (eq <= 0) throw new Error(`Invalid --param "${s}": expected key=value`);
    const k = s.slice(0, eq).trim();
    const v = s.slice(eq + 1);
    if (k === 'args') {
      out.args = Array.isArray(out.args) ? [...out.args, v] : [v];
    } else {
      out[k] = v;
    }
  }
  return out;
}

function atomicWriteJson(targetPath, obj, mode = 0o600) {
  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirSt = lstatSync(dir, { throwIfNoEntry: false });
  if (dirSt?.isSymbolicLink()) throw new Error(`Refusing symlink directory: ${dir}`);
  const tgtSt = lstatSync(targetPath, { throwIfNoEntry: false });
  if (tgtSt?.isSymbolicLink()) throw new Error(`Refusing symlink target: ${targetPath}`);
  const tmp = `${targetPath}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`;
  try {
    writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode, flag: 'wx' });
    let lastErr;
    for (let i = 0; i < 8; i++) {
      try { renameSync(tmp, targetPath); return; }
      catch (err) { lastErr = err; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25); }
    }
    throw lastErr;
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

function writePeerHeartbeat(runtimeDir, appId, generation, status, extra = {}) {
  if (!runtimeDir) return;
  const peerPath = join(runtimeDir, 'peers', `${appId}-gen${generation}.json`);
  atomicWriteJson(peerPath, {
    appId,
    generation,
    pid: process.pid,
    status,
    observedAt: new Date().toISOString(),
    ...extra,
  });
}

function watchSwitchframeGeneration(selectionFile, generation, { onSelected = null, onRetired = null, intervalMs = 500 } = {}) {
  if (!selectionFile) return null;
  let seenSelfActive = false;
  let retiredFired = false;
  const check = () => {
    if (retiredFired || !existsSync(selectionFile)) return;
    try {
      const cur = readVersionedState(selectionFile, { label: selectionFile });
      const curGen = Number(cur.generation);
      if (!Number.isSafeInteger(curGen)) return;
      if (curGen === generation) {
        if (!seenSelfActive) {
          onSelected?.();
          seenSelfActive = true;
        }
        return;
      }
      if (curGen > generation || (seenSelfActive && curGen !== generation)) {
        retiredFired = true;
        clearInterval(timer);
        onRetired?.();
      }
    } catch { /* Retry next tick. */ }
  };
  const timer = setInterval(check, intervalMs);
  timer.unref();
  check();
  return timer;
}

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const configPath = typeof flags.config === 'string' ? flags.config : defaultVaultConfigPath();
  const runtimeDir = typeof flags['runtime-dir'] === 'string' ? flags['runtime-dir'] : defaultVaultRuntimeDir();
  const selectionFile = typeof flags['selection-file'] === 'string' ? flags['selection-file'] : null;
  const generation = flags.generation !== undefined ? Number(flags.generation) : 1;
  if (!Number.isSafeInteger(generation) || generation < 1) {
    throw new Error(`Invalid --generation value: ${flags.generation}`);
  }
  const pipeOpt = typeof flags.pipe === 'string' ? flags.pipe : null;
  const relayScope = typeof flags['relay-scope'] === 'string'
    ? flags['relay-scope']
    : (command === 'serve' && typeof flags.scope === 'string' ? flags.scope : 'default');
  const clientTransportOpts = {
    pipePath: pipeOpt,
    runtimeDir,
    scopeKey: relayScope,
    ...(typeof flags['gateway-pipe'] === 'string' ? { gatewayPipePath: flags['gateway-pipe'] } : {}),
    ...(typeof flags['gateway-namespace'] === 'string' ? { gatewayNamespace: flags['gateway-namespace'] } : {}),
    ...(typeof flags['gateway-machine'] === 'string' ? { gatewayMachine: flags['gateway-machine'] } : {}),
    ...(typeof flags['gateway-role'] === 'string' ? { gatewayRole: flags['gateway-role'] } : {}),
    ...(typeof flags['gateway-runtime-dir'] === 'string' ? { gatewayRuntimeDir: flags['gateway-runtime-dir'] } : {}),
  };

  if (!command || command === 'help' || command === '--help' || flags.help) {
    console.log([
      'Aperture Vault — Thin Host Auth Relay & Containerized MCP Proxy',
      '',
      'Commands:',
      '  vault serve [--config <vault.json>] [--pipe <pipe>] [--runtime-dir <dir>] [--generation <n>]',
      '  vault status [--pipe <pipe>] [--config <vault.json>]',
      '  vault providers [--pipe <pipe>]',
      '  vault bind --id <id> --provider <name> [--host <h>] [--audience <a>] [--scope <s>] [--header <h>] [--scheme <s>] [--account <a>] [--max-ttl <sec>] [--param k=v]',
      '  vault unbind --id <id> [--config <vault.json>]',
      '  vault token [--binding <id>] [--url <https://...>] [--audience <a>] [--scope <s>] [--raw] [--no-cache]',
      '  vault authorize --url <https://...> [--binding <id>] [--audience <a>] [--scope <s>]',
      '  vault evict [--binding <id>]',
      '  vault mcp-proxy --upstream <https://...> [--binding <id>] [--listen <host:port>] [--pipe <pipe>] [--audience <a>]',
    ].join('\n'));
    return;
  }

  if (command === 'serve') {
    const scopeKey = relayScope;
    const pipePath = pipeOpt || defaultVaultPipe(scopeKey, runtimeDir, generation);
    const relay = createVaultRelay({
      configPath,
      pipePath,
      runtimeDir,
      scopeKey,
      generation,
      externalProvidersConfigPath: typeof flags['providers-config'] === 'string' ? flags['providers-config'] : null,
      switchframeConfigPath: typeof flags['switchframe-config'] === 'string' ? flags['switchframe-config'] : null,
    });
    await relay.listen();

    const publishActivePointer = () => {
      if (!runtimeDir) return;
      const socketName = process.platform !== 'win32' && dirname(resolve(pipePath)) === resolve(runtimeDir)
        ? basename(pipePath)
        : null;
      atomicWriteJson(activeVaultPointerPath(runtimeDir, scopeKey), {
        schemaVersion: VAULT_SCHEMA_VERSION,
        scope: scopeKey,
        generation,
        pipePath,
        ...(socketName ? { socketName } : {}),
        configPath,
        pid: process.pid,
        updatedAt: new Date().toISOString(),
      });
    };
    // Standalone (no Switchframe selectionFile): publish immediately.
    // Under Switchframe peer-restart: publish ONLY once selectionFile selects this generation!
    if (!selectionFile) publishActivePointer();
    writePeerHeartbeat(runtimeDir, 'vault-relay', generation, 'ready', { scope: scopeKey, pipePath, configPath });
    console.log(JSON.stringify({ event: 'vault-relay-listening', scope: scopeKey, generation, pipePath, configPath }));

    const cfgDir = dirname(resolve(configPath));
    const watchers = [];
    if (existsSync(cfgDir)) {
      try {
        const w = watch(cfgDir, { persistent: false }, () => { relay.reload(); });
        w.on('error', () => {});
        watchers.push(w);
      } catch {}
    }

    let terminating = false;
    const shutdown = async reason => {
      if (terminating) return;
      terminating = true;
      for (const w of watchers) { try { w.close(); } catch {} }
      await relay.close({ drainGraceMs: 10_000 });
      writePeerHeartbeat(runtimeDir, 'vault-relay', generation, 'retired', { reason });
      process.exit(0);
    };
    watchSwitchframeGeneration(selectionFile, generation, {
      onSelected: publishActivePointer,
      onRetired: () => { shutdown('generation-retired'); },
    });
    process.on('SIGTERM', () => { shutdown('sigterm'); });
    process.on('SIGINT', () => { shutdown('sigint'); });
    await new Promise(() => {});
    return;
  }

  if (command === 'status') {
    const res = await getVaultStatus(clientTransportOpts);
    if (!res.ok) {
      const cfg = loadVaultConfig(configPath);
      console.log(JSON.stringify({
        ok: false,
        relay: res,
        localConfigPath: configPath,
        localBindings: Object.keys(cfg.bindings || {}).sort(),
      }, null, 2));
      process.exitCode = 1;
      return;
    }
    console.log(JSON.stringify(redactVaultObject(res), null, 2));
    return;
  }

  if (command === 'providers') {
    const res = await listVaultProviders(clientTransportOpts);
    if (res.ok) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (isGatewayTransportRequested(clientTransportOpts)) {
      console.error(JSON.stringify(res, null, 2));
      process.exitCode = 1;
      return;
    }
    // Offline fallback: enumerate local provider registry directly without requiring the daemon.
    const localRelay = createVaultRelay({ configPath, runtimeDir, scopeKey: relayScope });
    console.log(JSON.stringify(await localRelay.handleRequest({ op: 'providers' }), null, 2));
    return;
  }

  if (command === 'bind') {
    const id = typeof flags.id === 'string' ? flags.id : positional[1];
    const provider = typeof flags.provider === 'string' ? flags.provider : null;
    if (!id || !provider) {
      throw new Error('Usage: vault bind --id <id> --provider <name> [--host <host>] [--audience <aud>]');
    }
    const saved = upsertVaultBinding(configPath, {
      id,
      provider,
      allowedHosts: asArray(flags.host),
      allowedPathPrefixes: asArray(flags['path-prefix']),
      allowedAudiences: asArray(flags.audience),
      allowedScopes: asArray(flags.scope),
      ...(typeof flags.header === 'string' ? { headerName: flags.header } : {}),
      ...(typeof flags.scheme === 'string' ? { scheme: flags.scheme } : {}),
      ...(typeof flags.account === 'string' ? { account: flags.account } : {}),
      ...(flags['max-ttl'] !== undefined ? { maxTtlSec: Number(flags['max-ttl']) } : {}),
      ...(flags['allow-insecure-loopback'] !== undefined
        ? { allowInsecureLoopback: parseBoolFlag(flags['allow-insecure-loopback'], 'allow-insecure-loopback') }
        : {}),
      ...(flags['allow-reusable'] !== undefined
        ? { allowReusable: parseBoolFlag(flags['allow-reusable'], 'allow-reusable') }
        : {}),
      params: parseParamFlags(flags.param),
    });
    console.log(JSON.stringify({ event: 'vault-bound', configPath, binding: redactVaultObject(saved) }, null, 2));
    return;
  }

  if (command === 'unbind') {
    const id = typeof flags.id === 'string' ? flags.id : positional[1];
    if (!id) throw new Error('Usage: vault unbind --id <id>');
    const res = removeVaultBinding(configPath, id);
    console.log(JSON.stringify({ event: 'vault-unbound', configPath, ...res }, null, 2));
    return;
  }

  if (command === 'token' || command === 'authorize') {
    const req = {
      bindingId: typeof flags.binding === 'string' ? flags.binding : null,
      targetUrl: typeof flags.url === 'string' ? flags.url : null,
      audience: typeof flags.audience === 'string' ? flags.audience : null,
      scopes: asArray(flags.scope),
      account: typeof flags.account === 'string' ? flags.account : null,
      noCache: parseBoolFlag(flags['no-cache'], 'no-cache'),
    };
    const fn = command === 'authorize' ? authorizeTarget : requestVaultToken;
    const res = await fn(req, clientTransportOpts);
    if (!res.ok) {
      console.error(JSON.stringify(res, null, 2));
      process.exitCode = 1;
      return;
    }
    if (flags.raw) {
      process.stdout.write(`${command === 'authorize' ? res.authorization : res.token}\n`);
      return;
    }
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (command === 'evict') {
    const res = await evictVaultCache({ bindingId: typeof flags.binding === 'string' ? flags.binding : null }, clientTransportOpts);
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (command === 'mcp-proxy') {
    const upstreamUrl = typeof flags.upstream === 'string' ? flags.upstream : null;
    if (!upstreamUrl) throw new Error('Usage: vault mcp-proxy --upstream <https://...> [--binding <id>] [--socket <path> | --listen <host:port> --ingress-token-file <file>] [--pipe <pipe>]');
    const socketOpt = typeof flags.socket === 'string' ? flags.socket : null;
    let ingressToken = null;
    if (typeof flags['ingress-token-file'] === 'string') {
      ingressToken = readFileSync(resolve(flags['ingress-token-file']), 'utf8').trim();
    }
    const proxy = createVaultMcpProxy({
      upstreamUrl,
      bindingId: typeof flags.binding === 'string' ? flags.binding : null,
      audience: typeof flags.audience === 'string' ? flags.audience : null,
      scopes: asArray(flags.scope),
      account: typeof flags.account === 'string' ? flags.account : null,
      pipePath: pipeOpt,
      runtimeDir,
      scopeKey: relayScope,
      ingressToken,
      allowInsecureLoopback: parseBoolFlag(flags['allow-insecure-loopback'], 'allow-insecure-loopback'),
    });
    let addr;
    if (socketOpt) {
      addr = await proxy.listen(socketOpt);
      console.log(JSON.stringify({ event: 'vault-mcp-proxy-listening', socket: socketOpt, upstreamUrl, bindingId: flags.binding || null }));
    } else {
      const listenSpec = typeof flags.listen === 'string' ? flags.listen : '127.0.0.1:8798';
      const lastColon = listenSpec.lastIndexOf(':');
      const host = lastColon > 0 ? listenSpec.slice(0, lastColon) : '127.0.0.1';
      const port = lastColon > 0 ? Number(listenSpec.slice(lastColon + 1)) : Number(listenSpec);
      addr = await proxy.listen(port, host);
      console.log(JSON.stringify({ event: 'vault-mcp-proxy-listening', host: addr.address, port: addr.port, upstreamUrl, bindingId: flags.binding || null }));
    }
    const shutdown = async () => { await proxy.close(); process.exit(0); };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
    await new Promise(() => {});
    return;
  }

  throw new Error(`Unknown vault command: "${command}"`);
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  main(process.argv.slice(2)).catch(err => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
