import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  adminKeyPaths, assertValidAdminTarget, assertValidPrincipal, defaultAdminKeyDir,
  defaultGrantCacheDir, initAdminKey, initAdminKeyDirect, readCachedAdminGrant,
  requestAdminGrant, revokeCachedAdminGrants,
} from './admin-broker.mjs';
import {
  createJwtVerifier, createStaticTokenVerifier, generateAdminKeyPair, signAdminGrant,
} from './auth.mjs';
import { createGatewayConnector, defaultConnectorPipe } from './connector.mjs';
import { assertValidName } from './protocol.mjs';
import { createGatewayHub } from './server.mjs';
import { openPipeStream, registerDualTierSshProviders, sendLocalGatewayIpc } from './ssh-bridge.mjs';
import { assertValidNamespace, emitSshConfigFragments, scanExternalSshAliases } from './ssh-config.mjs';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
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

function readJsonFile(filePath) {
  return JSON.parse(readFileSync(filePath, 'utf8'));
}

function parseOptionalBool(val, flagName) {
  if (val === undefined) return null;
  if (val === true) return true;
  if (val === false) return false;
  const s = String(val).trim().toLowerCase();
  if (['1', 'true', 'yes'].includes(s)) return true;
  if (['0', 'false', 'no'].includes(s)) return false;
  throw new Error(`Invalid boolean value for --${flagName}: "${val}"`);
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

// Switchframe peer-restart lifecycle watcher:
// - Keeps polling even if selectionFile doesn't exist yet at initial Gen 1 boot.
// - Never prematurely retires Gen N+1 while selectionFile still reports Gen N!
// - Retires only when a newer generation (> generation) is selected, OR after seeing
//   itself active and then observing a rollback/switch to a different generation.
export function watchSwitchframeGeneration(selectionFile, generation, onRetired, { intervalMs = 500 } = {}) {
  if (!selectionFile) return null;
  let seenSelfActive = false;
  let fired = false;
  const check = () => {
    if (fired || !existsSync(selectionFile)) return;
    try {
      const cur = readJsonFile(selectionFile);
      const curGen = Number(cur.generation);
      if (!Number.isSafeInteger(curGen)) return;
      if (curGen === generation) {
        seenSelfActive = true;
        return;
      }
      if (curGen > generation || (seenSelfActive && curGen !== generation)) {
        fired = true;
        clearInterval(timer);
        onRetired();
      }
    } catch { /* Retry next tick. */ }
  };
  const timer = setInterval(check, intervalMs);
  timer.unref();
  return timer;
}

function resolveClientPipe(flags, runtimeDir) {
  if (flags.pipe) return flags.pipe;
  const ns = flags.namespace ? assertValidNamespace(flags.namespace) : null;
  if (runtimeDir) {
    // Strict namespace isolation: when --namespace is supplied, NEVER fall back to another
    // namespace's active-connector.json (prevents cross-harness SSH/grant leakage!).
    const activePtr = ns
      ? join(runtimeDir, `active-connector-${ns}.json`)
      : join(runtimeDir, 'active-connector.json');
    if (existsSync(activePtr)) {
      try {
        const info = readJsonFile(activePtr);
        if (ns && info.namespace !== ns) {
          throw new Error(`Namespace mismatch in ${activePtr}`);
        }
        if (typeof info.pipePath === 'string' && info.pipePath) return info.pipePath;
      } catch { /* Fall through to deterministic namespaced pipe name. */ }
    }
  }
  const baseScope = flags['local-machine'] || 'local';
  return defaultConnectorPipe(ns ? `${ns}:${baseScope}` : baseScope, runtimeDir);
}

function buildVerifierFromConfig(authCfg) {
  if (!authCfg || authCfg.scheme === 'static-tokens') {
    return createStaticTokenVerifier(authCfg?.tokens || {});
  }
  if (authCfg.scheme === 'jwt') {
    const pem = authCfg.publicKeyPem || readFileSync(authCfg.publicKeyPath, 'utf8');
    return createJwtVerifier({ ...authCfg, publicKeyPem: pem });
  }
  throw new Error(`Unsupported auth scheme: ${authCfg.scheme}`);
}

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const dataDir = flags['data-dir'] || null;
  const runtimeDir = flags['runtime-dir'] || null;
  const selectionFile = flags['selection-file'] || null;
  const generation = flags.generation !== undefined ? Number(flags.generation) : 1;
  if (!Number.isSafeInteger(generation) || generation < 1) {
    throw new Error(`Invalid --generation value: ${flags.generation}`);
  }

  if (command === 'serve') {
    const cfgPath = flags.config || (dataDir ? join(dataDir, 'gateway-hub.json') : null);
    if (!cfgPath || !existsSync(cfgPath)) throw new Error('Usage: gateway serve --config <gateway-hub.json>');
    const cfg = readJsonFile(cfgPath);
    const hub = createGatewayHub({
      verifyAuth: buildVerifierFromConfig(cfg.auth),
      heartbeatTimeoutMs: cfg.heartbeatTimeoutMs ?? 90_000,
      path: cfg.path || '/gw',
    });
    const addr = await hub.listen(cfg.port ?? 0, cfg.host || '127.0.0.1');
    writePeerHeartbeat(runtimeDir, 'gateway-hub', generation, 'ready', { host: addr.address, port: addr.port });
    console.log(JSON.stringify({ event: 'gateway-hub-listening', host: addr.address, port: addr.port, path: cfg.path || '/gw' }));

    let retiring = false;
    const retire = () => {
      if (retiring) return;
      retiring = true;
      writePeerHeartbeat(runtimeDir, 'gateway-hub', generation, 'retired');
      hub.close().then(() => process.exit(0));
    };
    watchSwitchframeGeneration(selectionFile, generation, retire);
    process.on('SIGTERM', retire);
    process.on('SIGINT', retire);
    return;
  }

  if (command === 'connect') {
    const cfgPath = flags.config || (dataDir ? join(dataDir, 'gateway-connector.json') : null);
    if (!cfgPath || !existsSync(cfgPath)) {
      writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'degraded', { reason: 'awaiting-config' });
      throw new Error('Usage: gateway connect --config <gateway-connector.json>');
    }
    const cfg = readJsonFile(cfgPath);
    const ns = flags.namespace || cfg.namespace ? assertValidNamespace(flags.namespace || cfg.namespace) : null;
    const pipeScope = ns ? `${ns}:${cfg.machineId}` : cfg.machineId;
    // Generation- and namespace-scoped pipe prevents collisions during peer-restart AND parallel harnesses!
    const pipePath = cfg.pipePath || defaultConnectorPipe(pipeScope, runtimeDir, generation);
    const drainGraceMs = Number.isSafeInteger(cfg.drainGraceSec) ? cfg.drainGraceSec * 1000 : 15_000;
    const connector = createGatewayConnector({
      machineId: cfg.machineId,
      endpoints: cfg.endpoints,
      auth: cfg.auth,
      pipePath,
      allowOfflineStart: true,
    });
    await connector.start();
    if (cfg.ssh) {
      await registerDualTierSshProviders(connector, {
        machineId: cfg.machineId,
        generation,
        userTarget: cfg.ssh.userPort ? { port: cfg.ssh.userPort } : null,
        adminTarget: cfg.ssh.adminPort ? { port: cfg.ssh.adminPort } : null,
        trustedAdminKeys: cfg.ssh.trustedAdminKeys || {},
        allowWildcardTarget: Boolean(cfg.ssh.allowWildcardTarget),
      });
    }
    if (runtimeDir) {
      const ptrInfo = {
        machineId: cfg.machineId,
        namespace: ns,
        generation,
        pid: process.pid,
        pipePath,
        updatedAt: new Date().toISOString(),
      };
      if (ns) atomicWriteJson(join(runtimeDir, `active-connector-${ns}.json`), ptrInfo);
      else atomicWriteJson(join(runtimeDir, 'active-connector.json'), ptrInfo);
    }
    writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'ready', { pipePath, machineId: cfg.machineId, namespace: ns });
    console.log(JSON.stringify({ event: 'gateway-connector-ready', machineId: cfg.machineId, namespace: ns, generation, pipePath, endpoint: connector.endpoint }));

    let retiring = false;
    const retire = () => {
      if (retiring) return;
      retiring = true;
      writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'draining', { pipePath, activeStreams: connector.activeStreamCount });
      connector.drain({ graceMs: drainGraceMs }).then(() => {
        writePeerHeartbeat(runtimeDir, 'gateway-connector', generation, 'retired', { pipePath });
        process.exit(0);
      });
    };
    watchSwitchframeGeneration(selectionFile, generation, retire);
    process.on('SIGTERM', retire);
    process.on('SIGINT', retire);
    return;
  }

  if (command === 'status' || command === 'discover') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const req = command === 'status'
      ? { cmd: 'status' }
      : { cmd: 'discover', filter: { ...(flags.service ? { service: flags.service } : {}), ...(flags.role ? { role: flags.role } : {}), ...(flags.machine ? { machineId: flags.machine } : {}) } };
    console.log(JSON.stringify(await sendLocalGatewayIpc(pipePath, req)));
    return;
  }

  if (command === 'proxy-ssh') {
    const pipePath = resolveClientPipe(flags, runtimeDir);
    const targetMachine = flags.machine || positional[1];
    const role = flags.role || 'user';
    const ns = flags.namespace ? assertValidNamespace(flags.namespace) : 'default';
    if (!targetMachine) throw new Error('Usage: gateway proxy-ssh --machine <id> [--namespace <ns>] [--role user|admin] [--grant-file <path>] [--grant-cache <dir>] [--pipe <pipe>]');
    let grant = flags['grant-file'] ? readJsonFile(flags['grant-file']) : null;
    if (role === 'admin' && !grant) {
      const cacheDir = flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir);
      const keyDir = flags['key-dir'] || defaultAdminKeyDir();
      // Pass null when --key-id is omitted so namespace-specific keyIds match the cached session grant!
      const requestedKeyId = typeof flags['key-id'] === 'string' ? flags['key-id'] : null;
      const hit = readCachedAdminGrant({
        cacheDir,
        namespace: ns,
        keyId: requestedKeyId,
        principal: flags.principal || null,
        targetMachine,
        keyDir,
      });
      if (hit) {
        grant = hit.grant;
      } else if (flags['interactive-uac'] && flags.principal) {
        const res = requestAdminGrant({
          keyDir,
          keyId: requestedKeyId || 'default',
          cacheDir,
          namespace: ns,
          principal: flags.principal,
          targetMachine,
          scope: flags.scope || 'session',
          ttlSec: flags.ttl ? Number(flags.ttl) : 600,
          allowUac: !flags['no-uac'],
        });
        grant = res.grant;
      } else {
        throw new Error(`No cached admin SSH grant for "${targetMachine}" (namespace "${ns}"). Run "gateway admin-grant --target ${targetMachine} --namespace ${ns} --principal <id> --scope session" first.`);
      }
    }
    const { socket, initialData } = await openPipeStream(pipePath, { service: 'ssh', role, machineId: targetMachine, grant });
    if (initialData?.length) process.stdout.write(initialData);
    socket.pipe(process.stdout);
    process.stdin.pipe(socket);
    await new Promise(resolvePromise => socket.once('close', resolvePromise));
    return;
  }

  if (command === 'ssh-config') {
    const sshDir = flags['ssh-dir'] ? resolve(flags['ssh-dir']) : join(homedir(), '.ssh');
    if (flags.audit && !flags.harnesses && !flags.registry) {
      const ext = scanExternalSshAliases(sshDir);
      console.log(JSON.stringify({
        event: 'ssh-config-audit',
        sshDir,
        externalAliasCount: ext.size,
        externalAliases: [...ext.values()],
      }));
      return;
    }
    let manifests = [];
    if (typeof flags.harnesses === 'string') {
      manifests = flags.harnesses.split(',').map(s => s.trim()).filter(Boolean).map(p => readJsonFile(resolve(p)));
    } else if (typeof flags.registry === 'string') {
      const reg = readJsonFile(resolve(flags.registry));
      manifests = Array.isArray(reg.harnesses) ? reg.harnesses : [reg];
    } else {
      throw new Error('Usage: gateway ssh-config --harnesses <a.json,b.json> [--gateway-bin <stub>] [--ssh-dir <dir>] [--policy fail|namespace-only|priority] [--policy-file <json>] [--apply] [--ensure-include] [--prune]');
    }
    const policyFromFile = typeof flags['policy-file'] === 'string' ? readJsonFile(resolve(flags['policy-file'])) : {};
    const policy = {
      ...policyFromFile,
      ...(typeof flags.policy === 'string' ? { conflictPolicy: flags.policy } : {}),
      ...(typeof flags.priority === 'string' ? { namespacePriority: flags.priority.split(',').map(s => s.trim()).filter(Boolean) } : {}),
    };
    const defaultStub = process.platform === 'win32'
      ? join(process.env.LOCALAPPDATA || homedir(), 'aperture-harness', 'bin', 'gateway.cmd')
      : join(homedir(), '.local', 'share', 'aperture-harness', 'bin', 'gateway');
    const gatewayStubPath = flags['gateway-bin'] || defaultStub;
    const grantCacheDir = flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir);
    const result = emitSshConfigFragments({
      manifests,
      sshDir,
      gatewayStubPath,
      grantCacheDir,
      policy,
      apply: Boolean(flags.apply),
      ensureInclude: Boolean(flags['ensure-include']),
      pruneRemovedNamespaces: Boolean(flags.prune),
    });
    console.log(JSON.stringify(result));
    if (!result.ok) process.exitCode = 2;
    return;
  }

  if (command === 'admin-init') {
    const res = initAdminKey({
      keyDir: flags['key-dir'] || defaultAdminKeyDir(),
      keyId: flags['key-id'] || 'default',
      force: Boolean(flags.force),
      allowUac: !flags['no-uac'],
      lockAcl: parseOptionalBool(flags['lock-acl'], 'lock-acl'),
    });
    console.log(JSON.stringify(res));
    return;
  }

  if (command === 'admin-grant') {
    const targetMachine = flags.target || flags.machine || positional[1];
    if (!targetMachine || !flags.principal) {
      throw new Error('Usage: gateway admin-grant --target <machine|*> --principal <id> [--namespace <ns>] [--scope single|session] [--ttl 300] [--key-id default] [--key-dir <dir>] [--grant-cache <dir>] [--fresh] [--no-uac] [--out <file>]');
    }
    const res = requestAdminGrant({
      keyDir: flags['key-dir'] || defaultAdminKeyDir(),
      keyId: flags['key-id'] || 'default',
      cacheDir: flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir),
      namespace: flags.namespace ? assertValidNamespace(flags.namespace) : 'default',
      principal: flags.principal,
      targetMachine,
      scope: flags.scope || 'session',
      ttlSec: flags.ttl ? Number(flags.ttl) : 600,
      fresh: Boolean(flags.fresh),
      allowUac: !flags['no-uac'],
    });
    if (flags.out) {
      atomicWriteJson(resolve(flags.out), res.grant, 0o600);
    }
    console.log(JSON.stringify(res));
    return;
  }

  if (command === 'admin-revoke') {
    const res = revokeCachedAdminGrants({
      cacheDir: flags['grant-cache'] ? resolve(flags['grant-cache']) : defaultGrantCacheDir(runtimeDir),
      namespace: flags.namespace ? assertValidNamespace(flags.namespace) : null,
      targetMachine: flags.target || flags.machine || null,
    });
    console.log(JSON.stringify(res));
    return;
  }

  // Internal bounded one-shot UAC worker commands invoked ONLY by admin-broker.mjs on Windows.
  // Reads all inputs from a private JSON request file (no CLI argument-splitting surface).
  if (command === '_elevated-init-admin-key') {
    if (!flags['uac-request'] || !flags['uac-result']) throw new Error('Missing elevated init arguments');
    const req = readJsonFile(resolve(flags['uac-request']));
    assertValidName(req.keyId || 'default', 'keyId');
    const res = initAdminKeyDirect({
      keyDir: req.keyDir,
      keyId: req.keyId || 'default',
      force: Boolean(req.force),
      lockAcl: true,
    });
    atomicWriteJson(resolve(flags['uac-result']), res, 0o600);
    return;
  }

  if (command === '_elevated-sign-grant') {
    if (!flags['uac-request'] || !flags['uac-result']) throw new Error('Missing elevated sign arguments');
    const req = readJsonFile(resolve(flags['uac-request']));
    const keyId = assertValidName(req.keyId || 'default', 'keyId');
    const principal = assertValidPrincipal(req.principal);
    const targetMachine = assertValidAdminTarget(req.targetMachine);
    const paths = adminKeyPaths(req.keyDir, keyId);
    const privateKeyPem = readFileSync(paths.privatePath, 'utf8');
    const grant = signAdminGrant({
      privateKeyPem,
      keyId,
      principal,
      targetMachine,
      scope: req.scope || 'single',
      ttlSec: Number(req.ttlSec ?? 300),
    });
    atomicWriteJson(resolve(flags['uac-result']), { ok: true, grant }, 0o600);
    return;
  }

  if (command === 'keygen-admin') {
    const outDir = flags['out-dir'];
    const pair = generateAdminKeyPair();
    if (outDir) {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'admin-private.pem'), pair.privateKeyPem, { mode: 0o600 });
      writeFileSync(join(outDir, 'admin-public.pem'), pair.publicKeyPem, { mode: 0o644 });
      console.log(JSON.stringify({ event: 'keygen-complete', outDir }));
    } else {
      console.log(JSON.stringify(pair));
    }
    return;
  }

  if (command === 'sign-admin-grant') {
    const keyFile = flags['key-file'];
    if (!keyFile || !flags.principal || !flags.target) {
      throw new Error('Usage: gateway sign-admin-grant --key-file <pem> --principal <id> --target <machine> [--scope single|session] [--ttl 300] [--out <file>]');
    }
    const grant = signAdminGrant({
      privateKeyPem: readFileSync(keyFile, 'utf8'),
      keyId: flags['key-id'] || 'default',
      principal: flags.principal,
      targetMachine: flags.target,
      scope: flags.scope || 'single',
      ttlSec: flags.ttl ? Number(flags.ttl) : 300,
    });
    if (flags.out) {
      mkdirSync(dirname(flags.out), { recursive: true });
      writeFileSync(flags.out, `${JSON.stringify(grant, null, 2)}\n`, { mode: 0o600 });
      console.log(JSON.stringify({ event: 'admin-grant-signed', out: flags.out, expiresAt: grant.payload.expiresAt }));
    } else {
      console.log(JSON.stringify(grant));
    }
    return;
  }

  throw new Error('Commands: serve | connect | status | discover | proxy-ssh | ssh-config | admin-init | admin-grant | admin-revoke | keygen-admin | sign-admin-grant');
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

