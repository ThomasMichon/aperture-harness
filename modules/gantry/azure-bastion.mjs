import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { buildCleanEnv } from '../containers/manager.mjs';
import { runStdioToWebSocketBridge } from '../gateway/carriers.mjs';

// Public Azure Bastion tunnel helper for Citadel & Aperture Gateway.
// Uses publicly documented `az network bastion tunnel` on ephemeral OS-assigned loopback ports
// (zero static ports, zero shell interpolation, headless child launch).

const SAFE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const SAFE_AZ_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const SAFE_SSH_USER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;
const SAFE_VM_ID_RE = /^\/subscriptions\/[0-9a-f-]{36}\/resourceGroups\/[A-Za-z0-9._()-]{1,90}\/providers\/Microsoft\.Compute\/virtualMachines\/[A-Za-z0-9._-]{1,128}$/iu;

function findOnPath(names) {
  const raw = process.env.PATH || process.env.Path || '';
  const sep = process.platform === 'win32' ? ';' : ':';
  for (const dir of raw.split(sep)) {
    const clean = dir.trim().replace(/^"|"$/gu, '');
    if (!clean) continue;
    for (const n of names) {
      const full = join(clean, n);
      if (existsSync(full)) return full;
    }
  }
  return null;
}

// Resolves Azure CLI directly. On Windows, invokes Azure CLI's embedded `python.exe -m azure.cli`
// directly with `windowsHide: true, shell: false` to avoid `cmd.exe` window flashes and batch quoting.
export function findAzInvocation({ azPath = null } = {}) {
  if (azPath) {
    return { command: azPath, prefixArgs: [], extraPath: [dirname(azPath)] };
  }
  if (process.platform === 'win32') {
    const cliRoots = [
      join(process.env.ProgramW6432 || process.env.ProgramFiles || 'C:\\Program Files', 'Microsoft SDKs', 'Azure', 'CLI2'),
      join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Microsoft SDKs', 'Azure', 'CLI2'),
    ];
    for (const root of cliRoots) {
      const py = join(root, 'python.exe');
      if (existsSync(py)) {
        return {
          command: py,
          prefixArgs: ['-IBm', 'azure.cli'],
          extraPath: [root, join(root, 'wbin')],
        };
      }
      const cmd = join(root, 'wbin', 'az.cmd');
      if (existsSync(cmd)) {
        return { command: cmd, prefixArgs: [], extraPath: [dirname(cmd)] };
      }
    }
    const found = findOnPath(['az.exe', 'az.cmd']);
    if (found) return { command: found, prefixArgs: [], extraPath: [dirname(found)] };
    return null;
  }
  for (const c of ['/usr/local/bin/az', '/usr/bin/az', '/opt/homebrew/bin/az']) {
    if (existsSync(c)) return { command: c, prefixArgs: [], extraPath: [dirname(c)] };
  }
  const found = findOnPath(['az']);
  return found ? { command: found, prefixArgs: [], extraPath: [dirname(found)] } : null;
}

export function buildAzCleanEnv(extraPath = []) {
  const extra = {};
  for (const k of ['AZURE_CONFIG_DIR', 'AZURE_EXTENSION_DIR', 'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE']) {
    if (typeof process.env[k] === 'string' && process.env[k]) extra[k] = process.env[k];
  }
  return buildCleanEnv(extraPath, extra);
}

export function buildVmResourceId({ subscriptionId, resourceGroupName, vmName }) {
  if (!SAFE_UUID_RE.test(String(subscriptionId || ''))) {
    throw new Error(`Invalid Azure subscriptionId: "${subscriptionId}"`);
  }
  if (!SAFE_AZ_NAME_RE.test(String(resourceGroupName || ''))) {
    throw new Error(`Invalid Azure resourceGroupName: "${resourceGroupName}"`);
  }
  if (!SAFE_AZ_NAME_RE.test(String(vmName || ''))) {
    throw new Error(`Invalid Azure VM name: "${vmName}"`);
  }
  return `/subscriptions/${subscriptionId}/resourceGroups/${resourceGroupName}/providers/Microsoft.Compute/virtualMachines/${vmName}`;
}

export function buildBastionTunnelArgs({
  bastionName,
  bastionResourceGroup,
  subscriptionId,
  targetResourceId,
  remotePort,
  localPort,
}) {
  if (!SAFE_AZ_NAME_RE.test(String(bastionName || ''))) {
    throw new Error(`Invalid Azure Bastion name: "${bastionName}"`);
  }
  if (!SAFE_AZ_NAME_RE.test(String(bastionResourceGroup || ''))) {
    throw new Error(`Invalid Azure Bastion resource group: "${bastionResourceGroup}"`);
  }
  if (!SAFE_UUID_RE.test(String(subscriptionId || ''))) {
    throw new Error(`Invalid Azure Bastion subscriptionId: "${subscriptionId}"`);
  }
  if (!SAFE_VM_ID_RE.test(String(targetResourceId || ''))) {
    throw new Error(`Invalid Azure target VM resource ID: "${targetResourceId}"`);
  }
  const rPort = Number(remotePort);
  const lPort = Number(localPort);
  if (!Number.isSafeInteger(rPort) || rPort < 1 || rPort > 65535) {
    throw new Error(`Invalid remotePort: "${remotePort}"`);
  }
  if (!Number.isSafeInteger(lPort) || lPort < 1 || lPort > 65535) {
    throw new Error(`Invalid localPort: "${localPort}"`);
  }
  return [
    'network', 'bastion', 'tunnel',
    '--name', bastionName,
    '--resource-group', bastionResourceGroup,
    '--subscription', subscriptionId,
    '--target-resource-id', targetResourceId,
    '--resource-port', String(rPort),
    '--port', String(lPort),
  ];
}

export function allocateEphemeralLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(err => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function probeLoopbackPort(port, timeoutMs = 400) {
  return new Promise(resolve => {
    const sock = createConnection({ host: '127.0.0.1', port });
    let done = false;
    const finish = ok => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch {}
      resolve(ok);
    };
    const t = setTimeout(() => finish(false), timeoutMs);
    t.unref();
    sock.once('connect', () => { clearTimeout(t); finish(true); });
    sock.once('error', () => { clearTimeout(t); finish(false); });
  });
}

export function checkBastionExtension({ azPath = null } = {}) {
  const inv = findAzInvocation({ azPath });
  if (!inv) return { ok: false, reason: 'az-not-found', message: 'Azure CLI (az) was not found.' };
  const r = spawnSync(inv.command, [...inv.prefixArgs, 'extension', 'show', '--name', 'bastion', '-o', 'json'], {
    env: buildAzCleanEnv(inv.extraPath),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: 20_000,
  });
  if (r.error) return { ok: false, reason: 'spawn-error', message: r.error.message };
  if (r.status !== 0) {
    return {
      ok: false,
      reason: 'extension-missing',
      message: 'Azure CLI extension "bastion" is required (install via: az extension add --name bastion --allow-preview true --yes).',
    };
  }
  let version = null;
  try { version = JSON.parse(r.stdout || '{}').version || null; } catch {}
  return { ok: true, version, command: inv.command };
}

export async function openBastionTunnel({
  bastionName,
  bastionResourceGroup,
  subscriptionId,
  targetResourceId,
  remotePort = 22,
  localPort = null,
  timeoutMs = 45_000,
  azPath = null,
  spawnFn = spawn,
} = {}) {
  const inv = findAzInvocation({ azPath });
  if (!inv) throw new Error('Azure CLI (az) was not found.');
  const assignedPort = localPort || await allocateEphemeralLoopbackPort();
  const args = [
    ...inv.prefixArgs,
    ...buildBastionTunnelArgs({
      bastionName,
      bastionResourceGroup,
      subscriptionId,
      targetResourceId,
      remotePort,
      localPort: assignedPort,
    }),
  ];

  const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(inv.command);
  const child = spawnFn(inv.command, args, {
    env: buildAzCleanEnv(inv.extraPath),
    windowsHide: true,
    shell: isWinCmd,
    stdio: ['ignore', 'ignore', 'pipe'],
  });

  let stderrBuf = '';
  let exited = false;
  let exitCode = null;
  let spawnErr = null;
  if (child.stderr) {
    child.stderr.on('data', chunk => {
      if (stderrBuf.length < 16_384) stderrBuf += String(chunk);
    });
  }
  child.once('error', err => { spawnErr = err; exited = true; });
  child.once('exit', code => { exitCode = code; exited = true; });

  let cleanedUp = false;
  const onParentSignal = () => {
    close();
    process.exit(0);
  };
  process.once('SIGTERM', onParentSignal);
  process.once('SIGINT', onParentSignal);

  const close = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    process.removeListener('SIGTERM', onParentSignal);
    process.removeListener('SIGINT', onParentSignal);
    if (!exited) {
      try { child.kill(); } catch {}
    }
  };

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (spawnErr) {
      close();
      throw new Error(`Failed to launch az bastion tunnel: ${spawnErr.message}`);
    }
    if (exited) {
      throw new Error(`az network bastion tunnel exited early (${exitCode}): ${stderrBuf.trim() || 'no stderr'}`);
    }
    if (await probeLoopbackPort(assignedPort, 300)) {
      return { localPort: assignedPort, remotePort, child, close };
    }
    await new Promise(r => setTimeout(r, 250));
  }
  close();
  throw new Error(`Timed out waiting ${timeoutMs}ms for Azure Bastion tunnel on 127.0.0.1:${assignedPort}: ${stderrBuf.trim() || 'no stderr'}`);
}

export async function runBastionStdioTcpProxy(opts) {
  const tunnel = await openBastionTunnel({ ...opts, remotePort: opts.remotePort ?? 22 });
  const input = opts.input || process.stdin;
  const output = opts.output || process.stdout;
  try {
    await new Promise((resolve, reject) => {
      const sock = createConnection({ host: '127.0.0.1', port: tunnel.localPort });
      let done = false;
      const finish = err => {
        if (done) return;
        done = true;
        try { sock.destroy(); } catch {}
        if (err) reject(err);
        else resolve();
      };
      sock.once('connect', () => {
        sock.pipe(output);
        input.pipe(sock);
      });
      sock.once('error', err => finish(err));
      sock.once('close', () => finish(null));
      input.once('end', () => { try { sock.end(); } catch {} });
      output.once('error', () => finish(null));
    });
  } finally {
    tunnel.close();
  }
}

function findSshExecutable() {
  if (process.platform === 'win32') {
    const sys32 = join(process.env.SYSTEMROOT || 'C:\\Windows', 'System32', 'OpenSSH', 'ssh.exe');
    if (existsSync(sys32)) return sys32;
  }
  for (const c of ['/usr/bin/ssh', '/usr/local/bin/ssh']) {
    if (existsSync(c)) return c;
  }
  return 'ssh';
}

export function buildBastionSshForwardArgs({
  sshUser,
  bastionLocalPort,
  localForwardPort,
  remotePort = 8797,
  knownHostsFile,
  identityFile = null,
  hostKeyAlias = null,
} = {}) {
  if (typeof sshUser !== 'string' || !SAFE_SSH_USER_RE.test(sshUser)) {
    throw new Error(`Invalid SSH user for Bastion gateway carrier: "${sshUser}"`);
  }
  if (!Number.isSafeInteger(bastionLocalPort) || bastionLocalPort < 1 || bastionLocalPort > 65535) {
    throw new Error(`Invalid bastionLocalPort: ${bastionLocalPort}`);
  }
  if (!Number.isSafeInteger(localForwardPort) || localForwardPort < 1 || localForwardPort > 65535) {
    throw new Error(`Invalid localForwardPort: ${localForwardPort}`);
  }
  if (!Number.isSafeInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
    throw new Error(`Invalid remotePort: ${remotePort}`);
  }
  if (typeof knownHostsFile !== 'string' || !knownHostsFile.trim() || /[\r\n\0"]/u.test(knownHostsFile)) {
    throw new Error('Bastion SSH gateway carrier requires a pinned knownHostsFile');
  }
  if (hostKeyAlias !== null && hostKeyAlias !== undefined && (typeof hostKeyAlias !== 'string' || !SAFE_AZ_NAME_RE.test(hostKeyAlias))) {
    throw new Error(`Invalid hostKeyAlias: "${hostKeyAlias}"`);
  }
  if (identityFile !== null && identityFile !== undefined && (typeof identityFile !== 'string' || !identityFile.trim() || /[\r\n\0]/u.test(identityFile))) {
    throw new Error(`Invalid identityFile: "${identityFile}"`);
  }
  const resolvedKnownHosts = resolve(knownHostsFile.trim());
  const args = [
    '-F', 'none',
    '-N',
    '-o', 'BatchMode=yes',
    '-o', 'ExitOnForwardFailure=yes',
    '-o', 'ConnectTimeout=30',
    '-o', 'ServerAliveInterval=20',
    '-o', 'ServerAliveCountMax=3',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', 'UpdateHostKeys=no',
    '-o', 'GlobalKnownHostsFile=none',
    '-o', 'KnownHostsCommand=none',
    '-o', `UserKnownHostsFile="${resolvedKnownHosts}"`,
    '-p', String(bastionLocalPort),
    '-L', `127.0.0.1:${localForwardPort}:127.0.0.1:${remotePort}`,
  ];
  if (hostKeyAlias) args.push('-o', `HostKeyAlias=${hostKeyAlias}`);
  if (identityFile) args.push('-i', resolve(identityFile.trim()), '-o', 'IdentitiesOnly=yes');
  args.push(`${sshUser}@127.0.0.1`);
  return args;
}

// Opens an ephemeral Azure Bastion tunnel and bridges length-prefixed `aperture-gw/1` frames
// over WebSocket to stdin/stdout.
// - Without `sshUser`: connects directly through Bastion to `remotePort` (VM private VNet NIC).
// - With `sshUser` + `knownHostsFile`: tunnels port-22 Bastion and establishes a pinned SSH local
//   forward to `127.0.0.1:<remotePort>` so the Gateway stays strictly loopback-only on the VM.
export async function runBastionGatewayCarrier(opts) {
  const gwPath = typeof opts.path === 'string' && opts.path.startsWith('/') ? opts.path : '/gw';
  const targetGwPort = opts.remotePort ?? 8797;
  const timeoutMs = opts.timeoutMs ?? 45_000;

  if (!opts.sshUser) {
    const tunnel = await openBastionTunnel({ ...opts, remotePort: targetGwPort, timeoutMs });
    try {
      await runStdioToWebSocketBridge({
        wsUrl: `ws://127.0.0.1:${tunnel.localPort}${gwPath}`,
        headers: opts.headers || {},
        connectTimeoutMs: opts.connectTimeoutMs ?? 15_000,
        input: opts.input || process.stdin,
        output: opts.output || process.stdout,
        onClose: () => tunnel.close(),
      });
    } finally {
      tunnel.close();
    }
    return;
  }

  const khPath = typeof opts.knownHostsFile === 'string' && opts.knownHostsFile.trim() ? resolve(opts.knownHostsFile.trim()) : '';
  if (!khPath || !existsSync(khPath)) {
    throw new Error(`Pinned knownHostsFile not found: ${opts.knownHostsFile || '(unset)'}`);
  }
  const sshPort = opts.sshPort ?? 22;
  const tunnel = await openBastionTunnel({ ...opts, remotePort: sshPort, timeoutMs });
  let sshChild = null;
  let cleanedUp = false;
  const closeAll = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    if (sshChild) {
      try { sshChild.kill(); } catch {}
      sshChild = null;
    }
    tunnel.close();
  };
  try {
    const localWsPort = await allocateEphemeralLoopbackPort();
    const ssh = opts.sshPath || findSshExecutable();
    const sshArgs = buildBastionSshForwardArgs({
      sshUser: opts.sshUser,
      bastionLocalPort: tunnel.localPort,
      localForwardPort: localWsPort,
      remotePort: targetGwPort,
      knownHostsFile: khPath,
      identityFile: opts.identityFile || null,
      hostKeyAlias: opts.hostKeyAlias || null,
    });
    const extraEnv = {};
    if (process.env.SSH_AUTH_SOCK) extraEnv.SSH_AUTH_SOCK = process.env.SSH_AUTH_SOCK;
    sshChild = (opts.spawnFn || spawn)(ssh, sshArgs, {
      env: buildCleanEnv([dirname(ssh)], extraEnv),
      windowsHide: true,
      shell: false,
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let sshStderr = '';
    let sshExited = false;
    let sshExitCode = null;
    let sshSpawnErr = null;
    if (sshChild.stderr) {
      sshChild.stderr.on('data', chunk => {
        if (sshStderr.length < 16_384) sshStderr += String(chunk);
      });
    }
    sshChild.once('error', err => { sshSpawnErr = err; sshExited = true; });
    sshChild.once('exit', code => { sshExitCode = code; sshExited = true; });

    const deadline = Date.now() + timeoutMs;
    let ready = false;
    while (Date.now() < deadline) {
      if (sshSpawnErr) throw new Error(`Failed to launch ssh for Bastion carrier: ${sshSpawnErr.message}`);
      if (sshExited) {
        throw new Error(`Bastion SSH forward exited early (${sshExitCode}): ${sshStderr.trim() || 'no stderr'}`);
      }
      if (await probeLoopbackPort(localWsPort, 300)) {
        ready = true;
        break;
      }
      await new Promise(r => setTimeout(r, 200));
    }
    if (!ready) {
      throw new Error(`Timed out waiting ${timeoutMs}ms for Bastion SSH forward on 127.0.0.1:${localWsPort}: ${sshStderr.trim() || 'no stderr'}`);
    }

    await runStdioToWebSocketBridge({
      wsUrl: `ws://127.0.0.1:${localWsPort}${gwPath}`,
      headers: opts.headers || {},
      connectTimeoutMs: opts.connectTimeoutMs ?? 15_000,
      input: opts.input || process.stdin,
      output: opts.output || process.stdout,
      onClose: closeAll,
    });
  } finally {
    closeAll();
  }
}
