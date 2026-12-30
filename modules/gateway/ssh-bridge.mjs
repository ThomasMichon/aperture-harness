import { createConnection } from 'node:net';
import { createAdminGrantVerifier } from './auth.mjs';
import { MAX_CONTROL_BYTES } from './protocol.mjs';

// Dual-tier SSH providers & zero-static-port ProxyCommand client for Aperture Gateway.
// - User-interactive tier: (service: "ssh", role: "user") — normal non-elevated sessions.
// - Admin tier: (service: "ssh", role: "admin") — strictly gated by a target-verified Ed25519
//   elevation assertion minted on the operator's local desktop (on-demand UAC / elevation),
//   supporting both single-use (`scope: "single"`) and bounded session grants (`scope: "session"`).

function bridgeTcpTarget(gwStream, { host = '127.0.0.1', port, connectTimeoutMs = 10_000 }) {
  return new Promise(resolve => {
    const sock = createConnection({ host, port });
    let settled = false;
    let gwClosedEarly = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        sock.destroy();
        resolve({ ok: false, code: 'ssh-target-timeout', message: `SSH target connect timeout (${connectTimeoutMs}ms)` });
      }
    }, connectTimeoutMs);
    timer.unref();

    // Register close listener BEFORE connect so early consumer disconnect never leaks sock.
    gwStream.onClose(() => {
      gwClosedEarly = true;
      clearTimeout(timer);
      if (!sock.destroyed) sock.destroy();
    });

    sock.once('connect', () => {
      clearTimeout(timer);
      if (gwClosedEarly) {
        sock.destroy();
        if (!settled) { settled = true; resolve({ ok: false, code: 'stream-closed', message: 'Consumer closed before connect' }); }
        return;
      }
      // Pause until connector emits open-ok on the wire so initial SSH banner is never dropped by Hub.
      sock.pause();
      settled = true;
      gwStream.onData(chunk => { if (!sock.destroyed) sock.write(chunk); });
      sock.on('data', chunk => { try { gwStream.write(chunk); } catch { sock.destroy(); } });
      sock.on('close', () => gwStream.end(0, 'target-closed'));
      sock.on('error', () => gwStream.end(1, 'target-error'));
      resolve({ ok: true, onOpenOk() { if (!sock.destroyed) sock.resume(); } });
    });

    sock.once('error', err => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        resolve({ ok: false, code: 'ssh-target-unreachable', message: err.message });
      }
    });
  });
}

export async function registerDualTierSshProviders(connector, {
  machineId,
  generation = 1,
  userTarget = null,    // { host?, port } OR async (gwStream, ctx) => { ok }
  adminTarget = null,   // { host?, port } OR async (gwStream, ctx) => { ok }
  trustedAdminKeys = {},
  maxSessionTtlSec = 3600,
  allowWildcardTarget = false,
}) {
  const registered = [];

  if (userTarget) {
    const reg = await connector.registerProvider({
      service: 'ssh',
      role: 'user',
      generation,
      capabilities: ['ssh-interactive', 'ssh-batch'],
      async onStream(gwStream, ctx) {
        if (typeof userTarget === 'function') return userTarget(gwStream, ctx);
        return bridgeTcpTarget(gwStream, userTarget);
      },
    });
    registered.push(reg);
  }

  if (adminTarget) {
    const verifyGrant = createAdminGrantVerifier({
      trustedPublicKeys: trustedAdminKeys,
      localMachineId: machineId,
      maxSessionTtlSec,
      allowWildcardTarget,
    });
    const reg = await connector.registerProvider({
      service: 'ssh',
      role: 'admin',
      generation,
      capabilities: ['ssh-admin', 'grant-ed25519-v1'],
      async onStream(gwStream, ctx) {
        const verdict = verifyGrant(ctx.grant, { expectedPrincipal: ctx.consumerPrincipal });
        if (!verdict.ok) {
          return { ok: false, code: verdict.code, message: verdict.message };
        }
        if (typeof adminTarget === 'function') return adminTarget(gwStream, { ...ctx, adminGrant: verdict });
        return bridgeTcpTarget(gwStream, adminTarget);
      },
    });
    registered.push(reg);
  }

  return registered;
}

// Local IPC request helper (zero static localhost ports — connects over Named Pipe / Unix socket).
export function sendLocalGatewayIpc(pipePath, requestObj, { timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = createConnection(pipePath);
    let buf = Buffer.alloc(0);
    let settled = false;
    const finish = (ok, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (ok) resolve(val); else reject(val);
    };
    const timer = setTimeout(() => { sock.destroy(); finish(false, new Error('Local Gateway IPC timeout')); }, timeoutMs);
    timer.unref();
    sock.on('connect', () => sock.write(`${JSON.stringify(requestObj)}\n`));
    sock.on('data', chunk => {
      if (buf.length + chunk.length > MAX_CONTROL_BYTES) {
        sock.destroy();
        finish(false, new Error('Local Gateway IPC reply exceeds limit'));
        return;
      }
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      const nl = buf.indexOf(0x0a);
      if (nl !== -1) {
        sock.end();
        try { finish(true, JSON.parse(buf.subarray(0, nl).toString('utf8'))); }
        catch (err) { finish(false, err); }
      }
    });
    sock.on('end', () => finish(false, new Error('Local Gateway IPC closed before reply')));
    sock.on('close', () => finish(false, new Error('Local Gateway IPC closed before reply')));
    sock.on('error', err => finish(false, err));
  });
}

// Opens a raw binary bidirectional pipe through the local Gateway Connector's Named Pipe / Unix socket.
// Used directly by SSH ProxyCommand (`gateway proxy-ssh --machine <id> --role user|admin`).
export function openPipeStream(pipePath, { service, role = null, machineId = null, providerHostId = null, grant = null, metadata = {}, timeoutMs = 15_000 }) {
  return new Promise((resolve, reject) => {
    const sock = createConnection(pipePath);
    let headerBuf = Buffer.alloc(0);
    let handshaked = false;
    let settled = false;

    const finish = (ok, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (ok) resolve(val); else reject(val);
    };
    const timer = setTimeout(() => { sock.destroy(); finish(false, new Error('Gateway pipe handshake timeout')); }, timeoutMs);
    timer.unref();

    sock.once('error', err => { if (!handshaked) finish(false, err); });
    sock.once('end', () => { if (!handshaked) finish(false, new Error('Gateway pipe closed before handshake')); });
    sock.once('close', () => { if (!handshaked) finish(false, new Error('Gateway pipe closed before handshake')); });
    sock.once('connect', () => {
      sock.write(`${JSON.stringify({ cmd: 'open', service, role, machineId, ...(providerHostId ? { providerHostId } : {}), grant, metadata })}\n`);
    });
    const onData = chunk => {
      if (headerBuf.length + chunk.length > MAX_CONTROL_BYTES) {
        sock.off('data', onData);
        sock.destroy();
        finish(false, new Error('Gateway pipe handshake header exceeds limit'));
        return;
      }
      headerBuf = headerBuf.length ? Buffer.concat([headerBuf, chunk]) : chunk;
      const nl = headerBuf.indexOf(0x0a);
      if (nl === -1) return;
      sock.off('data', onData);
      const line = headerBuf.subarray(0, nl).toString('utf8');
      const initialData = headerBuf.subarray(nl + 1);
      let reply;
      try { reply = JSON.parse(line); }
      catch (err) { sock.destroy(); finish(false, err); return; }
      if (!reply.ok) {
        sock.destroy();
        finish(false, new Error(reply.error || 'Gateway stream open failed'));
        return;
      }
      handshaked = true;
      finish(true, { socket: sock, meta: reply.meta, initialData });
    };
    sock.on('data', onData);
  });
}

