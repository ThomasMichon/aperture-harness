import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson, createAdminGrantVerifier, createAutheliaVerifier, createJwtVerifier,
  createMultiVerifier, createStaticTokenVerifier, generateAdminKeyPair, signAdminGrant,
} from '../modules/gateway/auth.mjs';
import { mergeUpgradeHeaders, normalizeUpgradeHeaders } from '../modules/gateway/carriers.mjs';
import { formatReconcileNudgeOutcome, nudgeLocalSwitchframeSupervisor, parseArgs, resolveSwitchframeRootFromFlags, resolveWsHeadersSpecAsync, watchSwitchframeGeneration } from '../modules/gateway/cli.mjs';
import { checkWindowsAclPerfAntiPattern, resolvePlatformBudget } from './run-tests.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../modules/gateway/connector.mjs';
import {
  loadGatewayConnectorEntries, openSshTransportWithFallback, resolveConnectorEntryAuthSpec,
  resolveConnectorEntryWsHeadersSpec,
} from '../modules/gateway/multi-connect.mjs';
import {
  createLengthPrefixedParser, decodeFrame, encodeControl, encodeData, FRAME_CONTROL, packLengthPrefixed,
} from '../modules/gateway/protocol.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { openPipeStream, registerDualTierSshProviders, sendLocalGatewayIpc } from '../modules/gateway/ssh-bridge.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

function makeSignedJwt(privateKeyObj, claims, alg = 'EdDSA') {
  const header = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const input = Buffer.from(`${header}.${payload}`, 'utf8');
  const sig = cryptoSign(alg === 'RS256' ? 'sha256' : null, input, privateKeyObj).toString('base64url');
  return `${header}.${payload}.${sig}`;
}

test('[os-boundary] gateway proxy-ssh forwards stdin and stdout through its configured transport', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'proxy-ssh-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pipe = process.platform === 'win32' ? defaultConnectorPipe(`missing-test-${process.pid}`) : join(dir, 'missing.sock');
  const backend = createTcpServer(socket => socket.once('data', data => socket.end(Buffer.concat([Buffer.from('SSH:'), data]))));
  await new Promise(resolve => backend.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => backend.close(resolve)));
  const cli = fileURLToPath(new URL('../modules/gateway/cli.mjs', import.meta.url));
  const stdout = await new Promise((resolve, reject) => {
    const child = execFile(process.execPath, [cli, 'proxy-ssh', '--pipe', pipe, '--machine', 'example-machine',
      '--fallback-host', '127.0.0.1', '--fallback-port', String(backend.address().port)], { timeout: 5000 },
    (err, output) => err ? reject(err) : resolve(output));
    child.stdin.on('error', reject);
    child.stdin.end('client-handshake');
  });
  assert.equal(stdout, 'SSH:client-handshake');
});

function collectOnce(stream, expectedLen) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const t = setTimeout(() => reject(new Error('Timed out reading stream')), 5000);
    stream.onData(buf => {
      chunks.push(buf);
      total += buf.length;
      if (total >= expectedLen) { clearTimeout(t); resolve(Buffer.concat(chunks)); }
    });
    stream.onClose(() => { clearTimeout(t); resolve(Buffer.concat(chunks)); });
  });
}

test('raw AHP tunnel admission authorizes the chosen Host, not a sibling on its route', async t => {
  const machineId = 'shared-machine';
  const stateStore = createGatewayStateStore();
  stateStore.upsertHost({ hostId: 'host-a', machineId, owner: 'operator-a' });
  stateStore.upsertHost({ hostId: 'host-b', machineId, owner: 'operator-b' });
  stateStore.upsertHost({ hostId: 'legacy-host', machineId, service: 'legacy-ahp', owner: 'operator-a' });
  const hub = createGatewayHub({
    stateStore, closeStateStore: true,
    statePolicy: { machineOwners: { [machineId]: ['operator-a', 'operator-b'] } },
    verifyAuth: createStaticTokenVerifier({
      'fixture-token': { principal: 'operator-a', roles: [] },
      'other-token': { principal: 'operator-b', roles: [] },
    }),
  });
  function connect(token) {
    const incoming = new PassThrough();
    const outgoing = new PassThrough();
    hub.attachStdio(incoming, outgoing);
    return createGatewayConnector({
      machineId, auth: { scheme: 'bearer', token },
      async openCarrier() {
        const listeners = [];
        outgoing.on('data', createLengthPrefixedParser(frame => listeners.forEach(fn => fn(frame))));
        return {
          url: 'stdio://fixture', ready: Promise.resolve(),
          send: frame => incoming.write(packLengthPrefixed(frame)),
          close() { incoming.end(); outgoing.end(); },
          onFrame: fn => listeners.push(fn), onClose: fn => outgoing.on('close', fn), onError() {},
        };
      },
    });
  }
  const connector = connect('fixture-token');
  const other = connect('other-token');
  t.after(async () => { try { await Promise.all([connector.close(), other.close()]); } finally { await hub.close(); } });
  await Promise.all([connector.start(), other.start()]);
  const delivered = [];
  const register = (hostId, generation, service = 'ahp-host', conn = connector) => conn.registerProvider({
    service, role: 'provider', generation,
    metadata: hostId ? { hostId } : {},
    onStream() { delivered.push(hostId ?? service); return { ok: true }; },
  });
  await register('host-a', 1);
  await register('host-b', 2, 'ahp-host', other);
  const route = { service: 'ahp-host', role: 'provider', machineId };
  await assert.rejects(() => connector.openStream({ ...route, providerHostId: 'host-b' }), /^Error: forbidden:/u);
  await assert.rejects(() => connector.openStream(route), /^Error: forbidden:/u);
  await register('unregistered-host', 3);
  await assert.rejects(() => connector.openStream({ ...route, providerHostId: 'unregistered-host' }), /provider-not-found/u);
  await register(null, 4);
  await assert.rejects(() => connector.openStream(route), /forbidden: Multiple Hosts/u);
  assert.deepEqual(delivered, []);
  const own = await connector.openStream({ ...route, providerHostId: 'host-a' });
  own.stream.end();
  await register(null, 1, 'legacy-ahp');
  const legacy = await connector.openStream({ ...route, service: 'legacy-ahp' });
  legacy.stream.end();
  assert.deepEqual(delivered, ['host-a', 'legacy-ahp']);
});

describe('gateway protocol, dual-tier SSH, and regressions', () => {
  let hub, wsUrl, userSshBackend, adminSshBackend, adminKeys, pipeA, masterConn, edgeAConn, edgeBConn;

  test('pluggable JWT OIDC verifier accepts valid tokens and rejects missing role or expiry', async () => {
    const oidcPair = generateKeyPairSync('ed25519');
    const jwtVerifier = createJwtVerifier({
      publicKeyPem: oidcPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      issuer: 'https://auth.example.org',
      audience: 'aperture-gateway',
      requiredRole: 'gateway-client',
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const goodJwt = makeSignedJwt(oidcPair.privateKey, {
      iss: 'https://auth.example.org',
      aud: 'aperture-gateway',
      sub: 'op@example.org',
      roles: ['gateway-client'],
      exp: nowSec + 300,
    });
    assert.equal((await jwtVerifier({ auth: { scheme: 'jwt', token: goodJwt } })).ok, true);
    const missingRoleJwt = makeSignedJwt(oidcPair.privateKey, {
      iss: 'https://auth.example.org',
      aud: 'aperture-gateway',
      sub: 'op@example.org',
      roles: ['viewer'],
      exp: nowSec + 300,
    });
    assert.equal((await jwtVerifier({ auth: { scheme: 'jwt', token: missingRoleJwt } })).code, 'jwt-role-missing');
    const expiredJwt = makeSignedJwt(oidcPair.privateKey, {
      iss: 'https://auth.example.org',
      aud: 'aperture-gateway',
      sub: 'op@example.org',
      roles: ['gateway-client'],
      exp: nowSec - 120,
    });
    assert.equal((await jwtVerifier({ auth: { scheme: 'jwt', token: expiredJwt } })).code, 'jwt-expired');
  });

  before(async () => {
    const verifyToken = createStaticTokenVerifier({
      'tok-hub-master': { principal: 'operator@example.org', roles: ['gateway-client'] },
      'tok-edge-a': { principal: 'operator@example.org', roles: ['gateway-client'] },
      'tok-edge-b': { principal: 'operator@example.org', roles: ['gateway-client'] },
      'tok-other-user': { principal: 'other@example.org', roles: ['gateway-client'] },
    });
    hub = createGatewayHub({ verifyAuth: verifyToken });
    const addr = await hub.listen(0, '127.0.0.1');
    wsUrl = `ws://127.0.0.1:${addr.port}/gw`;

    userSshBackend = createTcpServer(sock => {
      sock.on('data', d => sock.write(Buffer.concat([Buffer.from('USER-SSH:'), d])));
    });
    adminSshBackend = createTcpServer(sock => {
      sock.on('data', d => sock.write(Buffer.concat([Buffer.from('ADMIN-SSH:'), d])));
    });
    await new Promise(r => userSshBackend.listen(0, '127.0.0.1', r));
    await new Promise(r => adminSshBackend.listen(0, '127.0.0.1', r));

    adminKeys = generateAdminKeyPair();
    pipeA = defaultConnectorPipe(`test-edge-a-${Date.now()}`);

    masterConn = createGatewayConnector({
      machineId: 'master-01',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-hub-master' },
    });
    edgeAConn = createGatewayConnector({
      machineId: 'workstation-a',
      endpoints: ['ws://127.0.0.1:1/gw', wsUrl],
      auth: { scheme: 'bearer', token: 'tok-edge-a' },
      pipePath: pipeA,
    });
    edgeBConn = createGatewayConnector({
      machineId: 'workstation-b',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-edge-b' },
    });

    await masterConn.start();
    await edgeAConn.start();
    await edgeBConn.start();
  });

  after(async () => {
    await edgeAConn?.close();
    await edgeBConn?.close();
    await masterConn?.close();
    await hub?.close();
    userSshBackend?.close();
    adminSshBackend?.close();
  });

  test('ordered endpoint fallback, authority preference, zero-downtime generation drain, and dual-tier SSH', async () => {
    assert.equal(edgeAConn.endpoint, wsUrl, 'Expected ordered fallback to reach secondary endpoint');

    // 3. Uniform provider broadcast: authority on master-01 vs proxy on workstation-b
    await masterConn.registerProvider({
      service: 'chamber-roster',
      role: 'authority',
      generation: 1,
      onStream(stream) {
        stream.onData(d => { stream.write(Buffer.concat([Buffer.from('AUTH-GEN1:'), d])); });
        return { ok: true };
      },
    });
    await edgeBConn.registerProvider({
      service: 'chamber-roster',
      role: 'proxy',
      generation: 1,
      onStream(stream) {
        stream.onData(d => { stream.write(Buffer.concat([Buffer.from('PROXY:'), d])); });
        return { ok: true };
      },
    });

    // Consumer opening without role automatically gets authority!
    const openGen1 = await edgeAConn.openStream({ service: 'chamber-roster' });
    assert.equal(openGen1.meta.providerRole, 'authority');
    assert.equal(openGen1.meta.providerGeneration, 1);

    // 4. Zero-downtime generation handover: register Gen 2 while Gen 1 stream is STILL OPEN!
    await masterConn.registerProvider({
      service: 'chamber-roster',
      role: 'authority',
      generation: 2,
      onStream(stream) {
        stream.onData(d => { stream.write(Buffer.concat([Buffer.from('AUTH-GEN2:'), d])); });
        return { ok: true };
      },
    });
    const openGen2 = await edgeAConn.openStream({ service: 'chamber-roster' });
    assert.equal(openGen2.meta.providerGeneration, 2, 'New stream must immediately route to Gen 2');

    // Verify existing Gen 1 stream STILL drains on Gen 1 while Gen 2 serves new work!
    const p1 = collectOnce(openGen1.stream, 'AUTH-GEN1:old-req'.length);
    openGen1.stream.write('old-req');
    assert.equal((await p1).toString('utf8'), 'AUTH-GEN1:old-req');
    openGen1.stream.end();

    const p2 = collectOnce(openGen2.stream, 'AUTH-GEN2:new-req'.length);
    openGen2.stream.write('new-req');
    assert.equal((await p2).toString('utf8'), 'AUTH-GEN2:new-req');
    openGen2.stream.end();

    // 5. Dual-tier SSH on workstation-b (user-interactive vs Ed25519 admin-grant-gated)
    await registerDualTierSshProviders(edgeBConn, {
      machineId: 'workstation-b',
      generation: 1,
      userTarget: { port: userSshBackend.address().port },
      adminTarget: { port: adminSshBackend.address().port },
      trustedAdminKeys: { 'op-admin-key': adminKeys.publicKeyPem },
    });

    // 5a. Local Named Pipe discovery & status (zero static localhost ports!)
    const ipcStatus = await sendLocalGatewayIpc(pipeA, { cmd: 'status' });
    assert.equal(ipcStatus.ok, true);
    assert.equal(ipcStatus.connected, true);
    const disc = await sendLocalGatewayIpc(pipeA, { cmd: 'discover', filter: { service: 'ssh', machineId: 'workstation-b' } });
    assert.equal(disc.ok, true);
    assert.equal(disc.providers.length, 2, 'Expected both user and admin SSH providers');

    // 5b. User-tier SSH over Named Pipe succeeds with no admin grant
    const userPipe = await openPipeStream(pipeA, { service: 'ssh', role: 'user', machineId: 'workstation-b' });
    const userEcho = await new Promise(resolve => {
      userPipe.socket.once('data', d => resolve(d.toString('utf8')));
      userPipe.socket.write('hello-user');
    });
    assert.equal(userEcho, 'USER-SSH:hello-user');
    userPipe.socket.end();

    // 5c. Admin-tier SSH REJECTS missing grant
    await assert.rejects(
      () => openPipeStream(pipeA, { service: 'ssh', role: 'admin', machineId: 'workstation-b' }),
      /grant-missing/u,
    );

    // 5d. Admin-tier SSH REJECTS wrong target machine grant
    const wrongTargetGrant = signAdminGrant({
      privateKeyPem: adminKeys.privateKeyPem,
      keyId: 'op-admin-key',
      principal: 'operator@example.org',
      targetMachine: 'workstation-c',
      scope: 'single',
      ttlSec: 120,
    });
    await assert.rejects(
      () => openPipeStream(pipeA, { service: 'ssh', role: 'admin', machineId: 'workstation-b', grant: wrongTargetGrant }),
      /grant-target-mismatch/u,
    );

    // 5e. Admin-tier SSH ACCEPTS valid single-use Ed25519 grant once, then REJECTS replay!
    const singleGrant = signAdminGrant({
      privateKeyPem: adminKeys.privateKeyPem,
      keyId: 'op-admin-key',
      principal: 'operator@example.org',
      targetMachine: 'workstation-b',
      scope: 'single',
      ttlSec: 120,
    });
    const adminPipe = await openPipeStream(pipeA, { service: 'ssh', role: 'admin', machineId: 'workstation-b', grant: singleGrant });
    const adminEcho = await new Promise(resolve => {
      adminPipe.socket.once('data', d => resolve(d.toString('utf8')));
      adminPipe.socket.write('hello-admin');
    });
    assert.equal(adminEcho, 'ADMIN-SSH:hello-admin');
    adminPipe.socket.end();

    await assert.rejects(
      () => openPipeStream(pipeA, { service: 'ssh', role: 'admin', machineId: 'workstation-b', grant: singleGrant }),
      /grant-replayed/u,
    );

    // 5f. Bounded session grant (`scope: "session"`) works across multiple admin hops without UAC fatigue!
    const sessionGrant = signAdminGrant({
      privateKeyPem: adminKeys.privateKeyPem,
      keyId: 'op-admin-key',
      principal: 'operator@example.org',
      targetMachine: 'workstation-b',
      scope: 'session',
      ttlSec: 600,
    });
    for (const msg of ['task-1', 'task-2']) {
      const sPipe = await openPipeStream(pipeA, { service: 'ssh', role: 'admin', machineId: 'workstation-b', grant: sessionGrant });
      const out = await new Promise(resolve => {
        sPipe.socket.once('data', d => resolve(d.toString('utf8')));
        sPipe.socket.write(msg);
      });
      assert.equal(out, `ADMIN-SSH:${msg}`);
      sPipe.socket.end();
    }
  });

  test('pluggable stdio carrier and unauthenticated client rejection', async () => {
    await masterConn.registerProvider({
      service: 'stdio-probe-svc',
      role: 'authority',
      generation: 1,
      onStream() { return { ok: true }; },
    });
    const c2s = new PassThrough();
    const s2c = new PassThrough();
    hub.attachStdio(c2s, s2c);
    const stdioConn = createGatewayConnector({
      machineId: 'stdio-node',
      auth: { scheme: 'bearer', token: 'tok-edge-a' },
      openCarrier: async () => {
        const frameL = [];
        const closeL = [];
        const parser = createLengthPrefixedParser(f => frameL.forEach(fn => fn(f)));
        s2c.on('data', parser);
        s2c.on('close', () => closeL.forEach(fn => fn()));
        return {
          url: 'stdio://mock-tunnel',
          ready: Promise.resolve(),
          send: buf => c2s.write(packLengthPrefixed(buf)),
          close: () => { c2s.end(); s2c.end(); },
          onFrame: fn => frameL.push(fn),
          onClose: fn => closeL.push(fn),
          onError: () => {},
        };
      },
    });
    await stdioConn.start();
    const stdioDisc = await stdioConn.discover({ service: 'stdio-probe-svc' });
    assert.ok(stdioDisc.length >= 1, 'Stdio carrier must see full Hub service registry');
    await stdioConn.close();

    // 7. Reject unauthenticated client cleanly
    const badConn = createGatewayConnector({
      machineId: 'intruder',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'wrong-token' },
    });
    await assert.rejects(() => badConn.start(), /auth-invalid/u);
    await badConn.close();
  });

  test('bidirectional stream parity and pre-onData banner buffering', async () => {
    await masterConn.registerProvider({
      service: 'parity-roster',
      role: 'authority',
      generation: 2,
      onStream(stream) {
        stream.onData(d => { stream.write(Buffer.concat([Buffer.from('AUTH-GEN2:'), d])); });
        return { ok: true };
      },
    });
    await edgeBConn.registerProvider({
      service: 'parity-ssh',
      role: 'user',
      generation: 1,
      onStream(stream) {
        stream.onData(d => { stream.write(Buffer.concat([Buffer.from('USER-SSH:'), d])); });
        return { ok: true };
      },
    });
    // Regression: bidirectional streamId parity (nodeB handles inbound stream AND opens outbound stream simultaneously!)
    const inboundHold = await edgeAConn.openStream({ service: 'parity-ssh', role: 'user', machineId: 'workstation-b' });
    const outboundFromB = await edgeBConn.openStream({ service: 'parity-roster' });
    const outBReply = collectOnce(outboundFromB.stream, 'AUTH-GEN2:from-b'.length);
    outboundFromB.stream.write('from-b');
    assert.equal((await outBReply).toString('utf8'), 'AUTH-GEN2:from-b');
    const inAReply = collectOnce(inboundHold.stream, 'USER-SSH:still-alive'.length);
    inboundHold.stream.write('still-alive');
    assert.equal((await inAReply).toString('utf8'), 'USER-SSH:still-alive');
    outboundFromB.stream.end();
    inboundHold.stream.end();

    // Regression: immediate provider banner (pre-onData buffering)
    const bannerSvc = createTcpServer(sock => { sock.write('SSH-2.0-APERTURE-BANNER\r\n'); });
    await new Promise(r => bannerSvc.listen(0, '127.0.0.1', r));
    try {
      await registerDualTierSshProviders(edgeBConn, {
        machineId: 'workstation-b',
        generation: 2,
        userTarget: { port: bannerSvc.address().port },
      });
      const bannerStream = await edgeAConn.openStream({ service: 'ssh', role: 'user', machineId: 'workstation-b' });
      await sleep(25); // Deliberately attach onData AFTER banner arrived!
      const bannerGot = await collectOnce(bannerStream.stream, 'SSH-2.0-APERTURE-BANNER\r\n'.length);
      assert.equal(bannerGot.toString('utf8'), 'SSH-2.0-APERTURE-BANNER\r\n', 'Pre-onData SSH banner must be buffered');
      bannerStream.stream.end();
    } finally {
      bannerSvc.close();
    }
  });

  test('open-ok spoof guard rejects unapproved consumer DATA frames', async () => {
    let spoofReceivedData = false;
    let releaseProviderDeny;
    const providerOpened = new Promise(resolve => { releaseProviderDeny = resolve; });
    await edgeBConn.registerProvider({
      service: 'strict-deny',
      role: 'admin',
      generation: 1,
      async onStream(stream) {
        stream.onData(() => { spoofReceivedData = true; });
        await providerOpened;
        return { ok: false, code: 'denied', message: 'nope' };
      },
    });
    const rawWs = new WebSocket(wsUrl);
    rawWs.binaryType = 'arraybuffer';
    const waitControl = (wantOp) => new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`Timed out waiting for control op=${wantOp}`)), 3000);
      const onMsg = (ev) => {
        const frame = decodeFrame(Buffer.from(ev.data));
        if (frame.type === FRAME_CONTROL && frame.message.op === wantOp) {
          clearTimeout(t);
          rawWs.removeEventListener('message', onMsg);
          resolve(frame.message);
        }
      };
      rawWs.addEventListener('message', onMsg);
    });
    try {
      await new Promise(r => rawWs.addEventListener('open', r, { once: true }));
      const helloOk = waitControl('hello-ok');
      rawWs.send(encodeControl({ op: 'hello', protocols: ['aperture-gw/1'], machineId: 'spoof-client', auth: { scheme: 'bearer', token: 'tok-edge-a' } }));
      await helloOk;

      const openErr = waitControl('open-err');
      rawWs.send(encodeControl({ op: 'open', streamId: 1, service: 'strict-deny', role: 'admin', machineId: 'workstation-b' }));
      rawWs.send(encodeControl({ op: 'open-ok', streamId: 1 }));
      rawWs.send(encodeData(1, Buffer.from('BYPASSED-DATA')));
      await sleep(25);
      releaseProviderDeny();
      const errMsg = await openErr;
      assert.equal(errMsg.code, 'denied');
      assert.equal(spoofReceivedData, false, 'Consumer spoofed open-ok must never deliver DATA to provider');
    } finally {
      rawWs.close();
    }
  });

  test('>1 MiB chunked transfer and connector.close() stream notification', async () => {
    await masterConn.registerProvider({
      service: 'bulk-echo',
      role: 'authority',
      generation: 1,
      onStream(stream) {
        stream.onData(d => stream.write(d));
        return { ok: true };
      },
    });
    const bulkOpen = await edgeAConn.openStream({ service: 'bulk-echo' });
    const bigBuf = Buffer.alloc(1_500_000, 0x61);
    const bulkReply = collectOnce(bulkOpen.stream, bigBuf.length);
    bulkOpen.stream.write(bigBuf);
    assert.equal((await bulkReply).length, bigBuf.length, 'Expected >1 MiB chunked echo to succeed');
    bulkOpen.stream.end();

    const closeCheckConn = createGatewayConnector({
      machineId: 'close-check',
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token: 'tok-edge-a' },
    });
    await closeCheckConn.start();
    const sClose = await closeCheckConn.openStream({ service: 'bulk-echo' });
    let closedFired = false;
    sClose.stream.onClose(() => { closedFired = true; });
    await closeCheckConn.close();
    assert.equal(closeCheckConn.connected, false);
    assert.equal(closedFired, true);
  });

  test('CLI helpers, admin grant expiry window, and Switchframe generation watcher', async () => {
    assert.equal(canonicalJson({ b: 2, a: 1, skip: undefined, arr: [1, undefined] }), '{"a":1,"arr":[1,null],"b":2}');
    const vCheck = createAdminGrantVerifier({ trustedPublicKeys: { k1: adminKeys.publicKeyPem }, localMachineId: 'host-x' });
    const nowIso = new Date(Date.now() + 20_000).toISOString();
    const earlierIso = new Date(Date.now() + 5_000).toISOString();
    const badWinPayload = { version: 1, kind: 'admin-ssh-grant', principal: 'op', targetMachine: 'host-x', scope: 'single', issuedAt: nowIso, expiresAt: earlierIso, nonce: '0123456789abcdef' };
    const badWinSig = cryptoSign(null, Buffer.from(canonicalJson(badWinPayload), 'utf8'), adminKeys.privateKeyPem).toString('base64');
    assert.equal(vCheck({ payload: badWinPayload, signatureB64: badWinSig, keyId: 'k1' }).code, 'grant-expired');

    const parsed = parseArgs(['connect', '--config=/tmp/a.json', '--generation=3']);
    assert.equal(parsed.flags.config, '/tmp/a.json');
    assert.equal(parsed.flags.generation, '3');

    assert.notEqual(defaultConnectorPipe('box-1', null, 1), defaultConnectorPipe('box-1', null, 2));

    const tmpSelDir = mkdtempSync(join(tmpdir(), 'gw-sel-'));
    try {
      const selPath = join(tmpSelDir, 'current.json');
      writeFileSync(selPath, JSON.stringify({ generation: 1 }));
      let gen2Retired = false;
      let resolveRetired;
      const retiredPromise = new Promise(r => { resolveRetired = r; });
      const w2 = watchSwitchframeGeneration(selPath, 2, () => { gen2Retired = true; resolveRetired(); }, { intervalMs: 10 });
      try {
        await sleep(30);
        assert.equal(gen2Retired, false, 'Gen 2 must NOT retire while selectionFile still reports Gen 1');
        writeFileSync(selPath, JSON.stringify({ generation: 2 }));
        await sleep(30);
        assert.equal(gen2Retired, false, 'Gen 2 stays active when selectionFile moves to Gen 2');
        writeFileSync(selPath, JSON.stringify({ generation: 3 }));
        let retireTimer;
        try {
          await Promise.race([
            retiredPromise,
            new Promise((_, reject) => {
              retireTimer = setTimeout(() => reject(new Error('Timed out waiting for Gen 2 retirement')), 2000);
            }),
          ]);
        } finally {
          clearTimeout(retireTimer);
        }
        assert.equal(gen2Retired, true, 'Gen 2 must retire when selectionFile advances to Gen 3');
      } finally {
        clearInterval(w2);
      }
    } finally {
      rmSync(tmpSelDir, { recursive: true, force: true });
    }
  });

  test('multi-namespace connector loader, drop-in discovery, and per-namespace auth reload', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gw-multi-'));
    try {
      // 1. Legacy single-namespace config remains valid.
      const singlePath = join(dir, 'single.json');
      writeFileSync(singlePath, JSON.stringify({
        schemaVersion: 1,
        machineId: 'ws-a',
        namespace: 'alpha',
        endpoints: ['wss://gw-a.example.org/gw'],
        auth: { scheme: 'bearer', token: 'tok-a' },
      }));
      const singleLoaded = loadGatewayConnectorEntries({ cfgPath: singlePath });
      assert.equal(singleLoaded.entries.length, 1);
      assert.equal(singleLoaded.entries[0].namespace, 'alpha');

      // 2. Multi-namespace `namespaces` map + sibling `gateway-connectors.d/*.json` drop-in.
      const multiDir = join(dir, 'multi');
      const dropInDir = join(multiDir, 'gateway-connectors.d');
      mkdirSync(dropInDir, { recursive: true });
      const multiPath = join(multiDir, 'gateway-connector.json');
      writeFileSync(multiPath, JSON.stringify({
        schemaVersion: 1,
        namespaces: {
          work: {
            machineId: 'ws-a',
            endpoints: ['wss://work-gw.example.org/gw'],
            auth: { scheme: 'bearer', token: 'tok-work-1' },
          },
        },
      }));
      const homeDropIn = join(dropInDir, 'home.json');
      writeFileSync(homeDropIn, JSON.stringify({
        schemaVersion: 1,
        machineId: 'ws-a',
        endpoints: ['wss://lan-gw.example.org/gw', 'wss://cloud-gw.example.org/gw'],
        auth: { scheme: 'jwt', token: 'tok-home-1' },
      }));

      const loaded = loadGatewayConnectorEntries({ cfgPath: multiPath });
      assert.equal(loaded.multiNamespace, true);
      assert.deepEqual(loaded.entries.map(e => e.namespace).sort(), ['home', 'work']);

      // Re-reading auth on demand resolves the updated per-namespace auth block.
      writeFileSync(multiPath, JSON.stringify({
        schemaVersion: 1,
        namespaces: {
          work: {
            machineId: 'ws-a',
            endpoints: ['wss://work-gw.example.org/gw'],
            auth: { scheme: 'bearer', token: 'tok-work-2' },
          },
        },
      }));
      const workEntry = loaded.entries.find(e => e.namespace === 'work');
      assert.equal(resolveConnectorEntryAuthSpec(workEntry).token, 'tok-work-2');

      // 3. Malformed independent drop-in is quarantined without killing valid namespaces,
      //    while prospective cfgPath and drop-in dir remain watched!
      writeFileSync(join(dropInDir, 'broken.json'), '{not valid json');
      const isolated = loadGatewayConnectorEntries({ cfgPath: multiPath });
      assert.deepEqual(isolated.entries.map(e => e.namespace).sort(), ['home', 'work']);
      assert.equal(isolated.errors.length, 1);
      assert.ok(isolated.watchPaths.includes(multiPath));
      assert.ok(isolated.watchDirs.includes(dropInDir));
      rmSync(join(dropInDir, 'broken.json'));

      // 4. Duplicate namespace across main file and drop-in still fails closed!
      writeFileSync(join(dropInDir, 'work.json'), JSON.stringify({
        schemaVersion: 1,
        machineId: 'ws-a',
        endpoints: ['wss://dup.example.org/gw'],
      }));
      assert.throws(() => loadGatewayConnectorEntries({ cfgPath: multiPath }), /Duplicate Gateway connector namespace "work"/u);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('3-tier SSH fallback: Gateway first, direct-LAN fallback on unreachable for user role only', async () => {
    const lanSrv = createTcpServer(sock => {
      sock.on('error', () => {});
      sock.write('SSH-2.0-DIRECT-LAN\r\n');
    });
    await new Promise(r => lanSrv.listen(0, '127.0.0.1', r));
    const lanPort = lanSrv.address().port;

    try {
      // Gateway succeeds -> never touches fallback.
      const gwOk = await openSshTransportWithFallback({
        pipePath: 'unused',
        machineId: 'node-1',
        role: 'user',
        fallbackHost: '127.0.0.1',
        fallbackPort: lanPort,
        openGatewayStreamFn: async () => ({ socket: new PassThrough(), initialData: null }),
      });
      assert.equal(gwOk.via, 'gateway');

      // Gateway unreachable -> falls back to direct LAN TCP for role=user.
      const fb = await openSshTransportWithFallback({
        pipePath: 'unused',
        machineId: 'node-1',
        role: 'user',
        fallbackHost: '127.0.0.1',
        fallbackPort: lanPort,
        openGatewayStreamFn: async () => { throw new Error('Gateway connector is offline (no-provider)'); },
      });
      assert.equal(fb.via, 'direct-lan-fallback');
      const banner = await new Promise((resolveBanner, rejectBanner) => {
        const t = setTimeout(() => rejectBanner(new Error('LAN banner timeout')), 3000);
        fb.socket.once('data', d => { clearTimeout(t); resolveBanner(d.toString('utf8')); });
      });
      assert.equal(banner, 'SSH-2.0-DIRECT-LAN\r\n');
      fb.socket.destroy();

      // Real Gateway errors (`timed out`, `provider-not-found` even for machine named `auth-server`,
      // and `Gateway carrier closed`) trigger user fallback, while Hub auth rejection preserved through
      // offline connector IPC MUST NOT fall back!
      const fbProviderMissing = await openSshTransportWithFallback({
        pipePath: 'unused',
        machineId: 'auth-server',
        role: 'user',
        fallbackHost: '127.0.0.1',
        fallbackPort: lanPort,
        openGatewayStreamFn: async () => { throw new Error('provider-not-found: No live provider for ssh on auth-server'); },
      });
      assert.equal(fbProviderMissing.via, 'direct-lan-fallback');
      fbProviderMissing.socket.destroy();

      const fbCarrierClosed = await openSshTransportWithFallback({
        pipePath: 'unused',
        machineId: 'node-1',
        role: 'user',
        fallbackHost: '127.0.0.1',
        fallbackPort: lanPort,
        openGatewayStreamFn: async () => { throw new Error('Gateway carrier closed'); },
      });
      assert.equal(fbCarrierClosed.via, 'direct-lan-fallback');
      fbCarrierClosed.socket.destroy();

      const fbTimedOut = await openSshTransportWithFallback({
        pipePath: 'unused',
        machineId: 'node-1',
        role: 'user',
        fallbackHost: '127.0.0.1',
        fallbackPort: lanPort,
        openGatewayStreamFn: async () => { throw new Error('Gateway open stream timed out for ssh'); },
      });
      assert.equal(fbTimedOut.via, 'direct-lan-fallback');
      fbTimedOut.socket.destroy();

      // End-to-end: Hub auth rejection on an allowOfflineStart connector MUST refuse direct-LAN fallback!
      const authRejectPipe = defaultConnectorPipe('auth-reject-fallback-check', null, 1);
      const authRejectConn = createGatewayConnector({
        machineId: 'bad-creds-node',
        endpoints: [wsUrl],
        auth: { scheme: 'bearer', token: 'wrong-token' },
        pipePath: authRejectPipe,
        allowOfflineStart: true,
      });
      await authRejectConn.start();
      try {
        await assert.rejects(() => openSshTransportWithFallback({
          pipePath: authRejectPipe,
          machineId: 'node-1',
          role: 'user',
          fallbackHost: '127.0.0.1',
          fallbackPort: lanPort,
        }), /auth refused|auth rejected/iu);
      } finally {
        await authRejectConn.close();
      }

      // role=admin must refuse --fallback-host outright.
      await assert.rejects(() => openSshTransportWithFallback({
        pipePath: 'unused',
        machineId: 'node-1',
        role: 'admin',
        fallbackHost: '127.0.0.1',
        fallbackPort: lanPort,
        openGatewayStreamFn: async () => { throw new Error('offline'); },
      }), /forbidden for role "admin"/u);
    } finally {
      lanSrv.close();
    }
  });

  test('Authelia JWKS stale-grace resilience and composite multi verifier (local JWT + Authelia)', async () => {
    const localKeys = generateKeyPairSync('ed25519');
    const oidcKeys = generateKeyPairSync('ed25519');
    const oidcJwk = { ...oidcKeys.publicKey.export({ format: 'jwk' }), kid: 'authelia-k1', alg: 'EdDSA', use: 'sig' };
    let idpMode = 'ok';

    const autheliaVerifier = createAutheliaVerifier({
      issuer: 'https://auth.example.org',
      audience: 'aperture-gw',
      jwksUri: 'https://auth.example.org/jwks.json',
      jwksCacheTtlMs: 20,
      jwksRefreshCooldownMs: 25,
      jwksStaleGraceMs: 60_000,
      fetchImpl: async () => {
        if (idpMode === 'down') throw new Error('connect ECONNREFUSED');
        if (idpMode === 'empty-keys') return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [] }) };
        return { ok: true, status: 200, text: async () => JSON.stringify({ keys: [oidcJwk] }) };
      },
    });
    const localJwtVerifier = createJwtVerifier({
      publicKeyPem: localKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      issuer: 'https://local.example.org',
      audience: 'aperture-gw',
    });
    const multi = createMultiVerifier([localJwtVerifier, autheliaVerifier]);

    const nowSec = Math.floor(Date.now() / 1000);
    const headerWithKid = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'authelia-k1' })).toString('base64url');
    const oidcPayload = Buffer.from(JSON.stringify({
      iss: 'https://auth.example.org', aud: 'aperture-gw', preferred_username: 'alice',
      groups: ['operators'], iat: nowSec - 5, exp: nowSec + 300,
    })).toString('base64url');
    const oidcSig = cryptoSign(null, Buffer.from(`${headerWithKid}.${oidcPayload}`, 'utf8'), oidcKeys.privateKey).toString('base64url');
    const oidcJwt = `${headerWithKid}.${oidcPayload}.${oidcSig}`;

    const localJwt = makeSignedJwt(localKeys.privateKey, {
      iss: 'https://local.example.org', aud: 'aperture-gw', sub: 'host-node-1',
      roles: ['provider', 'user'], iat: nowSec - 5, exp: nowSec + 300,
    });

    // Warm JWKS cache while IdP is up.
    assert.equal((await multi({ auth: { scheme: 'jwt', token: oidcJwt } })).ok, true);
    // IdP goes down & cache TTL expires -> stale-grace keeps verifying valid Authelia JWTs, AND local JWT still passes!
    idpMode = 'down';
    await sleep(35);
    const staleAuthelia = await multi({ auth: { scheme: 'jwt', token: oidcJwt } });
    assert.equal(staleAuthelia.ok, true);
    assert.equal(staleAuthelia.verifierIndex, 1);

    // HTTP 200 JWKS response removing signing keys (`{"keys":[]}`) MUST fail closed and evict cache!
    idpMode = 'empty-keys';
    await sleep(35);
    const revokedAuthelia = await autheliaVerifier({ auth: { scheme: 'jwt', token: oidcJwt } });
    assert.equal(revokedAuthelia.ok, false);

    const localOk = await multi({ auth: { scheme: 'jwt', token: localJwt } });
    assert.equal(localOk.ok, true);
    assert.equal(localOk.verifierIndex, 0);

    // Invalid token still fails closed across all verifiers.
    const bad = await multi({ auth: { scheme: 'jwt', token: 'not.a.jwt' } });
    assert.equal(bad.ok, false);
  });

  test('[os-boundary] healthzMode "minimal" omits inventory counts and state summary while "full" preserves them', async () => {
    const verify = createStaticTokenVerifier({ tok: { principal: 'op@example.org', roles: ['gateway-client'] } });
    assert.throws(() => createGatewayHub({ verifyAuth: verify, healthzMode: 'invalid' }), /Invalid healthzMode/u);

    const tmpStateDir = mkdtempSync(join(tmpdir(), 'gw-healthz-'));
    const minHub = createGatewayHub({
      verifyAuth: verify,
      healthzMode: 'minimal',
      statePath: join(tmpStateDir, 'state.json'),
    });
    const fullHub = createGatewayHub({ verifyAuth: verify, healthzMode: 'full' });
    const minAddr = await minHub.listen(0, '127.0.0.1');
    const fullAddr = await fullHub.listen(0, '127.0.0.1');
    const conn = createGatewayConnector({
      machineId: 'healthz-node',
      endpoints: [`ws://127.0.0.1:${minAddr.port}/gw`],
      auth: { scheme: 'bearer', token: 'tok' },
    });
    try {
      await conn.start();
      const minRes = await fetch(`http://127.0.0.1:${minAddr.port}/healthz`);
      assert.equal(minRes.status, 200);
      assert.equal(minRes.headers.get('cache-control'), 'no-store');
      const minBody = await minRes.json();
      assert.deepEqual(minBody, { ok: true });

      const fullRes = await fetch(`http://127.0.0.1:${fullAddr.port}/healthz`);
      assert.equal(fullRes.status, 200);
      const fullBody = await fullRes.json();
      assert.equal(fullBody.ok, true);
      assert.equal(typeof fullBody.protocol, 'string');
      assert.equal(typeof fullBody.connections, 'number');
      assert.equal(typeof fullBody.providers, 'number');
    } finally {
      await conn.close();
      await minHub.close();
      await fullHub.close();
      rmSync(tmpStateDir, { recursive: true, force: true });
    }
  });

  test('on-demand WebSocket upgrade headers (getHeaders + wsHeaders file/command) pass edge auth and rotate cleanly', async () => {
    // Validation rejects reserved handshake headers, bad header names, and CR/LF without leaking values.
    assert.throws(() => normalizeUpgradeHeaders({ Host: 'evil.example' }), /reserved/u);
    assert.throws(() => normalizeUpgradeHeaders({ 'Sec-WebSocket-Key': 'abc' }), /reserved/u);
    assert.throws(() => normalizeUpgradeHeaders({ 'Bad Header': 'val' }), /header name/u);
    assert.throws(
      () => normalizeUpgradeHeaders({ 'X-Edge-Secret': 'top-secret-value\r\nX-Injected: 1' }),
      err => /Invalid headers value for header "X-Edge-Secret"/u.test(err.message) && !err.message.includes('top-secret-value'),
    );
    assert.deepEqual(
      mergeUpgradeHeaders({ 'X-Edge-Id': 'old', 'X-Static': 'keep' }, { 'x-edge-id': 'new' }),
      { 'X-Static': 'keep', 'x-edge-id': 'new' },
    );

    // Real HTTP reverse-proxy edge gate in front of Gateway Hub requiring rotating service-token headers.
    const { createServer: createHttpServer } = await import('node:http');
    const { connect: createNetConnect } = await import('node:net');
    const verify = createStaticTokenVerifier({ 'tok-edge': { principal: 'op@example.org', roles: ['gateway-client'] } });
    const gatedHub = createGatewayHub({ verifyAuth: verify, healthzMode: 'minimal' });
    const hubAddr = await gatedHub.listen(0, '127.0.0.1');

    let expectedSecret = 'secret-v1';
    const seenEdgeHeaders = [];
    const activeProxySockets = new Set();
    const edgeProxy = createHttpServer((req, res) => { res.writeHead(403); res.end('Edge denied'); });
    edgeProxy.on('upgrade', (req, clientSocket, head) => {
      const cid = req.headers['x-edge-client-id'];
      const csec = req.headers['x-edge-client-secret'];
      seenEdgeHeaders.push({ cid, csec });
      if (cid !== 'svc-client-1' || csec !== expectedSecret) {
        clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      const upstream = createNetConnect(hubAddr.port, '127.0.0.1', () => {
        activeProxySockets.add(clientSocket);
        activeProxySockets.add(upstream);
        const cleanupPair = () => {
          activeProxySockets.delete(clientSocket);
          activeProxySockets.delete(upstream);
        };
        clientSocket.once('close', cleanupPair);
        upstream.once('close', cleanupPair);
        const upgradeReq = [
          `GET ${req.url} HTTP/1.1`,
          `Host: 127.0.0.1:${hubAddr.port}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Version: ${req.headers['sec-websocket-version'] || '13'}`,
          `Sec-WebSocket-Key: ${req.headers['sec-websocket-key'] || ''}`,
          '\r\n',
        ].join('\r\n');
        upstream.write(upgradeReq);
        if (head?.length) upstream.write(head);
        clientSocket.pipe(upstream);
        upstream.pipe(clientSocket);
      });
      upstream.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => upstream.destroy());
    });
    await new Promise(r => edgeProxy.listen(0, '127.0.0.1', r));
    const proxyPort = edgeProxy.address().port;

    let currentSecret = 'secret-v1';
    const gatedConn = createGatewayConnector({
      machineId: 'edge-node-1',
      endpoints: [`ws://127.0.0.1:${proxyPort}/gw`],
      getHeaders: async () => ({ 'X-Edge-Client-Id': 'svc-client-1', 'X-Edge-Client-Secret': currentSecret }),
      auth: { scheme: 'bearer', token: 'tok-edge' },
      minReconnectMs: 25,
      maxReconnectMs: 100,
    });
    const noHeaderConn = createGatewayConnector({
      machineId: 'edge-node-2',
      endpoints: [`ws://127.0.0.1:${proxyPort}/gw`],
      auth: { scheme: 'bearer', token: 'tok-edge' },
    });

    const tmpDir = mkdtempSync(join(tmpdir(), 'gw-wsheaders-'));
    try {
      // Missing edge headers fails closed with edge-auth-rejected (not generic unreachable).
      await assert.rejects(
        () => noHeaderConn.start(),
        err => err.code === 'edge-auth-rejected' && /HTTP 403/u.test(err.message),
      );

      // Edge HTTP 403 rejection with allowOfflineStart preserves auth refusal and blocks direct-LAN SSH fallback.
      const edgeRejectedConn = createGatewayConnector({
        machineId: 'edge-node-403',
        endpoints: [`ws://127.0.0.1:${proxyPort}/gw`],
        getHeaders: async () => ({ 'X-Edge-Client-Id': 'svc-client-1', 'X-Edge-Client-Secret': 'expired-secret' }),
        auth: { scheme: 'bearer', token: 'tok-edge' },
        allowOfflineStart: true,
        minReconnectMs: 60_000,
      });
      try {
        await edgeRejectedConn.start();
        let capturedErr = null;
        await assert.rejects(
          () => edgeRejectedConn.openStream({ service: 'ssh', role: 'user', machineId: 'edge-node-1' }),
          err => { capturedErr = err; return /Gateway auth refused:.*HTTP 403/u.test(err.message); },
        );
        // Confirm openSshTransportWithFallback refuses direct-LAN fallback for this error.
        let directCalled = false;
        await assert.rejects(
          () => openSshTransportWithFallback({
            pipePath: 'unused',
            machineId: 'edge-node-1',
            role: 'user',
            fallbackHost: '127.0.0.1',
            fallbackPort: 22,
            openGatewayStreamFn: async () => { throw capturedErr; },
            openDirectTcpFn: async () => { directCalled = true; throw new Error('should not be called'); },
          }),
          /Gateway auth refused/u,
        );
        assert.equal(directCalled, false);
      } finally {
        await edgeRejectedConn.close();
      }

      // Header-provider failure with allowOfflineStart preserves auth refusal (never masquerades as offline).
      const refusedHeaderConn = createGatewayConnector({
        machineId: 'edge-node-3',
        endpoints: [`ws://127.0.0.1:${proxyPort}/gw`],
        getHeaders: async () => { throw new Error('edge credential unavailable'); },
        auth: { scheme: 'bearer', token: 'tok-edge' },
        allowOfflineStart: true,
        minReconnectMs: 60_000,
      });
      try {
        await refusedHeaderConn.start();
        await assert.rejects(
          () => refusedHeaderConn.openStream({ service: 'ssh', role: 'user', machineId: 'edge-node-1' }),
          /Gateway auth refused: edge credential unavailable/u,
        );
      } finally {
        await refusedHeaderConn.close();
      }

      // With on-demand getHeaders, connector succeeds and authenticates cleanly.
      await gatedConn.start();
      assert.equal(gatedConn.connected, true);
      assert.deepEqual(seenEdgeHeaders.at(-1), { cid: 'svc-client-1', csec: 'secret-v1' });

      // Test wsHeaders loader + headersFile (with UTF-8 BOM!) + command + reload spec resolution.
      const headersFile = join(tmpDir, 'edge-headers.json');
      writeFileSync(headersFile, `\uFEFF${JSON.stringify({ 'X-Edge-Client-Id': 'file-id', 'X-Edge-Client-Secret': 'file-sec' })}`);
      const badJsonFile = join(tmpDir, 'bad-headers.json');
      writeFileSync(badJsonFile, '{ super-secret-unquoted-token }');
      await assert.rejects(
        () => resolveWsHeadersSpecAsync({ headersFile: badJsonFile }),
        err => /invalid JSON/u.test(err.message) && !err.message.includes('super-secret-unquoted-token'),
      );
      await assert.rejects(
        () => resolveWsHeadersSpecAsync({
          command: process.execPath,
          args: ['-e', 'process.stderr.write("leaked-secret-stderr"); process.exit(7);'],
        }),
        err => /exit code 7/u.test(err.message) && !err.message.includes('leaked-secret-stderr'),
      );
      const dropInDir = join(tmpDir, 'gateway-connectors.d');
      mkdirSync(dropInDir, { recursive: true });
      const fileEntryPath = join(dropInDir, 'alpha.json');
      writeFileSync(fileEntryPath, JSON.stringify({
        schemaVersion: 1,
        machineId: 'node-alpha',
        namespace: 'alpha',
        endpoints: [`ws://127.0.0.1:${proxyPort}/gw`],
        wsHeaders: { headersFile, headers: { 'X-Static': 'one' } },
        auth: { scheme: 'bearer', token: 'tok-edge' },
      }));
      const cmdEntryPath = join(dropInDir, 'beta.json');
      writeFileSync(cmdEntryPath, JSON.stringify({
        schemaVersion: 1,
        machineId: 'node-beta',
        namespace: 'beta',
        endpoints: [`ws://127.0.0.1:${proxyPort}/gw`],
        wsHeaders: {
          command: process.execPath,
          args: ['-e', 'process.stdout.write(JSON.stringify({"X-Edge-Client-Id":"cmd-id","X-Edge-Client-Secret":"cmd-sec"}))'],
        },
        auth: { scheme: 'bearer', token: 'tok-edge' },
      }));
      const loaded = loadGatewayConnectorEntries({ connectorsDir: dropInDir });
      assert.equal(loaded.entries.length, 2);
      assert.ok(loaded.watchPaths.includes(headersFile));

      const alphaEntry = loaded.entries.find(e => e.namespace === 'alpha');
      const betaEntry = loaded.entries.find(e => e.namespace === 'beta');
      assert.deepEqual(
        await resolveWsHeadersSpecAsync(resolveConnectorEntryWsHeadersSpec(alphaEntry)),
        { 'X-Static': 'one', 'X-Edge-Client-Id': 'file-id', 'X-Edge-Client-Secret': 'file-sec' },
      );

      const trackedChildren = new Set();
      assert.deepEqual(
        await resolveWsHeadersSpecAsync(resolveConnectorEntryWsHeadersSpec(betaEntry), trackedChildren),
        { 'X-Edge-Client-Id': 'cmd-id', 'X-Edge-Client-Secret': 'cmd-sec' },
      );
      assert.equal(trackedChildren.size, 0);

      // Reject both headersFile and command simultaneously.
      await assert.rejects(
        () => resolveWsHeadersSpecAsync({ headersFile, command: process.execPath }),
        /cannot specify both headersFile and command/u,
      );

      // Rotate expected secret on edge, drop the active tunnel, and confirm the SAME connector
      // re-invokes getHeaders() on automatic reconnect and re-establishes with v2!
      expectedSecret = 'secret-v2';
      currentSecret = 'secret-v2';
      for (const s of [...activeProxySockets]) s.destroy();
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        if (gatedConn.connected && seenEdgeHeaders.at(-1)?.csec === 'secret-v2') break;
        await sleep(30);
      }
      assert.equal(gatedConn.connected, true);
      assert.deepEqual(seenEdgeHeaders.at(-1), { cid: 'svc-client-1', csec: 'secret-v2' });
    } finally {
      await noHeaderConn.close();
      await gatedConn.close();
      for (const s of [...activeProxySockets]) s.destroy();
      edgeProxy.close();
      await gatedHub.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('[os-boundary] browserAuth edgeJwt and OIDC PKCE gate /ui, authenticate /api/v1/* without Bearer prompt, and enforce CSRF/Origin', async () => {
    const { createServer: createHttpServer } = await import('node:http');
    const { createHash } = await import('node:crypto');
    const verify = createStaticTokenVerifier({ 'api-tok': { principal: 'cli@example.org', roles: ['user', 'admin'] } });

    // Fail closed when browserAuth is invalid/falsy (non-null), lacks stateStore, has malformed allowedPrincipals, or embeds URL userinfo.
    assert.throws(() => createGatewayHub({ verifyAuth: verify, browserAuth: '' }), /browserAuth config must be an object/u);
    assert.throws(() => createGatewayHub({ verifyAuth: verify, browserAuth: 0 }), /browserAuth config must be an object/u);
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', allowedPrincipals: ['a@example.org'] } },
      }),
      /requires a Gateway stateStore/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs' } },
      }),
      /allowedPrincipals or requiredGroup/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', requiredGroup: 'admins', allowedPrincipals: 'not-an-array' } },
      }),
      /must be a non-empty array/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { trustProxy: true, edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', allowedPrincipals: ['a@example.org'] } },
      }),
      /trustedProxyIps/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { trustedProxyIps: ['198.51.100.0/'], edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', allowedPrincipals: ['a@example.org'] } },
      }),
      /Invalid IPv4 CIDR/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', allowedPrincipals: ['a@example.org'], requiredGroup: '' } },
      }),
      /requiredGroup must be a non-empty string/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', allowedPrincipals: ['a@example.org'], clockSkewSec: '30' } },
      }),
      /clockSkewSec must be a finite number/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { oidc: { issuer: 'https://acct:pw@example.org', clientId: 'c1', redirectUri: 'https://gw.example.org/auth/callback', requiredGroup: 'admins' } },
      }),
      /userinfo/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { oidc: { issuer: 'https://idp.example.org', clientId: 'c1', redirectUri: 'https://gw.example.org/auth/callback', requiredGroup: 'admins', sessionSecret: 'too-short' } },
      }),
      /at least 32 random bytes/u,
    );
    assert.throws(
      () => createGatewayHub({
        verifyAuth: verify,
        browserAuth: { edgeJwt: { issuer: 'https://edge.example.org', audience: 'aud-1', jwksUri: 'https://edge.example.org/certs', allowedPrincipals: ['a@example.org'], roles: 'readonly' } },
      }),
      /roles must be a non-empty array/u,
    );

    const idpKeys = generateKeyPairSync('ed25519');
    const idpJwk = { ...idpKeys.publicKey.export({ format: 'jwk' }), kid: 'idp-k1', use: 'sig', alg: 'EdDSA' };
    let expectedChallenge = null;
    let issuedNonce = null;
    let forceBadNonce = false;
    let forceBadDiscoveryIssuer = false;
    let forceExtraUntrustedAud = false;
    let lastTokenAuthHeader = null;
    let oidcIssuer = '';
    let oidcIdp = null;
    let tmpState = null;
    let edgeHub = null;
    let oidcHub = null;

    try {
      oidcIdp = createHttpServer((req, res) => {
        const url = new URL(req.url, oidcIssuer);
        if (url.pathname === '/.well-known/openid-configuration') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            issuer: forceBadDiscoveryIssuer ? 'https://rogue.example.org' : oidcIssuer,
            authorization_endpoint: `${oidcIssuer}/authorize`,
            token_endpoint: `${oidcIssuer}/token`,
            jwks_uri: `${oidcIssuer}/jwks.json`,
          }));
          return;
        }
        if (url.pathname === '/jwks.json') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ keys: [idpJwk] }));
          return;
        }
        if (url.pathname === '/token' && req.method === 'POST') {
          lastTokenAuthHeader = req.headers.authorization || null;
          const chunks = [];
          req.on('data', c => chunks.push(c));
          req.on('end', () => {
            const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
            const verifier = params.get('code_verifier') || '';
            const computed = createHash('sha256').update(verifier, 'ascii').digest('base64url');
            if (!expectedChallenge || computed !== expectedChallenge) {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_grant' }));
              return;
            }
            const nowSec = Math.floor(Date.now() / 1000);
            const hdr = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'idp-k1' })).toString('base64url');
            const pay = Buffer.from(JSON.stringify({
              iss: oidcIssuer,
              aud: forceExtraUntrustedAud ? ['gw:client+1', 'untrusted-aud'] : 'gw:client+1',
              sub: 'alice-sub',
              preferred_username: 'alice',
              groups: ['admins'],
              nonce: forceBadNonce ? 'wrong-nonce' : issuedNonce,
              iat: nowSec - 5,
              exp: nowSec + 300,
            })).toString('base64url');
            const sig = cryptoSign(null, Buffer.from(`${hdr}.${pay}`, 'utf8'), idpKeys.privateKey).toString('base64url');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ id_token: `${hdr}.${pay}.${sig}`, token_type: 'Bearer' }));
          });
          return;
        }
        res.writeHead(404);
        res.end();
      });
      await new Promise(r => oidcIdp.listen(0, '127.0.0.1', r));
      oidcIssuer = `http://127.0.0.1:${oidcIdp.address().port}`;

      tmpState = mkdtempSync(join(tmpdir(), 'gw-sso-'));
      edgeHub = createGatewayHub({
        verifyAuth: verify,
        statePath: join(tmpState, 'edge-state.json'),
        browserAuth: {
          allowInsecureHttp: true,
          edgeJwt: {
            issuer: oidcIssuer,
            audience: 'edge-aud',
            jwksUri: `${oidcIssuer}/jwks.json`,
            subjectClaim: 'email',
            allowedPrincipals: ['operator@example.org'],
            allowInsecureHttp: true,
          },
        },
      });
      const edgeAddr = await edgeHub.listen(0, '127.0.0.1');
      const edgeBase = `http://127.0.0.1:${edgeAddr.port}`;
      // 1. Edge JWT mode: unauthenticated /ui returns 401 (never leaks SPA HTML!).
      const unauthUi = await fetch(`${edgeBase}/ui/`);
      assert.equal(unauthUi.status, 401);

      // Valid edge JWT for allowed email passes /ui, /api/v1/observatory, and /api/v1/rpc with CSRF+Origin.
      const nowSec = Math.floor(Date.now() / 1000);
      const mkEdgeJwt = (email, sub = 'edge-user-sub-1') => {
        const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'idp-k1' })).toString('base64url');
        const p = Buffer.from(JSON.stringify({ iss: oidcIssuer, aud: 'edge-aud', sub, email, iat: nowSec - 5, exp: nowSec + 300 })).toString('base64url');
        const s = cryptoSign(null, Buffer.from(`${h}.${p}`, 'utf8'), idpKeys.privateKey).toString('base64url');
        return `${h}.${p}.${s}`;
      };
      const goodEdgeJwt = mkEdgeJwt('Operator@Example.org');
      const otherEdgeJwt = mkEdgeJwt('intruder@example.org');
      // JWT missing configured `email` claim (only `sub`) MUST be rejected rather than falling back to `sub`.
      const subOnlyEdgeJwt = (() => {
        const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'idp-k1' })).toString('base64url');
        const p = Buffer.from(JSON.stringify({ iss: oidcIssuer, aud: 'edge-aud', sub: 'operator@example.org', iat: nowSec - 5, exp: nowSec + 300 })).toString('base64url');
        const s = cryptoSign(null, Buffer.from(`${h}.${p}`, 'utf8'), idpKeys.privateKey).toString('base64url');
        return `${h}.${p}.${s}`;
      })();

      assert.equal((await fetch(`${edgeBase}/ui/`, { headers: { 'Cf-Access-Jwt-Assertion': otherEdgeJwt } })).status, 401);
      assert.equal((await fetch(`${edgeBase}/ui/`, { headers: { 'Cf-Access-Jwt-Assertion': subOnlyEdgeJwt } })).status, 401);
      const okUi = await fetch(`${edgeBase}/ui/`, { headers: { 'Cf-Access-Jwt-Assertion': goodEdgeJwt } });
      assert.equal(okUi.status, 200);
      const html = await okUi.text();
      assert.ok(html.includes('const uiAuthMode = "sso";'));

      // Plain HTTP without allowInsecureHttp rejects browser auth with 400 (never issues/accepts insecure cookies).
      const httpsOnlyHub = createGatewayHub({
        verifyAuth: verify,
        statePath: join(tmpState, 'https-only-state.json'),
        browserAuth: {
          edgeJwt: {
            issuer: 'https://edge.example.org',
            audience: 'edge-aud',
            publicKeyPem: idpKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
            subjectClaim: 'email',
            allowedPrincipals: ['operator@example.org'],
          },
        },
      });
      const httpsOnlyAddr = await httpsOnlyHub.listen(0, '127.0.0.1');
      try {
        assert.equal((await fetch(`http://127.0.0.1:${httpsOnlyAddr.port}/ui/`)).status, 400);
      } finally {
        await httpsOnlyHub.close();
      }

      // CSRF & Origin guards enforced on POST /api/v1/rpc for browser credentials.
      const noCsrf = await fetch(`${edgeBase}/api/v1/rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Cf-Access-Jwt-Assertion': goodEdgeJwt, Origin: edgeBase },
        body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
      });
      assert.equal(noCsrf.status, 403);
      const badOrigin = await fetch(`${edgeBase}/api/v1/rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Cf-Access-Jwt-Assertion': goodEdgeJwt, 'X-Aperture-CSRF': '1', Origin: 'https://evil.example' },
        body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
      });
      assert.equal(badOrigin.status, 403);
      const okRpc = await fetch(`${edgeBase}/api/v1/rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Cf-Access-Jwt-Assertion': goodEdgeJwt, 'X-Aperture-CSRF': '1', Origin: edgeBase },
        body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
      });
      assert.equal(okRpc.status, 200);
      assert.equal((await okRpc.json()).ok, true);

      // Explicit Bearer API clients still work alongside browserAuth.
      const bearerObs = await fetch(`${edgeBase}/api/v1/observatory`, { headers: { Authorization: 'Bearer api-tok' } });
      assert.equal(bearerObs.status, 200);

      // 2. OIDC Auth Code + PKCE S256 mode (with special chars in client creds for RFC 6749 form-encoding).
      const testSessionKeyHex = '0123456789abcdef1023456789abcdef2023456789abcdef3023456789abcdef';
      oidcHub = createGatewayHub({
        verifyAuth: verify,
        statePath: join(tmpState, 'oidc-state.json'),
        browserAuth: {
          allowInsecureHttp: true,
          oidc: {
            issuer: oidcIssuer,
            clientId: 'gw:client+1',
            clientSecret: 'sec:ret+val',
            sessionSecret: testSessionKeyHex,
            redirectUri: 'http://127.0.0.1/auth/callback',
            requiredGroup: 'admins',
            allowInsecureHttp: true,
          },
        },
      });
      const oidcAddr = await oidcHub.listen(0, '127.0.0.1');
      const oidcBase = `http://127.0.0.1:${oidcAddr.port}`;

      // Mismatched discovery issuer fails closed with sanitized 502 before redirecting.
      forceBadDiscoveryIssuer = true;
      assert.equal((await fetch(`${oidcBase}/auth/login?next=%2Fui%2F`, { redirect: 'manual' })).status, 502);
      forceBadDiscoveryIssuer = false;

      const uiRedir = await fetch(`${oidcBase}/ui/`, { redirect: 'manual' });
      assert.equal(uiRedir.status, 302);
      assert.equal(uiRedir.headers.get('location'), '/auth/login?next=%2Fui%2F#');

      const loginRes = await fetch(`${oidcBase}/auth/login?next=%2Fui%2F`, { redirect: 'manual' });
      assert.equal(loginRes.status, 302);
      const txCookie = (loginRes.headers.getSetCookie?.() || [loginRes.headers.get('set-cookie')])[0].split(';')[0];
      const rawAuthLoc = loginRes.headers.get('location');
      assert.ok(rawAuthLoc.endsWith('#'));
      const authLoc = new URL(rawAuthLoc);
      assert.equal(authLoc.searchParams.get('code_challenge_method'), 'S256');
      assert.equal(authLoc.searchParams.get('scope'), 'openid profile email');
      expectedChallenge = authLoc.searchParams.get('code_challenge');
      issuedNonce = authLoc.searchParams.get('nonce');
      const stateVal = authLoc.searchParams.get('state');

      // Wrong state rejected WITHOUT clearing the active tab's transaction cookie.
      const badStateRes = await fetch(`${oidcBase}/auth/callback?code=c1&state=wrong`, {
        headers: { Cookie: txCookie },
        redirect: 'manual',
      });
      assert.equal(badStateRes.status, 400);
      assert.equal(badStateRes.headers.get('set-cookie'), null);

      // Wrong nonce rejected.
      forceBadNonce = true;
      const badNonceRes = await fetch(`${oidcBase}/auth/callback?code=c1&state=${encodeURIComponent(stateVal)}`, {
        headers: { Cookie: txCookie },
        redirect: 'manual',
      });
      assert.equal(badNonceRes.status, 401);
      forceBadNonce = false;

      // Untrusted extra audience in ID token rejected.
      forceExtraUntrustedAud = true;
      const badAudRes = await fetch(`${oidcBase}/auth/callback?code=c1&state=${encodeURIComponent(stateVal)}`, {
        headers: { Cookie: txCookie },
        redirect: 'manual',
      });
      assert.equal(badAudRes.status, 401);
      forceExtraUntrustedAud = false;

      // Valid callback issues policy-bound session cookie, form-encodes Basic auth, and redirects to /ui/.
      const cbRes = await fetch(`${oidcBase}/auth/callback?code=c1&state=${encodeURIComponent(stateVal)}`, {
        headers: { Cookie: txCookie },
        redirect: 'manual',
      });
      assert.equal(cbRes.status, 302);
      assert.equal(cbRes.headers.get('location'), '/ui/');
      assert.equal(
        lastTokenAuthHeader,
        `Basic ${Buffer.from('gw%3Aclient%2B1:sec%3Aret%2Bval', 'utf8').toString('base64')}`,
      );
      const setCookies = cbRes.headers.getSetCookie?.() || [];
      const sessionCookie = setCookies.find(c => c.startsWith('aperture_ui_session_'))?.split(';')[0];
      assert.ok(sessionCookie);

      const authedUi = await fetch(`${oidcBase}/ui/`, { headers: { Cookie: sessionCookie }, redirect: 'manual' });
      assert.equal(authedUi.status, 200);
      const authedRpc = await fetch(`${oidcBase}/api/v1/rpc`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: sessionCookie, 'X-Aperture-CSRF': '1', Origin: oidcBase },
        body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
      });
      assert.equal(authedRpc.status, 200);
      assert.equal((await authedRpc.json()).ok, true);

      // Policy change (tightened requiredGroup) invalidates previously signed session cookies even with same sessionSecret.
      const tightenedHub = createGatewayHub({
        verifyAuth: verify,
        statePath: join(tmpState, 'oidc-tightened-state.json'),
        browserAuth: {
          allowInsecureHttp: true,
          oidc: {
            issuer: oidcIssuer,
            clientId: 'gw:client+1',
            sessionSecret: testSessionKeyHex,
            redirectUri: 'http://127.0.0.1/auth/callback',
            requiredGroup: 'super-admins',
            allowInsecureHttp: true,
          },
        },
      });
      const tightenedAddr = await tightenedHub.listen(0, '127.0.0.1');
      try {
        const staleCookieRes = await fetch(`http://127.0.0.1:${tightenedAddr.port}/ui/`, {
          headers: { Cookie: sessionCookie },
          redirect: 'manual',
        });
        assert.equal(staleCookieRes.status, 302);
      } finally {
        await tightenedHub.close();
      }

      // Logout revokes session server-side so replaying the prior cookie fails closed.
      const logoutRes = await fetch(`${oidcBase}/auth/logout`, {
        method: 'POST',
        headers: { Cookie: sessionCookie, 'X-Aperture-CSRF': '1', Origin: oidcBase },
      });
      assert.equal(logoutRes.status, 200);
      const afterLogoutUi = await fetch(`${oidcBase}/ui/`, { headers: { Cookie: sessionCookie }, redirect: 'manual' });
      assert.equal(afterLogoutUi.status, 302);
    } finally {
      if (oidcHub) await oidcHub.close();
      if (edgeHub) await edgeHub.close();
      if (oidcIdp) await new Promise(r => oidcIdp.close(r));
      if (tmpState) rmSync(tmpState, { recursive: true, force: true });
    }
  });

  test('POST /api/v1/fleet/reconcile-nudge enforces admin auth, fans out over WebSocket, and nudges local Switchframe IPC', async () => {
    const verify = createStaticTokenVerifier({
      'admin-tok': { principal: 'admin@example.org', roles: ['admin', 'user'] },
      'scoped-admin-tok': { principal: 'scoped@example.org', roles: ['admin', 'user'], allowedMachines: ['nudge-node-a'] },
      'user-tok': { principal: 'user@example.org', roles: ['user'] },
    });
    const nudgeHub = createGatewayHub({ verifyAuth: verify });
    const addr = await nudgeHub.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${addr.port}`;
    const receivedA = [];
    const receivedB = [];
    const connA = createGatewayConnector({
      machineId: 'nudge-node-a',
      endpoints: [`ws://127.0.0.1:${addr.port}/gw`],
      auth: { scheme: 'bearer', token: 'user-tok' },
      onReconcileNudge: msg => receivedA.push(msg),
    });
    const connB = createGatewayConnector({
      machineId: 'nudge-node-b',
      endpoints: [`ws://127.0.0.1:${addr.port}/gw`],
      auth: { scheme: 'bearer', token: 'user-tok' },
      onReconcileNudge: msg => receivedB.push(msg),
    });

    const sfTmp = mkdtempSync(join(tmpdir(), 'gw-sf-nudge-'));
    const mockPipe = process.platform === 'win32'
      ? `\\\\.\\pipe\\gw-sf-nudge-${process.pid}-${Date.now()}`
      : join(sfTmp, 'sf-mock.sock');
    const receivedIpc = [];
    const mockSup = createTcpServer(sock => {
      let buf = '';
      sock.setEncoding('utf8');
      sock.on('data', chunk => {
        buf += chunk;
        const nl = buf.indexOf('\n');
        if (nl === -1) return;
        const req = JSON.parse(buf.slice(0, nl));
        receivedIpc.push(req);
        sock.end(`${JSON.stringify({ ok: true, accepted: true, suiteId: req.suiteId || null })}\n`);
      });
    });

    try {
      await connA.start();
      await connB.start();

      // Unauthenticated and non-admin callers fail closed.
      assert.equal((await fetch(`${base}/api/v1/fleet/reconcile-nudge`, { method: 'POST' })).status, 401);
      assert.equal((await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer user-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ suiteId: 'aperture-harness' }),
      })).status, 403);

      // Invalid suiteId or non-object body fails closed with 400.
      assert.equal((await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ suiteId: '../bad' }),
      })).status, 400);
      assert.equal((await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer admin-tok', 'Content-Type': 'application/json' },
        body: '["nudge-node-a"]',
      })).status, 400);

      // Targeted nudge delivers only to selected machine.
      const targetedRes = await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          suiteId: 'aperture-harness',
          branch: 'current',
          revision: 'abcdef1234567',
          source: 'unit-test',
          machines: ['nudge-node-a'],
        }),
      });
      assert.equal(targetedRes.status, 200);
      const targetedBody = await targetedRes.json();
      assert.equal(targetedBody.ok, true);
      assert.deepEqual(targetedBody.nudged, ['nudge-node-a']);

      // Machine-scoped admin token cannot target unauthorized machines and only broadcasts within allowedMachines.
      assert.equal((await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer scoped-admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ suiteId: 'aperture-harness', machines: ['nudge-node-b'] }),
      })).status, 403);
      const scopedBcast = await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer scoped-admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ suiteId: 'aperture-harness', source: 'scoped-ci' }),
      });
      assert.equal(scopedBcast.status, 200);
      assert.deepEqual((await scopedBcast.json()).nudged, ['nudge-node-a']);

      // Broadcast nudge reaches both connected peers.
      const bcastRes = await fetch(`${base}/api/v1/fleet/reconcile-nudge`, {
        method: 'POST',
        headers: { Authorization: 'Bearer admin-tok', 'Content-Type': 'application/json' },
        body: JSON.stringify({ suiteId: 'overlay-suite', branch: 'stable', source: 'ci' }),
      });
      assert.equal(bcastRes.status, 200);
      const bcastBody = await bcastRes.json();
      assert.deepEqual(bcastBody.nudged, ['nudge-node-a', 'nudge-node-b']);

      const deadline = Date.now() + 3000;
      while (Date.now() < deadline && (receivedA.length < 3 || receivedB.length < 1)) {
        await sleep(25);
      }
      assert.equal(receivedA.length, 3);
      assert.equal(receivedA[0].suiteId, 'aperture-harness');
      assert.equal(receivedA[0].revision, 'abcdef1234567');
      assert.equal(receivedB.length, 1);
      assert.equal(receivedB[0].suiteId, 'overlay-suite');

      // Missing supervisor.json skips cleanly without throwing.
      const missingRes = await nudgeLocalSwitchframeSupervisor({ switchframeRoot: sfTmp, suiteId: 'aperture-harness' });
      assert.equal(missingRes.ok, false);
      assert.equal(missingRes.skipped, true);

      // Live local Switchframe supervisor pipe under canonical runtime/supervisor.json receives { cmd: 'reconcile', suiteId, reason }.
      assert.equal(resolveSwitchframeRootFromFlags({ 'loadout-file': join(sfTmp, 'loadout', 'current.json') }), sfTmp);
      assert.equal(resolveSwitchframeRootFromFlags({ 'switchframe-root': sfTmp }), sfTmp);
      assert.equal(resolveSwitchframeRootFromFlags({}), null);
      await new Promise(r => mockSup.listen(mockPipe, r));
      mkdirSync(join(sfTmp, 'runtime'), { recursive: true });
      writeFileSync(join(sfTmp, 'runtime', 'supervisor.json'), JSON.stringify({ pipe: mockPipe }));
      const ipcReply = await nudgeLocalSwitchframeSupervisor({
        switchframeRoot: sfTmp,
        suiteId: 'aperture-harness',
        reason: 'gateway-nudge',
      });
      assert.equal(ipcReply.ok, true);
      assert.equal(ipcReply.accepted, true);
      assert.deepEqual(receivedIpc[0], { cmd: 'reconcile', suiteId: 'aperture-harness', reason: 'gateway-nudge' });
      assert.deepEqual(
        formatReconcileNudgeOutcome({ suiteId: 'aperture-harness', branch: 'current', revision: 'abcdef0123456789', source: 'github-actions' }, ipcReply),
        { event: 'gateway-connector-reconcile-nudge-delivered', suiteId: 'aperture-harness', branch: 'current', revision: 'abcdef012345', source: 'github-actions', ok: true },
      );
      assert.deepEqual(
        formatReconcileNudgeOutcome({ suiteId: 'aperture-harness' }, missingRes),
        { event: 'gateway-connector-reconcile-nudge-skipped', suiteId: 'aperture-harness', branch: null, revision: null, source: null, ok: false, reason: 'supervisor-pipe-not-found' },
      );

      // CI performance bar helpers resolve platform-scoped budgets and flag cold PowerShell read-only ACL checks.
      assert.equal(resolvePlatformBudget({ linux: 50000, win32: 120000 }, 'linux', 999), 50000);
      assert.equal(resolvePlatformBudget({ linux: 50000, win32: 120000 }, 'win32', 999), 120000);
      assert.equal(resolvePlatformBudget(80000, 'linux', 999), 80000);
      assert.equal(resolvePlatformBudget(null, 'linux', 999), 999);
      const gac = ['Get', 'AccessControl'].join('');
      const gar = ['Get', 'AccessRules'].join('');
      const sac = ['Set', 'AccessControl'].join('');
      const psExe = ['powershell', '.exe'].join('');
      assert.equal(checkWindowsAclPerfAntiPattern(`spawnSync('${psExe}', ['[IO.File]::${gac}($p).${gar}($true,$true,$t)'])`), true);
      assert.equal(checkWindowsAclPerfAntiPattern(`spawnSync('${psExe}', ['[IO.File]::${gac.toLowerCase()}($p).${gar.toLowerCase()}($true,$true,$t)'])`), true);
      assert.equal(checkWindowsAclPerfAntiPattern(`spawnSync('${psExe}', [\`$a = [IO.File]::${gac}($p); \${\`$a.${gar}($true,$true,$t)\`}\`])`), true);
      assert.equal(checkWindowsAclPerfAntiPattern(`// ${psExe}\nwindowsAcl(p, \`${sac}($p,$a)\`); windowsAcl(p, \`${gac}($p).${gar}($t)\`)`), true);
      assert.equal(checkWindowsAclPerfAntiPattern(`// ${psExe}\nconst r = /\`/u; windowsAcl(p, \`${gac}($p).${gar}($t)\`)`), true);
      assert.equal(checkWindowsAclPerfAntiPattern(`spawnSync('${psExe}', ['${gac}($p); ${sac.toLowerCase()}($p, $acl)'])`), false);
      assert.equal(checkWindowsAclPerfAntiPattern("runWindowsAclOp({ op: 'verify-file-owner-only', path })"), false);
    } finally {
      await new Promise(r => mockSup.close(() => r()));
      await connA.close();
      await connB.close();
      await nudgeHub.close();
      rmSync(sfTmp, { recursive: true, force: true });
    }
  });
});
