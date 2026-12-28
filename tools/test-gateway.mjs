import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  canonicalJson, createAdminGrantVerifier, createAutheliaVerifier, createJwtVerifier,
  createMultiVerifier, createStaticTokenVerifier, generateAdminKeyPair, signAdminGrant,
} from '../modules/gateway/auth.mjs';
import { parseArgs, watchSwitchframeGeneration } from '../modules/gateway/cli.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../modules/gateway/connector.mjs';
import {
  loadGatewayConnectorEntries, openSshTransportWithFallback, resolveConnectorEntryAuthSpec,
} from '../modules/gateway/multi-connect.mjs';
import {
  createLengthPrefixedParser, decodeFrame, encodeControl, encodeData, FRAME_CONTROL, packLengthPrefixed,
} from '../modules/gateway/protocol.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { openPipeStream, registerDualTierSshProviders, sendLocalGatewayIpc } from '../modules/gateway/ssh-bridge.mjs';

function makeSignedJwt(privateKeyObj, claims, alg = 'EdDSA') {
  const header = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const input = Buffer.from(`${header}.${payload}`, 'utf8');
  const sig = cryptoSign(alg === 'RS256' ? 'sha256' : null, input, privateKeyObj).toString('base64url');
  return `${header}.${payload}.${sig}`;
}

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
});
