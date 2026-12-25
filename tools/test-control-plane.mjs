import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { CONTROL_OPERATIONS, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createControlMcpHandler, listControlMcpTools } from '../modules/gateway/control-mcp.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { startLocalUiProxy } from '../modules/gateway/web-ui.mjs';

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeJsonRpcProviderHandler(responder) {
  return async function onStream(gwStream) {
    let buf = '';
    gwStream.onData(chunk => {
      buf += (Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)).toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const req = JSON.parse(line);
          const reply = responder(req);
          gwStream.write(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
        } catch (err) {
          gwStream.write(Buffer.from(`${JSON.stringify({ ok: false, message: err.message })}\n`, 'utf8'));
        }
      }
    });
    return { ok: true };
  };
}

async function startFixtureHub(tmp) {
  const tokens = {
    'tok-op': { principal: 'operator@example.com', roles: ['admin'] },
    'tok-ro': { principal: 'viewer@example.com', roles: ['readonly'] },
  };
  const hub = createGatewayHub({
    verifyAuth: createStaticTokenVerifier(tokens),
    statePath: join(tmp, 'gateway-state.json'),
  });
  const addr = await hub.listen(0, '127.0.0.1');
  return { hub, wsUrl: `ws://127.0.0.1:${addr.port}/gw` };
}

test('Service-API-First gateway-control/1: Observatory, authorization, zero-inference & prefix invariants', async () => {
  const tmp = makeTempDir('ap-ctrl-obs-');
  const { hub, wsUrl } = await startFixtureHub(tmp);
  const hostConn = createGatewayConnector({
    machineId: 'win-host-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const venueConn = createGatewayConnector({
    machineId: 'linux-venue-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const opConn = createGatewayConnector({
    machineId: 'workstation-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const roConn = createGatewayConnector({
    machineId: 'viewer-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-ro' },
  });

  try {
    await Promise.all([hostConn.start(), venueConn.start(), opConn.start(), roConn.start()]);

    await hostConn.registerProvider({
      service: 'ahp-host',
      role: 'provider',
      generation: 2,
      capabilities: ['ahp/1.0'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'ping') return { ok: true, ahpVersion: '1.0.0' };
        if (req.op === 'session.create') return { ok: true, sessionId: req.sessionId || 'host-sess-obs', sessionUri: `ahp-session:/${req.sessionId || 'host-sess-obs'}` };
        return { ok: false, message: `Unsupported op: ${req.op}` };
      }),
    });
    await venueConn.registerProvider({
      service: 'venue',
      role: 'provider',
      generation: 1,
      capabilities: ['tools-only'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'status') return { ok: true, venueModelRequests: 0, tools: ['linux_wt_view'] };
        if (req.op === 'venue.attach' || req.op === 'venue.detach') return { ok: true };
        return { ok: false, message: `Unsupported op: ${req.op}` };
      }),
    });
    await opConn.registerProvider({
      service: 'vault',
      role: 'user',
      generation: 1,
      capabilities: ['token'],
      onStream: makeJsonRpcProviderHandler(req => (req.op === 'status' ? { ok: true, standby: false } : { ok: false })),
    });

    const stateClient = createGatewayStateClient({ connector: venueConn });
    await stateClient.call('assets.upsert', {
      machineId: 'linux-venue-1',
      kind: 'repo',
      path: '/work/repos/demo-app',
      repo: 'org/demo-app',
      branch: 'main',
    });
    await stateClient.call('assets.upsert', {
      machineId: 'linux-venue-1',
      kind: 'worktree',
      path: '/work/wt/demo-app-feat',
      repo: 'org/demo-app',
      branch: 'feat/control-plane',
    });
    stateClient.close();

    const ctrl = createGatewayControlClient({ connector: opConn });
    const roCtrl = createGatewayControlClient({ connector: roConn });

    // Read-only principal can observe but cannot mutate
    const roSnap = await roCtrl.observatory();
    assert.equal(roSnap.protocol, 'gateway-control/1');
    await assert.rejects(
      () => roCtrl.call('hosts.upsert', { hostId: 'host-denied', machineId: 'win-host-1' }),
      err => err.code === 'forbidden',
    );

    const host = await ctrl.call('hosts.upsert', {
      hostId: 'host-win-1',
      machineId: 'win-host-1',
      computeId: 'compute-win-1',
      service: 'ahp-host',
      role: 'provider',
      harnessMode: 'ro-slot',
      stateVolume: 'ahp-host-state-ext4',
      workspace: '/work/host',
    });
    assert.equal(host.harnessMode, 'ro-slot');

    await ctrl.call('venueSources.upsert', {
      sourceId: 'src-linux-wt',
      machineId: 'linux-venue-1',
      kind: 'worktree-root',
      path: '/work/wt',
      repo: 'org/demo-app',
      defaultPrefix: 'linux_wt',
      platform: 'linux',
    });
    const v1 = await ctrl.call('venues.upsert', {
      venueId: 'venue-linux-1',
      sourceId: 'src-linux-wt',
      machineId: 'linux-venue-1',
      kind: 'dynamic',
      prefix: 'linux_wt',
      platform: 'linux',
      workspace: '/work/wt/demo-app-feat',
      tools: ['linux_wt_view', 'linux_wt_bash', 'linux_wt_grep'],
      venueModelRequests: 0,
    });
    assert.equal(v1.state, 'available');

    // Enforce zero-inference Venue invariant and reserved-core prefix rejection
    await assert.rejects(
      () => ctrl.call('venues.upsert', { venueId: 'bad-inf', machineId: 'linux-venue-1', prefix: 'ok_pref', venueModelRequests: 1 }),
      err => err.code === 'policy-violation',
    );
    await assert.rejects(
      () => ctrl.call('venues.upsert', { venueId: 'bad-pref', machineId: 'linux-venue-1', prefix: 'bash' }),
      err => err.code === 'invalid-input',
    );

    // Multi-hop connection validation actively probes Vault, Host, and Venue streams end-to-end
    const valOk = await ctrl.validateConnections({
      hostId: 'host-win-1',
      venueId: 'venue-linux-1',
      requireVault: true,
    });
    assert.equal(valOk.ok, true);
    assert.ok(valOk.checks.some(c => c.hop === 'vault-provider' && c.ok));
    assert.ok(valOk.checks.some(c => c.hop === 'host:host-win-1' && c.ok));
    assert.ok(valOk.checks.some(c => c.hop === 'venue:venue-linux-1' && c.ok));

    const snap = await ctrl.observatory();
    assert.equal(snap.hosts.length, 1);
    assert.equal(snap.hosts[0].liveProvider, true);
    assert.equal(snap.venues.length, 1);
    assert.equal(snap.venueSources.length, 1);
    assert.equal(snap.repos.length, 1);
    assert.equal(snap.worktrees.length, 1);

    ctrl.close();
    roCtrl.close();
  } finally {
    await Promise.all([hostConn.close(), venueConn.close(), opConn.close(), roConn.close()]);
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('Service-API-First gateway-control/1: atomic idempotent session instantiation, 1-to-N attachments, lease exclusivity, and idempotent detach', async () => {
  const tmp = makeTempDir('ap-ctrl-life-');
  const { hub, wsUrl } = await startFixtureHub(tmp);
  const hostConn = createGatewayConnector({
    machineId: 'win-host-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  const opConn = createGatewayConnector({
    machineId: 'workstation-1',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });

  try {
    await Promise.all([hostConn.start(), opConn.start()]);
    let hostSeq = 0;
    await hostConn.registerProvider({
      service: 'ahp-host',
      role: 'provider',
      generation: 1,
      capabilities: ['ahp/1.0'],
      onStream: makeJsonRpcProviderHandler(req => {
        if (req.op === 'session.create') {
          hostSeq += 1;
          const sid = req.sessionId || `host-ack-sess-${hostSeq}`;
          return { ok: true, sessionId: sid, sessionUri: `ahp-session:/${sid}` };
        }
        return { ok: true };
      }),
    });

    const ctrl = createGatewayControlClient({ connector: opConn });
    await ctrl.call('hosts.upsert', { hostId: 'host-win-1', machineId: 'win-host-1', service: 'ahp-host', role: 'provider' });
    await ctrl.call('venues.upsert', { venueId: 'venue-linux-1', machineId: 'win-host-1', kind: 'dynamic', prefix: 'linux_wt', platform: 'linux', tools: ['linux_wt_view'] });
    await ctrl.call('venues.upsert', { venueId: 'venue-win-2', machineId: 'workstation-1', kind: 'static', prefix: 'win_home', platform: 'win32', tools: ['win_home_view'] });

    // Atomic instantiation pre-validation: missing venue fails BEFORE creating a dangling session!
    await assert.rejects(
      () => ctrl.instantiateSession({ hostId: 'host-win-1', venueIds: ['venue-missing-999'], idempotencyKey: 'idem-atomic-fail' }),
      err => err.code === 'not-found',
    );
    assert.equal((await ctrl.call('sessions.list', {})).length, 0);

    // Idempotent session instantiation with initial Venue attached (pending until runtime confirmation)
    const inst1 = await ctrl.instantiateSession({
      hostId: 'host-win-1',
      title: 'Control Plane Integration',
      model: 'auto',
      venueIds: ['venue-linux-1'],
      idempotencyKey: 'idem-sess-1',
    });
    assert.equal(inst1.deduplicated, false);
    assert.equal(inst1.hostAcknowledged, true);
    assert.equal(inst1.attachments.length, 1);
    assert.equal(inst1.attachments[0].status, 'pending');

    const inst2 = await ctrl.instantiateSession({
      hostId: 'host-win-1',
      title: 'Control Plane Integration',
      venueIds: ['venue-linux-1'],
      idempotencyKey: 'idem-sess-1',
    });
    assert.equal(inst2.deduplicated, true);
    assert.equal(inst2.session.sessionId, inst1.session.sessionId);

    // Prefix collision rejected
    await assert.rejects(
      () => ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2', prefix: 'linux_wt' }),
      err => err.code === 'conflict',
    );

    // 1-to-N attach starts pending when no live Venue runtime is registered, rejects mismatched idempotencyKey reuse,
    // and confirms to `attached` ONLY after a live Venue provider acknowledges `venue.attach`!
    const att2 = await ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2', idempotencyKey: 'idem-att-2' });
    assert.equal(att2.status, 'pending');
    await assert.rejects(
      () => ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-linux-1', idempotencyKey: 'idem-att-2' }),
      err => err.code === 'conflict',
    );
    await opConn.registerProvider({
      service: 'venue',
      role: 'provider',
      generation: 1,
      capabilities: ['tools-only'],
      onStream: makeJsonRpcProviderHandler(req => (req.op === 'venue.attach' || req.op === 'venue.detach' ? { ok: true } : { ok: false })),
    });
    const att2Confirmed = await ctrl.attachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2' });
    assert.equal(att2Confirmed.status, 'attached');

    // Lease exclusivity: venues.transition refuses clearing to available while attached
    await assert.rejects(
      () => ctrl.call('venues.transition', { venueId: 'venue-win-2', state: 'available' }),
      err => err.code === 'conflict',
    );

    // Detach releases venue lease back to available, and repeated detach is idempotent
    const det = await ctrl.detachVenue({ attachmentId: att2.attachmentId, reason: 'done' });
    assert.equal(det.status, 'detached');
    const detAgain = await ctrl.detachVenue({ sessionId: inst1.session.sessionId, venueId: 'venue-win-2' });
    assert.equal(detAgain.status, 'detached');
    assert.equal(detAgain.attachmentId, att2.attachmentId);
    const v2After = (await ctrl.call('venues.list', {})).find(v => v.venueId === 'venue-win-2');
    assert.equal(v2After.state, 'available');
    assert.equal(v2After.leaseActive, false);

    ctrl.close();
  } finally {
    await Promise.all([hostConn.close(), opConn.close()]);
    await hub.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('Gateway-served HTTP API, SSE events, /ui/ HTML, localhost reverse proxy security, and schema-derived MCP toolset', async () => {
  const tmp = makeTempDir('ap-ui-mcp-');
  const { hub, wsUrl } = await startFixtureHub(tmp);
  const opConn = createGatewayConnector({
    machineId: 'ws-local',
    endpoints: [wsUrl],
    auth: { scheme: 'bearer', token: 'tok-op' },
  });
  let uiProxy = null;

  try {
    await opConn.start();

    // 1) Direct Gateway HTTP endpoints enforce auth & serve /ui/
    const httpBase = wsUrl.replace(/^ws/u, 'http').replace(/\/gw$/u, '');
    const unauthRes = await fetch(`${httpBase}/api/v1/observatory`);
    assert.equal(unauthRes.status, 401);

    const uiRes = await fetch(`${httpBase}/ui/`);
    assert.equal(uiRes.status, 200);
    const uiHtml = await uiRes.text();
    assert.match(uiHtml, /Aperture Fleet Observatory/u);
    assert.match(uiHtml, /history\.replaceState/u);

    const authObsRes = await fetch(`${httpBase}/api/v1/observatory`, {
      headers: { Authorization: 'Bearer tok-op' },
    });
    assert.equal(authObsRes.status, 200);
    const authObs = await authObsRes.json();
    assert.equal(authObs.ok, true);
    assert.equal(authObs.result.protocol, 'gateway-control/1');

    // Read-only HTTP token blocked on mutating /api/v1/rpc (consistent authorization across transports!)
    const roHttpMut = await fetch(`${httpBase}/api/v1/rpc`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-ro', 'Content-Type': 'application/json' },
      body: JSON.stringify({ op: 'hosts.upsert', params: { hostId: 'h-ro', machineId: 'ws-local' } }),
    });
    assert.equal(roHttpMut.status, 403);

    // 2) Localhost reverse proxy enforces per-launch token, Host/Origin, and CSRF headers
    uiProxy = await startLocalUiProxy({ connector: opConn, port: 0 });
    assert.ok(uiProxy.launchUrl.includes(`#token=${uiProxy.launchToken}`));

    // Missing CSRF rejected
    const noCsrf = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aperture-Launch-Token': uiProxy.launchToken },
      body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
    });
    assert.equal(noCsrf.status, 403);

    // Missing/bad per-launch token rejected
    const badTok = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Aperture-CSRF': '1', 'X-Aperture-Launch-Token': 'wrong' },
      body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
    });
    assert.equal(badTok.status, 401);

    // Cross-origin request rejected even with valid token
    const badOrigin = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aperture-CSRF': '1',
        'X-Aperture-Launch-Token': uiProxy.launchToken,
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({ op: 'observatory.snapshot', params: {} }),
    });
    assert.equal(badOrigin.status, 403);

    // Authorized localhost proxy request succeeds
    const okProxy = await fetch(`${uiProxy.baseUrl}/api/v1/rpc`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aperture-CSRF': '1',
        'X-Aperture-Launch-Token': uiProxy.launchToken,
        Origin: uiProxy.baseUrl,
      },
      body: JSON.stringify({ op: 'hosts.upsert', params: { hostId: 'host-via-proxy', machineId: 'ws-local', harnessMode: 'checkout-free' } }),
    });
    assert.equal(okProxy.status, 200);
    const okProxyBody = await okProxy.json();
    assert.equal(okProxyBody.result.hostId, 'host-via-proxy');

    // 3) Schema-derived MCP server exposes all CONTROL_OPERATIONS and calls Gateway identically
    const tools = listControlMcpTools();
    assert.equal(tools.length, CONTROL_OPERATIONS.length);
    const ctrlClient = createGatewayControlClient({ connector: opConn });
    const mcp = createControlMcpHandler({ controlClient: ctrlClient });

    const initReply = await mcp({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(initReply.result.serverInfo.name, 'aperture-gateway-control');

    const listReply = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    assert.equal(listReply.result.tools.length, CONTROL_OPERATIONS.length);

    const callReply = await mcp({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'aperture_observatory_snapshot', arguments: {} },
    });
    assert.equal(callReply.result.isError, undefined);
    assert.equal(callReply.result.structuredContent.hosts[0].hostId, 'host-via-proxy');

    // MCP list tool wraps array result in an object for structuredContent compliance!
    const listHostsReply = await mcp({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'aperture_hosts_list', arguments: {} },
    });
    assert.equal(Array.isArray(listHostsReply.result.structuredContent), false);
    assert.equal(Array.isArray(listHostsReply.result.structuredContent.items), true);
    assert.equal(listHostsReply.result.structuredContent.items[0].hostId, 'host-via-proxy');

    // MCP ping notification (absent id) must produce null (no unsolicited JSON-RPC reply)
    const pingNotif = await mcp({ jsonrpc: '2.0', method: 'ping' });
    assert.equal(pingNotif, null);

    // Keep SSE stream OPEN across hub.close() to prove active SSE subscribers never stall Hub shutdown!
    const sseAbort = new AbortController();
    let closedHub = false;
    try {
      const sseRes = await fetch(`${httpBase}/api/v1/events`, {
        headers: { Authorization: 'Bearer tok-op' },
        signal: sseAbort.signal,
      });
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body.getReader();
      const firstChunk = await reader.read();
      assert.match(new TextDecoder().decode(firstChunk.value), /event: connected/u);
      ctrlClient.close();
      if (uiProxy) { await uiProxy.close(); uiProxy = null; }
      await opConn.close();
      await Promise.race([
        hub.close(),
        new Promise((_, rej) => setTimeout(() => rej(new Error('hub.close() stalled with active SSE subscriber')), 3000)),
      ]);
      closedHub = true;
    } finally {
      sseAbort.abort();
      if (!closedHub) await hub.close();
    }
  } finally {
    if (uiProxy) await uiProxy.close();
    await opConn.close().catch(() => {});
    await hub.close().catch(() => {});
    rmSync(tmp, { recursive: true, force: true });
  }
});
