import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  allocateEphemeralLoopbackPort, buildBastionTunnelArgs, buildVmResourceId,
} from '../modules/gantry/azure-bastion.mjs';
import {
  collectGatewayBuildFiles, computeGatewayRoleConfigHash, createDriverRegistry,
  deployGatewayRole, discoverSwitchframeSuiteOverlays, reconcileFleet, writePinnedKnownHosts,
} from '../modules/gantry/fleet.mjs';
import { normalizeCloudflareTunnelConfig, planCloudflareTunnelSidecar } from '../modules/gantry/tunnels.mjs';
import { createAutheliaVerifier, createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { openStdioCommandCarrier } from '../modules/gateway/carriers.mjs';
import { resolveConnectorAuthOnDemand, waitForValidConfig, watchConfigFiles } from '../modules/gateway/cli.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createContainerManager } from '../modules/containers/manager.mjs';
import { mergeVersionedState, readVersionedState, writeVersionedStateAtomic } from '../modules/state-contract.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPAT_FIXTURES = join(REPO_ROOT, 'fixtures', 'state-compat');

describe('gantry fleet manager, Bastion, carriers, and state contracts', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-citadel-test-'));
  after(() => rmSync(workDir, { recursive: true, force: true }));

  test('Azure Bastion validation, Gateway hash, fleet reconciliation, known_hosts, and OCI engine policy', async () => {
    // 1. Azure Bastion resource & argument validation (strict anti-injection checks).
  const vmId = buildVmResourceId({
    subscriptionId: '11111111-2222-3333-4444-555555555555',
    resourceGroupName: 'rg-fleet-prod',
    vmName: 'linux-host-01',
  });
  assert.equal(
    vmId,
    '/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-fleet-prod/providers/Microsoft.Compute/virtualMachines/linux-host-01',
  );
  const tunnelArgs = buildBastionTunnelArgs({
    bastionName: 'fleet-bastion',
    bastionResourceGroup: 'rg-fleet-prod',
    subscriptionId: '11111111-2222-3333-4444-555555555555',
    targetResourceId: vmId,
    remotePort: 8797,
    localPort: 45123,
  });
  assert.deepEqual(tunnelArgs.slice(0, 3), ['network', 'bastion', 'tunnel']);
  assert.ok(tunnelArgs.includes('--resource-port') && tunnelArgs.includes('8797'));
  assert.throws(() => buildBastionTunnelArgs({
    bastionName: 'bad;rm -rf /',
    bastionResourceGroup: 'rg',
    subscriptionId: '11111111-2222-3333-4444-555555555555',
    targetResourceId: vmId,
    remotePort: 22,
    localPort: 2222,
  }), /Invalid Azure Bastion name/u);

  const freePort = await allocateEphemeralLoopbackPort();
  assert.ok(freePort > 0 && freePort <= 65535);

  // 2. Gateway build context collection & deterministic configHash.
  const files = collectGatewayBuildFiles();
  assert.ok(files['Containerfile']);
  assert.ok(files['modules/gateway/cli.mjs']);
  assert.ok(files['modules/gateway/server.mjs']);
  const h1 = computeGatewayRoleConfigHash({
    containerName: 'aperture-gateway',
    port: 8797,
    hubConfigJson: '{"port":8797}\n',
    files,
  });
  const h2 = computeGatewayRoleConfigHash({
    containerName: 'aperture-gateway',
    port: 8797,
    hubConfigJson: '{"port":8797}\n',
    files,
  });
  const h3 = computeGatewayRoleConfigHash({
    containerName: 'aperture-gateway',
    port: 8798,
    hubConfigJson: '{"port":8798}\n',
    files,
  });
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);

  // 3. Pluggable machine driver + declarative fleet reconciliation (mock driver).
  let ensuredCount = 0;
  let deployedPayload = null;
  const mockDriver = {
    id: 'mock-cloud',
    kind: 'custom',
    list() { return [{ id: 'node-1', status: 'Ready', os: 'Linux' }]; },
    inspect(t) { return { id: t, status: 'Ready', os: 'Linux' }; },
    ensure(m) { ensuredCount++; return { event: 'already-running', id: m.target }; },
    exec(_m, { pythonScript, stdinText }) {
      deployedPayload = JSON.parse(stdinText);
      if (pythonScript) {
        assert.match(pythonScript, /if engine_name == "podman":\s+create_args \+= \["--userns=keep-id"\]\s+create_args \+= \["--user", f"\{os\.getuid\(\)\}:\{os\.getgid\(\)\}"\]/u);
      }
      const isSecond = deployedPayload.dedupeKey === 'repeat-key' && ensuredCount >= 3;
      return {
        status: 0,
        stdout: JSON.stringify({
          event: isSecond ? 'unchanged' : 'deployed',
          engine: 'podman',
          containerName: deployedPayload.containerName,
          containerId: 'cid-abc123',
          configHash: deployedPayload.configHash,
          dedupeKey: deployedPayload.dedupeKey,
          port: deployedPayload.port,
          path: deployedPayload.path,
          healthz: { ok: true, protocol: 'aperture-gw/1' },
        }),
        stderr: '',
      };
    },
  };
  const registry = createDriverRegistry({ customDrivers: { 'mock-cloud': mockDriver } });
  assert.ok(registry.has('local') && registry.has('ssh') && registry.has('mock-cloud'));

  const spec = {
    schemaVersion: 1,
    namespace: 'test-fleet',
    machines: [{ id: 'gw-host', driver: 'mock-cloud', target: 'node-1' }],
    roles: [{
      id: 'gateway',
      kind: 'gateway',
      machine: 'gw-host',
      port: 8797,
      dedupeKey: 'repeat-key',
      auth: { scheme: 'static-tokens', tokens: { 'tok-1': { principal: 'op', roles: ['authority'] } } },
    }],
  };

  const dry = reconcileFleet({ spec, registry, dryRun: true });
  assert.equal(dry.roles[0].event, 'dry-run');
  assert.equal(ensuredCount, 0);

  const first = reconcileFleet({ spec, registry });
  assert.equal(first.roles[0].event, 'deployed');
  assert.equal(first.roles[0].healthz.protocol, 'aperture-gw/1');
  assert.equal(deployedPayload.action, 'deploy');
  assert.equal(deployedPayload.namespace, 'test-fleet');
  assert.equal(deployedPayload.containerName, 'aperture-gateway-test-fleet');
  assert.ok(deployedPayload.files['Containerfile']);

  // Verify omitting explicit auth fails closed rather than generating a non-deterministic token.
  assert.throws(() => deployGatewayRole({
    driver: mockDriver,
    machineSpec: { id: 'gw-host', driver: 'mock-cloud', target: 'node-1' },
    roleSpec: { id: 'gateway', kind: 'gateway', port: 8797 },
  }), /requires explicit "auth"/u);

  const second = reconcileFleet({ spec, registry });
  assert.equal(second.roles[0].event, 'unchanged');

  // 4. Pinned known_hosts helper.
  const khPath = writePinnedKnownHosts({
    targetAlias: 'node-1',
    hostPublicKey: 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY=',
    stateDir: join(workDir, 'kh'),
  });
  assert.ok(existsSync(khPath));
  assert.match(readFileSync(khPath, 'utf8'), /^node-1 ecdsa-sha2-nistp256 /u);

  // 5. Configurable OCI engine policy (NDJSON parsing + harness-configured allowedEngines enforcement).
  const ociCalls = [];
  const ociMgr = createContainerManager({
    platform: 'linux',
    engine: 'docker',
    allowedEngines: ['podman', 'nerdctl', 'docker'],
    runner(args) {
      ociCalls.push(args);
      if (args[0] === 'ps') {
        return {
          status: 0,
          stdout: [
            JSON.stringify({ ID: 'c1', Names: 'aperture-gateway', Image: 'aperture-gateway:1', Labels: 'aperture.managed=true,aperture.configHash=h1' }),
          ].join('\n'),
          stderr: '',
        };
      }
      return { status: 0, stdout: '', stderr: '' };
    },
  });
  const managed = ociMgr.listManaged();
  assert.equal(managed.length, 1);
  assert.equal(managed[0].name, 'aperture-gateway');
  assert.equal(managed[0].configHash, 'h1');
  // When a consuming harness restricts allowedEngines (e.g. work fleet without Docker), docker is rejected!
  assert.throws(() => createContainerManager({
    platform: 'linux',
    engine: 'docker',
    allowedEngines: ['podman', 'nerdctl'],
  }).status(), /disallowed by configuration policy/u);

  // 6. Cloudflare Tunnel & Authelia pluggable stubs.
  const cf = normalizeCloudflareTunnelConfig({
    hostname: 'gw.example.org',
    internalUrl: 'wss://gw.lan.example.org/gw',
  });
  assert.deepEqual(cf.orderedEndpoints, ['wss://gw.lan.example.org/gw', 'wss://gw.example.org/gw']);
  const cfPlan = planCloudflareTunnelSidecar({ hostname: 'gw.example.org' });
  assert.equal(cfPlan.implemented, false);

  const autheliaStub = createAutheliaVerifier({
    issuer: 'https://auth.example.org',
    audience: 'aperture-gateway',
  });
  const authRes = await autheliaStub({ auth: { scheme: 'jwt', token: 'x.y.z' } });
  assert.equal(authRes.ok, false);
  assert.equal(authRes.code, 'authelia-jwks-stub');
  });

  test('[os-boundary] stdio-cmd carrier bridge and Windows .cmd carrier safety', async () => {
  // 7. End-to-end stdio-cmd carrier -> runStdioToWebSocketBridge -> Gateway Hub test!
  const hub = createGatewayHub({
    verifyAuth: createStaticTokenVerifier({ 'bridge-tok': { principal: 'tester', roles: ['provider', 'user'] } }),
  });
  const addr = await hub.listen(0, '127.0.0.1');
  try {
    const bridgeScript = `
      import { runStdioToWebSocketBridge } from ${JSON.stringify(new URL('../modules/gateway/carriers.mjs', import.meta.url).href)};
      await runStdioToWebSocketBridge({ wsUrl: ${JSON.stringify(`ws://127.0.0.1:${addr.port}/gw`)} });
    `;
    const connector = createGatewayConnector({
      machineId: 'stdio-client',
      openCarrier: async () => {
        const c = openStdioCommandCarrier(process.execPath, ['--input-type=module', '-e', bridgeScript]);
        await c.ready;
        return c;
      },
      auth: { scheme: 'bearer', token: 'bridge-tok' },
      pipePath: process.platform === 'win32' ? null : join(workDir, 'stdio-client.sock'),
    });
    await connector.start();
    const providers = await connector.discover();
    assert.deepEqual(providers, []);
    await connector.close();
  } finally {
    await hub.close();
  }

  // 7b. Windows .cmd stdio carrier safety & execution regression test (Node 22+ EINVAL avoidance).
  if (process.platform === 'win32') {
    assert.throws(
      () => openStdioCommandCarrier('C:\\fake\\carrier.cmd', ['ok', 'bad&whoami']),
      /Unsafe argument for Windows batch carrier/u,
    );
    const echoCmd = join(workDir, 'echo-carrier.cmd');
    writeFileSync(
      echoCmd,
      `@echo off\r\n"${process.execPath}" -e "const a=JSON.stringify(process.argv.slice(1)); const b=Buffer.from(a); const h=Buffer.alloc(4); h.writeUInt32BE(b.length,0); process.stdout.write(Buffer.concat([h,b])); process.stdin.pipe(process.stdout)" -- %*\r\n`,
    );
    const cmdCarrier = openStdioCommandCarrier(echoCmd, ['--label', '', '--mode', 'stdio']);
    let echoTimer = null;
    try {
      await cmdCarrier.ready;
      const frames = await new Promise((resolvePromise, rejectPromise) => {
        const seen = [];
        echoTimer = setTimeout(() => rejectPromise(new Error('.cmd carrier echo timed out')), 5000);
        cmdCarrier.onFrame(f => {
          seen.push(f.toString('utf8'));
          if (seen.length === 2) resolvePromise(seen);
        });
        cmdCarrier.onError(e => rejectPromise(e));
        cmdCarrier.send(Buffer.from('win-cmd-ok', 'utf8'));
      });
      assert.deepEqual(JSON.parse(frames[0]), ['--label', '', '--mode', 'stdio']);
      assert.equal(frames[1], 'win-cmd-ok');
    } finally {
      if (echoTimer) clearTimeout(echoTimer);
      cmdCarrier.close();
    }
  }
  });

  test('opportunistic Switchframe overlay discovery, standby on invalid config, and on-demand auth recovery', async () => {
  // 8. Opportunistic Switchframe suite driver + containerPolicy discovery (`gantry-drivers.json` primary + legacy `citadel-drivers.json` fallback) + live cutover & config watch!
  const fakeSfDir = join(workDir, 'sf');
  const fakeHarnessRoot = join(workDir, 'org-harness');
  const slot1 = join(fakeHarnessRoot, 'v', 'slot-1');
  const slot2 = join(fakeHarnessRoot, 'v', 'slot-2');
  mkdirSync(slot1, { recursive: true });
  mkdirSync(slot2, { recursive: true });
  mkdirSync(fakeSfDir, { recursive: true });
  // Slot 1 uses legacy citadel-drivers.json (verifies backward compatibility during rolling upgrades).
  writeFileSync(join(slot1, 'citadel-drivers.json'), JSON.stringify({
    schemaVersion: 1,
    containerPolicy: { preferredEngine: 'podman', allowedEngines: ['podman', 'nerdctl'] },
    drivers: { cde: { binCommand: 'citadel', prefixArgs: ['driver'] } },
  }));
  // Slot 2 uses the primary gantry-drivers.json manifest (proves seamless cutover from legacy citadel-drivers.json).
  writeFileSync(join(slot2, 'gantry-drivers.json'), JSON.stringify({
    schemaVersion: 1,
    containerPolicy: { preferredEngine: 'podman', allowedEngines: ['podman'] },
    drivers: { cde: { binCommand: 'citadel', prefixArgs: ['driver', '--v2'] } },
  }));
  writeFileSync(join(fakeHarnessRoot, 'current.json'), JSON.stringify({ format: 'suite-v1', slotLayout: 'v', generation: 1, slotId: 'slot-1' }));
  const sfCfg = join(fakeSfDir, 'config.json');
  writeFileSync(sfCfg, JSON.stringify({ suites: { 'citadel-harness': { mode: 'git-main', rootDir: fakeHarnessRoot } } }));

  const o1 = discoverSwitchframeSuiteOverlays({ switchframeConfigPath: sfCfg });
  assert.ok(o1.drivers.cde && o1.drivers.cde.sourceSuite === 'citadel-harness');
  assert.deepEqual(o1.drivers.cde.prefixArgs, ['driver']);
  assert.deepEqual(o1.containerPolicy.allowedEngines, ['podman', 'nerdctl']);
  // Simulate Switchframe cutover of consuming harness -> next tool call picks up slot-2 immediately!
  writeFileSync(join(fakeHarnessRoot, 'current.json'), JSON.stringify({ format: 'suite-v1', slotLayout: 'v', generation: 2, slotId: 'slot-2' }));
  const o2 = discoverSwitchframeSuiteOverlays({ switchframeConfigPath: sfCfg });
  assert.deepEqual(o2.drivers.cde.prefixArgs, ['driver', '--v2']);
  assert.deepEqual(o2.containerPolicy.allowedEngines, ['podman']);

  // Verify watchConfigFiles detects config file updates promptly.
  const watchedCfg = join(workDir, 'connector.json');
  writeFileSync(watchedCfg, '{"v":1}\n');
  const changedHit = await new Promise((resolvePromise, reject) => {
    const t = setTimeout(() => reject(new Error('watchConfigFiles timed out')), 4000);
    const stop = watchConfigFiles([watchedCfg], p => { clearTimeout(t); stop(); resolvePromise(p); }, { backupIntervalMs: 100 });
    setTimeout(() => writeFileSync(watchedCfg, '{"v":2}\n'), 80);
  });
  assert.equal(changedHit, watchedCfg);

  // 9. Service invariants: standby on missing/invalid config + on-demand auth recovery!
  const standbyCfg = join(workDir, 'standby-connector.json');
  writeFileSync(standbyCfg, '{ invalid json');
  const waitPromise = waitForValidConfig({
    cfgPath: standbyCfg,
    appId: 'gateway-connector',
    backupIntervalMs: 60,
    validate(c) { if (!c.machineId) throw new Error('machineId required'); },
  });
  setTimeout(() => writeFileSync(standbyCfg, JSON.stringify({ machineId: 'recovered-host' })), 120);
  const loadedCfg = await waitPromise;
  assert.equal(loadedCfg.machineId, 'recovered-host');

  // On-demand auth: connector starts cleanly even when auth fails on attempt 1, then succeeds on reconnect!
  const tokenFile = join(workDir, 'live-token.txt');
  const authCfgPath = join(workDir, 'auth-connector.json');
  writeFileSync(authCfgPath, JSON.stringify({ auth: { scheme: 'bearer', tokenFile } }));
  assert.throws(() => resolveConnectorAuthOnDemand(authCfgPath), /tokenFile not found/u);

  const hub2 = createGatewayHub({
    verifyAuth: createStaticTokenVerifier({ 'fresh-tok': { principal: 'on-demand-user', roles: ['user'] } }),
  });
  const addr2 = await hub2.listen(0, '127.0.0.1');
  try {
    let authCalls = 0;
    const resilient = createGatewayConnector({
      machineId: 'resilient-client',
      endpoints: [`ws://127.0.0.1:${addr2.port}/gw`],
      getAuth: () => {
        authCalls++;
        if (authCalls === 1) throw new Error('auth-not-ready-yet');
        writeFileSync(tokenFile, 'fresh-tok\n');
        return resolveConnectorAuthOnDemand(authCfgPath);
      },
      allowOfflineStart: true,
      minReconnectMs: 80,
      maxReconnectMs: 150,
    });
    await resilient.start();
    assert.equal(resilient.connected, false);
    assert.match(resilient.lastError, /auth-not-ready-yet/u);
    // Wait for reconnect to pull fresh on-demand auth and connect cleanly!
    const deadline = Date.now() + 4000;
    while (!resilient.connected && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 50));
    }
    assert.equal(resilient.connected, true);
    assert.equal(resilient.lastError, null);
    assert.ok(authCalls >= 2);
    await resilient.close();
  } finally {
    await hub2.close();
  }
  });

  test('cross-release state contract: N-1 legacy read, N+1 nested unknown-field preservation, and breaking v2 refusal in production loader', async () => {
    const legacyPath = join(COMPAT_FIXTURES, 'n-minus-1-legacy-connector.json');
    const legacy = await waitForValidConfig({ cfgPath: legacyPath, appId: 'gateway-connector', backupIntervalMs: 50, validate() {} });
    assert.equal(legacy.schemaVersion, 1);
    assert.equal(legacy.machineId, 'workstation-01');

    const futureCopy = join(workDir, 'future-connector.json');
    const futureSrc = JSON.parse(readFileSync(join(COMPAT_FIXTURES, 'n-plus-1-future-connector.json'), 'utf8'));
    futureSrc.auth = { ...futureSrc.auth, futureTokenHint: 'keep-nested' };
    writeFileSync(futureCopy, JSON.stringify(futureSrc, null, 2));
    const future = await waitForValidConfig({ cfgPath: futureCopy, appId: 'gateway-connector', backupIntervalMs: 50, validate() {} });
    assert.equal(future.schemaVersion, 1);
    const updated = mergeVersionedState(future, { namespace: 'fleet-v2', auth: { tokenFile: '/tmp/rotated.token' } }, { label: 'connector.json' });
    writeVersionedStateAtomic(futureCopy, updated, { label: 'connector.json' });
    const reread = readVersionedState(futureCopy);
    assert.equal(reread.namespace, 'fleet-v2');
    assert.equal(reread.auth.tokenFile, '/tmp/rotated.token');
    assert.equal(reread.auth.futureTokenHint, 'keep-nested', 'Nested unknown N+1 fields must be preserved on RMW');
    assert.deepEqual(reread.futureRelayHints, future.futureRelayHints, 'Top-level unknown N+1 fields must be preserved verbatim on RMW');

    // Production connector loader refuses breaking schemaVersion 2!
    const v2Path = join(COMPAT_FIXTURES, 'breaking-v2-connector.json');
    assert.throws(
      () => resolveConnectorAuthOnDemand(v2Path),
      /Unsupported schemaVersion 2/u,
    );
  });
});
