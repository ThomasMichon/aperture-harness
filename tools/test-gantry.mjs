import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  allocateEphemeralLoopbackPort, buildBastionSshForwardArgs, buildBastionTunnelArgs, buildVmResourceId,
} from '../modules/gantry/azure-bastion.mjs';
import {
  collectGatewayBuildFiles, computeGatewayRoleConfigHash, createDriverRegistry,
  deployGatewayRole, discoverSwitchframeSuiteOverlays, reconcileFleet, writePinnedKnownHosts,
} from '../modules/gantry/fleet.mjs';
import {
  collectSatelliteBuildFiles, computeSatelliteConfigHash, deploySatelliteRole,
} from '../modules/gantry/satellites.mjs';
import {
  deployCloudflareTunnelSidecar, normalizeCloudflareTunnelConfig, planCloudflareTunnelSidecar,
} from '../modules/gantry/tunnels.mjs';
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

  const sshFwdArgs = buildBastionSshForwardArgs({
    sshUser: 'operator',
    bastionLocalPort: 45123,
    localForwardPort: 45124,
    remotePort: 8797,
    knownHostsFile: join(workDir, 'dir with space', 'pinned_hosts'),
    identityFile: join(workDir, 'id_ed25519'),
    hostKeyAlias: 'gateway-vm-1',
  });
  assert.equal(sshFwdArgs[0], '-F');
  assert.equal(sshFwdArgs[1], 'none');
  assert.ok(sshFwdArgs.includes('StrictHostKeyChecking=yes'));
  assert.ok(sshFwdArgs.includes('GlobalKnownHostsFile=none'));
  assert.ok(sshFwdArgs.includes('KnownHostsCommand=none'));
  assert.ok(sshFwdArgs.includes(`UserKnownHostsFile="${resolve(join(workDir, 'dir with space', 'pinned_hosts'))}"`));
  assert.ok(sshFwdArgs.includes('IdentitiesOnly=yes'));
  assert.ok(sshFwdArgs.includes('127.0.0.1:45124:127.0.0.1:8797'));
  assert.ok(sshFwdArgs.includes('HostKeyAlias=gateway-vm-1'));
  assert.equal(sshFwdArgs[sshFwdArgs.length - 1], 'operator@127.0.0.1');
  assert.throws(() => buildBastionSshForwardArgs({
    sshUser: 'bad;user',
    bastionLocalPort: 45123,
    localForwardPort: 45124,
    knownHostsFile: '/tmp/kh',
  }), /Invalid SSH user/u);
  assert.throws(() => buildBastionSshForwardArgs({
    sshUser: 'operator',
    bastionLocalPort: 45123,
    localForwardPort: 45124,
  }), /requires a pinned knownHostsFile/u);

  // 2. Gateway build context collection & deterministic configHash (includes state-contract.mjs!).
  const files = collectGatewayBuildFiles();
  assert.ok(files['Containerfile']);
  assert.ok(files['modules/state-contract.mjs']);
  assert.ok(files['modules/gateway/cli.mjs']);
  assert.ok(files['modules/gateway/server.mjs']);
  assert.ok(files['modules/session-logging/catalog.mjs']);
  assert.ok(files['modules/gateway/state-store.mjs']);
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
      forges: { accountBindings: { 'github:github.com': 'vault:Example-GitHub' }, vaultMachineId: 'vault-node' },
      state: { policy: { allowedPrincipals: ['op'] } },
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
  assert.equal(deployedPayload.stateMount, true);
  assert.equal(JSON.parse(deployedPayload.hubConfigJson).state.path, '/var/lib/aperture-gateway/state.json');
  assert.deepEqual(JSON.parse(deployedPayload.hubConfigJson).forges, spec.roles[0].forges);
  assert.deepEqual(JSON.parse(deployedPayload.hubConfigJson).state.policy.allowedPrincipals, ['op']);
  assert.ok(deployedPayload.files['Containerfile']);
  assert.ok(deployedPayload.files['modules/state-contract.mjs']);
  assert.ok(deployedPayload.files['modules/gateway/forge-store.mjs']);

  // Opting out of Gateway state omits stateMount and changes configHash cleanly.
  const noStateDry = deployGatewayRole({
    driver: mockDriver,
    machineSpec: { id: 'gw-host', driver: 'mock-cloud', target: 'node-1' },
    roleSpec: { ...spec.roles[0], state: false, forges: { enabled: false } },
    namespace: 'test-fleet',
    dryRun: true,
  });
  assert.equal(noStateDry.stateMount, false);
  assert.notEqual(noStateDry.configHash, dry.roles[0].configHash);
  assert.throws(() => deployGatewayRole({
    driver: mockDriver, machineSpec: { id: 'gw-host', driver: 'mock-cloud', target: 'node-1' },
    roleSpec: { ...spec.roles[0], forges: { storePath: '/etc/aperture-gateway/forges.sqlite' } },
    namespace: 'test-fleet', dryRun: true,
  }), /must reside inside persistent mount/u);

  // Reject Gateway state paths escaping the persistent /var/lib/aperture-gateway mount!
  assert.throws(() => deployGatewayRole({
    driver: mockDriver,
    machineSpec: { id: 'gw-host', driver: 'mock-cloud', target: 'node-1' },
    roleSpec: { ...spec.roles[0], state: { path: '/tmp/ephemeral.json' } },
    namespace: 'test-fleet',
    dryRun: true,
  }), /must reside inside persistent mount/u);
  assert.throws(() => deployGatewayRole({
    driver: mockDriver,
    machineSpec: { id: 'gw-host', driver: 'mock-cloud', target: 'node-1' },
    roleSpec: { ...spec.roles[0], state: { backupDir: '/var/lib/aperture-gateway/../escape' } },
    namespace: 'test-fleet',
    dryRun: true,
  }), /must reside inside persistent mount/u);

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

  // 6. Cloudflare Tunnel normalization sanity check (full sidecar + Authelia JWKS suite runs in dedicated tests below).
  const cf = normalizeCloudflareTunnelConfig({
    hostname: 'gw.example.org',
    internalUrl: 'wss://gw.lan.example.org/gw',
  });
  assert.deepEqual(cf.orderedEndpoints, ['wss://gw.lan.example.org/gw', 'wss://gw.example.org/gw']);
  const cfPlan = planCloudflareTunnelSidecar({ hostname: 'gw.example.org' });
  assert.equal(cfPlan.implemented, true);
  assert.equal(cfPlan.readyToDeploy, false);
  });

  test('Gantry declarative Bridge and Chamber OCI satellite deployment', () => {
    const bridgeFiles = collectSatelliteBuildFiles('bridge');
    for (const kind of ['bridge', 'chamber', 'search', 'chronicle']) {
      assert.ok(collectSatelliteBuildFiles(kind)['modules/session-logging/catalog.mjs'], `${kind} build context must include Session Logging`);
    }
    assert.ok(bridgeFiles['Containerfile']);
    assert.ok(bridgeFiles['modules/state-contract.mjs']);
    assert.ok(bridgeFiles['modules/bridge/cli.mjs']);
    assert.ok(bridgeFiles['modules/gateway/state-client.mjs']);
    assert.ok(bridgeFiles['modules/vault/client.mjs']);

    const chamberFiles = collectSatelliteBuildFiles('chamber');
    assert.ok(chamberFiles['Containerfile']);
    assert.ok(chamberFiles['modules/state-contract.mjs']);
    assert.ok(chamberFiles['modules/chamber/cli.mjs']);
    assert.ok(chamberFiles['modules/containers/manager.mjs']);

    const h1 = computeSatelliteConfigHash({
      kind: 'bridge',
      containerName: 'aperture-bridge-test',
      namespace: 'test',
      configJson: '{"schemaVersion":1}\n',
      files: bridgeFiles,
    });
    const h2 = computeSatelliteConfigHash({
      kind: 'bridge',
      containerName: 'aperture-bridge-test',
      namespace: 'test',
      configJson: '{"schemaVersion":1}\n',
      tokenHash: 'abcd',
      files: bridgeFiles,
    });
    const h3 = computeSatelliteConfigHash({
      kind: 'bridge',
      containerName: 'aperture-bridge-test',
      namespace: 'test',
      args: ['serve', '--config', '/etc/aperture-bridge/bridge.json', '--generation', '2'],
      configJson: '{"schemaVersion":1}\n',
      files: bridgeFiles,
    });
    assert.notEqual(h1, h2);
    assert.notEqual(h1, h3);

    const seenPayloads = [];
    const seenTimeouts = [];
    const mockDriver = {
      id: 'mock-sat',
      kind: 'custom',
      list() { return []; },
      inspect(t) { return { id: t, status: 'Ready' }; },
      ensure(m) { return { event: 'already-running', id: m.target }; },
      exec(_m, { pythonScript, stdinText, timeoutMs }) {
        const p = JSON.parse(stdinText);
        seenPayloads.push(p);
        seenTimeouts.push(timeoutMs);
        assert.match(pythonScript, /"--read-only"/u);
        assert.match(pythonScript, /"--userns=keep-id"/u);
        assert.match(pythonScript, /owned by namespace/u);
        assert.match(pythonScript, /verify_running\(container_name, existing\["id"\], existing\.get\("generation", 1\), expected_machine_id\)/u);
        assert.match(pythonScript, /not in existing_mounts/u);
        assert.match(pythonScript, /check_registered_in_container/u);
        assert.match(pythonScript, /list_orphan_prev_containers/u);
        assert.match(pythonScript, /if allowed is None:/u);
        return {
          status: 0,
          stdout: JSON.stringify({
            event: 'deployed',
            engine: 'podman',
            kind: p.kind,
            containerName: p.containerName,
            containerId: `cid-${p.kind}`,
            configHash: p.configHash,
            status: 'running',
          }),
          stderr: '',
        };
      },
    };
    const registry = createDriverRegistry({ customDrivers: { 'mock-sat': mockDriver } });
    const satSpec = {
      schemaVersion: 1,
      namespace: 'alpha',
      containerPolicy: { allowedEngines: ['podman', 'nerdctl'] },
      machines: [{ id: 'sat-host', driver: 'mock-sat', target: 'linux-1' }],
      roles: [
        {
          id: 'bridge',
          kind: 'bridge',
          machine: 'sat-host',
          network: 'host',
          tokenContent: 'gw-test-token',
          config: { schemaVersion: 1, machineId: 'linux-1', gateway: { endpoints: ['ws://127.0.0.1:8797/gw'], auth: { tokenFile: '/run/aperture-bridge-auth/gateway.token' } } },
        },
        {
          id: 'chamber',
          kind: 'chamber',
          machine: 'sat-host',
          network: 'host',
          tokenContent: 'gw-test-token',
          mounts: [{ source: '~/src', target: '/workspaces', readOnly: false }],
          config: { schemaVersion: 1, machineId: 'linux-1', gateway: { endpoints: ['ws://127.0.0.1:8797/gw'], auth: { tokenFile: '/run/aperture-chamber-auth/gateway.token' } }, roots: [{ id: 'src', hostPath: '/workspaces', containerPath: '/workspaces' }] },
        },
      ],
    };

    const dry = reconcileFleet({ spec: satSpec, registry, dryRun: true });
    assert.equal(dry.roles.length, 2);
    assert.equal(dry.roles[0].containerName, 'aperture-bridge-alpha');
    assert.equal(dry.roles[0].hasTokenMount, true);
    assert.equal(dry.roles[1].containerName, 'aperture-chamber-alpha');
    assert.equal(dry.roles[1].mounts.length, 1);

    const live = reconcileFleet({ spec: satSpec, registry });
    assert.equal(live.roles[0].event, 'deployed');
    assert.equal(live.roles[1].event, 'deployed');
    assert.deepEqual(seenPayloads[0].allowedEngines, ['podman', 'nerdctl']);
    assert.equal(seenPayloads[0].containerConfigDir, '/etc/aperture-bridge');
    assert.equal(seenPayloads[0].containerTokenDir, '/run/aperture-bridge-auth');
    assert.equal(seenPayloads[1].containerConfigDir, '/etc/aperture-chamber');
    assert.equal(seenPayloads[1].mounts[0].target, '/workspaces');

    assert.throws(() => deploySatelliteRole({
      driver: mockDriver,
      machineSpec: { id: 'sat-host', target: 'linux-1' },
      roleSpec: { id: 'bad', kind: 'unknown-sat', config: {} },
    }), /Unsupported Aperture satellite kind/u);
    assert.throws(() => deploySatelliteRole({
      driver: mockDriver,
      machineSpec: { id: 'sat-host', target: 'linux-1' },
      roleSpec: { id: 'bridge', kind: 'bridge' },
    }), /requires an explicit "config" object/u);
    assert.throws(() => deploySatelliteRole({
      driver: mockDriver,
      machineSpec: { id: 'sat-host', target: 'linux-1' },
      roleSpec: { id: 'bridge', kind: 'bridge', config: {} },
    }), /machineId/u);
    assert.throws(() => deploySatelliteRole({
      driver: mockDriver,
      machineSpec: { id: 'sat-host', target: 'linux-1' },
      roleSpec: {
        id: 'bridge',
        kind: 'bridge',
        args: ['serve', '--generation', '99'],
        config: { schemaVersion: 1, machineId: 'linux-1', gateway: { endpoints: ['ws://127.0.0.1:8797/gw'] } },
      },
    }), /must not pass --generation/u);
    assert.ok(seenTimeouts.every(t => t >= 1_200_000), 'Driver hang guard must cover build + max 600s drain + rollback');
  });

  test('Cloudflare Tunnel sidecar planning, secret hygiene, and repeat-safe OCI deployment', () => {
    // Reject inline token secrets so they never enter container argv, env, or inspect metadata.
    assert.throws(
      () => planCloudflareTunnelSidecar({ hostname: 'gw.example.org', token: 'inline-secret' }),
      /Refusing inline Cloudflare Tunnel token/u,
    );
    // Reject unused originUrl on container CLI, non-loopback metrics binding, and partial locally-managed credentials.
    assert.throws(
      () => planCloudflareTunnelSidecar({ hostname: 'gw.example.org', originUrl: 'http://127.0.0.1:8797' }),
      /does not accept originUrl/u,
    );
    assert.throws(
      () => planCloudflareTunnelSidecar({ hostname: 'gw.example.org', metricsAddr: '0.0.0.0:20241' }),
      /must bind loopback/u,
    );
    assert.throws(
      () => planCloudflareTunnelSidecar({ hostname: 'gw.example.org', credentialsFile: '/tmp/creds.json' }),
      /requires both credentialsFile and configFile/u,
    );

    // Credentials-file locally-managed tunnel plan always pins loopback metrics (default or explicit)
    // and passes explicit --credentials-file + absolute normalized mount paths.
    const localPlan = planCloudflareTunnelSidecar({
      hostname: 'gw.home.example.org',
      namespace: 'home',
      credentialsFile: 'relative-creds.json',
      configFile: 'relative-config.yml',
      protocol: 'http2',
      metricsAddr: '127.0.0.1:20241',
    });
    assert.equal(localPlan.readyToDeploy, true);
    assert.equal(localPlan.secretMode, 'credentials-file');
    assert.equal(localPlan.serviceSpec.name, 'aperture-cloudflared-home');
    assert.equal(localPlan.serviceSpec.keepId, true);
    assert.equal(localPlan.serviceSpec.mounts.length, 2);
    assert.ok(localPlan.serviceSpec.mounts.every(m => m.readOnly === true && m.source === resolve(m.source)));
    assert.deepEqual(localPlan.serviceSpec.args, [
      'tunnel', '--no-autoupdate', '--metrics', '127.0.0.1:20241', '--protocol', 'http2',
      '--config', '/etc/cloudflared/config.yml', 'run', '--credentials-file', '/etc/cloudflared/credentials.json',
    ]);

    // Token-file deployment via mock OCI container manager (repeat-safe, immutable revision rollback, readiness probe, zero secrets in argv).
    const secretVal = 'cf-tunnel-secret-value-never-in-argv';
    const tokenFile = join(workDir, 'cloudflared.token');
    writeFileSync(tokenFile, `${secretVal}\n`, { mode: 0o600 });

    const missingDry = deployCloudflareTunnelSidecar(
      { hostname: 'gw.example.org', tokenFile: join(workDir, 'does-not-exist.token') },
      { dryRun: true },
    );
    assert.equal(missingDry.event, 'dry-run');
    assert.equal(missingDry.filesPresent, false);
    assert.throws(
      () => deployCloudflareTunnelSidecar({ hostname: 'gw.example.org', tokenFile: join(workDir, 'does-not-exist.token') }),
      /required file not found/u,
    );

    const containers = new Map();
    let seq = 0;
    let nextCreateRunning = true;
    let nextLogsOutput = 'INF Registered tunnel connection connIndex=0\n';
    const ociCalls = [];
    const mockMgr = createContainerManager({
      platform: 'linux',
      engine: 'podman',
      allowedEngines: ['podman', 'nerdctl'],
      runner(args) {
        ociCalls.push(args);
        if (args[0] === 'image' && args[1] === 'inspect') {
          return { status: 0, stdout: 'sha256:cfimage111', stderr: '' };
        }
        if (args[0] === 'inspect') {
          const name = args[args.length - 1];
          const c = containers.get(name);
          if (!c) return { status: 1, stdout: '', stderr: 'no such object' };
          return { status: 0, stdout: JSON.stringify([c]), stderr: '' };
        }
        if (args[0] === 'stop') {
          const c = containers.get(args[args.length - 1]);
          if (c) { c.State.Running = false; c.State.Status = 'exited'; }
          return { status: 0, stdout: '', stderr: '' };
        }
        if (args[0] === 'rename') {
          const [oldName, newName] = [args[1], args[2]];
          const c = containers.get(oldName);
          if (!c) return { status: 1, stdout: '', stderr: 'no such container' };
          containers.delete(oldName);
          c.Name = `/${newName}`;
          containers.set(newName, c);
          return { status: 0, stdout: '', stderr: '' };
        }
        if (args[0] === 'rm') {
          const tgt = args[args.length - 1];
          for (const [k, v] of containers.entries()) {
            if (k === tgt || v.Id === tgt) containers.delete(k);
          }
          return { status: 0, stdout: '', stderr: '' };
        }
        if (args[0] === 'create') {
          const labels = {};
          let name = '';
          const mounts = [];
          for (let i = 0; i < args.length; i++) {
            if (args[i] === '--name') name = args[i + 1];
            if (args[i] === '-v') mounts.push(args[i + 1]);
            if (args[i] === '--label') {
              const eq = args[i + 1].indexOf('=');
              labels[args[i + 1].slice(0, eq)] = args[i + 1].slice(eq + 1);
            }
          }
          const cid = `cid-cf-${++seq}`;
          containers.set(name, {
            Id: cid,
            Name: `/${name}`,
            Image: 'sha256:cfimage111',
            Mounts: mounts,
            Config: { Image: 'docker.io/cloudflare/cloudflared:2025.6.0', Labels: labels },
            State: { Running: false, Status: 'created' },
          });
          return { status: 0, stdout: cid, stderr: '' };
        }
        if (args[0] === 'start') {
          const tgt = args[1];
          for (const c of containers.values()) {
            if (c.Id === tgt || c.Name === `/${tgt}`) {
              c.State.Running = nextCreateRunning;
              c.State.Status = nextCreateRunning ? 'running' : 'exited';
            }
          }
          return { status: 0, stdout: tgt, stderr: '' };
        }
        if (args[0] === 'logs') {
          return { status: 0, stdout: nextLogsOutput, stderr: '' };
        }
        return { status: 0, stdout: '', stderr: '' };
      },
    });

    const d1 = deployCloudflareTunnelSidecar(
      { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
      { containerManager: mockMgr, dedupeKey: 'fleet-rev-1' },
    );
    assert.equal(d1.event, 'deployed');
    assert.equal(d1.name, 'aperture-cloudflared-personal');
    assert.equal(d1.secretMode, 'token-file');
    assert.ok(d1.secretFingerprint && d1.secretFingerprint.length === 16);
    assert.ok(ociCalls.every(argv => !argv.join(' ').includes(secretVal)), 'Secret token must never appear in OCI command argv');
    const createCall = ociCalls.find(a => a[0] === 'create');
    assert.ok(createCall.includes('--userns=keep-id'), 'Podman Linux deployment must map host UID for 0600 secret mounts');
    assert.ok(createCall.includes('--metrics') && createCall.includes('127.0.0.1:0'), 'Default metrics must bind ephemeral loopback port 0');
    assert.ok(createCall.includes('-v') && createCall.some(a => a.includes(d1.secretFingerprint) && a.endsWith(':/run/secrets/cloudflared.token:ro')));
    assert.ok(createCall.includes('--token-file') && createCall.includes('/run/secrets/cloudflared.token'));

    // Non-Podman engine (docker) must NOT receive Podman-only --userns=keep-id.
    const dockerCalls = [];
    const dockerMgr = createContainerManager({
      platform: 'linux',
      engine: 'docker',
      allowedEngines: ['podman', 'nerdctl', 'docker'],
      runner(args) {
        dockerCalls.push(args);
        if (args[0] === 'image' && args[1] === 'inspect') return { status: 0, stdout: 'sha256:cfimage111', stderr: '' };
        if (args[0] === 'inspect') return { status: 1, stdout: '', stderr: 'no such object' };
        if (args[0] === 'create') return { status: 0, stdout: 'cid-dk-1', stderr: '' };
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    deployCloudflareTunnelSidecar(
      { hostname: 'gw.personal.example.org', namespace: 'dk', tokenFile },
      { containerManager: dockerMgr, verifyRunning: false },
    );
    const dkCreate = dockerCalls.find(a => a[0] === 'create');
    assert.ok(dkCreate && !dkCreate.includes('--userns=keep-id'), 'Docker engine must not receive --userns=keep-id');

    // Second reconciliation with identical inputs is repeat-safe unchanged.
    const d2 = deployCloudflareTunnelSidecar(
      { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
      { containerManager: mockMgr, dedupeKey: 'fleet-rev-1' },
    );
    assert.equal(d2.event, 'unchanged');

    // Rotating the secret file in place at the same path triggers redeployment even with the same caller dedupeKey!
    writeFileSync(tokenFile, 'cf-tunnel-secret-rotated-v2\n', { mode: 0o600 });
    let probeCalls = 0;
    const d3 = deployCloudflareTunnelSidecar(
      { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
      {
        containerManager: mockMgr,
        dedupeKey: 'fleet-rev-1',
        readinessPollIntervalMs: 10,
        readinessTimeoutMs: 500,
        readinessProbe: () => (++probeCalls >= 2),
      },
    );
    assert.equal(d3.event, 'redeployed');
    assert.equal(probeCalls, 2);
    assert.notEqual(d3.secretFingerprint, d1.secretFingerprint);
    const healthyId = d3.containerId;
    const healthyRevFile = join(d3.secretRevisionDir, 'cloudflared.token');
    assert.equal(readFileSync(healthyRevFile, 'utf8').trim(), 'cf-tunnel-secret-rotated-v2');

    // A replacement that fails readiness rolls back AND the restored backup STILL mounts the prior immutable secret revision!
    writeFileSync(tokenFile, 'cf-tunnel-secret-broken-v3\n', { mode: 0o600 });
    assert.throws(
      () => deployCloudflareTunnelSidecar(
        { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
        {
          containerManager: mockMgr,
          readinessTimeoutMs: 30,
          readinessPollIntervalMs: 10,
          readinessProbe: () => 'no active edge connections',
        },
      ),
      /failed readiness within 30ms: no active edge connections/u,
    );
    const restored = containers.get('aperture-cloudflared-personal');
    assert.ok(restored && restored.Id === healthyId, 'Prior working container must be restored on readiness failure');
    assert.equal(readFileSync(healthyRevFile, 'utf8').trim(), 'cf-tunnel-secret-rotated-v2', 'Backup immutable secret revision must remain intact for rollback');
    assert.equal(containers.size, 1);

    // Also verify default readiness probe rejects a running-but-disconnected container (and preserves active revision dir on failed unchanged-secret redeploy).
    nextLogsOutput = 'WRN Retrying connection in 2s\n';
    const sharedRevBase = join(workDir, 'shared-revs');
    const unrelatedDir = join(sharedRevBase, 'keep-me');
    mkdirSync(unrelatedDir, { recursive: true });
    assert.throws(
      () => deployCloudflareTunnelSidecar(
        { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
        { containerManager: mockMgr, replace: true, readinessTimeoutMs: 25, readinessPollIntervalMs: 10 },
      ),
      /awaiting cloudflared Registered tunnel connection/u,
    );
    nextLogsOutput = 'INF Registered tunnel connection connIndex=0\n';
    assert.equal(containers.get('aperture-cloudflared-personal')?.Id, healthyId);
    assert.ok(existsSync(healthyRevFile), 'Failed redeploy must preserve existing revision directory');
    const d4 = deployCloudflareTunnelSidecar(
      { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
      { containerManager: mockMgr, revisionsDir: sharedRevBase },
    );
    assert.ok(existsSync(unrelatedDir), 'Pruning under caller revisionsDir must never delete unrelated folders');

    // Also verify immediate container exit triggers rollback cleanly.
    writeFileSync(tokenFile, 'cf-tunnel-secret-exit-v4\n', { mode: 0o600 });
    nextCreateRunning = false;
    assert.throws(
      () => deployCloudflareTunnelSidecar(
        { hostname: 'gw.personal.example.org', namespace: 'personal', tokenFile, network: 'host' },
        { containerManager: mockMgr },
      ),
      /exited during startup readiness/u,
    );
    nextCreateRunning = true;
    assert.equal(containers.get('aperture-cloudflared-personal')?.Id, d4.containerId);

    // Enforces allowedEngines policy when no custom containerManager is injected.
    assert.throws(
      () => deployCloudflareTunnelSidecar(
        { hostname: 'gw.personal.example.org', tokenFile },
        { engine: 'docker', allowedEngines: ['podman', 'nerdctl'], platform: 'linux' },
      ),
      /disallowed by configuration policy/u,
    );
  });

  test('Authelia live JWKS verifier: OIDC discovery, caching, key rotation, RS256/EdDSA, and strict HTTPS policy', async () => {
    // Production policy enforces https:// issuer/jwksUri and non-empty audience.
    assert.throws(() => createAutheliaVerifier({ issuer: 'https://auth.example.org' }), /non-empty audience/u);
    assert.throws(() => createAutheliaVerifier({ issuer: 'http://auth.example.org', audience: 'gw' }), /must use https:\/\//u);
    assert.throws(
      () => createAutheliaVerifier({ issuer: 'https://auth.example.org', audience: 'gw', jwksUri: 'http://auth.example.org/jwks.json' }),
      /must use https:\/\//u,
    );
    assert.throws(
      () => createAutheliaVerifier({ issuer: 'http://auth.example.org', audience: 'gw', allowInsecureHttp: true }),
      /must use https:\/\//u,
    );

    const signJwt = ({ header, claims, privateKey, alg }) => {
      const h = Buffer.from(JSON.stringify(header)).toString('base64url');
      const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const sig = cryptoSign(alg === 'RS256' ? 'sha256' : null, Buffer.from(`${h}.${p}`, 'utf8'), privateKey).toString('base64url');
      return `${h}.${p}.${sig}`;
    };

    const ed1 = generateKeyPairSync('ed25519');
    const ed2 = generateKeyPairSync('ed25519');
    const rsa1 = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const ed1Jwk = { ...ed1.publicKey.export({ format: 'jwk' }), kid: 'ed-k1', use: 'sig', alg: 'EdDSA' };
    const ed2Jwk = { ...ed2.publicKey.export({ format: 'jwk' }), kid: 'ed-k2', use: 'sig', alg: 'EdDSA' };
    const rsa1Jwk = { ...rsa1.publicKey.export({ format: 'jwk' }), kid: 'rsa-k1', use: 'sig', alg: 'RS256' };

    let activeKeys = [ed1Jwk, rsa1Jwk];
    let discoveryFailOnce = true;
    let jwksDelayMs = 0;
    let oversizedMode = false;
    let discoveryHits = 0;
    let jwksHits = 0;

    const server = createServer((req, res) => {
      if (req.url === '/.well-known/openid-configuration') {
        discoveryHits++;
        if (discoveryFailOnce) {
          discoveryFailOnce = false;
          res.writeHead(503).end('transient outage');
          return;
        }
        const port = server.address().port;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ issuer: `http://127.0.0.1:${port}`, jwks_uri: `http://127.0.0.1:${port}/oidc/jwks.json` }));
        return;
      }
      if (req.url === '/oidc/jwks.json') {
        jwksHits++;
        const send = () => {
          res.writeHead(200, { 'content-type': 'application/json' });
          if (oversizedMode) {
            res.end(`{"pad":"${'A'.repeat(1024 * 1024 + 128)}"}`);
            return;
          }
          res.end(JSON.stringify({ keys: activeKeys }));
        };
        if (jwksDelayMs > 0) setTimeout(send, jwksDelayMs);
        else send();
        return;
      }
      res.writeHead(404).end();
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const issuer = `http://127.0.0.1:${server.address().port}`;
    const nowSec = Math.floor(Date.now() / 1000);

    try {
      const verifier = createAutheliaVerifier({
        issuer,
        audience: 'aperture-gateway',
        requiredGroup: 'fleet-ops',
        jwksCacheTtlMs: 60_000,
        jwksRefreshCooldownMs: 60_000,
        allowInsecureHttp: true,
      });

      const tokEd1 = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT', kid: 'ed-k1' },
        claims: { iss: issuer, aud: 'aperture-gateway', preferred_username: 'alice', groups: ['fleet-ops', 'users'], exp: nowSec + 300 },
        privateKey: ed1.privateKey,
        alg: 'EdDSA',
      });

      // 0. Transient discovery 503 fails closed without permanently pinning `/jwks.json`; next login recovers!
      const rTransient = await verifier({ auth: { scheme: 'jwt', token: tokEd1 } });
      assert.equal(rTransient.ok, false);
      assert.equal(rTransient.code, 'jwks-fetch-failed');
      assert.equal(discoveryHits, 1);
      assert.equal(jwksHits, 0);

      // 1. Valid EdDSA token succeeds once discovery recovers and caches JWKS.
      const r1 = await verifier({ auth: { scheme: 'jwt', token: tokEd1 } });
      assert.equal(r1.ok, true);
      assert.equal(r1.principal, 'alice');
      assert.deepEqual(r1.roles, ['fleet-ops', 'users']);
      assert.equal(discoveryHits, 2);
      assert.equal(jwksHits, 1);

      // 2. Valid RS256 token uses cached JWKS with zero extra HTTP fetches.
      const tokRsa1 = signJwt({
        header: { alg: 'RS256', typ: 'JWT', kid: 'rsa-k1' },
        claims: { iss: issuer, aud: ['other', 'aperture-gateway'], preferred_username: 'bob', groups: ['fleet-ops'], exp: nowSec + 300 },
        privateKey: rsa1.privateKey,
        alg: 'RS256',
      });
      const r2 = await verifier({ auth: { scheme: 'jwt', token: tokRsa1 } });
      assert.equal(r2.ok, true);
      assert.equal(r2.principal, 'bob');
      assert.equal(jwksHits, 1);

      // 3. Concurrent key rotation: two logins arrive simultaneously for new kid `ed-k2` during delayed refresh;
      // both share the single in-flight refresh and BOTH succeed!
      activeKeys = [ed2Jwk, rsa1Jwk];
      jwksDelayMs = 40;
      const tokEd2 = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT', kid: 'ed-k2' },
        claims: { iss: issuer, aud: 'aperture-gateway', preferred_username: 'carol', groups: ['fleet-ops'], exp: nowSec + 300 },
        privateKey: ed2.privateKey,
        alg: 'EdDSA',
      });
      const [r3a, r3b] = await Promise.all([
        verifier({ auth: { scheme: 'jwt', token: tokEd2 } }),
        verifier({ auth: { scheme: 'jwt', token: tokEd2 } }),
      ]);
      jwksDelayMs = 0;
      assert.equal(r3a.ok, true);
      assert.equal(r3b.ok, true);
      assert.equal(r3a.principal, 'carol');
      assert.equal(jwksHits, 2);

      // 4. Unknown bogus kid within refresh cooldown fails closed without hitting the JWKS endpoint again!
      const tokBogusKid = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT', kid: 'bogus-kid' },
        claims: { iss: issuer, aud: 'aperture-gateway', preferred_username: 'mallory', groups: ['fleet-ops'], exp: nowSec + 300 },
        privateKey: ed2.privateKey,
        alg: 'EdDSA',
      });
      const rBogus = await verifier({ auth: { scheme: 'jwt', token: tokBogusKid } });
      assert.equal(rBogus.ok, false);
      assert.equal(rBogus.code, 'jwt-unknown-kid');
      assert.equal(jwksHits, 2);

      // 5. Rejects bad signature, missing group, expired token, wrong audience, and unsupported alg.
      const tokBadSig = `${tokEd2.slice(0, -4)}AAAA`;
      assert.equal((await verifier({ auth: { scheme: 'jwt', token: tokBadSig } })).code, 'jwt-signature-invalid');

      const tokNoGroup = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT', kid: 'ed-k2' },
        claims: { iss: issuer, aud: 'aperture-gateway', preferred_username: 'dave', groups: ['readonly'], exp: nowSec + 300 },
        privateKey: ed2.privateKey,
        alg: 'EdDSA',
      });
      assert.equal((await verifier({ auth: { scheme: 'jwt', token: tokNoGroup } })).code, 'jwt-role-missing');

      const tokExpired = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT', kid: 'ed-k2' },
        claims: { iss: issuer, aud: 'aperture-gateway', preferred_username: 'dave', groups: ['fleet-ops'], exp: nowSec - 120 },
        privateKey: ed2.privateKey,
        alg: 'EdDSA',
      });
      assert.equal((await verifier({ auth: { scheme: 'jwt', token: tokExpired } })).code, 'jwt-expired');

      const tokBadAud = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT', kid: 'ed-k2' },
        claims: { iss: issuer, aud: 'wrong-aud', preferred_username: 'dave', groups: ['fleet-ops'], exp: nowSec + 300 },
        privateKey: ed2.privateKey,
        alg: 'EdDSA',
      });
      assert.equal((await verifier({ auth: { scheme: 'jwt', token: tokBadAud } })).code, 'jwt-audience-mismatch');

      const hs256Header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
      const hs256Body = Buffer.from(JSON.stringify({ sub: 'x' })).toString('base64url');
      assert.equal((await verifier({ auth: { scheme: 'jwt', token: `${hs256Header}.${hs256Body}.sig` } })).code, 'jwt-alg-unsupported');

      // 6. Streaming size bound rejects >1 MiB JWKS responses cleanly.
      oversizedMode = true;
      const bigVerifier = createAutheliaVerifier({
        issuer,
        audience: 'aperture-gateway',
        jwksUri: `${issuer}/oidc/jwks.json`,
        allowInsecureHttp: true,
      });
      const rBig = await bigVerifier({ auth: { scheme: 'jwt', token: tokEd2 } });
      oversizedMode = false;
      assert.equal(rBig.ok, false);
      assert.equal(rBig.code, 'jwks-fetch-failed');
      assert.match(rBig.message, /exceeded maximum size/u);

      // 7. Static publicKeyPem override works with zero network calls.
      const staticVerifier = createAutheliaVerifier({
        issuer: 'https://auth.static.example.org',
        audience: 'aperture-gateway',
        publicKeyPem: ed1.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        requiredGroup: 'fleet-ops',
      });
      const tokStatic = signJwt({
        header: { alg: 'EdDSA', typ: 'JWT' },
        claims: { iss: 'https://auth.static.example.org', aud: 'aperture-gateway', preferred_username: 'static-op', groups: ['fleet-ops'], exp: nowSec + 300 },
        privateKey: ed1.privateKey,
        alg: 'EdDSA',
      });
      const rStatic = await staticVerifier({ auth: { scheme: 'jwt', token: tokStatic } });
      assert.equal(rStatic.ok, true);
      assert.equal(rStatic.principal, 'static-op');
    } finally {
      await new Promise(r => server.close(r));
    }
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

  test('opportunistic Switchframe overlay discovery and config file watch', async () => {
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
    const stop = watchConfigFiles([watchedCfg], p => { clearTimeout(t); stop(); resolvePromise(p); }, { backupIntervalMs: 30 });
    setTimeout(() => writeFileSync(watchedCfg, '{"v":2}\n'), 25);
  });
  assert.equal(changedHit, watchedCfg);
  });

  test('standby on invalid config and on-demand auth recovery', async () => {
  // 9. Service invariants: standby on missing/invalid config + on-demand auth recovery!
  const standbyCfg = join(workDir, 'standby-connector.json');
  writeFileSync(standbyCfg, '{ invalid json');
  const waitPromise = waitForValidConfig({
    cfgPath: standbyCfg,
    appId: 'gateway-connector',
    backupIntervalMs: 30,
    validate(c) { if (!c.machineId) throw new Error('machineId required'); },
  });
  setTimeout(() => writeFileSync(standbyCfg, JSON.stringify({ machineId: 'recovered-host' })), 40);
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
      minReconnectMs: 25,
      maxReconnectMs: 50,
    });
    await resilient.start();
    assert.equal(resilient.connected, false);
    assert.match(resilient.lastError, /auth-not-ready-yet/u);
    // Wait for reconnect to pull fresh on-demand auth and connect cleanly!
    const deadline = Date.now() + 4000;
    while (!resilient.connected && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 20));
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
