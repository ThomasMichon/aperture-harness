import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  computeRolloutConfigHash,
  normalizeManagedContainersConfig,
  reconcileManagedContainers,
  resolveActiveSuiteSlot,
  rolloutCustomEngineContainer,
  rolloutOciContainer,
} from '../modules/gantry/container-rollout.mjs';
import { startProductionAhpHost } from '../modules/ahp/host-runtime.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { discoverSwitchframeSuiteOverlays } from '../modules/gantry/fleet.mjs';

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

test('managed-containers config enforces cross-release schemaVersion and deterministic configHash', () => {
  const fakeHome = join(tmpdir(), 'ap-rollout-home');
  // N-1 legacy unversioned config defaults to schemaVersion 1
  const nMinus1 = normalizeManagedContainersConfig({
    namespace: 'demo',
    containers: [
      {
        id: 'ahp-host-1',
        engine: 'podman',
        name: 'aperture-ahp-host-1',
        role: 'ahp-host',
        hostId: 'host-1',
        machineId: 'node-1',
        baseImage: 'localhost/aperture-ahp-runtime:latest',
        mounts: [{ source: '~/state', target: '/state', readOnly: false }],
        args: ['node', '/app/modules/ahp/cli.mjs', 'host'],
      },
    ],
  }, { homeDir: fakeHome });
  assert.equal(nMinus1.schemaVersion, 1);
  assert.equal(nMinus1.containers[0].mounts[0].source, join(fakeHome, 'state'));

  const h1 = computeRolloutConfigHash({ spec: nMinus1.containers[0], slotRevision: 'rev-aaa', baseImageId: 'sha256:111' });
  const h2 = computeRolloutConfigHash({ spec: nMinus1.containers[0], slotRevision: 'rev-aaa', baseImageId: 'sha256:111' });
  const h3 = computeRolloutConfigHash({ spec: nMinus1.containers[0], slotRevision: 'rev-bbb', baseImageId: 'sha256:111' });
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);

  // Breaking schemaVersion 2 is refused
  assert.throws(
    () => normalizeManagedContainersConfig({ schemaVersion: 2, containers: [] }),
    /Unsupported schemaVersion 2/u,
  );
});

test('OCI rollout bakes immutable slot image, pauses/resumes at idle checkpoint, prunes old images, and is idempotent', () => {
  const tmp = makeTempDir('ap-rollout-oci-');
  try {
    const slotDir = join(tmp, 'slot-v2');
    mkdirSync(slotDir, { recursive: true });
    writeFileSync(join(slotDir, 'suite.json'), '{"suiteId":"aperture-harness"}');

    const cfg = normalizeManagedContainersConfig({
      schemaVersion: 1,
      namespace: 'enrichment',
      containers: [{
        id: 'ahp-host-1',
        engine: 'podman',
        name: 'aperture-ahp-host-1',
        role: 'ahp-host',
        hostId: 'host-1',
        machineId: 'node-1',
        baseImage: 'localhost/aperture-ahp-runtime:latest',
        mounts: [{ source: join(tmp, 'state'), target: '/state', readOnly: false }],
        args: ['node', '/app/modules/ahp/cli.mjs', 'host'],
        verifyDelayMs: 0,
      }],
    });
    const spec = cfg.containers[0];
    const slotInfo = { slotDir, slotId: 'slot-v2', slotRevision: 'rev-v2-full', slotCommit: 'abc1234' };

    const ociLog = [];
    const gwLog = [];
    let currentLabels = {
      'aperture.managed': 'true',
      'aperture.namespace': 'enrichment',
      'aperture.rolloutId': 'ahp-host-1',
      'aperture.configHash': 'old-hash',
      'aperture.slotRevision': 'rev-v1',
    };
    let containerRunning = true;

    const execOci = (_engine, args) => {
      ociLog.push(args.join(' '));
      if (args[0] === 'image' && args[1] === 'inspect') {
        const ref = args[args.length - 1];
        if (ref === spec.baseImage) return { status: 0, stdout: 'sha256:base111', stderr: '' };
        return { status: 0, stdout: 'sha256:new222', stderr: '' };
      }
      if (args[0] === 'inspect') {
        return {
          status: 0,
          stdout: JSON.stringify([{
            Id: 'cid-1',
            Image: 'sha256:new222',
            State: { Running: containerRunning, Status: containerRunning ? 'running' : 'exited', ExitCode: 0 },
            Config: { Labels: currentLabels },
          }]),
          stderr: '',
        };
      }
      if (args[0] === 'build') return { status: 0, stdout: 'sha256:new222', stderr: '' };
      if (args[0] === 'create') {
        const nextLabels = {};
        for (let i = 0; i < args.length; i++) {
          if (args[i] === '--label' && args[i + 1]) {
            const [k, ...rest] = args[i + 1].split('=');
            nextLabels[k] = rest.join('=');
          }
        }
        currentLabels = nextLabels;
        return { status: 0, stdout: 'cid-2', stderr: '' };
      }
      if (args[0] === 'start') {
        containerRunning = true;
        return { status: 0, stdout: 'cid-2', stderr: '' };
      }
      if (args[0] === 'images') {
        assert.ok(args.includes('label=aperture.namespace=enrichment'), 'image pruning must scope to namespace');
        return { status: 0, stdout: 'new222\nprev111\nold000\n', stderr: '' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };

    const gatewayControlFn = ({ op, params }) => {
      gwLog.push({ op, params });
      return { ok: true, paused: true, deferred: false, resumeErrors: [] };
    };

    const first = rolloutOciContainer({
      spec,
      slotInfo,
      execOci,
      gatewayControlFn,
      sleepFn: () => {},
      nowMs: () => 1700000000000,
    });
    assert.equal(first.status, 'updated');
    assert.equal(first.gatewayPaused, true);
    assert.deepEqual(first.prunedImages, ['old000']);
    assert.deepEqual(gwLog.map(g => g.op), ['rollout.pauseCheckpoint', 'rollout.resume']);
    assert.equal(gwLog[0].params.hostId, 'host-1');
    // Build must occur BEFORE stop!
    const buildIdx = ociLog.findIndex(c => c.startsWith('build '));
    const stopIdx = ociLog.findIndex(c => c.startsWith('stop '));
    assert.ok(buildIdx !== -1 && stopIdx !== -1 && buildIdx < stopIdx, 'build-before-teardown invariant');

    // Second run against same slot + base image is an idempotent no-op!
    ociLog.length = 0;
    gwLog.length = 0;
    const second = rolloutOciContainer({
      spec,
      slotInfo,
      execOci,
      gatewayControlFn,
      sleepFn: () => {},
    });
    assert.equal(second.status, 'unchanged');
    assert.equal(gwLog.length, 0);
    assert.equal(ociLog.some(c => c.startsWith('build ') || c.startsWith('stop ')), false);

    // Unmanaged container (missing aperture.managed=true) is refused before touching anything!
    const unmanagedRes = rolloutOciContainer({
      spec,
      slotInfo,
      execOci: (_e, args) => {
        if (args[0] === 'image' && args[1] === 'inspect') return { status: 0, stdout: 'sha256:base111', stderr: '' };
        if (args[0] === 'inspect') {
          return { status: 0, stdout: JSON.stringify([{ Id: 'u1', State: { Running: true }, Config: { Labels: {} } }]), stderr: '' };
        }
        throw new Error(`Must not run ${args[0]} on unmanaged container`);
      },
      gatewayControlFn,
      sleepFn: () => {},
    });
    assert.equal(unmanagedRes.status, 'failed');
    assert.match(unmanagedRes.error, /unmanaged container/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('OCI rollout defers cleanly when busy or pause fails, rolls back safely on crash, isolates prune failures, and retries resume', () => {
  const tmp = makeTempDir('ap-rollout-safety-');
  try {
    const slotDir = join(tmp, 'slot-v3');
    mkdirSync(slotDir, { recursive: true });
    const spec = normalizeManagedContainersConfig({
      schemaVersion: 1,
      namespace: 'enrichment',
      containers: [{
        id: 'ahp-host-safe',
        engine: 'podman',
        name: 'aperture-ahp-host-safe',
        role: 'ahp-host',
        hostId: 'host-safe',
        machineId: 'node-safe',
        baseImage: 'localhost/aperture-ahp-runtime:latest',
        args: ['node', '/app/modules/ahp/cli.mjs', 'host'],
        verifyDelayMs: 0,
      }],
    }).containers[0];
    const slotInfo = { slotDir, slotId: 'slot-v3', slotRevision: 'rev-v3', slotCommit: 'def5678' };
    const managedOldLabels = {
      'aperture.managed': 'true',
      'aperture.namespace': 'enrichment',
      'aperture.rolloutId': 'ahp-host-safe',
      'aperture.configHash': 'stale',
    };

    // 1. Busy agent deferral + pause error deferral: container is NEVER stopped!
    const busyOciLog = [];
    const busyExec = (_engine, args) => {
      busyOciLog.push(args[0]);
      if (args[0] === 'image' && args[1] === 'inspect') return { status: 0, stdout: 'sha256:img1', stderr: '' };
      if (args[0] === 'inspect') {
        return {
          status: 0,
          stdout: JSON.stringify([{ Id: 'c1', State: { Running: true, Status: 'running' }, Config: { Labels: managedOldLabels } }]),
          stderr: '',
        };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };
    const deferred = rolloutOciContainer({
      spec,
      slotInfo,
      execOci: busyExec,
      gatewayControlFn: () => ({ paused: false, deferred: true, busyHostIds: ['host-safe'], reason: 'active-turns-in-progress' }),
      sleepFn: () => {},
    });
    assert.equal(deferred.status, 'deferred');
    assert.deepEqual(deferred.busyHostIds, ['host-safe']);
    assert.equal(busyOciLog.includes('stop'), false);

    busyOciLog.length = 0;
    const pauseErrDeferred = rolloutOciContainer({
      spec,
      slotInfo,
      execOci: busyExec,
      gatewayControlFn: () => { throw new Error('gateway socket unreachable'); },
      sleepFn: () => {},
    });
    assert.equal(pauseErrDeferred.status, 'deferred');
    assert.match(pauseErrDeferred.reason, /gateway-pause-unavailable/u);
    assert.equal(busyOciLog.includes('stop'), false);

    // 2. Startup crash -> removes created replacement, restores backup, verifies backup running, and resumes Gateway!
    const rbLog = [];
    let inspectCalls = 0;
    const crashExec = (_engine, args) => {
      rbLog.push(args.join(' '));
      if (args[0] === 'image' && args[1] === 'inspect') return { status: 0, stdout: 'sha256:img2', stderr: '' };
      if (args[0] === 'create') return { status: 0, stdout: 'cid-crashed', stderr: '' };
      if (args[0] === 'inspect') {
        inspectCalls += 1;
        // 1: existing running; 2: replacement crashed; 3: restored backup running
        const running = inspectCalls === 1 || inspectCalls >= 3;
        return {
          status: 0,
          stdout: JSON.stringify([{ Id: 'c-cur', State: { Running: running, Status: running ? 'running' : 'exited', ExitCode: running ? 0 : 1 }, Config: { Labels: managedOldLabels } }]),
          stderr: '',
        };
      }
      return { status: 0, stdout: 'boom', stderr: '' };
    };
    const gwOps = [];
    const rolled = rolloutOciContainer({
      spec,
      slotInfo,
      execOci: crashExec,
      gatewayControlFn: ({ op }) => { gwOps.push(op); return { ok: true, paused: true, deferred: false, resumeErrors: [] }; },
      sleepFn: () => {},
      nowMs: () => 1700000000000,
    });
    assert.equal(rolled.status, 'rolled-back');
    assert.equal(rolled.rolledBack, true);
    assert.ok(rbLog.some(c => c === 'rm -f cid-crashed'));
    assert.ok(rbLog.some(c => c === 'rename aperture-ahp-host-safe.prev-1700000000 aperture-ahp-host-safe'));
    assert.ok(rbLog.some(c => c === 'start aperture-ahp-host-safe'));
    assert.deepEqual(gwOps, ['rollout.pauseCheckpoint', 'rollout.resume']);

    // 3. Pruning failure AFTER cutover must NOT trigger rollback, and failed resume marks resume-pending + retries on next reconcile!
    let liveLabels = { ...managedOldLabels };
    const pruneFailExec = (_engine, args) => {
      if (args[0] === 'image' && args[1] === 'inspect') return { status: 0, stdout: 'sha256:img3', stderr: '' };
      if (args[0] === 'images') throw new Error('transient image list error');
      if (args[0] === 'create') {
        const nextLabels = {};
        for (let i = 0; i < args.length; i++) {
          if (args[i] === '--label' && args[i + 1]) {
            const [k, ...rest] = args[i + 1].split('=');
            nextLabels[k] = rest.join('=');
          }
        }
        liveLabels = nextLabels;
        return { status: 0, stdout: 'cid-ok', stderr: '' };
      }
      if (args[0] === 'inspect') {
        return { status: 0, stdout: JSON.stringify([{ Id: 'cid-ok', State: { Running: true, Status: 'running', ExitCode: 0 }, Config: { Labels: liveLabels } }]), stderr: '' };
      }
      return { status: 0, stdout: 'ok', stderr: '' };
    };
    const resPending = rolloutOciContainer({
      spec,
      slotInfo,
      execOci: pruneFailExec,
      gatewayControlFn: ({ op }) => {
        if (op === 'rollout.resume') return { ok: true, resumeErrors: [{ sessionId: 's1', error: 'host warming up' }] };
        return { ok: true, paused: true, deferred: false };
      },
      sleepFn: () => {},
    });
    assert.equal(resPending.status, 'resume-pending');
    assert.equal(resPending.pendingResume, true);
    assert.match(resPending.pruneWarning, /transient image list error/u);

    // Next call with pendingResume=true retries rollout.resume even though container configHash already matches!
    const retried = rolloutOciContainer({
      spec,
      slotInfo,
      pendingResume: true,
      execOci: pruneFailExec,
      gatewayControlFn: ({ op }) => {
        assert.equal(op, 'rollout.resume');
        return { ok: true, resumeErrors: [] };
      },
      sleepFn: () => {},
    });
    assert.equal(retried.status, 'resumed');
    assert.equal(retried.pendingResume, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] resolveActiveSuiteSlot uses registered Switchframe installRoot and isolates conflicting --slot-dir overrides', () => {
  const tmp = makeTempDir('ap-rollout-slot-');
  try {
    const customRoot = join(tmp, 'custom-suite');
    const activeSlot = join(customRoot, 'v', 'slot-active');
    const overrideSlot = join(tmp, 'override-slot');
    mkdirSync(activeSlot, { recursive: true });
    mkdirSync(overrideSlot, { recursive: true });
    writeFileSync(join(activeSlot, 'suite.json'), '{"version":"1.0"}');
    writeFileSync(join(overrideSlot, 'suite.json'), '{"version":"2.0"}');
    writeFileSync(join(customRoot, 'current.json'), JSON.stringify({
      slotId: 'slot-active',
      slotLayout: 'v',
      revision: 'rev-active-111',
      commit: 'commit-active-111',
    }));
    const sfCfgPath = join(tmp, 'sf-config.json');
    writeFileSync(sfCfgPath, JSON.stringify({
      suites: { 'aperture-harness': { installRoot: customRoot } },
    }));

    const resolved = resolveActiveSuiteSlot({ switchframeConfigPath: sfCfgPath });
    assert.equal(resolved.slotDir, activeSlot);
    assert.equal(resolved.slotRevision, 'rev-active-111');
    assert.equal(resolved.slotCommit, 'commit-active-111');

    // A conflicting --slot-dir override must NOT borrow current.json's revision/commit metadata!
    const overridden = resolveActiveSuiteSlot({ switchframeConfigPath: sfCfgPath, slotDir: overrideSlot });
    assert.equal(overridden.slotDir, overrideSlot);
    assert.notEqual(overridden.slotRevision, 'rev-active-111');
    assert.equal(overridden.slotCommit, null);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Pluggable custom container engine supports Switchframe overlay discovery, busy deferral, and apply', () => {
  const tmp = makeTempDir('ap-rollout-custom-');
  try {
    // 1. Discover custom container engine from Switchframe suite overlay (`container-engines.json`)
    const suiteRoot = join(tmp, 'demo-overlay-suite');
    const slotDir = join(suiteRoot, 'v', 'slot123');
    mkdirSync(slotDir, { recursive: true });
    writeFileSync(join(suiteRoot, 'current.json'), JSON.stringify({ slotId: 'slot123', slotLayout: 'v', revision: 'rev123' }));
    writeFileSync(join(slotDir, 'appliance-engine.mjs'), 'console.log("{}");\n');
    writeFileSync(join(slotDir, 'container-engines.json'), JSON.stringify({
      schemaVersion: 1,
      containerEngines: {
        'appliance-supervisor': { scriptRelPath: 'appliance-engine.mjs', prefixArgs: ['--mode', 'appliance'] },
      },
    }));
    const sfCfgPath = join(tmp, 'sf-config.json');
    writeFileSync(sfCfgPath, JSON.stringify({
      suites: [{ suiteId: 'demo-overlay-suite', rootDir: suiteRoot }],
    }));

    const overlays = discoverSwitchframeSuiteOverlays({ switchframeConfigPath: sfCfgPath });
    assert.ok(overlays.containerEngines['appliance-supervisor']);
    assert.equal(overlays.containerEngines['appliance-supervisor'].sourceSuite, 'demo-overlay-suite');
    assert.equal(overlays.containerEngines['appliance-supervisor'].prefixArgs[0], join(slotDir, 'appliance-engine.mjs'));

    // 2. Custom engine lifecycle: busy deferral (active backup) -> ready apply -> unchanged idempotency
    const spec = normalizeManagedContainersConfig({
      schemaVersion: 1,
      namespace: 'demo',
      containers: [{
        id: 'appliance-gateway',
        engine: 'appliance-supervisor',
        name: 'local_aperture_gateway',
        target: 'local_aperture_gateway',
        role: 'gateway',
        config: { host: 'appliance-host' },
      }],
    }).containers[0];
    const slotInfo = { slotDir, slotId: 'slot123', slotRevision: 'rev-new', slotCommit: 'commit999' };

    let installedRev = 'commit888';
    let installedCfgHash = null;
    let backupActive = true;
    let readinessError = false;
    const ops = [];
    const invokeEngineFn = (_eng, payload) => {
      ops.push(payload.op);
      if (payload.op === 'inspect') {
        return { ok: true, currentRevision: installedRev, configHash: installedCfgHash, running: true };
      }
      if (payload.op === 'check-ready') {
        if (readinessError) return { ok: false, error: 'cannot query backup lock' };
        return backupActive
          ? { ok: true, ready: false, busyReason: 'backup_manager_partial_backup active' }
          : { ok: true, ready: true };
      }
      if (payload.op === 'apply') {
        installedRev = payload.desiredRevision;
        installedCfgHash = payload.desiredConfigHash;
        return { ok: true, changed: true, appliedRevision: installedRev };
      }
      throw new Error(`unexpected op ${payload.op}`);
    };

    const busyRes = rolloutCustomEngineContainer({
      spec,
      engineSpec: overlays.containerEngines['appliance-supervisor'],
      slotInfo,
      invokeEngineFn,
    });
    assert.equal(busyRes.status, 'deferred');
    assert.match(busyRes.reason, /backup_manager_partial_backup/u);
    assert.deepEqual(ops, ['inspect', 'check-ready']);

    // Failed check-ready (ok: false) must fail closed and NEVER fall through to apply!
    readinessError = true;
    ops.length = 0;
    const badReady = rolloutCustomEngineContainer({
      spec,
      engineSpec: overlays.containerEngines['appliance-supervisor'],
      slotInfo,
      invokeEngineFn,
    });
    assert.equal(badReady.status, 'failed');
    assert.deepEqual(ops, ['inspect', 'check-ready']);
    readinessError = false;

    backupActive = false;
    ops.length = 0;
    const appliedRes = rolloutCustomEngineContainer({
      spec,
      engineSpec: overlays.containerEngines['appliance-supervisor'],
      slotInfo,
      invokeEngineFn,
    });
    assert.equal(appliedRes.status, 'updated');
    assert.equal(appliedRes.currentRevision, 'commit999');
    assert.deepEqual(ops, ['inspect', 'check-ready', 'apply']);

    ops.length = 0;
    const noopRes = rolloutCustomEngineContainer({
      spec,
      engineSpec: overlays.containerEngines['appliance-supervisor'],
      slotInfo,
      invokeEngineFn,
    });
    assert.equal(noopRes.status, 'unchanged');
    assert.deepEqual(ops, ['inspect']);

    // Changing spec.config must trigger apply even when revision is unchanged!
    const changedCfgSpec = { ...spec, config: { host: 'appliance-host', port: 9999 } };
    ops.length = 0;
    const cfgUpdateRes = rolloutCustomEngineContainer({
      spec: changedCfgSpec,
      engineSpec: overlays.containerEngines['appliance-supervisor'],
      slotInfo,
      invokeEngineFn,
    });
    assert.equal(cfgUpdateRes.status, 'updated');
    assert.deepEqual(ops, ['inspect', 'check-ready', 'apply']);

    // 3. Full reconcileManagedContainers writes versioned status receipt and preserves future v2 files!
    const cfgPath = join(tmp, 'managed-containers.json');
    const statusPath = join(tmp, 'rollout-status.json');
    writeFileSync(cfgPath, JSON.stringify({
      schemaVersion: 1,
      namespace: 'demo',
      containers: [{
        id: 'appliance-gateway',
        engine: 'appliance-supervisor',
        name: 'local_aperture_gateway',
        target: 'local_aperture_gateway',
        role: 'gateway',
      }],
    }));
    const rec = reconcileManagedContainers({
      configPath: cfgPath,
      switchframeConfigPath: sfCfgPath,
      statusPath,
      slotDir,
      invokeEngineFn,
    });
    assert.equal(rec.ok, true);
    assert.equal(existsSync(statusPath), true);
    assert.equal(JSON.parse(readFileSync(statusPath, 'utf8')).schemaVersion, 1);

    // Breaking v2 status file must abort reconciliation before invoking engines and leave file untouched!
    writeFileSync(statusPath, JSON.stringify({ schemaVersion: 2, future: true }));
    ops.length = 0;
    const aborted = reconcileManagedContainers({
      configPath: cfgPath,
      switchframeConfigPath: sfCfgPath,
      statusPath,
      slotDir,
      invokeEngineFn,
    });
    assert.equal(aborted.ok, false);
    assert.equal(aborted.event, 'container-rollout-aborted');
    assert.equal(ops.length, 0);
    assert.equal(JSON.parse(readFileSync(statusPath, 'utf8')).schemaVersion, 2);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('[os-boundary] Host host.quiesce and host.drain(deferIfBusy) defer mid-turn, wake on session.idle, and guard post-unpublish races', async t => {
  const tmp = makeTempDir('ap-host-quiesce-');
  const envName = 'APERTURE_TEST_QUIESCE_TOKEN';
  const prevEnv = process.env[envName];
  process.env[envName] = 'test-token';
  const store = createGatewayStateStore({ statePath: join(tmp, 'state.json') });
  let runtime = null;

  t.after(async () => {
    if (prevEnv === undefined) delete process.env[envName]; else process.env[envName] = prevEnv;
    await runtime?.dispose?.();
    store.close();
    rmSync(tmp, { recursive: true, force: true });
  });

  const listeners = new Map(); // sessionId -> Map<event, Set<fn>>
  const emitEvent = (sid, type, data = {}) => {
    const map = listeners.get(sid);
    for (const fn of [...(map?.get(type) || [])]) fn({ type, data });
  };
  const disconnected = [];
  const published = new Set();
  let allowCreate = true;
  let triggerRaceOnUnpublish = false;

  const makeMockSession = sessionId => {
    if (!listeners.has(sessionId)) listeners.set(sessionId, new Map());
    const map = listeners.get(sessionId);
    return {
      sessionId,
      on(type, fn) {
        if (!map.has(type)) map.set(type, new Set());
        map.get(type).add(fn);
        return () => map.get(type)?.delete(fn);
      },
      async disconnect() { disconnected.push(sessionId); },
      async destroy() { disconnected.push(sessionId); },
    };
  };

  let controlProvider = null;
  const fakeConnector = {
    async registerProvider(spec) {
      if (spec.service === 'ahp-host-control') controlProvider = spec;
      return { close() {} };
    },
    async openStream({ service }) {
      if (service === 'gateway-control') {
        // Minimal NDJSON stub for controlClient/stateClient calls used during host boot/session creation.
        const dataHandlers = [];
        let buf = '';
        return {
          stream: {
            onData(fn) { dataHandlers.push(fn); },
            onClose() {},
            end() {},
            write(chunk) {
              buf += chunk.toString('utf8');
              let nl;
              while ((nl = buf.indexOf('\n')) !== -1) {
                const line = buf.slice(0, nl).trim();
                buf = buf.slice(nl + 1);
                if (!line) continue;
                const req = JSON.parse(line);
                let result = {};
                if (req.op === 'sessions.list') result = [];
                else if (req.op === 'sessions.get') result = store.getSession(req.params?.sessionId) || null;
                else if (req.op === 'hosts.upsert') result = store.upsertHost(req.params);
                const payload = `${JSON.stringify({ id: req.id, ok: true, result })}\n`;
                for (const fn of dataHandlers) fn(Buffer.from(payload, 'utf8'));
              }
            },
          },
        };
      }
      throw new Error(`Unexpected openStream(${service})`);
    },
  };

  const rpc = async req => {
    const out = Promise.withResolvers();
    let onData;
    await controlProvider.onStream({
      onData(fn) { onData = fn; },
      onClose() {},
      write(chunk) { out.resolve(JSON.parse(chunk.toString('utf8'))); },
    }, { metadata: { via: 'hub-control' } });
    onData(Buffer.from(`${JSON.stringify(req)}\n`, 'utf8'));
    return out.promise;
  };

  runtime = await startProductionAhpHost({
    connector: fakeConnector,
    hostId: 'host-q',
    machineId: 'node-q',
    workspace: tmp,
    baseDir: tmp,
    githubTokenEnv: envName,
    loadSdkPackages: async () => ({
      CopilotClient: class {
        async start() {}
        async stop() {}
        async startAhpHost() {
          return {
            url: 'http://127.0.0.1:1',
            async setAllowCreatingNewSessions(flag) { allowCreate = flag; },
            async publishSession(sid) { published.add(sid); return { resource: `ahp-session:/${sid}` }; },
            async unpublishSession(sid) {
              published.delete(sid);
              if (triggerRaceOnUnpublish) {
                triggerRaceOnUnpublish = false;
                emitEvent(sid, 'user.message', { text: 'late turn' });
              }
              return { removed: true };
            },
            async dispose() {},
          };
        }
        async createSession({ sessionId }) { return makeMockSession(sessionId); }
        async resumeSession(sessionId) { return makeMockSession(sessionId); }
      },
      RuntimeConnection: { forDefault() {} },
      defineTool: (_name, def) => def,
    }),
  });

  store.upsertSession({ sessionId: 'sess-live', machineId: 'node-q', provider: 'ahp', status: 'active', metadata: { hostId: 'host-q' } });
  const created = await rpc({ op: 'session.create', sessionId: 'sess-live', title: 'Live' });
  assert.equal(created.ok, true);
  assert.equal(published.has('sess-live'), true);

  // 1. Mid-turn (user.message + tool.execution_start): host.quiesce defers and does NOT disconnect!
  emitEvent('sess-live', 'user.message');
  emitEvent('sess-live', 'tool.execution_start', { toolCallId: 'tc-1' });
  const qBusy = await rpc({ op: 'host.quiesce', waitIdleMs: 120 });
  assert.equal(qBusy.ok, true);
  assert.equal(qBusy.quiet, false);
  assert.equal(qBusy.timedOut, true);
  assert.deepEqual(qBusy.busySessionIds, ['sess-live']);
  assert.equal(allowCreate, false);
  assert.equal(disconnected.length, 0);

  // host.drain with deferIfBusy=true while still mid-turn returns deferred=true and keeps session intact.
  const dBusy = await rpc({ op: 'host.drain', waitIdleMs: 100, deferIfBusy: true });
  assert.equal(dBusy.ok, true);
  assert.equal(dBusy.deferred, true);
  assert.equal(dBusy.drained, false);
  assert.equal(disconnected.length, 0);

  // host.undrain restores admission.
  const undrained = await rpc({ op: 'host.undrain' });
  assert.equal(undrained.ok, true);
  assert.equal(allowCreate, true);

  // 2. Mid-turn transitions to session.idle while host.quiesce is waiting -> wakes immediately!
  const qWait = rpc({ op: 'host.quiesce', waitIdleMs: 2000 });
  setTimeout(() => {
    emitEvent('sess-live', 'tool.execution_complete', { toolCallId: 'tc-1' });
    emitEvent('sess-live', 'session.idle');
  }, 40);
  const qIdle = await qWait;
  assert.equal(qIdle.ok, true);
  assert.equal(qIdle.quiet, true);
  assert.equal(qIdle.timedOut, false);
  assert.deepEqual(qIdle.busySessionIds, []);

  // 3. Post-unpublish race: if a native turn sneaks in during unpublishSession, host.drain(deferIfBusy)
  //    republishes the session and defers WITHOUT disconnecting!
  triggerRaceOnUnpublish = true;
  const dRace = await rpc({ op: 'host.drain', waitIdleMs: 200, deferIfBusy: true });
  assert.equal(dRace.ok, true);
  assert.equal(dRace.deferred, true);
  assert.equal(dRace.drained, false);
  assert.equal(published.has('sess-live'), true);
  assert.equal(disconnected.length, 0);

  // Finish the raced turn -> now host.drain(deferIfBusy=true) unpublishes and disconnects cleanly!
  emitEvent('sess-live', 'session.idle');
  const dClean = await rpc({ op: 'host.drain', waitIdleMs: 500, deferIfBusy: true });
  assert.equal(dClean.ok, true);
  assert.equal(dClean.deferred, false);
  assert.equal(dClean.drained, true);
  assert.deepEqual(dClean.pausedSessionIds, ['sess-live']);
  assert.deepEqual(disconnected, ['sess-live']);
});

test('[os-boundary] Gateway rollout.pause(deferIfBusy) coordinates target/remote fences, rolls back on busy, and serializes with rollout.resume', async t => {
  const tmp = makeTempDir('ap-gw-rollout-');
  const store = createGatewayStateStore({ statePath: join(tmp, 'state.json') });
  t.after(() => {
    store.close();
    rmSync(tmp, { recursive: true, force: true });
  });

  store.upsertMachine({ machineId: 'node-a', hostname: 'node-a', status: 'online' });
  store.upsertMachine({ machineId: 'node-b', hostname: 'node-b', status: 'online' });
  store.upsertHost({
    hostId: 'host-a', machineId: 'node-a', service: 'ahp-host', role: 'provider', status: 'online',
    metadata: { controlService: 'ahp-host-control' },
  });
  store.upsertHost({
    hostId: 'host-b', machineId: 'node-b', service: 'ahp-host', role: 'provider', status: 'online',
    metadata: { controlService: 'ahp-host-control' },
  });
  store.upsertVenue({
    venueId: 'venue-a1', machineId: 'node-a', workspace: '/tmp/ws-a1', prefix: 'repo_a', state: 'proved-usable',
    metadata: { service: 'venue', role: 'provider' },
  });
  store.upsertSession({ sessionId: 'sess-a', machineId: 'node-a', provider: 'ahp', status: 'active', metadata: { hostId: 'host-a' } });
  store.upsertSession({ sessionId: 'sess-b', machineId: 'node-b', provider: 'ahp', status: 'active', metadata: { hostId: 'host-b' } });
  store.attachVenue({
    attachmentId: 'att-b-a1', sessionId: 'sess-b', venueId: 'venue-a1', prefix: 'repo_a', status: 'attached', leaseId: 'lease-1',
  });

  const callOrder = [];
  let hostBQuiet = false;
  let allocDrained = true;
  let pauseGate = null;

  const providers = [
    { service: 'ahp-host-control', role: 'provider', machineId: 'node-a', registrationId: 'r-ha' },
    { service: 'ahp-host-control', role: 'provider', machineId: 'node-b', registrationId: 'r-hb' },
    { service: 'venue-allocator', role: 'provider', machineId: 'node-a', registrationId: 'r-al' },
    { service: 'venue', role: 'provider', machineId: 'node-a', registrationId: 'r-va' },
  ];

  const handleProviderRpc = async ({ service, machineId, request }) => {
    callOrder.push(`${machineId}:${service}:${request.op}`);
    if (request.op === 'host.quiesce') {
      if (pauseGate && machineId === 'node-a') await pauseGate.promise;
      if (machineId === 'node-b') return { ok: true, hostId: 'host-b', quiet: hostBQuiet, timedOut: !hostBQuiet };
      return { ok: true, hostId: 'host-a', quiet: true, timedOut: false };
    }
    if (request.op === 'host.drain') {
      return { ok: true, hostId: machineId === 'node-a' ? 'host-a' : 'host-b', drained: true, deferred: false, timedOut: false };
    }
    if (request.op === 'host.undrain') return { ok: true, draining: false };
    if (request.op === 'allocator.drain') return { ok: true, machineId, drained: allocDrained };
    if (request.op === 'allocator.undrain') return { ok: true, machineId, draining: false };
    if (request.op === 'venue.detach') return { ok: true, detached: true };
    if (request.op === 'venue.attach') return { ok: true, attached: true, tools: ['repo_a_view'] };
    if (request.op === 'session.suspend') return { ok: true, sessionId: request.sessionId, suspended: true };
    if (request.op === 'session.resume') return { ok: true, sessionId: request.sessionId, resumed: true, sessionUri: `ahp-session:/${request.sessionId}` };
    return { ok: true };
  };

  const api = createControlPlane({
    stateStore: store,
    listLiveProviders: ({ service, role, machineId }) => providers.filter(p =>
      (!service || p.service === service) && (!role || p.role === role) && (!machineId || p.machineId === machineId)),
    openHubStream: async ({ service, machineId }) => {
      const dataFns = [];
      let buf = '';
      return {
        ok: true,
        stream: {
          onData(fn) { dataFns.push(fn); },
          onClose() {},
          end() {},
          write(chunk) {
            buf += chunk.toString('utf8');
            let nl;
            while ((nl = buf.indexOf('\n')) !== -1) {
              const line = buf.slice(0, nl).trim();
              buf = buf.slice(nl + 1);
              if (!line) continue;
              const request = JSON.parse(line);
              Promise.resolve(handleProviderRpc({ service, machineId, request })).then(reply => {
                const payload = Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8');
                for (const fn of dataFns) fn(payload);
              });
            }
          },
        },
      };
    },
  });

  const adminActor = { principal: 'operator', role: 'admin', admin: true };

  // 1. Remote Host busy during Phase 1 -> undrains BOTH Hosts and defers without suspending sessions!
  const deferredHost = await api.dispatch({
    op: 'rollout.pauseCheckpoint',
    params: { machineId: 'node-a', waitIdleMs: 500 },
  }, adminActor);
  assert.equal(deferredHost.ok, true);
  assert.equal(deferredHost.result.paused, false);
  assert.equal(deferredHost.result.deferred, true);
  assert.deepEqual(deferredHost.result.busyHostIds, ['host-b']);
  assert.equal(store.getSession('sess-a').status, 'active');
  assert.equal(store.getSession('sess-b').status, 'active');
  assert.ok(callOrder.includes('node-a:ahp-host-control:host.undrain'));
  assert.ok(callOrder.includes('node-b:ahp-host-control:host.undrain'));

  // 2. Hosts quiet, but allocator busy -> undrains allocator + BOTH Hosts and defers!
  callOrder.length = 0;
  hostBQuiet = true;
  allocDrained = false;
  const deferredAlloc = await api.dispatch({
    op: 'rollout.pause',
    params: { machineId: 'node-a', waitIdleMs: 500, deferIfBusy: true },
  }, adminActor);
  assert.equal(deferredAlloc.ok, true);
  assert.equal(deferredAlloc.result.deferred, true);
  assert.equal(deferredAlloc.result.reason, 'allocator-busy');
  assert.ok(callOrder.includes('node-a:venue-allocator:allocator.undrain'));
  assert.ok(callOrder.includes('node-a:ahp-host-control:host.undrain'));
  assert.ok(callOrder.includes('node-b:ahp-host-control:host.undrain'));
  assert.equal(store.getSession('sess-a').status, 'active');
  assert.equal(store.getSession('sess-b').status, 'active');

  // 3. Clean checkpoint underneath BOTH active sessions + concurrent rollout.resume serialization!
  callOrder.length = 0;
  allocDrained = true;
  pauseGate = Promise.withResolvers();
  const pausePromise = api.dispatch({
    op: 'rollout.pause',
    params: { machineId: 'node-a', waitIdleMs: 500, deferIfBusy: true },
  }, adminActor);
  // Queue rollout.resume while rollout.pause is in flight: lock must serialize them!
  const resumePromise = api.dispatch({
    op: 'rollout.resume',
    params: { machineId: 'node-a' },
  }, adminActor);
  pauseGate.resolve();
  const [pauseOut, resumeOut] = await Promise.all([pausePromise, resumePromise]);
  assert.equal(pauseOut.ok, true);
  assert.equal(pauseOut.result.paused, true);
  assert.deepEqual(pauseOut.result.pausedSessionIds.sort(), ['sess-a', 'sess-b']);
  // Remote Host session.suspend MUST precede remote Host host.undrain!
  const remoteSuspendIdx = callOrder.indexOf('node-b:ahp-host-control:session.suspend');
  const remoteUndrainIdx = callOrder.indexOf('node-b:ahp-host-control:host.undrain');
  assert.ok(remoteSuspendIdx !== -1 && remoteUndrainIdx !== -1 && remoteSuspendIdx < remoteUndrainIdx, 'remote session.suspend must precede host.undrain');

  // Serialized rollout.resume runs strictly AFTER rollout.pause and restores both active sessions!
  assert.equal(resumeOut.ok, true);
  assert.deepEqual(resumeOut.result.resumeErrors, []);
  assert.deepEqual(resumeOut.result.resumedSessionIds.sort(), ['sess-a', 'sess-b']);
  assert.equal(store.getSession('sess-a').status, 'active');
  assert.equal(store.getSession('sess-b').status, 'active');
});

