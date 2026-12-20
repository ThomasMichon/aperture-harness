import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createCommandBackend, createStdioNdjsonBackend } from '../modules/bridge/backends.mjs';
import { main as bridgeCliMain, resolveBridgeGatewayAuth } from '../modules/bridge/cli.mjs';
import { BridgeClientError, createBridgeClient } from '../modules/bridge/client.mjs';
import {
  BRIDGE_SCHEMA_VERSION, BridgeError, buildBridgeContainerSpec,
  loadBridgeConfig, validateBridgeConfig,
} from '../modules/bridge/protocol.mjs';
import { createBridgeSatellite } from '../modules/bridge/satellite.mjs';
import { computeServiceConfigHash } from '../modules/containers/manager.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../modules/gateway/connector.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURES_DIR = join(REPO_ROOT, 'fixtures', 'state-compat');

function createMockBackendFactory({ delayMs = 0, failOn = null, onPrompt = null } = {}) {
  const closedSessions = [];
  const cancelledTurns = [];
  const factory = async ({ sessionId }) => {
    let closed = false;
    const inflight = new Map();
    return {
      kind: 'custom',
      get closed() { return closed; },
      async send({ turnId, prompt, metadata }) {
        if (closed) throw new BridgeError('backend-closed', 'Mock backend closed');
        if (onPrompt) onPrompt({ sessionId, turnId, prompt, metadata });
        if (failOn && prompt.includes(failOn)) {
          throw new BridgeError('mock-failure', `Simulated failure on: ${prompt}`);
        }
        if (delayMs > 0) {
          await new Promise((resolveDelay, rejectDelay) => {
            const t = setTimeout(() => {
              inflight.delete(turnId);
              resolveDelay();
            }, delayMs);
            t.unref();
            inflight.set(turnId, { timer: t, reject: rejectDelay });
          });
        }
        return {
          output: `echo(${sessionId}): ${prompt}`,
          truncated: false,
          metadata: { mock: true, turnId },
        };
      },
      async cancel(turnId) {
        cancelledTurns.push({ sessionId, turnId });
        const item = inflight.get(turnId);
        if (item) {
          clearTimeout(item.timer);
          inflight.delete(turnId);
          item.reject(new BridgeError('turn-cancelled', `Cancelled ${turnId}`));
        }
      },
      async close() {
        closed = true;
        closedSessions.push(sessionId);
        for (const [turnId, item] of [...inflight.entries()]) {
          clearTimeout(item.timer);
          inflight.delete(turnId);
          item.reject(new BridgeError('backend-closed', `Closed during ${turnId}`));
        }
      },
    };
  };
  return { factory, closedSessions, cancelledTurns };
}

async function captureConsoleLog(fn) {
  const orig = console.log;
  const lines = [];
  console.log = (...args) => lines.push(args.join(' '));
  try {
    await fn();
  } finally {
    console.log = orig;
  }
  return lines.join('\n');
}

describe('bridge satellite: config contracts & stateless rootless OCI container spec', () => {
  test('N-1 legacy fixture loads cleanly with default schemaVersion 1', () => {
    const cfg = loadBridgeConfig(join(FIXTURES_DIR, 'n-minus-1-legacy-bridge.json'));
    assert.equal(cfg.schemaVersion, BRIDGE_SCHEMA_VERSION);
    assert.equal(cfg.machineId, 'workstation-a');
    assert.equal(cfg.generation, 1);
    assert.equal(cfg.backends['ahp-default'].kind, 'stdio-ndjson');
  });

  test('N+1 future fixture tolerates and preserves unknown top-level and nested fields', () => {
    const cfg = loadBridgeConfig(join(FIXTURES_DIR, 'n-plus-1-future-bridge.json'));
    assert.equal(cfg.schemaVersion, 1);
    assert.equal(cfg.machineId, 'workstation-b');
    assert.equal(cfg.generation, 4);
    assert.deepEqual(cfg.futureTopLevelExtension, { telemetrySampling: 0.1 });
    assert.deepEqual(cfg.gateway.futureTransportHint, { compression: 'zstd', priority: 2 });
    assert.deepEqual(cfg.backends['sdk-stdio'].futureModelHints, ['fast', 'reasoning']);
  });

  test('breaking v2 fixture is refused before activation', () => {
    assert.throws(
      () => loadBridgeConfig(join(FIXTURES_DIR, 'breaking-v2-bridge.json')),
      /Unsupported schemaVersion 2/,
    );
  });

  test('validateBridgeConfig rejects missing machineId, missing gateway transport, and unknown defaultBackend', () => {
    assert.throws(() => validateBridgeConfig({}), /machineId/);
    assert.throws(() => validateBridgeConfig({ machineId: 'ws-a', gateway: {} }), /endpoints|carrierCommand/);
    assert.throws(
      () => validateBridgeConfig({
        machineId: 'ws-a',
        gateway: { endpoints: ['wss://gateway.example.com/gw'] },
        defaultBackend: 'missing-backend',
        backends: { real: { kind: 'command', command: 'node' } },
      }),
      /defaultBackend/,
    );
  });

  test('buildBridgeContainerSpec produces read-only rootless Podman spec compatible with Container Manager', () => {
    const spec = buildBridgeContainerSpec({
      name: 'aperture-bridge-a',
      image: 'ghcr.io/example/aperture-bridge@sha256:0123456789abcdef',
      hostConfigFile: '/srv/aperture/bridge.json',
      hostVaultRuntimeDir: '/run/user/1000/aperture-vault',
      hostTokenFile: '/srv/aperture/token',
      workspaces: [{ source: '/srv/worktrees/wt1', target: '/workspace/wt1', readOnly: false }],
      containerId: 'bridge-a-01',
    });
    assert.equal(spec.keepId, true);
    assert.equal(spec.readOnly, true);
    assert.deepEqual(spec.ports, []);
    assert.equal(spec.mounts.length, 4);
    assert.equal(spec.mounts[0].readOnly, true);
    assert.equal(spec.mounts[1].readOnly, true);
    assert.equal(spec.mounts[2].readOnly, true);
    assert.equal(spec.mounts[3].target, '/workspace/wt1');
    assert.equal(spec.mounts[3].readOnly, false);
    assert.deepEqual(spec.args, ['serve', '--config', '/etc/aperture-bridge/bridge.json', '--container-id', 'bridge-a-01']);

    // Verify full compatibility with Container Manager's deterministic configHash.
    const h1 = computeServiceConfigHash(spec);
    const h2 = computeServiceConfigHash(spec);
    assert.equal(h1, h2);
    assert.equal(h1.length, 16);
  });

  test('resolveBridgeGatewayAuth loads token-file on demand with bearer scheme and rejects empty files', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'aperture-bridge-auth-'));
    try {
      const cfgPath = join(tmp, 'bridge.json');
      const tokPath = join(tmp, 'token.txt');
      writeFileSync(tokPath, 'tok-fresh-123\n');
      const res = await resolveBridgeGatewayAuth(cfgPath, { kind: 'token-file', tokenFile: 'token.txt' });
      assert.deepEqual(res, { scheme: 'bearer', token: 'tok-fresh-123' });

      writeFileSync(tokPath, '   \n');
      await assert.rejects(
        () => resolveBridgeGatewayAuth(cfgPath, { kind: 'token-file', tokenFile: 'token.txt' }),
        /Empty Bridge Gateway token file/,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('bridge satellite: end-to-end sessions, peer messaging/asks, dispatch, handoffs, and drain over Gateway', () => {
  let workDir;
  let stateStore;
  let hub;
  let wsUrl;

  before(async () => {
    workDir = mkdtempSync(join(tmpdir(), 'aperture-bridge-e2e-'));
    stateStore = createGatewayStateStore();
    const verifyAuth = createStaticTokenVerifier({
      'tok-alice': { principal: 'alice', roles: ['user'] },
      'tok-bob': { principal: 'bob', roles: ['user'] },
      'tok-eve': { principal: 'eve', roles: ['user'] },
      'tok-admin': { principal: 'ops-admin', roles: ['admin'] },
      'tok-bridge-a': { principal: 'bridge-a', roles: ['admin'] },
      'tok-bridge-b': { principal: 'bridge-b', roles: ['admin'] },
    });
    hub = createGatewayHub({
      verifyAuth,
      stateStore,
      hubMachineId: 'gw-hub',
      closeStateStore: true,
    });
    const addr = await hub.listen(0, '127.0.0.1');
    wsUrl = `ws://127.0.0.1:${addr.port}/gw`;
  });

  after(async () => {
    await hub.close();
    rmSync(workDir, { recursive: true, force: true });
  });

  async function connectAs(machineId, token, pipePath = null) {
    const conn = createGatewayConnector({
      machineId,
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token },
      pipePath,
    });
    await conn.start();
    return conn;
  }

  test('session lifecycle, transcript paging/bounds, cancel, and principal isolation (zero local Bridge DB)', async () => {
    const mock = createMockBackendFactory({ delayMs: 0 });
    const slowMock = createMockBackendFactory({ delayMs: 120 });
    const bridgeConn = await connectAs('ws-a', 'tok-bridge-a');
    const sat = createBridgeSatellite({
      machineId: 'ws-a',
      generation: 1,
      containerId: 'bridge-a-gen1',
      connector: bridgeConn,
      backendFactories: { fast: mock.factory, slow: slowMock.factory },
      defaultBackend: 'fast',
      policy: { allowedPrincipals: ['alice', 'bob', 'ops-admin'], maxTranscriptEvents: 4 },
    });
    await sat.start();

    const aliceConn = await connectAs('desktop-alice', 'tok-alice');
    const bobConn = await connectAs('desktop-bob', 'tok-bob');
    const alice = createBridgeClient({ connector: aliceConn, machineId: 'ws-a' });
    const bob = createBridgeClient({ connector: bobConn, machineId: 'ws-a' });

    try {
      const st = await alice.status();
      assert.equal(st.ok, true);
      assert.equal(st.stateless, true);
      assert.equal(st.machineId, 'ws-a');
      assert.equal(st.generation, 1);

      // Create session and verify Gateway central state recorded it durably.
      const created = await alice.createSession({
        sessionId: 'sess-alpha',
        title: 'Alpha investigation',
        worktreeAssetId: 'wt-alpha',
      });
      assert.equal(created.sessionId, 'sess-alpha');
      assert.equal(created.hostedLocally, true);

      const gwSession = stateStore.getSession('sess-alpha');
      assert.ok(gwSession, 'Session must be persisted centrally in Gateway state');
      assert.equal(gwSession.machineId, 'ws-a');
      assert.equal(gwSession.owner, 'alice');
      assert.equal(gwSession.worktreeAssetId, 'wt-alpha');

      // Send 3 turns (6 transcript events) -> ring buffer capped at maxTranscriptEvents=4.
      const t1 = await alice.send('sess-alpha', 'hello one');
      assert.equal(t1.output, 'echo(sess-alpha): hello one');
      await alice.send('sess-alpha', 'hello two');
      const t3 = await alice.send('sess-alpha', 'hello three');
      assert.equal(t3.assistantSeq, 6);

      const readAll = await alice.read('sess-alpha');
      assert.equal(readAll.events.length, 4, 'Transcript ring buffer must enforce maxTranscriptEvents');
      assert.equal(readAll.events[0].seq, 3);
      assert.equal(readAll.events[3].seq, 6);

      const readSince = await alice.read('sess-alpha', { sinceSeq: 4, limit: 1 });
      assert.equal(readSince.events.length, 1);
      assert.equal(readSince.events[0].seq, 5);
      assert.equal(readSince.hasMore, true);

      // Principal isolation: Bob cannot read, send, or stop Alice's session, nor see it in sessions.list.
      const bobList = await bob.listSessions();
      assert.equal(bobList.some(s => s.sessionId === 'sess-alpha'), false);
      await assert.rejects(() => bob.read('sess-alpha'), err => err instanceof BridgeClientError && err.code === 'forbidden');
      await assert.rejects(() => bob.send('sess-alpha', 'hijack'), err => err instanceof BridgeClientError && err.code === 'forbidden');
      await assert.rejects(() => bob.stopSession('sess-alpha'), err => err instanceof BridgeClientError && err.code === 'forbidden');

      // Cancel in-flight turn on slow backend.
      await alice.createSession({ sessionId: 'sess-slow', backend: 'slow', title: 'Slow turn' });
      const asyncAck = await alice.send('sess-slow', 'long work', { wait: false });
      assert.equal(asyncAck.accepted, true);
      const cancelRes = await alice.cancel('sess-slow');
      assert.equal(cancelRes.cancelled, true);
      assert.equal(cancelRes.turnId, asyncAck.turnId);
      assert.ok(slowMock.cancelledTurns.some(c => c.sessionId === 'sess-slow' && c.turnId === asyncAck.turnId));

      // Stop sessions and verify Gateway state reflects closed.
      await alice.stopSession('sess-alpha', { reason: 'done' });
      await alice.stopSession('sess-slow');
      assert.equal(stateStore.getSession('sess-alpha').status, 'closed');
      assert.ok(mock.closedSessions.includes('sess-alpha'));
    } finally {
      alice.close();
      bob.close();
      await sat.drain({ graceMs: 500 });
      await aliceConn.close();
      await bobConn.close();
      await bridgeConn.close();
    }
  });

  test('cross-machine peer messaging, durable Gateway asks (with idempotent replay), and explicit peer opt-in', async () => {
    const mockA = createMockBackendFactory();
    const mockB = createMockBackendFactory();
    const connA = await connectAs('ws-peer-a', 'tok-bridge-a');
    const connB = await connectAs('ws-peer-b', 'tok-bridge-b');
    const satA = createBridgeSatellite({
      machineId: 'ws-peer-a',
      connector: connA,
      backendFactories: { echo: mockA.factory },
      defaultBackend: 'echo',
      policy: { trustedPeerPrincipals: ['bridge-a', 'bridge-b'] },
    });
    const satB = createBridgeSatellite({
      machineId: 'ws-peer-b',
      connector: connB,
      backendFactories: { echo: mockB.factory },
      defaultBackend: 'echo',
      policy: { trustedPeerPrincipals: ['bridge-a', 'bridge-b'] },
    });
    await satA.start();
    await satB.start();

    const aliceConn = await connectAs('desktop-peer-alice', 'tok-alice');
    const bobConn = await connectAs('desktop-peer-bob', 'tok-bob');
    const eveConn = await connectAs('desktop-peer-eve', 'tok-eve');
    const clientA = createBridgeClient({ connector: aliceConn, machineId: 'ws-peer-a' });
    const clientB = createBridgeClient({ connector: aliceConn, machineId: 'ws-peer-b' });
    const bobOnA = createBridgeClient({ connector: bobConn, machineId: 'ws-peer-a' });
    const eveOnA = createBridgeClient({ connector: eveConn, machineId: 'ws-peer-a' });

    try {
      await clientA.createSession({ sessionId: 'sess-on-a', title: 'Sender on A' });
      await clientB.createSession({
        sessionId: 'sess-on-b',
        title: 'Receiver on B',
        allowPeerPrincipals: ['bob'],
      });

      // Alice talks to ws-peer-a, targeting sess-on-b -> relayed over Gateway to ws-peer-b!
      const msgRes = await clientA.sendMessage({
        targetSessionId: 'sess-on-b',
        fromSessionId: 'sess-on-a',
        message: 'status check from A',
      });
      assert.equal(msgRes.delivered, true);
      assert.equal(msgRes.local, false);
      assert.equal(msgRes.targetMachineId, 'ws-peer-b');
      assert.equal(msgRes.relayedViaMachineId, 'ws-peer-a');
      assert.equal(msgRes.output, 'echo(sess-on-b): status check from A');

      // Eve is NOT in allowPeerPrincipals -> rejected even when relayed via trusted Bridge peer!
      await assert.rejects(
        () => eveOnA.sendMessage({ targetSessionId: 'sess-on-b', message: 'unsolicited' }),
        err => err instanceof BridgeClientError && err.code === 'forbidden',
      );

      // Bob is explicitly in allowPeerPrincipals on sess-on-b -> allowed to ask across machines!
      const ask1 = await bobOnA.ask({
        targetSessionId: 'sess-on-b',
        question: 'can you verify PR checks?',
        idempotencyKey: 'ask-key-001',
      });
      assert.equal(ask1.askTask.kind, 'ask');
      assert.equal(ask1.askTask.status, 'completed');
      assert.equal(ask1.reply.output, 'echo(sess-on-b): can you verify PR checks?');

      // Durable Gateway task persisted and completed!
      const storedAsk = stateStore.getTask(ask1.askTask.taskId);
      assert.equal(storedAsk.status, 'completed');
      assert.equal(storedAsk.result.output, 'echo(sess-on-b): can you verify PR checks?');

      // Repeat ask with same idempotencyKey replays without re-running backend!
      const askReplay = await bobOnA.ask({
        targetSessionId: 'sess-on-b',
        question: 'can you verify PR checks?',
        idempotencyKey: 'ask-key-001',
      });
      assert.equal(askReplay.idempotentReplay, true);
      assert.equal(askReplay.askTask.taskId, ask1.askTask.taskId);
    } finally {
      clientA.close();
      clientB.close();
      bobOnA.close();
      eveOnA.close();
      await satA.drain({ graceMs: 500 });
      await satB.drain({ graceMs: 500 });
      await aliceConn.close();
      await bobConn.close();
      await eveConn.close();
      await connA.close();
      await connB.close();
    }
  });

  test('queued task dispatch honors targetMachineId, capabilities, completion, and failure accounting', async () => {
    const mock = createMockBackendFactory({ failOn: 'BOOM' });
    const conn = await connectAs('ws-dispatch', 'tok-bridge-a');
    const sat = createBridgeSatellite({
      machineId: 'ws-dispatch',
      connector: conn,
      backendFactories: { worker: mock.factory },
      defaultBackend: 'worker',
      dispatch: {
        enabled: false, // Driven deterministically via pollDispatchOnce
        leaseTtlSec: 60,
        maxConcurrentTasks: 4,
        capabilities: ['linux', 'podman'],
      },
    });
    await sat.start();

    const adminConn = await connectAs('ctrl-dispatch', 'tok-admin');
    const stateClient = createGatewayStateClient({ connector: adminConn });
    const bridgeClient = createBridgeClient({ connector: adminConn, machineId: 'ws-dispatch' });

    try {
      const okTask = await stateClient.createTask({
        title: 'Build feature',
        targetMachineId: 'ws-dispatch',
        requiredCapabilities: ['linux', 'podman'],
        payload: { prompt: 'run build' },
      });
      const failTask = await stateClient.createTask({
        title: 'Failing task',
        payload: { prompt: 'trigger BOOM' },
      });
      const wrongMachine = await stateClient.createTask({
        title: 'Other machine task',
        targetMachineId: 'ws-other',
        payload: { prompt: 'ignore me' },
      });
      const missingCap = await stateClient.createTask({
        title: 'GPU task',
        requiredCapabilities: ['gpu-h100'],
        payload: { prompt: 'ignore me too' },
      });

      const poll = await bridgeClient.pollDispatch();
      assert.equal(poll.claimed, 2);

      const storedOk = stateStore.getTask(okTask.taskId);
      assert.equal(storedOk.status, 'completed');
      assert.match(storedOk.result.output, /run build/);

      const storedFail = stateStore.getTask(failTask.taskId);
      assert.equal(storedFail.status, 'failed');
      assert.match(storedFail.error, /Simulated failure/);

      // Non-matching tasks stay queued untouched!
      assert.equal(stateStore.getTask(wrongMachine.taskId).status, 'queued');
      assert.equal(stateStore.getTask(missingCap.taskId).status, 'queued');

      // Ephemeral task sessions were cleaned up automatically.
      assert.equal(sat.hostedSessionCount, 0);
    } finally {
      bridgeClient.close();
      stateClient.close();
      await sat.drain({ graceMs: 500 });
      await adminConn.close();
      await conn.close();
    }
  });

  test('handoff baton creation and strictly once cross-machine resume', async () => {
    const mock1 = createMockBackendFactory();
    const mock2 = createMockBackendFactory();
    const conn1 = await connectAs('ws-ho-1', 'tok-bridge-a');
    const conn2 = await connectAs('ws-ho-2', 'tok-bridge-b');
    const sat1 = createBridgeSatellite({
      machineId: 'ws-ho-1',
      connector: conn1,
      backendFactories: { agent: mock1.factory },
      defaultBackend: 'agent',
    });
    const sat2 = createBridgeSatellite({
      machineId: 'ws-ho-2',
      connector: conn2,
      backendFactories: { agent: mock2.factory },
      defaultBackend: 'agent',
    });
    await sat1.start();
    await sat2.start();

    const aliceConn = await connectAs('desktop-ho-alice', 'tok-alice');
    const c1 = createBridgeClient({ connector: aliceConn, machineId: 'ws-ho-1' });
    const c2 = createBridgeClient({ connector: aliceConn, machineId: 'ws-ho-2' });

    try {
      await c1.createSession({
        sessionId: 'sess-src',
        title: 'Migrate Bridge satellite',
        worktreeAssetId: 'wt-bridge-01',
      });
      await c1.send('sess-src', 'Step 1 finished');

      const baton = await c1.createHandoff({
        sourceSessionId: 'sess-src',
        targetMachineId: 'ws-ho-2',
        summary: 'Completed step 1 cleanly',
        nextSteps: 'Run step 2 verification',
        closeSource: true,
      });
      assert.equal(baton.status, 'pending');
      assert.equal(baton.worktreeAssetId, 'wt-bridge-01');
      assert.equal(baton.payload.transcriptTail.length, 2);
      assert.equal(stateStore.getSession('sess-src').status, 'closed');

      const resumed = await c2.resumeHandoff(baton.handoffId, {
        sessionId: 'sess-dst',
        initialPrompt: 'Continue step 2',
      });
      assert.equal(resumed.handoff.status, 'consumed');
      assert.equal(resumed.session.sessionId, 'sess-dst');
      assert.equal(resumed.session.worktreeAssetId, 'wt-bridge-01');
      assert.equal(resumed.session.metadata.resumedFromHandoffId, baton.handoffId);
      assert.equal(resumed.initialTurn.output, 'echo(sess-dst): Continue step 2');

      const dstLog = await c2.read('sess-dst');
      assert.equal(dstLog.events[0].role, 'handoff');
      assert.equal(dstLog.events[0].handoffId, baton.handoffId);

      // Second resume attempt MUST be rejected (exactly-once baton consumption!).
      await assert.rejects(
        () => c2.resumeHandoff(baton.handoffId),
        err => err instanceof BridgeClientError && err.code === 'handoff-already-consumed',
      );
    } finally {
      c1.close();
      c2.close();
      await sat1.drain({ graceMs: 500 });
      await sat2.drain({ graceMs: 500 });
      await aliceConn.close();
      await conn1.close();
      await conn2.close();
    }
  });

  test('zero-downtime Gen N -> Gen N+1 drain and interrupted task lease release/reclaim', async () => {
    const slowMock = createMockBackendFactory({ delayMs: 80 });
    const fastMock = createMockBackendFactory({ delayMs: 0 });
    const connGen1 = await connectAs('ws-upgrade', 'tok-bridge-a');
    const connGen2 = await connectAs('ws-upgrade', 'tok-bridge-b');

    const sat1 = createBridgeSatellite({
      machineId: 'ws-upgrade',
      generation: 1,
      connector: connGen1,
      backendFactories: { worker: slowMock.factory },
      defaultBackend: 'worker',
      dispatch: { leaseTtlSec: 60 },
    });
    await sat1.start();

    const adminConn = await connectAs('ctrl-upgrade', 'tok-admin');
    const stateClient = createGatewayStateClient({ connector: adminConn });

    try {
      const task = await stateClient.createTask({
        title: 'Interrupted task during image upgrade',
        targetMachineId: 'ws-upgrade',
        payload: { prompt: 'finish after upgrade' },
      });

      // Start Gen 1 polling in background; wait briefly until task is claimed.
      const pollP = sat1.pollDispatchOnce();
      for (let i = 0; i < 40; i++) {
        const cur = stateStore.getTask(task.taskId);
        if (cur.status === 'claimed' || cur.status === 'running') break;
        await new Promise(r => setTimeout(r, 10));
      }
      assert.ok(['claimed', 'running'].includes(stateStore.getTask(task.taskId).status));

      // Bring up Gen 2 replacement container alongside Gen 1, then drain Gen 1 with short grace.
      const sat2 = createBridgeSatellite({
        machineId: 'ws-upgrade',
        generation: 2,
        connector: connGen2,
        backendFactories: { worker: fastMock.factory },
        defaultBackend: 'worker',
        dispatch: { leaseTtlSec: 60 },
      });
      await sat2.start();

      try {
        await sat1.drain({ graceMs: 10 });
        await pollP;

        // Interrupted task MUST be cleanly released back to queued so Gen 2 can claim it immediately!
        const afterDrain = stateStore.getTask(task.taskId);
        assert.equal(afterDrain.status, 'queued');
        assert.equal(afterDrain.claim, null);
        assert.equal(afterDrain.metadata.lastReleaseReason, 'satellite-drained');

        // New client streams automatically route to Gen 2!
        const c = createBridgeClient({ connector: adminConn, machineId: 'ws-upgrade' });
        try {
          const st = await c.status();
          assert.equal(st.generation, 2);
          const poll2 = await c.pollDispatch();
          assert.equal(poll2.claimed, 1);
          assert.equal(stateStore.getTask(task.taskId).status, 'completed');
        } finally {
          c.close();
        }
      } finally {
        await sat2.drain({ graceMs: 500 });
      }
    } finally {
      stateClient.close();
      await adminConn.close();
      await connGen1.close();
      await connGen2.close();
    }
  });

  test('thin Bridge CLI client works end-to-end over local Gateway connector pipe', async () => {
    const mock = createMockBackendFactory();
    const bridgeConn = await connectAs('ws-cli', 'tok-bridge-a');
    const sat = createBridgeSatellite({
      machineId: 'ws-cli',
      connector: bridgeConn,
      backendFactories: { echo: mock.factory },
      defaultBackend: 'echo',
    });
    await sat.start();

    const pipePath = defaultConnectorPipe(`bridge-cli-test-${Date.now()}`, workDir);
    const desktopConn = await connectAs('desktop-cli', 'tok-alice', pipePath);

    try {
      const statusOut = JSON.parse(await captureConsoleLog(() => bridgeCliMain(['status', '--pipe', pipePath, '--machine', 'ws-cli'])));
      assert.equal(statusOut.ok, true);
      assert.equal(statusOut.machineId, 'ws-cli');

      const created = JSON.parse(await captureConsoleLog(() => bridgeCliMain([
        'create', '--pipe', pipePath, '--machine', 'ws-cli', '--id', 'sess-cli-1', '--title', 'CLI session',
      ])));
      assert.equal(created.sessionId, 'sess-cli-1');

      const sent = JSON.parse(await captureConsoleLog(() => bridgeCliMain([
        'send', 'sess-cli-1', 'hello from cli', '--pipe', pipePath, '--machine', 'ws-cli',
      ])));
      assert.equal(sent.output, 'echo(sess-cli-1): hello from cli');

      const specOut = JSON.parse(await captureConsoleLog(() => bridgeCliMain([
        'container-spec', '--config', '/srv/bridge.json', '--workspace', '/srv/wt:/workspace/wt:ro',
      ])));
      assert.equal(specOut.readOnly, true);
      assert.equal(specOut.mounts[1].readOnly, true);

      await captureConsoleLog(() => bridgeCliMain(['stop', 'sess-cli-1', '--pipe', pipePath, '--machine', 'ws-cli']));
      assert.equal(stateStore.getSession('sess-cli-1').status, 'closed');
    } finally {
      await sat.drain({ graceMs: 500 });
      await desktopConn.close();
      await bridgeConn.close();
    }
  });
});

describe('bridge backends: real subprocess adapters & credential-free environment', () => {
  let workDir;
  let ndjsonWorkerPath;
  let cmdWorkerPath;

  before(() => {
    workDir = mkdtempSync(join(tmpdir(), 'aperture-bridge-backends-'));
    ndjsonWorkerPath = join(workDir, 'ndjson-worker.mjs');
    cmdWorkerPath = join(workDir, 'cmd-worker.mjs');

    writeFileSync(ndjsonWorkerPath, [
      "import { createInterface } from 'node:readline';",
      'const rl = createInterface({ input: process.stdin });',
      'rl.on("line", line => {',
      '  if (!line.trim()) return;',
      '  const msg = JSON.parse(line);',
      '  if (msg.op === "prompt") {',
      '    const leaked = Boolean(process.env.APERTURE_TEST_SECRET_TOKEN);',
      '    const allowed = process.env.APERTURE_TEST_ALLOWED || "";',
      '    process.stdout.write(JSON.stringify({ id: msg.id, ok: true, output: `worker:${msg.prompt}`, metadata: { leaked, allowed, sid: process.env.APERTURE_BRIDGE_SESSION_ID } }) + "\\n");',
      '  } else if (msg.op === "close") {',
      '    process.exit(0);',
      '  }',
      '});',
    ].join('\n'));

    writeFileSync(cmdWorkerPath, [
      'const chunks = [];',
      'process.stdin.on("data", c => chunks.push(c));',
      'process.stdin.on("end", () => {',
      '  const leaked = Boolean(process.env.APERTURE_TEST_SECRET_TOKEN);',
      '  const text = Buffer.concat(chunks).toString("utf8");',
      '  process.stdout.write(`cmd[${leaked ? "LEAK" : "CLEAN"}]:${text}`);',
      '});',
    ].join('\n'));
  });

  after(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  test('[os-boundary] stdio-ndjson backend exchanges turns over stdio with sanitized env', async () => {
    const prevSecret = process.env.APERTURE_TEST_SECRET_TOKEN;
    const prevAllowed = process.env.APERTURE_TEST_ALLOWED;
    process.env.APERTURE_TEST_SECRET_TOKEN = 'must-not-leak';
    process.env.APERTURE_TEST_ALLOWED = 'ok-val';
    try {
      const backend = createStdioNdjsonBackend({
        kind: 'stdio-ndjson',
        command: process.execPath,
        args: [ndjsonWorkerPath],
        envAllowlist: ['APERTURE_TEST_ALLOWED'],
      }, { sessionId: 'sess-ndjson-1' });
      try {
        const r1 = await backend.send({ prompt: 'ping-1', timeoutMs: 4000 });
        assert.equal(r1.output, 'worker:ping-1');
        assert.equal(r1.metadata.leaked, false, 'Ambient secret env must never leak to Bridge worker');
        assert.equal(r1.metadata.allowed, 'ok-val');
        assert.equal(r1.metadata.sid, 'sess-ndjson-1');
      } finally {
        await backend.close();
      }
    } finally {
      if (prevSecret === undefined) delete process.env.APERTURE_TEST_SECRET_TOKEN; else process.env.APERTURE_TEST_SECRET_TOKEN = prevSecret;
      if (prevAllowed === undefined) delete process.env.APERTURE_TEST_ALLOWED; else process.env.APERTURE_TEST_ALLOWED = prevAllowed;
    }
  });

  test('[os-boundary] command backend pipes prompt over stdin with sanitized env and bounded output', async () => {
    const prevSecret = process.env.APERTURE_TEST_SECRET_TOKEN;
    process.env.APERTURE_TEST_SECRET_TOKEN = 'must-not-leak';
    try {
      const backend = createCommandBackend({
        kind: 'command',
        command: process.execPath,
        args: [cmdWorkerPath],
      }, { sessionId: 'sess-cmd-1', maxOutputChars: 24 });
      try {
        const res = await backend.send({ prompt: 'hello-world-long-prompt-text', timeoutMs: 4000 });
        assert.equal(res.output, 'cmd[CLEAN]:hello-world-l');
        assert.equal(res.truncated, true);
      } finally {
        await backend.close();
      }
    } finally {
      if (prevSecret === undefined) delete process.env.APERTURE_TEST_SECRET_TOKEN; else process.env.APERTURE_TEST_SECRET_TOKEN = prevSecret;
    }
  });
});
