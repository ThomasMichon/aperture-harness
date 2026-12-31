import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createCommandBackend, createStdioNdjsonBackend } from '../modules/bridge/backends.mjs';
import { finishBridgeDrain, main as bridgeCliMain, resolveBridgeGatewayAuth } from '../modules/bridge/cli.mjs';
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

function verifiedBackend(factory) {
  return Object.assign(async options => Object.assign(await factory(options), { verifiableStopBoundary: true }),
    { verifiableStopBoundary: true });
}

function statusFixture(t, close, beforeReport = () => {}, onDeregister = () => {}, worker = {}) {
  const state = createGatewayStateStore({ nowMs: () => 1_800_000_000_000 });
  t.after(() => state.close());
  const actor = { principal: 'operator@example.org', machineId: 'node-a' };
  const stateClient = {
    ...state,
    claimTask(id, params) {
      worker.onClaim?.(id);
      return state.claimTask(id, params);
    },
    async upsertSession(params) {
      if (worker.beforeUpsert) await worker.beforeUpsert(params);
      const record = state.upsertSession(params, { bridgePrincipal: actor.principal,
        bridgeQueueStopVerifiable: params.metadata?.bridgeQueueStopVerifiable });
      worker.onUpsert?.(record);
      return record;
    },
    getSession(id, options) { return worker.isMissing?.(id, options) ? null : state.getSession(id); },
    renewTaskLease(id, params) {
      worker.onRenew?.(id);
      return state.renewTaskLease(id, params);
    },
    async updateSessionStatus(id, params) {
      await beforeReport(params, id, state);
      const patch = ['failed', 'error'].includes(params.status)
        ? { ...params, status: 'closed', metadata: { ...params.metadata, terminalStatus: params.status } } : params;
      return state.updateSessionStatus(id, patch, {
        bridgeExecutionEndConfirmed: params.bridgeExecutionEnded === true,
        executionEndConfirmed: params.bridgeExecutionEnded === true || undefined,
        bridgeSuspensionConfirmed: params.bridgeExecutionSuspended === true,
      });
    },
  };
  const verifiableStopBoundary = worker.verifiableStopBoundary !== false;
  const backendFactory = Object.assign(({ sessionId, onUnexpectedExit, onExit }) => {
    worker.onCreate?.(sessionId, onUnexpectedExit, onExit);
    return {
      verifiableStopBoundary,
      async send() { return worker.send?.(sessionId) ?? { output: 'finished' }; },
      async cancel() { worker.cancel?.(sessionId); },
      close: () => close(sessionId),
    };
  }, { verifiableStopBoundary });
  const satellite = createBridgeSatellite({
    machineId: actor.machineId, connector: {
      principal: actor.principal,
      supportsCapability: worker.supportsCapability,
      get connected() { return worker.isConnected?.() ?? true; },
      async registerProvider({ onRegistered }) {
        worker.onRegistration?.(onRegistered);
        return { registrationId: 'bridge-provider', deregister: onDeregister };
      },
    }, stateClient,
    terminalReportRetryMs: worker.terminalReportRetryMs,
    onError: worker.onError,
    backends: worker.backends,
    backendFactories: { test: backendFactory },
    defaultBackend: 'test',
  });
  const call = (op, sessionId, extra) => satellite.dispatchRpc({ op, params: { sessionId, ...extra } }, actor);
  return { state, actor, satellite, call };
}

test('Bridge refreshes a status conflict after Task admission, but never adopts a replacement', async t => {
  const revisions = [];
  const { state, actor, satellite, call } = statusFixture(t, async () => {}, patch => revisions.push(patch.expectedRevision));
  const first = await call('sessions.create', 'first-worker');
  assert.equal(first.ok, true, first.message);
  state.upsertThread({ threadId: 'first-task', activeSessionId: 'first-worker' });
  const currentRevision = state.getSession('first-worker').revision;
  assert.equal((await call('sessions.stop', 'first-worker')).ok, true);
  assert.deepEqual(revisions, [first.result.revision, currentRevision]);
  assert.equal(satellite.hostedSessionCount, 0);

  const other = await call('sessions.create', 'replacement');
  assert.equal(other.ok, true, other.message);
  state.updateSessionStatus('replacement', { status: 'closed' });
  const createReplacement = () => state.upsertSession({ sessionId: 'replacement', machineId: actor.machineId, owner: actor.principal,
    status: 'idle', metadata: { bridgeInstanceId: other.result.metadata.bridgeInstanceId } });
  createReplacement();
  const replacement = createReplacement();
  assert.notEqual(replacement.createdAt, other.result.createdAt);
  const stale = await call('sessions.stop', 'replacement');
  assert.equal(stale.code, 'conflict');
  assert.deepEqual(state.getSession('replacement'), replacement);
  assert.equal(satellite.hostedSessionCount, 0);
  assert.equal(revisions.length, 3);
});

test('Bridge retains a failed stop and reports closed only after the backend confirms exit', async t => {
  const exit = Promise.withResolvers();
  const started = Promise.withResolvers();
  let closeAttempts = 0;
  let reportAttempts = 0;
  const { state, satellite, call } = statusFixture(t, async () => {
    if (++closeAttempts === 1) throw new Error('Backend close failed');
    started.resolve();
    await exit.promise;
  }, () => {
    if (++reportAttempts === 1) throw new BridgeError('unreachable', 'Status report failed');
  });
  const sessionId = 'retry-worker';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  assert.equal((await call('sessions.stop', sessionId)).code, 'backend-stop-unconfirmed');
  assert.equal(satellite.hostedSessionCount, 1);
  assert.equal(state.getSession(sessionId).status, 'idle');
  assert.equal(reportAttempts, 0);
  const stopping = call('sessions.stop', sessionId);
  await started.promise;
  assert.equal(reportAttempts, 0);
  exit.resolve();
  assert.equal((await stopping).code, 'unreachable');
  assert.equal(satellite.hostedSessionCount, 1);
  assert.equal(state.getSession(sessionId).status, 'idle');
  assert.equal((await call('sessions.stop', sessionId)).ok, true);
  assert.equal(closeAttempts, 2);
  assert.equal(satellite.hostedSessionCount, 0);
  assert.equal(state.getSession(sessionId).bridgeExecutionEndConfirmed, true);
});

test('a stopped child without boundary proof does not authorize a terminal report', async t => {
  const { state, satellite, call } = statusFixture(t, () => ({ boundaryConfirmed: false }),
    () => assert.fail('Only a confirmed boundary can send a stop report'));
  const sessionId = 'unconfirmed-boundary';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  assert.equal((await call('sessions.stop', sessionId)).code, 'backend-stop-unconfirmed');
  assert.equal(satellite.hostedSessionCount, 1);
  assert.equal(state.getSession(sessionId).status, 'idle');
});

test('ordinary Bridge drain finishes after an unverifiable backend reports root exit without claiming proof', async t => {
  const reports = [];
  const { state, satellite, call } = statusFixture(t, () => ({ boundaryConfirmed: false, rootExited: true }),
    patch => reports.push(patch), undefined, { verifiableStopBoundary: false });
  assert.equal((await call('sessions.create', 'ordinary-worker')).ok, true);
  const result = await finishBridgeDrain(satellite, {
    graceMs: 0, waitForRetry: () => assert.fail('A root-exited ordinary session must not block drain'),
  });
  assert.equal(result.drained, true);
  assert.equal(reports[0].bridgeWorkerExited, true);
  assert.equal(reports[0].bridgeExecutionEnded, undefined);
  assert.equal(state.getSession('ordinary-worker').status, 'closed');
  assert.notEqual(state.getSession('ordinary-worker').bridgeExecutionEndConfirmed, true);
});

test('both worker kinds start group cleanup on root exit before output closes', async () => {
  for (const create of [createStdioNdjsonBackend, createCommandBackend]) {
    let child;
    let stops = 0;
    const exited = Promise.withResolvers();
    const backend = create({ command: 'fixture' }, {
      sessionId: 'boundary-fixture', platform: 'linux', onExit: exited.resolve,
      createBoundary: () => ({ registerPid() {}, terminateAll() { stops++; } }),
      spawnFn() {
        child = Object.assign(new EventEmitter(), {
          pid: 42, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
        });
        return child;
      },
    });
    const turn = create === createCommandBackend ? backend.send({ prompt: 'Review' }) : null;
    child.emit('exit', 0, null);
    const stopsBeforeClose = stops;
    if (turn) child.stdout.write('tail');
    child.emit('close', 0, null);
    if (turn) assert.equal((await turn).output, 'tail');
    else assert.equal((await exited.promise).cleanupPending, false);
    assert.equal(backend.verifiableStopBoundary, false);
    assert.equal((await backend.close()).boundaryConfirmed, false);
    assert.equal(stopsBeforeClose, 1);
  }
});

test('an empty POSIX process group does not make an uncontained backend queue-capable', async () => {
  let child;
  const exits = Promise.withResolvers();
  const backend = createStdioNdjsonBackend({ command: 'fixture' }, {
    sessionId: 'uncontained-worker', platform: 'linux', onExit: exits.resolve,
    createBoundary: () => ({ registerPid() {}, terminateAll() {} }),
    spawnFn() {
      child = Object.assign(new EventEmitter(), { pid: 42, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
      return child;
    },
  });
  child.emit('exit', 0);
  child.emit('close', 0, null);
  assert.equal(backend.verifiableStopBoundary, false);
  assert.equal((await exits.promise).boundaryConfirmed, false);
  assert.deepEqual(await backend.close(), { boundaryConfirmed: false, rootExited: true, cleanupPending: false });
});

test('Windows backends drain buffered output then disconnect pipes that outlive the root', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const create of [createCommandBackend, createStdioNdjsonBackend]) {
    let child;
    const exited = Promise.withResolvers();
    const backend = create({ command: 'fixture' }, {
      sessionId: 'windows-pipe-drain', platform: 'win32', onExit: exited.resolve,
      createBoundary: () => ({ registerPid() {} }),
      spawnFn() {
        child = Object.assign(new EventEmitter(), {
          pid: 42, exitCode: 0, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
        });
        child.stdout.once('close', () => child.emit('close', 0, null));
        return child;
      },
    });
    const command = create === createCommandBackend;
    const turn = backend.send({ turnId: 'tail-turn', prompt: 'Review' });
    child.emit('exit', 0, null);
    t.mock.timers.tick(49);
    assert.equal(child.stdout.destroyed, false);
    child.stdout.write(command ? 'tail' : '{"id":"tail-turn","ok":true,"output":"tail"}\n');
    t.mock.timers.tick(1);
    assert.equal(child.stderr.destroyed, true);
    assert.equal((await turn).output, 'tail');
    assert.equal((await (command ? backend.close() : exited.promise)).boundaryConfirmed, false);
  }
});

test('stdio failures stop new turns and wait for root exit and required cleanup', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const [trigger, code] of [
    ['exit', 'backend-cleanup-unconfirmed'],
    ['stdin', 'backend-write-error'],
    ['oversized', 'backend-cleanup-unconfirmed'],
  ]) {
    let child;
    let settled = false;
    const cleanup = Promise.withResolvers();
    const backend = createStdioNdjsonBackend({ command: 'fixture' }, {
      sessionId: 'stdio-shutdown', platform: 'linux',
      createBoundary: () => ({ registerPid() {}, terminateAll: () => cleanup.promise }),
      spawnFn() {
        child = Object.assign(new EventEmitter(), { pid: 42, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
        return child;
      },
    });
    const result = backend.send({ turnId: 'pending', prompt: 'Review', timeoutMs: 1 })
      .then(() => assert.fail('Unexpected stdio turn success'), err => { settled = true; return err.code; });
    const exit = () => { child.emit('exit', 1, null); child.emit('close', 1, null); };
    if (trigger === 'exit') child.emit('exit', 1, null);
    if (trigger === 'stdin') child.stdin.emit('error', new Error('Prompt pipe closed'));
    if (trigger === 'oversized') child.stdout.write(Buffer.alloc(4 * 1024 * 1024 + 1));
    await assert.rejects(backend.send({ prompt: 'Next task' }), { code: 'backend-closed' });
    await backend.cancel('pending');
    t.mock.timers.tick(1);
    await Promise.resolve();
    assert.equal(settled, false);
    if (trigger === 'stdin') {
      cleanup.resolve();
      await Promise.resolve();
      assert.equal(settled, false);
      exit();
    } else {
      cleanup.reject(new Error('Process group is still populated'));
    }
    assert.equal(await result, code);
  }
});

test('zero-exit command cleanup failure is reported and an affected task lease is retained', async t => {
  let child;
  let canStop = false;
  const backend = createCommandBackend({ command: 'fixture' }, {
    sessionId: 'cleanup-worker', platform: 'linux',
    createBoundary: () => ({ registerPid() {}, terminateAll() { if (!canStop) throw new Error('Group is populated'); } }),
    spawnFn() {
      child = Object.assign(new EventEmitter(), { pid: 42, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
      return child;
    },
  });
  const { state, actor, satellite, call } = statusFixture(t, async () => {
    const result = await backend.close();
    return { ...result, boundaryConfirmed: !result.cleanupPending };
  }, undefined, undefined, {
    send() {
      const turn = backend.send({ prompt: 'Review' });
      child.emit('exit', 0);
      child.emit('close', 0, null);
      return turn;
    },
  });
  assert.equal((await call('sessions.create', 'cleanup-worker')).ok, true);
  const { taskId } = state.createTask({ title: 'Run the command', targetMachineId: actor.machineId,
    createdBy: actor.principal, payload: { sessionId: 'cleanup-worker' } });
  const poll = await satellite.pollDispatchOnce({ actor });
  assert.equal(poll.results[0].status, 'draining');
  assert.ok(state.getTask(taskId).claim);
  canStop = true;
  assert.equal((await call('sessions.stop', 'cleanup-worker')).ok, true);
  assert.equal(state.getTask(taskId).claim, null);
});

test('dispatch cleanup retries with backoff and renews the lease until shutdown', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
  const failedStop = Promise.withResolvers();
  const stopFailureRecorded = Promise.withResolvers();
  const reported = Promise.withResolvers();
  let renewals = 0;
  let stops = 0;
  let onRegistered;
  const { state, actor, satellite, call } = statusFixture(t, () => {
    if (++stops === 1) return failedStop.promise;
  }, patch => {
    if (patch.status === 'closed') reported.resolve();
  }, undefined, {
    terminalReportRetryMs: 1,
    onError(error) { stopFailureRecorded.resolve(error.code); },
    onRegistration(callback) { onRegistered = callback; },
    onRenew() { renewals++; },
    send() { throw new BridgeError('backend-cleanup-unconfirmed', 'Worker cleanup pending'); },
  });
  await satellite.start();
  const sessionId = 'dispatch-cleanup';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  const { taskId } = state.createTask({ title: 'Run in existing session', createdBy: actor.principal,
    targetMachineId: actor.machineId, payload: { sessionId } });
  assert.equal((await satellite.pollDispatchOnce({ actor })).results[0]?.status, 'draining');
  assert.equal(stops, 0);
  t.mock.timers.tick(40_000);
  assert.equal(stops, 1);
  assert.equal(renewals, 2);
  assert.ok(state.getTask(taskId).claim);
  failedStop.reject(new Error('Worker is still running'));
  assert.equal(await stopFailureRecorded.promise, 'backend-stop-unconfirmed');
  await onRegistered();
  t.mock.timers.tick(1);
  assert.equal(stops, 1);
  assert.ok(state.getTask(taskId).claim);
  t.mock.timers.tick(1);
  assert.equal(stops, 2);
  await reported.promise;
  assert.equal(state.getTask(taskId).claim, null);
});

test('terminal drain supersedes an in-flight suspension and waits for the terminal acknowledgement', async t => {
  const suspended = Promise.withResolvers();
  const finishSuspension = Promise.withResolvers();
  const terminal = Promise.withResolvers();
  const finishTerminal = Promise.withResolvers();
  let backendCloses = 0;
  const { state, satellite, call } = statusFixture(t, () => { backendCloses++; }, async patch => {
    if (patch.status === 'suspended') { suspended.resolve(); await finishSuspension.promise; }
    if (patch.status === 'closed') { terminal.resolve(); await finishTerminal.promise; }
  });
  const sessionId = 'superseded-suspend';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  const stopping = call('sessions.stop', sessionId, { suspend: true });
  await suspended.promise;
  const draining = satellite.drain({ graceMs: 0 });
  finishSuspension.resolve();
  await terminal.promise;
  assert.equal(satellite.hostedSessionCount, 1);
  assert.equal(state.getSession(sessionId).status, 'suspended');
  finishTerminal.resolve();
  assert.equal((await draining).drained, true);
  assert.equal((await stopping).result?.status, 'closed');
  assert.equal(backendCloses, 1);
});

test('dispatch leaves incompatible backends and session targets queued before claiming', async t => {
  const { state, actor, satellite } = statusFixture(t, () => {});
  const makeTask = payload => state.createTask({ title: 'Run the task', targetMachineId: actor.machineId, createdBy: actor.principal, payload });
  const unsupported = makeTask({ backend: 'not-installed' });
  const remoteTarget = makeTask({ sessionId: 'not-hosted-here' });
  const compatible = makeTask({ backend: 'test' });
  const poll = await satellite.pollDispatchOnce({ actor, limit: 1 });
  assert.equal(poll.claimed, 1);
  assert.equal(state.getTask(compatible.taskId).status, 'completed');
  for (const task of [unsupported, remoteTarget]) {
    assert.equal(state.getTask(task.taskId).status, 'queued');
    assert.equal(state.getTask(task.taskId).claim, null);
  }
});

test('dispatch leaves built-in work queued when the Gateway lacks Bridge stop reporting', async t => {
  const claims = [];
  const { state, actor, satellite } = statusFixture(t, () => {}, undefined, undefined, {
    backends: { command: { kind: 'command', command: 'fixture' } },
    supportsCapability: name => name !== 'bridge-boundary-v1',
    onClaim: id => claims.push(id),
  });
  const task = backend => state.createTask({ title: 'Run the task', targetMachineId: actor.machineId,
    createdBy: actor.principal, payload: { backend } });
  const builtIn = task('command');
  const custom = task('test');
  assert.equal((await satellite.pollDispatchOnce({ actor })).claimed, 1);
  assert.deepEqual(claims, [custom.taskId]);
  assert.equal(state.getTask(builtIn.taskId).status, 'queued');
  assert.equal(state.getTask(custom.taskId).status, 'completed');
});

test('ordinary dispatch accepts both new and existing sessions without verified containment', async t => {
  const { state, actor, satellite, call } = statusFixture(t, () => ({ rootExited: true }),
    undefined, undefined, { verifiableStopBoundary: false });
  assert.equal((await call('sessions.create', 'ordinary-dispatch')).ok, true);
  const tasks = [{ backend: 'test' }, { sessionId: 'ordinary-dispatch' }].map(payload =>
    state.createTask({ title: 'Run the task', targetMachineId: actor.machineId, createdBy: actor.principal, payload }));
  const { claimed, results } = await satellite.pollDispatchOnce({ actor });
  assert.equal(claimed, 2);
  assert.deepEqual(tasks.map(task => state.getTask(task.taskId).status), ['completed', 'completed']);
  assert.equal(state.getSession(results[0].result.sessionId).bridgeExecutionEndConfirmed, undefined);
  assert.equal((await satellite.drain({ graceMs: 0 })).drained, true);
});

test('root-only Bridge stop requires explicit boolean exit confirmation', async t => {
  let proof;
  const reports = [];
  const { state, satellite, call } = statusFixture(t, () => proof,
    patch => reports.push(patch), undefined, { verifiableStopBoundary: false });
  const id = 'root-only-stop';
  assert.equal((await call('sessions.create', id)).ok, true);
  assert.equal((await call('sessions.stop', id)).code, 'backend-stop-unconfirmed');
  proof = { rootExited: 'yes' };
  assert.equal((await call('sessions.stop', id)).code, 'backend-stop-unconfirmed');
  assert.equal(satellite.hostedSessionCount, 1);
  assert.equal(state.getSession(id).status, 'idle');
  assert.deepEqual(reports, []);
  proof = { rootExited: true };
  assert.equal((await call('sessions.stop', id)).ok, true);
  assert.equal(reports[0].bridgeWorkerExited, true);
  assert.equal(satellite.hostedSessionCount, 0);
});

test('dispatch preserves completed results while a worker stop report awaits retry', async t => {
  let onRegistered;
  let lostTaskId;
  let dropped = false;
  const { state, actor, satellite } = statusFixture(t, () => {}, patch => {
    if (patch.status === 'closed' && patch.activity === `task-finished:${lostTaskId}` && !dropped) {
      dropped = true;
      throw new BridgeError('stream-closed', 'Gateway stop reply lost');
    }
  }, undefined, { onRegistration(callback) { onRegistered = callback; } });
  await satellite.start();
  const ids = ['First task', 'Second task'].map(title =>
    state.createTask({ title, targetMachineId: actor.machineId, createdBy: actor.principal }).taskId);
  [lostTaskId] = ids;
  const poll = await satellite.pollDispatchOnce({ actor });
  assert.equal(poll.claimed, 2);
  assert.deepEqual(new Map(poll.results.map(({ taskId, status }) => [taskId, status])),
    new Map(ids.map(id => [id, 'completed'])));
  assert.equal(satellite.hostedSessionCount, 1);
  await onRegistered();
  assert.equal(satellite.hostedSessionCount, 0);
});

test('command cancellation does not admit a different turn before the first child exits', async () => {
  const children = [];
  const backend = createCommandBackend({ command: 'fixture' }, {
    sessionId: 'serial-worker',
    spawnFn() {
      const child = Object.assign(new EventEmitter(), {
        stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
        kill() {}, exitCode: null, signalCode: null,
      });
      children.push(child);
      return child;
    },
  });
  const cancelled = assert.rejects(backend.send({ turnId: 'first', prompt: 'Review' }), { code: 'turn-cancelled' });
  const stopping = backend.cancel('first');
  await assert.rejects(backend.send({ turnId: 'second', prompt: 'Continue' }), { code: 'turn-in-progress' });
  children[0].emit('close', null, 'SIGTERM');
  await stopping;
  await cancelled;
  assert.equal((await backend.close()).boundaryConfirmed, true);
  assert.equal(children.length, 1);
});

test('interrupted commands settle only after root exit and required process-group cleanup', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const [trigger, code] of [
    ['timeout', 'backend-cleanup-unconfirmed'],
    ['stdin', 'backend-write-error'],
    ['cancel', 'turn-cancelled'],
  ]) {
    const cleanup = Promise.withResolvers();
    let child;
    let finished = false;
    const backend = createCommandBackend({ command: 'fixture' }, {
      sessionId: 'interrupt-worker', platform: 'linux',
      createBoundary: () => ({ registerPid() {}, terminateAll: () => cleanup.promise }),
      spawnFn() {
        child = Object.assign(new EventEmitter(), { pid: 42, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
        return child;
      },
    });
    const result = backend.send({ turnId: 'interrupted', prompt: 'Review', timeoutMs: 1 })
      .then(() => assert.fail('Unexpected command success'), err => { finished = true; return err.code; });
    let cancelled;
    if (trigger === 'timeout') t.mock.timers.tick(1);
    if (trigger === 'stdin') child.stdin.emit('error', new Error('Prompt pipe closed'));
    if (trigger === 'cancel') cancelled = backend.cancel('interrupted');
    if (trigger === 'stdin') cleanup.resolve();
    await assert.rejects(backend.send({ prompt: 'Next task' }), { code: 'turn-in-progress' });
    assert.equal(finished, false);
    child.emit('exit', 0, null);
    child.emit('close', 0, null);
    if (trigger !== 'stdin') {
      await assert.rejects(backend.send({ prompt: 'Next task' }), { code: 'turn-in-progress' });
      assert.equal(finished, false);
      if (trigger === 'timeout') cleanup.reject(new Error('Process group is still populated'));
      else cleanup.resolve();
    }
    assert.equal(await result, code);
    if (cancelled) await cancelled;
  }
});

test('Bridge reconciles a committed creation after the upsert and first stop replies are lost', async t => {
  let registered;
  let created;
  let closeCount = 0;
  let reportCount = 0;
  const { state, satellite, call } = statusFixture(t, () => { closeCount++; }, patch => {
    assert.equal(patch.bridgeCreateId, created.metadata.bridgeCreateId);
    if (++reportCount === 1) throw new BridgeError('stream-closed', 'Stop reply lost');
  }, undefined, {
    onRegistration(onRegistered) { registered = onRegistered; },
    onUpsert(record) { created = record; throw new BridgeError('stream-closed', 'Create reply lost'); },
  });
  await satellite.start();
  assert.equal((await call('sessions.create', 'uncertain-worker')).code, 'stream-closed');
  assert.equal(state.getSession('uncertain-worker').status, 'idle');
  assert.equal(closeCount, 1);
  await registered();
  assert.equal(state.getSession('uncertain-worker').bridgeExecutionEndConfirmed, true);
  assert.equal(closeCount, 1);
  assert.equal(reportCount, 2);
});

test('drain attempts pre-registration stop and keeps a failed stop for retry', async t => {
  const registering = Promise.withResolvers();
  const register = Promise.withResolvers();
  const closing = Promise.withResolvers();
  let canStop = false;
  let closeCount = 0;
  const { state, satellite, call } = statusFixture(t, () => {
    closeCount++;
    closing.resolve();
    if (!canStop) throw new Error('Backend is still running');
  }, undefined, undefined, {
    beforeUpsert() { registering.resolve(); return register.promise; },
  });
  const creating = call('sessions.create', 'pending-worker');
  await registering.promise;
  const draining = satellite.drain({ graceMs: 0 });
  await closing.promise;
  assert.equal(state.getSession('pending-worker'), null);
  register.resolve();
  assert.equal((await creating).code, 'backend-stop-unconfirmed');
  assert.equal((await draining).remainingSessions, 1);
  canStop = true;
  assert.equal((await satellite.drain({ graceMs: 0 })).drained, true);
  assert.equal(state.getSession('pending-worker').status, 'closed');
  assert.ok(closeCount >= 2);
});

test('Gateway proof of a replacement prevents Bridge from sending the prompt', async t => {
  let sends = 0;
  const { state, actor, call } = statusFixture(t, () => {}, undefined, undefined, {
    send() { sends++; },
  });
  const sessionId = 'reused-slot';
  const current = (await call('sessions.create', sessionId)).result;
  state.updateSessionStatus(sessionId, { status: 'closed' });
  const replacement = state.upsertSession({ sessionId, machineId: actor.machineId, owner: actor.principal, status: 'idle',
    metadata: { bridgeInstanceId: current.metadata.bridgeInstanceId, bridgeCreateId: 'replacement-attempt' } });
  assert.equal((await call('sessions.send', sessionId, { prompt: 'Do not send', wait: true })).code, 'bridge-session-mismatch');
  assert.equal(sends, 0);
  assert.deepEqual(state.getSession(sessionId), replacement);
});

test('a late exit confirms the requested terminal status after a stop timeout', async t => {
  let notifyExit;
  let closes = 0;
  const { state, satellite, call } = statusFixture(t, () => {
    closes++;
    throw new BridgeError('backend-stop-unconfirmed', 'Close timed out');
  }, undefined, undefined, {
    onCreate(_id, _unexpected, onExit) { notifyExit = onExit; },
  });
  const sessionId = 'late-exit-worker';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  assert.equal((await call('sessions.stop', sessionId, { reason: 'Finish the session' })).code, 'backend-stop-unconfirmed');
  assert.equal(state.getSession(sessionId).status, 'idle');
  await notifyExit({ unexpected: false, boundaryConfirmed: true });
  assert.equal(state.getSession(sessionId).status, 'closed');
  assert.equal(state.getSession(sessionId).activity, 'Finish the session');
  assert.equal(state.getSession(sessionId).bridgeExecutionEndConfirmed, true);
  assert.equal(closes, 1);
  assert.equal(satellite.hostedSessionCount, 0);
});

test('Bridge retries idle and terminal reports after a lost reply advances the cached status', async t => {
  const { state, call } = statusFixture(t, async () => {}, (patch, id, store) => {
    if (patch.status === 'active') {
      store.updateSessionStatus(id, patch);
      throw new BridgeError('unreachable', 'Gateway applied the active report but the reply was lost');
    }
  });
  const sessionId = 'retry-worker';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  assert.equal((await call('sessions.send', sessionId, { prompt: 'Review the task', wait: true })).ok, true);
  assert.equal(state.getSession(sessionId).status, 'idle');
  state.updateSessionStatus(sessionId, { status: 'active' });
  const stopped = await call('sessions.stop', sessionId);
  assert.equal(stopped.ok, true, stopped.message);
  assert.equal(state.getSession(sessionId).status, 'closed');
});

test('permanent Bridge drain reports a terminal stop before deregistering', async t => {
  const calls = [];
  const { state, satellite, call } = statusFixture(t, async () => { calls.push('exited'); },
    patch => calls.push(patch.bridgeExecutionEnded ? patch.status : 'unconfirmed'), () => calls.push('deregister'));
  await satellite.start();
  assert.equal((await call('sessions.create', 'drain-worker')).ok, true);
  assert.equal((await satellite.drain({ graceMs: 0 })).drained, true);
  assert.deepEqual(calls, ['exited', 'closed', 'deregister']);
  assert.equal(state.getSession('drain-worker').bridgeExecutionEndConfirmed, true);
});

test('unexpected backend exit records verified failure instead of reporting idle', async t => {
  const prompt = Promise.withResolvers();
  const sent = Promise.withResolvers();
  const reports = [];
  let notifyExit;
  const { state, satellite, call } = statusFixture(t, () => assert.fail('The backend already exited'), patch => reports.push(patch),
    undefined, {
      onCreate(_id, onUnexpectedExit) { notifyExit = onUnexpectedExit; },
      send() { sent.resolve(); return prompt.promise; },
    });
  const sessionId = 'crashed-worker';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  const sending = call('sessions.send', sessionId, { prompt: 'Review the task', wait: true });
  await sent.promise;
  const reported = notifyExit({ code: 1, signal: null });
  prompt.reject(new BridgeError('backend-exited', 'Worker exited'));
  assert.equal((await sending).code, 'backend-exited');
  await reported;
  assert.deepEqual(reports.map(patch => patch.status), ['active', 'failed']);
  assert.equal(state.getSession(sessionId).metadata.terminalStatus, 'failed');
  assert.equal(state.getSession(sessionId).bridgeExecutionEndConfirmed, true);
  assert.equal(satellite.hostedSessionCount, 0);
});

test('a confirmed unexpected exit retries on provider reconnect and backoff without closing again', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let connected = true;
  let notifyExit;
  let providerRegistered;
  let reports = 0;
  let closes = 0;
  const accepted = Promise.withResolvers();
  const { state, satellite, call } = statusFixture(t, () => { closes++; }, patch => {
    assert.equal(patch.bridgeExecutionEnded, true);
    reports++;
    if (reports <= 2) throw new BridgeError('stream-closed', 'Gateway did not accept the report');
    accepted.resolve();
  }, undefined, {
    onCreate(_id, onUnexpectedExit) { notifyExit = onUnexpectedExit; },
    onRegistration(onRegistered) { providerRegistered = onRegistered; },
    isConnected: () => connected,
    terminalReportRetryMs: 1,
  });
  await satellite.start();
  const sessionId = 'retry-exit-report';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  connected = false;
  await notifyExit({ code: 1, signal: null });
  assert.equal(satellite.hostedSessionCount, 1);
  assert.equal(state.getSession(sessionId).status, 'idle');
  t.mock.timers.tick(1);
  assert.equal(reports, 1);

  connected = true;
  await providerRegistered();
  assert.equal(reports, 2);
  t.mock.timers.tick(1);
  assert.equal(reports, 2);
  t.mock.timers.tick(1);
  await accepted.promise;
  await providerRegistered();
  t.mock.timers.tick(30_000);
  assert.equal(reports, 3);
  assert.equal(closes, 0);
  assert.equal(state.getSession(sessionId).bridgeExecutionEndConfirmed, true);
  assert.equal(satellite.hostedSessionCount, 0);
});

test('explicit Bridge stop retries a terminal report and suspension reports quiescence rather than termination', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let providerRegistered;
  const closes = [];
  let reports = 0;
  const accepted = Promise.withResolvers();
  const { state, satellite, call } = statusFixture(t, id => { closes.push(id); }, patch => {
    if (patch.status === 'suspended') {
      assert.equal(patch.bridgeExecutionSuspended, true);
      assert.equal(patch.bridgeExecutionEnded, undefined);
      return;
    }
    if (++reports < 3) throw new BridgeError('stream-closed', 'Gateway did not accept the report');
    accepted.resolve();
  }, undefined, {
    onRegistration(onRegistered) { providerRegistered = onRegistered; },
    terminalReportRetryMs: 1,
  });
  await satellite.start();
  assert.equal((await call('sessions.create', 'suspend-worker')).ok, true);
  assert.equal((await call('sessions.stop', 'suspend-worker', { suspend: true })).ok, true);
  assert.equal(state.getSession('suspend-worker').bridgeSuspensionConfirmed, true);
  assert.notEqual(state.getSession('suspend-worker').bridgeExecutionEndConfirmed, true);

  assert.equal((await call('sessions.create', 'stop-worker')).ok, true);
  assert.equal((await call('sessions.stop', 'stop-worker')).code, 'stream-closed');
  assert.equal(satellite.hostedSessionCount, 1);
  await providerRegistered();
  assert.equal(reports, 2);
  t.mock.timers.tick(2);
  await accepted.promise;
  await providerRegistered();
  assert.equal(satellite.hostedSessionCount, 0);
  assert.deepEqual(closes, ['suspend-worker', 'stop-worker']);
  assert.equal(state.getSession('stop-worker').bridgeExecutionEndConfirmed, true);
});

test('failed suspension reports retry on reconnect and backoff without closing the backend again', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let onRegistered;
  let reports = 0;
  let closes = 0;
  const accepted = Promise.withResolvers();
  const { state, satellite, call } = statusFixture(t, () => { closes++; }, patch => {
    if (patch.status === 'closed') {
      assert.equal(patch.bridgeExecutionEnded, true);
      return;
    }
    assert.equal(patch.status, 'suspended');
    assert.equal(patch.bridgeExecutionSuspended, true);
    if (++reports !== 3) throw new BridgeError('stream-closed', 'Gateway did not accept suspension');
    accepted.resolve();
  }, undefined, {
    onRegistration(callback) { onRegistered = callback; },
    terminalReportRetryMs: 1,
  });
  await satellite.start();
  const id = 'retry-suspension';
  assert.equal((await call('sessions.create', id)).ok, true);
  assert.equal((await call('sessions.stop', id, { suspend: true })).code, 'stream-closed');
  await onRegistered();
  assert.equal(reports, 2);
  t.mock.timers.tick(1);
  assert.equal(reports, 2);
  t.mock.timers.tick(1);
  await accepted.promise;
  await onRegistered();
  assert.equal(state.getSession(id).status, 'suspended');
  assert.equal(state.getSession(id).bridgeSuspensionConfirmed, true);
  assert.notEqual(state.getSession(id).bridgeExecutionEndConfirmed, true);
  assert.equal(closes, 1);
  assert.equal(satellite.hostedSessionCount, 0);

  const superseded = 'superseded-suspension-report';
  assert.equal((await call('sessions.create', superseded)).ok, true);
  assert.equal((await call('sessions.stop', superseded, { suspend: true })).code, 'stream-closed');
  assert.equal((await call('sessions.stop', superseded)).ok, true);
  await onRegistered();
  assert.equal(state.getSession(superseded).status, 'closed');
  assert.equal(reports, 4);
  assert.equal(closes, 2);
});

test('a retry with authoritative proof the stopped incarnation is gone clears the entry', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let missing = false;
  let providerRegistered;
  let reports = 0;
  let closes = 0;
  const { state, satellite, call } = statusFixture(t, () => { closes++; }, () => {
    reports++;
    throw new BridgeError(missing ? 'not-found' : 'stream-closed', 'Gateway did not accept the stop report');
  }, undefined, {
    isMissing: (_id, options) => missing && options?.requireWriter === true,
    onRegistration(onRegistered) { providerRegistered = onRegistered; },
    terminalReportRetryMs: 1,
  });
  await satellite.start();
  const sessionId = 'gone-worker';
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  assert.equal((await call('sessions.stop', sessionId)).code, 'stream-closed');
  assert.equal(satellite.hostedSessionCount, 1);
  missing = true;
  await providerRegistered();
  t.mock.timers.tick(30_000);
  assert.equal(satellite.hostedSessionCount, 0);
  assert.equal((await satellite.drain({ graceMs: 0 })).drained, true);
  assert.equal(reports, 2);
  assert.equal(closes, 1);
  assert.equal(state.getSession(sessionId).status, 'idle');
});

test('the Bridge CLI retries incomplete drain without blocking the other sessions', async t => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  let canExit = false;
  let canReport = false;
  const closes = [];
  const results = [];
  const renewals = [];
  const turn = Promise.withResolvers();
  const started = Promise.withResolvers();
  const sessionId = 'retry-stop';
  const { state, actor, satellite, call } = statusFixture(t, async id => {
    closes.push(id);
    if (id === sessionId && !canExit) throw new Error('Backend is still running');
  }, (patch, id) => {
    if (patch.bridgeExecutionEnded && id === sessionId && !canReport) throw new BridgeError('unreachable', 'Gateway is unavailable');
  }, () => closes.push('deregister'), {
    onRenew(id) { renewals.push(id); },
    send() { started.resolve(); return turn.promise; },
    cancel() { turn.reject(new BridgeError('turn-cancelled', 'Drain requested cancellation')); },
  });
  await satellite.start();
  assert.equal((await call('sessions.create', sessionId)).ok, true);
  assert.equal((await call('sessions.create', 'healthy')).ok, true);
  const { taskId } = state.createTask({ title: 'Run the task', targetMachineId: actor.machineId,
    createdBy: actor.principal, payload: { sessionId } });
  const polling = satellite.pollDispatchOnce({ actor });
  await Promise.race([started.promise, polling.then(() => assert.fail('The task turn did not start'))]);
  await finishBridgeDrain(satellite, {
    graceMs: 0, onIncomplete: result => results.push(result),
    async waitForRetry() {
      assert.equal(state.getSession('healthy').status, 'closed');
      assert.notEqual(state.getSession(sessionId).status, 'closed');
      assert.equal(closes.includes('deregister'), false);
      const offset = renewals.length;
      t.mock.timers.tick(40_000);
      if (!canExit) {
        assert.ok(state.getTask(taskId).claim);
        assert.deepEqual(renewals.slice(offset), [taskId]);
        canExit = true;
      } else {
        assert.equal(state.getTask(taskId).claim, null);
        assert.deepEqual(renewals.slice(offset), []);
        canReport = true;
      }
    },
  });
  assert.deepEqual(results.map(result => [result.remainingSessions, result.pendingTaskLeases]), [[1, 1], [1, 0]]);
  assert.equal(closes.filter(id => id === sessionId).length, 2);
  assert.equal(closes.at(-1), 'deregister');
  assert.equal(satellite.hostedSessionCount, 0);
  assert.equal(state.getTask(taskId).claim, null);
  await polling;
});

test('drain releases a confirmed worker lease without waiting for another backend', async t => {
  const slowExit = Promise.withResolvers();
  const fastReport = Promise.withResolvers();
  const started = Promise.withResolvers();
  const turn = Promise.withResolvers();
  const { state, actor, satellite, call } = statusFixture(t, async id => {
    if (id === 'slow-worker') await slowExit.promise;
  }, (patch, id) => {
    if (patch.bridgeExecutionEnded && id === 'fast-worker') fastReport.resolve();
  }, undefined, {
    send() { started.resolve(); return turn.promise; },
    cancel() { turn.reject(new BridgeError('turn-cancelled', 'Drain requested cancellation')); },
  });
  await satellite.start();
  for (const id of ['fast-worker', 'slow-worker']) {
    assert.equal((await call('sessions.create', id)).ok, true);
  }
  const { taskId } = state.createTask({ title: 'Run the task', targetMachineId: actor.machineId,
    createdBy: actor.principal, payload: { sessionId: 'fast-worker' } });
  const polling = satellite.pollDispatchOnce({ actor });
  await Promise.race([started.promise, polling.then(() => assert.fail('A task turn did not start'))]);
  const draining = satellite.drain({ graceMs: 0 });
  await fastReport.promise;
  const fastLease = state.getTask(taskId).claim;
  const slowStatus = state.getSession('slow-worker').status;
  slowExit.resolve();
  assert.equal((await draining).drained, true);
  await polling;
  assert.equal(fastLease, null);
  assert.equal(slowStatus, 'idle');
});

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
  return { factory: verifiedBackend(factory), closedSessions, cancelledTurns };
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

  test('buildBridgeContainerSpec produces read-only rootless Podman spec with directory mounts for atomic config/token reload', () => {
    const spec = buildBridgeContainerSpec({
      name: 'aperture-bridge-a',
      image: 'ghcr.io/example/aperture-bridge@sha256:0123456789abcdef',
      hostConfigDir: '/srv/aperture/bridge-config',
      configFileName: 'bridge.json',
      hostVaultRuntimeDir: '/run/user/1000/aperture-vault',
      hostTokenDir: '/srv/aperture/bridge-auth',
      workspaces: [{ source: '/srv/worktrees/wt1', target: '/workspace/wt1', readOnly: false }],
      containerId: 'bridge-a-01',
    });
    assert.equal(spec.keepId, true);
    assert.equal(spec.readOnly, true);
    assert.deepEqual(spec.ports, []);
    assert.equal(spec.mounts.length, 4);
    assert.equal(spec.mounts[0].target, '/etc/aperture-bridge');
    assert.equal(spec.mounts[0].readOnly, true);
    assert.equal(spec.mounts[1].readOnly, true);
    assert.equal(spec.mounts[2].target, '/run/aperture-bridge-auth');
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

  test('Containerfile separates ENTRYPOINT from CMD so buildBridgeContainerSpec args never duplicate --config', async () => {
    const cf = readFileSync(join(REPO_ROOT, 'modules', 'bridge', 'Containerfile'), 'utf8');
    assert.match(cf, /^ENTRYPOINT \["node", "\/app\/modules\/bridge\/cli\.mjs"\]$/mu);
    assert.match(cf, /^CMD \["serve", "--config", "\/etc\/aperture-bridge\/bridge\.json"\]$/mu);
    await assert.rejects(
      () => bridgeCliMain(['serve', '--config', '/a.json', '--config', '/b.json']),
      /Duplicate --config/,
    );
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
      assert.match(resumed.initialTurn.output, /\[Handoff Context:/);
      assert.match(resumed.initialTurn.output, /Completed step 1 cleanly/);
      assert.match(resumed.initialTurn.output, /Run step 2 verification/);
      assert.match(resumed.initialTurn.output, /Continue step 2/);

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
        'container-spec', '--config-dir', '/srv/bridge-cfg', '--token-dir', '/srv/bridge-auth', '--workspace', '/srv/wt:/workspace/wt:ro',
      ])));
      assert.equal(specOut.readOnly, true);
      assert.equal(specOut.mounts[0].target, '/etc/aperture-bridge');
      assert.equal(specOut.mounts[1].target, '/run/aperture-bridge-auth');
      assert.equal(specOut.mounts[2].readOnly, true);

      await captureConsoleLog(() => bridgeCliMain(['stop', 'sess-cli-1', '--pipe', pipePath, '--machine', 'ws-cli']));
      assert.equal(stateStore.getSession('sess-cli-1').status, 'closed');
    } finally {
      await sat.drain({ graceMs: 500 });
      await desktopConn.close();
      await bridgeConn.close();
    }
  });

  test('security & concurrency regressions: session hijack, dispatch injection, handoff theft, ask replay, turn TOCTOU, adminRoles, and >128 KiB output bounds', async () => {
    const slowMock = createMockBackendFactory({ delayMs: 40 });
    const hugeFactory = verifiedBackend(async ({ sessionId }) => ({
      kind: 'custom',
      closed: false,
      async send() {
        return { output: 'X'.repeat(145 * 1024), truncated: false, metadata: { sid: sessionId } };
      },
      async cancel() {},
      async close() {},
    }));
    const connA = await connectAs('ws-sec-a', 'tok-bridge-a');
    const connB = await connectAs('ws-sec-b', 'tok-bridge-b');
    const satA = createBridgeSatellite({
      machineId: 'ws-sec-a',
      connector: connA,
      backendFactories: { slow: slowMock.factory, huge: hugeFactory },
      defaultBackend: 'slow',
      policy: { trustedPeerPrincipals: ['bridge-a', 'bridge-b'] },
    });
    const satB = createBridgeSatellite({
      machineId: 'ws-sec-b',
      connector: connB,
      backendFactories: { slow: slowMock.factory },
      defaultBackend: 'slow',
      policy: { trustedPeerPrincipals: ['bridge-a', 'bridge-b'] },
    });
    await satA.start();
    await satB.start();

    const aliceConn = await connectAs('sec-alice', 'tok-alice');
    const bobConn = await connectAs('sec-bob', 'tok-bob');
    const eveConn = await connectAs('sec-eve', 'tok-eve');
    const adminConn = await connectAs('sec-admin', 'tok-admin');

    const aliceA = createBridgeClient({ connector: aliceConn, machineId: 'ws-sec-a' });
    const aliceB = createBridgeClient({ connector: aliceConn, machineId: 'ws-sec-b' });
    const bobA = createBridgeClient({ connector: bobConn, machineId: 'ws-sec-a' });
    const eveA = createBridgeClient({ connector: eveConn, machineId: 'ws-sec-a' });
    const eveB = createBridgeClient({ connector: eveConn, machineId: 'ws-sec-b' });
    const adminA = createBridgeClient({ connector: adminConn, machineId: 'ws-sec-a' });
    const eveState = createGatewayStateClient({ connector: eveConn });
    const adminState = createGatewayStateClient({ connector: adminConn });

    try {
      await aliceA.createSession({ sessionId: 'alice-priv', title: 'Private on A', allowPeerPrincipals: ['bob'] });
      await aliceB.createSession({ sessionId: 'alice-on-b', title: 'Private on B' });

      // 1. Live Gateway forwards consumerRoles -> role-based ops-admin can inspect Alice's session.
      const adminView = await adminA.getSession('alice-priv');
      assert.equal(adminView.sessionId, 'alice-priv');

      // 2. Cross-principal session hijack via sessions.create on another machine MUST fail with conflict.
      await assert.rejects(
        () => eveA.createSession({ sessionId: 'alice-on-b', allowPeerPrincipals: ['alice'] }),
        err => err instanceof BridgeClientError && err.code === 'conflict',
      );
      assert.equal(stateStore.getSession('alice-on-b').owner, 'alice');
      assert.equal(stateStore.getSession('alice-on-b').machineId, 'ws-sec-b');

      // 3. Concurrent turns on same session: synchronous slot reservation rejects second with session-busy.
      const [r1, r2] = await Promise.allSettled([
        aliceA.send('alice-priv', 'turn-one'),
        aliceA.send('alice-priv', 'turn-two'),
      ]);
      const fulfilled = [r1, r2].filter(r => r.status === 'fulfilled');
      const rejected = [r1, r2].filter(r => r.status === 'rejected');
      assert.equal(fulfilled.length, 1);
      assert.equal(rejected.length, 1);
      assert.equal(rejected[0].reason.code, 'session-busy');

      // 4. Unauthorized non-admin dispatch.pollOnce MUST be refused.
      await assert.rejects(
        () => eveA.pollDispatch(),
        err => err instanceof BridgeClientError && err.code === 'forbidden',
      );

      // 5. Cross-principal session injection via queued task payload.sessionId MUST fail with forbidden.
      const injectTask = await eveState.createTask({
        title: 'Inject into Alice',
        targetMachineId: 'ws-sec-a',
        payload: { sessionId: 'alice-priv', prompt: 'STEAL_SECRET' },
      });
      await adminA.pollDispatch();
      const storedInject = stateStore.getTask(injectTask.taskId);
      assert.equal(storedInject.status, 'failed');
      assert.match(storedInject.error, /not authorized/i);

      // 6. Cross-principal idempotencyKey replay on messages.ask MUST NOT leak Bob's reply to Eve.
      const bobAsk = await bobA.ask({
        targetSessionId: 'alice-priv',
        question: 'bob-private-q',
        idempotencyKey: 'shared-key-42',
      });
      assert.equal(bobAsk.askTask.status, 'completed');
      await assert.rejects(
        () => eveA.ask({
          targetSessionId: 'alice-priv',
          question: 'eve-probe',
          idempotencyKey: 'shared-key-42',
        }),
        err => err instanceof BridgeClientError && err.code === 'forbidden',
      );

      // 7. Cross-principal handoff baton theft MUST be refused; owner can still resume it.
      const baton = await aliceA.createHandoff({
        sourceSessionId: 'alice-priv',
        targetMachineId: 'ws-sec-b',
        summary: 'Confidential summary',
      });
      await assert.rejects(
        () => eveB.resumeHandoff(baton.handoffId),
        err => err instanceof BridgeClientError && err.code === 'forbidden',
      );
      assert.equal(stateStore.getHandoff(baton.handoffId).status, 'pending');
      const resumed = await aliceB.resumeHandoff(baton.handoffId, { sessionId: 'alice-resumed-b' });
      assert.equal(resumed.handoff.status, 'consumed');

      // 8. >128 KiB backend output on dispatched task & handoff transcriptTail is bounded safely inside Gateway's 128 KiB cap.
      const hugeTask = await adminState.createTask({
        title: 'Huge output task',
        targetMachineId: 'ws-sec-a',
        payload: { backend: 'huge', prompt: 'emit-145kb' },
      });
      await adminA.pollDispatch();
      const storedHuge = stateStore.getTask(hugeTask.taskId);
      assert.equal(storedHuge.status, 'completed');
      assert.equal(storedHuge.result.truncated, true);
      assert.ok(Buffer.byteLength(JSON.stringify(storedHuge.result), 'utf8') <= 128 * 1024);

      await aliceA.createSession({ sessionId: 'alice-huge', backend: 'huge', title: 'Huge transcript' });
      await aliceA.send('alice-huge', 'produce-huge-tail');
      const hugeBaton = await aliceA.createHandoff({
        sourceSessionId: 'alice-huge',
        summary: 'Huge session handoff',
      });
      assert.equal(hugeBaton.status, 'pending');
      assert.ok(Buffer.byteLength(JSON.stringify(hugeBaton.payload), 'utf8') <= 128 * 1024);

      // 9. Unknown explicit backend MUST be rejected (never silently falling back to another backend).
      await assert.rejects(
        () => aliceA.createSession({ sessionId: 'alice-bad-be', backend: 'typo-backend' }),
        err => err instanceof BridgeClientError && err.code === 'unknown-backend',
      );

      // 10. Idempotent turn replay on sessions.send avoids re-executing backend mutations.
      let sendCount = 0;
      satA.registry.register('counted', async ({ sessionId }) => ({
        kind: 'custom',
        closed: false,
        async send({ prompt }) {
          sendCount += 1;
          return { output: `run#${sendCount}(${sessionId}):${prompt}`, truncated: false, metadata: {} };
        },
        async cancel() {},
        async close() {},
      }));
      await aliceA.createSession({ sessionId: 'alice-idemp', backend: 'counted' });
      const firstSend = await aliceA.send('alice-idemp', 'apply patch', { idempotencyKey: 'turn-key-1' });
      const replaySend = await aliceA.send('alice-idemp', 'apply patch', { idempotencyKey: 'turn-key-1' });
      assert.equal(sendCount, 1, 'Idempotent retry must not re-execute backend');
      assert.equal(replaySend.idempotentReplay, true);
      assert.equal(replaySend.output, firstSend.output);

      // 11. Concurrent sessions.create burst cannot exceed policy.maxSessions.
      const capConn = await connectAs('ws-cap', 'tok-bridge-a');
      const capSat = createBridgeSatellite({
        machineId: 'ws-cap',
        connector: capConn,
        backendFactories: {
          slowInit: async () => {
            await new Promise(r => setTimeout(r, 15));
            return { kind: 'custom', closed: false, async send({ prompt }) { return { output: prompt, truncated: false, metadata: {} }; }, async cancel() {}, async close() {} };
          },
        },
        defaultBackend: 'slowInit',
        policy: { maxSessions: 2 },
      });
      await capSat.start();
      const capClient = createBridgeClient({ connector: aliceConn, machineId: 'ws-cap' });
      try {
        const burst = await Promise.allSettled([
          capClient.createSession({ sessionId: 'cap-1' }),
          capClient.createSession({ sessionId: 'cap-2' }),
          capClient.createSession({ sessionId: 'cap-3' }),
          capClient.createSession({ sessionId: 'cap-4' }),
        ]);
        const okCount = burst.filter(r => r.status === 'fulfilled').length;
        const capErrCount = burst.filter(r => r.status === 'rejected' && r.reason?.code === 'capacity-exceeded').length;
        assert.equal(okCount, 2, 'Exactly maxSessions=2 concurrent creates may succeed');
        assert.equal(capErrCount, 2, 'Excess concurrent creates must fail with capacity-exceeded');
      } finally {
        capClient.close();
        await capSat.drain({ graceMs: 200 });
        await capConn.close();
      }

      // 12. Expired claimed/running task from a crashed container is reclaimed by pollDispatchOnce.
      let fakeNow = Date.now();
      const expStore = createGatewayStateStore({ nowMs: () => fakeNow });
      const expTask = expStore.createTask({
        title: 'Task from crashed container',
        targetMachineId: 'ws-exp',
        payload: { prompt: 'recover-me' },
      });
      expStore.claimTask(expTask.taskId, { owner: 'dead-bridge', machineId: 'ws-exp', ttlSec: 5 });
      assert.equal(expStore.getTask(expTask.taskId).status, 'claimed');
      fakeNow += 10_000; // Lease expired!
      const expSat = createBridgeSatellite({
        machineId: 'ws-exp',
        connector: { principal: 'bridge-exp', async registerProvider() { return { registrationId: 'r', async deregister() {} }; } },
        stateClient: expStore,
        backendFactories: {
          fast: verifiedBackend(async () => ({ kind: 'custom', closed: false, async send({ prompt }) { return { output: `reclaimed:${prompt}`, truncated: false, metadata: {} }; }, async cancel() {}, async close() {} })),
        },
        defaultBackend: 'fast',
        nowMs: () => fakeNow,
      });
      const reclaimRes = await expSat.pollDispatchOnce();
      assert.equal(reclaimRes.claimed, 1);
      assert.equal(expStore.getTask(expTask.taskId).status, 'completed');
      assert.equal(expStore.getTask(expTask.taskId).result.output, 'reclaimed:recover-me');
      expStore.close();
    } finally {
      aliceA.close(); aliceB.close(); bobA.close(); eveA.close(); eveB.close(); adminA.close();
      eveState.close(); adminState.close();
      await satA.drain({ graceMs: 500 });
      await satB.drain({ graceMs: 500 });
      await aliceConn.close(); await bobConn.close(); await eveConn.close(); await adminConn.close();
      await connA.close(); await connB.close();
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
      '    if (msg.prompt === "exit-now") process.exit(1);',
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
      const exited = Promise.withResolvers();
      const backend = createStdioNdjsonBackend({
        kind: 'stdio-ndjson',
        command: process.execPath,
        args: [ndjsonWorkerPath],
        envAllowlist: ['APERTURE_TEST_ALLOWED'],
      }, { sessionId: 'sess-ndjson-1', onUnexpectedExit: exited.resolve });
      try {
        const r1 = await backend.send({ prompt: 'ping-1', timeoutMs: 4000 });
        assert.equal(r1.output, 'worker:ping-1');
        assert.equal(r1.metadata.leaked, false, 'Ambient secret env must never leak to Bridge worker');
        assert.equal(r1.metadata.allowed, 'ok-val');
        assert.equal(r1.metadata.sid, 'sess-ndjson-1');
        await assert.rejects(backend.send({ prompt: 'exit-now', timeoutMs: 4000 }), { code: 'backend-exited' });
        assert.deepEqual(await exited.promise, { code: 1, signal: null, boundaryConfirmed: false, rootExited: true, cleanupPending: false });
      } finally {
        await backend.close();
      }
    } finally {
      if (prevSecret === undefined) delete process.env.APERTURE_TEST_SECRET_TOKEN; else process.env.APERTURE_TEST_SECRET_TOKEN = prevSecret;
      if (prevAllowed === undefined) delete process.env.APERTURE_TEST_ALLOWED; else process.env.APERTURE_TEST_ALLOWED = prevAllowed;
    }
  });

  test('[os-boundary] command backend pipes prompt over stdin with sanitized env and bounded output', async t => {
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
        assert.equal((await backend.close()).boundaryConfirmed, false);
      }
      const { state, actor, satellite } = statusFixture(t, () => {}, undefined, undefined, {
        backends: {
          command: { kind: 'command', command: process.execPath, args: [cmdWorkerPath] },
          stdio: { kind: 'stdio-ndjson', command: process.execPath, args: [ndjsonWorkerPath] },
        },
      });
      try {
        for (const [name, output] of [['command', 'cmd[CLEAN]:dispatch'], ['stdio', 'worker:dispatch']]) {
          const task = state.createTask({ title: 'Dispatch to a built-in backend', targetMachineId: actor.machineId,
            createdBy: actor.principal, payload: { backend: name, prompt: 'dispatch' } });
          assert.equal((await satellite.pollDispatchOnce({ actor })).results[0]?.result?.output, output);
          assert.equal(state.getTask(task.taskId).status, 'completed');
        }
      } finally {
        assert.equal((await satellite.drain({ graceMs: 0 })).drained, true);
      }
    } finally {
      if (prevSecret === undefined) delete process.env.APERTURE_TEST_SECRET_TOKEN; else process.env.APERTURE_TEST_SECRET_TOKEN = prevSecret;
    }
  });

  test('[os-boundary] early-exiting backend subprocess with large stdin prompt never crashes parent via unhandled EPIPE/EOF', async () => {
    const bigPrompt = 'Z'.repeat(256 * 1024);
    const cmdEarly = createCommandBackend({
      kind: 'command',
      command: process.execPath,
      args: ['-e', 'process.exit(1)'],
    }, { sessionId: 'sess-early-cmd' });
    try {
      await assert.rejects(() => cmdEarly.send({ prompt: bigPrompt, timeoutMs: 4000 }), /exited|stdin error/);
    } finally {
      await cmdEarly.close();
    }

    const ndjsonEarly = createStdioNdjsonBackend({
      kind: 'stdio-ndjson',
      command: process.execPath,
      args: ['-e', 'process.exit(0)'],
    }, { sessionId: 'sess-early-ndjson' });
    try {
      await assert.rejects(() => ndjsonEarly.send({ prompt: bigPrompt, timeoutMs: 4000 }), /exited|closed|write/);
    } finally {
      await ndjsonEarly.close();
    }
  });
});
