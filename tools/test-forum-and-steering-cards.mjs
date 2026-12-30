import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, test } from 'node:test';
import { Worker } from 'node:worker_threads';
import { createHostSessionLifecycle, startProductionAhpHost } from '../modules/ahp/host-runtime.mjs';
import { openArtifactStore } from '../modules/gateway/artifact-store.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { resolveForumStorePath } from '../modules/gateway/cli.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { CONTROL_OPERATIONS, createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { normalizePrId } from '../modules/gateway/forge-normalize.mjs';
import { forumArtifactScope, makeSnapshotStagingPrivate, openForumStore, sanitizeExecutionAttachment, secureWindowsDatabasePaths } from '../modules/gateway/forum-store.mjs';
import { getWindowsAclHelperStats, shutdownWindowsAclHelper } from '../modules/gateway/windows-acl-helper.mjs';
import { openRoutinesAndInboxStore } from '../modules/gateway/routines-and-inbox.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore, restoreGatewayStateBackup } from '../modules/gateway/state-store.mjs';

const tempDirs = [];
const cardDetails = {
  title: 'Confirm rollout tier',
  contextBrief: 'Ready for staged rollout.',
  questions: [{ id: 'confirm', type: 'boolean', prompt: 'Proceed?' }],
};
const boundCard = (sessionId, expectedExecutionRevision = 1, expectedArtifactRevision = 1) => ({
  sessionId, expectedExecutionRevision, expectedArtifactRevision,
});
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function callOp(cp, op, params, actor) {
  const res = await cp.dispatch({ op, params }, actor);
  assert.equal(res.ok, true, `${op} failed: ${res.message || res.code}`);
  return res.result;
}

function localRpcProvider(respond) {
  return async route => {
    let onData;
    return {
      ok: true,
      stream: {
        onData(fn) { onData = fn; },
        onClose() {},
        end() {},
        write(chunk) {
          const result = respond(JSON.parse(chunk.toString('utf8')), route);
          onData(Buffer.from(`${JSON.stringify(result)}\n`));
        },
      },
    };
  };
}

test('Host waits for restoration before acknowledging suspension and skips stale restores', async () => {
  const lifecycle = createHostSessionLifecycle();
  const restoring = Promise.withResolvers();
  const complete = Promise.withResolvers();
  const events = [];
  const restore = lifecycle.restore('worker', async () => {
    restoring.resolve();
    await complete.promise;
    events.push('published');
    return { ok: true };
  });
  await restoring.promise;
  const suspend = lifecycle.suspend('worker', () => {
    events.push('disconnected');
    return { ok: true };
  });
  await Promise.resolve();
  assert.deepEqual(events, []);
  complete.resolve();
  await Promise.all([restore, suspend]);
  assert.deepEqual(events, ['published', 'disconnected']);
  assert.equal(await lifecycle.restore('worker', () => assert.fail('Stale restore restarted the worker')), null);
  assert.equal((await lifecycle.restore('worker', () => ({ ok: true }), true)).ok, true);
  assert.equal(await lifecycle.restore('worker', () => 'current'), 'current');
});

test('Terminal tombstones are bounded and only compensated creates can clear them', async () => {
  const lifecycle = createHostSessionLifecycle({ maxTerminalEntries: 1 });
  const confirm = () => ({ ok: true });
  await lifecycle.suspend('ordinary', confirm);
  await lifecycle.suspend('old', confirm, true);
  await lifecycle.suspend('recent', confirm, true);
  assert.deepEqual(await lifecycle.restore('old', confirm), { ok: true });
  assert.equal(await lifecycle.restore('recent', () => assert.fail('Unapproved terminal reuse')), null);
  assert.equal(await lifecycle.restore('ordinary', () => assert.fail('Fresh-create authority must not lift an ordinary suspension'), false, true), null);
  assert.deepEqual(await lifecycle.restore('recent', confirm, false, true), { ok: true });
});

test('[os-boundary] Host resumes current Sessions and rejects an expired resume after suspension', { timeout: 5000 }, async t => {
  const stateStore = createGatewayStateStore();
  stateStore.upsertHost({ hostId: 'host', machineId: 'host', owner: 'operator', metadata: { controlService: 'ahp-host-control' } });
  for (const [sessionId, status] of [['cold-session', 'suspended'], ['boot-session', 'active']]) {
    stateStore.upsertSession({ sessionId, machineId: 'host', owner: 'operator', provider: 'ahp', status, metadata: { hostId: 'host' } });
  }
  const hub = createGatewayHub({
    stateStore, closeStateStore: true,
    verifyAuth: createStaticTokenVerifier({ 'test-token': { principal: 'operator', roles: ['admin'] } }),
  });
  const address = await hub.listen(0, '127.0.0.1');
  const connector = createGatewayConnector({
    machineId: 'host', endpoints: [`ws://127.0.0.1:${address.port}/gw`], auth: { scheme: 'bearer', token: 'test-token' },
  });
  const envName = 'APERTURE_TEST_INFERENCE';
  const oldEnv = process.env[envName];
  process.env[envName] = 'test-inference';
  let runtime;
  t.after(async () => {
    if (oldEnv === undefined) delete process.env[envName]; else process.env[envName] = oldEnv;
    await runtime?.dispose();
    await connector.close();
    await hub.close();
  });
  const rehydrated = Promise.withResolvers();
  const publishingBoot = Promise.withResolvers();
  const releasePublication = Promise.withResolvers();
  const bootSuspensionRequested = Promise.withResolvers();
  const hostDrainStarted = Promise.withResolvers();
  const resumed = [];
  const disconnected = [];
  let controlProvider;
  let lastResumeRequest;
  const runtimeConnector = {
    ...connector,
    registerProvider: spec => {
      if (spec.service === 'ahp-host-control') {
        controlProvider = spec;
        return connector.registerProvider({
          ...spec,
          onStream: (stream, meta) => spec.onStream({
            ...stream,
            onData(fn) {
              stream.onData(chunk => {
                const request = JSON.parse(chunk.toString('utf8'));
                if (request.op === 'session.resume') lastResumeRequest = request;
                if (request.op === 'session.suspend' && request.sessionId === 'boot-session') bootSuspensionRequested.resolve();
                fn(chunk);
              });
            },
          }, meta),
        });
      }
      return connector.registerProvider(spec);
    },
  };
  let nativeCreateGate;
  let callbacks;
  const makeSession = sessionId => ({ sessionId, on() { return () => {}; }, async disconnect() { disconnected.push(sessionId); }, async destroy() {} });
  await connector.start();
  const dir = makeTmp('forum-ahp-');
  runtime = await startProductionAhpHost({
    connector: runtimeConnector, hostId: 'host', machineId: 'host', workspace: dir, baseDir: dir, githubTokenEnv: envName,
    loadSdkPackages: async () => ({
      CopilotClient: class {
        async start() {}
        async stop() {}
        async startAhpHost(options) {
          callbacks = options;
          return {
            url: 'http://127.0.0.1:1',
            async publishSession(sessionId) {
              if (sessionId === 'boot-session') {
                publishingBoot.resolve();
                await releasePublication.promise;
              }
            },
            async dispose() {},
          };
        }
        async createSession({ sessionId }) {
          if (nativeCreateGate) {
            nativeCreateGate.started.resolve(sessionId);
            await nativeCreateGate.finish.promise;
          }
          return makeSession(sessionId);
        }
        async resumeSession(sessionId) { resumed.push(sessionId); return makeSession(sessionId); }
      },
      RuntimeConnection: { forDefault() {} },
      defineTool: (_name, definition) => definition,
    }),
    onLog(event) {
      if (event.event === 'host-session-rehydrated' && event.sessionId === 'boot-session') rehydrated.resolve();
      if (event.event === 'host-drain-started') hostDrainStarted.resolve();
    },
  });
  const ctrl = createGatewayControlClient({ connector });
  await publishingBoot.promise;
  const stoppingBoot = ctrl.call('sessions.stop', { sessionId: 'boot-session' });
  await bootSuspensionRequested.promise;
  releasePublication.resolve();
  await rehydrated.promise;
  assert.equal((await stoppingBoot).hostSuspended, true);
  assert.ok(disconnected.includes('boot-session'));
  assert.equal((await ctrl.call('sessions.resume', { sessionId: 'boot-session' })).session.status, 'active');
  assert.equal((await ctrl.call('sessions.resume', { sessionId: 'cold-session' })).session.status, 'active');
  await ctrl.call('sessions.resume', { sessionId: 'cold-session' });
  assert.equal((await callbacks.resumeSession({ sessionId: 'cold-session' })).sessionId, 'cold-session');
  assert.equal((await callbacks.resumeSession({ sessionId: 'boot-session' })).sessionId, 'boot-session');
  assert.deepEqual(resumed, ['boot-session', 'boot-session', 'cold-session']);
  const expiredResume = lastResumeRequest;
  await ctrl.call('sessions.stop', { sessionId: 'cold-session' });
  const reply = Promise.withResolvers();
  let onRequest;
  await controlProvider.onStream({
    onData(fn) { onRequest = fn; },
    write(chunk) { reply.resolve(JSON.parse(chunk.toString('utf8'))); },
  }, { metadata: { via: 'hub-control' } });
  onRequest(Buffer.from(`${JSON.stringify(expiredResume)}\n`));
  const denied = await reply.promise;
  assert.equal(denied.ok, false);
  assert.match(denied.message, /not authorized by this Gateway/u);
  assert.deepEqual(resumed, ['boot-session', 'boot-session', 'cold-session']);
  assert.equal((await ctrl.call('sessions.resume', { sessionId: 'cold-session' })).session.status, 'active');
  assert.deepEqual(resumed, ['boot-session', 'boot-session', 'cold-session', 'cold-session']);
  const native = await callbacks.createSession({ config: {} });
  assert.equal(stateStore.getSession(native.sessionId).metadata.hostId, 'host');
  assert.equal(await callbacks.resumeSession({ sessionId: native.sessionId }), native);

  nativeCreateGate = { started: Promise.withResolvers(), finish: Promise.withResolvers() };
  const creating = callbacks.createSession({ config: {} });
  const nativeId = await nativeCreateGate.started.promise;
  const drain = ctrl.call('rollout.pause', { hostId: 'host', waitIdleMs: 500 });
  await hostDrainStarted.promise;
  nativeCreateGate.finish.resolve();
  await creating;
  await drain;
  assert.ok(disconnected.includes(nativeId));
  assert.equal(stateStore.getSession(nativeId).status, 'suspended');
});

test('Steer, admission, and verification retain operator attention for outstanding cards', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { threadId } = forum.createThread({ title: 'Outstanding decision', mode: 'Autopilot' });
  forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
  const worker = await forum.emitSteeringCard({
    threadId, ...cardDetails, ...boundCard('worker'), suspendWorkerFn: () => true,
  });
  const standalone = await forum.emitSteeringCard({ threadId, ...cardDetails, kind: 'standalone' });
  const steer = await forum.postInput({ threadId, inputType: 'steer', body: 'New direction', stopActiveWritersFn: () => true });
  assert.deepEqual(steer.supersededCardIds, [worker.card.cardId]);
  assert.equal(steer.thread.conversationStatus, 'awaiting-operator');
  const admitted = forum.admitExecutionContract({ threadId });
  assert.equal(admitted.conversationStatus, 'awaiting-operator');
  await assert.rejects(() => forum.answerSteeringCard({
    cardId: standalone.card.cardId, answers: { confirm: true },
    resolveDecisionRevisionsFn: () => ({ proposalRevision: 1, targetRevisions: {} }),
    commitDecisionFn: () => false,
  }), { code: 'decision-unavailable' });
  const verified = forum.recordDeliverableVerification({
    threadId, executionRevision: admitted.executionRevision, artifactRevision: admitted.artifactRevision, openCustodyCount: 0,
  });
  assert.equal(verified.deliverableVerified, true);
  assert.equal(verified.custodyUnresolved, false);
  assert.equal(verified.conversationStatus, 'awaiting-operator');
});

test('Downgrading queued Autopilot work parks it until a current read-only Plan contract is admitted', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { threadId } = forum.createThread({ title: 'Queued execution', mode: 'Autopilot' });
  const admitted = forum.admitExecutionContract({ threadId });
  assert.equal(admitted.executionStatus, 'queued');
  assert.equal(admitted.contract.readOnly, false);

  const { thread } = await forum.setThreadMode({
    threadId, mode: 'Plan', stopActiveWritersFn: () => assert.fail('No worker was bound'),
  });
  assert.equal(thread.executionStatus, 'parked');
  assert.equal(thread.executionRevision, admitted.executionRevision + 1);
  assert.deepEqual(forum.listThreads({ executionStatus: 'queued' }), []);
  const steer = await forum.postInput({ threadId, inputType: 'steer', body: 'Prepare the plan' });
  assert.equal(steer.thread.executionStatus, 'parked');

  const plan = forum.admitExecutionContract({ threadId });
  assert.equal(plan.executionStatus, 'queued');
  assert.equal(plan.contract.readOnly, true);
  assert.equal(plan.contract.mode, 'Plan');
  assert.equal(plan.contract.executionRevision, plan.executionRevision);
});

test('[os-boundary] Forum snapshots use private staging and publish without replacing the destination', t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const dir = makeTmp('forum-private-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  if (process.platform !== 'win32') chmodSync(dir, 0o755);
  const destination = join(dir, 'copy.sqlite');
  const prepare = DatabaseSync.prototype.prepare;
  let sawVacuum = false;
  DatabaseSync.prototype.prepare = function (sql) {
    const statement = prepare.call(this, sql);
    if (!sql.startsWith('VACUUM INTO')) return statement;
    return { run(path) {
      sawVacuum = true;
      assert.equal(dirname(dirname(path)), dir);
      if (process.platform !== 'win32') assert.equal(statSync(dirname(path)).mode & 0o777, 0o700);
      return statement.run(path);
    } };
  };
  try {
    assert.equal(forum.snapshot(destination), destination);
    assert.equal(sawVacuum, true);
    assert.throws(() => forum.snapshot(destination), { code: 'EEXIST' });
  } finally {
    DatabaseSync.prototype.prepare = prepare;
  }
  if (process.platform !== 'win32') assert.equal(statSync(destination).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ['copy.sqlite']);
});

test('Machine authorization precedes Forum mutations and delayed chat forwarding rechecks fencing', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  stateStore.upsertHost({ hostId: 'host', machineId: 'worker-machine' });
  stateStore.upsertSession({ sessionId: 'worker', machineId: 'worker-machine', owner: 'operator', metadata: {
    hostId: 'host', idempotencyKey: 'initial-worker', instantiationComplete: true,
  } });
  const { threadId } = forum.createThread({ title: 'Authorized worker', mode: 'Autopilot' });
  const admitted = forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
  const connecting = Promise.withResolvers();
  const connected = Promise.withResolvers();
  const cp = createControlPlane({
    stateStore, getForumStore: () => forum, listLiveProviders: () => [],
    openHubStream: async () => {
      connecting.resolve();
      return connected.promise;
    },
    onStopActiveWriters: () => ({ stopped: false }),
  });
  const operator = { principal: 'operator', roles: ['admin'] };
  const restricted = { ...operator, allowedMachines: ['operator-machine'] };
  const steer = { threadId, inputType: 'steer', body: 'Use the new design' };
  for (const [op, params] of [
    ['forum.threads.setMode', { threadId, mode: 'Plan' }],
    ['forum.threads.postInput', steer],
    ['forum.threads.attachArtifact', { threadId, executionRevision: 1, artifactRevision: 1, payload: { summary: 'Updated' } }],
  ]) {
    assert.equal((await cp.dispatch({ op, params }, restricted)).code, 'forbidden');
    assert.deepEqual(forum.getThread(threadId), admitted);
  }
  const prompt = { op: 'sessions.send', params: { sessionId: 'worker', text: 'Proceed', wait: true } };
  const sending = cp.dispatch(prompt, operator);
  await connecting.promise;
  const changed = await callOp(cp, 'forum.threads.postInput', steer, operator);
  assert.equal(changed.thread.quiescenceState, 'pending-quiescence');
  let sent = false;
  connected.resolve({ ok: true, stream: { write() { sent = true; }, end() {}, onData() {}, onClose() {} } });
  assert.equal((await sending).code, 'forbidden');
  assert.equal((await cp.dispatch(prompt, operator)).code, 'forbidden');
  const rawRestore = { op: 'sessions.checkRestoreAuthority', params: { sessionId: 'worker', hostId: 'host' } };
  assert.equal((await cp.dispatch(rawRestore, operator)).code, 'forbidden');
  for (const options of [{ sessionId: 'worker' }, { idempotencyKey: 'initial-worker' }]) {
    const denied = await cp.dispatch({ op: 'sessions.instantiate', params: { hostId: 'host', ...options, venueIds: ['another-venue'] } }, operator);
    assert.equal(denied.code, 'forbidden');
  }
  assert.equal(sent, false);
  assert.equal(stateStore.getSession('worker').status, 'active');
});

test('Custody settles only with an explicit zero count and confirmed worker quiescence', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { threadId } = forum.createThread({ title: 'Worker custody', mode: 'Autopilot' });
  forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
  const verify = (executionRevision, params = {}) => forum.recordDeliverableVerification({
    threadId, executionRevision, artifactRevision: 1, ...params,
  });
  assert.equal(verify(1, { openCustodyCount: 0 }).custodyUnresolved, true);
  await forum.setThreadMode({ threadId, mode: 'Plan', stopActiveWritersFn: () => false });
  assert.equal(verify(2, { openCustodyCount: 0 }).custodyUnresolved, true);
  await forum.setThreadMode({ threadId, mode: 'Plan', stopActiveWritersFn: () => true });
  assert.equal(verify(2, { openCustodyCount: 1 }).custodyUnresolved, true);
  const unknown = verify(2);
  assert.equal(unknown.custodyRetained, true);
  assert.equal(unknown.custodyUnresolved, true);
  const settled = verify(2, { openCustodyCount: 0 });
  assert.equal(settled.custodyRetained, false);
  assert.equal(settled.custodyUnresolved, false);
  assert.equal(settled.conversationStatus, 'resolved');
});

test('[os-boundary] Forum refuses SQLite symlinks before touching their targets', t => {
  const dir = makeTmp('forum-links-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const target = join(dir, 'unowned.sqlite');
  writeFileSync(target, 'Original file content');
  for (const suffix of ['', '-wal', '-shm']) {
    const path = join(dir, `forum${suffix.length}.sqlite`);
    try {
      symlinkSync(target, `${path}${suffix}`, 'file');
    } catch (err) {
      if (process.platform === 'win32' && ['EPERM', 'EACCES'].includes(err.code)) {
        t.skip('Windows runner does not allow file symlinks');
        return;
      }
      throw err;
    }
    assert.throws(() => openForumStore(path), { code: 'unsafe-path' });
    assert.equal(readFileSync(target, 'utf8'), 'Original file content');
  }
});

test('[os-boundary] Forum accepts a macOS system temp alias but rejects links below it', { skip: process.platform !== 'darwin' }, t => {
  const temp = realpathSync.native(tmpdir());
  if (!/^\/private\/(?:var|tmp)(?:\/|$)/u.test(temp)) {
    t.skip('The configured macOS temp root does not use a system alias');
    return;
  }
  const physical = makeTmp('forum-system-temp-');
  const root = realpathSync.native(physical);
  const alias = root.slice('/private'.length);
  const store = openForumStore(join(alias, 'forum.sqlite'));
  store.close();
  assert.equal(existsSync(join(root, 'forum.sqlite')), true);
  const target = mkdtempSync(join(root, 'other-'));
  symlinkSync(target, join(root, 'linked'), 'dir');
  assert.throws(() => openForumStore(join(alias, 'linked', 'subdir', 'forum.sqlite')), { code: 'unsafe-path' });
  assert.equal(existsSync(join(target, 'subdir')), false);
});

test('A Hub binds the supplied Forum store before its first RPC', async t => {
  const forumStore = openForumStore(':memory:');
  const stateStore = createGatewayStateStore({ standby: true });
  const hub = createGatewayHub({ stateStore, forumStore, verifyAuth: () => null });
  t.after(async () => { await hub.close(); forumStore.close(); stateStore.close(); });
  assert.throws(() => hub.forumStore.createThread({ title: 'Standby cannot write' }), { code: 'standby-writer' });
});

test('[os-boundary] Standby Hub leaves Forum untouched until writer promotion', async t => {
  const statePath = join(makeTmp('forum-standby-'), 'state.json');
  const stateStore = createGatewayStateStore({ statePath, standby: true });
  const hub = createGatewayHub({ stateStore, closeStateStore: true, verifyAuth: () => null });
  t.after(() => hub.close());
  assert.equal(hub.forumStore, null);
  assert.equal(existsSync(`${statePath}.forum.sqlite`), false);
  stateStore.promoteToWriter();
  const forum = hub.initializeForumStore();
  assert.equal(forum.createThread({ title: 'After promotion' }).mode, 'Discuss');
  assert.equal(existsSync(`${statePath}.forum.sqlite`), true);
});

test('Forum repair blocks bound workers without blocking ordinary Host restores', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  stateStore.upsertHost({ hostId: 'host', machineId: 'host' });
  for (const sessionId of ['worker', 'ordinary']) {
    stateStore.upsertSession({ sessionId, machineId: 'host', metadata: { hostId: 'host' } });
  }
  const operator = { principal: 'operator', roles: ['admin'] };
  let available = true;
  const cp = createControlPlane({ stateStore, listLiveProviders: () => [], getForumStore: () => available ? forum : null });
  const plan = await callOp(cp, 'forum.threads.create', { title: 'Forum execution', mode: 'Autopilot' }, operator);
  await callOp(cp, 'forum.threads.admitContract', { threadId: plan.threadId, activeSessionId: 'worker' }, operator);
  available = false;
  const check = sessionId => cp.dispatch({ op: 'sessions.checkRestoreAuthority', params: { sessionId, hostId: 'host' } }, operator);
  assert.equal((await check('ordinary')).result.allowed, true);
  assert.equal((await check('worker')).code, 'forum-unavailable');
});

test('[os-boundary] a PR claim belongs to its Forum Thread, not its worker session', async t => {
  const forum = openForumStore(':memory:');
  const stateStore = createGatewayStateStore({ statePath: null });
  let forgeState = 'open';
  const prDocument = repo => ({ ...normalizePrId(repo, 1), state: forgeState, headSha: 'head-sha', baseRef: 'main' });
  const adapter = {
    async openPr(repo) { return prDocument(repo); },
    async updatePr(repo, _number, { state }) { forgeState = state; return prDocument(repo); },
    async getPr(repo) { return prDocument(repo); },
  };
  const hub = createGatewayHub({
    stateStore, forumStore: forum, forgeStorePath: ':memory:',
    forgeAdapterRegistry: { getAdapter: () => adapter },
    verifyAuth: async ({ auth }) => ({ ok: true, principal: auth.token, roles: ['gateway-client'] }),
  });
  t.after(async () => { await hub.close(); forum.close(); stateStore.close(); });
  const { port } = await hub.listen();
  const dispatch = async (op, params, principal = 'writer') => (await fetch(`http://127.0.0.1:${port}/api/v1/rpc`, {
    method: 'POST', headers: { Authorization: `Bearer ${principal}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ op, params }),
  })).json();
  const call = async (op, params) => {
    const response = await dispatch(op, params);
    assert.equal(response.ok, true, response.message);
    return response.result;
  };
  const repo = 'github:github.com/example/app';
  hub.forgeStore.upsertRepo({ repoKey: repo });
  hub.stateStore.upsertSession({ sessionId: 'worker', machineId: 'work-node', owner: 'writer' });
  const { threadId } = await call('forum.threads.create', { title: 'Own a PR', mode: 'Autopilot' });
  await call('forum.threads.admitContract', { threadId, activeSessionId: 'worker' });
  hub.stateStore.upsertClaim({
    threadId, sessionId: 'worker', owner: 'writer', resourceKind: 'worktree', resourceId: 'forum-worktree', repo, branch: 'feature',
  }, { forgeBranch: { repoKey: repo, branch: 'feature' } });
  const args = { repo, title: 'Feature', headRef: 'feature', threadId };
  assert.equal((await dispatch('prs.open', args, 'other')).code, 'forbidden');
  assert.equal((await dispatch('prs.open', { ...args, threadId: 'worker' })).code, 'invalid-input');
  const { pr: { prId, threadId: owningThread }, claim } = await call('prs.open', args);
  assert.equal(owningThread, threadId);
  assert.equal(claim.ownerId, threadId);
  const legacyRepo = 'github:github.com/example/other';
  hub.forgeStore.upsertRepo({ repoKey: legacyRepo });
  hub.stateStore.upsertSession({ sessionId: 'standalone', machineId: 'work-node', owner: 'writer' });
  hub.stateStore.upsertClaim({
    sessionId: 'standalone', owner: 'writer', resourceKind: 'worktree', resourceId: 'standalone-worktree', repo: legacyRepo, branch: 'feature',
  }, { forgeBranch: { repoKey: legacyRepo, branch: 'feature' } });
  const { pr: legacyPr } = await call('prs.open', { ...args, repo: legacyRepo, threadId: 'standalone' });
  for (const [filter, expected] of [
    [{ sessionId: 'worker' }, prId],
    [{ sessionId: 'standalone' }, legacyPr.prId],
    [{ threadId }, prId],
  ]) {
    const { prs } = await call('prs.list', { ...filter, state: 'open' });
    assert.deepEqual(prs.map(pr => pr.prId), [expected]);
  }
  const [record] = await call('claims.list', { forumThreadId: threadId });
  assert.equal(record.claimId, claim.claimId);
  assert.equal(record.sessionId, null);
  assert.deepEqual((await call('claims.list', { threadId, ownerKind: 'thread', resourceKind: 'pr' })).map(c => c.claimId), [claim.claimId]);
  assert.deepEqual(await call('claims.list', { sessionId: 'worker', resourceKind: 'pr' }), []);
  assert.equal((await dispatch('claims.transfer', { claimId: claim.claimId, toSessionId: 'worker' })).code, 'invalid-state');
  assert.equal((await dispatch('prs.update', { prId, state: 'closed' }, 'other')).code, 'forbidden');
  await call('sessions.close', { sessionId: 'worker' });
  assert.equal((await call('prs.get', { prId })).claim.ownerId, threadId);
  assert.equal((await call('prs.update', { prId, state: 'closed' })).claim.status, 'settled');
  const reopened = await call('prs.update', { prId, state: 'open' });
  assert.equal(reopened.claim.ownerId, threadId);
  assert.equal(reopened.claim.status, 'active');
  forgeState = 'closed';
  assert.equal((await hub.forgeStore.syncPrBackground(prId)).claim.status, 'settled');
  forgeState = 'open';
  const restored = await hub.forgeStore.syncPrBackground(prId);
  assert.equal(restored.claim.ownerId, threadId);
  assert.equal(restored.claim.status, 'active');
});

test('An empty Forum store cannot restore authority for a marked Session', async t => {
  const stateStore = createGatewayStateStore();
  const original = openForumStore(':memory:');
  const empty = openForumStore(':memory:');
  t.after(() => { original.close(); empty.close(); stateStore.close(); });
  stateStore.upsertHost({ hostId: 'host', machineId: 'host' });
  stateStore.upsertSession({ sessionId: 'worker', machineId: 'host', metadata: { hostId: 'host' } });
  let forum = original;
  const actor = { principal: 'operator', roles: ['admin'] };
  const cp = createControlPlane({
    stateStore, getForumStore: () => forum, listLiveProviders: () => [],
    openHubStream: () => assert.fail('Unverified worker must not contact the Host'),
  });
  const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Recover binding', mode: 'Autopilot' }, actor);
  await callOp(cp, 'forum.threads.admitContract', { threadId, activeSessionId: 'worker' }, actor);
  forum = empty;
  for (const [op, extra] of [
    ['sessions.resume', {}],
    ['sessions.send', { text: 'Proceed' }],
    ['sessions.checkRestoreAuthority', { hostId: 'host' }],
  ]) {
    const result = await cp.dispatch({ op, params: { sessionId: 'worker', ...extra } }, actor);
    assert.equal(result.code, 'forum-unavailable');
  }
  const replacement = await callOp(cp, 'forum.threads.create', { title: 'New Thread', mode: 'Autopilot' }, actor);
  const request = { op: 'forum.threads.admitContract', params: { threadId: replacement.threadId, activeSessionId: 'worker' } };
  assert.equal((await cp.dispatch(request, actor)).code, 'forum-unavailable');
  assert.equal(empty.getWorkerBinding('worker'), null);
  assert.equal(empty.getThread(replacement.threadId).executionStatus, 'unadmitted');
});

test('Rejected admission removes only the marker it published', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  stateStore.upsertHost({ hostId: 'host', machineId: 'host' });
  for (const sessionId of ['ordinary', 'already-marked']) {
    stateStore.upsertSession({ sessionId, machineId: 'host', metadata: { hostId: 'host' } });
  }
  stateStore.markForumBound('already-marked');
  const actor = { principal: 'operator', roles: ['admin'] };
  const cp = createControlPlane({ stateStore, getForumStore: () => forum, listLiveProviders: () => [] });
  const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Validate admission', mode: 'Autopilot' }, actor);
  for (const activeSessionId of ['ordinary', 'already-marked']) {
    const result = await cp.dispatch({
      op: 'forum.threads.admitContract', params: { threadId, activeSessionId, budgetUsd: -1 },
    }, actor);
    assert.equal(result.code, activeSessionId === 'ordinary' ? 'invalid-input' : 'forum-unavailable');
    assert.equal(forum.getWorkerBinding(activeSessionId), null);
  }
  assert.equal(stateStore.getSession('ordinary').forumBound, false);
  assert.equal(stateStore.getSession('already-marked').forumBound, true);
  assert.equal((await callOp(cp, 'sessions.checkRestoreAuthority', { sessionId: 'ordinary', hostId: 'host' }, actor)).allowed, true);
});

test('Venue attachment and provisioning hold the Session lifecycle lock through provider work', async t => {
  for (const op of ['venues.attach', 'venues.provision']) {
    const stateStore = createGatewayStateStore();
    const forum = openForumStore(':memory:');
    t.after(() => { forum.close(); stateStore.close(); });
    stateStore.upsertHost({ hostId: 'host', machineId: 'worker-machine' });
    stateStore.upsertSession({ sessionId: 'worker', machineId: 'worker-machine', metadata: { hostId: 'host' } });
    stateStore.upsertVenueSource({ sourceId: 'source', machineId: 'worker-machine', kind: 'worktree-root', repo: 'org/example' });
    stateStore.upsertVenue({ venueId: 'venue', sourceId: 'source', machineId: 'worker-machine', prefix: 'sample' });
    const { threadId } = forum.createThread({ title: 'Worker with Venue', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
    const connecting = Promise.withResolvers();
    const connected = Promise.withResolvers();
    const cp = createControlPlane({
      stateStore, getForumStore: () => forum,
      listLiveProviders: ({ service }) => ['venue', 'venue-allocator'].includes(service) ? [{ machineId: 'worker-machine' }] : [],
      openHubStream: async () => {
        connecting.resolve();
        return connected.promise;
      },
      onStopActiveWriters: () => false,
    });
    const actor = { principal: 'operator', roles: ['admin'] };
    const params = { sessionId: 'worker', ...(op === 'venues.attach' ? { venueId: 'venue' } : { sourceId: 'source' }) };
    const request = cp.dispatch({ op, params }, actor);
    await Promise.race([connecting.promise, request.then(result => assert.fail(`${op} never opened the provider: ${result.message}`))]);
    const downgrade = cp.dispatch({ op: 'forum.threads.setMode', params: { threadId, mode: 'Plan' } }, actor);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(forum.getThread(threadId).mode, 'Autopilot');
    connected.resolve({ ok: false, code: 'test-provider-unavailable' });
    await request;
    assert.equal((await downgrade).result.thread.mode, 'Plan');
    assert.equal((await cp.dispatch({ op, params }, actor)).code, 'forbidden');
  }
});

test('provisioning and handback use the current Forum Thread and execution revision', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  const actor = { principal: 'operator', roles: ['admin'] };
  const sessionId = 'forum-worker';
  stateStore.upsertSession({ sessionId, machineId: 'machine', owner: actor.principal });
  stateStore.upsertVenueSource({ sourceId: 'source', machineId: 'machine', kind: 'worktree-root' });
  stateStore.upsertThread({ threadId: 'legacy-thread', activeSessionId: sessionId, owner: actor.principal });
  const cp = createControlPlane({ stateStore, getForumStore: () => forum, listLiveProviders: () => [{}],
    openHubStream: localRpcProvider(req => req.op === 'venue.provision'
      ? { ok: true, venueId: 'forum-venue', prefix: 'sample', kind: 'worktree', workspace: join(process.cwd(), 'example-worktree') }
      : { ok: true }) });
  const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Forum worktree', mode: 'Autopilot' }, actor);
  await callOp(cp, 'forum.threads.admitContract', { threadId }, actor);
  const { executionRevision } = await callOp(cp, 'forum.threads.admitContract', { threadId, activeSessionId: sessionId }, actor);
  const { claim } = await callOp(cp, 'venues.provision', { sourceId: 'source', sessionId, prefix: 'sample' }, actor);
  assert.equal(claim.threadId, threadId);
  assert.equal(claim.ownerKind, 'thread');
  assert.equal(stateStore.getThread(threadId).owner, actor.principal);
  assert.equal(stateStore.getThread(threadId).activeSessionId, null);
  assert.deepEqual(stateStore.listClaims({ threadId }).map(c => c.claimId), [claim.claimId]);
  assert.equal(stateStore.listClaims({ threadId: 'legacy-thread' }).length, 0);
  const projection = stateStore.getThread(threadId);
  const snapshot = await callOp(cp, 'observatory.snapshot', {}, actor);
  const projectedSnapshot = snapshot.threads.find(record => record.threadId === threadId);
  assert.equal(projectedSnapshot.activeSessionId, sessionId);
  assert.equal(projectedSnapshot.executionRevision, executionRevision);
  assert.deepEqual(stateStore.getThread(threadId), projection);
  const handback = { threadId, sessionId, expectedRevision: projection.revision, expectedExecutionRevision: executionRevision,
    handback: { summary: 'Review the worktree changes' } };
  const submit = overrides => cp.dispatch({ op: 'threads.handback', params: { ...handback, ...overrides } }, actor);
  assert.equal((await submit({ expectedExecutionRevision: projection.executionRevision })).code, 'conflict');
  assert.equal((await submit({ expectedExecutionRevision: undefined })).code, 'invalid-input');
  const saved = await callOp(cp, 'threads.handback', handback, actor);
  assert.equal(saved.handback.updatedBySessionId, sessionId);
  assert.equal(saved.handback.summary, handback.handback.summary);
  assert.equal((await submit()).code, 'conflict');
});

test('confirmed idle retirement releases the Forum worker lease without settling its custody', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  const actor = { principal: 'operator', roles: ['admin'] };
  const sessionId = 'forum-worker';
  stateStore.upsertHost({ hostId: 'host', machineId: 'machine' });
  stateStore.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', status: 'idle', metadata: { hostId: 'host' } });
  stateStore.upsertSession({ sessionId: 'next-worker', machineId: 'machine' });
  let confirmClose = false;
  const cp = createControlPlane({
    stateStore, getForumStore: () => forum,
    listLiveProviders: () => [{ registrationId: 'host-registration', generation: 1 }],
    openHubStream: localRpcProvider(req => {
      assert.equal(req.op, 'session.close');
      return confirmClose ? { ok: true, sessionId, closed: true, ahpIdle: true, queuedTurns: 0, retirementId: req.retirementId }
        : { ok: false, code: 'session-not-idle', closeRefused: true };
    }),
  });
  const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Forum worktree', mode: 'Autopilot' }, actor);
  const admitted = await callOp(cp, 'forum.threads.admitContract', { threadId, activeSessionId: sessionId }, actor);
  const projection = stateStore.upsertThread({ threadId, metadata: { forumCustodyProjection: true } });
  const claim = stateStore.upsertClaim({ threadId, resourceId: 'worktree', resourceKind: 'worktree', dirtyState: 'dirty' });
  assert.equal(forum.retireWorkerLease({ threadId, sessionId, executionRevision: admitted.executionRevision + 1 }), false);
  const retire = () => callOp(cp, 'sessions.retireIdle', { sessionId, quietBoundary: { ahpIdle: true } }, actor);
  assert.equal((await retire()).retired, false);
  assert.equal(forum.getThread(threadId).activeSessionId, sessionId);
  confirmClose = true;
  const retired = await retire();
  assert.equal(retired.session.status, 'closed');
  assert.deepEqual(retired.preservedThreadClaims.map(record => record.claimId), [claim.claimId]);
  const released = forum.getThread(threadId);
  assert.equal(released.activeSessionId, null);
  assert.deepEqual(released.contract, admitted.contract);
  assert.equal(released.executionRevision, admitted.executionRevision);
  assert.equal(released.custodyRetained, true);
  assert.deepEqual(stateStore.getClaim(claim.claimId), claim);
  const replacement = await callOp(cp, 'forum.threads.admitContract', { threadId, activeSessionId: 'next-worker' }, actor);
  assert.equal(replacement.executionRevision, admitted.executionRevision + 1);
  assert.equal(forum.retireWorkerLease({ threadId, sessionId, executionRevision: admitted.executionRevision }), false);
  assert.equal(forum.getThread(threadId).activeSessionId, 'next-worker');
  const late = await cp.dispatch({ op: 'threads.handback', params: {
    threadId, sessionId, expectedRevision: projection.revision, expectedExecutionRevision: replacement.executionRevision,
    handback: { summary: 'Stale worker' },
  } }, actor);
  assert.equal(late.code, 'forbidden');
  assert.deepEqual(stateStore.getThread(threadId), projection);
});

test('explicit close and forced-close reconciliation release only the confirmed Forum worker lease', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  const actor = { principal: 'operator', roles: ['admin'] };
  let online = true;
  stateStore.upsertHost({ hostId: 'host', machineId: 'machine' });
  const makePlane = () => createControlPlane({
    stateStore, getForumStore: () => forum,
    listLiveProviders: () => online ? [{ registrationId: 'host-registration', generation: 1 }] : [],
    openHubStream: localRpcProvider(req => {
      assert.equal(req.op, 'session.close');
      const binding = forum.getWorkerBinding(req.sessionId);
      assert.equal(forum.getThread(binding.threadId).activeSessionId, req.sessionId);
      return { ok: true, closed: true, sessionId: req.sessionId };
    }),
  });
  for (const force of [false, true]) {
    const sessionId = force ? 'forced-worker' : 'ordinary-worker';
    const nextWorker = `${sessionId}-next`;
    for (const sid of [sessionId, nextWorker]) {
      stateStore.upsertSession({ sessionId: sid, machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
    }
    const { threadId } = await callOp(makePlane(), 'forum.threads.create', { title: 'Forum worktree', mode: 'Autopilot' }, actor);
    const admitted = await callOp(makePlane(), 'forum.threads.admitContract', { threadId, activeSessionId: sessionId }, actor);
    stateStore.upsertThread({ threadId, metadata: { forumCustodyProjection: true } });
    const claim = stateStore.upsertClaim({ threadId, resourceId: `${sessionId}-worktree`, resourceKind: 'worktree', dirtyState: 'dirty' });
    online = !force;
    const first = await callOp(makePlane(), 'sessions.close', { sessionId, ...(force ? { force, reason: 'Host offline' } : {}) }, actor);
    assert.equal(first.hostClosed, !force);
    assert.equal(forum.getThread(threadId).activeSessionId, force ? sessionId : null);
    if (force) {
      online = true;
      assert.equal((await callOp(makePlane(), 'sessions.close', { sessionId }, actor)).hostClosed, true);
    }
    const released = forum.getThread(threadId);
    assert.equal(released.activeSessionId, null);
    assert.equal(released.custodyRetained, true);
    assert.deepEqual(released.contract, admitted.contract);
    assert.deepEqual(stateStore.getClaim(claim.claimId), claim);
    const next = await callOp(makePlane(), 'forum.threads.admitContract', { threadId, activeSessionId: nextWorker }, actor);
    assert.equal(next.executionRevision, admitted.executionRevision + 1);
    await callOp(makePlane(), 'sessions.close', { sessionId }, actor);
    assert.equal(forum.getThread(threadId).activeSessionId, nextWorker);
  }
});

test('closing a Forum worker under a pending writer fence permits a replacement contract', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  const actor = { principal: 'operator', roles: ['admin'] };
  const sessionId = 'fenced-worker';
  stateStore.upsertHost({ hostId: 'host', machineId: 'machine' });
  stateStore.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
  stateStore.upsertSession({ sessionId: 'replacement', machineId: 'machine' });
  const cp = createControlPlane({
    stateStore, getForumStore: () => forum,
    listLiveProviders: () => [{ registrationId: 'host-registration', generation: 1 }],
    openHubStream: localRpcProvider(req => ({ ok: true, sessionId: req.sessionId, closed: true })),
    onStopActiveWriters: () => false,
  });
  const call = (op, params) => callOp(cp, op, params, actor);
  const { threadId } = await call('forum.threads.create', { title: 'Fenced work', mode: 'Autopilot' });
  const admitted = await call('forum.threads.admitContract', { threadId, activeSessionId: sessionId });
  const { thread: fenced } = await call('forum.threads.setMode', { threadId, mode: 'Plan' });
  const lease = { threadId, sessionId, executionRevision: fenced.executionRevision, workerExecutionRevision: admitted.executionRevision };
  assert.equal(fenced.quiescenceState, 'pending-quiescence');
  assert.equal(fenced.activeSessionId, sessionId);
  assert.equal(forum.retireWorkerLease({ ...lease, executionRevision: admitted.executionRevision }), false);
  assert.equal(forum.retireWorkerLease({ ...lease, workerExecutionRevision: fenced.executionRevision }), false);
  assert.equal((await call('sessions.close', { sessionId })).hostClosed, true);
  assert.equal(forum.getThread(threadId).activeSessionId, null);
  assert.equal(forum.getThread(threadId).writerFence, null);
  await call('forum.threads.setMode', { threadId, mode: 'Autopilot' });
  const next = await call('forum.threads.admitContract', { threadId, activeSessionId: 'replacement' });
  assert.equal(next.activeSessionId, 'replacement');
  assert.ok(next.executionRevision > fenced.executionRevision);
  assert.equal(forum.retireWorkerLease(lease), false);
});

test('Inbox backfills Forum work and applies the canonical answer before removing the card', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  const inbox = openRoutinesAndInboxStore(':memory:');
  t.after(() => { inbox.close(); forum.close(); stateStore.close(); });
  const actor = { principal: 'operator', roles: ['admin'] };
  const old = forum.createThread({ threadId: 't'.repeat(128), title: 'Existing Forum work' });
  const existing = await forum.emitSteeringCard({ threadId: old.threadId, ...cardDetails, kind: 'standalone',
    proposalRevision: 1, proposalAction: 'review.apply' });
  let transient = true;
  let applied = 0;
  const control = createControlPlane({
    stateStore, getForumStore: () => forum, getRoutinesStore: () => inbox, listLiveProviders: () => [],
    steeringDecisionHandlers: new Map([['review.apply', {
      resolveRevisions: () => ({ proposalRevision: 1, targetRevisions: {} }),
      commit: ({ answers }) => {
        assert.equal(answers.answers.confirm.value, true);
        if (transient) throw new Error('Temporary decision failure');
        applied++;
        return { accepted: true };
      },
    }]]),
  });
  const rpc = (op, params = {}) => callOp(control, op, params, actor);
  const first = await rpc('inbox.query');
  assert.ok(first.items.some(item => item.threadId === old.threadId && item.kind === 'thread'));
  assert.equal(first.items.find(item => item.cardId === existing.card.cardId).doc.forumQuestions[0].id, 'confirm');
  const created = await rpc('forum.threads.create', { title: 'New Forum work' });
  assert.ok(inbox.queryInbox().items.some(item => item.threadId === created.threadId));
  const next = await rpc('forum.steeringCards.emit', { threadId: created.threadId, ...cardDetails, kind: 'standalone',
    proposalRevision: 1, proposalAction: 'review.apply' });
  assert.ok(inbox.queryInbox().items.some(item => item.cardId === next.card.cardId));
  const cardId = existing.card.cardId;
  const failed = await control.dispatch({ op: 'inbox.answerSteeringCard', params: { cardId, answers: { confirm: true } } }, actor);
  assert.equal(failed.ok, false);
  assert.equal((await rpc('inbox.query', { onlySteeringCards: true })).items.find(item => item.cardId === cardId).doc.forumAnswer, true);
  transient = false;
  assert.equal((await rpc('inbox.answerSteeringCard', { cardId })).applied, true);
  assert.equal(forum.getSteeringCard(cardId).answer.applied, true);
  assert.equal(applied, 1);
  assert.equal((await rpc('inbox.advanceSteeringTriage', { answeredCardId: cardId })).nextCard.cardId, next.card.cardId);
  assert.ok(!inbox.queryInbox().items.some(item => item.cardId === cardId));
});

test('Steering Card listing paginates and answering one card leaves other decisions visible', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  const actor = { principal: 'operator', roles: ['admin'] };
  let failHandoff = true;
  const cp = createControlPlane({
    stateStore, getForumStore: () => forum, listLiveProviders: () => [],
    steeringDecisionHandlers: new Map([['review.apply', {
      resolveRevisions: () => ({ proposalRevision: 1, targetRevisions: {} }),
      commit: ({ answers }) => {
        if (failHandoff && answers.answers.confirm.value === false) throw new Error('Temporary failure');
        return { accepted: true };
      },
    }]]),
  });
  const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Pending decisions' }, actor);
  const emit = () => callOp(cp, 'forum.steeringCards.emit', { threadId, ...cardDetails, kind: 'standalone', proposalAction: 'review.apply' }, actor);
  const emitted = [await emit(), await emit(), await emit()];
  const ids = emitted.map(result => result.card.cardId);
  const first = await callOp(cp, 'forum.steeringCards.list', { threadId, limit: 2, status: 'pending' }, actor);
  assert.deepEqual(first.cards.map(card => card.cardId), ids.slice(0, 2));
  const last = await callOp(cp, 'forum.steeringCards.list', { threadId, limit: 2, cursor: first.nextCursor, status: 'pending' }, actor);
  assert.deepEqual(last.cards.map(card => card.cardId), ids.slice(2));
  assert.equal(last.nextCursor, null);
  const approval = await callOp(cp, 'forum.threads.postInput', {
    threadId, inputType: 'approval', body: 'Proceed with current contract', expectedExecutionRevision: 1, expectedArtifactRevision: 1,
  }, actor);
  assert.equal(approval.thread.conversationStatus, 'awaiting-operator');
  assert.equal((await cp.dispatch({ op: 'forum.steeringCards.list', params: { limit: 101 } }, actor)).code, 'invalid-input');
  const answer = (cardId, confirm) => ({ op: 'forum.steeringCards.answer', params: { cardId, answers: { confirm } } });
  assert.equal((await cp.dispatch(answer(ids[0], true), actor)).result.thread.conversationStatus, 'awaiting-operator');
  assert.equal((await cp.dispatch(answer(ids[1], false), actor)).ok, false);
  assert.equal((await cp.dispatch(answer(ids[2], true), actor)).result.thread.conversationStatus, 'awaiting-operator');
  const waitingHandoff = await callOp(cp, 'forum.threads.postInput', {
    threadId, inputType: 'approval', body: 'Approval is separate from the answer', expectedExecutionRevision: 1, expectedArtifactRevision: 1,
  }, actor);
  assert.equal(waitingHandoff.thread.conversationStatus, 'awaiting-operator');
  failHandoff = false;
  assert.equal((await cp.dispatch(answer(ids[1], false), actor)).result.thread.conversationStatus, 'triaged');
});

test('Steering Card listing limits response bytes even when the row limit is not reached', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { threadId } = forum.createThread({ title: 'Large decision history' });
  const targetRevisions = Object.fromEntries(
    Array.from({ length: 1700 }, (_, i) => [`target-${i}-${'x'.repeat(128)}`, 1]),
  );
  const ids = [];
  for (let i = 0; i < 12; i++) {
    const { card } = await forum.emitSteeringCard({ threadId, ...cardDetails, kind: 'standalone', targetRevisions });
    ids.push(card.cardId);
  }
  const page = forum.listSteeringCards({ threadId, limit: 100 });
  assert.ok(page.nextCursor);
  assert.ok(page.cards.length < ids.length);
  assert.ok(Buffer.byteLength(JSON.stringify(page)) < 2 * 1024 * 1024);
  const next = forum.listSteeringCards({ threadId, limit: 100, cursor: page.nextCursor });
  assert.equal(next.nextCursor, null);
  assert.deepEqual([...page.cards, ...next.cards].map(card => card.cardId), ids);
});

test('Instantiation rolls back using the Host control service and retries only confirmed compensations', async t => {
  const stateStore = createGatewayStateStore();
  t.after(() => stateStore.close());
  stateStore.upsertHost({ hostId: 'host', machineId: 'host', metadata: { controlService: 'host-control' } });
  stateStore.upsertVenueSource({ sourceId: 'source', machineId: 'host' });
  stateStore.upsertVenue({ venueId: 'venue', sourceId: 'source', machineId: 'host', prefix: 'sample' });
  const lifecycle = createHostSessionLifecycle();
  const actor = { principal: 'operator', roles: ['admin'] };
  const operations = [];
  let rejectAttach = true;
  const cp = createControlPlane({
    stateStore, listLiveProviders: () => [{ machineId: 'host' }],
    openHubStream: async route => {
      let onData;
      return { ok: true, stream: {
        onData(fn) { onData = fn; }, onClose() {}, end() {},
        write(chunk) {
          const req = JSON.parse(chunk.toString());
          operations.push([route.service, req.op, req.recreateCompensated]);
          const respond = async () => {
            if (req.op === 'session.create') {
              return await lifecycle.restore(req.sessionId, () => ({ ok: true, sessionId: req.sessionId }), false, req.recreateCompensated === true)
                || { ok: false, code: 'session-suspended' };
            }
            if (req.op === 'session.close') {
              return lifecycle.suspend(req.sessionId, () => ({ ok: true, sessionId: req.sessionId, closed: true }), true);
            }
            if (req.op === 'venue.attach') return { ok: !rejectAttach };
            return { ok: true };
          };
          respond().then(result => onData(Buffer.from(`${JSON.stringify(result)}\n`)));
        },
      } };
    },
  });
  const params = { hostId: 'host', sessionId: 'retry-session', idempotencyKey: 'same-session', venueIds: ['venue'] };
  const failed = await cp.dispatch({ op: 'sessions.instantiate', params }, actor);
  assert.equal(failed.code, 'venue-attach-rejected');
  assert.equal(stateStore.getSession('retry-session').status, 'closed');
  assert.ok(operations.some(([service, op]) => service === 'host-control' && op === 'session.close'));
  rejectAttach = false;
  const retried = await callOp(cp, 'sessions.instantiate', params, actor);
  assert.equal(retried.session.status, 'active');
  assert.equal(retried.attachments[0].status, 'attached');
  assert.deepEqual(operations.filter(([, op]) => op === 'session.create').map(([, , approved]) => approved), [undefined, true]);
  stateStore.upsertSession({
    sessionId: 'ordinary', machineId: 'host', status: 'closed',
    metadata: { hostId: 'host', instantiationFailed: true, cleanupPending: false },
  });
  assert.equal((await cp.dispatch({ op: 'sessions.instantiate', params: { hostId: 'host', sessionId: 'ordinary' } }, actor)).code, 'conflict');
});

test('Forced close retains the interrupted migration target until every Host confirms', async t => {
  const stateStore = createGatewayStateStore();
  const forum = openForumStore(':memory:');
  t.after(() => { forum.close(); stateStore.close(); });
  for (const hostId of ['source', 'target']) stateStore.upsertHost({ hostId, machineId: hostId });
  stateStore.upsertSession({
    sessionId: 'worker', machineId: 'source',
    metadata: { hostId: 'source', pendingMigrationTargetHostId: 'target', migrationStateTransferred: true },
  });
  const { threadId } = forum.createThread({ title: 'Interrupted migration', mode: 'Autopilot' });
  forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
  const confirmed = [];
  let targetAvailable = false;
  const cp = createControlPlane({
    stateStore, getForumStore: () => forum,
    listLiveProviders: ({ machineId }) => machineId === 'target' && !targetAvailable ? []
      : [{ machineId, generation: 1, registrationId: machineId }],
    openHubStream: localRpcProvider((req, route) => {
      confirmed.push(route.machineId);
      return { ok: true, sessionId: req.sessionId, closed: true };
    }),
  });
  const actor = { principal: 'operator', roles: ['admin'] };
  const closed = await callOp(cp, 'sessions.close', { sessionId: 'worker', force: true, reason: 'Interrupted migration' }, actor);
  assert.equal(closed.hostClosed, false);
  assert.equal(closed.session.metadata.pendingMigrationTargetHostId, 'target');
  const downgrade = { threadId, mode: 'Plan' };
  const waiting = await callOp(cp, 'forum.threads.setMode', downgrade, actor);
  assert.equal(waiting.writersStopped, false);
  assert.equal(waiting.thread.activeSessionId, 'worker');
  assert.deepEqual(confirmed, ['source']);
  targetAvailable = true;
  const settled = await callOp(cp, 'forum.threads.setMode', downgrade, actor);
  assert.deepEqual(confirmed, ['source', 'target']);
  assert.equal(settled.writersStopped, true);
  assert.equal(settled.thread.activeSessionId, null);
  assert.equal(settled.thread.custodyRetained, true);
  assert.equal(stateStore.getSession('worker').metadata.pendingMigrationTargetHostId, null);
});

test('Artifact changes fence pending, failed, and queued steering before the worker can continue', async t => {
  for (const phase of ['pending', 'failed-handoff', 'queued']) {
    const stateStore = createGatewayStateStore();
    const forum = openForumStore(':memory:');
    t.after(() => { forum.close(); stateStore.close(); });
    stateStore.upsertHost({ hostId: 'host', machineId: 'host' });
    stateStore.upsertSession({ sessionId: 'worker', machineId: 'host', metadata: { hostId: 'host' } });
    const { threadId } = forum.createThread({ title: phase, mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
    const { card: { cardId } } = await forum.emitSteeringCard({ threadId, ...cardDetails, ...boundCard('worker'), suspendWorkerFn: () => true });
    if (phase !== 'pending') {
      const request = {
        cardId, answers: { confirm: true },
        queueResumeFn: phase === 'queued' ? forum.queueSteeringResume : () => false,
      };
      if (phase === 'queued') await forum.answerSteeringCard(request);
      else await assert.rejects(() => forum.answerSteeringCard(request), { code: 'resume-unavailable' });
    }
    const actor = { principal: 'operator', roles: ['admin'] };
    let hostConfirmed = phase !== 'failed-handoff';
    let stops = 0;
    const cp = createControlPlane({
      stateStore, getForumStore: () => forum,
      listLiveProviders: () => [{ machineId: 'host', generation: 1, registrationId: 'host' }],
      openHubStream: localRpcProvider(req => {
        assert.equal(req.op, 'session.suspend');
        stops += 1;
        assert.equal(forum.getThread(threadId).quiescenceState, 'pending-quiescence');
        return { ok: true, sessionId: req.sessionId, suspended: hostConfirmed };
      }),
    });
    const artifact = {
      threadId, executionRevision: 1, artifactRevision: 1, payload: { summary: 'Updated evidence' },
      bumpArtifactRevision: true, idempotencyKey: 'evidence',
    };
    const updated = await callOp(cp, 'forum.threads.attachArtifact', artifact, actor);
    assert.equal(stops, 1);
    assert.equal(updated.thread.custodyRetained, true);
    assert.equal(updated.thread.executionStatus, phase === 'failed-handoff' ? 'parked' : 'queued');
    assert.equal(forum.getSteeringCard(cardId).handoffPending, false);
    assert.equal(forum.listSteeringResumes().length, 0);
    if (phase !== 'queued') assert.equal(forum.getSteeringCard(cardId).status, 'stale');
    if (phase === 'failed-handoff') {
      const storedAnswer = forum.listInputs(threadId).find(item => item.payload?.cardId === cardId);
      assert.equal(storedAnswer.payload.staleReason, 'artifactRevision-mismatch');
      hostConfirmed = true;
      const retried = await callOp(cp, 'forum.threads.attachArtifact', artifact, actor);
      assert.equal(retried.thread.executionStatus, 'queued');
      assert.equal(retried.thread.activeSessionId, null);
      assert.equal(forum.listAttachments(threadId).length, 1);
      assert.equal(stops, 2);
    }
    const replayed = await callOp(cp, 'forum.threads.attachArtifact', artifact, actor);
    assert.equal(replayed.attachment.attachmentId, updated.attachment.attachmentId);
    assert.equal(replayed.thread.executionStatus, 'queued');
    assert.equal(replayed.thread.quiescenceState, 'quiescent');
    assert.equal(replayed.thread.activeSessionId, null);
    assert.equal(stops, phase === 'failed-handoff' ? 2 : 1);
  }
});

test('Superseding a worker revision retires failed answer handoffs and preserves their history', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  for (const change of ['steer', 'downgrade']) {
    const { threadId } = forum.createThread({ title: change, mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: `worker-${change}` });
    const { card: { cardId } } = await forum.emitSteeringCard({
      threadId, ...cardDetails, ...boundCard(`worker-${change}`), suspendWorkerFn: () => true,
    });
    await assert.rejects(() => forum.answerSteeringCard({
      cardId, answers: { confirm: true }, queueResumeFn: () => false,
    }), { code: 'resume-unavailable' });
    const updated = change === 'steer'
      ? await forum.postInput({ threadId, inputType: 'steer', body: 'Use a new direction', stopActiveWritersFn: () => true })
      : await forum.setThreadMode({ threadId, mode: 'Plan', stopActiveWritersFn: () => true });
    assert.deepEqual(updated.supersededCardIds, [cardId]);
    const card = forum.getSteeringCard(cardId);
    assert.equal(card.status, 'superseded');
    assert.equal(card.handoffPending, false);
    assert.equal(card.answer.applied, false);
    assert.equal(card.answer.staleReason, card.supersededReason);
    const storedAnswer = forum.listInputs(threadId).filter(i => i.payload?.cardId === cardId);
    assert.equal(storedAnswer.length, 1);
    assert.equal(storedAnswer[0].payload.staleReason, card.supersededReason);
    const repeated = await forum.answerSteeringCard({
      cardId, answers: { confirm: true }, queueResumeFn: () => assert.fail('Obsolete answer handoff must not run'),
    });
    assert.equal(repeated.staleReason, card.supersededReason);
    const approval = await forum.postInput({
      threadId, inputType: 'approval', isOperator: true, body: 'Approve the current revision',
      expectedExecutionRevision: updated.thread.executionRevision, expectedArtifactRevision: 1,
    });
    assert.equal(approval.thread.conversationStatus, 'triaged');
  }
});

test('Stale standalone answers clear operator attention only after all cards settle', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { threadId } = forum.createThread({ title: 'Independent execution', mode: 'Autopilot' });
  const admitted = forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
  const emit = () => forum.emitSteeringCard({
    threadId, ...cardDetails, kind: 'standalone', proposalRevision: 1, targetRevisions: { report: 1 },
  });
  const [first, second] = [await emit(), await emit()];
  const answer = cardId => forum.answerSteeringCard({
    cardId, answers: { confirm: true },
    resolveDecisionRevisionsFn: () => ({ proposalRevision: 1, targetRevisions: { report: 2 } }),
    commitDecisionFn: () => assert.fail('Changed targets must not commit'),
  });
  assert.equal((await answer(first.card.cardId)).thread.conversationStatus, 'awaiting-operator');
  const stale = await answer(second.card.cardId);
  assert.equal(stale.staleReason, 'targetRevision-mismatch');
  assert.equal(stale.thread.conversationStatus, 'triaged');
  assert.deepEqual(
    { status: stale.thread.executionStatus, revision: stale.thread.executionRevision, session: stale.thread.activeSessionId },
    { status: admitted.executionStatus, revision: admitted.executionRevision, session: admitted.activeSessionId },
  );
});

test('Padded and canonical card IDs share the answer handoff and deduplication key', async t => {
  const forum = openForumStore(':memory:');
  t.after(() => forum.close());
  const { threadId } = forum.createThread({ title: 'One decision' });
  const { card: { cardId } } = await forum.emitSteeringCard({ threadId, ...cardDetails, kind: 'standalone' });
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const keys = [];
  const answer = (id, idempotencyKey = 'same-answer') => forum.answerSteeringCard({
    cardId: id, idempotencyKey, answers: { confirm: true },
    resolveDecisionRevisionsFn: () => ({ proposalRevision: 1, targetRevisions: {} }),
    commitDecisionFn: async request => {
      keys.push(request.idempotencyKey);
      entered.resolve();
      await release.promise;
      return { accepted: true };
    },
  });
  const first = answer(` ${cardId} `);
  await entered.promise;
  const replay = answer(cardId);
  const concurrent = answer(cardId, 'separate-request');
  release.resolve();
  const [original, repeated, alsoRepeated] = await Promise.all([first, replay, concurrent]);
  assert.equal(original.committed, true);
  assert.equal(repeated.deduplicated, true);
  assert.equal(alsoRepeated.deduplicated, true);
  assert.deepEqual(keys, [cardId]);
  assert.equal(forum.listInputs(threadId).length, 1);
});

describe('Phase 9.1 Forum Threads, Typed Inputs, Execution Contracts, Mode Fencing & Steering Cards', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('Forum Threads enforce Discuss/Plan/Autopilot admission, typed input authority, mode-downgrade fencing & writer quiescence, and deliverable vs custody separation', async () => {
    const forum = openForumStore(':memory:');
    try {
      // 1. Default mode is Discuss; admitting an execution contract in Discuss MUST be rejected!
      const thr = forum.createThread({ title: 'Explore queue architecture', initialBody: 'Rough idea for queue.' });
      assert.equal(thr.mode, 'Discuss');
      assert.equal(thr.executionStatus, 'unadmitted');
      assert.throws(() => forum.admitExecutionContract({ threadId: thr.threadId }), /Discuss mode/iu);

      // 2. External evidence CANNOT promote execution mode; plain reply cannot grant operator authority!
      await assert.rejects(() => forum.postInput({
        threadId: thr.threadId,
        inputType: 'external-evidence',
        payload: { promoteMode: 'Autopilot' },
      }), /cannot promote/iu);
      await assert.rejects(() => forum.postInput({
        threadId: thr.threadId,
        inputType: 'approval',
        isOperator: false,
        body: 'approve',
      }), /operator\/admin/iu);

      // 3. Promote to Autopilot & admit versioned execution contract
      await forum.setThreadMode({ threadId: thr.threadId, mode: 'Autopilot' });
      const admitted = forum.admitExecutionContract({
        threadId: thr.threadId,
        exitCriteria: [{ kind: 'ci-pass' }],
        budgetUsd: 10,
        activeSessionId: 'sess-a1',
      });
      assert.equal(admitted.executionStatus, 'running');
      assert.equal(admitted.executionRevision, 1);

      // 4. Emit worker-blocking Steering Card bound to executionRevision=1
      let suspendedSess = null;
      const emitted = await forum.emitSteeringCard({
        threadId: thr.threadId,
        ...boundCard('sess-a1'),
        kind: 'worker-blocking',
        title: 'Choose storage strategy',
        contextBrief: 'Need operator choice before writing migrations.',
        questions: [{
          id: 'db',
          type: 'single-select',
          prompt: 'Which backend?',
          options: [{ value: 'pg', label: 'PostgreSQL' }, { value: 'sqlite', label: 'SQLite' }],
          recommendedDefault: 'pg',
        }],
        suspendWorkerFn: async ({ sessionId }) => { suspendedSess = sessionId; return { stopped: true }; },
      });
      assert.equal(suspendedSess, 'sess-a1');
      assert.equal(emitted.thread.executionStatus, 'blocked-on-steer');

      // 5. Mode downgrade (Autopilot -> Plan) increments executionRevision, supersedes pending card,
      //    stops active writers, and retains custody if writer host is temporarily unreachable!
      let stopCalled = false;
      const downgraded = await forum.setThreadMode({
        threadId: thr.threadId,
        mode: 'Plan',
        stopActiveWritersFn: async () => {
          stopCalled = true;
          return { stopped: false, detail: 'venue host temporarily unreachable' };
        },
      });
      assert.equal(stopCalled, true);
      assert.equal(downgraded.downgraded, true);
      assert.equal(downgraded.thread.executionRevision, 2);
      assert.deepEqual(downgraded.supersededCardIds, [emitted.card.cardId]);
      assert.equal(downgraded.writersStopped, false);
      assert.equal(downgraded.thread.quiescenceState, 'pending-quiescence');
      assert.equal(downgraded.thread.custodyRetained, true);

      // 6. Late answer to superseded worker-blocking Steering Card records visibly in Thread history
      //    WITHOUT resuming work under old permissions!
      let resumedCalled = false;
      const staleAns = await forum.answerSteeringCard({
        cardId: emitted.card.cardId,
        answers: { db: 'pg' },
        queueResumeFn: async () => { resumedCalled = true; },
      });
      assert.equal(staleAns.applied, false);
      assert.equal(staleAns.resumed, false);
      assert.equal(resumedCalled, false);
      assert.equal(staleAns.card.status, 'stale');
      assert.ok(forum.listInputs(thr.threadId).some(i => i.payload?.cardId === emitted.card.cardId));

      // Stopping the worker does not settle its retained resource custody.
      const quiescent = await forum.setThreadMode({
        threadId: thr.threadId, mode: 'Plan', stopActiveWritersFn: () => ({ stopped: true }),
      });
      assert.equal(quiescent.thread.quiescenceState, 'quiescent');
      const ver = forum.recordDeliverableVerification({
        threadId: thr.threadId,
        executionRevision: downgraded.thread.executionRevision,
        artifactRevision: downgraded.thread.artifactRevision,
      });
      assert.equal(ver.deliverableVerified, true);
      assert.equal(ver.custodyUnresolved, true);
      assert.equal(ver.conversationStatus, 'awaiting-operator');

      // Plain reply after verified execution NEVER reopens executionStatus!
      const postReply = await forum.postInput({ threadId: thr.threadId, inputType: 'reply', body: 'Thanks!' });
      assert.equal(postReply.thread.executionStatus, 'verified');
    } finally {
      forum.close();
    }
  });

  test('[os-boundary] source-side Execution Attachment sanitization strips raw tool payloads/credentials and stores in Tier 2 CAS Object Store', () => {
    const dir = makeTmp('p91-art-');
    const artStore = openArtifactStore(join(dir, 'artifacts'));
    const forum = openForumStore(':memory:');
    try {
      const fakeBearer = ['Bear', 'er ', 'tok_live_secret_987654321'].join('');
      const fakePath = ['C:', '\\', 'Users', '\\', 'devuser', '\\', 'private-repo'].join('');
      const keyDelimiter = kind => [`-----${kind}`, 'PRIVATE KEY-----'].join(' ');
      const longKey = `${'x'.repeat(1950)}${keyDelimiter('BEGIN')}\n${'key-body'.repeat(30)}\n${keyDelimiter('END')}`;
      const credentialNotes = [
        ['sk', 'abcdefghijklmnop'].join('-'),
        ['xoxb', 'scope123456'].join('-'),
        'https://sample:credential@example.org/query?token=query-value',
        'password="example password phrase"',
        String.raw`\/home\/private-user\/work`,
      ];
      const san = sanitizeExecutionAttachment({
        summary: `Investigated auth using ${fakeBearer} at ${fakePath}`,
        notes: [`Checked ${fakePath}`],
        toolArguments: { cmd: 'cat /etc/passwd' },
        toolOutput: 'raw stdout dump',
        env: { SECRET_KEY: 'top-secret' },
        rawTranscript: 'full raw transcript',
        turnCount: 4,
        toolCallCount: 7,
      });
      assert.equal(san.redacted, true);
      assert.ok(san.strippedFields.includes('toolArguments'));
      assert.ok(san.strippedFields.includes('toolOutput'));
      assert.ok(san.strippedFields.includes('env'));
      assert.ok(!san.summary.includes('tok_live_secret_987654321'));
      assert.ok(!san.summary.includes('devuser'));
      assert.equal(san.toolArguments, undefined);

      const thr = forum.createThread({ title: 'Sanitized attachment check', mode: 'Plan' });
      const res = forum.attachSanitizedExecutionArtifact({
        threadId: thr.threadId,
        executionRevision: thr.executionRevision,
        artifactRevision: thr.artifactRevision,
        payload: {
          summary: longKey,
          notes: [...credentialNotes, 'y'.repeat(65_537)],
          model: fakeBearer,
          toolOutput: 'should-be-stripped',
          turnCount: 2,
        },
        artifactStore: artStore,
        bumpArtifactRevision: true,
        statusChip: 'Active: worker attached brief',
      });
      assert.equal(res.attachment.storedInTier2, true);
      assert.equal(res.attachment.artifactRevision, 1);
      assert.equal(res.thread.artifactRevision, 2);
      assert.equal(res.thread.statusChip, 'Active: worker attached brief');
      const storedObj = artStore.get(res.attachment.sha256, { scopeKey: `forum/${thr.threadId}` });
      assert.ok(storedObj);
      assert.equal(artStore.get(res.attachment.sha256, { scopeKey: 'forum/other-thread' }), null);
      const text = storedObj.data.toString('utf8');
      assert.ok(!text.includes('tok_live_secret_987654321'));
      assert.ok(!text.includes('should-be-stripped'));
      assert.doesNotMatch(text, /key-body|PRIVATE KEY|abcdefghijklmnop|scope123456|sample:credential|query-value|example password phrase|private-user/u);
      assert.match(text, /OMITTED:EXCERPT_EXCEEDS_INSPECTION_BOUND/u);
      assert.equal(res.attachment.sanitized.model, null);
      assert.equal(sanitizeExecutionAttachment({ model: 'provider/model-1' }).model, 'provider/model-1');
      assert.equal(sanitizeExecutionAttachment({ model: fakePath }).model, null);
    } finally {
      forum.close();
      artStore.close();
    }
  });

  test('Steer parks the new revision until confirmed; an older stop cannot clear a newer worker', async t => {
    const forum = openForumStore(':memory:');
    t.after(() => forum.close());
    const { threadId } = forum.createThread({ title: 'Writer fence', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker-old' });
    const first = { threadId, inputType: 'steer', body: 'Use the new design.', idempotencyKey: 'steer-1' };
    const pending = await forum.postInput({ ...first, stopActiveWritersFn: () => ({ stopped: true, hostSuspended: false }) });
    assert.equal(pending.writersStopped, false);
    assert.equal(pending.thread.executionStatus, 'parked');
    assert.equal(pending.thread.activeSessionId, 'worker-old');
    assert.throws(() => forum.admitExecutionContract({ threadId, activeSessionId: 'worker-new' }), { code: 'conflict' });
    const fenced = await forum.postInput({ ...first, stopActiveWritersFn: () => ({ stopped: true }) });
    assert.equal(fenced.input.inputId, pending.input.inputId);
    assert.equal(fenced.thread.executionRevision, 2);
    assert.equal(fenced.thread.executionStatus, 'queued');
    assert.equal(fenced.thread.activeSessionId, null);
    assert.equal(forum.listInputs(threadId).length, 1);
    await assert.rejects(() => forum.postInput({ ...first, body: 'Different instructions' }), { code: 'conflict' });

    forum.admitExecutionContract({ threadId, activeSessionId: 'worker-next' });
    const began = Promise.withResolvers();
    const finish = Promise.withResolvers();
    const slowStop = forum.setThreadMode({
      threadId, mode: 'Plan', stopActiveWritersFn: () => { began.resolve(); return finish.promise; },
    });
    await began.promise;
    await forum.setThreadMode({ threadId, mode: 'Autopilot', stopActiveWritersFn: () => true });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker-current' });
    finish.resolve(true);
    const late = await slowStop;
    assert.equal(late.thread.activeSessionId, 'worker-current');
    assert.equal(late.thread.mode, 'Autopilot');
    assert.equal(late.writersStopped, false);
  });

  test('[os-boundary] verification and attachments bind both revisions; mutation retries survive reopening the store', async t => {
    const path = join(makeTmp('forum-retry-'), 'forum.sqlite');
    let forum = openForumStore(path);
    t.after(() => forum.close());
    const create = { title: 'Verify the attachment', mode: 'Plan', idempotencyKey: 'create-1' };
    const { threadId } = forum.createThread(create);
    const admit = { threadId, idempotencyKey: 'admit-1' };
    const admitted = forum.admitExecutionContract(admit);
    const revision = { threadId, executionRevision: 1, artifactRevision: 1 };
    const attach = { ...revision, payload: { summary: 'Updated brief' }, bumpArtifactRevision: true, idempotencyKey: 'attach-1' };
    const before = forum.attachSanitizedExecutionArtifact(attach);
    forum.close();
    forum = openForumStore(path);
    assert.equal(forum.createThread(create).threadId, threadId);
    assert.deepEqual(forum.admitExecutionContract(admit), admitted);
    assert.deepEqual(forum.attachSanitizedExecutionArtifact(attach), before);
    assert.equal(forum.listAttachments(threadId).length, 1);
    assert.throws(() => forum.recordDeliverableVerification({ threadId, executionRevision: 1 }), { code: 'invalid-input' });
    assert.throws(() => forum.recordDeliverableVerification(revision), { code: 'stale-revision' });
    assert.throws(() => forum.attachSanitizedExecutionArtifact({ ...attach, idempotencyKey: 'stale' }), { code: 'stale-revision' });
    const verified = forum.recordDeliverableVerification({ ...revision, artifactRevision: 2, openCustodyCount: 1 });
    assert.equal(verified.deliverableVerified, true);
    assert.equal(verified.custodyUnresolved, true);
    const readmitted = forum.admitExecutionContract({ threadId });
    assert.equal(readmitted.executionRevision, 2);
    assert.equal(readmitted.deliverableVerified, false);
    assert.equal(readmitted.custodyUnresolved, true);
    assert.throws(() => forum.attachSanitizedExecutionArtifact({ ...attach, artifactRevision: 2, idempotencyKey: 'old-worker' }), { code: 'stale-revision' });
  });

  test('[os-boundary] Hub retries unconfirmed suspension and persists one eligible worker resume', async () => {
    const statePath = join(makeTmp('forum-hub-'), 'state.json');
    const stateStore = createGatewayStateStore({ statePath });
    const hub = createGatewayHub({
      stateStore, closeStateStore: true,
      verifyAuth: createStaticTokenVerifier({
        'test-token': { principal: 'operator', roles: ['admin'] },
        'limited-token': { principal: 'restricted-operator', roles: ['admin'], allowedMachines: ['operator-device'] },
      }),
    });
    assert.equal(hub.forumStore.dbPath, `${statePath}.forum.sqlite`);
    const addr = await hub.listen(0, '127.0.0.1');
    const connector = createGatewayConnector({
      machineId: 'worker-host', endpoints: [`ws://127.0.0.1:${addr.port}/gw`], auth: { scheme: 'bearer', token: 'test-token' },
    });
    const limited = createGatewayConnector({
      machineId: 'operator-device', endpoints: [`ws://127.0.0.1:${addr.port}/gw`], auth: { scheme: 'bearer', token: 'limited-token' },
    });
    let cardId;
    let fencedThreadId;
    try {
      await connector.start();
      const ctrl = createGatewayControlClient({ connector });
      assert.ok(CONTROL_OPERATIONS.some(o => o.op === 'forum.steeringCards.emit' && o.mcpName === 'forum_emit_steering_card'));
      await ctrl.call('hosts.upsert', { hostId: 'worker-host', machineId: 'worker-host', service: 'ahp-host', harnessMode: 'checkout-free' });
      for (const sessionId of ['worker-card', 'worker-mode']) {
        stateStore.upsertSession({
          sessionId, machineId: 'worker-host', provider: 'ahp', status: 'active', owner: 'operator',
          metadata: { hostId: 'worker-host', suspendedHostConfirmed: true },
        });
      }
      const { threadId } = await ctrl.call('forum.threads.create', { title: 'Run with steering', mode: 'Autopilot' });
      const cardRequest = { threadId, ...cardDetails, ...boundCard('worker-card') };
      await assert.rejects(() => ctrl.call('forum.steeringCards.emit', cardRequest), { code: 'conflict' });
      await ctrl.call('forum.threads.admitContract', { threadId, activeSessionId: 'worker-card' });
      await assert.rejects(() => ctrl.call('forum.steeringCards.emit', { threadId, ...cardDetails }), { code: 'invalid-input' });
      await assert.rejects(() => ctrl.call('forum.steeringCards.emit', { ...cardRequest, expectedArtifactRevision: 2 }), { code: 'stale-revision' });
      await assert.rejects(() => ctrl.call('forum.steeringCards.emit', { ...cardRequest, sessionId: 'worker-mode' }), { code: 'conflict' });
      const emitted = await ctrl.call('forum.steeringCards.emit', cardRequest);
      cardId = emitted.card.cardId;
      assert.equal(emitted.workerSuspended, false);
      const worker = { principal: 'operator', machineId: 'worker-host', roles: ['user'] };
      const reportedStatus = dispatchStateRpc(stateStore, {
        op: 'sessions.updateStatus',
        params: { sessionId: 'worker-card', status: 'suspended', metadata: { suspendedHostConfirmed: true } },
      }, worker);
      assert.equal(reportedStatus.ok, true);
      const withoutHost = await ctrl.call('forum.steeringCards.emit', cardRequest);
      assert.equal(withoutHost.workerSuspended, false);
      assert.equal(withoutHost.card.cardId, cardId);
      const answer = { cardId, answers: { confirm: true }, idempotencyKey: 'answer-1' };
      await assert.rejects(() => ctrl.call('forum.steeringCards.answer', answer), { code: 'suspend-unconfirmed' });

      const modeThread = await ctrl.call('forum.threads.create', { title: 'Stop the writer', mode: 'Autopilot' });
      fencedThreadId = modeThread.threadId;
      await ctrl.call('forum.threads.admitContract', { threadId: modeThread.threadId, activeSessionId: 'worker-mode' });
      const downgrade = { threadId: modeThread.threadId, mode: 'Plan' };
      const pending = await ctrl.call('forum.threads.setMode', downgrade);
      assert.equal(pending.writersStopped, false);
      assert.equal(pending.thread.activeSessionId, 'worker-mode');

      const stopped = [];
      await connector.registerProvider({
        service: 'ahp-host', role: 'provider', generation: 1, capabilities: ['ahp/1.0'],
        async onStream(stream) {
          stream.onData(chunk => {
            const { op, sessionId } = JSON.parse(chunk.toString());
            if (op === 'session.close') {
              stream.write(Buffer.from(`${JSON.stringify({ ok: true, closed: true, sessionId })}\n`));
              return;
            }
            assert.equal(op, 'session.suspend');
            stopped.push(sessionId);
            stream.write(Buffer.from(`${JSON.stringify({ ok: true, suspended: true, sessionId })}\n`));
          });
          return { ok: true };
        },
      });
      const retried = await ctrl.call('forum.steeringCards.emit', cardRequest);
      assert.equal(retried.card.cardId, cardId);
      assert.equal(retried.workerSuspended, true);
      const quiescent = await ctrl.call('forum.threads.setMode', downgrade);
      assert.equal(quiescent.writersStopped, true);
      assert.equal(quiescent.thread.activeSessionId, null);
      assert.equal(quiescent.thread.executionRevision, pending.thread.executionRevision);
      await assert.rejects(() => ctrl.call('sessions.resume', { sessionId: 'worker-mode', reattachVenues: false }), { code: 'forbidden' });
      await assert.rejects(() => ctrl.call('venues.attach', { sessionId: 'worker-mode', venueId: 'work-venue' }), { code: 'forbidden' });
      assert.equal(stateStore.getSession('worker-mode').status, 'suspended');
      const terminal = await ctrl.call('forum.threads.create', { title: 'Closed worker', mode: 'Autopilot' });
      stateStore.upsertSession({
        sessionId: 'worker-terminal', machineId: 'worker-host', provider: 'ahp', status: 'active', owner: 'operator',
        metadata: { hostId: 'worker-host' },
      });
      await ctrl.call('forum.threads.admitContract', { threadId: terminal.threadId, activeSessionId: 'worker-terminal' });
      stateStore.upsertThread({ threadId: terminal.threadId, metadata: { forumCustodyProjection: true } });
      stateStore.upsertClaim({ threadId: terminal.threadId, resourceId: 'terminal-worktree', resourceKind: 'worktree', dirtyState: 'dirty' });
      await ctrl.call('sessions.close', { sessionId: 'worker-terminal' });
      const closedFence = await ctrl.call('forum.threads.setMode', { threadId: terminal.threadId, mode: 'Plan' });
      assert.equal(closedFence.writersStopped, true);
      assert.equal(closedFence.thread.activeSessionId, null);
      assert.equal(closedFence.thread.custodyRetained, true);
      assert.equal((await ctrl.call('forum.steeringCards.emit', cardRequest)).workerSuspended, true);
      const stoppedAgain = await ctrl.call('sessions.stop', { sessionId: 'worker-card' });
      assert.equal(stoppedAgain.deduplicated, true);
      assert.equal(stoppedAgain.hostSuspended, true);
      assert.deepEqual(stopped, ['worker-card', 'worker-mode']);
      stateStore.upsertSession({
        sessionId: 'worker-mode', machineId: 'worker-host', status: 'suspended', generation: 2,
      });
      assert.equal((await ctrl.call('sessions.stop', { sessionId: 'worker-mode' })).hostSuspended, false);

      stateStore.updateSessionStatus('worker-card', { status: 'active' });
      await assert.rejects(() => ctrl.call('forum.steeringCards.answer', answer), { code: 'suspend-unconfirmed' });
      assert.equal(hub.forumStore.listSteeringResumes().length, 0);
      const resuspended = await ctrl.call('forum.steeringCards.emit', cardRequest);
      assert.equal(resuspended.card.cardId, cardId);
      assert.equal(resuspended.workerSuspended, true);
      stateStore.upsertHost({ hostId: 'worker-host', machineId: 'worker-host', service: 'ahp-host', harnessMode: 'checkout-free' });
      await assert.rejects(() => ctrl.call('forum.steeringCards.answer', answer), { code: 'suspend-unconfirmed' });
      assert.equal((await ctrl.call('forum.steeringCards.emit', cardRequest)).workerSuspended, true);
      await limited.start();
      const restrictedCtrl = createGatewayControlClient({ connector: limited });
      await assert.rejects(() => restrictedCtrl.call('forum.steeringCards.answer', answer), { code: 'forbidden' });
      assert.equal(hub.forumStore.getSteeringCard(cardId).answer, null);
      const ans = await ctrl.call('inbox.answerSteeringCard', answer);
      assert.equal(ans.applied, true);
      assert.equal(ans.resumed, true);
      assert.ok(!(await ctrl.call('inbox.query', { onlySteeringCards: true })).items.some(item => item.cardId === cardId));
      assert.equal((await ctrl.call('forum.steeringCards.answer', answer)).deduplicated, true);
      assert.equal(hub.forumStore.listInputs(threadId).length, 1);

    } finally {
      await limited.close();
      await connector.close();
      await hub.close();
    }
    const reopened = openForumStore(`${statePath}.forum.sqlite`);
    try {
      assert.deepEqual(reopened.getWorkerBinding('worker-mode'), {
        threadId: fencedThreadId, executionRevision: 1, mode: 'Autopilot',
      });
      const [resume] = reopened.listSteeringResumes();
      assert.equal(reopened.listSteeringResumes().length, 1);
      assert.equal(resume.cardId, cardId);
      assert.equal(resume.sessionId, 'worker-card');
      assert.deepEqual(resume.answers.answers.confirm, { value: true });
      const bumped = reopened.attachSanitizedExecutionArtifact({
        threadId: resume.threadId, executionRevision: resume.executionRevision, artifactRevision: resume.artifactRevision,
        payload: { summary: 'Updated evidence' }, bumpArtifactRevision: true,
      });
      assert.equal(bumped.thread.executionStatus, 'parked');
      assert.equal(bumped.thread.quiescenceState, 'pending-quiescence');
      assert.equal(bumped.thread.activeSessionId, resume.sessionId);
      assert.equal(reopened.acknowledgeSteeringResume(cardId), false);
      assert.deepEqual(reopened.listSteeringResumes(), []);
      const recovered = await reopened.setThreadMode({
        threadId: resume.threadId, mode: bumped.thread.mode, stopActiveWritersFn: () => true,
      });
      assert.equal(recovered.thread.executionStatus, 'queued');
      assert.equal(recovered.thread.activeSessionId, null);
      assert.equal(recovered.thread.artifactRevision, 2);
    } finally {
      reopened.close();
    }
  });

  test('[os-boundary] Gateway state backup RPC and restore preserve Forum answers and resume requests', async t => {
    const statePath = join(makeTmp('forum-backup-'), 'state.json');
    const stateStore = createGatewayStateStore({ statePath });
    const hub = createGatewayHub({
      stateStore, closeStateStore: true, forumStorePath: join(makeTmp('forum-custom-'), 'forum.sqlite'),
      verifyAuth: createStaticTokenVerifier({ 'test-token': { principal: 'operator', roles: ['admin'] } }),
    });
    const address = await hub.listen(0, '127.0.0.1');
    const connector = createGatewayConnector({
      machineId: 'operator', endpoints: [`ws://127.0.0.1:${address.port}/gw`], auth: { scheme: 'bearer', token: 'test-token' },
    });
    const backupClient = createGatewayStateClient({ connector });
    t.after(async () => { backupClient.close(); await connector.close(); await hub.close(); });
    await connector.start();
    const forum = hub.forumStore;
    stateStore.upsertSession({ sessionId: 'worker', machineId: 'host', provider: 'ahp', status: 'suspended' });
    const { threadId } = forum.createThread({ title: 'Back up the steering answer', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
    const { card: { cardId } } = await forum.emitSteeringCard({ threadId, ...cardDetails, ...boundCard('worker'), suspendWorkerFn: () => true });
    await forum.answerSteeringCard({ cardId, answers: { confirm: true }, queueResumeFn: forum.queueSteeringResume });
    const backup = await backupClient.createBackup('forum');
    assert.equal(backup.forumBackupPath, `${backup.backupPath}.forum.sqlite`);
    const incomplete = join(makeTmp('forum-incomplete-'), 'backup.json');
    copyFileSync(backup.backupPath, incomplete);
    const restoredStatePath = join(makeTmp('forum-restored-'), 'state.json');
    assert.throws(() => restoreGatewayStateBackup({ backupPath: incomplete, statePath: restoredStatePath }), { code: 'incomplete-backup' });
    const restoreOpts = { backupPath: backup.backupPath, statePath: restoredStatePath };
    const restoredForumPath = `${restoredStatePath}.forum.sqlite`;
    const journalPath = `${restoredForumPath}-journal`;
    writeFileSync(journalPath, 'Leftover rollback journal');
    assert.throws(() => restoreGatewayStateBackup(restoreOpts), { code: 'conflict' });
    assert.equal(existsSync(restoredStatePath), false);
    assert.equal(existsSync(restoredForumPath), false);
    assert.equal(readFileSync(journalPath, 'utf8'), 'Leftover rollback journal');
    rmSync(journalPath);
    const restored = restoreGatewayStateBackup(restoreOpts);
    assert.throws(() => restoreGatewayStateBackup(restoreOpts), { code: 'conflict' });
    const restoredState = createGatewayStateStore({ statePath: restoredStatePath });
    const restoredForum = openForumStore(restored.forumStorePath);
    t.after(() => { restoredForum.close(); restoredState.close(); });
    assert.equal(restoredState.getSession('worker').status, 'suspended');
    assert.equal(restoredForum.getSteeringCard(cardId).answer.applied, true);
    assert.equal(restoredForum.listSteeringResumes()[0].cardId, cardId);
  });

  test('Failed resume handoff retries the durable original answer and rechecks revisions', async t => {
    const forum = openForumStore(':memory:');
    t.after(() => forum.close());
    const { threadId } = forum.createThread({ title: 'Retry the handoff', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker-1' });
    const { card: { cardId } } = await forum.emitSteeringCard({ threadId, ...cardDetails, ...boundCard('worker-1'), suspendWorkerFn: () => true });
    const request = { cardId, answers: { confirm: true } };
    await assert.rejects(() => forum.answerSteeringCard(request), { code: 'resume-unavailable' });
    assert.equal(forum.getSteeringCard(cardId).answer, null);
    await assert.rejects(() => forum.answerSteeringCard({ ...request, queueResumeFn: () => false }), { code: 'resume-unavailable' });
    assert.equal(forum.getSteeringCard(cardId).answer.applied, false);
    assert.equal(forum.getThread(threadId).executionStatus, 'blocked-on-steer');
    const retried = await forum.answerSteeringCard({
      ...request, answers: { confirm: false },
      queueResumeFn: handoff => {
        assert.equal(handoff.idempotencyKey, cardId);
        assert.deepEqual(handoff.answers.answers.confirm, { value: true });
        return { accepted: true };
      },
    });
    assert.equal(retried.resumed, true);
    assert.equal(forum.listInputs(threadId).length, 1);
    assert.equal(forum.listInputs(threadId)[0].payload.applied, true);

    const next = forum.createThread({ title: 'Reject a stale handoff', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId: next.threadId, activeSessionId: 'worker-2' });
    const card = await forum.emitSteeringCard({ threadId: next.threadId, ...cardDetails, ...boundCard('worker-2'), suspendWorkerFn: () => true });
    const nextAnswer = { ...request, cardId: card.card.cardId };
    await assert.rejects(() => forum.answerSteeringCard({ ...nextAnswer, queueResumeFn: () => false }), { code: 'resume-unavailable' });
    forum.attachSanitizedExecutionArtifact({
      threadId: next.threadId, executionRevision: 1, artifactRevision: 1,
      payload: { summary: 'Updated constraints' }, bumpArtifactRevision: true,
    });
    const stale = await forum.answerSteeringCard({ ...nextAnswer, queueResumeFn: () => assert.fail('Stale work must not resume') });
    assert.equal(stale.applied, false);
    assert.equal(stale.staleReason, 'artifactRevision-mismatch');
    assert.equal(forum.listInputs(next.threadId).length, 1);
  });

  test('Approval inputs require both current revisions; admission rejects non-runnable sessions', async t => {
    const stateStore = createGatewayStateStore();
    const forum = openForumStore(':memory:');
    t.after(() => { forum.close(); stateStore.close(); });
    const cp = createControlPlane({ stateStore, listLiveProviders: () => [], getForumStore: () => forum });
    const actor = { principal: 'operator', roles: ['admin'] };
    const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Current approval', mode: 'Autopilot' }, actor);
    const statusChange = (op, params) => cp.dispatch({ op, params }, actor);
    const approval = { threadId, inputType: 'approval', body: 'Proceed' };
    for (const [bindings, code] of [
      [{}, 'invalid-input'],
      [{ expectedExecutionRevision: 1 }, 'invalid-input'],
      [{ expectedExecutionRevision: 1, expectedArtifactRevision: 2 }, 'stale-revision'],
    ]) {
      assert.equal((await statusChange('forum.threads.postInput', { ...approval, ...bindings })).code, code);
    }
    const accepted = await callOp(cp, 'forum.threads.postInput', { ...approval, expectedExecutionRevision: 1, expectedArtifactRevision: 1 }, actor);
    assert.equal(accepted.input.executionRevision, 1);
    assert.equal(forum.listInputs(threadId).length, 1);
    for (const status of ['closed', 'suspended', 'draining', 'starting']) {
      stateStore.upsertSession({ sessionId: 'worker', machineId: 'worker-host', owner: 'operator', status });
      assert.equal((await statusChange('forum.threads.admitContract', { threadId, activeSessionId: 'worker' })).code, 'conflict');
    }
    stateStore.updateSessionStatus('worker', { status: 'idle' });
    assert.equal((await callOp(cp, 'forum.threads.admitContract', { threadId, activeSessionId: 'worker' }, actor)).executionStatus, 'running');
    const plan = await callOp(cp, 'forum.threads.create', { title: 'Read-only plan', mode: 'Plan' }, actor);
    stateStore.upsertSession({ sessionId: 'writable', machineId: 'worker-host', owner: 'operator', status: 'active', metadata: { readOnly: true } });
    assert.equal((await statusChange('forum.threads.admitContract', { threadId: plan.threadId, activeSessionId: 'writable' })).code, 'forbidden');
    assert.equal((await statusChange('forum.threads.admitContract', { threadId: plan.threadId, venuePolicy: { readOnly: false } })).code, 'forbidden');
    const readOnly = await callOp(cp, 'forum.threads.admitContract', { threadId: plan.threadId }, actor);
    assert.equal(readOnly.executionStatus, 'queued');
    assert.equal(readOnly.contract.readOnly, true);
  });

  test('Required Steering Card answers must remain non-empty after normalization', async t => {
    const forum = openForumStore(':memory:');
    t.after(() => forum.close());
    const { threadId } = forum.createThread({ title: 'Required decisions', mode: 'Autopilot' });
    forum.admitExecutionContract({ threadId, activeSessionId: 'worker' });
    const { card: { cardId } } = await forum.emitSteeringCard({
      threadId, ...cardDetails, ...boundCard('worker'), suspendWorkerFn: () => true,
      questions: [
        { id: 'text', type: 'text', prompt: 'Describe the change' },
        { id: 'choices', type: 'multi-select', prompt: 'Choose the environments', options: ['test'] },
      ],
    });
    for (const answers of [{ text: ' ', choices: ['test'] }, { text: 'Ready', choices: [] }, { text: 'Ready', choices: [' '] }]) {
      await assert.rejects(() => forum.answerSteeringCard({
        cardId, answers, queueResumeFn: () => assert.fail('Empty answers must not resume workers'),
      }), { code: 'invalid-input' });
    }
    assert.equal(forum.getSteeringCard(cardId).answer, null);
    const accepted = await forum.answerSteeringCard({ cardId, answers: { text: ' Ready ', choices: [' test '] }, queueResumeFn: () => true });
    assert.equal(accepted.applied, true);
  });

  test('Only one Thread can bind a Session, including during pending quiescence', async t => {
    const forum = openForumStore(':memory:');
    t.after(() => forum.close());
    const first = forum.createThread({ title: 'First contract', mode: 'Autopilot' });
    const second = forum.createThread({ title: 'Second contract', mode: 'Autopilot' });
    const admitSecond = () => forum.admitExecutionContract({ threadId: second.threadId, activeSessionId: 'worker' });
    forum.admitExecutionContract({ threadId: first.threadId, activeSessionId: 'worker' });
    assert.throws(admitSecond, { code: 'conflict' });
    await forum.setThreadMode({ threadId: first.threadId, mode: 'Plan', stopActiveWritersFn: () => false });
    assert.throws(admitSecond, { code: 'conflict' });
    await forum.setThreadMode({ threadId: first.threadId, mode: 'Plan', stopActiveWritersFn: () => true });
    assert.throws(admitSecond, { code: 'conflict' });
    assert.equal(forum.admitExecutionContract({ threadId: second.threadId, activeSessionId: 'new-worker' }).activeSessionId, 'new-worker');
  });

  test('[os-boundary] Expired Gateway writer cannot commit Forum writes or a pending suspension completion', async t => {
    const statePath = join(makeTmp('forum-lease-'), 'state.json');
    let now = Date.now();
    const options = { statePath, lockTtlMs: 15_000, lockNowMs: () => now };
    const first = createGatewayHub({ stateStore: createGatewayStateStore(options), closeStateStore: true, verifyAuth: () => null });
    const socketClosed = hub => hub.close();
    t.after(() => socketClosed(first));
    first.stateStore.upsertHost({ hostId: 'host', machineId: 'host' });
    first.stateStore.upsertSession({ sessionId: 'active-session', machineId: 'host', metadata: { hostId: 'host' } });
    const checkRestore = stateStore => createControlPlane({ stateStore, listLiveProviders: () => [] }).dispatch({
      op: 'sessions.checkRestoreAuthority',
      params: { sessionId: 'active-session', hostId: 'host' },
    }, { principal: 'operator', roles: ['admin'] });
    assert.equal((await checkRestore(first.stateStore)).result.allowed, true);
    const standby = createGatewayStateStore({ ...options, standby: true });
    try {
      assert.throws(() => standby.createBackup('standby', { forumStore: first.forumStore }), { code: 'standby-writer' });
      assert.equal((await checkRestore(standby)).code, 'standby-writer');
    } finally {
      standby.close();
    }
    const { threadId } = first.forumStore.createThread({ title: 'Fenced writer', mode: 'Autopilot' });
    first.forumStore.admitExecutionContract({ threadId, activeSessionId: 'old-worker' });
    const began = Promise.withResolvers();
    const confirmation = Promise.withResolvers();
    const stopping = first.forumStore.setThreadMode({
      threadId, mode: 'Plan', stopActiveWritersFn: () => { began.resolve(); return confirmation.promise; },
    });
    await began.promise;
    now += 16_000;
    const next = createGatewayHub({ stateStore: createGatewayStateStore(options), closeStateStore: true, verifyAuth: () => null });
    t.after(() => socketClosed(next));
    const rejectedStop = assert.rejects(stopping, { code: 'concurrent-writer' });
    confirmation.resolve(true);
    assert.equal(first.stateStore.standby, false);
    next.stateStore.updateSessionStatus('active-session', { status: 'suspended' });
    assert.equal(first.stateStore.getSession('active-session').status, 'active');
    assert.equal((await checkRestore(first.stateStore)).code, 'concurrent-writer');
    assert.throws(() => first.forumStore.createThread({ title: 'Stale write' }), { code: 'concurrent-writer' });
    assert.throws(() => first.stateStore.createBackup('stale', { forumStore: first.forumStore }), { code: 'concurrent-writer' });
    await rejectedStop;
    assert.equal(next.forumStore.getThread(threadId).activeSessionId, 'old-worker');
    const settled = await next.forumStore.setThreadMode({ threadId, mode: 'Plan', stopActiveWritersFn: () => true });
    assert.equal(settled.thread.activeSessionId, null);
  });

  test('Serve resolves the custom Forum database path, with the flag overriding config', () => {
    assert.equal(resolveForumStorePath(undefined, 'restored.sqlite'), resolve('restored.sqlite'));
    assert.equal(resolveForumStorePath('override.sqlite', 'restored.sqlite'), resolve('override.sqlite'));
    assert.equal(resolveForumStorePath('override.sqlite', true), resolve('override.sqlite'));
    assert.equal(resolveForumStorePath(), null);
    assert.throws(() => resolveForumStorePath(true), /must be a non-empty string/u);
  });

  test('[os-boundary] Thread history is bounded and only its owner or an admin can retrieve Tier 2 attachment bytes', async t => {
    const stateStore = createGatewayStateStore();
    const forum = openForumStore(':memory:');
    const artifactStore = openArtifactStore(makeTmp('forum-cas-'));
    t.after(() => { artifactStore.close(); forum.close(); stateStore.close(); });
    const cp = createControlPlane({
      stateStore, listLiveProviders: () => [], getForumStore: () => forum, getArtifactStore: () => artifactStore,
    });
    const owner = { principal: 'owner', roles: ['user'] };
    const guest = { principal: 'guest', roles: ['readonly'] };
    const admin = { principal: 'operator', roles: ['admin'] };
    const short = 'x'.repeat(122);
    assert.equal(forumArtifactScope(short), `forum/${short}`);
    assert.ok(forumArtifactScope(`${short}a`).length <= 128);
    assert.notEqual(forumArtifactScope(`${short}a`), forumArtifactScope(`${short}b`));
    const { threadId } = forum.createThread({ threadId: 'x'.repeat(128), title: 'History pages', owner: owner.principal });
    const otherThread = forum.createThread({ title: 'Other thread', owner: owner.principal });
    const { attachment } = forum.attachSanitizedExecutionArtifact({
      threadId, executionRevision: 1, artifactRevision: 1, artifactStore, payload: { summary: 'Sanitized evidence' },
    });
    for (let i = 0; i < 3; i++) {
      await forum.postInput({ threadId, body: `Input ${i}` });
      await forum.emitSteeringCard({ threadId, ...cardDetails, kind: 'standalone' });
    }
    const first = await callOp(cp, 'forum.threads.get', { threadId, historyLimit: 2 }, owner);
    assert.deepEqual(first.inputs.map(i => i.seq), [1, 2]);
    assert.equal(first.steeringCards.length, 2);
    assert.equal(first.attachments[0].sanitized, undefined);
    const second = await callOp(cp, 'forum.threads.get', { threadId, historyLimit: 2, historyCursors: first.nextCursors }, owner);
    assert.deepEqual(second.inputs.map(i => i.seq), [3]);
    assert.equal(second.steeringCards.length, 1);
    assert.equal(second.attachments.length, 0);
    assert.deepEqual(second.nextCursors, { inputs: null, attachments: null, steeringCards: null });

    const request = { op: 'forum.threads.getAttachment', params: { threadId, attachmentId: attachment.attachmentId } };
    assert.equal((await cp.dispatch(request, guest)).code, 'forbidden');
    assert.equal((await cp.dispatch({ ...request, params: { ...request.params, threadId: otherThread.threadId } }, owner)).code, 'not-found');
    for (const reader of [owner, admin]) {
      const result = await callOp(cp, request.op, request.params, reader);
      assert.equal(result.source, 'tier2');
      assert.equal(result.sanitized.summary, 'Sanitized evidence');
    }
  });
  test('Only a trusted standalone handler with current Gateway revisions can apply an answer', async t => {
    const stateStore = createGatewayStateStore();
    const forum = openForumStore(':memory:');
    t.after(() => { forum.close(); stateStore.close(); });
    stateStore.upsertMachine({ machineId: 'worker-host', status: 'online' });
    stateStore.upsertSession({ sessionId: 'target', machineId: 'worker-host', provider: 'ahp', status: 'active', metadata: { revision: 3 } });
    const admin = { principal: 'op-1', roles: ['admin'] };
    let attempts = 0;
    const cp = createControlPlane({
      stateStore, listLiveProviders: () => [], statePolicy: { adminPrincipals: ['op-1'] },
      getForumStore: () => forum,
      steeringDecisionHandlers: new Map([['sweep.apply', {
        resolveRevisions: ({ stateStore: store, forum: threads, card }) => ({
          proposalRevision: threads.getThread(card.threadId).executionRevision,
          targetRevisions: { target: store.getSession('target').metadata.revision },
        }),
        commit: request => {
          assert.equal(request.idempotencyKey, request.cardId);
          if (++attempts === 1) throw new Error('Temporary decision handoff failure');
          return { applied: true };
        },
      }], ['sweep.unknown', { commit: () => assert.fail('Unverifiable proposals must not commit') }]]),
    });
    const { threadId } = await callOp(cp, 'forum.threads.create', { title: 'Weekly sweep' }, admin);
    const emit = async (proposalAction, targetRevision) => (await callOp(cp, 'forum.steeringCards.emit', {
      threadId, ...cardDetails, kind: 'standalone', proposalAction, proposalRevision: 1, targetRevisions: { target: targetRevision },
    }, admin)).card.cardId;
    const unsupported = await emit('sweep.unsupported', 3);
    const answer = cardId => ({ cardId, answers: { confirm: true }, idempotencyKey: cardId });
    const invalid = await cp.dispatch({ op: 'forum.steeringCards.answer', params: answer(unsupported) }, admin);
    assert.equal(invalid.code, 'unsupported-action');
    assert.equal(forum.getSteeringCard(unsupported).answer, null);

    const stale = await emit('sweep.apply', 2);
    const spoofed = { ...answer(stale), currentProposalRevision: 1, currentTargetRevisions: { target: 2 } };
    assert.equal((await callOp(cp, 'forum.steeringCards.answer', spoofed, admin)).staleReason, 'targetRevision-mismatch');
    const partial = await callOp(cp, 'forum.steeringCards.emit', {
      threadId, ...cardDetails, kind: 'standalone', proposalAction: 'sweep.apply', proposalRevision: 1,
    }, admin);
    assert.equal((await callOp(cp, 'forum.steeringCards.answer', answer(partial.card.cardId), admin)).staleReason, 'targetRevision-mismatch');
    const unknown = await emit('sweep.unknown', 3);
    assert.equal((await callOp(cp, 'forum.steeringCards.answer', answer(unknown), admin)).staleReason, 'authoritative-revisions-unavailable');

    const current = await emit('sweep.apply', 3);
    assert.equal((await cp.dispatch({ op: 'forum.steeringCards.answer', params: answer(current) }, admin)).ok, false);
    assert.equal(forum.getSteeringCard(current).handoffPending, true);
    const successful = await callOp(cp, 'forum.steeringCards.answer', answer(current), admin);
    assert.equal(successful.committed, true);
    assert.equal((await callOp(cp, 'forum.steeringCards.answer', answer(current), admin)).deduplicated, true);
    assert.equal(attempts, 2);
    assert.equal(forum.listInputs(threadId).filter(i => i.payload.cardId === current).length, 1);
  });

  test('[os-boundary] unsupported Forum schema leaves Gateway online and its database untouched', async () => {
    const statePath = join(makeTmp('forum-rollback-'), 'state.json');
    const forumPath = `${statePath}.forum.sqlite`;
    const future = new DatabaseSync(forumPath);
    future.exec("CREATE TABLE forum_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO forum_meta VALUES ('schemaVersion', '99');");
    future.close();
    const before = readFileSync(forumPath);
    const diagnostics = [];
    const hub = createGatewayHub({
      statePath,
      verifyAuth: createStaticTokenVerifier({ 'test-token': { principal: 'operator', roles: ['admin'] } }),
      onStateError: (err, context) => diagnostics.push({ code: err.code, ...context }),
    });
    const addr = await hub.listen(0, '127.0.0.1');
    const connector = createGatewayConnector({
      machineId: 'operator-device', endpoints: [`ws://127.0.0.1:${addr.port}/gw`], auth: { scheme: 'bearer', token: 'test-token' },
    });
    try {
      assert.deepEqual(diagnostics, [{ code: 'unsupported-schema', op: 'forum.open' }]);
      const health = await fetch(`http://127.0.0.1:${addr.port}/healthz`).then(r => r.json());
      assert.equal(health.ok, true);
      assert.equal(health.forum.code, 'unsupported-schema');
      await connector.start();
      const ctrl = createGatewayControlClient({ connector });
      assert.ok(Array.isArray(await ctrl.call('machines.list', {})));
      await assert.rejects(() => ctrl.call('forum.threads.list', {}), { code: 'unsupported-schema' });
    } finally {
      await connector.close();
      await hub.close();
    }
    assert.deepEqual(readFileSync(forumPath), before);
  });

  test('[os-boundary] Windows ACL helper reuses worker, preserves unrelated Worker ports, and rejects shared directories', async () => {
    const helperUrl = new URL('../modules/gateway/windows-acl-helper.mjs', import.meta.url).href;
    const workerCode = `
      import { parentPort } from 'node:worker_threads';
      await import(${JSON.stringify(helperUrl)});
      parentPort.once('message', msg => parentPort.postMessage({ echo: msg.ping }));
    `;
    const echoed = await new Promise((resolvePromise, rejectPromise) => {
      const worker = new Worker(workerCode, { eval: true, execArgv: [] });
      worker.once('error', rejectPromise);
      worker.once('message', msg => {
        worker.terminate().finally(() => resolvePromise(msg));
      });
      worker.postMessage({ ping: 'ok' });
    });
    assert.deepEqual(echoed, { echo: 'ok' });

    if (process.platform !== 'win32') return;
    shutdownWindowsAclHelper();
    const before = getWindowsAclHelperStats();
    const dir = makeTmp('win-acl-helper-caf\u00e9 ');
    makeSnapshotStagingPrivate(dir);
    const dbPath = join(dir, 'store.sqlite');
    secureWindowsDatabasePaths(dbPath, undefined, { directoryOnly: true });
    writeFileSync(dbPath, '');
    secureWindowsDatabasePaths(dbPath);
    const mid = getWindowsAclHelperStats();
    assert.equal(mid.workerSpawns - before.workerSpawns, 1);
    assert.equal(mid.workerCalls - before.workerCalls, 3);
    assert.equal(mid.fallbackCalls, before.fallbackCalls);
    shutdownWindowsAclHelper();
    secureWindowsDatabasePaths(dbPath);
    const afterRestart = getWindowsAclHelperStats();
    assert.equal(afterRestart.workerSpawns - mid.workerSpawns, 1);
    assert.equal(afterRestart.workerCalls - mid.workerCalls, 1);

    const shared = makeTmp('win-acl-shared-');
    writeFileSync(join(shared, 'unrelated.txt'), 'keep');
    assert.throws(() => secureWindowsDatabasePaths(join(shared, 'shared.sqlite')), { code: 'unsafe-path' });
  });
});
