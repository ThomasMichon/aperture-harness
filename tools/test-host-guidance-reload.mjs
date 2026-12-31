import assert from 'node:assert/strict';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import { runInNewContext } from 'node:vm';
import {
  computeGuidanceFingerprint, consumeRecordedGuidanceNotice, createGuidanceSourceWatcher, createStaleGuidanceTracker,
  diffGuidanceFingerprints, readProjectedGuidanceFingerprint,
} from '../modules/ahp/guidance-reload.mjs';
import {
  buildControlToolsForSession, createHostReloadQueue, createHostSessionLifecycle, createSendDeduplicator,
  exportSessionStateFiles, importSessionStateFiles, readHostQuietBoundary, runHostSessionSend, schedulePostIdleContinuation, startProductionAhpHost,
} from '../modules/ahp/host-runtime.mjs';
import { buildMachineVenueContainerSpec, buildProjectedContext } from '../modules/ahp/projected-context.mjs';
import { CORE_VENUE_TOOL_SCHEMAS, VENUE_MUX_CAPABILITY, createVenueToolMuxer, projectVenueTools } from '../modules/ahp/venue-tool-muxer.mjs';
import { reconcileBlueprintToGateway } from '../modules/gateway/blueprint.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createLengthPrefixedParser, packLengthPrefixed, selectHostProvider } from '../modules/gateway/protocol.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStreamSession } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { hostProviderSelector, venueProjectionOptions } from '../modules/gateway/venue-projection.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

const actor = { principal: 'operator@example.org', machineId: 'machine-a', roles: ['admin'], allowedMachines: ['machine-a', 'machine-b'] };
const sessionId = 'session-reload';
const layer = (id, revision) => ({ id, sourceRepoKey: `example/${id}`, slotOrRef: revision, digest: revision });
const fingerprints = (base = 'a', consuming = 'a', knowledge = 'a') => computeGuidanceFingerprint({
  baseLayer: layer('base', base), consumingLayers: [layer('extension', consuming), layer('second', 'a')],
  knowledgeOverlay: layer('knowledge', knowledge), loadoutDigest: 'loadout',
});

test('fingerprints canonicalize component fields, retain precedence, and identify all changed layers', () => {
  const start = fingerprints();
  for (const [updated, source] of [
    [fingerprints('b'), 'example/base'], [fingerprints('a', 'b'), 'example/extension'],
    [fingerprints('a', 'a', 'b'), 'example/knowledge'],
  ]) {
    assert.deepEqual(diffGuidanceFingerprints(start, updated), {
      status: 'stale', loadedDigest: start.digest, availableDigest: updated.digest, changedSources: [source], severity: 'routine',
    });
  }
  const reordered = {
    knowledgeOverlay: layer('knowledge', 'a'), loadoutDigest: 'loadout',
    consumingLayers: [layer('extension', 'a'), layer('second', 'a')],
    baseLayer: { digest: 'a', rootDir: '/ignored/local/mount', slotOrRef: 'a', sourceRepoKey: 'example/base', id: 'base' },
  };
  assert.deepEqual(computeGuidanceFingerprint(reordered), start);
  assert.notEqual(computeGuidanceFingerprint({ ...reordered, loadoutDigest: 'updated-loadout' }).digest, start.digest);
  reordered.consumingLayers.reverse();
  assert.deepEqual(diffGuidanceFingerprints(start, computeGuidanceFingerprint(reordered)).changedSources, ['example/second', 'example/extension']);
});

test('watch events coalesce and notices repeat only for a new digest or severity escalation', async () => {
  const loaded = fingerprints();
  const b = fingerprints('b');
  const c = fingerprints('c', 'c', 'c');
  const d = fingerprints('d');
  let reading = loaded;
  const tracker = createStaleGuidanceTracker();
  tracker.trackSession(sessionId, loaded);
  const callbacks = [];
  let poll;
  let stopped = 0;
  const published = [];
  const watcher = createGuidanceSourceWatcher({
    sources: ['slot-pointer', 'mirror-ref'],
    watchFn: (_source, _options, callback) => {
      callbacks.push(callback);
      return { close() { stopped++; } };
    },
    schedulePoll: callback => { poll = callback; return 1; },
    cancelPoll: () => { stopped++; },
    readCurrentFingerprint: () => reading,
    onAvailableGuidance: (fingerprint, options) => {
      published.push(fingerprint.digest);
      tracker.recordAvailableGuidance(fingerprint, options);
    },
  });
  try {
    await watcher.refresh();
    reading = b;
    callbacks[0]();
    reading = c;
    await callbacks[1]();
    assert.deepEqual(published, [loaded.digest, c.digest]);
    const notice = tracker.consumeTurnNotice(sessionId);
    assert.deepEqual(notice.changedSources, ['example/base', 'example/extension', 'example/knowledge']);
    assert.match(notice.text, /^\[Aperture Host\].*aperture_host_reload/u);
    assert.ok(notice.text.includes(loaded.digest.slice(0, 12)) && notice.text.includes(c.digest.slice(0, 12)));
    assert.equal(tracker.consumeTurnNotice(sessionId), null);
    reading = { fingerprint: c, severity: 'required' };
    await poll();
    assert.equal(tracker.consumeTurnNotice(sessionId).severity, 'required');
    tracker.recordAvailableGuidance(c, { severity: 'routine' });
    assert.equal(tracker.consumeTurnNotice(sessionId), null);
    reading = d;
    await poll();
    assert.equal(tracker.consumeTurnNotice(sessionId).availableDigest, d.digest);
    tracker.trackSession(sessionId, d);
    assert.equal(tracker.getStatus(sessionId).status, 'current');
    assert.equal(tracker.consumeTurnNotice(sessionId), null);
  } finally { watcher.close(); }
  assert.equal(stopped, 3);
});

function prepareDirectory() {
  const root = mkdtempSync(join(tmpdir(), 'aperture-host-guidance-'));
  function dispose() {
    function unfreeze(path) {
      const st = lstatSync(path);
      chmodSync(path, st.isDirectory() ? 0o700 : 0o600);
      if (st.isDirectory()) for (const name of readdirSync(path)) unfreeze(join(path, name));
    }
    unfreeze(root);
    rmSync(root, { force: true, recursive: true });
  }
  return { root, dispose };
}

function put(path, text) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  return path;
}

function fakeStream(provider, replyTo) {
  let respond;
  return {
    ok: true, providerRegistrationId: provider.registrationId, providerVenueId: provider.metadata.venueId,
    stream: {
      onData: handler => { respond = handler; }, onClose() {}, end() {},
      write(bytes) {
        const result = replyTo(JSON.parse(String(bytes)));
        queueMicrotask(() => respond(Buffer.from(`${JSON.stringify(result)}\n`)));
      },
    },
  };
}

function scheduleReload({ reloadQueue, call, rosterClient, reloadRetryDelay, dispatchContinuation }) {
  let scheduled;
  const tool = buildControlToolsForSession({
    hostId: 'host-old',
    reloadQueue,
    reloadRetryDelay,
    dispatchContinuation,
    defineTool: (name, spec) => ({ name, ...spec }),
    controlClient: rosterClient ?? { call() { assert.fail('Reload RPC must not use the Venue control client'); } },
    reloadControlClient: { call },
    getSessionId: () => sessionId,
    getSession: () => ({}),
    scheduleContinuation: update => {
      assert.equal(scheduled, undefined, 'A reload is already scheduled');
      update.pendingMap.set(sessionId, { notes: [update.prompt] });
      scheduled = update;
    },
  }).find(tool => tool.name === 'aperture_host_reload');
  return {
    queue: () => tool.handler({}),
    start() {
      const work = scheduled.dispatchTurn();
      scheduled.pendingMap.delete(sessionId);
      scheduled = undefined;
      return work;
    },
  };
}

test('a queued Host reload survives a long Venue turn and cancels only when its session closes', async () => {
  const callbacks = new Map();
  const session = {
    on(name, fn) {
      callbacks.set(name, fn);
      return () => callbacks.delete(name);
    },
  };
  const timers = new Map();
  let time = 0;
  const setTimer = (fn, delay) => {
    const timer = {};
    timers.set(timer, { at: time + delay, fn });
    return timer;
  };
  const advance = ms => {
    time += ms;
    for (const [timer, task] of timers) {
      if (task.at <= time) {
        timers.delete(timer);
        task.fn();
      }
    }
  };
  const queue = createHostReloadQueue();
  const called = [];
  let settled = Promise.withResolvers();
  const reload = buildControlToolsForSession({
    hostId: 'host-old', reloadQueue: queue,
    defineTool: (name, spec) => ({ name, ...spec }),
    controlClient: { call() { assert.fail('Unexpected roster call'); } },
    reloadControlClient: { async call(op) { called.push(op); return {}; } },
    getSessionId: () => sessionId, getSession: () => session,
    onContinuationSettled: () => settled.resolve(),
    scheduleContinuation: update => schedulePostIdleContinuation({
      ...update, setTimer, clearTimer: timer => timers.delete(timer),
    }),
  }).find(tool => tool.name === 'aperture_host_reload');
  await reload.handler({});
  advance(125_000);
  assert.equal(queue.has(sessionId), true);
  assert.equal(typeof callbacks.get('session.idle'), 'function');
  assert.deepEqual(called, []);
  callbacks.get('session.idle')();
  advance(200);
  await settled.promise;
  assert.deepEqual(called, ['hosts.reload']);
  assert.equal(queue.size, 0);

  settled = Promise.withResolvers();
  await reload.handler({});
  callbacks.get('session.idle')();
  callbacks.get('session.shutdown')();
  advance(125_000);
  await settled.promise;
  assert.deepEqual(called, ['hosts.reload']);
  assert.equal(callbacks.size, 0);
  assert.equal(queue.size, 0);
});

test('terminal reload retries the same key and reports an exhausted continuation to the session', async () => {
  const calls = [];
  const delays = [];
  const reload = scheduleReload({
    async reloadRetryDelay(ms) { delays.push(ms); },
    async call(op, request) {
      assert.equal(op, 'hosts.reload');
      calls.push(request);
      return request.reportContinuationFailure ? { failureNoticeSent: true } : { continuationError: 'Fixture turn unavailable' };
    },
  });
  await reload.queue();
  await reload.start();
  assert.deepEqual(delays, [100, 400]);
  assert.equal(calls.length, 4);
  assert.equal(new Set(calls.map(call => call.reloadKey)).size, 1);
  assert.deepEqual(calls.slice(0, 3), [calls[0], calls[0], calls[0]]);
  assert.deepEqual(calls[3], { ...calls[0], reportContinuationFailure: true });
});

test('terminal reload keeps its key and drain slot until background work becomes quiet', async () => {
  const rejected = ['session-not-idle', 'not-idle'];
  const requests = [];
  const reloadQueue = createHostReloadQueue();
  const waiting = Promise.withResolvers();
  const release = Promise.withResolvers();
  const reload = scheduleReload({
    reloadQueue,
    reloadRetryDelay() { waiting.resolve(); return release.promise; },
    dispatchContinuation() { assert.fail('A transient rejection must not send a failure notice'); },
    async call(op, request) {
      assert.equal(op, 'hosts.reload');
      requests.push(request);
      if (rejected.length) throw Object.assign(new Error('Fixture background work is still running'), { code: rejected.shift() });
      return { loadedDigest: 'updated', targetHostId: 'host-new' };
    },
  });
  await reload.queue();
  const work = reload.start();
  await Promise.race([waiting.promise, work.then(() => assert.fail('Reload dropped before retry'))]);
  assert.equal(reloadQueue.has(sessionId), true);
  assert.equal(requests.length, 1);
  await reload.queue();
  release.resolve();
  await work;
  assert.equal(reloadQueue.has(sessionId), false);
  assert.deepEqual(requests, [requests[0], requests[0], requests[0]]);
  assert.ok(requests[0].reloadKey);
});

test('terminal reload reports one failure when quiet retries run out or the rejection is not transient', async () => {
  for (const code of ['session-not-idle', 'forbidden']) {
    const calls = [];
    const notices = [];
    const reload = scheduleReload({
      reloadRetryDelay: async () => {},
      dispatchContinuation: async (...args) => { notices.push(args); },
      async call(op, request) {
        assert.equal(op, 'hosts.reload');
        assert.equal(request.reportContinuationFailure, undefined);
        calls.push(request);
        assert.ok(calls.length < 40, 'Reload retries must be bounded');
        throw Object.assign(new Error(`Fixture ${code}`), { code });
      },
    });
    await reload.queue();
    await reload.start();
    if (code === 'session-not-idle') assert.ok(calls.length > 1);
    else assert.equal(calls.length, 1);
    assert.equal(new Set(calls.map(request => request.reloadKey)).size, 1);
    assert.equal(notices.length, 1);
    assert.equal(notices[0][0], sessionId);
    assert.match(notices[0][1], new RegExp(`^\\[Aperture Host\\].*Fixture ${code}`, 'u'));
  }
});

test('closing a session cancels its pending quiet retry without dispatching a notice', async () => {
  const reloadQueue = createHostReloadQueue();
  const waiting = Promise.withResolvers();
  const release = Promise.withResolvers();
  let calls = 0;
  const reload = scheduleReload({
    reloadQueue,
    reloadRetryDelay(ms, { signal }) { waiting.resolve(signal); return release.promise; },
    dispatchContinuation() { assert.fail('Cannot send a failure notice to a closed session'); },
    async call() {
      calls++;
      throw Object.assign(new Error('Fixture busy'), { code: 'session-not-idle' });
    },
  });
  await reload.queue();
  const work = reload.start();
  const signal = await Promise.race([waiting.promise, work.then(() => assert.fail('Reload dropped before retry'))]);
  reloadQueue.cancel(sessionId);
  assert.equal(signal.aborted, true);
  release.resolve();
  await work;
  assert.equal(calls, 1);
  assert.equal(reloadQueue.has(sessionId), false);
});

test('terminal reload can report transport failure on the source when Gateway cannot report it', async () => {
  const notices = [];
  let busy = true;
  const reload = scheduleReload({
    reloadRetryDelay: async () => {},
    dispatchContinuation: async (id, message) => { notices.push({ id, message }); },
    async call() {
      if (busy) {
        busy = false;
        throw Object.assign(new Error('Fixture busy'), { code: 'session-not-idle' });
      }
      throw new Error('Fixture connection lost');
    },
  });
  await reload.queue();
  await reload.start();
  assert.deepEqual(notices, [{ id: sessionId, message: '[Aperture Host] Guidance reload did not complete: Fixture connection lost' }]);
});

test('terminal reload can wait for source Venue cleanup without occupying the roster stream', async () => {
  const calls = [];
  const rosterClient = {
    async call(op) {
      assert.equal(op, 'venues.muxRoster');
      calls.push(op);
      return [];
    },
  };
  const reload = scheduleReload({
    rosterClient,
    async call(op, params) {
      calls.push(op);
      assert.equal(op, 'hosts.reload');
      assert.equal(params.sourceHostId, 'host-old');
      await rosterClient.call('venues.muxRoster');
      return { loadedDigest: 'updated', targetHostId: 'host-new' };
    },
  });
  await reload.queue();
  await reload.start();
  assert.deepEqual(calls, ['hosts.reload', 'venues.muxRoster']);
});

test('a continuation waits for Venue publication inside the send deduplication boundary', async () => {
  const deduper = createSendDeduplicator();
  const publication = Promise.withResolvers();
  const publishing = Promise.withResolvers();
  const calls = [];
  const send = () => runHostSessionSend(deduper, sessionId, 'reload', false, async () => {
    calls.push('turn');
    return { status: 'started' };
  }, {
    async refreshProjection() {
      calls.push('flush');
      publishing.resolve();
      await publication.promise;
    },
  });
  const first = send();
  const retry = send();
  await Promise.race([publishing.promise, first.then(() => assert.fail('Continuation dispatched before Venue publication'))]);
  assert.deepEqual(calls, ['flush']);
  publication.resolve();
  assert.equal((await first).deduplicated, false);
  assert.equal((await retry).deduplicated, true);
  assert.deepEqual(calls, ['flush', 'turn']);
});

test('a queued terminal reload remains drain work until its redirected continuation settles', async () => {
  const reloadQueue = createHostReloadQueue();
  const admitted = Promise.withResolvers();
  const sent = Promise.withResolvers();
  const release = Promise.withResolvers();
  const reload = scheduleReload({
    reloadQueue,
    async call(op) {
      assert.equal(op, 'hosts.reload');
      await admitted.promise;
      sent.resolve();
      return release.promise;
    },
  });
  await reload.queue();
  assert.equal(reloadQueue.size, 1, 'idle settle delay must count as drain work');
  assert.equal(reloadQueue.isActive(sessionId), false);
  const running = reload.start();
  assert.equal(reloadQueue.size, 1, 'starting reload must not leave a quiet gap');
  assert.equal(reloadQueue.isActive(sessionId), true);
  admitted.resolve();
  await sent.promise;
  assert.equal(reloadQueue.size, 1, 'confirmation is still in flight');
  release.resolve({ loadedDigest: 'new', targetHostId: 'host-new' });
  await running;
  assert.equal(reloadQueue.size, 0);
});

test('an idle turn does not let reload suspend active background work or block its own quiet retry', async () => {
  let busy = true;
  let disconnects = 0;
  const idle = { quietBoundary: () => ({ ahpIdle: true, queuedTurns: 0 }) };
  const cache = new Map([[sessionId, { published: false, session: { async disconnect() { disconnects++; } } }]]);
  const lifecycle = createHostSessionLifecycle({ sessionCache: cache });
  try {
    const checkQuiet = () => readHostQuietBoundary(idle, { sessionBusy: busy });
    assert.equal((await lifecycle.suspend(sessionId, { checkQuiet })).code, 'session-not-idle');
    assert.equal(disconnects, 0);
    busy = false;
    assert.equal(readHostQuietBoundary(idle, { sessionBusy: busy, pendingReload: true }).ahpIdle, false);
    assert.equal((await lifecycle.suspend(sessionId, { checkQuiet })).suspended, true);
    assert.equal(disconnects, 1);
  } finally { lifecycle.dispose(); }
});

test('quiet suspension fences direct turns before checking idle and republishes only when it fails', async () => {
  for (const outcome of ['new-turn', 'disconnect-failed', 'suspended']) {
    const calls = [];
    let busy = false;
    const record = {
      published: true, sessionUri: 'ahp-session:/original',
      session: { async disconnect() {
        calls.push('disconnect');
        if (outcome === 'disconnect-failed') throw new Error('disconnect failed');
      } },
    };
    const sessionCache = new Map([[sessionId, record]]);
    const lifecycle = createHostSessionLifecycle({
      sessionCache,
      async unpublishSession(id) {
        assert.equal(id, sessionId);
        calls.push('unpublish');
        await Promise.resolve();
        busy = outcome === 'new-turn';
      },
      async publishSession(id) {
        assert.equal(id, sessionId);
        assert.equal(record.published, false);
        calls.push('republish');
        return { resource: 'ahp-session:/republished' };
      },
    });
    try {
      const reply = await lifecycle.suspend(sessionId, { checkQuiet(entry) {
        calls.push('checkQuiet');
        assert.equal(entry.published, false);
        return { ahpIdle: !busy, queuedTurns: busy ? 1 : 0 };
      } });
      if (outcome === 'suspended') {
        assert.equal(reply.suspended, true);
        assert.deepEqual(calls, ['unpublish', 'checkQuiet', 'disconnect']);
        assert.equal(sessionCache.has(sessionId), false);
      } else {
        assert.equal(reply.code, busy ? 'session-not-idle' : 'host-suspend-failed');
        assert.deepEqual(calls, ['unpublish', 'checkQuiet', ...(busy ? [] : ['disconnect']), 'republish']);
        assert.equal(sessionCache.get(sessionId), record);
        assert.equal(record.published, true);
        assert.equal(record.sessionUri, 'ahp-session:/republished');
      }
    } finally { lifecycle.dispose(); }
  }
});

test('state transfer refuses an unavailable or mismatched generation before sending its payload', async () => {
  for (const gone of ['host-old', 'host-new', 'mismatched-stream']) {
    const state = createGatewayStateStore();
    try {
      for (const hostId of ['host-old', 'host-new']) {
        state.upsertHost({ hostId, machineId: 'machine-a', owner: actor.principal, guidanceFingerprint: fingerprints(hostId) });
      }
      state.upsertSession({ sessionId, machineId: 'machine-a', owner: actor.principal, status: 'suspended', metadata: { hostId: 'host-old' } });
      const providers = ['host-old', 'host-new'].map(hostId => ({ registrationId: hostId, principal: actor.principal, metadata: { hostId } }));
      const sent = [];
      let missingId = gone === 'host-old' ? gone : null;
      const control = createControlPlane({
        stateStore: state,
        listLiveProviders: () => providers.filter(provider => provider.registrationId !== missingId),
        async openHubStream({ registrationId }) {
          assert.ok(registrationId, 'The Hub must never open an unpinned transfer stream');
          const provider = providers.find(p => p.registrationId === (gone === 'mismatched-stream' ? 'host-new' : registrationId));
          assert.ok(provider);
          return fakeStream(provider, request => {
            sent.push(request.op);
            if (gone === 'host-new') missingId = gone;
            return { ok: true, files: [{ path: 'events.jsonl', dataBase64: 'e30K' }] };
          });
        },
      });
      const reply = await control.dispatch({ op: 'sessions.resume', params: { sessionId, targetHostId: 'host-new' } }, actor);
      assert.equal(reply.code, 'host-unreachable', JSON.stringify(reply));
      assert.deepEqual(sent, gone === 'host-new' ? ['session.state.export'] : []);
      assert.equal(state.getSession(sessionId).metadata.pendingMigrationTargetHostId, null);
      assert.equal(state.getSession(sessionId).status, 'suspended');
    } finally { state.close(); }
  }
});

test('Host routing pins older named generations and only accepts a uniquely bound legacy provider', () => {
  const principal = 'fixture-owner';
  const legacy = { hostId: 'host-old', owner: principal };
  const updated = { hostId: 'host-new', owner: principal, guidanceFingerprint: fingerprints('new') };
  const olderRegistration = { registrationId: 'old', principal, metadata: { hostId: legacy.hostId } };
  const newerRegistration = { registrationId: 'new', principal, metadata: { hostId: updated.hostId } };
  const unlabelled = { registrationId: 'legacy', principal };
  assert.deepEqual(hostProviderSelector(legacy), { providerHostId: legacy.hostId });
  assert.deepEqual(venueProjectionOptions(legacy), { providerHostId: legacy.hostId });
  assert.equal(selectHostProvider([newerRegistration, olderRegistration], legacy.hostId, () => [legacy, updated]), olderRegistration);
  assert.equal(selectHostProvider([newerRegistration], legacy.hostId, () => [legacy, updated]), null);
  assert.equal(selectHostProvider([unlabelled], legacy.hostId, () => [legacy]), unlabelled);
  assert.equal(selectHostProvider([unlabelled], legacy.hostId, () => [legacy, updated]), null);
  assert.equal(selectHostProvider([unlabelled], updated.hostId, () => [updated]), unlabelled);
});

test('Host routing rejects unauthorized registrations and rechecks the owner when opening a route', async t => {
  const machineId = 'shared-machine';
  const owner = 'host-owner';
  const neighbor = 'other-provider';
  const state = createGatewayStateStore();
  state.upsertHost({ hostId: 'bound-host', machineId, owner, metadata: { controlService: 'ahp-host-control' } });
  state.upsertSession({ sessionId, machineId, owner, status: 'suspended', metadata: { hostId: 'bound-host' } });
  const hub = createGatewayHub({
    stateStore: state, closeStateStore: true,
    statePolicy: { machineOwners: { [machineId]: [owner, neighbor] } },
    verifyAuth: createStaticTokenVerifier({ owner: { principal: owner }, neighbor: { principal: neighbor } }),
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
  const trusted = connect('owner');
  const other = connect('neighbor');
  const control = createGatewayControlClient({ connector: trusted });
  t.after(async () => {
    control.close();
    try { await Promise.all([trusted.close(), other.close()]); } finally { await hub.close(); }
  });
  await Promise.all([trusted.start(), other.start()]);
  const delivered = [];
  const register = (conn, hostId, service, generation = 1) => conn.registerProvider({
    service, role: 'provider', generation, metadata: { hostId },
    onStream(stream) {
      delivered.push([hostId, service, conn === trusted]);
      stream.onData(bytes => {
        const request = JSON.parse(String(bytes));
        assert.equal(request.op, 'session.resume');
        stream.write(Buffer.from(`${JSON.stringify({ ok: true, sessionId, resumed: true })}\n`));
      });
      return { ok: true };
    },
  });
  await assert.rejects(() => register(other, 'bound-host', 'ahp-host', 99), /not authorized to register Host/u);
  await assert.rejects(() => register(other, 'bound-host', 'ahp-host-control', 99), /not authorized to register Host/u);
  await register(trusted, 'bound-host', 'ahp-host');
  await register(trusted, 'bound-host', 'ahp-host-control');
  await register(trusted, 'starting-host', 'ahp-host');
  await assert.rejects(() => register(other, 'starting-host', 'ahp-host', 99), /already registered by another principal/u);
  await register(other, 'provisional-host', 'ahp-host', 99);
  state.upsertHost({ hostId: 'provisional-host', machineId, owner });
  await assert.rejects(() => trusted.openStream({ service: 'ahp-host', machineId, providerHostId: 'provisional-host' }), /provider-not-found/u);
  await register(trusted, 'provisional-host', 'ahp-host');
  const replacement = await trusted.openStream({ service: 'ahp-host', machineId, providerHostId: 'provisional-host' });
  replacement.stream.end();
  const tunnel = await trusted.openStream({ service: 'ahp-host', machineId, providerHostId: 'bound-host' });
  tunnel.stream.end();
  assert.equal((await control.call('sessions.resume', { sessionId })).session.status, 'active');
  assert.deepEqual(delivered, [
    ['provisional-host', 'ahp-host', true], ['bound-host', 'ahp-host', true], ['bound-host', 'ahp-host-control', true],
  ]);
});

test('turn notice consumption forgets current, stale, and failed tracker entries', () => {
  const tracker = createStaleGuidanceTracker();
  const loaded = fingerprints();
  const updated = fingerprints('new');
  for (const available of [loaded, updated]) {
    const notice = consumeRecordedGuidanceNotice(tracker, sessionId, { availableGuidanceFingerprint: available }, loaded);
    assert.equal(notice?.availableDigest, available === loaded ? undefined : updated.digest);
    assert.equal(tracker.getStatus(sessionId), null);
  }
  assert.throws(() => consumeRecordedGuidanceNotice({
    ...tracker, consumeTurnNotice() { throw new Error('notice unavailable'); },
  }, sessionId, { availableGuidanceFingerprint: updated }, loaded), /notice unavailable/u);
  assert.equal(tracker.getStatus(sessionId), null);
  tracker.trackSession('disposed-session', loaded);
  tracker.clearSessions();
  assert.equal(tracker.getStatus('disposed-session'), null);
});

function reloadFixture(t, { status = 'active', legacySource = false, hostOwner = actor.principal,
  onRequest = () => null, refreshProjectedVenue } = {}) {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const machineId = 'machine-a';
  const host = (hostId, guidanceFingerprint = fingerprints('next')) =>
    state.upsertHost({ hostId, machineId, owner: hostOwner, guidanceFingerprint: guidanceFingerprint ?? undefined,
      capabilities: [VENUE_MUX_CAPABILITY], metadata: { venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS } });
  host('host-old', legacySource ? null : fingerprints());
  host('host-new');
  state.upsertSession({ sessionId, machineId, owner: actor.principal, status, metadata: { hostId: 'host-old' } });
  const route = (service, id, metadata) => ({ service, machineId, role: 'provider', registrationId: id, principal: hostOwner, metadata });
  const providers = [
    route('ahp-host', 'host-old', { hostId: 'host-old' }),
    route('ahp-host', 'host-new', { hostId: 'host-new' }),
    route('venue', 'venue-reg', { venueId: 'worktree' }),
  ];
  const calls = [];
  const opens = [];
  const makeControl = () => createControlPlane({
    stateStore: state, refreshProjectedVenue,
    isAuthenticatedProviderPrincipal: identity => identity.principal === hostOwner && identity.connectionId === identity.hostId
      && providers.some(provider => provider.metadata.hostId === identity.hostId
        && provider.service === identity.service && provider.role === identity.role && provider.machineId === identity.machineId),
    listLiveProviders: (filter = {}) => providers.filter(provider => Object.entries(filter).every(([key, value]) => provider[key] === value)),
    async openHubStream({ service, registrationId, providerHostId }) {
      opens.push({ service, registrationId, providerHostId });
      const provider = providers.find(candidate => candidate.service === service
        && (!registrationId || candidate.registrationId === registrationId)
        && (!providerHostId || candidate.metadata.hostId === providerHostId));
      if (!provider) return { ok: false, code: 'provider-not-found' };
      return fakeStream(provider, request => {
        calls.push({ registrationId: provider.registrationId, ...request });
        const reply = onRequest(request, state, provider.registrationId);
        if (reply) return reply;
        if (request.op === 'session.suspend') return { ok: true, sessionId, suspended: true, ahpIdle: true, queuedTurns: 0 };
        if (request.op === 'session.state.export') return { ok: true, files: [{ path: 'events.jsonl', dataBase64: 'e30K' }] };
        return { ok: true, sessionId };
      });
    },
  });
  let control = makeControl();
  return { state, host, providers, calls, opens,
    restart() { control = makeControl(); },
    dispatch: (op, params = {}, who = actor) => control.dispatch({ op, params: { sessionId, ...params } }, who) };
}

test('reload control and state transfer ignore newer registrations with the wrong Host principal', async t => {
  const { providers, dispatch, calls } = reloadFixture(t);
  for (const hostId of ['host-old', 'host-new']) {
    providers.unshift({ ...providers.find(provider => provider.registrationId === hostId),
      registrationId: `${hostId}-untrusted`, principal: 'other-provider', generation: 99 });
  }
  const reply = await dispatch('hosts.reload', { targetHostId: 'host-new' });
  assert.equal(reply.result?.targetHostId, 'host-new', JSON.stringify(reply));
  assert.deepEqual(calls.map(request => [request.op, request.registrationId]), [
    ['session.suspend', 'host-old'], ['session.state.export', 'host-old'],
    ['session.state.import', 'host-new'], ['session.resume', 'host-new'],
  ]);
});

test('checkpoint rollout fences, drains and resumes only the selected Host on a shared provider route', async t => {
  const { dispatch, opens, calls, state, providers } = reloadFixture(t, {
    onRequest(request) {
      if (request.op === 'host.quiesce') return { ok: true, quiet: true };
      if (request.op === 'host.drain') return { ok: true, drained: true, pausedSessionIds: [] };
      assert.equal(request.op, 'host.undrain');
      return { ok: true };
    },
  });
  providers.reverse();
  const paused = await dispatch('rollout.pauseCheckpoint', { hostId: 'host-old' });
  assert.equal(paused.result?.paused, true, JSON.stringify(paused));
  assert.equal(state.getHost('host-old').status, 'draining');
  assert.equal(state.getHost('host-new').status, 'online');
  const resumed = await dispatch('rollout.resume', { hostId: 'host-old' });
  assert.equal(resumed.ok, true, JSON.stringify(resumed));
  assert.deepEqual(calls.map(request => request.op), ['host.quiesce', 'host.drain', 'host.undrain']);
  assert.deepEqual(opens.map(request => request.providerHostId), ['host-old', 'host-old', 'host-old']);
  assert.ok(calls.every(request => request.registrationId === 'host-old'));
});

test('instantiation rollback closes the original Host rather than its newer same-route sibling', async t => {
  const createdId = 'rollback-session';
  const { dispatch, opens, calls, state, providers } = reloadFixture(t, {
    onRequest(request) {
      if (request.op === 'session.create') return { ok: true, sessionId: createdId };
      if (request.op === 'venue.attach') return { ok: false, code: 'fixture-rejection' };
      assert.equal(request.op, 'session.close');
      return { ok: true, closed: true, sessionId: createdId };
    },
  });
  providers.reverse();
  state.upsertVenue({ venueId: 'worktree', machineId: 'machine-a', prefix: 'sample', owner: actor.principal });
  const reply = await dispatch('sessions.instantiate', { hostId: 'host-old', sessionId: createdId, venueIds: ['worktree'] });
  assert.equal(reply.code, 'venue-attach-rejected', JSON.stringify(reply));
  assert.equal(state.getSession(createdId).status, 'closed');
  assert.deepEqual(calls.filter(request => request.op.startsWith('session.')).map(request => [request.op, request.registrationId]), [
    ['session.create', 'host-old'], ['session.close', 'host-old'],
  ]);
  assert.deepEqual(opens.filter(request => request.service === 'ahp-host').map(request => request.providerHostId), ['host-old', 'host-old']);
});

async function blueprintReloadFixture(t) {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const fixture = reloadFixture(t, {
    hostOwner: service.principal,
    refreshProjectedVenue: () => ({ projectionDigest: fingerprints('machine-projection').digest }),
    onRequest(request) {
      if (request.op === 'venue.attach') return { ok: true, projectionMode: 'muxed', muxedTools: ['venue_view'] };
      if (request.op === 'venue.executeMuxed') return { ok: true, result: { success: true } };
      return null;
    },
  });
  const { state, dispatch, providers } = fixture;
  const venueId = service.machineId;
  providers.find(provider => provider.service === 'venue').metadata = { venueId };
  reconcileBlueprintToGateway({ stateStore: state, blueprint: {
    machines: [{ machineId: venueId, machineVenue: { enabled: true } }],
  } });
  assert.equal(state.getVenue(venueId).owner, null);
  const refreshed = await dispatch('venues.refresh', { venueId });
  assert.equal(refreshed.ok, true, JSON.stringify(refreshed));
  const attached = await dispatch('venues.attach', { venueId });
  assert.equal(attached.result?.status, 'attached', JSON.stringify(attached));
  return { ...fixture, service, venueId };
}

test('the current Host can list and use an operator lease on an unowned Blueprint Machine Venue', async t => {
  const { service, venueId, dispatch } = await blueprintReloadFixture(t);
  const route = { hostId: 'host-old' };
  const roster = await dispatch('venues.muxRoster', route, service);
  assert.deepEqual(roster.result?.map(venue => venue.venueId), [venueId], JSON.stringify(roster));
  const { attachmentId, leaseId } = roster.result[0];
  const call = { ...route, attachmentId, leaseId, name: 'view', arguments: { path: 'example.md' }, toolCallId: 'blueprint-read' };
  assert.equal((await dispatch('venues.executeMuxed', call, service)).result?.success, true);
  assert.equal((await dispatch('venues.executeMuxed', { ...call, leaseId: 'wrong-lease' }, service)).code, 'conflict');
});

test('delegated reload preserves the operator attachment and lease on an unowned Blueprint Machine Venue', async t => {
  const { state, service, venueId, dispatch } = await blueprintReloadFixture(t);
  const reply = await dispatch('hosts.reload', { sourceHostId: 'host-old', targetHostId: 'host-new' }, service);
  assert.deepEqual(reply.result?.reattachedVenues.map(({ venueId, owner }) => [venueId, owner]),
    [[venueId, actor.principal]], JSON.stringify(reply));
  const venue = state.getVenue(venueId);
  assert.equal(venue.owner, null);
  assert.equal(venue.lease.owner, actor.principal);
  const roster = await dispatch('venues.muxRoster', { hostId: 'host-new' }, { ...service, connectionId: 'host-new' });
  assert.deepEqual(roster.result?.map(item => item.venueId), [venueId], JSON.stringify(roster));
});

test('a saved migration receipt authorizes only the original reload retry after Gateway restart', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  let persisted;
  let first = true;
  const fixture = reloadFixture(t, { hostOwner: service.principal, onRequest(request) {
    if (request.op === 'session.send' && first) {
      first = false;
      assert.equal(persisted.guidanceReloadReceipt.targetHostId, 'host-new');
      return { ok: false, code: 'host-send-failed', message: 'Fixture continuation interrupted' };
    }
    return null;
  } });
  const { calls, dispatch, state } = fixture;
  const flush = state.flush;
  state.flush = () => {
    persisted = JSON.parse(JSON.stringify(state.getSession(sessionId)));
    return flush();
  };
  const args = { sourceHostId: 'host-old', targetHostId: 'host-new', reloadKey: 'fixture-reload-key' };
  const initial = await dispatch('hosts.reload', args, service);
  assert.equal(initial.result?.targetHostId, 'host-new', JSON.stringify(initial));
  const { continuationError } = initial.result;
  assert.match(continuationError, /Fixture continuation interrupted/u);
  assert.equal(state.getSession(sessionId).metadata.hostId, 'host-new');
  state.upsertSession({ sessionId: 'other-session', machineId: service.machineId, owner: actor.principal, metadata: { hostId: 'host-new' } });
  state.updateSessionStatus(sessionId, { status: 'active', metadata: { futureField: 'preserve' } }, {
    guidanceReloadReceipt: persisted.guidanceReloadReceipt,
  });
  fixture.restart();

  assert.equal((await dispatch('hosts.reload', args, { ...service, principal: 'unrelated' })).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', args, { ...service, connectionId: 'host-new' })).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', { ...args, reloadKey: 'different-key' }, service)).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', { ...args, sessionId: 'other-session' }, service)).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', { ...args, targetHostId: 'host-old' }, service)).code, 'idempotency-conflict');

  const retried = await dispatch('hosts.reload', args, service);
  assert.equal(retried.result?.targetHostId, 'host-new', JSON.stringify(retried));
  assert.equal(retried.result.deduplicated, true);
  assert.equal(retried.result.continuationError, undefined);
  assert.equal(retried.result.session.metadata.futureField, 'preserve');
  assert.equal(persisted.guidanceReloadReceipt.continuationSent, true);
  const replayed = await dispatch('hosts.reload', args, service);
  assert.equal(replayed.result?.targetHostId, 'host-new');
  assert.equal(replayed.result?.deduplicated, true);
  assert.equal(replayed.result?.continuationError, undefined);
  assert.deepEqual(calls.map(request => request.op), [
    'session.suspend', 'session.state.export', 'session.state.import', 'session.resume', 'session.send', 'session.send',
  ]);
  const sends = calls.filter(request => request.op === 'session.send');
  assert.deepEqual(sends.map(request => request.registrationId), ['host-new', 'host-new']);
  assert.ok(sends.every(request => request.requireAcknowledgement === true));
  assert.equal(sends[0].idempotencyKey, sends[1].idempotencyKey);
});

test('a delegated Host restores only the operator session’s saved custody and dispatches its continuation', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const { state, calls, dispatch } = reloadFixture(t, { hostOwner: service.principal, onRequest(request) {
    if (request.op === 'venue.attach') return { ok: true, projectionMode: 'muxed', muxedTools: ['venue_view'] };
    if (request.op === 'venue.executeMuxed') return { ok: true, result: { success: true } };
    return null;
  } });
  state.upsertVenue({ venueId: 'worktree', machineId: service.machineId, kind: 'worktree', prefix: 'repo', owner: actor.principal });
  state.attachVenue({ sessionId, hostId: 'host-old', venueId: 'worktree', owner: actor.principal, runtimeConfirmed: true });
  const claim = state.upsertClaim({
    sessionId, owner: actor.principal, machineId: service.machineId,
    resourceKind: 'worktree', resourceId: 'worktree', venueId: 'worktree', dirtyState: 'dirty',
  });
  state.upsertVenue({ venueId: 'unrelated', machineId: service.machineId, prefix: 'other', owner: actor.principal });
  state.updateSessionStatus(sessionId, { status: 'active', metadata: { suspendedVenues: [{ venueId: 'unrelated', prefix: 'other' }] } });
  const params = { sourceHostId: 'host-old', targetHostId: 'host-new' };
  const replacement = { ...service, connectionId: 'host-new' };
  assert.equal((await dispatch('hosts.reload', params, { ...service, principal: 'unrelated' })).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', params, replacement)).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', { ...params, sourceHostId: 'host-new' }, replacement)).code, 'forbidden');
  for (const op of ['sessions.stop', 'sessions.resume', 'sessions.send']) {
    assert.equal((await dispatch(op, { ...params, text: 'Not delegated' }, service)).code, 'forbidden');
  }
  assert.deepEqual(calls, []);

  const reload = scheduleReload({ async call(op, args) {
    assert.equal(op, 'hosts.reload');
    assert.equal(args.sourceHostId, 'host-old');
    const reply = await dispatch(op, { ...args, targetHostId: 'host-new' }, service);
    assert.equal(reply.ok, true, JSON.stringify(reply));
    assert.deepEqual(reply.result.reattachedVenues.map(attachment => attachment.venueId), ['worktree']);
    assert.deepEqual(reply.result.reattachErrors.map(({ venueId, code }) => [venueId, code]), [['unrelated', 'forbidden']]);
    return reply.result;
  } });
  await reload.queue();
  await reload.start();
  const continuation = calls.find(request => request.op === 'session.send');
  assert.equal(continuation?.registrationId, 'host-new');
  assert.equal(continuation.flushProjection, true);
  assert.match(continuation.text, /Active guidance fingerprint/u);
  const resumed = state.getSession(sessionId);
  assert.equal(resumed.owner, actor.principal);
  assert.equal(resumed.metadata.hostId, 'host-new');
  assert.deepEqual(state.getClaim(claim.claimId), claim);
  assert.equal(state.getVenue('worktree').owner, actor.principal);
  assert.equal(state.getVenue('worktree').lease.owner, actor.principal);
  assert.equal(state.getVenue('unrelated').lease ?? null, null);
  const roster = await dispatch('venues.muxRoster', { hostId: 'host-new', includeProjection: true }, replacement);
  assert.deepEqual(roster.result?.map(venue => venue.venueId), ['worktree'], JSON.stringify(roster));
  const { attachmentId, leaseId } = roster.result[0];
  assert.equal((await dispatch('venues.executeMuxed', {
    hostId: 'host-new', attachmentId, leaseId, name: 'view', arguments: { path: 'example.md' }, toolCallId: 'restored-read',
  }, replacement)).result?.success, true);
  assert.equal((await dispatch('venues.muxRoster', { hostId: 'host-new' }, service)).code, 'forbidden');
  assert.equal((await dispatch('sessions.send', { ...params, text: 'No reusable delegation' }, service)).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', params, service)).code, 'forbidden');
});

test('retrying one terminal reload keeps its continuation key and a later no-op reload gets a fresh key', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const { state, calls, dispatch } = reloadFixture(t, { hostOwner: service.principal });
  const originalGeneration = state.getSession(sessionId).lifecycleGeneration;
  const keys = [];
  const reload = scheduleReload({ async call(op, params) {
    assert.equal(op, 'hosts.reload');
    assert.ok(params.reloadKey);
    keys.push(params.reloadKey);
    const first = await dispatch(op, params, service);
    assert.equal(first.result?.deduplicated, true, JSON.stringify(first));
    if (keys.length === 1) {
      const retry = await dispatch(op, params, service);
      assert.equal(retry.result?.deduplicated, true, JSON.stringify(retry));
    }
    return first.result;
  } });
  await reload.queue();
  await reload.start();
  await reload.queue();
  await reload.start();
  const sends = calls.filter(request => request.op === 'session.send');
  assert.equal(sends.length, 2);
  assert.ok(sends[0].idempotencyKey);
  assert.notEqual(sends[0].idempotencyKey, sends[1].idempotencyKey);
  assert.notEqual(keys[0], keys[1]);
  assert.equal(state.getSession(sessionId).lifecycleGeneration, originalGeneration);
});

test('a Host drained while offline stays ineligible for new sessions after reconnecting', async t => {
  const { state, dispatch } = reloadFixture(t);
  state.upsertHost({ hostId: 'host-old', machineId: 'machine-a', status: 'offline' });
  const drained = await dispatch('hosts.reload', { hostId: 'host-old', sessionId: undefined });
  assert.equal(drained.result?.host.status, 'offline', JSON.stringify(drained));
  assert.equal(drained.result.host.guidanceDraining, true);
  assert.equal(state.getHost('host-old').guidanceDraining, true);
  const reconnected = state.upsertHost({ hostId: 'host-old', machineId: 'machine-a', status: 'online' });
  assert.equal(reconnected.guidanceDraining, true);
  assert.equal(reconnected.status, 'draining');
  assert.equal((await dispatch('sessions.instantiate', { hostId: 'host-old' })).code, 'conflict');
});

test('a replacement recovered after a failed resume can retry its failure turn after restart', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const failures = new Set(['session.resume', 'session.send']);
  const { state, calls, dispatch, restart } = reloadFixture(t, { hostOwner: service.principal, onRequest(request) {
    return failures.delete(request.op) ? { ok: false, code: 'host-unreachable', message: 'Fixture recovery interrupted' } : null;
  } });
  const args = { sourceHostId: 'host-old', targetHostId: 'host-new', reloadKey: 'fixture-recovery' };
  const initial = await dispatch('hosts.reload', args, service);
  assert.equal(initial.result?.recovered, true, JSON.stringify(initial));
  assert.match(initial.result.continuationError, /Fixture recovery interrupted/u);
  assert.equal(state.getSession(sessionId).guidanceReloadReceipt.recovered, true);
  assert.equal(state.getSession(sessionId).metadata.hostId, 'host-new');
  restart();
  const retried = await dispatch('hosts.reload', args, service);
  assert.equal(retried.result?.deduplicated, true, JSON.stringify(retried));
  assert.equal(retried.result.recovered, true);
  assert.equal(retried.result.continuationError, undefined);
  assert.deepEqual(calls.map(request => request.op), [
    'session.suspend', 'session.state.export', 'session.state.import', 'session.resume', 'session.resume', 'session.send', 'session.send',
  ]);
  const sends = calls.filter(request => request.op === 'session.send');
  assert.deepEqual(sends.map(request => request.registrationId), ['host-new', 'host-new']);
  assert.equal(sends[0].idempotencyKey, sends[1].idempotencyKey);
  assert.match(sends[1].text, /recovered on the replacement Host/u);
});

test('a source recovery turn does not consume the success continuation key on a later migration', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  let first = true;
  const { calls, dispatch } = reloadFixture(t, { hostOwner: service.principal, onRequest(request) {
    if (first && request.op === 'session.state.export') {
      first = false;
      return { ok: false, code: 'host-unreachable', message: 'Fixture handover interrupted' };
    }
    return null;
  } });
  const args = { sourceHostId: 'host-old', targetHostId: 'host-new', reloadKey: 'fixture-retry' };
  const failed = await dispatch('hosts.reload', args, service);
  assert.match(failed.message, /Fixture handover interrupted/u);
  assert.equal(failed.detail?.sourceRecoveryNoticeSent, true);
  assert.equal((await dispatch('hosts.reload', args, service)).result?.targetHostId, 'host-new');
  const sends = calls.filter(request => request.op === 'session.send');
  assert.deepEqual(sends.map(request => request.registrationId), ['host-old', 'host-new']);
  assert.match(sends[0].text, /Fixture handover interrupted/u);
  assert.match(sends[1].text, /Active guidance fingerprint/u);
  assert.notEqual(sends[0].idempotencyKey, sends[1].idempotencyKey);
});

test('a source recovery turn does not consume the replacement recovery key on retry', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const failures = new Set(['session.state.export', 'session.resume']);
  const dispatched = new Set();
  const { calls, dispatch, state } = reloadFixture(t, { hostOwner: service.principal, onRequest(request, _, hostId) {
    if ((request.op !== 'session.resume' || hostId === 'host-new') && failures.delete(request.op)) {
      return { ok: false, code: 'host-unreachable', message: `Fixture failed ${request.op}` };
    }
    if (request.op === 'session.send') dispatched.add(request.idempotencyKey);
    return null;
  } });
  const args = { sourceHostId: 'host-old', targetHostId: 'host-new', reloadKey: 'fixture-two-recoveries' };
  assert.match((await dispatch('hosts.reload', args, service)).message, /Fixture failed session.state.export/u);
  const retried = await dispatch('hosts.reload', args, service);
  assert.equal(retried.result?.recovered, true, JSON.stringify(retried));
  assert.equal(state.getSession(sessionId).guidanceReloadReceipt.continuationSent, true);
  const sends = calls.filter(request => request.op === 'session.send');
  assert.deepEqual(sends.map(request => request.registrationId), ['host-old', 'host-new']);
  assert.equal(dispatched.size, 2);
  assert.match(sends[1].text, /recovered on the replacement Host/u);
});

test('gateway-state keeps guidance private in session reads and writes', t => {
  const hostActor = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const { state } = reloadFixture(t, { hostOwner: hostActor.principal });
  const available = fingerprints('next');
  state.reportAvailableGuidance('host-old', { availableGuidanceFingerprint: available });
  state.acknowledgeGuidanceNotice('host-old', sessionId, available.digest, 'routine');
  const receipt = { previousDigest: fingerprints().digest, reason: 'fixture private reason' };
  state.migrateSessionHost(sessionId, { machineId: 'machine-a', status: 'active' }, { guidanceReloadReceipt: receipt });
  const request = (who, op, params) => {
    let reply;
    const stream = createGatewayStateStreamSession({
      stateStore: state, actor: who,
      isAuthenticatedProviderPrincipal: identity => identity.hostId === 'host-old' && identity.service === 'ahp-host'
        && identity.role === 'provider' && identity.machineId === hostActor.machineId && identity.principal === hostActor.principal
        && identity.connectionId === hostActor.connectionId,
      sendData: data => { reply = JSON.parse(data); },
      closeStream: () => assert.fail('Unexpected stream close'),
    });
    stream.onData(Buffer.from(`${JSON.stringify({ op, params })}\n`));
    stream.onClose();
    return reply;
  };
  const project = (who, op, params) => {
    const reply = request(who, op, params);
    assert.equal(reply.ok, true, JSON.stringify(reply));
    return op === 'sessions.list' ? reply.result.find(session => session.sessionId === sessionId) : reply.result;
  };
  for (const [op, params] of [['sessions.get', { sessionId }], ['sessions.list', {}]]) {
    for (const who of [
      { principal: 'other', machineId: 'machine-a', roles: ['state-reader'], allowedMachines: ['machine-a'] },
      { ...actor, roles: ['state-reader'], allowedMachines: ['machine-b'] },
      { ...actor, allowedMachines: ['machine-b'] },
      { ...hostActor, connectionId: 'host-new' },
      { ...hostActor, allowedMachines: ['machine-b'] },
    ]) {
      const session = project(who, op, params);
      assert.equal(session.metadata.hostId, 'host-old');
      assert.deepEqual(Object.keys(session).filter(key => /guidance/iu.test(key)), []);
    }
    for (const who of [{ ...actor, roles: ['state-reader'] }, hostActor, actor]) {
      const session = project(who, op, params);
      assert.equal(session.guidanceStatus, 'stale');
      assert.equal(session.loadedGuidanceFingerprint.digest, fingerprints().digest);
      assert.equal(session.availableGuidanceFingerprint.digest, available.digest);
      assert.equal(session.lastGuidanceNotifiedDigest, available.digest);
      assert.deepEqual(session.guidanceReloadReceipt, receipt);
    }
  }
  const scoped = { ...actor, allowedMachines: ['machine-b'] };
  const upsert = { sessionId, machineId: 'machine-a', title: 'Updated session' };
  const denied = request(scoped, 'sessions.upsert', upsert);
  assert.equal(denied.code, 'forbidden');
  assert.equal(denied.result, undefined);
  assert.deepEqual(project(actor, 'sessions.upsert', upsert).guidanceReloadReceipt, receipt);

  const status = { sessionId, status: 'idle' };
  const session = project(scoped, 'sessions.updateStatus', status);
  assert.equal(session.sessionId, sessionId);
  assert.deepEqual(Object.keys(session).filter(key => /guidance/iu.test(key)), []);
  assert.deepEqual(project(actor, 'sessions.updateStatus', status).guidanceReloadReceipt, receipt);
});

test('control projections omit a standalone reload receipt outside owner and machine scope', async t => {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const machineId = 'machine-a';
  state.upsertSession({ sessionId, machineId, owner: actor.principal, status: 'active' });
  const receipt = { previousDigest: fingerprints().digest, reason: 'fixture private reason' };
  state.migrateSessionHost(sessionId, { machineId, status: 'active' }, { guidanceReloadReceipt: receipt });
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [] });
  const call = (op, who) => control.dispatch({ op, params: { sessionId } }, who);
  const owner = { ...actor, roles: [] };
  for (const [op, getSession] of [
    ['sessions.get', reply => reply.result],
    ['sessions.list', reply => reply.result.find(record => record.sessionId === sessionId)],
    ['observatory.snapshot', reply => reply.result.sessions.find(record => record.sessionId === sessionId)],
  ]) {
    for (const who of [{ ...owner, principal: 'other' }, { ...owner, allowedMachines: ['machine-b'] }]) {
      const visible = getSession(await call(op, who));
      assert.equal(visible.sessionId, sessionId);
      assert.equal(Object.hasOwn(visible, 'guidanceReloadReceipt'), false);
    }
    assert.deepEqual(getSession(await call(op, owner)).guidanceReloadReceipt, receipt);
  }
});

test('control projections keep ownerless session guidance private', async t => {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const machineId = 'machine-a';
  const hostActor = { principal: 'svc-host', machineId, connectionId: 'host-old' };
  const guidance = fingerprints();
  state.upsertHost({ hostId: 'host-old', machineId, owner: hostActor.principal, guidanceFingerprint: guidance });
  state.upsertSession({ sessionId, machineId, metadata: { hostId: 'host-old' } });
  const receipt = { previousDigest: guidance.digest, reason: 'fixture private reason' };
  state.migrateSessionHost(sessionId, { machineId, status: 'active' }, { guidanceReloadReceipt: receipt });
  const control = createControlPlane({
    stateStore: state, listLiveProviders: () => [],
    isAuthenticatedProviderPrincipal: identity => identity.hostId === 'host-old'
      && identity.principal === hostActor.principal && identity.connectionId === hostActor.connectionId,
  });
  const call = (op, who) => control.dispatch({ op, params: { sessionId } }, who);
  for (const [op, sessions] of [
    ['sessions.get', result => [result]],
    ['sessions.list', result => result],
    ['observatory.snapshot', result => result.sessions],
  ]) {
    const project = async who => sessions((await call(op, who)).result).find(record => record.sessionId === sessionId);
    for (const who of [{ ...actor, roles: ['state-reader'] }, { ...actor, allowedMachines: ['machine-b'] }]) {
      const session = await project(who);
      assert.equal(session.owner, null);
      assert.deepEqual(Object.keys(session).filter(key => /guidance/iu.test(key)), []);
    }
    assert.deepEqual((await project(actor)).guidanceReloadReceipt, receipt);
  }
  assert.equal((await call('sessions.get', hostActor)).result.loadedGuidanceFingerprint.digest, guidance.digest);
});

test('Workbench reconnect uses the reload result while a superseding snapshot is pending', async () => {
  const html = renderObservatoryHtml();
  const reconnect = html.slice(html.indexOf('    async function reconnectChatAfterReload('), html.indexOf("    reloadGuidanceBtn.addEventListener('click'"));
  const refresh = html.slice(html.indexOf('    async function refreshSnapshot('), html.indexOf('    function refresh()'));
  const original = { sessionId, lifecycleGeneration: 1, revision: 1, status: 'active', metadata: { hostId: 'host-old' } };
  const result = { ...original, lifecycleGeneration: 2, revision: 2, metadata: { hostId: 'host-new' } };
  const latest = { ...result, lifecycleGeneration: 3, revision: 3, metadata: { hostId: 'host-latest' } };
  const requested = Promise.withResolvers();
  const overlapping = Promise.withResolvers();
  const replies = [requested.promise, overlapping.promise];
  const connected = [];
  const context = {
    activeSnap: { sessions: [original] }, snapshotSequence: 0, chatHostId: 'host-old', chatSessionId: sessionId, chatWs: null,
    rpc: () => replies.shift(), log: message => assert.fail(message),
    connectChatSession(session) { connected.push(session.metadata.hostId); },
  };
  runInNewContext(`${refresh}\n${reconnect}\nfunction refresh() { return refreshSnapshot(() => {}); }`, context);
  const reconnection = context.reconnectChatAfterReload(sessionId, result);
  const newerRefresh = context.refresh();
  requested.resolve({ sessions: [original] });
  await reconnection;
  assert.deepEqual(connected, ['host-new']);
  overlapping.resolve({ sessions: [latest] });
  await newerRefresh;
  replies.push(Promise.resolve({ sessions: [latest] }));
  await context.reconnectChatAfterReload(sessionId, result);
  assert.deepEqual(connected, ['host-new', 'host-latest']);
});

test('Workbench preserves an unsent SSO draft only when reconnecting the same session', async () => {
  const html = renderObservatoryHtml({ authMode: 'sso' });
  const uiState = html.slice(html.indexOf("    const UI_PREFIX = 'aperture.ui.';"), html.indexOf('    function copyText('));
  const connect = html.slice(html.indexOf('    async function connectChatSession('), html.indexOf('    function sendPrompt('));
  const noop = () => {};
  const element = () => ({ style: {}, classList: { add: noop } });
  const sockets = [];
  const storage = new Map([['aperture.ui.draft.other-session', 'stored draft']]);
  const context = {
    uiAuthMode: 'sso', launchToken: null, directBearer: null, document: { getElementById: element },
    window: { location: { protocol: 'https:', host: 'example.org' }, localStorage: {
      getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value),
    } },
    WebSocket: class {
      constructor(url) { sockets.push(url); }
      addEventListener() {}
      close() {}
    },
    activeSnap: null, activeWsCleanup: null, chatConnectingSessionId: null, chatHostId: 'host-old',
    chatSessionId: sessionId, chatSessionStatus: 'active', chatLifecycleGeneration: null, chatUri: null,
    wasUpgradePaused: false, wasSuspended: false, chatWs: null, snapshotSequence: 0,
    partNodes: new Map(), seenTurnIds: new Set(), transcriptEl: { replaceChildren: noop },
    chatInputEl: { value: 'unsent prompt' }, chatSendBtn: {}, quickAttachBtn: {},
    showAlert: noop, updatePrDrawerVisibility: noop, renderSessionList: noop, renderSelectedWorktrees: noop, setWsStatus: noop,
  };
  runInNewContext(`${uiState}\n${connect}`, context);
  const current = { sessionId, provider: 'ahp', status: 'active', metadata: { hostId: 'host-new' } };
  await context.connectChatSession(current);
  assert.match(sockets[0], /\/host-new\/ahp$/u);
  assert.equal(context.chatInputEl.value, 'unsent prompt');
  context.activeWsCleanup('test disconnect');
  await context.connectChatSession(current);
  assert.equal(context.chatInputEl.value, 'unsent prompt');
  await context.connectChatSession({ ...current, sessionId: 'other-session' });
  assert.equal(context.chatInputEl.value, '');
  assert.deepEqual([...storage].filter(([key]) => key.startsWith('aperture.ui.draft.')), [
    ['aperture.ui.draft.other-session', 'stored draft'],
  ]);
  context.activeWsCleanup('test complete');
});

test('only an authenticated retry can report a failed migrated continuation without flushing again', async t => {
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old', roles: [] };
  const { calls, dispatch, restart } = reloadFixture(t, { hostOwner: service.principal, onRequest(request) {
    if (request.op === 'session.send' && request.flushProjection) {
      return { ok: false, code: 'host-send-failed', message: 'Fixture projection publication failed' };
    }
    return null;
  } });
  const args = { sourceHostId: 'host-old', targetHostId: 'host-new', reloadKey: 'fixture-notice' };
  assert.match((await dispatch('hosts.reload', args, service)).result?.continuationError, /publication failed/u);
  restart();
  const report = { ...args, reportContinuationFailure: true };
  assert.equal((await dispatch('hosts.reload', { ...report, reloadKey: 'not-the-original' }, service)).code, 'forbidden');
  assert.equal((await dispatch('hosts.reload', report, service)).result?.failureNoticeSent, true);
  assert.equal((await dispatch('hosts.reload', report, service)).result?.failureNoticeSent, true);
  const sends = calls.filter(request => request.op === 'session.send');
  assert.equal(sends.length, 2);
  assert.equal(sends[1].registrationId, 'host-new');
  assert.notEqual(sends[1].flushProjection, true);
  assert.match(sends[1].text, /Resend the last request/u);
});

test('the authenticated current Host can acknowledge guidance on an operator-owned session', async t => {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const machineId = 'machine-a';
  const hostActor = { principal: 'host-service@example.org', machineId, roles: [] };
  for (const hostId of ['host-old', 'host-next']) {
    state.upsertHost({ hostId, machineId, owner: hostActor.principal, guidanceFingerprint: fingerprints() });
  }
  state.upsertSession({ sessionId, machineId, owner: actor.principal, metadata: { hostId: 'host-old' } });
  const next = fingerprints('next');
  state.reportAvailableGuidance('host-old', { availableGuidanceFingerprint: next });
  let registeredHost = 'host-next';
  const control = createControlPlane({
    stateStore: state, listLiveProviders: () => [],
    isAuthenticatedProviderPrincipal: identity => identity.hostId === registeredHost && identity.service === 'ahp-host'
      && identity.role === 'provider' && identity.machineId === machineId && identity.principal === hostActor.principal,
  });
  const call = (op, params) => control.dispatch({ op, params }, hostActor);
  const ack = { sessionId, hostId: 'host-old', digest: next.digest, severity: 'routine' };
  assert.equal((await call('sessions.get', { sessionId })).result.owner, actor.principal);
  assert.equal((await call('hosts.ackGuidanceNotice', ack)).code, 'forbidden');
  assert.equal((await call('hosts.ackGuidanceNotice', { ...ack, hostId: 'host-next' })).code, 'forbidden');
  registeredHost = 'host-old';
  assert.equal((await call('hosts.ackGuidanceNotice', ack)).result.acknowledged, true);
  assert.equal(state.getSession(sessionId).lastGuidanceNotifiedDigest, next.digest);
});

test('a disconnected legacy Host never sends lifecycle commands to the replacement on its route', async t => {
  const { state, providers, opens, dispatch } = reloadFixture(t, { status: 'suspended', legacySource: true });
  providers.shift();
  const reply = await dispatch('sessions.resume');
  assert.equal(reply.code, 'host-unreachable');
  assert.deepEqual(opens, []);
  assert.equal(state.getSession(sessionId).status, 'suspended');
});

test('reload still verifies quiet when Gateway suspended state is unconfirmed, including a cold Host', async t => {
  const lifecycle = createHostSessionLifecycle({ sessionCache: new Map() });
  t.after(() => lifecycle.dispose());
  const coldAck = await lifecycle.suspend(sessionId, {
    checkQuiet() { assert.fail('A cold Host has no runtime to inspect'); },
  });
  assert.equal(coldAck.ahpIdle, true);
  assert.equal(coldAck.queuedTurns, 0);
  let busy = true;
  const service = { principal: 'svc-host', machineId: 'machine-a', connectionId: 'host-old' };
  const { calls, dispatch } = reloadFixture(t, {
    status: 'suspended', hostOwner: service.principal,
    onRequest(request) {
      if (request.op !== 'session.suspend' || request.requireQuiet !== true) return null;
      return busy ? { ok: false, code: 'session-not-idle', ahpIdle: false, queuedTurns: 1 } : coldAck;
    },
  });
  const args = { sourceHostId: 'host-old', targetHostId: 'host-new', reloadKey: 'fixture-quiet-retry' };
  assert.equal((await dispatch('hosts.reload', args, service)).code, 'session-not-idle');
  assert.deepEqual(calls.map(request => [request.op, request.requireQuiet]), [['session.suspend', true]]);
  calls.length = 0;
  busy = false;
  const reply = await dispatch('hosts.reload', args, service);
  assert.equal(reply.result?.targetHostId, 'host-new', JSON.stringify(reply));
  assert.deepEqual(calls.map(request => request.op), ['session.suspend', 'session.state.export', 'session.state.import', 'session.resume', 'session.send']);
});

test('a failed Venue detach leaves a flushed suspended session with its attachment and dirty custody saved', async t => {
  const { state, dispatch, calls } = reloadFixture(t, {
    onRequest(request, store) {
      if (request.op !== 'venue.detach') return null;
      assert.equal(store.getSession(sessionId).status, 'suspended');
      return { ok: false, code: 'detach-failed' };
    },
  });
  state.upsertVenue({ venueId: 'worktree', machineId: 'machine-a', kind: 'worktree', prefix: 'repo', owner: actor.principal });
  const lease = state.attachVenue({ sessionId, venueId: 'worktree', runtimeConfirmed: true });
  const claim = state.upsertClaim({
    sessionId, owner: actor.principal, machineId: 'machine-a', resourceKind: 'worktree', resourceId: 'worktree', venueId: 'worktree', dirtyState: 'dirty',
  });
  let flushedCheckpoint;
  const flush = state.flush;
  state.flush = () => {
    flushedCheckpoint = state.getSession(sessionId);
    return flush();
  };
  assert.equal((await dispatch('hosts.reload', { targetHostId: 'host-new' })).code, 'detach-unconfirmed');
  assert.deepEqual(calls.map(request => request.op), ['session.suspend', 'venue.detach']);
  const checkpoint = state.getSession(sessionId);
  assert.deepEqual(checkpoint, flushedCheckpoint);
  assert.equal(checkpoint.status, 'suspended');
  assert.equal(checkpoint.metadata.hostSuspended, true);
  assert.equal(checkpoint.metadata.pendingMigrationTargetHostId ?? null, null);
  assert.deepEqual(checkpoint.metadata.suspendedVenues, [{ venueId: 'worktree', prefix: 'repo' }]);
  assert.equal(checkpoint.metadata.suspendedVenueDescriptors[0].claimId, claim.claimId);
  assert.equal(state.getClaim(claim.claimId).dirtyState, 'dirty');
  assert.equal(state.getVenue('worktree').lease.leaseId, lease.leaseId);
  const recovered = await dispatch('sessions.resume', { reattachVenues: false });
  assert.equal(recovered.result?.session.status, 'active', JSON.stringify(recovered));
  assert.equal(recovered.result.session.metadata.hostId, 'host-old');
});

test('an online Host record without a live provider does not make reload target selection ambiguous', async t => {
  const { state, host, calls, dispatch } = reloadFixture(t);
  assert.equal(host('host-orphaned').status, 'online');
  state.reportAvailableGuidance('host-old', { availableGuidanceFingerprint: fingerprints('next') });
  const reply = await dispatch('hosts.reload');
  assert.equal(reply.result?.targetHostId, 'host-new', JSON.stringify(reply));
  assert.deepEqual(calls.map(request => request.registrationId), ['host-old', 'host-old', 'host-new', 'host-new']);
});

function prepareFleet(root) {
  const base = join(root, 'base');
  const worktree = join(root, 'writable-knowledge-worktree');
  const knowledge = join(root, 'mirror');
  put(join(base, 'AGENTS.md'), 'Base guidance');
  const overlay = join('aperture', 'host-overlay', 'AGENTS.md');
  put(join(knowledge, overlay), 'Original guidance');
  const hostDir = generation => join(root, `context-${generation}`);
  const hostProjection = generation => buildProjectedContext({
    targetKind: 'host', outputDir: hostDir(generation), baseLayer: { rootDir: base, slotOrRef: 'base-a' },
    knowledgeLayer: { rootDir: knowledge, sourceRepoKey: 'example/knowledge', slotOrRef: `ref-${generation}` },
  });
  const first = hostProjection(1);
  const provenance = readFileSync(join(first.outputDir, 'harness-provenance.json'), 'utf8');
  const a = readProjectedGuidanceFingerprint(join(first.outputDir, 'harness-provenance.json'));
  const upstream = JSON.parse(provenance).files.find(file => file.path === 'AGENTS.md');
  assert.equal(upstream.sourceRepoKey, 'example/knowledge');
  put(join(worktree, overlay), 'Updated guidance');
  put(join(knowledge, overlay), readFileSync(join(worktree, overlay)));
  const second = hostProjection(2);
  const b = readProjectedGuidanceFingerprint(join(second.outputDir, 'harness-provenance.json'));

  const nodeFacts = ['win32', 'linux'].map((os, index) => {
    const machineId = ['machine-a', 'machine-b'][index];
    const homeDir = join(root, `${machineId}-home`);
    const sync = join(homeDir, 'sync');
    mkdirSync(sync, { recursive: true });
    return { machineId, os, homeDir, syncRoots: [sync], authorizedPaths: [sync] };
  });
  const projections = new Map(nodeFacts.map(facts => {
    const projectedDir = join(root, `${facts.machineId}-projection`);
    const projection = buildProjectedContext({
      targetKind: 'machine-venue', outputDir: projectedDir, machineFacts: facts, baseLayer: { rootDir: base },
    });
    const stateDir = join(root, `${facts.machineId}-state`);
    mkdirSync(stateDir);
    const spec = buildMachineVenueContainerSpec({
      machineId: facts.machineId, projectedDir, stateDir, homeDir: facts.homeDir, authorizedRoots: facts.authorizedPaths,
      image: 'registry.example.org/aperture/venue:1',
    });
    assert.equal(spec.mounts.find(mount => mount.target === '/workspace').readOnly, true);
    return [facts.machineId, { ...projection, facts, data: spec.mounts.find(mount => mount.target === '/data/1').source }];
  }));
  const sourceState = join(root, 'host-state-old');
  const targetState = join(root, 'host-state-new');
  const transcript = JSON.stringify({ type: 'user.message', data: { content: 'Keep this conversation' } }) + '\n';
  const transcriptPath = join('session-state', sessionId, 'events.jsonl');
  put(join(sourceState, transcriptPath), transcript);
  return { first, provenance, a, b, worktree, upstream, nodeFacts, projections, sourceState, targetState, transcript, transcriptPath };
}

async function exerciseFleet(t, fleet) {
  const { first, provenance, a, b, worktree, upstream, nodeFacts, projections, sourceState, targetState, transcript, transcriptPath } = fleet;
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const hosts = [
    { hostId: 'host-old', machineId: 'machine-a', guidanceFingerprint: a },
    { hostId: 'host-new', machineId: 'machine-a', guidanceFingerprint: b },
  ];
  for (const host of hosts) state.upsertHost({ ...host, owner: actor.principal, capabilities: [VENUE_MUX_CAPABILITY],
    metadata: { venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS } });
  state.upsertSession({ sessionId, machineId: 'machine-a', owner: actor.principal, provider: 'ahp', metadata: { hostId: 'host-old' } });
  const claim = state.upsertClaim({
    sessionId, resourceId: 'knowledge-worktree', resourceKind: 'worktree', owner: actor.principal,
    repo: upstream.sourceRepoKey, machineId: 'machine-a', path: worktree, dirtyState: 'dirty',
  });
  reconcileBlueprintToGateway({ stateStore: state, blueprint: { machines: nodeFacts.map(({ machineId, authorizedPaths }) => ({
    machineId, machineVenue: { enabled: true, authorizedPaths },
  })) } });
  const route = (service, machineId, metadata) => ({ service, role: 'provider', machineId, metadata,
    principal: actor.principal, registrationId: `${service}-${metadata.hostId ?? metadata.venueId}` });
  const providers = [...hosts.map(host => route('ahp-host', host.machineId, { hostId: host.hostId })),
    ...nodeFacts.map(facts => route('venue', facts.machineId, { venueId: facts.machineId }))];
  const resumeOps = [];
  const continuations = [];
  let busy = true;
  const mountedTools = ['create', 'view', 'glob'];
  const nativeTools = mountedTools.map(nativeName => {
    const parameters = structuredClone(CORE_VENUE_TOOL_SCHEMAS[nativeName]);
    delete parameters.properties.venue;
    parameters.required = parameters.required.filter(name => name !== 'venue');
    return { nativeName, parameters, definition: { inputSchema: parameters } };
  });
  const control = createControlPlane({
    stateStore: state,
    refreshProjectedVenue: venue => projections.get(venue.venueId),
    isAuthenticatedProviderPrincipal: identity => identity.principal === actor.principal && providers.some(provider =>
      provider.service === identity.service && provider.role === identity.role && provider.machineId === identity.machineId
      && provider.metadata.hostId === identity.hostId),
    listLiveProviders: (filter = {}) => providers.filter(provider => Object.entries(filter).every(([key, value]) => provider[key] === value)),
    openHubStream: async ({ service, machineId, registrationId, providerVenueId, providerHostId }) => {
      const provider = providers.find(p => p.service === service && p.machineId === machineId
        && (!registrationId || p.registrationId === registrationId)
        && (!providerHostId || p.metadata.hostId === providerHostId)
        && (!providerVenueId || p.metadata.venueId === providerVenueId));
      assert.ok(provider, `${service} on ${machineId} (${registrationId})`);
      return fakeStream(provider, request => {
        const { op } = request;
        if (op === 'session.suspend') {
          assert.equal(provider.metadata.hostId, 'host-old');
          if (busy) return { ok: false, code: 'session-not-idle', ahpIdle: false, queuedTurns: 1 };
          return { ok: true, sessionId, suspended: true, ahpIdle: true, queuedTurns: 0 };
        }
        if (op === 'session.state.export') {
          assert.equal(provider.metadata.hostId, 'host-old');
          return { ok: true, ...exportSessionStateFiles(sourceState, sessionId) };
        }
        if (op === 'session.state.import') {
          assert.equal(provider.metadata.hostId, 'host-new');
          return { ok: true, ...importSessionStateFiles(targetState, sessionId, request.files) };
        }
        if (op === 'session.resume' || op === 'session.send') {
          assert.equal(provider.metadata.hostId, 'host-new');
          resumeOps.push(request);
          return { ok: true, sessionId, sessionUri: `ahp-session:/${sessionId}` };
        }
        if (op === 'venue.attach') {
          assert.equal(request.providerHostId, request.hostId);
          const current = projections.get(provider.metadata.venueId);
          const { tools, ...projection } = projectVenueTools({ prefix: request.prefix, tools: nativeTools, projectionMode: request.projectionMode });
          return { ok: true, ...projection, projectedTools: tools, platform: current.facts.os,
            customizations: [{ uri: `aperture-venue://${current.facts.machineId}/guidance` }] };
        }
        if (op === 'venue.detach') return { ok: true };
        assert.equal(op, 'venue.executeMuxed');
        const current = projections.get(provider.metadata.venueId);
        assert.match(readFileSync(join(current.outputDir, 'AGENTS.md'), 'utf8'), /Base guidance/u);
        const args = request.arguments;
        if (request.name === 'create') {
          assert.equal(current.facts.os, 'win32');
          for (const { data } of projections.values()) put(join(data, args.path), args.file_text);
        }
        const content = request.name === 'view' ? readFileSync(join(current.data, args.path), 'utf8') : readdirSync(current.data).join('\n');
        return { ok: true, result: { success: true, content: [{ text: content }] } };
      });
    },
  });
  const dispatch = (op, params) => control.dispatch({ op, params }, actor);
  async function rpc(op, params) {
    const reply = await dispatch(op, params);
    assert.equal(reply.ok, true, JSON.stringify(reply));
    return reply.result;
  }
  function tools(hostId) {
    const muxer = createVenueToolMuxer({ async getAttachments() {
      const roster = await rpc('venues.muxRoster', { hostId, sessionId });
      return roster.map(attachment => ({ ...attachment, executor: call => rpc('venues.executeMuxed', {
        ...call, hostId, sessionId, attachmentId: attachment.attachmentId, leaseId: attachment.leaseId,
      }) }));
    } });
    return buildControlToolsForSession({
      hostId, muxer, defineTool: (name, options) => ({ name, ...options }), controlClient: { call: rpc },
      reloadControlClient: { call: rpc },
      getSessionId: () => sessionId, getSession: () => ({}),
      scheduleContinuation: update => {
        update.pendingMap.set(sessionId, { notes: [update.prompt] });
        continuations.push(update);
      },
    });
  }
  for (const { machineId } of nodeFacts) await rpc('venues.refresh', { venueId: machineId });
  const sourceTools = tools('host-old');
  const callTool = (definitions, name, args) => definitions.find(tool => tool.name === name).handler({
    ...args, ...(args.venue ? { venue: state.getVenue(args.venue).prefix } : {}),
  }, { toolCallId: `${name}-${args.venue}` });
  const attached = JSON.parse(await callTool(sourceTools, 'aperture_venues_attach', { venueIds: [...projections.keys()] }));
  assert.deepEqual(attached.attachments.map(item => item.ok), [true, true]);
  assert.equal(attached.requiresTurnBoundary, true);
  assert.equal(continuations.length, 1);
  continuations.pop().pendingMap.delete(sessionId);
  await callTool(sourceTools, 'venue_create', { venue: 'machine-a', path: 'Test.md', file_text: 'Sync example: 2026-01-02' });
  await rpc('hosts.reportAvailableGuidance', { hostId: 'host-old', availableGuidanceFingerprint: b });
  assert.equal((await rpc('sessions.get', { sessionId })).guidanceStatus, 'stale');
  assert.equal((await dispatch('hosts.reload', { sessionId })).code, 'session-not-idle');
  assert.equal(state.listAttachments({ status: 'attached' }).length, 2);
  busy = false;
  const reload = sourceTools.find(tool => tool.name === 'aperture_host_reload');
  assert.equal(reload.isTerminal, true);
  await reload.handler({ sessionId: 'not-this-session' });
  await reload.handler({});
  assert.equal(continuations.length, 1);
  assert.equal(resumeOps.length, 0);
  await continuations[0].dispatchTurn();
  assert.deepEqual(resumeOps.map(request => request.op), ['session.resume', 'session.send']);
  assert.match(resumeOps[1].text, new RegExp(b.digest, 'u'));
  assert.equal(resumeOps[1].flushProjection, true);
  assert.equal(readFileSync(join(targetState, transcriptPath), 'utf8'), transcript);
  assert.equal(state.getClaim(claim.claimId).dirtyState, 'dirty');
  assert.equal(state.getSession(sessionId).loadedGuidanceFingerprint.digest, b.digest);
  assert.equal(state.getSession(sessionId).guidanceStatus, 'current');
  assert.deepEqual(state.listAttachments({ status: 'attached' }).map(att => att.hostId), ['host-new', 'host-new']);
  const targetTools = tools('host-new');
  assert.deepEqual(await Promise.all(nodeFacts.flatMap(({ machineId }) => [
    callTool(targetTools, 'venue_glob', { venue: machineId, pattern: '*.md' }),
    callTool(targetTools, 'venue_view', { venue: machineId, path: 'Test.md' }),
  ])), ['Test.md', 'Sync example: 2026-01-02', 'Test.md', 'Sync example: 2026-01-02']);
  for (const { homeDir } of nodeFacts) assert.deepEqual(readdirSync(homeDir), ['sync']);
  assert.equal(readFileSync(join(first.outputDir, 'harness-provenance.json'), 'utf8'), provenance);
  assert.equal(readFileSync(join(first.outputDir, 'AGENTS.md'), 'utf8'), 'Original guidance');
  assert.equal(existsSync(join(first.outputDir, '.git')), false);
  if (process.platform !== 'win32') assert.equal(lstatSync(join(first.outputDir, 'AGENTS.md')).mode & 0o222, 0);
}

describe('published Host and Machine Venue projections', () => {
  let directory;
  let fleet;
  before(() => {
    directory = prepareDirectory();
    fleet = prepareFleet(directory.root);
  });
  after(() => directory?.dispose());
  test('Host startup refuses to place durable session state inside its guidance projection', async () => {
    const workspace = fleet.first.outputDir;
    const baseDir = join(workspace, 'misplaced-state');
    await assert.rejects(startProductionAhpHost({ connector: {}, hostId: 'host-old', machineId: 'machine-a', workspace, baseDir }),
      /Host state must be outside the read-only guidance workspace/u);
    assert.equal(existsSync(baseDir), false);
  });
  test('the terminal reload tool migrates the session and restores its mixed-platform Venue tool routes', t => exerciseFleet(t, fleet));
});

test('guidance writes enforce machine and owner scope and retain old and future record formats', async t => {
  const { root, dispose } = prepareDirectory();
  const a = fingerprints(), b = fingerprints('b');
  const statePath = put(join(root, 'state.json'), JSON.stringify({
    schemaVersion: 1,
    hosts: {
      'host-old': { hostId: 'host-old', machineId: 'machine-a', owner: actor.principal, status: 'online', revision: 1, future: 'keep' },
      future: { schemaVersion: 2, hostId: 'future', machineId: 'machine-a', owner: actor.principal, revision: 1, future: 'keep' },
    },
    sessions: {
      [sessionId]: { sessionId, machineId: 'machine-a', owner: actor.principal, status: 'active', metadata: { hostId: 'host-old' }, revision: 1, future: 'keep' },
      future: { schemaVersion: 2, sessionId: 'future', machineId: 'machine-a', owner: actor.principal, status: 'active', metadata: { hostId: 'host-old' }, revision: 1 },
    },
  }));
  let state;
  t.after(() => { try { state?.close(); } finally { dispose(); } });
  state = createGatewayStateStore({ statePath, flushMode: 'manual' });
  const future = state.getSession('future');
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [] });
  const call = (op, params, who = actor) => control.dispatch({ op, params }, who);
  state.upsertHost({ hostId: 'host-old', machineId: 'machine-a', guidanceFingerprint: a });
  const report = { hostId: 'host-old', availableGuidanceFingerprint: b };
  const other = { principal: 'other@example.org', roles: [] };
  assert.equal((await call('hosts.reportAvailableGuidance', report, other)).code, 'forbidden');
  assert.equal((await call('hosts.reload', { sessionId }, { ...actor, allowedMachines: ['machine-b'] })).code, 'forbidden');
  assert.equal((await call('hosts.reload', { sessionId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reload', { hostId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reload', { sessionId, targetHostId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reportAvailableGuidance', { ...report, hostId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reportAvailableGuidance', report)).result.guidanceStatus, 'stale');
  assert.equal((await call('hosts.get', { hostId: 'host-old' })).result.future, 'keep');
  assert.deepEqual(state.getSession('future'), future);
  assert.equal((await call('sessions.list', {}, other)).result.find(item => item.sessionId === sessionId).guidanceStatus, undefined);
  const session = (await call('observatory.snapshot', {})).result.sessions.find(item => item.sessionId === sessionId);
  assert.equal(session.future, 'keep');
  assert.equal(session.loadedGuidanceFingerprint.digest, a.digest);
  assert.equal(session.availableGuidanceFingerprint.digest, b.digest);
  const ack = { hostId: 'host-old', sessionId, digest: b.digest, severity: 'routine' };
  assert.equal((await call('hosts.ackGuidanceNotice', ack)).result.acknowledged, true);
  assert.equal((await call('hosts.ackGuidanceNotice', ack)).result.acknowledged, false);
  assert.equal((await call('hosts.reload', { hostId: 'host-old' })).result.host.status, 'draining');
  assert.equal(state.upsertHost({ hostId: 'host-old', machineId: 'machine-a', status: 'online' }).status, 'draining');
  assert.equal(state.getSession(sessionId).status, 'active');
  state.flush();
  const persisted = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(persisted.sessions[sessionId].lastGuidanceNotifiedDigest, b.digest);
  assert.equal(persisted.sessions.future.schemaVersion, 2);
});

test('hosts.get redacts guidance on ownerless Hosts for unrelated callers but preserves it for admins and the authenticated Host', async t => {
  const a = fingerprints('a'), b = fingerprints('b');
  const state = createGatewayStateStore();
  t.after(() => state.close());
  state.upsertHost({ hostId: 'host-unowned', machineId: 'machine-a', guidanceFingerprint: a });
  state.reportAvailableGuidance('host-unowned', { availableGuidanceFingerprint: b });
  const hostActor = { principal: 'host-svc@example.org', machineId: 'machine-a', connectionId: 'conn-1', roles: [] };
  const control = createControlPlane({
    stateStore: state,
    listLiveProviders: () => [],
    isAuthenticatedProviderPrincipal: identity => identity.hostId === 'host-unowned'
      && identity.principal === hostActor.principal && identity.connectionId === hostActor.connectionId,
  });
  const call = (who) => control.dispatch({ op: 'hosts.get', params: { hostId: 'host-unowned' } }, who);
  const reader = { principal: 'reader@example.org', allowedMachines: ['machine-a'], roles: [] };
  const adminActor = { principal: 'admin@example.org', allowedMachines: ['machine-a'], roles: ['admin'] };
  const redacted = (await call(reader)).result;
  assert.equal(redacted.hostId, 'host-unowned');
  assert.equal(redacted.guidanceFingerprint, undefined);
  assert.equal(redacted.availableGuidanceFingerprint, undefined);
  assert.equal(redacted.guidanceStatus, undefined);
  assert.equal((await call(hostActor)).result.guidanceFingerprint.digest, a.digest);
  assert.equal((await call(adminActor)).result.availableGuidanceFingerprint.digest, b.digest);
});
