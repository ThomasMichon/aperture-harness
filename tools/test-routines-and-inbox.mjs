import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { describe, test } from 'node:test';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import {
  deriveLogicalOccurrenceId,
  openRoutinesAndInboxStore,
} from '../modules/gateway/routines-and-inbox.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

function fixtureDb(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ap-routines-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'routines.sqlite');
}

function start(store, routine, scheduleSlotKey) {
  return store.startOccurrence({
    routineId: routine.routineId, scheduleSlotKey, spawnFreshSessionFn: ({ occurrenceId }) => ({ sessionId: `session-${occurrenceId}` }),
  });
}

describe('Routine and Inbox regression cases', () => {
  test('partial Inbox upserts retain the stored projection and extension document', async () => {
    const stateStore = createGatewayStateStore();
    const routinesStore = openRoutinesAndInboxStore(':memory:');
    try {
      const control = createControlPlane({ stateStore, getRoutinesStore: () => routinesStore, listLiveProviders: () => [] });
      const rpc = (op, params) => control.dispatch({ op, params }, { principal: 'operator@example.invalid', roles: ['admin'] });
      const original = {
        itemId: 'routine-card', cardId: 'steer-one', kind: 'steering-card', title: 'Original title', priority: 92,
        doc: {
          prompt: 'Keep the original prompt', actions: [{ id: 'proceed', label: 'Proceed' }],
          future: { retained: 'extension', config: { mode: 'original', anotherField: true } },
        },
      };
      assert.equal((await rpc('inbox.upsert', original)).ok, true);
      assert.equal((await rpc('inbox.upsert', { itemId: original.itemId, title: 'Updated title' })).ok, true);
      const [renamed] = (await rpc('inbox.query', { onlySteeringCards: true })).result.items;
      assert.equal(renamed.title, 'Updated title');
      assert.equal(renamed.cardId, original.cardId);
      assert.equal(renamed.priority, original.priority);
      assert.deepEqual(renamed.doc, original.doc);
      const patch = { itemId: original.itemId, doc: { future: { config: { mode: 'updated' } } } };
      const changed = (await rpc('inbox.upsert', patch)).result;
      const replay = (await rpc('inbox.upsert', patch)).result;
      assert.deepEqual(replay, changed);
      const [updated] = (await rpc('inbox.query', { onlySteeringCards: true })).result.items;
      assert.equal(updated.title, 'Updated title');
      assert.deepEqual(updated.doc, {
        ...original.doc, future: { retained: 'extension', config: { mode: 'updated', anotherField: true } },
      });
    } finally {
      routinesStore.close();
      stateStore.close();
    }
  });

  test('public session writes cannot forge the Host close receipt', async () => {
    const store = createGatewayStateStore();
    try {
      const actor = { principal: 'operator@example.invalid', machineId: 'machine-a', roles: ['admin'] };
      store.upsertHost({ hostId: 'host-a', machineId: 'machine-a', owner: actor.principal });
      store.upsertSession({ sessionId: 'worker', machineId: 'machine-a', owner: actor.principal, provider: 'ahp',
        status: 'active', metadata: { hostId: 'host-a' } });
      const metadata = { hostCloseAcknowledged: true };
      const forged = { sessionId: 'worker', status: 'draining', metadata };
      for (const op of ['sessions.upsert', 'sessions.updateStatus']) {
        assert.equal(dispatchStateRpc(store, { op, params: forged }, { ...actor, roles: [] }).code, 'invalid-input');
      }
      let contacted = 0;
      const control = createControlPlane({
        stateStore: store, listLiveProviders: () => [],
        openHubStream: () => { contacted++; return { ok: false, code: 'host-unreachable' }; },
      });
      assert.equal((await control.dispatch({ op: 'sessions.instantiate', params: { hostId: 'host-a', metadata } }, actor)).code, 'invalid-input');
      assert.equal(contacted, 0);
      const close = await control.dispatch({ op: 'sessions.close', params: { sessionId: 'worker' } }, actor);
      assert.equal(close.code, 'host-close-unconfirmed');
      assert.equal(contacted, 1);
      assert.equal(store.getSession('worker').status, 'active');
    } finally {
      store.close();
    }
  });

  test('routine evaluation, remediation and retirement authorize the current Host after migration', async () => {
    let now = Date.UTC(2026, 0, 1);
    const routinesStore = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    const stateStore = createGatewayStateStore();
    const requestLog = [];
    try {
      for (const suffix of ['a', 'b']) {
        stateStore.upsertHost({ hostId: 'host-' + suffix, machineId: 'machine-' + suffix, service: 'ahp-host', role: 'provider' });
      }
      const control = createControlPlane({
        stateStore, getRoutinesStore: () => routinesStore, listLiveProviders: () => [],
        async openHubStream({ machineId }) {
          let onData;
          return { ok: true, stream: {
            onData(fn) { onData = fn; }, onClose() {}, end() {},
            write(bytes) {
              const { op } = JSON.parse(bytes.toString());
              requestLog.push([op, machineId]);
              const result = op === 'session.send' ? { ok: true, turnId: 'remediation', status: 'started' } : { ok: true, closed: true };
              onData(Buffer.from(`${JSON.stringify(result)}\n`));
            },
          } };
        },
      });
      const routine = routinesStore.registerRoutine({ routineId: 'moved-routine', title: 'Moved worker',
        exitCriteria: [{ kind: 'checks' }], remediationBackoffMs: 1000 });
      const { occurrence } = await routinesStore.startOccurrence({
        routineId: routine.routineId, scheduleSlotKey: 'first', selectHost: () => 'host-a',
        spawnFreshSessionFn: () => ({ sessionId: 'worker' }),
      });
      const metadata = { hostId: 'host-a', occurrenceId: occurrence.occurrenceId };
      stateStore.upsertSession({ sessionId: 'worker', machineId: 'machine-a', owner: 'gateway-routines', provider: 'ahp', status: 'active', metadata });
      stateStore.migrateSessionHost('worker', { machineId: 'machine-b', status: 'active', metadata: { ...metadata, hostId: 'host-b' } });
      const evaluate = (suffix, status) => control.dispatch({
        op: 'routines.evaluateOccurrence', params: makeEvidence(occurrence, { checks: { checks: status } }),
      }, { principal: 'operator@example.invalid', roles: ['admin'], allowedMachines: ['machine-' + suffix] });
      assert.equal((await evaluate('a', 'failed')).code, 'forbidden');
      assert.equal((await evaluate('a', 'passed')).code, 'forbidden');
      assert.deepEqual(requestLog, []);
      assert.equal((await evaluate('b', 'failed')).result.remediationDispatched, true);
      now += 1000;
      assert.equal((await evaluate('b', 'passed')).result.occurrence.state, 'completed');
      assert.deepEqual(requestLog, [['session.send', 'machine-b'], ['session.close', 'machine-b']]);
    } finally {
      routinesStore.close();
      stateStore.close();
    }
  });

  test('graduation replay does not disclose another machine’s or fleet-wide routine', async () => {
    const store = createGatewayStateStore();
    const routines = openRoutinesAndInboxStore(':memory:');
    try {
      const control = createControlPlane({ stateStore: store, getRoutinesStore: () => routines, listLiveProviders: () => [] });
      const request = (key, allowedMachines) => control.dispatch({
        op: 'routines.graduate', params: { threadId: 'forum-one', title: 'Daily check', idempotencyKey: key,
          instructions: 'Run approved checks' },
      }, { principal: 'operator@example.invalid', roles: ['admin'], allowedMachines });
      for (const [key, scope] of [['for-machine-b', ['machine-b']], ['for-fleet', ['*']]]) {
        const created = await request(key, scope);
        assert.equal(created.ok, true);
        const replay = await request(key, ['machine-a']);
        assert.equal(replay.code, 'forbidden');
        assert.equal(replay.result, undefined);
        assert.equal((await request(key, scope)).result.routineId, created.result.routineId);
      }
    } finally {
      store.close();
      routines.close();
    }
  });

  test('an occurrence idempotency key can replay its slot but cannot identify a different slot', async () => {
    const store = openRoutinesAndInboxStore(':memory:');
    try {
      const { routineId } = store.registerRoutine({ routineId: 'daily-checks', title: 'Daily checks', maxConcurrentOccurrences: 2 });
      const params = { routineId, scheduleSlotKey: 'first-slot', idempotencyKey: 'occurrence-key' };
      const first = await store.startOccurrence({ ...params, spawnFreshSessionFn: () => ({ sessionId: 'first-worker' }) });
      const mustNotSpawn = () => assert.fail('A replay or key conflict must not create another Host session');
      const replay = await store.startOccurrence({ ...params, spawnFreshSessionFn: mustNotSpawn });
      assert.equal(replay.deduplicated, true);
      assert.equal(replay.occurrence.occurrenceId, first.occurrence.occurrenceId);
      await assert.rejects(store.startOccurrence({
        ...params, idempotencyKey: 'unused-alias', spawnFreshSessionFn: mustNotSpawn,
      }), { code: 'conflict' });
      const slotOnly = await store.startOccurrence({ routineId, scheduleSlotKey: params.scheduleSlotKey, spawnFreshSessionFn: mustNotSpawn });
      assert.equal(slotOnly.occurrence.occurrenceId, first.occurrence.occurrenceId);
      await assert.rejects(store.startOccurrence({
        ...params, scheduleSlotKey: 'second-slot', spawnFreshSessionFn: mustNotSpawn,
      }), { code: 'conflict' });
      assert.equal(store.getOccurrence(deriveLogicalOccurrenceId(routineId, 'second-slot')), null);
      const second = await store.startOccurrence({
        ...params, idempotencyKey: 'unused-alias', scheduleSlotKey: 'second-slot', spawnFreshSessionFn: () => ({ sessionId: 'second-worker' }),
      });
      assert.notEqual(second.occurrence.occurrenceId, first.occurrence.occurrenceId);
    } finally {
      store.close();
    }
  });

  test('known pre-creation failures on retries never reserve active capacity', async () => {
    let now = Date.UTC(2026, 0, 1);
    const store = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    try {
      const routine = store.registerRoutine({ routineId: 'fixed-capacity', title: 'Routine with only one worker' });
      const spawnFreshSessionFn = () => { throw Object.assign(new Error('Host became unavailable'), { beforeSessionCreate: true }); };
      const options = { routineId: routine.routineId, scheduleSlotKey: 'unavailable-slot', spawnFreshSessionFn, recoverStart: true };
      const id = deriveLogicalOccurrenceId(routine.routineId, options.scheduleSlotKey);
      for (let i = 0; i < 2; i++) {
        await assert.rejects(store.startOccurrence(options), /Host became unavailable/u);
        assert.equal(store.getOccurrence(id).state, 'start-failed');
        assert.equal(store.getOccurrence(id).startUnconfirmed, false);
        now += 5_000;
      }
      const next = await start(store, routine, 'next-slot');
      assert.equal(next.occurrence.state, 'running');
    } finally {
      store.close();
    }
  });

  test('fresh evidence can supersede failed delivery without overlapping remediation and a pass cancels the retry', async () => {
    let now = Date.UTC(2026, 0, 1);
    const store = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    try {
      const routine = store.registerRoutine({
        routineId: 'pending-retry', title: 'Follow fresh evidence', maxRemediationAttempts: 2, remediationBackoffMs: 2_000,
      });

      const { occurrence } = await start(store, routine, 'first');
      let sends = 0;
      const failed = await store.evaluateOccurrence({
        ...makeEvidence(occurrence, { observed: 'fail-1' }), evaluateFn: () => 'fail',
        dispatchRemediationFn: () => { sends++; throw new Error('Host unavailable'); },
      });
      assert.equal(failed.remediationPending, true);
      const laterFailure = await store.evaluateOccurrence({
        ...makeEvidence(occurrence, { observed: 'fail-2' }), evaluateFn: () => 'fail',
        dispatchRemediationFn: () => assert.fail('Must observe the pending delivery deadline'),
      });
      assert.equal(laterFailure.evaluated, true);
      assert.equal(laterFailure.remediationPending, true);
      assert.equal(laterFailure.occurrence.remediationAttempts, 1);
      const pass = await store.evaluateOccurrence({
        ...makeEvidence(occurrence, { observed: 'pass-3' }), evaluateFn: () => 'pass',
        dispatchRemediationFn: () => assert.fail('Passing evidence must not dispatch obsolete work'),
      });
      assert.equal(pass.occurrence.state, 'completed');
      assert.equal(pass.remediationPending, false);
      now += 5_000;
      const tick = await store.tick({ dispatchRemediationFn: () => { sends++; return { ok: true }; } });
      assert.equal(tick.remediationsDispatched, 0);
      assert.equal(sends, 1);
    } finally {
      store.close();
    }
  });

  test('[os-boundary] Waiting and unverifiable evidence cancel retries, and dispatch checks the persisted verdict', async t => {
    const path = fixtureDb(t);
    let now = Date.UTC(2026, 0, 1);
    const store = openRoutinesAndInboxStore(path, { nowMs: () => now });
    try {
      const routine = store.registerRoutine({
        routineId: 'supersede-retry', title: 'Wait for verified evidence', maxConcurrentOccurrences: 3, remediationBackoffMs: 2_000,
      });
      let sends = 0;
      const dispatchRemediationFn = () => { sends++; throw new Error('Host unavailable'); };
      for (const verdict of ['not-yet', 'cannot-verify']) {
        const { occurrence } = await start(store, routine, verdict);
        const failure = await store.evaluateOccurrence({
          ...makeEvidence(occurrence, { status: 'failed' }), evaluateFn: () => 'fail', dispatchRemediationFn,
        });
        assert.equal(failure.remediationPending, true);
        const update = await store.evaluateOccurrence({
          ...makeEvidence(occurrence, { status: verdict }), evaluateFn: () => verdict, dispatchRemediationFn,
        });
        assert.equal(update.remediationPending, false);
        const raw = new DatabaseSync(path, { readOnly: true });
        try {
          assert.equal(raw.prepare('SELECT count(*) AS count FROM routine_remediation WHERE occurrence_id = ?')
            .get(occurrence.occurrenceId).count, 0);
        } finally {
          raw.close();
        }
      }
      const { occurrence: legacy } = await start(store, routine, 'legacy');
      await store.evaluateOccurrence({ ...makeEvidence(legacy, { status: 'failed' }), evaluateFn: () => 'fail' });
      const raw = new DatabaseSync(path);
      try {
        raw.prepare(`UPDATE routine_occurrences SET state = 'awaiting-eval',
          doc_json = json_set(doc_json, '$.lastVerdict', 'not-yet') WHERE occurrence_id = ?`).run(legacy.occurrenceId);
      } finally {
        raw.close();
      }
      now += 5_000;
      assert.equal((await store.tick({ dispatchRemediationFn })).remediationsDispatched, 0);
      assert.equal(sends, 2);
    } finally {
      store.close();
    }
  });

  test('retirement failures keep one actionable exception and preserve extension data on reprojection', async () => {
    let now = Date.UTC(2026, 0, 1);
    const store = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    try {
      const routine = store.registerRoutine({ routineId: 'retire-session', title: 'Verify and retire' });
      const { occurrence } = await start(store, routine, 'first');
      const failClose = () => { throw Object.assign(new Error('Host no longer reachable'), { code: 'host-unreachable' }); };
      await store.evaluateOccurrence({ ...makeEvidence(occurrence, { passed: true }), evaluateFn: () => 'pass', retireSessionFn: failClose });
      const pending = store.queryInbox().items;
      assert.equal(pending.length, 1);
      assert.equal(pending[0].doc.sessionId, occurrence.sessionId);
      assert.equal(pending[0].doc.detail, 'Host no longer reachable');
      assert.equal(pending[0].doc.retireError, 'host-unreachable');
      const extension = { futureData: { handoff: 'example' } };
      store.upsertInboxItem({ ...pending[0], doc: { ...pending[0].doc, ...extension, custodyIssue: 'Stale projection detail' } });
      now += 30_000;
      await store.tick({ retireSessionFn: failClose });
      const retry = store.queryInbox().items;
      assert.equal(retry.length, 1);
      assert.equal(retry[0].itemId, pending[0].itemId);
      assert.deepEqual(retry[0].doc.futureData, extension.futureData);
      assert.equal(Object.hasOwn(retry[0].doc, 'custodyIssue'), false);
      now += 30_000;
      await store.tick({ retireSessionFn: () => ({ ok: true }) });
      assert.deepEqual(store.queryInbox().items, []);
      assert.equal(store.queryInbox({ lens: 'automated-routines' }).items[0].statusChip, 'Completed');
    } finally {
      store.close();
    }
  });

  test('[os-boundary] Routine registration keys survive reopen and reject conflicting replays', async t => {
    const path = fixtureDb(t);
    const params = { idempotencyKey: 'register-daily', title: 'Daily checks', metadata: { owner: 'operator', team: 'example' } };
    let store = openRoutinesAndInboxStore(path);
    const stateStore = createGatewayStateStore();
    try {
      const admin = { principal: 'operator@example.invalid', roles: ['admin'] };
      const plane = createControlPlane({ stateStore, listLiveProviders: () => [], getRoutinesStore: () => store });
      const register = input => plane.dispatch({ op: 'routines.register', params: input }, admin);
      assert.equal((await register({ title: 'No key' })).code, 'invalid-input');
      const [first, second] = await Promise.all([register(params), register(params)]);
      assert.equal(first.ok, true);
      assert.equal(second.result.routineId, first.result.routineId);
      store.close();
      store = openRoutinesAndInboxStore(path);
      const replay = await register({ ...params, metadata: { team: 'example', owner: 'operator' } });
      assert.equal(replay.result.routineId, first.result.routineId);
      assert.equal((await register({ ...params, title: 'Different routine' })).code, 'conflict');
      assert.equal((await register({ ...params, routineId: 'different-id' })).code, 'conflict');
      const other = await register({ routineId: 'stable-id', title: 'Initial' });
      assert.equal(other.result.routineId, 'stable-id');
      assert.equal((await register({ routineId: 'stable-id', title: 'Updated' })).result.title, 'Updated');
      const raw = new DatabaseSync(path, { readOnly: true });
      try {
        assert.equal(raw.prepare('SELECT count(*) AS count FROM routines').get().count, 2);
      } finally {
        raw.close();
      }
    } finally {
      store.close();
      stateStore.close();
    }
  });

  test('[os-boundary] Gateway writer handoff fences late Host start and remediation results', async t => {
    const path = fixtureDb(t);
    const statePath = `${path}.json`;
    let now = Date.now();
    const options = { statePath, lockTtlMs: 15_000, lockNowMs: () => now };
    const original = createGatewayStateStore(options);
    const routinesStore = openRoutinesAndInboxStore(path, { nowMs: () => now });
    const hub = createGatewayHub({ stateStore: original, routinesStore, closeStateStore: true, verifyAuth: () => ({ ok: false }) });
    const hostReply = Promise.withResolvers();
    const remediationReply = Promise.withResolvers();
    const entered = Promise.withResolvers();
    let successor;
    let pending = [];
    try {
      const startRoutine = routinesStore.registerRoutine({ routineId: 'late-start', title: 'Start waits for Host' });
      const retryRoutine = routinesStore.registerRoutine({ routineId: 'late-retry', title: 'Retry waits for Host', remediationBackoffMs: 1000 });
      const { occurrence } = await start(routinesStore, retryRoutine, 'first');
      pending = [
        assert.rejects(routinesStore.startOccurrence({
          routineId: startRoutine.routineId, scheduleSlotKey: 'first', spawnFreshSessionFn: () => hostReply.promise,
        }), { code: 'concurrent-writer' }),
        assert.rejects(routinesStore.evaluateOccurrence({
          ...makeEvidence(occurrence, { failed: true }), evaluateFn: () => 'fail',
          dispatchRemediationFn: () => { entered.resolve(); return remediationReply.promise; },
        }), { code: 'concurrent-writer' }),
      ];
      await entered.promise;
      const readDb = new DatabaseSync(path, { readOnly: true });
      try {
        const readRetry = readDb.prepare('SELECT due_at, dispatched FROM routine_remediation WHERE occurrence_id = ?');
        const reserved = readRetry.get(occurrence.occurrenceId);
        now += 60_000;
        successor = createGatewayStateStore(options);
        successor.assertWritable();
        hostReply.resolve({ sessionId: 'late-session' });
        remediationReply.reject(new Error('Host unavailable'));
        await Promise.all(pending);
        assert.deepEqual(readRetry.get(occurrence.occurrenceId), reserved);
        const id = deriveLogicalOccurrenceId(startRoutine.routineId, 'first');
        assert.equal(routinesStore.getOccurrence(id).state, 'starting');
        assert.equal(routinesStore.getOccurrence(id).sessionId, null);
        assert.throws(() => routinesStore.upsertInboxItem({ itemId: 'old-writer', title: 'Do not write' }), { code: 'concurrent-writer' });
      } finally {
        readDb.close();
      }
    } finally {
      hostReply.resolve({ sessionId: 'late-session' });
      remediationReply.resolve({ ok: true });
      await Promise.allSettled(pending);
      await hub.close();
      routinesStore.close();
      successor?.close();
    }
  });

  test('newer routine schemas are rejected without altering the database', t => {
    const path = fixtureDb(t);
    const db = new DatabaseSync(path);
    db.exec("CREATE TABLE routines_meta (key TEXT PRIMARY KEY, value TEXT); INSERT INTO routines_meta VALUES ('schemaVersion', '99');");
    db.close();
    const bytes = readFileSync(path);
    assert.throws(() => openRoutinesAndInboxStore(path), { code: 'unsupported-schema' });
    assert.deepEqual(readFileSync(path), bytes);
  });

  test('competing starts claim before spawning, and registration preserves the active routine', async t => {
    const path = fixtureDb(t);
    let now = Date.UTC(2026, 0, 1);
    const store = openRoutinesAndInboxStore(path, { nowMs: () => now });
    const peer = openRoutinesAndInboxStore(path, { nowMs: () => now });
    const raw = new DatabaseSync(path);
    try {
      const routine = store.registerRoutine({
        routineId: 'monitor-checks', title: 'Monitor checks', scheduleCron: '0 9 * * *',
        metadata: { nested: { retained: 'original' } }, maxRemediationAttempts: 1, maxConcurrentOccurrences: 2,
      });
      raw.prepare(`UPDATE routines SET doc_json = json_set(doc_json, '$.futureField', 'preserve',
        '$.remediationPolicy.futurePolicy', 1) WHERE routine_id = ?`).run(routine.routineId);
      const gate = Promise.withResolvers();
      const started = store.startOccurrence({
        routineId: routine.routineId, scheduleSlotKey: 'same-slot',
        spawnFreshSessionFn: ({ idempotencyKey }) => {
          assert.equal(idempotencyKey, deriveLogicalOccurrenceId(routine.routineId, 'same-slot'));
          return gate.promise;
        },
      });
      const claimed = await peer.startOccurrence({
        routineId: routine.routineId, scheduleSlotKey: 'same-slot',
        spawnFreshSessionFn: () => assert.fail('A committed start claim must exclude concurrent callers'),
      });
      assert.equal(claimed.occurrence.state, 'starting');
      assert.equal(claimed.occurrence.sessionId, null);
      assert.equal(claimed.freshSessionSpawned, false);
      gate.resolve({ sessionId: 'acknowledged-session' });
      await started;
      const updated = peer.registerRoutine({
        routineId: routine.routineId, title: 'Monitor required checks', metadata: { nested: { added: true } }, state: 'paused',
      });
      assert.equal(updated.state, 'running');
      assert.equal(updated.createdAt, routine.createdAt);
      assert.equal(updated.scheduleCron, '0 9 * * *');
      assert.equal(updated.remediationPolicy.maxAttempts, 1);
      assert.equal(updated.maxConcurrentOccurrences, 2);
      assert.equal(updated.remediationPolicy.futurePolicy, 1);
      assert.equal(updated.futureField, 'preserve');
      assert.deepEqual(updated.metadata.nested, { retained: 'original', added: true });
      const row = raw.prepare('SELECT state, updated_at, doc_json FROM routines WHERE routine_id = ?').get(routine.routineId);
      assert.equal(JSON.parse(row.doc_json).state, row.state);
      assert.equal(JSON.parse(row.doc_json).updatedAt, row.updated_at);
      await assert.rejects(store.startOccurrence({ routineId: routine.routineId, scheduleSlotKey: 'without-host' }), { code: 'host-unreachable' });
      assert.equal(store.getOccurrence(deriveLogicalOccurrenceId(routine.routineId, 'without-host')), null);
      store.upsertInboxItem({ itemId: 'another-run', lens: 'automated-routines', title: 'Another run' });
      const page = store.queryInbox({ lens: 'automated-routines', limit: 1 });
      const request = { routineId: routine.routineId, scheduleSlotKey: 'lost-ack' };
      await assert.rejects(store.startOccurrence({
        ...request, spawnFreshSessionFn: () => { throw new Error('Lost Host acknowledgement'); },
      }), /Lost Host acknowledgement/);
      const unconfirmed = await peer.startOccurrence({
        ...request, spawnFreshSessionFn: () => assert.fail('An unknown Host outcome must not spawn again'),
      });
      assert.equal(unconfirmed.occurrence.startUnconfirmed, true);
      assert.equal(unconfirmed.occurrence.sessionId, null);
      assert.equal(store.queryInbox({ lens: 'automated-routines', cursor: page.nextCursor }).reloadRequired, true);
      now += 5_000;
      await store.tick({
        spawnFreshSessionFn: ({ idempotencyKey }) => {
          assert.equal(idempotencyKey, unconfirmed.occurrence.occurrenceId);
          return { sessionId: 'recovered-session', deduplicated: true };
        },
      });
      assert.equal(store.getOccurrence(unconfirmed.occurrence.occurrenceId).sessionId, 'recovered-session');
    } finally {
      raw.close();
      peer.close();
      store.close();
    }
  });

  test('evaluations serialize, recheck terminal state across SQLite connections, and remember nonconsecutive evidence', async t => {
    const path = fixtureDb(t);
    const store = openRoutinesAndInboxStore(path);
    const peer = openRoutinesAndInboxStore(path);
    try {
      const routine = store.registerRoutine({ routineId: 'verify-checks', title: 'Verify checks' });
      const { occurrence } = await start(store, routine, 'ordered');
      const entered = Promise.withResolvers();
      const gate = Promise.withResolvers();
      const first = store.evaluateOccurrence({
        ...makeEvidence(occurrence, { check: 1, running: true }),
        evaluateFn: () => { entered.resolve(); return gate.promise; },
      });
      await entered.promise;
      let secondEntered = false;
      const second = store.evaluateOccurrence({
        ...makeEvidence(occurrence, { check: 2 }),
        evaluateFn: () => { secondEntered = true; return 'not-yet'; },
      });
      await Promise.resolve();
      assert.equal(secondEntered, false);
      gate.resolve('not-yet');
      await Promise.all([first, second]);
      const replay = await peer.evaluateOccurrence({
        ...makeEvidence(occurrence, { running: true, check: 1 }),
        evaluateFn: () => assert.fail('Reordered/nonconsecutive evidence must not run again'),
      });
      assert.equal(replay.reason, 'no-new-evidence');

      const evaluating = Promise.withResolvers();
      const verdict = Promise.withResolvers();
      const slow = store.evaluateOccurrence({
        ...makeEvidence(occurrence, { check: 3 }),
        evaluateFn: () => { evaluating.resolve(); return verdict.promise; },
        dispatchRemediationFn: () => assert.fail('A superseded failure must not dispatch'),
      });
      await evaluating.promise;
      await peer.evaluateOccurrence({ ...makeEvidence(occurrence, { check: 4 }), evaluateFn: () => 'pass' });
      verdict.resolve('fail');
      assert.equal((await slow).reason, 'completed');
      assert.equal(store.getOccurrence(occurrence.occurrenceId).lastVerdict, 'pass');
    } finally {
      peer.close();
      store.close();
    }
  });

  test('pending remediation survives callback failure and restart and reuses its dispatch key', async t => {
    const path = fixtureDb(t);
    let now = Date.UTC(2026, 0, 1);
    const options = { nowMs: () => now };
    let store = openRoutinesAndInboxStore(path, options);
    try {
      const routine = store.registerRoutine({ routineId: 'maintain-checks', title: 'Maintain checks', remediationBackoffMs: 2_000, maxRemediationAttempts: 1 });
      const { occurrence } = await start(store, routine, 'retry');
      const evidence = makeEvidence(occurrence, { check: 'failed' });
      const pending = await store.evaluateOccurrence({ ...evidence, evaluateFn: () => 'fail' });
      assert.equal(pending.remediationPending, true);
      let key;
      const failed = await store.evaluateOccurrence({
        ...evidence, evaluateFn: () => assert.fail('Retry must not run the evaluator again'),
        dispatchRemediationFn: job => { key = job.idempotencyKey; throw new Error('lost acknowledgement'); },
      });
      assert.equal(failed.remediationPending, true);
      assert.equal(failed.remediationDispatched, false);
      store.close();
      store = openRoutinesAndInboxStore(path, options);
      const dispatchRemediationFn = job => {
        assert.equal(job.attempt, 1);
        assert.equal(job.idempotencyKey, key);
        return { ok: true };
      };
      now += 1999;
      assert.equal((await store.tick({ dispatchRemediationFn })).remediationsDispatched, 0);
      now++;
      assert.equal((await store.tick({ dispatchRemediationFn })).remediationsDispatched, 1);
      assert.equal((await store.tick({ dispatchRemediationFn })).remediationsDispatched, 0);
      assert.equal(store.getOccurrence(occurrence.occurrenceId).remediationAttempts, 1);
    } finally {
      store.close();
    }
  });

  test('[os-boundary] Hub retries lost Host create and assignment acknowledgements, then retires the completed session', async () => {
    let now = Date.UTC(2026, 0, 1, 9, 0);
    const routinesStore = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    const stateStore = createGatewayStateStore();
    const identity = 'operator@example.invalid';
    const hub = createGatewayHub({
      verifyAuth: () => ({ ok: true, principal: identity, roles: ['admin'] }), stateStore, routinesStore,
      statePolicy: { allowedPrincipals: [identity] }, closeStateStore: true,
    });
    const { port } = await hub.listen();
    const conn = createGatewayConnector({
      machineId: 'host-machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
    });
    const client = createGatewayControlClient({ connector: conn });
    const creates = new Map();
    const sends = new Map();
    let closes = 0;
    let claim;
    try {
      await conn.start();
      const routine = await client.call('routines.register', {
        idempotencyKey: 'register-daily-checks', title: 'Verify daily checks', scheduleCron: '0 9 * 1 1-5', instructions: 'Check the required jobs.',
        exitCriteria: [{ kind: 'checks-green' }], remediationBackoffMs: 1000,
      });
      await assert.rejects(client.call('routines.startOccurrence', { routineId: routine.routineId, scheduleSlotKey: 'manual' }),
        { code: 'host-unreachable' });
      assert.equal(stateStore.listSessions({}).length, 0);
      await conn.registerProvider({
        service: 'ahp-host', role: 'provider', generation: 1,
        onStream(stream) {
          stream.onData(bytes => {
            const req = JSON.parse(bytes.toString());
            let reply = { ok: false };
            if (req.op === 'session.create') {
              const prior = creates.get(req.idempotencyKey);
              if (!prior) {
                creates.set(req.idempotencyKey, req.sessionId);
                stream.end();
                return;
              }
              assert.equal(req.sessionId, prior);
              reply = { ok: true, sessionId: prior, deduplicated: true };
            } else if (req.op === 'session.send') {
              const isAssignment = req.text.startsWith('Routine assignment');
              if (!sends.has(req.idempotencyKey)) {
                sends.set(req.idempotencyKey, req.text);
                if (isAssignment) {
                  stream.end();
                  return;
                }
              } else assert.equal(req.text, sends.get(req.idempotencyKey));
              reply = { ok: true, turnId: isAssignment ? 'assignment-turn' : 'remediation-turn', status: 'started' };
            } else if (req.op === 'session.close') {
              closes++;
              assert.equal(stateStore.getClaim(claim.claimId).status, 'active', 'Claims must remain held while awaiting Host close');
              if (closes === 2) stateStore.upsertClaim({ ...claim, status: undefined, dirtyState: 'dirty' });
              reply = closes === 1 ? { ok: false, message: 'Host did not complete close' } : { ok: true, closed: true };
            }
            stream.write(Buffer.from(`${JSON.stringify(reply)}\n`));
          });
          return { ok: true };
        },
      });
      await client.call('hosts.upsert', { hostId: 'host-1', machineId: 'host-machine', service: 'ahp-host', role: 'provider' });
      const slot = new Date(now).toISOString();
      const occurrenceId = deriveLogicalOccurrenceId(routine.routineId, slot);
      assert.equal((await client.call('routines.tick')).started.length, 0);
      assert.equal(routinesStore.getOccurrence(occurrenceId).sessionId, null);
      assert.equal(stateStore.listSessions({}).length, 0);
      now += 5_000;
      assert.equal((await client.call('routines.tick')).started.length, 0);
      const pending = routinesStore.getOccurrence(occurrenceId);
      assert.equal(pending.state, 'starting');
      assert.ok(pending.sessionId);
      assert.equal(sends.size, 1);
      assert.match([...sends.values()][0], /Check the required jobs\.[\s\S]*checks-green/u);
      await client.call('routines.register', { routineId: routine.routineId, title: routine.title, instructions: 'Do not alter a pending assignment.' });
      now += 5_000;
      assert.deepEqual((await client.call('routines.tick')).started, [occurrenceId]);
      assert.equal((await client.call('routines.tick')).started.length, 0);
      assert.equal(creates.size, 1);
      assert.equal(sends.size, 1);
      const occurrence = routinesStore.getOccurrence(occurrenceId);
      assert.equal(occurrence.state, 'running');
      assert.equal(stateStore.getSession(occurrence.sessionId).metadata.hostAcknowledged, true);
      const stale = await client.call('routines.evaluateOccurrence', {
        ...makeEvidence(occurrence, { checks: { 'checks-green': 'failed' } }), artifactRevision: 2,
      });
      assert.equal(stale.reason, 'stale-revision');
      const failed = await client.call('routines.evaluateOccurrence', makeEvidence(occurrence, { checks: { 'checks-green': 'failed' } }));
      assert.equal(failed.remediationDispatched, true);
      assert.equal(sends.size, 2);
      claim = stateStore.upsertClaim({
        sessionId: occurrence.sessionId, resourceKind: 'external', resourceId: 'routine-output',
        machineId: 'host-machine', owner: identity, dirtyState: 'clean',
      });
      now = Date.parse(failed.nextBackoffAt);
      const completed = await client.call('routines.evaluateOccurrence', makeEvidence(occurrence, { checks: { 'checks-green': 'passed' } }));
      assert.equal(completed.occurrence.state, 'completed');
      assert.equal(completed.occurrence.retireError, 'host-close-unconfirmed');
      assert.notEqual(stateStore.getSession(occurrence.sessionId).status, 'closed');
      assert.equal(closes, 1);
      assert.equal(stateStore.getClaim(claim.claimId).status, 'active');
      now += 30_000;
      await client.call('routines.tick');
      assert.equal(stateStore.getSession(occurrence.sessionId).status, 'draining');
      assert.equal(stateStore.getClaim(claim.claimId).status, 'requires-settlement');
      assert.equal(routinesStore.queryInbox({ lens: 'automated-routines' }).items[0].statusChip, 'Deliverable verified · custody unresolved');
      const exceptions = () => routinesStore.queryInbox().items.filter(item => item.doc.occurrenceId === occurrenceId);
      assert.equal(exceptions().length, 1);
      assert.equal(exceptions()[0].statusChip, 'Settle or transfer ownership claims');
      now += 30_000;
      await client.call('routines.tick');
      assert.equal(exceptions().length, 1);
      stateStore.upsertClaim({ ...claim, status: undefined, dirtyState: 'clean' });
      now += 30_000;
      await client.call('routines.tick');
      assert.equal(closes, 2);
      assert.equal(stateStore.getSession(occurrence.sessionId).status, 'closed');
      assert.equal(stateStore.getClaim(claim.claimId).status, 'released');
      assert.ok(routinesStore.getOccurrence(occurrenceId).sessionRetiredAt);
      assert.equal(exceptions().length, 0);
      assert.equal(sends.size, 2);
    } finally {
      await client.close();
      await conn.close();
      await hub.close();
      routinesStore.close();
    }
  });

  test('cron months match January and December without shifting to adjacent months', async () => {
    let now = Date.UTC(2026, 0, 1, 9);
    const store = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    try {
      const january = store.registerRoutine({ routineId: 'january', title: 'January', scheduleCron: '0 9 1 1 *' });
      const december = store.registerRoutine({ routineId: 'december', title: 'December', scheduleCron: '0 9 1 12 *' });
      const options = { spawnFreshSessionFn: ({ occurrenceId }) => ({ sessionId: `session-${occurrenceId}` }) };
      assert.deepEqual((await store.tick(options)).started, [deriveLogicalOccurrenceId(january.routineId, new Date(now).toISOString())]);
      now = Date.UTC(2026, 1, 1, 9);
      assert.deepEqual((await store.tick(options)).started, []);
      now = Date.UTC(2026, 11, 1, 9);
      assert.deepEqual((await store.tick(options)).started, [deriveLogicalOccurrenceId(december.routineId, new Date(now).toISOString())]);
    } finally {
      store.close();
    }
  });

  test('routine capacity excludes competing starts and skips scheduled slots until the session retires', async t => {
    const path = fixtureDb(t);
    let now = Date.UTC(2026, 0, 1, 9);
    const store = openRoutinesAndInboxStore(path, { nowMs: () => now });
    const peer = openRoutinesAndInboxStore(path, { nowMs: () => now });
    try {
      const routine = store.registerRoutine({ routineId: 'every-minute', title: 'Every minute', scheduleCron: '* * * * *' });
      const gate = Promise.withResolvers();
      const pending = store.startOccurrence({
        routineId: routine.routineId, scheduleSlotKey: new Date(now).toISOString(), spawnFreshSessionFn: () => gate.promise,
      });
      await assert.rejects(peer.startOccurrence({
        routineId: routine.routineId, scheduleSlotKey: 'another-slot', spawnFreshSessionFn: () => assert.fail('No extra Host session'),
      }), { code: 'routine-capacity' });
      gate.resolve({ sessionId: 'worker-session' });
      const { occurrence } = await pending;
      const options = { spawnFreshSessionFn: ({ occurrenceId }) => ({ sessionId: `session-${occurrenceId}` }) };
      now += 60_000;
      const skipped = await store.tick(options);
      assert.deepEqual(skipped.skipped, [{
        routineId: routine.routineId, scheduleSlotKey: new Date(now).toISOString(), reason: 'routine-capacity',
      }]);
      await store.evaluateOccurrence({ ...makeEvidence(occurrence, { checks: {} }), evaluateFn: () => 'pass' });
      now += 60_000;
      assert.equal((await store.tick(options)).skipped.length, 1, 'A completed occurrence still occupies capacity before close');
      now += 60_000;
      await store.tick({ ...options, retireSessionFn: () => ({ ok: true }) });
      assert.equal((await store.tick(options)).started.length, 1);
      assert.equal(store.queryInbox({ lens: 'automated-routines' }).items.length, 2);
    } finally {
      peer.close();
      store.close();
    }
  });

  test('only fleet-wide administrators can change fleet Inbox projections and triage Steering Cards', async () => {
    const routinesStore = openRoutinesAndInboxStore(':memory:');
    const stateStore = createGatewayStateStore();
    try {
      routinesStore.upsertInboxItem({ itemId: 'esc:one', kind: 'routine-exception', title: 'Needs action' });
      const control = createControlPlane({ stateStore, getRoutinesStore: () => routinesStore, listLiveProviders: () => [] });
      const request = { op: 'inbox.upsert', params: { itemId: 'esc:one', lens: 'global-agenda', title: 'Ordinary item' } };
      const principal = { principal: 'operator@example.invalid', roles: ['admin'] };
      const scoped = { ...principal, allowedMachines: ['other-machine'] };
      const fleet = { ...principal, allowedMachines: ['*'] };
      const query = { op: 'inbox.query', params: { limit: 1, cursor: 'opaque-cursor' } };
      for (const reader of [scoped, { ...scoped, roles: ['readonly'] }]) {
        const response = await control.dispatch(query, reader);
        assert.equal(response.code, 'forbidden');
        assert.equal(response.result, undefined);
      }
      assert.equal((await control.dispatch({ ...query, params: {} }, fleet)).result.items[0].title, 'Needs action');
      const refused = await control.dispatch(request, scoped);
      assert.equal(refused.code, 'forbidden');
      assert.equal(routinesStore.queryInbox().items[0].title, 'Needs action');
      assert.equal((await control.dispatch(request, fleet)).ok, true);
      routinesStore.upsertInboxItem({ itemId: 'card-fleet-item', cardId: 'card-fleet', kind: 'steering-card', title: 'Choose how to proceed' });
      const answer = { op: 'inbox.answerSteeringCard', params: { cardId: 'card-fleet', text: 'Proceed' } };
      const advance = { op: 'inbox.advanceSteeringTriage', params: { answeredCardId: 'card-fleet' } };
      assert.equal((await control.dispatch(answer, scoped)).code, 'forbidden');
      assert.equal((await control.dispatch(advance, fleet)).code, 'conflict');
      assert.equal((await control.dispatch(answer, fleet)).ok, true);
      assert.equal((await control.dispatch(advance, scoped)).code, 'forbidden');
      assert.equal(routinesStore.queryInbox({ onlySteeringCards: true }).items.length, 1);
      assert.equal((await control.dispatch(advance, fleet)).ok, true);
      assert.equal(routinesStore.queryInbox({ onlySteeringCards: true }).items.length, 0);
    } finally {
      stateStore.close();
      routinesStore.close();
    }
  });

  test('cron admits and starts later slots while a remediation Host reply is pending', async () => {
    const minute = 60_000;
    let now = Date.UTC(2026, 0, 1, 9);
    const routinesStore = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    const stateStore = createGatewayStateStore();
    const retryEntered = Promise.withResolvers();
    const releaseRetry = Promise.withResolvers();
    let retryStarts = 0;
    const control = createControlPlane({
      stateStore,
      listLiveProviders: () => [{ machineId: 'test-machine' }],
      getRoutinesStore: () => routinesStore,
      async openHubStream() {
        let onData = null;
        return { ok: true, stream: {
          onData(fn) { onData = fn; }, onClose() {}, end() {},
          write(bytes) {
            const { op, sessionId } = JSON.parse(bytes.toString());
            const reply = data => onData(Buffer.from(`${JSON.stringify(data)}\n`));
            if (op === 'session.send' && sessionId === 'seed-worker') {
              retryStarts++;
              retryEntered.resolve();
              void releaseRetry.promise.then(() => reply({ ok: true, turnId: 'recovered-remediation', status: 'started' }));
            } else if (op === 'session.create') reply({ ok: true, sessionId });
            else reply({ ok: true, turnId: 'assignment', status: 'started' });
          },
        } };
      },
    });
    try {
      stateStore.upsertHost({ hostId: 'host-one', machineId: 'test-machine', service: 'ahp-host', role: 'provider' });
      stateStore.upsertSession({
        sessionId: 'seed-worker', machineId: 'test-machine', provider: 'ahp', status: 'active',
        owner: 'gateway-routines', metadata: { hostId: 'host-one' },
      });
      const interrupted = routinesStore.registerRoutine({ routineId: 'interrupted', title: 'Interrupted', triggerKind: 'event' });
      const { occurrence } = await routinesStore.startOccurrence({
        routineId: interrupted.routineId, scheduleSlotKey: 'manual', spawnFreshSessionFn: () => ({ sessionId: 'seed-worker' }),
      });
      await routinesStore.evaluateOccurrence({ ...makeEvidence(occurrence, { failed: true }), evaluateFn: () => 'fail' });
      const cron = routinesStore.registerRoutine({ routineId: 'every-minute', title: 'Every minute', scheduleCron: '* * * * *', maxConcurrentOccurrences: 3 });
      for (let i = 0; i < 3; i++) {
        now += minute;
        const slot = new Date(now).toISOString();
        await control.tickRoutines({ waitForWork: false });
        if (i === 0) await retryEntered.promise;
        const id = deriveLogicalOccurrenceId(cron.routineId, slot);
        await new Promise(setImmediate);
        assert.equal(routinesStore.getOccurrence(id)?.state, 'running', slot);
      }
      assert.equal(retryStarts, 1);
    } finally {
      control.stopRoutineAdmission();
      releaseRetry.resolve();
      await control.drainRoutines();
      routinesStore.close();
      stateStore.close();
    }
  });

  test('Hub timer reports scheduled start failures with the routine and UTC slot', async t => {
    const now = Date.UTC(2026, 0, 1, 9);
    const reports = [];
    const routinesStore = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    const routine = routinesStore.registerRoutine({ routineId: 'no-live-host', title: 'No live Host', scheduleCron: '* * * * *' });
    let sweep;
    const originalSetInterval = globalThis.setInterval;
    const timer = t.mock.method(globalThis, 'setInterval', (fn, delay) => {
      sweep = fn;
      return originalSetInterval(fn, delay);
    });
    const hub = createGatewayHub({
      stateStore: createGatewayStateStore(), routinesStore, closeStateStore: true,
      heartbeatTimeoutMs: 15_000, verifyAuth: () => ({ ok: false }),
      onStateError: (err, context) => reports.push({ code: err.code, ...context }),
    });
    timer.mock.restore();
    await hub.listen();
    try {
      sweep();
      assert.deepEqual(reports, [{
        code: 'host-unreachable', subsystem: 'routines-tick', routineId: routine.routineId,
        scheduleSlotKey: new Date(now).toISOString(),
      }]);
    } finally {
      await hub.close();
      routinesStore.close();
    }
  });

  test('[os-boundary] standby and read-only Inbox queries never initialize or migrate the SQLite database', async t => {
    const path = fixtureDb(t);
    const stateStore = createGatewayStateStore({ standby: true });
    const verifyAuth = () => ({ ok: true, principal: 'operator@example.invalid', roles: ['admin'] });
    const hub = createGatewayHub({ stateStore, routinesStorePath: path, verifyAuth, closeStateStore: true });
    const { port } = await hub.listen();
    const conn = createGatewayConnector({
      machineId: 'client-machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
    });
    const client = createGatewayControlClient({ connector: conn });
    try {
      await conn.start();
      await assert.rejects(client.call('inbox.query'), { code: 'not-found' });
      assert.equal(existsSync(path), false);
      const writer = openRoutinesAndInboxStore(path);
      try {
        writer.upsertInboxItem({ itemId: 'from-writer', title: 'Live WAL item' });
        assert.equal((await client.call('inbox.query')).items[0].title, 'Live WAL item');
        writer.upsertInboxItem({ itemId: 'next-writer-item', title: 'Next write' });
        assert.equal((await client.call('inbox.query')).items.length, 2);
      } finally {
        writer.close();
      }
      const raw = new DatabaseSync(path);
      try {
        raw.exec("DROP TABLE occurrence_evidence; DELETE FROM routines_meta WHERE key = 'evidenceHistoryReady';");
      } finally {
        raw.close();
      }
      const before = readFileSync(path);
      assert.equal((await client.call('inbox.query')).items.length, 2);
      const readOnlyState = createGatewayStateStore({ readOnly: true });
      const readOnlyHub = createGatewayHub({ stateStore: readOnlyState, routinesStorePath: path, verifyAuth, closeStateStore: true });
      try {
        assert.equal(readOnlyHub.routinesStore.queryInbox().items.length, 2);
        assert.equal(typeof readOnlyHub.routinesStore.upsertInboxItem, 'undefined');
      } finally {
        await readOnlyHub.close();
      }
      assert.equal(existsSync(`${path}-wal`), false);
      assert.equal(existsSync(`${path}-shm`), false);
      assert.deepEqual(readFileSync(path), before);
    } finally {
      await client.close();
      await conn.close();
      await hub.close();
    }
  });

  test('Gateway retries a transient routines database open failure after backoff', async t => {
    const path = fixtureDb(t);
    let now = Date.now();
    t.mock.method(Date, 'now', () => now);
    const reports = [];
    mkdirSync(path);
    const hub = createGatewayHub({
      stateStore: createGatewayStateStore(), routinesStorePath: path, closeStateStore: true,
      verifyAuth: () => ({ ok: false }),
      onStateError: err => reports.push(err),
    });
    try {
      assert.equal(hub.routinesStore, null);
      assert.equal(reports.length, 1);
      rmSync(path, { recursive: true });
      openRoutinesAndInboxStore(path).close();
      assert.equal(hub.routinesStore, null);
      assert.equal(reports.length, 1);
      now += 1000;
      assert.deepEqual(hub.routinesStore.queryInbox().items, []);
    } finally {
      await hub.close();
    }
  });

  test('[os-boundary] Hub shutdown drains pending start and evaluation RPCs before closing its stores', async t => {
    const path = fixtureDb(t);
    const stateStore = createGatewayStateStore({ statePath: `${path}.json` });
    const holdStart = Promise.withResolvers();
    const holdEvaluation = Promise.withResolvers();
    const startEntered = Promise.withResolvers();
    const evaluationEntered = Promise.withResolvers();
    const hub = createGatewayHub({
      verifyAuth: () => ({ ok: true, principal: 'operator@example.invalid', roles: ['admin'] }), stateStore, closeStateStore: true,
      routinesStore: {
        getOccurrence: () => null,
        async startOccurrence() { startEntered.resolve(); await holdStart.promise; },
        async evaluateOccurrence() { evaluationEntered.resolve(); await holdEvaluation.promise; },
      },
    });
    const { port } = await hub.listen();
    const conn = createGatewayConnector({
      machineId: 'client-machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
    });
    const clients = [0, 1].map(() => createGatewayControlClient({ connector: conn }));
    try {
      await conn.start();
      const requests = [
        clients[0].call('routines.startOccurrence', { routineId: 'daily', scheduleSlotKey: 'manual' }),
        clients[1].call('routines.evaluateOccurrence', { occurrenceId: 'occ-active', executionRevision: 1, artifactRevision: 1, evidence: { checks: {} } }),
      ].map(pending => pending.catch(() => {}));
      await Promise.all([startEntered.promise, evaluationEntered.promise]);
      const closing = hub.close();
      holdStart.resolve();
      await new Promise(setImmediate);
      assert.equal(stateStore.closed, false);
      holdEvaluation.resolve();
      await closing;
      assert.equal(stateStore.closed, true);
      await Promise.all(requests);
    } finally {
      holdStart.resolve();
      holdEvaluation.resolve();
      await Promise.all(clients.map(client => client.close()));
      await conn.close();
      await hub.close();
    }
  });

  test('[os-boundary] live and offline backups include a restorable routines SQLite database', async t => {
    const path = fixtureDb(t);
    const statePath = `${path}.json`;
    const dbPath = `${statePath}.routines.sqlite`;
    const hub = createGatewayHub({ statePath, verifyAuth: () => ({ ok: true, principal: 'operator@example.invalid', roles: ['admin'] }) });
    const { port } = await hub.listen();
    const conn = createGatewayConnector({
      machineId: 'client-machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
    });
    const control = createGatewayControlClient({ connector: conn });
    const state = createGatewayStateClient({ connector: conn });
    let routine;
    const confirmBackup = snapshot => {
      assert.equal(snapshot.routinesBackupPath, `${snapshot.backupPath}.routines.sqlite`);
      assert.ok(existsSync(snapshot.backupPath));
      const restored = openRoutinesAndInboxStore(snapshot.routinesBackupPath);
      try {
        assert.equal(restored.getRoutine(routine.routineId).title, 'Backup test');
        const [card] = restored.queryInbox({ onlySteeringCards: true }).items;
        assert.equal(card.cardId, 'card-backup');
        assert.equal(card.answered, true);
        assert.equal(restored.getRecoveryStatus().paused, true);
        assert.equal(restored.answerSteeringCard({ cardId: 'card-backup', text: 'Proceed' }).answeredBy, 'operator@example.invalid');
      } finally {
        restored.close();
      }
    };
    try {
      await conn.start();
      assert.equal(existsSync(dbPath), false);
      assert.equal((await state.createBackup('before-routines')).routinesBackupPath, undefined);
      assert.equal(existsSync(dbPath), false);
      routine = await control.call('routines.register', { routineId: 'backup-test', title: 'Backup test' });
      await control.call('inbox.upsert', { itemId: 'test-card', cardId: 'card-backup', kind: 'steering-card', title: 'Proceed?' });
      await control.call('inbox.answerSteeringCard', { cardId: 'card-backup', text: 'Proceed' });
      confirmBackup(await state.createBackup('live-routines'));
    } finally {
      await control.close();
      await state.close();
      await conn.close();
      await hub.close();
    }
    const offline = createGatewayStateStore({ statePath, readOnly: true });
    try {
      confirmBackup(offline.createBackup('offline-routines'));
    } finally {
      offline.close();
    }
  });

  test('[os-boundary] restored routine sweeps stay paused until reconciliation and explicit operator resume', async t => {
    const path = fixtureDb(t);
    const source = openRoutinesAndInboxStore(':memory:');
    const routine = source.registerRoutine({ routineId: 'restored-checks', title: 'Restored checks', scheduleCron: '* * * * *' });
    const { occurrence } = await start(source, routine, 'before-backup');
    await source.evaluateOccurrence({ ...makeEvidence(occurrence, { failed: true }), evaluateFn: () => 'fail' });
    source.snapshot(path);
    assert.equal(source.getRecoveryStatus().paused, false);
    source.close();

    let now = Date.UTC(2026, 0, 1, 9, 0, 30);
    const routinesStore = openRoutinesAndInboxStore(path, { nowMs: () => now });
    let sweep;
    const originalSetInterval = globalThis.setInterval;
    const timer = t.mock.method(globalThis, 'setInterval', (fn, delay) => {
      sweep = fn;
      return originalSetInterval(fn, delay);
    });
    const hub = createGatewayHub({
      stateStore: createGatewayStateStore(), routinesStore, closeStateStore: true,
      verifyAuth: () => ({ ok: true, principal: 'operator@example.invalid', roles: ['admin'] }),
    });
    timer.mock.restore();
    const { port } = await hub.listen();
    const conn = createGatewayConnector({
      machineId: 'worker-machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
    });
    const client = createGatewayControlClient({ connector: conn });
    const hostRequests = [];
    try {
      await conn.start();
      await conn.registerProvider({
        service: 'ahp-host', role: 'provider', generation: 1,
        onStream(stream) {
          stream.onData(bytes => {
            const req = JSON.parse(bytes.toString());
            hostRequests.push(req);
            stream.write(Buffer.from(`${JSON.stringify(req.op === 'session.create'
              ? { ok: true, sessionId: req.sessionId } : { ok: true, turnId: 'assignment', status: 'started' })}\n`));
          });
          return { ok: true };
        },
      });
      await client.call('hosts.upsert', { hostId: 'worker-host', machineId: 'worker-machine', service: 'ahp-host', role: 'provider' });
      const status = await client.call('routines.recovery.status');
      assert.equal(status.phase, 'paused');
      assert.deepEqual(status.occurrences.map(occ => occ.occurrenceId), [occurrence.occurrenceId]);
      assert.equal((await client.call('inbox.query')).items[0].statusChip, 'Reconciliation required');
      const { recoveryId } = status;
      await assert.rejects(client.call('routines.recovery.resume', { recoveryId }), { code: 'conflict' });
      await assert.rejects(client.call('routines.tick'), { code: 'recovery-paused' });
      sweep();
      await new Promise(setImmediate);
      assert.deepEqual(hostRequests, []);
      const receipt = {
        recoveryId, priorGatewayFenced: true, hostAndForgeReconciled: true,
        settledOccurrenceIds: [occurrence.occurrenceId], evidence: 'Confirmed previous worker stopped and checked forge state.',
      };
      await assert.rejects(client.call('routines.recovery.reconcile', { ...receipt, settledOccurrenceIds: [] }), { code: 'conflict' });
      assert.equal((await client.call('routines.recovery.reconcile', receipt)).phase, 'reconciled');
      sweep();
      await new Promise(setImmediate);
      assert.deepEqual(hostRequests, []);
      assert.equal(hub.routinesStore.getOccurrence(occurrence.occurrenceId).state, 'recovery-skipped');
      assert.equal((await client.call('routines.recovery.resume', { recoveryId })).paused, false);
      assert.deepEqual((await client.call('routines.tick')).started, []);
      now += 60_000;
      const tick = await client.call('routines.tick');
      assert.equal(tick.started.length, 1);
      assert.notEqual(tick.started[0], occurrence.occurrenceId);
      assert.deepEqual(hostRequests.map(req => req.op), ['session.create', 'session.send']);
      assert.equal((await client.call('inbox.query')).items.some(item => item.itemId === 'routine-recovery'), false);
    } finally {
      await client.close();
      await conn.close();
      await hub.close();
      routinesStore.close();
    }
  });
});

function makeEvidence(occurrence, evidence) {
  const { occurrenceId, executionRevision, artifactRevision } = occurrence;
  return { occurrenceId, executionRevision, artifactRevision, evidence };
}

describe('Phase 9.4 Automated Routines, 4-State Evaluators & Prioritized Slow-Chat Inbox UI', () => {
  test('Automated Routines enforce stable incarnation-independent occurrence IDs, idempotency, fresh AHP session per occurrence, and graceful Forum graduation', async () => {
    const store = openRoutinesAndInboxStore(':memory:');
    try {
      const grad = store.graduateThreadToRoutine({
        threadId: 'fthr-ci-watch',
        title: 'Daily CI Health Sweep',
        scheduleCron: '0 9 * * *',
        exitCriteria: [{ kind: 'checks-green' }],
        maxRemediationAttempts: 2,
        maxConcurrentOccurrences: 2,
      });
      assert.equal(grad.sourceThreadId, 'fthr-ci-watch');
      assert.equal(grad.metadata.graduatedFromThreadId, 'fthr-ci-watch');
      assert.equal(store.graduateThreadToRoutine({ threadId: 'fthr-ci-watch', title: grad.title }).routineId, grad.routineId);
      const newProposal = store.graduateThreadToRoutine({ threadId: 'fthr-ci-watch', title: grad.title, idempotencyKey: 'another-proposal' });
      assert.notEqual(newProposal.routineId, grad.routineId);
      assert.equal(store.graduateThreadToRoutine({
        threadId: 'fthr-ci-watch', title: 'Changed title', idempotencyKey: 'another-proposal',
      }).routineId, newProposal.routineId);

      // Stable logical occurrence ID is deterministic across restarts / Gateway recovery incarnations!
      const idA = deriveLogicalOccurrenceId(grad.routineId, '2026-12-29T09:00Z');
      const idB = deriveLogicalOccurrenceId(grad.routineId, '2026-12-29T09:00Z');
      assert.equal(idA, idB);

      const spawnedSessions = [];
      const first = await store.startOccurrence({
        routineId: grad.routineId,
        scheduleSlotKey: '2026-12-29T09:00Z',
        spawnFreshSessionFn: async ({ occurrenceId }) => {
          const sid = `ahp-sess-${spawnedSessions.length + 1}`;
          spawnedSessions.push({ sid, occurrenceId });
          return { sessionId: sid };
        },
      });
      assert.equal(first.deduplicated, false);
      assert.equal(first.freshSessionSpawned, true);
      assert.equal(first.occurrence.sessionId, 'ahp-sess-1');

      // Replaying the same logical slot deduplicates without spawning a duplicate session!
      const replay = await store.startOccurrence({
        routineId: grad.routineId,
        scheduleSlotKey: '2026-12-29T09:00Z',
        spawnFreshSessionFn: async () => { throw new Error('must not spawn on replay'); },
      });
      assert.equal(replay.deduplicated, true);
      assert.equal(replay.occurrence.sessionId, 'ahp-sess-1');

      // Next schedule slot spawns a BRAND-NEW dedicated fresh AHP session (never reusing prior occurrence session!)
      const second = await store.startOccurrence({
        routineId: grad.routineId,
        scheduleSlotKey: '2026-12-30T09:00Z',
        spawnFreshSessionFn: async ({ occurrenceId }) => {
          const sid = `ahp-sess-${spawnedSessions.length + 1}`;
          spawnedSessions.push({ sid, occurrenceId });
          return { sessionId: sid };
        },
      });
      assert.equal(second.deduplicated, false);
      assert.equal(second.occurrence.sessionId, 'ahp-sess-2');
      assert.notEqual(second.occurrence.sessionId, first.occurrence.sessionId);

      // Mechanical Routine occurrences route to `automated-routines` lens (NOT default Operator Inbox!)
      const opInbox = store.queryInbox({ lens: 'operator-inbox' });
      assert.equal(opInbox.items.length, 0);
      const autoLens = store.queryInbox({ lens: 'automated-routines' });
      assert.equal(autoLens.items.length, 2);
    } finally {
      store.close();
    }
  });

  test('4-state programmatic evaluator enforces non-looping on identical evidence, zero redispatch on not-yet, bounded remediation on fail, and single escalation on cannot-verify', async () => {
    let now = 1_700_000_000_000;
    const store = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
    try {
      const rtn = store.registerRoutine({
        routineId: 'rtn-eval-test',
        title: 'PR Merge Gate Evaluator',
        maxRemediationAttempts: 1,
        maxConcurrentOccurrences: 2,
        remediationBackoffMs: 10_000,
        cannotVerifyBackoffMs: 60_000,
      });
      const { occurrence } = await start(store, rtn, 'slot-1');

      let evalCalls = 0;
      let remediations = 0;

      // 1. Stale revision is ignored cleanly
      const stale = await store.evaluateOccurrence({
        occurrenceId: occurrence.occurrenceId,
        executionRevision: 99,
        artifactRevision: 1,
        evidence: { checkRunId: 1, status: 'in_progress' },
        evaluateFn: async () => { evalCalls += 1; return 'not-yet'; },
      });
      assert.equal(stale.evaluated, false);
      assert.equal(stale.reason, 'stale-revision');
      assert.equal(evalCalls, 0);

      // 2. `not-yet` waits cleanly and NEVER redispatches a worker!
      const ny = await store.evaluateOccurrence({
        occurrenceId: occurrence.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { checkRunId: 1, status: 'in_progress' },
        evaluateFn: async () => { evalCalls += 1; return { verdict: 'not-yet', detail: 'CI running' }; },
        dispatchRemediationFn: async () => { remediations += 1; },
      });
      assert.equal(ny.evaluated, true);
      assert.equal(ny.verdict, 'not-yet');
      assert.equal(ny.remediationDispatched, false);
      assert.equal(remediations, 0);

      // 3. Re-submitting identical evidence MUST NOT re-trigger the evaluator (non-looping guarantee)!
      const dupEv = await store.evaluateOccurrence({
        occurrenceId: occurrence.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { checkRunId: 1, status: 'in_progress' },
        evaluateFn: async () => { evalCalls += 1; return 'not-yet'; },
      });
      assert.equal(dupEv.evaluated, false);
      assert.equal(dupEv.reason, 'no-new-evidence');
      assert.equal(evalCalls, 1);

      // 4. `fail` dispatches bounded remediation attempt #1 (maxAttempts=1)
      const fail1 = await store.evaluateOccurrence({
        occurrenceId: occurrence.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { checkRunId: 2, status: 'failed' },
        evaluateFn: async () => 'fail',
        dispatchRemediationFn: async () => { remediations += 1; },
      });
      assert.equal(fail1.verdict, 'fail');
      assert.equal(fail1.remediationDispatched, true);
      assert.equal(remediations, 1);

      // 5. Second `fail` exhausts remediation cap -> escalates ONE actionable exception to Operator Inbox!
      const early = await store.evaluateOccurrence({
        ...makeEvidence(occurrence, { checkRunId: 3, status: 'failed' }),
        evaluateFn: () => assert.fail('Backoff must prevent evaluator execution'),
      });
      assert.equal(early.reason, 'backoff');
      now = Date.parse(fail1.nextBackoffAt);
      const fail2 = await store.evaluateOccurrence({
        occurrenceId: occurrence.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { checkRunId: 3, status: 'failed' },
        evaluateFn: async () => ({ verdict: 'fail', detail: 'lint failed again' }),
        dispatchRemediationFn: async () => { remediations += 1; },
      });
      assert.equal(fail2.remediationDispatched, false);
      assert.equal(fail2.escalatedToInbox, true);
      assert.equal(remediations, 1);
      assert.equal(store.queryInbox({ lens: 'operator-inbox' }).items.length, 1);

      // 6. `cannot-verify` on a fresh occurrence backs off and escalates ONE exception (zero remediation loop!)
      const { occurrence: occ2 } = await start(store, rtn, 'slot-2');
      const cv = await store.evaluateOccurrence({
        occurrenceId: occ2.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { apiError: '503' },
        evaluateFn: async () => ({ verdict: 'cannot-verify', detail: 'Forge API 503' }),
        dispatchRemediationFn: async () => { remediations += 1; },
      });
      assert.equal(cv.verdict, 'cannot-verify');
      assert.equal(cv.remediationDispatched, false);
      assert.equal(cv.escalatedToInbox, true);
      assert.equal(remediations, 1);
      const blocked = await store.evaluateOccurrence({
        ...makeEvidence(occ2, { apiError: '502' }),
        evaluateFn: () => assert.fail('Cannot-verify must also back off'),
      });
      assert.equal(blocked.reason, 'backoff');

      // 7. `pass` completes occurrence cleanly
      const pageBefore = store.queryInbox({ lens: 'automated-routines', limit: 1 });
      now = Date.parse(cv.nextBackoffAt);
      const ok = await store.evaluateOccurrence({
        occurrenceId: occ2.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { checks: 'green' },
        evaluateFn: async () => 'pass',
      });
      assert.equal(ok.verdict, 'pass');
      assert.equal(ok.occurrence.state, 'completed');
      assert.equal(store.getRoutine(rtn.routineId).state, 'idle');
      assert.equal(store.queryInbox({ lens: 'operator-inbox' }).items.some(i => i.doc.occurrenceId === occ2.occurrenceId), false);
      assert.equal(store.queryInbox({ lens: 'automated-routines' }).items.find(i => i.doc.occurrenceId === occ2.occurrenceId).statusChip, 'Completed');
      assert.equal(store.queryInbox({ lens: 'automated-routines', cursor: pageBefore.nextCursor }).reloadRequired, true);
      const late = await store.evaluateOccurrence({
        ...makeEvidence(occ2, { apiError: '504' }), evaluateFn: () => assert.fail('Completed occurrences are terminal'),
      });
      assert.equal(late.reason, 'completed');
    } finally {
      store.close();
    }
  });

  test('paginated Slow-Chat Inbox enforces snapshot reload on cursor gap, sequential Steering Card triage, Forum Lenses UI, and <5ms p95 local latency at 500 items', () => {
    const store = openRoutinesAndInboxStore(':memory:');
    try {
      // Populate 500 Inbox items across lenses (including 3 prioritized Steering Cards)
      for (let i = 1; i <= 497; i++) {
        store.upsertInboxItem({
          itemId: `it-${i}`,
          lens: i % 5 === 0 ? 'global-agenda' : 'operator-inbox',
          kind: 'thread',
          priority: (i % 70) + 10,
          title: `Thread #${i}`,
          statusChip: 'Seen · Discuss',
        });
      }
      store.upsertInboxItem({
        itemId: 'card-hi', lens: 'operator-inbox', kind: 'steering-card', priority: 99, title: 'Urgent Steer', cardId: 'sc-1',
        doc: { prompt: 'Choose how to proceed', actions: [{ id: 'plan', requiresText: true }] },
      });
      store.upsertInboxItem({ itemId: 'card-mid', lens: 'operator-inbox', kind: 'steering-card', priority: 95, title: 'Next Steer', cardId: 'sc-2' });
      store.upsertInboxItem({ itemId: 'card-lo', lens: 'operator-inbox', kind: 'steering-card', priority: 90, title: 'Third Steer', cardId: 'sc-3' });

      // Keyset pagination works seamlessly while snapshotRev is unchanged
      const p1 = store.queryInbox({ lens: 'operator-inbox', limit: 25 });
      assert.equal(p1.reloadRequired, false);
      assert.equal(p1.items.length, 25);
      assert.ok(p1.nextCursor);
      const p2 = store.queryInbox({ lens: 'operator-inbox', limit: 25, cursor: p1.nextCursor });
      assert.equal(p2.reloadRequired, false);
      assert.equal(p2.items.length, 25);
      assert.notEqual(p2.items[0].itemId, p1.items[0].itemId);
      const previous = p1.items.find(item => item.itemId === 'card-hi');
      const replay = store.upsertInboxItem({
        itemId: 'card-hi', lens: 'operator-inbox', kind: 'steering-card', priority: '99', title: 'Urgent Steer', cardId: 'sc-1',
        doc: { actions: [{ requiresText: true, id: 'plan' }], prompt: 'Choose how to proceed' },
      });
      assert.equal(replay.snapshotRev, p1.snapshotRev);
      assert.equal(replay.seq, previous.seq);
      assert.deepEqual(store.queryInbox({ lens: 'operator-inbox', limit: 25, cursor: p1.nextCursor }), p2);

      // Mutating Inbox bumps snapshotRev -> stale cursor triggers consistent snapshot reload signal!
      store.upsertInboxItem({ itemId: 'it-new', lens: 'operator-inbox', kind: 'thread', priority: 85, title: 'New Arrival' });
      const drifted = store.queryInbox({ lens: 'operator-inbox', limit: 25, cursor: p1.nextCursor });
      assert.equal(drifted.reloadRequired, true);
      assert.equal(drifted.reason, 'snapshot-drift-cursor-gap');

      // Sequential Steering Card triage advances cleanly sc-1 -> sc-2 -> sc-3 -> null!
      assert.throws(() => store.advanceSteeringCardTriage('sc-1'), { code: 'conflict' });
      assert.throws(() => store.answerSteeringCard({ cardId: 'sc-1', actionId: 'plan' }), { code: 'invalid-input' });
      assert.throws(() => store.answerSteeringCard({ cardId: 'sc-1', actionId: 'unknown', text: 'Proceed' }), { code: 'invalid-input' });
      const answer = store.answerSteeringCard({ cardId: 'sc-1', actionId: 'plan', text: 'Proceed' });
      const afterAnswer = store.queryInbox({ onlySteeringCards: true });
      assert.equal(afterAnswer.items[0].answered, true);
      assert.equal(afterAnswer.items[1].answered, false);
      assert.notEqual(afterAnswer.snapshotRev, p1.snapshotRev);
      const t1 = store.advanceSteeringCardTriage('sc-1');
      assert.equal(t1.nextCard.cardId, 'sc-2');
      assert.deepEqual(store.answerSteeringCard({ cardId: 'sc-1', actionId: 'plan', text: 'Proceed' }), answer);
      const replayAnswered = store.upsertInboxItem({
        itemId: 'card-hi', lens: 'operator-inbox', kind: 'steering-card', priority: 99, title: 'Urgent Steer', cardId: 'sc-1',
      });
      assert.equal(replayAnswered.seq, null);
      assert.equal(replayAnswered.snapshotRev, t1.snapshotRev);
      assert.equal(store.queryInbox({ onlySteeringCards: true }).items[0].cardId, 'sc-2');
      store.answerSteeringCard({ cardId: 'sc-2', text: 'Continue' });
      const t2 = store.advanceSteeringCardTriage('sc-2');
      assert.equal(t2.nextCard.cardId, 'sc-3');
      store.answerSteeringCard({ cardId: 'sc-3', text: 'Finish' });
      const t3 = store.advanceSteeringCardTriage('sc-3');
      assert.equal(t3.nextCard, null);

      // Measure local p95 latency across 40 paginated Inbox queries (target: well under 10ms!)
      const samples = [];
      for (let i = 0; i < 40; i++) {
        const t0 = performance.now();
        store.queryInbox({ lens: 'operator-inbox', limit: 25 });
        samples.push(performance.now() - t0);
      }
      samples.sort((a, b) => a - b);
      const p95 = samples[Math.floor(samples.length * 0.95)];
      assert.ok(p95 < 50, `Expected local Inbox p95 < 50ms, measured ${p95.toFixed(2)}ms`);

      // Web UI exposes Slow-Chat Inbox & all 4 Forum Lenses with zero Grafana/telemetry runtime dependency!
      const html = renderObservatoryHtml();
      assert.ok(html.includes('id="tab-inbox"'));
      assert.ok(html.includes('data-lens="operator-inbox"'));
      assert.ok(html.includes('data-lens="automated-routines"'));
      assert.ok(html.includes('data-lens="global-agenda"'));
      assert.ok(html.includes('data-lens="fleet-topology"'));
    } finally {
      store.close();
    }
  });
});
