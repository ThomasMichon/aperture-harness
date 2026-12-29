import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { assertDirectSessionResumable } from '../modules/ahp/host-runtime.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { openForumStore } from '../modules/gateway/forum-store.mjs';
import { createGatewayStateStore, restoreGatewayStateBackup } from '../modules/gateway/state-store.mjs';
import { deriveLogicalOccurrenceId, openRoutinesAndInboxStore } from '../modules/gateway/routines-and-inbox.mjs';

const identity = 'operator@example.invalid';
const verifyAuth = () => ({ ok: true, principal: identity, roles: ['admin'] });

function fixtureDb(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ap-routines-integration-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'routines.sqlite');
}

function evidence(occurrence, status) {
  const { occurrenceId, executionRevision, artifactRevision } = occurrence;
  return { occurrenceId, executionRevision, artifactRevision, evidence: { checks: { 'checks-green': status } } };
}

async function connect(hub, machineId = 'client-machine') {
  const { port } = await hub.listen();
  const conn = createGatewayConnector({
    machineId, endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'fixture' },
  });
  const client = createGatewayControlClient({ connector: conn });
  return { conn, client };
}

async function registerHost(conn, client, machineId, respond) {
  await conn.registerProvider({
    service: 'ahp-host', role: 'provider', generation: 1,
    onStream(stream) {
      stream.onData(bytes => {
        const reply = respond(JSON.parse(bytes.toString()));
        if (reply === undefined) stream.end();
        else stream.write(Buffer.from(`${JSON.stringify(reply)}\n`));
      });
      return { ok: true };
    },
  });
  await client.call('hosts.upsert', { hostId: 'host-1', machineId, service: 'ahp-host', role: 'provider' });
}

test('[os-boundary] Hub retries lost Host acknowledgements and never revives a worker after close begins', async () => {
  let now = Date.UTC(2026, 0, 1, 9);
  const routinesStore = openRoutinesAndInboxStore(':memory:', { nowMs: () => now });
  const stateStore = createGatewayStateStore();
  const hub = createGatewayHub({
    verifyAuth, stateStore, routinesStore, statePolicy: { allowedPrincipals: [identity] }, closeStateStore: true,
  });
  const { conn, client } = await connect(hub, 'host-machine');
  const creates = new Map();
  const sends = new Map();
  let closes = 0;
  let claim;
  try {
    await conn.start();
    const routine = await client.call('routines.register', {
      idempotencyKey: 'register-daily-checks', title: 'Verify daily checks', scheduleCron: '0 9 * 1 1-5',
      instructions: 'Check the required jobs.', exitCriteria: [{ kind: 'checks-green' }], remediationBackoffMs: 1000,
    });
    await assert.rejects(client.call('routines.startOccurrence', { routineId: routine.routineId, scheduleSlotKey: 'manual' }),
      { code: 'host-unreachable' });
    assert.equal(stateStore.listSessions({}).length, 0);
    await registerHost(conn, client, 'host-machine', req => {
      if (req.op === 'session.create') {
        const prior = creates.get(req.idempotencyKey);
        if (!prior) {
          creates.set(req.idempotencyKey, req.sessionId);
          return;
        }
        assert.equal(req.sessionId, prior);
        return { ok: true, sessionId: prior, deduplicated: true };
      }
      if (req.op === 'session.send') {
        const assignment = req.text.startsWith('Routine assignment');
        if (!sends.has(req.idempotencyKey)) {
          sends.set(req.idempotencyKey, req.text);
          if (assignment) return;
        } else assert.equal(req.text, sends.get(req.idempotencyKey));
        return { ok: true, turnId: assignment ? 'assignment-turn' : 'remediation-turn', status: 'started' };
      }
      if (req.op === 'session.close') {
        const closing = stateStore.getSession(req.sessionId);
        assert.equal(closing.status, 'draining');
        assert.equal(closing.metadata.hostClosePending, true);
        assert.equal(stateStore.getClaim(claim.claimId).status, 'active');
        closes++;
        if (closes === 1) return; // Host stopped the worker but the reply was lost.
        assert.throws(() => stateStore.upsertClaim({
          sessionId: req.sessionId, resourceKind: 'external', resourceId: 'new-output', dirtyState: 'dirty',
        }), { code: 'conflict' });
        stateStore.upsertClaim({ ...claim, status: undefined, dirtyState: 'dirty' });
        return { ok: true, closed: true, sessionId: req.sessionId };
      }
      return { ok: false };
    });
    const occurrenceId = deriveLogicalOccurrenceId(routine.routineId, new Date(now).toISOString());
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
    assert.equal((await client.call('routines.evaluateOccurrence', { ...evidence(occurrence, 'failed'), artifactRevision: 2 })).reason, 'stale-revision');
    const failed = await client.call('routines.evaluateOccurrence', evidence(occurrence, 'failed'));
    assert.equal(failed.remediationDispatched, true);
    assert.equal(sends.size, 2);
    claim = stateStore.upsertClaim({
      sessionId: occurrence.sessionId, resourceKind: 'external', resourceId: 'routine-output',
      machineId: 'host-machine', owner: identity, dirtyState: 'clean',
    });
    now = Date.parse(failed.nextBackoffAt);
    const completed = await client.call('routines.evaluateOccurrence', evidence(occurrence, 'passed'));
    assert.equal(completed.occurrence.state, 'completed');
    assert.equal(completed.occurrence.retireError, 'host-close-unconfirmed');
    const afterLostAck = stateStore.getSession(occurrence.sessionId);
    assert.equal(afterLostAck.status, 'draining');
    assert.equal(afterLostAck.metadata.hostClosePending, true);
    assert.throws(() => assertDirectSessionResumable(afterLostAck, occurrence.sessionId, 'host-1'), /is closing/u);
    await assert.rejects(client.call('sessions.resume', { sessionId: occurrence.sessionId }), { code: 'conflict' });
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

test('[os-boundary] standby and read-only Inbox queries never initialize or migrate the SQLite database', async t => {
  const path = fixtureDb(t);
  const stateStore = createGatewayStateStore({ standby: true });
  const hub = createGatewayHub({ stateStore, routinesStorePath: path, verifyAuth, closeStateStore: true });
  const { conn, client } = await connect(hub);
  const state = createGatewayStateClient({ connector: conn });
  try {
    await conn.start();
    assert.deepEqual(await client.call('inbox.query'), {
      lens: 'operator-inbox', snapshotRev: 0, items: [], nextCursor: null, reloadRequired: false,
    });
    assert.equal((await client.call('inbox.query', { cursor: 'opaque-cursor' })).reloadRequired, true);
    assert.equal(existsSync(path), false);
    assert.equal((await client.call('routines.recovery.status')).phase, 'not-required');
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
    await assert.rejects(state.createBackup('standby'), { code: 'standby-writer' });
  } finally {
    await client.close();
    await state.close();
    await conn.close();
    await hub.close();
  }
});

test('[os-boundary] recovery inspection rejects an existing unavailable database, including during open backoff', async t => {
  const path = fixtureDb(t);
  writeFileSync(path, 'not a SQLite database');
  const errors = [];
  const hub = createGatewayHub({
    stateStore: createGatewayStateStore(), routinesStorePath: path, verifyAuth, closeStateStore: true,
    onStateError: err => errors.push(err),
  });
  const { conn, client } = await connect(hub);
  try {
    await conn.start();
    for (let i = 0; i < 2; i++) {
      await assert.rejects(client.call('routines.recovery.status'), { code: 'routines-store-unavailable' });
      await assert.rejects(client.call('inbox.query'), { code: 'routines-store-unavailable' });
    }
    assert.ok(errors.length >= 1);
  } finally {
    await client.close();
    await conn.close();
    await hub.close();
  }
});

test('[os-boundary] Hub shutdown drains pending start and evaluation RPCs before closing its stores', async t => {
  const stateStore = createGatewayStateStore({ statePath: `${fixtureDb(t)}.json` });
  const holdStart = Promise.withResolvers();
  const holdEvaluation = Promise.withResolvers();
  const startEntered = Promise.withResolvers();
  const evaluationEntered = Promise.withResolvers();
  const hub = createGatewayHub({
    verifyAuth, stateStore, closeStateStore: true,
    routinesStore: {
      getRoutine: () => null,
      getOccurrence: () => null,
      async startOccurrence() { startEntered.resolve(); await holdStart.promise; },
      async evaluateOccurrence() { evaluationEntered.resolve(); await holdEvaluation.promise; },
    },
  });
  const { conn, client: control } = await connect(hub);
  const other = createGatewayControlClient({ connector: conn });
  try {
    await conn.start();
    const requests = [
      control.call('routines.startOccurrence', { routineId: 'daily', scheduleSlotKey: 'manual' }),
      other.call('routines.evaluateOccurrence', { occurrenceId: 'occ-active', executionRevision: 1, artifactRevision: 1, evidence: { checks: {} } }),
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
    await Promise.all([control.close(), other.close()]);
    await conn.close();
    await hub.close();
  }
});

test('[os-boundary] live and offline backups include a restorable routines SQLite database', async t => {
  const statePath = `${fixtureDb(t)}.json`;
  const dbPath = `${statePath}.routines.sqlite`;
  const hub = createGatewayHub({ statePath, verifyAuth });
  const { conn, client: control } = await connect(hub);
  const state = createGatewayStateClient({ connector: conn });
  let routine;
  let occurrence;
  let forumThread;
  let liveBackup;
  const confirmBackup = snapshot => {
    assert.equal(snapshot.routinesBackupPath, `${snapshot.backupPath}.routines.sqlite`);
    assert.ok(existsSync(snapshot.backupPath));
    const restored = openRoutinesAndInboxStore(snapshot.routinesBackupPath);
    try {
      assert.equal(restored.getRoutine(routine.routineId).title, 'Backup test');
      const saved = restored.getOccurrence(occurrence.occurrenceId);
      assert.equal(saved.sessionId, occurrence.sessionId);
      assert.equal(saved.lastVerdict, 'not-yet');
      const [card] = restored.queryInbox({ onlySteeringCards: true }).items;
      assert.equal(card.cardId, 'card-backup');
      assert.equal(card.answered, true);
      assert.equal(restored.getRecoveryStatus().paused, true);
      assert.equal(restored.answerSteeringCard({ cardId: 'card-backup', text: 'Proceed' }).answeredBy, identity);
      assert.equal(restored.advanceSteeringCardTriage('card-backup').nextCard, null);
      assert.deepEqual(restored.queryInbox({ onlySteeringCards: true }).items, []);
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
    ({ occurrence } = await hub.routinesStore.startOccurrence({
      routineId: routine.routineId, scheduleSlotKey: 'backup', spawnFreshSessionFn: () => ({ sessionId: 'backed-up-worker' }),
    }));
    await hub.routinesStore.evaluateOccurrence({ ...evidence(occurrence, 'pending'), evaluateFn: () => 'not-yet' });
    await control.call('inbox.upsert', { itemId: 'test-card', cardId: 'card-backup', kind: 'steering-card', title: 'Proceed?' });
    await control.call('inbox.answerSteeringCard', { cardId: 'card-backup', text: 'Proceed' });
    forumThread = await control.call('forum.threads.create', { title: 'Forum backup thread' });
    liveBackup = await state.createBackup('live-routines');
    confirmBackup(liveBackup);
  } finally {
    await control.close();
    await state.close();
    await conn.close();
    await hub.close();
  }
  const offline = createGatewayStateStore({ statePath });
  try {
    confirmBackup(offline.createBackup('offline-routines'));
  } finally {
    offline.close();
  }
  const restored = restoreGatewayStateBackup({ backupPath: liveBackup.backupPath, statePath: `${statePath}.restored` });
  const forum = openForumStore(restored.forumStorePath);
  const routines = openRoutinesAndInboxStore(restored.routinesStorePath);
  try {
    assert.equal(forum.getThread(forumThread.threadId).title, 'Forum backup thread');
    assert.equal(routines.getOccurrence(occurrence.occurrenceId).lastVerdict, 'not-yet');
    assert.equal(routines.getRecoveryStatus().paused, true);
  } finally {
    forum.close();
    routines.close();
  }
});

test('[os-boundary] restored routine sweeps stay paused until reconciliation and explicit operator resume', async t => {
  const path = fixtureDb(t);
  const source = openRoutinesAndInboxStore(':memory:');
  const routine = source.registerRoutine({ routineId: 'restored-checks', title: 'Restored checks', scheduleCron: '* * * * *' });
  const { occurrence } = await source.startOccurrence({
    routineId: routine.routineId, scheduleSlotKey: 'before-backup', spawnFreshSessionFn: () => ({ sessionId: 'prior-worker' }),
  });
  await source.evaluateOccurrence({ ...evidence(occurrence, 'failed'), evaluateFn: () => 'fail' });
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
  const hub = createGatewayHub({ stateStore: createGatewayStateStore(), routinesStore, closeStateStore: true, verifyAuth });
  timer.mock.restore();
  const { conn, client } = await connect(hub, 'worker-machine');
  const hostRequests = [];
  try {
    await conn.start();
    await registerHost(conn, client, 'worker-machine', req => {
      hostRequests.push(req.op);
      return req.op === 'session.create'
        ? { ok: true, sessionId: req.sessionId }
        : { ok: true, turnId: 'assignment', status: 'started' };
    });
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
    assert.deepEqual(hostRequests, ['session.create', 'session.send']);
    assert.equal((await client.call('inbox.query')).items.some(item => item.itemId === 'routine-recovery'), false);
  } finally {
    await client.close();
    await conn.close();
    await hub.close();
    routinesStore.close();
  }
});
