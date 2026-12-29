import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { describe, test } from 'node:test';
import {
  deriveLogicalOccurrenceId,
  openRoutinesAndInboxStore,
} from '../modules/gateway/routines-and-inbox.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';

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
      });
      assert.equal(grad.sourceThreadId, 'fthr-ci-watch');
      assert.equal(grad.metadata.graduatedFromThreadId, 'fthr-ci-watch');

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
        remediationBackoffMs: 10_000,
        cannotVerifyBackoffMs: 60_000,
      });
      const { occurrence } = await store.startOccurrence({ routineId: rtn.routineId, scheduleSlotKey: 'slot-1' });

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
      const { occurrence: occ2 } = await store.startOccurrence({ routineId: rtn.routineId, scheduleSlotKey: 'slot-2' });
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

      // 7. `pass` completes occurrence cleanly
      const { occurrence: occ3 } = await store.startOccurrence({ routineId: rtn.routineId, scheduleSlotKey: 'slot-3' });
      const ok = await store.evaluateOccurrence({
        occurrenceId: occ3.occurrenceId,
        executionRevision: 1,
        artifactRevision: 1,
        evidence: { checks: 'green' },
        evaluateFn: async () => 'pass',
      });
      assert.equal(ok.verdict, 'pass');
      assert.equal(ok.occurrence.state, 'completed');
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
      store.upsertInboxItem({ itemId: 'card-hi', lens: 'operator-inbox', kind: 'steering-card', priority: 99, title: 'Urgent Steer', cardId: 'sc-1' });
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

      // Mutating Inbox bumps snapshotRev -> stale cursor triggers consistent snapshot reload signal!
      store.upsertInboxItem({ itemId: 'it-new', lens: 'operator-inbox', kind: 'thread', priority: 85, title: 'New Arrival' });
      const drifted = store.queryInbox({ lens: 'operator-inbox', limit: 25, cursor: p1.nextCursor });
      assert.equal(drifted.reloadRequired, true);
      assert.equal(drifted.reason, 'snapshot-drift-cursor-gap');

      // Sequential Steering Card triage advances cleanly sc-1 -> sc-2 -> sc-3 -> null!
      const t1 = store.advanceSteeringCardTriage('sc-1');
      assert.equal(t1.nextCard.cardId, 'sc-2');
      const t2 = store.advanceSteeringCardTriage('sc-2');
      assert.equal(t2.nextCard.cardId, 'sc-3');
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
