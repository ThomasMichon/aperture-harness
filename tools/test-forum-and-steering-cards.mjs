import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { openArtifactStore } from '../modules/gateway/artifact-store.mjs';
import { CONTROL_OPERATIONS, createControlPlane } from '../modules/gateway/control-api.mjs';
import { openForumStore, sanitizeExecutionAttachment } from '../modules/gateway/forum-store.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const tempDirs = [];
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
      assert.throws(() => forum.postInput({
        threadId: thr.threadId,
        inputType: 'external-evidence',
        payload: { promoteMode: 'Autopilot' },
      }), /cannot promote/iu);
      assert.throws(() => forum.postInput({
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
        suspendWorkerFn: async ({ sessionId }) => { suspendedSess = sessionId; },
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

      // 7. Deliverable verification reports "deliverable verified; custody unresolved" when open custody remains!
      const ver = forum.recordDeliverableVerification({
        threadId: thr.threadId,
        executionRevision: downgraded.thread.executionRevision,
        openCustodyCount: 2,
      });
      assert.equal(ver.deliverableVerified, true);
      assert.equal(ver.custodyUnresolved, true);
      assert.equal(ver.conversationStatus, 'awaiting-operator');

      // Plain reply after verified execution NEVER reopens executionStatus!
      const postReply = forum.postInput({ threadId: thr.threadId, inputType: 'reply', body: 'Thanks!' });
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
        payload: {
          summary: `Done with ${fakeBearer}`,
          toolOutput: 'should-be-stripped',
          turnCount: 2,
        },
        artifactStore: artStore,
        bumpArtifactRevision: true,
        statusChip: 'Active: worker attached brief',
      });
      assert.equal(res.attachment.storedInTier2, true);
      assert.equal(res.thread.artifactRevision, 2);
      assert.equal(res.thread.statusChip, 'Active: worker attached brief');
      const storedObj = artStore.get(res.attachment.sha256, { scopeKey: `forum/${thr.threadId}` });
      assert.ok(storedObj);
      assert.equal(artStore.get(res.attachment.sha256, { scopeKey: 'forum/other-thread' }), null);
      const text = storedObj.data.toString('utf8');
      assert.ok(!text.includes('tok_live_secret_987654321'));
      assert.ok(!text.includes('should-be-stripped'));
    } finally {
      forum.close();
      artStore.close();
    }
  });

  test('[os-boundary] worker-blocking and standalone Steering Cards enforce executionRevision, artifactRevision, and proposalRevision gating via gateway-control/1 & forum_emit_steering_card', async () => {
    const dir = makeTmp('p91-cp-');
    const stateStore = createGatewayStateStore({ statePath: join(dir, 'state.json') });
    const forum = openForumStore(':memory:');
    try {
      const queuedResumes = [];
      const cp = createControlPlane({
        stateStore,
        listLiveProviders: () => [],
        statePolicy: { adminPrincipals: ['op-1'] },
        getForumStore: () => forum,
        onQueueSteeringResume: async (req) => { queuedResumes.push(req); },
      });
      const admin = { principal: 'op-1', roles: ['admin'] };

      // Verify MCP tool name `forum_emit_steering_card` is registered in canonical CONTROL_OPERATIONS
      assert.ok(CONTROL_OPERATIONS.some(o => o.op === 'forum.steeringCards.emit' && o.mcpName === 'forum_emit_steering_card'));

      stateStore.upsertMachine({ machineId: 'm1', status: 'online' });
      stateStore.upsertSession({ sessionId: 'sess-run-1', machineId: 'm1', provider: 'ahp', status: 'active', owner: 'op-1' });

      const thr = await callOp(cp, 'forum.threads.create', { title: 'Ship Phase 9.1', mode: 'Autopilot' }, admin);
      await callOp(cp, 'forum.threads.admitContract', { threadId: thr.threadId, activeSessionId: 'sess-run-1' }, admin);

      // Emit worker-blocking card -> automatically suspends sess-run-1 via sessions.stop!
      const emitted = await callOp(cp, 'forum.steeringCards.emit', {
        threadId: thr.threadId,
        kind: 'worker-blocking',
        title: 'Confirm rollout tier',
        contextBrief: 'Ready for staged rollout.',
        questions: [{ id: 'confirm', type: 'boolean', prompt: 'Proceed?' }],
      }, admin);
      assert.equal(stateStore.getSession('sess-run-1').status, 'suspended');

      // Answering while executionRevision & artifactRevision are current resumes via bounded scheduler!
      const ans = await callOp(cp, 'forum.steeringCards.answer', {
        cardId: emitted.card.cardId,
        answers: { confirm: true },
      }, admin);
      assert.equal(ans.applied, true);
      assert.equal(ans.resumed, true);
      assert.equal(queuedResumes.length, 1);
      assert.equal(queuedResumes[0].sessionId, 'sess-run-1');

      // Standalone Steering Card (e.g., Plan Sweep / Routine graduation): bound to proposalRevision & targetRevisions!
      let committedCount = 0;
      const standalone = await forum.emitSteeringCard({
        threadId: thr.threadId,
        kind: 'standalone',
        title: 'Weekly Plan Sweep',
        contextBrief: '3 quiet Plan threads ready for triage.',
        proposalRevision: 3,
        targetRevisions: { 'thr-old': 5 },
        proposalAction: 'sweep.apply',
        questions: [{ id: 'action', type: 'single-select', prompt: 'Action?', options: ['promote', 'park', 'archive'] }],
      });
      // Stale target revision rejects mutation cleanly while recording answer visibly!
      const staleProp = await forum.answerSteeringCard({
        cardId: standalone.card.cardId,
        answers: { action: 'archive' },
        currentProposalRevision: 3,
        currentTargetRevisions: { 'thr-old': 6 },
        commitDecisionFn: async () => { committedCount += 1; },
      });
      assert.equal(staleProp.applied, false);
      assert.equal(staleProp.committed, false);
      assert.equal(committedCount, 0);

      // Fresh standalone card with matching revisions commits decision with zero session lifecycle change!
      const standalone2 = await forum.emitSteeringCard({
        threadId: thr.threadId,
        kind: 'standalone',
        title: 'Graduate Routine',
        contextBrief: 'Convert thread to recurring Routine.',
        proposalRevision: 4,
        targetRevisions: { 'thr-old': 6 },
        proposalAction: 'routine.graduate',
        questions: [{ id: 'approve', type: 'boolean', prompt: 'Graduate?' }],
      });
      const okProp = await forum.answerSteeringCard({
        cardId: standalone2.card.cardId,
        answers: { approve: true },
        currentProposalRevision: 4,
        currentTargetRevisions: { 'thr-old': 6 },
        commitDecisionFn: async () => { committedCount += 1; return { graduated: true }; },
      });
      assert.equal(okProp.applied, true);
      assert.equal(okProp.committed, true);
      assert.equal(committedCount, 1);
    } finally {
      forum.close();
      stateStore.close();
    }
  });
});
