import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { readHostSessionForAdmission, trackHostSessionActivity } from '../modules/ahp/host-runtime.mjs';
import { drainVenueLeaseTools } from '../modules/ahp/venue-runtime.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { evaluateHostStateReclamation, evaluateIdleSessionRetirement } from '../modules/gateway/thread-custody.mjs';
import { disposeCleanWorktree, verifyWorktreeTrueClean } from '../modules/gateway/worktree-clean-disposal.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function callOp(dispatcher, op, params, actor) {
  const res = await dispatcher.dispatch({ op, params }, actor);
  assert.equal(res.ok, true, `${op} failed: ${res.message || res.code || JSON.stringify(res)}`);
  return res.result;
}

function mockProvider(handle) {
  return async ({ service, machineId } = {}) => {
    let reply;
    return {
      ok: true,
      providerRegistrationId: service === 'venue' ? `${service}-${machineId}` : undefined,
      stream: {
        onData(callback) { reply = callback; },
        onClose() {},
        end() {},
        write(body) {
          Promise.resolve(handle(JSON.parse(body.toString())))
            .then(result => reply(Buffer.from(`${JSON.stringify(result)}\n`)))
            .catch(err => reply(Buffer.from(`${JSON.stringify({ ok: false, message: err.message })}\n`)));
        },
      },
    };
  };
}

function listMockHostProviders() {
  return [{ service: 'ahp-host', role: 'provider', machineId: 'machine', metadata: { hostId: 'host' } }];
}

function connectControl(plane, actor) {
  const opened = [];
  const closed = [];
  const connector = { async openStream() {
    const id = opened.length;
    opened.push([]);
    let reply;
    const server = plane.createStreamSession({ actor, sendData: chunk => reply(chunk), closeStream() {} });
    return { stream: {
      onData(callback) { reply = callback; },
      onClose() {},
      end() { closed.push(id); server.onClose(); },
      write(chunk) { opened[id].push(JSON.parse(chunk.toString()).op); server.onData(chunk); },
    } };
  } };
  return { connector, opened, closed };
}

describe('Phase 8.4 Thread-Level Custody, True-Clean Worktree Disposal & Aggressive Session Retirement', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('true-clean worktree verification rejects writer stop failures, unknown ignored files, in-progress rebase, stashes, unfetched upstream, and squash-merge ahead commits', async () => {
    const root = makeTmp('p84-mockgit-');
    const wtDir = join(root, 'wt-1');
    const gitDir = join(wtDir, '.git');
    mkdirSync(gitDir, { recursive: true });

    let porcelainOut = '';
    let stashOut = '';
    let revListCounts = new Map([['refs/remotes/origin/main^{commit}..HEAD', '0']]);
    const recoveredRef = 'refs/recovery/feat-a';
    let verifiedRefs = new Map([['HEAD', 'abc123def456'], ['origin/main', 'refs/remotes/origin/main']]);
    let checkoutBranch = 'feat/a';

    const mockGit = async (args) => {
      const cmdIdx = args[0] === '-C' ? 2 : 0;
      const cmd = args[cmdIdx];
      if (cmd === 'status') return { stdout: porcelainOut, stderr: '' };
      if (cmd === 'rev-parse') {
        const ref = args[args.length - 1];
        if (!verifiedRefs.has(ref)) throw new Error(`unknown ref ${ref}`);
        return { stdout: `${verifiedRefs.get(ref)}\n`, stderr: '' };
      }
      if (cmd === 'symbolic-ref') {
        if (!checkoutBranch) throw new Error('detached HEAD');
        return { stdout: `${checkoutBranch}\n`, stderr: '' };
      }
      if (cmd === 'stash') return { stdout: stashOut, stderr: '' };
      if (cmd === 'rev-list') {
        const range = args[args.length - 1];
        if (!revListCounts.has(range)) throw new Error(`bad range ${range}`);
        return { stdout: `${revListCounts.get(range)}\n`, stderr: '' };
      }
      return { stdout: '', stderr: '' };
    };

    // 1. Writer stop failure blocks before inspecting workspace
    const wf = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', stopWritersFn: async () => ({ stopped: false }), gitRunner: mockGit });
    assert.equal(wf.clean, false);
    assert.ok(wf.reasons.includes('writers-not-stopped'));

    // 2. Clean worktree passes when writers stopped & upstream covers HEAD
    const ok = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', stopWritersFn: async () => true, gitRunner: mockGit });
    assert.equal(ok.clean, true);

    // 3. Unknown ignored file inside node_modules/ is NOT blindly disposable
    porcelainOut = '!! node_modules/pkg/local.txt\0';
    const nm = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(nm.clean, false);
    assert.equal(nm.dirtyState, 'dirty');
    assert.ok(nm.reasons.includes('unknown-ignored-files'));

    // 4. Declared disposable path allowed, undeclared ignored file rejected
    porcelainOut = '!! dist/bundle.js\0';
    const declOk = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', declaredDisposablePaths: ['dist'], gitRunner: mockGit });
    assert.equal(declOk.clean, true);
    porcelainOut = '!! dist/bundle.js\0!! a.secret\0';
    const declBad = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', declaredDisposablePaths: ['dist'], gitRunner: mockGit });
    assert.equal(declBad.clean, false);
    porcelainOut = '!! dist\\local-secret\0';
    const backslash = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', declaredDisposablePaths: ['dist'], gitRunner: mockGit });
    assert.equal(backslash.clean, process.platform === 'win32');
    porcelainOut = '';

    // 5. In-progress rebase marker blocks
    mkdirSync(join(gitDir, 'rebase-merge'), { recursive: true });
    const reb = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(reb.clean, false);
    assert.ok(reb.inProgressOps.includes('rebase'));
    rmSync(join(gitDir, 'rebase-merge'), { recursive: true, force: true });

    // 6. Stash referencing branch blocks
    stashOut = 'deadbeef\tabc123def456\tWIP on feat/a: wip\n';
    const st = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(st.clean, false);
    assert.ok(st.reasons.includes('stash-present'));
    stashOut = 'deadbeef\tabc123def456\tWIP on feat/unrelated: wip\n';
    assert.equal((await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit })).clean, true);
    stashOut = '';

    // 7. Unfetched upstream ref blocks
    verifiedRefs = new Map([['HEAD', 'abc123def456'], ['abc123def456', '']]);
    const unf = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(unf.clean, false);
    assert.ok(unf.reasons.includes('upstream-ref-unfetched-or-missing'));
    checkoutBranch = null;
    for (const pseudoRef of ['HEAD', 'abc123def456']) {
      assert.equal((await verifyWorktreeTrueClean({ workspaceDir: wtDir, recoveryRefs: [pseudoRef], gitRunner: mockGit })).clean, false);
    }
    checkoutBranch = 'feat/a';

    // 8. Squash-merge edge case: local commits ahead of origin/main block until covered by recoveryRef!
    verifiedRefs.set('origin/main', 'refs/remotes/origin/main');
    verifiedRefs.set(recoveredRef, recoveredRef);
    revListCounts = new Map([['refs/remotes/origin/main^{commit}..HEAD', '2'], [`${recoveredRef}^{commit}..HEAD`, '0']]);
    const sqBlocked = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(sqBlocked.clean, false);
    assert.equal(sqBlocked.dirtyState, 'ahead');
    assert.ok(sqBlocked.reasons.includes('commits-not-in-upstream-or-recovery-ref'));

    const sqRecovered = await verifyWorktreeTrueClean({
      workspaceDir: wtDir,
      intendedUpstreamRef: 'origin/main',
      recoveryRefs: [recoveredRef],
      gitRunner: mockGit,
    });
    assert.equal(sqRecovered.clean, true);
    const policy = ['dist'];
    const policyChecked = await verifyWorktreeTrueClean({
      workspaceDir: wtDir, recoveryRefs: [recoveredRef], declaredDisposablePaths: policy, gitRunner: mockGit,
    });
    policy.push('local');
    const remove = args => args[2] === 'worktree' || args[2] === 'merge-base'
      ? Promise.resolve({ stdout: '' }) : mockGit(args);
    porcelainOut = '!! dist/output.txt\0!! local/config.txt\0';
    await assert.rejects(disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, verification: policyChecked, gitRunner: remove }),
      { code: 'requires-settlement', message: /unknown-ignored-files/u });
    porcelainOut = '!! dist/output.txt\0';
    assert.equal((await disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, verification: policyChecked, gitRunner: remove })).disposed, true);
    porcelainOut = '';

    // 9. Refuses disposing unverified worktree OR primary repository anchor
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, verification: sqBlocked, gitRunner: mockGit }), /not verified true-clean/iu);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: wtDir, workspaceDir: wtDir, verification: sqRecovered, gitRunner: mockGit }), /primary repository anchor/iu);
    const other = join(root, 'unverified-worktree');
    mkdirSync(other);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: other, verification: sqRecovered, gitRunner: mockGit }), /verification does not match/u);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, branch: 'feat/other', deleteBranch: true, verification: sqRecovered, gitRunner: mockGit }), /verification does not match/u);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, headSha: 'different', verification: sqRecovered, gitRunner: mockGit }), /verification does not match/u);
  });

  test('disposal rejects Git operations started after verification in the linked worktree gitdir', async () => {
    const root = makeTmp('p84-late-git-op-');
    const workspaceDir = join(root, 'worktree');
    const gitDir = join(root, 'worktrees', 'worktree');
    mkdirSync(workspaceDir);
    mkdirSync(gitDir, { recursive: true });
    writeFileSync(join(workspaceDir, '.git'), 'gitdir: ../worktrees/worktree\n');
    let lateMarker = null;
    const gitRunner = async ([, , op, , , ref]) => {
      switch (op) {
        case 'rev-parse': return { stdout: ref === 'main' ? 'refs/heads/main\n' : 'abc123\n' };
        case 'symbolic-ref': return { stdout: 'feat/worker\n' };
        case 'rev-list': return { stdout: '0\n' };
        case 'status':
          if (lateMarker) writeFileSync(join(gitDir, lateMarker), 'in progress\n');
          return { stdout: '' };
        case 'worktree': assert.fail('Must not invoke worktree remove while a Git operation is in progress');
        default: return { stdout: '' };
      }
    };
    const verification = await verifyWorktreeTrueClean({ workspaceDir, intendedUpstreamRef: 'main', gitRunner });
    assert.equal(verification.clean, true, verification.reasons.join(', '));
    for (const [marker, kind] of [['BISECT_START', 'bisect'], ['MERGE_HEAD', 'merge']]) {
      lateMarker = marker;
      await assert.rejects(disposeCleanWorktree({ repoPath: root, workspaceDir, verification, gitRunner }), {
        code: 'requires-settlement', message: new RegExp(`in-progress-git-op:${kind}`, 'u'),
      });
      assert.equal(existsSync(join(gitDir, marker)), true);
      rmSync(join(gitDir, marker));
    }
  });

  test('provisioning binds custody to the active Thread and resume uses saved claim and clean descriptors', async () => {
    const store = createGatewayStateStore({ nowMs: () => 1_000_000 });
    const admin = { principal: 'admin-1', roles: ['admin'] };
    const detached = [];
    const provisionRequests = [];
    let failPreservedDetach = false;
    const dispatcher = createControlPlane({
      stateStore: store,
      statePolicy: { adminPrincipals: ['admin-1'] },
      listLiveProviders: () => [{}],
      openHubStream: mockProvider(req => {
        if (req.op === 'venue.provision') {
          provisionRequests.push(req);
          const name = req.idempotencyKey?.includes('resume-') ? 'replacement' : req.prefix === 'clean' ? 'clean' : 'preserved';
          return { ok: true, venueId: `venue-${name}`, prefix: req.prefix || 'sample',
            kind: 'worktree', workspace: join(process.cwd(), `mock-${name}`), branch: 'feat/resume',
            metadata: { intendedUpstreamRef: 'refs/remotes/upstream/main' } };
        }
        if (req.op === 'venue.detach') {
          detached.push(req.disposeIfClean);
          if (req.venueId === 'venue-clean') {
            assert.ok(store.getSession('sess-1').metadata.suspendedVenueIds.includes('venue-clean'));
            return { ok: true, disposal: { disposed: true } };
          }
          if (req.venueId === 'venue-preserved' && failPreservedDetach) return { ok: false, code: 'detach-failed' };
        }
        return { ok: true };
      }),
    });
    try {
      store.upsertMachine({ machineId: 'box-1', status: 'online' });
      store.upsertHost({ hostId: 'host-1', machineId: 'box-1', owner: 'admin-1' });
      store.upsertVenueSource({ sourceId: 'source-1', machineId: 'box-1', kind: 'worktree-root', repo: 'org/example', owner: 'admin-1' });
      store.upsertSession({ sessionId: 'sess-1', machineId: 'box-1', provider: 'ahp', status: 'active', owner: 'admin-1', metadata: { hostId: 'host-1' } });
      store.upsertThread({ threadId: 'thread-1', activeSessionId: 'sess-1', owner: 'admin-1' });
      store.upsertThread({ threadId: 'another-thread', activeSessionId: 'sess-1', owner: 'admin-1' });
      store.updateSessionStatus('sess-1', { status: 'active', metadata: { threadId: 'thread-1' } });
      const clean = await callOp(dispatcher, 'venues.provision', { sourceId: 'source-1', sessionId: 'sess-1', prefix: 'clean' }, admin);
      const { claim } = await callOp(dispatcher, 'venues.provision', { sourceId: 'source-1', sessionId: 'sess-1' }, admin);
      assert.equal(claim.threadId, 'thread-1');
      assert.equal(claim.ownerKind, 'thread');
      const threadOnly = await callOp(dispatcher, 'claims.upsert', {
        threadId: 'thread-1', resourceKind: 'pr', resourceId: 'example-pr',
      }, admin);
      assert.equal(threadOnly.sessionId, null);
      assert.ok((await callOp(dispatcher, 'claims.list', { threadId: 'thread-1', ownerKind: 'thread' }, admin))
        .some(c => c.claimId === threadOnly.claimId));
      store.upsertClaim({ ...claim, dirtyState: 'dirty', status: 'requires-settlement' });
      store.upsertVenue({ venueId: 'venue-thread-only', machineId: 'box-1', prefix: 'thread_only', owner: 'admin-1' });
      const detachedThreadClaim = await callOp(dispatcher, 'claims.upsert', {
        threadId: 'thread-1', resourceId: 'detached-worktree', venueId: 'venue-thread-only', dirtyState: 'dirty',
      }, admin);
      const stopParams = {
        sessionId: 'sess-1', disposeIfClean: true, suspensionExpiresAt: '2000-01-01T00:00:00Z',
        venueDescriptors: [
          { claimId: clean.claim.claimId, prefix: 'replacement' },
          { venueId: clean.venue.venueId, disposedClean: false, kind: 'reattach-preserved', repoKey: undefined },
          { claimId: claim.claimId, prefix: 'sample' },
        ],
      };
      failPreservedDetach = true;
      assert.equal((await dispatcher.dispatch({ op: 'sessions.stop', params: stopParams }, admin)).code, 'detach-unconfirmed');
      assert.equal(store.getClaim(clean.claim.claimId).status, 'released');
      assert.ok(store.getSession('sess-1').metadata.suspendedVenueIds.includes(clean.venue.venueId));
      failPreservedDetach = false;
      const stopped = await callOp(dispatcher, 'sessions.stop', stopParams, admin);
      // A failed provider remains fenced until it is returned to service.
      store.transitionVenueState('venue-preserved', { state: 'available' });
      const cleanDescriptor = stopped.suspendedVenueDescriptors.find(d => d.venueId === clean.venue.venueId);
      assert.equal(cleanDescriptor.repoKey, 'org/example');
      assert.equal(cleanDescriptor.ref, 'feat/resume');
      assert.equal(cleanDescriptor.prefix, 'replacement');
      assert.equal(cleanDescriptor.disposedClean, true);
      assert.equal(cleanDescriptor.claimId, null);
      assert.equal(stopped.suspendedVenueDescriptors.find(d => d.claimId === claim.claimId)?.venueId, 'venue-preserved');
      assert.ok(stopped.suspendedVenueDescriptors.some(d => d.claimId === detachedThreadClaim.claimId && d.venueId === 'venue-thread-only'));
      assert.deepEqual(detached, [true, true, true]);
      assert.equal(store.getVenue(clean.venue.venueId).metadata.disposedClean, true);
      assert.equal(store.getClaim(clean.claim.claimId).status, 'released');
      const suspended = store.getSession('sess-1');
      store.updateSessionStatus('sess-1', { status: 'suspended', metadata: {
        suspendedVenues: [],
        suspendedVenueIds: [],
        suspendedVenueDescriptors: [
          ...suspended.metadata.suspendedVenueDescriptors,
          { repoKey: 'github.com/org/clean', ref: 'feat/resume', disposedClean: true, newerResumeMetadata: { format: 2 } },
        ],
      } });
      const resumed = await callOp(dispatcher, 'sessions.resume', { sessionId: 'sess-1' }, admin);
      assert.deepEqual(resumed.attachments.map(a => a.venueId), ['venue-preserved', 'venue-thread-only', 'venue-replacement']);
      assert.deepEqual(resumed.reprovisioned.map(v => v.sourceVenueId), [clean.venue.venueId]);
      assert.ok(!resumed.reattachErrors.some(e => e.venueId === clean.venue.venueId));
      assert.equal(resumed.session.metadata.suspensionExpiresAt, null);
      assert.equal(provisionRequests.at(-1).baseRef, 'feat/resume');
      assert.equal(provisionRequests.at(-1).prefix, 'replacement');
      assert.equal(provisionRequests.at(-1).intendedUpstreamRef, 'refs/remotes/upstream/main');
      assert.deepEqual(resumed.reprovisionRequired.map(d => [d.repoKey, d.ref]), [['github.com/org/clean', 'feat/resume']]);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');
      const stoppedAgain = await callOp(dispatcher, 'sessions.stop', { sessionId: 'sess-1' }, admin);
      assert.equal(stoppedAgain.session.metadata.suspensionExpiresAt, null);
      const unresolved = stoppedAgain.suspendedVenueDescriptors.find(d => d.repoKey === 'github.com/org/clean' && d.ref === 'feat/resume');
      assert.deepEqual(unresolved?.newerResumeMetadata, { format: 2 });
      store.upsertThread({ threadId: 'thread-replacement', owner: 'admin-1' });
      await callOp(dispatcher, 'claims.transfer', { claimId: claim.claimId, toThreadId: 'thread-replacement' }, admin);
      const afterTransfer = await callOp(dispatcher, 'sessions.resume', { sessionId: 'sess-1' }, admin);
      assert.ok(!afterTransfer.attachments.some(a => a.venueId === 'venue-preserved'));
      assert.ok(afterTransfer.reattachErrors.some(e => e.venueId === 'venue-preserved' && e.code === 'claim-unavailable'));
      await callOp(dispatcher, 'sessions.stop', { sessionId: 'sess-1' }, admin);
      store.upsertSession({ sessionId: 'worker-next', machineId: 'box-1' });
      store.upsertThread({ threadId: 'thread-1', activeSessionId: 'worker-next', expectedRevision: store.getThread('thread-1').revision });
      store.archiveThread('another-thread', { expectedRevision: store.getThread('another-thread').revision });
      const stale = await callOp(dispatcher, 'sessions.resume', { sessionId: 'sess-1' }, admin);
      assert.equal(stale.attachments.length, 0);
      assert.ok(stale.reattachErrors.some(e => e.venueId === 'venue-thread-only' && e.code === 'claim-unavailable'));
      assert.ok(stale.reattachErrors.some(e => e.venueId === 'venue-replacement' && e.code === 'claim-unavailable'));
    } finally {
      store.close();
    }
  });

  test('only an active Thread with the current worker lease owns provisioned worktrees', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    let reassignDuringAllocation = false;
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => [{}],
      openHubStream: mockProvider(req => {
        if (req.op === 'venue.attach') return { ok: true };
        assert.equal(req.op, 'venue.provision');
        if (reassignDuringAllocation) setWorker('worker-next');
        return { ok: true, kind: 'worktree', venueId: `venue-${req.prefix}`, prefix: req.prefix,
          workspace: join(process.cwd(), `worktree-${req.prefix}`) };
      }) });
    const setWorker = (activeSessionId, extra = {}) => store.upsertThread({
      threadId: 'thread', activeSessionId, expectedRevision: store.getThread('thread').revision, ...extra,
    });
    try {
      store.upsertVenueSource({ sourceId: 'source', machineId: 'machine', kind: 'worktree-root' });
      for (const sessionId of ['worker-old', 'worker-next']) store.upsertSession({
        sessionId, machineId: 'machine', owner: actor.principal, metadata: { threadId: 'thread' },
      });
      store.upsertThread({ threadId: 'thread', activeSessionId: 'worker-next', owner: actor.principal });
      const provision = prefix => callOp(plane, 'venues.provision', { sourceId: 'source', sessionId: 'worker-old', prefix }, actor);
      const reassigned = await provision('already_reassigned');
      assert.equal(reassigned.claim.ownerKind, 'session');
      assert.equal(reassigned.claim.threadId, null);
      setWorker('worker-old');
      reassignDuringAllocation = true;
      const reassignedWhileAllocating = await provision('during_allocation');
      assert.equal(reassignedWhileAllocating.claim.ownerKind, 'session');
      assert.equal(reassignedWhileAllocating.claim.threadId, null);
      reassignDuringAllocation = false;
      setWorker(null);
      assert.equal((await provision('unleased')).claim.ownerKind, 'session');
      store.archiveThread('thread');
      assert.equal((await provision('archived')).claim.ownerKind, 'session');
      setWorker('worker-old', { status: 'paused' });
      assert.equal((await provision('paused')).claim.ownerKind, 'session');
      assert.equal(store.listClaims({ threadId: 'thread' }).length, 0);
    } finally {
      store.close();
    }
  });

  test('verified detach can settle retained worktree custody after its session closes', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    let verifiedClean = false;
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => [{}],
      openHubStream: mockProvider(req => {
        if (req.op === 'venue.provision') return {
          ok: true, kind: 'worktree', venueId: 'venue-work', prefix: 'sample', workspace: join(process.cwd(), 'worktree-sample'),
        };
        if (req.op === 'venue.detach' && req.disposeIfClean) return {
          ok: true, detached: true, disposal: verifiedClean ? { disposed: true } : { disposed: false, dirtyState: 'dirty' },
        };
        return { ok: true };
      }) });
    try {
      const sessionId = 'worker';
      store.upsertVenueSource({ sourceId: 'source', machineId: 'machine', kind: 'worktree-root' });
      store.upsertSession({ sessionId, machineId: 'machine', owner: actor.principal });
      const { attachment, claim, venue } = await callOp(plane, 'venues.provision', { sourceId: 'source', sessionId, prefix: 'sample' }, actor);
      await callOp(plane, 'sessions.close', { sessionId, releaseCleanClaims: false }, actor);
      assert.equal(store.getSession(sessionId).status, 'closed');
      assert.equal(store.getClaim(claim.claimId).status, 'active');
      const detach = () => callOp(plane, 'venues.detach', { attachmentId: attachment.attachmentId, disposeIfClean: true }, actor);
      assert.equal((await detach()).disposal.disposed, false);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');
      verifiedClean = true;
      assert.equal((await detach()).disposal.disposed, true);
      const settled = store.getClaim(claim.claimId);
      assert.equal(settled.status, 'released');
      assert.equal(settled.dirtyState, 'clean');
      assert.equal(settled.sessionId, sessionId);
      assert.equal(settled.settlementReason, 'verified-clean-worktree-disposed');
      assert.ok(settled.settledAt);
      assert.equal(store.getVenue(venue.venueId).metadata.disposedClean, true);
      await detach();
      assert.deepEqual(store.getClaim(claim.claimId), settled);
      const upsert = params => plane.dispatch({ op: 'claims.upsert', params: { sessionId, ...params } }, actor);
      assert.equal((await upsert({ resourceId: 'new-worktree' })).code, 'conflict');
      assert.equal((await upsert({ claimId: claim.claimId, resourceId: claim.resourceId })).code, 'conflict');
    } finally {
      store.close();
    }
  });

  test('an explicit busy boundary overrides stale idle metadata', () => {
    const session = { sessionId: 'worker', status: 'active', metadata: { ahpIdle: true, queuedTurns: 0 } };
    assert.equal(evaluateIdleSessionRetirement({ session, quietBoundary: { ahpIdle: false } }).eligible, false);
    assert.equal(evaluateIdleSessionRetirement({ session }).eligible, true);
  });

  test('Thread upsert defaults the owner only on creation and permits explicit admin reassignment', async t => {
    const stateStore = createGatewayStateStore();
    t.after(() => stateStore.close());
    const plane = createControlPlane({ stateStore });
    const owner = { principal: 'operator' };
    const admin = { principal: 'reviewer', roles: ['admin'] };
    const update = (params, actor) => callOp(plane, 'threads.upsert', { threadId: 'thread', ...params }, actor);
    assert.equal((await update({ owner: 'different-owner' }, owner)).owner, owner.principal);
    assert.equal((await update({ title: 'Updated title' }, admin)).owner, owner.principal);
    assert.equal((await update({ owner: 'next-owner' }, admin)).owner, 'next-owner');
  });

  test('reassignment and lease removal require a current Thread revision', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store });
    try {
      for (const sessionId of ['worker-a', 'worker-b']) store.upsertSession({ sessionId, machineId: 'machine', owner: actor.principal });
      const threadId = 'thread';
      const original = store.upsertThread({ threadId, owner: actor.principal });
      assert.throws(() => store.upsertThread({ title: 'No repeat key' }), /threadId/u);
      const create = params => plane.dispatch({ op: 'threads.upsert', params }, actor);
      assert.equal((await create({ title: 'No repeat key' })).code, 'invalid-input');
      const repeatedCreate = { threadId: 'repeat-create', title: 'One custody owner' };
      assert.equal((await create(repeatedCreate)).result.threadId, repeatedCreate.threadId);
      assert.equal((await create(repeatedCreate)).result.threadId, repeatedCreate.threadId);
      assert.equal(store.listThreads({}).filter(thread => thread.title === repeatedCreate.title).length, 1);
      const update = params => plane.dispatch({ op: 'threads.upsert', params: { threadId, ...params } }, actor);
      const firstAssignment = { activeSessionId: 'worker-a', expectedRevision: original.revision };
      const first = await update(firstAssignment);
      assert.equal(first.ok, true);
      assert.equal((await update({ activeSessionId: 'worker-b', expectedExecutionRevision: first.result.executionRevision })).code, 'invalid-input');
      const second = await update({ activeSessionId: 'worker-b', expectedRevision: first.result.revision });
      assert.equal(second.ok, true);
      assert.equal((await update(firstAssignment)).code, 'conflict');
      assert.equal((await update({ activeSessionId: null })).code, 'invalid-input');
      const archive = expectedRevision => plane.dispatch({ op: 'threads.archive', params: { threadId, expectedRevision } }, actor);
      assert.equal((await archive(undefined)).code, 'invalid-input');
      assert.equal((await archive(first.result.revision)).code, 'conflict');
      assert.equal(store.getThread(threadId).activeSessionId, 'worker-b');
      const cleared = await update({ activeSessionId: null, expectedRevision: second.result.revision });
      assert.equal(cleared.result.activeSessionId, null);
    } finally {
      store.close();
    }
  });

  test('Host admission checks persisted terminal state even without a cached close reply', async () => {
    const store = createGatewayStateStore();
    const hostActor = { principal: 'operator', machineId: 'machine' };
    const plane = createControlPlane({ stateStore: store });
    const { connector, opened, closed } = connectControl(plane, hostActor);
    try {
      store.upsertSession({ sessionId: 'retired', machineId: 'machine', status: 'closed' });
      store.upsertSession({ sessionId: 'pending', machineId: 'machine', status: 'draining' });
      store.upsertSession({ sessionId: 'suspended', machineId: 'machine', status: 'suspended' });
      for (const sessionId of ['retired', 'pending']) {
        await assert.rejects(readHostSessionForAdmission(connector, sessionId), { code: 'session-not-active' });
        await assert.rejects(readHostSessionForAdmission(connector, sessionId, { allowCompensatedCreate: true }), { code: 'session-not-active' });
      }
      assert.equal((await readHostSessionForAdmission(connector, 'suspended')).status, 'suspended');
      assert.equal(await readHostSessionForAdmission(connector, 'new-worker'), null);
      assert.deepEqual(opened, Array.from({ length: 6 }, () => ['sessions.get']));
      assert.deepEqual(closed, [0, 1, 2, 3, 4, 5]);
    } finally {
      store.close();
    }
  });

  test('Host resume admission completes on a separate stream while its rollout RPC is pending', { timeout: 900 }, async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator', machineId: 'machine' };
    let connector;
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => [{}],
      openHubStream: mockProvider(async req => {
        if (req.op === 'session.resume') {
          const session = await readHostSessionForAdmission(connector, req.sessionId);
          assert.equal(session.status, 'suspended');
        }
        return { ok: true };
      }) });
    const streams = connectControl(plane, actor);
    connector = streams.connector;
    const shared = createGatewayControlClient({ connector });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      store.upsertSession({ sessionId: 'worker', provider: 'ahp', machineId: 'machine', status: 'suspended', metadata: { hostId: 'host', pauseKind: 'upgrade' } });
      const result = await shared.call('rollout.resume', { hostId: 'host' });
      assert.deepEqual(result.resumedSessionIds, ['worker']);
      assert.deepEqual(streams.opened, [['rollout.resume'], ['sessions.get']]);
      assert.deepEqual(streams.closed, [1]);
    } finally {
      shared.close();
      store.close();
    }
  });

  test('detaching an expired Venue lease waits for its tools, not replacement work', async () => {
    const old = Promise.withResolvers();
    const replacement = Promise.withResolvers();
    const inFlight = new Map([
      ['old-tool', { sessionId: 'worker', leaseId: 'lease-old', promise: old.promise }],
      ['new-tool', { sessionId: 'worker', leaseId: 'lease-current', promise: replacement.promise }],
    ]);
    let acknowledged = false;
    const drain = drainVenueLeaseTools('worker', 'lease-old', inFlight).then(() => { acknowledged = true; });
    await Promise.resolve();
    assert.equal(acknowledged, false);
    old.resolve();
    await drain;
    assert.equal(acknowledged, true);
  });

  test('both handback operations require the current worker lease and Thread revision', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store });
    try {
      for (const sessionId of ['worker-old', 'worker-next']) store.upsertSession({ sessionId, machineId: 'machine', owner: actor.principal });
      const former = store.upsertThread({ threadId: 'thread', activeSessionId: 'worker-old', owner: actor.principal });
      const current = store.upsertThread({ threadId: 'thread', activeSessionId: 'worker-next', incrementExecutionRevision: true, expectedRevision: former.revision });
      for (const op of ['threads.handback', 'threads.upsert']) {
        const latest = store.getThread('thread');
        const params = {
          threadId: 'thread', sessionId: 'worker-next', expectedRevision: latest.revision,
          expectedExecutionRevision: current.executionRevision, handback: { summary: `Current work via ${op}` },
        };
        const submit = override => plane.dispatch({ op, params: { ...params, ...override } }, actor);
        assert.equal((await submit({ sessionId: 'worker-old' })).code, 'conflict');
        assert.equal((await submit({ expectedRevision: former.revision })).code, 'conflict');
        assert.equal((await submit({ expectedExecutionRevision: former.executionRevision })).code, 'conflict');
        assert.equal((await submit({ expectedRevision: undefined })).code, 'invalid-input');
        assert.deepEqual(store.getThread('thread'), latest);
        const result = await submit();
        assert.equal(result.ok, true, result.message);
        assert.equal(result.result.handback.updatedBySessionId, 'worker-next');
        assert.equal((await submit()).code, 'conflict');
        assert.equal(store.getThread('thread').handback.summary, params.handback.summary);
      }
      const beforeArchive = store.getThread('thread');
      const badArchive = await plane.dispatch({ op: 'threads.upsert', params: {
        threadId: 'thread', status: 'archived', expectedRevision: beforeArchive.revision,
      } }, actor);
      assert.equal(badArchive.code, 'invalid-input');
      assert.deepEqual(store.getThread('thread'), beforeArchive);
      const { thread: archived } = await callOp(plane, 'threads.archive', {
        threadId: 'thread', expectedRevision: beforeArchive.revision,
      }, actor);
      assert.equal(archived.activeSessionId, null);
      assert.equal((await plane.dispatch({ op: 'threads.upsert', params: {
        threadId: 'thread', activeSessionId: 'worker-next', expectedRevision: archived.revision,
      } }, actor)).code, 'conflict');
      assert.equal((await plane.dispatch({ op: 'threads.handback', params: {
        threadId: 'thread', sessionId: 'worker-next', expectedRevision: archived.revision, handback: { summary: 'stale' },
      } }, actor)).code, 'conflict');
    } finally {
      store.close();
    }
  });

  test('without a Host boundary, closing accepts only a fallback for this session with an explicit scope', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders,
      openHubStream: mockProvider(() => ({ ok: true, closed: true })) });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      for (const sessionId of ['unscoped', 'foreign-source', 'scoped']) {
        store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
        const boundary = { sourceGeneration: 1, terminalPosition: 64 };
        if (sessionId !== 'unscoped') Object.assign(boundary, { scopeKey: 'scope-a', sourceId: sessionId === 'scoped' ? sessionId : 'another-session' });
        const closed = await callOp(plane, 'sessions.close', { sessionId, terminalBoundary: boundary }, actor);
        const receipt = { sourceGeneration: 1, startOffset: 0, endOffset: 64, sourceId: 'another-session', scopeKey: 'scope-a' };
        const check = gatewayReceipt => callOp(plane, 'sessions.checkStateReclamation', { sessionId, accounting: { gatewayReceipt } }, actor);
        assert.equal((await check(receipt)).reclaimable, false);
        if (sessionId === 'scoped') {
          assert.equal(closed.session.metadata.terminalBoundary.sourceId, sessionId);
          assert.equal((await check({ ...receipt, sourceId: sessionId, scopeKey: 'scope-b' })).reclaimable, false);
          assert.equal((await check({ ...receipt, sourceId: sessionId })).reclaimable, true);
        } else {
          assert.equal(closed.session.metadata.terminalBoundary, undefined);
          assert.equal((await check({ ...receipt, sourceId: sessionId })).reclaimable, false);
        }
      }
    } finally {
      store.close();
    }
  });

  test('terminal log coverage starts at zero, has no gaps, and matches source, scope and generation', () => {
    const terminalBoundary = { sourceGeneration: 2, terminalPosition: 8192, sourceId: 'source-a', scopeKey: 'scope-a' };
    const complete = { sourceGeneration: 2, startPosition: 0, endPosition: 8192, sourceId: 'source-a', scopeKey: 'scope-a' };
    for (const key of ['gatewayReceipt', 'durableSanitizedBatch']) {
      const result = patch => evaluateHostStateReclamation({
        terminalBoundary, accounting: { [key]: { ...complete, survivesCleanup: true, ...patch } },
      });
      assert.equal(result({}).reclaimable, true);
      for (const keyToOmit of ['sourceId', 'scopeKey']) {
        assert.equal(evaluateHostStateReclamation({
          terminalBoundary: { ...terminalBoundary, [keyToOmit]: undefined },
          accounting: { [key]: { ...complete, survivesCleanup: true } },
        }).reclaimable, false);
        assert.equal(result({ [keyToOmit]: undefined }).reclaimable, false);
      }
      assert.equal(result({ startPosition: undefined, endPosition: undefined, startOffset: 0, endOffset: 8192 }).reclaimable, true);
      assert.equal(result({ startOffset: 4096, endOffset: 8192 }).reclaimable, false);
      for (const patch of [
        { startPosition: 4096 }, { startPosition: undefined }, { gaps: [{ startPosition: 4096 }] },
        { sourceId: 'source-b' }, { scopeKey: 'scope-b' }, { sourceGeneration: 1 },
      ]) {
        assert.equal(result(patch).reclaimable, false);
      }
    }
  });

  test('verified adjacent Session Logging ranges and empty boundaries need no single full-length receipt', () => {
    const identity = { sourceId: 'source-a', scopeKey: 'scope-a', sourceGeneration: 2 };
    const terminalBoundary = { ...identity, terminalPosition: 8192 };
    const receipt = { ...identity, startOffset: 0, endOffset: 4096 };
    const batch = { ...identity, startOffset: 4096, endOffset: 8192, survivesCleanup: true };
    const verdict = (accounting, boundary = terminalBoundary) => evaluateHostStateReclamation({ terminalBoundary: boundary, accounting });
    assert.equal(verdict({ gatewayReceipt: receipt, durableSanitizedBatch: batch }).reason, 'verified-ranges-covered');
    for (const patch of [{ startOffset: 4097 }, { sourceId: 'other' }, { scopeKey: 'other' },
      { sourceGeneration: 3 }, { survivesCleanup: false }]) {
      assert.equal(verdict({ gatewayReceipt: receipt, durableSanitizedBatch: { ...batch, ...patch } }).reclaimable, false);
    }
    const coveredRanges = [{ ...batch, verified: true, kind: 'durable-batch' }, { ...receipt, verified: true }];
    assert.equal(verdict({ coveredRanges }).reclaimable, true);
    assert.equal(verdict({ coveredRanges: [coveredRanges[0], { ...coveredRanges[1], verified: false }] }).reclaimable, false);
    const empty = { ...terminalBoundary, terminalPosition: 0 };
    assert.equal(verdict({}, empty).reason, 'empty-terminal-boundary');
    assert.equal(verdict({ pendingGaps: [{ startOffset: 0, endOffset: 1 }] }, empty).reclaimable, false);
  });

  test('Host requires an observed idle event and counts dispatched and queued continuation work', () => {
    const listeners = new Map();
    const session = { sessionId: 'sess-activity', on(event, callback) {
      listeners.set(event, callback);
      return () => listeners.delete(event);
    } };
    const activity = trackHostSessionActivity(session);
    assert.equal(activity.quietBoundary().ahpIdle, false);
    listeners.get('session.idle')();
    assert.deepEqual(activity.quietBoundary(), { ahpIdle: true, queuedTurns: 0 });
    activity.inFlight = 1;
    assert.deepEqual(activity.quietBoundary(), { ahpIdle: false, queuedTurns: 1 });
    activity.inFlight = 0;
    listeners.get('assistant.turn_start')();
    assert.equal(activity.quietBoundary().ahpIdle, false);
    activity.dispose();
  });

  test('retirement serializes claim creation and transfer while closing the Host', async () => {
    const store = createGatewayStateStore();
    const admin = { principal: 'operator', roles: ['admin'] };
    const { promise: closing, resolve: hostEntered } = Promise.withResolvers();
    const { promise: hostReply, resolve: finishClose } = Promise.withResolvers();
    const plane = createControlPlane({ stateStore: store, statePolicy: { adminPrincipals: ['operator'] }, listLiveProviders: listMockHostProviders,
      openHubStream: mockProvider(async req => { hostEntered(); return { ...await hostReply, retirementId: req.retirementId }; }) });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      store.upsertSession({ sessionId: 'worker', machineId: 'machine', provider: 'ahp', status: 'idle', metadata: { hostId: 'host' } });
      store.upsertSession({ sessionId: 'other', machineId: 'machine' });
      store.upsertThread({ threadId: 'leased', activeSessionId: 'worker' });
      const claim = store.upsertClaim({ sessionId: 'other', resourceId: 'worktree', dirtyState: 'dirty' });
      const run = (op, params) => plane.dispatch({ op, params }, admin);
      const retiring = run('sessions.retireIdle', { sessionId: 'worker', quietBoundary: { ahpIdle: true, queuedTurns: 0 } });
      await closing;
      assert.equal(store.getThread('leased').activeSessionId, 'worker');
      assert.equal((await run('threads.upsert', { threadId: 'new-lease', activeSessionId: 'worker' })).code, 'conflict');
      assert.throws(() => store.upsertThread({ threadId: 'new-lease', activeSessionId: 'worker' }), /Draining session/u);
      let completed = 0;
      const upsert = run('claims.upsert', { sessionId: 'worker', resourceId: 'new-worktree', dirtyState: 'dirty' }).finally(() => { completed += 1; });
      const transfer = run('claims.transfer', { claimId: claim.claimId, toSessionId: 'worker' }).finally(() => { completed += 1; });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(completed, 0);
      finishClose({ ok: true, closed: true, ahpIdle: true, queuedTurns: 0 });
      assert.equal((await retiring).result.retired, true);
      assert.equal((await upsert).code, 'conflict');
      assert.equal((await transfer).code, 'conflict');
      assert.equal(store.getThread('leased').activeSessionId, null);
      assert.equal(store.getClaim(claim.claimId).sessionId, 'other');
    } finally {
      finishClose({ ok: false });
      store.close();
    }
  });

  test('claim updates authorize persisted claim owner, Thread, and machine for explicit and implicit matches', async () => {
    const store = createGatewayStateStore();
    const plane = createControlPlane({ stateStore: store });
    const actor = { principal: 'operator', allowedMachines: ['local'] };
    const update = params => plane.dispatch({ op: 'claims.upsert', params }, actor);
    try {
      store.upsertThread({ threadId: 'mine', owner: actor.principal });
      store.upsertThread({ threadId: 'theirs', owner: 'another' });
      const cases = [
        { threadId: 'mine', owner: 'another', resourceId: 'owner-guard' },
        { threadId: 'theirs', owner: actor.principal, resourceId: 'thread-guard' },
        { threadId: 'mine', machineId: 'remote', owner: actor.principal, resourceId: 'machine-guard' },
      ];
      for (const data of cases) {
        const claim = store.upsertClaim(data);
        assert.equal((await update({ threadId: 'mine', claimId: claim.claimId, resourceId: data.resourceId, machineId: 'local' })).code, 'forbidden');
        assert.equal((await update({ threadId: data.threadId, resourceId: data.resourceId })).code, 'forbidden');
        assert.deepEqual(store.getClaim(claim.claimId), claim);
        if (data.threadId === 'theirs') {
          const release = await plane.dispatch({ op: 'claims.release', params: { claimId: claim.claimId } }, actor);
          assert.equal(release.code, 'forbidden');
          assert.equal(store.getClaim(claim.claimId).status, 'active');
        }
      }
    } finally {
      store.close();
    }
  });

  test('a draining Host can report existing dirtiness before acknowledging close', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', machineId: 'machine' };
    const outsider = { ...actor, principal: 'different-owner' };
    const sessionId = 'worker';
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', owner: actor.principal, metadata: { hostId: 'host' } });
    const { claimId } = store.upsertClaim({ sessionId, owner: actor.principal, resourceKind: 'external',
      resourceId: 'output', dirtyState: 'clean', metadata: { preserved: true } });
    const entered = Promise.withResolvers();
    const acknowledge = Promise.withResolvers();
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders, openHubStream: mockProvider(async req => {
      assert.equal(req.op, 'session.close');
      entered.resolve();
      await acknowledge.promise;
      return { ok: true, closed: true, sessionId };
    }) });
    const close = plane.dispatch({ op: 'sessions.close', params: { sessionId } }, actor);
    const report = (author, extra = {}) => plane.dispatch({ op: 'claims.upsert', params: {
      sessionId, claimId, resourceKind: 'external', resourceId: 'output', dirtyState: 'dirty', metadata: { preserved: true }, ...extra,
    } }, author);
    try {
      await Promise.race([entered.promise, close.then(result => assert.fail(result.message))]);
      const beforeRelease = request => Promise.race([request, new Promise(resolve => setImmediate(() => resolve(null)))]);
      assert.equal((await beforeRelease(report(outsider)))?.code, 'forbidden');
      const newCustody = report(actor, { claimId: undefined, resourceId: 'new-output' });
      assert.equal(await beforeRelease(newCustody), null);
      const reported = await beforeRelease(report(actor));
      assert.equal(reported?.result.status, 'requires-settlement');
      assert.equal(reported.result.owner, actor.principal);
      acknowledge.resolve();
      assert.equal((await close).code, 'requires-settlement');
      assert.equal((await newCustody).code, 'conflict');
      assert.equal(store.getSession(sessionId).status, 'draining');
      assert.equal(store.getClaim(claimId).dirtyState, 'dirty');
    } finally {
      acknowledge.resolve();
      await close;
    }
  });

  test('a Venue can report existing dirtiness while suspension waits for detach', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', machineId: 'machine' };
    const sessionId = 'worker';
    const venueId = 'venue';
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', owner: actor.principal, metadata: { hostId: 'host' } });
    store.upsertSession({ sessionId: 'other-worker', machineId: 'machine', owner: 'other-owner' });
    store.upsertVenue({ venueId, machineId: 'machine', prefix: 'sample' });
    store.attachVenue({ sessionId, venueId, runtimeConfirmed: true });
    const { claimId } = store.upsertClaim({ sessionId, venueId, owner: actor.principal, resourceId: 'worktree', dirtyState: 'clean' });

    const entered = Promise.withResolvers();
    const acknowledge = Promise.withResolvers();
    const plane = createControlPlane({
      stateStore: store, listLiveProviders: () => [{}],
      openHubStream: mockProvider(async req => {
        if (req.op === 'venue.detach') {
          entered.resolve();
          await acknowledge.promise;
          return { ok: true };
        }
        assert.equal(req.op, 'session.suspend');
        return { ok: true, suspended: true, sessionId };
      }),
    });
    const stop = plane.dispatch({ op: 'sessions.stop', params: { sessionId } }, actor);
    const report = (author, extra = {}) => plane.dispatch({ op: 'claims.upsert', params: {
      claimId, sessionId, resourceId: 'worktree', dirtyState: 'dirty', ...extra,
    } }, author);
    const beforeDetach = request => Promise.race([request, new Promise(resolve => setImmediate(() => resolve(null)))]);
    let endpointChange;
    try {
      await Promise.race([entered.promise, stop.then(result => assert.fail(result.message))]);
      assert.equal(store.getSession(sessionId).status, 'active');
      assert.equal((await beforeDetach(report({ ...actor, principal: 'other-owner' })))?.code, 'forbidden');
      endpointChange = report(actor, { sessionId: 'other-worker' });
      assert.equal(await beforeDetach(endpointChange), null);
      assert.equal((await beforeDetach(report(actor)))?.result?.status, 'requires-settlement');
      acknowledge.resolve();
      assert.equal((await stop).result?.session.status, 'suspended');
      assert.equal((await endpointChange).code, 'forbidden');
      assert.equal(store.getClaim(claimId).dirtyState, 'dirty');
    } finally {
      acknowledge.resolve();
      await Promise.allSettled([stop, endpointChange]);
    }
  });

  test('idle retirement retains late dirty standalone custody after a Host acknowledgment', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', machineId: 'machine' };
    const sessionId = 'worker';
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, provider: 'ahp', machineId: 'machine', status: 'idle', metadata: { hostId: 'host' } });
    store.upsertThread({ threadId: 'thread', activeSessionId: sessionId });
    const claim = store.upsertClaim({ sessionId, owner: actor.principal, resourceKind: 'external',
      resourceId: 'output', dirtyState: 'clean' });
    const stillClean = store.upsertClaim({ sessionId, resourceKind: 'external', resourceId: 'other-output', dirtyState: 'clean' });
    const entered = Promise.withResolvers();
    const acknowledge = Promise.withResolvers();
    const requests = [];
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders, openHubStream: mockProvider(async req => {
      requests.push(req.retirementId);
      entered.resolve();
      await acknowledge.promise;
      return { ok: true, sessionId, closed: true, ahpIdle: true, queuedTurns: 0, retirementId: req.retirementId };
    }) });
    const retire = () => callOp(plane, 'sessions.retireIdle', { sessionId, quietBoundary: { ahpIdle: true } }, actor);
    const retirement = retire();
    try {
      await Promise.race([entered.promise, retirement.then(() => assert.fail('Retirement did not send the close'))]);
      const report = dirtyState => callOp(plane, 'claims.upsert', {
        sessionId, claimId: claim.claimId, resourceKind: claim.resourceKind, resourceId: claim.resourceId, dirtyState,
      }, actor);
      await report('dirty');
      acknowledge.resolve();
      const blocked = await retirement;
      assert.equal(blocked.retired, false);
      assert.equal(blocked.session.status, 'draining');
      assert.equal(blocked.session.executionEndConfirmed, true);
      assert.deepEqual(blocked.blockingClaims.map(record => record.claimId), [claim.claimId]);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');
      assert.equal(store.getClaim(stillClean.claimId).status, 'active');
      assert.equal(store.getThread('thread').activeSessionId, sessionId);
      await report('clean');
      assert.equal((await retire()).retired, true);
      assert.deepEqual(requests, [blocked.session.metadata.idleRetirement.id]);
      assert.equal(store.getClaim(claim.claimId).status, 'released');
      assert.equal(store.getThread('thread').activeSessionId, null);
    } finally {
      acknowledge.resolve();
      await retirement.catch(() => {});
    }
  });

  test('explicit close clears the Thread lease only after the Host acknowledges closure', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator', machineId: 'machine' };
    let hostAcknowledges = false;
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders,
      openHubStream: mockProvider(async req => {
        assert.equal(req.op, 'session.close');
        assert.equal(store.getSession('worker').status, 'draining');
        assert.equal(store.getThread('thread').activeSessionId, 'worker');
        const late = await plane.dispatch({ op: 'threads.upsert', params: { threadId: 'late', activeSessionId: 'worker' } }, actor);
        assert.equal(late.code, 'conflict');
        const stale = dispatchStateRpc(store, { op: 'sessions.updateStatus', params: { sessionId: 'worker', status: 'active' } }, actor);
        assert.equal(stale.code, 'conflict');
        return hostAcknowledges ? { ok: true, closed: true, sessionId: req.sessionId } : { ok: false, explicitRejection: true };
      }) });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      store.upsertSession({ sessionId: 'worker', machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
      store.upsertThread({ threadId: 'thread', activeSessionId: 'worker' });
      const premature = dispatchStateRpc(store, { op: 'sessions.updateStatus', params: { sessionId: 'worker', status: 'closed' } }, actor);
      assert.equal(premature.code, 'conflict');
      assert.equal(store.getThread('thread').activeSessionId, 'worker');
      const close = () => plane.dispatch({ op: 'sessions.close', params: { sessionId: 'worker' } }, actor);
      assert.equal((await close()).code, 'host-close-failed');
      assert.equal(store.getSession('worker').status, 'active');
      assert.equal(store.getThread('thread').activeSessionId, 'worker');
      hostAcknowledges = true;
      assert.equal((await close()).result.closed, true);
      assert.equal(store.getThread('thread').activeSessionId, null);
      assert.equal(store.getThread('late'), null);
    } finally {
      store.close();
    }
  });

  test('a forced close keeps the Thread lease until the offline Host confirms closure', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', machineId: 'machine' };
    const sessionId = 'worker';
    const threadId = 'thread';
    let hostAvailable = false;
    const plane = createControlPlane({
      stateStore: store,
      listLiveProviders: () => hostAvailable ? [{ registrationId: 'host-provider', generation: 1 }] : [],
      openHubStream: mockProvider(req => {
        assert.equal(req.op, 'session.close');
        return { ok: true, closed: true, sessionId: req.sessionId };
      }),
    });
    const close = params => callOp(plane, 'sessions.close', { sessionId, ...params }, actor);
    const getThread = () => callOp(plane, 'threads.get', { threadId }, actor);
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
    store.upsertSession({ sessionId: 'next-worker', machineId: 'machine' });
    const initialVacancy = store.upsertThread({ threadId });
    store.upsertThread({ threadId, activeSessionId: sessionId, expectedRevision: initialVacancy.revision });

    const forced = await close({ force: true, reason: 'Host unavailable' });
    assert.equal(forced.session.status, 'closed');
    assert.equal(forced.hostClosed, false);
    assert.deepEqual(forced.session.pendingHostCloseIds, ['host']);
    assert.equal((await getThread()).activeSessionId, sessionId);
    const claim = expectedRevision => plane.dispatch({ op: 'threads.upsert', params: {
      threadId, activeSessionId: 'next-worker', expectedRevision,
    } }, actor);
    assert.equal((await claim(initialVacancy.revision)).code, 'conflict');

    hostAvailable = true;
    const reconciled = await close();
    assert.equal(reconciled.hostClosed, true);
    assert.deepEqual(reconciled.session.pendingHostCloseIds, []);
    const vacant = await getThread();
    assert.equal(vacant.activeSessionId, null);
    assert.equal((await claim(vacant.revision)).result?.activeSessionId, 'next-worker');
  });

  test('a failed Host teardown is not a refusal and keeps the worker fenced', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', machineId: 'machine' };
    const sessionId = 'worker';
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, provider: 'ahp', machineId: 'machine', metadata: { hostId: 'host' } });
    store.upsertThread({ threadId: 'thread', activeSessionId: sessionId });
    let attempt = 0;
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders, openHubStream: mockProvider(() => {
      switch (++attempt) {
        case 1: return { ok: false, code: 'close-failed' };
        case 2: return { ok: false, code: 'session-not-idle', explicitRejection: true };
        default: return { ok: true, closed: true, sessionId };
      }
    }) });
    const close = () => plane.dispatch({ op: 'sessions.close', params: { sessionId } }, actor);
    for (let i = 0; i < 2; i++) {
      assert.equal((await close()).code, 'host-close-failed');
      assert.equal(store.getSession(sessionId).status, 'draining');
      assert.equal(store.getSession(sessionId).metadata.hostClosePending, true);
      assert.equal(store.getThread('thread').activeSessionId, sessionId);
    }
    assert.equal((await close()).result.hostClosed, true);
    assert.equal(store.getSession(sessionId).status, 'closed');
    assert.equal(store.getThread('thread').activeSessionId, null);
  });

  test('an uncertain Host close stays fenced until a retry confirms closure', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator', machineId: 'machine' };
    let attempts = 0;
    let hostClosed = false;
    const reply = mockProvider(req => attempts === 2 ? { ok: false, explicitRejection: true }
      : { ok: true, sessionId: req.sessionId, closed: hostClosed });
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders, openHubStream: async () => {
      if (++attempts !== 1) return reply();
      let disconnect;
      return { ok: true, stream: {
        onData() {}, onClose(fn) { disconnect = fn; }, end() {},
        write(body) {
          assert.equal(JSON.parse(body.toString()).op, 'session.close');
          hostClosed = true;
          disconnect();
        },
      } };
    } });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      store.upsertSession({ sessionId: 'worker', provider: 'ahp', machineId: 'machine', metadata: { hostId: 'host' } });
      store.upsertThread({ threadId: 'thread', activeSessionId: 'worker' });
      const close = () => plane.dispatch({ op: 'sessions.close', params: { sessionId: 'worker' } }, actor);
      for (let retry = 0; retry < 2; retry += 1) {
        assert.equal((await close()).code, 'host-close-failed');
        assert.equal(store.getSession('worker').status, 'draining');
        assert.equal(store.getThread('thread').activeSessionId, 'worker');
      }
      const result = await close();
      assert.equal(result.ok, true, result.message);
      assert.equal(result.result.hostClosed, true);
      assert.equal(store.getSession('worker').status, 'closed');
      assert.equal(store.getThread('thread').activeSessionId, null);
    } finally {
      store.close();
    }
  });

  test('state RPC preserves an omitted AHP provider and rejects conversion or direct close', () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator', machineId: 'machine', roles: ['admin'] };
    const call = (op, params) => dispatchStateRpc(store, { op, params: { sessionId: 'worker', ...params } }, actor);
    try {
      store.upsertSession({ sessionId: 'worker', provider: 'ahp', machineId: 'machine', owner: actor.principal });
      const updated = call('sessions.upsert', { title: 'Renamed worker' });
      assert.equal(updated.ok, true, updated.message);
      assert.equal(updated.result.provider, 'ahp');
      store.upsertThread({ threadId: 'thread', activeSessionId: 'worker' });
      assert.equal(call('sessions.upsert', { provider: 'bridge' }).code, 'conflict');
      assert.equal(call('sessions.updateStatus', { status: 'closed' }).code, 'conflict');
      assert.equal(store.getThread('thread').activeSessionId, 'worker');
    } finally {
      store.close();
    }
  });

  test('only the migration target supplies the terminal boundary after a partial forced close', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator' };
    const sessionId = 'migrating-worker';
    let sourceAvailable = false;
    let targetBoundaryAvailable = true;
    const calls = [];
    const boundary = (sid, terminalPosition) => ({ sourceId: sid, scopeKey: 'default', sourceGeneration: 1, terminalPosition });
    store.upsertHost({ hostId: 'source', machineId: 'source-machine' });
    store.upsertHost({ hostId: 'target', machineId: 'target-machine' });
    const makePlane = () => createControlPlane({
      stateStore: store,
      listLiveProviders: ({ machineId }) => machineId === 'target-machine' || sourceAvailable
        ? [{ registrationId: machineId, generation: 1 }] : [],
      openHubStream: route => mockProvider(req => {
        assert.equal(req.op, 'session.close');
        calls.push(route.registrationId);
        return { ok: true, sessionId: req.sessionId, closed: true,
          terminalBoundary: route.machineId === 'source-machine' || targetBoundaryAvailable
            ? boundary(req.sessionId, route.machineId === 'target-machine' ? 90 : 10) : undefined };
      })(),
    });
    for (const requireFallback of [false, true]) {
      const sid = requireFallback ? `${sessionId}-fallback` : sessionId;
      sourceAvailable = false;
      targetBoundaryAvailable = !requireFallback;
      calls.length = 0;
      store.upsertSession({ sessionId: sid, machineId: 'source-machine', provider: 'ahp', metadata: {
        hostId: 'source', pendingMigrationTargetHostId: 'target', migrationStateTransferred: true,
      } });
      const forced = await callOp(makePlane(), 'sessions.close', { sessionId: sid, force: true, reason: 'Source offline' }, actor);
      assert.equal(forced.hostClosed, false);
      assert.deepEqual(forced.session.pendingHostCloseIds, ['source']);
      assert.equal(forced.session.metadata.pendingMigrationTargetHostId, null);
      const reclaim = (endOffset, extra = {}) => callOp(makePlane(), 'sessions.checkStateReclamation', {
        sessionId: sid, accounting: { gatewayReceipt: { ...boundary(sid, endOffset), startOffset: 0, endOffset } },
        ...extra,
      }, actor);
      assert.deepEqual(await reclaim(90, { retentionExpiresAtMs: 1 }), {
        reclaimable: false, reason: 'pending-host-close', unrecoverableGap: false,
      });
      sourceAvailable = true;
      const final = await callOp(makePlane(), 'sessions.close', { sessionId: sid }, actor);
      assert.equal(final.hostClosed, true);
      assert.deepEqual(calls, ['target-machine', 'source-machine']);
      assert.equal(final.session.metadata.terminalBoundary?.terminalPosition, requireFallback ? undefined : 90);
      assert.deepEqual(final.session.metadata.terminalBoundary, forced.session.metadata.terminalBoundary);
      assert.equal((await reclaim(10)).reclaimable, false);
      const full = await reclaim(90);
      assert.equal(full.reason, requireFallback ? 'missing-terminal-boundary' : 'gateway-receipt-covered');
      assert.equal(full.reclaimable, !requireFallback);
    }
  });

  test('closed Host reconciliation records a confirmed terminal boundary or a later valid fallback', async () => {
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    let available = false;
    let closeCalls = 0;
    const boundary = sessionId => ({ sourceId: sessionId, scopeKey: 'default', sourceGeneration: 1, terminalPosition: 64 });
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => available ? [{ registrationId: 'host-provider' }] : [],
      openHubStream: mockProvider(req => {
        assert.equal(req.op, 'session.close');
        closeCalls += 1;
        return { ok: true, closed: true, sessionId: req.sessionId,
          terminalBoundary: req.sessionId === 'worker-observed' ? boundary(req.sessionId) : undefined };
      }) });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      for (const sessionId of ['worker-observed', 'worker-fallback']) {
        available = false;
        store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
        const close = params => callOp(plane, 'sessions.close', { sessionId, ...params }, actor);
        const check = () => callOp(plane, 'sessions.checkStateReclamation', {
          sessionId, accounting: { gatewayReceipt: { ...boundary(sessionId), startOffset: 0, endOffset: 64 } },
        }, actor);
        const forced = await close({ force: true, reason: 'Host unavailable', terminalBoundary: boundary(sessionId) });
        assert.equal(forced.hostClosed, false);
        assert.equal((await check()).reason, 'pending-host-close');
        available = true;
        const reconciled = await close({ terminalBoundary: boundary('another-session') });
        assert.equal(reconciled.hostClosed, true);
        if (sessionId === 'worker-fallback') {
          assert.equal((await check()).reason, 'missing-terminal-boundary');
          assert.equal((await close({ terminalBoundary: boundary(sessionId) })).hostClosed, true);
        }
        assert.equal((await check()).reclaimable, true);
      }
      assert.equal(closeCalls, 2);
    } finally {
      store.close();
    }
  });

  test('safe-start recovery pauses idle retirement even after the Host quiet probe starts', async t => {
    const stateStore = createGatewayStateStore();
    t.after(() => stateStore.close());
    stateStore.upsertHost({ hostId: 'host', machineId: 'machine' });
    stateStore.upsertSession({ sessionId: 'worker', provider: 'ahp', machineId: 'machine', status: 'idle', metadata: { hostId: 'host' } });
    const entered = Promise.withResolvers();
    const allowProbe = Promise.withResolvers();
    const calls = [];
    let paused = false;
    const plane = createControlPlane({
      stateStore, getRecoveryState: () => ({ unattendedAutonomyPaused: paused }),
      listLiveProviders: () => [{ registrationId: 'host-registration', generation: 1 }],
      openHubStream: mockProvider(async req => {
        calls.push(req.op);
        if (req.op === 'session.quietBoundary') {
          entered.resolve();
          await allowProbe.promise;
        }
        return { ok: true, sessionId: req.sessionId, closed: true, ahpIdle: true, queuedTurns: 0, retirementId: req.retirementId };
      }),
    });
    const sweep = plane.sweepIdleSessions();
    await Promise.race([entered.promise, sweep.then(() => assert.fail('Idle retirement did not probe the Host'))]);
    paused = true;
    allowProbe.resolve();
    await sweep;
    await plane.sweepIdleSessions();
    assert.deepEqual(calls, ['session.quietBoundary']);
    assert.equal(stateStore.getSession('worker').status, 'idle');
    paused = false;
    await plane.sweepIdleSessions();
    assert.deepEqual(calls, ['session.quietBoundary', 'session.quietBoundary', 'session.close']);
    assert.equal(stateStore.getSession('worker').status, 'closed');
  });

  test('automatic retirement checks live Host idleness and excludes suspended and unconfirmed detachments', async () => {
    const store = createGatewayStateStore();
    const calls = [];
    const plane = createControlPlane({ stateStore: store, statePolicy: { allowedPrincipals: ['operator'] },
      listLiveProviders: () => [{}],
      openHubStream: mockProvider(req => {
        calls.push([req.op, req.sessionId]);
        if (req.sessionId === 'busy') return { ok: true, ahpIdle: false, queuedTurns: 1 };
        return { ok: true, ahpIdle: true, queuedTurns: 0, closed: true, retirementId: req.retirementId };
      }) });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      for (const [sessionId, status] of [['worker', 'active'], ['busy', 'active'], ['paused', 'suspended'], ['attached', 'idle'], ['dropped', 'idle']]) {
        store.upsertSession({ sessionId, status, machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
      }
      for (const sid of ['attached', 'dropped', 'worker']) {
        const venueId = `venue-${sid}`;
        store.upsertVenue({ venueId, machineId: 'machine', prefix: 'sample' });
        const attachment = store.attachVenue({ sessionId: sid, venueId });
        if (sid !== 'attached') store.detachVenue({ attachmentId: attachment.attachmentId,
          reason: sid === 'worker' ? 'operator-detach' : 'transport-drop', cleanupConfirmed: sid === 'worker' });
      }
      const swept = plane.sweepIdleSessions();
      assert.equal(plane.sweepIdleSessions(), swept);
      await swept;
      assert.deepEqual(calls, [['session.quietBoundary', 'busy'], ['session.quietBoundary', 'worker'], ['session.close', 'worker']]);
      assert.equal(store.getSession('worker').status, 'closed');
      assert.equal(store.getSession('busy').status, 'active');
      assert.equal(store.getSession('paused').status, 'suspended');
      assert.equal(store.getSession('attached').status, 'idle');
      assert.equal(store.getSession('dropped').status, 'idle');
    } finally {
      store.close();
    }
  });

  test('idle retirement restores the worker when its Host record is missing', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator' };
    const sessionId = 'worker';
    store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', status: 'idle', metadata: { hostId: 'missing' } });
    store.upsertThread({ threadId: 'thread', activeSessionId: sessionId });
    const plane = createControlPlane({ stateStore: store, openHubStream: async () => {
      assert.fail('No Host RPC can be sent without a Host record');
    } });
    const result = await plane.dispatch({ op: 'sessions.retireIdle', params: { sessionId, quietBoundary: { ahpIdle: true } } }, actor);
    assert.equal(result.code, 'host-close-failed');
    assert.equal(result.detail.explicitRejection, true);
    assert.equal(store.getSession(sessionId).status, 'idle');
    assert.equal(store.getSession(sessionId).metadata.idleRetirement, null);
    assert.equal(store.getThread('thread').activeSessionId, sessionId);
  });

  test('idle retirement discards a superseded Host acknowledgment and retries on the current registration', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator' };
    const sessionId = 'worker';
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', status: 'idle', metadata: { hostId: 'host' } });
    store.upsertThread({ threadId: 'thread', activeSessionId: sessionId });
    const firstRequest = Promise.withResolvers();
    const firstAck = Promise.withResolvers();
    let provider = { registrationId: 'first-host', generation: 1 };
    const routes = [];
    const confirmation = request => ({
      ok: true, sessionId, closed: true, ahpIdle: true, queuedTurns: 0, retirementId: request.retirementId,
    });
    const plane = createControlPlane({
      stateStore: store, listLiveProviders: () => [provider],
      openHubStream(route) {
        routes.push(route.registrationId);
        return mockProvider(request => {
          if (routes.length !== 1) return confirmation(request);
          firstRequest.resolve(request);
          return firstAck.promise;
        })();
      },
    });
    const retire = () => plane.dispatch({ op: 'sessions.retireIdle', params: { sessionId, quietBoundary: { ahpIdle: true } } }, actor);
    const attempt = retire();
    const request = await Promise.race([firstRequest.promise, attempt.then(result => assert.fail(result.message))]);
    provider = { registrationId: 'replacement-host', generation: 2 };
    firstAck.resolve(confirmation(request));
    assert.equal((await attempt).code, 'host-close-failed');
    assert.equal(store.getSession(sessionId).status, 'draining');
    assert.equal(store.getSession(sessionId).metadata.idleRetirement.id, request.retirementId);
    assert.equal(store.getThread('thread').activeSessionId, sessionId);
    assert.equal((await retire()).result.retired, true);
    assert.deepEqual(routes, ['first-host', 'replacement-host']);
    assert.equal(store.getThread('thread').activeSessionId, null);
  });

  test('unverified standalone claims block retirement, and claim owner kinds cannot contradict custody', async () => {
    const store = createGatewayStateStore();
    const operator = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store, listLiveProviders: listMockHostProviders, openHubStream: mockProvider(() => {
      assert.fail('Unverified custody must block retirement before any Host call');
    }) });
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      store.upsertThread({ threadId: 'thread' });
      store.upsertSession({ sessionId: 'worker', status: 'idle', machineId: 'machine', provider: 'ahp', metadata: { hostId: 'host' } });
      const conflicting = { sessionId: 'worker', threadId: 'thread', ownerKind: 'session', resourceId: 'conflicting' };
      assert.equal((await plane.dispatch({ op: 'claims.upsert', params: conflicting }, operator)).code, 'invalid-input');
      const claim = await callOp(plane, 'claims.upsert', { sessionId: 'worker', resourceId: 'unverified' }, operator);
      const staleClean = await callOp(plane, 'claims.upsert', { sessionId: 'worker', resourceId: 'previously-clean', dirtyState: 'clean' }, operator);
      const retirement = await callOp(plane, 'sessions.retireIdle', {
        sessionId: 'worker', quietBoundary: { ahpIdle: true, queuedTurns: 0 },
      }, operator);
      assert.equal(retirement.retired, false);
      assert.deepEqual(new Set(retirement.blockingClaims.map(c => c.claimId)), new Set([claim.claimId, staleClean.claimId]));
      assert.equal(store.getSession('worker').status, 'idle');
    } finally {
      store.close();
    }
  });

  test('an explicit detach repairs an expired attachment without mutating the replacement lease', async () => {
    let now = Date.now();
    const store = createGatewayStateStore({ nowMs: () => now });
    const requests = [];
    let acknowledge = false;
    const actor = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => [{}],
      openHubStream: mockProvider(req => {
        requests.push(req);
        return { ok: acknowledge };
      }) });
    try {
      const worker = store.upsertSession({ sessionId: 'worker', status: 'idle', machineId: 'machine', owner: actor.principal });
      store.upsertSession({ sessionId: 'replacement', machineId: 'machine', owner: actor.principal });
      store.upsertVenue({ venueId: 'venue', machineId: 'machine', prefix: 'sample', owner: actor.principal });
      const old = store.attachVenue({ sessionId: 'worker', venueId: 'venue', ttlSec: 1, runtimeConfirmed: true });
      now += 2_000;
      const current = store.attachVenue({ sessionId: 'replacement', venueId: 'venue', runtimeConfirmed: true });
      const before = store.getVenue('venue');
      const detach = () => plane.dispatch({ op: 'venues.detach', params: { attachmentId: old.attachmentId } }, actor);
      assert.equal((await detach()).code, 'detach-unconfirmed');
      assert.equal(store.findAttachmentForDetach({ attachmentId: old.attachmentId }).detachReason, 'lease-expired');
      assert.deepEqual(store.getVenue('venue'), before);
      acknowledge = true;
      assert.equal((await detach()).result.detachCleanupConfirmed, true);
      assert.equal(requests.length, 2);
      for (const req of requests) assert.deepEqual(req, {
        op: 'venue.detach', sessionId: 'worker', venueId: 'venue', leaseId: old.leaseId, historicalLease: true,
      });
      assert.deepEqual(store.getVenue('venue'), before);
      assert.equal(store.getVenue('venue').lease.leaseId, current.leaseId);
      assert.equal(evaluateIdleSessionRetirement({
        session: worker, quietBoundary: { ahpIdle: true }, attachments: store.listAttachments({ sessionId: 'worker' }),
      }).eligible, true);
    } finally {
      store.close();
    }
  });

  test('a confirmed detach supersedes an earlier expiry only on the same Venue', () => {
    let now = Date.now();
    const store = createGatewayStateStore({ nowMs: () => now });
    try {
      const session = store.upsertSession({ sessionId: 'worker', status: 'idle', machineId: 'machine', provider: 'ahp' });
      for (const venueId of ['venue-one', 'venue-two']) store.upsertVenue({ venueId, machineId: 'machine', prefix: venueId.replace('-', '_') });
      const attach = venueId => store.attachVenue({ sessionId: 'worker', venueId, ttlSec: 1, runtimeConfirmed: true });
      const eligibility = () => evaluateIdleSessionRetirement({
        session, attachments: store.listAttachments({ sessionId: session.sessionId }), quietBoundary: { ahpIdle: true, queuedTurns: 0 },
      });
      attach('venue-one');
      now += 2_000;
      const detachedOther = attach('venue-two');
      store.detachVenue({ attachmentId: detachedOther.attachmentId, reason: 'operator-detach', cleanupConfirmed: true });
      assert.equal(eligibility().eligible, false);
      const replacement = attach('venue-one');
      store.detachVenue({ attachmentId: replacement.attachmentId, reason: 'operator-detach', cleanupConfirmed: true });
      assert.ok(store.listAttachments({ sessionId: session.sessionId }).some(a => a.detachReason === 'lease-expired'));
      assert.equal(eligibility().eligible, true);
    } finally {
      store.close();
    }
  });
});
