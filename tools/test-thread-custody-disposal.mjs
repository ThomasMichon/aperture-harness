import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import {
  evaluateHostStateReclamation,
  evaluateIdleSessionRetirement,
  normalizeSuspendedVenueDescriptors,
  normalizeThreadHandback,
} from '../modules/gateway/thread-custody.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';
import {
  createExternalCachePool,
  defaultGitRunner,
  disposeCleanWorktree,
  verifyWorktreeTrueClean,
} from '../modules/gateway/worktree-clean-disposal.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function initRepo(rootDir) {
  const mainDir = join(rootDir, 'main-anchor');
  await defaultGitRunner(['init', '-b', 'main', mainDir]);
  writeFileSync(join(mainDir, '.gitignore'), 'node_modules/\ndist/\n*.secret\n', 'utf8');
  writeFileSync(join(mainDir, 'README.md'), '# Test Repo\n', 'utf8');
  await defaultGitRunner(['-C', mainDir, 'add', '.']);
  await defaultGitRunner(['-C', mainDir, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', 'commit', '-m', 'init']);
  return { mainDir };
}

async function callOp(dispatcher, op, params, actor) {
  const res = await dispatcher.dispatch({ op, params }, actor);
  assert.equal(res.ok, true, `${op} failed: ${res.message || res.code || JSON.stringify(res)}`);
  return res.result;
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
    let revListCounts = new Map([['origin/main..HEAD', '0']]);
    let verifiedRefs = new Set(['HEAD', 'origin/main^{commit}']);

    const mockGit = async (args) => {
      const cmdIdx = args[0] === '-C' ? 2 : 0;
      const cmd = args[cmdIdx];
      if (cmd === 'status') return { stdout: porcelainOut, stderr: '' };
      if (cmd === 'rev-parse') {
        const ref = args[args.length - 1];
        if (!verifiedRefs.has(ref)) throw new Error(`unknown ref ${ref}`);
        return { stdout: 'abc123def456\n', stderr: '' };
      }
      if (cmd === 'symbolic-ref') return { stdout: 'feat/a\n', stderr: '' };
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
    stashOut = '';

    // 7. Unfetched upstream ref blocks
    verifiedRefs = new Set(['HEAD']);
    const unf = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(unf.clean, false);
    assert.ok(unf.reasons.includes('upstream-ref-unfetched-or-missing'));

    // 8. Squash-merge edge case: local commits ahead of origin/main block until covered by recoveryRef!
    verifiedRefs = new Set(['HEAD', 'origin/main^{commit}', 'origin/refs/recovery/feat-a^{commit}']);
    revListCounts = new Map([['origin/main..HEAD', '2'], ['origin/refs/recovery/feat-a..HEAD', '0']]);
    const sqBlocked = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'origin/main', gitRunner: mockGit });
    assert.equal(sqBlocked.clean, false);
    assert.equal(sqBlocked.dirtyState, 'ahead');
    assert.ok(sqBlocked.reasons.includes('commits-not-in-upstream-or-recovery-ref'));

    const sqRecovered = await verifyWorktreeTrueClean({
      workspaceDir: wtDir,
      intendedUpstreamRef: 'origin/main',
      recoveryRefs: ['origin/refs/recovery/feat-a'],
      gitRunner: mockGit,
    });
    assert.equal(sqRecovered.clean, true);

    // 9. Refuses disposing unverified worktree OR primary repository anchor
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, verification: sqBlocked, gitRunner: mockGit }), /not verified true-clean/iu);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: wtDir, workspaceDir: wtDir, verification: sqRecovered, gitRunner: mockGit }), /primary repository anchor/iu);
  });

  test('[os-boundary] real Git worktree true-clean verification & safe disposal refuses dirty worktree and removes clean worktree', async () => {
    const root = makeTmp('p84-realgit-');
    const { mainDir } = await initRepo(root);
    const wtDir = join(root, 'wt-real-1');
    await defaultGitRunner(['-C', mainDir, 'worktree', 'add', '-b', 'feat/real', wtDir, 'main']);

    // Unknown ignored file inside node_modules/ blocks real Git disposal!
    mkdirSync(join(wtDir, 'node_modules', 'pkg'), { recursive: true });
    writeFileSync(join(wtDir, 'node_modules', 'pkg', 'patch.txt'), 'keep', 'utf8');
    const dirty = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'main' });
    assert.equal(dirty.clean, false);
    assert.ok(dirty.reasons.includes('unknown-ignored-files'));
    rmSync(join(wtDir, 'node_modules'), { recursive: true, force: true });

    // Verified clean worktree disposes cleanly via git worktree remove!
    const clean = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'main' });
    assert.equal(clean.clean, true);
    const res = await disposeCleanWorktree({ repoPath: mainDir, workspaceDir: wtDir, branch: 'feat/real', deleteBranch: true, verification: clean });
    assert.equal(res.disposed, true);
    assert.equal(existsSync(wtDir), false);
  });

  test('[os-boundary] out-of-worktree reproducible cache pool enforces worktree boundary, trust isolation, and LRU quota eviction', () => {
    const root = makeTmp('p84-cache-');
    const wtDir = join(root, 'worktree-1');
    const externalCache = join(root, 'external-cache');
    mkdirSync(wtDir, { recursive: true });

    // Cache inside worktree MUST be rejected!
    const badPool = createExternalCachePool({ cacheRoot: join(wtDir, '.cache'), maxBytes: 4096 });
    assert.throws(() => badPool.put({
      trustScope: 'team-a',
      platform: 'linux',
      toolchain: 'node22',
      inputManifestHash: 'lock-v1',
      payload: 'abc',
      worktreeDir: wtDir,
    }), /strictly outside disposable worktree/iu);

    let tick = 1000;
    const pool = createExternalCachePool({ cacheRoot: externalCache, maxBytes: 2048, nowMs: () => (tick += 10) });
    const a = pool.put({
      trustScope: 'team-a',
      platform: 'linux',
      toolchain: 'node22',
      inputManifestHash: 'lock-1',
      payload: Buffer.alloc(1000, 0x41),
      worktreeDir: wtDir,
    });
    assert.equal(a.evicted.length, 0);

    // Incompatible trust scope cannot read team-a's cached artifact
    assert.equal(pool.get({ trustScope: 'team-b', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-1' }), null);
    assert.ok(pool.get({ trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-1' }));

    // Put 2 more entries to exceed 2048 bytes -> oldest LRU entry is evicted cleanly!
    pool.put({ trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-2', payload: Buffer.alloc(900, 0x42), worktreeDir: wtDir });
    const third = pool.put({ trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-3', payload: Buffer.alloc(900, 0x43), worktreeDir: wtDir });
    assert.ok(third.evicted.length >= 1);
    assert.ok(pool.stats().usedBytes <= 2048);
  });

  test('[os-boundary] Thread-level custody survives session retirement, Thread archival, and executionRevision bumps; transfers atomically with handback', async () => {
    const dir = makeTmp('p84-state-');
    const store = createGatewayStateStore({ statePath: join(dir, 'state.json') });
    try {
      const dispatcher = createControlPlane({
        stateStore: store,
        statePolicy: { adminPrincipals: ['admin-1'] },
        listLiveProviders: () => [],
      });
      const admin = { principal: 'admin-1', roles: ['admin'] };

      store.upsertMachine({ machineId: 'box-1', status: 'online' });
      store.upsertSession({ sessionId: 'sess-w1', machineId: 'box-1', provider: 'ahp', status: 'active', owner: 'admin-1' });
      store.upsertSession({ sessionId: 'sess-w2', machineId: 'box-1', provider: 'ahp', status: 'active', owner: 'admin-1' });

      // Create Thread & attach dirty worktree claim owned by the Thread (not standalone session!)
      const thr = await callOp(dispatcher, 'threads.upsert', {
        threadId: 'thr-feature-x',
        title: 'Feature X delivery',
        activeSessionId: 'sess-w1',
      }, admin);
      assert.equal(thr.executionRevision, 1);

      const claim = await callOp(dispatcher, 'claims.upsert', {
        threadId: 'thr-feature-x',
        sessionId: 'sess-w1',
        resourceKind: 'worktree',
        resourceId: 'wt-feature-x',
        machineId: 'box-1',
        repo: 'org/repo',
        branch: 'feat/x',
        dirtyState: 'dirty',
      }, admin);
      assert.equal(claim.ownerKind, 'thread');
      assert.equal(claim.threadId, 'thr-feature-x');
      assert.equal(claim.status, 'requires-settlement');

      // Record durable Thread handback for fast fresh-session ramp-in
      const withHb = await callOp(dispatcher, 'threads.handback', {
        threadId: 'thr-feature-x',
        sessionId: 'sess-w1',
        handback: {
          summary: 'Parser refactored; 1 failing edge case left in wt-feature-x',
          decisions: ['Use streaming decoder'],
          pendingWork: ['Fix edge test and open PR'],
          custodyClaimIds: [claim.claimId],
          artifactRefs: ['docs/spec.md'],
        },
      }, admin);
      assert.equal(withHb.handback.decisions[0], 'Use streaming decoder');

      // Closing sess-w1 MUST succeed immediately WITHOUT blocking on Thread-owned dirty worktree!
      const closed = await callOp(dispatcher, 'sessions.close', {
        sessionId: 'sess-w1',
        terminalBoundary: { sourceGeneration: 1, terminalPosition: 4096 },
      }, admin);
      assert.equal(closed.closed, true);
      assert.equal(closed.preservedThreadClaims.length, 1);
      assert.equal(store.getThread('thr-feature-x').activeSessionId, null);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');

      // Incrementing executionRevision and archiving the Thread MUST NEVER erase open custody!
      const bumped = await callOp(dispatcher, 'threads.upsert', {
        threadId: 'thr-feature-x',
        incrementExecutionRevision: true,
      }, admin);
      assert.equal(bumped.executionRevision, 2);

      const archived = await callOp(dispatcher, 'threads.archive', {
        threadId: 'thr-feature-x',
        reason: 'topic-concluded',
      }, admin);
      assert.equal(archived.thread.status, 'archived');
      assert.equal(archived.openClaimsCount, 1);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');

      // Transfer Thread custody atomically to a second Thread
      await callOp(dispatcher, 'threads.upsert', { threadId: 'thr-takeover', title: 'Takeover thread' }, admin);
      const xfer = await callOp(dispatcher, 'claims.transfer', {
        claimId: claim.claimId,
        toThreadId: 'thr-takeover',
        reason: 'handoff',
      }, admin);
      assert.equal(xfer.previousClaim.status, 'transferred');
      assert.equal(xfer.claim.threadId, 'thr-takeover');
      assert.equal(xfer.claim.ownerKind, 'thread');
      assert.equal(xfer.claim.metadata.transferredFromThreadId, 'thr-feature-x');

      // Observatory snapshot exposes Threads & Workbench HTML contains Thread Obligation Drawer & nodes
      const snap = await callOp(dispatcher, 'observatory.snapshot', {}, admin);
      assert.ok(Array.isArray(snap.threads) && snap.threads.some(t => t.threadId === 'thr-takeover'));
      const html = renderObservatoryHtml();
      assert.ok(html.includes('thread-obligation-drawer'));
      assert.ok(html.includes('Durable Threads (Custody Owners)'));
    } finally {
      store.close();
    }
  });

  test('[os-boundary] aggressive idle session retirement respects quiet boundary, deliberate detach, suspended exclusion, and Host /state log reclamation gate', async () => {
    const dir = makeTmp('p84-retire-');
    const store = createGatewayStateStore({ statePath: join(dir, 'state.json') });
    try {
      const dispatcher = createControlPlane({
        stateStore: store,
        statePolicy: { adminPrincipals: ['admin-1'] },
      });
      const admin = { principal: 'admin-1', roles: ['admin'] };

      store.upsertMachine({ machineId: 'box-2', status: 'online' });
      store.upsertSession({ sessionId: 'sess-idle', machineId: 'box-2', provider: 'ahp', status: 'idle', owner: 'admin-1' });
      store.upsertSession({ sessionId: 'sess-susp', machineId: 'box-2', provider: 'ahp', status: 'active', owner: 'admin-1' });

      // 1. Suspended session preserves normalized (repoKey, ref) Venue descriptors and is EXCLUDED from idle retirement!
      const stopped = await callOp(dispatcher, 'sessions.stop', {
        sessionId: 'sess-susp',
        venueDescriptors: [
          { repoKey: 'github.com/org/app', ref: 'feat/resume', disposedClean: true },
        ],
      }, admin);
      assert.equal(stopped.suspendedVenueDescriptors.length, 1);
      assert.equal(stopped.suspendedVenueDescriptors[0].kind, 'reprovision-clean');

      const retireSuspended = await callOp(dispatcher, 'sessions.retireIdle', {
        sessionId: 'sess-susp',
        quietBoundary: { ahpIdle: true, queuedTurns: 0 },
      }, admin);
      assert.equal(retireSuspended.retired, false);
      assert.equal(retireSuspended.evaluation.reason, 'suspended-excluded-from-idle-retirement');

      // 2. Queued continuation turn or non-idle AHP state blocks idle retirement!
      const blockedTurns = await callOp(dispatcher, 'sessions.retireIdle', {
        sessionId: 'sess-idle',
        quietBoundary: { ahpIdle: true, queuedTurns: 1 },
      }, admin);
      assert.equal(blockedTurns.retired, false);
      assert.equal(blockedTurns.evaluation.reason, 'queued-continuation-turns-present');

      // 3. Transiently disconnected attachment blocks idle retirement (must be deliberately detached)!
      const transientEval = evaluateIdleSessionRetirement({
        session: { sessionId: 'sess-idle', status: 'idle' },
        attachments: [{ sessionId: 'sess-idle', attachmentId: 'att-1', status: 'attached', health: 'reconnecting' }],
        quietBoundary: { ahpIdle: true, queuedTurns: 0 },
      });
      assert.equal(transientEval.eligible, false);
      assert.equal(transientEval.reason, 'venue-transiently-disconnected-not-deliberately-detached');

      // 4. True quiet boundary + deliberately detached Venues -> retires immediately & records terminalBoundary!
      const retired = await callOp(dispatcher, 'sessions.retireIdle', {
        sessionId: 'sess-idle',
        quietBoundary: { ahpIdle: true, queuedTurns: 0 },
        terminalBoundary: { sourceGeneration: 2, terminalPosition: 8192 },
      }, admin);
      assert.equal(retired.retired, true);
      assert.equal(retired.session.status, 'closed');

      // 5. Host /state reclamation stays protected until Session Logging accounts for (gen=2, pos=8192)!
      const notYet = await callOp(dispatcher, 'sessions.checkStateReclamation', {
        sessionId: 'sess-idle',
        accounting: { gatewayReceipt: { sourceGeneration: 2, endPosition: 4096 } },
      }, admin);
      assert.equal(notYet.reclaimable, false);
      assert.equal(notYet.reason, 'awaiting-session-logging-accounting');

      // Non-surviving batch does NOT unlock reclamation; surviving durable batch or Gateway receipt DOES!
      const nonSurviving = evaluateHostStateReclamation({
        terminalBoundary: { sourceGeneration: 2, terminalPosition: 8192 },
        accounting: { durableSanitizedBatch: { sourceGeneration: 2, endPosition: 9000, survivesCleanup: false } },
      });
      assert.equal(nonSurviving.reclaimable, false);

      const receiptCovered = await callOp(dispatcher, 'sessions.checkStateReclamation', {
        sessionId: 'sess-idle',
        accounting: { gatewayReceipt: { sourceGeneration: 2, endPosition: 8192, batchId: 'b-99' } },
      }, admin);
      assert.equal(receiptCovered.reclaimable, true);
      assert.equal(receiptCovered.reason, 'gateway-receipt-covered');

      // Retention expiry during prolonged disconnect records an explicit unrecoverable gap!
      const expiredGap = evaluateHostStateReclamation({
        terminalBoundary: { sourceGeneration: 2, terminalPosition: 8192 },
        accounting: {},
        retentionExpiresAtMs: 1000,
        nowMs: 2000,
      });
      assert.equal(expiredGap.reclaimable, true);
      assert.equal(expiredGap.unrecoverableGap, true);
      assert.equal(expiredGap.gap.missingThroughPosition, 8192);

      // Pure helpers normalize gracefully
      assert.equal(normalizeThreadHandback({ summary: ' ok ' }).summary, 'ok');
      assert.equal(normalizeSuspendedVenueDescriptors([{ repoKey: 'gh/a/b', ref: 'main', disposedClean: true }])[0].kind, 'reprovision-clean');
    } finally {
      store.close();
    }
  });
});
