import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { once } from 'node:events';
import { after, describe, test } from 'node:test';
import { createWorktreeAllocator } from '../modules/ahp/worktree-allocator.mjs';
import { captureHostTerminalBoundary, persistHostRetirementReply, readHostRetirementRecord, readHostSessionForAdmission, schedulePostIdleContinuation, startProductionAhpHost, trackHostSessionActivity } from '../modules/ahp/host-runtime.mjs';
import { drainVenueLeaseTools, startVenueRuntime } from '../modules/ahp/venue-runtime.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import {
  evaluateHostStateReclamation,
  evaluateIdleSessionRetirement,
  normalizeSuspendedVenueDescriptors,
  normalizeThreadHandback,
} from '../modules/gateway/thread-custody.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';
import { ingestSessionSourceDelta, isTerminalBoundaryAccounted, markSourceTerminal } from '../modules/session-logging/ingest.mjs';
import { readVersionedState, writeVersionedStateAtomic } from '../modules/state-contract.mjs';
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

async function callOp(dispatcher, op, params, actor) {
  const res = await dispatcher.dispatch({ op, params }, actor);
  assert.equal(res.ok, true, `${op} failed: ${res.message || res.code || JSON.stringify(res)}`);
  return res.result;
}

function mockProvider(handle) {
  return async () => {
    let reply;
    return {
      ok: true,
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

    // 9. Refuses disposing unverified worktree OR primary repository anchor
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, verification: sqBlocked, gitRunner: mockGit }), /not verified true-clean/iu);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: wtDir, workspaceDir: wtDir, verification: sqRecovered, gitRunner: mockGit }), /primary repository anchor/iu);
    const other = join(root, 'unverified-worktree');
    mkdirSync(other);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: other, verification: sqRecovered, gitRunner: mockGit }), /verification does not match/u);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, branch: 'feat/other', deleteBranch: true, verification: sqRecovered, gitRunner: mockGit }), /verification does not match/u);
    await assert.rejects(() => disposeCleanWorktree({ repoPath: root, workspaceDir: wtDir, headSha: 'different', verification: sqRecovered, gitRunner: mockGit }), /verification does not match/u);
  });

  test('[os-boundary] verify and safely remove a clean linked Git worktree', async () => {
    const root = makeTmp('p84-realgit-');
    const mainDir = join(root, 'main-anchor');
    await defaultGitRunner(['init', '-b', 'main', mainDir]);
    await defaultGitRunner(['-C', mainDir, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', 'commit', '--allow-empty', '-m', 'init']);
    const wtDir = join(root, 'wt-real-1');
    await defaultGitRunner(['-C', mainDir, 'worktree', 'add', '-b', 'feat/real', wtDir, 'main']);
    const clean = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'main' });
    assert.equal(clean.clean, true);
    const res = await disposeCleanWorktree({ repoPath: mainDir, workspaceDir: wtDir, branch: 'feat/real', verification: clean });
    assert.equal(res.disposed, true);
    assert.equal(existsSync(wtDir), false);
  });

  test('hidden tracked-file edits prevent disposal of a linked worktree', async t => {
    const root = makeTmp('p84-hidden-index-');
    const repoPath = join(root, 'anchor');
    const workspaceDir = join(root, 'linked');
    const file = 'local config.txt';
    await defaultGitRunner(['init', '-b', 'main', repoPath]);
    writeFileSync(join(repoPath, file), 'baseline\n');
    await defaultGitRunner(['-C', repoPath, 'add', '--', file]);
    await defaultGitRunner(['-C', repoPath, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', 'commit', '-m', 'init']);
    await defaultGitRunner(['-C', repoPath, 'worktree', 'add', '-b', 'feat/hidden', workspaceDir, 'main']);
    const verify = () => verifyWorktreeTrueClean({ workspaceDir, intendedUpstreamRef: 'main' });
    const previouslyClean = await verify();
    assert.equal(previouslyClean.clean, true);
    for (const flag of ['assume-unchanged', 'skip-worktree']) {
      await t.test(`[os-boundary] refuses ${flag} even with a prior clean verification`, async () => {
        await defaultGitRunner(['-C', workspaceDir, 'update-index', `--${flag}`, '--', file]);
        writeFileSync(join(workspaceDir, file), `unique ${flag}\n`);
        const verification = await verify();
        assert.deepEqual(verification.unstagedFiles, []);
        assert.equal(verification.clean, false);
        assert.ok(verification.reasons.includes('hidden-index-flags'));
        for (const result of [verification, previouslyClean]) {
          await assert.rejects(disposeCleanWorktree({ repoPath, workspaceDir, verification: result }), {
            code: 'requires-settlement', message: /hidden-index-flags/u,
          });
        }
        assert.equal(readFileSync(join(workspaceDir, file), 'utf8'), `unique ${flag}\n`);
        writeFileSync(join(workspaceDir, file), 'baseline\n');
        await defaultGitRunner(['-C', workspaceDir, 'update-index', `--no-${flag}`, '--', file]);
      });
    }
  });

  test('[os-boundary] allocator stops Venue writers and disposes only clean worktrees with upstream coverage', async () => {
    const root = makeTmp('p84-allocator-detach-');
    const mainDir = join(root, 'anchor');
    mkdirSync(mainDir);
    const runtimeEvents = [];
    const checkedRefs = [];
    const branches = new Map();
    const options = {
      machineId: 'box-1',
      worktreesRoot: join(root, 'worktrees'),
      sources: [{ sourceId: 'source-a', path: mainDir, kind: 'worktree-root', baseRef: 'main' }],
      gitRunner: async ([, cwd, op, sub, refOrTarget, branch, workspace]) => {
        let stdout = '';
        if (op === 'worktree' && sub === 'add') {
          mkdirSync(join(workspace, '.git'), { recursive: true });
          branches.set(workspace, branch);
        } else if (op === 'worktree' && sub === 'remove') {
          rmSync(refOrTarget, { recursive: true });
        } else if (op === 'status') {
          assert.ok(runtimeEvents.includes(`stop:venue-${basename(cwd)}`));
          if (existsSync(join(cwd, 'unique.txt'))) stdout = '?? unique.txt\0';
        } else if (op === 'ls-files') {
          assert.deepEqual([sub, refOrTarget], ['-v', '-z']);
        } else if (op === 'rev-parse') {
          stdout = sub === '--symbolic-full-name'
            ? `${branch.startsWith('refs/') ? branch : branch === 'upstream/dev' ? 'refs/remotes/upstream/dev' : 'refs/heads/main'}\n`
            : 'abc123\n';
        } else if (op === 'symbolic-ref') {
          stdout = `${branches.get(cwd)}\n`;
        } else if (op === 'rev-list') {
          checkedRefs.push(refOrTarget);
          stdout = '0\n';
        } else if (op === 'stash') {
          stdout = 'deadbeef\tabc123\tWIP on feat/elsewhere: wip\n';
        } else {
          assert.equal(op, 'merge-base');
        }
        return { status: 0, stdout };
      },
      launchVenue: async ({ venueId }) => ({
        detach: async () => runtimeEvents.push(`detach:${venueId}`),
        status: async () => ({ attachedSessions: [] }),
        dispose: async () => runtimeEvents.push(`stop:${venueId}`),
      }),
    };
    const allocator = createWorktreeAllocator(options);
    try {
      const clean = await allocator.provision({ sourceId: 'source-a', baseRef: 'feat/old-worktree', intendedUpstreamRef: 'upstream/dev' });
      const dirty = await allocator.provision({ sourceId: 'source-a' });
      writeFileSync(join(dirty.workspace, 'unique.txt'), 'preserve me');
      const detach = venueId => allocator.handleVenueRpc({ op: 'venue.detach', venueId, sessionId: 'sess-1', leaseId: 'lease-1', disposeIfClean: true });
      assert.equal((await detach(dirty.venueId)).disposal.dirtyState, 'dirty');
      assert.equal(existsSync(join(dirty.workspace, 'unique.txt')), true);
      await allocator.disposeAll();
      runtimeEvents.pop();
      const removed = await allocator.handleVenueRpc({
        op: 'venue.detach', venueId: clean.venueId, sessionId: 'sess-1', leaseId: 'lease-1', disposeIfClean: true,
        workspace: clean.workspace, sourceId: clean.sourceId, branch: clean.branch,
        intendedUpstreamRef: clean.metadata.intendedUpstreamRef,
      });
      assert.equal(removed.disposal.disposed, true);
      assert.deepEqual(checkedRefs, ['refs/heads/main^{commit}..HEAD', 'refs/remotes/upstream/dev^{commit}..HEAD']);
      assert.equal(existsSync(clean.workspace), false);
      assert.deepEqual(await detach(clean.venueId), removed);
      const restarted = createWorktreeAllocator(options);
      const retried = request => restarted.handleVenueRpc({
        op: 'venue.detach', venueId: clean.venueId, sessionId: 'sess-1', leaseId: 'lease-1',
        workspace: clean.workspace, disposeIfClean: true, ...request,
      });
      assert.deepEqual(await retried(), removed);
      const journal = join(options.worktreesRoot, '.disposal-outcomes');
      const outcomeFile = join(journal, readdirSync(journal)[0]);
      const { reply: _, ...pending } = readVersionedState(outcomeFile);
      writeVersionedStateAtomic(outcomeFile, pending);
      assert.equal((await retried()).code, 'disposal-unresolved');
      rmSync(outcomeFile);
      assert.equal((await retried()).code, 'disposal-unresolved');
      assert.deepEqual(runtimeEvents, [
        `detach:${dirty.venueId}`, `stop:${dirty.venueId}`, `detach:${clean.venueId}`, `stop:${clean.venueId}`,
      ]);
    } finally {
      await allocator.disposeAll();
    }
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
    for (const invalid of [{ trustScope: 'Team-A' }, { platform: ' linux' }, { toolchain: 'Node22' }]) {
      assert.throws(() => pool.get({ trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-1', ...invalid }), /Invalid cache/u);
    }

    // Put 2 more entries to exceed 2048 bytes -> oldest LRU entry is evicted cleanly!
    pool.put({ trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-2', payload: Buffer.alloc(900, 0x42), worktreeDir: wtDir });
    const third = pool.put({ trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'lock-3', payload: Buffer.alloc(900, 0x43), worktreeDir: wtDir });
    assert.ok(third.evicted.length >= 1);
    assert.ok(pool.stats().usedBytes <= 2048);
  });

  test('[os-boundary] cache byte, entry, and interrupted write accounting stay within each scope', () => {
    const cacheRoot = join(makeTmp('p84-cache-scopes-'), 'cache');
    let tick = 0;
    const pool = createExternalCachePool({ cacheRoot, maxBytes: 1024, maxEntries: 2, nowMs: () => ++tick });
    const scope = { trustScope: 'team-a', platform: 'linux', toolchain: 'node22' };
    const others = [{ trustScope: 'team-b' }, { platform: 'win32' }, { toolchain: 'node24' }].map(
      alternate => ({ ...scope, ...alternate, inputManifestHash: 'other', payload: Buffer.alloc(900, 7) }),
    );
    for (const alternate of others) assert.deepEqual(pool.put(alternate).evicted, []);
    // An interrupted write in another scope does not consume this scope's admission budget.
    const otherEntry = pool.get(others[0]);
    writeFileSync(join(dirname(otherEntry.path), 'artifact.bin.01234567-89ab-4def-8123-456789abcdef.tmp'), Buffer.alloc(512));
    const put = (inputManifestHash, size) => pool.put({ ...scope, inputManifestHash, payload: Buffer.alloc(size) });
    const oldest = put('oldest', 600);
    assert.deepEqual(put('recent', 300).evicted, []);
    const large = put('large', 400);
    assert.deepEqual(large.evicted, [oldest.key]);
    const recent = pool.get({ ...scope, inputManifestHash: 'recent' });
    assert.deepEqual(put('empty', 0).evicted, [large.key]);
    assert.equal(pool.get({ ...scope, inputManifestHash: 'recent' }).key, recent.key);
    for (const alternate of others) assert.deepEqual(pool.get(alternate).data, alternate.payload);
    assert.equal(pool.stats().entryCount, 5);
    assert.equal(pool.stats().usedBytes, 3_512);
  });

  test('[os-boundary] cache frees quota before an atomic artifact write even if that write fails', () => {
    const cacheRoot = join(makeTmp('p84-cache-quota-'), 'cache');
    const pool = createExternalCachePool({ cacheRoot, maxBytes: 1024 });
    const put = { trustScope: 'team-a', platform: 'linux', toolchain: 'node22', payload: Buffer.alloc(900) };
    const initial = pool.put({ ...put, inputManifestHash: '1111111111111111' });
    const blockedPath = join(dirname(dirname(initial.path)), '2222222222222222', 'artifact.bin');
    mkdirSync(blockedPath, { recursive: true });
    assert.throws(() => pool.put({ ...put, inputManifestHash: '2222222222222222' }));
    assert.equal(existsSync(initial.path), false);
    assert.equal(pool.stats().usedBytes, 0);
  });

  test('[os-boundary] cache entry quota bounds zero-byte artifacts and prunes evicted directories', () => {
    const cacheRoot = join(makeTmp('p84-cache-entry-quota-'), 'cache');
    let tick = 0;
    const pool = createExternalCachePool({ cacheRoot, maxBytes: 1024, maxEntries: 2, nowMs: () => ++tick });
    const put = inputManifestHash => pool.put({ inputManifestHash, payload: '' });
    const oldest = put('oldest');
    const recent = put('recent');
    assert.equal(pool.get({ inputManifestHash: 'oldest' }).sizeBytes, 0);
    assert.deepEqual(put('third').evicted, [recent.key]);
    assert.deepEqual(put('third').evicted, []);
    assert.equal(existsSync(oldest.path), true);
    assert.equal(existsSync(dirname(recent.path)), false);
    assert.equal(pool.stats().entryCount, 2);
    assert.equal(Object.keys(readVersionedState(join(cacheRoot, 'cache-index.json')).entries).length, 2);
  });

  test('[os-boundary] cache index rewrites preserve compatible metadata and refuse newer schemas before eviction', () => {
    const cacheRoot = join(makeTmp('p84-cache-schema-'), 'cache');
    const indexPath = join(cacheRoot, 'cache-index.json');
    const pool = createExternalCachePool({ cacheRoot, maxBytes: 1024 });
    const inputManifestHash = 'first';
    const first = pool.put({ inputManifestHash, payload: Buffer.alloc(900, 1) });
    const { schemaVersion, ...legacy } = JSON.parse(readFileSync(indexPath, 'utf8'));
    assert.equal(schemaVersion, 1);
    legacy.futureRoot = { option: true };
    legacy.entries[first.key].futureEntry = { tags: ['retain'] };
    writeFileSync(indexPath, JSON.stringify(legacy));
    assert.equal(pool.get({ inputManifestHash }).data[0], 1);
    pool.put({ inputManifestHash, payload: Buffer.alloc(900, 2) });
    const migrated = readVersionedState(indexPath);
    assert.deepEqual(migrated.futureRoot, legacy.futureRoot);
    assert.deepEqual(migrated.entries[first.key].futureEntry, legacy.entries[first.key].futureEntry);
    assert.equal(JSON.parse(readFileSync(indexPath, 'utf8')).schemaVersion, 1);

    const future = JSON.stringify({ ...migrated, schemaVersion: 2 });
    writeFileSync(indexPath, future);
    assert.throws(() => pool.get({ inputManifestHash }), /Unsupported schemaVersion 2/u);
    assert.throws(() => pool.put({ inputManifestHash: 'second', payload: Buffer.alloc(900) }), /Unsupported schemaVersion 2/u);
    assert.equal(readFileSync(indexPath, 'utf8'), future);
    assert.equal(readFileSync(first.path)[0], 2);
  });

  test('[os-boundary] a second process cannot admit an artifact while the cache pool is exclusively locked', { timeout: 4_000 }, async () => {
    const cacheRoot = join(makeTmp('p84-cache-lock-'), 'cache');
    const pool = createExternalCachePool({ cacheRoot, maxBytes: 1024 });
    pool.put({ inputManifestHash: 'first', payload: Buffer.alloc(900) });
    const holder = spawn(process.execPath, ['--input-type=module', '-e', `
      import { DatabaseSync } from 'node:sqlite';
      const lock = new DatabaseSync(process.argv[1]);
      lock.exec('BEGIN EXCLUSIVE');
      process.stdout.write('locked');
      process.stdin.resume();
    `, join(cacheRoot, '.cache.lock')], { stdio: ['pipe', 'pipe', 'ignore'] });
    const completion = once(holder, 'exit');
    try {
      assert.equal(String((await once(holder.stdout, 'data'))[0]), 'locked');
      assert.throws(() => pool.put({ inputManifestHash: 'second', payload: Buffer.alloc(900) }), /locked/u);
    } finally {
      holder.stdin.end();
      await completion;
    }
    const next = pool.put({ inputManifestHash: 'second', payload: Buffer.alloc(900) });
    assert.equal(next.evicted.length, 1);
    assert.equal(pool.stats().usedBytes, 900);
  });

  test('[os-boundary] cache rejects canonical worktree aliases and recovers quota from an interrupted index write', () => {
    const root = makeTmp('p84-cache-recovery-');
    const workspace = join(root, 'workspace');
    const alias = join(root, 'workspace-alias');
    const cacheRoot = join(root, 'cache');
    mkdirSync(workspace);
    symlinkSync(workspace, alias, process.platform === 'win32' ? 'junction' : 'dir');
    const put = { trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: 'first', payload: Buffer.alloc(900), worktreeDir: workspace };
    for (const inside of [join(workspace, '..cache'), join(alias, 'missing', 'cache'), join(root, '..', basename(root), 'workspace', 'cache')]) {
      assert.throws(() => createExternalCachePool({ cacheRoot: inside }).put(put), /strictly outside disposable worktree/u);
      assert.equal(existsSync(inside), false);
    }
    const pool = createExternalCachePool({ cacheRoot, maxBytes: 1024 });
    const first = pool.put(put);
    writeFileSync(join(cacheRoot, 'cache-index.json'), '{');
    assert.equal(pool.stats().usedBytes, 900);
    const interruptedWrite = `${first.path}.00000000-0000-0000-0000-000000000000.tmp`;
    writeFileSync(interruptedWrite, Buffer.alloc(150));
    assert.equal(pool.stats().usedBytes, 1050);
    assert.throws(() => pool.put({ ...put, inputManifestHash: 'second' }), /exceed external cache pool quota/u);
    rmSync(interruptedWrite);
    assert.deepEqual(pool.put({ ...put, inputManifestHash: 'second' }).evicted, [first.key]);
    assert.equal(existsSync(first.path), false);
    assert.equal(existsSync(dirname(first.path)), false);
    assert.equal(pool.stats().usedBytes, 900);
    const second = pool.get({ ...put, inputManifestHash: 'second' });
    const pendingWrite = `${second.path}.00000000-0000-0000-0000-000000000000.tmp`;
    writeFileSync(pendingWrite, Buffer.alloc(1));
    assert.deepEqual(pool.put({ ...put, inputManifestHash: 'third' }).evicted, [second.key]);
    assert.equal(existsSync(pendingWrite), true);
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
        expectedRevision: thr.revision,
        expectedExecutionRevision: thr.executionRevision,
        handback: {
          summary: 'Parser refactored; 1 failing edge case left in wt-feature-x',
          decisions: ['Use streaming decoder'],
          pendingWork: ['Fix edge test and open PR'],
          custodyClaimIds: [claim.claimId],
          artifactRefs: ['docs/spec.md'],
        },
      }, admin);
      assert.equal(withHb.handback.decisions[0], 'Use streaming decoder');

      const threadOnly = await callOp(dispatcher, 'claims.upsert', {
        threadId: thr.threadId, resourceKind: 'pr', resourceId: 'thread-only-pr',
      }, admin);
      // Closing sess-w1 MUST succeed immediately WITHOUT blocking on Thread-owned dirty worktree!
      const closed = await callOp(dispatcher, 'sessions.close', {
        sessionId: 'sess-w1',
        terminalBoundary: { sourceId: 'sess-w1', scopeKey: 'default', sourceGeneration: 1, terminalPosition: 4096 },
      }, admin);
      assert.equal(closed.closed, true);
      assert.deepEqual(new Set(closed.preservedThreadClaims.map(c => c.claimId)), new Set([claim.claimId, threadOnly.claimId]));
      assert.equal(store.getThread('thr-feature-x').activeSessionId, null);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');

      // Incrementing executionRevision and archiving the Thread MUST NEVER erase open custody!
      const bumped = await callOp(dispatcher, 'threads.upsert', {
        threadId: 'thr-feature-x',
        incrementExecutionRevision: true,
        expectedRevision: store.getThread('thr-feature-x').revision,
      }, admin);
      assert.equal(bumped.executionRevision, 2);
      const retry = await dispatcher.dispatch({
        op: 'threads.upsert',
        params: { threadId: 'thr-feature-x', incrementExecutionRevision: true, expectedRevision: bumped.revision - 1 },
      }, admin);
      assert.equal(retry.code, 'conflict');
      assert.equal(store.getThread('thr-feature-x').executionRevision, 2);
      const nextExecution = { threadId: 'thr-feature-x', incrementExecutionRevision: true, expectedExecutionRevision: 2 };
      assert.equal((await callOp(dispatcher, 'threads.upsert', nextExecution, admin)).executionRevision, 3);
      assert.equal((await dispatcher.dispatch({ op: 'threads.upsert', params: nextExecution }, admin)).code, 'conflict');
      assert.throws(() => store.upsertThread({ threadId: 'thr-feature-x', activeSessionId: 'sess-w1' }), /Closed session/u);
      assert.equal((await dispatcher.dispatch({ op: 'threads.upsert', params: {
        threadId: 'thr-feature-x', activeSessionId: 'sess-w1',
      } }, admin)).code, 'conflict');

      const archived = await callOp(dispatcher, 'threads.archive', {
        threadId: 'thr-feature-x',
        reason: 'topic-concluded',
      }, admin);
      assert.equal(archived.thread.status, 'archived');
      assert.equal(archived.openClaimsCount, 2);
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

  test('provisioning binds custody to the active Thread and resume uses saved claim and clean descriptors', async () => {
    const store = createGatewayStateStore();
    const admin = { principal: 'admin-1', roles: ['admin'] };
    const detached = [];
    const provisionRequests = [];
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
          if (req.venueId === 'venue-clean') return { ok: true, disposal: { disposed: true } };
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
      const clean = await callOp(dispatcher, 'venues.provision', { sourceId: 'source-1', sessionId: 'sess-1', prefix: 'clean' }, admin);
      store.upsertVenue({ venueId: 'venue-thread-only', machineId: 'box-1', prefix: 'thread_only', owner: 'admin-1' });
      const detachedThreadClaim = await callOp(dispatcher, 'claims.upsert', {
        threadId: 'thread-1', resourceId: 'detached-worktree', venueId: 'venue-thread-only', dirtyState: 'dirty',
      }, admin);
      const stopped = await callOp(dispatcher, 'sessions.stop', {
        sessionId: 'sess-1', disposeIfClean: true, suspensionExpiresAt: '2000-01-01T00:00:00Z',
        venueDescriptors: [
          { claimId: claim.claimId, prefix: 'sample' },
        ],
      }, admin);
      assert.equal(stopped.suspendedVenueDescriptors.find(d => d.claimId === claim.claimId)?.venueId, 'venue-preserved');
      assert.ok(stopped.suspendedVenueDescriptors.some(d => d.claimId === detachedThreadClaim.claimId && d.venueId === 'venue-thread-only'));
      assert.deepEqual(detached, [true, true]);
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
      assert.equal(resumed.session.metadata.suspensionExpiresAt, null);
      assert.equal(provisionRequests.at(-1).baseRef, 'feat/resume');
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

  test('[os-boundary] Gateway detach drives allocator verification and settles only the disposed worktree claim', async () => {
    const root = makeTmp('p84-gateway-allocator-disposal-');
    const anchor = join(root, 'anchor');
    mkdirSync(anchor);
    const branches = new Map();
    const allocator = createWorktreeAllocator({
      machineId: 'machine', worktreesRoot: join(root, 'worktrees'),
      sources: [{ sourceId: 'source', path: anchor, kind: 'worktree-root', baseRef: 'main' }],
      async gitRunner([, cwd, op, sub, arg, branch, workspace]) {
        if (op === 'worktree' && sub === 'add') {
          mkdirSync(join(workspace, '.git'), { recursive: true });
          branches.set(workspace, branch);
        } else if (op === 'worktree' && sub === 'remove') rmSync(arg, { recursive: true });
        const stdout = op === 'rev-parse' ? (sub === '--symbolic-full-name' ? 'refs/heads/main\n' : 'abc123\n')
          : op === 'symbolic-ref' ? `${branches.get(cwd)}\n`
            : op === 'rev-list' ? '0\n'
              : op === 'status' && existsSync(join(cwd, 'unique.txt')) ? '?? unique.txt\0' : '';
        return { status: 0, stdout };
      },
      launchVenue: async () => ({
        attach: async () => ({}), detach: async () => {}, dispose: async () => {}, status: async () => ({ attachedSessions: [] }),
      }),
    });
    const store = createGatewayStateStore();
    const actor = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => [{}],
      openHubStream: mockProvider(req => req.op === 'venue.provision' ? allocator.handleAllocatorRpc(req) : allocator.handleVenueRpc(req)) });
    try {
      store.upsertVenueSource({ sourceId: 'source', machineId: 'machine', kind: 'worktree-root' });
      store.upsertSession({ sessionId: 'worker', machineId: 'machine', owner: actor.principal });
      store.upsertThread({ threadId: 'thread', activeSessionId: 'worker', owner: actor.principal });
      const provision = prefix => callOp(plane, 'venues.provision', { sourceId: 'source', sessionId: 'worker', prefix }, actor);
      const detach = resource => callOp(plane, 'venues.detach', { attachmentId: resource.attachment.attachmentId, disposeIfClean: true }, actor);
      const clean = await provision('clean');
      const dirty = await provision('dirty');
      writeFileSync(join(dirty.venue.workspace, 'unique.txt'), 'retain');
      assert.equal(clean.claim.threadId, 'thread');
      assert.equal(dirty.claim.threadId, 'thread');
      assert.equal((await detach(dirty)).disposal.dirtyState, 'dirty');
      assert.equal(store.getClaim(dirty.claim.claimId).status, 'requires-settlement');
      assert.equal(existsSync(join(dirty.venue.workspace, 'unique.txt')), true);
      assert.equal((await detach(clean)).disposal.disposed, true);
      assert.equal(store.getClaim(clean.claim.claimId).status, 'released');
      assert.equal(existsSync(clean.venue.workspace), false);
    } finally {
      await allocator.disposeAll();
      store.close();
    }
  });

  test('an explicit busy boundary overrides stale idle metadata', () => {
    const session = { sessionId: 'worker', status: 'active', metadata: { ahpIdle: true, queuedTurns: 0 } };
    assert.equal(evaluateIdleSessionRetirement({ session, quietBoundary: { ahpIdle: false } }).eligible, false);
    assert.equal(evaluateIdleSessionRetirement({ session }).eligible, true);
  });

  test('[os-boundary] prototype-named Thread IDs work on an empty store and after reopening it', () => {
    const statePath = join(makeTmp('p84-thread-ids-'), 'gateway.json');
    const ids = ['constructor', 'toString'];
    let store = createGatewayStateStore({ statePath });
    try {
      assert.deepEqual(readVersionedState(statePath).threads, {});
      for (const threadId of ids) {
        assert.equal(store.getThread(threadId), null);
        assert.throws(() => store.archiveThread(threadId), { code: 'not-found' });
        const record = store.upsertThread({ threadId });
        assert.equal(record.title, threadId);
        assert.equal(record.status, 'active');
        assert.ok(record.createdAt);
      }
      store.close();
      store = createGatewayStateStore({ statePath });
      assert.equal(store.getThread('hasOwnProperty'), null);
      assert.deepEqual(new Set(store.listThreads({}).map(t => t.threadId)), new Set(ids));
      const claim = store.upsertClaim({ threadId: 'constructor', resourceId: 'worktree' });
      assert.throws(() => store.transferClaim(claim.claimId, { toThreadId: 'hasOwnProperty' }), { code: 'not-found' });
      assert.equal(store.transferClaim(claim.claimId, { toThreadId: 'toString' }).claim.threadId, 'toString');
      assert.equal(store.archiveThread('constructor').thread.status, 'archived');
    } finally {
      store.close();
    }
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

  async function startFixtureVenue(root, { beforeClose = async () => {}, execute = async () => {}, ...options } = {}) {
    const published = [];
    const clients = [];
    class FakeAhpClient {
      constructor() {
        this.events = [];
        this.waiting = null;
        this.ended = false;
        clients.push(this);
      }
      connect() {}
      async initialize() {}
      async request() { return { items: [] }; }
      push(action) {
        const value = { type: 'action', params: { action } };
        if (this.waiting) {
          const waiter = this.waiting;
          this.waiting = null;
          waiter({ value, done: false });
        } else this.events.push(value);
      }
      async subscribe() {
        return { subscription: {
          [Symbol.asyncIterator]() { return this; },
          next: () => {
            if (this.ended) return Promise.resolve({ done: true });
            if (this.events.length) return Promise.resolve({ value: this.events.shift(), done: false });
            return new Promise(resolveNext => { this.waiting = resolveNext; });
          },
          close: async () => {
            await beforeClose(this, clients);
            this.ended = true;
            this.waiting?.({ done: true });
          },
        } };
      }
      dispatch(_channel, action) {
        if (action.type === 'session/activeClientSet' && action.activeClient.tools.length) {
          published.push(action);
          this.push(action);
        }
      }
    }
    class FakeCopilotClient {
      rpc = { tools: { list: async () => ({ tools: [{ name: 'view' }] }) } };
      async start() {}
      async stop() {}
      async createSession() {
        return { rpc: { tools: {
          initializeAndValidate: async () => {},
          execute,
        } } };
      }
    }

    const venue = await startVenueRuntime({
      venueId: 'venue-regression', prefix: 'sample', workspace: join(root, 'worktree'), baseDir: join(root, 'runtime'),
      sdkPackages: {
        AhpClient: FakeAhpClient, CopilotClient: FakeCopilotClient,
        RuntimeConnection: { forDefault: () => ({}) }, WebSocketTransport: { connect: async () => ({}) },
      },
      ...options,
    });
    return { venue, clients, published };
  }

  test('[os-boundary] detach revokes a reconnect paused in old subscription cleanup without disturbing a replacement lease', { timeout: 4_000 }, async () => {
    const root = makeTmp('p84-venue-reconnect-detach-');
    const cleanupEntered = Promise.withResolvers();
    const finishCleanup = Promise.withResolvers();
    const toolStarted = Promise.withResolvers();
    const finishTool = Promise.withResolvers();
    const { venue, clients, published } = await startFixtureVenue(root, {
      beforeClose: async (client, all) => {
        if (client === all[0]) {
          cleanupEntered.resolve();
          await finishCleanup.promise;
        }
      },
      execute: async () => { toolStarted.resolve(); await finishTool.promise; return { textResultForLlm: 'done' }; },
    });
    const request = { sessionId: 'worker', leaseId: 'lease-old' };
    let reconnect;
    let detach;
    try {
      await venue.attach(request);
      clients[0].push({ type: 'session/inputNeededSet', request: {
        kind: 'toolClientExecution', chat: 'chat', turnId: 'turn',
        toolCall: { toolCallId: 'work', toolName: 'sample_view' },
      } });
      await toolStarted.promise;
      reconnect = venue.reconcileAttachment(request);
      await cleanupEntered.promise;
      let detached = false;
      detach = venue.detach(request).then(() => { detached = true; });
      await assert.rejects(venue.attach(request), { code: 'venue-attach-revoked' });
      assert.equal(detached, false);
      await venue.attach({ ...request, leaseId: 'lease-new', prefix: 'replacement' });
      finishCleanup.resolve();
      await new Promise(resolveNext => setImmediate(resolveNext));
      assert.equal(detached, false);
      finishTool.resolve();
      assert.equal((await reconnect).reconnecting, false);
      await detach;
      await assert.rejects(venue.attach(request), { code: 'venue-attach-revoked' });
      assert.deepEqual(published.map(action => action.activeClient.tools[0].name), ['sample_view', 'replacement_view']);
      assert.deepEqual((await venue.status()).attachedSessions, ['worker']);
    } finally {
      finishCleanup.resolve();
      finishTool.resolve();
      await Promise.allSettled([reconnect, detach]);
      await venue.dispose();
    }
  });

  test('[os-boundary] a Gateway renewal restores a locally expired lease but not a deliberately detached lease', { timeout: 4_000 }, async () => {
    const localExpiry = Promise.withResolvers();
    const renewal = Promise.withResolvers();
    const renewalStarted = Promise.withResolvers();
    const restored = Promise.withResolvers();
    let attaches = 0;
    const { venue, published } = await startFixtureVenue(makeTmp('p84-venue-expiry-renew-'), {
      controlClient: { call(op) {
        assert.equal(op, 'venues.renew');
        renewalStarted.resolve();
        return renewal.promise;
      } },
      onLog(event) {
        if (event.event === 'venue-lease-expired') localExpiry.resolve();
        if (event.event === 'venue-attached' && ++attaches === 2) restored.resolve();
      },
    });
    const request = { sessionId: 'worker', leaseId: 'lease-shared' };
    try {
      assert.equal((await venue.reconcileAttachment({ ...request, expiresAt: new Date(Date.now() + 500).toISOString() })).connected, true);
      await renewalStarted.promise;
      await localExpiry.promise;
      assert.deepEqual((await venue.status()).attachedSessions, []);
      await assert.rejects(venue.attach(request), /requires an updated Gateway expiry/u);
      const expiresAt = new Date(Date.now() + 60_000).toISOString();
      renewal.resolve({ leaseExpiresAt: expiresAt });
      await restored.promise;
      assert.deepEqual((await venue.status()).attachedSessions, ['worker']);
      assert.equal(published.length, 2);
      await venue.detach(request);
      const deliberate = await venue.reconcileAttachment({ ...request, expiresAt });
      assert.equal(deliberate.reconnecting, false);
      assert.deepEqual((await venue.status()).attachedSessions, []);
      assert.equal(published.length, 2);
    } finally {
      renewal.resolve({});
      await venue.dispose();
    }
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
    const plane = createControlPlane({ stateStore: store, openHubStream: mockProvider(() => ({ ok: true, closed: true })) });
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

  test('[os-boundary] surviving Session Logging batches cover sanitization omissions but not pending gaps', () => {
    const root = makeTmp('p84-omission-');
    const spoolDir = join(root, 'spool');
    const sourcePath = join(root, 'events.jsonl');
    const sourceId = 'worker';
    const scopeKey = 'test-scope';
    const source = { spoolDir, sourceId, sourcePath, scopeKey };
    writeFileSync(sourcePath, `${JSON.stringify({ type: 'unrecognized-event' })}\n`);
    markSourceTerminal(source);
    const { batch } = ingestSessionSourceDelta(source);
    assert.equal(batch.gapOnly, true);
    assert.equal(batch.gaps[0].reason, 'records-omitted-by-sanitization');
    assert.equal(isTerminalBoundaryAccounted(spoolDir, sourceId, scopeKey), true);
    const terminalBoundary = { sourceId, scopeKey, sourceGeneration: batch.sourceGeneration, terminalPosition: batch.endOffset };
    const verdict = (batchPatch, accounting = {}) => evaluateHostStateReclamation({
      terminalBoundary,
      accounting: { durableSanitizedBatch: { ...batch, survivesCleanup: true, ...batchPatch }, ...accounting },
    });
    assert.equal(verdict({}).reason, 'durable-sanitized-batch-covered');
    assert.equal(verdict({ survivesCleanup: false }).reclaimable, false);
    assert.equal(verdict({}, { pendingGaps: batch.gaps }).reclaimable, false);
    assert.equal(verdict({ pendingGaps: batch.gaps }).reclaimable, false);
    assert.equal(verdict({ gaps: [{ ...batch.gaps[0], reason: 'invalid-source-json' }] }).reclaimable, false);
    assert.equal(verdict({ gaps: [{ ...batch.gaps[0], sourceGeneration: batch.sourceGeneration + 1 }] }).reclaimable, false);
  });

  test('[os-boundary] Host captures terminal bytes from the same source used by Session Logging', () => {
    const root = makeTmp('p84-host-log-');
    const contents = '{"type":"session.idle"}\n';
    for (const sessionId of ['sess.demo', `s${'a'.repeat(127)}`]) {
      const dir = join(root, 'session-state', sessionId);
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, 'events.jsonl'), contents);
      assert.deepEqual(captureHostTerminalBoundary(root, sessionId), {
        sourceId: sessionId, scopeKey: 'default', sourceGeneration: 1, terminalPosition: Buffer.byteLength(contents),
      });
    }
    assert.equal(captureHostTerminalBoundary(root, '../outside'), null);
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
    const plane = createControlPlane({ stateStore: store, statePolicy: { adminPrincipals: ['operator'] },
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
    const plane = createControlPlane({ stateStore: store, openHubStream: mockProvider(async req => {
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
    const plane = createControlPlane({ stateStore: store, openHubStream: mockProvider(async req => {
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
      assert.deepEqual(blocked.blockingClaims.map(record => record.claimId), [claim.claimId]);
      assert.equal(store.getClaim(claim.claimId).status, 'requires-settlement');
      assert.equal(store.getClaim(stillClean.claimId).status, 'active');
      assert.equal(store.getThread('thread').activeSessionId, sessionId);
      await report('clean');
      assert.equal((await retire()).retired, true);
      assert.deepEqual(requests, [blocked.session.metadata.idleRetirement.id, blocked.session.metadata.idleRetirement.id]);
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
    const plane = createControlPlane({ stateStore: store,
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

  test('a failed Host teardown is not a refusal and keeps the worker fenced', async t => {
    const store = createGatewayStateStore();
    t.after(() => store.close());
    const actor = { principal: 'operator', machineId: 'machine' };
    const sessionId = 'worker';
    store.upsertHost({ hostId: 'host', machineId: 'machine' });
    store.upsertSession({ sessionId, provider: 'ahp', machineId: 'machine', metadata: { hostId: 'host' } });
    store.upsertThread({ threadId: 'thread', activeSessionId: sessionId });
    let attempt = 0;
    const plane = createControlPlane({ stateStore: store, openHubStream: mockProvider(() => {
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
    const plane = createControlPlane({ stateStore: store, openHubStream: async () => {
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
      sourceAvailable = true;
      const final = await callOp(makePlane(), 'sessions.close', { sessionId: sid }, actor);
      assert.equal(final.hostClosed, true);
      assert.deepEqual(calls, ['target-machine', 'source-machine']);
      assert.equal(final.session.metadata.terminalBoundary?.terminalPosition, requireFallback ? undefined : 90);
      assert.deepEqual(final.session.metadata.terminalBoundary, forced.session.metadata.terminalBoundary);
      const verdict = await callOp(makePlane(), 'sessions.checkStateReclamation', {
        sessionId: sid, accounting: { gatewayReceipt: { ...boundary(sid, 10), startOffset: 0, endOffset: 10 } },
      }, actor);
      assert.equal(verdict.reclaimable, false);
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
        assert.equal((await check()).reason, 'missing-terminal-boundary');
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

  test('[os-boundary] the Hub timer retires work only after Venue detach and Host continuation drain', { timeout: 4_000 }, async t => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    const root = makeTmp('p84-hub-host-retirement-');
    const store = createGatewayStateStore();
    const actor = { principal: 'operator', machineId: 'machine', roles: ['admin'] };
    const hub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({ token: actor }), stateStore: store, heartbeatTimeoutMs: 15_000,
    });
    const listeners = new Map();
    const queuedTurn = Promise.withResolvers();
    const closedSession = Promise.withResolvers();
    const worker = {
      sessionId: 'worker',
      on(event, callback) {
        if (!listeners.has(event)) listeners.set(event, new Set());
        listeners.get(event).add(callback);
        return () => listeners.get(event).delete(callback);
      },
      async disconnect() { closedSession.resolve(); },
    };
    let connector;
    let host;
    let control;
    try {
      const { port } = await hub.listen();
      connector = createGatewayConnector({
        machineId: 'machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'token' },
      });
      await connector.start();
      await connector.registerProvider({
        service: 'vault', role: 'user', generation: 1,
        async onStream(stream) {
          stream.onData(() => stream.write(Buffer.from(`${JSON.stringify({
            ok: true, token: 'fixture-token', expiresAt: new Date(Date.now() + 3600_000).toISOString(),
          })}\n`)));
          return { ok: true };
        },
      });
      host = await startProductionAhpHost({
        connector, hostId: 'host', machineId: 'machine', baseDir: join(root, 'host'), workspace: join(root, 'workspace'),
        loadSdkPackages: async () => ({
          defineTool: (_name, definition) => definition,
          RuntimeConnection: { forDefault: () => ({}) },
          CopilotClient: class {
            async start() {}
            async stop() {}
            startAhpHost() { return { url: 'ws://127.0.0.1:1', publishSession: async () => ({}) }; }
            async createSession() { return worker; }
          },
        }),
      });
      control = createGatewayControlClient({ connector });
      await control.call('sessions.instantiate', { sessionId: 'worker', hostId: 'host' });
      store.upsertVenue({ venueId: 'venue', machineId: 'machine', prefix: 'sample' });
      const attachment = store.attachVenue({ sessionId: 'worker', venueId: 'venue', runtimeConfirmed: true });
      for (const listener of [...listeners.get('session.idle')]) listener();
      schedulePostIdleContinuation({ session: worker, sessionId: 'worker', prompt: 'Continue', dispatchTurn: () => queuedTurn.resolve() });
      store.detachVenue({ attachmentId: attachment.attachmentId, reason: 'operator-detach', cleanupConfirmed: true });
      const attempted = await control.call('sessions.retireIdle', { sessionId: 'worker', quietBoundary: { ahpIdle: true, queuedTurns: 0 } });
      assert.equal(attempted.retired, false);
      assert.equal(attempted.evaluation.reason, 'host-session-not-idle');
      assert.equal(store.getSession('worker').status, 'active');
      for (const listener of [...listeners.get('session.idle')]) listener();
      await queuedTurn.promise;
      t.mock.timers.tick(5_000);
      await closedSession.promise;
      await hub.sweepIdleSessions();
      assert.equal(store.getSession('worker').status, 'closed');
    } finally {
      control?.close();
      await host?.dispose();
      await connector?.close();
      await hub.close();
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

  test('[os-boundary] a restarted Gateway completes draining retirement using the durable Host close reply', async () => {
    const root = makeTmp('p84-retirement-recovery-');
    const statePath = join(root, 'gateway.json');
    const sessionId = 'worker';
    const actor = { principal: 'operator' };
    const store = createGatewayStateStore({ statePath });
    let restarted;
    let recordedId;
    try {
      store.upsertHost({ hostId: 'host', machineId: 'machine' });
      store.upsertSession({ sessionId, machineId: 'machine', provider: 'ahp', status: 'idle', metadata: { hostId: 'host' } });
      store.upsertThread({ threadId: 'thread', activeSessionId: sessionId });
      const first = createControlPlane({ stateStore: store, openHubStream: async () => ({
        ok: true, stream: { onData() {}, end() {}, onClose(fn) { this.finish = fn; }, write(chunk) {
          const { retirementId } = JSON.parse(chunk.toString());
          recordedId = retirementId;
          assert.equal(store.getSession(sessionId).metadata.idleRetirement.id, retirementId);
          persistHostRetirementReply(root, sessionId, {
            ok: true, closed: true, sessionId, retirementId, ahpIdle: true, queuedTurns: 0,
            terminalBoundary: { sourceId: sessionId, scopeKey: 'default', sourceGeneration: 1, terminalPosition: 123 },
          });
          this.finish();
        } },
      }) });
      const failed = await first.dispatch({ op: 'sessions.retireIdle', params: { sessionId, quietBoundary: { ahpIdle: true } } }, actor);
      assert.equal(failed.code, 'host-close-failed');
      assert.equal(store.getSession(sessionId).status, 'draining');
      assert.equal(store.getThread('thread').activeSessionId, sessionId);
      store.close();

      restarted = createGatewayStateStore({ statePath });
      const unavailable = createControlPlane({ stateStore: restarted, openHubStream: async () => ({ ok: false, code: 'provider-offline' }) });
      const retry = await unavailable.dispatch({ op: 'sessions.retireIdle', params: { sessionId } }, actor);
      assert.equal(retry.code, 'host-close-failed');
      assert.equal(restarted.getSession(sessionId).status, 'draining');
      assert.equal(restarted.getSession(sessionId).metadata.idleRetirement.id, recordedId);
      const second = createControlPlane({ stateStore: restarted, listLiveProviders: () => [{}],
        openHubStream: mockProvider(req => {
          assert.equal(req.op, 'session.close');
          assert.equal(req.retirementId, recordedId);
          return readHostRetirementRecord(root, sessionId, req.retirementId);
        }) });
      await second.sweepIdleSessions();
      assert.equal(restarted.getSession(sessionId).status, 'closed');
      assert.equal(restarted.getSession(sessionId).metadata.idleRetirement, null);
      assert.equal(restarted.getSession(sessionId).metadata.terminalBoundary.terminalPosition, 123);
      assert.equal(restarted.getThread('thread').activeSessionId, null);
    } finally {
      if (!store.closed) store.close();
      restarted?.close();
    }
  });

  test('[os-boundary] Hub shutdown waits for an in-flight automatic Host close', { timeout: 4_000 }, async () => {
    const store = createGatewayStateStore();
    const hub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({ token: { principal: 'operator', roles: ['admin'] } }),
      stateStore: store, closeStateStore: true, heartbeatTimeoutMs: 15_000,
    });
    const { promise: closeEntered, resolve: hostEntered } = Promise.withResolvers();
    let replyToHostClose;
    let connector;
    let shutdown;
    try {
      const { port } = await hub.listen();
      connector = createGatewayConnector({
        machineId: 'machine', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'token' },
      });
      await connector.start();
      await connector.registerProvider({
        service: 'host-control', role: 'provider', generation: 1,
        async onStream(stream) {
          stream.onData(chunk => {
            const { op, retirementId } = JSON.parse(chunk.toString());
            const reply = () => stream.write(Buffer.from(`${JSON.stringify({ ok: true, closed: true, ahpIdle: true, queuedTurns: 0, retirementId })}\n`));
            if (op === 'session.close') {
              replyToHostClose = reply;
              hostEntered();
            } else reply();
          });
          return { ok: true };
        },
      });
      store.upsertHost({ hostId: 'host', machineId: 'machine', service: 'host-control' });
      store.upsertSession({ sessionId: 'worker', status: 'idle', provider: 'ahp', machineId: 'machine', metadata: { hostId: 'host' } });
      const sweeping = hub.sweepIdleSessions();
      await closeEntered;
      shutdown = hub.close();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(store.closed, false);
      assert.equal(store.getSession('worker').status, 'draining');
      replyToHostClose();
      await sweeping;
      await shutdown;
      assert.equal(store.closed, true);
    } finally {
      if (!store.closed) {
        try { replyToHostClose?.(); } catch {}
        await (shutdown || hub.close());
      }
      await connector?.close();
    }
  });

  test('unverified standalone claims block retirement, and claim owner kinds cannot contradict custody', async () => {
    const store = createGatewayStateStore();
    const operator = { principal: 'operator' };
    const plane = createControlPlane({ stateStore: store, openHubStream: mockProvider(() => {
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

  test('[os-boundary] aggressive idle session retirement respects quiet boundary, deliberate detach, suspended exclusion, and Host /state log reclamation gate', async () => {
    const dir = makeTmp('p84-retire-');
    const store = createGatewayStateStore({ statePath: join(dir, 'state.json') });
    try {
      let acceptClose = false;
      let busy = false;
      const hostCloses = [];
      const dispatcher = createControlPlane({
        stateStore: store,
        statePolicy: { adminPrincipals: ['admin-1'] },
        openHubStream: mockProvider(async req => {
          assert.equal(req.op, 'session.close');
          assert.equal(req.idleOnly, true);
          assert.equal(store.getSession(req.sessionId).status, 'draining');
          assert.equal((await dispatcher.dispatch({ op: 'sessions.send', params: { sessionId: req.sessionId, text: 'new turn' } }, admin)).code, 'conflict');
          assert.throws(() => store.attachVenue({ sessionId: req.sessionId, venueId: 'venue-idle' }), { code: 'conflict' });
          hostCloses.push(req.sessionId);
          return busy ? { code: 'session-not-idle', ahpIdle: false, queuedTurns: 1 }
            : { ok: acceptClose, ahpIdle: true, queuedTurns: 0, closed: true, retirementId: req.retirementId,
              terminalBoundary: { sourceId: req.sessionId, scopeKey: 'default', sourceGeneration: 2, terminalPosition: 8192 } };
        }),
      });
      const admin = { principal: 'admin-1', roles: ['admin'] };

      store.upsertMachine({ machineId: 'box-2', status: 'online' });
      store.upsertHost({ hostId: 'host-idle', machineId: 'box-2', owner: 'admin-1' });
      store.upsertVenue({ venueId: 'venue-idle', machineId: 'box-2', prefix: 'sample', owner: 'admin-1' });
      store.upsertSession({ sessionId: 'sess-idle', machineId: 'box-2', provider: 'ahp', status: 'idle', owner: 'admin-1', metadata: { hostId: 'host-idle' } });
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
      for (const detachReason of ['lease-expired', 'transport-drop', null]) {
        assert.equal(evaluateIdleSessionRetirement({
          session: { sessionId: 'sess-idle', status: 'idle' },
          attachments: [{ sessionId: 'sess-idle', status: 'detached', detachReason }],
          quietBoundary: { ahpIdle: true, queuedTurns: 0 },
        }).eligible, false);
      }

      // 4. True quiet boundary + deliberately detached Venues -> retires immediately & records terminalBoundary!
      const failed = await dispatcher.dispatch({ op: 'sessions.retireIdle', params: {
        sessionId: 'sess-idle', quietBoundary: { ahpIdle: true },
      } }, admin);
      assert.equal(failed.code, 'host-close-failed');
      assert.equal(store.getSession('sess-idle').status, 'draining');
      assert.ok(store.getSession('sess-idle').metadata.idleRetirement.id);
      acceptClose = true;
      busy = true;
      const busyRetirement = await callOp(dispatcher, 'sessions.retireIdle', {
        sessionId: 'sess-idle', quietBoundary: { ahpIdle: true, queuedTurns: 0 },
      }, admin);
      assert.equal(busyRetirement.evaluation.reason, 'host-session-not-idle');
      assert.equal(busyRetirement.session.status, 'draining');
      assert.ok(store.getSession('sess-idle').metadata.idleRetirement.id);
      busy = false;
      const retired = await callOp(dispatcher, 'sessions.retireIdle', {
        sessionId: 'sess-idle',
        quietBoundary: { ahpIdle: true, queuedTurns: 0 },
        terminalBoundary: { sourceGeneration: 2, terminalPosition: 4096 },
      }, admin);
      assert.equal(retired.retired, true);
      assert.equal(retired.session.status, 'closed');
      assert.deepEqual(hostCloses, ['sess-idle', 'sess-idle', 'sess-idle']);

      // 5. Host /state reclamation stays protected until Session Logging accounts for (gen=2, pos=8192)!
      const notYet = await callOp(dispatcher, 'sessions.checkStateReclamation', {
        sessionId: 'sess-idle',
        terminalBoundary: { sourceGeneration: 2, terminalPosition: 4096 },
        accounting: { gatewayReceipt: { sourceId: 'sess-idle', scopeKey: 'default', sourceGeneration: 2, startPosition: 0, endPosition: 4096 } },
      }, admin);
      assert.equal(notYet.reclaimable, false);
      assert.equal(notYet.reason, 'awaiting-session-logging-accounting');

      // Non-surviving batch does NOT unlock reclamation; surviving durable batch or Gateway receipt DOES!
      const nonSurviving = evaluateHostStateReclamation({
        terminalBoundary: { sourceId: 'sess-idle', scopeKey: 'default', sourceGeneration: 2, terminalPosition: 8192 },
        accounting: { durableSanitizedBatch: { sourceId: 'sess-idle', scopeKey: 'default', sourceGeneration: 2, startPosition: 0, endPosition: 9000, survivesCleanup: false } },
      });
      assert.equal(nonSurviving.reclaimable, false);

      const receiptCovered = await callOp(dispatcher, 'sessions.checkStateReclamation', {
        sessionId: 'sess-idle',
        accounting: { gatewayReceipt: { sourceId: 'sess-idle', scopeKey: 'default', sourceGeneration: 2, startPosition: 0, endPosition: 8192, batchId: 'b-99' } },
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
