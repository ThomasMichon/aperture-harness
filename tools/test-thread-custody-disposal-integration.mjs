import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { once } from 'node:events';
import { after, describe, test } from 'node:test';
import { createWorktreeAllocator } from '../modules/ahp/worktree-allocator.mjs';
import { captureHostTerminalBoundary, persistHostRetirementReply, readHostRetirementRecord, schedulePostIdleContinuation, startProductionAhpHost } from '../modules/ahp/host-runtime.mjs';
import { startVenueRuntime } from '../modules/ahp/venue-runtime.mjs';
import { createWorkspaceFileDispatcher } from '../modules/ahp/workspace-file-tools.mjs';
import { openAgendaScheduler } from '../modules/gateway/agenda-scheduler.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { evaluateHostStateReclamation, evaluateIdleSessionRetirement, normalizeSuspendedVenueDescriptors, normalizeThreadHandback } from '../modules/gateway/thread-custody.mjs';
import { renderObservatoryHtml } from '../modules/gateway/web-ui.mjs';
import { ingestSessionSourceDelta, isTerminalBoundaryAccounted, loadSourceCursor, markSourceTerminal } from '../modules/session-logging/ingest.mjs';
import { readVersionedState, writeVersionedStateAtomic } from '../modules/state-contract.mjs';
import { createExternalCachePool, defaultGitRunner, disposeCleanWorktree, verifyWorktreeTrueClean } from '../modules/gateway/worktree-clean-disposal.mjs';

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
  return async (route = {}) => {
    let reply;
    return {
      ok: true,
      providerRegistrationId: route.registrationId || 'mock-provider-reg',
      providerRole: route.role || 'provider',
      providerMachineId: route.machineId || 'machine',
      ...(route.providerVenueId ? { providerVenueId: route.providerVenueId } : {}),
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

describe('Thread custody, worktree disposal & retirement integration', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('[os-boundary] verify and remove a linked worktree without inheriting Git overrides', async t => {
    const root = makeTmp('p84-realgit-');
    const mainDir = join(root, 'main-anchor');
    await defaultGitRunner(['init', '-b', 'main', mainDir]);
    await defaultGitRunner(['-C', mainDir, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', 'commit', '--allow-empty', '-m', 'init']);
    const wtDir = join(root, 'wt-real-1');
    await defaultGitRunner(['-C', mainDir, 'worktree', 'add', '-b', 'feat/real', wtDir, 'main']);
    const gitOverrides = {
      GIT_DIR: join(mainDir, '.git'),
      GIT_WORK_TREE: mainDir,
      GIT_INDEX_FILE: join(root, 'foreign-index'),
      GIT_COMMON_DIR: join(root, 'foreign-common'),
      GIT_OBJECT_DIRECTORY: join(root, 'foreign-objects'),
      GIT_ALTERNATE_OBJECT_DIRECTORIES: join(root, 'foreign-alternates'),
      GIT_PREFIX: 'foreign/',
      GIT_CONFIG_PARAMETERS: 'invalid',
      GIT_CONFIG_COUNT: 'invalid',
    };
    const oldEnv = Object.entries(gitOverrides).map(([key, value]) => {
      const previous = process.env[key];
      process.env[key] = value;
      return [key, previous];
    });
    t.after(() => {
      for (const [key, previous] of oldEnv) {
        if (previous === undefined) delete process.env[key];
        else process.env[key] = previous;
      }
    });
    const clean = await verifyWorktreeTrueClean({ workspaceDir: wtDir, intendedUpstreamRef: 'main' });
    assert.equal(clean.clean, true, clean.reasons.join(', '));
    assert.equal(clean.branch, 'feat/real');
    const res = await disposeCleanWorktree({ repoPath: mainDir, workspaceDir: wtDir, branch: 'feat/real', verification: clean });
    assert.equal(res.disposed, true);
    assert.equal(existsSync(wtDir), false);
    assert.equal(existsSync(mainDir), true);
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

  test('[os-boundary] allocator stops Venue writers and disposes only clean worktrees with upstream coverage', async t => {
    const root = makeTmp('p84-allocator-detach-');
    const mainDir = join(root, 'anchor');
    const hostFenceDir = join(root, 'custody');
    mkdirSync(mainDir);
    const runtimeEvents = [];
    const checkedRefs = [];
    const branches = new Map();
    const options = {
      machineId: 'box-1',
      worktreesRoot: join(root, 'worktrees'),
      hostFenceDir,
      sources: [{ sourceId: 'source-a', path: mainDir, kind: 'worktree-root', baseRef: 'main' }],
      gitRunner: async args => {
        const [cwd, op, sub, refOrTarget, branch, workspace] = args.slice(args.indexOf('-C') + 1);
        let stdout = '';
        if (op === 'worktree' && sub === 'add') {
          mkdirSync(join(workspace, '.git'), { recursive: true });
          branches.set(workspace, branch);
        } else if (op === 'worktree' && sub === 'remove') {
          const held = allocator.resourceFence.listCustody({ state: 'active' }).find(row => row.ownerId === `venue-${basename(refOrTarget)}`);
          assert.ok(held);
          const reservations = readdirSync(hostFenceDir).filter(name => name.endsWith('.lock'))
            .map(name => JSON.parse(readFileSync(join(hostFenceDir, name), 'utf8')));
          assert.ok(reservations.some(row => row.resourceKey === held.resourceKey && row.reservationToken && row.boundaryId));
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
    let allocator = createWorktreeAllocator(options);
    try {
      const clean = await allocator.provision({ sourceId: 'source-a', baseRef: 'feat/old-worktree', intendedUpstreamRef: 'upstream/dev' });
      const dirty = await allocator.provision({ sourceId: 'source-a' });
      writeFileSync(join(dirty.workspace, 'unique.txt'), 'preserve me');
      const detach = venueId => allocator.handleVenueRpc({ op: 'venue.detach', venueId, sessionId: 'sess-1', leaseId: 'lease-1', disposeIfClean: true });
      assert.equal((await detach(dirty.venueId)).disposal.dirtyState, 'dirty');
      assert.equal(existsSync(join(dirty.workspace, 'unique.txt')), true);
      await allocator.disposeAll();
      runtimeEvents.pop();
      allocator = createWorktreeAllocator(options);
      const removed = await allocator.handleVenueRpc({
        op: 'venue.detach', venueId: clean.venueId, sessionId: 'sess-1', leaseId: 'lease-1', disposeIfClean: true,
        workspace: clean.workspace, sourceId: clean.sourceId, branch: clean.branch,
        intendedUpstreamRef: clean.metadata.intendedUpstreamRef,
      });
      assert.equal(removed.disposal.disposed, true);
      assert.deepEqual(checkedRefs, ['refs/heads/main^{commit}..HEAD', 'refs/remotes/upstream/dev^{commit}..HEAD']);
      assert.equal(existsSync(clean.workspace), false);
      assert.deepEqual(await detach(clean.venueId), removed);
      assert.deepEqual(allocator.resourceFence.listCustody({ state: 'active' }), []);
      const restarted = createWorktreeAllocator(options);
      t.after(() => restarted.disposeAll());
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

  test('[os-boundary] a restarted allocator recovers a Blueprint worktree anchor or reports unconfirmed disposal', async t => {
    const root = makeTmp('p84-blueprint-anchor-');
    const anchor = join(root, 'anchor');
    const worktreesRoot = join(root, 'worktrees');
    mkdirSync(anchor);
    const launchVenue = async () => ({ attach: async () => {}, detach: async () => {}, dispose: async () => {},
      status: async () => ({ attachedSessions: [] }) });
    const removed = [];
    const branches = new Map();
    const options = { machineId: 'machine', worktreesRoot, hostFenceDir: join(root, 'host-fence'), launchVenue,
      async gitRunner(args) {
        const [cwd, op, sub, arg, branch, workspace] = args.slice(args.indexOf('-C') + 1);
        if (op === 'worktree' && sub === 'add') {
          assert.equal(cwd, anchor);
          mkdirSync(join(workspace, '.git'), { recursive: true });
          branches.set(workspace, branch);
        } else if (op === 'worktree' && sub === 'remove') {
          assert.equal(cwd, anchor);
          removed.push(arg);
          rmSync(arg, { recursive: true });
        }
        return { status: 0, stdout: op === 'rev-parse' ? (sub === '--symbolic-full-name' ? 'refs/heads/main\n' : 'abc123\n')
          : op === 'symbolic-ref' ? `${branches.get(cwd)}\n` : op === 'rev-list' ? '0\n' : '' };
      },
    };
    const first = createWorktreeAllocator(options);
    t.after(() => first.disposeAll());
    const provision = sourceId => first.provision({
      sourceId, kind: 'worktree-root', repo: 'org/example', path: anchor,
      sourceMetadata: { blueprintManaged: true, defaultBranch: 'main' },
    });
    const [persisted, gateway, unknown] = [await provision('persisted'), await provision('gateway'), await provision('unknown')];
    await first.disposeAll();
    const restarted = createWorktreeAllocator(options);
    t.after(() => restarted.disposeAll());
    const contexts = [
      { ...persisted, machineId: 'machine' },
      { ...gateway, machineId: 'machine', metadata: { ...gateway.metadata, repoAnchor: null } },
    ];
    await restarted.reconcileActiveAttachments({ controlClient: { call: async () => ({
      venues: contexts,
      venueSources: [{ sourceId: 'gateway', machineId: 'machine', kind: 'worktree-root', path: anchor }],
      sessions: [{ sessionId: 'worker', status: 'active' }],
      attachments: contexts.map(({ venueId }) => ({ venueId, sessionId: 'worker', status: 'attached', leaseId: 'lease' })),
    }) } });
    const detach = ({ venueId, sourceId, workspace, repo, branch, metadata }, repoAnchor) => restarted.handleVenueRpc({
      op: 'venue.detach', venueId, sourceId, workspace, repo, branch, intendedUpstreamRef: metadata.intendedUpstreamRef,
      sessionId: 'worker', leaseId: 'lease', disposeIfClean: true, repoAnchor,
    });
    assert.equal((await detach(persisted)).disposal?.disposed, true);
    assert.equal((await detach(gateway)).disposal?.disposed, true);
    const unconfirmed = await detach(unknown);
    assert.equal(unconfirmed.disposal?.disposed, false);
    assert.ok(unconfirmed.disposal.reasons.includes('disposal-unconfirmed:source-anchor-unavailable'));
    assert.equal(existsSync(unknown.workspace), true);
    assert.equal((await detach(unknown, unknown.metadata.repoAnchor)).disposal?.disposed, true);
    assert.deepEqual(removed, [persisted.workspace, gateway.workspace, unknown.workspace]);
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

  test('[os-boundary] cache rejects overlap with the resolved entry in either direction', () => {
    const root = makeTmp('p84-cache-entry-overlap-');
    const cacheRoot = join(root, 'cache');
    const pool = createExternalCachePool({ cacheRoot });
    const put = { trustScope: 'team-a', platform: 'linux', toolchain: 'node22', inputManifestHash: '1234567812345678', payload: 'x' };
    const entry = join(cacheRoot, 'team-a', 'linux', 'node22', put.inputManifestHash);
    mkdirSync(join(entry, 'worktree'), { recursive: true });
    for (const worktreeDir of [dirname(entry), entry, join(entry, 'worktree')]) {
      assert.throws(() => pool.put({ ...put, worktreeDir }), /must not overlap/u);
    }
    const separate = join(root, 'worktree');
    mkdirSync(separate);
    const aliased = join(dirname(entry), '2345678923456789');
    symlinkSync(separate, aliased, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(() => pool.put({ ...put, inputManifestHash: basename(aliased), worktreeDir: separate }), /must not overlap/u);
    assert.equal(existsSync(join(entry, 'artifact.bin')), false);
    assert.equal(existsSync(join(separate, 'artifact.bin')), false);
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

  test('[os-boundary] newer worktree claims block cleanup before either detach RPC reaches the allocator', async t => {
    const statePath = join(makeTmp('p84-claim-schema-'), 'gateway.json');
    const actor = { principal: 'operator', roles: ['admin'] };
    const original = createGatewayStateStore({ statePath });
    original.upsertSession({ sessionId: 'worker', machineId: 'machine', owner: actor.principal });
    original.upsertVenue({ venueId: 'venue', machineId: 'machine', prefix: 'sample', owner: actor.principal,
      metadata: { worktreeAssetId: 'worktree' } });
    const att = original.attachVenue({ sessionId: 'worker', venueId: 'venue', runtimeConfirmed: true });
    const claim = original.upsertClaim({ sessionId: 'worker', resourceId: 'worktree', venueId: 'venue', dirtyState: 'clean' });
    original.close();
    const snapshot = JSON.parse(readFileSync(statePath, 'utf8'));
    snapshot.claims[claim.claimId].schemaVersion = 2;
    writeFileSync(statePath, JSON.stringify(snapshot));
    const store = createGatewayStateStore({ statePath });
    t.after(() => store.close());
    let opened = 0;
    const plane = createControlPlane({ stateStore: store, listLiveProviders: () => [{}],
      openHubStream: async () => { opened++; return { ok: false }; } });
    for (const [op, params] of [['sessions.stop', { sessionId: 'worker' }], ['venues.detach', { attachmentId: att.attachmentId }]]) {
      assert.equal((await plane.dispatch({ op, params: { ...params, disposeIfClean: true } }, actor)).code, 'incompatible-schema');
    }
    assert.equal(opened, 0);
    assert.throws(() => store.recordWorktreeClaimDisposal(claim.claimId, { disposed: true }), { code: 'incompatible-schema' });
    assert.equal(store.getClaim(claim.claimId).status, 'active');
    assert.equal(store.findAttachmentForDetach({ attachmentId: att.attachmentId }).status, 'attached');
  });

  test('[os-boundary] Gateway detach drives allocator verification and settles only the disposed worktree claim', async () => {
    const root = makeTmp('p84-gateway-allocator-disposal-');
    const anchor = join(root, 'anchor');
    mkdirSync(anchor);
    const branches = new Map();
    const allocator = createWorktreeAllocator({
      machineId: 'machine', worktreesRoot: join(root, 'worktrees'), hostFenceDir: join(root, 'host-fence'),
      sources: [{ sourceId: 'source', path: anchor, kind: 'worktree-root', baseRef: 'main' }],
      async gitRunner(args) {
        const [cwd, op, sub, arg, branch, workspace] = args.slice(args.indexOf('-C') + 1);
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

  async function startFixtureVenue(root, {
    beforeSubscribe = async () => {}, beforeClose = async () => {}, execute = async () => {},
    toolNames = ['view'], onToolComplete = () => {}, ...options
  } = {}) {
    const published = [];
    const completions = [];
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
        await beforeSubscribe(this, clients);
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
        if (action.type === 'chat/toolCallComplete') {
          completions.push(action);
          onToolComplete(action);
        }
        if (action.type === 'session/activeClientSet' && action.activeClient.tools.length) {
          published.push(action);
          this.push(action);
        }
      }
    }
    class FakeCopilotClient {
      rpc = { tools: { list: async () => ({ tools: toolNames.map(name => ({ name })) }) } };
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
      isCustodyValid: () => true,
      processBoundary: {
        createSdkConnection: () => ({}), assertSdkEnrolled() {}, getLivePids: () => [],
        async terminateAll() { this.closed = true; },
        verifyStopped() { return { stopped: this.closed === true }; },
      },
      openWorkspaceFiles: () => ({ execute, close() {} }),
      sdkPackages: {
        AhpClient: FakeAhpClient, CopilotClient: FakeCopilotClient,
        RuntimeConnection: { forDefault: () => ({}) }, WebSocketTransport: { connect: async () => ({}) },
      },
      ...options,
    });
    return { venue, clients, completions, published };
  }

  test('[os-boundary] custody revocation fails a live tool call but does not complete a detached call', { timeout: 4_000 }, async () => {
    let held = true;
    const detachedClosing = Promise.withResolvers();
    const finishDetach = Promise.withResolvers();
    const liveClosed = Promise.withResolvers();
    const { venue, clients, completions } = await startFixtureVenue(makeTmp('p84-tool-custody-'), {
      isCustodyValid: () => held,
      execute: () => assert.fail('A revoked or detached call must not execute a tool'),
      async beforeClose(client, all) {
        if (client === all[0]) {
          detachedClosing.resolve();
          await finishDetach.promise;
        } else liveClosed.resolve();
      },
    });
    const request = callId => ({
      type: 'session/inputNeededSet',
      request: {
        kind: 'toolClientExecution', chat: 'chat', turnId: 'turn',
        toolCall: { toolCallId: callId, toolName: 'sample_view', toolInput: '{}' },
      },
    });
    try {
      await venue.attach({ sessionId: 'detached', leaseId: 'lease-detached' });
      await venue.attach({ sessionId: 'live', leaseId: 'lease-live' });
      const detaching = venue.detach({ sessionId: 'detached', leaseId: 'lease-detached' });
      await detachedClosing.promise;
      held = false;
      clients[0].push(request('detached-call'));
      await new Promise(resolve => setImmediate(resolve));
      assert.deepEqual(completions, []);
      clients[1].push(request('live-call'));
      await liveClosed.promise;
      assert.equal(venue.processBoundary.closed, true);
      assert.deepEqual(completions.map(({ toolCallId, result }) => [toolCallId, result.success]), [['live-call', false]]);
      assert.match(completions[0].result.error.message, /custody.*revoked/u);
      finishDetach.resolve();
      await detaching;
    } finally {
      finishDetach.resolve();
      await venue.dispose();
    }
  });

  test('queued edits recheck custody and attachment before starting', async t => {
    for (const reason of ['custody revoked', 'attachment detached']) {
      await t.test(`[os-boundary] ${reason} while a same-file edit is queued`, { timeout: 4_000 }, async () => {
        const root = makeTmp('p84-queued-edit-');
        const file = join(root, 'worktree', 'sample.txt');
        const firstStarted = Promise.withResolvers();
        const releaseFirst = Promise.withResolvers();
        const secondQueued = Promise.withResolvers();
        const secondCompleted = Promise.withResolvers();
        const attachmentClosing = Promise.withResolvers();
        const starts = [];
        let held = true;
        const { venue, clients } = await startFixtureVenue(root, {
          toolNames: ['edit'], isCustodyValid: () => held,
          beforeClose: () => attachmentClosing.resolve(),
          onToolComplete(action) {
            if (action.toolCallId === 'second') secondCompleted.resolve(action.result);
          },
          openWorkspaceFiles(workspace) {
            const dispatch = createWorkspaceFileDispatcher(workspace, async (_name, [filename], args) => {
              starts.push(args.new_str);
              writeFileSync(join(workspace, filename), args.new_str);
              if (args.new_str === 'first') {
                firstStarted.resolve();
                await releaseFirst.promise;
              }
              return 'Edited file';
            });
            return {
              execute(...args) {
                const pending = dispatch(...args);
                if (args[1].new_str === 'second') secondQueued.resolve();
                return pending;
              },
              close() {},
            };
          },
        });
        const attachment = { sessionId: 'live', leaseId: 'lease-live' };
        const edit = (callId, old_str) => clients[0].push({
          type: 'session/inputNeededSet',
          request: {
            kind: 'toolClientExecution', chat: 'chat', turnId: 'turn',
            toolCall: { toolCallId: callId, toolName: 'sample_edit', toolInput: { path: 'sample.txt', old_str, new_str: callId } },
          },
        });
        try {
          writeFileSync(file, 'original');
          await venue.attach(attachment);
          edit('first', 'original');
          await firstStarted.promise;
          edit('second', 'first');
          await secondQueued.promise;
          assert.deepEqual(starts, ['first']);
          let detaching;
          if (reason === 'custody revoked') held = false;
          else detaching = venue.detach(attachment);
          releaseFirst.resolve();
          const failure = await secondCompleted.promise;
          assert.equal(failure.success, false);
          assert.match(failure.error.message, reason === 'custody revoked' ? /custody.*revoked/u : /admissions are closed/u);
          await attachmentClosing.promise;
          await detaching;
          if (reason === 'custody revoked') assert.equal(venue.processBoundary.closed, true);
          assert.deepEqual(starts, ['first']);
          assert.equal(readFileSync(file, 'utf8'), 'first');
        } finally {
          releaseFirst.resolve();
          await venue.dispose();
        }
      });
    }
  });

  test('[os-boundary] Venue disposal drains both active and already-detaching file tools before terminating', { timeout: 4_000 }, async () => {
    const activeStarted = Promise.withResolvers();
    const detachingStarted = Promise.withResolvers();
    const releaseActive = Promise.withResolvers();
    const releaseDetaching = Promise.withResolvers();
    const activeCompleted = Promise.withResolvers();
    const detachStarted = Promise.withResolvers();
    const { venue, clients } = await startFixtureVenue(makeTmp('p84-dispose-tool-drain-'), {
      async execute(_name, { path }) {
        if (path === 'active.txt') {
          activeStarted.resolve();
          await releaseActive.promise;
        } else {
          detachingStarted.resolve();
          await releaseDetaching.promise;
        }
        return 'Done';
      },
      beforeClose(client, all) {
        if (client === all[1]) detachStarted.resolve();
      },
      onToolComplete(action) {
        if (action.toolCallId === 'active.txt') activeCompleted.resolve();
      },
    });
    const active = { sessionId: 'active', leaseId: 'lease-active' };
    const detaching = { sessionId: 'detaching', leaseId: 'lease-detaching' };
    let detachWork;
    let disposal;
    try {
      await venue.attach(active);
      await venue.attach(detaching);
      for (const [index, path] of ['active.txt', 'detaching.txt'].entries()) {
        clients[index].push({
          type: 'session/inputNeededSet',
          request: {
            kind: 'toolClientExecution', chat: 'chat', turnId: 'turn',
            toolCall: { toolCallId: path, toolName: 'sample_view', toolInput: { path } },
          },
        });
      }
      await Promise.all([activeStarted.promise, detachingStarted.promise]);
      detachWork = venue.detach(detaching);
      await detachStarted.promise;
      disposal = venue.dispose({ drainTimeoutMs: 2000 });
      await new Promise(resolve => setImmediate(resolve));
      assert.notEqual(venue.processBoundary.closed, true);
      releaseActive.resolve();
      await activeCompleted.promise;
      assert.notEqual(venue.processBoundary.closed, true, 'the detaching tool is still running');
      releaseDetaching.resolve();
      await disposal;
      assert.equal(venue.processBoundary.closed, true);
    } finally {
      releaseActive.resolve();
      releaseDetaching.resolve();
      await Promise.all([detachWork, disposal || venue.dispose()]);
    }
  });

  test('[os-boundary] Venue disposal terminates a file tool that exceeds its drain timeout', { timeout: 4_000 }, async () => {
    const started = Promise.withResolvers();
    const finished = Promise.withResolvers();
    const { venue, clients } = await startFixtureVenue(makeTmp('p84-dispose-tool-timeout-'), {
      async execute() {
        started.resolve();
        await finished.promise;
        return 'Stopped';
      },
    });
    const boundary = venue.processBoundary;
    const terminate = boundary.terminateAll.bind(boundary);
    boundary.terminateAll = async () => {
      await terminate();
      finished.resolve();
    };
    let disposal;
    try {
      await venue.attach({ sessionId: 'worker', leaseId: 'lease-worker' });
      clients[0].push({
        type: 'session/inputNeededSet',
        request: {
          kind: 'toolClientExecution', chat: 'chat', turnId: 'turn',
          toolCall: { toolCallId: 'held', toolName: 'sample_view', toolInput: { path: 'note.txt' } },
        },
      });
      await started.promise;
      disposal = venue.dispose({ drainTimeoutMs: 150 });
      await new Promise(resolve => setImmediate(resolve));
      assert.notEqual(boundary.closed, true);
      await disposal;
      assert.equal(boundary.closed, true);
    } finally {
      finished.resolve();
      await (disposal || venue.dispose());
    }
  });

  test('[os-boundary] duplicate detach waits for the old subscription without blocking a replacement lease', { timeout: 4_000 }, async () => {
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    let closeCount = 0;
    const { venue } = await startFixtureVenue(makeTmp('p84-repeat-detach-'), {
      beforeClose: async (client, all) => {
        if (client !== all[0]) return;
        closeCount++;
        entered.resolve();
        await release.promise;
      },
    });
    const request = { sessionId: 'worker', leaseId: 'lease-old' };
    const pending = [];
    try {
      await venue.attach(request);
      pending.push(venue.detach(request));
      await entered.promise;
      assert.equal(venue.verifyQuiescent(), false);
      const duplicate = venue.detach(request);
      pending.push(duplicate);
      assert.equal(await Promise.race([duplicate.then(() => 'detached'), new Promise(resolveNext => setImmediate(resolveNext))]), undefined);
      const replacement = { ...request, leaseId: 'lease-new', prefix: 'replacement' };
      await venue.attach(replacement);
      assert.deepEqual((await venue.status()).attachedSessions, ['worker']);
      release.resolve();
      await Promise.all(pending);
      assert.equal(closeCount, 1);
      assert.deepEqual((await venue.status()).attachedSessions, ['worker']);
      assert.equal(venue.verifyQuiescent(), false);
      await venue.detach(replacement);
      assert.equal(venue.verifyQuiescent(), true);
    } finally {
      release.resolve();
      await Promise.allSettled(pending);
      await venue.dispose();
    }
  });

  test('[os-boundary] detach waits for a superseded attach to close its subscription', { timeout: 4_000 }, async () => {
    const subscribing = Promise.withResolvers();
    const subscribed = Promise.withResolvers();
    const cleaningUp = Promise.withResolvers();
    const cleanedUp = Promise.withResolvers();
    const { venue, published } = await startFixtureVenue(makeTmp('p84-superseded-attach-'), {
      beforeSubscribe: async (client, all) => {
        if (client !== all[0]) return;
        subscribing.resolve();
        await subscribed.promise;
      },
      beforeClose: async (client, all) => {
        if (client !== all[0]) return;
        cleaningUp.resolve();
        await cleanedUp.promise;
      },
    });
    const request = { sessionId: 'worker', leaseId: 'lease-old' };
    const first = assert.rejects(venue.attach(request), { code: 'venue-attach-revoked' });
    let detach;
    try {
      await subscribing.promise;
      await venue.attach({ ...request, leaseId: 'lease-new', prefix: 'replacement' });
      subscribed.resolve();
      await cleaningUp.promise;
      detach = venue.detach(request);
      assert.equal(await Promise.race([detach.then(() => 'detached'), new Promise(resolveNext => setImmediate(resolveNext))]), undefined);
      cleanedUp.resolve();
      await Promise.all([first, detach]);
      assert.deepEqual(published.map(action => action.activeClient.tools[0].name), ['replacement_view']);
      assert.deepEqual((await venue.status()).attachedSessions, ['worker']);
    } finally {
      subscribed.resolve();
      cleanedUp.resolve();
      await Promise.allSettled([first, detach]);
      await venue.dispose();
    }
  });

  test('[os-boundary] revocation eviction rejects old Gateway leases but accepts newly issued leases', { timeout: 4_000 }, async t => {
    const { venue, published } = await startFixtureVenue(makeTmp('p84-lease-floor-'), { maxRevokedLeases: 2 });
    const store = createGatewayStateStore();
    t.after(() => store.close());
    store.upsertVenue({ venueId: venue.venueId, machineId: 'machine', prefix: 'sample' });
    const issue = sessionId => {
      store.upsertSession({ sessionId, machineId: 'machine' });
      return store.attachVenue({ sessionId, venueId: venue.venueId, runtimeConfirmed: true });
    };
    try {
      let old;
      for (const sid of ['worker-old', 'worker-two', 'worker-three']) {
        const req = issue(sid);
        old ??= req;
        await venue.attach(req);
        await venue.detach(req);
        store.detachVenue({ attachmentId: req.attachmentId, cleanupConfirmed: true });
      }
      const expiresAt = new Date(Date.now() + 60_000).toISOString();
      assert.equal((await venue.reconcileAttachment({ ...old, expiresAt })).reconnecting, false);
      await assert.rejects(venue.attach({ ...old, sessionId: 'different-worker', expiresAt }), { code: 'venue-attach-revoked' });
      await venue.attach({ ...issue('replacement'), expiresAt });
      assert.deepEqual((await venue.status()).attachedSessions, ['replacement']);
      assert.equal(published.length, 4);
    } finally {
      await venue.dispose();
    }
  });

  for (const [kind, leaseId] of [
    ['sequenced', sequence => `vlease-1-${sequence}-abcdef123456`],
    ['legacy', sequence => `legacy-${sequence}`],
  ]) {
    test(`[os-boundary] venue revocation eviction preserves a live ${kind} lease`, { timeout: 4_000 }, async () => {
      const { venue } = await startFixtureVenue(makeTmp('p84-venue-live-lease-'), { maxRevokedLeases: 2 });
      try {
        const request = sequence => ({ sessionId: `worker-${sequence}`, leaseId: leaseId(sequence) });
        const live = request(1);
        const first = await venue.attach(live);
        for (const sequence of [2, 3, 4]) {
          const other = request(sequence);
          await venue.attach(other);
          await venue.detach(other);
        }

        const duplicate = await venue.attach(live);
        assert.equal(duplicate.deduplicated, true);
        assert.equal(duplicate.clientId, first.clientId);
        const reconnected = await venue.reconcileAttachment(live);
        assert.equal(reconnected.connected, true);
        assert.notEqual(reconnected.clientId, first.clientId);
        assert.equal((await venue.status()).connectivity[live.sessionId].reconnectCount, 1);
        for (const sequence of [2, 3, 4]) {
          await assert.rejects(venue.attach(request(sequence)), { code: 'venue-attach-revoked' });
        }
        await assert.rejects(venue.attach({ ...live, sessionId: 'other-worker' }), { code: 'venue-attach-revoked' });
        await venue.detach(live);
        await assert.rejects(venue.attach(live), { code: 'venue-attach-revoked' });
      } finally {
        await venue.dispose();
      }
    });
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

  test('[os-boundary] the Hub timer retires work only after Venue detach and Host continuation drain', { timeout: 4_000 }, async t => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    const root = makeTmp('p84-hub-host-retirement-');
    const store = createGatewayStateStore();
    const agenda = openAgendaScheduler(':memory:');
    const actor = { principal: 'operator', machineId: 'machine', roles: ['admin'] };
    const hub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({ token: actor }), stateStore: store, agendaScheduler: agenda, heartbeatTimeoutMs: 15_000,
    });
    const listeners = new Map();
    const queuedTurn = Promise.withResolvers();
    const closedSession = Promise.withResolvers();
    const disconnected = new Set();
    const setAgendaClaim = dirtyState => store.upsertClaim({ sessionId: 'worker-agenda', resourceId: 'worktree', dirtyState });
    let dirtyDuringAgendaClose = false;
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
        sessionLogging: { spoolDir: undefined },
        loadSdkPackages: async () => ({
          defineTool: (_name, definition) => definition,
          RuntimeConnection: { forDefault: () => ({}) },
          CopilotClient: class {
            async start() {}
            async stop() {}
            startAhpHost() { return { url: 'ws://127.0.0.1:1', publishSession: async () => ({}) }; }
            async createSession({ sessionId }) {
              if (sessionId === 'worker') return worker;
              return { sessionId, on() { return () => {}; }, async disconnect() {
                disconnected.add(sessionId);
                if (sessionId === 'worker-agenda' && dirtyDuringAgendaClose) setAgendaClaim('dirty');
              },
                async destroy() { assert.fail('Close must not destroy the cached session'); } };
            }
            async resumeSession(sessionId) { return this.createSession({ sessionId }); }
          },
        }),
      });
      control = createGatewayControlClient({ connector });
      await control.call('sessions.instantiate', { sessionId: 'worker', hostId: 'host' });
      store.upsertVenue({ venueId: 'venue', machineId: 'machine', prefix: 'sample' });
      const attachment = store.attachVenue({ sessionId: 'worker', venueId: 'venue', runtimeConfirmed: true });
      for (const listener of [...listeners.get('session.idle')]) listener();
      schedulePostIdleContinuation({ session: worker, sessionId: 'worker', prompt: 'Continue', dispatchTurn: () => queuedTurn.resolve(), pendingMap: host.pendingContinuations });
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
      for (const sessionId of ['worker-ttl', 'worker-close']) {
        await control.call('sessions.instantiate', { sessionId, hostId: 'host' });
        const sourceDir = join(root, 'host', 'session-state', sessionId);
        const logPath = join(sourceDir, 'events.jsonl');
        const content = '{"type":"session.idle"}\n';
        mkdirSync(sourceDir, { recursive: true });
        writeFileSync(logPath, content);
        if (sessionId === 'worker-ttl') {
          store.updateSessionStatus(sessionId, { status: 'suspended', metadata: { suspensionExpiresAt: '2000-01-01T00:00:00.000Z' } });
          assert.equal((await control.call('sessions.retireIdle', { sessionId })).retired, true);
        } else {
          assert.equal((await control.call('sessions.close', { sessionId })).hostClosed, true);
        }
        assert.equal(disconnected.has(sessionId), true);
        assert.equal(readFileSync(logPath, 'utf8'), content);
        assert.equal(store.getSession(sessionId).metadata.terminalBoundary?.terminalPosition, Buffer.byteLength(content));
      }
      await t.test('[os-boundary] Agenda close records a log boundary without reclaiming preserved state', async () => {
        const sessionId = 'worker-agenda';
        const itemId = 'retire-worker';
        await control.call('sessions.instantiate', { sessionId, hostId: 'host' });
        const sourceDir = join(root, 'host', 'session-state', sessionId);
        const spoolDir = join(root, 'host', 'session-logging', 'spool');
        const sourcePath = join(sourceDir, 'events.jsonl');
        const content = '{"type":"session.idle"}\n';
        mkdirSync(sourceDir, { recursive: true });
        writeFileSync(sourcePath, content);
        agenda.admitAgendaItem({ itemId, threadId: 'agenda-thread' });
        const { dispatched } = await control.call('agenda.dispatchNext', { availableWorkerIds: [sessionId] });
        assert.equal(dispatched.item.workerId, sessionId);
        const completion = { itemId, workerId: sessionId, assignmentId: dispatched.item.assignmentId };
        const check = endPosition => control.call('sessions.checkStateReclamation', {
          sessionId, accounting: { gatewayReceipt: {
            sourceId: sessionId, scopeKey: 'default', sourceGeneration: 1, startPosition: 0, endPosition,
          } },
        });

        setAgendaClaim('clean');
        dirtyDuringAgendaClose = true;
        await assert.rejects(control.call('agenda.complete', completion), { code: 'requires-settlement' });
        assert.equal(store.getSession(sessionId).status, 'suspended');
        assert.equal(loadSourceCursor(spoolDir, sessionId).terminalPosition, Buffer.byteLength(content));
        assert.equal((await check(Buffer.byteLength(content))).reason, 'session-not-closed');

        dirtyDuringAgendaClose = false;
        await control.call('sessions.resume', { sessionId, recoverForSettlement: true });
        assert.equal(store.getSession(sessionId).metadata.terminalBoundary ?? null, null);
        assert.equal(loadSourceCursor(spoolDir, sessionId).terminalPosition, null);
        const finalContent = content.repeat(2);
        writeFileSync(sourcePath, finalContent);
        setAgendaClaim('clean');

        await control.call('sessions.stop', { sessionId, agendaAction: true });
        assert.equal(loadSourceCursor(spoolDir, sessionId).terminalPosition, null);
        const closed = await control.call('sessions.close', { sessionId, agendaAction: true });
        assert.equal(closed.agendaItem.status, 'canceled');

        assert.equal(readFileSync(sourcePath, 'utf8'), finalContent);
        assert.equal(store.getSession(sessionId).metadata.terminalBoundary?.terminalPosition, Buffer.byteLength(finalContent));
        assert.equal((await check(Buffer.byteLength(content))).reclaimable, false);
        assert.equal((await check(Buffer.byteLength(finalContent))).reason, 'gateway-receipt-covered');
      });
    } finally {
      control?.close();
      await host?.dispose();
      await connector?.close();
      await hub.close();
      agenda.close();
    }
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
