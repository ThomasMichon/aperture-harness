import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { main as chamberCliMain, resolveChamberGatewayAuth } from '../modules/chamber/cli.mjs';
import { ChamberClientError, createChamberClient } from '../modules/chamber/client.mjs';
import { parseGitRemoteSlug, probeWorkspaceRoot } from '../modules/chamber/probe.mjs';
import {
  CHAMBER_SCHEMA_VERSION, buildChamberContainerSpec, buildWorkspaceContainerSpec,
  extractRelativePathWithinRoot, loadChamberConfig, resolveRepoAccount, validateChamberConfig,
} from '../modules/chamber/protocol.mjs';
import { createChamberSatellite } from '../modules/chamber/satellite.mjs';
import { computeServiceConfigHash } from '../modules/containers/manager.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../modules/gateway/connector.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURES_DIR = join(REPO_ROOT, 'fixtures', 'state-compat');

async function captureConsoleLog(fn) {
  const orig = console.log;
  const lines = [];
  console.log = (...args) => lines.push(args.join(' '));
  try { await fn(); }
  finally { console.log = orig; }
  return lines.join('\n');
}

function runGitSync(cwd, args) {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@example.com',
      GIT_COMMITTER_NAME: 'Test Author',
      GIT_COMMITTER_EMAIL: 'author@example.com',
      GIT_TERMINAL_PROMPT: '0',
    },
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed (${res.status}): ${res.stderr || res.stdout}`);
  }
  return res.stdout.trim();
}

describe('chamber satellite: config contracts, per-repo account scoping, remote parsing & container specs', () => {
  test('N-1, N+1, and breaking v2 config fixtures uphold the cross-release state contract', () => {
    const legacy = loadChamberConfig(join(FIXTURES_DIR, 'n-minus-1-legacy-chamber.json'));
    assert.equal(legacy.schemaVersion, CHAMBER_SCHEMA_VERSION);
    assert.equal(legacy.machineId, 'workstation-a');
    assert.equal(legacy.roots.length, 1);

    const future = loadChamberConfig(join(FIXTURES_DIR, 'n-plus-1-future-chamber.json'));
    assert.equal(future.schemaVersion, 1);
    assert.equal(future.generation, 3);
    assert.deepEqual(future.futureTopLevelFeature, { sandboxProfile: 'strict' });
    assert.equal(future.roots[0].futureWatchMode, 'inotify');
    assert.equal(future.repoAccounts['example-org/demo-repo'].futureSigningMode, 'ssh');

    assert.throws(
      () => loadChamberConfig(join(FIXTURES_DIR, 'breaking-v2-chamber.json')),
      /Unsupported schemaVersion 2/,
    );
    assert.throws(() => validateChamberConfig({}), /machineId/);
  });

  test('resolveRepoAccount matches exact owner/repo > owner/* > * deterministically', () => {
    const accounts = {
      '*': { account: 'personal-default', mergePolicy: 'pr-only' },
      'example-org/*': { account: 'org-default', mergePolicy: 'squash' },
      'example-org/special-repo': { account: 'special-acct', mergePolicy: 'merge' },
    };
    assert.equal(resolveRepoAccount('example-org/special-repo', accounts).account, 'special-acct');
    assert.equal(resolveRepoAccount('EXAMPLE-ORG/other-repo', accounts).account, 'org-default');
    assert.equal(resolveRepoAccount('unrelated/repo', accounts).account, 'personal-default');
    assert.equal(resolveRepoAccount('unrelated/repo', { 'example-org/*': { account: 'org-only' } }), null);
  });

  test('parseGitRemoteSlug normalizes HTTPS/SSH remotes while stripping embedded credentials', () => {
    assert.deepEqual(parseGitRemoteSlug('https://user:secret-pass@example.com/example-org/demo.git'), {
      host: 'example.com',
      slug: 'example-org/demo',
    });
    assert.deepEqual(parseGitRemoteSlug('git@example.com:example-org/demo.git'), {
      host: 'example.com',
      slug: 'example-org/demo',
    });
    assert.deepEqual(parseGitRemoteSlug('ssh://git@example.org/team/app'), {
      host: 'example.org',
      slug: 'team/app',
    });

    // Relative path extraction preserves Windows directory case (for Linux container mounts) and POSIX '/' root.
    assert.equal(extractRelativePathWithinRoot('C:\\Worktrees\\MyRepo\\Sub', 'C:\\Worktrees'), 'MyRepo/Sub');
    assert.equal(extractRelativePathWithinRoot('/srv/wt', '/'), 'srv/wt');
  });

  test('buildChamberContainerSpec & buildWorkspaceContainerSpec produce Container Manager-compatible rootless Podman specs', async () => {
    const satSpec = buildChamberContainerSpec({
      name: 'aperture-chamber-a',
      image: 'ghcr.io/example/aperture-chamber@sha256:0123456789abcdef',
      hostConfigDir: '/srv/aperture/chamber-cfg',
      hostTokenDir: '/srv/aperture/chamber-auth',
      hostVaultRuntimeDir: '/run/user/1000/aperture-vault',
      roots: [{ hostPath: '/srv/worktrees', containerPath: '/workspaces/worktrees', readOnly: false }],
      containerId: 'chamber-a-01',
    });
    assert.equal(satSpec.keepId, true);
    assert.equal(satSpec.readOnly, true);
    assert.equal(satSpec.mounts[0].target, '/etc/aperture-chamber');
    assert.equal(satSpec.mounts[0].readOnly, true);
    assert.equal(satSpec.mounts[2].target, '/run/aperture-chamber-auth');
    assert.equal(satSpec.mounts[2].readOnly, true);
    assert.equal(computeServiceConfigHash(satSpec).length, 16);

    const wsSpec = buildWorkspaceContainerSpec({
      workspaceId: 'ws-demo-1',
      image: 'ghcr.io/example/chamber-workspace@sha256:fedcba9876543210',
      hostPath: '/srv/worktrees/wt-1',
      gitCommonDir: '/srv/repos/demo/.git',
      network: 'none',
      hostVaultRuntimeDir: '/run/user/1000/aperture-vault',
    });
    assert.equal(wsSpec.keepId, true);
    assert.equal(wsSpec.readOnly, true);
    assert.equal(wsSpec.network, 'none');
    assert.equal(wsSpec.mounts.length, 3);
    assert.equal(wsSpec.mounts[0].target, '/workspace');
    assert.equal(wsSpec.mounts[1].source, '/srv/repos/demo/.git');
    assert.equal(computeServiceConfigHash(wsSpec).length, 16);

    // Containerfile separates ENTRYPOINT from CMD and serve rejects duplicate --config.
    const cf = readFileSync(join(REPO_ROOT, 'modules', 'chamber', 'Containerfile'), 'utf8');
    assert.match(cf, /^ENTRYPOINT \["node", "\/app\/modules\/chamber\/cli\.mjs"\]$/mu);
    assert.match(cf, /^CMD \["serve", "--config", "\/etc\/aperture-chamber\/chamber\.json"\]$/mu);
    await assert.rejects(
      () => chamberCliMain(['serve', '--config', '/a.json', '--config', '/b.json']),
      /Duplicate --config/,
    );
  });

  test('resolveChamberGatewayAuth reads token-file on demand with bearer scheme', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'aperture-chamber-auth-'));
    try {
      const cfgPath = join(tmp, 'chamber.json');
      const tokPath = join(tmp, 'token');
      writeFileSync(tokPath, 'tok-chamber-99\n');
      assert.deepEqual(
        await resolveChamberGatewayAuth(cfgPath, { kind: 'token-file', tokenFile: 'token' }),
        { scheme: 'bearer', token: 'tok-chamber-99' },
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('chamber satellite: end-to-end probe, Gateway leases, isolated exec, PR lifecycle, and drain', () => {
  let workDir;
  let rootsDir;
  let repoDir;
  let wtDir;
  let outsideDir;
  let stateStore;
  let hub;
  let wsUrl;

  before(async () => {
    workDir = mkdtempSync(join(tmpdir(), 'aperture-chamber-e2e-'));
    rootsDir = join(workDir, 'roots');
    repoDir = join(rootsDir, 'demo-repo');
    wtDir = join(rootsDir, 'demo-wt-feat');
    outsideDir = join(workDir, 'outside-secret-dir');
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    // Create a real local Git repo + linked Git worktree on a feature branch.
    runGitSync(repoDir, ['init', '-b', 'main']);
    runGitSync(repoDir, ['remote', 'add', 'origin', 'https://github.com/example-org/demo-repo.git']);
    writeFileSync(join(repoDir, 'README.md'), '# Demo\n');
    runGitSync(repoDir, ['add', 'README.md']);
    runGitSync(repoDir, ['commit', '-m', 'Initial commit']);
    runGitSync(repoDir, ['worktree', 'add', '-b', 'feat/chamber-test', wtDir]);

    stateStore = createGatewayStateStore();
    const verifyAuth = createStaticTokenVerifier({
      'tok-alice': { principal: 'alice', roles: ['user'] },
      'tok-bob': { principal: 'bob', roles: ['user'] },
      'tok-admin': { principal: 'ops-admin', roles: ['admin'] },
      'tok-chamber': { principal: 'chamber-a', roles: ['admin'] },
    });
    hub = createGatewayHub({
      verifyAuth,
      stateStore,
      hubMachineId: 'gw-hub',
      closeStateStore: true,
    });
    const addr = await hub.listen(0, '127.0.0.1');
    wsUrl = `ws://127.0.0.1:${addr.port}/gw`;
  });

  after(async () => {
    await hub.close();
    rmSync(workDir, { recursive: true, force: true });
  });

  async function connectAs(machineId, token, pipePath = null) {
    const conn = createGatewayConnector({
      machineId,
      endpoints: [wsUrl],
      auth: { scheme: 'bearer', token },
      pipePath,
    });
    await conn.start();
    return conn;
  }

  test('[os-boundary] stateless Git probe reconciles real repo & linked worktree into Gateway assets while preserving leases & owner', async () => {
    const { observed, truncated } = await probeWorkspaceRoot({ hostPath: rootsDir });
    assert.equal(truncated, false);
    assert.equal(observed.length, 2);
    const byBranch = Object.fromEntries(observed.map(o => [o.branch, o]));
    assert.equal(byBranch['main'].repo, 'example-org/demo-repo');
    assert.equal(byBranch['main'].kind, 'repo');
    assert.equal(byBranch['feat/chamber-test'].kind, 'worktree');
    assert.equal(byBranch['feat/chamber-test'].metadata.isLinkedWorktree, true);
    assert.ok(byBranch['feat/chamber-test'].metadata.gitCommonDir, 'Linked worktree probe must expose gitCommonDir for container mounts');

    const satConn = await connectAs('ws-probe', 'tok-chamber');
    const sat = createChamberSatellite({
      machineId: 'ws-probe',
      connector: satConn,
      roots: [{ id: 'wt-root', hostPath: rootsDir, kind: 'worktree' }],
      repoAccounts: {
        'example-org/demo-repo': {
          account: 'alice-work',
          gitUserName: 'Alice Example',
          gitUserEmail: 'alice@example.com',
          mergePolicy: 'squash',
        },
      },
    });
    await sat.start();

    const aliceConn = await connectAs('desk-probe-alice', 'tok-alice');
    const bobConn = await connectAs('desk-probe-bob', 'tok-bob');
    const adminConn = await connectAs('desk-probe-admin', 'tok-admin');
    const alice = createChamberClient({ connector: aliceConn, machineId: 'ws-probe' });
    const bob = createChamberClient({ connector: bobConn, machineId: 'ws-probe' });
    const admin = createChamberClient({ connector: adminConn, machineId: 'ws-probe' });

    try {
      // Non-admin probe MUST be refused (prevents cross-principal asset destruction / lease exfiltration).
      await assert.rejects(
        () => bob.probeAssets({ maxItems: 0 }),
        err => err instanceof ChamberClientError && err.code === 'forbidden',
      );
      // Invalid maxItems=0 rejected even for admin.
      await assert.rejects(
        () => admin.probeAssets({ maxItems: 0 }),
        err => err instanceof ChamberClientError && err.code === 'invalid-input',
      );

      // Truncated first probe (maxItems: 1) honors admin defaultOwner ('alice') on newly discovered asset!
      const truncProbe = await admin.probeAssets({ maxItems: 1, defaultOwner: 'alice' });
      assert.equal(truncProbe.results[0].truncated, true);
      assert.equal(truncProbe.results[0].reconciled.skippedMissingSweep, true);
      const firstCreatedId = truncProbe.results[0].reconciled.upserted[0];
      assert.equal(stateStore.getAsset(firstCreatedId).owner, 'alice');

      const probeRes = await admin.probeAssets({ defaultOwner: 'alice' });
      assert.equal(probeRes.rootsProbed, 1);
      assert.equal(probeRes.results[0].observedCount, 2);

      const assets = await alice.listAssets();
      assert.equal(assets.length, 2);
      assert.ok(assets.every(a => a.status === 'active'));
      const wtAsset = assets.find(a => a.branch === 'feat/chamber-test');
      assert.ok(wtAsset);
      assert.equal(wtAsset.repoAccount.account, 'alice-work');

      // assets.list cannot be tricked into listing another machine's assets via filter.machineId!
      stateStore.upsertAsset({ machineId: 'ws-other-box', path: '/srv/other', kind: 'repo', owner: 'alice' });
      const scopedList = await alice.listAssets({ machineId: 'ws-other-box' });
      assert.ok(scopedList.every(a => a.machineId === 'ws-probe'));

      // Acquire exclusive Gateway asset lease -> neither another caller NOR the same caller can double-acquire!
      const acq = await alice.acquireWorkspace({ assetId: wtAsset.assetId, workspaceId: 'ws-feat-1', purpose: 'build-and-test' });
      assert.equal(acq.workspace.workspaceId, 'ws-feat-1');
      assert.equal(acq.workspace.repoAccount.account, 'alice-work');
      assert.equal(acq.workspace.containerSpec.mounts[0].source, wtAsset.path);
      assert.ok(acq.workspace.containerSpec.mounts.length >= 2, 'Linked worktree containerSpec must mount gitCommonDir');

      // Without execRunner and without policy.allowHostExec, workspaces.exec fails closed!
      await assert.rejects(
        () => alice.exec('ws-feat-1', 'git', { args: ['status'] }),
        err => err instanceof ChamberClientError && err.code === 'isolated-runner-required',
      );

      await assert.rejects(
        () => alice.acquireWorkspace({ assetId: wtAsset.assetId, workspaceId: 'ws-feat-dup' }),
        err => err instanceof ChamberClientError && err.code === 'lease-conflict',
      );
      await assert.rejects(
        () => admin.acquireWorkspace({ assetId: wtAsset.assetId, workspaceId: 'ws-steal' }),
        err => err instanceof ChamberClientError && err.code === 'lease-conflict',
      );

      // Re-probing while leased preserves Gateway owner & live lease!
      await admin.probeAssets({ defaultOwner: 'alice' });
      const afterReprobe = stateStore.getAsset(wtAsset.assetId);
      assert.equal(afterReprobe.owner, 'alice');
      assert.equal(afterReprobe.lease.leaseId, acq.lease.leaseId);

      // Bob cannot see, exec in, or release Alice's workspace.
      assert.equal((await bob.listWorkspaces()).length, 0);
      await assert.rejects(
        () => bob.releaseWorkspace('ws-feat-1'),
        err => err instanceof ChamberClientError && err.code === 'forbidden',
      );

      // Asset outside configured Chamber roots MUST be refused!
      const outsideAsset = stateStore.upsertAsset({
        machineId: 'ws-probe',
        path: outsideDir,
        kind: 'repo',
        owner: 'alice',
      });
      await assert.rejects(
        () => alice.acquireWorkspace({ assetId: outsideAsset.assetId }),
        err => err instanceof ChamberClientError && err.code === 'root-not-allowed',
      );

      await alice.releaseWorkspace('ws-feat-1');
      assert.equal(stateStore.getAsset(wtAsset.assetId).lease, null);
      // Duplicate release by the same owner replays cleanly instead of workspace-not-found!
      const dupRel = await alice.releaseWorkspace('ws-feat-1');
      assert.equal(dupRel.alreadyReleased, true);
    } finally {
      alice.close(); bob.close(); admin.close();
      await sat.drain({ graceMs: 500 });
      await aliceConn.close(); await bobConn.close(); await adminConn.close(); await satConn.close();
    }
  });

  test('[os-boundary] workspace exec enforces clean sanitized env, per-repo Git identity, allowedCommands, concurrency guard, and PR lifecycle', async () => {
    const publishedCalls = [];
    const satConn = await connectAs('ws-exec', 'tok-chamber');
    const sat = createChamberSatellite({
      machineId: 'ws-exec',
      connector: satConn,
      roots: [{ id: 'wt-root', hostPath: rootsDir, kind: 'worktree' }],
      repoAccounts: {
        'example-org/demo-repo': {
          account: 'alice-work',
          vaultBindingId: 'gh-work',
          gitUserName: 'Alice Scoped',
          gitUserEmail: 'alice-scoped@example.com',
          mergePolicy: 'squash',
        },
      },
      workspaceDefaults: {
        allowedCommands: [process.execPath, 'node', 'git'],
        maxWorkspaces: 2,
      },
      policy: { allowHostExec: true },
      async prPublisher(ctx) {
        publishedCalls.push(ctx);
        return { url: 'https://github.com/example-org/demo-repo/pull/42', number: 42 };
      },
    });
    await sat.start();

    const aliceConn = await connectAs('desk-exec-alice', 'tok-alice');
    const adminConn = await connectAs('desk-exec-admin', 'tok-admin');
    const alice = createChamberClient({ connector: aliceConn, machineId: 'ws-exec' });
    const admin = createChamberClient({ connector: adminConn, machineId: 'ws-exec' });

    const prevSecret = process.env.APERTURE_CHAMBER_TEST_SECRET;
    process.env.APERTURE_CHAMBER_TEST_SECRET = 'do-not-leak-me';

    try {
      await admin.probeAssets({ defaultOwner: 'alice' });
      const assets = await alice.listAssets();
      const wtAsset = assets.find(a => a.branch === 'feat/chamber-test');
      const mainAsset = assets.find(a => a.branch === 'main');

      await alice.acquireWorkspace({ assetId: wtAsset.assetId, workspaceId: 'ws-run-1' });
      await alice.acquireWorkspace({ assetId: mainAsset.assetId, workspaceId: 'ws-main-1', readOnly: true });

      // 1. Subprocess exec gets clean sanitized env (zero host secrets!) + per-repo Git author/account.
      const envProbe = await alice.exec('ws-run-1', process.execPath, {
        args: ['-e', 'console.log(JSON.stringify({ leaked: Boolean(process.env.APERTURE_CHAMBER_TEST_SECRET), acct: process.env.APERTURE_CHAMBER_ACCOUNT, author: process.env.GIT_AUTHOR_NAME, email: process.env.GIT_AUTHOR_EMAIL }))'],
      });
      assert.equal(envProbe.ok, true);
      const parsed = JSON.parse(envProbe.stdout.trim());
      assert.equal(parsed.leaked, false, 'Ambient host secret must never leak into workspace exec');
      assert.equal(parsed.acct, 'alice-work');
      assert.equal(parsed.author, 'Alice Scoped');
      assert.equal(parsed.email, 'alice-scoped@example.com');

      // 2. Disallowed command AND path-qualified basename spoof (`./evil/git`) refused by allowedCommands policy.
      await assert.rejects(
        () => alice.exec('ws-run-1', 'curl', { args: ['https://example.com'] }),
        err => err instanceof ChamberClientError && err.code === 'command-not-allowed',
      );
      await assert.rejects(
        () => alice.exec('ws-run-1', './evil/git', { args: ['status'] }),
        err => err instanceof ChamberClientError && err.code === 'command-not-allowed',
      );

      // 2b. Read-only workspace refuses in-process exec.
      await assert.rejects(
        () => alice.exec('ws-main-1', 'git', { args: ['status'] }),
        err => err instanceof ChamberClientError && err.code === 'read-only-workspace',
      );

      // 3. Concurrent exec on same workspace rejected cleanly with workspace-busy.
      const [e1, e2] = await Promise.allSettled([
        alice.exec('ws-run-1', process.execPath, { args: ['-e', 'setTimeout(() => console.log("done"), 60)'] }),
        alice.exec('ws-run-1', process.execPath, { args: ['-e', 'console.log("second")'] }),
      ]);
      assert.equal([e1, e2].filter(r => r.status === 'fulfilled').length, 1);
      assert.equal([e1, e2].filter(r => r.status === 'rejected' && r.reason?.code === 'workspace-busy').length, 1);

      // 4. PR plan refuses protected default branch (`main`), refuses mismatched repo override, approves clean feature branch.
      const mainPlan = await alice.prPlan('ws-main-1', { baseBranch: 'main' });
      assert.equal(mainPlan.ready, false);
      assert.ok(mainPlan.blockers.some(b => b.code === 'protected-branch'));
      await assert.rejects(
        () => alice.prPlan('ws-run-1', { repo: 'unconfigured-org/spoofed' }),
        err => err instanceof ChamberClientError && err.code === 'repo-mismatch',
      );

      const featPlan = await alice.prPlan('ws-run-1', { baseBranch: 'main' });
      assert.equal(featPlan.ready, true);
      assert.equal(featPlan.repoAccount.account, 'alice-work');

      // 5. PR publish invokes scoped publisher, persists PR record in Gateway metadata, and replays idempotently!
      const pubRes = await alice.prPublish('ws-run-1', {
        title: 'Add Chamber containerized satellite',
        body: 'Test body',
        baseBranch: 'main',
        idempotencyKey: 'pr-pub-001',
      });
      assert.equal(pubRes.pr.number, 42);
      assert.equal(pubRes.pr.account, 'alice-work');
      assert.equal(publishedCalls.length, 1);
      assert.equal(stateStore.getAsset(wtAsset.assetId).metadata.lastPr.number, 42);

      const pubReplay = await alice.prPublish('ws-run-1', {
        title: 'Add Chamber containerized satellite',
        body: 'Test body',
        baseBranch: 'main',
        idempotencyKey: 'pr-pub-001',
      });
      assert.equal(pubReplay.idempotentReplay, true);
      assert.equal(pubReplay.pr.number, 42);
      assert.equal(publishedCalls.length, 1, 'Idempotent PR publish retry must not invoke publisher again');

      await alice.releaseWorkspace('ws-run-1');
      await alice.releaseWorkspace('ws-main-1');
    } finally {
      if (prevSecret === undefined) delete process.env.APERTURE_CHAMBER_TEST_SECRET;
      else process.env.APERTURE_CHAMBER_TEST_SECRET = prevSecret;
      alice.close();
      admin.close();
      await sat.drain({ graceMs: 500 });
      await aliceConn.close();
      await adminConn.close();
      await satConn.close();
    }
  });

  test('stop-before-release Gen N -> Gen N+1 drain and thin Chamber CLI over Gateway connector pipe', async () => {
    const events = [];
    let cancelExecDone = false;
    const slowExecRunner = ({ onSpawn }) => new Promise((resolveRun, rejectRun) => {
      let finished = false;
      const t = setTimeout(() => {
        if (!finished) { finished = true; resolveRun({ ok: true, exitCode: 0, stdout: 'slow-done', stderr: '' }); }
      }, 500);
      t.unref();
      onSpawn(() => {
        clearTimeout(t);
        cancelExecDone = true;
        events.push('exec-stopped');
        if (!finished) { finished = true; rejectRun(new Error('cancelled-on-drain')); }
      });
    });

    const connGen1 = await connectAs('ws-ch-up', 'tok-chamber');
    const connGen2 = await connectAs('ws-ch-up', 'tok-chamber');
    const sat1 = createChamberSatellite({
      machineId: 'ws-ch-up',
      generation: 1,
      connector: connGen1,
      roots: [{ id: 'wt-root', hostPath: rootsDir, kind: 'worktree' }],
      execRunner: slowExecRunner,
    });
    await sat1.start();

    const pipePath = defaultConnectorPipe(`chamber-cli-test-${Date.now()}`, workDir);
    const deskConn = await connectAs('desk-ch-up', 'tok-alice', pipePath);
    const c1 = createChamberClient({ connector: deskConn, machineId: 'ws-ch-up' });

    try {
      const asset = stateStore.upsertAsset({
        machineId: 'ws-ch-up',
        path: wtDir,
        kind: 'worktree',
        repo: 'example-org/demo-repo',
        branch: 'feat/chamber-test',
        owner: 'alice',
      });
      await c1.acquireWorkspace({ assetId: asset.assetId, workspaceId: 'ws-drain-1' });
      assert.ok(stateStore.getAsset(asset.assetId).lease, 'Asset must hold active lease');

      // Start slow command on Gen 1, bring up Gen 2, then drain Gen 1 with short grace.
      const execP = c1.exec('ws-drain-1', 'node', { args: ['-v'] }).catch(err => err);
      await new Promise(r => setTimeout(r, 15));

      const sat2 = createChamberSatellite({
        machineId: 'ws-ch-up',
        generation: 2,
        connector: connGen2,
        roots: [{ id: 'wt-root', hostPath: rootsDir, kind: 'worktree' }],
        policy: { allowHostExec: true },
      });
      await sat2.start();

      try {
        // Overlapping Gen 2 MUST NOT receive Gen 1's live lease while Gen 1 is still active!
        const c2Overlap = createChamberClient({ connector: deskConn, machineId: 'ws-ch-up' });
        try {
          await assert.rejects(
            () => c2Overlap.acquireWorkspace({ assetId: asset.assetId, workspaceId: 'ws-overlap' }),
            err => err instanceof ChamberClientError && err.code === 'lease-conflict',
          );
        } finally {
          c2Overlap.close();
        }

        await sat1.drain({ graceMs: 10 });
        await execP;
        assert.equal(cancelExecDone, true, 'Running exec MUST be stopped before lease release');
        assert.equal(stateStore.getAsset(asset.assetId).lease, null, 'Asset lease MUST be released after exec stops');

        // Thin CLI over local Gateway connector pipe automatically routes to Gen 2!
        const stOut = JSON.parse(await captureConsoleLog(() => chamberCliMain(['status', '--pipe', pipePath, '--machine', 'ws-ch-up'])));
        assert.equal(stOut.generation, 2);
        assert.equal(stOut.stateless, true);

        const wsSpecOut = JSON.parse(await captureConsoleLog(() => chamberCliMain([
          'workspace-spec', '--id', 'ws-cli-1', '--host-path', '/srv/wt/a', '--network', 'none',
        ])));
        assert.equal(wsSpecOut.readOnly, true);
        assert.equal(wsSpecOut.network, 'none');

        // Gen 2 can immediately acquire the released worktree lease and pass child long options via `--`!
        const acq2 = JSON.parse(await captureConsoleLog(() => chamberCliMain([
          'acquire', asset.assetId, '--id', 'ws-gen2', '--pipe', pipePath, '--machine', 'ws-ch-up',
        ])));
        assert.equal(acq2.workspace.workspaceId, 'ws-gen2');
        const execOut = JSON.parse(await captureConsoleLog(() => chamberCliMain([
          'exec', '--workspace', 'ws-gen2', '--pipe', pipePath, '--machine', 'ws-ch-up', '--', 'git', '--version',
        ])));
        assert.equal(execOut.ok, true);
        assert.match(execOut.stdout, /git version/i);
        await captureConsoleLog(() => chamberCliMain(['release', 'ws-gen2', '--pipe', pipePath, '--machine', 'ws-ch-up']));
      } finally {
        await sat2.drain({ graceMs: 500 });
      }
    } finally {
      c1.close();
      await deskConn.close();
      await connGen1.close();
      await connGen2.close();
    }
  });
});
