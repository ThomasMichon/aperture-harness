#!/usr/bin/env node
/**
 * Aperture Harness stable-track upgrade & rollback compatibility gate (`N-1 -> N -> N+1 -> rollback to N`).
 *
 * Proves that an incoming `current` suite-v1 candidate (`N+1`) can:
 *   1. Spin up real Switchframe + Aperture Harness persisted state at `N-1` (Gateway state store,
 *      `gateway-connector.json`, `maintenance.json`, sync-root queues/receipts/status).
 *   2. Reconcile cleanly `N-1 -> N` via real local Git `stable` track, preserving & mutating persisted state.
 *   3. Reconcile cleanly `N -> N+1` (incoming `current` candidate), mutating Gateway state store, running
 *      `gantry maintain` (writing `N+1` `status.json` + `updateHealth`), and checking CLI/setup contracts.
 *   4. Roll back `N+1 -> N` via `switchframe rollback --suite aperture-harness` and prove `N` cleanly reads
 *      and serves ALL persisted state touched by `N+1` (`gateway-state.json`, `gateway-connector.json`,
 *      `maintenance.json`, sync-root `status.json`, Switchframe `current.json` & `applied-ledger.json`).
 *   5. Fail closed when `gateway-state.json` contains an unsupported `schemaVersion` above `N`'s support.
 *
 * If ANY step fails, exits non-zero so `promote-stable` refuses the candidate and `stable` remains at `N`.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
  const opts = {
    repo: REPO_ROOT,
    switchframeDir: resolve(REPO_ROOT, '..', 'aperture-switchframe'),
    nMinus1: null,
    n: null,
    nPlus1: null,
    bootstrapCandidate: null,
    promoteDevDir: null,
    resolveFromGit: false,
    tempRoot: null,
    keepTemp: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--repo' && argv[i + 1]) opts.repo = resolve(argv[++i]);
    else if (a === '--switchframe-dir' && argv[i + 1]) opts.switchframeDir = resolve(argv[++i]);
    else if (a === '--n-minus-1' && argv[i + 1]) opts.nMinus1 = argv[++i];
    else if (a === '--n' && argv[i + 1]) opts.n = argv[++i];
    else if (a === '--n-plus-1' && argv[i + 1]) opts.nPlus1 = argv[++i];
    else if (a === '--bootstrap-candidate' && argv[i + 1]) opts.bootstrapCandidate = argv[++i];
    else if (a === '--promote-dev' && argv[i + 1]) opts.promoteDevDir = resolve(argv[++i]);
    else if (a === '--resolve-from-git') opts.resolveFromGit = true;
    else if (a === '--temp-root' && argv[i + 1]) opts.tempRoot = resolve(argv[++i]);
    else if (a === '--keep-temp') opts.keepTemp = true;
    else if (a === '--json') opts.json = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

function runCmd(exe, args, { cwd, env, timeoutMs = 120_000, allowFail = false } = {}) {
  const res = spawnSync(exe, args, {
    cwd,
    env: env || process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    windowsHide: true,
    shell: false,
    timeout: timeoutMs,
  });
  if (res.error) throw res.error;
  if (!allowFail && res.status !== 0) {
    throw new Error(
      `Command failed (exit ${res.status}): ${exe} ${args.join(' ')}\n` +
      `STDOUT:\n${(res.stdout || '').trim()}\nSTDERR:\n${(res.stderr || '').trim()}`,
    );
  }
  return res;
}

function git(repoDir, args, opts = {}) {
  return runCmd('git', ['-C', repoDir, ...args], opts);
}

function revParse(repoDir, ref) {
  return git(repoDir, ['rev-parse', '--verify', `${ref}^{commit}`]).stdout.trim();
}

export function resolveStableChainFromGit(repoDir, candidateRef = 'origin/current') {
  const stableRef = (() => {
    for (const ref of ['refs/remotes/origin/stable', 'refs/heads/stable']) {
      const r = git(repoDir, ['rev-parse', '--verify', `${ref}^{commit}`], { allowFail: true });
      if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
    }
    return null;
  })();
  if (!stableRef) throw new Error('Could not resolve origin/stable or local stable branch');

  const tagLines = git(repoDir, ['tag', '-l', 'promoted/stable/*']).stdout
    .split(/\r?\n/u)
    .map(s => s.trim())
    .filter(Boolean)
    .map(tag => {
      const base = tag.slice('promoted/stable/'.length);
      const epoch = Number(base.split('-')[0]);
      const sha = git(repoDir, ['rev-parse', `${tag}^{commit}`], { allowFail: true }).stdout.trim();
      return { tag, epoch: Number.isFinite(epoch) ? epoch : 0, sha };
    })
    .filter(t => /^[0-9a-f]{40}$/u.test(t.sha))
    .sort((a, b) => a.epoch - b.epoch);

  const distinct = [];
  for (const item of tagLines) {
    if (!distinct.some(d => d.sha === item.sha)) distinct.push(item);
  }

  const n = stableRef;
  let nMinus1 = null;
  let nMinus1Source = 'promoted-stable-tag';
  for (let i = distinct.length - 1; i >= 0; i--) {
    if (distinct[i].sha !== n) {
      nMinus1 = distinct[i].sha;
      break;
    }
  }
  if (!nMinus1) {
    // Only 1 distinct promoted/stable/* tag exists so far (bootstrap phase). Do NOT fabricate a
    // promoted/stable/* claim: use origin/stable~1 if present and explicitly mark nMinus1Source.
    const parentRes = git(repoDir, ['rev-parse', '--verify', `${n}~1^{commit}`], { allowFail: true });
    if (parentRes.status === 0 && parentRes.stdout.trim()) {
      nMinus1 = parentRes.stdout.trim();
      nMinus1Source = 'bootstrap-stable-parent';
    } else {
      nMinus1 = null;
      nMinus1Source = 'bootstrap-single-stable';
    }
  }
  const nPlus1 = candidateRef ? revParse(repoDir, candidateRef) : null;
  return { nMinus1, nMinus1Source, n, nPlus1 };
}

function buildIsolatedEnv(workRoot) {
  const home = join(workRoot, 'home');
  const localAppData = join(workRoot, 'localappdata');
  const appData = join(workRoot, 'appdata');
  const tmp = join(workRoot, 'tmp');
  const gitConfig = join(workRoot, 'gitconfig');
  for (const d of [home, localAppData, appData, tmp]) mkdirSync(d, { recursive: true });
  writeFileSync(gitConfig, '[core]\n  autocrlf = false\n[safe]\n  directory = *\n[user]\n  name = compat-test\n  email = compat@example.invalid\n');
  return {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    LOCALAPPDATA: localAppData,
    APPDATA: appData,
    XDG_CONFIG_HOME: join(home, '.config'),
    XDG_STATE_HOME: join(home, '.local', 'state'),
    XDG_DATA_HOME: join(home, '.local', 'share'),
    TEMP: tmp,
    TMP: tmp,
    TMPDIR: tmp,
    GIT_CONFIG_GLOBAL: gitConfig,
    GIT_CONFIG_NOSYSTEM: '1',
  };
}

function runDispatchJson(sfRoot, args, env, { allowFail = false } = {}) {
  const dispatch = join(sfRoot, 'bin', 'dispatch.mjs');
  const res = runCmd(process.execPath, [dispatch, ...args], { cwd: sfRoot, env, allowFail });
  if (allowFail) return res;
  const text = (res.stdout || '').trim();
  const lastLine = text.split(/\r?\n/u).filter(Boolean).pop() || '';
  try {
    return JSON.parse(text);
  } catch {
    return JSON.parse(lastLine);
  }
}

function pushCommitToBare(repoDir, bareDir, commit, branch = 'stable') {
  git(repoDir, ['push', '--force', bareDir, `${commit}:refs/heads/${branch}`]);
}

function promoteDevToBareCommit({ devDir, sfCli, suiteBareDir, workRoot, env }) {
  const draftDir = join(workRoot, 'dev-draft');
  const promotedDir = join(workRoot, 'dev-promoted');
  const stagingRepo = join(workRoot, 'dev-stage-repo');
  rmSync(draftDir, { recursive: true, force: true });
  rmSync(promotedDir, { recursive: true, force: true });
  rmSync(stagingRepo, { recursive: true, force: true });
  runCmd(process.execPath, [join(devDir, 'tools', 'promote-suite.mjs'), draftDir], { cwd: devDir, env });
  runCmd(process.execPath, [sfCli, 'promote', draftDir, promotedDir], { cwd: workRoot, env });
  if (existsSync(join(draftDir, 'plugins', '.claude-plugin', 'marketplace.json'))) {
    runCmd(process.execPath, [join(devDir, 'tools', 'promote-suite.mjs'), '--include-marketplace', draftDir, promotedDir], { cwd: devDir, env });
  }
  mkdirSync(stagingRepo, { recursive: true });
  git(stagingRepo, ['init', '-b', 'stable'], { env });
  cpSync(promotedDir, stagingRepo, { recursive: true });
  git(stagingRepo, ['add', '--all'], { env });
  git(stagingRepo, ['commit', '-m', 'Promote dev working tree for stable compat gate'], { env });
  const sha = git(stagingRepo, ['rev-parse', 'HEAD'], { env }).stdout.trim();
  git(stagingRepo, ['push', '--force', suiteBareDir, `${sha}:refs/heads/stable`], { env });
  return sha;
}

function runStateStoreProbe(slotDir, statePath, action, env) {
  const storeMod = join(slotDir, 'modules', 'gateway', 'state-store.mjs');
  assert.ok(existsSync(storeMod), `Missing modules/gateway/state-store.mjs in slot ${slotDir}`);
  const storeUrl = pathToFileURL(storeMod).href;
  const script = `
    import { createGatewayStateStore } from ${JSON.stringify(storeUrl)};
    const store = createGatewayStateStore({ statePath: ${JSON.stringify(statePath)} });
    const action = ${JSON.stringify(action)};
    try {
      if (action === 'seed-n-1') {
        store.upsertMachine({ machineId: 'compat-box', namespace: 'compat', host: '127.0.0.1', status: 'online', metadata: { seed: 'n-1' } });
        store.upsertSession({ sessionId: 'sess-1', machineId: 'compat-box', status: 'active', summary: 'seeded at N-1' });
        store.createTask({ taskId: 'task-n-1', title: 'Task from N-1', targetMachineId: 'compat-box', createdBy: 'compat-gate' });
        store.upsertAsset({ assetId: 'asset-n-1', machineId: 'compat-box', path: '/workspace/compat', kind: 'repo', label: 'compat' });
        console.log(JSON.stringify({ ok: true, counts: { machines: store.listMachines().length, tasks: store.listTasks().length } }));
      } else if (action === 'mutate-n') {
        const machines = store.listMachines();
        const tasks = store.listTasks();
        if (!machines.some(m => m.machineId === 'compat-box')) throw new Error('Missing N-1 machine on N');
        if (!tasks.some(t => t.taskId === 'task-n-1')) throw new Error('Missing N-1 task on N');
        store.createTask({ taskId: 'task-n', title: 'Task from N', targetMachineId: 'compat-box', createdBy: 'compat-gate' });
        console.log(JSON.stringify({ ok: true, counts: { machines: store.listMachines().length, tasks: store.listTasks().length } }));
      } else if (action === 'mutate-n+1') {
        const tasks = store.listTasks();
        if (!tasks.some(t => t.taskId === 'task-n-1') || !tasks.some(t => t.taskId === 'task-n')) {
          throw new Error('Missing N-1 or N tasks on N+1');
        }
        store.upsertMachine({ machineId: 'compat-box', namespace: 'compat', host: '127.0.0.1', status: 'online', metadata: { seed: 'n-1', touchedBy: 'n-plus-1' } });
        store.createTask({ taskId: 'task-n-plus-1', title: 'Task from N+1', targetMachineId: 'compat-box', createdBy: 'compat-gate' });
        console.log(JSON.stringify({ ok: true, counts: { machines: store.listMachines().length, tasks: store.listTasks().length } }));
      } else if (action === 'verify-rollback-n') {
        const machines = store.listMachines();
        const tasks = store.listTasks();
        const sessions = store.listSessions();
        const assets = store.listAssets();
        const box = machines.find(m => m.machineId === 'compat-box');
        if (!box) throw new Error('Missing compat-box after rollback to N');
        if (!tasks.some(t => t.taskId === 'task-n-1')) throw new Error('Missing task-n-1 after rollback to N');
        if (!tasks.some(t => t.taskId === 'task-n')) throw new Error('Missing task-n after rollback to N');
        if (!tasks.some(t => t.taskId === 'task-n-plus-1')) throw new Error('Missing task-n-plus-1 after rollback to N');
        if (!sessions.some(s => s.sessionId === 'sess-1')) throw new Error('Missing sess-1 after rollback to N');
        if (!assets.some(a => a.assetId === 'asset-n-1')) throw new Error('Missing asset-n-1 after rollback to N');
        // Verify N can still mutate persisted state cleanly after rollback!
        store.createTask({ taskId: 'task-n-after-rb', title: 'Task after rollback to N', targetMachineId: 'compat-box', createdBy: 'compat-gate' });
        console.log(JSON.stringify({ ok: true, taskIds: store.listTasks().map(t => t.taskId).sort(), touchedBy: box.metadata?.touchedBy ?? null }));
      } else if (action === 'fail-closed-v99') {
        store.listMachines();
        console.log(JSON.stringify({ ok: true }));
      }
    } finally {
      store.close?.();
    }
  `;
  const allowFail = action === 'fail-closed-v99';
  const res = runCmd(process.execPath, ['--input-type=module', '-e', script], { cwd: slotDir, env, allowFail });
  if (allowFail) return res;
  return JSON.parse((res.stdout || '').trim().split(/\r?\n/u).filter(Boolean).pop());
}

function runLiveGatewayAndWebUxProbe(slotDir, statePath, phase, env) {
  const serverMod = join(slotDir, 'modules', 'gateway', 'server.mjs');
  const authMod = join(slotDir, 'modules', 'gateway', 'auth.mjs');
  if (!existsSync(serverMod) || !existsSync(authMod)) {
    return { skipped: true, reason: 'server.mjs or auth.mjs not present in slot' };
  }
  const hasWebUi = existsSync(join(slotDir, 'modules', 'gateway', 'web-ui.mjs'))
    && readFileSync(serverMod, 'utf8').includes('/api/v1/observatory');
  const serverUrl = pathToFileURL(serverMod).href;
  const authUrl = pathToFileURL(authMod).href;
  const script = `
    import { createGatewayHub } from ${JSON.stringify(serverUrl)};
    import { createStaticTokenVerifier } from ${JSON.stringify(authUrl)};
    const hub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({
        'tok-op': { principal: 'operator@example.com', roles: ['admin'] },
        'tok-ro': { principal: 'viewer@example.com', roles: ['readonly'] },
      }),
      statePath: ${JSON.stringify(statePath)},
    });
    const addr = await hub.listen(0, '127.0.0.1');
    const base = 'http://127.0.0.1:' + addr.port;
    const hasWebUi = ${JSON.stringify(hasWebUi)};
    try {
      const health = await fetch(base + '/healthz');
      if (health.status !== 200) throw new Error('Expected 200 on /healthz, got ' + health.status);
      if (!hasWebUi) {
        console.log(JSON.stringify({ ok: true, phase: ${JSON.stringify(phase)}, legacyHubOnly: true }));
      } else {
        // 1. Vet Web UX (/ui/) returns 200 HTML shell and /api/v1/observatory enforces auth (401 unauth).
        const unauth = await fetch(base + '/api/v1/observatory');
        if (unauth.status !== 401) throw new Error('Expected 401 unauth on /api/v1/observatory, got ' + unauth.status);
        const uiRes = await fetch(base + '/ui/');
        if (uiRes.status !== 200) throw new Error('Expected 200 on /ui/, got ' + uiRes.status);
        const uiHtml = await uiRes.text();
        if (!uiHtml.includes('Aperture Fleet Observatory')) throw new Error('Web UX /ui/ missing Aperture Fleet Observatory shell');

        // 2. Verify readonly token is blocked on mutating RPC (403).
        const roMut = await fetch(base + '/api/v1/rpc', {
          method: 'POST',
          headers: { Authorization: 'Bearer tok-ro', 'Content-Type': 'application/json' },
          body: JSON.stringify({ op: 'hosts.upsert', params: { hostId: 'h-ro', machineId: 'compat-box' } }),
        });
        if (roMut.status !== 403) throw new Error('Expected 403 for readonly mutation, got ' + roMut.status);

        const phase = ${JSON.stringify(phase)};
        if (phase === 'n+1-multi-venue') {
          // 3. Simulate multi-venue hosts + venues across workstation and container venues via live Control API RPC!
          for (const [op, params] of [
            ['hosts.upsert', { hostId: 'host-workstation', machineId: 'compat-box', label: 'Workstation Host', platform: 'win32' }],
            ['hosts.upsert', { hostId: 'host-container', machineId: 'compat-ctr', label: 'Podman Container Host', platform: 'linux' }],
            ['venues.upsert', { venueId: 'venue-local-wt', hostId: 'host-workstation', machineId: 'compat-box', kind: 'static', prefix: 'loc', label: 'Local Worktree Venue', workspace: '/workspace/local' }],
            ['venues.upsert', { venueId: 'venue-podman-ctr', hostId: 'host-container', machineId: 'compat-ctr', kind: 'dynamic', prefix: 'ctr', label: 'Podman Container Venue', workspace: '/workspace/ctr' }],
          ]) {
            const r = await fetch(base + '/api/v1/rpc', {
              method: 'POST',
              headers: { Authorization: 'Bearer tok-op', 'Content-Type': 'application/json' },
              body: JSON.stringify({ op, params }),
            });
            if (r.status !== 200) throw new Error('RPC ' + op + ' failed with HTTP ' + r.status + ': ' + (await r.text()));
          }
        }

        // 4. Vet live /api/v1/observatory returns all persisted multi-venue hosts, venues, machines, and tasks!
        const obsRes = await fetch(base + '/api/v1/observatory', { headers: { Authorization: 'Bearer tok-op' } });
        if (obsRes.status !== 200) throw new Error('Expected 200 on authenticated /api/v1/observatory, got ' + obsRes.status);
        const obs = await obsRes.json();
        if (!obs.ok) throw new Error('Observatory payload not ok: ' + JSON.stringify(obs));
        const hosts = obs.result?.hosts || [];
        const venues = obs.result?.venues || [];
        if (!hosts.some(h => h.hostId === 'host-workstation') || !hosts.some(h => h.hostId === 'host-container')) {
          throw new Error('Multi-venue hosts missing from live Observatory: ' + JSON.stringify(hosts.map(h => h.hostId)));
        }
        if (!venues.some(v => v.venueId === 'venue-local-wt') || !venues.some(v => v.venueId === 'venue-podman-ctr')) {
          throw new Error('Multi-venue venues missing from live Observatory: ' + JSON.stringify(venues.map(v => v.venueId)));
        }
        console.log(JSON.stringify({ ok: true, phase, hostCount: hosts.length, venueCount: venues.length, uiBytes: uiHtml.length }));
      }
    } finally {
      await hub.close();
    }
  `;
  const res = runCmd(process.execPath, ['--input-type=module', '-e', script], { cwd: slotDir, env });
  return JSON.parse((res.stdout || '').trim().split(/\r?\n/u).filter(Boolean).pop());
}

export function runCompatibilityGate(opts) {
  const steps = [];
  const t0 = Date.now();
  const sfCli = join(opts.switchframeDir, 'runtime', 'cli.mjs');
  if (!existsSync(sfCli)) {
    throw new Error(`Switchframe CLI not found at ${sfCli}; pass --switchframe-dir <path>`);
  }

  let nMinus1;
  let nMinus1Source = 'explicit';
  let n;
  let nPlus1;
  if (opts.bootstrapCandidate) {
    nMinus1 = null;
    nMinus1Source = 'bootstrap-initial-stable';
    n = revParse(opts.repo, opts.bootstrapCandidate);
    nPlus1 = n;
  } else if (opts.resolveFromGit) {
    const resolved = resolveStableChainFromGit(opts.repo, opts.promoteDevDir ? null : (opts.nPlus1 || 'origin/current'));
    nMinus1 = resolved.nMinus1;
    nMinus1Source = resolved.nMinus1Source;
    n = resolved.n;
    nPlus1 = resolved.nPlus1;
  } else {
    nMinus1 = revParse(opts.repo, opts.nMinus1);
    n = revParse(opts.repo, opts.n);
    nPlus1 = opts.promoteDevDir ? null : revParse(opts.repo, opts.nPlus1);
  }

  const workRoot = opts.tempRoot
    ? (mkdirSync(opts.tempRoot, { recursive: true }), mkdtempSync(join(opts.tempRoot, 'ah-stable-compat-')))
    : mkdtempSync(join(tmpdir(), 'ah-stable-compat-'));

  const env = buildIsolatedEnv(workRoot);
  const suiteBare = join(workRoot, 'aperture-harness.git');
  // Bootstrap at the isolated platform default Switchframe root so `collectSwitchframeUpdateHealth`
  // exercises real status.json telemetry persistence automatically!
  const sfRoot = process.platform === 'win32'
    ? join(env.LOCALAPPDATA, '.aperture', 'switchframe')
    : join(env.HOME, '.aperture', 'switchframe');
  const syncRoot = join(workRoot, 'sync-root');
  const gatewayStatePath = join(workRoot, 'gateway-state', 'gateway-state.json');
  const connectorCfgPath = join(workRoot, 'connector', 'gateway-connector.json');
  const maintCfgPath = join(env.HOME, '.aperture', 'maintenance.json');

  try {
    mkdirSync(suiteBare, { recursive: true });
    mkdirSync(syncRoot, { recursive: true });
    mkdirSync(dirname(gatewayStatePath), { recursive: true });
    mkdirSync(dirname(connectorCfgPath), { recursive: true });
    mkdirSync(dirname(maintCfgPath), { recursive: true });
    git(suiteBare, ['init', '--bare'], { env });

    writeFileSync(connectorCfgPath, JSON.stringify({
      schemaVersion: 1,
      machineId: 'compat-box',
      namespace: 'compat',
      ssh: { userPort: 2223 },
    }, null, 2));
    writeFileSync(maintCfgPath, JSON.stringify({
      schemaVersion: 1,
      syncRoot,
    }, null, 2));

    // Phase 1: Spin up state at N-1 (or N directly only when no prior commit exists in bootstrap-single-stable).
    const initialCommit = nMinus1 || n;
    pushCommitToBare(opts.repo, suiteBare, initialCommit, 'stable');
    const seedCfgPath = join(workRoot, 'seed-config.json');
    writeFileSync(seedCfgPath, JSON.stringify({
      schemaVersion: 1,
      registerPath: false,
      cadenceMinutes: 30,
      syncRoot,
      suites: {
        'aperture-harness': { mode: 'git-main', repo: suiteBare, branch: 'stable' },
      },
    }, null, 2));

    runCmd(process.execPath, [sfCli, 'bootstrap', seedCfgPath, '--root', sfRoot, '--no-schedule', '--no-uac'], { cwd: workRoot, env });
    const stNm1 = runDispatchJson(sfRoot, ['status'], env);
    const slotNm1 = stNm1.suites?.['aperture-harness']?.installed?.slotDir;
    assert.ok(slotNm1 && existsSync(slotNm1), 'Initial aperture-harness slot not installed');
    assert.equal(stNm1.suites['aperture-harness'].installed.commit, initialCommit);

    const gwSeed = runStateStoreProbe(slotNm1, gatewayStatePath, 'seed-n-1', env);
    assert.equal(gwSeed.ok, true);

    // Seed a real non-admin queued task on N-1 and run maintenance so N-1 persists real receipt & status.json!
    mkdirSync(join(syncRoot, 'queues', '_all'), { recursive: true });
    writeFileSync(join(syncRoot, 'queues', '_all', '00-compat-seed-n-1.json'), JSON.stringify({
      schemaVersion: 1,
      taskId: '00-compat-seed-n-1',
      revision: 1,
      target: '_all',
      handler: 'reconcile-gateway-connector',
      title: 'Compat gate initial connector mutation on N-1',
      elevated: false,
      params: { configPath: connectorCfgPath, patch: { ssh: { userPort: 2223 } } },
    }, null, 2));

    const maintNm1 = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', '--auto-non-admin', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(maintNm1.ok, true, `N-1 gantry maintain failed: ${JSON.stringify(maintNm1)}`);
    assert.ok(existsSync(join(syncRoot, 'receipts', 'compat-box', '00-compat-seed-n-1.json')), 'N-1 must write receipt file');
    assert.ok(existsSync(join(syncRoot, 'state', 'compat-box', 'status.json')), 'N-1 must write status.json');
    steps.push({ phase: nMinus1 ? 'seed-N-1' : 'seed-N-bootstrap', ok: true, commit: initialCommit, source: nMinus1Source, generation: stNm1.suites['aperture-harness'].installed.generation });

    // Phase 2: Upgrade N-1 -> N (when a distinct N-1 commit exists).
    if (nMinus1 && nMinus1 !== n) {
      pushCommitToBare(opts.repo, suiteBare, n, 'stable');
      const recN = runDispatchJson(sfRoot, ['reconcile'], env);
      assert.notEqual(recN.suites?.['aperture-harness']?.event, 'rejected', `N-1 -> N reconcile rejected: ${JSON.stringify(recN.suites)}`);
    }
    const stN = runDispatchJson(sfRoot, ['status'], env);
    const slotN = stN.suites?.['aperture-harness']?.installed?.slotDir;
    assert.equal(stN.suites['aperture-harness'].installed.commit, n);

    const gwN = runStateStoreProbe(slotN, gatewayStatePath, 'mutate-n', env);
    assert.equal(gwN.ok, true);
    const planN = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', 'plan', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(planN.machineId, 'compat-box');
    assert.equal(planN.pendingNonAdmin.length, 0, 'N must recognize N-1 receipt and skip 00-compat-seed-n-1');
    const maintN = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', '--auto-non-admin', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(maintN.ok, true, `N gantry maintain failed on N-1 state: ${JSON.stringify(maintN)}`);
    const docN = runDispatchJson(sfRoot, ['doctor'], env);
    assert.equal(docN.healthy, true, `Doctor unhealthy at N: ${JSON.stringify(docN.findings)}`);
    steps.push({ phase: nMinus1 && nMinus1 !== n ? 'upgrade-N-1-to-N' : 'verify-N-bootstrap', ok: true, commit: n, generation: stN.suites['aperture-harness'].installed.generation });

    // Phase 3: Upgrade N -> N+1 (incoming current candidate or promoted dev working tree).
    if (opts.promoteDevDir) {
      nPlus1 = promoteDevToBareCommit({ devDir: opts.promoteDevDir, sfCli, suiteBareDir: suiteBare, workRoot, env });
    } else {
      pushCommitToBare(opts.repo, suiteBare, nPlus1, 'stable');
    }
    const recNp1 = runDispatchJson(sfRoot, ['reconcile'], env);
    assert.notEqual(recNp1.suites?.['aperture-harness']?.event, 'rejected', `N -> N+1 reconcile rejected: ${JSON.stringify(recNp1.suites)}`);
    const stNp1 = runDispatchJson(sfRoot, ['status'], env);
    const slotNp1 = stNp1.suites?.['aperture-harness']?.installed?.slotDir;
    assert.equal(stNp1.suites['aperture-harness'].installed.commit, nPlus1);

    const gwNp1 = runStateStoreProbe(slotNp1, gatewayStatePath, 'mutate-n+1', env);
    assert.equal(gwNp1.ok, true);

    // Verify N+1 cleanly reads N's status.json and recognizes N-1's completed receipt BEFORE queuing N+1 work!
    const preStatusNp1 = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', 'status', '--sync-root', syncRoot, '--machine', 'compat-box',
    ], env);
    assert.ok(preStatusNp1.machines?.['compat-box']?.status, 'N+1 must cleanly read status.json written by N');
    const prePlanNp1 = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', 'plan', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(prePlanNp1.pendingNonAdmin.length, 0, 'N+1 must recognize N-1 receipt and skip 00-compat-seed-n-1');

    // Enqueue a real non-admin reconcile-gateway-connector task so N+1 exercises real connector-config
    // mutation, receipt writing, AND status.json + updateHealth persistence!
    writeFileSync(join(syncRoot, 'queues', '_all', '01-compat-connector.json'), JSON.stringify({
      schemaVersion: 1,
      taskId: '01-compat-connector',
      revision: 1,
      target: '_all',
      handler: 'reconcile-gateway-connector',
      title: 'Compat gate connector mutation on N+1',
      elevated: false,
      params: { configPath: connectorCfgPath, patch: { ssh: { adminPort: 22 } } },
    }, null, 2));

    const maintNp1 = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', '--auto-non-admin', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(maintNp1.ok, true, `N+1 gantry maintain failed: ${JSON.stringify(maintNp1)}`);
    assert.ok(maintNp1.applied?.some(r => r.taskId === '01-compat-connector'), 'N+1 maintain must apply queued connector task and write receipt');
    assert.ok(existsSync(join(syncRoot, 'receipts', 'compat-box', '01-compat-connector.json')), 'N+1 must write receipt file');
    const connAfterNp1 = JSON.parse(readFileSync(connectorCfgPath, 'utf8'));
    assert.equal(connAfterNp1.ssh?.adminPort, 22, 'N+1 connector writer must persist adminPort: 22');
    // Seed an explicit N+1 unknown future field in connector config and status.json to verify rolled-back N preserves both!
    connAfterNp1.futureConnectorMeta = { addedBy: 'n-plus-1' };
    writeFileSync(connectorCfgPath, `${JSON.stringify(connAfterNp1, null, 2)}\n`);
    const statusFilePath = join(syncRoot, 'state', 'compat-box', 'status.json');
    const statusJsonNp1 = JSON.parse(readFileSync(statusFilePath, 'utf8'));
    const supportsUpdateHealth = readFileSync(join(slotNp1, 'modules', 'gantry', 'maintenance.mjs'), 'utf8').includes('collectSwitchframeUpdateHealth');
    if (supportsUpdateHealth) {
      assert.ok(statusJsonNp1.updateHealth && statusJsonNp1.updateHealth.schemaVersion === 1, `N+1 status.json must persist updateHealth telemetry, got: ${JSON.stringify(statusJsonNp1)}`);
    }
    statusJsonNp1.futureStatusMarker = 'from-n-plus-1';
    writeFileSync(statusFilePath, `${JSON.stringify(statusJsonNp1, null, 2)}\n`);

    // Exercise N+1's maintenance.json persistence helper (if present) and verify rolled-back N reads it cleanly!
    if (existsSync(join(slotNp1, 'modules', 'gantry', 'bootstrap.mjs'))) {
      const maintWriteRes = runCmd(process.execPath, [
        '--input-type=module', '-e',
        `import { writeFileSync } from 'node:fs';` +
        `import { BOOTSTRAP_HELPER_CJS } from ${JSON.stringify(pathToFileURL(join(slotNp1, 'modules', 'gantry', 'bootstrap.mjs')).href)};` +
        `const hPath = ${JSON.stringify(join(workRoot, 'bootstrap-helper-n-plus-1.cjs'))};` +
        `writeFileSync(hPath, BOOTSTRAP_HELPER_CJS, 'utf8');`,
      ], { cwd: slotNp1, env });
      assert.equal(maintWriteRes.status, 0);
      runCmd(process.execPath, [
        join(workRoot, 'bootstrap-helper-n-plus-1.cjs'),
        'write-maintenance-identity', maintCfgPath, 'compat-box', syncRoot,
      ], { cwd: workRoot, env });
      const writtenMaint = JSON.parse(readFileSync(maintCfgPath, 'utf8'));
      assert.equal(writtenMaint.machineId, 'compat-box');
      assert.equal(writtenMaint.syncRoot, syncRoot);
    }

    // Exercise unified setup dry-run if present on N+1.
    if (existsSync(join(slotNp1, 'modules', 'gantry', 'setup.mjs'))) {
      const setupNp1 = runDispatchJson(sfRoot, [
        'suite-cmd', '--suite', 'aperture-harness', '--',
        'gantry', 'setup', '--dry-run', '--yes', '--machine', 'compat-box', '--sync-root', syncRoot,
        '--switchframe-config', join(sfRoot, 'config.json'), '--connector-config', connectorCfgPath,
      ], env);
      assert.equal(setupNp1.event, 'setup-dry-run');
    }

    // Real-world gauntlet on N+1: boot live Gateway Hub + Control Plane + Web UX (/ui/) + simulate multi-venue RPC!
    const liveWebNp1 = runLiveGatewayAndWebUxProbe(slotNp1, gatewayStatePath, 'n+1-multi-venue', env);
    assert.equal(liveWebNp1.ok, true, `N+1 live Gateway/Web UX/multi-venue probe failed: ${JSON.stringify(liveWebNp1)}`);

    // Exercise real CLI tools via Switchframe suite-cmd on N+1 (gantry status, promotion-check, bootstrap-scripts status)!
    const gantryStatusNp1 = runDispatchJson(sfRoot, ['suite-cmd', '--suite', 'aperture-harness', '--', 'gantry', 'status'], env);
    assert.ok(gantryStatusNp1, 'N+1 gantry status failed');
    const promoCheckProbe = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', 'promotion-check', '--sync-root', syncRoot, '--candidate', nPlus1,
    ], env, { allowFail: true });
    if (readFileSync(join(slotNp1, 'modules', 'gantry', 'maintenance.mjs'), 'utf8').includes('evaluateFleetPromotionGate')) {
      assert.equal(promoCheckProbe.status, 0, `N+1 promotion-check failed on healthy fleet: ${promoCheckProbe.stderr}`);
    }

    const docNp1 = runDispatchJson(sfRoot, ['doctor'], env);
    assert.equal(docNp1.healthy, true, `Doctor unhealthy at N+1: ${JSON.stringify(docNp1.findings)}`);
    steps.push({ phase: 'upgrade-N-to-N+1', ok: true, commit: nPlus1, generation: stNp1.suites['aperture-harness'].installed.generation, liveWebUiBytes: liveWebNp1.uiBytes });

    // Phase 4: Roll back N+1 -> N and prove N cleanly reads and rewrites all persisted state touched by N+1!
    pushCommitToBare(opts.repo, suiteBare, n, 'stable');
    if (n !== nPlus1) {
      const rb = runDispatchJson(sfRoot, ['rollback', '--suite', 'aperture-harness'], env);
      assert.equal(rb.event, 'rolled-back', `Suite rollback failed: ${JSON.stringify(rb)}`);
      assert.equal(rb.commit, n, `Expected rollback to N (${n}), got ${rb.commit}`);
    }
    const stBackN = runDispatchJson(sfRoot, ['status'], env);
    const slotBackN = stBackN.suites?.['aperture-harness']?.installed?.slotDir;
    assert.equal(stBackN.suites['aperture-harness'].installed.commit, n);

    const gwBackN = runStateStoreProbe(slotBackN, gatewayStatePath, 'verify-rollback-n', env);
    assert.equal(gwBackN.ok, true);
    assert.equal(gwBackN.touchedBy, 'n-plus-1');
    assert.ok(gwBackN.taskIds.includes('task-n-plus-1') && gwBackN.taskIds.includes('task-n-after-rb'));

    // Boot rolled-back N's live Gateway Hub + Web UX (/ui/) against the multi-venue state mutated by N+1!
    const liveWebBackN = runLiveGatewayAndWebUxProbe(slotBackN, gatewayStatePath, 'rollback-n-verify', env);
    assert.equal(liveWebBackN.ok, true, `Rolled-back N live Gateway/Web UX failed on N+1 multi-venue state: ${JSON.stringify(liveWebBackN)}`);

    // Explicitly prove rolled-back N reads BOTH N+1's connector config AND N+1's maintenance.json!
    const connProbeRes = runCmd(process.execPath, [
      '--input-type=module', '-e',
      `import { resolveLocalMachineId, resolveSyncRoot } from ${JSON.stringify(pathToFileURL(join(slotBackN, 'modules', 'gantry', 'maintenance.mjs')).href)};` +
      `const id = resolveLocalMachineId({ connectorConfigPath: ${JSON.stringify(connectorCfgPath)}, switchframeConfigPath: ${JSON.stringify(join(sfRoot, 'config.json'))} });` +
      `if (id !== 'compat-box') throw new Error('Expected compat-box from N+1 connector config, got ' + id);` +
      `const sr = resolveSyncRoot({ env: {}, homeDir: ${JSON.stringify(env.HOME)}, configPath: ${JSON.stringify(maintCfgPath)} });` +
      `if (sr !== ${JSON.stringify(syncRoot)}) throw new Error('Expected syncRoot from N+1 maintenance.json, got ' + sr);`,
    ], { cwd: slotBackN, env });
    assert.equal(connProbeRes.status, 0);

    // Enqueue a second non-admin connector task on rolled-back N to verify N rewrites N+1's connector config while preserving futureConnectorMeta!
    writeFileSync(join(syncRoot, 'queues', '_all', '02-compat-connector-n.json'), JSON.stringify({
      schemaVersion: 1,
      taskId: '02-compat-connector-n',
      revision: 1,
      target: '_all',
      handler: 'reconcile-gateway-connector',
      title: 'Compat gate connector rewrite on rolled-back N',
      elevated: false,
      params: { configPath: connectorCfgPath, patch: { ssh: { userPort: 2224 } } },
    }, null, 2));

    const planBackN = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', 'plan', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(planBackN.machineId, 'compat-box');
    assert.deepEqual(planBackN.pendingNonAdmin.map(t => t.taskId), ['02-compat-connector-n'], 'N must skip 01-compat-connector via N+1 receipt and queue only 02-compat-connector-n');

    const maintBackN = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', '--auto-non-admin', '--sync-root', syncRoot, '--machine', 'compat-box',
      '--connector-config', connectorCfgPath, '--switchframe-config', join(sfRoot, 'config.json'),
    ], env);
    assert.equal(maintBackN.ok, true, 'N maintain must cleanly rewrite connector and status.json written by N+1');
    const connAfterN = JSON.parse(readFileSync(connectorCfgPath, 'utf8'));
    assert.equal(connAfterN.ssh?.adminPort, 22);
    assert.equal(connAfterN.ssh?.userPort, 2224);
    assert.deepEqual(connAfterN.futureConnectorMeta, { addedBy: 'n-plus-1' }, 'N connector rewrite must preserve unknown N+1 fields');
    const statusBackN = runDispatchJson(sfRoot, [
      'suite-cmd', '--suite', 'aperture-harness', '--',
      'gantry', 'maintain', 'status', '--sync-root', syncRoot, '--machine', 'compat-box',
    ], env);
    assert.ok(statusBackN.machines?.['compat-box']?.status, 'N must cleanly read status.json after rewrite');
    assert.equal(statusBackN.machines['compat-box'].status.futureStatusMarker, 'from-n-plus-1', 'N status.json rewrite must preserve unknown N+1 fields');

    const recBackN = runDispatchJson(sfRoot, ['reconcile'], env);
    assert.notEqual(recBackN.suites?.['aperture-harness']?.event, 'rejected');
    const docBackN = runDispatchJson(sfRoot, ['doctor'], env);
    assert.equal(docBackN.healthy, true, `Doctor unhealthy after rollback to N: ${JSON.stringify(docBackN.findings)}`);
    steps.push({ phase: 'rollback-N+1-to-N', ok: true, commit: n, generation: stBackN.suites['aperture-harness'].installed.generation });

    // Phase 5: Fail-closed negative check — N must reject breaking schemaVersion 99 in gateway-state.json.
    const negStatePath = join(workRoot, 'gateway-state', 'gateway-state-v99.json');
    const parsedGw = JSON.parse(readFileSync(gatewayStatePath, 'utf8'));
    parsedGw.schemaVersion = 99;
    writeFileSync(negStatePath, `${JSON.stringify(parsedGw, null, 2)}\n`);
    const negRes = runStateStoreProbe(slotBackN, negStatePath, 'fail-closed-v99', env);
    assert.notEqual(negRes.status, 0, 'N Gateway state store must fail closed on schemaVersion 99');
    assert.match(`${negRes.stderr}\n${negRes.stdout}`, /schemaVersion|Unsupported/iu);
    steps.push({ phase: 'fail-closed-schema-check', ok: true });

    return {
      ok: true,
      durationMs: Date.now() - t0,
      commits: { nMinus1, nMinus1Source, n, nPlus1 },
      steps,
    };
  } finally {
    if (!opts.keepTemp) {
      rmSync(workRoot, { recursive: true, force: true });
    }
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.resolveFromGit && !opts.bootstrapCandidate && (!opts.nMinus1 || !opts.n || (!opts.nPlus1 && !opts.promoteDevDir))) {
    console.error('Usage: node tools/verify-stable-compat.mjs (--resolve-from-git [--n-plus-1 <ref> | --promote-dev <dir>] | --bootstrap-candidate <ref> | --n-minus-1 <ref> --n <ref> --n-plus-1 <ref>) [--switchframe-dir <dir>] [--repo <dir>] [--temp-root <dir>] [--json]');
    process.exit(2);
  }
  const result = runCompatibilityGate(opts);
  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const nm1Label = result.commits.nMinus1 ? `${result.commits.nMinus1.slice(0, 12)} [${result.commits.nMinus1Source}]` : '(none: bootstrap)';
    console.log(`Aperture Harness stable compatibility gate PASSED (${result.durationMs} ms)`);
    console.log(`  N-1: ${nm1Label} -> N: ${result.commits.n.slice(0, 12)} -> N+1: ${result.commits.nPlus1.slice(0, 12)} -> rollback N: OK`);
    for (const s of result.steps) {
      console.log(`  [PASS] ${s.phase}${s.generation ? ` (gen ${s.generation})` : ''}`);
    }
  }
}
