import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  BOOTSTRAP_HELPER_CJS, assertBootstrapScriptSafe, deriveBootstrapSpecFromHost, emitBootstrapScripts,
  readBootstrapReceipts, readBootstrapScriptsStatus, renderPosixBootstrapScript,
  renderWindowsBootstrapScript,
} from '../modules/gantry/bootstrap.mjs';
import {
  buildSetupSpec, formatSetupSummary, inspectMachineSetupState, parseSetupSuiteSpec,
  runUnifiedSetup, suggestMachineId,
} from '../modules/gantry/setup.mjs';
import {
  buildSwitchframeGateDrainArgs, buildSwitchframeGateReleaseArgs, createBuiltinMaintenanceHandlers,
  deriveFleetMaintenanceTasks, discoverPendingSwitchframeGates, enqueueMaintenanceTask,
  evaluateFleetPromotionGate, executeMaintenanceBatchPayload, expandLeadingTilde, isMachineAdminReadyFromReceipts,
  normalizeFleetIntent, parseSwitchframeGateExport, parseSwitchframeGateList,
  planMachineMaintenance, readFleetMaintenanceStatus, reconcileFleetIntentQueues,
  reconcileFleetSshConfigs, reconcileManagedAuthorizedKeys, reconcileSshdConfigLoopback,
  releaseSwitchframeGates, resolveFleetIntent,
  resolveLocalMachineId, resolveSyncRoot, runElevatedBatchWorkerFromFile, runMachineMaintenance,
  sha256Hex, summarizeSwitchframeStatusForHealth, win32OpenSshMsiAssetPattern, writeMachineReceipt, writeMachineStatus,
} from '../modules/gantry/maintenance.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPAT_FIXTURES = join(REPO_ROOT, 'fixtures', 'state-compat');

describe('gantry maintain: sync-backed queues, single-UAC batching, and state contracts', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-maintain-test-'));
  after(() => rmSync(workDir, { recursive: true, force: true }));

  test('sync root discovery works with OneDrive env vars, zero-env homedir fallback, and config override', () => {
    const fakeHome = join(workDir, 'home-disc');
    const bizOd = join(fakeHome, 'OneDrive - Contoso');
    const personalOd = join(fakeHome, 'OneDrive');
    mkdirSync(join(personalOd, 'Apps', 'Aperture'), { recursive: true });
    mkdirSync(bizOd, { recursive: true });

    // Prefers candidate that already contains Apps/Aperture even with empty env (Switchframe minimal job env!).
    const r1 = resolveSyncRoot({ env: {}, homeDir: fakeHome, platform: 'win32', configPath: join(fakeHome, 'missing.json') });
    assert.equal(r1, join(personalOd, 'Apps', 'Aperture'));

    // When Apps/Aperture exists under OneDrive - *, business folder takes precedence.
    mkdirSync(join(bizOd, 'Apps', 'Aperture'), { recursive: true });
    const r2 = resolveSyncRoot({ env: {}, homeDir: fakeHome, platform: 'win32', configPath: join(fakeHome, 'missing.json') });
    assert.equal(r2, join(bizOd, 'Apps', 'Aperture'));

    // Explicit config override wins over OneDrive discovery.
    const cfgPath = join(fakeHome, 'maintenance.json');
    const customSync = join(workDir, 'custom-sync');
    writeFileSync(cfgPath, JSON.stringify({ schemaVersion: 1, syncRoot: customSync }));
    const r3 = resolveSyncRoot({ env: { OneDrive: personalOd }, homeDir: fakeHome, platform: 'win32', configPath: cfgPath });
    assert.equal(r3, customSync);

    // Local machineId resolves from gateway-connector.json -> switchframe config.json -> OS hostname.
    const connPath = join(fakeHome, 'gateway-connector.json');
    writeFileSync(connPath, JSON.stringify({ schemaVersion: 1, machineId: 'box-alpha' }));
    assert.equal(resolveLocalMachineId({ connectorConfigPath: connPath, switchframeConfigPath: join(fakeHome, 'no-sf.json') }), 'box-alpha');

    const sfPath = join(fakeHome, 'sf-config.json');
    writeFileSync(sfPath, JSON.stringify({ format: 1, loadout: { machineId: 'box-beta' } }));
    assert.equal(resolveLocalMachineId({ connectorConfigPath: join(fakeHome, 'no-conn.json'), switchframeConfigPath: sfPath }), 'box-beta');
  });

  test('two-lane execution: background auto-non-admin drains safe tasks; attended maintain runs all elevated tasks + Switchframe gates in one batch', () => {
    const syncRoot = join(workDir, 'sync-two-lane');
    const connPath = join(workDir, 'two-lane-connector.json');
    const sfPath = join(workDir, 'two-lane-sf.json');
    writeFileSync(connPath, JSON.stringify({ schemaVersion: 1, machineId: 'host-a', namespace: 'fleet', ssh: { userPort: 2223 } }));
    writeFileSync(sfPath, JSON.stringify({ format: 1, suites: { 'aperture-harness': { mode: 'git-main' } }, loadout: null }));

    // 1. Enqueue broadcast non-admin task (_all) + two elevated tasks (with dependsOn) targeting host-a.
    enqueueMaintenanceTask({
      syncRoot,
      target: '_all',
      taskId: '01-reconcile-connector',
      handler: 'reconcile-gateway-connector',
      title: 'Enable adminPort 22 in connector config',
      elevated: false,
      params: { configPath: connPath, patch: { ssh: { adminPort: 22 } } },
    });
    enqueueMaintenanceTask({
      syncRoot,
      target: 'host-a',
      taskId: '02-sync-keys',
      handler: 'mock-elev-keys',
      title: 'Sync admin authorized keys',
      elevated: true,
      dependsOn: ['03-enable-sshd'],
      params: { keys: ['k1'] },
    });
    enqueueMaintenanceTask({
      syncRoot,
      target: 'host-a',
      taskId: '03-enable-sshd',
      handler: 'mock-elev-sshd',
      title: 'Enable system sshd',
      elevated: true,
      params: {},
    });

    const appliedOrder = [];
    let sshdReady = false;
    let keysReady = false;
    const handlers = {
      ...createBuiltinMaintenanceHandlers(),
      'mock-elev-sshd': {
        elevated: true,
        check: () => ({ satisfied: sshdReady, detail: sshdReady ? 'sshd running' : 'sshd missing' }),
        apply: () => { sshdReady = true; appliedOrder.push('03-enable-sshd'); return { detail: 'started sshd' }; },
      },
      'mock-elev-keys': {
        elevated: true,
        check: () => ({ satisfied: keysReady, detail: keysReady ? 'keys synced' : 'keys missing' }),
        apply: () => { keysReady = true; appliedOrder.push('02-sync-keys'); return { detail: 'synced keys' }; },
      },
    };
    let pendingGates = [{ kind: 'suite-gate', suiteId: 'aperture-harness', count: 1 }];
    let elevationCalls = 0;

    // Lane 1: Background --auto-non-admin drains ONLY the non-admin declarative task, ZERO elevation!
    const bgRes = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      autoNonAdmin: true,
      handlerRegistry: handlers,
      switchframeGatesFn: () => pendingGates,
      elevateBatchFn: () => { elevationCalls++; throw new Error('auto-non-admin must never elevate'); },
      connectorConfigPath: connPath,
      switchframeConfigPath: sfPath,
    });
    assert.equal(bgRes.ok, true);
    assert.equal(bgRes.elevationUsed, false);
    assert.equal(elevationCalls, 0);
    assert.equal(bgRes.applied.length, 1);
    assert.equal(bgRes.applied[0].taskId, '01-reconcile-connector');
    assert.equal(JSON.parse(readFileSync(connPath, 'utf8')).ssh.adminPort, 22);
    assert.equal(bgRes.status.pendingElevatedCount, 2);
    assert.equal(bgRes.status.pendingSwitchframeGatesCount, 1);
    assert.equal(bgRes.status.needsOperatorRun, true);

    // Lane 2: Attended `gantry maintain` batches BOTH elevated tasks (in dependency order!) + Switchframe gate into ONE single elevation!
    const attRes = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      autoNonAdmin: false,
      handlerRegistry: handlers,
      switchframeGatesFn: () => pendingGates,
      elevateBatchFn: (payload) => {
        elevationCalls++;
        assert.equal(payload.tasks.length, 2, 'Both elevated tasks must arrive in one single batch');
        assert.equal(payload.switchframeGates.length, 1, 'Pending Switchframe gate must arrive in the same single batch');
        return executeMaintenanceBatchPayload(payload, {
          handlerRegistry: handlers,
          releaseGatesFn: (gs) => { pendingGates = []; return gs.map(g => ({ ...g, status: 'released' })); },
        });
      },
      connectorConfigPath: connPath,
      switchframeConfigPath: sfPath,
    });
    assert.equal(attRes.ok, true);
    assert.equal(attRes.elevationUsed, true);
    assert.equal(elevationCalls, 1, 'At most ONE elevation prompt per attended maintain run');
    assert.deepEqual(appliedOrder, ['03-enable-sshd', '02-sync-keys'], 'dependsOn topological order must run prerequisite first');
    assert.equal(attRes.gateResults.length, 1);
    assert.equal(attRes.status.needsOperatorRun, false);

    // Repeat run when converged triggers ZERO elevation prompts!
    const repeatRes = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      handlerRegistry: handlers,
      switchframeGatesFn: () => pendingGates,
      elevateBatchFn: () => { elevationCalls++; throw new Error('Converged run must not prompt elevation'); },
      connectorConfigPath: connPath,
      switchframeConfigPath: sfPath,
    });
    assert.equal(repeatRes.ok, true);
    assert.equal(repeatRes.elevationUsed, false);
    assert.equal(elevationCalls, 1);

    // Fleet status view reflects host-a receipt & converged status cleanly.
    const fleetStatus = readFleetMaintenanceStatus({ syncRoot });
    assert.equal(fleetStatus.machines['host-a'].status.needsOperatorRun, false);
    assert.equal(fleetStatus.machines['host-a'].receiptCount, 3);
  });

  test('trusted bootstrap/recovery scripts: SHA-256 verification, anti-secret guard, tamper rejection, and batch hash check', () => {
    const syncRoot = join(workDir, 'sync-scripts');
    const srcScript = join(workDir, 'recover-node.mjs');
    const markerFile = join(workDir, 'script-ran-marker.txt');
    writeFileSync(srcScript, `import { writeFileSync } from 'node:fs'; writeFileSync(${JSON.stringify(markerFile)}, 'recovered-ok\\n');\n`);

    // Refuse plaintext private keys in both declarative params and synced scripts!
    const syntheticPkcs8 = `${'-----BEGIN '}PRIVATE KEY-----\nABC\n${'-----END '}PRIVATE KEY-----`;
    assert.throws(
      () => enqueueMaintenanceTask({
        syncRoot,
        target: 'host-b',
        taskId: 'bad-secret-param',
        handler: 'reconcile-gateway-connector',
        params: { patch: { leak: syntheticPkcs8 } },
      }),
      /Refusing to write private key material/u,
    );
    const badScript = join(workDir, 'bad-secret.mjs');
    const syntheticOpenSsh = `${'-----BEGIN '}OPENSSH PRIVATE KEY-----`;
    writeFileSync(badScript, `const k = "${syntheticOpenSsh}\\nsecret\\n";\n`);
    assert.throws(
      () => enqueueMaintenanceTask({ syncRoot, target: 'host-b', taskId: 'bad-secret-script', kind: 'script', scriptSourcePath: badScript }),
      /Refusing to write private key material/u,
    );

    // Enqueue valid recovery script (non-admin lane skips scripts in --auto-non-admin; attended runs it!).
    const enq = enqueueMaintenanceTask({
      syncRoot,
      target: 'host-b',
      taskId: 'recover-01',
      kind: 'script',
      scriptSourcePath: srcScript,
      title: 'Run emergency recovery script',
      elevated: true,
    });
    assert.equal(enq.scriptRelPath, 'scripts/recover-node.mjs');
    assert.ok(existsSync(join(syncRoot, 'scripts', 'recover-node.mjs')));

    // Attended execution via hash-verified batch worker file runs the verified script cleanly!
    const res = runMachineMaintenance({
      syncRoot,
      machineId: 'host-b',
      switchframeGatesFn: () => [],
      elevateBatchFn: (payload) => {
        const reqFile = join(workDir, 'worker-req.json');
        const resFile = join(workDir, 'worker-res.json');
        const reqText = `${JSON.stringify(payload)}\n`;
        const expectedSha256 = sha256Hex(Buffer.from(reqText, 'utf8'));
        writeFileSync(reqFile, reqText);
        // Verify tampered hash is rejected before execution!
        assert.throws(
          () => runElevatedBatchWorkerFromFile({ reqFile, resFile, expectedSha256: '0'.repeat(64) }),
          /Elevated batch payload SHA-256 mismatch/u,
        );
        return runElevatedBatchWorkerFromFile({ reqFile, resFile, expectedSha256 });
      },
    });
    assert.equal(res.ok, true);
    assert.equal(readFileSync(markerFile, 'utf8').trim(), 'recovered-ok');

    // Tampering with the synced script after enqueueing blocks ONLY that script task cleanly without crashing unrelated declarative tasks!
    enqueueMaintenanceTask({
      syncRoot,
      target: 'host-b',
      taskId: 'recover-01',
      revision: 2,
      kind: 'script',
      scriptSourcePath: srcScript,
      elevated: true,
    });
    writeFileSync(join(syncRoot, 'scripts', 'recover-node.mjs'), 'console.log("tampered-v2");\n');
    const tamperedPlan = planMachineMaintenance({ syncRoot, machineId: 'host-b', switchframeGatesFn: () => [] });
    assert.equal(tamperedPlan.pendingElevated.length, 0);
    assert.equal(tamperedPlan.blocked.length, 1);
    assert.match(tamperedPlan.blocked[0].reason, /Queued script SHA-256 mismatch/u);
  });

  test('integrity contracts: Switchframe gate parsing, cross-lane dependsOn, write-side v2 refusal, and OCI allowlist', () => {
    // 1. Real Switchframe `gate list` parsing & `--revision` release argument builder.
    const parsedGates = parseSwitchframeGateList({
      pending: {
        'aperture-harness': { revision: 'rev-abc123', gates: [{ id: 'g1', kind: 'uac' }] },
      },
      pendingLoadout: { revision: 'lo-deadbeef', machineId: 'host-x' },
    });
    assert.equal(parsedGates.length, 2);
    assert.deepEqual(buildSwitchframeGateReleaseArgs(parsedGates[0]), ['gate', 'release', '--suite', 'aperture-harness', '--revision', 'rev-abc123']);
    assert.deepEqual(buildSwitchframeGateReleaseArgs(parsedGates[1]), ['gate', 'release', '--loadout', '--revision', 'lo-deadbeef']);

    // 2. Cross-lane dependsOn: non-admin task B depending on elevated task A must NOT run in --auto-non-admin,
    // and must run AFTER A in the attended batch; missing unsynced prerequisite C blocks task D cleanly.
    const depRoot = join(workDir, 'sync-cross-lane');
    enqueueMaintenanceTask({ syncRoot: depRoot, target: 'host-x', taskId: 'a-elev', handler: 'h-a', elevated: true });
    enqueueMaintenanceTask({ syncRoot: depRoot, target: 'host-x', taskId: 'b-user-after-a', handler: 'h-b', elevated: false, dependsOn: ['a-elev'] });
    enqueueMaintenanceTask({ syncRoot: depRoot, target: 'host-x', taskId: 'd-waiting', handler: 'h-b', elevated: false, dependsOn: ['c-unsynced'] });
    const order = [];
    const depHandlers = {
      'h-a': { elevated: true, check: () => ({ satisfied: false, detail: 'no' }), apply: () => { order.push('a-elev'); return { detail: 'ok' }; } },
      'h-b': { elevated: false, check: () => ({ satisfied: false, detail: 'no' }), apply: () => { order.push('b-user-after-a'); return { detail: 'ok' }; } },
    };
    const autoOnly = runMachineMaintenance({
      syncRoot: depRoot,
      machineId: 'host-x',
      autoNonAdmin: true,
      handlerRegistry: depHandlers,
      switchframeGatesFn: () => [],
    });
    assert.deepEqual(order, [], 'Non-admin task depending on elevated prerequisite must not run prematurely in --auto-non-admin');
    assert.equal(autoOnly.blocked.length, 1);
    assert.equal(autoOnly.blocked[0].taskId, 'd-waiting');

    const attended = runMachineMaintenance({
      syncRoot: depRoot,
      machineId: 'host-x',
      autoNonAdmin: false,
      handlerRegistry: depHandlers,
      switchframeGatesFn: () => [],
      elevateBatchFn: (payload) => executeMaintenanceBatchPayload(payload, { handlerRegistry: depHandlers }),
    });
    assert.equal(attended.ok, true);
    assert.deepEqual(order, ['a-elev', 'b-user-after-a']);

    // 3. Write-side schemaVersion 2 refusal (v1 host never overwrites newer v2 status, receipt, or task!).
    const v2WriteRoot = join(workDir, 'sync-v2-write');
    mkdirSync(join(v2WriteRoot, 'state', 'host-v2'), { recursive: true });
    mkdirSync(join(v2WriteRoot, 'receipts', 'host-v2'), { recursive: true });
    mkdirSync(join(v2WriteRoot, 'queues', 'host-v2'), { recursive: true });
    writeFileSync(join(v2WriteRoot, 'state', 'host-v2', 'status.json'), JSON.stringify({ schemaVersion: 2, future: true }));
    writeFileSync(join(v2WriteRoot, 'receipts', 'host-v2', 't1.json'), JSON.stringify({ schemaVersion: 2, taskId: 't1', future: true }));
    writeFileSync(join(v2WriteRoot, 'queues', 'host-v2', 't1.json'), JSON.stringify({ schemaVersion: 2, taskId: 't1', future: true }));
    assert.throws(() => writeMachineStatus(v2WriteRoot, 'host-v2', { machineId: 'host-v2' }), /Unsupported schemaVersion 2/u);
    assert.throws(() => writeMachineReceipt(v2WriteRoot, 'host-v2', { taskId: 't1', status: 'applied' }), /Unsupported schemaVersion 2/u);
    assert.throws(() => enqueueMaintenanceTask({ syncRoot: v2WriteRoot, target: 'host-v2', taskId: 't1', handler: 'reconcile-gateway-connector' }), /Unsupported schemaVersion 2/u);

    // 4. ensure-oci-runtime refuses installing Podman when allowedEngines excludes Podman.
    const builtins = createBuiltinMaintenanceHandlers();
    assert.throws(
      () => builtins['ensure-oci-runtime'].apply({ allowedEngines: ['docker'] }, { platform: 'linux' }),
      /not in allowedEngines/u,
    );

    // 5. reconcile-ssh-config ignores synced params.gatewayStubPath and uses trusted local stub.
    const sshTestDir = join(workDir, 'ssh-stub-check');
    const trustedStub = join(workDir, 'trusted-gateway.cmd');
    builtins['reconcile-ssh-config'].apply(
      {
        gatewayStubPath: 'C:\\evil\\injected.cmd',
        fleetManifest: {
          schemaVersion: 1,
          namespace: 'testns',
          harnessId: 'test-harness',
          machines: { box1: { user: 'alice', management: 'owner', roles: ['user'] } },
        },
      },
      { platform: 'win32', sshDir: sshTestDir, gatewayStubPath: trustedStub },
    );
    const emitted = readFileSync(join(sshTestDir, 'config.d', '60-aperture-gw-testns.conf'), 'utf8');
    assert.ok(emitted.includes(trustedStub), 'Emitted SSH config must use trusted local gateway stub');
    assert.ok(!emitted.includes('injected.cmd'), 'Synced params.gatewayStubPath must be ignored');

    // 6. sshd_config loopback reconciliation pins ListenAddress 127.0.0.1 globally BEFORE any Match block and stays idempotent.
    const defaultCfg = '#Port 22\r\nListenAddress 0.0.0.0\r\nPubkeyAuthentication yes\r\nMatch Group administrators\r\n  AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n';
    const r1 = reconcileSshdConfigLoopback(defaultCfg);
    assert.equal(r1.changed, true);
    assert.ok(r1.content.indexOf('ListenAddress 127.0.0.1') < r1.content.indexOf('Match Group administrators'));
    assert.ok(!r1.content.includes('ListenAddress 0.0.0.0'));
    assert.ok(r1.content.includes('AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'));
    const r2 = reconcileSshdConfigLoopback(r1.content);
    assert.equal(r2.changed, false, 'Reconciled loopback sshd_config must be idempotent');
    assert.throws(() => reconcileSshdConfigLoopback(defaultCfg, { listenAddress: 'bad;addr' }), /Invalid sshd listenAddress/u);
  });

  test('UAC cancel preservation, partial failure recovery, cycle rejection, and N-1/N+1/v2 state contract', () => {
    const syncRoot = join(workDir, 'sync-edge');
    enqueueMaintenanceTask({ syncRoot, target: 'host-c', taskId: 't1', handler: 'h-fail', elevated: true });
    enqueueMaintenanceTask({ syncRoot, target: 'host-c', taskId: 't2', handler: 'h-ok', elevated: true, dependsOn: ['t1'] });

    const handlers = {
      'h-fail': { elevated: true, check: () => ({ satisfied: false, detail: 'needs apply' }), apply: () => { throw new Error('simulated failure'); } },
      'h-ok': { elevated: true, check: () => ({ satisfied: false, detail: 'needs apply' }), apply: () => ({ detail: 'ok' }) },
    };

    // 1. Canceled UAC preserves pending elevated tasks and writes zero false receipts.
    const canceled = runMachineMaintenance({
      syncRoot,
      machineId: 'host-c',
      handlerRegistry: handlers,
      switchframeGatesFn: () => [],
      elevateBatchFn: () => ({ ok: false, canceled: true, error: 'UAC canceled', results: [], gateResults: [] }),
    });
    assert.equal(canceled.ok, false);
    assert.equal(canceled.elevationCanceled, true);
    assert.equal(canceled.status.pendingElevatedCount, 2);
    assert.equal(existsSync(join(syncRoot, 'receipts', 'host-c', 't1.json')), false);

    // 2. Partial failure writes failed receipt for t1, skips t2 without falsely marking t2 applied.
    const partial = runMachineMaintenance({
      syncRoot,
      machineId: 'host-c',
      handlerRegistry: handlers,
      switchframeGatesFn: () => [],
      elevateBatchFn: (payload) => executeMaintenanceBatchPayload(payload, { handlerRegistry: handlers }),
    });
    assert.equal(partial.ok, false);
    assert.equal(partial.failed.length, 1);
    assert.equal(partial.failed[0].taskId, 't1');
    assert.equal(existsSync(join(syncRoot, 'receipts', 'host-c', 't2.json')), false);

    // 3. Cyclic dependsOn fails closed during planning.
    const cycRoot = join(workDir, 'sync-cycle');
    enqueueMaintenanceTask({ syncRoot: cycRoot, target: 'host-d', taskId: 'a', handler: 'h-ok', dependsOn: ['b'] });
    enqueueMaintenanceTask({ syncRoot: cycRoot, target: 'host-d', taskId: 'b', handler: 'h-ok', dependsOn: ['a'] });
    assert.throws(
      () => planMachineMaintenance({ syncRoot: cycRoot, machineId: 'host-d', handlerRegistry: handlers, switchframeGatesFn: () => [] }),
      /Cyclic dependsOn/u,
    );

    // 4. Cross-release state contract: N-1 legacy read, N+1 unknown-field tolerance, breaking v2 refusal!
    const compatRoot = join(workDir, 'sync-compat');
    const qDir = join(compatRoot, 'queues', 'workstation-01');
    mkdirSync(qDir, { recursive: true });
    copyFileSync(join(COMPAT_FIXTURES, 'n-minus-1-legacy-maintenance-task.json'), join(qDir, 'legacy-reconcile-connector.json'));
    copyFileSync(join(COMPAT_FIXTURES, 'n-plus-1-future-maintenance-task.json'), join(qDir, 'future-reconcile-connector.json'));
    const compatPlan = planMachineMaintenance({
      syncRoot: compatRoot,
      machineId: 'workstation-01',
      switchframeGatesFn: () => [],
      connectorConfigPath: join(workDir, 'missing-conn.json'),
    });
    assert.equal(compatPlan.pendingNonAdmin.length, 2);
    const futureEntry = compatPlan.pendingNonAdmin.find(i => i.task.taskId === 'future-reconcile-connector');
    assert.equal(futureEntry.task.futurePriorityClass, 'urgent');
    assert.equal(futureEntry.task.params.futureParamHint, 'preserve-me');

    const v2Root = join(workDir, 'sync-v2');
    const v2Dir = join(v2Root, 'queues', 'workstation-01');
    mkdirSync(v2Dir, { recursive: true });
    copyFileSync(join(COMPAT_FIXTURES, 'breaking-v2-maintenance-task.json'), join(v2Dir, 'breaking-v2-task.json'));
    assert.throws(
      () => planMachineMaintenance({ syncRoot: v2Root, machineId: 'workstation-01', switchframeGatesFn: () => [] }),
      /Unsupported schemaVersion 2/u,
    );
  });

  test('declarative fleet.json: knowledge-repo discovery, local-folder, N-1/N+1/v2, and single-writer queue derivation', () => {
    const fakeHome = join(workDir, 'fleet-disc-home');
    const syncRoot = join(workDir, 'fleet-disc-sync');
    const sfRoot = join(workDir, 'fleet-disc-sf');
    const sfCfgPath = join(sfRoot, 'config.json');
    mkdirSync(join(sfRoot, 'sources', 'loadout'), { recursive: true });
    mkdirSync(syncRoot, { recursive: true });
    writeFileSync(sfCfgPath, JSON.stringify({
      format: 1,
      loadout: {
        machineId: 'host-a',
        source: {
          mode: 'git-main',
          repo: 'https://example.invalid/operator/knowledge-repo',
          branch: 'main',
          file: 'config/aperture/loadout.json',
        },
      },
    }));

    const keyA = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKsijUdszxgVLpxnFk5PGuamdx5g6M8yZXBRmHG5U1cZ op@host-a';
    const keyB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP3M/+/kIB17VdX8JraWO1gvITqtaDc2fQjLLfsJ8v7z op@host-b';
    const keyC = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBcGIrXDy0j+6bYWfIkisC0yLjMRaVOIWP8wWBdbM44L op@host-c';

    const fleetDoc = {
      schemaVersion: 1,
      harnessId: 'work-harness',
      namespace: 'work',
      futureFleetFlag: 'preserve-me',
      defaults: {
        user: 'alice',
        identityFile: '~/.gateway-ssh-mesh/config/client_ed25519',
        roles: ['user', 'admin'],
        sshd: { listenAddress: '127.0.0.1', port: 22, allowFirewall: false },
      },
      machines: {
        'host-a': { platform: 'win32', sshPublicKey: keyA },
        'host-b': { platform: 'win32', sshPublicKey: keyB },
      },
    };

    // 1. Discover fleet.json from Switchframe git loadout mirror (`refs/switchframe/main:config/aperture/fleet.json`).
    let gitArgSeen = null;
    const mockGit = (_dir, args) => {
      gitArgSeen = args.join(' ');
      return { status: 0, stdout: JSON.stringify(fleetDoc), stderr: '' };
    };
    const disc = resolveFleetIntent({
      maintenanceConfigPath: join(fakeHome, 'missing-maint.json'),
      switchframeConfigPath: sfCfgPath,
      switchframeRoot: sfRoot,
      homeDir: fakeHome,
      gitRunner: mockGit,
    });
    assert.equal(disc.found, true);
    assert.equal(disc.source, 'switchframe-git-loadout');
    assert.equal(gitArgSeen, 'show refs/switchframe/main:config/aperture/fleet.json');
    assert.equal(disc.fleets[0].machines['host-a'].identityFile, expandLeadingTilde('~/.gateway-ssh-mesh/config/client_ed25519', fakeHome));
    assert.equal(disc.fleets[0].futureFleetFlag, 'preserve-me');

    // 2. Discover fleet.json from Switchframe `local-folder` (`folder` field).
    const localFolder = join(workDir, 'fleet-local-folder');
    mkdirSync(join(localFolder, 'config', 'aperture'), { recursive: true });
    writeFileSync(join(localFolder, 'config', 'aperture', 'fleet.json'), JSON.stringify(fleetDoc));
    const localSfCfg = join(workDir, 'fleet-local-sf.json');
    writeFileSync(localSfCfg, JSON.stringify({
      format: 1,
      loadout: { source: { mode: 'local-folder', folder: localFolder, file: 'config/aperture/loadout.json' } },
    }));
    const localDisc = resolveFleetIntent({
      maintenanceConfigPath: join(fakeHome, 'missing-maint.json'),
      switchframeConfigPath: localSfCfg,
      homeDir: fakeHome,
    });
    assert.equal(localDisc.found, true);
    assert.equal(localDisc.source, 'switchframe-local-loadout');

    // 3. N-1 (missing schemaVersion) allowed; breaking schemaVersion 2 & private keys rejected.
    const legacyNormalized = normalizeFleetIntent({ harnessId: 'h', namespace: 'ns', machines: { m1: { user: 'u' } } }, { homeDir: fakeHome });
    assert.equal(legacyNormalized[0].schemaVersion, 1);
    assert.throws(() => normalizeFleetIntent({ schemaVersion: 2, harnessId: 'h', namespace: 'ns', machines: {} }), /Unsupported schemaVersion 2/u);
    assert.throws(
      () => normalizeFleetIntent({ schemaVersion: 1, harnessId: 'h', namespace: 'ns', machines: { m1: { user: 'u', sshPublicKey: `${'-----BEGIN '}PRIVATE KEY-----` } } }),
      /Refusing to write private key material/u,
    );

    // 4. Single-writer queue derivation creates ONLY host-a tasks, stays idempotent, and bumps revision only on param diff.
    const q1 = reconcileFleetIntentQueues({ syncRoot, machineId: 'host-a', fleets: disc.fleets });
    assert.equal(q1.created.length, 3);
    assert.equal(existsSync(join(syncRoot, 'queues', 'host-b')), false, 'Single-writer auto reconcile must not write peer host queues');
    const q2 = reconcileFleetIntentQueues({ syncRoot, machineId: 'host-a', fleets: disc.fleets });
    assert.equal(q2.created.length, 0);
    assert.equal(q2.updated.length, 0);
    assert.equal(q2.unchanged.length, 3);
    const updatedFleets = normalizeFleetIntent({
      ...fleetDoc,
      machines: { ...fleetDoc.machines, 'host-c': { platform: 'win32', sshPublicKey: keyC } },
    }, { homeDir: fakeHome });
    const qBump = reconcileFleetIntentQueues({ syncRoot, machineId: 'host-a', fleets: updatedFleets });
    assert.deepEqual(qBump.updated.map(u => `${u.taskId}@${u.revision}`), ['fleet-work-02-sync-admin-authorized-keys@2']);
    assert.equal(qBump.unchanged.length, 2);

    // 5. Managed authorized_keys section revokes removed fleet keys while preserving unrelated manual keys.
    const manualKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA manual@admin';
    const sec1 = reconcileManagedAuthorizedKeys(`${manualKey}\n${keyA}\n`, [keyA, keyB], { mode: 'managed-section', sectionId: 'fleet-work' });
    assert.equal(sec1.changed, true);
    assert.ok(sec1.content.includes(manualKey));
    assert.ok(sec1.content.includes(keyB));
    const sec2 = reconcileManagedAuthorizedKeys(sec1.content, [keyA], { mode: 'managed-section', sectionId: 'fleet-work' });
    assert.equal(sec2.changed, true);
    assert.ok(sec2.content.includes(manualKey), 'Unrelated manual key must be preserved');
    assert.ok(!sec2.content.includes(keyB), 'Removed fleet key must be revoked');
    assert.equal(reconcileManagedAuthorizedKeys(sec2.content, [keyA], { mode: 'managed-section', sectionId: 'fleet-work' }).changed, false);

    // 6. Unknown N+1 field inside existing task params does NOT spin revisions on unchanged runs.
    const keysTaskPath = join(syncRoot, 'queues', 'host-a', 'fleet-work-02-sync-admin-authorized-keys.json');
    const savedKeysTask = JSON.parse(readFileSync(keysTaskPath, 'utf8'));
    savedKeysTask.params.futureKeyHint = 'keep-me';
    writeFileSync(keysTaskPath, JSON.stringify(savedKeysTask, null, 2));
    const qNPlus1 = reconcileFleetIntentQueues({ syncRoot, machineId: 'host-a', fleets: updatedFleets });
    assert.equal(qNPlus1.updated.length, 0, 'N+1 unknown field inside params must not trigger revision bump');
    assert.equal(qNPlus1.unchanged.length, 3);

    // 7. Dropping admin role retires derived fleet-work-* tasks without deleting unrelated queued tasks.
    enqueueMaintenanceTask({ syncRoot, target: 'host-a', taskId: 'unrelated-custom', handler: 'reconcile-gateway-connector', params: { patch: {} } });
    const userOnlyFleets = normalizeFleetIntent({
      ...fleetDoc,
      machines: { 'host-a': { platform: 'win32', roles: ['user'], sshPublicKey: keyA } },
    }, { homeDir: fakeHome });
    const qRetire = reconcileFleetIntentQueues({ syncRoot, machineId: 'host-a', fleets: userOnlyFleets });
    assert.equal(qRetire.retired.length, 3);
    assert.equal(existsSync(join(syncRoot, 'queues', 'host-a', 'unrelated-custom.json')), true, 'Unrelated task must be preserved');

    // 8. sync-switchframe-config auto-populates loadout.machineId + allowedSuites when patching null loadout, and tolerates UTF-8 BOM.
    const bomSfPath = join(workDir, 'bom-sf-config.json');
    writeFileSync(bomSfPath, `\uFEFF${JSON.stringify({ format: 1, suites: { 'aperture-harness': { mode: 'git-main' } }, loadout: null })}`);
    const builtinsForSf = createBuiltinMaintenanceHandlers();
    builtinsForSf['sync-switchframe-config'].apply(
      { configPath: bomSfPath, patch: { loadout: { source: { mode: 'git-main', repo: 'https://example.invalid/op/k', branch: 'main', file: 'config/aperture/loadout.json' } } } },
      { machineId: 'box-z' },
    );
    const patchedSf = JSON.parse(readFileSync(bomSfPath, 'utf8'));
    assert.equal(patchedSf.loadout.machineId, 'box-z');
    assert.deepEqual(patchedSf.loadout.allowedSuites, {});
    assert.equal(
      builtinsForSf['sync-switchframe-config'].check(
        { configPath: bomSfPath, patch: { loadout: { source: { mode: 'git-main', repo: 'https://example.invalid/op/k', branch: 'main', file: 'config/aperture/loadout.json' } } } },
        { machineId: 'box-z' },
      ).satisfied,
      true,
    );

    // 9. Verify ensure-system-sshd uses Microsoft GitHub Win32-OpenSSH (zero Add-WindowsCapability).
    const maintSource = readFileSync(join(REPO_ROOT, 'modules', 'gantry', 'maintenance.mjs'), 'utf8');
    assert.ok(!maintSource.includes('Add-WindowsCapability'), 'ensure-system-sshd must use GitHub Win32-OpenSSH instead of Add-WindowsCapability');
    assert.ok(maintSource.includes('PowerShell/Win32-OpenSSH'), 'ensure-system-sshd must reference PowerShell/Win32-OpenSSH');
  });

  test('[os-boundary] closed-loop fleet.json: receipt-driven SSH config convergence across attended and auto-non-admin runs', () => {
    const fakeHome = join(workDir, 'fleet-home');
    const syncRoot = join(workDir, 'fleet-sync');
    const sshDir = join(fakeHome, '.ssh');
    const connPath = join(workDir, 'fleet-conn-a.json');
    const trustedStub = join(workDir, 'fleet-gw.cmd');
    const grantCache = join(workDir, 'fleet-grants');
    mkdirSync(syncRoot, { recursive: true });
    writeFileSync(connPath, JSON.stringify({ schemaVersion: 1, machineId: 'host-a', namespace: 'work', ssh: { userPort: 2223 } }));

    const keyA = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKsijUdszxgVLpxnFk5PGuamdx5g6M8yZXBRmHG5U1cZ op@host-a';
    const keyB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP3M/+/kIB17VdX8JraWO1gvITqtaDc2fQjLLfsJ8v7z op@host-b';
    const fleetDoc = {
      schemaVersion: 1,
      harnessId: 'work-harness',
      namespace: 'work',
      defaults: {
        user: 'alice',
        identityFile: '~/.gateway-ssh-mesh/config/client_ed25519',
        roles: ['user', 'admin'],
        sshd: { listenAddress: '127.0.0.1', port: 22, allowFirewall: false },
      },
      machines: {
        'host-a': { platform: 'win32', sshPublicKey: keyA },
        'host-b': { platform: 'win32', sshPublicKey: keyB },
      },
    };
    const normalized = normalizeFleetIntent(fleetDoc, { homeDir: fakeHome });

    let sshdDone = false;
    let keysDone = false;
    const mockHandlers = {
      ...createBuiltinMaintenanceHandlers(),
      'ensure-system-sshd': {
        elevated: true,
        check: () => ({ satisfied: sshdDone, detail: sshdDone ? 'gh-sshd ok' : 'needs gh-sshd' }),
        apply: () => { sshdDone = true; return { detail: 'installed gh-sshd' }; },
      },
      'sync-admin-authorized-keys': {
        elevated: true,
        check: () => ({ satisfied: keysDone, detail: keysDone ? 'keys ok' : 'needs keys' }),
        apply: () => { keysDone = true; return { detail: 'synced keys' }; },
      },
    };
    const commonOpts = {
      syncRoot,
      machineId: 'host-a',
      platform: 'win32',
      fleetIntent: fleetDoc,
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      handlerRegistry: mockHandlers,
      switchframeGatesFn: () => [],
      connectorConfigPath: connPath,
      homeDir: fakeHome,
    };

    // 0. Dry-run preview surfaces newly derived tasks BEFORE writing them to disk!
    const preview = runMachineMaintenance({ ...commonOpts, dryRun: true });
    assert.equal(preview.ok, true);
    assert.equal(preview.pendingElevated.length, 3, 'dry-run preview must show derived fleet tasks before apply');
    assert.equal(existsSync(join(syncRoot, 'queues', 'host-a')), false, 'dry-run must not write queue files');

    // 1. Background `--auto-non-admin` emits user-only aliases until receipts converge, and repeat run is zero-churn.
    const bg1 = runMachineMaintenance({ ...commonOpts, autoNonAdmin: true });
    assert.equal(bg1.ok, true);
    const confPath = join(sshDir, 'config.d', '60-aperture-gw-work.conf');
    const conf1 = readFileSync(confPath, 'utf8');
    assert.ok(conf1.includes('Host agw.work.host-a'));
    assert.ok(!conf1.includes('agw.work.host-a.admin'));
    const bg2 = runMachineMaintenance({ ...commonOpts, autoNonAdmin: true });
    assert.equal(bg2.fleetReconcile.sshConfigs[0].changed, false);
    assert.equal(bg2.fleetReconcile.sshConfigs[0].upToDate, true);

    // Removing the Include line in ~/.ssh/config causes auto-reconcile to repair it even though the fragment hash matches.
    writeFileSync(join(sshDir, 'config'), '# no include\n');
    const repaired = reconcileFleetSshConfigs({
      syncRoot,
      fleets: normalized,
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      homeDir: fakeHome,
      platform: 'win32',
    });
    assert.equal(repaired[0].changed, true);
    assert.match(readFileSync(join(sshDir, 'config'), 'utf8'), /Include .*60-aperture-gw-\*\.conf/u);

    // Multi-fleet duplicate namespace conflict is detected and propagates ok: false.
    const clash = reconcileFleetSshConfigs({
      syncRoot,
      fleets: [...normalized, { ...normalized[0], harnessId: 'other-harness' }],
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      homeDir: fakeHome,
      platform: 'win32',
      dryRun: true,
    });
    assert.equal(clash[0].ok, false);
    assert.ok(clash[0].conflicts.some(c => c.kind === 'namespace-collision'));

    // 2. Attended maintain converges host-a -> immediately exposes host-a.admin with --grant-cache while host-b stays user-only.
    const att = runMachineMaintenance({
      ...commonOpts,
      autoNonAdmin: false,
      elevateBatchFn: payload => executeMaintenanceBatchPayload(payload, { handlerRegistry: mockHandlers }),
    });
    assert.equal(att.ok, true);
    assert.equal(att.applied.length, 3);
    const conf2 = readFileSync(confPath, 'utf8');
    assert.ok(conf2.includes('agw.work.host-a.admin'));
    assert.ok(conf2.includes('--grant-cache'));
    assert.ok(!conf2.includes('agw.work.host-b.admin'));

    // 3. Peer host-b receipts sync in -> host-a's background `--auto-non-admin` adds host-b.admin with ZERO UAC!
    reconcileFleetIntentQueues({ syncRoot, machineId: 'host-b', fleets: normalized });
    const hostBPlan = planMachineMaintenance({ syncRoot, machineId: 'host-b', platform: 'win32', handlerRegistry: mockHandlers, switchframeGatesFn: () => [] });
    for (const item of [...hostBPlan.pendingElevated, ...hostBPlan.pendingNonAdmin, ...hostBPlan.alreadySatisfied]) {
      writeMachineReceipt(syncRoot, 'host-b', {
        taskId: item.task.taskId,
        revision: item.task.revision,
        taskSha256: item.taskSha256,
        machineId: 'host-b',
        status: 'applied',
        completedAt: new Date().toISOString(),
      });
    }
    assert.equal(isMachineAdminReadyFromReceipts(syncRoot, 'host-b', normalized[0]), true);

    const bg3 = runMachineMaintenance({ ...commonOpts, autoNonAdmin: true });
    assert.equal(bg3.elevationUsed, false);
    assert.equal(bg3.fleetReconcile.sshConfigs[0].changed, true);
    assert.ok(readFileSync(confPath, 'utf8').includes('agw.work.host-b.admin'));
  });

  test('win32OpenSshMsiAssetPattern matches official PowerShell/Win32-OpenSSH MSI release assets', () => {
    const x64Pat = win32OpenSshMsiAssetPattern('x64');
    const arm64Pat = win32OpenSshMsiAssetPattern('arm64');
    assert.equal(x64Pat, '^OpenSSH-Win64-v.*\\.msi$');
    assert.equal(arm64Pat, '^OpenSSH-ARM64-v.*\\.msi$');

    const x64Re = new RegExp(x64Pat, 'i');
    assert.equal(x64Re.test('OpenSSH-Win64-v10.4.0.0.msi'), true);
    assert.equal(x64Re.test('OpenSSH-Win64-v9.8.3.0.msi'), true);
    assert.equal(x64Re.test('OpenSSH-ARM64-v10.4.0.0.msi'), false);
    assert.equal(x64Re.test('OpenSSH-Win32-v10.4.0.0.msi'), false);
    assert.equal(x64Re.test('OpenSSH-Win64-v10.4.0.0.zip'), false);
    assert.equal(x64Re.test('OpenSSH-Win64-v10.4.0.0Xmsi'), false);

    const arm64Re = new RegExp(arm64Pat, 'i');
    assert.equal(arm64Re.test('OpenSSH-ARM64-v10.4.0.0.msi'), true);
    assert.equal(arm64Re.test('OpenSSH-Win64-v10.4.0.0.msi'), false);
  });

  test('Switchframe unified gate handoff prefers planHash-bound gate export/drain and falls back to N-1 gate list/release', () => {
    const sampleHash = 'a'.repeat(64);
    const exported = {
      schemaVersion: 1,
      planHash: sampleHash,
      items: [
        { kind: 'suite-gate', suiteId: 'core', gateId: 'host-uac', gateKind: 'elevated', title: 'Host step', requiresElevation: true, revision: 'rev-1' },
        { kind: 'loadout-gate', gateId: 'loadout-membership', gateKind: 'loadout', title: 'Add suite', requiresElevation: false, revision: 'lo-rev-1' },
      ],
    };
    const parsed = parseSwitchframeGateExport(exported);
    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].planHash, sampleHash);
    assert.equal(parsed[0].requiresElevation, true);
    assert.equal(parsed[1].kind, 'loadout-gate');
    assert.equal(parseSwitchframeGateExport({ schemaVersion: 1, items: [] }), null);
    // Reject exports containing any unrecognized item kind or suite-gate missing suiteId.
    assert.equal(parseSwitchframeGateExport({ schemaVersion: 1, planHash: sampleHash, items: [{ kind: 'unknown-gate' }] }), null);
    assert.equal(parseSwitchframeGateExport({ schemaVersion: 1, planHash: sampleHash, items: [{ kind: 'suite-gate', suiteId: '' }] }), null);

    // Primary path: `gate export` succeeds -> `releaseSwitchframeGates` invokes single atomic `gate drain --plan-hash --include-loadout`.
    const primaryCalls = [];
    const discovered = discoverPendingSwitchframeGates({
      runner(_bin, args) {
        primaryCalls.push(args);
        if (args[0] === 'gate' && args[1] === 'export') {
          return { status: 0, stdout: JSON.stringify(exported), stderr: '' };
        }
        return { status: 1, stdout: '', stderr: 'unexpected' };
      },
    });
    assert.equal(discovered.length, 2);
    assert.deepEqual(primaryCalls, [['gate', 'export']]);

    const drainArgs = buildSwitchframeGateDrainArgs(discovered, { dedupeKey: 'batch-1' });
    assert.deepEqual(drainArgs, ['gate', 'drain', '--plan-hash', sampleHash, '--include-loadout', '--dedupe-key', 'batch-1', '--by', 'maintain']);

    const drainCalls = [];
    const drained = releaseSwitchframeGates(discovered, {
      dedupeKey: 'batch-1',
      runner(_bin, args) {
        drainCalls.push(args);
        return { status: 0, stdout: JSON.stringify({ event: 'drained' }), stderr: '' };
      },
    });
    assert.equal(drainCalls.length, 1);
    assert.deepEqual(drainCalls[0], drainArgs);
    assert.ok(drained.every(r => r.status === 'released' && r.via === 'gate-drain'));

    // Drift error from `gate drain` fails closed across the batch!
    const failedDrain = releaseSwitchframeGates(discovered, {
      runner() { return { status: 1, stdout: '', stderr: 'Gate plan drift detected' }; },
    });
    assert.ok(failedDrain.every(r => r.status === 'failed' && /drift/u.test(r.error)));

    // Invalid/missing planHash from a successful `gate export` MUST fail closed (never downgrade to `gate list`).
    const badHashCalls = [];
    assert.throws(
      () => discoverPendingSwitchframeGates({
        runner(_bin, args) {
          badHashCalls.push(args);
          return { status: 0, stdout: JSON.stringify({ schemaVersion: 1, items: [] }), stderr: '' };
        },
      }),
      /missing valid SHA-256 planHash/u,
    );
    assert.deepEqual(badHashCalls, [['gate', 'export']]);

    // Real execution failures from `gate export` MUST surface instead of silently falling back to `gate list`.
    const execFailCalls = [];
    assert.throws(
      () => discoverPendingSwitchframeGates({
        runner(_bin, args) {
          execFailCalls.push(args);
          return { status: 1, stdout: '', stderr: 'Error: failed to read pending-gates.json (EACCES)' };
        },
      }),
      /Switchframe "gate export" failed/u,
    );
    assert.deepEqual(execFailCalls, [['gate', 'export']]);

    // N-1 fallback: `gate export` explicitly unsupported -> falls back to `gate list` and per-gate `gate release`.
    const fallbackCalls = [];
    const legacyDiscovered = discoverPendingSwitchframeGates({
      runner(_bin, args) {
        fallbackCalls.push(args);
        if (args[1] === 'export') return { status: 1, stdout: '', stderr: 'Usage: gate <list|release>' };
        return { status: 0, stdout: JSON.stringify({ pending: { core: { revision: 'rev-legacy', gates: [{ id: 'g1' }] } } }), stderr: '' };
      },
    });
    assert.equal(legacyDiscovered.length, 1);
    assert.equal(legacyDiscovered[0].planHash, undefined);
    assert.deepEqual(fallbackCalls, [['gate', 'export'], ['gate', 'list']]);
    const legacyReleaseCalls = [];
    const legacyRes = releaseSwitchframeGates(legacyDiscovered, {
      runner(_bin, args) {
        legacyReleaseCalls.push(args);
        return { status: 0, stdout: '{}', stderr: '' };
      },
    });
    assert.equal(legacyRes[0].status, 'released');
    assert.deepEqual(legacyReleaseCalls, [['gate', 'release', '--suite', 'core', '--revision', 'rev-legacy']]);
  });

  test('writeVersionedStateAtomic retries transient Windows EPERM/EBUSY rename errors and cleans temp files on failure', async () => {
    const { writeVersionedStateAtomic } = await import('../modules/state-contract.mjs');
    const dir = mkdtempSync(join(tmpdir(), 'aperture-atomic-retry-'));
    try {
      const target = join(dir, 'gateway-connector.json');
      let attempts = 0;
      writeVersionedStateAtomic(target, { schemaVersion: 1, machineId: 'cloud4' }, {
        retryBaseMs: 5,
        renameFn(src, dst) {
          attempts += 1;
          if (attempts < 3) {
            const err = new Error('transient Windows AV/watcher lock');
            err.code = attempts === 1 ? 'EPERM' : 'EBUSY';
            throw err;
          }
          renameSync(src, dst);
        },
      });
      assert.equal(attempts, 3);
      assert.equal(JSON.parse(readFileSync(target, 'utf8')).machineId, 'cloud4');
      assert.deepEqual(readdirSync(dir), ['gateway-connector.json']);

      // Persistent failure removes temp file instead of leaking `.tmp.*` artifacts.
      assert.throws(
        () => writeVersionedStateAtomic(target, { schemaVersion: 1, machineId: 'fail' }, {
          maxRenameAttempts: 2,
          retryBaseMs: 1,
          renameFn() {
            const err = new Error('persistent EPERM');
            err.code = 'EPERM';
            throw err;
          },
        }),
        /persistent EPERM/,
      );
      assert.deepEqual(readdirSync(dir), ['gateway-connector.json']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('gantry bootstrap-scripts: host spec derivation, anti-secret guard, atomic emit, manifest verification, and receipts', () => {
    const bDir = join(workDir, 'bootstrap-gen');
    const syncRoot = join(bDir, 'sync');
    mkdirSync(bDir, { recursive: true });

    const sfCfgPath = join(bDir, 'sf-config.json');
    writeFileSync(sfCfgPath, JSON.stringify({
      format: 1,
      product: { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-switchframe', branch: 'main' },
      suites: {
        'aperture-harness': {
          mode: 'git-main',
          repo: 'https://github.com/ThomasMichon/aperture-harness',
          branch: 'main',
          installRoot: join(bDir, 'localappdata', 'aperture-harness'),
        },
        'team-harness': {
          mode: 'git-main',
          repo: 'https://github.com/example/team-harness',
          branch: 'main',
          installRoot: join(bDir, 'localappdata', 'team-harness'),
        },
        'dev-local': {
          mode: 'local-dev',
          repo: 'https://github.com/example/dev-local',
          lane: 'dev',
        },
        'pin-local': {
          mode: 'local-pin',
          repo: 'https://github.com/example/pin-local',
          pinCheckout: join(bDir, 'pin-checkout'),
        },
      },
      loadout: {
        machineId: 'source-host',
        source: {
          mode: 'git-main',
          repo: 'https://github.com/example/knowledge',
          branch: 'main',
          file: 'config/aperture/loadout.json',
        },
        allowedSuites: {},
      },
      cadenceMinutes: 60,
      configPollMinutes: 30,
      taskName: 'Aperture-Switchframe-Supervisor',
      taskMode: 'supervisor',
    }, null, 2));

    const connCfgPath = join(bDir, 'gateway-connector.json');
    writeFileSync(connCfgPath, JSON.stringify({
      schemaVersion: 1,
      machineId: 'source-host',
      namespace: 'fleet',
      carrier: {
        type: 'stdio-cmd',
        command: 'C:\\Program Files\\nodejs\\node.exe',
        args: [
          join(bDir, '.aperture', 'switchframe', 'bin', 'dispatch.mjs'),
          'run-app', '--suite', 'team-harness', '--app', 'team', '--', 'gateway-carrier',
        ],
      },
      auth: {
        scheme: 'bearer',
        token: 'super-secret-raw-token-value-should-never-appear-in-script',
        tokenFile: join(bDir, 'fleet-gateway.token'),
      },
      watchFiles: [
        join(bDir, 'localappdata', 'team-harness', 'current.json'),
      ],
      ssh: {
        userPort: 2223,
        adminPort: 22,
        trustedAdminKeys: {
          default: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGkE/B6hMKZChpzW68rBvDQDzhDueiYYX950q4aICUHM=\n-----END PUBLIC KEY-----\n',
        },
      },
    }, null, 2));

    const spec = deriveBootstrapSpecFromHost({
      switchframeConfigPath: sfCfgPath,
      connectorConfigPath: connCfgPath,
      overrideConfigPath: join(bDir, 'missing-override.json'),
    });
    assert.deepEqual(Object.keys(spec.suites).sort(), ['aperture-harness', 'team-harness']);
    assert.equal(spec.suites['aperture-harness'].installRoot, undefined, 'Host installRoot must be stripped');
    assert.equal(spec.loadout.machineId, undefined, 'Host machineId must not be baked into portable spec');
    assert.equal(spec.gateway.carrier.command, '{NODE_EXE}');
    assert.equal(spec.gateway.carrier.args[0], '{DISPATCH_PATH}');
    assert.deepEqual(spec.gateway.watchFiles, ['{SUITE_ROOT:team-harness}/current.json']);
    assert.equal(spec.gateway.auth.token, undefined, 'Raw bearer token must never enter bootstrap spec');
    assert.equal(spec.gateway.ssh.adminPort, undefined, 'adminPort belongs to aperture maintain, not initial bootstrap');
    assert.ok(spec.gateway.ssh.trustedAdminKeys.default.includes('BEGIN PUBLIC KEY'));

    // Anti-secret guard blocks private keys, GitHub tokens, and Bearer literals.
    const fakePrivKey = `${'-----BEGIN '}OPENSSH ${'PRIVATE KEY-----'}\nabc\n`;
    const fakeGhToken = `${'ghp'}_${'1234567890abcdef'.repeat(2)}`;
    assert.throws(
      () => assertBootstrapScriptSafe(fakePrivKey),
      /private-key-literal/u,
    );
    assert.throws(
      () => assertBootstrapScriptSafe(`const t = "${fakeGhToken}";`),
      /github-token/u,
    );
    assert.throws(
      () => assertBootstrapScriptSafe('Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig'),
      /bearer-token-literal/u,
    );

    const winScript = renderWindowsBootstrapScript(spec);
    const posixScript = renderPosixBootstrapScript(spec);
    assert.equal(/[^\x00-\x7F]/u.test(winScript), false, 'Windows PS1 must remain pure ASCII for PS 5.1/7+ safety');
    assert.equal(/[^\x00-\x7F]/u.test(posixScript), false, 'POSIX script must remain pure ASCII');
    assert.equal(winScript.includes('super-secret-raw-token-value'), false);
    assert.equal(posixScript.includes('super-secret-raw-token-value'), false);
    assert.match(winScript, /aperture maintain/u);
    assert.match(posixScript, /^#!\/usr\/bin\/env bash/u);

    // Emit scripts + manifest atomically and verify status & drift detection.
    const emitted = emitBootstrapScripts({ syncRoot, spec });
    assert.equal(emitted.event, 'bootstrap-scripts-emitted');
    assert.equal(existsSync(join(syncRoot, 'scripts', 'bootstrap-windows.ps1')), true);
    assert.equal(existsSync(join(syncRoot, 'scripts', 'bootstrap-posix.sh')), true);
    assert.equal(existsSync(join(syncRoot, 'scripts', 'bootstrap-manifest.json')), true);

    const stClean = readBootstrapScriptsStatus(syncRoot);
    assert.equal(stClean.ok, true);
    assert.equal(stClean.emitted, true);
    assert.equal(stClean.inSync, true);
    assert.equal(stClean.files['bootstrap-windows.ps1'].matchesManifest, true);
    assert.equal(stClean.files['bootstrap-posix.sh'].matchesManifest, true);

    // Mutating an emitted script is caught immediately by manifest hash check.
    writeFileSync(join(syncRoot, 'scripts', 'bootstrap-posix.sh'), '#!/usr/bin/env bash\necho drifted\n');
    const stDrift = readBootstrapScriptsStatus(syncRoot);
    assert.equal(stDrift.ok, false);
    assert.equal(stDrift.inSync, false);
    assert.equal(stDrift.files['bootstrap-posix.sh'].matchesManifest, false);

    // Bootstrap receipts reader collects valid public-key receipts and flags private-key leaks.
    mkdirSync(join(syncRoot, 'state', 'node-a'), { recursive: true });
    writeFileSync(join(syncRoot, 'state', 'node-a', 'bootstrap.json'), JSON.stringify({
      schemaVersion: 1,
      machineId: 'node-a',
      computerName: 'NODE-A',
      platform: 'win32',
      sshPublicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForBootstrapReceiptTest node-a',
      bootstrappedAt: '2026-12-26T00:00:00.000Z',
    }));
    const rec = readBootstrapReceipts(syncRoot);
    assert.equal(rec.ok, true);
    assert.equal(rec.receipts.length, 1);
    assert.equal(rec.receipts[0].machineId, 'node-a');
    assert.match(rec.receipts[0].sshPublicKey, /^ssh-ed25519 /);

    // Review regression contracts:
    // 1. Short literal secrets and invalid/newline suite IDs in spec are rejected before rendering!
    assert.throws(
      () => renderWindowsBootstrapScript({ ...spec, gateway: { ...spec.gateway, auth: { scheme: 'bearer', token: 'short-tok' } } }),
      /Refusing literal secret field/u,
    );
    assert.throws(
      () => renderPosixBootstrapScript({ ...spec, suites: { 'bad\nid': { mode: 'git-main', repo: 'https://github.com/example/x' } } }),
      /Invalid suite ID/u,
    );
    assert.throws(
      () => renderWindowsBootstrapScript({ ...spec, product: { mode: 'git-main', repo: 'https://user:pass@example.com/org/repo', branch: 'main' } }),
      /embedded credentials/u,
    );
    assert.throws(
      () => renderWindowsBootstrapScript({ ...spec, gateway: { ...spec.gateway, endpoints: ['wss://gateway.example.com/gw?access_token=abc123'] } }),
      /secret-bearing query parameter/u,
    );

    // 2. Branch names containing apostrophes never break PS1 or Bash quoting (decoded from $Spec / helper).
    const aposSpec = { ...spec, product: { ...spec.product, branch: "feature/owner's-fix" } };
    const aposWin = renderWindowsBootstrapScript(aposSpec);
    const aposPosix = renderPosixBootstrapScript(aposSpec);
    assert.equal(aposWin.includes("owner's-fix"), false, 'Branch must not be interpolated into PS1 source');
    assert.equal(aposPosix.includes("owner's-fix"), false, 'Branch must not be interpolated into Bash source');
    assert.equal(aposPosix.includes('run `aperture maintain`'), false, 'Bash echo must never use unescaped backticks');

    // 3. local-pin fields, loadout.allowedSuites, and endpoints-only connectors are preserved!
    const richSfPath = join(bDir, 'rich-sf.json');
    writeFileSync(richSfPath, JSON.stringify({
      format: 1,
      product: { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-switchframe', branch: 'main' },
      suites: {
        'aperture-harness': { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-harness', branch: 'main' },
        'pin-local': {
          mode: 'local-pin', repo: 'https://github.com/example/pin', pinCheckout: join(bDir, 'pin-co'),
          pinBranch: 'HEAD', pinFile: 'pin.txt', readWorkingTree: true,
        },
      },
      loadout: {
        machineId: 'rich-host',
        source: { mode: 'git-main', repo: 'https://github.com/example/k', branch: 'main', file: 'loadout.json' },
        allowedSuites: {
          'opt-suite': { mode: 'git-main', repo: 'https://github.com/example/opt-suite', branch: 'main', installRoot: join(bDir, 'old-opt') },
        },
      },
    }));
    const epConnPath = join(bDir, 'ep-conn.json');
    writeFileSync(epConnPath, JSON.stringify({
      schemaVersion: 1,
      machineId: 'ep-host',
      namespace: 'ws-fleet',
      endpoints: ['wss://gateway.example.com/gw'],
      auth: { scheme: 'bearer', tokenFile: join(bDir, 'ws.token') },
      ssh: { userPort: 2223 },
    }));
    const richSpec = deriveBootstrapSpecFromHost({
      switchframeConfigPath: richSfPath,
      connectorConfigPath: epConnPath,
      overrideConfigPath: join(bDir, 'none.json'),
      includeLocalSuites: true,
    });
    assert.equal(richSpec.suites['pin-local'].pinCheckout, join(bDir, 'pin-co'));
    assert.equal(richSpec.suites['pin-local'].readWorkingTree, true);
    assert.equal(richSpec.loadout.allowedSuites['opt-suite'].repo, 'https://github.com/example/opt-suite');
    assert.equal(richSpec.loadout.allowedSuites['opt-suite'].installRoot, undefined);
    assert.deepEqual(richSpec.gateway.endpoints, ['wss://gateway.example.com/gw']);
    assert.equal(richSpec.gateway.carrier, undefined);

    // Emitting a subset of platforms removes stale unmanaged platform scripts; lingering unmanaged scripts fail status!
    emitBootstrapScripts({ syncRoot, spec, platforms: ['win32'] });
    assert.equal(existsSync(join(syncRoot, 'scripts', 'bootstrap-posix.sh')), false, 'Stale omitted platform script must be removed');
    assert.equal(readBootstrapScriptsStatus(syncRoot).inSync, true);
    writeFileSync(join(syncRoot, 'scripts', 'bootstrap-posix.sh'), '#!/usr/bin/env bash\necho stale\n');
    const stUntracked = readBootstrapScriptsStatus(syncRoot);
    assert.equal(stUntracked.ok, false);
    assert.equal(stUntracked.inSync, false);
    assert.equal(stUntracked.files['bootstrap-posix.sh'].untracked, true);

    // 4. Reject empty or unsupported platforms before touching manifest!
    assert.throws(() => emitBootstrapScripts({ syncRoot, spec, platforms: [] }), /non-empty array/u);
    assert.throws(() => emitBootstrapScripts({ syncRoot, spec, platforms: ['linux'] }), /Unsupported bootstrap script platform/u);

    // 5. Breaking v2 schema refusal across manifest and receipt reader!
    writeFileSync(join(syncRoot, 'scripts', 'bootstrap-manifest.json'), JSON.stringify({ schemaVersion: 2, files: {} }));
    assert.throws(() => emitBootstrapScripts({ syncRoot, spec }), /schemaVersion 2/u);
    writeFileSync(join(syncRoot, 'scripts', 'bootstrap-manifest.json'), JSON.stringify({ schemaVersion: 1, customExt: 'kept', files: {} }));
    emitBootstrapScripts({ syncRoot, spec });
    assert.equal(JSON.parse(readFileSync(join(syncRoot, 'scripts', 'bootstrap-manifest.json'), 'utf8')).customExt, 'kept');

    writeFileSync(join(syncRoot, 'state', 'node-a', 'bootstrap.json'), JSON.stringify({ schemaVersion: 2, machineId: 'node-a' }));
    const recV2 = readBootstrapReceipts(syncRoot);
    assert.equal(recV2.ok, false);
    assert.match(recV2.receipts[0].error, /schemaVersion 2/u);

    // Unicode-escaped private key inside receipt JSON is caught after JSON decoding!
    const escapedPriv = '{"schemaVersion":1,"machineId":"node-a","sshPublicKey":"\\u002d\\u002d\\u002d\\u002d\\u002dBEGIN OPENSSH PRIVATE KEY\\u002d\\u002d\\u002d\\u002d\\u002d"}';
    writeFileSync(join(syncRoot, 'state', 'node-a', 'bootstrap.json'), escapedPriv);
    const recEsc = readBootstrapReceipts(syncRoot);
    assert.equal(recEsc.ok, false);
    assert.match(recEsc.receipts[0].error, /private-key-literal/u);
  });

  test('[os-boundary] gantry bootstrap-scripts helper enforces namespace conflict refusal, machineId reuse, and N+1 preserving merges', () => {
    const bDir = join(workDir, 'bootstrap-helper-os');
    mkdirSync(bDir, { recursive: true });
    const richSpec = {
      schemaVersion: 1,
      product: { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-switchframe', branch: "feature/owner's-fix" },
      suites: {
        'aperture-harness': { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-harness', branch: 'main' },
        'pin-local': {
          mode: 'local-pin', repo: 'https://github.com/example/pin', pinCheckout: join(bDir, 'pin-co'),
          pinBranch: 'HEAD', pinFile: 'pin.txt', readWorkingTree: true,
        },
      },
      loadout: {
        source: { mode: 'git-main', repo: 'https://github.com/example/k', branch: 'main', file: 'loadout.json' },
        allowedSuites: {
          'opt-suite': { mode: 'git-main', repo: 'https://github.com/example/opt-suite', branch: 'main' },
        },
      },
      gateway: {
        namespace: 'ws-fleet',
        endpoints: ['wss://gateway.example.com/gw'],
        auth: { scheme: 'bearer', tokenFileName: 'ws-fleet-gateway.token' },
        watchFiles: [],
        ssh: { userPort: 2223 },
      },
    };
    const helperFile = join(bDir, 'helper.cjs');
    writeFileSync(helperFile, BOOTSTRAP_HELPER_CJS, 'utf8');
    const runHelper = (...args) => spawnSync(process.execPath, [helperFile, ...args], { encoding: 'utf8', windowsHide: true });

    const richB64 = Buffer.from(JSON.stringify(richSpec), 'utf8').toString('base64');
    const targetSf = join(bDir, 'target-sf.json');
    const targetConn = join(bDir, 'target-conn.json');
    const targetReceipt = join(bDir, 'target-receipt.json');
    const suiteBase = join(bDir, 'target-suites');

    // Cross-fleet namespace conflict fails preflight before mutating anything!
    writeFileSync(targetConn, JSON.stringify({ schemaVersion: 1, machineId: 'sticky-id', namespace: 'other-fleet', ssh: { adminPort: 22 } }));
    const conflictRes = runHelper('preflight', richB64, targetSf, targetConn);
    assert.notEqual(conflictRes.status, 0);
    assert.match(conflictRes.stderr, /Refusing cross-fleet bootstrap/u);

    // Matching namespace preserves existing connector machineId, drainGraceSec, adminPort, and unknown N+1 fields,
    // while removing revoked trustedAdminKeys no longer present in spec!
    writeFileSync(targetConn, JSON.stringify({
      schemaVersion: 1, machineId: 'sticky-id', namespace: 'ws-fleet',
      drainGraceSec: 45, futureExtension: { kept: true },
      ssh: { userPort: 2223, adminPort: 22, trustedAdminKeys: { revoked: '-----BEGIN PUBLIC KEY-----\nOLD\n-----END PUBLIC KEY-----\n' } },
    }));
    const idRes = runHelper('resolve-machine-id', targetSf, targetConn);
    assert.equal(idRes.status, 0);
    assert.equal(idRes.stdout.trim(), 'sticky-id');

    const brRes = runHelper('product-field', richB64, 'branch');
    assert.equal(brRes.status, 0);
    assert.equal(brRes.stdout, "feature/owner's-fix");

    writeFileSync(targetSf, '\uFEFF' + JSON.stringify({
      format: 1,
      cache: { autoGc: true, keepSlots: 5 },
      futureSfField: 'preserved',
      suites: {
        'aperture-harness': { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-harness', futureSuiteExt: 'kept' },
        'removed-suite': { mode: 'git-main', repo: 'https://github.com/example/old' },
      },
      loadout: {
        allowedSuites: {
          'opt-suite': { mode: 'git-main', repo: 'https://github.com/example/opt-suite', futureAllowedExt: 'kept-allowed' },
          'obsolete-allowed': { mode: 'git-main', repo: 'https://github.com/example/obsolete' },
        },
      },
    }));
    const sfRes = runHelper('write-sf-config', richB64, 'sticky-id', targetSf, targetSf, suiteBase);
    assert.equal(sfRes.status, 0, sfRes.stderr);
    const mergedSf = JSON.parse(readFileSync(targetSf, 'utf8'));
    assert.equal(mergedSf.futureSfField, 'preserved');
    assert.equal(mergedSf.cache.keepSlots, 5);
    assert.equal(mergedSf.suites['aperture-harness'].futureSuiteExt, 'kept');
    assert.equal(mergedSf.suites['removed-suite'], undefined, 'Removed suite must be pruned');
    assert.equal(mergedSf.suites['pin-local'].pinCheckout, join(bDir, 'pin-co'));
    assert.equal(mergedSf.loadout.allowedSuites['opt-suite'].installRoot, join(suiteBase, 'opt-suite'));
    assert.equal(mergedSf.loadout.allowedSuites['opt-suite'].futureAllowedExt, 'kept-allowed');
    assert.equal(mergedSf.loadout.allowedSuites['obsolete-allowed'], undefined, 'Removed allowedSuite must be pruned');

    // When a spec omits loadout, retained loadout.machineId still updates and promoted baseline suites are pruned from allowedSuites!
    const noLoadoutSpec = {
      schemaVersion: 1,
      product: richSpec.product,
      suites: {
        'aperture-harness': richSpec.suites['aperture-harness'],
        'opt-suite': { mode: 'git-main', repo: 'https://github.com/example/opt-suite', branch: 'main' },
      },
    };
    const noLoB64 = Buffer.from(JSON.stringify(noLoadoutSpec), 'utf8').toString('base64');
    const noLoRes = runHelper('write-sf-config', noLoB64, 'renamed-id', targetSf, targetSf, suiteBase);
    assert.equal(noLoRes.status, 0, noLoRes.stderr);
    const mergedNoLo = JSON.parse(readFileSync(targetSf, 'utf8'));
    assert.equal(mergedNoLo.loadout.machineId, 'renamed-id');
    assert.equal(mergedNoLo.loadout.allowedSuites['opt-suite'], undefined, 'Promoted baseline suite must be removed from retained allowedSuites');

    const connRes = runHelper('write-connector', richB64, 'sticky-id', process.execPath, '/disp', '/tok', targetConn, suiteBase);
    assert.equal(connRes.status, 0, connRes.stderr);
    const mergedConn = JSON.parse(readFileSync(targetConn, 'utf8'));
    assert.equal(mergedConn.drainGraceSec, 45);
    assert.deepEqual(mergedConn.futureExtension, { kept: true });
    assert.equal(mergedConn.ssh.adminPort, 22);
    assert.equal(mergedConn.ssh.trustedAdminKeys, undefined, 'Revoked trustedAdminKeys must be removed when absent from spec');
    assert.deepEqual(mergedConn.endpoints, ['wss://gateway.example.com/gw']);
    assert.equal(mergedConn.carrier, undefined);

    // Receipt writer rejects invalid public key / private key material AND preserved secret fields BEFORE writing!
    const badPubRes = runHelper('write-receipt', targetReceipt, 'sticky-id', `${'-----BEGIN '}OPENSSH ${'PRIVATE KEY-----'}`);
    assert.notEqual(badPubRes.status, 0);
    assert.equal(existsSync(targetReceipt), false);

    writeFileSync(targetReceipt, JSON.stringify({ schemaVersion: 1, futureReceiptTag: 'v1-ext' }));
    const recWrite = runHelper('write-receipt', targetReceipt, 'sticky-id', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData sticky-id');
    assert.equal(recWrite.status, 0, recWrite.stderr);
    assert.equal(JSON.parse(readFileSync(targetReceipt, 'utf8')).futureReceiptTag, 'v1-ext');

    // Sync root persistence writes maintenance.json and refuses conflicting existing binding!
    const maintPath = join(bDir, 'maintenance.json');
    const customSync = join(bDir, 'custom-sync');
    assert.equal(runHelper('write-maintenance-sync-root', maintPath, customSync).status, 0);
    assert.equal(JSON.parse(readFileSync(maintPath, 'utf8')).syncRoot, customSync);
    const conflictSync = runHelper('write-maintenance-sync-root', maintPath, join(bDir, 'other-sync'));
    assert.notEqual(conflictSync.status, 0);
    assert.match(conflictSync.stderr, /Refusing conflicting maintenance\.json syncRoot/u);

    // Breaking v2 schema refusal in helper!
    writeFileSync(targetConn, JSON.stringify({ schemaVersion: 2, namespace: 'ws-fleet' }));
    const v2Res = runHelper('preflight', richB64, targetSf, targetConn);
    assert.notEqual(v2Res.status, 0);
    assert.match(v2Res.stderr, /schemaVersion 2/u);
  });

  test('gantry setup: converges sync-root script, already-configured, and cold interactive pathways to identical state', async () => {
    const sDir = join(workDir, 'unified-setup-unit');
    const fakeHome = join(sDir, 'home');
    const fakeLocal = join(sDir, 'localappdata');
    const fakeSync = join(sDir, 'sync');
    mkdirSync(fakeHome, { recursive: true });
    mkdirSync(fakeLocal, { recursive: true });

    // Suite parsing & hostname suggestion.
    assert.equal(suggestMachineId('CPC-abc123').isOpaqueHostname, true);
    assert.equal(suggestMachineId('Workstation-2').suggested, 'workstation-2');
    assert.deepEqual(
      parseSetupSuiteSpec('citadel-harness=https://github.com/example/citadel-harness@feat/setup'),
      { id: 'citadel-harness', repo: 'https://github.com/example/citadel-harness', branch: 'feat/setup' },
    );
    assert.throws(
      () => parseSetupSuiteSpec('https://user:pass@example.com/org/repo'),
      /embedded credentials/u,
    );

    // Emit verified sync-root scripts into fakeSync.
    const sampleSpec = buildSetupSpec({
      suites: ['aperture-harness=https://github.com/ThomasMichon/aperture-harness'],
      knowledgeRepo: 'https://github.com/example/knowledge',
    });
    emitBootstrapScripts({ syncRoot: fakeSync, spec: sampleSpec });

    // Pathway A: detects verified sync-root script, asks approval, runs it, then runs aperture maintain!
    const envWin = { LOCALAPPDATA: fakeLocal, APERTURE_SYNC_ROOT: fakeSync, HOME: fakeHome };
    const stA = inspectMachineSetupState({ platform: 'win32', env: envWin, homeDir: fakeHome });
    assert.equal(stA.syncBootstrapScript.found, true);
    assert.equal(stA.syncBootstrapScript.inSync, true);

    const callsA = [];
    const dispPath = join(fakeLocal, '.aperture', 'switchframe', 'bin', 'dispatch.mjs');
    const answersA = ['y', 'y'];
    const resA = await runUnifiedSetup({
      platform: 'win32',
      env: envWin,
      homeDir: fakeHome,
      osHostname: 'devbox-a',
      promptFn: async () => answersA.shift() ?? '',
      writeOut: () => {},
      execFn: (cmd, args) => {
        callsA.push({ cmd, args });
        if (cmd === 'powershell.exe') {
          mkdirSync(dirname(dispPath), { recursive: true });
          writeFileSync(dispPath, '// mock dispatch\n');
          return { status: 0, stdout: '', stderr: '' };
        }
        if (args.includes('plan')) {
          return { status: 0, stdout: JSON.stringify({ pendingNonAdmin: [], pendingElevated: [{ taskId: 'sshd' }], switchframeGates: [] }), stderr: '' };
        }
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(resA.event, 'setup-complete');
    assert.equal(resA.pathway, 'sync-root-bootstrap-script');
    assert.equal(resA.maintain.ran, true);
    const psCall = callsA.find(c => c.cmd === 'powershell.exe');
    assert.ok(psCall, 'Pathway A must invoke powershell.exe on win32');
    // Pathway A preflights maintenance.json before running an immutable verified copy of the script!
    assert.ok(callsA.some(c => c.args.includes('preflight')));
    assert.equal(psCall.args.includes(join(fakeSync, 'scripts', 'bootstrap-windows.ps1')), false);
    assert.ok(psCall.args.some(a => a.endsWith('bootstrap-windows.ps1')));
    assert.ok(callsA.some(c => c.args.includes('maintain') && !c.args.includes('plan')));

    // Pathway B: already-configured machine reconciles & runs aperture maintain!
    const sfCfgPath = join(fakeLocal, '.aperture', 'switchframe', 'config.json');
    mkdirSync(dirname(sfCfgPath), { recursive: true });
    writeFileSync(sfCfgPath, JSON.stringify({
      format: 1,
      product: { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-switchframe', branch: 'main' },
      suites: {
        'aperture-harness': { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-harness', branch: 'main' },
        'citadel-harness': { mode: 'git-main', repo: 'https://github.com/example/citadel-harness', branch: 'main' },
      },
      loadout: { machineId: 'box-ready', source: { mode: 'git-main', repo: 'https://github.com/example/k', branch: 'main', file: 'loadout.json' }, allowedSuites: {} },
    }));
    const keyDir = join(fakeHome, '.gateway-ssh-mesh', 'config');
    mkdirSync(keyDir, { recursive: true });
    writeFileSync(join(keyDir, 'client_ed25519'), 'mock-priv');
    writeFileSync(join(keyDir, 'client_ed25519.pub'), 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnifiedSetupTest box-ready\n');

    const callsB = [];
    const resB = await runUnifiedSetup({
      defaultSuites: [
        'aperture-harness=https://github.com/ThomasMichon/aperture-harness',
        'citadel-harness=https://github.com/example/citadel-harness',
      ],
      flags: { 'ignore-sync-script': true, 'no-sync-root': true, yes: true },
      platform: 'win32',
      env: envWin,
      homeDir: fakeHome,
      osHostname: 'box-ready',
      writeOut: () => {},
      execFn: (cmd, args) => {
        callsB.push({ cmd, args });
        if (args.includes('plan')) {
          return { status: 0, stdout: JSON.stringify({ pendingNonAdmin: [], pendingElevated: [], switchframeGates: [] }), stderr: '' };
        }
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(resB.event, 'setup-complete');
    assert.equal(resB.pathway, 'already-configured-reconcile');
    assert.equal(resB.maintain.skipped, true);
    assert.equal(resB.maintain.reason, 'no-sync-root');
    assert.ok(callsB.some(c => c.args.includes('reconcile')));
    assert.ok(callsB.some(c => c.args.includes('start-supervisor')));
    assert.ok(callsB.some(c => c.args.includes('write-maintenance-identity') && c.args.includes('box-ready')));

    // Pathway B bypasses fast-path on --machine rename and preserves pinned suites, allowedSuites, and trustedAdminKeys!
    writeFileSync(sfCfgPath, JSON.stringify({
      format: 1,
      product: { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-switchframe', branch: 'main' },
      suites: {
        'aperture-harness': { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-harness', branch: 'main' },
        'pinned-s': { mode: 'git-pin', repo: 'https://github.com/example/p', pin: { repo: 'https://github.com/example/pin', branch: 'main', file: 'p.txt' } },
      },
      loadout: {
        machineId: 'box-ready',
        source: { mode: 'git-main', repo: 'https://github.com/example/k', branch: 'main', file: 'loadout.json' },
        allowedSuites: { 'opt-a': { mode: 'git-main', repo: 'https://github.com/example/opt-a', branch: 'main' } },
      },
    }));
    const connPathB = join(fakeLocal, 'aperture-harness', 'state', 'gateway-connector', 'gateway-connector.json');
    mkdirSync(dirname(connPathB), { recursive: true });
    writeFileSync(connPathB, JSON.stringify({
      schemaVersion: 1,
      machineId: 'box-ready',
      namespace: 'fleet',
      endpoints: ['wss://old.example.com/gw'],
      ssh: { userPort: 2223, trustedAdminKeys: { default: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGkE/B6hMKZChpzW68rBvDQDzhDueiYYX950q4aICUHM=\n-----END PUBLIC KEY-----\n' } },
    }));
    const resReconf = await runUnifiedSetup({
      flags: { machine: 'box-renamed', 'gateway-endpoint': 'wss://new.example.com/gw', 'dry-run': true, yes: true },
      platform: 'win32',
      env: envWin,
      homeDir: fakeHome,
      writeOut: () => {},
      execFn: () => { throw new Error('dry-run must not execute'); },
    });
    assert.equal(resReconf.pathway, 'cold-interactive');
    assert.equal(resReconf.machineId, 'box-renamed');
    assert.equal(resReconf.spec.suites['pinned-s'].mode, 'git-pin');
    assert.ok(resReconf.spec.loadout.allowedSuites['opt-a']);
    assert.ok(resReconf.spec.gateway.ssh.trustedAdminKeys.default.includes('BEGIN PUBLIC KEY'));

    // Explicit --suite overrides default suite binding, while existing product policy & custom installRoot are preserved!
    writeFileSync(sfCfgPath, JSON.stringify({
      format: 1,
      product: { mode: 'git-pin', repo: 'https://github.com/ThomasMichon/aperture-switchframe', pin: { repo: 'https://github.com/example/pin', branch: 'main', file: 'p.txt' } },
      suites: {
        'aperture-harness': { mode: 'git-main', repo: 'https://github.com/ThomasMichon/aperture-harness', branch: 'main', installRoot: join(sDir, 'custom-ap-root') },
      },
    }));
    const resPreserve = await runUnifiedSetup({
      flags: { machine: 'box-custom', 'reconfigure': true, 'dry-run': true, yes: true },
      platform: 'win32',
      env: envWin,
      homeDir: fakeHome,
      writeOut: () => {},
      execFn: () => { throw new Error('dry-run must not execute'); },
    });
    assert.equal(resPreserve.spec.product.mode, 'git-pin');
    assert.equal(resPreserve.spec.suites['aperture-harness'].installRoot, join(sDir, 'custom-ap-root'));

    const resExplicitOverride = await runUnifiedSetup({
      flags: { machine: 'box-custom', suite: 'aperture-harness=https://github.com/example/fork-ap@feat/x', 'dry-run': true, yes: true },
      platform: 'win32',
      env: envWin,
      homeDir: fakeHome,
      writeOut: () => {},
      execFn: () => { throw new Error('dry-run must not execute'); },
    });
    assert.equal(resExplicitOverride.spec.suites['aperture-harness'].repo, 'https://github.com/example/fork-ap');
    assert.equal(resExplicitOverride.spec.suites['aperture-harness'].branch, 'feat/x');

    // resolveLocalMachineId falls back cleanly to maintenance.json machineId when no connector or loadout exists.
    const maintIdFile = join(sDir, 'maint-id-only.json');
    writeFileSync(maintIdFile, JSON.stringify({ schemaVersion: 1, machineId: 'cold-persisted-id' }));
    assert.equal(
      resolveLocalMachineId({
        connectorConfigPath: join(sDir, 'missing-conn.json'),
        switchframeConfigPath: join(sDir, 'missing-sf.json'),
        maintenanceConfigPath: maintIdFile,
      }),
      'cold-persisted-id',
    );

    // Pathway C: cold interactive setup — declining final confirmation cancels with zero side effects!
    const coldLocal = join(sDir, 'cold-local');
    const answersCancel = ['cold-box', 'https://github.com/example/k', '', '', '', 'none', 'n', 'n'];
    let coldMutated = false;
    const resCancel = await runUnifiedSetup({
      platform: 'win32',
      env: { LOCALAPPDATA: coldLocal, HOME: fakeHome },
      homeDir: fakeHome,
      osHostname: 'CPC-cold99',
      promptFn: async () => answersCancel.shift() ?? '',
      writeOut: () => {},
      execFn: () => { coldMutated = true; return { status: 0, stdout: '', stderr: '' }; },
    });
    assert.equal(resCancel.event, 'setup-cancelled');
    assert.equal(coldMutated, false);

    // Dry-run non-TTY renders confirmation summary without calling execFn!
    const resDry = await runUnifiedSetup({
      flags: { machine: 'dry-box', 'knowledge-repo': 'https://github.com/example/k', 'no-sync-root': true, 'dry-run': true },
      platform: 'win32',
      env: { LOCALAPPDATA: coldLocal, HOME: fakeHome },
      homeDir: fakeHome,
      isTTY: false,
      writeOut: () => {},
      execFn: () => { throw new Error('dry-run must not execute commands'); },
    });
    assert.equal(resDry.event, 'setup-dry-run');
    assert.equal(resDry.pathway, 'cold-interactive');
    assert.match(resDry.summary, /Machine ID:\s+dry-box/);

    // Recursive URL/secret validation rejects secret query params inside preserved pin.repo!
    assert.throws(
      () => buildSetupSpec({
        suites: [{ id: 'pin-s', policy: { mode: 'git-pin', repo: 'https://github.com/example/s', pin: { repo: 'https://example.com/pins?token=short' } } }],
      }),
      /secret-bearing query parameter/u,
    );
  });

  test('Switchframe update-track health telemetry summarizes modern and legacy status and rolls up across fleet maintenance status', () => {
    const nowMs = Date.parse('2026-12-27T23:00:00.000Z');
    const recentIso = '2026-12-27T22:50:00.000Z';
    const staleIso = '2026-12-27T20:00:00.000Z';

    const modernHealthy = summarizeSwitchframeStatusForHealth({
      cadenceMinutes: 30,
      manager: { activeVersion: 'git-aaaaaaaaaaaa' },
      health: {
        overall: 'healthy',
        reconcile: { lastSuccessAt: recentIso, ageMinutes: 10, staleAfterMinutes: 90, stale: false },
        manager: { track: 'stable', activeVersion: 'git-aaaaaaaaaaaa', consecutiveFailures: 0, rollbackReady: true },
        suites: {
          'aperture-harness': { track: 'stable', generation: 49, revision: 'rev-a', consecutiveFailures: 0, rollbackReady: true, pendingGatesCount: 0 },
        },
      },
    }, { nowMs });
    assert.equal(modernHealthy.overall, 'healthy');
    assert.equal(modernHealthy.managerTrack, 'stable');
    assert.equal(modernHealthy.managerRollbackReady, true);
    assert.equal(modernHealthy.reconcileStale, false);
    assert.equal(modernHealthy.suites['aperture-harness'].generation, 49);

    // Legacy Switchframe status (without .health block) still derives degraded/stale status cleanly!
    const legacyDegraded = summarizeSwitchframeStatusForHealth({
      cadenceMinutes: 30,
      manager: { activeVersion: 'git-bbbbbbbbbbbb', lastReconcile: { event: 'unchanged', checkedAt: staleIso } },
      suites: {
        'aperture-harness': { policy: 'git-main', installed: { generation: 12, revision: 'rev-b' }, lastReconcile: { event: 'rejected', checkedAt: staleIso } },
      },
      pendingGates: {},
    }, { nowMs });
    assert.equal(legacyDegraded.overall, 'degraded');
    assert.equal(legacyDegraded.reconcileStale, true);
    assert.equal(legacyDegraded.suites['aperture-harness'].track, 'unknown', 'Legacy git-main policy must not be mislabeled as current');
    assert.equal(legacyDegraded.suites['aperture-harness'].consecutiveFailures, 1);

    // Fleet roll-up aggregates healthy, degraded, failing, and stale machines AND recomputes staleness for offline machines!
    const syncDir = join(workDir, 'sync-health-rollup');
    writeMachineStatus(syncDir, 'box-healthy', { machineId: 'box-healthy', observedAt: recentIso, updateHealth: modernHealthy });
    writeMachineStatus(syncDir, 'box-offline', {
      machineId: 'box-offline',
      observedAt: staleIso,
      updateHealth: { schemaVersion: 1, overall: 'healthy', managerTrack: 'stable', reconcileStale: false, staleAfterMinutes: 90, lastSuccessAt: staleIso },
    });
    writeMachineStatus(syncDir, 'box-degraded', { machineId: 'box-degraded', observedAt: staleIso, updateHealth: legacyDegraded });
    writeMachineStatus(syncDir, 'box-failing', {
      machineId: 'box-failing',
      observedAt: staleIso,
      updateHealth: { schemaVersion: 1, overall: 'failing', managerTrack: 'current', reconcileStale: true },
    });
    writeMachineStatus(syncDir, 'box-legacy', { machineId: 'box-legacy', pendingElevatedCount: 0 });

    const fleet = readFleetMaintenanceStatus({ syncRoot: syncDir, nowMs });
    assert.equal(fleet.updateHealthSummary.reportingMachines, 4);
    assert.deepEqual(fleet.updateHealthSummary.healthyMachines, ['box-healthy']);
    assert.deepEqual(fleet.updateHealthSummary.degradedMachines, ['box-degraded', 'box-offline']);
    assert.deepEqual(fleet.updateHealthSummary.failingMachines, ['box-failing']);
    assert.deepEqual(fleet.updateHealthSummary.staleMachines, ['box-degraded', 'box-failing', 'box-offline']);
    assert.equal(fleet.updateHealthSummary.trackCounts.stable, 2);
    assert.equal(fleet.updateHealthSummary.trackCounts.current, 1);

    // Writing explicit updateHealth: null clears a previously healthy snapshot rather than retaining it via recursive merge!
    writeMachineStatus(syncDir, 'box-healthy', { machineId: 'box-healthy', updateHealth: null });
    const fleetAfterClear = readFleetMaintenanceStatus({ syncRoot: syncDir, nowMs });
    assert.equal(fleetAfterClear.updateHealthSummary.healthyMachines.includes('box-healthy'), false);
    assert.equal(fleetAfterClear.machines['box-healthy'].status.updateHealth, null);

    // Removed suites are pruned from updateHealth.suites while nested unknown fields on retained suites survive!
    writeMachineStatus(syncDir, 'box-prune', {
      machineId: 'box-prune',
      updateHealth: {
        schemaVersion: 1,
        overall: 'degraded',
        managerTrack: 'stable',
        suites: {
          'aperture-harness': { track: 'stable', consecutiveFailures: 0, meta: { known: 1, unknownNested: 'keep-nested' } },
          'removed-suite': { track: 'stable', consecutiveFailures: 4 },
        },
      },
    });
    writeMachineStatus(syncDir, 'box-prune', {
      machineId: 'box-prune',
      updateHealth: {
        schemaVersion: 1,
        overall: 'healthy',
        managerTrack: 'stable',
        suites: {
          'aperture-harness': { track: 'stable', consecutiveFailures: 0, meta: { known: 2 } },
        },
      },
    });
    const prunedSt = readFleetMaintenanceStatus({ syncRoot: syncDir, machineId: 'box-prune', nowMs }).machines['box-prune'].status;
    assert.equal(prunedSt.updateHealth.suites['removed-suite'], undefined);
    assert.deepEqual(prunedSt.updateHealth.suites['aperture-harness'].meta, { known: 2, unknownNested: 'keep-nested' });

    // Gate discovery and release target the explicitly selected Switchframe installation and pass --root!
    const customSfRoot = join(workDir, 'custom-sf-inst');
    const customSfCfg = join(customSfRoot, 'config.json');
    const seenCalls = [];
    const customGates = discoverPendingSwitchframeGates({
      switchframeConfigPath: customSfCfg,
      platform: 'linux',
      runner: (bin, args) => {
        seenCalls.push({ bin, args });
        return {
          status: 0,
          stdout: JSON.stringify({
            schemaVersion: 1,
            planHash: 'a'.repeat(64),
            items: [{ kind: 'suite-gate', suiteId: 'aperture-harness', gateId: 'g1', gateKind: 'disruptive', title: 'Gate 1', requiresElevation: false, revision: 'rev-1' }],
          }),
          stderr: '',
        };
      },
    });
    assert.equal(customGates.length, 1);
    assert.equal(seenCalls[0].bin, join(customSfRoot, 'bin', 'switchframe'));
    assert.deepEqual(seenCalls[0].args.slice(-2), ['--root', customSfRoot]);
    const relRes = releaseSwitchframeGates(customGates, {
      switchframeConfigPath: customSfCfg,
      platform: 'linux',
      runner: (bin, args) => {
        seenCalls.push({ bin, args });
        return { status: 0, stdout: '{}', stderr: '' };
      },
    });
    assert.equal(relRes[0].status, 'released');
    assert.equal(seenCalls[1].bin, join(customSfRoot, 'bin', 'switchframe'));
    assert.deepEqual(seenCalls[1].args.slice(-2), ['--root', customSfRoot]);

    // Fleet squawk roll-up and promotion-check block candidate promotion when any device reports a blocking squawk!
    const sqSync = join(workDir, 'sync-squawk-gate');
    writeMachineStatus(sqSync, 'box-ok', {
      machineId: 'box-ok',
      observedAt: recentIso,
      updateHealth: { schemaVersion: 1, overall: 'healthy', managerTrack: 'current', squawk: { squawking: false, severity: 'none', reasons: [] } },
    });
    assert.equal(evaluateFleetPromotionGate({ syncRoot: sqSync, candidateCommit: 'abc1234567890', nowMs }).ok, true);

    writeMachineStatus(sqSync, 'box-bad', {
      machineId: 'box-bad',
      observedAt: recentIso,
      updateHealth: {
        schemaVersion: 1,
        overall: 'failing',
        managerTrack: 'current',
        squawk: {
          squawking: true,
          severity: 'block',
          reasons: [{ severity: 'block', code: 'explicit-squawk', component: 'suite:aperture-harness', commit: 'abc1234567890', detail: 'Gateway crash on current' }],
        },
      },
    });
    const blockedGate = evaluateFleetPromotionGate({ syncRoot: sqSync, candidateCommit: 'abc1234567890', nowMs });
    assert.equal(blockedGate.ok, false);
    assert.equal(blockedGate.blockingCount, 1);
    assert.equal(blockedGate.blocking[0].machineId, 'box-bad');
    // A different unaffected candidate commit is not blocked by a commit-scoped squawk.
    assert.equal(evaluateFleetPromotionGate({ syncRoot: sqSync, candidateCommit: 'def9999999999', nowMs }).ok, true);
    // Missing sync root fails closed rather than falsely passing!
    assert.equal(evaluateFleetPromotionGate({ syncRoot: join(workDir, 'nonexistent-sync-root'), candidateCommit: 'abc1234567890', nowMs }).ok, false);
    // Legacy failing snapshot without a squawk block still blocks promotion!
    const legSqSync = join(workDir, 'sync-legacy-fail');
    writeMachineStatus(legSqSync, 'box-legacy-fail', {
      machineId: 'box-legacy-fail',
      observedAt: recentIso,
      updateHealth: { schemaVersion: 1, overall: 'failing', managerTrack: 'current', managerVersion: 'git-abc123456789' },
    });
    assert.equal(evaluateFleetPromotionGate({ syncRoot: legSqSync, candidateCommit: 'abc1234567890', nowMs }).ok, false);
  });

  test('[os-boundary] gantry setup approved cold path executes helper end-to-end and converges config, connector, receipt, and maintenance identity', async () => {
    const e2eDir = join(workDir, 'unified-setup-e2e');
    const e2eHome = join(e2eDir, 'home');
    const e2eLocal = join(e2eDir, 'localappdata');
    const e2eSync = join(e2eDir, 'sync');
    const tokSrc = join(e2eDir, 'rotated.token');
    mkdirSync(join(e2eHome, '.gateway-ssh-mesh', 'config'), { recursive: true });
    mkdirSync(e2eLocal, { recursive: true });
    mkdirSync(e2eSync, { recursive: true });
    writeFileSync(join(e2eHome, '.gateway-ssh-mesh', 'config', 'client_ed25519'), 'mock-priv');
    writeFileSync(join(e2eHome, '.gateway-ssh-mesh', 'config', 'client_ed25519.pub'), 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForApprovedColdSetupE2E cold-e2e\n');
    writeFileSync(tokSrc, 'rotated-bearer-value-for-e2e');

    let clonedBootstrapConfig = null;
    const dispPath = join(e2eLocal, '.aperture', 'switchframe', 'bin', 'dispatch.mjs');
    const res = await runUnifiedSetup({
      flags: {
        machine: 'cold-e2e',
        'knowledge-repo': 'https://github.com/example/knowledge',
        'sync-root': e2eSync,
        'gateway-namespace': 'e2e-fleet',
        'gateway-endpoint': 'wss://gw.example.com/gw',
        'gateway-token-file': tokSrc,
        yes: true,
      },
      platform: 'win32',
      env: { LOCALAPPDATA: e2eLocal, HOME: e2eHome },
      homeDir: e2eHome,
      writeOut: () => {},
      execFn: (cmd, args, opts) => {
        // Execute the real shared BOOTSTRAP_HELPER_CJS against temp files!
        if (cmd === process.execPath && args[0]?.endsWith('helper.cjs')) {
          return spawnSync(cmd, args, { ...opts, encoding: 'utf8', windowsHide: true });
        }
        if (cmd === 'git' && args[0] === 'clone') {
          return { status: 0, stdout: '', stderr: '' };
        }
        if (cmd === process.execPath && args[1] === 'bootstrap') {
          clonedBootstrapConfig = JSON.parse(readFileSync(args[2], 'utf8'));
          mkdirSync(dirname(dispPath), { recursive: true });
          writeFileSync(dispPath, '// mock dispatch\n');
          return { status: 0, stdout: '', stderr: '' };
        }
        if (args.includes('plan')) {
          return { status: 0, stdout: JSON.stringify({ event: 'dry-run', ok: true, pendingNonAdmin: [], pendingElevated: [], switchframeGates: [], blocked: [], fleetReconcile: { ok: true, sshConfigs: [{ ok: true, upToDate: true }] } }), stderr: '' };
        }
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(res.event, 'setup-complete');
    assert.equal(res.pathway, 'cold-interactive');
    assert.equal(res.maintain.converged, true);
    assert.equal(clonedBootstrapConfig.loadout.machineId, 'cold-e2e');
    assert.equal(
      readFileSync(join(e2eLocal, 'aperture-harness', 'data', 'e2e-fleet-gateway.token'), 'utf8'),
      'rotated-bearer-value-for-e2e',
    );
    const conn = JSON.parse(readFileSync(join(e2eLocal, 'aperture-harness', 'state', 'gateway-connector', 'gateway-connector.json'), 'utf8'));
    assert.equal(conn.machineId, 'cold-e2e');
    assert.equal(conn.namespace, 'e2e-fleet');
    const maint = JSON.parse(readFileSync(join(e2eHome, '.aperture', 'maintenance.json'), 'utf8'));
    assert.equal(maint.machineId, 'cold-e2e');
    assert.equal(maint.syncRoot, e2eSync);
    const receipt = JSON.parse(readFileSync(join(e2eSync, 'state', 'cold-e2e', 'bootstrap.json'), 'utf8'));
    assert.equal(receipt.machineId, 'cold-e2e');
    assert.match(receipt.sshPublicKey, /^ssh-ed25519 /);
  });
});
