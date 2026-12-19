import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  buildSwitchframeGateReleaseArgs, createBuiltinMaintenanceHandlers, deriveFleetMaintenanceTasks,
  enqueueMaintenanceTask, executeMaintenanceBatchPayload, expandLeadingTilde,
  isMachineAdminReadyFromReceipts, normalizeFleetIntent, parseSwitchframeGateList,
  planMachineMaintenance, readFleetMaintenanceStatus, reconcileFleetIntentQueues,
  reconcileFleetSshConfigs, reconcileSshdConfigLoopback, resolveFleetIntent,
  resolveLocalMachineId, resolveSyncRoot, runElevatedBatchWorkerFromFile, runMachineMaintenance,
  sha256Hex, writeMachineReceipt, writeMachineStatus,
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

  test('closed-loop declarative fleet.json: knowledge-repo discovery, single-writer queue derivation, and receipt-driven SSH config convergence', () => {
    const fakeHome = join(workDir, 'fleet-home');
    const syncRoot = join(workDir, 'fleet-sync');
    const sshDir = join(fakeHome, '.ssh');
    const sfRoot = join(workDir, 'fleet-sf');
    const sfCfgPath = join(sfRoot, 'config.json');
    const connPath = join(workDir, 'fleet-conn-a.json');
    const trustedStub = join(workDir, 'fleet-gw.cmd');
    const grantCache = join(workDir, 'fleet-grants');
    mkdirSync(join(sfRoot, 'sources', 'loadout'), { recursive: true });
    mkdirSync(syncRoot, { recursive: true });
    writeFileSync(connPath, JSON.stringify({ schemaVersion: 1, machineId: 'host-a', namespace: 'work', ssh: { userPort: 2223 } }));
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

    // 1. Discover fleet.json automatically from Switchframe's bound git loadout mirror (`refs/switchframe/main:config/aperture/fleet.json`).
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

    // N-1 (missing schemaVersion) allowed; breaking schemaVersion 2 & private keys rejected.
    const legacyNormalized = normalizeFleetIntent({ harnessId: 'h', namespace: 'ns', machines: { m1: { user: 'u' } } }, { homeDir: fakeHome });
    assert.equal(legacyNormalized[0].schemaVersion, 1);
    assert.throws(() => normalizeFleetIntent({ schemaVersion: 2, harnessId: 'h', namespace: 'ns', machines: {} }), /Unsupported schemaVersion 2/u);
    assert.throws(
      () => normalizeFleetIntent({ schemaVersion: 1, harnessId: 'h', namespace: 'ns', machines: { m1: { user: 'u', sshPublicKey: `${'-----BEGIN '}PRIVATE KEY-----` } } }),
      /Refusing to write private key material/u,
    );

    // 2. Background `--auto-non-admin` on host-a derives ONLY host-a's single-writer queue (never host-b!)
    //    and writes initial `60-aperture-gw-work.conf` with ONLY `user` roles (neither host admin-ready yet).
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
    const bg1 = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      platform: 'win32',
      autoNonAdmin: true,
      maintenanceConfigPath: join(fakeHome, 'missing-maint.json'),
      switchframeConfigPath: sfCfgPath,
      switchframeRoot: sfRoot,
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      gitRunner: mockGit,
      handlerRegistry: mockHandlers,
      switchframeGatesFn: () => [],
      connectorConfigPath: connPath,
      homeDir: fakeHome,
    });
    assert.equal(bg1.ok, true);
    assert.equal(bg1.fleetReconcile.found, true);
    assert.equal(bg1.fleetReconcile.queues.created.length, 3);
    assert.equal(existsSync(join(syncRoot, 'queues', 'host-b')), false, 'Single-writer auto reconcile must not write peer host queues');
    const confPath = join(sshDir, 'config.d', '60-aperture-gw-work.conf');
    assert.ok(existsSync(confPath));
    const conf1 = readFileSync(confPath, 'utf8');
    assert.ok(conf1.includes('Host agw.work.host-a'));
    assert.ok(conf1.includes('Host agw.work.host-b'));
    assert.ok(!conf1.includes('agw.work.host-a.admin'), 'host-a admin alias must wait until receipts converge');
    assert.ok(!conf1.includes('agw.work.host-b.admin'), 'host-b admin alias must wait until receipts converge');

    // Repeat background run with unchanged fleet.json is a strict no-op (zero queue writes, zero SSH config rewrites).
    const bg2 = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      platform: 'win32',
      autoNonAdmin: true,
      maintenanceConfigPath: join(fakeHome, 'missing-maint.json'),
      switchframeConfigPath: sfCfgPath,
      switchframeRoot: sfRoot,
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      gitRunner: mockGit,
      handlerRegistry: mockHandlers,
      switchframeGatesFn: () => [],
      connectorConfigPath: connPath,
      homeDir: fakeHome,
    });
    assert.equal(bg2.fleetReconcile.queues.created.length, 0);
    assert.equal(bg2.fleetReconcile.queues.updated.length, 0);
    assert.equal(bg2.fleetReconcile.queues.unchanged.length, 3);
    assert.equal(bg2.fleetReconcile.sshConfigs[0].changed, false);
    assert.equal(bg2.fleetReconcile.sshConfigs[0].upToDate, true);

    // 3. Attended `aperture maintain` on host-a runs all 3 derived tasks in one batch and immediately
    //    adds `agw.work.host-a.admin` (with --grant-cache!) while keeping host-b user-only.
    const att = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      platform: 'win32',
      autoNonAdmin: false,
      maintenanceConfigPath: join(fakeHome, 'missing-maint.json'),
      switchframeConfigPath: sfCfgPath,
      switchframeRoot: sfRoot,
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      gitRunner: mockGit,
      handlerRegistry: mockHandlers,
      switchframeGatesFn: () => [],
      elevateBatchFn: payload => executeMaintenanceBatchPayload(payload, { handlerRegistry: mockHandlers }),
      connectorConfigPath: connPath,
      homeDir: fakeHome,
    });
    assert.equal(att.ok, true);
    assert.equal(att.applied.length, 3);
    const conf2 = readFileSync(confPath, 'utf8');
    assert.ok(conf2.includes('agw.work.host-a.admin'), 'host-a admin profile must appear immediately after convergence');
    assert.ok(conf2.includes('--grant-cache'), 'admin profile must wire local grant cache automatically');
    assert.ok(!conf2.includes('agw.work.host-b.admin'), 'host-b still lacks passing receipts');

    // 4. Once host-b finishes maintenance and OneDrive syncs host-b's receipts, host-a's next
    //    background `--auto-non-admin` automatically emits `agw.work.host-b.admin` with ZERO UAC!
    reconcileFleetIntentQueues({ syncRoot, machineId: 'host-b', fleets: disc.fleets });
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
    assert.equal(isMachineAdminReadyFromReceipts(syncRoot, 'host-b', disc.fleets[0]), true);

    const bg3 = runMachineMaintenance({
      syncRoot,
      machineId: 'host-a',
      platform: 'win32',
      autoNonAdmin: true,
      maintenanceConfigPath: join(fakeHome, 'missing-maint.json'),
      switchframeConfigPath: sfCfgPath,
      switchframeRoot: sfRoot,
      sshDir,
      gatewayStubPath: trustedStub,
      grantCacheDir: grantCache,
      gitRunner: mockGit,
      handlerRegistry: mockHandlers,
      switchframeGatesFn: () => [],
      connectorConfigPath: connPath,
      homeDir: fakeHome,
    });
    assert.equal(bg3.elevationUsed, false);
    assert.equal(bg3.fleetReconcile.sshConfigs[0].changed, true);
    const conf3 = readFileSync(confPath, 'utf8');
    assert.ok(conf3.includes('agw.work.host-b.admin'), 'Peer host-b admin profile must appear automatically on receipt convergence');

    // 5. Adding a 3rd machine's key in fleet.json bumps ONLY `02-sync-admin-authorized-keys` to revision 2!
    const updatedFleets = normalizeFleetIntent({
      ...fleetDoc,
      machines: { ...fleetDoc.machines, 'host-c': { platform: 'win32', sshPublicKey: keyC } },
    }, { homeDir: fakeHome });
    const qBump = reconcileFleetIntentQueues({ syncRoot, machineId: 'host-a', fleets: updatedFleets });
    assert.deepEqual(qBump.updated.map(u => `${u.taskId}@${u.revision}`), ['fleet-work-02-sync-admin-authorized-keys@2']);
    assert.equal(qBump.unchanged.length, 2);

    // 6. Verify ensure-system-sshd uses Microsoft GitHub Win32-OpenSSH (zero Add-WindowsCapability).
    const maintSource = readFileSync(join(REPO_ROOT, 'modules', 'gantry', 'maintenance.mjs'), 'utf8');
    assert.ok(!maintSource.includes('Add-WindowsCapability'), 'ensure-system-sshd must use GitHub Win32-OpenSSH instead of Add-WindowsCapability');
    assert.ok(maintSource.includes('PowerShell/Win32-OpenSSH'), 'ensure-system-sshd must reference PowerShell/Win32-OpenSSH');
  });
});
