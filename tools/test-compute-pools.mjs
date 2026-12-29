import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, test } from 'node:test';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createWorktreeAllocator } from '../modules/ahp/worktree-allocator.mjs';
import { createVenueShellActivityFence, drainVenueAttachments } from '../modules/ahp/venue-runtime.mjs';
import { computeWorktreeBranch, createLocalOciDriver } from '../modules/gateway/autonomous-compute.mjs';
import { isTrustScopeCompatible, openComputePoolStore } from '../modules/gateway/compute-pools.mjs';
import { snapshotComputeDatabase } from '../modules/gateway/compute-snapshot.mjs';
import { makeSnapshotStagingPrivate } from '../modules/gateway/forum-store.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { listControlMcpTools } from '../modules/gateway/control-mcp.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore, StateStoreError } from '../modules/gateway/state-store.mjs';

function windowsAcl(path, script) {
  const root = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  const result = spawnSync(join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(`$ErrorActionPreference='Stop'\n${script}`, 'utf16le').toString('base64')], {
      env: { ...process.env, APERTURE_ACL_TEST_PATH: path }, encoding: 'utf8', windowsHide: true,
    });
  assert.equal(result.status, 0, result.stderr || result.error?.message);
  return result.stdout.trim();
}

async function recordPriorProcesses(store, instanceId, pids) {
  const instance = store.getInstance(instanceId);
  if (!instance.workspacePath && !instance.metadata?.workspace && !instance.metadata?.workspacePath) {
    store.registerInstance({ instanceId, workspacePath: '/workspaces/test-instance' });
  }
  const { trustScope, dataScope, credentialScope } = store.getInstance(instanceId);
  const { lease } = await store.acquireExclusiveLease({ instanceId, ownerId: 'prior-owner', trustScope, dataScope, credentialScope });
  for (const pid of pids) store.registerLeaseProcess(lease.leaseId, pid, lease);
  await store.releaseLease({
    leaseId: lease.leaseId, dirtyState: 'clean', stopAttributablePids: async () => {},
    verifyExclusiveWorkspace: async () => ({ workspaceClean: true }),
  });
  store.registerInstance({ instanceId, activeProcesses: pids });
  return lease;
}

describe('Phase 8.3 Tiered Compute Provisioning & Managed Container/Codespace Reuse Pools', () => {
  test('Tier A autonomous provisioning, Tier B quota/grant Steering Card gating, and Tier C crash-before-handle reconciliation (zero duplicate billable creates)', async () => {
    let clock = Date.parse('2026-12-28T12:00:00.000Z');
    const store = openComputePoolStore(':memory:', { nowMs: () => clock });
    try {
      // 1. Tier A: 1-call autonomous commissioning with zero operator prompts
      store.upsertProfile({
        profileId: 'oci-node-dev',
        tier: 'A',
        engine: 'podman',
        imageDigest: 'sha256:aaa111',
        trustScope: 'team-web',
        dataScope: 'repo-public',
        credentialScope: 'github-public',
      });
      const tierA = await store.provisionCompute({
        profileId: 'oci-node-dev',
        idempotencyKey: 'idem-a-1',
        driver: { create: async () => ({ instanceId: 'tierA-pod-1', imageDigest: 'sha256:aaa111' }) },
      });
      assert.equal(tierA.status, 'ready');
      assert.equal(tierA.tier, 'A');
      assert.equal(tierA.instance.engine, 'podman');
      // Tier A idempotency replay returns existing instance without re-calling driver
      const tierAReplay = await store.provisionCompute({
        profileId: 'oci-node-dev',
        idempotencyKey: 'idem-a-1',
        driver: { create: async () => { throw new Error('Driver must not be called on Tier A idempotency replay'); } },
      });
      assert.equal(tierAReplay.deduplicated, true);
      assert.equal(tierAReplay.instance.instanceId, 'tierA-pod-1');
      // Tier A without driver fails closed
      await assert.rejects(() => store.provisionCompute({ profileId: 'oci-node-dev' }), /No compute driver/iu);

      // 2. Tier B: refuses spend and surfaces Steering Card when operator permission grant or quota is exhausted
      store.upsertProfile({
        profileId: 'cloud-linux-b',
        tier: 'B',
        engine: 'codespace',
        quota: { maxActive: 1, budgetLimitUsd: 25 },
        permissionGrant: false,
      });
      const needGrant = await store.provisionCompute({ profileId: 'cloud-linux-b', idempotencyKey: 'grant-check', estimatedCostUsd: 10 });
      assert.equal(needGrant.status, 'steering-required');
      assert.equal(needGrant.reason, 'permission-grant-required');
      assert.ok(needGrant.steeringCard.title.includes('Operator permission'));

      const okB = await store.provisionCompute({
        profileId: 'cloud-linux-b',
        estimatedCostUsd: 10,
        operatorGrant: true,
        idempotencyKey: 'idem-b-1',
        driver: { create: async ({ correlationId }) => ({ instanceId: 'cs-1', providerHandle: `ghcs:${correlationId}` }) },
      });
      assert.equal(okB.status, 'ready');
      assert.equal(okB.instance.instanceId, 'cs-1');

      // Exceeding maxActive quota surfaces Steering Card without calling driver
      const overQuota = await store.provisionCompute({
        profileId: 'cloud-linux-b',
        idempotencyKey: 'quota-check',
        estimatedCostUsd: 5,
        operatorGrant: true,
        driver: { create: async () => { throw new Error('Driver must not be called when quota is exhausted'); } },
      });
      assert.equal(overQuota.status, 'steering-required');
      assert.equal(overQuota.reason, 'quota-exhausted');

      // 3. Tier C: records creation intent BEFORE calling billable provider -> simulated crash before handle
      //    reconciles against provider by correlationId with ZERO duplicate creates!
      store.upsertProfile({
        profileId: 'corp-vm-c',
        tier: 'C',
        engine: 'cloud-vm',
        quota: { maxActive: 3, budgetLimitUsd: 200 },
        cleanupPreauthorized: true,
      });
      let recordedIntentBeforeCall = null;
      let providerCreateCalls = 0;
      const providerCreatedByCorr = new Map();

      await assert.rejects(() => store.provisionCompute({
        profileId: 'corp-vm-c',
        idempotencyKey: 'idem-vm-crash',
        estimatedCostUsd: 40,
        ttlSec: 1800,
        driver: {
          create: async ({ correlationId }) => {
            providerCreateCalls += 1;
            recordedIntentBeforeCall = store.listIntents({ profileId: 'corp-vm-c' }).find(i => i.correlationId === correlationId);
            // Provider actually created the billable VM, then wrapper crashed before returning handle!
            providerCreatedByCorr.set(correlationId, { exists: true, instanceId: 'vm-real-1', providerHandle: 'azvm:real-1', state: 'running', unused: false });
            throw new Error('simulated wrapper crash after provider create');
          },
        },
      }), /simulated wrapper crash/iu);

      assert.ok(recordedIntentBeforeCall, 'Creation intent must be persisted BEFORE calling billable provider');
      assert.equal(recordedIntentBeforeCall.status, 'pending-create');
      assert.equal(providerCreateCalls, 1);

      // Reconciling discovers the existing healthy VM by correlationId and adopts it with ZERO duplicate creates!
      const rec1 = await store.reconcileProvisionalIntents({
        profileId: 'corp-vm-c',
        lookupByCorrelation: async ({ correlationId }) => providerCreatedByCorr.get(correlationId) || { exists: false },
      });
      assert.equal(rec1.resumed.length, 1);
      assert.equal(rec1.resumed[0].instance.instanceId, 'vm-real-1');
      assert.equal(providerCreateCalls, 1, 'Reconciliation must never trigger a duplicate create');

      // Retrying with same idempotencyKey returns the adopted VM without creating a second VM!
      const retrySame = await store.provisionCompute({
        profileId: 'corp-vm-c',
        idempotencyKey: 'idem-vm-crash',
        estimatedCostUsd: 40,
        driver: { create: async () => { providerCreateCalls += 1; return {}; } },
      });
      assert.equal(retrySame.deduplicated, true);
      assert.equal(retrySame.instance.instanceId, 'vm-real-1');
      assert.equal(providerCreateCalls, 1);

      // 4. Expired unused provisional VM with cleanupPreauthorized: false surfaces actionable billing exception
      //    (explicitly noting stopped VM != zero-cost)!
      store.upsertProfile({
        profileId: 'corp-vm-manual',
        tier: 'C',
        engine: 'cloud-vm',
        quota: { maxActive: 3, budgetLimitUsd: 200 },
        cleanupPreauthorized: false,
      });
      let orphanCorr = null;
      const waiting = await store.provisionCompute({
        profileId: 'corp-vm-manual',
        idempotencyKey: 'manual-vm',
        estimatedCostUsd: 30,
        ttlSec: 120,
        driver: {
          create: async ({ correlationId }) => {
            orphanCorr = correlationId;
            return { status: 'awaiting-interactive', providerHandle: 'azvm:orphan-2', interactivePrompt: 'Complete MFA login' };
          },
        },
      });
      assert.equal(waiting.status, 'awaiting-interactive');
      clock += 300_000; // Expire provisional intent
      const recBilling = await store.reconcileProvisionalIntents({
        profileId: 'corp-vm-manual',
        lookupByCorrelation: async ({ correlationId }) => (
          correlationId === orphanCorr ? { exists: true, providerHandle: 'azvm:orphan-2', state: 'stopped', unused: true } : { exists: false }
        ),
      });
      assert.equal(recBilling.billingExceptions.length, 1);
      assert.equal(recBilling.billingExceptions[0].billingException.stoppedIsNotZeroCost, true);
    } finally {
      store.close();
    }
  });

  test('Managed Reuse Pools: trust-scope fresh-compute boundary, Exclusive Commandeer fencing, and Shared Compute / Sub-Venue isolation & dirty-custody upgrade blocking', async () => {
    const store = openComputePoolStore(':memory:');
    const stateStore = createGatewayStateStore({ statePath: null });
    const hub = createGatewayHub({
      verifyAuth: async () => ({ ok: true, principal: 'op-admin', roles: ['admin'] }),
      stateStore,
      computePoolStore: store,
    });
    await hub.listen(0, '127.0.0.1');

    try {
      assert.equal(isTrustScopeCompatible(
        { trustScope: 'corp', dataScope: 'internal', credentialScope: 'ado' },
        { trustScope: 'corp', dataScope: 'internal', credentialScope: 'ado' },
      ), true);
      assert.equal(isTrustScopeCompatible(
        { trustScope: 'corp', dataScope: 'internal', credentialScope: 'ado' },
        { trustScope: 'public', dataScope: 'internal', credentialScope: 'ado' },
      ), false);

      store.registerInstance({
        instanceId: 'pool-pod-1',
        workspacePath: '/workspaces/pool',
        engine: 'podman',
        imageDigest: 'sha256:img-v1',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      });

      // 1. Incompatible trust/data/credential scope MUST reject reuse and require fresh isolated compute!
      await assert.rejects(() => store.acquireExclusiveLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-x',
        trustScope: 'untrusted',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      }), /fresh isolated compute/iu);

      // 2. Shared Compute / Sub-Venue mode: two concurrent sibling leases get disjoint scratch/config dirs,
      //    unique ports, attributable PID tracking, and explicit per-operation Vault bindings!
      const sub1 = await store.acquireSubVenueLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-1',
        threadId: 'thread-1',
        idempotencyKey: 'shared-one',
        createSubVenue: async () => ({ status: 'ready' }),
        repoKey: 'github:github.com/org/repo-1',
        accountBinding: 'vault:github/team-a',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      });
      const sub2 = await store.acquireSubVenueLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-2',
        threadId: 'thread-2',
        idempotencyKey: 'shared-two',
        createSubVenue: async () => ({ status: 'ready' }),
        repoKey: 'github:github.com/org/repo-2',
        accountBinding: 'vault:github/team-a-alt',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      });
      assert.notEqual(sub1.lease.assignedPort, sub2.lease.assignedPort, 'Sibling sub-venues must receive disjoint ports');
      assert.notEqual(sub1.lease.scratchDir, sub2.lease.scratchDir, 'Sibling sub-venues must receive disjoint scratch dirs');
      assert.notEqual(sub1.lease.configDir, sub2.lease.configDir, 'Sibling sub-venues must receive disjoint config dirs');
      assert.equal(sub1.lease.accountBinding, 'vault:github/team-a');
      assert.equal(sub2.lease.accountBinding, 'vault:github/team-a-alt');

      // Register attributable PID on sub1 -> release must stop attributable PIDs, not by process name!
      assert.throws(() => store.registerLeaseProcess(sub1.lease.leaseId, 41234, {
        ...sub1.lease, ownerId: sub2.lease.ownerId,
      }), { code: 'forbidden' });
      store.registerLeaseProcess(sub1.lease.leaseId, 41234, sub1.lease);
      const stoppedPids = [];

      // 3. In-place Exclusive upgrade MUST fail while sibling sub-venues are still attached/running!
      await assert.rejects(() => store.acquireExclusiveLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-exclusive',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      }), /active sibling lease/iu);

      // Release sub1 as CLEAN (disposable) and sub2 as DIRTY (retains unsettled Thread custody!)
      const rel1 = await store.releaseLease({
        leaseId: sub1.lease.leaseId,
        dirtyState: 'clean',
        stopAttributablePids: async ({ pids }) => { stoppedPids.push(...pids); },
        verifiesSubVenueCleanliness: true,
        releaseSubVenue: async ({ preserveWorkspace, verifyCleanliness }) => {
          assert.deepEqual(stoppedPids, [41234]);
          assert.equal(preserveWorkspace, false);
          assert.equal(verifyCleanliness, true);
          return { status: 'released', workspaceClean: true };
        },
      });
      assert.deepEqual(stoppedPids, [41234]);
      assert.equal(rel1.disposable, true);
      assert.equal(rel1.custodyRetained, false);

      const rel2 = await store.releaseLease({
        leaseId: sub2.lease.leaseId,
        dirtyState: 'dirty',
        releaseSubVenue: async ({ preserveWorkspace }) => {
          assert.equal(preserveWorkspace, true);
          return { status: 'released' };
        },
      });
      assert.equal(rel2.disposable, false);
      assert.equal(rel2.custodyRetained, true);

      // 4. Even with 0 active sibling leases, in-place Exclusive upgrade MUST stay BLOCKED while
      //    sub2's unsettled dirty worktree custody remains on the container!
      await assert.rejects(() => store.acquireExclusiveLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-exclusive',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      }), /unsettled dirty sibling worktree custody/iu);

      // Settle sub2's dirty custody -> Exclusive Commandeer now succeeds and advances incarnation, fencing old handles!
      await store.settleSubVenueCustody(sub2.lease.custodyId, {
        reason: 'pushed-and-cleaned', verifyCustody: async () => ({ workspaceClean: true }),
      });
      const ex1 = await store.acquireExclusiveLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-exclusive',
        threadId: 'thread-ex',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      });
      assert.equal(ex1.lease.mode, 'exclusive');
      assert.equal(ex1.instance.incarnation, 2);
      assert.equal(store.verifyLeaseHandle({ leaseId: ex1.lease.leaseId, fenceToken: ex1.lease.fenceToken }).valid, true);

      // Release ex1 and acquire a second exclusive lease -> incarnation advances to 3 and fences ex1 handle!
      await store.releaseLease({
        leaseId: ex1.lease.leaseId, dirtyState: 'clean', verifyExclusiveWorkspace: async () => ({ workspaceClean: true }),
      });
      const ex2 = await store.acquireExclusiveLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-exclusive-2',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      });
      assert.equal(ex2.instance.incarnation, 3);
      assert.equal(store.verifyLeaseHandle({ leaseId: ex1.lease.leaseId, fenceToken: ex1.lease.fenceToken }).valid, false);
      assert.equal(store.verifyLeaseHandle({ leaseId: ex2.lease.leaseId, fenceToken: ex2.lease.fenceToken }).valid, true);
    } finally {
      await hub.close();
      stateStore.close();
      store.close();
    }
  });

  test('regression: engine driver tracking, resumeToken validation, Tier A status, finite cost, reconciliation error isolation & exclusive takeover reservation', async () => {
    const store = openComputePoolStore(':memory:');
    try {
      // 1. Default driver follows engine change unless explicitly overridden
      const p1 = store.upsertProfile({ profileId: 'prof-switch', tier: 'A', engine: 'podman' });
      assert.equal(p1.driver, 'podman');
      const p2 = store.upsertProfile({ profileId: 'prof-switch', engine: 'docker' });
      assert.equal(p2.driver, 'docker');
      const p3 = store.upsertProfile({ profileId: 'prof-switch', driver: 'custom-drv' });
      assert.equal(p3.driver, 'custom-drv');
      const p4 = store.upsertProfile({ profileId: 'prof-switch', engine: 'podman' });
      assert.equal(p4.driver, 'custom-drv');

      // 2. Tier A rejects explicit non-ready statuses
      await assert.rejects(() => store.provisionCompute({
        profileId: 'prof-switch',
        driver: { create: async () => ({ instanceId: 'bad-tier-a', status: 'failed' }) },
      }), /non-ready status/iu);

      // 3. Invalid estimatedCostUsd rejected
      store.upsertProfile({ profileId: 'prof-c-reg', tier: 'C', engine: 'cloud-vm', quota: { maxActive: 3, budgetLimitUsd: 100 } });
      await assert.rejects(() => store.provisionCompute({
        profileId: 'prof-c-reg',
        idempotencyKey: 'invalid-cost',
        estimatedCostUsd: 'not-a-number',
        driver: { create: async () => ({ instanceId: 'vm-x', status: 'ready' }) },
      }), /Invalid estimatedCostUsd/iu);

      // 4. Unknown resumeToken rejected even when idempotencyKey is supplied
      await assert.rejects(() => store.provisionCompute({
        profileId: 'prof-c-reg',
        idempotencyKey: 'idem-unknown-tok',
        resumeToken: 'tok-does-not-exist',
        driver: { create: async () => ({ instanceId: 'vm-x', status: 'ready' }) },
      }), /Unknown compute resumeToken/iu);

      // 5. Interactive resume accepts status: 'running'
      const inter = await store.provisionCompute({
        profileId: 'prof-c-reg',
        idempotencyKey: 'interactive-vm',
        estimatedCostUsd: 5,
        driver: {
          create: async () => ({ status: 'awaiting-interactive', resumeToken: 'tok-run-1', interactivePrompt: 'Sign in' }),
        },
      });
      assert.equal(inter.status, 'awaiting-interactive');
      const resumedRun = await store.provisionCompute({
        profileId: 'prof-c-reg',
        resumeToken: 'tok-run-1',
        driver: {
          resumeInteractive: async () => ({ status: 'running', instanceId: 'vm-resumed-run', providerHandle: 'prov-run-1' }),
        },
      });
      assert.equal(resumedRun.status, 'ready');
      assert.equal(resumedRun.instance.instanceId, 'vm-resumed-run');

      // 6. Reconciliation catches per-intent lookup failures & preserves unexpired stopped awaiting-interactive intents
      const awaiting2 = await store.provisionCompute({
        profileId: 'prof-c-reg',
        idempotencyKey: 'idem-stopped-await',
        estimatedCostUsd: 5,
        ttlSec: 3600,
        driver: {
          create: async () => ({ status: 'awaiting-interactive', resumeToken: 'tok-stop-1', interactivePrompt: 'MFA' }),
        },
      });
      const pendingFail = await store.provisionCompute({
        profileId: 'prof-c-reg',
        idempotencyKey: 'idem-lookup-err',
        estimatedCostUsd: 5,
        ttlSec: 3600,
        driver: {
          create: async () => { throw new Error('transient network timeout'); },
        },
      }).catch(() => null);
      assert.equal(pendingFail, null);
      const rec = await store.reconcileProvisionalIntents({
        profileId: 'prof-c-reg',
        lookupByCorrelation: async ({ correlationId }) => {
          if (correlationId === awaiting2.intent.correlationId) {
            return { exists: true, state: 'stopped', providerHandle: 'vm-stopped-mfa' };
          }
          throw new Error('provider offline');
        },
      });
      assert.equal(rec.errors.length, 1);
      assert.equal(rec.billingExceptions.length, 0);
      const stillAwaiting = store.listIntents({ profileId: 'prof-c-reg' }).find(i => i.intentId === awaiting2.intent.intentId);
      assert.equal(stillAwaiting.status, 'awaiting-interactive');

      // 7. acquireExclusiveLease reserves instance before stopPriorProcesses so concurrent sub-venue cannot slip in
      store.registerInstance({
        instanceId: 'inst-race-1',
        workspacePath: '/workspaces/race',
        engine: 'podman',
        trustScope: 't1',
        dataScope: 'd1',
        credentialScope: 'c1',
      });
      const { lease: prior } = await store.acquireExclusiveLease({
        instanceId: 'inst-race-1', ownerId: 'prior-owner', trustScope: 't1', dataScope: 'd1', credentialScope: 'c1',
      });
      store.registerLeaseProcess(prior.leaseId, 4242, prior);
      await store.releaseLease({
        leaseId: prior.leaseId, dirtyState: 'clean', stopAttributablePids: async () => {},
        verifyExclusiveWorkspace: async () => ({ workspaceClean: true }),
      });
      store.registerInstance({ instanceId: 'inst-race-1', activeProcesses: [4242] });
      let subVenueErr = null;
      const exTakeover = await store.acquireExclusiveLease({
        instanceId: 'inst-race-1',
        ownerId: 'owner-ex',
        idempotencyKey: 'takeover',
        trustScope: 't1',
        dataScope: 'd1',
        credentialScope: 'c1',
        stopPriorProcesses: async () => {
          try {
            await store.acquireSubVenueLease({
              instanceId: 'inst-race-1',
              ownerId: 'owner-sub',
              threadId: 'th-race',
              idempotencyKey: 'subvenue',
              accountBinding: 'vault:acc',
              trustScope: 't1',
              dataScope: 'd1',
              credentialScope: 'c1',
            });
          } catch (err) {
            subVenueErr = err;
          }
        },
      });
      assert.equal(exTakeover.lease.status, 'active');
      assert.ok(subVenueErr && /exclusive/iu.test(subVenueErr.message));
    } finally {
      store.close();
    }
  });

  test('entering Tier B requires a new grant and billable creation requires a known cost', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const create = t.mock.fn(async ({ budgetUsd }) => ({ instanceId: `vm-${budgetUsd}` }));
    const driver = { create };
    const profileId = 'billable';
    const request = { profileId, driver, idempotencyKey: 'billable-check' };
    store.upsertProfile({ profileId, tier: 'A' });
    store.upsertProfile({ profileId, tier: 'B', quota: { budgetLimitUsd: 0 } });
    assert.equal((await store.provisionCompute({ ...request, estimatedCostUsd: 0 })).reason, 'permission-grant-required');

    store.upsertProfile({ profileId, tier: 'C' });
    store.upsertProfile({ profileId, tier: 'B', permissionGrant: true });
    store.upsertProfile({ profileId, engine: 'codespace' });
    for (const estimatedCostUsd of [undefined, null, '']) {
      assert.equal((await store.provisionCompute({ ...request, estimatedCostUsd })).reason, 'cost-estimate-required');
    }
    store.upsertProfile({ profileId, quota: { defaultEstimatedCostUsd: 3 } });
    assert.equal((await store.provisionCompute(request)).reason, 'budget-exhausted');
    assert.equal(create.mock.callCount(), 0);
    assert.equal(store.listIntents().length, 0);

    store.upsertProfile({ profileId, quota: { budgetLimitUsd: 3 } });
    const ready = await store.provisionCompute(request);
    assert.equal(ready.intent.budgetUsd, 3);
    assert.equal(create.mock.calls[0].arguments[0].budgetUsd, 3);

    store.upsertProfile({ profileId: 'guided', tier: 'C', estimatedCostUsd: 0 });
    assert.equal((await store.provisionCompute({ ...request, profileId: 'guided', idempotencyKey: 'guided-check' })).intent.budgetUsd, 0);
  });

  test('billing and cleanup grants require literal booleans at the control and pool boundaries', async t => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    t.after(() => { stateStore.close(); pools.close(); });
    const profileId = 'strict-grants';
    pools.upsertProfile({ profileId, tier: 'B', estimatedCostUsd: 1 });
    const create = t.mock.fn(async () => ({ instanceId: 'granted-vm' }));
    const plane = createControlPlane({ stateStore, getComputePoolStore: () => pools, getComputeDriver: () => ({ create }) });
    const admin = { principal: 'operator@example.org', roles: ['admin'] };
    const request = { profileId, idempotencyKey: 'grant-key' };
    const restricted = await plane.dispatch({
      op: 'compute.profiles.upsert', params: { profileId, permissionGrant: true, machineId: 'another-host' },
    }, { ...admin, allowedMachines: ['restricted-host'] });
    assert.equal(restricted.code, 'forbidden');
    assert.match(restricted.message, /fleet-wide/u);
    for (const value of ['false', 1, null]) {
      for (const flag of ['permissionGrant', 'cleanupPreauthorized']) {
        assert.equal((await plane.dispatch({
          op: 'compute.profiles.upsert', params: { profileId, [flag]: value },
        }, admin)).code, 'invalid-input');
      }
      assert.equal((await plane.dispatch({
        op: 'compute.provision', params: { ...request, operatorGrant: value },
      }, admin)).code, 'invalid-input');
      await assert.rejects(pools.provisionCompute({ ...request, operatorGrant: value, driver: { create } }), {
        code: 'invalid-input',
      });

    }
    assert.equal(pools.getProfile(profileId).permissionGrant, false);
    assert.equal(pools.getProfile(profileId).cleanupPreauthorized, false);
    const provision = (operatorGrant, actor = admin) =>
      plane.dispatch({ op: 'compute.provision', params: { ...request, operatorGrant } }, actor);
    assert.equal((await provision(false)).result.reason, 'permission-grant-required');
    assert.equal((await provision(true, { principal: 'member@example.org', roles: ['member'] })).result.reason, 'permission-grant-required');
    assert.equal(create.mock.callCount(), 0);
    assert.equal((await provision(true)).result.status, 'ready');
    assert.equal(create.mock.callCount(), 1);
  });

  test('billable engines cannot enter autonomous Tier A on profile creation or update', t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    for (const engine of ['codespace', 'cloud-vm']) {
      assert.throws(() => pools.upsertProfile({ profileId: engine, tier: 'A', engine }), { code: 'invalid-input' });
      assert.equal(pools.getProfile(engine), null);
      pools.upsertProfile({ profileId: engine, tier: 'B', engine });
      assert.throws(() => pools.upsertProfile({ profileId: engine, tier: 'A' }), { code: 'invalid-input' });
      assert.equal(pools.getProfile(engine).tier, 'B');
    }
    pools.upsertProfile({ profileId: 'local', tier: 'A', engine: 'podman' });
    assert.throws(() => pools.upsertProfile({ profileId: 'local', engine: 'cloud-vm' }), { code: 'invalid-input' });
    assert.equal(pools.getProfile('local').engine, 'podman');
  });

  test('compute profile upsert rejects credentials in arbitrary fields without persisting or echoing them', async t => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    t.after(() => { stateStore.close(); pools.close(); });
    const control = createControlPlane({ stateStore, getComputePoolStore: () => pools });
    const admin = { principal: 'operator@example.org', roles: ['admin'] };
    const profileId = 'credential-safe';
    pools.upsertProfile({
      profileId,
      accountBinding: 'vault:github/team',
      providerOptions: { endpoints: ['https://example.org/compute?region=test'], authToken: 'vault:provider/team' },
    });
    const original = pools.getProfile(profileId);
    const marker = 'do-not-persist';
    for (const invalid of [
      { env: [{ API_TOKEN: marker }] },
      { nested: { credentials: { value: marker } } },
      { metadata: { ['bearer ' + marker]: true } },
      { endpoint: `https://user:${marker}@example.org/compute` },
      { endpoint: `https://example.org/?accessToken=${marker}` },
      { endpoint: `https://example.org/#/signin?client_secret=${marker}` },
      { endpoint: `https://example.org/#access_token=${marker}&redirect=/next?view=1` },
      { endpoint: `https://example.org/#/signin?api_key=${marker}&redirect=/next?view=1` },
      { options: { SASToken: marker } },
      { options: { azureSASToken: marker } },
      { endpoint: `https://example.org/?APIToken=${marker}` },
      { customValue: ['basic ' + marker] },
    ]) {
      const reply = await control.dispatch({ op: 'compute.profiles.upsert', params: { profileId, ...invalid } }, admin);
      assert.equal(reply.code, 'invalid-input');
      assert.doesNotMatch(reply.message, new RegExp(marker, 'u'));
      assert.deepEqual(pools.getProfile(profileId), original);
    }
  });

  test('instance updates cannot change or clear provider identity', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const profileId = 'pool';
    store.upsertProfile({ profileId });
    const instanceId = 'provider-local-id';
    const result = { instanceId, providerHandle: 'provider-vm' };
    const driver = { providerMachineId: 'machine-one', driverRole: 'original', create: async () => result };
    await store.provisionCompute({ profileId, driver });
    await assert.rejects(store.provisionCompute({
      profileId,
      driver: { ...driver, providerMachineId: 'machine-two' },
    }), { code: 'conflict' });
    for (const patch of [
      { providerHandle: 'other-vm' },
      { providerHandle: null },
      { metadata: { providerMachineId: null } },
      { metadata: { driverRole: 'different' } },
      { metadata: null },
    ]) {
      assert.throws(() => store.registerInstance({ instanceId, ...patch }), { code: 'conflict' });
    }
    const updated = store.registerInstance({ instanceId, status: 'stopped' });
    assert.equal(updated.providerHandle, 'provider-vm');
    assert.deepEqual(updated.metadata, { providerMachineId: 'machine-one', driverRole: 'original' });
  });

  test('ready intent and instance writes commit together for initial creates and interactive completion', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-pools-atomic-'));
    const path = join(dir, 'pools.sqlite');
    const store = openComputePoolStore(path);
    const sql = new DatabaseSync(path);
    try {
      sql.exec(`
        CREATE TRIGGER fail_ready BEFORE UPDATE OF status ON compute_intents
        WHEN NEW.status = 'ready' BEGIN SELECT RAISE(ABORT, 'test ready write failure'); END;
      `);
      for (const tier of ['A', 'B', 'C']) {
        const profileId = `atomic-${tier}`;
        const instanceId = `atomic-instance-${tier}`;
        store.upsertProfile({ profileId, tier, permissionGrant: true, estimatedCostUsd: 1 });
        const create = () => store.provisionCompute({
          profileId,
          idempotencyKey: `key-${tier}`,
          driver: { create: async () => tier === 'C' ? { status: 'awaiting-interactive' } : { instanceId } },
        });
        if (tier === 'C') {
          const waiting = await create();
          await assert.rejects(store.provisionCompute({
            profileId,
            resumeToken: waiting.resumeToken,
            driver: { resumeInteractive: async () => ({ instanceId }) },
          }), /test ready write failure/u);
        } else {
          await assert.rejects(create(), /test ready write failure/u);
        }
        assert.equal(store.getInstance(instanceId), null);
        assert.equal(store.listIntents({ profileId })[0].status, tier === 'C' ? 'awaiting-interactive' : 'pending-create');
      }
    } finally {
      sql.close();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('[os-boundary] writer ownership is checked inside compute transactions and stale writes roll back', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-pools-fence-'));
    const path = join(dir, 'pools.sqlite');
    const pools = openComputePoolStore(path);
    const probe = new DatabaseSync(path);
    const stateStore = createGatewayStateStore({ statePath: null });
    t.after(() => {
      stateStore.close();
      probe.close();
      pools.close();
      rmSync(dir, { recursive: true, force: true });
    });
    const actor = { principal: 'operator@example.org', roles: ['admin'] };
    const profileId = 'fenced-profile';
    pools.upsertProfile({ profileId });
    pools.registerInstance({ instanceId: 'pool', profileId });
    const { lease } = await pools.acquireExclusiveLease({ instanceId: 'pool', ownerId: actor.principal });
    pools.registerInstance({ instanceId: 'dirty', profileId, workspacePath: '/workspaces/dirty' });
    const dirty = await pools.acquireExclusiveLease({ instanceId: 'dirty', ownerId: actor.principal });
    const { custodyId } = await pools.releaseLease({ leaseId: dirty.lease.leaseId, dirtyState: 'dirty' });
    const revoked = () => { throw new StateStoreError('concurrent-writer', 'Writer lease expired'); };

    // An independent connection can only take the write lock outside the current mutation.
    function transactionLocked() {
      try {
        probe.exec('BEGIN IMMEDIATE');
      } catch (err) {
        if (err.errcode === 5) return true;
        throw err;
      }
      probe.exec('ROLLBACK');
      return false;
    }
    function fence(read, before, after) {
      const observations = [];
      const assertWritable = () => {
        if (!transactionLocked()) return;
        const value = read();
        observations.push(value);
        if (observations.length === 2) revoked();
      };
      return { assertWritable, verify: () => {
        assert.deepEqual(observations, [before, after]);
        assert.deepEqual(read(), before);
      } };
    }
    for (const [op, params, read, before, after] of [
      ['compute.profiles.upsert', { profileId, tier: 'A', engine: 'docker' }, () => pools.getProfile(profileId).engine, 'podman', 'docker'],
      ['compute.lease.registerProcess', { leaseId: lease.leaseId, fenceToken: lease.fenceToken, pid: 4321 },
        () => pools.getLease(lease.leaseId).trackedPids, [], [4321]],
      ['compute.custody.settle', { custodyId }, () => pools.getCustody(custodyId).status, 'unsettled-dirty', 'settled'],
    ]) {
      const { assertWritable, verify } = fence(read, before, after);
      const control = createControlPlane({
        stateStore: { ...stateStore, assertWritable }, getComputePoolStore: () => pools,
        getComputeDriver: () => ({
          verifyCustody: async () => ({ workspaceClean: true }), stopAttributablePids: async () => {},
        }),
      });
      assert.equal((await control.dispatch({ op, params }, actor)).code, 'concurrent-writer', op);
      verify();
    }

    const direct = fence(() => pools.getInstance('direct')?.status ?? null, null, 'running');
    assert.throws(() => pools.registerInstance({ instanceId: 'direct' }, direct), { code: 'concurrent-writer' });
    direct.verify();

    let sawUncommittedInstance = false;
    await assert.rejects(pools.provisionCompute({
      profileId,
      idempotencyKey: 'atomic-fence',
      driver: { create: async () => ({ instanceId: 'provisioned' }) },
      assertWritable: () => {
        if (!pools.getInstance('provisioned')) return;
        assert.equal(transactionLocked(), true);
        sawUncommittedInstance = true;
        revoked();
      },
    }), { code: 'concurrent-writer' });
    assert.equal(sawUncommittedInstance, true);
    assert.equal(pools.getInstance('provisioned'), null);
    assert.equal(pools.listIntents({ profileId })[0].status, 'pending-create');

    const cloud = 'fenced-cloud';
    pools.upsertProfile({ profileId: cloud, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true });
    const fixture = (idempotencyKey, driver) => ({ profileId: cloud, idempotencyKey, driver });
    const observeIntent = key => pools.listIntents({ profileId: cloud }).find(intent => intent.idempotencyKey?.endsWith(`\0${key}`));
    function revokeBeforeCommit(key, changed) {
      return () => {
        if (!changed(observeIntent(key))) return;
        assert.equal(transactionLocked(), true);
        revoked();
      };
    }
    for (const [status, providerHandle] of [['pending-create', 'starting-handle'], ['awaiting-interactive', 'interactive-handle']]) {
      await assert.rejects(pools.provisionCompute({
        ...fixture(status, { create: async () => ({ status, providerHandle }) }),
        assertWritable: revokeBeforeCommit(status, intent => intent?.providerHandle === providerHandle),
      }), { code: 'concurrent-writer' });
      assert.equal(observeIntent(status).status, 'pending-create');
      assert.equal(observeIntent(status).providerHandle, null);
    }

    const waiting = await pools.provisionCompute({
      ...fixture('rotate', {
        create: async () => ({ status: 'awaiting-interactive', resumeToken: 'original-token', providerHandle: 'recorded-handle' }),
      }), actor: 'owner@example.org',
    });
    probe.prepare("UPDATE compute_intents SET idempotency_key = NULL, doc_json = json_set(doc_json, '$.idempotencyKey', NULL) WHERE intent_id = ?")
      .run(waiting.intent.intentId);
    const legacy = () => pools.listIntents({ profileId: cloud }).find(intent => intent.intentId === waiting.intent.intentId);
    await assert.rejects(pools.provisionCompute({
      profileId: cloud, resumeToken: waiting.resumeToken, actor: 'other@example.org',
      driver: { resumeInteractive: () => assert.fail('A foreign principal must not resume enrollment') },
    }), { code: 'forbidden' });
    await assert.rejects(pools.provisionCompute({
      profileId: cloud,
      resumeToken: waiting.resumeToken,
      actor: 'owner@example.org',
      driver: { resumeInteractive: async () => ({ status: 'awaiting-interactive', resumeToken: 'rotated-token' }) },
      assertWritable: () => {
        if (legacy()?.resumeToken !== 'rotated-token') return;
        assert.equal(transactionLocked(), true);
        revoked();
      },
    }), { code: 'concurrent-writer' });
    assert.equal(legacy().resumeToken, waiting.resumeToken);

    const deleteProvisional = t.mock.fn(async () => {});
    await assert.rejects(pools.reconcileProvisionalIntents({
      profileId: cloud,
      lookupByCorrelation: async ({ intent }) => intent.resumeToken === waiting.resumeToken
        ? { state: 'stopped', unused: true, operationsSettled: true, settledOperationId: intent.providerOperation?.operationId }
        : null,
      deleteProvisional,
      assertWritable: () => {
        if (legacy()?.status !== 'cleaning-up') return;
        assert.equal(transactionLocked(), true);
        revoked();
      },
    }), { code: 'concurrent-writer' });
    assert.equal(legacy().status, 'awaiting-interactive');
    assert.equal(deleteProvisional.mock.callCount(), 0);
  });

  test('a keyed retry cannot adopt or recreate compute during token-only continuation', async t => {
    let clock = Date.now();
    const store = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => store.close());
    const lookup = Promise.withResolvers();
    const resumed = Promise.withResolvers();
    const create = t.mock.fn(async () => ({ status: 'awaiting-interactive' }));
    const driver = { create, lookupByCorrelation: () => lookup.promise, resumeInteractive: () => resumed.promise };
    const profileId = 'interactive-race';
    const idempotencyKey = 'interactive-key';
    store.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1 });
    const waiting = await store.provisionCompute({ profileId, idempotencyKey, driver, ttlSec: 60 });
    const retry = store.provisionCompute({ profileId, idempotencyKey, driver });
    const resume = store.provisionCompute({ profileId, resumeToken: waiting.resumeToken, driver });
    await Promise.resolve();
    clock += 60_000;
    lookup.resolve({ exists: false });
    assert.equal((await retry).status, 'awaiting-interactive');
    assert.equal(create.mock.callCount(), 1);

    resumed.resolve({ status: 'running', providerHandle: 'resumed-vm' });
    const ready = await resume;
    assert.equal(ready.instance.providerHandle, 'resumed-vm');
    assert.equal((await store.provisionCompute({ profileId, idempotencyKey, driver })).instance.instanceId, ready.instance.instanceId);
  });

  test('interactive completion needs a handle and expired tokens cannot invoke the provider', async t => {
    let clock = Date.now();
    const store = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => store.close());
    const profileId = 'interactive-expiry';
    const idempotencyKey = 'expiry-key';
    store.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1 });
    const resumeInteractive = t.mock.fn(async () => ({ status: 'ready' }));
    const driver = { create: async () => ({ status: 'awaiting-interactive' }), resumeInteractive };
    const { resumeToken } = await store.provisionCompute({ profileId, idempotencyKey, driver, ttlSec: 60 });
    assert.equal((await store.provisionCompute({ profileId, resumeToken, driver })).status, 'awaiting-interactive');
    assert.deepEqual(store.listInstances(), []);

    clock += 60_000;
    await assert.rejects(store.provisionCompute({ profileId, resumeToken, driver }), { code: 'expired' });
    await assert.rejects(store.provisionCompute({ profileId, idempotencyKey, resumeToken, driver }), { code: 'expired' });
    assert.equal(resumeInteractive.mock.callCount(), 1);
  });

  test('[os-boundary] a keyed commandeering reservation survives store restart and excludes other callers', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-pools-takeover-'));
    const path = join(dir, 'pools.sqlite');
    let store = openComputePoolStore(path);
    const oldStop = Promise.withResolvers();
    try {
      const instanceId = 'takeover';
      const request = { instanceId, ownerId: 'original-owner', idempotencyKey: 'takeover-key' };
      store.registerInstance({ instanceId });
      store.registerInstance({ instanceId, activeProcesses: [4321] });
      await assert.rejects(store.acquireExclusiveLease({
        ...request, stopPriorProcesses: () => assert.fail('Unattributed PIDs must not be sent to the driver'),
      }), { code: 'prior-processes-unattributed' });
      store.registerInstance({ instanceId, activeProcesses: [] });
      const prior = await recordPriorProcesses(store, instanceId, [4321]);
      await assert.rejects(store.acquireExclusiveLease({
        ...request, idempotencyKey: ' ', stopPriorProcesses: () => assert.fail('Unkeyed takeover must not stop processes'),
      }), { code: 'invalid-input' });
      assert.deepEqual(store.listActiveLeases(instanceId), []);
      const interrupted = store.acquireExclusiveLease({ ...request, stopPriorProcesses: () => oldStop.promise });
      const interruption = assert.rejects(interrupted, /simulated interruption/u);
      await Promise.resolve();
      const [reservation] = store.listActiveLeases(instanceId);
      assert.equal(reservation.status, 'commandeering');
      store.close();
      oldStop.reject(new Error('simulated interruption'));
      await interruption;
      store = openComputePoolStore(path);

      await assert.rejects(store.acquireExclusiveLease({ ...request, ownerId: 'competitor' }), { code: 'shared-siblings-active' });
      await assert.rejects(store.acquireExclusiveLease({ ...request, idempotencyKey: 'different-key' }), { code: 'shared-siblings-active' });
      await assert.rejects(store.releaseLease({ leaseId: reservation.leaseId }), { code: 'conflict' });
      const calls = [];
      const stopPriorProcesses = async req => { calls.push(req); };
      const [acquired, retry] = await Promise.all([
        store.acquireExclusiveLease({ ...request, stopPriorProcesses }),
        store.acquireExclusiveLease({ ...request, stopPriorProcesses }),
      ]);
      assert.deepEqual(calls, [{
        instanceId, pids: [4321], leaseId: prior.leaseId, fenceToken: prior.fenceToken, incarnation: prior.incarnation,
      }]);
      assert.equal(acquired.lease.leaseId, reservation.leaseId);
      assert.equal(acquired.lease.status, 'active');
      assert.equal(acquired.instance.incarnation, reservation.incarnation + 1);
      assert.deepEqual(retry.lease, acquired.lease);
      assert.equal(retry.deduplicated, true);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('Hub uses the original driver role for lookup, token-only resume and PID stops after a profile edit', async () => {
    const store = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    const token = 'compute-test-token';
    const readerToken = 'compute-reader-token';
    const readerOwnerToken = 'compute-reader-owner-token';
    const restrictedAdminToken = 'compute-restricted-admin-token';
    const restrictedOwnerToken = 'compute-restricted-owner-token';
    const hub = createGatewayHub({
      computePoolStore: store,
      stateStore,
      verifyAuth: createStaticTokenVerifier({
        [token]: { principal: 'operator@example.org', roles: ['admin'] },
        [readerToken]: { principal: 'reader@example.org', roles: ['readonly'] },
        [readerOwnerToken]: { principal: 'operator@example.org', roles: ['readonly'] },
        [restrictedAdminToken]: { principal: 'operator@example.org', roles: ['admin'], allowedMachines: ['restricted-admin-machine'] },
        [restrictedOwnerToken]: { principal: 'operator@example.org', roles: ['readonly'], allowedMachines: ['restricted-owner-machine'] },
      }),
    });
    const { port } = await hub.listen(0, '127.0.0.1');
    const providerMachineId = 'compute-provider';
    const connector = createGatewayConnector({
      machineId: providerMachineId,
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      auth: { scheme: 'bearer', token },
    });
    const control = createGatewayControlClient({ connector });
    const reader = createGatewayConnector({
      machineId: 'reader-machine',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      auth: { scheme: 'bearer', token: readerToken },
    });
    const readerOwner = createGatewayConnector({
      machineId: 'reader-owner-machine',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      auth: { scheme: 'bearer', token: readerOwnerToken },
    });
    const readerControl = createGatewayControlClient({ connector: reader });
    const ownerControl = createGatewayControlClient({ connector: readerOwner });
    const restrictedConnectors = [
      ['restricted-admin-machine', restrictedAdminToken],
      ['restricted-owner-machine', restrictedOwnerToken],
    ].map(([machineId, token]) => createGatewayConnector({
      machineId, endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token },
    }));
    const restrictedClients = restrictedConnectors.map(connector => createGatewayControlClient({ connector }));
    try {
      await Promise.all([connector, reader, readerOwner, ...restrictedConnectors].map(peer => peer.start()));
      const ops = [];
      const profileId = 'changing-profile';
      const driverRole = 'cloud-vm';
      store.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, imageDigest: 'sha256:original', trustScope: 'original-trust' });
      await assert.rejects(reader.registerProvider({
        service: 'compute-driver', role: driverRole, onStream: async () => ({ ok: true }),
      }), /not authorized/u);
      let staleCalls = 0;
      await connector.registerProvider({
        service: 'compute-driver', role: driverRole, generation: 1,
        onStream: async () => { staleCalls += 1; return { ok: false, message: 'Stale driver' }; },
      });
      for (const role of [driverRole, 'replacement-driver']) {
        await connector.registerProvider({
          service: 'compute-driver', role, generation: 2,
          capabilities: ['compute.subvenue/1', 'compute.subvenue.verified-clean/1', 'compute.custody.verify/1'],
          onStream: async stream => {
            let request = '';
            stream.onData(chunk => {
              request += chunk.toString('utf8');
              if (!request.endsWith('\n')) return;
              const req = JSON.parse(request);
              const { op } = req;
              ops.push({ ...req, role });
              const result = {
                'compute.create': { status: 'awaiting-interactive', interactivePrompt: 'Continue enrollment' },
                'compute.lookup': { exists: false },
                'compute.resume': { status: 'ready', providerHandle: 'original-vm' },
                'compute.stopPids': {},
                'compute.createSubVenue': { status: 'ready' },
                'compute.releaseSubVenue': { status: 'released', workspaceClean: true },
                'compute.verifyCustody': { workspaceClean: true },
              }[op];
              stream.write(Buffer.from(`${JSON.stringify({ ok: true, result })}\n`));
            });
            return { ok: true };
          },
        });
      }
      await assert.rejects(reader.openStream({
        service: 'compute-driver', role: driverRole, machineId: providerMachineId,
      }), /must be accessed through gateway-control/u);
      const waiting = await control.call('compute.provision', { profileId, idempotencyKey: 'provision-key' });
      assert.equal(waiting.intent.driverRole, driverRole);
      assert.equal(waiting.intent.providerMachineId, providerMachineId);
      const { intents: [summary] } = await readerControl.call('compute.pools.list');
      assert.equal(summary.intentId, waiting.intent.intentId);
      assert.equal(Object.hasOwn(summary, 'resumeToken'), false);
      assert.equal(Object.hasOwn(summary, 'interactivePrompt'), false);
      const { intents: [ownerIntent] } = await ownerControl.call('compute.pools.list');
      assert.equal(ownerIntent.resumeToken, waiting.resumeToken);
      assert.equal(ownerIntent.interactivePrompt, 'Continue enrollment');
      for (const client of restrictedClients) {
        const { intents: [intent] } = await client.call('compute.pools.list');
        assert.equal(intent.intentId, waiting.intent.intentId);
        assert.equal(Object.hasOwn(intent, 'resumeToken'), false);
        assert.equal(Object.hasOwn(intent, 'interactivePrompt'), false);
      }
      await assert.rejects(restrictedClients[0].call('compute.provision', { profileId, idempotencyKey: 'provision-key' }), { code: 'forbidden' });
      store.upsertProfile({
        profileId, engine: 'codespace', driver: 'replacement-driver',
        trustScope: 'edited-trust', dataScope: 'edited-data', credentialScope: 'edited-credentials', imageDigest: 'sha256:edited',
      });
      await assert.rejects(control.call('compute.provision', { profileId, resumeToken: waiting.resumeToken, dataScope: 'edited-data' }), { code: 'conflict' });
      await control.call('compute.provision', { profileId, idempotencyKey: 'provision-key' });
      const { instance } = await control.call('compute.provision', { profileId, resumeToken: waiting.resumeToken });
      assert.equal(instance.engine, 'cloud-vm');
      assert.equal(instance.imageDigest, 'sha256:original');
      assert.deepEqual(instance.metadata, { providerMachineId, driverRole });

      const { instanceId } = instance;
      const prior = await recordPriorProcesses(store, instanceId, [4321]);
      const { lease } = await control.call('compute.lease.exclusive', { instanceId, idempotencyKey: 'lease-key', trustScope: 'original-trust' });
      const { leaseId, fenceToken } = lease;
      await assert.rejects(control.call('compute.lease.registerProcess', { leaseId, fenceToken: 'wrong-fence', pid: 4322 }), { code: 'conflict' });
      await assert.rejects(readerControl.call('compute.lease.registerProcess', { leaseId, fenceToken, pid: 4322 }), { code: 'forbidden' });
      await control.call('compute.lease.registerProcess', { leaseId, fenceToken, pid: 4322 });
      await assert.rejects(control.call('compute.lease.release', { leaseId, dirtyState: 'clean', pids: [4323] }), { code: 'forbidden' });
      assert.equal((await control.call('compute.lease.release', { leaseId, fenceToken, dirtyState: 'clean', pids: [4323] })).disposable, true);
      assert.equal((await control.call('compute.lease.release', { leaseId, fenceToken, dirtyState: 'clean', pids: [4323] })).alreadyReleased, true);
      await assert.rejects(control.call('compute.lease.release', { leaseId, fenceToken, pids: [4323, 4324] }), {
        code: 'conflict', message: /new PIDs/u,
      });
      assert.deepEqual(store.getLease(leaseId).releasedPids, [4322, 4323]);
      const request = { instanceId, idempotencyKey: 'subvenue-key', threadId: 'thread-one', accountBinding: 'vault:github/team', trustScope: 'original-trust' };
      const sub = await control.call('compute.lease.subvenue', request);
      assert.equal(sub.lease.status, 'active');
      assert.equal((await control.call('compute.lease.subvenue', request)).lease.leaseId, sub.lease.leaseId);
      const released = await control.call('compute.lease.release', { leaseId: sub.lease.leaseId, dirtyState: 'dirty' });
      assert.equal(released.custodyRetained, true);
      assert.equal((await control.call('compute.custody.settle', { custodyId: released.custodyId })).status, 'settled');
      assert.deepEqual(ops.map(({ role, op }) => [role, op]), [
        [driverRole, 'compute.create'],
        [driverRole, 'compute.lookup'],
        [driverRole, 'compute.resume'],
        [driverRole, 'compute.stopPids'],
        [driverRole, 'compute.stopPids'],
        [driverRole, 'compute.verifyCustody'],
        [driverRole, 'compute.createSubVenue'],
        [driverRole, 'compute.releaseSubVenue'],
        [driverRole, 'compute.verifyCustody'],
      ]);
      assert.deepEqual(ops.filter(({ op }) => op === 'compute.stopPids').map(({ pids, providerHandle }) => [pids, providerHandle]), [
        [[4321], 'original-vm'],
        [[4322, 4323], 'original-vm'],
      ]);
      assert.deepEqual(ops[2].profile, ops[0].profile);
      assert.equal(ops[4].fenceToken, fenceToken);
      assert.equal(ops[3].leaseId, prior.leaseId);
      assert.equal(ops[3].fenceToken, prior.fenceToken);
      assert.equal(ops[3].incarnation, prior.incarnation);
      assert.equal(ops[5].workspacePath, lease.workspacePath);
      assert.equal(ops[5].fenceToken, lease.fenceToken);
      assert.equal(ops[6].workspacePath, sub.lease.workspacePath);
      assert.equal(ops[7].assignedPort, sub.lease.assignedPort);
      assert.equal(ops[7].preserveWorkspace, true);
      assert.equal(ops[8].custodyId, released.custodyId);
      assert.equal(ops[8].leaseId, sub.lease.leaseId);
      assert.equal(ops[8].fenceToken, sub.lease.fenceToken);
      assert.equal(staleCalls, 0);
    } finally {
      control.close();
      readerControl.close();
      ownerControl.close();
      for (const client of restrictedClients) client.close();
      await Promise.all([connector, reader, readerOwner, ...restrictedConnectors].map(peer => peer.close()));
      await hub.close();
      stateStore.close();
      store.close();
    }
  });

  test('startup reconciliation selects the bound driver for both lookup and deletion', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const profileId = 'provisional-profile';
    const driverRole = 'provisional-driver';
    const providerMachineId = 'provisional-machine';
    store.upsertProfile({ profileId, tier: 'C', driver: driverRole, estimatedCostUsd: 1, cleanupPreauthorized: true });
    await store.provisionCompute({
      profileId,
      idempotencyKey: 'startup-provisional',
      driver: { providerMachineId, create: async () => ({ status: 'pending-create', providerHandle: 'recorded-vm' }) },
    });
    store.upsertProfile({ profileId, driver: 'replacement-driver' });
    const calls = [];
    const deleted = [];
    const hub = createGatewayHub({
      computePoolStore: store,
      verifyAuth: async () => ({ ok: false }),
      getComputeDriver: (id, binding) => {
        calls.push([id, binding]);
        if (binding?.driverRole !== driverRole || binding.providerMachineId !== providerMachineId) return null;
        return {
          lookupByCorrelation: async ({ intent }) => ({
            state: 'stopped', unused: true, operationsSettled: true, settledOperationId: intent.providerOperation.operationId,
          }),
          deleteProvisional: async req => { deleted.push(req.providerHandle); return { deleted: true }; },
        };
      },
    });
    try {
      await new Promise(resolve => setImmediate(resolve));
      assert.deepEqual(calls, Array.from({ length: 2 }, () => [profileId, { providerMachineId, driverRole, engine: 'cloud-vm' }]));
      assert.deepEqual(deleted, ['recorded-vm']);
      assert.equal(store.listIntents({ profileId })[0].status, 'cleaned-up');
    } finally {
      await hub.close();
    }
  });

  test('pending deletion retains budget and capacity until the provider confirms removal', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    const profileId = 'delete-ack';
    pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true,
      quota: { budgetLimitUsd: 1, maxActive: 2 } });
    const create = t.mock.fn(async () => ({ status: 'pending-create', providerHandle: 'billable-vm', operationsSettled: true }));
    await pools.provisionCompute({ profileId, idempotencyKey: 'first', driver: { create } });
    let observation = { state: 'stopped', unused: true };
    const deleteProvisional = t.mock.fn(async () => ({ status: 'pending', deleted: false }));
    const sweep = () => pools.reconcileProvisionalIntents({ profileId, lookupByCorrelation: async () => observation, deleteProvisional });
    assert.equal((await sweep()).cleanedUp.length, 0);
    assert.equal(pools.listIntents()[0].status, 'cleaning-up');
    const next = { profileId, idempotencyKey: 'second', driver: { create } };
    assert.equal((await pools.provisionCompute(next)).reason, 'budget-exhausted');
    pools.upsertProfile({ profileId, quota: { budgetLimitUsd: 2, maxActive: 1 } });
    assert.equal((await pools.provisionCompute(next)).reason, 'quota-exhausted');
    observation = { state: 'deleting' };
    assert.equal((await sweep()).cleanedUp.length, 0);
    observation = { exists: false };
    assert.equal((await sweep()).cleanedUp.length, 0);
    assert.equal(pools.listIntents()[0].status, 'cleaning-up');
    observation = { exists: false, terminal: true };
    assert.equal((await sweep()).cleanedUp[0].status, 'cleaned-up');
    assert.equal((await pools.provisionCompute(next)).status, 'pending-create');
    assert.equal(deleteProvisional.mock.callCount(), 1);
  });

  test('expired outstanding operations surface billing risk in every provider state', async t => {
    let clock = Date.now();
    const pools = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => pools.close());
    const create = t.mock.fn(async () => ({ status: 'pending-create' }));
    for (const state of ['stopped', 'running', 'provisioning', 'unknown']) {
      const profileId = `expired-${state}`;
      pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true, quota: { budgetLimitUsd: 1 } });
      const request = { profileId, idempotencyKey: `first-${state}`, driver: { create }, ttlSec: 60 };
      const { intent } = await pools.provisionCompute(request);
      let observation = state === 'unknown' ? null : { state, unused: state === 'stopped', providerHandle: 'orphan-vm' };
      const deleteProvisional = t.mock.fn(async () => ({ deleted: true }));
      const sweep = () => pools.reconcileProvisionalIntents({ profileId, lookupByCorrelation: async () => observation, deleteProvisional });
      clock = Date.parse(intent.expiresAt);
      const [exception] = (await sweep()).billingExceptions;
      assert.equal(exception.status, 'billing-exception');
      assert.equal(exception.providerHandle, observation?.providerHandle || null);
      assert.equal(exception.billingException.providerState, state);
      assert.deepEqual(exception.providerOperation, intent.providerOperation);
      assert.match(exception.billingException.actionRequired, /finished or was cancelled/u);
      clock += 1_000;
      assert.deepEqual((await sweep()).billingExceptions, [exception]);
      assert.equal(deleteProvisional.mock.callCount(), 0);
      assert.equal((await pools.provisionCompute({ ...request, idempotencyKey: `another-${state}` })).reason, 'budget-exhausted');

      observation = { state: 'stopped', unused: true, providerHandle: 'orphan-vm',
        operationsSettled: true, settledOperationId: intent.providerOperation.operationId };
      assert.equal((await sweep()).cleanedUp[0].status, 'cleaned-up');
      assert.equal(deleteProvisional.mock.callCount(), 1);
    }
  });

  test('pending creates with settled operations surface billing risk only after expiry if the resource is unconfirmed', async t => {
    let clock = Date.now();
    const pools = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => pools.close());
    const driver = { create: async () => ({ status: 'pending-create', providerHandle: 'billable-vm', operationsSettled: true }) };
    const deleteProvisional = t.mock.fn(async () => ({ deleted: true }));
    for (const [profileId, lookupByCorrelation] of [
      ['lookup-failure', async () => { throw new Error('provider unavailable'); }],
      ['nonterminal-miss', async () => ({ exists: false })],
    ]) {
      pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true, quota: { budgetLimitUsd: 1 } });
      const request = { profileId, idempotencyKey: `first-${profileId}`, driver, ttlSec: 60 };
      const { intent } = await pools.provisionCompute(request);
      assert.equal(intent.providerOperation, null);
      const sweep = lookup => pools.reconcileProvisionalIntents({ profileId, lookupByCorrelation: lookup, deleteProvisional });
      assert.deepEqual((await sweep(lookupByCorrelation)).billingExceptions, []);
      assert.equal(pools.listIntents({ profileId })[0].status, 'pending-create');

      clock = Date.parse(intent.expiresAt);
      const [exception] = (await sweep(lookupByCorrelation)).billingExceptions;
      assert.equal(exception?.status, 'billing-exception');
      assert.equal(exception.providerHandle, 'billable-vm');
      assert.match(exception.billingException.actionRequired, /Confirm its terminal absence/u);
      assert.deepEqual((await sweep(lookupByCorrelation)).billingExceptions, [exception]);
      assert.equal(deleteProvisional.mock.callCount(), 0);
      const next = { ...request, idempotencyKey: `next-${profileId}` };
      assert.equal((await pools.provisionCompute(next)).reason, 'budget-exhausted');

      const [absent] = (await sweep(async () => ({ exists: false, terminal: true }))).confirmedAbsent;
      assert.equal(absent.intentId, intent.intentId);
      assert.equal((await pools.provisionCompute(next)).status, 'pending-create');
    }
  });

  test('shutdown fences a reconciliation lookup even when injected stores stay open', async t => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    t.after(() => { stateStore.close(); pools.close(); });
    const profileId = 'shutdown-cleanup';
    pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true });
    await pools.provisionCompute({
      profileId, idempotencyKey: 'pending-vm',
      driver: { create: async () => ({ status: 'pending-create', providerHandle: 'shutdown-vm', operationsSettled: true }) },
    });
    const started = Promise.withResolvers();
    const observed = Promise.withResolvers();
    const deleteProvisional = t.mock.fn(async () => ({ deleted: true }));
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools, verifyAuth: async () => ({ ok: false }),
      getComputeDriver: () => ({
        lookupByCorrelation: () => { started.resolve(); return observed.promise; },
        deleteProvisional,
      }),
    });
    t.after(() => hub.close());
    await started.promise;
    await hub.close();
    assert.equal(stateStore.closed, false);
    observed.resolve({ state: 'stopped', unused: true });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(deleteProvisional.mock.callCount(), 0);
    assert.equal(pools.listIntents()[0].status, 'pending-create');
  });

  test('attachments fail closed only for compute-managed Venues when no pool store is available', async t => {
    const stateStore = createGatewayStateStore({ statePath: null });
    t.after(() => stateStore.close());
    const actor = { principal: 'operator@example.org', roles: ['admin'] };
    const machineId = 'venue-host';
    stateStore.upsertSession({ sessionId: 'session', machineId, owner: actor.principal, status: 'active' });
    const getters = [undefined, () => null, () => { throw new StateStoreError('compute-store-unavailable', 'Store failed to open'); }];
    for (const [index, getComputePoolStore] of getters.entries()) {
      const control = createControlPlane({ stateStore, getComputePoolStore, listLiveProviders: () => [] });
      const computeId = `compute-${index}`;
      const ordinaryId = `ordinary-${index}`;
      stateStore.upsertVenue({ venueId: computeId, machineId, prefix: `compute_${index}`, metadata: { computeInstanceId: `instance-${index}` } });
      stateStore.upsertVenue({ venueId: ordinaryId, machineId, prefix: `ordinary_${index}` });
      const attach = venueId => control.dispatch({ op: 'venues.attach', params: { sessionId: 'session', venueId } }, actor);
      assert.equal((await attach(computeId)).code, 'compute-store-unavailable');
      assert.deepEqual(stateStore.listAttachments({ venueId: computeId }), []);
      assert.equal((await attach(ordinaryId)).result.status, 'pending');
    }
  });

  test('Safe-Start pauses deletion after an in-flight compute lookup', async t => {
    const pools = openComputePoolStore();
    let autonomyPaused = false;
    const stateStore = createGatewayStateStore({ statePath: null, isAutonomyPaused: () => autonomyPaused });
    t.after(() => { stateStore.close(); pools.close(); });
    const profileId = 'safe-start-cleanup';
    pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true });
    await pools.provisionCompute({
      profileId, idempotencyKey: 'pending-vm',
      driver: { create: async () => ({ status: 'pending-create', providerHandle: 'retained-vm', operationsSettled: true }) },
    });
    const started = Promise.withResolvers();
    const observation = Promise.withResolvers();
    const deleteProvisional = t.mock.fn(async () => ({ deleted: true }));
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools, verifyAuth: async () => ({ ok: false }),
      getComputeDriver: () => ({
        lookupByCorrelation: () => { started.resolve(); return observation.promise; },
        deleteProvisional,
      }),
    });
    try {
      await started.promise;
      autonomyPaused = true;
      observation.resolve({ state: 'stopped', unused: true });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(deleteProvisional.mock.callCount(), 0);
      assert.equal(pools.listIntents()[0].status, 'pending-create');
    } finally {
      await hub.close();
    }
  });

  test('[os-boundary] compute opens and snapshots reject linked paths without touching their targets', t => {
    const root = mkdtempSync(join(tmpdir(), 'compute-links-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const realDir = mkdtempSync(join(root, 'real-'));
    const source = join(realDir, 'valid.sqlite');
    openComputePoolStore(source).close();
    const linkedDir = join(root, 'linked');
    symlinkSync(realDir, linkedDir, process.platform === 'win32' ? 'junction' : 'dir');
    const rejectedSnapshot = join(root, 'not-created.sqlite');
    assert.throws(() => openComputePoolStore(join(linkedDir, 'not-created.sqlite')), { code: 'unsafe-path' });
    assert.throws(() => snapshotComputeDatabase(join(linkedDir, 'valid.sqlite'), rejectedSnapshot), { code: 'unsafe-path' });
    assert.throws(() => snapshotComputeDatabase(source, join(linkedDir, 'not-created.sqlite')), { code: 'unsafe-path' });
    assert.equal(existsSync(join(realDir, 'not-created.sqlite')), false);
    assert.equal(existsSync(rejectedSnapshot), false);

    const unrelated = join(root, 'unrelated');
    const contents = 'Do not modify';
    writeFileSync(unrelated, contents);
    const linkedDb = join(root, 'linked.sqlite');
    try {
      symlinkSync(unrelated, linkedDb, 'file');
    } catch (err) {
      if (process.platform === 'win32' && ['EACCES', 'EPERM'].includes(err.code)) {
        t.diagnostic('File symlink creation is unavailable; directory junction coverage ran');
        return;
      }
      throw err;
    }
    assert.throws(() => openComputePoolStore(linkedDb), { code: 'unsafe-path' });
    assert.throws(() => snapshotComputeDatabase(linkedDb, rejectedSnapshot), { code: 'unsafe-path' });
    for (const suffix of ['-wal', '-shm', '-journal']) {
      symlinkSync(unrelated, `${source}${suffix}`, 'file');
      try {
        assert.throws(() => openComputePoolStore(source), { code: 'unsafe-path' });
        assert.throws(() => snapshotComputeDatabase(source, rejectedSnapshot), { code: 'unsafe-path' });
      } finally {
        rmSync(`${source}${suffix}`);
      }
    }
    assert.equal(readFileSync(unrelated, 'utf8'), contents);
    assert.equal(existsSync(rejectedSnapshot), false);
  });

  test('[os-boundary] live compute SQLite secures its existing database and new sidecars', t => {
    const root = mkdtempSync(join(tmpdir(), 'live-compute-acl-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const dedicated = mkdtempSync(join(root, 'dedicated-'));
    const path = join(dedicated, 'pools.sqlite');
    const old = new DatabaseSync(path);
    old.close();
    if (process.platform === 'win32') {
      windowsAcl(path, `
        $path = $env:APERTURE_ACL_TEST_PATH
        $acl = [IO.File]::GetAccessControl($path)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
          [Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow'))
        [IO.File]::SetAccessControl($path, $acl)
      `);
    } else {
      chmodSync(path, 0o644);
    }
    const pools = openComputePoolStore(path);
    try {
      pools.upsertProfile({ profileId: 'acl-check' });
      if (process.platform === 'win32') {
        assert.equal(windowsAcl(path, `
          $path = $env:APERTURE_ACL_TEST_PATH
          $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
          function Check($acl) {
            $entries = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
            if ($entries.Count -ne 1 -or $entries[0].IdentityReference -ne $user) { throw 'Expected an owner-only ACL' }
          }
          Check ([IO.Directory]::GetAccessControl([IO.Path]::GetDirectoryName($path)))
          foreach ($file in @($path, "$path-wal", "$path-shm")) { Check ([IO.File]::GetAccessControl($file)) }
          'private'
        `), 'private');
      } else {
        for (const file of [path, `${path}-wal`, `${path}-shm`]) assert.equal(statSync(file).mode & 0o777, 0o600);
      }
    } finally {
      pools.close();
    }
  });

  test('[os-boundary] compute refuses unsafe shared Windows directories without changing unrelated ACLs', {
    skip: process.platform !== 'win32',
  }, t => {
      const shared = mkdtempSync(join(tmpdir(), 'shared-acl-'));
      t.after(() => rmSync(shared, { recursive: true, force: true }));
      windowsAcl(shared, `
        $dir = $env:APERTURE_ACL_TEST_PATH
        $acl = [IO.Directory]::GetAccessControl($dir)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
          [Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'ReadAndExecute', 'ObjectInherit', 'None', 'Allow'))
        [IO.Directory]::SetAccessControl($dir, $acl)
      `);
      const unrelated = join(shared, 'other-state');
      writeFileSync(unrelated, 'Unrelated data');
      const readPermissions = () => windowsAcl(unrelated, '[IO.File]::GetAccessControl($env:APERTURE_ACL_TEST_PATH).Sddl');
      const aclBefore = readPermissions();
      const rejected = join(shared, 'pools.sqlite');
      assert.throws(() => openComputePoolStore(rejected), { code: 'unsafe-path' });
      assert.equal(existsSync(rejected), false);
      assert.equal(readPermissions(), aclBefore);
  });

  test('[os-boundary] damaged and future compute stores do not prevent Hub startup', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-bad-compute-'));
    const path = join(dir, 'pools.sqlite');
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    for (const code of ['compute-store-open-failed', 'unsupported-schema']) {
      if (code === 'compute-store-open-failed') {
        writeFileSync(path, 'not a SQLite database');
      } else {
        rmSync(path, { force: true });
        const db = new DatabaseSync(path);
        db.exec("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO meta VALUES('schemaVersion', '99');");
        db.close();
      }
      const errors = [];
      const stateStore = createGatewayStateStore({ statePath: null });
      const hub = createGatewayHub({
        stateStore,
        computePoolStorePath: path,
        verifyAuth: async () => ({ ok: true, principal: 'operator@example.org', roles: ['admin'] }),
        onStateError: (_err, ctx) => errors.push(ctx),
      });
      const { port } = await hub.listen(0, '127.0.0.1');
      const connector = createGatewayConnector({
        machineId: 'operator', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'test' },
      });
      const client = createGatewayControlClient({ connector });
      try {
        const health = await (await fetch(`http://127.0.0.1:${port}/healthz`)).json();
        assert.equal(health.ok, true);
        assert.deepEqual(health.compute, { status: 'unavailable', code });
        assert.deepEqual(errors.filter(x => x.op === 'openComputePoolStore').map(x => x.code), [code]);
        await connector.start();
        await client.call('machines.list');
        await assert.rejects(client.call('compute.pools.list'), { code: 'compute-store-unavailable' });
      } finally {
        client.close();
        await connector.close();
        await hub.close();
        stateStore.close();
      }
      if (code === 'unsupported-schema') {
        const db = new DatabaseSync(path);
        try {
          assert.deepEqual(db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all().map(row => row.name), ['meta']);
        } finally {
          db.close();
        }
      }
    }
  });

  test('[os-boundary] Tier A dispatches to a declared worktree allocator without a registered compute driver', async () => {
    const pools = openComputePoolStore();
    let clock = Date.now();
    const stateStore = createGatewayStateStore({ statePath: null, nowMs: () => clock });
    const machineId = 'allocator-test';
    const routing = { allocatorService: 'custom-allocator', allocatorRole: 'authority' };
    pools.upsertProfile({ profileId: 'declared-worktree', engine: 'worktree', machineId });
    stateStore.upsertVenueSource({ sourceId: 'declared-worktree', machineId, kind: 'worktree-root', metadata: routing });
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools,
      statePolicy: { machineOwners: { [machineId]: 'member@example.org' } },
      verifyAuth: async ({ auth }) => auth.token === 'member'
        ? { ok: true, principal: 'member@example.org', roles: ['member'] }
        : { ok: true, principal: 'operator@example.org', roles: ['admin'] },
    });
    const { port } = await hub.listen(0, '127.0.0.1');
    const peer = createGatewayConnector({
      machineId, endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'test' },
    });
    const client = createGatewayControlClient({ connector: peer });
    const memberPeer = createGatewayConnector({
      machineId: 'member-test', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'member' },
    });
    const member = createGatewayControlClient({ connector: memberPeer });
    try {
      await peer.start();
      const request = { profileId: 'declared-worktree', idempotencyKey: 'worktree-request' };
      await assert.rejects(client.call('compute.provision', request), { code: 'engine-unavailable' });
      assert.deepEqual(pools.listIntents(), []);
      for (const role of ['builtin-worktree', 'builtin-oci-podman']) {
        await assert.rejects(peer.registerProvider({
          service: 'compute-driver', role, onStream: async () => ({ ok: true }),
        }), /reserved/u);
      }
      const operations = [];
      const allocations = new Map();
      let changeSourceBeforeSend = true;
      let allocatorPaused = true;
      const stillExecuting = new Set();
      let quiescenceChecks = 0;
      let custodyCheck = null;
      await peer.registerProvider({
        service: 'venue', role: 'provider',
        onStream: async stream => {
          stream.onData(chunk => {
            const request = JSON.parse(chunk.toString('utf8'));
            if (request.op === 'venue.attach') {
              assert.equal(request.workspace, stateStore.getVenue(request.venueId).workspace);
              stillExecuting.add(request.venueId);
              stream.write(Buffer.from('{"ok":true}\n'));
            } else {
              assert.equal(request.op, 'venue.verifyQuiescent');
              quiescenceChecks += 1;
              stream.write(Buffer.from(`${JSON.stringify({
                ok: true, venueId: request.venueId, quiescent: !stillExecuting.has(request.venueId),
              })}\n`));
            }
          });
          return { ok: true };
        },
      });
      const allocator = await peer.registerProvider({
        service: routing.allocatorService, role: routing.allocatorRole, capabilities: ['venue-allocator.compute-worktree/1'],
        onStream: async stream => {
          if (changeSourceBeforeSend) {
            changeSourceBeforeSend = false;
            stateStore.upsertVenueSource({ sourceId: 'declared-worktree', machineId, kind: 'worktree-root', metadata: { changed: true } });
          }
          let buffer = '';
          stream.onData(chunk => {
            buffer += chunk.toString('utf8');
            if (!buffer.endsWith('\n')) return;
            const req = JSON.parse(buffer);
            operations.push(req);
            let reply = allocations.get(req.idempotencyKey);
            if (req.op === 'venue.verifyWorkspace') {
              assert.equal(req.workspacePath, reply.workspace);
              assert.equal(req.venueId, reply.venueId);
              assert.ok(req.fenceToken);
              if (custodyCheck) {
                const { started, finish } = custodyCheck;
                started.resolve();
                finish.promise.then(() => stream.write(Buffer.from('{"ok":true,"workspaceClean":true}\n')));
                return;
              }
              reply = { ok: true, workspaceClean: true };
            }
            if (req.op === 'venue.provision') {
              if (allocatorPaused) {
                stream.write(Buffer.from('{"ok":false,"code":"allocator-draining","notStarted":true}\n'));
                return;
              }
              reply = {
                ok: true, kind: 'worktree', state: 'running', branch: req.branch, sourceId: req.sourceId,
                venueId: `venue-${req.idempotencyKey}`, workspace: `/workspaces/${req.idempotencyKey}`,
                prefix: 'compute_wt', service: 'venue', role: 'provider',
              };
              allocations.set(req.idempotencyKey, reply);
              if (allocations.size === 2) reply = { ok: false, code: 'allocator-draining', message: 'Setup outcome unknown' };
            }
            stream.write(Buffer.from(`${JSON.stringify(reply)}\n`));
          });
          return { ok: true };
        },
      });
      for (const [sourceId, metadata] of [
        ['readonly-source', { role: 'read-only' }],
        ['reference-source', { role: 'reference' }],
        ['delegated-source', { delegate: { via: 'agent-bridge' } }],
        ['removed-source', { decommissioned: true }],
      ]) {
        stateStore.upsertVenueSource({ sourceId, machineId, kind: 'worktree-root', metadata: { ...routing, ...metadata } });
        const profileId = `profile-${sourceId}`;
        pools.upsertProfile({ profileId, engine: 'worktree', sourceId, machineId });
        await assert.rejects(client.call('compute.provision', { profileId }), { code: 'forbidden' });
      }
      stateStore.upsertVenueSource({ sourceId: 'private-source', machineId, kind: 'worktree-root', owner: 'other@example.org', metadata: routing });
      pools.upsertProfile({ profileId: 'private-profile', engine: 'worktree', sourceId: 'private-source', machineId });
      await memberPeer.start();
      await assert.rejects(member.call('compute.provision', { profileId: 'private-profile' }), /owned by/u);
      await assert.rejects(member.call('venues.provision', { sourceId: 'private-source' }), /owned by/u);
      assert.deepEqual(operations, []);
      await assert.rejects(client.call('compute.provision', request), /changed before allocation/u);
      const [notSent] = pools.listIntents({ profileId: request.profileId });
      assert.equal(notSent.status, 'confirmed-absent');
      assert.deepEqual(operations, []);
      await assert.rejects(client.call('compute.provision', request), { code: 'allocator-draining' });
      assert.equal(pools.listIntents({ profileId: request.profileId })[0].status, 'confirmed-absent');
      assert.equal(allocations.size, 0);
      allocatorPaused = false;
      const result = await client.call('compute.provision', request);
      assert.equal(result.instance.correlationId, notSent.correlationId);
      assert.equal(result.instance.metadata.driverRole, 'builtin-worktree:custom-allocator:authority');
      assert.equal(result.instance.metadata.providerMachineId, machineId);
      const venue = stateStore.getVenue(result.instance.metadata.venueId);
      assert.equal(venue.workspace, result.instance.metadata.workspace);
      assert.equal(venue.metadata.service, 'venue');
      assert.equal(stateStore.listAssets({ machineId, kind: 'worktree' }).find(a => a.assetId === result.instance.metadata.worktreeAssetId).path, venue.workspace);
      assert.ok((await client.call('venues.list')).some(v => v.venueId === venue.venueId));
      stateStore.upsertSession({ sessionId: 'compute-session', machineId, owner: 'operator@example.org', status: 'active' });
      assert.equal((await client.call('venues.attach', { sessionId: 'compute-session', venueId: venue.venueId })).status, 'attached');
      await assert.rejects(client.call('compute.lease.exclusive', { instanceId: result.instance.instanceId }), { code: 'venue-attached' });
      clock += 24 * 60 * 60 * 1_000;
      assert.equal(stateStore.listAttachments({ venueId: venue.venueId })[0].status, 'detached');
      await assert.rejects(client.call('compute.lease.exclusive', { instanceId: result.instance.instanceId }), { code: 'venue-not-quiescent' });
      assert.deepEqual(pools.listActiveLeases(result.instance.instanceId), []);
      stillExecuting.delete(venue.venueId);
      const beforeCheck = quiescenceChecks;
      await assert.rejects(member.call('compute.lease.exclusive', { instanceId: result.instance.instanceId }), {
        code: 'forbidden', message: /owned by/u,
      });
      assert.equal(quiescenceChecks, beforeCheck);
      assert.deepEqual(pools.listActiveLeases(result.instance.instanceId), []);
      assert.equal((await client.call('compute.lease.exclusive', { instanceId: result.instance.instanceId })).lease.status, 'active');
      assert.equal(operations[0].sourceId, 'declared-worktree');
      assert.equal(operations[0].branch, `aperture/compute/${result.instance.correlationId}`);
      assert.equal(operations[0].worktreeOnly, true);
      assert.equal(operations[0].idempotencyKey, result.instance.correlationId);
      const recovery = { ...request, idempotencyKey: 'reconcile-worktree' };
      await assert.rejects(client.call('compute.provision', recovery), { code: 'allocator-draining' });
      assert.equal(pools.listIntents({ profileId: request.profileId, status: 'pending-create' }).length, 1);
      stateStore.upsertVenueSource({
        sourceId: 'declared-worktree', machineId, kind: 'worktree-root',
        metadata: { allocatorService: 'replacement-allocator', allocatorRole: 'provider' },
      });
      const recovered = await client.call('compute.provision', recovery);
      assert.equal(operations.at(-1).op, 'venue.lookupProvisioned');
      assert.equal(stateStore.getVenue(recovered.instance.metadata.venueId).workspace, recovered.instance.metadata.workspace);
      const { lease } = await client.call('compute.lease.exclusive', { instanceId: recovered.instance.instanceId });
      await assert.rejects(client.call('compute.lease.registerProcess', {
        leaseId: lease.leaseId, fenceToken: lease.fenceToken, pid: 4321,
      }), { code: 'process-tracking-unavailable' });
      await assert.rejects(client.call('compute.lease.release', {
        leaseId: lease.leaseId, fenceToken: lease.fenceToken, dirtyState: 'clean', pids: [4321],
      }), { code: 'process-tracking-unavailable' });
      assert.deepEqual(pools.getLease(lease.leaseId).trackedPids, []);
      const attachRecovered = () => client.call('venues.attach', { sessionId: 'compute-session', venueId: recovered.instance.metadata.venueId });
      await assert.rejects(attachRecovered(), { code: 'exclusive-lease-held' });
      assert.equal((await client.call('compute.lease.release', { leaseId: lease.leaseId, dirtyState: 'clean' })).disposable, true);
      assert.equal(operations.at(-1).op, 'venue.verifyWorkspace');
      const exclusive = await client.call('compute.lease.exclusive', { instanceId: recovered.instance.instanceId });
      assert.equal(exclusive.lease.status, 'active');
      const dirty = await client.call('compute.lease.release', { leaseId: exclusive.lease.leaseId, dirtyState: 'dirty' });
      assert.equal((await attachRecovered()).status, 'attached');
      clock += 24 * 60 * 60 * 1_000;
      const recoveredVenueId = recovered.instance.metadata.venueId;
      assert.equal(stateStore.listAttachments({ venueId: recoveredVenueId })[0].status, 'detached');
      const settle = () => client.call('compute.custody.settle', { custodyId: dirty.custodyId });
      await assert.rejects(settle(), { code: 'custody-unverified' });
      assert.equal(operations.length, 5, 'Unsettled executions must block Git verification');
      stillExecuting.delete(recoveredVenueId);
      custodyCheck = { started: Promise.withResolvers(), finish: Promise.withResolvers() };
      const settling = settle();
      await custodyCheck.started.promise;
      const attachRequest = attachRecovered();
      try {
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(stillExecuting.has(recoveredVenueId), false);
        assert.equal(pools.getCustody(dirty.custodyId).status, 'unsettled-dirty');
      } finally {
        custodyCheck.finish.resolve();
      }
      assert.equal((await settling).status, 'settled');
      assert.equal((await attachRequest).status, 'attached');
      await allocator.deregister();
      assert.equal((await client.call('compute.provision', request)).instance.instanceId, result.instance.instanceId);
      assert.equal(operations.length, 6);
    } finally {
      client.close();
      member.close();
      await memberPeer.close();
      await peer.close();
      await hub.close();
      stateStore.close();
      pools.close();
    }
  });

  test('Tier A local OCI adapter reuses the managed container and fails cleanly without an engine', async t => {
    const correlationId = 'corr-12345678-abc';
    const profile = { image: 'example.org/image:latest', imageDigest: `sha256:${'a'.repeat(64)}` };
    let running = false;
    let processPresent = true;
    const command = args => args[0] === '--remote=false' ? args[1] : args[0];
    const run = t.mock.fn(async (_engine, args) => {
      if (command(args) === 'image') return { stdout: '[]' };
      if (command(args) === 'run') {
        assert.ok(args.includes('--pull=never'));
        assert.ok(args.includes('--network=none'));
        assert.equal(args.at(-1), profile.imageDigest);
        running = true;
        return {};
      }
      if (command(args) === 'exec') {
        assert.ok(args.includes('b'.repeat(64)));
        assert.equal(args.at(-1), '4321');
        if (processPresent) throw Object.assign(new Error('process present'), { code: 72 });
        return {};
      }
      assert.equal(command(args), 'inspect');
      if (!running) throw Object.assign(new Error('missing container'), { stderr: 'no such container' });
      return { stdout: JSON.stringify([{
        Id: 'b'.repeat(64), Config: { Labels: { 'aperture.compute.correlation': correlationId } }, State: { Running: true },
      }]) };
    });
    const driver = createLocalOciDriver({ engine: 'podman', machineId: 'hub', assertWritable: () => {}, platform: 'linux', run });
    const first = await driver.create({ correlationId, profile });
    assert.equal(first.state, 'running');
    assert.equal(first.imageDigest, profile.imageDigest);
    assert.equal((await driver.create({ correlationId, profile })).providerHandle, first.providerHandle);
    assert.equal(run.mock.calls.filter(({ arguments: [, args] }) => command(args) === 'run').length, 1);
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    pools.registerInstance(first);
    const { lease } = await pools.acquireExclusiveLease({ instanceId: first.instanceId, ownerId: 'owner' });
    pools.registerLeaseProcess(lease.leaseId, 4321, lease);
    const release = () => pools.releaseLease({
      leaseId: lease.leaseId, dirtyState: 'clean', stopAttributablePids: req => driver.stopAttributablePids({ ...req, correlationId }),
    });
    await assert.rejects(release(), { code: 'processes-running' });
    processPresent = false;
    assert.equal((await release()).released, true);
    assert.equal((await release()).alreadyReleased, true);
    const missing = createLocalOciDriver({
      engine: 'docker', machineId: 'hub', assertWritable: () => {},
      run: async () => { throw Object.assign(new Error('missing executable'), { code: 'ENOENT' }); },
    });
    await assert.rejects(missing.create({ correlationId, profile }), { code: 'engine-unavailable' });
  });

  test('[os-boundary] built-in OCI release checks the bound writable layer and refuses unknown mounted data', async t => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    let created = false;
    let changes = '';
    let mounts = [];
    let name;
    let correlationId;
    const run = t.mock.fn(async (_engine, args) => {
      if (args[0] === 'image') return { stdout: '[]' };
      if (args[0] === 'run') {
        name = args[args.indexOf('--name') + 1];
        correlationId = args[args.indexOf('--label') + 1].split('=')[1];
        created = true;
        return {};
      }
      if (args[0] === 'diff') {
        assert.equal(args[1], 'a'.repeat(64));
        return { stdout: changes };
      }
      assert.equal(args[0], 'inspect');
      if (!created) throw Object.assign(new Error('missing container'), { stderr: 'no such container' });
      assert.equal(args.at(-1), name);
      return { stdout: JSON.stringify([{
        Id: 'a'.repeat(64), State: { Running: true }, Mounts: mounts,
        Config: { Labels: { 'aperture.compute.correlation': correlationId } },
      }]) };
    });
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools,
      verifyAuth: async () => ({ ok: true, principal: 'operator@example.org', roles: ['admin'] }),
      createOciDriver: options => createLocalOciDriver({ ...options, run }),
    });
    const { port } = await hub.listen(0, '127.0.0.1');
    const peer = createGatewayConnector({
      machineId: 'operator', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'test' },
    });
    const client = createGatewayControlClient({ connector: peer });
    try {
      await peer.start();
      pools.upsertProfile({ profileId: 'oci-custody', engine: 'docker', imageDigest: `sha256:${'a'.repeat(64)}` });
      const { instance } = await client.call('compute.provision', { profileId: 'oci-custody' });
      assert.equal(instance.workspacePath, '/');
      const acquire = () => client.call('compute.lease.exclusive', { instanceId: instance.instanceId });
      const release = ({ lease }) => client.call('compute.lease.release', { leaseId: lease.leaseId, dirtyState: 'clean' });
      assert.equal((await release(await acquire())).disposable, true);
      changes = 'A /new-work.txt';
      const dirty = await release(await acquire());
      assert.equal(dirty.disposable, false);
      await assert.rejects(acquire(), { code: 'unsettled-sibling-custody' });
      await assert.rejects(client.call('compute.custody.settle', { custodyId: dirty.custodyId }), { code: 'custody-unverified' });
      changes = '';
      mounts = [{ Destination: '/data' }];
      await assert.rejects(client.call('compute.custody.settle', { custodyId: dirty.custodyId }), { code: 'custody-unverified' });
      mounts = [];
      assert.equal((await client.call('compute.custody.settle', { custodyId: dirty.custodyId })).status, 'settled');
      assert.equal((await acquire()).lease.status, 'active');
    } finally {
      client.close();
      await peer.close();
      await hub.close();
      stateStore.close();
      pools.close();
    }
  });

  test('Podman commands explicitly use the configured connection on desktop and optionally on Linux', async t => {
    const run = t.mock.fn(async () => { throw Object.assign(new Error('missing container'), { stderr: 'no such container' }); });
    const options = { engine: 'podman', machineId: 'hub', assertWritable: () => {}, run };
    const lookup = { correlationId: 'corr-12345678-abc' };
    for (const platform of ['win32', 'darwin']) {
      assert.throws(() => createLocalOciDriver({ ...options, platform }), { code: 'engine-unavailable' });
    }
    for (const platform of ['win32', 'darwin', 'linux']) {
      const driver = createLocalOciDriver({ ...options, platform, podmanConnection: 'compute-machine' });
      assert.equal(driver.driverRole, 'builtin-oci-podman:compute-machine');
      assert.deepEqual(await driver.lookupByCorrelation(lookup), { exists: false });
      assert.deepEqual(run.mock.calls.at(-1).arguments[1].slice(0, 3), ['--connection', 'compute-machine', 'inspect']);
    }
    await createLocalOciDriver({ ...options, platform: 'linux' }).lookupByCorrelation(lookup);
    assert.equal(run.mock.calls.at(-1).arguments[1].includes('--connection'), false);
  });

  test('OCI provisioning retries proved-unsent failures but reconciles ambiguous launch errors', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    const profileId = 'recover-oci';
    pools.upsertProfile({ profileId, engine: 'podman', image: 'example.org/image:tag' });
    let missingEngine = false;
    let imageMissing = true;
    let launched = false;
    const run = t.mock.fn(async (_engine, args) => {
      if (missingEngine) throw Object.assign(new Error('missing binary'), { code: 'ENOENT' });
      if (args.includes('image')) {
        if (imageMissing) throw Object.assign(new Error('image not loaded'), { stderr: 'no such image' });
        return { stdout: '[]' };
      }
      if (args.includes('run')) {
        launched = true;
        throw new Error('lost launch response');
      }
      throw Object.assign(new Error('not visible'), { stderr: 'no such container' });
    });
    const driver = createLocalOciDriver({ engine: 'podman', platform: 'linux', machineId: 'hub', assertWritable: () => {}, run });
    const initial = { profileId, idempotencyKey: 'invalid-image', driver };
    await assert.rejects(pools.provisionCompute(initial), { code: 'invalid-input' });
    assert.equal(run.mock.callCount(), 0);
    assert.deepEqual(pools.listIntents(), []);
    pools.upsertProfile({ profileId, imageDigest: `sha256:${'a'.repeat(64)}` });
    const request = initial;
    missingEngine = true;
    await assert.rejects(pools.provisionCompute(request), { code: 'engine-unavailable' });
    const [unsent] = pools.listIntents({ status: 'confirmed-absent' });
    assert.ok(unsent);
    missingEngine = false;
    await assert.rejects(pools.provisionCompute(request), { code: 'image-unavailable' });
    assert.equal(launched, false);
    assert.equal(pools.listIntents({ profileId })[0].status, 'confirmed-absent');
    imageMissing = false;
    await assert.rejects(pools.provisionCompute(request), { code: 'driver-failed' });
    const replay = await pools.provisionCompute(request);
    assert.equal(launched, true);
    assert.equal(replay.status, 'pending-create');
    assert.equal(replay.intent.correlationId, unsent.correlationId);
  });

  test('[os-boundary] a continuation that expires while its provider stream opens sends no resume', async t => {
    let clock = Date.now();
    t.mock.method(Date, 'now', () => clock);
    const pools = openComputePoolStore(':memory:', { nowMs: () => clock });
    const stateStore = createGatewayStateStore({ statePath: null });
    const token = 'compute-test-token';
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools,
      verifyAuth: createStaticTokenVerifier({ [token]: { principal: 'operator@example.org', roles: ['admin'] } }),
    });
    const { port } = await hub.listen(0, '127.0.0.1');
    const peer = createGatewayConnector({
      machineId: 'expiry-provider', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token },
    });
    const client = createGatewayControlClient({ connector: peer });
    try {
      await peer.start();
      pools.upsertProfile({ profileId: 'queued-resume', tier: 'C', estimatedCostUsd: 1 });
      const operations = [];
      let openContinuation = false;
      await peer.registerProvider({
        service: 'compute-driver', role: 'cloud-vm',
        onStream: async stream => {
          if (openContinuation) clock += 1_000;
          stream.onData(chunk => {
            const { op } = JSON.parse(chunk.toString('utf8'));
            operations.push(op);
            stream.write(Buffer.from(`${JSON.stringify({ ok: true, result: { status: 'awaiting-interactive' } })}\n`));
          });
          return { ok: true };
        },
      });
      const { resumeToken, intent } = await client.call('compute.provision', {
        profileId: 'queued-resume', idempotencyKey: 'queue-key', ttlSec: 60,
      });
      clock = Date.parse(intent.expiresAt) - 500;
      openContinuation = true;
      await assert.rejects(client.call('compute.provision', { profileId: 'queued-resume', resumeToken }), {
        code: 'expired', message: /before sending/u,
      });
      assert.deepEqual(operations, ['compute.create']);
      assert.equal(pools.listIntents()[0].providerOperation, null);
    } finally {
      client.close();
      await peer.close();
      await hub.close();
      stateStore.close();
      pools.close();
    }
  });

  test('[os-boundary] allocator lookup recovers a surviving compute worktree after restart', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'wt-'));
    const repo = join(dir, 'r');
    const worktreesRoot = join(dir, 'w');
    const git = (...args) => {
      const result = spawnSync('git', args, { encoding: 'utf8', windowsHide: true });
      assert.equal(result.status, 0, result.stderr);
    };
    const launched = [];
    const recoveryStarted = Promise.withResolvers();
    const finishRecovery = Promise.withResolvers();
    const busyTool = Promise.withResolvers();
    const attachment = { admitting: true, inFlightExecutions: new Set([busyTool.promise]) };
    let pauseRecovery = false;
    const drained = [];
    const options = {
      machineId: 'allocator-test', worktreesRoot, hostFenceDir: join(dir, 'locks'),
      sources: [{ sourceId: 'source', kind: 'worktree-root', path: repo }],
      launchVenue: async options => {
        launched.push(options);
        if (pauseRecovery) {
          recoveryStarted.resolve();
          await finishRecovery.promise;
        }
        return {
          status: () => ({ venueModelRequests: 0 }),
          async drainInFlight({ waitIdleMs }) {
            drained.push({ venueId: options.venueId, waitIdleMs });
            return { venueId: options.venueId, ...await drainVenueAttachments([attachment], waitIdleMs) };
          },
        };
      },
    };
    let first;
    let second;
    t.after(async () => {
      busyTool.resolve();
      await first?.disposeAll();
      await second?.disposeAll();
      rmSync(dir, { recursive: true, force: true });
    });
    git('init', repo);
    git('-C', repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', '-c', 'commit.gpgsign=false', 'commit', '--allow-empty', '-m', 'Initial commit');
    first = createWorktreeAllocator(options);
    const key = 'corr-12345678-abc';
    const request = { sourceId: 'source', repo: 'org/project', owner: 'gateway-compute', idempotencyKey: key };
    const created = await first.handleAllocatorRpc({
      ...request, op: 'venue.provision', worktreeOnly: true, branch: computeWorktreeBranch(key), codename: 'amber-node-1234',
    });
    assert.equal(created.ok, true, created.message);
    await first.disposeAll();
    second = createWorktreeAllocator(options);
    assert.equal((await second.handleAllocatorRpc({ op: 'allocator.drain' })).drained, true);
    assert.equal((await second.handleAllocatorRpc({ ...request, op: 'venue.lookupProvisioned' })).code, 'allocator-draining');
    const gated = await second.handleAllocatorRpc({ ...request, op: 'venue.provision', branch: computeWorktreeBranch(key) });
    assert.equal(gated.notStarted, true);
    assert.equal(launched.length, 1);
    await second.handleAllocatorRpc({ op: 'allocator.undrain' });

    pauseRecovery = true;
    const recovering = second.handleAllocatorRpc({ ...request, op: 'venue.lookupProvisioned' });
    await recoveryStarted.promise;
    let clock = 0;
    t.mock.method(performance, 'now', () => clock);
    let drainReturned = false;
    const drain = second.handleAllocatorRpc({ op: 'allocator.drain', waitIdleMs: 2_000 })
      .then(result => { drainReturned = true; return result; });
    try {
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(drainReturned, false);
      assert.equal((await second.handleAllocatorRpc({ ...request, op: 'venue.lookupProvisioned' })).code, 'allocator-draining');
    } finally {
      clock = 2_000;
      finishRecovery.resolve();
    }
    const recovered = await recovering;
    const exhausted = await drain;
    assert.equal(exhausted.drained, false);
    assert.deepEqual(exhausted.drainedVenues, [{
      venueId: created.venueId, drained: false, inFlightAtStart: 1, timedOut: true,
    }]);
    assert.deepEqual(drained, [{ venueId: created.venueId, waitIdleMs: 0 }]);
    assert.equal(attachment.admitting, false);
    busyTool.resolve();
    attachment.inFlightExecutions.clear();
    assert.equal((await second.handleAllocatorRpc({ op: 'allocator.drain' })).drained, true);
    assert.equal(recovered.state, 'running', recovered.message);
    assert.equal(recovered.venueId, created.venueId);
    assert.equal(recovered.workspace, created.workspace);
    assert.equal(recovered.worktreeAssetId, created.worktreeAssetId);
    assert.equal(launched.length, 2);
    await second.handleAllocatorRpc({ op: 'allocator.undrain' });
    assert.deepEqual(await second.handleAllocatorRpc({
      ...request, op: 'venue.lookupProvisioned', idempotencyKey: 'corr-12345678-def',
    }), { ok: true });
    const verify = () => second.handleAllocatorRpc({
      ...request, op: 'venue.verifyWorkspace', venueId: created.venueId, branch: created.branch,
      workspacePath: created.workspace, leaseId: 'lease-1', fenceToken: 'fence-1', incarnation: 2,
    });
    assert.equal((await verify()).workspaceClean, true);
    const untracked = join(created.workspace, 'new-work.txt');
    writeFileSync(untracked, 'unique work');
    assert.equal((await verify()).workspaceClean, false);
    rmSync(untracked);
    git('-C', created.workspace, '-c', 'user.name=Test', '-c', 'user.email=test@example.org', '-c', 'commit.gpgsign=false',
      'commit', '--allow-empty', '-m', 'Unpushed work');
    assert.equal((await verify()).workspaceClean, false);
  });

  test('[os-boundary] shell activity prevents reuse even after tool return and runtime restart', t => {
    const root = mkdtempSync(join(tmpdir(), 'shell-fence-'));
    const parent = mkdtempSync(join(root, 'workspace-parent-'));
    const stateDir = join(root, 'durable-state');
    const workspace = mkdtempSync(join(parent, 'work-'));
    const unrelated = mkdtempSync(join(parent, 'work-'));
    t.after(() => {
      makeSnapshotStagingPrivate(parent);
      rmSync(root, { recursive: true, force: true });
    });
    if (process.platform === 'win32') {
      makeSnapshotStagingPrivate(workspace);
      windowsAcl(parent, `
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user, 'ReadAndExecute', 'Allow'))
        [IO.Directory]::SetAccessControl($env:APERTURE_ACL_TEST_PATH, $acl)
      `);
      assert.throws(() => writeFileSync(join(parent, 'not-writable'), 'test'));
    } else {
      chmodSync(parent, 0o555);
    }
    const fence = createVenueShellActivityFence(workspace, { stateDir });
    fence.beforeToolCall('view');
    assert.equal(fence.verifyQuiescent(), true);
    fence.beforeToolCall(process.platform === 'win32' ? 'powershell' : 'bash');
    // Returning from a shell tool is not proof that the process tree stopped.
    assert.equal(fence.verifyQuiescent(), false);
    assert.equal(createVenueShellActivityFence(workspace, { stateDir }).verifyQuiescent(), false);
    assert.equal(createVenueShellActivityFence(unrelated, { stateDir }).verifyQuiescent(), true);
    assert.equal(readdirSync(stateDir).length, 1);
    assert.equal(readdirSync(parent).length, 2);
  });

  test('Venue shell activity inside the workspace never writes markers or verifies quiescence', t => {
    const workspace = mkdtempSync(join(tmpdir(), 'shell-fence-home-'));
    t.after(() => rmSync(workspace, { recursive: true, force: true }));
    for (const stateDir of [workspace, join(workspace, 'state', 'venue-shell-activity')]) {
      const fence = createVenueShellActivityFence(workspace, { stateDir });
      assert.equal(fence.verifyQuiescent(), false);
      fence.beforeToolCall('view');
      fence.beforeToolCall(process.platform === 'win32' ? 'powershell' : 'bash');
      assert.equal(fence.verifyQuiescent(), false);
    }
    assert.deepEqual(readdirSync(workspace), []);
  });

  test('[os-boundary] allocator timeout closes running Venue admission when a launch remains pending', async t => {
    const root = mkdtempSync(join(tmpdir(), 'drain-'));
    const runningWorkspace = join(root, 'running');
    const launchingWorkspace = join(root, 'launching');
    mkdirSync(runningWorkspace);
    mkdirSync(launchingWorkspace);
    const started = Promise.withResolvers();
    const finish = Promise.withResolvers();
    const attachment = { admitting: true, inFlightExecutions: new Set() };
    const budgets = [];
    const allocator = createWorktreeAllocator({
      worktreesRoot: join(root, 'worktrees'), hostFenceDir: join(root, 'locks'),
      sources: [
        { sourceId: 'running', kind: 'static-dir', path: runningWorkspace },
        { sourceId: 'launching', kind: 'static-dir', path: launchingWorkspace },
      ],
      async launchVenue({ sourceId, venueId }) {
        if (sourceId === 'launching') {
          started.resolve();
          await finish.promise;
        }
        return {
          status: () => ({ venueModelRequests: 0 }),
          async drainInFlight({ waitIdleMs }) {
            budgets.push(waitIdleMs);
            return { venueId, ...await drainVenueAttachments([attachment], waitIdleMs) };
          },
        };
      },
    });
    t.after(async () => {
      await allocator.disposeAll();
      rmSync(root, { recursive: true, force: true });
    });
    const running = await allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'running' });
    assert.equal(running.ok, true);
    const launching = allocator.handleAllocatorRpc({ op: 'venue.provision', sourceId: 'launching' });
    try {
      await Promise.race([started.promise, launching.then(result => assert.fail(`Provision did not start: ${result.message}`))]);
      const result = await allocator.handleAllocatorRpc({ op: 'allocator.drain', waitIdleMs: 100 });
      assert.equal(result.draining, true);
      assert.equal(result.drained, false);
      assert.deepEqual(result.drainedVenues, [{
        venueId: running.venueId, drained: true, inFlightAtStart: 0, timedOut: false,
      }]);
      assert.deepEqual(budgets, [0]);
      assert.equal(attachment.admitting, false);
    } finally {
      finish.resolve();
      await launching;
    }
  });

  test('[os-boundary] local OCI fallback honors machine policy on creation and persisted driver resolution', async () => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    const hubMachineId = 'compute-hub';
    stateStore.upsertMachine({ machineId: hubMachineId, metadata: { allowedEngines: ['podman'] } });
    pools.upsertProfile({ profileId: 'new-docker', engine: 'docker' });
    pools.upsertProfile({ profileId: 'old-docker', engine: 'docker' });
    const { instance } = await pools.provisionCompute({
      profileId: 'old-docker',
      driver: { providerMachineId: hubMachineId, driverRole: 'builtin-oci-docker', create: async () => ({ instanceId: 'older-instance' }) },
    });
    const { lease } = await pools.acquireExclusiveLease({ instanceId: instance.instanceId, ownerId: 'operator@example.org' });
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools, hubMachineId, statePolicy: { allowedEngines: ['podman', 'docker'] },
      verifyAuth: async () => ({ ok: true, principal: 'operator@example.org', roles: ['admin'] }),
    });
    const { port } = await hub.listen(0, '127.0.0.1');
    const peer = createGatewayConnector({
      machineId: 'operator', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'test' },
    });
    const client = createGatewayControlClient({ connector: peer });
    try {
      await peer.start();
      await assert.rejects(client.call('compute.provision', { profileId: 'new-docker' }), { code: 'engine-disallowed' });
      assert.deepEqual(pools.listIntents({ profileId: 'new-docker' }), []);
      await assert.rejects(client.call('compute.lease.release', { leaseId: lease.leaseId }), { code: 'engine-disallowed' });
      assert.equal(pools.getLease(lease.leaseId).status, 'active');
    } finally {
      client.close();
      await peer.close();
      await hub.close();
      stateStore.close();
      pools.close();
    }
  });

  test('[os-boundary] external OCI drivers enforce layered policy against the bound engine', async () => {
      const pools = openComputePoolStore();
      const stateStore = createGatewayStateStore({ statePath: null });
      const machineId = 'compute-worker';
      const permitted = allowedEngines => stateStore.upsertMachine({ machineId, metadata: { allowedEngines } });
      permitted(['podman']);
      for (const [profileId, engine] of [['docker-profile', 'docker'], ['nerdctl-profile', 'nerdctl']]) {
        pools.upsertProfile({ profileId, engine, machineId, driver: 'external-driver' });
      }
      const hub = createGatewayHub({
        stateStore, computePoolStore: pools, statePolicy: { allowedEngines: ['podman', 'docker'] },
        verifyAuth: async () => ({ ok: true, principal: 'operator@example.org', roles: ['admin'] }),
      });

      const { port } = await hub.listen(0, '127.0.0.1');
      const peer = createGatewayConnector({
        machineId, endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'test' },
      });
      const client = createGatewayControlClient({ connector: peer });
      const seen = [];
      try {
        await peer.start();
        await peer.registerProvider({
          service: 'compute-driver', role: 'external-driver',
          onStream: async stream => {
            stream.onData(chunk => {
              const request = JSON.parse(chunk.toString('utf8'));
              seen.push(request.op);
              stream.write(Buffer.from(`${JSON.stringify({ ok: true, result: { instanceId: 'external-instance' } })}\n`));
            });
            return { ok: true };
          },
        });
        const request = { profileId: 'docker-profile', idempotencyKey: 'initial' };
        await assert.rejects(client.call('compute.provision', request), { code: 'engine-disallowed' });
        permitted(['podman', 'docker', 'nerdctl']);
        await assert.rejects(client.call('compute.provision', { profileId: 'nerdctl-profile' }), { code: 'engine-disallowed' });
        const { instance } = await client.call('compute.provision', request);
        const { lease } = await client.call('compute.lease.exclusive', { instanceId: instance.instanceId });
        await client.call('compute.lease.registerProcess', { leaseId: lease.leaseId, fenceToken: lease.fenceToken, pid: 4321 });
        pools.upsertProfile({ profileId: request.profileId, engine: 'podman' });
        permitted(['podman']);
        await assert.rejects(client.call('compute.lease.release', { leaseId: lease.leaseId, dirtyState: 'clean' }), { code: 'engine-disallowed' });
        assert.deepEqual(seen, ['compute.create']);
        assert.equal(pools.getLease(lease.leaseId).status, 'active');
      } finally {
        client.close();
        await peer.close();
        await hub.close();
        stateStore.close();
        pools.close();
      }
  });

  test('[os-boundary] revoking local engine policy during inspection prevents launch', async () => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    const hubMachineId = 'compute-hub';
    const commands = [];
    pools.upsertProfile({ profileId: 'local-docker', engine: 'docker', imageDigest: `sha256:${'a'.repeat(64)}` });
    stateStore.upsertMachine({ machineId: hubMachineId, metadata: { allowedEngines: ['docker'] } });
    const hub = createGatewayHub({
      stateStore, computePoolStore: pools, hubMachineId,
      verifyAuth: async () => ({ ok: true, principal: 'operator@example.org', roles: ['admin'] }),
      createOciDriver: options => createLocalOciDriver({
        ...options,
        run: async (_engine, args) => {
          commands.push(args[0]);
          if (args[0] === 'inspect') {
            stateStore.upsertMachine({ machineId: hubMachineId, metadata: { allowedEngines: ['podman'] } });
            throw Object.assign(new Error('not found'), { stderr: 'no such container' });
          }
          assert.fail('Launch command must not run after policy revocation');
        },
      }),
    });
    const { port } = await hub.listen(0, '127.0.0.1');
    const peer = createGatewayConnector({
      machineId: 'operator', endpoints: [`ws://127.0.0.1:${port}/gw`], auth: { scheme: 'bearer', token: 'test' },
    });
    const client = createGatewayControlClient({ connector: peer });
    try {
      await peer.start();
      await assert.rejects(client.call('compute.provision', { profileId: 'local-docker', idempotencyKey: 'local-key' }), {
        code: 'engine-disallowed',
      });
      assert.deepEqual(commands, ['inspect']);
      assert.equal(pools.listIntents()[0].status, 'confirmed-absent');
    } finally {
      client.close();
      await peer.close();
      await hub.close();
      stateStore.close();
      pools.close();
    }
  });

  test('[os-boundary] an outgoing writer cannot claim cleanup while the new writer continues enrollment', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-pools-handover-'));
    makeSnapshotStagingPrivate(dir);
    const statePath = join(dir, 'state.json');
    const poolPath = join(dir, 'pools.sqlite');
    let clock = Date.now();
    const stateOpts = { statePath, lockTtlMs: 900, lockNowMs: () => clock };
    const outgoing = createGatewayStateStore(stateOpts);
    const incoming = createGatewayStateStore({ ...stateOpts, standby: true });
    const oldPool = openComputePoolStore(poolPath);
    const newPool = openComputePoolStore(poolPath);
    t.after(() => {
      incoming.close();
      outgoing.close();
      newPool.close();
      oldPool.close();
      rmSync(dir, { recursive: true, force: true });
    });
    const profileId = 'handover-enrollment';
    oldPool.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true });
    const waiting = await oldPool.provisionCompute({
      profileId,
      idempotencyKey: 'handover',
      driver: { create: async () => ({ status: 'awaiting-interactive', providerHandle: 'handover-vm' }) },
    });
    const lookup = Promise.withResolvers();
    const enrollment = Promise.withResolvers();
    const deleteProvisional = t.mock.fn(async () => ({ status: 'deleted' }));
    const sweeping = oldPool.reconcileProvisionalIntents({
      lookupByCorrelation: () => lookup.promise, deleteProvisional, assertWritable: outgoing.assertWritable,
    });
    const fenced = assert.rejects(sweeping, { code: 'concurrent-writer' });
    clock += 1_000;
    incoming.promoteToWriter();
    const resumed = newPool.provisionCompute({
      profileId,
      resumeToken: waiting.resumeToken,
      driver: { resumeInteractive: () => enrollment.promise },
      assertWritable: incoming.assertWritable,
    });
    try {
      lookup.resolve({ state: 'stopped', unused: true });
      await fenced;
      assert.equal(deleteProvisional.mock.callCount(), 0);
      assert.equal(newPool.listIntents()[0].status, 'awaiting-interactive');
    } finally {
      enrollment.resolve({ status: 'ready', providerHandle: 'handover-vm' });
      await resumed;
    }
    assert.equal(newPool.listIntents()[0].status, 'ready');
  });

  test('[os-boundary] successor cleanup requires proof that the persisted create or resume operation settled', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'op-'));
    const path = join(dir, 'pools.sqlite');
    const outgoing = openComputePoolStore(path);
    const successor = openComputePoolStore(path);
    t.after(() => {
      outgoing.close();
      successor.close();
      rmSync(dir, { recursive: true, force: true });
    });
    const profileId = 'handover-provider-operation';
    outgoing.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true });
    let writable = true;
    const assertWritable = () => {
      if (!writable) throw new StateStoreError('concurrent-writer', 'Writer lease expired');
    };
    const waiting = await outgoing.provisionCompute({
      profileId, idempotencyKey: 'resume-source',
      driver: { create: async () => ({ status: 'awaiting-interactive', providerHandle: 'resume-vm' }) },
    });
    const operations = ['create', 'resume'].map(kind => ({ kind, entered: Promise.withResolvers(), result: Promise.withResolvers() }));
    const [creating, resuming] = operations;
    const pending = [
      outgoing.provisionCompute({
        profileId, idempotencyKey: 'new-create', assertWritable,
        driver: { create: ({ operationId }) => { creating.entered.resolve(operationId); return creating.result.promise; } },
      }),
      outgoing.provisionCompute({
        profileId, resumeToken: waiting.resumeToken, assertWritable,
        driver: { resumeInteractive: ({ operationId }) => { resuming.entered.resolve(operationId); return resuming.result.promise; } },
      }),
    ].map(result => assert.rejects(result, { code: 'concurrent-writer' }));
    const operationIds = await Promise.all(operations.map(op => op.entered.promise));
    writable = false;
    const deleteProvisional = t.mock.fn(async () => ({ status: 'deleted' }));
    const reconcile = (settledOperationId) => successor.reconcileProvisionalIntents({
      profileId, deleteProvisional,
      lookupByCorrelation: async ({ intent }) => ({
        state: 'stopped', unused: true, providerHandle: intent.providerHandle || 'create-vm',
        ...(settledOperationId ? { operationsSettled: true, settledOperationId: settledOperationId(intent) } : {}),
      }),
    });
    try {
      const markerIds = successor.listIntents({ profileId }).map(i => i.providerOperation.operationId);
      assert.deepEqual(new Set(markerIds), new Set(operationIds));
      await reconcile();
      await reconcile(() => 'stale-operation');
      assert.equal(deleteProvisional.mock.callCount(), 0);
      assert.equal(successor.listIntents({ profileId, unresolvedOnly: true }).length, 2);
    } finally {
      for (const op of operations) op.result.resolve({ status: 'ready', providerHandle: `${op.kind}-vm` });
      await Promise.all(pending);
    }
    const settled = await reconcile(intent => intent.providerOperation.operationId);
    assert.equal(settled.cleanedUp.length, 2);
    assert.equal(deleteProvisional.mock.callCount(), 2);
  });

  test('[os-boundary] compute control rejects stale writes and leaves interrupted lease operations resumable', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-lease-handover-'));
    let clock = Date.now();
    const stateOpts = { statePath: join(dir, 'state.json'), lockTtlMs: 900, lockNowMs: () => clock };
    const outgoing = createGatewayStateStore(stateOpts);
    const incoming = createGatewayStateStore({ ...stateOpts, standby: true });
    const pools = openComputePoolStore();
    t.after(() => {
      incoming.close();
      outgoing.close();
      pools.close();
      rmSync(dir, { recursive: true, force: true });
    });
    const profileId = 'lease-profile';
    const actor = { principal: 'operator@example.org', roles: ['admin'] };
    const scope = { ownerId: actor.principal };
    pools.upsertProfile({ profileId });
    for (const instanceId of ['takeover', 'materialize', 'cleanup', 'teardown']) {
      pools.registerInstance({ instanceId, profileId });
    }
    await recordPriorProcesses(pools, 'takeover', [4321]);
    const { lease: cleanup } = await pools.acquireExclusiveLease({ instanceId: 'cleanup', ...scope });
    pools.registerLeaseProcess(cleanup.leaseId, 4322, cleanup);
    const subRequest = { threadId: 'thread', accountBinding: 'vault:github/team', idempotencyKey: 'shared-key' };
    const { lease: teardown } = await pools.acquireSubVenueLease({
      instanceId: 'teardown', ...scope, ...subRequest, idempotencyKey: 'teardown-key',
      createSubVenue: async () => ({ status: 'ready' }),
    });
    const gates = Array.from({ length: 4 }, () => ({ started: Promise.withResolvers(), reply: Promise.withResolvers() }));
    const delayed = ({ started, reply }) => () => {
      started.resolve();
      return reply.promise;
    };
    const driver = {
      stopPriorProcesses: delayed(gates[0]),
      createSubVenue: delayed(gates[1]),
      stopAttributablePids: delayed(gates[2]),
      releaseSubVenue: delayed(gates[3]),
    };
    const control = createControlPlane({ stateStore: outgoing, getComputePoolStore: () => pools, getComputeDriver: () => driver });
    const call = (op, params) => control.dispatch({ op, params }, actor);
    const pending = [
      call('compute.lease.exclusive', { instanceId: 'takeover', idempotencyKey: 'takeover-key' }),
      call('compute.lease.subvenue', { instanceId: 'materialize', ...subRequest }),
      call('compute.lease.release', { leaseId: cleanup.leaseId, dirtyState: 'dirty' }),
      call('compute.lease.release', { leaseId: teardown.leaseId, dirtyState: 'dirty' }),
    ];
    await Promise.all(gates.map(({ started }) => started.promise));
    clock += 1_000;
    incoming.promoteToWriter();
    const [takeover] = pools.listActiveLeases('takeover');
    const [materialize] = pools.listActiveLeases('materialize');
    assert.equal(outgoing.standby, false);

    gates[0].reply.resolve();
    gates[1].reply.resolve({ status: 'ready' });
    gates[2].reply.reject(new Error('provider connection lost'));
    gates[3].reply.resolve({ status: 'released' });
    for (const reply of await Promise.all(pending)) assert.equal(reply.code, 'concurrent-writer');
    assert.equal(pools.getLease(takeover.leaseId).status, 'commandeering');
    assert.equal(pools.getInstance('takeover').incarnation, takeover.incarnation);
    assert.equal(pools.getLease(materialize.leaseId).status, 'materializing');
    assert.equal(pools.getCustody(materialize.custodyId), null);
    assert.equal(pools.getLease(cleanup.leaseId).status, 'releasing');
    assert.equal(pools.getLease(teardown.leaseId).status, 'releasing');

    const successor = createControlPlane({
      stateStore: incoming,
      getComputePoolStore: () => pools,
      getComputeDriver: () => ({
        releaseSubVenue: async () => ({ status: 'released' }),
        stopAttributablePids: async () => {},
      }),
    });
    const recoveredCleanup = await successor.dispatch({
      op: 'compute.lease.release', params: { leaseId: cleanup.leaseId, dirtyState: 'clean' },
    }, actor);
    assert.equal(recoveredCleanup.result.disposable, false);
    assert.equal(pools.getCustody(recoveredCleanup.result.custodyId).dirtyState, 'dirty');
    const released = await successor.dispatch({
      op: 'compute.lease.release', params: { leaseId: teardown.leaseId, dirtyState: 'dirty' },
    }, actor);
    assert.equal(released.ok, true);
    const { custodyId } = released.result;
    await assert.rejects(pools.acquireExclusiveLease({ instanceId: 'teardown', ...scope }), { code: 'unsettled-sibling-custody' });
    pools.registerInstance({ instanceId: 'untouched', profileId });
    const { lease: registered } = await pools.acquireExclusiveLease({ instanceId: 'untouched', ...scope });
    for (const [op, params] of [
      ['compute.profiles.upsert', { profileId, tier: 'A', engine: 'docker' }],
      ['compute.provision', { profileId, idempotencyKey: 'stale-provision' }],
      ['compute.lease.exclusive', { instanceId: 'takeover', idempotencyKey: 'takeover-key' }],
      ['compute.lease.subvenue', { instanceId: 'materialize', ...subRequest }],
      ['compute.lease.release', { leaseId: registered.leaseId, dirtyState: 'clean' }],
      ['compute.lease.registerProcess', { leaseId: registered.leaseId, fenceToken: registered.fenceToken, pid: 4323 }],
      ['compute.custody.settle', { custodyId }],
    ]) {
      assert.equal((await call(op, params)).code, 'concurrent-writer', op);
    }
    assert.equal(pools.getProfile(profileId).engine, 'podman');
    assert.equal(pools.getLease(registered.leaseId).status, 'active');
    assert.deepEqual(pools.getLease(registered.leaseId).trackedPids, []);
    assert.equal(pools.getCustody(custodyId).status, 'unsettled-dirty');
  });

  test('[os-boundary] maintenance lists only unresolved profiles and never loads terminal documents', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-pools-maintenance-'));
    const path = join(dir, 'pools.sqlite');
    const pools = openComputePoolStore(path);
    t.after(() => {
      pools.close();
      rmSync(dir, { recursive: true, force: true });
    });
    pools.upsertProfile({ profileId: 'historical' });
    await pools.provisionCompute({
      profileId: 'historical', driver: { create: async () => ({ instanceId: 'completed' }) },
    });
    pools.upsertProfile({ profileId: 'unresolved', tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true });
    for (const [idempotencyKey, providerHandle] of [['adopt', 'recorded-running'], ['manual', 'recorded-manual']]) {
      await pools.provisionCompute({
        profileId: 'unresolved', idempotencyKey,
        driver: { create: async () => ({ status: 'pending-create', providerHandle }) },
      });
    }
    const sql = new DatabaseSync(path);
    try {
      sql.exec("UPDATE compute_intents SET doc_json = 'invalid history' WHERE status = 'ready'");
    } finally {
      sql.close();
    }
    assert.deepEqual(pools.listUnresolvedIntentProfileIds(), ['unresolved']);
    const result = await pools.reconcileProvisionalIntents({
      lookupByCorrelation: async ({ intent }) => ({
        exists: true, state: intent.providerHandle === 'recorded-running' ? 'running' : 'stopped',
        operationsSettled: true, settledOperationId: intent.providerOperation.operationId,
      }),
    });
    assert.equal(result.reconciledCount, 2);
    assert.equal(result.resumed[0].instance.providerHandle, 'recorded-running');
    assert.equal(result.billingExceptions[0].providerHandle, 'recorded-manual');
  });

  test('retry checks current permission, spending and capacity after the provider lookup', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    const outcomes = [
      ['grant', { permissionGrant: false }, 'permission-grant-required'],
      ['budget', { quota: { budgetLimitUsd: 1, defaultEstimatedCostUsd: 0 } }, 'budget-exhausted'],
      ['capacity', { quota: { maxActive: 0 } }, 'quota-exhausted'],
    ];
    for (const [profileId, policyPatch, reason] of outcomes) {
      pools.upsertProfile({ profileId, tier: 'B', permissionGrant: true, estimatedCostUsd: 2 });
      const lookup = Promise.withResolvers();
      const create = t.mock.fn(async () => { throw new Error('lost initial create reply'); });
      const request = { profileId, idempotencyKey: `${profileId}-retry`, driver: { create, lookupByCorrelation: () => lookup.promise } };
      await assert.rejects(pools.provisionCompute(request), /lost initial create reply/u);
      const retry = pools.provisionCompute(request);
      pools.upsertProfile({ profileId, ...policyPatch });
      lookup.resolve({ exists: false, terminal: true });
      const blocked = await retry;
      assert.equal(blocked.status, 'steering-required');
      assert.equal(blocked.reason, reason);
      assert.equal(create.mock.callCount(), 1);
      assert.equal(pools.listIntents({ profileId })[0].status, 'confirmed-absent');
    }
  });

  test('only explicit absence permits a replacement, which uses the original provisioning inputs', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const profileId = 'recover-absent';
    store.upsertProfile({ profileId, tier: 'C', imageDigest: 'sha256:original', dataScope: 'original-data', estimatedCostUsd: 1 });
    let observation = null;
    let createCount = 0;
    const creates = [];
    const driver = {
      lookupByCorrelation: async () => observation,
      create: async req => {
        creates.push(req.profile);
        if (++createCount === 1) throw new Error('lost create response');
        return { instanceId: 'replacement' };
      },
    };
    const request = { profileId, idempotencyKey: 'known-create', driver };
    await assert.rejects(store.provisionCompute(request), /lost create response/u);
    store.upsertProfile({ profileId, imageDigest: 'sha256:edited', dataScope: 'edited-data' });
    assert.equal((await store.provisionCompute(request)).status, 'pending-create');
    const result = await store.reconcileProvisionalIntents({ lookupByCorrelation: async () => undefined });
    assert.deepEqual(result.confirmedAbsent, []);
    assert.equal(store.listIntents()[0].status, 'pending-create');
    assert.equal(createCount, 1);

    observation = { exists: false, terminal: true };
    const replaced = await store.provisionCompute(request);
    assert.equal(replaced.status, 'ready');
    assert.equal(replaced.instance.imageDigest, 'sha256:original');
    assert.deepEqual(creates, [creates[0], creates[0]]);
  });

  test('[os-boundary] retrying an absent intent preserves fields from newer schema writers', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-retry-forward-'));
    const path = join(dir, 'pools.sqlite');
    const pools = openComputePoolStore(path);
    t.after(() => {
      pools.close();
      rmSync(dir, { recursive: true, force: true });
    });
    const profileId = 'forward-fields';
    pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1 });
    const request = { profileId, idempotencyKey: 'same-attempt' };
    const pending = await pools.provisionCompute({
      ...request, driver: { create: async () => ({ status: 'pending-create' }) },
    });
    const future = { policyRevision: 2, detail: ['keep'] };
    const db = new DatabaseSync(path);
    try {
      db.prepare("UPDATE compute_intents SET doc_json = json_set(doc_json, '$.futureContract', json(?)) WHERE intent_id = ?")
        .run(JSON.stringify(future), pending.intent.intentId);
    } finally {
      db.close();
    }
    const ready = await pools.provisionCompute({
      ...request,
      driver: { lookupByCorrelation: async () => ({ exists: false, terminal: true }), create: async () => ({ instanceId: 'forward-ready' }) },
    });
    assert.equal(ready.intent.intentId, pending.intent.intentId);
    assert.deepEqual(ready.intent.futureContract, future);
    assert.deepEqual(pools.listIntents()[0].futureContract, future);
  });

  test('[os-boundary] a second writer keeps an in-flight billable create reserved until it can be adopted', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ap-retry-correlation-'));
    const path = join(dir, 'pools.sqlite');
    const first = openComputePoolStore(path);
    const second = openComputePoolStore(path);
    t.after(() => {
      first.close();
      second.close();
      rmSync(dir, { recursive: true, force: true });
    });
    for (const tier of ['A', 'C']) {
      const profileId = `overlap-${tier}`;
      first.upsertProfile({ profileId, tier, estimatedCostUsd: 1, quota: { budgetLimitUsd: 1, maxActive: 2 } });
      const received = Promise.withResolvers();
      const deliverOriginal = Promise.withResolvers();
      const resourceByCorrelation = new Map();
      const requests = [];
      const driver = {
        lookupByCorrelation: async ({ correlationId }) => resourceByCorrelation.has(correlationId)
          ? { state: 'running', ...resourceByCorrelation.get(correlationId) } : { exists: false },
        create: async ({ correlationId }) => {
          requests.push(correlationId);
          if (requests.length === 1) {
            received.resolve(correlationId);
            await deliverOriginal.promise;
          }
          if (!resourceByCorrelation.has(correlationId)) {
            resourceByCorrelation.set(correlationId, { providerHandle: `vm-${correlationId}` });
          }
          return resourceByCorrelation.get(correlationId);
        },
      };
      const request = { profileId, idempotencyKey: `overlap-key-${tier}`, driver };
      let firstCanWrite = true;
      const inFlight = first.provisionCompute({
        ...request,
        assertWritable: () => {
          if (!firstCanWrite) throw new StateStoreError('concurrent-writer', 'Writer lease expired');
        },
      });
      const rejected = assert.rejects(inFlight, { code: 'concurrent-writer' });
      const originalCorrelationId = await received.promise;
      const [original] = first.listIntents({ profileId });
      firstCanWrite = false;
      try {
        const retry = await second.provisionCompute(request);
        assert.equal(retry.status, 'pending-create');
        const maintenance = await second.reconcileProvisionalIntents({ profileId, lookupByCorrelation: driver.lookupByCorrelation });
        assert.deepEqual(maintenance.confirmedAbsent, []);
        if (tier === 'C') {
          const other = await second.provisionCompute({ ...request, idempotencyKey: 'another-key' });
          assert.equal(other.reason, 'budget-exhausted');
        }
      } finally {
        deliverOriginal.resolve();
        await rejected;
      }
      const adopted = await second.reconcileProvisionalIntents({ profileId, lookupByCorrelation: driver.lookupByCorrelation });
      assert.equal(adopted.resumed[0].instance.correlationId, originalCorrelationId);
      assert.deepEqual(requests, [originalCorrelationId]);
      assert.equal(resourceByCorrelation.size, 1);
      assert.deepEqual(second.listIntents({ profileId }).map(intent => intent.intentId), [original.intentId]);
    }
  });

  test('fresh billable provisioning requires a stable key before reaching the provider', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const create = t.mock.fn(async () => ({ instanceId: 'billable-vm' }));
    for (const tier of ['B', 'C']) {
      const profileId = `key-required-${tier}`;
      store.upsertProfile({ profileId, tier, permissionGrant: true, estimatedCostUsd: 1 });
      for (const idempotencyKey of [undefined, ' ', {}]) {
        await assert.rejects(store.provisionCompute({ profileId, idempotencyKey, driver: { create } }), {
          code: 'invalid-input', message: /idempotencyKey/u,
        });
      }
    }
    assert.equal(create.mock.callCount(), 0);
    assert.deepEqual(store.listIntents(), []);
  });

  test('reconciliation and keyed adoption require a usable provider reference', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const profileId = 'handle-required';
    store.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1 });
    let observation = { state: 'running', providerHandle: ' ', instanceId: '' };
    const driver = {
      lookupByCorrelation: async () => observation,
      create: async () => ({ status: 'pending-create' }),
    };
    const request = { profileId, idempotencyKey: 'handle-key', driver };
    await store.provisionCompute(request);
    assert.equal((await store.provisionCompute(request)).status, 'pending-create');
    const unresolved = await store.reconcileProvisionalIntents({ lookupByCorrelation: driver.lookupByCorrelation });
    assert.deepEqual(unresolved.resumed, []);
    assert.deepEqual(store.listInstances(), []);

    observation = { state: 'running', providerHandle: 'vm-handle' };
    const adoption = await store.reconcileProvisionalIntents({ lookupByCorrelation: driver.lookupByCorrelation });
    assert.equal(adoption.resumed[0].instance.providerHandle, 'vm-handle');
    assert.equal((await store.provisionCompute(request)).status, 'ready');
  });

  test('reconciliation adopts a running Tier A resource after intent expiry without recreating it', async t => {
    let clock = Date.now();
    const pools = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => pools.close());
    for (const engine of ['podman', 'worktree']) {
      const profileId = `expired-${engine}`;
      pools.upsertProfile({ profileId, tier: 'A', engine });
      const create = t.mock.fn(async () => { throw new Error('Lost create response'); });
      const request = { profileId, idempotencyKey: `${engine}-create`, ttlSec: 60, driver: { create } };
      await assert.rejects(pools.provisionCompute(request), /lost create response/iu);
      const [pending] = pools.listIntents({ profileId });
      clock = Date.parse(pending.expiresAt) + 1_000;
      const result = await pools.reconcileProvisionalIntents({
        profileId,
        lookupByCorrelation: async ({ correlationId }) => {
          assert.equal(correlationId, pending.correlationId);
          return { exists: true, state: 'running', providerHandle: `${engine}-original` };
        },
      });
      assert.deepEqual(result.billingExceptions, []);
      assert.equal(result.resumed[0].intent.intentId, pending.intentId);
      assert.equal(result.resumed[0].instance.providerHandle, `${engine}-original`);
      assert.equal((await pools.provisionCompute(request)).instance.instanceId, result.resumed[0].instance.instanceId);
      assert.equal(create.mock.callCount(), 1);
    }
  });

  test('expired interactive intents retain resources and operation evidence until the provider can confirm cleanup', async t => {
    let clock = Date.now();
    const pools = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => pools.close());
    for (const interrupted of [false, true]) {
      const profileId = interrupted ? 'expired-continuation' : 'expired-interaction';
      pools.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, cleanupPreauthorized: true,
        quota: { budgetLimitUsd: 1, maxActive: 2 } });
      const create = t.mock.fn(async () => ({ status: 'awaiting-interactive', providerHandle: `${profileId}-vm` }));
      const request = { profileId, idempotencyKey: `${profileId}-key`, driver: { create }, ttlSec: 60 };
      const initial = await pools.provisionCompute(request);
      if (interrupted) {
        await assert.rejects(pools.provisionCompute({
          profileId, resumeToken: initial.resumeToken,
          driver: { resumeInteractive: async () => { throw new Error('Lost continuation response'); } },
        }), /lost continuation response/iu);
      }
      const [waiting] = pools.listIntents({ profileId });
      assert.equal(Boolean(waiting.providerOperation), interrupted);
      let observation = interrupted ? { state: 'stopped', unused: true } : undefined;
      const deleteProvisional = t.mock.fn(async () => ({ deleted: true }));
      const sweep = () => pools.reconcileProvisionalIntents({ profileId, lookupByCorrelation: async () => observation, deleteProvisional });
      assert.deepEqual((await sweep()).billingExceptions, []);
      clock = Date.parse(waiting.expiresAt);
      const [exception] = (await sweep()).billingExceptions;
      assert.equal(exception.status, 'billing-exception');
      assert.equal(exception.providerHandle, waiting.providerHandle);
      assert.deepEqual(exception.providerOperation, waiting.providerOperation);
      assert.match(exception.billingException.actionRequired, interrupted ? /finished or was cancelled/u : /check the provider/iu);
      assert.deepEqual((await sweep()).billingExceptions, [exception]);
      assert.equal(deleteProvisional.mock.callCount(), 0);
      assert.equal((await pools.provisionCompute({ ...request, idempotencyKey: `${profileId}-next` })).reason, 'budget-exhausted');
      assert.equal(create.mock.callCount(), 1);

      if (interrupted) {
        observation = { state: 'stopped', unused: true, operationsSettled: true, settledOperationId: 'different-operation' };
        assert.deepEqual((await sweep()).cleanedUp, []);
        assert.equal(deleteProvisional.mock.callCount(), 0);
        observation.settledOperationId = waiting.providerOperation.operationId;
        assert.equal((await sweep()).cleanedUp[0].status, 'cleaned-up');
        assert.equal(deleteProvisional.mock.callCount(), 1);
      } else {
        observation = { exists: false };
        assert.deepEqual((await sweep()).confirmedAbsent, []);
        observation.terminal = true;
        assert.equal((await sweep()).confirmedAbsent[0].status, 'confirmed-absent');
      }
      assert.equal((await pools.provisionCompute({ ...request, idempotencyKey: `${profileId}-next` })).status, 'awaiting-interactive');
    }
  });

  test('expired interactive keys cannot create a replacement, even after confirmed absence', async t => {
    let clock = Date.now();
    const store = openComputePoolStore(':memory:', { nowMs: () => clock });
    t.after(() => store.close());
    const profileId = 'expired-authorization';
    store.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1 });
    const create = t.mock.fn(async () => ({ status: 'awaiting-interactive' }));
    const lookupByCorrelation = async () => ({ exists: false, terminal: true });
    const request = { profileId, idempotencyKey: 'expired-key', driver: { create, lookupByCorrelation }, ttlSec: 60 };
    const waiting = await store.provisionCompute(request);
    clock += 60_000;
    await assert.rejects(store.provisionCompute(request), { code: 'expired' });
    assert.equal((await store.reconcileProvisionalIntents({ lookupByCorrelation })).confirmedAbsent.length, 1);
    await assert.rejects(store.provisionCompute(request), { code: 'expired' });
    assert.equal(store.listIntents()[0].idempotencyKey, waiting.intent.idempotencyKey);
    assert.equal(create.mock.callCount(), 1);
    await store.provisionCompute({ ...request, idempotencyKey: 'new-authorization' });
    assert.equal(create.mock.callCount(), 2);
  });

  test('reconciliation cannot overwrite a token and handle rotated during its lookup', async t => {
    const store = openComputePoolStore(':memory:', { nowMs: () => 1_000 });
    t.after(() => store.close());
    const profileId = 'rotating-token';
    const request = { profileId, idempotencyKey: 'rotate-key' };
    store.upsertProfile({ profileId, tier: 'C', estimatedCostUsd: 1, imageDigest: 'sha256:original', trustScope: 'original' });
    const waiting = await store.provisionCompute({
      ...request,
      driver: { create: async () => ({ status: 'awaiting-interactive', resumeToken: 'initial-token', providerHandle: 'initial-handle' }) },
    });
    store.upsertProfile({ profileId, trustScope: 'edited', imageDigest: 'sha256:edited' });
    const observation = Promise.withResolvers();
    const sweep = store.reconcileProvisionalIntents({ lookupByCorrelation: () => observation.promise });
    const rotated = await store.provisionCompute({
      profileId,
      resumeToken: waiting.resumeToken,
      driver: { resumeInteractive: async () => ({ status: 'awaiting-interactive', resumeToken: 'rotated-token', providerHandle: 'rotated-handle' }) },
    });
    assert.equal(rotated.intent.updatedAt, waiting.intent.updatedAt);
    observation.resolve({ state: 'stopped', providerHandle: 'stale-handle' });
    await sweep;
    const replay = await store.provisionCompute(request);
    assert.equal(replay.resumeToken, 'rotated-token');
    assert.equal(replay.intent.providerHandle, 'rotated-handle');
  });

  test('an in-flight retry inherits original scopes but rejects explicit conflicts after profile edits', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const profileId = 'inflight-scope';
    const reply = Promise.withResolvers();
    const create = t.mock.fn(() => reply.promise);
    const request = { profileId, idempotencyKey: 'same-attempt', driver: { create } };
    store.upsertProfile({ profileId, trustScope: 'original' });
    const initial = store.provisionCompute(request);
    store.upsertProfile({ profileId, trustScope: 'edited' });
    const retry = store.provisionCompute(request);
    await assert.rejects(store.provisionCompute({ ...request, trustScope: 'edited' }), { code: 'conflict' });
    reply.resolve({ instanceId: 'original-instance' });
    assert.equal((await initial).instance.trustScope, 'original');
    assert.equal((await retry).instance.instanceId, 'original-instance');
    assert.equal(create.mock.callCount(), 1);
  });

  test('sub-venue materialization reserves isolation before provider I/O and retries the same reservation', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const instanceId = 'warm-pool';
    store.registerInstance({ instanceId });
    const request = { instanceId, ownerId: 'owner', idempotencyKey: 'setup-key', threadId: 'thread', accountBinding: 'vault:github/team' };
    await assert.rejects(store.acquireSubVenueLease(request), { code: 'driver-unavailable' });
    assert.deepEqual(store.listActiveLeases(instanceId), []);
    const reply = Promise.withResolvers();
    const createSubVenue = t.mock.fn(() => reply.promise);
    const pending = store.acquireSubVenueLease({ ...request, createSubVenue });
    const [reservation] = store.listActiveLeases(instanceId);
    assert.equal(reservation.status, 'materializing');
    assert.equal(store.verifyLeaseHandle(reservation).valid, false);
    assert.deepEqual(store.listUnsettledCustody(instanceId), []);
    await assert.rejects(store.acquireExclusiveLease({ instanceId, ownerId: 'competitor' }), { code: 'shared-siblings-active' });
    await assert.rejects(store.releaseLease({ leaseId: reservation.leaseId }), { code: 'conflict' });
    reply.resolve({ status: 'starting' });
    await assert.rejects(pending, { code: 'driver-failed' });

    const materializer = t.mock.fn(async req => {
      assert.equal(req.leaseId, reservation.leaseId);
      assert.equal(req.assignedPort, reservation.assignedPort);
      assert.equal(req.workspacePath, reservation.workspacePath);
      return { status: 'ready' };
    });
    const retry = await store.acquireSubVenueLease({ ...request, createSubVenue: materializer });
    assert.equal(retry.lease.leaseId, reservation.leaseId);
    assert.equal(store.verifyLeaseHandle(retry.lease).valid, true);
    assert.equal(materializer.mock.callCount(), 1);
    assert.equal(store.listUnsettledCustody(instanceId).length, 1);
  });

  test('exclusive custody keeps its original workspace and verifies on the bound machine', async t => {
    const pools = openComputePoolStore();
    const stateStore = createGatewayStateStore({ statePath: null });
    t.after(() => { stateStore.close(); pools.close(); });
    const profileId = 'custody-profile';
    const machineId = 'original-machine';
    const actor = { principal: 'operator@example.org', roles: ['admin'] };
    const path = '/workspaces/original';
    pools.upsertProfile({ profileId, machineId: 'replacement-machine' });
    pools.registerInstance({
      instanceId: 'known-workspace', profileId, providerMachineId: machineId, metadata: { workspace: path },
    });
    const { lease } = await pools.acquireExclusiveLease({ instanceId: 'known-workspace', ownerId: actor.principal });
    pools.registerInstance({ instanceId: 'known-workspace', metadata: { workspace: '/workspaces/edited' } });
    assert.equal(lease.workspacePath, path);
    const { custodyId } = await pools.releaseLease({ leaseId: lease.leaseId, dirtyState: 'dirty' });
    assert.equal(pools.getCustody(custodyId).workspacePath, path);

    const verifyCustody = t.mock.fn(async req => {
      assert.equal(req.workspacePath, path);
      return { workspaceClean: true };
    });
    const getComputeDriver = t.mock.fn(() => ({ verifyCustody }));
    const control = createControlPlane({ stateStore, getComputePoolStore: () => pools, getComputeDriver });
    const request = { op: 'compute.custody.settle', params: { custodyId } };
    assert.equal((await control.dispatch(request, { ...actor, allowedMachines: ['replacement-machine'] })).code, 'forbidden');
    assert.equal(getComputeDriver.mock.callCount(), 0);
    assert.equal((await control.dispatch(request, actor)).result.status, 'settled');
    assert.equal(getComputeDriver.mock.calls[0].arguments[1].providerMachineId, machineId);
    assert.equal(verifyCustody.mock.callCount(), 1);

    pools.registerInstance({ instanceId: 'unknown-workspace' });
    const unknown = await pools.acquireExclusiveLease({ instanceId: 'unknown-workspace', ownerId: actor.principal });
    const retained = await pools.releaseLease({ leaseId: unknown.lease.leaseId, dirtyState: 'dirty' });
    assert.equal(pools.getCustody(retained.custodyId).workspacePath, null);
    await assert.rejects(pools.settleSubVenueCustody(retained.custodyId, {
      verifyCustody: async () => ({ workspaceClean: true }),
    }), { code: 'custody-unverified' });
    await assert.rejects(pools.acquireExclusiveLease({ instanceId: 'unknown-workspace', ownerId: actor.principal }), {
      code: 'unsettled-sibling-custody',
    });
  });

  test('sub-venue failure frees the port only after provider-confirmed terminal cleanup', async t => {
    const pools = openComputePoolStore(':memory:', { portRangeStart: 20_000, portRangeEnd: 20_000 });
    t.after(() => pools.close());
    const instanceId = 'materialization-failure';
    pools.registerInstance({ instanceId });
    const request = {
      instanceId, ownerId: 'owner', idempotencyKey: 'first-key', threadId: 'thread',
      accountBinding: 'vault:github/team', repoKey: 'org/first',
    };
    let reply = { status: 'failed', terminal: true };
    const createSubVenue = t.mock.fn(async () => reply);
    await assert.rejects(pools.acquireSubVenueLease({ ...request, createSubVenue }), { code: 'driver-failed' });
    const [reserved] = pools.listActiveLeases(instanceId);
    const next = { ...request, idempotencyKey: 'second-key', repoKey: 'org/second' };
    await assert.rejects(pools.acquireSubVenueLease({ ...next, createSubVenue }), { code: 'resource-exhausted' });
    await assert.rejects(pools.acquireExclusiveLease(request), { code: 'conflict' });
    await assert.rejects(pools.acquireExclusiveLease({ instanceId, ownerId: 'competitor' }), { code: 'shared-siblings-active' });

    reply = { status: 'cancelled', terminal: true, resourcesReleased: true };
    await assert.rejects(pools.acquireSubVenueLease({ ...request, createSubVenue }), { code: 'materialization-failed' });
    assert.equal(pools.getLease(reserved.leaseId).status, 'materialization-failed');
    assert.deepEqual(pools.listActiveLeases(instanceId), []);
    assert.deepEqual(pools.listUnsettledCustody(instanceId), []);
    await assert.rejects(pools.acquireSubVenueLease({ ...request, createSubVenue }), { code: 'materialization-failed' });
    assert.equal(createSubVenue.mock.callCount(), 2);
    reply = { status: 'ready' };
    const ready = await pools.acquireSubVenueLease({ ...next, createSubVenue });
    assert.equal(ready.lease.assignedPort, reserved.assignedPort);
    assert.notEqual(ready.lease.leaseId, reserved.leaseId);
  });

  test('an exclusive clean release retains unknown custody if verification is missing or fails', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    for (const [instanceId, verifyExclusiveWorkspace] of [
      ['no-verification', undefined],
      ['dirty-result', async () => ({ workspaceClean: false })],
      ['verifier-unavailable', async () => { throw new Error('provider offline'); }],
    ]) {
      const ownerId = 'owner';
      const workspacePath = `/workspaces/${instanceId}`;
      pools.registerInstance({ instanceId, workspacePath });
      const { lease } = await pools.acquireExclusiveLease({ instanceId, ownerId });
      const result = await pools.releaseLease({ leaseId: lease.leaseId, dirtyState: 'clean', verifyExclusiveWorkspace });
      assert.equal(result.disposable, false);
      assert.equal(pools.getCustody(result.custodyId).dirtyState, 'unknown');
      assert.equal(pools.getCustody(result.custodyId).workspacePath, workspacePath);
      await assert.rejects(pools.acquireExclusiveLease({ instanceId, ownerId }), { code: 'unsettled-sibling-custody' });
    }
  });

  test('teardown keeps the port reserved until provider acknowledgement and preserves dirty custody', async t => {
    const store = openComputePoolStore(':memory:', { portRangeStart: 20_000, portRangeEnd: 20_000 });
    t.after(() => store.close());
    const instanceId = 'teardown-pool';
    const request = { instanceId, ownerId: 'owner', idempotencyKey: 'first', threadId: 'thread', accountBinding: 'vault:github/team' };
    store.registerInstance({ instanceId });
    const createSubVenue = async () => ({ status: 'ready' });
    const { lease } = await store.acquireSubVenueLease({ ...request, createSubVenue });
    const leaseId = lease.leaseId;
    await assert.rejects(store.releaseLease({ leaseId, dirtyState: 'dirty' }), { code: 'driver-unavailable' });
    assert.equal(store.getLease(leaseId).status, 'releasing');
    await assert.rejects(store.releaseLease({
      leaseId, releaseSubVenue: async () => ({ status: 'pending' }),
    }), { code: 'driver-failed' });
    const second = { ...request, idempotencyKey: 'second', createSubVenue };
    await assert.rejects(store.acquireSubVenueLease(second), /port/iu);
    const released = await store.releaseLease({
      leaseId, dirtyState: 'clean', releaseSubVenue: async req => {
        assert.equal(req.leaseId, leaseId);
        assert.equal(req.assignedPort, lease.assignedPort);
        assert.equal(req.preserveWorkspace, true);
        return { status: 'released' };
      },
    });
    assert.equal(released.custodyRetained, true);
    assert.equal(store.listUnsettledCustody(instanceId)[0].workspacePath, lease.workspacePath);
    assert.equal((await store.acquireSubVenueLease(second)).lease.assignedPort, lease.assignedPort);
  });

  test('sub-venue binding validation rejects compact signed credentials before reserving or calling the provider', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    const instanceId = 'binding-check';
    pools.registerInstance({ instanceId });
    const createSubVenue = t.mock.fn(async () => ({ status: 'ready' }));
    const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const accountBinding = `${encode({ alg: 'HS256' })}.${encode({ sub: 'sample-principal' })}.${'x'.repeat(43)}`;
    const request = { instanceId, ownerId: 'owner', threadId: 'thread', idempotencyKey: 'binding-key', createSubVenue };
    await assert.rejects(pools.acquireSubVenueLease({ ...request, accountBinding }), {
      code: 'invalid-input', message: /Vault binding ID/u,
    });
    assert.equal(createSubVenue.mock.callCount(), 0);
    assert.deepEqual(pools.listActiveLeases(instanceId), []);
    await pools.acquireSubVenueLease({ ...request, accountBinding: 'vault:github/team' });
    assert.equal(createSubVenue.mock.calls[0].arguments[0].accountBinding, 'vault:github/team');
  });

  test('caller-reported cleanliness never releases shared custody without provider verification', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    for (const [name, verifiesSubVenueCleanliness, workspaceClean] of [
      ['no-verifier', false, true],
      ['verification-failed', true, false],
      ['verification-missing', true, undefined],
    ]) {
      pools.registerInstance({ instanceId: name });
      const request = { instanceId: name, ownerId: 'owner', threadId: 'thread', accountBinding: 'vault:github/team', idempotencyKey: name };
      const { lease } = await pools.acquireSubVenueLease({
        ...request, createSubVenue: async () => ({ status: 'ready' }),
      });
      const result = await pools.releaseLease({
        leaseId: lease.leaseId,
        dirtyState: 'clean',
        verifiesSubVenueCleanliness,
        releaseSubVenue: async req => {
          assert.equal(req.verifyCleanliness === true, verifiesSubVenueCleanliness);
          assert.equal(req.preserveWorkspace, !verifiesSubVenueCleanliness);
          return { status: 'released', workspaceClean };
        },
      });
      assert.equal(result.disposable, false);
      assert.equal(pools.getCustody(lease.custodyId).status, 'unsettled-dirty');
      await assert.rejects(pools.settleSubVenueCustody(lease.custodyId), { code: 'custody-unverified' });
      await assert.rejects(pools.settleSubVenueCustody(lease.custodyId, {
        verifyCustody: async () => ({ relocated: true }),
      }), { code: 'custody-unverified' });
      await assert.rejects(pools.acquireExclusiveLease({ instanceId: name, ownerId: request.ownerId }), { code: 'unsettled-sibling-custody' });
      const verified = await pools.settleSubVenueCustody(lease.custodyId, {
        verifyCustody: async input => {
          assert.equal(input.leaseId, lease.leaseId);
          assert.equal(input.fenceToken, lease.fenceToken);
          assert.equal(input.workspacePath, lease.workspacePath);
          return { relocated: true, relocationRef: 'retained-worktree-01' };
        },
      });
      assert.equal(verified.status, 'settled');
      assert.equal(verified.relocationRef, 'retained-worktree-01');
      assert.equal(pools.getCustody(lease.custodyId).relocationRef, 'retained-worktree-01');
      assert.equal((await pools.settleSubVenueCustody(lease.custodyId)).relocationRef, 'retained-worktree-01');
      assert.equal((await pools.acquireExclusiveLease({ instanceId: name, ownerId: request.ownerId })).lease.status, 'active');
    }
  });

  test('an exclusive release restored to active does not reuse the failed dirty-state decision', async t => {
    const pools = openComputePoolStore();
    t.after(() => pools.close());
    const instanceId = 'release-rollback';
    pools.registerInstance({ instanceId });
    const { lease } = await pools.acquireExclusiveLease({ instanceId, ownerId: 'owner' });
    pools.registerLeaseProcess(lease.leaseId, 4321, lease);
    await assert.rejects(pools.releaseLease({
      leaseId: lease.leaseId, dirtyState: 'clean', stopAttributablePids: async () => { throw new Error('cleanup failed'); },
    }), /cleanup failed/u);
    assert.equal(pools.getLease(lease.leaseId).status, 'active');
    const second = await pools.releaseLease({ leaseId: lease.leaseId, dirtyState: 'dirty', stopAttributablePids: async () => {} });
    assert.equal(second.disposable, false);
    assert.equal(pools.getCustody(second.custodyId).dirtyState, 'dirty');
  });

  test('exclusive acquisition replay reports an in-progress release as releasing', async t => {
    const store = openComputePoolStore();
    t.after(() => store.close());
    const request = { instanceId: 'exclusive-replay', ownerId: 'owner', idempotencyKey: 'exclusive-key' };
    store.registerInstance({ instanceId: request.instanceId });
    const { lease } = await store.acquireExclusiveLease(request);
    store.registerLeaseProcess(lease.leaseId, 4321, lease);
    const stop = Promise.withResolvers();
    const release = store.releaseLease({ leaseId: lease.leaseId, dirtyState: 'clean', stopAttributablePids: () => stop.promise });
    try {
      const replay = await store.acquireExclusiveLease(request);
      assert.equal(replay.deduplicated, true);
      assert.equal(replay.lease.status, 'releasing');
      assert.equal(store.verifyLeaseHandle(replay.lease).valid, false);
    } finally {
      stop.resolve();
      await release;
    }
  });

  test('lease acquisition and PID reporting use canonical IDs and replay binds the Thread', async t => {
    const pools = openComputePoolStore(':memory:', { portRangeStart: 20_000, portRangeEnd: 20_000 });
    t.after(() => pools.close());
    pools.registerInstance({ instanceId: 'pool', workspacePath: '/workspaces/canonical' });
    const exclusive = { instanceId: ' pool ', ownerId: 'owner', threadId: 'thread-a', idempotencyKey: 'exclusive-key' };
    const { lease } = await pools.acquireExclusiveLease(exclusive);
    assert.equal(lease.instanceId, 'pool');
    assert.equal((await pools.acquireExclusiveLease({ ...exclusive, instanceId: 'pool' })).lease.leaseId, lease.leaseId);
    await assert.rejects(pools.acquireExclusiveLease({ ...exclusive, threadId: 'thread-b' }), { code: 'conflict' });
    const shared = { ...exclusive, idempotencyKey: 'shared-key', accountBinding: 'vault:github/team' };
    const createSubVenue = t.mock.fn(async req => {
      assert.equal(req.instanceId, 'pool');
      return { status: 'ready' };
    });
    await assert.rejects(pools.acquireSubVenueLease({ ...shared, createSubVenue }), { code: 'exclusive-lease-held' });
    pools.registerLeaseProcess(` ${lease.leaseId} `, 4321, lease);
    await pools.releaseLease({
      leaseId: lease.leaseId, dirtyState: 'clean', stopAttributablePids: async ({ pids }) => assert.deepEqual(pids, [4321]),
      verifyExclusiveWorkspace: async () => ({ workspaceClean: true }),
    });
    assert.equal((await pools.acquireSubVenueLease({ ...shared, createSubVenue })).lease.instanceId, 'pool');
    await assert.rejects(pools.acquireSubVenueLease({ ...shared, idempotencyKey: 'another', createSubVenue }), { code: 'resource-exhausted' });
    await assert.rejects(pools.acquireExclusiveLease({ ...exclusive, idempotencyKey: 'another' }), { code: 'shared-siblings-active' });
    assert.equal(createSubVenue.mock.callCount(), 1);
  });

  test('public lease tools expose retry keys and slow PID cleanup can outlast the default RPC deadline', async t => {
    for (const name of ['aperture_compute_lease_exclusive', 'aperture_compute_lease_subvenue']) {
      assert.deepEqual(listControlMcpTools().find(tool => tool.name === name).inputSchema.properties.idempotencyKey, { type: 'string' });
    }
    const provision = listControlMcpTools().find(tool => tool.name === 'aperture_compute_provision');
    assert.equal(provision.inputSchema.properties.resumeToken.type, 'string');
    assert.equal(provision.inputSchema.required.includes('idempotencyKey'), false);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let receive;
    const requests = [];
    const slowOps = ['compute.provision', 'compute.lease.exclusive', 'compute.lease.subvenue', 'compute.lease.release', 'compute.custody.settle'];
    const sent = Promise.withResolvers();
    const client = createGatewayControlClient({
      connector: {
        openStream: async () => ({ stream: {
          onData: callback => { receive = callback; },
          onClose: () => {},
          end: () => {},
          write: payload => {
            requests.push(JSON.parse(payload.toString('utf8')));
            if (requests.length === slowOps.length) sent.resolve();
          },
        } }),
      },
    });

    t.after(() => client.close());
    const calls = Promise.allSettled(slowOps.map(op => client.call(op)));
    await sent.promise;
    t.mock.timers.tick(30_000);
    const serial = op => ['compute.provision', 'compute.lease.release', 'compute.custody.settle'].includes(op);
    const reply = ({ id, op }) => receive(Buffer.from(`${JSON.stringify({ id, ok: true, result: op })}\n`));
    requests.filter(({ op }) => !serial(op)).forEach(reply);
    t.mock.timers.tick(89_000);
    requests.filter(({ op }) => serial(op)).forEach(reply);
    assert.deepEqual(await calls, requests.map(({ op }) => ({ status: 'fulfilled', value: op })));
  });
});
