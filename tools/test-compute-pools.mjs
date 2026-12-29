import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { isTrustScopeCompatible, openComputePoolStore } from '../modules/gateway/compute-pools.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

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
      const needGrant = await store.provisionCompute({ profileId: 'cloud-linux-b', estimatedCostUsd: 10 });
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
      const sub1 = store.acquireSubVenueLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-1',
        threadId: 'thread-1',
        repoKey: 'github:github.com/org/repo-1',
        accountBinding: 'vault:github/team-a',
        trustScope: 'team-a',
        dataScope: 'repo-a',
        credentialScope: 'vault-a',
      });
      const sub2 = store.acquireSubVenueLease({
        instanceId: 'pool-pod-1',
        ownerId: 'sess-2',
        threadId: 'thread-2',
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
      store.registerLeaseProcess(sub1.lease.leaseId, 41234);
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
      });
      assert.deepEqual(stoppedPids, [41234]);
      assert.equal(rel1.disposable, true);
      assert.equal(rel1.custodyRetained, false);

      const rel2 = await store.releaseLease({ leaseId: sub2.lease.leaseId, dirtyState: 'dirty' });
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
      store.settleSubVenueCustody(sub2.lease.custodyId, { reason: 'pushed-and-cleaned' });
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
      await store.releaseLease({ leaseId: ex1.lease.leaseId, dirtyState: 'clean' });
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
});
