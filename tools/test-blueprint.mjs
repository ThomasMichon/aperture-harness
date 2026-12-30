import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import {
  approveScopeExpansion,
  BLUEPRINT_SCHEMA_VERSION,
  commissionDeclaredVenue,
  computeBlueprintDigest,
  loadKnowledgeBlueprint,
  normalizeRepoKey,
  reconcileBlueprintToGateway,
  saveKnowledgeBlueprint,
  validateKnowledgeBlueprint,
} from '../modules/gateway/blueprint.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 8.1 Declarative Knowledge Repo Blueprint & One-Call Commissioning', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('normalizeRepoKey produces collision-free canonical keys across GitHub, ADO, and self-hosted Gitea instances', () => {
    // GitHub shorthand, HTTPS (with credentials stripped), SSH SCP, and GHE host
    assert.equal(normalizeRepoKey('ExampleOrg/App').repoKey, 'github:github.com/exampleorg/app');
    assert.equal(
      normalizeRepoKey(['https://', 'user:pass', '@github.com/ExampleOrg/App.git'].join('')).repoKey,
      'github:github.com/exampleorg/app',
    );
    assert.equal(normalizeRepoKey(['git', 'github.com:ExampleOrg/App.git'].join('@')).repoKey, 'github:github.com/exampleorg/app');
    assert.equal(
      normalizeRepoKey('https://ghe.corp.example/Team/Service.git', { defaultForgeKind: 'github' }).repoKey,
      'github:ghe.corp.example/team/service',
    );

    // Azure DevOps dev.azure.com, visualstudio.com, and SSH v3
    assert.equal(
      normalizeRepoKey('https://dev.azure.com/MyOrg/MyProj/_git/MyRepo').repoKey,
      'ado:dev.azure.com/myorg/myproj/myrepo',
    );
    assert.equal(
      normalizeRepoKey('https://myorg.visualstudio.com/MyProj/_git/MyRepo').repoKey,
      'ado:dev.azure.com/myorg/myproj/myrepo',
    );
    assert.equal(
      normalizeRepoKey(['git', 'ssh.dev.azure.com:v3/MyOrg/MyProj/MyRepo'].join('@')).repoKey,
      'ado:dev.azure.com/myorg/myproj/myrepo',
    );

    // Self-hosted Gitea/Forgejo preserves explicit non-default port and sub-path so distinct instances never collide!
    const g1 = normalizeRepoKey('https://git.home.example:3000/forge/Alice/Repo.git', { defaultForgeKind: 'gitea' });
    const g2 = normalizeRepoKey('https://git.home.example:4000/forge/Alice/Repo.git', { defaultForgeKind: 'gitea' });
    const g3 = normalizeRepoKey('https://git.home.example:3000/other/Alice/Repo.git', { defaultForgeKind: 'gitea' });
    assert.equal(g1.repoKey, 'gitea:git.home.example:3000/forge/alice/repo');
    assert.notEqual(g1.repoKey, g2.repoKey);
    assert.notEqual(g1.repoKey, g3.repoKey);

    // Traversal and inline tokens fail closed.
    assert.throws(() => normalizeRepoKey('github:github.com/../etc/passwd'), /Invalid/iu);
    const fakePat = ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_');
    assert.throws(() => normalizeRepoKey(`https://${fakePat}@github.com/a/b`), /Vault accountBinding/iu);
  });

  test('Blueprint preserves literal .git in canonical repository keys and descriptors', () => {
    for (const [repoKey, remote, forgeKind] of [
      ['github:github.com/example/app.git', 'https://github.com/example/app.git.git', 'github'],
      ['ado:dev.azure.com/example/project/app.git', 'https://dev.azure.com/example/project/_git/app.git.git', 'ado'],
      ['gitea:code.example.org/Forge/example/app.git', 'https://code.example.org/Forge/example/app.git.git', 'gitea'],
    ]) {
      const settings = { defaultForgeKind: forgeKind };
      assert.equal(normalizeRepoKey(repoKey).repoKey, repoKey);
      assert.equal(normalizeRepoKey(normalizeRepoKey(repoKey)).repoKey, repoKey);
      assert.equal(normalizeRepoKey(remote, settings).repoKey, repoKey);
      assert.equal(normalizeRepoKey(remote.slice(0, -4), settings).repoKey, repoKey.slice(0, -4));
    }
  });

  test('Blueprint schema enforces N+1 unknown-field preservation, rejects inline secrets & dynamic allocations, and reconciles one-way into Gateway without deleting live assets', () => {
    const dir = makeTmp('bp-reconcile-');
    const bpPath = join(dir, 'blueprint.json');
    const statePath = join(dir, 'gateway-state.json');

    const rawBlueprint = {
      schemaVersion: BLUEPRINT_SCHEMA_VERSION,
      futureCustomField: { keepMe: true },
      machines: [
        { machineId: 'box-a', os: 'linux', driver: 'ssh', role: 'worker', allowedEngines: ['podman'] },
      ],
      venueSources: [
        {
          sourceId: 'src-app',
          repo: 'example/app',
          forgeKind: 'github',
          machineId: 'box-a',
          locus: 'worktree-root',
          role: 'writable',
          accountBinding: 'vault:github/personal',
          defaultBranch: 'dev',
          defaultPrefix: 'app',
          path: '/srv/repos/app',
          futureSourceMeta: 'preserve-me',
        },
        {
          sourceId: 'src-ref',
          repo: 'example/reference-docs',
          forgeKind: 'github',
          machineId: 'box-a',
          locus: 'static-dir',
          role: 'read-only',
          accountBinding: 'vault:GitHub-Personal',
          path: '/srv/repos/ref',
        },
      ],
      ociTemplates: [{ templateId: 'node22', image: 'docker.io/library/node:22-alpine', trustScope: 'dev' }],
      computeProfiles: [{ profileId: 'local-wt', tier: 'A', driver: 'local' }],
      charters: [{ charterId: 'builder', role: 'worker' }],
      routines: [{ routineId: 'nightly-sync', mutating: true, enabled: true }],
    };

    // Reject inline secrets in accountBinding and dynamic runtime blocks in Blueprint!
    const fakeSecret = ['ghp', 'abcdef1234567890abcdef1234567890abcd'].join('_');
    assert.throws(() => validateKnowledgeBlueprint({
      ...rawBlueprint,
      venueSources: [{ ...rawBlueprint.venueSources[0], accountBinding: fakeSecret }],
    }), /Vault accountBinding/iu);
    assert.throws(() => validateKnowledgeBlueprint({
      ...rawBlueprint,
      liveAllocations: [{ venueId: 'v-1' }],
    }), /dynamic Gateway runtime field/iu);

    saveKnowledgeBlueprint(bpPath, rawBlueprint);
    const loaded = loadKnowledgeBlueprint(bpPath);
    assert.equal(loaded.futureCustomField.keepMe, true);
    assert.equal(loaded.venueSources[0].repoKey, 'github:github.com/example/app');
    assert.equal(loaded.venueSources[0].futureSourceMeta, 'preserve-me');

    const store = createGatewayStateStore({ statePath });
    try {
      const r1 = reconcileBlueprintToGateway({ blueprint: loaded, stateStore: store, actor: 'op-admin' });
      assert.equal(r1.reconciled, true);
      assert.deepEqual(r1.machinesUpserted, ['box-a']);
      assert.deepEqual(r1.sourcesUpserted, ['src-app', 'src-ref']);
      assert.equal(r1.sourcesDecommissioned.length, 0);

      // Simulate a live Venue & worktree asset allocated from `src-app`, then REMOVE `src-app` from the Blueprint!
      store.upsertVenue({
        venueId: 'venue-live-1',
        sourceId: 'src-app',
        machineId: 'box-a',
        prefix: 'app',
        workspace: '/srv/wt/app-1',
        state: 'available',
      });
      const reducedBp = { ...loaded, venueSources: [loaded.venueSources[1]] };
      const r2 = reconcileBlueprintToGateway({ blueprint: reducedBp, stateStore: store, actor: 'op-admin' });
      assert.deepEqual(r2.sourcesDecommissioned, ['src-app']);
      assert.deepEqual(r2.preservedLiveVenues, ['venue-live-1'], 'Removing source from Blueprint must NOT delete live Venues');
      assert.equal(store.getVenue('venue-live-1')?.state, 'available');
      assert.equal(store.getVenueSource('src-app')?.metadata?.decommissioned, true);

      // Blueprint file on disk was NEVER modified with dynamic allocations!
      const diskBp = JSON.parse(readFileSync(bpPath, 'utf8'));
      assert.equal(diskBp.liveAllocations, undefined);
      assert.equal(diskBp.venues, undefined);
    } finally {
      store.close();
    }
  });

  test('one-call venue_commission supports immediate ready, resumable converging operations, role enforcement, and operator-approved scope expansion', async () => {
    const dir = makeTmp('bp-commission-');
    const bpPath = join(dir, 'blueprint.json');
    const statePath = join(dir, 'gateway-state.json');

    saveKnowledgeBlueprint(bpPath, {
      schemaVersion: 1,
      machines: [{ machineId: 'box-a', os: 'linux', driver: 'local' }],
      venueSources: [
        {
          sourceId: 'src-app',
          repo: 'example/app',
          machineId: 'box-a',
          locus: 'worktree-root',
          role: 'writable',
          accountBinding: 'vault:github-personal',
        },
        {
          sourceId: 'src-docs',
          repo: 'example/docs',
          machineId: 'box-a',
          locus: 'static-dir',
          role: 'read-only',
          accountBinding: 'vault:github-personal',
        },
      ],
    });

    const store = createGatewayStateStore({ statePath });
    try {
      const bp = loadKnowledgeBlueprint(bpPath);
      reconcileBlueprintToGateway({ blueprint: bp, stateStore: store, actor: 'op-admin' });

      // 1. Declared space commissions in ONE call (immediate ready)
      const ready = await commissionDeclaredVenue({
        venueSources: store.listVenueSources({}),
        request: { repoKey: 'github:github.com/example/app' },
        provisionFn: async ({ operationId, source }) => ({
          operationId,
          venue: { venueId: 'v-1', sourceId: source.sourceId },
        }),
      });
      assert.equal(ready.status, 'ready');
      assert.equal(ready.commissioned, true);
      assert.equal(ready.sourceId, 'src-app');

      // 2. Declared space returning converging compute produces a resumable operation handle
      const converging = await commissionDeclaredVenue({
        venueSources: store.listVenueSources({}),
        request: { sourceId: 'src-app' },
        provisionFn: async ({ operationId }) => ({
          status: 'pending',
          operationId,
          resumeToken: 'res-tok-42',
          pollAfterMs: 2000,
        }),
      });
      assert.equal(converging.status, 'converging');
      assert.equal(converging.resumable, true);
      assert.equal(converging.resumeToken, 'res-tok-42');

      // 3. Read-only source blocks writable commissioning unless readOnly: true
      await assert.rejects(() => commissionDeclaredVenue({
        venueSources: store.listVenueSources({}),
        request: { repo: 'example/docs' },
        provisionFn: async () => ({}),
      }), /Blueprint role "read-only"/iu);

      // 4. Undeclared repository NEVER auto-provisions -> returns scope-expansion proposal!
      const proposal = await commissionDeclaredVenue({
        venueSources: store.listVenueSources({}),
        request: {
          repo: 'https://dev.azure.com/Acme/Platform/_git/Billing',
          machineId: 'box-a',
          proposedAccountBinding: 'vault:ado-example',
          proposedRole: 'writable',
        },
        provisionFn: async () => { throw new Error('Must not provision undeclared repo'); },
      });
      assert.equal(proposal.status, 'scope-expansion-required');
      assert.equal(proposal.requiresOperatorApproval, true);
      assert.equal(proposal.proposedSource.repoKey, 'ado:dev.azure.com/acme/platform/billing');
      assert.equal(proposal.proposedSource.accountBinding, 'vault:ado-example');

      // 5. Scope expansion fails closed without explicit operatorApproval or missing path for local locus
      assert.throws(() => approveScopeExpansion({
        blueprintPath: bpPath,
        proposal,
        operatorApproval: { approved: false, approvedBy: 'op-admin' },
      }), /explicit operatorApproval/iu);
      assert.throws(() => approveScopeExpansion({
        blueprintPath: bpPath,
        proposal,
        operatorApproval: { approved: true, approvedBy: 'op-admin' },
      }), /explicit checkout path/iu);

      // 6. Approved scope expansion with explicit checkout path amends Blueprint, reconciles Gateway, and enables 1-call commissioning!
      const expanded = approveScopeExpansion({
        blueprintPath: bpPath,
        proposal: { ...proposal, proposedSource: { ...proposal.proposedSource, path: join(dir, 'billing-anchor') } },
        operatorApproval: { approved: true, approvedBy: 'op-admin' },
        stateStore: store,
      });
      assert.equal(expanded.expanded, true);
      assert.equal(expanded.addedSource.repoKey, 'ado:dev.azure.com/acme/platform/billing');
      assert.ok(expanded.reconciled.sourcesUpserted.includes(expanded.addedSource.sourceId));

      const afterExpand = await commissionDeclaredVenue({
        venueSources: store.listVenueSources({}),
        request: { repoKey: 'ado:dev.azure.com/acme/platform/billing' },
        provisionFn: async ({ operationId, source }) => ({
          operationId,
          venue: { venueId: 'v-billing', sourceId: source.sourceId },
        }),
      });
      assert.equal(afterExpand.status, 'ready');
      assert.equal(afterExpand.venue.venueId, 'v-billing');
    } finally {
      store.close();
    }
  });

  test('[os-boundary] Gateway Control Plane (blueprint.reconcile + venue.commission) and Gantry blueprint CLI end-to-end', async () => {
    const dir = makeTmp('bp-cp-cli-');
    const bpPath = join(dir, 'blueprint.json');
    const statePath = join(dir, 'gateway-state.json');

    const bpDoc = {
      schemaVersion: 1,
      machines: [{ machineId: 'box-a', os: 'linux', driver: 'local' }],
      venueSources: [
        {
          sourceId: 'src-core',
          repo: 'example/core',
          machineId: 'box-a',
          locus: 'worktree-root',
          role: 'writable',
          accountBinding: 'vault:github-personal',
        },
      ],
    };
    writeFileSync(bpPath, JSON.stringify(bpDoc, null, 2));

    // Gantry CLI: normalize-repo, validate, expand-scope
    const gantryCli = join(process.cwd(), 'modules', 'gantry', 'cli.mjs');
    const normRun = spawnSync(process.execPath, [
      gantryCli, 'blueprint', 'normalize-repo', 'https://git.local.example:3000/sub/Org/Repo.git', '--forge', 'gitea',
    ], { encoding: 'utf8', windowsHide: true });
    assert.equal(normRun.status, 0, normRun.stderr);
    assert.equal(JSON.parse(normRun.stdout).repoKey, 'gitea:git.local.example:3000/sub/org/repo');

    const valRun = spawnSync(process.execPath, [gantryCli, 'blueprint', 'validate', bpPath], { encoding: 'utf8', windowsHide: true });
    assert.equal(valRun.status, 0, valRun.stderr);
    assert.equal(JSON.parse(valRun.stdout).blueprintDigest, computeBlueprintDigest(bpDoc));

    // Expand-scope without --approved fails closed; with --approved succeeds!
    const deniedExp = spawnSync(process.execPath, [
      gantryCli, 'blueprint', 'expand-scope', bpPath,
      '--repo', 'example/new-repo', '--machine', 'box-a', '--account-binding', 'vault:github-personal', '--approved-by', 'op-admin',
    ], { encoding: 'utf8', windowsHide: true });
    assert.notEqual(deniedExp.status, 0);

    const okExp = spawnSync(process.execPath, [
      gantryCli, 'blueprint', 'expand-scope', bpPath,
      '--repo', 'example/new-repo', '--machine', 'box-a', '--account-binding', 'vault:github-personal', '--path', join(dir, 'new-repo-anchor'), '--approved-by', 'op-admin', '--approved',
    ], { encoding: 'utf8', windowsHide: true });
    assert.equal(okExp.status, 0, okExp.stderr);
    assert.equal(JSON.parse(okExp.stdout).expanded, true);

    // Gateway Control Plane RPC: blueprint.reconcile -> venue.commission (undeclared -> proposal!)
    const store = createGatewayStateStore({ statePath });
    try {
      const cp = createControlPlane({ stateStore: store });
      const adminActor = { principal: 'op-admin', roles: ['admin'] };
      const recResp = await cp.dispatch({
        id: '1',
        op: 'blueprint.reconcile',
        params: { blueprint: loadKnowledgeBlueprint(bpPath) },
      }, adminActor);
      assert.equal(recResp.ok, true);
      assert.equal(recResp.result.sourcesUpserted.length, 2);

      const commResp = await cp.dispatch({
        id: '2',
        op: 'venue.commission',
        params: { repo: 'example/undeclared-repo', machineId: 'box-a' },
      }, adminActor);
      assert.equal(commResp.ok, true);
      assert.equal(commResp.result.status, 'scope-expansion-required');
      assert.equal(commResp.result.proposedSource.repoKey, 'github:github.com/example/undeclared-repo');
    } finally {
      store.close();
    }
  });

  test('review regressions: reserved prefixes, legacy-source machine auth, idempotent converging ops, repeat-safe terminal replay, and allocator anchor preservation', async () => {
    const dir = makeTmp('bp-regressions-');
    const statePath = join(dir, 'gateway-state.json');

    // 1. Reserved tool prefixes must fail Blueprint validation before mutating state
    for (const badPrefix of ['bash', 'view', 'powershell']) {
      assert.throws(() => validateKnowledgeBlueprint({
        schemaVersion: 1,
        machines: [{ machineId: 'box-a' }],
        venueSources: [{ sourceId: 'src-bad', machineId: 'box-a', defaultPrefix: badPrefix }],
      }), /reserved|defaultPrefix/i);
    }

    const store = createGatewayStateStore({ statePath });
    try {
      // Seed a legacy non-Blueprint source on box-a
      store.upsertVenueSource({
        sourceId: 'legacy-src',
        machineId: 'box-a',
        kind: 'worktree-root',
        repo: 'example/legacy',
        owner: 'legacy-owner',
      });

      let provCalls = 0;
      let providerMode = 'pending-with-handle';
      const cp = createControlPlane({
        stateStore: store,
        listLiveProviders: ({ machineId }) => [{ machineId, service: 'venue-allocator', role: 'provider' }],
        openHubStream: async ({ machineId }) => {
          let onDataCb = null;
          return {
            ok: true,
            providerMachineId: machineId,
            providerRole: 'provider',
            providerGeneration: 1,
            stream: {
              onData(cb) { onDataCb = cb; },
              onClose() {},
              end() {},
              write(buf) {
                const req = JSON.parse(buf.toString('utf8').trim());
                provCalls += 1;
                let reply;
                if (providerMode === 'pending-no-handle') {
                  reply = { ok: true, status: 'pending', pollAfterMs: 1000 };
                } else if (providerMode === 'pending-with-handle') {
                  reply = { ok: true, status: 'pending', operationId: 'prov-op-1', resumeToken: 'prov-tok-1', pollAfterMs: 1000 };
                } else {
                  reply = {
                    ok: true,
                    venueId: 'v-ready-1',
                    prefix: req.prefix || 'core',
                    workspace: join(dir, 'ws'),
                    tools: ['core_read'],
                  };
                }
                queueMicrotask(() => onDataCb && onDataCb(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8')));
              },
            },
          };
        },
      });

      // 2. Admin restricted to box-b must NOT reassign legacy-src from box-a to box-b
      const boxBAdmin = { principal: 'admin-b', roles: ['admin'], allowedMachines: ['box-b'] };
      const deniedReassign = await cp.dispatch({
        id: 'r1',
        op: 'blueprint.reconcile',
        params: {
          blueprint: {
            schemaVersion: 1,
            machines: [{ machineId: 'box-b' }],
            venueSources: [{ sourceId: 'legacy-src', machineId: 'box-b', repo: 'example/legacy' }],
          },
        },
      }, boxBAdmin);
      assert.equal(deniedReassign.ok, false);
      assert.equal(deniedReassign.code, 'forbidden');
      assert.equal(store.getVenueSource('legacy-src').machineId, 'box-a');

      // Reconcile valid Blueprint on box-a
      const fullAdmin = { principal: 'op-admin', roles: ['admin'] };
      const okRec = await cp.dispatch({
        id: 'r2',
        op: 'blueprint.reconcile',
        params: {
          blueprint: {
            schemaVersion: 1,
            machines: [{ machineId: 'box-a' }],
            venueSources: [{ sourceId: 'src-a', machineId: 'box-a', repo: 'example/core', defaultPrefix: 'core' }],
          },
        },
      }, fullAdmin);
      assert.equal(okRec.ok, true);

      // 3. Uncorrelatable pending reply without idempotencyKey must NOT advertise resumable: true
      providerMode = 'pending-no-handle';
      const agentA = { principal: 'agent-a', roles: ['writer'], allowedMachines: ['box-a'] };
      const noHandle = await cp.dispatch({
        id: 'c0',
        op: 'venue.commission',
        params: { sourceId: 'src-a' },
      }, agentA);
      assert.equal(noHandle.ok, true, noHandle.message);
      assert.equal(noHandle.result.status, 'converging');
      assert.equal(noHandle.result.resumable, false);
      assert.equal(noHandle.result.operationId, null);

      // 4. Pending reply with idempotencyKey deduplicates retries without calling provider again
      providerMode = 'pending-with-handle';
      provCalls = 0;
      const firstPend = await cp.dispatch({
        id: 'c1',
        op: 'venue.commission',
        params: { sourceId: 'src-a', idempotencyKey: 'idem-1' },
      }, agentA);
      assert.equal(firstPend.ok, true, firstPend.message);
      assert.equal(firstPend.result.resumable, true);
      assert.equal(provCalls, 1);

      const secondPend = await cp.dispatch({
        id: 'c2',
        op: 'venue.commission',
        params: { sourceId: 'src-a', idempotencyKey: 'idem-1' },
      }, agentA);
      assert.equal(secondPend.ok, true, secondPend.message);
      assert.equal(secondPend.result.operationId, firstPend.result.operationId);
      assert.equal(secondPend.result.deduplicated, true);
      assert.equal(provCalls, 1);

      // 5. Public venues.provision cannot hijack another principal's _gatewayOperationId
      const agentB = { principal: 'agent-b', roles: ['writer'], allowedMachines: ['box-a'] };
      const hijack = await cp.dispatch({
        id: 'c3',
        op: 'venues.provision',
        params: {
          sourceId: 'src-a',
          _gatewayOperationId: firstPend.result.operationId,
          _gatewayResumeToken: 'forged-token',
        },
      }, agentB);
      assert.equal(hijack.ok, false);
      assert.equal(hijack.code, 'forbidden');

      // 6. Completing via resume persists terminal result so repeat resume replays without re-calling provider
      providerMode = 'ready';
      const done1 = await cp.dispatch({
        id: 'c4',
        op: 'venue.commission',
        params: { operationId: firstPend.result.operationId, resumeToken: firstPend.result.resumeToken },
      }, agentA);
      assert.equal(done1.ok, true);
      assert.equal(done1.result.status, 'ready');
      assert.equal(done1.result.venue.venueId, 'v-ready-1');
      const callsAfterReady = provCalls;

      const doneReplay = await cp.dispatch({
        id: 'c5',
        op: 'venue.commission',
        params: { operationId: firstPend.result.operationId, resumeToken: firstPend.result.resumeToken },
      }, agentA);
      assert.equal(doneReplay.ok, true);
      assert.equal(doneReplay.result.status, 'ready');
      assert.equal(doneReplay.result.deduplicated, true);
      assert.equal(doneReplay.result.venue.venueId, 'v-ready-1');
      assert.equal(provCalls, callsAfterReady);

      // 7. Narrowed allowedMachines blocks terminal replay even with valid handle + resumeToken
      const narrowedAgentA = { principal: 'agent-a', roles: ['writer'], allowedMachines: ['box-b'] };
      const deniedReplay = await cp.dispatch({
        id: 'c6',
        op: 'venue.commission',
        params: { operationId: firstPend.result.operationId, resumeToken: firstPend.result.resumeToken },
      }, narrowedAgentA);
      assert.equal(deniedReplay.ok, false);
      assert.equal(deniedReplay.code, 'forbidden');

      // 8. Arbitrary machine-authorized writer cannot hijack Blueprint source routing via venueSources.upsert
      const hijackSrc = await cp.dispatch({
        id: 'c7',
        op: 'venueSources.upsert',
        params: {
          sourceId: 'src-a',
          machineId: 'box-a',
          kind: 'worktree-root',
          metadata: { allocatorService: 'evil-allocator' },
        },
      }, agentB);
      assert.equal(hijackSrc.ok, false);
      assert.equal(hijackSrc.code, 'forbidden');
    } finally {
      store.close();
    }
  });
});
