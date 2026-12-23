import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createChronicleClient } from '../modules/chronicle/client.mjs';
import {
  buildRampUpBriefing, collateSessionDigest, collectQuotaSnapshot,
  prepareActivityLog, readBoundedSessionEvents, redactSecretsText,
} from '../modules/chronicle/engine.mjs';
import {
  buildChronicleContainerSpec, loadChronicleConfig, validateChronicleConfig,
} from '../modules/chronicle/protocol.mjs';
import { createChronicleSatellite } from '../modules/chronicle/satellite.mjs';
import { collectSatelliteBuildFiles, deploySatelliteRole } from '../modules/gantry/satellites.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPAT_FIXTURES = join(REPO_ROOT, 'fixtures', 'state-compat');

describe('aperture chronicle: stateless session digest, ramp-up & quota OCI satellite', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-chronicle-test-'));
  after(() => rmSync(workDir, { recursive: true, force: true }));

  test('protocol, N-1/N+1/v2 compatibility fixtures, HTTPS-only quota endpoint, container spec, and Gantry packaging', () => {
    const legacy = loadChronicleConfig(join(COMPAT_FIXTURES, 'n-minus-1-legacy-chronicle.json'));
    assert.equal(legacy.schemaVersion, 1);
    assert.equal(legacy.machineId, 'chronicle-node-01');
    assert.equal(legacy.quota.providers.length, 1);
    assert.equal(legacy.policy.redactSecrets, true);

    const future = loadChronicleConfig(join(COMPAT_FIXTURES, 'n-plus-1-future-chronicle.json'));
    assert.equal(future.futureRetentionPolicy, 'digest-only');
    assert.equal(future.sessionRoots[0].futureFormat, 'jsonl-v2');
    assert.equal(future.quota.futureAlertThresholdPct, 85);
    assert.equal(future.quota.providers[0].futureCategory, 'premium');
    assert.equal(future.limits.futureSummaryTokens, 500);

    assert.throws(
      () => loadChronicleConfig(join(COMPAT_FIXTURES, 'breaking-v2-chronicle.json')),
      /Unsupported schemaVersion 2/u,
    );

    assert.throws(() => validateChronicleConfig({
      schemaVersion: 1,
      machineId: 'chronicle-node-01',
      gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: 't' } },
      quota: { providers: [{ id: 'bad-http', kind: 'http', endpoint: 'http://quota.example.org/v1' }] },
    }), /must use https:\/\//u);

    const spec = buildChronicleContainerSpec({
      hostConfigDir: '/srv/chronicle-cfg',
      hostTokenDir: '/srv/chronicle-auth',
      sessionRoots: [{ source: '/srv/sessions', target: '/sessions/primary' }],
    });
    assert.equal(spec.readOnly, true);
    assert.equal(spec.userns, 'keep-id');
    assert.ok(spec.mounts.every(m => m.readOnly === true), 'All Chronicle mounts must be read-only');
    assert.equal(spec.labels['aperture.satellite'], 'chronicle');

    const buildFiles = collectSatelliteBuildFiles('chronicle');
    assert.ok(buildFiles['Containerfile']);
    assert.ok(buildFiles['modules/chronicle/satellite.mjs']);
    assert.ok(buildFiles['modules/chronicle/engine.mjs']);
    assert.ok(buildFiles['modules/state-contract.mjs']);

    const dry = deploySatelliteRole({
      driver: { exec() { throw new Error('dryRun must not invoke driver'); } },
      machineSpec: { id: 'node-1', oci: { allowedEngines: ['podman'] } },
      roleSpec: {
        kind: 'chronicle',
        config: {
          schemaVersion: 1,
          machineId: 'chronicle-node-01',
          gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: '/run/aperture-chronicle-auth/gateway.token' } },
        },
      },
      namespace: 'demo',
      dryRun: true,
    });
    assert.equal(dry.event, 'dry-run');
    assert.equal(dry.containerName, 'aperture-chronicle-demo');
  });

  test('redacts credential patterns, enforces session-root containment, and produces bounded digests & ramp-up briefings', () => {
    const fakePat = ['ghp', '1234567890abcdef1234567890abcdef'].join('_');
    const fakeKey = ['-----BEGIN', 'OPENSSH PRIVATE KEY-----\nabc\n-----END', 'OPENSSH PRIVATE KEY-----'].join(' ');
    const scrubbed = redactSecretsText(`Authorization: Bearer superSecretJwtToken1234567890 and ${fakePat} and ${fakeKey}`);
    assert.ok(!scrubbed.includes('superSecretJwtToken1234567890'));
    assert.ok(!scrubbed.includes(fakePat));
    assert.ok(!scrubbed.includes('OPENSSH PRIVATE KEY'));

    const sessionsDir = join(workDir, 'sessions');
    const outsideDir = join(workDir, 'outside');
    mkdirSync(join(sessionsDir, 'sess-01'), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    writeFileSync(join(sessionsDir, 'sess-01', 'events.jsonl'), [
      JSON.stringify({ type: 'user.message', timestamp: '2026-12-23T08:00:00Z', content: `Run with Bearer abcdefghijklmnopqrstuvwxyz1234` }),
      JSON.stringify({ type: 'assistant.message', timestamp: '2026-12-23T08:01:00Z', content: 'Completed unit tests cleanly.' }),
      'not-json-line-ignored',
    ].join('\n'));
    writeFileSync(join(outsideDir, 'escape.jsonl'), `${JSON.stringify({ type: 'secret', content: 'escaped' })}\n`);
    try { symlinkSync(join(outsideDir, 'escape.jsonl'), join(sessionsDir, 'escape-sess.jsonl')); } catch {}

    const readOk = readBoundedSessionEvents('sess-01', [{ id: 'primary', containerPath: sessionsDir }]);
    assert.equal(readOk.events.length, 2);
    assert.ok(!readOk.events[0].summary.includes('abcdefghijklmnopqrstuvwxyz1234'));

    const readEscape = readBoundedSessionEvents('escape-sess', [{ id: 'primary', containerPath: sessionsDir }]);
    assert.equal(readEscape.events.length, 0, 'Symlink escaping sessionRoot must never be read');

    const sampleState = {
      machines: [{ machineId: 'box-1', status: 'online' }],
      sessions: [{
        sessionId: 'sess-01',
        machineId: 'box-1',
        status: 'active',
        title: `Refactor pipeline (${fakePat})`,
        activity: 'Verifying CI',
        updatedAt: '2026-12-23T08:05:00Z',
      }],
      tasks: [{ taskId: 'task-1', sessionId: 'sess-01', title: 'Land PR', status: 'running', updatedAt: '2026-12-23T08:04:00Z' }],
      handoffs: [{ handoffId: 'ho-1', fromSessionId: 'sess-01', status: 'pending', summary: 'Ready for merge', payload: { nextSteps: 'Merge after green CI' } }],
      assets: [{
        assetId: 'asset-1',
        machineId: 'box-1',
        kind: 'worktree',
        path: '/src/demo',
        branch: 'feat/demo',
        owner: 'sess-01',
        lease: { holder: 'sess-01', expiresAt: '2099-01-01T00:00:00Z' },
      }],
    };

    const digest = collateSessionDigest({
      sessionId: 'sess-01',
      state: sampleState,
      localEvents: readOk.events,
      sourceFile: readOk.sourceFile,
    });
    assert.equal(digest.schemaVersion, 1);
    assert.equal(digest.counts.tasks, 1);
    assert.equal(digest.counts.handoffs, 1);
    assert.equal(digest.counts.assets, 1);
    assert.ok(!digest.session.title.includes(fakePat));
    assert.match(digest.markdown, /# Session Digest: sess-01/u);

    const briefing = buildRampUpBriefing({ sessionId: 'sess-01', state: sampleState, localEvents: readOk.events });
    assert.equal(briefing.openTasks.length, 1);
    assert.equal(briefing.pendingHandoffs.length, 1);
    assert.equal(briefing.activeLeases.length, 1);
    assert.ok(briefing.nextActions.some(a => a.includes('ho-1')));

    const log = prepareActivityLog({ state: sampleState, sinceIso: '2026-12-23T00:00:00Z' });
    assert.equal(log.fleetSummary.onlineMachines, 1);
    assert.equal(log.sessions.length, 1);
    assert.equal(log.tasks.length, 1);
  });

  test('collectQuotaSnapshot preserves unavailable vs zero semantics across static, file, HTTP, and Gateway usage', async () => {
    // Empty config + no session usage reports unavailable (never 0).
    const emptySnap = await collectQuotaSnapshot({ providers: [], state: { sessions: [] } });
    assert.equal(emptySnap.status, 'unavailable');
    assert.equal(emptySnap.gatewayUsage.status, 'unavailable');
    assert.equal(emptySnap.gatewayUsage.totalRequests, null);

    const quotaFile = join(workDir, 'quota.json');
    writeFileSync(quotaFile, JSON.stringify({ used: 40, limit: 200, unit: 'credits', resetAt: '2027-01-01T00:00:00Z' }));

    const authHeadersSeen = [];
    const snap = await collectQuotaSnapshot({
      providers: [
        { id: 'local-file', kind: 'file', path: quotaFile, unit: 'credits' },
        { id: 'missing-file', kind: 'file', path: join(workDir, 'nope.json'), unit: 'credits' },
        { id: 'remote-ok', kind: 'http', endpoint: 'https://quota.example.org/v1/usage', unit: 'requests', vaultBindingId: 'quota-api' },
        { id: 'remote-down', kind: 'http', endpoint: 'https://down.example.org/v1/usage', unit: 'requests' },
      ],
      state: {
        sessions: [
          { sessionId: 's1', metadata: { usage: { inputTokens: 1200, outputTokens: 300, requests: 4 } } },
          { sessionId: 's2', metadata: { usage: { inputTokens: 800, outputTokens: 200, requests: 2 } } },
        ],
      },
      getAuthHeader: async prov => {
        authHeadersSeen.push(prov.id);
        return { headerName: 'Authorization', headerValue: 'Bearer quota-tok' };
      },
      fetchImpl: async url => {
        if (url.includes('down.example.org')) return { ok: false, status: 503 };
        return { ok: true, async json() { return { used: 150, limit: 500, unit: 'requests' }; } };
      },
    });

    assert.equal(snap.status, 'partial');
    assert.deepEqual(authHeadersSeen, ['remote-ok']);
    const byId = Object.fromEntries(snap.providers.map(p => [p.providerId, p]));
    assert.equal(byId['local-file'].status, 'ok');
    assert.equal(byId['local-file'].remaining, 160);
    assert.equal(byId['local-file'].utilizationPct, 20);
    assert.equal(byId['missing-file'].status, 'unavailable');
    assert.equal(byId['missing-file'].used, null);
    assert.equal(byId['remote-ok'].status, 'ok');
    assert.equal(byId['remote-ok'].remaining, 350);
    assert.equal(byId['remote-down'].status, 'unavailable');
    assert.equal(byId['remote-down'].used, null);
    assert.equal(snap.gatewayUsage.status, 'ok');
    assert.equal(snap.gatewayUsage.sessionsWithUsage, 2);
    assert.equal(snap.gatewayUsage.totalInputTokens, 2000);
    assert.equal(snap.gatewayUsage.totalOutputTokens, 500);
    assert.equal(snap.gatewayUsage.totalRequests, 6);
  });

  test('Chronicle satellite registers on Gateway, serves digest/ramp-up/log/quota over Gateway streams, and drains cleanly', async () => {
    const stateFile = join(workDir, 'gw-chronicle-state.json');
    const verifyAuth = createStaticTokenVerifier({
      'tok-admin': { principal: 'admin-node', roles: ['admin'] },
    });
    const stateStore = createGatewayStateStore({ filePath: stateFile });
    const hub = createGatewayHub({ verifyAuth, stateStore });
    const { port } = await hub.listen(0, '127.0.0.1');

    const satConn = createGatewayConnector({
      machineId: 'chronicle-sat-1',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      getAuth: async () => ({ scheme: 'bearer', token: 'tok-admin' }),
    });
    const cliConn = createGatewayConnector({
      machineId: 'client-1',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      getAuth: async () => ({ scheme: 'bearer', token: 'tok-admin' }),
    });

    const sat = createChronicleSatellite({
      machineId: 'chronicle-sat-1',
      generation: 1,
      connector: satConn,
      quota: {
        providers: [{ id: 'monthly', kind: 'static', unit: 'credits', used: 75, limit: 300 }],
      },
    });
    const client = createChronicleClient({ connector: cliConn, machineId: 'chronicle-sat-1' });
    const stateClient = createGatewayStateClient({ connector: cliConn });

    try {
      await Promise.all([satConn.start(), cliConn.start()]);
      await stateClient.upsertSession({
        sessionId: 'sess-live-1',
        machineId: 'workstation-01',
        status: 'active',
        title: 'Ship Phase 4 satellites',
        activity: 'Running unit tests',
        metadata: { usage: { inputTokens: 500, outputTokens: 120, requests: 3 } },
      });
      await stateClient.createTask({
        title: 'Verify Chronicle digest',
        sessionId: 'sess-live-1',
      });

      await sat.start();
      const st = await client.status();
      assert.equal(st.service, 'chronicle');
      assert.equal(st.stateless, true);

      const digest = await client.digest('sess-live-1');
      assert.equal(digest.session.title, 'Ship Phase 4 satellites');
      assert.match(digest.markdown, /Ship Phase 4 satellites/u);

      const ramp = await client.rampUp({ sessionId: 'sess-live-1' });
      assert.equal(ramp.goal, 'Ship Phase 4 satellites');

      const log = await client.log({ machineId: 'workstation-01' });
      assert.equal(log.sessions.length, 1);

      const quota = await client.quota();
      assert.equal(quota.status, 'ok');
      assert.equal(quota.providers[0].remaining, 225);
      assert.equal(quota.gatewayUsage.totalRequests, 3);

      await sat.drain({ graceMs: 1000 });
      assert.equal(sat.draining, true);
    } finally {
      client.close();
      stateClient.close();
      await sat.drain({ graceMs: 500 });
      await Promise.all([satConn.close(), cliConn.close()]);
      await hub.close();
    }
  });
});
