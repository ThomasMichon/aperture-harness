import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { collectSatelliteBuildFiles, deploySatelliteRole } from '../modules/gantry/satellites.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { createGatewayStateClient } from '../modules/gateway/state-client.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { createSearchClient } from '../modules/search/client.mjs';
import { createHttpEmbedder, createSearchEngine, tokenize } from '../modules/search/engine.mjs';
import {
  buildSearchContainerSpec, loadSearchConfig, validateSearchConfig,
} from '../modules/search/protocol.mjs';
import { createSearchSatellite } from '../modules/search/satellite.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPAT_FIXTURES = join(REPO_ROOT, 'fixtures', 'state-compat');

describe('aperture search: stateless hybrid lexical/semantic OCI satellite', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-search-test-'));
  after(() => rmSync(workDir, { recursive: true, force: true }));

  test('protocol, N-1/N+1/v2 compatibility fixtures, HTTPS-only HTTP embedder, container spec, and Gantry packaging', () => {
    const legacy = loadSearchConfig(join(COMPAT_FIXTURES, 'n-minus-1-legacy-search.json'));
    assert.equal(legacy.schemaVersion, 1);
    assert.equal(legacy.machineId, 'search-node-01');
    assert.equal(legacy.corpora.length, 1);
    assert.equal(legacy.embeddings.mode, 'hash-ngram');

    const future = loadSearchConfig(join(COMPAT_FIXTURES, 'n-plus-1-future-search.json'));
    assert.equal(future.futureRankingProfile, 'hybrid-v2');
    assert.equal(future.corpora[0].futureWeight, 1.5);
    assert.equal(future.embeddings.futureQuantization, 'int8');
    assert.equal(future.index.futureTokenizer, 'code-aware-v2');

    assert.throws(
      () => loadSearchConfig(join(COMPAT_FIXTURES, 'breaking-v2-search.json')),
      /Unsupported schemaVersion 2/u,
    );

    // Non-HTTPS HTTP embedding endpoint is strictly rejected (including loopback).
    assert.throws(() => validateSearchConfig({
      schemaVersion: 1,
      machineId: 'search-node-01',
      gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: 't' } },
      embeddings: { mode: 'http', endpoint: 'http://127.0.0.1:8080/v1/embeddings', allowInsecureLoopback: true },
    }), /must use https:\/\//u);

    // Reserved `gateway-state` corpus ID is rejected in config validation.
    assert.throws(() => validateSearchConfig({
      schemaVersion: 1,
      machineId: 'search-node-01',
      gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: 't' } },
      corpora: [{ id: 'gateway-state', containerPath: '/corpora/spoof' }],
    }), /reserved for Gateway central state/u);

    // Malformed allowlists (e.g. a bare string instead of an array) are rejected instead of falling back to open access.
    assert.throws(() => validateSearchConfig({
      schemaVersion: 1,
      machineId: 'search-node-01',
      gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: 't' } },
      policy: { allowedPrincipals: 'alice' },
    }), /policy\.allowedPrincipals must be an array/u);

    const spec = buildSearchContainerSpec({
      hostConfigDir: '/srv/search-cfg',
      hostTokenDir: '/srv/search-auth',
      corpora: [{ source: '/srv/repos/docs', target: '/corpora/docs' }],
    });
    assert.equal(spec.readOnly, true);
    assert.equal(spec.userns, 'keep-id');
    assert.ok(spec.mounts.every(m => m.readOnly === true), 'All Search mounts must be read-only');
    assert.equal(spec.labels['aperture.satellite'], 'search');

    const buildFiles = collectSatelliteBuildFiles('search');
    assert.ok(buildFiles['Containerfile']);
    assert.ok(buildFiles['modules/search/satellite.mjs']);
    assert.ok(buildFiles['modules/search/engine.mjs']);
    assert.ok(buildFiles['modules/state-contract.mjs']);

    const dry = deploySatelliteRole({
      driver: { exec() { throw new Error('dryRun must not invoke driver'); } },
      machineSpec: { id: 'node-1', oci: { allowedEngines: ['podman'] } },
      roleSpec: {
        kind: 'search',
        mounts: [{ source: '/srv/docs', target: '/corpora/docs', readOnly: false }],
        config: {
          schemaVersion: 1,
          machineId: 'search-node-01',
          gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: '/run/aperture-search-auth/gateway.token' } },
        },
      },
      namespace: 'demo',
      dryRun: true,
    });
    assert.equal(dry.event, 'dry-run');
    assert.equal(dry.containerName, 'aperture-search-demo');

    // HTTP embedding mode leaves dimensions null unless explicitly configured and round-trips cleanly through re-validation.
    const httpCfg = validateSearchConfig({
      schemaVersion: 1,
      machineId: 'search-node-01',
      gateway: { endpoints: ['wss://gw.example.org/gw'], auth: { kind: 'token-file', tokenFile: 't' } },
      embeddings: { mode: 'http', endpoint: 'https://embeddings.example.org/v1/embeddings' },
    });
    assert.equal(httpCfg.embeddings.dimensions, null);
    assert.equal(validateSearchConfig(httpCfg).embeddings.dimensions, null);
  });

  test('hybrid BM25 + semantic engine tokenizes code identifiers, guards symlinks/binaries, and supports search/similar/clusters', async () => {
    assert.ok(tokenize('reconcileGatewayState_v2').includes('reconcile'));
    assert.ok(tokenize('reconcileGatewayState_v2').includes('gateway'));

    const corpusDir = join(workDir, 'corpus-a');
    const outsideDir = join(workDir, 'outside-secret');
    mkdirSync(join(corpusDir, 'src'), { recursive: true });
    mkdirSync(join(corpusDir, 'node_modules', 'pkg'), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    writeFileSync(join(corpusDir, 'src', 'auth-broker.mjs'), 'export function acquireShortLivedToken(binding) {\n  return verifyAudienceScope(binding);\n}\n');
    writeFileSync(join(corpusDir, 'src', 'vault-policy.mjs'), 'export function evaluateAccessPolicy(binding, url) {\n  return checkHttpsAudienceScope(binding, url);\n}\n');
    writeFileSync(join(corpusDir, 'src', 'podman-runner.mjs'), 'export function deployRootlessContainer(imageDigest) {\n  return startReadOnlyPodman(imageDigest);\n}\n');
    writeFileSync(join(corpusDir, 'src', 'binary.bin'), Buffer.from([0x00, 0x01, 0x02, 0x61, 0x62]));
    writeFileSync(join(corpusDir, 'node_modules', 'pkg', 'ignored.js'), 'export const ignoredToken = "never-indexed";\n');
    writeFileSync(join(outsideDir, 'escape.txt'), 'secretEscapeMarker should never be indexed\n');

    // Attempt symlink escape outside corpus root (best-effort on platforms allowing file symlinks without elevation).
    try { symlinkSync(join(outsideDir, 'escape.txt'), join(corpusDir, 'src', 'escape-link.txt')); } catch {}

    const engine = createSearchEngine({ embeddingMode: 'hash-ngram', embeddingDimensions: 128 });
    const stats = await engine.indexDirectoryCorpus({ id: 'docs', containerPath: corpusDir });
    assert.equal(stats.available, true);
    assert.equal(stats.fileCount, 3, 'Must skip binary file, node_modules, and symlink escape');

    const escapeRes = await engine.search({ query: 'secretEscapeMarker', mode: 'lexical' });
    assert.equal(escapeRes.hits.length, 0);
    const escapeHybrid = await engine.search({ query: 'secretEscapeMarker', mode: 'hybrid' });
    assert.ok(escapeHybrid.hits.every(h => !h.path.includes('escape')), 'Escaped symlink target must never appear in hits');

    const hybridRes = await engine.search({ query: 'acquire short lived token audience scope', mode: 'hybrid', limit: 3 });
    assert.ok(hybridRes.hits.length >= 2);
    assert.equal(hybridRes.hits[0].path, 'src/auth-broker.mjs');
    assert.ok(hybridRes.hits[0].lexicalScore > 0);
    assert.ok(hybridRes.hits[0].semanticScore > 0);

    const lexOnly = await engine.search({ query: 'deployRootlessContainer', mode: 'lexical' });
    assert.equal(lexOnly.hits[0].path, 'src/podman-runner.mjs');

    const sim = engine.similar({ docId: hybridRes.hits[0].docId, limit: 2 });
    assert.ok(sim.hits.length >= 1);
    assert.equal(sim.hits[0].path, 'src/vault-policy.mjs', 'Nearest neighbor to auth-broker must be vault-policy');

    const cl = engine.clusters({ corpusId: 'docs', similarityThreshold: 0.25 });
    assert.equal(cl.totalDocs, 3);
    assert.ok(cl.clusters.length >= 1);
    assert.ok(cl.clusters[0].topTerms.length > 0);
  });

  test('pluggable HTTP embedder rejects redirects, batches inputs, injects auth header, and preserves index on failure', async () => {
    const calls = [];
    const embedder = createHttpEmbedder({
      endpoint: 'https://embeddings.example.org/v1/embeddings',
      model: 'text-embed-test',
      dimensions: 4,
      maxBatchItems: 2,
      getAuthHeader: async () => ({ headerName: 'Authorization', headerValue: 'Bearer short-lived-token' }),
      fetchImpl: async (url, init) => {
        calls.push({ url, headers: init.headers, redirect: init.redirect, body: JSON.parse(init.body) });
        const inputs = JSON.parse(init.body).input;
        return {
          ok: true,
          async json() {
            return {
              data: inputs.map((_, i) => ({ embedding: i === 0 ? [3, 4, 0, 0] : [0, 0, 1, 0] })),
            };
          },
        };
      },
    });
    const vecs = await embedder(['hello', 'world', 'third']);
    assert.equal(calls.length, 2, '3 inputs with maxBatchItems=2 must produce 2 batches');
    assert.equal(calls[0].redirect, 'error');
    assert.equal(calls[0].headers.Authorization, 'Bearer short-lived-token');
    assert.equal(calls[0].body.model, 'text-embed-test');
    assert.equal(vecs.length, 3);
    assert.ok(Math.abs(vecs[0][0] - 0.6) < 1e-5 && Math.abs(vecs[0][1] - 0.8) < 1e-5);

    // Out-of-order OpenAI `index` rows are reordered cleanly; upstream error bodies are never echoed.
    const indexedEmbedder = createHttpEmbedder({
      endpoint: 'https://embeddings.example.org/v1/embeddings',
      dimensions: 2,
      fetchImpl: async () => ({
        ok: true,
        async json() {
          return { data: [{ index: 1, embedding: [0, 1] }, { index: 0, embedding: [1, 0] }] };
        },
      }),
    });
    const reordered = await indexedEmbedder(['first', 'second']);
    assert.equal(reordered[0][0], 1);
    assert.equal(reordered[1][1], 1);

    let cancelled = false;
    const errEmbedder = createHttpEmbedder({
      endpoint: 'https://embeddings.example.org/v1/embeddings',
      fetchImpl: async () => ({
        ok: false,
        status: 502,
        body: { cancel: async () => { cancelled = true; } },
        async text() { return 'PRIVATE_CORPUS_ECHO'; },
      }),
    });
    await assert.rejects(() => errEmbedder(['secret']), err => {
      assert.match(err.message, /Embedding HTTP 502/u);
      assert.ok(!err.message.includes('PRIVATE_CORPUS_ECHO'));
      return true;
    });
    assert.equal(cancelled, true);

    // Factory enforces HTTPS directly even for programmatic callers bypassing config validation.
    assert.throws(
      () => createHttpEmbedder({ endpoint: 'http://embeddings.example.org/v1/embeddings', fetchImpl: async () => ({ ok: true }) }),
      /must use https:\/\//u,
    );

    const badEmbedder = createHttpEmbedder({
      endpoint: 'https://embeddings.example.org/v1/embeddings',
      dimensions: 8,
      fetchImpl: async () => ({ ok: true, async json() { return { data: [{ embedding: [1, 2] }] }; } }),
    });
    await assert.rejects(() => badEmbedder(['x']), /dimension mismatch/u);

    // Atomic index swap: failed re-embedding keeps previously searchable corpus intact.
    let shouldFail = false;
    const atomicEngine = createSearchEngine({
      embeddingMode: 'http',
      embeddingDimensions: 2,
      embedder: async texts => {
        if (shouldFail) throw new Error('upstream embedding outage');
        return texts.map(() => new Float32Array([1, 0]));
      },
    });
    await atomicEngine.upsertDocuments('c1', [{ path: 'a.md', text: 'retained searchable document' }]);
    shouldFail = true;
    await assert.rejects(() => atomicEngine.upsertDocuments('c1', [{ path: 'b.md', text: 'replacement' }]), /outage/u);
    const stillThere = await atomicEngine.search({ query: 'retained searchable', mode: 'lexical' });
    assert.equal(stillThere.hits.length, 1);
    assert.equal(stillThere.hits[0].path, 'a.md');
    // Hybrid search falls back to BM25 while embedder is down; explicit semantic mode still surfaces the error.
    const hybridFallback = await atomicEngine.search({ query: 'retained searchable', mode: 'hybrid' });
    assert.equal(hybridFallback.effectiveMode, 'lexical');
    assert.equal(hybridFallback.semanticFallback, true);
    assert.equal(hybridFallback.hits.length, 1);
    await assert.rejects(() => atomicEngine.search({ query: 'retained searchable', mode: 'semantic' }), /outage/u);

    // Search client refuses older Gateway Hubs that do not advertise providerAuthEnforced.
    const legacyClient = createSearchClient({
      connector: {
        async openStream() {
          return { stream: { write() {}, onData() {}, onClose() {}, end() {} }, meta: { op: 'open-ok' } };
        },
      },
    });
    await assert.rejects(() => legacyClient.status(), /does not advertise provider authorization enforcement/u);
    legacyClient.close();
  });

  test('Search satellite registers on Gateway, indexes corpora + Gateway state, enforces admin reindex, and drains cleanly', async () => {
    const stateFile = join(workDir, 'gw-search-state.json');
    const corpusDir = join(workDir, 'live-corpus');
    mkdirSync(corpusDir, { recursive: true });
    writeFileSync(join(corpusDir, 'guide.md'), '# Gateway State Hub\nTracks fleet assets, tasks, sessions, and handoffs centrally.\n');

    const verifyAuth = createStaticTokenVerifier({
      'tok-admin': { principal: 'admin-node', roles: ['admin'] },
      'tok-reader': { principal: 'reader-node', roles: ['user'] },
    });
    const stateStore = createGatewayStateStore({ filePath: stateFile });
    const hub = createGatewayHub({
      verifyAuth,
      stateStore,
    });
    const { port } = await hub.listen(0, '127.0.0.1');

    const satConn = createGatewayConnector({
      machineId: 'search-sat-1',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      getAuth: async () => ({ scheme: 'bearer', token: 'tok-admin' }),
    });
    const adminConn = createGatewayConnector({
      machineId: 'client-admin',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      getAuth: async () => ({ scheme: 'bearer', token: 'tok-admin' }),
    });
    const userConn = createGatewayConnector({
      machineId: 'client-reader',
      endpoints: [`ws://127.0.0.1:${port}/gw`],
      getAuth: async () => ({ scheme: 'bearer', token: 'tok-reader' }),
    });

    const sat = createSearchSatellite({
      machineId: 'search-sat-1',
      generation: 1,
      connector: satConn,
      corpora: [{ id: 'guides', containerPath: corpusDir }],
      includeGatewayState: true,
      embeddings: { mode: 'hash-ngram', dimensions: 64 },
    });
    const adminClient = createSearchClient({ connector: adminConn, machineId: 'search-sat-1' });
    const userClient = createSearchClient({ connector: userConn, machineId: 'search-sat-1' });
    const stateClient = createGatewayStateClient({ connector: adminConn });

    try {
      await Promise.all([satConn.start(), adminConn.start(), userConn.start()]);
      await stateClient.upsertAsset({
        machineId: 'workstation-01',
        kind: 'worktree',
        path: '/src/demo-repo',
        repo: 'example/demo-repo',
        branch: 'feat/hybrid-search',
      });
      await stateClient.createTask({
        title: 'Investigate search ranking calibration',
        payload: { description: 'Check BM25 and cosine RRF weights.', prompt: 'Verify quantumRrfCalibrator knob.' },
        requiredCapabilities: ['search'],
      });
      await stateClient.createHandoff({
        title: 'Handoff baton for rollout',
        sourceMachineId: 'workstation-01',
        sourceSessionId: 'sess-alpha',
        payload: { summary: 'Cutover checklist zebraMarker ready.', nextSteps: 'Monitor receipts.' },
      });

      await sat.start();
      assert.equal(sat.registered, true, 'registered getter must reflect live registrationId');
      assert.ok(sat.registrationId, 'registrationId must be populated after start()');

      const st = await adminClient.status();
      assert.equal(st.service, 'search');
      assert.equal(st.stateless, true);
      assert.equal(st.registered, true);
      assert.ok(st.registrationId);

      // Non-admin caller cannot trigger mutating reindex or query Gateway central state directly.
      await assert.rejects(() => userClient.reindex(), /requires an admin principal/u);
      await assert.rejects(() => userClient.search('zebraMarker', { corpusIds: ['gateway-state'] }), /not authorized to query Gateway central state/u);

      // Admin reindex pulls both mounted corpus and live Gateway state (including task payload & handoff title/summary)!
      const reidx = await adminClient.reindex({ includeGateway: true });
      assert.ok(reidx.status.totalDocs >= 4);

      const fileHit = await userClient.search('Gateway State Hub', { corpusIds: ['guides'] });
      assert.equal(fileHit.hits[0].path, 'guide.md');

      // Untrusted non-admin principal is refused provider registration for `search` at Gateway Hub!
      await assert.rejects(
        () => userConn.registerProvider({ service: 'search', role: 'provider', generation: 99, onStream() {} }),
        /not authorized to register provider/u,
      );

      // Non-admin status & search counts stay strictly scoped to visible corpora (never leaking Gateway doc counts).
      const userStatus = await userClient.status();
      assert.equal(userStatus.totalDocs, 1, 'Non-admin status must count only visible corpora');
      assert.ok(userStatus.corpora.every(c => c.corpusId !== 'gateway-state'));
      // Non-admin default search must never leak Gateway central state records.
      const userDefaultHit = await userClient.search('quantumRrfCalibrator', { mode: 'lexical' });
      assert.equal(userDefaultHit.hits.length, 0);
      assert.equal(userDefaultHit.totalIndexedDocs, 1);

      // Admin finds task payload term (not in title) and handoff payload.summary!
      const payloadHit = await adminClient.search('quantumRrfCalibrator', { corpusIds: ['gateway-state'], mode: 'lexical' });
      assert.equal(payloadHit.hits.length, 1);
      assert.equal(payloadHit.hits[0].metadata.entityKind, 'task');

      const handoffHit = await adminClient.search('zebraMarker', { corpusIds: ['gateway-state'], mode: 'lexical' });
      assert.equal(handoffHit.hits.length, 1);
      assert.equal(handoffHit.hits[0].metadata.entityKind, 'handoff');

      await sat.drain({ graceMs: 1000 });
      assert.equal(sat.draining, true);
      assert.equal(sat.registered, false);
    } finally {
      adminClient.close();
      userClient.close();
      stateClient.close();
      await sat.drain({ graceMs: 500 });
      await Promise.all([satConn.close(), adminConn.close(), userConn.close()]);
      await hub.close();
    }
  });
});
