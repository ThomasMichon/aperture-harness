import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { evaluateFleetPromotionGate } from '../modules/gantry/maintenance.mjs';
import {
  buildTelemetryPodRunArgs, buildTelemetryPodSpec, computeTelemetryPodConfigHash,
  DEFAULT_VICTORIA_LOGS_PLUGIN, writeTelemetryPodProvisioningFiles,
} from '../modules/gantry/telemetry-pod.mjs';
import { runTelemetryCli } from '../modules/telemetry/cli.mjs';
import { listLocalSegments, recordLocalTelemetry, updateTelemetryConfig } from '../modules/telemetry/journal.mjs';
import {
  encodeOtlpLogsBatch, encodeOtlpMetricsBatch, encodeVictoriaLogsJsonl,
  encodeVictoriaMetricsJsonl, evaluateCandidateTelemetryHealth, shipJournalBackfill,
} from '../modules/telemetry/otlp.mjs';

const tempDirs = [];
function makeTmp(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe('Phase 6.2 Gateway OTLP Telemetry Pod & stable-squawk health integration', () => {
  after(() => {
    for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
  });

  test('encoders validate explicit/implicit metric labels and export full release digest/generation for VictoriaLogs JSONL & OTLP', () => {
    const metricBatch = encodeOtlpMetricsBatch([{
      kind: 'metric',
      ts: '2026-12-28T12:00:00.000Z',
      component: 'gateway',
      metricName: 'connector_rss_mib',
      metricType: 'gauge',
      value: 42.5,
      labels: { track: 'current', sessionId: 'must-strip-high-card' },
      release: { track: 'current', revision: 'sha-abc' },
    }], { machineId: 'box-1', writerId: 'w-1' });

    assert.equal(metricBatch.resourceMetrics.length, 1);
    const pt = metricBatch.resourceMetrics[0].scopeMetrics[0].metrics[0].gauge.dataPoints[0];
    const keys = pt.attributes.map(a => a.key);
    assert.ok(keys.includes('track'));
    assert.ok(keys.includes('component'));
    assert.ok(!keys.includes('sessionId'), 'High-cardinality IDs must never appear in metric labels');

    // Dynamic/high-cardinality implicit component/track labels are validated and dropped rather than creating unbounded series.
    const unsafeVm = encodeVictoriaMetricsJsonl([{
      kind: 'metric',
      ts: '2026-12-28T12:00:00.000Z',
      component: 'session-12345678-1234-1234-1234-1234567890ab',
      metricName: 'rss_mib',
      value: 10,
      release: { track: 'unbounded-track-uuid-1234567890' },
    }], { machineId: 'box-1', writerId: 'w-1' });
    const parsedUnsafe = JSON.parse(unsafeVm.trim());
    assert.equal(parsedUnsafe.metric.component, undefined);
    assert.equal(parsedUnsafe.metric.track, undefined);

    const logEvent = {
      kind: 'event',
      recordId: 'ev-1',
      ts: '2026-12-28T12:01:00.000Z',
      component: 'switchframe',
      producer: 'cli',
      severity: 'error',
      outcome: 'rolled-back',
      failureCode: 'healthz-timeout',
      eventType: 'update.rollback',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-abc', digest: 'sha256:deadbeef', generation: 42 },
      attrs: { sessionId: 'ses-high-card-ok-in-logs', threadId: 'thr-9' },
    };

    const vlJsonl = encodeVictoriaLogsJsonl([logEvent], { machineId: 'box-1', writerId: 'w-1' });
    const parsedVl = JSON.parse(vlJsonl.trim());
    assert.equal(parsedVl._msg, 'switchframe:update.rollback');
    assert.equal(parsedVl['release.digest'], 'sha256:deadbeef');
    assert.equal(parsedVl['release.generation'], 42);
    assert.equal(parsedVl['attr.sessionId'], 'ses-high-card-ok-in-logs');

    const logBatch = encodeOtlpLogsBatch([logEvent], { machineId: 'box-1', writerId: 'w-1' });
    const lr = logBatch.resourceLogs[0].scopeLogs[0].logRecords[0];
    assert.equal(lr.severityNumber, 17);
    assert.ok(lr.attributes.some(a => a.key === 'release.digest' && a.value.stringValue === 'sha256:deadbeef'));
    assert.ok(lr.attributes.some(a => a.key === 'release.generation' && a.value.intValue === '42'));
  });

  test('crash-safe shipper uses VictoriaLogs JSONL, enforces retention, persists gaps/loss deltas, and flags oversized records', async () => {
    const stateDir = makeTmp('otlp-ship-');
    const nowMs = Date.parse('2026-12-28T14:00:00.000Z');
    recordLocalTelemetry({
      kind: 'metric', ts: new Date(nowMs).toISOString(), component: 'gateway',
      metricName: 'active_streams', value: 3, labels: { track: 'current' },
    }, { stateDir, nowMs });
    recordLocalTelemetry({
      kind: 'event', ts: new Date(nowMs + 1000).toISOString(), component: 'gantry',
      eventType: 'maintain.ok', outcome: 'ok', release: { suite: 'aperture-harness', track: 'current', revision: 'sha-1' },
    }, { stateDir, nowMs: nowMs + 1000 });

    let failLogsOnce = true;
    const receivedMetrics = [];
    const receivedLogs = [];
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      if (req.url === '/api/v1/import') {
        receivedMetrics.push(rawBody.trim().split('\n').map(l => JSON.parse(l)));
        res.writeHead(204); res.end();
      } else if (req.url === '/insert/jsonline') {
        if (failLogsOnce) {
          failLogsOnce = false;
          res.writeHead(503); res.end('unavailable');
          return;
        }
        receivedLogs.push(rawBody.trim().split('\n').map(l => JSON.parse(l)));
        res.writeHead(204); res.end();
      } else {
        res.writeHead(404); res.end();
      }
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${server.address().port}`;

    try {
      // Oversized first record > maxBytes returns explicit budget error instead of silent nothing-new!
      const tiny = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/insert/jsonline`,
        maxBytes: 16,
        nowMs,
      });
      assert.equal(tiny.shipped, false);
      assert.equal(tiny.reason, 'record-exceeds-max-bytes');

      // First full attempt fails on /insert/jsonline 503 -> cursor MUST NOT advance.
      await assert.rejects(() => shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/insert/jsonline`,
        nowMs,
      }), /HTTP 503/u);

      // Retry succeeds -> already-acknowledged metrics are NOT resent (zero duplicates), logs succeed and commit!
      const s2 = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/insert/jsonline`,
        nowMs: nowMs + 2000,
      });
      assert.equal(s2.shipped, true);
      assert.equal(s2.metricCount, 0, 'Already-acknowledged metrics must not be duplicated on logs retry');
      assert.equal(receivedMetrics.length, 1);
      assert.equal(s2.logCount, 1);
      assert.equal(receivedLogs.length, 1);
      assert.equal(receivedLogs[0][0]._msg, 'gantry:maintain.ok');

      // Inject corrupt line into active segment: gap is persisted atomically and still exposed on the next call!
      const segFile = listLocalSegments(stateDir)[0].fullPath;
      writeFileSync(segFile, `${readFileSync(segFile, 'utf8')}{broken-json\n`, 'utf8');
      const sBad1 = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/insert/jsonline`,
        nowMs: nowMs + 3000,
      });
      assert.ok(sBad1.gaps.length >= 1, 'Invalid record gap must be reported');

      const sBad2 = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/insert/jsonline`,
        nowMs: nowMs + 4000,
      });
      assert.ok(sBad2.gaps.length >= 1, 'Persisted gap evidence must remain visible on subsequent calls');

      // CLI `telemetry ship` entrypoint works end-to-end.
      const cliOut = [];
      const code = await runTelemetryCli([
        'ship', '--state-dir', stateDir, '--machine-id', 'box-1',
        '--metrics-url', `${base}/api/v1/import`, '--logs-url', `${base}/insert/jsonline`,
      ], { stdout: { write: s => cliOut.push(s) } });
      assert.equal(code, 0);
      assert.equal(JSON.parse(cliOut.join('')).ok, true);

      // Opt-out disables shipping immediately without contacting endpoints.
      updateTelemetryConfig(stateDir, { enabled: false });
      const sOff = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/insert/jsonline`,
        nowMs: nowMs + 5000,
      });
      assert.equal(sOff.shipped, false);
      assert.equal(sOff.reason, 'telemetry-disabled');
    } finally {
      await new Promise(r => server.close(r));
    }
  });

  test('candidate telemetry health requires exact track, trusted pilot metadata, live provenance, and integrates into evaluateFleetPromotionGate', () => {
    const nowMs = Date.parse('2026-12-28T15:00:00.000Z');
    const freshTs = new Date(nowMs - 60_000).toISOString();
    const trustedPilots = new Set(['inst-pilot-1']);

    // Missing release.track MUST NOT satisfy track='current'.
    const missingTrack = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: freshTs, _authenticatedSender: 'inst-pilot-1', provenance: 'gateway-live',
      component: 'gantry', severity: 'info', outcome: 'ok', eventType: 'update.verified',
      release: { suite: 'aperture-harness', revision: 'sha-cand', digest: 'sha256:cand' },
    }], { candidateRevision: 'sha-cand', candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand', track: 'current', minPilots: 1, trustedPilots, nowMs });
    assert.equal(missingTrack.eligibleForStable, false);

    // Producer-supplied installationId without authenticated transport sender MUST NOT authorize promotion!
    const spoofedPayloadId = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: freshTs, installationId: 'inst-pilot-1', provenance: 'gateway-live',
      component: 'gantry', severity: 'info', outcome: 'ok', eventType: 'update.verified',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand', digest: 'sha256:cand' },
    }], { candidateRevision: 'sha-cand', candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand', track: 'current', minPilots: 1, trustedPilots, nowMs });
    assert.equal(spoofedPayloadId.eligibleForStable, false);

    // Archive-only provenance or mismatched artifact digest MUST NOT authorize promotion.
    const archiveOnly = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: freshTs, _authenticatedSender: 'inst-pilot-1', provenance: 'archive',
      component: 'gantry', severity: 'info', outcome: 'ok', eventType: 'update.verified',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand', digest: 'sha256:cand' },
    }], { candidateRevision: 'sha-cand', candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand', track: 'current', minPilots: 1, trustedPilots, nowMs });
    assert.equal(archiveOnly.eligibleForStable, false);

    const wrongDigest = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: freshTs, _authenticatedSender: 'inst-pilot-1', provenance: 'gateway-live',
      component: 'gantry', severity: 'info', outcome: 'ok', eventType: 'update.verified',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand', digest: 'sha256:other' },
    }], { candidateRevision: 'sha-cand', candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand', track: 'current', minPilots: 1, trustedPilots, nowMs });
    assert.equal(wrongDigest.eligibleForStable, false);

    // Fresh live readiness from authenticated sender matching exact suite/digest/revision/track passes cleanly.
    const liveOkRecord = {
      kind: 'event', ts: freshTs, _authenticatedSender: 'inst-pilot-1', provenance: 'gateway-live',
      component: 'gantry', severity: 'info', outcome: 'ok', eventType: 'update.verified',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand', digest: 'sha256:cand' },
    };
    const healthy = evaluateCandidateTelemetryHealth([liveOkRecord], {
      candidateRevision: 'sha-cand', candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand', track: 'current', minPilots: 1, trustedPilots, nowMs,
    });
    assert.equal(healthy.verdict, 'healthy');
    assert.equal(healthy.eligibleForStable, true);

    // Failures outside the declared observation window (`sinceMs`) do not indefinitely block fresh healthy readiness.
    const oldFailure = {
      kind: 'event', ts: new Date(nowMs - 7_200_000).toISOString(), _authenticatedSender: 'inst-pilot-1', provenance: 'gateway-live',
      component: 'switchframe', severity: 'error', outcome: 'rolled-back', failureCode: 'old-err', eventType: 'update.rollback',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand', digest: 'sha256:cand' },
    };
    const windowed = evaluateCandidateTelemetryHealth([oldFailure, liveOkRecord], {
      candidateRevision: 'sha-cand', candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand',
      track: 'current', minPilots: 1, trustedPilots, nowMs, sinceMs: nowMs - 3_600_000,
    });
    assert.equal(windowed.verdict, 'healthy');

    // Production promotion gate (`evaluateFleetPromotionGate`) integrates normalized candidateCommit + telemetryEvidence.
    const syncRoot = makeTmp('fleet-sync-');
    mkdirSync(join(syncRoot, 'machines'), { recursive: true });
    const gatePass = evaluateFleetPromotionGate({
      syncRoot,
      candidateCommit: ' SHA-CAND ',
      telemetryEvidence: {
        records: [liveOkRecord], trustedPilots, track: 'current', minPilots: 1,
        candidateSuite: 'aperture-harness', candidateDigest: 'sha256:cand',
      },
      nowMs,
    });
    assert.equal(gatePass.ok, true);
    assert.equal(gatePass.telemetryHealth.verdict, 'healthy');

    const gateBlock = evaluateFleetPromotionGate({
      syncRoot,
      candidateCommit: 'sha-cand',
      telemetryEvidence: {
        records: [
          liveOkRecord,
          {
            kind: 'event', ts: freshTs, _authenticatedSender: 'inst-pilot-1', provenance: 'gateway-live',
            component: 'switchframe', severity: 'error', outcome: 'rolled-back',
            failureCode: 'service-unhealthy', eventType: 'update.rollback',
            release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand', digest: 'sha256:cand' },
          },
        ],
        trustedPilots,
        track: 'current',
        minPilots: 1,
        candidateSuite: 'aperture-harness',
        candidateDigest: 'sha256:cand',
      },
      nowMs,
    });
    assert.equal(gateBlock.ok, false);
    assert.equal(gateBlock.telemetryHealth.verdict, 'squawking');
    assert.equal(gateBlock.blocking[0].code, 'service-unhealthy');

    // When BOTH resolvePilotId and trustedPilots are provided, pilots outside trustedPilots MUST NOT count!
    const untrustedCohort = evaluateCandidateTelemetryHealth([liveOkRecord], {
      candidateRevision: 'sha-cand',
      track: 'current',
      minPilots: 1,
      trustedPilots: ['inst-pilot-1'],
      resolvePilotId: () => 'inst-outside-cohort',
      nowMs,
    });
    assert.equal(untrustedCohort.eligibleForStable, false);
    assert.equal(untrustedCohort.pilotCount, 0);
  });

  test('Gantry Telemetry Pod spec pins plugin 0.13.0, brackets IPv6, rejects host networking, materializes datasources YAML, and runs via CLI', () => {
    const tmp = makeTmp('pod-prov-');
    const dsPath = join(tmp, 'datasources', 'aperture.yaml');
    assert.throws(() => buildTelemetryPodSpec({ network: 'host' }), /forbidden/iu);
    assert.throws(() => buildTelemetryPodSpec({ network: 'container:other' }), /forbidden/iu);
    const spec = buildTelemetryPodSpec({
      namespace: 'home',
      grafanaDatasourcesFile: '/tmp/aperture-ds.yaml',
    });
    assert.ok(spec.containers.victoriaMetrics.dataDir.includes('/home/'));
    assert.equal(spec.containers.victoriaMetrics.publishPort, false);
    assert.equal(spec.containers.victoriaLogs.publishPort, false);
    assert.equal(spec.endpoints.logsImport, 'http://aperture-vl-home:9428/insert/jsonline');
    assert.equal(spec.containers.grafana.env.GF_INSTALL_PLUGINS, DEFAULT_VICTORIA_LOGS_PLUGIN);
    assert.ok(DEFAULT_VICTORIA_LOGS_PLUGIN.includes('0.13.0'));
    assert.equal(spec.containers.grafana.env.GF_SECURITY_ADMIN_PASSWORD, undefined);

    // IPv6 loopback bind host is properly bracketed in URL, standalone `-p`, and podPublishPort!
    const v6Spec = buildTelemetryPodSpec({ namespace: 'home', grafanaBindHost: '::1', podName: 'gw-pod' });
    assert.equal(v6Spec.podPublishPort, '[::1]:3000:3000');
    assert.equal(v6Spec.endpoints.grafanaUi, 'http://[::1]:3000');
    const v6Standalone = buildTelemetryPodSpec({ namespace: 'home', grafanaBindHost: '::1' });
    assert.ok(buildTelemetryPodRunArgs(v6Standalone).grafana.includes('[::1]:3000:3000'));

    // Provisioning helper materializes Grafana datasources YAML to disk.
    const mat = writeTelemetryPodProvisioningFiles({
      ...spec,
      containers: { ...spec.containers, grafana: { ...spec.containers.grafana, datasourcesFile: dsPath } },
    });
    assert.equal(existsSync(mat.datasourcesFile), true);
    assert.ok(readFileSync(mat.datasourcesFile, 'utf8').includes('victoriametrics-logs-datasource'));

    // CLI `telemetry pod-spec` entrypoint returns deterministic hash + spec + runArgs.
    const out = [];
    assert.equal(runTelemetryCli(['pod-spec', '--namespace', 'home'], { stdout: { write: s => out.push(s) } }), 0);
    const parsed = JSON.parse(out.join(''));
    assert.equal(parsed.ok, true);
    assert.equal(parsed.configHash, computeTelemetryPodConfigHash(parsed.spec));
  });
});
