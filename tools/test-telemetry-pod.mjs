import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import {
  buildTelemetryPodRunArgs, buildTelemetryPodSpec, computeTelemetryPodConfigHash,
} from '../modules/gantry/telemetry-pod.mjs';
import { recordLocalTelemetry, updateTelemetryConfig } from '../modules/telemetry/journal.mjs';
import {
  encodeOtlpLogsBatch, encodeOtlpMetricsBatch, encodeVictoriaMetricsJsonl,
  evaluateCandidateTelemetryHealth, shipJournalBackfill,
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

  test('OTLP encoders emit low-cardinality metric labels and structured event attributes cleanly', () => {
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
    assert.ok(!keys.includes('sessionId'), 'High-cardinality IDs must never appear in OTLP metric labels');

    const logBatch = encodeOtlpLogsBatch([{
      kind: 'event',
      recordId: 'ev-1',
      ts: '2026-12-28T12:01:00.000Z',
      component: 'switchframe',
      producer: 'cli',
      severity: 'error',
      outcome: 'rolled-back',
      failureCode: 'healthz-timeout',
      eventType: 'update.rollback',
      release: { suite: 'aperture-harness', track: 'current', revision: 'sha-abc' },
      attrs: { sessionId: 'ses-high-card-ok-in-logs', threadId: 'thr-9' },
    }], { machineId: 'box-1', writerId: 'w-1' });

    assert.equal(logBatch.resourceLogs.length, 1);
    const lr = logBatch.resourceLogs[0].scopeLogs[0].logRecords[0];
    assert.equal(lr.severityNumber, 17);
    assert.ok(lr.attributes.some(a => a.key === 'attr.sessionId' && a.value.stringValue === 'ses-high-card-ok-in-logs'));
  });

  test('crash-safe OTLP shipper backfills local journal over HTTP and commits cursor only after 2xx ACK', async () => {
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
      } else if (req.url === '/v1/logs') {
        if (failLogsOnce) {
          failLogsOnce = false;
          res.writeHead(503); res.end('unavailable');
          return;
        }
        receivedLogs.push(JSON.parse(rawBody));
        res.writeHead(200); res.end('{}');
      } else {
        res.writeHead(404); res.end();
      }
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${server.address().port}`;

    try {
      // First attempt fails on /v1/logs 503 -> cursor MUST NOT advance.
      await assert.rejects(() => shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/v1/logs`,
        nowMs,
      }), /HTTP 503/u);

      // Retry succeeds -> both endpoints receive payloads and cursor advances.
      const s2 = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/v1/logs`,
        nowMs: nowMs + 2000,
      });
      assert.equal(s2.shipped, true);
      assert.equal(s2.metricCount, 1);
      assert.equal(s2.logCount, 1);
      assert.equal(receivedLogs.length, 1);

      // Third call with no new records is a clean no-op (zero duplicate shipping).
      const s3 = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/v1/logs`,
        nowMs: nowMs + 3000,
      });
      assert.equal(s3.shipped, false);
      assert.equal(s3.reason, 'nothing-new');

      // Opt-out disables shipping immediately without contacting endpoints.
      updateTelemetryConfig(stateDir, { enabled: false });
      const sOff = await shipJournalBackfill({
        stateDir,
        machineId: 'box-1',
        metricsEndpoint: `${base}/api/v1/import`,
        logsEndpoint: `${base}/v1/logs`,
        nowMs: nowMs + 4000,
      });
      assert.equal(sOff.shipped, false);
      assert.equal(sOff.reason, 'telemetry-disabled');
    } finally {
      await new Promise(r => server.close(r));
    }
  });

  test('candidate telemetry health evaluator feeds fail-closed stable-squawk verdicts', () => {
    const nowMs = Date.parse('2026-12-28T15:00:00.000Z');
    const freshTs = new Date(nowMs - 60_000).toISOString();
    const staleTs = new Date(nowMs - 48 * 3_600_000).toISOString();

    const empty = evaluateCandidateTelemetryHealth([], { candidateRevision: 'sha-cand', minPilots: 1, nowMs });
    assert.equal(empty.verdict, 'insufficient-evidence');
    assert.equal(empty.eligibleForStable, false);
    assert.equal(empty.squawk.squawking, true);

    // Stale or skipped records do NOT count toward fresh pilot coverage.
    const stale = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: staleTs, machineId: 'box-pilot', component: 'gantry', severity: 'info', outcome: 'ok',
      eventType: 'update.verified', release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand' },
    }], { candidateRevision: 'sha-cand', minPilots: 1, nowMs });
    assert.equal(stale.eligibleForStable, false);

    // Fresh affirmative readiness from distinct authenticated machineId passes when zero gaps exist.
    const healthy = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: freshTs, machineId: 'box-pilot', component: 'gantry', severity: 'info', outcome: 'ok',
      eventType: 'update.verified', release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand' },
    }], { candidateRevision: 'sha-cand', minPilots: 1, nowMs });
    assert.equal(healthy.verdict, 'healthy');
    assert.equal(healthy.eligibleForStable, true);
    assert.equal(healthy.squawk.squawking, false);

    // Evidence gaps fail closed even if a pilot reported ok.
    const gapped = evaluateCandidateTelemetryHealth([{
      kind: 'event', ts: freshTs, machineId: 'box-pilot', component: 'gantry', severity: 'info', outcome: 'ok',
      eventType: 'update.verified', release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand' },
    }], { candidateRevision: 'sha-cand', minPilots: 1, nowMs, gaps: [{ reason: 'corrupt-zip' }] });
    assert.equal(gapped.eligibleForStable, false);
    assert.equal(gapped.verdict, 'insufficient-evidence');

    const squawking = evaluateCandidateTelemetryHealth([
      {
        kind: 'event', ts: freshTs, machineId: 'box-pilot', component: 'gantry', severity: 'info', outcome: 'ok',
        eventType: 'update.verified', release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand' },
      },
      {
        kind: 'event', ts: freshTs, machineId: 'box-pilot', component: 'switchframe', severity: 'error', outcome: 'rolled-back',
        failureCode: 'service-unhealthy', eventType: 'update.rollback',
        release: { suite: 'aperture-harness', track: 'current', revision: 'sha-cand' },
      },
    ], { candidateRevision: 'sha-cand', minPilots: 1, nowMs });
    assert.equal(squawking.verdict, 'squawking');
    assert.equal(squawking.eligibleForStable, false);
    assert.equal(squawking.squawk.squawking, true);
    assert.equal(squawking.squawk.severity, 'block');
    assert.equal(squawking.squawk.reasons[0].code, 'service-unhealthy');
  });

  test('Gantry Telemetry Pod spec enforces 90d VictoriaMetrics, 30d/10GiB VictoriaLogs, and loopback secret-file Grafana', () => {
    const spec = buildTelemetryPodSpec({ namespace: 'home' });
    assert.ok(spec.containers.victoriaMetrics.dataDir.includes('/home/'));
    assert.equal(spec.containers.victoriaMetrics.publishPort, false);
    assert.equal(spec.containers.victoriaLogs.publishPort, false);
    assert.ok(spec.containers.victoriaMetrics.args.includes('-retentionPeriod=90d'));
    assert.ok(spec.containers.victoriaLogs.args.includes('-retentionPeriod=30d'));
    assert.ok(spec.containers.victoriaLogs.args.includes('-retention.maxDiskSpaceUsageBytes=10GiB'));
    assert.equal(spec.containers.grafana.env.GF_AUTH_ANONYMOUS_ENABLED, 'false');
    assert.equal(spec.containers.grafana.env.GF_SECURITY_ADMIN_PASSWORD, undefined, 'Plaintext password env must never exist');
    assert.ok(spec.containers.grafana.env.GF_INSTALL_PLUGINS.includes('victoriametrics-logs-datasource'));
    assert.ok(spec.datasourcesYaml.includes('Aperture VictoriaMetrics'));
    assert.ok(spec.datasourcesYaml.includes('Aperture VictoriaLogs'));

    const hashA = computeTelemetryPodConfigHash(spec);
    assert.equal(hashA, computeTelemetryPodConfigHash(spec));

    const runArgs = buildTelemetryPodRunArgs(spec);
    assert.ok(!runArgs.victoriaMetrics.includes('-p'));
    assert.ok(!runArgs.victoriaLogs.includes('-p'));
    assert.ok(runArgs.grafana.includes('127.0.0.1:3000:3000'));
    assert.ok(runArgs.grafana.some(a => a.includes('/etc/grafana/provisioning/datasources/aperture.yaml:ro')));

    // Pod mode omits container-level -p and exposes podPublishPort on the pod spec.
    const podSpec = buildTelemetryPodSpec({ namespace: 'home', podName: 'gw-pod' });
    assert.equal(podSpec.podPublishPort, '127.0.0.1:3000:3000');
    assert.ok(!buildTelemetryPodRunArgs(podSpec).grafana.includes('-p'));
    assert.throws(() => buildTelemetryPodSpec({ grafanaBindHost: '0.0.0.0' }), /loopback/iu);

    const vmJsonl = encodeVictoriaMetricsJsonl([{
      kind: 'metric', ts: '2026-12-28T12:00:00.000Z', component: 'gateway',
      metricName: 'rss_mib', value: 12.5, labels: { track: 'current', sessionId: 'strip-me' },
    }], { machineId: 'box-1', writerId: 'w-1' });
    const parsedVm = JSON.parse(vmJsonl.trim());
    assert.equal(parsedVm.metric.__name__, 'rss_mib');
    assert.equal(parsedVm.metric.sessionId, undefined);
  });
});
