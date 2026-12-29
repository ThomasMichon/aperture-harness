#!/usr/bin/env node
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolveLocalMachineId, resolveSyncRoot } from '../gantry/maintenance.mjs';
import {
  buildTelemetryPodRunArgs, buildTelemetryPodSpec, computeTelemetryPodConfigHash,
  writeTelemetryPodProvisioningFiles,
} from '../gantry/telemetry-pod.mjs';
import { loadArchiveState, queryArchiveTelemetry, sealTelemetryArchive } from './archive.mjs';
import {
  defaultTelemetryStateDir, ensureWriterIdentity, listLocalSegments, loadJournalState, loadTelemetryConfig,
  normalizeQueryFilter, pruneLocalJournal, queryLocalTelemetry, recordLocalTelemetry, updateTelemetryConfig,
} from './journal.mjs';
import { shipJournalBackfill } from './otlp.mjs';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      let key;
      let val;
      if (eq !== -1) {
        key = body.slice(0, eq);
        val = body.slice(eq + 1);
      } else {
        key = body;
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) val = true;
        else { val = next; i++; }
      }
      flags[key] = val;
    } else {
      positional.push(t);
    }
  }
  return { positional, flags };
}

function parseJsonFlag(raw, name) {
  if (!raw || raw === true) return undefined;
  try {
    return JSON.parse(String(raw));
  } catch (err) {
    throw new Error(`Invalid JSON for --${name}: ${err.message}`);
  }
}

function resolveEffectiveSyncRoot(flags, cfg) {
  if (typeof flags['sync-root'] === 'string' && flags['sync-root'].trim()) {
    return resolve(flags['sync-root'].trim());
  }
  if (cfg.syncRoot) return resolve(cfg.syncRoot);
  try {
    const discovered = resolveSyncRoot({});
    return typeof discovered === 'string' && discovered.trim() ? resolve(discovered.trim()) : null;
  } catch {
    return null;
  }
}

function mergeDedupQueries(localRes, archiveRes, limit) {
  const byId = new Map();
  for (const r of [...(archiveRes?.records || []), ...(localRes?.records || [])]) {
    if (!byId.has(r.recordId)) byId.set(r.recordId, r);
  }
  const all = [...byId.values()].sort((a, b) => a.ts.localeCompare(b.ts));
  const sourceTruncated = Boolean(localRes?.truncated || archiveRes?.truncated);
  const scanIncomplete = Boolean(localRes?.scanIncomplete || archiveRes?.scanIncomplete);
  const truncated = sourceTruncated || scanIncomplete || all.length > limit;
  const records = all.length > limit ? all.slice(all.length - limit) : all;

  // Merge cumulative loss counters per writer (taking max for matching writer, then summing across distinct writers).
  const lossByWriter = {};
  for (const src of [archiveRes?.lossByWriter, localRes?.lossByWriter]) {
    if (!src || typeof src !== 'object') continue;
    for (const [wId, loss] of Object.entries(src)) {
      const prev = lossByWriter[wId] || { droppedCount: 0, evictedSegments: 0 };
      lossByWriter[wId] = {
        droppedCount: Math.max(prev.droppedCount, loss?.droppedCount || 0),
        evictedSegments: Math.max(prev.evictedSegments, loss?.evictedSegments || 0),
      };
    }
  }
  let droppedCount = 0;
  let evictedSegments = 0;
  for (const loss of Object.values(lossByWriter)) {
    droppedCount += loss.droppedCount;
    evictedSegments += loss.evictedSegments;
  }

  return {
    source: 'all',
    matchedCount: all.length,
    matchedCountExact: !sourceTruncated && !scanIncomplete,
    truncated,
    scanIncomplete,
    availableFrom: [localRes?.availableFrom, archiveRes?.availableFrom].filter(Boolean).sort()[0] || null,
    availableTo: [localRes?.availableTo, archiveRes?.availableTo].filter(Boolean).sort().at(-1) || null,
    droppedCount,
    evictedSegments,
    lossByWriter,
    gaps: [...(localRes?.gaps || []), ...(archiveRes?.gaps || [])],
    records,
  };
}

export function runTelemetryCli(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0] || 'help';
  const stateDir = typeof flags['state-dir'] === 'string' ? resolve(flags['state-dir']) : defaultTelemetryStateDir();

  const emit = (obj) => {
    stdout.write(`${JSON.stringify(obj, null, 2)}\n`);
  };

  if (cmd === 'help' || cmd === '--help' || cmd === '-h' || flags.help) {
    stdout.write([
      'Usage: aperture telemetry <status|record|query|seal|config> [options]',
      '',
      'Commands:',
      '  status   Show local journal, writer identity, budgets, and archive cursor state',
      '  record   Admit and append one allowlisted event or metric record locally',
      '  query    Query local journal and/or portable sync-root ZIP archives on demand',
      '  seal     Seal new local records into an immutable ZIP under <syncRoot>/telemetry/<machineId>/<writerId>/',
      '  config   Inspect or update telemetry settings (--enable, --disable, --sync-root)',
      '',
    ].join('\n'));
    return 0;
  }

  if (cmd === 'status') {
    const cfg = loadTelemetryConfig(stateDir);
    pruneLocalJournal(stateDir, { ageOnly: true });
    const identity = ensureWriterIdentity(stateDir);
    const segments = listLocalSegments(stateDir);
    const journalState = loadJournalState(stateDir);
    const archiveState = loadArchiveState(stateDir);
    const syncRoot = resolveEffectiveSyncRoot(flags, cfg);
    emit({
      ok: true,
      enabled: cfg.enabled,
      stateDir,
      writerId: identity.writerId,
      installationId: identity.installationId,
      local: {
        segmentCount: segments.length,
        totalBytes: segments.reduce((sum, s) => sum + s.size, 0),
        budgetBytes: cfg.localBudgetBytes,
        retentionDays: cfg.localRetentionDays,
        droppedCount: journalState.droppedCount || 0,
        evictedSegments: journalState.evictedSegments || 0,
      },
      archive: {
        syncRoot,
        budgetBytes: cfg.archiveBudgetBytes,
        retentionDays: cfg.archiveRetentionDays,
        lastSealedAt: archiveState.lastSealedAt || null,
        lastArchiveName: archiveState.lastArchiveName || null,
      },
    });
    return 0;
  }

  if (cmd === 'config') {
    const patch = {};
    if (flags.enable === true) patch.enabled = true;
    if (flags.disable === true) patch.enabled = false;
    if (typeof flags['sync-root'] === 'string') patch.syncRoot = flags['sync-root'];
    const cfg = Object.keys(patch).length > 0
      ? updateTelemetryConfig(stateDir, patch)
      : loadTelemetryConfig(stateDir);
    emit({ ok: true, stateDir, config: cfg });
    return 0;
  }

  if (cmd === 'record') {
    const raw = {
      recordId: typeof flags['record-id'] === 'string' ? flags['record-id'] : undefined,
      kind: flags.kind || 'event',
      component: flags.component,
      producer: flags.producer,
      severity: flags.severity || 'info',
      phase: flags.phase,
      outcome: flags.outcome,
      failureCode: flags['failure-code'],
      durationMs: flags['duration-ms'] !== undefined ? Number(flags['duration-ms']) : undefined,
      eventType: flags['event-type'],
      metricName: flags['metric-name'],
      metricType: flags['metric-type'],
      value: flags.value !== undefined ? Number(flags.value) : undefined,
      attrs: parseJsonFlag(flags.attrs, 'attrs'),
      labels: parseJsonFlag(flags.labels, 'labels'),
      release: (flags.suite || flags.track || flags.revision || flags.digest || flags.generation !== undefined)
        ? {
            suite: flags.suite,
            track: flags.track,
            revision: flags.revision,
            digest: flags.digest,
            generation: flags.generation !== undefined ? Number(flags.generation) : undefined,
          }
        : undefined,
    };
    const res = recordLocalTelemetry(raw, { stateDir });
    emit({ ok: true, ...res });
    return 0;
  }

  if (cmd === 'seal') {
    const cfg = loadTelemetryConfig(stateDir);
    const syncRoot = resolveEffectiveSyncRoot(flags, cfg);
    const machineId = resolveLocalMachineId({
      explicitMachineId: typeof flags['machine-id'] === 'string' ? flags['machine-id'] : undefined,
    });
    const res = sealTelemetryArchive({ stateDir, syncRoot, machineId });
    emit({ ok: true, ...res });
    return 0;
  }

  if (cmd === 'query') {
    const cfg = loadTelemetryConfig(stateDir);
    const source = String(flags.source || 'local');
    const rawLimit = flags.limit !== undefined ? Number(flags.limit) : undefined;
    const rawFilter = {
      since: flags.since,
      until: flags.until,
      kind: flags.kind,
      component: flags.component,
      producer: flags.producer,
      severity: flags.severity,
      release: flags.release,
      track: flags.track,
      eventType: flags['event-type'],
      metricName: flags['metric-name'],
      failureCode: flags['failure-code'],
      limit: rawLimit,
    };
    const normalizedLimit = normalizeQueryFilter(rawFilter).limit;
    const filter = { ...rawFilter, limit: normalizedLimit };

    if (source === 'local') {
      emit({ ok: true, ...queryLocalTelemetry(filter, { stateDir }) });
      return 0;
    }
    const syncRoot = resolveEffectiveSyncRoot(flags, cfg);
    if (source === 'archive') {
      emit({
        ok: true,
        ...queryArchiveTelemetry(filter, {
          syncRoot,
          machineId: typeof flags['machine-id'] === 'string' ? flags['machine-id'] : null,
          writerId: typeof flags['writer-id'] === 'string' ? flags['writer-id'] : null,
        }),
      });
      return 0;
    }
    if (source === 'all') {
      // Query up to the scan cap before merging so deduplicated matchedCount is accurate prior to final pagination.
      const unpagedFilter = { ...rawFilter, limit: 10_000 };
      const localRes = queryLocalTelemetry(unpagedFilter, { stateDir });
      const archiveRes = syncRoot
        ? queryArchiveTelemetry(unpagedFilter, {
            syncRoot,
            machineId: typeof flags['machine-id'] === 'string' ? flags['machine-id'] : null,
            writerId: typeof flags['writer-id'] === 'string' ? flags['writer-id'] : null,
          })
        : null;
      emit({ ok: true, ...mergeDedupQueries(localRes, archiveRes, normalizedLimit) });
      return 0;
    }
    stderr.write(`Unknown --source '${source}' (expected local, archive, or all)\n`);
    return 2;
  }

  if (cmd === 'pod-spec') {
    const spec = buildTelemetryPodSpec({
      namespace: typeof flags.namespace === 'string' ? flags.namespace : 'default',
      podName: typeof flags['pod-name'] === 'string' ? flags['pod-name'] : null,
      network: typeof flags.network === 'string' ? flags.network : null,
      dataRoot: typeof flags['data-root'] === 'string' ? flags['data-root'] : null,
      grafanaPasswordFile: typeof flags['grafana-password-file'] === 'string' ? flags['grafana-password-file'] : null,
      grafanaDatasourcesFile: typeof flags['grafana-datasources-file'] === 'string' ? flags['grafana-datasources-file'] : null,
      grafanaBindHost: typeof flags['grafana-bind-host'] === 'string' ? flags['grafana-bind-host'] : '127.0.0.1',
      grafanaPort: flags['grafana-port'] !== undefined ? Number(flags['grafana-port']) : 3000,
    });
    const materialized = flags['write-provisioning'] === true
      ? writeTelemetryPodProvisioningFiles(spec, { verifyPasswordFile: flags['verify-password-file'] === true })
      : null;
    const configHash = computeTelemetryPodConfigHash(spec);
    const runArgs = buildTelemetryPodRunArgs(spec, { configHash });
    emit({ ok: true, configHash, spec, runArgs, ...(materialized ? { materialized } : {}) });
    return 0;
  }

  if (cmd === 'ship') {
    const machineId = resolveLocalMachineId({
      explicitMachineId: typeof flags['machine-id'] === 'string' ? flags['machine-id'] : undefined,
    });
    const metricsEndpoint = typeof flags['metrics-url'] === 'string' ? flags['metrics-url'] : '';
    const logsEndpoint = typeof flags['logs-url'] === 'string' ? flags['logs-url'] : '';
    const authToken = typeof flags['auth-token-env'] === 'string' ? (process.env[flags['auth-token-env']] || '') : '';
    return shipJournalBackfill({
      stateDir,
      machineId,
      metricsEndpoint,
      logsEndpoint,
      metricsFormat: typeof flags['metrics-format'] === 'string' ? flags['metrics-format'] : 'vm-jsonl',
      logsFormat: typeof flags['logs-format'] === 'string' ? flags['logs-format'] : 'vl-jsonl',
      authHeader: authToken ? `Bearer ${authToken}` : null,
      maxRecords: flags['max-records'] !== undefined ? Number(flags['max-records']) : undefined,
      maxBytes: flags['max-bytes'] !== undefined ? Number(flags['max-bytes']) : undefined,
    }).then(res => {
      const failedBudget = res && res.shipped === false && res.reason === 'record-exceeds-max-bytes';
      emit({ ok: !failedBudget, ...res });
      return failedBudget ? 1 : 0;
    });
  }

  stderr.write(`Unknown telemetry command: ${cmd}\n`);
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  Promise.resolve()
    .then(() => runTelemetryCli(process.argv.slice(2)))
    .then(code => { process.exitCode = code; })
    .catch(err => {
      process.stderr.write(`${err.message}\n`);
      process.exitCode = 1;
    });
}
