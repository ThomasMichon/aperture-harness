#!/usr/bin/env node
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readVersionedState } from '../state-contract.mjs';
import { openSessionLogCatalog } from './catalog.mjs';
import { SESSION_LOG_SCHEMA_VERSION } from './codec.mjs';
import {
  acknowledgeBatchReceipt, ingestSessionSourceDelta, listPendingBatches, loadSourceCursor,
  markSourceTerminal,
} from './ingest.mjs';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      if (eq !== -1) flags[body.slice(0, eq)] = body.slice(eq + 1);
      else {
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) flags[body] = true;
        else { flags[body] = next; i++; }
      }
    } else {
      positional.push(t);
    }
  }
  return { positional, flags };
}

export function defaultSessionLogDir({
  homeDir = homedir(),
  localAppData = process.env.LOCALAPPDATA,
  xdgStateHome = process.env.XDG_STATE_HOME,
  platform = process.platform,
} = {}) {
  if (platform === 'win32') {
    return join(localAppData || join(homeDir, 'AppData', 'Local'), 'aperture-harness', 'session-logging');
  }
  return join(xdgStateHome || join(homeDir, '.local', 'state'), 'aperture-harness', 'session-logging');
}

export function runSessionLogCli(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0] || 'help';
  const baseDir = typeof flags['state-dir'] === 'string' ? resolve(flags['state-dir']) : defaultSessionLogDir();
  const spoolDir = typeof flags['spool-dir'] === 'string' ? resolve(flags['spool-dir']) : join(baseDir, 'spool');
  const dbPath = typeof flags.db === 'string' ? resolve(flags.db) : join(baseDir, 'catalog.sqlite');

  const emit = (obj) => { stdout.write(`${JSON.stringify(obj, null, 2)}\n`); };

  if (cmd === 'help' || cmd === '--help' || cmd === '-h' || flags.help) {
    stdout.write([
      'Usage: aperture session-log <status|ingest|compact|query|analytics|prune|delete|export> [options]',
      '',
      'Commands:',
      '  status     Show spool pending batch count and catalog statistics',
      '  ingest     Read sanitized delta from an enrolled session source into a compressed Zstd batch',
      '  compact    Compact pending Zstd batches from spool into the SQLite/FTS5 catalog (commit-before-reclaim)',
      '  query      Query session history by session, model, time window, or FTS5 search',
      '  analytics  Compute turn, request, token, latency, compression, and cost analytics',
      '  prune      Expire catalog entries older than retention days and reclaim unreferenced Zstd blobs',
      '  delete     Delete a session from the catalog and record a replay-blocking tombstone',
      '  export     Export scoped session history as JSONL',
      '',
    ].join('\n'));
    return 0;
  }

  if (cmd === 'ingest') {
    if (typeof flags['source-id'] !== 'string' || typeof flags['source-path'] !== 'string') {
      stderr.write('ingest requires --source-id and --source-path\n');
      return 2;
    }
    const scopeKey = typeof flags.scope === 'string' ? flags.scope : 'default';
    const resolvedSourcePath = resolve(flags['source-path']);
    // Apply terminal marking BEFORE reading the final delta so unterminated quiescent tails are accounted for immediately.
    if (flags['mark-terminal'] === true) {
      markSourceTerminal({ spoolDir, sourceId: flags['source-id'], sourcePath: resolvedSourcePath, scopeKey });
    }
    const res = ingestSessionSourceDelta({
      spoolDir,
      sourceId: flags['source-id'],
      sourcePath: resolvedSourcePath,
      machineId: typeof flags['machine-id'] === 'string' ? flags['machine-id'] : 'unknown',
      scopeKey,
      allowTextExcerpts: flags['allow-excerpts'] === true,
    });
    emit({ ok: true, ...res, batch: undefined });
    return 0;
  }

  const catalog = openSessionLogCatalog(dbPath);
  try {
    if (cmd === 'status') {
      const pending = listPendingBatches(spoolDir);
      const cursor = typeof flags['source-id'] === 'string'
        ? loadSourceCursor(spoolDir, flags['source-id'], typeof flags.scope === 'string' ? flags.scope : 'default')
        : null;
      emit({
        ok: true,
        spoolDir,
        pendingBatches: pending.length,
        pendingBytes: pending.reduce((s, b) => s + b.size, 0),
        catalog: catalog.stats(),
        ...(cursor ? { cursor } : {}),
      });
      return 0;
    }

    if (cmd === 'compact') {
      const pending = listPendingBatches(spoolDir);
      const results = [];
      for (const item of pending) {
        let envelope;
        try {
          envelope = readVersionedState(item.fullPath, {
            supportedVersion: SESSION_LOG_SCHEMA_VERSION,
            label: 'session-log batch',
          });
        } catch (err) {
          if (err?.code === 'ENOENT') continue;
          throw err;
        }
        // Commit-before-reclaim: reclaim spool batch ONLY after SQLite transaction commits.
        const compacted = catalog.compactBatch(envelope, {
          allowTextExcerpts: flags['deny-excerpts'] !== true,
        });
        if (compacted.accepted) {
          acknowledgeBatchReceipt(spoolDir, envelope.batchId);
        }
        results.push(compacted);
      }
      emit({ ok: true, processedBatches: results.length, results });
      return 0;
    }

    if (cmd === 'query') {
      const res = catalog.query({
        scopeKey: typeof flags.scope === 'string' ? flags.scope : 'default',
        sessionId: typeof flags['session-id'] === 'string' ? flags['session-id'] : null,
        sourceId: typeof flags['source-id'] === 'string' ? flags['source-id'] : null,
        model: typeof flags.model === 'string' ? flags.model : null,
        since: typeof flags.since === 'string' ? flags.since : null,
        until: typeof flags.until === 'string' ? flags.until : null,
        ftsQuery: typeof flags.fts === 'string' ? flags.fts : null,
        includeExcerpts: flags['include-excerpts'] === true,
        limit: flags.limit !== undefined ? Number(flags.limit) : 100,
      });
      emit({ ok: true, ...res });
      return 0;
    }

    if (cmd === 'analytics') {
      const res = catalog.analytics({
        scopeKey: typeof flags.scope === 'string' ? flags.scope : 'default',
        since: typeof flags.since === 'string' ? flags.since : null,
        until: typeof flags.until === 'string' ? flags.until : null,
        model: typeof flags.model === 'string' ? flags.model : null,
      });
      emit({ ok: true, ...res });
      return 0;
    }

    if (cmd === 'prune') {
      const days = flags['retention-days'] !== undefined ? Number(flags['retention-days']) : 90;
      const res = catalog.prune({
        retentionDays: days,
        ...(typeof flags.scope === 'string' ? { scopeKey: flags.scope } : {}),
      });
      emit({ ok: true, ...res });
      return 0;
    }

    if (cmd === 'delete') {
      if (typeof flags['session-id'] !== 'string') {
        stderr.write('delete requires --session-id\n');
        return 2;
      }
      const res = catalog.deleteSession(flags['session-id'], {
        scopeKey: typeof flags.scope === 'string' ? flags.scope : 'default',
        reason: typeof flags.reason === 'string' ? flags.reason : 'operator-delete',
      });
      emit({ ok: true, ...res });
      return 0;
    }

    if (cmd === 'export') {
      const jsonl = catalog.exportJsonl({
        scopeKey: typeof flags.scope === 'string' ? flags.scope : 'default',
        sessionId: typeof flags['session-id'] === 'string' ? flags['session-id'] : null,
        includeExcerpts: flags['include-excerpts'] === true,
        limit: flags.limit !== undefined ? Number(flags.limit) : 1000,
      });
      stdout.write(jsonl);
      return 0;
    }

    stderr.write(`Unknown session-log command: ${cmd}\n`);
    return 2;
  } finally {
    catalog.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exitCode = runSessionLogCli(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exitCode = 1;
  }
}
