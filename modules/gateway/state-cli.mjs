import { lstatSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { openAgentQueueStore } from './agent-queues.mjs';
import { createGatewayStateClient } from './state-client.mjs';
import { assertPublicSessionMetadata } from './state-service.mjs';
import { assertNoInterruptedRestore, canReclaimSessionQueue, createGatewayStateStore, restoreGatewayStateBackup, StateStoreError } from './state-store.mjs';
import { resolveAgentQueueConfigPath, resolveAgentQueueStorePath } from './authority-store-paths.mjs';

function parseOptionalJson(raw, flagName) {
  if (raw === undefined || raw === null) return undefined;
  try {
    return JSON.parse(String(raw));
  } catch (err) {
    throw new Error(`Invalid JSON for --${flagName}: ${err.message}`);
  }
}

function openOfflineQueue(path, required, withWriterLease) {
  if (!path) return null;
  assertNoInterruptedRestore(path);
  if (lstatSync(path, { throwIfNoEntry: false })) return openAgentQueueStore(path, { withWriterLease });
  if (required) throw new Error('Configured agent queue SQLite database not found');
  return null;
}

export function upsertOfflineSession(store, params, configuredQueuePath, openQueue = openOfflineQueue) {
  return store.withWriterLease(() => store.upsertSession(params, { beforeWrite(previous) {
    const terminal = ['closed', 'failed', 'error'].includes(previous?.status);
    const ownerChanges = previous && params.owner != null && params.owner !== previous.owner;
    if (!previous || terminal || ownerChanges) {
      const path = resolveAgentQueueStorePath(store.statePath, configuredQueuePath);
      let queue;
      try {
        queue = openQueue(path, Boolean(configuredQueuePath), store.withWriterLease);
        if (queue?.hasNonterminalItems(params.sessionId)) {
          if (previous && !terminal) {
            throw new StateStoreError('queue-owner-conflict', 'Return or reassign the session’s outstanding queue work before changing its owner');
          }
          if (!canReclaimSessionQueue(previous)) throw new Error('Prior session execution end is not confirmed');
          queue.reclaimOrphaned({ sessionId: params.sessionId,
            actor: previous?.owner || 'offline-state-cli', reason: 'session-reused-offline' });
        }
      } catch (err) {
        if (err.code === 'queue-owner-conflict') throw err;
        throw new StateStoreError('queue-reclaim-pending', `Cannot verify or return the old queue offline; use the live Gateway. ${err.message}`);
      } finally { queue?.close(); }
    }
  } }));
}

function parseOptionalInt(raw, flagName) {
  if (raw === undefined || raw === null) return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n)) throw new Error(`Invalid integer for --${flagName}: ${raw}`);
  return n;
}

function parseCsv(raw) {
  if (!raw || typeof raw !== 'string') return undefined;
  return raw.split(',').map(s => s.trim()).filter(Boolean);
}

/**
 * Runs `aperture gateway state <subcommand> ...` either against a live Gateway Hub
 * (via local connector Named Pipe / Unix socket) or directly against `--state-file`
 * for offline inspection/backup.
 */
export async function runGatewayStateCli(subArgs, flags, { resolvePipe }) {
  const [sub] = subArgs;
  const agendaStorePath = flags['agenda-store-path'] ?? process.env.APERTURE_AGENDA_STORE_PATH;
  if (!sub) {
    throw new Error(
      'Usage: gateway state <summary|machines|sessions|session-upsert|tasks|task-create|task-claim|task-renew|task-release|task-complete|task-fail|task-cancel|handoffs|handoff-create|handoff-claim|handoff-consume|handoff-cancel|assets|asset-upsert|asset-reconcile|asset-lease|asset-renew|asset-release|backup|restore>',
    );
  }
  if (sub === 'restore') {
    const backupPath = flags['backup-file'] ?? subArgs[1];
    if (typeof flags['state-file'] !== 'string' || typeof backupPath !== 'string') {
      throw new Error('Usage: gateway state restore <backup.json> --state-file <new-state.json> [--agenda-store-path <path>] [--forum-store-path <path>] [--agent-queue-store-path <path>] [--routines-store-path <path>] [--intake-store-path <path>] [--forge-store-path <path>] [--compute-pool-db <path>]');
    }
    const output = restoreGatewayStateBackup({
      statePath: flags['state-file'], backupPath, agendaStorePath, forumStorePath: flags['forum-store-path'],
      agentQueueStorePath: resolveAgentQueueConfigPath(flags['agent-queue-store-path']),
      routinesStorePath: flags['routines-store-path'],
      routingIntakeStorePath: flags['intake-store-path'],
      forgeStorePath: flags['forge-store-path'],
      computePoolStorePath: flags['compute-pool-db'],
    });
    console.log(JSON.stringify(output, null, 2));
    return;
  }

  const READ_ONLY_SUBCOMMANDS = new Set(['summary', 'machines', 'sessions', 'tasks', 'handoffs', 'assets']);
  // Parse all common CLI flags BEFORE opening a writable store so invalid flags never leak a writer lock.
  const pageFlags = {
    ...(flags.limit !== undefined ? { limit: parseOptionalInt(flags.limit, 'limit') } : {}),
    ...(flags.offset !== undefined ? { offset: parseOptionalInt(flags.offset, 'offset') } : {}),
  };
  const timeoutMs = parseOptionalInt(flags.timeout, 'timeout') ?? 15_000;

  let client = null;
  let localStore = null;
  let requiredAgentQueuePath;
  const reuseQueuePath = flags['state-file'] && sub === 'session-upsert'
    ? resolveAgentQueueConfigPath(flags['agent-queue-store-path']) : null;

  if (flags['state-file']) {
    if (sub === 'backup' && flags['agent-queue-store-path'] !== undefined) {
      requiredAgentQueuePath = resolveAgentQueueConfigPath(flags['agent-queue-store-path']);
      if (!statSync(requiredAgentQueuePath, { throwIfNoEntry: false })?.isFile()) {
        throw new Error('Configured agent queue SQLite database not found');
      }
    }
    localStore = createGatewayStateStore({
      statePath: resolve(flags['state-file']),
      backupDir: flags['backup-dir'] ? resolve(flags['backup-dir']) : null,
      autoMigrate: flags['no-migrate'] ? false : true,
      readOnly: READ_ONLY_SUBCOMMANDS.has(sub),
    });
  } else {
    const pipePath = resolvePipe();
    client = createGatewayStateClient({
      pipePath,
      machineId: flags['hub-machine'] || null,
      timeoutMs,
    });
  }

  const target = localStore || client;

  try {
    let output;
    switch (sub) {
      case 'summary':
        output = await target.summary();
        break;

      case 'backup':
        output = localStore
          ? localStore.createBackup(flags.reason || 'cli', {
            agendaStorePath: agendaStorePath ? resolve(agendaStorePath) : undefined, forumStorePath: flags['forum-store-path'],
            agentQueueStorePath: requiredAgentQueuePath, requireAgentQueueSnapshot: Boolean(requiredAgentQueuePath),
            routinesStorePath: flags['routines-store-path'] ? resolve(flags['routines-store-path']) : undefined,
            routingIntakeStorePath: flags['intake-store-path'],
            forgeStorePath: flags['forge-store-path'],
            computePoolStorePath: flags['compute-pool-db'] ? resolve(flags['compute-pool-db']) : undefined,
          })
          : await client.createBackup(flags.reason || 'cli');
        break;

      case 'machines':
        output = await target.listMachines({
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags.principal ? { principal: flags.principal } : {}),
          ...(flags.capability ? { capability: flags.capability } : {}),
          ...(flags.service ? { service: flags.service } : {}),
          ...pageFlags,
        });
        break;

      case 'sessions':
        output = await target.listSessions({
          ...(flags.machine ? { machineId: flags.machine } : {}),
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags.owner ? { owner: flags.owner } : {}),
          ...(flags.provider ? { provider: flags.provider } : {}),
          ...pageFlags,
        });
        break;

      case 'session-upsert': {
        const metadata = flags['metadata-json'] ? parseOptionalJson(flags['metadata-json'], 'metadata-json') : undefined;
        assertPublicSessionMetadata(metadata);
        const session = {
          sessionId: flags.id || subArgs[1],
          machineId: flags.machine,
          owner: flags.owner ?? null,
          provider: flags.provider || 'bridge',
          status: flags.status || 'active',
          ...(flags.title !== undefined ? { title: flags.title } : {}),
          ...(flags.activity !== undefined ? { activity: flags.activity } : {}),
          ...(flags['worktree-asset'] !== undefined ? { worktreeAssetId: flags['worktree-asset'] } : {}),
          ...(flags['container-id'] !== undefined ? { containerId: flags['container-id'] } : {}),
          ...(metadata !== undefined ? { metadata } : {}),
          ...(flags['expected-revision'] !== undefined ? { expectedRevision: parseOptionalInt(flags['expected-revision'], 'expected-revision') } : {}),
        };
        output = localStore ? upsertOfflineSession(localStore, session, reuseQueuePath) : await target.upsertSession(session);
        break;
      }

      case 'tasks':
        output = await target.listTasks({
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags.kind ? { kind: flags.kind } : {}),
          ...(flags.machine ? { targetMachineId: flags.machine } : {}),
          ...pageFlags,
        });
        break;

      case 'task-create':
        output = await target.createTask({
          taskId: flags.id || null,
          kind: flags.kind || 'task',
          title: flags.title || subArgs[1],
          targetMachineId: flags.machine || null,
          createdBy: flags.owner || null,
          requiredCapabilities: parseCsv(flags.capabilities) || [],
          payload: parseOptionalJson(flags['payload-json'], 'payload-json') || {},
          metadata: parseOptionalJson(flags['metadata-json'], 'metadata-json') || {},
          idempotencyKey: flags['idempotency-key'] || null,
        });
        break;

      case 'task-claim':
        output = await target.claimTask(flags.id || subArgs[1], {
          owner: flags.owner || 'operator',
          machineId: flags.machine,
          sessionId: flags.session || null,
          ttlSec: parseOptionalInt(flags.ttl, 'ttl') ?? 300,
          claimKey: flags['claim-key'] || null,
          expectedRevision: parseOptionalInt(flags['expected-revision'], 'expected-revision'),
          ...(flags['operator-directed-repair'] ? { operatorDirectedRepair: true } : {}),
        });
        break;

      case 'task-renew':
        output = await target.renewTaskLease(flags.id || subArgs[1], {
          leaseId: flags['lease-id'],
          ttlSec: parseOptionalInt(flags.ttl, 'ttl') ?? 300,
          ...(flags.status ? { status: flags.status } : {}),
        });
        break;

      case 'task-release':
        output = await target.releaseTask(flags.id || subArgs[1], {
          leaseId: flags['lease-id'] || null,
          force: Boolean(flags.force),
          reason: flags.reason || null,
        });
        break;

      case 'task-complete':
        output = await target.completeTask(flags.id || subArgs[1], {
          leaseId: flags['lease-id'] || null,
          force: Boolean(flags.force),
          result: parseOptionalJson(flags['result-json'], 'result-json') ?? null,
        });
        break;

      case 'task-fail':
        output = await target.failTask(flags.id || subArgs[1], {
          leaseId: flags['lease-id'] || null,
          force: Boolean(flags.force),
          error: flags.error || 'Task failed',
        });
        break;

      case 'task-cancel':
        output = await target.cancelTask(flags.id || subArgs[1], {
          force: Boolean(flags.force),
          error: flags.reason || null,
        });
        break;

      case 'handoffs':
        output = await target.listHandoffs({
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags['source-machine'] ? { sourceMachineId: flags['source-machine'] } : {}),
          ...(flags['target-machine'] ? { targetMachineId: flags['target-machine'] } : {}),
          ...pageFlags,
        });
        break;

      case 'handoff-create':
        output = await target.createHandoff({
          handoffId: flags.id || null,
          title: flags.title || subArgs[1],
          sourceMachineId: flags['source-machine'] || flags.machine,
          sourceSessionId: flags['source-session'] || null,
          targetMachineId: flags['target-machine'] || null,
          worktreeAssetId: flags['worktree-asset'] || null,
          createdBy: flags.owner || null,
          ttlSec: parseOptionalInt(flags.ttl, 'ttl') ?? null,
          payload: parseOptionalJson(flags['payload-json'], 'payload-json') || {},
          metadata: parseOptionalJson(flags['metadata-json'], 'metadata-json') || {},
        });
        break;

      case 'handoff-claim':
        output = await target.claimHandoff(flags.id || subArgs[1], {
          principal: flags.principal || flags.owner || 'operator',
          machineId: flags.machine,
          sessionId: flags.session || null,
        });
        break;

      case 'handoff-consume':
        output = await target.consumeHandoff(flags.id || subArgs[1], {
          principal: flags.principal || flags.owner || 'operator',
          machineId: flags.machine,
          sessionId: flags.session || null,
        });
        break;

      case 'handoff-cancel':
        output = await target.cancelHandoff(flags.id || subArgs[1]);
        break;

      case 'assets':
        output = await target.listAssets({
          ...(flags.machine ? { machineId: flags.machine } : {}),
          ...(flags.kind ? { kind: flags.kind } : {}),
          ...(flags.repo ? { repo: flags.repo } : {}),
          ...(flags.branch ? { branch: flags.branch } : {}),
          ...(flags.owner ? { owner: flags.owner } : {}),
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags.leased === true ? { leased: true } : {}),
          ...pageFlags,
        });
        break;

      case 'asset-upsert':
        output = await target.upsertAsset({
          assetId: flags.id || null,
          kind: flags.kind || 'worktree',
          machineId: flags.machine,
          path: flags.path,
          ...(flags.repo !== undefined ? { repo: flags.repo } : {}),
          ...(flags.branch !== undefined ? { branch: flags.branch } : {}),
          ...(flags['head-sha'] !== undefined ? { headSha: flags['head-sha'] } : {}),
          ...(flags.owner !== undefined ? { owner: flags.owner } : {}),
          ...(flags.status ? { status: flags.status } : {}),
          ...(flags['metadata-json'] ? { metadata: parseOptionalJson(flags['metadata-json'], 'metadata-json') } : {}),
          ...(flags['expected-revision'] !== undefined ? { expectedRevision: parseOptionalInt(flags['expected-revision'], 'expected-revision') } : {}),
        });
        break;

      case 'asset-reconcile': {
        if (!flags.file) throw new Error('Usage: gateway state asset-reconcile --machine <id> --file <probe.json> [--kind <kind>] [--root-path <path>]');
        const raw = JSON.parse(readFileSync(resolve(flags.file), 'utf8').replace(/^\uFEFF/u, ''));
        const observed = Array.isArray(raw) ? raw : raw.observed;
        output = await target.reconcileAssets({
          machineId: flags.machine || raw.machineId,
          observed,
          scopeKind: flags.kind || raw.scopeKind || null,
          rootPath: flags['root-path'] || raw.rootPath || null,
          defaultOwner: flags.owner || null,
        });
        break;
      }

      case 'asset-lease':
        output = await target.acquireAssetLease(flags.id || subArgs[1], {
          holder: flags.holder || flags.owner || 'operator',
          sessionId: flags.session || null,
          purpose: flags.purpose || 'work',
          ttlSec: parseOptionalInt(flags.ttl, 'ttl') ?? 900,
          expectedRevision: parseOptionalInt(flags['expected-revision'], 'expected-revision'),
        });
        break;

      case 'asset-renew':
        output = await target.renewAssetLease(flags.id || subArgs[1], {
          leaseId: flags['lease-id'],
          ttlSec: parseOptionalInt(flags.ttl, 'ttl') ?? 900,
        });
        break;

      case 'asset-release':
        output = await target.releaseAssetLease(flags.id || subArgs[1], {
          leaseId: flags['lease-id'] || null,
          force: Boolean(flags.force),
        });
        break;

      default:
        throw new Error(`Unknown gateway state subcommand: ${sub}`);
    }
    console.log(JSON.stringify(output));
  } finally {
    client?.close();
    localStore?.close();
  }
}
