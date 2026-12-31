import { createHash, randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { classifyAttachTurnBoundary, hostProviderSelector, isReservedMuxedVenuePrefix, normalizeVenueProjection, venueProjectionOptions } from './venue-projection.mjs';
import { isNonCoreVenueTool, projectAhpNonCoreCatalog, resolveVenueResourceUri } from '../ahp/ahp-muxer.mjs';
import { MAX_VENUE_FILE_REQUEST_BYTES } from './venue-file-contract.mjs';
import { AgentQueueError } from './agent-queues.mjs';
import { auditUnattended, buildMasterAgenda, buildStewardSnapshot, collectStewardState,
  matchesStewardRoutineWorker, missingStewardSpecialties, normalizeAgentContext, proposeAssignment, resolveStewardRequirements,
  routinePreventsAssignment, stewardQueueItem, stewardRoutineBindings } from './fleet-steward.mjs';
import { AgendaSchedulerError, isIndependentAgendaWorker } from './agenda-scheduler.mjs';
import { generateApertureCodename, isApertureCodename } from './codenames.mjs';
import { runWithForgeRequestContext } from './forge-adapters.mjs';
import { assertValidBranchName, normalizeForgeRepo } from './forge-normalize.mjs';
import { isForgePrClaimResourceId, MAX_PR_WAIT_EVENTS, resolvePrOwningThread } from './forge-store.mjs';
import { isHomeWorkspace } from './projection-policy.mjs';
import { isAuthorizedHostProvider, selectHostProvider } from './protocol.mjs';
import { assertCustodyOperatorId, normalizeResourceKey } from './resource-fence.mjs';
import { evaluateRoutineEvidence, MAX_ROUTINE_EXIT_CRITERIA, queryEmptyInbox } from './routines-and-inbox.mjs';
import { openPipeStream } from './ssh-bridge.mjs';
import { assertCurrentAhpSchema, assertValidVenuePrefix, hasSupportedAhpSchema, hasTrackedQueueIncarnation,
  matchesQueueIncarnation, PROJECTED_VENUE_KINDS, VENUE_KINDS } from './state-ahp.mjs';
import { assertPublicSessionMetadata, configuredMachineOwnerAllows, hasGuidanceFields, isAdminActor, redactMachineVenuePolicy, stripGuidanceFields } from './state-service.mjs';
import { applyPagination, canReclaimSessionQueue, StateStoreError, createNdjsonLineParser,
  hasBridgeSatelliteBinding, hasVerifiedBridgeStop, isGatewayStateId } from './state-store.mjs';
import {
  evaluateHostStateReclamation,
  evaluateIdleSessionRetirement,
  hasTerminalLogIdentity,
  isConfirmedDeliberateDetach,
  normalizeSuspendedVenueDescriptors,
} from './thread-custody.mjs';
import { ForumStoreError, forumArtifactScope } from './forum-store.mjs';
import {
  APPROVAL_MODES, ASSIGNMENT_MODES, DECISION_VERDICTS, INTAKE_STATUSES, ROUTE_KINDS, SOURCE_KINDS,
  referencedIntakeThreadId,
} from './routing-intake.mjs';

export const GATEWAY_CONTROL_SERVICE = 'gateway-control';
export const GATEWAY_CONTROL_PROTOCOL = 'gateway-control/1';
const MAX_STANDARD_CONTROL_RPC_BYTES = 512 * 1024;
export const MAX_CONTROL_RPC_BYTES = MAX_VENUE_FILE_REQUEST_BYTES;
export const MAX_CONTROL_REPLY_BYTES = 16 * 1024 * 1024;
const MAX_VENUE_ATTACH_TARGETS = 16;
const MUXED_EXECUTION_TIMEOUT_MS = 125_000;

function controlRequestLimit(op, params) {
  return op === 'venues.executeMuxed' && (params?.name === 'create' || params?.name === 'edit')
    ? MAX_CONTROL_RPC_BYTES : MAX_STANDARD_CONTROL_RPC_BYTES;
}

function oversizedControlRequestMessage(limit) {
  return `Gateway control request exceeds the encoded limit of ${limit} bytes`;
}

export const VENUE_ATTACH_SELECTION = {
  venueId: { type: 'string' },
  prefix: { type: 'string' },
  venueIds: { type: 'array', minItems: 1, maxItems: MAX_VENUE_ATTACH_TARGETS, items: { type: 'string' } },
  targets: { type: 'array', minItems: 1, maxItems: MAX_VENUE_ATTACH_TARGETS, items: {
    type: 'object', required: ['venueId'], properties: { venueId: { type: 'string' }, prefix: { type: 'string' } },
  } },
};

const routeKindSchema = { type: 'string', enum: [...ROUTE_KINDS] };
const assignmentModeSchema = { type: 'string', enum: [...ASSIGNMENT_MODES] };
const intakeModeSchema = { type: 'string', enum: ['Discuss', 'Plan', 'Autopilot'] };
const intakeKeySchema = { type: 'string', maxLength: 256 };
const intakeRevisionSchema = { type: 'integer', minimum: 1 };
const intakeTextSchema = { type: 'string', maxLength: 16_000 };
const intakeOwnerSchema = { type: 'string', maxLength: 256 };
const intakePageSchema = { limit: { type: 'integer', minimum: 1, maximum: 500 }, cursor: { type: 'string' } };
const intakeVerdictSchema = { type: 'string', enum: [...DECISION_VERDICTS] };
const intakeSourceSchema = { type: 'string', enum: [...SOURCE_KINDS] };

// Single canonical operation catalog consumed identically by:
//   - Gateway stream RPC (`service: "gateway-control", role: "authority"`)
//   - Gateway authenticated HTTP API (`/api/v1/*`)
//   - Thin CLI (`gateway api <op>`, `gateway observatory`)
//   - Schema-driven MCP toolset (`gateway mcp`)
const queueId = { type: 'string', minLength: 1, maxLength: 128 };
const queueRevision = { type: 'integer', minimum: 1 };
const queueReason = { type: 'string', maxLength: 500 };
const queuePriority = { type: 'integer', minimum: 0, maximum: 100 };
const queueIdempotencyKey = { type: 'string', minLength: 1, maxLength: 256 };
const queueStatus = { type: 'string', enum: ['queued', 'active', 'waiting', 'done', 'reassigned', 'returned'] };
const queueUpdateStatus = { type: 'string', enum: queueStatus.enum.filter(status => status !== 'reassigned') };
const queueAssignment = { type: 'string', enum: ['dedicated', 'queued'] };
const queueOverride = { type: 'boolean', description: 'Explicitly override dedicated-agent assignment for this item.' };
const queueItemRevision = { queueItemId: queueId, expectedRevision: queueRevision };
const queueProof = ['venuesDetached', 'grantsRevoked', 'freshAdmissionAuthorized'];
const queueOperation = (name, description, required, properties, mutating = true) => ({
  op: `agents.queue.${name}`,
  mcpName: `aperture_agents_queue_${name.replace(/[A-Z]/gu, c => `_${c.toLowerCase()}`)}`,
  description,
  mutating,
  inputSchema: { type: 'object', required, properties, additionalProperties: false },
});

const stewardPage = { limit: { type: 'integer', minimum: 1, maximum: 200 }, offset: { type: 'integer', minimum: 0 } };
const stewardRequirements = { type: 'object', properties: {
  dedicatedAgent: { type: 'boolean' }, requiredSpecialty: { type: 'array', maxItems: 32, items: { type: 'string', minLength: 1, maxLength: 128 } },
  exitCriteria: { type: 'array', maxItems: 50 }, priority: queuePriority, excludeAuthor: { type: 'boolean' },
  authorSessionId: queueId,
} };
const stewardSource = {
  threadId: queueId, intakeId: queueId, queueItemId: queueId,
  title: { type: 'string', minLength: 1, maxLength: 300 }, requirements: stewardRequirements,
};
const stewardOperation = (name, description, properties, required = [], mutating = false) => ({
  op: `steward.${name}`, mcpName: `aperture_steward_${name.replace(/[A-Z]/gu, c => `_${c.toLowerCase()}`)}`,
  description, mutating, inputSchema: { type: 'object', properties, required, additionalProperties: false },
});

export const CONTROL_OPERATIONS = Object.freeze([
  stewardOperation('snapshot', 'List visible agents, obligations, and open posts by page.', stewardPage),
  stewardOperation('masterAgenda', 'List six prioritized groups of visible Fleet Steward work by page.', {
    ...stewardPage, queueOffset: stewardPage.offset,
  }),
  stewardOperation('auditUnattended', 'Find visible open posts without live coverage or a valid wait.', stewardPage),
  stewardOperation('proposeAssignment', 'Recommend an eligible agent or a fresh dedicated agent without making changes.', {
    ...stewardSource, ...stewardPage, preferredSessionId: queueId, maxLoad: { type: 'number', exclusiveMinimum: 0 },
  }),
  stewardOperation('applyAssignment', 'Assign work to the selected existing agent, or reassign a queue item at its expected revision.', {
    ...stewardSource, sessionId: queueId, expectedRevision: queueRevision, assignmentMode: queueAssignment, operatorOverride: queueOverride,
    priority: queuePriority, machineId: queueId, idempotencyKey: queueIdempotencyKey, reason: queueReason,
  }, ['sessionId', 'idempotencyKey'], true),
  stewardOperation('updateAgentContext', 'Record safe specialties and a short activity summary at the expected session revision.', {
    sessionId: queueId, expectedRevision: queueRevision, specialties: { type: 'array', maxItems: 16, items: { type: 'string', minLength: 1, maxLength: 64 } },
    activitySummary: { type: ['string', 'null'], maxLength: 240 },
  }, ['sessionId', 'expectedRevision'], true),
  queueOperation('list', 'List follow-up queue items visible to the caller. Filter by returned status to find unattended work.', [], {
    sessionId: queueId, owner: { type: 'string' }, agentKey: queueId, threadId: queueId, status: queueStatus,
    includeTerminal: { type: 'boolean' }, limit: { type: 'integer', minimum: 1, maximum: 200 }, cursor: queueId,
  }, false),
  queueOperation('enqueue', 'Assign a follow-up to an agent session.', ['sessionId', 'threadId', 'title'], {
    sessionId: queueId, threadId: queueId, agentKey: queueId, machineId: queueId, owner: { type: 'string' },
    intakeId: queueId, title: { type: 'string', minLength: 1, maxLength: 300 }, priority: queuePriority,
    assignmentMode: queueAssignment, operatorOverride: queueOverride, reason: queueReason,
    requirements: { type: 'object', properties: {
      dedicatedAgent: { type: 'boolean' }, requiredSpecialty: { type: 'array', maxItems: 32, items: { type: 'string', minLength: 1, maxLength: 128 } },
      exitCriteria: { type: 'array' }, priority: queuePriority,
    } },
    idempotencyKey: { type: 'string', maxLength: 256 }, extra: { type: 'object' },
  }),
  queueOperation('reorder', 'Reorder all nonterminal items in a session using their current revisions.',
    ['sessionId', 'orderedItemIds', 'expectedRevisions'], {
      sessionId: queueId, orderedItemIds: { type: 'array', items: queueId, uniqueItems: true },
      expectedRevisions: { type: 'object', additionalProperties: queueRevision },
    }),
  queueOperation('reassign', 'Move a follow-up to the end of another session queue.',
    ['queueItemId', 'expectedRevision', 'toSessionId'], {
      ...queueItemRevision, toSessionId: queueId, toAgentKey: queueId, assignmentMode: queueAssignment,
      operatorOverride: queueOverride, reason: queueReason,
    }),
  queueOperation('updateStatus', 'Record a queue item status and optional waiting blocker.',
    ['queueItemId', 'expectedRevision', 'status'], {
      ...queueItemRevision, status: queueUpdateStatus, blockerInfo: { type: ['object', 'null'] }, reason: queueReason,
    }),
  queueOperation('remove', 'Remove a follow-up from the queue while retaining its audit history.',
    ['queueItemId', 'expectedRevision'], { ...queueItemRevision, reason: queueReason }),
  queueOperation('next', 'Activate the next follow-up. A different Task requires verified isolation and a distinct successor session.',
    ['sessionId', 'currentThreadId', 'idempotencyKey'], {
      sessionId: queueId, currentThreadId: queueId, successorSessionId: queueId,
      idempotencyKey: queueIdempotencyKey,
      taskSwitchVerified: { type: 'object', required: queueProof,
        properties: Object.fromEntries(queueProof.map(key => [key, { type: 'boolean' }])) },
    }),
  queueOperation('handoffToSuccessor', 'Transfer a session queue before retiring the predecessor.',
    ['fromSessionId', 'toSessionId', 'idempotencyKey'], {
      fromSessionId: queueId, toSessionId: queueId, reason: queueReason, idempotencyKey: queueIdempotencyKey,
      operatorOverride: queueOverride,
    }),
  queueOperation('reclaimOrphaned', 'Return all remaining follow-ups from a terminated session.',
    ['sessionId'], { sessionId: queueId, reason: queueReason }),
  {
    op: 'intake.submit',
    mcpName: 'intake_submit',
    mutating: true,
    description: 'Submit a message for routing and operator approval unless its route policy permits automatic routing.',
    inputSchema: { type: 'object', required: ['message'], properties: {
      message: intakeTextSchema, title: { type: 'string', maxLength: 256 }, machineId: { type: 'string' }, sourceKind: intakeSourceSchema,
      idempotencyKey: intakeKeySchema, extra: { type: 'object' }, answerText: intakeTextSchema,
      requirements: { type: 'object', properties: {
        dedicatedAgent: { type: 'boolean' }, requireApproval: { type: 'boolean' }, targetThreadId: { type: 'string' },
        requiredSpecialty: { type: 'array', maxItems: 32, items: { type: 'string', maxLength: 128 } },
        exitCriteria: { type: 'array', maxItems: 32 }, priority: { type: 'number' }, mode: intakeModeSchema,
      } },
    } },
  },
  {
    op: 'intake.get',
    mcpName: 'intake_get',
    description: 'Get an intake item and its proposal, decision, and dispatch result.',
    inputSchema: { type: 'object', required: ['intakeId'], properties: { intakeId: { type: 'string' } } },
  },
  {
    op: 'intake.list',
    mcpName: 'intake_list',
    description: 'List intake items visible to the caller.',
    inputSchema: { type: 'object', properties: {
      owner: intakeOwnerSchema, status: { type: 'string', enum: [...INTAKE_STATUSES] }, sourceKind: intakeSourceSchema, ...intakePageSchema,
      limit: { type: 'integer', minimum: 1, maximum: 40 },
    } },
  },
  {
    op: 'intake.decide',
    mcpName: 'intake_decide',
    mutating: true,
    description: 'Approve, override, or dismiss an intake proposal at its current revision.',
    inputSchema: { type: 'object', required: ['intakeId', 'expectedRevision', 'verdict'], properties: {
      intakeId: { type: 'string' }, expectedRevision: intakeRevisionSchema, verdict: intakeVerdictSchema,
      idempotencyKey: intakeKeySchema, feedback: { type: 'string', maxLength: 1000 }, answerText: intakeTextSchema,
      overrideRoute: { type: 'object', required: ['routeKind'], properties: {
        routeKind: routeKindSchema, targetThreadId: { type: 'string' }, proposedMode: intakeModeSchema, mode: intakeModeSchema,
        proposedAssignmentMode: assignmentModeSchema, assignmentMode: assignmentModeSchema,
        proposedPriority: { type: 'number' }, priority: { type: 'number' }, operatorOverride: { type: 'boolean' },
        inputType: { type: 'string', enum: ['reply', 'steer'] },
      } },
    } },
  },
  {
    op: 'intake.retryDelivery',
    mcpName: 'intake_retry_delivery',
    mutating: true,
    description: 'Retry delivery of a committed Task route without changing the decision.',
    inputSchema: { type: 'object', required: ['intakeId', 'expectedRevision'], properties: {
      intakeId: { type: 'string' }, expectedRevision: intakeRevisionSchema,
    } },
  },
  {
    op: 'intake.completeAnswer',
    mcpName: 'intake_complete_answer',
    mutating: true,
    description: 'Deliver the answer for a committed instant-answer route without creating a Forum Thread.',
    inputSchema: { type: 'object', required: ['intakeId', 'expectedRevision', 'answerText'], properties: {
      intakeId: { type: 'string' }, expectedRevision: intakeRevisionSchema, answerText: intakeTextSchema, idempotencyKey: intakeKeySchema,
    } },
  },
  {
    op: 'intake.tuning.list',
    mcpName: 'intake_tuning_list',
    description: 'List sanitized routing decisions visible to the caller.',
    inputSchema: { type: 'object', properties: {
      owner: intakeOwnerSchema, routeKind: routeKindSchema, verdict: intakeVerdictSchema, ...intakePageSchema,
    } },
  },
  {
    op: 'intake.tuning.summary',
    mcpName: 'intake_tuning_summary',
    description: 'Summarize routing outcomes and compare proposed routes with chosen routes.',
    inputSchema: { type: 'object', properties: { owner: intakeOwnerSchema } },
  },
  {
    op: 'intake.tuning.export',
    mcpName: 'intake_tuning_export',
    description: 'Export a versioned dataset of sanitized routing decisions.',
    inputSchema: { type: 'object', properties: { owner: intakeOwnerSchema, limit: { type: 'integer', minimum: 1, maximum: 2000 } } },
  },
  {
    op: 'intake.policy.get',
    mcpName: 'intake_policy_get',
    description: 'Read the automatic-routing threshold and approval mode for each route.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    op: 'intake.policy.set',
    mcpName: 'intake_policy_set',
    mutating: true,
    description: 'Set the approval policy for one route at its current policy revision.',
    inputSchema: { type: 'object', required: ['routeKind', 'approvalMode', 'expectedRevision'], properties: {
      routeKind: routeKindSchema, approvalMode: { type: 'string', enum: [...APPROVAL_MODES] },
      minConfidence: { type: 'number', minimum: 0, maximum: 1 }, expectedRevision: intakeRevisionSchema,
    } },
  },
  {
    op: 'sessions.checkLifecycleAuthority',
    mcpName: 'aperture_sessions_check_lifecycle_authority',
    mutating: false,
    description: 'Verify an in-flight Gateway lifecycle command before the authenticated AHP Host acts on it.',
    inputSchema: {
      type: 'object', required: ['sessionId', 'hostId', 'operation', 'authorityToken'],
      properties: {
        sessionId: { type: 'string' }, hostId: { type: 'string' },
        operation: { type: 'string', enum: ['session.suspend', 'session.resume', 'session.close'] },
        authorityToken: { type: 'string' },
      },
    },
  },
  {
    op: 'sessions.registerNative',
    mcpName: 'aperture_sessions_register_native',
    mutating: true,
    description: 'Register a native Session created by its authenticated AHP Host.',
    inputSchema: {
      type: 'object', required: ['sessionId', 'hostId'],
      properties: { sessionId: { type: 'string' }, hostId: { type: 'string' } },
    },
  },
  {
    op: 'sessions.reportUnrecoverable',
    mutating: true,
    description: 'Record an authenticated Host’s missing Session or a fleet operator’s verified Bridge and worker boundary termination.',
    inputSchema: {
      type: 'object', required: ['sessionId', 'expectedRevision', 'reason'],
      properties: { sessionId: queueId, hostId: queueId, hostGeneration: queueRevision, expectedRevision: queueRevision,
        reason: { enum: ['durable-session-missing', 'bridge-instance-terminated'] }, bridgeInstanceId: queueId,
        terminationConfirmed: { const: true }, workerBoundaryStopped: { const: true }, terminationEvidence: queueReason },
      oneOf: [
        { required: ['hostId', 'hostGeneration'], properties: { reason: { const: 'durable-session-missing' } } },
        { required: ['bridgeInstanceId', 'terminationConfirmed', 'workerBoundaryStopped', 'terminationEvidence'],
          properties: { reason: { const: 'bridge-instance-terminated' } } },
      ],
    },
  },
  {
    op: 'sessions.checkRestoreAuthority',
    mcpName: 'aperture_sessions_check_restore_authority',
    mutating: false,
    description: 'Check if Gateway permits a Host to restore an active Session without an explicit resume.',
    inputSchema: {
      type: 'object', required: ['sessionId', 'hostId'],
      properties: { sessionId: { type: 'string' }, hostId: { type: 'string' } },
    },
  },
  {
    op: 'observatory.snapshot',
    mcpName: 'aperture_observatory_snapshot',
    mutating: false,
    description: 'Return the fleet observatory snapshot, including live providers, sessions, Thread workers, attachments, resource claims, and summary counts.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string', description: 'Optional machineId filter.' },
      },
    },
  },
  {
    op: 'machines.list',
    mcpName: 'aperture_machines_list',
    mutating: false,
    description: 'List tracked fleet machines and their live Gateway connection status.',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['online', 'offline', 'draining', 'unknown'] },
        service: { type: 'string' },
      },
    },
  },
  {
    op: 'machines.get',
    mcpName: 'aperture_machines_get',
    mutating: false,
    description: 'Read one fleet machine. Machine Venue policy is visible only to authorized principals.',
    inputSchema: { type: 'object', required: ['machineId'], properties: { machineId: { type: 'string' } } },
  },
  {
    op: 'roles.list',
    mcpName: 'aperture_roles_list',
    mutating: false,
    description: 'List live Gateway service/role provider registrations across the fleet.',
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string' },
        role: { type: 'string' },
        machineId: { type: 'string' },
      },
    },
  },
  {
    op: 'hosts.list',
    mcpName: 'aperture_hosts_list',
    mutating: false,
    description: 'List registered AHP Hosts, including live Gateway provider correlation.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        status: { type: 'string', enum: ['online', 'starting', 'draining', 'offline'] },
        harnessMode: { type: 'string', enum: ['ro-slot', 'resident-sidecar', 'checkout-free'] },
      },
    },
  },
  {
    op: 'hosts.get',
    mcpName: 'aperture_hosts_get',
    mutating: false,
    description: 'Get an authorized AHP Host and its loaded and available guidance.',
    inputSchema: { type: 'object', required: ['hostId'], properties: { hostId: { type: 'string' } } },
  },
  {
    op: 'hosts.reportAvailableGuidance',
    mcpName: 'aperture_hosts_report_available_guidance',
    mutating: true,
    description: 'Report the available immutable guidance for a Host and its sessions.',
    inputSchema: { type: 'object', required: ['hostId', 'availableGuidanceFingerprint'], properties: {
      hostId: { type: 'string' }, availableGuidanceFingerprint: { type: 'object' },
      severity: { type: 'string', enum: ['routine', 'required'] },
    } },
  },
  {
    op: 'hosts.ackGuidanceNotice',
    mutating: true,
    description: 'Record a stale guidance notice delivered by the session Host.',
    inputSchema: { type: 'object', required: ['hostId', 'sessionId', 'digest', 'severity'] },
  },
  {
    op: 'hosts.reload',
    mcpName: 'aperture_host_reload',
    mutating: true,
    description: 'Drain a Host generation, or move a quiet session to a Host with updated guidance.',
    inputSchema: { type: 'object', properties: {
      hostId: { type: 'string' }, sessionId: { type: 'string' }, targetHostId: { type: 'string' }, reason: { type: 'string' },
      sourceHostId: { type: 'string', description: 'For the authenticated current Host: reload and dispatch the continuation in one operation.' },
      reloadKey: { type: 'string', maxLength: 128, description: 'Retry key for one Host reload continuation.' },
      reportContinuationFailure: { type: 'boolean', description: 'For a recorded reload only, report exhausted continuation retries to the session.' },
    } },
  },
  {
    op: 'hosts.upsert',
    mcpName: 'aperture_hosts_upsert',
    mutating: true,
    description: 'Register or update an AHP Host record (computeId, runtime, harnessMode, stateVolume, workspace).',
    inputSchema: {
      type: 'object',
      required: ['hostId', 'machineId'],
      properties: {
        hostId: { type: 'string' },
        machineId: { type: 'string' },
        computeId: { type: 'string' },
        service: { type: 'string' },
        role: { type: 'string' },
        status: { type: 'string', enum: ['online', 'starting', 'draining', 'offline'] },
        runtime: { type: 'string' },
        harnessMode: { type: 'string', enum: ['ro-slot', 'resident-sidecar', 'checkout-free'] },
        stateVolume: { type: 'string' },
        workspace: { type: 'string' },
        capabilities: { type: 'array', items: { type: 'string' } },
        metadata: { type: 'object' },
        guidanceFingerprint: { type: 'object' },
      },
    },
  },
  {
    op: 'venueSources.list',
    mcpName: 'aperture_venue_sources_list',
    mutating: false,
    description: 'List declared Venue sources (static directories, singleton repos, worktree roots, container templates).',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        kind: { type: 'string', enum: ['static-dir', 'singleton-repo', 'worktree-root', 'container-template'] },
        repo: { type: 'string' },
      },
    },
  },
  {
    op: 'venueSources.upsert',
    mcpName: 'aperture_venue_sources_upsert',
    mutating: true,
    description: 'Register or update a Venue source eligible for static or dynamic Venue allocation.',
    inputSchema: {
      type: 'object',
      required: ['sourceId', 'machineId'],
      properties: {
        sourceId: { type: 'string' },
        machineId: { type: 'string' },
        kind: { type: 'string', enum: ['static-dir', 'singleton-repo', 'worktree-root', 'container-template'] },
        path: { type: 'string' },
        repo: { type: 'string' },
        template: { type: 'string' },
        defaultPrefix: { type: 'string' },
        platform: { type: 'string' },
        capabilities: { type: 'array', items: { type: 'string' } },
        policy: { type: 'object' },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'venues.list',
    mcpName: 'aperture_venues_list',
    mutating: false,
    description: 'List static and dynamic Venues with lifecycle state, prefix, offered tools, and lease status.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        sourceId: { type: 'string' },
        kind: { type: 'string', enum: [...VENUE_KINDS] },
        state: { type: 'string', enum: ['available', 'assigned', 'claimed', 'proved-usable', 'draining'] },
      },
    },
  },
  {
    op: 'venues.upsert',
    mcpName: 'aperture_venues_upsert',
    mutating: true,
    description: 'Register or update a zero-inference Venue adapter instance with a validated collision-free tool prefix.',
    inputSchema: {
      type: 'object',
      required: ['venueId', 'machineId', 'prefix'],
      properties: {
        venueId: { type: 'string' },
        sourceId: { type: 'string' },
        machineId: { type: 'string' },
        kind: { type: 'string', enum: [...VENUE_KINDS] },
        prefix: { type: 'string' },
        platform: { type: 'string' },
        workspace: { type: 'string' },
        tools: { type: 'array', items: { type: 'string' } },
        state: { type: 'string', enum: ['available', 'assigned', 'claimed', 'proved-usable', 'draining'] },
        venueModelRequests: { type: 'integer' },
        operatorApproved: { type: 'boolean', description: 'Explicit admin operator approval for a policy-enabled home escape hatch.' },
        projectionDigest: { type: 'string' },
        customizationNonce: { type: 'string' },
        provenanceSummary: { type: 'object' },
        authorizedPaths: { type: 'array', items: { type: 'string' } },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'venues.transition',
    mcpName: 'aperture_venues_transition',
    mutating: true,
    description: 'Transition a Venue lifecycle state (available, assigned, claimed, proved-usable, draining).',
    inputSchema: {
      type: 'object',
      required: ['venueId', 'state'],
      properties: {
        venueId: { type: 'string' },
        state: { type: 'string', enum: ['available', 'assigned', 'claimed', 'proved-usable', 'draining'] },
        sessionId: { type: 'string' },
        ttlSec: { type: 'integer' },
      },
    },
  },
  {
    op: 'venues.refresh',
    mcpName: 'aperture_venues_refresh',
    mutating: true,
    description: 'Refresh a read-only Machine Venue or Knowledge mirror. Update a writable Venue in its own worktree instead.',
    inputSchema: {
      type: 'object',
      required: ['venueId'],
      properties: { venueId: { type: 'string' } },
    },
  },
  {
    op: 'repos.list',
    mcpName: 'aperture_repos_list',
    mutating: false,
    description: 'List tracked durable repositories across machines from Gateway asset state.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        repo: { type: 'string' },
      },
    },
  },
  {
    op: 'worktrees.list',
    mcpName: 'aperture_worktrees_list',
    mutating: false,
    description: 'List tracked durable Git worktrees across machines with branch, lease, and owner metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        repo: { type: 'string' },
        status: { type: 'string', enum: ['active', 'idle', 'missing', 'archived'] },
      },
    },
  },
  {
    op: 'sessions.get',
    mcpName: 'aperture_sessions_get',
    mutating: false,
    description: 'Get a single agent session record by sessionId (O(1) targeted lookup).',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
      },
    },
  },
  {
    op: 'sessions.list',
    mcpName: 'aperture_sessions_list',
    mutating: false,
    description: 'List AHP and Bridge agent sessions across the fleet with their attached Venues.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        status: { type: 'string', enum: ['starting', 'active', 'idle', 'suspended', 'draining', 'closed'] },
        provider: { type: 'string' },
      },
    },
  },
  {
    op: 'sessions.instantiate',
    mcpName: 'aperture_sessions_instantiate',
    mutating: true,
    description: 'Idempotently instantiate an agent session on an available AHP Host (assigning an Aperture codename) and optionally attach initial Venues.',
    inputSchema: {
      type: 'object',
      required: ['hostId'],
      properties: {
        hostId: { type: 'string' },
        sessionId: { type: 'string' },
        codename: { type: 'string' },
        title: { type: 'string' },
        model: { type: 'string' },
        venueIds: { type: 'array', items: { type: 'string' } },
        idempotencyKey: { type: 'string' },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'sessions.stop',
    mcpName: 'aperture_sessions_stop',
    mutating: true,
    description: 'Suspend a session, detaching its live Venues while preserving the transcript and unsettled claims.',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        agendaAction: { type: 'boolean', description: 'Use the Agenda operator pause path for assigned sessions.' },
        reason: { type: 'string' },
        disposeIfClean: { type: 'boolean' },
        suspensionExpiresAt: { type: 'string', format: 'date-time' },
      },
    },
  },
  {
    op: 'sessions.resume',
    mcpName: 'aperture_sessions_resume',
    mutating: true,
    description: 'Resume a session on the same Host or migrate it to targetHostId. Reattach preserved Venues and reprovision disposed worktrees when their saved source is available.',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        targetHostId: { type: 'string', description: 'Optional target online AHP Host ID to migrate a suspended session to (exports durable session state from source Host, imports onto target Host, resumes, and reattaches Venues).' },
        agendaAction: { type: 'boolean', description: 'Resume assigned work through Agenda eligibility and Venue lock checks.' },
        recoverForSettlement: { type: 'boolean', description: 'Resume an Agenda worker only to settle a blocking claim after interrupted retirement while its assignment still holds its Venue locks.' },
        skipStateTransfer: { type: 'boolean', description: 'When migrating with targetHostId, skip host-to-host state export/import if the target Host already shares or received /state out-of-band.' },
        reattachVenues: { type: 'boolean', description: 'Reattach previously attached Venues (default true).' },
        venueIds: { type: 'array', items: { type: 'string' } },
        ttlSec: { type: 'integer' },
      },
    },
  },
  {
    op: 'sessions.close',
    mcpName: 'aperture_sessions_close',
    mutating: true,
    description: 'Terminal close/finalize for an agent session. Gated on ownership claims: refuses closing when any claim is dirty/ahead/requires-settlement unless force=true with reason. Releases clean claims and detaches live Venues.',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        agendaAction: { type: 'boolean', description: 'Cancel the Agenda assignment before closing its session.' },
        releaseCleanClaims: { type: 'boolean', description: 'Automatically release clean/active claims on close (default true).' },
        terminalBoundary: { type: 'object', description: 'Session Logging boundary when the Host cannot report one.' },
        force: { type: 'boolean', description: 'Force-release dirty/ahead claims on close (requires reason).' },
        reason: { type: 'string' },
      },
    },
  },
  {
    op: 'sessions.updateStatus',
    mutating: true,
    description: 'Report session termination through the coordinated close path using the observed session revision.',
    inputSchema: {
      type: 'object',
      required: ['sessionId', 'status', 'expectedRevision'],
      properties: {
        sessionId: queueId, status: { type: 'string', enum: ['closed', 'failed', 'error'] },
        expectedRevision: queueRevision, reason: queueReason,
      },
    },
  },
  {
    op: 'sessions.send',
    mcpName: 'aperture_sessions_send',
    mutating: true,
    description: 'Send a user chat message to a live agent session. With wait=true, blocks until the turn completes and returns the agent reply and tool calls; otherwise returns once the turn has started.',
    inputSchema: {
      type: 'object',
      required: ['sessionId', 'text'],
      properties: {
        sessionId: { type: 'string' },
        text: { type: 'string', description: 'Non-empty user message text.' },
        wait: { type: 'boolean', description: 'Wait for the turn to complete (default false).' },
        flushProjection: { type: 'boolean', description: 'Publish current Venue tools and customizations before starting the turn.' },
        timeoutMs: { type: 'integer', minimum: 1000, maximum: 120000, description: 'Maximum wait for turn completion when wait=true (default 60000).' },
        idempotencyKey: { type: 'string', maxLength: 256, description: 'Optional retry key. Retrying with the same key returns or awaits the original turn instead of sending a duplicate message.' },
      },
    },
  },
  {
    op: 'sessions.transcript',
    mcpName: 'aperture_sessions_transcript',
    mutating: false,
    description: 'Read the most recent chat turns (prompts, agent replies, and tool calls) of a live agent session, bounded by limit.',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        limit: { type: 'integer', minimum: 1, maximum: 200, description: 'Number of most recent turns to return (default 50).' },
      },
    },
  },
  {
    op: 'rollout.pause',
    mcpName: 'aperture_rollout_pause',
    mutating: true,
    description: 'Coordinated quiet-boundary pause for rolling upgrades of Copilot CLI, AHP Host (Bridge), or Worktree Allocator (Chamber): drains in-flight turns/tool calls, detaches live Venues while saving prefixes, and marks affected sessions suspended (pauseKind=upgrade) with transcripts and claims preserved.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', description: 'Target AHP Host ID to drain and pause.' },
        machineId: { type: 'string', description: 'Optional machine ID (drains Hosts and/or Venue Allocator on this machine).' },
        waitIdleMs: { type: 'integer', minimum: 100, maximum: 120000, description: 'Maximum time to wait for in-flight turns/tools to hit a quiet boundary (default 30000).' },
        deferIfBusy: { type: 'boolean', description: 'When true, run Phase 1 host.quiesce across target and Venue-attached remote Hosts first; if any turn/tool call remains busy after waitIdleMs, release all fences and return { paused: false, deferred: true } without interrupting live sessions.' },
        reason: { type: 'string', description: 'Human-readable rollout/upgrade reason.' },
      },
    },
  },
  {
    op: 'rollout.pauseCheckpoint',
    mcpName: 'aperture_rollout_pause_checkpoint',
    mutating: true,
    description: 'Strictly checkpoint-safe between-turn rollout pause (always enforces deferIfBusy=true and fails closed on N-1 Gateways lacking checkpoint-safe fencing).',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string', description: 'Target AHP Host ID to quiesce and pause between turns.' },
        machineId: { type: 'string', description: 'Optional machine ID (quiesces Hosts and/or Venue Allocator on this machine).' },
        waitIdleMs: { type: 'integer', minimum: 100, maximum: 120000, description: 'Maximum time to wait for in-flight turns/tools to hit a quiet boundary (default 30000).' },
        reason: { type: 'string', description: 'Human-readable rollout/upgrade reason.' },
      },
    },
  },
  {
    op: 'rollout.resume',
    mcpName: 'aperture_rollout_resume',
    mutating: true,
    description: 'Resume sessions paused for a rolling upgrade (pauseKind=upgrade), restoring target Hosts/Allocators online and reattaching saved Venues with their exact prior prefixes.',
    inputSchema: {
      type: 'object',
      properties: {
        hostId: { type: 'string' },
        machineId: { type: 'string' },
        ttlSec: { type: 'integer' },
      },
    },
  },
  {
    op: 'attachments.list',
    mcpName: 'aperture_attachments_list',
    mutating: false,
    description: 'List 1-to-N Host session <-> Venue attachments.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionId: { type: 'string' },
        hostId: { type: 'string' },
        venueId: { type: 'string' },
        status: { type: 'string', enum: ['pending', 'attached', 'detached', 'failed'] },
      },
    },
  },
  {
    op: 'venues.provision',
    mcpName: 'aperture_venues_provision',
    mutating: true,
    description: 'Provision a dynamic Venue (creating a durable Git worktree from a declared Venue source and starting its zero-inference tool adapter) and optionally attach it directly to an AHP Host session.',
    inputSchema: {
      type: 'object',
      properties: {
        sourceId: { type: 'string', description: 'Declared venueSource ID (optional when repo is specified).' },
        repo: { type: 'string', description: 'Repository slug or owner/repo matching a declared venueSource.' },
        machineId: { type: 'string', description: 'Optional machineId filter when resolving by repo.' },
        branch: { type: 'string', description: 'Optional Git branch name to create for the worktree.' },
        baseRef: { type: 'string', description: 'Optional base Git ref (for example HEAD or origin/dev).' },
        intendedUpstreamRef: { type: ['string', 'null'], description: 'Persistent Git ref for safe disposal when it differs from baseRef.' },
        prefix: { type: 'string', description: 'Optional collision-free tool prefix (2..32 lowercase alphanumeric/underscore).' },
        sessionId: { type: 'string', description: 'Optional AHP Host sessionId to immediately attach the provisioned Venue to.' },
        ttlSec: { type: 'integer', description: 'Optional attachment lease TTL in seconds.' },
        idempotencyKey: { type: 'string', description: 'Optional idempotency key for safe retries.' },
        metadata: { type: 'object', description: 'Optional extra metadata passed to the allocator.' },
      },
    },
  },
  {
    op: 'venues.attach',
    mcpName: 'aperture_venues_attach',
    mutating: true,
    description: 'Attach one or more Venues to a Host session with prefix-collision and exclusive-lease validation.',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        ...VENUE_ATTACH_SELECTION,
        hostId: { type: 'string' },
        idempotencyKey: { type: 'string' },
        ttlSec: { type: 'integer' },
        operatorApproved: { type: 'boolean', description: 'Explicit admin operator approval for a policy-enabled home escape hatch.' },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'venues.muxRoster',
    mutating: false,
    description: 'Read the live Venue routes for an authorized Host session.',
    inputSchema: { type: 'object', required: ['sessionId', 'hostId'], properties: {
      sessionId: { type: 'string' }, hostId: { type: 'string' }, includeProjection: { type: 'boolean' },
    } },
  },
  {
    op: 'venues.executeMuxed',
    mutating: true,
    description: 'Forward a registered tool call from its Host to an attached Venue.',
    inputSchema: { type: 'object', required: ['sessionId', 'hostId', 'attachmentId', 'leaseId', 'name', 'arguments', 'toolCallId'], properties: {
      sessionId: { type: 'string' }, hostId: { type: 'string' }, attachmentId: { type: 'string' }, leaseId: { type: 'string' },
      name: { type: 'string' }, arguments: { type: 'object' }, toolCallId: { type: 'string' },
      nonCore: { type: 'boolean' }, projectionClientId: { type: 'string' },
    } },
  },
  {
    op: 'venues.readCustomizationResource',
    mutating: false,
    description: 'List or read a published customization resource for the current Host.',
    inputSchema: { type: 'object', required: ['sessionId', 'hostId', 'attachmentId', 'leaseId', 'projectionClientId', 'method', 'params'], properties: {
      sessionId: { type: 'string' }, hostId: { type: 'string' }, attachmentId: { type: 'string' }, leaseId: { type: 'string' },
      projectionClientId: { type: 'string' }, method: { enum: ['resourceList', 'resourceRead'] }, params: { type: 'object' },
    } },
  },
  {
    op: 'venues.detach',
    mcpName: 'aperture_venues_detach',
    mutating: true,
    description: 'Detach a Venue and release its lease. Optionally dispose of its worktree only after verifying it is safe to remove.',
    inputSchema: {
      type: 'object',
      properties: {
        attachmentId: { type: 'string' },
        sessionId: { type: 'string' },
        venueId: { type: 'string' },
        reason: { type: 'string' },
        disposeIfClean: { type: 'boolean' },
      },
    },
  },
  {
    op: 'venues.renew',
    mcpName: 'aperture_venues_renew',
    mutating: true,
    description: 'Renew an active Venue attachment lease and report live connectivity health (connected, reconnecting, degraded) so deliberate attachments stay alive across long sessions.',
    inputSchema: {
      type: 'object',
      properties: {
        attachmentId: { type: 'string' },
        venueId: { type: 'string' },
        sessionId: { type: 'string' },
        leaseId: { type: 'string' },
        ttlSec: { type: 'integer' },
        health: { type: 'string', enum: ['connected', 'reconnecting', 'degraded', 'detached'] },
        reconnectCount: { type: 'integer' },
        lastError: { type: 'string' },
      },
    },
  },
  {
    op: 'claims.list',
    mcpName: 'aperture_claims_list',
    mutating: false,
    description: 'List durable ownership claims for Threads or standalone sessions.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionId: { type: 'string' },
        forumThreadId: { type: 'string' },
        threadId: { type: 'string' },
        ownerKind: { type: 'string', enum: ['thread', 'session'] },
        machineId: { type: 'string' },
        resourceKind: { type: 'string', enum: ['worktree', 'container', 'codespace', 'pr', 'venue', 'external'] },
        status: { type: 'string', enum: ['active', 'requires-settlement', 'released', 'transferred'] },
      },
    },
  },
  {
    op: 'claims.upsert',
    mcpName: 'aperture_claims_upsert',
    mutating: true,
    description: 'Create or update an ownership claim (including clean/dirty/ahead settlement state or external Codespace/PR resources).',
    inputSchema: {
      type: 'object',
      required: ['resourceId'],
      properties: {
        claimId: { type: 'string' },
        sessionId: { type: 'string' },
        threadId: { type: 'string' },
        ownerKind: { type: 'string', enum: ['thread', 'session'] },
        resourceKind: { type: 'string', enum: ['worktree', 'container', 'codespace', 'pr', 'venue', 'external'] },
        resourceId: { type: 'string' },
        machineId: { type: 'string' },
        repo: { type: 'string' },
        branch: { type: 'string' },
        path: { type: 'string' },
        venueId: { type: 'string' },
        dirtyState: { type: 'string', enum: ['clean', 'dirty', 'ahead', 'unknown'] },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'claims.release',
    mcpName: 'aperture_claims_release',
    mutating: true,
    description: 'Release an ownership claim once clean/settled; refuses modified/dirty worktrees unless force is explicitly confirmed with a reason.',
    inputSchema: {
      type: 'object',
      required: ['claimId'],
      properties: {
        claimId: { type: 'string' },
        force: { type: 'boolean' },
        reason: { type: 'string' },
      },
    },
  },
  {
    op: 'claims.transfer',
    mcpName: 'aperture_claims_transfer',
    mutating: true,
    description: 'Transfer an open resource ownership claim atomically to another Thread or live session.',
    inputSchema: {
      type: 'object',
      required: ['claimId'],
      properties: {
        claimId: { type: 'string' },
        toThreadId: { type: 'string' },
        toSessionId: { type: 'string' },
        reason: { type: 'string' },
      },
    },
  },
  {
    op: 'threads.list',
    mcpName: 'aperture_threads_list',
    mutating: false,
    description: 'List durable Threads (custody owners) across the fleet with their status, active session, executionRevision, and handback.',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['active', 'paused', 'archived', 'done'] },
        owner: { type: 'string' },
        activeSessionId: { type: 'string' },
      },
    },
  },
  {
    op: 'agenda.admit',
    mcpName: 'agenda_admit_item',
    mutating: true,
    description: 'Admit an explicit Thread execution contract into the Global Agenda DAG (rejecting un-admitted external issues, Discuss mode, and dependency cycles).',
    inputSchema: {
      type: 'object',
      required: ['threadId'],
      oneOf: [{ required: ['itemId'] }, { required: ['idempotencyKey'] }],
      properties: {
        itemId: { type: 'string' },
        idempotencyKey: { type: 'string' },
        threadId: { type: 'string' },
        lineageId: { type: 'string' },
        routineId: { type: 'string' },
        mode: { type: 'string', enum: ['Plan', 'Autopilot'] },
        workClass: { type: 'string' },
        priority: { type: 'number' },
        estimatedCostUsd: { type: 'number' },
        requiresLlm: { type: 'boolean' },
        dependsOn: { type: 'array', items: { type: 'string' } },
        childIds: { type: 'array', items: { type: 'string' } },
        childSuccessPredicate: { type: 'string' },
        requiredVenueLocks: { type: 'array', items: { type: 'string' } },
        preferredWorkerId: { type: 'string' },
        excludeAuthor: { type: 'boolean' },
        authorSessionId: { type: 'string' },
        providerId: { type: 'string' },
        evictable: { type: 'boolean' },
        isExternalTrackerIssue: { type: 'boolean' },
        explicitAdmission: { type: 'boolean' },
      },
    },
  },
  {
    op: 'routines.register',
    mcpName: 'routines_register',
    mutating: true,
    description: 'Register an Automated Routine using a stable routineId or registration idempotencyKey.',
    inputSchema: {
      type: 'object',
      anyOf: [{ required: ['routineId'] }, { required: ['idempotencyKey'] }],
      properties: {
        routineId: { type: 'string' },
        idempotencyKey: { type: 'string' },
        title: { type: 'string' },
        sourceThreadId: { type: 'string' },
        triggerKind: { type: 'string' },
        scheduleCron: { type: 'string' },
        instructions: { type: 'string' },
        exitCriteria: { type: 'array', maxItems: MAX_ROUTINE_EXIT_CRITERIA, items: { type: 'object' } },
        maxConcurrentOccurrences: { type: 'integer', minimum: 1, maximum: 20 },
        maxRemediationAttempts: { type: 'integer' },
        remediationBackoffMs: { type: 'integer' },
        cannotVerifyBackoffMs: { type: 'integer' },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'routines.graduate',
    mcpName: 'routines_graduate_thread',
    mutating: true,
    description: 'Graduate an approved exploratory Forum Thread into a Gateway-owned Automated Routine.',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'title'],
      properties: {
        threadId: { type: 'string' },
        title: { type: 'string' },
        idempotencyKey: { type: 'string' },
        scheduleCron: { type: 'string' },
        instructions: { type: 'string' },
        exitCriteria: { type: 'array', maxItems: MAX_ROUTINE_EXIT_CRITERIA, items: { type: 'object' } },
        maxConcurrentOccurrences: { type: 'integer', minimum: 1, maximum: 20 },
        maxRemediationAttempts: { type: 'integer' },
      },
    },
  },
  {
    op: 'forum.threads.create',
    mcpName: 'forum_create_thread',
    mutating: true,
    description: 'Create a unified Forum Thread (defaults to Discuss mode; separate conversation, execution, and custody lifecycles).',
    inputSchema: {
      type: 'object',
      required: ['title'],
      properties: {
        threadId: { type: 'string' },
        title: { type: 'string' },
        mode: { type: 'string', enum: ['Discuss', 'Plan', 'Autopilot'] },
        parentThreadId: { type: 'string' },
        initialBody: { type: 'string' },
        metadata: { type: 'object' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'routines.startOccurrence',
    mcpName: 'routines_start_occurrence',
    mutating: true,
    description: 'Start a Routine occurrence with a stable logical occurrence ID, strict idempotency, and a fresh AHP session.',
    inputSchema: {
      type: 'object',
      required: ['routineId', 'scheduleSlotKey'],
      properties: {
        routineId: { type: 'string' },
        scheduleSlotKey: { type: 'string' },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'routines.evaluateOccurrence',
    mcpName: 'routines_evaluate_occurrence',
    mutating: true,
    description: 'Submit revision-bound observations about a routine’s declared exit criteria.',
    inputSchema: {
      type: 'object',
      required: ['occurrenceId', 'executionRevision', 'artifactRevision', 'evidence'],
      properties: {
        occurrenceId: { type: 'string' },
        executionRevision: { type: 'integer' },
        artifactRevision: { type: 'integer' },
        evidence: {
          type: 'object',
          required: ['checks'],
          properties: {
            evidenceId: { type: 'string', description: 'Stable upstream observation ID; reuse it when retrying the same delivery.' },
            checks: { type: 'object', additionalProperties: { enum: ['passed', 'failed', 'pending', 'unavailable'] } },
          },
        },
      },
    },
  },
  {
    op: 'routines.tick',
    mcpName: 'routines_tick',
    mutating: true,
    description: 'Start due scheduled occurrences and retry pending remediation dispatches.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    op: 'routines.retryRemediationDelivery',
    mcpName: 'routines_retry_remediation_delivery',
    mutating: true,
    description: 'Re-arm an exhausted remediation delivery using its original idempotency key.',
    inputSchema: { type: 'object', required: ['occurrenceId'], properties: { occurrenceId: { type: 'string' } } },
  },
  {
    op: 'routines.recovery.status',
    mcpName: 'routines_recovery_status',
    mutating: false,
    description: 'Inspect the restore hold and the routine occurrences that need reconciliation.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    op: 'routines.recovery.reconcile',
    mcpName: 'routines_recovery_reconcile',
    mutating: true,
    description: 'Record operator verification of Host and forge state and settle the listed restored occurrences.',
    inputSchema: {
      type: 'object',
      required: ['recoveryId', 'priorGatewayFenced', 'hostAndForgeReconciled', 'settledOccurrenceIds', 'evidence'],
      properties: {
        recoveryId: { type: 'string' },
        priorGatewayFenced: { type: 'boolean', const: true },
        hostAndForgeReconciled: { type: 'boolean', const: true },
        settledOccurrenceIds: { type: 'array', items: { type: 'string' } },
        evidence: { type: 'string' },
      },
    },
  },
  {
    op: 'forum.threads.get',
    mcpName: 'forum_get_thread',
    mutating: false,
    description: 'Get a Forum Thread and bounded pages of its input, attachment, and Steering Card history.',
    inputSchema: {
      type: 'object',
      required: ['threadId'],
      properties: {
        threadId: { type: 'string' },
        historyLimit: { type: 'integer', minimum: 1, maximum: 100 },
        historyCursors: { type: 'object', description: 'Use nextCursors from the previous response; null skips a completed history.' },
      },
    },
  },
  {
    op: 'agenda.list',
    mcpName: 'agenda_list_items',
    mutating: false,
    description: 'List Global Agenda DAG items ordered by priority.',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string' },
        lineageId: { type: 'string' },
        routineId: { type: 'string' },
      },
    },
  },
  {
    op: 'forum.threads.getAttachment',
    mcpName: 'forum_get_thread_attachment',
    mutating: false,
    description: 'Read one sanitized Forum attachment by Thread and attachment ID. Requires Thread ownership or admin.',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'attachmentId'],
      properties: {
        threadId: { type: 'string' },
        attachmentId: { type: 'string' },
      },
    },
  },
  {
    op: 'forum.threads.list',
    mcpName: 'forum_list_threads',
    mutating: false,
    description: 'List Forum Threads filtered by mode, conversation status, or execution status.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['Discuss', 'Plan', 'Autopilot'] },
        conversationStatus: { type: 'string' },
        executionStatus: { type: 'string' },
        limit: { type: 'integer' },
      },
    },
  },
  {
    op: 'forum.threads.postInput',
    mcpName: 'forum_post_input',
    mutating: true,
    description: 'Post a typed input (reply, steer, approval, or external-evidence) to a Forum Thread with strict authority & revision checks.',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'inputType'],
      properties: {
        threadId: { type: 'string' },
        inputType: { type: 'string', enum: ['reply', 'steer', 'approval', 'external-evidence'] },
        body: { type: 'string' },
        payload: { type: 'object' },
        expectedExecutionRevision: { type: 'integer' },
        expectedArtifactRevision: { type: 'integer' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'router.route',
    mcpName: 'aperture_router_route',
    mutating: false,
    description: 'Route an event deterministically first, falling back to the stateless AHP Host decision.ask router only for natural-language ambiguity.',
    inputSchema: {
      type: 'object',
      required: ['eventType'],
      properties: {
        eventType: { type: 'string' },
        task: { type: 'string' },
        threadId: { type: 'string', description: 'Forum Thread whose Agenda budget accounts for model routing.' },
        payload: { type: 'object' },
      },
    },
  },
  {
    op: 'threads.get',
    mcpName: 'aperture_threads_get',
    mutating: false,
    description: 'Get a single Thread with its durable handback and open custody claims.',
    inputSchema: {
      type: 'object',
      required: ['threadId'],
      properties: { threadId: { type: 'string' } },
    },
  },
  {
    op: 'agenda.dispatchNext',
    mcpName: 'agenda_dispatch_next',
    mutating: true,
    description: 'Deterministically dispatch the highest-priority eligible Agenda item with atomic pre-dispatch spend reservation and Venue lock acquisition.',
    inputSchema: {
      type: 'object',
      properties: {
        availableWorkerIds: { type: 'array', items: { type: 'string' } },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'routines.recovery.resume',
    mcpName: 'routines_recovery_resume',
    mutating: true,
    description: 'Resume unattended routine scheduling after operator reconciliation of the current restore.',
    inputSchema: { type: 'object', required: ['recoveryId'], properties: { recoveryId: { type: 'string' } } },
  },
  {
    op: 'inbox.upsert',
    mcpName: 'inbox_upsert_item',
    mutating: true,
    description: 'Upsert a projected Slow-Chat Inbox item for a Forum Lens.',
    inputSchema: {
      type: 'object',
      required: ['itemId'],
      properties: {
        itemId: { type: 'string' },
        lens: { type: 'string', enum: ['operator-inbox', 'automated-routines', 'global-agenda', 'fleet-topology'] },
        kind: { type: 'string' },
        priority: { type: 'number' },
        escalated: { type: 'boolean' },
        title: { type: 'string' },
        statusChip: { type: 'string' },
        threadId: { type: 'string' },
        routineId: { type: 'string' },
        cardId: { type: 'string' },
        doc: { type: 'object' },
      },
    },
  },
  {
    op: 'forum.threads.setMode',
    mcpName: 'forum_set_thread_mode',
    mutating: true,
    description: 'Switch Forum Thread execution mode (Discuss <-> Plan <-> Autopilot); downgrades increment executionRevision, revoke mutation grants, supersede pending Steering Cards, and stop active writers.',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'mode'],
      properties: {
        threadId: { type: 'string' },
        mode: { type: 'string', enum: ['Discuss', 'Plan', 'Autopilot'] },
        reason: { type: 'string' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'forum.threads.admitContract',
    mcpName: 'forum_admit_execution_contract',
    mutating: true,
    description: 'Admit a read-only Plan contract or an Autopilot contract. Active workers are supported only in Autopilot.',
    inputSchema: {
      type: 'object',
      required: ['threadId'],
      properties: {
        threadId: { type: 'string' },
        exitCriteria: { type: 'array', items: { type: 'object' } },
        venuePolicy: { type: 'object' },
        dependsOn: { type: 'array', items: { type: 'string' } },
        childSuccessPredicate: { type: 'string' },
        budgetUsd: { type: 'number' },
        activeSessionId: { type: 'string' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'threads.upsert',
    mcpName: 'aperture_threads_upsert',
    mutating: true,
    description: 'Create or update a durable Thread custody owner (preserving open custody across executionRevision increments).',
    inputSchema: {
      type: 'object',
      required: ['threadId'],
      properties: {
        threadId: { type: 'string', description: 'Caller-supplied stable Thread ID. Reuse it when retrying creation.' },
        title: { type: 'string' },
        status: { type: 'string', enum: ['active', 'paused', 'done'] },
        activeSessionId: { type: ['string', 'null'] },
        incrementExecutionRevision: { type: 'boolean' },
        expectedRevision: { type: 'integer', minimum: 0, description: 'Required for a handback or a change to an existing worker lease. To advance executionRevision without changing the lease, supply this or expectedExecutionRevision with threadId.' },
        expectedExecutionRevision: { type: 'integer', minimum: 1, description: 'Check the current execution generation.' },
        sessionId: { type: 'string', description: 'Current worker session; required when writing a handback.' },
        handback: { type: 'object' },
        metadata: { type: 'object' },
      },
    },
  },
  {
    op: 'forum.threads.attachArtifact',
    mcpName: 'forum_attach_execution_artifact',
    mutating: true,
    description: 'Attach a source-side sanitized Execution Attachment (stored in Tier 2 CAS Object Store with Session Logging exclusions).',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'payload', 'executionRevision', 'artifactRevision'],
      properties: {
        threadId: { type: 'string' },
        payload: { type: 'object' },
        executionRevision: { type: 'integer' },
        artifactRevision: { type: 'integer' },
        bumpArtifactRevision: { type: 'boolean' },
        statusChip: { type: 'string' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'moderator.propose',
    mcpName: 'aperture_moderator_propose',
    mutating: true,
    description: 'Submit an Agenda proposal from a registered Moderator or stateless Router for Gateway transactional validation and commit.',
    inputSchema: {
      type: 'object',
      required: ['proposerId', 'kind', 'threadId'],
      properties: {
        proposalId: { type: 'string' },
        proposerId: { type: 'string' },
        proposerRole: { type: 'string' },
        domainShard: { type: 'string' },
        kind: { type: 'string' },
        threadId: { type: 'string' },
        payload: { type: 'object' },
        expectedRevision: { type: 'integer', minimum: 0 },
      },
    },
  },
  {
    op: 'agenda.preempt',
    mcpName: 'agenda_request_preempt',
    mutating: true,
    description: 'Eligibility-checked Preempt: verifies dependencies, budget, and Venue locks before suspending the lowest-priority compatible worker.',
    inputSchema: {
      type: 'object',
      required: ['itemId'],
      properties: {
        itemId: { type: 'string' },
        availableWorkerIds: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    op: 'inbox.answerSteeringCard',
    mcpName: 'inbox_answer_steering_card',
    mutating: true,
    description: 'Save the operator’s response to a pending Steering Card.',
    inputSchema: {
      type: 'object',
      required: ['cardId'],
      properties: {
        cardId: { type: 'string' },
        answers: { type: 'object', description: 'Structured responses for a canonical Forum Steering Card.' },
        actionId: { type: 'string' },
        text: { type: 'string' },
      },
    },
  },
  {
    op: 'forum.steeringCards.emit',
    mcpName: 'forum_emit_steering_card',
    mutating: true,
    description: 'Emit a first-class Steering Card (worker-blocking bound to executionRevision+artifactRevision suspending the worker, or standalone bound to proposalRevision).',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'title', 'contextBrief', 'questions'],
      properties: {
        threadId: { type: 'string' },
        kind: { type: 'string', enum: ['worker-blocking', 'standalone'] },
        title: { type: 'string' },
        contextBrief: { type: 'string' },
        evidenceLinks: { type: 'array', items: { type: 'string' } },
        questions: { type: 'array', items: { type: 'object' } },
        sessionId: { type: 'string' },
        expectedExecutionRevision: { type: 'integer' },
        expectedArtifactRevision: { type: 'integer' },
        bindArtifactRevision: { type: 'boolean' },
        proposalRevision: { type: 'integer' },
        targetRevisions: { type: 'object' },
        proposalAction: { type: 'string' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'moderator.sweep',
    mcpName: 'aperture_moderator_sweep',
    mutating: true,
    description: 'Run the scheduled anti-graveyard sweep over quiet Discuss/Plan threads and stalled Autopilot executions.',
    inputSchema: {
      type: 'object',
      properties: {
        threads: { type: 'array', items: { type: 'object' } },
        discussQuietDays: { type: 'number' },
        planQuietDays: { type: 'number' },
        autopilotStallHours: { type: 'number' },
      },
    },
  },
  {
    op: 'agenda.complete',
    mcpName: 'agenda_complete_item',
    mutating: true,
    description: 'Complete an Agenda item, releasing Venue locks and settling its reservation. Verified Forum work requires the evaluated artifactRevision.',
    inputSchema: {
      type: 'object',
      required: ['itemId'],
      properties: {
        itemId: { type: 'string' },
        status: { type: 'string', enum: ['verified', 'failed', 'canceled', 'superseded', 'parked'] },
        actualCostUsd: { type: 'number' },
        outcome: { type: 'string' },
        assignmentId: { type: 'string' },
        workerId: { type: 'string' },
        artifactRevision: { type: 'integer', minimum: 1 },
        operatorOverride: { type: 'boolean' },
        reviewerSessionId: { type: 'string' },
        prHeadSha: { type: 'string' },
      },
    },
  },
  {
    op: 'inbox.query',
    mcpName: 'inbox_query',
    mutating: false,
    description: 'Query a cheap keyset-paginated Slow-Chat Inbox lens with consistent snapshot reload on cursor gap.',
    inputSchema: {
      type: 'object',
      properties: {
        lens: { type: 'string', enum: ['operator-inbox', 'automated-routines', 'global-agenda', 'fleet-topology'] },
        limit: { type: 'integer' },
        cursor: { type: 'string' },
        onlySteeringCards: { type: 'boolean' },
      },
    },
  },
  {
    op: 'forum.steeringCards.list',
    mcpName: 'forum_list_steering_cards',
    mutating: false,
    description: 'List Steering Cards filtered by threadId or status.',
    inputSchema: {
      type: 'object',
      properties: {
        threadId: { type: 'string' },
        status: { type: 'string', enum: ['pending', 'answered', 'superseded', 'stale'] },
        limit: { type: 'integer', minimum: 1, maximum: 100 },
        cursor: { type: 'integer', minimum: 0 },
      },
    },
  },
  {
    op: 'inbox.advanceSteeringTriage',
    mcpName: 'inbox_advance_steering_triage',
    mutating: true,
    description: 'Complete triage of a pending Steering Card and return the next highest-priority pending Steering Card.',
    inputSchema: {
      type: 'object',
      required: ['answeredCardId'],
      properties: {
        answeredCardId: { type: 'string' },
      },
    },
  },
  {
    op: 'forum.steeringCards.answer',
    mcpName: 'forum_answer_steering_card',
    mutating: true,
    description: 'Submit structured operator answers to a Steering Card with strict revision gating (stale answers record visibly without resuming old authority).',
    inputSchema: {
      type: 'object',
      required: ['cardId', 'answers'],
      properties: {
        cardId: { type: 'string' },
        answers: { type: 'object' },
        idempotencyKey: { type: 'string', maxLength: 256 },
      },
    },
  },
  {
    op: 'moderator.getPlanSweepCard',
    mcpName: 'aperture_moderator_get_plan_sweep_card',
    mutating: false,
    description: 'Get the latest persisted Plan sweep Steering Card for operator review.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    op: 'distiller.enqueue',
    mcpName: 'aperture_distiller_enqueue',
    mutating: true,
    description: 'Enqueue a low-priority idle-capacity Knowledge Distillation job targeting Gateway local Tier 3 Working Wiki (rejecting silent external writes).',
    inputSchema: {
      type: 'object',
      required: ['sourceThreadId', 'topicKey', 'summary'],
      properties: {
        sourceThreadId: { type: 'string' },
        topicKey: { type: 'string' },
        summary: { type: 'string' },
        title: { type: 'string' },
        tags: { type: 'array', items: { type: 'string' } },
        suggestExternalPromotion: { type: 'boolean' },
        directExternalWrite: { type: 'boolean' },
      },
    },
  },
  {
    op: 'threads.archive',
    mcpName: 'aperture_threads_archive',
    mutating: true,
    description: 'Archive a Thread while strictly preserving all open Thread-level resource ownership claims.',
    inputSchema: {
      type: 'object',
      required: ['threadId'],
      properties: {
        threadId: { type: 'string' },
        expectedRevision: { type: 'integer', minimum: 1, description: 'Required when archiving a Thread with an active worker lease.' },
        reason: { type: 'string' },
      },
    },
  },
  {
    op: 'agenda.provider.reportHealth',
    mcpName: 'agenda_report_provider_health',
    mutating: true,
    description: 'Report an observed model-provider failure or recovery. Include the probe ID when reporting a claimed recovery probe.',
    inputSchema: {
      type: 'object', required: ['healthy'],
      properties: { providerId: { type: 'string' }, healthy: { type: 'boolean' }, probeId: { type: 'string' }, probeCooldownMs: { type: 'integer' } },
    },
  },
  {
    op: 'agenda.provider.claimProbe',
    mcpName: 'agenda_claim_provider_probe',
    mutating: true,
    description: 'Claim one bounded recovery probe for an open model-provider circuit without dispatching model work.',
    inputSchema: {
      type: 'object',
      properties: { providerId: { type: 'string' }, probeCooldownMs: { type: 'integer' } },
    },
  },
  {
    op: 'agenda.quota.setPressure',
    mcpName: 'agenda_set_quota_pressure',
    mutating: true,
    description: 'Report the current provider quota pressure so Agenda can shed lower-priority work.',
    inputSchema: {
      type: 'object', required: ['level'],
      properties: { level: { type: 'string', enum: ['normal', 'elevated', 'critical'] } },
    },
  },
  {
    op: 'agenda.budget.setCap',
    mcpName: 'agenda_set_budget_cap',
    mutating: true,
    description: 'Configure hard and soft budget caps for a threadLineage, routine, or fleet scope.',
    inputSchema: {
      type: 'object',
      required: ['scopeKind', 'hardLimitUsd'],
      properties: {
        scopeKind: { type: 'string', enum: ['threadLineage', 'routine', 'fleet'] },
        scopeId: { type: 'string' },
        hardLimitUsd: { type: 'number' },
        softLimitUsd: { type: 'number' },
      },
    },
  },
  {
    op: 'distiller.processIdle',
    mcpName: 'aperture_distiller_process_idle',
    mutating: true,
    description: 'Process queued idle-capacity Knowledge Distillation jobs (shedding automatically under quota pressure).',
    inputSchema: {
      type: 'object',
      properties: {
        quotaPressureLevel: { type: 'string', enum: ['normal', 'elevated', 'critical'] },
        maxJobs: { type: 'integer' },
      },
    },
  },
  {
    op: 'threads.handback',
    mcpName: 'aperture_threads_handback',
    mutating: true,
    description: 'Write a concise durable Thread handback (decisions, pending work, custody pointers, artifact refs) for fast fresh-session ramp-in.',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'sessionId', 'expectedRevision', 'handback'],
      properties: {
        threadId: { type: 'string' },
        sessionId: { type: 'string' },
        expectedRevision: { type: 'integer', minimum: 1 },
        expectedExecutionRevision: { type: 'integer', minimum: 1 },
        handback: { type: 'object' },
      },
    },
  },
  {
    op: 'sessions.retireIdle',
    mcpName: 'aperture_sessions_retire_idle',
    mutating: true,
    description: 'Aggressively retire a non-suspended idle session at a true quiet boundary once all Venues are deliberately detached (never blocking on Thread custody or Search/Chronicle indexing).',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        quietBoundary: { type: 'object' },
        terminalBoundary: { type: 'object' },
        reason: { type: 'string' },
      },
    },
  },
  {
    op: 'sessions.checkStateReclamation',
    mcpName: 'aperture_sessions_check_state_reclamation',
    mutating: false,
    description: 'Check whether protected Host /state for a retired session may be reclaimed based on Session Logging terminal boundary accounting.',
    inputSchema: {
      type: 'object',
      required: ['sessionId'],
      properties: {
        sessionId: { type: 'string' },
        accounting: { type: 'object' },
        retentionExpiresAtMs: { type: 'number' },
      },
    },
  },
  {
    op: 'distiller.listNominations',
    mcpName: 'aperture_distiller_list_nominations',
    mutating: false,
    description: 'List persisted Working Wiki promotion nominations for operator review; listing does not approve a promotion.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 100 },
        offset: { type: 'integer', minimum: 0 },
      },
    },
  },
  {
    op: 'connections.validate',
    mcpName: 'aperture_connections_validate',
    mutating: false,
    description: 'Validate live multi-hop connectivity across Gateway Hub, State Store, Machine presence, Vault, AHP Host, and Venue.',
    inputSchema: {
      type: 'object',
      properties: {
        machineId: { type: 'string' },
        hostId: { type: 'string' },
        venueId: { type: 'string' },
        sessionId: { type: 'string' },
        requireVault: { type: 'boolean' },
      },
    },
  },
  // --- Phase 8.3: Tiered Compute Provisioning & Managed Container/Codespace Reuse Pools ---
  {
    op: 'compute.profiles.upsert',
    mcpName: 'aperture_compute_profiles_upsert',
    mutating: true,
    description: 'Register or update a Tier A/B/C compute profile with trust/data/credential scope and quota/budget limits.',
    inputSchema: {
      type: 'object',
      required: ['profileId', 'tier'],
      properties: {
        profileId: { type: 'string' },
        tier: { type: 'string', enum: ['A', 'B', 'C'] },
        engine: { type: 'string' },
        driver: { type: 'string' },
        sourceId: { type: 'string' },
        machineId: { type: 'string' },
        image: { type: 'string' },
        imageDigest: { type: 'string' },
        estimatedCostUsd: { type: 'number' },
        trustScope: { type: 'string' },
        dataScope: { type: 'string' },
        credentialScope: { type: 'string' },
        quota: { type: 'object' },
        permissionGrant: { type: 'boolean' },
        cleanupPreauthorized: { type: 'boolean' },
      },
    },
  },
  {
    op: 'compute.pools.list',
    mcpName: 'aperture_compute_pools_list',
    mutating: false,
    description: 'List managed reusable compute pool instances (containers, Codespaces, cloud VMs) and provisional intents.',
    inputSchema: {
      type: 'object',
      properties: { engine: { type: 'string' }, trustScope: { type: 'string' }, status: { type: 'string' } },
    },
  },
  {
    op: 'compute.provision',
    mcpName: 'aperture_compute_provision',
    mutating: true,
    description: 'Provision compute. New billable Tier B/C requests require an idempotency key; interactive continuation accepts a resume token alone.',
    inputSchema: {
      type: 'object',
      required: ['profileId'],
      properties: {
        profileId: { type: 'string' },
        idempotencyKey: { type: 'string', minLength: 1, description: 'Required for new Tier B/C requests. Reuse for retries of the same attempt.' },
        resumeToken: { type: 'string' },
        estimatedCostUsd: { type: 'number' },
        ttlSec: { type: 'integer' },
        operatorGrant: { type: 'boolean' },
        trustScope: { type: 'string' },
        dataScope: { type: 'string' },
        credentialScope: { type: 'string' },
      },
    },
  },
  {
    op: 'compute.lease.exclusive',
    mcpName: 'aperture_compute_lease_exclusive',
    mutating: true,
    description: 'Acquire an Exclusive Commandeer lease on compatible compute. Supply an idempotency key if prior process cleanup is required.',
    inputSchema: {
      type: 'object',
      required: ['instanceId'],
      properties: {
        instanceId: { type: 'string' },
        threadId: { type: 'string' },
        idempotencyKey: { type: 'string' },
        trustScope: { type: 'string' },
        dataScope: { type: 'string' },
        credentialScope: { type: 'string' },
      },
    },
  },
  {
    op: 'compute.lease.subvenue',
    mcpName: 'aperture_compute_lease_subvenue',
    mutating: true,
    description: 'Materialize and acquire an isolated sub-venue. Reuse the idempotency key to retry a pending setup.',
    inputSchema: {
      type: 'object',
      required: ['instanceId', 'threadId', 'accountBinding', 'idempotencyKey'],
      properties: {
        instanceId: { type: 'string' },
        threadId: { type: 'string' },
        idempotencyKey: { type: 'string' },
        repoKey: { type: 'string' },
        accountBinding: { type: 'string' },
        trustScope: { type: 'string' },
        dataScope: { type: 'string' },
        credentialScope: { type: 'string' },
      },
    },
  },
  {
    op: 'compute.lease.registerProcess',
    mcpName: 'aperture_compute_lease_register_process',
    mutating: true,
    description: 'Record a PID started under your active compute lease so release can stop it.',
    inputSchema: {
      type: 'object',
      required: ['leaseId', 'fenceToken', 'pid'],
      properties: { leaseId: { type: 'string' }, fenceToken: { type: 'string' }, pid: { type: 'integer', minimum: 1 } },
    },
  },
  {
    op: 'compute.lease.release',
    mcpName: 'aperture_compute_lease_release',
    mutating: true,
    description: 'Release a compute lease, retaining dirty custody. The owner may supply final lease PIDs with the fence token.',
    inputSchema: {
      type: 'object',
      required: ['leaseId'],
      properties: {
        leaseId: { type: 'string' },
        dirtyState: { type: 'string', enum: ['clean', 'dirty'] },
        pids: { type: 'array', items: { type: 'integer', minimum: 1 } },
        fenceToken: { type: 'string' },
      },
    },
  },
  {
    op: 'compute.custody.settle',
    mcpName: 'aperture_compute_custody_settle',
    mutating: true,
    description: 'Settle retained dirty workspace custody after the creating compute provider verifies cleanup or durable relocation.',
    inputSchema: {
      type: 'object',
      required: ['custodyId'],
      properties: { custodyId: { type: 'string' }, reason: { type: 'string' } },
    },
  },
  // --- Phase 8.2: Multi-Forge Repository Normalization, Working Sets, Projects & PRs-as-Conversations ---
  {
    op: 'repos.resolve',
    mcpName: 'aperture_repos_resolve',
    mutating: false,
    description: 'Normalize a GitHub, Azure DevOps, or Gitea/Forgejo repository specifier into canonical repoKey and scoped Vault accountBinding.',
    inputSchema: {
      type: 'object',
      required: ['repo'],
      properties: {
        repo: { type: 'string' },
        defaultForgeKind: { type: 'string', enum: ['github', 'ado', 'gitea'] },
        defaultHost: { type: 'string' },
      },
    },
  },
  {
    op: 'repos.upsert',
    mcpName: 'aperture_repos_upsert',
    mutating: true,
    description: 'Register or update a canonical multi-forge repository descriptor (accountBinding, visibility, defaultBranch, prProfile).',
    inputSchema: {
      type: 'object',
      properties: {
        repoKey: { type: 'string' },
        repo: { type: 'string' },
        forgeKind: { type: 'string', enum: ['github', 'ado', 'gitea'] },
        visibility: { type: 'string', enum: ['public', 'internal', 'private'] },
        defaultBranch: { type: 'string' },
        accountBinding: { type: 'string' },
        prProfile: { type: 'object' },
      },
    },
  },
  {
    op: 'workingSet.list',
    mcpName: 'aperture_working_set_list',
    mutating: false,
    description: 'List the compact Working Set short-list of favorite (pinned) and high-recency repositories across all forges.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer' },
        forgeKind: { type: 'string', enum: ['github', 'ado', 'gitea'] },
        projectId: { type: 'string' },
        pinnedOnly: { type: 'boolean' },
      },
    },
  },
  {
    op: 'workingSet.pin',
    mcpName: 'aperture_working_set_pin',
    mutating: true,
    description: 'Pin a repository into the operator Working Set favorites list.',
    inputSchema: { type: 'object', required: ['repo'], properties: { repo: { type: 'string' } } },
  },
  {
    op: 'workingSet.unpin',
    mcpName: 'aperture_working_set_unpin',
    mutating: true,
    description: 'Unpin a repository from the operator Working Set favorites list.',
    inputSchema: { type: 'object', required: ['repo'], properties: { repo: { type: 'string' } } },
  },
  {
    op: 'projects.upsert',
    mcpName: 'aperture_projects_upsert',
    mutating: true,
    description: 'Create or update a named multi-forge Project grouping related repositories with directional roles and sequencing.',
    inputSchema: {
      type: 'object',
      required: ['projectId'],
      properties: {
        projectId: { type: 'string' },
        name: { type: 'string' },
        repos: { type: 'array' },
        links: { type: 'array' },
        docs: { type: 'string' },
      },
    },
  },
  {
    op: 'projects.list',
    mcpName: 'aperture_projects_list',
    mutating: false,
    description: 'List named multi-forge Projects and their directional related-repo graphs.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    op: 'prs.open',
    mcpName: 'aperture_prs_open',
    mutating: true,
    description: 'Open a normalized pull request across GitHub, ADO, or Gitea and bind durable PR custody to the owning Thread.',
    inputSchema: {
      type: 'object',
      required: ['repo', 'title', 'headRef'],
      properties: {
        repo: { type: 'string' },
        title: { type: 'string' },
        body: { type: 'string' },
        headRef: { type: 'string' },
        baseRef: { type: 'string' },
        draft: { type: 'boolean' },
        threadId: { type: 'string' },
        operatorManagedBranch: { type: 'boolean', description: 'Fleet administrators only: permit a manually managed branch without a worktree claim.' },
        prProfile: { type: 'object' },
        linkedRepoKeys: { type: 'array', items: { type: 'string' } },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'prs.update',
    mcpName: 'aperture_prs_update',
    mutating: true,
    description: 'Update a pull request. Supply a new Thread ID when an open or reopening pull request needs an owner.',
    inputSchema: {
      type: 'object',
      required: ['prId'],
      properties: {
        prId: { type: 'string' },
        title: { type: 'string' },
        body: { type: 'string' },
        state: { type: 'string' },
        baseRef: { type: 'string' },
        threadId: { type: 'string' },
        headSha: { type: 'string' },
        checks: { type: 'array' },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'prs.list',
    mcpName: 'aperture_prs_list',
    mutating: false,
    description: 'List normalized pull requests across GitHub, ADO, and Gitea with Thread custody and check summaries.',
    inputSchema: {
      type: 'object',
      properties: {
        repoKey: { type: 'string' },
        forgeKind: { type: 'string', enum: ['github', 'ado', 'gitea'] },
        state: { type: 'string', enum: ['open', 'merged', 'closed'] },
        threadId: { type: 'string' },
        sessionId: { type: 'string', description: 'List PRs for the selected session or its durable Forum Thread.' },
        limit: { type: 'integer' },
      },
    },
  },
  {
    op: 'prs.get',
    mcpName: 'aperture_prs_get',
    mutating: false,
    description: 'Read a stored pull request snapshot. Refreshing from the forge requires Gateway write access and does not settle claims.',
    inputSchema: {
      type: 'object',
      required: ['prId'],
      properties: { prId: { type: 'string' }, refresh: { type: 'boolean' } },
    },
  },
  {
    op: 'prs.threads',
    mcpName: 'aperture_prs_threads',
    mutating: false,
    description: 'List normalized inline and discussion review threads on a pull request.',
    inputSchema: { type: 'object', required: ['prId'], properties: { prId: { type: 'string' } } },
  },
  {
    op: 'prs.reply',
    mcpName: 'aperture_prs_reply',
    mutating: true,
    description: 'Post a reply comment to a pull request conversation thread.',
    inputSchema: {
      type: 'object',
      required: ['prId', 'body'],
      properties: {
        prId: { type: 'string' },
        threadId: { type: 'string' },
        body: { type: 'string' },
        path: { type: 'string' },
        line: { type: 'integer' },
        blocking: { type: 'boolean' },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'prs.resolve',
    mcpName: 'aperture_prs_resolve',
    mutating: true,
    description: 'Resolve or unresolve a pull request review thread.',
    inputSchema: {
      type: 'object',
      required: ['prId', 'threadId'],
      properties: { prId: { type: 'string' }, threadId: { type: 'string' }, resolved: { type: 'boolean' }, idempotencyKey: { type: 'string' } },
    },
  },
  {
    op: 'prs.review',
    mcpName: 'aperture_prs_review',
    mutating: true,
    description: 'Submit a structured review verdict (approve, comment, request-changes); forbids self-approval.',
    inputSchema: {
      type: 'object',
      required: ['prId', 'verdict'],
      properties: {
        prId: { type: 'string' },
        verdict: { type: 'string', enum: ['approve', 'comment', 'request-changes'] },
        body: { type: 'string' },
        comments: { type: 'array' },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'prs.wait',
    mcpName: 'aperture_prs_wait',
    mutating: false,
    description: 'Wait for recorded pull request events without contacting the forge or modifying Gateway state.',
    inputSchema: {
      type: 'object',
      required: ['prId'],
      properties: {
        prId: { type: 'string' },
        sinceCursor: { type: 'integer' },
        limit: { type: 'integer', minimum: 1, maximum: MAX_PR_WAIT_EVENTS },
        until: { type: 'string' },
        timeoutMs: { type: 'integer' },
      },
    },
  },
  {
    op: 'prs.waitReconcile',
    mcpName: 'aperture_prs_wait_reconcile',
    mutating: true,
    description: 'Wait for pull request events and allow the forge poller to refresh snapshots and reconcile claims. Requires Gateway write access.',
    inputSchema: {
      type: 'object',
      required: ['prId'],
      properties: {
        prId: { type: 'string' },
        sinceCursor: { type: 'integer' },
        limit: { type: 'integer', minimum: 1, maximum: MAX_PR_WAIT_EVENTS },
        until: { type: 'string' },
        timeoutMs: { type: 'integer' },
      },
    },
  },
  {
    op: 'prs.merge',
    mcpName: 'aperture_prs_merge',
    mutating: true,
    description: 'Merge a pull request strictly honoring required checks, blocking threads, and self-merge/consent/human-only gates, settling Thread PR custody on merge.',
    inputSchema: {
      type: 'object',
      required: ['prId'],
      properties: {
        prId: { type: 'string' },
        method: { type: 'string', enum: ['squash', 'merge', 'rebase'] },
        operatorConsent: { type: 'boolean' },
        commitTitle: { type: 'string' },
        expectedHeadSha: { type: 'string' },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'fence.status',
    mcpName: 'aperture_fence_status',
    mutating: false,
    description: 'Inspect Gateway resource-boundary authority incarnation and active/held custody entries.',
    inputSchema: {
      type: 'object',
      properties: {
        state: { type: 'string' },
        machineId: { type: 'string' },
      },
    },
  },
  {
    op: 'fence.sync',
    mcpName: 'aperture_fence_sync',
    mutating: true,
    description: 'Synchronize host-side resource custody entries and verified stop releases with Gateway Hub authority fencing.',
    inputSchema: {
      type: 'object',
      required: ['machineId'],
      properties: {
        machineId: { type: 'string' },
        custodyEntries: { type: 'array', items: { type: 'object' } },
        releasedKeys: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    op: 'custody.release',
    mcpName: 'aperture_custody_release',
    mutating: true,
    description: 'Release operator custody after confirming manual writers stopped and verifying the workspace boundary.',
    inputSchema: {
      type: 'object',
      required: ['resourceKey', 'confirmStopped'],
      properties: {
        resourceKey: { type: 'string' },
        venueId: { type: 'string' },
        confirmStopped: { type: 'boolean' },
      },
    },
  },
  {
    op: 'custody.takeover',
    mcpName: 'aperture_custody_takeover',
    mutating: true,
    description: 'Stop the current Venue writer and take operator custody through its allocator (admin only).',
    inputSchema: {
      type: 'object',
      required: ['resourceKey'],
      properties: {
        resourceKey: { type: 'string', description: 'Canonical workspace key from fence.status.' },
        venueId: { type: 'string', description: 'Optional registered Venue used to resolve the allocator.' },
        ttlMs: { type: 'integer' },
      },
    },
  },
  {
    op: 'broker.grant',
    mcpName: 'aperture_broker_grant',
    mutating: true,
    description: 'Issue a scoped external/forge write grant under the current Gateway authority incarnation (admin only).',
    inputSchema: {
      type: 'object',
      required: ['actor', 'repo', 'idempotencyKey'],
      properties: {
        actor: { type: 'string' },
        provider: { type: 'string' },
        repo: { type: 'string' },
        allowedOperations: { type: 'array', items: { type: 'string' } },
        ttlSec: { type: 'integer' },
        idempotencyKey: { type: 'string' },
      },
    },
  },
  {
    op: 'broker.write',
    mcpName: 'aperture_broker_write',
    mutating: true,
    description: 'Execute a brokered external/forge write through Gateway-owned provider execution with durable write intent and revision precondition checks.',
    inputSchema: {
      type: 'object',
      required: ['grantId', 'idempotencyKey', 'target', 'operation'],
      properties: {
        grantId: { type: 'string' },
        idempotencyKey: { type: 'string' },
        target: { type: 'object' },
        operation: { type: 'string' },
        payload: { type: 'object' },
      },
    },
  },
  {
    op: 'broker.recover',
    mcpName: 'aperture_broker_recover',
    mutating: true,
    description: 'Mark pending writes from verified stopped executors outcome-unknown without sending them again (admin only).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    op: 'broker.reconcile',
    mcpName: 'aperture_broker_reconcile',
    mutating: true,
    description: 'Reconcile an outcome-unknown external write intent after inspecting provider state (admin only).',
    inputSchema: {
      type: 'object',
      required: ['intentId', 'resolvedStatus'],
      properties: {
        intentId: { type: 'string' },
        resolvedStatus: { type: 'string', enum: ['committed', 'not-applied'] },
        evidence: { type: 'object' },
      },
    },
  },
  {
    op: 'broker.intents',
    mcpName: 'aperture_broker_intents',
    mutating: false,
    description: 'List durable external/forge write broker intents.',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string' },
      },
    },
  },
  {
    op: 'recovery.resume',
    mcpName: 'aperture_recovery_resume',
    mutating: true,
    description: 'Resume unattended background autonomy on a restored Gateway Hub after fencing and reconciliation complete (admin only).',
    inputSchema: {
      type: 'object',
      properties: {
        operatorOverrides: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    op: 'blueprint.reconcile',
    mcpName: 'aperture_blueprint_reconcile',
    mutating: true,
    description: 'Reconcile a declarative Knowledge Repo Blueprint one-way into Gateway state (upserting declared machines and Venue Sources, marking removed Blueprint sources decommissioned without deleting live assets).',
    inputSchema: {
      type: 'object',
      required: ['blueprint'],
      properties: {
        blueprint: { type: 'object', description: 'Validated Knowledge Repo Blueprint document (schemaVersion: 1).' },
      },
    },
  },
  {
    op: 'venue.commission',
    mcpName: 'aperture_venue_commission',
    mutating: true,
    description: 'Single-call commissioning for Blueprint-declared spaces (returns ready Venue or resumable converging operation; returns operator scope-expansion proposal for undeclared repositories).',
    inputSchema: {
      type: 'object',
      properties: {
        sourceId: { type: 'string', description: 'Declared venueSource ID.' },
        repoKey: { type: 'string', description: 'Canonical multi-forge repoKey (github:..., ado:..., gitea:...).' },
        repo: { type: 'string', description: 'Repository URL or owner/repo slug.' },
        forgeKind: { type: 'string', enum: ['github', 'ado', 'gitea'] },
        forgeHost: { type: 'string' },
        machineId: { type: 'string' },
        branch: { type: 'string' },
        baseRef: { type: 'string' },
        prefix: { type: 'string' },
        sessionId: { type: 'string' },
        ttlSec: { type: 'integer' },
        readOnly: { type: 'boolean' },
        operationId: { type: 'string', description: 'Persisted converging commissioning operationId to poll or resume.' },
        resumeToken: { type: 'string', description: 'Resume token paired with operationId for polling or resuming a converging operation.' },
        proposedAccountBinding: { type: 'string' },
        proposedRole: { type: 'string', enum: ['writable', 'read-only', 'reference', 'delegated'] },
        proposedLocus: { type: 'string', enum: ['worktree-root', 'singleton-repo', 'static-dir', 'container-template', 'codespace'] },
        idempotencyKey: { type: 'string' },
        metadata: { type: 'object' },
      },
    },
  },
]);

const OP_MAP = new Map(CONTROL_OPERATIONS.map(entry => [entry.op, entry]));
const CONTROL_TOOL_NAMES = CONTROL_OPERATIONS.flatMap(entry => entry.mcpName ? [entry.mcpName] : []);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function isCompensatedSessionCreation(session) {
  return session?.status === 'closed' && session.compensatedInstantiationRevision === session.revision;
}

function selectProvisioningThread(store, session) {
  const activeThreads = store.listThreads({ activeSessionId: session.sessionId, status: 'active' });
  const preferred = activeThreads.find(thread => thread.threadId === session.metadata?.threadId);
  return preferred || activeThreads[0] || null;
}

function assertSessionCanInstantiate(session) {
  const compensated = isCompensatedSessionCreation(session);
  if (!compensated && ['closed', 'draining', 'suspended'].includes(session.status)) {
    throw new StateStoreError('conflict', `Session "${session.sessionId}" is ${session.status} and cannot be instantiated`);
  }
}

/**
 * Authoritative Gateway Control Plane (`gateway-control/1`).
 * Runs inside `createGatewayHub` and serves every management read/mutation identically across
 * multiplexed Gateway streams, authenticated HTTP/SSE routes, CLI, and MCP.
 */
export function getVenueAllocatorRouting(source) {
  const { allocatorService, allocatorRole } = source?.metadata || {};
  return {
    service: typeof allocatorService === 'string' && allocatorService.trim() ? allocatorService.trim() : 'venue-allocator',
    role: typeof allocatorRole === 'string' && allocatorRole.trim() ? allocatorRole.trim() : 'provider',
  };
}

function computeProviderMachine(instance) {
  return instance?.providerMachineId || instance?.metadata?.providerMachineId || null;
}

function computeWorktreeVenue(instance) {
  return instance?.engine === 'worktree' ? instance.metadata?.venueId : null;
}

export function assertVenueSourceAllocatable(source, actor, admin) {
  if (!source) throw new StateStoreError('not-found', 'Declared Venue source not found');
  // Blueprint sources are available to authorized fleet members; other sources retain their owner restriction.
  if (source.metadata?.blueprintManaged !== true && !admin && source.owner && source.owner !== actor?.principal) {
    throw new StateStoreError('forbidden', `Refusing modification of venueSource "${source.sourceId}" owned by "${source.owner}"`);
  }
  if (source.metadata?.decommissioned === true) {
    throw new StateStoreError('forbidden', `Venue source "${source.sourceId}" was removed from the Blueprint (decommissioned); refusing new allocation`);
  }
  const role = source.metadata?.role || 'writable';
  if (role !== 'writable') {
    throw new StateStoreError('forbidden', `Venue source "${source.sourceId}" has Blueprint role "${role}"; refusing writable allocation`);
  }
  const delegateVia = source.metadata?.delegate?.via || 'none';
  if (delegateVia !== 'none') {
    throw new StateStoreError('forbidden', `Venue source "${source.sourceId}" is agent-guarded (delegate.via="${delegateVia}"); refusing direct allocation`);
  }
}

export function registerProvisionedVenue(store, {
  source, reply, owner, requestedPrefix = null, metadata = {}, authorizeExisting = () => {},
}) {
  if (!reply?.ok || typeof reply.venueId !== 'string' || !reply.venueId.trim()) {
    throw new StateStoreError('provision-failed',
      `Venue allocator on "${source.machineId}" failed to provision "${source.sourceId}": ${reply?.message || 'missing venueId'}`);
  }
  if (reply.venueModelRequests !== undefined && reply.venueModelRequests !== 0) {
    throw new StateStoreError('zero-inference-violation',
      `Provisioned Venue "${reply.venueId}" violated zero-inference invariant (venueModelRequests=${reply.venueModelRequests})`);
  }
  const venueId = reply.venueId.trim();
  const prefix = assertValidVenuePrefix(String(reply.prefix || requestedPrefix || ''), StateStoreError);
  const codename = typeof reply.codename === 'string' && reply.codename.trim()
    ? reply.codename.trim() : (typeof reply.metadata?.codename === 'string' ? reply.metadata.codename.trim() : null);
  const existing = store.getVenue(venueId);
  if (existing) {
    authorizeExisting(existing);
    if (existing.machineId !== source.machineId || existing.sourceId !== source.sourceId) {
      throw new StateStoreError('conflict', `Allocator returned existing venueId "${venueId}" belonging to another source or machine`);
    }
  }
  let worktreeAsset = null;
  if (typeof reply.workspace === 'string' && reply.workspace.trim() && (source.kind === 'worktree-root' || reply.kind === 'worktree')) {
    worktreeAsset = store.upsertAsset({
      ...(typeof reply.worktreeAssetId === 'string' && reply.worktreeAssetId.trim() ? { assetId: reply.worktreeAssetId.trim() } : {}),
      machineId: source.machineId,
      kind: 'worktree',
      path: reply.workspace.trim(),
      repo: reply.repo || source.repo || null,
      branch: reply.branch || null,
      owner,
      status: 'active',
      metadata: { sourceId: source.sourceId, venueId, prefix, ...(codename ? { codename } : {}) },
    });
  }
  const venue = existing || store.upsertVenue({
    venueId,
    sourceId: source.sourceId,
    machineId: source.machineId,
    kind: 'dynamic',
    prefix,
    platform: typeof reply.platform === 'string' ? reply.platform : (source.platform || 'linux'),
    workspace: typeof reply.workspace === 'string' ? reply.workspace.trim() : null,
    tools: Array.isArray(reply.tools) ? reply.tools.map(String) : [],
    state: 'available',
    venueModelRequests: 0,
    owner,
    metadata: {
      ...(isPlainObject(reply.metadata) ? reply.metadata : {}),
      service: typeof reply.service === 'string' && reply.service.trim() ? reply.service.trim() : 'venue',
      role: typeof reply.role === 'string' && reply.role.trim() ? reply.role.trim() : 'provider',
      repo: reply.repo || source.repo || null,
      branch: reply.branch || null,
      ...(codename ? { codename } : {}),
      worktreeAssetId: worktreeAsset?.assetId || null,
      ...metadata,
    },
  });
  return { venue, worktreeAsset, finalPrefix: prefix, worktreeCodename: codename };
}

function verifiedForgeBranch(source, reply, worktreeAsset) {
  const blueprintKey = source.metadata?.blueprintManaged === true ? source.metadata.repoKey : null;
  const key = blueprintKey || reply.repoKey;
  if (!worktreeAsset || reply.kind !== 'worktree' || !reply.worktreeAssetId
      || typeof key !== 'string' || !/^(?:github|ado|gitea):/u.test(key)) return null;
  try {
    const { repoKey } = normalizeForgeRepo(key);
    if (blueprintKey && reply.repoKey && normalizeForgeRepo(reply.repoKey).repoKey !== repoKey) return null;
    return { repoKey, branch: assertValidBranchName(worktreeAsset.branch, 'worktree branch') };
  } catch {
    return null;
  }
}

export function createControlPlane({
  stateStore,
  listLiveProviders,
  isAuthenticatedProviderPrincipal = null,
  openHubStream = null,
  getRecoveryState = null,
  onRecoveryResume = null,
  statePolicy = {},
  onEvent = null,
  refreshProjectedVenue = null,
  reloadHostProvider = null,
  getForgeStore = null,
  getResourceFence = null,
  requireQueueResourceFence = Boolean(getResourceFence),
  getWriteBroker = null,
  requireQueueWriteBroker = Boolean(getWriteBroker),
  isAuthorityRestricted = null,
  hasBrokerExecutor = null,
  executeBrokerWrite = null,
  verifyHostRelease = null,
  canRecoverWriteBroker = null,
  getComputePoolStore = null,
  getComputeDriver = null,
  assertComputeWritable = () => stateStore.assertWritable(),
  getAgendaScheduler = null,
  getRoutinesStore = null,
  getRoutinesStoreForInspection = getRoutinesStore,
  onRoutineTickError = null,
  getForumStore = null,
  forumStoreError = null,
  getForumStoreError = () => forumStoreError,
  agentQueueStore = null,
  getAgentQueueStore = () => agentQueueStore,
  readAgentQueueStore = read => read(agentQueueStore),
  getAgentQueueStoreError = () => null,
  isQueueStoreCheckUnavailable = () => false,
  deferQueueReclaim = null,
  hasPendingQueueReclaim = () => false,
  queueReclaimComplete = null,
  routingIntakeStore = null,
  getRoutingIntakeStore = () => routingIntakeStore,
  getRoutingIntakeStoreError = null,
  readStewardCompanions = read => read({
    forumStore: getForumStore?.(), agendaScheduler: getAgendaScheduler?.(), forgeStore: getForgeStore?.(),
    routingIntakeStore: getRoutingIntakeStore?.(),
  }),
  getArtifactStore = null,
  onQueueSteeringResume = null,
  onStopActiveWriters = null,
  steeringDecisionHandlers = new Map(),
  getStatelessRouter = null,
  getModeratorCoordinator = null,
  getKnowledgeDistiller = null,
  getQuotaPressureLevel = null,
  archiveSweepThreadFn = null,
  emitPlanSweepCardFn = null,
}) {
  const sseListeners = new Set();
  const inFlightInstantiations = new Map(); // `${principal}\0${idempotencyKey}` -> Promise<result>
  const admittedSessionSends = new Map();
  const retirementActor = Object.freeze({ principal: 'gateway-idle-retirement', roles: [] });
  let retirementSweep = null;
  let retirementCursor = null;
  let retirementStopped = false;
  // Object identity marks Hub-owned work, not a principal/role supplied over the wire.
  const routinesActor = Object.freeze({ principal: 'gateway-routines' });
  let scheduledStarts = null;
  let routineRetries = null;
  let routinesDraining = false;
  const routineOperations = new Set();
  const inFlightProvisions = new Map(); // `${principal}\0${idempotencyKey}` -> { fingerprint, promise }
  const completedProvisions = new Map(); // `${principal}\0${idempotencyKey}` -> { fingerprint, result }
  const RESERVED_BLUEPRINT_META_KEYS = new Set([
    'blueprintManaged', 'blueprintDigest', 'decommissioned', 'decommissionedAt',
    'repoKey', 'forgeKind', 'role', 'locus', 'defaultBranch', 'accountBinding',
    'delegate', 'worktreePolicy', 'containerPolicy', 'reconciledAt',
  ]);
  const ALLOCATOR_RUNTIME_META_KEYS = new Set([
    'baseRef',
  ]);
  const pendingCommissioningOps = new Map(); // operationId -> { operationId, resumeToken, owner, sourceId, machineId, repoKey, params, providerOpId, providerResumeToken, createdAt }

  function sanitizeNonAdminVenueSourceMetadata(meta) {
    if (!isPlainObject(meta)) return {};
    const out = {};
    for (const [k, v] of Object.entries(meta)) {
      if (RESERVED_BLUEPRINT_META_KEYS.has(k)) continue;
      out[k] = v;
    }
    return out;
  }

  function extractAllocatorRuntimeMetadata(meta) {
    if (!isPlainObject(meta)) return {};
    const out = {};
    for (const [k, v] of Object.entries(meta)) {
      if (ALLOCATOR_RUNTIME_META_KEYS.has(k)) out[k] = v;
    }
    return out;
  }

  const venueLocks = new Map(); // venueId -> Promise tail for strict per-venue lifecycle serialization
  const sessionProvisionLocks = new Map(); // sessionId -> Promise tail for serialized prefix selection + attach
  const sessionLifecycleLocks = new Map(); // sessionId -> Promise tail for serialized Stop / Resume / Close transitions
  const commissioningOpLocks = new Map(); // operationId -> Promise tail for serialized commissioning resume transitions

  async function withKeyedLock(lockMap, key, fn) {
    const k = String(key || '');
    const prev = lockMap.get(k) || Promise.resolve();
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    const next = prev.catch(() => {}).then(() => gate);
    lockMap.set(k, next);
    await prev.catch(() => {});
    try {
      return await fn();
    } finally {
      release();
      if (lockMap.get(k) === next) lockMap.delete(k);
    }
  }

  function withVenueLock(venueId, fn) {
    return withKeyedLock(venueLocks, typeof venueId === 'string' ? venueId.trim() : venueId, fn);
  }

  function attachVenueWithComputeGuard(store, params, approval) {
    const computeManaged = Boolean(store.getVenue(params.venueId)?.metadata?.computeInstanceId);
    let pools;
    try {
      pools = getComputePoolStore?.();
    } catch (err) {
      if (err?.code !== 'compute-store-unavailable' || computeManaged) throw err;
    }
    if (!pools && computeManaged) {
      throw new StateStoreError('compute-store-unavailable', 'Cannot attach a compute-managed Venue without its compute store');
    }
    if (pools?.hasExclusiveVenueLease(params.venueId)) {
      throw new StateStoreError('exclusive-lease-held', `Venue "${params.venueId}" is held by an exclusive compute lease`);
    }
    let createdByCurrentAttempt = false;
    const attachment = store.attachVenue(params, { ...approval, onCreated: () => { createdByCurrentAttempt = true; } });
    return { attachment, createdByCurrentAttempt };
  }

  function withSessionProvisionLock(sessionId, fn) {
    return withKeyedLock(sessionProvisionLocks, sessionId, fn);
  }

  const rolloutLocks = new Map();
  function withRolloutLock(fn) {
    return withKeyedLock(rolloutLocks, 'global', fn);
  }

  function withSessionLifecycleLock(sessionId, fn) {
    return withKeyedLock(sessionLifecycleLocks, sessionId, fn);
  }

  async function withClaimSessionLocks(getSessions, mutate) {
    // Acquire both custody endpoints in one order; resolve the current endpoints again under the locks.
    const sessionIds = () => [...new Set(getSessions().filter(id => typeof id === 'string' && id))].sort();
    const retry = Symbol('claim session changed');
    for (;;) {
      const ids = sessionIds();
      const run = index => index < ids.length
        ? withSessionLifecycleLock(ids[index], () => run(index + 1))
        : (sessionIds().every(id => ids.includes(id)) ? mutate() : retry);
      const result = await run(0);
      if (result !== retry) return result;
    }
  }

  function emitChange(type, detail = {}, visibility = null) {
    if (type.startsWith('forum.')) {
      try { syncForumInbox(stateStore); }
      catch (err) { onRoutineTickError?.(err, { op: 'forum.inbox.projection' }); }
      const additionalVisibility = visibility;
      let thread;
      visibility = actor => {
        const { admin } = authorizeControlRequest({ op: 'forum.threads.get', actor });
        if (thread === undefined) {
          thread = detail.threadId ? getForumStore?.()?.getThread(detail.threadId) ?? null : null;
        }
        return canReadForumThread(thread, stateStore, actor, admin) && canReadEvent(additionalVisibility, actor);
      };
    }
    const ev = { type, timestamp: new Date().toISOString(), ...detail };
    for (const fn of sseListeners) {
      try { fn(ev, visibility); } catch {}
    }
    if (typeof onEvent === 'function') {
      try { onEvent(ev); } catch {}
    }
  }

  function canReadEvent(visibility, actor) {
    if (typeof visibility === 'function') return Boolean(actor && visibility(actor));
    if (actor && visibility) {
      const admin = isAdminActor(actor, statePolicy);
      for (const { owner, machineId } of visibility) {
        assertQueueMachine(machineId, actor, admin);
        assertQueueOwner(owner, actor, admin);
      }
    }
    return true;
  }

  function subscribeEvents(fn, actor = null) {
    const listener = (ev, visibility) => { if (canReadEvent(visibility, actor)) fn(ev); };
    sseListeners.add(listener);
    return () => sseListeners.delete(listener);
  }

  function authorizeControlRequest({ op, actor, refresh = false }) {
    const spec = OP_MAP.get(op);
    if (!spec) {
      throw new StateStoreError('unknown-op', `Unknown gateway-control operation: ${String(op)}`);
    }
    if (op === 'sessions.retireIdle' && actor === retirementActor) return { admin: true, spec };
    if (actor === routinesActor && ['sessions.instantiate', 'sessions.send', 'sessions.close'].includes(op)) return { admin: true, spec };
    if (!actor || typeof actor.principal !== 'string' || !actor.principal) {
      throw new StateStoreError('unauthorized', 'Authenticated principal is required for gateway-control');
    }
    if (Array.isArray(statePolicy.allowedPrincipals) && statePolicy.allowedPrincipals.length > 0) {
      if (!statePolicy.allowedPrincipals.includes(actor.principal)) {
        throw new StateStoreError('forbidden', `Principal "${actor.principal}" is not authorized for gateway-control`);
      }
    }
    const admin = isAdminActor(actor, statePolicy);
    if (!spec.mutating && !(op === 'prs.get' && refresh)) return { admin, spec };

    const roles = Array.isArray(actor.roles) ? actor.roles : [];
    const readOnlyRoles = Array.isArray(statePolicy.readOnlyRoles) && statePolicy.readOnlyRoles.length
      ? statePolicy.readOnlyRoles
      : ['state-reader', 'readonly'];
    if (!admin && roles.some(r => readOnlyRoles.includes(r))) {
      throw new StateStoreError('forbidden', `Read-only principal "${actor.principal}" cannot invoke mutating operation "${op}"`);
    }
    if (Array.isArray(statePolicy.writeRoles) && statePolicy.writeRoles.length > 0) {
      if (!admin && !roles.some(r => statePolicy.writeRoles.includes(r))) {
        throw new StateStoreError('forbidden', `Principal "${actor.principal}" lacks a required write role`);
      }
    }
    return { admin, spec };
  }

  function routineStore(store) {
    if (store.readOnly || store.standby) throw new StateStoreError('standby-writer', 'Refusing routine or Inbox mutation on a standby Gateway');
    store.assertWritable?.();
    const rs = getRoutinesStore?.();
    if (!rs) throw new StateStoreError('not-found', 'Routines/Inbox store is not configured on this Gateway Hub');
    return rs;
  }

  let lastForumInbox = null;
  function lookupForumCard(cardId) {
    if (typeof cardId !== 'string' || !/^[a-z0-9][a-z0-9._:-]{0,127}$/iu.test(cardId.trim())) return null;
    return getForumStore?.()?.getSteeringCard(cardId) ?? null;
  }

  function syncForumInbox(store) {
    if (!getRoutinesStore || !store || store.closed || store.readOnly || store.standby) return;
    const forum = getForumStore?.();
    if (!forum?.listInboxSources) return;
    const revision = forum.inboxProjectionRevision();
    let inbox = getRoutinesStore(false);
    if (lastForumInbox?.forum === forum && lastForumInbox.inbox === inbox && lastForumInbox.revision === revision) return;
    const sources = forum.listInboxSources();
    if (!inbox && (sources.threads.length || sources.cards.length)) inbox = routineStore(store);
    if (inbox) inbox.reconcileForumInbox(sources);
    lastForumInbox = { forum, inbox, revision };
  }

  function routineHostCallbacks(store, caller = routinesActor) {
    function assertHostScope(host, routine) {
      if (routine.machineScope?.length && !routine.machineScope.includes(host.machineId)) {
        throw new StateStoreError('forbidden', 'AHP Host is outside the routine’s machine scope');
      }
      assertMachineAuthorized(host.machineId, caller, true);
    }
    return {
      authorizeStart(occurrence, routine) {
        if (occurrence.sessionId) {
          assertOccurrenceMachineScope(store, occurrence, caller);
          return;
        }
        const host = occurrence.hostId && store.getHost(occurrence.hostId);
        if (host) assertHostScope(host, routine);
        else if (caller.allowedMachines?.length && !caller.allowedMachines.includes('*')) {
          throw new StateStoreError('forbidden', 'Cannot verify the occurrence’s machine scope');
        }
      },
      selectHost(routine) {
        const host = store.listHosts({}).find(host => {
          if (host.status === 'offline' || host.status === 'draining') return false;
          try { assertHostScope(host, routine); } catch { return false; }
          return Boolean(findHostProvider(host));
        });
        if (!host) throw new StateStoreError('host-unreachable', 'No eligible live AHP Host is available');
        return host.hostId;
      },
      async spawnFreshSessionFn({ occurrenceId, routine, hostId, assignmentTitle }) {
        const host = store.getHost(hostId);
        try {
          if (!host || ['offline', 'draining'].includes(host.status)) {
            throw new StateStoreError('host-unreachable', 'The selected AHP Host is no longer available');
          }
          assertHostScope(host, routine);
        } catch (err) {
          err.beforeSessionCreate = true;
          throw err;
        }
        const reply = await dispatch({
          op: 'sessions.instantiate',
          params: {
            hostId, idempotencyKey: occurrenceId, title: assignmentTitle ?? routine.title,
            metadata: { routineId: routine.routineId, occurrenceId },
          },
        }, routinesActor);
        if (!reply.ok || !reply.result?.hostAcknowledged) {
          throw new StateStoreError(reply.code || 'host-unreachable', reply.message || 'AHP Host did not acknowledge session creation');
        }
        return { sessionId: reply.result.session.sessionId, deduplicated: reply.result.deduplicated };
      },
      async dispatchAssignmentFn(occ) {
        const text = [
          `Routine assignment: ${occ.assignmentTitle ?? occ.routine.title}`,
          occ.instructions ?? occ.routine.instructions,
          `Occurrence: ${occ.occurrenceId} (execution revision ${occ.executionRevision}, artifact revision ${occ.artifactRevision}).`,
          `Exit criteria: ${JSON.stringify(occ.exitCriteria ?? occ.routine.exitCriteria ?? [])}`,
          'Complete the assignment and provide evidence for each exit criterion.',
        ].filter(Boolean).join('\n\n');
        await sendRoutineTurn(occ.sessionId, occ.idempotencyKey, text, caller);
      },
    };
  }

  async function sendRoutineTurn(sessionId, idempotencyKey, text, caller) {
    const reply = await dispatchRequest({ op: 'sessions.send', params: { sessionId, idempotencyKey, text } }, routinesActor, caller);
    if (!reply.ok || !reply.result?.turnId || !['started', 'completed'].includes(reply.result.status)) {
      throw new StateStoreError(reply.code || 'dispatch-rejected', reply.message || 'AHP Host did not acknowledge the routine turn');
    }
  }

  function remediationDispatcher(rs, caller = routinesActor) {
    return async ({ occurrenceId, attempt, idempotencyKey, detail }) => {
      const occ = rs.getOccurrence(occurrenceId);
      await sendRoutineTurn(occ.sessionId, idempotencyKey, `Routine remediation attempt ${attempt}. Resolve the failing exit criteria and provide updated evidence.${detail ? `\n\n${detail}` : ''}`, caller);
    };
  }

  function routineSessionRetirer(store, caller = routinesActor) {
    return async ({ sessionId, occurrenceId }) => {
      const session = store.getSession(sessionId);
      if (!session || session.owner !== routinesActor.principal || session.metadata?.occurrenceId !== occurrenceId) {
        throw new StateStoreError('not-found', 'No matching Gateway-owned routine session');
      }
      const reply = await dispatchRequest({ op: 'sessions.close', params: { sessionId, reason: 'routine-completed' } }, routinesActor, caller);
      if (!reply.ok || !reply.result?.closed) {
        throw new StateStoreError(reply.code || 'session-close-failed', reply.message || 'Routine session is still open', reply.detail);
      }
    };
  }

  function trackRoutineOperation(work) {
    const pending = Promise.resolve().then(work);
    routineOperations.add(pending);
    const done = () => { routineOperations.delete(pending); };
    pending.then(done, done);
    return pending;
  }

  function reportRoutineTickErrors(result) {
    for (const { code, message, ...context } of result.errors) {
      onRoutineTickError?.(new StateStoreError(code, message), context);
    }
    return result;
  }

  function runRoutineLane(work, lane) {
    return trackRoutineOperation(async () => {
      try {
        return reportRoutineTickErrors(await work());
      } catch (err) {
        onRoutineTickError?.(err, { lane });
        return { started: [], errors: [{ code: err.code || 'routine-tick-failed', message: err.message, lane }], skipped: [], remediationsDispatched: 0 };
      }
    });
  }

  async function tickRoutines({ waitForWork = true } = {}) {
    if (routinesDraining) throw new StateStoreError('hub-shutdown', 'Gateway is shutting down');
    const store = requireStore();
    if (store.autonomyPaused || getRecoveryState?.()?.unattendedAutonomyPaused === true) {
      throw new StateStoreError('recovery-paused', 'Resume Gateway recovery before ticking routines');
    }
    const rs = routineStore(store);
    if (rs.recoveryPaused?.()) throw new StateStoreError('recovery-paused', 'Reconcile and resume the restored routines before ticking');
    const options = {
      ...routineHostCallbacks(store), dispatchRemediationFn: remediationDispatcher(rs), retireSessionFn: routineSessionRetirer(store),
    };
    // Admission runs on every timer tick; neither Host lane can block the next minute.
    const admission = reportRoutineTickErrors(rs.admitScheduledOccurrences(options));
    scheduledStarts ??= runRoutineLane(() => rs.dispatchScheduledStarts(options), 'scheduled-starts').finally(() => { scheduledStarts = null; });
    routineRetries ??= runRoutineLane(() => rs.retryPendingWork(options), 'retries').finally(() => { routineRetries = null; });
    if (!waitForWork) return admission;
    const [fresh, retries] = await Promise.all([scheduledStarts, routineRetries]);
    return {
      started: [...fresh.started, ...retries.started],
      errors: [...admission.errors, ...fresh.errors, ...retries.errors],
      skipped: [...admission.skipped, ...fresh.skipped, ...retries.skipped],
      remediationsDispatched: retries.remediationsDispatched,
    };
  }

  function assertFleetAdmin(actor, admin, op) {
    if (!admin || (actor.allowedMachines?.length && !actor.allowedMachines.includes('*'))) {
      throw new StateStoreError('forbidden', `${op} requires fleet-wide operator/admin authority`);
    }
  }

  function assertRoutineMachineScope(routine, actor) {
    const allowed = actor.allowedMachines;
    if (routine && allowed?.length && !allowed.includes('*')
      && (!routine.machineScope?.length || routine.machineScope.some(machine => !allowed.includes(machine)))) {
      throw new StateStoreError('forbidden', 'Routine is outside the caller’s machine scope');
    }
  }

  function callerRoutineMachineScope(actor) {
    const allowed = actor.allowedMachines;
    return allowed?.length && !allowed.includes('*') ? [...new Set(allowed)].sort() : null;
  }

  function assertOccurrenceMachineScope(store, occurrence, actor) {
    if (!occurrence || !actor.allowedMachines?.length || actor.allowedMachines.includes('*')) return;
    const session = occurrence.sessionId && store.getSession(occurrence.sessionId);
    const hostId = occurrence.sessionId ? session?.metadata?.hostId : occurrence.hostId;
    const host = hostId && store.getHost(hostId);
    const pendingHostId = session?.metadata?.pendingMigrationTargetHostId;
    const pendingHost = pendingHostId && store.getHost(pendingHostId);
    if (!host || (occurrence.sessionId && !session?.machineId) || (pendingHostId && !pendingHost)) {
      throw new StateStoreError('forbidden', 'Cannot verify the occurrence’s current machine scope');
    }
    for (const machineId of [session?.machineId, host.machineId, pendingHost?.machineId].filter(Boolean)) {
      assertMachineAuthorized(machineId, actor, true);
    }
  }

  function assertOwnedOrAdmin(record, actor, admin, label) {
    if (!record || admin) return;
    if (record.owner && record.owner !== actor.principal) {
      throw new StateStoreError('forbidden', `Refusing modification of ${label} owned by "${record.owner}"`);
    }
  }

  function canReadVenue(venue, actor, admin) {
    if (!PROJECTED_VENUE_KINDS.has(venue.kind) && !isHomeVenue(venue)) return true;
    if (!actor) return false;
    try {
      assertMachineAuthorized(venue.machineId, actor, admin);
      assertOwnedOrAdmin(venue, actor, admin, `venue "${venue.venueId}"`);
      return true;
    } catch (err) {
      if (err?.code !== 'forbidden') throw err;
      return false;
    }
  }

  function projectGuidanceForActor(record, actor, admin, authenticatedHostingProvider = false) {
    if (!hasGuidanceFields(record)) return record;
    try {
      assertMachineAuthorized(record.machineId, actor, admin);
      const owner = Boolean(record.owner && actor?.principal === record.owner);
      return owner || admin || authenticatedHostingProvider ? record : stripGuidanceFields(record);
    } catch (error) {
      if (error.code !== 'forbidden') throw error;
      return stripGuidanceFields(record);
    }
  }

  function visibleVenueAttachments(store, filter, actor, admin) {
    const visibility = new Map();
    return store.listAttachments(filter).filter(({ venueId }) => {
      if (!visibility.has(venueId)) {
        const venue = store.getVenue(venueId);
        visibility.set(venueId, Boolean(venue && canReadVenue(venue, actor, admin)));
      }
      return visibility.get(venueId);
    });
  }

  function isHomeVenue(venue) {
    return venue.kind === 'home-escape-hatch'
      || (venue.workspace && isHomeWorkspace(venue.workspace, requireStore().getMachine(venue.machineId)));
  }

  function assertClaimAuthorized(store, claim, actor, admin) {
    if (!claim) return;
    assertOwnedOrAdmin(claim, actor, admin, `claim "${claim.claimId}"`);
    assertMachineAuthorized(claim.machineId, actor, admin);
    if (claim.threadId) assertOwnedOrAdmin(store.getThread(claim.threadId), actor, admin, `thread "${claim.threadId}"`);
  }

  function assertMachineAuthorized(machineId, actor, admin, { assignedReview = false } = {}) {
    if (!machineId) return;
    const mLower = String(machineId).trim().toLowerCase();
    if (Array.isArray(actor?.allowedMachines) && actor.allowedMachines.length > 0 && !actor.allowedMachines.includes('*')) {
      const allowedLower = new Set(actor.allowedMachines.map(m => String(m).trim().toLowerCase()));
      if (!allowedLower.has(mLower)) {
        throw new StateStoreError('forbidden', `Principal "${actor.principal}" is not authorized for machine "${machineId}"`);
      }
    }
    if (admin) return;
    const configured = configuredMachineOwnerAllows(statePolicy?.machineOwners, mLower, actor.principal);
    if (configured === false) throw new StateStoreError('forbidden', `Principal "${actor.principal}" is not authorized for machine "${machineId}"`);
    if (configured === true) return;
    if (assignedReview && Array.isArray(actor.allowedMachines)
      && actor.allowedMachines.some(id => id === '*' || String(id).trim().toLowerCase() === mLower)) return;
    const storeRef = requireStore();
    for (const machine of storeRef.listMachines?.() ?? [storeRef.getMachine?.(machineId)].filter(Boolean)) {
      if (machine.machineId?.trim().toLowerCase() === mLower && machine.principal && machine.principal !== actor.principal) {
        throw new StateStoreError('forbidden', `Machine "${machineId}" is bound to principal "${machine.principal}"`);
      }
    }
  }

  function assertQueueMachine(machineId, actor, admin) {
    if (!machineId && actor.allowedMachines?.length && !actor.allowedMachines.includes('*')) {
      throw new StateStoreError('forbidden', 'A machine-scoped principal cannot access a queue without a machine binding');
    }
    assertMachineAuthorized(machineId, actor, admin);
  }

  function assertQueueOwner(owner, actor, admin) {
    if (!admin && owner !== actor.principal) {
      throw new StateStoreError('forbidden', 'The queue is owned by another principal');
    }
  }

  function queueSession(store, sessionId, actor, admin, { assign = false, write = false } = {}) {
    if (typeof sessionId !== 'string' || !sessionId) throw new StateStoreError('invalid-input', 'sessionId is required');
    const session = store.getSession(sessionId);
    if (!session) throw new StateStoreError('not-found', 'Queue session not found');
    assertQueueMachine(session.machineId, actor, admin);
    assertQueueOwner(session.owner, actor, admin);
    if (write) assertCurrentAhpSchema(session, `Session "${session.sessionId}"`, StateStoreError);
    if (assign) assertQueueAssignable(session);
    return session;
  }

  function assertQueueSessionLive(session) {
    if (['draining', 'closed', 'failed', 'error'].includes(session.status)) {
      throw new StateStoreError('invalid-state', 'Cannot assign work to a terminating or terminated session');
    }
  }

  function assertQueueAssignable(session) {
    assertQueueSessionLive(session);
    if (hasBridgeSatelliteBinding(session)) {
      if (!isGatewayStateId(session.metadata?.bridgeInstanceId) || !session.bridgePrincipal) {
        throw new StateStoreError('bridge-upgrade-required', 'Register a session with a verified Bridge provider binding before assigning queue work');
      }
      if (session.bridgeQueueStopVerifiable !== true) {
        throw new StateStoreError('bridge-boundary-unverifiable', 'This Bridge session cannot verify worker shutdown for queue work');
      }
    }
  }

  function isQueueSessionQuiescent(store, session) {
    return session && !session.pendingHostCloseIds?.length
      && !admittedSessionSends.has(session.sessionId) && !sessionLifecycleLocks.has(session.sessionId)
      && (hasBridgeSatelliteBinding(session) ? hasVerifiedBridgeStop(session)
        : (session.executionEndConfirmed === true || session.hostLossConfirmed === true
          || Boolean(currentSuspensionBinding(store, session))));
  }

  function assertQueueCanExecute(session) {
    if (!['active', 'idle'].includes(session.status) || session.metadata?.hostClosePending === true
      || canReclaimSessionQueue(session)) {
      throw new StateStoreError('invalid-state', 'The session is not ready to execute queue work');
    }
  }

  function assertQueueTargetOwner(owner, session) {
    if (owner !== session.owner) {
      throw new StateStoreError('forbidden', 'Queue item and target session must have the same owner');
    }
  }

  function queueTaskBinding(store, session) {
    if (session.taskAdmissionAmbiguous === true) {
      throw new StateStoreError('task-switch-isolation-required', 'The session has ambiguous Task admission history');
    }
    const recordedAdmission = session.admittedThreadId;
    const forum = getForumStore?.();
    const binding = forum?.getWorkerBinding?.(session.sessionId);
    if (binding?.threadId && recordedAdmission != null && binding.threadId !== recordedAdmission) {
      throw new StateStoreError('task-switch-isolation-required', 'The Forum binding conflicts with the session’s recorded Task admission');
    }
    if (session.forumBound && !binding?.threadId) {
      throw new StateStoreError('forum-unavailable', 'Forum worker binding cannot be verified; repair the Forum store');
    }
    const forumThread = binding?.threadId ? forum.getThread(binding.threadId) : null;
    if (binding?.threadId && !forumThread) throw new StateStoreError('forum-unavailable', 'Forum worker Task is missing');
    const threads = new Map(store.listThreads({ activeSessionId: session.sessionId })
      .filter(thread => thread.status !== 'archived').map(thread => [thread.threadId, thread.executionRevision ?? 1]));
    if (forumThread?.activeSessionId === session.sessionId) {
      if (forumThread.executionRevision !== binding.executionRevision) {
        throw new StateStoreError('task-switch-isolation-required', 'Forum worker admission is stale');
      }
      if (threads.has(binding.threadId) && threads.get(binding.threadId) !== binding.executionRevision) {
        throw new StateStoreError('task-switch-isolation-required', 'Forum and Gateway Task leases disagree on the execution revision');
      }
      threads.set(binding.threadId, binding.executionRevision);
    }
    if (threads.size > 1 || (binding && threads.size && !threads.has(binding.threadId))) {
      throw new StateStoreError('task-switch-isolation-required', 'The session has ambiguous Task bindings');
    }
    const [current = null, executionRevision = null] = threads.entries().next().value ?? [];
    const admitted = recordedAdmission ?? binding?.threadId ?? (recordedAdmission === undefined ? current : null);
    return { current, executionRevision, admitted, priorForumTask: binding?.threadId ?? null, priorForumRevision: binding?.executionRevision ?? null };
  }

  function linkedQueueIntake(intakeId, threadId) {
    if (intakeId == null && threadId == null) return null;
    const intake = getRoutingIntakeStore?.();
    if (!intake) {
      const diagnostic = getRoutingIntakeStoreError?.();
      if (diagnostic) throw new StateStoreError(diagnostic.code, diagnostic.message);
      return null;
    }
    if (intakeId == null) return intake.getTaskIntake(threadId);
    const item = intake.getIntake(intakeId);
    if (!item) throw new StateStoreError('not-found', 'Linked intake item not found');
    return item;
  }

  function getQueueForumThread(threadId) {
    const forum = getForumStore?.();
    const diagnostic = !forum && getForumStoreError?.();
    if (diagnostic) throw new StateStoreError(diagnostic.code, diagnostic.message);
    return forum?.getThread(threadId);
  }

  function resolveQueueRequirements(store, target, actor, admin, { threadId, intakeId, requirements }, inheritDetails = false) {
    const thread = getQueueForumThread(threadId);
    const sources = [linkedQueueIntake(intakeId), linkedQueueIntake(thread?.externalOrigin?.intakeId), linkedQueueIntake(null, threadId)].filter(Boolean);
    const task = thread ?? store.getThread(threadId);
    let dedicated = taskNeedsDedicatedAgent(task);
    if (dedicated && thread) assertForumThreadAccess(thread, store, actor, admin);
    const defaults = {};
    for (const item of sources) {
      assertIntakeAccess(item, actor, admin, store);
      assertQueueTargetOwner(item.owner, target);
      if (intakeNeedsDedicatedAgent(item)) dedicated = true;
      if (inheritDetails) {
        for (const field of ['dedicatedAgent', 'requiredSpecialty', 'exitCriteria']) {
          if (defaults[field] === undefined && item.requirements?.[field] !== undefined) defaults[field] = item.requirements[field];
        }
        const priority = item.finalRoute?.proposedPriority ?? item.requirements?.priority;
        if (defaults.priority === undefined && Number.isFinite(priority)) {
          defaults.priority = Math.min(100, Math.max(0, Math.round(priority)));
        }
      }
    }
    if (requirements !== undefined && !isPlainObject(requirements)) {
      throw new StateStoreError('invalid-input', 'requirements must be an object');
    }
    return { ...defaults, ...requirements, ...(dedicated ? { dedicatedAgent: true } : {}) };
  }

  function sessionHasQueuedWork(sessionId) {
    if (stateStore.standby || stateStore.readOnly) {
      throw new StateStoreError('standby-writer', 'Agent queues can only be checked on the current Gateway writer');
    }
    return readAgentQueueStore(reader => Boolean(reader?.list({ sessionId, limit: 1 }).length));
  }

  function intakeNeedsDedicatedAgent(intake) {
    return intake?.requirements?.dedicatedAgent === true
      || (intake?.finalRoute?.routeKind === 'new_task' && intake.finalRoute.proposedAssignmentMode === 'dedicated');
  }

  function taskNeedsDedicatedAgent(task) {
    return task?.metadata?.assignmentMode === 'dedicated' || task?.requirements?.dedicatedAgent === true
      || task?.metadata?.requirements?.dedicatedAgent === true || task?.contract?.dedicatedAgent === true;
  }

  function queueTaskNeedsDedicatedAgent(store, threadId, actor, admin) {
    const forumThread = getQueueForumThread(threadId);
    const thread = forumThread ?? store.getThread(threadId);
    if (forumThread) assertForumThreadAccess(forumThread, store, actor, admin);
    else if (thread) assertOwnedOrAdmin(thread, actor, admin, 'Task');
    if (taskNeedsDedicatedAgent(thread)) return true;
    const intake = linkedQueueIntake(thread?.externalOrigin?.intakeId, threadId);
    if (intake) assertIntakeAccess(intake, actor, admin, store);
    return intakeNeedsDedicatedAgent(intake);
  }

  function assertQueueAssignmentTask(store, target, actor, admin, { threadId, assignmentMode, requirements, operatorOverride }) {
    if (operatorOverride === true) return;
    const binding = queueTaskBinding(store, target);
    const otherTasks = [...new Set([binding.admitted, binding.current].filter(task => task && task !== threadId))];
    if (otherTasks.length && (assignmentMode === 'dedicated' || requirements?.dedicatedAgent === true
      || queueTaskNeedsDedicatedAgent(store, threadId, actor, admin)
      || otherTasks.some(task => queueTaskNeedsDedicatedAgent(store, task, actor, admin)))) {
      throw new StateStoreError('dedicated-agent-required', 'This follow-up would share a session with a different dedicated Task');
    }
  }

  function assertQueueTransferAssignments(store, target, actor, admin, items, operatorOverride = false) {
    if (!operatorOverride && items.some(item => item.assignmentMode === 'dedicated')
      && new Set(items.map(item => item.threadId)).size > 1) {
      throw new StateStoreError('dedicated-agent-required', 'The incoming queue contains work for an exclusive agent session');
    }
    for (const item of items) {
      assertQueueTargetOwner(item.owner, target);
      const requirements = resolveQueueRequirements(store, target, actor, admin, item);
      if (requirements.dedicatedAgent === true && item.assignmentMode !== 'dedicated' && !operatorOverride) {
        throw new StateStoreError('dedicated-agent-required', 'This follow-up requires a dedicated agent');
      }
      assertQueueAssignmentTask(store, target, actor, admin, { ...item, requirements, operatorOverride });
    }
  }

  function assertQueueSessionHasNoWork(store, sessionId) {
    const fence = getResourceFence?.();
    if (isAuthorityRestricted?.() || (requireQueueResourceFence && !fence?.listCustody)) {
      throw new StateStoreError('task-switch-isolation-required', 'Gateway custody authority cannot be verified');
    }
    if (admittedSessionSends.has(sessionId) || sessionProvisionLocks.has(sessionId) || sessionLifecycleLocks.has(sessionId)
      || store.listAttachments({ sessionId }).some(attachment => ['pending', 'attached'].includes(attachment.status))
      || store.listVenues().some(venue => venue.leaseActive && venue.lease?.sessionId === sessionId)
      || store.listAssets({ leased: true }).some(asset => asset.lease?.sessionId === sessionId)
      || fence?.listCustody?.().some(custody => custody.ownerKind === 'session'
        && custody.ownerId === sessionId && custody.state !== 'released')
      || listSessionCustody(store, sessionId).length) {
      throw new StateStoreError('task-switch-isolation-required', 'The session still has work, Venue leases, or open claims');
    }
  }

  function reclaimSessionQueue(session, principal, reason = 'session-closed', { retry = true } = {}) {
    try {
      const realSession = stateStore.getSession(session.sessionId);
      if (realSession && !hasSupportedAhpSchema(realSession)) return null;
      const reclaimAll = canReclaimSessionQueue(realSession);
      const queue = getAgentQueueStore({ create: false, excludeSessionId: session.sessionId });
      if (!queue) {
        if (retry) deferQueueReclaim?.(session.sessionId, principal, reason);
        return null;
      }
      if (!reclaimAll && (!realSession.createdAt || !queue.hasStaleBindings(session.sessionId, realSession.createdAt))) return null;
      let scopes = [];
      const result = queue.reclaimOrphaned({ sessionId: session.sessionId, actor: principal,
        reason: reclaimAll ? reason : 'session-incarnation-replaced',
        machineId: hasTrackedQueueIncarnation(realSession) ? realSession.machineId : null,
        sessionCreatedAt: realSession?.createdAt, staleOnly: !reclaimAll,
        onReturnedScopes: returned => { scopes = returned; } });
      queueReclaimComplete?.(session.sessionId);
      if (result.reclaimedCount) emitChange('agents.queue_reclaimed',
        { sessionId: session.sessionId, reclaimedCount: result.reclaimedCount }, scopes);
      return result;
    } catch (err) {
      if (!retry || !deferQueueReclaim) throw err;
      deferQueueReclaim(session.sessionId, principal, reason, err);
      return null;
    }
  }

  function assertSessionQueueReusable(session, principal) {
    if (session.status !== undefined && session.status !== 'closed') {
      if (hasPendingQueueReclaim(session.sessionId)) {
        throw new StateStoreError('queue-reclaim-pending', 'Old queue work must be returned before reusing this session ID');
      }
      return;
    }
    try {
      const queue = getAgentQueueStore({ create: false, excludeSessionId: session.sessionId });
      if (queue && !queue.hasNonterminalItems(session.sessionId)) {
        queueReclaimComplete?.(session.sessionId);
        return;
      }
      const result = reclaimSessionQueue(session, principal, 'session-closed', { retry: false });
      if (result || (!queue && !hasPendingQueueReclaim(session.sessionId) && !getAgentQueueStoreError()
        && !isQueueStoreCheckUnavailable())) return;
    } catch (err) {
      deferQueueReclaim?.(session.sessionId, principal, 'session-closed', err);
    }
    throw new StateStoreError('queue-reclaim-pending', 'Old queue work must be returned before reusing this session ID');
  }

  function assertSessionQueueOwnerChange(session) {
    const queue = getAgentQueueStore({ create: false, excludeSessionId: session.sessionId });
    if (!queue && (getAgentQueueStoreError() || isQueueStoreCheckUnavailable())) {
      throw new StateStoreError('agent-queue-unavailable', 'Cannot verify queue ownership while the queue store is unavailable');
    }
    if (queue?.hasNonterminalItems(session.sessionId)) {
      throw new StateStoreError('queue-owner-conflict', 'Return or reassign the session’s outstanding queue work before changing its owner');
    }
  }

  function requireQueueRequestKey(key) {
    if (typeof key !== 'string' || !key.trim() || key.length > 256) {
      throw new StateStoreError('invalid-input', 'idempotencyKey must be a non-empty string of at most 256 characters');
    }
    return key.trim();
  }

  function queueAdmissionRoute(store, target, actor, admin) {
    const host = target.metadata?.hostId ? store.getHost(target.metadata.hostId) : null;
    if (!host || host.machineId !== target.machineId) {
      throw new StateStoreError('task-switch-isolation-required', 'The successor has no verified AHP Host');
    }
    assertMachineAuthorized(host.machineId, actor, admin);
    const admissionInstance = host.metadata?.queueAdmissionInstanceId;
    const admissionGeneration = host.metadata?.hostGeneration;
    const service = controlServiceForHost(host);
    const providers = isGatewayStateId(admissionInstance) && Number.isSafeInteger(admissionGeneration) && admissionGeneration >= 1
      ? (listLiveProviders?.({ service, role: host.role, machineId: host.machineId }) ?? [])
        .filter(candidate => candidate.metadata?.queueAdmissionInstanceId === admissionInstance
          && candidate.generation === admissionGeneration && candidate.capabilities?.includes('ahp-host-queue-admission/1'))
      : [];
    const provider = findHostProvider(host, service, providers);
    if (!provider?.registrationId) {
      throw new StateStoreError('task-switch-isolation-required', 'The successor Host cannot verify queue admission');
    }
    return { ...hostRpcRoute(host), registrationId: provider.registrationId, admissionInstance,
      admissionGeneration,
      admissionPrincipal: provider.principal ?? null };
  }

  function assertQueueBrokerAuthorityFenced(store, predecessor, threadId) {
    const broker = getWriteBroker?.();
    if (!broker && !requireQueueWriteBroker) return;
    const host = predecessor.metadata?.hostId ? store.getHost(predecessor.metadata.hostId) : null;
    const principals = [...new Set([predecessor.owner, predecessor.bridgePrincipal, predecessor.sessionId, predecessor.agendaProvenance?.agentPrincipal,
      store.getThread(threadId)?.owner, getForumStore?.()?.getThread?.(threadId)?.owner,
      host?.owner, host && findHostProvider(host)?.principal].filter(Boolean))];
    let active;
    try { active = broker?.hasUnsettledWriteAuthority?.(principals); }
    catch { /* Treat an unreadable or stale broker as unverifiable authority. */ }
    if (active !== false) {
      throw new StateStoreError('task-switch-isolation-required', active === true
        ? 'Revoke the predecessor’s active broker grants and settle pending writes before switching Tasks'
        : 'Gateway cannot verify the predecessor’s write-broker authority');
    }
  }

  const activeQueueHostClaims = new Set();
  let queueHostSweep = null;
  async function settleQueueHostClaim(queue, claimId) {
    const claim = queue.getHostClaim(claimId);
    if (!claim) return true;
    const { route } = claim;
    const host = stateStore.getHost(route.providerHostId);
    if (host?.status === 'offline' && host.metadata?.queueAdmissionRetired === true
      && host.machineId === route.machineId && host.role === route.role
      && host.metadata.queueAdmissionInstanceId === route.admissionInstance
      && host.metadata.hostGeneration === route.admissionGeneration) {
      queue.acknowledgeHostClaim(claimId);
      return true;
    }
    const providers = listLiveProviders?.({ service: route.service, role: route.role, machineId: route.machineId }) ?? [];
    const provider = providers.find(candidate => candidate.metadata?.hostId === route.providerHostId
        && candidate.metadata?.queueAdmissionInstanceId === route.admissionInstance
        && (route.admissionGeneration === undefined || candidate.generation === route.admissionGeneration)
        && (candidate.principal ?? null) === route.admissionPrincipal && candidate.registrationId);
    if (provider) {
      const reply = await requestProviderJsonRpc({
        ...route, registrationId: provider.registrationId, actor: { principal: claim.actor },
        request: { op: 'session.finishQueueAdmission', sessionId: claim.successorSessionId, claimId, committed: claim.committed },
      });
      if (reply.ok && reply.sessionId === claim.successorSessionId && reply.claimId === claimId && reply.committed === claim.committed) {
        queue.acknowledgeHostClaim(claimId);
        return true;
      }
    } else {
      const replacementId = host?.metadata?.queueAdmissionInstanceId;
      const generation = host?.metadata?.hostGeneration;
      const replacement = host?.status === 'online' && host.machineId === route.machineId && host.role === route.role
        && typeof replacementId === 'string' && replacementId !== route.admissionInstance
        && Number.isSafeInteger(generation) && generation >= (route.admissionGeneration ?? 1)
        && providers.some(candidate => candidate.registrationId && candidate.metadata?.hostId === route.providerHostId
          && candidate.metadata?.queueAdmissionInstanceId === replacementId && candidate.generation === generation
          && candidate.capabilities?.includes('ahp-host-queue-admission/1')
          && isAuthorizedHostProvider(host, candidate));
      if (replacement) {
        queue.acknowledgeHostClaim(claimId);
        return true;
      }
    }
    queue.deferHostClaim(claimId);
    return false;
  }

  function reconcileQueueHostClaims(queue) {
    if (!queue || controlDraining || queueHostSweep) return queueHostSweep;
    const sweep = Promise.resolve().then(async () => {
      const due = queue.listDueHostClaims().filter(claim => !activeQueueHostClaims.has(claim.claimId));
      const results = await Promise.allSettled(due.map(async ({ claimId }) => {
        activeQueueHostClaims.add(claimId);
        try { await settleQueueHostClaim(queue, claimId); }
        finally { activeQueueHostClaims.delete(claimId); }
      }));
      const failure = results.find(result => result.status === 'rejected');
      if (failure) throw failure.reason;
    });
    queueHostSweep = sweep;
    activeDispatches.add(sweep);
    const clear = () => { queueHostSweep = null; activeDispatches.delete(sweep); };
    void sweep.then(clear, clear);
    return sweep;
  }

  async function runQueueOperation(op, store, params, actor, admin, { authorizeWork, resolveWorkRequirements, assign = false } = {}) {
    const write = op !== 'agents.queue.list';
    if (!write && (store.standby || store.readOnly)) {
      throw new StateStoreError('standby-writer', 'Agent queues can only be listed on the current Gateway writer');
    }
    let queue;
    if (write) {
      store.assertWritable();
      queue = getAgentQueueStore();
      if (!queue) {
        const diagnostic = getAgentQueueStoreError();
        throw new StateStoreError(diagnostic?.code || 'agent-queue-unavailable',
          diagnostic?.message || 'Agent queues are not configured on this Gateway');
      }
    }
    const scopes = [];
    function checkQueueIncarnation(bound) {
      if (!queue.hasNonterminalItems(bound.sessionId)) return;
      if (!hasTrackedQueueIncarnation(bound) || queue.hasStaleBindings(bound.sessionId, bound.createdAt ?? null)) {
        throw new StateStoreError('queue-reclaim-pending', 'Outstanding queue work has an unverified session incarnation');
      }
    }

    const authorize = (item, record = true) => {
      const current = item.sessionId && store.getSession(item.sessionId);
      const bound = matchesQueueIncarnation(current, item) ? current : null;
      const machineId = bound?.machineId ?? item.machineId;
      assertQueueMachine(machineId, actor, admin);
      if (bound) assertQueueOwner(bound.owner, actor, admin);
      assertQueueOwner(item.owner, actor, admin);
      authorizeWork?.(item, actor, admin);
      if (write && current) {
        assertCurrentAhpSchema(current, `Session "${current.sessionId}"`, StateStoreError);
        if (op !== 'agents.queue.reclaimOrphaned') checkQueueIncarnation(current);
      }
      if (record) scopes.push({ owner: item.owner, machineId }, ...(bound ? [bound] : []));
      return item;
    };
    const session = (sessionId, options) => {
      const result = queueSession(store, sessionId, actor, admin, { ...options, write });
      if (write && op !== 'agents.queue.reclaimOrphaned') checkQueueIncarnation(result);
      scopes.push(result);
      return result;
    };
    const args = { ...params, actor: actor.principal, authorize };
    const updated = detail => emitChange('agents.queue_updated', detail, scopes);
    switch (op) {
      case 'agents.queue.list': {
        if (params.sessionId !== undefined) session(params.sessionId);
        if (params.owner !== undefined) assertQueueOwner(params.owner, actor, admin);
        const limit = params.limit === undefined ? 100 : params.limit;
        if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
          throw new StateStoreError('invalid-input', 'Queue list limit must be between 1 and 200');
        }
        const items = readAgentQueueStore(reader => reader?.list({ ...params, owner: admin ? params.owner : actor.principal, limit: limit + 1, allow: item => {
          try { authorize(item, false); return true; }
          catch (err) { if (err.code === 'forbidden') return false; throw err; }
        } }) ?? []);
        const hasMore = items.length > limit;
        if (hasMore) items.pop();
        return { items, nextCursor: hasMore ? items.at(-1).queueItemId : null };
      }
      case 'agents.queue.enqueue': {
        const target = session(params.sessionId);
        const owner = params.owner ?? target.owner;
        assertQueueOwner(owner, actor, admin);
        assertQueueTargetOwner(owner, target);
        if (params.operatorOverride === true && !admin) {
          throw new StateStoreError('forbidden', 'Dedicated assignment overrides require operator/admin authority');
        }
        if (params.machineId != null) {
          assertQueueMachine(params.machineId, actor, admin);
        }
        let replayed = false;
        const item = queue.enqueue({ ...args, owner, machineId: target.machineId ?? null,
          sessionCreatedAt: target.createdAt, onReplay: () => { replayed = true; },
          requestMachineId: params.machineId ?? null,
          resolveRequirements: requirements => resolveWorkRequirements
            ? resolveWorkRequirements({ ...params, requirements })
            : resolveQueueRequirements(store, target, actor, admin, { ...params, requirements }, true),
          verifyNew: requirements => {
            assertQueueAssignable(target);
            if (assign) assertQueueCanExecute(target);
            assertQueueAssignmentTask(store, target, actor, admin, { ...params, requirements });
            if (params.machineId != null && params.machineId !== target.machineId) {
              throw new StateStoreError('invalid-input', 'The queue machine must match the session machine');
            }
            store.trackSessionQueue(target.sessionId);
          } });
        scopes.push(item);
        if (!replayed) updated({ sessionId: item.sessionId, queueItemId: item.queueItemId });
        return item;
      }
      case 'agents.queue.reorder': {
        session(params.sessionId);
        const reordered = queue.reorder(args);
        updated({ sessionId: params.sessionId });
        return reordered;
      }
      case 'agents.queue.reassign': {
        const target = session(params.toSessionId, { assign: !assign });
        if (assign && params.machineId != null) {
          assertQueueMachine(params.machineId, actor, admin);
          if (params.machineId !== target.machineId) throw new StateStoreError('invalid-input', 'The queue machine must match the session machine');
        }
        if (params.operatorOverride === true && !admin) {
          throw new StateStoreError('forbidden', 'Dedicated assignment overrides require operator/admin authority');
        }
        let replayed = false;
        const item = queue.reassign({ ...args, machineId: target.machineId ?? null, sessionCreatedAt: target.createdAt,
          idempotencyKey: assign ? params.idempotencyKey : undefined,
          onReplay: () => { replayed = true; }, authorize: item => {
          authorize(item);
          assertQueueTargetOwner(item.owner, target);
        }, resolveRequirements: (item, assignmentMode) => {
          if (assign) {
            assertQueueAssignable(target);
            assertQueueCanExecute(target);
          }
          const requirements = resolveWorkRequirements
            ? resolveWorkRequirements(item) : resolveQueueRequirements(store, target, actor, admin, item);
          assertQueueAssignmentTask(store, target, actor, admin, {
            ...item, assignmentMode, requirements, operatorOverride: params.operatorOverride,
          });
          store.trackSessionQueue(target.sessionId);
          return requirements;
        } });
        if (!replayed) updated({ sessionId: item.sessionId, queueItemId: item.queueItemId });
        return item;
      }
      case 'agents.queue.updateStatus': {
        const item = queue.updateStatus({ ...args, resolveMachineId: item => item.sessionId && store.getSession(item.sessionId)?.machineId,
          verifyActiveQuiescence: item => {
            if (!isQueueSessionQuiescent(store, store.getSession(item.sessionId))) {
              throw new StateStoreError('task-switch-isolation-required', 'Confirm the worker stopped or suspended on its Host before parking or returning active work');
            }
          },
          authorize: item => {
          authorize(item);
          if (params.status === 'active' && item.status !== 'active') {
            throw new StateStoreError('task-switch-isolation-required', 'Use agents.queue.next to activate a follow-up');
          }
          if (item.status === 'active' && params.status === 'done') {
            const bound = item.sessionId && store.getSession(item.sessionId);
            const binding = bound && queueTaskBinding(store, bound);
            if (!binding || binding.current !== item.threadId || binding.admitted !== item.threadId
              || item.activeExecutionRevision == null || item.activeExecutionRevision !== binding.executionRevision) {
              throw new StateStoreError('task-switch-isolation-required', 'Park or return active work from an unverified or stale Task execution revision');
            }
            assertForumWorkerAuthority(bound.sessionId);
          }
        } });
        updated({ sessionId: item.sessionId, queueItemId: item.queueItemId });
        return item;
      }
      case 'agents.queue.remove': {
        const result = queue.remove(args);
        updated({ queueItemId: result.queueItemId });
        return result;
      }
      case 'agents.queue.next': {
        const key = requireQueueRequestKey(params.idempotencyKey);
        const initial = session(params.sessionId);
        const needsClaim = Symbol('queue-host-admission');
        let planned;
        let hostClaimId = null;
        let replayClaimId = null;
        let successor;
        let replayed = false;
        const run = () => queue.next({ ...args, idempotencyKey: key, machineId: null, hostClaimId, sessionCreatedAt: initial.createdAt,
          readSuccessorIncarnation: id => session(id, { assign: true }).createdAt,
          authorizeReplay: (replay, claimId) => {
            replayed = true;
            replayClaimId = claimId;
            session(replay.sessionId);
            authorize(replay);
          },
          verifyCurrent: candidate => {
            const predecessor = session(params.sessionId);
            assertQueueSessionLive(predecessor);
            const binding = queueTaskBinding(store, predecessor);
            if (planned && (planned.item.queueItemId !== candidate?.queueItemId || planned.item.revision !== candidate?.revision)) {
              throw new StateStoreError('stale-revision', 'The next queue item changed during Host admission');
            }
            if (!candidate) return;
            const currentThreadId = params.currentThreadId;
            const sameTask = candidate.threadId === currentThreadId;
            const knownPredecessorTask = binding.current ?? binding.priorForumTask
              ?? (store.getThread(currentThreadId)?.previousActiveSessionId === predecessor.sessionId ? currentThreadId : null);
            if (binding.admitted !== currentThreadId || knownPredecessorTask !== currentThreadId || (sameTask && !binding.current)) {
              throw new StateStoreError('task-switch-isolation-required', 'The reported current Task does not match a verified session binding; use a fresh successor');
            }
            if (sameTask) {
              assertQueueCanExecute(predecessor);
              assertQueueTargetOwner(candidate.owner, predecessor);
              assertForumWorkerAuthority(predecessor.sessionId);
            } else if (store.listThreads({ activeSessionId: predecessor.sessionId }).some(thread => thread.status !== 'archived')) {
              throw new StateStoreError('task-switch-isolation-required', 'Release the predecessor Task execution lease before switching Tasks');
            }
            if (predecessor.admittedThreadId == null) {
              try {
                const recorded = store.recordVerifiedTaskAdmission(predecessor.sessionId, currentThreadId, predecessor.revision);
                if (recorded?.admittedThreadId !== currentThreadId) throw new Error('Task admission was not recorded');
              } catch {
                throw new StateStoreError('task-switch-isolation-required', 'Cannot verify and record the original Task admission; use a fresh successor');
              }
            }
            if (sameTask) return binding.executionRevision;
          },
          authorizeSuccessor: (id, candidate, items) => {
            successor = session(id, { assign: true });
            assertQueueCanExecute(successor);
            const predecessor = session(params.sessionId);
            assertQueueTargetOwner(predecessor.owner, successor);
            assertQueueTargetOwner(candidate.owner, successor);
            assertQueueSessionHasNoWork(store, predecessor.sessionId);
            if (store.listClaims({ threadId: params.currentThreadId }).some(claim => isOpenClaim(claim) && !isStandaloneClaim(claim))) {
              throw new StateStoreError('task-switch-isolation-required', 'Settle the outgoing Task’s open custody before switching Tasks');
            }
            assertQueueBrokerAuthorityFenced(store, predecessor, params.currentThreadId);
            const forum = getForumStore?.();
            const priorThread = forum?.getThread(params.currentThreadId);
            if (priorThread?.activeSessionId === predecessor.sessionId) {
              throw new StateStoreError('task-switch-isolation-required', 'The predecessor still has active Forum execution authority');
            }
            const targetBinding = queueTaskBinding(store, successor);
            if (successor.freshQueueAdmission !== true || successor.provider !== 'ahp'
              || !['idle', 'active'].includes(successor.status)
              || targetBinding.current !== candidate.threadId || targetBinding.admitted !== candidate.threadId) {
              throw new StateStoreError('task-switch-isolation-required', 'The successor has no fresh admission to the next Task');
            }
            assertForumWorkerAuthority(successor.sessionId);
            assertQueueSessionHasNoWork(store, successor.sessionId);
            assertQueueTransferAssignments(store, successor, actor, admin, items);
            const route = queueAdmissionRoute(store, successor, actor, admin);
            if (!hostClaimId) {
              planned = { item: candidate, targetRevision: successor.revision,
                executionRevision: targetBinding.executionRevision, route };
              throw needsClaim;
            }
            if (successor.revision !== planned.targetRevision || targetBinding.executionRevision !== planned.executionRevision
              || !isDeepStrictEqual(route, planned.route)) {
              throw new StateStoreError('stale-revision', 'The successor Session, Task revision, or Host changed during admission');
            }
            store.trackSessionQueue(successor.sessionId);
            return { machineId: successor.machineId, executionRevision: targetBinding.executionRevision, sessionCreatedAt: successor.createdAt };
          },
        });
        function notifyActivation(item) {
          if (replayed || !item) return;
          if (item.sessionId === params.sessionId) updated({ sessionId: item.sessionId, queueItemId: item.queueItemId });
          else emitChange('agents.queue_handoff',
            { fromSessionId: params.sessionId, toSessionId: item.sessionId, queueItemId: item.queueItemId }, scopes);
        }
        let item;
        try {
          item = run();
          notifyActivation(item);
        } catch (err) {
          if (err !== needsClaim) throw err;
          const sid = successor.sessionId;
          hostClaimId = createHash('sha256').update(randomUUID()).digest('hex');
          queue.recordHostClaim({ claimId: hostClaimId, sourceSessionId: params.sessionId, successorSessionId: sid,
            actor: actor.principal, idempotencyKey: key, route: planned.route });
          activeQueueHostClaims.add(hostClaimId);
          try {
            const reply = await requestProviderJsonRpc({ ...planned.route, actor,
              request: { op: 'session.claimQueueAdmission', sessionId: sid, claimId: hostClaimId } });
            if (!reply.ok || reply.sessionId !== sid || reply.claimId !== hostClaimId) {
              throw new StateStoreError('task-switch-isolation-required', 'The successor Host did not claim a fresh turn boundary');
            }
            item = run();
            notifyActivation(item);
          } finally {
            let settled = false;
            try { settled = await settleQueueHostClaim(queue, hostClaimId); }
            finally { activeQueueHostClaims.delete(hostClaimId); }
            if (item && !settled) {
              throw new StateStoreError('queue-admission-pending', 'Host admission was committed; acknowledgement is pending');
            }
          }
        }
        if (replayClaimId && !hostClaimId) {
          if (activeQueueHostClaims.has(replayClaimId)) {
            throw new StateStoreError('queue-admission-pending', 'Host admission was committed; acknowledgement is pending');
          }
          activeQueueHostClaims.add(replayClaimId);
          try {
            if (!await settleQueueHostClaim(queue, replayClaimId)) {
              throw new StateStoreError('queue-admission-pending', 'Host admission was committed; acknowledgement is pending');
            }
          }
          finally { activeQueueHostClaims.delete(replayClaimId); }
        }
        return item;
      }
      case 'agents.queue.handoffToSuccessor': {
        const key = requireQueueRequestKey(params.idempotencyKey);
        const predecessor = session(params.fromSessionId);
        const target = session(params.toSessionId);
        assertQueueTargetOwner(predecessor.owner, target);
        if (params.operatorOverride === true && !admin) {
          throw new StateStoreError('forbidden', 'Dedicated assignment overrides require operator/admin authority');
        }
        let replayed = false;
        const result = queue.handoffToSuccessor({ ...args, idempotencyKey: key, machineId: target.machineId ?? null, sessionCreatedAt: target.createdAt,
          authorizeReplay: () => { replayed = true; }, verifyHandoff: items => {
          assertQueueAssignable(target);
          for (const item of items) assertQueueTargetOwner(item.owner, target);
          if (!items.length) return;
          const carriesActive = items.some(item => item.status === 'active');
          if (carriesActive) assertQueueCanExecute(target);
          else if (canReclaimSessionQueue(target)) {
            throw new StateStoreError('invalid-state', 'Cannot transfer queue work to a terminated session');
          }
          const toBinding = queueTaskBinding(store, target);
          const to = toBinding.current ?? (carriesActive ? null : toBinding.admitted);
          const fromBinding = queueTaskBinding(store, predecessor);
          const priorLease = to ? store.getThread(to) : null;
          const from = fromBinding.current ?? fromBinding.priorForumTask
            ?? (priorLease?.previousActiveSessionId === predecessor.sessionId ? to : null);
          if (!from || from !== to || fromBinding.admitted !== to || toBinding.admitted !== to) {
            throw new StateStoreError('task-switch-isolation-required', 'Queue handoff requires a verified same-Task successor; use next to switch Tasks');
          }
          if (items.some(item => item.status === 'active' && (item.threadId !== to
            || item.activeExecutionRevision == null || item.activeExecutionRevision !== toBinding.executionRevision))) {
            throw new StateStoreError('task-switch-isolation-required', 'Park or return active work from an unverified or stale Task execution revision');
          }
          if (carriesActive) {
            if (!isQueueSessionQuiescent(store, predecessor)) {
              throw new StateStoreError('task-switch-isolation-required', 'Confirm the predecessor stopped or suspended on its Host before transferring active work');
            }
            assertForumWorkerAuthority(target.sessionId);
          }
          assertQueueTransferAssignments(store, target, actor, admin, items, params.operatorOverride === true);
          store.trackSessionQueue(target.sessionId);
        } });
        if (!replayed && result.transferredCount) emitChange('agents.queue_handoff', {
          fromSessionId: params.fromSessionId, toSessionId: target.sessionId, transferredCount: result.transferredCount,
        }, scopes);
        return result;
      }
      case 'agents.queue.reclaimOrphaned': {
        const bound = store.getSession(params.sessionId);
        if (bound) {
          session(params.sessionId);
          if (!canReclaimSessionQueue(bound)) {
            throw new StateStoreError('invalid-state', 'Cannot reclaim a queue before session execution ends');
          }
        }
        const result = queue.reclaimOrphaned({ ...args,
          machineId: hasTrackedQueueIncarnation(bound) ? bound.machineId : null, sessionCreatedAt: bound?.createdAt,
          authorize: item => authorize(item, false),
          onReturnedScopes: returned => { for (const scope of returned) scopes.push(scope); } });
        queueReclaimComplete?.(params.sessionId);
        if (result.reclaimedCount) emitChange('agents.queue_reclaimed',
          { sessionId: params.sessionId, reclaimedCount: result.reclaimedCount }, scopes);
        return result;
      }
      default:
        throw new StateStoreError('unknown-op', `Unhandled agent queue operation: ${op}`);
    }
  }

  function requireStore() {
    if (!stateStore || stateStore.closed) {
      throw new StateStoreError('store-unavailable', 'Gateway central state store is unavailable');
    }
    return stateStore;
  }

  function assertMaintenanceWritable() {
    const store = requireStore();
    if (store.readOnly || store.standby) {
      throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing maintenance');
    }
    store.assertWritable?.();
  }

  const pressureLevels = ['normal', 'elevated', 'critical'];
  async function readQuotaPressureLevel() {
    const pressure = (await getQuotaPressureLevel?.()) ?? 'normal';
    if (!pressureLevels.includes(pressure)) {
      throw new StateStoreError('invalid-quota-pressure', 'Gateway returned an invalid quota pressure level');
    }
    let agendaPressure = 'normal';
    try {
      agendaPressure = getAgendaScheduler?.()?.getQuotaPressureLevel() ?? 'normal';
    } catch (error) {
      if (!['agenda-unavailable', 'unsupported-schema'].includes(error.code)) throw error;
    }
    return pressureLevels[Math.max(pressureLevels.indexOf(pressure), pressureLevels.indexOf(agendaPressure))];
  }

  async function runModeratorSweep(params, actor, assertAllowed = assertMaintenanceWritable) {
    assertAllowed();
    const coordinator = getModeratorCoordinator?.();
    if (!coordinator) throw new StateStoreError('not-found', 'Moderator coordinator is not configured on this Gateway Hub');
    const dist = getKnowledgeDistiller?.();
    const result = await coordinator.runAntiGraveyardSweep({
      ...params,
      actor,
      getQuotaPressureLevel: readQuotaPressureLevel,
      ...(dist ? {
        enqueueDistillationFn: job => {
          assertAllowed();
          return dist.enqueueDistillation(job);
        },
        listDistillationTopicKeysFn: () => dist.listTopicKeys?.(),
      } : {}),
      ...(typeof archiveSweepThreadFn === 'function' ? {
        archiveThreadFn: req => {
          assertAllowed();
          return archiveSweepThreadFn(req);
        },
      } : {}),
      ...(typeof emitPlanSweepCardFn === 'function' ? {
        emitPlanSweepCardFn: spec => {
          assertAllowed();
          return emitPlanSweepCardFn(spec);
        },
      } : {}),
    });
    if (result.stalledAutopilot?.length) {
      assertAllowed();
      for (const { threadId, executionStatus, stalledHours } of result.stalledAutopilot) {
        emitChange('moderator.thread-stalled', { threadId, executionStatus, stalledHours });
      }
    }
    return result;
  }

  async function processIdleDistillation({ quotaPressureLevel = 'normal', maxJobs } = {}, assertAllowed = assertMaintenanceWritable) {
    assertAllowed();
    const dist = getKnowledgeDistiller?.();
    if (!dist) throw new StateStoreError('not-found', 'Knowledge Distiller is not configured on this Gateway Hub');
    const requested = pressureLevels.indexOf(quotaPressureLevel);
    if (requested < 0) throw new StateStoreError('invalid-input', 'Invalid quotaPressureLevel');
    const authoritative = pressureLevels.indexOf(await readQuotaPressureLevel());
    assertAllowed();
    return dist.processIdleBatch({ maxJobs, quotaPressureLevel: pressureLevels[Math.max(authoritative, requested)], assertAllowed });
  }

  function buildObservatorySnapshot(filter = {}, actor = null, admin = false) {
    const store = requireStore();
    const providers = listLiveProviders(filter.machineId ? { machineId: filter.machineId } : {});
    const machines = store.listMachines(filter.machineId ? { machineId: filter.machineId } : {});
    const filteredMachines = machines.filter(m => !filter.machineId || m.machineId === filter.machineId)
      .map(machine => redactMachineVenuePolicy(store, machine, actor, statePolicy, admin));
    const hosts = store.listHosts(filter.machineId ? { machineId: filter.machineId } : {}).map(h => ({
      ...projectGuidanceForActor(h, actor, admin),
      liveProvider: Boolean(findHostProvider(h, h.service, providers)),
    }));
    const venueSources = store.listVenueSources(filter.machineId ? { machineId: filter.machineId } : {});
    const hiddenVenueIds = new Set();
    const venues = store.listVenues().filter(venue => {
      if (!canReadVenue(venue, actor, admin)) {
        hiddenVenueIds.add(venue.venueId);
        return false;
      }
      return !filter.machineId || venue.machineId === filter.machineId;
    });
    const repos = store.listAssets({ kind: 'repo', ...(filter.machineId ? { machineId: filter.machineId } : {}) });
    const worktrees = store.listAssets({ kind: 'worktree', ...(filter.machineId ? { machineId: filter.machineId } : {}) });
    const allAttachments = store.listAttachments({}).filter(attachment => !hiddenVenueIds.has(attachment.venueId));
    const sessions = store.listSessions(filter.machineId ? { machineId: filter.machineId } : {}).map(s => ({
      ...projectGuidanceForActor(s, actor, admin),
      attachments: allAttachments.filter(a => a.sessionId === s.sessionId && (a.status === 'pending' || a.status === 'attached')),
    }));
    const sessionIdSet = new Set(sessions.map(s => s.sessionId));
    const venueIdSet = new Set(venues.map(v => v.venueId));
    const attachments = filter.machineId
      ? allAttachments.filter(a => sessionIdSet.has(a.sessionId) || venueIdSet.has(a.venueId))
      : allAttachments;
    const allClaims = typeof store.listClaims === 'function' ? store.listClaims({}) : [];
    const claims = filter.machineId
      ? allClaims.filter(c => c.machineId === filter.machineId || sessionIdSet.has(c.sessionId))
      : allClaims;
    const custodyThreads = typeof store.listThreads === 'function' ? store.listThreads({}) : [];
    const forum = custodyThreads.some(thread => thread.metadata?.forumCustodyProjection === true) ? getForumStore?.() : null;
    const threads = custodyThreads.map(thread => {
      const live = thread.metadata?.forumCustodyProjection === true ? forum?.getThread(thread.threadId) : null;
      return live ? { ...thread, activeSessionId: live.activeSessionId, executionRevision: live.executionRevision } : thread;
    });

    return {
      protocol: GATEWAY_CONTROL_PROTOCOL,
      observedAt: new Date().toISOString(),
      summary: store.summary(),
      recovery: typeof getRecoveryState === 'function' ? getRecoveryState() : null,
      machines: filteredMachines,
      roles: providers,
      hosts,
      venueSources,
      venues,
      repos,
      worktrees,
      sessions,
      attachments,
      threads,
      claims,
    };
  }

  function venueProviderRoute(venue) {
    return {
      service: typeof venue.metadata?.service === 'string' ? venue.metadata.service : 'venue',
      role: typeof venue.metadata?.role === 'string' ? venue.metadata.role : 'provider',
      machineId: venue.machineId,
      ...(venue.metadata?.standaloneProvider === true ? { providerVenueId: venue.venueId } : {}),
    };
  }

  function listLiveVenueProviders(venue) {
    const { providerVenueId, ...route } = venueProviderRoute(venue);
    const providers = listLiveProviders?.(route) ?? [];
    return providerVenueId ? providers.filter(p => p.metadata?.venueId === providerVenueId) : providers;
  }

  async function callVenueProvider(venue, options, attachment = null) {
    if (attachment?.providerTarget === null) {
      return { ok: false, code: 'provider-not-found', message: 'No verified provider registration for this attachment' };
    }
    return requestProviderJsonRpc({ ...options, ...(attachment?.providerTarget ?? venueProviderRoute(venue)) });
  }

  function canAttemptVenueDetach(venue, attachment) {
    return attachment.providerTarget === undefined ? listLiveVenueProviders(venue).length > 0 : Boolean(attachment.providerTarget);
  }

  function requiresVenueRuntimeCleanup(attachment, venue) {
    return attachment.status === 'attached'
      || (attachment.status === 'pending' && (attachment.providerTarget !== undefined || venue?.state === 'draining'));
  }

  // Application-level JSON-RPC exchange over a Hub-initiated provider stream.
  // Used for Vault (`{ op: "status" }`), Host session creation (`{ op: "session.create", ... }`),
  // Host readiness (`{ op: "ping" }`), and Venue readiness/attachment (`{ op: "status" | "venue.attach" }`).
  async function requestProviderJsonRpc({
    service, role = null, machineId = null, registrationId = null, providerVenueId = null, providerHostId = null,
    providerInstanceId = null, providerGeneration = null, providerPrincipal = null,
    actor, request, timeoutMs = 3000, maxReplyBytes = 128 * 1024, sendUnderLock = null, beforeSend = null,
  }) {
    if (/^(?:host|session)\./u.test(request.op) && !providerHostId) {
      return { ok: false, code: 'invalid-input', message: 'Host RPC requires a Host ID selector', notSent: true };
    }
    if (typeof openHubStream !== 'function') {
      return { ok: false, code: 'probe-unavailable', message: 'Hub stream probing is unavailable', notSent: true };
    }
    let opened;
    try {
      opened = await openHubStream({ service, role, machineId, registrationId, providerVenueId, providerHostId,
        providerInstanceId, providerGeneration, providerPrincipal, actor, timeoutMs });
    } catch (err) {
      return { ok: false, code: err.code || 'stream-rejected', message: err.message, notSent: true };
    }
    if (!opened?.ok) {
      return { ok: false, code: opened?.code || 'stream-rejected', message: opened?.message || 'Provider rejected stream', notSent: true };
    }
    const hostTransfer = ['session.state.export', 'session.state.import'].includes(request.op);
    const pinnedRequest = hostTransfer || ['venue.detach', 'venue.executeMuxed', 'venue.readCustomizationResource',
      'session.claimQueueAdmission', 'session.finishQueueAdmission'].includes(request.op);
    const wrongIdentity = providerInstanceId
      ? opened.providerInstanceId !== providerInstanceId || opened.providerGeneration !== providerGeneration
        || opened.providerPrincipal !== providerPrincipal || opened.providerMachineId !== machineId
        || opened.providerRole !== role || (opened.providerVenueId ?? null) !== providerVenueId
      : registrationId && (opened.providerRegistrationId !== registrationId || (providerVenueId && opened.providerVenueId !== providerVenueId));
    if (pinnedRequest && wrongIdentity) {
      opened.stream.end(0, 'provider-mismatch');
      const message = hostTransfer ? 'The selected Host provider did not open the transfer stream'
        : `The original Venue provider did not open the ${request.op === 'venue.detach' ? 'cleanup' : 'requested'} stream`;
      return { ok: false, code: 'provider-mismatch',
        message, notSent: true };
    }
    const stableIdentity = opened.providerInstanceId && opened.providerPrincipal && Number.isSafeInteger(opened.providerGeneration);
    const attachmentProvider = request.op === 'venue.attach' && (stableIdentity || opened.providerRegistrationId) ? {
      service, role: opened.providerRole ?? role, machineId: opened.providerMachineId ?? machineId,
      providerVenueId: opened.providerVenueId ?? null,
      ...(stableIdentity ? {
        providerInstanceId: opened.providerInstanceId, providerGeneration: opened.providerGeneration,
        providerPrincipal: opened.providerPrincipal,
      } : { registrationId: opened.providerRegistrationId }),
    } : null;
    return new Promise(resolveRpc => {
      let settled = false;
      let sent = false;
      const chunks = [];
      let totalBytes = 0;
      const finish = val => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { opened.stream.end(0, 'rpc-done'); } catch {}
        resolveRpc({ ...val, notSent: !sent, ...(request.op === 'venue.attach' ? { attachmentProvider } : {}) });
      };
      const timer = setTimeout(() => {
        finish({ ok: false, code: 'rpc-timeout', message: `Provider "${service}" did not reply within ${timeoutMs}ms` });
      }, timeoutMs);
      timer.unref();

      const decodeAndFinish = rawBuf => {
        const nl = rawBuf.indexOf(0x0a);
        const lineBuf = nl !== -1 ? rawBuf.subarray(0, nl) : rawBuf;
        const text = lineBuf.toString('utf8').trim();
        if (!text) {
          finish({ ok: false, code: 'stream-closed', message: `Provider "${service}" closed stream without application reply` });
          return;
        }
        try {
          const parsed = JSON.parse(text);
          finish({
            ...parsed,
            ok: parsed?.ok === true,
            explicitRejection: parsed?.ok === false,
            closeRefused: request.op === 'session.close' && parsed?.ok === false
              && parsed.code !== 'close-failed' && parsed.code !== 'retirement-outcome-unconfirmed'
              && (parsed?.explicitRejection === true || parsed?.code === 'session-not-idle'),
            providerMachineId: opened.providerMachineId,
            providerRole: opened.providerRole,
            providerGeneration: opened.providerGeneration,
          });
        } catch {
          finish({ ok: false, code: 'invalid-reply', message: `Provider "${service}" returned non-JSON reply` });
        }
      };

      opened.stream.onData(chunk => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > maxReplyBytes) {
          finish({ ok: false, code: 'reply-too-large', message: `Provider "${service}" reply exceeded ${maxReplyBytes} bytes` });
          return;
        }
        chunks.push(buf);
        if (buf.includes(0x0a)) {
          decodeAndFinish(Buffer.concat(chunks));
        }
      });
      opened.stream.onClose(() => {
        if (!settled) {
          decodeAndFinish(chunks.length ? Buffer.concat(chunks) : Buffer.alloc(0));
        }
      });
      const send = () => {
        if (settled) return;
        const data = Buffer.from(`${JSON.stringify(request)}\n`, 'utf8');
        beforeSend?.(attachmentProvider);
        sent = true;
        opened.stream.write(data);
      };
      const onWriteError = err => {
        finish({ ok: false, code: err instanceof StateStoreError ? err.code : 'write-failed', message: err.message });
      };
      try {
        if (sendUnderLock) Promise.resolve(sendUnderLock(send)).catch(onWriteError);
        else send();
      } catch (err) {
        onWriteError(err);
      }
    });
  }

  async function requestVenueAttachment(store, attachment, { createdByCurrentAttempt, ...options }) {
    const ack = await requestProviderJsonRpc({
      ...options,
      beforeSend: provider => store.bindAttachmentProvider(attachment.attachmentId, attachment.leaseId, provider),
    });
    if (ack.ok !== true && ack.notSent === true) {
      if (createdByCurrentAttempt === true && attachment.providerTarget === undefined) {
        store.detachVenue({
          attachmentId: attachment.attachmentId, leaseId: attachment.leaseId,
          reason: 'attach-not-sent', cleanupConfirmed: true,
        }, { cancelUnsent: true });
      } else {
        try { store.transitionVenueState(attachment.venueId, { state: 'draining' }); } catch {}
      }
      throw new StateStoreError(ack.code ?? 'venue-attach-not-sent',
        `Attachment request for Venue "${attachment.venueId}" was not sent: ${ack.message || 'provider unavailable'}`);
    }
    return ack;
  }

  function venueAttachmentRoute(venue, attachment) {
    if (attachment.providerTarget !== undefined) return attachment.providerTarget;
    const { machineId, venueId } = venue;
    const { service, role } = venueProviderRoute(venue);
    const providers = listLiveVenueProviders(venue).filter(p =>
      !p.metadata?.venueId || p.metadata.venueId === venueId);
    const provider = providers.sort((a, b) =>
      Number(Boolean(b.metadata?.venueId)) - Number(Boolean(a.metadata?.venueId))
      || (b.generation ?? 0) - (a.generation ?? 0)
      || (b.registeredAt ?? '').localeCompare(a.registeredAt ?? ''))[0];
    return provider ? { service, role, machineId,
      registrationId: provider.registrationId ?? null, providerVenueId: provider.metadata?.venueId ?? null } : null;
  }

  async function cleanupProviderAttachment(store, reserved, provider, actor, reason) {
    const cleanup = provider && await requestProviderJsonRpc({
      ...provider, actor,
      request: { op: 'venue.detach', sessionId: reserved.sessionId, venueId: reserved.venueId, leaseId: reserved.leaseId },
      timeoutMs: 2000,
    }).catch(() => null);
    try {
      if (cleanup?.ok === true) {
        store.detachVenue({ attachmentId: reserved.attachmentId, leaseId: reserved.leaseId, reason, cleanupConfirmed: true });
        return true;
      }
      store.transitionVenueState(reserved.venueId, { state: 'draining' });
    } catch {}
    return false;
  }

  async function confirmProviderAttachment(store, reserved, provider, { actor, venue, ack, beforeConfirm }) {
    try {
      const projection = confirmedVenueProjection(ack, venue, reserved.prefix);
      beforeConfirm?.(projection);
      return store.confirmAttachment(reserved.attachmentId, projection);
    } catch (confirmErr) {
      const cleaned = await cleanupProviderAttachment(store, reserved, provider, actor, 'attach-confirmation-failed');
      if (!cleaned && confirmErr.code === 'venue-projection-conflict') {
        throw new StateStoreError('venue-attach-uncertain', `${confirmErr.message}; runtime detach was not confirmed`);
      }
      throw confirmErr;
    }
  }

  // Resolves a session's owning Host for chat operations after machine and ownership checks.
  function resolveChatHost(store, sid, actor, admin, reloadScope = null) {
    const sess = store.getSession(sid);
    if (!sess) throw new StateStoreError('not-found', `Session not found: ${sid}`);
    assertMachineAuthorized(sess.machineId, actor, admin);
    if (!hasReloadSessionAuthority(reloadScope, sess)) assertOwnedOrAdmin(sess, actor, admin, `session "${sid}"`);
    const hostId = typeof sess.metadata?.hostId === 'string' ? sess.metadata.hostId.trim() : '';
    const hostRec = hostId ? store.getHost(hostId) : null;
    if (!hostRec) throw new StateStoreError('host-unavailable', `AHP Host for session "${sid}" is not registered`);
    const hostControlService = typeof hostRec.metadata?.controlService === 'string' && hostRec.metadata.controlService.trim()
      ? hostRec.metadata.controlService.trim()
      : hostRec.service;
    return { sess, hostRec, hostControlService };
  }

  function controlServiceForHost(host) {
    return typeof host.metadata?.controlService === 'string' && host.metadata.controlService.trim()
      ? host.metadata.controlService.trim() : host.service;
  }

  function hostRpcRoute(host, service = controlServiceForHost(host)) {
    return { service, role: host.role, machineId: host.machineId, ...hostProviderSelector(host) };
  }

  function findHostProvider(host, service = controlServiceForHost(host),
    providers = listLiveProviders?.({ service, role: host.role, machineId: host.machineId }) ?? []) {
    const candidates = providers.filter(provider =>
      (!provider.service || provider.service === service) && (!provider.role || provider.role === host.role)
      && (!provider.machineId || provider.machineId === host.machineId))
      .sort((a, b) => b.generation - a.generation || String(b.registeredAt).localeCompare(String(a.registeredAt)));
    return selectHostProvider(candidates, host.hostId, () => requireStore().listHosts({ machineId: host.machineId })
      .filter(record => record.role === host.role
        && (record.service === service || (typeof record.metadata?.controlService === 'string' && record.metadata.controlService.trim() === service))),
    // An unlabelled legacy route hint is not binding evidence; the Host-scoped Hub open verifies it.
    (record, provider) => (!provider.metadata?.hostId && provider.principal === undefined) || isAuthorizedHostProvider(record, provider));
  }

  const activeDispatches = new Set();
  const shutdownController = new AbortController();
  let controlDraining = false;

  async function dispatch(request, actor, authority = null, assertAgendaWriter = null, heldSessionOverride = null) {
    if (controlDraining) {
      return {
        ok: false,
        id: request?.id ?? null,
        op: request?.op ?? null,
        code: 'server-closing',
        message: 'Gateway control plane is shutting down',
      };
    }
    const op = request?.op;
    const heldSessionId = heldSessionOverride ?? (typeof authority === 'string' ? authority : authority?.heldSessionId ?? null);
    const routineRequest = typeof op === 'string' && (op.startsWith('routines.') || op.startsWith('inbox.'));
    if (routineRequest && routinesDraining) {
      return { ok: false, id: request.id ?? null, op, code: 'hub-shutdown', message: 'Gateway is shutting down' };
    }
    const signal = authority?.signal ? AbortSignal.any([authority.signal, shutdownController.signal]) : shutdownController.signal;
    const runDispatch = () => {
      const invoke = () => dispatchRequest(request, actor, null, heldSessionId, authority, assertAgendaWriter, signal);
      return typeof op === 'string' && op.startsWith('prs.')
        ? runWithForgeRequestContext({ actor, signal }, invoke)
        : invoke();
    };
    const run = routineRequest ? trackRoutineOperation(runDispatch) : runDispatch();
    activeDispatches.add(run);
    try {
      return await run;
    } finally {
      activeDispatches.delete(run);
    }
  }

  async function drain({ timeoutMs = 5000 } = {}) {
    controlDraining = true;
    const deadline = Date.now() + Math.max(50, Number(timeoutMs || 5000));
    while (activeDispatches.size > 0) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        try { shutdownController.abort(new Error('Gateway control plane drain timed out')); } catch {}
        break;
      }
      let timer;
      const timeoutPromise = new Promise(resolve => {
        timer = setTimeout(resolve, remaining);
        timer.unref();
      });
      await Promise.race([Promise.allSettled([...activeDispatches]), timeoutPromise]);
      clearTimeout(timer);
    }
    // Cancellation is not settlement. Keep writer ownership until outstanding dispatches exit.
    await Promise.allSettled([...activeDispatches]);
  }

  function dispatchInternal(request, actor, heldSessionId = null) {
    return dispatchRequest(request, actor, null, heldSessionId);
  }

  function isAuthenticatedHostProvider(host, actor, generation, queueAdmissionInstanceId) {
    return actor.machineId === host.machineId && isAuthenticatedProviderPrincipal?.({
      hostId: host.hostId, service: host.service, role: host.role, machineId: host.machineId,
      principal: actor.principal, connectionId: actor.connectionId, generation, queueAdmissionInstanceId,
    });
  }

  function isAuthenticatedCurrentHost(host, session, actor, generation, queueAdmissionInstanceId) {
    return session.metadata?.hostId === host.hostId && session.machineId === host.machineId
      && isAuthenticatedHostProvider(host, actor, generation, queueAdmissionInstanceId);
  }

  function authorizedMuxSession(store, params, actor, admin) {
    const session = typeof params.sessionId === 'string' && store.getSession(params.sessionId);
    if (!session) throw new StateStoreError('not-found', 'Session not found');
    const host = typeof params.hostId === 'string' && store.getHost(params.hostId);
    if (!host || !venueProjectionOptions(host).projectionMode || session.metadata?.hostId !== host.hostId
      || host.machineId !== session.machineId || actor.machineId !== host.machineId) {
      throw new StateStoreError('forbidden', 'Muxed Venue calls must come from the current Host of the session');
    }
    assertMachineAuthorized(session.machineId, actor, admin);
    assertOwnedOrAdmin(host, actor, admin, 'Host');
    const authenticatedHost = isAuthenticatedCurrentHost(host, session, actor);
    if (!authenticatedHost) assertOwnedOrAdmin(session, actor, admin, 'session');
    assertForumWorkerAuthority(session.sessionId);
    if (['closed', 'draining', 'suspended'].includes(session.status) || session.metadata?.hostClosePending === true
      || (session.metadata?.pendingMigrationTargetHostId && session.metadata.pendingMigrationTargetHostId !== host.hostId)) {
      throw new StateStoreError('conflict', 'Session is not accepting Venue tool calls');
    }
    return { session, host, authenticatedHost };
  }

  function hasOperatorAttachmentAuthority(authenticatedHost, session, attachment, venue) {
    return authenticatedHost && Boolean(session.owner) && attachment.owner === session.owner && (!venue.owner || venue.owner === session.owner)
      && !isHomeVenue(venue) && venue.lease?.sessionId === session.sessionId && venue.lease?.leaseId === attachment.leaseId;
  }

  function venueCapability(store, attachment, toolNamesByPrefix) {
    const venue = store.getVenue(attachment.venueId);
    const oldTools = (venue?.tools ?? []).map(name => name.startsWith(`${venue.prefix}_`)
      ? `${attachment.prefix}_${name.slice(venue.prefix.length + 1)}` : name);
    const fallbackTools = attachment.fallbackTools ?? oldTools;
    const platform = attachment.platform ?? venue?.platform ?? venue?.metadata?.platform ?? null;
    return {
      venue: attachment.prefix, venueId: attachment.venueId, machineId: venue?.machineId ?? null,
      platform: platform === 'windows' ? 'win32' : platform === 'macos' ? 'darwin' : platform,
      kind: venue?.kind ?? null, workspace: venue?.workspace ?? null,
      supportedTools: attachment.status === 'attached'
        ? [...(attachment.muxedTools ?? []), ...fallbackTools, ...(toolNamesByPrefix?.get(attachment.prefix) ?? [])] : [],
      fallbackTools, schemaDrift: attachment.schemaDrift ?? [],
      projectionMode: attachment.projectionMode ?? 'prefixed', status: attachment.status,
    };
  }

  function visibleAttachmentCatalog(store, sessionId, attachments = store.listAttachments({ sessionId, status: 'attached' })) {
    const direct = attachments.flatMap(att => att.projectedTools ?? (
      att.fallbackTools ?? store.getVenue(att.venueId)?.tools ?? []
    ).map(name => ({ name })));
    const aggregate = projectAhpNonCoreCatalog(attachments.filter(att => att.projectionClientId).map(att => ({
      ...att,
      tools: att.nonCoreTools ?? [],
      admitting: !['reconnecting', 'degraded', 'detached'].includes(att.connectivity?.health),
    })), [...CONTROL_TOOL_NAMES, ...direct.map(tool => tool.name)]);
    return {
      tools: [...direct, ...aggregate.tools],
      toolNamesByPrefix: aggregate.toolNamesByPrefix,
      customizations: attachments.filter(att => !att.projectionClientId)
        .toSorted((a, b) => a.attachmentId.localeCompare(b.attachmentId))
        .flatMap(att => att.customizations ?? []).concat(aggregate.customizations),
    };
  }

  const projectionBatches = new Set();
  function notifyVenueProjection(store, sessionId, actor) {
    if (projectionBatches.has(sessionId)) return;
    const session = store.getSession(sessionId);
    const host = session?.metadata?.hostId && store.getHost(session.metadata.hostId);
    if (!venueProjectionOptions(host).aggregateVenueProjection || !host.metadata.controlService) return;
    const target = suspensionHost(store, session);
    if (!target) return;
    void requestProviderJsonRpc({
      ...hostRpcRoute(host),
      registrationId: target.registrationId, actor, request: { op: 'session.refreshVenueProjection', sessionId, hostId: host.hostId },
    }).catch(() => {});
  }

  function validateVenueProjection(store, attachment, projection) {
    projection = normalizeVenueProjection(projection);
    const candidate = { ...attachment, ...projection };
    const active = store.listAttachments({ sessionId: attachment.sessionId, status: 'attached' })
      .filter(att => att.attachmentId !== attachment.attachmentId);
    const aggregate = Boolean(candidate.projectionClientId || active.some(att => att.projectionClientId));
    if (aggregate) {
      try {
        visibleAttachmentCatalog(store, attachment.sessionId, [...active, candidate]);
      } catch (err) {
        throw new StateStoreError('venue-projection-conflict', err.message);
      }
    }
    return aggregate;
  }

  async function confirmVenueProjection(store, reserved, { actor, venue, ack, beforeConfirm }) {
    let notify = false;
    const confirmed = await confirmProviderAttachment(store, reserved, ack.attachmentProvider, {
      actor, venue, ack,
      beforeConfirm(projection) {
        beforeConfirm?.();
        notify = validateVenueProjection(store, reserved, projection);
      },
    });
    if (notify) notifyVenueProjection(store, confirmed.sessionId, actor);
    return confirmed;
  }

  function confirmedVenueProjection(ack, venue, prefix) {
    return ack.projectionMode ? ack : {
      projectionMode: 'prefixed',
      fallbackTools: Array.isArray(ack.tools) ? ack.tools
        : (venue.tools ?? []).map(name => `${prefix}_${name.startsWith(`${venue.prefix}_`) ? name.slice(venue.prefix.length + 1) : name}`),
    };
  }

  async function closeHostSession(session, actor, { required = false, idleOnly = false, admin = false, targetHostId = null, retirementId = null } = {}) {
    const hostId = targetHostId || (typeof session.metadata?.hostId === 'string' ? session.metadata.hostId.trim() : '');
    if (!hostId) {
      if (idleOnly && session.provider === 'ahp') throw new StateStoreError('host-close-failed', 'No AHP Host is registered for this session', { explicitRejection: true });
      return null;
    }
    const host = stateStore.getHost(hostId);
    if (!host) {
      if (required) throw new StateStoreError(targetHostId ? 'host-unreachable' : 'host-close-failed', `AHP Host "${hostId}" is not registered`, { explicitRejection: true });
      return;
    }
    if (actor !== retirementActor) {
      try {
        assertMachineAuthorized(host.machineId, actor, admin);
        assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
      } catch (err) {
        throw new StateStoreError(err.code || 'forbidden', err.message, { explicitRejection: true });
      }
    }
    const resolveTarget = current => suspensionHost(stateStore, {
      ...current, machineId: host.machineId, metadata: { hostId },
    });
    const target = resolveTarget(session);
    if (!target && listLiveProviders && !findHostProvider(host)) {
      throw new StateStoreError('host-close-failed', `AHP Host "${hostId}" is offline`, { explicitRejection: true });
    }
    const ack = await requestSessionLifecycle(stateStore, session.sessionId, host, actor, 'session.close', 4000,
      target?.registrationId, {
        lifecycleGeneration: session.lifecycleGeneration,
        ...(idleOnly ? { idleOnly: true } : {}),
        ...(retirementId ? { retirementId } : {}),
      }).catch(err => ({ ok: false, message: err.message }));
    const quietConfirmed = !idleOnly || (ack.ahpIdle === true && ack.queuedTurns === 0);
    const retirementConfirmed = (!idleOnly && !retirementId) || (ack.closed === true && (!retirementId || ack.retirementId === retirementId));
    if (required && (!ack.ok || !quietConfirmed || !retirementConfirmed)) {
      const code = ack.code === 'session-not-idle' ? ack.code
        : targetHostId && ack.code !== 'close-failed' ? 'host-unreachable' : 'host-close-failed';
      throw new StateStoreError(code, `AHP Host "${hostId}" did not confirm close of session "${session.sessionId}": ${ack.message || 'no valid reply'}`, {
        explicitRejection: ack.notSent === true || ack.closeRefused === true,
      });
    }
    if (!ack.ok) return null;
    return {
      ack,
      stillCurrent() {
        const current = stateStore.getSession(session.sessionId);
        return current?.revision === session.revision && stateStore.getHost(hostId)?.revision === host.revision
          && resolveTarget(current)?.identity === target?.identity;
      },
    };
  }

  function validTerminalBoundary(session, b) {
    return isPlainObject(b) && Number.isSafeInteger(b.sourceGeneration) && b.sourceGeneration > 0
      && Number.isSafeInteger(b.terminalPosition) && b.terminalPosition >= 0
      && hasTerminalLogIdentity(b) && b.sourceId === session.sessionId;
  }

  function terminalBoundaryForClose(session, observed, requested) {
    const boundary = [observed, session.metadata?.terminalBoundary, requested].find(b => validTerminalBoundary(session, b));
    if (!boundary) return null;
    return {
      sourceGeneration: boundary.sourceGeneration,
      terminalPosition: boundary.terminalPosition,
      sourceId: boundary.sourceId,
      scopeKey: boundary.scopeKey,
      recordedAt: new Date().toISOString(),
    };
  }

  function getWorktreeDisposalClaims(store, venue) {
    const assetId = venue.metadata?.worktreeAssetId;
    return assetId ? store.listClaims({ resourceKind: 'worktree', resourceId: assetId })
      .filter(claim => claimVenueId(store, claim) === venue.venueId && isOpenClaim(claim)) : [];
  }

  function assertWorktreeDisposalCompatible(store, venue) {
    for (const claim of getWorktreeDisposalClaims(store, venue)) {
      store.assertWorktreeClaimDisposalCompatible(claim.claimId);
    }
  }

  function recordWorktreeDisposal(venue, disposal) {
    if (!disposal || (disposal.disposed !== true && !['dirty', 'ahead', 'unknown'].includes(disposal.dirtyState))) return;
    const store = stateStore;
    const current = store.getVenue(venue.venueId);
    const assetId = current.metadata?.worktreeAssetId;
    if (!assetId) return;
    for (const claim of getWorktreeDisposalClaims(store, current)) {
      store.recordWorktreeClaimDisposal(claim.claimId, disposal);
    }
    if (disposal.disposed === true) {
      const asset = store.getAsset(assetId);
      if (asset) store.upsertAsset({ ...asset, status: 'archived', headSha: disposal.headSha || asset.headSha });
      store.upsertVenue({
        ...current,
        state: 'draining',
        metadata: { ...current.metadata, disposedClean: true },
      });
    }
  }

  function allocatorWorktreeIdentity(venue) {
    return {
      workspace: venue.workspace,
      sourceId: venue.sourceId,
      repo: venue.metadata?.repo,
      branch: venue.metadata?.branch,
      repoAnchor: venue.metadata?.repoAnchor,
      intendedUpstreamRef: venue.metadata?.intendedUpstreamRef,
    };
  }

  function claimVenueId(store, claim) {
    return claim?.venueId || (claim?.resourceKind === 'worktree' ? store.getAsset(claim.resourceId)?.metadata?.venueId : null) || null;
  }

  function isStandaloneClaim(claim) {
    return !claim.forumThreadId && (claim.ownerKind === 'session' || !claim.threadId);
  }

  function isReservedForgeClaim(claim) {
    return isForgePrClaimResourceId(claim?.resourceId) || claim?.forgeManagedPr === true
      || Object.hasOwn(claim?.metadata ?? {}, 'forgeManagedPr');
  }

  function assertUnreservedClaim(claim) {
    if (isReservedForgeClaim(claim)) {
      throw new StateStoreError('forbidden', 'Manage Forge PR claims through prs.open or prs.update');
    }
  }

  function isOpenClaim(claim) {
    return claim.status === 'active' || claim.status === 'requires-settlement';
  }

  function pendingIdleRetirement(session) {
    const intent = session?.metadata?.idleRetirement;
    return session?.status === 'draining' && intent && typeof intent.id === 'string'
      && ['active', 'idle', 'starting', 'suspended'].includes(intent.priorStatus)
      && typeof intent.idleOnly === 'boolean' ? intent : null;
  }

  function authorizeHandbackSession(store, sessionId, actor, admin) {
    if (typeof sessionId !== 'string' || !sessionId) throw new StateStoreError('invalid-input', 'Writing a handback requires sessionId');
    const session = store.getSession(sessionId);
    if (!session) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    assertMachineAuthorized(session.machineId, actor, admin);
    assertOwnedOrAdmin(session, actor, admin, `session "${sessionId}"`);
  }

  function listSessionCustody(store, sessionId, retiringForumThreadId = null) {
    const claims = new Map(store.listClaims({ sessionId }).filter(isOpenClaim).map(claim => [claim.claimId, claim]));
    const threadIds = new Set(store.listThreads({ activeSessionId: sessionId }).map(thread => thread.threadId));
    if (retiringForumThreadId) threadIds.add(retiringForumThreadId);
    const forum = getForumStore?.();
    const binding = forum?.getWorkerBinding(sessionId);
    if (binding?.threadId && forum.getThread(binding.threadId)?.activeSessionId === sessionId) threadIds.add(binding.threadId);
    for (const threadId of threadIds) {
      for (const claim of store.listClaims({ threadId }).filter(isOpenClaim)) {
        if (!isStandaloneClaim(claim)) claims.set(claim.claimId, claim);
      }
    }
    return [...claims.values()];
  }

  function isRecoveryPaused(store) {
    return store.autonomyPaused || getRecoveryState?.()?.unattendedAutonomyPaused === true;
  }

  function sweepIdleSessions() {
    const store = stateStore;
    if (retirementStopped || !store || store.closed || store.readOnly || store.standby || isRecoveryPaused(store)) return Promise.resolve();
    if (retirementSweep) return retirementSweep;
    retirementSweep = (async () => {
      const candidates = store.listSessions({ provider: 'ahp' }).filter(s => s.metadata?.hostId
        && !s.metadata?.pendingMigrationTargetHostId
        && (pendingIdleRetirement(s) || s.status === 'active' || s.status === 'idle'
          || (s.status === 'suspended' && Date.parse(s.metadata.suspensionExpiresAt) <= Date.now())));
      candidates.sort((a, b) => a.sessionId.localeCompare(b.sessionId));
      const start = candidates.findIndex(s => retirementCursor === null || s.sessionId.localeCompare(retirementCursor) > 0);
      const batch = (start === -1 ? candidates : [...candidates.slice(start), ...candidates.slice(0, start)]).slice(0, 8);
      const outcomes = await Promise.allSettled(batch.map(async session => {
        if (store.closed || store.standby || sessionLifecycleLocks.has(session.sessionId)) return;
        const host = store.getHost(session.metadata.hostId);
        if (!host) return;
        if (!findHostProvider(host)) return;
        const params = { sessionId: session.sessionId, quietBoundary: { ahpIdle: true, queuedTurns: 0 } };
        if (!pendingIdleRetirement(session)) {
          const attachments = store.listAttachments({ sessionId: session.sessionId });
          const eligible = evaluateIdleSessionRetirement({ session, attachments, quietBoundary: params.quietBoundary });
          if (!eligible.eligible) return;
          if (eligible.reason !== 'suspension-ttl-expired') {
            const probe = await requestProviderJsonRpc({
              ...hostRpcRoute(host), actor: retirementActor,
              request: { op: 'session.quietBoundary', sessionId: session.sessionId }, timeoutMs: 2000,
            });
            if (!probe.ok || probe.ahpIdle !== true || probe.queuedTurns !== 0) return;
          }
        }
        if (!retirementStopped && !store.closed) {
          const result = await dispatch({ op: 'sessions.retireIdle', params }, retirementActor);
          if (!result.ok && !['standby-writer', 'host-close-failed', 'not-found'].includes(result.code)) {
            throw new StateStoreError(result.code, result.message);
          }
        }
      }));
      if (batch.length) retirementCursor = batch.at(-1).sessionId;
      const failed = outcomes.find(outcome => outcome.status === 'rejected');
      if (failed) throw failed.reason;
    })().finally(() => { retirementSweep = null; });
    return retirementSweep;
  }

  const agendaLifecycleAuthority = Symbol('agenda-lifecycle');
  const agendaContinuationAuthority = Symbol('agenda-continuation');
  const agendaSuspensionAuthority = Symbol('agenda-suspension');
  const agendaReviewRetirementAuthority = Symbol('agenda-review-retirement');
  const agendaRetirementAuthority = Symbol('agenda-retirement');
  const agendaRolloutAuthority = Symbol('agenda-rollout');

  function findAgendaAssignment(session) {
    try {
      const scheduler = getAgendaScheduler?.();
      if (scheduler) {
        const current = scheduler.getWorkerAssignment(session.sessionId);
        if (!session.agendaAssignmentId || current?.assignmentId === session.agendaAssignmentId
          || (current?.bindingPending && current.previousAssignmentId === session.agendaAssignmentId)) return current;
        if (!current && scheduler.hasCompletedAssignment(session.sessionId, session.agendaAssignmentId)) return null;
        throw new StateStoreError('agenda-assignment-unmatched', 'The durable session assignment does not match Agenda; restore or repair the Agenda store');
      }
      if (session.agendaAssignmentId) throw new StateStoreError('agenda-unavailable', 'Agenda is unavailable for this assigned session');
    } catch (error) {
      if (session.agendaAssignmentId || !['agenda-unavailable', 'unsupported-schema'].includes(error.code)) throw error;
    }
    return null;
  }

  function resolveAgendaThread(threadId) {
    return getForumStore?.()?.getThread(threadId);
  }

  function finishAgendaExecution(item, status, artifactRevision) {
    if (item.executionRevision == null) return;
    const finished = requireForumStore().finishAgendaExecution(item.threadId, item.executionRevision, item.workerId, status, artifactRevision);
    if (!finished && status === 'verified') {
      throw new StateStoreError('stale-revision', 'The Forum execution revision or worker no longer matches this Agenda assignment');
    }
  }

  function advanceSessionLifecycle(store, session, assertWriter) {
    assertWriter?.();
    const lifecycleGeneration = (session.lifecycleGeneration ?? 0) + 1;
    if (!Number.isSafeInteger(lifecycleGeneration)) throw new StateStoreError('conflict', 'Session lifecycle generation is exhausted');
    store.updateSessionStatus(session.sessionId, { status: session.status, lifecycleGeneration });
    return lifecycleGeneration;
  }

  function needsClaimSettlement(claim) {
    return claim.status === 'requires-settlement' || (claim.status === 'active' && ['dirty', 'ahead'].includes(claim.dirtyState));
  }

  function isSettlingClaims(store, session) {
    return session?.status === 'active' && session.settlementRecoveryActive === true
      && store.listClaims({ sessionId: session.sessionId }).some(needsClaimSettlement);
  }

  function routeOperatorAgendaAction(op, store, sid, actor, admin, params) {
    if (params.agendaAction !== true) return null;
    const session = store.getSession(sid);
    if (!session) return null;
    assertMachineAuthorized(session.machineId, actor, admin);
    assertOwnedOrAdmin(session, actor, admin, `session "${sid}"`);
    const assignment = findAgendaAssignment(session);
    if (!assignment) return null;
    if (!admin) throw new StateStoreError('forbidden', 'Agenda lifecycle controls require operator/admin authority');
    const sched = requireAgendaScheduler(store, true);
    return runOperatorAgendaAction(op, store, sched, assignment, session, sid, actor, admin, params);
  }

  async function runOperatorAgendaAction(op, store, sched, assignment, session, sid, actor, admin, params) {
    if (op === 'sessions.stop') {
      if (assignment.status === 'suspended' && assignment.operatorPaused && !assignment.transitioning && session.status === 'suspended') {
        return { session, resumable: true, deduplicated: true };
      }
      await sched.pauseWorker(sid, worker => stopAgendaWorker(store, actor, worker));
      return { session: store.getSession(sid), resumable: true };
    }
    if (op === 'sessions.resume') {
      if (params.targetHostId !== undefined || params.venueIds !== undefined || params.reattachVenues === false) {
        throw new StateStoreError('invalid-input', 'Agenda resume must use the assigned session and its original Venues');
      }
      if (assignment.status === 'running' && session.status === 'suspended' && session.retirementNeedsSettlement) {
        const reply = await dispatch({ op, params: {
          sessionId: sid, recoverForSettlement: true, ...(params.ttlSec ? { ttlSec: params.ttlSec } : {}),
        } }, actor);
        if (!reply.ok) throw new StateStoreError(reply.code, reply.message, reply.detail);
        return reply.result;
      }
      if (store.autonomyPaused || getRecoveryState?.()?.unattendedAutonomyPaused === true) {
        throw new StateStoreError('recovery-paused', 'Resume Gateway recovery before resuming an Agenda worker');
      }
      if (assignment.status === 'running' && !assignment.resumePending && !assignment.transitioning && session.status === 'active') {
        return { session, reattachErrors: [], deduplicated: true, alreadyActive: true };
      }
      await sched.resumeWorker(sid, agendaDispatchOptions(store, actor, admin, {
        availableWorkerIds: [sid], ttlSec: params.ttlSec,
      }));
      return { session: store.getSession(sid), reattachErrors: [] };
    }
    if (params.force === true || params.releaseCleanClaims === false) {
      throw new StateStoreError('invalid-input', 'Agenda closure releases clean claims only');
    }
    const completion = await sched.completeItem({
      itemId: assignment.itemId, status: 'canceled', operatorOverride: true,
      retireWorkerFn: worker => retireAgendaWorker(actor, worker, agendaRetirementAuthority),
      finishExecution: finishAgendaExecution,
    });
    return { session: store.getSession(sid), closed: true, agendaItem: completion.item };
  }

  function agendaWorker(store, sessionId) {
    if (typeof sessionId !== 'string' || !sessionId.trim()) return null;
    const session = store.getSession(sessionId.trim());
    if (!session) return null;
    const lineageId = session.agendaProvenance?.lineageId;
    const agentPrincipal = session.agendaProvenance?.agentPrincipal;
    return {
      workerId: session.sessionId,
      owner: typeof session.owner === 'string' ? session.owner : null,
      principal: typeof agentPrincipal === 'string' && agentPrincipal.trim() ? agentPrincipal.trim() : null,
      lineageId: typeof lineageId === 'string' && lineageId.trim() ? lineageId.trim() : null,
      status: session.status,
      machineId: session.machineId,
    };
  }

  function agendaAuthor(store, item) {
    if (!item.authorSessionId) return null;
    const session = store.getSession(item.authorSessionId);
    const fact = session?.agendaProvenance;
    if (!fact || fact.threadId !== item.threadId || typeof fact.prHeadSha !== 'string'
      || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u.test(fact.prHeadSha)) return null;
    const worker = agendaWorker(store, item.authorSessionId);
    if (!worker || (!worker.principal && !worker.lineageId)) return null;
    return {
      authoringLineageId: worker.lineageId, authoringPrincipal: worker.principal,
      authoringOwner: worker.owner, prHeadSha: fact.prHeadSha,
    };
  }

  async function stopAgendaWorker(store, actor, { workerId, reason, assertWriter }, authority = null) {
    if (!workerId || !store.getSession(workerId)) {
      throw new StateStoreError('not-found', `Agenda worker session not found: ${workerId}`);
    }
    const reply = await dispatch({
      op: 'sessions.stop', params: { sessionId: workerId, reason, requireHostConfirmation: true },
    }, actor, authority ?? agendaSuspensionAuthority, assertWriter);
    if (!reply.ok || reply.result?.hostSuspended !== true || reply.result.session?.status !== 'suspended') {
      throw new StateStoreError(reply.code || 'suspend-unconfirmed', reply.message || `Agenda worker "${workerId}" did not confirm suspension`);
    }
    return true;
  }

  async function retireAgendaWorker(actor, { workerId, reason, assertWriter }, authority = null) {
    const store = requireStore();
    const interrupting = ['agenda-canceled', 'agenda-superseded', 'agenda-parked'].includes(reason);
    if (interrupting && store.getSession(workerId)?.status !== 'closed') {
      await stopAgendaWorker(store, actor, { workerId, reason, assertWriter },
        authority === agendaLifecycleAuthority ? authority : agendaSuspensionAuthority);
    }
    const reply = await dispatch({
      op: 'sessions.close', params: { sessionId: workerId, reason, requireHostConfirmation: true },
    }, actor, authority, assertWriter);
    if (reply.code === 'requires-settlement' && store.getSession(workerId)?.status === 'suspended') {
      assertWriter?.();
      store.updateSessionStatus(workerId, { status: 'suspended', retirementNeedsSettlement: true });
    }
    if (!reply.ok || reply.result?.closed !== true || reply.result.session?.status !== 'closed') {
      throw new StateStoreError(reply.code || 'retirement-unconfirmed',
        reply.message || `Agenda worker "${workerId}" did not confirm retirement`);
    }
    return true;
  }

  function agendaDispatchOptions(store, actor, admin, params) {
    const ids = params.availableWorkerIds ?? params.availableWorkers ?? [];
    if (!Array.isArray(ids)) throw new StateStoreError('invalid-input', 'Available Agenda workers must be a list of session IDs');
    const resolveWorker = candidate => {
      const workerId = typeof candidate === 'string' ? candidate : candidate?.workerId;
      const worker = agendaWorker(store, workerId);
      if (!worker) return null;
      assertMachineAuthorized(worker.machineId, actor, admin);
      const session = store.getSession(worker.workerId);
      const hostId = typeof session.metadata?.hostId === 'string' ? session.metadata.hostId.trim() : null;
      const host = hostId ? store.getHost(hostId) : null;
      if (!host || host.machineId !== worker.machineId || host.status !== 'online') return null;
      if (!findHostProvider(host)) return null;
      return worker;
    };
    ids.forEach(resolveWorker);
    const forum = getForumStore?.();
    const steeringResume = item => ({
      cardId: item.steeringCardId, threadId: item.threadId, executionRevision: item.executionRevision, sessionId: item.workerId,
    });
    return {
      availableWorkers: ids,
      resolveWorker,
      ...(forum && { resolveThread: threadId => forum.getThread(threadId) }),
      canBindWorker: (item, workerId) => {
        const session = store.getSession(workerId);
        if (session?.agendaAssignmentId && session.agendaAssignmentId !== item.assignmentId) return false;
        const binding = forum?.getWorkerBinding(workerId);
        if (!binding) return session?.forumBound !== true;
        return binding.threadId === item.threadId && binding.executionRevision === item.executionRevision
          && binding.mode === item.mode && forum.getThread(item.threadId)?.activeSessionId === workerId;
      },
      ...(forum && {
        hasSteeringResume: item => forum.hasSteeringResume(steeringResume(item)),
        finishSteeringResume: item => {
          if (!forum.acknowledgeSteeringResume(item.steeringCardId) && !forum.hasSteeringResume(steeringResume(item))) {
            throw new StateStoreError('stale-revision', 'Forum Steering Card continuation is no longer current');
          }
        },
      }),
      bindWorker: bindAgendaWorker,
      resolveAuthor: item => agendaAuthor(store, item),
      suspendWorkerFn: worker => stopAgendaWorker(store, actor, worker),
      resumeWorkerFn: async ({ workerId, assertWriter }) => {
        const reply = await dispatch({
          op: 'sessions.resume', params: { sessionId: workerId, ...(params.ttlSec ? { ttlSec: params.ttlSec } : {}) },
        }, actor, agendaContinuationAuthority, assertWriter);
        if (!reply.ok || reply.result?.session?.status !== 'active' || reply.result.reattachErrors?.length
          || !Array.isArray(reply.result.attachments) || reply.result.attachments.some(att => att?.status !== 'attached')) {
          throw new StateStoreError(reply.code || 'resume-unconfirmed', reply.message || `Agenda worker "${workerId}" did not resume with its Venues`);
        }
        return true;
      },
    };
  }

  function bindAgendaWorker(workerId, agendaAssignmentId, item) {
    const store = requireStore();
    const session = store.getSession(workerId);
    if (!session || session.status === 'closed' || (session.agendaAssignmentId && session.agendaAssignmentId !== agendaAssignmentId
      && session.agendaAssignmentId !== item.previousAssignmentId)) {
      throw new StateStoreError('agenda-assignment-unmatched', 'Cannot bind this Agenda assignment to the current session');
    }
    const forum = item.executionRevision != null ? requireForumStore() : null;
    if (session.agendaAssignmentId !== agendaAssignmentId || (forum && !session.forumBound)) {
      store.updateSessionStatus(workerId, { status: session.status, agendaAssignmentId }, forum ? { forumBound: true } : undefined);
    }
    forum?.bindDispatchedWorker(item.threadId, item.executionRevision, workerId);
  }

  function requireAgendaScheduler(store, write = false) {
    if (write && (store.readOnly || store.standby)) {
      throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Agenda mutation');
    }
    const sched = getAgendaScheduler?.();
    if (!sched) throw new StateStoreError('not-found', 'Agenda scheduler is not configured on this Gateway Hub');
    if (write) {
      if (typeof store.captureWriterFence !== 'function') {
        throw new StateStoreError('writer-unavailable', 'Agenda mutations require a Gateway writer lease');
      }
      sched.configureWriterFence(store.captureWriterFence);
      sched.configureAutonomyPause?.(() => Boolean(store.autonomyPaused || getRecoveryState?.()?.unattendedAutonomyPaused));
    }
    return sched;
  }

  function requireForumStore() {
    const forum = getForumStore?.();
    const error = !forum && getForumStoreError();
    if (!forum) throw new StateStoreError(error?.code || 'not-found',
      error?.message || 'Forum store is not configured on this Gateway Hub');
    if (stateStore.withWriterLease) forum.bindWriterLease?.(stateStore.withWriterLease);
    return forum;
  }

  async function stopForumWorker({ sessionId, reason, cardId }, actor, heldSessionId = null) {
    const store = requireStore();
    const session = store.getSession(sessionId);
    const assignment = session && findAgendaAssignment(session);
    const req = { op: 'sessions.stop', params: { sessionId, reason, confirmHostSuspension: true } };
    let response;
    if (assignment?.status === 'running') {
      try {
        await requireAgendaScheduler(store, true).pauseWorker(sessionId, async worker => {
          response = await dispatch(req, actor, agendaSuspensionAuthority, worker.assertWriter, heldSessionId);
          return response.ok && response.result?.hostSuspended === true;
        }, { steeringCardId: cardId });
      } catch (error) {
        return { stopped: false, suspensionBinding: null, detail: response?.message || error.message };
      }
    } else {
      response = await dispatchInternal(req, actor, heldSessionId);
    }
    const stopped = response.ok === true && (response.result?.hostSuspended === true || (!cardId && response.result?.hostClosed === true));
    return {
      stopped,
      suspensionBinding: stopped ? response.result.suspensionBinding : null,
      detail: stopped ? null : (response.message || 'Worker suspension not confirmed by its Host'),
    };
  }

  // Confirmation is Hub-owned. A restart or a change to the session or Host invalidates it.
  const confirmedHostStops = new Map();
  function currentSuspensionBinding(store, session) {
    if (session?.status !== 'suspended') return null;
    const confirmed = confirmedHostStops.get(session.sessionId);
    return confirmed?.revision === session.revision && confirmed.identity === suspensionHost(store, session)?.identity
      ? confirmed.binding : null;
  }

  function isCardSuspensionCurrent(store, card) {
    return Boolean(card.suspensionBinding && card.suspensionBinding === currentSuspensionBinding(store, store.getSession(card.sessionId)));
  }

  const lifecycleCommands = new Map();
  const guidanceReloadAuthority = Symbol('guidance-reload');
  const guidanceReloadOutcomes = new Map();
  const maxGuidanceReloadOutcomes = 128;
  function hasReloadSessionAuthority(scope, session) {
    return scope?.delegated === true && scope.sessionId === session.sessionId && scope.sessionOwner === session.owner
      && scope.sessionHostId === session.metadata?.hostId;
  }

  async function requestSessionLifecycle(store, sessionId, host, actor, operation, timeoutMs, registrationId = null, options = {}) {
    const session = store.getSession(sessionId);
    if (!session) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    store.withWriterLease(check => check());
    const authorityToken = randomUUID();
    lifecycleCommands.set(authorityToken, {
      sessionId, sessionRevision: session.revision, hostId: host.hostId, hostRevision: host.revision, operation,
    });
    try {
      const provider = registrationId ? null : findHostProvider(host);
      if (!registrationId && listLiveProviders && !provider) return { ok: false, code: 'host-unreachable', message: 'No matching Host provider is registered', notSent: true };
      return await requestProviderJsonRpc({
        ...hostRpcRoute(host), registrationId: registrationId ?? provider?.registrationId, actor, timeoutMs,
        request: { op: operation, sessionId, authorityToken, ...options },
      });
    } finally {
      lifecycleCommands.delete(authorityToken);
    }
  }

  function closeTargetIds(session) {
    const persisted = session.pendingHostCloseIds;
    if (persisted?.length) return persisted;
    return [...new Set([session.metadata?.hostId, session.metadata?.pendingMigrationTargetHostId]
      .filter(id => typeof id === 'string' && id.trim()).map(id => id.trim()))];
  }

  async function closeSessionHosts(store, session, actor, admin, targetIds, {
    lifecycleGeneration, assertWriter, assignedReview = false, agenda = false,
  } = {}) {
    const confirmed = new Map();
    const errors = new Map();
    const hosts = targetIds.map(id => {
      const host = store.getHost(id);
      if (host) {
        const sameHost = id === session.metadata?.hostId && host.machineId === session.machineId;
        assertMachineAuthorized(host.machineId, actor, admin, { assignedReview: assignedReview && sameHost });
        if (!agenda || !sameHost) assertOwnedOrAdmin(host, actor, admin, `host "${id}"`);
      }
      return [id, host];
    });
    for (const [id, host] of hosts) {
      if (!host) {
        errors.set(id, { notSent: true, code: 'provider-not-found', message: `AHP Host "${id}" is not registered` });
        continue;
      }
      const target = suspensionHost(store, { ...session, machineId: host.machineId, metadata: { hostId: id } });
      if (!target && !agenda && !findHostProvider(host)) {
        errors.set(id, { notSent: true, code: 'provider-not-found', message: `AHP Host "${id}" is offline` });
        continue;
      }
      const route = target || hostRpcRoute(host);
      assertWriter?.();
      const sameHost = id === session.metadata?.hostId && host.machineId === session.machineId;
      const ack = await requestSessionLifecycle(store, session.sessionId, host, actor, 'session.close', 4000,
        target?.registrationId, { lifecycleGeneration, preserveState: agenda && sameHost });
      // Older Host providers may acknowledge close with an unqualified ok.
      if (ack.ok && ((target || agenda) ? ack.closed === true && (ack.sessionId === session.sessionId || (agenda && !target && ack.sessionId === undefined))
        : ack.closed !== false && (ack.sessionId === undefined || ack.sessionId === session.sessionId))) {
        confirmed.set(id, { ...route, ack, hostRevision: host.revision });
      }
      else errors.set(id, ack);
    }
    const current = store.getSession(session.sessionId);
    // Agenda revalidates the reviewer's provenance after retirement. A provenance-only
    // refresh does not invalidate the Host close acknowledgement for this execution.
    const sameAgendaExecution = agenda && assertWriter && session.forumBound === current?.forumBound
      && current?.lifecycleGeneration === lifecycleGeneration && current.agendaAssignmentId === session.agendaAssignmentId
      && current.status === session.status && current.machineId === session.machineId && current.owner === session.owner
      && current.metadata?.hostId === session.metadata?.hostId
      && current.metadata?.pendingMigrationTargetHostId === session.metadata?.pendingMigrationTargetHostId;
    if (current?.revision !== session.revision && !sameAgendaExecution) {
      throw new StateStoreError('conflict', 'Session changed while closing its Hosts; retry to confirm');
    }
    const remaining = targetIds.filter(id => {
      const target = confirmed.get(id);
      if (!target) return true;
      if (!target.identity) return store.getHost(id)?.revision !== target.hostRevision;
      return suspensionHost(store, {
        ...current, machineId: target.machineId, metadata: { hostId: id },
      })?.identity !== target.identity;
    });
    return { remaining, errors, confirmed };
  }

  function terminalLoggingHostId(session) {
    const host = session.metadata?.terminalLoggingHostId ?? (session.metadata?.migrationStateTransferred
      ? session.metadata?.pendingMigrationTargetHostId : session.metadata?.hostId);
    return typeof host === 'string' ? host.trim() : null;
  }

  function terminalBoundaryFromCloseOutcome(session, { confirmed, remaining }) {
    const hostId = terminalLoggingHostId(session);
    return remaining.includes(hostId) ? null : confirmed.get(hostId)?.ack.terminalBoundary;
  }

  function requireBridgeStopConfirmation(session) {
    if (!hasBridgeSatelliteBinding(session)) return false;
    if (!hasVerifiedBridgeStop(session)) {
      throw new StateStoreError('bridge-stop-unconfirmed', 'Stop the session on its Bridge satellite before closing it');
    }
    return true;
  }

  async function reconcileClosedHosts(store, session, actor, admin, requestedBoundary = null) {
    if (hasBridgeSatelliteBinding(session) && session.bridgeExecutionEndConfirmed !== true) return { session, hostClosed: false };
    const existingBoundary = session.metadata?.terminalBoundary;
    const settleConfirmedClose = confirmed => {
      reclaimSessionQueue(confirmed, actor.principal);
      const forumLease = closeForumLease(confirmed);
      const boundary = !validTerminalBoundary(confirmed, confirmed.metadata?.terminalBoundary) && validTerminalBoundary(confirmed, requestedBoundary)
        ? terminalBoundaryForClose(confirmed, null, requestedBoundary) : null;
      if (!forumLease && !boundary) return { session: confirmed, hostClosed: true };
      releaseForumRetirementLease(store, confirmed.sessionId, forumLease);
      const updated = store.updateSessionStatus(confirmed.sessionId, {
        status: 'closed',
        metadata: { hostCloseForumLease: null, ...(boundary ? { terminalBoundary: boundary } : {}) },
        expectedRevision: confirmed.revision,
      }, { hostClosed: true });
      return { session: updated, hostClosed: true };
    };
    if (!session.pendingHostCloseIds?.length
      && (session.hostClosedRevision === session.revision || session.executionEndConfirmed === true)) {
      return settleConfirmedClose(session);
    }
    const ids = closeTargetIds(session);
    if (!ids.length) {
      reclaimSessionQueue(session, actor.principal);
      return { session, hostClosed: canReclaimSessionQueue(session) };
    }
    const lifecycleGeneration = advanceSessionLifecycle(store, session);
    session = store.getSession(session.sessionId);
    const outcome = await closeSessionHosts(store, session, actor, admin, ids, { lifecycleGeneration });
    const { remaining } = outcome;
    const hostClosed = remaining.length === 0;
    const metadata = { ...session.metadata, terminalLoggingHostId: terminalLoggingHostId(session) };
    const observedBoundary = terminalBoundaryFromCloseOutcome(session, outcome);
    if (validTerminalBoundary(session, observedBoundary) || !validTerminalBoundary(session, existingBoundary)) {
      const boundary = terminalBoundaryForClose(session, observedBoundary, hostClosed ? requestedBoundary : null);
      if (boundary) metadata.terminalBoundary = boundary;
    }
    if (!remaining.includes(metadata.pendingMigrationTargetHostId)) {
      metadata.pendingMigrationTargetHostId = null;
      metadata.migrationStateTransferred = false;
      metadata.migrationTransferId = null;
    }
    const updated = store.updateSessionStatus(session.sessionId, {
      status: 'closed', metadata, expectedRevision: session.revision,
    }, { hostClosed, pendingHostCloseIds: remaining });
    return hostClosed ? settleConfirmedClose(updated) : { session: updated, hostClosed: false };
  }

  function suspensionHost(store, session) {
    const metadata = session.metadata ?? {};
    const hostId = Object.hasOwn(metadata, 'hostId') && typeof metadata.hostId === 'string' ? metadata.hostId.trim() : '';
    const host = hostId ? store.getHost(hostId) : null;
    if (!host || host.machineId !== session.machineId) return null;
    const route = hostRpcRoute(host);
    const provider = findHostProvider(host, route.service);
    if (!provider?.registrationId) return null;
    return {
      ...route,
      registrationId: provider.registrationId,
      identity: JSON.stringify([hostId, host.revision, provider.registrationId, provider.generation, session.generation]),
    };
  }

  function assertForumWorkerAuthority(sessionId, { resume = false } = {}) {
    const forum = getForumStore?.();
    const binding = forum?.getWorkerBinding(sessionId);
    const session = stateStore.getSession(sessionId);
    if (!binding || !binding.threadId) {
      if (session?.forumBound === true) {
        throw new StateStoreError('forum-unavailable', 'Forum worker binding cannot be verified; repair the Forum store before restoring authority');
      }
      return;
    }
    if (session?.agendaAssignmentId) {
      const assignment = findAgendaAssignment(session);
      if (!assignment || assignment.status !== 'running' || (!resume && (assignment.resumePending || assignment.transitioning))) {
        throw new StateStoreError('agenda-continuation-required', 'The Forum worker has no confirmed Agenda assignment');
      }
    }
    const thread = forum.getThread(binding.threadId);
    const allowed = resume ? ['queued', 'running'] : ['running'];
    if (!thread || binding.mode !== 'Autopilot' || thread.mode !== 'Autopilot'
      || thread.executionRevision !== binding.executionRevision || thread.activeSessionId !== sessionId
      || thread.quiescenceState !== 'active' || !allowed.includes(thread.executionStatus)) {
      throw new StateStoreError('forbidden', 'Session no longer has current writable Forum authority');
    }
    return thread;
  }

  function threadHoldsCustodyLease(store, threadId, sessionId) {
    const thread = store.getThread(threadId);
    if (thread?.metadata?.forumCustodyProjection === true) {
      const forum = getForumStore?.();
      return forum?.getWorkerBinding(sessionId)?.threadId === threadId
        && forum.getThread(threadId)?.activeSessionId === sessionId;
    }
    return thread?.activeSessionId === sessionId;
  }

  function resolveProvisioningCustodyThread(store, session) {
    const forumThread = assertForumWorkerAuthority(session.sessionId);
    if (!forumThread) return selectProvisioningThread(store, session);
    const existing = store.getThread(forumThread.threadId);
    if (existing && (existing.metadata?.forumCustodyProjection !== true || existing.owner !== forumThread.owner)) {
      if (existing.owner === forumThread.owner && (!existing.activeSessionId || existing.activeSessionId === session.sessionId)
        && existing.status !== 'archived') {
        return store.upsertThread({
          threadId: existing.threadId, expectedRevision: existing.revision, activeSessionId: null,
          metadata: { forumCustodyProjection: true },
        });
      }
      throw new StateStoreError('conflict', `Custody Thread "${forumThread.threadId}" conflicts with its Forum binding`);
    }
    // The Forum store owns the worker lease. This record gives custody operations a stable owner, not another lease.
    return existing || store.upsertThread({
      threadId: forumThread.threadId, owner: forumThread.owner, title: forumThread.metadata?.intakeId ? 'Forum intake task' : forumThread.title,
      metadata: { forumCustodyProjection: true },
    });
  }

  function forumRetirementLease(session) {
    const forum = session.forumBound ? requireForumStore() : getForumStore?.();
    return forum?.getRetirableWorkerLease(session.sessionId) ?? null;
  }

  function savedSuspendedVenues(session) {
    if (Array.isArray(session.metadata?.suspendedVenues)) {
      return session.metadata.suspendedVenues.filter(spec => typeof spec?.venueId === 'string');
    }
    return (Array.isArray(session.metadata?.suspendedVenueIds) ? session.metadata.suspendedVenueIds : [])
      .map(venueId => ({ venueId: String(venueId), prefix: null }));
  }

  function mergeSuspendedVenueDescriptors(store, descriptors) {
    const merged = new Map();
    const text = value => typeof value === 'string' ? value.trim() || null : null;
    for (const descriptor of descriptors) {
      if (!isPlainObject(descriptor)) continue;
      const patch = Object.fromEntries(Object.entries(descriptor).filter(([, value]) => value !== undefined));
      const claimId = text(patch.claimId);
      const venueId = text(patch.venueId) ?? (claimId ? claimVenueId(store, store.getClaim(claimId)) : null);
      const repoKey = text(patch.repoKey);
      if (!venueId && !claimId && !repoKey) continue;
      const ref = text(patch.ref) ?? text(patch.branch);
      const key = venueId || claimId || JSON.stringify([repoKey, ref, patch.machineId ?? null, patch.prefix ?? null]);
      const previous = merged.get(key);
      const venue = venueId ? store.getVenue(venueId) : null;
      const disposedClean = previous?.disposedClean === true || venue?.metadata?.disposedClean === true
        || patch.disposedClean === true || patch.kind === 'reprovision-clean';
      merged.set(key, {
        ...previous,
        ...patch,
        ...(patch.ref !== undefined || patch.branch !== undefined ? { ref } : {}),
        venueId,
        disposedClean,
        claimId: disposedClean ? null : claimId ?? previous?.claimId ?? null,
        intendedUpstreamRef: patch.intendedUpstreamRef ?? previous?.intendedUpstreamRef
          ?? venue?.metadata?.intendedUpstreamRef ?? null,
      });
    }
    return normalizeSuspendedVenueDescriptors([...merged.values()]);
  }

  function describeSuspendedVenues(store, session, savedVenues, claims, extraDescriptors = []) {
    const claimsByVenue = new Map();
    const venueSpecs = new Map(savedVenues.map(spec => [spec.venueId, spec]));
    for (const claim of claims) {
      const venueId = claimVenueId(store, claim);
      if (!venueId) continue;
      const prior = claimsByVenue.get(venueId);
      if (!prior || isStandaloneClaim(prior)) claimsByVenue.set(venueId, claim);
      if (!isStandaloneClaim(claim) && !venueSpecs.has(venueId)
        && threadHoldsCustodyLease(store, claim.threadId, session.sessionId)) venueSpecs.set(venueId, { venueId });
    }
    const rawDescriptors = [...venueSpecs.values()].map(spec => {
      const venue = store.getVenue(spec.venueId);
      const claim = claimsByVenue.get(spec.venueId);
      return Object.fromEntries(Object.entries({
        venueId: spec.venueId,
        prefix: spec.prefix || venue?.prefix || null,
        machineId: venue?.machineId || claim?.machineId || null,
        sourceId: venue?.sourceId || null,
        repoKey: (venue?.sourceId ? store.getVenueSource(venue.sourceId)?.metadata?.repoKey : null)
          || venue?.metadata?.repoKey || venue?.metadata?.repo || claim?.repo || null,
        ref: venue?.metadata?.branch || venue?.metadata?.ref || claim?.branch || null,
        intendedUpstreamRef: venue?.metadata?.intendedUpstreamRef ?? null,
        claimId: claim?.claimId || null,
        disposedClean: Boolean(venue?.metadata?.disposedClean),
      }).filter(([, value]) => value !== null));
    });
    return mergeSuspendedVenueDescriptors(store, [
      ...(Array.isArray(session.metadata?.suspendedVenueDescriptors) ? session.metadata.suspendedVenueDescriptors : []),
      ...rawDescriptors, ...extraDescriptors,
    ]);
  }

  function persistSuspendedVenueSpec(store, sessionId, attachment) {
    const session = store.getSession(sessionId);
    const saved = new Map(savedSuspendedVenues(session).map(spec => [spec.venueId, spec]));
    const { venueId, prefix } = attachment;
    if (saved.get(venueId)?.prefix !== prefix || !saved.has(venueId)) {
      saved.set(venueId, { ...saved.get(venueId), venueId, prefix });
      store.updateSessionStatus(sessionId, {
        status: session.status, expectedRevision: session.revision,
        metadata: { suspendedVenues: [...saved.values()], suspendedVenueIds: [...saved.keys()] },
      });
    }
    store.flush();
  }

  function closeForumLease(session) {
    return ['closed', 'draining'].includes(session.status) && Object.hasOwn(session.metadata ?? {}, 'hostCloseForumLease')
      ? session.metadata.hostCloseForumLease : forumRetirementLease(session);
  }

  function releaseForumRetirementLease(store, sessionId, lease) {
    if (!lease) return;
    requireForumStore().retireWorkerLease({
      ...lease, sessionId,
      hasOpenCustody: store.listClaims({ threadId: lease.threadId }).some(claim => isOpenClaim(claim) && !isStandaloneClaim(claim)),
    });
  }

  function withForumWorker(forum, thread, store, actor, admin, fn) {
    const sessionId = thread.activeSessionId;
    if (!sessionId) return fn(null);
    return withSessionLifecycleLock(sessionId, () => {
      if (forum.getThread(thread.threadId)?.activeSessionId !== sessionId) {
        throw new StateStoreError('conflict', 'Forum worker binding changed; retry against the current Thread');
      }
      const session = store.getSession(sessionId);
      if (!session) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
      assertMachineAuthorized(session.machineId, actor, admin);
      assertOwnedOrAdmin(session, actor, admin, `session "${sessionId}"`);
      return fn(sessionId);
    });
  }

  function requireIntakeStore() {
    const intake = getRoutingIntakeStore?.();
    if (intake) return intake;
    const error = getRoutingIntakeStoreError?.();
    throw new StateStoreError(error?.code ?? 'intake-unavailable', error?.message ?? 'Routing intake is not available on this Gateway');
  }

  function assertIntakeWritable(store) {
    if (store.readOnly || store.standby || isAuthorityRestricted?.()) {
      throw new StateStoreError('standby-writer', 'Refusing routing intake mutation without Gateway writer authority');
    }
    store.assertWritable?.();
  }

  function hasIntakeMachineScope(actor) {
    return Array.isArray(actor.allowedMachines) && actor.allowedMachines.length > 0 && !actor.allowedMachines.includes('*');
  }

  function intakeThreadIds(item) {
    return new Set([
      item.requirements?.targetThreadId, item.proposedRoute?.targetThreadId, item.finalRoute?.targetThreadId, item.resultRef?.threadId,
      ...(item.proposedRoute?.candidates ?? []).map(candidate => candidate.threadId),
      ...(item.finalRoute?.candidates ?? []).map(candidate => candidate.threadId),
    ].filter(Boolean));
  }

  function forumThreadPlacement(thread, store) {
    const activeMachine = thread.activeSessionId ? store.getSession(thread.activeSessionId)?.machineId : null;
    if (thread.activeSessionId && !activeMachine) return null;
    return [thread.machineId, thread.metadata?.machineId, activeMachine].filter(Boolean).map(machine => String(machine).trim().toLowerCase());
  }

  function forumThreadMachines(thread, store) {
    const placement = thread && forumThreadPlacement(thread, store);
    if (!placement) return null;
    const durable = Array.isArray(thread.metadata?.intakeMachineScope) ? thread.metadata.intakeMachineScope : [];
    return [...new Set([...placement, ...durable.map(machine => String(machine).trim().toLowerCase())].filter(Boolean))];
  }

  function assertForumThreadAccess(thread, store, actor, admin) {
    if (!thread) throw new StateStoreError('not-found', 'Forum thread not found');
    const machines = forumThreadMachines(thread, store);
    const restricted = hasIntakeMachineScope(actor);
    if (!machines && (!admin || restricted)) {
      throw new StateStoreError('forbidden', 'Cannot authorize the Forum worker’s machine scope');
    }
    for (const machineId of machines ?? []) assertMachineAuthorized(machineId, actor, admin);
    if (thread.owner !== actor.principal && (!admin || (restricted && !machines?.length))) {
      throw new StateStoreError('forbidden', 'This Forum thread is outside the caller’s scope');
    }
    return machines ?? [];
  }

  function canReadForumThread(thread, store, actor, admin) {
    try { assertForumThreadAccess(thread, store, actor, admin); return true; }
    catch (error) {
      if (error.code === 'forbidden' || error.code === 'not-found') return false;
      throw error;
    }
  }

  function assertIntakeAccess(item, actor, admin, store, { bind = false, threadScopes = new Map(), forum = getForumStore } = {}) {
    if (!item) throw new StateStoreError('not-found', 'Intake item not found');
    const restricted = hasIntakeMachineScope(actor);
    const machines = new Set([item.machineId, ...(item.machineScope ?? [])].filter(Boolean));
    for (const machineId of machines) assertMachineAuthorized(machineId, actor, admin);
    if (item.owner !== actor.principal && !admin) {
      throw new StateStoreError('forbidden', 'This intake item is outside the caller’s scope');
    }
    if (bind || !admin || restricted) {
      // Recheck live thread scopes for legacy items and for workers that moved after intake.
      for (const threadId of intakeThreadIds(item)) {
        if (!threadScopes.has(threadId)) {
          threadScopes.set(threadId, forumThreadMachines(forum?.()?.getThread(threadId), store));
        }
        const scope = threadScopes.get(threadId);
        if (!scope && (!admin || restricted)) {
          throw new StateStoreError('forbidden', 'Cannot authorize a referenced Forum thread');
        }
        for (const machineId of scope ?? []) {
          if (!machines.has(machineId)) assertMachineAuthorized(machineId, actor, admin);
          machines.add(machineId);
        }
      }
    }
    if (item.owner !== actor.principal && restricted && !machines.size) {
      throw new StateStoreError('forbidden', 'This intake item is outside the caller’s scope');
    }
    const target = item.requirements?.targetThreadId ?? item.proposedRoute?.targetThreadId ?? item.finalRoute?.targetThreadId ?? item.resultRef?.threadId;
    return { machineId: item.machineId ?? (target && machines.size === 1 ? [...machines][0] : null), machineScope: [...machines] };
  }

  function intakeReadScope(owner, actor, admin, store) {
    if (owner !== undefined && (typeof owner !== 'string' || !owner.trim() || owner.length > 256)) {
      throw new StateStoreError('invalid-input', 'owner must be a non-empty principal');
    }
    if (!admin && owner !== undefined && owner !== actor.principal) {
      throw new StateStoreError('forbidden', 'Only the owner can read these intake records');
    }
    const threadScopes = new Map();
    return {
      owner: admin ? owner : actor.principal,
      authorizeItem: item => {
        try {
          assertIntakeAccess(item, actor, admin, store, { threadScopes });
          return true;
        } catch (error) {
          if (error.code === 'forbidden') return false;
          throw error;
        }
      },
    };
  }

  function assertStewardRecord(record, actor, admin, { requireMachine = false, owner = record.owner } = {}) {
    if (requireMachine) assertQueueMachine(record.machineId, actor, admin);
    else assertMachineAuthorized(record.machineId, actor, admin);
    assertMachineAuthorized(record.metadata?.machineId, actor, admin);
    assertQueueOwner(owner, actor, admin);
  }

  function stewardAuthorization(store, forum, actor, admin) {
    const threadScopes = new Map();
    const session = id => id && store.getSession(id);
    const thread = id => id && (forum?.getThread(id) ?? store.getThread(id));
    const assertSessionMachines = record => {
      assertQueueMachine(record.machineId, actor, admin);
      assertMachineAuthorized(record.metadata?.machineId, actor, admin);
      for (const hostId of [record.metadata?.hostId, record.metadata?.pendingMigrationTargetHostId].filter(Boolean)) {
        const host = store.getHost(hostId);
        if (host) assertMachineAuthorized(host.machineId, actor, admin);
        else if (hasIntakeMachineScope(actor)) throw new StateStoreError('forbidden', 'Cannot authorize a session host');
      }
    };
    const assertSession = record => {
      assertSessionMachines(record);
      assertQueueOwner(record.owner, actor, admin);
    };
    const assertThread = record => {
      for (const source of [record, store.getThread(record.threadId)].filter(Boolean)) {
        assertStewardRecord(source, actor, admin);
        const worker = session(source.activeSessionId);
        const placement = worker || !source.activeSessionId ? source : { ...source, activeSessionId: null };
        const machines = assertForumThreadAccess(placement, store, actor, admin);
        if (!worker && source.activeSessionId && hasIntakeMachineScope(actor) && !machines.length) {
          throw new StateStoreError('forbidden', 'Cannot authorize a missing worker’s Task placement');
        }
        if (worker) assertSession(worker);
      }
    };
    function assertRecord(kind, record) {
      if (kind === 'session') return assertSession(record);
      if (kind === 'thread') return assertThread(record);
      if (kind === 'intake') {
        assertIntakeAccess(record, actor, admin, store, { bind: true, threadScopes, forum: () => forum });
        for (const id of intakeThreadIds(record)) {
          const task = thread(id);
          if (task) assertThread(task);
        }
        return;
      }
      if (kind === 'queue' || kind === 'claim') {
        const bound = session(record.sessionId);
        const task = kind === 'claim' && thread(record.forumThreadId ?? record.threadId);
        const sameBinding = kind === 'queue' ? matchesQueueIncarnation(bound, record) : Boolean(bound);
        const machineId = record.machineId ?? (sameBinding ? bound.machineId : null);
        const taskMachines = task ? forumThreadMachines(task, store) : null;
        if (taskMachines?.length) assertThread(task);
        assertStewardRecord({ ...record, machineId }, actor, admin, { requireMachine: !taskMachines?.length });
        if (kind === 'claim' && record.venueId) {
          const venue = store.getVenue(record.venueId);
          if (!venue) throw new StateStoreError('forbidden', 'Cannot authorize the claimed Venue');
          assertStewardRecord(venue, actor, admin, { requireMachine: true });
        }
        return;
      }
      if (kind === 'pr') {
        const claim = record.claim?.claimId && store.getClaim(record.claim.claimId);
        const task = thread(record.claim?.forumThreadId ?? record.threadId);
        const worker = session(record.claim?.ownerId ?? record.threadId);
        const custody = claim ?? task ?? worker;
        if (!custody) throw new StateStoreError('forbidden', 'Cannot authorize the pull request’s owning Task or session');
        assertStewardRecord(record, actor, admin, { owner: record.owner ?? custody.owner });
        if (claim) assertStewardRecord(claim, actor, admin);
        if (task) assertThread(task);
        else if (worker) assertSession(worker);
        return;
      }
      if (kind === 'agenda' || kind === 'steering') {
        const task = thread(record.threadId);
        if (!task) throw new StateStoreError('forbidden', 'Cannot authorize the owning Task');
        assertStewardRecord(record, actor, admin, { owner: record.owner ?? task.owner });
        for (const id of [record.sessionId, record.workerId, record.activeSessionId, record.workerSessionId].filter(Boolean)) {
          const worker = session(id);
          if (worker) assertSession(worker);
          else if (hasIntakeMachineScope(actor)) throw new StateStoreError('forbidden', 'Cannot authorize the Task worker');
        }
        return;
      }
      if (kind === 'routine') {
        for (const id of record.machineScope ?? []) assertMachineAuthorized(id, actor, admin);
        assertRoutineMachineScope(record, actor);
        assertOccurrenceMachineScope(store, record, actor);
        const worker = session(record.sessionId);
        const host = record.hostId && store.getHost(record.hostId);
        // A verified routine binding grants visibility into the occurrence, not the worker's session record.
        if (matchesStewardRoutineWorker(record, worker)) assertSessionMachines(worker);
        else if (worker) assertSession(worker);
        if (host) assertMachineAuthorized(host.machineId, actor, admin);
        assertStewardRecord(record, actor, admin);
        return;
      }
      if (kind === 'attachment') {
        const worker = session(record.sessionId);
        if (!worker) throw new StateStoreError('forbidden', 'Cannot authorize the attached session');
        assertStewardRecord(record, actor, admin, { owner: record.owner ?? worker.owner });
        assertSession(worker);
        return;
      }
      assertStewardRecord(record, actor, admin, { requireMachine: true });
    }
    return {
      assertSession, assertThread, assertRecord, thread,
      canRead(kind, record) {
        try { assertRecord(kind, record); return true; }
        catch (error) {
          if (error.code === 'forbidden' || error.code === 'not-found') return false;
          throw error;
        }
      },
    };
  }

  function assertStewardAuthority(store) {
    if (store.standby || store.readOnly) throw new StateStoreError('standby-writer', 'Fleet Steward requires the current Gateway writer');
  }

  function canAssignStewardReview(store, access, threadId, authorSessionId, targetSessionId) {
    if (!threadId || !authorSessionId || authorSessionId === targetSessionId) return false;
    const author = store.getSession(authorSessionId);
    if (!author || !hasSupportedAhpSchema(author) || !access.canRead('session', author)) return false;
    return isIndependentAgendaWorker(agendaWorker(store, targetSessionId), agendaAuthor(store, { threadId, authorSessionId }));
  }

  function stewardState(store, actor, admin, maxLoad) {
    return readStewardCompanions(companions => {
      for (const [companion, diagnostic] of [
        [companions.forumStore, getForumStoreError?.()],
        [companions.routingIntakeStore, getRoutingIntakeStoreError?.()],
      ]) {
        if (!companion && diagnostic) throw new StateStoreError(diagnostic.code, diagnostic.message);
      }
      return readAgentQueueStore(agentQueueStore => {
        const diagnostic = !agentQueueStore && getAgentQueueStoreError?.();
        if (diagnostic) throw new StateStoreError(diagnostic.code, diagnostic.message);
        const access = stewardAuthorization(store, companions.forumStore, actor, admin);
        return collectStewardState({ stateStore: store, ...companions, agentQueueStore, now: Date.now(), maxLoad,
          canRead: access.canRead, hasPendingQueueReclaim,
          canAssignReview: (...args) => canAssignStewardReview(store, access, ...args) });
      });
    });
  }

  async function applyStewardAssignment(store, params, actor, admin) {
    store.assertWritable();
    const target = queueSession(store, params.sessionId, actor, admin, { write: true });
    const idempotencyKey = requireQueueRequestKey(params.idempotencyKey);
    if (params.operatorOverride === true && !admin) throw new StateStoreError('forbidden', 'Dedicated assignment overrides require operator/admin authority');
    const forum = getForumStore?.();
    const forumError = !forum && getForumStoreError?.();
    if (forumError) throw new StateStoreError(forumError.code, forumError.message);
    const intakeStore = getRoutingIntakeStore?.();
    const intakeError = !intakeStore && getRoutingIntakeStoreError?.();
    if (intakeError) throw new StateStoreError(intakeError.code, intakeError.message);
    const access = stewardAuthorization(store, forum, actor, admin);
    access.assertSession(target);
    const agendaByTask = new Map();
    function assertWork(item) {
      if (item.machineId != null) assertMachineAuthorized(item.machineId, actor, admin);
      const bound = item.sessionId && store.getSession(item.sessionId);
      if (matchesQueueIncarnation(bound, item)) access.assertSession(bound);
      const task = access.thread(item.threadId);
      if (!task) throw new StateStoreError('not-found', 'Assignment Task not found');
      access.assertThread(task);
      assertQueueTargetOwner(task.owner, target);
      const requestIntake = item.intakeId && intakeStore?.getIntake(item.intakeId);
      const originId = task.externalOrigin?.intakeId;
      const originIntake = originId && intakeStore?.getIntake(originId);
      if (item.intakeId && !requestIntake || originId && !originIntake) {
        throw new StateStoreError('intake-unavailable', 'Cannot verify the Task’s linked intake requirements');
      }
      const linked = [...new Map([requestIntake, originIntake, ...(intakeStore?.listTaskIntakes(task.threadId) ?? [])]
        .filter(Boolean).map(intake => [intake.intakeId, intake])).values()];
      for (const intake of linked) {
        access.assertRecord('intake', intake);
        assertQueueTargetOwner(intake.owner, target);
        const linkedThread = intake.resultRef?.threadId ?? intake.finalRoute?.targetThreadId ?? intake.requirements?.targetThreadId;
        if (linkedThread && linkedThread !== task.threadId) throw new StateStoreError('invalid-input', 'Linked intake belongs to a different Task');
        if (['submitted', 'routing', 'awaiting_approval', 'dismissed', 'answered'].includes(intake.status)) {
          throw new StateStoreError('invalid-state', 'Linked intake has not approved a Task assignment');
        }
      }
      if (!agendaByTask.has(task.threadId)) {
        agendaByTask.set(task.threadId, readStewardCompanions(({ agendaScheduler }) => agendaScheduler?.listItems({ threadId: task.threadId }) ?? []));
      }
      const { effective, authors } = resolveStewardRequirements({
        thread: task, item: item.queueItemId ? item : undefined, intakes: linked,
        requirements: item.queueItemId ? undefined : item.requirements, priority: item.queueItemId ? undefined : item.priority,
        agendaItems: agendaByTask.get(task.threadId),
      });
      if (!authors.every(author => canAssignStewardReview(store, access, task.threadId, author, target.sessionId))) {
        throw new StateStoreError('forbidden', 'The target’s independence from the Task author could not be verified');
      }
      return { task, effective };
    }
    const authority = { authorizeWork: assertWork, assign: true, resolveWorkRequirements(item) {
      const { task, effective } = assertWork(item);
      if (hasPendingQueueReclaim(target.sessionId)) {
        throw new StateStoreError('queue-reclaim-pending', 'Old queue work must be returned before assigning this session');
      }
      readStewardCompanions(({ routinesStore }) => {
        const occurrences = routinesStore?.stewardOccurrences({ sessionId: target.sessionId }) ?? [];
        for (const occurrence of stewardRoutineBindings(occurrences, id => id === target.sessionId ? target : null)) {
          if (routinePreventsAssignment(occurrence, task.threadId)) {
            throw new StateStoreError('dedicated-agent-required', 'The target is dedicated to an unfinished routine occurrence');
          }
        }
      });
      if (missingStewardSpecialties(target.metadata?.stewardContext?.specialties, effective.requiredSpecialty).length) {
        throw new StateStoreError('specialty-required', 'The target does not meet the Task’s required specialties');
      }
      return { ...item.requirements, ...effective };
    } };
    if (params.queueItemId !== undefined) {
      if (params.threadId !== undefined || params.intakeId !== undefined || params.requirements !== undefined
        || params.title !== undefined || params.priority !== undefined) {
        throw new StateStoreError('invalid-input', 'Reassignment uses the existing queue item’s Task, title and requirements');
      }
      if (!Number.isSafeInteger(params.expectedRevision) || params.expectedRevision < 1) {
        throw new StateStoreError('invalid-input', 'Queue reassignment requires a positive expectedRevision');
      }
      return stewardQueueItem(await runQueueOperation('agents.queue.reassign', store, {
        queueItemId: params.queueItemId, toSessionId: target.sessionId, expectedRevision: params.expectedRevision,
        assignmentMode: params.assignmentMode, operatorOverride: params.operatorOverride, reason: params.reason,
        machineId: params.machineId, idempotencyKey,
      }, actor, admin, authority));
    }
    const explicit = params.intakeId && intakeStore?.getIntake(params.intakeId);
    const threadId = params.threadId ?? explicit?.resultRef?.threadId ?? explicit?.finalRoute?.targetThreadId;
    const { task } = assertWork({ ...params, threadId });
    return stewardQueueItem(await runQueueOperation('agents.queue.enqueue', store, {
      sessionId: target.sessionId, threadId, intakeId: params.intakeId, title: params.title ?? task.title,
      assignmentMode: params.assignmentMode, requirements: params.requirements, operatorOverride: params.operatorOverride,
      priority: params.priority, machineId: params.machineId, reason: params.reason, idempotencyKey,
    }, actor, admin, authority));
  }

  function intakeEventVisibility(item, store) {
    const threadScopes = new Map();
    return actor => {
      assertIntakeAccess(item, actor, authorizeControlRequest({ op: 'intake.get', actor }).admin, store, { threadScopes });
      return true;
    };
  }

  function emitIntakeChange(type, item, store) {
    emitChange(type, { intakeId: item.intakeId, status: item.status, revision: item.revision,
      ...(item.pendingQuiescence ? { pendingQuiescence: true } : {}) }, intakeEventVisibility(item, store));
  }

  function assertIntakeThreadAccess(thread, { owner, machineId }, store, actor, admin) {
    const machines = assertForumThreadAccess(thread, store, actor, admin);
    if (machineId && (forumThreadPlacement(thread, store) ?? []).some(machine => machine !== machineId.toLowerCase())) {
      throw new StateStoreError('forbidden', 'The target Forum thread is outside the intake machine scope');
    }
    if (thread.owner !== owner) {
      throw new StateStoreError('forbidden', 'The intake owner cannot submit input to this Forum thread');
    }
    return machines;
  }

  function forumIntakeScope({ owner, machineId, machineScope }) {
    return { owner, machineId, machineScope: [...new Set([machineId, ...(machineScope ?? [])].filter(Boolean))].sort() };
  }

  function assertIntakeDeliveryScope(thread, item, store, actor, admin) {
    const machines = assertIntakeThreadAccess(thread, item, store, actor, admin);
    const scope = forumIntakeScope(item);
    if (scope.machineScope.some(machine => !machines.includes(machine))) {
      throw new StateStoreError('forbidden', 'The target Forum thread does not cover the full intake machine scope');
    }
    return scope;
  }

  async function dispatchIntakeRoute(intake, item, forum, store, actor, admin) {
    if (!['approved', 'overridden', 'auto_routed'].includes(item.status)) return item;
    assertIntakeWritable(store);
    const route = item.finalRoute;
    if (route.routeKind === 'instant_answer') {
      return item.resultRef?.answerText ? intake.markDispatched({
        intakeId: item.intakeId, expectedRevision: item.revision, status: 'answered', resultRef: item.resultRef,
      }) : item;
    }
    if (!forum) return item;
    if (store.withWriterLease) forum.bindWriterLease?.(store.withWriterLease);

    // The Forum write may succeed before the intake result is recorded. Reuse its
    // key and principal on retry, even after a Gateway restart.
    const idempotencyKey = `routing:${item.intakeId}`;
    let resultRef;
    let pendingQuiescence = false;
    if (route.routeKind === 'new_task') {
      const thread = forum.createThread({
        title: item.title ?? (item.message.split(/\r?\n/u, 1)[0].slice(0, 256).trim() || 'New intake task'),
        owner: item.owner, actor: item.owner, mode: route.proposedMode, initialBody: item.message,
        externalOrigin: { source: item.sourceKind, intakeId: item.intakeId },
        metadata: { ...(item.machineId ? { machineId: item.machineId } : {}), intakeId: item.intakeId,
          intakeMachineScope: forumIntakeScope(item).machineScope,
          assignmentMode: route.proposedAssignmentMode, priority: route.proposedPriority },
        idempotencyKey,
      });
      resultRef = { threadId: thread.threadId };
    } else {
      const target = forum.getThread(route.targetThreadId);
      assertIntakeThreadAccess(target, item, store, actor, admin);
      const post = held => {
        const intakeScope = assertIntakeDeliveryScope(forum.getThread(route.targetThreadId), item, store, actor, admin);
        return forum.postInput({
          threadId: target.threadId, inputType: route.inputType, actor: item.owner, body: item.message, idempotencyKey, intakeScope,
          stopActiveWritersFn: info => onStopActiveWriters ? onStopActiveWriters(info) : stopForumWorker(info, actor, held),
        });
      };
      const posted = route.inputType === 'steer' ? await withForumWorker(forum, target, store, actor, admin, post) : await post(null);
      pendingQuiescence = route.inputType === 'steer' && posted.thread?.quiescenceState === 'pending-quiescence';
      resultRef = { threadId: target.threadId, inputId: posted.input.inputId };
    }
    const binding = assertIntakeAccess({ ...item, resultRef }, actor, admin, store, { bind: true });
    if (pendingQuiescence) return { ...item, pendingQuiescence };
    const dispatched = intake.markDispatched({ intakeId: item.intakeId, expectedRevision: item.revision, status: 'dispatched', resultRef, binding });
    emitChange(resultRef.inputId ? 'forum.input.posted' : 'forum.thread.created', resultRef, intakeEventVisibility(dispatched, store));
    return dispatched;
  }

  async function dispatchRequest(request, actor, routineCaller = null, heldSessionId = null, authority = null, assertAgendaWriter = null, signal = null) {
    try {
      if (!isPlainObject(request)) {
        throw new StateStoreError('invalid-input', 'Control request must be a JSON object');
      }
      const { op } = request;
      const params = request.params === undefined ? {} : request.params;
      if (!isPlainObject(params)) {
        throw new StateStoreError('invalid-input', 'Control request params must be a JSON object');
      }

      const admin = (op === 'sessions.stop' || op === 'sessions.close') && authority === agendaLifecycleAuthority
        ? true : authorizeControlRequest({ op, actor, refresh: Boolean(params.refresh) }).admin;
      const reloadScope = authority?.kind === guidanceReloadAuthority && authority.actor === actor
        && authority.sessionId === heldSessionId && authority.sessionId === params.sessionId ? authority : null;
      const store = requireStore();
      if (op.startsWith('agents.queue.')) {
        return { ok: true, id: request.id ?? null, op, result: await runQueueOperation(op, store, params, actor, admin) };
      }
      if (op.startsWith('steward.')) {
        assertStewardAuthority(store);
        let result;
        if (op === 'steward.updateAgentContext') {
          store.assertWritable();
          const session = queueSession(store, params.sessionId, actor, admin, { write: true });
          stewardAuthorization(store, null, actor, admin).assertSession(session);
          if (!Number.isSafeInteger(params.expectedRevision) || params.expectedRevision < 1) {
            throw new StateStoreError('invalid-input', 'Agent context requires a positive expectedRevision');
          }
          const stewardContext = normalizeAgentContext(params, Date.now());
          const updated = store.updateSessionMetadata(session.sessionId, { stewardContext }, params.expectedRevision);
          result = { sessionId: updated.sessionId, revision: updated.revision, ...stewardContext };
          emitChange('steward.agent_context_updated', { sessionId: result.sessionId, revision: result.revision }, subscriber => {
            const { admin } = authorizeControlRequest({ op: 'steward.snapshot', actor: subscriber });
            return stewardAuthorization(store, null, subscriber, admin).canRead('session', updated);
          });
        } else if (op === 'steward.applyAssignment') {
          result = await applyStewardAssignment(store, params, actor, admin);
        } else {
          const state = stewardState(store, actor, admin, op === 'steward.proposeAssignment' ? params.maxLoad : undefined);
          if (op === 'steward.snapshot') result = buildStewardSnapshot(state, params);
          if (op === 'steward.masterAgenda') result = buildMasterAgenda(state, params);
          if (op === 'steward.auditUnattended') result = auditUnattended(state, params);
          if (op === 'steward.proposeAssignment') result = proposeAssignment(state, params);
        }
        return { ok: true, id: request.id ?? null, op, result };
      }
      if (op === 'sessions.updateStatus') {
        if (!['closed', 'failed', 'error'].includes(params.status)) {
          throw new StateStoreError('invalid-input', 'Use the state service for nonterminal status updates');
        }
        if (!Number.isSafeInteger(params.expectedRevision) || params.expectedRevision < 1) {
          throw new StateStoreError('invalid-input', 'Terminal session status requires a positive expectedRevision');
        }
        const reply = await dispatchRequest({ id: request.id, op: 'sessions.close', params: {
          sessionId: params.sessionId, expectedRevision: params.expectedRevision,
          reason: params.reason ?? `session-${params.status}`,
        } }, actor);
        return { ...reply, op, ...(reply.ok ? { result: reply.result.session } : {}) };
      }
      const resolveOwningThread = (threadId, ownerType) =>
        resolvePrOwningThread(threadId, { state: store, forum: getForumStore?.(), ownerType });
      const validateOwningThread = (threadId, { allowClosed = false } = {}) => {
        if (threadId == null) return;
        const thread = resolveOwningThread(threadId);
        if (!thread) throw new StateStoreError('not-found', 'Owning Thread does not exist');
        assertMachineAuthorized(thread.machineId, actor, admin);
        assertOwnedOrAdmin(thread, actor, admin, `Thread "${threadId}"`);
        if (thread.worker) throw new StateStoreError('invalid-input', 'Use the durable Forum Thread ID instead of its worker session ID');
        if (!allowClosed && thread.closed) throw new StateStoreError('invalid-state', 'Cannot assign a PR to a closed Thread');
        return thread;
      };
      const authorizePrClaim = claim => {
        if (!claim) return;
        const record = claim.claimId ? store.getClaim(claim.claimId) : null;
        if (record) {
          assertOwnedOrAdmin(record, actor, admin, `claim "${record.claimId}"`);
          if (record.machineId) assertMachineAuthorized(record.machineId, actor, admin);
        }
        const forumThreadId = record?.forumThreadId || claim.forumThreadId;
        const thread = resolveOwningThread(
          forumThreadId || claim.ownerId, forumThreadId ? 'forum' : record?.sessionId ? 'session' : undefined,
        );
        if (forumThreadId && !thread) {
          throw new StateStoreError('forum-unavailable', 'Owning Forum Thread cannot be verified');
        }
        if (thread) {
          assertOwnedOrAdmin(thread, actor, admin, `Thread "${claim.ownerId}"`);
          assertMachineAuthorized(thread.machineId, actor, admin);
        }
      };
      let result;

      switch (op) {
        case 'sessions.checkLifecycleAuthority': {
          const command = lifecycleCommands.get(params.authorityToken);
          if (!command || command.sessionId !== params.sessionId || command.hostId !== params.hostId
            || command.operation !== params.operation) {
            throw new StateStoreError('stale-authority', 'Lifecycle command is not authorized by this Gateway');
          }
          store.withWriterLease(check => check());
          const session = store.getSession(command.sessionId);
          const host = store.getHost(command.hostId);
          if (session?.revision !== command.sessionRevision || host?.revision !== command.hostRevision) {
            throw new StateStoreError('stale-authority', 'Session or Host changed before the lifecycle command was applied');
          }
          assertMachineAuthorized(host.machineId, actor, admin);
          if (actor.machineId !== host.machineId || !isAuthenticatedProviderPrincipal?.({
            service: host.service, role: host.role, machineId: host.machineId, principal: actor.principal,
          })) {
            throw new StateStoreError('forbidden', 'Only the registered AHP Host can verify lifecycle commands');
          }
          if (command.operation === 'session.resume') assertForumWorkerAuthority(command.sessionId, { resume: true });
          result = { allowed: true };
          break;
        }
        case 'sessions.registerNative': {
          const host = store.getHost(params.hostId);
          if (!host) throw new StateStoreError('not-found', 'AHP Host is not registered');
          assertMachineAuthorized(host.machineId, actor, admin);
          if (actor.machineId !== host.machineId || !isAuthenticatedProviderPrincipal?.({
            service: host.service, role: host.role, machineId: host.machineId, principal: actor.principal,
          })) {
            throw new StateStoreError('forbidden', 'Only the registered AHP Host can register native Sessions');
          }
          result = await withSessionLifecycleLock(params.sessionId, () => {
            const existing = store.getSession(params.sessionId);
            if (existing) {
              assertForumWorkerAuthority(existing.sessionId);
              if (existing.machineId !== host.machineId || existing.metadata?.hostId !== host.hostId
                || existing.metadata?.nativeCreated !== true || existing.owner !== actor.principal
                || !['active', 'idle'].includes(existing.status)) {
                throw new StateStoreError('conflict', 'Native registration cannot replace an existing Session');
              }
              return { sessionId: existing.sessionId };
            }
            const currentHost = store.getHost(host.hostId);
            // Rollout drain checkpoints native creates that the runtime already admitted.
            if (!currentHost || currentHost.guidanceDraining || currentHost.status === 'offline') {
              throw new StateStoreError('conflict', `AHP Host "${host.hostId}" is not accepting new sessions`);
            }
            assertSessionQueueReusable({ sessionId: params.sessionId }, actor.principal);
            const session = store.upsertSession({
              sessionId: params.sessionId, machineId: host.machineId, owner: actor.principal, provider: 'ahp',
              metadata: {
                nativeCreated: true, hostId: host.hostId, computeId: host.computeId,
                hostService: host.service, hostRole: host.role, hostAcknowledged: true, instantiationComplete: true,
                sessionUri: `ahp-session:/${params.sessionId}`,
              },
            });
            return { sessionId: session.sessionId };
          });
          break;
        }
        case 'sessions.reportUnrecoverable': {
          if (params.reason === 'bridge-instance-terminated') {
            assertFleetAdmin(actor, admin, op);
            if (!isGatewayStateId(params.sessionId) || !isGatewayStateId(params.bridgeInstanceId)
              || !Number.isSafeInteger(params.expectedRevision) || params.expectedRevision < 1
              || params.terminationConfirmed !== true || params.workerBoundaryStopped !== true || typeof params.terminationEvidence !== 'string'
              || !params.terminationEvidence.trim() || params.terminationEvidence.length > 500) {
              throw new StateStoreError('invalid-input', 'Supply the current Session revision and Bridge instance, and confirm with evidence that the satellite and entire worker boundary have stopped');
            }
            result = await withSessionLifecycleLock(params.sessionId, () => {
              const sess = store.getSession(params.sessionId);
              if (!sess) throw new StateStoreError('not-found', 'Session not found');
              assertCurrentAhpSchema(sess, `Session "${sess.sessionId}"`, StateStoreError);
              if (!hasBridgeSatelliteBinding(sess) || sess.metadata?.bridgeInstanceId !== params.bridgeInstanceId) {
                throw new StateStoreError('conflict', 'The Session or Bridge instance changed before termination was recorded');
              }
              const prior = sess.metadata.bridgeTermination;
              const evidence = params.terminationEvidence.trim();
              if (sess.bridgeExecutionEndConfirmed === true && prior?.instanceId === params.bridgeInstanceId
                && prior.createdAt === sess.createdAt && prior.expectedRevision === params.expectedRevision
                && prior.actor === actor.principal && prior.evidence === evidence) {
                reclaimSessionQueue(sess, actor.principal, params.reason);
                return sess;
              }
              if (sess.revision !== params.expectedRevision || sess.pendingHostCloseIds?.length
                || sess.metadata?.pendingMigrationTargetHostId || sessionProvisionLocks.has(sess.sessionId)) {
                throw new StateStoreError('conflict', 'The Session or Bridge instance changed before termination was recorded');
              }
              if (listLiveProviders({ service: 'bridge', role: 'provider' }).some(provider =>
                provider.service === 'bridge' && provider.role === 'provider' && provider.metadata?.bridgeInstanceId === params.bridgeInstanceId)) {
                throw new StateStoreError('conflict', 'The Bridge instance is still registered; stop the Session through the satellite');
              }
              if (sess.bridgeExecutionEndConfirmed === true) {
                reclaimSessionQueue(sess, actor.principal, params.reason);
                return sess;
              }
              const lost = store.updateSessionStatus(sess.sessionId, {
                status: sess.status === 'closed' ? 'closed' : 'draining', expectedRevision: sess.revision,
                metadata: { bridgeTermination: { instanceId: params.bridgeInstanceId, actor: actor.principal,
                  evidence, createdAt: sess.createdAt, expectedRevision: sess.revision, confirmedAt: new Date().toISOString() } },
              }, { bridgeExecutionEndConfirmed: true, executionEndConfirmed: true });
              reclaimSessionQueue(lost, actor.principal, params.reason);
              emitChange('session.host_lost', { sessionId: lost.sessionId, reason: params.reason }, [lost]);
              return lost;
            });
            break;
          }
          if (!isGatewayStateId(params.sessionId) || !isGatewayStateId(params.hostId)
            || params.reason !== 'durable-session-missing' || !Number.isSafeInteger(params.expectedRevision)
            || !Number.isSafeInteger(params.hostGeneration) || params.hostGeneration < 1) {
            throw new StateStoreError('invalid-input', 'A permanent Session loss report requires a Host, Session and current revision');
          }
          result = await withSessionLifecycleLock(params.sessionId, () => {
            const sess = store.getSession(params.sessionId);
            const host = store.getHost(params.hostId);
            if (!sess || !host) throw new StateStoreError('not-found', 'Session or Host not found');
            assertMachineAuthorized(sess.machineId, actor, admin);
            const admissionInstance = host.metadata?.queueAdmissionInstanceId;
            if (host.metadata?.hostGeneration !== params.hostGeneration || !isGatewayStateId(admissionInstance)
              || !isAuthenticatedCurrentHost(host, sess, actor, params.hostGeneration, admissionInstance)) {
              throw new StateStoreError('forbidden', 'Only the current authenticated Host may confirm permanent Session loss');
            }
            if (sess.hostLossConfirmed === true && ['draining', 'closed'].includes(sess.status)) {
              reclaimSessionQueue(sess, actor.principal);
              return sess;
            }
            if (isRecoveryPaused(store)) {
              throw new StateStoreError('recovery-paused', 'Automatic Session loss reporting is paused during Gateway recovery');
            }
            if (sess.revision !== params.expectedRevision || !['active', 'idle', 'starting'].includes(sess.status)
              || sess.metadata?.hostClosePending === true || sess.metadata?.pendingMigrationTargetHostId
              || sessionProvisionLocks.has(sess.sessionId) || admittedSessionSends.has(sess.sessionId)) {
              throw new StateStoreError('conflict', 'Session state changed during Host rehydration');
            }
            // End the execution context, but do not infer that any Venue or resource custody was settled.
            const lost = store.updateSessionStatus(sess.sessionId, {
              status: 'draining', expectedRevision: sess.revision,
              metadata: { closeReason: params.reason, hostLossConfirmedAt: new Date().toISOString() },
            }, { hostLossConfirmed: true });
            reclaimSessionQueue(lost, actor.principal, params.reason);
            emitChange('session.host_lost', { sessionId: lost.sessionId, reason: params.reason }, [lost]);
            return lost;
          });
          break;
        }
        case 'sessions.checkRestoreAuthority': {
          const sess = store.getSession(params.sessionId);
          if (!sess) throw new StateStoreError('not-found', 'Session not found');
          assertMachineAuthorized(sess.machineId, actor, admin);
          const host = store.getHost(params.hostId);
          const pending = typeof sess.metadata?.pendingMigrationTargetHostId === 'string'
            ? sess.metadata.pendingMigrationTargetHostId.trim() : '';
          const ownerHost = typeof sess.metadata?.hostId === 'string' ? sess.metadata.hostId.trim() : '';
          const ownsSession = pending
            ? pending === host?.hostId && sess.metadata?.migrationStateTransferred === true
            : host?.machineId === sess.machineId && (!ownerHost || ownerHost === host?.hostId);
          if (!host || !ownsSession) {
            throw new StateStoreError('forbidden', 'Session is not assigned to this Host');
          }
          assertMachineAuthorized(host.machineId, actor, admin);
          assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
          if (!['active', 'idle', 'starting'].includes(sess.status)) {
            throw new StateStoreError('forbidden', 'Session is not active; use an authorized Gateway resume');
          }
          store.withWriterLease(check => {
            check();
            if (store.autonomyPaused || getRecoveryState?.()?.unattendedAutonomyPaused === true) {
              throw new StateStoreError('recovery-paused', 'Automatic Session restoration is paused during Gateway recovery');
            }
            const assignment = findAgendaAssignment(sess);
            if (assignment && (assignment.status !== 'running' || assignment.resumePending || assignment.transitioning)) {
              throw new StateStoreError('agenda-continuation-required', 'The assigned session must resume through Agenda');
            }
            assertForumWorkerAuthority(sess.sessionId);
          });
          result = { allowed: true };
          break;
        }
        case 'observatory.snapshot':
          result = buildObservatorySnapshot(params, actor, admin);
          break;
        case 'machines.list':
          result = store.listMachines(params).map(machine => redactMachineVenuePolicy(store, machine, actor, statePolicy, admin));
          break;
        case 'machines.get':
          result = redactMachineVenuePolicy(store, store.getMachine(params.machineId), actor, statePolicy, admin);
          break;
        case 'roles.list':
          result = listLiveProviders(params);
          break;
        case 'hosts.list': {
          const providers = listLiveProviders({});
          result = store.listHosts(params).map(h => ({
            ...projectGuidanceForActor(h, actor, admin),
            liveProvider: Boolean(findHostProvider(h, h.service, providers)),
          }));
          break;
        }
        case 'hosts.get':
        case 'hosts.reportAvailableGuidance':
        case 'hosts.ackGuidanceNotice': {
          const host = store.getHost(params.hostId);
          if (!host) throw new StateStoreError('not-found', `AHP Host not found: ${params.hostId}`);
          assertMachineAuthorized(host.machineId, actor, admin);
          assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
          if (op === 'hosts.get') {
            result = projectGuidanceForActor(host, actor, admin, Boolean(isAuthenticatedHostProvider(host, actor)));
          } else if (op === 'hosts.ackGuidanceNotice') {
            assertCurrentAhpSchema(host, `Host "${host.hostId}"`, StateStoreError);
            const session = store.getSession(params.sessionId);
            if (!session) throw new StateStoreError('not-found', `Session not found: ${params.sessionId}`);
            assertMachineAuthorized(session.machineId, actor, admin);
            if (!isAuthenticatedCurrentHost(host, session, actor)) assertOwnedOrAdmin(session, actor, admin, `session "${session.sessionId}"`);
            result = { acknowledged: store.acknowledgeGuidanceNotice(host.hostId, session.sessionId, params.digest, params.severity) };
          } else {
            result = store.reportAvailableGuidance(host.hostId, params);
            if (result.revision !== host.revision) emitChange('host.guidance_available', { hostId: host.hostId, machineId: host.machineId });
          }
          break;
        }
        case 'hosts.upsert': {
          assertMachineAuthorized(params.machineId, actor, admin);
          const existing = typeof params.hostId === 'string' ? store.getHost(params.hostId) : null;
          if (existing) assertMachineAuthorized(existing.machineId, actor, admin);
          assertOwnedOrAdmin(existing, actor, admin, `host "${params.hostId}"`);
          const currentGeneration = existing?.metadata?.hostGeneration;
          const reportedGeneration = params.metadata?.hostGeneration;
          if (reportedGeneration !== undefined && (!Number.isSafeInteger(reportedGeneration) || reportedGeneration < 1)) {
            throw new StateStoreError('invalid-input', 'Host generation must be a positive integer');
          }
          if (Number.isSafeInteger(currentGeneration) && Number.isSafeInteger(reportedGeneration)
            && reportedGeneration < currentGeneration) {
            throw new StateStoreError('conflict', 'An older Host generation cannot update its successor');
          }
          if (params.status === 'offline' && existing?.metadata?.queueAdmissionInstanceId && params.metadata?.queueAdmissionInstanceId
            && existing.metadata.queueAdmissionInstanceId !== params.metadata.queueAdmissionInstanceId) {
            throw new StateStoreError('conflict', 'A replaced Host instance cannot mark its successor offline');
          }
          if (params.metadata?.queueAdmissionRetired === true) {
            const { queueAdmissionInstanceId, hostGeneration } = params.metadata;
            if (!existing || params.status !== 'offline' || !isGatewayStateId(queueAdmissionInstanceId)
              || !Number.isSafeInteger(hostGeneration) || existing.metadata?.hostGeneration !== hostGeneration
              || existing.metadata?.queueAdmissionInstanceId !== queueAdmissionInstanceId
              || !isAuthenticatedHostProvider(existing, actor, hostGeneration, queueAdmissionInstanceId)) {
              throw new StateStoreError('forbidden', 'Only the current authenticated Host instance may confirm its retirement');
            }
          }
          result = store.upsertHost({
            ...params,
            owner: admin && params.owner ? params.owner : actor.principal,
          });
          emitChange('host.upserted', { hostId: result.hostId, machineId: result.machineId });
          break;
        }
        case 'hosts.reload': {
          if (store.readOnly || store.standby) throw new StateStoreError('standby-writer', 'Gateway cannot reload Hosts in standby');
          const authorizeHost = id => {
            const host = id ? store.getHost(id) : null;
            if (!host) throw new StateStoreError('not-found', `AHP Host not found: ${id ?? 'none'}`);
            assertMachineAuthorized(host.machineId, actor, admin);
            assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
            assertCurrentAhpSchema(host, `Host "${host.hostId}"`, StateStoreError);
            return host;
          };
          if ((params.sessionId === undefined) === (params.hostId === undefined)) {
            throw new StateStoreError('invalid-input', 'hosts.reload requires exactly one of sessionId or hostId');
          }
          const reason = typeof params.reason === 'string' ? params.reason.trim().slice(0, 256) : 'guidance-reload';
          if (params.reloadKey !== undefined && (params.sourceHostId === undefined || typeof params.reloadKey !== 'string'
            || !params.reloadKey.trim() || params.reloadKey.length > 128)) {
            throw new StateStoreError('invalid-input', 'reloadKey requires a sourceHostId and must be a non-empty string of at most 128 characters');
          }
          if (params.reportContinuationFailure !== undefined && (typeof params.reportContinuationFailure !== 'boolean' || !params.reloadKey)) {
            throw new StateStoreError('invalid-input', 'reportContinuationFailure requires a reloadKey');
          }
          if (params.hostId !== undefined) {
            if (params.targetHostId !== undefined || params.sourceHostId !== undefined) {
              throw new StateStoreError('invalid-input', 'targetHostId and sourceHostId require a sessionId');
            }
            const host = authorizeHost(params.hostId);
            const drained = store.drainHostGuidance(host.hostId);
            if (host.revision !== drained.revision) emitChange('host.draining', { hostId: host.hostId, machineId: host.machineId });
            result = { ok: true, host: drained };
            break;
          }
          const sid = params.sessionId;
          result = await withSessionLifecycleLock(sid, async () => {
            const session = store.getSession(sid);
            if (!session) throw new StateStoreError('not-found', `Session not found: ${sid}`);
            assertMachineAuthorized(session.machineId, actor, admin);
            const delegated = params.sourceHostId !== undefined;
            const reloadKey = params.reloadKey?.trim();
            const turnKey = `guidance-reload:${reloadKey ?? randomUUID()}`;
            if (!delegated) assertOwnedOrAdmin(session, actor, admin, `session "${sid}"`);
            assertCurrentAhpSchema(session, `Session "${sid}"`, StateStoreError);
            const source = authorizeHost(delegated ? params.sourceHostId : session.metadata?.hostId);
            if (delegated && !isAuthenticatedHostProvider(source, actor)) {
              throw new StateStoreError('forbidden', 'Only the authenticated source Host can request a reload continuation');
            }
            const outcomeKey = reloadKey && createHash('sha256').update(JSON.stringify([actor.principal, source.hostId, sid, reloadKey])).digest('hex');
            const recorded = outcomeKey && session.guidanceReloadReceipt?.key === outcomeKey ? session.guidanceReloadReceipt : null;
            if (delegated && !recorded && (session.metadata?.hostId !== source.hostId || session.machineId !== source.machineId)) {
              throw new StateStoreError('forbidden', 'Only the authenticated current Host can request a reload continuation');
            }
            if (params.reportContinuationFailure && !recorded) {
              throw new StateStoreError('not-found', 'No recorded reload continuation to report');
            }
            if (!['active', 'idle', 'suspended'].includes(session.status) || session.metadata?.hostClosePending === true
              || pendingIdleRetirement(session) || findAgendaAssignment(session)) {
              throw new StateStoreError('conflict', `Session "${sid}" cannot be reloaded in its current lifecycle state`);
            }
            assertForumWorkerAuthority(sid, { resume: true });
            if (!recorded?.continuationSent && admittedSessionSends.has(sid)) {
              throw new StateStoreError('session-not-idle', 'Finish the current turn before reloading guidance');
            }
            const previousDigest = session.loadedGuidanceFingerprint?.digest ?? source.guidanceFingerprint?.digest ?? null;
            const receiptBinding = outcomeKey ? {
              key: outcomeKey, reason, requestedTargetHostId: params.targetHostId ?? null, previousDigest,
            } : null;
            const invoke = async (op, args, sessionHostId = source.hostId, receipt = null) => {
              const scope = { kind: guidanceReloadAuthority, actor, delegated, sessionId: sid, sessionOwner: session.owner, sessionHostId, receipt };
              const reply = await dispatchRequest({ op, params: { ...args, sessionId: sid } }, actor, null, sid, scope);
              if (!reply.ok) throw new StateStoreError(reply.code, reply.message, reply.detail);
              return reply.result;
            };
            const persistReceipt = receipt => {
              if (!receipt.key) return;
              const current = store.getSession(sid);
              if (!current || current.owner !== session.owner || current.metadata?.hostId !== receipt.targetHostId
                || current.machineId !== receipt.machineId || current.generation !== receipt.generation
                || (current.lifecycleGeneration ?? null) !== receipt.lifecycleGeneration) {
                throw new StateStoreError('conflict', 'Session lifecycle changed before saving the reload receipt');
              }
              store.updateSessionStatus(sid, { status: current.status, expectedRevision: current.revision }, { guidanceReloadReceipt: receipt });
              store.flush();
            };
            const publicSession = ({ guidanceReloadReceipt, ...view }) => view;
            const continueReload = async (receipt, outcome) => {
              const reportFailure = params.reportContinuationFailure === true;
              if (!receipt.continuationSent && (!reportFailure || !receipt.failureNoticeSent)) {
                const digest = outcome.loadedDigest ?? 'unknown';
                const failed = outcome.reattachErrors?.length ?? 0;
                const text = reportFailure
                  ? '[Aperture Host] The session recovered, but the guidance continuation could not start automatically. Resend the last request to continue.'
                  : receipt.recovered
                    ? '[Aperture Host] Guidance reload did not complete as requested. The session recovered on the replacement Host.'
                    : `[Aperture Host] Active guidance fingerprint: ${digest}.${failed ? ` ${failed} Venue attachment(s) need attention.` : ''} Continue fulfilling the user's request.`;
                try {
                  await invoke('sessions.send', {
                    text, flushProjection: !reportFailure,
                    idempotencyKey: `${turnKey}:${reportFailure ? 'notice' : receipt.recovered ? 'recovery-replacement' : 'continuation'}`,
                  }, outcome.targetHostId);
                  persistReceipt({ ...receipt, ...(reportFailure ? { failureNoticeSent: true } : { continuationSent: true }) });
                } catch (error) {
                  return { ...outcome, continuationError: error.message };
                }
              }
              return reportFailure && !receipt.continuationSent ? { ...outcome, failureNoticeSent: true } : outcome;
            };
            if (recorded) {
              if (recorded.requestedTargetHostId !== (params.targetHostId ?? null) || recorded.reason !== reason) {
                throw new StateStoreError('idempotency-conflict', 'Reload key was used with different parameters');
              }
              const destination = authorizeHost(recorded.targetHostId);
              if (session.owner !== recorded.sessionOwner || session.metadata?.hostId !== destination.hostId
                || session.machineId !== recorded.machineId || destination.machineId !== recorded.machineId
                || session.generation !== recorded.generation || (session.lifecycleGeneration ?? null) !== recorded.lifecycleGeneration) {
                throw new StateStoreError('conflict', 'Session lifecycle changed since the recorded reload');
              }
              const reattachedVenues = store.listAttachments({ sessionId: sid, hostId: destination.hostId, status: 'attached' });
              const attachedIds = new Set(reattachedVenues.map(attachment => attachment.venueId));
              const outcome = guidanceReloadOutcomes.get(outcomeKey) ?? {
                ok: true, session: publicSession(session), previousHostId: source.hostId, targetHostId: destination.hostId,
                previousDigest: recorded.previousDigest, loadedDigest: session.loadedGuidanceFingerprint?.digest ?? null,
                reattachedVenues,
                reattachErrors: savedSuspendedVenues(session).filter(spec => !attachedIds.has(spec.venueId))
                  .map(({ venueId }) => ({ venueId, code: 'attach-unconfirmed' })),
                ...(recorded.recovered ? { recovered: true } : {}),
              };
              return { ...await continueReload(recorded, outcome), deduplicated: true };
            }
            const resumeOn = (host, recovered = false) => invoke('sessions.resume', {
              targetHostId: host.hostId, reattachVenues: true, expectedGuidanceDigest: host.guidanceFingerprint?.digest,
            }, source.hostId, receiptBinding ? { ...receiptBinding, recovered } : null);
            const finishReload = async outcome => {
              const { session: resumed } = outcome;
              const publicOutcome = { ...outcome, session: publicSession(resumed) };
              const receipt = {
                ...receiptBinding, sessionOwner: resumed.owner, targetHostId: outcome.targetHostId, machineId: resumed.machineId,
                generation: resumed.generation, lifecycleGeneration: resumed.lifecycleGeneration ?? null,
                recovered: outcome.recovered === true, continuationSent: false,
              };
              persistReceipt(receipt);
              if (outcomeKey) {
                if (guidanceReloadOutcomes.size >= maxGuidanceReloadOutcomes) guidanceReloadOutcomes.delete(guidanceReloadOutcomes.keys().next().value);
                guidanceReloadOutcomes.set(outcomeKey, publicOutcome);
              }
              return continueReload(receipt, publicOutcome);
            };
            let target = null;
            let handoverStarted = false;
            const handover = async () => {
              const explicit = params.targetHostId === undefined ? null : authorizeHost(params.targetHostId);
              const availableDigest = source.availableGuidanceFingerprint?.digest;
              const pendingTarget = session.metadata?.pendingMigrationTargetHostId;
              if (!pendingTarget && previousDigest && availableDigest === previousDigest && (!explicit || explicit.hostId === source.hostId)) {
                return { ok: true, session, previousHostId: source.hostId, targetHostId: source.hostId,
                  previousDigest, loadedDigest: previousDigest, reattachedVenues: [], deduplicated: true };
              }
              if (pendingTarget && explicit && pendingTarget !== explicit.hostId) {
                throw new StateStoreError('conflict', `Session "${sid}" already has a pending migration`);
              }
              const matches = host => host.hostId !== source.hostId && host.status === 'online'
                && Boolean(host.guidanceFingerprint?.digest) && host.guidanceFingerprint.digest !== previousDigest
                && (pendingTarget === host.hostId || (host.guidanceStatus !== 'stale'
                  && (!availableDigest || availableDigest === previousDigest || host.guidanceFingerprint.digest === availableDigest)));
              const candidates = store.listHosts({ machineId: source.machineId, status: 'online' })
                .filter(host => (host.schemaVersion === undefined || host.schemaVersion === 1)
                  && (admin || !host.owner || host.owner === actor.principal) && matches(host) && Boolean(findHostProvider(host)));
              const registered = (pendingTarget || explicit?.hostId)
                ?? (candidates.length === 1 ? candidates[0].hostId : null);
              if (!registered && candidates.length > 1) {
                throw new StateStoreError('conflict', 'Multiple Hosts have updated guidance; specify targetHostId');
              }
              const provided = registered ? null : await reloadHostProvider?.({ host: source, session, actor, reason });
              const targetId = registered ?? provided?.hostId ?? provided;
              if (!targetId) throw new StateStoreError('guidance-target-unavailable', 'No online Host mounts the available guidance yet');
              target = authorizeHost(targetId);
              const targetProvider = findHostProvider(target);
              if (!matches(target) || !targetProvider || (target.machineId === source.machineId
                && (target.metadata?.controlService || target.service) === (source.metadata?.controlService || source.service)
                && targetProvider.metadata?.hostId !== target.hostId)) {
                throw new StateStoreError('guidance-target-unavailable', 'Target Host must be online and mount the available guidance in a separate generation');
              }
              handoverStarted = true;
              if (!pendingTarget) await invoke('sessions.stop', { reason, requireHostConfirmation: true });
              const resumed = await resumeOn(target);
              return { ok: true, session: resumed.session, previousHostId: source.hostId, targetHostId: target.hostId,
                previousDigest, loadedDigest: resumed.session.loadedGuidanceFingerprint?.digest ?? null,
                reattachedVenues: resumed.attachments.filter(attachment => attachment.status === 'attached'),
                reattachErrors: resumed.reattachErrors };
            };
            let outcome;
            try {
              outcome = await handover();
            } catch (error) {
              if (['session-not-idle', 'not-idle'].includes(error.code)) throw error;
              if (delegated) {
                try {
                  let current = store.getSession(sid);
                  let recovered;
                  if (handoverStarted && current?.metadata?.hostId === source.hostId) {
                    const pendingHostId = current.metadata.pendingMigrationTargetHostId;
                    if (pendingHostId && pendingHostId !== target?.hostId) throw new StateStoreError('conflict', 'Reload recovery target changed');
                    recovered = await resumeOn(pendingHostId ? target : source, true);
                    current = recovered.session;
                  }
                  const currentHostId = current?.metadata?.hostId;
                  if (currentHostId !== source.hostId && (!handoverStarted || currentHostId !== target?.hostId)) {
                    throw new StateStoreError('conflict', 'Reload session changed Host');
                  }
                  if (currentHostId !== source.hostId) {
                    return await finishReload({
                      ok: true, recovered: true, session: current, previousHostId: source.hostId, targetHostId: currentHostId,
                      previousDigest, loadedDigest: current.loadedGuidanceFingerprint?.digest ?? null,
                      reattachedVenues: recovered?.attachments.filter(att => att.status === 'attached')
                        ?? store.listAttachments({ sessionId: sid, hostId: currentHostId, status: 'attached' }),
                      reattachErrors: recovered?.reattachErrors ?? [],
                    });
                  }
                  await invoke('sessions.send', {
                    text: `[Aperture Host] Guidance reload did not complete: ${error.message}`.slice(0, 4000),
                    flushProjection: true, idempotencyKey: `${turnKey}:recovery-source`,
                  }, currentHostId);
                } catch (recoveryError) {
                  throw new StateStoreError(error.code || 'host-reload-failed', error.message, { recoveryError: recoveryError.message });
                }
                throw new StateStoreError(error.code || 'host-reload-failed', error.message, { ...error.detail, sourceRecoveryNoticeSent: true });
              }
              throw error;
            }
            return delegated ? finishReload(outcome) : outcome;
          });
          break;
        }
        case 'venueSources.list':
          result = store.listVenueSources(params);
          break;
        case 'venueSources.upsert': {
          assertMachineAuthorized(params.machineId, actor, admin);
          const existing = typeof params.sourceId === 'string' ? store.getVenueSource(params.sourceId) : null;
          if (!admin && existing?.metadata?.blueprintManaged === true) {
            // Only the source owner or the authenticated live allocator provider registered for this
            // Blueprint-managed source may refresh non-routing runtime metadata (never redirecting
            // allocatorService/allocatorRole or mutating operator-approved identity, path, or policy)!
            if (existing.machineId !== params.machineId) {
              throw new StateStoreError('forbidden', `Cannot reassign Blueprint-managed venueSource "${existing.sourceId}" across machines`);
            }
            const allocSvc = typeof existing.metadata?.allocatorService === 'string' && existing.metadata.allocatorService.trim()
              ? existing.metadata.allocatorService.trim()
              : 'venue-allocator';
            const allocRole = typeof existing.metadata?.allocatorRole === 'string' && existing.metadata.allocatorRole.trim()
              ? existing.metadata.allocatorRole.trim()
              : 'provider';
            const isRegisteredAllocator = typeof isAuthenticatedProviderPrincipal === 'function'
              ? Boolean(isAuthenticatedProviderPrincipal({
                service: allocSvc,
                role: allocRole,
                machineId: existing.machineId,
                principal: actor.principal,
              }))
              : listLiveProviders({ service: allocSvc, role: allocRole, machineId: existing.machineId })
                .some(p => p && p.principal && p.principal === actor.principal);
            if (existing.owner !== actor.principal && !isRegisteredAllocator) {
              throw new StateStoreError(
                'forbidden',
                `Updating runtime metadata on Blueprint-managed venueSource "${existing.sourceId}" requires admin or the registered allocator principal`,
              );
            }
            const runtimeMeta = extractAllocatorRuntimeMetadata(params.metadata);
            result = store.upsertVenueSource({
              sourceId: existing.sourceId,
              machineId: existing.machineId,
              kind: existing.kind,
              ...(params.platform !== undefined ? { platform: params.platform } : {}),
              ...(params.capabilities !== undefined ? { capabilities: params.capabilities } : {}),
              owner: existing.owner,
              metadata: {
                ...(existing.metadata || {}),
                ...runtimeMeta,
              },
              expectedRevision: params.expectedRevision,
            });
          } else {
            assertOwnedOrAdmin(existing, actor, admin, `venueSource "${params.sourceId}"`);
            const safeMeta = admin
              ? params.metadata
              : sanitizeNonAdminVenueSourceMetadata(params.metadata);
            result = store.upsertVenueSource({
              ...params,
              ...(params.metadata !== undefined ? { metadata: safeMeta } : {}),
              owner: admin && params.owner ? params.owner : actor.principal,
            });
          }
          emitChange('venueSource.upserted', { sourceId: result.sourceId, machineId: result.machineId });
          break;
        }
        case 'venues.list': {
          const { limit, offset, ...filter } = params;
          const visible = store.listVenues(filter).filter(venue => canReadVenue(venue, actor, admin));
          result = applyPagination(visible, { limit, offset });
          break;
        }
        case 'venues.upsert': {
          result = await withVenueLock(params.venueId, () => {
            assertMachineAuthorized(params.machineId, actor, admin);
            const existing = typeof params.venueId === 'string' ? store.getVenue(params.venueId) : null;
            if (existing) assertMachineAuthorized(existing.machineId, actor, admin);
            assertOwnedOrAdmin(existing, actor, admin, `venue "${params.venueId}"`);
            if (!admin && (PROJECTED_VENUE_KINDS.has(params.kind) || PROJECTED_VENUE_KINDS.has(existing?.kind))) {
              throw new StateStoreError('forbidden', 'Only an authorized admin can register or update a projected Venue');
            }
            return store.upsertVenue({
              ...params,
              owner: admin && params.owner ? params.owner : actor.principal,
            }, { authorizedHomeApproval: admin && params.operatorApproved === true });
          });
          emitChange('venue.upserted', { venueId: result.venueId, machineId: result.machineId });
          break;
        }
        case 'venues.refresh': {
          result = await withVenueLock(params.venueId, async () => {
            const venue = store.getVenue(params.venueId);
            if (!venue) throw new StateStoreError('not-found', `Venue not found: ${params.venueId}`);
            assertMachineAuthorized(venue.machineId, actor, admin);
            assertOwnedOrAdmin(venue, actor, admin, `venue "${venue.venueId}"`);
            if (!PROJECTED_VENUE_KINDS.has(venue.kind)) {
              throw new StateStoreError('invalid-input', 'Only read-only projected Venues can refresh; update a writable Venue in its own worktree');
            }
            assertCurrentAhpSchema(venue, `Venue ${venue.venueId}`, StateStoreError);
            const managed = venue.kind === 'machine-harness';
            const blueprintPolicy = managed ? store.getMachine(venue.machineId)?.blueprintVenuePolicy : null;
            const policy = blueprintPolicy?.machineVenue ?? null;
            if (managed && (blueprintPolicy?.schemaVersion !== 1 || policy?.enabled !== true || !blueprintPolicy.desiredPolicyDigest)) {
              throw new StateStoreError('forbidden', 'Machine Venue has no enabled Blueprint policy; reconcile the Blueprint first');
            }
            if (typeof refreshProjectedVenue !== 'function') {
              throw new StateStoreError('unavailable', 'No projection refresher is configured for this Gateway');
            }
            store.assertWritable();
            const refreshed = await refreshProjectedVenue(venue, {
              machineVenue: policy, desiredPolicyDigest: blueprintPolicy?.desiredPolicyDigest, signal,
            });
            const provenance = refreshed?.provenance;
            const { venue: updated, unchanged } = store.recordVenueRefresh(venue.venueId, {
              projectionDigest: refreshed?.projectionDigest,
              appliedPolicyDigest: blueprintPolicy?.desiredPolicyDigest,
              provenanceSummary: refreshed?.provenanceSummary ?? (provenance ? {
                layerIds: provenance.layers?.map(layer => layer.id),
                fileCount: provenance.files?.length,
              } : undefined),
              authorizedPaths: managed ? (policy.authorizedPaths ?? []) : refreshed?.authorizedPaths,
              expectedRevision: venue.revision,
            });
            if (!unchanged) emitChange('venue.refreshed', {
              venueId: updated.venueId, machineId: updated.machineId, projectionDigest: updated.projectionDigest,
              customizationNonce: updated.customizationNonce, refreshedAt: updated.refreshedAt,
            });
            return { ...updated, unchanged };
          });
          break;
        }
        case 'venues.transition': {
          const existing = typeof params.venueId === 'string' ? store.getVenue(params.venueId) : null;
          if (existing) assertMachineAuthorized(existing.machineId, actor, admin);
          assertOwnedOrAdmin(existing, actor, admin, `venue "${params.venueId}"`);
          result = store.transitionVenueState(params.venueId, {
            ...params,
            leaseOwner: params.leaseOwner || actor.principal,
          });
          emitChange('venue.transitioned', { venueId: result.venueId, state: result.state });
          break;
        }
        case 'repos.list':
          result = store.listAssets({ ...params, kind: 'repo' });
          break;
        case 'worktrees.list':
          result = store.listAssets({ ...params, kind: 'worktree' });
          break;
        case 'sessions.get': {
          if (typeof params.sessionId !== 'string' || !params.sessionId.trim()) {
            throw new StateStoreError('invalid-input', 'sessions.get requires sessionId');
          }
          const s = store.getSession(params.sessionId.trim());
          if (!s) throw new StateStoreError('not-found', `Session not found: ${params.sessionId.trim()}`);
          const pendingTargetHost = typeof s.metadata?.pendingMigrationTargetHostId === 'string' && s.metadata.pendingMigrationTargetHostId.trim()
            ? store.getHost(s.metadata.pendingMigrationTargetHostId.trim())
            : null;
          const isHostingMachine = Boolean(
            actor?.machineId && (actor.machineId === s.machineId || actor.machineId === pendingTargetHost?.machineId),
          );
          if (!isHostingMachine) {
            assertMachineAuthorized(s.machineId, actor, admin);
            assertOwnedOrAdmin(s, actor, admin, `session "${s.sessionId}"`);
          }
          const currentHost = isGatewayStateId(s.metadata?.hostId) ? store.getHost(s.metadata.hostId) : null;
          result = projectGuidanceForActor(s, actor, admin, currentHost && isAuthenticatedCurrentHost(currentHost, s, actor));
          break;
        }
        case 'sessions.list': {
          const attachments = visibleVenueAttachments(store, {}, actor, admin);
          result = store.listSessions(params).map(s => ({
            ...projectGuidanceForActor(s, actor, admin),
            attachments: attachments.filter(a => a.sessionId === s.sessionId && (a.status === 'pending' || a.status === 'attached')),
          }));
          break;
        }
        case 'sessions.instantiate': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Host session creation');
          }
          if (typeof params.hostId !== 'string' || !params.hostId.trim()) {
            throw new StateStoreError('invalid-input', 'sessions.instantiate requires hostId');
          }
          const host = store.getHost(params.hostId);
          if (!host) throw new StateStoreError('not-found', `AHP Host not found: ${params.hostId}`);
          if (typeof params.sessionId === 'string' && params.sessionId.trim()) {
            const existingSess = store.getSession(params.sessionId.trim());
            if (existingSess?.metadata?.pendingMigrationTargetHostId) {
              throw new StateStoreError(
                'conflict',
                `Session "${existingSess.sessionId}" has an in-flight migration to "${existingSess.metadata.pendingMigrationTargetHostId}" and cannot be re-instantiated`,
              );
            }
          }
          assertMachineAuthorized(host.machineId, actor, admin);
          assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
          if (host.status === 'offline' || host.status === 'draining') {
            throw new StateStoreError('conflict', `AHP Host "${host.hostId}" is ${host.status} and cannot instantiate new sessions`);
          }

          if (params.metadata !== undefined && params.metadata !== null) {
            if (!isPlainObject(params.metadata)) {
              throw new StateStoreError('invalid-input', 'metadata must be a JSON object');
            }
            if (Buffer.byteLength(JSON.stringify(params.metadata), 'utf8') > 120 * 1024) {
              throw new StateStoreError('invalid-input', 'metadata exceeds maximum size limit');
            }
            assertPublicSessionMetadata(params.metadata);
          }

          const requestedSessionId = typeof params.sessionId === 'string' && params.sessionId.trim()
            ? params.sessionId.trim()
            : null;
          if (requestedSessionId) {
            const existingById = store.getSession(requestedSessionId);
            if (existingById) {
              assertMachineAuthorized(existingById.machineId, actor, admin);
              assertOwnedOrAdmin(existingById, actor, admin, `session "${requestedSessionId}"`);
              assertForumWorkerAuthority(requestedSessionId);
              if (
                existingById.machineId !== host.machineId
                || (existingById.metadata?.hostId && existingById.metadata.hostId !== host.hostId)
              ) {
                throw new StateStoreError(
                  'conflict',
                  `Session "${requestedSessionId}" already belongs to host "${existingById.metadata?.hostId || existingById.machineId}", refusing reuse on "${host.hostId}"`,
                );
              }
            }
          }

          const idemKey = typeof params.idempotencyKey === 'string' && params.idempotencyKey.trim()
            ? params.idempotencyKey.trim()
            : null;
          const findCachedByIdem = () => {
            if (!idemKey) return null;
            const existingSession = store.listSessions({}).find(
              s => s.metadata?.idempotencyKey === idemKey
                && s.owner === actor.principal
                && s.metadata?.instantiationComplete === true
                && s.metadata?.instantiationFailed !== true,
            );
            if (!existingSession) return null;
            assertMachineAuthorized(existingSession.machineId, actor, admin);
            assertForumWorkerAuthority(existingSession.sessionId);
            if (existingSession.metadata?.hostId && existingSession.metadata.hostId !== host.hostId) {
              throw new StateStoreError(
                'conflict',
                `Idempotency key "${idemKey}" was already used for host "${existingSession.metadata.hostId}", not "${host.hostId}"`,
              );
            }
            if (requestedSessionId && existingSession.sessionId !== requestedSessionId) {
              throw new StateStoreError(
                'conflict',
                `Idempotency key "${idemKey}" was already used for session "${existingSession.sessionId}", not "${requestedSessionId}"`,
              );
            }
            const attached = store.listAttachments({ sessionId: existingSession.sessionId })
              .filter(a => a.status === 'pending' || a.status === 'attached');
            return {
              session: existingSession,
              host,
              attachments: attached,
              deduplicated: true,
              hostAcknowledged: Boolean(existingSession.metadata?.hostAcknowledged),
              ahpProxyPath: `/api/v1/hosts/${encodeURIComponent(host.hostId)}/ahp`,
            };
          };

          // Await any shared in-flight instantiation BEFORE checking the persisted store so concurrent
          // callers never observe a partial state before initial venue attachments finish!
          const flightKey = idemKey ? `${actor.principal}\0${idemKey}` : null;
          if (flightKey && inFlightInstantiations.has(flightKey)) {
            const firstRes = await inFlightInstantiations.get(flightKey);
            if (firstRes.host.hostId !== host.hostId || (requestedSessionId && firstRes.session.sessionId !== requestedSessionId)) {
              throw new StateStoreError('conflict', `Concurrent idempotency key "${idemKey}" conflict`);
            }
            assertForumWorkerAuthority(firstRes.session.sessionId);
            result = { ...firstRes, deduplicated: true };
            break;
          }

          const cachedEarly = findCachedByIdem();
          if (cachedEarly) {
            result = cachedEarly;
            break;
          }

          const deterministicSessionId = requestedSessionId || (
            idemKey
              ? `sess-${createHash('sha256').update(`${actor.principal}:${host.hostId}:${idemKey}`).digest('hex').slice(0, 12)}`
              : null
          );
          const hostControlService = typeof host.metadata?.controlService === 'string' && host.metadata.controlService.trim()
            ? host.metadata.controlService.trim() : host.service;

          const runInstantiation = async () => {
            const cachedAfterQueue = findCachedByIdem();
            if (cachedAfterQueue) return cachedAfterQueue;

            const preExistingSession = deterministicSessionId ? store.getSession(deterministicSessionId) : null;
            const recreateCompensated = preExistingSession?.status === 'closed'
              && preExistingSession.compensatedInstantiationRevision === preExistingSession.revision;
            if (!preExistingSession && deterministicSessionId) {
              assertSessionQueueReusable({ sessionId: deterministicSessionId }, actor.principal);
            }
            if (preExistingSession) {
              assertOwnedOrAdmin(preExistingSession, actor, admin, `session "${deterministicSessionId}"`);
              assertForumWorkerAuthority(deterministicSessionId);
              if (!recreateCompensated && ['closed', 'draining', 'suspended'].includes(preExistingSession.status)) {
                throw new StateStoreError('conflict', `Session "${deterministicSessionId}" is ${preExistingSession.status} and cannot be instantiated`);
              }
              if (preExistingSession.metadata?.pendingMigrationTargetHostId) {
                throw new StateStoreError(
                  'conflict',
                  `Session "${preExistingSession.sessionId}" has an in-flight migration to "${preExistingSession.metadata.pendingMigrationTargetHostId}" and cannot be re-instantiated`,
                );
              }
              if (
                preExistingSession.machineId !== host.machineId
                || (preExistingSession.metadata?.hostId && preExistingSession.metadata.hostId !== host.hostId)
              ) {
                throw new StateStoreError(
                  'conflict',
                  `Session "${deterministicSessionId}" already belongs to host "${preExistingSession.metadata?.hostId || preExistingSession.machineId}"`,
                );
              }
              assertSessionQueueReusable(preExistingSession, actor.principal);
            }

            // Atomic pre-validation: verify every requested venue's machine & ownership BEFORE contacting Host!
            const venueIds = Array.isArray(params.venueIds) ? [...new Set(params.venueIds.map(String))] : [];
            const seenPrefixes = new Set();
            for (const vid of venueIds) {
              const v = store.getVenue(vid);
              if (!v) throw new StateStoreError('not-found', `Venue not found: ${vid}`);
              assertMachineAuthorized(v.machineId, actor, admin);
              assertOwnedOrAdmin(v, actor, admin, `venue "${vid}"`);
              if (isHomeVenue(v)) {
                throw new StateStoreError('forbidden', 'Attach a home escape hatch separately with explicit admin operator approval');
              }
              assertValidVenuePrefix(v.prefix, StateStoreError, { host });
              if (v.state === 'draining') {
                throw new StateStoreError('conflict', `Venue "${vid}" is draining and cannot be attached`);
              }
              const liveLease = v.lease?.expiresAt && Date.parse(v.lease.expiresAt) > Date.now();
              if (liveLease && v.lease.sessionId && v.lease.sessionId !== deterministicSessionId) {
                throw new StateStoreError('conflict', `Venue "${vid}" holds an active lease for session "${v.lease.sessionId}"`);
              }
              if (seenPrefixes.has(v.prefix)) {
                throw new StateStoreError('conflict', `Duplicate venue prefix "${v.prefix}" in sessions.instantiate request`);
              }
              seenPrefixes.add(v.prefix);
            }

            const currentHost = store.getHost(host.hostId);
            if (!currentHost || ['offline', 'draining'].includes(currentHost.status)) {
              throw new StateStoreError('conflict', `AHP Host "${host.hostId}" is not accepting new sessions`);
            }
            const hostReply = await requestProviderJsonRpc({
              ...hostRpcRoute(host, hostControlService),
              actor,
              request: {
                op: 'session.create',
                sessionId: deterministicSessionId,
                idempotencyKey: idemKey ? `${actor.principal}:${idemKey}` : null,
                ...(actor === routinesActor ? { recoverSession: true } : {}),
                title: typeof params.title === 'string' && params.title.trim() ? params.title.trim() : `Session on ${host.hostId}`,
                model: typeof params.model === 'string' ? params.model : null,
                owner: actor.principal,
                ...(recreateCompensated ? { recreateCompensated: true } : {}),
              },
              timeoutMs: 5000,
            });
            if (!hostReply.ok || typeof hostReply.sessionId !== 'string' || !hostReply.sessionId.trim()) {
              throw new StateStoreError(
                'host-unreachable',
                `AHP Host "${host.hostId}" failed to create/acknowledge session: ${hostReply.message || 'missing acknowledged sessionId'}`,
              );
            }

            const cachedAfterAck = findCachedByIdem();
            if (cachedAfterAck) return cachedAfterAck;

            const sessionId = hostReply.sessionId.trim();
            if (actor === routinesActor && sessionId !== deterministicSessionId) {
              throw new StateStoreError('host-unreachable', 'AHP Host did not acknowledge the reserved routine session ID');
            }
            if (deterministicSessionId && sessionId !== deterministicSessionId) {
              throw new StateStoreError('conflict', 'Host did not acknowledge the requested Session ID');
            }
            return deterministicSessionId
              ? finalizeInstantiation(sessionId, hostReply, venueIds)
              : withSessionLifecycleLock(sessionId, () => finalizeInstantiation(sessionId, hostReply, venueIds));
          };

          const finalizeInstantiation = async (sessionId, hostReply, venueIds) => {
            const existingAfterAck = store.getSession(sessionId);
            if (existingAfterAck) {
              assertOwnedOrAdmin(existingAfterAck, actor, admin, `session "${sessionId}"`);
              assertForumWorkerAuthority(sessionId);
              assertSessionCanInstantiate(existingAfterAck);
              if (
                existingAfterAck.machineId !== host.machineId
                || (existingAfterAck.metadata?.hostId && existingAfterAck.metadata.hostId !== host.hostId)
              ) {
                throw new StateStoreError('conflict', `Host returned sessionId "${sessionId}" belonging to a different host`);
              }
            }
            // Treat a previously failed+closed instantiation as a fresh Host runtime creation so retries reset cleanly!
            const isCompensatedRetry = isCompensatedSessionCreation(existingAfterAck);
            const createdHostSession = !existingAfterAck || isCompensatedRetry;
            const prevSessionStatus = isCompensatedRetry ? null : (existingAfterAck?.status || null);
            const reserved = [];
            const createdByThisAttempt = [];
            const runtimeActiveOrUncertain = new Map();
            let session = null;

            try {
              if (!deterministicSessionId) assertSessionQueueReusable(existingAfterAck ?? { sessionId }, actor.principal);
              if (existingAfterAck && existingAfterAck.status !== 'closed' && existingAfterAck.owner !== actor.principal) {
                assertSessionQueueOwnerChange(existingAfterAck);
              }
              const existingCodenames = new Set(
                store.listSessions({}).map(s => s.metadata?.codename).filter(Boolean),
              );
              const codename = (typeof params.codename === 'string' && isApertureCodename(params.codename))
                ? params.codename.trim()
                : (typeof existingAfterAck?.metadata?.codename === 'string' && existingAfterAck.metadata.codename
                  ? existingAfterAck.metadata.codename
                  : generateApertureCodename({ existing: existingCodenames }));
              session = store.upsertSession({
                sessionId,
                machineId: host.machineId,
                owner: actor.principal,
                provider: 'ahp',
                status: prevSessionStatus || 'starting',
                title: typeof params.title === 'string' && params.title.trim() ? params.title.trim() : `Session on ${host.hostId}`,
                metadata: {
                  ...(isPlainObject(params.metadata) ? params.metadata : {}),
                  codename,
                  hostId: host.hostId,
                  computeId: host.computeId,
                  hostService: host.service,
                  hostRole: host.role,
                  hostAcknowledged: true,
                  instantiationComplete: false,
                  instantiationFailed: false,
                  model: typeof params.model === 'string' ? params.model : null,
                  sessionUri: typeof hostReply.sessionUri === 'string' ? hostReply.sessionUri : `ahp-session:/${sessionId}`,
                  ...(idemKey ? { idempotencyKey: idemKey } : {}),
                },
              }, { resetTaskAdmission: isCompensatedRetry && hostReply.fresh === true });

              for (const vid of venueIds) {
                const att = await withVenueLock(vid, async () => {
                  assertForumWorkerAuthority(sessionId);
                  const { attachment: resAtt, createdByCurrentAttempt } = attachVenueWithComputeGuard(store, {
                    sessionId: session.sessionId,
                    hostId: host.hostId,
                    venueId: vid,
                    owner: actor.principal,
                    runtimeConfirmed: false,
                  });
                  if (createdByCurrentAttempt) createdByThisAttempt.push(resAtt);
                  if (resAtt.status === 'attached') return resAtt;
                  const v = store.getVenue(vid);
                  const route = venueAttachmentRoute(v, resAtt);
                  if (!route) return resAtt;
                  const venueAck = await requestVenueAttachment(store, resAtt, {
                    ...route,
                    createdByCurrentAttempt,
                    actor,
                    request: {
                      op: 'venue.attach',
                      ...venueProjectionOptions(host),
                      sessionId: session.sessionId,
                      venueId: vid,
                      prefix: resAtt.prefix,
                      leaseId: resAtt.leaseId,
                      expiresAt: resAtt.leaseExpiresAt,
                      workspace: v.workspace || null,
                      sourceId: v.sourceId || null,
                      repoAnchor: v.metadata?.repoAnchor ?? null,
                      intendedUpstreamRef: v.metadata?.intendedUpstreamRef ?? null,
                      repo: v.metadata?.repo || null,
                      branch: v.metadata?.branch || null,
                      codename: v.metadata?.codename || null,
                      hostId: host.hostId,
                      hostService: host.service,
                      hostRole: host.role,
                      hostMachineId: host.machineId,
                      sessionUri: session.metadata?.sessionUri || `ahp-session:/${session.sessionId}`,
                    },
                    timeoutMs: 15_000,
                  });
                  if (venueAck.ok === true) {
                    if (createdByCurrentAttempt) {
                      runtimeActiveOrUncertain.set(resAtt.attachmentId, venueAck.attachmentProvider);
                      const projection = confirmedVenueProjection(venueAck, v, resAtt.prefix);
                      validateVenueProjection(store, resAtt, projection);
                      return store.confirmAttachment(resAtt.attachmentId, projection);
                    }
                    return confirmVenueProjection(store, resAtt, { actor, venue: v, ack: venueAck });
                  } else if (venueAck.explicitRejection) {
                    throw new StateStoreError('venue-attach-rejected', `Venue "${vid}" rejected attachment: ${venueAck.message || 'rejected'}`);
                  } else {
                    if (!createdByThisAttempt.some(c => c.attachmentId === resAtt.attachmentId)) createdByThisAttempt.push(resAtt);
                    runtimeActiveOrUncertain.set(resAtt.attachmentId, venueAck.attachmentProvider);
                    throw new StateStoreError('venue-attach-uncertain', `Venue "${vid}" attachment outcome unknown: ${venueAck.message || 'timeout'}`);
                  }
                });
                reserved.push(att);
              }

              session = store.updateSessionStatus(session.sessionId, {
                status: 'active',
                metadata: {
                  ...session.metadata,
                  instantiationComplete: true,
                  instantiationFailed: false,
                },
              }, { freshQueueAdmission: createdHostSession && hostReply.fresh === true });
              if (reserved.some(attachment => attachment.projectionClientId)) notifyVenueProjection(store, session.sessionId, actor);
            } catch (err) {
              let cleanupPending = false;
              for (const created of createdByThisAttempt) {
                await withVenueLock(created.venueId, async () => {
                  if (runtimeActiveOrUncertain.has(created.attachmentId)) {
                    const provider = runtimeActiveOrUncertain.get(created.attachmentId);
                    if (!await cleanupProviderAttachment(store, created, provider, actor, 'instantiate-rollback')) cleanupPending = true;
                  } else {
                    try { store.detachVenue({ attachmentId: created.attachmentId, reason: 'instantiate-rollback' }); } catch {}
                  }
                });
              }
              if (createdHostSession) {
                const known = store.getSession(sessionId);
                const lifecycleGeneration = known ? advanceSessionLifecycle(store, known) : undefined;
                const hostCloseAck = await requestProviderJsonRpc({
                  ...hostRpcRoute(host, hostControlService),
                  actor,
                  request: { op: 'session.close', sessionId, lifecycleGeneration, discardUnregistered: !known, terminal: false },
                  timeoutMs: 2000,
                });
                const hostStopped = hostCloseAck.ok && hostCloseAck.closed === true && hostCloseAck.sessionId === sessionId;
                if (!hostStopped) cleanupPending = true;
                if (session) {
                  try {
                    const compensated = store.updateSessionStatus(session.sessionId, {
                      status: cleanupPending ? 'draining' : 'closed',
                      metadata: {
                        ...session.metadata,
                        hostAcknowledged: false,
                        instantiationComplete: false,
                        instantiationFailed: true,
                        cleanupPending,
                        idempotencyKey: null,
                      },
                    }, { compensatedInstantiation: !cleanupPending, executionEndConfirmed: hostStopped === true });
                    if (hostStopped) reclaimSessionQueue(compensated, actor.principal);
                  } catch {}
                }
              } else if (session && prevSessionStatus) {
                try {
                  store.updateSessionStatus(session.sessionId, {
                    status: prevSessionStatus,
                    metadata: { ...existingAfterAck.metadata },
                  });
                } catch {}
              }
              throw err;
            }

            emitChange('session.instantiated', { sessionId: session.sessionId, hostId: host.hostId, venueCount: reserved.length });
            return {
              session,
              host,
              attachments: reserved,
              deduplicated: hostReply.deduplicated === true,
              hostAcknowledged: true,
              ahpProxyPath: `/api/v1/hosts/${encodeURIComponent(host.hostId)}/ahp`,
            };
          };

          const runGuardedInstantiation = () => (deterministicSessionId
            ? withSessionLifecycleLock(deterministicSessionId, runInstantiation)
            : runInstantiation());

          if (flightKey) {
            const p = runGuardedInstantiation();
            inFlightInstantiations.set(flightKey, p);
            try { result = await p; }
            finally { inFlightInstantiations.delete(flightKey); }
          } else {
            result = await runGuardedInstantiation();
          }
          break;
        }
        case 'sessions.stop': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing session stop');
          }
          if (typeof params.sessionId !== 'string' || !params.sessionId.trim()) {
            throw new StateStoreError('invalid-input', 'sessions.stop requires sessionId');
          }
          if (params.disposeIfClean !== undefined && typeof params.disposeIfClean !== 'boolean') {
            throw new StateStoreError('invalid-input', 'sessions.stop disposeIfClean parameter must be a boolean');
          }
          const sid = params.sessionId.trim();
          result = await routeOperatorAgendaAction(op, store, sid, actor, admin, params);
          if (result) break;
          const requireHostConfirmation = params.requireHostConfirmation === true;
          const suspensionExpiresAt = typeof params.suspensionExpiresAt === 'string' ? params.suspensionExpiresAt : null;
          const stop = async () => {
            assertAgendaWriter?.();
            const sess = store.getSession(sid);
            if (!sess) throw new StateStoreError('not-found', `Session not found: ${sid}`);
            assertMachineAuthorized(sess.machineId, actor, admin);
            if (!hasReloadSessionAuthority(reloadScope, sess)) assertOwnedOrAdmin(sess, actor, admin, `session "${sid}"`);
            if (sess.status === 'closed') {
              if (params.confirmHostSuspension) {
                return { ...await reconcileClosedHosts(store, sess, actor, admin), resumable: false };
              }
              throw new StateStoreError('conflict', `Session "${sid}" is already closed and cannot be suspended`);
            }
            if (pendingIdleRetirement(sess)) {
              throw new StateStoreError('conflict', `Session "${sid}" has idle retirement in progress`);
            }
            if (authority === agendaLifecycleAuthority && params.reason === 'non-llm-wall-clock-cap-reached' && isSettlingClaims(store, sess)) {
              throw new StateStoreError('settlement-recovery-active', 'Deadline retirement is deferred during claim settlement');
            }
            if (![agendaSuspensionAuthority, agendaLifecycleAuthority, agendaRolloutAuthority].includes(authority)
              && findAgendaAssignment(sess)?.status === 'running') {
              throw new StateStoreError('agenda-stop-required',
                `Session "${sid}" belongs to a running Agenda assignment; suspend or complete it through Agenda`);
            }
            const priorBinding = currentSuspensionBinding(store, sess);
            const hostConfirmed = Boolean(priorBinding);
            const pendingMigHostId = typeof sess.metadata?.pendingMigrationTargetHostId === 'string' && sess.metadata.pendingMigrationTargetHostId.trim()
              ? sess.metadata.pendingMigrationTargetHostId.trim()
              : null;
            if (sess.status === 'suspended' && !pendingMigHostId && (!(params.confirmHostSuspension || requireHostConfirmation) || hostConfirmed)) {
              return {
                session: sess,
                hostSuspended: hostConfirmed,
                suspensionBinding: priorBinding,
                detachedVenueIds: [],
                suspendedVenueDescriptors: normalizeSuspendedVenueDescriptors(sess.metadata?.suspendedVenueDescriptors),
                preservedClaims: listSessionCustody(store, sid),
                resumable: true,
                deduplicated: true,
              };
            }
            const lifecycleGeneration = advanceSessionLifecycle(store, sess, assertAgendaWriter);

            const activeAtts = store.listAttachments({ sessionId: sid }).filter(a => a.status === 'attached' || a.status === 'pending');
            let quietSource = null;
            if (reloadScope && !hostConfirmed) {
              const source = store.getHost(sess.metadata.hostId);
              quietSource = suspensionHost(store, sess);
              if (!quietSource) throw new StateStoreError('host-unreachable', 'Source Host provider is unavailable');
              const saved = new Map(savedSuspendedVenues(sess).map(spec => [spec.venueId, spec]));
              for (const { venueId, prefix } of activeAtts) saved.set(venueId, { ...saved.get(venueId), venueId, prefix });
              const savedVenues = [...saved.values()];
              const preservedClaims = listSessionCustody(store, sid);
              const descriptors = describeSuspendedVenues(store, sess, savedVenues, preservedClaims);
              const quiet = await requestSessionLifecycle(store, sid, source, actor, 'session.suspend', 5000, quietSource.registrationId,
                { lifecycleGeneration, requireQuiet: true });
              if (quiet?.ok !== true || quiet.sessionId !== sid || quiet.suspended !== true || quiet.ahpIdle !== true || quiet.queuedTurns !== 0) {
                throw new StateStoreError(quiet?.code || 'session-not-idle', quiet?.message || 'Finish the current turn before reloading guidance');
              }
              // The runtime has stopped. Save all Venue recovery data before contacting any Venue provider.
              const checkpoint = store.getSession(sid);
              if (!checkpoint || !['active', 'idle', 'suspended'].includes(checkpoint.status) || checkpoint.metadata?.hostId !== source.hostId
                || checkpoint.lifecycleGeneration !== lifecycleGeneration) {
                throw new StateStoreError('conflict', `Session "${sid}" changed before the reload checkpoint`);
              }
              store.updateSessionStatus(sid, {
                status: 'suspended', expectedRevision: checkpoint.revision,
                metadata: {
                  hostSuspended: true,
                  suspendedAt: new Date().toISOString(),
                  suspensionExpiresAt,
                  suspendReason: params.reason,
                  suspendedVenues: savedVenues,
                  suspendedVenueIds: [...saved.keys()],
                  suspendedVenueDescriptors: descriptors,
                },
              });
              store.flush();
              emitChange('session.suspension_checkpointed', { sessionId: sid, hostId: source.hostId });
            }

            const detachedSpecs = [];
            for (const att of activeAtts) {
              await withVenueLock(att.venueId, async () => {
                assertAgendaWriter?.();
                const liveAtt = store.findAttachmentForDetach({ attachmentId: att.attachmentId });
                if (!liveAtt || liveAtt.status === 'detached') return;
                const v = store.getVenue(liveAtt.venueId);
                const requiresRuntimeCleanup = requiresVenueRuntimeCleanup(liveAtt, v);
                const disposeIfClean = params.disposeIfClean === true && v?.metadata?.worktreeAssetId
                  && (admin || v.owner === actor.principal);
                let disposal = null;
                if ((requireHostConfirmation || liveAtt.providerTarget !== undefined) && requiresRuntimeCleanup && !v) {
                  throw new StateStoreError('detach-unconfirmed', `Venue "${liveAtt.venueId}" is missing; cannot confirm detach`);
                }
                if (requiresRuntimeCleanup && v) {
                  if (!canAttemptVenueDetach(v, liveAtt)) {
                    try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                    throw new StateStoreError(
                      'detach-unconfirmed',
                      `Venue "${v.venueId}" provider is absent; retained lease and marked venue draining until runtime detach is confirmed`,
                    );
                  }
                  assertAgendaWriter?.();
                  if (disposeIfClean) {
                    assertWorktreeDisposalCompatible(store, v);
                    persistSuspendedVenueSpec(store, sid, liveAtt);
                  }
                  const detAck = await callVenueProvider(v, {
                    actor,
                    request: {
                      op: 'venue.detach', sessionId: sid, venueId: liveAtt.venueId, leaseId: liveAtt.leaseId,
                      ...(v.metadata?.worktreeAssetId ? allocatorWorktreeIdentity(v) : {}),
                      ...(disposeIfClean ? { disposeIfClean: true } : {}),
                    },
                    timeoutMs: disposeIfClean ? 20_000 : 4000,
                  }, liveAtt);
                  assertAgendaWriter?.();
                  if (detAck.ok !== true) {
                    try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                    throw new StateStoreError(
                      'detach-unconfirmed',
                      `Venue "${v.venueId}" did not confirm runtime detach (retained lease as draining): ${detAck.message || 'no reply'}`,
                    );
                  }
                  if (v.metadata?.worktreeAssetId) disposal = detAck.disposal;
                }
                if (!disposeIfClean || !requiresRuntimeCleanup) persistSuspendedVenueSpec(store, sid, liveAtt);
                if (disposal) recordWorktreeDisposal(v, disposal);
                store.detachVenue({ attachmentId: liveAtt.attachmentId, reason: 'session-suspended', cleanupConfirmed: true });
                if (disposal?.disposed === true) store.flush();
                detachedSpecs.push({ venueId: liveAtt.venueId, prefix: liveAtt.prefix });
              });
            }

            const latestBeforeHost = store.getSession(sid);
            if (!latestBeforeHost || latestBeforeHost.status === 'closed') {
              throw new StateStoreError('conflict', `Session "${sid}" became closed before suspension completed`);
            }
            const savedVenues = savedSuspendedVenues(latestBeforeHost);
            const savedVenueIds = savedVenues.map(x => x.venueId);
            assertAgendaWriter?.();

            const hostId = typeof latestBeforeHost.metadata?.hostId === 'string' ? latestBeforeHost.metadata.hostId.trim() : null;
            const hostIdsToSuspend = [...new Set([hostId, pendingMigHostId].filter(Boolean))];
            const confirmedHosts = new Map();
            let sourceHostSuspended = false;
            let pendingMigSuspended = !pendingMigHostId;
            for (const targetId of hostIdsToSuspend) {
              if (quietSource && targetId === sess.metadata.hostId) {
                confirmedHosts.set(targetId, quietSource);
                sourceHostSuspended = true;
                continue;
              }
              const hostRec = store.getHost(targetId);
              if (!hostRec) continue;
              assertMachineAuthorized(hostRec.machineId, actor, admin);
              assertOwnedOrAdmin(hostRec, actor, admin, `host "${hostRec.hostId}"`);
              const hostControlService = typeof hostRec.metadata?.controlService === 'string' && hostRec.metadata.controlService.trim()
                ? hostRec.metadata.controlService.trim()
                : hostRec.service;
              const target = suspensionHost(store, { ...latestBeforeHost, machineId: hostRec.machineId, metadata: { hostId: targetId } });
              if (target || findHostProvider(hostRec, hostControlService)) {
                assertAgendaWriter?.();
                const suspAck = await requestSessionLifecycle(store, sid, hostRec, actor, 'session.suspend', 5000, target?.registrationId, { lifecycleGeneration });
                if (suspAck.ok !== true || (requireHostConfirmation && suspAck.suspended !== true)) {
                  throw new StateStoreError(
                    'host-suspend-failed',
                    `AHP Host "${hostRec.hostId}" did not confirm suspension of session "${sid}": ${suspAck.message || 'no reply'}`,
                  );
                }
                if (targetId === hostId) sourceHostSuspended = true;
                if (targetId === pendingMigHostId) pendingMigSuspended = true;
                if (target && suspAck.suspended === true && suspAck.sessionId === sid) {
                  confirmedHosts.set(targetId, target);
                }
              } else if (targetId === pendingMigHostId && latestBeforeHost.metadata?.migrationStateTransferred === true) {
                throw new StateStoreError(
                  'host-suspend-failed',
                  `Pending migration target AHP Host "${hostRec.hostId}" is offline and cannot confirm suspension of session "${sid}"`,
                );
              }
            }

            if (requireHostConfirmation && !(sourceHostSuspended && pendingMigSuspended)) {
              throw new StateStoreError('host-suspend-failed', `No live AHP Host confirmed suspension of session "${sid}"`);
            }
            assertAgendaWriter?.();
            const latestBeforeWrite = store.getSession(sid);
            if (latestBeforeWrite?.revision !== latestBeforeHost.revision
              || [...confirmedHosts].some(([id, target]) => suspensionHost(store, {
                ...latestBeforeWrite, machineId: target.machineId, metadata: { hostId: id },
              })?.identity !== target.identity)) {
              throw new StateStoreError('conflict', `Session "${sid}" or its Host changed during suspension; retry to confirm`);
            }
            const preservedClaims = listSessionCustody(store, sid);
            const suspendedVenueDescriptors = describeSuspendedVenues(store, latestBeforeWrite, savedVenues, preservedClaims,
              Array.isArray(params.venueDescriptors) ? params.venueDescriptors : []);
            const transferCompleted = latestBeforeWrite.metadata?.migrationStateTransferred === true;
            const canReconcilePending = Boolean(pendingMigHostId && pendingMigSuspended && transferCompleted);
            const shouldClearPending = !pendingMigHostId || canReconcilePending || !transferCompleted;
            const promotedTargetRec = canReconcilePending ? store.getHost(pendingMigHostId) : null;
            const effectiveHostSuspended = promotedTargetRec
              ? pendingMigSuspended
              : (sourceHostSuspended || latestBeforeWrite.metadata?.hostSuspended === true);
            const suspendedMeta = {
              ...(latestBeforeWrite.metadata || {}),
              ...((authority === agendaRolloutAuthority || (authority === agendaLifecycleAuthority && params.reason === 'upgrade-pause'))
                && { pauseKind: 'upgrade' }),
              ...(promotedTargetRec ? {
                hostId: promotedTargetRec.hostId,
                computeId: promotedTargetRec.computeId || promotedTargetRec.hostId,
                hostService: promotedTargetRec.service,
                hostRole: promotedTargetRec.role,
                previousHostId: hostId,
              } : {}),
              pendingMigrationTargetHostId: shouldClearPending ? null : pendingMigHostId,
              ...(shouldClearPending ? { migrationStateTransferred: false, migrationTransferId: null } : {}),
              hostSuspended: effectiveHostSuspended,
              suspendedAt: new Date().toISOString(),
              suspensionExpiresAt,
              suspendReason: typeof params.reason === 'string' && params.reason.trim() ? params.reason.trim().slice(0, 256) : 'operator-stop',
              suspendedVenues: savedVenues,
              suspendedVenueIds: savedVenueIds,
              suspendedVenueDescriptors,
            };
            const updatedSess = promotedTargetRec
              ? store.migrateSessionHost(sid, { status: 'suspended', machineId: promotedTargetRec.machineId, metadata: suspendedMeta, expectedRevision: latestBeforeWrite.revision })
              : store.updateSessionStatus(sid, { status: 'suspended', metadata: suspendedMeta, expectedRevision: latestBeforeWrite.revision });
            const identity = suspensionHost(store, updatedSess)?.identity;
            const confirmedBinding = Boolean(identity && hostIdsToSuspend.length && hostIdsToSuspend.every(id => confirmedHosts.has(id)));
            const hostSuspended = confirmedBinding || (requireHostConfirmation && !identity && sourceHostSuspended && pendingMigSuspended);
            confirmedHostStops.delete(sid);
            const suspensionBinding = confirmedBinding ? randomUUID() : null;
            if (confirmedBinding) {
              if (confirmedHostStops.size >= 1024) confirmedHostStops.delete(confirmedHostStops.keys().next().value);
              confirmedHostStops.set(sid, { revision: updatedSess.revision, identity, binding: suspensionBinding });
            }
            emitChange('session.suspended', { sessionId: sid, detachedVenueIds: savedVenueIds, preservedClaimCount: preservedClaims.length });
            return {
              session: updatedSess,
              hostSuspended,
              suspensionBinding,
              detachedVenueIds: savedVenueIds,
              suspendedVenueDescriptors,
              preservedClaims,
              resumable: true,
            };
          };
          result = await (sid === heldSessionId ? stop() : withSessionLifecycleLock(sid, stop));
          break;
        }
        case 'sessions.resume': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing session resume');
          }
          if (typeof params.sessionId !== 'string' || !params.sessionId.trim()) {
            throw new StateStoreError('invalid-input', 'sessions.resume requires sessionId');
          }
          const sid = params.sessionId.trim();
          result = await routeOperatorAgendaAction(op, store, sid, actor, admin, params);
          if (result) break;
          const resume = async () => {
            assertAgendaWriter?.();
            const sess = store.getSession(sid);
            if (!sess) throw new StateStoreError('not-found', `Session not found: ${sid}`);
            assertMachineAuthorized(sess.machineId, actor, admin);
            if (!hasReloadSessionAuthority(reloadScope, sess)) assertOwnedOrAdmin(sess, actor, admin, `session "${sid}"`);
            if (sess.status === 'closed'
              || (sess.status === 'draining' && sess.metadata?.hostCloseAcknowledged === true)) {
              throw new StateStoreError('conflict', `Session "${sid}" is closed or closing and cannot be resumed; start a new session instead`);
            }
            if (sess.status === 'draining') throw new StateStoreError('conflict', `Session "${sid}" is draining`);
            let settlementRecovery = false;
            if (authority !== agendaContinuationAuthority) {
              const assignment = findAgendaAssignment(sess);
              settlementRecovery = params.recoverForSettlement === true && sess.status === 'suspended'
                && sess.retirementNeedsSettlement === true && assignment?.status === 'running'
                && !assignment.resumePending && !assignment.transitioning
                && params.targetHostId === undefined && params.venueIds === undefined
                && typeof store.listClaims === 'function' && store.listClaims({ sessionId: sid }).some(needsClaimSettlement);
              if (assignment && !settlementRecovery) {
                throw new StateStoreError('agenda-continuation-required',
                  `Session "${sid}" belongs to a live Agenda assignment; resume it through the Agenda scheduler`);
              }
            }
            if (sess.metadata?.hostClosePending === true && !settlementRecovery) {
              throw new StateStoreError('conflict', `Session "${sid}" has a pending close and cannot be resumed`);
            }
            assertForumWorkerAuthority(sid, { resume: true });
            const sourceHostId = typeof sess.metadata?.hostId === 'string' ? sess.metadata.hostId.trim() : null;
            const pendingTargetHostId = typeof sess.metadata?.pendingMigrationTargetHostId === 'string' && sess.metadata.pendingMigrationTargetHostId.trim()
              ? sess.metadata.pendingMigrationTargetHostId.trim()
              : null;
            const reqTargetHostId = typeof params.targetHostId === 'string' && params.targetHostId.trim() ? params.targetHostId.trim() : null;
            if (pendingTargetHostId && reqTargetHostId !== pendingTargetHostId) {
              throw new StateStoreError(
                'conflict',
                `Session "${sid}" has an unconfirmed migration to "${pendingTargetHostId}"; retry sessions.resume with targetHostId="${pendingTargetHostId}" to reconcile instead of creating a second active runtime`,
              );
            }
            const migrating = Boolean(reqTargetHostId && reqTargetHostId !== sourceHostId);
            if (migrating && sess.status !== 'suspended') {
              throw new StateStoreError('conflict', `Session "${sid}" must be suspended before migrating to targetHostId "${reqTargetHostId}" (current status: ${sess.status})`);
            }
            const hostId = migrating ? reqTargetHostId : sourceHostId;
            const hostRec = hostId ? store.getHost(hostId) : null;
            if (!hostRec) {
              throw new StateStoreError('not-found', `AHP Host not found for session "${sid}" (hostId=${hostId || 'none'})`);
            }
            assertMachineAuthorized(hostRec.machineId, actor, admin);
            assertOwnedOrAdmin(hostRec, actor, admin, `host "${hostRec.hostId}"`);
            if (reloadScope && hostRec.guidanceFingerprint?.digest !== params.expectedGuidanceDigest) {
              throw new StateStoreError('conflict', 'Target Host guidance changed; retry reload');
            }
            if (migrating && hostRec.status !== 'online') {
              throw new StateStoreError('conflict', `Target AHP Host "${hostRec.hostId}" is not online (status=${hostRec.status})`);
            }
            const lifecycleGeneration = advanceSessionLifecycle(store, sess, assertAgendaWriter);

            const hostControlService = typeof hostRec.metadata?.controlService === 'string' && hostRec.metadata.controlService.trim()
              ? hostRec.metadata.controlService.trim()
              : hostRec.service;

            let migratedState = null;
            const alreadyTransferredToTarget = Boolean(
              migrating
              && pendingTargetHostId === hostRec.hostId
              && sess.metadata?.migrationStateTransferred === true,
            );
            let migrationTransferId = typeof sess.metadata?.migrationTransferId === 'string' && sess.metadata.migrationTransferId.trim()
              ? sess.metadata.migrationTransferId.trim()
              : null;
            if (migrating && !alreadyTransferredToTarget && (pendingTargetHostId !== hostRec.hostId || !migrationTransferId)) {
              migrationTransferId = randomUUID();
              // Durably fence the pending migration destination BEFORE exporting state from sourceHost
              // so a reconnecting client cannot resume the source Host while transfer is in flight.
              store.updateSessionStatus(sid, {
                status: 'suspended',
                metadata: {
                  ...(store.getSession(sid)?.metadata || {}),
                  pendingMigrationTargetHostId: hostRec.hostId,
                  migrationStateTransferred: false,
                  migrationTransferId,
                },
              });
            }
            if (migrating && !alreadyTransferredToTarget) {
              const sourceHostRec = sourceHostId ? store.getHost(sourceHostId) : null;
              try {
                if (params.skipStateTransfer === true) {
                  if (sourceHostRec) {
                    assertMachineAuthorized(sourceHostRec.machineId, actor, admin);
                    const srcCtrl = typeof sourceHostRec.metadata?.controlService === 'string' && sourceHostRec.metadata.controlService.trim()
                      ? sourceHostRec.metadata.controlService.trim()
                      : sourceHostRec.service;
                    const liveSrc = findHostProvider(sourceHostRec, srcCtrl);
                    if (liveSrc) {
                      const srcSusp = await requestSessionLifecycle(store, sid, sourceHostRec, actor, 'session.suspend', 5000, liveSrc.registrationId, { lifecycleGeneration });
                      if (srcSusp.ok !== true) {
                        throw new StateStoreError('host-suspend-failed', `Source AHP Host "${sourceHostRec.hostId}" did not confirm suspension before skipStateTransfer migration: ${srcSusp.message || 'no reply'}`);
                      }
                    } else if (sess.metadata?.hostSuspended !== true) {
                      throw new StateStoreError('host-suspend-failed', `Source AHP Host "${sourceHostRec.hostId}" is offline without confirmed suspension; refusing skipStateTransfer migration`);
                    }
                  } else if (sess.metadata?.hostSuspended !== true) {
                    throw new StateStoreError('host-suspend-failed', `Source AHP Host "${sourceHostId || 'unknown'}" has not confirmed suspension and is unavailable for skipStateTransfer migration`);
                  }
                } else {
                  if (!sourceHostRec) {
                    throw new StateStoreError('not-found', `Source AHP Host "${sourceHostId}" not found for state export; pass skipStateTransfer: true if state is already present on "${hostRec.hostId}"`);
                  }
                  assertMachineAuthorized(sourceHostRec.machineId, actor, admin);
                  const sourceControlService = typeof sourceHostRec.metadata?.controlService === 'string' && sourceHostRec.metadata.controlService.trim()
                    ? sourceHostRec.metadata.controlService.trim()
                    : sourceHostRec.service;
                  const sourceReg = findHostProvider(sourceHostRec, sourceControlService);
                  if (!sourceReg?.registrationId) {
                    throw new StateStoreError('host-unreachable', `Source AHP Host "${sourceHostRec.hostId}" has no matching registration for state export`);
                  }
                  const exported = await requestProviderJsonRpc({
                    ...hostRpcRoute(sourceHostRec, sourceControlService),
                    registrationId: sourceReg.registrationId,
                    actor,
                    request: { op: 'session.state.export', sessionId: sid },
                    timeoutMs: 30_000,
                    maxReplyBytes: 24 * 1024 * 1024,
                  });
                  if (!exported.ok || !Array.isArray(exported.files)) {
                    throw new StateStoreError('host-unreachable', `Failed exporting session state from "${sourceHostRec.hostId}": ${exported.message || 'unknown error'}`);
                  }
                  const targetReg = findHostProvider(hostRec, hostControlService);
                  if (!targetReg?.registrationId) {
                    throw new StateStoreError('host-unreachable', `Target AHP Host "${hostRec.hostId}" has no matching registration for state import`);
                  }
                  const imported = await requestProviderJsonRpc({
                    ...hostRpcRoute(hostRec, hostControlService),
                    registrationId: targetReg.registrationId,
                    actor,
                    request: {
                      op: 'session.state.import',
                      sessionId: sid,
                      files: exported.files,
                      ...(migrationTransferId ? { transferId: migrationTransferId } : {}),
                      ...(typeof exported.bundleSha256 === 'string' ? { bundleSha256: exported.bundleSha256 } : {}),
                    },
                    timeoutMs: 30_000,
                  });
                  if (!imported.ok) {
                    throw new StateStoreError('host-unreachable', `Failed importing session state onto "${hostRec.hostId}": ${imported.message || 'unknown error'}`);
                  }
                  migratedState = { fileCount: imported.written ?? exported.files.length, totalBytes: imported.totalBytes ?? exported.totalBytes ?? 0 };
                }
                store.updateSessionStatus(sid, {
                  status: 'suspended',
                  metadata: {
                    ...(store.getSession(sid)?.metadata || {}),
                    pendingMigrationTargetHostId: hostRec.hostId,
                    migrationStateTransferred: true,
                    migrationTransferId,
                  },
                });
              } catch (transferErr) {
                // Transfer failed before invoking session.resume on targetHost; safe to release pre-export fence.
                try {
                  store.updateSessionStatus(sid, {
                    status: 'suspended',
                    metadata: {
                      ...(store.getSession(sid)?.metadata || {}),
                      pendingMigrationTargetHostId: null,
                      migrationStateTransferred: false,
                      migrationTransferId: null,
                    },
                  });
                } catch {}
                throw transferErr;
              }
            }

            assertForumWorkerAuthority(sid, { resume: true });
            const resumeAck = await requestSessionLifecycle(store, sid, hostRec, actor, 'session.resume', 10_000, null, {
              lifecycleGeneration, recoverPendingClose: migrating || sess.retirementNeedsSettlement === true,
              ...(reloadScope ? { expectedGuidanceDigest: params.expectedGuidanceDigest } : {}),
            });
            if (!resumeAck.ok) {
              throw new StateStoreError('host-unreachable', `AHP Host "${hostRec.hostId}" failed to resume session "${sid}": ${resumeAck.message || 'unknown error'}`);
            }
            assertForumWorkerAuthority(sid, { resume: true });

            assertAgendaWriter?.();
            const latestBeforeWrite = store.getSession(sid);
            if (!latestBeforeWrite || latestBeforeWrite.status === 'closed') {
              throw new StateStoreError('conflict', `Session "${sid}" was closed concurrently and cannot be resumed`);
            }
            const nowIso = new Date().toISOString();
            const resumedMeta = {
              ...(latestBeforeWrite.metadata || {}),
              pendingMigrationTargetHostId: null,
              migrationStateTransferred: false,
              migrationTransferId: null,
              hostSuspended: false,
              hostCloseAcknowledged: false,
              ...(settlementRecovery && { hostClosePending: false }),
              ...(sess.retirementNeedsSettlement === true && { terminalBoundary: null }),
              ...(migrating ? {
                hostId: hostRec.hostId,
                computeId: hostRec.computeId || hostRec.hostId,
                hostService: hostRec.service,
                hostRole: hostRec.role,
                previousHostId: sourceHostId,
                migratedAt: nowIso,
                ...(migratedState ? { migratedState } : {}),
              } : {}),
              resumedAt: nowIso,
              suspensionExpiresAt: null,
              sessionUri: typeof resumeAck.sessionUri === 'string' ? resumeAck.sessionUri : (latestBeforeWrite.metadata?.sessionUri || `ahp-session:/${sid}`),
            };
            const guidanceReloadReceipt = migrating && reloadScope?.receipt ? {
              ...reloadScope.receipt, sessionOwner: latestBeforeWrite.owner, targetHostId: hostRec.hostId, machineId: hostRec.machineId,
              generation: latestBeforeWrite.generation, lifecycleGeneration, continuationSent: false,
            } : undefined;
            const updatedSess = migrating
              ? store.migrateSessionHost(sid, { status: 'active', machineId: hostRec.machineId, metadata: resumedMeta }, { guidanceReloadReceipt })
              : store.updateSessionStatus(sid, {
                  status: 'active', retirementNeedsSettlement: false, settlementRecoveryActive: settlementRecovery, metadata: resumedMeta,
                });
            if (guidanceReloadReceipt) store.flush();

            const shouldReattach = params.reattachVenues !== false;
            const restoreOwner = hasReloadSessionAuthority(reloadScope, sess) ? reloadScope.sessionOwner : null;
            const savedSpecsMap = new Map();
            if (Array.isArray(latestBeforeWrite.metadata?.suspendedVenues)) {
              for (const entry of latestBeforeWrite.metadata.suspendedVenues) {
                if (entry && typeof entry.venueId === 'string') {
                  savedSpecsMap.set(entry.venueId, { venueId: entry.venueId, prefix: typeof entry.prefix === 'string' ? entry.prefix : null });
                }
              }
            } else if (Array.isArray(latestBeforeWrite.metadata?.suspendedVenueIds)) {
              for (const id of latestBeforeWrite.metadata.suspendedVenueIds) {
                savedSpecsMap.set(String(id), { venueId: String(id), prefix: null });
              }
            }
            const attachments = [];
            const reattachErrors = [];
            const reprovisionRequired = [];
            const cleanDescriptors = [];
            const reprovisioned = [];
            const selectedIds = Array.isArray(params.venueIds) ? new Set(params.venueIds.map(String)) : null;
            const skipVenueIds = new Set();
            const isSelected = vid => selectedIds ? selectedIds.has(vid) : shouldReattach;
            const latestAttachments = new Map();
            if (restoreOwner) {
              for (const attachment of store.listAttachments({ sessionId: sid })) {
                const prior = latestAttachments.get(attachment.venueId);
                if (!prior || (attachment.lifecycleSequence ?? 0) > (prior.lifecycleSequence ?? 0)) {
                  latestAttachments.set(attachment.venueId, attachment);
                }
              }
            }
            const savedOperatorClaims = new Set();
            const reportReprovision = descriptor => {
              if (descriptor.repoKey && descriptor.ref) cleanDescriptors.push(descriptor);
              else reattachErrors.push({ venueId: descriptor.venueId, descriptorId: descriptor.descriptorId, code: 'missing-reprovision-ref' });
            };
            const descriptors = shouldReattach || selectedIds
              ? normalizeSuspendedVenueDescriptors(latestBeforeWrite.metadata?.suspendedVenueDescriptors)
              : [];
            for (const descriptor of descriptors) {
              let vid = descriptor.venueId;
              try {
                if (descriptor.disposedClean) {
                  if (descriptor.venueId) skipVenueIds.add(descriptor.venueId);
                  if (isSelected(descriptor.venueId)) reportReprovision(descriptor);
                  continue;
                }
                if (descriptor.claimId) {
                  const claim = store.getClaim(descriptor.claimId);
                  vid ||= claimVenueId(store, claim);
                  const holdsCustody = claim && (isStandaloneClaim(claim)
                    ? claim.sessionId === sid : threadHoldsCustodyLease(store, claim.threadId, sid));
                  if (!holdsCustody || !isOpenClaim(claim)) {
                    throw new StateStoreError('claim-unavailable', `Saved custody claim "${descriptor.claimId}" is no longer held by this session or its Thread`);
                  }
                  const claimedVenueId = claimVenueId(store, claim);
                  if (restoreOwner && claim.owner === restoreOwner && claimedVenueId
                    && (!descriptor.venueId || descriptor.venueId === claimedVenueId)
                    && (!claim.threadId || store.getThread(claim.threadId)?.owner === restoreOwner)) {
                    assertMachineAuthorized(claim.machineId, actor, admin);
                    savedOperatorClaims.add(claimedVenueId);
                  } else {
                    assertClaimAuthorized(store, claim, actor, admin);
                  }
                  vid = claimedVenueId || vid;
                }
                if (!vid) throw new StateStoreError('not-found', 'Saved descriptor does not identify a preserved Venue');
                if (descriptor.venueId && descriptor.venueId !== vid) skipVenueIds.add(descriptor.venueId);
                if (isSelected(vid) || (descriptor.venueId && isSelected(descriptor.venueId))) {
                  if (selectedIds) selectedIds.add(vid);
                  savedSpecsMap.set(vid, { venueId: vid, prefix: descriptor.prefix || savedSpecsMap.get(vid)?.prefix || null });
                }
              } catch (err) {
                if (descriptor.venueId) skipVenueIds.add(descriptor.venueId);
                if (vid) skipVenueIds.add(vid);
                if (isSelected(vid) || isSelected(descriptor.venueId)) {
                  reattachErrors.push({ venueId: vid, descriptorId: descriptor.descriptorId, code: err.code || 'reattach-error', message: err.message });
                }
              }
            }
            const requestedSpecs = (selectedIds
              ? [...selectedIds].map(vid => savedSpecsMap.get(vid) || { venueId: vid, prefix: null })
              : (shouldReattach ? [...savedSpecsMap.values()] : []))
              .filter(spec => !skipVenueIds.has(spec.venueId));

            for (const spec of requestedSpecs) {
              const vid = spec.venueId;
              try {
                const att = await withVenueLock(vid, async () => {
                  assertAgendaWriter?.();
                  const v = store.getVenue(vid);
                  if (!v) throw new StateStoreError('not-found', `Venue not found: ${vid}`);
                  assertMachineAuthorized(v.machineId, actor, admin);
                  // A saved descriptor alone is not authority: require the session's attachment or current custody claim.
                  const prior = latestAttachments.get(vid);
                  const savedOperatorAttachment = prior && prior.owner === restoreOwner && (!spec.prefix || spec.prefix === prior.prefix)
                    && (prior.status === 'attached' || prior.status === 'pending'
                      || (prior.detachReason === 'session-suspended' && isConfirmedDeliberateDetach(prior)));
                  const restoreSavedOperatorVenue = restoreOwner && (!v.owner || v.owner === restoreOwner) && savedSpecsMap.has(vid) && !isHomeVenue(v)
                    && (savedOperatorAttachment || savedOperatorClaims.has(vid));
                  if (!restoreSavedOperatorVenue) assertOwnedOrAdmin(v, actor, admin, `venue "${vid}"`);
                  assertForumWorkerAuthority(sid, { resume: true });
                  if (v.metadata?.disposedClean === true) {
                    reportReprovision({
                      kind: 'reprovision-clean', disposedClean: true, venueId: vid,
                      intendedUpstreamRef: v.metadata.intendedUpstreamRef ?? null,
                      sourceId: v.sourceId, machineId: v.machineId, prefix: spec.prefix || v.prefix,
                      repoKey: (v.sourceId ? store.getVenueSource(v.sourceId)?.metadata?.repoKey : null)
                        || v.metadata.repoKey || v.metadata.repo || null, ref: v.metadata.branch || null,
                    });
                    return null;
                  }
                  const { attachment: reserved, createdByCurrentAttempt } = attachVenueWithComputeGuard(store, {
                    sessionId: sid,
                    hostId: hostRec.hostId,
                    venueId: vid,
                    prefix: spec.prefix || null,
                    owner: restoreSavedOperatorVenue ? restoreOwner : actor.principal,
                    ttlSec: params.ttlSec || 14400,
                    runtimeConfirmed: false,
                  });
                  if (reserved.status === 'attached') return reserved;
                  const route = venueAttachmentRoute(v, reserved);
                  if (!route) return reserved;
                  const ack = await requestVenueAttachment(store, reserved, {
                    ...route,
                    createdByCurrentAttempt,
                    actor,
                    request: {
                      op: 'venue.attach',
                      ...venueProjectionOptions(hostRec),
                      sessionId: sid,
                      venueId: vid,
                      prefix: reserved.prefix,
                      leaseId: reserved.leaseId,
                      expiresAt: reserved.leaseExpiresAt,
                      workspace: v.workspace || null,
                      sourceId: v.sourceId || null,
                      repoAnchor: v.metadata?.repoAnchor ?? null,
                      intendedUpstreamRef: v.metadata?.intendedUpstreamRef ?? null,
                      repo: v.metadata?.repo || null,
                      branch: v.metadata?.branch || null,
                      codename: v.metadata?.codename || null,
                      hostId: hostRec.hostId,
                      hostService: hostRec.service,
                      hostRole: hostRec.role,
                      hostMachineId: hostRec.machineId,
                      sessionUri: updatedSess.metadata?.sessionUri || `ahp-session:/${sid}`,
                    },
                    timeoutMs: 15_000,
                  });
                  if (ack.ok === true) return confirmVenueProjection(store, reserved, {
                    actor, venue: v, ack, beforeConfirm: assertAgendaWriter,
                  });
                  assertAgendaWriter?.();
                  if (ack.explicitRejection) {
                    try { store.detachVenue({ attachmentId: reserved.attachmentId, reason: 'resume-reattach-rejected' }); } catch {}
                    throw new StateStoreError('venue-attach-failed', `Venue "${vid}" rejected reattach: ${ack.message || 'rejected'}`);
                  }
                  // Uncertain/timeout outcome: retain lease as draining rather than releasing exclusivity!
                  try { store.transitionVenueState(reserved.venueId, { state: 'draining' }); } catch {}
                  throw new StateStoreError('venue-attach-uncertain', `Venue "${vid}" reattach outcome unknown (retained lease as draining): ${ack.message || 'timeout'}`);
                });
                if (att) attachments.push(att);
              } catch (err) {
                reattachErrors.push({ venueId: vid, code: err.code || 'reattach-error', message: err.message });
              }
            }

            for (const descriptor of cleanDescriptors) {
              try {
                const sources = store.listVenueSources(descriptor.machineId ? { machineId: descriptor.machineId } : {})
                  .filter(source => source.kind === 'worktree-root' && source.metadata?.decommissioned !== true
                    && (source.metadata?.repoKey || source.repo) === descriptor.repoKey
                    && (!descriptor.sourceId || source.sourceId === descriptor.sourceId));
                if (sources.length !== 1) throw new StateStoreError('reprovision-source-unavailable', 'Saved repository does not resolve to a unique worktree source');
                const provisioned = await dispatch({
                  op: 'venues.provision',
                  params: {
                    sourceId: sources[0].sourceId, baseRef: descriptor.ref, intendedUpstreamRef: descriptor.intendedUpstreamRef, prefix: descriptor.prefix,
                    sessionId: sid, ttlSec: params.ttlSec,
                    idempotencyKey: `resume-${createHash('sha256').update(JSON.stringify([
                      sid, descriptor.venueId || null, descriptor.repoKey, descriptor.ref, descriptor.prefix, descriptor.intendedUpstreamRef,
                    ])).digest('hex')}`,
                  },
                }, actor, sid);
                if (provisioned.ok !== true || !provisioned.result?.venue) {
                  throw new StateStoreError(provisioned.code || 'reprovision-unconfirmed', provisioned.message || 'Replacement Venue attachment was not confirmed');
                }
                let attachment = provisioned.result.attachment;
                if (attachment?.status !== 'attached') {
                  const attached = await dispatch({ op: 'venues.attach', params: {
                    sessionId: sid, venueId: provisioned.result.venue.venueId, prefix: descriptor.prefix, ttlSec: params.ttlSec,
                  } }, actor, sid);
                  attachment = attached.result;
                  if (attached.ok !== true || attachment?.status !== 'attached') {
                    throw new StateStoreError(attached.code || 'reprovision-unconfirmed', attached.message || 'Replacement Venue attachment was not confirmed');
                  }
                }
                attachments.push(attachment);
                reprovisioned.push({ descriptor, sourceVenueId: descriptor.venueId, venueId: provisioned.result.venue.venueId });
              } catch (err) {
                reprovisionRequired.push(descriptor);
                reattachErrors.push({ venueId: descriptor.venueId, descriptorId: descriptor.descriptorId, code: err.code || 'reprovision-error', message: err.message });
              }
            }
            if (reprovisioned.length) {
              const latest = store.getSession(sid);
              const handled = d => reprovisioned.some(({ descriptor }) =>
                (d.venueId && d.venueId === descriptor.venueId)
                || (d.descriptorId && d.descriptorId === descriptor.descriptorId));
              store.updateSessionStatus(sid, { status: latest.status, metadata: {
                suspendedVenueDescriptors: normalizeSuspendedVenueDescriptors(latest.metadata?.suspendedVenueDescriptors).filter(d => !handled(d)),
                suspendedVenues: (latest.metadata?.suspendedVenues || []).filter(d => !handled(d)),
                suspendedVenueIds: (latest.metadata?.suspendedVenueIds || []).filter(vid => !handled({ venueId: vid })),
              } });
            }

            emitChange('session.resumed', { sessionId: sid, hostId: hostRec.hostId, reattachedCount: attachments.length });
            notifyVenueProjection(store, sid, actor);
            return {
              session: store.getSession(sid) || updatedSess,
              host: hostRec,
              attachments,
              reattachErrors,
              reprovisionRequired,
              reprovisioned,
              ahpProxyPath: `/api/v1/hosts/${encodeURIComponent(hostRec.hostId)}/ahp`,
            };
          };
          result = await (reloadScope ? resume() : withSessionLifecycleLock(sid, resume));
          break;
        }
        case 'sessions.close': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing session close');
          }
          if (typeof params.sessionId !== 'string' || !params.sessionId.trim()) {
            throw new StateStoreError('invalid-input', 'sessions.close requires sessionId');
          }
          if (params.force !== undefined && typeof params.force !== 'boolean') {
            throw new StateStoreError('invalid-input', 'sessions.close force parameter must be a boolean');
          }
          const sid = params.sessionId.trim();
          const agendaAction = routeOperatorAgendaAction(op, store, sid, actor, admin, params);
          if (agendaAction) {
            result = await agendaAction;
            break;
          }
          const requireHostConfirmation = params.requireHostConfirmation === true;
          const force = params.force === true;
          const reason = typeof params.reason === 'string' && params.reason.trim()
            ? params.reason.trim().slice(0, 256)
            : (force ? '' : 'session-closed');
          if (force && !reason) {
            throw new StateStoreError('invalid-input', 'Force-closing a session with unsettled claims requires an explicit reason');
          }

          result = await withSessionLifecycleLock(sid, async () => {
            assertAgendaWriter?.();
            const sess = store.getSession(sid);
            if (!sess) throw new StateStoreError('not-found', `Session not found: ${sid}`);
            assertMachineAuthorized(sess.machineId, actor, admin, { assignedReview: authority === agendaReviewRetirementAuthority });
            if (authority === agendaReviewRetirementAuthority) {
              if (agendaWorker(store, sid)?.principal !== actor.principal) {
                throw new StateStoreError('forbidden', 'Only the assigned reviewer principal may retire the review session');
              }
            } else {
              assertOwnedOrAdmin(sess, actor, admin, `session "${sid}"`);
            }
            if (![agendaRetirementAuthority, agendaReviewRetirementAuthority, agendaLifecycleAuthority].includes(authority)
              && findAgendaAssignment(sess)) {
              throw new StateStoreError('agenda-completion-required', `Session "${sid}" belongs to a live Agenda assignment; use agenda.complete`);
            }
            const staleCloseRevision = params.expectedRevision !== undefined && params.expectedRevision !== sess.revision;
            const continuingClose = params.expectedRevision === sess.closeAcceptedRevision
              && Number.isSafeInteger(sess.closeAcceptedRevision)
              && (['draining', 'closed'].includes(sess.status) || sess.metadata?.hostClosePending === true);
            if ((!staleCloseRevision || continuingClose) && (sess.status !== 'closed' || requireHostConfirmation)) {
              requireBridgeStopConfirmation(sess);
            }
            if (sess.status === 'closed' && (!requireHostConfirmation || sess.hostCloseConfirmed === true)) {
              if (staleCloseRevision && !continuingClose) {
                return { session: sess, hostClosed: hasBridgeSatelliteBinding(sess) ? canReclaimSessionQueue(sess)
                  : (sess.hostCloseConfirmed === true || sess.hostClosedRevision === sess.revision),
                  closed: true, deduplicated: true, releasedClaims: [], detachedVenueIds: [] };
              }
              if (requireHostConfirmation) reclaimSessionQueue(sess, actor.principal);
              const reconciled = requireHostConfirmation ? { session: sess, hostClosed: true }
                : await reconcileClosedHosts(store, sess, actor, admin, params.terminalBoundary);
              return { ...reconciled, closed: true, deduplicated: true, releasedClaims: [], detachedVenueIds: [] };
            }
            if (staleCloseRevision && !continuingClose) {
              throw new StateStoreError('stale-revision', 'Session revision changed');
            }
            if (routineCaller) assertMachineAuthorized(sess.machineId, routineCaller, true);
            const pendingTarget = typeof sess.metadata?.pendingMigrationTargetHostId === 'string' ? sess.metadata.pendingMigrationTargetHostId.trim() : null;
            const targetsToClose = sess.hostLossConfirmed === true ? [] : closeTargetIds(sess);
            const requireHostAck = requireHostConfirmation || actor === routinesActor;
            for (const id of targetsToClose) {
              const host = store.getHost(id);
              if (!host) continue;
              const sameHost = id === sess.metadata?.hostId && host.machineId === sess.machineId;
              const assignedReview = authority === agendaReviewRetirementAuthority && sameHost;
              assertMachineAuthorized(host.machineId, actor, admin, { assignedReview });
              if (routineCaller) assertMachineAuthorized(host.machineId, routineCaller, true);
              if (!assignedReview) assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
            }
            if (pendingIdleRetirement(sess)) {
              throw new StateStoreError('conflict', `Session "${sid}" has idle retirement in progress; retry sessions.retireIdle`);
            }
            if (sessionProvisionLocks.has(sid)) {
              throw new StateStoreError('conflict', `Session "${sid}" has Venue provisioning in progress`);
            }

            const checkBlockingClaims = () => {
              if (getForgeStore?.()?.hasPendingThreadCreate?.(sid)) {
                throw new StateStoreError('requires-settlement', 'Cannot close this Thread while a pull request create is unconfirmed. Retry prs.open with the original parameters and idempotency key to reconcile it.');
              }
              const currentOpen = listSessionCustody(store, sid);
              // Thread-owned custody survives session retirement and NEVER blocks retiring the worker session!
              // Standalone session-only claims (without a Thread owner) still gate closure unless force=true.
              const sessionOnlyOpen = currentOpen.filter(isStandaloneClaim);
              const threadOwnedOpen = currentOpen.filter(c => !isStandaloneClaim(c));
              const blocking = sessionOnlyOpen.filter(
                c => c.dirtyState === 'dirty' || c.dirtyState === 'ahead' || c.status === 'requires-settlement',
              );
              if (blocking.length > 0 && !force) {
                const labels = blocking.map(c => `${c.claimId} (${c.repo || c.resourceId}: ${c.dirtyState})`).join(', ');
                throw new StateStoreError(
                  'requires-settlement',
                  `Cannot close session "${sid}" while ${blocking.length} standalone ownership claim(s) require settlement: ${labels}. Reattach and settle or transfer claims first (or pass force=true with a reason).`,
                  { blockingClaims: blocking },
                );
              }
              return { sessionOnlyOpen, threadOwnedOpen };
            };

            // Pre-flight claim check before draining Venues.
            checkBlockingClaims();

            // Agenda completion validates and settles its own Forum worker binding.
            const forumLease = requireHostConfirmation && findAgendaAssignment(sess) ? null : closeForumLease(sess);
            const retryingClose = sess.status === 'draining' || sess.metadata?.hostClosePending === true;
            if (!retryingClose || !Number.isSafeInteger(sess.closeAcceptedRevision)) {
              store.updateSessionStatus(sid, { status: requireHostConfirmation ? sess.status : 'draining', expectedRevision: sess.revision },
                { closeAcceptedRevision: sess.revision });
            }
            const detachedVenueIds = [];
            let closingHosts = false;
            let knownOpen = false;
            let hostOutcome;
            let claimsAfterDrain;
            try {
              const activeAtts = store.listAttachments({ sessionId: sid }).filter(a => a.status === 'attached' || a.status === 'pending');
              for (const att of activeAtts) {
                await withVenueLock(att.venueId, async () => {
                  assertAgendaWriter?.();
                  const liveAtt = store.findAttachmentForDetach({ attachmentId: att.attachmentId });
                  if (!liveAtt || liveAtt.status === 'detached') return;
                  const v = store.getVenue(liveAtt.venueId);
                  const requiresRuntimeCleanup = requiresVenueRuntimeCleanup(liveAtt, v);
                  if ((requireHostConfirmation || liveAtt.providerTarget !== undefined) && requiresRuntimeCleanup && !v) {
                    throw new StateStoreError('detach-unconfirmed', `Venue "${liveAtt.venueId}" is missing; cannot confirm detach`);
                  }
                  if (requiresRuntimeCleanup && v) {
                    if (!canAttemptVenueDetach(v, liveAtt)) {
                      try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                      throw new StateStoreError(
                        'detach-unconfirmed',
                        `Venue "${v.venueId}" provider is absent; retained lease and marked venue draining until runtime detach is confirmed`,
                      );
                    }
                    const detAck = await callVenueProvider(v, {
                      actor,
                      request: { op: 'venue.detach', sessionId: sid, venueId: liveAtt.venueId, leaseId: liveAtt.leaseId },
                      timeoutMs: 4000,
                    }, liveAtt);
                    assertAgendaWriter?.();
                    if (detAck.ok !== true) {
                      try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                      throw new StateStoreError(
                        'detach-unconfirmed',
                        `Venue "${v.venueId}" did not confirm runtime detach (retained lease as draining): ${detAck.message || 'no reply'}`,
                      );
                    }
                  }
                  if (requireHostConfirmation) persistSuspendedVenueSpec(store, sid, liveAtt);
                  store.detachVenue({ attachmentId: liveAtt.attachmentId, reason: 'session-closed', cleanupConfirmed: true });
                  detachedVenueIds.push(liveAtt.venueId);
                });
              }
              checkBlockingClaims();
              let latest = store.getSession(sid);
              const bridgeStopped = requireBridgeStopConfirmation(latest);
              const acknowledged = !latest.pendingHostCloseIds?.length
                && (bridgeStopped || latest.executionEndConfirmed === true || latest.hostLossConfirmed === true
                  || (latest.metadata?.hostCloseAcknowledged === true && latest.status === 'draining'));
              if (!acknowledged && (targetsToClose.length || requireHostAck) && latest.metadata?.hostClosePending !== true) {
                latest = store.updateSessionStatus(sid, { status: requireHostConfirmation ? latest.status : 'draining', metadata: {
                  hostClosePending: true, hostCloseForumLease: forumLease, terminalLoggingHostId: terminalLoggingHostId(latest),
                }, expectedRevision: latest.revision });
              }
              const lifecycleGeneration = acknowledged ? undefined : advanceSessionLifecycle(store, latest, assertAgendaWriter);
              latest = store.getSession(sid);
              closingHosts = true;
              hostOutcome = acknowledged ? { remaining: [], confirmed: new Map() }
                : await closeSessionHosts(store, latest, actor, admin, targetsToClose, {
                  lifecycleGeneration, assertWriter: assertAgendaWriter, agenda: requireHostConfirmation,
                  assignedReview: authority === agendaReviewRetirementAuthority,
                });
              assertAgendaWriter?.();
              if (!force && (hostOutcome.remaining.length || (requireHostAck && !acknowledged && !targetsToClose.length))) {
                const { remaining, errors, confirmed } = hostOutcome;
                knownOpen = confirmed.size === 0 && remaining.every(id => {
                  const ack = errors.get(id);
                  return ack?.closeRefused === true || (ack?.notSent === true && ack.code !== 'host-unreachable');
                });
                const unreachable = [...errors.values()].some(ack => ack?.code === 'host-unreachable');
                const failed = [...errors.values()].some(ack => ack?.code === 'close-failed');
                const code = requireHostConfirmation ? 'host-close-failed' : remaining.includes(pendingTarget) ? 'host-unreachable'
                  : !failed && (requireHostAck || unreachable) ? 'host-close-unconfirmed' : 'host-close-failed';
                throw new StateStoreError(code,
                  `AHP Host closure was not confirmed for Session "${sid}" (${remaining.join(', ')}); retry sessions.close`);
              }
              const hostClosed = acknowledged || (hostOutcome.confirmed.size > 0 && hostOutcome.remaining.length === 0);
              const noWorker = !hasBridgeSatelliteBinding(latest) && !requireHostAck && !targetsToClose.length
                && (latest.provider !== 'ahp' || (!latest.metadata?.hostAcknowledged && !latest.metadata?.instantiationComplete));
              if (hostClosed || noWorker) {
                // closeSessionHosts already fenced the execution. Agenda allows a concurrent provenance-only
                // refresh, which must survive recording the acknowledgment for subsequent review verification.
                latest = store.getSession(sid);
                latest = store.updateSessionStatus(sid, { status: latest.status, expectedRevision: latest.revision },
                  { executionEndConfirmed: true, bridgeExecutionEndConfirmed: bridgeStopped, pendingHostCloseIds: [] });
                reclaimSessionQueue(latest, actor.principal);
              }
              try {
                claimsAfterDrain = checkBlockingClaims();
              } catch (err) {
                if (hostClosed) {
                  const boundary = terminalBoundaryForClose(latest, terminalBoundaryFromCloseOutcome(latest, hostOutcome), params.terminalBoundary);
                  store.updateSessionStatus(sid, { status: requireHostConfirmation ? 'suspended' : 'draining',
                    ...(requireHostConfirmation ? { retirementNeedsSettlement: true } : {}), metadata: {
                    hostCloseAcknowledged: true, hostClosePending: !requireHostConfirmation, ...(boundary ? { terminalBoundary: boundary } : {}),
                  } });
                }
                throw err;
              }
            } catch (err) {
              // A refusal on a retry cannot prove an earlier close did not reach the Host.
              if (!retryingClose && (!closingHosts || knownOpen)
                && store.getSession(sid)?.status === 'draining') {
                store.updateSessionStatus(sid, { status: sess.status, metadata: {
                  hostClosePending: false, hostCloseForumLease: null, terminalLoggingHostId: null,
                } }, { closeAcceptedRevision: null });
              }
              throw err;
            }
            const { sessionOnlyOpen, threadOwnedOpen } = claimsAfterDrain;
            const releaseClean = params.releaseCleanClaims !== false;
            const releasedClaims = [];
            for (const c of sessionOnlyOpen) {
              if (isReservedForgeClaim(c)) {
                threadOwnedOpen.push(c);
              } else if (force || releaseClean) {
                const rel = store.releaseClaim(c.claimId, { force, reason });
                releasedClaims.push(rel);
              }
            }

            const latestSess = store.getSession(sid) || sess;
            const { remaining, confirmed } = hostOutcome;
            const hostClosed = remaining.length === 0 && (latestSess.bridgeExecutionEndConfirmed === true
              || sess.executionEndConfirmed === true || latestSess.hostLossConfirmed === true
              || latestSess.metadata?.hostCloseAcknowledged === true || confirmed.size > 0);
            const terminalBoundary = terminalBoundaryForClose(latestSess, terminalBoundaryFromCloseOutcome(latestSess, hostOutcome),
              hostClosed || !closeTargetIds(latestSess).length ? params.terminalBoundary : null);
            if (hostClosed) releaseForumRetirementLease(store, sid, forumLease);
            const closedSess = store.updateSessionStatus(sid, {
              status: 'closed',
              hostCloseConfirmed: requireHostConfirmation && hostClosed,
              retirementNeedsSettlement: false,
              settlementRecoveryActive: false,
              expectedRevision: latestSess.revision,
              metadata: {
                ...(latestSess.metadata || {}),
                pendingMigrationTargetHostId: remaining.includes(pendingTarget) ? pendingTarget : null,
                ...(!remaining.includes(pendingTarget) ? { migrationStateTransferred: false, migrationTransferId: null } : {}),
                terminalLoggingHostId: terminalLoggingHostId(latestSess),
                hostCloseForumLease: hostClosed ? null : forumLease,
                closedAt: new Date().toISOString(),
                closeReason: reason,
                hostClosePending: false,
                ...(hostClosed ? { hostCloseAcknowledged: true } : {}),
                suspendedVenues: [],
                suspendedVenueIds: [],
                suspendedVenueDescriptors: [],
                ...(terminalBoundary ? { terminalBoundary } : {}),
              },
            }, { hostClosed, pendingHostCloseIds: remaining });
            reclaimSessionQueue(closedSess, actor.principal);
            emitChange('session.closed', {
              sessionId: sid,
              detachedVenueIds,
              releasedClaimCount: releasedClaims.length,
              preservedThreadClaimCount: threadOwnedOpen.length,
            });
            return {
              session: closedSess,
              closed: true,
              hostClosed,
              detachedVenueIds,
              releasedClaims,
              preservedThreadClaims: threadOwnedOpen,
            };
          });
          break;
        }
        case 'sessions.retireIdle': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing idle session retirement');
          }
          const sid = typeof params.sessionId === 'string' ? params.sessionId.trim() : '';
          if (!sid) throw new StateStoreError('invalid-input', 'sessions.retireIdle requires sessionId');
          result = await withSessionLifecycleLock(sid, async () => {
            const sess = store.getSession(sid);
            if (!sess) throw new StateStoreError('not-found', `Session not found: ${sid}`);
            if (actor === retirementActor && isRecoveryPaused(store)) {
              return { retired: false, session: sess, evaluation: { eligible: false, reason: 'recovery-paused' } };
            }
            if (findAgendaAssignment(sess)) {
              return { retired: false, session: sess, evaluation: { eligible: false, reason: 'agenda-assignment-active' } };
            }
            assertMachineAuthorized(sess.machineId, actor, admin);
            assertOwnedOrAdmin(sess, actor, admin, `session "${sid}"`);
            const bridgeStopped = requireBridgeStopConfirmation(sess);
            if (sess.metadata?.pendingMigrationTargetHostId) {
              return { retired: false, session: sess, evaluation: { eligible: false, reason: 'session-migration-pending' } };
            }
            const pending = pendingIdleRetirement(sess);
            if (sess.status === 'draining' && !pending) {
              return { retired: false, session: sess, evaluation: { eligible: false, reason: 'session-draining' } };
            }
            const atts = pending ? [] : store.listAttachments({ sessionId: sid });
            const evaluation = pending ? { eligible: true, reason: pending.reason, closeImmediately: true } : evaluateIdleSessionRetirement({
              session: sess,
              attachments: atts,
              quietBoundary: params.quietBoundary || {},
            });
            if (!evaluation.eligible) {
              return { retired: false, session: sess, evaluation };
            }
            if (admittedSessionSends.has(sid)) {
              return { retired: false, session: sess, evaluation: { eligible: false, reason: 'host-send-in-progress' } };
            }
            if (sessionProvisionLocks.has(sid)) {
              return { retired: false, session: sess, evaluation: { eligible: false, reason: 'venue-provision-in-progress' } };
            }
            const getBlockingClaims = () => store.listClaims({ sessionId: sid }).filter(
              // Only the allocator's verified disposal settles an open worktree claim automatically.
              c => isOpenClaim(c) && isStandaloneClaim(c)
                && (c.resourceKind === 'worktree' || c.dirtyState !== 'clean' || c.status === 'requires-settlement'),
            );
            const blockedByClaims = blockingClaims => ({
              retired: false,
              session: sess,
              evaluation: { eligible: false, reason: 'standalone-session-dirty-claims-require-settlement' },
              blockingClaims,
            });
            const blocking = getBlockingClaims();
            if (blocking.length) return blockedByClaims(blocking);
            const forumLease = pending && Object.hasOwn(pending, 'forumLease') ? pending.forumLease : forumRetirementLease(sess);
            const intent = pending || {
              id: randomUUID(), priorStatus: sess.status, reason: evaluation.reason,
              idleOnly: evaluation.reason !== 'suspension-ttl-expired',
              closeReason: typeof params.reason === 'string' && params.reason.trim() ? params.reason.trim().slice(0, 256) : evaluation.reason,
              fallbackBoundary: terminalBoundaryForClose(sess, null, params.terminalBoundary),
              forumLease,
            };
            const draining = pending ? sess : store.updateSessionStatus(sid, {
              status: 'draining', expectedRevision: sess.revision, metadata: { idleRetirement: intent },
            });
            const restore = () => store.updateSessionStatus(sid, {
              status: intent.priorStatus, metadata: { idleRetirement: null },
            });
            let hostClose;
            try {
              const latestBlocking = getBlockingClaims();
              if (latestBlocking.length) {
                const restored = pending ? sess : restore();
                return { ...blockedByClaims(latestBlocking), session: restored };
              }
              if (!bridgeStopped && !canReclaimSessionQueue(draining)) {
                advanceSessionLifecycle(store, draining);
                hostClose = await closeHostSession(store.getSession(sid), actor, { required: true, idleOnly: intent.idleOnly, admin, retirementId: intent.id });
              }
            } catch (err) {
              const hostRefused = err.code === 'session-not-idle' || err.detail?.explicitRejection === true;
              if (!pending && hostRefused && pendingIdleRetirement(store.getSession(sid))?.id === intent.id) restore();
              if (err.code === 'session-not-idle') {
                return { retired: false, session: store.getSession(sid), evaluation: { eligible: false, reason: 'host-session-not-idle' } };
              }
              throw err;
            }
            if (hostClose && !hostClose.stillCurrent()) {
              throw new StateStoreError('host-close-failed', `AHP Host or Session changed during closure of "${sid}"; retry retirement`);
            }
            const ended = store.getSession(sid);
            const terminalBoundary = terminalBoundaryForClose(ended, hostClose?.ack.terminalBoundary ?? ended.metadata?.terminalBoundary,
              intent.fallbackBoundary);
            if (bridgeStopped || hostClose || canReclaimSessionQueue(ended) || (!ended.metadata?.hostId && ended.provider !== 'ahp')) {
              const confirmed = store.updateSessionStatus(sid, {
                status: ended.status, expectedRevision: ended.revision,
                ...(terminalBoundary ? { metadata: { terminalBoundary } } : {}),
              }, { executionEndConfirmed: true, bridgeExecutionEndConfirmed: bridgeStopped });
              reclaimSessionQueue(confirmed, actor.principal);
            }
            const lateBlocking = getBlockingClaims();
            if (lateBlocking.length) {
              return { ...blockedByClaims(lateBlocking), session: store.getSession(sid) };
            }
            const latestClaims = store.listClaims({ sessionId: sid });
            const preservedThreadClaims = listSessionCustody(store, sid, forumLease?.threadId)
              .filter(c => !isStandaloneClaim(c) || isReservedForgeClaim(c));
            releaseForumRetirementLease(store, sid, forumLease);
            for (const c of latestClaims.filter(c => isStandaloneClaim(c) && !isReservedForgeClaim(c) && c.resourceKind !== 'worktree'
              && c.status === 'active' && c.dirtyState === 'clean')) {
              store.releaseClaim(c.claimId, { force: false, reason: 'idle-retirement-clean' });
            }
            const latestSess = store.getSession(sid) || sess;
            const closedSess = store.updateSessionStatus(sid, {
              status: 'closed',
              expectedRevision: latestSess.revision,
              metadata: {
                ...(latestSess.metadata || {}),
                closedAt: new Date().toISOString(),
                closeReason: intent.closeReason,
                idleRetirement: null,
                suspensionExpiresAt: null,
                ...(terminalBoundary ? { terminalBoundary } : {}),
              },
            }, { hostClosed: Boolean(hostClose || latestSess.executionEndConfirmed) });
            reclaimSessionQueue(closedSess, actor.principal);
            emitChange('session.retired_idle', { sessionId: sid, reason: evaluation.reason, preservedThreadClaimCount: preservedThreadClaims.length });
            return {
              retired: true,
              session: closedSess,
              evaluation,
              preservedThreadClaims,
            };
          });
          break;
        }
        case 'sessions.checkStateReclamation': {
          const sid = typeof params.sessionId === 'string' ? params.sessionId.trim() : '';
          if (!sid) throw new StateStoreError('invalid-input', 'sessions.checkStateReclamation requires sessionId');
          const sess = store.getSession(sid);
          if (!sess) throw new StateStoreError('not-found', `Session not found: ${sid}`);
          assertMachineAuthorized(sess.machineId, actor, admin);
          assertOwnedOrAdmin(sess, actor, admin, `session "${sid}"`);
          if (sess.status !== 'closed') {
            result = { reclaimable: false, reason: 'session-not-closed', unrecoverableGap: false };
            break;
          }
          if (Array.isArray(sess.pendingHostCloseIds) && sess.pendingHostCloseIds.length > 0) {
            result = { reclaimable: false, reason: 'pending-host-close', unrecoverableGap: false };
            break;
          }
          result = evaluateHostStateReclamation({
            terminalBoundary: sess.metadata?.terminalBoundary?.sourceId === sid ? sess.metadata.terminalBoundary : null,
            accounting: params.accounting || {},
            retentionExpiresAtMs: params.retentionExpiresAtMs ?? null,
          });
          break;
        }
        case 'sessions.send': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing session send');
          }
          const sid = typeof params.sessionId === 'string' ? params.sessionId.trim() : '';
          if (!sid) throw new StateStoreError('invalid-input', 'sessions.send requires sessionId');
          if (typeof params.text !== 'string' || !params.text.trim()) {
            throw new StateStoreError('invalid-input', 'sessions.send requires non-empty text');
          }
          if (params.wait !== undefined && typeof params.wait !== 'boolean') {
            throw new StateStoreError('invalid-input', 'sessions.send wait must be a boolean');
          }
          if (params.flushProjection !== undefined && typeof params.flushProjection !== 'boolean') {
            throw new StateStoreError('invalid-input', 'sessions.send flushProjection must be a boolean');
          }
          const timeoutMs = params.timeoutMs === undefined ? 60_000 : params.timeoutMs;
          if (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120_000) {
            throw new StateStoreError('invalid-input', 'sessions.send timeoutMs must be an integer between 1000 and 120000');
          }
          if (params.idempotencyKey !== undefined && (typeof params.idempotencyKey !== 'string' || !params.idempotencyKey.trim() || params.idempotencyKey.length > 256)) {
            throw new StateStoreError('invalid-input', 'sessions.send idempotencyKey must be a non-empty string of at most 256 characters');
          }
          const wait = params.wait === true;
          function currentChatTarget() {
            const target = resolveChatHost(store, sid, actor, admin, reloadScope);
            if (reloadScope) {
              if (target.hostRec.hostId !== reloadScope.sessionHostId) throw new StateStoreError('conflict', 'Reload continuation Host changed');
              assertMachineAuthorized(target.hostRec.machineId, actor, admin);
              assertOwnedOrAdmin(target.hostRec, actor, admin, `host "${target.hostRec.hostId}"`);
            }
            assertForumWorkerAuthority(sid);
            if (routineCaller) {
              assertMachineAuthorized(target.sess.machineId, routineCaller, true);
              assertMachineAuthorized(target.hostRec.machineId, routineCaller, true);
            }
            if (['closed', 'draining', 'suspended'].includes(target.sess.status) || target.sess.metadata?.hostClosePending === true) {
              throw new StateStoreError('conflict', `Session "${sid}" is ${target.sess.status}; resume it before sending messages`);
            }
            return target;
          }
          const { sess, hostRec, hostControlService } = currentChatTarget();
          // Keys are scoped to the caller so one principal cannot collide with or replay another's sends.
          const scopedIdempotencyKey = typeof params.idempotencyKey === 'string'
            ? createHash('sha256').update(`${actor.principal}\0${params.idempotencyKey.trim()}`).digest('hex')
            : undefined;
          admittedSessionSends.set(sid, (admittedSessionSends.get(sid) || 0) + 1);
          const reply = await requestProviderJsonRpc({
            ...hostRpcRoute(hostRec, hostControlService),
            actor,
            request: { op: 'session.send', sessionId: sid, text: params.text, wait, timeoutMs, idempotencyKey: scopedIdempotencyKey,
              ...(params.flushProjection === true ? { flushProjection: true } : {}),
              ...(actor === routinesActor || reloadScope ? { requireAcknowledgement: true } : {}) },
            timeoutMs: wait || params.flushProjection === true ? timeoutMs + 5000 : 5000,
            maxReplyBytes: MAX_CONTROL_REPLY_BYTES,
            sendUnderLock: send => {
              const admit = () => {
                const current = currentChatTarget();
                if (current.hostRec.hostId !== hostRec.hostId || current.hostRec.revision !== hostRec.revision
                  || current.sess.generation !== sess.generation || current.hostControlService !== hostControlService) {
                  throw new StateStoreError('conflict', `Session "${sid}" changed Host or generation; retry the send`);
                }
                if (current.sess.freshQueueAdmission === true) {
                  store.updateSessionStatus(sid, { status: current.sess.status, expectedRevision: current.sess.revision },
                    { freshQueueAdmission: false });
                }
                send();
              };
              return reloadScope ? admit() : withSessionLifecycleLock(sid, admit);
            },
          }).finally(() => {
            const count = admittedSessionSends.get(sid) - 1;
            if (count > 0) admittedSessionSends.set(sid, count);
            else admittedSessionSends.delete(sid);
          });
          if (reply.ok !== true) {
            throw new StateStoreError(reply.code || 'host-send-failed', `AHP Host "${hostRec.hostId}" did not send to session "${sid}": ${reply.message || 'no reply'}`);
          }
          result = {
            sessionId: sid,
            turnId: reply.turnId,
            status: reply.status,
            waited: wait,
            deduplicated: reply.deduplicated === true,
            reply: reply.reply ?? null,
            truncated: reply.truncated === true,
            toolCalls: reply.toolCalls ?? [],
          };
          break;
        }
        case 'sessions.transcript': {
          const sid = typeof params.sessionId === 'string' ? params.sessionId.trim() : '';
          if (!sid) throw new StateStoreError('invalid-input', 'sessions.transcript requires sessionId');
          const limit = params.limit === undefined ? 50 : params.limit;
          if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
            throw new StateStoreError('invalid-input', 'sessions.transcript limit must be an integer between 1 and 200');
          }
          const { hostRec, hostControlService } = resolveChatHost(store, sid, actor, admin);
          const reply = await requestProviderJsonRpc({
            ...hostRpcRoute(hostRec, hostControlService),
            actor,
            request: { op: 'session.transcript', sessionId: sid, limit },
            timeoutMs: 5000,
            maxReplyBytes: MAX_CONTROL_REPLY_BYTES,
          });
          if (reply.ok !== true) {
            throw new StateStoreError(reply.code || 'host-transcript-failed', `AHP Host "${hostRec.hostId}" could not read transcript for session "${sid}": ${reply.message || 'no reply'}`);
          }
          result = { sessionId: sid, totalTurns: reply.totalTurns, turns: reply.turns };
          break;
        }
        case 'rollout.pauseCheckpoint':
        case 'rollout.pause': {
          result = await withRolloutLock(async () => {
            if (store.readOnly || store.standby) {
              throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing rollout pause');
            }
            const targetHostId = typeof params.hostId === 'string' && params.hostId.trim() ? params.hostId.trim() : null;
            const targetMachineId = typeof params.machineId === 'string' && params.machineId.trim() ? params.machineId.trim() : null;
            if (!targetHostId && !targetMachineId) {
              throw new StateStoreError('invalid-input', 'rollout.pause requires hostId or machineId');
            }
            const waitIdleMs = params.waitIdleMs === undefined ? 30_000 : params.waitIdleMs;
            if (!Number.isInteger(waitIdleMs) || waitIdleMs < 100 || waitIdleMs > 120_000) {
              throw new StateStoreError('invalid-input', 'rollout.pause waitIdleMs must be an integer between 100 and 120000');
            }
            const deferIfBusy = op === 'rollout.pauseCheckpoint' || params.deferIfBusy === true;
            const reason = typeof params.reason === 'string' && params.reason.trim() ? params.reason.trim().slice(0, 256) : 'rolling-upgrade';

            const rawTargetHosts = targetHostId
              ? [store.getHost(targetHostId)].filter(Boolean)
              : store.listHosts({ machineId: targetMachineId });
            const activeSessionHostIds = new Set(
              store.listSessions({})
                .filter(s => s.provider === 'ahp' && ['active', 'idle', 'starting'].includes(s.status))
                .map(s => s.metadata?.hostId || s.machineId)
                .filter(Boolean),
            );
            const targetHosts = targetHostId
              ? rawTargetHosts
              : rawTargetHosts.filter(h => h.status !== 'offline' || activeSessionHostIds.has(h.hostId));
            if (targetHostId && targetHosts.length === 0) {
              throw new StateStoreError('not-found', `AHP Host not found: ${targetHostId}`);
            }
            if (targetMachineId) assertMachineAuthorized(targetMachineId, actor, admin);
            for (const h of targetHosts) {
              assertMachineAuthorized(h.machineId, actor, admin);
              assertOwnedOrAdmin(h, actor, admin, `host "${h.hostId}"`);
            }
            const hostIds = new Set(targetHosts.map(h => h.hostId));

            const listAffectedSessions = () => store.listSessions({}).filter(s => {
              if (s.provider !== 'ahp') return false;
              if (!['active', 'idle', 'starting'].includes(s.status) && !(s.status === 'suspended' && s.agendaAssignmentId)) return false;
              if (!admin && s.owner && s.owner !== actor.principal) return false;
              const sHostId = s.metadata?.hostId || s.machineId;
              if (hostIds.size > 0 && hostIds.has(sHostId)) return true;
              if (targetMachineId) {
                if (s.machineId === targetMachineId) return true;
                const atts = store.listAttachments({ sessionId: s.sessionId }).filter(a => a.status === 'attached' || a.status === 'pending');
                return atts.some(a => store.getVenue(a.venueId)?.machineId === targetMachineId);
              }
              return false;
            });

            const collectRemoteHosts = sessions => {
              const map = new Map();
              for (const s of sessions) {
                assertMachineAuthorized(s.machineId, actor, admin);
                const sHostId = s.metadata?.hostId || s.machineId;
                if (!sHostId || hostIds.has(sHostId) || map.has(sHostId)) continue;
                const rh = store.getHost(sHostId);
                if (rh) {
                  assertMachineAuthorized(rh.machineId, actor, admin);
                  assertOwnedOrAdmin(rh, actor, admin, `host "${rh.hostId}"`);
                  map.set(rh.hostId, rh);
                }
              }
              return [...map.values()];
            };

            const undrainHost = async (h, releaseErrors) => {
              const live = findHostProvider(h);
              if (!live) {
                releaseErrors.push({ hostId: h.hostId, code: 'host-offline', message: `AHP Host "${h.hostId}" offline during host.undrain` });
                return false;
              }
              try {
                const ack = await requestProviderJsonRpc({
                  ...hostRpcRoute(h),
                  actor,
                  request: { op: 'host.undrain' },
                  timeoutMs: 4000,
                });
                if (ack?.ok === false) {
                  releaseErrors.push({ hostId: h.hostId, code: ack.code || 'undrain-failed', message: ack.message || 'host.undrain failed' });
                  return false;
                }
                return true;
              } catch (err) {
                releaseErrors.push({ hostId: h.hostId, code: err?.code || 'undrain-error', message: err?.message || String(err) });
                return false;
              }
            };

            const undrainAllocator = async releaseErrors => {
              if (!targetMachineId) return true;
              const liveAlloc = listLiveProviders({ service: 'venue-allocator', role: 'provider', machineId: targetMachineId })[0];
              if (!liveAlloc) {
                releaseErrors.push({ machineId: targetMachineId, service: 'venue-allocator', code: 'allocator-offline', message: `Venue allocator on "${targetMachineId}" offline during allocator.undrain` });
                return false;
              }
              try {
                  const ack = await requestProviderJsonRpc({
                    service: 'venue-allocator',
                    role: 'provider',
                    machineId: targetMachineId,
                    actor,
                    request: { op: 'allocator.undrain' },
                    timeoutMs: 4000,
                  });
                  if (ack?.ok === false) {
                    releaseErrors.push({ machineId: targetMachineId, service: 'venue-allocator', code: ack.code || 'undrain-failed', message: ack.message || 'allocator.undrain failed' });
                    return false;
                  }
                  const mRec = store.getMachine?.(targetMachineId);
                  if (mRec?.metadata?.allocatorDrained) {
                    store.upsertMachine({ ...mRec, metadata: { ...(mRec.metadata || {}), allocatorDrained: false } });
                  }
                  return true;
              } catch (err) {
                releaseErrors.push({ machineId: targetMachineId, service: 'venue-allocator', code: err?.code || 'undrain-error', message: err?.message || String(err) });
                return false;
              }
            };

            const initialAffected = listAffectedSessions();
            const remoteHosts = collectRemoteHosts(initialAffected);
            const quiescedHosts = [];
            const quiescedRemoteHosts = [];
            const fencedRemoteSessionIds = new Set();
            let allocatorDrained = null;
            let allocatorDrainedByUs = false;

            // Phase 1 (when deferIfBusy=true): fence and wait for idle on every target & remote Host
            // and on the target machine's Venue Allocator WITHOUT disconnecting any sessions.
            if (deferIfBusy) {
              const phase1Deadline = Date.now() + waitIdleMs;
              const allFenceHosts = [...targetHosts, ...remoteHosts];
              const busyHostIds = [];
              const quiesceErrors = [];

              const remoteFenceSessionIdsByHost = new Map();
              for (const s of initialAffected) {
                const sHostId = s.metadata?.hostId || s.machineId;
                if (!sHostId || hostIds.has(sHostId)) continue;
                if (!remoteFenceSessionIdsByHost.has(sHostId)) remoteFenceSessionIdsByHost.set(sHostId, []);
                remoteFenceSessionIdsByHost.get(sHostId).push(s.sessionId);
              }

              await Promise.all(allFenceHosts.map(async h => {
                const live = findHostProvider(h);
                if (!live) {
                  // Under deferIfBusy, an unreachable control provider cannot prove idle/fenced status!
                  busyHostIds.push(h.hostId);
                  quiesceErrors.push({
                    hostId: h.hostId,
                    code: 'host-control-offline',
                    message: `AHP Host "${h.hostId}" control provider is unreachable; deferring checkpoint-safe rollout`,
                  });
                  return;
                }
                quiescedHosts.push(h);
                const isRemote = !hostIds.has(h.hostId);
                if (isRemote) quiescedRemoteHosts.push(h);
                const fenceSessionIds = isRemote ? (remoteFenceSessionIdsByHost.get(h.hostId) || []) : [];
                try {
                  const ack = await requestProviderJsonRpc({
                    ...hostRpcRoute(h),
                    actor,
                    request: {
                      op: 'host.quiesce',
                      waitIdleMs,
                      reason,
                      ...(fenceSessionIds.length > 0 ? { fenceSessionIds } : {}),
                    },
                    timeoutMs: waitIdleMs + 5000,
                  });
                  if (ack?.ok === true && ack.quiet === true) {
                    for (const sid of fenceSessionIds) fencedRemoteSessionIds.add(sid);
                    return;
                  }
                  if (ack?.code === 'unknown-op') {
                    // Legacy Host cannot fence or observe native AHP WebSocket turns; defer under deferIfBusy!
                    busyHostIds.push(h.hostId);
                    quiesceErrors.push({
                      hostId: h.hostId,
                      code: 'quiesce-unsupported',
                      message: `AHP Host "${h.hostId}" does not support host.quiesce; deferring checkpoint-safe rollout`,
                    });
                    return;
                  }
                  if (ack?.ok === true && ack.quiet === false) {
                    busyHostIds.push(h.hostId);
                  } else {
                    busyHostIds.push(h.hostId);
                    quiesceErrors.push({ hostId: h.hostId, code: ack?.code || 'quiesce-failed', message: ack?.message || 'host.quiesce failed' });
                  }
                } catch (err) {
                  busyHostIds.push(h.hostId);
                  quiesceErrors.push({ hostId: h.hostId, code: err?.code || 'quiesce-error', message: err?.message || String(err) });
                }
              }));

              if (busyHostIds.length > 0 || quiesceErrors.length > 0) {
                const releaseErrors = [];
                for (const h of quiescedHosts) {
                  const okUndrain = await undrainHost(h, releaseErrors);
                  if (!okUndrain && !hostIds.has(h.hostId)) {
                    const freshRh = store.getHost(h.hostId) || h;
                    store.upsertHost({
                      ...freshRh,
                      metadata: {
                        ...(freshRh.metadata || {}),
                        needsUndrainForMachine: targetMachineId || freshRh.machineId,
                      },
                    });
                  }
                }
                return {
                  paused: false,
                  deferred: true,
                  reason: quiesceErrors.length > 0 ? 'host-quiesce-unavailable' : 'active-turns-in-progress',
                  hostIds: [...hostIds],
                  machineId: targetMachineId,
                  busyHostIds: [...new Set(busyHostIds)],
                  quiesceErrors,
                  releaseErrors,
                  pausedSessionIds: [],
                  pauseErrors: [],
                };
              }

              if (targetMachineId) {
                const liveAlloc = listLiveProviders({ service: 'venue-allocator', role: 'provider', machineId: targetMachineId })[0];
                if (liveAlloc) {
                  const allocWaitMs = Math.max(500, Math.min(waitIdleMs, phase1Deadline - Date.now()));
                  allocatorDrainedByUs = true;
                  const mRec = store.getMachine?.(targetMachineId);
                  if (mRec) store.upsertMachine({ ...mRec, metadata: { ...(mRec.metadata || {}), allocatorDrained: true } });
                  try {
                    allocatorDrained = await requestProviderJsonRpc({
                      service: 'venue-allocator',
                      role: 'provider',
                      machineId: targetMachineId,
                      actor,
                      request: { op: 'allocator.drain', waitIdleMs: allocWaitMs, reason },
                      timeoutMs: allocWaitMs + 5000,
                    });
                  } catch (err) {
                    allocatorDrained = { ok: false, drained: false, code: err?.code || 'allocator-error', message: err?.message || String(err) };
                  }
                  if (!allocatorDrained || allocatorDrained.ok !== true || allocatorDrained.drained === false) {
                    const releaseErrors = [];
                    await undrainAllocator(releaseErrors);
                    for (const h of quiescedHosts) {
                      const okUndrain = await undrainHost(h, releaseErrors);
                      if (!okUndrain && !hostIds.has(h.hostId)) {
                        const freshRh = store.getHost(h.hostId) || h;
                        store.upsertHost({
                          ...freshRh,
                          metadata: {
                            ...(freshRh.metadata || {}),
                            needsUndrainForMachine: targetMachineId || freshRh.machineId,
                          },
                        });
                      }
                    }
                    return {
                      paused: false,
                      deferred: true,
                      reason: 'allocator-busy',
                      hostIds: [...hostIds],
                      machineId: targetMachineId,
                      busyHostIds: [],
                      allocatorDrained,
                      releaseErrors,
                      pausedSessionIds: [],
                      pauseErrors: [],
                    };
                  }
                }
              }
            }

            // Phase 2: commit allocator + target Host drain, then suspend sessions and detach Venues.
            const pausedSessionIds = [];
            const pauseErrors = [];
            const hostDrainResults = [];
            const drainedOrUncertainTargetHostIds = new Set();
            const failedRemoteSuspends = new Map(); // remoteHostId -> Set<sessionId>

            const rollbackPhase2 = async ({ busyHostIds = [], deferReason = 'host-busy-during-drain' } = {}) => {
              const releaseErrors = [];
              if (allocatorDrainedByUs) await undrainAllocator(releaseErrors);
              for (const h of targetHosts) {
                const fresh = store.getHost(h.hostId) || h;
                if (fresh.status === 'draining') store.upsertHost({ ...fresh, status: 'online' });
                await undrainHost(fresh, releaseErrors);
              }
              // Recover any target-Host sessions that may already have been disconnected or paused before aborting.
              const recoverCandidateIds = new Set(pausedSessionIds);
              if (drainedOrUncertainTargetHostIds.size > 0) {
                for (const s of store.listSessions({})) {
                  if (
                    s.provider === 'ahp'
                    && ['active', 'idle', 'starting'].includes(s.status)
                    && drainedOrUncertainTargetHostIds.has(s.metadata?.hostId || s.machineId)
                  ) {
                    recoverCandidateIds.add(s.sessionId);
                  }
                }
              }
              for (const sid of recoverCandidateIds) {
                try {
                  const latest = store.getSession(sid);
                  if (!latest || latest.status === 'closed') continue;
                  if (findAgendaAssignment(latest)) {
                    await requireAgendaScheduler(store, true).resumeWorker(
                      sid,
                      agendaDispatchOptions(store, actor, admin, { availableWorkerIds: [sid] }),
                      { rollout: true },
                    );
                    continue;
                  }
                  if (latest.status !== 'suspended') {
                    store.updateSessionStatus(sid, {
                      status: 'suspended',
                      metadata: { ...(latest.metadata || {}), pauseKind: 'upgrade', suspendReason: 'rollout-pause-recovery' },
                    });
                  }
                  const res = await dispatchInternal({ op: 'sessions.resume', params: { sessionId: sid, reattachVenues: true } }, actor);
                  if (!res.ok) {
                    releaseErrors.push({ sessionId: sid, code: res.code, message: res.message });
                  } else {
                    const post = store.getSession(sid);
                    if (post) {
                      store.updateSessionStatus(sid, {
                        status: post.status,
                        metadata: { ...(post.metadata || {}), pauseKind: null },
                      });
                    }
                  }
                } catch (err) {
                  releaseErrors.push({ sessionId: sid, code: err?.code || 'recovery-error', message: err?.message || String(err) });
                }
              }
              for (const rh of quiescedRemoteHosts) {
                const pendingIds = [...(failedRemoteSuspends.get(rh.hostId) || [])];
                if (pendingIds.length > 0) {
                  const freshRh = store.getHost(rh.hostId) || rh;
                  store.upsertHost({
                    ...freshRh,
                    metadata: {
                      ...(freshRh.metadata || {}),
                      needsUndrainForMachine: targetMachineId || freshRh.machineId,
                      pendingSuspendSessionIds: pendingIds,
                    },
                  });
                  releaseErrors.push({ hostId: rh.hostId, code: 'remote-suspend-pending', message: `Kept remote Host "${rh.hostId}" fenced while ${pendingIds.length} session(s) await suspend` });
                } else {
                  const okUndrain = await undrainHost(rh, releaseErrors);
                  if (!okUndrain) {
                    const freshRh = store.getHost(rh.hostId) || rh;
                    store.upsertHost({
                      ...freshRh,
                      metadata: {
                        ...(freshRh.metadata || {}),
                        needsUndrainForMachine: targetMachineId || freshRh.machineId,
                      },
                    });
                  }
                }
              }
              return {
                paused: false,
                deferred: true,
                reason: deferReason,
                hostIds: [...hostIds],
                machineId: targetMachineId,
                busyHostIds: [...new Set(busyHostIds)],
                hostDrainResults,
                allocatorDrained,
                releaseErrors,
                pausedSessionIds: [],
                pauseErrors,
              };
            };

            try {
              if (!allocatorDrainedByUs && targetMachineId) {
                const liveAlloc = listLiveProviders({ service: 'venue-allocator', role: 'provider', machineId: targetMachineId })[0];
                if (liveAlloc) {
                  allocatorDrainedByUs = true;
                  const mRec = store.getMachine?.(targetMachineId);
                  if (mRec) store.upsertMachine({ ...mRec, metadata: { ...(mRec.metadata || {}), allocatorDrained: true } });
                  allocatorDrained = await requestProviderJsonRpc({
                    service: 'venue-allocator',
                    role: 'provider',
                    machineId: targetMachineId,
                    actor,
                    request: { op: 'allocator.drain', waitIdleMs, reason },
                    timeoutMs: waitIdleMs + 5000,
                  });
                  if (!allocatorDrained || allocatorDrained.ok !== true || allocatorDrained.drained === false) {
                    if (deferIfBusy) {
                      return await rollbackPhase2({ deferReason: 'allocator-busy' });
                    }
                    await rollbackPhase2({ deferReason: 'allocator-drain-failed' });
                    throw new StateStoreError('rollout-drain-failed', allocatorDrained?.message || 'Venue allocator did not finish draining');
                  }
                }
              }

              for (const h of targetHosts) {
                store.upsertHost({ ...h, status: 'draining' });
                const liveHostProv = findHostProvider(h);
                if (!liveHostProv) {
                  if (deferIfBusy) {
                    return await rollbackPhase2({ busyHostIds: [h.hostId], deferReason: 'host-control-disappeared' });
                  }
                  continue;
                }
                {
                  let drainAck;
                  try {
                    drainAck = await requestProviderJsonRpc({
                      ...hostRpcRoute(h),
                      actor,
                      request: { op: 'host.drain', waitIdleMs, reason, ...(deferIfBusy ? { deferIfBusy: true } : {}) },
                      timeoutMs: waitIdleMs + 5000,
                    });
                  } catch (err) {
                    drainedOrUncertainTargetHostIds.add(h.hostId);
                    drainAck = { ok: false, drained: false, timedOut: true, code: err?.code || 'host-drain-error', message: err?.message || String(err) };
                  }
                  hostDrainResults.push({
                    hostId: h.hostId,
                    ok: drainAck.ok === true,
                    drained: drainAck.drained === true,
                    deferred: drainAck.deferred === true,
                    timedOut: drainAck.timedOut === true,
                  });
                  if (drainAck.deferred === true) {
                    return await rollbackPhase2({ busyHostIds: [h.hostId], deferReason: 'host-busy-during-drain' });
                  }
                  if (drainAck.ok === true && drainAck.drained === true) {
                    drainedOrUncertainTargetHostIds.add(h.hostId);
                  } else {
                    drainedOrUncertainTargetHostIds.add(h.hostId);
                    if (deferIfBusy) {
                      return await rollbackPhase2({ busyHostIds: [h.hostId], deferReason: 'host-drain-incomplete' });
                    }
                    if (drainAck.ok !== true) {
                      await rollbackPhase2({ busyHostIds: [h.hostId], deferReason: 'host-drain-failed' });
                      throw new StateStoreError('rollout-drain-failed', drainAck.message || `AHP Host "${h.hostId}" failed draining`);
                    }
                  }
                }
              }

              // Re-query affected sessions AFTER host.drain and allocator.drain so sessions created
              // mid-drain (e.g. concurrent native createSession) are never missed!
              const allSessions = listAffectedSessions();
              if (deferIfBusy) {
                // If any newly attached remote session appeared after Phase 1 quiesce (not fenced in Phase 1),
                // roll back and defer cleanly before detaching any Venue!
                const unfencedRemote = allSessions.filter(s => {
                  const sHostId = s.metadata?.hostId || s.machineId;
                  return Boolean(sHostId && !hostIds.has(sHostId) && !fencedRemoteSessionIds.has(s.sessionId));
                });
                if (unfencedRemote.length > 0) {
                  return await rollbackPhase2({
                    busyHostIds: [...new Set(unfencedRemote.map(s => s.metadata?.hostId || s.machineId).filter(Boolean))],
                    deferReason: 'new-remote-sessions-discovered',
                  });
                }
              }
              for (const s of allSessions) {
                assertMachineAuthorized(s.machineId, actor, admin);
                const assignment = findAgendaAssignment(s);
                if (assignment) {
                  if (assignment.status === 'running') {
                    await requireAgendaScheduler(store, true).pauseWorker(s.sessionId,
                      worker => stopAgendaWorker(store, actor, worker, agendaRolloutAuthority), { rollout: true });
                    pausedSessionIds.push(s.sessionId);
                  }
                  continue;
                }
                await withSessionLifecycleLock(s.sessionId, async () => {
                  const latest = store.getSession(s.sessionId);
                  if (!latest || latest.status === 'closed' || latest.status === 'suspended') return;
                  const sHostId = latest.metadata?.hostId || latest.machineId;
                  const isRemoteHost = Boolean(sHostId && !hostIds.has(sHostId));
                  const activeAtts = store.listAttachments({ sessionId: s.sessionId }).filter(a => a.status === 'attached' || a.status === 'pending');
                  const detachedSpecs = [];
                  for (const att of activeAtts) {
                    await withVenueLock(att.venueId, async () => {
                      const liveAtt = store.findAttachmentForDetach({ attachmentId: att.attachmentId });
                      if (!liveAtt || liveAtt.status === 'detached') return;
                      const v = store.getVenue(liveAtt.venueId);
                      const requiresRuntimeCleanup = requiresVenueRuntimeCleanup(liveAtt, v);
                      let runtimeDetached = !requiresRuntimeCleanup;
                      if (v && requiresRuntimeCleanup) {
                        if (canAttemptVenueDetach(v, liveAtt)) {
                          const detAck = await callVenueProvider(v, {
                            actor,
                            request: { op: 'venue.detach', sessionId: s.sessionId, venueId: liveAtt.venueId, leaseId: liveAtt.leaseId },
                            timeoutMs: 4000,
                          }, liveAtt).catch(() => ({ ok: false }));
                          runtimeDetached = detAck.ok === true;
                          if (!runtimeDetached) {
                            try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                          }
                        } else {
                          runtimeDetached = false;
                          try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                        }
                      }
                      if (runtimeDetached) {
                        store.detachVenue({ attachmentId: liveAtt.attachmentId, reason: 'upgrade-pause', cleanupConfirmed: true });
                      }
                      detachedSpecs.push({ venueId: liveAtt.venueId, prefix: liveAtt.prefix });
                    });
                  }

                  // For sessions hosted on a remote Host (e.g. rolling a machine's venue-allocator),
                  // suspend the session on its remote Host BEFORE undraining that remote Host!
                  if (isRemoteHost) {
                    const freshRemoteHost = store.getHost(sHostId);
                    if (freshRemoteHost) {
                      assertMachineAuthorized(freshRemoteHost.machineId, actor, admin);
                      assertOwnedOrAdmin(freshRemoteHost, actor, admin, `host "${freshRemoteHost.hostId}"`);
                      const liveRemote = findHostProvider(freshRemoteHost);
                      if (liveRemote) {
                        try {
                          const gen = advanceSessionLifecycle(store, latest);
                          const suspAck = await requestSessionLifecycle(
                            store, s.sessionId, freshRemoteHost, actor, 'session.suspend', 6000, null, { lifecycleGeneration: gen },
                          );
                          if (!suspAck || suspAck.ok !== true) {
                            if (!failedRemoteSuspends.has(freshRemoteHost.hostId)) failedRemoteSuspends.set(freshRemoteHost.hostId, new Set());
                            failedRemoteSuspends.get(freshRemoteHost.hostId).add(s.sessionId);
                            pauseErrors.push({
                              sessionId: s.sessionId,
                              hostId: freshRemoteHost.hostId,
                              code: suspAck?.code || 'remote-suspend-failed',
                              message: suspAck?.message || `Failed suspending session "${s.sessionId}" on remote Host "${freshRemoteHost.hostId}"`,
                            });
                          }
                        } catch (err) {
                          if (!failedRemoteSuspends.has(freshRemoteHost.hostId)) failedRemoteSuspends.set(freshRemoteHost.hostId, new Set());
                          failedRemoteSuspends.get(freshRemoteHost.hostId).add(s.sessionId);
                          pauseErrors.push({
                            sessionId: s.sessionId,
                            hostId: freshRemoteHost.hostId,
                            code: err?.code || 'remote-suspend-error',
                            message: err?.message || String(err),
                          });
                        }
                      }
                    }
                  }

                  const postGen = store.getSession(s.sessionId) || latest;
                  const priorSpecs = Array.isArray(postGen.metadata?.suspendedVenues) ? postGen.metadata.suspendedVenues : [];
                  const mergedMap = new Map(priorSpecs.filter(x => x?.venueId).map(x => [x.venueId, x]));
                  for (const sp of detachedSpecs) mergedMap.set(sp.venueId, sp);
                  const savedVenues = [...mergedMap.values()];
                  store.updateSessionStatus(s.sessionId, {
                    status: 'suspended',
                    metadata: {
                      ...(postGen.metadata || {}),
                      pauseKind: 'upgrade',
                      suspendedAt: new Date().toISOString(),
                      suspendReason: reason,
                      suspendedVenues: savedVenues,
                      suspendedVenueIds: savedVenues.map(x => x.venueId),
                    },
                  });
                  pausedSessionIds.push(s.sessionId);
                });
              }

              // Release temporary quiesce fence on remote Hosts ONLY when all affected sessions on
              // that remote Host confirmed suspension; otherwise persist recovery metadata!
              for (const rh of quiescedRemoteHosts) {
                const pendingIds = [...(failedRemoteSuspends.get(rh.hostId) || [])];
                const freshRh = store.getHost(rh.hostId) || rh;
                if (pendingIds.length > 0) {
                  store.upsertHost({
                    ...freshRh,
                    metadata: {
                      ...(freshRh.metadata || {}),
                      needsUndrainForMachine: targetMachineId || freshRh.machineId,
                      pendingSuspendSessionIds: pendingIds,
                    },
                  });
                  continue;
                }
                const undrainErrs = [];
                const undrained = await undrainHost(freshRh, undrainErrs);
                if (!undrained) {
                  store.upsertHost({
                    ...freshRh,
                    metadata: {
                      ...(freshRh.metadata || {}),
                      needsUndrainForMachine: targetMachineId || freshRh.machineId,
                      pendingSuspendSessionIds: [],
                    },
                  });
                  pauseErrors.push(...undrainErrs);
                }
              }

              emitChange('rollout.paused', { hostIds: [...hostIds], machineId: targetMachineId, pausedSessionIds, reason });
              return {
                paused: true,
                deferred: false,
                reason,
                hostIds: [...hostIds],
                machineId: targetMachineId,
                hostDrainResults,
                allocatorDrained,
                pausedSessionIds,
                pauseErrors,
              };
            } catch (phase2Err) {
              if (phase2Err instanceof StateStoreError && phase2Err.code === 'rollout-drain-failed') throw phase2Err;
              await rollbackPhase2({ deferReason: 'phase2-error' }).catch(() => {});
              throw phase2Err;
            }
          });
          break;
        }
        case 'rollout.resume': {
          result = await withRolloutLock(async () => {
            if (store.readOnly || store.standby) {
              throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing rollout resume');
            }
            const targetHostId = typeof params.hostId === 'string' && params.hostId.trim() ? params.hostId.trim() : null;
            const targetMachineId = typeof params.machineId === 'string' && params.machineId.trim() ? params.machineId.trim() : null;
            if (!targetHostId && !targetMachineId) {
              throw new StateStoreError('invalid-input', 'rollout.resume requires hostId or machineId');
            }
            const targetHosts = targetHostId
              ? [store.getHost(targetHostId)].filter(Boolean)
              : store.listHosts({ machineId: targetMachineId });
            if (targetHostId && targetHosts.length === 0) {
              throw new StateStoreError('not-found', `AHP Host not found: ${targetHostId}`);
            }
            if (targetMachineId) assertMachineAuthorized(targetMachineId, actor, admin);

            const resumeErrors = [];
            const failedHostIds = new Set();

            for (const h of targetHosts) {
              assertMachineAuthorized(h.machineId, actor, admin);
              assertOwnedOrAdmin(h, actor, admin, `host "${h.hostId}"`);
              const wasDraining = h.status === 'draining';
              const liveHostProv = findHostProvider(h);
              if (!liveHostProv) {
                if (wasDraining) {
                  failedHostIds.add(h.hostId);
                  resumeErrors.push({ hostId: h.hostId, code: 'host-offline', message: `Target Host "${h.hostId}" is offline; retaining draining state until host.undrain succeeds` });
                }
                continue;
              }
              try {
                const ack = await requestProviderJsonRpc({
                  ...hostRpcRoute(h),
                  actor,
                  request: { op: 'host.undrain' },
                  timeoutMs: 4000,
                });
                if (ack?.ok === false) {
                  failedHostIds.add(h.hostId);
                  resumeErrors.push({ hostId: h.hostId, code: ack.code || 'undrain-failed', message: ack.message || 'host.undrain failed' });
                  continue;
                }
                if (wasDraining) store.upsertHost({ ...h, status: 'online' });
              } catch (err) {
                failedHostIds.add(h.hostId);
                resumeErrors.push({ hostId: h.hostId, code: err?.code || 'undrain-error', message: err?.message || String(err) });
              }
            }
            if (targetMachineId) {
              const liveAlloc = listLiveProviders({ service: 'venue-allocator', role: 'provider', machineId: targetMachineId })[0];
              const machineRec = store.getMachine?.(targetMachineId) || null;
              const hadAllocatorDrained = Boolean(machineRec?.metadata?.allocatorDrained === true);
              if (!liveAlloc) {
                if (hadAllocatorDrained) {
                  resumeErrors.push({ machineId: targetMachineId, service: 'venue-allocator', code: 'allocator-offline', message: `Venue allocator on "${targetMachineId}" is offline; awaiting allocator.undrain acknowledgement` });
                }
              } else {
                try {
                  const ack = await requestProviderJsonRpc({
                    service: 'venue-allocator',
                    role: 'provider',
                    machineId: targetMachineId,
                    actor,
                    request: { op: 'allocator.undrain' },
                    timeoutMs: 4000,
                  });
                  if (ack?.ok === false) {
                    resumeErrors.push({ machineId: targetMachineId, service: 'venue-allocator', code: ack.code || 'undrain-failed', message: ack.message || 'allocator.undrain failed' });
                  } else if (hadAllocatorDrained && machineRec) {
                    store.upsertMachine({ ...machineRec, metadata: { ...(machineRec.metadata || {}), allocatorDrained: false } });
                  }
                } catch (err) {
                  resumeErrors.push({ machineId: targetMachineId, service: 'venue-allocator', code: err?.code || 'undrain-error', message: err?.message || String(err) });
                }
              }
            }

            const hostIds = new Set(targetHosts.map(h => h.hostId));
            const pausedCandidates = store.listSessions({}).filter(s => {
              if (s.provider !== 'ahp' || s.metadata?.pauseKind !== 'upgrade') return false;
              const hasPendingVenues = Array.isArray(s.metadata?.suspendedVenues) && s.metadata.suspendedVenues.length > 0;
              if (s.status !== 'suspended' && !(s.status === 'active' && hasPendingVenues)) return false;
              if (!admin && s.owner && s.owner !== actor.principal) return false;
              const sHostId = s.metadata?.hostId || s.machineId;
              if (hostIds.size > 0 && hostIds.has(sHostId)) return true;
              if (targetMachineId) {
                if (s.machineId === targetMachineId) return true;
                const savedIds = Array.isArray(s.metadata?.suspendedVenueIds) ? s.metadata.suspendedVenueIds : [];
                return savedIds.some(vid => store.getVenue(vid)?.machineId === targetMachineId);
              }
              return false;
            });

            // Scoped remote-Host undrain recovery: strictly Hosts owning pausedCandidates OR
            // explicitly marked needsUndrainForMachine === targetMachineId.
            const remoteRecoveryMap = new Map();
            for (const s of pausedCandidates) {
              const sHostId = s.metadata?.hostId || s.machineId;
              if (!sHostId || hostIds.has(sHostId) || remoteRecoveryMap.has(sHostId)) continue;
              const rh = store.getHost(sHostId);
              if (rh) remoteRecoveryMap.set(rh.hostId, rh);
            }
            if (targetMachineId) {
              for (const rh of store.listHosts({})) {
                if (hostIds.has(rh.hostId) || remoteRecoveryMap.has(rh.hostId)) continue;
                if (rh.metadata?.needsUndrainForMachine === targetMachineId) {
                  remoteRecoveryMap.set(rh.hostId, rh);
                }
              }
            }

            for (const rh of remoteRecoveryMap.values()) {
              assertMachineAuthorized(rh.machineId, actor, admin);
              assertOwnedOrAdmin(rh, actor, admin, `host "${rh.hostId}"`);
              const pendingSuspendIds = Array.isArray(rh.metadata?.pendingSuspendSessionIds)
                ? rh.metadata.pendingSuspendSessionIds.filter(id => typeof id === 'string' && id.trim())
                : [];
              let suspendPendingFailed = false;
              const stillPending = [];
              for (const psid of pendingSuspendIds) {
                const sRec = store.getSession(psid);
                if (!sRec || sRec.status === 'closed') continue;
                const liveRemote = findHostProvider(rh);
                if (!liveRemote) {
                  suspendPendingFailed = true;
                  stillPending.push(psid);
                  resumeErrors.push({ hostId: rh.hostId, sessionId: psid, code: 'remote-host-offline', message: `Remote Host "${rh.hostId}" offline while confirming suspend of "${psid}"` });
                  continue;
                }
                try {
                  const gen = advanceSessionLifecycle(store, sRec);
                  const ack = await requestSessionLifecycle(
                    store, psid, rh, actor, 'session.suspend', 6000, null, { lifecycleGeneration: gen },
                  );
                  if (!ack || ack.ok !== true) {
                    suspendPendingFailed = true;
                    stillPending.push(psid);
                    resumeErrors.push({ hostId: rh.hostId, sessionId: psid, code: ack?.code || 'remote-suspend-failed', message: ack?.message || `Remote suspend confirmation failed for "${psid}"` });
                  }
                } catch (err) {
                  suspendPendingFailed = true;
                  stillPending.push(psid);
                  resumeErrors.push({ hostId: rh.hostId, sessionId: psid, code: err?.code || 'remote-suspend-error', message: err?.message || String(err) });
                }
              }
              if (suspendPendingFailed) {
                failedHostIds.add(rh.hostId);
                const freshRh = store.getHost(rh.hostId) || rh;
                store.upsertHost({
                  ...freshRh,
                  metadata: { ...(freshRh.metadata || {}), pendingSuspendSessionIds: stillPending },
                });
                continue;
              }
              const liveRemote = findHostProvider(rh);
              if (!liveRemote) {
                if (rh.metadata?.needsUndrainForMachine || pendingSuspendIds.length > 0) {
                  failedHostIds.add(rh.hostId);
                  resumeErrors.push({
                    hostId: rh.hostId,
                    code: 'remote-host-offline',
                    message: `Remote Host "${rh.hostId}" is offline; retaining undrain recovery metadata until acknowledged`,
                  });
                }
                continue;
              }
              try {
                const ack = await requestProviderJsonRpc({
                  ...hostRpcRoute(rh),
                  actor,
                  request: { op: 'host.undrain' },
                  timeoutMs: 4000,
                });
                if (ack?.ok === false) {
                  failedHostIds.add(rh.hostId);
                  resumeErrors.push({ hostId: rh.hostId, code: ack.code || 'undrain-failed', message: ack.message || 'remote host.undrain failed' });
                  continue;
                }
              } catch (err) {
                failedHostIds.add(rh.hostId);
                resumeErrors.push({ hostId: rh.hostId, code: err?.code || 'undrain-error', message: err?.message || String(err) });
                continue;
              }
              if (rh.metadata?.needsUndrainForMachine || pendingSuspendIds.length > 0) {
                const freshRh = store.getHost(rh.hostId) || rh;
                store.upsertHost({
                  ...freshRh,
                  metadata: {
                    ...(freshRh.metadata || {}),
                    needsUndrainForMachine: null,
                    pendingSuspendSessionIds: [],
                  },
                });
              }
            }

            const resumedSessionIds = [];
            for (const s of pausedCandidates) {
              const sHostId = s.metadata?.hostId || s.machineId;
              if (sHostId && failedHostIds.has(sHostId)) {
                resumeErrors.push({
                  sessionId: s.sessionId,
                  hostId: sHostId,
                  code: 'host-recovery-failed',
                  message: `Skipping resume of "${s.sessionId}" because Host "${sHostId}" failed undrain recovery`,
                });
                continue;
              }
              try {
                if (findAgendaAssignment(s)) {
                  await requireAgendaScheduler(store, true).resumeWorker(s.sessionId,
                    agendaDispatchOptions(store, actor, admin, { availableWorkerIds: [s.sessionId], ttlSec: params.ttlSec }), { rollout: true });
                } else {
                  const out = await dispatchInternal({
                    op: 'sessions.resume',
                    params: { sessionId: s.sessionId, reattachVenues: true, ...(params.ttlSec ? { ttlSec: params.ttlSec } : {}) },
                  }, actor);
                  if (!out.ok) {
                    resumeErrors.push({ sessionId: s.sessionId, code: out.code, message: out.message });
                    continue;
                  }
                  const reattachErrs = Array.isArray(out.result?.reattachErrors) ? out.result.reattachErrors : [];
                  if (reattachErrs.length > 0) {
                    resumeErrors.push({
                      sessionId: s.sessionId,
                      code: 'venue-reattach-incomplete',
                      message: `Session "${s.sessionId}" resumed with ${reattachErrs.length} Venue reattachment error(s)`,
                      reattachErrors: reattachErrs,
                    });
                    continue;
                  }
                }
                const latest = store.getSession(s.sessionId);
                if (latest) {
                  store.updateSessionStatus(s.sessionId, {
                    status: latest.status,
                    metadata: { ...(latest.metadata || {}), pauseKind: null },
                  });
                }
                resumedSessionIds.push(s.sessionId);
              } catch (err) {
                resumeErrors.push({ sessionId: s.sessionId, code: err.code || 'resume-error', message: err.message });
              }
            }

            emitChange('rollout.resumed', { hostIds: [...hostIds], machineId: targetMachineId, resumedSessionIds });
            return {
              resumed: true,
              hostIds: [...hostIds],
              machineId: targetMachineId,
              resumedSessionIds,
              resumeErrors,
            };
          });
          break;
        }
        case 'attachments.list': {
          const { limit, offset, ...filter } = params;
          result = applyPagination(visibleVenueAttachments(store, filter, actor, admin), { limit, offset });
          break;
        }
        case 'venues.provision': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Venue provisioning');
          }
          const requestedWorker = typeof params.sessionId === 'string' ? params.sessionId.trim() : '';
          if (requestedWorker && requestedWorker !== heldSessionId) {
            return await withSessionLifecycleLock(requestedWorker, () => dispatchInternal(request, actor, requestedWorker));
          }
          if (requestedWorker) assertForumWorkerAuthority(requestedWorker);
          const reqSourceId = typeof params.sourceId === 'string' && params.sourceId.trim() ? params.sourceId.trim() : null;
          const reqRepo = typeof params.repo === 'string' && params.repo.trim() ? params.repo.trim() : null;
          const reqMachineId = typeof params.machineId === 'string' && params.machineId.trim() ? params.machineId.trim() : null;
          let source = null;
          if (reqSourceId) {
            source = store.getVenueSource(reqSourceId);
            if (!source) throw new StateStoreError('not-found', `Venue source not found: ${reqSourceId}`);
            if (reqMachineId && source.machineId !== reqMachineId) {
              throw new StateStoreError('conflict', `Venue source "${reqSourceId}" belongs to machine "${source.machineId}", not "${reqMachineId}"`);
            }
          } else if (reqRepo) {
            const needle = reqRepo.toLowerCase();
            const candidates = store.listVenueSources(reqMachineId ? { machineId: reqMachineId } : {}).filter(s => {
              const sRepo = typeof s.repo === 'string' ? s.repo.toLowerCase() : '';
              const sId = typeof s.sourceId === 'string' ? s.sourceId.toLowerCase() : '';
              return sRepo === needle || sId === needle || (sRepo && sRepo.endsWith(`/${needle}`));
            });
            if (candidates.length === 0) {
              throw new StateStoreError('not-found', `No declared Venue source matches repo "${reqRepo}"`);
            }
            if (candidates.length > 1) {
              throw new StateStoreError(
                'conflict',
                `Multiple Venue sources match repo "${reqRepo}" (${candidates.map(c => c.sourceId).join(', ')}); pass an explicit sourceId`,
              );
            }
            source = candidates[0];
          } else {
            throw new StateStoreError('invalid-input', 'venues.provision requires sourceId or repo');
          }

          assertMachineAuthorized(source.machineId, actor, admin);
          assertVenueSourceAllocatable(source, actor, admin);

          const targetSessionId = typeof params.sessionId === 'string' && params.sessionId.trim() ? params.sessionId.trim() : null;
          const explicitPrefix = typeof params.prefix === 'string' && params.prefix.trim() ? params.prefix.trim() : null;
          if (explicitPrefix) assertValidVenuePrefix(explicitPrefix, StateStoreError);
          const reqBranch = typeof params.branch === 'string' && params.branch.trim() ? params.branch.trim() : null;
          const reqBaseRef = typeof params.baseRef === 'string' && params.baseRef.trim()
            ? params.baseRef.trim()
            : (typeof source.metadata?.defaultBranch === 'string' && source.metadata.defaultBranch.trim()
              ? source.metadata.defaultBranch.trim()
              : null);
          const provIdemKey = typeof params.idempotencyKey === 'string' && params.idempotencyKey.trim()
            ? params.idempotencyKey.trim()
            : null;
          const scopedIdemKey = provIdemKey ? `${actor.principal}\0${provIdemKey}` : null;
          const requestedUpstream = Object.hasOwn(params, 'intendedUpstreamRef') ? params.intendedUpstreamRef : undefined;
          if (requestedUpstream !== undefined && requestedUpstream !== null
            && (typeof requestedUpstream !== 'string' || !requestedUpstream.trim()
              || requestedUpstream.startsWith('-') || /\s/u.test(requestedUpstream))) {
            throw new StateStoreError('invalid-input', 'intendedUpstreamRef must be a Git ref or null');
          }
          const provFingerprint = JSON.stringify({
            sourceId: source.sourceId,
            machineId: source.machineId,
            repoKey: source.metadata?.repoKey || null,
            sessionId: targetSessionId,
            branch: reqBranch,
            baseRef: reqBaseRef,
            intendedUpstreamRef: requestedUpstream,
            prefix: explicitPrefix,
          });

          const getCommOp = (opId) => (typeof store.getCommissioningOp === 'function'
            ? store.getCommissioningOp(opId)
            : (pendingCommissioningOps.get(opId) || null));
          const listCommOps = (filter) => (typeof store.listCommissioningOps === 'function'
            ? store.listCommissioningOps(filter)
            : [...pendingCommissioningOps.values()].filter(op =>
              (!filter?.owner || op.owner === filter.owner)
              && (!filter?.idempotencyKey || op.idempotencyKey === filter.idempotencyKey)));
          const saveCommOp = (record) => {
            if (typeof store.upsertCommissioningOp === 'function') {
              return store.upsertCommissioningOp(record);
            }
            pendingCommissioningOps.set(record.operationId, structuredClone(record));
            const terminal = [...pendingCommissioningOps.values()]
              .filter(o => o && o.status === 'ready')
              .sort((a, b) => String(a.completedAt || a.updatedAt || '').localeCompare(String(b.completedAt || b.updatedAt || '')));
            while (terminal.length > 256) {
              const victim = terminal.shift();
              if (victim) pendingCommissioningOps.delete(victim.operationId);
            }
            return record;
          };

          const resumeGwOpId = typeof params._gatewayOperationId === 'string' && params._gatewayOperationId.trim()
            ? params._gatewayOperationId.trim()
            : null;
          let existingResumeOp = null;
          if (resumeGwOpId) {
            existingResumeOp = getCommOp(resumeGwOpId);
            if (!existingResumeOp) {
              throw new StateStoreError('not-found', `Unknown commissioning operationId: "${resumeGwOpId}"`);
            }
            if (!admin && existingResumeOp.owner !== actor.principal) {
              throw new StateStoreError('forbidden', `Commissioning operation "${resumeGwOpId}" belongs to another principal`);
            }
            if (typeof params._gatewayResumeToken !== 'string' || params._gatewayResumeToken.trim() !== existingResumeOp.resumeToken) {
              throw new StateStoreError('forbidden', `Invalid resumeToken for commissioning operation "${resumeGwOpId}"`);
            }
            if (existingResumeOp.sourceId !== source.sourceId || existingResumeOp.machineId !== source.machineId) {
              throw new StateStoreError(
                'forbidden',
                `Commissioning operation "${resumeGwOpId}" does not match source "${source.sourceId}" on "${source.machineId}"`,
              );
            }
            const currentRepoKey = source.metadata?.repoKey || null;
            if ((existingResumeOp.repoKey || null) !== currentRepoKey) {
              throw new StateStoreError(
                'conflict',
                `Commissioning operation "${resumeGwOpId}" repoKey ("${existingResumeOp.repoKey || ''}") no longer matches current source declaration ("${currentRepoKey || ''}")`,
              );
            }
            if (existingResumeOp.status === 'ready' && existingResumeOp.terminalResult) {
              result = { ...existingResumeOp.terminalResult, deduplicated: true };
              break;
            }
          }

          const resolvePersistedReplay = () => {
            if (!scopedIdemKey) return null;
            const cached = completedProvisions.get(scopedIdemKey);
            if (cached) {
              if (cached.fingerprint !== provFingerprint) {
                throw new StateStoreError('conflict', `Idempotency key "${provIdemKey}" was already used with different provisioning parameters`);
              }
              const liveVenue = store.getVenue(cached.result.venue.venueId) || cached.result.venue;
              const liveAtt = cached.result.attachment
                ? store.listAttachments({ sessionId: cached.result.attachment.sessionId }).find(a => a.attachmentId === cached.result.attachment.attachmentId) || cached.result.attachment
                : null;
              return { ...cached.result, venue: liveVenue, attachment: liveAtt, deduplicated: true };
            }
            // Replay existing pending or completed commissioning operations for the same principal + idempotencyKey!
            const matchingOp = listCommOps({ owner: actor.principal, idempotencyKey: provIdemKey })[0] || null;
            if (matchingOp) {
              assertMachineAuthorized(matchingOp.machineId, actor, admin);
              if (
                matchingOp.sourceId !== source.sourceId
                || matchingOp.machineId !== source.machineId
                || (matchingOp.repoKey || null) !== (source.metadata?.repoKey || null)
                || (matchingOp.fingerprint && matchingOp.fingerprint !== provFingerprint)
              ) {
                throw new StateStoreError('conflict', `Idempotency key "${provIdemKey}" was already used with different provisioning parameters, machine, or repository identity`);
              }
              if (matchingOp.status === 'ready' && matchingOp.terminalResult) {
                return { ...matchingOp.terminalResult, deduplicated: true };
              }
              if (matchingOp.status === 'converging' && (!resumeGwOpId || matchingOp.operationId !== resumeGwOpId)) {
                return {
                  status: 'converging',
                  resumable: true,
                  operationId: matchingOp.operationId,
                  resumeToken: matchingOp.resumeToken,
                  pollAfterMs: matchingOp.pollAfterMs || 3000,
                  sourceId: matchingOp.sourceId,
                  machineId: matchingOp.machineId,
                  detail: matchingOp.detail || 'Compute is converging; resume with venue.commission(operationId, resumeToken)',
                  deduplicated: true,
                };
              }
            }
            // Recover across Hub restarts from persisted venue metadata.
            const persistedVenue = store.listVenues({ sourceId: source.sourceId }).find(
              v => v.owner === actor.principal && v.metadata?.provisionIdempotencyKey === provIdemKey,
            );
            if (persistedVenue) {
              if (persistedVenue.metadata?.provisionFingerprint && persistedVenue.metadata.provisionFingerprint !== provFingerprint) {
                throw new StateStoreError('conflict', `Idempotency key "${provIdemKey}" was already used with different provisioning parameters`);
              }
              const persistedAtt = targetSessionId
                ? store.listAttachments({ sessionId: targetSessionId, venueId: persistedVenue.venueId })
                    .find(a => a.status === 'pending' || a.status === 'attached') || null
                : null;
              const persistedWt = persistedVenue.metadata?.worktreeAssetId
                ? store.listAssets({ kind: 'worktree', machineId: persistedVenue.machineId })
                    .find(a => a.assetId === persistedVenue.metadata.worktreeAssetId) || null
                : null;
              const claim = persistedWt ? store.listClaims({ resourceKind: 'worktree', resourceId: persistedWt.assetId })
                .find(c => c.venueId === persistedVenue.venueId && ['active', 'requires-settlement'].includes(c.status)) || null : null;
              return { source, worktree: persistedWt, venue: persistedVenue, attachment: persistedAtt, claim, deduplicated: true };
            }
            return null;
          };

          if (scopedIdemKey && inFlightProvisions.has(scopedIdemKey)) {
            const inflight = inFlightProvisions.get(scopedIdemKey);
            if (inflight.fingerprint !== provFingerprint) {
              throw new StateStoreError('conflict', `Concurrent idempotency key "${provIdemKey}" used with different parameters`);
            }
            result = { ...(await inflight.promise), deduplicated: true };
            break;
          }
          const replayHit = resolvePersistedReplay();
          if (replayHit) {
            result = replayHit;
            break;
          }

          const executeProvision = async () => {
            const replayInLock = resolvePersistedReplay();
            if (replayInLock) return replayInLock;

            let targetSession = null;
            let resolvedHost = null;
            if (targetSessionId) {
              targetSession = store.getSession(targetSessionId);
              if (!targetSession) throw new StateStoreError('not-found', `Target session not found: ${targetSessionId}`);
              if (targetSession.status === 'closed' || targetSession.status === 'draining') {
                throw new StateStoreError('conflict', `Target session "${targetSessionId}" is ${targetSession.status} and cannot accept new venues`);
              }
              assertMachineAuthorized(targetSession.machineId, actor, admin);
              assertForumWorkerAuthority(targetSession.sessionId);
              assertOwnedOrAdmin(targetSession, actor, admin, `session "${targetSessionId}"`);
              if (typeof targetSession.metadata?.hostId === 'string' && targetSession.metadata.hostId.trim()) {
                resolvedHost = store.getHost(targetSession.metadata.hostId.trim());
                if (!resolvedHost) {
                  throw new StateStoreError('not-found', `Session "${targetSessionId}" references unknown host "${targetSession.metadata.hostId}"`);
                }
                if (resolvedHost.machineId !== targetSession.machineId) {
                  throw new StateStoreError('conflict', `Session "${targetSessionId}" host binding does not match machine "${targetSession.machineId}"`);
                }
                assertMachineAuthorized(resolvedHost.machineId, actor, admin);
                assertOwnedOrAdmin(resolvedHost, actor, admin, `host "${resolvedHost.hostId}"`);
              }
            }

            const savedResumePrefix = (existingResumeOp && typeof existingResumeOp.providerPrefix === 'string' && existingResumeOp.providerPrefix.trim())
              ? existingResumeOp.providerPrefix.trim()
              : null;
            let requestedPrefix = savedResumePrefix
              || explicitPrefix
              || (typeof source.defaultPrefix === 'string' && source.defaultPrefix.trim() ? source.defaultPrefix.trim() : null);

            if (targetSession && requestedPrefix) {
              assertValidVenuePrefix(requestedPrefix, StateStoreError, { host: resolvedHost });
              const activePrefixes = new Set(
                store.listAttachments({ sessionId: targetSession.sessionId })
                  .filter(a => a.status === 'pending' || a.status === 'attached')
                  .map(a => a.prefix),
              );
              // Also reserve prefixes held by converging commissioning operations targeting this session!
              for (const pendingOp of listCommOps({ status: 'converging' })) {
                if (existingResumeOp && pendingOp.operationId === existingResumeOp.operationId) continue;
                if (pendingOp.params?.sessionId === targetSession.sessionId && pendingOp.providerPrefix) {
                  activePrefixes.add(pendingOp.providerPrefix);
                }
              }
              if (activePrefixes.has(requestedPrefix)) {
                if (explicitPrefix || savedResumePrefix) {
                  throw new StateStoreError(
                    'prefix-collision',
                    `Tool prefix "${requestedPrefix}" is already attached or reserved on session "${targetSession.sessionId}"`,
                  );
                }
                // Truncate base so `<base>_<suffix>` always fits within the 32-char venue prefix limit.
                let suffix = 2;
                let candidate = null;
                while (suffix <= 10_000) {
                  const sufStr = `_${suffix}`;
                  const maxBaseLen = Math.max(2, 32 - sufStr.length);
                  const truncatedBase = requestedPrefix.slice(0, maxBaseLen).replace(/_+$/u, '') || 'v';
                  const tryPrefix = `${truncatedBase}${sufStr}`;
                  if (!activePrefixes.has(tryPrefix)) {
                    candidate = assertValidVenuePrefix(tryPrefix, StateStoreError);
                    break;
                  }
                  suffix += 1;
                }
                if (!candidate) {
                  throw new StateStoreError('prefix-collision', `Unable to find free prefix derived from "${requestedPrefix}"`);
                }
                requestedPrefix = candidate;
              }
            }

            const { service: allocatorSvc, role: allocatorRole } = getVenueAllocatorRouting(source);
            const liveAllocator = listLiveProviders({ service: allocatorSvc, role: allocatorRole, machineId: source.machineId })[0];
            if (!liveAllocator) {
              throw new StateStoreError(
                'allocator-unreachable',
                `No live "${allocatorSvc}" (${allocatorRole}) provider registered on machine "${source.machineId}"`,
              );
            }

            const effectiveOwner = existingResumeOp ? existingResumeOp.owner : actor.principal;
            const allocReply = await requestProviderJsonRpc({
              service: allocatorSvc,
              role: allocatorRole,
              machineId: source.machineId,
              actor,
              request: {
                op: 'venue.provision',
                sourceId: source.sourceId,
                repo: source.repo || reqRepo || null,
                repoKey: source.metadata?.repoKey || null,
                ...(source.path ? { path: source.path } : {}),
                kind: source.kind,
                ...(source.defaultPrefix ? { defaultPrefix: source.defaultPrefix } : {}),
                branch: reqBranch,
                baseRef: reqBaseRef,
                intendedUpstreamRef: requestedUpstream,
                prefix: requestedPrefix,
                sessionId: targetSessionId,
                owner: effectiveOwner,
                idempotencyKey: provIdemKey ? `${effectiveOwner}:${provIdemKey}` : null,
                sourceMetadata: source.metadata || {},
                metadata: isPlainObject(params.metadata) ? params.metadata : {},
                ...(typeof params.operationId === 'string' && params.operationId.trim() ? { operationId: params.operationId.trim() } : {}),
                ...(typeof params.resumeToken === 'string' && params.resumeToken.trim() ? { resumeToken: params.resumeToken.trim() } : {}),
              },
              timeoutMs: 45_000,
            });
            if (allocReply.ok && (allocReply.status === 'pending' || allocReply.status === 'converging')) {
              const hasProviderHandle = typeof allocReply.operationId === 'string' && allocReply.operationId.trim().length > 0
                && typeof allocReply.resumeToken === 'string' && allocReply.resumeToken.trim().length > 0;
              const hasStableDedup = Boolean(provIdemKey);
              const pollAfterMs = Number.isInteger(allocReply.pollAfterMs) && allocReply.pollAfterMs >= 500 ? allocReply.pollAfterMs : 3000;
              if (!hasProviderHandle && !hasStableDedup) {
                return {
                  status: 'converging',
                  resumable: false,
                  operationId: null,
                  resumeToken: null,
                  pollAfterMs,
                  sourceId: source.sourceId,
                  machineId: source.machineId,
                  detail: allocReply.detail || 'Compute is converging, but provider returned no resumable handle and no idempotencyKey was supplied; cannot safely resume',
                };
              }
              // Always use a Gateway-generated handle (reusing only a verified existing resume handle)
              // and persist correlation + idempotencyKey/fingerprint so retries and restarts are deduplicated!
              const opId = existingResumeOp ? existingResumeOp.operationId : `comm-${randomUUID()}`;
              const rTok = existingResumeOp ? existingResumeOp.resumeToken : `res-${randomUUID()}`;
              const detail = allocReply.detail || 'Compute is converging; resume with venue.commission(operationId, resumeToken)';
              const opRecord = {
                operationId: opId,
                resumeToken: rTok,
                status: 'converging',
                owner: existingResumeOp ? existingResumeOp.owner : actor.principal,
                sourceId: source.sourceId,
                machineId: source.machineId,
                repoKey: source.metadata?.repoKey || null,
                providerPrefix: requestedPrefix || null,
                idempotencyKey: provIdemKey || existingResumeOp?.idempotencyKey || null,
                fingerprint: provFingerprint,
                pollAfterMs,
                detail,
                providerOperationId: hasProviderHandle ? allocReply.operationId.trim() : (existingResumeOp?.providerOperationId || null),
                providerResumeToken: hasProviderHandle ? allocReply.resumeToken.trim() : (existingResumeOp?.providerResumeToken || null),
                params: {
                  sourceId: source.sourceId,
                  machineId: source.machineId,
                  ...(reqBranch ? { branch: reqBranch } : {}),
                  ...(reqBaseRef ? { baseRef: reqBaseRef } : {}),
                  ...(requestedUpstream !== undefined ? { intendedUpstreamRef: requestedUpstream } : {}),
                  // Preserve caller's original prefix (NOT defaulted source.defaultPrefix) and ttlSec so
                  // resuming produces the exact original idempotency fingerprint and lease duration!
                  ...(typeof params.prefix === 'string' && params.prefix.trim() ? { prefix: params.prefix.trim() } : {}),
                  ...(targetSessionId ? { sessionId: targetSessionId } : {}),
                  ...(params.ttlSec !== undefined ? { ttlSec: params.ttlSec } : {}),
                  ...(provIdemKey ? { idempotencyKey: provIdemKey } : {}),
                  ...(isPlainObject(params.metadata) ? { metadata: params.metadata } : {}),
                },
                createdAt: existingResumeOp?.createdAt || new Date().toISOString(),
              };
              // Never regress an already-completed terminal operation back to converging!
              const latestSavedOp = existingResumeOp ? getCommOp(opId) : null;
              if (latestSavedOp && latestSavedOp.status === 'ready' && latestSavedOp.terminalResult) {
                return { ...latestSavedOp.terminalResult, deduplicated: true };
              }
              saveCommOp(opRecord);
              return {
                status: 'converging',
                resumable: true,
                operationId: opId,
                resumeToken: rTok,
                pollAfterMs,
                sourceId: source.sourceId,
                machineId: source.machineId,
                detail,
              };
            }
            const { venue, worktreeAsset, finalPrefix, worktreeCodename } = registerProvisionedVenue(store, {
              source, reply: allocReply, owner: effectiveOwner, requestedPrefix,
              authorizeExisting: existing => assertOwnedOrAdmin(existing, actor, admin, `venue "${existing.venueId}"`),
              metadata: provIdemKey ? { provisionIdempotencyKey: provIdemKey, provisionFingerprint: provFingerprint } : {},
            });
            const { venueId } = venue;

            const currentWorker = targetSession && store.getSession(targetSession.sessionId);
            const owningThread = currentWorker && worktreeAsset ? resolveProvisioningCustodyThread(store, currentWorker) : null;
            let claim = null;
            if (targetSession && worktreeAsset) {
              claim = store.upsertClaim({
                sessionId: targetSession.sessionId,
                threadId: owningThread?.threadId ?? null,
                ownerKind: owningThread ? 'thread' : 'session',
                resourceKind: 'worktree', resourceId: worktreeAsset.assetId, machineId: source.machineId,
                repo: worktreeAsset.repo || source.repo || null, branch: worktreeAsset.branch || null,
                path: worktreeAsset.path || null, venueId: venue.venueId, dirtyState: 'clean', owner: effectiveOwner,
                metadata: { sourceId: source.sourceId, prefix: venue.prefix, ...(worktreeCodename ? { codename: worktreeCodename } : {}) },
              }, { forgeBranch: verifiedForgeBranch(source, allocReply, worktreeAsset) });
            }

            let attachment = null;
            if (targetSession) {
              attachment = await withVenueLock(venue.venueId, async () => {
                assertForumWorkerAuthority(targetSession.sessionId);
                const { attachment: reserved, createdByCurrentAttempt } = attachVenueWithComputeGuard(store, {
                  sessionId: targetSession.sessionId,
                  venueId: venue.venueId,
                  hostId: targetSession.metadata?.hostId ?? null,
                  prefix: finalPrefix,
                  idempotencyKey: provIdemKey ? `${provIdemKey}:attach` : null,
                  ttlSec: params.ttlSec,
                  metadata: isPlainObject(params.metadata) ? params.metadata : undefined,
                  owner: effectiveOwner,
                  runtimeConfirmed: false,
                });
                if (reserved.status === 'attached') return reserved;
                const route = venueAttachmentRoute(venue, reserved);
                if (!route) return reserved;
                const ack = await requestVenueAttachment(store, reserved, {
                  ...route,
                  createdByCurrentAttempt,
                  actor,
                  request: {
                    op: 'venue.attach',
                    ...venueProjectionOptions(resolvedHost),
                    sessionId: reserved.sessionId,
                    venueId: reserved.venueId,
                    prefix: reserved.prefix,
                    leaseId: reserved.leaseId,
                    expiresAt: reserved.leaseExpiresAt,
                    workspace: venue.workspace || null,
                    sourceId: venue.sourceId || null,
                    repoAnchor: venue.metadata?.repoAnchor ?? null,
                    intendedUpstreamRef: venue.metadata?.intendedUpstreamRef ?? null,
                    repo: venue.metadata?.repo || null,
                    branch: venue.metadata?.branch || null,
                    codename: venue.metadata?.codename || worktreeCodename || null,
                    hostId: resolvedHost?.hostId || null,
                    hostService: resolvedHost?.service || null,
                    hostRole: resolvedHost?.role || 'provider',
                    hostMachineId: resolvedHost?.machineId || targetSession.machineId || null,
                    sessionUri: targetSession.metadata?.sessionUri || `ahp-session:/${reserved.sessionId}`,
                  },
                  timeoutMs: 15_000,
                });
                if (ack.ok === true) {
                  return confirmVenueProjection(store, reserved, { actor, venue, ack });
                }
                if (ack.explicitRejection) {
                  try { store.detachVenue({ attachmentId: reserved.attachmentId, reason: 'runtime-attach-rejected' }); } catch {}
                  throw new StateStoreError('venue-attach-failed', `Provisioned Venue "${venue.venueId}" rejected attachment: ${ack.message || 'rejected'}`);
                }
                try { store.transitionVenueState(reserved.venueId, { state: 'draining' }); } catch {}
                throw new StateStoreError('venue-attach-uncertain', `Provisioned Venue "${venue.venueId}" attachment outcome unknown: ${ack.message || 'timeout'}`);
              });
            }

            emitChange('venue.provisioned', {
              sourceId: source.sourceId,
              venueId: venue.venueId,
              machineId: venue.machineId,
              prefix: venue.prefix,
              sessionId: targetSession?.sessionId || null,
              attached: Boolean(attachment && attachment.status === 'attached'),
              claimId: claim?.claimId || null,
            });
            const finalResult = {
              source,
              worktree: worktreeAsset,
              venue: store.getVenue(venue.venueId),
              attachment,
              claim,
            };
            if (scopedIdemKey) {
              completedProvisions.set(scopedIdemKey, { fingerprint: provFingerprint, result: finalResult });
            }
            return finalResult;
          };

          const runSerialized = () => (targetSessionId
            ? withSessionProvisionLock(targetSessionId, executeProvision)
            : executeProvision());

          if (scopedIdemKey) {
            const p = runSerialized();
            inFlightProvisions.set(scopedIdemKey, { fingerprint: provFingerprint, promise: p });
            try { result = await p; }
            finally { inFlightProvisions.delete(scopedIdemKey); }
          } else {
            result = await runSerialized();
          }
          break;
        }
        case 'venues.attach': {
          const requestedWorker = typeof params.sessionId === 'string' ? params.sessionId.trim() : '';
          if (!requestedWorker) throw new StateStoreError('invalid-input', 'venues.attach requires a sessionId');
          if (requestedWorker && requestedWorker !== heldSessionId) {
            return await withSessionLifecycleLock(requestedWorker, () => dispatchInternal(request, actor, requestedWorker));
          }
          if (params.venueIds !== undefined || params.targets !== undefined) {
            if (params.venueId !== undefined || params.prefix !== undefined
              || (params.venueIds !== undefined && params.targets !== undefined)) {
              throw new StateStoreError('invalid-input', 'Use exactly one of venueId, venueIds, or targets; set batch prefixes in targets');
            }
            const targets = params.targets ?? (Array.isArray(params.venueIds) ? params.venueIds.map(venueId => ({ venueId })) : null);
            if (!Array.isArray(targets) || !targets.length || targets.length > MAX_VENUE_ATTACH_TARGETS
              || targets.some(target => !isPlainObject(target) || typeof target.venueId !== 'string'
                || !target.venueId.trim() || (target.prefix !== undefined && typeof target.prefix !== 'string'))
              || new Set(targets.map(target => target.venueId)).size !== targets.length) {
              throw new StateStoreError('invalid-input', `Provide 1 to ${MAX_VENUE_ATTACH_TARGETS} distinct Venue IDs with optional prefixes`);
            }
            const session = store.getSession(requestedWorker);
            if (!session) throw new StateStoreError('not-found', `Session not found: ${requestedWorker}`);
            assertMachineAuthorized(session.machineId, actor, admin);
            assertOwnedOrAdmin(session, actor, admin, 'session');
            assertForumWorkerAuthority(requestedWorker);
            const previous = visibleAttachmentCatalog(store, requestedWorker);
            const { targets: _targets, venueIds: _ids, idempotencyKey, ...shared } = params;
            if (idempotencyKey !== undefined && (typeof idempotencyKey !== 'string' || !idempotencyKey.trim())) {
              throw new StateStoreError('invalid-input', 'Batch idempotencyKey must be a non-empty string');
            }
            projectionBatches.add(requestedWorker);
            const attachments = await Promise.all(targets.map(async ({ venueId, prefix }) => {
              const out = await dispatchInternal({ op: 'venues.attach', params: {
                ...shared, venueId, ...(prefix !== undefined ? { prefix } : {}),
                ...(idempotencyKey ? { idempotencyKey: `batch-${createHash('sha256').update(JSON.stringify([idempotencyKey, venueId])).digest('hex')}` } : {}),
              } }, actor, heldSessionId);
              if (!out.ok) return { venueId, ...(prefix ? { venue: prefix } : {}), ok: false, code: out.code, error: out.message };
              return { ...out.result.capability, ok: true, attachmentId: out.result.attachmentId };
            })).finally(() => projectionBatches.delete(requestedWorker));
            const next = visibleAttachmentCatalog(store, requestedWorker);
            const boundary = classifyAttachTurnBoundary({
              previousTools: previous.tools, nextTools: next.tools,
              previousCustomizations: previous.customizations, nextCustomizations: next.customizations,
            });
            for (const item of attachments) {
              if (item.ok) item.supportedTools = [...new Set([...item.supportedTools, ...(next.toolNamesByPrefix.get(item.venue) ?? [])])];
            }
            result = { attachments, requiresTurnBoundary: boundary.requiresTurnBoundary
              || attachments.some(item => item.code === 'venue-attach-uncertain') };
            if (boundary.requiresTurnBoundary) notifyVenueProjection(store, requestedWorker, actor);
            break;
          }
          result = await withVenueLock(params.venueId, async () => {
            const session = typeof params.sessionId === 'string' ? store.getSession(params.sessionId) : null;
            if (session) assertMachineAuthorized(session.machineId, actor, admin);
            assertOwnedOrAdmin(session, actor, admin, `session "${params.sessionId}"`);
            if (session) assertForumWorkerAuthority(session.sessionId);
            const venue = typeof params.venueId === 'string' ? store.getVenue(params.venueId) : null;
            if (venue) assertMachineAuthorized(venue.machineId, actor, admin);
            assertOwnedOrAdmin(venue, actor, admin, `venue "${params.venueId}"`);

            // Authorize the target Host routing BEFORE reserving or dispatching venue.attach so callers
            // cannot route an owned Venue to another principal's Host via hostId or session metadata.
            const sessionHostId = typeof session?.metadata?.hostId === 'string' && session.metadata.hostId.trim()
              ? session.metadata.hostId.trim()
              : null;
            const requestedHostId = typeof params.hostId === 'string' && params.hostId.trim() ? params.hostId.trim() : null;
            if (sessionHostId && requestedHostId && requestedHostId !== sessionHostId) {
              throw new StateStoreError('conflict', `Session "${params.sessionId}" is bound to host "${sessionHostId}", not "${requestedHostId}"`);
            }
            const effectiveHostId = requestedHostId || sessionHostId;
            let hostRec = null;
            if (effectiveHostId) {
              hostRec = store.getHost(effectiveHostId);
              if (!hostRec) {
                throw new StateStoreError('not-found', `AHP Host not found: ${effectiveHostId}`);
              }
              if (session && hostRec.machineId !== session.machineId) {
                throw new StateStoreError('conflict', `Host "${effectiveHostId}" belongs to machine "${hostRec.machineId}", not session machine "${session.machineId}"`);
              }
              assertMachineAuthorized(hostRec.machineId, actor, admin);
              assertOwnedOrAdmin(hostRec, actor, admin, `host "${effectiveHostId}"`);
            }
            const negotiation = venueProjectionOptions(hostRec);

            // Never trust caller-supplied runtimeConfirmed: reserve as `pending` first, then confirm ONLY after provider ack!
            const { attachment: reserved, createdByCurrentAttempt } = attachVenueWithComputeGuard(store, {
              sessionId: params.sessionId,
              venueId: params.venueId,
              hostId: effectiveHostId ?? null,
              prefix: params.prefix ?? null,
              idempotencyKey: params.idempotencyKey ?? null,
              ttlSec: params.ttlSec,
              metadata: params.metadata,
              owner: actor.principal,
              runtimeConfirmed: false,
            }, { authorizedHomeApproval: admin && params.operatorApproved === true });
            if (reserved.status === 'detached' || reserved.status === 'attached') {
              return reserved;
            }
            if (!venue) return reserved;
            const route = venueAttachmentRoute(venue, reserved);
            if (!route) {
              // No live provider yet — honestly stays `pending` (assigned) until runtime confirmation!
              return reserved;
            }
            const ack = await requestVenueAttachment(store, reserved, {
              ...route,
              createdByCurrentAttempt,
              actor,
              request: {
                op: 'venue.attach',
                ...negotiation,
                sessionId: reserved.sessionId,
                venueId: reserved.venueId,
                prefix: reserved.prefix,
                leaseId: reserved.leaseId,
                expiresAt: reserved.leaseExpiresAt,
                workspace: venue.workspace || null,
                sourceId: venue.sourceId || null,
                repoAnchor: venue.metadata?.repoAnchor ?? null,
                intendedUpstreamRef: venue.metadata?.intendedUpstreamRef ?? null,
                repo: venue.metadata?.repo || null,
                branch: venue.metadata?.branch || null,
                codename: venue.metadata?.codename || null,
                hostId: hostRec?.hostId || null,
                hostService: hostRec?.service || null,
                hostRole: hostRec?.role || 'provider',
                hostMachineId: hostRec?.machineId || session?.machineId || null,
                sessionUri: session?.metadata?.sessionUri || `ahp-session:/${reserved.sessionId}`,
              },
              timeoutMs: 15_000,
            });
            if (ack.ok === true) {
              return confirmVenueProjection(store, reserved, { actor, venue, ack });
            }
            if (ack.explicitRejection) {
              try { store.detachVenue({ attachmentId: reserved.attachmentId, reason: 'runtime-attach-rejected' }); } catch {}
              throw new StateStoreError(
                'venue-attach-failed',
                `Venue "${reserved.venueId}" rejected runtime attachment: ${ack.message || 'rejected'}`,
              );
            }
            // Timeout / lost reply: runtime may have attached tools — retain lease in draining state until cleanup confirmed!
            try { store.transitionVenueState(reserved.venueId, { state: 'draining' }); } catch {}
            throw new StateStoreError(
              'venue-attach-uncertain',
              `Venue "${reserved.venueId}" attachment outcome unknown (retained lease as draining): ${ack.message || 'timeout'}`,
            );
          });
          emitChange('venue.attached', {
            attachmentId: result.attachmentId,
            sessionId: result.sessionId,
            venueId: result.venueId,
            prefix: result.prefix,
            status: result.status,
          });
          result = { ...result, capability: venueCapability(store, result,
            projectionBatches.has(result.sessionId) || !result.projectionClientId
              ? null : visibleAttachmentCatalog(store, result.sessionId).toolNamesByPrefix) };
          break;
        }
        case 'venues.muxRoster': {
          const { session, authenticatedHost } = authorizedMuxSession(store, params, actor, admin);
          result = [];
          const eligible = [];
          for (const att of store.listAttachments({ sessionId: session.sessionId, hostId: params.hostId, status: 'attached' })) {
            if (isReservedMuxedVenuePrefix(att.prefix)) continue;
            const venue = store.getVenue(att.venueId);
            if (!venue || venue.state === 'draining') continue;
            try {
              assertMachineAuthorized(venue.machineId, actor, admin);
              if (!hasOperatorAttachmentAuthority(authenticatedHost, session, att, venue)) {
                assertOwnedOrAdmin(venue, actor, admin, 'Venue');
                assertOwnedOrAdmin(att, actor, admin, 'Venue attachment');
              }
            } catch (err) {
              if (err.code === 'forbidden') continue;
              throw err;
            }
            eligible.push(att);
          }
          const { toolNamesByPrefix } = visibleAttachmentCatalog(store, session.sessionId, eligible);
          for (const att of eligible) {
            result.push({
              ...venueCapability(store, att, toolNamesByPrefix), prefix: att.prefix, leaseId: att.leaseId, attachmentId: att.attachmentId,
              muxedTools: att.muxedTools ?? [],
              ...(params.includeProjection === true ? {
                projectionClientId: att.projectionClientId,
                leaseExpiresAt: att.leaseExpiresAt,
                tools: att.nonCoreTools ?? [],
                customizations: att.projectionClientId ? att.customizations ?? [] : [],
                admitting: !['reconnecting', 'degraded', 'detached'].includes(att.connectivity?.health),
              } : {}),
            });
          }
          break;
        }
        case 'venues.executeMuxed':
        case 'venues.readCustomizationResource': {
          const resource = op === 'venues.readCustomizationResource';
          const nonCore = params.nonCore === true;
          if (!resource) store.assertWritable();
          if (typeof params.attachmentId !== 'string' || typeof params.leaseId !== 'string' || !params.leaseId) {
            throw new StateStoreError('invalid-input', 'Expected a Venue attachment and lease');
          }
          if (resource ? (!['resourceList', 'resourceRead'].includes(params.method) || !isPlainObject(params.params)
            || typeof params.params.namespacedUri !== 'string')
            : ((nonCore ? !isNonCoreVenueTool(params.name) : typeof params.name !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/u.test(params.name))
            || typeof params.toolCallId !== 'string' || !params.toolCallId || params.toolCallId.length > 256
            || !isPlainObject(params.arguments) || (!nonCore && Object.hasOwn(params.arguments, 'venue')))) {
            throw new StateStoreError('invalid-input', 'Invalid projected Venue request');
          }
          function currentRoute() {
            const { session, host, authenticatedHost } = authorizedMuxSession(store, params, actor, admin);
            assertCurrentAhpSchema(session, `Session ${session.sessionId}`, StateStoreError);
            assertCurrentAhpSchema(host, `Host ${host.hostId}`, StateStoreError);
            const att = store.findAttachmentForDetach({ attachmentId: params.attachmentId });
            if (!att || att.sessionId !== session.sessionId || att.hostId !== params.hostId) {
              throw new StateStoreError('conflict', 'Venue attachment or muxed tool is no longer active');
            }
            assertCurrentAhpSchema(att, `Attachment ${att.attachmentId}`, StateStoreError);
            assertValidVenuePrefix(att.prefix, StateStoreError, { host, reservedCode: 'conflict' });
            const offered = nonCore || resource ? venueProjectionOptions(host).aggregateVenueProjection
              && att.projectionClientId && att.projectionClientId === params.projectionClientId
              && !['reconnecting', 'degraded', 'detached'].includes(att.connectivity?.health)
              && (resource || att.nonCoreTools?.some(tool => tool.name === params.name))
              : att.muxedTools?.includes(`venue_${params.name}`) && Object.hasOwn(host.metadata.venueCoreSchemas, params.name);
            if (att.status !== 'attached' || att.projectionMode !== 'muxed' || att.leaseId !== params.leaseId || !offered) {
              throw new StateStoreError('conflict', 'Venue attachment or muxed tool is no longer active');
            }
            const venue = store.getVenue(att.venueId);
            assertCurrentAhpSchema(venue, `Venue ${att.venueId}`, StateStoreError);
            if (!venue || venue.state === 'draining' || venue.lease?.leaseId !== att.leaseId
              || venue.lease?.sessionId !== session.sessionId || !(Date.parse(venue.lease.expiresAt) > Date.now())) {
              throw new StateStoreError('conflict', 'Venue lease has expired or been revoked');
            }
            assertMachineAuthorized(venue.machineId, actor, admin);
            if (!hasOperatorAttachmentAuthority(authenticatedHost, session, att, venue)) {
              assertOwnedOrAdmin(session, actor, admin, 'session');
              assertOwnedOrAdmin(venue, actor, admin, 'Venue');
              assertOwnedOrAdmin(att, actor, admin, 'Venue attachment');
            }
            if (resource) {
              try { resolveVenueResourceUri(att.venueId, att.customizations ?? [], params.params.namespacedUri); }
              catch { throw new StateStoreError('forbidden', 'Resource URI was not published by this Venue'); }
            }
            return { venue, att, route: att.providerTarget ?? venueProviderRoute(venue) };
          }
          const { venue, att, route } = currentRoute();
          function assertSameRoute() {
            const current = currentRoute();
            if (!isDeepStrictEqual(current.route, route) || !isDeepStrictEqual(current.att.providerTarget, att.providerTarget)) {
              throw new StateStoreError('conflict', 'Venue provider changed during the request');
            }
          }
          const reply = await callVenueProvider(venue, {
            actor, timeoutMs: resource ? 8000 : MUXED_EXECUTION_TIMEOUT_MS, maxReplyBytes: MAX_CONTROL_REPLY_BYTES,
            request: {
              op: resource ? 'venue.readCustomizationResource' : 'venue.executeMuxed',
              venueId: venue.venueId, sessionId: params.sessionId, leaseId: params.leaseId,
              ...(resource || nonCore ? { projectionClientId: params.projectionClientId } : {}),
              ...(resource ? { method: params.method, params: params.params } : {
                name: params.name, arguments: params.arguments, toolCallId: params.toolCallId, ...(nonCore ? { nonCore } : {}),
              }),
            },
            sendUnderLock: send => withSessionLifecycleLock(params.sessionId, () => {
              assertSameRoute();
              send();
            }),
          }, att);
          if (!reply.ok) throw new StateStoreError(reply.code || 'venue-execute-failed', reply.message || 'Venue rejected the tool call');
          if (resource) assertSameRoute();
          result = reply.result;
          break;
        }
        case 'venues.detach': {
          if (params.disposeIfClean !== undefined && typeof params.disposeIfClean !== 'boolean') {
            throw new StateStoreError('invalid-input', 'venues.detach disposeIfClean parameter must be a boolean');
          }
          const initialAtt = store.findAttachmentForDetach(params);
          const lockVenueId = initialAtt?.venueId || params.venueId || '';
          result = await withVenueLock(lockVenueId, async () => {
            const existingAtt = initialAtt
              ? store.findAttachmentForDetach({ attachmentId: initialAtt.attachmentId })
              : store.findAttachmentForDetach(params);
            assertOwnedOrAdmin(existingAtt, actor, admin, 'venue attachment');
            if (!existingAtt) {
              throw new StateStoreError('not-found', 'Venue attachment not found');
            }
            const attSession = store.getSession(existingAtt.sessionId);
            if (attSession) assertMachineAuthorized(attSession.machineId, actor, admin);
            const v = store.getVenue(existingAtt.venueId);
            if (v) assertMachineAuthorized(v.machineId, actor, admin);
            const disposeIfClean = params.disposeIfClean === true && Boolean(v?.metadata?.worktreeAssetId);
            if (disposeIfClean) assertOwnedOrAdmin(v, actor, admin, `venue "${v.venueId}"`);

            const disposeDetached = disposeIfClean && existingAtt.status === 'detached'
              && v.metadata.disposedClean !== true
              && !store.listAttachments({ venueId: v.venueId }).some(a => ['attached', 'pending'].includes(a.status));
            const confirmHistoricalDetach = existingAtt.status === 'detached' && !isConfirmedDeliberateDetach(existingAtt);
            const requiresRuntimeCleanup = requiresVenueRuntimeCleanup(existingAtt, v) || disposeDetached || confirmHistoricalDetach;
            const canDispose = disposeIfClean && (existingAtt.status !== 'detached' || disposeDetached);
            if ((confirmHistoricalDetach || (requiresRuntimeCleanup && existingAtt.providerTarget !== undefined)) && (!v || !existingAtt.leaseId)) {
              throw new StateStoreError('detach-unconfirmed', 'Cannot confirm cleanup without the original Venue lease');
            }
            let disposal = null;
            if (requiresRuntimeCleanup && v) {
              if (canDispose) assertWorktreeDisposalCompatible(store, v);
              if (!canAttemptVenueDetach(v, existingAtt)) {
                if (existingAtt.status !== 'detached') {
                  try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                }
                throw new StateStoreError(
                  'detach-unconfirmed',
                  `Venue "${v.venueId}" provider is absent/draining; retained lease and marked venue draining until runtime detach is confirmed`,
                );
              }
              const detAck = await callVenueProvider(v, {
                actor,
                request: {
                  op: 'venue.detach', sessionId: existingAtt.sessionId, venueId: existingAtt.venueId, leaseId: existingAtt.leaseId,
                  ...(v.metadata?.worktreeAssetId ? allocatorWorktreeIdentity(v) : {}),
                  ...(canDispose ? { disposeIfClean: true } : {}),
                  ...(confirmHistoricalDetach ? { historicalLease: true } : {}),
                },
                timeoutMs: canDispose ? 20_000 : 3000,
              }, existingAtt);
              if (detAck.ok !== true) {
                if (existingAtt.status !== 'detached') {
                  try { store.transitionVenueState(v.venueId, { state: 'draining' }); } catch {}
                }
                throw new StateStoreError(
                  'detach-unconfirmed',
                  `Venue "${v.venueId}" did not confirm runtime detach (retained lease and marked draining): ${detAck.message || 'no reply'}`,
                );
              }
              if (v.metadata?.worktreeAssetId) disposal = detAck.disposal;
            }
            // Pin detach mutation to the exact authorized attachmentId captured before awaiting runtime detach!
            const detached = store.detachVenue({
              attachmentId: existingAtt.attachmentId,
              reason: params.reason || 'operator-detach',
              leaseId: existingAtt.leaseId,
              cleanupConfirmed: !requiresRuntimeCleanup || Boolean(v),
            });
            if (disposal) recordWorktreeDisposal(v, disposal);
            return disposal ? { ...detached, disposal } : detached;
          });
          emitChange('venue.detached', {
            attachmentId: result.attachmentId,
            sessionId: result.sessionId,
            venueId: result.venueId,
          });
          notifyVenueProjection(store, result.sessionId, actor);
          break;
        }
        case 'venues.renew': {
          const initialAtt = typeof params.attachmentId === 'string' && params.attachmentId.trim()
            ? store.findAttachmentForDetach({ attachmentId: params.attachmentId.trim() })
            : store.findAttachmentForDetach({ sessionId: params.sessionId, venueId: params.venueId });
          const lockVenueId = initialAtt?.venueId || params.venueId || '';
          result = await withVenueLock(lockVenueId, async () => {
            const existingAtt = initialAtt
              ? store.findAttachmentForDetach({ attachmentId: initialAtt.attachmentId })
              : store.findAttachmentForDetach({ sessionId: params.sessionId, venueId: params.venueId });
            if (!existingAtt) {
              throw new StateStoreError('not-found', 'Active venue attachment not found for renewal');
            }
            assertOwnedOrAdmin(existingAtt, actor, admin, 'venue attachment');
            const attSession = store.getSession(existingAtt.sessionId);
            if (attSession) assertMachineAuthorized(attSession.machineId, actor, admin);
            const v = store.getVenue(existingAtt.venueId);
            if (v) assertMachineAuthorized(v.machineId, actor, admin);
            if (params.projection && (params.projection.projectionClientId || existingAtt.projectionClientId)
              && params.leaseId === existingAtt.leaseId && existingAtt.status === 'attached'
              && (params.health ?? 'connected') === 'connected') {
              validateVenueProjection(store, { ...existingAtt, connectivity: { health: 'connected' } }, params.projection);
            }
            const renewed = store.renewAttachmentLease({
              attachmentId: existingAtt.attachmentId,
              leaseId: typeof params.leaseId === 'string' ? params.leaseId : null,
              ttlSec: params.ttlSec,
              health: typeof params.health === 'string' ? params.health : 'connected',
              reconnectCount: params.reconnectCount,
              lastError: typeof params.lastError === 'string' ? params.lastError : undefined,
              projection: params.projection,
            });
            if ((renewed.projectionClientId || existingAtt.projectionClientId)
              && (renewed.revision !== existingAtt.revision || renewed.connectivity?.health !== existingAtt.connectivity?.health)) {
              notifyVenueProjection(store, renewed.sessionId, actor);
            }
            return renewed;
          });
          emitChange('venue.health', {
            attachmentId: result.attachmentId,
            sessionId: result.sessionId,
            venueId: result.venueId,
            health: result.connectivity?.health || 'connected',
            leaseExpiresAt: result.leaseExpiresAt,
          });
          break;
        }
        case 'threads.list':
          result = store.listThreads(params);
          break;
        case 'threads.get': {
          const thr = typeof params.threadId === 'string' ? store.getThread(params.threadId) : null;
          if (!thr) throw new StateStoreError('not-found', `Thread not found: ${params.threadId}`);
          const claims = store.listClaims({ threadId: thr.threadId }).filter(c => c.status === 'active' || c.status === 'requires-settlement');
          result = { ...thr, openClaims: claims };
          break;
        }
        case 'threads.upsert': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing thread mutation');
          }
          const existing = typeof params.threadId === 'string' ? store.getThread(params.threadId) : null;
          if (existing) assertOwnedOrAdmin(existing, actor, admin, `thread "${params.threadId}"`);
          if (existing?.metadata?.forumCustodyProjection === true || params.metadata?.forumCustodyProjection !== undefined) {
            throw new StateStoreError('conflict', 'Forum custody Thread records are managed by the Gateway');
          }
          if (params.handback !== undefined) authorizeHandbackSession(store, params.sessionId, actor, admin);
          if (typeof params.activeSessionId === 'string') {
            const sess = store.getSession(params.activeSessionId);
            if (!sess) throw new StateStoreError('not-found', `Session not found: ${params.activeSessionId}`);
            assertMachineAuthorized(sess.machineId, actor, admin);
            assertOwnedOrAdmin(sess, actor, admin, `session "${params.activeSessionId}"`);
            if (sess.status === 'closed' || sess.status === 'draining') {
              throw new StateStoreError('conflict', `Session "${params.activeSessionId}" is ${sess.status} and cannot hold a Thread execution lease`);
            }
          }
          result = store.upsertThread({
            ...params,
            owner: admin && typeof params.owner === 'string' && params.owner.trim() ? params.owner.trim() : existing ? null : actor.principal,
          });
          emitChange('thread.upserted', { threadId: result.threadId, status: result.status, executionRevision: result.executionRevision });
          break;
        }
        case 'threads.archive': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing thread archive');
          }
          const existing = typeof params.threadId === 'string' ? store.getThread(params.threadId) : null;
          if (!existing) throw new StateStoreError('not-found', `Thread not found: ${params.threadId}`);
          if (existing.metadata?.forumCustodyProjection === true) {
            throw new StateStoreError('conflict', 'Forum custody Thread records are managed by the Gateway');
          }
          assertOwnedOrAdmin(existing, actor, admin, `thread "${params.threadId}"`);
          result = store.archiveThread(params.threadId, {
            reason: typeof params.reason === 'string' ? params.reason : null,
            expectedRevision: params.expectedRevision,
          });
          emitChange('thread.archived', { threadId: params.threadId, openClaimsCount: result.openClaimsCount });
          break;
        }
        case 'threads.handback': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing thread handback');
          }
          const existing = typeof params.threadId === 'string' ? store.getThread(params.threadId) : null;
          if (!existing) throw new StateStoreError('not-found', `Thread not found: ${params.threadId}`);
          assertOwnedOrAdmin(existing, actor, admin, `thread "${params.threadId}"`);
          authorizeHandbackSession(store, params.sessionId, actor, admin);
          const forumWorker = existing.metadata?.forumCustodyProjection === true
            ? assertForumWorkerAuthority(params.sessionId) : null;
          result = store.recordThreadHandback(params.threadId, params.handback, {
            sessionId: params.sessionId,
            expectedRevision: params.expectedRevision,
            expectedExecutionRevision: params.expectedExecutionRevision,
            forumWorker,
          });
          emitChange('thread.handback', { threadId: params.threadId });
          break;
        }
        case 'claims.list':
          result = store.listClaims(params);
          break;
        case 'claims.upsert': {
          assertUnreservedClaim(params);
          if (params.forumThreadId != null) {
            throw new StateStoreError('forbidden', 'Create Forum PR claims through prs.open or prs.update');
          }
          const upsert = (existing, owner, sessionId = params.sessionId) => {
            assertUnreservedClaim(existing);
            assertClaimAuthorized(store, existing, actor, admin);
            if (params.threadId) {
              const thr = typeof params.threadId === 'string' ? store.getThread(params.threadId) : null;
              if (!thr) throw new StateStoreError('not-found', `Thread not found: ${params.threadId}`);
              assertOwnedOrAdmin(thr, actor, admin, `thread "${params.threadId}"`);
            }
            if (sessionId) {
              const sess = typeof sessionId === 'string' ? store.getSession(sessionId) : null;
              if (!sess) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
              assertMachineAuthorized(sess.machineId, actor, admin);
              assertOwnedOrAdmin(sess, actor, admin, `session "${sessionId}"`);
            }
            if (!params.threadId && !params.sessionId) {
              throw new StateStoreError('invalid-input', 'claims.upsert requires threadId or sessionId');
            }
            assertMachineAuthorized(params.machineId, actor, admin);
            return store.upsertClaim({ ...params, owner });
          };
          const existing = store.findClaimForUpsert(params);
          const reportedStatus = ['dirty', 'ahead'].includes(params.dirtyState) ? 'requires-settlement' : 'active';
          // A provider can wait for this report before acknowledging detach or close.
          const lifecycleReport = existing?.sessionId && isOpenClaim(existing)
            && (sessionLifecycleLocks.has(existing.sessionId) || store.getSession(existing.sessionId)?.status === 'draining')
            && Object.hasOwn(params, 'dirtyState') && params.resourceId === existing.resourceId
            && (params.resourceKind ?? 'worktree') === existing.resourceKind
            && (params.status === undefined || params.status === reportedStatus)
            && (params.metadata === undefined || isDeepStrictEqual(params.metadata, existing.metadata))
            && ['sessionId', 'threadId', 'ownerKind', 'owner', 'machineId', 'repo', 'branch', 'path', 'venueId']
              .every(key => params[key] === undefined || params[key] === existing[key]);
          result = lifecycleReport ? upsert(existing, existing.owner, existing.sessionId) : await withClaimSessionLocks(
            () => [params.sessionId, store.findClaimForUpsert(params)?.sessionId],
            () => upsert(store.findClaimForUpsert(params), admin && params.owner ? params.owner : actor.principal),
          );
          emitChange('claim.upserted', { claimId: result.claimId, threadId: result.threadId, sessionId: result.sessionId, status: result.status });
          break;
        }
        case 'claims.release': {
          const existing = typeof params.claimId === 'string' ? store.getClaim(params.claimId) : null;
          if (!existing) throw new StateStoreError('not-found', `Claim not found: ${params.claimId}`);
          assertUnreservedClaim(existing);
          assertClaimAuthorized(store, existing, actor, admin);
          if (existing.forumThreadId) authorizePrClaim(existing);
          result = store.releaseClaim(params.claimId, {
            force: Boolean(params.force),
            reason: typeof params.reason === 'string' ? params.reason : null,
          });
          emitChange('claim.released', { claimId: result.claimId, threadId: result.threadId, sessionId: result.sessionId });
          break;
        }
        case 'claims.transfer': {
          result = await withClaimSessionLocks(
            () => [
              typeof params.claimId === 'string' ? store.getClaim(params.claimId)?.sessionId : null,
              params.toSessionId,
              typeof params.toThreadId === 'string' ? store.getThread(params.toThreadId)?.activeSessionId : null,
            ],
            () => {
              const existing = typeof params.claimId === 'string' ? store.getClaim(params.claimId) : null;
              if (!existing) throw new StateStoreError('not-found', `Claim not found: ${params.claimId}`);
              assertClaimAuthorized(store, existing, actor, admin);
              if (!params.toThreadId && !params.toSessionId) {
                throw new StateStoreError('invalid-input', 'claims.transfer requires toThreadId or toSessionId');
              }
              if (params.toThreadId) {
                const targetThread = typeof params.toThreadId === 'string' ? store.getThread(params.toThreadId) : null;
                if (!targetThread) throw new StateStoreError('not-found', `Target thread not found: ${params.toThreadId}`);
                assertOwnedOrAdmin(targetThread, actor, admin, `thread "${params.toThreadId}"`);
              }
              if (params.toSessionId) {
                const targetSess = typeof params.toSessionId === 'string' ? store.getSession(params.toSessionId) : null;
                if (!targetSess) throw new StateStoreError('not-found', `Target session not found: ${params.toSessionId}`);
                assertMachineAuthorized(targetSess.machineId, actor, admin);
                assertOwnedOrAdmin(targetSess, actor, admin, `session "${params.toSessionId}"`);
              }
              return store.transferClaim(params.claimId, {
                toThreadId: typeof params.toThreadId === 'string' ? params.toThreadId : null,
                toSessionId: typeof params.toSessionId === 'string' ? params.toSessionId : null,
                reason: typeof params.reason === 'string' ? params.reason : null,
              });
            },
          );
          emitChange('claim.transferred', {
            fromClaimId: params.claimId,
            toClaimId: result.claim.claimId,
            toThreadId: result.claim.threadId,
            toSessionId: result.claim.sessionId,
          });
          break;
        }
        case 'agenda.admit': {
          if (!admin) throw new StateStoreError('forbidden', 'agenda.admit requires admin/moderator authority');
          const sched = requireAgendaScheduler(store, true);
          const thread = requireForumStore().getThread(params.threadId);
          if (!thread) throw new StateStoreError('not-found', `Forum Thread "${params.threadId}" does not exist`);
          if (thread.mode === 'Discuss') throw new StateStoreError('forbidden', 'Discuss-mode Threads cannot enter Agenda');
          if (!thread.contract || thread.contract.mode !== thread.mode || thread.contract.executionRevision !== thread.executionRevision) {
            throw new StateStoreError('conflict', 'Forum Thread has no current admitted execution contract');
          }
          if (params.mode !== undefined && params.mode !== thread.mode) {
            throw new StateStoreError('invalid-input', 'Agenda mode must match the Forum execution contract');
          }
          const dependsOn = [...new Set(thread.contract.dependsOn ?? [])];
          const budgetUsd = thread.contract.budgetUsd ?? null;
          const predicate = thread.contract.childSuccessPredicate;
          if (params.dependsOn !== undefined && (!Array.isArray(params.dependsOn)
            || new Set(params.dependsOn).size !== dependsOn.length || !dependsOn.every(id => params.dependsOn.includes(id)))) {
            throw new StateStoreError('invalid-input', 'Agenda dependencies must match the Forum prerequisite Thread IDs');
          }
          if ([params.budgetUsd, params.contractBudgetUsd].some(value => value !== undefined && value !== budgetUsd)) {
            throw new StateStoreError('invalid-input', 'Agenda budget must match the Forum execution contract');
          }
          if (predicate != null && params.childSuccessPredicate !== undefined && params.childSuccessPredicate !== predicate) {
            throw new StateStoreError('invalid-input', 'Agenda child success predicate must match the Forum execution contract');
          }
          const unvisited = [...dependsOn];
          const visited = new Set();
          while (unvisited.length) {
            const prerequisite = unvisited.pop();
            if (prerequisite === thread.threadId) throw new StateStoreError('dag-cycle', 'Forum prerequisites form a cycle');
            if (visited.has(prerequisite)) continue;
            visited.add(prerequisite);
            unvisited.push(...(resolveAgendaThread(prerequisite)?.contract?.dependsOn ?? []));
          }
          result = sched.admitAgendaItem({
            ...params, mode: thread.mode, executionRevision: thread.executionRevision, dependsOn, contractBudgetUsd: budgetUsd,
            childSuccessPredicate: predicate ?? params.childSuccessPredicate, authorProvenance: null,
          }, { resolveThread: resolveAgendaThread });
          if (!result.deduplicated) emitChange('agenda.item.admitted', { itemId: result.item.itemId, backpressure: result.backpressure });
          break;
        }
        case 'agenda.list': {
          const sched = requireAgendaScheduler(store);
          result = sched.listItems(params);
          break;
        }
        case 'agenda.dispatchNext': {
          if (!admin) throw new StateStoreError('forbidden', 'agenda.dispatchNext requires admin/scheduler authority');
          const sched = requireAgendaScheduler(store, true);
          result = await sched.dispatchNext({
            ...agendaDispatchOptions(store, actor, admin, params),
            idempotencyKey: params.idempotencyKey,
            idempotencyScope: actor.principal,
          });
          break;
        }
        case 'agenda.preempt': {
          if (!admin) throw new StateStoreError('forbidden', 'agenda.preempt requires operator/admin authority');
          const sched = requireAgendaScheduler(store, true);
          result = await sched.requestPreempt({ itemId: params.itemId, ...agendaDispatchOptions(store, actor, admin, params) });
          break;
        }
        case 'agenda.complete': {
          const sched = requireAgendaScheduler(store, true);
          const item = sched.getItem(params.itemId);
          const verifyingReview = (params.status === undefined || params.status === 'verified') && item?.excludeAuthor;
          if (!verifyingReview && !admin) {
            throw new StateStoreError('forbidden', 'agenda.complete requires admin/scheduler authority outside review verification');
          }
          const resolveReviewer = sessionId => {
            const reviewer = agendaWorker(store, sessionId);
            if (!reviewer?.owner) return null;
            if (!reviewer.principal || reviewer.principal !== actor.principal) {
              throw new StateStoreError('forbidden', 'Review evidence requires the authenticated reviewer session principal');
            }
            assertMachineAuthorized(reviewer.machineId, actor, admin, { assignedReview: reviewer.workerId === (item.workerId ?? item.completedWorkerId) });
            return reviewer;
          };
          const reviewer = verifyingReview ? resolveReviewer(params.reviewerSessionId) : null;
          const assignedWorkerId = item?.workerId ?? item?.completedWorkerId;
          if (assignedWorkerId && (!verifyingReview || reviewer)) {
            const worker = agendaWorker(store, assignedWorkerId);
            if (worker) assertMachineAuthorized(worker.machineId, actor, admin, { assignedReview: reviewer?.workerId === worker.workerId });
            else if (actor.allowedMachines?.length && !actor.allowedMachines.includes('*')) {
              throw new StateStoreError('forbidden', 'Cannot authorize the machine of the missing Agenda worker');
            }
          }
          result = await sched.completeItem({
            ...params,
            reviewerWorker: reviewer?.status === 'active' || reviewer?.status === 'closed'
              ? reviewer : null,
            resolveAuthor: item => agendaAuthor(store, item),
            resolveThread: resolveAgendaThread,
            hasCommittedForumCompletion: (item, status, artifactRevision) =>
              requireForumStore().hasAgendaCompletion(item.threadId, item.executionRevision, item.workerId, status, artifactRevision),
            finishExecution: finishAgendaExecution,
            resolveReviewer: sessionId => {
              const current = resolveReviewer(sessionId);
              return current?.status === 'closed' ? current : null;
            },
            retireWorkerFn: worker => retireAgendaWorker(actor, worker, verifyingReview ? agendaReviewRetirementAuthority : agendaRetirementAuthority),
          });
          break;
        }
        case 'agenda.budget.setCap': {
          if (!admin) throw new StateStoreError('forbidden', 'agenda.budget.setCap requires operator/admin authority');
          const sched = requireAgendaScheduler(store, true);
          result = sched.setBudgetCap(params);
          break;
        }
        case 'agenda.provider.reportHealth':
        case 'agenda.provider.claimProbe':
        case 'agenda.quota.setPressure': {
          if (!admin) throw new StateStoreError('forbidden', `${op} requires operator/admin authority`);
          const sched = requireAgendaScheduler(store, true);
          if (op === 'agenda.provider.reportHealth') result = sched.reportProviderHealth(params);
          else if (op === 'agenda.provider.claimProbe') result = sched.claimProviderProbe(params);
          else result = sched.setQuotaPressure(params.level);
          break;
        }
        case 'routines.register': {
          if (!admin) throw new StateStoreError('forbidden', 'routines.register requires operator/admin authority');
          const rs = routineStore(store);
          assertRoutineMachineScope(params.routineId && rs.getRoutine(params.routineId), actor);
          result = rs.registerRoutine({
            ...params, owner: actor.principal, machineScope: callerRoutineMachineScope(actor),
          });
          break;
        }
        case 'routines.graduate': {
          if (!admin) throw new StateStoreError('forbidden', 'routines.graduate requires operator/admin authority');
          const rs = routineStore(store);
          result = rs.graduateThreadToRoutine({
            ...params, approvedBy: actor.principal, machineScope: callerRoutineMachineScope(actor),
          });
          assertRoutineMachineScope(result, actor);
          break;
        }
        case 'routines.startOccurrence': {
          if (!admin) throw new StateStoreError('forbidden', 'routines.startOccurrence requires operator/admin authority');
          const rs = routineStore(store);
          const { routineId, scheduleSlotKey, idempotencyKey } = params;
          assertRoutineMachineScope(rs.getRoutine(routineId), actor);
          result = await rs.startOccurrence({ routineId, scheduleSlotKey, idempotencyKey, ...routineHostCallbacks(store, actor), recoverStart: true });
          break;
        }
        case 'routines.evaluateOccurrence': {
          if (!admin) throw new StateStoreError('forbidden', 'routines.evaluateOccurrence requires operator/admin authority');
          const rs = routineStore(store);
          const { occurrenceId, executionRevision, artifactRevision, evidence } = params;
          if (!Number.isSafeInteger(executionRevision) || executionRevision < 1
            || !Number.isSafeInteger(artifactRevision) || artifactRevision < 1 || !isPlainObject(evidence?.checks)
            || (evidence.evidenceId !== undefined && (typeof evidence.evidenceId !== 'string' || !evidence.evidenceId.trim() || evidence.evidenceId.length > 256))
            || Object.values(evidence.checks).some(status => !['passed', 'failed', 'pending', 'unavailable'].includes(status))) {
            throw new StateStoreError('invalid-input', 'Submit positive revisions and a checks object with supported observation states');
          }
          const authorizeOccurrence = occ => assertOccurrenceMachineScope(store, occ, actor);
          result = await rs.evaluateOccurrence({
            occurrenceId, executionRevision, artifactRevision,
            evidence: { checks: evidence.checks, ...(evidence.evidenceId ? { evidenceId: evidence.evidenceId.trim() } : {}) },
            authorizeOccurrence, evaluateFn: evaluateRoutineEvidence,
            dispatchRemediationFn: remediationDispatcher(rs, actor), retireSessionFn: routineSessionRetirer(store, actor),
          });
          break;
        }
        case 'routines.tick': {
          assertFleetAdmin(actor, admin, op);
          result = await tickRoutines();
          break;
        }
        case 'routines.retryRemediationDelivery': {
          assertFleetAdmin(actor, admin, op);
          result = await routineStore(store).retryRemediationDelivery(params.occurrenceId);
          break;
        }
        case 'routines.recovery.status': {
          assertFleetAdmin(actor, admin, op);
          const recovery = getRoutinesStoreForInspection?.(false)?.getRecoveryStatus();
          result = recovery ?? { phase: 'not-required', paused: false, occurrences: [] };
          break;
        }
        case 'routines.recovery.reconcile': {
          assertFleetAdmin(actor, admin, op);
          result = routineStore(store).reconcileRecovery({ ...params, operator: actor.principal });
          break;
        }
        case 'routines.recovery.resume': {
          assertFleetAdmin(actor, admin, op);
          result = routineStore(store).resumeRecovery({ recoveryId: params.recoveryId, operator: actor.principal });
          break;
        }
        case 'inbox.upsert': {
          assertFleetAdmin(actor, admin, op);
          if (typeof params.itemId === 'string' && /^forum-(?:thread|card):/u.test(params.itemId.trim())) {
            throw new StateStoreError('forbidden', 'Forum Inbox items are derived from the Forum store');
          }
          result = routineStore(store).upsertInboxItem(params);
          break;
        }
        case 'inbox.query': {
          if (actor.allowedMachines?.length && !actor.allowedMachines.includes('*')) {
            throw new StateStoreError('forbidden', 'The fleet Inbox does not support machine-scoped queries');
          }
          syncForumInbox(store);
          const rs = getRoutinesStoreForInspection?.(false);
          result = rs ? rs.queryInbox(params) : queryEmptyInbox(params);
          if (!admin && result.items.some(item => /^forum-(?:thread|card):/u.test(item.itemId))) {
            const forum = getForumStore?.();
            result.items = result.items.filter(item => !/^forum-(?:thread|card):/u.test(item.itemId)
              || canReadForumThread(forum?.getThread(item.threadId), store, actor, admin));
          }
          break;
        }
        case 'inbox.answerSteeringCard': {
          assertFleetAdmin(actor, admin, op);
          const { cardId, actionId, text } = params;
          const canonical = lookupForumCard(cardId);
          if (canonical) {
            if (params.answers === undefined && !canonical.answer) {
              throw new StateStoreError('invalid-input', 'Supply structured answers for this Forum Steering Card');
            }
            const answers = params.answers ?? Object.fromEntries(Object.entries(canonical.answer?.answers ?? {})
              .flatMap(([id, answer]) => [[id, answer.value], ...(answer.note ? [[`${id}_note`, answer.note]] : [])]));
            const reply = await dispatchRequest({ op: 'forum.steeringCards.answer', params: { cardId, answers } }, actor);
            if (!reply.ok || !reply.result?.applied) {
              throw new StateStoreError(reply.code || 'steering-not-applied', reply.message || reply.result?.staleReason || 'Forum answer has not been applied');
            }
            result = reply.result;
            break;
          }
          const inbox = routineStore(store);
          if (inbox.hasForumCardProjection(cardId)) throw new StateStoreError('forum-unavailable', 'The Forum Steering Card cannot be inspected');
          result = inbox.answerSteeringCard({ cardId, actionId, text, answeredBy: actor.principal });
          emitChange('inbox.steering-card.answered', { cardId: result.cardId, threadId: result.threadId });
          break;
        }
        case 'inbox.advanceSteeringTriage': {
          assertFleetAdmin(actor, admin, op);
          const { answeredCardId } = params;
          const canonical = lookupForumCard(answeredCardId);
          if (canonical) {
            if (canonical.answer?.applied !== true) throw new StateStoreError('conflict', 'Apply the Forum answer before advancing');
            syncForumInbox(store);
            const { items, snapshotRev } = routineStore(store).queryInbox({ onlySteeringCards: true, limit: 1 });
            result = { answeredCardId, nextCard: items[0] || null, snapshotRev };
          } else {
            const inbox = routineStore(store);
            if (inbox.hasForumCardProjection(answeredCardId)) throw new StateStoreError('forum-unavailable', 'The Forum Steering Card cannot be inspected');
            result = inbox.advanceSteeringCardTriage(answeredCardId);
          }
          break;
        }
        case 'intake.submit': {
          assertIntakeWritable(store);
          if (params.machineId != null) assertMachineAuthorized(params.machineId, actor, admin);
          const intake = requireIntakeStore();
          const forum = getForumStore?.();
          const scope = { owner: actor.principal, machineId: typeof params.machineId === 'string' ? params.machineId.trim() : null };
          const openThreads = [];
          const candidateScopes = new Map();
          if (forum) {
            const explicitId = referencedIntakeThreadId(params.message);
            const explicitThread = explicitId ? forum.getThread(explicitId) : null;
            if (explicitThread) candidateScopes.set(explicitId, assertIntakeThreadAccess(explicitThread, scope, store, actor, admin));
            const authorizeCandidate = thread => {
              if (['resolved', 'archived'].includes(thread.conversationStatus)) return false;
              if (candidateScopes.has(thread.threadId)) return true;
              try {
                candidateScopes.set(thread.threadId, assertIntakeThreadAccess(thread, scope, store, actor, admin));
                return true;
              } catch (error) {
                if (error.code !== 'forbidden') throw error;
                return false;
              }
            };
            openThreads.push(...forum.listThreads({ owner: scope.owner, limit: 500 }, authorizeCandidate));
            if (explicitThread && !openThreads.some(thread => thread.threadId === explicitId)) openThreads.push(explicitThread);
          }
          const router = getStatelessRouter?.();
          const route = router?.routeIntake ?? router?.route;
          result = await intake.submitIntake({
            owner: actor.principal, message: params.message, sourceKind: params.sourceKind, title: params.title, machineId: params.machineId,
            requirements: params.requirements, idempotencyKey: params.idempotencyKey, extra: params.extra, answerText: params.answerText,
            openThreads, router: typeof route === 'function' ? { route: input => route.call(router, { ...input, actor }) } : undefined,
            authorizeReplay: item => assertIntakeAccess(item, actor, admin, store),
            beforeCommit: (route, item) => {
              assertIntakeWritable(store);
              const observedScopes = [...intakeThreadIds(item)].flatMap(threadId => candidateScopes.get(threadId) ?? []);
              const binding = assertIntakeAccess({ ...item, machineScope: observedScopes }, actor, admin, store, { bind: true });
              if (forum && route.routeKind === 'continue_task') {
                assertIntakeDeliveryScope(forum.getThread(route.targetThreadId), { ...item, ...binding }, store, actor, admin);
              }
              return binding;
            },
          });
          assertIntakeAccess(result, actor, admin, store);
          emitIntakeChange('intake.submitted', result, store);
          if (result.status === 'auto_routed') {
            const dispatched = await dispatchIntakeRoute(intake, result, forum, store, actor, admin);
            if (dispatched.revision !== result.revision || dispatched.pendingQuiescence) emitIntakeChange('intake.decided', dispatched, store);
            result = dispatched;
          }
          break;
        }
        case 'intake.get': {
          result = requireIntakeStore().getIntake(params.intakeId);
          assertIntakeAccess(result, actor, admin, store);
          break;
        }
        case 'intake.list':
        case 'intake.tuning.list':
        case 'intake.tuning.summary':
        case 'intake.tuning.export': {
          const intake = requireIntakeStore();
          const scope = intakeReadScope(params.owner, actor, admin, store);
          if (op === 'intake.list') result = intake.listIntake({ ...scope, status: params.status, sourceKind: params.sourceKind, limit: params.limit, cursor: params.cursor });
          if (op === 'intake.tuning.list') result = intake.listRoutingDecisions({ ...scope, routeKind: params.routeKind, verdict: params.verdict, limit: params.limit, cursor: params.cursor });
          if (op === 'intake.tuning.summary') result = intake.getTuningSummary(scope);
          if (op === 'intake.tuning.export') result = intake.exportTuningDataset({ ...scope, limit: params.limit });
          break;
        }
        case 'intake.decide':
        case 'intake.retryDelivery': {
          assertIntakeWritable(store);
          const intake = requireIntakeStore();
          const item = intake.getIntake(params.intakeId);
          assertIntakeAccess(item, actor, admin, store);
          const forum = getForumStore?.();
          result = op === 'intake.retryDelivery' ? intake.getDeliveryRetry({
            intakeId: item.intakeId, expectedRevision: params.expectedRevision,
          }) : intake.decideIntake({
            intakeId: item.intakeId, actorPrincipal: actor.principal, expectedRevision: params.expectedRevision, verdict: params.verdict,
            overrideRoute: params.overrideRoute, feedback: params.feedback, answerText: params.answerText, idempotencyKey: params.idempotencyKey,
            beforeCommit: (chosen, current) => {
              const binding = assertIntakeAccess({ ...current, finalRoute: chosen }, actor, admin, store, { bind: true });
              if (forum && chosen?.routeKind === 'continue_task') {
                assertIntakeDeliveryScope(forum.getThread(chosen.targetThreadId), { ...current, ...binding }, store, actor, admin);
              }
              return binding;
            },
          });
          try {
            result = await dispatchIntakeRoute(intake, result, forum, store, actor, admin);
          } finally {
            emitIntakeChange('intake.decided', result, store);
          }
          break;
        }
        case 'intake.completeAnswer': {
          assertIntakeWritable(store);
          const intake = requireIntakeStore();
          const item = intake.getIntake(params.intakeId);
          const binding = assertIntakeAccess(item, actor, admin, store, { bind: true });
          result = intake.completeInstantAnswer({
            intakeId: item.intakeId, expectedRevision: params.expectedRevision, answerText: params.answerText,
            actorPrincipal: actor.principal, idempotencyKey: params.idempotencyKey, binding,
          });
          if (result.revision !== item.revision) emitIntakeChange('intake.answered', result, store);
          break;
        }
        case 'intake.policy.get':
          result = requireIntakeStore().getPolicy();
          break;
        case 'intake.policy.set': {
          const soleOperator = Array.isArray(statePolicy.allowedPrincipals)
            && statePolicy.allowedPrincipals.length === 1 && statePolicy.allowedPrincipals[0] === actor.principal;
          assertFleetAdmin(actor, admin || soleOperator, op);
          assertIntakeWritable(store);
          result = requireIntakeStore().setPolicy({
            routeKind: params.routeKind, approvalMode: params.approvalMode, minConfidence: params.minConfidence,
            actorPrincipal: actor.principal, expectedRevision: params.expectedRevision,
          });
          emitChange('intake.policy_updated', { routeKind: result.routeKind, revision: result.revision });
          break;
        }
        case 'forum.threads.create': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forum mutation');
          }
          const forum = requireForumStore();
          result = forum.createThread({
            ...params,
            owner: admin && params.owner ? params.owner : actor.principal,
            actor: actor.principal,
          });
          emitChange('forum.thread.created', { threadId: result.threadId, mode: result.mode });
          break;
        }
        case 'forum.threads.get': {
          const forum = requireForumStore();
          const thr = forum.getThread(params.threadId);
          assertForumThreadAccess(thr, store, actor, admin);
          result = { ...thr, ...forum.pageThreadHistory(thr.threadId, { limit: params.historyLimit, cursors: params.historyCursors }) };
          break;
        }
        case 'forum.threads.getAttachment': {
          const forum = requireForumStore();
          const thread = forum.getThread(params.threadId);
          assertForumThreadAccess(thread, store, actor, admin);
          const attachment = forum.getAttachment(thread.threadId, params.attachmentId);
          if (!attachment) throw new StateStoreError('not-found', 'Forum thread attachment not found');
          const item = attachment.storedInTier2 && getArtifactStore?.()?.get(attachment.sha256, { scopeKey: forumArtifactScope(thread.threadId) });
          // SQLite retains the sanitized document for restores without the Tier 2 store.
          result = item
            ? { ...attachment, sanitized: JSON.parse(item.data.toString('utf8')), source: 'tier2' }
            : { ...attachment, source: 'forum' };
          break;
        }
        case 'forum.threads.list': {
          const forum = requireForumStore();
          result = !admin && params.owner && params.owner !== actor.principal
            ? [] : forum.listThreads({ ...params, owner: admin ? params.owner : actor.principal }, thread => canReadForumThread(thread, store, actor, admin));
          break;
        }
        case 'forum.threads.postInput': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forum mutation');
          }
          const forum = requireForumStore();
          const target = forum.getThread(params.threadId);
          assertForumThreadAccess(target, store, actor, admin);
          const post = held => forum.postInput({
            ...params,
            intakeScope: null,
            actor: actor.principal,
            isOperator: admin,
            stopActiveWritersFn: info => onStopActiveWriters ? onStopActiveWriters(info) : stopForumWorker(info, actor, held),
          });
          result = params.inputType === 'steer' ? await withForumWorker(forum, target, store, actor, admin, post) : await post(null);
          emitChange('forum.input.posted', { threadId: result.thread.threadId, inputId: result.input.inputId });
          break;
        }
        case 'forum.threads.setMode': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forum mutation');
          }
          const forum = requireForumStore();
          const target = forum.getThread(params.threadId);
          assertForumThreadAccess(target, store, actor, admin);
          result = await withForumWorker(forum, target, store, actor, admin, held => forum.setThreadMode({
            ...params,
            actor: actor.principal,
            stopActiveWritersFn: info => onStopActiveWriters ? onStopActiveWriters(info) : stopForumWorker(info, actor, held),
          }));
          emitChange('forum.thread.mode_changed', { threadId: result.thread.threadId, mode: result.thread.mode, downgraded: result.downgraded });
          break;
        }
        case 'forum.threads.admitContract': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forum mutation');
          }
          const forum = requireForumStore();
          const target = forum.getThread(params.threadId);
          assertForumThreadAccess(target, store, actor, admin);
          const workerId = typeof params.activeSessionId === 'string' ? params.activeSessionId.trim() : null;
          const admit = () => {
            let newMarker = null;
            if (workerId) {
              const sess = store.getSession(workerId);
              if (!sess) throw new StateStoreError('not-found', `Session not found: ${workerId}`);
              assertMachineAuthorized(sess.machineId, actor, admin);
              assertOwnedOrAdmin(sess, actor, admin, `session "${workerId}"`);
              const latest = forum.getThread(target.threadId);
              const binding = forum.getWorkerBinding(workerId);
              if (sess.forumBound === true && !binding?.threadId) {
                throw new StateStoreError('forum-unavailable', 'Forum worker binding cannot be verified; restore the matching snapshot or use a fresh Session');
              }
              if (sess.forumBound !== true && latest.mode === 'Autopilot' && ['active', 'idle'].includes(sess.status) && !latest.activeSessionId
                && latest.quiescenceState !== 'pending-quiescence' && !binding) {
                // Publish the durable repair marker first; an interrupted admission fails closed.
                newMarker = store.markForumBound(workerId);
              }
            }
            try {
              return forum.admitExecutionContract({
                ...params,
                actor: actor.principal,
                validateActiveSessionFn: sessionId => {
                  if (!['active', 'idle'].includes(store.getSession(sessionId)?.status)) {
                    throw new StateStoreError('conflict', 'Admitting an active Forum worker requires an active or idle Session');
                  }
                },
              });
            } catch (err) {
              if (newMarker && !forum.getWorkerBinding(workerId)) {
                store.clearForumBindingMarkerAfterRollback(workerId, newMarker.revision);
              }
              throw err;
            }
          };
          result = workerId ? await withSessionLifecycleLock(workerId, admit) : admit();
          emitChange('forum.contract.admitted', { threadId: result.threadId, executionRevision: result.executionRevision });
          break;
        }
        case 'forum.threads.attachArtifact': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forum mutation');
          }
          const forum = requireForumStore();
          const target = forum.getThread(params.threadId);
          assertForumThreadAccess(target, store, actor, admin);
          const artStore = typeof getArtifactStore === 'function' ? getArtifactStore() : null;
          result = await withForumWorker(forum, target, store, actor, admin, async held => {
            const attached = forum.attachSanitizedExecutionArtifact({ ...params, artifactStore: artStore, actor: actor.principal });
            if (attached.thread.quiescenceState === 'pending-quiescence') {
              const stop = held ? info => stopForumWorker(info, actor, held) : null;
              return { ...attached, ...await forum.retryWriterFence(attached.thread, stop) };
            }
            return attached;
          });
          emitChange('forum.attachment.added', { threadId: result.thread.threadId, attachmentId: result.attachment.attachmentId });
          break;
        }
        case 'forum.steeringCards.emit': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Steering Card emission');
          }
          const forum = requireForumStore();
          const target = forum.getThread(params.threadId);
          assertForumThreadAccess(target, store, actor, admin);
          const effSessId = typeof params.sessionId === 'string' ? params.sessionId.trim() : null;
          if (effSessId && (params.kind || 'worker-blocking') === 'worker-blocking') {
            const sess = store.getSession(effSessId);
            if (!sess) throw new StateStoreError('not-found', `Session not found: ${effSessId}`);
            assertMachineAuthorized(sess.machineId, actor, admin);
            assertOwnedOrAdmin(sess, actor, admin, `session "${effSessId}"`);
          }
          result = await forum.emitSteeringCard({
            ...params,
            actor: actor.principal,
            suspendWorkerFn: info => stopForumWorker(info, actor),
            isSuspensionCurrentFn: card => isCardSuspensionCurrent(store, card),
            isActiveWorkerFn: sessionId => ['active', 'idle'].includes(store.getSession(sessionId)?.status),
          });
          emitChange('forum.steering_card.emitted', { cardId: result.card.cardId, threadId: result.card.threadId, kind: result.card.kind });
          break;
        }
        case 'forum.steeringCards.list': {
          const forum = requireForumStore();
          const visibleThreads = new Map();
          result = forum.listSteeringCards(params, threadId => {
            if (!visibleThreads.has(threadId)) {
              visibleThreads.set(threadId, canReadForumThread(forum.getThread(threadId), store, actor, admin));
            }
            return visibleThreads.get(threadId);
          });
          break;
        }
        case 'forum.steeringCards.answer': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Steering Card answer');
          }
          const forum = requireForumStore();
          const card = forum.getSteeringCard(params.cardId);
          if (!card) throw new StateStoreError('not-found', `Steering Card not found: ${params.cardId}`);
          const assertParentAccess = () => assertForumThreadAccess(forum.getThread(card.threadId), store, actor, admin);
          assertParentAccess();
          if (!admin) {
            throw new StateStoreError('forbidden', 'Only an authorized operator/admin principal can answer a Steering Card');
          }
          const decision = card.kind === 'standalone' ? steeringDecisionHandlers.get(card.proposalAction) : null;
          const answer = () => forum.answerSteeringCard({
            cardId: card.cardId,
            answers: params.answers,
            idempotencyKey: params.idempotencyKey,
            actor: actor.principal,
            queueResumeFn: onQueueSteeringResume || forum.queueSteeringResume,
            isSuspensionCurrentFn: workerCard => isCardSuspensionCurrent(store, workerCard),
            resolveDecisionRevisionsFn: typeof decision?.resolveRevisions === 'function'
              ? () => decision.resolveRevisions({ card, stateStore: store, forum }) : null,
            commitDecisionFn: typeof decision?.commit === 'function'
              ? handoff => decision.commit({ ...handoff, stateStore: store, forum, actor }) : null,
          });
          result = card.kind === 'worker-blocking' && card.sessionId
            ? await withSessionLifecycleLock(card.sessionId, () => {
              const session = store.getSession(card.sessionId);
              if (!session) throw new StateStoreError('not-found', `Session not found: ${card.sessionId}`);
              assertParentAccess();
              assertMachineAuthorized(session.machineId, actor, admin);
              return answer();
            }) : await answer();
          emitChange('forum.steering_card.answered', { cardId: result.card.cardId, threadId: card.threadId, applied: result.applied });
          break;
        }
        case 'router.route': {
          const router = typeof getStatelessRouter === 'function' ? getStatelessRouter() : null;
          if (!router) throw new StateStoreError('not-found', 'Stateless decision.ask router is not configured on this Gateway Hub');
          const { eventType, task, payload, threadId = payload?.threadId } = params;
          if (payload?.threadId !== undefined && payload.threadId !== threadId) {
            throw new StateStoreError('invalid-input', 'Routing Thread IDs must match');
          }
          result = await router.routeEvent({ eventType, task, payload, threadId, actor, workClass: 'interactive' });
          break;
        }
        case 'moderator.propose': {
          if (!admin) throw new StateStoreError('forbidden', 'moderator.propose requires admin/moderator authority');
          const coord = typeof getModeratorCoordinator === 'function' ? getModeratorCoordinator() : null;
          if (!coord) throw new StateStoreError('not-found', 'Moderator coordinator is not configured on this Gateway Hub');
          assertMaintenanceWritable();
          result = await coord.submitAgendaProposal(params);
          break;
        }
        case 'moderator.sweep': {
          if (!admin) throw new StateStoreError('forbidden', 'moderator.sweep requires admin/moderator authority');
          result = await runModeratorSweep(params, actor);
          break;
        }
        case 'moderator.getPlanSweepCard': {
          if (!admin) throw new StateStoreError('forbidden', 'moderator.getPlanSweepCard requires admin authority');
          result = store.getPlanSweepCard?.() ?? null;
          break;
        }
        case 'distiller.enqueue': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing distillation enqueue');
          }
          const dist = typeof getKnowledgeDistiller === 'function' ? getKnowledgeDistiller() : null;
          if (!dist) throw new StateStoreError('not-found', 'Knowledge Distiller is not configured on this Gateway Hub');
          if (!admin) throw new StateStoreError('forbidden', 'distiller.enqueue requires admin/moderator authority');
          result = dist.enqueueDistillation(params);
          break;
        }
        case 'distiller.processIdle': {
          if (!admin) throw new StateStoreError('forbidden', 'distiller.processIdle requires admin/moderator authority');
          result = await processIdleDistillation(params);
          break;
        }
        case 'distiller.listNominations': {
          if (!admin) throw new StateStoreError('forbidden', 'distiller.listNominations requires admin authority');
          if (typeof store.listPromotionNominations !== 'function') {
            throw new StateStoreError('not-found', 'Promotion nomination store is not configured on this Gateway Hub');
          }
          result = store.listPromotionNominations(params);
          break;
        }
        case 'connections.validate': {
          const providers = listLiveProviders({});
          const checks = [];
          checks.push({
            hop: 'gateway-hub',
            ok: true,
            detail: `Live provider count: ${providers.length}`,
          });
          checks.push({
            hop: 'gateway-state',
            ok: !store.closed && !store.standby,
            detail: store.standby ? 'State store is in standby' : `revision=${store.revision}`,
          });

          const targetHost = typeof params.hostId === 'string' ? store.getHost(params.hostId) : null;
          const targetVenue = typeof params.venueId === 'string' ? store.getVenue(params.venueId) : null;
          const targetSession = typeof params.sessionId === 'string' ? store.getSession(params.sessionId) : null;
          const targetMachineId = params.machineId || targetHost?.machineId || targetVenue?.machineId || targetSession?.machineId || null;

          if (params.sessionId) {
            checks.push({
              hop: `session:${params.sessionId}`,
              ok: Boolean(targetSession && targetSession.status !== 'closed'),
              detail: !targetSession
                ? 'Session record not found'
                : `status=${targetSession.status} machine=${targetSession.machineId}`,
            });
          }

          if (targetMachineId) {
            const machine = store.getMachine(targetMachineId);
            checks.push({
              hop: `machine:${targetMachineId}`,
              ok: Boolean(machine && machine.status === 'online'),
              detail: machine ? `status=${machine.status}, generation=${machine.generation}` : 'Machine not registered',
            });
          }

          if (params.requireVault || targetHost) {
            // Select a Vault provider permitted by the caller's allowedMachines allowlist!
            const vaultCandidates = providers.filter(p => p.service === 'vault');
            const allowedVault = vaultCandidates.find(p => {
              if (!Array.isArray(actor?.allowedMachines) || actor.allowedMachines.length === 0 || actor.allowedMachines.includes('*')) {
                return true;
              }
              return actor.allowedMachines.includes(p.machineId);
            });
            const vaultProbe = allowedVault
              ? await requestProviderJsonRpc({
                  service: 'vault',
                  role: allowedVault.role,
                  machineId: allowedVault.machineId,
                  actor,
                  request: { op: 'status' },
                  timeoutMs: 3000,
                })
              : { ok: false, message: 'No authorized Vault provider registered on Gateway' };
            const vaultReady = vaultProbe.ok === true && vaultProbe.standby !== true;
            checks.push({
              hop: 'vault-provider',
              ok: vaultReady,
              detail: vaultReady
                ? `Vault status verified on ${vaultProbe.providerMachineId} (gen=${vaultProbe.providerGeneration})`
                : (vaultProbe.standby === true
                  ? `Vault on ${vaultProbe.providerMachineId} is in standby (awaiting configuration)`
                  : `Vault application readiness probe failed: ${vaultProbe.message || 'no reply'}`),
            });
          }

          if (params.hostId) {
            if (!targetHost) {
              checks.push({ hop: `host:${params.hostId}`, ok: false, detail: 'Host record not found' });
            } else {
              const hostControlService = controlServiceForHost(targetHost);
              const hostProbe = await requestProviderJsonRpc({
                ...hostRpcRoute(targetHost, hostControlService),
                actor,
                request: { op: 'ping', hostId: targetHost.hostId },
                timeoutMs: 3000,
              });
              checks.push({
                hop: `host:${params.hostId}`,
                ok: targetHost.status === 'online' && hostProbe.ok === true,
                detail: hostProbe.ok
                  ? `Host application readiness verified on ${targetHost.machineId} via ${hostControlService} (harnessMode=${targetHost.harnessMode})`
                  : `Host status=${targetHost.status}, readiness probe failed on ${hostControlService}: ${hostProbe.message || 'no reply'}`,
              });
            }
          }

          if (params.venueId) {
            if (!targetVenue) {
              checks.push({ hop: `venue:${params.venueId}`, ok: false, detail: 'Venue record not found' });
            } else {
              const venueProbe = await callVenueProvider(targetVenue, {
                actor,
                request: {
                  op: 'status',
                  venueId: targetVenue.venueId,
                  workspace: targetVenue.workspace || null,
                  prefix: targetVenue.prefix || null,
                  sourceId: targetVenue.sourceId || null,
                  repo: targetVenue.metadata?.repo || null,
                  branch: targetVenue.metadata?.branch || null,
                  codename: targetVenue.metadata?.codename || null,
                },
                timeoutMs: 10_000,
              });
              const zeroInfOk = venueProbe.venueModelRequests === undefined || venueProbe.venueModelRequests === 0;
              checks.push({
                hop: `venue:${params.venueId}`,
                ok: targetVenue.state !== 'draining' && targetVenue.venueModelRequests === 0 && venueProbe.ok === true && zeroInfOk,
                detail: venueProbe.ok
                  ? `Venue tool projection verified on ${targetVenue.machineId} (state=${targetVenue.state}, prefix=${targetVenue.prefix}, modelRequests=${venueProbe.venueModelRequests ?? 0})`
                  : `Venue state=${targetVenue.state}, readiness probe failed: ${venueProbe.message || 'no reply'}`,
              });
            }
          }

          const allOk = checks.every(c => c.ok);
          result = {
            ok: allOk,
            validatedAt: new Date().toISOString(),
            checks,
          };
          emitChange('connection.validated', { ok: allOk, hops: checks.length });
          break;
        }
        // --- Phase 8.2: Multi-Forge Repository Normalization, Working Sets, Projects & PRs-as-Conversations ---
        case 'repos.resolve': {
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = forge.resolveRepo(params.repo, {
            defaultForgeKind: params.defaultForgeKind || 'github',
            defaultHost: params.defaultHost || 'github.com',
          });
          break;
        }
        case 'repos.upsert': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          assertFleetAdmin(actor, admin, op);
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = forge.upsertRepo(params);
          emitChange('repo.upserted', { repoKey: result.repoKey, forgeKind: result.forgeKind });
          break;
        }
        case 'workingSet.list': {
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = { repos: forge.listWorkingSet(params) };
          break;
        }
        case 'workingSet.pin': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = forge.pinRepo(params.repo);
          emitChange('workingSet.pinned', { repoKey: result.repoKey });
          break;
        }
        case 'workingSet.unpin': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = forge.unpinRepo(params.repo);
          emitChange('workingSet.unpinned', { repoKey: result.repoKey });
          break;
        }
        case 'projects.upsert': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = forge.upsertProject(params);
          emitChange('project.upserted', { projectId: result.projectId });
          break;
        }
        case 'projects.list': {
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = { projects: forge.listProjects() };
          break;
        }
        case 'prs.open': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const { explicitBinding: _eb, ...safeParams } = params;
          if (params.operatorManagedBranch !== undefined && typeof params.operatorManagedBranch !== 'boolean') {
            throw new StateStoreError('invalid-input', 'operatorManagedBranch must be a boolean');
          }
          const operatorManagedBranch = params.operatorManagedBranch === true;
          if (operatorManagedBranch) assertFleetAdmin(actor, admin, op);
          validateOwningThread(params.threadId, { allowClosed: true });
          result = await forge.openPr({
            ...safeParams,
            actor: actor.principal,
            idempotencyKey: params.idempotencyKey,
            operatorManagedBranch,
            authorizeBranch: (repoKey, branch) => {
              const owner = validateOwningThread(params.threadId);
              const claims = store.listClaims({ resourceKind: 'worktree' }).filter(claim =>
                isOpenClaim(claim) && claim.forgeBranch?.repoKey === repoKey && claim.forgeBranch.branch === branch);
              for (const claim of claims) {
                const owned = owner?.forumThreadId
                  ? claim.threadId === owner.forumThreadId
                  : owner?.sessionId && claim.sessionId === owner.sessionId
                    && (!claim.threadId || threadHoldsCustodyLease(store, claim.threadId, owner.sessionId));
                if (!owned) throw new StateStoreError('forbidden', 'A different Thread or session owns this PR branch');
                assertClaimAuthorized(store, claim, actor, admin);
              }
              if (!claims.length && !operatorManagedBranch) {
                throw new StateStoreError('forbidden', 'Opening a PR requires an active worktree claim for the repository and head branch');
              }
            },
            withOwningThreadLock: (threadId, run) => withSessionLifecycleLock(threadId, () => {
              validateOwningThread(threadId, { allowClosed: true });
              return run();
            }),
          });
          const eventType = result.pr.state === 'merged' || result.pr.state === 'closed' ? `pr.${result.pr.state}` : 'pr.opened';
          emitChange(eventType, { prId: result.pr.prId, repoKey: result.pr.repoKey, threadId: result.pr.threadId });
          break;
        }
        case 'prs.update': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const { explicitBinding: _eb, ...safeParams } = params;
          result = await forge.updatePr({
            ...safeParams,
            actor: actor.principal,
            idempotencyKey: params.idempotencyKey,
            authorizeClaim: authorizePrClaim,
            withOwningThreadLock: (threadId, update) => withSessionLifecycleLock(threadId, () => {
              if (params.threadId != null) validateOwningThread(threadId);
              return update();
            }),
          });
          emitChange('pr.updated', { prId: result.pr.prId, state: result.pr.state });
          break;
        }
        case 'prs.list': {
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const { sessionId, ...filters } = params;
          if (sessionId !== undefined) {
            if (filters.threadId !== undefined) {
              throw new StateStoreError('invalid-input', 'Filter pull requests by either sessionId or threadId, not both');
            }
            const session = typeof sessionId === 'string' ? store.getSession(sessionId) : null;
            if (!session) throw new StateStoreError('not-found', 'Selected session does not exist');
            const binding = getForumStore?.()?.getWorkerBinding(sessionId);
            if (!binding?.threadId && session.forumBound === true) {
              throw new StateStoreError('forum-unavailable', 'Forum worker binding cannot be verified');
            }
            filters.threadId = binding?.threadId ?? sessionId;
          }
          result = { prs: forge.listPrs(filters) };
          break;
        }
        case 'prs.get': {
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          if (params.refresh && (store.readOnly || store.standby)) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge refresh');
          }
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const got = await forge.getPr(params.prId, { refresh: Boolean(params.refresh) });
          if (!got) throw new StateStoreError('not-found', `Pull request not found: ${params.prId}`);
          result = got;
          break;
        }
        case 'prs.threads': {
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = { prId: params.prId, threads: forge.listPrThreads(params.prId) };
          break;
        }
        case 'prs.reply': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const { explicitBinding: _eb, ...safeParams } = params;
          result = await forge.replyToPrThread({ ...safeParams, author: actor.principal, idempotencyKey: params.idempotencyKey });
          emitChange('pr.replied', { prId: result.pr.prId, threadId: result.thread.threadId });
          break;
        }
        case 'prs.resolve': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = await forge.resolvePrThread({
            prId: params.prId,
            threadId: params.threadId,
            resolved: params.resolved !== false,
            actor: actor.principal,
            idempotencyKey: params.idempotencyKey,
            authorizeClaim: authorizePrClaim,
          });
          emitChange('pr.thread.resolved', { prId: result.pr.prId, threadId: result.thread.threadId, resolved: result.thread.resolved });
          break;
        }
        case 'prs.review': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
          }
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const { explicitBinding: _eb, ...safeParams } = params;
          result = await forge.submitPrReview({ ...safeParams, reviewer: actor.principal, idempotencyKey: params.idempotencyKey });
          emitChange('pr.reviewed', { prId: result.pr.prId, verdict: result.review.verdict });
          break;
        }
        case 'prs.wait':
        case 'prs.waitReconcile': {
          const reconcile = op === 'prs.waitReconcile';
          if (reconcile && (store.readOnly || store.standby)) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge background polling');
          }
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          result = await forge.waitForPrEvents({
            prId: params.prId,
            sinceCursor: params.sinceCursor ?? 0,
            limit: params.limit,
            until: params.until || 'any',
            timeoutMs: Math.min(60_000, Math.max(50, Number(params.timeoutMs || 5000))),
            signal,
            reconcile,
            ...(reconcile ? { authorizeClaim: authorizePrClaim, withOwningThreadLock: withSessionLifecycleLock } : {}),
          });
          break;
        }
        case 'prs.merge': {
          const actorKind = Array.isArray(actor.roles) && actor.roles.includes('human') ? 'human' : 'agent';
          const assertMergeAllowed = () => {
            if (store.readOnly || store.standby) {
              throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing forge mutation');
            }
            if (actorKind === 'agent' && isRecoveryPaused(store)) {
              throw new StateStoreError('recovery-paused', 'Resume Gateway recovery before merging pull requests as an agent');
            }
          };
          assertMergeAllowed();
          if (params.explicitBinding !== undefined) throw new StateStoreError('forbidden', 'Overriding repository Vault accountBinding via explicitBinding is not permitted');
          const forge = typeof getForgeStore === 'function' ? getForgeStore() : null;
          if (!forge) throw new StateStoreError('not-found', 'Multi-forge store is not configured on this Gateway Hub');
          const { explicitBinding: _eb, ...safeParams } = params;
          result = await forge.mergePr({
            ...safeParams,
            actor: actor.principal,
            actorKind,
            operatorConsent: Boolean(params.operatorConsent && admin),
            idempotencyKey: params.idempotencyKey,
            authorizeClaim: authorizePrClaim,
            assertMergeAllowed,
          });
          emitChange('pr.merged', { prId: result.pr.prId, mergeSha: result.pr.mergeSha, claimSettled: Boolean(result.claim) });
          break;
        }
        case 'fence.status': {
          const fence = typeof getResourceFence === 'function' ? getResourceFence() : null;
          if (!fence) throw new StateStoreError('not-found', 'Gateway resource fence is not configured on this Hub');
          const mId = typeof params.machineId === 'string' && params.machineId.trim() ? params.machineId.trim().toLowerCase() : null;
          if (mId) assertMachineAuthorized(mId, actor, admin);
          const entries = fence.listCustody({ state: params.state || null, machineId: mId }).filter(e => {
            try {
              assertMachineAuthorized(e.machineId, actor, admin);
              return true;
            } catch {
              return false;
            }
          });
          result = {
            authorityIncarnation: fence.authorityIncarnation,
            custody: entries,
          };
          break;
        }
        case 'fence.sync': {
          const fence = typeof getResourceFence === 'function' ? getResourceFence() : null;
          if (!fence) throw new StateStoreError('not-found', 'Gateway resource fence is not configured on this Hub');
          if (store.readOnly || store.standby || (typeof isAuthorityRestricted === 'function' && isAuthorityRestricted())) {
            throw new StateStoreError('standby-writer', 'Gateway Hub authority admissions are closed; refusing fence sync');
          }
          const mId = typeof params.machineId === 'string' ? params.machineId.trim().toLowerCase() : '';
          if (!mId) throw new StateStoreError('invalid-input', 'fence.sync requires machineId');
          assertMachineAuthorized(mId, actor, admin);
          result = fence.reconcileHostCustody({
            machineId: mId,
            custodyEntries: Array.isArray(params.custodyEntries) ? params.custodyEntries : [],
            releasedKeys: Array.isArray(params.releasedKeys) ? params.releasedKeys : [],
          }, verifyHostRelease);
          emitChange('fence.synced', { machineId: mId, authorityIncarnation: result.authorityIncarnation });
          break;
        }
        case 'custody.release':
        case 'custody.takeover': {
          const releasing = op === 'custody.release';
          if (!admin) throw new StateStoreError('forbidden', 'Managing operator custody requires admin role');
          let operatorId;
          try { operatorId = assertCustodyOperatorId(actor.principal); }
          catch (err) { throw new StateStoreError('invalid-input', err.message); }
          if (store.readOnly || store.standby || isAuthorityRestricted?.()) {
            throw new StateStoreError('standby-writer', `Gateway authority admissions are closed; refusing ${op}`);
          }
          if (typeof params.resourceKey !== 'string' || !params.resourceKey.trim()) {
            throw new StateStoreError('invalid-input', `${op} requires a canonical resourceKey`);
          }
          if (releasing && params.confirmStopped !== true) {
            throw new StateStoreError('invalid-input', 'Confirm all operator workspace writers have stopped');
          }
          if (!releasing && params.ttlMs !== undefined && (!Number.isSafeInteger(params.ttlMs) || params.ttlMs < 1000)) {
            throw new StateStoreError('invalid-input', 'custody.takeover ttlMs must be an integer of at least 1000');
          }
          const custody = getResourceFence?.()?.getCustody(params.resourceKey);
          if (!custody || (!releasing && custody.state === 'released')) throw new StateStoreError('not-found', 'No held custody for the requested resource');
          assertMachineAuthorized(custody.machineId, actor, admin);
          if (releasing && (custody.ownerKind !== 'operator' || custody.ownerId !== operatorId)) {
            throw new StateStoreError('forbidden', 'Only the current operator can settle this workspace');
          }
          if (releasing && custody.state === 'released') {
            result = { ok: true, released: true, deduplicated: true };
            break;
          }
          function matchesWorkspace(venue) {
            if (!venue?.workspace || venue.machineId?.trim().toLowerCase() !== custody.machineId) return false;
            try {
              return normalizeResourceKey({
                kind: 'worktree', machineId: venue.machineId, resolvedPath: venue.workspace,
              }) === custody.resourceKey;
            } catch { return false; }
          }
          const requestedVenue = params.venueId ? store.getVenue?.(params.venueId) : null;
          if (params.venueId && (!matchesWorkspace(requestedVenue)
              || (custody.ownerKind === 'worker' && params.venueId !== custody.ownerId))) {
            throw new StateStoreError('conflict', 'Venue does not own the requested workspace');
          }
          const ownerVenue = custody.ownerKind === 'worker' ? store.getVenue?.(custody.ownerId) : null;
          const venues = requestedVenue ? [requestedVenue] : (matchesWorkspace(ownerVenue) ? [ownerVenue]
            : (store.listVenues?.() ?? []).filter(matchesWorkspace));
          const routes = new Map();
          for (const venue of venues) {
            const source = venue.sourceId ? store.getVenueSource?.(venue.sourceId) : null;
            const metadata = source?.machineId?.trim().toLowerCase() === custody.machineId ? source.metadata : null;
            const standalone = venue.metadata?.standaloneProvider === true
              || ((venue.kind === 'static' || venue.kind === 'home-escape-hatch') && !venue.sourceId && venue.metadata?.service);
            const endpoint = standalone ? venueProviderRoute(venue) : null;
            const route = standalone
              ? [endpoint.service, endpoint.role, endpoint.providerVenueId ?? venue.venueId]
              : [metadata?.allocatorService || 'venue-allocator', metadata?.allocatorRole || 'provider', null];
            routes.set(JSON.stringify(route), route);
          }
          if (routes.size > 1) throw new StateStoreError('conflict', 'Multiple allocators are registered for this workspace; specify venueId');
          const [service, role, standaloneVenueId] = routes.values().next().value ?? ['venue-allocator', 'provider', null];
          const liveAllocator = listLiveProviders({ service, role }).find(p =>
            p.machineId?.trim().toLowerCase() === custody.machineId && (!standaloneVenueId || p.metadata?.venueId === standaloneVenueId));
          if (!liveAllocator) throw new StateStoreError('allocator-unreachable', `No live allocator on machine "${custody.machineId}"`);
          const reply = await requestProviderJsonRpc({
            service, role, machineId: liveAllocator.machineId, actor, timeoutMs: 15_000,
            ...(standaloneVenueId ? { providerVenueId: standaloneVenueId } : {}),
            request: {
              op, resource: custody.resourceKey, operatorId,
              expectedContainmentToken: custody.containmentToken,
              ...(releasing ? { confirmStopped: true } : (params.ttlMs === undefined ? {} : { ttlMs: params.ttlMs })),
            },
          });
          if (reply?.ok !== true) {
            throw new StateStoreError(reply?.code || 'custody-operation-failed', reply?.message || `Allocator could not complete ${op}`);
          }
          if (!releasing) {
            const fence = getResourceFence?.();
            const current = fence?.getCustody(custody.resourceKey);
            if (store.readOnly || store.standby || isAuthorityRestricted?.()
                || current?.ownerKind !== 'operator' || current.ownerId !== operatorId
                || current.containmentToken !== reply.custody?.containmentToken || current.state !== 'active'
                || current.authorityIncarnation !== fence.authorityIncarnation) {
              throw new StateStoreError('custody-sync-pending', 'Gateway has not accepted the operator custody transfer');
            }
            reply.custody = current;
          }
          result = reply;
          if (!reply.deduplicated) emitChange(releasing ? 'custody.released' : 'custody.taken-over', { resourceKey: custody.resourceKey, operatorId });
          break;
        }
        case 'broker.grant': {
          const broker = typeof getWriteBroker === 'function' ? getWriteBroker() : null;
          if (!broker) throw new StateStoreError('not-found', 'Gateway write broker is not configured on this Hub');
          if (store.readOnly || store.standby || (typeof isAuthorityRestricted === 'function' && isAuthorityRestricted())) {
            throw new StateStoreError('standby-writer', 'Gateway Hub authority admissions are closed; refusing broker grant');
          }
          if (!admin) throw new StateStoreError('forbidden', 'Issuing external write broker grants requires admin role');
          if (typeof params.idempotencyKey !== 'string' || !params.idempotencyKey.trim()) {
            throw new StateStoreError('invalid-input', 'broker.grant requires idempotencyKey');
          }
          result = broker.issueGrant({
            actor: params.actor,
            provider: params.provider || 'github',
            repo: params.repo,
            allowedOperations: params.allowedOperations,
            ttlSec: params.ttlSec,
            idempotencyKey: params.idempotencyKey,
            issuer: actor.principal,
          });
          if (!result.deduplicated) emitChange('broker.grant.issued', { grantId: result.grantId, actor: result.actor, repo: result.repo });
          break;
        }
        case 'broker.recover': {
          if (!admin) throw new StateStoreError('forbidden', 'Recovering pending broker intents requires admin role');
          if (store.readOnly || store.standby || canRecoverWriteBroker?.() === false) {
            throw new StateStoreError('standby-writer', 'Gateway does not own the writer lease for broker recovery');
          }
          const broker = getWriteBroker?.();
          if (!broker) throw new StateStoreError('not-found', 'Gateway write broker is not configured on this Hub');
          result = broker.recoverStoppedExecutors();
          break;
        }
        case 'broker.write': {
          const broker = typeof getWriteBroker === 'function' ? getWriteBroker() : null;
          if (!broker) throw new StateStoreError('not-found', 'Gateway write broker is not configured on this Hub');
          if (store.readOnly || store.standby || (typeof isAuthorityRestricted === 'function' && isAuthorityRestricted())) {
            throw new StateStoreError('standby-writer', 'Gateway Hub authority admissions are closed; refusing broker write');
          }
          const executorAvailable = typeof hasBrokerExecutor === 'function'
            ? hasBrokerExecutor(params.operation)
            : typeof executeBrokerWrite === 'function';
          if (!executorAvailable || typeof executeBrokerWrite !== 'function') {
            throw new StateStoreError('unavailable', `Gateway Hub has no configured provider write executor for operation "${String(params.operation || '')}"`);
          }
          result = await broker.submitExternalWrite({
            grantId: params.grantId,
            actor: actor.principal,
            idempotencyKey: params.idempotencyKey,
            target: params.target,
            operation: params.operation,
            payload: params.payload || {},
            executeFn: (writeReq) => {
              const signals = [writeReq?.signal, shutdownController.signal].filter(Boolean);
              const combinedSignal = signals.length > 1 && typeof AbortSignal?.any === 'function'
                ? AbortSignal.any(signals)
                : (signals[0] || shutdownController.signal);
              return executeBrokerWrite({ ...writeReq, signal: combinedSignal }, actor);
            },
          });
          emitChange('broker.write.processed', { intentId: result.intent?.intentId, status: result.intent?.status });
          break;
        }
        case 'broker.reconcile': {
          const broker = typeof getWriteBroker === 'function' ? getWriteBroker() : null;
          if (!broker) throw new StateStoreError('not-found', 'Gateway write broker is not configured on this Hub');
          if (store.readOnly || store.standby || (typeof isAuthorityRestricted === 'function' && isAuthorityRestricted())) {
            throw new StateStoreError('standby-writer', 'Gateway Hub authority admissions are closed; refusing broker reconcile');
          }
          if (!admin) throw new StateStoreError('forbidden', 'Reconciling unknown external write outcomes requires admin role');
          result = broker.reconcileUnknownOutcome(params.intentId, {
            resolvedStatus: params.resolvedStatus,
            evidence: params.evidence || {},
          });
          emitChange('broker.write.reconciled', { intentId: result.intentId, status: result.status });
          break;
        }
        case 'broker.intents': {
          const broker = typeof getWriteBroker === 'function' ? getWriteBroker() : null;
          if (!broker) throw new StateStoreError('not-found', 'Gateway write broker is not configured on this Hub');
          let intents = broker.listIntents({ status: params.status || null });
          if (!admin) intents = intents.filter(i => i.actor === actor.principal);
          result = { authorityIncarnation: broker.authorityIncarnation, intents };
          break;
        }
        // --- Phase 8.3: Tiered Compute Provisioning & Managed Container/Codespace Reuse Pools ---
        case 'compute.profiles.upsert': {
          assertFleetAdmin(actor, admin, op);
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          assertComputeWritable();
          result = pools.upsertProfile(params, { assertWritable: assertComputeWritable });
          emitChange('compute.profile.upserted', { profileId: result.profileId, tier: result.tier });
          break;
        }
        case 'compute.pools.list': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          result = {
            profiles: pools.listProfiles(),
            instances: pools.listInstances(params),
            intents: pools.listIntents({}).map(intent => {
              if (admin || intent.actor === actor.principal) {
                try {
                  assertMachineAuthorized(intent.providerMachineId, actor, admin);
                  return intent;
                } catch (err) {
                  if (err?.code !== 'forbidden') throw err;
                }
              }
              const { resumeToken, interactivePrompt, profileSnapshot, ...summary } = intent;
              return summary;
            }),
            custodies: pools.listUnsettledCustody(params.instanceId || null),
          };
          break;
        }
        case 'compute.provision': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          if (params.operatorGrant !== undefined && typeof params.operatorGrant !== 'boolean') {
            throw new StateStoreError('invalid-input', 'operatorGrant must be a boolean');
          }
          result = await pools.provisionCompute({
            ...params,
            actor: actor.principal,
            operatorGrant: params.operatorGrant === true && admin,
            assertWritable: assertComputeWritable,
            resolveDriver: intent => {
              const { providerMachineId = null, driverRole = null, engine = null } = intent || {};
              if (providerMachineId) assertMachineAuthorized(providerMachineId, actor, admin);
              const driver = getComputeDriver?.(params.profileId, { actor, providerMachineId, driverRole, engine: engine || intent?.profileSnapshot?.engine });
              if (driver?.providerMachineId) assertMachineAuthorized(driver.providerMachineId, actor, admin);
              return driver;
            },
          });
          assertComputeWritable();
          const intentMachine = result.intent?.providerMachineId || computeProviderMachine(result.instance);
          if (intentMachine) assertMachineAuthorized(intentMachine, actor, admin);
          emitChange('compute.provisioned', { profileId: params.profileId, status: result.status });
          break;
        }
        case 'compute.lease.exclusive': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          const inst = params.instanceId ? pools.getInstance(params.instanceId) : null;
          const instMachineId = computeProviderMachine(inst);
          if (instMachineId) assertMachineAuthorized(instMachineId, actor, admin);
          const venueId = computeWorktreeVenue(inst);
          const acquire = async () => {
            assertComputeWritable();
            if (venueId) {
              const venue = store.getVenue(venueId);
              if (!venue || (instMachineId && venue.machineId !== instMachineId)) {
                throw new StateStoreError('venue-not-quiescent', `Cannot establish the runtime bound to Venue "${venueId}"`);
              }
              assertMachineAuthorized(venue.machineId, actor, admin);
              assertOwnedOrAdmin(venue, actor, admin, `venue "${venueId}"`);
              if (store.listAttachments({ venueId }).some(a => a.status === 'pending' || a.status === 'attached')) {
                throw new StateStoreError('venue-attached', `Venue "${venueId}" has a session attachment; detach it before taking an exclusive lease`);
              }
              const providers = () => listLiveVenueProviders(venue);
              const [provider, competing] = providers();
              if (!provider || competing) {
                throw new StateStoreError('venue-not-quiescent', `Cannot verify a single live runtime for Venue "${venueId}"`);
              }
              const reply = await callVenueProvider(venue, {
                registrationId: provider.registrationId, actor,
                request: { op: 'venue.verifyQuiescent', venueId },
              });
              assertComputeWritable();
              const [current, overlap] = providers();
              if (!reply.ok || reply.venueId !== venueId || reply.quiescent !== true
                || !current || current.registrationId !== provider.registrationId || overlap) {
                throw new StateStoreError('venue-not-quiescent', `Venue "${venueId}" has not confirmed that its executions have drained`);
              }
            }
            const driver = inst?.profileId && typeof getComputeDriver === 'function'
              ? getComputeDriver(inst.profileId, { actor, providerMachineId: instMachineId, driverRole: inst.metadata?.driverRole || null, engine: inst.engine })
              : null;
            return pools.acquireExclusiveLease({
              ...params,
              ownerId: actor.principal,
              assertWritable: assertComputeWritable,
              stopPriorProcesses: typeof driver?.stopPriorProcesses === 'function' ? req => driver.stopPriorProcesses(req) : null,
            });
          };
          result = venueId ? await withVenueLock(venueId, acquire) : await acquire();
          assertComputeWritable();
          emitChange('compute.lease.exclusive', { instanceId: params.instanceId, leaseId: result.lease.leaseId });
          break;
        }
        case 'compute.lease.subvenue': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          const inst = params.instanceId ? pools.getInstance(params.instanceId) : null;
          const instMachineId = computeProviderMachine(inst);
          if (instMachineId) assertMachineAuthorized(instMachineId, actor, admin);
          const driver = inst?.profileId && typeof getComputeDriver === 'function'
            ? getComputeDriver(inst.profileId, { actor, providerMachineId: instMachineId, driverRole: inst.metadata?.driverRole || null, engine: inst.engine })
            : null;
          result = await pools.acquireSubVenueLease({
            ...params,
            ownerId: actor.principal,
            assertWritable: assertComputeWritable,
            createSubVenue: typeof driver?.createSubVenue === 'function'
              && typeof (driver.releaseSubVenue ?? driver.deleteSubVenue) === 'function'
              ? req => driver.createSubVenue(req) : null,
          });
          assertComputeWritable();
          emitChange('compute.lease.subvenue', { instanceId: params.instanceId, leaseId: result.lease.leaseId });
          break;
        }
        case 'compute.lease.registerProcess': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          const lease = pools.getLease(params.leaseId);
          if (!lease) throw new StateStoreError('not-found', `Compute lease not found: ${params.leaseId}`);
          if (lease.ownerId !== actor.principal) throw new StateStoreError('forbidden', `Compute lease "${params.leaseId}" belongs to another principal`);
          const inst = pools.getInstance(lease.instanceId);
          const machineId = computeProviderMachine(inst);
          if (machineId) assertMachineAuthorized(machineId, actor, admin);
          assertComputeWritable();
          const driver = inst?.profileId ? getComputeDriver?.(inst.profileId, {
            actor, providerMachineId: machineId, driverRole: inst.metadata?.driverRole || null, engine: inst.engine,
          }) : null;
          if (typeof driver?.stopAttributablePids !== 'function') {
            throw new StateStoreError('process-tracking-unavailable', 'The creating compute driver cannot clean up reported PIDs');
          }
          pools.registerLeaseProcess(params.leaseId, params.pid, {
            ownerId: actor.principal,
            fenceToken: params.fenceToken,
            assertWritable: assertComputeWritable,
          });
          result = { registered: true };
          break;
        }
        case 'compute.lease.release': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          const targetLease = pools.getLease(params.leaseId);
          if (!targetLease) throw new StateStoreError('not-found', `Compute lease not found: ${params.leaseId}`);
          if (!admin && targetLease.ownerId !== actor.principal) {
            throw new StateStoreError('forbidden', `Compute lease "${params.leaseId}" belongs to "${targetLease.ownerId}", not "${actor.principal}"`);
          }
          const inst = pools.getInstance(targetLease.instanceId);
          const instMachineId = computeProviderMachine(inst);
          if (instMachineId) assertMachineAuthorized(instMachineId, actor, admin);
          const terminalLease = targetLease.status === 'released' || targetLease.status === 'materialization-failed';
          const driver = !terminalLease && inst?.profileId && typeof getComputeDriver === 'function'
            ? getComputeDriver(inst.profileId, { actor, providerMachineId: instMachineId, driverRole: inst.metadata?.driverRole || null, engine: inst.engine })
            : null;
          const releaseSubVenue = driver?.releaseSubVenue ?? driver?.deleteSubVenue;
          if (!terminalLease && Array.isArray(params.pids) && params.pids.length && typeof driver?.stopAttributablePids !== 'function') {
            throw new StateStoreError('process-tracking-unavailable', 'The creating compute driver cannot clean up reported PIDs');
          }
          const release = () => pools.releaseLease({
            leaseId: params.leaseId,
            dirtyState: params.dirtyState,
            ownerId: actor.principal,
            fenceToken: params.fenceToken,
            reportedPids: params.pids,
            assertWritable: assertComputeWritable,
            stopAttributablePids: typeof driver?.stopAttributablePids === 'function' ? req => driver.stopAttributablePids(req) : null,
            releaseSubVenue: typeof releaseSubVenue === 'function' ? req => releaseSubVenue.call(driver, req) : null,
            verifiesSubVenueCleanliness: driver?.verifiesSubVenueCleanliness === true,
            verifyExclusiveWorkspace: typeof driver?.verifyCustody === 'function' ? req => driver.verifyCustody(req) : null,
          });
          const venueId = computeWorktreeVenue(inst);
          result = venueId ? await withVenueLock(venueId, release) : await release();
          assertComputeWritable();
          emitChange('compute.lease.released', { leaseId: params.leaseId, disposable: result.disposable });
          break;
        }
        case 'compute.custody.settle': {
          const pools = typeof getComputePoolStore === 'function' ? getComputePoolStore() : null;
          if (!pools) throw new StateStoreError('not-found', 'Compute pool store is not configured on this Gateway Hub');
          const custody = pools.getCustody(params.custodyId);
          if (!custody) throw new StateStoreError('not-found', `Sub-venue custody not found: ${params.custodyId}`);
          const owningLease = custody.leaseId ? pools.getLease(custody.leaseId) : null;
          if (!admin && (!owningLease || owningLease.ownerId !== actor.principal)) {
            throw new StateStoreError('forbidden', `Sub-venue custody "${params.custodyId}" belongs to another principal; admin or lease owner required`);
          }
          const inst = pools.getInstance(custody.instanceId);
          const machineId = computeProviderMachine(inst);
          if (machineId) assertMachineAuthorized(machineId, actor, admin);
          const driver = inst?.profileId ? getComputeDriver?.(inst.profileId, {
            actor, providerMachineId: machineId, driverRole: inst.metadata?.driverRole || null, engine: inst.engine,
          }) : null;
          assertComputeWritable();
          const settle = () => pools.settleSubVenueCustody(params.custodyId, {
            reason: params.reason,
            assertWritable: assertComputeWritable,
            verifyCustody: typeof driver?.verifyCustody === 'function' ? req => driver.verifyCustody(req) : null,
          });
          const venueId = computeWorktreeVenue(inst);
          result = venueId ? await withVenueLock(venueId, settle) : await settle();
          assertComputeWritable();
          emitChange('compute.custody.settled', { custodyId: params.custodyId });
          break;
        }
        case 'recovery.resume': {
          if (!admin) {
            throw new StateStoreError('forbidden', 'Resuming restored autonomy requires admin role');
          }
          if (typeof onRecoveryResume !== 'function') {
            throw new StateStoreError('not-found', 'Recovery resume is not configured on this Gateway Hub');
          }
          try {
            result = await onRecoveryResume({
              operatorOverrides: Array.isArray(params.operatorOverrides) ? params.operatorOverrides : [],
            });
          } catch (err) {
            if (err instanceof StateStoreError) throw err;
            throw new StateStoreError('recovery-resume-blocked', err?.message || String(err));
          }
          emitChange('recovery.resumed', { authorityIncarnation: result.authorityIncarnation ?? null });
          break;
        }
        case 'blueprint.reconcile': {
          if (!admin) {
            throw new StateStoreError('forbidden', 'blueprint.reconcile requires admin role');
          }
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Blueprint reconciliation');
          }
          const { reconcileBlueprintToGateway, validateKnowledgeBlueprint } = await import('./blueprint.mjs');
          const validatedBp = validateKnowledgeBlueprint(params.blueprint);
          // Authorize EVERY affected machine against `actor.allowedMachines` BEFORE mutating Gateway state
          // (including declared machines, sources, existing sources being reassigned, and sources being decommissioned)!
          const affectedMachines = new Set();
          for (const m of validatedBp.machines) affectedMachines.add(m.machineId);
          for (const m of store.listMachines?.() ?? []) {
            if (m.blueprintVenuePolicy) affectedMachines.add(m.machineId);
          }
          const declaredIds = new Set();
          for (const s of validatedBp.venueSources) {
            declaredIds.add(s.sourceId);
            affectedMachines.add(s.machineId);
          }
          for (const ex of store.listVenueSources({})) {
            const inIncoming = declaredIds.has(ex.sourceId);
            if (inIncoming || ex?.metadata?.blueprintManaged === true) {
              if (ex.machineId) affectedMachines.add(ex.machineId);
            }
          }
          for (const mId of affectedMachines) {
            assertMachineAuthorized(mId, actor, admin);
          }
          result = reconcileBlueprintToGateway({
            blueprint: validatedBp,
            stateStore: store,
            actor: actor.principal,
          });
          emitChange('blueprint.reconciled', {
            blueprintDigest: result.blueprintDigest,
            sourcesUpserted: result.sourcesUpserted.length,
            sourcesDecommissioned: result.sourcesDecommissioned.length,
          });
          break;
        }
        case 'venue.commission': {
          if (store.readOnly || store.standby) {
            throw new StateStoreError('standby-writer', 'Gateway state store is read-only or in standby; refusing Venue commissioning');
          }
          // Support resuming/polling a persisted converging commissioning operation by (operationId, resumeToken)!
          if (typeof params.operationId === 'string' && params.operationId.trim()) {
            const lookupId = params.operationId.trim();
            result = await withKeyedLock(commissioningOpLocks, lookupId, async () => {
              const opRecord = typeof store.getCommissioningOp === 'function'
                ? store.getCommissioningOp(lookupId)
                : pendingCommissioningOps.get(lookupId);
              if (!opRecord) {
                throw new StateStoreError('not-found', `Unknown or completed commissioning operationId: "${lookupId}"`);
              }
              if (!admin && opRecord.owner !== actor.principal) {
                throw new StateStoreError('forbidden', `Commissioning operation "${opRecord.operationId}" belongs to another principal`);
              }
              assertMachineAuthorized(opRecord.machineId, actor, admin);
              if (typeof params.resumeToken !== 'string' || params.resumeToken.trim() !== opRecord.resumeToken) {
                throw new StateStoreError('forbidden', `Invalid resumeToken for commissioning operation "${opRecord.operationId}"`);
              }
              // Replay persisted terminal result on authenticated retries so lost completion responses are repeat-safe!
              if (opRecord.status === 'ready' && opRecord.terminalResult) {
                return { ...opRecord.terminalResult, deduplicated: true };
              }
              const currentSource = store.getVenueSource(opRecord.sourceId);
              if (currentSource && (currentSource.metadata?.repoKey || null) !== (opRecord.repoKey || null)) {
                throw new StateStoreError(
                  'conflict',
                  `Commissioning operation "${opRecord.operationId}" repoKey ("${opRecord.repoKey || ''}") no longer matches current source declaration ("${currentSource.metadata?.repoKey || ''}")`,
                );
              }
              const resumedResp = await dispatchInternal({
                id: `${request.id ?? 'comm'}:resume`,
                op: 'venues.provision',
                params: {
                  ...opRecord.params,
                  _gatewayOperationId: opRecord.operationId,
                  _gatewayResumeToken: opRecord.resumeToken,
                  ...(opRecord.providerOperationId ? { operationId: opRecord.providerOperationId } : {}),
                  ...(opRecord.providerResumeToken ? { resumeToken: opRecord.providerResumeToken } : {}),
                },
              }, actor);
              if (!resumedResp.ok) {
                throw new StateStoreError(resumedResp.code || 'provision-failed', resumedResp.message || 'Resumed Venue provisioning failed');
              }
              if (resumedResp.result?.status === 'converging' || resumedResp.result?.status === 'pending') {
                return {
                  ...resumedResp.result,
                  commissioned: false,
                  resumable: true,
                  operationId: opRecord.operationId,
                  resumeToken: opRecord.resumeToken,
                };
              }
              const readyResult = {
                status: 'ready',
                commissioned: true,
                operationId: opRecord.operationId,
                sourceId: opRecord.sourceId,
                repoKey: opRecord.repoKey,
                machineId: opRecord.machineId,
                ...resumedResp.result,
              };
              const completedRecord = {
                ...opRecord,
                status: 'ready',
                completedAt: new Date().toISOString(),
                terminalResult: readyResult,
              };
              if (typeof store.upsertCommissioningOp === 'function') {
                store.upsertCommissioningOp(completedRecord);
              } else {
                pendingCommissioningOps.set(opRecord.operationId, completedRecord);
                const terminal = [...pendingCommissioningOps.values()]
                  .filter(o => o && o.status === 'ready')
                  .sort((a, b) => String(a.completedAt || a.updatedAt || '').localeCompare(String(b.completedAt || b.updatedAt || '')));
                while (terminal.length > 256) {
                  const victim = terminal.shift();
                  if (victim) pendingCommissioningOps.delete(victim.operationId);
                }
              }
              return readyResult;
            });
            emitChange('venue.commissioned', { status: result.status, operationId: result.operationId, sourceId: result.sourceId });
            break;
          }
          const { commissionDeclaredVenue } = await import('./blueprint.mjs');
          // Restrict commissioning candidates strictly to operator-approved Blueprint-managed sources so
          // ordinary agent-registered or legacy venueSources.upsert records can NEVER bypass Blueprint approval!
          const declaredSources = store.listVenueSources({}).filter(s => s?.metadata?.blueprintManaged === true);
          result = await commissionDeclaredVenue({
            venueSources: declaredSources,
            request: params,
            provisionFn: async ({ request: resolvedReq }) => {
              const provResp = await dispatchInternal({
                id: `${request.id ?? 'comm'}:provision`,
                op: 'venues.provision',
                params: {
                  sourceId: resolvedReq.sourceId,
                  machineId: resolvedReq.machineId,
                  ...(params.branch ? { branch: params.branch } : {}),
                  ...(params.baseRef ? { baseRef: params.baseRef } : {}),
                  ...(params.prefix ? { prefix: params.prefix } : {}),
                  ...(params.sessionId ? { sessionId: params.sessionId } : {}),
                  ...(params.ttlSec !== undefined ? { ttlSec: params.ttlSec } : {}),
                  ...(params.idempotencyKey ? { idempotencyKey: params.idempotencyKey } : {}),
                  ...(params.metadata ? { metadata: params.metadata } : {}),
                },
              }, actor);
              if (!provResp.ok) {
                throw new StateStoreError(provResp.code || 'provision-failed', provResp.message || 'Venue provisioning failed');
              }
              return provResp.result;
            },
          });
          if (result.status === 'scope-expansion-required') {
            emitChange('blueprint.scope_expansion_proposed', {
              proposalId: result.proposalId,
              repoKey: result.proposedSource?.repoKey || null,
            });
          } else {
            emitChange('venue.commissioned', {
              status: result.status,
              operationId: result.operationId,
              sourceId: result.sourceId,
            });
          }
          break;
        }
        default:
          throw new StateStoreError('unknown-op', `Unhandled gateway-control operation: ${op}`);
      }

      return { ok: true, id: request.id ?? null, op, result };
    } catch (err) {
      const code = err instanceof StateStoreError || err instanceof AgendaSchedulerError || err instanceof ForumStoreError || err instanceof AgentQueueError
        || err?.name === 'RoutinesStoreError'
        ? err.code
        : (typeof err?.code === 'string' && err.code ? err.code : 'internal-error');
      return {
        ok: false,
        id: request?.id ?? null,
        op: request?.op ?? null,
        code,
        message: err?.message || 'Gateway control error',
        ...(err?.detail !== undefined ? { detail: err.detail } : {}),
      };
    }
  }

  const MAX_QUEUED_STREAM_REQUESTS = 32;
  const MAX_CONCURRENT_STREAM_WAITS = 16;

  function createStreamSession({ actor, sendData, closeStream }) {
    let closed = false;
    const controller = new AbortController();
    let queued = 0;
    let waiting = 0;
    let chain = Promise.resolve();
    const dispatchAndReply = async req => {
      if (closed) return;
      try {
        const reply = await dispatch(req, actor, { signal: controller.signal });
        if (!closed) sendData(Buffer.from(`${JSON.stringify(reply)}\n`, 'utf8'));
      } catch {
        if (closed) return;
        closed = true;
        controller.abort();
        closeStream(1011, 'write-failed');
      }
    };
    const parser = createNdjsonLineParser({
      maxLineBytes: MAX_CONTROL_RPC_BYTES,
      onOversized() {
        if (closed) return;
        closed = true;
        controller.abort();
        try {
          sendData(Buffer.from(`${JSON.stringify({ ok: false, id: null, code: 'frame-too-large', message: 'Control request exceeds size limit' })}\n`, 'utf8'));
        } catch {}
        closeStream(1009, 'frame-too-large');
      },
      onLine(lineBuf) {
        if (closed) return;
        const text = lineBuf.toString('utf8').trim();
        if (!text) return;
        let req;
        try { req = JSON.parse(text); }
        catch {
          try {
            sendData(Buffer.from(`${JSON.stringify({ ok: false, id: null, code: 'invalid-json', message: 'Malformed JSON control request' })}\n`, 'utf8'));
          } catch {}
          return;
        }
        const requestLimit = controlRequestLimit(req?.op, req?.params);
        if (lineBuf.length > requestLimit) {
          try {
            sendData(Buffer.from(`${JSON.stringify({
              ok: false, id: req?.id ?? null, code: 'frame-too-large', message: oversizedControlRequestMessage(requestLimit),
            })}\n`, 'utf8'));
          } catch {}
          return;
        }
        const isWait = ['prs.wait', 'prs.waitReconcile', 'venues.executeMuxed', 'venues.readCustomizationResource'].includes(req?.op);
        const limit = isWait ? MAX_CONCURRENT_STREAM_WAITS : MAX_QUEUED_STREAM_REQUESTS;
        if ((isWait ? waiting : queued) >= limit) {
          try {
            sendData(Buffer.from(`${JSON.stringify({ ok: false, id: req?.id ?? null, op: req?.op ?? null, code: 'too-many-requests', message: `Control stream exceeded ${limit} ${isWait ? 'pending waits' : 'queued requests'}` })}\n`, 'utf8'));
          } catch {}
          return;
        }
        if (isWait) {
          waiting++;
          void dispatchAndReply(req).finally(() => { waiting--; });
          return;
        }
        queued += 1;
        chain = chain.then(() => {
          queued--;
          return dispatchAndReply(req);
        });
      },
    });
    return {
      onData(chunk) { if (!closed) parser.push(chunk); },
      onClose() { closed = true; controller.abort(); parser.halt(); },
    };
  }

  function authorizeHostTunnel(host, actor) {
    try {
      const { admin } = authorizeControlRequest({ op: 'sessions.instantiate', actor });
      assertMachineAuthorized(host.machineId, actor, admin);
      assertOwnedOrAdmin(host, actor, admin, `host "${host.hostId}"`);
      return { ok: true };
    } catch (err) {
      return { ok: false, code: err?.code || 'forbidden', message: err?.message || 'Forbidden' };
    }
  }

  return {
    operations: CONTROL_OPERATIONS,
    dispatch,
    drain,
    bindAgendaWorker,
    suspendOrphanedAgendaWorker: worker =>
      stopAgendaWorker(requireStore(), { principal: 'gateway-agenda' }, worker, agendaLifecycleAuthority),
    stopExpiredAgendaWorker: async worker => {
      const store = requireStore();
      const actor = { principal: 'gateway-agenda' };
      const session = store.getSession(worker.workerId);
      if (isSettlingClaims(store, session)) {
        throw new StateStoreError('settlement-recovery-active', 'Deadline retirement is deferred during claim settlement');
      }
      if (session?.status !== 'closed') {
        await stopAgendaWorker(store, actor, worker, agendaLifecycleAuthority);
      }
      return retireAgendaWorker(actor, worker, agendaLifecycleAuthority);
    },
    finishAgendaExecution,
    tickRoutines,
    stopRoutineAdmission: () => { routinesDraining = true; },
    drainRoutines: () => Promise.allSettled([...routineOperations]),
    authorizeHostTunnel,
    createStreamSession,
    subscribeEvents,
    reclaimSessionQueue,
    reconcileQueueHostClaims,
    assertSessionQueueReusable,
    assertSessionQueueOwnerChange,
    sessionHasQueuedWork,
    runModeratorSweep,
    processIdleDistillation,
    buildObservatorySnapshot,
    sweepIdleSessions,
    async stopIdleRetirement() {
      retirementStopped = true;
      await retirementSweep;
    },
  };
}

/**
 * Consumer client for `gateway-control/1` over either an in-process `connector` or a host-local
 * Gateway Connector Named Pipe / Unix domain socket (`pipePath`).
 */
export function createGatewayControlClient({
  connector = null,
  pipePath = null,
  timeoutMs = 15_000,
  maxReplyBytes = MAX_CONTROL_REPLY_BYTES,
} = {}) {
  if (!connector && !pipePath) {
    throw new Error('createGatewayControlClient requires either connector or pipePath');
  }

  let transport = null;
  let opening = null;
  let closed = false;
  const pending = new Map();

  function failAll(err) {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
      pending.delete(id);
    }
  }

  function makeParser(activeT) {
    return createNdjsonLineParser({
      maxLineBytes: maxReplyBytes,
      onOversized() {
        if (transport !== activeT) return;
        transport = null;
        failAll(new Error(`Gateway control reply exceeds limit (${maxReplyBytes} bytes)`));
        activeT.close();
      },
      onLine(lineBuf) {
        if (transport !== activeT) return;
        const text = lineBuf.toString('utf8').trim();
        if (!text) return;
        let msg;
        try { msg = JSON.parse(text); } catch { return; }
        const entry = pending.get(msg.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        pending.delete(msg.id);
        if (msg.ok) entry.resolve(msg.result);
        else {
          const err = new Error(msg.message || 'Gateway control error');
          err.code = msg.code || 'control-error';
          if (msg.detail !== undefined) err.detail = msg.detail;
          entry.reject(err);
        }
      },
    });
  }

  function onClosed(activeT) {
    if (transport !== activeT) return;
    transport = null;
    activeT.parser.halt();
    failAll(new Error('Gateway control stream closed'));
  }

  async function ensureTransport() {
    if (closed) throw new Error('Gateway control client is closed');
    if (transport) return transport;
    if (opening) return opening;

    opening = (async () => {
      try {
        if (connector) {
          const { stream } = await connector.openStream({
            service: GATEWAY_CONTROL_SERVICE,
            role: 'authority',
            timeoutMs,
          });
          if (closed) {
            try { stream.end(0, 'client-closed-during-open'); } catch {}
            throw new Error('Gateway control client is closed');
          }
          const t = { write: buf => stream.write(buf), close: () => stream.end(0, 'close'), parser: null };
          t.parser = makeParser(t);
          transport = t;
          stream.onData(chunk => { if (transport === t) t.parser.push(chunk); });
          stream.onClose(() => onClosed(t));
          return t;
        }
        const { socket, initialData } = await openPipeStream(pipePath, {
          service: GATEWAY_CONTROL_SERVICE,
          role: 'authority',
          timeoutMs,
        });
        if (closed) {
          try { socket.destroy(); } catch {}
          throw new Error('Gateway control client is closed');
        }
        const t = { write: buf => socket.write(buf), close: () => { try { socket.end(); } catch {} }, parser: null };
        t.parser = makeParser(t);
        transport = t;
        socket.on('data', chunk => { if (transport === t) t.parser.push(chunk); });
        socket.on('close', () => onClosed(t));
        socket.on('error', () => onClosed(t));
        if (initialData?.length) t.parser.push(initialData);
        return t;
      } finally {
        opening = null;
      }
    })();
    return opening;
  }

  async function call(op, params = {}, callOpts = {}) {
    const id = randomUUID();
    const payload = Buffer.from(`${JSON.stringify({ id, op, params })}\n`, 'utf8');
    const requestLimit = controlRequestLimit(op, params);
    if (payload.length - 1 > requestLimit) {
      const error = new Error(oversizedControlRequestMessage(requestLimit));
      error.code = 'frame-too-large';
      throw error;
    }
    const t = await ensureTransport();
    // Provision retries and shared release can each make two serial provider calls.
    const defaultOpTimeout = op === 'venues.executeMuxed'
      ? Math.max(timeoutMs, MUXED_EXECUTION_TIMEOUT_MS * 2 + 5000)
      : (op === 'hosts.reload' && params.sourceHostId !== undefined) || ['compute.provision', 'compute.lease.release', 'compute.custody.settle'].includes(op)
      ? Math.max(timeoutMs, 125_000)
      : ['venues.provision', 'venue.commission', 'compute.lease.exclusive', 'compute.lease.subvenue', 'rollout.pause', 'rollout.pauseCheckpoint', 'rollout.resume', 'sessions.resume', 'hosts.reload'].includes(op)
      ? Math.max(timeoutMs, 65_000)
      : (op === 'prs.wait' || op === 'prs.waitReconcile')
        ? Math.max(timeoutMs, Math.min(60_000, Math.max(50, Number(params.timeoutMs || 5000))) + 10_000)
        : (op === 'sessions.send' && (params.wait === true || params.flushProjection === true))
          ? Math.max(timeoutMs, (Number.isInteger(params.timeoutMs) ? params.timeoutMs : 60_000) + 10_000)
          : (['venues.attach', 'sessions.instantiate', 'sessions.stop', 'sessions.close', 'sessions.updateStatus', 'sessions.retireIdle'].includes(op)
            || (op === 'venues.detach' && params.disposeIfClean === true) ? Math.max(timeoutMs, 25_000) : timeoutMs);
    const effectiveTimeoutMs = Number.isFinite(callOpts.timeoutMs) ? callOpts.timeoutMs : defaultOpTimeout;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Gateway control "${op}" timed out after ${effectiveTimeoutMs}ms`));
      }, effectiveTimeoutMs);
      timer.unref();
      pending.set(id, { resolve, reject, timer });
      try { t.write(payload); }
      catch (err) {
        clearTimeout(timer);
        pending.delete(id);
        reject(err);
      }
    });
  }

  function close() {
    closed = true;
    const t = transport;
    transport = null;
    if (t) {
      t.parser.halt();
      t.close();
    }
    failAll(new Error('Gateway control client closed'));
  }

  return {
    call,
    close,
    observatory: (params = {}) => call('observatory.snapshot', params),
    validateConnections: (params = {}) => call('connections.validate', params),
    instantiateSession: (params) => call('sessions.instantiate', params),
    attachVenue: (params) => call('venues.attach', params),
    refreshVenue: (params) => call('venues.refresh', params),
    detachVenue: (params) => call('venues.detach', params),
  };
}
