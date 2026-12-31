import { StateStoreError, createNdjsonLineParser, deriveAssetId, hasBridgeSatelliteBinding, isGatewayStateId } from './state-store.mjs';
import { isInteractiveRecoveryTask } from './state-work.mjs';

export const GATEWAY_STATE_SERVICE = 'gateway-state';
export const GATEWAY_STATE_PROTOCOL = 'gateway-state/1';
export const MAX_STATE_MESSAGE_BYTES = 512 * 1024;
export const MAX_STATE_REPLY_BYTES = 16 * 1024 * 1024;

const READ_OPS = new Set([
  'summary',
  'machines.list',
  'machines.get',
  'sessions.list',
  'sessions.get',
  'tasks.list',
  'tasks.get',
  'handoffs.list',
  'handoffs.get',
  'assets.list',
  'assets.get',
]);

const WRITE_OPS = new Set([
  'machines.heartbeat',
  'sessions.upsert',
  'sessions.updateStatus',
  'tasks.create',
  'tasks.claim',
  'tasks.renewLease',
  'tasks.release',
  'tasks.complete',
  'tasks.fail',
  'tasks.cancel',
  'handoffs.create',
  'handoffs.claim',
  'handoffs.consume',
  'handoffs.cancel',
  'assets.upsert',
  'assets.reconcile',
  'assets.acquireLease',
  'assets.renewLease',
  'assets.releaseLease',
  'backup.create',
]);

const ADMIN_ONLY_OPS = new Set(['backup.create']);

const GUIDANCE_FIELDS = [
  'guidanceFingerprint', 'loadedGuidanceFingerprint', 'availableGuidanceFingerprint', 'guidanceStatus',
  'guidanceChangedSources', 'guidanceSeverity', 'lastGuidanceNotifiedDigest', 'lastGuidanceNotifiedSeverity',
  'guidanceDraining', 'guidanceReloadReceipt',
];

export function hasGuidanceFields(record) {
  return Boolean(record && GUIDANCE_FIELDS.some(field => Object.hasOwn(record, field)));
}

export function stripGuidanceFields(record) {
  const visible = { ...record };
  for (const field of GUIDANCE_FIELDS) delete visible[field];
  return visible;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

export function isAdminActor(actor, policy = {}) {
  const adminRoles = Array.isArray(policy.adminRoles) && policy.adminRoles.length
    ? policy.adminRoles
    : ['admin', 'gateway-admin'];
  const roles = Array.isArray(actor?.roles) ? actor.roles : [];
  return roles.some(r => adminRoles.includes(r));
}

export function assertPublicSessionMetadata(metadata) {
  for (const key of ['hostClosePending', 'hostCloseAcknowledged', 'terminalLoggingHostId', 'hostCloseForumLease', 'idleRetirement',
    'bridgeTermination', 'bridgePrincipal']) {
    if (isPlainObject(metadata) && Object.hasOwn(metadata, key)) {
      throw new StateStoreError('invalid-input', `${key} is reserved for Gateway session teardown`);
    }
  }
}

export function canActorWriteState(actor, policy = {}) {
  if (!actor || typeof actor.principal !== 'string' || !actor.principal) return false;
  if (Array.isArray(policy.allowedPrincipals) && policy.allowedPrincipals.length > 0) {
    if (!policy.allowedPrincipals.includes(actor.principal)) return false;
  }
  const admin = isAdminActor(actor, policy);
  if (admin) return true;
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  const readOnlyRoles = Array.isArray(policy.readOnlyRoles) && policy.readOnlyRoles.length
    ? policy.readOnlyRoles
    : ['state-reader', 'readonly'];
  if (roles.some(r => readOnlyRoles.includes(r))) return false;
  if (Array.isArray(policy.writeRoles) && policy.writeRoles.length > 0) {
    if (!roles.some(r => policy.writeRoles.includes(r))) return false;
  }
  return true;
}

export function authorizeStateRequest({ op, params = {}, actor, policy = {} }) {
  if (typeof op !== 'string' || (!READ_OPS.has(op) && !WRITE_OPS.has(op))) {
    throw new StateStoreError('unknown-op', `Unknown gateway-state operation: ${String(op)}`);
  }
  if (!actor || typeof actor.principal !== 'string' || !actor.principal) {
    throw new StateStoreError('unauthorized', 'Authenticated principal is required for gateway-state');
  }
  if (Array.isArray(policy.allowedPrincipals) && policy.allowedPrincipals.length > 0) {
    if (!policy.allowedPrincipals.includes(actor.principal)) {
      throw new StateStoreError(
        'forbidden',
        `Principal "${actor.principal}" is not in gateway-state allowedPrincipals`,
      );
    }
  }

  const admin = isAdminActor(actor, policy);
  if (READ_OPS.has(op)) return { admin };

  if (ADMIN_ONLY_OPS.has(op) && !admin) {
    throw new StateStoreError('forbidden', `Operation "${op}" requires an admin role`);
  }

  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  const readOnlyRoles = Array.isArray(policy.readOnlyRoles) && policy.readOnlyRoles.length
    ? policy.readOnlyRoles
    : ['state-reader', 'readonly'];

  if (!admin && roles.some(r => readOnlyRoles.includes(r))) {
    throw new StateStoreError('forbidden', `Read-only principal "${actor.principal}" cannot invoke write operation "${op}"`);
  }
  if (Array.isArray(policy.writeRoles) && policy.writeRoles.length > 0) {
    if (!admin && !roles.some(r => policy.writeRoles.includes(r))) {
      throw new StateStoreError('forbidden', `Principal "${actor.principal}" lacks a required gateway-state write role`);
    }
  }

  if (params.force === true && !admin) {
    throw new StateStoreError('forbidden', `Force override on "${op}" requires an admin role`);
  }

  return { admin };
}

export function configuredMachineOwnerAllows(machineOwners, canonicalMachineId, principal) {
  let matched = false;
  for (const [id, owner] of Object.entries(machineOwners ?? {})) {
    if (id.trim().toLowerCase() !== canonicalMachineId) continue;
    matched = true;
    if (!(Array.isArray(owner) ? owner : [owner]).includes(principal)) return false;
  }
  return matched ? true : null;
}

function redactSessionGuidance(store, session, actor, policy, admin, isAuthenticatedProviderPrincipal) {
  if (!hasGuidanceFields(session)) return session;
  const machineId = session.machineId?.trim().toLowerCase();
  const scope = actor.allowedMachines;
  if (Array.isArray(scope) && scope.length && !scope.includes('*')
    && !scope.some(id => String(id).trim().toLowerCase() === machineId)) return stripGuidanceFields(session);
  if (admin) return session;

  const granted = configuredMachineOwnerAllows(policy.machineOwners, machineId, actor.principal);
  if (granted !== false) {
    const hostId = session.metadata?.hostId;
    const host = isGatewayStateId(hostId) ? store.getHost(hostId) : null;
    if (host && session.machineId === host.machineId && actor.machineId === host.machineId && isAuthenticatedProviderPrincipal?.({
      hostId, service: host.service, role: host.role, machineId: host.machineId,
      principal: actor.principal, connectionId: actor.connectionId,
    })) return session;
    const machine = machineId ? store.getMachine(session.machineId) : null;
    if (session.owner === actor.principal && (granted ?? (!machine?.principal || machine.principal === actor.principal))) return session;
  }
  return stripGuidanceFields(session);
}

export function redactMachineVenuePolicy(store, machine, actor, policy, admin) {
  if (!machine || machine.blueprintVenuePolicy == null) return machine;
  const machineId = machine.machineId.trim().toLowerCase();
  const scope = actor?.allowedMachines;
  const inScope = !Array.isArray(scope) || !scope.length || scope.includes('*')
    || scope.some(id => String(id).trim().toLowerCase() === machineId);
  if (actor && inScope) {
    const granted = configuredMachineOwnerAllows(policy?.machineOwners, machineId, actor.principal);
    if (admin || (granted ?? (!machine.principal || machine.principal === actor.principal))) {
      const venue = store.getVenue?.(machine.machineId);
      if (admin || venue?.kind !== 'machine-harness' || !venue.owner || venue.owner === actor.principal) return machine;
    }
  }
  const { blueprintVenuePolicy: _privatePolicy, ...publicMachine } = machine;
  return publicMachine;
}

function resolveTargetMachine(stateStore, requestedMachineId, actor, admin, policy = {}, fieldName = 'machineId') {
  const target = requestedMachineId || actor.machineId;
  if (!admin && target !== actor.machineId) {
    throw new StateStoreError(
      'forbidden',
      `Refusing cross-machine write (${fieldName}="${target}") from authenticated machine "${actor.machineId}" (prevents forging another machine's state)`,
    );
  }
  if (!admin) {
    const configuredOwner = policy?.machineOwners && Object.hasOwn(policy.machineOwners, target)
      ? policy.machineOwners[target]
      : null;
    if (configuredOwner) {
      const owners = Array.isArray(configuredOwner) ? configuredOwner : [configuredOwner];
      if (!owners.includes(actor.principal)) {
        throw new StateStoreError('forbidden', `Principal "${actor.principal}" is not authorized for machine "${target}"`);
      }
    } else {
      const existingMachine = target ? stateStore.getMachine(target) : null;
      if (existingMachine?.principal && existingMachine.principal !== actor.principal) {
        throw new StateStoreError(
          'forbidden',
          `Machine "${target}" is bound to principal "${existingMachine.principal}" (refusing impersonation by "${actor.principal}")`,
        );
      }
    }
  }
  return target;
}

function resolvePrincipalField(requestedPrincipal, actor, admin) {
  if (admin && typeof requestedPrincipal === 'string' && requestedPrincipal.trim()) {
    return requestedPrincipal.trim();
  }
  return actor.principal;
}

function assertAhpSessionWritable(session, params) {
  if (session?.provider === 'ahp' && params.provider !== undefined && params.provider !== 'ahp') {
    throw new StateStoreError('conflict', `Cannot change the provider of an AHP session "${params.sessionId}"`);
  }
  const isAhp = session?.provider === 'ahp' || params.provider === 'ahp';
  const terminalTransition = ['draining', 'closed'].includes(params.status) || ['draining', 'closed'].includes(session?.status);
  if (isAhp && terminalTransition) {
    throw new StateStoreError('conflict', `Use Gateway control to drain or close AHP session "${params.sessionId}"`);
  }
}

function assertPublicSessionLifecycle(existing, params, machineId = existing?.machineId) {
  if (!existing?.agendaAssignmentId) return;
  if (params.status !== undefined && params.status !== existing.status) {
    throw new StateStoreError('agenda-lifecycle-required', 'Use Agenda to change the status of an assigned session');
  }
  if (machineId !== existing.machineId || (params.metadata && Object.hasOwn(params.metadata, 'hostId')
    && params.metadata.hostId !== existing.metadata?.hostId)) {
    throw new StateStoreError('agenda-lifecycle-required', 'Use the coordinated lifecycle to change the Host of an assigned session');
  }
}

export function dispatchStateRpc(stateStore, request, actor, policy = {}, options = {}) {
  try {
    const { isAutonomyPaused = null, isAuthenticatedProviderPrincipal = null, onSessionTerminal = null, onSessionReuse = null,
      onSessionOwnerChange = null, sessionHasQueuedWork = null, ...backupOptions } =
      typeof options === 'function' ? {} : options;
    if (!isPlainObject(request)) {
      throw new StateStoreError('invalid-input', 'Request must be a JSON object');
    }
    const { op } = request;
    let params = request.params === undefined ? {} : request.params;
    if (!isPlainObject(params)) {
      throw new StateStoreError('invalid-input', 'Request params must be a JSON object');
    }

    const { admin } = authorizeStateRequest({ op, params, actor, policy });
    const projectSession = session => redactSessionGuidance(stateStore, session, actor, policy, admin, isAuthenticatedProviderPrincipal);
    const sessionWrite = op === 'sessions.upsert' || op === 'sessions.updateStatus';
    const terminal = sessionWrite && ['closed', 'failed', 'error'].includes(params.status);
    if (terminal && params.status !== 'closed') {
      assertPublicSessionMetadata(params.metadata);
      params = { ...params, status: 'closed', metadata: { ...params.metadata, terminalStatus: params.status } };
    }
    const checkSessionMachineScope = machineId => {
      if (actor.allowedMachines?.length && !actor.allowedMachines.includes('*')
        && !actor.allowedMachines.some(id => String(id).trim().toLowerCase() === machineId?.trim().toLowerCase())) {
        throw new StateStoreError('forbidden', 'Principal is not authorized for the session machine');
      }
    };
    const requireStopRevision = (operation = 'Terminal session status') => {
      if (!Number.isSafeInteger(params.expectedRevision) || params.expectedRevision < 1) {
        throw new StateStoreError('invalid-input', `${operation} requires a positive expectedRevision`);
      }
    };
    const hasBridgeAuthority = (machineId, generation, bridgeInstanceId) =>
      Number.isSafeInteger(generation) && typeof bridgeInstanceId === 'string' && bridgeInstanceId.length > 0
      && Boolean(actor.connectionId && isAuthenticatedProviderPrincipal?.({
        service: 'bridge', role: 'provider', machineId, generation, bridgeInstanceId,
        principal: actor.principal, connectionId: actor.connectionId,
      }));
    let result;

    switch (op) {
      case 'summary':
        result = stateStore.summary();
        break;
      case 'backup.create':
        result = stateStore.createBackup(params.reason || 'rpc', typeof options === 'function' ? options() : backupOptions);
        break;

      case 'machines.list':
        result = stateStore.listMachines(params.filter || params)
          .map(machine => redactMachineVenuePolicy(stateStore, machine, actor, policy, admin));
        break;
      case 'machines.get':
        result = redactMachineVenuePolicy(stateStore, stateStore.getMachine(params.machineId), actor, policy, admin);
        break;
      case 'machines.heartbeat': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        const machine = stateStore.upsertMachine({
          machineId,
          principal: resolvePrincipalField(params.principal, actor, admin),
          status: params.status ?? 'online',
          roles: params.roles,
          capabilities: params.capabilities,
          platform: params.platform,
          generation: params.generation,
          metadata: params.metadata,
          expectedRevision: params.expectedRevision,
        });
        result = redactMachineVenuePolicy(stateStore, machine, actor, policy, admin);
        break;
      }

      case 'sessions.list':
        result = stateStore.listSessions(params.filter || params).map(projectSession);
        break;
      case 'sessions.get':
        if (params.requireWriter === true) stateStore.assertWritable();
        result = projectSession(stateStore.getSession(params.sessionId));
        break;
      case 'sessions.upsert': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        const existing = typeof params.sessionId === 'string' ? stateStore.getSession(params.sessionId) : null;
        const reusesSessionId = !terminal && (!existing || existing.status === 'closed');
        if (existing) checkSessionMachineScope(existing.machineId);
        checkSessionMachineScope(machineId);
        if (existing && !admin && (existing.machineId !== actor.machineId || (existing.owner && existing.owner !== actor.principal))) {
          throw new StateStoreError('forbidden', `Refusing overwrite of session "${params.sessionId}" owned by another machine/principal`);
        }
        assertPublicSessionLifecycle(existing, params, machineId);
        assertPublicSessionMetadata(params.metadata);
        assertAhpSessionWritable(existing, params);
        if (terminal && existing) {
          requireStopRevision();
          if (params.expectedRevision !== existing.revision) {
            throw new StateStoreError('conflict', 'Session revision changed before termination');
          }
          if (hasBridgeSatelliteBinding(existing) && existing.bridgeExecutionEndConfirmed !== true) {
            throw new StateStoreError('bridge-stop-unconfirmed', 'Stop the session on its Bridge satellite before closing it');
          }
        }
        const existingBridge = hasBridgeSatelliteBinding(existing) && !reusesSessionId;
        const bridgeInstanceId = params.metadata?.bridgeInstanceId;
        const bridgeCreateId = params.metadata?.bridgeCreateId;
        const bridgeQueueStopVerifiable = params.metadata?.bridgeQueueStopVerifiable;
        if (bridgeQueueStopVerifiable !== undefined && (!isGatewayStateId(bridgeInstanceId)
          || typeof bridgeQueueStopVerifiable !== 'boolean')) {
          throw new StateStoreError('invalid-input', 'A Bridge queue stop capability requires a valid satellite instance');
        }
        if (bridgeCreateId !== undefined && (!isGatewayStateId(bridgeCreateId) || !isGatewayStateId(bridgeInstanceId))) {
          throw new StateStoreError('invalid-input', 'A Bridge creation ID requires a valid satellite instance');
        }
        if (existingBridge && (machineId !== existing.machineId
          || (params.provider !== undefined && params.provider !== existing.provider)
          || (params.generation !== undefined && params.generation !== existing.generation)
          || (bridgeInstanceId !== undefined && bridgeInstanceId !== existing.metadata?.bridgeInstanceId)
          || (bridgeCreateId !== undefined && bridgeCreateId !== existing.metadata?.bridgeCreateId)
          || (bridgeQueueStopVerifiable !== undefined && bridgeQueueStopVerifiable !== existing.bridgeQueueStopVerifiable))) {
          throw new StateStoreError('conflict', 'Cannot change the hosting Bridge identity of an existing session');
        }
        if (bridgeInstanceId !== undefined && !existingBridge
          && (params.provider !== 'bridge' || !hasBridgeAuthority(machineId, params.generation, bridgeInstanceId))) {
          throw new StateStoreError('forbidden', 'Only the registered Bridge satellite can bind a Bridge session');
        }
        if (!admin && params.metadata?.hostId !== undefined && params.metadata.hostId !== existing?.metadata?.hostId) {
          throw new StateStoreError('forbidden', 'Session Host binding is controlled by Gateway');
        }
        if (reusesSessionId) {
          onSessionReuse?.(existing ?? { sessionId: params.sessionId, machineId }, actor);
        }
        const owner = resolvePrincipalField(params.owner, actor, admin);
        if (existing && existing.owner !== owner) {
          onSessionOwnerChange?.(existing, owner);
        }
        const updated = stateStore.upsertSession({
          ...params,
          ...(existing?.agendaAssignmentId && { status: existing.status }),
          machineId,
          owner,
        }, bridgeInstanceId !== undefined && !existingBridge ? { bridgePrincipal: actor.principal, bridgeQueueStopVerifiable } : undefined);
        if (terminal) onSessionTerminal?.(updated, actor);
        result = projectSession(updated);
        break;
      }
      case 'sessions.updateStatus': {
        const reportsClosed = request.params?.status === 'closed';
        if (params.agendaProvenance !== undefined && !admin) {
          throw new StateStoreError('forbidden', 'Only an admin can record Agenda session provenance');
        }
        const existing = stateStore.getSession(params.sessionId);
        if (existing && (terminal || existing.status === 'closed')) checkSessionMachineScope(existing.machineId);
        if (existing && !admin && (existing.machineId !== actor.machineId || (existing.owner && existing.owner !== actor.principal))) {
          throw new StateStoreError(
            'forbidden',
            `Refusing update to session "${params.sessionId}" owned by another machine/principal`,
          );
        }
        assertPublicSessionMetadata(params.metadata);
        assertAhpSessionWritable(existing, params);
        if (!admin && params.metadata?.hostId !== undefined && params.metadata.hostId !== existing?.metadata?.hostId) {
          throw new StateStoreError('forbidden', 'Session Host binding is controlled by Gateway');
        }
        if (params.machineId !== undefined) {
          throw new StateStoreError(
            'forbidden',
            `sessions.updateStatus cannot reassign session "${params.sessionId}" machineId; use sessions.resume with targetHostId`,
          );
        }
        assertPublicSessionLifecycle(existing, params);
        const legacyBridgeClose = reportsClosed && hasBridgeSatelliteBinding(existing)
          && !existing.metadata?.bridgeInstanceId && !existing.metadata?.satelliteInstanceId
          && !existing.freshQueueAdmission && !existing.queueAdmission && !existing.metadata?.queueAdmission
          && params.bridgeExecutionEnded === undefined
          && !sessionHasQueuedWork?.(existing.sessionId);
        if (terminal && (!legacyBridgeClose || params.expectedRevision !== undefined)) requireStopRevision();
        if (params.metadata && ['bridgeInstanceId', 'bridgeCreateId', 'bridgeQueueStopVerifiable']
          .some(key => Object.hasOwn(params.metadata, key))) {
          throw new StateStoreError('invalid-input', 'Bridge identity cannot be changed through a status report');
        }
        const stopCapability = params.bridgeQueueStopVerifiable;
        if (params.bridgeInstanceId !== undefined || params.bridgeCreateId !== undefined
          || params.bridgeSessionCreatedAt !== undefined || stopCapability !== undefined) {
          stateStore.assertWritable();
          if (!existing?.metadata?.bridgeInstanceId || params.bridgeInstanceId !== existing.metadata.bridgeInstanceId
            || params.bridgeCreateId !== existing.metadata.bridgeCreateId
            || params.bridgeSessionCreatedAt !== existing.createdAt) {
            throw new StateStoreError('conflict', 'The Bridge session incarnation changed', { bridgeIdentityMismatch: true });
          }
          if (existing.bridgePrincipal && existing.bridgePrincipal !== actor.principal) {
            throw new StateStoreError('forbidden', 'The Bridge session belongs to another authenticated provider', { bridgeIdentityMismatch: true });
          }
        }
        let verifiedBinding;
        if (stopCapability !== undefined) {
          requireStopRevision('Bridge binding');
          const canRepairBinding = admin && (!actor.allowedMachines?.length || actor.allowedMachines.includes('*'));
          if (typeof stopCapability !== 'boolean'
            || !hasBridgeAuthority(existing.machineId, existing.generation, existing.metadata.bridgeInstanceId)
            || (!existing.bridgePrincipal && !canRepairBinding)) {
            throw new StateStoreError('bridge-binding-unverified', 'A fleet-authorized Bridge provider must verify the legacy binding');
          }
          if (existing.bridgeQueueStopVerifiable !== undefined && existing.bridgeQueueStopVerifiable !== stopCapability) {
            throw new StateStoreError('conflict', 'The Bridge stop capability cannot change within a session incarnation');
          }
          verifiedBinding = { bridgePrincipal: actor.principal, bridgeQueueStopVerifiable: stopCapability };
        }
        const boundPrincipal = verifiedBinding?.bridgePrincipal ?? existing?.bridgePrincipal;
        const boundStopCapability = verifiedBinding?.bridgeQueueStopVerifiable ?? existing?.bridgeQueueStopVerifiable;
        const bridgeExecutionEndConfirmed = params.bridgeExecutionEnded === true;
        const bridgeSuspensionConfirmed = params.bridgeExecutionSuspended === true;
        const bridgeWorkerExited = params.bridgeWorkerExited === true;
        if (bridgeSuspensionConfirmed || bridgeWorkerExited) requireStopRevision('Bridge stop');
        if ((bridgeExecutionEndConfirmed || bridgeSuspensionConfirmed || bridgeWorkerExited)
          && hasBridgeSatelliteBinding(existing) && !boundPrincipal) {
          throw new StateStoreError('bridge-binding-unverified', 'The Bridge session predates the verified provider binding');
        }
        if ((bridgeExecutionEndConfirmed || bridgeSuspensionConfirmed || bridgeWorkerExited)
          && ((bridgeExecutionEndConfirmed && !terminal) || (bridgeSuspensionConfirmed && params.status !== 'suspended')
          || !hasBridgeSatelliteBinding(existing)
          || boundPrincipal !== actor.principal
          || params.bridgeSessionCreatedAt !== existing.createdAt || params.bridgeInstanceId !== existing.metadata?.bridgeInstanceId
          || !hasBridgeAuthority(existing.machineId, existing.generation, existing.metadata?.bridgeInstanceId))) {
          throw new StateStoreError('forbidden', 'Only the hosting Bridge satellite can confirm its worker stopped');
        }
        if (boundStopCapability === false && (bridgeExecutionEndConfirmed || bridgeSuspensionConfirmed)) {
          throw new StateStoreError('bridge-boundary-unverifiable', 'This Bridge backend can only report root process exit');
        }
        if (bridgeWorkerExited && (bridgeExecutionEndConfirmed || bridgeSuspensionConfirmed
          || (!terminal && params.status !== 'suspended') || boundStopCapability !== false
          || sessionHasQueuedWork?.(existing.sessionId))) {
          throw new StateStoreError('bridge-boundary-unverifiable', 'An unverified worker exit cannot settle queued work');
        }
        if (bridgeSuspensionConfirmed && (existing.status === 'closed' || existing.bridgeExecutionEndConfirmed === true)) {
          throw new StateStoreError('conflict', 'A terminated Bridge session cannot be suspended');
        }
        if (terminal && hasBridgeSatelliteBinding(existing) && !legacyBridgeClose && !bridgeExecutionEndConfirmed && !bridgeWorkerExited
          && existing.bridgeExecutionEndConfirmed !== true) {
          throw new StateStoreError('bridge-stop-unconfirmed', 'Stop the session on its Bridge satellite before closing it');
        }
        if (existing?.status === 'closed' && !terminal) onSessionReuse?.(existing, actor);
        const updated = stateStore.updateSessionStatus(params.sessionId, {
          ...params, hostCloseConfirmed: false, retirementNeedsSettlement: undefined,
          lifecycleGeneration: undefined, agendaAssignmentId: undefined, settlementRecoveryActive: undefined,
        }, { ...verifiedBinding, ...(bridgeExecutionEndConfirmed ? { bridgeExecutionEndConfirmed: true, executionEndConfirmed: true }
          : bridgeSuspensionConfirmed ? { bridgeSuspensionConfirmed: true } : {}) });
        if (terminal) onSessionTerminal?.(updated, actor);
        result = projectSession(updated);
        break;
      }

      case 'tasks.list':
        result = stateStore.listTasks(params.filter || params);
        break;
      case 'tasks.get':
        result = stateStore.getTask(params.taskId);
        break;
      case 'tasks.create':
        result = stateStore.createTask({
          ...params,
          createdBy: resolvePrincipalField(params.createdBy, actor, admin),
        });
        break;
      case 'tasks.claim': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        const repairAuthorized = Boolean(admin && params.operatorDirectedRepair === true);
        const targetTask = stateStore.getTask(params.taskId);
        const interactiveAskAllowed = Boolean(targetTask && isInteractiveRecoveryTask(targetTask));
        if (typeof isAutonomyPaused === 'function' && isAutonomyPaused() && !repairAuthorized && !interactiveAskAllowed) {
          throw new StateStoreError(
            'recovery-paused',
            `Unattended task claim for ${params.taskId} is blocked while Gateway is in safe-start recovery or interrupted resume transition`,
          );
        }
        result = stateStore.claimTask(params.taskId, {
          owner: resolvePrincipalField(params.owner, actor, admin),
          machineId,
          sessionId: params.sessionId ?? null,
          ttlSec: params.ttlSec,
          claimKey: params.claimKey ?? null,
          expectedRevision: params.expectedRevision,
          operatorDirectedRepair: repairAuthorized,
        });
        break;
      }
      case 'tasks.renewLease': {
        const existing = stateStore.getTask(params.taskId);
        if (existing?.claim && !admin && (existing.claim.owner !== actor.principal || existing.claim.machineId !== actor.machineId)) {
          throw new StateStoreError('forbidden', `Refusing lease renewal on task "${params.taskId}" held by another owner/machine`);
        }
        result = stateStore.renewTaskLease(params.taskId, params);
        break;
      }
      case 'tasks.release': {
        const existing = stateStore.getTask(params.taskId);
        if (existing?.claim && !admin && (existing.claim.owner !== actor.principal || existing.claim.machineId !== actor.machineId)) {
          throw new StateStoreError('forbidden', `Refusing lease release on task "${params.taskId}" held by another owner/machine`);
        }
        result = stateStore.releaseTask(params.taskId, {
          leaseId: params.leaseId ?? null,
          force: admin && Boolean(params.force),
          reason: params.reason ?? null,
        });
        break;
      }
      case 'tasks.complete': {
        const existing = stateStore.getTask(params.taskId);
        if (existing?.claim && !admin && (existing.claim.owner !== actor.principal || existing.claim.machineId !== actor.machineId)) {
          throw new StateStoreError('forbidden', `Refusing completion on task "${params.taskId}" held by another owner/machine`);
        }
        result = stateStore.completeTask(params.taskId, {
          leaseId: params.leaseId ?? null,
          force: admin && Boolean(params.force),
          result: params.result ?? null,
        });
        break;
      }
      case 'tasks.fail': {
        const existing = stateStore.getTask(params.taskId);
        if (existing?.claim && !admin && (existing.claim.owner !== actor.principal || existing.claim.machineId !== actor.machineId)) {
          throw new StateStoreError('forbidden', `Refusing failure transition on task "${params.taskId}" held by another owner/machine`);
        }
        result = stateStore.failTask(params.taskId, {
          leaseId: params.leaseId ?? null,
          force: admin && Boolean(params.force),
          error: params.error ?? 'Task failed',
        });
        break;
      }
      case 'tasks.cancel': {
        const existing = stateStore.getTask(params.taskId);
        if (existing && !admin && existing.createdBy !== actor.principal && existing.claim?.owner !== actor.principal) {
          throw new StateStoreError('forbidden', `Refusing cancel on task "${params.taskId}" created/held by another principal`);
        }
        result = stateStore.cancelTask(params.taskId, {
          force: admin && Boolean(params.force),
          error: params.reason ?? params.error ?? null,
        });
        break;
      }

      case 'handoffs.list':
        result = stateStore.listHandoffs(params.filter || params);
        break;
      case 'handoffs.get':
        result = stateStore.getHandoff(params.handoffId);
        break;
      case 'handoffs.create': {
        const sourceMachineId = resolveTargetMachine(stateStore, params.sourceMachineId, actor, admin, policy, 'sourceMachineId');
        result = stateStore.createHandoff({
          ...params,
          sourceMachineId,
          createdBy: resolvePrincipalField(params.createdBy, actor, admin),
        });
        break;
      }
      case 'handoffs.claim': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        result = stateStore.claimHandoff(params.handoffId, {
          principal: resolvePrincipalField(params.principal, actor, admin),
          machineId,
          sessionId: params.sessionId ?? null,
        });
        break;
      }
      case 'handoffs.consume': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        result = stateStore.consumeHandoff(params.handoffId, {
          principal: resolvePrincipalField(params.principal, actor, admin),
          machineId,
          sessionId: params.sessionId ?? null,
        });
        break;
      }
      case 'handoffs.cancel': {
        const existing = stateStore.getHandoff(params.handoffId);
        if (existing && !admin && existing.createdBy !== actor.principal && existing.claimedBy?.principal !== actor.principal) {
          throw new StateStoreError('forbidden', `Refusing cancel on handoff "${params.handoffId}" owned by another principal`);
        }
        result = stateStore.cancelHandoff(params.handoffId);
        break;
      }

      case 'assets.list':
        result = stateStore.listAssets(params.filter || params);
        break;
      case 'assets.get':
        result = stateStore.getAsset(params.assetId);
        break;
      case 'assets.upsert': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        const existingById = typeof params.assetId === 'string' && params.assetId ? stateStore.getAsset(params.assetId) : null;
        const existingByPath = typeof params.path === 'string' && params.path.trim()
          ? stateStore.findAssetByPath(machineId, params.path)
          : null;
        for (const existing of [existingById, existingByPath]) {
          if (existing && !admin && (existing.machineId !== actor.machineId || (existing.owner && existing.owner !== actor.principal))) {
            throw new StateStoreError('forbidden', `Refusing overwrite of asset "${existing.assetId}" owned by another machine/principal`);
          }
        }
        result = stateStore.upsertAsset({
          ...params,
          machineId,
          owner: params.owner === undefined ? undefined : resolvePrincipalField(params.owner, actor, admin),
          defaultOwner: actor.principal,
        });
        break;
      }
      case 'assets.reconcile': {
        const machineId = resolveTargetMachine(stateStore, params.machineId, actor, admin, policy);
        if (!Array.isArray(params.observed)) {
          throw new StateStoreError('invalid-input', 'observed must be an array');
        }
        const sanitizedObserved = params.observed.map(item => {
          if (!isPlainObject(item)) return item;
          if (!admin) {
            const existingById = typeof item.assetId === 'string' && item.assetId ? stateStore.getAsset(item.assetId) : null;
            const existingByPath = typeof item.path === 'string' && item.path.trim()
              ? stateStore.findAssetByPath(machineId, item.path)
              : null;
            for (const existing of [existingById, existingByPath]) {
              if (existing && (existing.machineId !== actor.machineId || (existing.owner && existing.owner !== actor.principal))) {
                throw new StateStoreError('forbidden', `Refusing reconcile overwrite of asset "${existing.assetId}" owned by another machine/principal`);
              }
            }
          }
          if (!admin && item.owner !== undefined) {
            const copy = { ...item };
            delete copy.owner;
            return copy;
          }
          return item;
        });
        result = stateStore.reconcileAssets({
          machineId,
          observed: sanitizedObserved,
          scopeKind: params.scopeKind ?? null,
          rootPath: params.rootPath ?? null,
          defaultOwner: resolvePrincipalField(params.defaultOwner, actor, admin),
          ownerFilter: admin ? null : actor.principal,
        });
        break;
      }
      case 'assets.acquireLease':
        result = stateStore.acquireAssetLease(params.assetId, {
          holder: resolvePrincipalField(params.holder, actor, admin),
          sessionId: params.sessionId ?? null,
          purpose: params.purpose,
          ttlSec: params.ttlSec,
          expectedRevision: params.expectedRevision,
        });
        break;
      case 'assets.renewLease': {
        const existing = stateStore.getAsset(params.assetId);
        if (existing?.lease && !admin && existing.lease.holder !== actor.principal) {
          throw new StateStoreError('forbidden', `Refusing lease renewal on asset "${params.assetId}" held by another principal`);
        }
        result = stateStore.renewAssetLease(params.assetId, params);
        break;
      }
      case 'assets.releaseLease': {
        const existing = stateStore.getAsset(params.assetId);
        if (existing?.lease && !admin && existing.lease.holder !== actor.principal) {
          throw new StateStoreError('forbidden', `Refusing lease release on asset "${params.assetId}" held by another principal`);
        }
        result = stateStore.releaseAssetLease(params.assetId, {
          leaseId: params.leaseId ?? null,
          force: admin && Boolean(params.force),
        });
        break;
      }

      default:
        throw new StateStoreError('unknown-op', `Unknown gateway-state operation: ${op}`);
    }

    return { ok: true, result };
  } catch (err) {
    if (err instanceof StateStoreError) {
      return {
        ok: false,
        code: err.code,
        message: err.message,
        ...(err.detail !== undefined ? { detail: err.detail } : {}),
      };
    }
    return {
      ok: false,
      code: 'internal-error',
      message: err?.message || String(err),
    };
  }
}

/**
 * Attaches an NDJSON RPC stream session to an in-Hub virtual `gateway-state` stream.
 */
export function createGatewayStateStreamSession({
  stateStore, actor, policy = {}, isAutonomyPaused = null, isAuthenticatedProviderPrincipal = null,
  onSessionTerminal = null, onSessionReuse = null, onSessionOwnerChange = null, sessionHasQueuedWork = null,
  backupOptions = {}, sendData, closeStream,
}) {
  let closed = false;
  const parser = createNdjsonLineParser({
    maxLineBytes: MAX_STATE_MESSAGE_BYTES,
    onOversized() {
      if (closed) return;
      closed = true;
      sendData(Buffer.from(`${JSON.stringify({ id: null, ok: false, code: 'message-too-large', message: `Message exceeds ${MAX_STATE_MESSAGE_BYTES} bytes` })}\n`, 'utf8'));
      closeStream(1009, 'message-too-large');
    },
    onLine(lineBuf) {
      if (closed) return;
      const line = lineBuf.toString('utf8').trim();
      if (!line) return;
      let req;
      try {
        req = JSON.parse(line);
      } catch (err) {
        sendData(Buffer.from(`${JSON.stringify({ id: null, ok: false, code: 'bad-json', message: err.message })}\n`, 'utf8'));
        return;
      }
      const options = typeof backupOptions === 'function' ? backupOptions() : backupOptions;
      const reply = dispatchStateRpc(stateStore, req, actor, policy, {
        ...options, isAutonomyPaused, isAuthenticatedProviderPrincipal, onSessionTerminal, onSessionReuse, onSessionOwnerChange, sessionHasQueuedWork,
      });
      const payload = { id: req?.id ?? null, ...reply };
      const encoded = Buffer.from(`${JSON.stringify(payload)}\n`, 'utf8');
      if (encoded.length > MAX_STATE_REPLY_BYTES) {
        const tooLarge = {
          id: req?.id ?? null,
          ok: false,
          code: 'reply-too-large',
          message: `Reply exceeds ${MAX_STATE_REPLY_BYTES} bytes; use filter or limit/offset pagination`,
        };
        sendData(Buffer.from(`${JSON.stringify(tooLarge)}\n`, 'utf8'));
        return;
      }
      sendData(encoded);
    },
  });

  return {
    onData(chunk) {
      if (!closed) parser.push(chunk);
    },
    onClose() {
      closed = true;
      parser.halt();
    },
  };
}
