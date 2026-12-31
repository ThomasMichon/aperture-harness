import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { isHomeWorkspace, validateProjectionPathList } from './projection-policy.mjs';
import { assertValidName } from './protocol.mjs';
import { diffGuidanceFingerprints } from '../ahp/guidance-reload.mjs';
import { CLAIM_OWNER_KINDS, isConfirmedDeliberateDetach, normalizeThreadHandback, THREAD_STATUSES } from './thread-custody.mjs';
import { isReservedMuxedVenuePrefix, normalizeVenueProjection, supportsVenueMuxing } from './venue-projection.mjs';

export const HOST_STATUSES = new Set(['online', 'starting', 'draining', 'offline']);
export const HARNESS_MODES = new Set(['ro-slot', 'resident-sidecar', 'checkout-free']);
export const VENUE_SOURCE_KINDS = new Set(['static-dir', 'singleton-repo', 'worktree-root', 'container-template', 'codespace']);
export const PROJECTED_VENUE_KINDS = new Set(['machine-harness', 'knowledge-ro']);
export const VENUE_KINDS = new Set(['static', 'dynamic', 'worktree', 'container', 'codespace', ...PROJECTED_VENUE_KINDS, 'home-escape-hatch']);
export const VENUE_STATES = new Set(['available', 'assigned', 'claimed', 'proved-usable', 'draining']);
export const ATTACHMENT_STATUSES = new Set(['pending', 'attached', 'detached', 'failed']);
export const VENUE_HEALTH_STATES = new Set(['connected', 'reconnecting', 'degraded', 'detached']);
export const CLAIM_RESOURCE_KINDS = new Set(['worktree', 'container', 'codespace', 'pr', 'venue', 'external']);
export const CLAIM_DIRTY_STATES = new Set(['clean', 'dirty', 'ahead', 'unknown']);
export const CLAIM_STATUSES = new Set(['active', 'requires-settlement', 'released', 'transferred']);

// Core tool names reserved by Copilot AHP hosts (visions/ahp-hosts-and-venues.md).
export const RESERVED_CORE_TOOLS = new Set([
  'bash', 'powershell', 'read_powershell', 'view', 'create',
  'edit', 'apply_patch', 'grep', 'rg', 'glob',
]);

const PREFIX_RE = /^[a-z][a-z0-9_]{1,31}$/u;

export function assertValidVenuePrefix(prefix, StateStoreError, { host, reservedCode = 'invalid-input' } = {}) {
  if (typeof prefix !== 'string' || !PREFIX_RE.test(prefix)) {
    throw new StateStoreError(
      'invalid-input',
      `Invalid venue prefix "${String(prefix)}"; expected 2..32 lowercase ASCII letters, digits, or underscores starting with a letter`,
    );
  }
  if (RESERVED_CORE_TOOLS.has(prefix)) {
    throw new StateStoreError(
      'invalid-input',
      `Venue prefix "${prefix}" collides with a reserved core Copilot tool name`,
    );
  }
  for (const coreTool of RESERVED_CORE_TOOLS) {
    if (RESERVED_CORE_TOOLS.has(`${prefix}_${coreTool}`)) {
      throw new StateStoreError(
        'invalid-input',
        `Venue prefix "${prefix}" produces reserved core tool name "${prefix}_${coreTool}"`,
      );
    }
  }
  if (supportsVenueMuxing(host) && isReservedMuxedVenuePrefix(prefix)) {
    throw new StateStoreError(reservedCode, `Venue prefix "${prefix}" is reserved for statically registered Venue tools; choose another prefix`);
  }
  return prefix;
}

function incompatibleAhpSchemaError(record, label, StateStoreError) {
  return new StateStoreError(
    'incompatible-schema',
    `${label} uses unsupported schemaVersion=${String(record.schemaVersion)} and is write-blocked pending version-aware repair`,
  );
}

export function hasSupportedAhpSchema(record) {
  return record?.schemaVersion === undefined || record.schemaVersion === 1;
}

export function hasTrackedQueueIncarnation(session) {
  return Number.isSafeInteger(session?.revision) && session.queueAwareRevision === session.revision;
}

export function matchesQueueIncarnation(session, item) {
  return hasTrackedQueueIncarnation(session) && (item.sessionCreatedAt == null || item.sessionCreatedAt === session.createdAt);
}

// Do not bless a revision written by an older Session writer that preserves unknown fields.
export function advanceQueueAwareRevision(previous, revision) {
  return previous?.queueAwareRevision === previous?.revision && previous?.queueAwareRevision !== undefined
    ? { queueAwareRevision: revision } : {};
}

export function assertCurrentAhpSchema(record, label, StateStoreError) {
  if (!hasSupportedAhpSchema(record)) {
    throw incompatibleAhpSchemaError(record, label, StateStoreError);
  }
}

export function guidanceFields(host, prior = null) {
  const loaded = host?.guidanceFingerprint;
  const available = host?.availableGuidanceFingerprint ?? loaded;
  if (!available && !prior?.loadedGuidanceFingerprint) return {};
  const sameLoaded = loaded?.digest === prior?.loadedGuidanceFingerprint?.digest;
  const diff = diffGuidanceFingerprints(loaded, available, { severity: host?.guidanceSeverity });
  return {
    loadedGuidanceFingerprint: loaded ?? null,
    availableGuidanceFingerprint: available ?? null,
    guidanceStatus: diff.status,
    guidanceChangedSources: diff.changedSources,
    guidanceSeverity: diff.severity,
    lastGuidanceNotifiedDigest: sameLoaded ? prior?.lastGuidanceNotifiedDigest ?? null : null,
    lastGuidanceNotifiedSeverity: sameLoaded ? prior?.lastGuidanceNotifiedSeverity ?? null : null,
  };
}

/**
 * Additive Control Plane & AHP Host/Venue collections inside `gateway-state` (schemaVersion 1):
 * - `hosts`: containerized AHP Hosts (`computeId`, `harnessMode`, `stateVolume`, health)
 * - `venueSources`: declared static dirs, singleton checkouts, worktree roots, container templates
 * - `venues`: live static/dynamic Venue instances (`available -> assigned -> claimed -> proved-usable -> draining`)
 * - `attachments`: explicit 1-to-N Host session <-> Venue links with prefix collision & idempotency protection
 */
export function createAhpControlOps({
  getDoc,
  assertOpen,
  assertWritable,
  commitMutation,
  nowMs,
  currentIso,
  helpers,
}) {
  const {
    StateStoreError,
    deepMergePreservingUnknown,
    assertValidId,
    assertValidEnum,
    assertBoundedJson,
    parseTtlSec,
    normalizeStringList,
    isLeaseLive,
    checkExpectedRevision,
    applyPagination,
  } = helpers;

  function ensureCollection(name) {
    const doc = getDoc();
    if (!doc[name] || typeof doc[name] !== 'object' || Array.isArray(doc[name])) {
      doc[name] = {};
    }
    return doc[name];
  }

  // --- AHP Hosts ---

  function validateFingerprint(value) {
    const fingerprint = assertBoundedJson(value, 'guidance fingerprint');
    const field = text => typeof text === 'string' && text.length > 0 && text.length <= 256 && !/[\u0000-\u001f\u007f]/u.test(text);
    if (!/^[0-9a-f]{64}$/u.test(fingerprint?.digest ?? '') || !Array.isArray(fingerprint.layers)
      || fingerprint.layers.some(l => !l || !['base-suite', 'consuming-suite', 'knowledge-overlay'].includes(l.layerKind)
        || !field(l.id) || !field(l.digest) || (l.sourceRepoKey != null && !field(l.sourceRepoKey))
        || (l.slotOrRef != null && !field(l.slotOrRef)))) {
      throw new StateStoreError('invalid-input', 'Invalid guidance fingerprint');
    }
    return fingerprint;
  }

  function guidanceProjection(loaded, available, severity) {
    const diff = diffGuidanceFingerprints(loaded, available, { severity });
    return {
      availableGuidanceFingerprint: available, guidanceStatus: diff.status,
      guidanceChangedSources: diff.changedSources, guidanceSeverity: diff.severity,
    };
  }

  function reportAvailableGuidance(hostId, { availableGuidanceFingerprint, severity = 'routine' }) {
    assertWritable();
    assertValidId(hostId, 'hostId');
    assertValidEnum(severity, new Set(['routine', 'required']), 'guidance severity');
    const doc = getDoc();
    const host = doc.hosts?.[hostId];
    if (!host) throw new StateStoreError('not-found', `AHP Host not found: ${hostId}`);
    assertCurrentAhpSchema(host, `Host "${hostId}"`, StateStoreError);
    const available = validateFingerprint(availableGuidanceFingerprint);
    if (available.digest === host.availableGuidanceFingerprint?.digest && host.guidanceSeverity === 'required') severity = 'required';
    const fields = guidanceProjection(host.guidanceFingerprint, available, severity);
    const changed = host.availableGuidanceFingerprint?.digest !== available.digest || host.guidanceSeverity !== fields.guidanceSeverity;
    const now = currentIso();
    const updated = changed ? { ...host, ...fields, updatedAt: now, revision: host.revision + 1 } : host;
    const previous = [];
    for (const [id, session] of Object.entries(doc.sessions)) {
      if (session.metadata?.hostId !== hostId || !['active', 'idle', 'starting', 'suspended'].includes(session.status)
        || (session.schemaVersion !== undefined && session.schemaVersion !== 1)) continue;
      const loaded = session.loadedGuidanceFingerprint ?? host.guidanceFingerprint;
      if (session.availableGuidanceFingerprint?.digest === available.digest && session.guidanceSeverity === fields.guidanceSeverity) continue;
      previous.push([id, session]);
      doc.sessions[id] = {
        ...session, ...guidanceProjection(loaded, available, severity), loadedGuidanceFingerprint: loaded ?? null,
        ...advanceQueueAwareRevision(session, session.revision + 1),
        updatedAt: now, revision: session.revision + 1,
      };
    }
    if (changed || previous.length) {
      doc.hosts[hostId] = updated;
      commitMutation(() => {
        doc.hosts[hostId] = host;
        for (const [id, session] of previous) doc.sessions[id] = session;
      });
    }
    return structuredClone(updated);
  }

  function acknowledgeGuidanceNotice(hostId, sessionId, digest, severity) {
    assertWritable();
    const sessions = getDoc().sessions;
    const session = sessions[sessionId];
    if (!session || session.metadata?.hostId !== hostId || session.guidanceStatus !== 'stale'
      || session.availableGuidanceFingerprint?.digest !== digest || session.guidanceSeverity !== severity) return false;
    assertCurrentAhpSchema(session, `Session "${sessionId}"`, StateStoreError);
    if (session.lastGuidanceNotifiedDigest === digest && session.lastGuidanceNotifiedSeverity === severity) return false;
    // Notification metadata must not invalidate an in-flight lifecycle command.
    sessions[sessionId] = { ...session, lastGuidanceNotifiedDigest: digest, lastGuidanceNotifiedSeverity: severity };
    commitMutation(() => { sessions[sessionId] = session; });
    return true;
  }

  function drainHostGuidance(hostId) {
    assertWritable();
    const host = getHost(hostId);
    if (!host) throw new StateStoreError('not-found', `AHP Host not found: ${hostId}`);
    assertCurrentAhpSchema(host, `Host "${hostId}"`, StateStoreError);
    if (host.guidanceDraining) return host;
    const hosts = ensureCollection('hosts');
    const previous = hosts[hostId];
    hosts[hostId] = {
      ...host, status: host.status === 'offline' ? 'offline' : 'draining',
      guidanceDraining: true, updatedAt: currentIso(), revision: host.revision + 1,
    };
    commitMutation(() => { hosts[hostId] = previous; });
    return structuredClone(hosts[hostId]);
  }

  function upsertHost({
    hostId,
    machineId,
    computeId = null,
    service = 'ahp-host',
    role = 'provider',
    status = 'online',
    runtime = 'podman',
    harnessMode = 'ro-slot',
    stateVolume = null,
    workspace = null,
    capabilities = undefined,
    owner = null,
    metadata = undefined,
    expectedRevision = undefined,
    guidanceFingerprint = undefined,
  }) {
    assertWritable();
    assertValidId(hostId, 'hostId');
    assertValidName(machineId, 'machineId');
    assertValidName(service, 'service');
    assertValidEnum(status, HOST_STATUSES, 'host status');
    assertValidEnum(harnessMode, HARNESS_MODES, 'harnessMode');

    const hosts = ensureCollection('hosts');
    const existing = hosts[hostId] || null;
    assertCurrentAhpSchema(existing, `Host "${hostId}"`, StateStoreError);
    const loaded = guidanceFingerprint === undefined ? existing?.guidanceFingerprint : validateFingerprint(guidanceFingerprint);
    if (existing?.guidanceFingerprint && loaded.digest !== existing.guidanceFingerprint.digest) {
      throw new StateStoreError('conflict', 'A Host generation cannot change its loaded guidance; register a new Host');
    }
    if (existing) checkExpectedRevision(existing, expectedRevision, `hosts/${hostId}`);
    else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `hosts/${hostId}`);
    }

    const nowIso = currentIso();
    const patch = {
      hostId,
      machineId,
      service,
      role: String(role || 'provider'),
      status: existing?.guidanceDraining && status !== 'offline' ? 'draining' : status,
      runtime: String(runtime || 'podman'),
      harnessMode,
      ...(computeId !== null ? { computeId: String(computeId) } : {}),
      ...(stateVolume !== null ? { stateVolume: String(stateVolume) } : {}),
      ...(workspace !== null ? { workspace: String(workspace) } : {}),
      ...(capabilities !== undefined ? { capabilities: normalizeStringList(capabilities) } : {}),
      ...(owner !== null ? { owner: String(owner) } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      ...(loaded && !existing?.guidanceFingerprint ? {
        guidanceFingerprint: loaded, ...guidanceProjection(loaded, existing?.availableGuidanceFingerprint ?? loaded, existing?.guidanceSeverity),
      } : {}),
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const base = existing || {
      schemaVersion: 1,
      hostId,
      machineId,
      computeId: computeId ? String(computeId) : hostId,
      service,
      role: String(role || 'provider'),
      status,
      runtime: String(runtime || 'podman'),
      harnessMode,
      stateVolume: stateVolume ? String(stateVolume) : null,
      workspace: workspace ? String(workspace) : null,
      capabilities: [],
      owner: owner ? String(owner) : null,
      metadata: {},
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };

    hosts[hostId] = deepMergePreservingUnknown(base, patch);
    commitMutation(() => {
      if (existing) hosts[hostId] = existing;
      else delete hosts[hostId];
    });
    return structuredClone(hosts[hostId]);
  }

  function getHost(hostId) {
    assertOpen();
    assertValidId(hostId, 'hostId');
    const hosts = ensureCollection('hosts');
    return hosts[hostId] ? structuredClone(hosts[hostId]) : null;
  }

  function listHosts(filter = {}) {
    assertOpen();
    const hosts = ensureCollection('hosts');
    const out = [];
    for (const h of Object.values(hosts)) {
      if (filter.machineId && h.machineId !== filter.machineId) continue;
      if (filter.status && h.status !== filter.status) continue;
      if (filter.harnessMode && h.harnessMode !== filter.harnessMode) continue;
      if (filter.owner && h.owner !== filter.owner) continue;
      out.push(structuredClone(h));
    }
    out.sort((a, b) => a.hostId.localeCompare(b.hostId));
    return applyPagination(out, filter);
  }

  // --- Venue Sources ---

  function upsertVenueSource({
    sourceId,
    machineId,
    kind = 'static-dir',
    path = null,
    repo = null,
    template = null,
    defaultPrefix = null,
    platform = null,
    capabilities = undefined,
    policy = undefined,
    owner = null,
    metadata = undefined,
    clearFields = undefined,
    expectedRevision = undefined,
  }) {
    assertWritable();
    assertValidId(sourceId, 'sourceId');
    assertValidName(machineId, 'machineId');
    assertValidEnum(kind, VENUE_SOURCE_KINDS, 'venue source kind');
    if (defaultPrefix !== null && defaultPrefix !== undefined) {
      assertValidVenuePrefix(defaultPrefix, StateStoreError);
    }

    const sources = ensureCollection('venueSources');
    const existing = sources[sourceId] || null;
    if (existing) checkExpectedRevision(existing, expectedRevision, `venueSources/${sourceId}`);
    else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `venueSources/${sourceId}`);
    }

    const clearSet = new Set(Array.isArray(clearFields) ? clearFields : []);
    const nowIso = currentIso();
    const patch = {
      sourceId,
      machineId,
      kind,
      ...(path !== null ? { path: String(path) } : (clearSet.has('path') ? { path: null } : {})),
      ...(repo !== null ? { repo: String(repo) } : (clearSet.has('repo') ? { repo: null } : {})),
      ...(template !== null ? { template: String(template) } : (clearSet.has('template') ? { template: null } : {})),
      ...(defaultPrefix !== null ? { defaultPrefix } : (clearSet.has('defaultPrefix') ? { defaultPrefix: null } : {})),
      ...(platform !== null ? { platform: String(platform) } : (clearSet.has('platform') ? { platform: null } : {})),
      ...(capabilities !== undefined ? { capabilities: normalizeStringList(capabilities) } : {}),
      ...(policy !== undefined ? { policy: assertBoundedJson(policy, 'policy') } : {}),
      ...(owner !== null ? { owner: String(owner) } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const base = existing || {
      sourceId,
      machineId,
      kind,
      path: path ? String(path) : null,
      repo: repo ? String(repo) : null,
      template: template ? String(template) : null,
      defaultPrefix: defaultPrefix || null,
      platform: platform ? String(platform) : null,
      capabilities: [],
      policy: {},
      owner: owner ? String(owner) : null,
      metadata: {},
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };

    sources[sourceId] = deepMergePreservingUnknown(base, patch);
    commitMutation(() => {
      if (existing) sources[sourceId] = existing;
      else delete sources[sourceId];
    });
    return structuredClone(sources[sourceId]);
  }

  function getVenueSource(sourceId) {
    assertOpen();
    assertValidId(sourceId, 'sourceId');
    const sources = ensureCollection('venueSources');
    return sources[sourceId] ? structuredClone(sources[sourceId]) : null;
  }

  function listVenueSources(filter = {}) {
    assertOpen();
    const sources = ensureCollection('venueSources');
    const repoNeedle = typeof filter.repo === 'string' && filter.repo.trim()
      ? filter.repo.trim().toLowerCase()
      : null;
    const out = [];
    for (const s of Object.values(sources)) {
      if (filter.machineId && s.machineId !== filter.machineId) continue;
      if (filter.kind && s.kind !== filter.kind) continue;
      if (repoNeedle) {
        const sRepo = typeof s.repo === 'string' ? s.repo.toLowerCase() : '';
        const sId = typeof s.sourceId === 'string' ? s.sourceId.toLowerCase() : '';
        if (sRepo !== repoNeedle && sId !== repoNeedle && !(sRepo && sRepo.endsWith(`/${repoNeedle}`))) continue;
      }
      if (filter.owner && s.owner !== filter.owner) continue;
      out.push(structuredClone(s));
    }
    out.sort((a, b) => a.sourceId.localeCompare(b.sourceId));
    return applyPagination(out, filter);
  }

  // --- Venues ---

  function assertHomeEscapeHatch(machineId, approved) {
    const policy = getDoc().machines[machineId]?.blueprintVenuePolicy;
    if (!approved || policy?.schemaVersion !== 1 || policy.homeEscapeHatch?.allowHomeEscapeHatch !== true) {
      throw new StateStoreError('forbidden', 'Home escape hatch requires explicit machine policy and operator approval from an authorized admin');
    }
  }

  function isHomeVenue({ kind, machineId, workspace }) {
    return kind === 'home-escape-hatch' || isHomeWorkspace(workspace, getDoc().machines[machineId]);
  }

  function assertMachineVenueReady(venue) {
    if (venue.kind !== 'machine-harness') return;
    const policy = getDoc().machines[venue.machineId]?.blueprintVenuePolicy;
    if (policy?.schemaVersion !== 1 || policy.machineVenue?.enabled !== true || !policy.desiredPolicyDigest
      || !venue.projectionDigest || venue.appliedPolicyDigest !== policy.desiredPolicyDigest) {
      throw new StateStoreError('unavailable', `Machine Venue "${venue.venueId}" is disabled or its projection is out of date; refresh the enabled Machine Venue first`);
    }
  }

  function assertPendingVenuePolicy(venue, attachment) {
    if (attachment.homeEscapeHatchApproved === true || isHomeVenue(venue)) {
      assertHomeEscapeHatch(venue.machineId, attachment.homeEscapeHatchApproved === true);
    }
    if (venue.kind === 'machine-harness' && attachment.appliedPolicyDigest !== venue.appliedPolicyDigest) {
      throw new StateStoreError('conflict', 'Machine Venue policy changed after attachment was reserved; retry attachment');
    }
  }

  function projectionFields({ projectionDigest, customizationNonce, provenanceSummary, authorizedPaths }) {
    if (projectionDigest !== undefined && (typeof projectionDigest !== 'string' || !/^[a-f0-9]{64}$/u.test(projectionDigest))) {
      throw new StateStoreError('invalid-input', 'projectionDigest must be a SHA-256 hex digest');
    }
    if (customizationNonce !== undefined) assertValidId(customizationNonce, 'customizationNonce');
    let paths;
    if (authorizedPaths !== undefined) {
      try { paths = validateProjectionPathList(authorizedPaths, 'authorizedPaths'); }
      catch (err) { throw new StateStoreError('invalid-input', err.message); }
    }
    return {
      ...(projectionDigest !== undefined ? { projectionDigest } : {}),
      ...(customizationNonce !== undefined ? { customizationNonce } : {}),
      ...(provenanceSummary !== undefined ? { provenanceSummary: assertBoundedJson(provenanceSummary, 'provenanceSummary') } : {}),
      ...(paths !== undefined ? { authorizedPaths: paths } : {}),
    };
  }

  function upsertVenue({
    venueId,
    sourceId = null,
    machineId,
    kind = undefined,
    prefix,
    platform = 'linux',
    workspace = null,
    tools = undefined,
    state = undefined,
    venueModelRequests = 0,
    owner = null,
    metadata = undefined,
    projectionDigest,
    customizationNonce,
    provenanceSummary,
    authorizedPaths,
    expectedRevision = undefined,
  }, { authorizedHomeApproval = false } = {}) {
    assertWritable();
    assertValidId(venueId, 'venueId');
    assertValidName(machineId, 'machineId');
    assertValidVenuePrefix(prefix, StateStoreError);
    if (sourceId !== null && sourceId !== undefined) assertValidId(sourceId, 'sourceId');
    if (!Number.isInteger(venueModelRequests) || venueModelRequests !== 0) {
      throw new StateStoreError('policy-violation', 'Venue runtime must maintain zero model inference (venueModelRequests === 0)');
    }
    const venues = ensureCollection('venues');
    const existing = venues[venueId] || null;
    kind ??= existing?.kind ?? 'static';
    assertValidEnum(kind, VENUE_KINDS, 'venue kind');
    if (isHomeVenue({ kind, machineId, workspace: workspace !== null ? String(workspace) : existing?.workspace })) {
      assertHomeEscapeHatch(machineId, authorizedHomeApproval === true);
    }
    if (existing && (kind === 'home-escape-hatch' || existing.kind === 'home-escape-hatch')
      && (existing.kind !== kind || existing.machineId !== machineId)) {
      throw new StateStoreError('forbidden', 'A Home escape hatch cannot change machine or Venue kind');
    }
    if (kind === 'machine-harness' && venueId !== machineId) {
      throw new StateStoreError('invalid-input', 'A Machine Venue uses its machineId as its venueId');
    }
    if (existing?.metadata?.blueprintManaged === true && existing.kind === 'machine-harness'
      && (machineId !== existing.machineId || kind !== existing.kind)) {
      throw new StateStoreError('forbidden', 'A Blueprint-managed Machine Venue cannot change machine or Venue kind');
    }
    if (existing) {
      assertCompatibleAhpSchema(existing, `Venue ${venueId}`);
      checkExpectedRevision(existing, expectedRevision, `venues/${venueId}`);
    } else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `venues/${venueId}`);
    }

    const effectiveTools = tools !== undefined ? tools : (existing?.tools || []);
    if (Array.isArray(effectiveTools)) {
      const expectedPrefix = `${prefix}_`;
      for (const t of effectiveTools) {
        const cleanTool = String(t || '').trim();
        if (RESERVED_CORE_TOOLS.has(cleanTool)) {
          throw new StateStoreError('invalid-input', `Venue tool "${cleanTool}" collides with a reserved core Copilot tool name`);
        }
        if (cleanTool && !cleanTool.startsWith(expectedPrefix)) {
          throw new StateStoreError(
            'invalid-input',
            `Venue tool "${cleanTool}" must stay within the Venue's declared "${expectedPrefix}*" namespace`,
          );
        }
      }
    }

    const effectiveState = state !== undefined ? state : (existing?.state || 'available');
    assertValidEnum(effectiveState, VENUE_STATES, 'venue state');
    if (existing && hasLiveActiveAttachments(venueId, nowMs())) {
      if (state === 'available') {
        throw new StateStoreError(
          'conflict',
          `Venue "${venueId}" has active attachment(s); detach before transitioning to "available"`,
        );
      }
      if (existing.machineId !== machineId) {
        throw new StateStoreError(
          'conflict',
          `Venue "${venueId}" has active attachment(s) on "${existing.machineId}"; detach before relocating to "${machineId}"`,
        );
      }
      if (existing.prefix !== prefix) {
        throw new StateStoreError(
          'conflict',
          `Venue "${venueId}" has active attachment(s) using prefix "${existing.prefix}"; detach before changing prefix to "${prefix}"`,
        );
      }
      // Reject tool updates that introduce collisions with other Venues attached to the same live session(s)!
      const attachments = ensureCollection('attachments');
      const now = nowMs();
      const liveSessionIds = new Set(
        Object.values(attachments)
          .filter(a => a.venueId === venueId && (a.status === 'pending' || a.status === 'attached'))
          .map(a => a.sessionId),
      );
      const nextToolSet = new Set((effectiveTools || []).map(t => String(t)));
      for (const other of Object.values(attachments)) {
        if (other.venueId === venueId || !liveSessionIds.has(other.sessionId)) continue;
        if (other.status !== 'pending' && other.status !== 'attached') continue;
        const otherVenue = venues[other.venueId];
        if (!otherVenue || !isLeaseLive(otherVenue.lease, now)) continue;
        for (const t of otherVenue.tools || []) {
          if (nextToolSet.has(String(t))) {
            throw new StateStoreError(
              'conflict',
              `Tool "${t}" collides with already-attached venue "${other.venueId}" on session "${other.sessionId}"`,
            );
          }
        }
      }
    }

    const nowIso = currentIso();
    const patch = {
      venueId,
      machineId,
      kind,
      prefix,
      platform: String(platform || 'linux'),
      state: effectiveState,
      venueModelRequests: 0,
      ...(sourceId !== null ? { sourceId } : {}),
      ...(workspace !== null ? { workspace: String(workspace) } : {}),
      ...(tools !== undefined ? { tools: normalizeStringList(tools) } : {}),
      ...(owner !== null ? { owner: String(owner) } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      ...projectionFields({ projectionDigest, customizationNonce, provenanceSummary, authorizedPaths }),
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const base = existing || {
      schemaVersion: 1,
      venueId,
      sourceId: sourceId || null,
      machineId,
      kind,
      prefix,
      platform: String(platform || 'linux'),
      workspace: workspace ? String(workspace) : null,
      tools: [],
      state: effectiveState,
      venueModelRequests: 0,
      lease: null,
      owner: owner ? String(owner) : null,
      metadata: {},
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };

    venues[venueId] = deepMergePreservingUnknown(base, patch);
    commitMutation(() => {
      if (existing) venues[venueId] = existing;
      else delete venues[venueId];
    });
    return structuredClone(venues[venueId]);
  }

  function recordVenueRefresh(venueId, {
    projectionDigest, appliedPolicyDigest, provenanceSummary, authorizedPaths, expectedRevision,
  }) {
    assertWritable();
    assertValidId(venueId, 'venueId');
    const venues = ensureCollection('venues');
    const existing = venues[venueId];
    if (!existing) throw new StateStoreError('not-found', `Venue not found: ${venueId}`);
    assertCompatibleAhpSchema(existing, `Venue ${venueId}`);
    checkExpectedRevision(existing, expectedRevision, `venues/${venueId}`);
    if (!PROJECTED_VENUE_KINDS.has(existing.kind)) {
      throw new StateStoreError('invalid-input', 'Only read-only projected Venues can refresh; update a writable Venue in its own worktree');
    }
    if (projectionDigest === undefined) throw new StateStoreError('invalid-input', 'Refresh must return projectionDigest');
    if (existing.kind === 'machine-harness') {
      const policy = getDoc().machines[existing.machineId]?.blueprintVenuePolicy;
      if (policy?.schemaVersion !== 1 || policy.machineVenue?.enabled !== true || !appliedPolicyDigest
        || appliedPolicyDigest !== policy.desiredPolicyDigest) {
        throw new StateStoreError('conflict', 'Machine Venue policy changed during refresh; retry with the current Blueprint');
      }
    } else if (appliedPolicyDigest !== undefined) {
      throw new StateStoreError('invalid-input', 'Only a Machine Venue refresh can record an applied policy digest');
    }
    const patch = {
      ...projectionFields({ projectionDigest, provenanceSummary, authorizedPaths }),
      ...(appliedPolicyDigest !== undefined ? { appliedPolicyDigest } : {}),
    };
    const updated = deepMergePreservingUnknown(existing, patch);
    if (existing.customizationNonce && isDeepStrictEqual(updated, existing)) {
      return { venue: structuredClone(existing), unchanged: true };
    }
    const now = currentIso();
    venues[venueId] = {
      ...updated,
      schemaVersion: 1,
      customizationNonce: randomUUID(),
      refreshedAt: now,
      updatedAt: now,
      revision: existing.revision + 1,
    };
    commitMutation(() => { venues[venueId] = existing; });
    return { venue: structuredClone(venues[venueId]), unchanged: false };
  }

  function reconcileExpiredAttachmentsForVenue(venueId, now, nowIso) {
    const venues = ensureCollection('venues');
    const attachments = ensureCollection('attachments');
    const venue = venues[venueId];
    if (!venue || venue.state === 'draining') return; // Never auto-retire draining venues on lease expiry until confirmed detach!
    const leaseLive = isLeaseLive(venue.lease, now);
    const activeLeaseSession = leaseLive ? venue.lease?.sessionId : null;
    // Validate ALL attachments selected for retirement BEFORE mutating any of them so a throwing
    // schemaVersion > 1 guard never leaves partially detached records in memory!
    const toDetach = [];
    for (const att of Object.values(attachments)) {
      if (att.venueId !== venueId) continue;
      if (att.status !== 'pending' && att.status !== 'attached') continue;
      if (!leaseLive || (activeLeaseSession && att.sessionId !== activeLeaseSession)) {
        assertCompatibleAhpSchema(att, `Attachment ${att.attachmentId}`);
        toDetach.push(att);
      }
    }
    for (const att of toDetach) {
      attachments[att.attachmentId] = deepMergePreservingUnknown(att, {
        status: 'detached',
        detachedAt: nowIso,
        detachReason: 'lease-expired',
        updatedAt: nowIso,
        revision: att.revision + 1,
      });
    }
  }

  function hasLiveActiveAttachments(venueId, now, excludeSessionId = null) {
    const venues = ensureCollection('venues');
    const attachments = ensureCollection('attachments');
    const venue = venues[venueId];
    if (!venue || !isLeaseLive(venue.lease, now)) return false;
    return Object.values(attachments).some(a =>
      a.venueId === venueId
      && (a.status === 'pending' || a.status === 'attached')
      && (!excludeSessionId || a.sessionId !== excludeSessionId)
      && (!venue.lease?.sessionId || a.sessionId === venue.lease.sessionId),
    );
  }

  function assertCompatibleAhpSchema(rec, label) {
    if (rec?.schemaVersion === undefined) return;
    const version = Number(rec.schemaVersion);
    if (!Number.isInteger(version) || version > 1) throw incompatibleAhpSchemaError(rec, label, StateStoreError);
  }

  function newVenueLeaseId() {
    const doc = getDoc();
    const epoch = doc.authorityIncarnation ?? 1;
    const sequence = doc.revision + 1;
    if (!Number.isSafeInteger(epoch) || epoch < 1 || !Number.isSafeInteger(sequence) || sequence < 1) {
      throw new StateStoreError('conflict', 'Venue lease sequence exhausted');
    }
    return `vlease-${epoch}-${sequence}-${randomUUID().replaceAll('-', '').slice(0, 12)}`;
  }

  function transitionVenueState(venueId, {
    state,
    leaseOwner = null,
    sessionId = null,
    ttlSec = undefined,
    expectedRevision = undefined,
  }) {
    assertWritable();
    assertValidId(venueId, 'venueId');
    assertValidEnum(state, VENUE_STATES, 'venue state');
    const venues = ensureCollection('venues');
    const existing = venues[venueId];
    if (!existing) throw new StateStoreError('not-found', `Venue not found: ${venueId}`);
    assertCompatibleAhpSchema(existing, `Venue ${venueId}`);
    checkExpectedRevision(existing, expectedRevision, `venues/${venueId}`);

    const now = nowMs();
    const nowIso = currentIso();
    const liveLease = isLeaseLive(existing.lease, now);

    // Preserve attachment exclusivity: never transfer a live lease to another session or
    // clear it to `available` while an active attachment still references this venue!
    if (state === 'available' && hasLiveActiveAttachments(venueId, now)) {
      throw new StateStoreError(
        'conflict',
        `Venue "${venueId}" has active attachment(s); detach before transitioning to "available"`,
      );
    }
    if (sessionId) {
      assertValidId(sessionId, 'sessionId');
      if (liveLease && existing.lease.sessionId && existing.lease.sessionId !== sessionId) {
        throw new StateStoreError(
          'conflict',
          `Venue "${venueId}" already holds an active lease for session "${existing.lease.sessionId}"`,
        );
      }
      if (hasLiveActiveAttachments(venueId, now, sessionId)) {
        throw new StateStoreError(
          'conflict',
          `Venue "${venueId}" is attached to another session; detach before reassigning`,
        );
      }
    }

    let nextLease = liveLease ? existing.lease : null;
    if (state === 'available') {
      nextLease = null;
    } else if (leaseOwner || sessionId) {
      const ttl = parseTtlSec(ttlSec, 1800);
      nextLease = {
        leaseId: (liveLease && existing.lease?.leaseId) || newVenueLeaseId(),
        owner: leaseOwner ? String(leaseOwner) : (existing.lease?.owner || existing.owner || null),
        sessionId: sessionId || (liveLease ? existing.lease?.sessionId : null) || null,
        acquiredAt: (liveLease && existing.lease?.acquiredAt) || nowIso,
        expiresAt: new Date(now + ttl * 1000).toISOString(),
      };
    }

    venues[venueId] = deepMergePreservingUnknown(existing, {
      state,
      lease: nextLease,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation(() => { venues[venueId] = existing; });
    return structuredClone(venues[venueId]);
  }

  function getVenue(venueId) {
    assertOpen();
    assertValidId(venueId, 'venueId');
    const venues = ensureCollection('venues');
    return venues[venueId] ? structuredClone(venues[venueId]) : null;
  }

  function listVenues(filter = {}) {
    assertOpen();
    const venues = ensureCollection('venues');
    const now = nowMs();
    const out = [];
    for (const v of Object.values(venues)) {
      if (filter.machineId && v.machineId !== filter.machineId) continue;
      if (filter.sourceId && v.sourceId !== filter.sourceId) continue;
      if (filter.kind && v.kind !== filter.kind) continue;
      if (filter.state && v.state !== filter.state) continue;
      if (filter.owner && v.owner !== filter.owner) continue;
      const copy = structuredClone(v);
      copy.leaseActive = isLeaseLive(copy.lease, now);
      out.push(copy);
    }
    out.sort((a, b) => a.venueId.localeCompare(b.venueId));
    return applyPagination(out, filter);
  }

  // --- 1-to-N Session <-> Venue Attachments (with prefix-collision & idempotency checks) ---

  function validateExistingAttachmentPrefix(attachment, session, reservedCode) {
    const hosts = getDoc().hosts;
    const host = hosts?.[attachment.hostId];
    const currentHost = hosts?.[session?.metadata?.hostId];
    assertValidVenuePrefix(attachment.prefix, StateStoreError, {
      host: supportsVenueMuxing(host) ? host : currentHost, reservedCode,
    });
  }

  function attachVenue({
    sessionId,
    venueId,
    hostId = null,
    prefix = null,
    idempotencyKey = null,
    owner = null,
    ttlSec = 1800,
    runtimeConfirmed = false,
    metadata = undefined,
  }, { authorizedHomeApproval = false, onCreated = null } = {}) {
    assertWritable();
    assertValidId(sessionId, 'sessionId');
    assertValidId(venueId, 'venueId');

    const doc = getDoc();
    const session = doc.sessions[sessionId];
    if (!session) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    const venues = ensureCollection('venues');
    const venue = venues[venueId];
    if (!venue) throw new StateStoreError('not-found', `Venue not found: ${venueId}`);
    assertCompatibleAhpSchema(venue, `Venue ${venueId}`);

    const now = nowMs();
    const nowIso = currentIso();
    const effectiveOwner = owner ? String(owner) : (session.owner || null);
    const resolvedHostId = hostId || session.metadata?.hostId || session.machineId;
    const prefixOptions = { host: doc.hosts?.[resolvedHostId] };
    const effectivePrefix = assertValidVenuePrefix(prefix || venue.prefix, StateStoreError, prefixOptions);
    // Validate TTL and metadata BEFORE any state reconciliation so invalid inputs never mutate records!
    const ttl = parseTtlSec(ttlSec, 1800);
    const validatedMetadata = assertBoundedJson(metadata, 'metadata');
    const attachments = ensureCollection('attachments');
    const liveLease = isLeaseLive(venue.lease, now);

    // Resolve completed/active idempotency records BEFORE draining checks so stale retries remain idempotent!
    let replayPending = null;
    if (idempotencyKey) {
      const keyStr = String(idempotencyKey);
      const existingByKey = Object.values(attachments).find(
        a => a.idempotencyKey === keyStr && (a.owner || null) === effectiveOwner,
      );
      if (existingByKey) {
        if (
          existingByKey.sessionId !== sessionId
          || existingByKey.venueId !== venueId
          || existingByKey.prefix !== effectivePrefix
        ) {
          throw new StateStoreError(
            'conflict',
            `Idempotency key "${keyStr}" was already used for a different attachment (${existingByKey.sessionId}/${existingByKey.venueId}/${existingByKey.prefix})`,
          );
        }
        if (existingByKey.status === 'detached') {
          return structuredClone(existingByKey);
        }
        const keyStillLive = liveLease && (!venue.lease?.sessionId || venue.lease.sessionId === sessionId);
        if (!keyStillLive) {
          assertCompatibleAhpSchema(existingByKey, `Attachment ${existingByKey.attachmentId}`);
          const prevExpired = existingByKey;
          attachments[existingByKey.attachmentId] = deepMergePreservingUnknown(existingByKey, {
            status: 'detached',
            detachedAt: nowIso,
            detachReason: existingByKey.detachReason || 'lease-expired',
            updatedAt: nowIso,
            revision: existingByKey.revision + 1,
          });
          commitMutation(() => { attachments[existingByKey.attachmentId] = prevExpired; });
          return structuredClone(attachments[existingByKey.attachmentId]);
        }
        if (existingByKey.status === 'attached') {
          validateExistingAttachmentPrefix(existingByKey, session);
          return structuredClone(existingByKey);
        }
        if (existingByKey.status === 'pending' && !runtimeConfirmed) replayPending = existingByKey;
      }
    }

    const homeVenue = isHomeVenue(venue);
    if (homeVenue) assertHomeEscapeHatch(venue.machineId, authorizedHomeApproval === true);
    assertMachineVenueReady(venue);
    if (venue.state === 'draining') {
      throw new StateStoreError('conflict', `Venue "${venueId}" is draining and cannot be attached`);
    }
    if (replayPending) {
      assertPendingVenuePolicy(venue, replayPending);
      validateExistingAttachmentPrefix(replayPending, session);
      return structuredClone(replayPending);
    }

    // Snapshot attachments before reconciling expired ones so rollback stays clean.
    const prevAttachmentsSnapshot = new Map();
    for (const att of Object.values(attachments)) {
      if (att.venueId === venueId && (att.status === 'pending' || att.status === 'attached')) {
        if (!liveLease || (venue.lease?.sessionId && att.sessionId !== venue.lease.sessionId)) {
          prevAttachmentsSnapshot.set(att.attachmentId, att);
        }
      }
    }

    // Reject new reservations for terminal/draining sessions (after idempotency replay check above, before any mutation!).
    if (session.status === 'closed' || session.status === 'draining') {
      throw new StateStoreError(
        'conflict',
        `Session "${sessionId}" is "${session.status}" and cannot reserve new venue attachments`,
      );
    }

    // Check active attachments on this session (ignoring any whose venue lease has expired).
    for (const att of Object.values(attachments)) {
      if (att.sessionId !== sessionId || att.status === 'detached' || att.status === 'failed') continue;
      const attVenue = venues[att.venueId];
      const attLive = Boolean(attVenue && isLeaseLive(attVenue.lease, now) && (!attVenue.lease?.sessionId || attVenue.lease.sessionId === sessionId));
      if (!attLive) continue;
      if (att.venueId === venueId) {
        assertValidVenuePrefix(att.prefix, StateStoreError, prefixOptions);
        validateExistingAttachmentPrefix(att, session);
        if (idempotencyKey && att.idempotencyKey !== String(idempotencyKey)) {
          throw new StateStoreError(
            'conflict',
            `Venue "${venueId}" is already attached to session "${sessionId}" under a different idempotency key`,
          );
        }
        if (att.status === 'pending') {
          if (runtimeConfirmed) return confirmAttachment(att.attachmentId);
          assertPendingVenuePolicy(venue, att);
        }
        return structuredClone(att);
      }
      if (att.prefix === effectivePrefix) {
        throw new StateStoreError(
          'conflict',
          `Prefix "${effectivePrefix}" is already attached to session "${sessionId}" by venue "${att.venueId}"`,
        );
      }
      // Also reject collisions between projected tool names across attached venues!
      const incomingTools = new Set((venue.tools || []).map(t => String(t)));
      for (const existingTool of attVenue.tools || []) {
        if (incomingTools.has(String(existingTool))) {
          throw new StateStoreError(
            'conflict',
            `Projected tool "${existingTool}" collides with already-attached venue "${att.venueId}" on session "${sessionId}"`,
          );
        }
      }
    }

    // Enforce exclusive lease if another live session currently holds this venue.
    if (liveLease && venue.lease.sessionId && venue.lease.sessionId !== sessionId) {
      throw new StateStoreError(
        'conflict',
        `Venue "${venueId}" holds an active lease for session "${venue.lease.sessionId}"`,
      );
    }

    // Retire expired attachments on this venue before reassigning it so two sessions never both show active.
    reconcileExpiredAttachmentsForVenue(venueId, now, nowIso);

    const attachmentId = `att-${randomUUID().slice(0, 12)}`;
    const leaseId = (liveLease && venue.lease?.leaseId) || newVenueLeaseId();
    const leaseExpiresAt = new Date(now + ttl * 1000).toISOString();
    let lifecycleSequence = 1;
    for (const prior of Object.values(attachments)) {
      if (prior.sessionId === sessionId && prior.venueId === venueId) {
        lifecycleSequence = Math.max(lifecycleSequence, (prior.lifecycleSequence || 0) + 1);
      }
    }

    const record = {
      attachmentId,
      sessionId,
      hostId: String(resolvedHostId),
      venueId,
      lifecycleSequence,
      prefix: effectivePrefix,
      ...(homeVenue ? { homeEscapeHatchApproved: true } : {}),
      ...(venue.kind === 'machine-harness' ? { appliedPolicyDigest: venue.appliedPolicyDigest } : {}),
      leaseId,
      leaseExpiresAt,
      status: runtimeConfirmed ? 'attached' : 'pending',
      idempotencyKey: idempotencyKey ? String(idempotencyKey) : null,
      owner: effectiveOwner,
      metadata: validatedMetadata,
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 1,
    };

    const prevVenue = venue;
    attachments[attachmentId] = record;
    venues[venueId] = deepMergePreservingUnknown(venue, {
      state: runtimeConfirmed ? 'claimed' : 'assigned',
      lease: {
        leaseId,
        owner: record.owner,
        sessionId,
        acquiredAt: nowIso,
        expiresAt: leaseExpiresAt,
      },
      updatedAt: nowIso,
      revision: venue.revision + 1,
    });

    commitMutation(() => {
      delete attachments[attachmentId];
      for (const [id, oldAtt] of prevAttachmentsSnapshot.entries()) attachments[id] = oldAtt;
      venues[venueId] = prevVenue;
    });
    onCreated?.();
    return structuredClone(record);
  }

  function bindAttachmentProvider(attachmentId, leaseId, providerTarget) {
    assertWritable();
    assertValidId(attachmentId, 'attachmentId');
    const attachments = ensureCollection('attachments');
    const existing = attachments[attachmentId];
    if (!existing || existing.status !== 'pending' || existing.leaseId !== leaseId) {
      throw new StateStoreError('conflict', 'Cannot bind a provider to an inactive Venue attachment reservation');
    }
    assertCompatibleAhpSchema(existing, `Attachment ${attachmentId}`);
    const venue = ensureCollection('venues')[existing.venueId];
    if (!venue || !leaseId || venue.lease?.leaseId !== leaseId || !isLeaseLive(venue.lease, nowMs())) {
      throw new StateStoreError('conflict', 'Venue attachment no longer holds its lease');
    }
    assertCompatibleAhpSchema(venue, `Venue ${existing.venueId}`);
    assertMachineVenueReady(venue);
    assertPendingVenuePolicy(venue, existing);
    if (providerTarget !== null && (!(providerTarget?.registrationId || providerTarget?.providerInstanceId) || providerTarget.machineId !== venue.machineId
      || (providerTarget.providerVenueId && providerTarget.providerVenueId !== venue.venueId))) {
      throw new StateStoreError('conflict', 'Provider does not match the Venue attachment reservation');
    }
    if (existing.providerTarget !== undefined) {
      if (!isDeepStrictEqual(existing.providerTarget, providerTarget)) {
        throw new StateStoreError('conflict', 'Venue attachment already belongs to a different provider registration');
      }
      return;
    }
    attachments[attachmentId] = {
      ...existing, providerTarget: structuredClone(providerTarget), updatedAt: currentIso(), revision: existing.revision + 1,
    };
    commitMutation(() => { attachments[attachmentId] = existing; }, { durable: true });
  }

  // Confirms ONLY a specific pending attachment reservation (never creates a new attachment or reacquires a released lease).
  function confirmAttachment(attachmentId, projection) {
    assertWritable();
    assertValidId(attachmentId, 'attachmentId');
    const attachments = ensureCollection('attachments');
    const venues = ensureCollection('venues');
    const existing = attachments[attachmentId];
    if (!existing) throw new StateStoreError('not-found', `Attachment not found: ${attachmentId}`);
    assertCompatibleAhpSchema(existing, `Attachment ${attachmentId}`);
    const session = ensureCollection('sessions')[existing.sessionId];
    validateExistingAttachmentPrefix(existing, session);
    if (existing.status === 'attached') return structuredClone(existing);
    if (existing.status !== 'pending') {
      throw new StateStoreError('conflict', `Attachment "${attachmentId}" is "${existing.status}" and can no longer be confirmed`);
    }
    if (!session || session.status === 'draining' || session.status === 'closed') {
      throw new StateStoreError('conflict', `Session "${existing.sessionId}" is not accepting Venue attachments`);
    }
    const now = nowMs();
    const venue = venues[existing.venueId];
    if (!venue || !isLeaseLive(venue.lease, now) || (existing.leaseId && venue.lease?.leaseId !== existing.leaseId)
      || (venue.lease?.sessionId && venue.lease.sessionId !== existing.sessionId)) {
      throw new StateStoreError('conflict', `Lease for attachment "${attachmentId}" is no longer held by session "${existing.sessionId}"`);
    }
    assertCompatibleAhpSchema(venue, `Venue ${existing.venueId}`);
    assertMachineVenueReady(venue);
    assertPendingVenuePolicy(venue, existing);
    const nowIso = currentIso();
    const prevVenue = venue;
    attachments[attachmentId] = deepMergePreservingUnknown(existing, {
      ...normalizeVenueProjection(projection),
      status: 'attached',
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    venues[existing.venueId] = deepMergePreservingUnknown(venue, {
      state: venue.state === 'draining' ? 'draining' : 'claimed',
      updatedAt: nowIso,
      revision: venue.revision + 1,
    });
    commitMutation(() => {
      attachments[attachmentId] = existing;
      venues[existing.venueId] = prevVenue;
    });
    return structuredClone(attachments[attachmentId]);
  }

  function findAttachmentForDetach({ attachmentId = null, sessionId = null, venueId = null }) {
    const attachments = ensureCollection('attachments');
    if (attachmentId) {
      assertValidId(attachmentId, 'attachmentId');
      return attachments[attachmentId] || null;
    }
    if (sessionId && venueId) {
      assertValidId(sessionId, 'sessionId');
      assertValidId(venueId, 'venueId');
      const matches = Object.values(attachments)
        .filter(a => a.sessionId === sessionId && a.venueId === venueId)
        .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
      return matches.find(a => a.status === 'pending' || a.status === 'attached') || matches[0] || null;
    }
    throw new StateStoreError('invalid-input', 'detachVenue requires attachmentId or (sessionId, venueId)');
  }

  function detachVenue({ attachmentId = null, sessionId = null, venueId = null, reason = null, cleanupConfirmed = false, leaseId = null },
    { cancelUnsent = false } = {}) {
    assertWritable();
    const target = findAttachmentForDetach({ attachmentId, sessionId, venueId });
    if (!target) throw new StateStoreError('not-found', 'Venue attachment not found');
    assertCompatibleAhpSchema(target, `Attachment ${target.attachmentId}`);
    if (cancelUnsent && (target.status !== 'pending' || target.leaseId !== leaseId || target.providerTarget !== undefined)) {
      throw new StateStoreError('conflict', 'Cannot cancel a reservation that may have reached a Venue provider');
    }
    const historical = target.status === 'detached';
    if (historical && (isConfirmedDeliberateDetach(target) || cleanupConfirmed !== true || !leaseId || leaseId !== target.leaseId
      || !isConfirmedDeliberateDetach({ ...target, detachReason: reason, detachCleanupConfirmed: true }))) {
      return structuredClone(target);
    }

    const now = nowMs();
    const nowIso = currentIso();
    const attachments = ensureCollection('attachments');
    const prevAtt = target;
    const venues = ensureCollection('venues');
    const prevVenue = venues[target.venueId] || null;
    if (prevVenue && !historical) assertCompatibleAhpSchema(prevVenue, `Venue ${target.venueId}`);

    attachments[target.attachmentId] = deepMergePreservingUnknown(target, {
      status: 'detached',
      detachedAt: historical ? target.detachedAt || nowIso : nowIso,
      detachReason: reason ? String(reason) : null,
      detachCleanupConfirmed: cleanupConfirmed === true,
      ...(cancelUnsent ? { idempotencyKey: null } : {}),
      updatedAt: nowIso,
      revision: target.revision + 1,
    });

    // Release venue lease ONLY if the venue's current lease belongs to this detached session and no other active attachment uses it.
    if (prevVenue && !historical) {
      const stillUsed = Object.values(attachments).some(
        a => a.attachmentId !== target.attachmentId
          && a.venueId === target.venueId
          && (a.status === 'pending' || a.status === 'attached')
          && isLeaseLive(prevVenue.lease, now)
          && (!prevVenue.lease?.sessionId || a.sessionId === prevVenue.lease.sessionId),
      );
      const leaseOwnedByDetached = prevVenue.lease?.leaseId === target.leaseId
        && (!prevVenue.lease?.sessionId || prevVenue.lease.sessionId === target.sessionId);
      if (!stillUsed && leaseOwnedByDetached) {
        venues[target.venueId] = deepMergePreservingUnknown(prevVenue, {
          state: prevVenue.state === 'draining' ? 'draining' : 'available',
          lease: null,
          updatedAt: nowIso,
          revision: prevVenue.revision + 1,
        });
      }
    }

    commitMutation(() => {
      attachments[target.attachmentId] = prevAtt;
      if (prevVenue) venues[target.venueId] = prevVenue;
    });
    return structuredClone(attachments[target.attachmentId]);
  }

  function renewAttachmentLease({
    attachmentId = null,
    venueId = null,
    sessionId = null,
    leaseId = null,
    ttlSec = 3600,
    health = 'connected',
    reconnectCount = undefined,
    lastError = undefined,
    projection = undefined,
  }) {
    assertWritable();
    assertValidEnum(health, VENUE_HEALTH_STATES, 'venue connectivity health');
    const ttl = parseTtlSec(ttlSec, 3600);
    const attachments = ensureCollection('attachments');
    const venues = ensureCollection('venues');
    const sessions = ensureCollection('sessions');

    let target = null;
    if (attachmentId) {
      assertValidId(attachmentId, 'attachmentId');
      target = attachments[attachmentId] || null;
    } else if (venueId && sessionId) {
      assertValidId(venueId, 'venueId');
      assertValidId(sessionId, 'sessionId');
      target = Object.values(attachments).find(
        a => a.venueId === venueId && a.sessionId === sessionId && (a.status === 'pending' || a.status === 'attached'),
      ) || null;
    }
    if (!target) {
      throw new StateStoreError('not-found', 'Active venue attachment not found for renewal');
    }
    assertCompatibleAhpSchema(target, `Attachment ${target.attachmentId}`);
    if (target.status !== 'pending' && target.status !== 'attached') {
      throw new StateStoreError('conflict', `Attachment "${target.attachmentId}" is "${target.status}" and cannot be renewed`);
    }
    if (venues[target.venueId]) assertCompatibleAhpSchema(venues[target.venueId], `Venue ${target.venueId}`);
    const venue = venues[target.venueId];
    if (!venue) {
      throw new StateStoreError('not-found', `Venue not found: ${target.venueId}`);
    }
    if (venue.state === 'draining') {
      throw new StateStoreError('conflict', `Venue "${target.venueId}" is draining and cannot renew leases`);
    }
    const session = sessions[target.sessionId];
    if (!session || session.status === 'closed' || session.status === 'draining') {
      throw new StateStoreError('conflict', `Session "${target.sessionId}" is closed or draining; stopping venue renewal`);
    }
    validateExistingAttachmentPrefix(target, session, 'conflict');
    if (leaseId && target.leaseId && String(leaseId) !== target.leaseId) {
      throw new StateStoreError('conflict', `Lease mismatch for attachment "${target.attachmentId}" (expected "${target.leaseId}")`);
    }
    const now = nowMs();
    if (!isLeaseLive(venue.lease, now) || (venue.lease?.sessionId && venue.lease.sessionId !== target.sessionId)) {
      throw new StateStoreError('conflict', `Venue "${target.venueId}" lease has expired or moved to another session`);
    }

    const nowIso = currentIso();
    const nextExpiresAt = new Date(now + ttl * 1000).toISOString();
    const prevConnectivity = target.connectivity && typeof target.connectivity === 'object' ? target.connectivity : {};
    const nextConnectivity = {
      health,
      reconnectCount: Number.isSafeInteger(reconnectCount) && reconnectCount >= 0
        ? reconnectCount
        : (prevConnectivity.reconnectCount || 0),
      lastHeartbeatAt: nowIso,
      lastConnectedAt: health === 'connected' ? nowIso : (prevConnectivity.lastConnectedAt || null),
      lastError: typeof lastError === 'string' && lastError.trim()
        ? lastError.trim().slice(0, 512)
        : (health === 'connected' ? null : (prevConnectivity.lastError || null)),
    };

    const prevAtt = target;
    const prevVenue = venue;
    const prevExpMs = Date.parse(target.leaseExpiresAt || '') || 0;
    const nextExpMs = now + ttl * 1000;
    const healthChanged = prevConnectivity.health !== nextConnectivity.health
      || (prevConnectivity.lastError || null) !== (nextConnectivity.lastError || null)
      || (prevConnectivity.reconnectCount || 0) !== nextConnectivity.reconnectCount;
    const leaseSignificantlyExtended = (nextExpMs - prevExpMs) >= 60_000 || (prevExpMs - now) < (ttl * 500);
    const projectionPatch = leaseId && leaseId === target.leaseId && health === 'connected'
      ? normalizeVenueProjection(projection) : {};
    const projectionChanged = Object.entries(projectionPatch).some(([key, value]) => !isDeepStrictEqual(target[key], value));
    const shouldPersist = healthChanged || leaseSignificantlyExtended || projectionChanged;
    const attachmentPatch = { ...projectionPatch, connectivity: nextConnectivity };

    if (!shouldPersist) {
      // Steady-state heartbeat: update in-memory connectivity without triggering a redundant whole-file disk rewrite!
      attachments[target.attachmentId] = deepMergePreservingUnknown(target, attachmentPatch);
      venues[target.venueId] = deepMergePreservingUnknown(venue, {
        connectivity: nextConnectivity,
      });
      return structuredClone(attachments[target.attachmentId]);
    }

    attachments[target.attachmentId] = deepMergePreservingUnknown(target, {
      ...attachmentPatch,
      leaseExpiresAt: nextExpiresAt,
      updatedAt: nowIso,
      revision: target.revision + 1,
    });
    venues[target.venueId] = deepMergePreservingUnknown(venue, {
      lease: {
        ...venue.lease,
        expiresAt: nextExpiresAt,
      },
      connectivity: nextConnectivity,
      updatedAt: nowIso,
      revision: venue.revision + 1,
    });
    commitMutation(() => {
      attachments[target.attachmentId] = prevAtt;
      venues[target.venueId] = prevVenue;
    });
    return structuredClone(attachments[target.attachmentId]);
  }

  function listAttachments(filter = {}) {
    assertOpen();
    const attachments = ensureCollection('attachments');
    const venues = ensureCollection('venues');
    const now = nowMs();
    const out = [];
    for (const a of Object.values(attachments)) {
      const copy = structuredClone(a);
      // Reflect expired venue leases honestly so stale attachments never report as active!
      if (copy.status === 'pending' || copy.status === 'attached') {
        const v = venues[copy.venueId];
        const live = Boolean(v && isLeaseLive(v.lease, now) && (!copy.leaseId || v.lease?.leaseId === copy.leaseId)
          && (!v.lease?.sessionId || v.lease.sessionId === copy.sessionId));
        if (!live) {
          copy.status = 'detached';
          copy.detachReason = copy.detachReason || 'lease-expired';
        }
      }
      if (filter.sessionId && copy.sessionId !== filter.sessionId) continue;
      if (filter.hostId && copy.hostId !== filter.hostId) continue;
      if (filter.venueId && copy.venueId !== filter.venueId) continue;
      if (filter.status && copy.status !== filter.status) continue;
      out.push(copy);
    }
    out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return applyPagination(out, filter);
  }

  // --- Durable Threads (Custody Owners) ---

  function normalizeLeasedHandback(thread, handback, { sessionId, expectedRevision, expectedExecutionRevision, nowIso, forumWorker = null }) {
    if (!thread) throw new StateStoreError('not-found', 'Thread not found for handback');
    assertValidId(sessionId, 'sessionId');
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1) {
      throw new StateStoreError('invalid-input', 'Writing a handback requires expectedRevision');
    }
    const worker = ensureCollection('sessions')[sessionId];
    const projected = thread.metadata?.forumCustodyProjection === true;
    const holdsLease = projected
      ? forumWorker?.threadId === thread.threadId && forumWorker?.activeSessionId === sessionId
      : thread.activeSessionId === sessionId;
    if (thread.status === 'archived' || !holdsLease || !worker || !['active', 'idle'].includes(worker.status)) {
      throw new StateStoreError('conflict', `Session "${sessionId}" does not hold the active execution lease for Thread "${thread.threadId}"`);
    }
    checkExpectedRevision(thread, expectedRevision, `threads/${thread.threadId}`);
    if (projected && expectedExecutionRevision === undefined) {
      throw new StateStoreError('invalid-input', 'Writing a Forum Thread handback requires expectedExecutionRevision');
    }
    if (expectedExecutionRevision !== undefined) {
      if (!Number.isSafeInteger(expectedExecutionRevision) || expectedExecutionRevision < 1) {
        throw new StateStoreError('invalid-input', 'Invalid expectedExecutionRevision');
      }
      if (expectedExecutionRevision !== (projected ? forumWorker.executionRevision : thread.executionRevision)) {
        throw new StateStoreError('conflict', `Thread "${thread.threadId}" execution revision has changed`);
      }
    }
    return normalizeThreadHandback(handback, { updatedBySessionId: sessionId, nowIso });
  }

  function prepareThreadAdmissions(threads, sessionIds, nowIso, incomingId, incomingThreadId) {
    const sessions = ensureCollection('sessions');
    const changes = [];
    for (const sessionId of new Set(sessionIds.filter(Boolean))) {
      const before = sessions[sessionId];
      if (!before || before.admittedThreadId || before.taskAdmissionAmbiguous) continue;
      const records = Object.values(threads);
      const live = records.filter(thread => thread.activeSessionId === sessionId && thread.status !== 'archived');
      const prior = live.length || before.admittedThreadId === null ? live
        : records.filter(thread => thread.previousActiveSessionId === sessionId);
      const admittedThreadId = prior[0]?.threadId ?? (sessionId === incomingId ? incomingThreadId : null);
      if (!admittedThreadId && prior.length < 2) continue;
      assertCurrentAhpSchema(before, `Session "${sessionId}"`, StateStoreError);
      const after = {
        ...before, ...(prior.length > 1 ? { taskAdmissionAmbiguous: true } : { admittedThreadId }),
        ...advanceQueueAwareRevision(before, (before.revision ?? 0) + 1),
        updatedAt: nowIso, revision: (before.revision ?? 0) + 1,
      };
      changes.push({ sessionId, before, after });
    }
    return {
      apply: () => { for (const change of changes) sessions[change.sessionId] = change.after; },
      rollback: () => { for (const change of changes) sessions[change.sessionId] = change.before; },
    };
  }

  function recordVerifiedTaskAdmission(sessionId, threadId, expectedRevision) {
    assertWritable();
    assertValidId(sessionId, 'sessionId');
    assertValidId(threadId, 'threadId');
    const sessions = ensureCollection('sessions');
    const before = sessions[sessionId];
    if (!before) throw new StateStoreError('not-found', `Session not found: ${sessionId}`);
    assertCurrentAhpSchema(before, `Session "${sessionId}"`, StateStoreError);
    checkExpectedRevision(before, expectedRevision, `sessions/${sessionId}`);
    if (before.taskAdmissionAmbiguous || (before.admittedThreadId != null && before.admittedThreadId !== threadId)
      || (before.admittedThreadId === undefined && Object.values(ensureCollection('threads')).some(thread =>
        thread?.previousActiveSessionId === sessionId && thread.threadId !== threadId))) {
      throw new StateStoreError('task-switch-isolation-required', 'The original Task admission is ambiguous');
    }
    if (before.admittedThreadId === threadId) return structuredClone(before);
    const revision = (before.revision ?? 0) + 1;
    const after = { ...before, ...advanceQueueAwareRevision(before, revision), admittedThreadId: threadId,
      revision, updatedAt: currentIso() };
    sessions[sessionId] = after;
    commitMutation(() => { sessions[sessionId] = before; }, { durable: true });
    return structuredClone(after);
  }

  function upsertThread({
    threadId = null,
    title = null,
    status = undefined,
    activeSessionId = undefined,
    incrementExecutionRevision = false,
    owner = null,
    handback = undefined,
    sessionId = undefined,
    metadata = undefined,
    expectedRevision = undefined,
    expectedExecutionRevision = undefined,
  } = {}) {
    assertWritable();
    const id = assertValidId(threadId, 'threadId');
    const hasRecordRevision = Number.isSafeInteger(expectedRevision) && expectedRevision >= 0;
    if (expectedExecutionRevision !== undefined && (!Number.isSafeInteger(expectedExecutionRevision) || expectedExecutionRevision < 1)) {
      throw new StateStoreError('invalid-input', 'Invalid expectedExecutionRevision');
    }
    if (incrementExecutionRevision && !hasRecordRevision && expectedExecutionRevision === undefined) {
      throw new StateStoreError('invalid-input', 'Advancing executionRevision requires threadId and an expected revision');
    }
    const threads = ensureCollection('threads');
    const existing = Object.hasOwn(threads, id) ? threads[id] : null;
    if (expectedExecutionRevision !== undefined && (existing?.executionRevision ?? 1) !== expectedExecutionRevision) {
      throw new StateStoreError('conflict', `Thread "${id}" execution revision has changed`);
    }
    if (existing) checkExpectedRevision(existing, expectedRevision, `threads/${id}`);
    else if (expectedRevision !== undefined && expectedRevision !== 0) {
      checkExpectedRevision(null, expectedRevision, `threads/${id}`);
    }
    if (status !== undefined) assertValidEnum(status, THREAD_STATUSES, 'thread status');
    if (status === 'archived') throw new StateStoreError('invalid-input', 'Use threads.archive to archive a Thread');
    if (activeSessionId !== undefined && activeSessionId !== null) {
      if (existing?.status === 'archived' && status === undefined) {
        throw new StateStoreError('conflict', `Thread "${id}" is archived and cannot hold an execution lease`);
      }
      assertValidId(activeSessionId, 'activeSessionId');
      const session = ensureCollection('sessions')[activeSessionId];
      if (!session) throw new StateStoreError('not-found', `Session not found: ${activeSessionId}`);
      if (session.status === 'closed' || session.status === 'draining') {
        const label = session.status === 'closed' ? 'Closed' : 'Draining';
        throw new StateStoreError('conflict', `${label} session "${activeSessionId}" cannot hold a Thread execution lease`);
      }
    }
    if (existing && activeSessionId !== undefined && activeSessionId !== (existing.activeSessionId ?? null) && !hasRecordRevision) {
      throw new StateStoreError('invalid-input', 'Changing an existing Thread execution lease requires expectedRevision');
    }

    const nowIso = currentIso();
    const nextExecRev = (existing?.executionRevision ?? 1) + (incrementExecutionRevision ? 1 : 0);
    if (handback !== undefined && (incrementExecutionRevision || (activeSessionId !== undefined && activeSessionId !== existing?.activeSessionId))) {
      throw new StateStoreError('invalid-input', 'Write the handback separately from changes to the execution lease');
    }
    const normalizedHandback = handback !== undefined
      ? normalizeLeasedHandback(existing, handback, { sessionId, expectedRevision, expectedExecutionRevision, nowIso })
      : undefined;

    const base = existing || {
      threadId: id,
      title: title ? String(title).trim().slice(0, 256) : id,
      status: status || 'active',
      executionRevision: 1,
      activeSessionId: activeSessionId ?? null,
      owner: owner ? String(owner) : null,
      handback: null,
      metadata: {},
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };

    const patch = {
      threadId: id,
      ...(title !== null ? { title: String(title).trim().slice(0, 256) } : {}),
      ...(status !== undefined ? { status } : {}),
      executionRevision: nextExecRev,
      ...(activeSessionId !== undefined ? { activeSessionId: activeSessionId ?? null } : {}),
      ...(activeSessionId !== undefined && existing?.activeSessionId && activeSessionId !== existing.activeSessionId
        ? { previousActiveSessionId: existing.activeSessionId, previousActiveExecutionRevision: existing.executionRevision ?? 1 } : {}),
      ...(owner !== null ? { owner: String(owner) } : {}),
      ...(normalizedHandback !== undefined ? { handback: normalizedHandback } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    const admissions = activeSessionId === undefined ? null
      : prepareThreadAdmissions(threads, [existing?.activeSessionId, activeSessionId], nowIso, activeSessionId, id);
    threads[id] = deepMergePreservingUnknown(base, patch);
    admissions?.apply();
    commitMutation(() => {
      if (existing) threads[id] = existing;
      else delete threads[id];
      admissions?.rollback();
    });
    return structuredClone(threads[id]);
  }

  function getThread(threadId) {
    assertOpen();
    assertValidId(threadId, 'threadId');
    const threads = ensureCollection('threads');
    return Object.hasOwn(threads, threadId) ? structuredClone(threads[threadId]) : null;
  }

  function listThreads(filter = {}) {
    assertOpen();
    const threads = ensureCollection('threads');
    const out = [];
    for (const t of Object.values(threads)) {
      if (!t) continue;
      if (filter.status && t.status !== filter.status) continue;
      if (filter.owner && t.owner !== filter.owner) continue;
      if (filter.activeSessionId && t.activeSessionId !== filter.activeSessionId) continue;
      out.push(structuredClone(t));
    }
    out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return applyPagination(out, filter);
  }

  // Archiving a Thread or superseding executionRevision NEVER erases open Thread-level custody!
  function archiveThread(threadId, { reason = null, expectedRevision } = {}) {
    assertWritable();
    assertValidId(threadId, 'threadId');
    const threads = ensureCollection('threads');
    const existing = Object.hasOwn(threads, threadId) ? threads[threadId] : null;
    if (!existing) throw new StateStoreError('not-found', `Thread not found: ${threadId}`);
    if (existing.activeSessionId != null && (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1)) {
      throw new StateStoreError('invalid-input', 'Archiving a leased Thread requires expectedRevision');
    }
    checkExpectedRevision(existing, expectedRevision, `threads/${threadId}`);
    const nowIso = currentIso();
    const openClaims = listClaims({ threadId }).filter(c => c.status === 'active' || c.status === 'requires-settlement');
    const admissions = prepareThreadAdmissions(threads, [existing.activeSessionId], nowIso);
    threads[threadId] = deepMergePreservingUnknown(existing, {
      status: 'archived',
      activeSessionId: null,
      ...(existing.activeSessionId
        ? { previousActiveSessionId: existing.activeSessionId, previousActiveExecutionRevision: existing.executionRevision ?? 1 } : {}),
      archivedAt: nowIso,
      ...(reason ? { archiveReason: String(reason).slice(0, 256) } : {}),
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    admissions.apply();
    commitMutation(() => {
      threads[threadId] = existing;
      admissions.rollback();
    });
    return {
      thread: structuredClone(threads[threadId]),
      preservedClaims: openClaims,
      openClaimsCount: openClaims.length,
    };
  }

  function recordThreadHandback(threadId, handback, { sessionId, expectedRevision, expectedExecutionRevision, forumWorker } = {}) {
    assertWritable();
    assertValidId(threadId, 'threadId');
    const threads = ensureCollection('threads');
    const existing = Object.hasOwn(threads, threadId) ? threads[threadId] : null;
    if (!existing) throw new StateStoreError('not-found', `Thread not found: ${threadId}`);
    const nowIso = currentIso();
    const normalized = normalizeLeasedHandback(existing, handback, { sessionId, expectedRevision, expectedExecutionRevision, nowIso, forumWorker });
    threads[threadId] = deepMergePreservingUnknown(existing, {
      handback: normalized,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation(() => { threads[threadId] = existing; });
    return structuredClone(threads[threadId]);
  }

  // --- Central Resource Ownership & Claims (Thread Custody + Standalone Session Fallback) ---

  function upsertClaim({
    claimId = null,
    forumThreadId = null,
    threadId = null,
    sessionId = null,
    ownerKind = undefined,
    resourceKind = 'worktree',
    resourceId,
    machineId = null,
    repo = null,
    branch = null,
    path = null,
    venueId = null,
    dirtyState = 'unknown',
    status = undefined,
    owner = null,
    metadata = undefined,
  }, { forgeManagedPr = false, forgeBranch = null } = {}) {
    assertWritable();
    if (forumThreadId !== null) {
      assertValidId(forumThreadId, 'forumThreadId');
      if (resourceKind !== 'pr' || sessionId !== null || (threadId !== null && threadId !== forumThreadId)) {
        throw new StateStoreError('invalid-input', 'A Forum-owned claim must be a PR claim without a session owner');
      }
    }
    if (!forumThreadId && !threadId && !sessionId) {
      throw new StateStoreError('invalid-input', 'upsertClaim requires threadId or sessionId');
    }
    if (threadId) assertValidId(threadId, 'threadId');
    if (sessionId) assertValidId(sessionId, 'sessionId');
    assertValidEnum(resourceKind, CLAIM_RESOURCE_KINDS, 'claim resourceKind');
    const humanReadablePrId = resourceKind === 'pr' && typeof resourceId === 'string' && resourceId.length <= 128
      && /^pr:[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*#[1-9]\d*$/iu.test(resourceId);
    if (!humanReadablePrId) assertValidId(resourceId, 'resourceId');
    assertValidEnum(dirtyState, CLAIM_DIRTY_STATES, 'claim dirtyState');
    if (machineId) assertValidName(machineId, 'machineId');

    const claims = ensureCollection('claims');
    const existing = findClaimForUpsert({ claimId, threadId, sessionId, forumThreadId, resourceKind, resourceId });
    if (existing && (existing.forumThreadId || null) !== forumThreadId) {
      throw new StateStoreError('forbidden', 'Cannot overwrite a claim with a different Forum owner');
    }

    const effectiveThreadId = forumThreadId || threadId || existing?.threadId || null;
    const effectiveSessionId = sessionId || existing?.sessionId || null;
    const effectiveOwnerKind = ownerKind !== undefined
      ? (assertValidEnum(ownerKind, CLAIM_OWNER_KINDS, 'claim ownerKind'), ownerKind)
      : (effectiveThreadId ? 'thread' : (existing?.ownerKind || 'session'));
    if (existing?.forgeBranch && !forgeBranch && (
      !['active', 'requires-settlement'].includes(existing.status)
      || existing.resourceKind !== resourceKind || existing.resourceId !== resourceId
      || existing.ownerKind !== effectiveOwnerKind || existing.threadId !== effectiveThreadId || existing.sessionId !== effectiveSessionId
      || (owner !== null && owner !== existing.owner)
      || (repo !== null && repo !== existing.repo) || (branch !== null && branch !== existing.branch)
      || (machineId !== null && machineId !== existing.machineId)
      || (venueId !== null && venueId !== existing.venueId) || (path !== null && path !== existing.path)
    )) {
      throw new StateStoreError('forbidden', 'Verified worktree claim custody must be changed through the worktree lifecycle');
    }
    if (effectiveOwnerKind === 'thread' && !effectiveThreadId) {
      throw new StateStoreError('invalid-input', 'ownerKind="thread" requires a non-empty threadId');
    }
    if (effectiveOwnerKind === 'session' && effectiveThreadId) {
      throw new StateStoreError('invalid-input', 'ownerKind="session" cannot include a threadId');
    }
    if (effectiveSessionId && !effectiveThreadId) {
      const target = ensureCollection('sessions')[effectiveSessionId];
      // A pending close still needs late dirtiness reports for already-held resources.
      const updatesExistingCustody = existing?.sessionId === effectiveSessionId && !existing.threadId
        && existing.resourceKind === resourceKind && existing.resourceId === resourceId
        && ['active', 'requires-settlement'].includes(existing.status);
      if (target?.status === 'closed' || (target?.status === 'draining' && !updatesExistingCustody)) {
        throw new StateStoreError('conflict', `Session "${effectiveSessionId}" is ${target.status} and cannot hold standalone custody`);
      }
    }

    const id = existing?.claimId || claimId || `claim-${randomUUID().slice(0, 12)}`;
    if (existing) assertCompatibleAhpSchema(existing, `Claim ${id}`);
    const nowIso = currentIso();
    const computedStatus = status !== undefined
      ? (assertValidEnum(status, CLAIM_STATUSES, 'claim status'), status)
      : ((dirtyState === 'dirty' || dirtyState === 'ahead') ? 'requires-settlement' : 'active');

    const base = existing || {
      claimId: id,
      ...(forumThreadId !== null ? { forumThreadId } : {}),
      ownerKind: effectiveOwnerKind,
      threadId: effectiveThreadId,
      sessionId: effectiveSessionId,
      resourceKind,
      resourceId,
      machineId: machineId || null,
      repo: repo ? String(repo) : null,
      branch: branch ? String(branch) : null,
      path: path ? String(path) : null,
      venueId: venueId ? String(venueId) : null,
      dirtyState,
      status: computedStatus,
      owner: owner ? String(owner) : null,
      metadata: {},
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 0,
    };

    const patch = {
      ownerKind: effectiveOwnerKind,
      threadId: effectiveThreadId,
      sessionId: effectiveSessionId,
      resourceKind,
      resourceId,
      ...(forgeManagedPr ? { forgeManagedPr: true } : {}),
      ...(forgeBranch ? { forgeBranch } : {}),
      ...(machineId !== null ? { machineId } : {}),
      ...(repo !== null ? { repo: String(repo) } : {}),
      ...(branch !== null ? { branch: String(branch) } : {}),
      ...(path !== null ? { path: String(path) } : {}),
      ...(venueId !== null ? { venueId: String(venueId) } : {}),
      dirtyState,
      status: computedStatus,
      ...(owner !== null ? { owner: String(owner) } : {}),
      ...(metadata !== undefined ? { metadata: assertBoundedJson(metadata, 'metadata') } : {}),
      updatedAt: nowIso,
      revision: (existing?.revision ?? 0) + 1,
    };

    claims[id] = deepMergePreservingUnknown(base, patch);
    commitMutation(() => {
      if (existing) claims[id] = existing;
      else delete claims[id];
    });
    return structuredClone(claims[id]);
  }

  function findClaimForUpsert({ claimId, threadId, sessionId, forumThreadId, resourceKind = 'worktree', resourceId }) {
    assertOpen();
    const claims = ensureCollection('claims');
    if (claimId) {
      assertValidId(claimId, 'claimId');
      return Object.hasOwn(claims, claimId) ? structuredClone(claims[claimId]) : null;
    }
    const match = Object.values(claims).find(c => (forumThreadId ? c.forumThreadId === forumThreadId
      : threadId ? (c.threadId || c.forumThreadId) === threadId : c.sessionId === sessionId)
      && c.resourceKind === resourceKind && c.resourceId === resourceId
      && (c.status === 'active' || c.status === 'requires-settlement'));
    return match ? structuredClone(match) : null;
  }

  function getClaim(claimId) {
    assertOpen();
    assertValidId(claimId, 'claimId');
    const claims = ensureCollection('claims');
    return claims[claimId] ? structuredClone(claims[claimId]) : null;
  }

  function listClaims(filter = {}) {
    assertOpen();
    const claims = ensureCollection('claims');
    const out = [];
    for (const c of Object.values(claims)) {
      const threadId = c.threadId || c.forumThreadId;
      if (filter.threadId && threadId !== filter.threadId) continue;
      if (filter.ownerKind && (c.ownerKind || (threadId ? 'thread' : 'session')) !== filter.ownerKind) continue;
      if (filter.sessionId && c.sessionId !== filter.sessionId) continue;
      if (filter.forumThreadId && c.forumThreadId !== filter.forumThreadId) continue;
      if (filter.machineId && c.machineId !== filter.machineId) continue;
      if (filter.resourceKind && c.resourceKind !== filter.resourceKind) continue;
      if (filter.resourceId && c.resourceId !== filter.resourceId) continue;
      if (filter.status && c.status !== filter.status) continue;
      if (filter.owner && c.owner !== filter.owner) continue;
      out.push(structuredClone(c));
    }
    out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return applyPagination(out, filter);
  }

  function releaseClaim(claimId, { force = false, reason = null } = {}) {
    assertWritable();
    assertValidId(claimId, 'claimId');
    const claims = ensureCollection('claims');
    const existing = claims[claimId];
    if (!existing) throw new StateStoreError('not-found', `Claim not found: ${claimId}`);
    assertCompatibleAhpSchema(existing, `Claim ${claimId}`);
    if (existing.status === 'released' || existing.status === 'transferred') {
      return structuredClone(existing);
    }
    const needsSettlement = existing.dirtyState === 'dirty' || existing.dirtyState === 'ahead' || existing.status === 'requires-settlement';
    if (needsSettlement && !force) {
      throw new StateStoreError(
        'requires-settlement',
        `Claim "${claimId}" (${existing.resourceKind}:${existing.resourceId}) has dirtyState="${existing.dirtyState}"; reattach and settle changes before releasing (or pass force with an explicit reason)`,
      );
    }
    const nowIso = currentIso();
    claims[claimId] = deepMergePreservingUnknown(existing, {
      status: 'released',
      settledAt: nowIso,
      settlementReason: reason ? String(reason).slice(0, 512) : (force ? 'forced-release' : 'clean-release'),
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    commitMutation(() => { claims[claimId] = existing; });
    return structuredClone(claims[claimId]);
  }

  function assertWorktreeClaimDisposalCompatible(claimId) {
    assertWritable();
    assertValidId(claimId, 'claimId');
    const existing = ensureCollection('claims')[claimId];
    if (!existing || existing.resourceKind !== 'worktree') {
      throw new StateStoreError('not-found', `Worktree claim "${claimId}" not found`);
    }
    assertCompatibleAhpSchema(existing, `Claim ${claimId}`);
  }

  function recordWorktreeClaimDisposal(claimId, { disposed, dirtyState }) {
    assertWorktreeClaimDisposalCompatible(claimId);
    const claims = ensureCollection('claims');
    const existing = claims[claimId];
    if (existing.status !== 'active' && existing.status !== 'requires-settlement') return structuredClone(existing);

    const nowIso = currentIso();
    const verified = disposed === true;
    const observedState = verified ? 'clean' : assertValidEnum(dirtyState, CLAIM_DIRTY_STATES, 'claim dirtyState');
    const nextDirtyState = observedState === 'unknown' && ['dirty', 'ahead'].includes(existing.dirtyState)
      ? existing.dirtyState : observedState;
    claims[claimId] = {
      ...existing,
      dirtyState: nextDirtyState,
      status: verified ? 'released' : 'requires-settlement',
      ...(verified ? { settledAt: nowIso, settlementReason: 'verified-clean-worktree-disposed' } : {}),
      updatedAt: nowIso,
      revision: existing.revision + 1,
    };
    commitMutation(() => { claims[claimId] = existing; });
    return structuredClone(claims[claimId]);
  }

  function transferClaim(claimId, { toThreadId = null, toSessionId = null, reason = null } = {}) {
    assertWritable();
    assertValidId(claimId, 'claimId');
    if (!toThreadId && !toSessionId) {
      throw new StateStoreError('invalid-input', 'transferClaim requires toThreadId or toSessionId');
    }
    if (toThreadId) assertValidId(toThreadId, 'toThreadId');
    if (toSessionId) assertValidId(toSessionId, 'toSessionId');

    const claims = ensureCollection('claims');
    const sessions = ensureCollection('sessions');
    const threads = ensureCollection('threads');
    const existing = claims[claimId];
    if (!existing) throw new StateStoreError('not-found', `Claim not found: ${claimId}`);
    assertCompatibleAhpSchema(existing, `Claim ${claimId}`);
    if (existing.forumThreadId) {
      throw new StateStoreError('invalid-state', 'Forum PR custody cannot be transferred to a session');
    }
    if (existing.status === 'released' || existing.status === 'transferred') {
      throw new StateStoreError('conflict', `Claim "${claimId}" is already "${existing.status}" and cannot be transferred`);
    }

    const targetThread = toThreadId && Object.hasOwn(threads, toThreadId) ? threads[toThreadId] : null;
    if (toThreadId && !targetThread) {
      throw new StateStoreError('not-found', `Target thread "${toThreadId}" not found`);
    }
    const targetSession = toSessionId ? sessions[toSessionId] : null;
    if (toSessionId && !targetSession) {
      throw new StateStoreError('not-found', `Target session "${toSessionId}" not found`);
    }
    if (targetSession && (targetSession.status === 'closed' || targetSession.status === 'draining')) {
      throw new StateStoreError('conflict', `Target session "${toSessionId}" is ${targetSession.status}`);
    }

    const nowIso = currentIso();
    const nextClaimId = `claim-${randomUUID().slice(0, 12)}`;
    const nextOwnerKind = toThreadId ? 'thread' : 'session';
    const nextRecord = {
      claimId: nextClaimId,
      ownerKind: nextOwnerKind,
      threadId: toThreadId || null,
      sessionId: toSessionId || targetThread?.activeSessionId || null,
      resourceKind: existing.resourceKind,
      resourceId: existing.resourceId,
      ...(existing.forgeManagedPr === true ? { forgeManagedPr: true } : {}),
      ...(existing.forgeBranch ? { forgeBranch: existing.forgeBranch } : {}),
      machineId: existing.machineId || null,
      repo: existing.repo || null,
      branch: existing.branch || null,
      path: existing.path || null,
      venueId: existing.venueId || null,
      dirtyState: existing.dirtyState || 'unknown',
      status: existing.status,
      owner: targetThread?.owner || targetSession?.owner || existing.owner || null,
      metadata: {
        ...(existing.metadata || {}),
        transferredFromClaimId: claimId,
        ...(existing.threadId ? { transferredFromThreadId: existing.threadId } : {}),
        ...(existing.sessionId ? { transferredFromSessionId: existing.sessionId } : {}),
      },
      createdAt: nowIso,
      updatedAt: nowIso,
      revision: 1,
    };
    claims[claimId] = deepMergePreservingUnknown(existing, {
      status: 'transferred',
      ...(toThreadId ? { transferredToThreadId: toThreadId } : {}),
      ...(toSessionId ? { transferredToSessionId: toSessionId } : {}),
      transferredToClaimId: nextClaimId,
      settlementReason: reason ? String(reason).slice(0, 512) : 'transferred',
      settledAt: nowIso,
      updatedAt: nowIso,
      revision: existing.revision + 1,
    });
    claims[nextClaimId] = nextRecord;
    commitMutation(() => {
      claims[claimId] = existing;
      delete claims[nextClaimId];
    });
    return {
      previousClaim: structuredClone(claims[claimId]),
      claim: structuredClone(claims[nextClaimId]),
    };
  }

  const MAX_TERMINAL_COMMISSIONING_OPS = 256;

  function upsertCommissioningOp(record) {
    assertWritable();
    if (!record || typeof record !== 'object') throw new StateStoreError('invalid-input', 'Commissioning operation must be an object');
    const opId = assertValidId(record.operationId, 'operationId');
    const ops = ensureCollection('commissioningOps');
    const existing = ops[opId] || null;
    const nowIso = currentIso();
    const pruned = [];
    ops[opId] = deepMergePreservingUnknown(existing || { createdAt: nowIso }, {
      ...record,
      operationId: opId,
      updatedAt: nowIso,
    });
    // Enforce bounded retention for completed terminal handles while never evicting active converging ops.
    const terminalEntries = Object.values(ops)
      .filter(o => o && o.status === 'ready' && o.operationId !== opId)
      .sort((a, b) => String(a.completedAt || a.updatedAt || '').localeCompare(String(b.completedAt || b.updatedAt || '')));
    const totalTerminal = terminalEntries.length + (ops[opId].status === 'ready' ? 1 : 0);
    if (totalTerminal > MAX_TERMINAL_COMMISSIONING_OPS) {
      const toEvict = totalTerminal - MAX_TERMINAL_COMMISSIONING_OPS;
      for (let i = 0; i < toEvict && i < terminalEntries.length; i += 1) {
        const victim = terminalEntries[i];
        pruned.push(victim);
        delete ops[victim.operationId];
      }
    }
    commitMutation(() => {
      if (existing) ops[opId] = existing;
      else delete ops[opId];
      for (const victim of pruned) ops[victim.operationId] = victim;
    });
    return structuredClone(ops[opId]);
  }

  function getCommissioningOp(operationId) {
    assertOpen();
    assertValidId(operationId, 'operationId');
    const ops = ensureCollection('commissioningOps');
    return ops[operationId] ? structuredClone(ops[operationId]) : null;
  }

  function listCommissioningOps(filter = {}) {
    assertOpen();
    const ops = ensureCollection('commissioningOps');
    const out = [];
    for (const op of Object.values(ops)) {
      if (!op) continue;
      if (filter.owner && op.owner !== filter.owner) continue;
      if (filter.idempotencyKey && op.idempotencyKey !== filter.idempotencyKey) continue;
      if (filter.status && op.status !== filter.status) continue;
      out.push(structuredClone(op));
    }
    return out;
  }

  function deleteCommissioningOp(operationId) {
    assertWritable();
    assertValidId(operationId, 'operationId');
    const ops = ensureCollection('commissioningOps');
    const existing = ops[operationId] || null;
    if (!existing) return false;
    delete ops[operationId];
    commitMutation(() => { ops[operationId] = existing; });
    return true;
  }

  return {
    upsertHost,
    reportAvailableGuidance,
    acknowledgeGuidanceNotice,
    drainHostGuidance,
    getHost,
    listHosts,
    upsertVenueSource,
    getVenueSource,
    listVenueSources,
    upsertVenue,
    recordVenueRefresh,
    transitionVenueState,
    getVenue,
    listVenues,
    attachVenue,
    bindAttachmentProvider,
    confirmAttachment,
    renewAttachmentLease,
    findAttachmentForDetach,
    detachVenue,
    listAttachments,
    upsertThread,
    recordVerifiedTaskAdmission,
    getThread,
    listThreads,
    archiveThread,
    recordThreadHandback,
    upsertClaim,
    findClaimForUpsert,
    getClaim,
    listClaims,
    releaseClaim,
    recordWorktreeClaimDisposal,
    assertWorktreeClaimDisposalCompatible,
    transferClaim,
    upsertCommissioningOp,
    getCommissioningOp,
    listCommissioningOps,
    deleteCommissioningOp,
  };
}
