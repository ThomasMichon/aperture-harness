import { randomUUID } from 'node:crypto';

// Phase 8.4: Thread-Level Custody, Durable Thread Handback, Aggressive Idle Session Retirement
// & Host `/state` Session-Logging Reclamation Gate.
// Realizes the core separation in `visions/ownership-and-topology.md`:
//   - Thread --owns--> Durable Resource (worktree, container, Codespace, branch, PR)
//   - Session --holds--> Short-lived revocable execution lease
//   - Archiving a Thread or superseding `executionRevision` NEVER erases open custody.
//   - Non-suspended idle sessions retire aggressively at a true quiet boundary once all Venues
//     are deliberately detached (never blocking on Thread custody or Search/Chronicle indexing).
//   - Intentionally `suspended` sessions remain excluded from idle retirement with saved Venue
//     `(repoKey, ref)` descriptors or preserved dirty-worktree claim IDs for seamless resume.
//   - Host `/state` is protected strictly until Session Logging accounts for the terminal
//     `(sourceGeneration, terminalPosition)` boundary via durable batch, Gateway receipt, or policy omission.

export const THREAD_STATUSES = Object.freeze(new Set(['active', 'paused', 'archived', 'done']));
export const CLAIM_OWNER_KINDS = Object.freeze(new Set(['thread', 'session']));

const MAX_HANDBACK_ITEMS = 50;
const MAX_HANDBACK_TEXT_LEN = 2000;
const LEGACY_DELIBERATE_DETACH_REASONS = new Set(['session-suspended', 'session-closed', 'upgrade-pause']);
const AUTOMATIC_DETACH_REASONS = new Set(['lease-expired', 'transport-drop', 'auto-detached']);

export function isConfirmedDeliberateDetach(attachment) {
  if (attachment?.status !== 'detached') return false;
  const reason = typeof attachment.detachReason === 'string' ? attachment.detachReason.trim().toLowerCase() : '';
  return Boolean(reason) && !AUTOMATIC_DETACH_REASONS.has(reason)
    && (attachment.detachCleanupConfirmed === true || (attachment.detachCleanupConfirmed == null && LEGACY_DELIBERATE_DETACH_REASONS.has(reason)));
}

function trimBoundedList(items, limit = MAX_HANDBACK_ITEMS) {
  if (!Array.isArray(items)) return [];
  return items
    .map(v => (typeof v === 'string' ? v.trim().slice(0, MAX_HANDBACK_TEXT_LEN) : null))
    .filter(Boolean)
    .slice(0, limit);
}

export function normalizeThreadHandback(input = {}, { updatedBySessionId = null, nowIso = new Date().toISOString() } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Thread handback must be a structured object');
  }
  return {
    summary: typeof input.summary === 'string' ? input.summary.trim().slice(0, MAX_HANDBACK_TEXT_LEN) : '',
    decisions: trimBoundedList(input.decisions),
    pendingWork: trimBoundedList(input.pendingWork),
    custodyClaimIds: trimBoundedList(input.custodyClaimIds),
    artifactRefs: trimBoundedList(input.artifactRefs),
    updatedBySessionId: updatedBySessionId ? String(updatedBySessionId) : (input.updatedBySessionId || null),
    updatedAt: nowIso,
  };
}

export function hasTerminalLogIdentity(boundary) {
  return [boundary?.sourceId, boundary?.scopeKey].every(id => typeof id === 'string' && id.length > 0 && id === id.trim());
}

/**
 * Evaluates whether a Worker Session is eligible for aggressive idle retirement at a true quiet boundary:
 * - `suspended` sessions are strictly EXCLUDED (resumable until resumed, closed, or explicit suspension TTL).
 * - `closed` sessions are already retired.
 * - Requires ALL attached Venues to be **deliberately detached** (never merely transiently reconnecting/degraded).
 * - Requires a **true quiet boundary**: AHP idle event observed AND zero queued continuation turns.
 * - NEVER blocks on open Thread-level custody (open PRs, dirty worktrees) or Search/Chronicle indexing!
 */
export function evaluateIdleSessionRetirement({
  session,
  attachments = [],
  quietBoundary = {},
  nowMs = Date.now(),
} = {}) {
  if (!session || typeof session !== 'object') {
    return { eligible: false, reason: 'missing-session' };
  }
  const status = String(session.status || '').toLowerCase();
  if (status === 'closed') {
    return { eligible: false, reason: 'already-closed' };
  }
  const suspended = status === 'suspended';
  if (suspended) {
    const ttlExpiresAtMs = session.metadata?.suspensionExpiresAt ? Date.parse(session.metadata.suspensionExpiresAt) : NaN;
    if (!Number.isFinite(ttlExpiresAtMs) || nowMs < ttlExpiresAtMs) {
      return { eligible: false, reason: 'suspended-excluded-from-idle-retirement' };
    }
  }

  // Check active or transiently disconnected Venue attachments: ONLY deliberately detached Venues permit retirement!
  const sessionAtts = (Array.isArray(attachments) ? attachments : []).filter(a => a && a.sessionId === session.sessionId);
  const nonDetached = sessionAtts.filter(a => a.status !== 'detached' && a.status !== 'failed');
  if (nonDetached.length > 0) {
    const transient = nonDetached.some(a => a.health === 'reconnecting' || a.health === 'degraded');
    return {
      eligible: false,
      reason: transient ? 'venue-transiently-disconnected-not-deliberately-detached' : 'venues-still-attached',
      blockingAttachmentIds: nonDetached.map(a => a.attachmentId),
    };
  }
  const isNewer = (a, b) => Number.isSafeInteger(a.lifecycleSequence) || Number.isSafeInteger(b.lifecycleSequence)
    ? (a.lifecycleSequence ?? 0) > (b.lifecycleSequence ?? 0)
    : typeof a.createdAt === 'string' && typeof b.createdAt === 'string' && a.createdAt > b.createdAt;
  const latestConfirmedDetach = new Map();
  for (const a of sessionAtts) {
    if (!a.venueId || !isConfirmedDeliberateDetach(a)) continue;
    const previous = latestConfirmedDetach.get(a.venueId);
    if (!previous || isNewer(a, previous)) latestConfirmedDetach.set(a.venueId, a);
  }
  const nonDeliberate = sessionAtts.filter(a => {
    if (a.status !== 'detached' || isConfirmedDeliberateDetach(a)) return false;
    const confirmed = latestConfirmedDetach.get(a.venueId);
    return !confirmed || !isNewer(confirmed, a);
  });
  if (nonDeliberate.length > 0) {
    return {
      eligible: false,
      reason: 'venue-transiently-disconnected-not-deliberately-detached',
      blockingAttachmentIds: nonDeliberate.map(a => a.attachmentId),
    };
  }

  if (suspended) return { eligible: true, reason: 'suspension-ttl-expired', closeImmediately: true };

  // Require a true quiet boundary: AHP idle event + zero queued continuation turns!
  const ahpIdle = quietBoundary?.ahpIdle === undefined ? session.metadata?.ahpIdle : quietBoundary.ahpIdle;
  const queuedTurns = Number(quietBoundary?.queuedTurns ?? session.metadata?.queuedTurns ?? 0);
  if (ahpIdle !== true) {
    return { eligible: false, reason: 'awaiting-ahp-idle-quiet-boundary' };
  }
  if (queuedTurns !== 0) {
    return { eligible: false, reason: 'queued-continuation-turns-present', queuedTurns };
  }

  return {
    eligible: true,
    reason: 'true-quiet-boundary-deliberately-detached',
    closeImmediately: true,
    blocksOnThreadCustody: false,
    blocksOnSearchOrChronicle: false,
  };
}

/**
 * Evaluates whether protected Host `/state` for a retired session may be reclaimed safely:
 * - Protects Host `/state` until Session Logging accounts for `(terminalSourceGeneration, terminalPosition)`
 *   through continuous coverage of `[0, terminalPosition)` by confirmed Gateway receipts and/or
 *   durable sanitized spool batches that survive cleanup. `accounting.coveredRanges` may supply
 *   additional verified ranges; ranges of `kind: 'durable-batch'` must also survive cleanup.
 *   Empty logs with no pending gaps and explicit policy omissions require no receipt.
 * - If retention expires during prolonged disconnect before coverage arrives, reports an explicit
 *   unrecoverable gap rather than silently dropping turns!
 */
export function evaluateHostStateReclamation({
  terminalBoundary,
  accounting = {},
  retentionExpiresAtMs = null,
  nowMs = Date.now(),
} = {}) {
  if (!terminalBoundary || typeof terminalBoundary !== 'object') {
    return { reclaimable: false, reason: 'missing-terminal-boundary', unrecoverableGap: false };
  }
  const reqGen = Number(terminalBoundary.sourceGeneration);
  const reqPos = Number(terminalBoundary.terminalPosition);
  if (!Number.isSafeInteger(reqGen) || reqGen < 1 || terminalBoundary.terminalPosition == null || !Number.isSafeInteger(reqPos) || reqPos < 0) {
    return { reclaimable: false, reason: 'invalid-terminal-boundary', unrecoverableGap: false };
  }

  // 1. Explicit policy omission
  if (accounting.policyOmitted === true) {
    return { reclaimable: true, reason: 'explicit-policy-omission', unrecoverableGap: false };
  }

  const receipt = accounting.gatewayReceipt;
  const batch = accounting.durableSanitizedBatch;
  const identified = hasTerminalLogIdentity(terminalBoundary);
  const noGaps = gaps => gaps == null || (Array.isArray(gaps) && gaps.length === 0);
  const onlySanitizationOmissions = (gaps, start = 0, end = reqPos) => noGaps(gaps) || (Array.isArray(gaps) && gaps.every(gap =>
    gap?.reason === 'records-omitted-by-sanitization' && gap.sourceGeneration === reqGen
    && Number.isSafeInteger(gap.startOffset) && Number.isSafeInteger(gap.endOffset)
    && gap.startOffset >= start && gap.endOffset <= end && gap.startOffset < gap.endOffset));
  const accountingHasNoGaps = noGaps(accounting.pendingGaps) && onlySanitizationOmissions(accounting.gaps);
  const explicitRanges = Array.isArray(accounting.coveredRanges) ? accounting.coveredRanges : [];
  if (identified && reqPos === 0 && accountingHasNoGaps
    && [receipt, batch, ...explicitRanges].every(e => noGaps(e?.gaps) && noGaps(e?.pendingGaps))) {
    return { reclaimable: true, reason: 'empty-terminal-boundary', unrecoverableGap: false };
  }

  function toRange(evidence) {
    if (!identified || !evidence || Number(evidence.sourceGeneration) !== reqGen
      || evidence.sourceId !== terminalBoundary.sourceId || evidence.scopeKey !== terminalBoundary.scopeKey
      || !noGaps(evidence.pendingGaps)
      || (evidence.startPosition != null && evidence.startOffset != null && evidence.startPosition !== evidence.startOffset)
      || (evidence.endPosition != null && evidence.endOffset != null && evidence.endPosition !== evidence.endOffset)) return null;
    const start = evidence.startPosition ?? evidence.startOffset;
    const end = evidence.endPosition ?? evidence.endOffset;
    // Sealed batches and receipts already cover byte spans omitted by sanitization.
    if (!Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(end) || end <= start
      || !onlySanitizationOmissions(evidence.gaps, start, end)) return null;
    return { start, end };
  }

  const receiptRange = toRange(receipt);
  const batchRange = batch?.survivesCleanup === true ? toRange(batch) : null;
  if (reqPos > 0 && accountingHasNoGaps && receiptRange?.start === 0 && receiptRange.end >= reqPos) {
    return {
      reclaimable: true,
      reason: 'gateway-receipt-covered',
      receiptId: accounting.gatewayReceipt.batchId || null,
      unrecoverableGap: false,
    };
  }

  if (reqPos > 0 && accountingHasNoGaps && batchRange?.start === 0 && batchRange.end >= reqPos) {
    return {
      reclaimable: true,
      reason: 'durable-sanitized-batch-covered',
      batchId: batch.batchId || null,
      unrecoverableGap: false,
    };
  }

  if (reqPos > 0 && accountingHasNoGaps) {
    const ranges = [receiptRange, batchRange, ...explicitRanges.map(r => (
      r?.verified === true && (r.kind !== 'durable-batch' || r.survivesCleanup === true) ? toRange(r) : null
    ))].filter(Boolean).sort((a, b) => a.start - b.start || b.end - a.end);
    let through = 0;
    for (const range of ranges) {
      if (range.start > through) break;
      through = Math.max(through, range.end);
      if (through >= reqPos) {
        return { reclaimable: true, reason: 'verified-ranges-covered', unrecoverableGap: false };
      }
    }
  }

  // 4. Retention expiry during prolonged disconnect -> surface explicit unrecoverable gap!
  if (Number.isFinite(retentionExpiresAtMs) && nowMs >= retentionExpiresAtMs) {
    return {
      reclaimable: true,
      reason: 'retention-expired-unrecoverable-gap',
      unrecoverableGap: true,
      gap: {
        sourceGeneration: reqGen,
        missingThroughPosition: reqPos,
        recordedAt: new Date(nowMs).toISOString(),
        detail: `Host /state retention expired before Session Logging accounted for gen=${reqGen} pos=${reqPos}`,
      },
    };
  }

  return {
    reclaimable: false,
    reason: identified ? 'awaiting-session-logging-accounting' : 'missing-terminal-log-identity',
    unrecoverableGap: false,
    requiredBoundary: { sourceGeneration: reqGen, terminalPosition: reqPos },
  };
}

/**
 * Normalizes saved Venue descriptors retained on `suspended` sessions so `sessions.resume` can:
 * - Reattach preserved dirty-worktree Venues by `claimId` / `venueId`, OR
 * - Transparently re-provision clean disposed worktree Venues from `(repoKey, ref)`.
 */
export function normalizeSuspendedVenueDescriptors(descriptors = []) {
  if (!Array.isArray(descriptors)) return [];
  const out = [];
  for (const d of descriptors) {
    if (!d || typeof d !== 'object') continue;
    const repoKey = typeof d.repoKey === 'string' && d.repoKey.trim() ? d.repoKey.trim() : null;
    const ref = typeof d.ref === 'string' && d.ref.trim() ? d.ref.trim() : (typeof d.branch === 'string' && d.branch.trim() ? d.branch.trim() : null);
    const venueId = typeof d.venueId === 'string' && d.venueId.trim() ? d.venueId.trim() : null;
    const claimId = typeof d.claimId === 'string' && d.claimId.trim() ? d.claimId.trim() : null;
    if (!repoKey && !venueId && !claimId) continue;
    const disposedClean = d.disposedClean === true || d.kind === 'reprovision-clean';
    out.push({
      ...d,
      descriptorId: d.descriptorId || `svd-${randomUUID().slice(0, 8)}`,
      kind: disposedClean ? 'reprovision-clean' : 'reattach-preserved',
      repoKey,
      ref,
      intendedUpstreamRef: typeof d.intendedUpstreamRef === 'string' ? d.intendedUpstreamRef : null,
      sourceId: typeof d.sourceId === 'string' ? d.sourceId : null,
      machineId: typeof d.machineId === 'string' ? d.machineId : null,
      prefix: typeof d.prefix === 'string' ? d.prefix : null,
      venueId,
      claimId,
      disposedClean,
    });
  }
  return out;
}
