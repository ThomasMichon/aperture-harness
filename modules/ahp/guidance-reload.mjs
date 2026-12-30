import { createHash } from 'node:crypto';
import { readFileSync, watch } from 'node:fs';

export function digestGuidanceValue(value) {
  const canonicalize = input => Array.isArray(input) ? input.map(canonicalize)
    : input && typeof input === 'object'
      ? Object.fromEntries(Object.keys(input).sort().map(key => [key, canonicalize(input[key])]))
      : input;
  return createHash('sha256').update(JSON.stringify(canonicalize(value))).digest('hex');
}

export function computeGuidanceFingerprint({ baseLayer, consumingLayers = [], knowledgeOverlay = null, loadoutDigest = null }) {
  const layer = (value, layerKind) => {
    if (!value || typeof value.id !== 'string' || !value.id || typeof value.digest !== 'string' || !value.digest) {
      throw new TypeError(`Invalid ${layerKind} guidance layer`);
    }
    return {
      layerKind, id: value.id, sourceRepoKey: value.sourceRepoKey ?? null,
      slotOrRef: value.slotOrRef ?? null, digest: value.digest,
    };
  };
  const base = layer(baseLayer, 'base-suite');
  const consuming = consumingLayers.map(value => layer(value, 'consuming-suite'));
  const knowledge = knowledgeOverlay == null ? null : layer(knowledgeOverlay, 'knowledge-overlay');
  return {
    digest: digestGuidanceValue({ schemaVersion: 1, baseLayer: base, consumingLayers: consuming, knowledgeOverlay: knowledge, loadoutDigest }),
    layers: [base, ...consuming, ...(knowledge ? [knowledge] : [])],
  };
}

export function diffGuidanceFingerprints(loaded, available, { severity = 'routine' } = {}) {
  const loadedDigest = loaded?.digest ?? null;
  const availableDigest = available?.digest ?? null;
  const stale = availableDigest !== null && loadedDigest !== availableDigest;
  const changedSources = new Set();
  if (stale) {
    const identity = layer => JSON.stringify([layer.layerKind, layer.id]);
    const prior = new Map((loaded?.layers ?? []).map((layer, index) => [identity(layer), { layer, index }]));
    for (const [index, layer] of (available?.layers ?? []).entries()) {
      const before = prior.get(identity(layer));
      if (!before || digestGuidanceValue(before.layer) !== digestGuidanceValue(layer)
        || (layer.layerKind === 'consuming-suite' && index !== before.index)) {
        if (before && before.layer.sourceRepoKey !== layer.sourceRepoKey) changedSources.add(before.layer.sourceRepoKey ?? before.layer.id);
        changedSources.add(layer.sourceRepoKey ?? layer.id);
      }
      prior.delete(identity(layer));
    }
    for (const { layer } of prior.values()) changedSources.add(layer.sourceRepoKey ?? layer.id);
    if (!changedSources.size) changedSources.add('loadout');
  }
  return { status: stale ? 'stale' : 'current', loadedDigest, availableDigest, changedSources: [...changedSources], severity: stale ? severity : 'routine' };
}

export function createStaleGuidanceTracker() {
  const sessions = new Map();
  let availableFingerprint = null;
  let severity = 'routine';
  return {
    trackSession(sessionId, loadedFingerprint, persisted = {}) {
      const prior = sessions.get(sessionId);
      const last = prior?.loadedFingerprint?.digest === loadedFingerprint?.digest ? prior : null;
      sessions.set(sessionId, {
        loadedFingerprint,
        availableFingerprint,
        lastNotifiedDigest: last?.lastNotifiedDigest ?? persisted.lastNotifiedDigest ?? null,
        lastNotifiedSeverity: last?.lastNotifiedSeverity ?? persisted.lastNotifiedSeverity ?? null,
      });
    },
    forgetSession(sessionId) { sessions.delete(sessionId); },
    clearSessions() { sessions.clear(); },
    recordAvailableGuidance(fingerprint, options = {}) {
      const next = options.severity === 'required' ? 'required' : 'routine';
      if (fingerprint?.digest !== availableFingerprint?.digest || next === 'required') severity = next;
      availableFingerprint = fingerprint;
      for (const session of sessions.values()) session.availableFingerprint = fingerprint;
    },
    getStatus(sessionId) {
      const session = sessions.get(sessionId);
      return session ? diffGuidanceFingerprints(session.loadedFingerprint, session.availableFingerprint, { severity }) : null;
    },
    consumeTurnNotice(sessionId) {
      const session = sessions.get(sessionId);
      const status = this.getStatus(sessionId);
      if (status?.status !== 'stale') return null;
      if (session.lastNotifiedDigest === status.availableDigest
        && (session.lastNotifiedSeverity === 'required' || status.severity !== 'required')) return null;
      session.lastNotifiedDigest = status.availableDigest;
      session.lastNotifiedSeverity = status.severity;
      const short = digest => digest?.slice(0, 12) ?? 'unknown';
      return {
        ...status,
        text: `[Aperture Host] Guidance update (${status.severity}): ${status.changedSources.join(', ')} (${short(status.loadedDigest)} → ${short(status.availableDigest)}). Finish the current atomic step, then call aperture_host_reload.`,
      };
    },
  };
}

export function readProjectedGuidanceFingerprint(path) {
  const provenance = JSON.parse(readFileSync(path, 'utf8'));
  if (provenance.schemaVersion !== 1 || provenance.targetKind !== 'host' || !Array.isArray(provenance.layers)) {
    throw new Error('Unsupported Host projection provenance');
  }
  return computeGuidanceFingerprint({
    baseLayer: provenance.layers.find(layer => layer.layerKind === 'base-suite'),
    consumingLayers: provenance.layers.filter(layer => layer.layerKind === 'consuming-suite'),
    knowledgeOverlay: provenance.layers.find(layer => layer.layerKind === 'knowledge-overlay'),
    loadoutDigest: provenance.loadoutDigest ?? provenance.projectionDigest,
  });
}

export function consumeRecordedGuidanceNotice(tracker, sessionId, state, hostFingerprint) {
  try {
    tracker.trackSession(sessionId, state.loadedGuidanceFingerprint ?? hostFingerprint, {
      lastNotifiedDigest: state.lastGuidanceNotifiedDigest, lastNotifiedSeverity: state.lastGuidanceNotifiedSeverity,
    });
    tracker.recordAvailableGuidance(state.availableGuidanceFingerprint, { severity: state.guidanceSeverity });
    return tracker.consumeTurnNotice(sessionId);
  } finally {
    tracker.forgetSession(sessionId);
  }
}

export function createGuidanceSourceWatcher({
  sources = [], readCurrentFingerprint, onAvailableGuidance, onError = () => {},
  watchFn = watch, pollIntervalMs = 30_000,
  schedulePoll = setInterval, cancelPoll = clearInterval,
}) {
  let stopped = false;
  let pending = false;
  let running = null;
  let previous = null;
  function refresh() {
    if (stopped) return Promise.resolve();
    pending = true;
    running ??= Promise.resolve().then(async () => {
      while (pending && !stopped) {
        pending = false;
        try {
          const value = await readCurrentFingerprint();
          const fingerprint = value?.fingerprint ?? value;
          const severity = value?.severity === 'required' ? 'required' : 'routine';
          if (!stopped && fingerprint && (fingerprint.digest !== previous?.digest
            || (severity === 'required' && previous.severity !== 'required'))) {
            await onAvailableGuidance(fingerprint, { severity });
            previous = { digest: fingerprint.digest, severity };
          }
        } catch (error) {
          if (!stopped) onError(error);
        }
      }
    }).finally(() => { running = null; if (pending && !stopped) refresh(); });
    return running;
  }
  const watchers = [];
  for (const path of sources) {
    try {
      const watcher = watchFn(path, { persistent: false }, refresh);
      watcher?.on?.('error', onError);
      watchers.push(watcher);
    } catch (error) { onError(error); }
  }
  const poll = pollIntervalMs > 0 ? schedulePoll(refresh, pollIntervalMs) : null;
  poll?.unref?.();
  return {
    refresh,
    close() {
      if (stopped) return;
      stopped = true;
      if (poll !== null) cancelPoll(poll);
      for (const watcher of watchers) watcher?.close?.();
    },
  };
}
