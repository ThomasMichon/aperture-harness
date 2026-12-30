import { isDeepStrictEqual } from 'node:util';

export const VENUE_MUX_CAPABILITY = 'venue-core-mux/1';
export const AHP_NON_CORE_MUX_CAPABILITY = 'venue-noncore-mux/1';

const isRecord = value => Boolean(value && typeof value === 'object' && !Array.isArray(value));

export function supportsVenueMuxing(host) {
  return host?.capabilities?.includes(VENUE_MUX_CAPABILITY) === true;
}

export function isReservedMuxedVenuePrefix(prefix) {
  return prefix === 'venue' || prefix === 'venue_read';
}

export function hostProviderSelector(host) {
  return host?.hostId ? { providerHostId: host.hostId } : {};
}

export function venueProjectionOptions(host) {
  return {
    ...(supportsVenueMuxing(host) && isRecord(host.metadata?.venueCoreSchemas)
      ? {
          projectionMode: 'muxed', hostCoreSchemas: host.metadata.venueCoreSchemas,
          ...(host.capabilities.includes(AHP_NON_CORE_MUX_CAPABILITY) ? { aggregateVenueProjection: true } : {}),
        }
      : {}),
    ...hostProviderSelector(host),
  };
}

export function classifyAttachTurnBoundary({
  previousTools = [], nextTools = [], previousCustomizations = [], nextCustomizations = [],
} = {}) {
  const byName = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  return { requiresTurnBoundary: !isDeepStrictEqual(previousTools.toSorted(byName), nextTools.toSorted(byName))
    || !isDeepStrictEqual(previousCustomizations, nextCustomizations) };
}

export function normalizeVenueProjection(projection) {
  if (!['muxed', 'prefixed'].includes(projection?.projectionMode)) return {};
  const patch = { projectionMode: projection.projectionMode };
  if (typeof projection.platform === 'string') patch.platform = projection.platform;
  for (const key of ['muxedTools', 'fallbackTools']) {
    if (Array.isArray(projection[key]) && projection[key].every(value => typeof value === 'string')) patch[key] = projection[key];
  }
  for (const key of ['schemaDrift', 'projectedTools', 'customizations', 'nonCoreTools']) {
    if (Array.isArray(projection[key]) && projection[key].every(isRecord)) patch[key] = projection[key];
  }
  if (typeof projection.projectionClientId === 'string') patch.projectionClientId = projection.projectionClientId;
  return structuredClone(patch);
}
