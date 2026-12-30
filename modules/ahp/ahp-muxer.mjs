import { isDeepStrictEqual } from 'node:util';
import { CORE_VENUE_TOOL_NAMES, classifyAttachTurnBoundary, hashJsonSchema } from './venue-tool-muxer.mjs';
import { isReservedMuxedVenuePrefix } from '../gateway/venue-projection.mjs';

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const named = (a, b) => compare(a.name, b.name);
const nativeName = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/u;
const prefixPattern = /^[a-z][a-z0-9_]{1,31}$/u;
export const isNonCoreVenueTool = name => typeof name === 'string' && nativeName.test(name)
  && !CORE_VENUE_TOOL_NAMES.includes(name);

const injectableKeywords = new Set([
  'type', 'properties', 'required', 'additionalProperties', '$schema', '$id', '$defs', 'definitions',
  '$comment', 'title', 'description', 'default', 'examples', 'deprecated', 'readOnly', 'writeOnly',
]);
const knownDialect = /^https?:\/\/json-schema\.org\/(?:draft\/(?:2020-12|2019-09)\/schema|draft-0[467]\/schema)#?$/u;

function containsReference(value) {
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([key, child]) =>
    ['$ref', '$recursiveRef', '$dynamicRef'].includes(key) || containsReference(child));
}

export function selectRoutingProperty(schema) {
  // An extra property must not affect another constraint on the whole object.
  if (!record(schema) || schema.type !== 'object'
    || Object.keys(schema).some(key => !injectableKeywords.has(key))
    || (schema.$schema !== undefined && (typeof schema.$schema !== 'string' || !knownDialect.test(schema.$schema)))
    || (schema.additionalProperties !== undefined && schema.additionalProperties !== true)
    || (schema.properties !== undefined && !record(schema.properties))
    || (schema.required !== undefined && (!Array.isArray(schema.required) || schema.required.some(key => typeof key !== 'string')))
    || containsReference(schema.properties)) return null;
  const taken = new Set([...Object.keys(schema.properties ?? {}), ...(schema.required ?? [])]);
  for (const candidate of ['venue', 'aperture_venue', 'aperture_target_venue', 'aperture_route_venue']) {
    if (!taken.has(candidate)) return candidate;
  }
  for (let n = 2; ; n++) {
    if (!taken.has(`aperture_venue_${n}`)) return `aperture_venue_${n}`;
  }
}

const encode = value => Buffer.from(value).toString('base64url');
function decode(token) {
  const value = Buffer.from(token, 'base64url').toString('utf8');
  if (!value || encode(value) !== token) throw new Error('Malformed Venue customization URI');
  return value;
}

function localRoot(uri) {
  if (typeof uri !== 'string' || /[\\\s?#]/u.test(uri)) throw new Error('Invalid customization root URI');
  const url = new URL(uri);
  if (url.protocol === 'aperture-venue:' || url.username || url.password
    || (!url.pathname.startsWith('/') && !/^[a-z][a-z0-9+.-]*:\/\//iu.test(uri))) {
    throw new Error('Invalid customization root URI');
  }
  return url;
}

const rootUri = (venueId, uri) => `aperture-venue://v-${encode(venueId)}/${encode(uri)}`;
const childName = name => typeof name === 'string' && name !== '' && name !== '.' && name !== '..'
  && !/[/\\\u0000-\u001f\u007f]/u.test(name);

function parseUri(uri) {
  const match = typeof uri === 'string' && /^aperture-venue:\/\/v-([A-Za-z0-9_-]+)\/([A-Za-z0-9_-]+)((?:\/[^/?#\\]+)*)(?:\/)?$/u.exec(uri);
  if (!match) throw new Error('Malformed Venue customization URI');
  const venueId = decode(match[1]);
  const root = decode(match[2]);
  const parts = match[3] ? match[3].slice(1).split('/').map(decodeURIComponent) : [];
  if (parts.some(part => !childName(part))) throw new Error('Malformed Venue customization URI');
  return { venueId, root, parts, directory: uri.endsWith('/') };
}

function childUri(root, parts, directory = false) {
  const url = localRoot(root);
  if (!parts.length) return root;
  url.pathname = `${url.pathname.replace(/\/$/u, '')}/${parts.map(encodeURIComponent).join('/')}${directory ? '/' : ''}`;
  return url.href;
}

function validCustomizations(customizations) {
  const ids = new Set();
  for (const customization of customizations) {
    if (!record(customization) || customization.type !== 'plugin' || typeof customization.name !== 'string' || !customization.name
      || typeof customization.id !== 'string' || !customization.id || ids.has(customization.id)
      || (customization.nonce !== undefined && typeof customization.nonce !== 'string')) {
      throw new Error('Invalid or duplicate Venue plugin declaration');
    }
    localRoot(customization.uri);
    ids.add(customization.id);
  }
  return customizations;
}

function projectCustomizations(venues) {
  return venues.flatMap(({ venueId, customizations }) => validCustomizations(customizations ?? []).map(plugin => {
    const { clientId, children, load, ...declaration } = plugin;
    return {
      ...declaration,
      id: `aperture-venue:${encode(venueId)}:${encode(plugin.id)}`,
      uri: `${rootUri(venueId, plugin.uri)}/`,
    };
  })).sort((a, b) => compare(a.id, b.id));
}

export function resolveVenueResourceUri(venueId, customizations, uri) {
  const parsed = parseUri(uri);
  if (parsed.venueId !== venueId || !customizations.some(plugin => plugin.uri === parsed.root)) {
    throw new Error('Resource URI was not published by this Venue');
  }
  return childUri(parsed.root, parsed.parts, parsed.directory);
}

const leaseAdmissionOpen = venue => (!venue.isAdmitting || venue.isAdmitting())
  && (venue.leaseExpiresAt == null || Date.parse(venue.leaseExpiresAt) > Date.now());
const admitted = venue => Boolean(venue && venue.admitting !== false && leaseAdmissionOpen(venue));

export function createCustomizationUriRouter({ getVenue } = {}) {
  const venues = new Map();
  getVenue ??= venueId => venues.get(venueId);
  async function route(method, params) {
    const { venueId, root, parts } = parseUri(params?.uri);
    const venue = getVenue(venueId);
    if (!venue || !admitted(venue)) throw new Error(`Customization Venue "${venueId}" is not attached and admitting requests`);
    const uri = resolveVenueResourceUri(venueId, venue.customizations ?? [], params.uri);
    if (typeof venue[method] !== 'function') throw new Error(`Customization Venue "${venueId}" does not support ${method}`);
    const signal = venue.controller?.signal;
    const result = await untilDetached(signal, () => venue[method]({ ...params, uri, namespacedUri: params.uri }, { signal }));
    const current = getVenue(venueId);
    if (!current || current.leaseId !== venue.leaseId || !admitted(current)
      || !current.customizations?.some(plugin => plugin.uri === root)) {
      throw new Error(`Customization Venue "${venueId}" is no longer admitting this resource`);
    }
    if (method !== 'resourceList') return result;
    const namespaceEntry = entry => {
      if (!record(entry) || !childName(entry.name)) throw new Error('Invalid Venue resource list entry');
      const childParts = [...parts, entry.name];
      const directory = entry.type === 'directory' || (typeof entry.uri === 'string' && entry.uri.endsWith('/'));
      if (entry.uri !== undefined) {
        const href = localRoot(entry.uri).href;
        const expected = new URL(childUri(root, childParts)).href;
        if (href !== expected && !(directory && href === `${expected}/`)) {
          throw new Error('Venue returned a resource URI outside the requested directory');
        }
      }
      return { ...entry, uri: `${rootUri(venueId, root)}/${childParts.map(encodeURIComponent).join('/')}${directory ? '/' : ''}` };
    };
    if (Array.isArray(result)) return result.map(namespaceEntry);
    if (!Array.isArray(result?.entries)) throw new Error('Invalid Venue resource list result');
    return { ...result, entries: result.entries.map(namespaceEntry) };
  }
  return {
    registerVenue(venue) {
      const customizations = structuredClone(validCustomizations(venue.customizations ?? []));
      venues.set(venue.venueId, { ...venue, customizations });
    },
    markDegraded(venueId) {
      const venue = venues.get(venueId);
      if (venue) venues.set(venueId, { ...venue, admitting: false });
    },
    detachVenue(venueId) { venues.delete(venueId); },
    getCustomizationState(venueId) {
      const venue = getVenue(venueId);
      return venue ? {
        status: admitted(venue) ? 'loaded' : 'degraded',
        customizations: projectCustomizations([venue]),
      } : null;
    },
    resourceList: params => route('resourceList', params),
    resourceRead: params => route('resourceRead', params),
  };
}

function untilDetached(signal, start) {
  if (!signal) return Promise.resolve().then(start);
  signal.throwIfAborted();
  let onAbort;
  const detached = new Promise((_, reject) => {
    onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
  });
  return Promise.race([detached, Promise.resolve().then(() => { signal.throwIfAborted(); return start(); })])
    .finally(() => signal.removeEventListener('abort', onAbort));
}

function buildProjection(venues, reservedToolNames) {
  const groups = new Map();
  const prefixed = new Set(reservedToolNames);
  for (const venue of venues.filter(admitted).sort((a, b) => compare(a.prefix, b.prefix))) {
    for (const tool of venue.tools ?? []) {
      if (!isNonCoreVenueTool(tool.name)) continue;
      const name = `${venue.prefix}_${tool.name}`;
      if (prefixed.has(name)) throw new Error(`Venue projection "${name}" collides with another tool; choose another prefix`);
      prefixed.add(name);
      if (!groups.has(tool.name)) groups.set(tool.name, []);
      groups.get(tool.name).push({ venue, tool, name });
    }
  }
  const tools = [], routes = new Map();
  for (const [name, cohort] of groups) {
    const { tool } = cohort[0];
    const sharedName = `venue_${name}`;
    const routingProperty = cohort.length >= 2 && !prefixed.has(sharedName)
      && new Set(cohort.map(entry => hashJsonSchema(entry.tool.inputSchema))).size === 1
      ? selectRoutingProperty(tool.inputSchema) : null;
    if (routingProperty) {
      const inputSchema = structuredClone(tool.inputSchema);
      inputSchema.properties = { ...inputSchema.properties, [routingProperty]: { type: 'string', description: 'Target Venue handle/prefix.' } };
      inputSchema.required = [...(inputSchema.required ?? []), routingProperty];
      const handles = cohort.map(entry => entry.venue.prefix);
      tools.push({ name: sharedName, inputSchema, description: `[Supported Venues: ${handles.join(', ')}] ${tool.description ?? ''}`.trimEnd() });
      routes.set(sharedName, { name, routingProperty, handles, targets: new Map(cohort.map(entry => [entry.venue.prefix, entry.venue])) });
    } else {
      for (const entry of cohort) {
        tools.push({ ...entry.tool, name: entry.name });
        routes.set(entry.name, { name, handles: [entry.venue.prefix], targets: new Map([[entry.venue.prefix, entry.venue]]) });
      }
    }
  }
  return { tools: tools.sort(named), customizations: projectCustomizations(venues.filter(admitted)), routes };
}

function routeTarget(route, args) {
  if (!route) return;
  const key = route.routingProperty;
  const handle = key ? (Object.hasOwn(args, key) ? args[key] : undefined) : route.handles[0];
  if (typeof handle === 'string') return route.targets.get(handle.trim());
}

const MAX_COMPLETED_CALLS = 256;

function validateVenues(venues, reservedToolNames) {
  const ids = new Set(), prefixes = new Set();
  const projections = new Set(reservedToolNames);
  for (const { venueId, prefix, leaseId, tools = [], customizations = [] } of venues) {
    if (typeof venueId !== 'string' || !venueId || typeof leaseId !== 'string' || !leaseId
      || typeof prefix !== 'string' || !prefixPattern.test(prefix) || isReservedMuxedVenuePrefix(prefix)
      || ids.has(venueId) || prefixes.has(prefix)) {
      throw new Error('Invalid or duplicate Venue registration');
    }
    const names = new Set();
    for (const tool of tools) {
      if (!record(tool) || typeof tool.name !== 'string' || !nativeName.test(tool.name) || names.has(tool.name)) {
        throw new Error('Invalid or duplicate native Venue tool name');
      }
      names.add(tool.name);
      if (!isNonCoreVenueTool(tool.name)) continue;
      const projection = `${prefix}_${tool.name}`;
      if (projections.has(projection)) throw new Error(`Venue projection "${projection}" collides with another tool; choose another prefix`);
      projections.add(projection);
    }
    ids.add(venueId);
    prefixes.add(prefix);
    validCustomizations(customizations);
  }
}

export function projectAhpNonCoreCatalog(venues, reservedToolNames = []) {
  validateVenues(venues, reservedToolNames);
  const { routes, ...catalog } = buildProjection(venues, reservedToolNames);
  const toolNamesByPrefix = new Map(venues.map(venue => [venue.prefix, []]));
  for (const { name } of catalog.tools) {
    for (const handle of routes.get(name).handles) toolNamesByPrefix.get(handle).push(name);
  }
  return { ...catalog, toolNamesByPrefix };
}

export async function connectAhpVenueProjection({
  hostUrl, sessionUri, clientId, AhpClient, WebSocketTransport, reservedToolNames = [],
  onError = () => {}, onUnexpectedClose = () => {}, onPublished = () => {}, onPublishError = (_, err) => onError(err),
}) {
  const transport = await WebSocketTransport.connect(hostUrl);
  const ahp = new AhpClient(transport);
  const liveClients = new Set();
  const pendingExecutions = new Map(), inFlightExecutions = new Map(), completedExecutionIds = new Map();
  let subscription, roster = [], confirmation, closing, deliberatelyClosed = false, routesReady = false, leaseTimer;
  let possibleRoutes = new Map(), currentRoutes = new Map();
  let unavailableFallbacks = new Map();
  function restoreRoutes() {
    if (closing) return;
    routesReady = true;
    for (const [id, request] of pendingExecutions) {
      if (tryExecution(request)) pendingExecutions.delete(id);
    }
  }
  let muxer;
  const createMuxer = initialPublished => createAhpNonCoreToolMuxer({
    clientId, initialPublished, onError: err => onPublishError(projection, err),
    onPublished: boundary => {
      restoreRoutes();
      onPublished(projection, boundary);
    },
    async onSnapshot(action) {
      const { promise, resolve, reject } = Promise.withResolvers();
      const { tools, customizations } = action.activeClient;
      const expected = JSON.parse(JSON.stringify({ tools, customizations }));
      confirmation = { resolve, reject, expected };
      const timer = setTimeout(() => reject(new Error('Host did not acknowledge the Venue projection')), 8000);
      timer.unref?.();
      try {
        ahp.dispatch(sessionUri, action);
        await promise;
      } finally {
        clearTimeout(timer);
        confirmation = undefined;
      }
    },
  });
  function applyRoster() {
    const aggregate = roster.filter(venue => venue.projectionClientId);
    const reserved = [...reservedToolNames, ...roster.flatMap(venue => venue.fallbackTools ?? [])];
    const connected = aggregate.map(venue => ({
      ...venue, admitting: Boolean(venue.admitting && liveClients.has(venue.projectionClientId) && leaseAdmissionOpen(venue)),
    }));
    muxer.setVenues(connected, { reservedToolNames: reserved });
    currentRoutes = buildProjection(connected, reserved).routes;
    const unavailable = connected.filter(venue => leaseAdmissionOpen(venue) && !admitted(venue));
    // Calls from an earlier catalog can use a fallback or the shared name of a disconnected Venue.
    possibleRoutes = unavailable.length
      ? buildProjection(aggregate.map(venue => ({ ...venue, admitting: true })), reserved).routes
      : currentRoutes;
    unavailableFallbacks = new Map(unavailable.flatMap(venue => (venue.tools ?? [])
      .filter(tool => isNonCoreVenueTool(tool.name)).map(tool => [`${venue.prefix}_${tool.name}`, venue])));
    clearTimeout(leaseTimer);
    const now = Date.now();
    const nextExpiry = Math.min(...aggregate.map(venue => Date.parse(venue.leaseExpiresAt)).filter(expiry => expiry > now));
    if (Number.isFinite(nextExpiry)) {
      leaseTimer = setTimeout(() => {
        if (closing) return;
        try {
          applyRoster();
          // Expired requests do not need to wait for the removal snapshot to be acknowledged.
          if (routesReady) restoreRoutes();
        } catch (err) {
          onPublishError(projection, err);
        }
      }, Math.min(nextExpiry - now, 2_147_483_647));
      leaseTimer.unref?.();
    }
  }
  function queueExecution(request) {
    if (closing || request?.kind !== 'toolClientExecution' || request.clientId !== clientId) return;
    const id = request.toolCall?.toolCallId;
    if (typeof id !== 'string' || !id || pendingExecutions.has(id)
      || inFlightExecutions.has(id) || completedExecutionIds.has(id)) return;
    if (!routesReady || !tryExecution(request)) pendingExecutions.set(id, request);
  }
  function tryExecution(request) {
    const { toolName, toolCallId, toolInput } = request.toolCall;
    let args, failure;
    try {
      const input = typeof toolInput === 'string' ? toolInput : toolInput?.inline ?? toolInput?.value ?? toolInput ?? {};
      args = typeof input === 'string' ? JSON.parse(input) : input;
      if (!record(args)) throw new Error('Expected tool arguments');
    } catch (err) {
      failure = err;
    }
    if (!failure && !muxer.hasLiveRoute(toolName, args)) {
      const candidates = [unavailableFallbacks.get(toolName), routeTarget(possibleRoutes.get(toolName), args),
        routeTarget(currentRoutes.get(toolName), args)];
      if (candidates.some(venue => venue && leaseAdmissionOpen(venue))) return false;
    }
    const call = { requestId: request.id, removed: false };
    inFlightExecutions.set(toolCallId, call);
    const execution = failure ? Promise.reject(failure) : muxer.executeToolCall({ toolName, toolCallId, arguments: args });
    void execution.catch(err => ({ success: false, error: { message: err.message }, pastTenseMessage: 'Venue tool call failed' }))
      .then(result => {
        if (closing || call.removed) return;
        ahp.dispatch(request.chat, { type: 'chat/toolCallComplete', turnId: request.turnId, toolCallId, result });
        if (completedExecutionIds.size >= MAX_COMPLETED_CALLS) completedExecutionIds.delete(completedExecutionIds.keys().next().value);
        completedExecutionIds.set(toolCallId, request.id);
      }).catch(onError).finally(() => inFlightExecutions.delete(toolCallId));
    return true;
  }
  function shutdown() {
    closing ??= Promise.resolve().then(async () => {
      clearTimeout(leaseTimer);
      pendingExecutions.clear();
      completedExecutionIds.clear();
      confirmation?.reject(new Error('Venue projection connection closed'));
      await muxer?.close();
      try { await subscription?.close?.(); } catch {}
      try { await (ahp.shutdown?.() ?? ahp.close?.()); } catch {}
      try { await transport.close?.(); } catch {}
    });
    return closing;
  }
  const projection = {
    update(next, { flush = false } = {}) {
      if (closing) throw new Error('Venue projection connection is closed');
      roster = next;
      applyRoster();
      if (flush) return muxer.flush().then(boundary => {
        restoreRoutes();
        return boundary;
      });
    },
    get closed() { return Boolean(closing); },
    close() {
      deliberatelyClosed = true;
      return shutdown();
    },
  };
  try {
    const handlers = {
      resourceList: params => { if (!muxer) throw new Error('Venue roster is not ready'); return muxer.resourceList(params); },
      resourceRead: params => { if (!muxer) throw new Error('Venue roster is not ready'); return muxer.resourceRead(params); },
    };
    if (ahp.setResourceRequestHandlers) ahp.setResourceRequestHandlers(handlers);
    else ahp.setServerRequestHandler?.((method, params) => {
      if (!Object.hasOwn(handlers, method)) throw new Error('Unsupported Venue resource operation');
      return handlers[method](params);
    });
    ahp.connect();
    await ahp.initialize({ clientId, protocolVersions: ['1.0.0'] });
    const sub = await ahp.subscribe(sessionUri);
    subscription = sub.subscription;
    const state = sub.result?.snapshot?.state;
    const activeClients = state?.activeClients ?? [];
    muxer = createMuxer(activeClients.find(active => active.clientId === clientId));
    for (const active of activeClients) liveClients.add(active.clientId);
    for (const request of state?.inputNeeded ?? []) queueExecution(request);
    void (async () => {
      for await (const event of subscription) {
        const action = event.type === 'action' && event.params?.action;
        if (action?.type === 'session/activeClientSet') {
          const id = action.activeClient?.clientId;
          if (id === clientId) {
            const expected = confirmation?.expected;
            if (expected && isDeepStrictEqual(action.activeClient.tools, expected.tools)
              && isDeepStrictEqual(action.activeClient.customizations ?? [], expected.customizations)) {
              confirmation.resolve();
            }
          } else if (id && !liveClients.has(id)) {
            liveClients.add(id);
            if (roster.some(venue => venue.projectionClientId === id)) applyRoster();
          }
        } else if (action?.type === 'session/activeClientRemoved' && liveClients.delete(action.clientId)) {
          if (roster.some(venue => venue.projectionClientId === action.clientId)) applyRoster();
        } else if (action?.type === 'session/inputNeededSet') {
          queueExecution(action.request);
        } else if (action?.type === 'session/inputNeededRemoved') {
          for (const [toolCallId, request] of pendingExecutions) {
            if (request.id === action.id) pendingExecutions.delete(toolCallId);
          }
          for (const call of inFlightExecutions.values()) {
            if (call.requestId === action.id) call.removed = true;
          }
          for (const [toolCallId, requestId] of completedExecutionIds) {
            if (requestId === action.id) completedExecutionIds.delete(toolCallId);
          }
        }
      }
    })().catch(onError).finally(async () => {
      const done = shutdown();
      if (!deliberatelyClosed) onUnexpectedClose(projection);
      await done;
    }).catch(onError);
    return projection;
  } catch (err) {
    await projection.close();
    throw err;
  }
}

export function createAhpNonCoreToolMuxer({
  debounceMs = 120, clientId = 'aperture-venue-muxer', onSnapshot = () => {}, onError = () => {}, onPublished = () => {},
  initialPublished,
} = {}) {
  let venues = new Map();
  let reserved = [];
  let timer;
  let closed = false;
  // A timed-out dispatch may have applied, even if the next catalog matches the last acknowledged one.
  let publicationUncertain = false;
  let published = {
    tools: structuredClone(initialPublished?.tools ?? []),
    customizations: structuredClone(initialPublished?.customizations ?? []),
    routes: new Map(),
  };
  let publishing = Promise.resolve();
  const router = createCustomizationUriRouter({ getVenue: id => venues.get(id) });
  function flush() {
    clearTimeout(timer);
    timer = undefined;
    const run = publishing.then(async () => {
      if (closed) return { requiresTurnBoundary: false };
      const next = buildProjection([...venues.values()], reserved);
      const boundary = classifyAttachTurnBoundary({
        previousTools: published.tools, nextTools: next.tools,
        previousCustomizations: published.customizations, nextCustomizations: next.customizations,
      });
      if (boundary.requiresTurnBoundary || publicationUncertain) {
        try {
          await onSnapshot({ type: 'session/activeClientSet', activeClient: {
            clientId, displayName: 'Aperture Venues', tools: structuredClone(next.tools), customizations: structuredClone(next.customizations),
          } }, boundary);
          publicationUncertain = false;
        } catch (err) {
          publicationUncertain = true;
          throw err;
        }
      }
      published = next;
      return boundary;
    });
    publishing = run.catch(() => {});
    return run;
  }
  function setVenues(next, { reservedToolNames = reserved } = {}) {
    if (closed) throw new Error('Venue muxer is closed');
    validateVenues(next, reservedToolNames);
    const nextVenues = new Map();
    for (const venue of next) {
      const previous = venues.get(venue.venueId);
      const sameLease = previous?.leaseId === venue.leaseId && previous.prefix === venue.prefix
        && previous.projectionClientId === venue.projectionClientId
        && admitted(previous) && admitted(venue);
      const controller = sameLease ? previous.controller : new AbortController();
      const calls = sameLease ? previous.calls : new Map();
      const completed = sameLease ? previous.completed : new Map();
      nextVenues.set(venue.venueId, {
        ...venue, tools: structuredClone(venue.tools ?? []), customizations: structuredClone(venue.customizations ?? []), controller, calls, completed,
      });
    }
    for (const [id, previous] of venues) {
      if (nextVenues.get(id)?.controller !== previous.controller) previous.controller.abort(new Error(`Venue "${previous.prefix}" detached or stopped admitting calls`));
    }
    venues = nextVenues;
    reserved = [...reservedToolNames];
    clearTimeout(timer);
    timer = setTimeout(() => {
      void flush().then(boundary => { if (!closed) onPublished(boundary); }).catch(onError);
    }, debounceMs);
    timer.unref?.();
  }
  function resolveLiveRoute(toolName, args, current) {
    const target = routeTarget(published.routes.get(toolName), args);
    const candidate = routeTarget(current.routes.get(toolName), args);
    if (target && target.controller === candidate?.controller
      && isDeepStrictEqual(published.tools.find(tool => tool.name === toolName)?.inputSchema,
        current.tools.find(tool => tool.name === toolName)?.inputSchema)) return candidate;
  }
  async function executeToolCall({ toolName, arguments: args = {}, toolCallId }) {
    const route = published.routes.get(toolName);
    if (!route) throw new Error(`Unknown or inactive Venue tool "${toolName}"`);
    if (!record(args) || typeof toolCallId !== 'string' || !toolCallId) throw new Error('Expected tool arguments and a tool call ID');
    const { name, routingProperty } = route;
    // Refuse stale shared schemas while a change to the cohort is waiting to publish.
    const current = buildProjection([...venues.values()], reserved);
    const currentRoute = current.routes.get(toolName);
    const venue = resolveLiveRoute(toolName, args, current);
    if (typeof venue?.executor !== 'function') {
      const supporting = currentRoute?.handles ?? [];
      throw new Error(`${toolName} requires an available Venue${routingProperty ? ` in "${routingProperty}"` : ''}. Supporting Venues: ${supporting.join(', ') || 'none'}; refresh the tool list if it changed.`);
    }
    const nativeArgs = structuredClone(args);
    if (routingProperty) delete nativeArgs[routingProperty];
    if (venue.completed.has(toolCallId)) return venue.completed.get(toolCallId);
    if (venue.calls.has(toolCallId)) return venue.calls.get(toolCallId);
    const signal = venue.controller.signal;
    const call = untilDetached(signal, () => {
      if (!admitted(venue)) throw new Error(`Venue "${venue.prefix}" stopped admitting calls`);
      return venue.executor({ name, arguments: nativeArgs, toolCallId }, { signal });
    });
    venue.calls.set(toolCallId, call);
    // The Venue remains the idempotency boundary across reconnects and Host restarts.
    try {
      const result = await call;
      if (venue.completed.size >= MAX_COMPLETED_CALLS) venue.completed.delete(venue.completed.keys().next().value);
      venue.completed.set(toolCallId, result);
      return result;
    } finally { venue.calls.delete(toolCallId); }
  }
  return {
    setVenues,
    registerVenue(venue) { setVenues([...venues.values()].filter(old => old.venueId !== venue.venueId).concat(venue)); },
    markDegraded(venueId) {
      if (venues.has(venueId)) setVenues([...venues.values()].map(venue => venue.venueId === venueId ? { ...venue, admitting: false } : venue));
    },
    hasLiveRoute(toolName, args) {
      return Boolean(resolveLiveRoute(toolName, args, buildProjection([...venues.values()], reserved)));
    },
    detachVenue(venueId) { if (venues.has(venueId)) setVenues([...venues.values()].filter(venue => venue.venueId !== venueId)); },
    flush, executeToolCall,
    resourceList: router.resourceList, resourceRead: router.resourceRead, getCustomizationState: router.getCustomizationState,
    close() {
      closed = true;
      clearTimeout(timer);
      for (const venue of venues.values()) venue.controller.abort(new Error('Venue muxer closed'));
      venues.clear();
      return publishing;
    },
  };
}
