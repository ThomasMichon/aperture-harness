import assert from 'node:assert/strict';
import { EventEmitter, on } from 'node:events';
import test from 'node:test';
import { connectAhpVenueProjection, createAhpNonCoreToolMuxer, selectRoutingProperty } from '../modules/ahp/ahp-muxer.mjs';
import { createHostVenueProjectionLifecycle, runHostVenueContinuation } from '../modules/ahp/host-runtime.mjs';
import { createVenueToolExecution, disconnectVenueAttachment } from '../modules/ahp/venue-runtime.mjs';
import { CORE_VENUE_TOOL_SCHEMAS, VENUE_MUX_CAPABILITY } from '../modules/ahp/venue-tool-muxer.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';
import { AHP_NON_CORE_MUX_CAPABILITY } from '../modules/gateway/venue-projection.mjs';

const schema = { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] };
const tool = (name = 'query', inputSchema = schema) => ({ name, inputSchema, description: 'Run a query.' });
const venue = (prefix, tools = [tool()], extra = {}) => ({ venueId: `id-${prefix}`, prefix, leaseId: `lease-${prefix}`, tools, ...extra });
const plugin = { name: 'Search', id: 'search', type: 'plugin', uri: 'file:///plugins/search', nonce: 'one' };
const sortedNames = snapshot => snapshot.activeClient.tools.map(({ name }) => name);

function fixture(t) {
  const snapshots = [];
  const mux = createAhpNonCoreToolMuxer({ onSnapshot: action => snapshots.push(action) });
  t.after(() => mux.close());
  return { mux, snapshots };
}

test('attach and detach bursts debounce to one active client projection', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { mux, snapshots } = fixture(t);
  for (const prefix of ['delta', 'gamma', 'beta', 'alpha']) mux.registerVenue(venue(prefix));
  t.mock.timers.tick(100);
  mux.detachVenue('id-delta');
  mux.detachVenue('id-gamma');
  t.mock.timers.tick(119);
  await Promise.resolve();
  assert.equal(snapshots.length, 0);
  t.mock.timers.tick(1);
  await Promise.resolve();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].type, 'session/activeClientSet');
  assert.deepEqual(sortedNames(snapshots[0]), ['venue_query']);
  assert.match(snapshots[0].activeClient.tools[0].description, /^\[Supported Venues: alpha, beta\]/u);
  t.mock.timers.reset();
});

test('all Venues must share one canonical schema cohort; a singleton unfolds', async t => {
  const { mux, snapshots } = fixture(t);
  mux.registerVenue(venue('beta', [tool('query', { properties: { query: { description: 'A query.', type: 'string' } }, required: ['query'], type: 'object' })]));
  mux.registerVenue(venue('alpha'));
  await mux.flush();
  assert.deepEqual(sortedNames(snapshots.at(-1)), ['venue_query']);
  const other = { ...schema, properties: { query: { type: 'number' } } };
  mux.registerVenue(venue('gamma', [tool('query', other)]));
  mux.registerVenue(venue('delta', [tool('query', other)]));
  await mux.flush();
  assert.deepEqual(sortedNames(snapshots.at(-1)), ['alpha_query', 'beta_query', 'delta_query', 'gamma_query']);
  mux.detachVenue('id-delta');
  mux.detachVenue('id-gamma');
  mux.detachVenue('id-beta');
  await mux.flush();
  assert.deepEqual(sortedNames(snapshots.at(-1)), ['alpha_query']);
});

test('routing preserves the native arguments and refuses opaque or closed schemas', async t => {
  const { mux, snapshots } = fixture(t);
  const withVenue = { ...schema, properties: { ...schema.properties, venue: { type: 'integer' } } };
  const withTwo = { ...withVenue, properties: { ...withVenue.properties, aperture_venue: { type: 'boolean' } },
    required: ['query', 'venue', 'aperture_venue'] };
  const withRequiredOnly = { ...withVenue, required: ['query', 'aperture_venue'] };
  assert.equal(selectRoutingProperty(withVenue), 'aperture_venue');
  assert.equal(selectRoutingProperty(withRequiredOnly), 'aperture_target_venue');
  const calls = [];
  for (const prefix of ['beta', 'alpha']) mux.registerVenue(venue(prefix, [
    tool('query', withTwo), tool('closed', { ...schema, additionalProperties: false }),
    tool('opaque', { ...schema, oneOf: [schema] }),
  ], { executor: call => calls.push({ prefix, ...call }) }));
  await mux.flush();
  assert.deepEqual(sortedNames(snapshots.at(-1)), ['alpha_closed', 'alpha_opaque', 'beta_closed', 'beta_opaque', 'venue_query']);
  const folded = snapshots.at(-1).activeClient.tools.at(-1).inputSchema;
  assert.deepEqual(folded.required, [...withTwo.required, 'aperture_target_venue']);
  assert.deepEqual(folded.properties.venue, withTwo.properties.venue);
  assert.deepEqual(folded.properties.aperture_venue, withTwo.properties.aperture_venue);
  const args = Object.freeze({ query: 'x', venue: 5, aperture_venue: false, aperture_target_venue: 'beta' });
  await mux.executeToolCall({ toolName: 'venue_query', arguments: args, toolCallId: 'call-1' });
  await mux.executeToolCall({ toolName: 'alpha_closed', arguments: { query: 'y' }, toolCallId: 'call-2' });
  assert.deepEqual(calls, [
    { prefix: 'beta', name: 'query', arguments: { query: 'x', venue: 5, aperture_venue: false }, toolCallId: 'call-1' },
    { prefix: 'alpha', name: 'closed', arguments: { query: 'y' }, toolCallId: 'call-2' },
  ]);
  await assert.rejects(mux.executeToolCall({
    toolName: 'venue_query', arguments: { ...args, aperture_target_venue: 'gamma' }, toolCallId: 'call-3',
  }), /Supporting Venues: alpha, beta/u);
});

test('static core names stay out of the non-core catalog; ambiguous fallbacks are refused', async t => {
  const { mux, snapshots } = fixture(t);
  mux.registerVenue(venue('alpha', [tool('view'), tool('read_bash'), tool('beta_query')]));
  assert.throws(() => mux.registerVenue(venue('alpha_beta')), /collides/u);
  mux.registerVenue(venue('beta', [tool('view'), tool('read_bash'), tool()]));
  mux.registerVenue(venue('gamma'));
  await mux.flush();
  assert.deepEqual(sortedNames(snapshots.at(-1)), ['alpha_beta_query', 'venue_query']);
  assert.throws(() => mux.registerVenue(venue('venue_read', [tool('bash')])), /Invalid or duplicate/u);
});

test('the same in-flight call is joined, and detaching one Venue cancels only its calls', async t => {
  const { mux } = fixture(t);
  const release = Promise.withResolvers();
  const started = Promise.withResolvers();
  let invocations = 0, betaInvocations = 0;
  mux.registerVenue(venue('alpha', [tool()], {
    executor: (_, { signal }) => {
      invocations++;
      started.resolve(signal);
      return release.promise;
    },
  }));
  mux.registerVenue(venue('beta', [tool()], { executor: () => { betaInvocations++; return release.promise; } }));
  await mux.flush();
  const call = (venue, id) => mux.executeToolCall({ toolName: 'venue_query', arguments: { venue, query: 'x' }, toolCallId: id });
  const a = call('alpha', 'a');
  const retry = call('alpha', 'a');
  const beta = call('beta', 'b');
  const signal = await started.promise;
  mux.detachVenue('id-alpha');
  assert.equal(signal.aborted, true);
  await Promise.all([assert.rejects(a, /detached/u), assert.rejects(retry, /detached/u)]);
  release.resolve('done');
  assert.equal(await beta, 'done');
  await mux.flush();
  assert.equal(await mux.executeToolCall({ toolName: 'beta_query', arguments: { query: 'x' }, toolCallId: 'b' }), 'done');
  assert.equal(invocations, 1);
  assert.equal(betaInvocations, 1);
});

test('Gateway batches projection refresh and fences tool and resource calls by the attached client and lease', async () => {
  const store = createGatewayStateStore();
  const actor = { principal: 'operator@example.org', machineId: 'host-node' };
  const hostId = 'test-host', sessionId = 'test-session';
  const requests = [];
  const openedRoutes = [];
  let replacement = false, changePinBeforeSend = null;
  const api = createControlPlane({
    stateStore: store,
    listLiveProviders: ({ service }) => [{
      registrationId: service === 'ahp-host-control' ? 'host-route' : 'venue-route', generation: 1,
    }],
    openHubStream: async ({ registrationId, service }) => {
      let receive;
      const selected = registrationId ?? (replacement && service === 'venue' ? 'replacement-route' : `${service}-route`);
      openedRoutes.push({ service, registrationId, selected });
      changePinBeforeSend?.();
      return { ok: true, providerRegistrationId: selected, stream: {
        onData: cb => { receive = cb; }, onClose() {}, end() {},
        write(bytes) {
          const req = JSON.parse(bytes.toString());
          requests.push(req);
          const result = req.op === 'venue.attach'
            ? {
              projectionMode: 'muxed', projectionClientId: `live-${req.venueId}`, customizations: [plugin],
              nonCoreTools: [tool()], projectedTools: [], fallbackTools: [],
            }
            : { result: req.op === 'venue.readCustomizationResource' ? { data: req.venueId } : req.arguments };
          queueMicrotask(() => receive(Buffer.from(`${JSON.stringify({ ok: true, ...result })}\n`)));
        },
      } };
    },
  });
  const rpc = (op, params = {}) => api.dispatch({ op, params: { sessionId, hostId, ...params } }, actor);
  try {
    store.upsertHost({
      hostId, machineId: actor.machineId, service: 'ahp-host', owner: actor.principal,
      capabilities: [VENUE_MUX_CAPABILITY, AHP_NON_CORE_MUX_CAPABILITY],
      metadata: { venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS, controlService: 'ahp-host-control' },
    });
    store.upsertSession({ sessionId, machineId: actor.machineId, provider: 'ahp', status: 'active', owner: actor.principal, metadata: { hostId } });
    for (const id of ['alpha', 'beta']) store.upsertVenue({
      venueId: id, prefix: id, machineId: actor.machineId, workspace: '/workspace', owner: actor.principal,
    });
    const attached = await rpc('venues.attach', { venueIds: ['alpha', 'beta'] });
    assert.equal(attached.ok, true, attached.message);
    assert.equal(attached.result.requiresTurnBoundary, true);
    assert.equal(requests.filter(req => req.op === 'session.refreshVenueProjection').length, 1);
    assert.equal(requests.filter(req => req.aggregateVenueProjection === true).length, 2);
    assert.equal((await rpc('venues.attach', { venueIds: ['alpha', 'beta'] })).result.requiresTurnBoundary, false);
    const { result: roster } = await rpc('venues.muxRoster', { includeProjection: true });
    const alpha = roster.find(entry => entry.prefix === 'alpha');
    const beta = roster.find(entry => entry.prefix === 'beta');
    const route = ({ attachmentId, leaseId, projectionClientId }) => ({ attachmentId, leaseId, projectionClientId });
    const call = { ...route(alpha), nonCore: true, name: 'query', arguments: { venue: 'native-value' }, toolCallId: 'id' };
    replacement = true;
    openedRoutes.length = 0;
    assert.deepEqual((await rpc('venues.executeMuxed', call)).result, call.arguments);
    assert.equal((await rpc('venues.executeMuxed', { ...call, projectionClientId: 'stale-client' })).code, 'conflict');
    const uri = `aperture-venue://v-${Buffer.from(alpha.venueId).toString('base64url')}/${Buffer.from(plugin.uri).toString('base64url')}`;
    const resource = { method: 'resourceRead', params: { namespacedUri: uri } };
    assert.deepEqual((await rpc('venues.readCustomizationResource', { ...route(alpha), ...resource })).result, { data: 'alpha' });
    assert.equal((await rpc('venues.readCustomizationResource', { ...route(beta), ...resource })).code, 'forbidden');
    assert.equal(requests.filter(req => req.op === 'venue.readCustomizationResource').length, 1);
    assert.deepEqual(openedRoutes, Array(2).fill({ service: 'venue', registrationId: 'venue-route', selected: 'venue-route' }));
    const readAttachment = store.findAttachmentForDetach;
    let pinChanged = false;
    changePinBeforeSend = () => { pinChanged = true; };
    store.findAttachmentForDetach = (...args) => {
      const att = readAttachment(...args);
      return pinChanged && att?.attachmentId === alpha.attachmentId
        ? { ...att, providerTarget: { ...att.providerTarget, registrationId: 'replacement-route' } }
        : att;
    };
    const count = requests.length;
    try {
      const changed = await rpc('venues.executeMuxed', { ...call, toolCallId: 'changed-route' });
      assert.equal(changed.code, 'conflict');
      assert.equal(requests.length, count);
    } finally {
      changePinBeforeSend = null;
      store.findAttachmentForDetach = readAttachment;
    }
    const renew = projection => rpc('venues.renew', { attachmentId: alpha.attachmentId, leaseId: alpha.leaseId,
      projection: { projectionMode: 'muxed', ...projection } });
    for (const [projection, message] of [
      [{ nonCoreTools: [tool(), tool()] }, /duplicate native Venue tool/u],
      [{ customizations: [{ ...plugin, id: '' }] }, /Invalid or duplicate Venue plugin/u],
    ]) {
      const rejected = await renew(projection);
      assert.equal(rejected.code, 'venue-projection-conflict');
      assert.match(rejected.message, message);
      assert.deepEqual((await rpc('venues.muxRoster', { includeProjection: true })).result, roster);
    }
    const renewed = await renew({ customizations: [{ ...plugin, nonce: 'updated' }] });
    assert.equal(renewed.ok, true, renewed.message);
    assert.equal(renewed.result.projectionClientId, alpha.projectionClientId);
    assert.equal(renewed.result.customizations[0].nonce, 'updated');
    store.detachVenue({ attachmentId: alpha.attachmentId, cleanupConfirmed: true });
    assert.equal((await rpc('venues.readCustomizationResource', { ...route(alpha), ...resource })).code, 'conflict');
  } finally { store.close(); }
});

for (const op of ['venues.attach', 'venues.provision', 'sessions.resume']) {
  for (const cleanupConfirmed of [true, false]) {
    test(`${op} compensates catalog rejection with ${cleanupConfirmed ? 'confirmed' : 'unconfirmed'} cleanup`, async () => {
      const store = createGatewayStateStore();
      const actor = { principal: 'operator@example.org', machineId: 'host-node' };
      const sessionId = 'test-session', hostId = 'test-host', venueId = 'candidate';
      const original = 'venue-original', replacement = 'venue-replacement';
      const requests = [];
      let liveRegistration = original;
      const api = createControlPlane({
        stateStore: store,
        listLiveProviders: ({ service }) => [{
          registrationId: service === 'venue' ? liveRegistration : `${service}-registration`,
          ...(service === 'venue' ? { metadata: { venueId } } : {}),
        }],
        async openHubStream({ service, registrationId, providerVenueId }) {
          const selected = registrationId ?? (service === 'venue' ? liveRegistration : `${service}-registration`);
          let receive;
          return {
            ok: true, providerRegistrationId: selected, providerVenueId: service === 'venue' ? venueId : null,
            stream: {
              onData: cb => { receive = cb; }, onClose() {}, end() {},
              write(bytes) {
                const request = JSON.parse(bytes.toString());
                requests.push({ ...request, registrationId, providerVenueId });
                let reply = { ok: true };
                if (request.op === 'venue.provision') {
                  reply = { ok: true, venueId, prefix: request.prefix, service: 'venue' };
                } else if (request.op === 'venue.attach') {
                  liveRegistration = replacement;
                  reply = {
                    ok: true, providerRegistrationId: replacement,
                    projectionMode: 'muxed', projectionClientId: 'candidate-client',
                    nonCoreTools: [tool('query')], projectedTools: [], fallbackTools: [],
                  };
                } else if (request.op === 'venue.detach') {
                  assert.equal(store.getVenue(venueId).lease.leaseId, request.leaseId);
                  assert.equal(store.listAttachments({ venueId })[0].status, 'pending');
                  reply = { ok: cleanupConfirmed };
                }
                queueMicrotask(() => receive(Buffer.from(`${JSON.stringify(reply)}\n`)));
              },
            },
          };
        },
      });
      const rpc = (operation, params = {}) => api.dispatch({ op: operation, params: { sessionId, ...params } }, actor);
      try {
        store.upsertHost({
          hostId, machineId: actor.machineId, service: 'ahp-host', owner: actor.principal, status: 'online',
          capabilities: [VENUE_MUX_CAPABILITY, AHP_NON_CORE_MUX_CAPABILITY],
          metadata: { venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS, controlService: 'ahp-host-control' },
        });
        store.upsertSession({ sessionId, machineId: actor.machineId, provider: 'ahp', status: 'active',
          owner: actor.principal, metadata: { hostId } });
        store.upsertVenue({ venueId: 'existing', prefix: 'team', machineId: actor.machineId, owner: actor.principal });
        const existing = store.attachVenue({ sessionId, hostId, venueId: 'existing', owner: actor.principal });
        store.confirmAttachment(existing.attachmentId, {
          projectionMode: 'muxed', projectionClientId: 'existing-client', nonCoreTools: [tool('tools_query')], projectedTools: [],
        });
        if (op === 'venues.provision') {
          store.upsertVenueSource({ sourceId: 'test-source', kind: 'static-dir', machineId: actor.machineId,
            path: '/workspace', defaultPrefix: 'team_tools', owner: actor.principal });
        } else {
          store.upsertVenue({ venueId, prefix: 'team_tools', machineId: actor.machineId,
            owner: actor.principal, metadata: { service: 'venue', standaloneProvider: true } });
          if (op === 'sessions.resume') {
            store.upsertSession({ sessionId, machineId: actor.machineId, owner: actor.principal, status: 'suspended',
              metadata: { hostId, suspendedVenueIds: [venueId] } });
          }
        }
        const params = op === 'venues.provision' ? { sourceId: 'test-source', prefix: 'team_tools' }
          : op === 'venues.attach' ? { venueIds: [venueId] } : {};
        const result = await rpc(op, params);
        const failure = op === 'sessions.resume' ? result.result?.reattachErrors?.[0]
          : op === 'venues.attach' ? result.result?.attachments?.[0] : result;
        const venueRequests = requests.filter(req => ['venue.attach', 'venue.detach'].includes(req.op));
        assert.deepEqual(venueRequests.map(req => [req.op, req.registrationId, req.providerVenueId]), [
          ['venue.attach', original, venueId], ['venue.detach', original, venueId],
        ], JSON.stringify(result));
        assert.equal(failure?.code, cleanupConfirmed ? 'venue-projection-conflict' : 'venue-attach-uncertain');
        assert.match(failure.message ?? failure.error, /team_tools_query.*collides/u);
        if (op === 'venues.attach') assert.equal(result.result.requiresTurnBoundary, !cleanupConfirmed);
        const leaseId = venueRequests[0].leaseId;
        assert.equal(venueRequests[1].leaseId, leaseId);
        const [reservation] = store.listAttachments({ venueId });
        assert.equal(reservation.status, cleanupConfirmed ? 'detached' : 'pending');
        assert.equal(store.getVenue(venueId).state, cleanupConfirmed ? 'available' : 'draining');
        assert.equal(store.getVenue(venueId).lease?.leaseId, cleanupConfirmed ? undefined : leaseId);
        const corrected = await rpc('venues.attach', { venueId, prefix: 'corrected' });
        if (cleanupConfirmed) {
          assert.equal(corrected.result?.status, 'attached', JSON.stringify(corrected));
          assert.notEqual(corrected.result.leaseId, leaseId);
          assert.equal(requests.filter(req => req.op === 'venue.attach').at(-1).registrationId, replacement);
        } else {
          assert.equal(corrected.code, 'conflict');
          assert.equal(requests.filter(req => req.op === 'venue.attach').length, 1);
        }
      } finally { store.close(); }
    });
  }
}

test('identical customizations have isolated resource trees and rehydrate with the same or updated nonce', async t => {
  const { mux, snapshots } = fixture(t);
  const requested = [];
  for (const prefix of ['alpha', 'beta']) mux.registerVenue(venue(prefix, [], {
    customizations: [plugin],
    resourceList({ uri }) {
      requested.push([prefix, uri]);
      return { entries: [{ name: 'SKILL.md', type: 'file', uri: `${uri}/SKILL.md` }] };
    },
    resourceRead({ uri }) {
      requested.push([prefix, uri]);
      return { encoding: 'utf-8', data: prefix };
    },
  }));
  await mux.flush();
  const alpha = mux.getCustomizationState('id-alpha').customizations[0];
  const beta = mux.getCustomizationState('id-beta').customizations[0];
  assert.notEqual(alpha.id, beta.id);
  assert.notEqual(alpha.uri, beta.uri);
  assert.equal(snapshots.at(-1).activeClient.customizations.length, 2);
  const { entries: [child] } = await mux.resourceList({ uri: alpha.uri });
  assert.match(child.uri, /^aperture-venue:\/\//u);
  assert.equal((await mux.resourceRead({ uri: child.uri })).data, 'alpha');
  assert.equal((await mux.resourceRead({ uri: new URL('SKILL.md', beta.uri).href })).data, 'beta');
  assert.deepEqual(requested, [
    ['alpha', plugin.uri], ['alpha', `${plugin.uri}/SKILL.md`], ['beta', `${plugin.uri}/SKILL.md`],
  ]);
  for (const uri of ['file:///elsewhere', `${alpha.uri}%2e%2e/secret`, `${alpha.uri}%2fother`, `${alpha.uri}?cross=beta`,
    alpha.uri.replace(/\/\/[^/]+/u, '//v-dW5rbm93bg'), new URL('../dW5rbm93bg', alpha.uri).href]) {
    await assert.rejects(mux.resourceRead({ uri }));
  }
  mux.markDegraded('id-alpha');
  assert.equal(mux.getCustomizationState('id-alpha').status, 'degraded');
  await assert.rejects(mux.resourceRead({ uri: alpha.uri }), /not attached/u);
  for (const nonce of ['one', 'two']) {
    mux.registerVenue(venue('alpha', [], {
      customizations: [{ ...plugin, nonce }],
      resourceList: () => ({ entries: [{ name: 'SKILL.md', uri: beta.uri }] }),
      resourceRead: () => ({ encoding: 'utf-8', data: 'reconnected' }),
    }));
    await mux.flush();
    assert.equal(mux.getCustomizationState('id-alpha').status, 'loaded');
    assert.equal(mux.getCustomizationState('id-alpha').customizations[0].nonce, nonce);
    assert.equal((await mux.resourceRead({ uri: alpha.uri })).data, 'reconnected');
    await assert.rejects(mux.resourceList({ uri: alpha.uri }), /Invalid customization root URI|outside/u);
  }
});

test('classifies just one boundary for a shared tool or new customization and none for unchanged definitions', async t => {
  const { mux, snapshots } = fixture(t);
  mux.setVenues([venue('alpha'), venue('beta')]);
  assert.equal((await mux.flush()).requiresTurnBoundary, true);
  mux.registerVenue(venue('gamma', [tool('view')]));
  assert.equal((await mux.flush()).requiresTurnBoundary, false);
  mux.registerVenue(venue('gamma', [tool('view')], { customizations: [plugin] }));
  assert.equal((await mux.flush()).requiresTurnBoundary, true);
  assert.equal((await mux.flush()).requiresTurnBoundary, false);
  assert.equal(snapshots.length, 2);
});

test('a namespaced directory URI is the base for its own list and relative child reads', async t => {
  const { mux } = fixture(t);
  const reads = [];
  mux.registerVenue(venue('alpha', [], {
    customizations: [plugin],
    resourceList({ uri }) {
      if (uri === plugin.uri) return { entries: [
        { name: 'skills', type: 'directory' },
        { name: 'guides', uri: `${plugin.uri}/guides/` },
      ] };
      assert.equal(uri, `${plugin.uri}/skills/`);
      return { entries: [{ name: 'SKILL.md', type: 'file', uri: `${uri}SKILL.md` }] };
    },
    resourceRead({ uri }) { reads.push(uri); return { data: 'instructions' }; },
  }));
  const root = mux.getCustomizationState('id-alpha').customizations[0].uri;
  const { entries: [skills, guides] } = await mux.resourceList({ uri: root });
  assert.ok(skills.uri.endsWith('/skills/'));
  assert.ok(guides.uri.endsWith('/guides/'));
  const { entries: [skill] } = await mux.resourceList({ uri: skills.uri });
  const relative = new URL('SKILL.md', skills.uri).href;
  assert.equal(skill.uri, relative);
  await mux.resourceRead({ uri: relative });
  assert.deepEqual(reads, [`${plugin.uri}/skills/SKILL.md`]);
});

test('the Host reconnects with the same client ID, replays a pending call, and cancels recovery on close', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const clients = [], snapshots = [], completions = [], errors = [];
  const calls = new Map();
  let submissions = 0, executions = 0;
  const started = Promise.withResolvers(), finished = Promise.withResolvers();
  const nextTick = () => new Promise(resolve => setImmediate(resolve));
  const roster = [venue('alpha', [tool()], {
    projectionClientId: 'live-alpha', admitting: true, customizations: [plugin],
    resourceRead: ({ uri }) => ({ data: uri, encoding: 'utf-8' }),
    executor(call) {
      submissions++;
      if (!calls.has(call.toolCallId)) {
        executions++;
        started.resolve(call);
        calls.set(call.toolCallId, finished.promise);
      }
      return calls.get(call.toolCallId);
    },
  })];
  let attempts = 0, drops = 0;
  let pending;
  class Client {
    events = new EventEmitter();
    constructor() { clients.push(this); }
    connect() {}
    initialize({ clientId }) { this.clientId = clientId; }
    setResourceRequestHandlers(handlers) { this.handlers = handlers; }
    emit(action) { this.events.emit('action', { type: 'action', params: { action } }); }
    subscribe() {
      const incoming = on(this.events, 'action', { close: ['end'] });
      return {
        subscription: { async *[Symbol.asyncIterator]() { for await (const [event] of incoming) yield event; }, close: () => incoming.return() },
        result: { snapshot: { state: { activeClients: [{ clientId: 'live-alpha' }],
          inputNeeded: this === clients[1] ? [pending, pending, {
            ...pending, clientId: 'different-client', toolCall: { ...pending.toolCall, toolCallId: 'foreign-call' },
          }] : [],
        } } },
      };
    }
    dispatch(_uri, action) {
      if (action.type === 'chat/toolCallComplete') { completions.push(action); return; }
      snapshots.push(action);
      if (this === clients[1]) {
        assert.equal(submissions, 1, 'replay waits for the restored catalog');
        this.emit({ type: 'session/inputNeededSet', request: pending });
      }
      this.emit(action);
    }
    shutdown() {}
  }
  const lifecycle = createHostVenueProjectionLifecycle({
    canRefresh: () => true,
    readRoster: () => roster,
    onError: (_id, err) => errors.push(err.message),
    connectProjection: (id, callbacks) => connectAhpVenueProjection({
      hostUrl: 'in-process', sessionUri: `ahp-session:/${id}`, AhpClient: Client,
      WebSocketTransport: { connect() {
        if (++attempts === 2) throw new Error('transport not ready');
        return { close() {} };
      } },
      ...callbacks,
      onUnexpectedClose(projection) { drops++; callbacks.onUnexpectedClose(projection); },
    }),
  });
  try {
    await lifecycle.refresh('unit', { flush: true });
    pending = {
      id: 'tool-input', kind: 'toolClientExecution', clientId: clients[0].clientId,
      chat: 'ahp-chat:/unit/default', turnId: 'turn',
      toolCall: { toolCallId: 'pending-call', toolName: 'alpha_query', toolInput: '{"query":"result"}' },
    };
    clients[0].emit({ type: 'session/inputNeededSet', request: pending });
    assert.deepEqual(await started.promise, { name: 'query', arguments: { query: 'result' }, toolCallId: 'pending-call' });
    clients[0].events.emit('end');
    await nextTick();
    assert.equal(drops, 1);
    t.mock.timers.tick(249);
    await nextTick();
    assert.equal(attempts, 1);
    t.mock.timers.tick(1);
    await nextTick();
    assert.deepEqual(errors, ['transport not ready']);
    t.mock.timers.tick(499);
    await nextTick();
    assert.equal(attempts, 2);
    t.mock.timers.tick(1);
    await nextTick();
    assert.equal(snapshots.length, 2);
    assert.equal(clients[1].clientId, clients[0].clientId);
    assert.deepEqual(sortedNames(snapshots[1]), ['alpha_query']);
    const [{ uri }] = snapshots[1].activeClient.customizations;
    assert.equal((await clients[1].handlers.resourceRead({ uri })).data, plugin.uri);
    clients[1].emit({ type: 'session/inputNeededSet', request: pending });
    finished.resolve({ success: true, content: [{ type: 'text', text: 'result' }] });
    await nextTick();
    assert.equal(executions, 1);
    assert.equal(submissions, 2, 'one original submission and one retry with the same call ID');
    assert.deepEqual(completions, [{
      type: 'chat/toolCallComplete', turnId: 'turn', toolCallId: 'pending-call',
      result: { success: true, content: [{ type: 'text', text: 'result' }] },
    }]);

    await lifecycle.close('unit');
    await nextTick();
    assert.equal(drops, 1);
    await lifecycle.refresh('pending', { flush: true });
    assert.notEqual(clients[2].clientId, clients[1].clientId);
    clients[2].events.emit('error', new Error('subscription lost'));
    await nextTick();
    assert.equal(drops, 2);
    await lifecycle.close('pending');
    t.mock.timers.tick(8000);
    await nextTick();
    assert.equal(attempts, 4);
  } finally { await lifecycle.closeAll(); }
});

const nextEventLoop = () => new Promise(resolve => setImmediate(resolve));
const projectionRoster = (tools = [tool()], nonce = 'one') => [venue('alpha', tools, {
  projectionClientId: 'live-alpha', admitting: true, customizations: [{ ...plugin, nonce }],
})];

function projectionPeer(onDispatch = () => {}, state = { activeClients: [{ clientId: 'live-alpha' }] }) {
  const events = new EventEmitter(), sent = [];
  const echo = action => events.emit('action', { type: 'action', params: { action } });
  class Client {
    connect() {}
    initialize() {}
    subscribe() {
      const incoming = on(events, 'action', { close: ['end'] });
      return {
        subscription: { async *[Symbol.asyncIterator]() { for await (const [event] of incoming) yield event; }, close: () => incoming.return() },
        result: { snapshot: { state } },
      };
    }
    dispatch(_uri, action) { sent.push(action); onDispatch(action, sent.length); }
    shutdown() {}
  }
  return {
    sent, echo, disconnect: () => events.emit('end'),
    connect: callbacks => connectAhpVenueProjection({
      hostUrl: 'in-process', sessionUri: 'ahp-session:/unit', clientId: 'aggregate',
      AhpClient: Client, WebSocketTransport: { connect: () => ({ close() {} }) }, ...callbacks,
    }),
  };
}

const executionRequest = (id, name = 'alpha_query', args = { query: id }) => ({
  id: `input-${id}`, kind: 'toolClientExecution', clientId: 'aggregate',
  chat: 'ahp-chat:/unit/default', turnId: 'turn',
  toolCall: { toolCallId: id, toolName: name, toolInput: JSON.stringify(args) },
});

test('a reconnect clears the aggregate catalog retained by the Host when no Venue admits calls', async () => {
  const old = { clientId: 'aggregate', tools: [tool('alpha_query')], customizations: [plugin] };
  const peer = projectionPeer(action => peer.echo(action), { activeClients: [old] });
  const connection = await peer.connect({});
  try {
    assert.equal((await connection.update(projectionRoster(), { flush: true })).requiresTurnBoundary, true);
    assert.equal(peer.sent.length, 1);
    assert.deepEqual(peer.sent[0].activeClient.tools, []);
    assert.deepEqual(peer.sent[0].activeClient.customizations, []);
  } finally { await connection.close(); }
});

test('Host recovery connects with an empty roster and clears a retained catalog only once', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let roster = projectionRoster(), retained;
  const peers = [];
  const lifecycle = createHostVenueProjectionLifecycle({
    canRefresh: () => true,
    readRoster: () => roster,
    onError: (_id, err) => assert.fail(err),
    connectProjection(id, callbacks) {
      const peer = projectionPeer(action => {
        retained = action.activeClient;
        peer.echo(action);
      }, { activeClients: [{ clientId: 'live-alpha' }, ...(retained ? [retained] : [])] });
      peers.push(peer);
      return peer.connect(callbacks);
    },
  });
  try {
    assert.equal((await lifecycle.refresh('unit', { flush: true })).requiresTurnBoundary, true);
    assert.deepEqual(retained.tools.map(tool => tool.name), ['alpha_query']);
    assert.equal(retained.customizations.length, 1);
    peers[0].disconnect();
    roster = [];
    await nextEventLoop();
    t.mock.timers.tick(250);
    await nextEventLoop();
    assert.equal(peers.length, 2);
    assert.equal(peers[1].sent.length, 1);
    assert.deepEqual(retained.tools, []);
    assert.deepEqual(retained.customizations, []);

    await lifecycle.close('unit');
    assert.equal((await lifecycle.refresh('unit', { flush: true })).requiresTurnBoundary, false);
    assert.equal(peers.length, 3);
    assert.deepEqual(peers[2].sent, []);
  } finally { await lifecycle.closeAll(); }
});

test('Venue subscription loss fences new and returning custom calls before signalling cancellation', async () => {
  const attachment = { admitting: true, projectionAbort: new AbortController() };
  const started = Promise.withResolvers(), finished = Promise.withResolvers();
  const completed = new Map();
  const execute = createVenueToolExecution({
    sessionId: 'unit', leaseId: 'lease', venueId: 'alpha', prefix: 'alpha',
    isAttached: () => attachment.admitting, isCustodyValid: () => true, isExpired: () => false,
    completedToolCalls: completed, recordCompletedToolCall: (id, value) => completed.set(id, value),
    inFlightToolCalls: new Map(), inFlightExecutions: new Set(), shellActivity: { beforeToolCall() {} },
  });
  const call = (id, executor) => execute({
    toolName: 'alpha_query', toolCallId: id, args: {}, mapped: { nativeName: 'query', executor },
  });
  const running = call('running', () => { started.resolve(); return finished.promise; });
  await started.promise;
  let admittingOnAbort;
  attachment.projectionAbort.signal.addEventListener('abort', () => { admittingOnAbort = attachment.admitting; });
  let queuedExecutions = 0;
  const queued = call('queued', () => { queuedExecutions++; return 'should not execute'; });
  disconnectVenueAttachment(attachment);
  finished.resolve({ success: true });
  assert.equal(admittingOnAbort, false);
  assert.match((await queued).error.message, /admissions are closed/u);
  assert.match((await running).error.message, /admissions are closed/u);
  assert.equal(queuedExecutions, 0);
  assert.deepEqual([...completed.values()], [{ success: true }]);
});

test('snapshot calls wait for a missing Venue and its catalog acknowledgement, but removed tools fail', async () => {
  const peer = projectionPeer(undefined, { activeClients: [{ clientId: 'live-beta' }], inputNeeded: [
    executionRequest('prefixed'),
    executionRequest('cancelled'),
    executionRequest('shared', 'venue_query', { venue: 'alpha', query: 'shared' }),
    executionRequest('removed', 'alpha_gone'),
  ] });
  const connection = await peer.connect({});
  const executions = [];
  const alpha = { ...projectionRoster()[0], executor: call => {
    executions.push(call.toolCallId);
    return { success: true };
  } };
  const beta = venue('beta', [tool()], { projectionClientId: 'live-beta', admitting: false });
  const completions = () => peer.sent.filter(action => action.type === 'chat/toolCallComplete');
  try {
    assert.equal((await connection.update([alpha, beta], { flush: true })).requiresTurnBoundary, false);
    await nextEventLoop();
    assert.deepEqual(completions().map(action => action.toolCallId), ['removed']);
    assert.equal(completions()[0].result.success, false);
    assert.deepEqual(executions, []);
    peer.echo({ type: 'session/inputNeededRemoved', id: 'input-cancelled' });
    peer.echo({ type: 'session/activeClientSet', activeClient: { clientId: 'live-alpha', tools: [] } });
    await nextEventLoop();
    const prefixed = connection.update([alpha, beta], { flush: true });
    await nextEventLoop();
    assert.deepEqual(executions, []);
    assert.deepEqual(sortedNames(peer.sent.at(-1)), ['alpha_query']);
    peer.echo(peer.sent.at(-1));
    await prefixed;
    await nextEventLoop();
    assert.deepEqual(executions, ['prefixed']);
    const shared = connection.update([alpha, { ...beta, admitting: true }], { flush: true });
    await nextEventLoop();
    assert.deepEqual(executions, ['prefixed']);
    assert.deepEqual(sortedNames(peer.sent.at(-1)), ['venue_query']);
    peer.echo(peer.sent.at(-1));
    await shared;
    await nextEventLoop();
    assert.deepEqual(executions, ['prefixed', 'shared']);
    assert.deepEqual(completions().map(action => [action.toolCallId, action.result.success]), [
      ['removed', false], ['prefixed', true], ['shared', true],
    ]);
  } finally { await connection.close(); }
});

test('an unchanged catalog refreshes routing after a Venue changes client and lease', async () => {
  const peer = projectionPeer(action => { if (action.type === 'session/activeClientSet') peer.echo(action); });
  const connection = await peer.connect({});
  const [alpha] = projectionRoster();
  const executions = [];
  try {
    assert.equal((await connection.update([{ ...alpha, executor: () => assert.fail('Old lease executed the call') }],
      { flush: true })).requiresTurnBoundary, true);
    peer.echo({ type: 'session/activeClientSet', activeClient: { clientId: 'live-alpha-next', tools: [] } });
    await nextEventLoop();
    assert.equal((await connection.update([{
      ...alpha, projectionClientId: 'live-alpha-next', leaseId: 'lease-alpha-next',
      executor: call => { executions.push(call.toolCallId); return { success: true }; },
    }], { flush: true })).requiresTurnBoundary, false);
    peer.echo({ type: 'session/inputNeededSet', request: executionRequest('replacement') });
    await nextEventLoop();
    assert.deepEqual(executions, ['replacement']);
    assert.deepEqual(peer.sent.map(action => action.type), ['session/activeClientSet', 'chat/toolCallComplete']);
    assert.equal(peer.sent[1].result.success, true);
  } finally { await connection.close(); }
});

test('expired leases fail queued and new calls without a Venue reconnect or roster update', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1000 });
  const peer = projectionPeer(undefined, { activeClients: [], inputNeeded: [
    executionRequest('prefixed'),
    executionRequest('shared', 'venue_query', { venue: 'alpha', query: 'shared' }),
  ] });
  const connection = await peer.connect({});
  const alpha = { ...projectionRoster()[0], leaseExpiresAt: new Date(1050).toISOString(),
    isAdmitting: () => Date.now() < 1050, executor: () => assert.fail('Expired Venue executed a call') };
  const beta = venue('beta', [tool()], { projectionClientId: 'live-beta', admitting: false });
  const completions = () => peer.sent.filter(action => action.type === 'chat/toolCallComplete');
  try {
    await connection.update([alpha, beta], { flush: true });
    t.mock.timers.tick(49);
    await nextEventLoop();
    assert.deepEqual(completions(), []);
    t.mock.timers.tick(1);
    await nextEventLoop();
    assert.deepEqual(completions().map(action => action.toolCallId), ['prefixed', 'shared']);
    peer.echo({ type: 'session/inputNeededSet', request: executionRequest('after-expiry') });
    await nextEventLoop();
    assert.deepEqual(completions().map(action => action.toolCallId), ['prefixed', 'shared', 'after-expiry']);
    assert.ok(completions().every(action => action.result.success === false));
  } finally { await connection.close(); }
});

test('completed request IDs retire and evict FIFO without evicting an in-flight call', async () => {
  const held = Promise.withResolvers();
  const peer = projectionPeer(action => { if (action.type === 'session/activeClientSet') peer.echo(action); });
  const connection = await peer.connect({});
  const submitted = [];
  const emit = id => peer.echo({ type: 'session/inputNeededSet', request: executionRequest(id) });
  const completed = id => peer.sent.filter(action => action.type === 'chat/toolCallComplete' && action.toolCallId === id).length;
  const alpha = { ...projectionRoster()[0], executor: call => {
    submitted.push(call.toolCallId);
    return call.toolCallId === 'held' ? held.promise : { success: true };
  } };
  try {
    await connection.update([alpha], { flush: true });
    emit('held');
    for (let i = 0; i <= 256; i++) emit(`call-${i}`);
    await nextEventLoop();
    emit('held');
    emit('call-0');
    emit('call-256');
    await nextEventLoop();
    assert.equal(submitted.filter(id => id === 'held').length, 1);
    assert.equal(completed('call-0'), 2);
    assert.equal(completed('call-256'), 1);
    peer.echo({ type: 'session/inputNeededRemoved', id: 'input-call-256' });
    emit('call-256');
    held.resolve({ success: true });
    await nextEventLoop();
    assert.equal(completed('call-256'), 2, 'retired IDs no longer suppress replays');
    assert.equal(completed('held'), 1);
  } finally { await connection.close(); }
});

test('debounced dispatch and acknowledgement failures retain the retry budget until publication succeeds', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let roster = projectionRoster(), reads = 0;
  const errors = [];
  const peer = projectionPeer((action, count) => {
    if (count === 1 || count === 3) throw new Error('dispatch failed');
    if (count > 3) peer.echo(action);
  });
  const lifecycle = createHostVenueProjectionLifecycle({
    canRefresh: () => true,
    readRoster: () => { reads++; return roster; },
    connectProjection: (_id, callbacks) => peer.connect(callbacks),
    onError: (_id, err) => errors.push(err.message),
  });
  const tick = async ms => { t.mock.timers.tick(ms); await nextEventLoop(); };
  try {
    await lifecycle.refresh('unit');
    await tick(119);
    assert.equal(peer.sent.length, 0);
    await tick(1);
    assert.deepEqual(errors, ['dispatch failed']);
    await tick(249);
    assert.equal(reads, 1);
    await tick(1);
    assert.equal(peer.sent.length, 2);
    await tick(8000);
    assert.match(errors[1], /did not acknowledge/u);

    roster = projectionRoster([tool('updated')]);
    await lifecycle.refresh('unit');
    await tick(119);
    assert.equal(peer.sent.length, 2);
    await tick(1);
    assert.deepEqual(sortedNames(peer.sent[2]), ['alpha_updated']);
    assert.equal(errors[2], 'dispatch failed');
    await tick(380);
    assert.deepEqual(sortedNames(peer.sent[3]), ['alpha_updated']);
    assert.equal(reads, 4, 'queuing a debounced publication does not cancel the outstanding retry');
    await tick(8000);
    assert.equal(reads, 4, 'acknowledgement cancels further retries');
  } finally { await lifecycle.closeAll(); }
});

test('late echoes for older tools or customizations do not acknowledge an explicit flush', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const peer = projectionPeer();
  const connection = await peer.connect({});
  try {
    const first = assert.rejects(connection.update(projectionRoster(), { flush: true }), /did not acknowledge/u);
    await nextEventLoop();
    t.mock.timers.tick(8000);
    await first;

    let acknowledged = false;
    const second = connection.update(projectionRoster([tool('updated')], 'two'), { flush: true })
      .then(result => { acknowledged = true; return result; });
    await nextEventLoop();
    const [older, expected] = peer.sent;
    for (const fields of [
      { tools: older.activeClient.tools },
      { customizations: older.activeClient.customizations },
    ]) {
      peer.echo({ ...expected, activeClient: { ...expected.activeClient, ...fields } });
      await nextEventLoop();
      assert.equal(acknowledged, false);
    }
    peer.echo(expected);
    assert.equal((await second).requiresTurnBoundary, true);
  } finally { await connection.close(); }
});

test('initial roster, connection, and explicit flush failures retry without another notification', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let reads = 0, connects = 0, flushes = 0;
  const errors = [];
  const lifecycle = createHostVenueProjectionLifecycle({
    canRefresh: () => true,
    readRoster() {
      if (++reads === 1) throw new Error('roster unavailable');
      return projectionRoster();
    },
    connectProjection() {
      if (++connects === 1) throw new Error('connection unavailable');
      return {
        update(_roster, { flush }) {
          assert.equal(flush, true);
          if (++flushes === 1) throw new Error('flush failed');
        },
        close() {},
      };
    },
    onError: (_id, err) => errors.push(err.message),
  });
  const tick = async ms => { t.mock.timers.tick(ms); await nextEventLoop(); };
  try {
    await assert.rejects(lifecycle.refresh('unit', { flush: true }), /roster unavailable/u);
    await tick(250);
    assert.deepEqual(errors, ['roster unavailable', 'connection unavailable']);
    await tick(500);
    assert.deepEqual(errors, ['roster unavailable', 'connection unavailable', 'flush failed']);
    await tick(999);
    assert.equal(flushes, 1);
    await tick(1);
    assert.equal(flushes, 2);
    assert.equal(reads, 4);
    await tick(8000);
    assert.equal(reads, 4);
  } finally { await lifecycle.closeAll(); }
});

test('a continuation tracks refresh as in-flight without marking the session busy until AHP dispatch', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const activity = { idle: true, inFlight: 0 };
  const activeContinuations = new Set();
  const deferred = Promise.withResolvers();
  const dispatched = Promise.withResolvers();
  let settled = 0, connects = 0;
  class Client {
    connect() {}
    initialize() {}
    subscribe() { return {}; }
    dispatch(_uri, action) { dispatched.resolve({ action, idleDuringDispatch: activity.idle }); }
    close() {}
  }
  const run = (refreshProjection, failConnect = false) => runHostVenueContinuation({
    activity, activeContinuations, refreshProjection, onSettled: () => settled++,
    getDispatchOptions: () => ({
      hostUrl: 'in-process', sessionId: 'unit', prompt: 'Continue', AhpClient: Client,
      WebSocketTransport: { connect() {
        connects++;
        if (failConnect) throw new Error('host not ready');
        return { close() {} };
      } },
    }),
  });
  const refreshFailure = assert.rejects(run(() => deferred.promise), /roster refresh failed/u);
  assert.deepEqual(activity, { idle: true, inFlight: 1 });
  assert.equal(activeContinuations.size, 1);
  deferred.reject(new Error('roster refresh failed'));
  await refreshFailure;
  assert.deepEqual(activity, { idle: true, inFlight: 0 });
  assert.equal(connects, 0);

  await assert.rejects(run(() => {}, true), /host not ready/u);
  assert.deepEqual(activity, { idle: true, inFlight: 0 });
  const success = run(() => {});
  const { action, idleDuringDispatch } = await dispatched.promise;
  assert.equal(action.type, 'chat/turnStarted');
  assert.equal(idleDuringDispatch, true);
  assert.deepEqual(activity, { idle: false, inFlight: 1 });
  t.mock.timers.tick(3000);
  assert.equal((await success).ok, true);
  assert.deepEqual(activity, { idle: false, inFlight: 0 });
  assert.equal(activeContinuations.size, 0);
  assert.equal(settled, 3);
});

test('the Host AHP projection reads resources and dispatches calls only for its active client', async () => {
  const events = new EventEmitter();
  let handlers;
  const completion = Promise.withResolvers();
  const actions = [];
  const emit = action => events.emit('action', { type: 'action', params: { action } });
  class Client {
    connect() {}
    initialize() {}
    setResourceRequestHandlers(value) { handlers = value; }
    subscribe() {
      const incoming = on(events, 'action');
      return {
        subscription: { async *[Symbol.asyncIterator]() { for await (const [event] of incoming) yield event; }, close: () => incoming.return() },
        result: { snapshot: { state: { activeClients: [{ clientId: 'live-alpha' }] } } },
      };
    }
    dispatch(uri, action) {
      actions.push({ uri, action });
      if (action.type === 'session/activeClientSet') emit(action);
      else completion.resolve(action);
    }
    shutdown() {}
  }
  const connection = await connectAhpVenueProjection({
    hostUrl: 'in-process', sessionUri: 'ahp-session:/unit', clientId: 'aggregator', AhpClient: Client,
    WebSocketTransport: { connect: () => ({ close() {} }) },
  });
  try {
    const alpha = venue('alpha', [tool()], {
      projectionClientId: 'live-alpha', admitting: true, customizations: [plugin],
      executor: ({ arguments: args }) => ({ success: true, content: [{ type: 'text', text: args.query }] }),
      resourceRead: ({ uri }) => ({ data: uri, encoding: 'utf-8' }),
    });
    const beta = venue('beta', [tool()], {
      projectionClientId: 'live-beta', admitting: true, customizations: [{ ...plugin, nonce: 'two' }],
    });
    await connection.update([alpha, beta], { flush: true });
    assert.deepEqual(sortedNames(actions[0].action), ['alpha_query']);
    const uri = actions[0].action.activeClient.customizations[0].uri;
    assert.equal((await handlers.resourceRead({ uri })).data, plugin.uri);
    emit({ type: 'session/inputNeededSet', request: {
      kind: 'toolClientExecution', clientId: 'not-aggregator', chat: 'ahp-chat:/unit/default', turnId: 'turn',
      toolCall: { toolCallId: 'call', toolName: 'alpha_query', toolInput: '{"query":"result"}' },
    } });
    await Promise.resolve();
    assert.equal(actions.length, 1);
    emit({ type: 'session/inputNeededSet', request: {
      kind: 'toolClientExecution', clientId: 'aggregator', chat: 'ahp-chat:/unit/default', turnId: 'turn',
      toolCall: { toolCallId: 'call', toolName: 'alpha_query', toolInput: '{"query":"result"}' },
    } });
    assert.deepEqual((await completion.promise).result.content, [{ type: 'text', text: 'result' }]);
    emit({ type: 'session/activeClientSet', activeClient: { clientId: 'live-beta', tools: [] } });
    await new Promise(resolve => setImmediate(resolve));
    await connection.update([alpha, beta], { flush: true });
    assert.deepEqual(sortedNames(actions.at(-1).action), ['venue_query']);
    assert.equal(actions.at(-1).action.activeClient.customizations.length, 2);
  } finally {
    await connection.close();
  }
});
