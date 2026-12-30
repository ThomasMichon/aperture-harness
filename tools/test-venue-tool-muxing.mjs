import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildControlToolsForSession } from '../modules/ahp/host-runtime.mjs';
import { createVenueToolExecution } from '../modules/ahp/venue-runtime.mjs';
import { executeWorkspaceFileTool } from '../modules/ahp/workspace-file-tools.mjs';
import { createInternalAhpRpcStreamHandler } from '../modules/ahp/worktree-allocator.mjs';
import {
  CORE_MUXED_VENUE_TOOLS, CORE_VENUE_TOOL_SCHEMAS, VENUE_MUX_CAPABILITY,
  checkCoreToolSchemaCompatibility, classifyAttachTurnBoundary, createVenueToolMuxer, projectVenueTools,
} from '../modules/ahp/venue-tool-muxer.mjs';
import { createControlPlane, createGatewayControlClient, MAX_CONTROL_RPC_BYTES } from '../modules/gateway/control-api.mjs';
import { MAX_VENUE_FILE_BYTES } from '../modules/gateway/venue-file-contract.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

function native(schema) {
  const copy = structuredClone(schema);
  delete copy.properties.venue;
  copy.required = copy.required.filter(key => key !== 'venue');
  return copy;
}

function projection(prefix, names, overrides = {}) {
  return projectVenueTools({
    prefix, projectionMode: 'muxed',
    tools: names.map(nativeName => {
      const parameters = overrides[nativeName] ?? native(CORE_VENUE_TOOL_SCHEMAS[nativeName]);
      return { nativeName, parameters, definition: { inputSchema: parameters, description: nativeName } };
    }),
  });
}

test('full schema comparison folds matching and widened contracts and projects only drifted tools', () => {
  const text = { type: 'string' };
  const baseline = {
    type: 'object', additionalProperties: true, required: ['path', 'venue'],
    properties: {
      path: { ...text, minLength: 1 }, venue: text, output: { enum: ['a', 'b'] },
      flag: { const: true }, nested: { type: 'array', items: {
        type: 'object', properties: { count: { type: 'integer', maximum: 6 } },
      } },
      combined: { oneOf: [{ type: 'number' }, { type: 'string', pattern: '^a' }] },
    },
  };
  const identical = native(baseline);
  identical.properties.path.description = 'Annotation only';
  identical.properties.output.enum.reverse();
  identical.properties.combined.oneOf.reverse();
  const match = checkCoreToolSchemaCompatibility(baseline, identical);
  assert.equal(match.compatible, true);
  assert.equal(match.hostSchemaHash, match.venueSchemaHash);
  const wide = native(baseline);
  wide.properties.nested.items.properties.count = { type: 'number', maximum: 7 };
  wide.properties.path.minLength = 0;
  wide.required = [];
  assert.equal(checkCoreToolSchemaCompatibility(baseline, wide).compatible, true);

  for (const [label, change] of [
    ['required', schema => { schema.required.push('extra'); }],
    ['enum', schema => { schema.properties.output.enum = ['a']; }],
    ['type', schema => { schema.properties.path.type = 'number'; }],
    ['const', schema => { schema.properties.flag.const = false; }],
    ['properties.flag', schema => { schema.additionalProperties = false; delete schema.properties.flag; }],
    ['maximum', schema => { schema.properties.nested.items.properties.count.maximum = 5; }],
    ['oneOf', schema => { schema.properties.combined.oneOf.pop(); }],
    ['anyOf', schema => { schema.anyOf = [{ required: ['extra'] }, { required: ['missing'] }]; }],
    ['allOf', schema => { schema.allOf = [{ required: ['extra'] }]; }],
    ['format', schema => { schema.properties.path.format = 'uri'; }],
  ]) {
    const schema = native(baseline);
    change(schema);
    const drift = checkCoreToolSchemaCompatibility(baseline, schema);
    assert.equal(drift.compatible, false, label);
    assert.match(drift.reason, new RegExp(label));
    assert.notEqual(drift.venueSchemaHash, drift.hostSchemaHash);
  }
  const drifted = native(CORE_VENUE_TOOL_SCHEMAS.view);
  drifted.required.push('encoding');
  const result = projection('repo_a', ['view', 'glob'], { view: drifted });
  assert.deepEqual(result.muxedTools, ['venue_glob']);
  assert.deepEqual(result.fallbackTools, ['repo_a_view']);
  assert.deepEqual(result.tools[0].inputSchema, drifted);
  assert.deepEqual(result.schemaDrift, [{
    tool: 'view', reason: '$.required: Venue requires "encoding"',
    hostSchemaHash: checkCoreToolSchemaCompatibility(CORE_VENUE_TOOL_SCHEMAS.view, drifted).hostSchemaHash,
    venueSchemaHash: checkCoreToolSchemaCompatibility(CORE_VENUE_TOOL_SCHEMAS.view, drifted).venueSchemaHash,
  }]);
  const custom = projectVenueTools({ prefix: 'repo_a', projectionMode: 'muxed',
    tools: [{ nativeName: 'format_report', definition: { inputSchema: { type: 'object' } } }],
  });
  assert.deepEqual(custom.fallbackTools, ['repo_a_format_report']);
  assert.deepEqual(custom.schemaDrift, []);
});

test('static tools keep identical definitions through routing changes and return actionable errors', async () => {
  const muxer = createVenueToolMuxer();
  const buildTools = () => buildControlToolsForSession({ defineTool: (name, spec) => ({ name, ...spec }), muxer,
    getSessionId: () => 's1' }).filter(tool => tool.name.startsWith('venue_'));
  const definitions = () => JSON.stringify(buildTools());
  const initial = definitions();
  const calls = [];
  const executor = venue => async call => {
    calls.push({ venue, ...call });
    return { success: true, content: [{ text: `${venue}:${call.name}` }] };
  };
  muxer.setAttachments('s1', [
    { prefix: 'win', platform: 'win32', ...projection('win', ['powershell', 'glob', 'create']), executor: executor('win') },
    { prefix: 'work', platform: 'linux', ...projection('work', ['bash', 'view']), executor: executor('work') },
  ]);
  assert.equal(definitions(), initial);
  assert.deepEqual(buildTools().map(tool => tool.name).sort(), [
    'venue_bash', 'venue_create', 'venue_edit', 'venue_glob', 'venue_grep', 'venue_powershell',
    'venue_read_bash', 'venue_read_powershell', 'venue_view',
  ]);
  for (const tool of CORE_MUXED_VENUE_TOOLS) {
    assert.ok(tool.description.length < 85 && tool.parameters.required.includes('venue'));
    assert.equal(tool.parameters.properties.venue.type, 'string');
  }
  const operations = [
    ['venue_glob', { venue: 'win', pattern: '*.md' }],
    ['venue_create', { venue: 'win', path: 'example.md', file_text: 'text' }],
    ['venue_view', { venue: 'work', path: 'example.md' }],
    ['venue_powershell', { venue: 'win', command: 'Get-Location' }],
    ['venue_bash', { venue: 'work', command: 'pwd' }],
  ];
  assert.deepEqual(await Promise.all(operations.map(([name, args], index) =>
    buildTools().find(tool => tool.name === name).handler(Object.freeze(args), { toolCallId: `call-${index}` }))),
  ['win:glob', 'win:create', 'work:view', 'win:powershell', 'work:bash']);
  assert.deepEqual(calls[0], { venue: 'win', name: 'glob', arguments: { pattern: '*.md' }, toolCallId: 'call-0' });
  await assert.rejects(muxer.execute('s1', 'venue_bash', { venue: 'win' }, 'call'), /venue_powershell.*supporting venue_bash: work/);
  await assert.rejects(muxer.execute('s1', 'venue_view', { venue: '' }, 'call'), /non-empty venue/);
  await assert.rejects(muxer.execute('s2', 'venue_view', { venue: 'work' }, 'call'), /Attached Venues: none/);
  const drift = native(CORE_VENUE_TOOL_SCHEMAS.view);
  drift.required.push('encoding');
  muxer.setAttachments('s1', [{ prefix: 'work', ...projection('work', ['view'], { view: drift }), executor: executor('work') }]);
  await assert.rejects(muxer.execute('s1', 'venue_view', { venue: 'work' }, 'call'), /schema differs.*Call work_view/);
  await assert.rejects(muxer.execute('s1', 'venue_view', { venue: 'win' }, 'call'), /Attached Venues: work/);
  muxer.setAttachments('s1', []);
  assert.equal(definitions(), initial);
});

test('shared Venue execution fences the call, runs SDK hooks, and deduplicates before and after completion', async () => {
  let attached = true, custody = true, expired = false;
  const events = [];
  const completed = new Map();
  const execute = createVenueToolExecution({
    sessionId: 's1', leaseId: 'lease-1', venueId: 'v1', prefix: 'repo',
    isAttached: () => attached, isCustodyValid: () => custody, isExpired: () => expired,
    onRevoked: () => events.push('revoked'), onExpired: () => events.push('expired'),
    completedToolCalls: completed, recordCompletedToolCall: (id, result) => completed.set(id, result),
    inFlightToolCalls: new Map(), inFlightExecutions: new Set(),
    shellActivity: { beforeToolCall: name => events.push(`fence:${name}`) },
    venueSession: { rpc: { tools: { execute: async call => {
      events.push(`venue-hook:${call.toolCallId}`);
      return { resultType: 'success', textResultForLlm: call.arguments.command };
    } } } },
    workspaceFiles: { execute: async (name, args, { beforeExecute }) => {
      beforeExecute();
      events.push(`workspace:${name}`);
      return args.path;
    } },
  });
  const call = { toolName: 'venue_bash', mapped: { nativeName: 'bash', kind: 'sdk' }, args: { command: 'pwd' }, toolCallId: 'one' };
  const [first, duplicate] = await Promise.all([execute(call), execute(call)]);
  assert.equal(first.content[0].text, 'pwd');
  assert.equal(duplicate, first);
  assert.equal(await execute(call), first);
  assert.deepEqual(events, ['fence:bash', 'venue-hook:one']);
  const file = await execute({ toolName: 'venue_view', mapped: { nativeName: 'view', kind: 'workspace-file' }, args: { path: 'README.md' }, toolCallId: 'two' });
  assert.equal(file.content[0].text, 'README.md');
  assert.deepEqual(events.slice(-2), ['fence:view', 'workspace:view']);
  custody = false;
  assert.match((await execute(call)).error.message, /custody.*revoked/);
  custody = true;
  expired = true;
  assert.match((await execute(call)).error.message, /lease.*expired/);
  attached = false;
  assert.match((await execute(call)).error.message, /admissions are closed/);
  assert.deepEqual(events.slice(-2), ['revoked', 'expired']);
});

test('a same-lease reconnect replays a custom result that completed on the replaced attachment', async () => {
  const started = Promise.withResolvers(), finished = Promise.withResolvers();
  const completed = new Map(), inFlightToolCalls = new Map();
  const result = { success: true, content: [{ type: 'text', text: 'completed once' }] };
  let attachment = 'original', executions = 0;
  const createExecution = client => createVenueToolExecution({
    sessionId: 'unit', leaseId: 'same-lease', venueId: 'work', prefix: 'work',
    isAttached: () => attachment === client, isCustodyValid: () => true, isExpired: () => false,
    completedToolCalls: completed, recordCompletedToolCall: (id, value) => completed.set(id, value),
    inFlightToolCalls, inFlightExecutions: new Set(), shellActivity: { beforeToolCall() {} },
  });
  const call = {
    toolName: 'work_query', toolCallId: 'same-call', args: {},
    mapped: {
      nativeName: 'query',
      async executor(_call, { assertToolAuthorized }) {
        assertToolAuthorized();
        executions++;
        started.resolve();
        return finished.promise;
      },
    },
  };
  const original = createExecution('original')(call);
  await started.promise;
  attachment = 'replacement';
  finished.resolve(result);
  assert.match((await original).error.message, /admissions are closed/u);
  assert.deepEqual(await createExecution('replacement')(call), result);
  assert.equal(executions, 1);
});

const actor = { principal: 'operator@example.org', machineId: 'host-node' };
const sessionId = 'test-session';
const hostId = 'test-host';
function seed(store, venues, { muxing = true } = {}) {
  store.upsertHost({ hostId, machineId: actor.machineId, service: 'ahp-host', owner: actor.principal,
    ...(muxing ? { capabilities: [VENUE_MUX_CAPABILITY], metadata: { venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS } } : {}) });
  store.upsertSession({ sessionId, machineId: actor.machineId, provider: 'ahp', status: 'active', owner: actor.principal, metadata: { hostId } });
  for (const v of venues) {
    store.upsertVenue({ venueId: v.id, prefix: v.id, machineId: 'venue-node', workspace: '/workspace',
      owner: v.owner ?? actor.principal, metadata: v.metadata });
  }
}

test('workspace searches and directory listings apply the credential boundary before inspecting entries', () => {
  for (const [rootSegments, denied] of [
    [['workspace', '.config'], 'gh'],
    [['workspace', '.config', 'git'], 'credentials'],
    [['workspace', 'AppData', 'Roaming'], 'GitHub CLI'],
  ]) {
    const forbiddenEntry = { name: denied, isDirectory: () => assert.fail('Blocked entry was inspected') };
    const normalEntry = { name: 'notes.txt', isDirectory: () => false, isFile: () => true };
    const options = {
      rootSegments,
      readEntries: (_dir, opts) => opts?.withFileTypes ? [forbiddenEntry, normalEntry] : [denied, normalEntry.name],
      readText: (_dir, name) => {
        assert.equal(name, normalEntry.name);
        return 'public notes';
      },
    };
    assert.equal(executeWorkspaceFileTool(-1, 'glob', [], { pattern: '*' }, options), 'notes.txt');
    assert.equal(executeWorkspaceFileTool(-1, 'grep', [], { pattern: 'notes' }, options), 'notes.txt:1');
    assert.equal(executeWorkspaceFileTool(-1, 'view', [], {}, options), 'notes.txt');
  }
});

test('workspace search reports exhausted visit, match, and text budgets', () => {
  const file = name => ({ name, isDirectory: () => false, isFile: () => true });
  const search = (name, pattern, entries, readText) => executeWorkspaceFileTool(-1, name, [], { pattern }, {
    rootSegments: ['workspace'], readEntries: () => entries, readText,
  });
  const skipped = { name: 'not-a-file', isDirectory: () => false, isFile: () => false };
  const empty = search('glob', '*.md', [...Array(10_000).fill(skipped), file('README.md')]);
  assert.equal(empty, '[truncated: search budget reached (10,000 entries visited); narrow path or pattern]');

  const matches = Array.from({ length: 101 }, (_, index) => file(`note-${index}.md`));
  const limited = search('glob', '*.md', matches).split('\n');
  assert.equal(limited.length, 101);
  assert.equal(limited[99], 'note-99.md');
  assert.match(limited[100], /truncated: .*100 matches/);
  assert.equal(search('glob', '*.md', matches.slice(0, 100)).split('\n').at(-1), 'note-99.md');

  const text = 'x'.repeat(MAX_VENUE_FILE_BYTES);
  const grep = search('grep', 'needle', matches.slice(0, 5), (_fd, name) =>
    name === 'note-4.md' ? 'needle' : text);
  assert.equal(grep, '[truncated: search budget reached (2 MiB of text scanned); narrow path or pattern]');
});

function inProcessProvider(respondTo) {
  let respond;
  return { ok: true, stream: {
    onData: cb => { respond = cb; }, onClose() {}, end() {},
    write(bytes) {
      const result = respondTo(JSON.parse(bytes.toString()));
      queueMicrotask(() => respond(Buffer.from(`${JSON.stringify(result)}\n`)));
    },
  } };
}

test('muxed Hosts reject reserved prefixes for fresh, replayed, and pending Venue attachments', async () => {
  const store = createGatewayStateStore();
  try {
    seed(store, [{ id: 'legacy_pending' }, { id: 'legacy_live' }, { id: 'safe' }, { id: 'venue' }], { muxing: false });
    const reserve = (venueId, prefix) => store.attachVenue({ sessionId, hostId, venueId, prefix });
    const pending = reserve('legacy_pending', 'venue');
    const live = store.confirmAttachment(reserve('legacy_live', 'venue_read').attachmentId);
    assert.equal(live.status, 'attached');

    // The static names are reserved even when a Host has not published its schemas yet.
    store.upsertHost({ hostId, machineId: actor.machineId, capabilities: [VENUE_MUX_CAPABILITY] });
    const reservedPrefix = { code: 'invalid-input', message: /reserved for statically registered Venue tools/ };
    for (const prefix of ['venue', 'venue_read']) {
      assert.throws(() => reserve('safe', prefix), reservedPrefix);
      assert.throws(() => projectVenueTools({ tools: [], prefix, projectionMode: 'muxed' }), /prefix.*reserved/);
    }
    assert.throws(() => reserve('legacy_live', 'safe_alias'), reservedPrefix);
    assert.throws(() => store.confirmAttachment(pending.attachmentId), reservedPrefix);
    assert.throws(() => store.renewAttachmentLease({ attachmentId: live.attachmentId, leaseId: live.leaseId }),
      { ...reservedPrefix, code: 'conflict' });
    assert.equal(reserve('safe', 'safe_alias').prefix, 'safe_alias');

    let providerCalls = 0;
    const api = createControlPlane({
      stateStore: store, listLiveProviders: () => [{}],
      openHubStream: async () => {
        providerCalls++;
        return inProcessProvider(req => ({ ok: true, sessionId: req.sessionId }));
      },
    });
    const result = await api.dispatch({
      op: 'sessions.instantiate', params: { hostId, sessionId: 'new-session', venueIds: ['venue'] },
    }, actor);
    assert.equal(result.code, reservedPrefix.code);
    assert.match(result.message, reservedPrefix.message);
    assert.equal(providerCalls, 0);
  } finally { store.close(); }
});

test('muxed execution rejects unsupported records before opening a provider stream', async () => {
  const store = createGatewayStateStore();
  try {
    seed(store, [{ id: 'target' }]);
    const reserved = store.attachVenue({ sessionId, hostId, venueId: 'target' });
    store.confirmAttachment(reserved.attachmentId, { projectionMode: 'muxed', muxedTools: ['venue_create'] });
    let providerCalls = 0;
    const api = createControlPlane({
      stateStore: store,
      openHubStream: async () => {
        providerCalls++;
        return inProcessProvider(() => ({ ok: true, result: { success: true } }));
      },
    });
    const execute = () => api.dispatch({
      op: 'venues.executeMuxed', params: { hostId, sessionId, attachmentId: reserved.attachmentId,
        leaseId: reserved.leaseId, name: 'create', arguments: { path: 'example.md', file_text: 'sample' }, toolCallId: 'call' },
    }, actor);
    const records = [
      ['Venue target', 'getVenue'], [`Session ${sessionId}`, 'getSession'],
      [`Host ${hostId}`, 'getHost'], [`Attachment ${reserved.attachmentId}`, 'findAttachmentForDetach'],
    ];
    for (const [label, accessor] of records) {
      const read = store[accessor];
      store[accessor] = (...args) => ({ ...read(...args), schemaVersion: 2 });
      try {
        const reply = await execute();
        assert.equal(reply.code, 'incompatible-schema', label);
        assert.equal(reply.message, `${label} uses unsupported schemaVersion=2 and is write-blocked pending version-aware repair`);
        assert.equal(providerCalls, 0);
      } finally { store[accessor] = read; }
    }
    assert.deepEqual((await execute()).result, { success: true });
    assert.equal(providerCalls, 1);
  } finally { store.close(); }
});

test('Gateway batch attachment authorizes each Venue and Host schedules one handoff only when the catalog changes', async () => {
  const store = createGatewayStateStore();
  const calls = [];
  const continuations = [];
  const providers = new Map();
  for (const id of ['one', 'two', 'drifted', 'guide']) {
    const changed = native(CORE_VENUE_TOOL_SCHEMAS.view);
    changed.required.push('encoding');
    const { tools, ...projected } = projection(id, ['view'], id === 'drifted' ? { view: changed } : {});
    providers.set(id, { ...projected, projectedTools: tools, platform: 'linux',
      customizations: id === 'guide' ? [{ uri: 'aperture-venue://guide/plugin' }] : [] });
  }
  seed(store, [...providers.keys()].map(id => ({ id })).concat({ id: 'foreign', owner: 'other@example.org' }));
  const api = createControlPlane({
    stateStore: store, listLiveProviders: () => [{}],
    openHubStream: async ({ registrationId }) => ({
      ...inProcessProvider(req => {
        calls.push(req);
        const result = req.op === 'venue.attach'
          ? { ...providers.get(req.venueId) }
          : { result: { success: true, content: [{ text: req.arguments.path }] } };
        return { ok: true, ...result };
      }),
      providerRegistrationId: registrationId ?? 'venue-registration',
    }),
  });
  async function rpc(op, params) {
    const reply = await api.dispatch({ op, params }, actor);
    if (!reply.ok) throw new Error(reply.message);
    return reply.result;
  }
  const tools = buildControlToolsForSession({ defineTool: (name, options) => ({ name, ...options }), hostId,
    getSessionId: () => sessionId, getSession: () => ({}), controlClient: { call: rpc },
    scheduleContinuation: update => continuations.push(update),
  });
  const attach = async args => JSON.parse(await tools.find(tool => tool.name === 'aperture_venues_attach').handler(args));
  try {
    const quiet = await attach({ venueIds: ['one', 'two', 'foreign'] });
    assert.equal(quiet.requiresTurnBoundary, false);
    assert.deepEqual(quiet.attachments.map(item => [item.venueId, item.ok]), [['one', true], ['two', true], ['foreign', false]]);
    assert.equal(continuations.length, 0);
    assert.deepEqual(quiet.attachments[0].supportedTools, ['venue_view']);
    assert.deepEqual(calls.map(call => call.venueId).sort(), ['one', 'two']);
    assert.equal(calls[0].projectionMode, 'muxed');
    assert.deepEqual(calls[0].hostCoreSchemas.view, CORE_VENUE_TOOL_SCHEMAS.view);

    const changed = await attach({ targets: [{ venueId: 'drifted' }, { venueId: 'guide' }] });
    assert.equal(changed.requiresTurnBoundary, true);
    assert.equal(continuations.length, 1);
    assert.equal(continuations[0].interrupt, true);
    assert.deepEqual(changed.attachments[0].fallbackTools, ['drifted_view']);
    assert.equal((await attach({ venueId: 'guide' })).requiresTurnBoundary, false);
    assert.equal(continuations.length, 1);

    const roster = await rpc('venues.muxRoster', { hostId, sessionId });
    const one = roster.find(entry => entry.venue === 'one');
    const call = { hostId, sessionId, attachmentId: one.attachmentId, leaseId: one.leaseId,
      name: 'view', arguments: { path: 'README.md' }, toolCallId: 'unique-call' };
    assert.equal((await rpc('venues.executeMuxed', call)).content[0].text, 'README.md');
    assert.equal(calls.at(-1).toolCallId, call.toolCallId);
    await assert.rejects(rpc('venues.executeMuxed', { ...call, leaseId: 'stale-lease' }), /no longer active/);
    assert.equal((await api.dispatch({ op: 'venues.executeMuxed', params: call }, { ...actor, machineId: 'elsewhere' })).code, 'forbidden');
    store.detachVenue({ attachmentId: one.attachmentId, cleanupConfirmed: true });
    await assert.rejects(rpc('venues.executeMuxed', call), /no longer active/);
  } finally { store.close(); }
});

test('Gateway pins detach and instantiation cleanup to the attached standalone provider', async () => {
  const store = createGatewayStateStore();
  const metadata = { service: 'venue', role: 'provider', standaloneProvider: true };
  seed(store, [{ id: 'target', metadata }, { id: 'sibling', metadata }]);
  const routes = ['sibling', 'target'].map(venueId => ({
    service: 'venue', role: 'provider', machineId: 'venue-node', metadata: { venueId }, registrationId: `${venueId}-registration`,
  }));
  let targetOnline = true;
  const requests = [];
  const api = createControlPlane({
    stateStore: store,
    listLiveProviders: ({ service, role, machineId } = {}) => routes.filter(provider =>
      (targetOnline || provider.metadata.venueId !== 'target')
      && (!service || provider.service === service) && (!role || provider.role === role)
      && (!machineId || provider.machineId === machineId)),
    openHubStream: async ({ service, providerVenueId, registrationId }) => {
      const provider = routes.find(candidate => candidate.service === service
        && (!providerVenueId || candidate.metadata.venueId === providerVenueId)
        && (!registrationId || candidate.registrationId === registrationId));
      if (service === 'venue' && (!provider || (!targetOnline && provider.metadata.venueId === 'target'))) {
        return { ok: false, code: 'provider-not-found' };
      }
      return {
        ...inProcessProvider(req => {
          if (service === 'venue') requests.push({ op: req.op, provider: provider.metadata.venueId, leaseId: req.leaseId });
          return { ok: true, sessionId: req.sessionId, closed: req.op === 'session.close' };
        }),
        providerRegistrationId: provider?.registrationId,
        providerVenueId: provider?.metadata.venueId,
      };
    },
  });
  const dispatch = (op, params) => api.dispatch({ op, params }, actor);
  try {
    const attached = await dispatch('venues.attach', { venueId: 'target', sessionId });
    assert.equal(attached.result?.status, 'attached');
    targetOnline = false;
    const unavailable = await dispatch('venues.detach', { attachmentId: attached.result.attachmentId });
    assert.equal(unavailable.code, 'detach-unconfirmed');
    assert.equal(store.getVenue('target').lease.leaseId, attached.result.leaseId);
    assert.equal(requests.length, 1);
    targetOnline = true;
    const detached = await dispatch('venues.detach', { attachmentId: attached.result.attachmentId });
    assert.equal(detached.result?.status, 'detached');
    assert.deepEqual(requests.splice(0), [
      { op: 'venue.attach', provider: 'target', leaseId: attached.result.leaseId },
      { op: 'venue.detach', provider: 'target', leaseId: attached.result.leaseId },
    ]);

    store.transitionVenueState('target', { state: 'available' });
    store.confirmAttachment = () => { throw new Error('test attachment confirmation failure'); };
    const failed = await dispatch('sessions.instantiate', { hostId, sessionId: 'rollback-session', venueIds: ['target'] });
    assert.equal(failed.ok, false);
    assert.match(failed.message, /test attachment confirmation failure/);
    const rollbackLease = requests[0]?.leaseId;
    assert.ok(rollbackLease);
    assert.deepEqual(requests, [
      { op: 'venue.attach', provider: 'target', leaseId: rollbackLease },
      { op: 'venue.detach', provider: 'target', leaseId: rollbackLease },
    ]);
  } finally { store.close(); }
});

test('encoded muxed writes fit end to end and oversized requests leave other calls on the shared stream intact', async () => {
  const store = createGatewayStateStore();
  seed(store, [{ id: 'target' }]);
  const reserved = store.attachVenue({ sessionId, hostId, venueId: 'target' });
  store.confirmAttachment(reserved.attachmentId, { projectionMode: 'muxed', muxedTools: ['venue_create', 'venue_edit'] });
  const route = { hostId, sessionId, attachmentId: reserved.attachmentId, leaseId: reserved.leaseId };
  const quotes = '"'.repeat(300 * 1024);
  const oldText = '\0'.repeat(MAX_VENUE_FILE_BYTES);
  const newText = `${oldText.slice(0, -2)}é`;
  const receivedEdit = Promise.withResolvers();
  const finishEdit = Promise.withResolvers();
  const provider = createInternalAhpRpcStreamHandler(async req => {
    if (req.name === 'create') return { ok: true, result: req.arguments.file_text === quotes };
    receivedEdit.resolve();
    await finishEdit.promise;
    return { ok: true, result: req.arguments.old_str === oldText && req.arguments.new_str === newText };
  });
  const api = createControlPlane({
    stateStore: store,
    openHubStream: async () => {
      let toVenue, toGateway;
      await provider({ onData: cb => { toVenue = cb; }, write: bytes => toGateway(bytes) }, { metadata: { via: 'hub-control' } });
      return { ok: true, stream: {
        onData: cb => { toGateway = cb; }, onClose() {}, end() {},
        write(bytes) {
          const split = bytes.indexOf(Buffer.from('é')) + 1;
          if (split) {
            toVenue(bytes.subarray(0, split));
            toVenue(bytes.subarray(split));
          } else {
            toVenue(bytes);
          }
        },
      } };
    },
  });
  let writes = 0, streamOpenings = 0, serverCloses = 0;
  const client = createGatewayControlClient({ connector: {
    async openStream() {
      let receive, closed;
      streamOpenings++;
      const gateway = api.createStreamSession({
        actor, sendData: bytes => receive(bytes),
        closeStream: () => { serverCloses++; closed(); },
      });
      return { stream: {
        onData: cb => { receive = cb; }, onClose: cb => { closed = cb; }, end: gateway.onClose,
        write(bytes) { writes++; gateway.onData(bytes); },
      } };
    },
  } });
  const call = (name, args, toolCallId) => client.call('venues.executeMuxed', { ...route, name, arguments: args, toolCallId });
  try {
    assert.equal(await call('create', { path: 'example.txt', file_text: quotes }, 'create'), true);
    const pending = call('edit', { path: 'example.txt', old_str: oldText, new_str: newText }, 'edit');
    await Promise.race([receivedEdit.promise, pending.then(() => assert.fail('Edit completed before the provider released it'))]);
    const oversized = '€'.repeat(Math.ceil(MAX_CONTROL_RPC_BYTES / 3));
    await assert.rejects(call('create', { path: 'example.txt', file_text: oversized }, 'oversized'),
      { code: 'frame-too-large', message: /encoded limit/ });
    assert.equal(writes, 2);
    assert.equal(serverCloses, 0);
    finishEdit.resolve();
    assert.equal(await pending, true);
    assert.equal((await client.call('venues.muxRoster', { hostId, sessionId })).length, 1);
    assert.equal(streamOpenings, 1);
  } finally {
    finishEdit.resolve();
    client.close();
    store.close();
  }
});

test('turn-boundary classification detects customizations and changes to existing definitions', () => {
  const tool = { name: 'repo_view', description: 'Read one file' };
  const guidance = { uri: 'aperture-venue://repo/plugin', nonce: 'one' };
  const classify = options => classifyAttachTurnBoundary({ previousTools: [tool], nextTools: [tool],
    previousCustomizations: [guidance], nextCustomizations: [guidance], ...options }).requiresTurnBoundary;
  assert.equal(classify({}), false);
  assert.equal(classify({ nextTools: [{ ...tool, description: 'Read text' }] }), true);
  assert.equal(classify({ nextTools: [] }), true);
  assert.equal(classify({ nextCustomizations: [{ ...guidance, nonce: 'two' }] }), true);
  assert.equal(classify({ nextCustomizations: [] }), true);
});

test('version 1 state round-trips projection and drift while preserving legacy and future records', () => {
  const dir = mkdtempSync(join(tmpdir(), 'venue-state-test-'));
  const path = join(dir, 'state.json');
  let store, reopened;
  try {
    store = createGatewayStateStore();
    seed(store, [{ id: 'legacy' }, { id: 'modern' }, { id: 'future' }]);
    const reserve = venueId => store.attachVenue({ sessionId, hostId, venueId });
    const legacy = store.confirmAttachment(reserve('legacy').attachmentId);
    const modern = reserve('modern');
    const future = reserve('future');
    const drift = native(CORE_VENUE_TOOL_SCHEMAS.view);
    drift.required.push('encoding');
    const { tools: _tools, ...projected } = projection('modern', ['view', 'glob'], { view: drift });
    store.confirmAttachment(modern.attachmentId, projected);
    const state = {
      schemaVersion: store.schemaVersion,
      sessions: { [sessionId]: store.getSession(sessionId) },
      hosts: { [hostId]: store.getHost(hostId) },
      venues: Object.fromEntries(store.listVenues().map(venue => [venue.venueId, venue])),
      attachments: Object.fromEntries(store.listAttachments().map(attachment => [attachment.attachmentId, attachment])),
    };
    state.attachments[future.attachmentId].schemaVersion = 2;
    state.attachments[future.attachmentId].unknownFutureField = { retained: true };
    state.attachments[modern.attachmentId].unknownAdditiveField = { retained: true };
    const expectedFuture = state.attachments[future.attachmentId];
    writeFileSync(path, JSON.stringify(state));
    reopened = createGatewayStateStore({ statePath: path, readOnly: true });
    assert.equal(reopened.schemaVersion, 1);
    const get = attachmentId => reopened.findAttachmentForDetach({ attachmentId });
    assert.equal(get(legacy.attachmentId).projectionMode, undefined);
    assert.deepEqual(get(modern.attachmentId).schemaDrift, projected.schemaDrift);
    assert.equal(get(modern.attachmentId).projectionMode, 'muxed');
    assert.deepEqual(get(modern.attachmentId).muxedTools, ['venue_glob']);
    assert.deepEqual(get(modern.attachmentId).fallbackTools, ['modern_view']);
    assert.deepEqual(get(future.attachmentId), expectedFuture);
    assert.deepEqual(get(modern.attachmentId).unknownAdditiveField, { retained: true });
  } finally {
    reopened?.close();
    store?.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a reconnect heartbeat commits the changed projection once', () => {
  const store = createGatewayStateStore({ nowMs: () => 1_800_000_000_000 });
  try {
    seed(store, [{ id: 'reconnecting' }]);
    const reserved = store.attachVenue({ sessionId, hostId, venueId: 'reconnecting', ttlSec: 3600 });
    const { attachmentId, leaseId } = store.confirmAttachment(reserved.attachmentId, {
      projectionMode: 'muxed', muxedTools: ['venue_view'], fallbackTools: [], schemaDrift: [],
    });
    const heartbeat = { attachmentId, leaseId, health: 'connected', ttlSec: 3600 };
    store.renewAttachmentLease(heartbeat);
    const before = store.revision;

    const drift = native(CORE_VENUE_TOOL_SCHEMAS.view);
    drift.required.push('encoding');
    const changed = projection('reconnecting', ['view'], { view: drift });
    const updatedProjection = {
      projectionMode: 'prefixed', muxedTools: [], fallbackTools: changed.fallbackTools, schemaDrift: changed.schemaDrift,
    };
    store.renewAttachmentLease({ ...heartbeat, projection: updatedProjection });

    assert.equal(store.revision, before + 1);
    const saved = store.findAttachmentForDetach({ attachmentId });
    for (const [key, value] of Object.entries(updatedProjection)) assert.deepEqual(saved[key], value);
    store.renewAttachmentLease({ ...heartbeat, projection: updatedProjection });
    assert.equal(store.revision, before + 1);
  } finally { store.close(); }
});
