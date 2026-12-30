import assert from 'node:assert/strict';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import {
  computeGuidanceFingerprint, createGuidanceSourceWatcher, createStaleGuidanceTracker,
  diffGuidanceFingerprints, readProjectedGuidanceFingerprint,
} from '../modules/ahp/guidance-reload.mjs';
import { buildControlToolsForSession, exportSessionStateFiles, importSessionStateFiles, startProductionAhpHost } from '../modules/ahp/host-runtime.mjs';
import { buildMachineVenueContainerSpec, buildProjectedContext } from '../modules/ahp/projected-context.mjs';
import { CORE_VENUE_TOOL_SCHEMAS, VENUE_MUX_CAPABILITY, createVenueToolMuxer, projectVenueTools } from '../modules/ahp/venue-tool-muxer.mjs';
import { reconcileBlueprintToGateway } from '../modules/gateway/blueprint.mjs';
import { createControlPlane } from '../modules/gateway/control-api.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const actor = { principal: 'operator@example.org', machineId: 'machine-a', roles: ['admin'], allowedMachines: ['machine-a', 'machine-b'] };
const sessionId = 'session-reload';
const layer = (id, revision) => ({ id, sourceRepoKey: `example/${id}`, slotOrRef: revision, digest: revision });
const fingerprints = (base = 'a', consuming = 'a', knowledge = 'a') => computeGuidanceFingerprint({
  baseLayer: layer('base', base), consumingLayers: [layer('extension', consuming), layer('second', 'a')],
  knowledgeOverlay: layer('knowledge', knowledge), loadoutDigest: 'loadout',
});

test('fingerprints canonicalize component fields, retain precedence, and identify all changed layers', () => {
  const start = fingerprints();
  for (const [updated, source] of [
    [fingerprints('b'), 'example/base'], [fingerprints('a', 'b'), 'example/extension'],
    [fingerprints('a', 'a', 'b'), 'example/knowledge'],
  ]) {
    assert.deepEqual(diffGuidanceFingerprints(start, updated), {
      status: 'stale', loadedDigest: start.digest, availableDigest: updated.digest, changedSources: [source], severity: 'routine',
    });
  }
  const reordered = {
    knowledgeOverlay: layer('knowledge', 'a'), loadoutDigest: 'loadout',
    consumingLayers: [layer('extension', 'a'), layer('second', 'a')],
    baseLayer: { digest: 'a', rootDir: '/ignored/local/mount', slotOrRef: 'a', sourceRepoKey: 'example/base', id: 'base' },
  };
  assert.deepEqual(computeGuidanceFingerprint(reordered), start);
  assert.notEqual(computeGuidanceFingerprint({ ...reordered, loadoutDigest: 'updated-loadout' }).digest, start.digest);
  reordered.consumingLayers.reverse();
  assert.deepEqual(diffGuidanceFingerprints(start, computeGuidanceFingerprint(reordered)).changedSources, ['example/second', 'example/extension']);
});

test('watch events coalesce and notices repeat only for a new digest or severity escalation', async () => {
  const loaded = fingerprints();
  const b = fingerprints('b');
  const c = fingerprints('c', 'c', 'c');
  const d = fingerprints('d');
  let reading = loaded;
  const tracker = createStaleGuidanceTracker();
  tracker.trackSession(sessionId, loaded);
  const callbacks = [];
  let poll;
  let stopped = 0;
  const published = [];
  const watcher = createGuidanceSourceWatcher({
    sources: ['slot-pointer', 'mirror-ref'],
    watchFn: (_source, _options, callback) => {
      callbacks.push(callback);
      return { close() { stopped++; } };
    },
    schedulePoll: callback => { poll = callback; return 1; },
    cancelPoll: () => { stopped++; },
    readCurrentFingerprint: () => reading,
    onAvailableGuidance: (fingerprint, options) => {
      published.push(fingerprint.digest);
      tracker.recordAvailableGuidance(fingerprint, options);
    },
  });
  try {
    await watcher.refresh();
    reading = b;
    callbacks[0]();
    reading = c;
    await callbacks[1]();
    assert.deepEqual(published, [loaded.digest, c.digest]);
    const notice = tracker.consumeTurnNotice(sessionId);
    assert.deepEqual(notice.changedSources, ['example/base', 'example/extension', 'example/knowledge']);
    assert.match(notice.text, /^\[Aperture Host\].*aperture_host_reload/u);
    assert.ok(notice.text.includes(loaded.digest.slice(0, 12)) && notice.text.includes(c.digest.slice(0, 12)));
    assert.equal(tracker.consumeTurnNotice(sessionId), null);
    reading = { fingerprint: c, severity: 'required' };
    await poll();
    assert.equal(tracker.consumeTurnNotice(sessionId).severity, 'required');
    tracker.recordAvailableGuidance(c, { severity: 'routine' });
    assert.equal(tracker.consumeTurnNotice(sessionId), null);
    reading = d;
    await poll();
    assert.equal(tracker.consumeTurnNotice(sessionId).availableDigest, d.digest);
    tracker.trackSession(sessionId, d);
    assert.equal(tracker.getStatus(sessionId).status, 'current');
    assert.equal(tracker.consumeTurnNotice(sessionId), null);
  } finally { watcher.close(); }
  assert.equal(stopped, 3);
});

function prepareDirectory() {
  const root = mkdtempSync(join(tmpdir(), 'aperture-host-guidance-'));
  function dispose() {
    function unfreeze(path) {
      const st = lstatSync(path);
      chmodSync(path, st.isDirectory() ? 0o700 : 0o600);
      if (st.isDirectory()) for (const name of readdirSync(path)) unfreeze(join(path, name));
    }
    unfreeze(root);
    rmSync(root, { force: true, recursive: true });
  }
  return { root, dispose };
}

function put(path, text) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  return path;
}

function fakeStream(provider, replyTo) {
  let respond;
  return {
    ok: true, providerRegistrationId: provider.registrationId, providerVenueId: provider.metadata.venueId,
    stream: {
      onData: handler => { respond = handler; }, onClose() {}, end() {},
      write(bytes) {
        const result = replyTo(JSON.parse(String(bytes)));
        queueMicrotask(() => respond(Buffer.from(`${JSON.stringify(result)}\n`)));
      },
    },
  };
}

function prepareFleet(root) {
  const base = join(root, 'base');
  const worktree = join(root, 'writable-knowledge-worktree');
  const knowledge = join(root, 'mirror');
  put(join(base, 'AGENTS.md'), 'Base guidance');
  const overlay = join('aperture', 'host-overlay', 'AGENTS.md');
  put(join(knowledge, overlay), 'Original guidance');
  const hostDir = generation => join(root, `context-${generation}`);
  const hostProjection = generation => buildProjectedContext({
    targetKind: 'host', outputDir: hostDir(generation), baseLayer: { rootDir: base, slotOrRef: 'base-a' },
    knowledgeLayer: { rootDir: knowledge, sourceRepoKey: 'example/knowledge', slotOrRef: `ref-${generation}` },
  });
  const first = hostProjection(1);
  const provenance = readFileSync(join(first.outputDir, 'harness-provenance.json'), 'utf8');
  const a = readProjectedGuidanceFingerprint(join(first.outputDir, 'harness-provenance.json'));
  const upstream = JSON.parse(provenance).files.find(file => file.path === 'AGENTS.md');
  assert.equal(upstream.sourceRepoKey, 'example/knowledge');
  put(join(worktree, overlay), 'Updated guidance');
  put(join(knowledge, overlay), readFileSync(join(worktree, overlay)));
  const second = hostProjection(2);
  const b = readProjectedGuidanceFingerprint(join(second.outputDir, 'harness-provenance.json'));

  const nodeFacts = ['win32', 'linux'].map((os, index) => {
    const machineId = ['machine-a', 'machine-b'][index];
    const homeDir = join(root, `${machineId}-home`);
    const sync = join(homeDir, 'sync');
    mkdirSync(sync, { recursive: true });
    return { machineId, os, homeDir, syncRoots: [sync], authorizedPaths: [sync] };
  });
  const projections = new Map(nodeFacts.map(facts => {
    const projectedDir = join(root, `${facts.machineId}-projection`);
    const projection = buildProjectedContext({
      targetKind: 'machine-venue', outputDir: projectedDir, machineFacts: facts, baseLayer: { rootDir: base },
    });
    const stateDir = join(root, `${facts.machineId}-state`);
    mkdirSync(stateDir);
    const spec = buildMachineVenueContainerSpec({
      machineId: facts.machineId, projectedDir, stateDir, homeDir: facts.homeDir, authorizedRoots: facts.authorizedPaths,
      image: 'registry.example.org/aperture/venue:1',
    });
    assert.equal(spec.mounts.find(mount => mount.target === '/workspace').readOnly, true);
    return [facts.machineId, { ...projection, facts, data: spec.mounts.find(mount => mount.target === '/data/1').source }];
  }));
  const sourceState = join(root, 'host-state-old');
  const targetState = join(root, 'host-state-new');
  const transcript = JSON.stringify({ type: 'user.message', data: { content: 'Keep this conversation' } }) + '\n';
  const transcriptPath = join('session-state', sessionId, 'events.jsonl');
  put(join(sourceState, transcriptPath), transcript);
  return { first, provenance, a, b, worktree, upstream, nodeFacts, projections, sourceState, targetState, transcript, transcriptPath };
}

async function exerciseFleet(t, fleet) {
  const { first, provenance, a, b, worktree, upstream, nodeFacts, projections, sourceState, targetState, transcript, transcriptPath } = fleet;
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const hosts = [
    { hostId: 'host-old', machineId: 'machine-a', guidanceFingerprint: a },
    { hostId: 'host-new', machineId: 'machine-a', guidanceFingerprint: b },
  ];
  for (const host of hosts) state.upsertHost({ ...host, owner: actor.principal, capabilities: [VENUE_MUX_CAPABILITY],
    metadata: { venueCoreSchemas: CORE_VENUE_TOOL_SCHEMAS } });
  state.upsertSession({ sessionId, machineId: 'machine-a', owner: actor.principal, provider: 'ahp', metadata: { hostId: 'host-old' } });
  const claim = state.upsertClaim({
    sessionId, resourceId: 'knowledge-worktree', resourceKind: 'worktree', owner: actor.principal,
    repo: upstream.sourceRepoKey, machineId: 'machine-a', path: worktree, dirtyState: 'dirty',
  });
  reconcileBlueprintToGateway({ stateStore: state, blueprint: { machines: nodeFacts.map(({ machineId, authorizedPaths }) => ({
    machineId, machineVenue: { enabled: true, authorizedPaths },
  })) } });
  const route = (service, machineId, metadata) => ({ service, role: 'provider', machineId, metadata,
    registrationId: `${service}-${metadata.hostId ?? metadata.venueId}` });
  const providers = [...hosts.map(host => route('ahp-host', host.machineId, { hostId: host.hostId })),
    ...nodeFacts.map(facts => route('venue', facts.machineId, { venueId: facts.machineId }))];
  const resumeOps = [];
  const continuations = [];
  let busy = true;
  const mountedTools = ['create', 'view', 'glob'];
  const nativeTools = mountedTools.map(nativeName => {
    const parameters = structuredClone(CORE_VENUE_TOOL_SCHEMAS[nativeName]);
    delete parameters.properties.venue;
    parameters.required = parameters.required.filter(name => name !== 'venue');
    return { nativeName, parameters, definition: { inputSchema: parameters } };
  });
  const control = createControlPlane({
    stateStore: state,
    refreshProjectedVenue: venue => projections.get(venue.venueId),
    listLiveProviders: (filter = {}) => providers.filter(provider => Object.entries(filter).every(([key, value]) => provider[key] === value)),
    openHubStream: async ({ service, machineId, registrationId, providerVenueId }) => {
      const provider = providers.find(p => p.service === service && p.machineId === machineId
        && (!registrationId || p.registrationId === registrationId)
        && (!providerVenueId || p.metadata.venueId === providerVenueId));
      assert.ok(provider, `${service} on ${machineId} (${registrationId})`);
      return fakeStream(provider, request => {
        const { op } = request;
        if (op === 'session.suspend') {
          assert.equal(provider.metadata.hostId, 'host-old');
          if (busy) return { ok: false, code: 'session-not-idle', ahpIdle: false, queuedTurns: 1 };
          return { ok: true, sessionId, suspended: true, ahpIdle: true, queuedTurns: 0 };
        }
        if (op === 'session.state.export') {
          assert.equal(provider.metadata.hostId, 'host-old');
          return { ok: true, ...exportSessionStateFiles(sourceState, sessionId) };
        }
        if (op === 'session.state.import') {
          assert.equal(provider.metadata.hostId, 'host-new');
          return { ok: true, ...importSessionStateFiles(targetState, sessionId, request.files) };
        }
        if (op === 'session.resume' || op === 'session.send') {
          assert.equal(provider.metadata.hostId, 'host-new');
          resumeOps.push(request);
          return { ok: true, sessionId, sessionUri: `ahp-session:/${sessionId}` };
        }
        if (op === 'venue.attach') {
          assert.equal(request.providerHostId, request.hostId);
          const current = projections.get(provider.metadata.venueId);
          const { tools, ...projection } = projectVenueTools({ prefix: request.prefix, tools: nativeTools, projectionMode: request.projectionMode });
          return { ok: true, ...projection, projectedTools: tools, platform: current.facts.os,
            customizations: [{ uri: `aperture-venue://${current.facts.machineId}/guidance` }] };
        }
        if (op === 'venue.detach') return { ok: true };
        assert.equal(op, 'venue.executeMuxed');
        const current = projections.get(provider.metadata.venueId);
        assert.match(readFileSync(join(current.outputDir, 'AGENTS.md'), 'utf8'), /Base guidance/u);
        const args = request.arguments;
        if (request.name === 'create') {
          assert.equal(current.facts.os, 'win32');
          for (const { data } of projections.values()) put(join(data, args.path), args.file_text);
        }
        const content = request.name === 'view' ? readFileSync(join(current.data, args.path), 'utf8') : readdirSync(current.data).join('\n');
        return { ok: true, result: { success: true, content: [{ text: content }] } };
      });
    },
  });
  const dispatch = (op, params) => control.dispatch({ op, params }, actor);
  async function rpc(op, params) {
    const reply = await dispatch(op, params);
    assert.equal(reply.ok, true, JSON.stringify(reply));
    return reply.result;
  }
  function tools(hostId) {
    const muxer = createVenueToolMuxer({ async getAttachments() {
      const roster = await rpc('venues.muxRoster', { hostId, sessionId });
      return roster.map(attachment => ({ ...attachment, executor: call => rpc('venues.executeMuxed', {
        ...call, hostId, sessionId, attachmentId: attachment.attachmentId, leaseId: attachment.leaseId,
      }) }));
    } });
    return buildControlToolsForSession({
      hostId, muxer, defineTool: (name, options) => ({ name, ...options }), controlClient: { call: rpc },
      getSessionId: () => sessionId, getSession: () => ({}),
      scheduleContinuation: update => {
        update.pendingMap.set(sessionId, { notes: [update.prompt] });
        continuations.push(update);
      },
    });
  }
  for (const { machineId } of nodeFacts) await rpc('venues.refresh', { venueId: machineId });
  const sourceTools = tools('host-old');
  const callTool = (definitions, name, args) => definitions.find(tool => tool.name === name).handler({
    ...args, ...(args.venue ? { venue: state.getVenue(args.venue).prefix } : {}),
  }, { toolCallId: `${name}-${args.venue}` });
  const attached = JSON.parse(await callTool(sourceTools, 'aperture_venues_attach', { venueIds: [...projections.keys()] }));
  assert.deepEqual(attached.attachments.map(item => item.ok), [true, true]);
  assert.equal(attached.requiresTurnBoundary, true);
  assert.equal(continuations.length, 1);
  continuations.pop().pendingMap.delete(sessionId);
  await callTool(sourceTools, 'venue_create', { venue: 'machine-a', path: 'Test.md', file_text: 'Sync example: 2026-01-02' });
  await rpc('hosts.reportAvailableGuidance', { hostId: 'host-old', availableGuidanceFingerprint: b });
  assert.equal((await rpc('sessions.get', { sessionId })).guidanceStatus, 'stale');
  assert.equal((await dispatch('hosts.reload', { sessionId })).code, 'session-not-idle');
  assert.equal(state.listAttachments({ status: 'attached' }).length, 2);
  busy = false;
  const reload = sourceTools.find(tool => tool.name === 'aperture_host_reload');
  assert.equal(reload.isTerminal, true);
  await reload.handler({ sessionId: 'not-this-session' });
  await reload.handler({});
  assert.equal(continuations.length, 1);
  assert.equal(resumeOps.length, 0);
  await continuations[0].dispatchTurn();
  assert.deepEqual(resumeOps.map(request => request.op), ['session.resume', 'session.send']);
  assert.match(resumeOps[1].text, new RegExp(b.digest, 'u'));
  assert.equal(readFileSync(join(targetState, transcriptPath), 'utf8'), transcript);
  assert.equal(state.getClaim(claim.claimId).dirtyState, 'dirty');
  assert.equal(state.getSession(sessionId).loadedGuidanceFingerprint.digest, b.digest);
  assert.equal(state.getSession(sessionId).guidanceStatus, 'current');
  assert.deepEqual(state.listAttachments({ status: 'attached' }).map(att => att.hostId), ['host-new', 'host-new']);
  const targetTools = tools('host-new');
  assert.deepEqual(await Promise.all(nodeFacts.flatMap(({ machineId }) => [
    callTool(targetTools, 'venue_glob', { venue: machineId, pattern: '*.md' }),
    callTool(targetTools, 'venue_view', { venue: machineId, path: 'Test.md' }),
  ])), ['Test.md', 'Sync example: 2026-01-02', 'Test.md', 'Sync example: 2026-01-02']);
  for (const { homeDir } of nodeFacts) assert.deepEqual(readdirSync(homeDir), ['sync']);
  assert.equal(readFileSync(join(first.outputDir, 'harness-provenance.json'), 'utf8'), provenance);
  assert.equal(readFileSync(join(first.outputDir, 'AGENTS.md'), 'utf8'), 'Original guidance');
  assert.equal(existsSync(join(first.outputDir, '.git')), false);
  if (process.platform !== 'win32') assert.equal(lstatSync(join(first.outputDir, 'AGENTS.md')).mode & 0o222, 0);
}

describe('published Host and Machine Venue projections', () => {
  let directory;
  let fleet;
  before(() => {
    directory = prepareDirectory();
    fleet = prepareFleet(directory.root);
  });
  after(() => directory?.dispose());
  test('Host startup refuses to place durable session state inside its guidance projection', async () => {
    const workspace = fleet.first.outputDir;
    const baseDir = join(workspace, 'misplaced-state');
    await assert.rejects(startProductionAhpHost({ connector: {}, hostId: 'host-old', machineId: 'machine-a', workspace, baseDir }),
      /Host state must be outside the read-only guidance workspace/u);
    assert.equal(existsSync(baseDir), false);
  });
  test('the terminal reload tool migrates the session and restores its mixed-platform Venue tool routes', t => exerciseFleet(t, fleet));
});

test('guidance writes enforce machine and owner scope and retain old and future record formats', async t => {
  const { root, dispose } = prepareDirectory();
  const a = fingerprints(), b = fingerprints('b');
  const statePath = put(join(root, 'state.json'), JSON.stringify({
    schemaVersion: 1,
    hosts: {
      'host-old': { hostId: 'host-old', machineId: 'machine-a', owner: actor.principal, status: 'online', revision: 1, future: 'keep' },
      future: { schemaVersion: 2, hostId: 'future', machineId: 'machine-a', owner: actor.principal, revision: 1, future: 'keep' },
    },
    sessions: {
      [sessionId]: { sessionId, machineId: 'machine-a', owner: actor.principal, status: 'active', metadata: { hostId: 'host-old' }, revision: 1, future: 'keep' },
      future: { schemaVersion: 2, sessionId: 'future', machineId: 'machine-a', owner: actor.principal, status: 'active', metadata: { hostId: 'host-old' }, revision: 1 },
    },
  }));
  let state;
  t.after(() => { try { state?.close(); } finally { dispose(); } });
  state = createGatewayStateStore({ statePath, flushMode: 'manual' });
  const future = state.getSession('future');
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [] });
  const call = (op, params, who = actor) => control.dispatch({ op, params }, who);
  state.upsertHost({ hostId: 'host-old', machineId: 'machine-a', guidanceFingerprint: a });
  const report = { hostId: 'host-old', availableGuidanceFingerprint: b };
  const other = { principal: 'other@example.org', roles: [] };
  assert.equal((await call('hosts.reportAvailableGuidance', report, other)).code, 'forbidden');
  assert.equal((await call('hosts.reload', { sessionId }, { ...actor, allowedMachines: ['machine-b'] })).code, 'forbidden');
  assert.equal((await call('hosts.reload', { sessionId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reload', { hostId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reload', { sessionId, targetHostId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reportAvailableGuidance', { ...report, hostId: 'future' })).code, 'incompatible-schema');
  assert.equal((await call('hosts.reportAvailableGuidance', report)).result.guidanceStatus, 'stale');
  assert.equal((await call('hosts.get', { hostId: 'host-old' })).result.future, 'keep');
  assert.deepEqual(state.getSession('future'), future);
  assert.equal((await call('sessions.list', {}, other)).result.find(item => item.sessionId === sessionId).guidanceStatus, undefined);
  const session = (await call('observatory.snapshot', {})).result.sessions.find(item => item.sessionId === sessionId);
  assert.equal(session.future, 'keep');
  assert.equal(session.loadedGuidanceFingerprint.digest, a.digest);
  assert.equal(session.availableGuidanceFingerprint.digest, b.digest);
  const ack = { hostId: 'host-old', sessionId, digest: b.digest, severity: 'routine' };
  assert.equal((await call('hosts.ackGuidanceNotice', ack)).result.acknowledged, true);
  assert.equal((await call('hosts.ackGuidanceNotice', ack)).result.acknowledged, false);
  assert.equal((await call('hosts.reload', { hostId: 'host-old' })).result.host.status, 'draining');
  assert.equal(state.upsertHost({ hostId: 'host-old', machineId: 'machine-a', status: 'online' }).status, 'draining');
  assert.equal(state.getSession(sessionId).status, 'active');
  state.flush();
  const persisted = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.equal(persisted.sessions[sessionId].lastGuidanceNotifiedDigest, b.digest);
  assert.equal(persisted.sessions.future.schemaVersion, 2);
});
