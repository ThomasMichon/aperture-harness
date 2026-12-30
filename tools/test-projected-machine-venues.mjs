import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync,
  symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import {
  buildMachineVenueContainerSpec, buildProjectedContext, parseApertureLoadout,
} from '../modules/ahp/projected-context.mjs';
import {
  discoverKnowledgeApertureFiles, loadKnowledgeBlueprint, loadKnowledgeLoadout, reconcileBlueprintToGateway,
  saveKnowledgeBlueprint, validateKnowledgeBlueprint,
} from '../modules/gateway/blueprint.mjs';
import { createGatewayConnector } from '../modules/gateway/connector.mjs';
import { createControlPlane, createGatewayControlClient } from '../modules/gateway/control-api.mjs';
import { createLengthPrefixedParser, decodeFrame, packLengthPrefixed } from '../modules/gateway/protocol.mjs';
import { normalizeResourceKey } from '../modules/gateway/resource-fence.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import { dispatchStateRpc } from '../modules/gateway/state-service.mjs';
import { createGatewayStateStore } from '../modules/gateway/state-store.mjs';

const sha256 = data => createHash('sha256').update(data).digest('hex');
const admin = { principal: 'operator', roles: ['admin'], allowedMachines: ['worker-a'] };
const user = { principal: 'member', machineId: 'worker-a', roles: [], allowedMachines: ['worker-a'] };

function fixture(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'aperture-projected-venues-')));
  t.after(() => {
    function unfreeze(path) {
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) return;
      if (stat.isDirectory()) {
        chmodSync(path, 0o700);
        for (const entry of readdirSync(path)) unfreeze(join(path, entry));
      } else chmodSync(path, 0o600);
    }
    unfreeze(root);
    rmSync(root, { recursive: true, force: true });
  });
  return root;
}

function put(root, path, bytes) {
  const abs = join(root, ...path.split('/'));
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, bytes);
  return abs;
}

function read(root, path) {
  return readFileSync(join(root, ...path.split('/')), 'utf8');
}

function json(root, path) {
  return JSON.parse(read(root, path));
}

function machineFixture(t) {
  const root = fixture(t);
  const base = join(root, 'base');
  const home = join(root, 'simulated-home');
  const sync = join(home, 'sync');
  const state = join(root, 'adapter-state');
  const output = join(root, 'machine-context');
  mkdirSync(sync, { recursive: true });
  mkdirSync(state);
  put(base, 'AGENTS.md', 'Base instructions.');
  const machineFacts = { machineId: 'worker-a', os: 'linux', homeDir: home, syncRoots: [sync], authorizedPaths: [sync] };
  const args = { targetKind: 'machine-venue', outputDir: output, baseLayer: { rootDir: base }, machineFacts };
  return { root, base, home, sync, state, output, machineFacts, args };
}

test('Host projection uses ordered allowlists, scopes, and Knowledge override with exact ownership', t => {
  const root = fixture(t);
  const base = join(root, 'base');
  const suite = join(root, 'suite');
  const extra = join(root, 'extra');
  const knowledge = join(root, 'knowledge');
  const output = join(root, 'host-context');
  put(base, 'AGENTS.md', 'base');
  put(base, 'rules/shared.md', 'base');
  put(base, '.git/config', 'not guidance');
  put(base, 'rules/.GIT', 'not guidance');
  put(suite, 'AGENTS.md', 'suite');
  put(suite, '.github/skills/adopt/SKILL.md', 'adopted');
  put(suite, '.github/skills/revoked/SKILL.md', 'explicitly disabled');
  put(suite, '.github/skills/other/SKILL.md', 'not included');
  put(suite, 'plugins/allowed/plugin.json', '{}');
  put(suite, 'plugins/private/plugin.json', '{}');
  put(extra, 'rules/shared.md', 'last consuming suite');
  put(knowledge, 'aperture/host-overlay/AGENTS.md', 'knowledge');
  put(knowledge, 'journal/secret.md', 'not host guidance');
  const loadout = {
    schemaVersion: 1,
    consumingSuites: [
      { id: 'filtered', scopes: { machines: ['worker-a'], profiles: ['planning'] },
        plugins: { include: ['allowed'] }, skills: { include: ['adopt', 'revoked'], disable: ['revoked'] } },
      { id: 'precedence' },
      { id: 'wrong-machine', scopes: { machines: ['worker-b'] } },
      { id: 'wrong-profile', scopes: { profiles: ['review'] } },
      { id: 'disabled', enabled: false },
    ],
  };
  const args = {
    targetKind: 'host', outputDir: output, baseLayer: { rootDir: base, slotOrRef: 'base-slot' },
    consumingLayers: [{ id: 'precedence', rootDir: extra }, { id: 'filtered', rootDir: suite, sourceRepoKey: 'forge:domain/suite' }],
    knowledgeLayer: { rootDir: knowledge, sourceRepoKey: 'forge:user/knowledge', blueprintSourceId: 'knowledge' },
    machineFacts: { machineId: 'worker-a' }, profile: 'planning', loadout,
  };
  const first = buildProjectedContext(args);
  const manifest = json(output, 'harness-provenance.json');
  assert.equal(first.projectionDigest, manifest.projectionDigest);
  assert.deepEqual(manifest.layers.map(({ layerIndex, layerKind, id, mappedSubpaths }) => [layerIndex, layerKind, id, mappedSubpaths]), [
    [1, 'base-suite', 'aperture-harness', ['.']],
    [2, 'consuming-suite', 'filtered', ['.']],
    [3, 'consuming-suite', 'precedence', ['.']],
    [4, 'knowledge-overlay', 'knowledge-overlay', ['aperture/host-overlay']],
  ]);
  assert.deepEqual(manifest.files, [
    { path: '.github/skills/adopt/SKILL.md', ownerLayerId: 'filtered', sourceRepoKey: 'forge:domain/suite',
      blueprintSourceId: null, sha256: sha256('adopted'), executable: false },
    { path: 'AGENTS.md', ownerLayerId: 'knowledge-overlay', sourceRepoKey: 'forge:user/knowledge',
      blueprintSourceId: 'knowledge', sha256: sha256('knowledge'), executable: false },
    { path: 'plugins/allowed/plugin.json', ownerLayerId: 'filtered', sourceRepoKey: 'forge:domain/suite',
      blueprintSourceId: null, sha256: sha256('{}'), executable: false },
    { path: 'rules/shared.md', ownerLayerId: 'precedence', sourceRepoKey: null,
      blueprintSourceId: null, sha256: sha256('last consuming suite'), executable: false },
  ]);
  assert.deepEqual(readdirSync(join(output, 'rules')), ['shared.md']);
  assert.deepEqual(readdirSync(output).sort(), ['.github', 'AGENTS.md', 'harness-provenance.json', 'plugins', 'rules']);
  assert.equal(lstatSync(join(output, 'AGENTS.md')).mode & 0o222, 0);
  if (process.platform !== 'win32') assert.equal(lstatSync(output).mode & 0o777, 0o500);
});

test('Projection digest is stable across loadout key order and replacement of a frozen generation', t => {
  const { args, output, root } = machineFixture(t);
  const first = buildProjectedContext({ ...args, loadout: { schemaVersion: 1, extra: { b: 1, a: 2 } } });
  const second = buildProjectedContext({ ...args, loadout: { extra: { a: 2, b: 1 }, schemaVersion: 1 } });
  assert.equal(first.projectionDigest, second.projectionDigest);
  assert.equal(json(output, 'harness-provenance.json').projectionDigest, second.projectionDigest);
  assert.deepEqual(readdirSync(root).filter(name => name.includes('.stage-') || name.includes('.previous-')), []);
});

test('A replacement retains the previous projection until its adapter drains the readers', t => {
  const { args, base, output } = machineFixture(t);
  put(base, 'skills/retained/SKILL.md', 'original instructions');
  const first = buildProjectedContext(args);
  put(base, 'skills/retained/SKILL.md', 'replacement instructions');
  const second = buildProjectedContext(args);
  assert.notEqual(second.projectionDigest, first.projectionDigest);
  assert.equal(read(output, 'skills/retained/SKILL.md'), 'replacement instructions');
  assert.equal(read(second.previousDir, 'skills/retained/SKILL.md'), 'original instructions');
  assert.equal(json(second.previousDir, 'harness-provenance.json').projectionDigest, first.projectionDigest);
  assert.equal(buildProjectedContext(args).previousDir, null);
  assert.equal(existsSync(second.previousDir), true);
  second.retirePrevious();
  second.retirePrevious();
  assert.equal(existsSync(second.previousDir), false);
  assert.equal(read(output, 'skills/retained/SKILL.md'), 'replacement instructions');
});

test('Machine Venue composes common, OS, and machine guidance without modifying home', t => {
  const { args, root, output, home, sync, machineFacts } = machineFixture(t);
  const knowledge = join(root, 'knowledge');
  put(knowledge, 'aperture/machine-venue/AGENTS.md', 'Common instructions.');
  put(knowledge, 'aperture/machine-venue/linux/AGENTS.md', 'OS instructions.');
  put(knowledge, 'aperture/machine-venue/worker-a/AGENTS.md', 'Machine instructions.');
  const mapPath = 'aperture/machine-venue';
  put(knowledge, `${mapPath}/linux/setting`, 'os');
  put(knowledge, `${mapPath}/worker-a/setting`, 'machine');
  put(knowledge, `${mapPath}/worker-b/private`, 'other machine');
  put(knowledge, `${mapPath}/win32/private`, 'other platform');
  const projected = buildProjectedContext({ ...args, knowledgeLayer: { rootDir: knowledge } });
  assert.deepEqual(projected.provenance.layers[1].mappedSubpaths, [mapPath, `${mapPath}/linux`, `${mapPath}/worker-a`]);
  const instructions = read(output, 'AGENTS.md');
  assert.match(instructions, /harness-provenance\.json[\s\S]+Base instructions\.[\s\S]+Common instructions\.[\s\S]+OS instructions\.[\s\S]+Machine instructions\./u);
  assert.equal(read(output, 'setting'), 'machine');
  assert.deepEqual(json(output, 'machine-facts.json'), { schemaVersion: 1, ...machineFacts });
  assert.deepEqual(readdirSync(output).sort(), ['AGENTS.md', 'harness-provenance.json', 'machine-facts.json', 'setting']);
  assert.throws(() => buildProjectedContext({ ...args, outputDir: join(home, 'projected') }), /home directory/u);
  put(sync, 'operator-data.txt', 'authorized sync writes remain possible');
  assert.deepEqual(readdirSync(home), ['sync']);
  assert.equal(read(sync, 'operator-data.txt'), 'authorized sync writes remain possible');
});

test('Machine overlay names cannot collide with common guidance or another platform', t => {
  const { args, root, output } = machineFixture(t);
  const knowledge = join(root, 'knowledge');
  const overlay = 'aperture/machine-venue';
  put(knowledge, `${overlay}/skills/private.md`, 'must not be projected');
  put(knowledge, `${overlay}/common/skills/shared.md`, 'shared guidance');
  for (const machineId of ['Skills', 'hooks', 'rules', 'linux', 'Win32', 'darwin']) {
    assert.throws(() => validateKnowledgeBlueprint({ machines: [{ machineId }] }), /reserved overlay name/u);
    assert.throws(() => buildProjectedContext({ ...args, machineFacts: { ...args.machineFacts, machineId } }), /reserved overlay name/u);
  }
  buildProjectedContext({ ...args, knowledgeLayer: { rootDir: knowledge } });
  assert.equal(existsSync(join(output, 'skills', 'private.md')), false);
  assert.equal(read(output, 'skills/shared.md'), 'shared guidance');
});

test('Traversal and a junction or symlink escape are refused before replacing a generation', t => {
  const { args, root, base, output } = machineFixture(t);
  const original = buildProjectedContext(args);
  assert.throws(() => buildProjectedContext({ ...args, baseLayer: { rootDir: base, subpath: '../outside' } }), /Unsafe path/u);
  assert.throws(() => parseApertureLoadout({
    schemaVersion: 1, knowledgeOverlay: { machineVenueSubpath: 'inside\\..\\outside' },
  }), /Unsafe path/u);
  mkdirSync(join(root, 'outside'));
  symlinkSync(join(root, 'outside'), join(base, 'escape'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => buildProjectedContext(args), /[Ss]ymlink/u);
  assert.equal(json(output, 'harness-provenance.json').projectionDigest, original.projectionDigest);
  assert.equal(existsSync(join(output, 'escape')), false);
  assert.deepEqual(readdirSync(root).filter(name => name.includes('.stage-') || name.includes('.previous-')), []);
});

test('The OCI Machine Venue adapter exposes only the read-only projection, its state, and declared data', t => {
  const { args, output, state, home, sync } = machineFixture(t);
  buildProjectedContext(args);
  const options = { machineId: 'worker-a', projectedDir: output, stateDir: state, homeDir: home,
    authorizedRoots: [sync], image: 'registry.example.org/aperture/venue:1' };
  const spec = buildMachineVenueContainerSpec(options);
  assert.deepEqual(spec.mounts, [
    { source: output, target: '/workspace', readOnly: true },
    { source: state, target: '/state', readOnly: false },
    { source: sync, target: '/data/1', readOnly: false },
  ]);
  assert.throws(() => buildMachineVenueContainerSpec({ ...options, authorizedRoots: [home] }), /expose home/u);
  assert.throws(() => buildMachineVenueContainerSpec({ ...options, stateDir: home }), /expose home/u);
});

test('Refresh rebuilds projected data, commits metadata once and refuses writable or unauthorized Venues', async t => {
  const { args, base, output } = machineFixture(t);
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const events = [];
  let assembled;
  let dirty = true;
  const cp = createControlPlane({ stateStore: state, listLiveProviders: () => [], onEvent: ev => events.push(ev),
    refreshProjectedVenue: () => {
      if (dirty) assembled = buildProjectedContext(args);
      dirty = false;
      return assembled;
    } });
  function call(op, params, actor = admin) { return cp.dispatch({ op, params }, actor); }
  reconcileBlueprintToGateway({ blueprint: { machines: [
    { machineId: 'worker-a', machineVenue: { enabled: true, authorizedPaths: args.machineFacts.authorizedPaths } },
  ] }, stateStore: state });
  assert.equal(state.getVenue('worker-a').kind, 'machine-harness');
  const params = { venueId: 'worker-a' };
  assert.equal((await call('venues.refresh', params, { ...user, allowedMachines: ['worker-b'] })).code, 'forbidden');
  const initial = await call('venues.refresh', params);
  assert.equal(initial.ok, true, JSON.stringify(initial));
  put(base, 'rules/new.md', 'new guidance');
  dirty = true;
  const changed = await call('venues.refresh', params);
  assert.equal(changed.ok, true, JSON.stringify(changed));
  const saved = state.getVenue('worker-a');
  assert.notEqual(saved.projectionDigest, initial.result.projectionDigest);
  assert.notEqual(saved.customizationNonce, initial.result.customizationNonce);
  assert.equal(saved.projectionDigest, json(output, 'harness-provenance.json').projectionDigest);
  assert.equal(read(output, 'rules/new.md'), 'new guidance');
  assert.deepEqual(saved.authorizedPaths, args.machineFacts.authorizedPaths);
  assert.deepEqual(saved.provenanceSummary, { layerIds: ['aperture-harness'], fileCount: 3 });
  assert.equal((await call('venues.refresh', params)).result.unchanged, true);
  assert.equal(events.filter(event => event.type === 'venue.refreshed').length, 2);
  assert.equal(events.at(-1).customizationNonce, saved.customizationNonce);
  state.upsertVenue({ venueId: 'writable', machineId: 'worker-a', kind: 'worktree', prefix: 'src' });
  const refused = await call('venues.refresh', { venueId: 'writable' });
  assert.equal(refused.code, 'invalid-input');
  assert.match(refused.message, /in its own worktree/u);
  assert.equal(state.getVenue('writable').customizationNonce, undefined);
});

test('A home escape hatch requires Blueprint opt-in and fresh authorized admin approval', async t => {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const cp = createControlPlane({ stateStore: state, listLiveProviders: () => [] });
  const call = (op, params, actor = admin) => cp.dispatch({ op, params }, actor);
  state.upsertSession({ sessionId: 'session-a', machineId: 'worker-a', owner: admin.principal, status: 'active' });
  const record = { venueId: 'home-a', machineId: 'worker-a', prefix: 'home_a', kind: 'home-escape-hatch' };
  const attachment = { venueId: 'home-a', sessionId: 'session-a' };
  const spoofed = { schemaVersion: 1, homeEscapeHatch: { allowHomeEscapeHatch: true } };
  assert.equal(dispatchStateRpc(state, { op: 'machines.heartbeat', params: {
    machineId: 'worker-a', blueprintVenuePolicy: spoofed, metadata: { blueprintVenuePolicy: spoofed },
  } }, user).ok, true);
  assert.equal((await call('venues.upsert', { ...record, operatorApproved: true })).code, 'forbidden');
  reconcileBlueprintToGateway({ blueprint: { machines: [
    { machineId: 'worker-a', homeEscapeHatch: { allowHomeEscapeHatch: true, requireOperatorApproval: false } },
  ] }, stateStore: state });
  assert.equal((await call('venues.upsert', record)).code, 'forbidden');
  assert.equal((await call('venues.upsert', { ...record, operatorApproved: true }, user)).code, 'forbidden');
  assert.equal((await call('venues.upsert', { ...record, operatorApproved: true })).ok, true);
  assert.equal((await call('venues.attach', { ...attachment, venueId: 'worker-a', operatorApproved: true })).code, 'not-found');
  assert.equal((await call('venues.attach', attachment)).code, 'forbidden');
  assert.equal((await call('venues.attach', { ...attachment, operatorApproved: true }, user)).code, 'forbidden');
  assert.deepEqual(state.listAttachments(), []);
  assert.throws(() => state.attachVenue({ ...attachment, operatorApproved: true }), { code: 'forbidden' });
  const accepted = await call('venues.attach', { ...attachment, operatorApproved: true });
  assert.equal(accepted.ok, true, JSON.stringify(accepted));
  assert.equal(accepted.result.status, 'pending');
  reconcileBlueprintToGateway({ blueprint: { machines: [{ machineId: 'worker-a' }] }, stateStore: state });
  assert.equal((await call('venues.attach', { ...attachment, operatorApproved: true })).code, 'forbidden');
});

test('Only an authorized Knowledge mirror owner can refresh and the Gateway requires a configured builder', async t => {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  state.upsertVenue({ venueId: 'knowledge', machineId: 'worker-a', kind: 'knowledge-ro', prefix: 'knowledge', owner: user.principal });
  const params = { venueId: 'knowledge' };
  const options = { stateStore: state, listLiveProviders: () => [] };
  const noBuilder = createControlPlane(options);
  assert.equal((await noBuilder.dispatch({ op: 'venues.refresh', params }, user)).code, 'unavailable');
  const control = createControlPlane({ ...options, refreshProjectedVenue: () => ({ projectionDigest: sha256('new mirror') }) });
  assert.equal((await control.dispatch({ op: 'venues.refresh', params }, { ...user, principal: 'other' })).code, 'forbidden');
  const refreshed = await control.dispatch({ op: 'venues.refresh', params }, user);
  assert.equal(refreshed.result.projectionDigest, sha256('new mirror'));
  assert.equal(state.getVenue('knowledge').customizationNonce, refreshed.result.customizationNonce);
});

function policyFixture(t, refreshProjectedVenue, options = {}) {
  const state = createGatewayStateStore();
  t.after(() => state.close());
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [], refreshProjectedVenue, ...options });
  const venueId = 'worker-a';
  const sessionId = 'session-a';
  state.upsertSession({ sessionId, machineId: venueId, status: 'active', owner: admin.principal });
  const reconcile = (policy, extra = {}) => reconcileBlueprintToGateway({ stateStore: state, blueprint: {
    machines: policy ? [{ machineId: venueId, machineVenue: { enabled: true, ...policy } }] : [],
    ...extra,
  } });
  const dispatch = (op, params = {}, actor = admin) => control.dispatch({ op, params }, actor);
  const refresh = () => dispatch('venues.refresh', { venueId });
  const attach = () => dispatch('venues.attach', { venueId, sessionId });
  return { state, venueId, sessionId, reconcile, dispatch, refresh, attach };
}

test('Machine Venue readiness binds attachments to the effective Blueprint policy applied by refresh', async t => {
  const content = sha256('same projection bytes');
  const applied = [];
  const f = policyFixture(t, (_venue, options) => {
    applied.push(options.desiredPolicyDigest);
    return { projectionDigest: content };
  });
  f.reconcile({ authorizedPaths: ['/data/first'], consumingSuites: ['suite-a'] });
  const first = await f.refresh();
  assert.equal(first.result.appliedPolicyDigest, f.state.getMachine(f.venueId).blueprintVenuePolicy.desiredPolicyDigest);
  f.reconcile({ consumingSuites: ['suite-a'], authorizedPaths: ['/data/first'], nextOption: 'ignored' });
  assert.equal(f.state.getMachine(f.venueId).blueprintVenuePolicy.desiredPolicyDigest, first.result.appliedPolicyDigest);
  f.reconcile({ authorizedPaths: [], consumingSuites: ['suite-b'], profile: 'review' });
  assert.equal((await f.attach()).code, 'unavailable');
  const updated = await f.refresh();
  assert.equal(updated.result.projectionDigest, content);
  assert.notEqual(updated.result.appliedPolicyDigest, first.result.appliedPolicyDigest);
  assert.deepEqual(applied, [first.result.appliedPolicyDigest, updated.result.appliedPolicyDigest]);
  assert.deepEqual(updated.result.authorizedPaths, []);
  assert.equal((await f.attach()).result.status, 'pending');
});

test('Observatory and Venue listing hide the same owner- or machine-restricted records', async t => {
  const f = policyFixture(t);
  f.reconcile({ authorizedPaths: ['/data/machine-only'] });
  f.state.upsertVenue({ venueId: 'private-mirror', machineId: f.venueId, kind: 'knowledge-ro', prefix: 'mirror',
    authorizedPaths: ['/data/owner-only'], provenanceSummary: { layerIds: ['private'] }, owner: 'other' });
  f.state.upsertMachine({ machineId: 'worker-b', blueprintVenuePolicy: {
    schemaVersion: 1, homeEscapeHatch: { allowHomeEscapeHatch: true },
  } });
  f.state.upsertVenue({ venueId: 'private-home', machineId: 'worker-b', kind: 'home-escape-hatch', prefix: 'home_b',
    authorizedPaths: ['/data/home-only'] }, { authorizedHomeApproval: true });
  f.state.upsertVenue({ venueId: 'shared-mirror', machineId: f.venueId, kind: 'knowledge-ro', prefix: 'shared' });
  f.state.attachVenue({ venueId: 'private-mirror', sessionId: f.sessionId, runtimeConfirmed: true });
  const list = await f.dispatch('venues.list', {}, user);
  const snapshot = await f.dispatch('observatory.snapshot', {}, user);
  assert.deepEqual(snapshot.result.venues, list.result);
  assert.deepEqual(list.result.map(venue => venue.venueId), ['shared-mirror', f.venueId]);
  assert.deepEqual(snapshot.result.attachments, []);
  assert.deepEqual(snapshot.result.sessions[0].attachments, []);
  assert.doesNotMatch(JSON.stringify(snapshot.result), /\/data\/(?:owner|home)-only/u);
  const otherMachine = { ...user, allowedMachines: ['worker-b'] };
  const limited = await f.dispatch('observatory.snapshot', {}, otherMachine);
  assert.doesNotMatch(JSON.stringify(limited.result), /\/data\/machine-only/u);
});

test('Venue listing paginates after hiding unauthorized entries', async t => {
  const f = policyFixture(t);
  for (const [venueId, owner] of [
    ['a-hidden', 'another-owner'], ['b-visible', user.principal], ['c-hidden', 'another-owner'], ['d-visible', user.principal],
  ]) {
    f.state.upsertVenue({ venueId, machineId: f.venueId, kind: 'knowledge-ro', prefix: venueId.replace('-', '_'), owner });
  }
  const page = async params => (await f.dispatch('venues.list', { kind: 'knowledge-ro', ...params }, user)).result.map(v => v.venueId);
  assert.deepEqual(await page({ limit: 1 }), ['b-visible']);
  assert.deepEqual(await page({ offset: 1, limit: 1 }), ['d-visible']);
  assert.deepEqual(await page({ offset: 2, limit: 1 }), []);
  assert.deepEqual(await page({ offset: -1, limit: 0 }), ['b-visible', 'd-visible']);
});

test('Attachment and session listings omit hidden Venues before attachment pagination', async t => {
  let now = 1_000_000;
  const state = createGatewayStateStore({ nowMs: () => now++ });
  t.after(() => state.close());
  const control = createControlPlane({ stateStore: state, listLiveProviders: () => [] });
  state.upsertSession({ sessionId: 'session-a', machineId: 'worker-a', owner: user.principal });
  for (const [venueId, machineId, owner] of [
    ['public-mirror', 'worker-a', user.principal],
    ['other-owner', 'worker-a', 'another-owner'],
    ['other-machine', 'worker-b', user.principal],
  ]) {
    state.upsertVenue({ venueId, machineId, kind: 'knowledge-ro', prefix: venueId.replace('-', '_'), owner });
    state.attachVenue({ sessionId: 'session-a', venueId, runtimeConfirmed: true });
  }
  const attachments = await control.dispatch({ op: 'attachments.list', params: { limit: 1 } }, user);
  assert.deepEqual(attachments.result.map(a => a.venueId), ['public-mirror']);
  const later = await control.dispatch({ op: 'attachments.list', params: { limit: 1, offset: 1 } }, user);
  assert.deepEqual(later.result, []);
  const sessions = await control.dispatch({ op: 'sessions.list' }, user);
  assert.deepEqual(sessions.result[0].attachments.map(a => a.venueId), ['public-mirror']);
});

test('Refresh applies revoked data paths and provenance changes even when projection bytes are unchanged', async t => {
  const content = sha256('same mirror');
  let metadata = { authorizedPaths: ['/data/keep', '/data/revoked'], provenanceSummary: { layerIds: ['old'] } };
  const f = policyFixture(t, () => ({ projectionDigest: content, ...metadata }));
  const venueId = 'mirror';
  f.state.upsertVenue({ venueId, machineId: f.venueId, kind: 'knowledge-ro', prefix: 'mirror' });
  const refresh = () => f.dispatch('venues.refresh', { venueId });
  const first = await refresh();
  metadata = { authorizedPaths: ['/data/keep'], provenanceSummary: { layerIds: ['new'] } };
  const changed = await refresh();
  assert.equal(changed.result.unchanged, false);
  assert.notEqual(changed.result.customizationNonce, first.result.customizationNonce);
  assert.deepEqual(changed.result.authorizedPaths, metadata.authorizedPaths);
  assert.deepEqual(changed.result.provenanceSummary, metadata.provenanceSummary);
  const replay = await refresh();
  assert.equal(replay.result.unchanged, true);
  assert.equal(replay.result.revision, changed.result.revision);
});

test('Pending Machine Venue attachment cannot be confirmed after Blueprint removal', async t => {
  const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }));
  f.reconcile({});
  assert.equal((await f.refresh()).ok, true);
  const pending = await f.attach();
  assert.equal(pending.result.status, 'pending');
  f.reconcile(null);
  assert.throws(() => f.state.confirmAttachment(pending.result.attachmentId), { code: 'unavailable' });
  assert.equal(f.state.listAttachments()[0].status, 'pending');
});

test('Blueprint reconciliation detects an incompatible Machine Venue handle before writing state', t => {
  const f = policyFixture(t);
  f.state.upsertVenue({ venueId: 'worker-b', machineId: f.venueId, kind: 'static', prefix: 'static_b' });
  const machines = f.state.listMachines();
  const venues = f.state.listVenues();
  assert.throws(() => f.reconcile(null, { machines: [
    { machineId: f.venueId, machineVenue: { enabled: true } },
    { machineId: 'worker-b', machineVenue: { enabled: true } },
  ] }), { code: 'conflict' });
  assert.deepEqual(f.state.listMachines(), machines);
  assert.deepEqual(f.state.listVenues(), venues);
});

test('A direct home workspace requires policy and operator approval regardless of Venue kind', async t => {
  const f = policyFixture(t);
  const record = { machineId: f.venueId, venueId: 'standalone', kind: 'static', prefix: 'standalone',
    workspace: 'c:/users/example/' };
  // An existing Venue can predate the machine reporting its home.
  f.state.upsertVenue(record);
  f.state.upsertMachine({ machineId: f.venueId, platform: { os: 'windows', homeDir: 'C:\\Users\\Example' } });
  const attach = { venueId: record.venueId, sessionId: f.sessionId };
  assert.equal((await f.dispatch('venues.attach', { ...attach, operatorApproved: true })).code, 'forbidden');
  f.reconcile({}, { machines: [{ machineId: f.venueId, os: 'windows', homeEscapeHatch: { allowHomeEscapeHatch: true } }] });
  assert.equal((await f.dispatch('venues.upsert', { ...record, operatorApproved: true }, user)).code, 'forbidden');
  assert.equal((await f.dispatch('venues.upsert', { ...record, operatorApproved: true })).ok, true);
  assert.equal((await f.dispatch('venues.attach', attach)).code, 'forbidden');
  const pending = await f.dispatch('venues.attach', { ...attach, operatorApproved: true });
  assert.equal(pending.result.status, 'pending');
  f.reconcile(null);
  assert.throws(() => f.state.confirmAttachment(pending.result.attachmentId), { code: 'forbidden' });
});

test('Projected executable scripts retain execute permission and mode-only changes refresh the digest',
  { skip: process.platform === 'win32' && 'Windows ACLs do not expose POSIX execute bits' }, t => {
    const { args, base, output } = machineFixture(t);
    const hook = put(base, 'hooks/check.sh', '#!/bin/sh\nexit 0\n');
    chmodSync(hook, 0o644);
    const before = buildProjectedContext(args);
    chmodSync(hook, 0o744);
    const after = buildProjectedContext(args);
    const hookMode = result => result.provenance.files.find(file => file.path === 'hooks/check.sh');
    assert.equal(hookMode(before).sha256, hookMode(after).sha256);
    assert.equal(hookMode(before).executable, false);
    assert.equal(hookMode(after).executable, true);
    assert.notEqual(before.projectionDigest, after.projectionDigest);
    assert.equal(lstatSync(join(output, 'hooks', 'check.sh')).mode & 0o777, 0o500);
    after.retirePrevious();
  });

test('Changing the normalized OS invalidates an otherwise identical applied Machine Venue policy', async t => {
  const f = policyFixture(t, () => ({ projectionDigest: sha256('unchanged') }));
  const declare = os => f.reconcile(null, { machines: [{ machineId: f.venueId, os, machineVenue: { enabled: true } }] });
  declare('Linux');
  const before = await f.refresh();
  declare('linux');
  assert.equal(f.state.getMachine(f.venueId).blueprintVenuePolicy.desiredPolicyDigest, before.result.appliedPolicyDigest);
  declare('Windows');
  assert.notEqual(f.state.getMachine(f.venueId).blueprintVenuePolicy.desiredPolicyDigest, before.result.appliedPolicyDigest);
  assert.equal((await f.attach()).code, 'unavailable');
  assert.equal((await f.refresh()).ok, true);
  assert.equal((await f.attach()).result.status, 'pending');
});

test('OS reconciliation updates the existing Venue platform without resetting its prefix, projection, or live lease', async t => {
  const f = policyFixture(t, () => ({ projectionDigest: sha256('active projection') }));
  f.reconcile({});
  assert.equal((await f.refresh()).ok, true);
  const pending = await f.attach();
  f.state.confirmAttachment(pending.result.attachmentId);
  const before = f.state.getVenue(f.venueId);
  f.reconcile(null, { machines: [{ machineId: f.venueId, os: 'win32', machineVenue: { enabled: true } }] });
  const updated = f.state.getVenue(f.venueId);
  assert.equal(updated.platform, 'win32');
  for (const field of ['prefix', 'projectionDigest', 'appliedPolicyDigest', 'lease', 'state']) {
    assert.deepEqual(updated[field], before[field]);
  }
});

test('Completed attachment and detachment replays survive revocation but pending replays do not', async t => {
  const f = policyFixture(t, () => ({ projectionDigest: sha256('active projection') }));
  const reserve = idempotencyKey => f.dispatch('venues.attach', { venueId: f.venueId, sessionId: f.sessionId, idempotencyKey });
  f.reconcile({});
  assert.equal((await f.refresh()).ok, true);
  const first = await reserve('first');
  const attached = f.state.confirmAttachment(first.result.attachmentId);
  f.reconcile(null);
  const { capability, ...replayedAttachment } = (await reserve('first')).result;
  assert.deepEqual(replayedAttachment, attached);
  assert.equal(capability.venueId, attached.venueId);
  const detached = f.state.detachVenue({ attachmentId: attached.attachmentId, cleanupConfirmed: true });
  const { capability: detachedCapability, ...replayedDetach } = (await reserve('first')).result;
  assert.deepEqual(replayedDetach, detached);
  assert.equal(detachedCapability.status, 'detached');
  f.reconcile({});
  assert.equal((await reserve('second')).result.status, 'pending');
  f.reconcile(null);
  assert.equal((await reserve('second')).code, 'unavailable');
});

test('Resume releases an invalidated pending attachment only after the provider confirms cleanup', async t => {
  for (const cleanupConfirmed of [true, false]) {
    const operations = [];
    const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }), {
      listLiveProviders: () => [{ role: 'provider', machineId: 'worker-a' }],
      openHubStream: async ({ service, registrationId }) => {
        let onData;
        return { ok: true, providerRegistrationId: registrationId ?? `${service}-registration`, stream: {
          onData: handler => { onData = handler; }, onClose() {}, end() {},
          write(bytes) {
            const request = JSON.parse(String(bytes));
            operations.push(request);
            if (request.op === 'venue.attach') f.reconcile(null);
            if (request.op === 'venue.detach') assert.equal(f.state.listAttachments()[0].status, 'pending');
            onData(Buffer.from(`${JSON.stringify({ ok: request.op !== 'venue.detach' || cleanupConfirmed })}\n`));
          },
        } };
      },
    });
    f.reconcile({});
    assert.equal((await f.refresh()).ok, true);
    f.state.upsertHost({ hostId: 'host-a', machineId: f.venueId, status: 'online', owner: admin.principal });
    f.state.upsertSession({ sessionId: f.sessionId, machineId: f.venueId, owner: admin.principal, status: 'suspended',
      metadata: { hostId: 'host-a', suspendedVenueIds: [f.venueId] } });
    const res = await f.dispatch('sessions.resume', { sessionId: f.sessionId });
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.deepEqual(operations.map(rpc => rpc.op), ['session.resume', 'venue.attach', 'venue.detach']);
    assert.equal(operations[2].leaseId, operations[1].leaseId);
    assert.equal(res.result.reattachErrors[0].code, 'unavailable');
    assert.equal(f.state.listAttachments()[0].status, cleanupConfirmed ? 'detached' : 'pending');
    assert.equal(f.state.getVenue(f.venueId).state, cleanupConfirmed ? 'available' : 'draining');
  }
});

test('Failed attachment confirmation cleans up only the exact Venue runtime across a handover', async t => {
  for (const originalReachable of [true, false]) {
    const calls = [];
    const rpc = [];
    const original = 'venue-original';
    const replacement = 'venue-replacement';
    let active = original;
    const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }), {
      listLiveProviders: () => [
        { registrationId: 'other-venue', generation: 3, metadata: { venueId: 'worker-b' } },
        { registrationId: active, generation: 1, metadata: { venueId: 'worker-a' } },
      ],
      async openHubStream({ registrationId, providerVenueId }) {
        calls.push({ registrationId, providerVenueId });
        if (active === replacement && registrationId === original && !originalReachable) {
          return { ok: false, code: 'provider-not-found' };
        }
        const selected = registrationId ?? active;
        let onData;
        return { ok: true, providerRegistrationId: selected, providerVenueId: 'worker-a', stream: {
          onData: handler => { onData = handler; }, onClose() {}, end() {},
          write(bytes) {
            const request = JSON.parse(String(bytes));
            rpc.push({ request, selected });
            if (request.op === 'venue.attach') {
              active = replacement;
              f.reconcile(null);
            }
            onData(Buffer.from(`${JSON.stringify({ ok: true, providerRegistrationId: replacement })}\n`));
          },
        } };
      },
    });
    f.reconcile({});
    assert.equal((await f.refresh()).ok, true);
    assert.equal((await f.attach()).code, 'unavailable');
    assert.deepEqual(calls, Array(2).fill({ registrationId: original, providerVenueId: f.venueId }));
    assert.deepEqual(rpc.map(({ selected, request }) => [selected, request.op]),
      originalReachable ? [[original, 'venue.attach'], [original, 'venue.detach']] : [[original, 'venue.attach']]);
    if (originalReachable) assert.equal(rpc[1].request.leaseId, rpc[0].request.leaseId);
    assert.equal(f.state.listAttachments()[0].status, originalReachable ? 'detached' : 'pending');
    const venue = f.state.getVenue(f.venueId);
    assert.equal(venue.state, originalReachable ? 'available' : 'draining');
    assert.equal(venue.lease?.leaseId, originalReachable ? undefined : rpc[0].request.leaseId);
  }
});

test('Detach retries retain the original registration after failed cleanup and control-plane reconstruction', async t => {
  const seen = [];
  let reachable = true;
  const registrationId = 'original-venue';
  const replacement = 'replacement-venue';
  const options = {
    listLiveProviders: () => [{ registrationId: reachable ? registrationId : replacement, metadata: { venueId: 'worker-a' } }],
    async openHubStream({ registrationId: selected, providerVenueId }) {
      seen.push({ selected, providerVenueId });
      if (selected === registrationId && !reachable) return { ok: false, code: 'provider-not-found' };
      let onData;
      return { ok: true, providerRegistrationId: selected ?? replacement, providerVenueId: 'worker-a', stream: {
        onData: handler => { onData = handler; }, onClose() {}, end() {},
        write(bytes) {
          if (JSON.parse(String(bytes)).op === 'venue.attach') {
            assert.equal(f.state.listAttachments()[0].providerTarget.registrationId, registrationId);
            reachable = false;
            f.reconcile(null);
          }
          onData(Buffer.from('{"ok":true}\n'));
        },
      } };
    },
  };
  const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }), options);
  f.reconcile({});
  assert.equal((await f.refresh()).ok, true);
  assert.equal((await f.attach()).code, 'unavailable');
  const [pending] = f.state.listAttachments();
  const resumedControl = createControlPlane({ ...options, stateStore: f.state });
  const detach = () => resumedControl.dispatch({ op: 'venues.detach', params: { attachmentId: pending.attachmentId } }, admin);
  assert.equal((await detach()).code, 'detach-unconfirmed');
  assert.equal(f.state.getVenue(f.venueId).lease.leaseId, pending.leaseId);
  assert.equal(f.state.getVenue(f.venueId).state, 'draining');
  reachable = true;
  assert.equal((await detach()).result.status, 'detached');
  assert.equal(f.state.getVenue(f.venueId).lease, null);
  assert.deepEqual(seen, Array(4).fill({ selected: registrationId, providerVenueId: f.venueId }));
});

function memoryCarrier(hub, onFrame = () => {}) {
  const outbound = new PassThrough();
  const inbound = new PassThrough();
  const connection = hub.attachStdio(outbound, inbound);
  let receive;
  let closed;
  let ended = false;
  inbound.on('data', createLengthPrefixedParser(bytes => {
    receive?.(bytes);
    onFrame(decodeFrame(bytes));
  }));
  return {
    send: bytes => outbound.write(packLengthPrefixed(bytes)),
    onFrame: fn => { receive = fn; },
    onClose: fn => { closed = fn; },
    close() {
      if (ended) return;
      ended = true;
      connection.teardown();
      outbound.end();
      inbound.end();
      closed?.();
    },
  };
}

async function runtimeFixture(t) {
  const state = createGatewayStateStore();
  const hub = createGatewayHub({
    stateStore: state, closeStateStore: true,
    verifyAuth: ({ machineId }) => ({ ok: true, principal: machineId, roles: ['admin'] }),
  });
  let carrier;
  let openings = 0;
  const reconnected = Promise.withResolvers();
  const worker = createGatewayConnector({
    machineId: 'worker-a', auth: { scheme: 'bearer', token: 'test-runtime' }, minReconnectMs: 1,
    openCarrier: () => {
      const reconnect = ++openings > 1;
      carrier = memoryCarrier(hub, frame => {
        if (reconnect && frame.message?.op === 'register-ok') reconnected.resolve(frame.message.registrationId);
      });
      return carrier;
    },
  });
  const operator = createGatewayConnector({
    machineId: 'operator', auth: { scheme: 'bearer', token: 'test-operator' }, openCarrier: () => memoryCarrier(hub),
  });
  const control = createGatewayControlClient({ connector: operator });
  t.after(async () => {
    control.close();
    await Promise.all([worker.close(), operator.close()]);
    await hub.close();
  });
  state.upsertSession({ sessionId: 'session-a', machineId: 'operator', owner: 'operator' });
  state.upsertVenue({ venueId: 'venue-a', machineId: 'worker-a', prefix: 'venue_a', owner: 'operator',
    metadata: { standaloneProvider: true } });
  await Promise.all([worker.start(), operator.start()]);
  const operations = [];
  const register = (generation = 1) => worker.registerProvider({
    service: 'venue', role: 'provider', generation, metadata: { venueId: 'venue-a' },
    onStream(stream) {
      stream.onData(bytes => {
        const request = JSON.parse(String(bytes));
        operations.push([generation, request.op, request.leaseId]);
        stream.write(Buffer.from('{"ok":true}\n'));
      });
      return { ok: true };
    },
  });
  const attach = () => control.call('venues.attach', { venueId: 'venue-a', sessionId: 'session-a' });
  const detach = attachmentId => control.call('venues.detach', { attachmentId });
  async function reconnect() {
    const guard = setTimeout(() => reconnected.reject(new Error('Carrier did not reconnect')), 1000);
    try { carrier.close(); return await reconnected.promise; }
    finally { clearTimeout(guard); }
  }
  return { state, operations, register, attach, detach, reconnect };
}

test('Venue cleanup survives a carrier reconnect of the same authenticated runtime', async t => {
  const f = await runtimeFixture(t);
  const provider = await f.register();
  const originalRegistration = provider.registrationId;
  const attached = await f.attach();
  assert.ok(attached.providerTarget.providerInstanceId);
  assert.equal(attached.providerTarget.providerPrincipal, 'worker-a');
  assert.notEqual(await f.reconnect(), originalRegistration);
  await f.register(2);
  assert.equal((await f.detach(attached.attachmentId)).status, 'detached');
  assert.deepEqual(f.operations, [[1, 'venue.attach', attached.leaseId], [1, 'venue.detach', attached.leaseId]]);
  assert.equal(f.state.getVenue('venue-a').lease, null);
});

test('Venue cleanup rejects a replacement runtime for the same machine and Venue', async t => {
  const f = await runtimeFixture(t);
  const original = await f.register();
  const attached = await f.attach();
  await f.register();
  await f.register(2);
  await original.deregister();
  await assert.rejects(() => f.detach(attached.attachmentId), { code: 'detach-unconfirmed' });
  assert.deepEqual(f.operations, [[1, 'venue.attach', attached.leaseId]]);
  const retained = f.state.getVenue('venue-a');
  assert.equal(retained.state, 'draining');
  assert.equal(retained.lease.leaseId, attached.leaseId);
});

function attachTestTransport(onOpen = () => {}, onWrite = () => {}) {
  return {
    listLiveProviders: () => [{ registrationId: 'exact-runtime' }],
    async openHubStream() {
      onOpen();
      let respond;
      return { ok: true, providerRegistrationId: 'exact-runtime', stream: {
        onData: handler => { respond = handler; }, onClose() {}, end() {},
        write(bytes) {
          onWrite(JSON.parse(String(bytes)));
          respond(Buffer.from('{"ok":true}\n'));
        },
      } };
    },
  };
}

test('Provider bind rechecks Machine Venue and home approval after the stream opens', async t => {
  for (const kind of ['machine-harness', 'home-escape-hatch', 'static']) {
    const calls = [];
    const transport = attachTestTransport(() => f.reconcile(null), req => calls.push(req));
    const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }), transport);
    const venueId = kind === 'machine-harness' ? f.venueId : 'home-a';
    if (kind === 'machine-harness') {
      f.reconcile({});
      assert.equal((await f.refresh()).ok, true);
    } else {
      f.reconcile(null, { machines: [
        { machineId: f.venueId, homeDir: '/home/example', homeEscapeHatch: { allowHomeEscapeHatch: true } },
      ] });
      f.state.upsertVenue({ venueId, machineId: f.venueId, kind, prefix: 'home_a', workspace: '/home/example' },
        { authorizedHomeApproval: true });
    }
    const result = await f.dispatch('venues.attach', { venueId, sessionId: f.sessionId, operatorApproved: true });
    assert.equal(result.code, kind === 'machine-harness' ? 'unavailable' : 'forbidden');
    assert.deepEqual(calls, []);
    assert.equal(f.state.getVenue(venueId).lease, null);
  }
});

test('A provider binding write failure cancels an unsent reservation and permits the same idempotency key', async t => {
  const operations = [];
  const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }),
    attachTestTransport(undefined, req => operations.push(req.op)));
  f.reconcile({});
  assert.equal((await f.refresh()).ok, true);
  const bind = f.state.bindAttachmentProvider;
  f.state.bindAttachmentProvider = () => { throw new Error('injected binding persistence failure'); };
  const attach = () => f.dispatch('venues.attach', { venueId: f.venueId, sessionId: f.sessionId, idempotencyKey: 'same-request' });
  const failed = await attach();
  assert.equal(failed.code, 'write-failed');
  assert.match(failed.message, /was not sent/u);
  assert.deepEqual(operations, []);
  assert.equal(f.state.getVenue(f.venueId).lease, null);
  assert.equal(f.state.getVenue(f.venueId).state, 'available');
  f.state.bindAttachmentProvider = bind;
  const retried = await attach();
  assert.equal(retried.result.status, 'attached');
  assert.deepEqual(operations, ['venue.attach']);
});

test('A retry rejected before sending preserves a legacy pending attachment and its lease', async t => {
  const opens = [];
  const f = policyFixture(t, () => ({ projectionDigest: sha256('projected') }), {
    listLiveProviders: () => [{ registrationId: 'refusing-provider' }],
    async openHubStream({ registrationId }) {
      opens.push(registrationId);
      return { ok: false, code: 'provider-not-found', message: 'Provider went offline' };
    },
  });
  f.reconcile({});
  assert.equal((await f.refresh()).ok, true);
  const params = { venueId: f.venueId, sessionId: f.sessionId, idempotencyKey: 'legacy-pending' };
  const pending = f.state.attachVenue({ ...params, owner: admin.principal });
  assert.equal(pending.providerTarget, undefined);
  const lease = f.state.getVenue(f.venueId).lease;
  const failed = await f.dispatch('venues.attach', params);
  assert.equal(failed.code, 'provider-not-found');
  assert.deepEqual(opens, ['refusing-provider']);
  const venue = f.state.getVenue(f.venueId);
  assert.equal(venue.state, 'draining');
  assert.deepEqual(venue.lease, lease);
  assert.deepEqual(f.state.listAttachments(), [pending]);
});

test('Control and state machine read RPCs redact out-of-scope policies, including for scoped admins', async t => {
  const f = policyFixture(t);
  f.reconcile({ authorizedPaths: ['/data/private'], syncRoots: ['/data/sync'] });
  for (const actor of [user, admin]) {
    const excluded = { ...actor, allowedMachines: ['worker-b'] };
    for (const [op, params] of [['machines.list', {}], ['machines.get', { machineId: f.venueId }]]) {
      const stateRead = who => dispatchStateRpc(f.state, { op, params }, who);
      for (const [allowed, denied] of [[await f.dispatch(op, params, actor), await f.dispatch(op, params, excluded)],
        [stateRead(actor), stateRead(excluded)]]) {
        const machine = response => Array.isArray(response.result) ? response.result[0] : response.result;
        assert.deepEqual(machine(allowed).blueprintVenuePolicy.machineVenue.authorizedPaths, ['/data/private']);
        assert.equal(machine(denied).blueprintVenuePolicy, undefined);
        assert.doesNotMatch(JSON.stringify(denied), /\/data\/(?:private|sync)/u);
      }
    }
  }
});

test('Reconciliation removes revoked policy fields but preserves Gateway-only N+1 fields', t => {
  const f = policyFixture(t);
  f.state.upsertMachine({ machineId: f.venueId, blueprintVenuePolicy: {
    schemaVersion: 1, desiredPolicyDigest: sha256('prior'), futureRoot: { value: 'retained' },
    machineVenue: { enabled: true, authorizedPaths: ['/data/revoked'], syncRoots: ['/data/revoked'],
      profile: 'review', consumingSuites: ['revoked'], futureMounts: ['later'] },
    homeEscapeHatch: { allowHomeEscapeHatch: true, requireOperatorApproval: false, futureConsent: 'later' },
  } });
  f.reconcile({});
  const policy = f.state.getMachine(f.venueId).blueprintVenuePolicy;
  assert.deepEqual(policy.futureRoot, { value: 'retained' });
  assert.deepEqual(policy.machineVenue, { enabled: true, futureMounts: ['later'] });
  assert.deepEqual(policy.homeEscapeHatch, { allowHomeEscapeHatch: false, requireOperatorApproval: true, futureConsent: 'later' });
  f.reconcile(null);
  assert.deepEqual(f.state.getMachine(f.venueId).blueprintVenuePolicy, {
    futureRoot: { value: 'retained' }, machineVenue: { futureMounts: ['later'] }, homeEscapeHatch: { futureConsent: 'later' },
  });
});

test('Machine writes refuse unsupported nested Blueprint policy schema versions without mutation', t => {
  const statePath = put(fixture(t), 'gateway-state.json', JSON.stringify({
    schemaVersion: 1,
    machines: { 'worker-a': { machineId: 'worker-a', status: 'offline', revision: 1,
      blueprintVenuePolicy: { schemaVersion: 2, machineVenue: { enabled: true }, nextConstraint: 'retain' } } },
  }));
  const state = createGatewayStateStore({ statePath });
  t.after(() => state.close());
  const before = state.getMachine('worker-a');
  const persisted = readFileSync(statePath, 'utf8');
  assert.throws(() => reconcileBlueprintToGateway({ stateStore: state, blueprint: {
    machines: [{ machineId: 'worker-a', machineVenue: { enabled: true } }],
  } }), { code: 'incompatible-schema' });
  assert.deepEqual(state.getMachine('worker-a'), before);
  assert.equal(state.getVenue('worker-a'), null);
  assert.equal(readFileSync(statePath, 'utf8'), persisted);
  assert.throws(() => state.upsertMachine({ machineId: 'worker-b', blueprintVenuePolicy: { schemaVersion: 2 } }),
    { code: 'incompatible-schema' });
  assert.equal(state.getMachine('worker-b'), null);
});

test('Blueprint preflights every incompatible policy before removing or updating any machine', t => {
  const statePath = put(fixture(t), 'gateway-state.json', JSON.stringify({
    schemaVersion: 1,
    machines: {
      'worker-a': { machineId: 'worker-a', status: 'offline', revision: 1,
        blueprintVenuePolicy: { schemaVersion: 1, machineVenue: { enabled: true } } },
      'worker-b': { machineId: 'worker-b', status: 'offline', revision: 1,
        blueprintVenuePolicy: { schemaVersion: 2, machineVenue: { enabled: true } } },
    },
  }));
  const state = createGatewayStateStore({ statePath });
  t.after(() => state.close());
  const before = state.listMachines();
  for (const machines of [
    [{ machineId: 'new-worker', machineVenue: { enabled: true } }, { machineId: 'worker-b' }],
    [{ machineId: 'worker-a', machineVenue: { enabled: false } }],
  ]) {
    assert.throws(() => reconcileBlueprintToGateway({ stateStore: state, blueprint: { machines } }), { code: 'incompatible-schema' });
    assert.deepEqual(state.listMachines(), before);
    assert.deepEqual(state.listVenues(), []);
  }
});

test('Blueprint rejects a future Machine Venue schema before changing any machine policy', t => {
  const statePath = put(fixture(t), 'gateway-state.json', JSON.stringify({
    schemaVersion: 1,
    machines: { 'worker-old': { machineId: 'worker-old', status: 'offline', revision: 1,
      blueprintVenuePolicy: { schemaVersion: 1, machineVenue: { enabled: true } } } },
    venues: { 'worker-a': { venueId: 'worker-a', machineId: 'worker-a', kind: 'machine-harness', platform: 'linux',
      prefix: 'machine_a', schemaVersion: 2, state: 'available', revision: 1 } },
  }));
  const state = createGatewayStateStore({ statePath });
  t.after(() => state.close());
  const before = state.listMachines();
  const venue = state.getVenue('worker-a');
  assert.throws(() => reconcileBlueprintToGateway({ stateStore: state, blueprint: {
    machines: [{ machineId: 'worker-a', os: 'win32', machineVenue: { enabled: true } }],
  } }), { code: 'incompatible-schema' });
  assert.deepEqual(state.listMachines(), before);
  assert.deepEqual(state.getVenue('worker-a'), venue);
});

test('Venue refresh rejects an incompatible persisted schema before calling the adapter', async t => {
  const venueId = 'future-mirror';
  const statePath = put(fixture(t), 'gateway-state.json', JSON.stringify({
    schemaVersion: 1,
    venues: { [venueId]: { venueId, machineId: 'worker-a', kind: 'knowledge-ro',
      prefix: 'future_mirror', schemaVersion: 2, state: 'available', revision: 1 } },
  }));
  const state = createGatewayStateStore({ statePath });
  t.after(() => state.close());
  const before = state.getVenue(venueId);
  let adapterCalls = 0;
  const control = createControlPlane({
    stateStore: state, listLiveProviders: () => [],
    refreshProjectedVenue: () => { adapterCalls++; return { projectionDigest: sha256('must not reach adapter') }; },
  });
  const reply = await control.dispatch({ op: 'venues.refresh', params: { venueId } }, admin);
  assert.equal(reply.code, 'incompatible-schema');
  assert.equal(adapterCalls, 0);
  assert.deepEqual(state.getVenue(venueId), before);
});

test('A failed policy removal preserves the rollback snapshot and persisted machine policy', t => {
  const statePath = put(fixture(t), 'gateway-state.json', JSON.stringify({
    schemaVersion: 1,
    machines: { 'worker-a': { machineId: 'worker-a', status: 'offline', revision: 1,
      blueprintVenuePolicy: { schemaVersion: 1,
        machineVenue: { enabled: true, authorizedPaths: ['/data/retained'], futureField: 'keep' },
        homeEscapeHatch: { allowHomeEscapeHatch: true, requireOperatorApproval: true } } } },
  }));
  const state = createGatewayStateStore({ statePath, writeFileFn() { throw new Error('injected write failure'); } });
  t.after(() => state.close());
  const before = state.getMachine('worker-a');
  assert.throws(() => reconcileBlueprintToGateway({ stateStore: state, blueprint: { machines: [] } }), /injected write failure/u);
  assert.deepEqual(state.getMachine('worker-a'), before);
  assert.deepEqual(JSON.parse(readFileSync(statePath, 'utf8')).machines['worker-a'].blueprintVenuePolicy, before.blueprintVenuePolicy);
});

test('Standalone custody takeover and release target the exact home Venue provider', async t => {
  const calls = [];
  let custody;
  const fence = { authorityIncarnation: 'test-generation', getCustody: () => custody };
  const f = policyFixture(t, null, {
    getResourceFence: () => fence,
    listLiveProviders: ({ service, role }) => service === 'workspace-lifecycle' && role === 'custodian'
      ? [{ machineId: 'worker-a', metadata: { venueId: 'other-venue' } },
        { machineId: 'worker-a', metadata: { venueId: 'home-venue' } }] : [],
    async openHubStream({ service, role, providerVenueId }) {
      let onData;
      return { ok: true, stream: {
        onData: handler => { onData = handler; }, onClose() {}, end() {},
        write(bytes) {
          const request = JSON.parse(String(bytes));
          calls.push({ service, role, providerVenueId, op: request.op, expectedToken: request.expectedContainmentToken });
          custody = request.op === 'custody.takeover'
            ? { ...custody, ownerKind: 'operator', ownerId: request.operatorId, containmentToken: 'operator-token' }
            : { ...custody, state: 'released' };
          onData(Buffer.from(`${JSON.stringify({ ok: true, custody })}\n`));
        },
      } };
    },
  });
  const workspace = '/home/example';
  f.reconcile(null, { machines: [{ machineId: f.venueId, homeDir: workspace, homeEscapeHatch: { allowHomeEscapeHatch: true } }] });
  f.state.upsertVenue({
    venueId: 'home-venue', machineId: f.venueId, kind: 'home-escape-hatch', prefix: 'home_venue',
    workspace, metadata: { service: 'workspace-lifecycle', role: 'custodian' },
  }, { authorizedHomeApproval: true });
  const resourceKey = normalizeResourceKey({ kind: 'worktree', machineId: f.venueId, resolvedPath: workspace });
  custody = { resourceKey, machineId: f.venueId, ownerKind: 'worker', ownerId: 'home-venue',
    containmentToken: 'worker-token', authorityIncarnation: fence.authorityIncarnation, state: 'active' };
  const takeover = await f.dispatch('custody.takeover', { resourceKey });
  assert.equal(takeover.ok, true, takeover.message);
  const release = await f.dispatch('custody.release', { resourceKey, confirmStopped: true });
  assert.equal(release.ok, true, release.message);
  const route = { service: 'workspace-lifecycle', role: 'custodian', providerVenueId: 'home-venue' };
  assert.deepEqual(calls, [
    { ...route, op: 'custody.takeover', expectedToken: 'worker-token' },
    { ...route, op: 'custody.release', expectedToken: 'operator-token' },
  ]);
});

test('Current and retained projections use an owner-only parent and private permissions',
  { skip: process.platform === 'win32' && 'Windows does not expose POSIX permission bits' }, t => {
    const { args, root, base } = machineFixture(t);
    const shared = join(root, 'shared');
    mkdirSync(shared);
    chmodSync(shared, 0o755);
    assert.throws(() => buildProjectedContext({ ...args, outputDir: join(shared, 'output') }), /owner-only/u);
    assert.equal(lstatSync(shared).mode & 0o777, 0o755);
    assert.deepEqual(readdirSync(shared), []);

    const parent = join(shared, 'private');
    const output = join(parent, 'output');
    put(base, 'rules/guide.md', 'original instructions');
    buildProjectedContext({ ...args, outputDir: output });
    put(base, 'rules/guide.md', 'updated instructions');
    const { previousDir, retirePrevious } = buildProjectedContext({ ...args, outputDir: output });
    const mode = path => lstatSync(path).mode & 0o777;
    assert.equal(mode(parent), 0o700);
    for (const generation of [output, previousDir]) {
      assert.equal(mode(generation), 0o500);
      assert.equal(mode(join(generation, 'rules')), 0o500);
      assert.equal(mode(join(generation, 'rules', 'guide.md')), 0o400);
      assert.equal(mode(join(generation, 'harness-provenance.json')), 0o400);
      assert.equal(mode(join(generation, 'machine-facts.json')), 0o400);
    }
    retirePrevious();
    assert.equal(existsSync(previousDir), false);
  });

test('Changing only the declared home invalidates the previously applied Machine Venue policy', async t => {
  const homes = [];
  const f = policyFixture(t, (_venue, { desiredPolicyDigest }) => {
    homes.push(f.state.getMachine(f.venueId).blueprintVenuePolicy.homeDir);
    return { projectionDigest: desiredPolicyDigest };
  });
  const declare = homeDir => f.reconcile(null, { machines: [
    { machineId: f.venueId, homeDir, machineVenue: { enabled: true } },
  ] });
  declare('/home/first');
  const first = await f.refresh();
  assert.equal(first.ok, true, first.message);
  declare('/home/second');
  assert.equal((await f.attach()).code, 'unavailable');
  const second = await f.refresh();
  assert.notEqual(second.result.appliedPolicyDigest, first.result.appliedPolicyDigest);
  assert.deepEqual(homes, ['/home/first', '/home/second']);
  assert.equal((await f.attach()).result.status, 'pending');
});

test('Saving a retained machine removes an omitted homeDir but preserves unknown fields', t => {
  const root = fixture(t);
  const path = put(root, 'aperture/blueprint.json', JSON.stringify({
    schemaVersion: 1, machines: [{ machineId: 'worker-a', homeDir: '/home/old', future: { label: 'keep' } }],
  }));
  saveKnowledgeBlueprint(path, { machines: [{ machineId: 'worker-a' }] });
  const [machine] = loadKnowledgeBlueprint(path).machines;
  assert.equal(Object.hasOwn(machine, 'homeDir'), false);
  assert.deepEqual(machine.future, { label: 'keep' });
});

test('Aperture discovery prefers aperture/ and preserves additive Blueprint and loadout fields', t => {
  const root = fixture(t);
  const legacy = put(root, 'config/aperture/blueprint.json', JSON.stringify({ machines: [{ machineId: 'legacy' }] }));
  assert.equal(discoverKnowledgeApertureFiles(root).blueprintPath, legacy);
  assert.equal(loadKnowledgeBlueprint(root).machines[0].machineVenue, undefined);
  const doc = {
    schemaVersion: 1, nextEdition: { color: 'blue' },
    osPolicies: { linux: { nextMode: 'quiet', machineVenue: { enabled: true, nextMountType: 'thing' } } },
    machines: [{ machineId: 'worker-a', machineVenue: { profile: 'planning', nextFeature: true },
      homeEscapeHatch: { allowHomeEscapeHatch: true, nextConsent: 'prompt' } }],
  };
  const path = put(root, 'aperture/blueprint.json', JSON.stringify(doc));
  const loadout = put(root, 'aperture/loadout.json', '\uFEFF' + JSON.stringify({
    schemaVersion: 1, consumingSuites: [{ id: 'suite-a', nextSettings: { experimental: true } }],
  }));
  assert.deepEqual(discoverKnowledgeApertureFiles(root), { blueprintPath: path, loadoutPath: loadout });
  assert.equal(loadKnowledgeLoadout(root).consumingSuites[0].nextSettings.experimental, true);
  const changed = saveKnowledgeBlueprint(root, { machines: [{ machineId: 'worker-a' }] });
  assert.deepEqual(changed.nextEdition, doc.nextEdition);
  assert.deepEqual(changed.osPolicies.linux, { nextMode: 'quiet', machineVenue: { nextMountType: 'thing' } });
  assert.deepEqual(changed.machines[0].machineVenue, { nextFeature: true });
  assert.deepEqual(changed.machines[0].homeEscapeHatch, { nextConsent: 'prompt' });
  for (const authorizedPaths of [['relative/path'], ['C:\\sync\\..\\outside'], ['/data/\ninvalid']]) {
    assert.throws(() => validateKnowledgeBlueprint({ machines: [{ machineId: 'worker-a', machineVenue: { authorizedPaths } }] }), /Unsafe/u);
  }
  assert.throws(() => validateKnowledgeBlueprint({ machines: [
    { machineId: 'worker-a', machineVenue: { consumingSuites: ['../suite'] } },
  ] }), /Invalid/u);
});
