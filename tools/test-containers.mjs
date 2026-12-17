import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import {
  assertContainerName, assertImageRef, buildCleanEnv, computeServiceConfigHash,
  createContainerManager, defaultProviderForPlatform,
} from '../modules/containers/manager.mjs';
import { parseArgs } from '../modules/containers/cli.mjs';

function makeMockPodman({ platform = 'win32', machines = [], failPullFor = new Set(), failRunFor = new Set(), failInspect = false } = {}) {
  const containers = new Map();
  const images = new Map(); // ref -> { Id, Names, Labels, Created }
  const calls = [];
  let seq = 1;
  let imgSeq = 1;

  const ensureImg = (ref, labels = { 'aperture.managed': 'true', 'aperture.service': 'aperture-gateway' }) => {
    if (!images.has(ref)) {
      images.set(ref, { Id: `sha256:img${imgSeq++}`, Names: [ref], Labels: labels, Created: Date.now() + imgSeq * 1000 });
    }
    return images.get(ref);
  };

  const runner = (rawArgs, opts = {}) => {
    calls.push({ args: rawArgs, opts });
    let args = rawArgs;
    let conn = null;
    if (args[0] === '--connection') {
      conn = args[1];
      args = args.slice(2);
    }
    const [cmd, sub] = args;
    if (cmd === '--version') return { status: 0, stdout: 'podman version 5.4.0', stderr: '' };
    if (cmd === 'machine' && sub === 'list') return { status: 0, stdout: JSON.stringify(machines), stderr: '' };
    if (cmd === 'machine' && sub === 'init') {
      const mName = args[args.length - 1];
      machines.push({ Name: mName, Running: false, VMType: opts.providerOverride || 'hyperv', Default: true });
      return { status: 0, stdout: '', stderr: '' };
    }
    if (cmd === 'machine' && sub === 'start') {
      const mName = args[args.length - 1];
      const m = machines.find(x => x.Name === mName);
      if (m) m.Running = true;
      return { status: 0, stdout: '', stderr: '' };
    }
    if (cmd === 'build') {
      const tag = args[args.indexOf('-t') + 1];
      const labels = {};
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '--label') {
          const kv = args[++i];
          const eq = kv.indexOf('=');
          labels[kv.slice(0, eq)] = kv.slice(eq + 1);
        }
      }
      // Rebuilding an existing tag produces a brand-new immutable image ID!
      const next = { Id: `sha256:img${imgSeq++}`, Names: [tag], Labels: labels, Created: Date.now() + imgSeq * 1000 };
      images.set(tag, next);
      return { status: 0, stdout: next.Id, stderr: '' };
    }
    if (cmd === 'image' && sub === 'inspect') {
      const ref = args[args.length - 1];
      const img = images.get(ref);
      if (!img) return { status: 125, stdout: '', stderr: `Error: ${ref}: image not known` };
      return { status: 0, stdout: img.Id, stderr: '' };
    }
    if (cmd === 'pull') {
      const ref = args[args.length - 1];
      if (failPullFor.has(ref)) return { status: 125, stdout: '', stderr: `Error: pull failed for ${ref}` };
      const img = ensureImg(ref);
      return { status: 0, stdout: img.Id, stderr: '' };
    }
    if (cmd === 'inspect') {
      if (failInspect) return { status: 125, stdout: '', stderr: 'Error: cannot connect to Podman socket' };
      const name = args[args.length - 1];
      const c = containers.get(name);
      if (!c) return { status: 125, stdout: '', stderr: `Error: no such container ${name}` };
      return { status: 0, stdout: JSON.stringify([c]), stderr: '' };
    }
    if (cmd === 'rename') {
      const [, from, to] = args;
      const c = containers.get(from);
      if (!c) return { status: 125, stdout: '', stderr: `no such container ${from}` };
      containers.delete(from);
      c.Name = `/${to}`;
      containers.set(to, c);
      return { status: 0, stdout: to, stderr: '' };
    }
    if (cmd === 'start') {
      const target = args[args.length - 1];
      const c = containers.get(target) || [...containers.values()].find(v => v.Id === target);
      if (!c) return { status: 125, stdout: '', stderr: `no such container ${target}` };
      if (failRunFor.has(c.Config.Image) || failRunFor.has(c.Image)) {
        return { status: 125, stdout: '', stderr: `Error: start failed for ${c.Config.Image}` };
      }
      c.State.Running = true;
      c.State.Status = 'running';
      return { status: 0, stdout: target, stderr: '' };
    }
    if (cmd === 'create' || cmd === 'run') {
      const labels = {};
      let name = null;
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '--name') name = args[++i];
        else if (args[i] === '--label') {
          const kv = args[++i];
          const eq = kv.indexOf('=');
          labels[kv.slice(0, eq)] = kv.slice(eq + 1);
        }
      }
      const imageRefOrId = args.find((a, idx) => idx > 0 && !a.startsWith('-') && !['--name', '--restart', '--label', '--network', '--env-file', '-v', '-p'].includes(args[idx - 1]));
      const matchedImg = images.get(imageRefOrId) || [...images.values()].find(v => v.Id === imageRefOrId);
      const imageName = matchedImg ? matchedImg.Names[0] : imageRefOrId;
      const imgObj = matchedImg || ensureImg(imageRefOrId);
      const id = `cid-${seq++}`;
      const isRun = cmd === 'run';
      containers.set(name, { Id: id, Name: `/${name}`, Image: imgObj.Id, Config: { Image: imageName, Labels: labels }, State: { Running: isRun, Status: isRun ? 'running' : 'created' }, _conn: conn, _ranImageArg: imageRefOrId });
      return { status: 0, stdout: id, stderr: '' };
    }
    if (cmd === 'stop') {
      const name = args[args.length - 1];
      const c = containers.get(name);
      if (c) { c.State.Running = false; c.State.Status = 'exited'; }
      return { status: 0, stdout: name, stderr: '' };
    }
    if (cmd === 'rm') {
      const target = args[args.length - 1];
      if (!containers.delete(target)) {
        for (const [k, v] of containers.entries()) { if (v.Id === target) containers.delete(k); }
      }
      return { status: 0, stdout: target, stderr: '' };
    }
    if (cmd === 'ps') {
      const rows = [...containers.values()]
        .filter(c => c.Config.Labels['aperture.managed'] === 'true')
        .map(c => ({ Id: c.Id, Names: [c.Name.slice(1)], Image: c.Config.Image, ImageID: c.Image, State: c.State.Status, Status: c.State.Status, Labels: c.Config.Labels }));
      return { status: 0, stdout: JSON.stringify(rows), stderr: '' };
    }
    if (cmd === 'images') {
      const rows = [...images.values()].filter(i => i.Labels?.['aperture.managed'] === 'true');
      return { status: 0, stdout: JSON.stringify(rows), stderr: '' };
    }
    if (cmd === 'rmi') {
      const id = args[1];
      for (const [k, v] of images.entries()) { if (v.Id === id) images.delete(k); }
      return { status: 0, stdout: id, stderr: '' };
    }
    if (cmd === 'container' && sub === 'prune') return { status: 0, stdout: 'pruned-containers', stderr: '' };
    if (cmd === 'image' && sub === 'prune') return { status: 0, stdout: 'pruned-images', stderr: '' };
    return { status: 1, stdout: '', stderr: `unexpected podman args: ${args.join(' ')}` };
  };

  return { runner, containers, images, calls, mgr: createContainerManager({ runner, platform }) };
}

describe('containers', () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'aperture-cnt-test-'));
  after(() => rmSync(tmpDir, { recursive: true, force: true }));

  function makeDeployedWinMock(envName = 'svc.env') {
    const mock = makeMockPodman({
      platform: 'win32',
      failPullFor: new Set(['localhost/missing:9.9.9']),
      failRunFor: new Set(['localhost/bad-entrypoint:1.0.0']),
    });
    mock.mgr.ensureMachine({ machineName: 'aperture-vm', provider: 'hyperv' });
    const envFile = join(tmpDir, envName);
    writeFileSync(envFile, 'TOKEN=v1\n', 'utf8');
    mock.mgr.deployService({
      name: 'aperture-gateway',
      image: 'localhost/aperture-gateway:0.3.0',
      envFile,
      mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
      ports: ['127.0.0.1:8443:8443'],
      dedupeKey: 'rollout-a',
    });
    return { mock, envFile };
  }

  test('platform default providers and native Linux mode', () => {
    assert.equal(defaultProviderForPlatform('win32'), 'hyperv');
    assert.equal(defaultProviderForPlatform('darwin'), 'applehv');
    assert.equal(defaultProviderForPlatform('linux'), null);

    const linuxMock = makeMockPodman({ platform: 'linux' });
    assert.equal(linuxMock.mgr.status().mode, 'native-rootless');
    assert.equal(linuxMock.mgr.ensureMachine().event, 'native-linux');
  });

  test('Windows VM ensureMachine binds subsequent engine calls via --connection', () => {
    const winMock = makeMockPodman({ platform: 'win32' });
    const vm1 = winMock.mgr.ensureMachine({ machineName: 'aperture-vm', provider: 'hyperv' });
    assert.equal(vm1.event, 'initialized-and-started');
    assert.equal(winMock.mgr.connection, 'aperture-vm');
    assert.equal(winMock.mgr.ensureMachine({ machineName: 'aperture-vm' }).event, 'already-running');
  });

  test('repeat-safe deploy with dedupeKey and --connection binding', () => {
    const { mock: winMock, envFile } = makeDeployedWinMock('repeat.env');
    assert.equal(winMock.containers.get('aperture-gateway')._conn, 'aperture-vm', 'Engine ops must bind explicitly to selected --connection');

    const d2 = winMock.mgr.deployService({
      name: 'aperture-gateway',
      image: 'localhost/aperture-gateway:0.3.0',
      envFile,
      mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
      ports: ['127.0.0.1:8443:8443'],
      dedupeKey: 'rollout-a',
    });
    assert.equal(d2.event, 'unchanged');
    assert.equal(d2.matchedBy, 'dedupeKey');
  });

  test('editing envFile contents or rebuilding tag triggers redeployment', () => {
    const { mock: winMock, envFile } = makeDeployedWinMock('redeploy.env');
    writeFileSync(envFile, 'TOKEN=v2-rotated\n', 'utf8');
    const dEnv = winMock.mgr.deployService({
      name: 'aperture-gateway',
      image: 'localhost/aperture-gateway:0.3.0',
      envFile,
      mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
      ports: ['127.0.0.1:8443:8443'],
    });
    assert.equal(dEnv.event, 'redeployed', 'Editing envFile contents must trigger redeployment');

    winMock.mgr.buildImage({ tag: 'localhost/aperture-gateway:0.3.0', contextDir: tmpDir, service: 'aperture-gateway' });
    const dRebuilt = winMock.mgr.deployService({
      name: 'aperture-gateway',
      image: 'localhost/aperture-gateway:0.3.0',
      envFile,
      mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
      ports: ['127.0.0.1:8443:8443'],
    });
    assert.equal(dRebuilt.event, 'redeployed', 'Rebuilding existing tag with new image ID must redeploy');
  });

  test('failed pull or replacement start preserves healthy container', () => {
    const { mock: winMock } = makeDeployedWinMock('rollback.env');
    const beforeId = winMock.containers.get('aperture-gateway').Id;
    assert.throws(() => winMock.mgr.deployService({ name: 'aperture-gateway', image: 'localhost/missing:9.9.9' }), /pull failed/u);
    assert.equal(winMock.containers.get('aperture-gateway').Id, beforeId, 'Failed pull must not remove healthy container');
    assert.equal(winMock.containers.get('aperture-gateway').State.Running, true);

    assert.throws(() => winMock.mgr.deployService({ name: 'aperture-gateway', image: 'localhost/bad-entrypoint:1.0.0' }), /start failed/u);
    assert.equal(winMock.containers.get('aperture-gateway').Id, beforeId, 'Failed start must remove created replacement and restore previous container');
    assert.equal(winMock.containers.get('aperture-gateway').State.Running, true);
  });

  test('backend inspection errors propagate instead of masquerading as not-found', () => {
    const brokenMock = makeMockPodman({ platform: 'linux', failInspect: true });
    assert.throws(() => brokenMock.mgr.stopService({ name: 'aperture-gateway' }), /cannot connect to Podman socket/u);
  });

  test('scoped image prune preserves unrelated images and validates retention count', () => {
    const { mock: winMock } = makeDeployedWinMock('prune.env');
    assert.throws(() => winMock.mgr.pruneUnused({ keepImagesPerService: Number.NaN }), /Invalid keepImagesPerService/u);
    winMock.images.set('docker.io/library/postgres:16', { Id: 'sha256:foreign', Names: ['docker.io/library/postgres:16'], Labels: {}, Created: 1 });
    const builtDerived = winMock.mgr.buildImage({ tag: 'localhost/aperture-gateway:0.3.1', contextDir: tmpDir });
    assert.equal(builtDerived.service, 'aperture-gateway', 'buildImage must derive service label from tag when omitted');
    winMock.mgr.buildImage({ tag: 'localhost/aperture-gateway:0.3.2', contextDir: tmpDir });
    winMock.mgr.buildImage({ tag: 'localhost/aperture-gateway:0.3.3', contextDir: tmpDir });
    const pr = winMock.mgr.pruneUnused({ keepImagesPerService: 2 });
    assert.equal(pr.event, 'pruned');
    assert.ok(pr.removedImages.length >= 1, 'Expected superseded Aperture-managed tagged image to be pruned');
    assert.ok(winMock.images.has('docker.io/library/postgres:16'), 'Unrelated non-Aperture image must never be pruned');
    assert.ok(winMock.containers.get('aperture-gateway')._ranImageArg.startsWith('sha256:'), 'podman run must execute resolved immutable image ID');
  });

  test('ownership guard, repeat-safe stop/remove, input validation, and clean env', () => {
    const { mock: winMock } = makeDeployedWinMock('guard.env');
    winMock.containers.set('foreign-db', { Id: 'cid-99', Name: '/foreign-db', Config: { Image: 'postgres:16', Labels: {} }, State: { Running: true, Status: 'running' } });
    assert.throws(() => winMock.mgr.stopService({ name: 'foreign-db' }), /unmanaged container/u);
    assert.equal(winMock.mgr.stopService({ name: 'aperture-gateway' }).event, 'stopped');
    assert.equal(winMock.mgr.stopService({ name: 'aperture-gateway' }).event, 'already-stopped');
    assert.equal(winMock.mgr.removeService({ name: 'aperture-gateway' }).event, 'removed');
    assert.equal(winMock.mgr.removeService({ name: 'aperture-gateway' }).event, 'not-found');
    assert.throws(() => assertContainerName('../bad;rm'), /Invalid container/u);
    assert.throws(() => assertImageRef('--privileged'), /Invalid OCI image/u);
    assert.equal(Object.keys(buildCleanEnv([], {})).some(k => /^(SSH_|COPILOT_|SWITCHFRAME_)/u.test(k)), false);
    assert.equal(computeServiceConfigHash({ name: 'a', image: 'x:1' }).length, 16);
    assert.equal(parseArgs(['deploy', '--name=gw', '--image=node:22', '--replace']).flags.replace, true);
  });
});

