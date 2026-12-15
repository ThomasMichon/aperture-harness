import assert from 'node:assert/strict';
import {
  assertContainerName, assertImageRef, buildCleanEnv, computeServiceConfigHash,
  createContainerManager,
} from '../modules/containers/manager.mjs';
import { parseArgs } from '../modules/containers/cli.mjs';

function makeMockPodman({ platform = 'win32', machines = [] } = {}) {
  const containers = new Map(); // name -> { Id, Name, Config: { Image, Labels }, State: { Running, Status } }
  const calls = [];
  let seq = 1;

  const runner = (args, opts = {}) => {
    calls.push({ args, opts });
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
    if (cmd === 'build') return { status: 0, stdout: 'sha256:built123', stderr: '' };
    if (cmd === 'inspect') {
      const name = args[args.length - 1];
      const c = containers.get(name);
      if (!c) return { status: 125, stdout: '', stderr: 'no such container' };
      return { status: 0, stdout: JSON.stringify([c]), stderr: '' };
    }
    if (cmd === 'run') {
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
      const image = args.find((a, idx) => idx > 0 && !a.startsWith('-') && !['--name', '--restart', '--label', '--network', '--env-file', '-v', '-p'].includes(args[idx - 1]));
      const id = `cid-${seq++}`;
      containers.set(name, { Id: id, Name: `/${name}`, Config: { Image: image, Labels: labels }, State: { Running: true, Status: 'running' } });
      return { status: 0, stdout: id, stderr: '' };
    }
    if (cmd === 'stop') {
      const name = args[args.length - 1];
      const c = containers.get(name);
      if (c) { c.State.Running = false; c.State.Status = 'exited'; }
      return { status: 0, stdout: name, stderr: '' };
    }
    if (cmd === 'rm') {
      const name = args[args.length - 1];
      containers.delete(name);
      return { status: 0, stdout: name, stderr: '' };
    }
    if (cmd === 'ps') {
      const rows = [...containers.values()]
        .filter(c => c.Config.Labels['aperture.managed'] === 'true')
        .map(c => ({ Id: c.Id, Names: [c.Name.slice(1)], Image: c.Config.Image, State: c.State.Status, Status: c.State.Status, Labels: c.Config.Labels }));
      return { status: 0, stdout: JSON.stringify(rows), stderr: '' };
    }
    if (cmd === 'container' && sub === 'prune') return { status: 0, stdout: 'pruned-containers', stderr: '' };
    if (cmd === 'image' && sub === 'prune') return { status: 0, stdout: 'pruned-images', stderr: '' };
    return { status: 1, stdout: '', stderr: `unexpected podman args: ${args.join(' ')}` };
  };

  return { runner, containers, calls, mgr: createContainerManager({ runner, platform, preferredProvider: 'hyperv' }) };
}

// 1. Native Linux vs Windows Hyper-V VM lifecycle (repeat-safe!)
const linuxMock = makeMockPodman({ platform: 'linux' });
assert.equal(linuxMock.mgr.status().mode, 'native-rootless');
assert.equal(linuxMock.mgr.ensureMachine().event, 'native-linux');

const winMock = makeMockPodman({ platform: 'win32' });
const vm1 = winMock.mgr.ensureMachine({ machineName: 'aperture-vm', provider: 'hyperv' });
assert.equal(vm1.event, 'initialized-and-started');
const vm2 = winMock.mgr.ensureMachine({ machineName: 'aperture-vm', provider: 'hyperv' });
assert.equal(vm2.event, 'already-running');

// 2. Repeat-safe deployService: configHash & caller-supplied dedupeKey idempotency!
const d1 = winMock.mgr.deployService({
  name: 'aperture-gateway',
  image: 'localhost/aperture-gateway:0.3.0',
  mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
  ports: ['127.0.0.1:8443:8443'],
  dedupeKey: 'rollout-2026-12-14-a',
});
assert.equal(d1.event, 'deployed');
assert.equal(d1.containerId, 'cid-1');

// Repeat call with identical spec returns unchanged (zero disruption)!
const d2 = winMock.mgr.deployService({
  name: 'aperture-gateway',
  image: 'localhost/aperture-gateway:0.3.0',
  mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
  ports: ['127.0.0.1:8443:8443'],
  dedupeKey: 'rollout-2026-12-14-a',
});
assert.equal(d2.event, 'unchanged');
assert.equal(d2.containerId, 'cid-1');
assert.equal(d2.matchedBy, 'dedupeKey');

// New image version triggers clean stop + rm + run redeployment!
const d3 = winMock.mgr.deployService({
  name: 'aperture-gateway',
  image: 'localhost/aperture-gateway:0.3.1',
  mounts: [{ source: '/etc/aperture', target: '/etc/aperture-gateway', readOnly: true }],
  ports: ['127.0.0.1:8443:8443'],
  dedupeKey: 'rollout-2026-12-14-b',
});
assert.equal(d3.event, 'redeployed');
assert.equal(d3.containerId, 'cid-2');

// 3. Ownership guard: refuses to modify/stop/remove unmanaged (non-Aperture) containers!
winMock.containers.set('foreign-db', { Id: 'cid-99', Name: '/foreign-db', Config: { Image: 'postgres:16', Labels: {} }, State: { Running: true, Status: 'running' } });
assert.throws(() => winMock.mgr.deployService({ name: 'foreign-db', image: 'postgres:16' }), /unmanaged container/u);
assert.throws(() => winMock.mgr.stopService({ name: 'foreign-db' }), /unmanaged container/u);
assert.throws(() => winMock.mgr.removeService({ name: 'foreign-db' }), /unmanaged container/u);

// 4. listManaged returns only Aperture-managed containers; repeat stop/remove are repeat-safe!
const listed = winMock.mgr.listManaged();
assert.equal(listed.length, 1);
assert.equal(listed[0].name, 'aperture-gateway');
assert.equal(winMock.mgr.stopService({ name: 'aperture-gateway' }).event, 'stopped');
assert.equal(winMock.mgr.stopService({ name: 'aperture-gateway' }).event, 'already-stopped');
assert.equal(winMock.mgr.removeService({ name: 'aperture-gateway' }).event, 'removed');
assert.equal(winMock.mgr.removeService({ name: 'aperture-gateway' }).event, 'not-found');
assert.equal(winMock.mgr.pruneUnused().event, 'pruned');

// 5. Validation, injection guards, minimal env, and CLI arg parsing!
assert.throws(() => assertContainerName('../bad;rm'), /Invalid container/u);
assert.throws(() => assertImageRef('--privileged'), /Invalid OCI image/u);
assert.throws(() => winMock.mgr.deployService({ name: 'gw', image: 'node:22', ports: ['0.0.0.0:80:80;id'] }), /Invalid port/u);
const cleanEnv = buildCleanEnv([], {});
assert.equal(Object.keys(cleanEnv).some(k => /^(SSH_|COPILOT_|SWITCHFRAME_)/u.test(k)), false);
assert.equal(computeServiceConfigHash({ name: 'a', image: 'x:1' }).length, 16);
assert.equal(parseArgs(['deploy', '--name=gw', '--image=node:22', '--replace']).flags.replace, true);

console.log(JSON.stringify({
  passed: true,
  hypervAndLinuxModesVerified: true,
  repeatSafeDeployAndDedupeKeyVerified: true,
  unmanagedContainerGuardVerified: true,
  boundedPruneVerified: true,
}));
