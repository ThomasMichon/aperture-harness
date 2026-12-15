import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createContainerManager } from './manager.mjs';

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      if (eq !== -1) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) flags[body] = true;
        else { flags[body] = next; i++; }
      }
    } else {
      positional.push(t);
    }
  }
  return { positional, flags };
}

export async function main(argv) {
  const { positional, flags } = parseArgs(argv);
  const [command] = positional;
  const mgr = createContainerManager({
    podmanPath: typeof flags.podman === 'string' ? flags.podman : null,
    preferredProvider: typeof flags.provider === 'string' ? flags.provider : 'hyperv',
  });

  if (command === 'status') {
    console.log(JSON.stringify(mgr.status()));
    return;
  }

  if (command === 'ensure-machine') {
    console.log(JSON.stringify(mgr.ensureMachine({
      machineName: typeof flags.name === 'string' ? flags.name : 'aperture-vm',
      provider: typeof flags.provider === 'string' ? flags.provider : 'hyperv',
      ...(flags.cpus ? { cpus: Number(flags.cpus) } : {}),
      ...(flags.memory ? { memoryMb: Number(flags.memory) } : {}),
      ...(flags.disk ? { diskGb: Number(flags.disk) } : {}),
    })));
    return;
  }

  if (command === 'build') {
    if (!flags.tag || !flags.context) {
      throw new Error('Usage: containers build --tag <image:tag> --context <dir> [--file Containerfile]');
    }
    console.log(JSON.stringify(mgr.buildImage({
      tag: flags.tag,
      contextDir: resolve(flags.context),
      containerfile: typeof flags.file === 'string' ? flags.file : 'Containerfile',
    })));
    return;
  }

  if (command === 'deploy') {
    let spec;
    if (typeof flags.spec === 'string') {
      if (!existsSync(flags.spec)) throw new Error(`Deploy spec file not found: ${flags.spec}`);
      spec = JSON.parse(readFileSync(resolve(flags.spec), 'utf8'));
    } else {
      if (!flags.name || !flags.image) {
        throw new Error('Usage: containers deploy --spec <service.json> | --name <svc> --image <ref> [--dedupe-key <key>] [--replace]');
      }
      spec = {
        name: flags.name,
        image: flags.image,
        ...(typeof flags.network === 'string' ? { network: flags.network } : {}),
        ...(typeof flags['env-file'] === 'string' ? { envFile: resolve(flags['env-file']) } : {}),
      };
    }
    if (typeof flags['dedupe-key'] === 'string') spec.dedupeKey = flags['dedupe-key'];
    if (flags.replace) spec.replace = true;
    console.log(JSON.stringify(mgr.deployService(spec)));
    return;
  }

  if (command === 'list') {
    console.log(JSON.stringify({ containers: mgr.listManaged() }));
    return;
  }

  if (command === 'stop') {
    const name = flags.name || positional[1];
    if (!name) throw new Error('Usage: containers stop <name>');
    console.log(JSON.stringify(mgr.stopService({ name })));
    return;
  }

  if (command === 'remove') {
    const name = flags.name || positional[1];
    if (!name) throw new Error('Usage: containers remove <name>');
    console.log(JSON.stringify(mgr.removeService({ name })));
    return;
  }

  if (command === 'prune') {
    console.log(JSON.stringify(mgr.pruneUnused()));
    return;
  }

  throw new Error('Commands: status | ensure-machine | build | deploy | list | stop | remove | prune');
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(process.argv[1]);
    return process.platform === 'win32'
      ? selfPath.toLowerCase() === entryPath.toLowerCase()
      : selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isInvokedDirectly()) {
  main(process.argv.slice(2)).catch(err => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
