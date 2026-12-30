import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync,
  readFileSync, readdirSync, realpathSync, renameSync, rmdirSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep, win32 } from 'node:path';
import {
  object, optionalBoolean, parseApertureLoadout, validateHostDataPath, validatePathSegment,
  validateProjectionId, validateProjectionPathList, validateProjectionSubpath,
} from '../gateway/projection-policy.mjs';

export { parseApertureLoadout };

const GENERATED = new Set(['harness-provenance.json', 'machine-facts.json']);
const COMMON_GUIDANCE_DIRS = new Set(['.copilot', '.github', 'guidance', 'hooks', 'instructions', 'plugins', 'rules', 'skills']);
const EDIT_GUIDANCE = 'Read-only non-Git projection. Commission a writable Worktree Venue for the owning sourceRepoKey to make edits, then reload or refresh.';
const digest = value => createHash('sha256').update(value).digest('hex');
const entriesSorted = map => [...map.entries()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
const canonical = value => JSON.stringify(value, (_key, entry) =>
  entry && typeof entry === 'object' && !Array.isArray(entry)
    ? Object.fromEntries(Object.keys(entry).sort().map(key => [key, entry[key]]))
    : entry);

function statIfPresent(path) {
  try { return lstatSync(path); }
  catch (err) { if (err.code === 'ENOENT') return null; throw err; }
}

function contains(parent, child) {
  const rel = relative(parent, child);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function overlaps(a, b) {
  return contains(a, b) || contains(b, a);
}

function checkPath(abs, { optional = false, directory = true } = {}) {
  const prefix = process.platform === 'win32' ? win32.parse(abs).root : posix.parse(abs).root;
  let cursor = prefix;
  const segments = abs.slice(prefix.length).split(sep).filter(Boolean);
  let stat = lstatSync(prefix);
  for (const [index, segment] of segments.entries()) {
    cursor = join(cursor, segment);
    stat = statIfPresent(cursor);
    if (!stat && optional) return null;
    if (!stat) throw new Error(`Projection input path does not exist: ${cursor}`);
    if (stat.isSymbolicLink()) throw new Error(`Symlink is not allowed in a projection path: ${cursor}`);
    if (index < segments.length - 1 && !stat.isDirectory()) throw new Error(`Not a directory: ${cursor}`);
  }
  if (directory && !stat.isDirectory()) throw new Error(`Expected a directory: ${abs}`);
  const real = realpathSync(abs);
  return { path: real, stat };
}

function localPath(value, label) {
  validateHostDataPath(value, label);
  if (!isAbsolute(value)) throw new Error(`${label} must be an absolute path on this machine`);
  return resolve(value);
}

function readRegularFile(path, root, stat) {
  if (!stat.isFile()) throw new Error(`Unsafe projection file: ${path}`);
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino
      || lstatSync(path).isSymbolicLink() || !contains(root, realpathSync(path))) {
      throw new Error(`Projection input changed while opening: ${path}`);
    }
    return { bytes: readFileSync(fd), executable: (opened.mode & 0o111) !== 0 };
  } finally { closeSync(fd); }
}

function selectContribution(suite, parts) {
  const category = parts[0]?.toLowerCase() === '.github' ? parts[1] : parts[0];
  const filter = suite?.[category?.toLowerCase()];
  const name = parts[0]?.toLowerCase() === '.github' ? parts[2] : parts[1];
  if (!filter || !name || !['plugins', 'skills'].includes(category.toLowerCase())) return true;
  const names = [name, name.replace(/\.(?:skill\.)?md$/iu, '')];
  return !filter.disable?.some(value => names.includes(value))
    && (!filter.include || filter.include.some(value => names.includes(value)));
}

function readLayer(root, subpath, suite, commonOnly) {
  const selected = subpath ? checkPath(join(root, ...subpath.split('/')), { optional: true }) : { path: root };
  if (!selected) return null;
  if (!contains(root, selected.path)) throw new Error('Projection input escapes its layer root');
  const files = new Map();
  function walk(directory, parents = []) {
    for (const name of readdirSync(directory).sort()) {
      if (name.toLowerCase() === '.git') continue;
      const path = join(directory, name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) throw new Error(`Symlink is not allowed in a projection layer: ${path}`);
      if (commonOnly && !parents.length && stat.isDirectory() && !COMMON_GUIDANCE_DIRS.has(name.toLowerCase())) continue;
      validatePathSegment(name, 'projection input');
      const parts = [...parents, name];
      if (!selectContribution(suite, parts)) continue;
      if (!parents.length && GENERATED.has(name.toLowerCase())) continue;
      if (stat.isDirectory()) {
        if (!contains(root, realpathSync(path))) throw new Error(`Projection input escapes its layer root: ${path}`);
        walk(path, parts);
      } else {
        const { bytes, executable } = readRegularFile(path, root, stat);
        files.set(parts.join('/'), { bytes, executable, sha256: digest(bytes) });
      }
    }
  }
  walk(selected.path);
  return files;
}

function factProjection(raw) {
  const facts = object(raw, 'machineFacts');
  return {
    schemaVersion: 1,
    machineId: validateProjectionId(facts.machineId, 'machineId', { pathSegment: true }),
    os: validateProjectionId(facts.os, 'os', { pathSegment: true }),
    homeDir: validateHostDataPath(facts.homeDir, 'machine homeDir'),
    syncRoots: validateProjectionPathList(facts.syncRoots ?? [], 'syncRoots'),
    authorizedPaths: validateProjectionPathList(facts.authorizedPaths ?? [], 'authorizedPaths'),
  };
}

function removeFrozenTree(root) {
  const stat = statIfPresent(root);
  if (!stat) return;
  if (!stat.isSymbolicLink() && stat.isDirectory()) {
    chmodSync(root, 0o700);
    for (const name of readdirSync(root)) removeFrozenTree(join(root, name));
    rmdirSync(root);
  } else {
    if (process.platform === 'win32' && stat.isFile()) chmodSync(root, 0o600);
    unlinkSync(root);
  }
}

function projectionParent(path, { create = false } = {}) {
  let directory = checkPath(path, { optional: true });
  if (!directory) {
    const ancestor = checkPath(dirname(path));
    path = join(ancestor.path, basename(path));
    if (!create) return path;
    try { mkdirSync(path, { mode: 0o700 }); }
    catch (err) { if (err.code !== 'EEXIST') throw err; }
    directory = checkPath(path);
  }
  if (process.platform !== 'win32' && (directory.stat.uid !== process.geteuid() || (directory.stat.mode & 0o777) !== 0o700)) {
    throw new Error('Projection parent must be an owner-only (0700) directory; choose a private projection parent');
  }
  return directory.path;
}

function publishProjection(output, files, provenance, retainPrevious) {
  const parent = projectionParent(dirname(output), { create: true });
  const current = statIfPresent(output);
  if (current) {
    const marker = join(output, 'harness-provenance.json');
    if (!current.isDirectory() || current.isSymbolicLink() || !statIfPresent(marker)?.isFile()) {
      throw new Error('Refusing to replace a directory that is not an Aperture projection');
    }
    const existing = JSON.parse(readFileSync(marker, 'utf8'));
    if (existing.schemaVersion !== 1 || existing.targetKind !== provenance.targetKind || !/^[a-f0-9]{64}$/u.test(existing.projectionDigest)) {
      throw new Error('Refusing to replace a directory that is not a compatible Aperture projection');
    }
    if (existing.projectionDigest === provenance.projectionDigest
      && (process.platform === 'win32' || (current.mode & 0o777) === 0o500)) {
      return { provenance: existing, previousDir: null };
    }
  }
  const stage = mkdtempSync(join(parent, `.${basename(output)}.stage-`));
  const backup = join(parent, `.${basename(output)}.previous-${randomUUID()}`);
  const directories = new Set([stage]);
  let backedUp = false;
  try {
    for (const [name, { bytes, executable }] of [...files, ['harness-provenance.json', { bytes: `${JSON.stringify(provenance, null, 2)}\n` }]]) {
      const path = join(stage, ...name.split('/'));
      for (let dir = dirname(path); !directories.has(dir); dir = dirname(dir)) directories.add(dir);
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      const mode = executable ? 0o500 : 0o400;
      writeFileSync(path, bytes, { flag: 'wx', mode });
      chmodSync(path, mode);
    }
    if (process.platform !== 'win32') {
      for (const dir of directories) chmodSync(dir, 0o500);
    }
    if (current) {
      // Node cannot replace a nonempty directory in one rename. Readers may need to
      // retry an open during the swap, but the public name never exposes staged bytes.
      renameSync(output, backup);
      backedUp = true;
    }
    try { renameSync(stage, output); }
    catch (err) {
      if (backedUp) renameSync(backup, output);
      throw err;
    }
    if (backedUp && !retainPrevious) removeFrozenTree(backup);
    return { provenance, previousDir: backedUp && retainPrevious ? backup : null };
  } finally {
    removeFrozenTree(stage);
  }
}

/**
 * Each layer supplies { rootDir, id?, sourceRepoKey?, blueprintSourceId?, slotOrRef?,
 * subpath?, subpaths?: { host?, 'machine-venue'? } }. Knowledge rootDir is the repo root.
 * The immediate output parent must be private; a missing parent is created if its parent exists.
 * The caller retires the previous generation only after its readers drain.
 */
export function buildProjectedContext({
  targetKind, outputDir, baseLayer, consumingLayers = [], knowledgeLayer = null,
  loadout = { schemaVersion: 1 }, machineFacts = null, profile = null, retainPrevious = true,
} = {}) {
  if (targetKind !== 'host' && targetKind !== 'machine-venue') throw new Error('Invalid projection targetKind');
  optionalBoolean(retainPrevious, 'retainPrevious');
  const parsed = parseApertureLoadout(loadout);
  const facts = targetKind === 'machine-venue' ? factProjection(machineFacts) : null;
  const machineId = facts?.machineId ?? machineFacts?.machineId;
  if (machineId !== undefined) validateProjectionId(machineId, 'machineId', { pathSegment: true });
  if (profile !== null) validateProjectionId(profile, 'profile');
  const requestedOutput = localPath(outputDir, 'outputDir');
  const homePaths = [homedir(), machineFacts?.homeDir].filter(path => path && isAbsolute(path))
    .map(home => statIfPresent(home) ? realpathSync(home) : resolve(home));
  const assertOutsideHome = path => {
    if (homePaths.some(home => overlaps(home, path))) throw new Error('Refusing to project into or above a home directory');
  };
  assertOutsideHome(requestedOutput);
  const parent = projectionParent(dirname(requestedOutput));
  const output = join(parent, basename(requestedOutput));
  assertOutsideHome(output);
  if (!Array.isArray(consumingLayers)) throw new Error('consumingLayers must be an array');
  const candidates = new Map();
  for (const descriptor of consumingLayers) {
    const id = validateProjectionId(object(descriptor, 'consuming layer').id, 'consuming layer id');
    if (candidates.has(id)) throw new Error(`Duplicate consuming layer: ${id}`);
    candidates.set(id, descriptor);
  }
  const layers = [];
  const projected = new Map();
  const directoryPrefixes = new Map();
  const instructions = [];
  function addLayer(descriptor, suite, layerKind, paths, { optional = false, commonOnly = false } = {}) {
    object(descriptor, `${layerKind} layer`);
    const id = validateProjectionId(descriptor.id ?? suite.id, `${layerKind} layer id`);
    if (id !== suite.id) throw new Error(`Layer ${id} does not match loadout suite ${suite.id}`);
    if (suite.sourceRepoKey && descriptor.sourceRepoKey && suite.sourceRepoKey !== descriptor.sourceRepoKey) {
      throw new Error(`Layer ${id} does not match its loadout sourceRepoKey`);
    }
    const root = checkPath(localPath(descriptor.rootDir, `${id} rootDir`)).path;
    if (overlaps(root, output)) throw new Error('Projection output overlaps an input layer');
    const entry = {
      layerIndex: layers.length + 1, layerKind, id,
      sourceRepoKey: descriptor.sourceRepoKey ?? suite.sourceRepoKey ?? null,
      blueprintSourceId: descriptor.blueprintSourceId ?? null,
      slotOrRef: descriptor.slotOrRef ?? null,
      digest: null, mappedSubpaths: [],
    };
    const content = [];
    for (const [index, rawSubpath] of paths.entries()) {
      const subpath = rawSubpath == null ? '' : validateProjectionSubpath(rawSubpath, `${id} subpath`);
      const files = readLayer(root, subpath, suite, commonOnly && index === 0);
      if (!files) {
        if (!optional) throw new Error(`Required projection layer path missing: ${id}/${subpath}`);
        continue;
      }
      const mapped = subpath || '.';
      entry.mappedSubpaths.push(mapped);
      content.push([mapped, entriesSorted(files).map(([name, file]) => [name, file.sha256, file.executable])]);
      for (const [name, file] of files) {
        const owned = { ...file, path: name, ownerLayerId: id, sourceRepoKey: entry.sourceRepoKey, blueprintSourceId: entry.blueprintSourceId };
        const key = name.toLowerCase();
        if (facts && key === 'agents.md') instructions.push({ ...owned, mapped });
        const previous = projected.get(key);
        if (previous && previous.path !== name) throw new Error(`Case-ambiguous projection path: ${name}`);
        let ancestor = key;
        const ancestry = [];
        while (ancestor.includes('/')) {
          ancestor = ancestor.slice(0, ancestor.lastIndexOf('/'));
          projected.delete(ancestor);
          const original = name.slice(0, ancestor.length);
          if (directoryPrefixes.has(ancestor) && directoryPrefixes.get(ancestor) !== original) {
            throw new Error(`Case-ambiguous projection path: ${name}`);
          }
          ancestry.push([ancestor, original]);
        }
        if (directoryPrefixes.has(key)) {
          for (const existing of projected.keys()) {
            if (existing.startsWith(`${key}/`)) projected.delete(existing);
          }
          for (const directory of directoryPrefixes.keys()) {
            if (directory === key || directory.startsWith(`${key}/`)) directoryPrefixes.delete(directory);
          }
        }
        for (const [directory, original] of ancestry) directoryPrefixes.set(directory, original);
        projected.set(key, owned);
      }
    }
    if (entry.mappedSubpaths.length) {
      entry.digest = digest(canonical(content));
      layers.push(entry);
    }
  }
  const suiteSubpath = layer => layer?.subpaths?.[targetKind] ?? layer?.subpath ?? null;
  addLayer(baseLayer, parsed.baseSuite, 'base-suite', [suiteSubpath(baseLayer)]);
  for (const suite of parsed.consumingSuites) {
    if (suite.enabled === false || (suite.scopes?.machines && !suite.scopes.machines.includes(machineId))
      || (suite.scopes?.profiles && !suite.scopes.profiles.includes(profile))) continue;
    const layer = candidates.get(suite.id);
    if (!layer) throw new Error(`Enabled consuming layer is unavailable: ${suite.id}`);
    addLayer(layer, suite, 'consuming-suite', [suiteSubpath(layer)]);
  }
  if (knowledgeLayer && parsed.knowledgeOverlay.enabled) {
    const subpath = facts ? parsed.knowledgeOverlay.machineVenueSubpath : parsed.knowledgeOverlay.hostOverlaySubpath;
    const paths = facts ? [subpath, ...new Set([`${subpath}/${facts.os}`, `${subpath}/${facts.machineId}`])] : [subpath];
    addLayer(knowledgeLayer, { id: knowledgeLayer.id ?? 'knowledge-overlay' }, 'knowledge-overlay', paths, {
      optional: true, commonOnly: Boolean(facts),
    });
    if (new Set(layers.map(layer => layer.id.toLowerCase())).size !== layers.length) throw new Error('Duplicate projection layer id');
  }
  const projectionDigest = digest(canonical({ targetKind, layers, loadout: parsed, ...(facts ? { machineFacts: facts } : {}) }));
  function putGenerated(path, bytes, owner = {}) {
    projected.set(path.toLowerCase(), { bytes, path, executable: false, sha256: digest(bytes), ownerLayerId: owner.ownerLayerId ?? null,
      sourceRepoKey: owner.sourceRepoKey ?? null, blueprintSourceId: owner.blueprintSourceId ?? null });
  }
  if (facts) {
    const sections = instructions.map(({ bytes, ownerLayerId, mapped }) =>
      `## ${ownerLayerId} — ${mapped}\n\n${bytes.toString('utf8').trim()}`);
    const guidance = '# Machine Venue instructions\n\nSee `harness-provenance.json` for source ownership. Sections are in precedence order (highest last).';
    putGenerated('AGENTS.md', [guidance, ...sections].join('\n\n') + '\n', instructions.at(-1));
    putGenerated('machine-facts.json', `${JSON.stringify(facts, null, 2)}\n`);
  }
  const entries = entriesSorted(projected).map(([, file]) => [file.path, file]);
  const provenance = {
    schemaVersion: 1, targetKind, projectionDigest, generatedAt: new Date().toISOString(), layers,
    files: entries.map(([, { bytes, ...file }]) => file), editGuidance: EDIT_GUIDANCE,
  };
  const published = publishProjection(output, entries, provenance, retainPrevious);
  return {
    outputDir: output, projectionDigest, ...published,
    retirePrevious() { if (published.previousDir) removeFrozenTree(published.previousDir); },
  };
}

/** OCI adapter mounts: read-only context, isolated runtime state, and explicitly authorized data. */
export function buildMachineVenueContainerSpec({
  machineId, projectedDir, authorizedRoots = [], image, stateDir, homeDir = homedir(),
} = {}) {
  validateProjectionId(machineId, 'machineId', { pathSegment: true });
  if (typeof image !== 'string' || !image || /^-|[\s\u0000-\u001f\u007f]/u.test(image)) throw new Error('Invalid adapter image');
  if (!Array.isArray(authorizedRoots)) throw new Error('authorizedRoots must be an array');
  const homes = [...new Set([homeDir, homedir()])].map(path => realpathSync(localPath(path, 'homeDir')));
  const projected = checkPath(localPath(projectedDir, 'projectedDir')).path;
  const state = checkPath(localPath(stateDir, 'stateDir')).path;
  if (homes.some(home => overlaps(projected, home) || contains(state, home)) || overlaps(state, projected)) {
    throw new Error('Projection and adapter state must not expose home or overlap each other');
  }
  const seen = new Set();
  const mounts = [
    { source: projected, target: '/workspace', readOnly: true },
    { source: state, target: '/state', readOnly: false },
  ];
  for (const [index, value] of authorizedRoots.entries()) {
    const item = typeof value === 'string' ? { path: value } : object(value, 'authorized root');
    const source = checkPath(localPath(item.path, 'authorized root')).path;
    if (homes.some(home => contains(source, home)) || overlaps(source, projected) || overlaps(source, state) || seen.has(source)) {
      throw new Error('Authorized data root would expose home, overlap adapter files, or duplicate a mount');
    }
    seen.add(source);
    mounts.push({ source, target: `/data/${index + 1}`, readOnly: optionalBoolean(item.readOnly, 'authorized root readOnly') === true });
  }
  return { machineId, image, workdir: '/workspace', mounts };
}
