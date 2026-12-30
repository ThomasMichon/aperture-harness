import { posix, win32 } from 'node:path';

const CONTROL = /[\u0000-\u001f\u007f-\u009f]/u;
const COMMON_OVERLAY_NAMES = new Set(['common', 'guidance', 'hooks', 'instructions', 'plugins', 'rules', 'skills']);
const OS_OVERLAY_NAMES = new Set(['linux', 'win32', 'windows', 'darwin', 'macos', 'freebsd', 'openbsd', 'netbsd', 'aix', 'sunos', 'android']);

export function object(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value;
}

export function optionalBoolean(value, label) {
  if (value !== undefined && typeof value !== 'boolean') throw new Error(`${label} must be boolean`);
  return value;
}

export function validateProjectionId(value, label, { pathSegment = false } = {}) {
  const pattern = pathSegment ? /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u : /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
  if (typeof value !== 'string' || !pattern.test(value)) throw new Error(`Invalid ${label}`);
  if (pathSegment) validatePathSegment(value, label);
  return value;
}

export function validateMachineOverlayName(value, label, { os = false } = {}) {
  const name = validateProjectionId(value, label, { pathSegment: true });
  if (COMMON_OVERLAY_NAMES.has(name.toLowerCase()) || (!os && OS_OVERLAY_NAMES.has(name.toLowerCase()))) {
    throw new Error(`Invalid ${label}: "${name}" is a reserved overlay name`);
  }
  return name;
}

export function validatePathSegment(value, label) {
  if (typeof value !== 'string' || !value || value === '.' || value === '..'
    || /[<>:"|?*\\/]|[. ]$/u.test(value) || CONTROL.test(value)
    || /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/iu.test(value)) {
    throw new Error(`Unsafe path segment in ${label}`);
  }
  return value;
}

export function validateProjectionSubpath(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} must be a relative path`);
  const parts = value.split(/[\\/]/u).map(part => validatePathSegment(part, label));
  if (parts.some(part => part.toLowerCase() === '.git')) throw new Error(`${label} cannot select a .git entry`);
  return parts.join('/');
}

export function validateHostDataPath(value, label) {
  if (typeof value !== 'string' || CONTROL.test(value) || !value.trim() || value !== value.trim()
    || /^[/\\]{2}[?.][/\\]/u.test(value)) throw new Error(`Unsafe ${label}; expected an absolute path`);
  const windows = /^(?:[a-z]:[/\\]|\\\\[^\\])/iu.test(value);
  if (!windows && (!posix.isAbsolute(value) || value.startsWith('//') || value.includes('\\'))) {
    throw new Error(`Unsafe ${label}; expected an absolute path`);
  }
  const fsPath = windows ? win32 : posix;
  const root = fsPath.parse(value).root;
  if (windows && value.startsWith('\\\\')) {
    const serverAndShare = root.split(/[\\/]/u).filter(Boolean);
    if (serverAndShare.length !== 2) throw new Error(`Unsafe ${label}; expected a UNC server and share`);
    serverAndShare.forEach(part => validatePathSegment(part, label));
  }
  const parts = (windows ? value.slice(root.length).split(/[\\/]/u) : value.slice(root.length).split('/')).filter(Boolean);
  if (parts.some(part => part === '.' || part === '..')) {
    throw new Error(`Unsafe ${label}; path traversal or ambiguous path`);
  }
  if (windows) parts.forEach(part => validatePathSegment(part, label));
  return value;
}

function stringList(value, label, validate) {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`);
  return value.map(item => validate(item, label));
}

export function validateProjectionPathList(value, label) {
  return stringList(value, label, validateHostDataPath);
}

export function isHomeWorkspace(workspace, machine) {
  if (typeof workspace !== 'string' || !workspace) return false;
  if (/^~[/\\]*$/u.test(workspace)) return true;
  for (const home of [machine?.platform?.homeDir, machine?.blueprintVenuePolicy?.homeDir, machine?.metadata?.homeDir]) {
    if (typeof home !== 'string' || !home) continue;
    const windows = ['win32', 'windows'].includes(machine?.platform?.os?.toLowerCase?.())
      || /^(?:[a-z]:[/\\]|[/\\]{2})/iu.test(home);
    const paths = windows ? win32 : posix;
    if (!paths.isAbsolute(home) || !paths.isAbsolute(workspace)) continue;
    const canonical = path => windows
      ? win32.normalize(path.replace(/^\\\\\?\\UNC\\/iu, '\\\\').replace(/^\\\\\?\\/u, ''))
        .replace(/[. ]+(?=\\|$)/gu, '').replace(/\\+$/u, '').toLowerCase()
      : posix.normalize(path).replace(/\/+$/u, '');
    if (canonical(home) === canonical(workspace)) return true;
  }
  return false;
}

function parseSuite(raw, label, defaults = {}) {
  const suite = { ...defaults, ...object(raw, label) };
  validateProjectionId(suite.id, `${label}.id`);
  optionalBoolean(suite.enabled, `${label}.enabled`);
  if (suite.sourceRepoKey !== undefined &&
      (typeof suite.sourceRepoKey !== 'string' || !suite.sourceRepoKey.trim() || CONTROL.test(suite.sourceRepoKey))) {
    throw new Error(`Invalid ${label}.sourceRepoKey`);
  }
  for (const field of ['plugins', 'skills']) {
    if (suite[field] === undefined) continue;
    const filter = { ...object(suite[field], `${label}.${field}`) };
    for (const mode of ['include', 'disable']) {
      if (filter[mode] !== undefined) filter[mode] = stringList(filter[mode], `${label}.${field}.${mode}`, validatePathSegment);
    }
    suite[field] = filter;
  }
  if (suite.scopes !== undefined) {
    suite.scopes = { ...object(suite.scopes, `${label}.scopes`) };
    for (const scope of ['machines', 'profiles']) {
      if (suite.scopes[scope] === undefined) continue;
      suite.scopes[scope] = stringList(suite.scopes[scope], `${label}.scopes.${scope}`,
        (item, field) => validateProjectionId(item, field, { pathSegment: scope === 'machines' }));
    }
  }
  return suite;
}

export function parseApertureLoadout(raw) {
  const parsed = typeof raw === 'string' || Buffer.isBuffer(raw) ? JSON.parse(String(raw).replace(/^\uFEFF/u, '')) : raw;
  const doc = object(parsed, 'Aperture loadout');
  if (doc.schemaVersion !== 1) throw new Error('Unsupported Aperture loadout schemaVersion; expected 1');
  const baseSuite = parseSuite(doc.baseSuite ?? {}, 'baseSuite', { id: 'aperture-harness' });
  if (baseSuite.id !== 'aperture-harness' || baseSuite.enabled === false) throw new Error('baseSuite must enable aperture-harness');
  const suites = doc.consumingSuites === undefined ? [] : doc.consumingSuites;
  if (!Array.isArray(suites)) throw new Error('consumingSuites must be an array');
  const used = new Set([baseSuite.id, 'knowledge-overlay']);
  const consumingSuites = suites.map((rawSuite, index) => {
    const suite = parseSuite(rawSuite, `consumingSuites[${index}]`);
    if (used.has(suite.id.toLowerCase())) throw new Error(`Duplicate suite id: ${suite.id}`);
    used.add(suite.id.toLowerCase());
    return suite;
  });
  const knowledgeOverlay = {
    enabled: true,
    hostOverlaySubpath: 'aperture/host-overlay',
    machineVenueSubpath: 'aperture/machine-venue',
    ...object(doc.knowledgeOverlay ?? {}, 'knowledgeOverlay'),
  };
  optionalBoolean(knowledgeOverlay.enabled, 'knowledgeOverlay.enabled');
  for (const key of ['hostOverlaySubpath', 'machineVenueSubpath']) {
    knowledgeOverlay[key] = validateProjectionSubpath(knowledgeOverlay[key], `knowledgeOverlay.${key}`);
  }
  return { ...doc, baseSuite, consumingSuites, knowledgeOverlay };
}
