import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { WORKSPACE_FILE_TOOLS } from './workspace-file-tools.mjs';
import { isReservedMuxedVenuePrefix } from '../gateway/venue-projection.mjs';
export { classifyAttachTurnBoundary, VENUE_MUX_CAPABILITY, venueProjectionOptions } from '../gateway/venue-projection.mjs';

const objectSchema = (properties, required = []) => ({ type: 'object', properties, required });
const string = { type: 'string' };
const number = { type: 'number' };
const shellSchema = objectSchema({
  command: string, description: string, timeout: number, mode: { type: 'string', enum: ['sync', 'async'] },
  shellId: string,
}, ['command']);
const readShellSchema = objectSchema({ shellId: string, delay: number }, ['shellId']);

function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) freeze(item);
    Object.freeze(value);
  }
  return value;
}

export const CORE_MUXED_VENUE_TOOLS = freeze([
  ...WORKSPACE_FILE_TOOLS,
  { name: 'bash', parameters: shellSchema },
  { name: 'read_bash', parameters: readShellSchema },
  { name: 'powershell', parameters: shellSchema },
  { name: 'read_powershell', parameters: readShellSchema },
].map(({ name, parameters }) => ({
  name: `venue_${name}`,
  nativeName: name,
  description: `Same as built-in ${name}, executed on the specified Venue.`,
  parameters: {
    ...structuredClone(parameters),
    properties: {
      ...structuredClone(parameters.properties),
      venue: { type: 'string', description: 'Attached Venue handle/prefix.' },
    },
    required: [...parameters.required, 'venue'],
  },
})));

export const CORE_VENUE_TOOL_SCHEMAS = Object.freeze(Object.fromEntries(
  CORE_MUXED_VENUE_TOOLS.map(tool => [tool.nativeName, tool.parameters]),
));
export const CORE_VENUE_TOOL_NAMES = Object.freeze(Object.keys(CORE_VENUE_TOOL_SCHEMAS));

const annotations = new Set(['$comment', 'title', 'description', 'default', 'examples', 'deprecated', 'readOnly', 'writeOnly']);
const composites = ['oneOf', 'anyOf', 'allOf'];
const lowerBounds = ['minimum', 'exclusiveMinimum', 'minLength', 'minItems', 'minProperties'];
const upperBounds = ['maximum', 'exclusiveMaximum', 'maxLength', 'maxItems', 'maxProperties'];
const types = ['object', 'array', 'string', 'number', 'integer', 'boolean', 'null'];
const own = (obj, key) => Object.hasOwn(obj, key);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const sorted = obj => Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
function sortJson(value) {
  if (Array.isArray(value)) return value.map(sortJson);
  if (record(value)) return sorted(Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sortJson(v)])));
  return value;
}

function sortSet(values) {
  return values.map(sortJson).sort((a, b) => {
    const x = JSON.stringify(a), y = JSON.stringify(b);
    return x < y ? -1 : x > y ? 1 : 0;
  });
}

export function canonicalizeJsonSchema(schema) {
  if (!record(schema)) return sortJson(schema);
  const entries = [];
  for (const [k, v] of Object.entries(schema)) {
    if (annotations.has(k)) continue;
    if (k === 'properties' && record(v)) {
      entries.push([k, sorted(Object.fromEntries(Object.entries(v).map(([name, child]) => [name, canonicalizeJsonSchema(child)])))]);
    } else if (k === 'items' || k === 'additionalProperties') {
      entries.push([k, canonicalizeJsonSchema(v)]);
    } else if (composites.includes(k) && Array.isArray(v)) {
      entries.push([k, sortSet(v.map(canonicalizeJsonSchema))]);
    } else {
      entries.push([k, ['type', 'required', 'enum'].includes(k) && Array.isArray(v) ? sortSet(v) : sortJson(v)]);
    }
  }
  return sorted(Object.fromEntries(entries));
}

export function hashJsonSchema(schema) {
  return createHash('sha256').update(JSON.stringify(canonicalizeJsonSchema(schema)) ?? 'undefined').digest('hex');
}

function schemaIssue(schema, path) {
  if (typeof schema === 'boolean') return null;
  if (!record(schema)) return `${path}: expected a schema object or boolean`;
  for (const [key, value] of Object.entries(schema)) {
    const at = `${path}.${key}`;
    if (annotations.has(key) || key === 'const') continue;
    if (key === 'properties' && record(value)) {
      for (const [name, child] of Object.entries(value)) {
        const issue = schemaIssue(child, `${at}.${name}`);
        if (issue) return issue;
      }
    } else if (key === 'items' || key === 'additionalProperties') {
      const issue = schemaIssue(value, at);
      if (issue) return issue;
    } else if (composites.includes(key) && Array.isArray(value) && value.length) {
      for (const child of value) {
        const issue = schemaIssue(child, at);
        if (issue) return issue;
      }
    } else if (key === 'type' && (Array.isArray(value) ? value.length && value.every(t => types.includes(t)) : types.includes(value))) {
      continue;
    } else if (key === 'required' && Array.isArray(value) && value.every(v => typeof v === 'string')) {
      continue;
    } else if (key === 'enum' && Array.isArray(value) && value.length) {
      continue;
    } else if ([...lowerBounds, ...upperBounds].includes(key)
      && (/(Length|Items|Properties)$/u.test(key) ? Number.isSafeInteger(value) && value >= 0 : Number.isFinite(value))) {
      continue;
    } else if (key === 'uniqueItems' && typeof value === 'boolean') {
      continue;
    } else if (key === 'pattern' && typeof value === 'string') {
      try { new RegExp(value, 'u'); } catch { return `${at}: invalid regular expression`; }
    } else {
      return `${at}: unsupported or invalid JSON Schema keyword`;
    }
  }
  return null;
}

function proveSubset(host, venue, path = '$') {
  if (host === false || venue === true || isDeepStrictEqual(host, venue)) return null;
  if (venue === false) return `${path}: Venue does not accept this argument shape`;
  if (host === true) host = {};

  const { anyOf: alternatives, allOf: intersections, oneOf: exclusive, ...shape } = venue;
  if (exclusive && !isDeepStrictEqual(host.oneOf, exclusive)) return `${path}.oneOf: exclusive alternatives differ`;
  if (alternatives && !isDeepStrictEqual(host.anyOf, alternatives)
    && alternatives.every(arm => proveSubset(host, arm, path))) return `${path}.anyOf: no proven alternative`;
  for (const arm of intersections ?? []) {
    if (host.allOf?.some(part => isDeepStrictEqual(part, arm))) continue;
    const issue = proveSubset(host, arm, `${path}.allOf`);
    if (issue) return issue;
  }

  const allowedTypes = s => s.type === undefined ? types : Array.isArray(s.type) ? s.type : [s.type];
  if (allowedTypes(host).some(t => !allowedTypes(shape).includes(t)
    && !(t === 'integer' && allowedTypes(shape).includes('number')))) return `${path}.type: Venue narrows the accepted types`;
  const allowedValues = s => own(s, 'const') ? [s.const] : s.enum;
  const hValues = allowedValues(host);
  for (const allowed of [own(shape, 'const') ? [shape.const] : undefined, shape.enum]) {
    if (allowed && (!hValues || hValues.some(v => !allowed.some(w => isDeepStrictEqual(v, w))))) {
      return `${path}.enum/const: Venue narrows the accepted values`;
    }
  }
  for (const key of lowerBounds) {
    if (own(shape, key) && (!own(host, key) || host[key] < shape[key])) return `${path}.${key}: Venue raises the lower bound`;
  }
  for (const key of upperBounds) {
    if (own(shape, key) && (!own(host, key) || host[key] > shape[key])) return `${path}.${key}: Venue lowers the upper bound`;
  }
  if (shape.uniqueItems && !host.uniqueItems) return `${path}.uniqueItems: Venue requires unique items`;
  if (own(shape, 'pattern') && shape.pattern !== host.pattern) return `${path}.pattern: Venue pattern differs`;
  if (own(shape, 'items')) {
    const issue = proveSubset(host.items ?? true, shape.items, `${path}.items`);
    if (issue) return issue;
  }
  for (const prop of shape.required ?? []) {
    if (!host.required?.includes(prop)) return `${path}.required: Venue requires "${prop}"`;
  }
  const hProps = host.properties ?? {};
  const vProps = shape.properties ?? {};
  for (const key of new Set([...Object.keys(hProps), ...Object.keys(vProps)])) {
    const issue = proveSubset(own(hProps, key) ? hProps[key] : host.additionalProperties ?? true,
      own(vProps, key) ? vProps[key] : shape.additionalProperties ?? true, `${path}.properties.${key}`);
    if (issue) return issue;
  }
  return own(shape, 'additionalProperties')
    ? proveSubset(host.additionalProperties ?? true, shape.additionalProperties, `${path}.additionalProperties`)
    : null;
}

export function checkCoreToolSchemaCompatibility(hostCoreSchema, venueCoreSchema) {
  const host = canonicalizeJsonSchema(hostCoreSchema);
  if (record(host?.properties)) delete host.properties.venue;
  if (Array.isArray(host?.required)) host.required = host.required.filter(key => key !== 'venue');
  const venue = canonicalizeJsonSchema(venueCoreSchema);
  // Fail closed on dialects, references, or constraints this structural proof cannot interpret.
  const reason = schemaIssue(host, 'Host') || schemaIssue(venue, 'Venue') || proveSubset(host, venue);
  return { compatible: !reason, reason, hostSchemaHash: hashJsonSchema(host), venueSchemaHash: hashJsonSchema(venue) };
}

export function projectVenueTools({ tools, prefix, projectionMode = 'prefixed', hostCoreSchemas = CORE_VENUE_TOOL_SCHEMAS }) {
  if (projectionMode === 'muxed' && isReservedMuxedVenuePrefix(prefix)) {
    throw new Error(`Venue prefix "${prefix}" is reserved for statically registered Venue tools; choose another prefix`);
  }
  const muxedTools = [], fallbackTools = [], schemaDrift = [], projected = [];
  for (const { nativeName, definition, parameters } of tools) {
    const prefixed = `${prefix}_${nativeName}`;
    if (projectionMode === 'muxed' && own(hostCoreSchemas, nativeName) && own(CORE_VENUE_TOOL_SCHEMAS, nativeName)) {
      const { compatible, ...drift } = checkCoreToolSchemaCompatibility(hostCoreSchemas[nativeName], parameters);
      if (compatible) {
        muxedTools.push(`venue_${nativeName}`);
        continue;
      }
      schemaDrift.push({ tool: nativeName, ...drift });
    }
    if (projectionMode === 'muxed' && prefixed.startsWith('venue_') && own(CORE_VENUE_TOOL_SCHEMAS, prefixed.slice(6))) {
      throw new Error(`Venue prefix "${prefix}" conflicts with static tool "${prefixed}"; choose a different prefix`);
    }
    fallbackTools.push(prefixed);
    projected.push({ ...definition, name: prefixed });
  }
  return { projectionMode, muxedTools, fallbackTools, schemaDrift, tools: projected };
}

function shellFor(name) {
  if (name === 'venue_bash' || name === 'venue_read_bash') return 'bash';
  if (name === 'venue_powershell' || name === 'venue_read_powershell') return 'powershell';
  return null;
}

export function createVenueToolMuxer({ getAttachments } = {}) {
  const sessions = new Map();
  function setAttachments(sessionId, attachments) {
    if (attachments.length) sessions.set(sessionId, attachments);
    else sessions.delete(sessionId);
  }
  async function execute(sessionId, name, args, toolCallId) {
    if (typeof args?.venue !== 'string' || !args.venue.trim()) throw new Error(`${name} requires a non-empty venue handle`);
    const nativeName = CORE_MUXED_VENUE_TOOLS.find(tool => tool.name === name)?.nativeName;
    if (!nativeName) throw new Error(`Unknown static Venue tool "${name}"`);
    const attachments = (getAttachments ? await getAttachments(sessionId) : sessions.get(sessionId) ?? [])
      .filter(att => att.admitting !== false);
    const handle = att => att.venueHandle ?? att.prefix;
    const venue = attachments.find(att => handle(att) === args.venue.trim());
    if (!venue) throw new Error(`Venue "${args.venue}" is not attached. Attached Venues: ${attachments.map(handle).join(', ') || 'none'}`);
    const shell = shellFor(name);
    const expected = venue.platform === 'win32' ? 'powershell'
      : ['linux', 'darwin'].includes(venue.platform) ? 'bash' : null;
    if (shell && expected && shell !== expected) {
      const supported = attachments.filter(att => att.muxedTools?.includes(name)).map(handle).join(', ') || 'none';
      const expectedName = name.startsWith('venue_read_') ? `venue_read_${expected}` : `venue_${expected}`;
      const alternative = venue.muxedTools?.includes(expectedName) ? expectedName
        : (venue.fallbackTools?.find(tool => tool === `${handle(venue)}_${expectedName.slice(6)}`) ?? `${expectedName} when enabled`);
      throw new Error(`Venue "${handle(venue)}" uses ${alternative} (${venue.platform}). Venues supporting ${name}: ${supported}`);
    }
    const fallback = `${handle(venue)}_${nativeName}`;
    if (venue.fallbackTools?.includes(fallback)) {
      const drift = venue.schemaDrift?.find(entry => entry.tool === nativeName);
      throw new Error(`${name} is not available on "${handle(venue)}"${drift ? ` because its schema differs (${drift.reason})` : ''}. Call ${fallback} instead.`);
    }
    if (!venue.muxedTools?.includes(name)) throw new Error(`Venue "${handle(venue)}" does not offer ${name}`);
    if (typeof toolCallId !== 'string' || !toolCallId) throw new Error(`${name} requires a tool call ID`);
    const { venue: _routing, ...nativeArgs } = args;
    return venue.executor({ name: nativeName, arguments: nativeArgs, toolCallId });
  }
  return { setAttachments, execute };
}
