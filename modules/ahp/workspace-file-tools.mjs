import {
  closeSync, constants, fstatSync, ftruncateSync, openSync, readSync, readdirSync, writeSync,
} from 'node:fs';
import { isAbsolute, matchesGlob, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MAX_VENUE_FILE_BYTES as MAX_BYTES, MAX_VENUE_FILE_REQUEST_BYTES, MAX_VENUE_FILE_REPLY_BYTES } from '../gateway/venue-file-contract.mjs';

const SENSITIVE = new Set(['.git', '.ssh', '.gnupg', '.aws', '.azure', '.kube', '.git-credentials', '.netrc', '.npmrc', '.pypirc']);
const FILE_FLAGS = constants.O_NOFOLLOW | constants.O_NONBLOCK;
const DIR_FLAGS = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const fdPath = fd => `/proc/self/fd/${fd}`;

function checkSegments(segments) {
  if (!segments.length || segments.some(p => typeof p !== 'string' || !p || p === '.' || p === '..'
      || /[/\0]/u.test(p) || (sep === '\\' && p.includes('\\')))) {
    throw new Error('Expected a workspace-relative file path');
  }
  const lower = segments.map(p => p.toLowerCase());
  if (lower.some((p, i) => SENSITIVE.has(p) || (p === 'gh' && lower[i - 1] === '.config')
      || (p === 'credentials' && lower[i - 1] === 'git')
      || (p === 'github cli' && lower[i - 1] === 'roaming'))) {
    throw new Error('File operation is blocked by the Venue credential boundary');
  }
}

function openDirectory(rootFd, names) {
  let fd = rootFd;
  try {
    for (const name of names) {
      const next = openSync(`${fdPath(fd)}/${name}`, DIR_FLAGS);
      if (fd !== rootFd) closeSync(fd);
      fd = next;
    }
    return fd;
  } catch (err) {
    if (fd !== rootFd) closeSync(fd);
    throw err;
  }
}

function listDirectory(fd, segments, readEntries) {
  return readEntries(fdPath(fd)).filter(entry => {
    try { checkSegments([...segments, entry]); return true; } catch { return false; }
  }).slice(0, 1000).join('\n');
}

function searchWorkspace(rootFd, name, segments, args, { rootSegments, readEntries, readText }) {
  if (typeof args.pattern !== 'string' || !args.pattern || args.pattern.length > 1024) {
    throw new Error('Expected a non-empty search pattern no longer than 1024 characters');
  }
  const expression = name === 'grep' ? new RegExp(args.pattern, '-i' in args && args['-i'] ? 'iu' : 'u') : null;
  const output = [];
  let visited = 0;
  let bytes = 0;
  let truncatedReason = null;
  function walk(dir, base, depth) {
    for (const entry of readEntries(fdPath(dir), { withFileTypes: true })) {
      if (++visited > 10_000) truncatedReason = '10,000 entries visited';
      else if (output.length >= 100) truncatedReason = '100 matches returned';
      else if (bytes >= 4 * MAX_BYTES) truncatedReason = '2 MiB of text scanned';
      if (truncatedReason) return;
      const current = [...base, entry.name];
      try { checkSegments([...rootSegments, ...current]); } catch { continue; }
      const path = current.join('/');
      const local = current.slice(segments.length).join('/');
      if (entry.isDirectory() && depth < 24) {
        let next;
        try {
          next = openSync(`${fdPath(dir)}/${entry.name}`, DIR_FLAGS);
          walk(next, current, depth + 1);
        } catch (err) {
          if (!err.code) throw err;
        } finally {
          if (next !== undefined) closeSync(next);
        }
        if (truncatedReason) return;
      } else if (entry.isFile()) {
        if (name === 'glob') {
          if (matchesGlob(local, args.pattern)) output.push(path);
        } else if (!args.glob || matchesGlob(local, args.glob)) {
          let text;
          try { text = readText(dir, entry.name); } catch { continue; }
          bytes += Buffer.byteLength(text);
          const line = text.split('\n').findIndex(line => expression.test(line));
          if (line !== -1) output.push(`${path}:${line + 1}`);
        }
      }
    }
  }
  const fd = openDirectory(rootFd, segments);
  try { walk(fd, segments, 0); } finally { if (fd !== rootFd) closeSync(fd); }
  if (truncatedReason) output.push(`[truncated: search budget reached (${truncatedReason}); narrow path or pattern]`);
  return output.join('\n');
}

function readWorkspaceText(dir, name) {
  const fd = openSync(`${fdPath(dir)}/${name}`, FILE_FLAGS | constants.O_RDONLY);
  try { return readWorkspaceTextFromFd(fd, fstatSync(fd)); } finally { closeSync(fd); }
}

function readWorkspaceTextFromFd(fd, st) {
  if (!st.isFile() || st.nlink !== 1 || st.size > MAX_BYTES) throw new Error('Expected a regular, singly linked text file no larger than 512 KiB');
  const bytes = Buffer.alloc(MAX_BYTES + 1);
  let count = 0;
  while (count < bytes.length) {
    const read = readSync(fd, bytes, count, bytes.length - count, count);
    if (!read) break;
    count += read;
  }
  if (count > MAX_BYTES) throw new Error('Workspace file exceeds 512 KiB');
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, count));
}

export function executeWorkspaceFileTool(rootFd, name, segments, args, {
  rootSegments = [], readEntries = readdirSync, readText = readWorkspaceText,
} = {}) {
  if (!Array.isArray(segments) || !Array.isArray(rootSegments)) throw new Error('Expected workspace path segments');
  const search = name === 'grep' || name === 'glob';
  const fullSegments = [...rootSegments, ...segments];
  if (fullSegments.length || (!search && name !== 'view')) checkSegments(fullSegments);
  if (search) return searchWorkspace(rootFd, name, segments, args, { rootSegments, readEntries, readText });
  if (name === 'view' && segments.length === 0) return listDirectory(rootFd, fullSegments, readEntries);
  if (!segments.length) checkSegments(segments);
  const parent = openDirectory(rootFd, segments.slice(0, -1));
  let fd;
  try {
    const leaf = `${fdPath(parent)}/${segments.at(-1)}`;
    if (name === 'create') {
      const content = boundedText(args.file_text);
      fd = openSync(leaf, FILE_FLAGS | constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o666);
      writeFileBytes(fd, content);
      return 'Created file';
    }
    if (name !== 'view' && name !== 'edit') throw new Error('Unsupported workspace file tool');
    fd = openSync(leaf, FILE_FLAGS | (name === 'view' ? constants.O_RDONLY : constants.O_RDWR));
    const st = fstatSync(fd);
    if (name === 'view' && st.isDirectory()) return listDirectory(fd, fullSegments, readEntries);
    const text = readWorkspaceTextFromFd(fd, st);
    if (name === 'view') {
      const range = args.view_range;
      if (range === undefined) return text;
      if (!Array.isArray(range) || range.length !== 2 || !range.every(Number.isSafeInteger)
          || range[0] < 1 || (range[1] !== -1 && range[1] < range[0])) throw new Error('Invalid view_range');
      return text.split('\n').slice(range[0] - 1, range[1] === -1 ? undefined : range[1]).join('\n');
    }
    const old = args.old_str;
    const replacement = args.new_str;
    if (typeof old !== 'string' || !old || typeof replacement !== 'string') throw new Error('edit requires old_str and new_str');
    const i = text.indexOf(old);
    if (i < 0 || text.indexOf(old, i + 1) !== -1) throw new Error('old_str must match exactly once');
    const content = boundedText(text.slice(0, i) + replacement + text.slice(i + old.length));
    writeFileBytes(fd, content);
    ftruncateSync(fd, content.length);
    return 'Edited file';
  } finally {
    if (fd !== undefined) closeSync(fd);
    if (parent !== rootFd) closeSync(parent);
  }
}

function boundedText(value) {
  if (typeof value !== 'string' || Buffer.byteLength(value) > MAX_BYTES) throw new Error('Expected text no larger than 512 KiB');
  return Buffer.from(value);
}

function writeFileBytes(fd, content) {
  let offset = 0;
  while (offset < content.length) {
    const written = writeSync(fd, content, offset, content.length - offset, offset);
    if (!written) throw new Error('Could not write the complete workspace file');
    offset += written;
  }
}

export const WORKSPACE_FILE_TOOLS = [
  { name: 'view', description: 'Read a text file or list one directory', properties: { view_range: { type: 'array', items: { type: 'integer' } } }, required: [] },
  { name: 'edit', description: 'Replace a unique text match in an existing file', properties: { old_str: { type: 'string' }, new_str: { type: 'string' } }, required: ['old_str', 'new_str'] },
  { name: 'create', description: 'Create a new text file without overwriting an existing file', properties: { file_text: { type: 'string' } }, required: ['file_text'] },
  { name: 'glob', description: 'Find workspace files matching a glob pattern', properties: { pattern: { type: 'string' } }, required: ['pattern'], search: true },
  { name: 'grep', description: 'Find workspace files matching a regular expression', properties: { pattern: { type: 'string' }, glob: { type: 'string' }, '-i': { type: 'boolean' } }, required: ['pattern'], search: true },
].map(({ name, description, properties, required, search }) => ({
  name, description, parameters: { type: 'object', properties: { path: { type: 'string' }, ...properties }, required: search ? required : ['path', ...required] },
}));

const helperPath = fileURLToPath(import.meta.url);

export function workspaceFileSegments(root, path) {
  const within = relative(root, resolve(root, path));
  if (isAbsolute(within) || within === '..' || within.startsWith(`..${sep}`)) {
    throw new Error('File path escapes the Venue workspace');
  }
  const segments = within ? within.split(sep) : [];
  checkSegments([...resolve(root).split(sep).filter(Boolean), ...segments]);
  return segments;
}

export function createWorkspaceFileDispatcher(root, execute) {
  const tails = new Map();
  return function dispatch(name, args, { beforeExecute } = {}) {
    const search = name === 'glob' || name === 'grep';
    const path = args?.path ?? (search ? '.' : null);
    if (typeof path !== 'string' || !path.trim()) throw new Error('A workspace file path is required');
    const segments = workspaceFileSegments(root, path);
    if (segments.length || (!search && name !== 'view')) checkSegments(segments);
    const key = segments.join('/');
    // Wait for the entire helper, including its write and exit, before starting another call on this path.
    const operation = (tails.get(key) ?? Promise.resolve()).then(() => {
      // Check authorization synchronously after the prior helper exits, just before starting the next one.
      beforeExecute?.();
      return execute(name, segments, args);
    });
    const tail = operation.then(() => {}, () => {});
    tails.set(key, tail);
    tail.then(() => { if (tails.get(key) === tail) tails.delete(key); });
    return operation;
  };
}

export function createWorkspaceFileTools(workspace, boundary) {
  const root = resolve(workspace);
  const rootSegments = root.split(sep).filter(Boolean);
  if (!rootSegments.length) throw new Error('Venue workspace cannot be the filesystem root');
  checkSegments(rootSegments);
  if (process.platform !== 'linux' || !boundary.workerIdentity || typeof boundary.spawnContained !== 'function') {
    throw new Error('Venue file tools require Linux descriptor traversal under the contained worker account');
  }
  const systemRoot = openSync('/', DIR_FLAGS);
  let rootFd;
  try {
    rootFd = openDirectory(systemRoot, rootSegments);
  } finally { closeSync(systemRoot); }

  return {
    execute: createWorkspaceFileDispatcher(root, (name, segments, args) => {
      if (rootFd === null) throw new Error('Workspace file tools are closed');
      const input = JSON.stringify({ name, segments, args, rootSegments });
      if (Buffer.byteLength(input) > MAX_VENUE_FILE_REQUEST_BYTES) throw new Error('Workspace file request is too large');
      return new Promise((resolveTool, reject) => {
        const child = boundary.spawnContained(process.execPath, [helperPath, '--workspace-file-tool'], {
          env: {},
          stdio: ['pipe', 'pipe', 'ignore', rootFd],
        });
        const chunks = [];
        let size = 0;
        let childError;
        const timer = (name === 'grep' || name === 'glob') ? setTimeout(() => {
          childError = new Error('Workspace search exceeded its time limit');
          child.kill('SIGKILL');
        }, 2000) : null;
        timer?.unref();
        child.stdout.on('data', chunk => {
          size += chunk.length;
          if (size <= MAX_VENUE_FILE_REPLY_BYTES) chunks.push(chunk);
        });
        child.stdin.on('error', err => { childError = err; });
        child.once('error', err => { childError = err; });
        child.once('close', code => {
          clearTimeout(timer);
          if (childError) { reject(childError); return; }
          if (code !== 0 || size > MAX_VENUE_FILE_REPLY_BYTES) { reject(new Error('Contained workspace file tool did not complete')); return; }
          try {
            const result = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            if (result.error) reject(new Error(result.error));
            else resolveTool(result.text);
          } catch (err) { reject(err); }
        });
        child.stdin.end(input);
      });
    }),
    close() {
      if (rootFd !== null) closeSync(rootFd);
      rootFd = null;
    },
  };
}

if (process.argv[1] === helperPath && process.argv[2] === '--workspace-file-tool') {
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of process.stdin) {
      size += chunk.length;
      if (size > MAX_VENUE_FILE_REQUEST_BYTES) throw new Error('Workspace file request is too large');
      chunks.push(chunk);
    }
    const { name, segments, args, rootSegments } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!Array.isArray(rootSegments) || !rootSegments.length) throw new Error('Missing workspace root context');
    process.stdout.write(JSON.stringify({ text: executeWorkspaceFileTool(3, name, segments, args, { rootSegments }) }));
  } catch (err) {
    process.stdout.write(JSON.stringify({ error: err.code ? `Workspace file operation failed (${err.code})` : err.message }));
  }
}
