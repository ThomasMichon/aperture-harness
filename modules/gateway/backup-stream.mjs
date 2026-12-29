import { createHash } from 'node:crypto';
import { closeSync, fstatSync, fsyncSync, openSync, readSync, statSync, writeSync } from 'node:fs';

export const MAX_PACKED_BYTES = 32 * 1024 ** 3;
const MAX_INDEX_BYTES = 32 * 1024 ** 2;
const MAX_INDEX_ENTRIES = 100_000;
const CHUNK_BYTES = 1024 ** 2;

export function writeAll(fd, bytes, position = null) {
  for (let offset = 0; offset < bytes.length;) {
    const n = writeSync(fd, bytes, offset, bytes.length - offset, position === null ? null : position + offset);
    if (!n) throw new Error('Short backup write');
    offset += n;
  }
}

export function readExact(fd, size, position) {
  const bytes = Buffer.allocUnsafe(size);
  for (let offset = 0; offset < size;) {
    const n = readSync(fd, bytes, offset, size - offset, position + offset);
    if (!n) throw new Error('Truncated backup archive');
    offset += n;
  }
  return bytes;
}

export function fileSource(file, offset = 0, size = statSync(file).size) {
  return { file, offset, size };
}

export function visitSource(source, consume) {
  if (Buffer.isBuffer(source)) {
    for (let i = 0; i < source.length; i += CHUNK_BYTES) consume(source.subarray(i, i + CHUNK_BYTES));
    return;
  }
  const fd = openSync(source.file, 'r');
  try {
    for (let i = 0; i < source.size; i += CHUNK_BYTES) {
      consume(readExact(fd, Math.min(CHUNK_BYTES, source.size - i), source.offset + i));
    }
  } finally { closeSync(fd); }
}

export function describeSource(source) {
  const hash = createHash('sha256');
  visitSource(source, bytes => hash.update(bytes));
  return { sizeBytes: Buffer.isBuffer(source) ? source.length : source.size, sha256: hash.digest('hex') };
}

export function writeSource(path, source) {
  const fd = openSync(path, 'wx', 0o600);
  try {
    visitSource(source, bytes => writeAll(fd, bytes));
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

export function readSource(source) {
  if (Buffer.isBuffer(source)) return source;
  const fd = openSync(source.file, 'r');
  try { return readExact(fd, source.size, source.offset); }
  finally { closeSync(fd); }
}

// The encrypted index names each payload; payloads follow in index order with no base64 framing.
export function encodePackedIndex(manifest, entries) {
  const sizes = entries.map(([key, source]) => [key, Buffer.isBuffer(source) ? source.length : source.size]);
  const meta = Buffer.from(JSON.stringify({ manifest, sizes }));
  if (sizes.length > MAX_INDEX_ENTRIES || meta.length > MAX_INDEX_BYTES
    || sizes.reduce((sum, [, size]) => sum + size, meta.length + 4) > MAX_PACKED_BYTES) {
    throw new Error('Whole-system backup exceeds the packed archive capacity');
  }
  const length = Buffer.alloc(4);
  length.writeUInt32BE(meta.length);
  return [length, meta];
}

export function decodePackedIndex(input) {
  const isBuffer = Buffer.isBuffer(input);
  const fd = isBuffer ? null : openSync(input, 'r');
  try {
    const size = isBuffer ? input.length : fstatSync(fd).size;
    const read = (offset, count) => isBuffer ? input.subarray(offset, offset + count) : readExact(fd, count, offset);
    if (size < 4 || size > MAX_PACKED_BYTES) throw new Error('Invalid packed backup length');
    const length = read(0, 4).readUInt32BE();
    if (!length || length > MAX_INDEX_BYTES || length + 4 > size) throw new Error('Invalid packed backup index length');
    const { manifest, sizes } = JSON.parse(read(4, length).toString('utf8'));
    if (!Array.isArray(sizes) || sizes.length > MAX_INDEX_ENTRIES) throw new Error('Invalid packed backup payload index');
    let offset = 4 + length;
    const entries = new Map();
    for (const [key, bytes] of sizes) {
      if (typeof key !== 'string' || entries.has(key) || !Number.isSafeInteger(bytes) || bytes < 0 || bytes > size - offset) {
        throw new Error('Invalid packed backup payload range');
      }
      entries.set(key, isBuffer ? read(offset, bytes) : fileSource(input, offset, bytes));
      offset += bytes;
    }
    if (offset !== size) throw new Error('Unexpected packed backup payload bytes');
    return { manifest, entries };
  } finally { if (fd !== null) closeSync(fd); }
}
