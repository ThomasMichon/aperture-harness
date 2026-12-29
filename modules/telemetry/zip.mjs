import { deflateRawSync, inflateRawSync } from 'node:zlib';

// Zero-dependency standard PKZIP (DEFLATE + STORE) writer and bounded reader.
// Produces standard .zip files readable by OS tools, Python zipfile, unzip, and agents,
// while enforcing CRC-32 integrity, path-traversal rejection, and decompression bounds.

const LOCAL_FILE_HEADER_SIG = 0x04034b50;
const CENTRAL_DIR_HEADER_SIG = 0x02014b50;
const END_OF_CENTRAL_DIR_SIG = 0x06054b50;
const METHOD_STORE = 0;
const METHOD_DEFLATE = 8;

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function assertSafeEntryName(name) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 255) {
    throw new Error(`Invalid ZIP entry name: ${String(name)}`);
  }
  if (name.startsWith('/') || name.startsWith('\\') || /^[A-Za-z]:/u.test(name) || name.includes('\0')) {
    throw new Error(`Unsafe absolute ZIP entry path: ${name}`);
  }
  const normalized = name.replaceAll('\\', '/');
  const segments = normalized.split('/');
  if (segments.some(s => s === '' || s === '.' || s === '..')) {
    throw new Error(`Unsafe traversal in ZIP entry path: ${name}`);
  }
  return normalized;
}

function toDosTimeDate(date) {
  const d = date instanceof Date ? date : new Date();
  const year = Math.max(1980, Math.min(2107, d.getUTCFullYear()));
  const dosDate = ((year - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
  const dosTime = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2);
  return { dosTime, dosDate };
}

/**
 * Builds a standard ZIP archive Buffer from [{ name, data, compress = true }].
 */
export function createZipBuffer(entries, { mtime = new Date() } = {}) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error('ZIP archive requires at least one entry');
  }
  const { dosTime, dosDate } = toDosTimeDate(mtime);
  const localParts = [];
  const centralParts = [];
  const seen = new Set();
  let offset = 0;

  for (const item of entries) {
    const name = assertSafeEntryName(item?.name);
    if (seen.has(name)) throw new Error(`Duplicate ZIP entry: ${name}`);
    seen.add(name);

    const raw = Buffer.isBuffer(item.data) ? item.data : Buffer.from(String(item.data ?? ''), 'utf8');
    const nameBuf = Buffer.from(name, 'utf8');
    const crc = crc32(raw);

    let method = METHOD_STORE;
    let body = raw;
    if (item.compress !== false && raw.length > 0) {
      const deflated = deflateRawSync(raw, { level: 6 });
      if (deflated.length < raw.length) {
        method = METHOD_DEFLATE;
        body = deflated;
      }
    }

    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(LOCAL_FILE_HEADER_SIG, 0);
    localHdr.writeUInt16LE(20, 4); // version needed 2.0
    localHdr.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(dosTime, 10);
    localHdr.writeUInt16LE(dosDate, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(body.length, 18);
    localHdr.writeUInt32LE(raw.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);

    const centralHdr = Buffer.alloc(46);
    centralHdr.writeUInt32LE(CENTRAL_DIR_HEADER_SIG, 0);
    centralHdr.writeUInt16LE(20, 4);
    centralHdr.writeUInt16LE(20, 6);
    centralHdr.writeUInt16LE(0x0800, 8);
    centralHdr.writeUInt16LE(method, 10);
    centralHdr.writeUInt16LE(dosTime, 12);
    centralHdr.writeUInt16LE(dosDate, 14);
    centralHdr.writeUInt32LE(crc, 16);
    centralHdr.writeUInt32LE(body.length, 20);
    centralHdr.writeUInt32LE(raw.length, 24);
    centralHdr.writeUInt16LE(nameBuf.length, 28);
    centralHdr.writeUInt16LE(0, 30);
    centralHdr.writeUInt16LE(0, 32);
    centralHdr.writeUInt16LE(0, 34);
    centralHdr.writeUInt16LE(0, 36);
    centralHdr.writeUInt32LE(0, 38);
    centralHdr.writeUInt32LE(offset, 42);

    localParts.push(localHdr, nameBuf, body);
    centralParts.push(centralHdr, nameBuf);
    offset += localHdr.length + nameBuf.length + body.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(END_OF_CENTRAL_DIR_SIG, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

/**
 * Reads and verifies a ZIP Buffer with strict entry-count, path-safety, CRC-32,
 * and total uncompressed-byte bounds (preventing zip-bomb exhaustion).
 */
export function readZipBuffer(buf, {
  maxEntries = 32,
  maxTotalUncompressedBytes = 32 * 1024 * 1024,
} = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new Error('Truncated or invalid ZIP buffer');
  }

  // Locate End of Central Directory record within trailing 64 KiB + 22 bytes.
  const searchStart = Math.max(0, buf.length - (65535 + 22));
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= searchStart; i--) {
    if (buf.readUInt32LE(i) === END_OF_CENTRAL_DIR_SIG) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) throw new Error('ZIP End of Central Directory record not found');

  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const centralSize = buf.readUInt32LE(eocdOffset + 12);
  const centralOffset = buf.readUInt32LE(eocdOffset + 16);

  if (entryCount > maxEntries) {
    throw new Error(`ZIP entry count (${entryCount}) exceeds bound (${maxEntries})`);
  }
  if (centralOffset + centralSize > eocdOffset) {
    throw new Error('ZIP Central Directory extends past EOCD');
  }

  const out = new Map();
  let pos = centralOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < entryCount; i++) {
    if (pos + 46 > centralOffset + centralSize || buf.readUInt32LE(pos) !== CENTRAL_DIR_HEADER_SIG) {
      throw new Error('Corrupt ZIP Central Directory header');
    }
    const method = buf.readUInt16LE(pos + 10);
    const expectedCrc = buf.readUInt32LE(pos + 16);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOffset = buf.readUInt32LE(pos + 42);

    if (pos + 46 + nameLen + extraLen + commentLen > centralOffset + centralSize) {
      throw new Error('Truncated ZIP Central Directory entry');
    }
    const rawName = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    const name = assertSafeEntryName(rawName);
    if (out.has(name)) throw new Error(`Duplicate ZIP entry: ${name}`);

    if (uncompSize > maxTotalUncompressedBytes || totalUncompressed + uncompSize > maxTotalUncompressedBytes) {
      throw new Error(`ZIP uncompressed size exceeds bound (${maxTotalUncompressedBytes} bytes)`);
    }

    if (localOffset + 30 > centralOffset || buf.readUInt32LE(localOffset) !== LOCAL_FILE_HEADER_SIG) {
      throw new Error(`Invalid ZIP local header for '${name}'`);
    }
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    if (localOffset + 30 + localNameLen > centralOffset) {
      throw new Error(`Truncated ZIP local filename for '${name}'`);
    }
    const localRawName = buf.subarray(localOffset + 30, localOffset + 30 + localNameLen).toString('utf8');
    const localName = assertSafeEntryName(localRawName);
    if (localName !== name) {
      throw new Error(`ZIP local filename mismatch for '${name}'`);
    }
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > centralOffset) {
      throw new Error(`Truncated ZIP entry data for '${name}'`);
    }

    const compressed = buf.subarray(dataStart, dataEnd);
    let data;
    if (method === METHOD_STORE) {
      if (compSize !== uncompSize) {
        throw new Error(`ZIP STORE size mismatch for '${name}' (comp=${compSize}, uncomp=${uncompSize})`);
      }
      data = Buffer.from(compressed);
    } else if (method === METHOD_DEFLATE) {
      data = inflateRawSync(compressed, { maxOutputLength: maxTotalUncompressedBytes - totalUncompressed });
    } else {
      throw new Error(`Unsupported ZIP compression method (${method}) for '${name}'`);
    }

    if (data.length !== uncompSize) {
      throw new Error(`ZIP uncompressed size mismatch for '${name}' (expected ${uncompSize}, got ${data.length})`);
    }
    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new Error(`ZIP CRC-32 mismatch for '${name}' (expected ${expectedCrc}, got ${actualCrc})`);
    }

    totalUncompressed += data.length;
    out.set(name, data);
    pos += 46 + nameLen + extraLen + commentLen;
  }

  return out;
}
