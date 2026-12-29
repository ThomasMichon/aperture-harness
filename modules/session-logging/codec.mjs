import { createHash } from 'node:crypto';
import * as zlib from 'node:zlib';

export const SESSION_LOG_SCHEMA_VERSION = 1;
export const DEFAULT_MAX_DECOMPRESS_BYTES = 16 * 1024 * 1024; // 16 MiB safety bound

export function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function hasNativeZstd() {
  return typeof zlib.zstdCompressSync === 'function' && typeof zlib.zstdDecompressSync === 'function';
}

/**
 * Compresses bytes using native Zstandard (Zstd) with deterministic metadata.
 * Falls back to gzip only on older Node runtimes lacking built-in Zstd.
 */
export function compressPayload(input, { level = 3 } = {}) {
  const raw = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
  if (hasNativeZstd()) {
    const compressed = zlib.zstdCompressSync(raw, {
      params: { [zlib.constants.ZSTD_c_compressionLevel]: level },
    });
    return {
      codec: 'zstd',
      compressed,
      uncompressedBytes: raw.length,
      compressedBytes: compressed.length,
      sha256: sha256Hex(raw),
    };
  }
  const compressed = zlib.gzipSync(raw, { level: 6 });
  return {
    codec: 'gzip',
    compressed,
    uncompressedBytes: raw.length,
    compressedBytes: compressed.length,
    sha256: sha256Hex(raw),
  };
}

/**
 * Decompresses a Zstd (or gzip) payload with strict output-byte bounds and optional SHA-256 verification.
 */
export function decompressPayload(buf, {
  codec = 'zstd',
  expectedSha256 = null,
  maxOutputBytes = DEFAULT_MAX_DECOMPRESS_BYTES,
} = {}) {
  if (!Buffer.isBuffer(buf)) throw new Error('Expected Buffer for compressed payload');
  let raw;
  if (codec === 'zstd') {
    if (!hasNativeZstd()) throw new Error('Native Zstd decompression is unavailable on this Node runtime');
    raw = zlib.zstdDecompressSync(buf, { maxOutputLength: maxOutputBytes });
  } else if (codec === 'gzip') {
    raw = zlib.gunzipSync(buf, { maxOutputLength: maxOutputBytes });
  } else {
    throw new Error(`Unsupported session-log codec: ${String(codec)}`);
  }
  if (raw.length > maxOutputBytes) {
    throw new Error(`Decompressed payload (${raw.length} bytes) exceeds bound (${maxOutputBytes})`);
  }
  if (expectedSha256 && sha256Hex(raw) !== expectedSha256) {
    throw new Error('Decompressed payload SHA-256 integrity mismatch');
  }
  return raw;
}
