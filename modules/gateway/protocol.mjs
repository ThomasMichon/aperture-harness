import { createHash } from 'node:crypto';

export const PROTOCOL_V1 = 'aperture-gw/1';

export const FRAME_CONTROL = 0x01;
export const FRAME_DATA = 0x02;
export const FRAME_CLOSE = 0x03;

export const MAX_CONTROL_BYTES = 256 * 1024;
export const MAX_DATA_CHUNK_BYTES = 1024 * 1024;
export const VALID_ROLES = new Set(['authority', 'proxy', 'provider', 'user', 'admin']);
export function isAuthorizedHostProvider(host, provider) {
  return !host.owner || provider.principal === host.owner || provider.hostAdmin === true;
}

export function selectHostProvider(providers, hostId, getRouteHosts, authorize = isAuthorizedHostProvider) {
  const hosts = getRouteHosts();
  const host = hosts.find(record => record.hostId === hostId);
  if (!host) return null;
  const exact = providers.find(provider => provider.metadata?.hostId === hostId && authorize(host, provider));
  if (exact) return exact;
  if (providers.length !== 1 || providers[0].metadata?.hostId) return null;
  // An unlabelled legacy registration is safe only on a route assigned to one legacy Host.
  return hosts.length === 1 && authorize(host, providers[0]) ? providers[0] : null;
}

export const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;

export function assertValidName(value, label = 'name') {
  if (typeof value !== 'string' || !NAME_RE.test(value)) {
    throw new Error(`Invalid ${label}: ${value}`);
  }
  return value;
}

export function assertValidRole(role, service = null) {
  if (service === 'compute-driver') return assertValidName(role, 'compute driver role');
  if (typeof role !== 'string' || !VALID_ROLES.has(role)) {
    throw new Error(`Invalid role "${role}"; expected one of: ${[...VALID_ROLES].join(', ')}`);
  }
  return role;
}

export function encodeFrame(streamId, type, payload = Buffer.alloc(0)) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const header = Buffer.allocUnsafe(5);
  header.writeUInt32BE(streamId >>> 0, 0);
  header.writeUInt8(type & 0xff, 4);
  return Buffer.concat([header, data]);
}

export function encodeControl(obj) {
  const bytes = Buffer.from(JSON.stringify(obj), 'utf8');
  if (bytes.length > MAX_CONTROL_BYTES) {
    throw new Error(`Control message exceeds ${MAX_CONTROL_BYTES} bytes`);
  }
  return encodeFrame(0, FRAME_CONTROL, bytes);
}

export function encodeData(streamId, chunk) {
  if (!Number.isSafeInteger(streamId) || streamId <= 0) throw new Error(`Invalid data streamId: ${streamId}`);
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  if (buf.length > MAX_DATA_CHUNK_BYTES) throw new Error(`Data chunk exceeds ${MAX_DATA_CHUNK_BYTES} bytes`);
  return encodeFrame(streamId, FRAME_DATA, buf);
}

export function encodeClose(streamId, code = 0, reason = '') {
  if (!Number.isSafeInteger(streamId) || streamId <= 0) throw new Error(`Invalid close streamId: ${streamId}`);
  return encodeFrame(streamId, FRAME_CLOSE, Buffer.from(JSON.stringify({ code, reason }), 'utf8'));
}

export function allocateStreamId(state, parity, inUse) {
  // Partition stream IDs by initiator parity (HTTP/2 convention):
  // parity = 1 (odd: 1, 3, 5, ...) for consumer-initiated streams;
  // parity = 0 (even: 2, 4, 6, ...) for Hub-initiated provider streams.
  const MAX_UINT32 = 0xffffffff;
  const start = parity === 1 ? 1 : 2;
  let candidate = state.next || start;
  for (let attempts = 0; attempts < 65536; attempts++) {
    if (candidate > MAX_UINT32 || candidate < start) candidate = start;
    if ((candidate & 1) !== parity) candidate = candidate + 1 <= MAX_UINT32 ? candidate + 1 : start;
    const id = candidate;
    candidate = id + 2 <= MAX_UINT32 ? id + 2 : start;
    if (!inUse.has(id)) {
      state.next = candidate;
      return id;
    }
  }
  throw new Error('Exhausted available stream IDs');
}

export function decodeFrame(buf) {
  const raw = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (raw.length < 5) throw new Error(`Truncated frame (${raw.length} bytes)`);
  const streamId = raw.readUInt32BE(0);
  const type = raw.readUInt8(4);
  const payload = raw.subarray(5);
  if (type === FRAME_CONTROL) {
    if (streamId !== 0) throw new Error(`Control frame must use streamId 0, got ${streamId}`);
    if (payload.length > MAX_CONTROL_BYTES) throw new Error('Control frame exceeds limit');
    const message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload));
    if (!message || typeof message !== 'object' || Array.isArray(message) || typeof message.op !== 'string') {
      throw new Error('Control frame must be a JSON object with string "op"');
    }
    return { streamId, type, message };
  }
  if (type === FRAME_DATA) {
    if (streamId <= 0) throw new Error('Data frame requires streamId > 0');
    if (payload.length > MAX_DATA_CHUNK_BYTES) throw new Error(`Data frame exceeds ${MAX_DATA_CHUNK_BYTES} bytes`);
    return { streamId, type, data: payload };
  }
  if (type === FRAME_CLOSE) {
    if (streamId <= 0) throw new Error('Close frame requires streamId > 0');
    if (payload.length > MAX_CONTROL_BYTES) throw new Error('Close frame exceeds limit');
    let info = { code: 0, reason: '' };
    if (payload.length > 0) {
      try { info = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload)); } catch { /* Use defaults. */ }
    }
    return { streamId, type, code: info.code ?? 0, reason: String(info.reason ?? '') };
  }
  throw new Error(`Unknown frame type: 0x${type.toString(16)}`);
}

// Length-prefixed stream framing for stdio/pipe carriers: [4-byte uint32BE length][frame bytes].
export function packLengthPrefixed(frameBytes) {
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(frameBytes.length, 0);
  return Buffer.concat([len, frameBytes]);
}

export function createLengthPrefixedParser(onFrame, maxFrameBytes = MAX_DATA_CHUNK_BYTES + 64) {
  let buf = Buffer.alloc(0);
  return chunk => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (len > maxFrameBytes) throw new Error(`Length-prefixed frame exceeds limit (${len})`);
      if (buf.length < 4 + len) break;
      const frame = buf.subarray(4, 4 + len);
      buf = buf.subarray(4 + len);
      onFrame(frame);
    }
  };
}

// Minimal RFC 6455 WebSocket server codec (zero external dependencies).
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export function computeWebSocketAccept(key) {
  return createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
}

export function encodeWsFrame(opcode, payload = Buffer.alloc(0)) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  let header;
  if (data.length < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = data.length;
  } else if (data.length < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(data.length, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(data.length), 2);
  }
  return Buffer.concat([header, data]);
}

export function createWsServerFrameParser({ onMessage, onPing, onClose, maxMessageBytes = MAX_DATA_CHUNK_BYTES + 1024 }) {
  let buf = Buffer.alloc(0);
  let inFragment = false;
  let fragChunks = [];
  let fragBytes = 0;

  return chunk => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
    for (;;) {
      if (buf.length < 2) return;
      const b0 = buf[0];
      const b1 = buf[1];
      if ((b0 & 0x70) !== 0) throw new Error('RFC 6455 violation: non-zero RSV bits');
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      if (!masked) throw new Error('RFC 6455 violation: client frames must be masked');

      const isControl = opcode >= 0x08;
      if (isControl && !fin) throw new Error('RFC 6455 violation: control frames must not be fragmented');
      if (![0x00, 0x01, 0x02, 0x08, 0x09, 0x0a].includes(opcode)) {
        throw new Error(`RFC 6455 violation: unsupported opcode 0x${opcode.toString(16)}`);
      }

      let len = b1 & 0x7f;
      let offset = 2;
      if (isControl && len > 125) throw new Error('RFC 6455 violation: control frame payload > 125 bytes');
      if (len === 126) {
        if (buf.length < offset + 2) return;
        len = buf.readUInt16BE(offset);
        offset += 2;
      } else if (len === 127) {
        if (buf.length < offset + 8) return;
        const bigLen = buf.readBigUInt64BE(offset);
        if (bigLen > BigInt(maxMessageBytes)) throw new Error('WebSocket frame exceeds limit');
        len = Number(bigLen);
        offset += 8;
      }
      if (len > maxMessageBytes) throw new Error(`WebSocket frame too large (${len})`);
      if (buf.length < offset + 4 + len) return;

      const mask = buf.subarray(offset, offset + 4);
      const maskedData = buf.subarray(offset + 4, offset + 4 + len);
      buf = buf.subarray(offset + 4 + len);

      const unmasked = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) unmasked[i] = maskedData[i] ^ mask[i & 3];

      if (opcode === 0x08) { onClose?.(unmasked); return; }
      if (opcode === 0x09) { onPing?.(unmasked); continue; }
      if (opcode === 0x0a) continue;

      if (opcode === 0x00) {
        if (!inFragment) throw new Error('RFC 6455 violation: unexpected continuation frame');
        fragBytes += unmasked.length;
        if (fragBytes > maxMessageBytes) throw new Error('Fragmented WebSocket message exceeds limit');
        fragChunks.push(unmasked);
        if (fin) {
          const full = Buffer.concat(fragChunks);
          fragChunks = [];
          fragBytes = 0;
          inFragment = false;
          onMessage(full);
        }
      } else {
        if (inFragment) throw new Error('RFC 6455 violation: data frame interleaved during fragmentation');
        if (!fin) {
          inFragment = true;
          fragChunks = [unmasked];
          fragBytes = unmasked.length;
        } else {
          onMessage(unmasked);
        }
      }
    }
  };
}
