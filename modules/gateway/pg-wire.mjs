import { createHash, createHmac, pbkdf2, randomBytes, timingSafeEqual } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

const MIN_SCRAM_ITERATIONS = 4096;
const MAX_SCRAM_ITERATIONS = 100_000;

function pbkdf2Async(password, salt, iterations, keylen, digest) {
  return new Promise((resolveKey, rejectKey) => {
    pbkdf2(password, salt, iterations, keylen, digest, (err, derived) => {
      if (err) rejectKey(err);
      else resolveKey(derived);
    });
  });
}

// PostgreSQL-compatible SASLprep (RFC 4013 / RFC 3454): maps commonly-mapped-to-nothing
// characters and non-ASCII spaces, applies NFKC, checks RFC 3454 prohibited/unassigned tables
// and Section 6 bidirectional constraints (RandALCat vs LCat across all Unicode scripts), and
// falls back to the raw password on any violation (matching PostgreSQL libpq/backend behavior).
const SASLPREP_MAP_NOTHING_RE = /[\u00AD\u034F\u1806\u180B-\u180D\u200B-\u200D\u2060\uFE00-\uFE0F\uFEFF]/gu;
const SASLPREP_NON_ASCII_SPACE_RE = /[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/gu;
const SASLPREP_PROHIBITED_RE = /[\p{Cn}\p{Co}\p{Cs}\p{Cc}\u0000-\u001F\u007F-\u009F\u06DD\u070F\u180E\u200E\u200F\u202A-\u202E\u2061-\u2063\u206A-\u206F\uFDD0-\uFDEF\uFFF9-\uFFFF\u{1D173}-\u{1D17A}\u{E0001}\u{E0020}-\u{E007F}]/u;
// RFC 3454 Table D.1 RandALCat (strictly excludes Arabic-Indic digits U+0660..U+0669 and other non-RandAL codepoints).
const SASLPREP_RANDAL_RE = /[\u05BE\u05C0\u05C3\u05D0-\u05EA\u05F0-\u05F4\u061B\u061F\u0621-\u063A\u0640-\u064A\u066D-\u066F\u0671-\u06D5\u06DD\u06E5-\u06E6\u06FA-\u06FE\u0700-\u070D\u0710\u0712-\u072C\u0780-\u07A5\u07B1\uFB1D\uFB1F-\uFB28\uFB2A-\uFB36\uFB38-\uFB3C\uFB3E\uFB40-\uFB41\uFB43-\uFB44\uFB46-\uFBB1\uFBD3-\uFD3D\uFD50-\uFD8F\uFD92-\uFDC7\uFDF0-\uFDFC\uFE70-\uFE74\uFE76-\uFEFC]/u;
// RFC 3454 Table D.2 LCat covers left-to-right letters AND non-ASCII/non-Arabic left-to-right scripts/digits
// (e.g. Devanagari digits U+0966..U+096F), strictly excluding RandALCat and European/Arabic-Indic digits.
const SASLPREP_LCAT_CANDIDATE_RE = /[\p{L}\p{Nl}\p{Nd}]/u;
const SASLPREP_NON_LCAT_DIGIT_RE = /[0-9\u0660-\u0669\u06F0-\u06F9]/u;

function isNonCharacterCodePoint(cp) {
  return (cp >= 0xFDD0 && cp <= 0xFDEF) || ((cp & 0xFFFF) === 0xFFFE) || ((cp & 0xFFFF) === 0xFFFF);
}

function saslPrepPassword(rawPassword) {
  const s = String(rawPassword ?? '');
  // Pure printable ASCII needs no transformation.
  if (/^[\x20-\x7E]*$/u.test(s)) return s;
  const mapped = s
    .replace(SASLPREP_MAP_NOTHING_RE, '')
    .replace(SASLPREP_NON_ASCII_SPACE_RE, ' ')
    .normalize('NFKC');
  if (SASLPREP_PROHIBITED_RE.test(mapped)) return s;
  const chars = [...mapped];
  for (const ch of chars) {
    if (isNonCharacterCodePoint(ch.codePointAt(0))) return s;
  }
  // RFC 3454 Section 6: if string contains RandALCat, it must NOT contain any LCat (including
  // non-Latin scripts/digits such as Cyrillic, Greek, CJK, Devanagari digits) and must start & end with RandALCat.
  if (SASLPREP_RANDAL_RE.test(mapped)) {
    const hasLCat = chars.some(ch => (
      SASLPREP_LCAT_CANDIDATE_RE.test(ch)
      && !SASLPREP_NON_LCAT_DIGIT_RE.test(ch)
      && !SASLPREP_RANDAL_RE.test(ch)
    ));
    if (
      hasLCat
      || !SASLPREP_RANDAL_RE.test(chars[0] || '')
      || !SASLPREP_RANDAL_RE.test(chars[chars.length - 1] || '')
    ) {
      return s;
    }
  }
  return mapped;
}

// Zero-dependency PostgreSQL Wire Protocol v3.0 client for Node.js 22+.
// Supports trust, cleartext, MD5, and SASL/SCRAM-SHA-256 authentication,
// Simple Query, parameterized Extended Query (Parse/Bind/Execute/Sync),
// transactions, and PostgreSQL session advisory locks.

const PROTOCOL_VERSION_3_0 = 196608; // 0x00030000
const SSL_REQUEST_CODE = 80877103;   // 0x04d2162f

function sha256(buf) {
  return createHash('sha256').update(buf).digest();
}

function hmacSha256(key, msg) {
  return createHmac('sha256', key).update(msg).digest();
}

function xorBuffers(a, b) {
  const out = Buffer.allocUnsafe(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function encodeCString(str) {
  return Buffer.concat([Buffer.from(String(str), 'utf8'), Buffer.from([0])]);
}

function frameMessage(typeChar, payload) {
  const body = payload || Buffer.alloc(0);
  const len = 4 + body.length;
  const buf = Buffer.allocUnsafe(1 + len);
  buf[0] = typeChar.charCodeAt(0);
  buf.writeInt32BE(len, 1);
  if (body.length > 0) body.copy(buf, 5);
  return buf;
}

function buildStartupPacket(params) {
  const parts = [];
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null) continue;
    parts.push(encodeCString(k), encodeCString(v));
  }
  parts.push(Buffer.from([0]));
  const body = Buffer.concat(parts);
  const out = Buffer.allocUnsafe(8 + body.length);
  out.writeInt32BE(8 + body.length, 0);
  out.writeInt32BE(PROTOCOL_VERSION_3_0, 4);
  body.copy(out, 8);
  return out;
}

function parseErrorFields(payload) {
  const fields = {};
  let off = 0;
  while (off < payload.length && payload[off] !== 0) {
    const code = String.fromCharCode(payload[off++]);
    const end = payload.indexOf(0, off);
    if (end === -1) break;
    fields[code] = payload.subarray(off, end).toString('utf8');
    off = end + 1;
  }
  return fields;
}

function parseRowDescription(payload) {
  const count = payload.readInt16BE(0);
  const cols = [];
  let off = 2;
  for (let i = 0; i < count; i++) {
    const end = payload.indexOf(0, off);
    const name = payload.subarray(off, end).toString('utf8');
    off = end + 1;
    // tableOid(4) + attrNum(2) + typeOid(4) + typeSize(2) + typeMod(4) + formatCode(2) = 18 bytes
    const typeOid = payload.readInt32BE(off + 6);
    off += 18;
    cols.push({ name, typeOid });
  }
  return cols;
}

function decodePgValue(text, typeOid) {
  if (text === null) return null;
  // Common PostgreSQL built-in OIDs: bool(16), int2(21), int4(23), float4(700), float8(701), json(114), jsonb(3802)
  if (typeOid === 16) return text === 't' || text === 'true';
  if (typeOid === 21 || typeOid === 23) return Number.parseInt(text, 10);
  if (typeOid === 700 || typeOid === 701) return Number.parseFloat(text);
  if (typeOid === 20) {
    const n = Number(text);
    return Number.isSafeInteger(n) ? n : text;
  }
  if (typeOid === 114 || typeOid === 3802) {
    try { return JSON.parse(text); } catch { return text; }
  }
  return text;
}

function parseDataRow(payload, cols) {
  const count = payload.readInt16BE(0);
  let off = 2;
  const row = {};
  for (let i = 0; i < count; i++) {
    const len = payload.readInt32BE(off);
    off += 4;
    let rawVal = null;
    if (len >= 0) {
      rawVal = payload.subarray(off, off + len).toString('utf8');
      off += len;
    }
    const col = cols[i] || { name: `col_${i}`, typeOid: 25 };
    row[col.name] = decodePgValue(rawVal, col.typeOid);
  }
  return row;
}

function parseScramAttrs(str) {
  const out = {};
  for (const part of str.split(',')) {
    const eq = part.indexOf('=');
    if (eq > 0) out[part.slice(0, eq)] = part.slice(eq + 1);
  }
  return out;
}

function encodeParamValue(val) {
  if (val === undefined || val === null) return null;
  if (typeof val === 'boolean') return Buffer.from(val ? 't' : 'f', 'utf8');
  if (typeof val === 'number' || typeof val === 'bigint') return Buffer.from(String(val), 'utf8');
  if (typeof val === 'string') return Buffer.from(val, 'utf8');
  if (Buffer.isBuffer(val)) return Buffer.from(`\\x${val.toString('hex')}`, 'utf8');
  return Buffer.from(JSON.stringify(val), 'utf8');
}

export function parsePgConnectionUrl(dsn) {
  const u = new URL(dsn);
  if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') {
    throw new Error(`Unsupported PostgreSQL URL scheme: ${u.protocol}`);
  }
  const rawDb = u.pathname.replace(/^\//u, '');
  const database = rawDb ? decodeURIComponent(rawDb) : 'postgres';
  const user = decodeURIComponent(u.username || 'postgres');
  const password = u.password ? decodeURIComponent(u.password) : '';
  const rawHost = u.hostname || '127.0.0.1';
  const host = rawHost.replace(/^\[|\]$/gu, '');
  const displayHost = host.includes(':') ? `[${host}]` : host;
  const port = u.port ? Number.parseInt(u.port, 10) : 5432;
  const rawSslMode = u.searchParams.get('sslmode');
  const sslMode = rawSslMode ? rawSslMode.toLowerCase() : 'disable';
  if (!['disable', 'require', 'verify-ca', 'verify-full'].includes(sslMode)) {
    throw new Error(`Unsupported PostgreSQL sslmode "${rawSslMode}" (supported: disable, require, verify-ca, verify-full)`);
  }
  return {
    host,
    port,
    database,
    user,
    password,
    sslMode,
    tls: sslMode === 'require' || sslMode === 'verify-full' || sslMode === 'verify-ca',
    rejectUnauthorized: sslMode === 'verify-full' || sslMode === 'verify-ca',
    verifyHostname: sslMode === 'verify-full',
    displayUrl: `postgresql://${user}@${displayHost}:${port}/${database}`,
  };
}

export class PgWireError extends Error {
  constructor(fields) {
    const msg = fields.M || 'PostgreSQL error';
    super(msg);
    this.name = 'PgWireError';
    this.code = fields.C || null;
    this.severity = fields.S || null;
    this.detail = fields.D || null;
    this.hint = fields.H || null;
  }
}

export async function createPgWireClient({
  dsn = null,
  host = '127.0.0.1',
  port = 5432,
  socketPath = null,
  database = 'aperture',
  user = 'aperture',
  password = '',
  useTls = false,
  rejectUnauthorized = true,
  connectTimeoutMs = 10_000,
  queryTimeoutMs = 30_000,
} = {}) {
  const cfg = dsn ? parsePgConnectionUrl(dsn) : {
    host,
    port,
    database,
    user,
    password,
    tls: useTls,
    rejectUnauthorized,
    displayUrl: socketPath ? `postgresql://${user}@unix/${database}` : `postgresql://${user}@${host}:${port}/${database}`,
  };

  const connectDeadline = Date.now() + connectTimeoutMs;
  const remainingConnectMs = () => Math.max(1, connectDeadline - Date.now());

  let sock = await new Promise((resolveConn, rejectConn) => {
    const s = socketPath ? net.createConnection({ path: socketPath }) : net.createConnection({ host: cfg.host, port: cfg.port });
    const timer = setTimeout(() => {
      s.destroy();
      rejectConn(new Error(`PostgreSQL connect timeout (${connectTimeoutMs} ms) to ${cfg.displayUrl}`));
    }, remainingConnectMs());
    timer.unref();
    s.once('connect', () => { clearTimeout(timer); resolveConn(s); });
    s.once('error', (err) => { clearTimeout(timer); rejectConn(err); });
  });

  if (cfg.tls && !socketPath) {
    const sslReq = Buffer.allocUnsafe(8);
    sslReq.writeInt32BE(8, 0);
    sslReq.writeInt32BE(SSL_REQUEST_CODE, 4);
    const replyByte = await new Promise((resolveByte, rejectByte) => {
      const rem = connectDeadline - Date.now();
      if (rem <= 0) {
        sock.destroy();
        rejectByte(new Error(`PostgreSQL SSL negotiation timeout (${connectTimeoutMs} ms) to ${cfg.displayUrl}`));
        return;
      }
      const cleanup = () => {
        clearTimeout(timer);
        sock.off('data', onData);
        sock.off('error', onErr);
        sock.off('close', onClose);
        sock.off('end', onClose);
      };
      const onData = (chunk) => { cleanup(); resolveByte(chunk[0]); };
      const onErr = (err) => { cleanup(); sock.destroy(); rejectByte(err); };
      const onClose = () => { cleanup(); sock.destroy(); rejectByte(new Error(`PostgreSQL closed socket during SSL negotiation (${cfg.displayUrl})`)); };
      const timer = setTimeout(() => {
        cleanup();
        sock.destroy();
        rejectByte(new Error(`PostgreSQL SSL negotiation timeout (${connectTimeoutMs} ms) to ${cfg.displayUrl}`));
      }, rem);
      timer.unref();
      sock.once('data', onData);
      sock.once('error', onErr);
      sock.once('close', onClose);
      sock.once('end', onClose);
      sock.write(sslReq);
    });
    if (replyByte !== 0x53 /* 'S' */) {
      sock.destroy();
      throw new Error(`PostgreSQL server at ${cfg.displayUrl} refused TLS upgrade`);
    }
    sock = await new Promise((resolveTls, rejectTls) => {
      const rem = connectDeadline - Date.now();
      if (rem <= 0) {
        sock.destroy();
        rejectTls(new Error(`PostgreSQL TLS handshake timeout (${connectTimeoutMs} ms) to ${cfg.displayUrl}`));
        return;
      }
      const tlsOpts = {
        socket: sock,
        servername: cfg.host,
        rejectUnauthorized: cfg.rejectUnauthorized,
        ...(cfg.rejectUnauthorized && cfg.verifyHostname === false ? { checkServerIdentity: () => undefined } : {}),
      };
      const t = tls.connect(tlsOpts);
      const cleanup = () => {
        clearTimeout(timer);
        t.off('secureConnect', onSecure);
        t.off('error', onErr);
        t.off('close', onClose);
      };
      const onSecure = () => { cleanup(); resolveTls(t); };
      const onErr = (err) => { cleanup(); t.destroy(); rejectTls(err); };
      const onClose = () => { cleanup(); t.destroy(); rejectTls(new Error(`PostgreSQL closed socket during TLS handshake (${cfg.displayUrl})`)); };
      const timer = setTimeout(() => {
        cleanup();
        t.destroy();
        rejectTls(new Error(`PostgreSQL TLS handshake timeout (${connectTimeoutMs} ms) to ${cfg.displayUrl}`));
      }, rem);
      timer.unref();
      t.once('secureConnect', onSecure);
      t.once('error', onErr);
      t.once('close', onClose);
    });
  }

  let rxBuf = Buffer.alloc(0);
  const waiters = [];
  let closed = false;
  let fatalErr = null;

  function drainMessages() {
    while (waiters.length > 0 && rxBuf.length >= 5) {
      const type = String.fromCharCode(rxBuf[0]);
      const len = rxBuf.readInt32BE(1);
      if (len < 4) {
        fatalErr = new Error(`Malformed PostgreSQL frame length: ${len}`);
        closed = true;
        try { sock.destroy(fatalErr); } catch { /* Best-effort socket destroy. */ }
        break;
      }
      const total = 1 + len;
      if (rxBuf.length < total) break;
      const payload = Buffer.from(rxBuf.subarray(5, total));
      rxBuf = rxBuf.subarray(total);
      const w = waiters.shift();
      w.resolve({ type, payload });
    }
    if (fatalErr) {
      while (waiters.length > 0) waiters.shift().reject(fatalErr);
    }
  }

  sock.on('data', (chunk) => {
    rxBuf = rxBuf.length > 0 ? Buffer.concat([rxBuf, chunk]) : chunk;
    drainMessages();
  });
  sock.on('error', (err) => {
    fatalErr = err;
    while (waiters.length > 0) waiters.shift().reject(err);
  });
  sock.on('close', () => {
    closed = true;
    const err = fatalErr || new Error('PostgreSQL connection closed');
    while (waiters.length > 0) waiters.shift().reject(err);
  });

  function nextMessage(timeoutMs = queryTimeoutMs) {
    if (fatalErr) return Promise.reject(fatalErr);
    if (rxBuf.length >= 5) {
      const len = rxBuf.readInt32BE(1);
      if (len < 4) {
        const err = new Error(`Malformed PostgreSQL frame length: ${len}`);
        fatalErr = err;
        closed = true;
        try { sock.destroy(err); } catch { /* Best-effort socket destroy. */ }
        return Promise.reject(err);
      }
      if (rxBuf.length >= 1 + len) {
        const type = String.fromCharCode(rxBuf[0]);
        const payload = Buffer.from(rxBuf.subarray(5, 1 + len));
        rxBuf = rxBuf.subarray(1 + len);
        return Promise.resolve({ type, payload });
      }
    }
    if (closed) return Promise.reject(new Error('PostgreSQL connection closed'));
    return new Promise((res, rej) => {
      const timer = setTimeout(() => {
        // Treat query timeouts as fatal connection errors so delayed responses can never desync subsequent queries.
        const err = new Error(`PostgreSQL response timeout (${timeoutMs} ms)`);
        fatalErr = err;
        closed = true;
        try { sock.destroy(err); } catch { /* Best-effort socket destroy. */ }
        while (waiters.length > 0) waiters.shift().reject(err);
      }, timeoutMs);
      timer.unref();
      const wrappedResolve = (m) => { clearTimeout(timer); res(m); };
      const wrappedReject = (e) => { clearTimeout(timer); rej(e); };
      waiters.push({ resolve: wrappedResolve, reject: wrappedReject });
    });
  }

  // Startup & authentication handshake bounded by the remaining connect deadline.
  sock.write(buildStartupPacket({ user: cfg.user, database: cfg.database, client_encoding: 'UTF8' }));
  let scramState = null;

  while (true) {
    const authRemMs = connectDeadline - Date.now();
    if (authRemMs <= 0) {
      sock.destroy();
      throw new Error(`PostgreSQL authentication timeout (${connectTimeoutMs} ms) to ${cfg.displayUrl}`);
    }
    const msg = await nextMessage(authRemMs);
    if (msg.type === 'E') {
      sock.destroy();
      throw new PgWireError(parseErrorFields(msg.payload));
    }
    if (msg.type === 'R') {
      const authCode = msg.payload.readInt32BE(0);
      if (authCode === 0) continue; // AuthenticationOk
      if (authCode === 3) {
        // CleartextPassword
        sock.write(frameMessage('p', encodeCString(cfg.password)));
      } else if (authCode === 5) {
        // MD5Password
        const salt = msg.payload.subarray(4, 8);
        const inner = createHash('md5').update(`${cfg.password}${cfg.user}`, 'utf8').digest('hex');
        const outer = createHash('md5').update(Buffer.concat([Buffer.from(inner, 'utf8'), salt])).digest('hex');
        sock.write(frameMessage('p', encodeCString(`md5${outer}`)));
      } else if (authCode === 10) {
        // AuthenticationSASL (SCRAM-SHA-256)
        const mechs = msg.payload.subarray(4).toString('utf8').split('\0').filter(Boolean);
        if (!mechs.includes('SCRAM-SHA-256')) {
          sock.destroy();
          throw new Error(`Unsupported PostgreSQL SASL mechanisms: ${mechs.join(', ')}`);
        }
        const clientNonce = randomBytes(18).toString('base64');
        const clientFirstBare = `n=,r=${clientNonce}`;
        const clientFirst = `n,,${clientFirstBare}`;
        scramState = { clientNonce, clientFirstBare };
        const mechBuf = encodeCString('SCRAM-SHA-256');
        const firstBuf = Buffer.from(clientFirst, 'utf8');
        const lenBuf = Buffer.allocUnsafe(4);
        lenBuf.writeInt32BE(firstBuf.length, 0);
        sock.write(frameMessage('p', Buffer.concat([mechBuf, lenBuf, firstBuf])));
      } else if (authCode === 11 && scramState) {
        // AuthenticationSASLContinue
        const serverFirst = msg.payload.subarray(4).toString('utf8');
        const attrs = parseScramAttrs(serverFirst);
        if (!attrs.r || !attrs.r.startsWith(scramState.clientNonce)) {
          sock.destroy();
          throw new Error('SCRAM-SHA-256 server nonce mismatch');
        }
        const salt = Buffer.from(attrs.s, 'base64');
        const iter = Number.parseInt(attrs.i, 10);
        if (!Number.isInteger(iter) || iter < MIN_SCRAM_ITERATIONS || iter > MAX_SCRAM_ITERATIONS) {
          sock.destroy();
          throw new Error(`SCRAM-SHA-256 iteration count (${String(attrs.i)}) outside safe bounds [${MIN_SCRAM_ITERATIONS}, ${MAX_SCRAM_ITERATIONS}]`);
        }
        const preppedPassword = saslPrepPassword(cfg.password);
        const saltedPassword = await pbkdf2Async(preppedPassword, salt, iter, 32, 'sha256');
        const clientKey = hmacSha256(saltedPassword, 'Client Key');
        const storedKey = sha256(clientKey);
        const serverKey = hmacSha256(saltedPassword, 'Server Key');
        const clientFinalWithoutProof = `c=biws,r=${attrs.r}`;
        const authMessage = `${scramState.clientFirstBare},${serverFirst},${clientFinalWithoutProof}`;
        const clientSig = hmacSha256(storedKey, authMessage);
        const clientProof = xorBuffers(clientKey, clientSig).toString('base64');
        scramState.expectedServerSig = hmacSha256(serverKey, authMessage);
        const clientFinal = `${clientFinalWithoutProof},p=${clientProof}`;
        sock.write(frameMessage('p', Buffer.from(clientFinal, 'utf8')));
      } else if (authCode === 12 && scramState) {
        // AuthenticationSASLFinal — verify server signature in constant time.
        const serverFinal = msg.payload.subarray(4).toString('utf8');
        const attrs = parseScramAttrs(serverFinal);
        const gotSig = attrs.v ? Buffer.from(attrs.v, 'base64') : Buffer.alloc(0);
        if (gotSig.length !== scramState.expectedServerSig.length || !timingSafeEqual(gotSig, scramState.expectedServerSig)) {
          sock.destroy();
          throw new Error('SCRAM-SHA-256 server signature verification failed');
        }
        scramState.serverVerified = true;
      } else {
        sock.destroy();
        throw new Error(`Unsupported PostgreSQL authentication method code: ${authCode}`);
      }
    } else if (msg.type === 'Z') {
      if (scramState && !scramState.serverVerified) {
        sock.destroy();
        throw new Error('PostgreSQL sent ReadyForQuery without completing SCRAM-SHA-256 server signature verification');
      }
      break; // ReadyForQuery
    }
    // Ignore ParameterStatus ('S'), BackendKeyData ('K'), NoticeResponse ('N').
  }

  // Serialize queries and complete transactions strictly on this single connection.
  let queueTail = Promise.resolve();
  function enqueue(fn) {
    const run = queueTail.then(fn, fn);
    queueTail = run.catch(() => {});
    return run;
  }

  function readMessageWithDeadline(qDeadlineMs) {
    const remMs = qDeadlineMs - Date.now();
    if (remMs <= 0) {
      const err = new Error(`PostgreSQL query deadline exceeded (${queryTimeoutMs} ms)`);
      fatalErr = err;
      closed = true;
      try { sock.destroy(err); } catch { /* Best-effort socket destroy. */ }
      return Promise.reject(err);
    }
    return nextMessage(remMs);
  }

  async function execSimpleUnlocked(sql) {
    const qDeadlineMs = Date.now() + queryTimeoutMs;
    sock.write(frameMessage('Q', encodeCString(sql)));
    let cols = [];
    const rows = [];
    let errObj = null;
    let commandTag = null;
    while (true) {
      const msg = await readMessageWithDeadline(qDeadlineMs);
      if (msg.type === 'T') cols = parseRowDescription(msg.payload);
      else if (msg.type === 'D') rows.push(parseDataRow(msg.payload, cols));
      else if (msg.type === 'C') commandTag = msg.payload.subarray(0, Math.max(0, msg.payload.length - 1)).toString('utf8');
      else if (msg.type === 'E') errObj = new PgWireError(parseErrorFields(msg.payload));
      else if (msg.type === 'Z') break;
    }
    if (errObj) throw errObj;
    return { rows, commandTag };
  }

  async function queryUnlocked(sql, params = []) {
    if (!params || params.length === 0) return execSimpleUnlocked(sql);
    const qDeadlineMs = Date.now() + queryTimeoutMs;
    const parseBody = Buffer.concat([encodeCString(''), encodeCString(sql), Buffer.from([0, 0])]);
    const paramCountBuf = Buffer.allocUnsafe(2);
    paramCountBuf.writeInt16BE(params.length, 0);
    const paramParts = [encodeCString(''), encodeCString(''), Buffer.from([0, 0]), paramCountBuf];
    for (const p of params) {
      const encoded = encodeParamValue(p);
      const lenBuf = Buffer.allocUnsafe(4);
      if (encoded === null) {
        lenBuf.writeInt32BE(-1, 0);
        paramParts.push(lenBuf);
      } else {
        lenBuf.writeInt32BE(encoded.length, 0);
        paramParts.push(lenBuf, encoded);
      }
    }
    paramParts.push(Buffer.from([0, 0]));
    const bindBody = Buffer.concat(paramParts);
    const describeBody = Buffer.concat([Buffer.from('P', 'ascii'), encodeCString('')]);
    const executeBody = Buffer.concat([encodeCString(''), Buffer.from([0, 0, 0, 0])]);

    sock.write(Buffer.concat([
      frameMessage('P', parseBody),
      frameMessage('B', bindBody),
      frameMessage('D', describeBody),
      frameMessage('E', executeBody),
      frameMessage('S', Buffer.alloc(0)),
    ]));

    let cols = [];
    const rows = [];
    let errObj = null;
    while (true) {
      const msg = await readMessageWithDeadline(qDeadlineMs);
      if (msg.type === 'T') cols = parseRowDescription(msg.payload);
      else if (msg.type === 'D') rows.push(parseDataRow(msg.payload, cols));
      else if (msg.type === 'E') errObj = new PgWireError(parseErrorFields(msg.payload));
      else if (msg.type === 'Z') break;
    }
    if (errObj) throw errObj;
    return { rows };
  }

  async function queryOneUnlocked(sql, params = []) {
    const res = await queryUnlocked(sql, params);
    return res.rows[0] || null;
  }

  function execSimple(sql) {
    return enqueue(() => execSimpleUnlocked(sql));
  }

  function query(sql, params = []) {
    return enqueue(() => queryUnlocked(sql, params));
  }

  async function queryOne(sql, params = []) {
    const res = await query(sql, params);
    return res.rows[0] || null;
  }

  // Entire transaction executes atomically inside one queue slot with a dedicated FIFO txQueue
  // so even `Promise.all([tx.query(...), tx.query(...)])` serializes cleanly and settles before COMMIT/ROLLBACK.
  function transaction(fn) {
    return enqueue(async () => {
      await execSimpleUnlocked('BEGIN');
      let txChain = Promise.resolve();
      let txFinished = false;
      const runTxOp = (op) => {
        if (txFinished) {
          return Promise.reject(new Error('Transaction handle used after transaction ended'));
        }
        const run = txChain.then(op, op);
        txChain = run.catch(() => {});
        return run;
      };
      const tx = {
        exec: (sql) => runTxOp(() => execSimpleUnlocked(sql)),
        query: (sql, params = []) => runTxOp(() => queryUnlocked(sql, params)),
        queryOne: (sql, params = []) => runTxOp(() => queryOneUnlocked(sql, params)),
      };
      try {
        const result = await fn(tx);
        await txChain;
        txFinished = true;
        const commitRes = await execSimpleUnlocked('COMMIT');
        if (commitRes.commandTag && /^ROLLBACK\b/iu.test(commitRes.commandTag)) {
          throw new Error('PostgreSQL transaction rolled back on COMMIT after an aborted statement');
        }
        return result;
      } catch (err) {
        await txChain.catch(() => {});
        txFinished = true;
        try { await execSimpleUnlocked('ROLLBACK'); } catch { /* Best-effort rollback. */ }
        throw err;
      }
    });
  }

  async function tryAdvisoryLock(lockKey) {
    const row = await queryOne('SELECT pg_try_advisory_lock($1) AS locked', [BigInt(lockKey)]);
    return Boolean(row?.locked);
  }

  async function unlockAdvisoryLock(lockKey) {
    const row = await queryOne('SELECT pg_advisory_unlock($1) AS unlocked', [BigInt(lockKey)]);
    return Boolean(row?.unlocked);
  }

  async function close() {
    if (closed) return;
    closed = true;
    try { sock.write(frameMessage('X', Buffer.alloc(0))); } catch { /* Ignore write error on close. */ }
    sock.end();
  }

  return {
    dialect: 'postgres',
    displayUrl: cfg.displayUrl,
    exec: execSimple,
    query,
    queryOne,
    transaction,
    tryAdvisoryLock,
    unlockAdvisoryLock,
    close,
  };
}
