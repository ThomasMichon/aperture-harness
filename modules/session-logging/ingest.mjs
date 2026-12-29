import { randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, fstatSync, fsyncSync, mkdirSync, openSync, readdirSync,
  readFileSync, readSync, renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { mergeVersionedState, readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { compressPayload, decompressPayload, SESSION_LOG_SCHEMA_VERSION, sha256Hex } from './codec.mjs';

export const DEFAULT_PRODUCER_RETENTION_HOURS = 72;
export const DEFAULT_PRODUCER_BUDGET_BYTES = 64 * 1024 * 1024; // 64 MiB per device
export const DEFAULT_BATCH_MAX_BYTES = 512 * 1024; // 512 KiB uncompressed per sealed batch
const MAX_EXCERPT_CHARS = 1024;

const ALLOWED_EVENT_TYPES = new Set([
  'session.start', 'session.end', 'turn.user', 'turn.assistant', 'model.request',
  'tool.call', 'tool.result', 'checkpoint', 'error', 'compaction',
]);
const ALLOWED_OUTCOMES = new Set(['ok', 'failed', 'cancelled', 'degraded', 'unknown']);
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const SAFE_BATCH_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const MAX_INSPECTABLE_EXCERPT_CHARS = 65_536;

// Source-side secret and user-path scrubbers (applied strictly in memory BEFORE truncation).
const COMPLETE_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/gu;
const UNTERMINATED_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*/gu;
const AUTH_SCHEME_RE = /\b(?:bearer|basic)\s+\S+/giu;
const URL_PARAM_RE = /([?&#])([^=&#\s]+)=([^&#\s]+)/gu;
const HEADER_SECRET_RE = /\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n]+(?:\r?\n[ \t]+[^\r\n]+)*/giu;
const YAML_LINE_SECRET_RE = /(^[ \t]*)(["']?)(?:\$[A-Za-z0-9_]+:)?([A-Za-z0-9._%-]+)\2(\s*:(?!\/\/)[ \t]+)(?!["'\[{|>])[^\r\n]+(?:\r?\n[ \t]+[^\r\n]+)*/gmu;
const QUOTED_KV_SECRET_RE = /(^|[\s,;{(\[])(["']?)(?:\$[A-Za-z0-9_]+:)?([A-Za-z0-9._%-]+)\2(\s*(?:=(?!=)|:(?!\/\/))\s*)(["'])((?:\\.|(?:\5\5)|(?!\5)[^\\])*)\5/gu;
const UNTERMINATED_QUOTED_KV_SECRET_RE = /(^|[\s,;{(\[])(["']?)(?:\$[A-Za-z0-9_]+:)?([A-Za-z0-9._%-]+)\2(\s*(?:=(?!=)|:(?!\/\/))\s*)(["'])(?:\\.|(?:\5\5)|(?!\5)[^\\])*\\?$/gu;
const ESCAPED_QUOTE_CODEPOINT_RE = /\\(?:u002[27]|u\{0*2[27]\}|x2[27])|\\["']/iu;
const BACKSLASH_CONTINUATION_SECRET_RE = /(?:password|passwd|pwd|secret|secretkey|token|apikey|api_key|api-key|auth|authorization|credential|privatekey|accesskey|sessionkey|cookie)\s*[:=]\s*[^\r\n]*\\[\s\r\n]/iu;
const PREFIXED_QUOTED_SECRET_RE = /(?:password|passwd|pwd|secret|secretkey|token|apikey|api_key|api-key|auth|authorization|credential|privatekey|accesskey|sessionkey|cookie)\s*(?:=|:(?!\/\/))\s*[A-Za-z]{1,4}["']/iu;
const STRUCTURED_KV_CANDIDATE_RE = /(["']?)(?:\$[A-Za-z0-9_]+:)?([A-Za-z0-9._%-]+)\1\s*(?:=|:(?!\/\/))\s*(?:[\[{]|[|>](?:[+-]?\d*|\d+[+-]?)(?:\s*(?:#[^\r\n]*)?(?:\r?\n|$)))/gu;
const KV_SECRET_ASSIGN_RE = /(^|[\s,;{(\["'])((?:\$[A-Za-z0-9_]+:)?([A-Za-z0-9._%-]+))(\s*(?:=(?!=)|:(?!\/\/))\s*)(["']?)([^,\s;}"'\)\]]+)(["']?)/gu;
const SECRET_PARAM_KEY_RE = /(?:token|secret|secretkey|password|passwd|pwd|apikey|auth|authorization|credential|sig|signature|privatekey|accesskey|sessionkey|cookie)$/u;

function hasStructuredCredentialValue(text) {
  STRUCTURED_KV_CANDIDATE_RE.lastIndex = 0;
  let m;
  while ((m = STRUCTURED_KV_CANDIDATE_RE.exec(text)) !== null) {
    const norm = safeDecodeUri(m[2]).toLowerCase().replace(/[^a-z0-9]/gu, '');
    if (SECRET_PARAM_KEY_RE.test(norm)) return true;
  }
  return false;
}
const SCRUB_PATTERNS = [
  AUTH_SCHEME_RE,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/gu,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/gu,
  /\bsk-[A-Za-z0-9_-]{12,}\b/gu,
  /\bAKIA[0-9A-Z]{16}\b/gu,
  /\bAIza[0-9A-Za-z_-]{20,}\b/gu,
  /\bxox[baprs]-[A-Za-z0-9-]{8,}\b/gu,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gu,
  COMPLETE_PRIVATE_KEY_RE,
  UNTERMINATED_PRIVATE_KEY_RE,
  // Consume URL userinfo through the LAST `@` within the URL authority so passwords containing `@` never leak!
  /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/\s]+@/gu,
  // Scrub complete private user paths including spaces and Unicode characters (stop only at line/quote/delimiter boundaries).
  /[A-Za-z]:[\\/]Users[\\/][^\r\n"'`{}[\],;]+/giu,
  /(?:^|[\s"'`=:(\/])(?:\/(?:Users|home)\/[^\r\n"'`{}[\],;]+|\/root(?:\/[^\r\n"'`{}[\],;]*)?|~\/[^\r\n"'`{}[\],;]+)/gu,
];

function safeDecodeUri(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

function decodeSupportedEscapes(text) {
  // Decode JSON/JS Unicode, hex, and escaped path separators (`\\`, `\/`) before credential/path inspection
  // so obfuscated keys/paths like `pass\u0077ord`, `C:\\Users\\alice`, or `\/Users\/alice` cannot bypass scrubbers.
  // Keep decoded quote characters escaped (`\"` / `\'`) so escape-aware quoted credential matching NEVER
  // terminates early on `\u0022` / `\x22` and leaks secret tails!
  const decodeCodePoint = (cp, fallback) => {
    if (!Number.isFinite(cp) || cp > 0x10ffff) return fallback;
    if (cp === 0x22) return '\\"';
    if (cp === 0x27) return "\\'";
    if (cp === 0x5c) return '\\\\';
    try { return String.fromCodePoint(cp); } catch { return fallback; }
  };
  return text
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/gu, (m, hex) => decodeCodePoint(parseInt(hex, 16), m))
    .replace(/\\u([0-9a-fA-F]{4})/gu, (m, hex) => decodeCodePoint(parseInt(hex, 16), m))
    .replace(/\\x([0-9a-fA-F]{2})/gu, (m, hex) => decodeCodePoint(parseInt(hex, 16), m))
    .replace(/(?<=[:A-Za-z0-9._-])\\\\(?=[A-Za-z0-9._-])/gu, '\\')
    .replaceAll('\\/', '/');
}

const METADATA_CREDENTIAL_RE = /(?:gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|bearer[\s:_-]|basic[\s:_-]|password|passwd|secret|apikey|api_key|access_token|private_key)/iu;

function isSafeMetadataIdentifier(val) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) return false;
  if (METADATA_CREDENTIAL_RE.test(val)) return false;
  if (scrubSessionExcerpt(val).redacted) return false;
  for (const re of SCRUB_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(val)) return false;
  }
  return true;
}

export function assertSafeMetadataId(val, label) {
  if (!isSafeMetadataIdentifier(val)) {
    throw new Error(`Invalid or unsafe ${label}: expected credential-free, path-free safe identifier`);
  }
  return val;
}

function projectSafeMachineId(val) {
  return isSafeMetadataIdentifier(val) ? val : 'unknown';
}

function ensurePrivateDir(dirPath) {
  const existed = existsSync(dirPath);
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (!existed && process.platform !== 'win32') {
    try { chmodSync(dirPath, 0o700); } catch { /* Best-effort POSIX tightening. */ }
  }
}

export function scrubSessionExcerpt(rawText) {
  if (typeof rawText !== 'string' || rawText.length === 0) return { text: null, redacted: false };
  // Omit inputs exceeding the safe inspection bound rather than truncating before scrubbing.
  if (rawText.length > MAX_INSPECTABLE_EXCERPT_CHARS) {
    return { text: '[OMITTED:EXCERPT_EXCEEDS_INSPECTION_BOUND]', redacted: true };
  }
  // Fail closed on escaped quote delimiters (`\"`, `\'`, `\u0022`, `\x22`, etc.) or structured
  // container credential values (`{"password":[...]}`, `{"%70assword":[...]}`) whose boundaries cannot be safely scrubbed token-by-token.
  if (
    ESCAPED_QUOTE_CODEPOINT_RE.test(rawText)
    || BACKSLASH_CONTINUATION_SECRET_RE.test(rawText)
    || PREFIXED_QUOTED_SECRET_RE.test(rawText)
    || hasStructuredCredentialValue(rawText)
  ) {
    return { text: '[OMITTED:AMBIGUOUS_CREDENTIAL_STRUCTURE]', redacted: true };
  }
  let out = decodeSupportedEscapes(rawText);
  if (hasStructuredCredentialValue(out)) {
    return { text: '[OMITTED:AMBIGUOUS_CREDENTIAL_STRUCTURE]', redacted: true };
  }
  let redacted = out !== rawText;

  // 1. Scrub complete and unterminated multiline PEM private-key blocks FIRST so header/KV scrubbers
  //    can never strip the `-----BEGIN ...-----` line and expose subsequent key body lines!
  COMPLETE_PRIVATE_KEY_RE.lastIndex = 0;
  out = out.replace(COMPLETE_PRIVATE_KEY_RE, () => {
    redacted = true;
    return '[REDACTED]';
  });
  UNTERMINATED_PRIVATE_KEY_RE.lastIndex = 0;
  out = out.replace(UNTERMINATED_PRIVATE_KEY_RE, () => {
    redacted = true;
    return '[REDACTED]';
  });

  // 2. Scrub HTTP credential headers (including folded continuation lines) and unquoted YAML credential scalars.
  HEADER_SECRET_RE.lastIndex = 0;
  out = out.replace(HEADER_SECRET_RE, (_m, hdr) => {
    redacted = true;
    return `${hdr}: [REDACTED]`;
  });
  YAML_LINE_SECRET_RE.lastIndex = 0;
  out = out.replace(YAML_LINE_SECRET_RE, (match, lead, quote, key, sep) => {
    const norm = safeDecodeUri(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
    if (SECRET_PARAM_KEY_RE.test(norm)) {
      redacted = true;
      return `${lead}${quote}${key}${quote}${sep}[REDACTED]`;
    }
    return match;
  });

  // 3. Scrub full Bearer / Basic scheme + credential pairs BEFORE scalar KV assignments so
  //    `authorization=Bearer opaque-value` never drops the scheme marker and leaks the token!
  AUTH_SCHEME_RE.lastIndex = 0;
  out = out.replace(AUTH_SCHEME_RE, () => {
    redacted = true;
    return '[REDACTED]';
  });

  // 4. Scrub URL query/fragment credentials (recognizing api_key, api-key, access_token, etc.) BEFORE truncation.
  URL_PARAM_RE.lastIndex = 0;
  out = out.replace(URL_PARAM_RE, (match, sep, key) => {
    const norm = safeDecodeUri(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
    if (SECRET_PARAM_KEY_RE.test(norm)) {
      redacted = true;
      return `${sep}${key}=[REDACTED]`;
    }
    return match;
  });

  // Scrub complete quoted credential values (including spaces, newlines, punctuation, and escapes) BEFORE unquoted matching.
  QUOTED_KV_SECRET_RE.lastIndex = 0;
  out = out.replace(QUOTED_KV_SECRET_RE, (match, lead, kq, key, sep, vq) => {
    const norm = safeDecodeUri(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
    if (SECRET_PARAM_KEY_RE.test(norm)) {
      redacted = true;
      return `${lead}${kq}${key}${kq}${sep}${vq}[REDACTED]${vq}`;
    }
    return match;
  });

  // Scrub unterminated quoted credential assignments through EOF so trailing secret suffixes never leak!
  UNTERMINATED_QUOTED_KV_SECRET_RE.lastIndex = 0;
  out = out.replace(UNTERMINATED_QUOTED_KV_SECRET_RE, (match, lead, kq, key, sep, vq) => {
    const norm = safeDecodeUri(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
    if (SECRET_PARAM_KEY_RE.test(norm)) {
      redacted = true;
      return `${lead}${kq}${key}${kq}${sep}${vq}[REDACTED]${vq}`;
    }
    return match;
  });

  // Scrub general unquoted key=value / key: value credential assignments regardless of value length.
  KV_SECRET_ASSIGN_RE.lastIndex = 0;
  out = out.replace(KV_SECRET_ASSIGN_RE, (match, lead, fullKey, key, sep, vq, _val, vqEnd) => {
    const norm = safeDecodeUri(key).toLowerCase().replace(/[^a-z0-9]/gu, '');
    if (SECRET_PARAM_KEY_RE.test(norm)) {
      redacted = true;
      return `${lead}${fullKey}${sep}${vq}[REDACTED]${vqEnd}`;
    }
    return match;
  });

  for (const re of SCRUB_PATTERNS) {
    re.lastIndex = 0;
    const next = out.replace(re, () => {
      redacted = true;
      return '[REDACTED]';
    });
    out = next;
  }

  if (out.length > MAX_EXCERPT_CHARS) {
    out = out.slice(0, MAX_EXCERPT_CHARS);
    redacted = true;
  }
  return { text: out, redacted };
}

function asSafeOptionalNumber(val) {
  if (val === undefined || val === null) return null;
  if (typeof val === 'number') return Number.isFinite(val) && val >= 0 && val <= Number.MAX_SAFE_INTEGER ? val : null;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!/^\d+(?:\.\d+)?$/u.test(trimmed)) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) && n >= 0 && n <= Number.MAX_SAFE_INTEGER ? n : null;
  }
  return null;
}

function assertSafeId(val, label) {
  return assertSafeMetadataId(val, label);
}

export function assertSafeBatchId(val) {
  if (typeof val !== 'string' || !SAFE_BATCH_ID_RE.test(val) || val.includes('..')) {
    throw new Error('Invalid batchId: expected single safe filename component');
  }
  return assertSafeMetadataId(val, 'batchId');
}

/**
 * Projects a single raw source session event strictly into the sanitized allowlisted metadata shape.
 * OMITS raw tool arguments, tool output, attachments, environment snapshots, and binary fields.
 * Includes scrubbed text excerpts ONLY when `allowTextExcerpts === true`.
 */
export function sanitizeSessionEvent(raw, {
  sourceId,
  machineId = 'unknown',
  allowTextExcerpts = false,
} = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, reason: 'invalid-shape' };
  }
  const eventType = typeof raw.eventType === 'string' ? raw.eventType : (typeof raw.type === 'string' ? raw.type : null);
  if (!eventType || !ALLOWED_EVENT_TYPES.has(eventType)) {
    return { ok: false, reason: 'unallowlisted-event-type' };
  }
  const sessionId = isSafeMetadataIdentifier(raw.sessionId) ? raw.sessionId : null;
  const eventId = isSafeMetadataIdentifier(raw.eventId)
    ? raw.eventId
    : (isSafeMetadataIdentifier(raw.id) ? raw.id : null);
  const tsMs = typeof raw.ts === 'string' ? Date.parse(raw.ts) : (typeof raw.timestamp === 'string' ? Date.parse(raw.timestamp) : NaN);
  if (!sessionId || !eventId || !Number.isFinite(tsMs)) {
    return { ok: false, reason: 'missing-identity-or-timestamp' };
  }

  // Reject unsafe credential-bearing metadata fields rather than silently persisting them.
  if (raw.model !== undefined && raw.model !== null && !isSafeMetadataIdentifier(raw.model)) {
    return { ok: false, reason: 'unsafe-metadata-model' };
  }
  if (raw.pricingBasis !== undefined && raw.pricingBasis !== null && !isSafeMetadataIdentifier(raw.pricingBasis)) {
    return { ok: false, reason: 'unsafe-metadata-pricing-basis' };
  }

  // Default missing or unrecognized outcomes to 'unknown' (never misrepresenting errors as 'ok').
  const outcome = typeof raw.outcome === 'string' && ALLOWED_OUTCOMES.has(raw.outcome) ? raw.outcome : 'unknown';
  const model = typeof raw.model === 'string' ? raw.model : null;
  const pricingBasis = typeof raw.pricingBasis === 'string' ? raw.pricingBasis : null;

  const event = {
    schemaVersion: SESSION_LOG_SCHEMA_VERSION,
    sourceId: assertSafeId(sourceId, 'sourceId'),
    machineId: projectSafeMachineId(machineId),
    sessionId,
    eventId,
    ts: new Date(tsMs).toISOString(),
    eventType,
    outcome,
    model,
    durationMs: asSafeOptionalNumber(raw.durationMs),
    inputTokens: asSafeOptionalNumber(raw.inputTokens ?? raw.usage?.inputTokens),
    outputTokens: asSafeOptionalNumber(raw.outputTokens ?? raw.usage?.outputTokens),
    cacheReadTokens: asSafeOptionalNumber(raw.cacheReadTokens ?? raw.usage?.cacheReadTokens),
    // Keep provider-reported charges strictly distinct from estimates; missing values stay null (never 0).
    providerCostUsd: asSafeOptionalNumber(raw.providerCostUsd),
    estimatedCostUsd: asSafeOptionalNumber(raw.estimatedCostUsd),
    pricingBasis,
    sampled: Boolean(raw.sampled),
    // Preserve incoming redaction flags (e.g. when re-sanitizing on Gateway or when excerpts are denied).
    redacted: Boolean(raw.redacted),
    excerpt: null,
  };

  if (allowTextExcerpts && typeof raw.excerpt === 'string' && raw.excerpt.trim().length > 0) {
    const scrubbed = scrubSessionExcerpt(raw.excerpt);
    event.excerpt = scrubbed.text;
    event.redacted = event.redacted || scrubbed.redacted;
  }

  return { ok: true, event };
}

function cursorPath(spoolDir, sourceId, scopeKey = 'default') {
  const safeId = assertSafeId(sourceId, 'sourceId');
  const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
  const digest = sha256Hex(Buffer.from(`${safeScope}\0${safeId}`, 'utf8')).slice(0, 32);
  return join(spoolDir, 'cursors', `cur-${digest}.json`);
}

function batchesDir(spoolDir) {
  return join(spoolDir, 'batches');
}

function mergeIntervals(intervals) {
  const valid = intervals
    .filter(iv => Number.isFinite(iv.start) && Number.isFinite(iv.end) && iv.end >= iv.start)
    .sort((a, b) => a.start - b.start || a.end - b.end);
  if (valid.length === 0) return [];
  const merged = [{ start: valid[0].start, end: valid[0].end }];
  for (let i = 1; i < valid.length; i++) {
    const last = merged[merged.length - 1];
    if (valid[i].start <= last.end) {
      if (valid[i].end > last.end) last.end = valid[i].end;
    } else {
      merged.push({ start: valid[i].start, end: valid[i].end });
    }
  }
  return merged;
}

function fsyncDirBestEffort(dirPath) {
  if (process.platform === 'win32') return;
  try {
    const dfd = openSync(dirPath, 'r');
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  } catch { /* Directory fsync may be unsupported on some virtual filesystems. */ }
}

/**
 * Crash-durable atomic JSON writer: writes temp file with 0600 permissions, fsyncs file data,
 * atomically renames into place, and fsyncs the parent directory so sealed batches and cursors
 * survive power loss in strict commit order.
 */
function writeVersionedStateDurable(filePath, doc) {
  const dir = dirname(filePath);
  ensurePrivateDir(dir);
  const content = `${JSON.stringify(doc, null, 2)}\n`;
  const tmp = `${filePath}.tmp.${process.pid}.${randomUUID().slice(0, 8)}`;
  let fd = null;
  try {
    fd = openSync(tmp, 'wx', 0o600);
    writeFileSync(fd, content, 'utf8');
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, 0o600); } catch { /* Best-effort POSIX tightening. */ }
    }
    renameSync(tmp, filePath);
    fsyncDirBestEffort(dir);
  } catch (err) {
    if (fd !== null) { try { closeSync(fd); } catch {} }
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

function readSourceFileIdentityFromFd(fd, prefixLen = 256, boundaryOffset = 0) {
  const st = fstatSync(fd, { bigint: true });
  const size = Number(st.size);
  const ino = st.ino ? String(st.ino) : null;
  let headHash = null;
  let headBytes = 0;
  let tailHash = null;
  let tailBytes = 0;
  if (size > 0) {
    const toRead = Math.min(prefixLen > 0 ? prefixLen : 256, size);
    const buf = Buffer.allocUnsafe(toRead);
    headBytes = readSync(fd, buf, 0, toRead, 0);
    if (headBytes > 0) headHash = sha256Hex(buf.subarray(0, headBytes)).slice(0, 32);

    // Fingerprint a bounded window ending at `boundaryOffset` on the SAME open fd to detect
    // in-place rewrites or rotations without any path-based race window.
    if (boundaryOffset > 0 && size >= boundaryOffset) {
      const winLen = Math.min(256, boundaryOffset);
      const startPos = boundaryOffset - winLen;
      const tBuf = Buffer.allocUnsafe(winLen);
      tailBytes = readSync(fd, tBuf, 0, winLen, startPos);
      if (tailBytes > 0) tailHash = sha256Hex(tBuf.subarray(0, tailBytes)).slice(0, 32);
    }
  }
  return { size, ino, headHash, headBytes, tailHash, tailBytes };
}

function readSourceFileIdentity(sourcePath, prefixLen = 256, boundaryOffset = 0) {
  const fd = openSync(sourcePath, 'r');
  try {
    return readSourceFileIdentityFromFd(fd, prefixLen, boundaryOffset);
  } finally {
    closeSync(fd);
  }
}

function isSourceReplaced(cur, ident) {
  if (!cur || cur.byteOffset <= 0) return false;
  if (ident.size < cur.byteOffset) return true;
  if (cur.sourceIno && ident.ino && ident.ino !== cur.sourceIno) return true;
  if (cur.headHash && ident.headHash && cur.headBytes > 0 && ident.size >= cur.headBytes && ident.headHash !== cur.headHash) {
    return true;
  }
  if (cur.tailHash && ident.tailHash && cur.tailBytes > 0 && ident.tailHash !== cur.tailHash) {
    return true;
  }
  return false;
}

export function loadSourceCursor(spoolDir, sourceId, scopeKey = 'default') {
  const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
  const p = cursorPath(spoolDir, sourceId, safeScope);
  if (!existsSync(p)) {
    return {
      schemaVersion: SESSION_LOG_SCHEMA_VERSION,
      sourceId: assertSafeId(sourceId, 'sourceId'),
      scopeKey: safeScope,
      sourceGeneration: 1,
      byteOffset: 0,
      sourceIno: null,
      headHash: null,
      headBytes: 0,
      terminalPosition: null,
      terminalGeneration: null,
      acknowledgedThroughOffset: 0,
      acknowledgedRanges: [],
      evictedRanges: [],
      pendingGaps: [],
      gaps: [],
    };
  }
  return readVersionedState(p, { supportedVersion: SESSION_LOG_SCHEMA_VERSION, label: 'session-log cursor' });
}

function saveSourceCursor(spoolDir, sourceId, patch, scopeKey = 'default') {
  const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
  ensurePrivateDir(join(spoolDir, 'cursors'));
  const p = cursorPath(spoolDir, sourceId, safeScope);
  const existing = loadSourceCursor(spoolDir, sourceId, safeScope);
  const merged = mergeVersionedState(existing, { ...patch, scopeKey: safeScope }, {
    supportedVersion: SESSION_LOG_SCHEMA_VERSION,
    label: 'session-log cursor',
  });
  writeVersionedStateDurable(p, merged);
  return merged;
}

/**
 * Records the terminal source position once an AHP session writer is quiescent so host `/state`
 * cleanup knows the exact boundary that must be accounted for before reclaiming files.
 * Detects source replacement/rotation before binding `terminalGeneration` so stale prior-generation
 * coverage can never satisfy retirement for an unlogged replacement file.
 */
export function markSourceTerminal({ spoolDir, sourceId, sourcePath, scopeKey = 'default', sourceGeneration = null } = {}) {
  return withSpoolLock(spoolDir, () => {
    const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
    const cur = loadSourceCursor(spoolDir, sourceId, safeScope);
    // Ignore stale older-generation terminal notifications so delayed deliveries never rewind or overwrite newer generations.
    if (sourceGeneration !== null && sourceGeneration < cur.sourceGeneration) {
      return cur;
    }
    const ident = readSourceFileIdentity(sourcePath, cur.headBytes || 256, cur.byteOffset);
    let targetGen = sourceGeneration ?? cur.sourceGeneration;
    const patch = {};

    if (sourceGeneration !== null && sourceGeneration !== cur.sourceGeneration) {
      patch.sourceGeneration = sourceGeneration;
      patch.byteOffset = 0;
      patch.acknowledgedThroughOffset = 0;
      patch.acknowledgedRanges = [];
      patch.tailHash = null;
      patch.tailBytes = 0;
    } else if (isSourceReplaced(cur, ident)) {
      targetGen = (cur.sourceGeneration || 1) + 1;
      const freshIdent = readSourceFileIdentity(sourcePath, 256, 0);
      patch.sourceGeneration = targetGen;
      patch.byteOffset = 0;
      patch.acknowledgedThroughOffset = 0;
      patch.acknowledgedRanges = [];
      patch.sourceIno = freshIdent.ino;
      patch.headHash = freshIdent.headHash;
      patch.headBytes = freshIdent.headBytes;
      patch.tailHash = null;
      patch.tailBytes = 0;
      patch.pendingGaps = coalescePendingGaps([
        ...(cur.pendingGaps || []),
        {
          reason: 'source-truncated-or-rotated',
          sourceGeneration: targetGen,
          startOffset: 0,
          endOffset: ident.size,
          detail: `previousGen=${cur.sourceGeneration},previousOffset=${cur.byteOffset}`,
        },
      ]);
    }

    return saveSourceCursor(spoolDir, sourceId, {
      ...patch,
      terminalPosition: ident.size,
      terminalGeneration: targetGen,
      terminalRetired: false,
      cleanupConfirmed: false,
    }, safeScope);
  });
}

/**
 * Returns true ONLY once the terminal boundary for `terminalGeneration` is continuously covered
 * from offset 0 through `terminalPosition` by Gateway-acknowledged ranges, surviving un-evicted
 * spool batches (when `includePendingSpool` is true), or durably acknowledged omission gaps (never
 * permitting retirement after silent loss or across a generation reset).
 */
export function isTerminalBoundaryAccounted(spoolDir, sourceId, scopeKey = 'default', { includePendingSpool = true } = {}) {
  const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
  const cur = loadSourceCursor(spoolDir, sourceId, safeScope);
  if (cur.terminalPosition === null || cur.terminalPosition === undefined) return false;
  if (cur.sourceGeneration !== cur.terminalGeneration) return false;
  if (cur.byteOffset < cur.terminalPosition) return false;
  if (cur.terminalPosition === 0) return (cur.pendingGaps || []).length === 0;

  const gen = cur.terminalGeneration;
  // Unforwarded eviction gaps mean lost data has not yet been durably accounted for.
  if ((cur.pendingGaps || []).some(g => (g.sourceGeneration ?? gen) === gen)) {
    return false;
  }

  const covered = [];
  if ((cur.acknowledgedThroughOffset || 0) > 0 && cur.sourceGeneration === gen) {
    covered.push({ start: 0, end: cur.acknowledgedThroughOffset });
  }
  for (const r of (cur.acknowledgedRanges || [])) {
    if (r && r.generation === gen) covered.push({ start: r.startOffset, end: r.endOffset });
  }
  for (const r of (cur.evictedRanges || [])) {
    if (r && r.generation === gen && r.acknowledged === true) {
      covered.push({ start: r.startOffset, end: r.endOffset });
    }
  }
  if (includePendingSpool) {
    for (const item of listPendingBatches(spoolDir)) {
      try {
        const env = readVersionedState(item.fullPath, {
          supportedVersion: SESSION_LOG_SCHEMA_VERSION,
          label: 'session-log batch',
        });
        if (
          env.sourceId === cur.sourceId
          && (env.scopeKey || 'default') === safeScope
          && env.sourceGeneration === gen
          && env.endOffset > env.startOffset
          && typeof env.payloadB64 === 'string'
          && env.payloadB64.length > 0
          && typeof env.payloadSha256 === 'string'
        ) {
          // Verify pending batch payload integrity (decompress + SHA-256) before counting it toward terminal coverage!
          decompressPayload(Buffer.from(env.payloadB64, 'base64'), {
            codec: env.codec || 'zstd',
            expectedSha256: env.payloadSha256,
          });
          covered.push({ start: env.startOffset, end: env.endOffset });
        }
      } catch { /* Ignore unreadable batch when computing coverage. */ }
    }
  }

  const merged = mergeIntervals(covered);
  return merged.some(iv => iv.start <= 0 && iv.end >= cur.terminalPosition);
}

/**
 * Owner-driven confirmation that a retired source has been cleaned up on disk:
 * verifies continuous Gateway-acknowledged terminal coverage (never spool-only), marks
 * `cleanupConfirmed: true`, and safely reclaims the settled cursor file to bound cursor storage!
 */
export function confirmSourceCleanup(spoolDir, sourceId, scopeKey = 'default') {
  return withSpoolLock(spoolDir, () => {
    const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
    const cPath = cursorPath(spoolDir, sourceId, safeScope);
    if (!existsSync(cPath)) {
      return { confirmed: true, alreadyRemoved: true, sourceId, scopeKey: safeScope };
    }
    if (!isTerminalBoundaryAccounted(spoolDir, sourceId, safeScope, { includePendingSpool: false })) {
      return { confirmed: false, reason: 'terminal-boundary-not-acknowledged', sourceId, scopeKey: safeScope };
    }
    rmSync(cPath, { force: true });
    return { confirmed: true, removed: true, sourceId, scopeKey: safeScope };
  });
}

export function listPendingBatches(spoolDir) {
  const dir = batchesDir(spoolDir);
  if (!existsSync(dir)) return [];
  const items = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.json')) continue;
    const fullPath = join(dir, name);
    try {
      const st = statSync(fullPath);
      if (!st.isFile()) continue;
      items.push({ name, fullPath, size: st.size, mtimeMs: st.mtimeMs });
    } catch { /* Ignore vanished batch. */ }
  }
  items.sort((a, b) => a.mtimeMs - b.mtimeMs || a.name.localeCompare(b.name));
  return items;
}

function dedupeGaps(list) {
  const seen = new Set();
  const out = [];
  for (const g of list) {
    if (!g || typeof g !== 'object') continue;
    const key = `${g.reason || ''}|${g.batchId || ''}|${g.sourceGeneration ?? ''}|${g.startOffset ?? ''}|${g.endOffset ?? ''}|${g.detail || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(g);
  }
  return out;
}

function coalesceEvictedRanges(ranges) {
  // Coalesce contiguous/overlapping evicted ranges per (generation, acknowledged) so unbounded
  // evictions never lose offset-0 coverage or permanently block terminal retirement.
  const groups = new Map();
  for (const r of (ranges || [])) {
    if (!r || !Number.isInteger(r.startOffset) || !Number.isInteger(r.endOffset) || r.endOffset <= r.startOffset) continue;
    const gen = r.generation ?? 1;
    const ack = Boolean(r.acknowledged);
    const key = `${gen}|${ack ? '1' : '0'}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }
  const out = [];
  for (const [key, list] of groups.entries()) {
    const [genStr, ackStr] = key.split('|');
    const gen = Number(genStr);
    const ack = ackStr === '1';
    const sorted = list.sort((a, b) => a.startOffset - b.startOffset || a.endOffset - b.endOffset);
    let cur = null;
    for (const item of sorted) {
      const ids = Array.isArray(item.batchIds) ? item.batchIds : (item.batchId ? [item.batchId] : []);
      if (!cur) {
        cur = { generation: gen, startOffset: item.startOffset, endOffset: item.endOffset, acknowledged: ack, batchId: ids[0] || item.batchId || null, batchIds: [...new Set(ids)] };
      } else if (item.startOffset <= cur.endOffset) {
        if (item.endOffset > cur.endOffset) cur.endOffset = item.endOffset;
        cur.batchIds = [...new Set([...cur.batchIds, ...ids])].slice(-64);
        if (!cur.batchId && ids[0]) cur.batchId = ids[0];
      } else {
        out.push(cur);
        cur = { generation: gen, startOffset: item.startOffset, endOffset: item.endOffset, acknowledged: ack, batchId: ids[0] || item.batchId || null, batchIds: [...new Set(ids)] };
      }
    }
    if (cur) out.push(cur);
  }
  return out;
}

function coalescePendingGaps(list) {
  const evictionsByGen = new Map();
  const others = [];
  for (const g of dedupeGaps(list || [])) {
    if (g.reason === 'spool-batch-evicted-unacknowledged' && Number.isInteger(g.startOffset) && Number.isInteger(g.endOffset)) {
      const gen = g.sourceGeneration ?? 1;
      if (!evictionsByGen.has(gen)) evictionsByGen.set(gen, []);
      evictionsByGen.get(gen).push(g);
    } else {
      others.push(g);
    }
  }
  const mergedEvictions = [];
  for (const [gen, items] of evictionsByGen.entries()) {
    const sorted = items.sort((a, b) => a.startOffset - b.startOffset || a.endOffset - b.endOffset);
    let cur = null;
    for (const item of sorted) {
      const ids = Array.isArray(item.batchIds) ? item.batchIds : (item.batchId ? [item.batchId] : []);
      if (!cur) {
        cur = {
          reason: 'spool-batch-evicted-unacknowledged',
          sourceGeneration: gen,
          startOffset: item.startOffset,
          endOffset: item.endOffset,
          batchId: ids[0] || null,
          batchIds: [...new Set(ids)],
        };
      } else if (item.startOffset <= cur.endOffset) {
        if (item.endOffset > cur.endOffset) cur.endOffset = item.endOffset;
        cur.batchIds = [...new Set([...cur.batchIds, ...ids])].slice(-64);
      } else {
        mergedEvictions.push(cur);
        cur = {
          reason: 'spool-batch-evicted-unacknowledged',
          sourceGeneration: gen,
          startOffset: item.startOffset,
          endOffset: item.endOffset,
          batchId: ids[0] || null,
          batchIds: [...new Set(ids)],
        };
      }
    }
    if (cur) mergedEvictions.push(cur);
  }
  return [...mergedEvictions, ...others.slice(-100)];
}

function recordEvictedBatchGap(spoolDir, item) {
  let env;
  try {
    env = readVersionedState(item.fullPath, {
      supportedVersion: SESSION_LOG_SCHEMA_VERSION,
      label: 'session-log batch',
    });
  } catch {
    // Leave unreadable batches intact so history is never silently dropped without a durable omission record.
    return { evicted: false, gap: null };
  }
  if (!env || typeof env.sourceId !== 'string' || !SAFE_ID_RE.test(env.sourceId)) {
    return { evicted: false, gap: null };
  }

  const envScope = assertSafeId(env.scopeKey || 'default', 'scopeKey');
  const cur = loadSourceCursor(spoolDir, env.sourceId, envScope);
  const gen = env.sourceGeneration ?? cur.sourceGeneration;
  const carriedGaps = Array.isArray(env.gaps) ? env.gaps.filter(g => g && typeof g === 'object') : [];
  const hasRange = Number.isInteger(env.startOffset) && Number.isInteger(env.endOffset) && env.endOffset > env.startOffset;

  const newGap = hasRange
    ? {
      reason: 'spool-batch-evicted-unacknowledged',
      batchId: env.batchId,
      batchIds: [env.batchId],
      sourceGeneration: gen,
      startOffset: env.startOffset,
      endOffset: env.endOffset,
    }
    : null;

  const nextPendingGaps = coalescePendingGaps([
    ...(cur.pendingGaps || []),
    ...carriedGaps,
    ...(newGap ? [newGap] : []),
  ]);

  const nextEvictedRanges = coalesceEvictedRanges([
    ...(cur.evictedRanges || []),
    ...(hasRange
      ? [{
        batchId: env.batchId,
        batchIds: [env.batchId],
        generation: gen,
        startOffset: env.startOffset,
        endOffset: env.endOffset,
        acknowledged: false,
      }]
      : []),
  ]);

  // Persist eviction range and carried omissions to cursor BEFORE unlinking the batch file.
  saveSourceCursor(spoolDir, env.sourceId, {
    pendingGaps: nextPendingGaps,
    evictedRanges: nextEvictedRanges,
    gaps: dedupeGaps([...(cur.gaps || []), ...carriedGaps, ...(newGap ? [newGap] : [])]).slice(-200),
  }, envScope);
  rmSync(item.fullPath, { force: true });
  return { evicted: true, gap: newGap || carriedGaps[0] || null };
}

function reclaimOrphanedSpoolTempFiles(dirPath, nowMs) {
  if (!existsSync(dirPath)) return 0;
  let survivingTempBytes = 0;
  for (const name of readdirSync(dirPath)) {
    if (!name.includes('.tmp.')) continue;
    const fullPath = join(dirPath, name);
    try {
      const st = statSync(fullPath);
      if (!st.isFile()) continue;
      const m = name.match(/\.tmp\.(\d+)\./u);
      const pid = m ? Number(m[1]) : null;
      let ownerAlive = false;
      if (Number.isInteger(pid) && pid > 0) {
        try { process.kill(pid, 0); ownerAlive = true; } catch (e) { ownerAlive = e?.code === 'EPERM'; }
      }
      if (!ownerAlive && (nowMs - st.mtimeMs) >= 1000) {
        rmSync(fullPath, { force: true });
      } else {
        survivingTempBytes += st.size;
      }
    } catch { /* Ignore vanished temp file. */ }
  }
  return survivingTempBytes;
}

function measureCursorDirBytes(spoolDir) {
  const cursorDir = join(spoolDir, 'cursors');
  let cursorBytes = 0;
  if (existsSync(cursorDir)) {
    for (const name of readdirSync(cursorDir)) {
      if (!name.endsWith('.json')) continue;
      try {
        const st = statSync(join(cursorDir, name));
        if (st.isFile()) cursorBytes += st.size;
      } catch { /* Ignore vanished cursor. */ }
    }
  }
  return cursorBytes;
}

const SPOOL_LOCK_DEPTH = new Map();
const SPOOL_LOCK_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

// Cross-process exclusive spool lock serializing cursor reads, acknowledgement merges,
// batch reclamation, pruning, and ingestion so concurrent compactors can never overwrite
// each other's acknowledgement coverage or lose terminal coverage on batch unlink.
function withSpoolLock(spoolDir, fn, { timeoutMs = 10_000 } = {}) {
  const absSpool = resolve(spoolDir);
  const currentDepth = SPOOL_LOCK_DEPTH.get(absSpool) || 0;
  if (currentDepth > 0) {
    SPOOL_LOCK_DEPTH.set(absSpool, currentDepth + 1);
    try { return fn(); } finally { SPOOL_LOCK_DEPTH.set(absSpool, currentDepth); }
  }

  ensurePrivateDir(absSpool);
  const lockPath = join(absSpool, '.spool.lock');
  const reclaimPath = join(absSpool, '.spool.lock.reclaim');
  const lockToken = randomUUID();
  const deadline = Date.now() + timeoutMs;
  let acquired = false;
  const isPidAlive = (pid) => {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try { process.kill(pid, 0); return true; } catch (e) { return e?.code === 'EPERM'; }
  };
  while (!acquired) {
    // Serialize BOTH lock creation AND dead-PID stale-lock recovery under the same exclusive `.spool.lock.reclaim`
    // gate so a contender can NEVER read an old dead PID and unlink a replacement live owner's lockfile!
    let gateFd = null;
    try {
      gateFd = openSync(reclaimPath, 'wx', 0o600);
      try {
        const fd = openSync(lockPath, 'wx', 0o600);
        try {
          writeFileSync(fd, JSON.stringify({ pid: process.pid, token: lockToken, acquiredAt: new Date().toISOString() }), 'utf8');
        } finally {
          closeSync(fd);
        }
        acquired = true;
      } catch (err) {
        if (err?.code !== 'EEXIST') throw err;
        try {
          const raw = readFileSync(lockPath, 'utf8');
          const info = JSON.parse(raw);
          if (!isPidAlive(info?.pid)) {
            rmSync(lockPath, { force: true });
            const fd = openSync(lockPath, 'wx', 0o600);
            try {
              writeFileSync(fd, JSON.stringify({ pid: process.pid, token: lockToken, acquiredAt: new Date().toISOString() }), 'utf8');
            } finally {
              closeSync(fd);
            }
            acquired = true;
          }
        } catch {
          try {
            const st = statSync(lockPath);
            if (Date.now() - st.mtimeMs > 5000) rmSync(lockPath, { force: true });
          } catch { /* Vanished. */ }
        }
      }
    } catch (recErr) {
      if (recErr?.code !== 'EEXIST') throw recErr;
      try {
        const rst = statSync(reclaimPath);
        if (Date.now() - rst.mtimeMs > 5000) rmSync(reclaimPath, { force: true });
      } catch {}
    } finally {
      if (gateFd !== null) {
        try { closeSync(gateFd); } catch {}
        try { rmSync(reclaimPath, { force: true }); } catch {}
      }
    }
    if (!acquired) {
      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring session-log spool lock "${lockPath}"`);
      }
      Atomics.wait(SPOOL_LOCK_SLEEP_BUF, 0, 0, 10);
    }
  }

  SPOOL_LOCK_DEPTH.set(absSpool, 1);
  try {
    return fn();
  } finally {
    SPOOL_LOCK_DEPTH.delete(absSpool);
    // Unlink ONLY if the lockfile still belongs to our exact `lockToken`!
    try {
      const curLock = JSON.parse(readFileSync(lockPath, 'utf8'));
      if (curLock?.token === lockToken) {
        rmSync(lockPath, { force: true });
      }
    } catch {}
  }
}

export function pruneProducerSpool(spoolDir, {
  nowMs = Date.now(),
  maxAgeHours = DEFAULT_PRODUCER_RETENTION_HOURS,
  maxBytes = DEFAULT_PRODUCER_BUDGET_BYTES,
  reserveBytes = 0,
} = {}) {
  return withSpoolLock(spoolDir, () => pruneProducerSpoolUnlocked(spoolDir, { nowMs, maxAgeHours, maxBytes, reserveBytes }));
}

function pruneProducerSpoolUnlocked(spoolDir, {
  nowMs = Date.now(),
  maxAgeHours = DEFAULT_PRODUCER_RETENTION_HOURS,
  maxBytes = DEFAULT_PRODUCER_BUDGET_BYTES,
  reserveBytes = 0,
} = {}) {
  const cutoffMs = nowMs - maxAgeHours * 3_600_000;
  const cursorDir = join(spoolDir, 'cursors');
  const tempBytes = reclaimOrphanedSpoolTempFiles(batchesDir(spoolDir), nowMs)
    + reclaimOrphanedSpoolTempFiles(cursorDir, nowMs);
  const items = listPendingBatches(spoolDir);
  let batchBytes = items.reduce((s, i) => s + i.size, 0);
  const computeTotalBytes = () => tempBytes + measureCursorDirBytes(spoolDir) * 2 + batchBytes;
  let totalBytes = computeTotalBytes();
  const expiredBatchIds = [];
  const evictionGaps = [];
  const remaining = [];

  for (const item of items) {
    if (item.mtimeMs < cutoffMs) {
      try {
        const res = recordEvictedBatchGap(spoolDir, item);
        if (res.evicted) {
          if (res.gap) evictionGaps.push(res.gap);
          batchBytes -= item.size;
          expiredBatchIds.push(item.name.replace(/\.json$/u, ''));
          totalBytes = computeTotalBytes();
        } else {
          remaining.push(item);
        }
      } catch {
        remaining.push(item);
      }
    } else {
      remaining.push(item);
    }
  }

  const targetMax = Math.max(0, maxBytes - reserveBytes);
  let idx = 0;
  while (totalBytes > targetMax && idx < remaining.length) {
    const item = remaining[idx++];
    try {
      const res = recordEvictedBatchGap(spoolDir, item);
      if (res.evicted) {
        if (res.gap) evictionGaps.push(res.gap);
        batchBytes -= item.size;
        expiredBatchIds.push(item.name.replace(/\.json$/u, ''));
        // Refresh cursor byte accounting after each eviction write because eviction ranges grow the cursor file!
        totalBytes = computeTotalBytes();
      }
    } catch { /* Continue checking older batches. */ }
  }

  // Retire completed terminal cursors (no pending gaps & fully accounted) that aged past retention
  // or whenever cursor storage needs room under `targetMax`, preventing unbounded cursor accumulation!
  const retireCompletedCursors = (forceForBudget) => {
    if (!existsSync(cursorDir)) return;
    const cursorFiles = readdirSync(cursorDir)
      .filter(f => f.endsWith('.json'))
      .map(f => {
        const full = join(cursorDir, f);
        try {
          const st = statSync(full);
          return st.isFile() ? { name: f, full, mtimeMs: st.mtimeMs, size: st.size } : null;
        } catch { return null; }
      })
      .filter(Boolean)
      .sort((a, b) => a.mtimeMs - b.mtimeMs);
    for (const cf of cursorFiles) {
      if (!forceForBudget && cf.mtimeMs >= cutoffMs) continue;
      if (forceForBudget && totalBytes <= targetMax) break;
      try {
        const cdoc = readVersionedState(cf.full, { supportedVersion: SESSION_LOG_SCHEMA_VERSION, label: 'session-log cursor' });
        if (
          cdoc
          && Number.isInteger(cdoc.terminalPosition)
          && Array.isArray(cdoc.pendingGaps) && cdoc.pendingGaps.length === 0
          && typeof cdoc.sourceId === 'string'
          && isTerminalBoundaryAccounted(spoolDir, cdoc.sourceId, cdoc.scopeKey || 'default', { includePendingSpool: false })
        ) {
          if (cdoc.cleanupConfirmed === true) {
            rmSync(cf.full, { force: true });
          } else if (cdoc.terminalRetired !== true) {
            // Compact ONLY genuinely Gateway-acknowledged terminal coverage while preserving
            // source fingerprints (`sourceIno`, `headHash`, `tailHash`, etc.) and any unknown
            // forward-compatible extension fields!
            writeVersionedStateDurable(cf.full, {
              ...cdoc,
              schemaVersion: SESSION_LOG_SCHEMA_VERSION,
              sourceId: cdoc.sourceId,
              scopeKey: cdoc.scopeKey || 'default',
              byteOffset: Math.max(Number.isInteger(cdoc.byteOffset) ? cdoc.byteOffset : 0, cdoc.terminalPosition),
              acknowledgedThroughOffset: Math.max(
                Number.isInteger(cdoc.acknowledgedThroughOffset) ? cdoc.acknowledgedThroughOffset : 0,
                cdoc.terminalPosition,
              ),
              acknowledgedRanges: [],
              evictedRanges: [],
              terminalRetired: true,
              pendingGaps: [],
              gaps: [],
            });
          }
          totalBytes = computeTotalBytes();
        }
      } catch { /* Leave unreadable cursor intact. */ }
    }
  };
  retireCompletedCursors(false);
  if (totalBytes > targetMax) {
    retireCompletedCursors(true);
  }

  return { expiredCount: expiredBatchIds.length, expiredBatchIds, evictionGaps, totalBytes };
}

function scanForLineTerminator(fd, fromOffset, fileSize) {
  const chunkSize = 64 * 1024;
  const buf = Buffer.allocUnsafe(chunkSize);
  let pos = fromOffset;
  while (pos < fileSize) {
    const toRead = Math.min(chunkSize, fileSize - pos);
    const n = readSync(fd, buf, 0, toRead, pos);
    if (n <= 0) break;
    const nl = buf.subarray(0, n).indexOf(0x0a);
    if (nl !== -1) return pos + nl;
    pos += n;
  }
  return -1;
}

/**
 * Incrementally reads new complete NDJSON records from an enrolled session source file,
 * scrubs them strictly in memory, seals one bounded Zstd delta batch in `spoolDir/batches/`,
 * and advances the crash-safe source cursor ONLY after the batch is durably persisted.
 * Also seals gap-only batches for malformed-only deltas, oversized omitted records, and
 * prior unacknowledged spool evictions so the catalog never silently misses lost ranges.
 */
export function ingestSessionSourceDelta(opts = {}) {
  return withSpoolLock(opts.spoolDir, () => ingestSessionSourceDeltaUnlocked(opts));
}

function ingestSessionSourceDeltaUnlocked({
  spoolDir,
  sourceId,
  sourcePath,
  machineId = 'unknown',
  scopeKey = 'default',
  sourceGeneration = null,
  allowTextExcerpts = false,
  maxBatchBytes = DEFAULT_BATCH_MAX_BYTES,
  maxSpoolBytes = DEFAULT_PRODUCER_BUDGET_BYTES,
  nowMs = Date.now(),
} = {}) {
  const safeScope = assertSafeId(scopeKey || 'default', 'scopeKey');
  ensurePrivateDir(batchesDir(spoolDir));
  // Prune expired spool batches BEFORE loading cursor/scanning so idle sources also expire old batches
  // and immediately forward any newly recorded eviction omissions.
  pruneProducerSpool(spoolDir, { nowMs, maxBytes: maxSpoolBytes });
  const cur = loadSourceCursor(spoolDir, sourceId, safeScope);
  // Ignore delayed older-generation ingestion calls before scanning or mutating cursor state.
  if (sourceGeneration !== null && sourceGeneration < cur.sourceGeneration) {
    return { sealed: false, reason: 'stale-source-generation', cursor: cur, gaps: [] };
  }

  let effectiveGen = sourceGeneration ?? cur.sourceGeneration;
  let startOff = cur.byteOffset;
  let generationChanged = false;
  const gaps = [...(cur.pendingGaps || [])];

  const events = [];
  const serializedLines = [];
  let serializedBytes = 0;
  let omittedCount = 0;
  let invalidJsonCount = 0;
  let nextOffset = startOff;
  let nextIdent = null;

  // Allow sealing pending gap-only batches even after legitimate source retirement removes sourcePath.
  if (!existsSync(sourcePath)) {
    if (gaps.length === 0) {
      throw new Error(`Session log source file not found: ${sourcePath}`);
    }
  } else {
    // Open the source file ONCE and reuse the same fd for both initial fingerprinting, delta reading,
    // and post-delta boundary fingerprinting so concurrent rotation can never pair an old offset with a new inode.
    const fd = openSync(sourcePath, 'r');
    try {
      const ident = readSourceFileIdentityFromFd(fd, cur.headBytes || 256, cur.byteOffset);

      if (sourceGeneration !== null && sourceGeneration !== cur.sourceGeneration) {
        startOff = 0;
        nextOffset = 0;
        generationChanged = true;
      } else if (isSourceReplaced(cur, ident)) {
        effectiveGen = (cur.sourceGeneration || 1) + 1;
        startOff = 0;
        nextOffset = 0;
        generationChanged = true;
        gaps.push({
          reason: 'source-truncated-or-rotated',
          sourceGeneration: effectiveGen,
          startOffset: 0,
          endOffset: ident.size,
          detail: `previousGen=${cur.sourceGeneration},previousOffset=${cur.byteOffset}`,
        });
      }

      if (startOff < ident.size) {
        let completeChunk = null;
        const remainingBytes = ident.size - startOff;
        const toRead = Math.min(maxBatchBytes, remainingBytes);
        const buf = Buffer.allocUnsafe(toRead);
        const bytesRead = readSync(fd, buf, 0, toRead, startOff);
        const slice = buf.subarray(0, bytesRead);
        const lastNl = slice.lastIndexOf(0x0a);
        if (lastNl === -1) {
          if (bytesRead >= maxBatchBytes && startOff + bytesRead < ident.size) {
            const termPos = scanForLineTerminator(fd, startOff + bytesRead, ident.size);
            if (termPos === -1) {
              if (cur.terminalPosition !== null && effectiveGen === cur.terminalGeneration && ident.size >= cur.terminalPosition) {
                nextOffset = ident.size;
                omittedCount++;
                gaps.push({
                  reason: 'unterminated-terminal-tail-omitted',
                  sourceGeneration: effectiveGen,
                  startOffset: startOff,
                  endOffset: nextOffset,
                  detail: `bytes=${nextOffset - startOff}`,
                });
              } else if (gaps.length === 0) {
                return { sealed: false, reason: 'partial-record-pending', cursor: cur, gaps };
              }
            } else {
              nextOffset = termPos + 1;
              omittedCount++;
              gaps.push({
                reason: 'oversized-source-record-omitted',
                sourceGeneration: effectiveGen,
                startOffset: startOff,
                endOffset: nextOffset,
                detail: `bytes=${nextOffset - startOff}`,
              });
            }
          } else if (cur.terminalPosition !== null && effectiveGen === cur.terminalGeneration && ident.size >= cur.terminalPosition) {
            nextOffset = ident.size;
            omittedCount++;
            gaps.push({
              reason: 'unterminated-terminal-tail-omitted',
              sourceGeneration: effectiveGen,
              startOffset: startOff,
              endOffset: nextOffset,
              detail: `bytes=${nextOffset - startOff}`,
            });
          } else if (gaps.length === 0) {
            return { sealed: false, reason: 'partial-record-pending', cursor: cur, gaps };
          }
        } else {
          completeChunk = slice.subarray(0, lastNl + 1);
        }

        if (completeChunk) {
          let pos = 0;
          let consumedBytes = 0;
          while (pos < completeChunk.length) {
            const nl = completeChunk.indexOf(0x0a, pos);
            if (nl === -1) break;
            const lineEnd = nl + 1;
            const trimmed = completeChunk.subarray(pos, nl).toString('utf8').trim();
            if (!trimmed) {
              consumedBytes = lineEnd;
              pos = lineEnd;
              continue;
            }
            let raw;
            try {
              raw = JSON.parse(trimmed);
            } catch {
              invalidJsonCount++;
              consumedBytes = lineEnd;
              pos = lineEnd;
              continue;
            }
            const sanitized = sanitizeSessionEvent(raw, { sourceId, machineId, allowTextExcerpts });
            if (!sanitized.ok) {
              omittedCount++;
              consumedBytes = lineEnd;
              pos = lineEnd;
              continue;
            }
            const jsonLine = `${JSON.stringify(sanitized.event)}\n`;
            const lineBytes = Buffer.byteLength(jsonLine, 'utf8');
            if (lineBytes > maxBatchBytes) {
              omittedCount++;
              gaps.push({
                reason: 'oversized-sanitized-record-omitted',
                sourceGeneration: effectiveGen,
                startOffset: startOff + pos,
                endOffset: startOff + lineEnd,
                detail: `bytes=${lineBytes}`,
              });
              consumedBytes = lineEnd;
              pos = lineEnd;
              continue;
            }
            if (serializedLines.length > 0 && serializedBytes + lineBytes > maxBatchBytes) {
              break;
            }
            events.push(sanitized.event);
            serializedLines.push(jsonLine);
            serializedBytes += lineBytes;
            consumedBytes = lineEnd;
            pos = lineEnd;
          }
          nextOffset = startOff + consumedBytes;
          if (invalidJsonCount > 0) {
            gaps.push({
              reason: 'invalid-source-json',
              sourceGeneration: effectiveGen,
              startOffset: startOff,
              endOffset: nextOffset,
              detail: `count=${invalidJsonCount}`,
            });
          }
          if (omittedCount > 0) {
            gaps.push({
              reason: 'records-omitted-by-sanitization',
              sourceGeneration: effectiveGen,
              startOffset: startOff,
              endOffset: nextOffset,
              detail: `count=${omittedCount}`,
            });
          }
        }
      }

      if (nextOffset === startOff && gaps.length === 0) {
        return { sealed: false, reason: 'nothing-new', cursor: cur, gaps };
      }

      // Fingerprint the EXACT same open fd that was read so inode/head/tail always match nextOffset.
      nextIdent = readSourceFileIdentityFromFd(fd, startOff === 0 ? 256 : (cur.headBytes || 256), nextOffset);
    } finally {
      closeSync(fd);
    }
  }

  // Nothing new consumed AND no pending gaps to report.
  if (nextOffset === startOff && gaps.length === 0) {
    return { sealed: false, reason: 'nothing-new', cursor: cur, gaps };
  }

  const cursorIdentPatch = {
    ...(nextIdent ? {
      sourceIno: nextIdent.ino ?? cur.sourceIno,
      headHash: nextIdent.headHash ?? cur.headHash,
      headBytes: nextIdent.headBytes || cur.headBytes || 0,
      tailHash: nextIdent.tailHash ?? cur.tailHash ?? null,
      tailBytes: nextIdent.tailBytes || cur.tailBytes || 0,
    } : {}),
    ...(generationChanged ? {
      acknowledgedThroughOffset: 0,
      acknowledgedRanges: [],
      terminalRetired: false,
      cleanupConfirmed: false,
    } : {}),
  };

  // Seal coverage for EVERY consumed byte range (including rejected-only, whitespace-only, and gap-only deltas)
  // so the catalog records omissions and terminal retirement coverage stays continuous.
  const ndjson = serializedLines.length > 0 ? Buffer.from(serializedLines.join(''), 'utf8') : Buffer.alloc(0);
  const packed = compressPayload(ndjson);
  const batchId = `slb-${randomUUID()}`;
  const acknowledgedEvictionBatchIds = [
    ...new Set(
      gaps
        .filter(g => g.reason === 'spool-batch-evicted-unacknowledged')
        .flatMap(g => (Array.isArray(g.batchIds) ? g.batchIds : (typeof g.batchId === 'string' ? [g.batchId] : []))),
    ),
  ];
  const acknowledgedEvictionRanges = gaps
    .filter(g => g.reason === 'spool-batch-evicted-unacknowledged' && Number.isInteger(g.startOffset) && Number.isInteger(g.endOffset))
    .map(g => ({ generation: g.sourceGeneration ?? effectiveGen, startOffset: g.startOffset, endOffset: g.endOffset }));

  const safeEnvelopeMachineId = projectSafeMachineId(machineId);
  const batchEnvelope = {
    schemaVersion: SESSION_LOG_SCHEMA_VERSION,
    batchId,
    sourceId: assertSafeId(sourceId, 'sourceId'),
    sourceGeneration: effectiveGen,
    machineId: safeEnvelopeMachineId,
    scopeKey: assertSafeId(scopeKey, 'scopeKey'),
    startOffset: startOff,
    endOffset: nextOffset,
    createdAt: new Date(nowMs).toISOString(),
    recordCount: events.length,
    omittedCount,
    gapOnly: events.length === 0,
    codec: packed.codec,
    uncompressedBytes: packed.uncompressedBytes,
    compressedBytes: packed.compressedBytes,
    payloadSha256: packed.sha256,
    gaps,
    acknowledgedEvictionBatchIds,
    acknowledgedEvictionRanges,
    payloadB64: packed.compressed.toString('base64'),
  };

  const batchPath = join(batchesDir(spoolDir), `${batchId}.json`);
  // Measure exact pretty-printed bytes plus projected cursor growth and atomic-write temp headroom
  // BEFORE reserve-driven pruning so an individually oversized write never evicts retainable batches!
  const actualEnvelopeBytes = Buffer.byteLength(`${JSON.stringify(batchEnvelope, null, 2)}\n`, 'utf8');
  const curCursorFile = cursorPath(spoolDir, sourceId, safeScope);
  const existingCursorSize = existsSync(curCursorFile) ? statSync(curCursorFile).size : 0;
  const projectedCursorObj = {
    ...cur,
    sourceGeneration: effectiveGen,
    byteOffset: nextOffset,
    ...cursorIdentPatch,
    pendingGaps: [],
    gaps: dedupeGaps([...(cur.gaps || []), ...gaps]).slice(-200),
  };
  const projectedCursorBytes = Buffer.byteLength(`${JSON.stringify(projectedCursorObj, null, 2)}\n`, 'utf8');
  const cursorGrowthReserve = Math.max(0, projectedCursorBytes - existingCursorSize) * 2;
  // Reserve atomic-write staging headroom (1x temp file alongside final envelope) + cursor growth.
  const admissionReserveBytes = actualEnvelopeBytes * 2 + cursorGrowthReserve;
  if (admissionReserveBytes > maxSpoolBytes) {
    return {
      sealed: false,
      reason: 'spool-budget-exceeded',
      batchBytes: actualEnvelopeBytes,
      spoolBytes: listPendingBatches(spoolDir).reduce((s, b) => s + b.size, 0) + measureCursorDirBytes(spoolDir) * 2,
      maxSpoolBytes,
      cursor: loadSourceCursor(spoolDir, sourceId, safeScope),
    };
  }
  const pruneRes = pruneProducerSpool(spoolDir, { nowMs, maxBytes: maxSpoolBytes, reserveBytes: admissionReserveBytes });
  if (pruneRes.totalBytes + admissionReserveBytes > maxSpoolBytes) {
    return {
      sealed: false,
      reason: 'spool-budget-exceeded',
      batchBytes: actualEnvelopeBytes,
      spoolBytes: pruneRes.totalBytes,
      maxSpoolBytes,
      cursor: loadSourceCursor(spoolDir, sourceId, safeScope),
    };
  }

  // Persist sealed batch durably (write + fsync + atomic rename + dir fsync) BEFORE advancing cursor!
  writeVersionedStateDurable(batchPath, batchEnvelope);

  // Reload cursor after pruneProducerSpool so any brand-new eviction gaps created during prune are preserved in pendingGaps!
  const postPruneCur = loadSourceCursor(spoolDir, sourceId, safeScope);
  const sentKeys = new Set(gaps.map(g => `${g.reason || ''}|${g.batchId || ''}|${g.sourceGeneration ?? ''}|${g.startOffset ?? ''}|${g.endOffset ?? ''}`));
  const newEvictionGaps = (postPruneCur.pendingGaps || []).filter(g => {
    const k = `${g.reason || ''}|${g.batchId || ''}|${g.sourceGeneration ?? ''}|${g.startOffset ?? ''}|${g.endOffset ?? ''}`;
    return !sentKeys.has(k);
  });
  const updatedCursor = saveSourceCursor(spoolDir, sourceId, {
    sourceGeneration: effectiveGen,
    byteOffset: nextOffset,
    ...cursorIdentPatch,
    pendingGaps: coalescePendingGaps(newEvictionGaps),
    gaps: dedupeGaps([...(postPruneCur.gaps || []), ...gaps]).slice(-200),
  }, safeScope);

  return {
    sealed: true,
    gapOnly: events.length === 0,
    batchId,
    batchPath,
    recordCount: events.length,
    omittedCount,
    codec: packed.codec,
    uncompressedBytes: packed.uncompressedBytes,
    compressedBytes: packed.compressedBytes,
    compressionRatio: packed.compressedBytes > 0 ? packed.uncompressedBytes / packed.compressedBytes : 1,
    evictedSpoolBatches: pruneRes.expiredCount,
    cursor: updatedCursor,
    batch: batchEnvelope,
  };
}

export function acknowledgeBatchReceipt(spoolDir, batchId) {
  return withSpoolLock(spoolDir, () => {
    const safeId = assertSafeBatchId(batchId);
    const p = join(batchesDir(spoolDir), `${safeId}.json`);
    if (!existsSync(p)) return { reclaimed: false, reason: 'already-reclaimed' };
    const batch = readVersionedState(p, { supportedVersion: SESSION_LOG_SCHEMA_VERSION, label: 'session-log batch' });
    const batchScope = assertSafeId(batch.scopeKey || 'default', 'scopeKey');
    const cur = loadSourceCursor(spoolDir, batch.sourceId, batchScope);
    const gen = batch.sourceGeneration ?? cur.sourceGeneration;
    const patch = {};

    if (Number.isInteger(batch.startOffset) && Number.isInteger(batch.endOffset) && batch.endOffset > batch.startOffset) {
      const existingRanges = (cur.acknowledgedRanges || []).filter(r => r && r.generation === gen);
      const otherRanges = (cur.acknowledgedRanges || []).filter(r => r && r.generation !== gen);
      const mergedGen = mergeIntervals([
        ...existingRanges.map(r => ({ start: r.startOffset, end: r.endOffset })),
        { start: batch.startOffset, end: batch.endOffset },
      ]).map(iv => ({ generation: gen, startOffset: iv.start, endOffset: iv.end }));
      // Preserve every disjoint acknowledged interval so out-of-order acknowledgements never lose durable coverage.
      patch.acknowledgedRanges = [...otherRanges, ...mergedGen];
      if (gen === cur.sourceGeneration) {
        const zeroCovered = mergedGen.find(r => r.startOffset <= 0);
        if (zeroCovered && zeroCovered.endOffset > (cur.acknowledgedThroughOffset || 0)) {
          patch.acknowledgedThroughOffset = zeroCovered.endOffset;
        }
      }
    }

    const ackRanges = Array.isArray(batch.acknowledgedEvictionRanges)
      ? batch.acknowledgedEvictionRanges.filter(ar => ar && Number.isInteger(ar.startOffset) && Number.isInteger(ar.endOffset) && ar.endOffset > ar.startOffset)
      : [];
    const ackIds = new Set(Array.isArray(batch.acknowledgedEvictionBatchIds) ? batch.acknowledgedEvictionBatchIds : []);
    if (ackRanges.length > 0 || ackIds.size > 0) {
      // Split eviction ranges strictly at covered receipt boundaries so acknowledging batch A never
      // accidentally marks an adjacent unacknowledged evicted batch B as covered.
      const splitResult = [];
      for (const r of (cur.evictedRanges || [])) {
        if (!r) continue;
        if (r.acknowledged === true) {
          splitResult.push(r);
          continue;
        }
        const matchingArcs = ackRanges.filter(ar => (ar.generation ?? gen) === r.generation);
        if (matchingArcs.length === 0) {
          // Legacy fallback when only exact single-batch ID match exists with no coalesced neighbor.
          const exactSolo = r.batchId && ackIds.has(r.batchId) && (!Array.isArray(r.batchIds) || r.batchIds.length <= 1);
          splitResult.push(exactSolo ? { ...r, acknowledged: true } : r);
          continue;
        }
        let unackedPieces = [{ start: r.startOffset, end: r.endOffset }];
        for (const ar of matchingArcs) {
          const nextUnacked = [];
          for (const piece of unackedPieces) {
            const ovStart = Math.max(piece.start, ar.startOffset);
            const ovEnd = Math.min(piece.end, ar.endOffset);
            if (ovStart < ovEnd) {
              splitResult.push({
                generation: r.generation,
                startOffset: ovStart,
                endOffset: ovEnd,
                acknowledged: true,
                batchId: null,
                batchIds: [],
              });
              if (piece.start < ovStart) nextUnacked.push({ start: piece.start, end: ovStart });
              if (ovEnd < piece.end) nextUnacked.push({ start: ovEnd, end: piece.end });
            } else {
              nextUnacked.push(piece);
            }
          }
          unackedPieces = nextUnacked;
        }
        for (const rem of unackedPieces) {
          splitResult.push({
            generation: r.generation,
            startOffset: rem.start,
            endOffset: rem.end,
            acknowledged: false,
            batchId: r.batchId || null,
            batchIds: Array.isArray(r.batchIds) ? r.batchIds : [],
          });
        }
      }
      patch.evictedRanges = coalesceEvictedRanges(splitResult);
    }

    // Compact settled old-generation coverage so long-lived rotated sources never grow cursor files unboundedly!
    const currentGen = cur.sourceGeneration || 1;
    const effectiveEvicted = patch.evictedRanges || cur.evictedRanges || [];
    const activeOldGens = new Set(
      effectiveEvicted.filter(r => r && r.generation < currentGen && r.acknowledged !== true).map(r => r.generation),
    );
    if (patch.acknowledgedRanges) {
      patch.acknowledgedRanges = patch.acknowledgedRanges.filter(r => r && (r.generation >= currentGen || activeOldGens.has(r.generation)));
    }
    if (patch.evictedRanges) {
      patch.evictedRanges = patch.evictedRanges.filter(r => r && (r.generation >= currentGen || activeOldGens.has(r.generation)));
    }

    // Persist acknowledgement coverage BEFORE deleting the spool batch file (crash-safe reclamation).
    if (Object.keys(patch).length > 0) {
      saveSourceCursor(spoolDir, batch.sourceId, patch, batchScope);
    }
    rmSync(p, { force: true });
    return { reclaimed: true, batchId: safeId };
  });
}
