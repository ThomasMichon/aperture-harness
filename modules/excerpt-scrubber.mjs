const MAX_EXCERPT_CHARS = 1024;
export const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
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

export function isSafeMetadataIdentifier(val) {
  return typeof val === 'string' && SAFE_ID_RE.test(val) && isSafeMetadataText(val);
}

export function isSafeMetadataDisplayName(val) {
  return typeof val === 'string' && Boolean(val.trim()) && val.length <= 128 && !val.includes('\0') && isSafeMetadataText(val);
}

function isSafeMetadataText(val) {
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

export function scrubSessionExcerpt(rawText, maxChars = MAX_EXCERPT_CHARS, { redactEmail = false } = {}) {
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

  if (redactEmail) {
    out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gu, () => {
      redacted = true;
      return '[REDACTED]';
    });
  }
  if (out.length > maxChars) {
    out = out.slice(0, maxChars);
    redacted = true;
  }
  return { text: out, redacted };
}
