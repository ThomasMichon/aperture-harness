import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Generic public-repository hygiene linter.
// Checks strictly for portable, generic leak classes (absolute user paths, embedded tokens,
// non-example email addresses, and private RFC 1918 LAN IPs).

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const IGNORE_DIRS = new Set(['.git', 'node_modules', '.venv', 'dist']);

const RULES = [
  { id: 'absolute-windows-user-path', re: /[A-Z]:\\Users\\[^\s"'`]+/iu },
  { id: 'absolute-posix-user-path', re: /\/(?:Users|home)\/[A-Za-z0-9._-]+\//u },
  { id: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/u },
  { id: 'private-key-literal', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/u },
  { id: 'private-lan-ipv4', re: /\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/u },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/gu;
const ALLOWED_EMAIL_DOMAINS = new Set(['example.com', 'example.org', 'example.net', 'example.invalid', 'users.noreply.github.com']);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

const files = walk(REPO_ROOT);
const violations = [];

for (const full of files) {
  const rel = relative(REPO_ROOT, full).replaceAll('\\', '/');
  if (rel === 'tools/hygiene-lint.mjs') continue;
  const text = readFileSync(full, 'utf8');
  const lines = text.split(/\r?\n/u);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of RULES) {
      if (rule.re.test(line)) {
        violations.push({ file: rel, line: i + 1, rule: rule.id, snippet: line.trim().slice(0, 120) });
      }
    }
    EMAIL_RE.lastIndex = 0;
    let m;
    while ((m = EMAIL_RE.exec(line)) !== null) {
      const domain = m[1].toLowerCase();
      if (!ALLOWED_EMAIL_DOMAINS.has(domain)) {
        violations.push({ file: rel, line: i + 1, rule: 'non-example-email', snippet: line.trim().slice(0, 120) });
      }
    }
  }
}

if (violations.length) {
  console.error(JSON.stringify({ passed: false, violations }, null, 2));
  process.exit(1);
}

console.log(JSON.stringify({ passed: true, filesChecked: files.length }));
