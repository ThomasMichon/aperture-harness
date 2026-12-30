import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { scrubSessionExcerpt } from '../excerpt-scrubber.mjs';
import { assertPrincipal } from './principal.mjs';
import { withAuthorityDatabase } from './authority-restore-guard.mjs';

// Phase 7.3: External & Forge Write Broker for Aperture Gateway.
// - Holds external/forge write credentials strictly outside autonomous worker reach
//   (worker-callable Venue shells receive an allowlisted, Git-isolated read-only environment
//   via `buildWorkerCredentialEnv`).
// - Validates current grant, persisted `authorityIncarnation`, and target revision preconditions
//   inside atomic SQLite transactions so stale handles cannot issue grants or admit writes.
// - Persists durable write intent BEFORE sending to external providers, deduplicates on full
//   actor + target + operation + payload match, recovers abandoned pending intents to
//   `outcome-unknown` once their executor stops, and never blind-retries ambiguous writes.

export const WRITE_BROKER_SCHEMA_VERSION = 3;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/u;
const ALLOWED_OPERATIONS = new Set([
  'git.push', 'pr.create', 'pr.update', 'pr.merge', 'pr.comment', 'issue.create', 'issue.comment',
]);
const REVISION_REQUIRED_OPS = new Set(['git.push', 'pr.merge', 'pr.update']);
const runningIntentIds = new Set();
const EMBEDDED_HTTP_CREDENTIAL = /https?:\/\/[^/\s@]+@/iu;
const WRITE_CREDENTIAL_FIELD = /^(?:auth(?:entication|orization)?|proxyauthorization|headers?|cookies?|credentials?|password|passwd|(?:client)?secret|apikey|privatekey|pat)$/iu;
const WRITE_CREDENTIAL_LITERAL = /(?<![\w-])(?:proxy-)?authorization[ \t]*:[ \t]*(?:\r?\n[ \t]+)?[^\s]|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/iu;
const FORGE_TOKEN_LITERAL = /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})\b/u;
const WRITE_CREDENTIAL_URL_PARAM = /^(?:token|accesstoken|refreshtoken|apikey|key|password|passwd|pwd|secret|sig|signature|auth|authorization|pat|clientsecret|xamz(?:signature|credential|securitytoken)|xgoog(?:signature|credential))$/iu;

function hasCredentialLiteral(text) {
  if (WRITE_CREDENTIAL_LITERAL.test(text) || FORGE_TOKEN_LITERAL.test(text)) return true;
  // Standalone “Bearer” can be prose. An unlabeled value must look like a token.
  for (const [, candidate] of text.matchAll(/\bbearer[ \t]+([A-Za-z0-9._~+/-]+={0,2})/giu)) {
    const token = candidate.replace(/\.+$/u, '');
    if (token.length >= 32 || (token.length >= 16 && /[0-9._~+/=]/u.test(token))) return true;
  }
  return false;
}

function sanitizeDiagnostic(value, fallback = null) {
  const text = typeof value === 'string' && value ? value : fallback;
  if (!text) return null;
  const scrubbed = scrubSessionExcerpt(text, text.length).text;
  if (scrubbed && (hasCredentialLiteral(scrubbed) || hasCredentialUrl(scrubbed))) return '[REDACTED]';
  return scrubbed?.slice(0, 256) ?? fallback;
}

function serializeProviderReceipt(receipt) {
  try {
    const raw = JSON.stringify(receipt ?? {});
    if (!raw || Buffer.byteLength(raw) > 64 * 1024) return '{"redacted":true}';
    return JSON.stringify(JSON.parse(raw), (key, value) => {
      if (isCredentialName(key, WRITE_CREDENTIAL_FIELD) || hasCredentialLiteral(key) || hasCredentialUrl(key)) return undefined;
      if (typeof value !== 'string' || !value) return value;
      if (hasCredentialLiteral(value) || hasCredentialUrl(value)) return '[REDACTED]';
      return scrubSessionExcerpt(value, value.length).text ?? '[REDACTED]';
    });
  } catch {
    // An unpublishable receipt does not make a confirmed write ambiguous.
    return '{"redacted":true}';
  }
}

function readProviderReceipt(json) {
  if (!json) return null;
  try { return JSON.parse(serializeProviderReceipt(JSON.parse(json))); }
  catch { return { redacted: true }; }
}

function hasCredentialUrl(text) {
  if (EMBEDDED_HTTP_CREDENTIAL.test(text)) return true;
  for (const match of text.replace(/&amp;/giu, '&').matchAll(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/giu)) {
    const [scheme, authority] = match[0].split(/:\/\/|[/?#]/u, 2);
    const at = authority.lastIndexOf('@');
    // Git's shared SSH account name identifies the transport, not a credential.
    if (at > 0 && !(scheme.toLowerCase() === 'ssh' && authority.slice(0, at) === 'git')) return true;
    let url;
    try { url = new URL(match[0]); } catch { continue; }
    if (url.password) return true;
    const fragment = url.hash.slice(1);
    const parameters = [url.searchParams, new URLSearchParams(fragment)];
    if (fragment.includes('?')) parameters.push(new URLSearchParams(fragment.slice(fragment.indexOf('?') + 1)));
    if (parameters.some(params => [...params].some(([name, value]) => value
      && isCredentialName(name, WRITE_CREDENTIAL_URL_PARAM)))) return true;
  }

  return false;
}

function isCredentialName(name, pattern) {
  const normalized = name.trim().replace(/[-_]/gu, '').replace(/\[\]$/u, '');
  return /token$/iu.test(normalized) || pattern.test(normalized);
}

// Strict allowlist of non-credential runtime environment keys safe to forward into worker shells.
const WORKER_ENV_ALLOWLIST = new Set([
  'PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TMP', 'TEMP', 'TMPDIR',
  'LANG', 'LC_ALL', 'TZ', 'TERM', 'COLORTERM', 'NO_COLOR', 'NODE_ENV', 'APERTURE_AHP_SDK_DIR',
]);

// Credential / Git-config / SSH override keys that are ALWAYS refused even if requested in extraAllowedKeys.
const FORBIDDEN_WORKER_EXTRA_ENV_RE = /(?:^GIT_CONFIG|^GIT_ASKPASS$|^GIT_SSH|^SSH_AUTH_SOCK$|^SSH_AGENT_PID$|^GH_|^GITHUB_|^AZURE_DEVOPS|^SYSTEM_ACCESSTOKEN$|^APERTURE_BROKER_|TOKEN|SECRET|PASSWORD|CREDENTIAL|_PAT$|_KEY$)/iu;

function assertSafeId(val, label) {
  if (typeof val !== 'string' || !SAFE_ID_RE.test(val)) {
    throw new Error(`Invalid ${label}: expected safe identifier`);
  }
  if (hasCredentialLiteral(val) || hasCredentialUrl(val)) {
    throw new Error(`Invalid ${label}: identifier must not contain authentication material`);
  }
  return val;
}

function serializeWritePayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Broker payload must be a JSON object');
  }
  const json = JSON.stringify(payload, (key, value) => {
    if (isCredentialName(key, WRITE_CREDENTIAL_FIELD) || hasCredentialLiteral(key) || hasCredentialUrl(key)
      || (typeof value === 'string' && (hasCredentialLiteral(value) || hasCredentialUrl(value)))) {
      throw new Error('Broker payload must not contain authentication material');
    }
    return value;
  });
  if (!json?.startsWith('{') || Buffer.byteLength(json) > 64 * 1024) {
    throw new Error('Broker payload must be a JSON object of at most 64 KiB');
  }
  return json;
}

function canonicalPayload(json) {
  return JSON.stringify(JSON.parse(json), (_key, value) => (
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]))
      : value
  ));
}

function tightenPrivateFile(filePath) {
  if (process.platform === 'win32' || !existsSync(filePath)) return;
  try { chmodSync(filePath, 0o600); } catch { /* Best-effort POSIX tightening. */ }
}

function snapshotBeforeMigration(dbPath, version) {
  const parent = `${realpathSync(dbPath)}.backups`;
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(parent, `schema-${version}-`));
  const snapshot = join(dir, 'write-broker.sqlite');
  let reader;
  try {
    // The migrating connection holds the writer lock. This reader copies the last
    // committed state, including any committed pages still in the WAL.
    reader = new DatabaseSync(dbPath, { readOnly: true });
    reader.prepare('VACUUM INTO ?').run(snapshot);
    tightenPrivateFile(snapshot);
    return snapshot;
  } catch (err) {
    rmSync(dir, { recursive: true, force: true });
    throw err;
  } finally { reader?.close(); }
}

function checkGitConfig(raw, cfgPath) {
  let section = '';
  let scoped = false;
  // Do not guess whether a multi-line value hides a URL or changes section parsing.
  if (/\\\r?\n/u.test(raw)) throw new Error(`Refusing workspace Git config continuations: ${cfgPath}`);
  for (let line of raw.split(/\r?\n/u)) {
    line = line.trim();
    if (!line || /^[#;]/u.test(line)) continue;
    if (line.startsWith('[')) {
      const header = /^\[([a-z0-9-]+)(?:(?:\s+"((?:\\.|[^"\\])*)")|(?:\.([^\]]+)))?\s*\]/iu.exec(line);
      if (!header) throw new Error(`Unable to inspect workspace Git config section: ${cfgPath}`);
      section = header[1].toLowerCase();
      scoped = header[2] !== undefined || header[3] !== undefined;
      if (section === 'include' || section === 'includeif') {
        throw new Error(`Refusing workspace Git config includes: ${cfgPath}`);
      }
      const rewriteBase = (header[2] ?? header[3] ?? '').replace(/\\(.)/gu, '$1');
      if (section === 'url' && hasCredentialUrl(rewriteBase)) {
        throw new Error(`Refusing workspace Git config with embedded remote credentials: ${cfgPath}`);
      }
      line = line.slice(header[0].length).trim();
    }
    const entry = /^([a-z][a-z0-9-]*)(?:\s*=\s*(.*))?$/iu.exec(line) ?? /^([a-z][a-z0-9-]*)\s*[#;]/iu.exec(line);
    if (!entry) continue;
    const key = entry[1].toLowerCase();
    const value = (entry[2] ?? '').replace(/"/gu, '');
    if (hasCredentialUrl(value)) {
      throw new Error(`Refusing workspace Git config with embedded remote credentials: ${cfgPath}`);
    }
    if (section === 'credential' && key === 'helper' && !/^(?:"")?\s*(?:[#;].*)?$/u.test(entry[2] ?? '')) {
      throw new Error(`Refusing workspace Git config with a local credential helper: ${cfgPath}`);
    }
    if (scoped && section === 'http' && key === 'extraheader') {
      throw new Error(`Refusing workspace Git config with URL-scoped credential/extraHeader override: ${cfgPath}`);
    }
    if (section === 'http' && key === 'extraheader' && !/^(?:"")?\s*(?:[#;].*)?$/u.test(entry[2] ?? '')) {
      // Clearing an override cannot hide the literal header from a worker that can read the file.
      throw new Error(`Refusing workspace Git config with an HTTP extraHeader: ${cfgPath}`);
    }
    if (section === 'filter' && ['process', 'smudge', 'clean'].includes(key)) {
      throw new Error(`Refusing workspace Git config with an executable filter: ${cfgPath}`);
    }
  }
}

/**
 * Rejects HTTP headers, scoped credential helpers, and embedded remote credentials in
 * workspace Git configuration, including bare repositories and linked worktrees.
 */
export function assertWorkspaceGitConfigSafe(workspaceDir) {
  if (typeof workspaceDir !== 'string' || !workspaceDir.trim()) return { ok: true, checkedFiles: [] };
  let root = resolve(workspaceDir);
  let gitDir = null;
  for (;;) {
    const gitMarker = join(root, '.git');
    if (existsSync(gitMarker)) {
      const st = statSync(gitMarker);
      if (st.isDirectory()) gitDir = gitMarker;
      else if (st.isFile()) {
        const pointer = /^gitdir:\s*(.+)$/imu.exec(readFileSync(gitMarker, 'utf8'));
        if (!pointer) throw new Error(`Invalid Git directory pointer at "${gitMarker}"`);
        gitDir = resolve(root, pointer[1].trim());
      } else throw new Error(`Invalid Git directory entry at "${gitMarker}"`);
      break;
    }
    if (existsSync(join(root, 'HEAD')) && (existsSync(join(root, 'objects')) || existsSync(join(root, 'commondir')))) {
      gitDir = root;
      break;
    }
    const parent = dirname(root);
    if (parent === root) return { ok: true, checkedFiles: [] };
    root = parent;
  }

  const configPaths = new Set([join(gitDir, 'config'), join(gitDir, 'config.worktree')]);
  const commonFile = join(gitDir, 'commondir');
  if (existsSync(commonFile)) {
    const commonDir = resolve(gitDir, readFileSync(commonFile, 'utf8').trim());
    configPaths.add(join(commonDir, 'config'));
  }

  const checkedFiles = [];
  for (const cfgPath of configPaths) {
    let contents;
    try { contents = readFileSync(cfgPath, 'utf8'); }
    catch (err) {
      if (err.code === 'ENOENT') continue;
      throw err;
    }
    checkedFiles.push(cfgPath);
    checkGitConfig(contents, cfgPath);
  }
  return { ok: true, checkedFiles };
}

/**
 * Produces an allowlisted, Git-isolated read-only runtime environment for worker-callable Venue
 * shells so autonomous runtimes never inherit write tokens, SSH agents, `GIT_ASKPASS`, or
 * `GIT_CONFIG_*` Authorization extraHeaders that could bypass Gateway's write broker.
 */
export function buildWorkerCredentialEnv(baseEnv = {}, {
  readOnlyToken = null,
  readOnlyCredentialHelper = null,
  isolatedHomeDir = null,
  workspaceDir = null,
  extraAllowedKeys = [],
  platform = process.platform,
} = {}) {
  if (workspaceDir) {
    assertWorkspaceGitConfigSafe(workspaceDir);
  }
  const allowed = new Set(WORKER_ENV_ALLOWLIST);
  if (Array.isArray(extraAllowedKeys)) {
    for (const key of extraAllowedKeys) {
      if (typeof key !== 'string' || key.length === 0) continue;
      if (FORBIDDEN_WORKER_EXTRA_ENV_RE.test(key)) {
        throw new Error(`Refusing credential-bearing env key in worker allowlist: ${key}`);
      }
      allowed.add(key);
    }
  }

  const out = {};
  for (const [k, v] of Object.entries(baseEnv || {})) {
    if (v === undefined || v === null) continue;
    if (!allowed.has(k)) continue;
    out[k] = String(v);
  }

  // Isolate user profile/home directories when an isolated sandbox home is supplied so ambient
  // ~/.git-credentials, ~/.ssh, and ~/.config/gh stores cannot be read by worker shells.
  if (typeof isolatedHomeDir === 'string' && isolatedHomeDir.trim().length > 0) {
    const iso = isolatedHomeDir.trim();
    out.HOME = iso;
    out.USERPROFILE = iso;
    out.XDG_CONFIG_HOME = iso;
    delete out.APPDATA;
    delete out.LOCALAPPDATA;
  }

  // Force isolated, non-interactive Git configuration AND override repository-local `.git/config`
  // credential.helper / http.extraHeader via highest-precedence GIT_CONFIG_* env overrides.
  out.GIT_TERMINAL_PROMPT = '0';
  out.GIT_CONFIG_NOSYSTEM = '1';
  out.GIT_CONFIG_GLOBAL = platform === 'win32' ? 'NUL' : '/dev/null';
  out.APERTURE_EXTERNAL_CREDENTIAL_SCOPE = 'read-only';

  if (typeof readOnlyCredentialHelper === 'string' && readOnlyCredentialHelper.trim().length > 0) {
    out.GIT_CONFIG_COUNT = '3';
    out.GIT_CONFIG_KEY_0 = 'credential.helper';
    out.GIT_CONFIG_VALUE_0 = '';
    out.GIT_CONFIG_KEY_1 = 'credential.helper';
    out.GIT_CONFIG_VALUE_1 = readOnlyCredentialHelper.trim();
    out.GIT_CONFIG_KEY_2 = 'http.extraHeader';
    out.GIT_CONFIG_VALUE_2 = '';
  } else {
    out.GIT_CONFIG_COUNT = '2';
    out.GIT_CONFIG_KEY_0 = 'credential.helper';
    out.GIT_CONFIG_VALUE_0 = '';
    out.GIT_CONFIG_KEY_1 = 'http.extraHeader';
    out.GIT_CONFIG_VALUE_1 = '';
  }
  if (typeof readOnlyToken === 'string' && readOnlyToken.length > 0) {
    out.APERTURE_FORGE_READONLY_TOKEN = readOnlyToken;
  }
  return out;
}

export function openWriteBroker(dbPath = ':memory:', opts = {}) {
  return withAuthorityDatabase(dbPath, release => openGuardedWriteBroker(dbPath, opts, release));
}

function openGuardedWriteBroker(dbPath, {
  initialIncarnation = undefined,
  executorId = `broker-${randomUUID()}`,
  nowMs = () => Date.now(),
}, releaseRestoreGuard) {
  if (initialIncarnation !== undefined && (!Number.isInteger(initialIncarnation) || initialIncarnation < 1)) {
    throw new Error('initialIncarnation must be a positive integer');
  }
  const safeExecutorId = assertSafeId(executorId, 'executorId');

  if (dbPath !== ':memory:') {
    const dir = dirname(dbPath);
    const existed = existsSync(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!existed && process.platform !== 'win32') {
      try { chmodSync(dir, 0o700); } catch { /* Best-effort POSIX tightening. */ }
    }
    if (existsSync(dbPath)) {
      const ro = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const hasMeta = ro.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
        if (hasMeta) {
          const row = ro.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
          if (row && Number(row.value) > WRITE_BROKER_SCHEMA_VERSION) {
            throw new Error(`Unsupported write-broker schemaVersion ${row.value}`);
          }
        }
      } finally {
        ro.close();
      }
      tightenPrivateFile(dbPath);
    } else if (process.platform !== 'win32') {
      try {
        const fd = openSync(dbPath, 'wx', 0o600);
        closeSync(fd);
      } catch { /* Proceed if created concurrently. */ }
    }
  }

  const db = new DatabaseSync(dbPath);
  const currentIso = () => new Date(nowMs()).toISOString();
  let handleIncarnation = 1;
  let migrationBackupPath = null;

  try {
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
    `);
    db.exec('BEGIN IMMEDIATE');
    try {
      const hasMeta = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get();
      const existingVer = hasMeta && db.prepare('SELECT value FROM meta WHERE key = ?').get('schemaVersion');
      const priorVersion = Number(existingVer?.value);
      if (existingVer && ![1, 2, WRITE_BROKER_SCHEMA_VERSION].includes(priorVersion)) {
        throw new Error(`Unsupported write-broker schemaVersion ${existingVer.value}`);
      }
      if (dbPath !== ':memory:' && (priorVersion === 1 || priorVersion === 2)) {
        migrationBackupPath = snapshotBeforeMigration(dbPath, priorVersion);
      }
      db.exec(`

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS grants (
        grant_id TEXT PRIMARY KEY,
        actor TEXT NOT NULL,
        provider TEXT NOT NULL,
        repo TEXT NOT NULL,
        allowed_ops_json TEXT NOT NULL,
        authority_incarnation INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS grant_requests (
        request_key TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        grant_id TEXT NOT NULL REFERENCES grants(grant_id)
      );

      CREATE TABLE IF NOT EXISTS write_intents (
        intent_id TEXT PRIMARY KEY,
        idempotency_key TEXT NOT NULL UNIQUE,
        grant_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        executor_id TEXT NOT NULL,
        authority_incarnation INTEGER NOT NULL,
        provider TEXT NOT NULL,
        repo TEXT NOT NULL,
        ref_name TEXT,
        expected_revision TEXT,
        operation TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        payload_json TEXT,
        executor_guarded INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        provider_receipt_json TEXT,
        error_detail TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_intents_status ON write_intents(status);
      `);

      if (dbPath !== ':memory:') {
        tightenPrivateFile(dbPath);
        tightenPrivateFile(`${dbPath}-wal`);
        tightenPrivateFile(`${dbPath}-shm`);
      }

      if (priorVersion === 1 || priorVersion === 2) {
        if (priorVersion === 1) db.exec('ALTER TABLE write_intents ADD COLUMN payload_json TEXT');
        db.exec('ALTER TABLE write_intents ADD COLUMN executor_guarded INTEGER NOT NULL DEFAULT 0');
        db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(WRITE_BROKER_SCHEMA_VERSION), 'schemaVersion');
      } else if (!existingVer) {
        db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('schemaVersion', String(WRITE_BROKER_SCHEMA_VERSION));
      }
      const existingInc = db.prepare('SELECT value FROM meta WHERE key = ?').get('authorityIncarnation');
      const persisted = existingInc ? Number(existingInc.value) : null;
      if (persisted !== null && (!Number.isInteger(persisted) || persisted < 1)) {
        throw new Error(`Corrupt persisted authorityIncarnation: ${String(existingInc.value)}`);
      }
      if (initialIncarnation !== undefined) {
        if (persisted !== null && initialIncarnation < persisted) {
          throw new Error(`Cannot initialize write-broker at stale incarnation ${initialIncarnation} (persisted: ${persisted})`);
        }
        handleIncarnation = initialIncarnation;
      } else {
        handleIncarnation = persisted ?? 1;
      }
      if (persisted === null || handleIncarnation > persisted) {
        assertExecutorsSettled(handleIncarnation);
        db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
          .run('authorityIncarnation', String(handleIncarnation));
        if (persisted !== null && handleIncarnation > persisted) {
          db.prepare('UPDATE grants SET revoked = 1 WHERE authority_incarnation < ?').run(handleIncarnation);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  } catch (initErr) {
    try { db.close(); } catch { /* Best-effort close on failed init. */ }
    throw initErr;
  }

  function readPersistedIncarnation() {
    const row = db.prepare('SELECT value FROM meta WHERE key = ?').get('authorityIncarnation');
    const n = row ? Number(row.value) : NaN;
    if (!Number.isInteger(n) || n < 1) {
      throw new Error(`Corrupt persisted authorityIncarnation: ${String(row?.value)}`);
    }
    return n;
  }

  function assertHandleCurrent(persisted, requestedIncarnation = handleIncarnation) {
    if (handleIncarnation !== persisted) {
      throw new Error(`Stale write-broker handle: handle incarnation ${handleIncarnation} != persisted ${persisted}`);
    }
    if (requestedIncarnation !== persisted) {
      throw new Error(`Fenced external write: incarnation ${requestedIncarnation} != persisted ${persisted}`);
    }
  }

  function formatIntent(r) {
    if (!r) return null;
    return {
      intentId: r.intent_id,
      idempotencyKey: r.idempotency_key,
      grantId: r.grant_id,
      actor: r.actor,
      executorId: r.executor_id,
      authorityIncarnation: r.authority_incarnation,
      provider: r.provider,
      repo: r.repo,
      ref: r.ref_name,
      expectedRevision: r.expected_revision,
      operation: r.operation,
      payloadSha256: r.payload_sha256,
      payload: r.payload_json === null ? null : JSON.parse(r.payload_json),
      status: r.status,
      providerReceipt: readProviderReceipt(r.provider_receipt_json),
      errorDetail: sanitizeDiagnostic(r.error_detail),
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    };
  }

  const activeInFlightControllers = new Map(); // intentId -> { controller: AbortController, grantId }
  const guardPath = dbPath === ':memory:' ? null : `${realpathSync(dbPath)}.executors.sqlite`;
  let executorGuard = null;
  let executorCount = 0;

  function tryLockExecutors() {
    const guard = new DatabaseSync(guardPath);
    try {
      guard.exec('PRAGMA busy_timeout = 0; BEGIN IMMEDIATE');
      tightenPrivateFile(guardPath);
      return guard;
    } catch (err) {
      guard.close();
      if (err.errcode === 5 || err.errcode === 6) return null;
      throw err;
    }
  }

  function acquireExecutorGuard() {
    if (!guardPath) return () => {};
    if (!executorGuard) {
      if (!existsSync(guardPath) && db.prepare("SELECT 1 FROM write_intents WHERE status = 'pending' AND executor_guarded = 1 LIMIT 1").get()) {
        throw new Error('Write executor guard file is missing while protected intents are pending');
      }
      executorGuard = tryLockExecutors();
      if (!executorGuard) throw new Error('Another broker executor is active');
    }
    executorCount += 1;
    return () => {
      if (--executorCount === 0) {
        executorGuard.close();
        executorGuard = null;
      }
    };
  }

  // A guarded intent was admitted only while its executor owned the SQLite lock. Acquiring
  // that same lock proves it cannot still send; retain the lock until the recovery commits.
  function recoverStoppedExecutors() {
    const empty = { recoveredCount: 0, intentIds: [] };
    if (!guardPath || !existsSync(guardPath)) return empty;
    if (!db.prepare("SELECT 1 FROM write_intents WHERE status = 'pending' AND executor_guarded = 1 LIMIT 1").get()) return empty;
    const guard = tryLockExecutors();
    if (!guard) return { ...empty, executorActive: true };
    try {
      db.exec('BEGIN IMMEDIATE');
      try {
        assertHandleCurrent(readPersistedIncarnation());
        const rows = db.prepare(`
          UPDATE write_intents SET status = 'outcome-unknown', error_detail = 'executor-lock-released', updated_at = ?
          WHERE status = 'pending' AND executor_guarded = 1 RETURNING intent_id
        `).all(currentIso());
        db.exec('COMMIT');
        return { recoveredCount: rows.length, intentIds: rows.map(row => row.intent_id) };
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    } finally {
      guard.close();
    }
  }

  function assertExecutorsSettled(nextIncarnation) {
    if (db.prepare("SELECT 1 FROM write_intents WHERE status = 'pending' AND authority_incarnation < ? LIMIT 1").get(nextIncarnation)) {
      throw new Error('Cannot advance write broker while prior executors are unsettled');
    }
  }

  function abortInFlightExecutions(reason = 'authority-incarnation-advanced') {
    for (const { controller } of activeInFlightControllers.values()) {
      controller.abort(new Error(reason));
    }
  }

  function advanceIncarnation(nextIncarnation) {
    if (!Number.isInteger(nextIncarnation) || nextIncarnation < 1) {
      throw new Error(`nextIncarnation (${String(nextIncarnation)}) must be a positive integer`);
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      if (handleIncarnation !== persisted) {
        throw new Error(`Stale write-broker handle (${handleIncarnation}) cannot advance persisted incarnation (${persisted})`);
      }
      if (nextIncarnation <= persisted) {
        throw new Error(`nextIncarnation (${nextIncarnation}) must exceed persisted (${persisted})`);
      }
      assertExecutorsSettled(nextIncarnation);
      db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(nextIncarnation), 'authorityIncarnation');
      // Revoke every grant issued under any prior authority incarnation (prevents dual-Gateway external mutations).
      db.prepare('UPDATE grants SET revoked = 1 WHERE authority_incarnation < ?').run(nextIncarnation);
      db.exec('COMMIT');
      handleIncarnation = nextIncarnation;
    } catch (err) {
      db.exec('ROLLBACK');
      if (activeInFlightControllers.size > 0) abortInFlightExecutions(`authority incarnation advancing to ${nextIncarnation}`);
      throw err;
    }
    return { authorityIncarnation: handleIncarnation };
  }

  function issueGrant({
    actor,
    provider = 'github',
    repo,
    allowedOperations = ['git.push', 'pr.create', 'pr.update'],
    ttlSec = 3600,
    idempotencyKey = undefined,
    issuer = actor,
  } = {}) {
    const safeActor = assertPrincipal(actor, 'actor');
    const safeProvider = assertSafeId(provider, 'provider');
    const safeRepo = assertSafeId(repo, 'repo');
    if (!Array.isArray(allowedOperations) || allowedOperations.length === 0) {
      throw new Error('allowedOperations must be a non-empty array');
    }
    for (const op of allowedOperations) {
      if (!ALLOWED_OPERATIONS.has(op)) throw new Error(`Unsupported external write operation: ${String(op)}`);
    }
    if (!Number.isFinite(ttlSec) || ttlSec < 1) throw new Error('ttlSec must be >= 1');

    const grantId = `wg-${randomUUID()}`;
    const now = nowMs();
    const nowIso = new Date(now).toISOString();
    const expiresAt = new Date(now + Math.floor(ttlSec * 1000)).toISOString();
    const uniqueOps = [...new Set(allowedOperations)];
    const requestKey = idempotencyKey === undefined ? null : createHash('sha256')
      .update(JSON.stringify([issuer, assertSafeId(idempotencyKey, 'grant idempotencyKey')])).digest('hex');
    const fingerprint = requestKey && JSON.stringify([safeActor, safeProvider, safeRepo, [...uniqueOps].sort(), Math.floor(ttlSec * 1000)]);

    let issuedIncarnation;
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      if (requestKey) {
        const existing = db.prepare('SELECT * FROM grant_requests JOIN grants USING (grant_id) WHERE request_key = ?').get(requestKey);
        if (existing) {
          if (existing.fingerprint !== fingerprint) throw new Error('Grant idempotency key was reused with a different request');
          db.exec('COMMIT');
          return {
            grantId: existing.grant_id, actor: existing.actor, provider: existing.provider, repo: existing.repo,
            allowedOperations: JSON.parse(existing.allowed_ops_json), authorityIncarnation: existing.authority_incarnation,
            expiresAt: existing.expires_at, deduplicated: true, revoked: Boolean(existing.revoked),
          };
        }
      }
      issuedIncarnation = persisted;
      db.prepare(`
        INSERT INTO grants (grant_id, actor, provider, repo, allowed_ops_json, authority_incarnation, expires_at, revoked, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
      `).run(grantId, safeActor, safeProvider, safeRepo, JSON.stringify(uniqueOps), issuedIncarnation, expiresAt, nowIso);
      if (requestKey) {
        db.prepare('INSERT INTO grant_requests (request_key, fingerprint, grant_id) VALUES (?, ?, ?)').run(requestKey, fingerprint, grantId);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return {
      grantId,
      actor: safeActor,
      provider: safeProvider,
      repo: safeRepo,
      allowedOperations: uniqueOps,
      authorityIncarnation: issuedIncarnation,
      expiresAt,
    };
  }

  function revokeGrant(grantId) {
    assertSafeId(grantId, 'grantId');
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      db.prepare('UPDATE grants SET revoked = 1 WHERE grant_id = ?').run(grantId);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    for (const [id, entry] of activeInFlightControllers.entries()) {
      if (entry?.grantId === grantId) {
        try { entry.controller.abort(new Error(`Write grant "${grantId}" revoked`)); } catch {}
      }
    }
    return { revoked: true, grantId };
  }

  function hasUnsettledWriteAuthority(actors) {
    const principals = [...new Set(actors.map(actor => assertPrincipal(actor, 'actor')))];
    if (brokerClosed || dbClosed || !principals.length) throw new Error('Cannot verify current write broker authority');
    const persisted = readPersistedIncarnation();
    assertHandleCurrent(persisted, handleIncarnation);
    const placeholders = principals.map(() => '?').join(', ');
    return Boolean(db.prepare(`SELECT 1 FROM grants WHERE actor IN (${placeholders})
      AND authority_incarnation = ? AND revoked = 0 AND expires_at > ?
      UNION ALL SELECT 1 FROM write_intents WHERE actor IN (${placeholders}) AND status = 'pending' LIMIT 1`)
      .get(...principals, persisted, currentIso(), ...principals));
  }
  /**
   * Transitions abandoned `pending` intents whose owning executor is known stopped into
   * `outcome-unknown`, enabling explicit reconciliation via `reconcileUnknownOutcome` without resending.
   */
  function recoverAbandonedIntents({
    stoppedExecutorIds = null,
    includeAllPriorExecutors = false,
    reason = 'executor-stopped',
  } = {}) {
    const nowIso = currentIso();
    const detail = String(reason || 'executor-stopped').slice(0, 256);
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      let rows;
      if (Array.isArray(stoppedExecutorIds) && stoppedExecutorIds.length > 0) {
        const cleanIds = stoppedExecutorIds.map(id => assertSafeId(id, 'stoppedExecutorId'));
        const placeholders = cleanIds.map(() => '?').join(', ');
        rows = db.prepare(`SELECT intent_id, executor_guarded FROM write_intents WHERE status = 'pending' AND executor_id IN (${placeholders})`)
          .all(...cleanIds);
        if (rows.some(row => runningIntentIds.has(row.intent_id))) throw new Error('Cannot recover intents from a running executor');
        if (rows.some(row => row.executor_guarded)) throw new Error('Guarded intents require executor-lock recovery');
        if (rows.length > 0) {
          db.prepare(`
            UPDATE write_intents
            SET status = 'outcome-unknown', error_detail = ?, updated_at = ?
            WHERE status = 'pending' AND executor_id IN (${placeholders})
          `).run(detail, nowIso, ...cleanIds);
        }
      } else if (includeAllPriorExecutors) {
        rows = db.prepare("SELECT intent_id, executor_guarded FROM write_intents WHERE status = 'pending' AND executor_id != ?")
          .all(safeExecutorId);
        if (rows.some(row => runningIntentIds.has(row.intent_id))) throw new Error('Cannot recover intents from a running executor');
        if (rows.some(row => row.executor_guarded)) throw new Error('Guarded intents require executor-lock recovery');
        if (rows.length > 0) {
          db.prepare(`
            UPDATE write_intents
            SET status = 'outcome-unknown', error_detail = ?, updated_at = ?
            WHERE status = 'pending' AND executor_id != ?
          `).run(detail, nowIso, safeExecutorId);
        }
      } else {
        throw new Error('recoverAbandonedIntents requires stoppedExecutorIds or includeAllPriorExecutors: true');
      }
      db.exec('COMMIT');
      return { recoveredCount: rows.length, intentIds: rows.map(r => r.intent_id) };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Executes one brokered external/forge mutation:
   * 1. Validates grant, persisted `authorityIncarnation`, and target revision precondition inside TX.
   * 2. Persists durable intent (`status: 'pending'`) BEFORE invoking `executeFn`.
   * 3. Holds lost-response / ambiguous outcomes strictly as `'outcome-unknown'` and refuses blind retries.
   */
  async function submitExternalWrite(request) {
    if (brokerClosed || dbClosed) throw new Error('Write broker is closed/shutting down; refusing new external write submission');
    const releaseGuard = acquireExecutorGuard();
    try { return await submitGuardedWrite(request); }
    finally { releaseGuard(); }
  }

  async function submitGuardedWrite({
    grantId,
    actor,
    authorityIncarnation = handleIncarnation,
    idempotencyKey,
    target,
    operation,
    payload = {},
    executeFn,
  } = {}) {
    assertSafeId(grantId, 'grantId');
    const safeActor = assertPrincipal(actor, 'actor');
    const safeIdemKey = assertSafeId(idempotencyKey, 'idempotencyKey');
    if (!ALLOWED_OPERATIONS.has(operation)) {
      throw new Error(`Unsupported broker operation: ${String(operation)}`);
    }
    if (!target || typeof target !== 'object') throw new Error('target is required');
    const provider = assertSafeId(target.provider || 'github', 'target.provider');
    const repo = assertSafeId(target.repo, 'target.repo');
    const refName = target.ref ? assertSafeId(target.ref, 'target.ref') : null;
    const expectedRevision = target.expectedRevision ? assertSafeId(target.expectedRevision, 'target.expectedRevision') : null;
    if (REVISION_REQUIRED_OPS.has(operation) && !expectedRevision) {
      throw new Error(`Operation "${operation}" requires target.expectedRevision precondition`);
    }
    if (typeof executeFn !== 'function') throw new Error('executeFn is required');
    if (brokerClosed || dbClosed) {
      throw new Error('Write broker is closed/shutting down; refusing new external write submission');
    }

    const payloadJson = serializeWritePayload(payload);
    const payloadDigest = createHash('sha256').update(payloadJson).digest('hex');
    const nowIso = currentIso();

    // Validate persisted authority + grant + full replay match + persist intent BEFORE sending externally.
    let intentId;
    let txActive = false;
    let existingReplay = null;
    db.exec('BEGIN IMMEDIATE');
    txActive = true;
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, authorityIncarnation);

      const grant = db.prepare('SELECT * FROM grants WHERE grant_id = ?').get(grantId);
      if (!grant) throw new Error(`Unknown write grant: ${grantId}`);
      if (grant.revoked) throw new Error(`Write grant "${grantId}" has been revoked`);
      if (grant.authority_incarnation !== persisted) {
        throw new Error(`Write grant "${grantId}" belongs to prior incarnation ${grant.authority_incarnation}`);
      }
      if (grant.expires_at <= nowIso) throw new Error(`Write grant "${grantId}" has expired`);
      if (grant.actor !== safeActor) throw new Error(`Write grant "${grantId}" is bound to "${grant.actor}", not "${safeActor}"`);
      if (grant.provider !== provider || grant.repo !== repo) {
        throw new Error(`Write grant "${grantId}" scope mismatch (${grant.provider}/${grant.repo} != ${provider}/${repo})`);
      }
      const ops = JSON.parse(grant.allowed_ops_json);
      if (!ops.includes(operation)) {
        throw new Error(`Write grant "${grantId}" does not permit operation "${operation}"`);
      }

      const existing = db.prepare('SELECT * FROM write_intents WHERE idempotency_key = ?').get(safeIdemKey);
      if (existing) {
        const sameRequest = (
          existing.actor === safeActor
          && existing.provider === provider
          && existing.repo === repo
          && (existing.ref_name ?? null) === (refName ?? null)
          && (existing.expected_revision ?? null) === (expectedRevision ?? null)
          && existing.operation === operation
          && (existing.payload_sha256 === payloadDigest || (existing.payload_json !== null
            && canonicalPayload(existing.payload_json) === canonicalPayload(payloadJson)))
        );
        if (!sameRequest) {
          throw new Error(`Idempotency key "${safeIdemKey}" reused with different actor/target/operation/payload`);
        }
        existingReplay = formatIntent(existing);
      } else {
        const pending = db.prepare("SELECT intent_id FROM write_intents WHERE status = 'pending'").all();
        if (pending.some(row => !activeInFlightControllers.has(row.intent_id))) {
          throw new Error('Recover pending writes from the previous executor before admitting new writes');
        }
        intentId = `wi-${randomUUID()}`;
        db.prepare(`
          INSERT INTO write_intents (
            intent_id, idempotency_key, grant_id, actor, executor_id, authority_incarnation,
            provider, repo, ref_name, expected_revision, operation, payload_sha256, payload_json, executor_guarded,
            status, provider_receipt_json, error_detail, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?, ?)
        `).run(
          intentId, safeIdemKey, grantId, safeActor, safeExecutorId, persisted,
          provider, repo, refName, expectedRevision, operation, payloadDigest, payloadJson, Number(Boolean(guardPath)),
          nowIso, nowIso,
        );
      }
      db.exec('COMMIT');
      txActive = false;
    } catch (err) {
      if (txActive) db.exec('ROLLBACK');
      throw err;
    }

    if (existingReplay) {
      if (existingReplay.status === 'outcome-unknown') {
        throw new Error(
          `Refusing blind retry of "${safeIdemKey}" (intent=${existingReplay.intentId}): previous external write is held as outcome-unknown; reconcile provider state first`,
        );
      }
      if (existingReplay.status === 'pending') {
        throw new Error(`External write "${safeIdemKey}" (intent=${existingReplay.intentId}) is already in-flight`);
      }
      return { deduplicated: true, intent: existingReplay };
    }

    // Perform the external provider mutation AFTER intent is durably persisted.
    // Guard every completion/error update against stale executor ownership and incarnation so a late
    // response can NEVER overwrite a recovery, reconciliation, or prior-incarnation hold.
    const admittedIncarnation = handleIncarnation;
    const execController = new AbortController();
    let settleExecution;
    const settled = new Promise(resolveSettled => { settleExecution = resolveSettled; });
    activeInFlightControllers.set(intentId, { controller: execController, grantId, settled });
    runningIntentIds.add(intentId);
    const assertIncarnationCurrent = () => {
      if (brokerClosed) {
        throw new Error(`External write intent "${intentId}" cancelled: write broker is shutting down`);
      }
      const livePersisted = readPersistedIncarnation();
      if (execController.signal.aborted || livePersisted !== admittedIncarnation) {
        throw new Error(`External write intent "${intentId}" fenced at provider-send boundary (incarnation ${admittedIncarnation} != ${livePersisted})`);
      }
      const liveGrant = db.prepare('SELECT revoked, expires_at, authority_incarnation FROM grants WHERE grant_id = ?').get(grantId);
      if (!liveGrant || liveGrant.revoked || liveGrant.authority_incarnation !== livePersisted || liveGrant.expires_at <= currentIso()) {
        throw new Error(`External write intent "${intentId}" fenced at provider-send boundary: grant "${grantId}" is revoked or expired`);
      }
    };
    try {
      assertIncarnationCurrent();
      const outcome = await executeFn({
        intentId,
        idempotencyKey: safeIdemKey,
        target: { provider, repo, ref: refName, expectedRevision },
        operation,
        payload: JSON.parse(payloadJson),
        signal: execController.signal,
        assertIncarnationCurrent,
      });

      const doneIso = currentIso();
      if (outcome && outcome.ok === true) {
        db.prepare(`
          UPDATE write_intents
          SET status = 'committed', provider_receipt_json = ?, updated_at = ?
          WHERE intent_id = ? AND status = 'pending' AND executor_id = ? AND authority_incarnation = ?
        `).run(serializeProviderReceipt(outcome.receipt), doneIso, intentId, safeExecutorId, admittedIncarnation);
        return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
      }

      if (outcome && outcome.confirmedNotApplied === true) {
        db.prepare(`
          UPDATE write_intents
          SET status = 'rejected', error_detail = ?, updated_at = ?
          WHERE intent_id = ? AND status = 'pending' AND executor_id = ? AND authority_incarnation = ?
        `).run(sanitizeDiagnostic(outcome.reason, 'provider-rejected'), doneIso, intentId, safeExecutorId, admittedIncarnation);
        return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
      }

      // Ambiguous response: hold as `outcome-unknown` (NEVER blind retry).
      db.prepare(`
        UPDATE write_intents
        SET status = 'outcome-unknown', error_detail = ?, updated_at = ?
        WHERE intent_id = ? AND status = 'pending' AND executor_id = ? AND authority_incarnation = ?
      `).run(sanitizeDiagnostic(outcome?.reason, 'ambiguous-provider-response'), doneIso, intentId, safeExecutorId, admittedIncarnation);
      return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
    } catch (err) {
      const failIso = currentIso();
      const confirmedNotSent = err?.confirmedNotApplied === true;
      const nextStatus = confirmedNotSent ? 'rejected' : 'outcome-unknown';
      db.prepare(`
        UPDATE write_intents
        SET status = ?, error_detail = ?, updated_at = ?
        WHERE intent_id = ? AND status = 'pending' AND executor_id = ? AND authority_incarnation = ?
      `).run(nextStatus, sanitizeDiagnostic(err?.message, 'transport-error'), failIso, intentId, safeExecutorId, admittedIncarnation);
      return { deduplicated: false, intent: formatIntent(db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId)) };
    } finally {
      activeInFlightControllers.delete(intentId);
      runningIntentIds.delete(intentId);
      settleExecution();
    }
  }

  function reconcileUnknownOutcome(intentId, { resolvedStatus, evidence = {} } = {}) {
    assertSafeId(intentId, 'intentId');
    if (resolvedStatus !== 'committed' && resolvedStatus !== 'not-applied') {
      throw new Error('resolvedStatus must be "committed" or "not-applied"');
    }
    const safeEvidence = JSON.parse(serializeWritePayload(evidence));
    const nowIso = currentIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      const persisted = readPersistedIncarnation();
      assertHandleCurrent(persisted, handleIncarnation);
      const row = db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId);
      if (!row) throw new Error(`Unknown write intent: ${intentId}`);
      if (row.status === resolvedStatus) {
        // Idempotent replay after a lost reconciliation reply returns the settled intent safely!
        db.exec('COMMIT');
        return formatIntent(row);
      }
      if (row.status !== 'outcome-unknown') {
        throw new Error(`Intent "${intentId}" is in status "${row.status}", not "outcome-unknown"`);
      }
      db.prepare(`
        UPDATE write_intents SET status = ?, provider_receipt_json = ?, updated_at = ? WHERE intent_id = ?
      `).run(resolvedStatus, JSON.stringify({ reconciled: true, evidence: safeEvidence }), nowIso, intentId);
      const updated = db.prepare('SELECT * FROM write_intents WHERE intent_id = ?').get(intentId);
      db.exec('COMMIT');
      return formatIntent(updated);
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function listIntents({ status = null } = {}) {
    const rows = status
      ? db.prepare('SELECT * FROM write_intents WHERE status = ? ORDER BY created_at ASC').all(String(status))
      : db.prepare('SELECT * FROM write_intents ORDER BY created_at ASC').all();
    return rows.map(formatIntent);
  }

  let brokerClosed = false;
  let dbClosed = false;
  let shutdownPromise;

  function shutdown({ reason = 'broker-shutdown' } = {}) {
    if (!shutdownPromise) {
      brokerClosed = true;
      const settling = [...activeInFlightControllers.values()].map(entry => entry.settled);
      shutdownPromise = Promise.all(settling);
      abortInFlightExecutions(reason);
    }
    return shutdownPromise;
  }

  function close() {
    const finish = () => {
      if (!dbClosed) {
        dbClosed = true;
        db.close();
        releaseRestoreGuard();
      }
    };
    const settling = shutdown({ reason: 'broker-closed' });
    if (activeInFlightControllers.size === 0) finish();
    else return settling.then(finish);
  }

  return {
    get authorityIncarnation() { return readPersistedIncarnation(); },
    get handleIncarnation() { return handleIncarnation; },
    get executorId() { return safeExecutorId; },
    get migrationBackupPath() { return migrationBackupPath; },
    abortInFlightExecutions,
    advanceIncarnation,
    issueGrant,
    revokeGrant,
    hasUnsettledWriteAuthority,
    recoverAbandonedIntents,
    recoverStoppedExecutors,
    submitExternalWrite,
    reconcileUnknownOutcome,
    listIntents,
    shutdown,
    close,
  };
}
