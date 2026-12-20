import { spawn, spawnSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { readVersionedState } from '../state-contract.mjs';
import { VAULT_SCHEMA_VERSION, assertValidVaultId, vaultRefusal } from './policy.mjs';

const PROVIDER_EXEC_TIMEOUT_MS = 15_000;
const MAX_PROVIDER_OUTPUT_BYTES = 1024 * 1024;
const MAX_CONCURRENT_PROVIDER_SPAWNS = 4;

/**
 * Resolves the `git` executable even inside Switchframe's minimal service environment where
 * Windows `Program Files\Git\cmd` or POSIX `/usr/local/bin` may not be in the inherited `PATH`.
 */
export function resolveGitExecutable({ platform = process.platform, env = process.env, existsFn = existsSync } = {}) {
  const pathRaw = env?.PATH || env?.Path || '';
  const sep = platform === 'win32' ? ';' : ':';
  const exeName = platform === 'win32' ? 'git.exe' : 'git';
  for (const dir of pathRaw.split(sep)) {
    const clean = dir.trim().replace(/^"|"$/gu, '');
    if (!clean) continue;
    const candidate = join(clean, exeName);
    if (existsFn(candidate)) return candidate;
  }
  const fallbacks = platform === 'win32'
    ? [
        join(env?.ProgramFiles || env?.PROGRAMFILES || 'C:\\Program Files', 'Git', 'cmd', 'git.exe'),
        join(env?.['ProgramFiles(x86)'] || env?.['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)', 'Git', 'cmd', 'git.exe'),
        join(env?.LOCALAPPDATA || join(homedir(), 'AppData', 'Local'), 'Programs', 'Git', 'cmd', 'git.exe'),
      ]
    : ['/usr/bin/git', '/usr/local/bin/git', '/opt/homebrew/bin/git'];
  for (const p of fallbacks) {
    if (existsFn(p)) return p;
  }
  return 'git';
}

let activeProviderSpawns = 0;
const spawnWaitQueue = [];

function acquireSpawnSlot() {
  if (activeProviderSpawns < MAX_CONCURRENT_PROVIDER_SPAWNS) {
    activeProviderSpawns++;
    return Promise.resolve();
  }
  return new Promise(resolveSlot => spawnWaitQueue.push(resolveSlot));
}

function releaseSpawnSlot() {
  const next = spawnWaitQueue.shift();
  if (next) next();
  else activeProviderSpawns = Math.max(0, activeProviderSpawns - 1);
}

export function defaultSwitchframeConfigPath({
  localAppData = process.env.LOCALAPPDATA,
  homeDir = homedir(),
  platform = process.platform,
} = {}) {
  if (platform === 'win32') {
    return join(localAppData || join(homeDir, 'AppData', 'Local'), '.aperture', 'switchframe', 'config.json');
  }
  const primary = join(homeDir, '.aperture', 'switchframe', 'config.json');
  if (existsSync(primary)) return primary;
  const legacy = join(homeDir, '.local', 'share', 'aperture', 'switchframe', 'config.json');
  return existsSync(legacy) ? legacy : primary;
}

export function buildProviderCleanEnv(extraEnv = {}) {
  const env = {};
  const allowKeys = [
    'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'SYSTEMDRIVE',
    'LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)',
    'TEMP', 'TMP', 'TMPDIR', 'HOME', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
    'AZURE_CONFIG_DIR', 'AZURE_EXTENSION_DIR', 'DBUS_SESSION_BUS_ADDRESS',
    'REQUESTS_CA_BUNDLE', 'SSL_CERT_FILE', 'LANG', 'LC_ALL',
  ];
  for (const k of allowKeys) {
    if (typeof process.env[k] === 'string' && process.env[k]) env[k] = process.env[k];
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GCM_INTERACTIVE = 'never';
  for (const [k, v] of Object.entries(extraEnv || {})) {
    if (v !== undefined && v !== null) env[k] = String(v);
  }
  return env;
}

function terminateProcessTree(child) {
  if (!child || !child.pid) return;
  if (process.platform === 'win32') {
    try {
      spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        windowsHide: true,
        timeout: 3000,
      });
    } catch {
      try { child.kill(); } catch {}
    }
    return;
  }
  try { process.kill(-child.pid, 'SIGTERM'); }
  catch { try { child.kill('SIGTERM'); } catch {} }
  const killTimer = setTimeout(() => {
    try { process.kill(-child.pid, 'SIGKILL'); }
    catch { try { child.kill('SIGKILL'); } catch {} }
  }, 500);
  killTimer.unref();
}

async function runProviderCommand(command, args, { input = null, timeoutMs = PROVIDER_EXEC_TIMEOUT_MS, env = null } = {}) {
  const cmdStr = String(command || '');
  const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(cmdStr);
  if (isWinCmd) {
    for (const a of args) {
      if (/[&|<>^%!"\r\n]/u.test(String(a))) {
        return { error: new Error('Rejected unsafe Windows batch argument'), status: 1, stdout: '', stderr: '' };
      }
    }
  }
  const spawnCmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : cmdStr;
  const spawnArgs = isWinCmd ? ['/d', '/s', '/c', cmdStr, ...args] : args;

  await acquireSpawnSlot();
  let slotReleased = false;
  const releaseOnce = () => {
    if (slotReleased) return;
    slotReleased = true;
    releaseSpawnSlot();
  };

  return await new Promise(resolveExec => {
    let settled = false;
    let timedOut = false;
    let stdinErr = null;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const outChunks = [];
    const errChunks = [];
    let hardTimeoutTimer = null;
    const finish = (res, { releaseNow = false } = {}) => {
      if (releaseNow) releaseOnce();
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (hardTimeoutTimer) clearTimeout(hardTimeoutTimer);
      resolveExec(res);
    };

    let child;
    try {
      child = spawn(spawnCmd, spawnArgs, {
        env: env || buildProviderCleanEnv(),
        windowsHide: true,
        detached: process.platform !== 'win32',
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      finish({ error: err, status: null, stdout: '', stderr: '' }, { releaseNow: true });
      return;
    }

    const timer = setTimeout(() => {
      timedOut = true;
      terminateProcessTree(child);
      // Respond to the caller promptly after bounded escalation, while holding the concurrency
      // slot until the child actually emits 'close' or 'error' so live helpers never exceed the bound!
      hardTimeoutTimer = setTimeout(() => {
        finish({
          error: Object.assign(new Error(`Provider timed out after ${timeoutMs} ms`), { code: 'ETIMEDOUT' }),
          status: null,
          stdout: '',
          stderr: 'timeout',
        });
      }, 2000);
      hardTimeoutTimer.unref();
    }, timeoutMs);
    timer.unref();

    child.stdin.on('error', err => { stdinErr = err; });
    child.stdout.on('data', chunk => {
      stdoutBytes += chunk.length;
      if (stdoutBytes <= MAX_PROVIDER_OUTPUT_BYTES) outChunks.push(chunk);
      else terminateProcessTree(child);
    });
    child.stderr.on('data', chunk => {
      stderrBytes += chunk.length;
      if (stderrBytes <= MAX_PROVIDER_OUTPUT_BYTES) errChunks.push(chunk);
    });
    child.once('error', err => finish({ error: err, status: null, stdout: '', stderr: '' }, { releaseNow: true }));
    child.once('close', code => {
      releaseOnce();
      if (timedOut) {
        finish({
          error: Object.assign(new Error(`Provider timed out after ${timeoutMs} ms`), { code: 'ETIMEDOUT' }),
          status: code,
          stdout: '',
          stderr: 'timeout',
        });
        return;
      }
      const stderrText = Buffer.concat(errChunks).toString('utf8');
      finish({
        error: code === 0 ? null : (stdinErr && code === null ? stdinErr : null),
        status: code,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: stdinErr ? `${stderrText}${stderrText ? '\n' : ''}stdin: ${stdinErr.code || stdinErr.message}` : stderrText,
      });
    });

    if (input !== null && input !== undefined) {
      try { child.stdin.write(String(input)); } catch (err) { stdinErr = err; }
    }
    try { child.stdin.end(); } catch {}
  });
}

function classifyProviderFailure(providerId, bindingId, stderr, fallbackHint) {
  const text = String(stderr || '');
  if (/locked|passphrase|keychain.*locked|unlock/iu.test(text)) {
    return vaultRefusal('locked', `Provider "${providerId}" is locked`, {
      provider: providerId,
      bindingId,
      hint: fallbackHint || `Unlock ${providerId} on the host workstation and retry`,
      retryable: true,
    });
  }
  if (/login|sign.?in|unauthenticated|expired|interaction|reauth|aadsts|401/iu.test(text)) {
    return vaultRefusal('sign_in_required', `Provider "${providerId}" requires interactive sign-in`, {
      provider: providerId,
      bindingId,
      hint: fallbackHint || `Sign in with ${providerId} on the host workstation and retry`,
      retryable: true,
    });
  }
  return vaultRefusal('provider_unavailable', `Provider "${providerId}" failed to issue credential`, {
    provider: providerId,
    bindingId,
    hint: fallbackHint || `Verify ${providerId} is installed and configured on the host`,
  });
}

function parseTokenPayload(rawText, { format = 'raw', jsonField = 'token', expiresField = 'expiresAt', accountField = 'account' } = {}) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return { ok: false, error: 'Empty credential output' };
  if (format === 'json') {
    let parsed;
    try { parsed = JSON.parse(trimmed); }
    catch { return { ok: false, error: 'Credential helper output is not valid JSON' }; }
    const token = parsed?.[jsonField] || parsed?.accessToken || parsed?.access_token || parsed?.token;
    if (typeof token !== 'string' || !token.trim()) {
      return { ok: false, error: `Missing token field "${jsonField}" in provider JSON` };
    }
    const expiresRaw = parsed?.[expiresField] || parsed?.expiresOn || parsed?.expires_on || null;
    let expiresAt = null;
    if (typeof expiresRaw === 'number' && Number.isFinite(expiresRaw)) {
      expiresAt = new Date(expiresRaw > 1e12 ? expiresRaw : expiresRaw * 1000).toISOString();
    } else if (typeof expiresRaw === 'string' && expiresRaw.trim()) {
      const ts = Date.parse(expiresRaw);
      if (Number.isFinite(ts)) expiresAt = new Date(ts).toISOString();
    }
    const account = typeof parsed?.[accountField] === 'string' ? parsed[accountField].trim() : null;
    const scheme = typeof parsed?.scheme === 'string' ? parsed.scheme.trim() : null;
    return { ok: true, token: token.trim(), expiresAt, account, scheme };
  }
  return { ok: true, token: trimmed.split(/\r?\n/u)[0].trim(), expiresAt: null, account: null, scheme: null };
}

/**
 * Opportunistically discovers companion suite Vault provider overlays (`vault-providers.json` or
 * `suite/vault-providers.json`) from Switchframe-managed suites installed alongside aperture-harness.
 */
export function discoverSwitchframeVaultProviders({ switchframeConfigPath = null } = {}) {
  const sfCfgPath = switchframeConfigPath || defaultSwitchframeConfigPath();
  if (!existsSync(sfCfgPath)) return {};
  let sfCfg;
  try { sfCfg = JSON.parse(readFileSync(sfCfgPath, 'utf8').replace(/^\uFEFF/u, '')); }
  catch { return {}; }

  const suites = Array.isArray(sfCfg.suites)
    ? sfCfg.suites
    : (sfCfg.suites && typeof sfCfg.suites === 'object' ? Object.entries(sfCfg.suites).map(([id, s]) => ({ suiteId: id, ...s })) : []);

  const discovered = {};
  for (const s of suites) {
    const suiteId = s.suiteId || s.id;
    if (!suiteId) continue;
    const suiteRoot = s.rootDir || s.installRoot || (process.platform === 'win32'
      ? join(process.env.LOCALAPPDATA || homedir(), suiteId)
      : join(homedir(), '.local', 'share', suiteId));
    const curPath = join(suiteRoot, 'current.json');
    if (!existsSync(curPath)) continue;
    let cur;
    try { cur = JSON.parse(readFileSync(curPath, 'utf8').replace(/^\uFEFF/u, '')); }
    catch { continue; }
    const slotDir = cur.slotDir
      || (cur.slotId ? join(suiteRoot, cur.slotLayout || 'v', cur.slotId) : null)
      || (cur.slot ? join(suiteRoot, 'slots', cur.slot) : null);
    if (!slotDir) continue;
    const manifestPath = [
      join(slotDir, 'vault-providers.json'),
      join(slotDir, 'suite', 'vault-providers.json'),
    ].find(p => existsSync(p));
    if (!manifestPath) continue;
    try {
      const parsed = readVersionedState(manifestPath, { supportedVersion: VAULT_SCHEMA_VERSION, label: manifestPath });
      const entries = parsed?.providers && typeof parsed.providers === 'object' ? parsed.providers : {};
      for (const [provId, spec] of Object.entries(entries)) {
        if (!spec || typeof spec !== 'object') continue;
        const safeId = assertValidVaultId(provId, 'provider id');
        let command = typeof spec.command === 'string' && spec.command.trim() ? spec.command.trim() : null;
        if (!command && typeof spec.binCommand === 'string' && spec.binCommand.trim()) {
          const ext = process.platform === 'win32' ? '.cmd' : '';
          command = join(suiteRoot, 'bin', `${spec.binCommand.trim()}${ext}`);
        }
        if (!command) continue;
        discovered[safeId] = {
          id: safeId,
          command,
          prefixArgs: Array.isArray(spec.prefixArgs) ? spec.prefixArgs.map(String) : [],
          description: typeof spec.description === 'string' ? spec.description : `External Vault provider (${suiteId})`,
          sourceSuite: suiteId,
          sourceSlot: slotDir,
        };
      }
    } catch { /* Skip malformed or incompatible suite manifest without breaking other suites. */ }
  }
  return discovered;
}

export function loadExternalVaultProviderConfigWithDiagnostics(configPath = null, { switchframeConfigPath = null, homeDir = homedir() } = {}) {
  const fromSuites = discoverSwitchframeVaultProviders({ switchframeConfigPath });
  const localPath = configPath || join(homeDir, '.aperture', 'vault-providers.json');
  const overlayErrors = [];
  if (!existsSync(localPath)) return { providers: fromSuites, overlayErrors };
  let parsed;
  try {
    parsed = readVersionedState(localPath, { supportedVersion: VAULT_SCHEMA_VERSION, label: localPath });
  } catch (err) {
    overlayErrors.push({ path: localPath, error: err.message });
    return { providers: fromSuites, overlayErrors };
  }
  const entries = parsed?.providers && typeof parsed.providers === 'object' ? parsed.providers : {};
  const merged = { ...fromSuites };
  for (const [provId, spec] of Object.entries(entries)) {
    if (!spec || typeof spec !== 'object' || typeof spec.command !== 'string' || !spec.command.trim()) continue;
    try {
      const safeId = assertValidVaultId(provId, 'provider id');
      merged[safeId] = {
        id: safeId,
        command: spec.command.trim(),
        prefixArgs: Array.isArray(spec.prefixArgs) ? spec.prefixArgs.map(String) : [],
        description: typeof spec.description === 'string' ? spec.description : 'User-configured external Vault provider',
        sourceSuite: 'local-config',
      };
    } catch (err) {
      overlayErrors.push({ path: localPath, provider: provId, error: err.message });
    }
  }
  return { providers: merged, overlayErrors };
}

export function loadExternalVaultProviderConfig(configPath = null, opts = {}) {
  return loadExternalVaultProviderConfigWithDiagnostics(configPath, opts).providers;
}

export function createExternalVaultProviderAdapter(spec, { execFn = runProviderCommand } = {}) {
  return {
    id: spec.id,
    kind: 'external',
    sourceSuite: spec.sourceSuite || 'external',
    description: spec.description || `External provider ${spec.id}`,
    async status() {
      const payload = JSON.stringify({ schemaVersion: VAULT_SCHEMA_VERSION, action: 'status', provider: spec.id });
      const res = await execFn(spec.command, [...(spec.prefixArgs || []), 'status'], { input: payload });
      if (res.error) {
        return { state: 'unavailable', detail: `External provider binary not reachable: ${res.error.code || res.error.message}` };
      }
      if (res.status !== 0) {
        return { state: 'unavailable', detail: `External provider exited with status ${res.status}` };
      }
      try {
        const parsed = JSON.parse(String(res.stdout || '').trim());
        return {
          state: typeof parsed.state === 'string' ? parsed.state : (parsed.ok ? 'ready' : 'unavailable'),
          detail: typeof parsed.detail === 'string' ? parsed.detail : 'ok',
          ...(parsed.hint ? { hint: String(parsed.hint) } : {}),
        };
      } catch {
        return { state: 'unavailable', detail: 'External provider returned invalid JSON status' };
      }
    },
    async getToken(ctx) {
      const payload = JSON.stringify({
        schemaVersion: VAULT_SCHEMA_VERSION,
        action: 'token',
        provider: spec.id,
        bindingId: ctx.binding.id,
        targetUrl: ctx.targetUrl,
        host: ctx.normalizedHost,
        audience: ctx.audience,
        scopes: ctx.scopes,
        account: ctx.account,
        maxTtlSec: ctx.binding.maxTtlSec,
        params: ctx.binding.params || {},
      });
      const res = await execFn(spec.command, [...(spec.prefixArgs || []), 'token'], { input: payload });
      if (res.error) {
        return vaultRefusal('provider_unavailable', `External provider "${spec.id}" could not launch (${res.error.code || res.error.message})`, {
          provider: spec.id,
          bindingId: ctx.binding.id,
          hint: `Ensure the suite providing "${spec.id}" is installed and healthy`,
        });
      }
      let parsed = null;
      try { parsed = JSON.parse(String(res.stdout || '').trim()); } catch {}
      if (parsed && parsed.ok === false) {
        return vaultRefusal(parsed.code || 'provider_unavailable', parsed.error || `Provider "${spec.id}" refused request`, {
          provider: spec.id,
          bindingId: ctx.binding.id,
          hint: parsed.hint || null,
          retryable: Boolean(parsed.retryable),
        });
      }
      if (res.status !== 0 || !parsed?.ok || typeof parsed.token !== 'string' || !parsed.token.trim()) {
        return classifyProviderFailure(spec.id, ctx.binding.id, res.stderr, parsed?.hint || null);
      }
      return {
        ok: true,
        token: parsed.token.trim(),
        expiresAt: typeof parsed.expiresAt === 'string' ? parsed.expiresAt : null,
        ttlSec: Number.isSafeInteger(parsed.ttlSec) ? parsed.ttlSec : null,
        reusable: Boolean(parsed.reusable) || (!parsed.expiresAt && !Number.isSafeInteger(parsed.ttlSec)),
        account: typeof parsed.account === 'string' ? parsed.account.trim() : null,
        scheme: typeof parsed.scheme === 'string' ? parsed.scheme.trim() : null,
      };
    },
  };
}

export function createBuiltinVaultProviders({ execFn = runProviderCommand } = {}) {
  return {
    'token-file': {
      id: 'token-file',
      kind: 'builtin',
      description: 'Reads a local protected short-lived token file (raw or JSON) on demand',
      async status() {
        return { state: 'ready', detail: 'Built-in token-file provider active' };
      },
      async getToken(ctx) {
        const filePath = typeof ctx.binding.params?.path === 'string' ? ctx.binding.params.path.trim() : '';
        if (!filePath) {
          return vaultRefusal('provider_unavailable', `Binding "${ctx.binding.id}" is missing params.path`, {
            provider: 'token-file',
            bindingId: ctx.binding.id,
            hint: 'Configure --param path=<token-file>',
          });
        }
        const abs = resolve(filePath);
        if (!existsSync(abs)) {
          return vaultRefusal('sign_in_required', `Token file not found: ${abs}`, {
            provider: 'token-file',
            bindingId: ctx.binding.id,
            hint: 'Refresh or generate the local token file and retry',
            retryable: true,
          });
        }
        const st = lstatSync(abs);
        if (st.isSymbolicLink() || !st.isFile()) {
          return vaultRefusal('policy_denied', `Refusing non-regular or symlink token file: ${abs}`, {
            provider: 'token-file',
            bindingId: ctx.binding.id,
          });
        }
        if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
          return vaultRefusal('policy_denied', `Token file ${abs} has overly permissive POSIX mode; require 0600`, {
            provider: 'token-file',
            bindingId: ctx.binding.id,
            hint: `Run chmod 600 ${abs}`,
          });
        }
        const parsed = parseTokenPayload(readFileSync(abs, 'utf8'), {
          format: ctx.binding.params?.format === 'json' ? 'json' : 'raw',
          jsonField: ctx.binding.params?.jsonField || 'token',
          expiresField: ctx.binding.params?.expiresField || 'expiresAt',
          accountField: ctx.binding.params?.accountField || 'account',
        });
        if (!parsed.ok) {
          return vaultRefusal('provider_unavailable', parsed.error, {
            provider: 'token-file',
            bindingId: ctx.binding.id,
          });
        }
        if (parsed.expiresAt && Date.parse(parsed.expiresAt) <= Date.now()) {
          return vaultRefusal('sign_in_required', `Token in ${abs} is expired`, {
            provider: 'token-file',
            bindingId: ctx.binding.id,
            hint: 'Refresh the token file and retry',
            retryable: true,
          });
        }
        return { ...parsed, reusable: !parsed.expiresAt };
      },
    },

    command: {
      id: 'command',
      kind: 'builtin',
      description: 'Invokes an explicitly configured host credential helper command on demand',
      async status() {
        return { state: 'ready', detail: 'Built-in command credential helper provider active' };
      },
      async getToken(ctx) {
        const cmd = typeof ctx.binding.params?.command === 'string' ? ctx.binding.params.command.trim() : '';
        if (!cmd) {
          return vaultRefusal('provider_unavailable', `Binding "${ctx.binding.id}" is missing params.command`, {
            provider: 'command',
            bindingId: ctx.binding.id,
          });
        }
        const args = Array.isArray(ctx.binding.params?.args) ? ctx.binding.params.args.map(String) : [];
        const res = await execFn(cmd, args);
        if (res.error) {
          return vaultRefusal('provider_unavailable', `Credential helper "${cmd}" failed to launch (${res.error.code || res.error.message})`, {
            provider: 'command',
            bindingId: ctx.binding.id,
          });
        }
        if (res.status !== 0) {
          return classifyProviderFailure('command', ctx.binding.id, res.stderr, ctx.binding.params?.signInHint || null);
        }
        const parsed = parseTokenPayload(res.stdout, {
          format: ctx.binding.params?.format === 'json' ? 'json' : 'raw',
          jsonField: ctx.binding.params?.jsonField || 'token',
          expiresField: ctx.binding.params?.expiresField || 'expiresAt',
          accountField: ctx.binding.params?.accountField || 'account',
        });
        if (!parsed.ok) {
          return vaultRefusal('provider_unavailable', parsed.error, { provider: 'command', bindingId: ctx.binding.id });
        }
        return { ...parsed, reusable: !parsed.expiresAt };
      },
    },

    gcm: {
      id: 'gcm',
      kind: 'builtin',
      description: 'Bridges Git Credential Manager (`git credential fill`) for exact bound HTTPS hosts',
      async status() {
        const gitExe = resolveGitExecutable();
        const probe = await execFn(gitExe, ['--version'], { timeoutMs: 3000 });
        return probe.status === 0
          ? { state: 'ready', detail: 'git credential helper available' }
          : { state: 'unavailable', detail: 'git CLI not found on host PATH' };
      },
      async getToken(ctx) {
        const host = ctx.normalizedHost || ctx.binding.params?.host;
        if (!host) {
          return vaultRefusal('invalid_request', 'GCM provider requires a bound targetUrl or params.host', {
            provider: 'gcm',
            bindingId: ctx.binding.id,
          });
        }
        const gitExe = resolveGitExecutable();
        const lines = [`protocol=https`, `host=${host}`];
        if (ctx.account) lines.push(`username=${ctx.account}`);
        const res = await execFn(gitExe, ['credential', 'fill'], { input: `${lines.join('\n')}\n\n` });
        if (res.error || res.status !== 0) {
          return classifyProviderFailure(
            'gcm',
            ctx.binding.id,
            res.stderr,
            `Sign in to https://${host} via Git Credential Manager and retry`,
          );
        }
        const kv = {};
        for (const line of String(res.stdout || '').split(/\r?\n/u)) {
          const idx = line.indexOf('=');
          if (idx > 0) kv[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
        if (!kv.password) {
          return vaultRefusal('sign_in_required', `No cached Git credential found for ${host}`, {
            provider: 'gcm',
            bindingId: ctx.binding.id,
            hint: `Authenticate with Git Credential Manager for https://${host} and retry`,
            retryable: true,
          });
        }
        let expiresAt = null;
        if (kv.password_expiry_utc && /^\d+$/u.test(kv.password_expiry_utc)) {
          expiresAt = new Date(Number(kv.password_expiry_utc) * 1000).toISOString();
        }
        const reusable = !expiresAt;
        if (ctx.binding.scheme === 'Basic') {
          const basic = Buffer.from(`${kv.username || 'x-access-token'}:${kv.password}`, 'utf8').toString('base64');
          return { ok: true, token: basic, scheme: 'Basic', account: kv.username || null, expiresAt, reusable };
        }
        return { ok: true, token: kv.password, account: kv.username || null, expiresAt, reusable };
      },
    },

    keychain: {
      id: 'keychain',
      kind: 'builtin',
      description: 'Reads per-user OS keychain entries (macOS Keychain, Linux Secret Service, Windows Credential Manager)',
      async status() {
        if (process.platform === 'darwin') {
          const r = await execFn('security', ['help'], { timeoutMs: 3000 });
          return r.error ? { state: 'unavailable', detail: 'macOS security CLI unavailable' } : { state: 'ready', detail: 'macOS Keychain available' };
        }
        if (process.platform === 'linux') {
          const r = await execFn('secret-tool', ['--version'], { timeoutMs: 3000 });
          return r.error ? { state: 'unavailable', detail: 'secret-tool (libsecret) not installed' } : { state: 'ready', detail: 'Linux Secret Service available' };
        }
        return { state: 'ready', detail: 'Windows user credential store available' };
      },
      async getToken(ctx) {
        const service = typeof ctx.binding.params?.service === 'string' ? ctx.binding.params.service.trim() : '';
        const account = ctx.account || (typeof ctx.binding.params?.account === 'string' ? ctx.binding.params.account.trim() : '');
        if (!service) {
          return vaultRefusal('provider_unavailable', `Keychain binding "${ctx.binding.id}" requires params.service`, {
            provider: 'keychain',
            bindingId: ctx.binding.id,
          });
        }
        if (process.platform === 'darwin') {
          const args = ['find-generic-password', '-s', service, '-w'];
          if (account) args.push('-a', account);
          const r = await execFn('security', args);
          if (r.error || r.status !== 0) return classifyProviderFailure('keychain', ctx.binding.id, r.stderr, 'Unlock macOS Keychain and verify the entry exists');
          const parsed = parseTokenPayload(r.stdout);
          return parsed.ok ? { ...parsed, account: account || null, reusable: true } : parsed;
        }
        if (process.platform === 'linux') {
          const args = ['lookup', 'service', service];
          if (account) args.push('account', account);
          const r = await execFn('secret-tool', args);
          if (r.error || r.status !== 0) return classifyProviderFailure('keychain', ctx.binding.id, r.stderr, 'Unlock the desktop keyring and verify the secret-tool entry exists');
          const parsed = parseTokenPayload(r.stdout);
          return parsed.ok ? { ...parsed, account: account || null, reusable: true } : parsed;
        }
        return vaultRefusal('provider_unavailable', 'Windows Credential Manager lookup requires an external or command credential helper on this host', {
          provider: 'keychain',
          bindingId: ctx.binding.id,
          hint: 'Use the `gcm`, `token-file`, `command`, or a consuming-harness Vault provider',
        });
      },
    },

    keepassxc: {
      id: 'keepassxc',
      kind: 'builtin',
      description: 'Reads entries on demand from a local KeePassXC database via keepassxc-cli',
      async status() {
        const r = await execFn('keepassxc-cli', ['--version'], { timeoutMs: 3000 });
        return !r.error && r.status === 0
          ? { state: 'ready', detail: 'keepassxc-cli available' }
          : { state: 'unavailable', detail: 'keepassxc-cli not found on PATH' };
      },
      async getToken(ctx) {
        const db = typeof ctx.binding.params?.database === 'string' ? ctx.binding.params.database.trim() : '';
        const entry = typeof ctx.binding.params?.entry === 'string' ? ctx.binding.params.entry.trim() : '';
        const keyFile = typeof ctx.binding.params?.keyFile === 'string' ? ctx.binding.params.keyFile.trim() : '';
        const attr = typeof ctx.binding.params?.attribute === 'string' ? ctx.binding.params.attribute.trim() : 'Password';
        if (!db || !entry) {
          return vaultRefusal('provider_unavailable', `KeePassXC binding "${ctx.binding.id}" requires params.database and params.entry`, {
            provider: 'keepassxc',
            bindingId: ctx.binding.id,
          });
        }
        if (!keyFile) {
          return vaultRefusal('locked', `KeePassXC database "${db}" requires unlock or a keyFile for non-interactive lookup`, {
            provider: 'keepassxc',
            bindingId: ctx.binding.id,
            hint: 'Unlock KeePassXC or configure params.keyFile on the binding',
            retryable: true,
          });
        }
        const r = await execFn('keepassxc-cli', ['show', '--no-password', '-k', keyFile, '-s', '-a', attr, db, entry]);
        if (r.error || r.status !== 0) {
          return classifyProviderFailure('keepassxc', ctx.binding.id, r.stderr, `Unlock KeePassXC database ${db} and retry`);
        }
        const parsed = parseTokenPayload(r.stdout);
        return parsed.ok ? { ...parsed, reusable: true } : parsed;
      },
    },
  };
}

export function buildVaultProviderRegistryWithDiagnostics({
  externalConfigPath = null,
  switchframeConfigPath = null,
  homeDir = homedir(),
  extraProviders = null,
  execFn = runProviderCommand,
} = {}) {
  const registry = { ...createBuiltinVaultProviders({ execFn }) };
  const { providers: externalSpecs, overlayErrors } = loadExternalVaultProviderConfigWithDiagnostics(
    externalConfigPath,
    { switchframeConfigPath, homeDir },
  );
  for (const [id, spec] of Object.entries(externalSpecs)) {
    registry[id] = createExternalVaultProviderAdapter(spec, { execFn });
  }
  if (extraProviders && typeof extraProviders === 'object') {
    for (const [id, prov] of Object.entries(extraProviders)) {
      registry[id] = prov;
    }
  }
  return { providers: registry, overlayErrors };
}

export function buildVaultProviderRegistry(opts = {}) {
  return buildVaultProviderRegistryWithDiagnostics(opts).providers;
}
