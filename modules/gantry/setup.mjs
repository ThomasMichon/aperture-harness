import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync,
  realpathSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { homedir, hostname, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { readVersionedState } from '../state-contract.mjs';
import {
  BOOTSTRAP_HELPER_CJS, assertBootstrapScriptSafe, assertObjectHasNoLiteralSecrets,
  readBootstrapScriptsStatus,
} from './bootstrap.mjs';
import {
  assertValidMachineId, defaultConnectorConfigPath, resolveSyncRoot, sha256Hex,
} from './maintenance.mjs';

// Unified Interactive Machine Setup (`aperture gantry setup` & cold GitHub README entrypoint).
//
// Converges every machine onboarding pathway to the exact same final desired state:
//   Pathway A: Trusted sync-root bootstrap script detected -> shows manifest verification summary
//              and runs it upon explicit operator approval, then checks/runs `aperture maintain`.
//   Pathway B: Switchframe and requested suites are already configured -> reconciles latest
//              releases, verifies SSH keypair/receipt/Supervisor, and checks/runs `aperture maintain`.
//   Pathway C: Cold interactive setup -> prompts for minimal required details (machine ID, target
//              knowledge/loadout repo, extra suites, sync root, optional Gateway connector), shows
//              a Final Confirmation Summary, runs the exact same schema-checked atomic helper as the
//              sync-root bootstrap script, starts Supervisor, and checks/runs `aperture maintain`.

export const DEFAULT_SWITCHFRAME_REPO = 'https://github.com/ThomasMichon/aperture-switchframe';
export const DEFAULT_APERTURE_SUITE_SPEC = 'aperture-harness=https://github.com/ThomasMichon/aperture-harness';

const SAFE_SUITE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const SAFE_BRANCH_RE = /^[A-Za-z0-9._/-]{1,128}$/u;
const SAFE_NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const OPAQUE_HOSTNAME_RE = /^cpc-[a-z0-9]+/iu;
const SECRET_QUERY_KEY_RE = /^(?:.*(?:token|secret|password|passwd|pwd|apikey|api_key|auth|sig|signature|credential|sas).*|key)$/iu;

export function defaultSwitchframeRoot({
  platform = process.platform,
  env = process.env,
  homeDir = homedir(),
} = {}) {
  const base = platform === 'win32'
    ? (env.LOCALAPPDATA || join(homeDir, 'AppData', 'Local'))
    : (env.HOME || homeDir);
  return join(resolve(base), '.aperture', 'switchframe');
}

export function defaultSuiteRootBase({
  platform = process.platform,
  env = process.env,
  homeDir = homedir(),
} = {}) {
  return platform === 'win32'
    ? resolve(env.LOCALAPPDATA || join(homeDir, 'AppData', 'Local'))
    : join(resolve(homeDir), '.local', 'share');
}

export function suggestMachineId(osHostname = hostname()) {
  const raw = String(osHostname || '').trim();
  const isOpaqueHostname = OPAQUE_HOSTNAME_RE.test(raw);
  const sanitized = raw
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/gu, '-')
    .replace(/^[^a-z0-9]+/u, '')
    .replace(/-+$/u, '')
    .slice(0, 64);
  let suggested = 'workstation-1';
  if (sanitized) {
    try { suggested = assertValidMachineId(sanitized); } catch { /* keep default */ }
  }
  return { suggested, isOpaqueHostname, rawHostname: raw };
}

function validateSafeRepoRef(raw) {
  if (typeof raw !== 'string' || !raw.trim()) throw new Error('Repository URL must be a non-empty string');
  const trimmed = raw.trim();
  if (/[\r\n\0]/u.test(trimmed)) throw new Error('Repository URL contains illegal control characters');
  if (trimmed.includes('://')) {
    let parsed;
    try { parsed = new URL(trimmed); } catch { throw new Error(`Invalid repository URL: "${trimmed}"`); }
    if (!['https:', 'http:', 'file:'].includes(parsed.protocol)) {
      throw new Error(`Unsupported repository URL protocol "${parsed.protocol}"`);
    }
    if (parsed.username || parsed.password) {
      throw new Error(`Refusing repository URL with embedded credentials: "${parsed.origin}"`);
    }
    for (const [k, v] of parsed.searchParams.entries()) {
      if (v && SECRET_QUERY_KEY_RE.test(k)) {
        throw new Error(`Refusing repository URL with secret-bearing query parameter "${k}"`);
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      const hp = new URLSearchParams(parsed.hash.slice(1));
      for (const [k, v] of hp.entries()) {
        if (v && SECRET_QUERY_KEY_RE.test(k)) {
          throw new Error(`Refusing repository URL with secret-bearing fragment parameter "${k}"`);
        }
      }
    }
    return trimmed;
  }
  return resolve(trimmed);
}

export function parseSetupSuiteSpec(entry) {
  if (typeof entry !== 'string' || !entry.trim()) {
    throw new Error('Suite entry must be <repoUrl> or <suiteId>=<repoUrl>[@<branch>]');
  }
  const trimmed = entry.trim();
  let explicitId = null;
  let repoPart = trimmed;
  const eqIdx = trimmed.indexOf('=');
  if (eqIdx > 0 && !trimmed.slice(0, eqIdx).includes('://')) {
    explicitId = trimmed.slice(0, eqIdx).trim().toLowerCase();
    repoPart = trimmed.slice(eqIdx + 1).trim();
  }
  let branch = 'main';
  const schemeIdx = repoPart.indexOf('://');
  if (schemeIdx !== -1) {
    const pathStart = repoPart.indexOf('/', schemeIdx + 3);
    const atIdx = pathStart !== -1 ? repoPart.indexOf('@', pathStart + 1) : -1;
    if (atIdx !== -1 && atIdx < repoPart.length - 1) {
      branch = repoPart.slice(atIdx + 1).trim();
      repoPart = repoPart.slice(0, atIdx).trim();
    }
  } else if (!existsSync(repoPart)) {
    const atIdx = repoPart.lastIndexOf('@');
    if (atIdx > 0 && atIdx < repoPart.length - 1 && !repoPart.slice(atIdx + 1).includes(':') && !repoPart.slice(atIdx + 1).includes('\\')) {
      branch = repoPart.slice(atIdx + 1).trim();
      repoPart = repoPart.slice(0, atIdx).trim();
    }
  }
  if (!SAFE_BRANCH_RE.test(branch) || branch.includes('..') || branch.startsWith('-')) {
    throw new Error(`Invalid Git branch name: "${branch}"`);
  }
  const repo = validateSafeRepoRef(repoPart);
  let suiteId = explicitId;
  if (!suiteId) {
    const tail = repo.replace(/[/\\]+$/u, '').replace(/\.git$/iu, '').split(/[/\\]/u).pop() || '';
    suiteId = tail.toLowerCase().replace(/[^a-z0-9_-]+/gu, '-').replace(/^[^a-z0-9]+/u, '').replace(/-+$/u, '').slice(0, 64);
  }
  if (!suiteId || !SAFE_SUITE_ID_RE.test(suiteId)) {
    throw new Error(`Could not derive a valid suite ID from "${entry}"; pass <suiteId>=<repoUrl>`);
  }
  return { id: suiteId, repo, branch };
}

function readSwitchframeConfigSafe(sfCfgPath) {
  if (!existsSync(sfCfgPath)) return { present: false, config: null, error: null };
  try {
    const raw = readFileSync(sfCfgPath, 'utf8').replace(/^\uFEFF/u, '');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { present: true, config: null, error: `Invalid JSON object in ${sfCfgPath}` };
    }
    if (parsed.format !== undefined && (!Number.isSafeInteger(parsed.format) || parsed.format < 1 || parsed.format > 1)) {
      return { present: true, config: null, error: `Unsupported Switchframe config format ${parsed.format}` };
    }
    if (parsed.schemaVersion !== undefined && (!Number.isSafeInteger(parsed.schemaVersion) || parsed.schemaVersion < 1 || parsed.schemaVersion > 1)) {
      return { present: true, config: null, error: `Unsupported Switchframe config schemaVersion ${parsed.schemaVersion}` };
    }
    return { present: true, config: parsed, error: null };
  } catch (err) {
    return { present: true, config: null, error: err.message };
  }
}

export function inspectMachineSetupState({
  platform = process.platform,
  env = process.env,
  homeDir = homedir(),
  switchframeRoot = null,
  connectorConfigPath = null,
  syncRootExplicit = null,
  requestedSuiteIds = ['aperture-harness'],
} = {}) {
  const sfRoot = switchframeRoot ? resolve(switchframeRoot) : defaultSwitchframeRoot({ platform, env, homeDir });
  const dispatchPath = join(sfRoot, 'bin', 'dispatch.mjs');
  const sfCfgPath = join(sfRoot, 'config.json');
  const switchframeInstalled = existsSync(dispatchPath) && existsSync(sfCfgPath);

  const sfRead = readSwitchframeConfigSafe(sfCfgPath);
  const connPath = connectorConfigPath
    ? resolve(connectorConfigPath)
    : defaultConnectorConfigPath({ localAppData: env.LOCALAPPDATA, homeDir, platform });

  let existingConnector = null;
  let connectorError = null;
  if (existsSync(connPath)) {
    try {
      existingConnector = readVersionedState(connPath, { label: 'gateway-connector.json' });
    } catch (err) {
      connectorError = err.message;
    }
  }

  let existingMachineId = null;
  if (typeof existingConnector?.machineId === 'string') {
    try { existingMachineId = assertValidMachineId(existingConnector.machineId); } catch {}
  }
  if (!existingMachineId && typeof sfRead.config?.loadout?.machineId === 'string') {
    try { existingMachineId = assertValidMachineId(sfRead.config.loadout.machineId); } catch {}
  }
  const maintCfgPath = join(homeDir, '.aperture', 'maintenance.json');
  if (!existingMachineId && existsSync(maintCfgPath)) {
    try {
      const mCfg = readVersionedState(maintCfgPath, { label: 'maintenance.json' });
      if (typeof mCfg.machineId === 'string') existingMachineId = assertValidMachineId(mCfg.machineId);
    } catch {}
  }

  const installedSuites = sfRead.config?.suites && typeof sfRead.config.suites === 'object'
    ? Object.keys(sfRead.config.suites).sort()
    : [];
  const installedSet = new Set(installedSuites);
  const missingRequestedSuites = requestedSuiteIds.filter(id => !installedSet.has(id));

  const syncRoot = resolveSyncRoot({
    explicitRoot: syncRootExplicit,
    env,
    homeDir,
    platform,
  });

  const scriptFileName = platform === 'win32' ? 'bootstrap-windows.ps1' : 'bootstrap-posix.sh';
  let syncBootstrapScript = {
    found: false,
    scriptPath: null,
    fileName: scriptFileName,
    inSync: false,
    manifestStatus: null,
    specSummary: null,
  };
  if (syncRoot) {
    const candidate = join(syncRoot, 'scripts', scriptFileName);
    const st = lstatSync(candidate, { throwIfNoEntry: false });
    if (st && st.isFile() && !st.isSymbolicLink()) {
      let manifestStatus = null;
      try { manifestStatus = readBootstrapScriptsStatus(syncRoot); } catch {}
      const fileEntry = manifestStatus?.files?.[scriptFileName] || null;
      let scriptBytes = null;
      let verifiedSha256 = null;
      try {
        scriptBytes = readFileSync(candidate);
        verifiedSha256 = sha256Hex(scriptBytes);
      } catch {}
      const inSync = Boolean(
        manifestStatus?.emitted
        && fileEntry?.exists
        && fileEntry?.matchesManifest
        && verifiedSha256
        && verifiedSha256 === fileEntry.expectedSha256,
      );
      syncBootstrapScript = {
        found: true,
        scriptPath: candidate,
        fileName: scriptFileName,
        inSync,
        verifiedSha256,
        scriptBytes,
        manifestStatus,
        specSummary: manifestStatus?.specSummary || null,
      };
    }
  }

  return {
    platform,
    switchframeRoot: sfRoot,
    dispatchPath,
    sfConfigPath: sfCfgPath,
    switchframeInstalled,
    existingSfConfig: sfRead.config,
    sfConfigError: sfRead.error,
    connectorConfigPath: connPath,
    existingConnector,
    connectorError,
    existingMachineId,
    installedSuites,
    missingRequestedSuites,
    alreadyConfigured: switchframeInstalled && !sfRead.error && missingRequestedSuites.length === 0,
    syncRoot,
    syncBootstrapScript,
  };
}

export function buildSetupSpec({
  suites = [DEFAULT_APERTURE_SUITE_SPEC],
  allowedSuites = [],
  knowledgeRepo = null,
  knowledgeBranch = 'main',
  knowledgeFile = 'config/aperture/loadout.json',
  loadoutSource = null,
  gateway = null,
  product = null,
  productRepo = DEFAULT_SWITCHFRAME_REPO,
  productBranch = 'main',
} = {}) {
  const normalizePolicyInput = (item, label) => {
    if (typeof item === 'string') {
      const parsed = parseSetupSuiteSpec(item);
      return { id: parsed.id, policy: { mode: 'git-main', repo: parsed.repo, branch: parsed.branch } };
    }
    if (item && typeof item === 'object' && typeof item.id === 'string') {
      const id = item.id.trim().toLowerCase();
      if (!SAFE_SUITE_ID_RE.test(id)) throw new Error(`Invalid ${label} ID: "${item.id}"`);
      if (item.policy && typeof item.policy === 'object') {
        const clean = { ...item.policy };
        if (typeof clean.repo === 'string') clean.repo = validateSafeRepoRef(clean.repo);
        return { id, policy: clean };
      }
      return {
        id,
        policy: {
          mode: item.mode || 'git-main',
          ...(item.repo ? { repo: validateSafeRepoRef(item.repo) } : {}),
          ...(item.branch ? { branch: item.branch } : { branch: 'main' }),
        },
      };
    }
    throw new Error(`Invalid ${label} entry`);
  };

  const register = (target, id, policy, label) => {
    if (Object.prototype.hasOwnProperty.call(target, id)) {
      const existing = target[id];
      if (JSON.stringify(existing) !== JSON.stringify(policy)) {
        throw new Error(`Conflicting ${label} binding for "${id}"`);
      }
      return;
    }
    target[id] = policy;
  };

  const suiteMap = {};
  for (const s of suites) {
    const { id, policy } = normalizePolicyInput(s, 'suite');
    register(suiteMap, id, policy, 'suite');
  }
  if (Object.keys(suiteMap).length === 0) {
    throw new Error('At least one suite must be enrolled');
  }

  const allowedMap = {};
  for (const s of allowedSuites) {
    const { id, policy } = normalizePolicyInput(s, 'allowed-suite');
    if (Object.prototype.hasOwnProperty.call(suiteMap, id)) {
      throw new Error(`Suite "${id}" cannot appear in both baseline suites and allowedSuites`);
    }
    register(allowedMap, id, policy, 'allowed-suite');
  }

  const cleanKnowledgeFile = String(knowledgeFile || 'config/aperture/loadout.json').trim().replaceAll('\\', '/');
  if (!cleanKnowledgeFile || cleanKnowledgeFile.startsWith('/') || cleanKnowledgeFile.includes('..')) {
    throw new Error(`Invalid knowledge loadout file path: "${knowledgeFile}"`);
  }
  const cleanKnowledgeRepo = typeof knowledgeRepo === 'string' && knowledgeRepo.trim()
    ? validateSafeRepoRef(knowledgeRepo.trim())
    : null;
  const effectiveLoadoutSource = cleanKnowledgeRepo
    ? {
        mode: 'git-main',
        repo: cleanKnowledgeRepo,
        branch: knowledgeBranch,
        file: cleanKnowledgeFile,
      }
    : (loadoutSource && typeof loadoutSource === 'object' && typeof loadoutSource.mode === 'string'
      ? { ...loadoutSource }
      : null);
  if (!effectiveLoadoutSource && Object.keys(allowedMap).length > 0) {
    throw new Error('allowedSuites requires a loadout source (knowledge repository or local/sync folder)');
  }
  if (cleanKnowledgeRepo && (!SAFE_BRANCH_RE.test(knowledgeBranch) || knowledgeBranch.includes('..') || knowledgeBranch.startsWith('-'))) {
    throw new Error(`Invalid knowledge branch: "${knowledgeBranch}"`);
  }

  let cleanGateway = null;
  if (gateway) {
    if (typeof gateway.namespace !== 'string' || !SAFE_NAMESPACE_RE.test(gateway.namespace)) {
      throw new Error(`Invalid Gateway namespace: "${gateway.namespace}"`);
    }
    if (Array.isArray(gateway.endpoints)) {
      for (const ep of gateway.endpoints) {
        if (typeof ep === 'string') {
          let u;
          try { u = new URL(ep); } catch { throw new Error(`Invalid Gateway endpoint URL: "${ep}"`); }
          if (!['wss:', 'ws:', 'https:', 'http:'].includes(u.protocol)) {
            throw new Error(`Unsupported Gateway endpoint protocol: "${u.protocol}"`);
          }
          if (u.username || u.password) throw new Error('Refusing Gateway endpoint URL with embedded credentials');
          for (const [k, v] of u.searchParams.entries()) {
            if (v && SECRET_QUERY_KEY_RE.test(k)) {
              throw new Error(`Refusing Gateway endpoint URL with secret-bearing query parameter "${k}"`);
            }
          }
          if (u.hash && u.hash.length > 1) {
            const hp = new URLSearchParams(u.hash.slice(1));
            for (const [k, v] of hp.entries()) {
              if (v && SECRET_QUERY_KEY_RE.test(k)) {
                throw new Error(`Refusing Gateway endpoint URL with secret-bearing fragment parameter "${k}"`);
              }
            }
          }
        }
      }
    }
    cleanGateway = {
      namespace: gateway.namespace,
      ...(gateway.carrier ? { carrier: gateway.carrier } : {}),
      ...(Array.isArray(gateway.endpoints) && gateway.endpoints.length > 0 ? { endpoints: gateway.endpoints } : {}),
      auth: gateway.auth?.preserveExisting
        ? { preserveExisting: true, ...(gateway.auth.scheme ? { scheme: gateway.auth.scheme } : {}) }
        : {
            scheme: gateway.auth?.scheme || 'bearer',
            tokenFileName: gateway.auth?.tokenFileName || `${gateway.namespace}-gateway.token`,
          },
      watchFiles: Array.isArray(gateway.watchFiles) ? gateway.watchFiles : [],
      ssh: {
        userPort: Number.isSafeInteger(gateway.ssh?.userPort) ? gateway.ssh.userPort : 2223,
        ...(gateway.ssh?.trustedAdminKeys ? { trustedAdminKeys: gateway.ssh.trustedAdminKeys } : {}),
      },
    };
  }

  let resolvedProduct;
  if (product && typeof product === 'object' && typeof product.mode === 'string') {
    resolvedProduct = {
      ...product,
      ...(typeof product.repo === 'string' ? { repo: validateSafeRepoRef(product.repo) } : {}),
    };
  } else {
    resolvedProduct = {
      mode: 'git-main',
      repo: validateSafeRepoRef(productRepo),
      branch: productBranch,
    };
  }

  const spec = {
    schemaVersion: 1,
    product: resolvedProduct,
    suites: suiteMap,
    ...(effectiveLoadoutSource ? {
      loadout: {
        source: effectiveLoadoutSource,
        allowedSuites: allowedMap,
      },
    } : {}),
    harnessOverlays: {},
    cadenceMinutes: 60,
    configPollMinutes: 30,
    taskName: 'Aperture-Switchframe-Supervisor',
    taskMode: 'supervisor',
    ...(cleanGateway ? { gateway: cleanGateway } : {}),
  };
  assertObjectHasNoLiteralSecrets(spec, 'setup spec');
  assertBootstrapScriptSafe(JSON.stringify(spec), 'setup spec');
  return spec;
}

export function formatSetupSummary({
  brandTitle = 'Aperture Harness',
  pathway = 'cold-interactive',
  machineId,
  switchframeRoot,
  syncRoot = null,
  spec = null,
  syncScript = null,
  willConfigureGateway = false,
  skipMaintain = false,
}) {
  const lines = [
    `${brandTitle} — Setup Confirmation Summary`,
    '==================================================',
    `  Pathway:          ${pathway}`,
    `  Machine ID:       ${machineId || '(auto-detected by sync script)'}`,
    `  Switchframe root: ${switchframeRoot}`,
  ];
  if (syncScript) {
    lines.push(`  Sync script:      ${syncScript.scriptPath}`);
    lines.push(`  Manifest check:   ${syncScript.inSync ? 'VERIFIED (SHA-256 matches bootstrap-manifest.json)' : 'UNVERIFIED / DRIFTED'}`);
    if (syncScript.specSummary?.suites?.length) {
      lines.push(`  Declared suites:  ${syncScript.specSummary.suites.join(', ')}`);
    }
    if (syncScript.specSummary?.loadoutRepo) {
      lines.push(`  Knowledge repo:   ${syncScript.specSummary.loadoutRepo}`);
    }
    if (syncScript.specSummary?.gatewayNamespace) {
      lines.push(`  Gateway ns:       ${syncScript.specSummary.gatewayNamespace}`);
    }
  }
  if (spec) {
    lines.push(`  Switchframe repo: ${spec.product.repo} (${spec.product.branch})`);
    lines.push('  Enrolled suites:');
    for (const [id, pol] of Object.entries(spec.suites || {})) {
      lines.push(`    - ${id}: ${pol.repo} (${pol.branch || 'main'})`);
    }
    if (spec.loadout?.source?.repo) {
      lines.push(`  Knowledge repo:   ${spec.loadout.source.repo} (${spec.loadout.source.branch}:${spec.loadout.source.file})`);
      const allowed = Object.entries(spec.loadout.allowedSuites || {});
      if (allowed.length > 0) {
        lines.push('  Allowed suites:');
        for (const [id, pol] of allowed) lines.push(`    - ${id}: ${pol.repo} (${pol.branch || 'main'})`);
      }
    } else {
      lines.push('  Knowledge repo:   (none)');
    }
    lines.push(`  Gateway connector:${willConfigureGateway && spec.gateway ? ` namespace "${spec.gateway.namespace}"` : ' (preserve existing / skip)'}`);
  }
  lines.push(`  Sync root:        ${syncRoot || '(none)'}`);
  lines.push(`  Post-setup step:  ${skipMaintain ? 'skip aperture maintain (--skip-maintain)' : 'check & offer aperture maintain (single elevation prompt)'}`);
  lines.push('==================================================');
  return lines.join('\n');
}

function defaultExec(command, args, opts = {}) {
  return spawnSync(command, args, {
    encoding: 'utf8',
    shell: false,
    windowsHide: opts.stdio === 'inherit' ? false : true,
    ...opts,
  });
}

function findSshKeygen({ platform = process.platform, env = process.env, execFn = defaultExec } = {}) {
  if (platform === 'win32') {
    const sys = join(env.SystemRoot || env.WINDIR || 'C:\\Windows', 'System32', 'OpenSSH', 'ssh-keygen.exe');
    if (existsSync(sys)) return sys;
    const where = execFn('where.exe', ['ssh-keygen'], { stdio: 'pipe' });
    if (where.status === 0 && where.stdout) {
      const first = where.stdout.trim().split(/\r?\n/u)[0]?.trim();
      if (first && existsSync(first)) return first;
    }
    return null;
  }
  const which = execFn('which', ['ssh-keygen'], { stdio: 'pipe' });
  if (which.status === 0 && which.stdout) return which.stdout.trim().split(/\r?\n/u)[0]?.trim() || null;
  return null;
}

function ensureLocalSshClientKeypair({ homeDir, platform, env, execFn }) {
  const keyDir = join(homeDir, '.gateway-ssh-mesh', 'config');
  const keyPath = join(keyDir, 'client_ed25519');
  const pubPath = `${keyPath}.pub`;
  const hasPriv = existsSync(keyPath);
  const hasPub = existsSync(pubPath);
  if (hasPub && !hasPriv) {
    throw new Error(`Orphaned SSH public key at ${pubPath} without matching private key at ${keyPath}. Remove or restore the keypair before re-running setup.`);
  }
  if (!hasPriv || !hasPub) {
    mkdirSync(keyDir, { recursive: true });
    const sshKeygen = findSshKeygen({ platform, env, execFn });
    if (!sshKeygen) {
      throw new Error('OpenSSH ssh-keygen is required to manage the local client SSH keypair.');
    }
    if (hasPriv && !hasPub) {
      const derived = execFn(sshKeygen, ['-y', '-f', keyPath], { stdio: 'pipe' });
      if (derived.error || derived.status !== 0 || !String(derived.stdout || '').trim()) {
        throw new Error(`ssh-keygen -y failed to derive public key from ${keyPath}: ${(derived.stderr || derived.error?.message || '').trim()}`);
      }
      writeFileSync(pubPath, `${derived.stdout.trim()}\n`, 'ascii');
    } else {
      const gen = execFn(sshKeygen, ['-t', 'ed25519', '-N', '', '-f', keyPath, '-C', `${env.USERNAME || env.USER || 'operator'}@${hostname()}`], { stdio: 'pipe' });
      if (gen.error || gen.status !== 0) {
        throw new Error(`ssh-keygen failed: ${(gen.stderr || gen.error?.message || '').trim()}`);
      }
    }
  }
  const pubKey = readFileSync(pubPath, 'utf8').trim();
  if (!pubKey) throw new Error(`Expected non-empty SSH public key at ${pubPath}`);
  return { keyPath, pubPath, pubKey };
}

function readMaskedSecretFromTty(promptText) {
  return new Promise((resolvePromise, rejectPromise) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
      rejectPromise(new Error('Masked secret prompt requires an interactive TTY (pass --gateway-token-file <path> instead).'));
      return;
    }
    process.stderr.write(promptText);
    const stdin = process.stdin;
    const wasRaw = Boolean(stdin.isRaw);
    let value = '';
    const cleanup = () => {
      stdin.removeListener('data', onData);
      try { stdin.setRawMode(wasRaw); } catch {}
      stdin.pause();
    };
    const onData = chunk => {
      const text = chunk.toString('utf8');
      for (const ch of text) {
        if (ch === '\r' || ch === '\n') {
          cleanup();
          process.stderr.write('\n');
          resolvePromise(value);
          return;
        }
        if (ch === '\u0003') {
          cleanup();
          process.stderr.write('\n');
          rejectPromise(new Error('Secret prompt cancelled by operator'));
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          value = value.slice(0, -1);
        } else if (ch >= ' ') {
          value += ch;
        }
      }
    };
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

function runMaintainHandoff({
  dispatchPath,
  nodeExe = process.execPath,
  execFn = defaultExec,
  ask,
  closeReadline,
  writeOut,
  autoConfirm = false,
  runMaintainFlag = false,
  skipMaintain = false,
  syncRoot = null,
  machineId = null,
}) {
  if (skipMaintain) {
    return { ran: false, skipped: true, pendingCount: null };
  }
  if (!syncRoot) {
    writeOut("==> Setup complete (no sync root selected). Run 'aperture maintain' once a sync root is configured.");
    return { ran: false, skipped: true, reason: 'no-sync-root', pendingCount: 0 };
  }
  if (!existsSync(dispatchPath)) {
    return { ran: false, skipped: true, reason: 'switchframe-dispatch-missing' };
  }

  const planArgs = [
    dispatchPath, 'run-app', '--suite', 'aperture-harness', '--app', 'gantry', '--',
    'maintain', 'plan', '--sync-root', syncRoot,
  ];
  if (machineId) planArgs.push('--machine', machineId);
  const planRes = execFn(nodeExe, planArgs, { stdio: 'pipe' });
  let plan = null;
  if (!planRes.error && planRes.status === 0 && planRes.stdout) {
    try { plan = JSON.parse(planRes.stdout.trim()); } catch {}
  }

  const nonAdminCount = Array.isArray(plan?.pendingNonAdmin) ? plan.pendingNonAdmin.length : 0;
  const elevatedCount = Array.isArray(plan?.pendingElevated) ? plan.pendingElevated.length : 0;
  const gateCount = Array.isArray(plan?.switchframeGates) ? plan.switchframeGates.length : 0;
  const blockedCount = Array.isArray(plan?.blocked) ? plan.blocked.length : 0;
  const sshConfigs = Array.isArray(plan?.fleetReconcile?.sshConfigs)
    ? plan.fleetReconcile.sshConfigs
    : (Array.isArray(plan?.sshConfigs) ? plan.sshConfigs : []);
  const fleetReconcileFailed = plan?.fleetReconcile?.ok === false;
  const sshNeedsUpdate = sshConfigs.some(c => c.ok === false || c.upToDate === false || c.changed === true);
  const totalPending = nonAdminCount + elevatedCount + gateCount;
  const trulyConverged = Boolean(
    plan
    && plan.ok !== false
    && !fleetReconcileFailed
    && (plan.event === 'dry-run' || plan.event === undefined)
    && totalPending === 0
    && blockedCount === 0
    && !sshNeedsUpdate,
  );

  if (trulyConverged && !runMaintainFlag) {
    writeOut('==> Machine is converged — no pending maintenance tasks.');
    return { ran: false, converged: true, pendingCount: 0 };
  }

  if (plan) {
    writeOut(`==> Maintenance status: ${elevatedCount} elevated, ${nonAdminCount} user, ${gateCount} Switchframe gate(s), ${blockedCount} blocked.`);
  } else {
    writeOut('==> Checking queued maintenance via `aperture maintain`...');
  }

  return (async () => {
    let shouldRun = Boolean(runMaintainFlag);
    if (!shouldRun && !autoConfirm) {
      const ans = (await ask("Run 'aperture maintain' now (at most one elevation prompt)? [Y/n]: ")).trim();
      shouldRun = !/^n(?:o)?$/iu.test(ans);
    }
    if (!shouldRun) {
      writeOut("Next step: run 'aperture maintain' in a normal shell when ready to drain queued tasks.");
      return { ran: false, deferred: true, pendingCount: plan ? totalPending : null };
    }
    closeReadline();
    const runArgs = [
      dispatchPath, 'run-app', '--suite', 'aperture-harness', '--app', 'gantry', '--',
      'maintain', '--sync-root', syncRoot,
    ];
    if (machineId) runArgs.push('--machine', machineId);
    const runRes = execFn(nodeExe, runArgs, { stdio: 'inherit' });
    if (runRes.error || runRes.status !== 0) {
      throw new Error(`aperture maintain exited with status ${runRes.status ?? 'error'}`);
    }
    return { ran: true, ok: true, pendingCount: plan ? totalPending : null };
  })();
}

function collectMultiFlagValues(flags, multiFlags, key) {
  const rawList = Array.isArray(multiFlags?.[key])
    ? multiFlags[key]
    : (typeof flags?.[key] === 'string' ? [flags[key]] : []);
  const out = [];
  for (const item of rawList) {
    for (const part of String(item).split(',')) {
      if (part.trim()) out.push(part.trim());
    }
  }
  return out;
}

export async function runUnifiedSetup({
  brandTitle = 'Aperture Harness',
  defaultSuites = [DEFAULT_APERTURE_SUITE_SPEC],
  flags = {},
  multiFlags = {},
  platform = process.platform,
  env = process.env,
  homeDir = homedir(),
  osHostname = hostname(),
  nodeExe = process.execPath,
  promptFn = null,
  writeOut = text => process.stderr.write(`${text}\n`),
  execFn = defaultExec,
  inspectFn = inspectMachineSetupState,
  isTTY = Boolean(process.stdin.isTTY && process.stdout.isTTY),
} = {}) {
  const parsedDefaults = defaultSuites.map(parseSetupSuiteSpec);
  const requestedSuiteIds = parsedDefaults.map(s => s.id);
  const autoConfirm = Boolean(flags.yes || flags.y);
  const dryRun = Boolean(flags['dry-run']);
  const skipMaintain = Boolean(flags['skip-maintain']);
  const runMaintainFlag = Boolean(flags['run-maintain']);
  const nonInteractive = autoConfirm || (dryRun && !promptFn && !isTTY);

  const explicitSyncFlag = flags['no-sync-root']
    ? false
    : (typeof flags['sync-root'] === 'string'
      ? (flags['sync-root'].trim().toLowerCase() === 'none' ? false : flags['sync-root'].trim())
      : null);

  const state = inspectFn({
    platform,
    env,
    homeDir,
    switchframeRoot: typeof flags.root === 'string' ? flags.root : null,
    connectorConfigPath: typeof flags['connector-config'] === 'string' ? flags['connector-config'] : null,
    syncRootExplicit: typeof explicitSyncFlag === 'string' ? explicitSyncFlag : null,
    requestedSuiteIds,
  });

  if (state.sfConfigError) {
    throw new Error(`Existing Switchframe config.json is unreadable or incompatible: ${state.sfConfigError}`);
  }
  if (state.connectorError) {
    throw new Error(`Existing gateway-connector.json is unreadable or incompatible: ${state.connectorError}`);
  }

  let rl = null;
  const closeReadline = () => {
    if (rl) { rl.close(); rl = null; }
  };
  const ask = async question => {
    if (promptFn) return String((await promptFn(question)) ?? '');
    if (!isTTY) {
      throw new Error('Interactive setup requires a terminal (TTY). For non-interactive runs, pass --yes --machine <id> [--use-sync-script | --knowledge-repo <url>].');
    }
    if (!rl) rl = createInterface({ input: process.stdin, output: process.stderr });
    return await rl.question(question);
  };

  const explicitMachineOverride = typeof flags.machine === 'string' && flags.machine.trim()
    ? assertValidMachineId(flags.machine.trim().toLowerCase())
    : null;
  const hasMachineIdentityChange = Boolean(
    explicitMachineOverride && state.existingMachineId && explicitMachineOverride !== state.existingMachineId,
  );
  const hasConfigOverrides = Boolean(
    flags.reconfigure
    || flags['knowledge-repo']
    || flags['knowledge-branch']
    || flags['knowledge-file']
    || flags.suite
    || flags['allowed-suite']
    || flags['gateway-namespace']
    || flags['gateway-endpoint']
    || flags['gateway-token-file']
    || flags['product-repo']
    || flags['product-branch']
    || flags['replace-suites']
    || flags.root
    || flags['connector-config'],
  );

  try {
    // --- Pathway A: Trusted sync-root bootstrap script detected ---
    const canUseSyncScript = !flags['ignore-sync-script']
      && explicitSyncFlag !== false
      && state.syncBootstrapScript.found
      && (Boolean(flags['use-sync-script']) || !hasConfigOverrides);
    if (canUseSyncScript) {
      const sc = state.syncBootstrapScript;
      const syncDeclared = new Set(Array.isArray(sc.specSummary?.suites) ? sc.specSummary.suites : []);
      const missingFromSyncScript = requestedSuiteIds.filter(id => !syncDeclared.has(id));
      const resolvedSyncMachineId = explicitMachineOverride || state.existingMachineId || null;
      const summary = formatSetupSummary({
        brandTitle,
        pathway: 'sync-root-bootstrap-script',
        machineId: resolvedSyncMachineId,
        switchframeRoot: state.switchframeRoot,
        syncRoot: state.syncRoot,
        syncScript: sc,
        skipMaintain,
      });
      writeOut('');
      writeOut(summary);
      if (missingFromSyncScript.length > 0) {
        writeOut(`WARNING: Sync-root bootstrap script manifest does not declare requested suite(s): ${missingFromSyncScript.join(', ')}`);
      }
      writeOut('');

      let approveSyncScript = false;
      const scriptSafeForDefault = sc.inSync && missingFromSyncScript.length === 0;
      if (flags['use-sync-script']) {
        if (!sc.inSync && !flags['allow-unverified-sync-script']) {
          throw new Error(`Refusing --use-sync-script: ${sc.scriptPath} does not match bootstrap-manifest.json SHA-256`);
        }
        approveSyncScript = true;
      } else if (!nonInteractive) {
        if (!scriptSafeForDefault) {
          if (!sc.inSync) writeOut(`WARNING: ${sc.scriptPath} is missing or does not match bootstrap-manifest.json SHA-256.`);
          const ans = (await ask('Run this sync-root bootstrap script anyway? [y/N]: ')).trim();
          approveSyncScript = /^y(?:es)?$/iu.test(ans);
        } else {
          const ans = (await ask('Run this verified sync-root bootstrap script now? [Y/n]: ')).trim();
          approveSyncScript = !/^n(?:o)?$/iu.test(ans);
        }
      } else if (autoConfirm && scriptSafeForDefault) {
        approveSyncScript = true;
      }

      if (approveSyncScript) {
        if (dryRun) {
          return { event: 'setup-dry-run', pathway: 'sync-root-bootstrap-script', scriptPath: sc.scriptPath, inSync: sc.inSync, summary };
        }
        closeReadline();
        // Preflight existing state + maintenance.json sync-root binding BEFORE running the verified sync script!
        const stagedDir = mkdtempSync(join(tmpdir(), 'aperture-verified-bootstrap-'));
        if (platform !== 'win32') { try { chmodSync(stagedDir, 0o700); } catch {} }
        const stagedScript = join(stagedDir, sc.fileName);
        try {
          const helperPath = join(stagedDir, 'helper.cjs');
          writeFileSync(helperPath, BOOTSTRAP_HELPER_CJS, 'utf8');
          const emptySpecB64 = Buffer.from(JSON.stringify({ schemaVersion: 1 }), 'utf8').toString('base64');
          const maintCfg = join(homeDir, '.aperture', 'maintenance.json');
          const preRes = execFn(
            nodeExe,
            [helperPath, 'preflight', emptySpecB64, state.sfConfigPath, state.connectorConfigPath, maintCfg, state.syncRoot || ''],
            { stdio: 'pipe' },
          );
          if (preRes.error || preRes.status !== 0) {
            throw new Error(`Setup preflight failed: ${(preRes.stderr || preRes.error?.message || '').trim()}`);
          }
          const bytesToRun = Buffer.isBuffer(sc.scriptBytes) ? sc.scriptBytes : readFileSync(sc.scriptPath);
          if (sc.inSync && sc.verifiedSha256 && sha256Hex(bytesToRun) !== sc.verifiedSha256) {
            throw new Error(`Verified sync-root script digest mismatch before execution: ${sc.scriptPath}`);
          }
          writeFileSync(stagedScript, bytesToRun, { mode: 0o700 });
          if (platform !== 'win32') { try { chmodSync(stagedScript, 0o700); } catch {} }
          const scriptEnv = { ...env, APERTURE_SYNC_ROOT: state.syncRoot };
          let runRes;
          if (platform === 'win32') {
            const psArgs = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', stagedScript];
            if (resolvedSyncMachineId) psArgs.push('-MachineId', resolvedSyncMachineId);
            runRes = execFn('powershell.exe', psArgs, { stdio: 'inherit', env: scriptEnv });
          } else {
            const shArgs = [stagedScript];
            if (resolvedSyncMachineId) shArgs.push('--machine', resolvedSyncMachineId);
            runRes = execFn('bash', shArgs, { stdio: 'inherit', env: scriptEnv });
          }
          if (runRes.error || runRes.status !== 0) {
            throw new Error(`Sync-root bootstrap script failed (exit ${runRes.status ?? 'error'}): ${runRes.error?.message || ''}`);
          }
        } finally {
          rmSync(stagedDir, { recursive: true, force: true });
        }
        const maintain = await runMaintainHandoff({
          dispatchPath: state.dispatchPath,
          nodeExe,
          execFn,
          ask,
          closeReadline,
          writeOut,
          autoConfirm,
          runMaintainFlag,
          skipMaintain,
          syncRoot: state.syncRoot,
          machineId: resolvedSyncMachineId,
        });
        return {
          event: 'setup-complete',
          pathway: 'sync-root-bootstrap-script',
          scriptPath: sc.scriptPath,
          switchframeRoot: state.switchframeRoot,
          syncRoot: state.syncRoot,
          maintain,
        };
      }
    }

    // --- Pathway B: Machine already has Switchframe + requested suites configured ---
    if (state.alreadyConfigured && !hasConfigOverrides && !hasMachineIdentityChange) {
      const machineId = explicitMachineOverride || state.existingMachineId || suggestMachineId(osHostname).suggested;
      const previewSpec = {
        product: state.existingSfConfig.product || { repo: DEFAULT_SWITCHFRAME_REPO, branch: 'main' },
        suites: state.existingSfConfig.suites,
        loadout: state.existingSfConfig.loadout || null,
        gateway: state.existingConnector ? { namespace: state.existingConnector.namespace } : null,
      };
      // Fail closed before printing summaries if existing config contains embedded credentials or secret URLs.
      assertObjectHasNoLiteralSecrets(previewSpec, 'existing switchframe config');
      const summary = formatSetupSummary({
        brandTitle,
        pathway: 'already-configured-reconcile',
        machineId,
        switchframeRoot: state.switchframeRoot,
        syncRoot: explicitSyncFlag === false ? null : state.syncRoot,
        spec: previewSpec,
        willConfigureGateway: Boolean(state.existingConnector),
        skipMaintain,
      });
      writeOut('');
      writeOut(summary);
      writeOut('');

      let approveFastPath = false;
      if (nonInteractive) {
        approveFastPath = true;
      } else {
        const ans = (await ask("Switchframe and requested suites are already configured. Reconcile and run 'aperture maintain'? [Y/n]: ")).trim();
        approveFastPath = !/^n(?:o)?$/iu.test(ans);
      }

      if (approveFastPath) {
        if (dryRun) {
          return { event: 'setup-dry-run', pathway: 'already-configured-reconcile', machineId, switchframeRoot: state.switchframeRoot, summary };
        }
        closeReadline();
        const effectiveSync = explicitSyncFlag === false ? null : state.syncRoot;
        const maintCfg = join(homeDir, '.aperture', 'maintenance.json');
        const tmpDir = mkdtempSync(join(tmpdir(), 'aperture-setup-'));
        try {
          const helperPath = join(tmpDir, 'helper.cjs');
          writeFileSync(helperPath, BOOTSTRAP_HELPER_CJS, 'utf8');
          const emptySpecB64 = Buffer.from(JSON.stringify({ schemaVersion: 1 }), 'utf8').toString('base64');
          const preRes = execFn(
            nodeExe,
            [helperPath, 'preflight', emptySpecB64, state.sfConfigPath, state.connectorConfigPath, maintCfg, effectiveSync || ''],
            { stdio: 'pipe' },
          );
          if (preRes.error || preRes.status !== 0) {
            throw new Error(`Setup preflight failed: ${(preRes.stderr || preRes.error?.message || '').trim()}`);
          }
          const recRes = execFn(nodeExe, [state.dispatchPath, 'reconcile', '--root', state.switchframeRoot], { stdio: 'inherit' });
          if (recRes.error || recRes.status !== 0) {
            throw new Error(`Switchframe reconcile failed (exit ${recRes.status ?? 'error'})`);
          }
          const { pubKey } = ensureLocalSshClientKeypair({ homeDir, platform, env, execFn });
          if (effectiveSync) {
            const mRes = execFn(nodeExe, [helperPath, 'write-maintenance-sync-root', maintCfg, effectiveSync, machineId], { stdio: 'pipe' });
            if (mRes.error || mRes.status !== 0) throw new Error(`Failed to persist syncRoot: ${(mRes.stderr || mRes.error?.message || '').trim()}`);
            const rRes = execFn(nodeExe, [helperPath, 'write-receipt', join(effectiveSync, 'state', machineId, 'bootstrap.json'), machineId, pubKey], { stdio: 'pipe' });
            if (rRes.error || rRes.status !== 0) throw new Error(`Failed to write bootstrap receipt: ${(rRes.stderr || rRes.error?.message || '').trim()}`);
          } else {
            const idRes = execFn(nodeExe, [helperPath, 'write-maintenance-identity', maintCfg, machineId], { stdio: 'pipe' });
            if (idRes.error || idRes.status !== 0) throw new Error(`Failed to persist machineId: ${(idRes.stderr || idRes.error?.message || '').trim()}`);
          }
        } finally {
          rmSync(tmpDir, { recursive: true, force: true });
        }
        const supRes = execFn(nodeExe, [state.dispatchPath, 'start-supervisor', '--root', state.switchframeRoot], { stdio: 'pipe' });
        if (supRes.error || supRes.status !== 0) {
          throw new Error(`Switchframe start-supervisor failed: ${(supRes.stderr || supRes.error?.message || '').trim()}`);
        }
        const maintain = await runMaintainHandoff({
          dispatchPath: state.dispatchPath,
          nodeExe,
          execFn,
          ask,
          closeReadline,
          writeOut,
          autoConfirm,
          runMaintainFlag,
          skipMaintain,
          syncRoot: effectiveSync,
          machineId,
        });
        return {
          event: 'setup-complete',
          pathway: 'already-configured-reconcile',
          machineId,
          switchframeRoot: state.switchframeRoot,
          syncRoot: effectiveSync,
          maintain,
        };
      }
    }

    // --- Pathway C: Cold interactive setup (converges to identical state as sync-root bootstrap script) ---
    const hint = suggestMachineId(osHostname);
    let machineId = typeof flags.machine === 'string' && flags.machine.trim()
      ? flags.machine.trim().toLowerCase()
      : '';
    if (!machineId) {
      if (nonInteractive) {
        machineId = state.existingMachineId || hint.suggested;
      } else if (state.existingMachineId) {
        const ans = (await ask(`Expected canonical machine name [${state.existingMachineId}]: `)).trim().toLowerCase();
        machineId = ans || state.existingMachineId;
      } else if (hint.isOpaqueHostname) {
        const ans = (await ask(`Expected canonical machine name (detected opaque hostname "${hint.rawHostname}", e.g. workstation-1): `)).trim().toLowerCase();
        machineId = ans;
      } else {
        const ans = (await ask(`Expected canonical machine name [${hint.suggested}]: `)).trim().toLowerCase();
        machineId = ans || hint.suggested;
      }
    }
    machineId = assertValidMachineId(machineId);

    const existingKnowledgeRepo = state.existingSfConfig?.loadout?.source?.repo || '';
    let knowledgeRepo = typeof flags['knowledge-repo'] === 'string' ? flags['knowledge-repo'].trim() : null;
    let knowledgeBranch = typeof flags['knowledge-branch'] === 'string' && flags['knowledge-branch'].trim()
      ? flags['knowledge-branch'].trim()
      : (state.existingSfConfig?.loadout?.source?.branch || 'main');
    let knowledgeFile = typeof flags['knowledge-file'] === 'string' && flags['knowledge-file'].trim()
      ? flags['knowledge-file'].trim()
      : (state.existingSfConfig?.loadout?.source?.file || 'config/aperture/loadout.json');

    if (knowledgeRepo === null) {
      if (nonInteractive) {
        knowledgeRepo = existingKnowledgeRepo;
      } else {
        const defHint = existingKnowledgeRepo ? ` [${existingKnowledgeRepo}]` : ' (optional, Enter to skip)';
        const ans = (await ask(`Target knowledge / loadout repository URL${defHint}: `)).trim();
        knowledgeRepo = ans || existingKnowledgeRepo;
        if (knowledgeRepo && typeof flags['knowledge-file'] !== 'string') {
          const fAns = (await ask(`Loadout file path in knowledge repo [${knowledgeFile}]: `)).trim();
          if (fAns) knowledgeFile = fAns;
        }
      }
    }

    const extraSuites = collectMultiFlagValues(flags, multiFlags, 'suite');
    if (extraSuites.length === 0 && !nonInteractive) {
      const ans = (await ask(`Additional baseline suite repository URLs (comma-separated, Enter for ${requestedSuiteIds.join(' + ')}): `)).trim();
      if (ans) {
        for (const p of ans.split(',')) { if (p.trim()) extraSuites.push(p.trim()); }
      }
    }

    const allowedSuites = collectMultiFlagValues(flags, multiFlags, 'allowed-suite');
    if (knowledgeRepo && allowedSuites.length === 0 && !nonInteractive) {
      const ans = (await ask('Loadout-allowed suite repository URLs (optional, comma-separated, Enter to skip): ')).trim();
      if (ans) {
        for (const p of ans.split(',')) { if (p.trim()) allowedSuites.push(p.trim()); }
      }
    }

    let effectiveSyncRoot;
    if (explicitSyncFlag === false) {
      effectiveSyncRoot = null;
    } else if (typeof explicitSyncFlag === 'string') {
      effectiveSyncRoot = resolve(explicitSyncFlag);
    } else if (!nonInteractive) {
      const defLabel = state.syncRoot || 'none';
      const ans = (await ask(`Trusted sync root folder [${defLabel}] (type "none" to skip): `)).trim();
      if (!ans) effectiveSyncRoot = state.syncRoot || null;
      else if (ans.toLowerCase() === 'none') effectiveSyncRoot = null;
      else effectiveSyncRoot = resolve(ans);
    } else {
      effectiveSyncRoot = state.syncRoot || null;
    }

    // Optional Gateway connector configuration (preserving existing SSH trustedAdminKeys, watchFiles, and auth source on same namespace;
    // also detects interactive machine renames so connector machineId stays synchronized!)
    let gatewaySpec = null;
    let gatewayTokenValue = null;
    const explicitTokenFilePath = typeof flags['gateway-token-file'] === 'string' && flags['gateway-token-file'].trim()
      ? resolve(flags['gateway-token-file'].trim())
      : null;
    const effectiveConnectorIdentityChanged = Boolean(
      state.existingConnector && state.existingConnector.machineId !== machineId,
    );
    const shouldUpdateConnector = Boolean(
      typeof flags['gateway-namespace'] === 'string'
      || typeof flags['gateway-endpoint'] === 'string'
      || (explicitTokenFilePath && state.existingConnector)
      || effectiveConnectorIdentityChanged,
    );
    let preserveExistingConnectorAuth = false;
    let customExistingTokenFile = null;
    if (shouldUpdateConnector) {
      const ns = typeof flags['gateway-namespace'] === 'string' && flags['gateway-namespace'].trim()
        ? flags['gateway-namespace'].trim()
        : (state.existingConnector?.namespace || 'default');
      const ep = typeof flags['gateway-endpoint'] === 'string' && flags['gateway-endpoint'].trim()
        ? [flags['gateway-endpoint'].trim()]
        : (Array.isArray(state.existingConnector?.endpoints) ? state.existingConnector.endpoints : []);
      const sameExistingNs = Boolean(state.existingConnector && state.existingConnector.namespace === ns);
      const preservedSsh = sameExistingNs && state.existingConnector.ssh && typeof state.existingConnector.ssh === 'object'
        ? {
            userPort: state.existingConnector.ssh.userPort || 2223,
            ...(state.existingConnector.ssh.trustedAdminKeys ? { trustedAdminKeys: { ...state.existingConnector.ssh.trustedAdminKeys } } : {}),
          }
        : { userPort: 2223 };
      preserveExistingConnectorAuth = Boolean(sameExistingNs && state.existingConnector?.auth && !explicitTokenFilePath);
      if (sameExistingNs && typeof state.existingConnector?.auth?.tokenFile === 'string' && state.existingConnector.auth.tokenFile.trim()) {
        customExistingTokenFile = state.existingConnector.auth.tokenFile.trim();
      }
      gatewaySpec = {
        namespace: ns,
        ...(ep.length > 0 ? { endpoints: ep } : {}),
        ...(sameExistingNs && state.existingConnector.carrier && typeof flags['gateway-endpoint'] !== 'string' ? { carrier: state.existingConnector.carrier } : {}),
        auth: preserveExistingConnectorAuth
          ? { preserveExisting: true, scheme: state.existingConnector.auth.scheme || 'bearer' }
          : { scheme: state.existingConnector?.auth?.scheme || 'bearer' },
        ...(sameExistingNs && Array.isArray(state.existingConnector.watchFiles) ? { watchFiles: state.existingConnector.watchFiles } : {}),
        ssh: preservedSsh,
      };
    } else if (!state.existingConnector && !nonInteractive) {
      const wantGw = (await ask('Configure an Aperture Gateway connector now? [y/N]: ')).trim();
      if (/^y(?:es)?$/iu.test(wantGw)) {
        const ns = ((await ask('Gateway namespace [default]: ')).trim() || 'default');
        const ep = (await ask('Gateway WebSocket endpoint URL (e.g. wss://gateway.example.com/gw): ')).trim();
        if (!ep) throw new Error('A Gateway endpoint URL is required when configuring a connector interactively.');
        gatewaySpec = {
          namespace: ns,
          endpoints: [ep],
          auth: { scheme: 'bearer' },
          ssh: { userPort: 2223 },
        };
      }
    }

    // Preserve ALL existing baseline suite policies (including default-suite custom forks/pins/installRoots)
    // and existing loadout.allowedSuites policies unless --replace-suites is set; explicit --suite wins over defaults.
    const explicitExtraParsed = extraSuites.map(parseSetupSuiteSpec);
    const explicitExtraIds = new Set(explicitExtraParsed.map(s => s.id));
    const existingSuitesMap = !flags['replace-suites'] && state.existingSfConfig?.suites && typeof state.existingSfConfig.suites === 'object'
      ? state.existingSfConfig.suites
      : {};

    const finalSuitesInput = [];
    const includedIds = new Set();
    // 1. Explicit --suite overrides take highest priority.
    for (const parsed of explicitExtraParsed) {
      finalSuitesInput.push(parsed);
      includedIds.add(parsed.id);
    }
    // 2. Requested default suites: preserve existing host policy if already enrolled (keeping pins/forks/installRoot).
    for (const def of parsedDefaults) {
      if (includedIds.has(def.id)) continue;
      if (Object.prototype.hasOwnProperty.call(existingSuitesMap, def.id) && existingSuitesMap[def.id] && typeof existingSuitesMap[def.id].mode === 'string') {
        finalSuitesInput.push({ id: def.id, policy: existingSuitesMap[def.id] });
      } else {
        finalSuitesInput.push(def);
      }
      includedIds.add(def.id);
    }
    // 3. All other existing host suites (git-main, git-pin, local-pin, local-dev, local-folder) preserved intact.
    for (const [sid, pol] of Object.entries(existingSuitesMap)) {
      if (includedIds.has(sid)) continue;
      if (pol && typeof pol === 'object' && typeof pol.mode === 'string') {
        finalSuitesInput.push({ id: sid, policy: pol });
        includedIds.add(sid);
      }
    }

    const preservedLocalLoadoutSource = !knowledgeRepo
      && state.existingSfConfig?.loadout?.source
      && typeof state.existingSfConfig.loadout.source.mode === 'string'
      && state.existingSfConfig.loadout.source.mode !== 'git-main'
      ? state.existingSfConfig.loadout.source
      : null;

    const explicitAllowedIds = new Set(allowedSuites.map(s => parseSetupSuiteSpec(s).id));
    const preservedAllowedSuites = [];
    if ((knowledgeRepo || preservedLocalLoadoutSource) && !flags['replace-suites'] && state.existingSfConfig?.loadout?.allowedSuites && typeof state.existingSfConfig.loadout.allowedSuites === 'object') {
      for (const [sid, pol] of Object.entries(state.existingSfConfig.loadout.allowedSuites)) {
        if (includedIds.has(sid) || explicitAllowedIds.has(sid)) continue;
        if (pol && typeof pol === 'object' && typeof pol.mode === 'string') {
          preservedAllowedSuites.push({ id: sid, policy: pol });
        }
      }
    }

    const hasProductOverride = Boolean(typeof flags['product-repo'] === 'string' || typeof flags['product-branch'] === 'string');
    const preservedProduct = !hasProductOverride && state.existingSfConfig?.product && typeof state.existingSfConfig.product.mode === 'string'
      ? state.existingSfConfig.product
      : null;

    const spec = buildSetupSpec({
      suites: finalSuitesInput,
      allowedSuites: [...preservedAllowedSuites, ...allowedSuites],
      knowledgeRepo: knowledgeRepo || null,
      knowledgeBranch,
      knowledgeFile,
      loadoutSource: preservedLocalLoadoutSource,
      gateway: gatewaySpec,
      product: preservedProduct,
      productRepo: typeof flags['product-repo'] === 'string' ? flags['product-repo'] : DEFAULT_SWITCHFRAME_REPO,
      productBranch: typeof flags['product-branch'] === 'string' ? flags['product-branch'] : 'main',
    });

    const summary = formatSetupSummary({
      brandTitle,
      pathway: 'cold-interactive',
      machineId,
      switchframeRoot: state.switchframeRoot,
      syncRoot: effectiveSyncRoot,
      spec,
      willConfigureGateway: Boolean(gatewaySpec),
      skipMaintain,
    });
    writeOut('');
    writeOut(summary);
    writeOut('');

    if (dryRun) {
      return { event: 'setup-dry-run', pathway: 'cold-interactive', machineId, switchframeRoot: state.switchframeRoot, syncRoot: effectiveSyncRoot, spec, summary };
    }

    if (!autoConfirm) {
      const confirmAns = (await ask('Proceed with setup using these details? [y/N]: ')).trim();
      if (!/^y(?:es)?$/iu.test(confirmAns)) {
        return { event: 'setup-cancelled', confirmed: false, pathway: 'cold-interactive', machineId, spec };
      }
    }

    // Collect Gateway bearer token via explicit --gateway-token-file (always honored for rotation!)
    // or masked TTY reader (never echoed via plain readline), unless preserving existing connector auth.
    const suiteBase = defaultSuiteRootBase({ platform, env, homeDir });
    const apDataDir = join(suiteBase, 'aperture-harness', 'data');
    let tokFile = '';
    if (spec.gateway && !preserveExistingConnectorAuth) {
      tokFile = customExistingTokenFile || join(apDataDir, spec.gateway.auth.tokenFileName);
      if (explicitTokenFilePath) {
        if (!existsSync(explicitTokenFilePath)) {
          throw new Error(`Specified --gateway-token-file does not exist: ${explicitTokenFilePath}`);
        }
        gatewayTokenValue = readFileSync(explicitTokenFilePath, 'utf8').trim();
        if (!gatewayTokenValue) {
          throw new Error(`Specified --gateway-token-file is empty: ${explicitTokenFilePath}`);
        }
      } else if (!existsSync(tokFile) || !readFileSync(tokFile, 'utf8').trim()) {
        if (!nonInteractive) {
          closeReadline();
          const promptText = `Paste Gateway bearer token for "${spec.gateway.namespace}" (masked, stored locally only): `;
          gatewayTokenValue = (promptFn ? String((await promptFn(promptText)) ?? '') : await readMaskedSecretFromTty(promptText)).trim();
        }
        if (!gatewayTokenValue) {
          throw new Error(`Gateway bearer token is required (pass --gateway-token-file <path> or pre-populate ${tokFile}).`);
        }
      }
    }

    closeReadline();

    const tmpDir = mkdtempSync(join(tmpdir(), 'aperture-setup-'));
    try {
      const helperPath = join(tmpDir, 'helper.cjs');
      writeFileSync(helperPath, BOOTSTRAP_HELPER_CJS, 'utf8');
      const specB64 = Buffer.from(JSON.stringify(spec), 'utf8').toString('base64');
      const maintCfg = join(homeDir, '.aperture', 'maintenance.json');

      // 0. Preflight schema check + cross-fleet namespace & maintenance.json sync-root validation BEFORE mutating anything!
      const preRes = execFn(
        nodeExe,
        [helperPath, 'preflight', specB64, state.sfConfigPath, state.connectorConfigPath, maintCfg, effectiveSyncRoot || ''],
        { stdio: 'pipe' },
      );
      if (preRes.error || preRes.status !== 0) {
        throw new Error(`Setup preflight failed: ${(preRes.stderr || preRes.error?.message || '').trim()}`);
      }

      // 1. Install or reconcile Switchframe + enrolled suites (using the exact same helper as sync-root scripts).
      if (!state.switchframeInstalled) {
        writeOut('  [1/5] Fetching Switchframe and bootstrapping suites...');
        const tmpCfg = join(tmpDir, 'config.json');
        const cfgRes = execFn(nodeExe, [helperPath, 'write-sf-config', specB64, machineId, state.sfConfigPath, tmpCfg, suiteBase], { stdio: 'pipe' });
        if (cfgRes.error || cfgRes.status !== 0) throw new Error(`Failed to write Switchframe config: ${(cfgRes.stderr || cfgRes.error?.message || '').trim()}`);
        const sfClone = join(tmpDir, 'switchframe');
        const cloneRes = execFn('git', ['clone', '--depth', '1', '--branch', spec.product.branch || 'main', spec.product.repo, sfClone], { stdio: 'inherit' });
        if (cloneRes.error || cloneRes.status !== 0) throw new Error(`git clone of Switchframe failed (exit ${cloneRes.status ?? 'error'})`);
        const bootArgs = [join(sfClone, 'runtime', 'cli.mjs'), 'bootstrap', tmpCfg, '--root', state.switchframeRoot, '--no-uac'];
        if (autoConfirm || flags.unattended) bootArgs.push('--unattended');
        const bootRes = execFn(nodeExe, bootArgs, { stdio: 'inherit' });
        if (bootRes.error || bootRes.status !== 0) throw new Error(`Switchframe bootstrap failed (exit ${bootRes.status ?? 'error'})`);
      } else {
        writeOut('  [1/5] Merging Switchframe config atomically and reconciling suites...');
        const cfgRes = execFn(nodeExe, [helperPath, 'write-sf-config', specB64, machineId, state.sfConfigPath, state.sfConfigPath, suiteBase], { stdio: 'pipe' });
        if (cfgRes.error || cfgRes.status !== 0) throw new Error(`Failed to merge Switchframe config: ${(cfgRes.stderr || cfgRes.error?.message || '').trim()}`);
        const recRes = execFn(nodeExe, [state.dispatchPath, 'reconcile', '--root', state.switchframeRoot], { stdio: 'inherit' });
        if (recRes.error || recRes.status !== 0) throw new Error(`Switchframe reconcile failed (exit ${recRes.status ?? 'error'})`);
      }

      // 2 & 3. Configure local Gateway connector (atomic 0600 token rotation prevents partial reads during reconnects).
      if (spec.gateway) {
        writeOut(`  [2-3/5] Configuring Gateway connector for "${machineId}" (namespace "${spec.gateway.namespace}")...`);
        if (tokFile && gatewayTokenValue) {
          mkdirSync(dirname(tokFile), { recursive: true });
          const tmpTok = `${tokFile}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
          try {
            writeFileSync(tmpTok, gatewayTokenValue, { encoding: 'ascii', mode: 0o600 });
            if (platform !== 'win32') { try { chmodSync(tmpTok, 0o600); } catch {} }
            renameSync(tmpTok, tokFile);
          } catch (err) {
            try { rmSync(tmpTok, { force: true }); } catch {}
            throw err;
          }
        }
        const connRes = execFn(
          nodeExe,
          [helperPath, 'write-connector', specB64, machineId, nodeExe, state.dispatchPath, tokFile, state.connectorConfigPath, suiteBase],
          { stdio: 'pipe' },
        );
        if (connRes.error || connRes.status !== 0) throw new Error(`Failed to write gateway-connector.json: ${(connRes.stderr || connRes.error?.message || '').trim()}`);
      } else {
        writeOut('  [2-3/5] Preserving existing Gateway connector configuration.');
      }

      // 4. Ensure local SSH client Ed25519 keypair, persist canonical machineId (and syncRoot when selected),
      //    and publish non-secret sync-root receipt.
      writeOut('  [4/5] Ensuring local SSH client keypair and persisting machine identity...');
      const { pubKey } = ensureLocalSshClientKeypair({ homeDir, platform, env, execFn });
      if (effectiveSyncRoot) {
        const mRes = execFn(nodeExe, [helperPath, 'write-maintenance-sync-root', maintCfg, effectiveSyncRoot, machineId], { stdio: 'pipe' });
        if (mRes.error || mRes.status !== 0) throw new Error(`Failed to persist syncRoot: ${(mRes.stderr || mRes.error?.message || '').trim()}`);
        const rRes = execFn(nodeExe, [helperPath, 'write-receipt', join(effectiveSyncRoot, 'state', machineId, 'bootstrap.json'), machineId, pubKey], { stdio: 'pipe' });
        if (rRes.error || rRes.status !== 0) throw new Error(`Failed to write bootstrap receipt: ${(rRes.stderr || rRes.error?.message || '').trim()}`);
      } else {
        const idRes = execFn(nodeExe, [helperPath, 'write-maintenance-identity', maintCfg, machineId], { stdio: 'pipe' });
        if (idRes.error || idRes.status !== 0) throw new Error(`Failed to persist machineId: ${(idRes.stderr || idRes.error?.message || '').trim()}`);
      }

      // 5. Start Switchframe Supervisor and verify exit code.
      writeOut('  [5/5] Starting Switchframe Supervisor...');
      const supRes = execFn(nodeExe, [state.dispatchPath, 'start-supervisor', '--root', state.switchframeRoot], { stdio: 'pipe' });
      if (supRes.error || supRes.status !== 0) {
        throw new Error(`Switchframe start-supervisor failed: ${(supRes.stderr || supRes.error?.message || '').trim()}`);
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }

    const maintain = await runMaintainHandoff({
      dispatchPath: state.dispatchPath,
      nodeExe,
      execFn,
      ask,
      closeReadline,
      writeOut,
      autoConfirm,
      runMaintainFlag,
      skipMaintain,
      syncRoot: effectiveSyncRoot,
      machineId,
    });

    if (effectiveSyncRoot && !existsSync(join(effectiveSyncRoot, 'scripts', 'bootstrap-manifest.json'))) {
      writeOut("Tip: run 'aperture gantry bootstrap-scripts emit' to generate reusable sync-root scripts for your other machines.");
    }

    return {
      event: 'setup-complete',
      confirmed: true,
      pathway: 'cold-interactive',
      machineId,
      switchframeRoot: state.switchframeRoot,
      syncRoot: effectiveSyncRoot,
      spec,
      maintain,
    };
  } finally {
    closeReadline();
  }
}

export function parseSetupArgs(argv) {
  const positional = [];
  const flags = {};
  const multiFlags = {};
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t === '--') { positional.push(...argv.slice(i + 1)); break; }
    if (t.startsWith('--')) {
      const body = t.slice(2);
      const eq = body.indexOf('=');
      let key;
      let val;
      if (eq !== -1) {
        key = body.slice(0, eq);
        val = body.slice(eq + 1);
      } else {
        key = body;
        const next = argv[i + 1];
        if (!next || next.startsWith('--')) val = true;
        else { val = next; i++; }
      }
      flags[key] = val;
      if (!multiFlags[key]) multiFlags[key] = [];
      multiFlags[key].push(val);
    } else {
      positional.push(t);
    }
  }
  return { positional, flags, multiFlags };
}

export async function main(argv, defaults = {}) {
  const { flags, multiFlags } = parseSetupArgs(argv);
  const res = await runUnifiedSetup({
    brandTitle: defaults.brandTitle || 'Aperture Harness',
    defaultSuites: defaults.defaultSuites || [DEFAULT_APERTURE_SUITE_SPEC],
    flags,
    multiFlags,
  });
  console.log(JSON.stringify(res, null, 2));
  if (res.event === 'setup-cancelled') process.exitCode = 1;
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(process.argv[1]);
    return process.platform === 'win32'
      ? selfPath.toLowerCase() === entryPath.toLowerCase()
      : selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isInvokedDirectly()) {
  main(process.argv.slice(2)).catch(err => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
