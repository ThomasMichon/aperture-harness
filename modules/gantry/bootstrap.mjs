import { createHash } from 'node:crypto';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync,
  renameSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { readVersionedState, writeVersionedStateAtomic } from '../state-contract.mjs';
import { defaultSwitchframeConfigPath } from './fleet.mjs';
import {
  assertValidMachineId, defaultConnectorConfigPath, resolveContainedPath, sha256Hex,
} from './maintenance.mjs';

// Portable, Idempotent, Secret-Free Sync-Root Bootstrap Script Generator (`gantry bootstrap-scripts`).
//
// Realizes `visions/maintenance.md`:
// - Derives a portable bootstrap spec from the local machine's live Switchframe `config.json`
//   and `gateway-connector.json` (excluding host-only dev suites and stripping any raw tokens or
//   user-specific absolute paths).
// - Emits pure-ASCII, idempotent, secret-free `<SyncRoot>/scripts/bootstrap-windows.ps1` and
//   `<SyncRoot>/scripts/bootstrap-posix.sh` plus `<SyncRoot>/scripts/bootstrap-manifest.json`
//   with SHA-256 digests.
// - Reads non-secret `<SyncRoot>/state/<machineId>/bootstrap.json` public-key receipts published
//   by newly bootstrapped hosts.

export const BOOTSTRAP_MANIFEST_SCHEMA_VERSION = 1;
export const BOOTSTRAP_RECEIPT_SCHEMA_VERSION = 1;

const PORTABLE_SUITE_MODES = new Set(['git-main', 'git-pin']);
const SAFE_SUITE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const SAFE_NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_TOKEN_FILE_RE = /^[a-z0-9][a-z0-9._-]{0,95}$/iu;

const SECRET_RULES = [
  { id: 'private-key-literal', re: /-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?PRIVATE KEY-----/u },
  { id: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/u },
  { id: 'bearer-token-literal', re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}\b/iu },
  { id: 'embedded-token-assignment', re: /"(?:token|authToken|password|secret)"\s*:\s*"(?![<$])[^"\r\n]{24,}"/iu },
];

export function assertBootstrapScriptSafe(content, label = 'bootstrap script') {
  if (typeof content !== 'string' || !content.trim()) {
    throw new Error(`Refusing empty ${label}`);
  }
  for (const rule of SECRET_RULES) {
    if (rule.re.test(content)) {
      throw new Error(`Refusing to emit ${label}: detected forbidden secret pattern (${rule.id})`);
    }
  }
  return true;
}

function assertNotSymlink(targetPath) {
  const st = lstatSync(targetPath, { throwIfNoEntry: false });
  if (st && st.isSymbolicLink()) {
    throw new Error(`Refusing symlink path in bootstrap-scripts flow: ${targetPath}`);
  }
}

function atomicWriteText(targetPath, text, { mode = null } = {}) {
  assertNotSymlink(targetPath);
  const parent = dirname(targetPath);
  mkdirSync(parent, { recursive: true });
  const tmp = `${targetPath}.tmp-${process.pid}-${createHash('sha256').update(text).digest('hex').slice(0, 8)}`;
  writeFileSync(tmp, text, 'utf8');
  if (mode !== null && process.platform !== 'win32') {
    try { chmodSync(tmp, mode); } catch { /* Best-effort chmod on POSIX. */ }
  }
  renameSync(tmp, targetPath);
}

function normalizeCarrierCommand(cmd) {
  if (typeof cmd !== 'string' || !cmd.trim()) return '{NODE_EXE}';
  const lower = cmd.replaceAll('\\', '/').toLowerCase();
  if (lower.endsWith('/node.exe') || lower.endsWith('/node') || lower === 'node' || lower === 'node.exe') {
    return '{NODE_EXE}';
  }
  return cmd;
}

function normalizeCarrierArg(arg) {
  if (typeof arg !== 'string') return String(arg);
  const slash = arg.replaceAll('\\', '/');
  if (/\.aperture\/switchframe\/bin\/dispatch\.mjs$/iu.test(slash)) {
    return '{DISPATCH_PATH}';
  }
  return arg;
}

function normalizeWatchFiles(watchFiles, knownSuiteIds) {
  if (!Array.isArray(watchFiles)) return [];
  const out = [];
  for (const raw of watchFiles) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const slash = raw.replaceAll('\\', '/');
    const m = slash.match(/\/([a-z0-9][a-z0-9_-]{0,63})\/current\.json$/iu);
    if (m && knownSuiteIds.has(m[1])) {
      out.push(`{SUITE_ROOT:${m[1]}}/current.json`);
    }
  }
  return [...new Set(out)];
}

export function defaultBootstrapOverrideConfigPath({ homeDir = homedir() } = {}) {
  return join(homeDir, '.aperture', 'bootstrap.json');
}

function sanitizeTokenFetch(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (typeof raw.suite !== 'string' || !SAFE_SUITE_ID_RE.test(raw.suite)) {
    throw new Error(`Invalid tokenFetch.suite: "${raw.suite}"`);
  }
  if (typeof raw.app !== 'string' || !SAFE_SUITE_ID_RE.test(raw.app)) {
    throw new Error(`Invalid tokenFetch.app: "${raw.app}"`);
  }
  if (!Array.isArray(raw.args) || raw.args.length === 0 || !raw.args.every(a => typeof a === 'string')) {
    throw new Error('tokenFetch.args must be a non-empty array of strings');
  }
  assertBootstrapScriptSafe(JSON.stringify(raw), 'tokenFetch descriptor');
  return {
    kind: 'suite-app',
    suite: raw.suite,
    app: raw.app,
    args: [...raw.args],
  };
}

export function deriveBootstrapSpecFromHost({
  switchframeConfigPath = null,
  connectorConfigPath = null,
  overrideConfigPath = null,
  includeLocalSuites = false,
  tokenFetch = null,
} = {}) {
  const sfPath = switchframeConfigPath ? resolve(switchframeConfigPath) : defaultSwitchframeConfigPath();
  if (!existsSync(sfPath)) {
    throw new Error(`Switchframe config.json not found at ${sfPath}`);
  }
  const sfCfg = readVersionedState(sfPath, { label: 'switchframe config.json' });
  if (!sfCfg || typeof sfCfg !== 'object' || !sfCfg.suites || typeof sfCfg.suites !== 'object') {
    throw new Error(`Invalid Switchframe config.json at ${sfPath}`);
  }

  const portableSuites = {};
  for (const [id, policy] of Object.entries(sfCfg.suites)) {
    if (!SAFE_SUITE_ID_RE.test(id) || !policy || typeof policy !== 'object') continue;
    if (!includeLocalSuites && !PORTABLE_SUITE_MODES.has(policy.mode)) continue;
    const clean = { mode: policy.mode };
    if (policy.repo) clean.repo = policy.repo;
    if (policy.branch) clean.branch = policy.branch;
    if (policy.pin && typeof policy.pin === 'object') clean.pin = { ...policy.pin };
    if (includeLocalSuites && policy.folder) clean.folder = policy.folder;
    portableSuites[id] = clean;
  }
  if (Object.keys(portableSuites).length === 0) {
    throw new Error('No portable remote suites found in Switchframe config.json (expected git-main or git-pin suites)');
  }

  const product = sfCfg.product && PORTABLE_SUITE_MODES.has(sfCfg.product.mode)
    ? {
        mode: sfCfg.product.mode,
        repo: sfCfg.product.repo,
        branch: sfCfg.product.branch || 'main',
        ...(sfCfg.product.pin ? { pin: { ...sfCfg.product.pin } } : {}),
      }
    : {
        mode: 'git-main',
        repo: 'https://github.com/ThomasMichon/aperture-switchframe',
        branch: 'main',
      };

  let loadout = null;
  if (sfCfg.loadout?.source && PORTABLE_SUITE_MODES.has(sfCfg.loadout.source.mode)) {
    loadout = {
      source: {
        mode: sfCfg.loadout.source.mode,
        repo: sfCfg.loadout.source.repo,
        branch: sfCfg.loadout.source.branch || 'main',
        file: sfCfg.loadout.source.file || 'config/aperture/loadout.json',
      },
      allowedSuites: {},
    };
  }

  let effectiveTokenFetch = tokenFetch ? sanitizeTokenFetch(tokenFetch) : null;
  const ovPath = overrideConfigPath ? resolve(overrideConfigPath) : defaultBootstrapOverrideConfigPath();
  if (!effectiveTokenFetch && existsSync(ovPath)) {
    try {
      const ov = readVersionedState(ovPath, { label: 'bootstrap.json' });
      if (ov?.tokenFetch) effectiveTokenFetch = sanitizeTokenFetch(ov.tokenFetch);
    } catch { /* Ignore unreadable optional override file. */ }
  }

  let gateway = null;
  const connPath = connectorConfigPath ? resolve(connectorConfigPath) : defaultConnectorConfigPath();
  if (existsSync(connPath)) {
    const conn = readVersionedState(connPath, { label: 'gateway-connector.json' });
    const namespace = typeof conn.namespace === 'string' && SAFE_NAMESPACE_RE.test(conn.namespace)
      ? conn.namespace
      : 'default';
    const trustedAdminKeys = {};
    if (conn.ssh?.trustedAdminKeys && typeof conn.ssh.trustedAdminKeys === 'object') {
      for (const [k, v] of Object.entries(conn.ssh.trustedAdminKeys)) {
        if (typeof v === 'string' && v.includes('BEGIN PUBLIC KEY')) {
          assertBootstrapScriptSafe(v, `trustedAdminKeys.${k}`);
          trustedAdminKeys[k] = v;
        }
      }
    }
    const tokenFileName = `${namespace}-gateway.token`;
    if (!SAFE_TOKEN_FILE_RE.test(tokenFileName)) {
      throw new Error(`Derived invalid token filename: "${tokenFileName}"`);
    }
    const carrier = conn.carrier && typeof conn.carrier === 'object'
      ? {
          type: conn.carrier.type || 'stdio-cmd',
          ...(conn.carrier.command ? { command: normalizeCarrierCommand(conn.carrier.command) } : {}),
          ...(Array.isArray(conn.carrier.args) ? { args: conn.carrier.args.map(normalizeCarrierArg) } : {}),
          ...(conn.carrier.url ? { url: conn.carrier.url } : {}),
        }
      : null;

    gateway = {
      namespace,
      carrier,
      auth: {
        scheme: conn.auth?.scheme || 'bearer',
        tokenFileName,
      },
      watchFiles: normalizeWatchFiles(conn.watchFiles, new Set(Object.keys(portableSuites))),
      ssh: {
        userPort: Number.isSafeInteger(conn.ssh?.userPort) ? conn.ssh.userPort : 2223,
        ...(Object.keys(trustedAdminKeys).length > 0 ? { trustedAdminKeys } : {}),
      },
      ...(effectiveTokenFetch ? { tokenFetch: effectiveTokenFetch } : {}),
    };
  }

  return {
    schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION,
    product,
    suites: portableSuites,
    ...(loadout ? { loadout } : {}),
    harnessOverlays: sfCfg.harnessOverlays && typeof sfCfg.harnessOverlays === 'object' ? { ...sfCfg.harnessOverlays } : {},
    cadenceMinutes: Number.isSafeInteger(sfCfg.cadenceMinutes) ? sfCfg.cadenceMinutes : 60,
    configPollMinutes: Number.isSafeInteger(sfCfg.configPollMinutes) ? sfCfg.configPollMinutes : 30,
    taskName: typeof sfCfg.taskName === 'string' && sfCfg.taskName ? sfCfg.taskName : 'Aperture-Switchframe-Supervisor',
    taskMode: sfCfg.taskMode === 'reconcile' ? 'reconcile' : 'supervisor',
    ...(gateway ? { gateway } : {}),
  };
}

function validateSpecForRender(spec) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    throw new Error('Bootstrap spec must be a JSON object');
  }
  if (!spec.suites || typeof spec.suites !== 'object' || Object.keys(spec.suites).length === 0) {
    throw new Error('Bootstrap spec must declare at least one suite');
  }
  if (!spec.product || typeof spec.product.repo !== 'string') {
    throw new Error('Bootstrap spec must declare product.repo');
  }
  assertBootstrapScriptSafe(JSON.stringify(spec), 'bootstrap spec');
}

// Encodes spec as base64 JSON so shell/PowerShell scripts never struggle with quoting or escaping,
// and keeps generated scripts 100% pure ASCII (safe on both Windows PowerShell 5.1 and 7+).
function encodeSpecBase64(spec) {
  return Buffer.from(JSON.stringify(spec), 'utf8').toString('base64');
}

export function renderWindowsBootstrapScript(spec) {
  validateSpecForRender(spec);
  const specB64 = encodeSpecBase64(spec);
  const suiteList = Object.keys(spec.suites).join(', ');
  const productRepo = spec.product.repo;
  const productBranch = spec.product.branch || 'main';
  const lines = [
    '<#',
    '.SYNOPSIS',
    `  Idempotent, secret-free Windows bootstrap for Switchframe + ${suiteList}.`,
    '.DESCRIPTION',
    '  Generated by `aperture gantry bootstrap-scripts emit`.',
    '  Installs or reconciles Switchframe, enrolls declared suites and optional loadout,',
    '  configures the Gateway connector using an on-demand local token (zero secrets in sync root),',
    '  ensures a local Ed25519 SSH client key, publishes a non-secret state/<machineId>/bootstrap.json',
    '  receipt, and starts the Switchframe Supervisor.',
    '  After bootstrap completes, run `aperture maintain` to drain queued elevated tasks in one UAC prompt.',
    '#>',
    '[CmdletBinding()]',
    'param(',
    '  [string]$MachineId = \'\',',
    '  [switch]$AllowUac',
    ')',
    '',
    'Set-StrictMode -Version Latest',
    '$ErrorActionPreference = \'Stop\'',
    '',
    `$SpecBase64 = '${specB64}'`,
    '$Spec = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($SpecBase64)) | ConvertFrom-Json',
    '',
    'function Resolve-Exe([string]$Name, [string[]]$ExtraPaths = @()) {',
    '  $cmd = Get-Command $Name -ErrorAction SilentlyContinue',
    '  if ($cmd) { return $cmd.Source }',
    '  foreach ($p in $ExtraPaths) {',
    '    if ($p -and (Test-Path $p)) { return $p }',
    '  }',
    '  return $null',
    '}',
    '',
    '$nodeExe = Resolve-Exe \'node\' @(',
    '  "$env:ProgramFiles\\nodejs\\node.exe",',
    '  "${env:ProgramFiles(x86)}\\nodejs\\node.exe"',
    ')',
    'if (-not $nodeExe) { throw \'Node.js (v22+) is required on PATH before running bootstrap-windows.ps1.\' }',
    '',
    '$gitExe = Resolve-Exe \'git\' @(',
    '  "$env:ProgramFiles\\Git\\cmd\\git.exe",',
    '  "$env:LOCALAPPDATA\\Programs\\Git\\cmd\\git.exe"',
    ')',
    'if (-not $gitExe) { throw \'Git is required on PATH before running bootstrap-windows.ps1.\' }',
    '',
    '$sfRoot = Join-Path $env:LOCALAPPDATA \'.aperture\\switchframe\'',
    '$sfBinDir = Join-Path $env:LOCALAPPDATA \'.aperture\\bin\'',
    '$existingCfgPath = Join-Path $sfRoot \'config.json\'',
    '$dispatchPath = Join-Path $sfRoot \'bin\\dispatch.mjs\'',
    '',
    'if (-not $MachineId -and (Test-Path $existingCfgPath)) {',
    '  try {',
    '    $ec = Get-Content $existingCfgPath -Raw | ConvertFrom-Json',
    '    if ($ec.PSObject.Properties.Name -contains \'loadout\' -and $ec.loadout -and $ec.loadout.machineId) {',
    '      $MachineId = [string]$ec.loadout.machineId',
    '    }',
    '  } catch {}',
    '}',
    'if (-not $MachineId) {',
    '  $cn = ($env:COMPUTERNAME -as [string]).Trim().ToLowerInvariant()',
    '  if ($cn -match \'^cpc-\') {',
    '    $entered = (Read-Host "Enter canonical Aperture machineId for this host ($env:COMPUTERNAME)").Trim().ToLowerInvariant()',
    '    if (-not $entered) { throw \'A canonical machineId is required.\' }',
    '    $MachineId = $entered',
    '  } else {',
    '    $MachineId = $cn',
    '  }',
    '}',
    'if ($MachineId -notmatch \'^[a-z0-9][a-z0-9._-]{0,63}$\') {',
    '  throw "Invalid MachineId \'$MachineId\'."',
    '}',
    '',
    'Write-Host "==> Bootstrapping Switchframe & Aperture suites for \'$MachineId\' ($env:COMPUTERNAME)..." -ForegroundColor Cyan',
    '',
    '# 1. Build portable Switchframe config.json for this host and bootstrap or reconcile.',
    '$suitesObj = [ordered]@{}',
    'foreach ($prop in $Spec.suites.PSObject.Properties) {',
    '  $sid = $prop.Name',
    '  $pol = $prop.Value',
    '  $entry = [ordered]@{ mode = $pol.mode }',
    '  if ($pol.PSObject.Properties.Name -contains \'repo\' -and $pol.repo) { $entry.repo = $pol.repo }',
    '  if ($pol.PSObject.Properties.Name -contains \'branch\' -and $pol.branch) { $entry.branch = $pol.branch }',
    '  if ($pol.PSObject.Properties.Name -contains \'pin\' -and $pol.pin) { $entry.pin = $pol.pin }',
    '  if ($pol.PSObject.Properties.Name -contains \'folder\' -and $pol.folder) { $entry.folder = $pol.folder }',
    '  $entry.installRoot = (Join-Path $env:LOCALAPPDATA $sid)',
    '  $suitesObj[$sid] = $entry',
    '}',
    '$sfConfigObj = [ordered]@{',
    '  format            = 1',
    '  product           = $Spec.product',
    '  suites            = $suitesObj',
    '  harnessOverlays   = if ($Spec.PSObject.Properties.Name -contains \'harnessOverlays\' -and $Spec.harnessOverlays) { $Spec.harnessOverlays } else { @{} }',
    '  cadenceMinutes    = [int]$Spec.cadenceMinutes',
    '  configPollMinutes = [int]$Spec.configPollMinutes',
    '  taskName          = [string]$Spec.taskName',
    '  taskMode          = [string]$Spec.taskMode',
    '  cache             = [ordered]@{ autoGc = $true }',
    '}',
    'if ($Spec.PSObject.Properties.Name -contains \'loadout\' -and $Spec.loadout) {',
    '  $sfConfigObj.loadout = [ordered]@{',
    '    machineId     = $MachineId',
    '    source        = $Spec.loadout.source',
    '    allowedSuites = @{}',
    '  }',
    '}',
    '',
    '$tmpDir = Join-Path $env:TEMP ("aperture-sf-bootstrap-" + [guid]::NewGuid().ToString(\'N\').Substring(0, 8))',
    'New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null',
    'try {',
    '  $tmpCfg = Join-Path $tmpDir \'config.json\'',
    '  $cfgJson = ($sfConfigObj | ConvertTo-Json -Depth 10)',
    '  [System.IO.File]::WriteAllText($tmpCfg, $cfgJson, [System.Text.UTF8Encoding]::new($false))',
    '  if (-not (Test-Path $dispatchPath)) {',
    '    Write-Host \'  [1/5] Fetching Switchframe manager and running bootstrap...\'',
    '    $sfClone = Join-Path $tmpDir \'switchframe\'',
    `    & $gitExe clone --depth 1 --branch '${productBranch}' '${productRepo}' $sfClone`,
    '    if ($LASTEXITCODE -ne 0) { throw \'git clone of aperture-switchframe failed.\' }',
    '    $bootArgs = @((Join-Path $sfClone \'runtime\\cli.mjs\'), \'bootstrap\', $tmpCfg, \'--root\', $sfRoot)',
    '    if (-not $AllowUac) { $bootArgs += \'--no-uac\' }',
    '    & $nodeExe @bootArgs',
    '    if ($LASTEXITCODE -ne 0) { throw \'Switchframe bootstrap failed.\' }',
    '  } else {',
    '    Write-Host \'  [1/5] Switchframe already installed; updating config and reconciling suites...\'',
    '    [System.IO.File]::WriteAllText($existingCfgPath, $cfgJson, [System.Text.UTF8Encoding]::new($false))',
    '    & $nodeExe $dispatchPath reconcile --root $sfRoot',
    '    if ($LASTEXITCODE -ne 0) { throw \'Switchframe reconcile failed.\' }',
    '  }',
    '} finally {',
    '  Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue',
    '}',
    '',
    'if ($env:PATH -notlike "*$sfBinDir*") { $env:PATH = "$sfBinDir;$env:PATH" }',
    '',
    '# 2 & 3. Configure local Gateway connector (if declared in spec; zero secrets stored in sync root).',
    'if ($Spec.PSObject.Properties.Name -contains \'gateway\' -and $Spec.gateway) {',
    '  $gw = $Spec.gateway',
    '  $ns = [string]$gw.namespace',
    '  $apDataDir = Join-Path $env:LOCALAPPDATA \'aperture-harness\\data\'',
    '  $apConnDir = Join-Path $env:LOCALAPPDATA \'aperture-harness\\state\\gateway-connector\'',
    '  New-Item -ItemType Directory -Path $apDataDir, $apConnDir -Force | Out-Null',
    '  $tokFile = Join-Path $apDataDir ([string]$gw.auth.tokenFileName)',
    '  if (-not (Test-Path $tokFile) -or -not (Get-Content $tokFile -Raw -ErrorAction SilentlyContinue).Trim()) {',
    '    $fetched = \'\'',
    '    if ($gw.PSObject.Properties.Name -contains \'tokenFetch\' -and $gw.tokenFetch -and $gw.tokenFetch.kind -eq \'suite-app\') {',
    '      Write-Host "  [2/5] Fetching Gateway bearer token via $($gw.tokenFetch.suite)/$($gw.tokenFetch.app)..."',
    '      try {',
    '        $fetchArgs = @($dispatchPath, \'run-app\', \'--suite\', [string]$gw.tokenFetch.suite, \'--app\', [string]$gw.tokenFetch.app, \'--\') + @($gw.tokenFetch.args)',
    '        $rawOut = & $nodeExe @fetchArgs 2>$null',
    '        if ($LASTEXITCODE -eq 0 -and $rawOut) {',
    '          $fetched = (($rawOut | Select-Object -Last 1) -as [string]).Trim()',
    '        }',
    '      } catch {}',
    '    }',
    '    if (-not $fetched) {',
    '      Write-Host "  [2/5] Prompting for Gateway bearer token for namespace \'$ns\' (input masked)..."',
    '      $sec = Read-Host "Paste the Gateway bearer token for \'$ns\' (masked)" -AsSecureString',
    '      $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)',
    '      try { $fetched = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim() }',
    '      finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }',
    '    }',
    '    if (-not $fetched) { throw \'Gateway bearer token is required to configure gateway-connector.json.\' }',
    '    [System.IO.File]::WriteAllText($tokFile, $fetched, [System.Text.Encoding]::ASCII)',
    '  } else {',
    '    Write-Host "  [2/5] Preserving existing local Gateway token at $tokFile."',
    '  }',
    '',
    '  Write-Host "  [3/5] Writing gateway-connector.json for \'$MachineId\' (namespace \'$ns\')..."',
    '  $connCfgPath = Join-Path $apConnDir \'gateway-connector.json\'',
    '  $existingAdminPort = $null',
    '  if (Test-Path $connCfgPath) {',
    '    try {',
    '      $oldConn = Get-Content $connCfgPath -Raw | ConvertFrom-Json',
    '      if ($oldConn.ssh -and $oldConn.ssh.PSObject.Properties.Name -contains \'adminPort\' -and $oldConn.ssh.adminPort) {',
    '        $existingAdminPort = [int]$oldConn.ssh.adminPort',
    '      }',
    '    } catch {}',
    '  }',
    '  $carrierOut = [ordered]@{ type = [string]$gw.carrier.type }',
    '  if ($gw.carrier.PSObject.Properties.Name -contains \'command\' -and $gw.carrier.command) {',
    '    $carrierOut.command = if ($gw.carrier.command -eq \'{NODE_EXE}\') { $nodeExe } else { [string]$gw.carrier.command }',
    '  }',
    '  if ($gw.carrier.PSObject.Properties.Name -contains \'args\' -and $gw.carrier.args) {',
    '    $resolvedArgs = @()',
    '    foreach ($a in @($gw.carrier.args)) {',
    '      $resolvedArgs += if ([string]$a -eq \'{DISPATCH_PATH}\') { $dispatchPath } else { [string]$a }',
    '    }',
    '    $carrierOut.args = $resolvedArgs',
    '  }',
    '  if ($gw.carrier.PSObject.Properties.Name -contains \'url\' -and $gw.carrier.url) { $carrierOut.url = [string]$gw.carrier.url }',
    '  $watchOut = @()',
    '  if ($gw.PSObject.Properties.Name -contains \'watchFiles\' -and $gw.watchFiles) {',
    '    foreach ($wf in @($gw.watchFiles)) {',
    '      if ([string]$wf -match \'^\\{SUITE_ROOT:([a-z0-9][a-z0-9_-]{0,63})\\}/(.+)$\') {',
    '        $watchOut += (Join-Path (Join-Path $env:LOCALAPPDATA $Matches[1]) ($Matches[2] -replace \'/\', \'\\\'))',
    '      }',
    '    }',
    '  }',
    '  $sshOut = [ordered]@{ userPort = [int]$gw.ssh.userPort }',
    '  if ($gw.ssh.PSObject.Properties.Name -contains \'trustedAdminKeys\' -and $gw.ssh.trustedAdminKeys) {',
    '    $sshOut.trustedAdminKeys = $gw.ssh.trustedAdminKeys',
    '  }',
    '  if ($existingAdminPort) { $sshOut.adminPort = $existingAdminPort }',
    '  $connObj = [ordered]@{',
    '    schemaVersion = 1',
    '    machineId     = $MachineId',
    '    namespace     = $ns',
    '    carrier       = $carrierOut',
    '    auth          = [ordered]@{ scheme = [string]$gw.auth.scheme; tokenFile = $tokFile }',
    '    watchFiles    = $watchOut',
    '    ssh           = $sshOut',
    '  }',
    '  $connJson = ($connObj | ConvertTo-Json -Depth 10)',
    '  [System.IO.File]::WriteAllText($connCfgPath, $connJson, [System.Text.UTF8Encoding]::new($false))',
    '} else {',
    '  Write-Host \'  [2-3/5] No Gateway connector declared in bootstrap spec; skipping.\'',
    '}',
    '',
    '# 4. Ensure local SSH client Ed25519 key exists and publish non-secret bootstrap receipt.',
    'Write-Host \'  [4/5] Ensuring local SSH client key and publishing non-secret bootstrap receipt...\'',
    '$keyDir = Join-Path $HOME \'.gateway-ssh-mesh\\config\'',
    '$keyPath = Join-Path $keyDir \'client_ed25519\'',
    '$pubPath = "$keyPath.pub"',
    'if (-not (Test-Path $pubPath)) {',
    '  New-Item -ItemType Directory -Path $keyDir -Force | Out-Null',
    '  $sshKeygen = Resolve-Exe \'ssh-keygen\' @("$env:SystemRoot\\System32\\OpenSSH\\ssh-keygen.exe")',
    '  if ($sshKeygen) {',
    '    & $sshKeygen -t ed25519 -N \'""\' -f $keyPath -C "$env:USERNAME@$env:COMPUTERNAME" | Out-Null',
    '  }',
    '}',
    '$pubKey = if (Test-Path $pubPath) { (Get-Content $pubPath -Raw).Trim() } else { \'\' }',
    '',
    '$syncRoot = $null',
    'if ($PSScriptRoot -and (Split-Path $PSScriptRoot -Leaf) -eq \'scripts\') {',
    '  $syncRoot = Split-Path $PSScriptRoot -Parent',
    '}',
    'if (-not $syncRoot) {',
    '  foreach ($k in @(\'OneDriveCommercial\', \'OneDrive\', \'OneDriveConsumer\')) {',
    '    $v = [Environment]::GetEnvironmentVariable($k)',
    '    if ($v -and (Test-Path (Join-Path $v \'Apps\\Aperture\'))) { $syncRoot = Join-Path $v \'Apps\\Aperture\'; break }',
    '  }',
    '}',
    'if ($syncRoot) {',
    '  $stateDir = Join-Path $syncRoot "state\\$MachineId"',
    '  New-Item -ItemType Directory -Path $stateDir -Force | Out-Null',
    '  $receiptJson = ([ordered]@{',
    '    schemaVersion  = 1',
    '    machineId      = $MachineId',
    '    computerName   = $env:COMPUTERNAME',
    '    platform       = \'win32\'',
    '    sshPublicKey   = $pubKey',
    '    bootstrappedAt = (Get-Date).ToUniversalTime().ToString(\'o\')',
    '  } | ConvertTo-Json -Depth 4)',
    '  [System.IO.File]::WriteAllText((Join-Path $stateDir \'bootstrap.json\'), $receiptJson, [System.Text.UTF8Encoding]::new($false))',
    '}',
    '',
    '# 5. Start Switchframe Supervisor.',
    'Write-Host \'  [5/5] Starting Switchframe Supervisor...\'',
    '& $nodeExe $dispatchPath start-supervisor --root $sfRoot | Out-Null',
    '',
    'Write-Host \'\'',
    'Write-Host "==> Bootstrap complete for \'$MachineId\'!" -ForegroundColor Green',
    'Write-Host \'Next step: run `aperture maintain` in a normal shell to drain queued elevated tasks in a single UAC prompt.\' -ForegroundColor Yellow',
    '',
  ];
  const script = lines.join('\r\n');
  assertBootstrapScriptSafe(script, 'bootstrap-windows.ps1');
  return script;
}

export function renderPosixBootstrapScript(spec) {
  validateSpecForRender(spec);
  const specB64 = encodeSpecBase64(spec);
  const suiteList = Object.keys(spec.suites).join(', ');
  const productRepo = spec.product.repo;
  const productBranch = spec.product.branch || 'main';
  const lines = [
    '#!/usr/bin/env bash',
    '# Idempotent, secret-free macOS/Linux bootstrap for Switchframe + ' + suiteList,
    '# Generated by `aperture gantry bootstrap-scripts emit`.',
    'set -euo pipefail',
    '',
    'MACHINE_ID=""',
    'while [[ $# -gt 0 ]]; do',
    '  case "$1" in',
    '    --machine) MACHINE_ID="${2:-}"; shift 2 ;;',
    '    *) echo "Usage: bootstrap-posix.sh [--machine <machineId>]" >&2; exit 2 ;;',
    '  esac',
    'done',
    '',
    `SPEC_B64='${specB64}'`,
    'NODE_EXE="$(command -v node || true)"',
    'GIT_EXE="$(command -v git || true)"',
    'if [[ -z "$NODE_EXE" ]]; then echo "Node.js (v22+) is required on PATH." >&2; exit 1; fi',
    'if [[ -z "$GIT_EXE" ]]; then echo "Git is required on PATH." >&2; exit 1; fi',
    '',
    'SF_ROOT="$HOME/.aperture/switchframe"',
    'SF_BIN_DIR="$HOME/.aperture/bin"',
    'EXISTING_CFG="$SF_ROOT/config.json"',
    'DISPATCH_PATH="$SF_ROOT/bin/dispatch.mjs"',
    '',
    'if [[ -z "$MACHINE_ID" && -f "$EXISTING_CFG" ]]; then',
    '  MACHINE_ID="$("$NODE_EXE" -e \'const fs=require("fs");try{const c=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));console.log(c.loadout?.machineId||"");}catch{}\' "$EXISTING_CFG")"',
    'fi',
    'if [[ -z "$MACHINE_ID" ]]; then',
    '  RAW_HOST="$(hostname -s 2>/dev/null || hostname)"',
    '  MACHINE_ID="$(printf \'%s\' "$RAW_HOST" | tr \'[:upper:]\' \'[:lower:]\' | sed -E \'s/[^a-z0-9._-]+/-/g; s/^-+//; s/-+$//\')"',
    'fi',
    'if [[ ! "$MACHINE_ID" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]]; then',
    '  echo "Invalid machineId: $MACHINE_ID" >&2; exit 1',
    'fi',
    '',
    'echo "==> Bootstrapping Switchframe & Aperture suites for \'$MACHINE_ID\'..."',
    'TMP_DIR="$(mktemp -d)"',
    'trap \'rm -rf "$TMP_DIR"\' EXIT',
    'TMP_CFG="$TMP_DIR/config.json"',
    '',
    '"$NODE_EXE" -e \'',
    'const fs = require("fs"); const path = require("path");',
    'const spec = JSON.parse(Buffer.from(process.argv[1], "base64").toString("utf8"));',
    'const machineId = process.argv[2]; const home = process.env.HOME;',
    'const suites = {};',
    'for (const [sid, pol] of Object.entries(spec.suites)) {',
    '  suites[sid] = { ...pol, installRoot: path.join(home, ".local", "share", sid) };',
    '}',
    'const cfg = {',
    '  format: 1, product: spec.product, suites,',
    '  ...(spec.loadout ? { loadout: { machineId, source: spec.loadout.source, allowedSuites: {} } } : {}),',
    '  harnessOverlays: spec.harnessOverlays || {},',
    '  cadenceMinutes: spec.cadenceMinutes || 60,',
    '  configPollMinutes: spec.configPollMinutes || 30,',
    '  taskName: spec.taskName || "Aperture-Switchframe-Supervisor",',
    '  taskMode: spec.taskMode || "supervisor",',
    '  cache: { autoGc: true },',
    '};',
    'fs.writeFileSync(process.argv[3], JSON.stringify(cfg, null, 2) + "\\n");',
    '\' "$SPEC_B64" "$MACHINE_ID" "$TMP_CFG"',
    '',
    'if [[ ! -f "$DISPATCH_PATH" ]]; then',
    '  echo "  [1/5] Fetching Switchframe manager and running bootstrap..."',
    `  "$GIT_EXE" clone --depth 1 --branch '${productBranch}' '${productRepo}' "$TMP_DIR/switchframe"`,
    '  "$NODE_EXE" "$TMP_DIR/switchframe/runtime/cli.mjs" bootstrap "$TMP_CFG" --root "$SF_ROOT"',
    'else',
    '  echo "  [1/5] Switchframe already installed; updating config and reconciling suites..."',
    '  cp "$TMP_CFG" "$EXISTING_CFG"',
    '  "$NODE_EXE" "$DISPATCH_PATH" reconcile --root "$SF_ROOT"',
    'fi',
    '',
    'export PATH="$SF_BIN_DIR:$PATH"',
    '',
    'HAS_GW="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway?"1":"0");\' "$SPEC_B64")"',
    'if [[ "$HAS_GW" == "1" ]]; then',
    '  AP_DATA="$HOME/.local/share/aperture-harness/data"',
    '  AP_CONN="$HOME/.local/share/aperture-harness/state/gateway-connector"',
    '  mkdir -p "$AP_DATA" "$AP_CONN"',
    '  GW_NS="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway.namespace);\' "$SPEC_B64")"',
    '  TOK_NAME="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway.auth.tokenFileName);\' "$SPEC_B64")"',
    '  TOK_FILE="$AP_DATA/$TOK_NAME"',
    '  if [[ ! -s "$TOK_FILE" ]]; then',
    '    FETCHED=""',
    '    TF_SUITE="$("$NODE_EXE" -e \'const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));console.log(s.gateway.tokenFetch?.suite||"");\' "$SPEC_B64")"',
    '    if [[ -n "$TF_SUITE" ]]; then',
    '      echo "  [2/5] Fetching Gateway bearer token via suite helper..."',
    '      FETCHED="$("$NODE_EXE" -e \'const cp=require("child_process");const s=JSON.parse(Buffer.from(process.argv[1],"base64").toString("utf8"));const tf=s.gateway.tokenFetch;const r=cp.spawnSync(process.execPath,[process.argv[2],"run-app","--suite",tf.suite,"--app",tf.app,"--",...(tf.args||[])],{encoding:"utf8"});if(r.status===0&&r.stdout){const lines=r.stdout.trim().split(/\\r?\\n/);console.log(lines[lines.length-1].trim());}\' "$SPEC_B64" "$DISPATCH_PATH" || true)"',
    '    fi',
    '    if [[ -z "$FETCHED" ]]; then',
    '      read -r -s -p "Paste Gateway bearer token for \'$GW_NS\' (masked): " FETCHED',
    '      echo ""',
    '    fi',
    '    if [[ -z "$FETCHED" ]]; then echo "Gateway bearer token is required." >&2; exit 1; fi',
    '    umask 077',
    '    printf \'%s\' "$FETCHED" > "$TOK_FILE"',
    '  else',
    '    echo "  [2/5] Preserving existing local Gateway token at $TOK_FILE."',
    '  fi',
    '  echo "  [3/5] Writing gateway-connector.json for \'$MACHINE_ID\' (namespace \'$GW_NS\')..."',
    '  "$NODE_EXE" -e \'',
    'const fs = require("fs"); const path = require("path");',
    'const spec = JSON.parse(Buffer.from(process.argv[1], "base64").toString("utf8"));',
    'const [,, machineId, nodeExe, dispatchPath, tokFile, connPath] = process.argv;',
    'const gw = spec.gateway; const home = process.env.HOME;',
    'let adminPort = null;',
    'if (fs.existsSync(connPath)) { try { const old = JSON.parse(fs.readFileSync(connPath, "utf8")); if (old.ssh?.adminPort) adminPort = Number(old.ssh.adminPort); } catch {} }',
    'const carrier = { type: gw.carrier.type };',
    'if (gw.carrier.command) carrier.command = gw.carrier.command === "{NODE_EXE}" ? nodeExe : gw.carrier.command;',
    'if (Array.isArray(gw.carrier.args)) carrier.args = gw.carrier.args.map(a => a === "{DISPATCH_PATH}" ? dispatchPath : a);',
    'if (gw.carrier.url) carrier.url = gw.carrier.url;',
    'const watchFiles = (gw.watchFiles || []).map(w => {',
    '  const m = w.match(/^\\{SUITE_ROOT:([a-z0-9][a-z0-9_-]{0,63})\\}\\/(.+)$/);',
    '  return m ? path.join(home, ".local", "share", m[1], m[2]) : null;',
    '}).filter(Boolean);',
    'const ssh = { userPort: gw.ssh.userPort, ...(gw.ssh.trustedAdminKeys ? { trustedAdminKeys: gw.ssh.trustedAdminKeys } : {}), ...(adminPort ? { adminPort } : {}) };',
    'const obj = { schemaVersion: 1, machineId, namespace: gw.namespace, carrier, auth: { scheme: gw.auth.scheme, tokenFile: tokFile }, watchFiles, ssh };',
    'fs.writeFileSync(connPath, JSON.stringify(obj, null, 2) + "\\n");',
    '\' "$SPEC_B64" "$MACHINE_ID" "$NODE_EXE" "$DISPATCH_PATH" "$TOK_FILE" "$AP_CONN/gateway-connector.json"',
    'else',
    '  echo "  [2-3/5] No Gateway connector declared in bootstrap spec; skipping."',
    'fi',
    '',
    'echo "  [4/5] Ensuring local SSH client key and publishing non-secret bootstrap receipt..."',
    'KEY_DIR="$HOME/.gateway-ssh-mesh/config"',
    'KEY_PATH="$KEY_DIR/client_ed25519"',
    'if [[ ! -f "$KEY_PATH.pub" ]]; then',
    '  mkdir -p "$KEY_DIR"',
    '  if command -v ssh-keygen >/dev/null 2>&1; then',
    '    ssh-keygen -t ed25519 -N "" -f "$KEY_PATH" -C "${USER:-user}@$(hostname)" >/dev/null',
    '  fi',
    'fi',
    'PUB_KEY=""',
    'if [[ -f "$KEY_PATH.pub" ]]; then PUB_KEY="$(tr -d \'\\r\\n\' < "$KEY_PATH.pub")"; fi',
    'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
    'SYNC_ROOT=""',
    'if [[ "$(basename "$SCRIPT_DIR")" == "scripts" ]]; then SYNC_ROOT="$(dirname "$SCRIPT_DIR")"; fi',
    'if [[ -n "$SYNC_ROOT" ]]; then',
    '  mkdir -p "$SYNC_ROOT/state/$MACHINE_ID"',
    '  "$NODE_EXE" -e \'const fs=require("fs");const os=require("os");fs.writeFileSync(process.argv[1],JSON.stringify({schemaVersion:1,machineId:process.argv[2],computerName:os.hostname(),platform:process.platform,sshPublicKey:process.argv[3],bootstrappedAt:new Date().toISOString()},null,2)+"\\n");\' "$SYNC_ROOT/state/$MACHINE_ID/bootstrap.json" "$MACHINE_ID" "$PUB_KEY"',
    'fi',
    '',
    'echo "  [5/5] Starting Switchframe Supervisor..."',
    '"$NODE_EXE" "$DISPATCH_PATH" start-supervisor --root "$SF_ROOT" >/dev/null',
    'echo ""',
    'echo "==> Bootstrap complete for \'$MACHINE_ID\'!"',
    'echo "Next step: run \`aperture maintain\` in a normal shell to drain queued elevated tasks with at most one sudo prompt."',
    '',
  ];
  const script = lines.join('\n');
  assertBootstrapScriptSafe(script, 'bootstrap-posix.sh');
  return script;
}

export function emitBootstrapScripts({
  syncRoot,
  spec,
  platforms = ['win32', 'posix'],
  dryRun = false,
} = {}) {
  if (!syncRoot || typeof syncRoot !== 'string') {
    throw new Error('A valid syncRoot directory is required to emit bootstrap scripts');
  }
  validateSpecForRender(spec);
  const resolvedRoot = resolve(syncRoot);
  const scriptsDir = resolveContainedPath(resolvedRoot, 'scripts');
  const rendered = {};
  if (platforms.includes('win32')) {
    rendered['bootstrap-windows.ps1'] = { content: renderWindowsBootstrapScript(spec), mode: null };
  }
  if (platforms.includes('posix')) {
    rendered['bootstrap-posix.sh'] = { content: renderPosixBootstrapScript(spec), mode: 0o755 };
  }

  const fileEntries = {};
  for (const [name, item] of Object.entries(rendered)) {
    const buf = Buffer.from(item.content, 'utf8');
    fileEntries[name] = {
      sha256: sha256Hex(buf),
      bytes: buf.length,
    };
  }

  const manifest = {
    schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    specSummary: {
      productRepo: spec.product.repo,
      productBranch: spec.product.branch || 'main',
      suites: Object.keys(spec.suites).sort(),
      loadoutRepo: spec.loadout?.source?.repo || null,
      gatewayNamespace: spec.gateway?.namespace || null,
      hasTokenFetch: Boolean(spec.gateway?.tokenFetch),
    },
    files: fileEntries,
  };

  const manifestPath = resolveContainedPath(scriptsDir, 'bootstrap-manifest.json');
  if (!dryRun) {
    assertNotSymlink(resolvedRoot);
    mkdirSync(scriptsDir, { recursive: true });
    assertNotSymlink(scriptsDir);
    for (const [name, item] of Object.entries(rendered)) {
      const dest = resolveContainedPath(scriptsDir, name);
      atomicWriteText(dest, item.content, { mode: item.mode });
    }
    writeVersionedStateAtomic(manifestPath, manifest, { schemaVersion: BOOTSTRAP_MANIFEST_SCHEMA_VERSION });
  }

  return {
    event: dryRun ? 'bootstrap-scripts-dry-run' : 'bootstrap-scripts-emitted',
    ok: true,
    syncRoot: resolvedRoot,
    scriptsDir,
    manifestPath,
    manifest,
  };
}

export function readBootstrapScriptsStatus(syncRoot) {
  if (!syncRoot || typeof syncRoot !== 'string') {
    return { ok: false, syncRoot: null, emitted: false, reason: 'sync-root-unavailable', files: {} };
  }
  const resolvedRoot = resolve(syncRoot);
  const scriptsDir = join(resolvedRoot, 'scripts');
  const manifestPath = join(scriptsDir, 'bootstrap-manifest.json');
  if (!existsSync(manifestPath)) {
    return { ok: true, syncRoot: resolvedRoot, emitted: false, manifestPath, files: {} };
  }
  const manifest = readVersionedState(manifestPath, { label: 'bootstrap-manifest.json' });
  const files = {};
  let allMatch = true;
  for (const [name, meta] of Object.entries(manifest.files || {})) {
    const full = resolveContainedPath(scriptsDir, name);
    if (!existsSync(full)) {
      files[name] = { exists: false, matchesManifest: false, expectedSha256: meta.sha256, actualSha256: null };
      allMatch = false;
      continue;
    }
    assertNotSymlink(full);
    const actualSha256 = sha256Hex(readFileSync(full));
    const matches = actualSha256 === meta.sha256;
    if (!matches) allMatch = false;
    files[name] = { exists: true, matchesManifest: matches, expectedSha256: meta.sha256, actualSha256 };
  }
  return {
    ok: allMatch,
    syncRoot: resolvedRoot,
    emitted: true,
    inSync: allMatch,
    generatedAt: manifest.generatedAt || null,
    specSummary: manifest.specSummary || null,
    manifestPath,
    files,
  };
}

export function readBootstrapReceipts(syncRoot) {
  if (!syncRoot || typeof syncRoot !== 'string') {
    return { ok: false, syncRoot: null, receipts: [] };
  }
  const resolvedRoot = resolve(syncRoot);
  const stateDir = join(resolvedRoot, 'state');
  if (!existsSync(stateDir)) {
    return { ok: true, syncRoot: resolvedRoot, receipts: [] };
  }
  const receipts = [];
  for (const entry of readdirSync(stateDir).sort()) {
    let validId;
    try { validId = assertValidMachineId(entry); } catch { continue; }
    const hostDir = join(stateDir, validId);
    const dirSt = lstatSync(hostDir, { throwIfNoEntry: false });
    if (!dirSt || !dirSt.isDirectory() || dirSt.isSymbolicLink()) continue;
    const receiptPath = join(hostDir, 'bootstrap.json');
    const fileSt = lstatSync(receiptPath, { throwIfNoEntry: false });
    if (!fileSt || !fileSt.isFile() || fileSt.isSymbolicLink()) continue;
    try {
      const raw = readFileSync(receiptPath, 'utf8');
      assertBootstrapScriptSafe(raw, `bootstrap receipt (${validId})`);
      const parsed = JSON.parse(raw);
      receipts.push({
        machineId: typeof parsed.machineId === 'string' ? parsed.machineId : validId,
        computerName: typeof parsed.computerName === 'string' ? parsed.computerName : null,
        platform: typeof parsed.platform === 'string' ? parsed.platform : null,
        sshPublicKey: typeof parsed.sshPublicKey === 'string' ? parsed.sshPublicKey : '',
        bootstrappedAt: typeof parsed.bootstrappedAt === 'string' ? parsed.bootstrappedAt : null,
        path: receiptPath,
      });
    } catch (err) {
      receipts.push({ machineId: validId, error: err.message, path: receiptPath });
    }
  }
  return { ok: receipts.every(r => !r.error), syncRoot: resolvedRoot, receipts };
}
