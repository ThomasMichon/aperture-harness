#!/usr/bin/env node
/**
 * Two-tier timed test runner for aperture-harness.
 * - Tier 1 (`--tier unit`, default): fast pure-unit tests in a sandboxed per-run env,
 *   reporting exact leaf-test wall times and enforcing budgets.json.
 * - Tier 2 (`--tier container`): runs tests inside a disposable rootless Podman container
 *   with the repo mounted read-only (zero writes to host checkout or user state).
 */

import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { run as runNodeTests } from 'node:test';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const HYGIENE_SCRIPT = join(REPO_ROOT, 'tools', 'hygiene-lint.mjs');
const CLI_ENTRY = join(REPO_ROOT, 'modules', 'gateway', 'cli.mjs');
// Heavy OS-process/disk suites (synchronous=FULL SQLite, Git, PowerShell ACLs, Named Pipes) that run uncontended
// on Windows to prevent storage-flush contention, while the 28 remaining suites run with bounded concurrency.
const WINDOWS_SERIAL_UNIT_FILES = new Set([
  join(REPO_ROOT, 'tools', 'test-whole-system-backups.mjs'),
  join(REPO_ROOT, 'tools', 'test-fencing-and-broker.mjs'),
  join(REPO_ROOT, 'tools', 'test-control-plane.mjs'),
  join(REPO_ROOT, 'tools', 'test-agenda-scheduler.mjs'),
  join(REPO_ROOT, 'tools', 'test-compute-pools.mjs'),
  join(REPO_ROOT, 'tools', 'test-forum-and-steering-cards.mjs'),
  join(REPO_ROOT, 'tools', 'test-forge-prs.mjs'),
  join(REPO_ROOT, 'tools', 'test-multiforge-prs.mjs'),
  join(REPO_ROOT, 'tools', 'test-gateway.mjs'),
  join(REPO_ROOT, 'tools', 'test-gateway-state.mjs'),
  join(REPO_ROOT, 'tools', 'test-routines-and-inbox.mjs'),
  join(REPO_ROOT, 'tools', 'test-tier2-tier3-storage.mjs'),
]);
const UNIT_FILES = [
  join(REPO_ROOT, 'tools', 'test-gateway.mjs'),
  join(REPO_ROOT, 'tools', 'test-gateway-state.mjs'),
  join(REPO_ROOT, 'tools', 'test-postgres-store.mjs'),
  join(REPO_ROOT, 'tools', 'test-tier2-tier3-storage.mjs'),
  join(REPO_ROOT, 'tools', 'test-artifact-store.mjs'),
  join(REPO_ROOT, 'tools', 'test-whole-system-backups.mjs'),
  join(REPO_ROOT, 'tools', 'test-control-plane.mjs'),
  join(REPO_ROOT, 'tools', 'test-ahp.mjs'),
  join(REPO_ROOT, 'tools', 'test-venue-tool-muxing.mjs'),
  join(REPO_ROOT, 'tools', 'test-ahp-noncore-muxer.mjs'),
  join(REPO_ROOT, 'tools', 'test-ssh-and-broker.mjs'),
  join(REPO_ROOT, 'tools', 'test-containers.mjs'),
  join(REPO_ROOT, 'tools', 'test-container-rollout.mjs'),
  join(REPO_ROOT, 'tools', 'test-gantry.mjs'),
  join(REPO_ROOT, 'tools', 'test-marketplace-plugin.mjs'),
  join(REPO_ROOT, 'tools', 'test-blueprint.mjs'),
  join(REPO_ROOT, 'tools', 'test-projected-machine-venues.mjs'),
  join(REPO_ROOT, 'tools', 'test-host-guidance-reload.mjs'),
  join(REPO_ROOT, 'tools', 'test-thread-custody-disposal.mjs'),
  join(REPO_ROOT, 'tools', 'test-agenda-scheduler.mjs'),
  join(REPO_ROOT, 'tools', 'test-agent-queues.mjs'),
  join(REPO_ROOT, 'tools', 'test-fleet-steward.mjs'),
  join(REPO_ROOT, 'tools', 'test-routines-and-inbox.mjs'),
  join(REPO_ROOT, 'tools', 'test-forum-and-steering-cards.mjs'),
  join(REPO_ROOT, 'tools', 'test-routing-intake.mjs'),
  join(REPO_ROOT, 'tools', 'test-router-moderator-distiller.mjs'),
  join(REPO_ROOT, 'tools', 'test-maintenance.mjs'),
  join(REPO_ROOT, 'tools', 'test-vault.mjs'),
  join(REPO_ROOT, 'tools', 'test-bridge.mjs'),
  join(REPO_ROOT, 'tools', 'test-chamber.mjs'),
  join(REPO_ROOT, 'tools', 'test-search.mjs'),
  join(REPO_ROOT, 'tools', 'test-chronicle.mjs'),
  join(REPO_ROOT, 'tools', 'test-telemetry.mjs'),
  join(REPO_ROOT, 'tools', 'test-fencing-and-broker.mjs'),
  join(REPO_ROOT, 'tools', 'test-session-logging.mjs'),
  join(REPO_ROOT, 'tools', 'test-telemetry-pod.mjs'),
  join(REPO_ROOT, 'tools', 'test-multiforge-prs.mjs'),
  join(REPO_ROOT, 'tools', 'test-forge-prs.mjs'),
  join(REPO_ROOT, 'tools', 'test-gateway-web-ui.mjs'),
  join(REPO_ROOT, 'tools', 'test-compute-pools.mjs'),
];
const CONTAINER_FILES = [join(REPO_ROOT, 'tools', 'test-venue-process-boundary-container.mjs')];

const INTEGRATION_FILES = [
  join(REPO_ROOT, 'tools', 'test-routines-and-inbox-integration.mjs'),
  join(REPO_ROOT, 'tools', 'test-thread-custody-disposal-integration.mjs'),
];

function parseArgs(argv) {
  const opts = { tier: 'unit', ci: false, report: null, skipStartup: false, inContainer: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--tier' && argv[i + 1]) opts.tier = argv[++i];
    else if (a === '--ci') opts.ci = true;
    else if (a === '--report' && argv[i + 1]) opts.report = argv[++i];
    else if (a === '--no-startup-check') opts.skipStartup = true;
    else if (a === '--in-container') opts.inContainer = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

const ALLOWED_OS_ENV_KEYS = new Set([
  'PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'COMMONPROGRAMFILES',
  'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS',
  'LANG', 'LC_ALL', 'TERM', 'TZ', 'CI', 'GITHUB_ACTIONS',
]);

function buildSandboxedEnv(sandboxRoot) {
  const home = join(sandboxRoot, 'home');
  const localAppData = join(sandboxRoot, 'localappdata');
  const appData = join(sandboxRoot, 'appdata');
  const runtimeDir = join(sandboxRoot, 'run');
  const tmp = join(sandboxRoot, 'tmp');
  const gitConfig = join(sandboxRoot, 'gitconfig');
  for (const d of [home, localAppData, appData, runtimeDir, tmp]) mkdirSync(d, { recursive: true });
  writeFileSync(gitConfig, '[core]\n  autocrlf = false\n');

  const overrides = {
    HOME: home,
    USERPROFILE: home,
    LOCALAPPDATA: localAppData,
    APPDATA: appData,
    XDG_CONFIG_HOME: join(home, '.config'),
    XDG_STATE_HOME: join(home, '.local', 'state'),
    XDG_DATA_HOME: join(home, '.local', 'share'),
    XDG_RUNTIME_DIR: runtimeDir,
    TEMP: tmp,
    TMP: tmp,
    TMPDIR: tmp,
    GIT_CONFIG_GLOBAL: gitConfig,
    GIT_CONFIG_NOSYSTEM: '1',
    APERTURE_TEST_SANDBOX: sandboxRoot,
  };

  // Inherit only required OS runtime variables so caller credentials (AZURE_CONFIG_DIR, SSH_AUTH_SOCK, etc.) never leak.
  const overrideUpper = new Set(Object.keys(overrides).map(k => k.toUpperCase()));
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    if (!ALLOWED_OS_ENV_KEYS.has(upper) || overrideUpper.has(upper)) continue;
    env[k] = v;
  }
  Object.assign(env, overrides);
  return env;
}

export function resolvePlatformBudget(entry, platform = process.platform, fallback = 120000) {
  if (typeof entry === 'number' && Number.isFinite(entry) && entry > 0) return entry;
  if (entry && typeof entry === 'object') {
    const val = entry[platform] ?? entry.default;
    if (typeof val === 'number' && Number.isFinite(val) && val > 0) return val;
  }
  return fallback;
}

function extractStringAndTemplateLiterals(sourceText) {
  const literals = [];
  const n = sourceText.length;
  let i = 0;

  function scanQuoted(quote) {
    const start = i++;
    while (i < n) {
      const ch = sourceText[i];
      if (ch === '\\') { i += 2; continue; }
      if (ch === quote || ch === '\n' || ch === '\r') {
        if (ch === quote) i++;
        break;
      }
      i++;
    }
    return sourceText.slice(start, i);
  }

  function scanTemplate() {
    const start = i++;
    while (i < n) {
      const ch = sourceText[i];
      if (ch === '\\') { i += 2; continue; }
      if (ch === '`') { i++; break; }
      if (ch === '$' && sourceText[i + 1] === '{') {
        i += 2;
        let depth = 1;
        while (i < n && depth > 0) {
          const c = sourceText[i];
          if (c === "'" || c === '"') { scanQuoted(c); continue; }
          if (c === '`') { scanTemplate(); continue; }
          if (c === '{') depth++;
          else if (c === '}') depth--;
          i++;
        }
        continue;
      }
      i++;
    }
    return sourceText.slice(start, i);
  }

  function scanRegex() {
    i++; // consume opening '/'
    let inClass = false;
    while (i < n) {
      const ch = sourceText[i];
      if (ch === '\\') { i += 2; continue; }
      if (ch === '\n' || ch === '\r') break;
      if (ch === '[') inClass = true;
      else if (ch === ']') inClass = false;
      else if (ch === '/' && !inClass) { i++; break; }
      i++;
    }
  }

  let prevSig = '';
  while (i < n) {
    const ch = sourceText[i];
    if (ch === '/' && sourceText[i + 1] === '/') {
      i += 2;
      while (i < n && sourceText[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && sourceText[i + 1] === '*') {
      i += 2;
      while (i < n && !(sourceText[i] === '*' && sourceText[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === '/' && (!prevSig || '=(,:;[!&|?{}~+-*^%'.includes(prevSig))) {
      scanRegex();
      prevSig = '/';
      continue;
    }
    if (ch === "'" || ch === '"') {
      literals.push(scanQuoted(ch));
      prevSig = ch;
      continue;
    }
    if (ch === '`') {
      literals.push(scanTemplate());
      prevSig = '`';
      continue;
    }
    if (!/\s/u.test(ch)) prevSig = ch;
    i++;
  }
  return literals;
}

export function checkWindowsAclPerfAntiPattern(sourceText) {
  // Read-only NTFS owner-only ACL verification scripts in tests must reuse the warm windows-acl-helper worker
  // (`runWindowsAclOp({ op: 'verify-file-owner-only' | 'verify-database-owner-only' })`) instead of cold-spawning
  // powershell.exe. Scan complete top-level string/template literals (including nested ${...} interpolations)
  // independently so unrelated SetAccessControl calls elsewhere in a file cannot mask a read-only cold check.
  if (!/powershell\.exe/iu.test(sourceText)) return false;
  for (const snippet of extractStringAndTemplateLiterals(sourceText)) {
    if (/GetAccessControl/iu.test(snippet) && /GetAccessRules/iu.test(snippet) && !/SetAccessControl/iu.test(snippet)) {
      return true;
    }
  }
  return false;
}

function runPerfGuard(repoRoot = REPO_ROOT) {
  const t0 = performance.now();
  const toolsDir = join(repoRoot, 'tools');
  const offenders = [];
  for (const name of readdirSync(toolsDir)) {
    if (!name.startsWith('test-') || !name.endsWith('.mjs')) continue;
    const text = readFileSync(join(toolsDir, name), 'utf8');
    if (checkWindowsAclPerfAntiPattern(text)) {
      offenders.push(`tools/${name}`);
    }
  }
  const ms = Number((performance.now() - t0).toFixed(2));
  return {
    name: 'CI performance guard (warm Windows ACL worker reuse)',
    file: 'tools/run-tests.mjs',
    tier: 'unit',
    status: offenders.length === 0 ? 'pass' : 'fail',
    durationMs: ms,
    error: offenders.length === 0
      ? null
      : `Read-only PowerShell GetAccessControl spawn(s) found in ${offenders.join(', ')}; reuse runWindowsAclOp({ op: 'verify-file-owner-only' })`,
  };
}

function runHygieneLint(env) {
  const t0 = performance.now();
  const res = spawnSync(process.execPath, [HYGIENE_SCRIPT], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 15000,
  });
  const ms = Number((performance.now() - t0).toFixed(2));
  return {
    name: 'public hygiene lint',
    file: 'tools/hygiene-lint.mjs',
    tier: 'unit',
    status: !res.error && res.status === 0 ? 'pass' : 'fail',
    durationMs: ms,
    error: res.error ? res.error.message : (res.status !== 0 ? (res.stderr || res.stdout || `exit ${res.status}`).trim() : null),
  };
}

function measureCliStartup(env, sandboxRoot, runs = 3) {
  const sshDir = join(sandboxRoot, 'home', '.ssh');
  mkdirSync(sshDir, { recursive: true });
  const samples = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    const res = spawnSync(process.execPath, [CLI_ENTRY, 'ssh-config', '--audit', '--ssh-dir', sshDir], {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 15000,
    });
    const ms = Number((performance.now() - t0).toFixed(2));
    if (res.error) throw res.error;
    if (res.status !== 0) {
      throw new Error(`CLI startup probe failed (exit=${res.status}): ${res.stderr || res.stdout}`);
    }
    samples.push(ms);
  }
  return { bestMs: Math.min(...samples), samples };
}

function runInContainer(opts) {
  if (opts.report) {
    throw new Error('--report is not supported with --tier container (read-only workspace mount)');
  }
  const testImage = process.env.APERTURE_TEST_IMAGE || 'aperture-harness-test:local';
  if (!process.env.APERTURE_TEST_IMAGE) {
    const inspect = spawnSync('podman', ['image', 'exists', testImage], { stdio: 'ignore', windowsHide: true });
    if (inspect.status !== 0) {
      const build = spawnSync('podman', [
        'build', '-t', testImage, '-f', join(REPO_ROOT, 'tools', 'Containerfile.test'), REPO_ROOT,
      ], { stdio: 'inherit', windowsHide: true });
      if (build.error || build.status !== 0) {
        console.error(`Failed to build Git-equipped test image "${testImage}": ${build.error?.message || `exit=${build.status}`}`);
        process.exit(1);
      }
    }
  }
  const args = [
    'run', '--rm', '--network=none',
    '-v', `${REPO_ROOT}:/workspace:ro`,
    '--tmpfs', '/tmp:rw,size=256m',
    '--tmpfs', '/aperture-test-fixtures:rw,size=32m,mode=0755',
    '-e', 'HOME=/tmp/home',
    '-e', 'TMPDIR=/tmp',
    '-w', '/workspace',
    testImage,
    'node', 'tools/run-tests.mjs', '--tier', 'unit', '--in-container',
    ...(opts.ci ? ['--ci'] : []),
    ...(opts.skipStartup ? ['--no-startup-check'] : []),
  ];
  const res = spawnSync('podman', args, { stdio: 'inherit', windowsHide: true });
  if (res.error) {
    console.error(`Container tier requires rootless Podman: ${res.error.message}`);
    process.exit(1);
  }
  process.exit(res.status ?? 1);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.tier === 'container') {
    runInContainer(opts);
    return;
  }
  if (opts.tier !== 'unit') {
    throw new Error(`Unsupported --tier "${opts.tier}" (expected: unit | container)`);
  }
  const files = opts.inContainer ? [...UNIT_FILES, ...INTEGRATION_FILES, ...CONTAINER_FILES] : UNIT_FILES;

  const budgets = JSON.parse(readFileSync(join(REPO_ROOT, 'budgets.json'), 'utf8'));
  const suiteMaxMs = resolvePlatformBudget(budgets.suiteMaxMs, process.platform, 120000);
  const fileMaxMs = resolvePlatformBudget(budgets.fileMaxMs, process.platform, 45000);
  const sandboxRoot = mkdtempSync(join(tmpdir(), 'aperture-harness-sandbox-'));
  const sandboxEnv = buildSandboxedEnv(sandboxRoot);
  const savedEnv = { ...process.env };
  const startedAt = performance.now();

  try {
    for (const k of Object.keys(process.env)) delete process.env[k];
    Object.assign(process.env, sandboxEnv);
    if (opts.inContainer) process.env.APERTURE_CONTAINER_FIXTURE_ROOT = '/aperture-test-fixtures';

    const leafCases = [runHygieneLint(sandboxEnv), runPerfGuard(REPO_ROOT)];
    const suiteFailures = [];
    const expectedFiles = new Map(files.map(f => [relative(REPO_ROOT, f).replaceAll('\\', '/'), 0]));
    const activeStacks = new Map();
    const cpus = typeof availableParallelism === 'function' ? availableParallelism() : 1;
    // Cap at 2 concurrent files so multi-core CI runners overlap I/O without starving per-test budgets.
    const concurrency = Math.max(1, Math.min(2, cpus));
    const batches = process.platform === 'win32'
      ? [
          { files: files.filter(f => !WINDOWS_SERIAL_UNIT_FILES.has(f)), concurrency },
          { files: files.filter(f => WINDOWS_SERIAL_UNIT_FILES.has(f)), concurrency: 1 },
        ].filter(b => b.files.length > 0)
      : [{ files, concurrency }];

    for (const batch of batches) {
      const elapsed = performance.now() - startedAt;
      const remainingTimeout = Math.max(1000, Math.ceil(suiteMaxMs - elapsed));
      const stream = runNodeTests({
        files: batch.files,
        concurrency: batch.concurrency,
        timeout: remainingTimeout,
      });

      for await (const ev of stream) {
        if (ev.type === 'test:start') {
          const fKey = ev.data.file || '(unknown)';
          const stack = activeStacks.get(fKey) || [];
          const top = stack[stack.length - 1];
          if (top && ev.data.nesting > top.nesting) top.hasSubtests = true;
          stack.push({ name: ev.data.name, nesting: ev.data.nesting, hasSubtests: false });
          activeStacks.set(fKey, stack);
        } else if (ev.type === 'test:pass' || ev.type === 'test:fail') {
          const fKey = ev.data.file || '(unknown)';
          const stack = activeStacks.get(fKey) || [];
          let entry = null;
          for (let idx = stack.length - 1; idx >= 0; idx--) {
            if (stack[idx].name === ev.data.name && stack[idx].nesting === ev.data.nesting) {
              entry = stack.splice(idx, 1)[0];
              break;
            }
          }
          const isSuite = ev.data.details?.type === 'suite' || Boolean(entry?.hasSubtests);
          const isFileWrapper = ev.data.file && ev.data.name === ev.data.file;
          const ms = Number((ev.data.details?.duration_ms ?? 0).toFixed(2));
          const fileRel = ev.data.file ? relative(REPO_ROOT, ev.data.file).replaceAll('\\', '/') : '(unknown)';
          if (isSuite || isFileWrapper) {
            if (ev.type === 'test:fail') {
              suiteFailures.push({ name: ev.data.name, file: fileRel, error: ev.data.details?.error?.message || 'suite/file failed' });
            }
            continue;
          }
          if (!ev.data.skip && !ev.data.todo && expectedFiles.has(fileRel)) {
            expectedFiles.set(fileRel, expectedFiles.get(fileRel) + 1);
          }
          const isOsBoundary = ev.data.name.startsWith('[os-boundary]');
          leafCases.push({
            name: ev.data.name,
            file: fileRel,
            tier: isOsBoundary ? 'os-boundary' : 'unit',
            status: ev.type === 'test:pass' ? 'pass' : 'fail',
            durationMs: ms,
            error: ev.type === 'test:fail' ? (ev.data.details?.error?.message || 'failed') : null,
          });
        } else if (ev.type === 'test:stderr' && ev.data?.message) {
          process.stderr.write(ev.data.message);
        }
      }
    }
    for (const [fRel, count] of expectedFiles.entries()) {
      if (count === 0) suiteFailures.push({ name: fRel, file: fRel, error: 'executed 0 real non-skipped leaf tests' });
    }

    const startup = opts.skipStartup ? null : measureCliStartup(sandboxEnv, sandboxRoot, 3);
    const totalMs = Number((performance.now() - startedAt).toFixed(2));
    const startupLimit = resolvePlatformBudget(budgets.cliStartupMaxMs, process.platform, 300);
    const osBoundaryMax = budgets.osBoundaryTestMaxMs ?? 5000;

    const fileTotalsMap = new Map();
    for (const tc of leafCases) {
      if (!expectedFiles.has(tc.file)) continue;
      fileTotalsMap.set(tc.file, Number(((fileTotalsMap.get(tc.file) || 0) + tc.durationMs).toFixed(2)));
    }
    const fileTotals = [...fileTotalsMap.entries()]
      .map(([file, durationMs]) => ({ file, durationMs }))
      .sort((a, b) => b.durationMs - a.durationMs);

    const violations = [];
    if (leafCases.length <= 2) violations.push('No node:test leaf cases were discovered/executed.');
    for (const sf of suiteFailures) violations.push(`Suite error in ${sf.file} (${sf.name}): ${sf.error}`);
    for (const tc of leafCases) {
      if (tc.status !== 'pass') violations.push(`Test failed: [${tc.file}] ${tc.name} (${tc.error})`);
      const limit = tc.tier === 'os-boundary' ? osBoundaryMax : budgets.unitTestMaxMs;
      if (tc.durationMs > limit) {
        violations.push(`Per-test budget exceeded (${tc.tier}): [${tc.file}] ${tc.name} took ${tc.durationMs} ms > ${limit} ms`);
      }
    }
    for (const ft of fileTotals) {
      if (ft.durationMs > fileMaxMs) {
        violations.push(`Per-file budget exceeded (${process.platform}): [${ft.file}] summed ${ft.durationMs} ms > ${fileMaxMs} ms`);
      }
    }
    if (totalMs > suiteMaxMs) {
      violations.push(`Suite budget exceeded (${process.platform}): total ${totalMs} ms > ${suiteMaxMs} ms`);
    }
    if (startup && startup.bestMs > startupLimit) {
      violations.push(`CLI startup budget exceeded (${process.platform}): best ${startup.bestMs} ms > ${startupLimit} ms (samples: ${startup.samples.join(', ')})`);
    }

    const suiteUsagePct = Number(((totalMs / suiteMaxMs) * 100).toFixed(1));
    const suiteHeadroomMs = Number((suiteMaxMs - totalMs).toFixed(2));

    console.log(`\n=== aperture-harness test timings (${opts.tier}, ${process.platform}${opts.inContainer ? ', container' : ''}) ===`);
    for (const tc of leafCases) {
      const icon = tc.status === 'pass' ? 'PASS' : 'FAIL';
      console.log(`  [${icon}] ${String(tc.durationMs.toFixed(1)).padStart(7)} ms  ${tc.file} :: ${tc.name}`);
    }
    console.log(`\nTop 10 slowest files (per-file budget: ${fileMaxMs} ms):`);
    for (const ft of fileTotals.slice(0, 10)) {
      const pct = ((ft.durationMs / fileMaxMs) * 100).toFixed(0);
      console.log(`  ${String(ft.durationMs.toFixed(1)).padStart(8)} ms (${pct.padStart(3)}%)  ${ft.file}`);
    }
    console.log(`Total: ${totalMs} ms / ${suiteMaxMs} ms (${suiteUsagePct}% used, headroom ${suiteHeadroomMs} ms, ${leafCases.length} checks)`);
    if (startup) {
      console.log(`CLI warm startup (best of ${startup.samples.length}): ${startup.bestMs} ms / ${startupLimit} ms (samples: ${startup.samples.join(', ')} ms)`);
    }

    const report = {
      schemaVersion: 1,
      suite: 'aperture-harness',
      tier: opts.tier,
      platform: process.platform,
      inContainer: opts.inContainer,
      passed: violations.length === 0,
      totalMs,
      suiteMaxMs,
      suiteHeadroomMs,
      suiteUsagePct,
      fileMaxMs,
      fileTotals,
      unitTestMaxMs: budgets.unitTestMaxMs,
      startup: startup ? { ...startup, limitMs: startupLimit } : null,
      tests: leafCases,
      violations,
    };

    if (opts.report) {
      mkdirSync(dirname(resolve(opts.report)), { recursive: true });
      writeFileSync(resolve(opts.report), `${JSON.stringify(report, null, 2)}\n`);
    }

    if (opts.ci && savedEnv.GITHUB_STEP_SUMMARY && existsSync(dirname(savedEnv.GITHUB_STEP_SUMMARY))) {
      const lines = [
        `### aperture-harness timings (\`${process.platform}\`, \`${opts.tier}\`)`,
        '',
        `**Total:** ${totalMs} ms / ${suiteMaxMs} ms (${suiteUsagePct}% used, headroom ${suiteHeadroomMs} ms)` +
          ` · **Per-file cap:** ${fileMaxMs} ms` +
          (startup ? ` · **CLI startup:** ${startup.bestMs} ms / ${startupLimit} ms` : ''),
        '',
        '#### Top 10 slowest files',
        '',
        '| File | Sum (ms) | % of file budget |',
        '|---|---:|---:|',
        ...fileTotals.slice(0, 10).map(ft => `| \`${ft.file}\` | ${ft.durationMs.toFixed(1)} | ${((ft.durationMs / fileMaxMs) * 100).toFixed(0)}% |`),
        '',
        '| Status | Tier | Duration (ms) | File | Test |',
        '|---|---|---:|---|---|',
        ...leafCases.map(tc => `| ${tc.status === 'pass' ? 'PASS' : 'FAIL'} | \`${tc.tier}\` | ${tc.durationMs.toFixed(1)} | \`${tc.file}\` | ${tc.name} |`),
        '',
      ];
      appendFileSync(savedEnv.GITHUB_STEP_SUMMARY, `${lines.join('\n')}\n`);
    }

    if (violations.length > 0) {
      console.error('\nBudget / test failures:');
      for (const v of violations) console.error(`  - ${v}`);
      process.exitCode = 1;
    }
  } finally {
    for (const k of Object.keys(process.env)) delete process.env[k];
    Object.assign(process.env, savedEnv);
    rmSync(sandboxRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(err => {
    console.error(err?.stack || String(err));
    process.exit(1);
  });
}
