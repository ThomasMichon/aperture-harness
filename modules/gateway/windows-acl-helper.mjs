import { spawn, spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';

const DEFAULT_TIMEOUT_MS = 8000;
const IDLE_SHUTDOWN_MS = 10_000;

const POWERSHELL_LOOP_SCRIPT = `
$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
while (($line = [Console]::In.ReadLine()) -ne $null) {
  if ([string]::IsNullOrWhiteSpace($line)) { continue }
  $id = 0
  try {
    $parts = $line.Split([char]9)
    if ($parts.Length -ne 4) { throw 'Malformed ACL request' }
    $id = [int]$parts[0]
    $op = $parts[1]
    $directoryOnly = $parts[2] -eq '1'
    $path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($parts[3]))
    if ($op -eq 'staging') {
      $acl = [Security.AccessControl.DirectorySecurity]::new()
      $acl.SetAccessRuleProtection($true, $false)
      $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
      $acl.AddAccessRule($rule)
      [IO.Directory]::SetAccessControl($path, $acl)
    } elseif ($op -eq 'database') {
      $dir = [IO.Path]::GetDirectoryName($path)
      $allowedPaths = @($path, "$path-wal", "$path-shm", "$path-journal")
      $acl = [IO.Directory]::GetAccessControl($dir)
      $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
      $ownerOnly = $rules.Count -eq 1 -and $acl.AreAccessRulesProtected -and
        $rules[0].IdentityReference -eq $user -and
        $rules[0].AccessControlType -eq 'Allow' -and
        $rules[0].FileSystemRights -eq 'FullControl' -and
        $rules[0].InheritanceFlags.HasFlag([Security.AccessControl.InheritanceFlags]::ObjectInherit) -and
        $rules[0].PropagationFlags -eq 'None'
      if (!$ownerOnly) {
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
          if ($allowedPaths -notcontains $entry) { throw 'Shared database directory is not already owner-only' }
        }
        $privateDir = [Security.AccessControl.DirectorySecurity]::new()
        $privateDir.SetAccessRuleProtection($true, $false)
        $privateDir.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
          $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        [IO.Directory]::SetAccessControl($dir, $privateDir)
      }
      if (-not $directoryOnly) {
        foreach ($file in $allowedPaths) {
          if (![IO.File]::Exists($file)) { continue }
          $privateFile = [Security.AccessControl.FileSecurity]::new()
          $privateFile.SetAccessRuleProtection($true, $false)
          $privateFile.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user, 'FullControl', 'Allow'))
          [IO.File]::SetAccessControl($file, $privateFile)
        }
      }
    } elseif ($op -eq 'verify-file-owner-only') {
      $rules = [IO.File]::GetAccessControl($path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
      if (!$rules.Count -or @($rules | Where-Object { $_.IdentityReference -ne $user }).Count) {
        throw 'File ACL is not owner-only'
      }
    } elseif ($op -eq 'verify-database-owner-only') {
      $dir = [IO.Path]::GetDirectoryName($path)
      $dirRules = [IO.Directory]::GetAccessControl($dir).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
      if ($dirRules.Count -ne 1 -or $dirRules[0].IdentityReference -ne $user) { throw 'Database dir ACL is not owner-only' }
      foreach ($f in @($path, "$path-wal", "$path-shm")) {
        $fRules = [IO.File]::GetAccessControl($f).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if ($fRules.Count -ne 1 -or $fRules[0].IdentityReference -ne $user) { throw 'Database file ACL is not owner-only' }
      }
    } else {
      throw 'Unsupported ACL operation'
    }
    [Console]::Out.WriteLine(('{"id":' + $id + ',"ok":true}'))
  } catch {
    [Console]::Out.WriteLine(('{"id":' + $id + ',"ok":false}'))
  }
  [Console]::Out.Flush()
}
`.trim();

const ENCODED_LOOP_SCRIPT = Buffer.from(POWERSHELL_LOOP_SCRIPT, 'utf16le').toString('base64');

function formatRequestLine({ id, op, directoryOnly, pathB64 }) {
  if (op !== 'staging' && op !== 'database' && op !== 'verify-file-owner-only' && op !== 'verify-database-owner-only') {
    throw new Error('Unsupported ACL operation');
  }
  return `${id}\t${op}\t${directoryOnly ? '1' : '0'}\t${pathB64}\n`;
}

function resolvePowerShellPath() {
  const root = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  return join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

function runDirectFallback({ op, path, directoryOnly = false, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  const payload = formatRequestLine({
    id: 1,
    op,
    pathB64: Buffer.from(String(path), 'utf16le').toString('base64'),
    directoryOnly: Boolean(directoryOnly),
  });
  const res = spawnSync(resolvePowerShellPath(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', ENCODED_LOOP_SCRIPT], {
    input: payload,
    windowsHide: true,
    timeout: timeoutMs,
    encoding: 'utf8',
  });
  if (res.error || res.status !== 0) return false;
  const lines = String(res.stdout || '').split(/\r?\n/u).map(l => l.trim()).filter(Boolean);
  if (lines.length !== 1) return false;
  try {
    const parsed = JSON.parse(lines[0]);
    return parsed?.id === 1 && parsed?.ok === true;
  } catch {
    return false;
  }
}

if (!isMainThread && parentPort && workerData?.apertureWindowsAclWorker === true) {
  const pidSlot = workerData?.pidSlot instanceof Int32Array ? workerData.pidSlot : null;
  let child = null;
  let childExe = null;
  let stdoutBuf = '';
  let pending = null;
  let idleTimer = null;

  const setChildPid = pid => {
    if (pidSlot) Atomics.store(pidSlot, 0, Number.isSafeInteger(pid) && pid > 0 ? pid : 0);
  };

  const clearChildPid = pid => {
    if (pidSlot && Number.isSafeInteger(pid) && pid > 0) Atomics.compareExchange(pidSlot, 0, pid, 0);
  };

  const clearIdleTimer = () => {
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };

  const replyPending = ok => {
    if (!pending) return;
    const { signal } = pending;
    pending = null;
    Atomics.store(signal, 0, ok ? 1 : 2);
    Atomics.notify(signal, 0, 1);
  };

  const stopChild = () => {
    clearIdleTimer();
    const current = child;
    child = null;
    childExe = null;
    stdoutBuf = '';
    if (current) {
      const pid = current.pid;
      try { current.stdin?.end(); } catch {}
      try { current.kill(); } catch {}
      clearChildPid(pid);
    }
    replyPending(false);
  };

  const armIdleTimer = () => {
    clearIdleTimer();
    idleTimer = setTimeout(() => {
      if (!pending) stopChild();
    }, IDLE_SHUTDOWN_MS);
    idleTimer.unref?.();
  };

  const ensureChild = exePath => {
    if (child && childExe === exePath && child.exitCode === null && !child.killed) return child;
    stopChild();
    childExe = exePath;
    stdoutBuf = '';
    const proc = spawn(exePath, ['-NoProfile', '-NonInteractive', '-EncodedCommand', ENCODED_LOOP_SCRIPT], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    child = proc;
    setChildPid(proc.pid);
    proc.stdin.on('error', () => {
      if (child === proc) stopChild();
    });
    proc.stderr.on('data', () => {});
    proc.stderr.on('error', () => {});
    proc.stdout.setEncoding('utf8');
    proc.stdout.on('data', chunk => {
      if (child !== proc) return;
      stdoutBuf += chunk;
      let idx;
      while ((idx = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, idx).trim();
        stdoutBuf = stdoutBuf.slice(idx + 1);
        if (!line) continue;
        if (!pending) {
          stopChild();
          return;
        }
        let parsed = null;
        try { parsed = JSON.parse(line); } catch {}
        if (!parsed || parsed.id !== pending.id || typeof parsed.ok !== 'boolean') {
          stopChild();
          return;
        }
        const ok = parsed.ok;
        replyPending(ok);
        armIdleTimer();
      }
    });
    proc.stdout.on('error', () => {
      if (child === proc) stopChild();
    });
    proc.once('error', () => {
      if (child === proc) stopChild();
    });
    proc.once('exit', () => {
      clearChildPid(proc.pid);
      if (child === proc) {
        child = null;
        childExe = null;
        stdoutBuf = '';
        clearIdleTimer();
        replyPending(false);
      }
    });
    return proc;
  };

  parentPort.on('message', msg => {
    if (msg?.type === 'shutdown') {
      stopChild();
      return;
    }
    const { id, op, pathB64, directoryOnly, exePath, signal } = msg;
    if (pending) {
      stopChild();
    }
    clearIdleTimer();
    try {
      const proc = ensureChild(exePath);
      pending = { id, signal };
      proc.stdin.write(formatRequestLine({ id, op, pathB64, directoryOnly: Boolean(directoryOnly) }));
    } catch {
      pending = { id, signal };
      stopChild();
    }
  });
  parentPort.on('close', stopChild);
  process.on('uncaughtException', stopChild);
}

let sharedWorker = null;
let sharedPidSlot = null;
let nextRequestId = 0;
let activeSignal = null;
let workerSpawns = 0;
let workerCalls = 0;
let fallbackCalls = 0;

function wakeActiveSignal() {
  const sig = activeSignal;
  if (!sig) return;
  activeSignal = null;
  Atomics.store(sig, 0, 2);
  Atomics.notify(sig, 0, 1);
}

function resetWorker() {
  const current = sharedWorker;
  const pidSlot = sharedPidSlot;
  sharedWorker = null;
  sharedPidSlot = null;
  if (pidSlot) {
    const pid = Atomics.exchange(pidSlot, 0, 0);
    if (pid > 0) {
      try { process.kill(pid); } catch {}
    }
  }
  if (current) {
    try { current.postMessage({ type: 'shutdown' }); } catch {}
    try { current.terminate(); } catch {}
  }
  wakeActiveSignal();
}

function getWorker() {
  if (sharedWorker) return sharedWorker;
  const pidSlot = new Int32Array(new SharedArrayBuffer(4));
  const worker = new Worker(new URL(import.meta.url), { execArgv: [], workerData: { apertureWindowsAclWorker: true, pidSlot } });
  worker.unref();
  worker.once('error', () => {
    if (sharedWorker === worker) {
      sharedWorker = null;
      sharedPidSlot = null;
    }
    const pid = Atomics.exchange(pidSlot, 0, 0);
    if (pid > 0) {
      try { process.kill(pid); } catch {}
    }
    wakeActiveSignal();
  });
  worker.once('exit', () => {
    if (sharedWorker === worker) {
      sharedWorker = null;
      sharedPidSlot = null;
    }
    const pid = Atomics.exchange(pidSlot, 0, 0);
    if (pid > 0) {
      try { process.kill(pid); } catch {}
    }
    wakeActiveSignal();
  });
  sharedWorker = worker;
  sharedPidSlot = pidSlot;
  workerSpawns += 1;
  return worker;
}

let exitHookRegistered = false;
function registerExitHook() {
  if (exitHookRegistered) return;
  exitHookRegistered = true;
  process.once('exit', resetWorker);
}

export function runWindowsAclOp({ op, path, directoryOnly = false, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  if (process.platform !== 'win32') return true;
  if (!isMainThread || typeof SharedArrayBuffer !== 'function') {
    fallbackCalls += 1;
    return runDirectFallback({ op, path, directoryOnly, timeoutMs });
  }
  workerCalls += 1;
  registerExitHook();
  const exePath = resolvePowerShellPath();
  const id = ++nextRequestId;
  const pathB64 = Buffer.from(String(path), 'utf16le').toString('base64');
  const signal = new Int32Array(new SharedArrayBuffer(4));
  try {
    const worker = getWorker();
    activeSignal = signal;
    worker.postMessage({ id, op, pathB64, directoryOnly: Boolean(directoryOnly), exePath, signal });
    const waitResult = Atomics.wait(signal, 0, 0, timeoutMs);
    if (activeSignal === signal) activeSignal = null;
    if (waitResult === 'timed-out') {
      resetWorker();
      return false;
    }
    return Atomics.load(signal, 0) === 1;
  } catch {
    resetWorker();
    return false;
  } finally {
    if (activeSignal === signal) activeSignal = null;
  }
}

export function getWindowsAclHelperStats() {
  return { workerSpawns, workerCalls, fallbackCalls };
}

export function shutdownWindowsAclHelper() {
  resetWorker();
}
