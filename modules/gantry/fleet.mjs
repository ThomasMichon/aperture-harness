import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, posix as posixPath, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertContainerName, buildCleanEnv } from '../containers/manager.mjs';
import { assertValidName } from '../gateway/protocol.mjs';
import { readVersionedState } from '../state-contract.mjs';
import { deploySatelliteRole, SATELLITE_SPECS } from './satellites.mjs';

// Citadel Core: Kubernetes-esque Multi-Machine + Container Fleet Manager & Auto-Deployer.
// - Pluggable machine drivers (`local`, `ssh`, `azure-bastion`, and external CLI drivers such as CDE).
// - Declarative fleet reconciliation (`fleet.json`) with repeat-safe idempotency (`configHash` + `dedupeKey`).
// - Primary role deployer: Aperture Gateway container (build-before-teardown, rename-aside cutover
//   with automatic rollback, `/healthz` verification, and scoped managed-image pruning).

const SAFE_DRIVER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_DEDUPE_RE = /^[A-Za-z0-9._:-]{1,128}$/u;

export function assertValidDriverId(id) {
  if (typeof id !== 'string' || !SAFE_DRIVER_ID_RE.test(id)) {
    throw new Error(`Invalid Citadel machine driver id: "${id}"`);
  }
  return id;
}

export function defaultGatewaySourceDir() {
  return resolve(dirname(fileURLToPath(import.meta.url)), '..', 'gateway');
}

export function collectGatewayBuildFiles(gatewaySourceDir = defaultGatewaySourceDir()) {
  const srcDir = resolve(gatewaySourceDir);
  if (!existsSync(join(srcDir, 'Containerfile')) || !existsSync(join(srcDir, 'cli.mjs'))) {
    throw new Error(`Invalid Gateway source directory (expected Containerfile and cli.mjs): ${srcDir}`);
  }
  const stateContractPath = join(srcDir, '..', 'state-contract.mjs');
  if (!existsSync(stateContractPath)) {
    throw new Error(`Missing modules/state-contract.mjs alongside Gateway source directory: ${stateContractPath}`);
  }
  const files = {};
  files['Containerfile'] = readFileSync(join(srcDir, 'Containerfile'), 'utf8');
  files['modules/state-contract.mjs'] = readFileSync(stateContractPath, 'utf8');
  if (files.Containerfile.includes('COPY modules/excerpt-scrubber.mjs ')) {
    files['modules/excerpt-scrubber.mjs'] = readFileSync(join(srcDir, '..', 'excerpt-scrubber.mjs'), 'utf8');
  }
  for (const [name, dir] of [['gateway', srcDir], ['session-logging', join(srcDir, '..', 'session-logging')]]) {
    if (name !== 'gateway' && !files.Containerfile.includes(`COPY modules/${name} `)) continue;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.mjs')) {
        files[`modules/${name}/${entry.name}`] = readFileSync(join(dir, entry.name), 'utf8');
      }
    }
  }
  return files;
}

export function computeGatewayRoleConfigHash({
  containerName,
  port,
  path = '/gw',
  restart = 'unless-stopped',
  hubConfigJson,
  files,
}) {
  const h = createHash('sha256');
  h.update(JSON.stringify({ containerName, port, path, restart }));
  h.update('\0hub\0');
  h.update(hubConfigJson);
  for (const rel of Object.keys(files).sort()) {
    h.update('\0file\0');
    h.update(rel);
    h.update('\0');
    h.update(files[rel]);
  }
  return h.digest('hex').slice(0, 16);
}

// Remote/local Linux OCI reconciler script executed via `python3 -` with JSON payload on stdin.
// Zero secrets in argv/env; respects configurable `allowedEngines` policy (default: podman, nerdctl, docker).
export const REMOTE_GATEWAY_RECONCILER_PY = String.raw`
import errno, hashlib, json, os, shutil, subprocess, sys, time, urllib.request

payload = json.loads(sys.stdin.read())
action = payload["action"]
container_name = payload["containerName"]
port = int(payload["port"])
gw_path = payload.get("path", "/gw")

def detect_engine(preferred, allowed):
    if allowed is None:
        allowed = ["podman", "nerdctl", "docker"]
    valid = [e for e in allowed if e in ("podman", "nerdctl", "docker")]
    if not valid:
        raise RuntimeError("No supported OCI engines in allowedEngines policy")
    if preferred and preferred != "auto":
        if preferred not in valid:
            raise RuntimeError(f"OCI engine '{preferred}' is disallowed by configuration policy (allowed: {', '.join(valid)})")
        p = shutil.which(preferred)
        if not p:
            raise RuntimeError(f"Requested OCI engine not found: {preferred} (install via host gate, e.g. sudo apt-get install -y podman)")
        return preferred, p
    for cand in valid:
        p = shutil.which(cand)
        if p:
            return cand, p
    raise RuntimeError(f"No allowed OCI container engine found (allowed: {', '.join(valid)}; e.g. install Podman via host gate: sudo apt-get install -y podman)")

engine_name, engine_bin = detect_engine(payload.get("engine", "auto"), payload.get("allowedEngines"))

def run_oci(args, timeout=300):
    r = subprocess.run([engine_bin, *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()

def run_oci_ok(args, timeout=300):
    rc, out, err = run_oci(args, timeout=timeout)
    if rc != 0:
        raise RuntimeError(f"{engine_name} {args[0]} failed ({rc}): {err or out}")
    return out

def inspect_container(name):
    rc, out, err = run_oci(["inspect", "--type", "container", "--format", "json", name], timeout=20)
    if rc != 0:
        combined = f"{err}\n{out}".lower()
        if any(k in combined for k in ("no such", "not found", "unable to find")):
            return None
        raise RuntimeError(f"{engine_name} inspect failed ({rc}): {err or out}")
    data = json.loads(out)
    item = data[0] if isinstance(data, list) else data
    if not isinstance(item, dict):
        return None
    labels = (item.get("Config") or {}).get("Labels") or {}
    state = item.get("State") or {}
    return {
        "id": item.get("Id"),
        "name": (item.get("Name") or name).lstrip("/"),
        "image": (item.get("Config") or {}).get("Image"),
        "imageId": item.get("Image"),
        "running": bool(state.get("Running")),
        "status": state.get("Status") or "unknown",
        "managed": labels.get("aperture.managed") == "true",
        "namespace": labels.get("aperture.namespace"),
        "configHash": labels.get("aperture.configHash"),
        "dedupeKey": labels.get("aperture.dedupeKey"),
        "mounts": item.get("Mounts") or [],
    }

def probe_healthz(p, timeout_s=3):
    url = f"http://127.0.0.1:{p}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            ok = resp.status == 200 and body.get("ok") is True and body.get("protocol") == "aperture-gw/1"
            if payload.get("recoveryEpochId"):
                recovery = body.get("recovery") or {}
                ok = ok and recovery.get("interactiveReady") is True and recovery.get("recoveryEpochId") == payload["recoveryEpochId"]
            return ok, body
    except Exception as exc:
        return False, {"ok": False, "error": str(exc)}

existing = inspect_container(container_name)
namespace = payload.get("namespace") or "default"

if action == "inspect":
    healthy, hbody = probe_healthz(port, timeout_s=2) if (existing and existing["running"]) else (False, None)
    print(json.dumps({
        "engine": engine_name,
        "existing": existing,
        "healthy": healthy,
        "healthz": hbody,
    }))
    sys.exit(0)

if existing and not existing["managed"]:
    raise RuntimeError(f"Refusing to modify unmanaged container '{container_name}' (missing label aperture.managed=true)")

if existing:
    existing_ns = existing.get("namespace")
    if existing_ns and existing_ns != namespace:
        raise RuntimeError(f"Refusing to modify container '{container_name}' owned by namespace '{existing_ns}' (requested '{namespace}')")

config_hash = payload["configHash"]
role_dir = os.path.expanduser(f"~/.aperture/gantry/namespaces/{namespace}/roles/{payload['roleId']}")
adoption_path = os.path.join(role_dir, "restored-state.json")
adopting = bool(payload.get("restoredStateDir"))
if adopting:
    recovery_config = json.loads(payload["hubConfigJson"])
    layout_keys = ("backupDir", "machineId", "autoMigrate")
    adoption = {
        "schemaVersion": 1,
        "stateDir": payload["restoredStateDir"],
        "epoch": payload["recoveryEpochId"],
        "tier1File": os.path.basename((recovery_config.get("state") or {}).get("path", "gateway-state.json")),
        "state": {key: value for key, value in (recovery_config.get("state") or {}).items() if key in layout_keys},
        "artifactStoreDir": recovery_config.get("artifactStoreDir"),
        "workingWikiDir": recovery_config.get("workingWikiDir"),
    }
    forge_file = f"{adoption['tier1File']}.forges.sqlite"
    if os.path.isfile(os.path.join(adoption["stateDir"], forge_file)):
        adoption["forgeFile"] = forge_file
elif os.path.exists(adoption_path):
    with open(adoption_path, encoding="utf-8") as fh:
        adoption = json.load(fh)
else:
    adoption = None

if adoption is not None:
    state_dir = adoption.get("stateDir")
    tier1_file = adoption.get("tier1File", "gateway-state.json")
    if adoption.get("schemaVersion") != 1 or not isinstance(state_dir, str) or not os.path.isabs(state_dir) or not adoption.get("epoch") or tier1_file not in ("gateway-state.json", "state.json", "tier1-state.json"):
        raise RuntimeError("Invalid restored Gateway state binding; refusing to deploy against another state directory")
    for filename in (tier1_file, "recovery-state.json"):
        if not os.path.isfile(os.path.join(state_dir, filename)):
            raise RuntimeError(f"Restored Gateway {filename} is missing from its state mount")
    with open(os.path.join(state_dir, "recovery-state.json"), encoding="utf-8-sig") as fh:
        if json.load(fh).get("recoveryEpochId") != adoption["epoch"]:
            raise RuntimeError("Restored Gateway state mount has a different recovery epoch")
    cfg = json.loads(payload["hubConfigJson"])
    # Older bindings may contain superseded authorization. Only reuse layout defaults.
    saved_layout = {key: value for key, value in (adoption.get("state") or {}).items() if key in ("backupDir", "machineId", "autoMigrate")}
    cfg["state"] = {**saved_layout, **(cfg.get("state") or {}), "path": f"/var/lib/aperture-gateway/{tier1_file}"}
    cfg["recoveryStatePath"] = "/var/lib/aperture-gateway/recovery-state.json"
    forge_file = adoption.get("forgeFile")
    if forge_file is not None:
        if forge_file != f"{tier1_file}.forges.sqlite" or not os.path.isfile(os.path.join(state_dir, forge_file)):
            raise RuntimeError("Restored Gateway Forge SQLite database is missing from its state mount")
        cfg["forges"] = {**(cfg.get("forges") or {}), "storePath": f"/var/lib/aperture-gateway/{forge_file}"}
    wiki_dir = adoption.get("workingWikiDir")
    if "workingWikiDir" not in adoption and os.path.isdir(os.path.join(state_dir, "working-wiki.git")):
        wiki_dir = "/var/lib/aperture-gateway/working-wiki.git"
    if wiki_dir:
        cfg["workingWikiDir"] = wiki_dir
    cfg.pop("artifactStoreDir", None)
    if adoption.get("artifactStoreDir"):
        cfg["artifactStoreDir"] = adoption["artifactStoreDir"]
    payload["hubConfigJson"] = json.dumps(cfg, sort_keys=True)
    payload["stateMount"] = True
    payload["restoredStateDir"] = state_dir
    payload["recoveryEpochId"] = adoption["epoch"]
    config_hash = hashlib.sha256((config_hash + "\0" + state_dir + "\0" + adoption["epoch"] + "\0" + payload["hubConfigJson"]).encode()).hexdigest()[:16]

def replace_adoption(contents):
    adoption_tmp = f"{adoption_path}.tmp.{os.getpid()}"
    fd = os.open(adoption_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(contents)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(adoption_tmp, adoption_path)
    finally:
        try:
            os.unlink(adoption_tmp)
        except FileNotFoundError:
            pass

def sync_adoption_directory():
    try:
        dir_fd = os.open(role_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as err:
        if err.errno not in (errno.EISDIR, errno.EINVAL, errno.ENOTSUP, errno.EBADF) and not (
            os.name == "nt" and err.errno in (errno.EACCES, errno.EPERM)
        ):
            raise

def persist_adoption():
    if not adopting:
        return
    os.makedirs(role_dir, mode=0o700, exist_ok=True)
    try:
        with open(adoption_path, "rb") as fh:
            previous = fh.read()
    except FileNotFoundError:
        previous = None
    replace_adoption(json.dumps(adoption).encode("utf-8"))
    try:
        sync_adoption_directory()
    except OSError as publish_error:
        try:
            if previous is None:
                os.unlink(adoption_path)
            else:
                replace_adoption(previous)
            sync_adoption_directory()
        except OSError as rollback_error:
            raise RuntimeError(f"Could not roll back restored Gateway state binding: {rollback_error}") from publish_error
        raise

dedupe_key = payload.get("dedupeKey")
replace = bool(payload.get("replace", False))
if existing and existing["running"] and not replace:
    same_cfg = existing.get("configHash") == config_hash
    if adoption and same_cfg:
        same_cfg = any(
            mount.get("Destination") == "/var/lib/aperture-gateway"
            and mount.get("Source")
            and os.path.realpath(mount["Source"]) == os.path.realpath(adoption["stateDir"])
            for mount in existing["mounts"]
        )
    same_dedupe = not adoption and bool(dedupe_key) and existing.get("dedupeKey") == dedupe_key
    if same_cfg or same_dedupe:
        healthy, hbody = probe_healthz(port, timeout_s=3)
        if healthy:
            persist_adoption()
            print(json.dumps({
                "event": "unchanged",
                "engine": engine_name,
                "namespace": namespace,
                "containerName": container_name,
                "containerId": existing["id"],
                "image": existing["image"],
                "imageId": existing["imageId"],
                "configHash": existing["configHash"],
                "dedupeKey": existing["dedupeKey"],
                "matchedBy": "dedupeKey" if same_dedupe else "configHash",
                "port": port,
                "path": gw_path,
                "healthz": hbody,
            }))
            sys.exit(0)

ctx_dir = os.path.join(role_dir, "context")
os.makedirs(ctx_dir, mode=0o700, exist_ok=True)
os.chmod(role_dir, 0o700)

for rel, content in payload["files"].items():
    norm = os.path.normpath(rel)
    if norm.startswith("..") or os.path.isabs(norm):
        raise RuntimeError(f"Unsafe build context path: {rel}")
    dst = os.path.join(ctx_dir, norm)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.chmod(dst, 0o644)

# Per-revision config path keeps the existing container's mounted config intact so rollback restores original settings!
cfg_path = os.path.join(role_dir, f"gateway-hub-{config_hash}.json")
cfg_tmp = f"{cfg_path}.tmp.{os.getpid()}"
fd = os.open(cfg_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(payload["hubConfigJson"])
os.chmod(cfg_tmp, 0o600)
os.replace(cfg_tmp, cfg_path)

image_tag = f"aperture-gateway:{config_hash}"
run_oci_ok([
    "build", "-t", image_tag,
    "--label", "aperture.managed=true",
    "--label", f"aperture.namespace={namespace}",
    "--label", f"aperture.service={container_name}",
    "-f", os.path.join(ctx_dir, "Containerfile"),
    ctx_dir,
], timeout=300)
image_id = run_oci_ok(["image", "inspect", "--format", "{{.Id}}", image_tag], timeout=20).splitlines()[0].strip()

backup_name = f"{container_name}.prev-{int(time.time())}" if existing else None
restart_policy = payload.get("restart", "unless-stopped")
bind_host = payload.get("bindHost", "127.0.0.1")
create_args = [
    "create",
    "--name", container_name,
    "--restart", restart_policy,
    "--label", "aperture.managed=true",
    "--label", f"aperture.namespace={namespace}",
    "--label", f"aperture.service={container_name}",
    "--label", f"aperture.configHash={config_hash}",
]
if dedupe_key:
    create_args += ["--label", f"aperture.dedupeKey={dedupe_key}"]
if engine_name == "podman":
    create_args += ["--userns=keep-id"]
create_args += ["--user", f"{os.getuid()}:{os.getgid()}"]
create_args += [
    "-p", f"{bind_host}:{port}:{port}",
    "-v", f"{cfg_path}:/etc/aperture-gateway/gateway-hub.json:ro",
]
if payload.get("stateMount"):
    state_dir = payload.get("restoredStateDir") or os.path.join(role_dir, "state")
    if payload.get("restoredStateDir") and not os.path.isfile(os.path.join(state_dir, "recovery-state.json")):
        raise RuntimeError("Restored Gateway recovery document is missing from its state mount")
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(state_dir, "backups"), mode=0o700, exist_ok=True)
    if not payload.get("restoredStateDir"):
        os.makedirs(os.path.join(state_dir, "artifacts"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(state_dir, "working-wiki.git"), mode=0o700, exist_ok=True)
    create_args += ["-v", f"{state_dir}:/var/lib/aperture-gateway:rw"]
create_args += [image_id]

stopped_existing = False
renamed_existing = False
created_id = None
try:
    if existing:
        if existing["running"]:
            run_oci_ok(["stop", "-t", "10", container_name], timeout=30)
            stopped_existing = True
        run_oci_ok(["rename", container_name, backup_name], timeout=20)
        renamed_existing = True
    created_id = run_oci_ok(create_args, timeout=60).splitlines()[0].strip()
    run_oci_ok(["start", created_id], timeout=60)

    deadline = time.monotonic() + 15.0
    healthy, hbody = False, None
    while time.monotonic() < deadline:
        healthy, hbody = probe_healthz(port, timeout_s=2)
        if healthy:
            break
        time.sleep(0.3)
    if not healthy:
        _, logs_out, logs_err = run_oci(["logs", "--tail", "30", created_id], timeout=10)
        raise RuntimeError(f"Gateway /healthz check failed on 127.0.0.1:{port}: {hbody} | logs: {(logs_err or logs_out)[-500:]}")
    persist_adoption()
except Exception:
    if created_id:
        run_oci(["rm", "-f", created_id], timeout=20)
    try:
        if cfg_path != (existing or {}).get("configFile"):
            os.remove(cfg_path)
    except OSError:
        pass
    if existing:
        restored = not renamed_existing
        if renamed_existing:
            rc, _, _ = run_oci(["rename", backup_name, container_name], timeout=20)
            restored = (rc == 0)
        if stopped_existing and restored:
            run_oci(["start", container_name], timeout=30)
    raise

if backup_name:
    run_oci(["rm", "-f", backup_name], timeout=30)

# Prune obsolete revision config files now that the new revision passed /healthz.
for fname in os.listdir(role_dir):
    if fname.startswith("gateway-hub-") and fname.endswith(".json"):
        full = os.path.join(role_dir, fname)
        if os.path.abspath(full) != os.path.abspath(cfg_path):
            try:
                os.remove(full)
            except OSError:
                pass

# Scoped bounded-disk cleanup: prune only superseded aperture.managed=true images for this service.
keep = max(1, int(payload.get("keepImagesPerService", 2)))
removed_images = []
rc, img_raw, _ = run_oci([
    "images", "--filter", "label=aperture.managed=true",
    "--filter", f"label=aperture.service={container_name}",
    "--format", "{{.ID}}",
], timeout=20)
if rc == 0 and img_raw:
    seen = []
    for line in img_raw.splitlines():
        iid = line.strip()
        if iid and iid not in seen:
            seen.append(iid)
    for iid in seen[keep:]:
        if iid == image_id or image_id.startswith(f"sha256:{iid}"):
            continue
        r_rm, _, _ = run_oci(["rmi", iid], timeout=30)
        if r_rm == 0:
            removed_images.append(iid)

print(json.dumps({
    "event": "redeployed" if existing else "deployed",
    "engine": engine_name,
    "containerName": container_name,
    "containerId": created_id,
    "imageTag": image_tag,
    "imageId": image_id,
    "configHash": config_hash,
    "dedupeKey": dedupe_key,
    "port": port,
    "path": gw_path,
    "healthz": hbody,
    "removedImages": removed_images,
}))
`;

function findSshExecutable() {
  if (process.platform === 'win32') {
    const sys32 = join(process.env.SYSTEMROOT || 'C:\\Windows', 'System32', 'OpenSSH', 'ssh.exe');
    if (existsSync(sys32)) return sys32;
  }
  for (const c of ['/usr/bin/ssh', '/usr/local/bin/ssh']) {
    if (existsSync(c)) return c;
  }
  return 'ssh';
}

export function runLocalPython(script, stdinText, { timeoutMs = 360_000 } = {}) {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  const r = spawnSync(py, ['-c', script], {
    input: stdinText,
    env: buildCleanEnv(),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  return { status: r.status ?? 1, stdout: (r.stdout || '').trim(), stderr: (r.stderr || '').trim() };
}

export function runSshCommand({
  host,
  user = null,
  port = 22,
  identityFile = null,
  knownHostsFile = null,
  hostKeyAlias = null,
  proxyCommand = null,
  remoteCommand,
  stdinText = null,
  timeoutMs = 360_000,
  sshPath = null,
}) {
  const ssh = sshPath || findSshExecutable();
  const args = [
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=30',
    '-o', 'StrictHostKeyChecking=yes',
    '-o', 'UpdateHostKeys=no',
  ];
  if (port && Number(port) !== 22) args.push('-p', String(port));
  if (identityFile) {
    args.push('-i', identityFile, '-o', 'IdentitiesOnly=yes');
  }
  if (knownHostsFile) {
    args.push('-o', `UserKnownHostsFile=${knownHostsFile}`);
  }
  if (hostKeyAlias) {
    args.push('-o', `HostKeyAlias=${hostKeyAlias}`);
  }
  if (proxyCommand) {
    args.push('-o', `ProxyCommand=${proxyCommand}`);
  }
  args.push(user ? `${user}@${host}` : host, remoteCommand);

  const extraEnv = {};
  if (process.env.SSH_AUTH_SOCK) extraEnv.SSH_AUTH_SOCK = process.env.SSH_AUTH_SOCK;
  const r = spawnSync(ssh, args, {
    input: stdinText ?? undefined,
    env: buildCleanEnv([dirname(ssh)], extraEnv),
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  return { status: r.status ?? 1, stdout: (r.stdout || '').trim(), stderr: (r.stderr || '').trim() };
}

export function createLocalDriver() {
  return {
    id: 'local',
    kind: 'builtin',
    list() {
      return [{ id: 'local', name: 'local', status: 'Ready', os: process.platform }];
    },
    inspect(target = 'local') {
      return { id: target || 'local', name: target || 'local', status: 'Ready', os: process.platform };
    },
    ensure(machineSpec) {
      return { event: 'already-running', machine: this.inspect(machineSpec.target || machineSpec.id) };
    },
    exec(machineSpec, { remoteCommand, pythonScript = null, stdinText = null, timeoutMs = 360_000 }) {
      if (pythonScript) return runLocalPython(pythonScript, stdinText || '', { timeoutMs });
      const shell = process.platform === 'win32' ? 'cmd.exe' : '/bin/sh';
      const args = process.platform === 'win32' ? ['/d', '/c', remoteCommand] : ['-c', remoteCommand];
      const r = spawnSync(shell, args, {
        input: stdinText ?? undefined,
        env: buildCleanEnv(),
        windowsHide: true,
        shell: false,
        encoding: 'utf8',
        timeout: timeoutMs,
      });
      if (r.error) throw r.error;
      return { status: r.status ?? 1, stdout: (r.stdout || '').trim(), stderr: (r.stderr || '').trim() };
    },
  };
}

export function createSshDriver() {
  return {
    id: 'ssh',
    kind: 'builtin',
    list() { return []; },
    inspect(target, machineSpec = {}) {
      return {
        id: target,
        name: target,
        status: 'Ready',
        os: machineSpec.os || 'Linux',
        ssh: {
          host: machineSpec.host || target,
          user: machineSpec.user || null,
          port: machineSpec.port || 22,
          identityFile: machineSpec.identityFile || null,
          knownHostsFile: machineSpec.knownHostsFile || null,
          hostKeyAlias: machineSpec.hostKeyAlias || null,
          proxyCommand: machineSpec.proxyCommand || null,
        },
      };
    },
    ensure(machineSpec) {
      return { event: 'already-running', machine: this.inspect(machineSpec.target || machineSpec.id, machineSpec) };
    },
    exec(machineSpec, { remoteCommand, pythonScript = null, stdinText = null, timeoutMs = 360_000 }) {
      if (pythonScript) {
        // Pipe `{ script, stdin }` cleanly over stdin so no shell quoting touches multiline Python!
        const pyRunner = 'python3 -c "import io,json,sys; d=json.loads(sys.stdin.read()); sys.stdin=io.StringIO(d[\'stdin\']); exec(compile(d[\'script\'],\'<gantry>\',\'exec\'),{\'__name__\':\'__main__\'})"';
        return runSshCommand({
          host: machineSpec.host || machineSpec.target,
          user: machineSpec.user || null,
          port: machineSpec.port || 22,
          identityFile: machineSpec.identityFile || null,
          knownHostsFile: machineSpec.knownHostsFile || null,
          hostKeyAlias: machineSpec.hostKeyAlias || null,
          proxyCommand: machineSpec.proxyCommand || null,
          remoteCommand: pyRunner,
          stdinText: JSON.stringify({ script: pythonScript, stdin: stdinText || '' }),
          timeoutMs,
        });
      }
      return runSshCommand({
        host: machineSpec.host || machineSpec.target,
        user: machineSpec.user || null,
        port: machineSpec.port || 22,
        identityFile: machineSpec.identityFile || null,
        knownHostsFile: machineSpec.knownHostsFile || null,
        hostKeyAlias: machineSpec.hostKeyAlias || null,
        proxyCommand: machineSpec.proxyCommand || null,
        remoteCommand,
        stdinText,
        timeoutMs,
      });
    },
  };
}

// Adapter for external companion machine drivers (such as enterprise CDE drivers in a private suite).
// External CLI contract (all JSON on stdout):
//   <cmd> [prefixArgs...] list
//   <cmd> [prefixArgs...] inspect <target>
//   <cmd> [prefixArgs...] ensure <target>
//   <cmd> [prefixArgs...] exec <target> [--stdin-python] -- <command>
export function createExternalCliDriver({ id, command, prefixArgs = [], spawnSyncFn = spawnSync }) {
  assertValidDriverId(id);
  if (typeof command !== 'string' || !command.trim()) {
    throw new Error(`External driver "${id}" requires a non-empty command path`);
  }
  const baseArgs = Array.isArray(prefixArgs) ? prefixArgs.map(String) : [];

  function invoke(args, { stdinText = undefined, timeoutMs = 360_000, expectJson = true } = {}) {
    const isWinCmd = process.platform === 'win32' && /\.(?:cmd|bat)$/iu.test(command);
    const execCmd = isWinCmd ? (process.env.COMSPEC || 'cmd.exe') : command;
    const execArgs = isWinCmd ? ['/d', '/c', command, ...baseArgs, ...args] : [...baseArgs, ...args];
    const r = spawnSyncFn(execCmd, execArgs, {
      input: stdinText,
      env: buildCleanEnv([dirname(command)]),
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
    });
    if (r.error) throw r.error;
    const stdout = (r.stdout || '').trim();
    const stderr = (r.stderr || '').trim();
    if (!expectJson) return { status: r.status ?? 1, stdout, stderr };
    if (r.status !== 0) {
      throw new Error(`External driver "${id}" failed (${r.status}): ${stderr || stdout}`);
    }
    try { return JSON.parse(stdout); }
    catch (err) { throw new Error(`External driver "${id}" returned non-JSON output: ${err.message}`); }
  }

  return {
    id,
    kind: 'external',
    command,
    prefixArgs: baseArgs,
    list() {
      const res = invoke(['list']);
      return Array.isArray(res.machines) ? res.machines : res;
    },
    inspect(target) {
      return invoke(['inspect', String(target)]);
    },
    ensure(machineSpec) {
      return invoke(['ensure', String(machineSpec.target || machineSpec.id)]);
    },
    exec(machineSpec, { remoteCommand = null, pythonScript = null, stdinText = null, timeoutMs = 360_000 }) {
      const target = String(machineSpec.target || machineSpec.id);
      if (pythonScript) {
        const wrapped = JSON.stringify({ script: pythonScript, stdin: stdinText || '' });
        return invoke(['exec', target, '--python-json'], { stdinText: wrapped, timeoutMs, expectJson: false });
      }
      return invoke(['exec', target, '--', String(remoteCommand || '')], { stdinText: stdinText ?? undefined, timeoutMs, expectJson: false });
    },
  };
}

export function createDriverRegistry({ externalDrivers = {}, customDrivers = {} } = {}) {
  const drivers = new Map();
  const local = createLocalDriver();
  const ssh = createSshDriver();
  drivers.set(local.id, local);
  drivers.set(ssh.id, ssh);

  for (const [id, spec] of Object.entries(externalDrivers)) {
    drivers.set(id, createExternalCliDriver({ id, ...spec }));
  }
  for (const [id, drv] of Object.entries(customDrivers)) {
    drivers.set(assertValidDriverId(id), drv);
  }
  return {
    list() {
      return [...drivers.values()].map(d => ({ id: d.id, kind: d.kind || 'custom' }));
    },
    get(id) {
      const d = drivers.get(id);
      if (!d) throw new Error(`Unknown Citadel machine driver "${id}". Registered: ${[...drivers.keys()].join(', ')}`);
      return d;
    },
    has(id) { return drivers.has(id); },
  };
}

export function defaultSwitchframeConfigPath() {
  if (process.platform === 'win32') {
    return join(process.env.LOCALAPPDATA || homedir(), '.aperture', 'switchframe', 'config.json');
  }
  const xdgData = process.env.XDG_DATA_HOME || join(homedir(), '.local', 'share');
  const candidates = [
    join(xdgData, '.aperture', 'switchframe', 'config.json'),
    join(homedir(), '.aperture', 'switchframe', 'config.json'),
    join(homedir(), '.local', 'share', 'aperture', 'switchframe', 'config.json'),
  ];
  return candidates.find(p => existsSync(p)) || candidates[0];
}

// Opportunistically discovers companion suite overlays (`gantry-drivers.json`, with legacy
// `citadel-drivers.json` fallback during rolling upgrades: external drivers and containerPolicy)
// from Switchframe-managed suites installed alongside aperture-harness.
// plus optional `containerPolicy` such as `allowedEngines` / `preferredEngine`) from every
// Switchframe-registered suite's active slot (`current.json`).
export function discoverSwitchframeSuiteOverlays({ switchframeConfigPath = null } = {}) {
  const sfCfgPath = switchframeConfigPath || defaultSwitchframeConfigPath();
  if (!existsSync(sfCfgPath)) return { drivers: {}, containerEngines: {}, containerPolicy: null };
  let sfCfg;
  try { sfCfg = JSON.parse(readFileSync(sfCfgPath, 'utf8')); }
  catch { return { drivers: {}, containerEngines: {}, containerPolicy: null }; }

  const suites = Array.isArray(sfCfg.suites)
    ? sfCfg.suites
    : (sfCfg.suites && typeof sfCfg.suites === 'object' ? Object.entries(sfCfg.suites).map(([id, s]) => ({ suiteId: id, ...s })) : []);
  const drivers = {};
  const containerEngines = {};
  let containerPolicy = null;
  for (const s of suites) {
    const suiteId = s.suiteId || s.id;
    if (!suiteId) continue;
    const suiteRoot = s.rootDir || s.installRoot || (process.platform === 'win32'
      ? join(process.env.LOCALAPPDATA || homedir(), suiteId)
      : join(homedir(), '.local', 'share', suiteId));
    const curPath = join(suiteRoot, 'current.json');
    if (!existsSync(curPath)) continue;
    let cur;
    try { cur = JSON.parse(readFileSync(curPath, 'utf8')); }
    catch { continue; }
    const slotDir = cur.slotDir
      || (cur.slotId ? join(suiteRoot, cur.slotLayout || 'v', cur.slotId) : null)
      || (cur.slot ? join(suiteRoot, 'slots', cur.slot) : null);
    if (!slotDir) continue;

    const registerEngineMap = entries => {
      if (!entries || typeof entries !== 'object') return;
      for (const [engId, spec] of Object.entries(entries)) {
        if (!spec || typeof spec !== 'object') continue;
        let command = spec.command || null;
        if (!command && typeof spec.binCommand === 'string' && spec.binCommand) {
          const ext = process.platform === 'win32' ? '.cmd' : '';
          command = join(suiteRoot, 'bin', `${spec.binCommand}${ext}`);
        } else if (!command && typeof spec.scriptRelPath === 'string' && spec.scriptRelPath) {
          command = process.execPath;
          const absSlot = resolve(slotDir);
          const resolvedScript = resolve(absSlot, spec.scriptRelPath);
          const relScript = resolvedScript.slice(absSlot.length);
          const sep = process.platform === 'win32' ? '\\' : '/';
          if (!resolvedScript.startsWith(absSlot + sep) || relScript.includes('..')) continue;
          containerEngines[engId] = {
            command,
            prefixArgs: [resolvedScript, ...(Array.isArray(spec.prefixArgs) ? spec.prefixArgs.map(String) : [])],
            sourceSuite: suiteId,
            sourceSlot: slotDir,
          };
          continue;
        }
        if (command) {
          containerEngines[engId] = {
            command,
            prefixArgs: Array.isArray(spec.prefixArgs) ? spec.prefixArgs.map(String) : [],
            sourceSuite: suiteId,
            sourceSlot: slotDir,
          };
        }
      }
    };

    const standaloneEngines = [
      join(slotDir, 'container-engines.json'),
      join(slotDir, 'suite', 'container-engines.json'),
    ].find(p => existsSync(p));
    if (standaloneEngines) {
      try {
        const parsedEng = readVersionedState(standaloneEngines, { label: standaloneEngines });
        registerEngineMap(parsedEng?.containerEngines || parsedEng?.engines || {});
      } catch { /* Skip malformed or unsupported-version container-engines manifest without breaking other suites. */ }
    }

    const drvManifest = [
      join(slotDir, 'gantry-drivers.json'),
      join(slotDir, 'suite', 'gantry-drivers.json'),
      join(slotDir, 'citadel-drivers.json'),
      join(slotDir, 'suite', 'citadel-drivers.json'),
    ].find(p => existsSync(p)) || join(slotDir, 'gantry-drivers.json');
    if (!existsSync(drvManifest)) continue;
    try {
      const parsed = readVersionedState(drvManifest, { label: drvManifest });
      const entries = parsed?.drivers && typeof parsed.drivers === 'object' ? parsed.drivers : {};
      for (const [drvId, spec] of Object.entries(entries)) {
        if (!spec || typeof spec !== 'object') continue;
        let command = spec.command || null;
        if (!command && typeof spec.binCommand === 'string' && spec.binCommand) {
          const ext = process.platform === 'win32' ? '.cmd' : '';
          command = join(suiteRoot, 'bin', `${spec.binCommand}${ext}`);
        }
        if (command) {
          drivers[drvId] = {
            command,
            prefixArgs: Array.isArray(spec.prefixArgs) ? spec.prefixArgs.map(String) : [],
            sourceSuite: suiteId,
            sourceSlot: slotDir,
          };
        }
      }
      registerEngineMap(parsed?.containerEngines);
      if (parsed?.containerPolicy && typeof parsed.containerPolicy === 'object') {
        const cp = parsed.containerPolicy;
        const allowed = Array.isArray(cp.allowedEngines) ? cp.allowedEngines.map(String) : null;
        if (!containerPolicy) {
          containerPolicy = {
            preferredEngine: typeof cp.preferredEngine === 'string' ? cp.preferredEngine : null,
            allowedEngines: allowed,
            sourceSuites: [suiteId],
          };
        } else {
          // Intersect allowedEngines across multiple consuming harnesses so the strictest policy holds!
          if (allowed) {
            containerPolicy.allowedEngines = containerPolicy.allowedEngines
              ? containerPolicy.allowedEngines.filter(e => allowed.includes(e))
              : allowed;
          }
          if (!containerPolicy.preferredEngine && typeof cp.preferredEngine === 'string') {
            containerPolicy.preferredEngine = cp.preferredEngine;
          }
          containerPolicy.sourceSuites.push(suiteId);
        }
      }
    } catch { /* Skip malformed suite manifest without breaking other suites. */ }
  }
  return { drivers, containerEngines, containerPolicy };
}

export function discoverSwitchframeSuiteContainerEngines({ switchframeConfigPath = null } = {}) {
  return discoverSwitchframeSuiteOverlays({ switchframeConfigPath }).containerEngines;
}

export function loadExternalContainerEngineConfig(configPath = null, { switchframeConfigPath = null } = {}) {
  const fromSuites = discoverSwitchframeSuiteContainerEngines({ switchframeConfigPath });
  const defaultPath = join(homedir(), '.aperture', 'container-engines.json');
  const path = configPath || defaultPath;
  if (!existsSync(path)) return fromSuites;
  const parsed = readVersionedState(path, { label: path });
  const localEngines = parsed?.containerEngines || parsed?.engines || {};
  return { ...fromSuites, ...localEngines };
}

export function discoverSwitchframeSuiteDrivers({ switchframeConfigPath = null } = {}) {
  return discoverSwitchframeSuiteOverlays({ switchframeConfigPath }).drivers;
}

export function loadExternalDriverConfig(configPath = null, { switchframeConfigPath = null } = {}) {
  const fromSuites = discoverSwitchframeSuiteDrivers({ switchframeConfigPath });
  const defaultGantryPath = join(homedir(), '.aperture', 'gantry-drivers.json');
  const legacyCitadelPath = join(homedir(), '.aperture', 'citadel-drivers.json');
  const path = configPath || (existsSync(defaultGantryPath) ? defaultGantryPath : (existsSync(legacyCitadelPath) ? legacyCitadelPath : defaultGantryPath));
  if (!existsSync(path)) return fromSuites;
  const parsed = JSON.parse(readFileSync(path, 'utf8'));
  const localDrivers = parsed?.drivers && typeof parsed.drivers === 'object' ? parsed.drivers : {};
  return { ...fromSuites, ...localDrivers };
}

const GATEWAY_STATE_MOUNT_DIR = '/var/lib/aperture-gateway';

function assertGatewayStateContainerPath(rawPath, label) {
  if (typeof rawPath !== 'string' || !rawPath.trim().startsWith('/')) {
    throw new Error(`Gateway ${label} must be an absolute container path under ${GATEWAY_STATE_MOUNT_DIR} (got "${String(rawPath)}")`);
  }
  const normalized = posixPath.resolve(rawPath.trim());
  if (normalized !== GATEWAY_STATE_MOUNT_DIR && !normalized.startsWith(`${GATEWAY_STATE_MOUNT_DIR}/`)) {
    throw new Error(`Gateway ${label} ("${rawPath}") must reside inside persistent mount ${GATEWAY_STATE_MOUNT_DIR}`);
  }
  return normalized;
}

export function buildDefaultGatewayHubConfig({
  port = 8797,
  path = '/gw',
  heartbeatTimeoutMs = 90_000,
  auth = null,
  state = null,
  artifactStoreDir = null,
  providerPolicy = null,
  forges = null,
} = {}) {
  const resolvedAuth = auth || {
    scheme: 'static-tokens',
    tokens: {
      [`gantry-${randomBytes(24).toString('hex')}`]: {
        principal: 'fleet-operator',
        roles: ['authority', 'provider', 'user', 'admin'],
      },
    },
  };
  const cfg = {
    host: '0.0.0.0',
    port: Number(port),
    path,
    heartbeatTimeoutMs,
    auth: resolvedAuth,
    ...(providerPolicy && typeof providerPolicy === 'object' ? { providerPolicy } : {}),
  };
  if (state === true) {
    cfg.state = {
      path: `${GATEWAY_STATE_MOUNT_DIR}/state.json`,
      backupDir: `${GATEWAY_STATE_MOUNT_DIR}/backups`,
      autoMigrate: true,
    };
    if (artifactStoreDir !== false) {
      cfg.artifactStoreDir = assertGatewayStateContainerPath(
        artifactStoreDir || `${GATEWAY_STATE_MOUNT_DIR}/artifacts`,
        'artifactStoreDir',
      );
    }
  } else if (state && typeof state === 'object') {
    const statePath = assertGatewayStateContainerPath(state.path || `${GATEWAY_STATE_MOUNT_DIR}/state.json`, 'state.path');
    const backupDir = assertGatewayStateContainerPath(state.backupDir || `${GATEWAY_STATE_MOUNT_DIR}/backups`, 'state.backupDir');
    cfg.state = {
      path: statePath,
      backupDir,
      autoMigrate: state.autoMigrate !== false,
      ...(state.policy ? { policy: state.policy } : {}),
      ...(state.machineId ? { machineId: state.machineId } : {}),
    };
    if (artifactStoreDir !== false) {
      cfg.artifactStoreDir = assertGatewayStateContainerPath(
        artifactStoreDir || `${GATEWAY_STATE_MOUNT_DIR}/artifacts`,
        'artifactStoreDir',
      );
    }
  } else if (typeof artifactStoreDir === 'string' && artifactStoreDir.trim()) {
    cfg.artifactStoreDir = assertGatewayStateContainerPath(artifactStoreDir, 'artifactStoreDir');
  }
  if (forges != null) {
    if (typeof forges !== 'object' || Array.isArray(forges)) throw new Error('Gateway role forges must be an object');
    if (forges.enabled !== false && !cfg.state) throw new Error('Gateway role forges require persistent Gateway state');
    cfg.forges = { ...forges };
    if (forges.storePath != null) cfg.forges.storePath = assertGatewayStateContainerPath(forges.storePath, 'forges.storePath');
  }
  return cfg;
}

// Primary role deployer: declaratively builds, cuts over, verifies `/healthz`, and prunes
// an Aperture Gateway container on any machine reached through a Citadel driver.
export function deployGatewayRole({
  driver,
  machineSpec,
  roleSpec,
  namespace = 'default',
  gatewaySourceDir = defaultGatewaySourceDir(),
  dryRun = false,
  restoredStateDir = null,
  recoveryEpochId = null,
}) {
  const ns = assertValidName(roleSpec.namespace || namespace || 'default', 'namespace');
  const roleId = assertValidName(roleSpec.id || 'gateway', 'role.id');
  const defaultContainerName = ns === 'default' ? 'aperture-gateway' : `aperture-gateway-${ns}`;
  const containerName = assertContainerName(roleSpec.containerName || defaultContainerName);
  const port = Number(roleSpec.port ?? 8797);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid Gateway port: ${roleSpec.port}`);
  }
  const gwPath = typeof roleSpec.path === 'string' && roleSpec.path.startsWith('/') ? roleSpec.path : '/gw';
  const restart = roleSpec.restart || 'unless-stopped';
  const bindHost = roleSpec.bindHost || '127.0.0.1';
  if (!['127.0.0.1', '0.0.0.0', '::1'].includes(bindHost)) {
    throw new Error(`Invalid Gateway bindHost: "${bindHost}" (allowed: 127.0.0.1, ::1, 0.0.0.0)`);
  }
  const dedupeKey = roleSpec.dedupeKey ?? null;
  if (dedupeKey !== null && !SAFE_DEDUPE_RE.test(String(dedupeKey))) {
    throw new Error(`Invalid dedupeKey: "${dedupeKey}"`);
  }
  if (!roleSpec.auth || typeof roleSpec.auth !== 'object') {
    throw new Error('Gateway role requires explicit "auth" configuration so configHash stays deterministic across reconciliations');
  }

  const files = collectGatewayBuildFiles(gatewaySourceDir);
  const stateOpt = roleSpec.state === undefined ? true : roleSpec.state;
  const hubConfig = buildDefaultGatewayHubConfig({
    port,
    path: gwPath,
    heartbeatTimeoutMs: roleSpec.heartbeatTimeoutMs ?? 90_000,
    auth: roleSpec.auth,
    state: stateOpt || null,
    artifactStoreDir: roleSpec.artifactStoreDir ?? null,
    providerPolicy: roleSpec.providerPolicy || null,
    forges: roleSpec.forges ?? null,
  });
  if (restoredStateDir) {
    if (driver.id !== 'local' || !recoveryEpochId) throw new Error('Restored Gateway deployment requires a local state mount and recovery epoch');
    hubConfig.recoveryStatePath = `${GATEWAY_STATE_MOUNT_DIR}/recovery-state.json`;
  }
  if (roleSpec.browserAuth !== undefined) hubConfig.browserAuth = roleSpec.browserAuth;
  if (roleSpec.workingWikiDir) hubConfig.workingWikiDir = assertGatewayStateContainerPath(roleSpec.workingWikiDir, 'workingWikiDir');
  const stateMount = Boolean(stateOpt) || Boolean(hubConfig.artifactStoreDir);
  const hubConfigJson = `${JSON.stringify(hubConfig, null, 2)}\n`;
  const configHash = computeGatewayRoleConfigHash({
    containerName,
    port,
    path: gwPath,
    restart: `${restart}:${bindHost}:${ns}:${stateMount ? 'state' : 'nostate'}${restoredStateDir ? `:${resolve(restoredStateDir)}:${recoveryEpochId}` : ''}`,
    hubConfigJson,
    files,
  });

  if (dryRun) {
    return {
      event: 'dry-run',
      namespace: ns,
      roleId,
      machineId: machineSpec.id,
      driver: driver.id,
      containerName,
      port,
      bindHost,
      path: gwPath,
      stateMount,
      configHash,
      dedupeKey,
      fileCount: Object.keys(files).length,
    };
  }

  const ensured = driver.ensure(machineSpec);

  const payload = {
    action: 'deploy',
    namespace: ns,
    roleId,
    containerName,
    port,
    bindHost,
    path: gwPath,
    restart,
    stateMount,
    ...(restoredStateDir ? { restoredStateDir: resolve(restoredStateDir), recoveryEpochId } : {}),
    engine: roleSpec.engine || 'auto',
    allowedEngines: Array.isArray(roleSpec.allowedEngines) ? roleSpec.allowedEngines : ['podman', 'nerdctl', 'docker'],
    configHash,
    dedupeKey,
    replace: Boolean(roleSpec.replace),
    keepImagesPerService: roleSpec.keepImagesPerService ?? 2,
    hubConfigJson,
    files,
  };

  const execRes = driver.exec(machineSpec, {
    pythonScript: REMOTE_GATEWAY_RECONCILER_PY,
    stdinText: JSON.stringify(payload),
    timeoutMs: 360_000,
  });
  if (execRes.status !== 0) {
    throw new Error(`Gateway deployment failed on "${machineSpec.id}" (exit ${execRes.status}): ${execRes.stderr || execRes.stdout}`);
  }
  let deployed;
  try {
    const lines = execRes.stdout.split(/\r?\n/u).filter(Boolean);
    deployed = JSON.parse(lines[lines.length - 1]);
  } catch (err) {
    throw new Error(`Malformed deploy output from "${machineSpec.id}": ${err.message} | raw: ${execRes.stdout.slice(0, 400)}`);
  }

  return {
    ...deployed,
    roleId,
    machineId: machineSpec.id,
    driver: driver.id,
    machineEnsureEvent: ensured?.event || 'ready',
    hubAuthScheme: hubConfig.auth.scheme,
  };
}

// Declaratively reconciles a full Citadel `fleet.json` specification.
export function reconcileFleet({
  spec,
  registry,
  gatewaySourceDir = defaultGatewaySourceDir(),
  dryRun = false,
}) {
  if (!spec || typeof spec !== 'object' || spec.schemaVersion !== 1) {
    throw new Error('Fleet spec must be a JSON object with "schemaVersion": 1');
  }
  const machines = Array.isArray(spec.machines) ? spec.machines : [];
  const roles = Array.isArray(spec.roles) ? spec.roles : [];
  const machineMap = new Map();
  const machineResults = [];

  for (const m of machines) {
    assertValidName(m.id, 'machine.id');
    if (machineMap.has(m.id)) throw new Error(`Duplicate machine id in fleet spec: "${m.id}"`);
    const drv = registry.get(m.driver || 'local');
    machineMap.set(m.id, { spec: m, driver: drv });
    if (dryRun) {
      machineResults.push({ id: m.id, driver: drv.id, target: m.target || m.id, event: 'dry-run' });
    } else if (m.ensureRunning !== false) {
      const res = drv.ensure(m);
      machineResults.push({ id: m.id, driver: drv.id, target: m.target || m.id, event: res?.event || 'ready' });
    } else {
      const info = drv.inspect(m.target || m.id, m);
      machineResults.push({ id: m.id, driver: drv.id, target: m.target || m.id, event: 'inspected', status: info?.status || 'unknown' });
    }
  }

  const roleResults = [];
  for (const role of roles) {
    const entry = machineMap.get(role.machine);
    if (!entry) throw new Error(`Role "${role.id}" references unknown machine "${role.machine}"`);
    const mergedRole = (!role.allowedEngines && spec.containerPolicy?.allowedEngines)
      ? { ...role, allowedEngines: spec.containerPolicy.allowedEngines }
      : role;
    if (role.kind === 'gateway') {
      roleResults.push(deployGatewayRole({
        driver: entry.driver,
        machineSpec: entry.spec,
        roleSpec: mergedRole,
        namespace: spec.namespace || 'default',
        gatewaySourceDir,
        dryRun,
      }));
    } else if (SATELLITE_SPECS[role.kind]) {
      roleResults.push(deploySatelliteRole({
        driver: entry.driver,
        machineSpec: entry.spec,
        roleSpec: mergedRole,
        namespace: spec.namespace || 'default',
        modulesRoot: resolve(gatewaySourceDir, '..'),
        dryRun,
      }));
    } else {
      const supported = ['gateway', ...Object.keys(SATELLITE_SPECS)].join(', ');
      throw new Error(`Unsupported Gantry role kind "${role.kind}" (supported: ${supported})`);
    }
  }

  return {
    schemaVersion: 1,
    namespace: spec.namespace || 'default',
    dryRun,
    machines: machineResults,
    roles: roleResults,
  };
}

// Writes a pinned per-target known_hosts file from a known host public key (strict HostKeyChecking yes).
export function writePinnedKnownHosts({ targetAlias, hostPublicKey, stateDir }) {
  if (!hostPublicKey || typeof hostPublicKey !== 'string') {
    throw new Error(`Missing hostPublicKey for "${targetAlias}"`);
  }
  const cleanKey = hostPublicKey.trim().replace(/[\r\n]/gu, '');
  if (!/^(?:ssh-|ecdsa-)/u.test(cleanKey)) {
    throw new Error(`Unsupported SSH hostPublicKey format for "${targetAlias}"`);
  }
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const filePath = join(stateDir, 'known_hosts');
  writeFileSync(filePath, `${targetAlias} ${cleanKey}\n`, { mode: 0o600 });
  return filePath;
}
