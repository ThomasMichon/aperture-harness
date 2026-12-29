import { createHash } from 'node:crypto';
import { assertContainerName } from '../containers/manager.mjs';

// Gantry-managed PostgreSQL 16 sibling container specification & reconciler for full Gateway pods.
// - Never exposes port 5432 on public interfaces (private internal pod/bridge network only).
// - Passes credentials strictly via owner-only read-only secret file (POSTGRES_PASSWORD_FILE),
//   never in container CLI argv or plaintext environment variables.
// - Enforces SCRAM-SHA-256 authentication and `pg_isready` startup health verification.

export const DEFAULT_POSTGRES_IMAGE = 'docker.io/library/postgres:16-alpine';
const SAFE_IDENT_RE = /^[a-z][a-z0-9_]{0,62}$/u;
const SAFE_NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;
const SAFE_NETWORK_RE = /^[a-zA-Z0-9._:-]{1,64}$/u;
const SAFE_IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,255}$/u;

function assertSafePgIdentifier(val, label) {
  if (typeof val !== 'string' || !SAFE_IDENT_RE.test(val)) {
    throw new Error(`Invalid PostgreSQL ${label}: "${String(val)}" (expected lowercase identifier)`);
  }
  return val;
}

export function buildPostgresSiblingSpec({
  containerName = null,
  namespace = 'default',
  image = DEFAULT_POSTGRES_IMAGE,
  database = 'aperture_gateway',
  user = 'aperture',
  dataDir = null,
  passwordFile = null,
  network = null,
  podName = null,
  restart = 'unless-stopped',
  memoryLimit = '512m',
  sharedBuffers = '128MB',
} = {}) {
  if (typeof namespace !== 'string' || !SAFE_NAMESPACE_RE.test(namespace)) {
    throw new Error(`Invalid PostgreSQL namespace: "${String(namespace)}"`);
  }
  const effectiveContainerName = containerName ?? (namespace === 'default' ? 'aperture-gateway-pg' : `aperture-gateway-pg-${namespace}`);
  const effectiveDataDir = dataDir ?? `~/.aperture/roles/gateway-pg-${namespace}/data`;
  const effectivePasswordFile = passwordFile ?? `~/.aperture/roles/gateway-pg-${namespace}/secrets/pg.password`;
  const effectiveNetwork = network ?? `aperture-gateway-internal-${namespace}`;

  assertContainerName(effectiveContainerName);
  assertSafePgIdentifier(database, 'database');
  assertSafePgIdentifier(user, 'user');
  if (!SAFE_IMAGE_RE.test(image)) throw new Error(`Invalid PostgreSQL image reference: ${image}`);
  if (!podName && (!effectiveNetwork || !SAFE_NETWORK_RE.test(effectiveNetwork))) {
    throw new Error(`Invalid private network name for PostgreSQL sibling: ${String(effectiveNetwork)}`);
  }
  if (typeof effectiveDataDir !== 'string' || (!effectiveDataDir.startsWith('/') && !effectiveDataDir.startsWith('~/'))) {
    throw new Error(`PostgreSQL dataDir must be an absolute or ~/ user-role path: ${String(effectiveDataDir)}`);
  }
  if (typeof effectivePasswordFile !== 'string' || (!effectivePasswordFile.startsWith('/') && !effectivePasswordFile.startsWith('~/'))) {
    throw new Error(`PostgreSQL passwordFile must be an absolute or ~/ user-role path: ${String(effectivePasswordFile)}`);
  }

  return Object.freeze({
    kind: 'gateway-postgres',
    containerName: effectiveContainerName,
    namespace,
    image,
    database,
    user,
    dataDir: effectiveDataDir,
    passwordFile: effectivePasswordFile,
    // Strictly private: either joins the Gateway Podman pod (loopback-only) or a private internal bridge network.
    podName: podName || null,
    network: podName ? null : effectiveNetwork,
    publishPort: false,
    restart,
    memoryLimit,
    sharedBuffers,
    env: Object.freeze({
      POSTGRES_DB: database,
      POSTGRES_USER: user,
      POSTGRES_PASSWORD_FILE: '/run/secrets/pg_password',
      POSTGRES_INITDB_ARGS: '--auth-host=scram-sha-256 --auth-local=scram-sha-256 --encoding=UTF8',
      PGDATA: '/var/lib/postgresql/data/pgdata',
    }),
    mounts: Object.freeze([
      { source: effectiveDataDir, target: '/var/lib/postgresql/data', readOnly: false },
      { source: effectivePasswordFile, target: '/run/secrets/pg_password', readOnly: true },
    ]),
    healthcheck: Object.freeze({
      command: ['pg_isready', '-U', user, '-d', database, '-h', '127.0.0.1'],
      intervalSec: 5,
      timeoutSec: 3,
      retries: 10,
    }),
    internalDsnTemplate: podName
      ? `postgresql://${user}@127.0.0.1:5432/${database}`
      : `postgresql://${user}@${effectiveContainerName}:5432/${database}`,
  });
}

export function computePostgresConfigHash(spec) {
  const h = createHash('sha256');
  h.update(JSON.stringify({
    kind: spec.kind,
    containerName: spec.containerName,
    namespace: spec.namespace,
    image: spec.image,
    database: spec.database,
    user: spec.user,
    dataDir: spec.dataDir,
    passwordFile: spec.passwordFile,
    podName: spec.podName,
    network: spec.network,
    restart: spec.restart,
    memoryLimit: spec.memoryLimit,
    sharedBuffers: spec.sharedBuffers,
  }));
  return h.digest('hex').slice(0, 16);
}

/**
 * Builds deterministic, zero-secret OCI `run` arguments for Podman/Docker/nerdctl.
 * Never exposes TCP 5432 on host interfaces and never places credentials in argv/env.
 */
export function buildPostgresRunArgs(spec, { configHash = computePostgresConfigHash(spec) } = {}) {
  const args = [
    'run', '-d',
    '--name', spec.containerName,
    '--restart', spec.restart,
    '--memory', spec.memoryLimit,
    '--label', 'aperture.managed=true',
    '--label', `aperture.role=${spec.kind}`,
    '--label', `aperture.namespace=${spec.namespace}`,
    '--label', `aperture.configHash=${configHash}`,
  ];

  if (spec.podName) {
    args.push('--pod', spec.podName);
  } else if (spec.network) {
    args.push('--network', spec.network);
  }

  for (const m of spec.mounts) {
    args.push('-v', `${m.source}:${m.target}${m.readOnly ? ':ro' : ''}`);
  }
  for (const [k, v] of Object.entries(spec.env)) {
    args.push('-e', `${k}=${v}`);
  }

  args.push(
    spec.image,
    'postgres',
    '-c', `shared_buffers=${spec.sharedBuffers}`,
    '-c', 'password_encryption=scram-sha-256',
    '-c', 'log_connections=off',
  );
  return args;
}

export const REMOTE_POSTGRES_RECONCILER_PY = String.raw`
import json, os, shutil, stat, subprocess, sys, time

payload = json.loads(sys.stdin.read())
spec = payload["spec"]
config_hash = payload["configHash"]
run_args = payload["runArgs"]
name = spec["containerName"]

def detect_engine(preferred, allowed):
    if allowed is None:
        allowed = ["podman", "nerdctl", "docker"]
    valid = [e for e in allowed if e in ("podman", "nerdctl", "docker")]
    if not valid:
        raise RuntimeError("No supported OCI engines in allowedEngines policy")
    if preferred and preferred != "auto":
        if preferred not in valid:
            raise RuntimeError(f"Disallowed OCI engine: {preferred}")
        p = shutil.which(preferred)
        if not p:
            raise RuntimeError(f"OCI engine not found: {preferred}")
        return preferred, p
    for cand in valid:
        p = shutil.which(cand)
        if p:
            return cand, p
    raise RuntimeError("No allowed OCI container engine found")

engine_name, engine_bin = detect_engine(payload.get("engine", "auto"), payload.get("allowedEngines"))

def run_oci(args, timeout=120):
    r = subprocess.run([engine_bin, *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()

def inspect_container(cname):
    rc, out, err = run_oci(["inspect", "--type", "container", "--format", "json", cname], timeout=20)
    if rc != 0:
        low = (err or out).lower()
        if "no such" in low or "not found" in low or "no container" in low or "does not exist" in low:
            return None
        raise RuntimeError(f"Failed inspecting container '{cname}': {err or out}")
    data = json.loads(out)
    item = data[0] if isinstance(data, list) else data
    labels = (item.get("Config") or {}).get("Labels") or {}
    state = item.get("State") or {}
    return {
        "running": bool(state.get("Running")),
        "configHash": labels.get("aperture.configHash"),
        "managed": labels.get("aperture.managed") == "true",
        "role": labels.get("aperture.role"),
        "namespace": labels.get("aperture.namespace"),
        "mounts": item.get("Mounts") or [],
    }

def check_storage_conflicts():
    target_data = os.path.realpath(os.path.expanduser(spec["dataDir"]))
    target_pw = os.path.realpath(os.path.expanduser(spec["passwordFile"]))
    rc, out, err = run_oci(["ps", "-a", "--format", "{{.Names}}"], timeout=20)
    if rc != 0:
        raise RuntimeError(f"Failed enumerating containers for storage-conflict check: {err or out}")
    predecessors = []
    if not out:
        return predecessors
    for other in [ln.strip() for ln in out.splitlines() if ln.strip()]:
        if other == name:
            continue
        info = inspect_container(other)
        if not info:
            continue
        # Preserve owned stopped backup predecessors until replacement health checks pass (never delete rollback early!).
        if (
            other.startswith(f"{name}-prev-")
            and info["managed"]
            and info["role"] == spec["kind"]
            and info["namespace"] == spec["namespace"]
            and not info["running"]
        ):
            predecessors.append(other)
            continue
        for m in info["mounts"]:
            src = m.get("Source") or m.get("source") or ""
            if not src:
                continue
            real_src = os.path.realpath(src)
            if real_src == target_data or real_src == target_pw:
                raise RuntimeError(
                    f"Storage conflict: '{other}' (namespace={info['namespace']}) already mounts {real_src}"
                )
    return sorted(predecessors)

def ensure_internal_network(net_name):
    rc, out, err = run_oci(["network", "inspect", "--format", "json", net_name], timeout=20)
    if rc == 0:
        data = json.loads(out)
        item = data[0] if isinstance(data, list) else data
        is_internal = bool(item.get("Internal") or item.get("internal"))
        if not is_internal:
            raise RuntimeError(f"Refusing to attach PostgreSQL to non-internal network: {net_name}")
        return
    rc, out, err = run_oci(["network", "create", "--internal", net_name], timeout=20)
    if rc != 0:
        raise RuntimeError(f"Failed creating internal PostgreSQL network {net_name}: {err or out}")

def verify_pod_isolation(pod_name):
    rc, out, err = run_oci(["pod", "inspect", "--format", "json", pod_name], timeout=20)
    if rc != 0:
        raise RuntimeError(f"Failed inspecting target pod '{pod_name}': {err or out}")
    data = json.loads(out)
    item = data[0] if isinstance(data, list) else data
    infra = item.get("InfraConfig") or {}
    net_mode = str(infra.get("NetworkMode") or infra.get("HostNetwork") or "").lower()
    if infra.get("HostNetwork") is True or net_mode == "host":
        raise RuntimeError(f"Refusing to attach PostgreSQL to host-network pod: {pod_name}")
    for pm in (infra.get("PortBindings") or {}).keys():
        if str(pm).startswith("5432/"):
            raise RuntimeError(f"Refusing to attach PostgreSQL to pod '{pod_name}' publishing port 5432")
    for pm in (infra.get("PortMappings") or []):
        if int(pm.get("container_port") or 0) == 5432 or int(pm.get("host_port") or 0) == 5432:
            raise RuntimeError(f"Refusing to attach PostgreSQL to pod '{pod_name}' mapping port 5432")

def check_pg_ready_and_auth(cname):
    rc, out, err = run_oci(["exec", cname, "pg_isready", "-U", spec["user"], "-d", spec["database"], "-h", "127.0.0.1"], timeout=10)
    if rc != 0:
        return False, out or err
    auth_cmd = [
        "exec", cname, "sh", "-c",
        'PGPASSWORD="$(cat /run/secrets/pg_password)" psql -h 127.0.0.1 -U "$1" -d "$2" -tAc "SELECT 1 WHERE current_setting(\'password_encryption\') = \'scram-sha-256\' AND NOT EXISTS (SELECT 1 FROM pg_hba_file_rules WHERE type IN (\'host\', \'hostssl\', \'hostnossl\') AND auth_method NOT IN (\'scram-sha-256\', \'reject\'))"',
        "sh", spec["user"], spec["database"],
    ]
    rc2, out2, err2 = run_oci(auth_cmd, timeout=15)
    if rc2 != 0 or out2.strip() != "1":
        return False, f"authenticated SCRAM-SHA-256 verification failed: {err2 or out2}"
    return True, "ready"

def restore_backup(bname):
    # Remove any failed replacement container occupying name before restoring backup_name.
    failed_existing = inspect_container(name)
    if failed_existing:
        if (
            not failed_existing["managed"]
            or failed_existing["role"] != spec["kind"]
            or failed_existing["namespace"] != spec["namespace"]
        ):
            raise RuntimeError(f"Refusing to remove unowned container during rollback: {name}")
        rc_rm, out_rm, err_rm = run_oci(["rm", "-f", name], timeout=20)
        if rc_rm != 0:
            raise RuntimeError(f"Failed removing failed replacement {name}: {err_rm or out_rm}")
    rc_ren, out_ren, err_ren = run_oci(["rename", bname, name], timeout=20)
    if rc_ren != 0:
        raise RuntimeError(f"Failed restoring backup container {bname} -> {name}: {err_ren or out_ren}")
    rc_st, out_st, err_st = run_oci(["start", name], timeout=30)
    if rc_st != 0:
        raise RuntimeError(f"Failed restarting restored PostgreSQL container {name}: {err_st or out_st}")

# Perform all host secret, storage-isolation, and network/pod safety checks BEFORE any no-op return.
spec["dataDir"] = os.path.expanduser(spec["dataDir"])
spec["passwordFile"] = os.path.expanduser(spec["passwordFile"])
# Expand any ~/... mount source paths inside run_args on the remote host before spawning the container.
for idx in range(len(run_args) - 1):
    if run_args[idx] == "-v" and isinstance(run_args[idx + 1], str) and run_args[idx + 1].startswith("~/"):
        parts = run_args[idx + 1].split(":", 1)
        run_args[idx + 1] = os.path.expanduser(parts[0]) + (":" + parts[1] if len(parts) > 1 else "")
os.makedirs(spec["dataDir"], mode=0o700, exist_ok=True)
if not os.path.isfile(spec["passwordFile"]):
    raise RuntimeError(f"Missing PostgreSQL secret file: {spec['passwordFile']}")
pw_mode = stat.S_IMODE(os.stat(spec["passwordFile"]).st_mode)
if (pw_mode & 0o077) != 0:
    raise RuntimeError(f"Refusing group/other-readable PostgreSQL secret file (mode {oct(pw_mode)}): {spec['passwordFile']}")

leftover_predecessors = check_storage_conflicts()

if spec.get("podName"):
    verify_pod_isolation(spec["podName"])
elif spec.get("network"):
    ensure_internal_network(spec["network"])

existing = inspect_container(name)
if existing:
    if not existing["managed"] or existing["role"] != spec["kind"] or existing["namespace"] != spec["namespace"]:
        raise RuntimeError(
            f"Refusing to reconcile container '{name}': ownership/role/namespace mismatch "
            f"(managed={existing['managed']}, role={existing['role']}, namespace={existing['namespace']})"
        )
    if existing["running"] and existing["configHash"] == config_hash:
        ready, msg = check_pg_ready_and_auth(name)
        if ready:
            for pred in leftover_predecessors:
                run_oci(["rm", "-f", pred], timeout=20)
            print(json.dumps({"ok": True, "action": "noop", "engine": engine_name, "containerName": name, "configHash": config_hash}))
            sys.exit(0)

backup_name = f"{name}-prev-{int(time.time())}"
renamed = False
stopped_existing = False
if existing:
    if existing["running"]:
        rc_stop, out_stop, err_stop = run_oci(["stop", "-t", "15", name], timeout=30)
        if rc_stop != 0:
            raise RuntimeError(f"Refusing replacement because stopping previous PostgreSQL container failed: {err_stop or out_stop}")
        stopped_existing = True
    rc, _, err = run_oci(["rename", name, backup_name], timeout=20)
    if rc != 0:
        if stopped_existing:
            try:
                run_oci(["start", name], timeout=30)
            except Exception:
                pass
        raise RuntimeError(f"Failed renaming previous PostgreSQL container: {err}")
    renamed = True
elif leftover_predecessors:
    # Recover orphaned predecessor as the rollback target if a prior replacement died before creating canonical container!
    backup_name = leftover_predecessors[-1]
    leftover_predecessors = leftover_predecessors[:-1]
    renamed = True

created_by_us = False
try:
    rc, out, err = run_oci(run_args, timeout=180)
    if rc != 0:
        raise RuntimeError(f"Failed starting PostgreSQL container: {err or out}")
    created_by_us = True

    ready = False
    last_msg = ""
    for _ in range(30):
        ready, last_msg = check_pg_ready_and_auth(name)
        if ready:
            break
        time.sleep(1)

    if not ready:
        raise RuntimeError(f"PostgreSQL container failed readiness/auth health check: {last_msg}")
except Exception:
    if renamed:
        restore_backup(backup_name)
    elif created_by_us:
        try:
            run_oci(["rm", "-f", name], timeout=20)
        except Exception:
            pass
    raise

for pred in leftover_predecessors:
    run_oci(["rm", "-f", pred], timeout=20)
if renamed:
    rc_rm, out_rm, err_rm = run_oci(["rm", "-f", backup_name], timeout=20)
    if rc_rm != 0:
        raise RuntimeError(f"New PostgreSQL container is healthy, but failed removing old backup {backup_name}: {err_rm or out_rm}")

print(json.dumps({"ok": True, "action": "reconciled", "engine": engine_name, "containerName": name, "configHash": config_hash}))
`;
