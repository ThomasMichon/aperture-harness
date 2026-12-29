import { createHash } from 'node:crypto';
import { assertContainerName } from '../containers/manager.mjs';

// Gantry-managed PostgreSQL 16 sibling container specification & reconciler for full Gateway pods.
// - Never exposes port 5432 on public interfaces (private internal pod/bridge network only).
// - Passes credentials strictly via owner-only read-only secret file (POSTGRES_PASSWORD_FILE),
//   never in container CLI argv or plaintext environment variables.
// - Enforces SCRAM-SHA-256 authentication and `pg_isready` startup health verification.

export const DEFAULT_POSTGRES_IMAGE = 'docker.io/library/postgres:16-alpine';
const SAFE_IDENT_RE = /^[a-z][a-z0-9_]{0,62}$/u;
const SAFE_NETWORK_RE = /^[a-zA-Z0-9._:-]{1,64}$/u;
const SAFE_IMAGE_RE = /^[a-zA-Z0-9._:/@-]{1,256}$/u;

function assertSafePgIdentifier(val, label) {
  if (typeof val !== 'string' || !SAFE_IDENT_RE.test(val)) {
    throw new Error(`Invalid PostgreSQL ${label}: "${String(val)}" (expected lowercase identifier)`);
  }
  return val;
}

export function buildPostgresSiblingSpec({
  containerName = 'aperture-gateway-pg',
  namespace = 'default',
  image = DEFAULT_POSTGRES_IMAGE,
  database = 'aperture_gateway',
  user = 'aperture',
  dataDir = '/var/lib/aperture-gateway/pgdata',
  passwordFile = '/run/aperture-gateway-pg/pg.password',
  network = 'aperture-gateway-internal',
  podName = null,
  restart = 'unless-stopped',
  memoryLimit = '512m',
  sharedBuffers = '128MB',
} = {}) {
  assertContainerName(containerName);
  assertSafePgIdentifier(database, 'database');
  assertSafePgIdentifier(user, 'user');
  if (!SAFE_IMAGE_RE.test(image)) throw new Error(`Invalid PostgreSQL image reference: ${image}`);
  if (!podName && (!network || !SAFE_NETWORK_RE.test(network))) {
    throw new Error(`Invalid private network name for PostgreSQL sibling: ${String(network)}`);
  }
  if (typeof dataDir !== 'string' || !dataDir.startsWith('/')) {
    throw new Error(`PostgreSQL dataDir must be an absolute path: ${String(dataDir)}`);
  }
  if (typeof passwordFile !== 'string' || !passwordFile.startsWith('/')) {
    throw new Error(`PostgreSQL passwordFile must be an absolute path: ${String(passwordFile)}`);
  }

  return Object.freeze({
    kind: 'gateway-postgres',
    containerName,
    namespace,
    image,
    database,
    user,
    dataDir,
    passwordFile,
    // Strictly private: either joins the Gateway Podman pod (loopback-only) or a private internal bridge network.
    podName: podName || null,
    network: podName ? null : network,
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
      { source: dataDir, target: '/var/lib/postgresql/data', readOnly: false },
      { source: passwordFile, target: '/run/secrets/pg_password', readOnly: true },
    ]),
    healthcheck: Object.freeze({
      command: ['pg_isready', '-U', user, '-d', database, '-h', '127.0.0.1'],
      intervalSec: 5,
      timeoutSec: 3,
      retries: 10,
    }),
    internalDsnTemplate: podName
      ? `postgresql://${user}@127.0.0.1:5432/${database}`
      : `postgresql://${user}@${containerName}:5432/${database}`,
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
import json, os, shutil, subprocess, sys, time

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
        return None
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
    }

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

def check_pg_ready(cname):
    rc, out, err = run_oci(["exec", cname, "pg_isready", "-U", spec["user"], "-d", spec["database"], "-h", "127.0.0.1"], timeout=10)
    return rc == 0, out or err

def restore_backup(bname):
    # Remove any failed replacement container occupying name before restoring backup_name.
    failed_existing = inspect_container(name)
    if failed_existing:
        if not failed_existing["managed"] or failed_existing["role"] != spec["kind"]:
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

existing = inspect_container(name)
if existing:
    if not existing["managed"] or existing["role"] != spec["kind"] or existing["namespace"] != spec["namespace"]:
        raise RuntimeError(
            f"Refusing to reconcile container '{name}': ownership/role/namespace mismatch "
            f"(managed={existing['managed']}, role={existing['role']}, namespace={existing['namespace']})"
        )
    if existing["running"] and existing["configHash"] == config_hash:
        ready, msg = check_pg_ready(name)
        if ready:
            print(json.dumps({"ok": True, "action": "noop", "engine": engine_name, "containerName": name, "configHash": config_hash}))
            sys.exit(0)

os.makedirs(spec["dataDir"], mode=0o700, exist_ok=True)
if not os.path.isfile(spec["passwordFile"]):
    raise RuntimeError(f"Missing PostgreSQL secret file: {spec['passwordFile']}")

if not spec.get("podName") and spec.get("network"):
    ensure_internal_network(spec["network"])

backup_name = f"{name}-prev-{int(time.time())}"
renamed = False
if existing:
    if existing["running"]:
        rc_stop, out_stop, err_stop = run_oci(["stop", "-t", "15", name], timeout=30)
        if rc_stop != 0:
            raise RuntimeError(f"Refusing replacement because stopping previous PostgreSQL container failed: {err_stop or out_stop}")
    rc, _, err = run_oci(["rename", name, backup_name], timeout=20)
    if rc != 0:
        raise RuntimeError(f"Failed renaming previous PostgreSQL container: {err}")
    renamed = True

rc, out, err = run_oci(run_args, timeout=180)
if rc != 0:
    if renamed:
        restore_backup(backup_name)
    raise RuntimeError(f"Failed starting PostgreSQL container: {err or out}")

ready = False
last_msg = ""
for _ in range(30):
    ready, last_msg = check_pg_ready(name)
    if ready:
        break
    time.sleep(1)

if not ready:
    if renamed:
        restore_backup(backup_name)
    else:
        run_oci(["rm", "-f", name], timeout=20)
    raise RuntimeError(f"PostgreSQL container failed pg_isready health check: {last_msg}")

if renamed:
    rc_rm, out_rm, err_rm = run_oci(["rm", "-f", backup_name], timeout=20)
    if rc_rm != 0:
        raise RuntimeError(f"New PostgreSQL container is healthy, but failed removing old backup {backup_name}: {err_rm or out_rm}")

print(json.dumps({"ok": True, "action": "reconciled", "engine": engine_name, "containerName": name, "configHash": config_hash}))
`;
