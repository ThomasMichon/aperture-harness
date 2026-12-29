import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertContainerName } from '../containers/manager.mjs';
import { assertValidName } from '../gateway/protocol.mjs';
import { validateBridgeConfig } from '../bridge/protocol.mjs';
import { validateChamberConfig } from '../chamber/protocol.mjs';
import { validateChronicleConfig } from '../chronicle/protocol.mjs';
import { validateSearchConfig } from '../search/protocol.mjs';

// Declarative deployer for stateless/replaceable Aperture OCI satellites
// (`bridge`, `chamber`, `search`, `chronicle`)
// executed over any Gantry machine driver (`local`, `ssh`, external CLI drivers).

const SAFE_DEDUPE_RE = /^[A-Za-z0-9._:-]{1,128}$/u;
const SAFE_NETWORK_RE = /^[a-zA-Z0-9._:-]{1,64}$/u;

export const SATELLITE_SPECS = Object.freeze({
  bridge: {
    moduleDirs: ['gateway', 'session-logging', 'vault', 'bridge'],
    configDir: '/etc/aperture-bridge',
    configFile: 'bridge.json',
    tokenDir: '/run/aperture-bridge-auth',
    tokenFile: 'gateway.token',
    defaultNamePrefix: 'aperture-bridge',
    imagePrefix: 'aperture-bridge',
    validateConfig: validateBridgeConfig,
  },
  chamber: {
    moduleDirs: ['containers', 'gateway', 'session-logging', 'vault', 'chamber'],
    configDir: '/etc/aperture-chamber',
    configFile: 'chamber.json',
    tokenDir: '/run/aperture-chamber-auth',
    tokenFile: 'gateway.token',
    defaultNamePrefix: 'aperture-chamber',
    imagePrefix: 'aperture-chamber',
    validateConfig: validateChamberConfig,
  },
  search: {
    moduleDirs: ['gateway', 'session-logging', 'vault', 'search'],
    configDir: '/etc/aperture-search',
    configFile: 'search.json',
    tokenDir: '/run/aperture-search-auth',
    tokenFile: 'gateway.token',
    defaultNamePrefix: 'aperture-search',
    imagePrefix: 'aperture-search',
    forceReadOnlyMounts: true,
    startupProbeSec: 30,
    validateConfig: validateSearchConfig,
  },
  chronicle: {
    moduleDirs: ['gateway', 'session-logging', 'vault', 'chronicle'],
    configDir: '/etc/aperture-chronicle',
    configFile: 'chronicle.json',
    tokenDir: '/run/aperture-chronicle-auth',
    tokenFile: 'gateway.token',
    defaultNamePrefix: 'aperture-chronicle',
    imagePrefix: 'aperture-chronicle',
    forceReadOnlyMounts: true,
    validateConfig: validateChronicleConfig,
  },
});

export function defaultModulesRoot() {
  return resolve(dirname(fileURLToPath(import.meta.url)), '..');
}

export function collectSatelliteBuildFiles(kind, modulesRoot = defaultModulesRoot()) {
  const spec = SATELLITE_SPECS[kind];
  if (!spec) {
    throw new Error(`Unsupported Aperture satellite kind "${kind}" (supported: ${Object.keys(SATELLITE_SPECS).join(', ')})`);
  }
  const root = resolve(modulesRoot);
  const stateContractPath = join(root, 'state-contract.mjs');
  if (!existsSync(stateContractPath)) {
    throw new Error(`Missing modules/state-contract.mjs under ${root}`);
  }
  const primaryDir = join(root, kind);
  const containerfilePath = join(primaryDir, 'Containerfile');
  if (!existsSync(containerfilePath)) {
    throw new Error(`Missing Containerfile for satellite "${kind}": ${containerfilePath}`);
  }

  const files = {};
  files['Containerfile'] = readFileSync(containerfilePath, 'utf8');
  files['modules/state-contract.mjs'] = readFileSync(stateContractPath, 'utf8');
  if (files.Containerfile.includes('COPY modules/excerpt-scrubber.mjs ')) {
    files['modules/excerpt-scrubber.mjs'] = readFileSync(join(root, 'excerpt-scrubber.mjs'), 'utf8');
  }
  for (const modName of spec.moduleDirs) {
    const modDir = join(root, modName);
    if (!existsSync(modDir)) {
      throw new Error(`Missing required module directory "${modName}" for satellite "${kind}": ${modDir}`);
    }
    for (const entry of readdirSync(modDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.mjs')) continue;
      files[`modules/${modName}/${entry.name}`] = readFileSync(join(modDir, entry.name), 'utf8');
    }
  }
  return files;
}

export function computeSatelliteConfigHash({
  kind,
  containerName,
  namespace,
  restart = 'unless-stopped',
  network = null,
  mounts = [],
  args = null,
  configJson,
  tokenHash = null,
  files,
}) {
  const h = createHash('sha256');
  h.update(JSON.stringify({ kind, containerName, namespace, restart, network, mounts, args: args || null, tokenHash }));
  h.update('\0cfg\0');
  h.update(configJson);
  for (const rel of Object.keys(files).sort()) {
    h.update('\0file\0');
    h.update(rel);
    h.update('\0');
    h.update(files[rel]);
  }
  return h.digest('hex').slice(0, 16);
}

export const REMOTE_SATELLITE_RECONCILER_PY = String.raw`
import json, os, shutil, subprocess, sys, time

payload = json.loads(sys.stdin.read())
kind = payload["kind"]
container_name = payload["containerName"]
namespace = payload["namespace"]
role_id = payload["roleId"]
config_hash = payload["configHash"]
dedupe_key = payload.get("dedupeKey")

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
            raise RuntimeError(f"Requested OCI engine not found: {preferred}")
        return preferred, p
    for cand in valid:
        p = shutil.which(cand)
        if p:
            return cand, p
    raise RuntimeError(f"No allowed OCI container engine found (allowed: {', '.join(valid)})")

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
    mount_sources = set()
    for m in item.get("Mounts") or []:
        src = m.get("Source")
        if src:
            mount_sources.add(os.path.abspath(src))
    return {
        "id": item.get("Id"),
        "name": (item.get("Name") or name).lstrip("/"),
        "image": (item.get("Config") or {}).get("Image"),
        "imageId": item.get("Image"),
        "running": bool(state.get("Running")),
        "status": state.get("Status") or "unknown",
        "startedAt": state.get("StartedAt") or None,
        "managed": labels.get("aperture.managed") == "true",
        "namespace": labels.get("aperture.namespace"),
        "configHash": labels.get("aperture.configHash"),
        "dedupeKey": labels.get("aperture.dedupeKey"),
        "generation": int(labels["aperture.generation"]) if str(labels.get("aperture.generation", "")).isdigit() else 1,
        "drainGraceSec": int(labels["aperture.drainGraceSec"]) if str(labels.get("aperture.drainGraceSec", "")).isdigit() else 0,
        "mountSources": mount_sources,
    }

def list_orphan_prev_containers():
    rc, out, _ = run_oci([
        "ps", "-a",
        "--filter", "label=aperture.managed=true",
        "--filter", f"label=aperture.namespace={namespace}",
        "--filter", f"label=aperture.service={container_name}",
        "--format", "{{.Names}}",
    ], timeout=20)
    if rc != 0 or not out:
        return []
    prefix = f"{container_name}.prev-"
    peers = []
    for raw in out.splitlines():
        nm = raw.strip().lstrip("/")
        if nm.startswith(prefix):
            info = inspect_container(nm)
            if info and info["managed"] and info.get("namespace") == namespace:
                peers.append(info)
    return peers

def retire_containers(peers, fallback_drain_sec):
    for p in peers:
        if p.get("running"):
            t_sec = max(fallback_drain_sec, p.get("drainGraceSec", 0)) + 10
            run_oci_ok(["stop", "-t", str(t_sec), p["name"]], timeout=t_sec + 25)
        run_oci_ok(["rm", "-f", p["name"]], timeout=30)

def check_registered_in_container(cid, expected_gen, expected_machine):
    expected_event = f"{kind}-satellite-registered"
    # Require a live, freshness-bounded tmpfs receipt (refreshed every 1s while connected, removed on disconnect/drain).
    rc_exec, exec_out, _ = run_oci(["exec", cid, "cat", "/tmp/aperture-satellite-ready.json"], timeout=10)
    if rc_exec != 0 or not exec_out:
        return False
    try:
        ev = json.loads(exec_out.strip())
        obs_ms = float(ev.get("observedAtMs") or 0)
        age_sec = abs((time.time() * 1000.0) - obs_ms) / 1000.0
        return (
            ev.get("event") == expected_event
            and ev.get("machineId") == expected_machine
            and int(ev.get("generation") or 0) == int(expected_gen)
            and bool(ev.get("registrationId"))
            and obs_ms > 0
            and age_sec <= 5.0
        )
    except Exception:
        return False

def verify_running(name, cid, expected_gen, expected_machine):
    probe_sec = float(payload.get("readinessTimeoutSec", 15.0))
    deadline = time.monotonic() + probe_sec
    registered = False
    while time.monotonic() < deadline:
        st = inspect_container(name)
        if not st or not st["running"]:
            _, logs_out, logs_err = run_oci(["logs", "--tail", "40", cid], timeout=10)
            raise RuntimeError(f"Satellite '{name}' exited during startup ({st['status'] if st else 'missing'}): {(logs_err or logs_out)[-600:]}")
        if check_registered_in_container(cid, expected_gen, expected_machine):
            registered = True
            break
        time.sleep(0.3)
    final_st = inspect_container(name)
    if not final_st or not final_st["running"]:
        _, logs_out, logs_err = run_oci(["logs", "--tail", "40", cid], timeout=10)
        raise RuntimeError(f"Satellite '{name}' not running after readiness check: {(logs_err or logs_out)[-600:]}")
    if not registered and not check_registered_in_container(cid, expected_gen, expected_machine):
        _, logs_out, logs_err = run_oci(["logs", "--tail", "40", cid], timeout=10)
        raise RuntimeError(f"Satellite '{name}' did not register live generation {expected_gen} with Gateway within {probe_sec}s: {(logs_err or logs_out)[-600:]}")
    return final_st

expected_machine_id = payload["machineId"]
drain_grace_sec = max(15, int(payload.get("drainGraceSec", 15)))
existing = inspect_container(container_name)
if existing and not existing["managed"]:
    raise RuntimeError(f"Refusing to manage non-Aperture container '{container_name}'")
if existing and existing.get("namespace") != namespace:
    raise RuntimeError(f"Refusing to manage container '{container_name}' owned by namespace '{existing.get('namespace')}' (requested '{namespace}')")

orphan_prevs = list_orphan_prev_containers()
if not existing and orphan_prevs:
    # Interrupted handover left only a renamed .prev-* peer: adopt newest running one back as existing.
    orphan_prevs.sort(key=lambda p: (1 if p.get("running") else 0, p.get("generation", 0)), reverse=True)
    recovered = orphan_prevs.pop(0)
    run_oci_ok(["rename", recovered["name"], container_name], timeout=20)
    existing = inspect_container(container_name)

if existing and not payload.get("replace"):
    same_hash = existing["configHash"] == config_hash
    same_dedupe = dedupe_key and existing["dedupeKey"] == dedupe_key
    if same_hash or same_dedupe:
        if not existing["running"]:
            run_oci_ok(["start", container_name], timeout=30)
            existing = verify_running(container_name, existing["id"], existing.get("generation", 1), expected_machine_id)
        elif orphan_prevs:
            # Verify the replacement is registered with Gateway before retiring any interrupted-handover predecessor!
            existing = verify_running(container_name, existing["id"], existing.get("generation", 1), expected_machine_id)
        if orphan_prevs:
            retire_containers(orphan_prevs, drain_grace_sec)
        print(json.dumps({
            "event": "unchanged",
            "engine": engine_name,
            "kind": kind,
            "containerName": container_name,
            "containerId": existing["id"],
            "imageId": existing["imageId"],
            "configHash": existing["configHash"],
            "generation": existing.get("generation", 1),
            "dedupeKey": existing["dedupeKey"],
            "status": existing["status"],
        }))
        sys.exit(0)

base_dir = os.path.expanduser(f"~/.aperture/citadel/namespaces/{namespace}/roles/{role_id}")
os.makedirs(base_dir, mode=0o700, exist_ok=True)
ctx_dir = os.path.join(base_dir, "build-context")
if os.path.exists(ctx_dir):
    shutil.rmtree(ctx_dir)
os.makedirs(ctx_dir, mode=0o700, exist_ok=True)

for rel, content in payload["files"].items():
    norm = os.path.normpath(rel)
    if norm.startswith("..") or os.path.isabs(norm):
        raise RuntimeError(f"Unsafe build file path: {rel}")
    dst = os.path.join(ctx_dir, norm)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    os.chmod(dst, 0o644)

# Bump satellite generation monotonically across existing + any orphaned .prev-* peers
# so the incoming peer registers a strictly higher generation before any outgoing peer drains.
requested_gen = max(1, int(payload.get("generation", 1)))
known_gens = [requested_gen]
if existing:
    known_gens.append(existing.get("generation", 1) + 1)
for op in orphan_prevs:
    known_gens.append(op.get("generation", 1) + 1)
next_gen = max(known_gens)
cfg_obj = json.loads(payload["configJson"])
cfg_obj["generation"] = next_gen
effective_cfg_json = json.dumps(cfg_obj, indent=2) + "\n"

# Dedicated per-revision read-only config directory keeps rollback intact!
cfg_dir = os.path.join(base_dir, f"config-{config_hash}-g{next_gen}")
os.makedirs(cfg_dir, mode=0o700, exist_ok=True)
cfg_file = os.path.join(cfg_dir, payload["configFile"])
cfg_tmp = f"{cfg_file}.tmp.{os.getpid()}"
fd = os.open(cfg_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(effective_cfg_json)
os.chmod(cfg_tmp, 0o600)
os.replace(cfg_tmp, cfg_file)

token_dir_host = None
if payload.get("tokenContent") is not None:
    token_dir_host = os.path.join(base_dir, f"auth-{config_hash}-g{next_gen}")
    os.makedirs(token_dir_host, mode=0o700, exist_ok=True)
    tok_file = os.path.join(token_dir_host, payload["tokenFile"])
    tok_tmp = f"{tok_file}.tmp.{os.getpid()}"
    tfd = os.open(tok_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(tfd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(payload["tokenContent"])
    os.chmod(tok_tmp, 0o600)
    os.replace(tok_tmp, tok_file)

image_tag = f"{payload['imagePrefix']}:{config_hash}"
run_oci_ok([
    "build", "-t", image_tag,
    "--label", "aperture.managed=true",
    "--label", f"aperture.namespace={namespace}",
    "--label", f"aperture.service={container_name}",
    "--label", f"aperture.satellite={kind}",
    "-f", os.path.join(ctx_dir, "Containerfile"),
    ctx_dir,
], timeout=300)
image_id = run_oci_ok(["image", "inspect", "--format", "{{.Id}}", image_tag], timeout=20).splitlines()[0].strip()

backup_name = f"{container_name}.prev-{int(time.time())}" if existing else None
restart_policy = payload.get("restart", "unless-stopped")
existing_drain_sec = max(drain_grace_sec, existing.get("drainGraceSec", 0) if existing else 0)
stop_timeout_sec = existing_drain_sec + 10
create_args = [
    "create",
    "--name", container_name,
    "--restart", restart_policy,
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
    "--label", "aperture.managed=true",
    "--label", f"aperture.namespace={namespace}",
    "--label", f"aperture.service={container_name}",
    "--label", f"aperture.satellite={kind}",
    "--label", f"aperture.configHash={config_hash}",
    "--label", f"aperture.generation={next_gen}",
    "--label", f"aperture.drainGraceSec={drain_grace_sec}",
]
if dedupe_key:
    create_args += ["--label", f"aperture.dedupeKey={dedupe_key}"]
if payload.get("network"):
    create_args += ["--network", payload["network"]]
if engine_name == "podman":
    create_args += ["--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}"]
else:
    # Rootless Docker/nerdctl maps the invoking host UID to container UID 0; rootful daemons use host UID:GID.
    rc_info, info_out, _ = run_oci(["info", "--format", "{{json .SecurityOptions}}"], timeout=10)
    is_rootless = rc_info == 0 and "rootless" in (info_out or "").lower()
    create_args += ["--user", "0:0" if is_rootless else f"{os.getuid()}:{os.getgid()}"]
create_args += ["-v", f"{cfg_dir}:{payload['containerConfigDir']}:ro"]
if token_dir_host:
    create_args += ["-v", f"{token_dir_host}:{payload['containerTokenDir']}:ro"]
for m in payload.get("mounts") or []:
    src = os.path.expanduser(m["source"])
    mode = "ro" if m.get("readOnly") else "rw"
    create_args += ["-v", f"{src}:{m['target']}:{mode}"]
create_args.append(image_id)
if payload.get("args"):
    create_args += payload["args"]

# Zero-downtime overlapping generation handover:
# Rename the running outgoing container aside, start & verify the higher-generation incoming
# container while the outgoing one keeps serving, then gracefully drain/stop the outgoing one.
renamed_existing = False
created_id = None
existing_mounts = existing.get("mountSources", set()) if existing else set()
try:
    if existing:
        run_oci_ok(["rename", container_name, backup_name], timeout=20)
        renamed_existing = True
    created_id = run_oci_ok(create_args, timeout=60).splitlines()[0].strip()
    run_oci_ok(["start", created_id], timeout=60)
    final_st = verify_running(container_name, created_id, next_gen, expected_machine_id)
except Exception:
    if created_id:
        run_oci(["rm", "-f", created_id], timeout=20)
    if os.path.abspath(cfg_dir) not in existing_mounts:
        shutil.rmtree(cfg_dir, ignore_errors=True)
    if token_dir_host and os.path.abspath(token_dir_host) not in existing_mounts:
        shutil.rmtree(token_dir_host, ignore_errors=True)
    if existing and renamed_existing:
        run_oci(["rename", backup_name, container_name], timeout=20)
    raise

if backup_name:
    if existing and existing["running"]:
        run_oci_ok(["stop", "-t", str(stop_timeout_sec), backup_name], timeout=stop_timeout_sec + 25)
    run_oci_ok(["rm", "-f", backup_name], timeout=30)
if orphan_prevs:
    retire_containers(orphan_prevs, drain_grace_sec)

# Prune superseded per-revision config/auth directories only if not referenced by ANY surviving container
# (protects renamed or alternate-containerName deployments sharing the same role directory).
protected_dirs = {os.path.abspath(cfg_dir)}
if token_dir_host:
    protected_dirs.add(os.path.abspath(token_dir_host))
rc_all, all_names, _ = run_oci(["ps", "-a", "--format", "{{.Names}}"], timeout=20)
if rc_all == 0:
    for raw_nm in (all_names or "").splitlines():
        nm = raw_nm.strip().lstrip("/")
        if not nm:
            continue
        cinfo = inspect_container(nm)
        if cinfo:
            protected_dirs.update(cinfo.get("mountSources", set()))
    for entry in os.listdir(base_dir):
        full = os.path.abspath(os.path.join(base_dir, entry))
        if full in protected_dirs:
            continue
        if entry.startswith("config-") or entry.startswith("auth-"):
            shutil.rmtree(full, ignore_errors=True)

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
    "kind": kind,
    "containerName": container_name,
    "containerId": created_id,
    "imageTag": image_tag,
    "imageId": image_id,
    "configHash": config_hash,
    "generation": next_gen,
    "dedupeKey": dedupe_key,
    "status": final_st["status"],
    "removedImages": removed_images,
}))
`;

/**
 * Declaratively builds, cuts over, verifies startup, and prunes a stateless
 * Aperture OCI satellite (`bridge`, `chamber`, ...) on any machine reached through
 * a Gantry machine driver.
 */
export function deploySatelliteRole({
  driver,
  machineSpec,
  roleSpec,
  namespace = 'default',
  modulesRoot = defaultModulesRoot(),
  dryRun = false,
}) {
  const kind = String(roleSpec?.kind || '');
  const spec = SATELLITE_SPECS[kind];
  if (!spec) {
    throw new Error(`Unsupported Aperture satellite kind "${kind}" (supported: ${Object.keys(SATELLITE_SPECS).join(', ')})`);
  }
  const ns = assertValidName(roleSpec.namespace || namespace || 'default', 'namespace');
  const roleId = assertValidName(roleSpec.id || kind, 'role.id');
  const defaultName = ns === 'default' ? spec.defaultNamePrefix : `${spec.defaultNamePrefix}-${ns}`;
  const containerName = assertContainerName(roleSpec.containerName || defaultName);
  const restart = roleSpec.restart || 'unless-stopped';
  const network = roleSpec.network ? String(roleSpec.network) : null;
  if (network && !SAFE_NETWORK_RE.test(network)) {
    throw new Error(`Invalid satellite container network: "${network}"`);
  }
  const dedupeKey = roleSpec.dedupeKey ?? null;
  if (dedupeKey !== null && !SAFE_DEDUPE_RE.test(String(dedupeKey))) {
    throw new Error(`Invalid dedupeKey: "${dedupeKey}"`);
  }
  if (!roleSpec.config || typeof roleSpec.config !== 'object') {
    throw new Error(`Satellite role "${roleId}" (${kind}) requires an explicit "config" object`);
  }
  const validatedConfig = spec.validateConfig(roleSpec.config);

  const mounts = [];
  for (const m of roleSpec.mounts || []) {
    if (!m || typeof m.source !== 'string' || !m.source.trim() || typeof m.target !== 'string' || !m.target.startsWith('/')) {
      throw new Error(`Satellite role "${roleId}" mount requires non-empty "source" and absolute container "target"`);
    }
    mounts.push({
      source: m.source,
      target: m.target,
      readOnly: spec.forceReadOnlyMounts ? true : m.readOnly === true,
    });
  }

  let tokenContent = null;
  if (typeof roleSpec.tokenFile === 'string' && roleSpec.tokenFile.trim()) {
    const tf = resolve(roleSpec.tokenFile);
    if (!existsSync(tf)) throw new Error(`Satellite tokenFile not found: ${tf}`);
    tokenContent = `${readFileSync(tf, 'utf8').trim()}\n`;
  } else if (typeof roleSpec.tokenContent === 'string' && roleSpec.tokenContent.trim()) {
    tokenContent = `${roleSpec.tokenContent.trim()}\n`;
  }
  const tokenHash = tokenContent ? createHash('sha256').update(tokenContent).digest('hex').slice(0, 16) : null;

  const normalizedArgs = Array.isArray(roleSpec.args) ? roleSpec.args.map(String) : null;
  if (normalizedArgs && normalizedArgs.some(a => a === '--generation' || a.startsWith('--generation='))) {
    throw new Error(`Satellite role "${roleId}" must not pass --generation in args (reconciler manages generation monotonically via config)`);
  }
  const rawDrainMs = Number(validatedConfig.drainGraceMs ?? 15_000);
  const drainGraceSec = Number.isFinite(rawDrainMs) && rawDrainMs > 0
    ? Math.min(600, Math.max(15, Math.ceil(rawDrainMs / 1000)))
    : 15;
  const files = collectSatelliteBuildFiles(kind, modulesRoot);
  const configJson = `${JSON.stringify(roleSpec.config, null, 2)}\n`;
  const configHash = computeSatelliteConfigHash({
    kind,
    containerName,
    namespace: ns,
    restart,
    network,
    mounts,
    args: normalizedArgs,
    configJson,
    tokenHash,
    files,
  });

  if (dryRun) {
    return {
      event: 'dry-run',
      kind,
      namespace: ns,
      roleId,
      machineId: machineSpec.id,
      driver: driver.id,
      containerName,
      network,
      mounts,
      args: normalizedArgs,
      generation: validatedConfig.generation || 1,
      drainGraceSec,
      hasTokenMount: Boolean(tokenContent),
      configHash,
      dedupeKey,
      fileCount: Object.keys(files).length,
    };
  }

  const ensured = driver.ensure(machineSpec);
  const payload = {
    kind,
    namespace: ns,
    roleId,
    containerName,
    restart,
    network,
    mounts,
    engine: roleSpec.engine || 'auto',
    allowedEngines: Array.isArray(roleSpec.allowedEngines) ? roleSpec.allowedEngines : ['podman', 'nerdctl', 'docker'],
    configHash,
    dedupeKey,
    replace: Boolean(roleSpec.replace),
    keepImagesPerService: roleSpec.keepImagesPerService ?? 2,
    readinessTimeoutSec: roleSpec.readinessTimeoutSec ?? spec.startupProbeSec ?? 15.0,
    machineId: validatedConfig.machineId,
    generation: validatedConfig.generation || 1,
    drainGraceSec,
    imagePrefix: spec.imagePrefix,
    containerConfigDir: spec.configDir,
    configFile: spec.configFile,
    containerTokenDir: spec.tokenDir,
    tokenFile: spec.tokenFile,
    configJson,
    tokenContent,
    args: normalizedArgs,
    files,
  };

  // Full hang-guard budget: 300s build + 600s max existing drain + 300s start/verify/rollback overhead.
  const driverTimeoutMs = Math.max(1_200_000, (drainGraceSec + 600) * 1000);
  const execRes = driver.exec(machineSpec, {
    pythonScript: REMOTE_SATELLITE_RECONCILER_PY,
    stdinText: JSON.stringify(payload),
    timeoutMs: driverTimeoutMs,
  });
  if (execRes.status !== 0) {
    throw new Error(`Satellite "${kind}" deployment failed on "${machineSpec.id}" (exit ${execRes.status}): ${execRes.stderr || execRes.stdout}`);
  }
  let deployed;
  try {
    const lines = execRes.stdout.split(/\r?\n/u).filter(Boolean);
    deployed = JSON.parse(lines[lines.length - 1]);
  } catch (err) {
    throw new Error(`Malformed satellite deploy output from "${machineSpec.id}": ${err.message} | raw: ${execRes.stdout.slice(0, 400)}`);
  }

  return {
    ...deployed,
    roleId,
    machineId: machineSpec.id,
    driver: driver.id,
    machineEnsureEvent: ensured?.event || 'ready',
  };
}
