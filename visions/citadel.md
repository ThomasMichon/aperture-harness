# Citadel: Fleet Manager & Declarative Auto-Deployer

Part of the [Aperture Harness vision](README.md).

## Four-layer platform model

Aperture separates installation, fleet management, service routing, and machine provisioning into four clean layers:

1. **Switchframe** keeps **Citadel** (and every other enrolled suite) updated automatically across host machines using immutable slots and zero-UAC silent updates.
2. **Citadel** is the multi-machine and container fleet manager and auto-deployer—a lightweight, declarative orchestrator that keeps machines reachable and containerized roles running at their desired state.
3. **Aperture Gateway** is the **primary role** created, deployed, and managed by Citadel—hosting the fleet's named tunnel hub (`authority`) on an always-on Linux machine while connecting operator workstations (`gateway connect`).
4. **Machine drivers** plug into Citadel to provision machines and facilitate SSH or tunnel transport without coupling Citadel to any single cloud, hypervisor, or organization.

## Pluggable machine drivers

Citadel never hardcodes a single compute provider. Every machine in a fleet binds to a named driver implementing a compact, repeat-safe contract (`list`, `inspect`, `ensure`, `start`, `stop`, `create`, `delete`, `exec`):

- **Built-in public drivers:**
  - `local` — manages containers directly on the current host.
  - `ssh` — reaches any standard OpenSSH Linux host with strict host-key verification.
  - `azure-bastion` — reaches private Azure VMs using publicly documented Azure Bastion (`az network bastion tunnel`) on ephemeral OS-assigned loopback ports (zero static localhost ports and zero inbound VM firewall exposure).
- **External CLI drivers:** Companion suites (such as organization-specific cloud dev-environment suites) register external JSON-over-stdout drivers so proprietary provisioning CLIs stay completely outside public `aperture-harness` while sharing Citadel's reconciler and role deployers unchanged.

## Declarative fleet reconciliation & primary Gateway role

An operator describes machines and desired roles in a versioned fleet specification (`fleet.json`). Running `citadel reconcile` (or `citadel deploy-gateway`) is strictly **repeat-safe**:

- **Machine readiness first:** Citadel ensures each target machine is running through its driver before attempting container operations.
- **Deterministic `configHash` & caller `dedupeKey`:** Before stopping any healthy container, Citadel hashes the role's build context/image, runtime configuration (such as `gateway-hub.json`), ports, and mounts. Re-running reconciliation when the live container already matches returns `unchanged`.
- **Safe cutover with automatic rollback:** New Gateway images are built or pulled before touching the running container. Cutover uses rename-aside replacement with automatic restore on `create`/`start` failure, followed by live `/healthz` verification (`{"ok":true,"protocol":"aperture-gw/1"}`).
- **Bounded disk & scoped ownership:** Every Citadel-deployed container and built image carries `aperture.managed=true` and `aperture.service=<name>`. Superseded managed images are pruned per service after a healthy rollout without touching unrelated user images or containers.
- **Zero-static-port client connection:** For Bastion-fronted or tunneled hosts, Citadel wires `gateway connect` with a `stdio-cmd` carrier that opens an ephemeral loopback tunnel on demand and bridges length-prefixed `aperture-gw/1` frames directly to the Gateway container's WebSocket endpoint.

## Opportunistic config pickup across Switchframe suites and harnesses

When Switchframe manages both a base suite (such as `aperture-harness`) and a consuming harness suite (such as an organization harness shipping machine drivers or fleet config):

- **One-off tool calls** discover registered Switchframe suites and read their active slot's declared config overlays (`suite/citadel-drivers.json`) opportunistically on startup, resolving driver binaries through each suite's stable outer `bin/` stub rather than a versioned slot path.
- **Long-running services** (such as `gateway-connector`) watch their configuration file and active harness cutover pointers via `fs.watch` plus a lightweight backup check, applying updated configuration cleanly (draining and restarting or reconnecting with the refreshed config) without manual intervention.

