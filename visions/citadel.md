# Citadel: Fleet Manager & Declarative Auto-Deployer

Part of the [Aperture Harness vision](README.md).

## Four-layer platform model

Aperture separates installation, fleet management, service routing, and machine/transport plumbing into four clean layers:

1. **Switchframe** keeps **Citadel** (and every other enrolled suite) updated atomically across host machines using immutable slots, short Windows `MAX_PATH`-safe roots, and zero-UAC silent updates.
2. **Citadel** is the multi-machine and container fleet manager and auto-deployer—a lightweight, declarative orchestrator that keeps machines reachable and containerized roles running at their desired state across selectable OCI runtimes (**Podman**, **`nerdctl`**, or **Docker**, governed by layered harness/machine engine policy).
3. **Aperture Gateway** is the **primary role** created, deployed, and managed by Citadel—hosting the fleet's named tunnel hub (`authority`) on an always-on Linux machine while connecting operator workstations (`gateway connect`).
4. **Machine drivers and transport carriers** plug into Citadel so compute provisioning and network traversal stay decoupled from Citadel's reconciler and from any single cloud or organization.

## Pluggable machine drivers vs. transport carriers

Citadel keeps **compute provisioning** separate from **network transport**:

- **Machine / compute drivers** implement a compact, repeat-safe lifecycle contract (`list`, `inspect`, `ensure`, `start`, `stop`, `create`, `delete`, `exec`):
  - **Built-in public drivers:** `local` (current host) and `ssh` (standard OpenSSH Linux host with strict host-key verification).
  - **External CLI drivers:** Companion suites (such as organization-specific cloud dev-environment suites) expose external JSON-over-stdout drivers discovered opportunistically from Switchframe's active suite slots—keeping proprietary CLIs completely outside public `aperture-harness`.
- **Transport / ingress carriers** traverse private networks with zero static localhost ports:
  - Direct TLS / internal LAN DNS with external HTTPS tunnel fallback (such as **Cloudflare Tunnel**),
  - Public **Azure Bastion** ephemeral-port tunnels (`az network bastion tunnel`) and pinned SSH local forwards for loopback-only targets,
  - Any companion `stdio-cmd` carrier speaking length-prefixed `aperture-gw/1` frames.

## Declarative fleet reconciliation & primary Gateway role

An operator describes machines, namespaces, and desired roles in a declarative fleet specification (typically layered from the operator's knowledge/config repo and harness overlay). User-facing ergonomics stay simple and repeat-safe (`citadel reconcile`, `citadel deploy-gateway`, `citadel machines`, `citadel drivers`):

- **One-shot and optional continuous sweep modes:** Operators and agents can run explicit one-shot `citadel reconcile` (with `--dry-run` planning), or enable an optional resident sweep on controller-role machines that reacts to upstream harness/config-repo updates and prepares the next incremental steps automatically.
- **Machine readiness & OCI runtime policy gate:** Citadel ensures each target machine is running through its driver before container operations, and respects the active `allowedEngines` policy from the consuming harness or fleet config (for example enforcing Podman-only on work fleets while permitting Docker on home fleets). When no allowed OCI runtime is installed on a host, installing one is surfaced as an explicit sequenced gate (such as Linux `sudo` installation).
- **Deterministic idempotency & namespace isolation:** Before touching any healthy container, Citadel hashes the role's build inputs, runtime configuration, ports, and namespace. Re-running reconciliation when the live container already matches returns `unchanged`. Managed resources carry namespace ownership so distinct harnesses never overwrite each other's containers or configs.
- **Safe cutover with clean rollback:** Replacement images are built or pulled before stopping the running container, and runtime configuration is written per revision so rollback restores the previous container with its untouched original config if creation, startup, or live `/healthz` (`aperture-gw/1`) verification fails.
- **Non-destructive auto-convergence vs. gated disruption:** Routine non-destructive convergence (image rebuilds, config updates, safe role rollouts, bounded managed-image pruning) runs hands-off; destructive or disruptive actions (deleting machines/VMs, wiping durable volumes, elevated UAC setup, or disruptive loadout changes) wait behind explicit sequenced gates until activated by an authorized agent or user command.

## Dynamic config pickup across Switchframe suites, harnesses, and knowledge repos

When Switchframe manages a base suite alongside a consuming harness and an operator's knowledge/config repo:

- **One-off tool calls** discover registered Switchframe suites and read their active slot's declared overlays opportunistically at startup, invoking companion tools through each suite's stable outer `bin/` stub (never versioned slot paths, never requiring callers to alter `PATH`).
- **Long-running services** watch their configuration files and upstream suite/config-repo pointers via `fs.watch` plus a backup check, reloading in-process (or entering standby if temporarily invalid or elected dormant) without manual restarts.

